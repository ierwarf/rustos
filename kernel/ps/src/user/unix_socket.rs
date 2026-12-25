//! Kernel-local `AF_UNIX` socket object, pair channel, and bind namespace.
//!
//! - **Owner:** `kernel-ps` owns per-socket state, connected pair channels,
//!   the global `AF_UNIX` bind namespace, descriptor lifetime, and readiness;
//!   `kernel-compat` owns syscall ABI, user copy, blocking, wakeups, and `vfsd`
//!   filesystem-node creation/lookup/unlink.
//! - **Boundary:** Addresses, message lengths, control buffers, socket options,
//!   and fds are untrusted; every user copy and `vfsd` IPC completes outside
//!   every `LocalFdObject` and `UnixSocketNamespace` lock.
//! - **Lifecycle:** Each socket registers its `LocalDescription` in
//!   `local_wait::REGISTRY` on creation and unregisters on final descriptor
//!   release, removing its namespace binding, marking any connected peer closed,
//!   and returning all unread `PassedHandle`s for iterative release outside locks.
//! - **Concurrency:** `UnixSocketNamespace` (class 61) is a strict leaf lock.
//!   Per-socket and per-channel state use `LocalFdObject` (class 60). Connected
//!   pairs share one `Arc<UnixChannel>` locked once; an endpoint lock and a
//!   channel lock (or two endpoint locks) are never held simultaneously. Neither
//!   `PassedHandle` drops nor `wake_local_fd_object` calls happen under any lock.
//! - **Failure:** Empty receives, full sends, or full accept queues report
//!   `WouldBlock { generation }`; closed peers report `BrokenPipe` or EOF;
//!   capacity ceilings fail with `TooManyObjects` / `NoMemory` without corruption.
//! - **Accounting:** each endpoint bills `UNIX_SOCKET_OBJECT_PAGES` and each
//!   queued message `ceil(len / 4 KiB)` (min 1) resident pages to the Job
//!   charge group fixed at creation (`PageLease`, refunded exactly once on
//!   drop). Queued data bills the *sending* socket's group; an accepted socket
//!   bills the connector. Plain stream writes extend the tail chunk. Refusal:
//!   creation/accept `TooManyObjects` (`ENFILE`), send `NoBufferSpace`
//!   (`ENOBUFS`); queues also cap at `UNIX_MAX_QUEUED_MESSAGES` (`EAGAIN`).
//! - **Connect:** all-or-nothing. The client moves Unbound -> Connected before the
//!   accept-queue entry exists; a full/closed listener rolls the client back and
//!   releases the accepted-side socket, so a failed connect leaves no queued entry
//!   or charge. A full `SOCK_DGRAM` receiver reports `PeerWouldBlock` so the
//!   sender waits on the receiver's token.
//! - **Forbidden:** Nested `LocalFdObject` locks, holding `UnixSocketNamespace`
//!   across `LocalFdObject`/`vfsd`/user-copy/wakes, or dropping `PassedHandle`
//!   under a spinlock.
//! - **Evidence:** `userspace-wait-set`, `vfs-open-description`.

use alloc::sync::Arc;
use alloc::vec::Vec;


use crate::user::linux as linux_abi;
use crate::user::local_wait::LocalWake;
use crate::user::socket::{PassedHandle, SocketCredentials};


mod channel;
mod io;
mod lifecycle;

use channel::{
    EndpointRole, SendBuffer, UnixChannel, UnixChannelSide, UnixQueuedMessage, UnixSocketEndpoint,
    dgram_role, new_endpoint, pages_for_bytes, register_endpoint,
};
use lifecycle::{namespace_lookup, namespace_remove};

pub const UNIX_SOCK_SEQPACKET: u64 = 5;
pub const UNIX_MAX_PATH_LEN: usize = 108;
pub const UNIX_DEFAULT_BUF_SIZE: usize = 212_992;
pub const UNIX_MIN_BUF_SIZE: usize = 4096;
pub const UNIX_MAX_BUF_SIZE: usize = 1024 * 1024;
pub const UNIX_MAX_SCM_RIGHTS: usize = 253;
pub const UNIX_DEFAULT_BACKLOG: usize = 128;
pub const UNIX_MAX_BACKLOG: usize = 4096;
/// Most messages one receive queue holds (`SOCK_DGRAM`/`SOCK_SEQPACKET`
/// messages, and `SOCK_STREAM` chunks that cannot be coalesced). Zero-length
/// messages add no queued bytes, so the byte ceiling alone does not bound them.
pub const UNIX_MAX_QUEUED_MESSAGES: usize = 4096;
/// Pages billed for the socket object itself (endpoint, registry slot, wait
/// state), independent of queued data.
pub const UNIX_SOCKET_OBJECT_PAGES: u64 = 1;
const UNIX_PAGE_SIZE: usize = 4096;
// One small scratch allocation per side is bounded object overhead. Payload
// buffers larger than this must not survive their sender's queued-data lease.
const UNIX_SPARE_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixSocketType {
    Stream,
    Dgram,
    SeqPacket,
}

impl UnixSocketType {
    pub fn from_linux_type(raw: u64) -> Option<Self> {
        match raw {
            linux_abi::SOCK_STREAM => Some(Self::Stream),
            linux_abi::SOCK_DGRAM => Some(Self::Dgram),
            UNIX_SOCK_SEQPACKET => Some(Self::SeqPacket),
            _ => None,
        }
    }

    pub const fn to_linux_type(self) -> u64 {
        match self {
            Self::Stream => linux_abi::SOCK_STREAM,
            Self::Dgram => linux_abi::SOCK_DGRAM,
            Self::SeqPacket => UNIX_SOCK_SEQPACKET,
        }
    }

    pub const fn is_connection_oriented(self) -> bool {
        matches!(self, Self::Stream | Self::SeqPacket)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnixAddress {
    Unnamed,
    /// Abstract namespace name (bytes after the leading NUL).
    Abstract(Vec<u8>),
    /// Filesystem path bytes (without trailing NUL).
    Pathname(Vec<u8>),
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum UnixNamespaceKey {
    Abstract(Vec<u8>),
    Inode { mount_id: u64, node_id: u64 },
    /// VFS-owned ephemeral node ids are scoped to the exact server instance.
    RemoteInode { provider_epoch: u64, mount_id: u64, node_id: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixSocketError {
    WouldBlock { generation: u64 },
    /// A datagram send found the *receiver's* queue full: wait on the
    /// receiver's `token` (its `recv` publishes the wake), not the sender's.
    PeerWouldBlock { token: u64, generation: u64 },
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    AddressInUse,
    AddressNotAvailable,
    AlreadyConnected,
    NotConnected,
    InvalidArgument,
    OperationNotSupported,
    MessageTooLong,
    TooManyObjects,
    NoMemory,
    /// The sender's Job charge group refused the pages for queued data
    /// (`ENOBUFS`); retrying cannot succeed until the Job frees memory.
    NoBufferSpace,
    DestinationRequired,
}

#[derive(Clone, Debug)]
pub struct UnixReceivedMessage {
    pub data: Vec<u8>,
    /// Original full message length (for `MSG_TRUNC` on DGRAM/SEQPACKET).
    pub original_len: usize,
    pub rights: Vec<PassedHandle>,
    pub creds: Option<SocketCredentials>,
    pub sender_addr: UnixAddress,
    pub wake: Option<LocalWake>,
}

#[derive(Debug)]
pub struct UnixRecvIntoOutcome {
    pub bytes: usize,
    pub original_len: usize,
    pub rights: Vec<PassedHandle>,
    pub wake: Option<LocalWake>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnixSendOutcome {
    pub bytes: usize,
    pub wake: Option<LocalWake>,
}


// ---- Public handle --------------------------------------------------------

/// One `AF_UNIX` open socket description as held by descriptor tables.
#[derive(Clone)]
pub struct UnixSocketHandle {
    pub(super) endpoint: Arc<UnixSocketEndpoint>,
}

impl core::fmt::Debug for UnixSocketHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnixSocketHandle")
            .field("token", &self.token_id())
            .field("type", &self.endpoint.socket_type)
            .finish()
    }
}

impl PartialEq for UnixSocketHandle {
    fn eq(&self, other: &Self) -> bool {
        self.token_id() == other.token_id()
    }
}

impl Eq for UnixSocketHandle {}


impl UnixSocketHandle {
    pub fn token_id(&self) -> u64 {
        self.endpoint.description.token()
    }

    pub fn socket_type(&self) -> UnixSocketType {
        self.endpoint.socket_type
    }

    /// Read-side readiness transitions of a committed stream are published by
    /// peer send, shutdown and close. The receiver may consume a level without
    /// a self wake; epoll rechecks candidate levels before reporting them.
    pub fn has_epoll_read_notifications(&self) -> bool {
        self.endpoint.socket_type == UnixSocketType::Stream
            && self.endpoint.state.lock().connection_committed
    }

    pub fn status_flags(&self) -> u64 {
        linux_abi::O_RDWR
            | if self.endpoint.description.nonblocking() {
                linux_abi::O_NONBLOCK
            } else {
                0
            }
    }

    pub fn nonblocking(&self) -> bool {
        self.endpoint.description.nonblocking()
    }

    pub fn set_nonblocking(&self, value: bool) {
        self.endpoint.description.set_nonblocking(value);
    }

    pub fn mark_epoll_registered(&self) {
        self.endpoint.description.mark_epoll_registered();
    }

    pub fn epoll_registered(&self) -> bool {
        self.endpoint.description.epoll_registered()
    }

    pub fn try_acquire_descriptor_reference(&self) -> bool {
        self.endpoint.description.try_acquire()
    }

    pub fn bytes_available(&self) -> usize {
        let connected = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => Some((channel.clone(), *side)),
                EndpointRole::Dgram { recv_queue, .. } => {
                    return recv_queue.front().map_or(0, UnixQueuedMessage::remaining);
                }
                EndpointRole::Unbound | EndpointRole::Listening { .. } => return 0,
            }
        };
        connected.map_or(0, |(ch, side)| ch.bytes_available(side))
    }

    pub fn sock_name(&self) -> UnixAddress {
        self.endpoint.state.lock().bound_addr.clone()
    }

    pub fn peer_name(&self) -> Result<UnixAddress, UnixSocketError> {
        let state = self.endpoint.state.lock();
        match &state.role {
            EndpointRole::Connected { peer_addr, .. } => Ok(peer_addr.clone()),
            EndpointRole::Dgram {
                peer: Some(_),
                peer_addr,
                ..
            } => Ok(peer_addr.clone()),
            _ => Err(UnixSocketError::NotConnected),
        }
    }

    pub fn peer_credentials(&self) -> SocketCredentials {
        let connected = {
            let state = self.endpoint.state.lock();
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => Some((channel.clone(), *side)),
                EndpointRole::Dgram {
                    peer_creds: Some(creds),
                    ..
                } => return *creds,
                _ => return SocketCredentials::new(0, u32::MAX, u32::MAX),
            }
        };
        match connected {
            Some((ch, side)) => ch.state.lock().sides[side].peer_creds,
            None => SocketCredentials::new(0, u32::MAX, u32::MAX),
        }
    }

    pub fn is_listening(&self) -> bool {
        matches!(self.endpoint.state.lock().role, EndpointRole::Listening { .. })
    }

    pub fn take_error(&self) -> i32 {
        let mut state = self.endpoint.state.lock();
        core::mem::take(&mut state.options.so_error)
    }

    pub fn passcred(&self) -> bool {
        self.endpoint.state.lock().options.passcred
    }

    pub fn set_passcred(&self, enabled: bool) {
        let connected = {
            let mut state = self.endpoint.state.lock();
            state.options.passcred = enabled;
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => Some((channel.clone(), *side)),
                _ => None,
            }
        };
        if let Some((ch, side)) = connected {
            ch.state.lock().sides[side].passcred = enabled;
        }
    }

    pub fn sndbuf(&self) -> usize {
        self.endpoint.state.lock().options.sndbuf
    }

    pub fn set_sndbuf(&self, requested: usize) {
        let clamped = requested
            .saturating_mul(2)
            .clamp(UNIX_MIN_BUF_SIZE, UNIX_MAX_BUF_SIZE);
        self.endpoint.state.lock().options.sndbuf = clamped;
    }

    pub fn rcvbuf(&self) -> usize {
        self.endpoint.state.lock().options.rcvbuf
    }

    pub fn set_rcvbuf(&self, requested: usize) {
        let clamped = requested
            .saturating_mul(2)
            .clamp(UNIX_MIN_BUF_SIZE, UNIX_MAX_BUF_SIZE);
        let connected = {
            let mut state = self.endpoint.state.lock();
            state.options.rcvbuf = clamped;
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => Some((channel.clone(), *side)),
                _ => None,
            }
        };
        if let Some((ch, side)) = connected {
            ch.state.lock().sides[side].max_bytes = clamped;
        }
    }

    pub fn rcvtimeo_us(&self) -> Option<u64> {
        self.endpoint.state.lock().options.rcvtimeo_us
    }

    pub fn set_rcvtimeo_us(&self, micros: Option<u64>) {
        self.endpoint.state.lock().options.rcvtimeo_us = micros;
    }

    pub fn sndtimeo_us(&self) -> Option<u64> {
        self.endpoint.state.lock().options.sndtimeo_us
    }

    pub fn set_sndtimeo_us(&self, micros: Option<u64>) {
        self.endpoint.state.lock().options.sndtimeo_us = micros;
    }

    pub fn keepalive(&self) -> bool {
        self.endpoint.state.lock().options.keepalive
    }

    pub fn set_keepalive(&self, value: bool) {
        self.endpoint.state.lock().options.keepalive = value;
    }

    pub fn reuseaddr(&self) -> bool {
        self.endpoint.state.lock().options.reuseaddr
    }

    pub fn set_reuseaddr(&self, value: bool) {
        self.endpoint.state.lock().options.reuseaddr = value;
    }

    pub fn reuseport(&self) -> bool {
        self.endpoint.state.lock().options.reuseport
    }

    pub fn set_reuseport(&self, value: bool) {
        self.endpoint.state.lock().options.reuseport = value;
    }
}


/// Deterministic interleaving point for the connect race tests: runs after the
/// accepted-side socket exists and before the client transition.
#[cfg(test)]
mod connect_test_hook {
    use super::UnixSocketHandle;
    use alloc::boxed::Box;

    type Hook = Box<dyn FnOnce(&UnixSocketHandle) + Send>;
    static HOOK: spin::Mutex<Option<(u64, Hook)>> = spin::Mutex::new(None);

    pub(super) fn arm(client_token: u64, hook: Hook) {
        *HOOK.lock() = Some((client_token, hook));
    }

    pub(super) fn run(client: &UnixSocketHandle) {
        let taken = {
            let mut slot = HOOK.lock();
            match slot.as_ref() {
                Some((token, _)) if *token == client.token_id() => slot.take(),
                _ => None,
            }
        };
        if let Some((_, hook)) = taken {
            hook(client);
        }
    }
}

#[cfg(test)]
mod tests;
