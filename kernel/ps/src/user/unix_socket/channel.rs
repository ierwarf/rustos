//! `AF_UNIX` channel sides, endpoint state, `Drop` net, and `LocalWaitable`.
//!
//! - **Owner:** `kernel-ps` owns per-endpoint and connected-channel state.
//! - **Boundary:** All payload buffers are billed via `PageLease`; buffers
//!   larger than `UNIX_SPARE_BYTES` are not retained after dequeue.
//! - **Lifecycle:** Endpoints register in `local_wait::REGISTRY` after creation
//!   and unregister on final release (with `Drop` as an unlocked safety net).
//! - **Concurrency:** Endpoint and channel locks are both `LockClass::LocalFdObject`
//!   and are never nested; `readiness()` clones `Arc<UnixChannel>` and drops the
//!   endpoint lock before locking the channel.
//! - **Failure:** Allocation or quota refusal returns `NoMemory` / `TooManyObjects`
//!   without leaking namespace entries or wait registrations.
//! - **Forbidden:** Nested `LocalFdObject` locks, dropping `PassedHandle` under
//!   a lock, or waking peers while holding spin locks.
//! - **Evidence:** `userspace-wait-set`, `vfs-open-description`.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::{
    UNIX_DEFAULT_BUF_SIZE, UNIX_MAX_QUEUED_MESSAGES, UNIX_PAGE_SIZE, UNIX_SOCKET_OBJECT_PAGES,
    UNIX_SPARE_BYTES, UnixAddress, UnixNamespaceKey, UnixSocketError, UnixSocketHandle,
    UnixSocketType, namespace_remove,
};
use crate::user::linux as linux_abi;
use crate::user::local_wait::{self, LocalDescription, LocalReadiness, LocalWaitable, LocalWake};
use crate::user::page_lease::PageLease;
use crate::user::socket::{PassedHandle, SocketCredentials};

pub(super) fn pages_for_bytes(len: usize) -> u64 {
    len.div_ceil(UNIX_PAGE_SIZE).max(1) as u64
}

#[derive(Debug)]
pub(super) struct UnixQueuedMessage {
    pub(super) data: Vec<u8>,
    /// Pages of `data` billed to the sending socket's Job; refunded when the
    /// message is dequeued, drained at close, or dropped with its queue.
    pub(super) lease: PageLease,
    pub(super) offset: usize,
    pub(super) rights: Vec<PassedHandle>,
    pub(super) creds: Option<SocketCredentials>,
    pub(super) sender_addr: UnixAddress,
}

impl UnixQueuedMessage {
    pub(super) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }
}

pub(super) enum SendBuffer<'a> {
    Borrowed(&'a [u8]),
    Owned(&'a mut Option<Vec<u8>>),
}

impl SendBuffer<'_> {
    pub(super) fn bytes(&self) -> Result<&[u8], UnixSocketError> {
        match self {
            Self::Borrowed(bytes) => Ok(bytes),
            Self::Owned(slot) => slot.as_deref().ok_or(UnixSocketError::InvalidArgument),
        }
    }

    pub(super) fn into_chunk(
        self,
        take: usize,
        peer: &mut UnixChannelSide,
    ) -> Result<Vec<u8>, UnixSocketError> {
        let len = self.bytes()?.len();
        if take == len && let Self::Owned(slot) = self {
            return slot.take().ok_or(UnixSocketError::InvalidArgument);
        }
        let mut chunk = peer.take_buffer(take)?;
        chunk.extend_from_slice(&self.bytes()?[..take]);
        Ok(chunk)
    }
}

pub(super) struct UnixChannelSide {
    pub(super) token: u64,
    pub(super) recv_queue: VecDeque<UnixQueuedMessage>,
    pub(super) spare_buf: Option<Vec<u8>>,
    pub(super) queued_bytes: usize,
    pub(super) max_bytes: usize,
    pub(super) shut_rd: bool,
    pub(super) shut_wr: bool,
    pub(super) closed: bool,
    pub(super) peer_creds: SocketCredentials,
    pub(super) passcred: bool,
    pub(super) generation: u64,
    pub(super) in_generation: u64,
    pub(super) out_generation: u64,
}

impl UnixChannelSide {
    pub(super) fn new(token: u64, peer_creds: SocketCredentials, passcred: bool, max_bytes: usize) -> Self {
        Self {
            token,
            recv_queue: VecDeque::new(),
            spare_buf: None,
            queued_bytes: 0,
            max_bytes,
            shut_rd: false,
            shut_wr: false,
            closed: false,
            peer_creds,
            passcred,
            generation: 1,
            in_generation: 1,
            out_generation: 1,
        }
    }

    pub(super) fn take_buffer(&mut self, exact_cap: usize) -> Result<Vec<u8>, UnixSocketError> {
        if exact_cap <= UNIX_SPARE_BYTES && let Some(mut buf) = self.spare_buf.take() {
            buf.clear();
            if buf.capacity() < exact_cap && buf.try_reserve_exact(exact_cap).is_err() {
                return Err(UnixSocketError::NoMemory);
            }
            return Ok(buf);
        }
        let mut owned = Vec::new();
        if owned.try_reserve_exact(exact_cap).is_err() {
            return Err(UnixSocketError::NoMemory);
        }
        Ok(owned)
    }

    pub(super) fn recycle_buffer(&mut self, mut buf: Vec<u8>) {
        if self.spare_buf.is_none() && buf.capacity() != 0 && buf.capacity() <= UNIX_SPARE_BYTES {
            buf.clear();
            self.spare_buf = Some(buf);
        }
    }

    fn wake(&self) -> LocalWake {
        LocalWake {
            token: self.token,
            generation: self.generation,
        }
    }

    pub(super) fn bump_in(&mut self) -> LocalWake {
        self.generation = self.generation.saturating_add(1);
        self.in_generation = self.in_generation.saturating_add(1);
        self.wake()
    }

    pub(super) fn bump_out(&mut self) -> LocalWake {
        self.generation = self.generation.saturating_add(1);
        self.out_generation = self.out_generation.saturating_add(1);
        self.wake()
    }

    pub(super) fn bump_both(&mut self) -> LocalWake {
        self.generation = self.generation.saturating_add(1);
        self.in_generation = self.in_generation.saturating_add(1);
        self.out_generation = self.out_generation.saturating_add(1);
        self.wake()
    }
}

pub(super) struct UnixChannelState {
    pub(super) socket_type: UnixSocketType,
    pub(super) sides: [UnixChannelSide; 2],
}

pub(super) struct UnixChannel {
    pub(super) state: TrackedSpinLock<UnixChannelState, { LockClass::LocalFdObject as u8 }>,
}

impl UnixChannel {
    pub(super) fn new(
        socket_type: UnixSocketType,
        side0: UnixChannelSide,
        side1: UnixChannelSide,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: TrackedSpinLock::new(UnixChannelState {
                socket_type,
                sides: [side0, side1],
            }),
        })
    }

    fn readiness(&self, side: usize) -> LocalReadiness {
        let state = self.state.lock();
        let me = &state.sides[side];
        let peer = &state.sides[1 - side];
        // unix(7)/unix_poll: the receive direction is shut when this side
        // shut it or the peer shut/closed its write side; the send direction
        // is shut when this side shut it or the peer shut/closed its read
        // side. `EPOLLHUP` needs both; a shut send direction is still
        // `EPOLLOUT` because a write returns `EPIPE` immediately.
        let rcv_shut = me.shut_rd || peer.closed || peer.shut_wr;
        let snd_shut = me.shut_wr || peer.closed || peer.shut_rd;
        let mut events = 0_u32;
        if !me.recv_queue.is_empty() || rcv_shut {
            events |= linux_abi::EPOLLIN;
        }
        if rcv_shut {
            events |= linux_abi::EPOLLRDHUP;
        }
        if rcv_shut && snd_shut {
            events |= linux_abi::EPOLLHUP;
        }
        if snd_shut
            || (peer.queued_bytes < peer.max_bytes && peer.recv_queue.len() < UNIX_MAX_QUEUED_MESSAGES)
        {
            events |= linux_abi::EPOLLOUT;
        }
        LocalReadiness {
            events,
            generation: me.generation,
            in_generation: me.in_generation,
            out_generation: me.out_generation,
            pending_fence: false,
        }
    }

    pub(super) fn bytes_available(&self, side: usize) -> usize {
        let state = self.state.lock();
        let me = &state.sides[side];
        if state.socket_type == UnixSocketType::SeqPacket {
            me.recv_queue.front().map_or(0, UnixQueuedMessage::remaining)
        } else {
            me.queued_bytes
        }
    }
}

pub(super) enum EndpointRole {
    Unbound,
    Listening {
        backlog: usize,
        accept_queue: VecDeque<UnixSocketHandle>,
        generation: u64,
        in_generation: u64,
    },
    Connected {
        channel: Arc<UnixChannel>,
        side: usize,
        peer_addr: UnixAddress,
    },
    Dgram {
        recv_queue: VecDeque<UnixQueuedMessage>,
        queued_bytes: usize,
        peer: Option<Weak<UnixSocketEndpoint>>,
        peer_addr: UnixAddress,
        peer_creds: Option<SocketCredentials>,
        shut_rd: bool,
        shut_wr: bool,
        generation: u64,
        in_generation: u64,
        out_generation: u64,
    },
}

pub(super) struct UnixSocketOptions {
    pub(super) so_error: i32,
    pub(super) passcred: bool,
    pub(super) sndbuf: usize,
    pub(super) rcvbuf: usize,
    pub(super) rcvtimeo_us: Option<u64>,
    pub(super) sndtimeo_us: Option<u64>,
    pub(super) keepalive: bool,
    pub(super) reuseaddr: bool,
    pub(super) reuseport: bool,
}

impl UnixSocketOptions {
    const fn new() -> Self {
        Self {
            so_error: 0,
            passcred: false,
            sndbuf: UNIX_DEFAULT_BUF_SIZE,
            rcvbuf: UNIX_DEFAULT_BUF_SIZE,
            rcvtimeo_us: None,
            sndtimeo_us: None,
            keepalive: false,
            reuseaddr: false,
            reuseport: false,
        }
    }
}

pub(super) struct UnixEndpointState {
    pub(super) bound_addr: UnixAddress,
    pub(super) bound_key: Option<UnixNamespaceKey>,
    pub(super) creds: SocketCredentials,
    pub(super) options: UnixSocketOptions,
    // A connecting client can temporarily have a channel before the accept
    // enqueue commits. Only committed channels have stable notification routes.
    pub(super) connection_committed: bool,
    pub(super) role: EndpointRole,
}

pub(super) struct UnixSocketEndpoint {
    pub(super) socket_type: UnixSocketType,
    /// Charge group of the creating Job; fixed for life and billed for data
    /// this socket sends. `None` bills nothing.
    pub(super) charge_group: Option<usize>,
    /// The object's own pages; refunded when the endpoint is freed.
    _object_lease: PageLease,
    pub(super) description: LocalDescription,
    pub(super) state: TrackedSpinLock<UnixEndpointState, { LockClass::LocalFdObject as u8 }>,
}

impl Drop for UnixSocketEndpoint {
    /// Safety net for a socket whose last strong reference vanished without a
    /// final descriptor release. Unregisters from `local_wait`, removes any
    /// namespace binding, and closes a connected channel side so the peer
    /// observes EOF/`EPOLLHUP`. Skips locking if a spin lock is already held;
    /// wakes cannot be published from drop glue, so normal paths must call
    /// [`UnixSocketHandle::release_descriptor_reference_effects`] or
    /// [`UnixSocketHandle::release_descriptor_reference`] first.
    fn drop(&mut self) {
        if self.description.is_closed()
            || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
        {
            return;
        }
        let token = self.description.token();
        local_wait::unregister(token);
        let (bound_key, old_role) = {
            let mut state = self.state.lock();
            (
                state.bound_key.take(),
                core::mem::replace(&mut state.role, EndpointRole::Unbound),
            )
        };
        if let Some(key) = bound_key {
            namespace_remove(&key, token);
        }
        if let EndpointRole::Connected { channel, side, .. } = old_role {
            let messages = {
                let mut ch = channel.state.lock();
                ch.sides[side].closed = true;
                ch.sides[side].queued_bytes = 0;
                let _ = ch.sides[1 - side].bump_both();
                core::mem::take(&mut ch.sides[side].recv_queue)
            };
            drop(messages);
        }
    }
}

impl LocalWaitable for UnixSocketEndpoint {
    fn readiness(&self) -> Option<LocalReadiness> {
        if self.description.is_closed() {
            return None;
        }
        // Clone the channel handle (if connected) and release `self.state`
        // before locking `channel.state` so two `LocalFdObject` locks are never
        // held simultaneously.
        let connected = {
            let state = self.state.lock();
            match &state.role {
                EndpointRole::Connected { channel, side, .. } => Some((channel.clone(), *side)),
                EndpointRole::Listening {
                    accept_queue,
                    generation,
                    in_generation,
                    ..
                } => {
                    let events = if accept_queue.is_empty() {
                        0
                    } else {
                        linux_abi::EPOLLIN
                    };
                    return Some(LocalReadiness {
                        events,
                        generation: *generation,
                        in_generation: *in_generation,
                        out_generation: 1,
                        pending_fence: false,
                    });
                }
                EndpointRole::Unbound => {
                    // Unconnected stream/seqpacket socket: Linux reports EPOLLOUT | EPOLLHUP.
                    return Some(LocalReadiness::uniform(
                        linux_abi::EPOLLOUT | linux_abi::EPOLLHUP,
                        1,
                    ));
                }
                EndpointRole::Dgram {
                    recv_queue,
                    shut_rd,
                    shut_wr,
                    generation,
                    in_generation,
                    out_generation,
                    ..
                } => {
                    let mut events = 0_u32;
                    if !recv_queue.is_empty() || *shut_rd {
                        events |= linux_abi::EPOLLIN;
                    }
                    if !*shut_wr {
                        events |= linux_abi::EPOLLOUT;
                    }
                    if *shut_rd && *shut_wr {
                        events |= linux_abi::EPOLLHUP;
                    }
                    return Some(LocalReadiness {
                        events,
                        generation: *generation,
                        in_generation: *in_generation,
                        out_generation: *out_generation,
                        pending_fence: false,
                    });
                }
            }
        };
        connected.map(|(channel, side)| channel.readiness(side))
    }
}


pub(super) fn new_endpoint(
    socket_type: UnixSocketType,
    token: u64,
    nonblocking: bool,
    creds: SocketCredentials,
    charge_group: Option<usize>,
    bound_addr: UnixAddress,
    role: EndpointRole,
) -> Result<Arc<UnixSocketEndpoint>, UnixSocketError> {
    let object_lease = PageLease::acquire(charge_group, UNIX_SOCKET_OBJECT_PAGES)
        .ok_or(UnixSocketError::TooManyObjects)?;
    Ok(Arc::new(UnixSocketEndpoint {
        socket_type,
        charge_group,
        _object_lease: object_lease,
        description: LocalDescription::new(token, nonblocking),
        state: TrackedSpinLock::new(UnixEndpointState {
            bound_addr,
            bound_key: None,
            creds,
            options: UnixSocketOptions::new(),
            connection_committed: matches!(&role, EndpointRole::Connected { .. }),
            role,
        }),
    }))
}

pub(super) fn dgram_role(peer: Option<Weak<UnixSocketEndpoint>>, peer_creds: Option<SocketCredentials>) -> EndpointRole {
    EndpointRole::Dgram {
        recv_queue: VecDeque::new(),
        queued_bytes: 0,
        peer,
        peer_addr: UnixAddress::Unnamed,
        peer_creds,
        shut_rd: false,
        shut_wr: false,
        generation: 1,
        in_generation: 1,
        out_generation: 1,
    }
}

pub(super) fn register_endpoint(endpoint: &Arc<UnixSocketEndpoint>) -> Result<(), UnixSocketError> {
    let waitable: Arc<dyn LocalWaitable> = endpoint.clone();
    if !local_wait::register(endpoint.description.token(), Arc::downgrade(&waitable)) {
        return Err(UnixSocketError::TooManyObjects);
    }
    Ok(())
}

