//! Launch-private ivshmem-doorbell broker.
//!
//! QEMU's reference server is explicitly not suitable for production.  This
//! broker intentionally implements only launch-local, two-peer fixed-vector
//! topologies. The GUI path uses two vectors (control/offline); the L0-to-RustOS
//! input path uses exactly one producer-to-consumer vector. The socket lives in
//! the launch owner's 0700 directory, accepts only that uid, and never allocates
//! a peer, vector, or shared-memory object from guest input.

use std::fs::{self, File};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

const IVSHMEM_PROTOCOL_VERSION: i64 = 0;
const IVSHMEM_SHARED_MEMORY_MESSAGE: i64 = -1;
const IVSHMEM_GUI_VECTOR_COUNT: usize = 2;
const IVSHMEM_INPUT_VECTOR_COUNT: usize = 1;
const IVSHMEM_PEER_COUNT: usize = 2;
// Give disconnect and shutdown readiness a turn even if accepts stay ready.
const IVSHMEM_ACCEPT_BUDGET: usize = 16;

/// The number of connected peers, published by the broker thread and awaited
/// by launch code. A waiter parks on the condvar and is woken by the broker's
/// publish; the count is read under the same lock the broker publishes under,
/// so a change cannot land between a waiter's check and its sleep.
#[derive(Default)]
struct PeerCount {
    count: Mutex<usize>,
    changed: Condvar,
}

impl PeerCount {
    fn publish(&self, count: usize) {
        *self.count.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = count;
        self.changed.notify_all();
    }

    /// Waits until `accept(count)` holds. `Err` carries the last count seen
    /// when `timeout` elapsed first.
    fn wait_until(
        &self,
        timeout: Duration,
        accept: impl Fn(usize) -> bool,
    ) -> std::result::Result<(), usize> {
        let guard = self.count.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, timeout, |count| !accept(*count))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accept(*guard) { Ok(()) } else { Err(*guard) }
    }
}

#[repr(align(8))]
struct AncillaryBuffer([u8; 32]);

/// Owns the private server for one fixed, launch-local two-peer topology.
pub struct IvshmemDoorbellServer {
    socket_path: PathBuf,
    /// Writing it wakes the broker thread out of its `poll` so it returns.
    shutdown: OwnedFd,
    peer_count: Arc<PeerCount>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl IvshmemDoorbellServer {
    /// Start the strict two-peer, two-vector GUI topology.
    pub fn start(socket_path: &Path, shared_memory: &File) -> Result<Self> {
        Self::start_with_vector_count(socket_path, shared_memory, IVSHMEM_GUI_VECTOR_COUNT)
    }

    /// Start the strict two-peer input topology. Peer 0 is RustOS. Peer 1 is
    /// the L0 producer and receives only peer 0's one fixed eventfd; it cannot
    /// select a peer or vector at runtime.
    pub fn start_input(socket_path: &Path, shared_memory: &File) -> Result<Self> {
        Self::start_single_vector(socket_path, shared_memory)
    }

    /// Start a strict two-peer, one-vector topology. This is shared by the
    /// fixed input producer and address-free block request/completion rings;
    /// the caller still owns peer ordering and the backing-file contract.
    pub fn start_single_vector(socket_path: &Path, shared_memory: &File) -> Result<Self> {
        Self::start_with_vector_count(socket_path, shared_memory, IVSHMEM_INPUT_VECTOR_COUNT)
    }

    fn start_with_vector_count(
        socket_path: &Path,
        shared_memory: &File,
        vector_count: usize,
    ) -> Result<Self> {
        if vector_count == 0 || vector_count > IVSHMEM_GUI_VECTOR_COUNT {
            bail!("invalid fixed ivshmem vector count {vector_count}");
        }
        validate_launch_socket_path(socket_path)?;
        validate_shared_memory(shared_memory)?;
        let _ = fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)
            .with_context(|| format!("bind ivshmem doorbell {}", socket_path.display()))?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!("restrict ivshmem doorbell socket {}", socket_path.display())
        })?;
        listener
            .set_nonblocking(true)
            .context("make ivshmem doorbell listener nonblocking")?;
        let shared_memory = shared_memory
            .try_clone()
            .context("duplicate ivshmem shared-memory backing file")?;
        let shutdown = create_eventfd()?;
        let shutdown_rx = shutdown
            .try_clone()
            .context("duplicate ivshmem shutdown eventfd")?;
        let peer_count = Arc::new(PeerCount::default());
        let worker_peer_count = Arc::clone(&peer_count);
        let socket_path = socket_path.to_path_buf();
        let worker = thread::Builder::new()
            .name("rustos-ivshmem-doorbell".into())
            .spawn(move || {
                serve(
                    listener,
                    shared_memory,
                    shutdown_rx,
                    worker_peer_count,
                    vector_count,
                )
            })
            .context("start ivshmem doorbell broker")?;
        Ok(Self {
            socket_path,
            shutdown,
            peer_count,
            worker: Some(worker),
        })
    }

    /// Pin RustOS as peer 0 before the GUI DVM may connect. QEMU's ivshmem
    /// server protocol carries no client identity, so launch order must be
    /// made observable rather than inferred from scheduler timing.
    pub fn wait_for_peer_count(&self, expected: usize, timeout: Duration) -> Result<()> {
        self.peer_count
            .wait_until(timeout, |count| count >= expected)
            .map_err(|_| {
                anyhow!(
                    "ivshmem peer {} did not connect within {:?}; refusing GUI-DVM launch",
                    expected,
                    timeout
                )
            })
    }

    /// Wait until disconnect processing and any replacement handshake reach
    /// one exact fixed-peer population. Recovery callers use this before
    /// assigning a vacant identity; an `>=` check could admit a stale count
    /// while the broker is still reaping the predecessor socket.
    pub fn wait_for_exact_peer_count(&self, expected: usize, timeout: Duration) -> Result<()> {
        self.peer_count
            .wait_until(timeout, |count| count == expected)
            .map_err(|observed| {
                anyhow!(
                    "ivshmem exact peer population remained {observed}, expected {expected}, \
                     after {:?}",
                    timeout
                )
            })
    }
}

impl Drop for IvshmemDoorbellServer {
    fn drop(&mut self) {
        let one = 1_u64.to_ne_bytes();
        loop {
            // SAFETY: `shutdown` is a live eventfd and `one` is 8 readable bytes.
            let written = unsafe { libc::write(self.shutdown.as_raw_fd(), one.as_ptr().cast(), one.len()) };
            // An interrupted write leaves the broker asleep; retry it. An
            // already saturated eventfd is already readable by the broker.
            if written >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

struct Peer {
    id: i64,
    stream: Option<UnixStream>,
    receive_events: Vec<OwnedFd>,
    /// The surviving peer has been told about this slot's eventfds. A
    /// handshake that failed before announcing leaves the slot allocated but
    /// unannounced, so the next connection must still announce it.
    announced: bool,
}

fn serve(
    listener: UnixListener,
    shared_memory: File,
    shutdown: OwnedFd,
    peer_count: Arc<PeerCount>,
    vector_count: usize,
) -> Result<()> {
    // LIFECYCLE: slots are fixed peer identities, not connection order.
    // Eventfds remain leased to a logical slot across QEMU replacement; shared
    // generation protocols perform revoke/rebind, while socket lifetime only
    // changes liveness and never reallocates an identity.
    let mut peers = (0..IVSHMEM_PEER_COUNT)
        .map(|_| None)
        .collect::<Vec<Option<Peer>>>();
    loop {
        // The broker has exactly three event sources: a new connection, a
        // connected peer hanging up (or sending), and shutdown. It parks in
        // `poll` on all of them with no timeout; none of them is a timer.
        let mut fds = Vec::with_capacity(2 + IVSHMEM_PEER_COUNT);
        fds.push(poll_entry(shutdown.as_raw_fd()));
        fds.push(poll_entry(listener.as_raw_fd()));
        let peer_slots = peers
            .iter()
            .enumerate()
            .filter_map(|(index, peer)| {
                peer.as_ref()
                    .and_then(|peer| peer.stream.as_ref())
                    .map(|stream| (index, stream.as_raw_fd()))
            })
            .collect::<Vec<_>>();
        fds.extend(peer_slots.iter().map(|(_, fd)| poll_entry(*fd)));
        loop {
            // SAFETY: `fds` is a live, correctly sized array of pollfd entries.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if ready >= 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error).context("poll ivshmem doorbell sources");
            }
        }
        if fds[0].revents != 0 {
            return Ok(());
        }
        reap_disconnected_peers(&mut peers, &peer_count)?;
        accept_ready_peers(
            &listener,
            &shared_memory,
            &mut peers,
            &peer_count,
            vector_count,
        )?;
    }
}

fn poll_entry(fd: RawFd) -> libc::pollfd {
    libc::pollfd { fd, events: libc::POLLIN, revents: 0 }
}

fn accept_ready_peers(
    listener: &UnixListener,
    shared_memory: &File,
    peers: &mut [Option<Peer>],
    peer_count: &PeerCount,
    vector_count: usize,
) -> Result<()> {
    for _ in 0..IVSHMEM_ACCEPT_BUDGET {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(id_index) = peers.iter().position(|peer| {
                    peer.as_ref()
                        .is_none_or(|peer| peer.stream.as_ref().is_none())
                }) else {
                    drop(stream);
                    continue;
                };
                // A client that dies or misbehaves during its own handshake
                // must cost only that connection. Propagating the error would
                // terminate the broker thread and make every later QEMU
                // replacement (and its doorbell rebind) impossible.
                if admit_peer(stream, id_index, shared_memory, peers, vector_count).is_err() {
                    if let Some(peer) = peers[id_index].as_mut() {
                        peer.stream = None;
                    }
                }
                peer_count.publish(
                    peers
                        .iter()
                        .flatten()
                        .filter(|peer| peer.stream.is_some())
                        .count(),
                );
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            // The pending connection vanished or the call was interrupted
            // before accept returned it; neither is a broker failure.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error).context("accept ivshmem doorbell client"),
        }
    }
    Ok(())
}

fn admit_peer(
    stream: UnixStream,
    id_index: usize,
    shared_memory: &File,
    peers: &mut [Option<Peer>],
    vector_count: usize,
) -> Result<()> {
    if !peer_is_launch_owner(&stream)? {
        return Ok(());
    }
    stream
        .set_nonblocking(true)
        .context("make ivshmem client socket nonblocking")?;
    let id = i64::try_from(id_index).context("two peers fit ivshmem ID")?;
    let replacing = peers[id_index].is_some();
    if !replacing {
        peers[id_index] = Some(Peer {
            id,
            stream: None,
            announced: false,
            receive_events: (0..vector_count)
                .map(|_| create_eventfd())
                .collect::<Result<Vec<_>>>()?,
        });
    }
    send_i64_with_fd(stream.as_raw_fd(), IVSHMEM_PROTOCOL_VERSION, None)?;
    send_i64_with_fd(stream.as_raw_fd(), id, None)?;
    send_i64_with_fd(
        stream.as_raw_fd(),
        IVSHMEM_SHARED_MEMORY_MESSAGE,
        Some(shared_memory.as_raw_fd()),
    )?;
    for existing in peers
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != id_index)
        .filter_map(|(_, peer)| peer.as_ref())
    {
        for receive_event in &existing.receive_events {
            send_i64_with_fd(
                stream.as_raw_fd(),
                existing.id,
                Some(receive_event.as_raw_fd()),
            )?;
        }
    }
    let receive_events = &peers[id_index]
        .as_ref()
        .context("fixed ivshmem peer slot initialized")?
        .receive_events;
    for receive_event in receive_events {
        send_i64_with_fd(stream.as_raw_fd(), id, Some(receive_event.as_raw_fd()))?;
    }

    if !peers[id_index].as_ref().is_some_and(|peer| peer.announced) {
        for existing in peers
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != id_index)
            .filter_map(|(_, peer)| peer.as_ref())
            .filter_map(|peer| peer.stream.as_ref())
        {
            for receive_event in receive_events {
                // The surviving peer's socket failing is its own liveness
                // problem (reaped next pass), not this client's handshake.
                let _ = send_i64_with_fd(existing.as_raw_fd(), id, Some(receive_event.as_raw_fd()));
            }
        }
    }
    let slot = peers[id_index]
        .as_mut()
        .context("fixed ivshmem peer slot initialized")?;
    slot.announced = true;
    slot.stream = Some(stream);
    Ok(())
}

fn reap_disconnected_peers(peers: &mut [Option<Peer>], peer_count: &PeerCount) -> Result<()> {
    let mut disconnected = [false; IVSHMEM_PEER_COUNT];
    for index in 0..peers.len() {
        let Some(peer) = peers[index].as_ref() else {
            continue;
        };
        let Some(stream) = peer.stream.as_ref() else {
            continue;
        };
        let fd = stream.as_raw_fd();
        let mut byte = [0_u8; 1];
        let result = unsafe {
            libc::recv(
                fd,
                byte.as_mut_ptr().cast::<libc::c_void>(),
                byte.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        let is_disconnected = if result == 0 {
            true
        } else if result < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                false
            } else if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) {
                true
            } else {
                // Any other socket failure leaves the lifecycle channel
                // unusable; treat the peer as gone instead of killing the
                // broker for the surviving peer.
                true
            }
        } else {
            // The protocol has no client-to-broker message. Discard whatever a
            // peer sent so a readable socket cannot keep `poll` returning.
            let mut discard = [0_u8; 64];
            // SAFETY: `discard` is writable for its length; the call never
            // blocks (MSG_DONTWAIT).
            let _ = unsafe {
                libc::recv(
                    fd,
                    discard.as_mut_ptr().cast::<libc::c_void>(),
                    discard.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            false
        };
        if !is_disconnected {
            continue;
        }
        disconnected[index] = true;
    }

    // The eventfd set is the fixed logical-peer lease, not the lifetime of one
    // QEMU process. Retain it across a bounded reconnect so the surviving QEMU
    // never processes a disconnect/connect churn for the same ID; the shared
    // RustOS transport epoch remains the authoritative offline/rebind signal.
    for (index, is_disconnected) in disconnected.into_iter().enumerate() {
        if is_disconnected {
            peers[index]
                .as_mut()
                .expect("observed ivshmem peer slot remains populated")
                .stream = None;
        }
    }
    peer_count.publish(
        peers
            .iter()
            .flatten()
            .filter(|peer| peer.stream.is_some())
            .count(),
    );
    Ok(())
}

fn create_eventfd() -> Result<OwnedFd> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("create ivshmem eventfd");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn peer_is_launch_owner(stream: &UnixStream) -> Result<bool> {
    let mut credentials = MaybeUninit::<libc::ucred>::zeroed();
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast::<libc::c_void>(),
            &mut length,
        )
    };
    if result != 0 || length as usize != size_of::<libc::ucred>() {
        return Err(io::Error::last_os_error()).context("read ivshmem peer credentials");
    }
    Ok(unsafe { credentials.assume_init().uid } == unsafe { libc::geteuid() })
}

fn send_i64_with_fd(fd: RawFd, value: i64, attached_fd: Option<RawFd>) -> Result<()> {
    let bytes = value.to_le_bytes();
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: bytes.len(),
    };
    let mut message = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    let mut control = AncillaryBuffer([0_u8; 32]);
    if let Some(attached_fd) = attached_fd {
        let needed = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as _) as usize };
        if needed > control.0.len() {
            bail!("platform SCM_RIGHTS control record exceeds fixed broker bound");
        }
        message.msg_control = control.0.as_mut_ptr().cast::<libc::c_void>();
        message.msg_controllen = needed;
        let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
        if header.is_null() {
            bail!("failed to initialize SCM_RIGHTS control header");
        }
        unsafe {
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<RawFd>(), attached_fd);
        }
    }
    let written = unsafe { libc::sendmsg(fd, &message, libc::MSG_NOSIGNAL) };
    if written != bytes.len() as isize {
        return Err(io::Error::last_os_error()).context("send fixed ivshmem server record");
    }
    Ok(())
}

/// L0-side peer for the fixed one-vector input topology. It owns neither the
/// backing memory descriptor nor an ivshmem peer identifier: it may only write
/// the eventfd which the broker bound to RustOS peer 0 before this connection.
pub struct IvshmemInputProducer {
    stream: UnixStream,
    rustos_event: OwnedFd,
    receive_event: OwnedFd,
}

impl IvshmemInputProducer {
    /// Attach only after RustOS has claimed peer 0. The exact five-record
    /// ivshmem handshake is validated here so a generic client cannot turn the
    /// broker into a peer/vector selection interface.
    pub fn connect(socket_path: &Path, timeout: Duration) -> Result<Self> {
        let started = Instant::now();
        let stream = loop {
            match UnixStream::connect(socket_path) {
                Ok(stream) => break stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::AddrNotAvailable
                    ) && started.elapsed() < timeout =>
                {
                    // timing(backoff): the launch owner has not bound the socket yet and
                    // the filesystem offers no bind notification; retry every 10 ms
                    // until the caller's connect deadline.
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("connect L0 input ivshmem peer {}", socket_path.display())
                    });
                }
            }
        };
        stream
            .set_read_timeout(Some(timeout))
            .context("set L0 input ivshmem handshake deadline")?;

        let (version, version_fd) = recv_i64_with_fd(stream.as_raw_fd())?;
        if version != IVSHMEM_PROTOCOL_VERSION || version_fd.is_some() {
            bail!("input ivshmem broker rejected protocol version");
        }
        let (self_id, self_id_fd) = recv_i64_with_fd(stream.as_raw_fd())?;
        if self_id != 1 || self_id_fd.is_some() {
            bail!("input ivshmem producer was not pinned as peer 1");
        }
        let (shared_message, shared_memory) = recv_i64_with_fd(stream.as_raw_fd())?;
        if shared_message != IVSHMEM_SHARED_MEMORY_MESSAGE || shared_memory.is_none() {
            bail!("input ivshmem broker omitted the launch-owned backing descriptor");
        }
        // L0 maps the same owner-private file independently. Retaining the
        // descriptor is unnecessary; accepting it here only verifies that the
        // producer joined the exact broker instance used by RustOS.
        drop(shared_memory);
        let (rustos_id, rustos_event) = recv_i64_with_fd(stream.as_raw_fd())?;
        if rustos_id != 0 || rustos_event.is_none() {
            bail!("input ivshmem broker did not bind the fixed RustOS eventfd");
        }
        let (own_id, own_event) = recv_i64_with_fd(stream.as_raw_fd())?;
        if own_id != 1 || own_event.is_none() {
            bail!("input ivshmem broker did not complete the fixed peer handshake");
        }
        let producer = Self {
            stream,
            rustos_event: rustos_event.expect("checked eventfd"),
            receive_event: own_event.expect("checked eventfd"),
        };
        // The broker retains eventfds across connections. A stale edge from a
        // previous producer is not proof that the current QEMU knows peer 1.
        producer.drain_reverse_event()?;
        Ok(producer)
    }

    fn drain_reverse_event(&self) -> Result<()> {
        loop {
            let mut value = 0_u64;
            // SAFETY: the broker eventfd is nonblocking and value is writable.
            let n = unsafe { libc::read(self.receive_event.as_raw_fd(), (&mut value as *mut u64).cast(), size_of::<u64>()) };
            if n == size_of::<u64>() as isize { return Ok(()); }
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted { continue; }
                if error.kind() == io::ErrorKind::WouldBlock { return Ok(()); }
                return Err(error).context("drain stale input reverse doorbell");
            }
            bail!("short input reverse doorbell read");
        }
    }

    /// Wait for peer 0 to ring this peer's fixed receive vector. A wake is a
    /// hint: callers must revalidate the shared generation and state. The
    /// deadline bounds failure even if the peer cannot deliver a doorbell.
    pub fn wait_for_rustos(&self, deadline: Instant) -> Result<bool> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            let millis = remaining.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
            let mut fds = [poll_entry(self.receive_event.as_raw_fd()), poll_entry(self.stream.as_raw_fd())];
            // SAFETY: both descriptors and the pollfd array remain live for the call.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted { continue; }
                return Err(error).context("poll input reverse doorbell");
            }
            if fds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                bail!("input ivshmem broker disconnected");
            }
            if fds[1].revents & libc::POLLIN != 0 {
                bail!("unexpected input ivshmem broker message");
            }
            if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!("input reverse doorbell became unusable");
            }
            if fds[0].revents & libc::POLLIN != 0 {
                let mut value = 0_u64;
                // SAFETY: eventfd reads exactly one writable u64.
                let read = unsafe { libc::read(self.receive_event.as_raw_fd(), (&mut value as *mut u64).cast(), size_of::<u64>()) };
                if read == size_of::<u64>() as isize { return Ok(true); }
                if read < 0 {
                    let error = io::Error::last_os_error();
                    if matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) { continue; }
                    return Err(error).context("read input reverse doorbell");
                }
                bail!("short input reverse doorbell read");
            }
        }
    }

    /// Notify the one RustOS receive vector after the producer has committed
    /// a bounded ring record with release ordering.
    pub fn notify_rustos(&self) -> Result<()> {
        let value = 1_u64.to_ne_bytes();
        loop {
            let written = unsafe {
                libc::write(
                    self.rustos_event.as_raw_fd(),
                    value.as_ptr().cast::<libc::c_void>(),
                    value.len(),
                )
            };
            if written == value.len() as isize {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                // A nonblocking eventfd only refuses at counter saturation,
                // which means a wake is already pending for the consumer.
                io::ErrorKind::WouldBlock => return Ok(()),
                _ => return Err(error).context("ring fixed RustOS input eventfd"),
            }
        }
    }
}

fn recv_i64_with_fd(fd: RawFd) -> Result<(i64, Option<OwnedFd>)> {
    let mut bytes = [0_u8; size_of::<i64>()];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: bytes.len(),
    };
    let mut control = AncillaryBuffer([0_u8; 32]);
    let mut message = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.0.as_mut_ptr().cast::<libc::c_void>(),
        msg_controllen: control.0.len(),
        msg_flags: 0,
    };
    let received = loop {
        let received = unsafe { libc::recvmsg(fd, &mut message, libc::MSG_CMSG_CLOEXEC) };
        if received >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break received;
        }
        message.msg_flags = 0;
        message.msg_controllen = control.0.len();
    };
    if received < 0 {
        return Err(io::Error::last_os_error()).context("receive fixed ivshmem broker record");
    }
    // Take ownership of every received descriptor before judging the message:
    // the kernel has already installed them, so any early return below must
    // close them rather than leak them.
    let mut descriptors: Vec<OwnedFd> = Vec::new();
    let mut malformed = false;
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        let is_fd = unsafe {
            (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS
        };
        if is_fd {
            let data_bytes = unsafe { (*header).cmsg_len as usize }
                .saturating_sub(unsafe { libc::CMSG_LEN(0) as usize });
            let count = data_bytes / size_of::<RawFd>();
            let data = unsafe { libc::CMSG_DATA(header) };
            for index in 0..count {
                let raw_fd = unsafe {
                    std::ptr::read_unaligned(data.add(index * size_of::<RawFd>()).cast::<RawFd>())
                };
                if raw_fd < 0 {
                    malformed = true;
                } else {
                    descriptors.push(unsafe { OwnedFd::from_raw_fd(raw_fd) });
                }
            }
            if data_bytes != size_of::<RawFd>() {
                malformed = true;
            }
        }
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        bail!("ivshmem broker control message was truncated");
    }
    if received as usize != bytes.len() {
        bail!(
            "ivshmem broker record was {received} bytes, expected {}",
            bytes.len()
        );
    }
    if malformed || descriptors.len() > 1 {
        bail!("invalid fixed ivshmem SCM_RIGHTS record");
    }
    let attached = descriptors.pop();
    Ok((i64::from_le_bytes(bytes), attached))
}

fn validate_launch_socket_path(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("ivshmem socket path has no parent"))?;
    let metadata = fs::metadata(parent)
        .with_context(|| format!("stat ivshmem socket parent {}", parent.display()))?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        bail!(
            "ivshmem socket parent {} must be current-user owned and mode 0700 or stricter",
            parent.display()
        );
    }
    if path.exists() {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("lstat ivshmem socket {}", path.display()))?;
        if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
            bail!(
                "refusing to replace unsafe ivshmem socket {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn validate_shared_memory(file: &File) -> Result<()> {
    let metadata = file
        .metadata()
        .context("stat ivshmem shared-memory backing")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        bail!("ivshmem backing must be a current-user-owned 0600 regular file");
    }
    if metadata.len() == 0 {
        bail!("ivshmem backing must be nonempty");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use super::{IvshmemDoorbellServer, IvshmemInputProducer, recv_i64_with_fd, validate_launch_socket_path};

    fn peer_id(stream: &mut UnixStream) -> i64 {
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut header = [0_u8; 16];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(i64::from_le_bytes(header[..8].try_into().unwrap()), 0);
        i64::from_le_bytes(header[8..].try_into().unwrap())
    }

    #[test]
    fn rejects_a_nonprivate_socket_parent() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_launch_socket_path(&directory.path().join("doorbell.sock")).is_err());
    }

    #[test]
    fn starts_only_with_private_backing() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let backing_path = directory.path().join("display.bin");
        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&backing_path)
            .unwrap();
        backing.set_len(4096).unwrap();
        let socket = directory.path().join("doorbell.sock");
        let server = IvshmemDoorbellServer::start(&socket, &backing).unwrap();
        assert!(socket.exists());
        drop(server);
        assert!(!socket.exists());
    }

    #[test]
    fn waits_until_the_first_pinned_peer_has_connected() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let backing_path = directory.path().join("display.bin");
        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&backing_path)
            .unwrap();
        backing.set_len(4096).unwrap();
        let socket = directory.path().join("doorbell.sock");
        let server = IvshmemDoorbellServer::start(&socket, &backing).unwrap();
        assert!(
            server
                .wait_for_peer_count(1, Duration::from_millis(20))
                .is_err()
        );
        let _peer = UnixStream::connect(&socket).unwrap();
        server
            .wait_for_peer_count(1, Duration::from_secs(1))
            .unwrap();
    }

    #[test]
    fn input_broker_announces_the_reverse_eventfd_to_peer_zero() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.path().join("input.bin"))
            .unwrap();
        backing.set_len(4096).unwrap();
        let socket = directory.path().join("doorbell.sock");
        let _server = IvshmemDoorbellServer::start_input(&socket, &backing).unwrap();
        let rustos = UnixStream::connect(&socket).unwrap();
        rustos.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        for (expected, has_fd) in [(0, false), (0, false), (-1, true), (0, true)] {
            let (value, fd) = recv_i64_with_fd(rustos.as_raw_fd()).unwrap();
            assert_eq!((value, fd.is_some()), (expected, has_fd));
        }
        let host = UnixStream::connect(&socket).unwrap();
        host.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut host_event = None;
        for (expected, has_fd) in [(0, false), (1, false), (-1, true), (0, true), (1, true)] {
            let (value, fd) = recv_i64_with_fd(host.as_raw_fd()).unwrap();
            assert_eq!((value, fd.is_some()), (expected, has_fd));
            if value == 1 && has_fd {
                host_event = fd;
            }
        }
        let (peer, reverse_event) = recv_i64_with_fd(rustos.as_raw_fd()).unwrap();
        assert_eq!(peer, 1);
        let reverse_event = reverse_event.unwrap();
        let host_event = host_event.unwrap();
        let one = 1_u64.to_ne_bytes();
        // This models the broker's eventfd edge, not QEMU's MMIO delivery.
        assert_eq!(unsafe { libc::write(reverse_event.as_raw_fd(), one.as_ptr().cast(), one.len()) }, 8);
        let mut received = [0_u8; 8];
        assert_eq!(unsafe { libc::read(host_event.as_raw_fd(), received.as_mut_ptr().cast(), received.len()) }, 8);
        assert_eq!(u64::from_ne_bytes(received), 1);
    }

    #[test]
    fn input_producer_waits_on_its_reverse_eventfd() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let backing = OpenOptions::new().read(true).write(true).create_new(true)
            .mode(0o600).open(directory.path().join("input.bin")).unwrap();
        backing.set_len(4096).unwrap();
        let socket = directory.path().join("doorbell.sock");
        let server = IvshmemDoorbellServer::start_input(&socket, &backing).unwrap();
        let rustos = UnixStream::connect(&socket).unwrap();
        rustos.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        for _ in 0..4 { recv_i64_with_fd(rustos.as_raw_fd()).unwrap(); }
        let producer = IvshmemInputProducer::connect(&socket, Duration::from_secs(1)).unwrap();
        let (peer, event) = recv_i64_with_fd(rustos.as_raw_fd()).unwrap();
        assert_eq!(peer, 1);
        assert!(!producer.wait_for_rustos(Instant::now() + Duration::from_millis(10)).unwrap());
        let value = 1_u64.to_ne_bytes();
        assert_eq!(unsafe { libc::write(event.unwrap().as_raw_fd(), value.as_ptr().cast(), value.len()) }, 8);
        assert!(producer.wait_for_rustos(Instant::now() + Duration::from_secs(1)).unwrap());
        drop(server);
        assert!(producer.wait_for_rustos(Instant::now() + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn input_arm_retries_until_reverse_peer_is_proven() {
        use std::io::Write;
        use crate::{DvmInputRingHeader, InputRingSink, RustosInputSink};
        use driver_domain_protocol::{DVM_INPUT_RING_APERTURE_BYTES, DVM_INPUT_RING_FLAG_RUSTOS_READY, DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY};

        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.path().join("input.bin");
        let mut backing = OpenOptions::new().read(true).write(true).create_new(true)
            .mode(0o600).open(&path).unwrap();
        backing.set_len(DVM_INPUT_RING_APERTURE_BYTES).unwrap();
        let mut header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, 9);
        header.flags |= DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
        header.producer = u64::from(driver_domain_protocol::DVM_INPUT_RING_SLOT_COUNT)
            - u64::from(driver_domain_protocol::LINUX_EVDEV_KEY_MAX) - 2;
        backing.write_all(&header.encode()).unwrap();
        let socket = directory.path().join("doorbell.sock");
        let _server = IvshmemDoorbellServer::start_input(&socket, &backing).unwrap();
        let rustos = UnixStream::connect(&socket).unwrap();
        rustos.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut rustos_event = None;
        for _ in 0..4 {
            let (id, fd) = recv_i64_with_fd(rustos.as_raw_fd()).unwrap();
            if id == 0 && fd.is_some() { rustos_event = fd; }
        }
        let mut sink = InputRingSink::connect(&socket, &path, Duration::from_secs(1)).unwrap();
        let (_, reverse) = recv_i64_with_fd(rustos.as_raw_fd()).unwrap();
        let reverse = reverse.unwrap();
        let worker = std::thread::spawn(move || {
            // Simulate QEMU learning the peer only after several dropped probes.
            std::thread::sleep(Duration::from_millis(35));
            let mut count = 0_u64;
            assert_eq!(unsafe { libc::read(rustos_event.unwrap().as_raw_fd(), (&mut count as *mut u64).cast(), 8) }, 8);
            assert!(count >= 2, "startup must retry unacknowledged probes");
            let one = 1_u64;
            assert_eq!(unsafe { libc::write(reverse.as_raw_fd(), (&one as *const u64).cast(), 8) }, 8);
            reverse
        });
        sink.wait_for_receiver_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        let reverse = worker.join().unwrap();
        let mapped = sink.mapped as usize;
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            // SAFETY: the sink stays alive until join; this is the consumer's
            // aligned atomic word in the shared mapping.
            crate::store_shared_u64(mapped as *mut u8, crate::DVM_INPUT_RING_CONSUMER_OFFSET, 1);
            let one = 1_u64;
            assert_eq!(unsafe { libc::write(reverse.as_raw_fd(), (&one as *const u64).cast(), 8) }, 8);
        });
        sink.send_input_frame(&crate::RustosInputFrame::session_start(1).unwrap()).unwrap();
        worker.join().unwrap();

        // The mapping is still live; an observer can read without draining.
        use crate::{DVM_HOST_SESSION_OBSERVATION_OFFSET, DvmHostSessionObservation};
        let observed = |sink: &InputRingSink| DvmHostSessionObservation::decode(
            crate::load_shared_u64(sink.mapped, DVM_HOST_SESSION_OBSERVATION_OFFSET)
        );
        assert_eq!(observed(&sink), Some(DvmHostSessionObservation::Active(1)));
        let producer = sink.producer_cursor;
        assert!(!sink.close_host_session_observation(2));
        assert_eq!(observed(&sink), Some(DvmHostSessionObservation::Active(1)));
        assert!(sink.close_host_session_observation(1));
        assert_eq!(observed(&sink), Some(DvmHostSessionObservation::Closed(1)));
        assert_eq!(sink.producer_cursor, producer); // no input consume or enqueue needed
        assert!(sink.send_input_frame(&crate::RustosInputFrame::session_start(1).unwrap()).is_err());
    }

    #[test]
    fn reconnect_reclaims_the_vacant_fixed_peer_identity() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let backing_path = directory.path().join("display.bin");
        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&backing_path)
            .unwrap();
        backing.set_len(4096).unwrap();
        let socket = directory.path().join("doorbell.sock");
        let server = IvshmemDoorbellServer::start(&socket, &backing).unwrap();

        let mut first = UnixStream::connect(&socket).unwrap();
        assert_eq!(peer_id(&mut first), 0);
        let mut second = UnixStream::connect(&socket).unwrap();
        assert_eq!(peer_id(&mut second), 1);
        server
            .wait_for_peer_count(2, Duration::from_secs(1))
            .unwrap();

        drop(first);
        let deadline = Instant::now() + Duration::from_secs(1);
        server
            .wait_for_exact_peer_count(1, deadline - Instant::now())
            .expect("peer disconnect was not reaped");

        let mut replacement = UnixStream::connect(&socket).unwrap();
        assert_eq!(peer_id(&mut replacement), 0);
        server
            .wait_for_peer_count(2, Duration::from_secs(1))
            .unwrap();
        drop(second);
        drop(replacement);
    }
}
