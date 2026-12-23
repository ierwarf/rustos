//! Runtime-control socket admission and bounded command dispatch.
//!
//! - **Owner:** `runtimed` owns desktop/session control policy.
//! - **Boundary:** Local socket peers, frame lengths, command payloads, and
//!   claimed process identities are untrusted.
//! - **Lifecycle:** Accept, obtain kernel peer credentials, authorize live
//!   role, parse exact frame, dispatch, reply, and close/revoke on process exit.
//! - **Concurrency:** Connection work is bounded; no global runtime-state lock
//!   is held across blocking I/O or process-control IPC. `accept4` and
//!   `SO_PEERCRED` run on a dedicated acceptor thread and reach the broker
//!   through a bounded queue. AF_UNIX data I/O is kernel-local in the current
//!   implementation. Admitted-client nonblocking reads and reply writes remain
//!   on the broker; they are not netd service RPCs.
//! - **Failure:** Partial/malformed frame, unauthorized peer, timeout, queue
//!   pressure, command failure, and owner exit close without state confusion.
//! - **Forbidden:** No path/name authorization, unbounded allocation, implicit
//!   admin, ambiguous framing, or stale uiserver role.
//! - **Evidence:** `runtime-control-ingress`.
use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::runtime_transactions::{Outcome, TransactionKey};
use runtime_control::protocol::{MAX_RUNTIME_TRANSACTION_WATCHERS, MAX_TRANSACTION_LIFETIME_NS, REQUEST_FLAG_QUERY};
use runtime_control::RuntimeRunningProgram;
use rustos_user_abi::syscall::IPC_SERVICE_UISERVER;

use super::classes::SOCKET_REQUEST_BUDGET;
use super::turn::{drain_budgeted, Served};
#[cfg(test)]
use super::{running_programs_digest, MAX_RUNTIME_PROGRAMS};
use super::{
    boot_line, op_carries_program_payload, LAUNCH_TARGET_NEW_SESSION,
    MAX_LAUNCH_RETRY_BACKOFF, MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK, MAX_RUNTIME_WATCHERS, OP_NOTIFY_READY,
    OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, OP_SNAPSHOT_RUNNING_PROGRAMS,
    OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF,
    RUNTIME_WATCH_MAX_WAIT_MS, SERVICE_REQUEST_TIMEOUT, STORAGE_NOT_READY_RETRY_BACKOFF,
    UI_SERVER_EXEC_PATH,
};
use super::{BrokerState, LaunchEntry, RuntimeRequest, RuntimeResponse};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RuntimePeerCredentials {
    pub(super) pid: i32,
}

/// A connection with its request frame, as the ingress thread builds it and the
/// broker loop consumes it. `permit` is the class slot the request occupies
/// while it waits for and is served by the broker; dropping the client frees it.
pub(super) struct PendingRuntimeClient {
    pub(super) stream: UnixStream,
    pub(super) peer: RuntimePeerCredentials,
    pub(super) request: RuntimeRequest,
    pub(super) bytes_read: usize,
    pub(super) deadline: Instant,
    pub(super) permit: Option<rustos_svc_runtime::admission::Permit<'static>>,
}

/// A watch whose reply is deliberately owed rather than sent.
///
/// The caller asked to be told when the running set stops matching
/// `known_digest`. Until that happens there is nothing truthful to say, so the
/// connection is retained and answered later - the reply capability is the open
/// socket. `deadline` is the point at which the server re-arms the caller
/// instead of continuing to hold it, which is what keeps a held socket
/// distinguishable from a hung server.
struct RuntimeWatchClient {
    stream: UnixStream,
    known_digest: u64,
    deadline: Instant,
}

struct TransactionWatch {
    stream: UnixStream,
    key: TransactionKey,
    op: u16,
    deadline: Instant,
}

const MAX_QUEUED_RPC_LAUNCHES: usize = 16;

/// Broker-owned launch awaiting the local launch worker slot or a runtime
/// dependency. No image has been started. The original transaction and peer
/// remain the authority.
///
/// `runtime_deps` is the catalog's dependency list at admission. The entry is
/// runnable only while every dependency is running or has launched once; that
/// predicate is re-read on each broker turn, and a dependency only changes in
/// a turn the launch worker's finish (or the reaper) already produced, so no
/// timer re-asks for it. A dependency that never appears ends at `deadline`.
struct QueuedRpcLaunch {
    request: RuntimeRequest,
    peer: RuntimePeerCredentials,
    key: TransactionKey,
    deadline: Instant,
    package_id: String,
    desktop_file_id: String,
    runtime_deps: Vec<String>,
}

impl QueuedRpcLaunch {
    fn runnable(&self, running: &std::collections::BTreeSet<String>, state: &BrokerState) -> bool {
        !state.launches.conflicts(&self.package_id, &self.desktop_file_id)
            && super::catalog::runtime_deps_satisfied(&self.runtime_deps, running, &state.launched_once)
    }
}

pub(super) struct RuntimeConnections {
    watchers: VecDeque<RuntimeWatchClient>,
    transactions: VecDeque<TransactionWatch>,
    launch_queue: VecDeque<QueuedRpcLaunch>,
    /// Complete requests handed over by the ingress thread. The broker never
    /// accepts, never reads a partial frame and never waits on a client: a
    /// request appears here only when it is whole, already authenticated at
    /// the kernel level (peer credentials) and already holding its class slot.
    ready: Receiver<PendingRuntimeClient>,
    ingress_stop_reported: bool,
}

impl RuntimeConnections {
    /// Move the listener onto the ingress thread and return the broker's side
    /// of the hand-over. Per-class limits bound the queue, so a flood is
    /// refused with `EBUSY` before it reaches this loop.
    pub(super) fn with_ingress(listener: UnixListener) -> Result<Self, i32> {
        let ready = super::ingress::start(
            listener,
            &super::classes::LIMITS,
            super::wake::handle(),
            SERVICE_REQUEST_TIMEOUT,
        )?;
        Ok(Self::from_receiver(ready))
    }

    fn from_receiver(ready: Receiver<PendingRuntimeClient>) -> Self {
        Self {
            watchers: VecDeque::with_capacity(MAX_RUNTIME_WATCHERS),
            transactions: VecDeque::with_capacity(MAX_RUNTIME_TRANSACTION_WATCHERS),
            launch_queue: VecDeque::with_capacity(MAX_QUEUED_RPC_LAUNCHES),
            ready,
            ingress_stop_reported: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RequestReadProgress {
    Pending,
    Complete,
}

pub(super) fn bind_listener(path: &str) -> Result<UnixListener, i32> {
    let started_at = Instant::now();
    bind_timing("begin", started_at);

    // Validate the path before obtaining the descriptor. CString::new can
    // reject an embedded NUL; doing it after socket() leaked that descriptor
    // on the error path of an otherwise fallible bootstrap operation.
    let path = CString::new(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: `socket` takes only integer arguments; the result is checked for
    // failure immediately below and, on success, is owned by this function until
    // it is closed on an error path or moved into the UnixListener.
    let socket_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if socket_fd < 0 {
        return Err(last_errno());
    }
    bind_timing("socket", started_at);

    // SAFETY: `path` is a live NUL-terminated CString (embedded NULs were rejected
    // above), valid for the duration of the call.
    let unlink_rc = unsafe { libc::unlink(path.as_ptr()) };
    if unlink_rc < 0 {
        let err = last_errno();
        if err != libc::ENOENT {
            // SAFETY: `socket_fd` is the descriptor created above and not yet moved into a
            // listener; closing it once on this error path cannot double-close.
            let _ = unsafe { libc::close(socket_fd) };
            return Err(err);
        }
    }
    bind_timing("unlink", started_at);

    let path_bytes = path.as_bytes_with_nul();
    // SAFETY: `sockaddr_un` is a plain C struct of integers and a byte array, for
    // which the all-zero bit pattern is valid.
    let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path_bytes.len() > addr.sun_path.len() {
        // SAFETY: `socket_fd` is still exclusively owned here (see above); closed once.
        let _ = unsafe { libc::close(socket_fd) };
        return Err(libc::ENAMETOOLONG);
    }
    for (index, byte) in path_bytes.iter().enumerate() {
        addr.sun_path[index] = *byte as libc::c_char;
    }

    // SAFETY: `addr` is a live, zero-initialized `sockaddr_un` with a validated path,
    // and the length passed is exactly its size; `socket_fd` is a valid socket.
    let bind_rc = unsafe {
        libc::bind(
            socket_fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        let err = last_errno();
        // SAFETY: `socket_fd` is still exclusively owned here; closed once on error.
        let _ = unsafe { libc::close(socket_fd) };
        return Err(err);
    }
    bind_timing("bind", started_at);

    // This broker serves cross-UID clients. VFS write permission admits a
    // connection; authenticated SO_PEERCRED still gates broker operations.
    // SAFETY: `path` is the live NUL-terminated path in the protected /run.
    if unsafe { libc::chmod(path.as_ptr(), 0o666) } < 0 {
        let err = last_errno();
        // SAFETY: this function still owns both the new socket and its name.
        unsafe { libc::close(socket_fd); libc::unlink(path.as_ptr()); }
        return Err(err);
    }

    // SAFETY: `listen` takes the live descriptor `socket_fd` and an integer backlog.
    if unsafe { libc::listen(socket_fd, 16) } < 0 {
        let err = last_errno();
        // SAFETY: `socket_fd` is still exclusively owned here; closed once on error.
        let _ = unsafe { libc::close(socket_fd) };
        return Err(err);
    }
    bind_timing("listen", started_at);

    // SAFETY: `socket_fd` is a valid, bound, listening socket owned only by this
    // function (every error path above closed it and returned), so the
    // UnixListener takes sole ownership and closes it exactly once.
    Ok(unsafe { UnixListener::from_raw_fd(socket_fd) })
}

/// Keep the few bootstrap socket checkpoints visible in the kernel timestamp
/// stream. They happen once per service start and make a blocked local-socket
/// setup distinguishable from scheduler or loader delay without enabling the
/// high-volume runtime trace.
fn bind_timing(stage: &str, started_at: Instant) {
    super::debug_line(
        format!(
            "runtimed: bind listener stage={stage} elapsed_ms={}",
            started_at.elapsed().as_millis()
        )
        .as_str(),
    );
}

/// Serve the complete requests the ingress thread has handed over, at most
/// [`SOCKET_REQUEST_BUDGET`] per loop turn.
///
/// Never accepts, reads a partial frame or waits on a peer, so its cost is the
/// dispatch of requests that are already whole. The budget is what keeps a
/// socket burst from starving the session endpoint and worker completions:
/// when it is spent the turn reports `more`, the loop takes another turn
/// without parking, and the other sources get their share in between.
pub(super) fn service_listener(
    connections: &mut RuntimeConnections,
    state: &mut BrokerState,
) -> Served {
    // While the signed launch catalog is the next thing the loop owes, serve
    // one request per turn so a background snapshot client cannot delay the
    // first desktop launch after the catalog-ready transition.
    let budget = if state.ui_ready && !state.launch_catalog_loaded {
        1
    } else {
        SOCKET_REQUEST_BUDGET
    };
    let RuntimeConnections {
        ready,
        watchers,
        transactions,
        launch_queue,
        ingress_stop_reported,
        ..
    } = connections;
    drain_budgeted(budget, || match ready.try_recv() {
        Ok(client) => {
            serve_ready_client(client, state, watchers, transactions, launch_queue);
            true
        }
        Err(TryRecvError::Empty) => false,
        Err(TryRecvError::Disconnected) => {
            // The ingress thread ended, so the control socket is dead.
            // Say so once rather than pretend it is idle.
            if !*ingress_stop_reported {
                *ingress_stop_reported = true;
                observability_client::error!(
                    "runtimed",
                    service,
                    "control socket ingress stopped"
                );
            }
            false
        }
    })
}

/// Dispatch one complete request. The client's class permit is released when
/// it drops at the end of this call. Each kind of parked watch keeps only its
/// stream and its immutable watch target, in a separately bounded pool.
fn serve_ready_client(
    mut client: PendingRuntimeClient,
    state: &mut BrokerState,
    watchers: &mut VecDeque<RuntimeWatchClient>,
    transactions: &mut VecDeque<TransactionWatch>,
    launch_queue: &mut VecDeque<QueuedRpcLaunch>,
) {
    if Instant::now() >= client.deadline {
        write_runtime_error(&mut client.stream, libc::ETIMEDOUT);
        return;
    }
    if let Err(err) = admit_request(&client.request, client.peer, state) {
        write_runtime_error(&mut client.stream, err);
        return;
    }
    let anchor = Instant::now();
    let now_ns = match runtime_control::monotonic_nanos() {
        Ok(now) => now,
        Err(err) => {
            write_runtime_error(&mut client.stream, err);
            return;
        }
    };
    if client.request.deadline_ns <= now_ns
        || client.request.deadline_ns - now_ns > MAX_TRANSACTION_LIFETIME_NS
    {
        write_runtime_error(&mut client.stream, libc::ETIMEDOUT);
        return;
    }
    let remaining = Duration::from_nanos(client.request.deadline_ns - now_ns);
    client.deadline = client.deadline.min(anchor + remaining);
    if matches!(
        client.request.op,
        OP_REQUEST_LAUNCH_PATH | OP_REQUEST_TERMINATE
    ) {
        if let Some(key) = service_mutation(&mut client, state, now_ns, launch_queue) {
            if transactions.len() >= MAX_RUNTIME_TRANSACTION_WATCHERS {
                write_runtime_error(&mut client.stream, libc::EBUSY);
            } else {
                let park = Duration::from_millis(u64::from(client.request.wait_ms.min(RUNTIME_WATCH_MAX_WAIT_MS)));
                transactions.push_back(TransactionWatch {
                    stream: client.stream,
                    key,
                    op: client.request.op,
                    deadline: (Instant::now() + park).min(client.deadline),
                });
            }
        }
        return;
    }
    if client.request.op == OP_WATCH_RUNNING_PROGRAMS {
        begin_running_program_watch(client, state, watchers);
        return;
    }
    if let Err((err, response_started)) =
        dispatch_request(&mut client.stream, client.request, state)
    {
        // A nonblocking write_all can send a *prefix* before it
        // fails with EAGAIN. Appending another error frame would
        // corrupt the response stream. Only pre-write rejections
        // are allowed to transmit a fresh terminal error.
        if !response_started {
            write_runtime_error(&mut client.stream, err);
        }
    }
}

/// Retain a watch whose answer is not yet true, or answer it now.
///
/// A watch that already differs from what the caller holds is answered on the
/// spot; there is no reason to park a reply that is ready. Past the watcher
/// budget the same thing happens for a different reason - the server refuses to
/// pin an unbounded number of descriptors, and a caller that is answered
/// immediately simply degrades to the polling it did before.
fn begin_running_program_watch(
    mut client: PendingRuntimeClient,
    state: &BrokerState,
    watchers: &mut VecDeque<RuntimeWatchClient>,
) {
    let view = state.running.wire();
    let known_digest = client.request.target_value;
    if view.digest != known_digest || watchers.len() >= MAX_RUNTIME_WATCHERS {
        // Once the response starts, a failed nonblocking write may already
        // have sent a partial header or payload. Drop the socket rather than
        // appending a second, misleading error frame.
        let _ = write_running_programs(&mut client.stream, OP_WATCH_RUNNING_PROGRAMS, &view.programs);
        return;
    }

    let wait_ms = u64::from(client.request.wait_ms.min(RUNTIME_WATCH_MAX_WAIT_MS));
    watchers.push_back(RuntimeWatchClient {
        stream: client.stream,
        known_digest,
        deadline: (Instant::now() + Duration::from_millis(wait_ms)).min(client.deadline),
    });
}

impl RuntimeConnections {
    /// The soonest a parked watch must be re-armed, for the idle budget.
    ///
    /// Held reply leases are included in the broker's idle deadline even if
    /// no launch, terminate or running-set change arrives.
    pub(super) fn earliest_watch_deadline(&self) -> Option<Instant> {
        self.watchers.iter().map(|watcher| watcher.deadline)
            .chain(self.transactions.iter().map(|watcher| watcher.deadline))
            .chain(self.launch_queue.iter().map(|launch| launch.deadline))
            .min()
    }
}

/// Answer every parked watch the running set has moved past, and re-arm the
/// ones whose budget ran out.
///
/// Called once per broker pass, so a watcher learns about a launch or an exit
/// within one pass rather than within its own polling interval. Reuse the
/// canonical wire projection until a mutation invalidates it; never rehash an
/// unchanged running set just because a different phase woke the broker.
pub(super) fn service_running_program_watchers(
    connections: &mut RuntimeConnections,
    state: &BrokerState,
) -> bool {
    if connections.watchers.is_empty() {
        return false;
    }

    let view = state.running.wire();
    let programs = &view.programs;
    let digest = view.digest;
    let now = Instant::now();
    let mut answered = false;
    for _ in 0..connections.watchers.len() {
        let Some(mut watcher) = connections.watchers.pop_front() else {
            break;
        };
        if digest == watcher.known_digest && now < watcher.deadline {
            connections.watchers.push_back(watcher);
            continue;
        }
        answered = true;
        // The watcher owns exactly one terminal frame. A partial failed
        // write is terminal for this socket; never append an error frame.
        let _ = write_running_programs(&mut watcher.stream, OP_WATCH_RUNNING_PROGRAMS, programs);
    }
    answered
}

/// The broker owns both enrollment and worker-outcome publication. Launch
/// and termination worker mailboxes wake the broker before this phase; an
/// already-terminal result never parks and no transition crosses admission.
pub(super) fn service_transaction_watchers(connections: &mut RuntimeConnections, state: &BrokerState) -> bool {
    let now = Instant::now();
    let mut answered = false;
    for _ in 0..connections.transactions.len() {
        let Some(mut watch) = connections.transactions.pop_front() else { break };
        let outcome = state.runtime_transactions.outcome(watch.key).unwrap_or(Outcome::Unknown);
        if matches!(outcome, Outcome::Queued | Outcome::Admitted) && now < watch.deadline {
            connections.transactions.push_back(watch);
            continue;
        }
        answered = true;
        write_mutation_outcome(&mut watch.stream, watch.op, outcome);
    }
    answered
}

pub(super) fn read_request_progress(client: &mut PendingRuntimeClient) -> Result<RequestReadProgress, i32> {
    let request_bytes = super::util::as_bytes_mut(&mut client.request);
    while client.bytes_read < request_bytes.len() {
        if Instant::now() >= client.deadline {
            return Err(libc::ETIMEDOUT);
        }
        match client.stream.read(&mut request_bytes[client.bytes_read..]) {
            Ok(0) => return Err(libc::EPIPE),
            Ok(read) => client.bytes_read += read,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                return Ok(RequestReadProgress::Pending);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(super::util::io_errno(err)),
        }
    }
    if Instant::now() >= client.deadline {
        return Err(libc::ETIMEDOUT);
    }
    Ok(RequestReadProgress::Complete)
}

pub(super) fn write_runtime_error(stream: &mut UnixStream, err: i32) {
    let _ = super::util::write_response(
        stream,
        RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: 0,
            status: -err,
            count: 0,
        },
    );
}

pub(super) fn accept_runtime_client(
    listener: &UnixListener,
) -> std::io::Result<(UnixStream, RuntimePeerCredentials)> {
    // SAFETY: null address pointers are the documented form of `accept4` when the peer
    // address is not wanted; the listener fd is borrowed from `listener`, which
    // outlives the call.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor returned by `accept4` (checked non-negative
    // above) with no other owner, so `UnixStream` takes unique ownership.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let peer = runtime_peer_credentials(stream.as_raw_fd())?;
    Ok((stream, peer))
}

fn runtime_peer_credentials(fd: i32) -> std::io::Result<RuntimePeerCredentials> {
    // SAFETY: `ucred` is a plain C struct of integers; all-zero is a valid value.
    let mut credentials = unsafe { std::mem::zeroed::<libc::ucred>() };
    let mut credentials_len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `credentials` and `credentials_len` are live locals; the length passed
    // is exactly the size of `ucred`, so the kernel writes at most that many bytes
    // and updates the length, which is verified afterwards.
    let status = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast::<libc::c_void>(),
            &mut credentials_len,
        )
    };
    if status < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if credentials_len as usize != size_of::<libc::ucred>() || credentials.pid <= 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EPROTO));
    }
    Ok(RuntimePeerCredentials {
        pid: credentials.pid,
    })
}

fn runtime_request_role_authorized(op: u16, is_uiserver: bool, is_logical_admin: bool) -> bool {
    match op {
        OP_NOTIFY_READY => is_uiserver,
        OP_SNAPSHOT_RUNNING_PROGRAMS
        | OP_WATCH_RUNNING_PROGRAMS
        | OP_REQUEST_LAUNCH_PATH
        | OP_REQUEST_TERMINATE => is_uiserver || is_logical_admin,
        _ => false,
    }
}

fn authorize_runtime_request(
    request: &RuntimeRequest,
    peer: RuntimePeerCredentials,
    state: &BrokerState,
) -> Result<(), i32> {
    if peer.pid <= 0 {
        return Err(libc::EACCES);
    }
    let is_logical_admin = state
        .running
        .get(&peer.pid)
        .is_some_and(|process| process.logical_admin);
    // Avoid an IPC lookup to the service registry when the caller is already
    // authenticated as logical_admin and the opcode does not require uiserver.
    if request.op != OP_NOTIFY_READY && is_logical_admin {
        return if runtime_request_role_authorized(request.op, false, true) {
            Ok(())
        } else {
            Err(libc::EACCES)
        };
    }
    let peer_pid = peer.pid as u64;
    let is_uiserver =
        rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_UISERVER, peer_pid) >= 0;
    if runtime_request_role_authorized(request.op, is_uiserver, is_logical_admin) {
        Ok(())
    } else {
        Err(libc::EACCES)
    }
}

/// Everything a request must survive before any handler sees it: the wire
/// version, the shape rules for its opcode, and the peer's live role. Split
/// from dispatch because a watch is admitted the same way as every other
/// request but is not answered the same way.
fn admit_request(
    request: &RuntimeRequest,
    peer: RuntimePeerCredentials,
    state: &BrokerState,
) -> Result<(), i32> {
    if request.version != PROTOCOL_VERSION {
        return Err(libc::EPROTO);
    }
    super::util::validate_runtime_request(request)?;
    authorize_runtime_request(request, peer, state)
}

/// The second result bit tells the broker whether an outbound response may
/// already have partially reached the peer. Only a pre-write policy rejection
/// can be followed by a fresh error envelope on the same stream.
fn dispatch_request(
    stream: &mut UnixStream,
    request: RuntimeRequest,
    state: &mut BrokerState,
) -> Result<(), (i32, bool)> {
    let mut response_started = false;
    let result = match request.op {
        OP_SNAPSHOT_RUNNING_PROGRAMS => {
            response_started = true;
            write_running_programs(
                stream,
                OP_SNAPSHOT_RUNNING_PROGRAMS,
                &state.running.wire().programs,
            )
        }

        OP_NOTIFY_READY => handle_ready(stream, state, request),
        _ => Err(libc::EINVAL),
    };
    result.map_err(|err| (err, response_started))
}

fn write_running_programs(
    stream: &mut impl Write,
    op: u16,
    programs: &[RuntimeRunningProgram],
) -> Result<(), i32> {
    debug_assert!(op_carries_program_payload(op));
    let response = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op,
        status: 0,
        count: u32::try_from(programs.len()).map_err(|_| libc::EOVERFLOW)?,
    };
    let header = super::util::as_bytes(&response);
    // SAFETY: RuntimeRunningProgram is repr(C), has a const-asserted size of
    // 184 bytes and no padding, and every element is fully initialized.
    let payload = unsafe {
        std::slice::from_raw_parts(programs.as_ptr().cast::<u8>(), std::mem::size_of_val(programs))
    };
    let frame_len = header.len().checked_add(payload.len()).ok_or(libc::EOVERFLOW)?;
    let mut frame = Vec::new();
    frame.try_reserve_exact(frame_len).map_err(|_| libc::ENOMEM)?;
    frame.extend_from_slice(header);
    frame.extend_from_slice(payload);
    // AF_UNIX is kernel-local. Hand it one complete bounded frame instead of
    // separate header/payload writes, reducing syscall and copy-setup work
    // when the whole frame fits. A short write may still require retries;
    // errors remain terminal and must never append a second error envelope.
    stream.write_all(&frame).map_err(super::util::io_errno)
}

/// Record admission before invoking any side-effect, and retain the result even
/// when sending a reply fails or the client disconnects.
fn service_mutation(
    client: &mut PendingRuntimeClient,
    state: &mut BrokerState,
    now_ns: u64,
    launch_queue: &mut VecDeque<QueuedRpcLaunch>,
) -> Option<TransactionKey> {
    let request = client.request;
    let query = request.flags == REQUEST_FLAG_QUERY;
    let admission = state
        .runtime_transactions
        .admit(client.peer.pid, request, now_ns, query);
    let (key, mut outcome, fresh) = match admission {
        Ok(value) => value,
        Err(err) => {
            write_runtime_error(&mut client.stream, err);
            return None;
        }
    };
    if query && request.wait_ms != 0 && matches!(outcome, Outcome::Queued | Outcome::Admitted) {
        return Some(key);
    }
    if fresh {
        let anchor = Instant::now();
        let result = runtime_control::monotonic_nanos().and_then(|now| {
            let left = request
                .transaction_deadline_ns
                .checked_sub(now)
                .ok_or(libc::ETIMEDOUT)?;
            if left == 0 {
                return Err(libc::ETIMEDOUT);
            }
            let transaction_deadline = anchor + Duration::from_nanos(left);
            if Instant::now() >= client.deadline || Instant::now() >= transaction_deadline {
                return Err(libc::ETIMEDOUT);
            }
            if request.op == OP_REQUEST_LAUNCH_PATH {
                let entry = resolve_rpc_launch(state, &request)?;
                // A missing dependency waits for an event rather than making
                // the client retry; runnable queued requests keep FIFO.
                let must_queue = !state.launches.has_capacity()
                    || state.launches.conflicts(&entry.package_id, &entry.desktop_file_id)
                    || ((!entry.runtime_deps.is_empty() || !launch_queue.is_empty()) && {
                        let running = super::catalog::running_packages(state);
                        !super::catalog::runtime_deps_satisfied(
                            &entry.runtime_deps, &running, &state.launched_once,
                        ) || launch_queue
                            .iter()
                            .any(|queued| queued.runnable(&running, state))
                    });
                if must_queue {
                    if launch_queue.len() >= MAX_QUEUED_RPC_LAUNCHES {
                        return Err(libc::EBUSY);
                    }
                    launch_queue.push_back(QueuedRpcLaunch {
                        request, peer: client.peer, key, deadline: transaction_deadline,
                        package_id: entry.package_id,
                        desktop_file_id: entry.desktop_file_id,
                        runtime_deps: entry.runtime_deps,
                    });
                    return Ok(());
                }
                // Carry the same already-checked image to the worker. A
                // second lookup can rescan the mutable external-app volume.
                start_resolved_rpc_launch(
                    state, entry, key, transaction_deadline, request.transaction_deadline_ns,
                )
            } else {
                // Admission only: the kills run on the terminate worker and
                // `terminate_worker::service` finishes this record.
                let deadline = transaction_deadline;
                super::terminate_worker::begin(
                    state,
                    key,
                    request.target_kind,
                    request.target_value,
                    deadline,
                )
            }
        });
        if result.is_err() {
            outcome = match result {
                Err(libc::EOWNERDEAD) => Outcome::Unknown,
                result => Outcome::Finished(result),
            };
            state.runtime_transactions.finish(key, outcome);
        }
    }
    if Instant::now() < client.deadline {
        write_mutation_outcome(&mut client.stream, request.op, outcome);
    }
    None
}

fn start_resolved_rpc_launch(
    state: &mut BrokerState,
    entry: LaunchEntry,
    key: TransactionKey,
    deadline: Instant,
    deadline_ns: u64,
) -> Result<(), i32> {
    if Instant::now() >= deadline || runtime_control::monotonic_nanos()? >= deadline_ns {
        return Err(libc::ETIMEDOUT);
    }
    super::spawn::begin_rpc_launch(state, entry, key, deadline, deadline_ns)
}

/// Launch worker publication makes the slot runnable. The only time-based
/// visit needed by queued requests themselves is their original deadline.
pub(super) fn service_queued_rpc_launches(connections: &mut RuntimeConnections, state: &mut BrokerState) -> bool {
    let now = Instant::now();
    let queue = &mut connections.launch_queue;
    let before = queue.len();
    queue.retain(|launch| {
        if now >= launch.deadline {
            state.runtime_transactions.finish(launch.key, Outcome::Finished(Err(libc::ETIMEDOUT)));
            false
        } else {
            true
        }
    });
    let mut progress = before != queue.len();
    if queue.is_empty() || !state.launches.has_capacity() { return progress; }
    let running = super::catalog::running_packages(state);
    for _ in 0..super::classes::SOCKET_REQUEST_BUDGET {
        if !state.launches.has_capacity() { break; }
        // FIFO among runnable entries; one waiting for a dependency never
        // holds back the others.
        let Some(index) = queue.iter().position(|launch| launch.runnable(&running, state)) else { break };
        let Some(launch) = queue.remove(index) else { break };
        let key = launch.key;
        let result = authorize_runtime_request(&launch.request, launch.peer, state).and_then(|()| {
            if Instant::now() >= launch.deadline
                || runtime_control::monotonic_nanos()? >= launch.request.transaction_deadline_ns
            {
                return Err(libc::ETIMEDOUT);
            }
            // A queue wait is a real boundary: a mutable manifest can be
            // replaced while parked. The admission snapshot is only a
            // wake-selection hint, not authority to launch stale metadata.
            let entry = resolve_rpc_launch(state, &launch.request)?;
            if !super::catalog::runtime_deps_satisfied(
                &entry.runtime_deps, &running, &state.launched_once,
            ) {
                return Err(libc::EAGAIN);
            }
            if state.launches.conflicts(&entry.package_id, &entry.desktop_file_id) {
                // Resolution changed identity while queued. Keep the original
                // transaction and FIFO position, but wait on the current owner.
                queue.insert(index, QueuedRpcLaunch {
                    package_id: entry.package_id,
                    desktop_file_id: entry.desktop_file_id,
                    runtime_deps: entry.runtime_deps,
                    ..launch
                });
                return Ok(());
            }
            start_resolved_rpc_launch(
                state, entry, key, launch.deadline, launch.request.transaction_deadline_ns,
            )
        });
        if let Err(err) = result {
            let outcome = if err == libc::EOWNERDEAD { Outcome::Unknown } else { Outcome::Finished(Err(err)) };
            state.runtime_transactions.finish(key, outcome);
        }
        progress = true;
    }
    progress
}

fn write_mutation_outcome(stream: &mut UnixStream, op: u16, outcome: Outcome) {
    let status = match outcome {
        Outcome::Queued => -libc::EINPROGRESS,
        Outcome::Admitted => -libc::EALREADY,
        Outcome::Finished(Ok(())) => 0,
        Outcome::Finished(Err(err)) => -err,
        Outcome::Unknown => -libc::EOWNERDEAD,
    };
    let _ = super::util::write_response(
        stream,
        RuntimeResponse { version: PROTOCOL_VERSION, op, status, count: 0 },
    );
}

fn resolve_rpc_launch(state: &BrokerState, request: &RuntimeRequest) -> Result<LaunchEntry, i32> {
    if request.target_kind != LAUNCH_TARGET_NEW_SESSION {
        return Err(libc::EOPNOTSUPP);
    }
    let target = super::util::request_path(request)?;
    let metadata = super::catalog::resolve_program_request(state, target)?;
    Ok(LaunchEntry {
        package_id: metadata.package_id,
        desktop_file_id: metadata.desktop_file_id,
        display_name: metadata.display_name,
        exec: metadata.exec,
        runtime_deps: metadata.runtime_deps,
        restart: false,
        weight_micros: metadata.weight_micros,
        logical_admin: metadata.logical_admin,
        console_hosted: metadata.console_hosted,
        args: metadata.args,
        env: metadata.env,
        application_request: metadata.application_request,
        private_smp_qualification: None,
    })
}

fn handle_ready(
    stream: &mut UnixStream,
    state: &mut BrokerState,
    request: RuntimeRequest,
) -> Result<(), i32> {
    if request.target_kind != READY_COMPONENT_UI_SERVER {
        return Err(libc::EOPNOTSUPP);
    }
    // Record the edge before acknowledging it: the ack means "runtimed holds
    // this", so it must not be sent for state that could still be lost.
    // Retries are idempotent; only the first one is logged.
    if !state.ui_ready {
        state.ui_ready = true;
        observability_client::info!("runtimed", service, "ui ready received");
        boot_line("runtimed: ui ready received");
    }
    // A client that already gave up (closed the stream) loses only the ack:
    // the edge is recorded, and its retry is a no-op.
    if let Err(errno) = super::util::write_response(stream, ready_ack()) {
        boot_line(&format!("runtimed: ui ready ack not delivered errno={errno}"));
    }
    Ok(())
}

/// The acknowledgement of a recorded `OP_NOTIFY_READY` (wire version 2).
fn ready_ack() -> RuntimeResponse {
    RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_NOTIFY_READY,
        status: 0,
        count: 0,
    }
}

pub(super) fn ensure_policy_launches(state: &mut BrokerState) -> bool {
    if !state.launches.has_capacity() || state.launch_entries.is_empty() {
        return false;
    }
    let now = Instant::now();
    let mut pending_service_launch = false;
    let mut pending_desktop_launch = false;
    let mut candidates = Vec::new();
    {
        let running_programs = state
            .running
            .values()
            .map(|program| program.desktop_file_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let running_packages = super::catalog::running_packages(state);
        for (idx, entry) in state.launch_entries.iter().enumerate() {
            if state.launches.conflicts(&entry.package_id, &entry.desktop_file_id) {
                continue;
            }
            if state
                .permanent_launch_failures
                .contains_key(entry.desktop_file_id.as_str())
            {
                continue;
            }
            if state
                .retry_after
                .get(entry.desktop_file_id.as_str())
                .is_some_and(|deadline| now < *deadline)
            {
                continue;
            }
            if volume_wait_holds(&mut state.volume_waiting, entry.desktop_file_id.as_str()) {
                continue;
            }
            let already_satisfied = if entry.restart {
                running_packages.contains(entry.package_id.as_str())
            } else {
                running_programs.contains(entry.desktop_file_id.as_str())
                    || state.launched_once.contains(entry.package_id.as_str())
            };
            if already_satisfied {
                continue;
            }
            let deps_satisfied = entry.runtime_deps.iter().all(|dep| {
                running_packages.contains(dep.as_str())
                    || state.launched_once.contains(dep.as_str())
            });
            if !deps_satisfied {
                continue;
            }
            if entry.exec.starts_with("services/") {
                pending_service_launch = true;
            } else {
                pending_desktop_launch = true;
            }
            candidates.push(idx);
        }
    }
    if candidates.is_empty() {
        return false;
    }

    let mut attempts = 0usize;
    let mut launched_any = false;
    for idx in candidates {
        if attempts >= MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK {
            break;
        }
        let entry = &state.launch_entries[idx];
        let may_precede_ui_ready = launch_may_precede_ui_ready(entry);
        if pending_service_launch
            && !entry.exec.starts_with("services/")
            && !may_precede_ui_ready
            && (!state.ui_ready || !pending_desktop_launch)
        {
            continue;
        }
        if !state.ui_ready && !may_precede_ui_ready {
            continue;
        }
        if state.ui_ready
            && pending_desktop_launch
            && entry.exec.starts_with("services/")
            && entry.exec != UI_SERVER_EXEC_PATH
        {
            continue;
        }
        if !entry.exec.starts_with("services/") && !super::spawn::loader_endpoint_ready() {
            let desktop_file_id = entry.desktop_file_id.clone();
            schedule_launch_retry(state, desktop_file_id.as_str(), libc::ENOSYS);
            continue;
        }

        attempts += 1;
        let entry = entry.clone();
        // Hand the launch to its worker rather than running it here. Every
        // console caller the loop owns - a keystroke, a parked read, the
        // compositor's parked graph wait - waits for this pass to end, and a
        // launch performed inline made that 149 ms.
        match super::spawn::begin_tracked_launch(state, entry.clone()) {
            Ok(_) => {
                launched_any = true;
                // The launch has not finished; the terminal bookkeeping is
                // applied when the worker reports. `launched_once` is recorded
                // there too, so a launch that fails cannot mark its package as
                // already started.
                break;
            }
            Err(err) => {
                if super::spawn::is_permanent_launch_failure(err) {
                    observability_client::warn!(
                        "runtimed",
                        service,
                        "launch {} ({}) disabled after permanent failure: errno={err}",
                        entry.desktop_file_id,
                        entry.exec
                    );
                    state
                        .permanent_launch_failures
                        .insert(entry.desktop_file_id.clone(), err);
                    state
                        .launch_failure_counts
                        .remove(entry.desktop_file_id.as_str());
                } else {
                    observability_client::error!(
                        "runtimed",
                        service,
                        "launch {} ({}) failed: errno={err}",
                        entry.desktop_file_id,
                        entry.exec
                    );
                    schedule_launch_retry(state, entry.desktop_file_id.as_str(), err);
                }
            }
        }
    }
    launched_any
}

fn launch_may_precede_ui_ready(entry: &LaunchEntry) -> bool {
    entry.exec == UI_SERVER_EXEC_PATH
        || matches!(
            super::kvm_smp_qualification::qualification_contract_for_launch(entry),
            Ok(Some(_))
        )
}

/// Whether `id` is still waiting for the boot volume. The wait ends when vfsd
/// publishes a ready verdict (the entry is released) and never by time.
fn volume_wait_holds(waiting: &mut std::collections::BTreeSet<String>, id: &str) -> bool {
    if !waiting.contains(id) {
        return false;
    }
    if super::volume_ready::root_ready() || !super::volume_ready::feed_live() {
        // Ready, or the feed that parked it is gone: never strand the launch.
        waiting.remove(id);
        return false;
    }
    true
}

fn launch_retry_backoff(errno: i32, consecutive_failures: u32) -> std::time::Duration {
    let base = if errno == libc::EAGAIN {
        STORAGE_NOT_READY_RETRY_BACKOFF
    } else {
        RETRY_BACKOFF
    };
    let exponent = consecutive_failures.saturating_sub(1).min(6);
    base.saturating_mul(1_u32 << exponent)
        .min(MAX_LAUNCH_RETRY_BACKOFF)
}

pub(super) fn schedule_launch_retry(state: &mut BrokerState, desktop_file_id: &str, errno: i32) {
    schedule_launch_retry_after_dispatch(state, desktop_file_id, errno, None);
}

/// A failed launch's retry. `dispatch_epoch` is the boot-volume snapshot epoch
/// the launch was dispatched under, when the caller has one.
///
/// An `EAGAIN` is ambiguous on its own (loaderd also uses it for application
/// budget). vfsd's ready snapshot disambiguates it: while the volume is
/// confirmed not ready the launch waits for the ready edge with no timer; if
/// the volume became ready since dispatch the refusal is already stale and the
/// launch is eligible at once; only an `EAGAIN` the snapshot does not explain
/// keeps the exponential failure backoff.
pub(super) fn schedule_launch_retry_after_dispatch(
    state: &mut BrokerState,
    desktop_file_id: &str,
    errno: i32,
    dispatch_epoch: Option<u64>,
) {
    if errno == libc::EAGAIN {
        if super::volume_ready::confirmed_not_ready() {
            state.retry_after.remove(desktop_file_id);
            state.volume_waiting.insert(desktop_file_id.to_string());
            return;
        }
        if super::volume_ready::root_ready()
            && dispatch_epoch.is_some_and(|epoch| epoch != super::volume_ready::epoch())
        {
            state.retry_after.remove(desktop_file_id);
            return;
        }
    }
    let consecutive_failures = state
        .launch_failure_counts
        .entry(desktop_file_id.to_string())
        .and_modify(|count| *count = count.saturating_add(1))
        .or_insert(1);
    state.retry_after.insert(
        desktop_file_id.to_string(),
        Instant::now() + launch_retry_backoff(errno, *consecutive_failures),
    );
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use super::{
        bind_listener, dispatch_request, handle_ready, launch_may_precede_ui_ready,
        launch_retry_backoff, read_request_progress, runtime_request_role_authorized,
        PendingRuntimeClient, RequestReadProgress, RuntimeConnections,
        RuntimePeerCredentials, OP_NOTIFY_READY, OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE,
        OP_SNAPSHOT_RUNNING_PROGRAMS, OP_WATCH_RUNNING_PROGRAMS,
    };
    use crate::kvm_smp_qualification::{
        inject_kvm_smp_qualification_launch, KvmSmpQualificationContract,
    };
    use crate::{
        BrokerState, LaunchEntry, RunningProcess, RuntimeRequest, RuntimeResponse,
        DEFAULT_USER_TASK_WEIGHT_MICROS, MAX_LAUNCH_RETRY_BACKOFF,
        PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF, SERVICE_REQUEST_TIMEOUT,
        STORAGE_NOT_READY_RETRY_BACKOFF, UI_SERVER_EXEC_PATH,
    };

    mod volume_edge {
        use super::super::{schedule_launch_retry_after_dispatch, volume_wait_holds};
        use crate::volume_ready::set_for_test;
        use crate::BrokerState;
        use rustos_svc_runtime::mount_ready::Snapshot;
        use rustos_user_abi::syscall::VFS_MOUNT_READY_ROOT;

        const ID: &str = "chrome.desktop";

        fn state() -> BrokerState {
            BrokerState::default()
        }

        #[test]
        fn eagain_while_vfsd_says_not_mounted_waits_for_the_ready_edge_with_no_timer() {
            set_for_test(Some(Snapshot::new(5, 0, 1)));
            let mut state = state();
            schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(5));
            assert!(!state.retry_after.contains_key(ID), "a timer would be the poll we removed");
            assert!(state.volume_waiting.contains(ID));
            assert!(volume_wait_holds(&mut state.volume_waiting, ID), "still not ready");
            set_for_test(Some(Snapshot::new(6, VFS_MOUNT_READY_ROOT, 2)));
            assert!(!volume_wait_holds(&mut state.volume_waiting, ID), "the edge releases it");
            assert!(state.volume_waiting.is_empty());
            set_for_test(None);
        }

        #[test]
        fn eagain_on_a_ready_volume_is_capacity_and_keeps_the_failure_backoff() {
            set_for_test(Some(Snapshot::new(5, VFS_MOUNT_READY_ROOT, 1)));
            let mut state = state();
            schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(5));
            assert!(state.retry_after.contains_key(ID));
            assert!(state.volume_waiting.is_empty());
            set_for_test(None);
        }

        #[test]
        fn a_refusal_that_predates_the_ready_verdict_is_eligible_at_once() {
            set_for_test(Some(Snapshot::new(7, VFS_MOUNT_READY_ROOT, 2)));
            let mut state = state();
            schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(6));
            assert!(state.retry_after.is_empty() && state.volume_waiting.is_empty());
            set_for_test(None);
        }

        #[test]
        fn other_errors_and_a_dead_feed_keep_their_timers() {
            set_for_test(Some(Snapshot::new(5, 0, 1)));
            let mut state = state();
            schedule_launch_retry_after_dispatch(&mut state, ID, libc::EIO, Some(5));
            assert!(state.retry_after.contains_key(ID), "only EAGAIN is explained by the volume");
            set_for_test(None);
            let mut state = self::state();
            schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(0));
            assert!(state.retry_after.contains_key(ID), "no verdict is not a not-ready verdict");
        }

        #[test]
        fn losing_the_feed_never_strands_a_waiting_launch() {
            set_for_test(Some(Snapshot::new(5, 0, 1)));
            let mut state = state();
            schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(5));
            set_for_test(None);
            assert!(!volume_wait_holds(&mut state.volume_waiting, ID));
        }
    }

    #[test]
    fn a_running_program_response_coalesces_header_and_payload_into_one_write() {
        #[derive(Default)]
        struct Capture {
            calls: usize,
            bytes: Vec<u8>,
        }
        impl Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.calls += 1;
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let mut program = runtime_control::RuntimeRunningProgram::default();
        program.pid = 41;
        program.session_handle = 7;
        let mut output = Capture::default();
        super::write_running_programs(&mut output, OP_WATCH_RUNNING_PROGRAMS, &[program]).unwrap();
        let header = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: OP_WATCH_RUNNING_PROGRAMS,
            status: 0,
            count: 1,
        };
        let header_bytes = crate::util::as_bytes(&header);
        assert_eq!(output.calls, 1);
        assert_eq!(&output.bytes[..header_bytes.len()], header_bytes);
        assert_eq!(&output.bytes[header_bytes.len()..], crate::util::as_bytes(&program));
    }

    #[test]
    fn failed_mutation_reply_keeps_the_terminal_outcome_for_query() {
        let mut state = BrokerState::default();
        let now = runtime_control::monotonic_nanos().unwrap();
        let request = RuntimeRequest {
            op: OP_REQUEST_TERMINATE,
            target_kind: crate::TERMINATE_TARGET_PID,
            target_value: u64::MAX,
            transaction_id_hi: now,
            transaction_id_lo: 1,
            transaction_deadline_ns: now + 1_000_000_000,
            deadline_ns: now + 1_000_000_000,
            ..RuntimeRequest::default()
        };
        let (stream, peer) = UnixStream::pair().unwrap();
        drop(peer);
        let mut client = PendingRuntimeClient {
            stream,
            peer: RuntimePeerCredentials { pid: 42 },
            request,
            bytes_read: 0,
            deadline: Instant::now() + Duration::from_secs(1),
            permit: None,
        };
        super::service_mutation(&mut client, &mut state, now, &mut VecDeque::new());
        let (_, outcome, fresh) = state
            .runtime_transactions
            .admit(42, request, now + 1, true)
            .unwrap();
        assert_eq!(
            outcome,
            crate::runtime_transactions::Outcome::Finished(Err(libc::EINVAL))
        );
        assert!(!fresh);
    }

    #[test]
    fn rpc_launch_preserves_transaction_deadline_past_short_socket_attempt_timeout() {
        static OBSERVED_DEADLINE_NS: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        OBSERVED_DEADLINE_NS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut state = BrokerState {
            launches: crate::launch_pool::LaunchPool::new(crate::launch_worker::LaunchCalls {
                spawn: |_, _, deadline_ns| {
                    OBSERVED_DEADLINE_NS.store(
                        deadline_ns.unwrap_or(0),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    Err(libc::ENOENT)
                },
                charge_session: |_, _, _| Ok(()),
                report_lease: |_, _, _| Ok(()),
                bind_and_activate: |_, _, _| Ok(()),
                await_endpoint: |_, _| Ok(()),
                retire: |_, _| {},
            }),
            ..BrokerState::default()
        };
        state.programs.insert(
            String::from("chrome.desktop"),
            crate::ProgramMetadata {
                package_id: String::from("chrome"),
                desktop_file_id: String::from("chrome.desktop"),
                display_name: String::from("Google Chrome"),
                exec: String::from("/apps/chrome/chrome"),
                startup: runtime_control::StartupMode::None,
                weight_micros: DEFAULT_USER_TASK_WEIGHT_MICROS,
                logical_admin: false,
                console_hosted: false,
                args: vec![String::from("/apps/chrome/chrome")],
                env: Vec::new(),
                runtime_deps: Vec::new(),
                application_request: runtime_control::ApplicationRequest::NONE,
            },
        );
        let now = runtime_control::monotonic_nanos().unwrap();
        let mut request = RuntimeRequest {
            version: PROTOCOL_VERSION,
            op: OP_REQUEST_LAUNCH_PATH,
            target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
            transaction_id_hi: now,
            transaction_id_lo: 1,
            transaction_deadline_ns: now + super::MAX_TRANSACTION_LIFETIME_NS,
            deadline_ns: now + 5_000_000_000,
            ..RuntimeRequest::default()
        };
        let target = b"chrome.desktop";
        request.text_len = target.len() as u32;
        request.text[..target.len()].copy_from_slice(target);
        let (peer, server) = UnixStream::pair().unwrap();
        let mut client = PendingRuntimeClient {
            stream: server,
            peer: RuntimePeerCredentials { pid: 42 },
            request,
            bytes_read: 0,
            deadline: Instant::now() + Duration::from_secs(5),
            permit: None,
        };
        super::service_mutation(&mut client, &mut state, now, &mut VecDeque::new());
        drop(client);
        let mut reply = peer;
        assert_eq!(read_ack(&mut reply).status, -libc::EINPROGRESS);

        let wait_until = Instant::now() + Duration::from_secs(2);
        while OBSERVED_DEADLINE_NS.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            assert!(Instant::now() < wait_until, "worker must run");
            std::thread::sleep(Duration::from_millis(2));
        }
        let observed = OBSERVED_DEADLINE_NS.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            observed >= now + 120_000_000_000,
            "background launch job must inherit the transaction budget rather than the 5s socket attempt deadline (observed delta={}ns)",
            observed.saturating_sub(now),
        );
    }

    fn test_program(package: &str, deps: Vec<String>) -> crate::ProgramMetadata {
        crate::ProgramMetadata {
            package_id: package.to_owned(),
            desktop_file_id: format!("{package}.desktop"),
            display_name: package.to_owned(),
            exec: format!("/apps/{package}/{package}"),
            startup: runtime_control::StartupMode::None,
            weight_micros: DEFAULT_USER_TASK_WEIGHT_MICROS,
            logical_admin: false,
            console_hosted: false,
            args: Vec::new(),
            env: Vec::new(),
            runtime_deps: deps,
            application_request: runtime_control::ApplicationRequest::NONE,
        }
    }

    #[test]
    fn a_stalled_launch_does_not_block_an_independent_rpc_or_admit_a_duplicate() {
        use super::{Outcome, TransactionKey};
        use std::sync::{Condvar, Mutex};

        static RELEASE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
        static SPAWNS: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let mut calls = crate::spawn::launch_calls();
        calls.spawn = |entry, _, _| {
            SPAWNS.lock().unwrap().push(entry.package_id.clone());
            Ok(match entry.package_id.as_str() {
                "slow" => 101,
                "fast" => 102,
                "next" => 103,
                "dependent" => 104,
                _ => unreachable!(),
            })
        };
        calls.bind_and_activate = |pid, _, _| {
            if pid == 101 {
                let (lock, ready) = &RELEASE;
                let (released, _) = ready.wait_timeout_while(
                    lock.lock().unwrap(), Duration::from_secs(10), |released| !*released,
                ).unwrap();
                assert!(*released, "the other lane never completed");
            }
            Ok(())
        };
        calls.retire = |_, _| panic!("no launch should fail");
        let mut state = BrokerState {
            launches: crate::launch_pool::LaunchPool::new(calls),
            ..BrokerState::default()
        };
        state.running.insert(42, RunningProcess {
            pending_launch: None, pid: 42, package_id: "admin".into(),
            desktop_file_id: "admin.desktop".into(), display_name: "Admin".into(),
            exec: "/admin".into(), session_handle: 0, restart: false, logical_admin: true,
        });
        let (_, mut connections) = test_connections();
        let now = runtime_control::monotonic_nanos().unwrap();
        let key = |id_lo| TransactionKey { peer_pid: 42, id_hi: now, id_lo };
        let deadline = Instant::now() + Duration::from_secs(5);
        for (id, name) in [(1, "slow"), (1, "slow"), (2, "fast"), (3, "dependent"), (4, "next")] {
            let deps = if name == "dependent" { vec!["slow".into()] } else { vec![] };
            let program = test_program(name, deps);
            let target = program.desktop_file_id.clone();
            state.programs.insert(target.clone(), program);
            let mut request = RuntimeRequest {
                op: OP_REQUEST_LAUNCH_PATH, target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
                transaction_id_hi: now, transaction_id_lo: id,
                transaction_deadline_ns: now + 10_000_000_000,
                text_len: target.len() as u32, ..RuntimeRequest::default()
            };
            request.text[..target.len()].copy_from_slice(target.as_bytes());
            let (mut remote, stream) = UnixStream::pair().unwrap();
            let mut client = PendingRuntimeClient {
                stream, request, peer: RuntimePeerCredentials { pid: 42 },
                bytes_read: 0, deadline, permit: None,
            };
            super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
            assert_eq!(read_ack(&mut remote).status, -libc::EINPROGRESS);
        }
        assert_eq!(state.launches.active().count(), 2);
        assert_eq!(connections.launch_queue.len(), 2);
        assert!(!state.launches.has_capacity());
        let done = Some(Outcome::Finished(Ok(())));
        while state.runtime_transactions.outcome(key(4)) != done || !state.running.contains_key(&101) {
            assert!(Instant::now() < deadline, "independent launch stalled");
            crate::spawn::service_launch_worker(&mut state);
            super::service_queued_rpc_launches(&mut connections, &mut state);
            std::thread::yield_now();
        }
        assert_eq!(state.runtime_transactions.outcome(key(1)), Some(Outcome::Admitted));
        assert_eq!(state.runtime_transactions.outcome(key(2)), done);
        assert_eq!(state.runtime_transactions.outcome(key(3)), Some(Outcome::Queued));
        assert_eq!(connections.launch_queue.len(), 1);
        assert!(!crate::catalog::running_packages(&state).contains("slow"));
        assert!(!state.running.wire().programs.iter().any(|p| p.pid == 101));
        *RELEASE.0.lock().unwrap() = true;
        RELEASE.1.notify_one();
        while state.runtime_transactions.outcome(key(3)) != done {
            assert!(Instant::now() < deadline, "dependency did not resume");
            crate::spawn::service_launch_worker(&mut state);
            super::service_queued_rpc_launches(&mut connections, &mut state);
            std::thread::yield_now();
        }
        assert_eq!(state.runtime_transactions.outcome(key(1)), done);
        assert!(state.running.wire().programs.iter().any(|p| p.pid == 101));
        let mut spawned = SPAWNS.lock().unwrap().clone();
        spawned.sort();
        assert_eq!(spawned, ["dependent", "fast", "next", "slow"]);
    }

    #[test]
    fn a_launch_missing_its_dependency_waits_and_resumes_when_the_dependency_appears() {
        use super::Outcome;
        let (_, mut connections) = test_connections();
        let mut state = BrokerState {
            launches: crate::launch_pool::LaunchPool::new(crate::launch_worker::LaunchCalls {
                spawn: |_, _, _| Err(libc::ENOENT),
                charge_session: |_, _, _| Ok(()),
                report_lease: |_, _, _| Ok(()),
                bind_and_activate: |_, _, _| Ok(()),
                await_endpoint: |_, _| Ok(()),
                retire: |_, _| {},
            }),
            ..BrokerState::default()
        };
        state.programs.insert(
            String::from("app.desktop"),
            test_program("app", vec![String::from("base")]),
        );
        let now = runtime_control::monotonic_nanos().unwrap();
        let mut request = RuntimeRequest {
            version: PROTOCOL_VERSION,
            op: OP_REQUEST_LAUNCH_PATH,
            target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
            transaction_id_hi: now,
            transaction_id_lo: 7,
            transaction_deadline_ns: now + 60_000_000_000,
            deadline_ns: now + 5_000_000_000,
            ..RuntimeRequest::default()
        };
        request.text_len = b"app.desktop".len() as u32;
        request.text[..b"app.desktop".len()].copy_from_slice(b"app.desktop");
        let (mut remote, stream) = UnixStream::pair().unwrap();
        let mut client = PendingRuntimeClient {
            stream,
            peer: RuntimePeerCredentials { pid: 42 },
            request,
            bytes_read: 0,
            deadline: Instant::now() + Duration::from_secs(5),
            permit: None,
        };
        let key = super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
        assert_eq!(key, None);
        let key = connections.launch_queue.front().unwrap().key;
        // Not an EAGAIN refusal the client must re-ask: the transaction is
        // queued and keeps its identity.
        assert_eq!(read_ack(&mut remote).status, -libc::EINPROGRESS);
        assert_eq!(connections.launch_queue.len(), 1);
        for _ in 0..3 {
            assert!(!super::service_queued_rpc_launches(&mut connections, &mut state));
            assert_eq!(connections.launch_queue.len(), 1);
            assert_eq!(state.runtime_transactions.outcome(key), Some(Outcome::Queued));
        }
        // The dependency's own launch finishing is the producer edge. Host
        // tests cannot authenticate the peer through the service registry, so
        // the resumed entry is finished by authorization; the point is that it
        // is only attempted once the dependency exists, and never as EAGAIN.
        state.launched_once.insert(String::from("base"));
        assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
        assert!(connections.launch_queue.is_empty());
        let outcome = state.runtime_transactions.outcome(key);
        assert!(matches!(outcome, Some(Outcome::Finished(Err(err))) if err != libc::EAGAIN), "{outcome:?}");
    }

    #[test]
    fn a_queued_launch_revalidates_its_current_catalog_dependencies() {
        use super::{Outcome, QueuedRpcLaunch};
        let (_, mut connections) = test_connections();
        let mut state = BrokerState {
            launches: crate::launch_pool::LaunchPool::new(crate::launch_worker::LaunchCalls {
                spawn: |_, _, _| panic!("a stale dependency snapshot cannot authorize launch"),
                charge_session: |_, _, _| unreachable!(),
                report_lease: |_, _, _| unreachable!(),
                bind_and_activate: |_, _, _| unreachable!(),
                await_endpoint: |_, _| unreachable!(),
                retire: |_, _| unreachable!(),
            }),
            ..BrokerState::default()
        };
        state.running.insert(42, crate::RunningProcess {
            pending_launch: None,
            pid: 42, package_id: "requester".into(), desktop_file_id: "requester.desktop".into(),
            display_name: "Requester".into(), exec: "/requester".into(),
            session_handle: 0, restart: false, logical_admin: true,
        });
        state.programs.insert("app.desktop".into(), test_program("app", vec!["new".into()]));
        state.launched_once.insert("old".into());
        let now = runtime_control::monotonic_nanos().unwrap();
        let target = b"app.desktop";
        let mut request = RuntimeRequest {
            op: OP_REQUEST_LAUNCH_PATH,
            target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
            transaction_id_hi: now,
            transaction_id_lo: 1,
            transaction_deadline_ns: now + 5_000_000_000,
            text_len: target.len() as u32,
            ..RuntimeRequest::default()
        };
        request.text[..target.len()].copy_from_slice(target);
        let (key, _, _) = state.runtime_transactions.admit(42, request, now, false).unwrap();
        connections.launch_queue.push_back(QueuedRpcLaunch {
            request,
            peer: RuntimePeerCredentials { pid: 42 },
            key,
            deadline: Instant::now() + Duration::from_secs(5),
            package_id: "app".into(),
            desktop_file_id: "app.desktop".into(),
            runtime_deps: vec!["old".into()],
        });
        assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
        assert_eq!(state.runtime_transactions.outcome(key), Some(Outcome::Finished(Err(libc::EAGAIN))));
        assert!(state.launches.active().next().is_none());
    }

    #[test]
    fn a_launch_waiting_for_a_dependency_never_outlives_its_transaction_deadline() {
        use super::Outcome;
        let (_, mut connections) = test_connections();
        let mut state = BrokerState::default();
        state.programs.insert(
            String::from("app.desktop"),
            test_program("app", vec![String::from("base")]),
        );
        let now = runtime_control::monotonic_nanos().unwrap();
        let mut request = RuntimeRequest {
            version: PROTOCOL_VERSION,
            op: OP_REQUEST_LAUNCH_PATH,
            target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
            transaction_id_hi: now,
            transaction_id_lo: 8,
            transaction_deadline_ns: now + 60_000_000_000,
            deadline_ns: now + 5_000_000_000,
            ..RuntimeRequest::default()
        };
        request.text_len = b"app.desktop".len() as u32;
        request.text[..b"app.desktop".len()].copy_from_slice(b"app.desktop");
        let (_remote, stream) = UnixStream::pair().unwrap();
        let mut client = PendingRuntimeClient {
            stream,
            peer: RuntimePeerCredentials { pid: 42 },
            request,
            bytes_read: 0,
            deadline: Instant::now() + Duration::from_secs(5),
            permit: None,
        };
        super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
        let queued = connections.launch_queue.front_mut().unwrap();
        let key = queued.key;
        queued.deadline = Instant::now();
        assert!(connections.earliest_watch_deadline().is_some());
        assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
        assert_eq!(state.runtime_transactions.outcome(key), Some(Outcome::Finished(Err(libc::ETIMEDOUT))));
    }

    #[test]
    fn malformed_listener_path_is_rejected_before_opening_any_socket() {
        assert_eq!(bind_listener("bad\0path").err(), Some(libc::EINVAL));
    }

    #[test]
    fn dispatch_failure_classifies_prewrite_rejection_separately_from_started_reply() {
        let (mut stream, _peer) = UnixStream::pair().expect("socket pair");
        let mut state = BrokerState::default();
        let denied = RuntimeRequest {
            op: 0,
            target_kind: 0,
            ..RuntimeRequest::default()
        };
        assert_eq!(
            dispatch_request(&mut stream, denied, &mut state),
            Err((libc::EINVAL, false)),
            "policy rejection must still receive a terminal error envelope",
        );
        // Snapshot begins writing immediately. A disconnected peer is used
        // to force an I/O error after the response path is entered.
        drop(_peer);
        let snapshot = RuntimeRequest {
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        assert!(
            matches!(
                dispatch_request(&mut stream, snapshot, &mut state),
                Err((_, true))
            ),
            "write failure must never trigger a second reply frame",
        );
    }

    #[test]
    fn only_ui_bootstrap_or_private_smp_qualification_may_launch_before_ui_ready() {
        let ordinary = LaunchEntry {
            package_id: String::from("settings"),
            desktop_file_id: String::from("settings.desktop"),
            display_name: String::from("Settings"),
            exec: String::from("apps/settings/settings.elf"),
            runtime_deps: Vec::new(),
            restart: false,
            weight_micros: DEFAULT_USER_TASK_WEIGHT_MICROS,
            logical_admin: false,
            console_hosted: false,
            args: Vec::new(),
            env: Vec::new(),
            application_request: runtime_control::ApplicationRequest::NONE,
            private_smp_qualification: None,
        };
        assert!(!launch_may_precede_ui_ready(&ordinary));

        let mut ui_server = ordinary.clone();
        ui_server.exec = String::from(UI_SERVER_EXEC_PATH);
        assert!(launch_may_precede_ui_ready(&ui_server));

        let contract = KvmSmpQualificationContract {
            workers: 1,
            work_units: 1_000_000,
            deadline_ms: 5_000,
        };
        let mut entries = Vec::new();
        inject_kvm_smp_qualification_launch(&mut entries, Some(contract))
            .expect("inject exact private launch");
        let private = entries.pop().expect("private launch");
        assert!(launch_may_precede_ui_ready(&private));

        let mut forged = private;
        forged.exec = ordinary.exec;
        assert!(!launch_may_precede_ui_ready(&forged));
    }

    #[test]
    fn partial_background_client_never_busy_waits_the_policy_loop() {
        let (mut sender, receiver) = UnixStream::pair().expect("socket pair");
        sender.set_nonblocking(true).expect("sender nonblocking");
        receiver
            .set_nonblocking(true)
            .expect("receiver nonblocking");
        let request = RuntimeRequest {
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        let bytes = crate::util::as_bytes(&request);
        let split = bytes.len() / 2;
        sender
            .write_all(&bytes[..split])
            .expect("first request half");
        let mut client = PendingRuntimeClient {
            stream: receiver,
            peer: RuntimePeerCredentials {
                pid: std::process::id() as i32,
            },
            request: RuntimeRequest::default(),
            bytes_read: 0,
            deadline: Instant::now() + SERVICE_REQUEST_TIMEOUT,
            permit: None,
        };

        assert_eq!(
            read_request_progress(&mut client).expect("partial request"),
            RequestReadProgress::Pending
        );
        assert_eq!(client.bytes_read, split);

        sender
            .write_all(&bytes[split..])
            .expect("second request half");
        assert_eq!(
            read_request_progress(&mut client).expect("complete request"),
            RequestReadProgress::Complete
        );
        assert_eq!(client.request.op, OP_SNAPSHOT_RUNNING_PROGRAMS);
    }

    /// Build a watch request the way a client would, carrying the digest the
    /// caller believes in.
    fn watch_client(stream: UnixStream, known_digest: u64, wait_ms: u16) -> PendingRuntimeClient {
        PendingRuntimeClient {
            stream,
            peer: RuntimePeerCredentials {
                pid: std::process::id() as i32,
            },
            request: RuntimeRequest {
                op: OP_WATCH_RUNNING_PROGRAMS,
                target_value: known_digest,
                wait_ms,
                ..RuntimeRequest::default()
            },
            bytes_read: 0,
            deadline: Instant::now() + SERVICE_REQUEST_TIMEOUT,
            permit: None,
        }
    }

    fn state_running(pids: &[i32]) -> BrokerState {
        let mut state = BrokerState::default();
        for pid in pids {
            state.running.insert(
                *pid,
                RunningProcess {
                    pending_launch: None,
                    pid: *pid,
                    package_id: format!("pkg{pid}"),
                    desktop_file_id: format!("pkg{pid}.desktop"),
                    display_name: format!("Program {pid}"),
                    exec: format!("apps/pkg{pid}/pkg{pid}.elf"),
                    session_handle: 0,
                    restart: false,
                    logical_admin: false,
                },
            );
        }
        state
    }

    #[test]
    fn reused_watch_snapshot_drops_exited_processes_and_refreshes_live_fields() {
        let mut state = state_running(&[12, 11]);
        let original = state.running.wire();
        assert_eq!(original.programs.iter().map(|program| program.pid).collect::<Vec<_>>(), vec![11, 12]);
        assert!(std::ptr::eq(original, state.running.wire()));
        assert_eq!(original.digest, super::running_programs_digest(&original.programs));
        let digest = original.digest;
        state.running.remove(&11);
        let removed = state.running.wire();
        assert_eq!(removed.programs.len(), 1);
        assert_eq!(removed.programs[0].pid, 12);
        assert_ne!(removed.digest, digest);
        let digest = removed.digest;
        state.running.get_mut(&12).unwrap().display_name = String::from("Renamed");
        let changed = state.running.wire();
        assert_eq!(&changed.programs[0].display_name[..7], b"Renamed");
        assert_ne!(changed.digest, digest);
        assert_eq!(changed.digest, super::running_programs_digest(&changed.programs));
        state.running.clear();
        assert!(state.running.wire().programs.is_empty());
    }

    #[test]
    fn cached_running_projection_preserves_wire_capacity_and_order_on_insert() {
        let pids: Vec<i32> = (2..=70).rev().collect();
        let mut state = state_running(&pids);
        assert_eq!(state.running.wire().programs.len(), super::MAX_RUNTIME_PROGRAMS);
        assert_eq!(state.running.wire().programs[0].pid, 2);
        let old = state.running.wire().digest;
        let mut earlier = state.running.get(&2).unwrap().clone();
        earlier.pid = 1;
        state.running.insert(1, earlier);
        let new = state.running.wire();
        assert_eq!(new.programs.len(), super::MAX_RUNTIME_PROGRAMS);
        assert_eq!(new.programs[0].pid, 1);
        assert_eq!(new.programs.last().unwrap().pid, super::MAX_RUNTIME_PROGRAMS as u64);
        assert_ne!(new.digest, old);
        assert_eq!(new.digest, super::running_programs_digest(&new.programs));
    }

    #[test]
    #[ignore = "manual running-watch steady-state microbenchmark"]
    fn running_watch_projection_benchmark() {
        const SAMPLES: usize = 4096;
        fn trial(mut work: impl FnMut()) -> [u128; 3] {
            let mut samples = [0; SAMPLES];
            for _ in 0..100 { work(); }
            for sample in &mut samples {
                let start = Instant::now();
                work();
                *sample = start.elapsed().as_nanos();
            }
            samples.sort_unstable();
            [samples[(SAMPLES * 50).div_ceil(100)-1],
             samples[(SAMPLES * 99).div_ceil(100)-1],
             samples[SAMPLES-1]]
        }
        for n in [1_i32, 8, super::MAX_RUNTIME_PROGRAMS as i32] {
            let pids: Vec<_> = (1..=n).collect();
            let state = state_running(&pids);
            let mut scratch = Vec::new();
            for reverse in [false, true] {
                let mut old = || {
                    std::hint::black_box(&state.running).project_into(&mut scratch);
                    std::hint::black_box(super::running_programs_digest(&scratch));
                };
                let mut cached = || {
                    std::hint::black_box(std::hint::black_box(&state.running).wire().digest);
                };
                let (baseline, candidate) = if reverse {
                    let c = trial(&mut cached); (trial(&mut old), c)
                } else {
                    let b = trial(&mut old); (b, trial(&mut cached))
                };
                eprintln!("runtimed watch entries={n} reversed={reverse} base={baseline:?} cached={candidate:?} ns p50/p99/max");
            }
        }
    }

    fn peer_has_reply(stream: &UnixStream) -> bool {
        let mut probe = [0_u8; 1];
        stream.set_nonblocking(true).expect("nonblocking probe");
        !matches!(
            (&mut &*stream).read(&mut probe),
            Err(err) if err.kind() == ErrorKind::WouldBlock
        )
    }

    #[test]
    fn a_watch_that_matches_the_running_set_is_held_rather_than_answered() {
        let state = state_running(&[11, 12]);
        let digest = super::running_programs_digest(&state.running.wire().programs);
        let (peer, server) = UnixStream::pair().expect("socket pair");
        let mut watchers = VecDeque::new();

        super::begin_running_program_watch(
            watch_client(server, digest, 1_000),
            &state,
            &mut watchers,
        );

        assert_eq!(watchers.len(), 1, "a matching watch must be retained");
        assert!(
            !peer_has_reply(&peer),
            "holding the reply is the whole point; answering it restores the poll"
        );
    }

    #[test]
    fn a_watch_holding_a_stale_digest_is_answered_without_parking() {
        let state = state_running(&[11]);
        let (peer, server) = UnixStream::pair().expect("socket pair");
        let mut watchers = VecDeque::new();

        super::begin_running_program_watch(watch_client(server, 0, 1_000), &state, &mut watchers);

        assert!(watchers.is_empty(), "a ready answer must never park");
        assert!(peer_has_reply(&peer));
    }

    #[test]
    fn a_change_to_the_running_set_answers_every_parked_watch() {
        let mut state = state_running(&[11]);
        let digest = super::running_programs_digest(&state.running.wire().programs);
        let (_acceptor, mut connections) = test_connections();
        let peers = (0..3)
            .map(|_| {
                let (peer, server) = UnixStream::pair().expect("socket pair");
                super::begin_running_program_watch(
                    watch_client(server, digest, 60_000),
                    &state,
                    &mut connections.watchers,
                );
                peer
            })
            .collect::<Vec<_>>();
        assert_eq!(connections.watchers.len(), 3);
        assert!(
            !super::service_running_program_watchers(&mut connections, &state),
            "an unchanged set owes nobody an answer"
        );

        state = state_running(&[11, 12]);
        assert!(super::service_running_program_watchers(
            &mut connections,
            &state
        ));
        assert!(connections.watchers.is_empty());
        for peer in &peers {
            assert!(peer_has_reply(peer));
        }
    }

    #[test]
    fn an_expired_park_re_arms_the_watcher_instead_of_holding_it_forever() {
        let state = state_running(&[11]);
        let digest = super::running_programs_digest(&state.running.wire().programs);
        let (_acceptor, mut connections) = test_connections();
        let (peer, server) = UnixStream::pair().expect("socket pair");
        // A zero budget is the shortest legal park: the caller is told nothing
        // changed rather than left unable to distinguish that from a hang.
        super::begin_running_program_watch(
            watch_client(server, digest, 0),
            &state,
            &mut connections.watchers,
        );
        assert_eq!(connections.watchers.len(), 1);

        assert!(super::service_running_program_watchers(
            &mut connections,
            &state
        ));
        assert!(connections.watchers.is_empty());
        assert!(peer_has_reply(&peer));
    }

    #[test]
    fn the_watcher_budget_degrades_to_an_immediate_answer_rather_than_pinning_descriptors() {
        let state = state_running(&[11]);
        let digest = super::running_programs_digest(&state.running.wire().programs);
        let mut watchers = VecDeque::new();
        let _held = (0..super::MAX_RUNTIME_WATCHERS)
            .map(|_| {
                let (peer, server) = UnixStream::pair().expect("socket pair");
                super::begin_running_program_watch(
                    watch_client(server, digest, 60_000),
                    &state,
                    &mut watchers,
                );
                peer
            })
            .collect::<Vec<_>>();
        assert_eq!(watchers.len(), super::MAX_RUNTIME_WATCHERS);

        let (peer, server) = UnixStream::pair().expect("socket pair");
        super::begin_running_program_watch(
            watch_client(server, digest, 60_000),
            &state,
            &mut watchers,
        );

        assert_eq!(
            watchers.len(),
            super::MAX_RUNTIME_WATCHERS,
            "the budget is a ceiling on pinned descriptors, not a queue"
        );
        assert!(peer_has_reply(&peer));
    }

    #[test]
    fn runtime_control_mutations_require_live_uiserver_or_logical_admin() {
        for op in [
            OP_SNAPSHOT_RUNNING_PROGRAMS,
            OP_WATCH_RUNNING_PROGRAMS,
            OP_REQUEST_LAUNCH_PATH,
            OP_REQUEST_TERMINATE,
        ] {
            assert!(runtime_request_role_authorized(op, true, false));
            assert!(runtime_request_role_authorized(op, false, true));
            assert!(!runtime_request_role_authorized(op, false, false));
        }

        assert!(runtime_request_role_authorized(
            OP_NOTIFY_READY,
            true,
            false
        ));
        assert!(!runtime_request_role_authorized(
            OP_NOTIFY_READY,
            false,
            true
        ));
        assert!(!runtime_request_role_authorized(u16::MAX, true, true));
    }

    fn test_connections() -> (
        std::sync::mpsc::SyncSender<PendingRuntimeClient>,
        RuntimeConnections,
    ) {
        let (sender, receiver) =
            std::sync::mpsc::sync_channel(crate::classes::READY_QUEUE_CAPACITY);
        (sender, RuntimeConnections::from_receiver(receiver))
    }

    fn leaked_limits() -> &'static crate::classes::ClassLimits {
        Box::leak(Box::new(crate::classes::ClassLimits::new()))
    }

    /// A complete request whose client deadline has already lapsed, holding a
    /// real class slot: the cheapest request the broker can serve (it answers
    /// `ETIMEDOUT` without touching any service).
    fn lapsed_ready_client(
        limits: &'static crate::classes::ClassLimits,
    ) -> (UnixStream, PendingRuntimeClient) {
        let (peer, server) = UnixStream::pair().expect("socket pair");
        let permit = limits
            .queue(crate::classes::RequestClass::Query)
            .try_acquire()
            .expect("query slot");
        (
            peer,
            PendingRuntimeClient {
                stream: server,
                peer: RuntimePeerCredentials { pid: 1 },
                request: RuntimeRequest::default(),
                bytes_read: 0,
                deadline: Instant::now() - Duration::from_millis(1),
                permit: Some(permit),
            },
        )
    }

    fn status_of(peer: &mut UnixStream) -> i32 {
        let mut response = RuntimeResponse::default();
        peer.read_exact(crate::util::as_bytes_mut(&mut response))
            .expect("reply frame");
        response.status
    }

    #[test]
    fn exact_watch_ignores_other_transactions_and_replies_on_terminal_publication() {
        use super::{Outcome, REQUEST_FLAG_QUERY, TransactionWatch};
        let (_, mut connections) = test_connections();
        let mut state = BrokerState::default();
        let now = runtime_control::monotonic_nanos().unwrap() + 1;
        let mut request = RuntimeRequest {
            op: OP_REQUEST_TERMINATE,
            transaction_id_hi: now,
            transaction_id_lo: 1,
            transaction_deadline_ns: now + 1_000_000_000,
            ..RuntimeRequest::default()
        };
        let (key, _, true) = state.runtime_transactions.admit(7, request, now, false).unwrap() else {
            panic!("fresh request expected");
        };
        let other = RuntimeRequest { transaction_id_lo: 2, ..request };
        let (other_key, _, _) = state.runtime_transactions.admit(7, other, now, false).unwrap();
        request.flags = REQUEST_FLAG_QUERY;
        request.wait_ms = 500;
        assert_eq!(state.runtime_transactions.admit(7, request, now, true), Ok((key, Outcome::Queued, false)));
        assert_eq!(state.runtime_transactions.admit(8, request, now, true), Err(libc::ENOENT));
        let (mut peer, stream) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        connections.transactions.push_back(TransactionWatch { stream, key, op: request.op, deadline });
        assert_eq!(connections.earliest_watch_deadline(), Some(deadline));
        state.runtime_transactions.finish(other_key, Outcome::Finished(Ok(())));
        assert!(!super::service_transaction_watchers(&mut connections, &state));
        state.runtime_transactions.finish(key, Outcome::Admitted);
        assert!(!super::service_transaction_watchers(&mut connections, &state));
        state.runtime_transactions.finish(key, Outcome::Finished(Err(libc::EPERM)));
        assert!(super::service_transaction_watchers(&mut connections, &state));
        let response = read_ack(&mut peer);
        assert_eq!(response.op, request.op);
        assert_eq!(response.status, -libc::EPERM);
        assert_eq!(connections.earliest_watch_deadline(), None);
    }

    #[test]
    fn local_launch_contention_keeps_the_same_transaction_until_its_deadline() {
        use super::{Outcome, QueuedRpcLaunch};
        let (_, mut connections) = test_connections();
        let mut state = BrokerState::default();
        let now = runtime_control::monotonic_nanos().unwrap() + 1;
        let request = RuntimeRequest {
            op: OP_REQUEST_LAUNCH_PATH,
            transaction_id_hi: now,
            transaction_id_lo: 1,
            transaction_deadline_ns: now + 10_000_000_000,
            ..RuntimeRequest::default()
        };
        let (first, _, _) = state.runtime_transactions.admit(42, request, now, false).unwrap();
        let peer = RuntimePeerCredentials { pid: 42 };
        connections.launch_queue.push_back(QueuedRpcLaunch {
            request, peer, key: first, deadline: Instant::now(), runtime_deps: Vec::new(),
            package_id: "first".into(), desktop_file_id: "first.desktop".into(),
        });
        state.programs.insert(String::from("chrome.desktop"), test_program("chrome", Vec::new()));
        let mut request = request;
        request.target_kind = crate::LAUNCH_TARGET_NEW_SESSION;
        request.text_len = b"chrome.desktop".len() as u32;
        request.text[..b"chrome.desktop".len()].copy_from_slice(b"chrome.desktop");
        let second = RuntimeRequest { transaction_id_lo: 2, ..request };
        let (mut remote, stream) = UnixStream::pair().unwrap();
        let mut client = PendingRuntimeClient {
            stream, peer, request: second, bytes_read: 0,
            deadline: Instant::now() + Duration::from_secs(1), permit: None,
        };
        // Neither the initial submit nor a replay can overtake the first
        // queued launch or turn an exact pending identity into new work.
        for _ in 0..2 {
            super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
            assert_eq!(read_ack(&mut remote).status, -libc::EINPROGRESS);
            assert_eq!(connections.launch_queue.len(), 2);
        }
        let queued = connections.launch_queue.back_mut().unwrap();
        let second_key = queued.key;
        queued.deadline = Instant::now();
        assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
        assert_eq!(state.runtime_transactions.outcome(first), Some(Outcome::Finished(Err(libc::ETIMEDOUT))));
        assert_eq!(state.runtime_transactions.outcome(second_key), Some(Outcome::Finished(Err(libc::ETIMEDOUT))));
        assert!(connections.launch_queue.is_empty());
        assert!(state.launches.active().next().is_none());
    }

    #[test]
    fn an_empty_hand_over_never_holds_up_the_broker_turn() {
        // The ingress thread owns every wait. With nothing handed over, the
        // broker's phase returns at once and reports no work and no backlog.
        let (_ingress, receiver) = std::sync::mpsc::sync_channel(1);
        let mut connections = RuntimeConnections::from_receiver(receiver);
        let mut state = BrokerState::default();
        let started = Instant::now();
        assert_eq!(
            super::service_listener(&mut connections, &mut state),
            crate::turn::Served::IDLE
        );
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn a_served_request_releases_its_class_slot_and_is_answered() {
        let limits = leaked_limits();
        let (_ingress, receiver) =
            std::sync::mpsc::sync_channel(crate::classes::READY_QUEUE_CAPACITY);
        let mut connections = RuntimeConnections::from_receiver(receiver);
        let (mut peer, client) = lapsed_ready_client(limits);
        _ingress.send(client).expect("queue");
        let class = limits.queue(crate::classes::RequestClass::Query);
        assert_eq!(class.in_flight(), 1);
        let mut state = BrokerState::default();
        let served = super::service_listener(&mut connections, &mut state);
        assert!(served.did_work && !served.more);
        assert_eq!(status_of(&mut peer), -libc::ETIMEDOUT);
        assert_eq!(class.in_flight(), 0, "serving frees the slot for the next request");
    }

    #[test]
    fn a_socket_burst_is_served_in_budgeted_turns_and_requeues() {
        let limits = leaked_limits();
        let (ingress, receiver) =
            std::sync::mpsc::sync_channel(crate::classes::READY_QUEUE_CAPACITY);
        let mut connections = RuntimeConnections::from_receiver(receiver);
        let total = crate::classes::SOCKET_REQUEST_BUDGET + 3;
        let mut peers = Vec::new();
        for _ in 0..total {
            let (peer, client) = lapsed_ready_client(limits);
            peers.push(peer);
            ingress.send(client).expect("queue");
        }
        let mut state = BrokerState::default();
        let first = super::service_listener(&mut connections, &mut state);
        assert_eq!(first, crate::turn::Served { did_work: true, more: true });
        let answered = peers.iter().filter(|peer| peer_has_reply(peer)).count();
        assert_eq!(
            answered,
            crate::classes::SOCKET_REQUEST_BUDGET,
            "one turn serves exactly its budget, so the other sources get their share"
        );
        let second = super::service_listener(&mut connections, &mut state);
        assert_eq!(second, crate::turn::Served { did_work: true, more: false });
        assert_eq!(
            limits.queue(crate::classes::RequestClass::Query).in_flight(),
            0
        );
    }

    fn ready_request() -> RuntimeRequest {
        RuntimeRequest {
            version: PROTOCOL_VERSION,
            op: OP_NOTIFY_READY,
            target_kind: READY_COMPONENT_UI_SERVER,
            ..RuntimeRequest::default()
        }
    }

    fn read_ack(peer: &mut UnixStream) -> RuntimeResponse {
        let mut response = RuntimeResponse::default();
        peer.read_exact(super::super::util::as_bytes_mut(&mut response))
            .expect("ack frame");
        response
    }

    #[test]
    fn ui_ready_is_recorded_and_then_acknowledged() {
        let (mut peer, mut server) = UnixStream::pair().expect("socket pair");
        let mut state = BrokerState::default();
        assert!(!state.ui_ready);
        handle_ready(&mut server, &mut state, ready_request()).expect("handled");
        assert!(state.ui_ready, "the edge is recorded before the ack leaves");
        drop(server); // an absent ack must read as EOF, never as a hang
        let ack = read_ack(&mut peer);
        assert_eq!(ack.version, PROTOCOL_VERSION);
        assert_eq!(ack.op, OP_NOTIFY_READY);
        assert_eq!((ack.status, ack.count), (0, 0));
    }

    #[test]
    fn a_retried_ui_ready_is_idempotent_and_acknowledged_again() {
        let mut state = BrokerState::default();
        for _ in 0..2 {
            let (mut peer, mut server) = UnixStream::pair().expect("socket pair");
            handle_ready(&mut server, &mut state, ready_request()).expect("handled");
            drop(server);
            assert_eq!(read_ack(&mut peer).status, 0);
            assert!(state.ui_ready);
        }
    }

    #[test]
    fn a_client_that_closed_before_the_ack_still_leaves_the_edge_recorded() {
        let (peer, mut server) = UnixStream::pair().expect("socket pair");
        drop(peer);
        let mut state = BrokerState::default();
        handle_ready(&mut server, &mut state, ready_request()).expect("not fatal");
        assert!(state.ui_ready);
    }

    #[test]
    fn ui_ready_for_an_unknown_component_is_refused_without_recording() {
        let (_peer, mut server) = UnixStream::pair().expect("socket pair");
        let mut state = BrokerState::default();
        let mut request = ready_request();
        request.target_kind = READY_COMPONENT_UI_SERVER + 1;
        assert_eq!(
            handle_ready(&mut server, &mut state, request),
            Err(libc::EOPNOTSUPP)
        );
        assert!(!state.ui_ready);
    }

    #[test]
    fn storage_not_ready_launches_back_off_without_disabling_the_program() {
        assert_eq!(
            launch_retry_backoff(libc::EAGAIN, 1),
            STORAGE_NOT_READY_RETRY_BACKOFF
        );
        assert_eq!(launch_retry_backoff(libc::ETIMEDOUT, 1), RETRY_BACKOFF);
        assert_eq!(
            launch_retry_backoff(libc::EIO, 64),
            MAX_LAUNCH_RETRY_BACKOFF
        );
    }
}
