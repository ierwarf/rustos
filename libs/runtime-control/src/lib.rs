//! Client RPC transport and signed registry interface for `runtimed`.
//!
//! - **Owner:** `runtime-control` owns the client-side `runtimed` Unix RPC wire discipline and delegates signed catalog parsing to `registry`.
//! - **Boundary:** Server replies, socket readiness, and caller paths are untrusted until opcode, version, status, payload-count, and byte-range checks succeed.
//! - **Lifecycle:** Each RPC opens a nonblocking Unix stream bounded by one monotonic deadline and completes or returns an explicit errno/outcome.
//! - **Concurrency:** Stateless client handles; transaction IDs advance via `AtomicU64` without shared mutable session state.
//! - **Failure:** Short/late/malformed replies, overflowed counts, and busy refusals fail closed with explicit `MutationOutcome` or errno values.
//! - **Forbidden:** No `thread::yield_now()` busy-wait loops, no unacknowledged write-as-success paths, and no unbounded snapshot counts.
//! - **Evidence:** `runtime-control` unit tests, `verification` Kani proofs, and `formal/verus-proof-kernel/runtime_response.rs`.

use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use rustos_user_abi::application_request::ApplicationRequest;

pub(crate) const RPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
const LAUNCH_TRANSACTION_TIMEOUT: Duration =
    Duration::from_nanos(protocol::MAX_TRANSACTION_LIFETIME_NS);

mod config_snapshot;
mod external_apps;
pub mod protocol;
mod registry;

pub use config_snapshot::read_bounded_config_snapshot;
pub use external_apps::{
    load_external_app_entries, merge_external_entries, ExternalAppScan, EXTERNAL_APPS_DIR,
    EXTERNAL_APP_MANIFEST,
};
pub use registry::{
    load_desktop_program_entries, load_runtime_default_env, load_runtime_launch_program_entries,
    load_startup_entries, read_desktop_registry_snapshot, DesktopProgramEntry, RuntimeEnvScope,
    StartupEntry, StartupMode, DEFAULT_APPLICATIONS_DIR, DEFAULT_DESKTOP_REGISTRY_PATH,
    DEFAULT_RUNTIME_ENV_REGISTRY_PATH, DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH,
    DEFAULT_STARTUP_REGISTRY_PATH,
};
use registry::parse_desktop_registry_entry;
#[cfg(test)]
use registry::{
    parse_desktop_program_entry, parse_exec_tokens, parse_startup_registry_entry,
};
pub use protocol::RuntimeRunningProgram;
use protocol::{
    op_carries_program_payload, running_programs_digest, RuntimeRequest, RuntimeResponse,
    LAUNCH_TARGET_NEW_SESSION, MAX_REQUEST_PATH_BYTES, MAX_RUNTIME_PROGRAMS,
    NO_RUNNING_PROGRAMS_DIGEST, OP_NOTIFY_READY, OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE,
    OP_SNAPSHOT_RUNNING_PROGRAMS, OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION,
    READY_COMPONENT_UI_SERVER, REQUEST_FLAG_QUERY, RUNTIME_WATCH_MAX_WAIT_MS, TERMINATE_TARGET_PID,
    TERMINATE_TARGET_SESSION,
};

pub const DEFAULT_RUNTIME_SOCKET_PATH: &str = "/run/runtimed.sock";

/// A mutation identity retained by the caller for retry and outcome queries.
/// Reusing this object never requests a second side effect.
#[derive(Clone, Debug)]
pub struct RuntimeTransaction {
    request: RuntimeRequest,
}

/// A validated server outcome is distinct from a lost or malformed reply.
///
/// # Mapping to the shared vocabulary
/// `rustos_user_abi::outcome::OperationPhase` is the four-phase answer every
/// service mutation gives. The wire carries the finer client-side distinctions
/// below, and [`MutationOutcome::phase`] is the one definition of how they fold:
///
/// | `MutationOutcome` | `OperationPhase` | what the caller does |
/// |---|---|---|
/// | `Committed` | `Committed` | done; a repeat returns the same record |
/// | `Pending` | `Prepared` | accepted and queued or running; **query** the same identity |
/// | `Rejected(err)` | `NotAccepted` | the server refused or definitively failed; no effect |
/// | `Unknown(err)` | `Unknown` | the server cannot attest; query, never assume rollback |
/// | `Transport(err)` | `Unknown` | **this client** saw no valid reply; query the same identity |
///
/// `Transport` is a statement about the client's reply path, not the server's
/// state, so it is `Unknown` until a query answers. `Pending` is "queued or
/// prepared": the broker has recorded the identity (`EINPROGRESS` before the
/// worker starts, `EALREADY` once it runs) and the effect has not committed.
///
/// `Rejected` is `NotAccepted` for the *effect*; whether the *identity* may be
/// reused depends on where the refusal happened. `EBUSY` from the socket's
/// admission limits (see `runtimed`'s `classes`) happens before any record
/// exists, so the identity is still fresh. A refusal the broker recorded
/// (including its own `EBUSY` while a launch or termination runs) is replayed
/// verbatim for that identity, so a caller that wants another attempt submits
/// a new transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationOutcome {
    Committed,
    Pending,
    Rejected(i32),
    Unknown(i32),
    Transport(i32),
}

impl MutationOutcome {
    /// The shared phase this outcome reports; see the type documentation.
    #[must_use]
    pub const fn phase(self) -> rustos_user_abi::outcome::OperationPhase {
        use rustos_user_abi::outcome::OperationPhase;
        match self {
            Self::Committed => OperationPhase::Committed,
            Self::Pending => OperationPhase::Prepared,
            Self::Rejected(_) => OperationPhase::NotAccepted,
            Self::Unknown(_) | Self::Transport(_) => OperationPhase::Unknown,
        }
    }
}

impl RuntimeTransaction {
    /// Queries have their own bounded transport attempt but cannot extend the
    /// original transaction's admission deadline or replay retention.
    pub fn query_remaining(&self) -> Result<Duration, i32> {
        let end = self
            .request
            .transaction_deadline_ns
            .checked_add(protocol::TRANSACTION_REPLAY_RETENTION_NS)
            .ok_or(libc::EOVERFLOW)?;
        let remaining = end.checked_sub(monotonic_nanos()?).ok_or(libc::ESTALE)?;
        if remaining == 0 {
            return Err(libc::ESTALE);
        }
        Ok(Duration::from_nanos(remaining))
    }
}

static NEXT_TRANSACTION: AtomicU64 = AtomicU64::new(1);

/// Read the kernel-wide monotonic clock used by the runtime wire protocol.
pub fn monotonic_nanos() -> Result<u64, i32> {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) } != 0 {
        return Err(last_errno());
    }
    let ts = unsafe { ts.assume_init() };
    let secs = u64::try_from(ts.tv_sec).map_err(|_| libc::EIO)?;
    let nanos = u64::try_from(ts.tv_nsec).map_err(|_| libc::EIO)?;
    if nanos >= 1_000_000_000 {
        return Err(libc::EIO);
    }
    secs.checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(nanos))
        .ok_or(libc::EOVERFLOW)
}

pub struct RuntimeClient {
    socket_path: String,
}

impl RuntimeClient {
    pub fn open_default() -> Result<Self, i32> {
        Self::open(DEFAULT_RUNTIME_SOCKET_PATH)
    }

    pub fn open(path: &str) -> Result<Self, i32> {
        Ok(Self {
            socket_path: path.to_string(),
        })
    }

    pub fn snapshot_running_programs(&self) -> Result<Vec<RuntimeRunningProgram>, i32> {
        let request = RuntimeRequest {
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        let (response, payload) = self.exchange(&request)?;
        decode_running_programs(&response, &payload)
    }

    /// Ask to be told when the running set stops matching `known_digest`, and
    /// wait up to `wait` for that to happen.
    ///
    /// This is the same reply as [`Self::snapshot_running_programs`] with the
    /// answer withheld while there is nothing new to say, so a caller that only
    /// reacts to changes stops paying a round trip per interval to be told
    /// "still the same". Pass [`RUNNING_PROGRAMS_DIGEST_UNKNOWN`] on the first
    /// call to be answered immediately.
    ///
    /// Returns the running set and the digest to hand back next time. An
    /// unchanged digest means the server re-armed rather than observed a
    /// change, which is a liveness signal, not an error.
    pub fn watch_running_programs(
        &self,
        known_digest: u64,
        wait: Duration,
    ) -> Result<(Vec<RuntimeRunningProgram>, u64), i32> {
        let wait_ms = u16::try_from(wait.as_millis()).unwrap_or(u16::MAX);
        let request = RuntimeRequest {
            op: OP_WATCH_RUNNING_PROGRAMS,
            target_value: known_digest,
            wait_ms: wait_ms.min(RUNTIME_WATCH_MAX_WAIT_MS),
            ..RuntimeRequest::default()
        };
        let (response, payload) = self.exchange_with_deadline(&request, watch_io_timeout(wait))?;
        let programs = decode_running_programs(&response, &payload)?;
        let digest = running_programs_digest(&programs);
        Ok((programs, digest))
    }

    fn transaction(
        &self,
        mut request: RuntimeRequest,
        lifetime: Duration,
    ) -> Result<RuntimeTransaction, i32> {
        let now = monotonic_nanos()?;
        let sequence = NEXT_TRANSACTION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| libc::EOVERFLOW)?;
        request.transaction_id_hi = now;
        request.transaction_id_lo = sequence;
        let lifetime_ns = u64::try_from(lifetime.as_nanos())
            .map_err(|_| libc::EOVERFLOW)?
            .min(protocol::MAX_TRANSACTION_LIFETIME_NS);
        request.transaction_deadline_ns = now.checked_add(lifetime_ns).ok_or(libc::EOVERFLOW)?;
        Ok(RuntimeTransaction { request })
    }

    pub fn launch_transaction(&self, desktop_file_id: &str) -> Result<RuntimeTransaction, i32> {
        self.transaction(
            request_with_path(
                OP_REQUEST_LAUNCH_PATH,
                LAUNCH_TARGET_NEW_SESSION,
                0,
                desktop_file_id,
            )?,
            LAUNCH_TRANSACTION_TIMEOUT,
        )
    }

    pub fn terminate_session_transaction(
        &self,
        session_handle: u64,
    ) -> Result<RuntimeTransaction, i32> {
        self.transaction(
            RuntimeRequest {
                op: OP_REQUEST_TERMINATE,
                target_kind: TERMINATE_TARGET_SESSION,
                target_value: session_handle,
                ..RuntimeRequest::default()
            },
            RPC_IO_TIMEOUT,
        )
    }

    pub fn terminate_pid_transaction(&self, pid: u64) -> Result<RuntimeTransaction, i32> {
        self.transaction(
            RuntimeRequest {
                op: OP_REQUEST_TERMINATE,
                target_kind: TERMINATE_TARGET_PID,
                target_value: pid,
                ..RuntimeRequest::default()
            },
            RPC_IO_TIMEOUT,
        )
    }

    /// Submit once. Every later attempt must query this same identity.
    pub fn submit_transaction(&self, transaction: &RuntimeTransaction) -> MutationOutcome {
        let remaining = match monotonic_nanos().and_then(|now| {
            transaction
                .request
                .transaction_deadline_ns
                .checked_sub(now)
                .ok_or(libc::ETIMEDOUT)
        }) {
            Ok(ns) if ns > 0 => Duration::from_nanos(ns),
            // The caller may have submitted this identity already. A local
            // deadline or clock error says nothing about that earlier attempt.
            Ok(_) => return MutationOutcome::Unknown(libc::ETIMEDOUT),
            Err(err) => return MutationOutcome::Unknown(err),
        };
        self.mutation_exchange(&transaction.request, remaining.min(RPC_IO_TIMEOUT))
    }

    /// Query without admitting a new operation, even after its admission deadline.
    pub fn query_transaction(&self, transaction: &RuntimeTransaction) -> MutationOutcome {
        self.query_transaction_with_wait(transaction, false)
    }

    /// Wait for this exact transaction's terminal publication. `Pending`
    /// means the bounded park was healthy and must be re-armed; `Transport`
    /// is a failure of this attempt, not permission to submit the mutation.
    pub fn watch_transaction(&self, transaction: &RuntimeTransaction) -> MutationOutcome {
        self.query_transaction_with_wait(transaction, true)
    }

    fn query_transaction_with_wait(&self, transaction: &RuntimeTransaction, park: bool) -> MutationOutcome {
        let remaining = match transaction.query_remaining() {
            Ok(remaining) => remaining,
            Err(err) => return MutationOutcome::Unknown(err),
        };
        let mut request = transaction.request;
        request.flags = REQUEST_FLAG_QUERY;
        if park {
            // Leave space for the response near the replay horizon; do not
            // turn the last transport budget into a busy query loop.
            let wait_ms = (remaining / 2).as_millis().min(u128::from(RUNTIME_WATCH_MAX_WAIT_MS));
            if wait_ms == 0 {
                return MutationOutcome::Unknown(libc::ESTALE);
            }
            request.wait_ms = wait_ms as u16;
        }
        let transport = if park {
            watch_io_timeout(Duration::from_millis(u64::from(request.wait_ms)))
        } else {
            Duration::from_millis(500)
        };
        self.mutation_exchange(&request, remaining.min(transport))
    }

    fn mutation_exchange(&self, request: &RuntimeRequest, timeout: Duration) -> MutationOutcome {
        match self.mutation_exchange_inner(request, timeout) {
            Ok(outcome) => outcome,
            Err(err) => MutationOutcome::Transport(err),
        }
    }

    fn mutation_exchange_inner(
        &self,
        request: &RuntimeRequest,
        timeout: Duration,
    ) -> Result<MutationOutcome, i32> {
        let deadline = Instant::now().checked_add(timeout).ok_or(libc::EOVERFLOW)?;
        let mut wire = *request;
        let now = monotonic_nanos()?;
        wire.deadline_ns = now
            .checked_add(
                u64::try_from(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_nanos(),
                )
                .map_err(|_| libc::EOVERFLOW)?,
            )
            .ok_or(libc::EOVERFLOW)?;
        let mut stream = connect_nonblocking_unix(&self.socket_path, deadline)?;
        write_all_retry_until(&mut stream, as_bytes(&wire), deadline)?;
        let mut response = RuntimeResponse::default();
        read_exact_retry_until(&mut stream, as_bytes_mut(&mut response), deadline)?;
        check_deadline(deadline)?;
        if response.version != PROTOCOL_VERSION
            || response.count != 0
            || response.status > 0
            || (response.op != request.op && !(response.op == 0 && response.status < 0))
        {
            return Err(libc::EPROTO);
        }
        let outcome = match response.status {
            0 => MutationOutcome::Committed,
            status => {
                let err = status.checked_neg().ok_or(libc::EPROTO)?;
                if response.op == 0 && request.flags == REQUEST_FLAG_QUERY {
                    if err == libc::EBUSY {
                        // The server's admission limit refused the *query*
                        // before reading it. That says nothing about the
                        // mutation: this client has no answer yet and asks
                        // again, so it is a reply-path miss (`Transport`), not
                        // a terminal `Unknown`.
                        MutationOutcome::Transport(err)
                    } else {
                        MutationOutcome::Unknown(err)
                    }
                } else {
                    match err {
                        libc::EINPROGRESS | libc::EALREADY if response.op == request.op => {
                            MutationOutcome::Pending
                        }
                        libc::EOWNERDEAD | libc::ESTALE => MutationOutcome::Unknown(err),
                        _ => MutationOutcome::Rejected(err),
                    }
                }
            }
        };
        Ok(outcome)
    }

    /// Tell `runtimed` the compositor is ready, and return only once `runtimed`
    /// has recorded it and acknowledged. `Ok` means the broker holds the edge;
    /// any error means it may not, and the caller retries (the operation is
    /// idempotent on the server).
    pub fn notify_ui_ready(&self) -> Result<(), i32> {
        let request = RuntimeRequest {
            op: OP_NOTIFY_READY,
            target_kind: READY_COMPONENT_UI_SERVER,
            ..RuntimeRequest::default()
        };
        let _ = self.exchange(&request)?;
        Ok(())
    }

    fn exchange(&self, request: &RuntimeRequest) -> Result<(RuntimeResponse, Vec<u8>), i32> {
        self.exchange_with_deadline(request, RPC_IO_TIMEOUT)
    }

    fn exchange_with_deadline(
        &self,
        request: &RuntimeRequest,
        io_timeout: Duration,
    ) -> Result<(RuntimeResponse, Vec<u8>), i32> {
        let deadline = Instant::now()
            .checked_add(io_timeout)
            .ok_or(libc::EOVERFLOW)?;
        self.exchange_until(request, deadline)
    }

    fn exchange_until(
        &self,
        request: &RuntimeRequest,
        deadline: Instant,
    ) -> Result<(RuntimeResponse, Vec<u8>), i32> {
        check_deadline(deadline)?;
        let mut wire_request = *request;
        let clock_ns = monotonic_nanos()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        wire_request.deadline_ns = clock_ns
            .checked_add(u64::try_from(remaining.as_nanos()).map_err(|_| libc::EOVERFLOW)?)
            .ok_or(libc::EOVERFLOW)?;
        let mut stream = connect_nonblocking_unix(&self.socket_path, deadline)?;
        write_all_retry_until(&mut stream, as_bytes(&wire_request), deadline)?;

        let mut response = RuntimeResponse::default();
        read_exact_retry_until(&mut stream, as_bytes_mut(&mut response), deadline)?;
        let payload_len = response_payload_len(request, &response)?;
        let mut payload = vec![0_u8; payload_len];
        if payload_len != 0 {
            read_exact_retry_until(&mut stream, &mut payload, deadline)?;
        }
        check_deadline(deadline)?;
        Ok((response, payload))
    }
}

/// The digest to present before any reply has been seen.
pub const RUNNING_PROGRAMS_DIGEST_UNKNOWN: u64 = NO_RUNNING_PROGRAMS_DIGEST;

/// How long a watch may sit on the socket before the caller calls the server
/// dead. A parked reply is expected to take the full requested wait, so the
/// deadline has to leave room for it plus the round trip that carries it.
///
/// The server clamps the park to [`RUNTIME_WATCH_MAX_WAIT_MS`], so the deadline
/// is derived from the clamped wait. An unclamped caller-supplied `wait` such as
/// `Duration::MAX` would make `Instant::now() + timeout` overflow and panic.
fn watch_io_timeout(wait: Duration) -> Duration {
    wait.min(Duration::from_millis(u64::from(RUNTIME_WATCH_MAX_WAIT_MS)))
        .saturating_add(RPC_IO_TIMEOUT)
}

fn decode_running_programs(
    response: &RuntimeResponse,
    payload: &[u8],
) -> Result<Vec<RuntimeRunningProgram>, i32> {
    if response.count == 0 {
        return Ok(Vec::new());
    }

    let count = usize::try_from(response.count).map_err(|_| libc::EOVERFLOW)?;
    if count > MAX_RUNTIME_PROGRAMS {
        return Err(libc::EOVERFLOW);
    }
    let expected = count
        .checked_mul(size_of::<RuntimeRunningProgram>())
        .ok_or(libc::EOVERFLOW)?;
    if payload.len() != expected {
        return Err(libc::EIO);
    }

    let mut programs = vec![RuntimeRunningProgram::default(); count];
    unsafe {
        std::ptr::copy_nonoverlapping(
            payload.as_ptr(),
            programs.as_mut_ptr().cast::<u8>(),
            expected,
        );
    }
    Ok(programs)
}

/// Validate the complete response identity before a caller can treat an RPC as
/// successful.  A peer may return an error response with opcode zero, but a
/// successful response must echo the exact request opcode and its payload
/// shape.  This prevents a stale or cross-request reply from becoming a false
/// launch/terminate success.
fn response_payload_len(
    request: &RuntimeRequest,
    response: &RuntimeResponse,
) -> Result<usize, i32> {
    if response.version != PROTOCOL_VERSION {
        return Err(libc::EPROTO);
    }
    if response.status < 0 {
        return Err(response.status.checked_neg().ok_or(libc::EPROTO)?);
    }
    if response.status > 0 || response.op != request.op {
        return Err(libc::EPROTO);
    }

    if op_carries_program_payload(request.op) {
        let count = usize::try_from(response.count).map_err(|_| libc::EOVERFLOW)?;
        if count > MAX_RUNTIME_PROGRAMS {
            return Err(libc::EOVERFLOW);
        }
        return count
            .checked_mul(size_of::<RuntimeRunningProgram>())
            .ok_or(libc::EOVERFLOW);
    }

    match request.op {
        OP_REQUEST_LAUNCH_PATH | OP_REQUEST_TERMINATE | OP_NOTIFY_READY if response.count == 0 => {
            Ok(0)
        }
        _ => Err(libc::EPROTO),
    }
}

fn connect_nonblocking_unix(path: &str, deadline: Instant) -> Result<UnixStream, i32> {
    let path = CString::new(path).map_err(|_| libc::EINVAL)?;
    let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    let path_bytes = path.as_bytes_with_nul();
    if path_bytes.len() > addr.sun_path.len() {
        return Err(libc::ENAMETOOLONG);
    }
    check_deadline(deadline)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        let err = last_errno();
        check_deadline(deadline)?;
        return Err(err);
    }

    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    check_deadline(deadline)?;
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (index, byte) in path_bytes.iter().enumerate() {
        addr.sun_path[index] = *byte as libc::c_char;
    }

    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    let connect_errno = if rc < 0 { Some(last_errno()) } else { None };
    check_deadline(deadline)?;
    if let Some(err) = connect_errno {
        if err != libc::EINPROGRESS && err != libc::EALREADY && err != libc::EINTR {
            return Err(err);
        }
        loop {
            wait_for_socket_ready(stream.as_raw_fd(), deadline, libc::POLLOUT)?;
            let mut socket_error: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut socket_error as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            let socket_errno = if rc < 0 { Some(last_errno()) } else { None };
            check_deadline(deadline)?;
            if let Some(err) = socket_errno {
                return Err(err);
            }
            if len as usize != size_of::<libc::c_int>() {
                return Err(libc::EPROTO);
            }
            if socket_error == libc::EINPROGRESS || socket_error == libc::EALREADY {
                continue;
            }
            if socket_error != 0 {
                return Err(socket_error);
            }
            break;
        }
    }
    check_deadline(deadline)?;
    Ok(stream)
}

fn check_deadline(deadline: Instant) -> Result<(), i32> {
    if Instant::now() >= deadline {
        Err(libc::ETIMEDOUT)
    } else {
        Ok(())
    }
}

/// Wait until the socket is ready in `events`, or the deadline passes.
///
/// # Why this is a poll and not a yield
/// The stream is deliberately non-blocking so a dead runtimed cannot hang the
/// caller at connect. That made every short read or write spin
/// `thread::yield_now()` until the peer caught up - up to `RPC_IO_TIMEOUT` of a
/// core, burned by uiserver and sessiond on *every* runtimed RPC, competing for
/// CPU with the very loop they are waiting for. The descriptor is pollable, so
/// waiting on it directly costs nothing while idle and wakes on the first byte.
///
/// The caller's deadline is passed in rather than recomputed here, so the total
/// bound stays `RPC_IO_TIMEOUT` for the whole transfer instead of resetting on
/// every partial chunk.
fn wait_for_socket_ready(fd: i32, deadline: Instant, events: i16) -> Result<(), i32> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(libc::ETIMEDOUT);
        }
        let timeout_ms = i32::try_from((deadline - now).as_millis())
            .unwrap_or(i32::MAX)
            .max(1);
        let mut poll_fd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
        let poll_errno = if ready < 0 { Some(last_errno()) } else { None };
        check_deadline(deadline)?;
        if let Some(err) = poll_errno {
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            return Err(libc::ETIMEDOUT);
        }
        return Ok(());
    }
}

fn transfer_until(
    total: usize,
    mut transfer: impl FnMut(usize) -> std::io::Result<usize>,
    mut check: impl FnMut() -> Result<(), i32>,
    mut wait: impl FnMut() -> Result<(), i32>,
) -> Result<(), i32> {
    let mut offset = 0;
    while offset < total {
        check()?;
        let result = transfer(offset);
        check()?;
        match result {
            Ok(0) => return Err(libc::EPIPE),
            Ok(n) if n <= total - offset => offset += n,
            Ok(_) => return Err(libc::EIO),
            Err(err) if err.kind() == ErrorKind::WouldBlock => wait()?,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(io_errno(err)),
        }
    }
    check()
}

fn write_all_retry_until(
    stream: &mut UnixStream,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), i32> {
    let fd = stream.as_raw_fd();
    transfer_until(
        bytes.len(),
        |offset| stream.write(&bytes[offset..]),
        || check_deadline(deadline),
        || wait_for_socket_ready(fd, deadline, libc::POLLOUT),
    )
}

fn read_exact_retry_until(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), i32> {
    let fd = stream.as_raw_fd();
    transfer_until(
        bytes.len(),
        |offset| stream.read(&mut bytes[offset..]),
        || check_deadline(deadline),
        || wait_for_socket_ready(fd, deadline, libc::POLLIN),
    )
}

pub fn decode_c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn request_with_path(
    op: u16,
    target_kind: u16,
    target_value: u64,
    path: &str,
) -> Result<RuntimeRequest, i32> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(libc::EINVAL);
    }
    if bytes.len() > MAX_REQUEST_PATH_BYTES {
        return Err(libc::ENAMETOOLONG);
    }
    if !bytes
        .iter()
        .all(|byte| matches!(*byte, b' '..=b'~') && *byte != b'\\')
    {
        return Err(libc::EINVAL);
    }
    let mut request = RuntimeRequest {
        op,
        target_kind,
        target_value,
        text_len: bytes.len() as u32,
        ..RuntimeRequest::default()
    };
    request.text[..bytes.len()].copy_from_slice(bytes);
    Ok(request)
}

fn io_errno(err: std::io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

fn as_bytes_mut<T>(value: &mut T) -> &mut [u8] {
    unsafe { std::slice::from_raw_parts_mut((value as *mut T).cast::<u8>(), size_of::<T>()) }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod verification {
    use super::{
        response_payload_len, RuntimeRequest, RuntimeResponse, MAX_RUNTIME_PROGRAMS,
        OP_SNAPSHOT_RUNNING_PROGRAMS, OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION,
    };

    #[kani::proof]
    fn successful_response_never_crosses_rpc_identity() {
        let request_op: u16 = kani::any();
        let response_op: u16 = kani::any();
        kani::assume(request_op != response_op);
        let request = RuntimeRequest {
            op: request_op,
            ..RuntimeRequest::default()
        };
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: response_op,
            status: 0,
            count: kani::any(),
        };
        kani::cover!(request_op != response_op);
        assert_eq!(response_payload_len(&request, &response), Err(libc::EPROTO));
    }

    #[kani::proof]
    fn successful_snapshot_never_accepts_an_unbounded_payload_count() {
        let count: u32 = kani::any();
        kani::assume(count > MAX_RUNTIME_PROGRAMS as u32);
        let request = RuntimeRequest {
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            status: 0,
            count,
        };
        kani::cover!(count > MAX_RUNTIME_PROGRAMS as u32);
        assert_eq!(
            response_payload_len(&request, &response),
            Err(libc::EOVERFLOW)
        );
    }

    /// A watch reply arrives late by design, and lateness must buy it nothing.
    /// It is admitted under the same bound as the snapshot it stands in for.
    #[kani::proof]
    fn a_parked_watch_reply_is_admitted_exactly_like_a_snapshot() {
        let count: u32 = kani::any();
        let watch = RuntimeRequest {
            op: OP_WATCH_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        let snapshot = RuntimeRequest {
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        let reply = |op: u16| RuntimeResponse {
            version: PROTOCOL_VERSION,
            op,
            status: 0,
            count,
        };
        kani::cover!(count > MAX_RUNTIME_PROGRAMS as u32);
        assert_eq!(
            response_payload_len(&watch, &reply(OP_WATCH_RUNNING_PROGRAMS)),
            response_payload_len(&snapshot, &reply(OP_SNAPSHOT_RUNNING_PROGRAMS))
        );
    }

    #[kani::proof]
    fn malformed_minimum_status_never_overflows_into_success() {
        let request = RuntimeRequest::default();
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: request.op,
            status: i32::MIN,
            count: 0,
        };
        kani::cover!(response.status == i32::MIN);
        assert_eq!(response_payload_len(&request, &response), Err(libc::EPROTO));
    }

    #[kani::proof]
    fn successful_command_never_accepts_a_payload() {
        let count: u32 = kani::any();
        kani::assume(count > 0);
        let request = RuntimeRequest {
            op: super::OP_REQUEST_LAUNCH_PATH,
            ..RuntimeRequest::default()
        };
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: super::OP_REQUEST_LAUNCH_PATH,
            status: 0,
            count,
        };
        kani::cover!(count > 0);
        assert_eq!(response_payload_len(&request, &response), Err(libc::EPROTO));
    }

    #[kani::proof]
    fn well_formed_server_error_preserves_the_errno() {
        let errno: i32 = kani::any();
        kani::assume(errno > 0);
        let request = RuntimeRequest {
            op: super::OP_REQUEST_LAUNCH_PATH,
            ..RuntimeRequest::default()
        };
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: kani::any(),
            status: -errno,
            count: kani::any(),
        };
        kani::cover!(errno > 0);
        assert_eq!(response_payload_len(&request, &response), Err(errno));
    }
}

#[cfg(test)]
mod env_registry_tests;
