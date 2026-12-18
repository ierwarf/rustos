use std::ffi::CString;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub use rustos_user_abi::application_request::ApplicationRequest;

const DEFAULT_WEIGHT_MICROS: u64 = 100;
pub(crate) const RPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
const LAUNCH_TRANSACTION_TIMEOUT: Duration =
    Duration::from_nanos(protocol::MAX_TRANSACTION_LIFETIME_NS);

mod config_snapshot;
mod external_apps;
pub mod protocol;

pub use config_snapshot::read_bounded_config_snapshot;
pub use external_apps::{
    load_external_app_entries, merge_external_entries, ExternalAppScan, EXTERNAL_APPS_DIR,
    EXTERNAL_APP_MANIFEST,
};
use config_snapshot::read_config_snapshot;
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
pub const DEFAULT_APPLICATIONS_DIR: &str = "/usr/share/applications";
pub const DEFAULT_AUTOSTART_DIR: &str = "/etc/xdg/autostart";
pub const DEFAULT_STARTUP_REGISTRY_PATH: &str = "/system/registry/system/startup-programs.tsv";
pub const DEFAULT_DESKTOP_REGISTRY_PATH: &str = "/system/registry/system/desktop-programs.tsv";
pub const DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH: &str =
    "/system/registry/system/runtime-launch-programs.tsv";
pub const DEFAULT_RUNTIME_ENV_REGISTRY_PATH: &str = "/system/registry/system/runtime-env.tsv";

static STARTUP_REGISTRY_CACHE: OnceLock<Vec<StartupEntry>> = OnceLock::new();
static DESKTOP_REGISTRY_CACHE: OnceLock<Vec<DesktopProgramEntry>> = OnceLock::new();
static RUNTIME_LAUNCH_REGISTRY_CACHE: OnceLock<Vec<DesktopProgramEntry>> = OnceLock::new();
static RUNTIME_ENV_REGISTRY_CACHE: OnceLock<Vec<RuntimeEnvEntry>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum StartupMode {
    None,
    Init,
    Session,
    Desktop,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct StartupEntry {
    pub package_id: String,
    pub mode: StartupMode,
    pub desktop_file_id: String,
    pub display_name: String,
    pub exec: String,
    pub runtime_deps: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DesktopProgramEntry {
    pub package_id: String,
    pub desktop_file_id: String,
    pub display_name: String,
    pub exec: String,
    pub startup: StartupMode,
    pub terminal: bool,
    pub autostart_enabled: bool,
    pub weight_micros: u64,
    pub logical_admin: bool,
    pub console_hosted: bool,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub runtime_deps: Vec<String>,
    pub hidden: bool,
    pub no_display: bool,
    /// What the package requested for its application Job; all zero means the
    /// loader's derived defaults. Carried as written: the registry knows no
    /// machine capacity, so only loaderd (which observes it at launch) can grant
    /// or refuse the request.
    pub application_request: ApplicationRequest,
}

impl DesktopProgramEntry {
    /// The exact signed runtime catalog rule for automatic launch custody.
    /// Desktop/session startup is explicit. An ordinary menu entry only
    /// belongs to the automatic policy when it is visible and opts in.
    pub fn runtime_owns_automatic_launch(&self) -> bool {
        matches!(self.startup, StartupMode::Session | StartupMode::Desktop)
            || (self.autostart_enabled && !self.hidden && !self.no_display)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeEnvScope {
    Init,
    Runtime,
}

impl RuntimeEnvScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Runtime => "runtime",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct RuntimeEnvEntry {
    scope: String,
    key: String,
    value: String,
}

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

pub fn load_startup_entries(path: &str) -> Result<Vec<StartupEntry>, std::io::Error> {
    if matches!(
        path,
        DEFAULT_APPLICATIONS_DIR | DEFAULT_STARTUP_REGISTRY_PATH
    ) {
        return cached_startup_registry_entries();
    }

    let mut entries = load_desktop_program_entries(path)?
        .into_iter()
        .filter(|entry| entry.startup != StartupMode::None)
        .map(|entry| StartupEntry {
            package_id: entry.package_id,
            mode: entry.startup,
            desktop_file_id: entry.desktop_file_id,
            display_name: entry.display_name,
            exec: entry.exec,
            runtime_deps: entry.runtime_deps,
        })
        .collect::<Vec<_>>();
    entries.sort_by(|lhs, rhs| {
        lhs.mode
            .cmp(&rhs.mode)
            .then_with(|| lhs.desktop_file_id.cmp(&rhs.desktop_file_id))
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

pub fn load_desktop_program_entries(
    path: &str,
) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if path == DEFAULT_APPLICATIONS_DIR {
        return cached_desktop_registry_entries();
    }
    load_desktop_entries(path, DesktopLoadMode::Applications)
}

pub fn load_autostart_program_entries(
    path: &str,
) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if path == DEFAULT_AUTOSTART_DIR {
        return Ok(cached_desktop_registry_entries()?
            .into_iter()
            .filter(|entry| entry.autostart_enabled && !entry.hidden && !entry.no_display)
            .collect());
    }
    load_desktop_entries(path, DesktopLoadMode::Autostart)
}

pub fn load_runtime_launch_program_entries(
    path: &str,
) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    let mut entries = if path == DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH {
        cached_runtime_launch_registry_entries()?
    } else {
        load_desktop_registry_entries(path)?
    };
    entries.retain(|entry| {
        entry.startup != StartupMode::None || (entry.autostart_enabled && !entry.hidden)
    });
    Ok(entries)
}

/// Loads the default environment of `scope` as `KEY=VALUE` strings whose
/// values are still templates for the `runtime` scope (see
/// `validate_runtime_env_template`); the caller that owns the launch resolves
/// them. `init` values are literal.
pub fn load_runtime_default_env(
    path: &str,
    scope: RuntimeEnvScope,
) -> Result<Vec<String>, std::io::Error> {
    let entries = if path == DEFAULT_RUNTIME_ENV_REGISTRY_PATH {
        cached_runtime_env_registry_entries()?
    } else {
        load_runtime_env_registry_entries(path)?
    };
    Ok(entries
        .into_iter()
        .filter(|entry| entry.scope == scope.as_str())
        .map(|entry| format!("{}={}", entry.key, entry.value))
        .collect())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DesktopLoadMode {
    Applications,
    Autostart,
}

fn load_desktop_entries(
    path: &str,
    mode: DesktopLoadMode,
) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    let read_dir = fs::read_dir(path)?;
    let mut paths = read_dir
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("desktop"))
        .collect::<Vec<_>>();
    paths.sort();

    let mut entries = Vec::new();
    for path in paths {
        let contents = read_config_snapshot(&path)?;
        if let Some(entry) = parse_desktop_program_entry(&contents, &path, mode) {
            entries.push(entry);
        }
    }

    entries.sort_by(|lhs, rhs| {
        lhs.desktop_file_id
            .cmp(&rhs.desktop_file_id)
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

fn load_desktop_registry_entries(path: &str) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    let contents = read_config_snapshot(path)?;
    let mut entries = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = parse_desktop_registry_entry(line).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid desktop registry entry at line {}", line_number + 1),
            )
        })?;
        entries.push(entry);
    }

    entries.sort_by(|lhs, rhs| {
        lhs.desktop_file_id
            .cmp(&rhs.desktop_file_id)
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

fn load_startup_registry_entries(path: &str) -> Result<Vec<StartupEntry>, std::io::Error> {
    let contents = read_config_snapshot(path)?;
    let mut entries = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = parse_startup_registry_entry(line).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid startup registry entry at line {}", line_number + 1),
            )
        })?;
        entries.push(entry);
    }

    entries.sort_by(|lhs, rhs| {
        lhs.mode
            .cmp(&rhs.mode)
            .then_with(|| lhs.desktop_file_id.cmp(&rhs.desktop_file_id))
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

fn cached_startup_registry_entries() -> Result<Vec<StartupEntry>, std::io::Error> {
    if let Some(entries) = STARTUP_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = load_startup_registry_entries(DEFAULT_STARTUP_REGISTRY_PATH)?;
    let _ = STARTUP_REGISTRY_CACHE.set(entries);
    STARTUP_REGISTRY_CACHE
        .get()
        .cloned()
        .ok_or_else(|| std::io::Error::other("startup registry cache initialization failed"))
}

fn cached_desktop_registry_entries() -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if let Some(entries) = DESKTOP_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = load_desktop_registry_entries(DEFAULT_DESKTOP_REGISTRY_PATH)?;
    let _ = DESKTOP_REGISTRY_CACHE.set(entries);
    DESKTOP_REGISTRY_CACHE
        .get()
        .cloned()
        .ok_or_else(|| std::io::Error::other("desktop registry cache initialization failed"))
}

fn cached_runtime_launch_registry_entries() -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if let Some(entries) = RUNTIME_LAUNCH_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = load_desktop_registry_entries(DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH)?;
    let _ = RUNTIME_LAUNCH_REGISTRY_CACHE.set(entries);
    RUNTIME_LAUNCH_REGISTRY_CACHE
        .get()
        .cloned()
        .ok_or_else(|| std::io::Error::other("runtime launch registry cache initialization failed"))
}

fn cached_runtime_env_registry_entries() -> Result<Vec<RuntimeEnvEntry>, std::io::Error> {
    if let Some(entries) = RUNTIME_ENV_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = load_runtime_env_registry_entries(DEFAULT_RUNTIME_ENV_REGISTRY_PATH)?;
    let _ = RUNTIME_ENV_REGISTRY_CACHE.set(entries);
    RUNTIME_ENV_REGISTRY_CACHE.get().cloned().ok_or_else(|| {
        std::io::Error::other("runtime environment registry cache initialization failed")
    })
}

fn load_runtime_env_registry_entries(path: &str) -> Result<Vec<RuntimeEnvEntry>, std::io::Error> {
    let contents = read_config_snapshot(path)?;
    let mut entries = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = parse_runtime_env_registry_entry(line).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "invalid runtime environment registry entry at line {}",
                    line_number + 1
                ),
            )
        })?;
        validate_runtime_env_template(&entry).map_err(|reason| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "invalid runtime environment registry entry at line {}: {reason}",
                    line_number + 1
                ),
            )
        })?;
        entries.push(entry);
    }

    entries.sort();
    Ok(entries)
}

/// Registry values are templates (`session-profile` grammar), resolved per
/// launch by runtimed. A value with an unknown placeholder or stray brace is a
/// registry error, never passed through. The `init` scope is consumed by
/// initd, which has no launch profile to resolve against, so it must be literal.
fn validate_runtime_env_template(entry: &RuntimeEnvEntry) -> Result<(), String> {
    let template = session_profile::Template::parse(&entry.value)
        .map_err(|error| format!("key {}: {error}", entry.key))?;
    if entry.scope == RuntimeEnvScope::Init.as_str() && !template.is_literal() {
        return Err(format!("key {}: placeholders are not allowed in the init scope", entry.key));
    }
    Ok(())
}

fn parse_runtime_env_registry_entry(line: &str) -> Option<RuntimeEnvEntry> {
    let scope = registry_field(line, "scope")?;
    let key = registry_field(line, "key")?;
    let value = registry_field(line, "value")?;
    if !config_snapshot::valid_env_key(key) || value.as_bytes().contains(&0) {
        return None;
    }
    Some(RuntimeEnvEntry {
        scope: scope.to_string(),
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_startup_registry_entry(line: &str) -> Option<StartupEntry> {
    let mut exec = None;
    let mut desktop_file_id = None;
    let mut package_id = None;
    let mut display_name = None;
    let mut mode = None;
    let mut deps = None;

    for token in line.split('\t') {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "exec" if exec.is_none() => exec = Some(value),
            "desktop_id" if desktop_file_id.is_none() => desktop_file_id = Some(value),
            "package_id" if package_id.is_none() => package_id = Some(value),
            "display_name" if display_name.is_none() => display_name = Some(value),
            "mode" if mode.is_none() => mode = Some(value),
            "deps" if deps.is_none() => deps = Some(value),
            _ => {}
        }
    }

    let exec = exec?.to_string();
    let desktop_file_id = desktop_file_id?.to_string();
    let package_id = package_id?.to_string();
    let display_name = display_name?.to_string();
    let mode = parse_startup_mode(mode?)?;
    let runtime_deps = parse_registry_deps(deps?);
    if desktop_file_id.is_empty()
        || package_id.is_empty()
        || display_name.is_empty()
        || exec.is_empty()
    {
        return None;
    }

    Some(StartupEntry {
        package_id,
        mode,
        desktop_file_id,
        display_name,
        exec,
        runtime_deps,
    })
}

fn parse_desktop_registry_entry(line: &str) -> Option<DesktopProgramEntry> {
    let mut desktop_file_id = None;
    let mut package_id = None;
    let mut display_name = None;
    let mut exec = None;
    let mut startup = None;
    let mut weight = None;
    let mut logical_admin = None;
    let mut console_hosted = None;
    let mut terminal = None;
    let mut args = None;
    let mut env = None;
    let mut deps = None;
    let mut autostart_enabled = None;
    let mut hidden = None;
    let mut no_display = None;
    let mut request_processes = None;
    let mut request_threads = None;
    let mut request_memory_pages = None;

    for token in line.split('\t') {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "desktop_id" if desktop_file_id.is_none() => desktop_file_id = Some(value),
            "package_id" if package_id.is_none() => package_id = Some(value),
            "display_name" if display_name.is_none() => display_name = Some(value),
            "exec" if exec.is_none() => exec = Some(value),
            "startup" if startup.is_none() => startup = Some(value),
            "weight" if weight.is_none() => weight = Some(value),
            "logical_admin" if logical_admin.is_none() => logical_admin = Some(value),
            "console_hosted" if console_hosted.is_none() => console_hosted = Some(value),
            "terminal" if terminal.is_none() => terminal = Some(value),
            "args" if args.is_none() => args = Some(value),
            "env" if env.is_none() => env = Some(value),
            "deps" if deps.is_none() => deps = Some(value),
            "autostart_enabled" if autostart_enabled.is_none() => autostart_enabled = Some(value),
            "hidden" if hidden.is_none() => hidden = Some(value),
            "no_display" if no_display.is_none() => no_display = Some(value),
            "request_processes" if request_processes.is_none() => request_processes = Some(value),
            "request_threads" if request_threads.is_none() => request_threads = Some(value),
            "request_memory_pages" if request_memory_pages.is_none() => {
                request_memory_pages = Some(value)
            }
            _ => {}
        }
    }

    let desktop_file_id = desktop_file_id?.to_string();
    let package_id = package_id?.to_string();
    let display_name = display_name?.to_string();
    let exec = exec?.to_string();
    let startup = parse_startup_mode(startup?)?;
    let weight_micros = weight?.parse().ok()?;
    let logical_admin = parse_registry_bool(logical_admin?)?;
    let console_hosted = parse_registry_bool(console_hosted?)?;
    let terminal = parse_registry_bool(terminal?)?;
    let args = parse_registry_list(args?);
    let env = parse_registry_list(env?);
    let runtime_deps = parse_registry_deps(deps?);
    let autostart_enabled = parse_registry_bool(autostart_enabled?)?;
    let hidden = parse_registry_bool(hidden?)?;
    let no_display = parse_registry_bool(no_display?)?;
    // The registry encodes "not requested" as `0`; the fields are mandatory like
    // every other policy field so a truncated line cannot read as "defaults".
    let application_request = ApplicationRequest {
        processes: request_processes?.parse().ok()?,
        threads: request_threads?.parse().ok()?,
        memory_pages_per_process: request_memory_pages?.parse().ok()?,
    };
    if desktop_file_id.is_empty()
        || package_id.is_empty()
        || display_name.is_empty()
        || exec.is_empty()
    {
        return None;
    }

    Some(DesktopProgramEntry {
        package_id,
        desktop_file_id,
        display_name,
        exec,
        startup,
        terminal,
        autostart_enabled,
        weight_micros,
        logical_admin,
        console_hosted,
        args,
        env,
        runtime_deps,
        hidden,
        no_display,
        application_request,
    })
}

fn parse_desktop_program_entry(
    contents: &str,
    path: &Path,
    mode: DesktopLoadMode,
) -> Option<DesktopProgramEntry> {
    let mut in_desktop_entry = false;
    let mut entry_type = None::<&str>;
    let mut hidden = false;
    let mut no_display = false;
    let mut enabled = true;
    let mut only_show_in = None::<&str>;
    let mut not_show_in = None::<&str>;
    let mut display_name = None::<String>;
    let mut exec_tokens = Vec::<String>::new();
    let mut terminal = false;
    let mut startup = StartupMode::None;
    let mut weight_micros = DEFAULT_WEIGHT_MICROS;
    let mut logical_admin = false;
    let mut console_hosted = None::<bool>;
    let mut args = None::<Vec<String>>;
    let mut env = Vec::<String>::new();
    let mut package_id = None::<String>;
    let mut runtime_deps = Vec::<String>::new();
    let mut request_processes = None::<u64>;
    let mut request_threads = None::<u64>;
    let mut request_memory_pages = None::<u64>;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Type" => entry_type = Some(value),
            "Name" => display_name = Some(value.to_string()),
            "Exec" => exec_tokens = parse_exec_tokens(value),
            "Terminal" => terminal = parse_desktop_bool(value),
            "Hidden" => hidden = parse_desktop_bool(value),
            "NoDisplay" => no_display = parse_desktop_bool(value),
            "X-GNOME-Autostart-enabled" => enabled = parse_desktop_bool(value),
            "OnlyShowIn" => only_show_in = Some(value),
            "NotShowIn" => not_show_in = Some(value),
            "X-RustOS-Startup" => startup = parse_startup_mode(value)?,
            "X-RustOS-WeightMicros" => {
                weight_micros = value.parse().ok().unwrap_or(DEFAULT_WEIGHT_MICROS)
            }
            "X-RustOS-LogicalAdmin" => logical_admin = parse_desktop_bool(value),
            "X-RustOS-ConsoleHosted" => console_hosted = Some(parse_desktop_bool(value)),
            "X-RustOS-Argv" => args = Some(parse_desktop_list(value)),
            "X-RustOS-Env" => env = parse_desktop_list(value),
            "X-RustOS-PackageId" => package_id = Some(value.to_string()),
            "X-RustOS-Deps" => runtime_deps = parse_desktop_deps(value),
            "X-RustOS-RequestProcesses" => request_processes = Some(value.parse().ok()?),
            "X-RustOS-RequestThreads" => request_threads = Some(value.parse().ok()?),
            "X-RustOS-RequestMemoryPagesPerProcess" => {
                request_memory_pages = Some(value.parse().ok()?)
            }
            _ => {}
        }
    }

    if !matches!(entry_type, None | Some("Application")) {
        return None;
    }
    if !desktop_is_visible_to_rustos(only_show_in, not_show_in) {
        return None;
    }
    // Syntax only, as at stage time: a key that is present asks for something,
    // so zero is malformed (omit the key to take the derived default). The
    // entry is dropped as invalid rather than admitted with a different request.
    let application_request =
        ApplicationRequest::new(request_processes, request_threads, request_memory_pages).ok()?;
    if mode == DesktopLoadMode::Autostart && (!enabled || hidden || no_display) {
        return None;
    }

    let args = match args {
        Some(args) if !args.is_empty() => args,
        _ => exec_tokens.clone(),
    };
    let exec = args
        .first()
        .cloned()
        .or_else(|| exec_tokens.first().cloned())?;
    let desktop_file_id = path.file_name()?.to_str()?.to_string();
    let package_id = package_id.unwrap_or_else(|| fallback_package_id(&desktop_file_id, &exec));
    let display_name =
        display_name.unwrap_or_else(|| fallback_display_name(&desktop_file_id, &exec));

    Some(DesktopProgramEntry {
        package_id,
        desktop_file_id,
        display_name,
        exec,
        startup,
        terminal,
        autostart_enabled: enabled,
        weight_micros,
        logical_admin,
        console_hosted: console_hosted.unwrap_or(terminal),
        args,
        env,
        runtime_deps,
        hidden,
        no_display,
        application_request,
    })
}

fn desktop_is_visible_to_rustos(only_show_in: Option<&str>, not_show_in: Option<&str>) -> bool {
    if let Some(only_show_in) = only_show_in {
        if !desktop_list_contains(only_show_in, "RustOS") {
            return false;
        }
    }
    if let Some(not_show_in) = not_show_in {
        if desktop_list_contains(not_show_in, "RustOS") {
            return false;
        }
    }
    true
}

fn parse_exec_tokens(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote = None::<char>;
    let mut escaped = false;

    for ch in value.trim().chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quote.is_some() => escaped = true,
            '\'' | '"' if quote == Some(ch) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            ch if ch.is_whitespace() && quote.is_none() => {
                push_exec_token(&mut tokens, &mut current);
            }
            _ => current.push(ch),
        }
    }
    push_exec_token(&mut tokens, &mut current);

    tokens
        .into_iter()
        .filter(|token| !token.starts_with('%'))
        .collect()
}

fn push_exec_token(tokens: &mut Vec<String>, current: &mut String) {
    if current.is_empty() {
        return;
    }
    tokens.push(std::mem::take(current));
}

fn parse_startup_mode(value: &str) -> Option<StartupMode> {
    match value {
        "none" => Some(StartupMode::None),
        "init" => Some(StartupMode::Init),
        "session" => Some(StartupMode::Session),
        "desktop" => Some(StartupMode::Desktop),
        _ => None,
    }
}

fn parse_desktop_bool(value: &str) -> bool {
    matches!(value, "1" | "true" | "True" | "yes" | "Yes")
}

fn parse_desktop_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split('|')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_desktop_deps(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split(',')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_registry_bool(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn parse_registry_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split('|')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_registry_deps(value: &str) -> Vec<String> {
    parse_desktop_deps(value)
}

fn registry_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split('\t').find_map(|token| {
        let (candidate, value) = token.split_once('=')?;
        (candidate == key).then_some(value)
    })
}

fn fallback_package_id(desktop_file_id: &str, exec: &str) -> String {
    Path::new(desktop_file_id)
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            Path::new(exec)
                .file_stem()
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or(exec)
        .to_string()
}

fn desktop_list_contains(value: &str, entry: &str) -> bool {
    value
        .split(';')
        .map(str::trim)
        .any(|candidate| !candidate.is_empty() && candidate == entry)
}

fn fallback_display_name(desktop_file_id: &str, exec: &str) -> String {
    Path::new(desktop_file_id)
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or(exec)
        .to_string()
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
mod tests {
    use super::{
        parse_desktop_program_entry, parse_desktop_registry_entry, parse_exec_tokens,
        ApplicationRequest,
        parse_startup_registry_entry, response_payload_len, DesktopLoadMode, RuntimeRequest,
        RuntimeResponse, StartupMode, MAX_RUNTIME_PROGRAMS, OP_REQUEST_LAUNCH_PATH,
        OP_SNAPSHOT_RUNNING_PROGRAMS, PROTOCOL_VERSION,
    };
    use std::path::Path;

    fn runtime_rpc_outcome(result: Result<usize, i32>, request_op: u16) -> (&'static str, usize) {
        match result {
            Ok(bytes) => {
                let count = if request_op == OP_SNAPSHOT_RUNNING_PROGRAMS {
                    bytes / std::mem::size_of::<super::RuntimeRunningProgram>()
                } else {
                    0
                };
                ("success", count)
            }
            Err(errno) if errno == libc::EOVERFLOW => ("overflow", 0),
            Err(errno) if errno == libc::EPROTO => ("protocol", 0),
            Err(_) => ("server-error", 0),
        }
    }

    fn op_name(op: u16) -> &'static str {
        match op {
            super::OP_SNAPSHOT_RUNNING_PROGRAMS => "snapshot",
            super::OP_REQUEST_LAUNCH_PATH => "launch",
            super::OP_REQUEST_TERMINATE => "terminate",
            super::OP_NOTIFY_READY => "ready",
            _ => "unknown",
        }
    }

    #[test]
    fn partial_progress_and_interrupts_do_not_remint_deadline() {
        use std::cell::Cell;
        let tick = Cell::new(0);
        let mut calls = 0;
        let result = super::transfer_until(
            8,
            |_| {
                calls += 1;
                tick.set(tick.get() + 1);
                if calls == 2 {
                    Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
                } else {
                    Ok(1)
                }
            },
            || {
                if tick.get() >= 3 {
                    Err(libc::ETIMEDOUT)
                } else {
                    Ok(())
                }
            },
            || unreachable!(),
        );
        assert_eq!(result, Err(libc::ETIMEDOUT));
        assert_eq!(calls, 3);
    }

    #[test]
    fn successive_phases_share_one_expiry() {
        use std::cell::Cell;
        let tick = Cell::new(0);
        let transfer = |_| {
            tick.set(tick.get() + 1);
            Ok(1)
        };
        let check = || {
            if tick.get() >= 3 {
                Err(libc::ETIMEDOUT)
            } else {
                Ok(())
            }
        };
        assert_eq!(
            super::transfer_until(2, transfer, check, || unreachable!()),
            Ok(())
        );
        let transfer = |_| {
            tick.set(tick.get() + 1);
            Ok(1)
        };
        let check = || {
            if tick.get() >= 3 {
                Err(libc::ETIMEDOUT)
            } else {
                Ok(())
            }
        };
        assert_eq!(
            super::transfer_until(2, transfer, check, || unreachable!()),
            Err(libc::ETIMEDOUT)
        );
    }

    #[test]
    fn expired_deadline_rejects_ready_io_and_empty_completion() {
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        use std::io::Write;
        peer.write_all(b"x").unwrap();
        let expired = Instant::now() - Duration::from_millis(1);
        let mut byte = [0];
        assert_eq!(
            super::read_exact_retry_until(&mut client, &mut byte, expired),
            Err(libc::ETIMEDOUT)
        );
        assert_eq!(
            super::write_all_retry_until(&mut client, b"x", expired),
            Err(libc::ETIMEDOUT)
        );
        assert_eq!(
            super::write_all_retry_until(&mut client, b"", expired),
            Err(libc::ETIMEDOUT)
        );
    }

    #[test]
    fn watch_deadline_is_bounded_for_unbounded_waits() {
        let bound = super::watch_io_timeout(std::time::Duration::MAX);
        assert!(std::time::Instant::now().checked_add(bound).is_some());
    }

    #[test]
    fn parse_exec_tokens_handles_quotes_and_placeholders() {
        let tokens = parse_exec_tokens("\"apps/shell/shell.elf\" --login %f");
        assert_eq!(tokens, vec!["apps/shell/shell.elf", "--login"]);
    }

    #[test]
    fn parse_desktop_program_entry_reads_generated_metadata() {
        let entry = parse_desktop_program_entry(
            "[Desktop Entry]\nType=Application\nName=WayClick\nExec=apps/wayclick/wayclick.elf\nTerminal=false\nOnlyShowIn=RustOS;\nX-RustOS-PackageId=wayclick\nX-RustOS-Startup=none\nX-RustOS-Deps=runtimed,sessiond\nX-RustOS-WeightMicros=100\nX-RustOS-LogicalAdmin=false\nX-RustOS-ConsoleHosted=false\nX-RustOS-Argv=apps/wayclick/wayclick.elf|--test\nX-RustOS-Env=A=1|B=2\n",
            Path::new("/usr/share/applications/wayclick.desktop"),
            DesktopLoadMode::Applications,
        )
        .expect("desktop entry");
        assert_eq!(entry.package_id, "wayclick");
        assert_eq!(entry.desktop_file_id, "wayclick.desktop");
        assert_eq!(entry.display_name, "WayClick");
        assert_eq!(entry.exec, "apps/wayclick/wayclick.elf");
        assert_eq!(entry.startup, StartupMode::None);
        assert!(!entry.terminal);
        assert!(!entry.console_hosted);
        assert_eq!(entry.args, vec!["apps/wayclick/wayclick.elf", "--test"]);
        assert_eq!(entry.env, vec!["A=1", "B=2"]);
        assert_eq!(entry.runtime_deps, vec!["runtimed", "sessiond"]);
    }

    #[test]
    fn parse_desktop_program_entry_filters_disabled_autostart_entries() {
        let entry = parse_desktop_program_entry(
            "[Desktop Entry]\nType=Application\nName=UI Server\nExec=services/uiserver/uiserver.elf\nOnlyShowIn=RustOS;\nX-GNOME-Autostart-enabled=false\n",
            Path::new("/etc/xdg/autostart/uiserver.desktop"),
            DesktopLoadMode::Autostart,
        );
        assert!(entry.is_none());
    }

    #[test]
    fn parse_startup_registry_entry_reads_desktop_id() {
        let entry = parse_startup_registry_entry(
            "desktop_id=runtimed.desktop\tpackage_id=runtimed\tmode=init\tdisplay_name=runtimed\texec=services/runtimed/runtimed.elf\tlaunch=none\tdeps=bootd,storaged",
        )
        .expect("startup entry");
        assert_eq!(entry.package_id, "runtimed");
        assert_eq!(entry.desktop_file_id, "runtimed.desktop");
        assert_eq!(entry.mode, StartupMode::Init);
        assert_eq!(entry.exec, "services/runtimed/runtimed.elf");
        assert_eq!(entry.runtime_deps, vec!["bootd", "storaged"]);
    }

    #[test]
    fn parse_startup_registry_entry_rejects_missing_package_id() {
        let entry = parse_startup_registry_entry(
            "desktop_id=runtimed.desktop\tmode=init\tdisplay_name=runtimed\texec=services/runtimed/runtimed.elf\tlaunch=none",
        );
        assert!(entry.is_none());
    }

    const REGISTRY_PREFIX: &str = "desktop_id=chrome.desktop\tpackage_id=chrome\tstartup=none\tdisplay_name=Google Chrome\timage=apps/chrome/chrome\texec=/apps/chrome/chrome\tweight=1000\tlogical_admin=0\tconsole_hosted=0\tterminal=0\thidden=0\tno_display=0\tautostart_enabled=0\tlaunch=new-session\tdeps=\targs=/apps/chrome/chrome\tenv=";

    fn registry_line(request: &str) -> String {
        format!("{REGISTRY_PREFIX}\t{request}")
    }

    #[test]
    fn registry_entry_carries_the_application_request_as_written() {
        let entry = parse_desktop_registry_entry(&registry_line(
            "request_processes=24\trequest_threads=160\trequest_memory_pages=0",
        ))
        .expect("requested dimensions");
        assert_eq!(
            entry.application_request,
            ApplicationRequest { processes: 24, threads: 160, memory_pages_per_process: 0 }
        );
        let none = parse_desktop_registry_entry(&registry_line(
            "request_processes=0\trequest_threads=0\trequest_memory_pages=0",
        ))
        .expect("nothing requested");
        assert!(!none.application_request.is_declared());
    }

    #[test]
    fn registry_carries_a_request_larger_than_any_capacity_because_it_knows_none() {
        let entry = parse_desktop_registry_entry(&registry_line(&format!(
            "request_processes={0}\trequest_threads={0}\trequest_memory_pages={0}",
            u64::MAX
        )))
        .expect("capacity is loaderd's judgement, not the registry's");
        assert_eq!(entry.application_request.threads, u64::MAX);
    }

    #[test]
    fn registry_entry_rejects_missing_or_malformed_request_fields() {
        // The request fields are mandatory like every other policy field, so a
        // truncated line cannot be read as "defaults".
        assert!(parse_desktop_registry_entry(REGISTRY_PREFIX).is_none());
        for request in [
            "request_processes=x\trequest_threads=0\trequest_memory_pages=0",
            "request_processes=-1\trequest_threads=0\trequest_memory_pages=0",
            "request_processes=1.5\trequest_threads=0\trequest_memory_pages=0",
            "request_processes=0\trequest_threads=0",
        ] {
            assert!(parse_desktop_registry_entry(&registry_line(request)).is_none(), "{request}");
        }
    }

    #[test]
    fn desktop_file_entry_carries_the_application_request() {
        let text = |extra: &str| {
            format!(
                "[Desktop Entry]\nType=Application\nName=Chrome\nExec=/apps/chrome/chrome\nOnlyShowIn=RustOS;\n{extra}"
            )
        };
        let path = Path::new("/usr/share/applications/chrome.desktop");
        let parse = |extra: &str| {
            parse_desktop_program_entry(&text(extra), path, DesktopLoadMode::Applications)
        };
        assert!(!parse("").unwrap().application_request.is_declared());
        let entry = parse("X-RustOS-RequestProcesses=24\nX-RustOS-RequestThreads=160\n").unwrap();
        assert_eq!(
            entry.application_request,
            ApplicationRequest { processes: 24, threads: 160, memory_pages_per_process: 0 }
        );
        let pages = parse("X-RustOS-RequestMemoryPagesPerProcess=4096\n").unwrap();
        assert_eq!(pages.application_request.memory_pages_per_process, 4096);
        // A present key asks for something: zero and non-numbers are malformed.
        assert!(parse("X-RustOS-RequestThreads=0\n").is_none());
        assert!(parse("X-RustOS-RequestProcesses=lots\n").is_none());
    }

    #[test]
    fn the_stage_writer_and_both_readers_agree_on_the_request_spelling() {
        // The xtask stage writer emits these keys (tools/xtask/src/stage/mod.rs);
        // the registry reader and the desktop-file reader above parse them.
        let source = include_str!("../../../tools/xtask/src/stage/mod.rs");
        for key in [
            "request_processes={}",
            "request_threads={}",
            "request_memory_pages={}",
            "X-RustOS-RequestProcesses",
            "X-RustOS-RequestThreads",
            "X-RustOS-RequestMemoryPagesPerProcess",
        ] {
            assert!(source.contains(key), "{key}");
        }
    }

    #[test]
    fn parse_desktop_registry_entry_rejects_missing_policy_fields() {
        let entry = parse_desktop_registry_entry(
            "desktop_id=uiserver.desktop\tpackage_id=uiserver\tstartup=desktop\tdisplay_name=UI Server\texec=services/uiserver/uiserver.elf\tweight=100",
        );
        assert!(entry.is_none());
    }

    #[test]
    fn successful_response_must_echo_the_request_opcode() {
        let request = RuntimeRequest {
            op: OP_REQUEST_LAUNCH_PATH,
            ..RuntimeRequest::default()
        };
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            status: 0,
            count: 0,
        };
        assert_eq!(response_payload_len(&request, &response), Err(libc::EPROTO));
    }

    #[test]
    fn malformed_status_and_oversized_snapshot_fail_closed() {
        let launch = RuntimeRequest {
            op: OP_REQUEST_LAUNCH_PATH,
            ..RuntimeRequest::default()
        };
        let malformed_status = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: OP_REQUEST_LAUNCH_PATH,
            status: i32::MIN,
            count: 0,
        };
        assert_eq!(
            response_payload_len(&launch, &malformed_status),
            Err(libc::EPROTO)
        );

        let snapshot = RuntimeRequest {
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            ..RuntimeRequest::default()
        };
        let oversized = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: OP_SNAPSHOT_RUNNING_PROGRAMS,
            status: 0,
            count: (MAX_RUNTIME_PROGRAMS + 1) as u32,
        };
        assert_eq!(
            response_payload_len(&snapshot, &oversized),
            Err(libc::EOVERFLOW)
        );

        let command_payload = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: OP_REQUEST_LAUNCH_PATH,
            status: 0,
            count: 1,
        };
        assert_eq!(
            response_payload_len(&launch, &command_payload),
            Err(libc::EPROTO)
        );
    }

    #[test]
    fn emit_runtime_control_rpc_formal_trace() {
        let Some(output) = std::env::var_os("RUSTOS_FORMAL_TRACE_OUT") else {
            return;
        };
        let cases = [
            (
                OP_SNAPSHOT_RUNNING_PROGRAMS,
                OP_SNAPSHOT_RUNNING_PROGRAMS,
                0,
                2,
            ),
            (
                OP_SNAPSHOT_RUNNING_PROGRAMS,
                OP_SNAPSHOT_RUNNING_PROGRAMS,
                0,
                65,
            ),
            (OP_REQUEST_LAUNCH_PATH, OP_REQUEST_LAUNCH_PATH, 0, 0),
            (OP_REQUEST_LAUNCH_PATH, OP_REQUEST_LAUNCH_PATH, 0, 1),
            (OP_REQUEST_LAUNCH_PATH, OP_SNAPSHOT_RUNNING_PROGRAMS, 0, 0),
            (OP_REQUEST_LAUNCH_PATH, 0, -libc::EIO, 0),
        ];
        let mut trace = std::fs::File::create(output).expect("create formal trace");
        use std::io::Write as _;
        for (sequence, (request_op, response_op, status, count)) in cases.into_iter().enumerate() {
            let request = RuntimeRequest {
                op: request_op,
                ..RuntimeRequest::default()
            };
            let response = RuntimeResponse {
                version: PROTOCOL_VERSION,
                op: response_op,
                status,
                count,
            };
            let (outcome, payload_count) =
                runtime_rpc_outcome(response_payload_len(&request, &response), request_op);
            let status_kind = if status == 0 { "ok" } else { "server-error" };
            writeln!(
                trace,
                "{{\"schema\":\"rustos-formal-trace-v1\",\"model\":\"runtime-control-rpc/RuntimeControlRpc\",\"sequence\":{},\"action\":\"ReceiveResponse\",\"request_op\":\"{}\",\"response_op\":\"{}\",\"status\":\"{}\",\"version\":\"current\",\"count\":{},\"outcome\":\"{}\",\"payload_count\":{}}}",
                sequence,
                op_name(request_op),
                op_name(response_op),
                status_kind,
                count,
                outcome,
                payload_count,
            )
            .expect("write formal trace");
        }
    }

    mod ready_ack_tests {
        use super::super::protocol::{RuntimeRequest, RuntimeResponse};
        use super::super::{
            as_bytes, as_bytes_mut, RuntimeClient, OP_NOTIFY_READY, PROTOCOL_VERSION,
            READY_COMPONENT_UI_SERVER,
        };
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        /// A one-connection server: reads one request, then lets `reply` decide
        /// what, if anything, goes back before the stream closes.
        fn serve_once(
            name: &str,
            reply: impl FnOnce(&mut std::os::unix::net::UnixStream, RuntimeRequest) + Send + 'static,
        ) -> (RuntimeClient, std::thread::JoinHandle<()>) {
            let dir = std::env::temp_dir().join(format!("rc-ack-{name}-{}", std::process::id()));
            let _ = std::fs::remove_file(&dir);
            let listener = UnixListener::bind(&dir).expect("bind");
            let path = dir.to_str().expect("utf8 path").to_owned();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut request = RuntimeRequest::default();
                stream
                    .read_exact(as_bytes_mut(&mut request))
                    .expect("request");
                reply(&mut stream, request);
                let _ = std::fs::remove_file(&dir);
            });
            (RuntimeClient::open(&path).expect("client"), server)
        }

        #[test]
        fn mutation_query_retains_identity_and_original_deadline() {
            let path = std::env::temp_dir().join(format!("rc-transaction-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).unwrap();
            let socket = path.to_str().unwrap().to_owned();
            let server = std::thread::spawn(move || {
                let mut requests = Vec::new();
                for status in [-libc::EINPROGRESS, 0] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = RuntimeRequest::default();
                    stream.read_exact(as_bytes_mut(&mut request)).unwrap();
                    requests.push(request);
                    stream
                        .write_all(as_bytes(&RuntimeResponse {
                            version: PROTOCOL_VERSION,
                            op: request.op,
                            status,
                            count: 0,
                        }))
                        .unwrap();
                }
                let _ = std::fs::remove_file(path);
                requests
            });
            let client = RuntimeClient::open(&socket).unwrap();
            let transaction = client.launch_transaction("app.desktop").unwrap();
            assert_eq!(
                client.submit_transaction(&transaction),
                super::super::MutationOutcome::Pending
            );
            assert_eq!(
                client.query_transaction(&transaction),
                super::super::MutationOutcome::Committed
            );
            let requests = server.join().unwrap();
            assert_eq!(requests[0].transaction_id_hi, requests[1].transaction_id_hi);
            assert_eq!(requests[0].transaction_id_lo, requests[1].transaction_id_lo);
            assert_eq!(
                requests[0].transaction_deadline_ns,
                requests[1].transaction_deadline_ns
            );
            assert_eq!(
                requests[0].transaction_deadline_ns - requests[0].transaction_id_hi,
                super::super::protocol::MAX_TRANSACTION_LIFETIME_NS,
                "launch transactions must carry the full application launch lease"
            );
            assert!(
                requests[0].deadline_ns - requests[0].transaction_id_hi
                    <= super::super::RPC_IO_TIMEOUT.as_nanos() as u64 + 1_000_000_000,
                "single-attempt socket deadline must stay bounded by RPC_IO_TIMEOUT"
            );
            assert_eq!(requests[0].flags, 0);
            assert_eq!(
                requests[1].flags,
                super::super::protocol::REQUEST_FLAG_QUERY
            );
        }

        #[test]
        fn outcomes_fold_into_the_shared_operation_phases() {
            use super::super::MutationOutcome::*;
            use rustos_user_abi::outcome::OperationPhase;
            assert_eq!(Committed.phase(), OperationPhase::Committed);
            assert_eq!(Pending.phase(), OperationPhase::Prepared);
            assert_eq!(Rejected(libc::EBUSY).phase(), OperationPhase::NotAccepted);
            assert_eq!(Unknown(libc::EOWNERDEAD).phase(), OperationPhase::Unknown);
            assert_eq!(Transport(libc::EPIPE).phase(), OperationPhase::Unknown);
            // The caller-facing consequences follow from the phase alone.
            assert!(Pending.phase().requires_query());
            assert!(Transport(libc::EPIPE).phase().requires_query());
            assert!(Rejected(libc::EINVAL).phase().resend_is_safe());
            assert!(!Unknown(libc::ETIMEDOUT).phase().resend_is_safe());
        }

        #[test]
        fn a_busy_refusal_of_a_submit_is_not_accepted_and_of_a_query_is_a_retryable_miss() {
            for (name, query, expected) in [
                ("busy-submit", false, super::super::MutationOutcome::Rejected(libc::EBUSY)),
                ("busy-query", true, super::super::MutationOutcome::Transport(libc::EBUSY)),
            ] {
                // Ingress refuses before it reads a request: op 0, status -EBUSY.
                let (client, server) = serve_once(name, |stream, _request| {
                    stream
                        .write_all(as_bytes(&RuntimeResponse {
                            version: PROTOCOL_VERSION,
                            op: 0,
                            status: -libc::EBUSY,
                            count: 0,
                        }))
                        .unwrap();
                });
                let transaction = client.launch_transaction("app.desktop").unwrap();
                let outcome = if query {
                    client.query_transaction(&transaction)
                } else {
                    client.submit_transaction(&transaction)
                };
                assert_eq!(outcome, expected, "{name}");
                server.join().unwrap();
            }
            // Any other op-0 query refusal stays a server statement.
            let (client, server) = serve_once("query-unknown", |stream, _request| {
                stream
                    .write_all(as_bytes(&RuntimeResponse {
                        version: PROTOCOL_VERSION,
                        op: 0,
                        status: -libc::ENOENT,
                        count: 0,
                    }))
                    .unwrap();
            });
            let transaction = client.launch_transaction("app.desktop").unwrap();
            assert_eq!(
                client.query_transaction(&transaction),
                super::super::MutationOutcome::Unknown(libc::ENOENT)
            );
            server.join().unwrap();
        }

        #[test]
        fn expired_resubmission_cannot_claim_an_earlier_attempt_failed() {
            let client = RuntimeClient::open("/unused").unwrap();
            let mut transaction = client.launch_transaction("app.desktop").unwrap();
            transaction.request.transaction_deadline_ns = 1;
            assert_eq!(
                client.submit_transaction(&transaction),
                super::super::MutationOutcome::Unknown(libc::ETIMEDOUT)
            );
        }

        #[test]
        fn mutation_distinguishes_validated_rejection_from_lost_reply() {
            let (client, server) = serve_once("mutation-reject", |stream, request| {
                stream
                    .write_all(as_bytes(&RuntimeResponse {
                        version: PROTOCOL_VERSION,
                        op: request.op,
                        status: -libc::EINVAL,
                        count: 0,
                    }))
                    .unwrap();
            });
            let transaction = client.launch_transaction("app.desktop").unwrap();
            assert_eq!(
                client.submit_transaction(&transaction),
                super::super::MutationOutcome::Rejected(libc::EINVAL)
            );
            server.join().unwrap();

            let (client, server) = serve_once("mutation-lost", |_stream, _request| {});
            let transaction = client.launch_transaction("app.desktop").unwrap();
            assert_eq!(
                client.submit_transaction(&transaction),
                super::super::MutationOutcome::Transport(libc::EPIPE)
            );
            server.join().unwrap();
        }

        #[test]
        fn notify_ui_ready_succeeds_only_after_the_server_acknowledges() {
            let (client, server) = serve_once("ack", |stream, request| {
                assert_eq!(request.version, PROTOCOL_VERSION);
                assert_eq!(request.op, OP_NOTIFY_READY);
                assert_eq!(request.target_kind, READY_COMPONENT_UI_SERVER);
                let ack = RuntimeResponse {
                    version: PROTOCOL_VERSION,
                    op: OP_NOTIFY_READY,
                    status: 0,
                    count: 0,
                };
                stream.write_all(as_bytes(&ack)).expect("ack");
            });
            assert_eq!(client.notify_ui_ready(), Ok(()));
            server.join().expect("server");
        }

        #[test]
        fn a_write_that_is_never_acknowledged_is_not_delivery() {
            // The pre-v2 contract treated a completed write as success. A server
            // that reads the request and closes without replying must now be
            // reported as a failure so the caller retries.
            let (client, server) = serve_once("noack", |_stream, _request| {});
            assert_eq!(client.notify_ui_ready(), Err(libc::EPIPE));
            server.join().expect("server");
        }

        #[test]
        fn a_server_error_reply_is_surfaced_with_its_errno() {
            let (client, server) = serve_once("err", |stream, _request| {
                let error = RuntimeResponse {
                    version: PROTOCOL_VERSION,
                    op: 0,
                    status: -libc::EACCES,
                    count: 0,
                };
                stream.write_all(as_bytes(&error)).expect("error reply");
            });
            assert_eq!(client.notify_ui_ready(), Err(libc::EACCES));
            server.join().expect("server");
        }

        #[test]
        fn a_previous_wire_version_reply_is_refused() {
            let (client, server) = serve_once("v1", |stream, _request| {
                let old = RuntimeResponse {
                    version: PROTOCOL_VERSION - 1,
                    op: OP_NOTIFY_READY,
                    status: 0,
                    count: 0,
                };
                stream.write_all(as_bytes(&old)).expect("reply");
            });
            assert_eq!(client.notify_ui_ready(), Err(libc::EPROTO));
            server.join().expect("server");
        }
    }
}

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
mod env_registry_tests {
    use super::{load_runtime_default_env, RuntimeEnvScope};

    fn load(name: &str, body: &str, scope: RuntimeEnvScope) -> Result<Vec<String>, std::io::Error> {
        let path = std::env::temp_dir().join(format!("runtime-env-{name}-{}.tsv", std::process::id()));
        std::fs::write(&path, body).unwrap();
        let result = load_runtime_default_env(path.to_str().unwrap(), scope);
        std::fs::remove_file(path).unwrap();
        result
    }

    const TEMPLATED: &str = "scope=init\tkey=PATH\tvalue=/bin\n\
        scope=runtime\tkey=HOME\tvalue={profile_root}/home\n\
        scope=runtime\tkey=XDG_RUNTIME_DIR\tvalue={runtime_dir}\n";

    #[test]
    fn runtime_scope_returns_templates_unresolved() {
        let env = load("runtime", TEMPLATED, RuntimeEnvScope::Runtime).unwrap();
        assert_eq!(env, ["HOME={profile_root}/home", "XDG_RUNTIME_DIR={runtime_dir}"]);
        assert_eq!(load("init", TEMPLATED, RuntimeEnvScope::Init).unwrap(), ["PATH=/bin"]);
    }

    #[test]
    fn unknown_placeholders_and_stray_braces_are_registry_errors() {
        for value in ["/run/user/{uid}", "{runtime_dir", "a}b", "x/{profile_root}"] {
            let body = format!("scope=runtime\tkey=K\tvalue={value}\n");
            let error = load("bad", &body, RuntimeEnvScope::Runtime).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{value}");
            assert!(error.to_string().contains("line 1"), "{error}");
        }
    }

    #[test]
    fn init_scope_cannot_carry_placeholders() {
        let body = "scope=init\tkey=XDG_RUNTIME_DIR\tvalue={runtime_dir}\n";
        let error = load("init-bad", body, RuntimeEnvScope::Runtime).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("init scope"), "{error}");
    }
}
