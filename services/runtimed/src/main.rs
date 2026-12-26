use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use runtime_control::{StartupMode, DEFAULT_RUNTIME_SOCKET_PATH};
// The wire protocol has exactly one definition, and this is the server end of
// it. These used to be a private second copy of every constant and both frame
// structs, which nothing checked against the client's copy.
pub(crate) use runtime_control::protocol::{
    op_carries_program_payload, running_programs_digest, RuntimeRequest, RuntimeResponse,
    LAUNCH_TARGET_NEW_SESSION, MAX_REQUEST_PATH_BYTES, MAX_RUNTIME_PROGRAMS, MAX_RUNTIME_WATCHERS,
    OP_NOTIFY_READY, OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, OP_SNAPSHOT_RUNNING_PROGRAMS,
    OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER,
    RUNTIME_WATCH_MAX_WAIT_MS, TERMINATE_TARGET_PID, TERMINATE_TARGET_SESSION,
};
use rustos_user_abi::console as console_abi;
use rustos_user_abi::performance::IPC_CONTROL_DRAIN_BUDGET;
use rustos_user_abi::syscall::{SYS_RUSTOS_SCHED_DEMOTE_SELF, TASK_WEIGHT_INTERACTIVE_FLAG};

mod catalog;
mod classes;
mod dbus;
mod heartbeat;
mod image_probe;
mod ingress;
mod kvm_chrome_gpu_profile;
mod kvm_launch_desktop;
mod kvm_smp_qualification;
mod launch_pool;
mod launch_profile;
mod launch_worker;
mod progress_notify;
mod offload;
mod runtime_transactions;
mod session;
mod socket;
mod spawn;
mod terminate_worker;
mod turn;
mod unretired_pids;
mod util;
mod volume_ready;
mod wake;

pub(crate) const DEFAULT_USER_TASK_WEIGHT_MICROS: u64 = 100;
pub(crate) const MIN_EFFECTIVE_TASK_WEIGHT_MICROS: u64 = 1_000;
/// A runtime launch-catalog entry is data, not a realtime capability. Keep all
/// non-UI launches below the kernel's strict System-class admission point even
/// if a compromised or malformed registry asks for an arbitrarily high weight.
pub(crate) const MAX_UNTRUSTED_TASK_WEIGHT_MICROS: u64 = 1_000;
pub(crate) const UI_SERVER_CATALOG_WEIGHT_MICROS: u64 = 2_000;
pub(crate) const UI_SERVER_TASK_WEIGHT_MICROS: u64 =
    TASK_WEIGHT_INTERACTIVE_FLAG | UI_SERVER_CATALOG_WEIGHT_MICROS;
// The broker parks in one place: the bounded receive on its session endpoint.
// An IPC request ends it by arriving; the AF_UNIX ingress thread and every
// worker (launch, terminate, reaper, catalog reads) end it through
// `wake::Wake` after publishing their result. So no event is discovered by a
// timer. The wait is still bounded, for two reasons only: the soonest deadline
// the broker has promised to act on (`spawn::next_idle_delay`), and this
// ceiling, a liveness backstop that the loop audits - a turn that finds work
// after a backstop expiry is a lost wake and is reported, not tolerated.
// timing(park): liveness backstop of the broker's single idle wait; every event ends the park, a work-finding turn after an expiry is reported as a lost wake
pub(crate) const IDLE_BACKSTOP: Duration = Duration::from_millis(1_000);
// timing(backoff): base spacing of retries of a failed launch step; grows to MAX_LAUNCH_RETRY_BACKOFF
pub(crate) const RETRY_BACKOFF: Duration = Duration::from_millis(100);
// timing(backoff): cap of the exponential launch retry spacing
pub(crate) const MAX_LAUNCH_RETRY_BACKOFF: Duration = Duration::from_secs(5);
// Runtimed owns the session-policy endpoint (IPC_SERVICE_SESSION_RUNTIME). A single session request must not
// be separated from the next already-queued request by catalog, launch, reap,
// and AF_UNIX control work. The bound preserves those owners' progress while
// draining the synchronous session dependency burst that feeds the UI loop.
const SESSION_REQUEST_DRAIN_BUDGET: usize = IPC_CONTROL_DRAIN_BUDGET;
// An `EAGAIN` while vfsd's ready snapshot says the boot volume is NOT mounted
// is an explicit readiness transition, not a failed launch: the launch waits
// for vfsd's ready edge (`volume_ready`) with no timer. Only an `EAGAIN` on a
// ready volume (application budget, personality gate) or while the readiness
// feed is not live keeps this capacity/failure backoff.
// timing(backoff): first retry after an EAGAIN that the boot-volume snapshot does not explain (capacity, or readiness feed not live); doubles to MAX_LAUNCH_RETRY_BACKOFF; volume-not-ready EAGAIN waits for vfsd's ready edge instead
pub(crate) const STORAGE_NOT_READY_RETRY_BACKOFF: Duration = Duration::from_millis(250);
// timing(backoff): spacing of UI bootstrap retries after a failed attempt
const UI_BOOTSTRAP_RETRY_BACKOFF: Duration = Duration::from_millis(500);
// timing(expiry): deadline of one service request
pub(crate) const SERVICE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK: usize = 1;
pub(crate) const MAX_EXEC_ARG_COUNT: usize = 32;
pub(crate) const MAX_EXEC_ENV_COUNT: usize = 64;
pub(crate) const MAX_EXEC_TEXT_BYTES: usize = 256;
pub(crate) const LINUX_TCGETS: u64 = libc::TCGETS;
pub(crate) const LINUX_TCSETS: u64 = libc::TCSETS;
pub(crate) const LINUX_TCSETSW: u64 = libc::TCSETSW;
pub(crate) const LINUX_TCSETSF: u64 = libc::TCSETSF;
pub(crate) const LINUX_FIONREAD: u64 = libc::FIONREAD;
pub(crate) const CONSOLE_SESSION_STATE_RUNNING: u16 = console_abi::CONSOLE_SESSION_STATE_RUNNING;
pub(crate) const UI_SERVER_DESKTOP_FILE_ID: &str = "uiserver.desktop";
pub(crate) const UI_SERVER_DISPLAY_NAME: &str = "UI Server";
pub(crate) const UI_SERVER_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::UISERVER;
pub(crate) const UI_SERVER_BOOTSTRAP_ENV: [&str; 2] =
    ["RUSTOS_UI_PROFILE=0", "RUSTOS_UI_BOOT_TRACE=0"];
pub(crate) const UI_SERVER_APPLICATION_REQUEST: runtime_control::ApplicationRequest =
    runtime_control::ApplicationRequest {
        processes: 1,
        threads: 24,
        memory_pages_per_process: 0,
    };
pub(crate) static LOADER_ENDPOINT_CACHE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct LaunchEntry {
    pub(crate) package_id: String,
    pub(crate) desktop_file_id: String,
    pub(crate) display_name: String,
    pub(crate) exec: String,
    pub(crate) runtime_deps: Vec<String>,
    pub(crate) restart: bool,
    pub(crate) weight_micros: u64,
    pub(crate) logical_admin: bool,
    pub(crate) console_hosted: bool,
    pub(crate) args: Vec<String>,
    pub(crate) env: Vec<String>,
    /// What the package requested for its application Job (all zero = loader
    /// derived defaults). Carried unchanged to loaderd on the spawn request;
    /// loaderd grants it against the capacity it observes at launch.
    pub(crate) application_request: runtime_control::ApplicationRequest,
    /// Set only by the private KVM contract injector. Signed catalog metadata
    /// cannot manufacture qualification authority by copying reserved names.
    pub(crate) private_smp_qualification:
        Option<kvm_smp_qualification::KvmSmpQualificationContract>,
}

#[derive(Clone, Debug)]
pub(crate) struct RunningProcess {
    /// The suspended record belongs exclusively to this launch until its
    /// terminal reply. An early exit removes it without committing it.
    pub(crate) pending_launch: Option<launch_worker::LaunchId>,
    pub(crate) pid: i32,
    pub(crate) package_id: String,
    pub(crate) desktop_file_id: String,
    pub(crate) display_name: String,
    pub(crate) exec: String,
    pub(crate) session_handle: u64,
    pub(crate) restart: bool,
    pub(crate) logical_admin: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ProgramMetadata {
    pub(crate) package_id: String,
    pub(crate) desktop_file_id: String,
    pub(crate) display_name: String,
    pub(crate) exec: String,
    pub(crate) runtime_deps: Vec<String>,
    pub(crate) startup: StartupMode,
    pub(crate) weight_micros: u64,
    pub(crate) logical_admin: bool,
    pub(crate) console_hosted: bool,
    pub(crate) args: Vec<String>,
    pub(crate) env: Vec<String>,
    pub(crate) application_request: runtime_control::ApplicationRequest,
}

/// The broker owns the live running set and its derived immutable wire view.
#[derive(Default)]
pub(crate) struct RunningProcesses {
    records: BTreeMap<i32, RunningProcess>,
    wire: std::cell::OnceCell<RunningWireView>,
}

pub(crate) struct RunningWireView {
    pub(crate) programs: Vec<runtime_control::protocol::RuntimeRunningProgram>,
    pub(crate) digest: u64,
}

impl RunningProcesses {
    fn insert(&mut self, pid: i32, value: RunningProcess) -> Option<RunningProcess> {
        let _ = self.wire.take();
        self.records.insert(pid, value)
    }

    fn remove(&mut self, pid: &i32) -> Option<RunningProcess> {
        let value = self.records.remove(pid)?;
        let _ = self.wire.take();
        Some(value)
    }

    fn commit_launch(&mut self, pid: i32, id: launch_worker::LaunchId) -> bool {
        let Some(process) = self.records.get_mut(&pid) else { return false };
        if process.pending_launch != Some(id) { return false; }
        // The console already has custody, but only committed launches are
        // visible in running-program replies and dependency snapshots.
        process.pending_launch = None;
        let _ = self.wire.take();
        true
    }

    #[cfg(test)]
    fn get_mut(&mut self, pid: &i32) -> Option<&mut RunningProcess> {
        let _ = self.wire.take();
        self.records.get_mut(pid)
    }

    #[cfg(test)]
    fn clear(&mut self) {
        let _ = self.wire.take();
        self.records.clear();
    }

    fn project_into(&self, programs: &mut Vec<runtime_control::protocol::RuntimeRunningProgram>) {
        programs.clear();
        programs.reserve(self.records.len().min(MAX_RUNTIME_PROGRAMS));
        for program in self.records.values()
            .filter(|process| process.pending_launch.is_none())
            .take(MAX_RUNTIME_PROGRAMS)
        {
            let mut snapshot = runtime_control::protocol::RuntimeRunningProgram::default();
            snapshot.pid = program.pid as u64;
            snapshot.program_id = 0;
            snapshot.session_handle = program.session_handle;
            util::copy_ascii_into(&mut snapshot.desktop_file_id, &program.desktop_file_id);
            util::copy_ascii_into(&mut snapshot.display_name, &program.display_name);
            util::copy_ascii_into(&mut snapshot.exec_path, &program.exec);
            programs.push(snapshot);
        }
        programs.sort_by_key(|program| program.pid);
    }

    fn wire(&self) -> &RunningWireView {
        self.wire.get_or_init(|| {
            let mut programs = Vec::new();
            self.project_into(&mut programs);
            RunningWireView { digest: running_programs_digest(&programs), programs }
        })
    }
}

// Read-only map access for lifecycle policy. There is intentionally no
// DerefMut: every membership or visible field edit must invalidate the view.
impl std::ops::Deref for RunningProcesses {
    type Target = BTreeMap<i32, RunningProcess>;

    fn deref(&self) -> &Self::Target {
        &self.records
    }
}

pub(crate) struct BrokerState {
    pub(crate) next_session_handle: u64,
    pub(crate) focused_session_handle: u64,
    pub(crate) session_runtime: session::SessionRuntime,
    /// Production mutations use session's insert/remove helpers so console
    /// membership and its readiness generation are published together.
    pub(crate) running: RunningProcesses,
    /// Tokens whose admission may reach the kernel. Recording precedes the
    /// worker's charge; removal transfers exclusive refund custody to cleanup.
    /// Separate from local console slots.
    pub(crate) charged_sessions: BTreeSet<u64>,
    pub(crate) launched_once: BTreeSet<String>,
    pub(crate) retry_after: BTreeMap<String, Instant>,
    /// Launches refused with `EAGAIN` while vfsd confirmed the boot volume not
    /// ready. They carry no timer: the ready edge (`volume_ready`) releases them.
    pub(crate) volume_waiting: BTreeSet<String>,
    pub(crate) launch_failure_counts: BTreeMap<String, u32>,
    pub(crate) permanent_launch_failures: BTreeMap<String, i32>,
    pub(crate) launch_entries: Vec<LaunchEntry>,
    pub(crate) programs: BTreeMap<String, ProgramMetadata>,
    pub(crate) ui_ready: bool,
    pub(crate) launch_catalog_loaded: bool,
    pub(crate) launch_catalog_retry_after: Option<Instant>,
    pub(crate) launch_catalog_last_error: Option<i32>,
    pub(crate) qualification_catalog_resolved: bool,
    pub(crate) qualification_catalog_retry_after: Option<Instant>,
    pub(crate) qualification_catalog_last_error: Option<i32>,
    pub(crate) qualification_catalog_failures: u32,
    pub(crate) launches: launch_pool::LaunchPool,
    /// The thread that performs a termination's `kill` service calls and the
    /// one termination in flight (`classes::TERMINATE_EXEC_LIMIT`). Absent
    /// after thread-creation failure; recreated on `RETRY_BACKOFF`.
    pub(crate) terminate_worker: Option<terminate_worker::TerminateWorker>,
    pub(crate) terminate_worker_retry_at: Option<Instant>,
    pub(crate) terminate_in_flight: Option<terminate_worker::InFlightTerminate>,
    pub(crate) runtime_transactions: runtime_transactions::Transactions,
    /// The private qualification contract read, which reaches DVM-volume
    /// storage and took 104 ms on the loop.
    pub(crate) qualification_load: Option<
        offload::Offload<Result<Option<kvm_smp_qualification::KvmSmpQualificationContract>, i32>>,
    >,
    /// The signed launch catalog read. Also storage, also measured on the loop
    /// - 70 ms at its worst - and the last one that ran there.
    pub(crate) launch_catalog_load: Option<offload::Offload<catalog::LaunchCatalogLoad>>,
    /// Deferred cleanup retries (a refused child kill, a session refund),
    /// run off the loop: they call rootd/procd and one pass has been seen to
    /// consume a whole five-second control budget under SMP service pressure,
    /// during which the loop answered no console caller and sent no health
    /// pulse. Child exits are not read here; the kernel publishes them
    /// (`spawn::exit_watch`). If this worker is absent, creation is retried
    /// with backoff; those provider calls never run on the receiver.
    pub(crate) cleanup_worker: Option<offload::Offload<()>>,
    /// Earliest time the next cleanup retry may be requested.
    pub(crate) cleanup_due: Option<Instant>,
    /// The private KVM-only `--launch-desktop` request; settles to `Done` at
    /// once when its contract file is absent (every ordinary boot).
    pub(crate) kvm_launch_desktop: kvm_launch_desktop::LaunchDesktopRequest,
}

impl Default for BrokerState {
    fn default() -> Self {
        Self {
            // Zero is the "no session" handle every caller compares against,
            // so a real session may never be issued it.
            next_session_handle: 1,
            focused_session_handle: 0,
            session_runtime: session::SessionRuntime::default(),
            running: RunningProcesses::default(),
            charged_sessions: BTreeSet::new(),
            launched_once: BTreeSet::new(),
            retry_after: BTreeMap::new(),
            volume_waiting: BTreeSet::new(),
            launch_failure_counts: BTreeMap::new(),
            permanent_launch_failures: BTreeMap::new(),
            launch_entries: Vec::new(),
            programs: BTreeMap::new(),
            ui_ready: false,
            launch_catalog_loaded: false,
            launch_catalog_retry_after: None,
            launch_catalog_last_error: None,
            qualification_catalog_resolved: false,
            qualification_catalog_retry_after: None,
            qualification_catalog_last_error: None,
            qualification_catalog_failures: 0,
            launches: launch_pool::LaunchPool::new(spawn::launch_calls()),
            terminate_worker: terminate_worker::start(),
            terminate_worker_retry_at: None,
            terminate_in_flight: None,
            runtime_transactions: runtime_transactions::Transactions::default(),
            launch_catalog_load: offload::Offload::start(
                "runtimed-launch-catalog",
                catalog::load_launch_catalog_off_loop,
            ),
            qualification_load: offload::Offload::start(
                "runtimed-qualification",
                kvm_smp_qualification::load_kvm_smp_qualification_contract,
            ),
            cleanup_worker: offload::Offload::start("runtimed-cleanup", spawn::run_deferred_cleanup),
            cleanup_due: None,
            kvm_launch_desktop: kvm_launch_desktop::LaunchDesktopRequest::default(),
        }
    }
}

pub(crate) fn boot_line(message: &str) {
    if option_env!("RUSTOS_LOGGING_BOOT_TRACE_ENABLED") != Some("true") {
        return;
    }
    debug_line(message);
}

// Debugcon bypasses runtimed's own session/console IPC path during bootstrap.
pub(crate) fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

/// Everything one broker turn reads and writes.
struct Broker {
    state: BrokerState,
    connections: socket::RuntimeConnections,
    session_endpoint: Option<u64>,
}

/// The turn, in the order the loop has always run it. Each phase is bounded on
/// its own and reports whether it left work (`turn::Served::more`), so the
/// three event sources - IPC, sockets, worker completions - are each visited
/// every turn and none can hold the others for the length of its backlog.
const PHASES: [turn::Phase<Broker>; 13] = [
    turn::Phase { name: "drain", run: phase_drain },
    turn::Phase { name: "console-waiters", run: phase_console_waiters },
    turn::Phase { name: "reap", run: phase_reap },
    turn::Phase { name: "launch-worker", run: phase_launch_worker },
    turn::Phase { name: "terminate-worker", run: phase_terminate_worker },
    turn::Phase { name: "queued-launches", run: phase_queued_launches },
    turn::Phase { name: "watchers", run: phase_watchers },
    turn::Phase { name: "ui-bootstrap", run: phase_ui_bootstrap },
    turn::Phase { name: "catalog", run: phase_catalog },
    turn::Phase { name: "qualification", run: phase_qualification },
    turn::Phase { name: "policy-launches", run: phase_policy_launches },
    turn::Phase { name: "kvm-launch-desktop", run: phase_kvm_launch_desktop },
    turn::Phase { name: "listener", run: phase_listener },
];

/// The session endpoint: a bounded ready burst, served with `TRY_RECV`.
fn phase_drain(broker: &mut Broker) -> turn::Served {
    let served = drain_session_request_burst(broker.session_endpoint, &mut broker.state);
    turn::Served {
        did_work: served != 0,
        more: served == SESSION_REQUEST_DRAIN_BUDGET,
    }
}

/// Immediately after the drain, so a keystroke delivered by that same burst
/// releases the reader parked on it within this turn rather than after another
/// idle wait; and, in the same turn, so a keystroke echo or a shell write that
/// moved the console graph answers the compositor parked on exactly that edge.
/// That is what keeps shell output a scheduling delay rather than a polling
/// interval.
fn phase_console_waiters(broker: &mut Broker) -> turn::Served {
    let reads = session::service_console_read_waiters(&mut broker.state);
    let graph = session::service_console_graph_waiters(&mut broker.state);
    (reads | graph).into()
}

fn phase_reap(broker: &mut Broker) -> turn::Served {
    spawn::reap_children(&mut broker.state)
}

/// Before the watchers, so a launch that finished in this turn is published to
/// anyone parked on the running set without waiting for the next one.
fn phase_launch_worker(broker: &mut Broker) -> turn::Served {
    spawn::service_launch_worker(&mut broker.state)
}

/// Also before the watchers: a termination applied here changes the running
/// set, and the watcher publication below must see it in the same turn.
fn phase_terminate_worker(broker: &mut Broker) -> turn::Served {
    terminate_worker::service(&mut broker.state)
}

fn phase_queued_launches(broker: &mut Broker) -> turn::Served {
    socket::service_queued_rpc_launches(&mut broker.connections, &mut broker.state).into()
}

/// Publish the running set to anyone parked on a change before the turn does
/// anything else with it. A launch later in this turn sets `did_work`, which
/// sends the loop straight back here, so a watcher never waits out an idle wait
/// for an edge this turn produced.
fn phase_watchers(broker: &mut Broker) -> turn::Served {
    let transactions = socket::service_transaction_watchers(&mut broker.connections, &broker.state);
    let programs = socket::service_running_program_watchers(&mut broker.connections, &broker.state);
    (transactions | programs).into()
}

fn phase_ui_bootstrap(broker: &mut Broker) -> turn::Served {
    ensure_ui_bootstrap(&mut broker.state).into()
}

/// The private SMP qualification workload validates scheduler and IPC
/// progress, not display readiness. Load the signed catalog after the
/// synchronous UI bootstrap attempt even when the display provider later fails;
/// `ensure_policy_launches` still keeps every ordinary service and desktop
/// entry behind the UI-ready policy boundary.
fn phase_catalog(broker: &mut Broker) -> turn::Served {
    let state = &mut broker.state;
    if policy_catalog_load_due(state.launch_catalog_loaded) {
        return catalog::load_launch_catalog_into_state(state).into();
    }
    turn::Served::IDLE
}

/// The signed ordinary launch catalog is an early-system dependency; the
/// private qualification contract is deliberately DVM-volume state. Reconcile
/// the latter independently so an unavailable storage topology cannot hold the
/// ordinary UI/application catalog hostage, while a requested qualification
/// remains pending until an exact snapshot is visible.
fn phase_qualification(broker: &mut Broker) -> turn::Served {
    catalog::reconcile_kvm_smp_qualification_into_state(&mut broker.state).into()
}

/// Converge signed launch policy before servicing another control client. In
/// particular, a background snapshot client must not delay the first desktop
/// launch after the catalog-ready transition.
fn phase_policy_launches(broker: &mut Broker) -> turn::Served {
    socket::ensure_policy_launches(&mut broker.state).into()
}

fn phase_kvm_launch_desktop(broker: &mut Broker) -> turn::Served {
    kvm_launch_desktop::drive(&mut broker.state).into()
}

/// The control socket: complete requests the ingress thread handed over.
fn phase_listener(broker: &mut Broker) -> turn::Served {
    socket::service_listener(&mut broker.connections, &mut broker.state)
}

fn main() {
    rustos_svc_runtime::kcov::init_tag("runtimed");
    spawn::debug_line("runtimed: service start");
    boot_line("runtimed: service start");
    let listener = match socket::bind_listener(DEFAULT_RUNTIME_SOCKET_PATH) {
        Ok(listener) => listener,
        Err(err) => {
            // This failure exits the process before session endpoint publication.
            // Initd only sees ESRCH; keep the actual cause on unconditional debugcon.
            spawn::debug_line(&format!(
                "runtimed: fatal runtime socket bind failed errno={err}"
            ));
            observability_client::error!(
                "runtimed",
                service,
                "bind {} failed: errno={err}",
                DEFAULT_RUNTIME_SOCKET_PATH
            );
            return;
        }
    };
    spawn::debug_line("runtimed: runtime socket ready");
    boot_line("runtimed: runtime socket ready");
    dbus::start();
    let session_endpoint = match session::create_session_endpoint() {
        Some(endpoint) => Some(endpoint),
        None => {
            spawn::debug_line("runtimed: fatal session identity publication failed");
            boot_line("runtimed: fatal session identity publication failed");
            return;
        }
    };
    // Bind the wake handle before any producer thread exists: every worker
    // below clones it at creation, and a producer holding a detached handle
    // would publish results the parked loop is never told about.
    if let Some(endpoint) = session_endpoint {
        wake::install(endpoint);
        // vfsd admits readiness subscribers by session-endpoint ownership, so
        // the feed starts only now. Its verdict changes wake the broker.
        volume_ready::start(wake::handle());
    }

    let state = BrokerState::default();
    // Listener admission, framing and per-class limits live on the ingress
    // thread; this loop only ever sees complete, already-admitted requests.
    let connections = match socket::RuntimeConnections::with_ingress(listener) {
        Ok(connections) => connections,
        Err(errno) => {
            spawn::debug_line(&format!(
                "runtimed: fatal control ingress thread failed errno={errno}"
            ));
            boot_line(&format!(
                "runtimed: fatal control ingress thread failed errno={errno}"
            ));
            return;
        }
    };
    let mut broker = Broker {
        state,
        connections,
        session_endpoint,
    };
    let _ = ensure_ui_bootstrap(&mut broker.state);
    let mut pass = LoopPassTiming::default();
    let mut backstop = BackstopAudit::default();
    let mut service_health = heartbeat::Heartbeat::new();
    // Pulses come from their own thread when one can be had, so a blocked pass
    // never silences them; otherwise the loop pulses as it always did.
    let health_thread = heartbeat::Heartbeat::start_thread();
    loop {
        pass.begin();
        if !health_thread {
            service_health.poll();
        }
        let report = turn::run_turn(&mut broker, &PHASES, |index| pass.mark(index));
        backstop.after_turn(report.did_work);
        if report.did_work || report.requeue {
            pass.report_if_slow("busy");
            continue;
        }
        // Idle. Park on the session endpoint, the loop's one wait point.
        //
        // This loop used to sleep a flat interval here, which meant an arriving
        // request waited out the remainder of that sleep before the broker
        // looked at it. Measured at 8 vCPU it put about 10.9 ms in front of
        // every console round trip, and the shell issues one of those per
        // keystroke.
        //
        // The endpoint wakes the park for an IPC request on its own. Every
        // other event source (socket ingress, worker completions) publishes its
        // result and then notifies this endpoint, ending the park with
        // `EAGAIN`; see `wake`. What remains is a deadline: the soonest retry,
        // parked reply or probe the broker owes (`next_idle_delay`).
        let idle_delay = spawn::next_idle_delay(
            &broker.state,
            broker.connections.earliest_watch_deadline(),
        );
        pass.report_if_slow("idle");
        let idle_started = Instant::now();
        let received = session::service_session_endpoint(
            broker.session_endpoint,
            &mut broker.state,
            Some(idle_delay),
        );
        let wait_elapsed = session::take_last_session_wait().unwrap_or_else(|| idle_started.elapsed());
        backstop.after_wait(received, idle_delay, wait_elapsed);
        // An idle wait that outruns the budget it was given is the broker
        // failing to be where its parked callers were promised it would be,
        // and it is invisible from inside any single phase above.
        report_idle_overshoot(wait_elapsed, idle_delay);
    }
}

/// Audits the one thing the backstop must never be: the way work is found.
///
/// A park that ends only because [`IDLE_BACKSTOP`] expired (no request, no
/// notification, no owned deadline) and is then followed by a turn that does
/// work means some producer made work without waking the loop. That would be
/// the old timer cadence returning through the back door, so it is reported
/// (rate limited) instead of being absorbed.
#[derive(Default)]
struct BackstopAudit {
    expired: bool,
    lost_wakes: u64,
}

impl BackstopAudit {
    fn after_wait(&mut self, received: bool, delay: Duration, elapsed: Duration) {
        // Only a backstop-length park with no request and no early return can
        // be a missed wake; a park that ended early was woken by something.
        self.expired = !received && delay >= IDLE_BACKSTOP && elapsed >= IDLE_BACKSTOP;
    }

    fn after_turn(&mut self, did_work: bool) {
        let expired = core::mem::take(&mut self.expired);
        if !(expired && did_work) {
            return;
        }
        self.lost_wakes += 1;
        if self.lost_wakes <= 4 || self.lost_wakes.is_power_of_two() {
            debug_line(&format!(
                "runtimed: work found after an idle backstop expiry; a producer did not wake the loop total={}",
                self.lost_wakes
            ));
        }
    }
}

/// Per-phase timing for one broker pass.
///
/// This loop is a single receiver: console reads, keystroke delivery, the
/// compositor's parked graph wait, child reaping, the signed launch catalog,
/// and the control socket all take their turn in it. A pass that runs long
/// therefore delays every one of those, and from outside it is indistinguishable
/// from a slow console - a parked wait promised an 80 ms budget was observed
/// answering after 253 ms, with no way to say which phase owned the gap.
struct LoopPassTiming {
    started: Instant,
    phase_started: Instant,
    phases: [Duration; PHASES.len()],
    last_report: Option<Instant>,
    suppressed_reports: u32,
}

impl Default for LoopPassTiming {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            phase_started: now,
            phases: [Duration::ZERO; PHASES.len()],
            last_report: None,
            suppressed_reports: 0,
        }
    }
}

impl LoopPassTiming {
    /// A pass longer than this has already overrun the readiness class its
    /// parked callers belong to, so it is worth a line.
    const SLOW_PASS: Duration =
        Duration::from_millis(rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS);
    /// Each report is a few hundred debugcon bytes, one hypervisor exit per
    /// byte. Reporting every slow pass made an overloaded broker slower still,
    /// so consecutive reports are spaced and the gap is counted instead.
    // timing(pace): spacing of slow-pass diagnostic reports so reporting cannot slow the broker further
    const REPORT_INTERVAL: Duration = Duration::from_millis(250);

    fn begin(&mut self) {
        let now = Instant::now();
        self.started = now;
        self.phase_started = now;
        self.phases = [Duration::ZERO; PHASES.len()];
    }

    fn mark(&mut self, phase: usize) {
        let now = Instant::now();
        self.phases[phase] = now.saturating_duration_since(self.phase_started);
        self.phase_started = now;
    }

    fn report_if_slow(&mut self, outcome: &str) {
        let elapsed = self.started.elapsed();
        if elapsed < Self::SLOW_PASS {
            return;
        }
        let now = Instant::now();
        if self
            .last_report
            .is_some_and(|last| now.saturating_duration_since(last) < Self::REPORT_INTERVAL)
        {
            self.suppressed_reports = self.suppressed_reports.saturating_add(1);
            return;
        }
        self.last_report = Some(now);
        let suppressed = core::mem::take(&mut self.suppressed_reports);
        let mut line = format!(
            "runtimed: slow broker pass outcome={outcome} total_us={} suppressed={suppressed}",
            elapsed.as_micros()
        );
        for (phase, duration) in PHASES.iter().zip(self.phases.iter()) {
            if duration.is_zero() {
                continue;
            }
            line.push_str(&format!(" {}_us={}", phase.name, duration.as_micros()));
        }
        debug_line(&line);
    }
}

/// Reports an idle wait that ran past the budget it asked for.
///
/// Rate limited: an overshoot that repeats every pass must not become the
/// thing that keeps the loop busy.
fn report_idle_overshoot(elapsed: Duration, budget: Duration) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const EARLY_SAMPLES: u64 = 4;
    // A wait may legitimately return a little late; only a wait that outruns
    // its budget by more than the readiness class it serves is a finding.
    let slack =
        Duration::from_millis(rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS);
    if elapsed <= budget + slack {
        return;
    }
    static OVERSHOOTS: AtomicU64 = AtomicU64::new(0);
    let total = OVERSHOOTS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_SAMPLES && total % 32 != 0 {
        return;
    }
    debug_line(&format!(
        "runtimed: idle wait overshoot budget_us={} elapsed_us={} seq={total}",
        budget.as_micros(),
        elapsed.as_micros(),
    ));
}

fn policy_catalog_load_due(launch_catalog_loaded: bool) -> bool {
    !launch_catalog_loaded
}

fn drain_session_request_burst(endpoint: Option<u64>, state: &mut BrokerState) -> usize {
    drain_bounded_requests(SESSION_REQUEST_DRAIN_BUDGET, || {
        session::service_session_endpoint(endpoint, state, None)
    })
}

/// Counts what [`turn::drain_budgeted`] serves; the session drain reports a
/// count to its callers and tests.
fn drain_bounded_requests(budget: usize, mut serve_one: impl FnMut() -> bool) -> usize {
    let mut served = 0;
    turn::drain_budgeted(budget, || {
        let found = serve_one();
        served += usize::from(found);
        found
    });
    served
}

fn ensure_ui_bootstrap(state: &mut BrokerState) -> bool {
    if state.ui_ready
        || state.launches.active().any(|flight| flight.exec == UI_SERVER_EXEC_PATH)
        || state
            .running
            .values()
            .any(|process| process.exec == UI_SERVER_EXEC_PATH)
        || state
            .permanent_launch_failures
            .contains_key(UI_SERVER_DESKTOP_FILE_ID)
        || state
            .retry_after
            .get(UI_SERVER_DESKTOP_FILE_ID)
            .is_some_and(|deadline| Instant::now() < *deadline)
    {
        return false;
    }
    spawn::debug_line("runtimed: bootstrap ui begin");
    boot_line("runtimed: bootstrap ui begin");
    match session::bootstrap_ui_server(state) {
        Ok(()) => {
            spawn::debug_line("runtimed: bootstrap ui done");
            boot_line("runtimed: bootstrap ui done");
            require_post_ui_user_class();
            true
        }
        Err(err) => {
            let hold = err == libc::EOWNERDEAD || spawn::is_permanent_launch_failure(err);
            if hold {
                state
                    .permanent_launch_failures
                    .insert(String::from(UI_SERVER_DESKTOP_FILE_ID), err);
            } else {
                state.retry_after.insert(
                    String::from(UI_SERVER_DESKTOP_FILE_ID),
                    Instant::now() + UI_BOOTSTRAP_RETRY_BACKOFF,
                );
            }
            observability_client::error!(
                "runtimed",
                service,
                "bootstrap {} failed: errno={err}; retry={}",
                UI_SERVER_EXEC_PATH,
                !hold
            );
            true
        }
    }
}

fn require_post_ui_user_class() {
    let status = unsafe { libc::syscall(SYS_RUSTOS_SCHED_DEMOTE_SELF as libc::c_long) as i64 };
    if status == 0 {
        spawn::debug_line("runtimed: post-ui scheduling class=user");
        return;
    }
    let errno = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM);
    spawn::debug_line(&format!(
        "runtimed: fatal post-ui scheduling demotion failed errno={errno}"
    ));
    std::process::exit(134);
}

#[cfg(test)]
mod tests {
    use super::{
        drain_bounded_requests, policy_catalog_load_due, IDLE_BACKSTOP,
        IPC_CONTROL_DRAIN_BUDGET, SESSION_REQUEST_DRAIN_BUDGET,
    };

    #[test]
    fn policy_catalog_load_is_not_gated_by_ui_readiness() {
        assert!(policy_catalog_load_due(false));
        assert!(!policy_catalog_load_due(true));

        let source = include_str!("main.rs");
        let production_gate = concat!(
            "if policy_catalog_load_due",
            "(state.launch_catalog_loaded) {"
        );
        let forbidden_ui_gate = concat!(
            "if state.ui_ready",
            " && policy_catalog_load_due",
            "(state.launch_catalog_loaded) {"
        );
        assert!(source.contains(production_gate));
        assert!(!source.contains(forbidden_ui_gate));
    }

    #[test]
    fn the_idle_backstop_is_a_liveness_ceiling_not_a_cadence() {
        // A cadence would be ~10 ms; the ceiling is a second, and nothing may
        // be found through it (see `BackstopAudit`).
        assert_eq!(IDLE_BACKSTOP, std::time::Duration::from_millis(1_000));
    }

    #[test]
    fn idle_supervisor_parks_on_the_session_endpoint_and_never_sleeps() {
        let source = include_str!("main.rs");
        let (_, entry) = source.split_once("\nfn main() {").expect("broker entry");
        let (production, _) = entry.split_once("\n}\n").expect("broker entry end");
        assert!(production.contains(
            "session::service_session_endpoint(\n            broker.session_endpoint,\n            &mut broker.state,\n            Some(idle_delay),\n        )"
        ));
        assert!(
            !production.contains("thread::sleep(idle_delay)"),
            "the idle wait is the endpoint's bounded receive, woken by every source"
        );
        assert!(!production.contains("IDLE_POLL_INTERVAL"));
    }

    #[test]
    fn session_control_drain_services_a_bounded_ready_burst() {
        assert_eq!(SESSION_REQUEST_DRAIN_BUDGET, IPC_CONTROL_DRAIN_BUDGET);
        assert_eq!(SESSION_REQUEST_DRAIN_BUDGET, 32);
        let mut ready = SESSION_REQUEST_DRAIN_BUDGET + 8;
        let served = drain_bounded_requests(SESSION_REQUEST_DRAIN_BUDGET, || {
            if ready == 0 {
                return false;
            }
            ready -= 1;
            true
        });
        assert_eq!(served, SESSION_REQUEST_DRAIN_BUDGET);
        assert_eq!(ready, 8);

        let served = drain_bounded_requests(SESSION_REQUEST_DRAIN_BUDGET, || {
            if ready == 0 {
                return false;
            }
            ready -= 1;
            true
        });
        assert_eq!(served, 8);
        assert_eq!(ready, 0);
    }
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
