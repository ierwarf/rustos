//! Root service-authority graph, bootstrap ordering, and bounded restart owner.
//!
//! - **Owner:** `rootd` is the first user process and owns service leases,
//!   dependencies, restart budgets, and readiness policy.
//! - **Boundary:** Kernel-stamped sender identity, loader results, child exits,
//!   readiness claims, and checkpoint records are untrusted until exact lease
//!   and generation admission.
//! - **Lifecycle:** Seal bootstrap owner, publish core leases, supervise,
//!   revoke on exit, back off/restart within budget, reconcile checkpoints,
//!   and fail stop when root authority itself is lost.
//! - **Concurrency:** No local policy/state lock is held across discovery or
//!   synchronous service IPC; the same-process worker handles nested requests.
//! - **Failure:** Malformed request, foreign reporter, stale checkpoint,
//!   activation failure, restart exhaustion, and dependency loss are explicit.
//! - **Forbidden:** No executable-path authority, PID-only lease, infinite
//!   wait, undeclared bootstrap dependency, or weaker fallback service.
//! - **Evidence:** `service-bootstrap`, `service-restart`,
//!   `post-init-service-authority`, `root-authority`, and
//!   `service-heap-lifecycle`.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
// The host test target intentionally omits the no_std entrypoint, so the
// complete production supervisor graph is unreachable only in that harness.
// TEST-HARNESS: Unit tests compile the policy graph without the service entry.
#![cfg_attr(test, allow(dead_code, unused_imports))]

extern crate alloc;

mod control_drain;
mod control_profile;
mod component_policy;
mod provider_billing;
mod provider_control;
mod jobs;
mod job_policy;
mod job_policy_probe;
mod job_lease;
mod policy_cutover;
mod service_policy;
mod service_health;
mod activation_owner;
mod service_updates;
mod supervision_watch;
use rustos_user_abi::syscall::COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH;
use rustos_user_abi::syscall::COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH;
mod update_journal;
mod loader_realm;
mod loader_transaction;
mod application_limit_probe;
mod loader_wire;
mod memory_governor;
mod pressure_gate;
mod scheduling_policy;
mod service_checkpoint;
mod checkpoint_journal;
mod checkpoint_slots;
mod service_manifest;
mod kernel_policy;
mod personality_policy;
mod session_accounting;

use loader_wire::{contains_nul, copy_bytes, empty_loader_spawn_request, empty_loader_spawn_response};
use scheduling_policy::{
    issue_scheduling_context_authority, register_scheduling_context_authority,
    scheduling_context_policy_for_exec,
};
use service_manifest::*;

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::size_of;
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::slice;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rustos_user_abi::syscall::{
    CommercialMaxCapabilityLeaseWire, CommercialMaxProtocolDescriptorWire,
    CommercialMaxProtocolHeader, CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
    CoreServiceLeaseWire, RootdCheckpointRequestPrefix, RootdCheckpointResponse,
    IpcRecvWithSenderArgs, LifecycleDrainBrokerArgs, LifecycleEventWire, LoaderSpawnRequest,
    LoaderSpawnResponse, RustosProcValidateDeferredSpawnBrokerArgs, RustosRootdTerminateBrokerArgs,
    RustosSchedulingContextAuthority, RustosSchedulingContextGrantBrokerArgs,
    RustosSchedulingContextPolicy,
    COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT, COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW,
    COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_CAPABILITY, COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS,
    COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR, COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST,
    COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE, COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH,
    COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL,
    COMMERCIAL_MAX_ROOTD_OP_SLOW_REQUEST_AUTHORIZE,
    COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL, COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL,
    COMMERCIAL_MAX_ROOTD_OP_RESTART_POLICY, COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN,
    COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE, COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE,
    COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE, COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE,
    COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL, COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK,
    COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH, PROVIDER_RECEIPT_ACK_BATCH_MAX_FRAMES,
    COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_HEARTBEAT,
    COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE, COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM,
    COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK, COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL,
    COMMERCIAL_MAX_ROOTD_OP_UPDATE_INSPECT,
    IPC_SERVICE_INITD, IPC_SERVICE_LINUX_SYSCALLD, IPC_SERVICE_LOADERD,
    IPC_SERVICE_NETD, IPC_SERVICE_PAGERD, IPC_SERVICE_PROCD, IPC_SERVICE_ROOTD,
    IPC_SERVICE_SESSIOND, IPC_SERVICE_VFSD,
    LIFECYCLE_DRAIN_BROKER_ABI_VERSION, LIFECYCLE_DRAIN_MAX_EVENTS, LIFECYCLE_EVENT_EXIT,
    LOADER_OP_SPAWN_EXEC, LOADER_REQUEST_ABI_VERSION, LOADER_SPAWN_ARG_BYTES,
    LOADER_SPAWN_ENV_BYTES, LOADER_SPAWN_EXEC_PATH_CAPACITY, LOADER_SPAWN_FLAG_DEFER_START,
    PRODUCT_MILESTONE_ROOT_CORE_READY, ROOTD_LEASE_STATE_EXITED, ROOTD_LEASE_STATE_FAILED,
    ROOTD_LEASE_STATE_RESTART_PENDING, ROOTD_LEASE_STATE_RUNNING,
    ROOTD_MEMORY_BROKER_ABI_VERSION, ROOTD_TERMINATE_BROKER_ABI_VERSION,
    RustosRootdMemoryBrokerArgs, SCHEDULING_CONTEXT_POLICY_ABI_UNSET, SYS_RUSTOS_IPC_CALL,
    SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT,
    SYS_RUSTOS_IPC_RECV_WITH_SENDER, SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
    SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT, SYS_RUSTOS_IPC_REPLY,
    SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER, SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER,
    SYS_RUSTOS_PROC_VALIDATE_DEFERRED_SPAWN_BROKER, SYS_RUSTOS_PRODUCT_MILESTONE,
    SYS_RUSTOS_ROOTD_MEMORY_BROKER, SYS_RUSTOS_ROOTD_TERMINATE_BROKER,
    SYS_RUSTOS_SCHEDULING_CONTEXT_GRANT_BROKER, SYS_RUSTOS_SPAWN_EXEC,
};
use service_checkpoint::ServiceCheckpointStore;

const SYS_SCHED_YIELD: u64 = 24;
const SYS_GETPID: u64 = 39;
const SYS_CLONE: u64 = 56;
const SYS_EXIT: u64 = 60;
const SYS_GETTID: u64 = 186;
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const SPAWN_FLAG_LOGICAL_ADMIN: u64 = 1;
// Bootstrap IPC hosts sit on the syscall/loader/VFS causal path. Their strict
// latency admission is fixed in rootd's immutable manifest, never accepted
// from a package or desktop entry. This lets the scheduler's bounded System
// ready-wait rail break priority inversion when an ordinary caller blocks on
// one of these servers under sustained display/input load.
const BOOTSTRAP_SPAWN_MAX_ATTEMPTS: u32 = 64;
const INITD_SPAWN_MAX_ATTEMPTS: u32 = 64;
// timing(expiry): core-service readiness is a deadline charged by monotonic time; the
// registry lookup runs at most this often per unready service.
const CORE_READINESS_POLL_INTERVAL_MS: u32 = 250;
const CORE_READINESS_POLL_MAX: u32 = 20;
// timing(pace): the governor's settle/backoff windows and the inline fallback run
// on this cadence while pressure is engaged; an idle system waits on the kernel's
// free-page edge (`pressure_gate::wait_ms`).
const MEMORY_CENSUS_INTERVAL_NS: u64 = 20_000_000;
const PRESSURE_THREAD_STACK_BYTES: usize = 32 * 1024;

/// Pressure-pass hand-off (see `pressure_gate`). The governor and the optional
/// probe are single-writer state, touched only inside `PRESSURE_GATE.run_due`.
static PRESSURE_GATE: pressure_gate::PressureGate = pressure_gate::PressureGate::new();
struct PressureState {
    governor: memory_governor::MemoryGovernor,
    probe: Option<application_limit_probe::Probe>,
}
static PRESSURE_STATE: RootdIpcCell<PressureState> = RootdIpcCell(UnsafeCell::new(PressureState {
    governor: memory_governor::MemoryGovernor::new(),
    probe: None,
}));
#[repr(align(16))]
struct PressureThreadStack([u8; PRESSURE_THREAD_STACK_BYTES]);
#[cfg(not(test))]
static mut PRESSURE_THREAD_STACK: PressureThreadStack =
    PressureThreadStack([0; PRESSURE_THREAD_STACK_BYTES]);
struct RootdIpcCell<T>(UnsafeCell<T>);

unsafe impl<T> Sync for RootdIpcCell<T> {}

#[derive(Clone, Copy)]
struct IpcSenderIdentity {
    pid: u64,
    tid: u64,
}

static INITD_LOADER_REQUEST: RootdIpcCell<LoaderSpawnRequest> =
    RootdIpcCell(UnsafeCell::new(empty_loader_spawn_request()));
static INITD_LOADER_RESPONSE: RootdIpcCell<LoaderSpawnResponse> =
    RootdIpcCell(UnsafeCell::new(empty_loader_spawn_response()));

const LOADER_WORKER_STACK_BYTES: usize = 64 * 1024;
/// Wake-loss backstop; ordinary completion notifies the supervisor endpoint.
// timing(expiry): bounds one receive while a loader job runs; the worker's endpoint
// notification is the wake. The same pass also drains lifecycle evidence (see the
// idle-receive note in `main`), so it is not lengthened past 50 ms.
const LOADER_SUPERVISOR_WAIT_MS: u64 = 50;
static LOADER_MAILBOX: loader_transaction::Mailbox<LoaderJob> = loader_transaction::Mailbox::new();
#[cfg(not(test))]
static LOADER_WORKER_ENDPOINT: AtomicU64 = AtomicU64::new(0);
#[cfg(not(test))]
static LOADER_WORKER_EPOCH: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
enum LoaderJob {
    Spawn { path: &'static [u8], weight_micros: u64, job_handle: u64 },
    ConfigureRealm { endpoint: u64, descriptor: i32 },
}

#[repr(align(16))]
struct LoaderWorkerStack([u8; LOADER_WORKER_STACK_BYTES]);

#[cfg(not(test))]
static mut LOADER_WORKER_STACK: LoaderWorkerStack =
    LoaderWorkerStack([0; LOADER_WORKER_STACK_BYTES]);

#[cfg(not(test))]
const ROOTD_HEAP_BYTES: usize = 8 * 1024 * 1024;

#[cfg(not(test))]
#[repr(align(4096))]
struct RootdHeap([u8; ROOTD_HEAP_BYTES]);

#[cfg(not(test))]
static mut ROOTD_HEAP: RootdHeap = RootdHeap([0; ROOTD_HEAP_BYTES]);

#[derive(Clone, Copy)]
struct Lease {
    service_id: u64,
    exec_path: &'static [u8],
    pid: u64,
    job_handle: Option<u64>,
    application_realm: Option<u64>,
    application_realm_configured: bool,
    restart_budget: u32,
    backoff_ms: u32,
    /// Monotonic instant (ns, never 0 once set) from which this lease has been
    /// continuously `RUNNING` with a partly spent budget, or 0 when not being
    /// timed. After `SERVICE_HEALTHY_FORGIVENESS_MS` the budget is replenished.
    healthy_since_ns: u64,
    /// Monotonic deadline before which a `RESTART_PENDING` lease must not be
    /// respawned. Deadline-driven so one crashing service never parks the
    /// whole supervisor (and its IPC service) for its backoff.
    restart_not_before_ns: u64,
    /// Consecutive transient `EBUSY` job retirements (bounded kill not yet
    /// empty) deferred without charging `restart_budget`; capped by
    /// `RESTART_RETIRE_RETRY_MAX` so a stuck job still ends in a charged failure.
    retire_retries: u32,
    state: u16,
    exit_status: i32,
    weight_micros: u64,
    readiness_polls_remaining: u32,
}

#[derive(Clone, Copy)]
struct PostInitLease {
    service_id: u64,
    exec_path: &'static [u8],
    pid: u64,
    reporter_pid: u64,
    /// Nonzero while the supervisor (initd) that reported this running lease
    /// has exited and a replacement has not yet adopted it. The service keeps
    /// running but is fenced (its declared reporter is not live, so it holds no
    /// broker authority); the lease is reclaimed at this monotonic deadline.
    orphan_deadline_ns: u64,
    state: u16,
    exit_status: i32,
}

/// How long a replacement initd has to adopt a still-running service whose
/// reporter exited, before rootd retires it. Bounded so a service never keeps
/// running without any supervisor, but long enough that one slow or restarted
/// initd does not take the desktop input path down with it.
const ORPHAN_ADOPTION_GRACE_NS: u64 = 30_000_000_000;

#[cfg(not(test))]
rustos_svc_runtime::relocation_trampoline!();

#[cfg(not(test))]
rustos_user_abi::native_abi_note!();

#[cfg(not(test))]
core::arch::global_asm!(
    ".global _start",
    ".type _start, @function",
    "_start:",
    "    endbr64",
    "    xor rbp, rbp",
    "    and rsp, -16",
    "    call __rustos_svc_relocate",
    "    call __rustos_rootd_start",
    "    ud2",
);

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn __rustos_rootd_start() -> ! {
    // SAFETY: runs once at process entry, before any allocation. `ROOTD_HEAP` is a
    // private 4096-aligned static of exactly ROOTD_HEAP_BYTES that nothing else
    // uses, and `addr_of_mut!` takes its address without creating a reference.
    unsafe {
        rustos_svc_runtime::allocator::init(rustos_svc_runtime::BootstrapHeap {
            base: core::ptr::addr_of_mut!(ROOTD_HEAP.0).cast::<u8>() as usize,
            len: ROOTD_HEAP_BYTES,
        });
    }
    // A second copy of this binary is started into a limited job at boot to
    // prove the limit refuses pages; it must do that and nothing else.
    if jobs::is_limit_probe_child() {
        jobs::limit_probe_child();
    }
    debug_line(b"rootd: bootstrap enter\n");
    // Rootd owns the root descriptor; reconcile any kernel-resident session
    // tokens left after a previous rootd incarnation crashed before starting
    // a new service graph. No provider becomes live until the old job bills
    // have been atomically refunded.
    if jobs::drain_client_sessions(0).is_err() {
        fail_closed(b"rootd: crash token ledger recovery denied\n");
    }
    if component_policy::preflight().is_err()
        || service_policy::preflight().is_err()
    {
        fail_closed(b"rootd: fatal component manifest preflight failed\n");
    }
    let endpoint = create_rootd_endpoint();
    // Delegate service routing authority to the kernel before any service
    // exists to ask for it.
    kernel_policy::install();
    // Both live lease inventories come from the validated, immutable service
    // manifest. Adding a declared service no longer requires another hand-
    // maintained bootstrap array or matching list of initial zero states.
    let mut leases = BOOTSTRAP_MANIFEST.map(lease);
    let mut post_init_leases = POST_INIT_MANIFEST.map(post_init_lease);
    let mut service_checkpoints = ServiceCheckpointStore::new();
    // Every release transition is validated and recorded by the update
    // journal (RAM-backed until a persistent volume exists).
    match update_journal::UpdateJournal::new(
        syscall0(SYS_GETPID).max(0) as u64,
        1,
        rustos_svc_runtime::syscall::monotonic_nanos(),
    ) {
        Some(journal) => service_checkpoints.updates.attach_journal(journal),
        None => debug_line(b"rootd: update journal unavailable; releases are unjournaled\n"),
    }
    // Replay every acknowledged checkpoint operation from kernel-resident
    // custody before any restarted provider can scan or mutate its state.
    // Fail closed on partial/corrupt history; this is rootd-process recovery,
    // not a claim of persistence across machine power loss.
    match checkpoint_journal::replay(&mut service_checkpoints) {
        Ok(0) => debug_line(b"rootd: checkpoint journal fresh\n"),
        Ok(_) => debug_line(b"rootd: checkpoint journal replayed\n"),
        Err(_) => fail_closed(b"rootd: checkpoint journal replay refused\n"),
    }
    let mut next_core_readiness_poll_ns = 0;

    // The bootstrap manifest is the rootd-owned policy boundary for direct
    // early spawn, dependency readiness, restart fallback, and advertised
    // supervisor descriptors.
    for index in 0..leases.len() {
        if BOOTSTRAP_MANIFEST[index].bootstrap_direct {
            match index {
                0 => debug_line(b"rootd: spawn syscalld\n"),
                1 => debug_line(b"rootd: spawn vfsd\n"),
                2 => debug_line(b"rootd: spawn loaderd\n"),
                3 => debug_line(b"rootd: spawn procd\n"),
                4 => debug_line(b"rootd: spawn pagerd\n"),
                _ => {}
            }
            spawn_core_service_without_wait(&mut leases[index]);
        }
    }

    debug_line(b"rootd: core services spawned, waiting for readiness\n");
    while !service_dependencies_ready(INITD_LEASE_INDEX) {
        drain_lifecycle_events(&mut leases, &mut post_init_leases, &mut service_checkpoints);
        let served = control_drain::drain_rootd_control_requests(|| {
            serve_rootd_once(
                endpoint,
                &leases,
                &mut post_init_leases,
                &mut service_checkpoints,
                false,
                None,
            )
        });
        restart_failed_leases(
            endpoint,
            &mut leases,
            &mut post_init_leases,
            &mut service_checkpoints,
        );
        supervise_core_readiness(&mut leases, &mut next_core_readiness_poll_ns);
        if !service_dependencies_ready(INITD_LEASE_INDEX) {
            let idle_ms = bootstrap_idle_ms(
                &leases,
                next_core_readiness_poll_ns,
                rustos_svc_runtime::syscall::monotonic_nanos(),
            );
            bootstrap_idle_boundary(
                served,
                idle_ms,
                |timeout_ms| {
                    serve_rootd_once(
                        endpoint,
                        &leases,
                        &mut post_init_leases,
                        &mut service_checkpoints,
                        false,
                        Some(timeout_ms),
                    )
                },
                yield_now,
            );
        }
    }

    // The job tree is additive in this phase: report its health, never gate on it.
    match jobs::selfcheck(syscall0(SYS_GETPID) as u64) {
        0 => debug_line(b"rootd: job tree ok\n"),
        _ => debug_line(b"rootd: job tree self-check failed\n"),
    }
    match jobs::charge_probe() {
        Ok(()) => debug_line(b"rootd: job memory charge ok\n"),
        Err((before, during, after)) => {
            let mut line = [0_u8; 96];
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: job memory charge probe before/during/after:",
                &[before, during, after],
            );
            debug_line(&line[..len]);
        }
    }
    // The limited-job probe starts a second copy of this binary and faults 48 MiB
    // into it at every boot it runs, which perturbed SMP start-up in measurement
    // (CPU first-reschedule markers went missing in 4 of 60 boots against none in
    // about 130 without it). It is a test mode: build with
    // `RUSTOS_ROOTD_LIMIT_PROBE=1 cargo xtask build` to run it.
    if option_env!("RUSTOS_ROOTD_LIMIT_PROBE").is_some() {
        match jobs::limit_probe() {
            Ok((peak, limit)) => {
                let mut line = [0_u8; 96];
                let len = memory_governor::format_line(
                    &mut line,
                    b"rootd: job memory limit ok peak/limit:",
                    &[peak, limit],
                );
                debug_line(&line[..len]);
            }
            Err((code, peak, last)) => {
                let mut line = [0_u8; 96];
                let len = memory_governor::format_line(
                    &mut line,
                    b"rootd: job memory limit probe failed code/peak/last:",
                    &[u64::from(code), peak, last],
                );
                debug_line(&line[..len]);
            }
        }
    }
    debug_line(b"rootd: core services ready, spawning initd via loaderd\n");
    let _ = syscall3(
        SYS_RUSTOS_PRODUCT_MILESTONE,
        PRODUCT_MILESTONE_ROOT_CORE_READY,
        0,
        0,
    );
    job_policy_probe::boot();
    spawn_initd_via_loaderd(
        endpoint,
        &mut leases,
        &mut post_init_leases,
        &mut service_checkpoints,
    );

    debug_line(b"rootd: initd spawned\n");
    // timing(progress): one scheduling hint so the freshly activated initd runs
    // before the first supervision pass; not a wait on any condition.
    yield_now();
    let mut last_pass_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    let mut loader_realm_retry_ns = 0;
    loop {
        // Memory-pressure policy is owned by a dedicated thread that shares no
        // blocking dependency with this loop (loaderd/initd IPC, restarts,
        // allocation-heavy bookkeeping). This loop only publishes the pid
        // snapshot the thread needs, retries starting the thread until the
        // kernel allows `clone` (ENOSYS before procd), and runs the pass
        // inline while the thread is absent or wedged.
        let census_now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
        report_supervisor_stall(&mut last_pass_ns, census_now_ns);
        service_memory_pressure(&leases, &post_init_leases, census_now_ns);
        drain_lifecycle_events(&mut leases, &mut post_init_leases, &mut service_checkpoints);
        // The supervision snapshot is published at the end of this pass.
        let _ = control_drain::drain_rootd_control_requests(|| {
            serve_rootd_once_with_watch(
                endpoint,
                &leases,
                &mut post_init_leases,
                &mut service_checkpoints,
                false,
                None,
                true,
            )
        });
        restart_failed_leases(
            endpoint,
            &mut leases,
            &mut post_init_leases,
            &mut service_checkpoints,
        );
        supervise_core_readiness(&mut leases, &mut next_core_readiness_poll_ns);
        supervise_service_health(&leases, &post_init_leases, &mut service_checkpoints);
        supervise_update_deadlines(&mut service_checkpoints);
        supervise_orphaned_post_init(&mut post_init_leases, census_now_ns);
        if loader_realm_pending(&leases)
            && rustos_svc_runtime::syscall::monotonic_nanos() >= loader_realm_retry_ns
            && loader_realm::configure_ready(
                endpoint, &mut leases, &mut post_init_leases, &mut service_checkpoints,
            ).is_err()
        {
            // timing(backoff): only a failed realm configuration owns this retry.
            loader_realm_retry_ns = rustos_svc_runtime::syscall::monotonic_nanos()
                .saturating_add(u64::from(CORE_READINESS_POLL_INTERVAL_MS) * 1_000_000);
        }
        service_checkpoints.supervision_watch.publish(&leases, &post_init_leases, &service_checkpoints.updates);
        // Control IPC or the kernel's latched lifecycle publication wakes the
        // endpoint. The receive budget covers only work with an owned due time.
        let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
        let due_ns = supervisor_due_ns(
            &leases, &post_init_leases, &service_checkpoints, next_core_readiness_poll_ns,
            loader_realm_retry_ns, PRESSURE_GATE.supervisor_due_ns(now_ns, MEMORY_CENSUS_INTERVAL_NS),
        );
        let idle_ms = due_ns.saturating_sub(now_ns).div_ceil(1_000_000).max(1);
        let _ = serve_rootd_once_with_watch(
            endpoint,
            &leases,
            &mut post_init_leases,
            &mut service_checkpoints,
            false,
            Some(idle_ms),
            true,
        );
    }
}

fn loader_realm_pending(leases: &[Lease]) -> bool {
    leases.iter().any(|lease| lease.service_id == IPC_SERVICE_LOADERD
        && lease.pid != 0 && lease.state == ROOTD_LEASE_STATE_RUNNING
        && !lease.application_realm_configured)
}

fn supervisor_due_ns(
    leases: &[Lease],
    post_init_leases: &[PostInitLease],
    checkpoints: &ServiceCheckpointStore,
    core_readiness_ns: u64,
    loader_realm_retry_ns: u64,
    pressure_due_ns: u64,
) -> u64 {
    let lease_due = leases.iter().filter_map(|lease| match lease.state {
        ROOTD_LEASE_STATE_EXITED => Some(0),
        ROOTD_LEASE_STATE_RESTART_PENDING => Some(lease.restart_not_before_ns),
        ROOTD_LEASE_STATE_RUNNING if lease.restart_budget < RESTART_BUDGET_MAX => {
            Some(if lease.healthy_since_ns == 0 { 0 } else {
                lease.healthy_since_ns.saturating_add(
                    rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS * 1_000_000,
                )
            })
        }
        _ => None,
    });
    let orphan_due = post_init_leases.iter().filter(|lease| {
        lease.state == ROOTD_LEASE_STATE_RUNNING && lease.orphan_deadline_ns != 0
    }).map(|lease| lease.orphan_deadline_ns);
    lease_due.chain(orphan_due)
        .chain(checkpoints.health.next_expiry_ns())
        .chain(checkpoints.updates.next_expiry_ns())
        .chain(loader_realm_pending(leases).then_some(loader_realm_retry_ns))
        .chain([core_readiness_ns, pressure_due_ns])
        .min().unwrap_or(pressure_due_ns)
}

fn lease(spec: BootstrapServiceSpec) -> Lease {
    Lease {
        service_id: spec.service_id,
        exec_path: spec.exec_path,
        pid: 0,
        restart_budget: RESTART_BUDGET_MAX,
        backoff_ms: 250,
        healthy_since_ns: 0,
        restart_not_before_ns: 0,
        retire_retries: 0,
        state: rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY,
        exit_status: 0,
        weight_micros: spec.weight_micros,
        readiness_polls_remaining: CORE_READINESS_POLL_MAX,
        job_handle: None,
        application_realm: None,
        application_realm_configured: false,
    }
}

fn post_init_lease(spec: PostInitServiceSpec) -> PostInitLease {
    PostInitLease {
        service_id: spec.service_id,
        exec_path: spec.exec_path,
        pid: 0,
        reporter_pid: 0,
        orphan_deadline_ns: 0,
        state: rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY,
        exit_status: 0,
    }
}

fn create_rootd_endpoint() -> u64 {
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(size_of::<CommercialMaxProtocolRequest>() as u64, 0);
    if endpoint < 0 {
        fail_closed(b"rootd: fatal endpoint create failed\n");
    }
    let register = syscall2(
        SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT,
        IPC_SERVICE_ROOTD,
        endpoint as u64,
    );
    if register < 0 {
        fail_closed(b"rootd: fatal endpoint register failed\n");
    }
    debug_line(b"rootd: supervisor endpoint registered\n");
    endpoint as u64
}

fn spawn_core_service_without_wait(lease: &mut Lease) {
    if service_ready(lease.service_id) {
        lease.state = ROOTD_LEASE_STATE_RUNNING;
        return;
    }
    if spawn_tracked_with_attempts(lease, BOOTSTRAP_SPAWN_MAX_ATTEMPTS).is_err() {
        fail_closed(b"rootd: fatal bootstrap service spawn failed\n");
    }
}

fn spawn_tracked_with_attempts(lease: &mut Lease, max_attempts: u32) -> Result<(), i64> {
    let mut last_errno = 11;
    let mut attempt = 0;
    let mut retirement_pending = false;
    while attempt < max_attempts {
        if retirement_pending {
            match job_lease::retire(lease) {
                Ok(()) => retirement_pending = false,
                Err(11) => {
                    attempt += 1;
                    // timing(backoff): EBUSY means the retired job still has exiting
                    // members and no job-drained event exists; bounded by
                    // BOOTSTRAP_SPAWN_MAX_ATTEMPTS.
                    yield_now();
                    continue;
                }
                Err(errno) => return Err(errno),
            }
        }
        let job_handle = job_lease::ensure(lease)?;
        match spawn_exec(lease.exec_path, lease.weight_micros, job_handle, lease.service_id) {
            Ok(pid) => {
                lease.pid = pid;
                lease.state = ROOTD_LEASE_STATE_RUNNING;
                lease.exit_status = 0;
                lease.readiness_polls_remaining = CORE_READINESS_POLL_MAX;
                return Ok(());
            }
            Err(errno) => {
                last_errno = errno;
                match job_lease::retire(lease) {
                    Ok(()) => {}
                    Err(11) => retirement_pending = true,
                    Err(errno) => return Err(errno),
                }
                // timing(backoff): a refused spawn is retried after one scheduling
                // turn, at most `max_attempts` times.
                yield_now();
            }
        }
        attempt += 1;
    }
    Err(last_errno)
}

fn spawn_exec(path: &'static [u8], weight_micros: u64, job_handle: u64, service: u64) -> Result<u64, i64> {
    let expected_job = jobs::info(job_handle)?.id;
    let requester_pid = syscall0(SYS_GETPID);
    if requester_pid <= 0 {
        return Err(5);
    }
    register_scheduling_context_authority(
        trim_nul(path),
        requester_pid as u64,
        scheduling_context_policy_for_exec(path),
    )
    .map_err(i64::from)?;
    let args = jobs::bootstrap_args(path, weight_micros, job_handle, service);
    let result = syscall1(SYS_RUSTOS_SPAWN_EXEC, &args as *const _ as u64);
    if result < 0 {
        return Err(-result);
    }
    if jobs::process_job(result as u64) != Ok(expected_job) {
        let _ = jobs::kill(job_handle);
        return Err(5);
    }
    debug_line(b"rootd: direct job placement ok\n");
    Ok(result as u64)
}

fn spawn_initd_via_loaderd(
    endpoint: u64,
    leases: &mut [Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
) {
    let mut attempts = 0_u64;
    let mut retirement_pending = false;
    while attempts < INITD_SPAWN_MAX_ATTEMPTS as u64 {
        if retirement_pending {
            match job_lease::retire(&mut leases[INITD_LEASE_INDEX]) {
                Ok(()) => retirement_pending = false,
                Err(11) => {
                    attempts += 1;
                    drain_lifecycle_events(leases, post_init_leases, service_checkpoints);
                    serve_rootd_once(endpoint, leases, post_init_leases, service_checkpoints, false, None);
                    // timing(backoff): job retirement is still draining (EBUSY, no
                    // job-drained event); bounded by INITD_SPAWN_MAX_ATTEMPTS.
                    yield_now();
                    continue;
                }
                Err(_) => fail_closed(b"rootd: fatal failed initd job retirement\n"),
            }
        }
        let realm_ready = loader_realm::configure_ready(
            endpoint, leases, post_init_leases, service_checkpoints,
        );
        debug_line(b"rootd: initd spawn request to loaderd\n");
        let job_handle = job_lease::ensure(&mut leases[INITD_LEASE_INDEX])
            .unwrap_or_else(|_| fail_closed(b"rootd: fatal initd job creation failed\n"));
        let initd_path = leases[INITD_LEASE_INDEX].exec_path;
        let initd_weight = leases[INITD_LEASE_INDEX].weight_micros;
        match realm_ready.and_then(|_| spawn_exec_via_loaderd_cooperative(
            endpoint,
            leases,
            post_init_leases,
            service_checkpoints,
            initd_path,
            initd_weight,
            job_handle,
        )) {
            Ok(pid) => {
                debug_line(b"rootd: initd loader spawn complete\n");
                leases[INITD_LEASE_INDEX].pid = pid;
                kernel_policy::bind(pid, leases[INITD_LEASE_INDEX].service_id);
                leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
                leases[INITD_LEASE_INDEX].exit_status = 0;
                if activate_own_deferred_exec(pid).is_ok() {
                    debug_line(b"rootd: initd activated\n");
                    return;
                }
                cleanup_failed_initial_activation(
                    &mut leases[INITD_LEASE_INDEX],
                    terminate_service_process,
                )
                .unwrap_or_else(|_| {
                    fail_closed(b"rootd: fatal initial-activation child cleanup rejected\n")
                });
                let _ = job_lease::retire(&mut leases[INITD_LEASE_INDEX]);
                fail_closed(b"rootd: fatal initd activation failed\n");
            }
            Err(_) => {
                // A lost reply may hide a published child. Kill the complete
                // attempt before lending fresh placement authority on retry.
                match job_lease::retire(&mut leases[INITD_LEASE_INDEX]) {
                    Ok(()) => {}
                    Err(11) => retirement_pending = true,
                    Err(_) => fail_closed(b"rootd: fatal failed initd job retirement\n"),
                }
                attempts = attempts.saturating_add(1);
                if attempts <= 8 || attempts.is_power_of_two() {
                    debug_line(b"rootd: initd loader spawn retry\n");
                }
                drain_lifecycle_events(leases, post_init_leases, service_checkpoints);
                serve_rootd_once(
                    endpoint,
                    leases,
                    post_init_leases,
                    service_checkpoints,
                    false,
                    None,
                );
                restart_failed_leases(endpoint, leases, post_init_leases, service_checkpoints);
                // timing(backoff): the loaderd spawn attempt failed; one scheduling
                // turn between attempts, bounded by INITD_SPAWN_MAX_ATTEMPTS.
                yield_now();
            }
        }
    }
    fail_closed(b"rootd: fatal initd spawn attempts exhausted\n");
}

fn service_ready(service_id: u64) -> bool {
    if service_id == INITD_LEASE_ID {
        return false;
    }
    syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, service_id) > 0
}

fn readiness_timeout_due(lease: &mut Lease, ready: bool) -> bool {
    if ready {
        lease.readiness_polls_remaining = CORE_READINESS_POLL_MAX;
        return false;
    }
    if lease.state != ROOTD_LEASE_STATE_RUNNING || lease.pid == 0 {
        return false;
    }
    if lease.readiness_polls_remaining == 0 {
        return true;
    }
    lease.readiness_polls_remaining -= 1;
    false
}

fn supervise_core_readiness(leases: &mut [Lease], next_poll_ns: &mut u64) {
    supervise_core_readiness_with(
        leases,
        next_poll_ns,
        rustos_svc_runtime::syscall::monotonic_nanos(),
        service_ready,
        |pid| {
            terminate_service_process(pid)?;
            debug_line(b"rootd: core service readiness timed out\n");
            Ok(())
        },
    )
    .unwrap_or_else(|_| fail_closed(b"rootd: fatal unready core-service cleanup rejected\n"));
}

fn supervise_core_readiness_with(
    leases: &mut [Lease],
    next_poll_ns: &mut u64,
    now_ns: u64,
    mut ready: impl FnMut(u64) -> bool,
    mut terminate: impl FnMut(u64) -> Result<(), i32>,
) -> Result<(), i32> {
    if now_ns < *next_poll_ns {
        return Ok(());
    }
    // Control traffic may wake rootd more often than the readiness cadence.
    // Charge at most once per 250ms, without catching up missed polls against
    // a newly spawned replacement's fresh budget.
    *next_poll_ns = now_ns.saturating_add(u64::from(CORE_READINESS_POLL_INTERVAL_MS) * 1_000_000);
    for lease in leases.iter_mut().take(INITD_LEASE_INDEX) {
        if !readiness_timeout_due(lease, ready(lease.service_id)) {
            continue;
        }
        terminate(lease.pid)?;
        lease.state = ROOTD_LEASE_STATE_EXITED;
        lease.exit_status = -110;
    }
    Ok(())
}

fn service_dependencies_ready(index: usize) -> bool {
    let mask = BOOTSTRAP_MANIFEST[index].dependency_mask;
    (mask & DEP_SYSCALLD == 0 || service_ready(IPC_SERVICE_LINUX_SYSCALLD))
        && (mask & DEP_VFSD == 0 || service_ready(IPC_SERVICE_VFSD))
        && (mask & DEP_LOADERD == 0 || service_ready(IPC_SERVICE_LOADERD))
        && (mask & DEP_PROCD == 0 || service_ready(IPC_SERVICE_PROCD))
        && (mask & DEP_PAGERD == 0 || service_ready(IPC_SERVICE_PAGERD))
}

fn drain_lifecycle_events(
    leases: &mut [Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
) {
    let mut events = [LifecycleEventWire::default(); LIFECYCLE_DRAIN_MAX_EVENTS];
    let mut count = 0_u32;
    let args = LifecycleDrainBrokerArgs {
        abi_version: LIFECYCLE_DRAIN_BROKER_ABI_VERSION,
        mode: 0,
        reserved1: 0,
        out_events_ptr: events.as_mut_ptr() as u64,
        out_capacity: events.len() as u32,
        reserved2: 0,
        out_count_ptr: (&mut count as *mut u32) as u64,
    };
    if syscall1(
        SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER,
        (&args as *const LifecycleDrainBrokerArgs) as u64,
    ) < 0
    {
        fail_closed(b"rootd: fatal lifecycle evidence drain rejected\n");
    }
    for event in events.iter().take(count as usize) {
        if event.event != LIFECYCLE_EVENT_EXIT {
            continue;
        }
        for lease in leases.iter_mut() {
            if lease.pid == event.pid {
                lease.state = ROOTD_LEASE_STATE_EXITED;
                lease.exit_status = event.exit_status;
                match job_lease::retire(lease) {
                    Ok(()) | Err(11) => {}
                    Err(_) => fail_closed(b"rootd: fatal exited service job retirement failed\n"),
                }
                break;
            }
        }
        for lease in post_init_leases.iter_mut() {
            if lease.pid == event.pid {
                lease.state = ROOTD_LEASE_STATE_EXITED;
                lease.exit_status = event.exit_status;
                if lease.service_id == IPC_SERVICE_SESSIOND {
                    // Sessiond's authority has ended. All outstanding
                    // client-Job charges are retired immediately, including
                    // clients whose process-exit notification arrived earlier.
                    service_checkpoints.sessions.owner_exited(
                        event.pid,
                        |job, provider, token| jobs::release_client_session(job, provider, token)
                            .map(|_| ())
                            .map_err(|err| err as i32),
                    ).unwrap_or_else(|_| {
                        fail_closed(b"rootd: fatal sessiond charge settlement failed\n")
                    });
                    // All per-provider token tombstones may now be retired:
                    // this exact service PID has exited and cannot submit
                    // any delayed new control IPC under its old identity.
                    jobs::drain_client_sessions(event.pid).unwrap_or_else(|_| {
                        fail_closed(b"rootd: fatal exited-provider kernel ledger drain\n")
                    });
                }
                break;
            }
        }
        // Only an authenticated kernel EXIT for the exact active provider
        // incarnation can retire its client Job charges. Do not drain on a
        // timeout or on an untrusted broker's request to close a PID.
        let funded_provider_exited =
            leases.iter().any(|lease| {
                lease.service_id == IPC_SERVICE_VFSD
                    && lease.pid == event.pid
                    && lease.state == ROOTD_LEASE_STATE_EXITED
            }) || post_init_leases.iter().any(|lease| {
                lease.service_id == IPC_SERVICE_NETD
                    && lease.pid == event.pid
                    && lease.state == ROOTD_LEASE_STATE_EXITED
            });
        if funded_provider_exited {
            service_checkpoints.providers.owner_exit_pid(
                event.pid,
                |provider| jobs::drain_client_sessions(provider)
                    .map(|_|()).map_err(|err|err as i32),
            ).unwrap_or_else(|_| {
                fail_closed(b"rootd: fatal provider session retirement failed\n")
            });
        }
        service_checkpoints.health.forget_pid(event.pid);
        service_checkpoints.updates.on_exit(event.pid);
        service_checkpoints.activation.deactivate_pid(event.pid);
        if leases
            .iter()
            .any(|lease| lease.service_id == INITD_LEASE_ID && lease.pid == event.pid)
        {
            // initd is replaceable and re-adopts exact live leases on start.
            // Its exit fences what it reported; it does not kill it.
            orphan_post_init_dependents(
                post_init_leases,
                event.pid,
                rustos_svc_runtime::syscall::monotonic_nanos(),
            );
        } else {
            revoke_post_init_dependents(post_init_leases, event.pid);
        }
    }
    adopt_running_bootstrap_services(leases, service_checkpoints);
}

/// Every running bootstrap lease is one published incarnation in the single
/// activation owner, exactly like a post-init lease, so "one live incarnation
/// per service" and restart ordering are enforced in one place. Leases are
/// rootd's own record of what it spawned; the book adds no authority.
fn adopt_running_bootstrap_services(leases: &[Lease], store: &mut ServiceCheckpointStore) {
    for lease in leases.iter().filter(|lease| {
        lease.pid != 0 && lease.state == ROOTD_LEASE_STATE_RUNNING && lease.service_id != 0
    }) {
        if store.activation.is_active(lease.service_id, lease.pid) {
            continue;
        }
        let job_generation = jobs::process_job(lease.pid).map(|job| job as u32).unwrap_or(1);
        if store.activation.adopt_bootstrap(lease.service_id, lease.pid, job_generation).is_err() {
            fail_closed(b"rootd: activation owner rejected a bootstrap lease\n");
        }
    }
}

/// A running child inherits supervisor admission only while that supervisor is
/// alive.  In particular, uiserver must not keep SESSION_POLICY-derived
/// authority after the session service that reported it has exited.
/// The manifest lease supervisor uses *authenticated* exact incarnation
/// health evidence, never a service-name-based watchdog permission.
/// Staged candidate deadline expiry is a rollback-required transition;
/// without verified old-image custody it must never pretend that rollback
/// finished. The initd supervisor can inspect and coordinate a restore.
fn supervise_update_deadlines(store: &mut ServiceCheckpointStore) {
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    for service in store.updates.expired(now_ns).into_iter().flatten() {
        let _ = service;
        debug_line(b"rootd: image trial deadline expired; rollback required\n");
    }
}

fn supervise_service_health(
    leases: &[Lease],
    post_init: &[PostInitLease],
    store: &mut ServiceCheckpointStore,
) {
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    let expired = store.health.expire(now_ns, |service, pid| {
        current_service_id_for_sender(
            leases, post_init, IpcSenderIdentity { pid, tid: 1 },
        ).is_ok_and(|found| found == service)
    });
    for (service, pid) in expired.into_iter().flatten() {
        debug_line(b"rootd: authenticated service health timeout\n");
        terminate_service_process(pid)
            .unwrap_or_else(|_| fail_closed(b"rootd: health termination rejected\n"));
        if service == IPC_SERVICE_SESSIOND {
            store.sessions.owner_exited(pid, |job, provider, token| {
                jobs::release_client_session(job, provider, token).map(|_| ()).map_err(|err| err as i32)
            }).unwrap_or_else(|_| {
                fail_closed(b"rootd: health session settlement failed\n")
            });
        }
    }
}

/// The reporter that exited is initd. Its directly reported services keep
/// running, fenced from broker authority (`declared_reporter_is_live` fails
/// for a dead reporter, and so does every descendant chain through them), and
/// get `ORPHAN_ADOPTION_GRACE_NS` for a replacement initd to adopt them.
/// Supervisor death must degrade the tree, not cascade through it.
fn orphan_post_init_dependents(
    post_init_leases: &mut [PostInitLease],
    reporter_pid: u64,
    now_ns: u64,
) {
    if reporter_pid == 0 {
        return;
    }
    for lease in post_init_leases.iter_mut() {
        if lease.state == ROOTD_LEASE_STATE_RUNNING
            && lease.reporter_pid == reporter_pid
            && lease.orphan_deadline_ns == 0
        {
            lease.orphan_deadline_ns = now_ns.saturating_add(ORPHAN_ADOPTION_GRACE_NS).max(1);
        }
    }
}

/// The current initd (already authenticated by the caller) asks about a lease
/// whose previous reporter exited: the exact live incarnation is handed to the
/// new supervisor, which then validates its endpoint and either tracks it or
/// reclaims it. Returns whether the lease was rebound.
fn adopt_orphaned_post_init_lease(
    post_init_leases: &mut [PostInitLease],
    service_id: u64,
    new_reporter_pid: u64,
) -> bool {
    let Some(lease) = post_init_leases
        .iter_mut()
        .find(|lease| lease.service_id == service_id)
    else {
        return false;
    };
    if lease.state != ROOTD_LEASE_STATE_RUNNING
        || lease.orphan_deadline_ns == 0
        || new_reporter_pid == 0
        || lease.reporter_pid == new_reporter_pid
    {
        return false;
    }
    lease.reporter_pid = new_reporter_pid;
    lease.orphan_deadline_ns = 0;
    true
}

/// Retires orphaned leases nobody adopted in time, with their whole dependent
/// closure, exactly like an explicit reclaim.
fn supervise_orphaned_post_init(post_init_leases: &mut [PostInitLease], now_ns: u64) {
    supervise_orphaned_post_init_with(
        post_init_leases,
        now_ns,
        |service_id| {
            revoke_service_endpoint(service_id)
                .unwrap_or_else(|_| fail_closed(b"rootd: fatal orphan endpoint revoke failed\n"));
            Ok(())
        },
        |pid| {
            terminate_service_process(pid)
                .unwrap_or_else(|_| fail_closed(b"rootd: fatal orphan termination failed\n"));
            Ok(())
        },
    );
}

fn supervise_orphaned_post_init_with(
    post_init_leases: &mut [PostInitLease],
    now_ns: u64,
    mut revoke_endpoint: impl FnMut(u64) -> Result<(), i32>,
    mut terminate: impl FnMut(u64) -> Result<(), i32>,
) {
    for index in 0..post_init_leases.len() {
        let lease = post_init_leases[index];
        if lease.state != ROOTD_LEASE_STATE_RUNNING
            || lease.orphan_deadline_ns == 0
            || now_ns < lease.orphan_deadline_ns
        {
            continue;
        }
        debug_line(b"rootd: orphaned service not adopted in time; retiring\n");
        let _ = reclaim_post_init_lease_with(
            post_init_leases,
            lease.service_id,
            lease.pid,
            &mut revoke_endpoint,
            &mut terminate,
        );
    }
}

fn revoke_post_init_dependents(post_init_leases: &mut [PostInitLease], reporter_pid: u64) {
    if reporter_pid == 0 {
        return;
    }
    revoke_post_init_dependents_with(
        post_init_leases,
        reporter_pid,
        revoke_service_endpoint,
        terminate_service_process,
    )
    .unwrap_or_else(|_| {
        fail_closed(b"rootd: fatal dependent post-init lease termination rejected\n")
    });
}

/// The rootd-owned reporter graph is small and fixed. Prepare a complete
/// transitive closure before issuing *any* fallible kernel operation; neither
/// an old exited intermediate lease nor a malformed cycle may silently leave
/// a live grandchild with inherited authority.
fn collect_post_init_descendants(
    leases: &[PostInitLease],
    root_pid: u64,
    include_exited: bool,
) -> Result<[bool; POST_INIT_MANIFEST.len()], i32> {
    if root_pid == 0 || leases.len() > POST_INIT_MANIFEST.len() {
        return Err(22);
    }
    let mut selected = [false; POST_INIT_MANIFEST.len()];
    let mut reporters = [0_u64; POST_INIT_MANIFEST.len() + 1];
    reporters[0] = root_pid;
    let mut count = 1_usize;
    let mut cursor = 0_usize;
    while cursor < count {
        let reporter = reporters[cursor];
        cursor += 1;
        for (index, lease) in leases.iter().enumerate() {
            let eligible = lease.state == ROOTD_LEASE_STATE_RUNNING
                || (include_exited
                    && lease.state != rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
            if selected[index] || !eligible || lease.reporter_pid != reporter {
                continue;
            }
            // In a valid graph there is only one live lease per PID. Refuse
            // ambiguous ancestry, cycles and a broken nonempty lease rather
            // than allowing table order to decide who to terminate.
            if lease.pid == 0
                || reporters[..count].contains(&lease.pid)
                || count == reporters.len()
            {
                return Err(71);
            }
            selected[index] = true;
            reporters[count] = lease.pid;
            count += 1;
        }
    }
    Ok(selected)
}

fn revoke_post_init_dependents_with(
    post_init_leases: &mut [PostInitLease],
    reporter_pid: u64,
    mut revoke_endpoint: impl FnMut(u64) -> Result<(), i32>,
    mut terminate: impl FnMut(u64) -> Result<(), i32>,
) -> Result<(), i32> {
    let selected = collect_post_init_descendants(post_init_leases, reporter_pid, false)?;

    // First revoke the *entire* closure; only then begin asynchronous process
    // termination. The production caller fail-closes on any callback failure.
    for (index, lease) in post_init_leases.iter().enumerate() {
        if selected[index] {
            revoke_endpoint(lease.service_id)?;
        }
    }
    for (index, lease) in post_init_leases.iter_mut().enumerate() {
        if selected[index] {
            terminate(lease.pid)?;
            lease.state = ROOTD_LEASE_STATE_EXITED;
            lease.exit_status = 9;
        }
    }
    Ok(())
}

fn revoke_service_endpoint(service_id: u64) -> Result<(), i32> {
    let status = syscall2(SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT, service_id, 0);
    if status < 0 {
        Err((-status) as i32)
    } else {
        Ok(())
    }
}

fn serve_rootd_once(
    endpoint: u64,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    blocking: bool,
    timeout_ms: Option<u64>,
) -> bool {
    serve_rootd_once_with_watch(endpoint, leases, post_init_leases, service_checkpoints, blocking, timeout_ms, false)
}

fn serve_rootd_once_with_watch(
    endpoint: u64,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    blocking: bool,
    timeout_ms: Option<u64>,
    main_pass_publishes_watch: bool,
) -> bool {
    if endpoint == 0 {
        fail_closed(b"rootd: fatal missing supervisor endpoint\n");
    }
    let mut request = core::mem::MaybeUninit::<CommercialMaxProtocolRequest>::uninit();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let received = match timeout_ms {
        Some(timeout_ms) => {
            let args = IpcRecvWithSenderArgs {
                endpoint,
                request_ptr: request.as_mut_ptr() as u64,
                request_capacity: size_of::<CommercialMaxProtocolRequest>() as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            syscall2(
                SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                (&args as *const IpcRecvWithSenderArgs) as u64,
                timeout_ms.max(1),
            )
        }
        None => {
            let recv_syscall = if blocking {
                SYS_RUSTOS_IPC_RECV_WITH_SENDER
            } else {
                SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER
            };
            syscall6(
                recv_syscall,
                endpoint,
                request.as_mut_ptr() as u64,
                size_of::<CommercialMaxProtocolRequest>() as u64,
                (&mut reply_cap as *mut u64) as u64,
                (&mut sender_pid as *mut u64) as u64,
                (&mut sender_tid as *mut u64) as u64,
            )
        }
    };
    if received < 0 {
        if blocking && timeout_ms.is_none() {
            fail_closed(b"rootd: fatal supervisor blocking recv failed\n");
        }
        return false;
    }
    let received = received as usize;
    let mut expanded;
    let (request, compact) = if received == size_of::<CommercialMaxProtocolRequest>() {
        // SAFETY: A successful receive of the full length initialized all
        // fields; the wire struct contains only integers and byte arrays.
        (unsafe { request.assume_init_ref() }, false)
    } else {
        if received > size_of::<CommercialMaxProtocolRequest>() {
            reply_commercial_max_error(reply_cap, CommercialMaxProtocolHeader::default(), 22);
            return true;
        }
        // SAFETY: Receive wrote exactly this prefix of the live slot. Do
        // not form a reference to the uninitialized tail.
        let bytes = unsafe { core::slice::from_raw_parts(request.as_ptr().cast::<u8>(), received) };
        let Some((prefix, payload)) = RootdCheckpointRequestPrefix::decode(bytes) else {
            let header = if received >= size_of::<CommercialMaxProtocolHeader>() {
                // SAFETY: The initialized bytes cover the integer-only header.
                unsafe { bytes.as_ptr().cast::<CommercialMaxProtocolHeader>().read_unaligned() }
            } else {
                CommercialMaxProtocolHeader::default()
            };
            if RootdCheckpointRequestPrefix::allows(header) {
                let mut reply = RootdCheckpointResponse::new(header);
                reply.status = 22;
                send_checkpoint_response(reply_cap, &reply);
            } else {
                reply_commercial_max_error(reply_cap, header, 22);
            }
            return true;
        };
        expanded = CommercialMaxProtocolRequest {
            header: prefix.header,
            arg0: prefix.service,
            arg1: prefix.cursor,
            payload_len: prefix.payload_len,
            ..CommercialMaxProtocolRequest::default()
        };
        expanded.payload[..payload.len()].copy_from_slice(payload);
        (&expanded, true)
    };
    reply_commercial_max_request(
        reply_cap,
        request,
        compact,
        leases,
        post_init_leases,
        service_checkpoints,
        IpcSenderIdentity {
            pid: sender_pid,
            tid: sender_tid,
        },
    );
    // Standalone accounting does not mutate the published supervision
    // fields, irrespective of transport width. The bounded post-init pass
    // publishes again after reconciling lifecycle events; do not defer in
    // bootstrap or nested serving, which do not own that publication.
    let defer_watch = defer_request_watch(
        request.header, compact, main_pass_publishes_watch,
        option_env!("RUSTOS_ROOTD_EAGER_CHECKPOINT_WATCH").is_some(),
        option_env!("RUSTOS_ROOTD_EAGER_PROVIDER_WATCH") == Some("1"),
    );
    if !defer_watch {
        service_checkpoints.supervision_watch.publish(leases, post_init_leases, &service_checkpoints.updates);
    }
    checkpoint_journal::maintain(service_checkpoints);
    true
}

fn defer_request_watch(
    header: CommercialMaxProtocolHeader, compact: bool, main_pass_publishes_watch: bool,
    eager_checkpoint: bool, eager_provider: bool,
) -> bool {
    if !main_pass_publishes_watch || header.protocol != COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR {
        return false;
    }
    if RootdCheckpointRequestPrefix::standalone_provider_op(header.op) {
        return !eager_provider && !(compact && eager_checkpoint);
    }
    compact && !eager_checkpoint
}

fn send_checkpoint_response(reply_cap: u64, response: &RootdCheckpointResponse) -> i64 {
    let len = response.wire_len().expect("bounded checkpoint reply");
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (response as *const RootdCheckpointResponse) as u64,
        len as u64,
    )
}

fn reply_commercial_max_error(reply_cap: u64, header: CommercialMaxProtocolHeader, status: i32) {
    let mut response = CommercialMaxProtocolResponse {
        header,
        status,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let _ = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
}

/// MUTATE_BATCH reports its committed-prefix length in value0, so a request
/// refused before its handler runs (envelope, sender, protocol) must carry
/// exactly zero there, not the lease-count preamble every other reply seeds.
fn reply_preamble_value0(op: u16, lease_count: usize) -> u64 {
    if matches!(
        op,
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE
    ) {
        0
    } else {
        lease_count as u64
    }
}

fn reply_commercial_max_request(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    compact: bool,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    sender: IpcSenderIdentity,
) {
    let profile_start = control_profile::begin(request.header.ticket, compact);
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        value0: reply_preamble_value0(request.header.op, leases.len()),
        ..CommercialMaxProtocolResponse::default()
    };
    if request.header.op == COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL {
        debug_line(b"rootd: readiness request received\n");
    }
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = match validate_commercial_max_request(request, sender) {
        Ok(()) => match fill_commercial_max_response(
            request,
            leases,
            post_init_leases,
            service_checkpoints,
            &mut response,
            sender,
        ) {
            Ok(()) => 0,
            Err(errno) => errno,
        },
        Err(errno) => errno,
    };
    if response.status != 0 {
        let keep_partial_charge_batch = request.header.op
            == COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
            && response.payload_len as usize == rustos_component_model::provider_wire::BYTES;
        let keep_partial_close = request.header.op
            == COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE
            && response.value1 == 1;
        // MUTATE_BATCH (and combined partial commits) report their committed
        // progress on failure; every other failed reply carries no values.
        if request.header.op != COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
            && !keep_partial_charge_batch
            && !keep_partial_close
        {
            response.value0 = 0;
            response.value1 = 0;
        }
        response.descriptor_count = 0;
        if !keep_partial_charge_batch {
            response.payload_len = 0;
        }
    }
    if request.header.op == COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL && response.status != 0 {
        debug_line(b"rootd: readiness denied\n");
    }
    let profile_end = profile_start.map(|_| rustos_svc_runtime::syscall::monotonic_nanos());
    let replied = if compact {
        let mut short = RootdCheckpointResponse::new(response.header);
        short.status = response.status;
        short.value0 = response.value0;
        short.value1 = response.value1;
        short.payload_len = response.payload_len;
        let len = response.payload_len as usize;
        short.payload[..len].copy_from_slice(&response.payload[..len]);
        send_checkpoint_response(reply_cap, &short)
    } else {
        syscall3(
            SYS_RUSTOS_IPC_REPLY,
            reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        )
    };
    control_profile::finish(request.header.op, request.header.ticket, profile_start, profile_end);
    if request.header.op == COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL && replied < 0 {
        debug_line(b"rootd: readiness reply failed\n");
    }
    if request.header.op == COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL
        && response.status == 0
        && replied >= 0
    {
        debug_line(b"rootd: readiness replied ok\n");
    }
}

fn validate_commercial_max_request(
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    if !request.has_valid_envelope() {
        return Err(22);
    }
    validate_sender_subject(request, sender)?;
    match request.header.protocol {
        COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR => match request.header.op {
            COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST
            | COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH => {
                validate_empty_request_body(request, false)
            }
            COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE | COMMERCIAL_MAX_ROOTD_OP_RESTART_POLICY
            | COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH => {
                validate_empty_request_body(request, true)
            }
            COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL
            | COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL
            | COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN
            | COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE
            | COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_HEARTBEAT
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_INSPECT
            | COMMERCIAL_MAX_ROOTD_OP_SLOW_REQUEST_AUTHORIZE => Ok(()),
            COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT => {
                if request.path_len == 0
                    || request.payload_len != 0
                    || request.arg0 != 0
                    || request.arg1 != 0
                    || request.arg2 != 0
                    || request.arg3 != 0
                {
                    Err(22)
                } else {
                    Ok(())
                }
            }
            _ => Err(22),
        },
        COMMERCIAL_MAX_PROTOCOL_CAPABILITY => match request.header.op {
            COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT
            | COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE
            | COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW => {
                if request.path_len != 0
                    || request.payload_len != 0
                    || request.arg2 != 0
                    || request.arg3 != 0
                    || request.arg0 == 0 && request.arg1 != 0
                {
                    Err(22)
                } else {
                    Ok(())
                }
            }
            _ => Err(22),
        },
        _ => Err(22),
    }
}

fn validate_empty_request_body(
    request: &CommercialMaxProtocolRequest,
    allow_arg0: bool,
) -> Result<(), i32> {
    if request.path_len != 0
        || request.payload_len != 0
        || (!allow_arg0 && request.arg0 != 0)
        || request.arg1 != 0
        || request.arg2 != 0
        || request.arg3 != 0
    {
        Err(22)
    } else {
        Ok(())
    }
}

fn validate_sender_subject(
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    if request.header.subject_pid == 0
        || request.header.subject_tid == 0
        || sender.pid == 0
        || sender.tid == 0
    {
        return Err(22);
    }
    if request.header.subject_pid != sender.pid || request.header.subject_tid != sender.tid {
        return Err(13);
    }
    Ok(())
}

fn fill_commercial_max_response(
    request: &CommercialMaxProtocolRequest,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    response: &mut CommercialMaxProtocolResponse,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    if request.header.protocol == COMMERCIAL_MAX_PROTOCOL_CAPABILITY {
        return fill_capability_response(request, leases, response);
    }
    match request.header.op {
        COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH => {
            if request.arg0 == 0
                || !leases.iter().any(|l| l.service_id == INITD_LEASE_ID && l.pid == sender.pid
                    && l.state == ROOTD_LEASE_STATE_RUNNING)
                || rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_INITD, sender.pid) < 0
            {
                return Err(13);
            }
            // Verifies delegated notify authority and latches an initial
            // reconciliation even before the receiver enrolls with the kernel.
            if rustos_svc_runtime::ipc::notify_endpoint(request.arg0) < 0 {
                return Err(13);
            }
            service_checkpoints.supervision_watch.install(
                sender.pid, request.arg0, leases, post_init_leases, &service_checkpoints.updates,
            );
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST => {
            fill_manifest_descriptors(leases, response);
            response.payload_len = write_manifest_payload(leases, &mut response.payload) as u32;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE => {
            let lease = lease_by_index(leases, request.arg0 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = lease_descriptor(lease, request.header.op, 0);
            response.capability = lease_capability(lease);
            response.payload_len = write_payload_struct(&lease_wire(lease), &mut response.payload);
            response.value1 = lease.pid;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH => {
            fill_dependency_graph(leases, response);
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_RESTART_POLICY => {
            let lease = lease_by_index(leases, request.arg0 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = lease_descriptor(lease, request.header.op, 0);
            response.value0 = lease.restart_budget as u64;
            response.value1 = lease.backoff_ms as u64;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL => {
            // The report is canonical IDL 522; the old scalar arg/path form is
            // a hard error. Decoding yields the one internal request the
            // lease and update paths already authenticate.
            if request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0
                || request.arg3 != 0 || request.path_len != 0 || request.payload_len == 0
            {
                return Err(22);
            }
            let report = rustos_component_model::lease_report::decode(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            let mut canonical = *request;
            canonical.payload_len = 0;
            canonical.arg0 = report.service;
            canonical.arg1 = report.pid;
            canonical.path_len = report.exec_path.len() as u32;
            canonical.path[..report.exec_path.len()].copy_from_slice(report.exec_path.as_bytes());
            let request = &canonical;
            // Pure update-state preflight MUST precede lease publication.
            // A declined update must not leave an accepted child with an
            // error reply and an ambiguous parent-ownership transaction.
            let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
            service_checkpoints.updates.may_publish(
                request.arg0, request.arg1, now_ns,
            )?;
            // An idempotent replay of the already-published incarnation passes
            // through; a fresh publication must be admitted by the single
            // activation owner (parent published, no live twin) BEFORE any
            // lease state changes.
            let replay = service_checkpoints.activation.is_active(request.arg0, request.arg1);
            if !replay {
                service_checkpoints.activation.check(request.arg0)?;
            }
            register_post_init_service_lease(leases, post_init_leases, request, sender)?;
            if !replay {
                // Job generation is the low half of the kernel JobId; it is
                // only recorded as witness metadata, never as authority.
                let job_generation = jobs::process_job(request.arg1)
                    .map(|job| job as u32)
                    .unwrap_or(1);
                service_checkpoints
                    .activation
                    .activate(request.arg0, request.arg1, job_generation)
                    .unwrap_or_else(|_| {
                        fail_closed(b"rootd: activation owner rejected a checked lease\n")
                    });
            }
            service_checkpoints.updates.published(
                request.arg0, request.arg1, now_ns,
            )?;
            response.value0 = request.arg0;
            response.value1 = request.arg1;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SLOW_REQUEST_AUTHORIZE => {
            // Canonical IDL 523. The subject is the kernel-stamped sender,
            // never a field of the request; the decision is the exact-
            // incarnation personality policy, not a role or a name.
            if request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0
                || request.arg3 != 0 || request.path_len != 0 || request.payload_len == 0
            {
                return Err(22);
            }
            let query = rustos_component_model::slow_authorization::decode(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            let service = authorize_sender_slow_grant(
                leases, post_init_leases, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::SpawnProcess,
            )?;
            let subject = personality_principal(sender.pid)?;
            let mut principals = alloc::vec::Vec::new();
            for lease in leases.iter().filter(|lease| {
                lease.pid != 0 && lease.state == ROOTD_LEASE_STATE_RUNNING
                    && service_policy::policy_of(lease.service_id)
                        .is_some_and(|row| !row.personalities.is_empty())
            }) {
                principals.try_reserve(1).map_err(|_| 12)?;
                principals.push((lease.service_id, personality_principal(lease.pid)?));
            }
            service_checkpoints.personality.refresh(&principals)?;
            let revision = service_checkpoints.personality.authorize(
                rustos_component_model::personality::PolicyKey {
                    personality: query.personality,
                    operation: query.request,
                    namespace: query.namespace,
                },
                subject,
            )?;
            response.value0 = revision;
            response.value1 = service;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT => {
            let authority = issue_scheduling_context_authority(request, sender)?;
            response.payload_len = write_payload_struct(&authority, &mut response.payload);
            response.value0 = authority.token;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH => {
            fill_post_init_lease_snapshot_batch(
                leases, post_init_leases, request, response, sender,
            )
        }
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL => {
            if request.path_len != 0
                || request.arg0 != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let query = rustos_component_model::lease_snapshot::decode_query(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            query_post_init_lease(leases, post_init_leases, query.service, sender)?;
            if adopt_orphaned_post_init_lease(post_init_leases, query.service, sender.pid) {
                debug_line(b"rootd: orphaned service rebound to current initd\n");
            }
            let lease = query_post_init_lease(
                leases, post_init_leases, query.service, sender,
            )?;
            let wire = rustos_component_model::lease_snapshot::encode_reply(
                query, lease.pid, lease.state,
            ).map_err(|_| 12)?;
            if wire.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..wire.len()].copy_from_slice(&wire);
            response.payload_len = wire.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL => {
            let ack = reclaim_post_init_lease(leases, post_init_leases, request, sender)?;
            // The canonical IDL ack is prepared and bounded before the
            // destructive revocation. No allocation happens after it commits.
            response.payload[..ack.len()].copy_from_slice(&ack);
            response.payload_len = ack.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE
        | COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE => {
            use rustos_component_model::client_session_wire::{
                self, CHARGE, RELEASE,
            };
            // There is no scalar fallback; old callers sending arg0/arg1
            // instead of a generated-IDL canonical frame are rejected.
            if request.arg0 != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
                || request.path_len != 0
            {
                return Err(22);
            }
            let control = client_session_wire::decode_request(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            if (request.header.op == COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE
                    && control.operation != CHARGE)
                || (request.header.op == COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE
                    && control.operation != RELEASE)
            {
                return Err(22);
            }
            authorize_service_slow_grant(
                leases, post_init_leases, IPC_SERVICE_SESSIOND, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::ChargeClientSession,
            )?;
            service_checkpoints.sessions.bind_owner(
                sender.pid,
                |job, provider, token| jobs::release_client_session(job, provider, token)
                    .map(|_| ())
                    .map_err(|err| err as i32),
            )?;
            let job_id = if control.operation == CHARGE {
                service_checkpoints.sessions.charge(
                    control.token,
                    control.client_pid,
                    |pid| jobs::process_job(pid).map_err(|err| err as i32),
                    |pid, job| jobs::charge_client_session(pid, job, sender.pid, control.token)
                        .map(|_| ())
                        .map_err(|err| err as i32),
                )?
            } else {
                service_checkpoints.sessions.release_trusted(
                    control.token,
                    |job, provider, token| jobs::release_client_session(job, provider, token)
                        .map(|_| ())
                        .map_err(|err| err as i32),
                )?
            };
            let canonical = client_session_wire::encode_ack(control, job_id)
                .map_err(|_| 12)?;
            if canonical.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..canonical.len()].copy_from_slice(&canonical);
            response.payload_len = canonical.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE
        | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE
        | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL
        | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK => {
            let encoded = provider_control::execute(
                request, sender, leases, post_init_leases,
                &mut service_checkpoints.providers,
            )?;
            if encoded.len() > response.payload.len() { return Err(75); }
            response.payload[..encoded.len()].copy_from_slice(&encoded);
            response.payload_len = encoded.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH => {
            let (retired, count) = provider_control::execute_ack_batch(
                request, sender, leases, post_init_leases,
                &mut service_checkpoints.providers,
            )?;
            response.payload_len = 0;
            response.value0 = retired;
            response.value1 = count;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_HEARTBEAT => {
            use rustos_component_model::health_wire;
            if request.arg0 != 0 || request.arg1 != 0
                || request.arg2 != 0 || request.arg3 != 0 || request.path_len != 0
            {
                return Err(22);
            }
            let pulse = health_wire::decode_pulse(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            if pulse.incarnation_pid != sender.pid {
                return Err(13);
            }
            authorize_service_slow_grant(
                leases, post_init_leases, pulse.service, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::ReportComponentHealth,
            ).map_err(|errno| {
                if pulse.sequence == 1 {
                    // A service whose heartbeat is never accepted is otherwise
                    // invisible; name the first refusal once per attempt.
                    debug_line(
                        alloc::format!(
                            "rootd: health pulse refused service={} pid={} errno={}\n",
                            pulse.service, sender.pid, errno
                        )
                        .as_bytes(),
                    );
                }
                errno
            })?;
            // Prepare the reply first. Even if encoding/heap admission fails,
            // no health counter or expiry deadline has yet been modified.
            let ack = health_wire::encode_accept(pulse).map_err(|_| 12)?;
            if ack.len() > response.payload.len() {
                return Err(75);
            }
            let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
            // Avoid accepting fresh health while rejecting the same pulse's
            // update trial transition; no half-observed healthy candidate.
            service_checkpoints.updates.may_accept_health(
                pulse.service, sender.pid, now_ns,
            )?;
            let duplicate=service_checkpoints.health.is_duplicate(
                pulse.service,sender.pid,pulse.sequence,
            );
            let health_undo = service_checkpoints.health.snapshot(pulse.service);
            let deadline = service_checkpoints.health.report(
                pulse.service, sender.pid, pulse.sequence, now_ns,
            )?;
            if !duplicate && pulse.sequence == 1 {
                // One line per service incarnation proves its heartbeat
                // source really runs; later pulses are deliberately silent.
                debug_line(
                    alloc::format!(
                        "rootd: health first pulse service={} pid={}\n",
                        pulse.service, sender.pid
                    )
                    .as_bytes(),
                );
            }
            if !duplicate {
                // A copyout-lost ACK may repeat an already accepted pulse.
                // Such a replay must never counterfeit 3 health witnesses
                // and seal a candidate update without new progress.
                // A failed update-journal write must not leave the report
                // committed: the retry would be a "duplicate" that never
                // advances the trial. Undo the report so it is re-evaluated.
                if let Err(errno) = service_checkpoints.updates.healthy(
                    pulse.service, sender.pid, now_ns,
                ) {
                    service_checkpoints.health.restore(health_undo);
                    return Err(errno);
                }
            }
            response.payload[..ack.len()].copy_from_slice(&ack);
            response.payload_len = ack.len() as u32;
            response.value0 = 0;
            response.value1 = deadline;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE
        | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM
        | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK
        | COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL => {
            use rustos_component_model::update_wire;
            use rustos_component_model::policy_ops::SlowBrokerOperation as Op;
            if request.arg0 != 0 || request.arg1 != 0
                || request.arg2 != 0 || request.arg3 != 0
                || request.path_len != 0
            {
                return Err(22);
            }
            let approval = update_wire::decode(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            // STAGE is a trusted loaderd attestation of the previously
            // validated signed image; all other mutations are initd's
            // exact principal. This digest alone is never execution proof.
            let (owner, operation) = if request.header.op == COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE {
                (IPC_SERVICE_LOADERD, Op::UpgradeComponent)
            } else if request.header.op == COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK {
                (service_manifest::INITD_LEASE_ID, Op::RollbackComponent)
            } else {
                (service_manifest::INITD_LEASE_ID, Op::UpgradeComponent)
            };
            authorize_service_slow_grant(
                leases, post_init_leases, owner, sender, operation,
            )?;
            let phase = match request.header.op {
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE => {
                    let current = post_init_leases.iter().find(|lease| {
                        lease.service_id == approval.service
                            && lease.state == ROOTD_LEASE_STATE_RUNNING
                            && lease.pid != 0
                    }).ok_or(116)?;
                    service_checkpoints.updates.stage(
                        approval, current.pid,
                        rustos_svc_runtime::syscall::monotonic_nanos(),
                    )?
                }
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM => service_checkpoints.updates.arm(
                    approval, rustos_svc_runtime::syscall::monotonic_nanos(),
                )?,
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK =>
                    service_checkpoints.updates.rollback(approval)?,
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL =>
                    service_checkpoints.updates.seal(approval)?,
                _ => return Err(22),
            };
            response.value0 = approval.epoch;
            response.value1 = phase as u64;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_UPDATE_INSPECT => {
            if request.arg0 == 0
                || request.arg1 != 0 || request.arg2 != 0
                || request.arg3 != 0 || request.path_len != 0
                || request.payload_len != 0
            {
                return Err(22);
            }
            authorize_current_initd(leases, sender)?;
            let snapshot = service_checkpoints.updates.inspect(request.arg0)?;
            response.value0 = snapshot.epoch;
            response.value1 = snapshot.phase as u64;
            // previous pid, candidate pid, candidate digest, trial deadline:
            // exactly what initd needs to name this transaction to SEAL.
            response.payload_len = 56;
            response.payload[..8].copy_from_slice(&snapshot.previous_pid.to_le_bytes());
            response.payload[8..16].copy_from_slice(&snapshot.candidate_pid.to_le_bytes());
            response.payload[16..48].copy_from_slice(&snapshot.digest);
            response.payload[48..56].copy_from_slice(&snapshot.deadline_ns.to_le_bytes());
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::WriteRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len == 0
                || request.payload_len as usize > request.payload.len()
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let record = rustos_svc_runtime::checkpoint_idl::decode(
                &request.payload[..request.payload_len as usize],
            )
            .map_err(|_| 22)?;
            // The supervisor validates the entire DAG mutation first (one
            // plan, reused for the commit). Kernel-resident journal
            // publication is the durable-within-boot commit point; no
            // in-memory state changes before that.
            let service = request.arg0;
            match service_checkpoints.mutate_batch(service, &[record], |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => {
                    response.value0 = record.revision;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    Err(failure.errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH => {
            // The reply preamble seeds value0 with an unrelated count; a
            // rejected batch must report exactly zero committed records.
            response.value0 = 0;
            response.value1 = 0;
            // One authorization (the same grant as single MUTATE) covers the
            // whole ordered batch; see the op's ABI doc for prefix semantics.
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::WriteRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len == 0
                || request.payload_len as usize > request.payload.len()
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            // Decode and bound every frame before the first record commits so
            // a malformed batch is rejected with nothing applied.
            let records = rustos_svc_runtime::checkpoint_idl::decode_framed(
                &request.payload[..request.payload_len as usize],
            )
            .map_err(|_| 22)?;
            if records.is_empty()
                || records.len() > rustos_user_abi::syscall::SERVICE_CHECKPOINT_BATCH_MAX_RECORDS
            {
                return Err(22);
            }
            let service = request.arg0;
            match service_checkpoints.mutate_batch(service, &records, |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => {
                    response.value0 = commit.applied as u64;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    // The committed prefix length must survive the error reply.
                    response.value0 = failure.applied as u64;
                    response.value1 = failure.duplicates as u64;
                    Err(failure.errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH => {
            use rustos_component_model::provider_wire::{self, Operation, Phase};
            response.value0 = 0;
            response.value1 = 0;
            response.payload_len = 0;
            if request.path_len != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let payload_len = request.payload_len as usize;
            if payload_len <= provider_wire::BYTES || payload_len > request.payload.len() {
                return Err(22);
            }
            let frame = provider_wire::decode(&request.payload[..provider_wire::BYTES])
                .map_err(|_| 22)?;
            if frame.operation != Operation::Charge
                || frame.phase != Phase::Request
                || frame.kernel_receipt != 0
                || frame.status != 0
            {
                return Err(22);
            }
            let records = rustos_svc_runtime::checkpoint_idl::decode_framed(
                &request.payload[provider_wire::BYTES..payload_len],
            )
            .map_err(|_| 22)?;
            if records.is_empty()
                || records.len() > rustos_user_abi::syscall::SERVICE_CHECKPOINT_BATCH_MAX_RECORDS
            {
                return Err(22);
            }
            let (service, kind) = provider_control::authorize_checkpoint_provider(
                sender, leases, post_init_leases, request.arg0,
            )?;
            provider_control::validate_control_frame(frame, sender.pid, service)?;
            let ack = provider_control::execute_authorized_frame(
                frame,
                sender.pid,
                service,
                kind,
                &mut service_checkpoints.providers,
            )?;
            let encoded_ack = provider_wire::encode(ack).map_err(|_| 12)?;
            if encoded_ack.len() != provider_wire::BYTES || encoded_ack.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..encoded_ack.len()].copy_from_slice(&encoded_ack);
            response.payload_len = encoded_ack.len() as u32;
            match service_checkpoints.mutate_batch(service, &records, |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => {
                    response.value0 = commit.applied as u64;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    response.value0 = failure.applied as u64;
                    response.value1 = failure.duplicates as u64;
                    Err(failure.errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE => {
            use rustos_component_model::provider_wire::{self, Operation, Phase};
            response.value0 = 0;
            response.value1 = 0;
            response.payload_len = 0;
            if request.path_len != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let payload_len = request.payload_len as usize;
            if payload_len <= provider_wire::BYTES || payload_len > request.payload.len() {
                return Err(22);
            }
            let frame = provider_wire::decode(&request.payload[..provider_wire::BYTES])
                .map_err(|_| 22)?;
            if !matches!(frame.operation, Operation::Release | Operation::Cancel)
                || frame.phase != Phase::Request
                || frame.kernel_receipt != 0
                || frame.status != 0
            {
                return Err(22);
            }
            let record = rustos_svc_runtime::checkpoint_idl::decode(
                &request.payload[provider_wire::BYTES..payload_len],
            )
            .map_err(|_| 22)?;
            let (service, kind) = provider_control::authorize_checkpoint_provider(
                sender, leases, post_init_leases, request.arg0,
            )?;
            provider_control::validate_control_frame(frame, sender.pid, service)?;
            let commit = match service_checkpoints.mutate_batch(service, &[record], |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => commit,
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    return Err(failure.errno);
                }
            };
            response.value0 = record.revision;
            match provider_control::execute_authorized_frame(
                frame,
                sender.pid,
                service,
                kind,
                &mut service_checkpoints.providers,
            ) {
                Ok(ack) => {
                    let encoded_ack = provider_wire::encode(ack).map_err(|_| 12)?;
                    if encoded_ack.len() > response.payload.len() {
                        response.value1 = 1;
                        return Err(75);
                    }
                    response.payload[..encoded_ack.len()].copy_from_slice(&encoded_ack);
                    response.payload_len = encoded_ack.len() as u32;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(errno) => {
                    response.value1 = 1;
                    Err(errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::CompactRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len == 0
                || request.payload_len as usize > request.payload.len()
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let proof = rustos_svc_runtime::checkpoint_idl::decode(
                &request.payload[..request.payload_len as usize],
            )
            .map_err(|_| 22)?;
            let already_compacted = service_checkpoints.compact_journaled(request.arg0, proof, || {
                checkpoint_journal::append(
                    request.arg0,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_COMPACT,
                    proof,
                ).map(|_| ())
            })?;
            response.value0 = proof.revision;
            response.value1 = u64::from(already_compacted);
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::CompactRecoveryCheckpoint,
            )?;
            let len = request.payload_len as usize;
            if request.path_len != 0 || len == 0 || len > request.payload.len()
                || request.arg1 != 0 || request.arg2 != 0 || request.arg3 != 0
            {
                return Err(22);
            }
            // Decode the entire batch before touching any proof. Each bit
            // represents an independent exact journaled compaction; an invalid
            // or stale proof cannot authorize another proof's slot.
            let proofs = rustos_svc_runtime::checkpoint_idl::decode_framed(&request.payload[..len])
                .map_err(|_| 22)?;
            if proofs.is_empty() || proofs.len() > rustos_user_abi::syscall::VFS_CLOSE_ACK_BATCH_MAX {
                return Err(22);
            }
            let service = request.arg0;
            response.value0 = service_checkpoints.compact_batch(service, &proofs, |proof| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_COMPACT,
                    proof,
                ).map(|_| ())
            });
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::ReadRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            // A canonical record is at most ~190 bytes; 16 per page leaves
            // headroom inside the 4 KiB reply payload.
            const SCAN_PAGE_RECORDS: usize = 16;
            let cursor = usize::try_from(request.arg1).map_err(|_| 22)?;
            let (records, next) =
                service_checkpoints.scan(request.arg0, cursor, SCAN_PAGE_RECORDS)?;
            let mut framed = alloc::vec::Vec::new();
            for record in records.iter() {
                rustos_svc_runtime::checkpoint_idl::append_framed(&mut framed, record)
                    .map_err(|_| 12)?;
            }
            if framed.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..framed.len()].copy_from_slice(&framed);
            response.value0 = next as u64;
            response.value1 = records.len() as u64;
            response.payload_len = framed.len() as u32;
            Ok(())
        }
        _ => Err(22),
    }
}

fn fill_capability_response(
    request: &CommercialMaxProtocolRequest,
    leases: &[Lease],
    response: &mut CommercialMaxProtocolResponse,
) -> Result<(), i32> {
    match request.header.op {
        COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT => {
            if request.arg0 == 0 {
                fill_capability_descriptors(leases, response);
                return Ok(());
            }
            let lease = lease_by_service_or_index(leases, request.arg0, request.arg1 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = capability_descriptor(lease, request.header.op, 0);
            response.capability = service_capability_lease(lease);
            response.value0 = service_policy_capability(lease.service_id).map_or(0, |capability| capability as u64);
            response.value1 = lease.pid;
            Ok(())
        }
        COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE => {
            let lease = lease_by_service_or_index(leases, request.arg0, request.arg1 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = capability_descriptor(lease, request.header.op, 0);
            response.value0 = u64::from(lease.state == ROOTD_LEASE_STATE_FAILED);
            response.value1 = lease.pid;
            Ok(())
        }
        COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW => {
            let lease = lease_by_service_or_index(leases, request.arg0, request.arg1 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = capability_descriptor(lease, request.header.op, 0);
            response.capability = service_capability_lease(lease);
            response.value0 = service_policy_capability(lease.service_id).map_or(0, |capability| capability as u64);
            response.value1 = u64::from(lease.state == ROOTD_LEASE_STATE_RUNNING);
            Ok(())
        }
        _ => Err(22),
    }
}

fn lease_wire(lease: &Lease) -> CoreServiceLeaseWire {
    let mut wire = CoreServiceLeaseWire {
        service_id: lease.service_id,
        pid: lease.pid,
        restart_budget: lease.restart_budget,
        backoff_ms: lease.backoff_ms,
        state: lease.state,
        exit_status: lease.exit_status,
        ..CoreServiceLeaseWire::default()
    };
    let path = trim_nul(lease.exec_path);
    let len = path.len().min(wire.exec_path.len());
    wire.exec_path_len = len as u32;
    wire.exec_path[..len].copy_from_slice(&path[..len]);
    wire
}

fn lease_by_index(leases: &[Lease], index: usize) -> Result<&Lease, i32> {
    if index < leases.len() {
        Ok(&leases[index])
    } else {
        Err(34)
    }
}

fn lease_by_service_or_index(
    leases: &[Lease],
    service_id: u64,
    fallback_index: usize,
) -> Result<&Lease, i32> {
    if service_id != 0 {
        for lease in leases {
            if lease.service_id == service_id {
                return Ok(lease);
            }
        }
        return Err(34);
    }
    lease_by_index(leases, fallback_index)
}

fn fill_manifest_descriptors(leases: &[Lease], response: &mut CommercialMaxProtocolResponse) {
    let count = leases.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    let mut index = 0usize;
    while index < count {
        let lease = &leases[index];
        response.descriptors[index] = lease_descriptor(
            lease,
            COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE,
            index as u64,
        );
        index += 1;
    }
}

fn fill_dependency_graph(leases: &[Lease], response: &mut CommercialMaxProtocolResponse) {
    let count = leases.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    let mut index = 0usize;
    while index < count {
        let lease = &leases[index];
        let mut descriptor = lease_descriptor(
            lease,
            COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH,
            index as u64,
        );
        descriptor.value1 = BOOTSTRAP_MANIFEST[index].dependency_mask as u64;
        response.descriptors[index] = descriptor;
        index += 1;
    }
}

fn fill_capability_descriptors(leases: &[Lease], response: &mut CommercialMaxProtocolResponse) {
    let count = leases.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    let mut index = 0usize;
    while index < count {
        response.descriptors[index] = capability_descriptor(
            &leases[index],
            COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT,
            index as u64,
        );
        index += 1;
    }
}

fn lease_descriptor(lease: &Lease, op: u16, index: u64) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
        op,
        service_id: lease.service_id,
        value0: index,
        value1: lease.pid,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn lease_capability(lease: &Lease) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: lease.pid,
        service_id: lease.service_id,
        subject_pid: lease.pid,
        generation: lease.pid,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut capability.label, &mut capability.label_len);
    capability
}

fn capability_descriptor(
    lease: &Lease,
    op: u16,
    index: u64,
) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_CAPABILITY,
        op,
        service_id: lease.service_id,
        value0: index,
        value1: lease.pid,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn service_capability_lease(lease: &Lease) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_CAPABILITY as u64) << 32) | lease.service_id,
        service_id: lease.service_id,
        subject_pid: lease.pid,
        generation: lease.pid,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut capability.label, &mut capability.label_len);
    capability
}

fn service_policy_capability(service_id: u64) -> Option<rustos_user_abi::syscall::ServiceCapability> {
    component_policy::service_policy_capability(service_id)
}

fn register_post_init_service_lease(
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    validate_deferred_spawn_provenance(request.arg1, sender.pid)?;
    debug_line(b"rootd: post-init deferred-spawn provenance verified\n");
    register_post_init_service_lease_with_provenance(
        leases,
        post_init_leases,
        request,
        sender,
        true,
    )
}

fn validate_deferred_spawn_provenance(target_pid: u64, requester_pid: u64) -> Result<(), i32> {
    let args = RustosProcValidateDeferredSpawnBrokerArgs {
        abi_version: rustos_user_abi::syscall::PROC_BROKER_ABI_VERSION,
        target_pid,
        requester_pid,
        ..RustosProcValidateDeferredSpawnBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_PROC_VALIDATE_DEFERRED_SPAWN_BROKER,
        (&args as *const RustosProcValidateDeferredSpawnBrokerArgs) as u64,
    );
    if status < 0 {
        Err((-status) as i32)
    } else if status == 0 {
        Ok(())
    } else {
        Err(5)
    }
}

fn register_post_init_service_lease_with_provenance(
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
    provenance_proven: bool,
) -> Result<(), i32> {
    if !provenance_proven {
        return Err(13);
    }
    if request.arg0 == 0
        || request.arg1 == 0
        || request.arg2 != 0
        || request.arg3 != 0
        || request.payload_len != 0
    {
        return Err(22);
    }
    authorize_post_init_lease_reporter(leases, post_init_leases, request.arg0, sender)?;
    if !component_policy::admit_unique_live_service_pid(
        leases, post_init_leases, request.arg0, request.arg1, sender.pid
    ) {
        return Err(16);
    }
    let Some(lease) = post_init_leases
        .iter_mut()
        .find(|lease| lease.service_id == request.arg0)
    else {
        return Err(22);
    };
    if request.path_len == 0 || request.path_len as usize > request.path.len() {
        return Err(22);
    }
    let path_len = request.path_len as usize;
    let expected = trim_nul(lease.exec_path);
    if path_len != expected.len() || &request.path[..path_len] != expected {
        return Err(13);
    }
    if lease.state == ROOTD_LEASE_STATE_RUNNING {
        if lease.pid == request.arg1 {
            if lease.reporter_pid != sender.pid {
                return Err(13);
            }
            return Ok(());
        }
        return Err(16);
    }
    lease.pid = request.arg1;
    kernel_policy::bind(request.arg1, lease.service_id);
    lease.reporter_pid = sender.pid;
    lease.orphan_deadline_ns = 0;
    lease.state = ROOTD_LEASE_STATE_RUNNING;
    lease.exit_status = 0;
    Ok(())
}

/// One receiver turn and one exact caller authorization for the entire set.
/// Validate and populate the complete response before transferring any orphan
/// custody. Keep the existing single-row path for protocol compatibility.
fn fill_post_init_lease_snapshot_batch(
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    request: &CommercialMaxProtocolRequest,
    response: &mut CommercialMaxProtocolResponse,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    use rustos_component_model::lease_snapshot::batch;
    use core::sync::atomic::AtomicU64;
    static GENERATION: AtomicU64 = AtomicU64::new(1);
    if request.path_len != 0 || request.arg0 != 0 || request.arg1 != 0
        || request.arg2 != 0 || request.arg3 != 0
    {
        return Err(22);
    }
    let query = batch::decode_query(&request.payload[..request.payload_len as usize])
        .map_err(|_| 22)?;
    authorize_current_initd(leases, sender)?;
    // Demand the same live endpoint owner admitted by watch registration.
    if rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_INITD, sender.pid) < 0 {
        return Err(13);
    }
    let mut rows = [batch::Row::default(); batch::MAX_ROWS];
    let output = &mut rows[..query.services().len()];
    for (row, &service) in output.iter_mut().zip(query.services()) {
        if !initd_manages_post_init_service(service) {
            return Err(13);
        }
        let lease = post_init_leases.iter().find(|lease| lease.service_id == service)
            .ok_or(22)?;
        *row = batch::Row { service, pid: lease.pid, state: lease.state };
    }
    let rootd_pid = u64::try_from(syscall0(SYS_GETPID)).map_err(|_| 22)?;
    let generation = GENERATION.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| 75)?;
    let len = batch::encode_reply(&mut response.payload, &query, batch::Stamp { rootd_pid, generation }, output)
        .map_err(|_| 22)?;
    // After response admission it is safe to make the same orphan adoption
    // as the legacy query. The single broker serializes both with lease
    // mutation; adoption changes neither the observed PID nor its state.
    let mut adopted = false;
    for &service in query.services() {
        adopted |= adopt_orphaned_post_init_lease(post_init_leases, service, sender.pid);
    }
    if adopted {
        debug_line(b"rootd: orphaned service batch rebound to current initd\n");
    }
    response.payload_len = len as u32;
    response.value0 = 0;
    response.value1 = 0;
    Ok(())
}

fn query_post_init_lease<'a>(
    leases: &[Lease],
    post_init_leases: &'a [PostInitLease],
    service_id: u64,
    sender: IpcSenderIdentity,
) -> Result<&'a PostInitLease, i32> {
    if service_id == 0 {
        return Err(22);
    }
    authorize_current_initd(leases, sender)?;
    if !initd_manages_post_init_service(service_id) {
        return Err(13);
    }
    post_init_leases
        .iter()
        .find(|lease| lease.service_id == service_id)
        .ok_or(22)
}

fn reclaim_post_init_lease(
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
) -> Result<alloc::vec::Vec<u8>, i32> {
    if request.arg0 != 0
        || request.arg1 != 0
        || request.arg2 != 0
        || request.arg3 != 0
        || request.path_len != 0
    {
        return Err(22);
    }
    let exact = rustos_component_model::lease_reclaim::decode_request(
        &request.payload[..request.payload_len as usize],
    ).map_err(|_| 22)?;
    authorize_current_initd(leases, sender)?;
    if !initd_manages_post_init_service(exact.service) {
        return Err(13);
    }
    authorize_service_slow_grant(
        leases, post_init_leases, IPC_SERVICE_INITD, sender,
        rustos_component_model::policy_ops::SlowBrokerOperation::ReclaimServiceLease,
    )?;

    // Pre-allocate the canonical ack before any endpoint is revoked, so a
    // reclaim cannot succeed in the kernel and then fail reply allocation.
    let ack = rustos_component_model::lease_reclaim::encode_ack(exact)
        .map_err(|_| 12)?;
    if ack.len() > rustos_user_abi::syscall::COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY {
        return Err(75);
    }
    // This is fail-closed in production after the first kernel mutation.
    reclaim_post_init_lease_with(
        post_init_leases,
        exact.service,
        exact.pid,
        |service_id| {
            revoke_service_endpoint(service_id)
                .unwrap_or_else(|_| fail_closed(b"rootd: fatal reclaim endpoint revoke failed\n"));
            Ok(())
        },
        |pid| {
            terminate_service_process(pid)
                .unwrap_or_else(|_| fail_closed(b"rootd: fatal reclaim process termination failed\n"));
            Ok(())
        },
    )?;
    Ok(ack)
}

/// Retire one exact post-init lease and its entire dependent closure.
/// As with exit-driven cascading, all endpoints are revoked before the first
/// termination, and no state is cleared until every required kernel action
/// succeeds. Exited intermediates are traversed too: a child must not survive
/// solely because rootd already received its ancestor's exit event.
fn reclaim_post_init_lease_with(
    post_init_leases: &mut [PostInitLease],
    service_id: u64,
    exact_pid: u64,
    mut revoke_endpoint: impl FnMut(u64) -> Result<(), i32>,
    mut terminate: impl FnMut(u64) -> Result<(), i32>,
) -> Result<(), i32> {
    let Some(index) = post_init_leases
        .iter()
        .position(|lease| lease.service_id == service_id)
    else {
        return Err(22);
    };
    let target = post_init_leases[index];
    if exact_pid == 0
        || target.pid != exact_pid
        || target.state == rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY
    {
        return Err(16);
    }
    let selected = collect_post_init_descendants(post_init_leases, exact_pid, true)?;

    for (child_index, lease) in post_init_leases.iter().enumerate() {
        if (child_index == index || selected[child_index])
            && lease.state == ROOTD_LEASE_STATE_RUNNING
        {
            revoke_endpoint(lease.service_id)?;
        }
    }
    for (child_index, lease) in post_init_leases.iter().enumerate() {
        if (child_index == index || selected[child_index])
            && lease.state == ROOTD_LEASE_STATE_RUNNING
        {
            terminate(lease.pid)?;
        }
    }

    for (child_index, lease) in post_init_leases.iter_mut().enumerate() {
        if child_index == index || selected[child_index] {
            lease.pid = 0;
            lease.reporter_pid = 0;
            lease.orphan_deadline_ns = 0;
            lease.state = rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY;
            lease.exit_status = 0;
        }
    }
    Ok(())

}

/// Asks ring0 for the memory census and, when the governor finds pressure,
/// terminates its chosen victim. Allocates nothing: the census lives on this
/// stack, because this runs when the user-class allocator is refusing.
fn supervise_memory_pressure(
    governor: &mut memory_governor::MemoryGovernor,
    application_limit_probe: &mut application_limit_probe::Probe,
    protected: &[u64],
    protected_overflow: bool,
    realm: Option<pressure_gate::Realm>,
) {
    let mut census = RustosRootdMemoryBrokerArgs {
        abi_version: ROOTD_MEMORY_BROKER_ABI_VERSION,
        ..RustosRootdMemoryBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_ROOTD_MEMORY_BROKER,
        (&mut census as *mut RustosRootdMemoryBrokerArgs) as u64,
    );
    let mut line = [0_u8; 96];
    if status < 0 {
        // Blind: calm cannot be proven, so the thread stays on its pace.
        PRESSURE_GATE.publish_pass(None);
        if governor.first_report() {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: memory census rejected errno:",
                &[(-status) as u64],
            );
            debug_line(&line[..len]);
        }
        return;
    }
    if governor.first_report() {
        let len = memory_governor::format_line(
            &mut line,
            b"rootd: memory governor usable/free/min pages:",
            &[census.usable_pages, census.free_pages, census.min_free_pages],
        );
        debug_line(&line[..len]);
    }
    let now_ms = rustos_svc_runtime::syscall::monotonic_nanos() / 1_000_000;
    let rootd_pid = syscall0(SYS_GETPID) as u64;
    if option_env!("RUSTOS_ROOTD_APP_LIMIT_PROBE") == Some("1") {
        application_limit_probe.poll(&census, protected, protected_overflow);
    }
    let verdict = governor.assess_with_jobs(
        now_ms,
        &census,
        rootd_pid,
        |pid| victim_is_protected(pid, protected, realm),
        |job| !protected_overflow && job_kill_is_safe(job, protected) && job_below_realm(job, realm),
    );
    match verdict {
        memory_governor::Verdict::Idle | memory_governor::Verdict::Cooldown => {}
        memory_governor::Verdict::Settling {
            process_id,
            victims,
        } => {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom settling, no further victim until retired pid/victims/free/min:",
                &[process_id, victims, census.free_pages, census.min_free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Stuck { job, process_id } => {
            let result = if job != 0 {
                kill_job_by_id(job)
            } else {
                terminate_service_process(process_id).map_err(i64::from)
            };
            let len = memory_governor::format_line(
                &mut line,
                if result.is_ok() {
                    b"rootd: oom victim still listed, terminated again job/pid/free:"
                } else {
                    b"rootd: oom victim still listed, re-terminate rejected job/pid/free:"
                },
                &[job, process_id, census.free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Recovered { free_pages } => {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom recovered free/min:",
                &[free_pages, census.min_free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Settled { free_pages } => {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom settled free/min:",
                &[free_pages, census.min_free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::NoVictim => {
            log_census_head(&census);
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom no eligible victim free/min/denials:",
                &[census.free_pages, census.min_free_pages, census.watermark_denials],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::KillJob {
            job,
            process_id,
            private_pages,
        } => {
            log_census_head(&census);
            let result = kill_job_by_id(job);
            if result.is_err() {
                governor.kill_failed(now_ms);
            }
            let len = memory_governor::format_line(
                &mut line,
                if result.is_ok() {
                    b"rootd: oom killed job/pid/pages/free:"
                } else {
                    b"rootd: oom job kill rejected job/pid/pages/free:"
                },
                &[job, process_id, private_pages, census.free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Kill {
            process_id,
            private_pages,
        } => {
            log_census_head(&census);
            let result = terminate_service_process(process_id);
            if result.is_err() {
                governor.kill_failed(now_ms);
            }
            let len = memory_governor::format_line(
                &mut line,
                if result.is_ok() {
                    b"rootd: oom killed pid/pages/free:"
                } else {
                    b"rootd: oom kill rejected pid/pages/free:"
                },
                &[process_id, private_pages, census.free_pages],
            );
            debug_line(&line[..len]);
        }
    }
    // Engaged while the kernel holds the subscription low, free pages are at
    // or below the reserve, a kill is still settling, or the (env-gated) limit
    // probe is stepping through its own states. Read after the verdict so a
    // kill issued this pass keeps the next passes paced.
    let engaged = census.flags & rustos_user_abi::syscall::ROOTD_MEMORY_BROKER_REPLY_PRESSURE_LOW != 0
        || census.free_pages <= census.min_free_pages
        || governor.episode_open()
        || option_env!("RUSTOS_ROOTD_APP_LIMIT_PROBE") == Some("1");
    PRESSURE_GATE.publish_pass(Some((census.min_free_pages, engaged)));
}



/// Publishes the protected-pid snapshot, makes sure the dedicated pressure
/// thread exists, and runs the pass inline only while that thread is not
/// serving. Allocation-free and nonblocking.
fn service_memory_pressure(leases: &[Lease], post_init_leases: &[PostInitLease], now_ns: u64) {
    publish_protected_pids(leases, post_init_leases);
    ensure_pressure_thread(now_ns);
    PRESSURE_GATE.inline_tick(now_ns, MEMORY_CENSUS_INTERVAL_NS, run_pressure_pass);
}

fn publish_protected_pids(leases: &[Lease], post_init_leases: &[PostInitLease]) {
    let rootd_pid = syscall0(SYS_GETPID).max(0) as u64;
    // The realm id is read from the kernel on every publish, so a descriptor
    // number that was closed and reused can never carry a stale job id.
    let realm = leases
        .iter()
        .find(|lease| lease.service_id == IPC_SERVICE_LOADERD && lease.application_realm_configured)
        .and_then(|lease| lease.application_realm)
        .and_then(|handle| {
            jobs::info(handle)
                .ok()
                .map(|info| pressure_gate::Realm { handle, job: info.id })
        });
    PRESSURE_GATE.publish_protected(
        core::iter::once(rootd_pid)
            .chain(leases.iter().map(|lease| lease.pid))
            .chain(
                post_init_leases
                    .iter()
                    .flat_map(|lease| [lease.pid, lease.reporter_pid]),
            ),
        realm,
    );
}

/// One pressure pass. Only called through `PressureGate::run_due`, which
/// guarantees a single concurrent caller and therefore exclusive `PRESSURE_STATE`.
fn run_pressure_pass() {
    let mut protected = [0_u64; pressure_gate::PROTECTED_PIDS_MAX];
    let Some(snapshot) = PRESSURE_GATE.read_protected(&mut protected) else {
        return;
    };
    // SAFETY: the gate admits one pass at a time and nothing else touches the state.
    let state = unsafe { &mut *PRESSURE_STATE.0.get() };
    let probe = state
        .probe
        .get_or_insert_with(application_limit_probe::Probe::default);
    supervise_memory_pressure(
        &mut state.governor,
        probe,
        &protected[..snapshot.len],
        snapshot.overflow,
        snapshot.realm,
    );
}

/// Starts the pressure thread, one `clone` attempt per call and at most every
/// 250 ms until it succeeds (the kernel refuses with ENOSYS before procd and
/// ENOMEM under pressure; the inline fallback covers that window).
#[cfg(not(test))]
fn ensure_pressure_thread(now_ns: u64) {
    static NEXT_ATTEMPT_NS: AtomicU64 = AtomicU64::new(0);
    if PRESSURE_GATE.thread_started() || now_ns < NEXT_ATTEMPT_NS.load(Ordering::Relaxed) {
        return;
    }
    NEXT_ATTEMPT_NS.store(now_ns.saturating_add(250_000_000), Ordering::Relaxed);
    // SAFETY: private 16-aligned static stack used by exactly one thread (the
    // `thread_started` flag is set only after a successful clone and this
    // function is only called from the single supervisor context).
    let stack_top = unsafe {
        core::ptr::addr_of_mut!(PRESSURE_THREAD_STACK.0)
            .cast::<u8>()
            .add(PRESSURE_THREAD_STACK_BYTES) as u64
    };
    let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let result: i64;
    // SAFETY: same clone/stack contract as `spawn_loader_worker_thread`: the
    // child calls a `-> !` entry on the exclusive stack, only the parent
    // continues; rcx/r11 are declared clobbered.
    unsafe {
        asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "call {entry}",
            "ud2",
            "2:",
            entry = sym pressure_thread_entry,
            inlateout("rax") SYS_CLONE as i64 => result,
            in("rdi") flags,
            in("rsi") stack_top,
            in("rdx") 0_u64,
            in("r10") 0_u64,
            in("r8") 0_u64,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    if result > 0 {
        PRESSURE_GATE.mark_thread_started(now_ns);
        debug_line(b"rootd: memory pressure thread started\n");
    }
}

#[cfg(test)]
fn ensure_pressure_thread(_now_ns: u64) {}

#[cfg(not(test))]
extern "C" fn pressure_thread_entry() -> ! {
    let wake = rustos_svc_runtime::notify_wait::NotifyWait::create().ok();
    if wake.is_none() {
        debug_line(b"rootd: pressure wake endpoint unavailable, pacing census\n");
    }
    let mut subscribed = false;
    loop {
        let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
        // A skipped pass (the inline fallback holds the gate) proves nothing.
        let ran = PRESSURE_GATE.thread_step(now_ns, MEMORY_CENSUS_INTERVAL_NS, run_pressure_pass);
        // Armed after the first census reports the reserve. The kernel seeds its
        // low state from the live counters and latches this endpoint at once, so
        // the receive below returns and the next pass samples; every later
        // threshold edge (down, or up past the hysteresis band) latches it again.
        if let (false, Some(wake), threshold @ 1..) =
            (subscribed, wake.as_ref(), PRESSURE_GATE.threshold_pages())
        {
            subscribed = subscribe_pressure(wake.endpoint(), threshold);
        }
        let wait_ms = pressure_gate::wait_ms(
            !ran || PRESSURE_GATE.engaged(),
            subscribed,
            MEMORY_CENSUS_INTERVAL_NS / 1_000_000,
        );
        match wake.as_ref() {
            // timing(heartbeat): the kernel latches this endpoint on every free-page
            // edge, so an unengaged wait ends on the edge; the bound is the liveness
            // beat the supervisor watchdog reads. timing(pace): while pressure is
            // engaged the governor's settle windows need a pass every census interval.
            Some(wake) => wake.wait(wait_ms),
            // timing(backoff): no endpoint could be created; the census keeps its pace.
            None => rustos_svc_runtime::syscall::sleep_millis(wait_ms),
        }
    }
}

/// Registers `endpoint` with the kernel memory broker for free-page edges at
/// `threshold_pages`. Failure is reported once and leaves the thread paced.
#[cfg(not(test))]
fn subscribe_pressure(endpoint: u64, threshold_pages: u64) -> bool {
    static REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let mut request = RustosRootdMemoryBrokerArgs {
        abi_version: ROOTD_MEMORY_BROKER_ABI_VERSION,
        flags: rustos_user_abi::syscall::ROOTD_MEMORY_BROKER_FLAG_SUBSCRIBE_PRESSURE,
        notify_endpoint: endpoint,
        threshold_pages,
        ..RustosRootdMemoryBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_ROOTD_MEMORY_BROKER,
        (&mut request as *mut RustosRootdMemoryBrokerArgs) as u64,
    );
    if status >= 0 {
        debug_line(b"rootd: memory pressure subscription armed\n");
        return true;
    }
    if !REPORTED.swap(true, Ordering::Relaxed) {
        let mut line = [0_u8; 96];
        let len = memory_governor::format_line(
            &mut line,
            b"rootd: memory pressure subscription rejected errno:",
            &[(-status) as u64],
        );
        debug_line(&line[..len]);
    }
    false
}

/// A supervisor pass normally takes about the 10 ms idle poll. Anything past
/// this is the supervisor itself being starved or blocked, which is what turns
/// a memory shortage into dead core services: initd's five-second lease query
/// to rootd expires and rootd then retires every service initd reported.
const SUPERVISOR_STALL_REPORT_NS: u64 = 500_000_000;

/// Logs a pass that started more than `SUPERVISOR_STALL_REPORT_NS` after the
/// previous one. Allocation-free; the line carries the gap in milliseconds.
fn report_supervisor_stall(last_pass_ns: &mut u64, now_ns: u64) {
    let gap_ns = now_ns.saturating_sub(*last_pass_ns);
    *last_pass_ns = now_ns;
    if gap_ns < SUPERVISOR_STALL_REPORT_NS {
        return;
    }
    let mut line = [0_u8; 64];
    let len = memory_governor::format_line(
        &mut line,
        b"rootd: supervisor pass stalled gap_ms:",
        &[gap_ns / 1_000_000],
    );
    debug_line(&line[..len]);
}

/// Names the largest census entries next to a verdict so a wrong victim, or a
/// charge that cannot be real, is visible in the log: pid, parent, private,
/// shared and retained pages, job.
fn log_census_head(census: &RustosRootdMemoryBrokerArgs) {
    let count = (census.entry_count as usize).min(census.entries.len()).min(4);
    for entry in &census.entries[..count] {
        let mut line = [0_u8; 128];
        let len = memory_governor::format_line(
            &mut line,
            b"rootd: oom census pid/parent/private/shared/retained/job:",
            &[
                entry.process_id,
                entry.parent_process_id,
                entry.private_pages,
                entry.shared_pages,
                entry.retained_pages,
                entry.job,
            ],
        );
        debug_line(&line[..len]);
    }
}

/// True only when `job` and everything below it contains none of `protected`.
/// The kernel answers per pid whether it lies within the opened subtree, so
/// descendants and ancestors are covered without rootd walking the tree. Any
/// answer other than "not in this subtree" refuses, including errors.
/// Never pick a process below its own or an ancestor's declared memory.min
/// reserve. This is slow OOM-policy IPC issued only by rootd during a pressure
/// episode, not a syscall, fault, TLB, scheduling or IPC fast path.
fn process_inside_memory_min(pid: u64) -> bool {
    let Ok(mut id) = jobs::process_job(pid) else { return false };
    for _ in 0..=8 {
        let Ok(handle) = jobs::open_subtree(
            rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
            id,
            rustos_user_abi::syscall::JOB_RIGHT_INSPECT,
        ) else { return true };
        let qos = jobs::memory_qos_info(handle);
        let info = jobs::info(handle);
        jobs::close(handle);
        let (Ok(qos), Ok(info)) = (qos, info) else { return true };
        if qos.min_pages != 0 && id != rustos_user_abi::syscall::JOB_ID_ROOT {
            // A whole-process kill is not guaranteed to leave its Job above
            // the reserve; reject that candidate conservatively. The root
            // reservation covers the whole machine, not every individual
            // application in isolation.
            return true;
        }
        if info.parent == 0 {
            break;
        }
        id = info.parent;
    }
    false
}

/// Every service id the kernel registry can hold (`MAX_SERVICE_ENDPOINTS` is
/// 16 and id 0 is not a service). The kernel answers per id whether `pid`
/// currently owns that endpoint.
const SERVICE_ID_FIRST: u64 = 1;
const SERVICE_ID_LAST: u64 = 15;

/// True when the kernel's own registry names `pid` the owner of a live service
/// endpoint. Kernel-sourced, so a service spawned after the last published
/// snapshot (the supervisor may be parked on a stalled loaderd) is still seen.
fn pid_owns_service_endpoint(pid: u64) -> bool {
    (SERVICE_ID_FIRST..=SERVICE_ID_LAST)
        .any(|service| rustos_svc_runtime::ipc::validate_service_owner(service, pid) >= 0)
}

/// Whether `pid` is provably inside the application realm. Anything else
/// (outside it, realm not published, a descriptor the kernel no longer
/// confirms, any error) is a service-class process and never a victim:
/// protection defaults to "critical" only for what is not proven an app.
fn pid_is_application(pid: u64, realm: Option<pressure_gate::Realm>) -> bool {
    let Some(realm) = realm else { return false };
    // The published descriptor number must still name the published job.
    if !jobs::info(realm.handle).is_ok_and(|info| info.id == realm.job) {
        return false;
    }
    jobs::process_job_in(realm.handle, pid).is_ok()
}

/// The pressure pass's whole protection decision for one census entry. The
/// published pid list is only a hint; kernel facts decide.
fn victim_is_protected(pid: u64, protected: &[u64], realm: Option<pressure_gate::Realm>) -> bool {
    protected.contains(&pid)
        || !pid_is_application(pid, realm)
        || pid_owns_service_endpoint(pid)
        || process_inside_memory_min(pid)
}

/// True when `job` is a strict descendant of the application realm, so a whole
/// job kill can never end the realm itself or a service job.
fn job_below_realm(job: u64, realm: Option<pressure_gate::Realm>) -> bool {
    let Some(realm) = realm else { return false };
    if !jobs::info(realm.handle).is_ok_and(|info| info.id == realm.job) || job == realm.job {
        return false;
    }
    let mut id = job;
    for _ in 0..=8 {
        let Ok(handle) = jobs::open_subtree(
            rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
            id,
            rustos_user_abi::syscall::JOB_RIGHT_INSPECT,
        ) else {
            return false;
        };
        let info = jobs::info(handle);
        jobs::close(handle);
        let Ok(info) = info else { return false };
        if info.parent == realm.job {
            return true;
        }
        if info.parent == 0 {
            return false;
        }
        id = info.parent;
    }
    false
}

fn job_kill_is_safe(job: u64, protected: &[u64]) -> bool {
    const ESRCH: i64 = 3;
    if job == rustos_user_abi::syscall::JOB_ID_ROOT {
        return false;
    }
    let Ok(handle) = jobs::open_subtree(
        rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
        job,
        rustos_user_abi::syscall::JOB_RIGHT_INSPECT,
    ) else {
        return false;
    };
    let memory = jobs::memory_qos_info(handle);
    let usage = jobs::info(handle).map(|info| info.usage_memory_pages);
    let safe = protected
        .iter()
        .all(|&pid| jobs::process_job_in(handle, pid) == Err(ESRCH))
        && memory.as_ref().is_ok_and(|qos| {
            qos.min_pages == 0
                && usage.is_ok()
        });
    jobs::close(handle);
    safe
}

/// Ends every process of `job`'s subtree. The kernel kills a bounded batch per
/// call and reports what remains, so repeat a few times; a job that still has
/// members afterwards is reported as busy and the next pass continues.
fn kill_job_by_id(job: u64) -> Result<(), i64> {
    const BUSY: i64 = 11;
    const ESRCH: i64 = 3;
    let handle = jobs::open_subtree(
        rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
        job,
        rustos_user_abi::syscall::JOB_RIGHT_INSPECT | rustos_user_abi::syscall::JOB_RIGHT_KILL,
    )?;
    let mut result = Err(BUSY);
    for _ in 0..8 {
        match jobs::kill(handle) {
            Ok(0) | Err(ESRCH) => {
                result = Ok(());
                break;
            }
            Ok(_) => {}
            Err(errno) => {
                result = Err(errno);
                break;
            }
        }
    }
    jobs::close(handle);
    result
}

fn terminate_service_process(pid: u64) -> Result<(), i32> {
    if pid == 0 {
        return Err(22);
    }
    let args = RustosRootdTerminateBrokerArgs {
        abi_version: ROOTD_TERMINATE_BROKER_ABI_VERSION,
        target_pid: pid,
        ..RustosRootdTerminateBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_ROOTD_TERMINATE_BROKER,
        (&args as *const RustosRootdTerminateBrokerArgs) as u64,
    );
    if status >= 0 || status == -3 {
        // ESRCH means lifecycle observation raced the reclaim; it is already
        // unable to publish authority and can be cleared safely.
        return Ok(());
    }
    Err((-status) as i32)
}

fn authorize_current_initd(leases: &[Lease], sender: IpcSenderIdentity) -> Result<(), i32> {
    let initd = lease_by_service_or_index(leases, INITD_LEASE_ID, INITD_LEASE_INDEX)?;
    if initd.pid == sender.pid && initd.state == ROOTD_LEASE_STATE_RUNNING {
        Ok(())
    } else {
        Err(13)
    }
}

fn initd_manages_post_init_service(service_id: u64) -> bool {
    component_policy::reporter_service_id(service_id) == Some(INITD_LEASE_ID)
}

fn authorize_post_init_lease_reporter(
    leases: &[Lease],
    post_init_leases: &[PostInitLease],
    service_id: u64,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    let expected = component_policy::reporter_service_id(service_id).ok_or(13)?;
    // Retain the exact live authority chain, not just a matching PID. This
    // also rejects duplicate live PIDs in both the core and post-init sets.
    if current_service_id_for_sender(leases, post_init_leases, sender)? == expected {
        Ok(())
    } else {
        Err(13)
    }
}

/// Exact parent is part of the service identity. Checking only the
/// transitive PID chain would allow any live post-init service to impersonate
/// the parent of a different component (notably netd -> uiserver).
fn declared_reporter_is_live(
    leases: &[Lease],
    post_init_leases: &[PostInitLease],
    child_service_id: u64,
    reporter_pid: u64,
) -> bool {
    let Some(expected_parent) = component_policy::reporter_service_id(child_service_id) else {
        return false;
    };
    let owner_matches = leases.iter().any(|lease| {
        lease.service_id == expected_parent
            && lease.pid == reporter_pid
            && lease.state == ROOTD_LEASE_STATE_RUNNING
    }) || post_init_leases.iter().any(|lease| {
        lease.service_id == expected_parent
            && lease.pid == reporter_pid
            && lease.state == ROOTD_LEASE_STATE_RUNNING
    });
    owner_matches && post_init_lease_reporter_is_live(leases, post_init_leases, reporter_pid)
}

fn post_init_lease_reporter_is_live(
    leases: &[Lease],
    post_init_leases: &[PostInitLease],
    reporter_pid: u64,
) -> bool {
    let mut current = reporter_pid;
    for _ in 0..=post_init_leases.len() {
        if current == 0 {
            return false;
        }
        // A reporter ancestry chain may terminate only at the one
        // authenticated initd service. Duplicate live service principals,
        // even in an ancestor, fail closed instead of taking the first hit.
        let mut core = leases.iter().filter(|lease| {
            lease.pid == current && lease.state == ROOTD_LEASE_STATE_RUNNING
        });
        if let Some(owner) = core.next() {
            return owner.service_id == INITD_LEASE_ID
                && core.next().is_none()
                && !post_init_leases.iter().any(|lease| {
                    lease.pid == current && lease.state == ROOTD_LEASE_STATE_RUNNING
                });
        }
        let mut children = post_init_leases.iter().filter(|lease| {
            lease.pid == current && lease.state == ROOTD_LEASE_STATE_RUNNING
        });
        let Some(reporter_lease) = children.next() else {
            return false;
        };
        if children.next().is_some() {
            return false;
        }
        let Some(expected_parent) =
            component_policy::reporter_service_id(reporter_lease.service_id)
        else {
            return false;
        };
        let actual_parent = if leases.iter().any(|lease| {
            lease.service_id == expected_parent
                && lease.pid == reporter_lease.reporter_pid
                && lease.state == ROOTD_LEASE_STATE_RUNNING
        }) {
            true
        } else {
            post_init_leases.iter().any(|lease| {
                lease.service_id == expected_parent
                    && lease.pid == reporter_lease.reporter_pid
                    && lease.state == ROOTD_LEASE_STATE_RUNNING
            })
        };
        if !actual_parent {
            return false;
        }
        current = reporter_lease.reporter_pid;
    }
    // A cycle or chain longer than the fixed lease set has no trusted root.
    false
}

/// The exact incarnation a personality rule is owned by: the live process, the
/// kernel Job it runs in (slot and generation), and its lease. PIDs are
/// monotonic and never reused, so the PID doubles as the lease generation.
fn personality_principal(pid: u64) -> Result<rustos_component_model::personality::Principal, i32> {
    let job = jobs::process_job(pid).map_err(|_| 3)?;
    let principal = rustos_component_model::personality::Principal {
        pid,
        job_slot: (job >> 32) as u32,
        job_generation: job as u32,
        lease_generation: pid,
    };
    if principal.valid() { Ok(principal) } else { Err(3) }
}

/// Authenticate the exact live principal first, then intersect its
/// immutable positive operation grant and current negative JobPolicy.
fn authorize_sender_slow_grant(
    leases: &[Lease],
    post_init: &[PostInitLease],
    sender: IpcSenderIdentity,
    operation: rustos_component_model::policy_ops::SlowBrokerOperation,
) -> Result<u64, i32> {
    authorize_sender_slow_grants(leases, post_init, sender, &[operation])
}

fn authorize_sender_slow_grants(
    leases: &[Lease],
    post_init: &[PostInitLease],
    sender: IpcSenderIdentity,
    operations: &[rustos_component_model::policy_ops::SlowBrokerOperation],
) -> Result<u64, i32> {
    let service = current_service_id_for_sender(leases, post_init, sender)?;
    if operations.iter().any(|&op| !service_policy::permits(service, op)) {
        return Err(13);
    }
    policy_cutover::authorize_job_slow_ops(sender.pid, operations)?;
    Ok(service)
}

/// An explicit service grant is required in addition to the exact live
/// caller and current kernel-enforced JobPolicy. The legacy role bit returned
/// in capability descriptors is never sufficient for an operation.
fn authorize_service_slow_grant(
    leases: &[Lease],
    post_init_leases: &[PostInitLease],
    service: u64,
    sender: IpcSenderIdentity,
    operation: rustos_component_model::policy_ops::SlowBrokerOperation,
) -> Result<(), i32> {
    if authorize_sender_slow_grant(leases, post_init_leases, sender, operation)? != service {
        return Err(13);
    }
    Ok(())
}

fn current_service_id_for_sender(
    leases: &[Lease],
    post_init_leases: &[PostInitLease],
    sender: IpcSenderIdentity,
) -> Result<u64, i32> {
    if sender.pid == 0 || sender.tid == 0 {
        return Err(22);
    }
    // A service identity is *unique*, not first-match. Inconsistencies may
    // arise after delayed exit notification or PID reuse; never let table
    // order decide which service's capability the caller receives.
    let mut owner = None;
    for lease in leases.iter().filter(|lease| {
        lease.pid == sender.pid && lease.state == ROOTD_LEASE_STATE_RUNNING
    }) {
        if owner.replace(lease.service_id).is_some() {
            return Err(13);
        }
    }
    for lease in post_init_leases.iter().filter(|lease| {
        lease.pid == sender.pid && lease.state == ROOTD_LEASE_STATE_RUNNING
    }) {
        if owner.is_some() || !declared_reporter_is_live(
            leases, post_init_leases, lease.service_id, lease.reporter_pid
        ) {
            return Err(13);
        }
        owner = Some(lease.service_id);
    }
    owner.ok_or(13)
}

fn service_name(path: &'static [u8]) -> &'static [u8] {
    let path = trim_nul(path);
    let mut start = 0;
    let mut index = 0;
    while index < path.len() {
        if path[index] == b'/' {
            start = index + 1;
        }
        index += 1;
    }
    &path[start..]
}

fn copy_label(src: &[u8], dest: &mut [u8], len: &mut u16) {
    let count = src.len().min(dest.len());
    dest[..count].copy_from_slice(&src[..count]);
    *len = count as u16;
}

fn write_manifest_payload(leases: &[Lease], dest: &mut [u8]) -> usize {
    let mut written = 0;
    for lease in leases {
        let path = trim_nul(lease.exec_path);
        if written != 0 {
            if written >= dest.len() {
                break;
            }
            dest[written] = b'\n';
            written += 1;
        }
        let remaining = dest.len().saturating_sub(written);
        let count = path.len().min(remaining);
        dest[written..written + count].copy_from_slice(&path[..count]);
        written += count;
        if count < path.len() {
            break;
        }
    }
    written
}

fn write_payload_struct<T>(value: &T, dest: &mut [u8]) -> u32 {
    // SAFETY: `value` is a live `&T` and the view is exactly `size_of::<T>()` bytes,
    // read-only and copied immediately. Callers pass padding-free `repr(C)` wire
    // structs (CoreServiceLeaseWire, RustosSchedulingContextAuthority).
    let bytes = unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    let count = bytes.len().min(dest.len());
    dest[..count].copy_from_slice(&bytes[..count]);
    count as u32
}

fn trim_nul(bytes: &[u8]) -> &[u8] {
    if bytes.last() == Some(&0) {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    }
}

fn restart_failed_leases(
    endpoint: u64,
    leases: &mut [Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
) {
    // Backoff is a per-lease deadline, never a blocking wait: the caller's
    // receive includes it in the minimum deadline and keeps serving IPC.
    let mut now_ns = None;
    for index in 0..leases.len() {
        let lease = &mut leases[index];
        if lease.state == ROOTD_LEASE_STATE_RUNNING && lease.restart_budget < RESTART_BUDGET_MAX {
            let now = *now_ns.get_or_insert_with(rustos_svc_runtime::syscall::monotonic_nanos);
            if replenish_healthy_budget(lease, now) {
                debug_line(b"rootd: restart budget replenished after healthy uptime\n");
            }
        } else if lease.state != ROOTD_LEASE_STATE_RUNNING {
            lease.healthy_since_ns = 0;
        }
        if !matches!(
            lease.state,
            ROOTD_LEASE_STATE_EXITED | ROOTD_LEASE_STATE_RESTART_PENDING
        ) {
            continue;
        }
        if lease.restart_budget == 0 {
            lease.state = ROOTD_LEASE_STATE_FAILED;
            continue;
        }
        // An observed process exit is itself a failed service turn. Defer its
        // first replacement as well as failed spawn/activation attempts, or a
        // crash loop can consume the entire restart budget in scheduler turns
        // despite the lease advertising a real backoff policy.
        if lease.state == ROOTD_LEASE_STATE_EXITED {
            lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
            lease.restart_not_before_ns = restart_deadline_ns(&mut now_ns, lease.backoff_ms);
            continue;
        }
        if lease.restart_not_before_ns != 0
            && *now_ns.get_or_insert_with(rustos_svc_runtime::syscall::monotonic_nanos)
                < lease.restart_not_before_ns
        {
            continue;
        }
        if !restart_retire_gate(lease, job_lease::retire) {
            lease.restart_not_before_ns = restart_deadline_ns(&mut now_ns, lease.backoff_ms);
            continue;
        }
        lease.restart_not_before_ns = 0;
        let result = restart_lease(
            index,
            endpoint,
            leases,
            post_init_leases,
            service_checkpoints,
        );
        // The spawn may have taken a while; later deadlines start from now.
        now_ns = None;
        let lease = &mut leases[index];
        match result {
            Ok((pid, deferred_start)) => {
                lease.pid = pid;
                kernel_policy::bind(pid, lease.service_id);
                lease.restart_budget -= 1;
                lease.healthy_since_ns = 0;
                lease.retire_retries = 0;
                lease.state = ROOTD_LEASE_STATE_RUNNING;
                lease.exit_status = 0;
                lease.readiness_polls_remaining = CORE_READINESS_POLL_MAX;
                if deferred_start && activate_own_deferred_exec(pid).is_err() {
                    cleanup_failed_restart_activation(lease, terminate_service_process)
                        .unwrap_or_else(|_| {
                            fail_closed(b"rootd: fatal failed-activation child cleanup rejected\n")
                        });
                    lease.restart_not_before_ns =
                        restart_deadline_ns(&mut now_ns, lease.backoff_ms);
                }
            }
            Err(error) => {
                account_restart_error(lease, error, |backoff_ms| {
                    restart_deadline_ns(&mut now_ns, backoff_ms)
                });
            }
        }
    }
}

/// Restart intensity: a lease may be respawned at most this many times between
/// two healthy-uptime windows (Erlang/OTP `intensity`; the window is the shared
/// `SERVICE_HEALTHY_FORGIVENESS_MS`, the OTP `period`).
const RESTART_BUDGET_MAX: u32 = 3;

/// Credit rule for the restart budget. A lease that stays `RUNNING` for
/// `SERVICE_HEALTHY_FORGIVENESS_MS` since it was first observed running with a
/// partly spent budget gets the full budget back; any other state restarts the
/// observation, so a crash loop (short incarnations) still exhausts and a
/// terminal `FAILED` lease is never revived. Returns whether it replenished.
fn replenish_healthy_budget(lease: &mut Lease, now_ns: u64) -> bool {
    if lease.state != ROOTD_LEASE_STATE_RUNNING || lease.restart_budget >= RESTART_BUDGET_MAX {
        lease.healthy_since_ns = 0;
        return false;
    }
    if lease.healthy_since_ns == 0 {
        lease.healthy_since_ns = now_ns.max(1);
        return false;
    }
    let window_ns = rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS * 1_000_000;
    if now_ns.saturating_sub(lease.healthy_since_ns) < window_ns {
        return false;
    }
    lease.restart_budget = RESTART_BUDGET_MAX;
    lease.healthy_since_ns = 0;
    true
}

#[derive(Debug, PartialEq, Eq)]
enum RestartError {
    DependenciesNotReady,
    Failed(i64),
}

impl From<i64> for RestartError {
    fn from(errno: i64) -> Self {
        Self::Failed(errno)
    }
}

fn account_restart_error(
    lease: &mut Lease,
    error: RestartError,
    deadline: impl FnOnce(u32) -> u64,
) {
    if let RestartError::Failed(_) = error {
        lease.restart_budget -= 1;
        if lease.restart_budget == 0 {
            lease.state = ROOTD_LEASE_STATE_FAILED;
            lease.exit_status = -11;
            debug_line(b"rootd: restart budget exhausted\n");
            return;
        }
    }
    lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
    lease.restart_not_before_ns = deadline(lease.backoff_ms);
}

/// Upper bound on budget-free deferrals of a lease whose job keeps answering
/// `EBUSY` to retirement; past it the failure is charged like any other.
const RESTART_RETIRE_RETRY_MAX: u32 = 64;

/// Retire the lease's job before a respawn attempt. Returns `false` when the
/// kill was only partial (`EBUSY`) and the attempt should be retried after the
/// backoff without spending `restart_budget`. Other errors, and `EBUSY` beyond
/// the retry cap, proceed so the restart path charges the budget as a failure.
fn restart_retire_gate(
    lease: &mut Lease,
    retire: impl FnOnce(&mut Lease) -> Result<(), i64>,
) -> bool {
    match retire(lease) {
        Err(11) if lease.retire_retries < RESTART_RETIRE_RETRY_MAX => {
            lease.retire_retries += 1;
            false
        }
        Ok(()) => {
            lease.retire_retries = 0;
            true
        }
        Err(_) => true,
    }
}

fn restart_deadline_ns(now_ns: &mut Option<u64>, backoff_ms: u32) -> u64 {
    let now = *now_ns.get_or_insert_with(rustos_svc_runtime::syscall::monotonic_nanos);
    now.saturating_add(u64::from(backoff_ms) * 1_000_000).max(1)
}

fn cleanup_failed_restart_activation(
    lease: &mut Lease,
    terminate: impl FnOnce(u64) -> Result<(), i32>,
) -> Result<(), i32> {
    let pid = lease.pid;
    if pid == 0 {
        return Err(22);
    }
    // A failed ACTIVATE leaves the loader-created child suspended. Retrying
    // without retiring that exact PID leaks a task/process slot on every
    // attempt and eventually prevents all service recovery.
    terminate(pid)?;
    lease.pid = 0;
    lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
    lease.exit_status = -11;
    Ok(())
}

fn cleanup_failed_initial_activation(
    lease: &mut Lease,
    terminate: impl FnOnce(u64) -> Result<(), i32>,
) -> Result<(), i32> {
    if lease.pid == 0 {
        return Err(22);
    }
    terminate(lease.pid)?;
    lease.pid = 0;
    lease.state = ROOTD_LEASE_STATE_FAILED;
    lease.exit_status = -11;
    Ok(())
}

/// The idle boundary of the bootstrap readiness loop, the same shape as the
/// post-init supervisor's: after a nonblocking drain found nothing, wait for the
/// next control message for at most `idle_ms`, and serve it if it arrives.
///
/// `idle_ms` is the nearest deadline rootd itself owns in this phase
/// (`bootstrap_idle_ms`); every event it must react to ends the wait early
/// through the endpoint's latched notification: a control message, a lifecycle
/// exit queued for rootd, and a core service's endpoint registration
/// (`notify_rootd_supervisor`). Nothing is discovered by the wait elapsing.
///
/// Rootd's supervisor endpoint stays live while it waits for the core services.
/// Their heartbeat threads (`rustos_svc_runtime::heartbeat`, 250 ms call limit)
/// and readiness reports start calling it during this phase, so the wait is
/// always a receive, never a sleep. Readiness is re-checked by the caller after
/// every boundary and the readiness budget is charged by monotonic time in
/// `supervise_core_readiness`, not by the number of boundaries, so serving
/// traffic early cannot shorten or extend a service's readiness deadline. A
/// drain that hit its budget yields instead: more requests may already be queued.
fn bootstrap_idle_boundary(
    served: usize,
    idle_ms: u64,
    serve_bounded: impl FnOnce(u64) -> bool,
    yield_now: impl FnOnce(),
) {
    if served == 0 {
        // timing(expiry): the receive ends at the nearest owned deadline (core readiness charge or restart backoff); control messages, lifecycle exits and service registration end it early through the latched endpoint notification
        let _ = serve_bounded(idle_ms);
    } else {
        // timing(progress): the drain hit its budget, more requests may already be
        // queued; give the senders one turn instead of waiting.
        yield_now();
    }
}

/// Milliseconds until rootd's own next bootstrap-phase deadline: the core
/// readiness charge or the earliest restart backoff. At least one, because the
/// bounded receive has a one-millisecond floor.
fn bootstrap_idle_ms(leases: &[Lease], core_readiness_ns: u64, now_ns: u64) -> u64 {
    let restart_due = leases
        .iter()
        .filter(|lease| lease.state == ROOTD_LEASE_STATE_RESTART_PENDING)
        .map(|lease| lease.restart_not_before_ns);
    restart_due
        .chain([core_readiness_ns])
        .min()
        .unwrap_or(core_readiness_ns)
        .saturating_sub(now_ns)
        .div_ceil(1_000_000)
        .max(1)
}

fn restart_lease(
    index: usize,
    endpoint: u64,
    leases: &mut [Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
) -> Result<(u64, bool), RestartError> {
    job_lease::retire(&mut leases[index])?;
    let lease = leases[index];
    if BOOTSTRAP_MANIFEST[index].restart_direct {
        let job_handle = job_lease::ensure(&mut leases[index])?;
        return spawn_exec(lease.exec_path, lease.weight_micros, job_handle, lease.service_id)
            .map(|pid| (pid, false))
            .map_err(RestartError::Failed);
    }
    if !service_dependencies_ready(index) || !service_ready(IPC_SERVICE_LOADERD) {
        return Err(RestartError::DependenciesNotReady);
    }
    let job_handle = job_lease::ensure(&mut leases[index])?;
    spawn_exec_via_loaderd_cooperative(
        endpoint,
        leases,
        post_init_leases,
        service_checkpoints,
        lease.exec_path,
        lease.weight_micros,
        job_handle,
    )
    .map(|pid| (pid, true))
    .map_err(RestartError::Failed)
}

fn spawn_exec_via_loaderd_cooperative(
    endpoint: u64,
    leases: &mut [Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    path: &'static [u8],
    weight_micros: u64,
    job_handle: u64,
) -> Result<u64, i64> {
    use rustos_user_abi::syscall::{JOB_RIGHT_CREATE_PROCESS, JOB_RIGHT_DUPLICATE,
        JOB_RIGHT_INSPECT, JOB_RIGHT_KILL, JOB_RIGHT_TRANSFER};
    // Callback/lifecycle handling on the supervisor may close the original
    // descriptor; this exact duplicate stays live until the one job settles.
    let owned = jobs::duplicate(job_handle, JOB_RIGHT_CREATE_PROCESS | JOB_RIGHT_DUPLICATE
        | JOB_RIGHT_INSPECT | JOB_RIGHT_KILL | JOB_RIGHT_TRANSFER)?;
    let result = with_loader_supervision(endpoint, leases, post_init_leases, service_checkpoints,
        LoaderJob::Spawn { path, weight_micros, job_handle: owned });
    jobs::close(owned);
    result
}

fn with_loader_supervision(
    endpoint: u64,
    leases: &mut [Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    job: LoaderJob,
) -> Result<u64, i64> {
    // All loader jobs have the existing boot-control budget. An unobservable
    // worker cannot be abandoned: it still owns a potentially committed PID.
    let deadline = rustos_svc_runtime::syscall::monotonic_nanos().saturating_add(
        2 * rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS * 1_000_000,
    );
    loader_transaction::run(
        || submit_loader_work(endpoint, job),
        || LOADER_MAILBOX.take_result(),
        || {
            let now = rustos_svc_runtime::syscall::monotonic_nanos();
            if now >= deadline {
                fail_closed(b"rootd: fatal loader worker outcome unavailable\n");
            }
            service_memory_pressure(leases, post_init_leases, now);
            drain_lifecycle_events(leases, post_init_leases, service_checkpoints);
            serve_rootd_once(endpoint, leases, post_init_leases, service_checkpoints,
                true, Some(LOADER_SUPERVISOR_WAIT_MS));
        },
    )
}

#[cfg(not(test))]
fn submit_loader_work(endpoint: u64, job: LoaderJob) -> Result<(), i64> {
    // Only the supervisor can start or submit from this call path. The static
    // worker lives until process exit and never borrows the supervisor stack.
    let owner = LOADER_WORKER_ENDPOINT.load(Ordering::Acquire);
    if owner == 0 {
        if endpoint == 0 { return Err(22); }
        // ORDERING: Release publishes the owner endpoint to the new worker.
        LOADER_WORKER_ENDPOINT.store(endpoint, Ordering::Release);
        // SAFETY: only this single startup uses the private aligned stack.
        let stack_top = unsafe { core::ptr::addr_of_mut!(LOADER_WORKER_STACK.0)
            .cast::<u8>().add(LOADER_WORKER_STACK_BYTES) as u64 };
        // SAFETY: the worker exclusively owns this stack and never returns.
        if let Err(errno) = unsafe { rustos_svc_runtime::worker::spawn(stack_top, loader_worker_entry) } {
            LOADER_WORKER_ENDPOINT.store(0, Ordering::Release);
            return Err(errno);
        }
    } else if owner != endpoint {
        return Err(116); // worker is bound to the published rootd endpoint.
    }
    LOADER_MAILBOX.submit(job)?;
    // ORDERING: Release makes the new wake generation visible to the idle
    // worker's Acquire load. Futex compares the value after its wait arm.
    LOADER_WORKER_EPOCH.fetch_add(1, Ordering::Release);
    // SAFETY: permanent aligned futex word. A wake before park is also fine.
    if unsafe { rustos_svc_runtime::syscall::futex_wake_private(LOADER_WORKER_EPOCH.as_ptr(), 1) } < 0 {
        fail_closed(b"rootd: fatal loader worker wake failed\n");
    }
    Ok(())
}

#[cfg(test)]
fn submit_loader_work(_endpoint: u64, _job: LoaderJob) -> Result<(), i64> { Err(38) }

#[cfg(not(test))]
extern "C" fn loader_worker_entry() -> ! {
    let endpoint = LOADER_WORKER_ENDPOINT.load(Ordering::Acquire);
    loop {
        // Sample before inspecting the queue: a submission after either read
        // is visible in the mailbox or makes the kernel futex compare fail.
        let epoch = LOADER_WORKER_EPOCH.load(Ordering::Acquire);
        let Some(job) = LOADER_MAILBOX.take_job() else {
            // SAFETY: permanent aligned futex word, never unmaps in rootd.
            let rc = unsafe { rustos_svc_runtime::syscall::futex_wait_private(LOADER_WORKER_EPOCH.as_ptr(), epoch) };
            if rc < 0 && rc != -11 && rc != -4 {
                fail_closed(b"rootd: fatal loader worker wait failed\n");
            }
            continue;
        };
        let result = match job {
            LoaderJob::Spawn { path, weight_micros, job_handle } =>
                spawn_exec_via_loaderd_blocking(path, weight_micros, job_handle),
            LoaderJob::ConfigureRealm { endpoint, descriptor } =>
                loader_realm::configure_blocking(endpoint, descriptor).map(|()| 1),
        };
        if !LOADER_MAILBOX.complete(result) {
            fail_closed(b"rootd: fatal loader mailbox lost running job\n");
        }
        // Shared completion is already authoritative. Receive uses a bounded
        // backstop in case the coalescing wake itself is not observed.
        let _ = rustos_svc_runtime::ipc::notify_endpoint(endpoint);
    }
}

fn spawn_exec_via_loaderd_blocking(path: &'static [u8], weight_micros: u64, job_handle: u64) -> Result<u64, i64> {
    let expected_job = jobs::info(job_handle)?.id;
    let endpoint = syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, IPC_SERVICE_LOADERD);
    if endpoint <= 0 {
        return Err(if endpoint < 0 { -endpoint } else { 11 });
    }
    let path = trim_nul(path);
    if path.is_empty()
        || path.len() > LOADER_SPAWN_EXEC_PATH_CAPACITY
        || path.len() >= LOADER_SPAWN_ARG_BYTES
        || contains_nul(path)
    {
        return Err(22);
    }
    // SAFETY: only the private loader worker uses this request buffer,
    // and the one-slot mailbox admits just one operation.
    let request = unsafe { &mut *INITD_LOADER_REQUEST.0.get() };
    *request = empty_loader_spawn_request();
    request.version = LOADER_REQUEST_ABI_VERSION;
    request.op = LOADER_OP_SPAWN_EXEC;
    let requester_pid = syscall0(SYS_GETPID);
    if requester_pid <= 0 {
        return Err(22);
    }
    request.requester_pid = requester_pid as u64;
    let mut canonical_path_storage = [0_u8; LOADER_SPAWN_EXEC_PATH_CAPACITY];
    let canonical_path = if path.first() == Some(&b'/') {
        path
    } else {
        let canonical_len = path.len() + 1;
        if canonical_len > canonical_path_storage.len() {
            return Err(22);
        }
        canonical_path_storage[0] = b'/';
        copy_bytes(path, &mut canonical_path_storage[1..]);
        &canonical_path_storage[..canonical_len]
    };
    request.scheduling_context = register_scheduling_context_authority(
        canonical_path,
        request.requester_pid,
        scheduling_context_policy_for_exec(canonical_path),
    )
    .map_err(i64::from)?;
    request.flags = SPAWN_FLAG_LOGICAL_ADMIN as u32 | LOADER_SPAWN_FLAG_DEFER_START;
    request.weight_micros = weight_micros;
    request.exec_path_len = canonical_path.len() as u32;
    request.argv_count = 1;
    request.argv_bytes_len = (path.len() + 1) as u32;
    copy_bytes(canonical_path, &mut request.exec_path);
    copy_bytes(path, &mut request.argv_bytes);
    request.argv_bytes[path.len()] = 0;

    // SAFETY: only the private loader worker uses this response buffer,
    // and the blocking call returns before the next job.
    let response = unsafe { &mut *INITD_LOADER_RESPONSE.0.get() };
    *response = empty_loader_spawn_response();
    let result = jobs::call_loader(endpoint as u64, job_handle, request, response)?;
    if result != size_of::<LoaderSpawnResponse>()
        || response.version != LOADER_REQUEST_ABI_VERSION
        || response.op != LOADER_OP_SPAWN_EXEC
    {
        return Err(22);
    }
    if response.status != 0 {
        return Err(response.status as i64);
    }
    if response.pid <= 0 {
        return Err(22);
    }
    if jobs::process_job(response.pid as u64) != Ok(expected_job) {
        let _ = jobs::kill(job_handle);
        return Err(5);
    }
    debug_line(b"rootd: loader job placement ok\n");
    Ok(response.pid as u64)
}

fn activate_own_deferred_exec(pid: u64) -> Result<(), i64> {
    use rustos_user_abi::syscall::{
        PROC_BROKER_ABI_VERSION, RustosProcActivateBrokerArgs, SYS_RUSTOS_PROC_ACTIVATE_BROKER,
    };
    let requester_pid = syscall0(SYS_GETPID);
    if requester_pid <= 0 {
        return Err(22);
    }
    let args = RustosProcActivateBrokerArgs {
        abi_version: PROC_BROKER_ABI_VERSION,
        requester_pid: requester_pid as u64,
        target_pid: pid,
        ..RustosProcActivateBrokerArgs::default()
    };
    let result = syscall1(SYS_RUSTOS_PROC_ACTIVATE_BROKER, &args as *const _ as u64);
    if result == 0 { Ok(()) } else if result < 0 { Err(-result) } else { Err(5) }
}

fn debug_line(bytes: &[u8]) {
    rustos_svc_runtime::ipc::debug_bytes(bytes);
}

fn yield_now() {
    let _ = syscall0(SYS_SCHED_YIELD);
}

fn fail_closed(message: &[u8]) -> ! {
    debug_line(message);
    // timing(terminal): rootd has failed closed; the thread parks forever.
    loop {
        yield_now();
    }
}

fn syscall0(number: u64) -> i64 {
    // SAFETY: The bridge owns its descriptor; callers retain IPC buffers until return.
    if let Some(result) = unsafe { rustos_svc_runtime::syscall::try_fast_ipc(number, [0; 6]) } {
        return result;
    }
    let result: i64;
    // SAFETY: raw `syscall` per the x86-64 ABI: rax is in/out, rcx and r11 are declared\
    // clobbered, and no memory is named, so the compiler assumes none changes; the\
    // kernel validates every pointer argument (IPC buffers outlive the call).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as i64 => result,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

fn syscall1(number: u64, arg0: u64) -> i64 {
    // SAFETY: The bridge owns its descriptor; callers retain IPC buffers until return.
    if let Some(result) =
        unsafe { rustos_svc_runtime::syscall::try_fast_ipc(number, [arg0, 0, 0, 0, 0, 0]) }
    {
        return result;
    }
    let result: i64;
    // SAFETY: raw `syscall` per the x86-64 ABI: rax is in/out, rcx and r11 are declared\
    // clobbered, and no memory is named, so the compiler assumes none changes; the\
    // kernel validates every pointer argument (IPC buffers outlive the call).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as i64 => result,
            in("rdi") arg0,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

fn syscall2(number: u64, arg0: u64, arg1: u64) -> i64 {
    // SAFETY: The bridge owns its descriptor; callers retain IPC buffers until return.
    if let Some(result) =
        unsafe { rustos_svc_runtime::syscall::try_fast_ipc(number, [arg0, arg1, 0, 0, 0, 0]) }
    {
        return result;
    }
    let result: i64;
    // SAFETY: raw `syscall` per the x86-64 ABI: rax is in/out, rcx and r11 are declared\
    // clobbered, and no memory is named, so the compiler assumes none changes; the\
    // kernel validates every pointer argument (IPC buffers outlive the call).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as i64 => result,
            in("rdi") arg0,
            in("rsi") arg1,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

fn syscall3(number: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    // SAFETY: The bridge owns its descriptor; callers retain IPC buffers until return.
    if let Some(result) =
        unsafe { rustos_svc_runtime::syscall::try_fast_ipc(number, [arg0, arg1, arg2, 0, 0, 0]) }
    {
        return result;
    }
    let result: i64;
    // SAFETY: raw `syscall` per the x86-64 ABI: rax is in/out, rcx and r11 are declared\
    // clobbered, and no memory is named, so the compiler assumes none changes; the\
    // kernel validates every pointer argument (IPC buffers outlive the call).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as i64 => result,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

fn syscall5(number: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    // SAFETY: The bridge owns its descriptor; callers retain IPC buffers until return.
    if let Some(result) = unsafe {
        rustos_svc_runtime::syscall::try_fast_ipc(number, [arg0, arg1, arg2, arg3, arg4, 0])
    } {
        return result;
    }
    let result: i64;
    // SAFETY: raw `syscall` per the x86-64 ABI: rax is in/out, rcx and r11 are declared\
    // clobbered, and no memory is named, so the compiler assumes none changes; the\
    // kernel validates every pointer argument (IPC buffers outlive the call).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as i64 => result,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            in("r8") arg4,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

fn syscall6(number: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    // SAFETY: The bridge owns its descriptor; callers retain IPC buffers until return.
    if let Some(result) = unsafe {
        rustos_svc_runtime::syscall::try_fast_ipc(number, [arg0, arg1, arg2, arg3, arg4, arg5])
    } {
        return result;
    }
    let result: i64;
    // SAFETY: raw `syscall` per the x86-64 ABI: rax is in/out, rcx and r11 are declared\
    // clobbered, and no memory is named, so the compiler assumes none changes; the\
    // kernel validates every pointer argument (IPC buffers outlive the call).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as i64 => result,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            in("r8") arg4,
            in("r9") arg5,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    fail_closed(b"rootd: panic\n");
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

#[cfg(not(test))]
#[no_mangle]
/// # Safety
///
/// `lhs` and `rhs` must be valid for `len` bytes.
pub unsafe extern "C" fn bcmp(lhs: *const u8, rhs: *const u8, len: usize) -> i32 {
    let mut offset = 0usize;
    while offset < len {
        let left = lhs.add(offset).read();
        let right = rhs.add(offset).read();
        if left != right {
            return left as i32 - right as i32;
        }
        offset += 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{
        IPC_SERVICE_DEVMGRD, IPC_SERVICE_INPUTD, IPC_SERVICE_STORAGED, IPC_SERVICE_UISERVER,
    };

    #[test]
    fn only_main_pass_defers_full_provider_watch_without_delaying_other_opcodes() {
        let provider = CommercialMaxProtocolHeader {
            protocol: COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
            op: COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE,
            ..CommercialMaxProtocolHeader::default()
        };
        assert!(defer_request_watch(provider, false, true, false, false));
        assert!(!defer_request_watch(provider, false, false, false, false));
        assert!(!defer_request_watch(provider, false, true, false, true));
        assert!(!defer_request_watch(provider, true, true, true, false));
        assert!(!defer_request_watch(CommercialMaxProtocolHeader {
            protocol: COMMERCIAL_MAX_PROTOCOL_CAPABILITY, ..provider
        }, false, true, false, false));
        assert!(!defer_request_watch(CommercialMaxProtocolHeader {
            op: COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL, ..provider
        }, false, true, false, false));
    }

    #[test]
    fn refused_mutate_batch_reports_zero_committed_records() {
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH, 6), 0);
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH, 6), 0);
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE, 6), 0);
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE, 6), 6);
    }

    #[test]
    fn restart_budget_replenishes_only_after_a_full_healthy_window() {
        const WINDOW_NS: u64 =
            rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS * 1_000_000;
        let t0 = 5_000_000_000;
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        lease.state = ROOTD_LEASE_STATE_RUNNING;
        // A full budget is never timed.
        assert!(!replenish_healthy_budget(&mut lease, t0));
        assert_eq!(lease.healthy_since_ns, 0);

        // Spend two restarts; the observation starts at the first pass.
        lease.restart_budget = RESTART_BUDGET_MAX - 2;
        assert!(!replenish_healthy_budget(&mut lease, t0));
        assert_eq!(lease.healthy_since_ns, t0);
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS - 1));
        assert_eq!(lease.restart_budget, RESTART_BUDGET_MAX - 2);
        assert!(replenish_healthy_budget(&mut lease, t0 + WINDOW_NS));
        assert_eq!(lease.restart_budget, RESTART_BUDGET_MAX);
        assert_eq!(lease.healthy_since_ns, 0);

        // Leaving RUNNING restarts the window: no credit for time spent dead.
        lease.restart_budget = 1;
        assert!(!replenish_healthy_budget(&mut lease, t0));
        lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS / 2));
        assert_eq!(lease.healthy_since_ns, 0);
        lease.state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS));
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS + WINDOW_NS - 1));
        assert_eq!(lease.restart_budget, 1);

        // A terminal lease is never revived, whatever its clock says.
        lease.state = ROOTD_LEASE_STATE_FAILED;
        lease.restart_budget = 0;
        assert!(!replenish_healthy_budget(&mut lease, t0 + 10 * WINDOW_NS));
        assert_eq!(lease.restart_budget, 0);
    }

    #[test]
    fn crash_loop_exhausts_but_a_long_lived_service_survives_many_crashes() {
        const WINDOW_NS: u64 =
            rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS * 1_000_000;
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        let mut now = 1_000_000_000u64;
        // Ten crashes, each after a healthy window: never FAILED.
        for _ in 0..10 {
            lease.state = ROOTD_LEASE_STATE_RUNNING;
            replenish_healthy_budget(&mut lease, now);
            now += WINDOW_NS;
            replenish_healthy_budget(&mut lease, now);
            assert_eq!(lease.restart_budget, RESTART_BUDGET_MAX);
            // Restart consumes one budget unit as in restart_failed_leases.
            lease.restart_budget -= 1;
            lease.healthy_since_ns = 0;
            lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        }
        // A crash loop (short incarnations) exhausts the same lease.
        lease.restart_budget = RESTART_BUDGET_MAX;
        for _ in 0..RESTART_BUDGET_MAX {
            lease.state = ROOTD_LEASE_STATE_RUNNING;
            replenish_healthy_budget(&mut lease, now);
            now += WINDOW_NS / 4;
            replenish_healthy_budget(&mut lease, now);
            lease.restart_budget -= 1;
            lease.healthy_since_ns = 0;
        }
        assert_eq!(lease.restart_budget, 0);
    }

    #[test]
    fn restart_dependency_deferrals_preserve_budget_but_real_eagain_is_charged() {
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        let budget = lease.restart_budget;
        for _ in 0..=RESTART_RETIRE_RETRY_MAX {
            account_restart_error(&mut lease, RestartError::DependenciesNotReady, |_| 42);
            assert_eq!(lease.restart_budget, budget);
            assert_eq!(lease.state, ROOTD_LEASE_STATE_RESTART_PENDING);
            assert_eq!(lease.restart_not_before_ns, 42);
        }
        for remaining in (0..budget).rev() {
            account_restart_error(&mut lease, RestartError::from(11), |_| 43);
            assert_eq!(lease.restart_budget, remaining);
            if remaining > 0 {
                assert_eq!(lease.state, ROOTD_LEASE_STATE_RESTART_PENDING);
                assert_eq!(lease.restart_not_before_ns, 43);
            } else {
                assert_eq!(lease.state, ROOTD_LEASE_STATE_FAILED);
                assert_eq!(lease.exit_status, -11);
            }
        }
    }

    #[test]
    fn initd_exit_fences_its_services_without_killing_them_and_replacement_adopts() {
        let old_initd = 41;
        let new_initd = 42;
        let mut leases = leases_with_live_initd(old_initd);
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = old_initd;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 74;
        post_init[1].reporter_pid = 73;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        let sender = |pid| IpcSenderIdentity { pid, tid: 1 };

        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        orphan_post_init_dependents(&mut post_init, old_initd, 1_000);
        // Nothing was terminated: both services are still RUNNING.
        assert_eq!(post_init[0].state, ROOTD_LEASE_STATE_RUNNING);
        assert_eq!(post_init[1].state, ROOTD_LEASE_STATE_RUNNING);
        assert_eq!(post_init[0].orphan_deadline_ns, 1_000 + ORPHAN_ADOPTION_GRACE_NS);
        // Only the direct dependent carries a deadline; the child hangs off it.
        assert_eq!(post_init[1].orphan_deadline_ns, 0);
        // Fenced: neither holds broker authority while the supervisor is dead.
        assert!(current_service_id_for_sender(&leases, &post_init, sender(73)).is_err());
        assert!(current_service_id_for_sender(&leases, &post_init, sender(74)).is_err());

        // A replacement initd is admitted and queries: the exact live lease is
        // rebound, authority is restored, the deadline is cleared.
        leases[INITD_LEASE_INDEX].pid = new_initd;
        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
        let netd_like = post_init[0].service_id;
        assert!(adopt_orphaned_post_init_lease(&mut post_init, netd_like, new_initd));
        assert_eq!(post_init[0].reporter_pid, new_initd);
        assert_eq!(post_init[0].orphan_deadline_ns, 0);
        assert!(current_service_id_for_sender(&leases, &post_init, sender(73)).is_ok());
        assert!(current_service_id_for_sender(&leases, &post_init, sender(74)).is_ok());
        // Idempotent and not a rebind primitive for healthy leases.
        assert!(!adopt_orphaned_post_init_lease(&mut post_init, netd_like, 99));
    }

    #[test]
    fn unadopted_orphan_is_retired_with_its_closure_only_after_the_grace() {
        let old_initd = 41;
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = old_initd;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 74;
        post_init[1].reporter_pid = 73;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        orphan_post_init_dependents(&mut post_init, old_initd, 5);
        let deadline = post_init[0].orphan_deadline_ns;

        let mut terminated = std::vec::Vec::new();
        supervise_orphaned_post_init_with(
            &mut post_init, deadline - 1, |_| Ok(()), |pid| { terminated.push(pid); Ok(()) },
        );
        assert!(terminated.is_empty(), "inside the grace nothing is retired");
        assert_eq!(post_init[0].state, ROOTD_LEASE_STATE_RUNNING);

        supervise_orphaned_post_init_with(
            &mut post_init, deadline, |_| Ok(()), |pid| { terminated.push(pid); Ok(()) },
        );
        assert_eq!(terminated, [73, 74]);
        assert_eq!(post_init[0].state, rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
        assert_eq!(post_init[0].orphan_deadline_ns, 0);
        assert_eq!(post_init[1].state, rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
    }

    #[test]
    fn non_initd_reporter_exit_still_revokes_dependents_immediately() {
        // The orphan grace is initd-only: a dead sessiond cannot be re-adopted
        // by anyone, so uiserver must not outlive it.
        let src = include_str!("main.rs");
        let body = src
            .split("fn drain_lifecycle_events(")
            .nth(1)
            .unwrap()
            .split("fn adopt_running_bootstrap_services")
            .next()
            .unwrap();
        assert!(body.contains("orphan_post_init_dependents("));
        assert!(body.contains("revoke_post_init_dependents(post_init_leases, event.pid)"));
    }

    #[test]
    fn transient_ebusy_retire_defers_without_spending_restart_budget() {
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        let budget = lease.restart_budget;
        for n in 1..=RESTART_RETIRE_RETRY_MAX {
            assert!(!restart_retire_gate(&mut lease, |_| Err(11)));
            assert_eq!(lease.retire_retries, n);
            assert_eq!(lease.restart_budget, budget);
        }
        // Past the cap the failure proceeds and the caller charges the budget.
        assert!(restart_retire_gate(&mut lease, |_| Err(11)));
        // A completed retirement resets the counter.
        assert!(restart_retire_gate(&mut lease, |_| Ok(())));
        assert_eq!(lease.retire_retries, 0);
        assert!(!restart_retire_gate(&mut lease, |_| Err(11)));
        // Non-EBUSY errors are real failures and are charged.
        assert!(restart_retire_gate(&mut lease, |_| Err(22)));
    }

    // The kernel now decides lookups and registrations from the policy rootd
    // installs (`kernel_policy`) and the pid -> service bindings rootd makes
    // from this identity authentication. These oracles state, from rootd's own
    // lease tables, the answers that policy is built to reproduce, so the
    // identity edge cases (ambiguous or forged pids, dead reporter chains)
    // stay pinned where the identity is established.
    fn authorize_service_lookup_for_subject(
        leases: &[Lease],
        post_init_leases: &[PostInitLease],
        request: &CommercialMaxProtocolRequest,
    ) -> Result<(), i32> {
        let subject = current_service_id_for_sender(
            leases,
            post_init_leases,
            IpcSenderIdentity {
                pid: request.header.subject_pid,
                tid: request.header.subject_tid,
            },
        )?;
        if service_policy_capability(request.arg0).is_some()
            && component_policy::route_allowed(subject, request.arg0)
        {
            Ok(())
        } else {
            Err(13)
        }
    }

    fn post_init_reported_service_capability(
        leases: &[Lease],
        post_init_leases: &[PostInitLease],
        service_id: u64,
        subject_pid: u64,
    ) -> Option<rustos_user_abi::syscall::ServiceCapability> {
        let authenticated = current_service_id_for_sender(
            leases,
            post_init_leases,
            IpcSenderIdentity { pid: subject_pid, tid: 1 },
        )
        .ok()?;
        (authenticated == service_id)
            .then(|| service_policy_capability(service_id))
            .flatten()
    }

    fn service_capability_for_subject(
        leases: &[Lease],
        post_init_leases: &mut [PostInitLease],
        request: &CommercialMaxProtocolRequest,
    ) -> Result<rustos_user_abi::syscall::ServiceCapability, i32> {
        post_init_reported_service_capability(
            leases,
            post_init_leases,
            request.arg0,
            request.header.subject_pid,
        )
        .ok_or(13)
    }

    #[test]
    fn raw_entry_aligns_stack_before_calling_rust() {
        let source = include_str!("main.rs");
        let trampoline = source
            .split("core::arch::global_asm!(")
            .nth(1)
            .and_then(|rest| rest.split(");").next())
            .expect("rootd raw entry trampoline");
        assert!(trampoline.contains("\"    and rsp, -16\""));
        assert!(trampoline.contains("\"    call __rustos_rootd_start\""));
    }

    #[test]
    fn production_root_installs_reclaiming_heap_before_first_allocation() {
        let source = include_str!("main.rs");
        let entry = source
            .split("pub extern \"C\" fn __rustos_rootd_start() -> ! {")
            .nth(1)
            .expect("rootd production entry");
        let allocator = entry
            .find("rustos_svc_runtime::allocator::init")
            .expect("reclaiming allocator initialization");
        let first_service_action = entry
            .find("debug_line(b\"rootd: bootstrap enter")
            .expect("first rootd service action");
        assert!(allocator < first_service_action);
        assert_eq!(source.matches("RootdBumpAllocator").count(), 1);
    }

    #[test]
    fn scheduling_policy_is_owned_by_the_immutable_service_manifest() {
        for service in BOOTSTRAP_MANIFEST {
            assert!(service.scheduling.is_canonical());
            assert_eq!(service.scheduling.domain, service.service_id);
            assert_eq!(
                scheduling_context_policy_for_exec(trim_nul(service.exec_path)),
                service.scheduling
            );
            assert_eq!(
                scheduling_context_policy_for_exec(service.exec_path),
                service.scheduling
            );
        }
        for service in POST_INIT_MANIFEST {
            assert!(service.scheduling.is_canonical());
            assert_eq!(service.scheduling.domain, service.service_id);
            assert_eq!(
                scheduling_context_policy_for_exec(trim_nul(service.exec_path)),
                service.scheduling
            );
            assert_eq!(
                scheduling_context_policy_for_exec(service.exec_path),
                service.scheduling
            );
        }
        let ordinary = scheduling_context_policy_for_exec(b"apps/ipcbench/ipcbench.elf");
        assert_eq!(ordinary, USER_WORKLOAD_SCHEDULING_POLICY);
        assert_eq!(ordinary.criticality, 0);

        let critical_budget_ns: u64 = BOOTSTRAP_MANIFEST
            .iter()
            .map(|service| service.scheduling)
            .chain(POST_INIT_MANIFEST.iter().map(|service| service.scheduling))
            .filter(|policy| policy.criticality == 2)
            .map(|policy| policy.budget_ns)
            .sum();
        assert!(critical_budget_ns <= 9_000_000);
    }

    #[test]
    fn post_init_supervisor_uses_bounded_message_or_timeout_receive() {
        let source = include_str!("main.rs");
        assert!(source.contains("SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED"));
        assert!(source.lines().any(|line| line.trim() == "Some(idle_ms),"));
        assert!(
            !source
                .lines()
                .any(|line| line.trim() == "fn supervisor_idle()")
        );
    }

    /// The pressure thread parks on the kernel's free-page edge. A fixed
    /// sleep between census passes must not come back.
    #[test]
    fn pressure_thread_waits_on_the_kernel_edge_not_a_fixed_sleep() {
        let source = include_str!("main.rs");
        let start = source.find("extern \"C\" fn pressure_thread_entry()").unwrap();
        let end = start + source[start..].find("fn subscribe_pressure").unwrap();
        let body = &source[start..end];
        assert!(body.contains("wake.wait(wait_ms)"));
        assert!(body.contains("pressure_gate::wait_ms"));
        assert!(body.contains("subscribe_pressure(wake.endpoint(), threshold)"));
        // The only sleep is the no-endpoint degraded branch, which is tagged.
        assert_eq!(body.matches("sleep_millis").count(), 1);
        assert!(body.contains("timing(backoff): no endpoint could be created"));
    }

    #[test]
    fn post_init_supervisor_picks_the_earliest_owned_deadline() {
        let mut leases = [lease(BOOTSTRAP_MANIFEST[0])];
        leases[0].state = ROOTD_LEASE_STATE_RESTART_PENDING;
        leases[0].restart_not_before_ns = 83;
        let mut checkpoints = ServiceCheckpointStore::new();
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, 90, 0, 120), 83);
        leases[0].restart_not_before_ns = u64::MAX;
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, 90, 0, 120), 90);
        let expires = checkpoints.health.report(IPC_SERVICE_SESSIOND, 44, 1, 10).unwrap();
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, u64::MAX, 0, u64::MAX), expires + 1);
        leases[0].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, 90, 0, 120), 0);
    }

    #[test]
    fn post_init_supervisor_keeps_core_readiness_on_the_shared_cadence() {
        let source = include_str!("main.rs");
        let steady_state = source
            .split("debug_line(b\"rootd: initd spawned")
            .nth(1)
            .and_then(|rest| rest.split("\nfn lease(").next())
            .expect("rootd steady-state supervisor loop");
        assert!(
            steady_state.contains(
                "supervise_core_readiness(&mut leases, &mut next_core_readiness_poll_ns);"
            )
        );
    }

    #[test]
    fn root_supervisor_requests_require_exact_sender_and_canonical_unused_fields() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
        request.header.op = COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST;
        request.header.subject_pid = 41;
        request.header.subject_tid = 7;
        let sender = IpcSenderIdentity { pid: 41, tid: 7 };
        assert_eq!(validate_commercial_max_request(&request, sender), Ok(()));

        assert_eq!(
            validate_commercial_max_request(&request, IpcSenderIdentity { pid: 42, tid: 7 }),
            Err(13)
        );
        request.arg0 = 1;
        assert_eq!(validate_commercial_max_request(&request, sender), Err(22));
    }

    #[test]
    fn retired_loader_completion_opcode_cannot_publish_a_result() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
        request.header.op = rustos_user_abi::syscall::COMMERCIAL_MAX_ROOTD_OP_LOADER_WORKER_COMPLETE;
        request.header.subject_pid = 41;
        request.header.subject_tid = 7;
        let sender = IpcSenderIdentity { pid: 41, tid: 7 };
        assert_eq!(validate_commercial_max_request(&request, sender), Err(22));
    }

    fn leases_with_live_initd(initd_pid: u64) -> [Lease; 6] {
        let mut leases = [
            lease(BOOTSTRAP_MANIFEST[0]),
            lease(BOOTSTRAP_MANIFEST[1]),
            lease(BOOTSTRAP_MANIFEST[2]),
            lease(BOOTSTRAP_MANIFEST[3]),
            lease(BOOTSTRAP_MANIFEST[4]),
            lease(BOOTSTRAP_MANIFEST[5]),
        ];
        leases[INITD_LEASE_INDEX].pid = initd_pid;
        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
        leases
    }

    fn post_init_request(service_id: u64, pid: u64) -> CommercialMaxProtocolRequest {
        let mut request = CommercialMaxProtocolRequest {
            arg0: service_id,
            arg1: pid,
            ..CommercialMaxProtocolRequest::default()
        };
        let spec = POST_INIT_MANIFEST
            .iter()
            .find(|spec| spec.service_id == service_id)
            .expect("declared post-init service");
        let path = trim_nul(spec.exec_path);
        request.path[..path.len()].copy_from_slice(path);
        request.path_len = path.len() as u32;
        request
    }

    #[test]
    fn service_lookup_uses_the_declared_dependency_edge_not_generic_liveness() {
        let mut leases = leases_with_live_initd(41);
        leases[1].pid = 52;
        leases[1].state = ROOTD_LEASE_STATE_RUNNING;
        let post_init = [];
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.subject_pid = 52;
        request.header.subject_tid = 7;
        request.arg0 = IPC_SERVICE_DEVMGRD;
        assert_eq!(
            authorize_service_lookup_for_subject(&leases, &post_init, &request),
            Ok(())
        );
        request.arg0 = IPC_SERVICE_NETD;
        assert_eq!(
            authorize_service_lookup_for_subject(&leases, &post_init, &request),
            Err(13)
        );
    }

    #[test]
    fn vfsd_lookup_authority_includes_only_device_and_storage_policy() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_VFSD,
            IPC_SERVICE_DEVMGRD
        ));
        assert!(component_policy::route_allowed(
            IPC_SERVICE_VFSD,
            IPC_SERVICE_STORAGED
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_VFSD,
            IPC_SERVICE_NETD
        ));
    }

    #[test]
    fn pagerd_lookup_authority_is_only_the_vfs_library_source() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_PAGERD,
            IPC_SERVICE_VFSD
        ));
        // pagerd starts before vfsd: the edge is post-init, not a bootstrap
        // dependency, so it can never order pagerd behind the filesystem.
        assert!(!component_policy::bootstrap_route_allowed(
            IPC_SERVICE_PAGERD,
            IPC_SERVICE_VFSD
        ));
        for target in [IPC_SERVICE_STORAGED, IPC_SERVICE_DEVMGRD, IPC_SERVICE_LOADERD] {
            assert!(!component_policy::route_allowed(IPC_SERVICE_PAGERD, target));
        }
    }

    #[test]
    fn loaderd_lookup_authority_includes_only_immutable_vfs_source() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_VFSD
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_STORAGED
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_DEVMGRD
        ));
    }

    #[test]
    fn inputd_lookup_authority_is_only_the_netd_lifecycle_handoff() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_INPUTD,
            IPC_SERVICE_NETD
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_INPUTD,
            IPC_SERVICE_DEVMGRD
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_INPUTD,
            IPC_SERVICE_UISERVER
        ));
    }

    #[test]
    fn initd_lookup_authority_includes_every_declared_bootstrap_dependency() {
        for service_id in [
            IPC_SERVICE_LINUX_SYSCALLD,
            IPC_SERVICE_VFSD,
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_PROCD,
            IPC_SERVICE_PAGERD,
        ] {
            assert!(component_policy::bootstrap_route_allowed(INITD_LEASE_ID, service_id));
            assert!(component_policy::route_allowed(INITD_LEASE_ID, service_id));
        }
        assert!(!component_policy::bootstrap_route_allowed(
            INITD_LEASE_ID,
            IPC_SERVICE_UISERVER
        ));
        assert!(!component_policy::route_allowed(
            INITD_LEASE_ID,
            IPC_SERVICE_UISERVER
        ));
    }

    #[test]
    fn checkpoint_namespace_is_bound_to_the_current_service_lease() {
        let mut leases = leases_with_live_initd(41);
        leases[1].pid = 52;
        leases[1].state = ROOTD_LEASE_STATE_RUNNING;
        let post_init = [];
        let sender = IpcSenderIdentity { pid: 52, tid: 7 };
        // The namespace holder is whatever service the sender's live lease
        // names; a different claimed service never matches it.
        assert_eq!(
            current_service_id_for_sender(&leases, &post_init, sender),
            Ok(IPC_SERVICE_VFSD)
        );
        assert_ne!(
            current_service_id_for_sender(&leases, &post_init, sender),
            Ok(IPC_SERVICE_PROCD)
        );
    }

    #[test]
    fn post_init_lease_cannot_be_rebound_by_a_different_reporter() {
        let initd_pid = 41;
        let leases = leases_with_live_initd(initd_pid);
        let request = post_init_request(IPC_SERVICE_NETD, 71);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[0])];

        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &request,
                IpcSenderIdentity {
                    pid: initd_pid,
                    tid: 1,
                },
                true,
            ),
            Ok(())
        );
        assert_eq!(post_init[0].reporter_pid, initd_pid);

        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &request,
                IpcSenderIdentity { pid: 99, tid: 2 },
                true,
            ),
            Err(13)
        );
        assert_eq!(post_init[0].reporter_pid, initd_pid);
    }

    #[test]
    fn core_capability_denied_on_ambiguous_active_identity() {
        let mut core = leases_with_live_initd(41);
        core[0].pid = 61;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        let mut request = CommercialMaxProtocolRequest::default();
        request.arg0 = core[0].service_id;
        request.header.subject_pid = 61;
        request.header.subject_tid = 1;
        assert_eq!(
            service_capability_for_subject(&core, &mut [], &request),
            Ok(rustos_user_abi::syscall::ServiceCapability::LinuxSyscallPolicy),
        );
        core[1].pid = 61;
        core[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            service_capability_for_subject(&core, &mut [], &request),
            Err(13),
        );

        core[1].pid = 0;
        core[1].state = ROOTD_LEASE_STATE_EXITED;
        let mut post = [post_init_lease(POST_INIT_MANIFEST[0])];
        post[0].pid = 61;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            service_capability_for_subject(&core, &mut post, &request),
            Err(13),
        );
        post[0].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            service_capability_for_subject(&core, &mut post, &request),
            Ok(rustos_user_abi::syscall::ServiceCapability::LinuxSyscallPolicy),
        );
    }

    #[test]
    fn nested_reporter_chain_requires_a_unique_live_initd_ancestor() {
        let mut core = leases_with_live_initd(41);
        let mut post = [post_init_lease(POST_INIT_MANIFEST[4])];
        post[0].pid = 73;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(post_init_lease_reporter_is_live(&core, &post, 73));
        core[0].pid = 41;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!post_init_lease_reporter_is_live(&core, &post, 73));
        core[0].state = ROOTD_LEASE_STATE_EXITED;
        assert!(post_init_lease_reporter_is_live(&core, &post, 73));
        core[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!post_init_lease_reporter_is_live(&core, &post, 73));

        core[0].state = ROOTD_LEASE_STATE_EXITED;
        core[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
        let other = post_init_lease(POST_INIT_MANIFEST[0]);
        let mut post2 = [post[0], other];
        post2[1].pid = 73;
        post2[1].reporter_pid = 41;
        post2[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!post_init_lease_reporter_is_live(&core, &post2, 73));
    }

    #[test]
    fn manifest_parent_edge_denies_forged_live_reporter_and_ancestry() {
        let core = leases_with_live_initd(41);
        let mut post = [
            post_init_lease(POST_INIT_MANIFEST[0]), // netd
            post_init_lease(POST_INIT_MANIFEST[4]), // sessiond
            post_init_lease(POST_INIT_MANIFEST[5]), // uiserver
        ];
        post[0].pid = 70;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        post[1].pid = 71;
        post[1].reporter_pid = 41;
        post[1].state = ROOTD_LEASE_STATE_RUNNING;
        post[2].pid = 72;
        post[2].reporter_pid = 70; // live netd, not the declared sessiond
        post[2].state = ROOTD_LEASE_STATE_RUNNING;

        assert!(!post_init_lease_reporter_is_live(&core, &post, 72));
        assert_eq!(
            post_init_reported_service_capability(&core, &post, IPC_SERVICE_UISERVER, 72),
            None
        );
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core,
                &post,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 70, tid: 1 },
            ),
            Err(13)
        );
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core,
                &post,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 71, tid: 1 },
            ),
            Ok(())
        );
        post[2].reporter_pid = 71;
        assert!(post_init_lease_reporter_is_live(&core, &post, 72));
        assert_eq!(
            post_init_reported_service_capability(&core, &post, IPC_SERVICE_UISERVER, 72),
            Some(rustos_user_abi::syscall::ServiceCapability::UiPolicy)
        );
    }

    #[test]
    fn production_lease_snapshot_idl_verifies_initd_and_exact_reply() {
        let leases = leases_with_live_initd(41);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[0])];
        post_init[0].pid = 72;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[0].reporter_pid = 41;
        let frame = rustos_component_model::lease_snapshot::encode_query(
            IPC_SERVICE_NETD, 33,
        ).unwrap();
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
        request.header.op = COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL;
        request.header.subject_pid = 41;
        request.header.subject_tid = 1;
        request.payload[..frame.len()].copy_from_slice(&frame);
        request.payload_len = frame.len() as u32;
        let sender = IpcSenderIdentity { pid: 41, tid: 1 };
        let mut response = CommercialMaxProtocolResponse::default();
        let mut checkpoints = ServiceCheckpointStore::new();
        assert_eq!(
            fill_commercial_max_response(
                &request, &leases, &mut post_init, &mut checkpoints,
                &mut response, sender,
            ),
            Ok(())
        );
        assert_eq!((response.value0, response.value1), (0, 0));
        assert_eq!(
            rustos_component_model::lease_snapshot::decode_reply(
                &response.payload[..response.payload_len as usize],
                IPC_SERVICE_NETD, 33,
            ),
            Ok((72, ROOTD_LEASE_STATE_RUNNING))
        );
        assert!(rustos_component_model::lease_snapshot::decode_reply(
            &response.payload[..response.payload_len as usize],
            IPC_SERVICE_NETD, 34,
        ).is_err());
        assert_eq!(
            fill_commercial_max_response(
                &request, &leases, &mut post_init, &mut checkpoints,
                &mut response, IpcSenderIdentity { pid: 99, tid: 1 },
            ),
            Err(13)
        );
        request.arg0 = IPC_SERVICE_NETD;
        assert_eq!(
            fill_commercial_max_response(
                &request, &leases, &mut post_init, &mut checkpoints,
                &mut response, sender,
            ),
            Err(22)
        );
    }

    #[test]
    fn post_init_capability_never_resolves_a_duplicated_live_pid() {
        let core = leases_with_live_initd(41);
        let mut post = [post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[1])];
        post[0].pid = 77;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(post_init_reported_service_capability(
            &core, &post, IPC_SERVICE_NETD, 77),
            Some(rustos_user_abi::syscall::ServiceCapability::NetPolicy));
        post[1].pid = 77;
        post[1].reporter_pid = 41;
        post[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(post_init_reported_service_capability(
            &core, &post, IPC_SERVICE_NETD, 77), None);
        assert_eq!(post_init_reported_service_capability(
            &core, &post, IPC_SERVICE_DEVMGRD, 77), None);
    }

    #[test]
    fn service_namespace_lookup_refuses_ambiguous_active_pid() {
        let mut core = leases_with_live_initd(41);
        let mut post = [
            post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[2]),
        ];
        post[0].pid = 73;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        let sender = IpcSenderIdentity { pid: 73, tid: 2 };
        assert_eq!(
            current_service_id_for_sender(&core, &post, sender),
            Ok(IPC_SERVICE_NETD)
        );

        // Two post-init services claiming one live PID must not inherit
        // whichever capability happens to appear first in the fixed array.
        post[1].pid = 73;
        post[1].reporter_pid = 41;
        post[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(current_service_id_for_sender(&core, &post, sender), Err(13));

        // The same protection covers an accidental core/post-init overlap.
        post[1].pid = 41;
        assert_eq!(
            current_service_id_for_sender(
                &core, &post, IpcSenderIdentity { pid: 41, tid: 2 }
            ), Err(13)
        );

        // A core-core collision is also fail-closed.
        post[1].state = ROOTD_LEASE_STATE_EXITED;
        core[0].pid = 41;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            current_service_id_for_sender(
                &core, &post, IpcSenderIdentity { pid: 41, tid: 2 }
            ), Err(13)
        );
    }

    #[test]
    fn post_init_live_service_pid_must_be_unique_across_namespaces() {
        let initd_pid = 41;
        let core = leases_with_live_initd(initd_pid);
        let sender = IpcSenderIdentity { pid: initd_pid, tid: 1 };
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[0]), // netd
            post_init_lease(POST_INIT_MANIFEST[2]), // inputd
        ];

        // A post-init service cannot impersonate its own reporter, nor
        // adopt a live core service PID that already has kernel authority.
        let self_pid = post_init_request(IPC_SERVICE_NETD, initd_pid);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &self_pid, sender, true
            ), Err(16)
        );
        assert_eq!(post_init[0].pid, 0);

        let net = post_init_request(IPC_SERVICE_NETD, 71);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &net, sender, true
            ), Ok(())
        );
        // Exactly matching reports are idempotent and preserve the reporter.
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &net, sender, true
            ), Ok(())
        );

        let input_same_pid = post_init_request(IPC_SERVICE_INPUTD, 71);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &input_same_pid, sender, true
            ), Err(16)
        );
        assert_eq!(post_init[1].pid, 0);
        assert_eq!(post_init[0].pid, 71);

        // Retirement releases the *live* binding, so the OS may safely
        // recycle the PID after the kernel admission proof is repeated.
        post_init[0].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &input_same_pid, sender, true
            ), Ok(())
        );
        assert_eq!(post_init[1].pid, 71);
    }

    #[test]
    fn ui_reporter_must_have_live_ancestor_chain() {
        let mut core = leases_with_live_initd(41);
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]), // sessiond
            post_init_lease(POST_INIT_MANIFEST[5]), // uiserver
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = 41;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        let session_sender = IpcSenderIdentity { pid: 73, tid: 1 };
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core, &post_init, IPC_SERVICE_UISERVER, session_sender
            ), Ok(())
        );
        core[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core, &post_init, IPC_SERVICE_UISERVER, session_sender
            ), Err(13)
        );
        let request = post_init_request(IPC_SERVICE_UISERVER, 74);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &request, session_sender, true
            ), Err(13)
        );
        assert_eq!(post_init[1].state, rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
    }

    #[test]
    fn post_init_lease_requires_the_exact_declared_executable_path() {
        let initd_pid = 41;
        let leases = leases_with_live_initd(initd_pid);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[0])];
        let sender = IpcSenderIdentity {
            pid: initd_pid,
            tid: 1,
        };

        let mut missing = post_init_request(IPC_SERVICE_NETD, 71);
        missing.path_len = 0;
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &missing,
                sender,
                true,
            ),
            Err(22)
        );

        let mut foreign = post_init_request(IPC_SERVICE_NETD, 71);
        foreign.path[0] ^= 1;
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &foreign,
                sender,
                true,
            ),
            Err(13)
        );

        let exact = post_init_request(IPC_SERVICE_NETD, 71);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &exact,
                sender,
                true,
            ),
            Ok(())
        );
        let mut another = [post_init_lease(POST_INIT_MANIFEST[0])];
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut another,
                &exact,
                sender,
                false,
            ),
            Err(13)
        );
    }

    #[test]
    fn uiserver_admission_requires_its_live_sessiond_reporter() {
        let leases = leases_with_live_initd(41);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[4])];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = 41;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;

        assert_eq!(
            authorize_post_init_lease_reporter(
                &leases,
                &post_init,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 73, tid: 1 },
            ),
            Ok(())
        );
        assert_eq!(
            authorize_post_init_lease_reporter(
                &leases,
                &post_init,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 41, tid: 1 },
            ),
            Err(13)
        );
    }

    #[test]
    fn reporter_exit_cascades_and_capability_requires_live_reporter_chain() {
        let initd_pid = 41;
        let mut leases = leases_with_live_initd(initd_pid);
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = initd_pid;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 74;
        post_init[1].reporter_pid = 73;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;

        assert_eq!(
            post_init_reported_service_capability(&leases, &post_init, IPC_SERVICE_UISERVER, 74,),
            Some(rustos_user_abi::syscall::ServiceCapability::UiPolicy)
        );
        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            post_init_reported_service_capability(&leases, &post_init, IPC_SERVICE_UISERVER, 74,),
            None
        );

        let mut terminated = [0_u64; 2];
        let mut terminated_count = 0_usize;
        let mut revoked = [0_u64; 2];
        let mut revoked_count = 0_usize;
        let event_order = core::cell::RefCell::new([(false, 0_u64); 4]);
        let events = core::cell::Cell::new(0_usize);
        assert_eq!(
            revoke_post_init_dependents_with(
                &mut post_init,
                initd_pid,
                |service_id| {
                    revoked[revoked_count] = service_id;
                    revoked_count += 1;
                    event_order.borrow_mut()[events.get()] = (false, service_id);
                    events.set(events.get() + 1);
                    Ok(())
                },
                |pid| {
                    terminated[terminated_count] = pid;
                    terminated_count += 1;
                    event_order.borrow_mut()[events.get()] = (true, pid);
                    events.set(events.get() + 1);
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(
            &revoked[..revoked_count],
            &[IPC_SERVICE_SESSIOND, IPC_SERVICE_UISERVER]
        );
        assert_eq!(&terminated[..terminated_count], &[73, 74]);
        assert_eq!(
            *event_order.borrow(),
            [
                (false, IPC_SERVICE_SESSIOND),
                (false, IPC_SERVICE_UISERVER),
                (true, 73),
                (true, 74),
            ]
        );
        assert!(
            post_init
                .iter()
                .all(|lease| lease.state == ROOTD_LEASE_STATE_EXITED)
        );
    }

    #[test]
    fn reclaim_revokes_entire_nested_subtree_before_termination() {
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
            post_init_lease(POST_INIT_MANIFEST[2]),
        ];
        post_init[0].pid = 71;
        post_init[0].reporter_pid = 41;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 72;
        post_init[1].reporter_pid = 71;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[2].pid = 73;
        post_init[2].reporter_pid = 72;
        post_init[2].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[3].pid = 88;
        post_init[3].reporter_pid = 41;
        post_init[3].state = ROOTD_LEASE_STATE_RUNNING;

        let events = core::cell::RefCell::new(alloc::vec::Vec::<(bool, u64)>::new());
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init,
                IPC_SERVICE_NETD,
                71,
                |service_id| {
                    events.borrow_mut().push((false, service_id));
                    Ok(())
                },
                |pid| {
                    events.borrow_mut().push((true, pid));
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(
            *events.borrow(),
            alloc::vec![
                (false, IPC_SERVICE_NETD),
                (false, IPC_SERVICE_SESSIOND),
                (false, IPC_SERVICE_UISERVER),
                (true, 71),
                (true, 72),
                (true, 73),
            ]
        );
        assert!(post_init[..3].iter().all(|lease|
            lease.pid == 0
                && lease.reporter_pid == 0
                && lease.state == rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY
        ));
        assert_eq!(post_init[3].pid, 88);
        assert_eq!(post_init[3].state, ROOTD_LEASE_STATE_RUNNING);
    }

    #[test]
    fn reclaim_fails_before_mutation_on_stale_pid_or_cycle() {
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 72;
        post_init[0].reporter_pid = 73;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 73;
        post_init[1].reporter_pid = 72;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_SESSIOND, 99,
                |_| panic!("stale PID must not touch endpoints"),
                |_| panic!("stale PID must not terminate"),
            ),
            Err(16)
        );
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_SESSIOND, 72,
                |_| panic!("cycle must fail preflight"),
                |_| panic!("cycle must fail preflight"),
            ),
            Err(71)
        );
        assert_eq!(post_init[0].pid, 72);
        assert_eq!(post_init[1].pid, 73);
    }

    #[test]
    fn reclaim_traverses_exited_intermediates_and_rejects_partial_success() {
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 71;
        post_init[0].state = ROOTD_LEASE_STATE_EXITED;
        post_init[1].pid = 72;
        post_init[1].reporter_pid = 71;
        post_init[1].state = ROOTD_LEASE_STATE_EXITED;
        post_init[2].pid = 73;
        post_init[2].reporter_pid = 72;
        post_init[2].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_NETD, 71,
                |_| Err(5),
                |_| panic!("failure must prevent process termination"),
            ),
            Err(5)
        );
        assert_eq!(post_init[0].pid, 71);
        assert_eq!(post_init[2].state, ROOTD_LEASE_STATE_RUNNING);
        let revoked = core::cell::Cell::new(0_u64);
        let terminated = core::cell::Cell::new(0_u64);
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_NETD, 71,
                |id| { revoked.set(id); Ok(()) },
                |pid| { terminated.set(pid); Ok(()) },
            ),
            Ok(())
        );
        assert_eq!(revoked.get(), IPC_SERVICE_UISERVER);
        assert_eq!(terminated.get(), 73);
        assert!(post_init.iter().all(|l|
            l.state == rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY
        ));
    }

    #[test]
    fn failed_restart_activation_retires_exact_suspended_child() {
        let mut failed = lease(BOOTSTRAP_MANIFEST[INITD_LEASE_INDEX]);
        failed.pid = 77;
        failed.state = ROOTD_LEASE_STATE_RUNNING;
        failed.exit_status = 0;
        let mut terminated = 0;

        assert_eq!(
            cleanup_failed_restart_activation(&mut failed, |pid| {
                terminated = pid;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(terminated, 77);
        assert_eq!(failed.pid, 0);
        assert_eq!(failed.state, ROOTD_LEASE_STATE_RESTART_PENDING);
        assert_eq!(failed.exit_status, -11);

        let mut uncertain = lease(BOOTSTRAP_MANIFEST[INITD_LEASE_INDEX]);
        uncertain.pid = 88;
        uncertain.state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            cleanup_failed_restart_activation(&mut uncertain, |_| Err(5)),
            Err(5)
        );
        assert_eq!(uncertain.pid, 88);
        assert_eq!(uncertain.state, ROOTD_LEASE_STATE_RUNNING);

        let mut initial = lease(BOOTSTRAP_MANIFEST[INITD_LEASE_INDEX]);
        initial.pid = 91;
        initial.state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            cleanup_failed_initial_activation(&mut initial, |pid| {
                assert_eq!(pid, 91);
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(initial.pid, 0);
        assert_eq!(initial.state, ROOTD_LEASE_STATE_FAILED);
        assert_eq!(initial.exit_status, -11);
    }

    /// The bootstrap readiness loop must keep serving its supervisor endpoint.
    /// The heartbeat of every core service is a 250 ms bounded call to rootd;
    /// a wait that does not receive for a whole readiness window expires all of
    /// them (the 0.64 s `ipc-service-reply-timeout` burst of the 4-vCPU boots).
    #[test]
    fn bootstrap_readiness_wait_serves_the_supervisor_endpoint_until_its_owned_deadline() {
        // Nothing drained: the boundary is one bounded receive, never a sleep.
        let mut received = None;
        bootstrap_idle_boundary(0, 37, |timeout| { received = Some(timeout); true },
            || panic!("an idle boundary must not merely yield"));
        assert_eq!(received, Some(37));
        // A drain that served requests yields; more may already be queued.
        let mut yielded = false;
        bootstrap_idle_boundary(3, 37, |_| panic!("a busy drain must not block"), || yielded = true);
        assert!(yielded);
        // The loop itself: no non-serving timer wait remains before initd.
        let source = include_str!("main.rs");
        let bootstrap = source
            .split("rootd: core services spawned, waiting for readiness")
            .nth(1)
            .and_then(|rest| rest.split("jobs::selfcheck(").next())
            .expect("bootstrap readiness loop");
        assert!(bootstrap.contains("bootstrap_idle_boundary("));
        assert!(bootstrap.contains("bootstrap_idle_ms("));
        assert!(!bootstrap.contains("wait_for_restart_backoff"));
        assert!(!bootstrap.contains("SYS_RUSTOS_ROOTD_WAIT_BROKER"));
        assert!(!source.contains(concat!("ROOTD_SUPERVISOR_IDLE_", "POLL_MS")),
            "a fixed idle slice would turn the bootstrap wait back into a poll");
    }

    #[test]
    fn bootstrap_idle_wait_is_the_nearest_owned_deadline_not_a_fixed_slice() {
        let mut pending = lease(BOOTSTRAP_MANIFEST[0]);
        pending.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        pending.restart_not_before_ns = 5_000_000_000 + 120_000_000;
        let running = lease(BOOTSTRAP_MANIFEST[1]);
        let now = 5_000_000_000;
        // Readiness charge due first.
        assert_eq!(bootstrap_idle_ms(&[pending, running], now + 250_000_000, now), 120 - 0);
        assert_eq!(bootstrap_idle_ms(&[pending], now + 50_000_000, now), 50);
        // Only a pending restart owns a backoff deadline; a running lease does not.
        assert_eq!(bootstrap_idle_ms(&[running], now + 250_000_000, now), 250);
        // An already-due deadline still receives for the one-millisecond floor.
        assert_eq!(bootstrap_idle_ms(&[running], now, now + 9), 1);
        assert_eq!(bootstrap_idle_ms(&[running], now + 400_000, now), 1);
    }

    #[test]
    fn core_readiness_budget_is_twenty_time_charged_windows() {
        assert_eq!(
            u64::from(CORE_READINESS_POLL_INTERVAL_MS) * u64::from(CORE_READINESS_POLL_MAX),
            5_000
        );
    }

    #[test]
    fn postbootstrap_core_replacement_times_out_on_cadence_and_retires_exact_pid() {
        let mut leases = BOOTSTRAP_MANIFEST.map(lease);
        for (index, lease) in leases.iter_mut().enumerate() {
            lease.pid = 100 + index as u64;
            lease.state = ROOTD_LEASE_STATE_RUNNING;
        }
        // initd is alive: this is replacement supervision, not bootstrap.
        let replacement = 2;
        leases[replacement].pid = 777;
        leases[replacement].restart_budget = 2;
        let missing_endpoint = leases[replacement].service_id;
        let start_ns = 10_000_000_000;
        let mut next_poll_ns = start_ns;
        let deadline_ms = CORE_READINESS_POLL_INTERVAL_MS * CORE_READINESS_POLL_MAX;
        assert_eq!(deadline_ms, 5_000);

        // Even a control wake every millisecond must not shorten the budget.
        for elapsed_ms in 0..deadline_ms {
            assert_eq!(
                supervise_core_readiness_with(
                    &mut leases,
                    &mut next_poll_ns,
                    start_ns + u64::from(elapsed_ms) * 1_000_000,
                    |service_id| service_id != missing_endpoint,
                    |_| panic!("replacement terminated before its readiness deadline"),
                ),
                Ok(())
            );
            assert_eq!(leases[replacement].state, ROOTD_LEASE_STATE_RUNNING);
            assert_eq!(
                leases[replacement].readiness_polls_remaining,
                CORE_READINESS_POLL_MAX - (elapsed_ms / CORE_READINESS_POLL_INTERVAL_MS + 1),
            );
        }
        let mut terminated = alloc::vec::Vec::new();
        assert_eq!(
            supervise_core_readiness_with(
                &mut leases,
                &mut next_poll_ns,
                start_ns + u64::from(deadline_ms) * 1_000_000,
                |service_id| service_id != missing_endpoint,
                |pid| {
                    terminated.push(pid);
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(terminated, [777]);
        let retired = &leases[replacement];
        assert_eq!(retired.pid, 777);
        assert_eq!(retired.state, ROOTD_LEASE_STATE_EXITED);
        assert_eq!(retired.exit_status, -110);
        // restart_failed_leases admits EXITED leases with remaining budget,
        // preserving its existing backoff before the next spawn attempt.
        assert_eq!(retired.restart_budget, 2);
        assert!(leases.iter().enumerate().all(|(index, lease)| {
            index == replacement
                || (lease.pid == 100 + index as u64
                    && lease.state == ROOTD_LEASE_STATE_RUNNING
                    && lease.exit_status == 0)
        }));
        assert_eq!(
            supervise_core_readiness_with(
                &mut leases,
                &mut next_poll_ns,
                start_ns + u64::from(deadline_ms + CORE_READINESS_POLL_INTERVAL_MS) * 1_000_000,
                |service_id| service_id != missing_endpoint,
                |_| panic!("retired replacement must not be terminated twice"),
            ),
            Ok(())
        );
    }

    #[test]
    fn postbootstrap_core_readiness_preserves_published_endpoints_at_deadline() {
        let mut leases = BOOTSTRAP_MANIFEST.map(lease);
        for (index, lease) in leases.iter_mut().enumerate() {
            lease.pid = 200 + index as u64;
            lease.state = ROOTD_LEASE_STATE_RUNNING;
            lease.readiness_polls_remaining = 0;
        }
        let mut next_poll_ns = 0;
        for poll in 0..=CORE_READINESS_POLL_MAX {
            assert_eq!(
                supervise_core_readiness_with(
                    &mut leases,
                    &mut next_poll_ns,
                    u64::from(poll * CORE_READINESS_POLL_INTERVAL_MS) * 1_000_000,
                    |service_id| {
                        assert_ne!(service_id, INITD_LEASE_ID);
                        true
                    },
                    |_| panic!("published endpoints must preserve healthy processes"),
                ),
                Ok(())
            );
        }
        for (index, lease) in leases.iter().enumerate() {
            assert_eq!(lease.pid, 200 + index as u64);
            assert_eq!(lease.state, ROOTD_LEASE_STATE_RUNNING);
            assert_eq!(lease.exit_status, 0);
            assert_eq!(lease.restart_budget, 3);
            assert_eq!(
                lease.readiness_polls_remaining,
                if index == INITD_LEASE_INDEX {
                    0
                } else {
                    CORE_READINESS_POLL_MAX
                },
            );
        }
    }

    #[test]
    fn core_readiness_does_not_catch_up_missed_polls_against_a_replacement() {
        let mut replacement = [lease(BOOTSTRAP_MANIFEST[0])];
        replacement[0].pid = 301;
        replacement[0].state = ROOTD_LEASE_STATE_RUNNING;
        let mut next_poll_ns = 250_000_000;
        for now_ns in [60_000_000_000, 60_000_000_000, 59_000_000_000] {
            assert_eq!(
                supervise_core_readiness_with(
                    &mut replacement,
                    &mut next_poll_ns,
                    now_ns,
                    |_| false,
                    |_| panic!("a delayed supervisor turn must not spend a fresh budget"),
                ),
                Ok(())
            );
            assert_eq!(
                replacement[0].readiness_polls_remaining,
                CORE_READINESS_POLL_MAX - 1
            );
        }
    }

    #[test]
    fn core_readiness_cleanup_rejection_does_not_admit_restart() {
        let mut replacement = [lease(BOOTSTRAP_MANIFEST[0])];
        replacement[0].pid = 401;
        replacement[0].state = ROOTD_LEASE_STATE_RUNNING;
        replacement[0].readiness_polls_remaining = 0;
        assert_eq!(
            supervise_core_readiness_with(
                &mut replacement,
                &mut 0,
                0,
                |_| false,
                |pid| {
                    assert_eq!(pid, 401);
                    Err(5)
                },
            ),
            Err(5)
        );
        assert_eq!(replacement[0].pid, 401);
        assert_eq!(replacement[0].state, ROOTD_LEASE_STATE_RUNNING);
        assert_eq!(replacement[0].exit_status, 0);
        assert_eq!(replacement[0].restart_budget, 3);
    }

    #[test]
    fn core_readiness_budget_is_bounded_and_resets_only_on_readiness() {
        let mut core = lease(BOOTSTRAP_MANIFEST[0]);
        core.pid = 101;
        core.state = ROOTD_LEASE_STATE_RUNNING;

        for _ in 0..CORE_READINESS_POLL_MAX {
            assert!(!readiness_timeout_due(&mut core, false));
        }
        assert!(readiness_timeout_due(&mut core, false));

        assert!(!readiness_timeout_due(&mut core, true));
        assert_eq!(core.readiness_polls_remaining, CORE_READINESS_POLL_MAX);
        assert!(!readiness_timeout_due(&mut core, false));
    }
}
