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
#[path = "main/bootstrap.rs"]
mod bootstrap;
#[path = "main/ipc_dispatch.rs"]
mod ipc_dispatch;
#[path = "main/ipc_server.rs"]
mod ipc_server;
#[path = "main/lifecycle.rs"]
mod lifecycle;
#[path = "main/memory_pressure.rs"]
mod memory_pressure;
#[path = "main/post_init.rs"]
mod post_init;
#[path = "main/restart.rs"]
mod restart;

use bootstrap::*;
use ipc_dispatch::*;
use ipc_server::*;
use lifecycle::*;
use memory_pressure::*;
use post_init::*;
use restart::*;

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;


use rustos_svc_runtime::loader_wire::{pack_cstrings, set_spawn_path};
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
    IPC_SERVICE_NETD, IPC_SERVICE_PAGERD, IPC_SERVICE_ROOTD,
    IPC_SERVICE_SESSION_RUNTIME, IPC_SERVICE_VFSD,
    LIFECYCLE_DRAIN_BROKER_ABI_VERSION, LIFECYCLE_DRAIN_MAX_EVENTS, LIFECYCLE_EVENT_EXIT,
    LOADER_OP_SPAWN_EXEC, LOADER_REQUEST_ABI_VERSION, LOADER_SPAWN_ARG_BYTES,
    LOADER_SPAWN_FLAG_DEFER_START,
    PRODUCT_MILESTONE_ROOT_CORE_READY, ROOTD_LEASE_STATE_EXITED, ROOTD_LEASE_STATE_FAILED,
    ROOTD_LEASE_STATE_RESTART_PENDING, ROOTD_LEASE_STATE_RUNNING,
    ROOTD_MEMORY_BROKER_ABI_VERSION, ROOTD_TERMINATE_BROKER_ABI_VERSION,
    RustosRootdMemoryBrokerArgs, SYS_RUSTOS_IPC_CALL,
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

static SUPERVISOR_LOADER_REQUEST: RootdIpcCell<LoaderSpawnRequest> =
    RootdIpcCell(UnsafeCell::new(LoaderSpawnRequest::EMPTY));
static SUPERVISOR_LOADER_RESPONSE: RootdIpcCell<LoaderSpawnResponse> =
    RootdIpcCell(UnsafeCell::new(LoaderSpawnResponse::EMPTY));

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
    scheduling_policy::install_policy_table();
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
                3 => debug_line(b"rootd: spawn pagerd\n"),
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
