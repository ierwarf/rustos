//! Post-root bootstrap, service dependency, and exact child-lease supervisor.
//!
//! - **Owner:** `initd` owns the signed startup graph and post-init children;
//!   rootd remains the authority for exact service leases.
//! - **Boundary:** Registry entries, loader replies, rootd lease state, child
//!   exits, and service endpoint publications are untrusted inputs.
//! - **Lifecycle:** Publish init identity, reconcile leases, create children
//!   suspended, activate exact PIDs, admit endpoint ownership, and supervise
//!   restart or terminal cleanup.
//! - **Concurrency:** The supervisor loop serializes graph mutation; only
//!   independent child initialization overlaps before an explicit barrier.
//!   An idle pass sleeps on `child_events::ChildHub` until a child exit or the
//!   nearest deadline (`supervisor_wait`); there is no fixed supervisor tick.
//! - **Failure:** Malformed state, foreign ownership, timeout, or uncertain
//!   cleanup terminates initd after bounded exact-child cleanup.
//! - **Forbidden:** No activation-as-readiness, fabricated dependency,
//!   unbounded wait, foreign PID adoption, or policy fallback in ring0.
//! - **Evidence:** `service-bootstrap-lifecycle`,
//!   `post-init-bootstrap-barrier`, `atomic-process-activation-batch`, and
//!   `post-init-supervisor-recovery`.

mod child_events;
mod child_signals;
mod update_control;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CString;
use std::io::Write;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use runtime_control::{
    DEFAULT_RUNTIME_ENV_REGISTRY_PATH, DEFAULT_STARTUP_REGISTRY_PATH, RuntimeEnvScope,
    StartupEntry, StartupMode, load_runtime_default_env, load_startup_entries,
};
use rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS;
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
    COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH, COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL,
    COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL,
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
    IPC_SERVICE_INITD, IPC_SERVICE_LINUX_SYSCALLD, IPC_SERVICE_LOADERD,
    IPC_SERVICE_ROOTD,
    IPC_SERVICE_VFSD, IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION,
    IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS, LOADER_ACTIVATE_BATCH_MAX_TARGETS,
    LOADER_OP_SPAWN_EXEC, LOADER_REQUEST_ABI_VERSION, LOADER_SPAWN_FLAG_DEFER_START,
    LoaderSpawnRequest, LoaderSpawnResponse, PRODUCT_MILESTONE_INIT_IDENTITY_READY,
    ROOTD_LEASE_STATE_EMPTY, ROOTD_LEASE_STATE_EXITED, ROOTD_LEASE_STATE_RUNNING,
    RustosIpcWaitServiceEndpointArgs, RustosSchedulingContextAuthority,
    SYS_RUSTOS_IPC_CALL_BOUNDED,
    SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT,
    SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT, SYS_RUSTOS_PRODUCT_MILESTONE,
    TASK_WEIGHT_INTERACTIVE_FLAG,
};

mod activation;
mod lease_reconciliation;
mod update_supervisor;
mod supervision_watch;
mod supervision_watch_state;
mod scheduling_context;

use scheduling_context::request_scheduling_context_authority;
mod boot_order;
mod spawn_cohort;
mod bootstrap_barrier;
mod endpoint_admission;

use activation::activate_pending_services;
use boot_order::{init_exec_priority, requires_immediate_activation_after_spawn};
use bootstrap_barrier::{
    RUNTIMED_BOOTSTRAP_SERVICES, bootstrap_endpoint_admissions_complete,
    consumer_requires_bootstrap_barrier, endpoint_admission_may_overlap,
};

const INITD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::INITD;
const SYSCALLD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::SYSCALLD;
const VFSD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::VFSD;
const NETD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::NETD;
const DEVMGRD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::DEVMGRD;
const LOADERD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::LOADERD;
const RUNTIMED_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::RUNTIMED;
const STORAGED_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::STORAGED;
const INPUTD_EXEC_PATH: &str = rustos_component_model::service_catalog::exec::INPUTD;
/// Child exits reach the supervisor through this hub (`child_events`); the
/// loop sleeps on it until an exit or the nearest deadline it owns.
static CHILD_HUB: child_events::ChildHub = child_events::ChildHub::new();
/// First relaunch delay; doubles per recent failure up to `RETRY_BACKOFF_MAX`.
const RETRY_BACKOFF: Duration = Duration::from_millis(50);
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(5);
#[cfg(test)]
const ROOTD_LEASE_RECONCILIATION_INTERVAL: Duration = Duration::from_millis(100);
// timing(park): bound immediate turns while a due deadline cannot make progress.
const SUPERVISOR_WAIT_FLOOR: Duration = Duration::from_millis(2);
const ROOTD_LEASE_RECOVERY_TIMEOUT: Duration =
    Duration::from_millis(IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS);
/// Restart intensity: this many launch failures inside one
/// `INITD_LAUNCH_FAILURE_WINDOW` is a crash loop and fails closed. With the
/// capped exponential backoff a service that dies instantly reaches it only
/// after ~51 s of continuous looping (the former flat 50 ms x 32 took 1.6 s);
/// one that stays up more than a few seconds per incarnation never does.
const INITD_LAUNCH_MAX_FAILURES: u32 = 16;
/// Sliding window over which failures are counted. Failures older than this
/// are forgotten, so sustained health decays both the count and the backoff.
/// Same period rootd uses to forgive its restart budget.
const INITD_LAUNCH_FAILURE_WINDOW: Duration =
    Duration::from_millis(rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS);
const ROOTD_LEASE_REPORT_MAX_ATTEMPTS: u32 = 16;
const DEFAULT_INIT_TASK_WEIGHT_MICROS: u64 = 1_000;
const EARLY_POLICY_TASK_WEIGHT_MICROS: u64 = 4_000;
const DISPLAY_CRITICAL_TASK_WEIGHT_MICROS: u64 = 2_000;
// The signed early-system image contains runtimed, uiserver, their immutable
// registries, and the exact dynamic-loader closure.  Storage-DVM publication
// proves storage-policy liveness, not a prerequisite for this UI core.  Keep
// mutable applications and DVM-volume assets behind storaged readiness, but
// do not make the first visible desktop wait for an unrelated block FLUSH.
// Keep secondary services on the boot path. Guest Instant can be unavailable
// during early bring-up, so time-based deferral can leave storaged deferred
// indefinitely under KVM.
const SECONDARY_SERVICE_DEFER_AFTER_RUNTIMED: Duration = Duration::ZERO;
static LOADER_ENDPOINT_CACHE: AtomicU64 = AtomicU64::new(0);
static LEASE_SNAPSHOT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq)]
struct StartupLaunchEntry {
    package_id: String,
    exec: String,
    runtime_deps: Vec<String>,
    restart: bool,
}

#[derive(Clone, Debug)]
struct RunningService {
    package_id: String,
    exec: String,
    restart: bool,
    /// Exact `(service_id, pid)` endpoint ownership has been observed after
    /// activation. A running child is not dependency authority until true.
    endpoint_ready: bool,
}

#[derive(Clone, Debug)]
struct RetryState {
    next_attempt: Instant,
    /// Failures inside the sliding window as of the last `note_failure`.
    failures: u32,
    /// Instants of the failures still inside `INITD_LAUNCH_FAILURE_WINDOW`
    /// (bounded by `INITD_LAUNCH_MAX_FAILURES`).
    recent: VecDeque<Instant>,
}

/// Delay before relaunch after `failures` recent failures: 50 ms doubling to
/// `RETRY_BACKOFF_MAX`.
fn retry_backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(16);
    RETRY_BACKOFF
        .saturating_mul(1u32 << shift)
        .min(RETRY_BACKOFF_MAX)
}

impl RetryState {
    fn new(now: Instant) -> Self {
        Self {
            next_attempt: now,
            failures: 0,
            recent: VecDeque::new(),
        }
    }

    fn note_spawned(&mut self, now: Instant) {
        // Creation/endpoint publication is not evidence of sustained health.
        // Failures are forgiven only by the passage of the failure window.
        self.next_attempt = now;
    }

    /// Records a failed incarnation and schedules the relaunch. Returns true
    /// when the sliding-window crash-loop limit is reached.
    fn note_failure(&mut self, now: Instant) -> bool {
        while self.recent.front().is_some_and(|&at| {
            now.saturating_duration_since(at) >= INITD_LAUNCH_FAILURE_WINDOW
        }) {
            self.recent.pop_front();
        }
        if self.recent.len() >= INITD_LAUNCH_MAX_FAILURES as usize {
            self.recent.pop_front();
        }
        self.recent.push_back(now);
        self.failures = self.recent.len() as u32;
        self.next_attempt = now + retry_backoff(self.failures);
        self.failures >= INITD_LAUNCH_MAX_FAILURES
    }
}

fn start_supervisor_heartbeat()->Result<(),std::io::Error>{
    // Exact-incarnation slow control. This independent worker does not own
    // service request locks, fd handles or a fast syscall path.
    thread::Builder::new().name("initd-health".into())
        .spawn(||{
            let mut heartbeat=rustos_svc_runtime::heartbeat::Heartbeat::new(
                rustos_user_abi::syscall::IPC_SERVICE_INITD,
            );
            loop {
                let now=rustos_svc_runtime::syscall::monotonic_nanos();
                let _=heartbeat.poll(now);
                // timing(heartbeat): rootd health pulse cadence well inside 2s HEARTBEAT_INTERVAL_MS.
                thread::sleep(Duration::from_millis(1_000));
            }
        }).map(|_|())
}

/// Clip a child operation to its parent's absolute deadline without rounding up.
fn startup_timeout_ms(deadline: Option<Instant>, cap_ms: u64, now: Instant) -> Result<u64, i32> {
    let remaining = deadline.map(|end| end.saturating_duration_since(now).as_millis())
        .unwrap_or(u128::from(cap_ms));
    let timeout = remaining.min(u128::from(cap_ms)) as u64;
    if timeout == 0 { Err(libc::ETIMEDOUT) } else { Ok(timeout) }
}

fn startup_unadmitted<'a>(entries: &'a [StartupLaunchEntry], admitted: &BTreeSet<String>) -> Option<&'a StartupLaunchEntry> {
    entries.iter().find(|entry| !admitted.contains(&entry.package_id))
}

fn main() {
    rustos_svc_runtime::kcov::init_tag("initd");
    // Functional ceiling is distinct from the 10-second product SLO.
    let startup_deadline = Instant::now() + Duration::from_secs(120);
    boot_line("initd: main enter");
    if let Err(errno) = publish_init_identity() {
        boot_line(format!("initd: identity publication failed errno={errno}").as_str());
        std::process::exit(1);
    }
    boot_line("initd: identity endpoint registered");
    if let Err(error) = CHILD_HUB.spawn_reaper() {
        boot_line(format!("initd: reaper worker failed error={error}").as_str());
        std::process::exit(1);
    }
    if let Err(error)=start_supervisor_heartbeat() {
        boot_line(format!("initd: heartbeat worker failed error={error}").as_str());
        std::process::exit(1);
    }
    // Debugcon bytes from multiple CPUs may interleave. The kernel-stamped
    // milestone is the durable acceptance witness for this authority boundary.
    // SAFETY: the milestone ABI accepts only three scalar values and returns
    // no borrowed memory or authority; the fixed identity is already live.
    let _ = unsafe {
        libc::syscall(
            SYS_RUSTOS_PRODUCT_MILESTONE as libc::c_long,
            PRODUCT_MILESTONE_INIT_IDENTITY_READY,
            0_u64,
            0_u64,
        )
    };
    let mut initially_admitted = BTreeSet::<String>::new();
    let load_started = Instant::now();
    boot_line("initd: load entries begin");
    let startup_entries = load_init_entries();
    let init_env = load_init_env();
    boot_line(
        format!(
            "initd: load entries done count={} env={} elapsed_ms={}",
            startup_entries.len(),
            init_env.len(),
            load_started.elapsed().as_millis()
        )
        .as_str(),
    );
    observability_client::info!("initd", service, "init services={}", startup_entries.len());
    boot_line("initd: supervisor loop enter");

    let mut running = BTreeMap::<i32, RunningService>::new();
    let mut launched_once_packages = BTreeSet::new();
    let mut retry_state = BTreeMap::<String, RetryState>::new();
    if let Err(errno) = supervision_watch::start() {
        boot_line(&format!("initd: supervisor subscription unavailable errno={errno}; audit fallback"));
    }
    let mut rootd_lease_recovery = lease_reconciliation::RootdLeaseReconciler::default();
    let mut update_recovery = update_supervisor::UpdateReconciler::default();
    let mut defer_secondary_services_until = None::<Instant>;
    let mut next_rootd_lease_reconciliation = Instant::now();
    let mut initial_lease_reconciliation = true;
    let mut startup_complete = false;
    let mut spawned_packages = BTreeSet::new();
    let mut ready_packages = BTreeSet::new();
    let mut pending_activations = Vec::<i32>::with_capacity(LOADER_ACTIVATE_BATCH_MAX_TARGETS);

    loop {
        // The exit epoch is read before the exits are taken: an exit published
        // after this point changes the epoch, so the wait at the bottom of the
        // pass returns at once instead of missing it.
        let (exit_epoch, exits) = CHILD_HUB.begin_pass();
        let mut packages_changed = reap_children(exits, &mut running, &mut retry_state);
        if !startup_complete {
            match startup_unadmitted(&startup_entries, &initially_admitted) {
                None => {
                    startup_complete = true;
                    boot_line("initd: startup admission complete");
                }
                Some(entry) if Instant::now() >= startup_deadline => {
                    let pids = running.keys().copied().collect::<Vec<_>>();
                    fail_closed_after_children_cleanup(&pids, &format!("initd: fatal startup timeout v=1 phase=admission exec={} package={} errno={}", entry.exec, entry.package_id, libc::ETIMEDOUT));
                }
                Some(_) => {}
            }
        }
        let parent_deadline = (!startup_complete).then_some(startup_deadline);
        let watch_changed = supervision_watch::take_change();
        let now = Instant::now();
        update_recovery.drive(now, watch_changed, parent_deadline);

        if watch_changed || now >= next_rootd_lease_reconciliation {
            if initial_lease_reconciliation {
                boot_line("initd: initial lease reconciliation begin");
            }
            packages_changed |= rootd_lease_recovery.reconcile(
                &startup_entries,
                &mut running,
                &mut launched_once_packages,
                &mut retry_state,
                now, parent_deadline, &mut initially_admitted,
            );
            if initial_lease_reconciliation {
                boot_line(&format!(
                    "initd: foundation endpoints syscalld={} vfsd={} loaderd={}",
                    service_ready_status(IPC_SERVICE_LINUX_SYSCALLD),
                    service_ready_status(IPC_SERVICE_VFSD),
                    service_ready_status(IPC_SERVICE_LOADERD),
                ));
                boot_line("initd: initial lease reconciliation done");
                initial_lease_reconciliation = false;
            }
            let now = Instant::now();
            next_rootd_lease_reconciliation = rootd_lease_recovery.next_retry(now)
                .unwrap_or(now + supervision_watch::AUDIT_INTERVAL);
        }

        // Spawn, withdrawal and endpoint admission update these sets in the
        // launch pass below. Only reaping or lease adoption/removal can change
        // them between passes; an idle turn needs no String/tree rebuild.
        if packages_changed {
            refresh_package_sets(&running, &mut spawned_packages, &mut ready_packages);
        }
        let now = Instant::now();
        let mut launched_this_round = false;
        let mut entries = startup_entries.iter().peekable();
        while let Some(entry) = entries.next() {
            if !runtime_deps_satisfied(
                &entry.runtime_deps,
                &ready_packages,
                &launched_once_packages,
            ) {
                continue;
            }
            if consumer_requires_bootstrap_barrier(entry.exec.as_str()) {
                if !bootstrap_endpoint_admissions_complete(&running)
                    && !pending_activations.is_empty()
                {
                    activate_pending_services(
                        &mut pending_activations,
                        &mut running,
                        &mut ready_packages,
                        &mut launched_once_packages,
                        &mut defer_secondary_services_until,
                        parent_deadline,
                        &mut initially_admitted,
                    );
                }
                settle_bootstrap_endpoint_barrier(
                    &mut running,
                    &mut ready_packages,
                    &mut launched_once_packages,
                    parent_deadline,
                    &mut initially_admitted,
                );
            }
            // Both candidates must pass the same gates against the same
            // admitted dependency snapshot. Never speculate past a consumer.
            let eligible = |candidate: &StartupLaunchEntry| {
                let exec = candidate.exec.as_str();
                let blocked = rootd_service_id_for_exec(exec).is_some_and(|id| {
                    // Neither an untrusted rollback nor an older PID awaiting
                    // adoption may be replaced by a fresh auto-launch.
                    update_recovery.blocks_auto_launch(id) || rootd_lease_recovery.recovering(id)
                });
                !blocked
                    && !spawned_packages.contains(&candidate.package_id)
                    && (candidate.restart
                        || !launched_once_packages.contains(&candidate.package_id))
                    && !retry_state
                        .get(exec)
                        .is_some_and(|state| now < state.next_attempt)
                    && !secondary_service_deferred(exec, now, defer_secondary_services_until)
                    && runtime_deps_satisfied(
                        &candidate.runtime_deps,
                        &ready_packages,
                        &launched_once_packages,
                    )
                    && launch_gate_satisfied(exec, &running)
            };
            if !eligible(entry) {
                continue;
            }
            let partner = entries.next_if(|next| {
                parent_deadline.is_some()
                    && spawn_cohort::independent(entry, next)
                    && !retry_state.contains_key(&entry.exec)
                    && !retry_state.contains_key(&next.exec)
                    && eligible(next)
            });
            let cohort_size = 1 + usize::from(partner.is_some());
            if pending_activations.len() + cohort_size > LOADER_ACTIVATE_BATCH_MAX_TARGETS {
                activate_pending_services(
                    &mut pending_activations,
                    &mut running,
                    &mut ready_packages,
                    &mut launched_once_packages,
                    &mut defer_secondary_services_until,
                    parent_deadline,
                    &mut initially_admitted,
                );
            }
            let entry_deadline = parent_deadline;
            let cohort = spawn_cohort::launch(entry, partner, &init_env, entry_deadline);
            // Take custody of every suspended child before any fallible lease
            // report. Failure on the first must also withdraw its sibling.
            pending_activations.extend(
                cohort
                    .iter()
                    .filter_map(|(_, result)| result.as_ref().ok().copied()),
            );
            for (entry, result) in cohort {
                let pid = match result {
                    Ok(pid) => pid,
                    Err(err) => {
                        if entry_deadline.is_some_and(|end| Instant::now() >= end) {
                            let mut pids = running.keys().copied().collect::<BTreeSet<_>>();
                            pids.extend(pending_activations.iter().copied());
                            fail_closed_after_children_cleanup(
                                &Vec::from_iter(pids),
                                &format!(
                                    "initd: fatal startup timeout v=1 phase=spawn exec={} errno={}",
                                    entry.exec,
                                    libc::ETIMEDOUT
                                ),
                            );
                        }
                        observability_client::error!(
                            "initd",
                            service,
                            "launch {} failed: errno={err}",
                            entry.exec
                        );
                        record_launch_failure(&mut retry_state, entry.exec.as_str(), "spawn", err);
                        continue;
                    }
                };
                running.insert(
                    pid,
                    RunningService {
                        package_id: entry.package_id.clone(),
                        exec: entry.exec.clone(),
                        restart: entry.restart,
                        endpoint_ready: false,
                    },
                );
                CHILD_HUB.note_spawn();
                spawned_packages.insert(entry.package_id.clone());
                if let Some(retry) = retry_state.get_mut(entry.exec.as_str()) {
                    retry.note_spawned(Instant::now());
                }
                if let Err(err) =
                    report_rootd_service_lease(entry.exec.as_str(), pid, entry_deadline)
                {
                    if entry_deadline.is_none() && lease_reconciliation::is_slow_peer_errno(err) {
                        // rootd is slow, not gone. initd stays up; this
                        // unreported child is withdrawn (it holds no
                        // authority without a lease) and relaunched after
                        // a backoff that does not spend the crash budget.
                        boot_line(&format!(
                                "initd: rootd lease report timed out exec={} pid={pid} errno={err} degraded=1 action=withdraw-and-retry",
                                entry.exec
                            ));
                        withdraw_unreported_child(
                            pid,
                            entry.exec.as_str(),
                            &mut running,
                            &mut retry_state,
                            &mut pending_activations,
                            &mut spawned_packages,
                        );
                        continue;
                    }
                    if entry_deadline.is_some() {
                        fail_closed_after_children_cleanup(&pending_activations, &format!("initd: fatal startup failure v=1 phase=lease-report exec={} pid={pid} errno={err}", entry.exec));
                    }
                    fail_closed_after_children_cleanup(
                        &pending_activations,
                        &format!(
                            "initd: fatal rootd lease report failed exec={} pid={pid} errno={err}",
                            entry.exec
                        ),
                    );
                }
                boot_line(&format!(
                    "initd: rootd lease report ok exec={} pid={pid}",
                    entry.exec
                ));
                if requires_immediate_activation_after_spawn(entry.exec.as_str()) {
                    // Runtimed owns the immutable early-image UI path and
                    // is independent of storaged. Publish it immediately
                    // so uiserver preparation overlaps the following
                    // DVM-storage child preparation instead of waiting in
                    // the same atomic activation cohort. Dependency-bound
                    // cohorts still use the normal batch below.
                    activate_pending_services(
                        &mut pending_activations,
                        &mut running,
                        &mut ready_packages,
                        &mut launched_once_packages,
                        &mut defer_secondary_services_until,
                        parent_deadline,
                        &mut initially_admitted,
                    );
                }
                launched_this_round = true;
            }
        }

        activate_pending_services(
            &mut pending_activations,
            &mut running,
            &mut ready_packages,
            &mut launched_once_packages,
            &mut defer_secondary_services_until,
            parent_deadline, &mut initially_admitted,
        );
        if launched_this_round {
            // timing(progress): a launch changed the graph, so the next pass has
            // real work; yield once so the new child can run before it.
            thread::yield_now();
            continue;
        }
        CHILD_HUB.wait_for_exit(exit_epoch, supervisor_wait(
            Instant::now(),
            (!startup_complete).then_some(startup_deadline),
            next_rootd_lease_reconciliation,
            update_recovery.next_due(),
            defer_secondary_services_until,
            retry_state.values().map(|state| state.next_attempt),
        ));
    }
}

// ZERO_TRUST_IDENTITY_ONLY_ENDPOINT: this publication has no receive or call
// surface. Its only consumer is the kernel's exact live-owner validator.
/// Publish a request-less service endpoint solely as a restart-sensitive
/// identity object. Privileged brokers validate its kernel-owned publication;
/// no caller is granted a request path to this endpoint.
fn publish_init_identity() -> Result<u64, i32> {
    // SAFETY: The endpoint-create syscall takes no user pointers; its signed
    // return is validated before it becomes publication authority.
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(size_of::<CommercialMaxProtocolRequest>() as u64, 0);
    let endpoint = libc_syscall_status(endpoint);
    if endpoint <= 0 {
        return Err(if endpoint < 0 {
            (-endpoint) as i32
        } else {
            libc::EIO
        });
    }
    // SAFETY: Both arguments are validated scalar ABI values and `endpoint`
    // names the live object returned above.
    let registered = unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT as libc::c_long,
            IPC_SERVICE_INITD,
            endpoint as u64,
        ) as i64
    };
    let registered = libc_syscall_status(registered);
    if registered < 0 {
        return Err((-registered) as i32);
    }
    Ok(endpoint as u64)
}

fn secondary_service_deferred(exec: &str, now: Instant, deadline: Option<Instant>) -> bool {
    if SECONDARY_SERVICE_DEFER_AFTER_RUNTIMED.is_zero() {
        return false;
    }
    match exec {
        STORAGED_EXEC_PATH => deadline.is_none_or(|defer_until| now < defer_until),
        _ => false,
    }
}

fn load_init_entries() -> Vec<StartupLaunchEntry> {
    let entries = match load_startup_entries(DEFAULT_STARTUP_REGISTRY_PATH) {
        Ok(entries) => entries,
        Err(err) => fail_closed(&format!(
            "initd: fatal startup failure v=1 phase=registry path={} errno={}",
            DEFAULT_STARTUP_REGISTRY_PATH, err.raw_os_error().unwrap_or(libc::EIO)
        ))
    };

    let mut launch_entries = entries
        .into_iter()
        .filter(|entry| entry.mode == StartupMode::Init)
        .filter(|entry| entry.exec != INITD_EXEC_PATH)
        .map(startup_launch_entry)
        .collect::<Vec<_>>();
    launch_entries.sort_by(|lhs, rhs| {
        rhs.restart
            .cmp(&lhs.restart)
            .then_with(|| {
                init_exec_priority(lhs.exec.as_str()).cmp(&init_exec_priority(rhs.exec.as_str()))
            })
            .then_with(|| lhs.exec.cmp(&rhs.exec))
    });
    boot_line(
        format!(
            "initd: launch order={}",
            launch_entries
                .iter()
                .map(|entry| entry.exec.as_str())
                .collect::<Vec<_>>()
                .join(",")
        )
        .as_str(),
    );
    launch_entries
}

fn startup_launch_entry(entry: StartupEntry) -> StartupLaunchEntry {
    StartupLaunchEntry {
        package_id: entry.package_id,
        restart: entry.exec.starts_with("services/"),
        exec: entry.exec,
        runtime_deps: entry.runtime_deps,
    }
}

fn load_init_env() -> Vec<CString> {
    match load_runtime_default_env(DEFAULT_RUNTIME_ENV_REGISTRY_PATH, RuntimeEnvScope::Init) {
        Ok(values) => values,
        Err(err) => {
            observability_client::warn!(
                "initd",
                service,
                "runtime env unavailable path={} kind={:?} errno={:?}",
                DEFAULT_RUNTIME_ENV_REGISTRY_PATH,
                err.kind(),
                err.raw_os_error()
            );
            Vec::new()
        }
    }
    .into_iter()
    .filter_map(|value| CString::new(value).ok())
    .collect()
}

fn settle_bootstrap_endpoint_barrier(
    running: &mut BTreeMap<i32, RunningService>,
    ready_packages: &mut BTreeSet<String>,
    launched_once_packages: &mut BTreeSet<String>,
    startup_deadline: Option<Instant>,
    initially_admitted: &mut BTreeSet<String>,
) {
    let pending = running
        .iter()
        .filter(|(_, service)| {
            endpoint_admission_may_overlap(service.exec.as_str()) && !service.endpoint_ready
        })
        .map(|(pid, _)| *pid)
        .collect::<Vec<_>>();
    for pid in pending {
        admit_running_service_endpoint(running, ready_packages, launched_once_packages, pid, startup_deadline, initially_admitted);
    }
}

fn admit_running_service_endpoint(
    running: &mut BTreeMap<i32, RunningService>,
    ready_packages: &mut BTreeSet<String>,
    launched_once_packages: &mut BTreeSet<String>,
    pid: i32,
    startup_deadline: Option<Instant>,
    initially_admitted: &mut BTreeSet<String>,
) {
    let (exec, package_id, restart) = running
        .get(&pid)
        .map(|service| {
            (
                service.exec.clone(),
                service.package_id.clone(),
                service.restart,
            )
        })
        .unwrap_or_else(|| fail_closed(&format!("initd: endpoint barrier lost pid={pid}")));
    let deadline = startup_deadline;
    if let Err(failure) = wait_reported_service_endpoint(exec.as_str(), pid, deadline) {
        fail_closed_after_child_cleanup(
            pid,
            &format!(
                "initd: fatal service endpoint not ready exec={exec} pid={pid} errno={} cause={} waited_ms={} slices={}",
                failure.errno,
                failure.cause.label(),
                failure.waited_ms,
                failure.slices
            ),
        );
    }
    let service = running
        .get_mut(&pid)
        .unwrap_or_else(|| fail_closed(&format!("initd: endpoint admission lost pid={pid}")));
    service.endpoint_ready = true;
    initially_admitted.insert(package_id.clone());
    ready_packages.insert(package_id.clone());
    if !restart {
        launched_once_packages.insert(package_id);
    }
    boot_line(&format!(
        "initd: service endpoint ready exec={exec} pid={pid}"
    ));
}

fn launch_gate_satisfied(exec: &str, running: &BTreeMap<i32, RunningService>) -> bool {
    match exec {
        SYSCALLD_EXEC_PATH | VFSD_EXEC_PATH => true,
        LOADERD_EXEC_PATH => {
            service_ready(IPC_SERVICE_LINUX_SYSCALLD) && service_ready(IPC_SERVICE_VFSD)
        }
        RUNTIMED_EXEC_PATH => {
            foundation_policy_services_ready() && runtimed_bootstrap_services_ready(running)
        }
        STORAGED_EXEC_PATH => {
            foundation_policy_services_ready() && runtimed_bootstrap_services_ready(running)
        }
        _ => foundation_policy_services_ready(),
    }
}

fn runtimed_bootstrap_services_ready(running: &BTreeMap<i32, RunningService>) -> bool {
    bootstrap_endpoint_admissions_complete(running)
        && RUNTIMED_BOOTSTRAP_SERVICES.into_iter().all(service_ready)
}

fn foundation_policy_services_ready() -> bool {
    [
        IPC_SERVICE_LINUX_SYSCALLD,
        IPC_SERVICE_VFSD,
        IPC_SERVICE_LOADERD,
    ]
    .into_iter()
    .all(service_ready)
}

fn service_ready_status(service_id: u64) -> i64 {
    // SAFETY: The lookup ABI accepts one scalar service identity and returns
    // a signed endpoint/status value without dereferencing user memory.
    libc_syscall_status(unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT as libc::c_long,
            service_id,
        ) as i64
    })
}

fn service_ready(service_id: u64) -> bool {
    let status = service_ready_status(service_id);
    match classify_service_ready_status(status) {
        Ok(endpoint) => endpoint.is_some(),
        Err(errno) => fail_closed(&format!(
            "initd: fatal service readiness contract failure service_id={service_id} status={status} errno={errno}"
        )),
    }
}

fn classify_service_ready_status(status: i64) -> Result<Option<u64>, i32> {
    if status > 0 {
        return Ok(Some(status as u64));
    }
    if status == -(libc::ENOSYS as i64) {
        return Ok(None);
    }
    if status < 0 {
        return Err(i32::try_from(-status).unwrap_or(libc::EOVERFLOW));
    }
    Err(libc::EPROTO)
}

fn report_rootd_service_lease(exec_path: &str, pid: i32, deadline: Option<Instant>) -> Result<(), i32> {
    let Some(service_id) = rootd_service_id_for_exec(exec_path) else {
        return Ok(());
    };
    if pid <= 0 {
        observability_client::error!(
            "initd",
            service,
            "rootd lease report skipped exec={} invalid_pid={pid}",
            exec_path
        );
        return Err(libc::EINVAL);
    }
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        if attempt == 1 {
            boot_line(&format!(
                "initd: rootd lease report begin exec={} pid={pid} service_id={service_id}",
                exec_path
            ));
        }
        match report_rootd_service_lease_inner(service_id, exec_path, pid as u64, startup_timeout_ms(deadline, IPC_BOOT_CONTROL_HARD_LIMIT_MS, Instant::now())?) {
            Ok(()) => {
                boot_line(&format!(
                    "initd: rootd lease report success exec={} pid={pid} attempt={attempt}",
                    exec_path
                ));
                return Ok(());
            }
            Err(errno) if attempt < ROOTD_LEASE_REPORT_MAX_ATTEMPTS => {
                observability_client::warn!(
                    "initd",
                    service,
                    "rootd lease report retry exec={} pid={pid} errno={errno} attempt={attempt}",
                    exec_path
                );
                // timing(backoff): immediate retry of a lease report whose call
                // already spent its own bounded deadline; attempts are capped by
                // ROOTD_LEASE_REPORT_MAX_ATTEMPTS.
                thread::yield_now();
            }
            Err(errno) => {
                observability_client::error!(
                    "initd",
                    service,
                    "rootd lease report failed exec={} pid={pid} errno={errno} attempts={attempt}",
                    exec_path
                );
                return Err(errno);
            }
        }
    }
}

/// Wait for `(service, pid)` to publish its endpoint within the typed
/// admission budget. Each kernel wait is one bounded slice; a slice that times
/// out is logged and the wait continues until `EndpointAdmission` reaches a
/// terminal verdict. The caller stays fail-closed on `Err`.
fn wait_reported_service_endpoint(
    exec_path: &str,
    pid: i32,
    deadline: Option<Instant>,
) -> Result<(), endpoint_admission::Failure> {
    use endpoint_admission::{EndpointAdmission, Step};
    let started = Instant::now();
    let budget_ms = deadline.map(|end| u64::try_from(end.saturating_duration_since(started).as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(endpoint_admission::ENDPOINT_ADMISSION_BUDGET_MS)
        .min(endpoint_admission::ENDPOINT_ADMISSION_BUDGET_MS);
    let mut admission = EndpointAdmission::clipped(budget_ms);
    let mut step = admission.start();
    loop {
        let (timeout_ms, pause_ms) = match step {
            Step::Ready => return Ok(()),
            Step::Failed(failure) => return Err(failure),
            Step::Wait {
                timeout_ms,
                pause_ms,
            } => (timeout_ms, pause_ms),
        };
        if pause_ms != 0 {
            // timing(backoff): the kernel wait returned early without a verdict
            // (EARLY_RETURN_PAUSE_MS); pause before re-arming it.
            std::thread::sleep(Duration::from_millis(pause_ms));
        }
        // Account for pauses and scheduling delay before every syscall.
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let remaining = budget_ms.saturating_sub(elapsed);
        let result = if remaining == 0 { Err(libc::ETIMEDOUT) } else {
            wait_reported_service_endpoint_with_timeout(exec_path, pid, timeout_ms.min(remaining))
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Err(errno) = result {
            if errno == libc::ETIMEDOUT {
                boot_line(&format!(
                    "initd: endpoint wait pending exec={exec_path} pid={pid} slice={} waited_ms={elapsed_ms}",
                    admission.slices()
                ));
            }
        }
        step = admission.on_slice(result, elapsed_ms);
    }
}

fn wait_reported_service_endpoint_with_timeout(
    exec_path: &str,
    pid: i32,
    timeout_ms: u64,
) -> Result<(), i32> {
    let Some(args) = endpoint_wait_args(exec_path, pid, timeout_ms)? else {
        return Ok(());
    };
    // SAFETY: `args` is a fully initialized ABI record that remains live for
    // the bounded syscall, which only reads this exact-sized record.
    let status = unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT as libc::c_long,
            (&args as *const RustosIpcWaitServiceEndpointArgs) as u64,
        ) as i64
    };
    let status = libc_syscall_status(status);
    if status < 0 {
        return Err((-status) as i32);
    }
    boot_line(&format!(
        "initd: endpoint ready event exec={exec_path} service_id={} pid={pid}",
        args.service_id
    ));
    Ok(())
}

fn endpoint_wait_args(
    exec_path: &str,
    pid: i32,
    timeout_ms: u64,
) -> Result<Option<RustosIpcWaitServiceEndpointArgs>, i32> {
    let Some(service_id) = rootd_service_id_for_exec(exec_path) else {
        return Ok(None);
    };
    if timeout_ms > IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS {
        return Err(libc::EINVAL);
    }
    Ok(Some(RustosIpcWaitServiceEndpointArgs {
        abi_version: IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION,
        service_id,
        expected_pid: u64::try_from(pid).map_err(|_| libc::EINVAL)?,
        timeout_ms,
        ..RustosIpcWaitServiceEndpointArgs::default()
    }))
}

fn rootd_post_init_lease_batch(
    service_ids: &[u64],
    timeout_ms: u64,
) -> Result<rustos_component_model::lease_snapshot::batch::Reply, i32> {
    use rustos_component_model::lease_snapshot::batch;
    // Refuse rollover: a reused challenge could admit an older reply.
    let challenge = LEASE_SNAPSHOT_REQUEST_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| libc::EOVERFLOW)?;
    let mut frame = [0; batch::MAX_QUERY_BYTES];
    let len = batch::encode_query(&mut frame, challenge, service_ids)
        .map_err(|_| libc::EINVAL)?;
    let response = call_rootd_supervisor_with_payload(
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH,
        0, 0, timeout_ms, &frame[..len],
    )?;
    if response.value0 != 0 || response.value1 != 0 {
        return Err(libc::EINVAL);
    }
    batch::decode_reply(&response.payload[..response.payload_len as usize], challenge, service_ids)
        .map_err(|_| libc::EPROTO)
}

fn reclaim_rootd_post_init_lease(service_id: u64, pid: u64, deadline: Option<Instant>) -> Result<(), i32> {
    if service_id == 0 || pid == 0 {
        return Err(libc::EINVAL);
    }
    let challenge = LEASE_SNAPSHOT_REQUEST_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| libc::EOVERFLOW)?;
    let ticket = rustos_component_model::lease_reclaim::Reclaim {
        service: service_id,
        pid,
        challenge,
    };
    let frame = rustos_component_model::lease_reclaim::encode_request(ticket)
        .map_err(|_| libc::EINVAL)?;
    let response = call_rootd_supervisor_with_payload(
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL,
        0,
        0,
        startup_timeout_ms(deadline, IPC_BOOT_CONTROL_HARD_LIMIT_MS, Instant::now())?,
        &frame,
    )?;
    if response.value0 != 0 || response.value1 != 0 {
        return Err(libc::EINVAL);
    }
    rustos_component_model::lease_reclaim::decode_ack(
        &response.payload[..response.payload_len as usize],
        ticket,
    ).map_err(|_| libc::EINVAL)
}

fn call_rootd_supervisor_with_payload(
    op: u16,
    arg0: u64,
    arg1: u64,
    timeout_ms: u64,
    payload: &[u8],
) -> Result<CommercialMaxProtocolResponse, i32> {
    let endpoint = lookup_service_endpoint(IPC_SERVICE_ROOTD)?;
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
    request.header.op = op;
    request.header.subject_pid = u64::from(std::process::id());
    request.header.subject_tid = current_tid();
    request.arg0 = arg0;
    request.arg1 = arg1;
    if payload.len() > request.payload.len() {
        return Err(libc::EINVAL);
    }
    request.payload_len = payload.len() as u32;
    request.payload[..payload.len()].copy_from_slice(payload);
    let mut response = CommercialMaxProtocolResponse::default();
    // SAFETY: Request and response are initialized, exact-sized ABI records
    // and remain exclusively live for the duration of the bounded call.
    let call = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            SYS_RUSTOS_IPC_CALL_BOUNDED,
            endpoint as u64,
            (&request as *const CommercialMaxProtocolRequest) as u64,
            size_of::<CommercialMaxProtocolRequest>() as u64,
            (&mut response as *mut CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
            timeout_ms,
        )
    };
    if call < 0 {
        return Err((-call) as i32);
    }
    if call as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&request)
        || response.descriptor_count != 0
    {
        return Err(libc::EINVAL);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    Ok(response)
}

/// Map only the declarative children supervised by this initd. A hardcoded
/// pathname switch was the last duplicate of rootd's post-init roster.
fn rootd_service_id_for_exec(exec_path: &str) -> Option<u64> {
    rustos_component_model::service_catalog::initd_owned_id_for_exec(exec_path)
}

fn rootd_exec_for_service_id(service_id: u64) -> Option<&'static str> {
    rustos_component_model::service_catalog::initd_owned_exec_for_id(service_id)
}

fn report_rootd_service_lease_inner(service_id: u64, exec_path: &str, pid: u64, timeout_ms: u64) -> Result<(), i32> {
    let endpoint = lookup_service_endpoint(IPC_SERVICE_ROOTD)?;
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
    request.header.op = COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL;
    request.header.subject_pid = u64::from(std::process::id());
    request.header.subject_tid = current_tid();
    // Canonical generated IDL (schema 522); the scalar arg/path form is
    // refused by rootd.
    let report = rustos_component_model::lease_report::encode(service_id, pid, exec_path)
        .map_err(|_| libc::EINVAL)?;
    if report.len() > request.payload.len() {
        return Err(libc::EINVAL);
    }
    request.payload_len = report.len() as u32;
    request.payload[..report.len()].copy_from_slice(&report);
    let mut response = CommercialMaxProtocolResponse::default();
    // SAFETY: Request and response are initialized, exact-sized ABI records
    // and remain exclusively live for the duration of the bounded call.
    let call = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            SYS_RUSTOS_IPC_CALL_BOUNDED,
            endpoint as u64,
            (&request as *const CommercialMaxProtocolRequest) as u64,
            size_of::<CommercialMaxProtocolRequest>() as u64,
            (&mut response as *mut CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
            timeout_ms,
        )
    };
    if call < 0 {
        return Err((-call) as i32);
    }
    if call as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&request)
        || response.descriptor_count != 0
        || response.payload_len != 0
        || response.value0 != service_id
        || response.value1 != pid
    {
        return Err(libc::EINVAL);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    Ok(())
}

fn lookup_service_endpoint(service_id: u64) -> Result<u64, i32> {
    // SAFETY: The lookup ABI takes one scalar service identity and returns a
    // signed value that is checked before conversion to an endpoint handle.
    let endpoint = unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT as libc::c_long,
            service_id,
        ) as i64
    };
    let endpoint = libc_syscall_status(endpoint);
    if endpoint < 0 {
        Err((-endpoint) as i32)
    } else if endpoint == 0 {
        Err(libc::ENOENT)
    } else {
        Ok(endpoint as u64)
    }
}

fn current_tid() -> u64 {
    // SAFETY: gettid takes no pointers and returns the calling thread identity.
    unsafe { libc::syscall(libc::SYS_gettid as libc::c_long) as u64 }
}

fn runtime_deps_satisfied(
    deps: &[String],
    running_packages: &BTreeSet<String>,
    launched_once_packages: &BTreeSet<String>,
) -> bool {
    deps.iter()
        .all(|dep| running_packages.contains(dep) || launched_once_packages.contains(dep))
}

fn refresh_package_sets(
    running: &BTreeMap<i32, RunningService>,
    spawned: &mut BTreeSet<String>,
    ready: &mut BTreeSet<String>,
) {
    spawned.clear();
    ready.clear();
    for service in running.values() {
        spawned.insert(service.package_id.clone());
        if service.endpoint_ready {
            ready.insert(service.package_id.clone());
        }
    }
}

fn reap_children(
    exits: Vec<(i32, i32)>,
    running: &mut BTreeMap<i32, RunningService>,
    retry_state: &mut BTreeMap<String, RetryState>,
) -> bool {
    let mut changed = false;
    for (pid, status) in exits {
        if let Some(service) = running.remove(&pid) {
            changed = true;
            observability_client::warn!(
                "initd",
                service,
                "service exited package={} exec={} pid={} status={}",
                service.package_id,
                service.exec,
                pid,
                status
            );
            if service.restart {
                record_launch_failure(retry_state, service.exec.as_str(), "exit", status);
            }
        }
    }
    changed
}

/// How long an idle supervisor pass may park: until the soonest deadline it
/// owns. Child exits end the park early through `CHILD_HUB`; every other input
/// of a pass (the launch graph, endpoint admission, activation) is advanced
/// inside the pass itself, so only time can make an idle pass productive.
fn supervisor_wait(
    now: Instant,
    startup_deadline: Option<Instant>,
    next_lease_reconciliation: Instant,
    next_update_poll: Option<Instant>,
    defer_secondary_until: Option<Instant>,
    retry_at: impl Iterator<Item = Instant>,
) -> Duration {
    startup_deadline
        .into_iter()
        .chain([next_lease_reconciliation])
        .chain(next_update_poll)
        // An old defer or retry can remain in the table after its pass (e.g.
        // a dependency is not ready). An expired owner deadline, in contrast,
        // may have elapsed during this pass and needs the next bounded turn.
        .chain(defer_secondary_until.filter(|due| *due > now))
        .chain(retry_at.filter(|due| *due > now))
        .map(|due| due.saturating_duration_since(now))
        .min()
        .unwrap_or(supervision_watch::AUDIT_INTERVAL)
        .max(SUPERVISOR_WAIT_FLOOR)
}

fn record_launch_failure(
    retry_state: &mut BTreeMap<String, RetryState>,
    exec_path: &str,
    reason: &str,
    status: i32,
) {
    let state = retry_state
        .entry(exec_path.to_string())
        .or_insert_with(|| RetryState::new(Instant::now()));
    if state.note_failure(Instant::now()) {
        fail_closed(&format!(
            "initd: fatal launch failure exec={exec_path} reason={reason} status={status} failures={}",
            state.failures
        ));
    }
    observability_client::warn!(
        "initd",
        service,
        "launch retry scheduled exec={} reason={} status={} failures={} max={}",
        exec_path,
        reason,
        status,
        state.failures,
        INITD_LAUNCH_MAX_FAILURES
    );
}

/// Withdraws a child whose lease could not be reported because rootd was slow.
/// The child is killed (exact pid) and forgotten; the relaunch is deferred by
/// the ordinary retry backoff WITHOUT charging the crash-loop budget, because
/// nothing about the service itself failed. A kill that is refused for any
/// reason other than "already gone" is still fatal: an untracked live child
/// would be worse than exiting.
fn withdraw_unreported_child(
    pid: i32,
    exec: &str,
    running: &mut BTreeMap<i32, RunningService>,
    retry_state: &mut BTreeMap<String, RetryState>,
    pending_activations: &mut Vec<i32>,
    spawned_packages: &mut BTreeSet<String>,
) {
    if let Err(errno) = cleanup_spawned_service(pid, terminate_spawned_service) {
        fail_closed(&format!(
            "initd: fatal withdraw of unreported child failed exec={exec} pid={pid} errno={errno}"
        ));
    }
    if let Some(service) = running.remove(&pid) {
        spawned_packages.remove(&service.package_id);
    }
    pending_activations.retain(|&pending| pending != pid);
    defer_launch_without_charge(retry_state, exec, Instant::now());
}

/// Pushes the next launch attempt out by the retry backoff; `failures` is left
/// untouched so a slow supervisor peer can never exhaust a service's budget.
fn defer_launch_without_charge(
    retry_state: &mut BTreeMap<String, RetryState>,
    exec: &str,
    now: Instant,
) {
    let state = retry_state
        .entry(exec.to_string())
        .or_insert_with(|| RetryState::new(now));
    state.next_attempt = now + RETRY_BACKOFF;
}

fn fail_closed(message: &str) -> ! {
    boot_line(message);
    observability_client::error!("initd", service, "{message}");
    std::process::exit(111);
}

fn cleanup_spawned_service(
    pid: i32,
    terminate: impl FnOnce(i32) -> Result<(), i32>,
) -> Result<(), i32> {
    if pid <= 0 {
        return Err(libc::EINVAL);
    }
    match terminate(pid) {
        Ok(()) | Err(libc::ESRCH) => Ok(()),
        Err(errno) => Err(errno),
    }
}

fn terminate_spawned_service(pid: i32) -> Result<(), i32> {
    if pid <= 0 {
        return Err(libc::EINVAL);
    }
    // Kill all threads of the admitted process, including when the leader
    // already exited. A thread-directed tgkill could falsely report ESRCH.
    // SAFETY: kill(positive_pid, SIGKILL) targets exactly this process.
    let status =
        unsafe { libc::syscall(libc::SYS_kill as libc::c_long, pid, libc::SIGKILL) as i32 };
    if status < 0 {
        return Err(last_errno());
    }
    Ok(())
}

fn fail_closed_after_child_cleanup(pid: i32, message: &str) -> ! {
    fail_closed_after_children_cleanup(&[pid], message)
}

fn fail_closed_after_children_cleanup(pids: &[i32], message: &str) -> ! {
    let mut first_cleanup_error = None;
    for pid in pids.iter().copied() {
        if let Err(errno) = cleanup_spawned_service(pid, terminate_spawned_service) {
            if first_cleanup_error.is_none() {
                first_cleanup_error = Some((pid, errno));
            }
        }
    }
    if let Some((pid, errno)) = first_cleanup_error {
        fail_closed(&format!(
            "{message}; exact child cleanup rejected pid={pid} cleanup_errno={errno}"
        ));
    }
    fail_closed(message)
}

fn live_loader_endpoint() -> Result<u64, i32> {
    // Use the endpoint that actually passed the live check. Testing readiness
    // and then consulting an old cached endpoint can select another generation.
    let status = service_ready_status(IPC_SERVICE_LOADERD);
    let endpoint = match classify_service_ready_status(status) {
        Ok(Some(endpoint)) => endpoint,
        Ok(None) => {
            LOADER_ENDPOINT_CACHE.store(0, Ordering::Relaxed);
            return Err(libc::EAGAIN);
        }
        Err(errno) => fail_closed(&format!(
            "initd: fatal service readiness contract failure service_id={IPC_SERVICE_LOADERD} status={status} errno={errno}"
        )),
    };
    LOADER_ENDPOINT_CACHE.store(endpoint, Ordering::Relaxed);
    Ok(endpoint)
}

fn spawn_exec(
    endpoint: u64,
    exec_path: &str,
    env: &[CString],
    deadline: Option<Instant>,
) -> Result<i32, i32> {
    boot_line(&format!("initd: spawn begin exec={exec_path}"));
    let argv = [CString::new(exec_path).map_err(|_| libc::EINVAL)?];
    let mut request = build_loader_spawn_request(exec_path, &argv, env, deadline)?;
    boot_line(&format!("initd: loader call begin exec={exec_path} endpoint={endpoint}"));
    request.deadline_ns = rustos_svc_runtime::syscall::monotonic_nanos()
        .saturating_add(startup_timeout_ms(deadline, IPC_BOOT_CONTROL_HARD_LIMIT_MS, Instant::now())? * 1_000_000);
    let response: LoaderSpawnResponse = match rustos_svc_runtime::loader_client::call(endpoint as u64, &request, None) {
        Ok(response) => response,
        Err(errno) => { LOADER_ENDPOINT_CACHE.store(0, Ordering::Relaxed); return Err(errno); }
    };
    if response.version != LOADER_REQUEST_ABI_VERSION
        || response.op != LOADER_OP_SPAWN_EXEC
    {
        return Err(libc::EINVAL);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    let pid = i32::try_from(response.pid).map_err(|_| libc::EOVERFLOW)?;
    if pid <= 0 {
        // A zero pid would become a supervisor key and a tgkill(0, 0) target.
        return Err(libc::EPROTO);
    }
    boot_line(&format!(
        "initd: loader spawn returned exec={exec_path} pid={pid}"
    ));
    Ok(pid)
}

fn build_loader_spawn_request(
    exec_path: &str,
    argv: &[CString],
    env: &[CString],
    deadline: Option<Instant>,
) -> Result<LoaderSpawnRequest, i32> {
    use rustos_svc_runtime::loader_wire::{pack_cstrings, set_spawn_path};

    let mut request = LoaderSpawnRequest {
        flags: 1 | LOADER_SPAWN_FLAG_DEFER_START,
        weight_micros: exec_weight_micros(exec_path),
        argv_count: u16::try_from(argv.len()).map_err(|_| libc::E2BIG)?,
        env_count: u16::try_from(env.len()).map_err(|_| libc::E2BIG)?,
        requester_pid: u64::from(std::process::id()),
        ..LoaderSpawnRequest::SPAWN
    };
    set_spawn_path(&mut request, exec_path.as_bytes())?;
    request.argv_bytes_len =
        pack_cstrings(argv.iter().map(|item| item.as_bytes()), &mut request.argv_bytes)?;
    request.env_bytes_len =
        pack_cstrings(env.iter().map(|item| item.as_bytes()), &mut request.env_bytes)?;
    let canonical_path = std::str::from_utf8(&request.exec_path[..request.exec_path_len as usize])
        .map_err(|_| libc::EINVAL)?;
    request.scheduling_context = request_scheduling_context_authority(canonical_path, deadline)?;
    Ok(request)
}

fn lookup_loader_endpoint() -> Result<u64, i32> {
    let cached = LOADER_ENDPOINT_CACHE.load(Ordering::Relaxed);
    if cached != 0 {
        return Ok(cached);
    }
    // SAFETY: The lookup ABI takes one fixed scalar service identity; the
    // signed result is validated before entering the process-local cache.
    let endpoint = unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT as libc::c_long,
            IPC_SERVICE_LOADERD,
        ) as i64
    };
    let endpoint = libc_syscall_status(endpoint);
    if endpoint < 0 {
        return Err((-endpoint) as i32);
    }
    let endpoint = endpoint as u64;
    if endpoint == 0 {
        return Err(libc::ENOENT);
    }
    LOADER_ENDPOINT_CACHE.store(endpoint, Ordering::Relaxed);
    Ok(endpoint)
}

fn exec_weight_micros(exec_path: &str) -> u64 {
    match exec_path {
        NETD_EXEC_PATH | DEVMGRD_EXEC_PATH => EARLY_POLICY_TASK_WEIGHT_MICROS,
        INPUTD_EXEC_PATH => TASK_WEIGHT_INTERACTIVE_FLAG | DISPLAY_CRITICAL_TASK_WEIGHT_MICROS,
        RUNTIMED_EXEC_PATH => TASK_WEIGHT_INTERACTIVE_FLAG | DISPLAY_CRITICAL_TASK_WEIGHT_MICROS,
        _ => DEFAULT_INIT_TASK_WEIGHT_MICROS,
    }
}

// libc::syscall translates the kernel's -errno into -1 plus thread-local
// errno. Internal readiness/envelope consumers use raw negative errno values;
// restore that representation immediately, before logging or another syscall.
fn libc_syscall_status(status: i64) -> i64 {
    if status == -1 {
        -i64::from(last_errno())
    } else {
        status
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn boot_line(message: &str) {
    if option_env!("RUSTOS_LOGGING_BOOT_TRACE_ENABLED") == Some("true") {
        let _ = std::io::stderr().write_all(message.as_bytes());
        let _ = std::io::stderr().write_all(b"\n");
        return;
    }
    // SAFETY: The diagnostic syscall copies the byte slice synchronously;
    // `line` remains live and immutable for the syscall duration.
    let mut line = message.as_bytes().to_vec();
    line.push(b'\n');
    observability_client::debug_bytes(&line);
}

#[cfg(test)]
mod retry_tests;

#[cfg(test)]
mod tests {
    use super::{
        RUNTIMED_EXEC_PATH, TASK_WEIGHT_INTERACTIVE_FLAG,
        classify_service_ready_status, cleanup_spawned_service, endpoint_wait_args,
        exec_weight_micros, supervisor_wait, ROOTD_LEASE_RECONCILIATION_INTERVAL,
        SUPERVISOR_WAIT_FLOOR,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn package_snapshots_remove_exited_readiness_and_admit_replacements() {
        use std::collections::{BTreeMap, BTreeSet};
        let mut running = BTreeMap::new();
        let mut spawned = BTreeSet::new();
        let mut ready = BTreeSet::new();
        let once = BTreeSet::new();
        let deps = vec![String::from("netd")];
        running.insert(41, super::RunningService {
            package_id: "netd".into(), exec: super::NETD_EXEC_PATH.into(),
            restart: true, endpoint_ready: true,
        });
        super::refresh_package_sets(&running, &mut spawned, &mut ready);
        assert!(super::runtime_deps_satisfied(&deps, &ready, &once));

        running.remove(&41);
        running.insert(42, super::RunningService {
            package_id: "netd".into(), exec: super::NETD_EXEC_PATH.into(),
            restart: true, endpoint_ready: false,
        });
        super::refresh_package_sets(&running, &mut spawned, &mut ready);
        assert!(spawned.contains("netd"));
        assert!(!super::runtime_deps_satisfied(&deps, &ready, &once));
        running.get_mut(&42).unwrap().endpoint_ready = true;
        super::refresh_package_sets(&running, &mut spawned, &mut ready);
        assert!(super::runtime_deps_satisfied(&deps, &ready, &once));
        running.clear();
        super::refresh_package_sets(&running, &mut spawned, &mut ready);
        assert!(spawned.is_empty());
        assert!(ready.is_empty());
    }

    #[test]
    fn startup_deadline_clips_operations_and_detects_unlaunched_dependency() {
        use std::collections::BTreeSet;
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let deadline = now + Duration::from_millis(600);
        assert_eq!(super::startup_timeout_ms(Some(deadline), 5_000, now), Ok(600));
        assert_eq!(super::startup_timeout_ms(Some(deadline), 5_000, deadline), Err(libc::ETIMEDOUT));
        let entries = vec![super::StartupLaunchEntry { package_id: "missing".into(), exec: "services/missing".into(), runtime_deps: vec!["never-ready".into()], restart: true }];
        let mut admitted = BTreeSet::new();
        assert_eq!(super::startup_unadmitted(&entries, &admitted).unwrap().package_id, "missing");
        admitted.insert("missing".into());
        assert!(super::startup_unadmitted(&entries, &admitted).is_none());
    }

    #[test]
    fn libc_errno_is_not_misreported_as_eperm_at_the_readiness_or_rpc_boundary() {
        // SAFETY: -1 is not a Linux syscall number; it has no pointer arguments
        // or host effects. Exercise real libc's -1/errno conversion, not a mock.
        let status = unsafe { libc::syscall(-1 as libc::c_long) as i64 };
        assert_eq!(status, -1);
        let raw = super::libc_syscall_status(status);
        assert_eq!(raw, -i64::from(libc::ENOSYS));
        assert_eq!(classify_service_ready_status(raw), Ok(None));
        assert_eq!(super::libc_syscall_status(123), 123);
        assert_eq!(super::libc_syscall_status(0), 0);
        assert_eq!(
            super::libc_syscall_status(-i64::from(libc::ETIMEDOUT)),
            -i64::from(libc::ETIMEDOUT)
        );
    }

    #[test]
    fn idle_supervisor_parks_until_its_nearest_deadline_not_a_fixed_tick() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let none = || std::iter::empty::<Instant>();
        // Nothing but the 100 ms lease reconciliation: park for it, once.
        assert_eq!(
            supervisor_wait(now, None, now + ms(100), None, None, none()),
            ms(100)
        );
        // A retry backoff shorter than the reconciliation wins.
        assert_eq!(
            supervisor_wait(now, None, now + ms(100), None, None, [now + ms(50)].into_iter()),
            ms(50)
        );
        // The startup deadline and update poll are deadlines too.
        assert_eq!(
            supervisor_wait(now, Some(now + ms(30)), now + ms(100), Some(now + ms(60)), None, none()),
            ms(30)
        );
        // Owner deadlines can expire during the pass; don't park for a
        // whole interval. Only stale dependency retries can be ignored.
        assert_eq!(
            supervisor_wait(now + ms(500), None, now, None, None, [now].into_iter()),
            SUPERVISOR_WAIT_FLOOR
        );
        assert_eq!(
            supervisor_wait(now, None, now + ms(100), None, Some(now), [now].into_iter()),
            ROOTD_LEASE_RECONCILIATION_INTERVAL
        );
        assert_eq!(
            supervisor_wait(now, None, now + ms(100), None, None, [now + Duration::from_micros(10)].into_iter()),
            SUPERVISOR_WAIT_FLOOR
        );
    }

    #[test]
    fn failed_service_cleanup_accepts_only_exact_retirement_or_esrch() {
        let mut retired = 0;
        assert_eq!(
            cleanup_spawned_service(81, |pid| {
                retired = pid;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(retired, 81);
        assert_eq!(cleanup_spawned_service(82, |_| Err(libc::ESRCH)), Ok(()));
        assert_eq!(
            cleanup_spawned_service(83, |_| Err(libc::EPERM)),
            Err(libc::EPERM)
        );
        assert_eq!(cleanup_spawned_service(0, |_| Ok(())), Err(libc::EINVAL));
    }

    #[test]
    fn runtimed_bootstrap_donates_interactive_priority_to_the_loader_chain() {
        assert_ne!(
            exec_weight_micros(RUNTIMED_EXEC_PATH) & TASK_WEIGHT_INTERACTIVE_FLAG,
            0
        );
    }

    #[test]
    fn endpoint_barrier_wait_is_exact_pid_bound_and_bounded() {
        let args = endpoint_wait_args(super::NETD_EXEC_PATH, 73, 17)
            .expect("valid wait")
            .expect("service wait");
        assert_eq!(args.expected_pid, 73);
        assert_eq!(args.timeout_ms, 17);
        assert_eq!(args.service_id, rustos_user_abi::syscall::IPC_SERVICE_NETD);
        assert!(endpoint_wait_args(super::NETD_EXEC_PATH, -1, 17).is_err());
        assert!(
            endpoint_wait_args(
                super::NETD_EXEC_PATH,
                73,
                rustos_user_abi::syscall::IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS + 1,
            )
            .is_err()
        );
    }

    #[test]
    fn service_readiness_retries_only_an_unpublished_endpoint() {
        assert_eq!(classify_service_ready_status(41), Ok(Some(41)));
        assert_eq!(
            classify_service_ready_status(-(libc::ENOSYS as i64)),
            Ok(None)
        );
        assert_eq!(
            classify_service_ready_status(-(libc::EPERM as i64)),
            Err(libc::EPERM)
        );
        assert_eq!(classify_service_ready_status(0), Err(libc::EPROTO));
    }

    #[test]
    fn init_identity_is_published_before_any_loader_request_and_is_marked_requestless() {
        let source = include_str!("main.rs");
        let publish = source
            .find("publish_init_identity()")
            .expect("initd identity publication");
        let load = source
            .find("load_init_entries()")
            .expect("first startup load step");
        assert!(publish < load);
        assert!(source.contains("ZERO_TRUST_IDENTITY_ONLY_ENDPOINT"));
        assert!(source.contains("SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT"));
    }
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
