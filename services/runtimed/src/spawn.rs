//! Runtime launch and strict scheduling-class admission.
//!
//! - **Owner:** `runtimed` owns app/session launch policy; loaderd/procd own
//!   executable and process policy and `kernel-ps` owns scheduling mechanism.
//! - **Boundary:** Launch manifests, executable names, caller credentials,
//!   environment, and requested scheduling class are untrusted.
//! - **Lifecycle:** Resolve a signed declaration, prepare/launch exact child,
//!   admit optional class once, publish session ownership, or retire failure.
//! - **Concurrency:** Launch state is bounded and no mutable registry lock is
//!   held across loader calls.
//! - **Failure:** Unknown program, foreign caller, capacity, timeout, loader
//!   restart, and activation failure clean up the exact suspended child.
//! - **Forbidden:** No caller-selected strict priority, pathname bypass,
//!   implicit fallback program, or scheduler policy in ring0.
//! - **Evidence:** `scheduler-dispatch`, `deferred-process-activation`, and
//!   `runtime-control-ingress`.
use std::ffi::CString;
use std::mem::size_of;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use runtime_control::read_bounded_config_snapshot;
use rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS;
use rustos_user_abi::syscall::{
    smp_qualification_bind_shape_valid, CommercialMaxProtocolRequest,
    CommercialMaxProtocolResponse, LoaderSpawnRequest, LoaderSpawnResponse,
    RustosIpcWaitServiceEndpointArgs, RustosSchedulingContextAuthority,
    RustosSmpQualificationBindArgs, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR, COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL,
    COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT, IPC_SERVICE_LOADERD, IPC_SERVICE_ROOTD,
    IPC_SERVICE_UISERVER, IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION, LOADER_OP_ACTIVATE,
    LOADER_OP_SPAWN_EXEC, LOADER_REQUEST_ABI_VERSION, LOADER_SPAWN_ARG_BYTES,
    LOADER_SPAWN_ENV_BYTES, LOADER_SPAWN_EXEC_PATH_CAPACITY, LOADER_SPAWN_FLAG_DEFER_START,
    SMP_QUALIFICATION_BIND_ABI_VERSION, SYS_RUSTOS_IPC_CALL_BOUNDED,
    SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT,
    SYS_RUSTOS_SMP_QUALIFICATION_BIND,
};

use super::kvm_smp_qualification::{
    qualification_contract_for_launch, KvmSmpQualificationContract,
};
use super::{
    boot_line, DEFAULT_USER_TASK_WEIGHT_MICROS, IDLE_BACKSTOP, LOADER_ENDPOINT_CACHE,
    MAX_UNTRUSTED_TASK_WEIGHT_MICROS, MIN_EFFECTIVE_TASK_WEIGHT_MICROS, UI_SERVER_EXEC_PATH,
    UI_SERVER_TASK_WEIGHT_MICROS,
};
use super::{BrokerState, LaunchEntry, RunningProcess};

#[path = "scheduling_context.rs"]
mod scheduling_context;
#[path = "session_accounting.rs"]
mod session_accounting;

use scheduling_context::{report_rootd_service_lease, request_scheduling_context_authority};

const KVM_ACCEPTANCE_CONTRACT_PATH: &str = "/system/registry/system/kvm-acceptance-v1.env";
const KVM_ACCEPTANCE_CONTRACT_MAX_BYTES: usize = 256;

#[derive(Clone, Copy)]
struct KvmAcceptanceContract {
    ui_profile: bool,
    network_exercise: bool,
    google_ping: bool,
    /// Optional key: `uiserver` reports client pixel statistics (KVM Chrome
    /// web probe only; the host cannot screendump a virgl scanout).
    ui_pixel_probe: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DependencyLifetime {
    WhileRunning,
    CommittedOnce,
}

/// What the loop remembers about a launch the worker is running.
///
/// The worker never touches `BrokerState`, so everything the terminal
/// bookkeeping needs has to be kept here rather than read back out of it.
pub(crate) struct InFlightLaunch {
    pub(crate) package_id: String,
    pub(crate) desktop_file_id: String,
    pub(crate) display_name: String,
    pub(crate) exec: String,
    pub(crate) session_handle: Option<u64>,
    pub(crate) restart: bool,
    pub(crate) logical_admin: bool,
    /// Set once the loop has recorded the child, which is what tells the
    /// failure path whether there is a record to drop.
    pub(crate) recorded_pid: Option<i32>,
    pub(crate) rpc_transaction: Option<crate::runtime_transactions::TransactionKey>,
    dependency_lifetime: DependencyLifetime,
}

/// The calls the launch worker makes, bound to the real services.
pub(super) fn launch_calls() -> crate::launch_worker::LaunchCalls {
    crate::launch_worker::LaunchCalls {
        charge_session: |token, pid, deadline_ns| {
            session_accounting::charge(token, pid, deadline_ns)
        },
        spawn: |entry, session_handle, deadline_ns| {
            // Applied here rather than on the loop. It reads a policy file from
            // the DVM volume, and it deliberately does not cache a failure - the
            // file is legitimately absent until storaged is up - so every launch
            // attempt before then repeats the read. On the loop that cost 83 ms
            // per attempt, paid by every console caller. It only edits the
            // child's environment, so nothing the loop already decided about
            // this entry depends on it.
            let mut entry = entry.clone();
            apply_kvm_acceptance_contract(&mut entry);
            let entry = &entry;
            // The child is created start-suspended. It becomes runnable only
            // after the loop has recorded it; see `launch_worker`.
            spawn_exec_with_deadline(
                entry.exec.as_str(),
                entry.args.as_slice(),
                entry.env.as_slice(),
                entry.logical_admin,
                entry.weight_micros,
                session_handle,
                true,
                deadline_ns,
                entry.application_request,
            )
        },
        report_lease: |entry, pid, deadline| {
            report_rootd_service_lease(IPC_SERVICE_UISERVER, entry.exec.as_str(), pid, deadline)
        },
        bind_and_activate: |pid, contract, deadline| {
            bind_then_activate_spawned_process(pid, contract, bind_smp_qualification, |pid| {
                activate_spawned_process_with_deadline(pid, deadline)
            })
            .map_err(|(stage, errno)| (stage.cleanup_stage(), errno))
        },
        await_endpoint: |pid, deadline| {
            wait_for_service_endpoint(IPC_SERVICE_UISERVER, pid, deadline).map(|_| ())
        },
        retire: retire_failed_spawn_or_abort,
    }
}

/// Start a launch on the worker, taking the loop-owned steps here and leaving
/// every blocking service call to it.
///
/// The console session is allocated on this side because it is `BrokerState`,
/// and because a session that exists before the child does is what lets the
/// compositor show the window while the image is still loading.
pub(super) fn begin_tracked_launch(state: &mut BrokerState, entry: LaunchEntry) -> Result<(), i32> {
    begin_tracked_launch_inner(state, entry, None, None, None)
}

pub(super) fn begin_rpc_launch(
    state: &mut BrokerState,
    entry: LaunchEntry,
    key: crate::runtime_transactions::TransactionKey,
    deadline: Instant,
    deadline_ns: u64,
) -> Result<(), i32> {
    begin_tracked_launch_inner(state, entry, Some(key), Some(deadline), Some(deadline_ns))
}

fn begin_tracked_launch_inner(
    state: &mut BrokerState,
    entry: LaunchEntry,
    rpc_transaction: Option<crate::runtime_transactions::TransactionKey>,
    deadline: Option<Instant>,
    deadline_ns: Option<u64>,
) -> Result<(), i32> {
    if state.launch_in_flight.is_some() {
        return Err(libc::EBUSY);
    }
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(libc::ETIMEDOUT);
    }
    // The acceptance contract is applied by the worker; it is a storage read
    // and it only rewrites the child's environment, so nothing decided below
    // depends on it.
    let qualification_contract =
        qualification_contract_for_launch(&entry).map_err(|()| libc::EINVAL)?;
    // The old inline fallback could block the compositor/control loop behind
    // loader, VFS or rootd IPC for an entire bootstrap timeout. A missing
    // worker now fails the launch explicitly; recovery policy owns retry.
    if state.launch_worker.is_none() {
        return Err(libc::EAGAIN);
    }
    boot_line(
        format!(
            "runtimed: spawn begin desktop_id={} exec={} console_hosted={} logical_admin={}",
            entry.desktop_file_id, entry.exec, entry.console_hosted, entry.logical_admin
        )
        .as_str(),
    );
    let session_handle = if entry.console_hosted {
        let session = allocate_console_session(state)?;
        Some(session)
    } else {
        None
    };
    let is_ui_server = entry.exec == UI_SERVER_EXEC_PATH;
    let in_flight = InFlightLaunch {
        package_id: entry.package_id.clone(),
        desktop_file_id: entry.desktop_file_id.clone(),
        display_name: entry.display_name.clone(),
        exec: entry.exec.clone(),
        session_handle,
        restart: entry.restart,
        logical_admin: entry.logical_admin,
        recorded_pid: None,
        rpc_transaction,
        // Automatic restart custody stays with sessiond for RPC requests.
        // Dependency lifetime is separate: service executables must remain
        // running, while a committed one-shot can satisfy a later dependency.
        dependency_lifetime: if entry.restart
            || (rpc_transaction.is_some() && entry.exec.starts_with("services/")) {
            DependencyLifetime::WhileRunning
        } else {
            DependencyLifetime::CommittedOnce
        },
    };
    if deadline.is_some_and(|end| Instant::now() >= end) {
        release_failed_session(state, session_handle);
        return Err(libc::ETIMEDOUT);
    }
    let submitted = state
        .launch_worker
        .as_ref()
        .map(|worker| {
            worker.submit(crate::launch_worker::LaunchJob {
                entry,
                qualification_contract,
                session_handle,
                is_ui_server,
                deadline,
                deadline_ns,
                report_started: rpc_transaction.is_some(),
            })
        })
        .unwrap_or(Err(libc::EPIPE));
    if let Err(errno) = submitted {
        release_failed_session(state, session_handle);
        return Err(errno);
    }
    state.launch_in_flight = Some(in_flight);
    Ok(())
}

/// Apply whatever the launch worker has reported. Returns whether anything was
/// applied, so the loop knows this pass did work.
///
/// # Why the record happens here and not in the worker
/// A child that becomes runnable before runtimed owns its pid is unsupervised:
/// it can exit into a reaper that has never heard of it. The worker therefore
/// blocks after creating the suspended child and does not activate it until
/// this function has answered. Running the launch off the loop changed where
/// the blocking calls happen, not that ordering.
// timing(backoff): retry spacing after the launch worker thread could not be created
const LAUNCH_WORKER_RETRY_BACKOFF: Duration = Duration::from_millis(500);
/// Worker progress records applied per loop turn. A launch emits three, so
/// this serves several launches' records while still returning to the session
/// endpoint and the socket every turn.
const LAUNCH_PROGRESS_BUDGET: usize = 8;

/// Workers are an optimization of the blocking boundary, not an ephemeral
/// startup resource. A transient EAGAIN at boot must not permanently disable
/// every desktop launch; a disconnected result channel must not strand the
/// recorded suspended child and the sole launch-in-flight slot.
pub(super) fn service_launch_worker(state: &mut BrokerState) -> crate::turn::Served {
    let mut applied = false;
    let mut handled = 0_usize;
    if state.launch_worker.is_none() {
        if state
            .launch_worker_retry_at
            .is_none_or(|due| Instant::now() >= due)
        {
            state.launch_worker_retry_at = Some(Instant::now() + LAUNCH_WORKER_RETRY_BACKOFF);
            state.launch_worker = crate::launch_worker::start(launch_calls());
            if state.launch_worker.is_some() {
                debug_line("runtimed: launch worker recovered");
                applied = true;
            }
        }
        if state.launch_worker.is_none() {
            return applied.into();
        }
    }
    loop {
        if handled == LAUNCH_PROGRESS_BUDGET {
            // Budget spent with progress possibly still queued: the loop takes
            // another turn without parking, so other sources get their share.
            return crate::turn::Served { did_work: true, more: true };
        }
        let Some(worker) = state.launch_worker.as_ref() else {
            return applied.into();
        };
        let Some(progress) = worker.poll() else {
            if worker.disconnected() {
                // All queued progress records are drained before try_recv can
                // report Disconnected. A recorded child that has no terminal
                // outcome must be retired before its session charge is refunded
                // and its launch slot is made available for a new attempt.
                let recorded = state
                    .launch_in_flight
                    .as_ref()
                    .and_then(|flight| flight.recorded_pid);
                state.launch_worker = None;
                state.launch_worker_retry_at = Some(Instant::now() + LAUNCH_WORKER_RETRY_BACKOFF);
                debug_line("runtimed: launch worker disconnected; retiring in-flight launch");
                if let Some(pid) = recorded {
                    // Keep procd cleanup off the sole session receiver too.
                    record_unretired_pid(pid);
                }
                if state.launch_in_flight.is_some() {
                    finish_tracked_launch(state, recorded, Err(libc::EOWNERDEAD));
                }
                return true.into();
            }
            return applied.into();
        };
        applied = true;
        handled += 1;
        match progress {
            crate::launch_worker::LaunchProgress::Started => {
                if let Some(key) = state
                    .launch_in_flight
                    .as_ref()
                    .and_then(|flight| flight.rpc_transaction)
                {
                    state
                        .runtime_transactions
                        .finish(key, crate::runtime_transactions::Outcome::Admitted);
                }
            }
            crate::launch_worker::LaunchProgress::Spawned { pid, record_ack } => {
                record_spawned_launch(state, pid, record_ack);
            }
            crate::launch_worker::LaunchProgress::Finished { pid, result } => {
                finish_tracked_launch(state, pid, result);
            }
        }
    }
}

fn record_spawned_launch(
    state: &mut BrokerState,
    pid: i32,
    record_ack: std::sync::mpsc::SyncSender<crate::launch_worker::RecordAck>,
) {
    let Some(in_flight) = state.launch_in_flight.as_ref() else {
        // Nothing is in flight, so this child has no owner here. Refusing it is
        // what makes the worker retire it rather than activate an orphan.
        let _ = record_ack.try_send(crate::launch_worker::RecordAck::Duplicate);
        return;
    };
    if state.running.contains_key(&pid) {
        let _ = record_ack.try_send(crate::launch_worker::RecordAck::Duplicate);
        return;
    }
    if let Some(token) = in_flight.session_handle {
        // Retain cancellation custody before letting the worker ask rootd
        // for admission. An idempotent release writes a tombstone even when
        // no charge reached rootd, so a late/missing ACK cannot leak a charge.
        state.charged_sessions.insert(token);
    }
    let record = RunningProcess {
        pid,
        package_id: in_flight.package_id.clone(),
        desktop_file_id: in_flight.desktop_file_id.clone(),
        display_name: in_flight.display_name.clone(),
        exec: in_flight.exec.clone(),
        session_handle: in_flight.session_handle.unwrap_or(0),
        restart: in_flight.restart,
        logical_admin: in_flight.logical_admin,
    };
    super::session::insert_running_process(state, record);
    if let Some(in_flight) = state.launch_in_flight.as_mut() {
        in_flight.recorded_pid = Some(pid);
    }
    boot_line(format!("runtimed: spawned pid={pid}").as_str());
    // A failed send means the worker already timed out and will retire the
    // child; the queued Finished(Err) then removes this exact record and
    // refunds the session charge (finish_tracked_launch), in FIFO order.
    let _ = record_ack.try_send(crate::launch_worker::RecordAck::Recorded);
}

fn finish_tracked_launch(state: &mut BrokerState, pid: Option<i32>, result: Result<(), i32>) {
    let Some(in_flight) = state.launch_in_flight.take() else {
        return;
    };
    if let Some(key) = in_flight.rpc_transaction {
        let outcome = match result {
            Err(libc::EOWNERDEAD) => crate::runtime_transactions::Outcome::Unknown,
            result => crate::runtime_transactions::Outcome::Finished(result),
        };
        state.runtime_transactions.finish(key, outcome);
    }
    super::kvm_launch_desktop::report_completion(state, in_flight.desktop_file_id.as_str(), result);
    match result {
        Ok(()) => {
            debug_line(
                format!(
                    "runtimed: launched desktop_id={} exec={} pid={:?} rpc={}",
                    in_flight.desktop_file_id,
                    in_flight.exec,
                    pid,
                    in_flight.rpc_transaction.is_some()
                )
                .as_str(),
            );
            observability_client::info!(
                "runtimed",
                service,
                "launched {} ({})",
                in_flight.desktop_file_id,
                in_flight.exec
            );
            state.retry_after.remove(in_flight.desktop_file_id.as_str());
            state
                .launch_failure_counts
                .remove(in_flight.desktop_file_id.as_str());
            // A committed one-shot is dependency evidence regardless of who
            // requested it. Sessiond and direct RPC launches use the same DAG
            // as catalog launches even after the one-shot process has exited.
            if in_flight.dependency_lifetime == DependencyLifetime::CommittedOnce {
                state.launched_once.insert(in_flight.package_id);
            }
            if let Some(session) = in_flight.session_handle {
                super::session::focus_session_after_spawn(state, session);
            }
            if in_flight.rpc_transaction.is_none() {
                super::image_probe::after_launch(in_flight.exec.as_str());
            }
        }
        Err(errno) => {
            // Drop the record only if this loop made one. A failure before the
            // record leaves nothing to remove, and removing a pid the loop
            // never inserted would take somebody else's.
            if let Some(recorded) = in_flight
                .recorded_pid
                .filter(|recorded| Some(*recorded) == pid)
            {
                super::session::remove_running_process(state, recorded);
            }
            release_failed_session(state, in_flight.session_handle);
            if in_flight.rpc_transaction.is_some() {
                debug_line(
                    format!(
                        "runtimed: RPC launch failed desktop_id={} exec={} errno={errno}",
                        in_flight.desktop_file_id, in_flight.exec
                    )
                    .as_str(),
                );
                observability_client::error!(
                    "runtimed",
                    service,
                    "RPC launch failed: errno={errno}"
                );
            } else if is_permanent_launch_failure(errno) {
                observability_client::warn!(
                    "runtimed",
                    service,
                    "launch {} ({}) disabled after permanent failure: errno={errno}",
                    in_flight.desktop_file_id,
                    in_flight.exec
                );
                state
                    .permanent_launch_failures
                    .insert(in_flight.desktop_file_id.clone(), errno);
                state
                    .launch_failure_counts
                    .remove(in_flight.desktop_file_id.as_str());
            } else {
                observability_client::error!(
                    "runtimed",
                    service,
                    "launch {} ({}) failed: errno={errno}",
                    in_flight.desktop_file_id,
                    in_flight.exec
                );
                super::socket::schedule_launch_retry(
                    state,
                    in_flight.desktop_file_id.as_str(),
                    errno,
                );
            }
        }
    }
}

pub(super) fn spawn_tracked_process(
    state: &mut BrokerState,
    mut entry: LaunchEntry,
) -> Result<(), i32> {
    apply_kvm_acceptance_contract(&mut entry);
    let qualification_contract =
        qualification_contract_for_launch(&entry).map_err(|()| libc::EINVAL)?;
    boot_line(
        format!(
            "runtimed: spawn begin desktop_id={} exec={} console_hosted={} logical_admin={}",
            entry.desktop_file_id, entry.exec, entry.console_hosted, entry.logical_admin
        )
        .as_str(),
    );
    let session_handle = if entry.console_hosted {
        let session = allocate_console_session(state)?;
        Some(session)
    } else {
        None
    };
    let is_ui_server = entry.exec == UI_SERVER_EXEC_PATH;
    // Every catalog launch is a supervisor transaction: create the task in a
    // start-suspended state, record its ownership below, then activate it.
    // Letting ordinary apps become runnable before runtimed records the PID
    // leaves an unsupervised window and gives the scheduler no safe post-reply
    // handoff point under a busy UI/input IPC workload.
    let deferred_start = true;
    let pid = match spawn_exec(
        entry.exec.as_str(),
        entry.args.as_slice(),
        entry.env.as_slice(),
        entry.logical_admin,
        entry.weight_micros,
        session_handle.unwrap_or(0),
        deferred_start,
        entry.application_request,
    ) {
        Ok(pid) => pid,
        Err(err) => {
            if let Some(session) = session_handle {
                state.session_runtime.remove_session(session);
            }
            if is_permanent_launch_failure(err) {
                observability_client::warn!(
                    "runtimed",
                    service,
                    "spawn exec permanent failure desktop_id={} exec={} errno={err}",
                    entry.desktop_file_id,
                    entry.exec
                );
            } else {
                observability_client::error!(
                    "runtimed",
                    service,
                    "spawn exec failed desktop_id={} exec={} errno={err}",
                    entry.desktop_file_id,
                    entry.exec
                );
            }
            return Err(err);
        }
    };
    boot_line(
        format!(
            "runtimed: spawned desktop_id={} exec={} pid={}",
            entry.desktop_file_id, entry.exec, pid
        )
        .as_str(),
    );
    if is_ui_server {
        if let Err(err) =
            report_rootd_service_lease(IPC_SERVICE_UISERVER, entry.exec.as_str(), pid, None)
        {
            retire_failed_spawn_or_abort(pid, "rootd-lease-report");
            release_failed_session(state, session_handle);
            return Err(err);
        }
    }
    let desktop_file_id = entry.desktop_file_id.clone();
    let inserted_session_handle = session_handle.unwrap_or(0);
    if state.running.contains_key(&pid) {
        retire_failed_spawn_or_abort(pid, "duplicate-pid");
        release_failed_session(state, session_handle);
        return Err(libc::EEXIST);
    }
    if let Some(token) = session_handle {
        if let Err(errno) = session_accounting::charge(token, pid, None) {
            retire_failed_spawn_or_abort(pid, "job-session-charge");
            release_failed_session(state, session_handle);
            return Err(errno);
        }
        state.charged_sessions.insert(token);
    }
    super::session::insert_running_process(
        state,
        RunningProcess {
            pid,
            package_id: entry.package_id,
            desktop_file_id: entry.desktop_file_id,
            display_name: entry.display_name,
            exec: entry.exec,
            session_handle: inserted_session_handle,
            restart: entry.restart,
            logical_admin: entry.logical_admin,
        },
    );

    // The private workload becomes runnable only after ring0 has bound this
    // exact suspended child to runtimed's live SESSIOND generation and the
    // closed qualification contract. Bind failure is terminal for the child;
    // falling through to loader activation would create unauthenticated KVM
    // evidence under the same executable path.
    if let Err((stage, err)) = bind_then_activate_spawned_process(
        pid,
        qualification_contract,
        bind_smp_qualification,
        activate_spawned_process,
    ) {
        super::session::remove_running_process(state, pid);
        retire_failed_spawn_or_abort(pid, stage.cleanup_stage());
        release_failed_session(state, session_handle);
        return Err(err);
    }
    if is_ui_server {
        if let Err(err) = wait_for_service_endpoint(IPC_SERVICE_UISERVER, pid, None) {
            super::session::remove_running_process(state, pid);
            retire_failed_spawn_or_abort(pid, "endpoint-wait");
            release_failed_session(state, session_handle);
            return Err(err);
        }
        boot_line(format!("runtimed: uiserver endpoint ready pid={pid}").as_str());
    }
    state.retry_after.remove(desktop_file_id.as_str());
    state.launch_failure_counts.remove(desktop_file_id.as_str());
    if inserted_session_handle != 0 {
        super::session::focus_session_after_spawn(state, inserted_session_handle);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PreActivationStage {
    SmpQualificationBind,
    LoaderActivate,
}

impl PreActivationStage {
    const fn cleanup_stage(self) -> &'static str {
        match self {
            Self::SmpQualificationBind => "smp-qualification-bind",
            Self::LoaderActivate => "loader-activate",
        }
    }
}

fn bind_then_activate_spawned_process<Bind, Activate>(
    pid: i32,
    qualification_contract: Option<KvmSmpQualificationContract>,
    mut bind: Bind,
    mut activate: Activate,
) -> Result<(), (PreActivationStage, i32)>
where
    Bind: FnMut(i32, KvmSmpQualificationContract) -> Result<(), i32>,
    Activate: FnMut(i32) -> Result<(), i32>,
{
    if let Some(contract) = qualification_contract {
        bind(pid, contract).map_err(|errno| (PreActivationStage::SmpQualificationBind, errno))?;
    }
    activate(pid).map_err(|errno| (PreActivationStage::LoaderActivate, errno))
}

fn smp_qualification_bind_args(
    pid: i32,
    contract: KvmSmpQualificationContract,
) -> Result<RustosSmpQualificationBindArgs, i32> {
    if pid <= 0 {
        return Err(libc::EINVAL);
    }
    let args = RustosSmpQualificationBindArgs {
        abi_version: SMP_QUALIFICATION_BIND_ABI_VERSION,
        target_pid: u64::try_from(pid).map_err(|_| libc::EINVAL)?,
        workers: u32::from(contract.workers),
        work_units: u64::from(contract.work_units),
        deadline_ms: contract.deadline_ms,
        ..RustosSmpQualificationBindArgs::default()
    };
    smp_qualification_bind_shape_valid(&args)
        .then_some(args)
        .ok_or(libc::EINVAL)
}

fn bind_smp_qualification(pid: i32, contract: KvmSmpQualificationContract) -> Result<(), i32> {
    let args = smp_qualification_bind_args(pid, contract)?;
    // SAFETY: `args` is a fully initialized, locally shape-validated fixed ABI
    // record and remains live for the duration of the synchronous syscall.
    let result = unsafe {
        libc::syscall(
            SYS_RUSTOS_SMP_QUALIFICATION_BIND as libc::c_long,
            (&args as *const RustosSmpQualificationBindArgs) as u64,
        ) as i64
    };
    let result = libc_syscall_status(result);
    if result < 0 {
        Err((-result) as i32)
    } else if result != 0 {
        Err(libc::EINVAL)
    } else {
        Ok(())
    }
}

fn apply_kvm_acceptance_contract(entry: &mut LaunchEntry) {
    // The private acceptance file is deliberately outside the signed
    // early-system extent set. uiserver is launched before storaged and may
    // therefore observe it as unavailable, while later application launches
    // can read it through the admitted DVM volume. Cache only a successfully
    // parsed contract: negative caching would permanently discard WayClick
    // and netprobe proof authority based on one expected bootstrap miss.
    static CONTRACT: OnceLock<KvmAcceptanceContract> = OnceLock::new();
    let contract = if let Some(contract) = CONTRACT.get().copied() {
        contract
    } else {
        let Some(contract) = load_kvm_acceptance_contract() else {
            return;
        };
        let _ = CONTRACT.set(contract);
        CONTRACT.get().copied().unwrap_or(contract)
    };
    if !contract.ui_profile && !contract.network_exercise && !contract.ui_pixel_probe {
        return;
    }
    if contract.ui_pixel_probe && entry.desktop_file_id == "uiserver.desktop" {
        upsert_env(&mut entry.env, "RUSTOS_UI_PIXEL_PROBE=1");
    }
    if contract.ui_profile && entry.desktop_file_id == "uiserver.desktop" {
        upsert_env(&mut entry.env, "RUSTOS_UI_PROFILE=1");
        upsert_env(&mut entry.env, "RUSTOS_UI_BOOT_TRACE=1");
    }
    if contract.ui_profile && entry.desktop_file_id == "wayclick.desktop" {
        upsert_env(&mut entry.env, "RUSTOS_WAYCLICK_PROFILE=1");
    }
    // WayClick's continuous frame loop and its FPS profile lines are both
    // gated on that variable, so whether this branch was taken decides whether
    // the 55 FPS gate can be measured at all. The uiserver branch demonstrably
    // fires; this records the identity actually seen here so a mismatch names
    // itself instead of being inferred from an absent profile line.
    // `boot_line` never reaches the debugcon log in the KVM image, so the
    // identity actually seen is reported through the observability channel.
    observability_client::info!(
        "runtimed",
        service,
        "acceptance contract applied desktop_id={} ui_profile={} network_exercise={}",
        entry.desktop_file_id,
        contract.ui_profile,
        contract.network_exercise
    );
    if contract.network_exercise && entry.desktop_file_id == "netprobe.desktop" {
        upsert_env(&mut entry.env, "RUSTOS_NETPROBE_QEMU=1");
        upsert_env(
            &mut entry.env,
            if contract.google_ping {
                "RUSTOS_NETPROBE_GOOGLE=1"
            } else {
                "RUSTOS_NETPROBE_GOOGLE=0"
            },
        );
    }
}

fn load_kvm_acceptance_contract() -> Option<KvmAcceptanceContract> {
    // This is an immutable policy snapshot. A sequential read would publish a
    // VFS cursor checkpoint and can lose the small KVM contract behind an
    // unrelated checkpoint burst; positioned bounded I/O is the same path
    // used by the admitted runtime registries.
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    // The first launches precede the admitted volume, so a failure is normal
    // there. Later failures are reported too (bounded), because a contract that
    // stays unreadable silently disables the network exercise.
    static FAILURES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let contents = match read_bounded_config_snapshot(
        KVM_ACCEPTANCE_CONTRACT_PATH,
        KVM_ACCEPTANCE_CONTRACT_MAX_BYTES,
    ) {
        Ok(contents) => contents,
        Err(error) => {
            // Absence is the normal product case; any other failure would
            // silently disable a KVM acceptance contract, so say so once.
            let failures = FAILURES.fetch_add(1, Ordering::Relaxed);
            if !REPORTED.swap(true, Ordering::Relaxed) || (1..16).contains(&failures) {
                observability_client::warn!(
                    "runtimed",
                    service,
                    "kvm acceptance contract unreadable (attempt {}): {error:?}",
                    failures + 1
                );
            }
            return None;
        }
    };
    let parsed = parse_kvm_acceptance_contract(contents.as_str());
    if parsed.is_none() && !REPORTED.swap(true, Ordering::Relaxed) {
        observability_client::warn!("runtimed", service, "kvm acceptance contract malformed");
    }
    parsed
}

fn parse_kvm_acceptance_contract(contents: &str) -> Option<KvmAcceptanceContract> {
    let mut contract = false;
    let mut ui_profile = None;
    let mut network_exercise = None;
    let mut google_ping = None;
    let mut ui_pixel_probe = None;
    for line in contents.lines() {
        match line {
            "contract=rustos-kvm-acceptance-v1" if !contract => contract = true,
            "ui_profile=0" if ui_profile.is_none() => ui_profile = Some(false),
            "ui_profile=1" if ui_profile.is_none() => ui_profile = Some(true),
            "network_exercise=0" if network_exercise.is_none() => network_exercise = Some(false),
            "network_exercise=1" if network_exercise.is_none() => network_exercise = Some(true),
            "google_ping=0" if google_ping.is_none() => google_ping = Some(false),
            "google_ping=1" if google_ping.is_none() => google_ping = Some(true),
            "ui_pixel_probe=0" if ui_pixel_probe.is_none() => ui_pixel_probe = Some(false),
            "ui_pixel_probe=1" if ui_pixel_probe.is_none() => ui_pixel_probe = Some(true),
            _ => return None,
        }
    }
    let google_ping = google_ping.unwrap_or(false);
    if google_ping && network_exercise != Some(true) {
        return None;
    }
    Some(KvmAcceptanceContract {
        ui_profile: ui_profile.filter(|_| contract)?,
        network_exercise: network_exercise?,
        google_ping,
        ui_pixel_probe: ui_pixel_probe.unwrap_or(false),
    })
}

fn upsert_env(env: &mut Vec<String>, value: &str) {
    let key = value.split_once('=').map(|(key, _)| key).unwrap_or(value);
    env.retain(|existing| {
        existing
            .split_once('=')
            .map(|(candidate, _)| candidate != key)
            .unwrap_or(true)
    });
    env.push(value.to_string());
}

pub(super) fn release_failed_session(state: &mut BrokerState, session_handle: Option<u64>) {
    let Some(session) = session_handle else {
        return;
    };
    if state.charged_sessions.remove(&session) {
        // The reaper worker confirms the refund (`retry_deferred_cleanup`);
        // the owner can finish local teardown without waiting on rootd.
        session_accounting::release_or_defer(session);
    }
    state.session_runtime.remove_session(session);
    super::session::clear_focused_session_if(state, session);
}

fn cleanup_failed_spawn(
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

/// Children whose kill was refused. Retried by the reaper until the kernel
/// confirms the kill or reports the pid gone. Keyed by pid, so bounded by the
/// pid space and idempotent.
static UNRETIRED_PIDS: std::sync::Mutex<std::collections::BTreeSet<i32>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());
static HAS_UNRETIRED_PIDS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn unretired_pids() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<i32>> {
    UNRETIRED_PIDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn record_unretired_pid(pid: i32) {
    let mut guard = unretired_pids();
    let inserted = guard.insert(pid);
    // ORDERING: Release publishes non-empty unretired-pid state after mutex insertion.
    // Keep the guard until publication so cleanup cannot clear the set and
    // publish false before this insertion publishes a stale true.
    HAS_UNRETIRED_PIDS.store(true, Ordering::Release);
    drop(guard);
    if inserted {
        super::wake::handle().notify();
    }
}

fn retire_failed_spawn_or_abort(pid: i32, stage: &str) {
    if let Err(errno) = cleanup_failed_spawn(pid, terminate_pid) {
        // A refused kill must not take the whole service down (DoS); the pid
        // is not in `running`, so keep retrying it until it is gone.
        observability_client::error!(
            "runtimed",
            service,
            "failed-spawn cleanup deferred stage={stage} pid={pid} errno={errno}"
        );
        if pid > 0 {
            record_unretired_pid(pid);
        }
    }
}

/// Retry deferred child kills and Job-session refunds on the reaper worker.
fn retry_deferred_cleanup() {
    let pids: Vec<i32> = unretired_pids().iter().copied().collect();
    if !pids.is_empty() {
        for pid in pids {
            // The receiver may enqueue another cleanup while procd is slow.
            // Never retain the publication mutex across that provider call.
            if cleanup_failed_spawn(pid, terminate_pid).is_ok() {
                unretired_pids().remove(&pid);
            }
        }
        let guard = unretired_pids();
        // ORDERING: Release pairs with Acquire in `reap_children` once remaining pids are updated.
        HAS_UNRETIRED_PIDS.store(!guard.is_empty(), Ordering::Release);
    }
    if session_accounting::has_deferred() {
        session_accounting::retry_deferred();
    }
}

/// How soon after one reap round trip the next may start. Child exits are
/// visited at about this granularity, the same order as the idle interval the
/// loop used to observe them at.
// timing(pace): the one remaining timer-driven discovery in runtimed. A
// loader-spawned program is an independent root, not a `wait4` child, and no
// kernel or service notifies runtimed of its exit; see `reap_probe_deadline` for
// the exit-notification design that removes it.
const REAP_INTERVAL: Duration = Duration::from_millis(20);

/// Snapshot of PIDs currently tracked in `BrokerState::running` for the reaper
/// worker. Processes spawned via `loaderd` are independent roots (`parent == None`)
/// so the kernel can reclaim their slots immediately on exit without blocking on
/// `runtimed`; the reaper therefore checks tracked PIDs with a signal-0 liveness
/// probe in addition to `wait4`.
static TRACKED_RUNNING_PIDS: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

fn sync_tracked_running_pids(state: &BrokerState) {
    let mut tracked = TRACKED_RUNNING_PIDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    tracked.clear();
    tracked.extend(state.running.keys().copied());
}

fn snapshot_tracked_running_pids() -> Vec<i32> {
    TRACKED_RUNNING_PIDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Reap every child that has already exited and report `(pid, status)` for
/// each. Runs only on the reaper thread; it
/// is the only place the procd ownership round trip of `wait4` happens.
pub(super) fn collect_exited_children() -> Vec<(i32, i32)> {
    retry_deferred_cleanup();
    let mut exited = Vec::new();
    loop {
        let mut status = 0_i32;
        // SAFETY: raw `wait4(-1, WNOHANG)`; `status` is a live local i32 the kernel may
        // write, the rusage pointer is null (not requested), and WNOHANG keeps the
        // call nonblocking. Only children of this process can be reaped.
        let pid = unsafe {
            libc::syscall(
                libc::SYS_wait4 as libc::c_long,
                -1_i32,
                &mut status as *mut i32,
                libc::WNOHANG,
                std::ptr::null_mut::<libc::rusage>(),
            ) as i32
        };
        if pid > 0 {
            exited.push((pid, status));
            continue;
        }
        break;
    }
    for pid in snapshot_tracked_running_pids() {
        if pid <= 0 || exited.iter().any(|(existing, _)| *existing == pid) {
            continue;
        }
        // Probe the process, not the leader thread: other threads may still
        // run after the leader exits. tgkill(pid, pid, 0) would falsely
        // report ESRCH and release their session/Job accounting.
        // SAFETY: kill(positive_pid, 0) performs only an existence check.
        let rc = unsafe { libc::syscall(libc::SYS_kill as libc::c_long, pid, 0) as i32 };
        if rc < 0 && last_errno() == libc::ESRCH {
            // The process is gone, but a faulting child's wait status is
            // published by deferred kernel cleanup AFTER its task retires, so
            // the sweep above may have missed it. Never invent status 0
            // ("exited 0") for a child that still has a status coming.
            let mut status = 0_i32;
            // SAFETY: raw `wait4(pid, WNOHANG)`; `status` is a live local i32, the rusage
            // pointer is null, and the call is nonblocking and limited to our own child.
            let waited = unsafe {
                libc::syscall(
                    libc::SYS_wait4 as libc::c_long,
                    pid,
                    &mut status as *mut i32,
                    libc::WNOHANG,
                    std::ptr::null_mut::<libc::rusage>(),
                ) as i32
            };
            let errno = if waited < 0 { last_errno() } else { 0 };
            if let Some(entry) = vanished_pid_report(pid, waited, status, errno) {
                exited.push(entry);
            }
        }
    }
    exited
}

/// Decide what to report for a tracked pid whose thread no longer exists after
/// a targeted `wait4(pid, WNOHANG)`. `waited > 0` is the real status; `0` means
/// the child's terminal status is not published yet (retry next pass, do not
/// report); only `ECHILD` (not our child) falls back to an unknown status 0.
/// `wait4` cannot report a process runtimed is not the parent of (loader-spawned
/// apps are not wait children): the status exists but is not obtainable here.
const WAIT_STATUS_UNAVAILABLE: i32 = i32::MIN;

fn vanished_pid_report(pid: i32, waited: i32, status: i32, errno: i32) -> Option<(i32, i32)> {
    if waited > 0 {
        Some((waited, status))
    } else if waited == 0 {
        None
    } else if errno == libc::ECHILD {
        Some((pid, WAIT_STATUS_UNAVAILABLE))
    } else {
        None
    }
}

/// Human-readable decoding of a Linux wait status for the reap log.
fn wait_status_summary(status: i32) -> String {
    if status == WAIT_STATUS_UNAVAILABLE {
        return String::from("status unavailable (not a wait4 child)");
    }
    let signal = status & 0x7f;
    if signal == 0 {
        format!("exit({})", (status >> 8) & 0xff)
    } else if signal == 0x7f {
        format!("stopped({})", (status >> 8) & 0xff)
    } else {
        let core = if status & 0x80 != 0 { " core" } else { "" };
        format!("signal({signal}{core})")
    }
}

#[cfg(test)]
mod wait_status_tests {
    use super::{vanished_pid_report, wait_status_summary};

    #[test]
    fn signalled_status_is_not_reported_as_exit_zero() {
        assert_eq!(wait_status_summary(0x0b), "signal(11)");
        assert_eq!(wait_status_summary(0x8b), "signal(11 core)");
        assert_eq!(wait_status_summary(0x2a00), "exit(42)");
        assert_eq!(wait_status_summary(0), "exit(0)");
        assert_eq!(wait_status_summary(super::WAIT_STATUS_UNAVAILABLE), "status unavailable (not a wait4 child)");
    }

    #[test]
    fn vanished_pid_never_invents_a_clean_exit_while_status_is_pending() {
        assert_eq!(vanished_pid_report(111, 111, 0x0b, 0), Some((111, 0x0b)));
        assert_eq!(vanished_pid_report(111, 0, 0, 0), None);
        assert_eq!(vanished_pid_report(111, -1, 0, libc::ECHILD), Some((111, super::WAIT_STATUS_UNAVAILABLE)));
        assert_eq!(vanished_pid_report(111, -1, 0, libc::EINTR), None);
    }
}

pub(super) fn reap_children(state: &mut BrokerState) -> bool {
    // Deferred cleanup talks to rootd/procd. The reaper owns those waits;
    // this receiver only publishes work and consumes completed results.
    // ORDERING: Acquire pairs with Release stores in `record_unretired_pid`/`retry_deferred_cleanup`.
    let cleanup_pending =
        HAS_UNRETIRED_PIDS.load(Ordering::Acquire) || session_accounting::has_deferred();
    // A child is activated only after the loop records it in `running`, so an
    // empty owner set proves that there is nothing this process may reap.
    if state.running.is_empty()
        && !cleanup_pending
        && !state.child_reaper.as_ref().is_some_and(|r| r.busy())
    {
        return false;
    }
    // The wait itself never runs on this loop: collect what the reaper has
    // already found, and ask it again no more often than `REAP_INTERVAL`.
    let exited = match state.child_reaper.as_ref() {
        Some(reaper) => {
            let answer = reaper.poll();
            if reaper.disconnected() {
                // The old result channel is permanently closed. Treating
                // Disconnected like an empty poll used to leave outstanding
                // stuck and skip every future wait4, leaking exited clients
                // and the Job/session charges bound to their PIDs. Start a
                // fresh reaper; failed thread creation is retried without
                // doing its blocking provider calls on this receiver.
                debug_line("runtimed: child reaper worker disconnected; recreating");
                state.child_reaper =
                    super::offload::Offload::start("runtimed-reap", collect_exited_children);
                state.reap_due = state.child_reaper.is_none()
                    .then(|| Instant::now() + LAUNCH_WORKER_RETRY_BACKOFF);
            } else {
                let due = state.reap_due.is_none_or(|due| Instant::now() >= due);
                if due && !reaper.busy() && (!state.running.is_empty() || cleanup_pending) {
                    sync_tracked_running_pids(state);
                    if reaper.request() {
                        state.reap_due = Some(Instant::now() + REAP_INTERVAL);
                    }
                }
            }
            answer.unwrap_or_default()
        }
        None => {
            if state.reap_due.is_none_or(|due| Instant::now() >= due) {
                state.child_reaper =
                    super::offload::Offload::start("runtimed-reap", collect_exited_children);
                state.reap_due = state.child_reaper.is_none()
                    .then(|| Instant::now() + LAUNCH_WORKER_RETRY_BACKOFF);
            }
            Vec::new()
        }
    };
    let mut reaped_any = false;
    for (pid, status) in exited {
        reaped_any = true;
        if let Some(process) = super::session::remove_running_process(state, pid) {
            debug_line(
                format!(
                    "runtimed: reaped child pid={pid} status={status:#x} ({}) desktop_id={} exec={}",
                    wait_status_summary(status), process.desktop_file_id, process.exec
                )
                .as_str(),
            );
            if process.session_handle != 0 {
                release_failed_session(state, Some(process.session_handle));
            }
            if process.restart {
                super::socket::schedule_launch_retry(
                    state,
                    process.desktop_file_id.as_str(),
                    libc::ECHILD,
                );
            }
        }
    }
    if reaped_any {
        super::kvm_launch_desktop::on_process_reaped(state);
    }
    reaped_any
}

/// How long the broker may park before its own deadlines require a turn.
///
/// # What this is, and what it is not
/// Every *event* (an IPC request, a socket request, a worker completion) ends
/// the park itself - see `wake` - so this is not a polling interval and nothing
/// may be discovered through it. It is the soonest **deadline the broker has
/// promised to act on**: a retry backoff, a parked reply it owes by a time, the
/// next child-exit probe. Anything with a due time that is not folded in here
/// gets serviced late by however long the park happens to be - which is how a
/// parked console read could outlive its budget while the broker slept.
///
/// With no deadline at all the answer is [`IDLE_BACKSTOP`]: a liveness
/// ceiling, audited by the loop (a turn that finds work after a backstop expiry
/// is a lost wake and is reported), never a cadence.
pub(super) fn next_idle_delay(
    state: &BrokerState,
    earliest_watch_deadline: Option<Instant>,
) -> Duration {
    let now = Instant::now();
    // Only a deadline that is still in the future can shorten the wait.
    // Entries are never pruned once they lapse (a permanently failed or
    // dependency-blocked launch keeps its old deadline), and counting a lapsed
    // one as a zero delay turned every idle wait into the 1 ms kernel floor.
    let until = |deadline: Instant| deadline.checked_duration_since(now).filter(|d| !d.is_zero());
    let retry_delay = state
        .retry_after
        .values()
        .filter_map(|deadline| until(*deadline))
        .min()
        .unwrap_or(IDLE_BACKSTOP);
    let parked_read_delay = state
        .session_runtime
        .earliest_console_read_deadline()
        .map(|deadline| deadline.saturating_duration_since(now))
        .unwrap_or(IDLE_BACKSTOP);
    // Every reply this broker is holding owes its deadline to the wait, or the
    // broker can idle straight past a promise it made.
    let parked_graph_delay = state
        .session_runtime
        .earliest_console_graph_deadline()
        .map(|deadline| deadline.saturating_duration_since(now))
        .unwrap_or(IDLE_BACKSTOP);
    let parked_watch_delay = earliest_watch_deadline
        .map(|deadline| deadline.saturating_duration_since(now))
        .unwrap_or(IDLE_BACKSTOP);
    // Retry backoffs of the other owners. Each is a deadline the loop set for
    // itself, applied only while the owner is actually waiting on it.
    let owner_retry_delay = [
        (!state.launch_catalog_loaded)
            .then_some(state.launch_catalog_retry_after)
            .flatten(),
        (!state.qualification_catalog_resolved)
            .then_some(state.qualification_catalog_retry_after)
            .flatten(),
        state
            .launch_worker
            .is_none()
            .then_some(state.launch_worker_retry_at)
            .flatten(),
        state
            .terminate_worker
            .is_none()
            .then_some(state.terminate_worker_retry_at)
            .flatten(),
        super::kvm_launch_desktop::retry_deadline(state),
        reap_probe_deadline(state),
    ]
    .into_iter()
    .flatten()
    .filter_map(until)
    .min()
    .unwrap_or(IDLE_BACKSTOP);
    retry_delay
        .min(parked_read_delay)
        .min(parked_graph_delay)
        .min(parked_watch_delay)
        .min(owner_retry_delay)
        .min(IDLE_BACKSTOP)
}

/// Whether the broker must keep looking for exits: it has a child to watch, or
/// a failed spawn or session refund still owes its retry.
fn reap_probe_active(state: &BrokerState) -> bool {
    // ORDERING: Acquire pairs with Release stores in `record_unretired_pid`/`retry_deferred_cleanup`.
    !state.running.is_empty()
        || HAS_UNRETIRED_PIDS.load(Ordering::Acquire)
        || session_accounting::has_deferred()
}

/// The next time a child-exit probe is owed.
///
/// # Why this one is a cadence
/// Loader-spawned programs are independent roots, not `wait4` children, and the
/// kernel publishes no exit notification runtimed can wait on, so an exit is
/// only discoverable by probing. This is the single remaining timer-driven
/// *discovery* in the broker. The probe's completion does wake the loop (the
/// reaper is an `Offload`); only the decision to ask again is paced by
/// `REAP_INTERVAL`. A process-exit notification (follow-up) removes it.
fn reap_probe_deadline(state: &BrokerState) -> Option<Instant> {
    if state.child_reaper.as_ref().is_some_and(|reaper| reaper.busy()) {
        // The answer will wake the loop; nothing to time.
        return None;
    }
    reap_probe_active(state).then_some(state.reap_due).flatten()
}

pub(super) fn spawn_exec(
    exec_path: &str,
    argv: &[String],
    env: &[String],
    logical_admin: bool,
    weight_micros: u64,
    session_handle: u64,
    defer_start: bool,
    application_request: runtime_control::ApplicationRequest,
) -> Result<i32, i32> {
    spawn_exec_with_deadline(
        exec_path,
        argv,
        env,
        logical_admin,
        weight_micros,
        session_handle,
        defer_start,
        None,
        application_request,
    )
}

/// Developer-only caller lives behind RUSTOS_RUNTIME_MAPPING_PROBE. Exercise
/// the production authority/loader path, but never activate the admitted image.
pub(super) fn probe_suspended_image(exec_path: &str) -> Result<(), i32> {
    let deadline = runtime_control::monotonic_nanos()?
        .checked_add(rustos_user_abi::syscall::LOADER_APPLICATION_WORK_MAX_LEASE_MS * 1_000_000)
        .ok_or(libc::EOVERFLOW)?;
    let pid = spawn_exec_with_deadline(
        exec_path, &[exec_path.to_owned()], &[], false,
        DEFAULT_USER_TASK_WEIGHT_MICROS, 0, true, Some(deadline),
        runtime_control::ApplicationRequest::NONE,
    )?;
    if let Err(errno) = cleanup_failed_spawn(pid, terminate_pid) {
        // Never abandon an admitted suspended child on a refused cleanup.
        record_unretired_pid(pid);
        return Err(errno);
    }
    Ok(())
}

fn spawn_exec_with_deadline(
    exec_path: &str,
    argv: &[String],
    env: &[String],
    logical_admin: bool,
    weight_micros: u64,
    session_handle: u64,
    defer_start: bool,
    deadline_ns: Option<u64>,
    application_request: runtime_control::ApplicationRequest,
) -> Result<i32, i32> {
    boot_line(format!("runtimed: loader request begin exec={}", exec_path).as_str());
    let argv_storage = build_exec_argv(exec_path, argv)?;
    let env_storage = build_exec_env(env, logical_admin)?;
    let endpoint = lookup_loader_endpoint()?;
    let mut request = build_loader_spawn_request(
        exec_path,
        &argv_storage,
        &env_storage,
        logical_admin,
        weight_micros,
        session_handle,
        defer_start,
        deadline_ns,
        application_request,
    )?;
    // UI bootstrap keeps its existing short budget. Ordinary catalog work
    // lives on the launch worker and may collect a large immutable image;
    // each OPEN/POLL IPC is still short and the control loop never waits here.
    let budget_ms = if exec_path == UI_SERVER_EXEC_PATH {
        IPC_BOOT_CONTROL_HARD_LIMIT_MS
    } else {
        rustos_user_abi::syscall::LOADER_APPLICATION_WORK_MAX_LEASE_MS
    };
    let now = runtime_control::monotonic_nanos()?;
    let budget_end = now
        .checked_add(budget_ms * 1_000_000)
        .ok_or(libc::EOVERFLOW)?;
    request.deadline_ns = deadline_ns.unwrap_or(budget_end).min(budget_end);
    if now >= request.deadline_ns {
        return Err(libc::ETIMEDOUT);
    }
    let response: LoaderSpawnResponse =
        match rustos_svc_runtime::loader_client::call(endpoint as u64, &request, None) {
            Ok(response) => response,
            Err(errno) => {
                LOADER_ENDPOINT_CACHE.store(0, Ordering::Relaxed);
                return Err(errno);
            }
        };
    if response.version != LOADER_REQUEST_ABI_VERSION || response.op != LOADER_OP_SPAWN_EXEC {
        return Err(libc::EINVAL);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    let Ok(pid) = i32::try_from(response.pid) else {
        return Err(libc::EOVERFLOW);
    };
    boot_line(
        format!(
            "runtimed: loader request returned exec={} pid={}",
            exec_path, pid
        )
        .as_str(),
    );
    Ok(pid)
}

fn build_loader_spawn_request(
    exec_path: &str,
    argv: &[CString],
    env: &[CString],
    logical_admin: bool,
    weight_micros: u64,
    session_handle: u64,
    defer_start: bool,
    deadline_ns: Option<u64>,
    application_request: runtime_control::ApplicationRequest,
) -> Result<LoaderSpawnRequest, i32> {
    let canonical_exec_path = if exec_path.starts_with('/') {
        exec_path.to_owned()
    } else {
        format!("/{exec_path}")
    };
    let exec_bytes = canonical_exec_path.as_bytes();
    if exec_bytes.is_empty()
        || exec_bytes.len() > LOADER_SPAWN_EXEC_PATH_CAPACITY
        || exec_bytes.contains(&0)
    {
        return Err(libc::EINVAL);
    }
    let mut request = LoaderSpawnRequest {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_SPAWN_EXEC,
        flags: u32::from(logical_admin)
            | if defer_start {
                LOADER_SPAWN_FLAG_DEFER_START
            } else {
                0
            },
        console_session: session_handle,
        weight_micros: admitted_task_weight_micros(exec_path, weight_micros),
        exec_path_len: exec_bytes.len() as u32,
        argv_count: u16::try_from(argv.len()).map_err(|_| libc::E2BIG)?,
        env_count: u16::try_from(env.len()).map_err(|_| libc::E2BIG)?,
        requester_pid: u64::from(std::process::id()),
        application_request,
        ..LoaderSpawnRequest::default()
    };
    request.exec_path[..exec_bytes.len()].copy_from_slice(exec_bytes);
    request.argv_bytes_len =
        copy_cstring_blob(argv, &mut request.argv_bytes, LOADER_SPAWN_ARG_BYTES)?;
    request.env_bytes_len = copy_cstring_blob(env, &mut request.env_bytes, LOADER_SPAWN_ENV_BYTES)?;
    // Last fallible step: a rootd one-shot grant must not be orphaned by an
    // argument-size rejection above.
    request.scheduling_context =
        request_scheduling_context_authority(canonical_exec_path.as_str(), deadline_ns)?;
    Ok(request)
}

fn activate_spawned_process(pid: i32) -> Result<(), i32> {
    activate_spawned_process_with_deadline(pid, None)
}

pub(super) fn bounded_timeout_ms(deadline_ns: Option<u64>) -> Result<u64, i32> {
    match deadline_ns {
        None => Ok(IPC_BOOT_CONTROL_HARD_LIMIT_MS),
        Some(end) => rustos_user_abi::deadline::AbsoluteDeadline::at(end)
            .child_timeout_ms(
                runtime_control::monotonic_nanos()?,
                IPC_BOOT_CONTROL_HARD_LIMIT_MS,
            )
            .map_err(|_| libc::ETIMEDOUT),
    }
}

fn activate_spawned_process_with_deadline(pid: i32, deadline_ns: Option<u64>) -> Result<(), i32> {
    let request = LoaderSpawnRequest {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_ACTIVATE,
        target_pid: u64::try_from(pid).map_err(|_| libc::EINVAL)?,
        requester_pid: u64::from(std::process::id()),
        ..LoaderSpawnRequest::default()
    };
    let endpoint = lookup_loader_endpoint()?;
    let timeout_ms = bounded_timeout_ms(deadline_ns)?;
    let mut response = LoaderSpawnResponse::default();
    // SAFETY: `request` is readable for its exact size and `response` is writable for
    // its exact size, both live locals across the call; the bounded call keeps no
    // pointer after it returns and ends within `timeout_ms`.
    let call = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            SYS_RUSTOS_IPC_CALL_BOUNDED,
            endpoint as u64,
            (&request as *const LoaderSpawnRequest) as u64,
            size_of::<LoaderSpawnRequest>() as u64,
            (&mut response as *mut LoaderSpawnResponse) as u64,
            size_of::<LoaderSpawnResponse>() as u64,
            timeout_ms,
        )
    };
    if call < 0 {
        LOADER_ENDPOINT_CACHE.store(0, Ordering::Relaxed);
        return Err((-call) as i32);
    }
    if call as usize != size_of::<LoaderSpawnResponse>()
        || response.version != LOADER_REQUEST_ABI_VERSION
        || response.op != LOADER_OP_ACTIVATE
        || response.pid != i64::from(pid)
    {
        return Err(libc::EINVAL);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    boot_line(format!("runtimed: activated process pid={pid}").as_str());
    Ok(())
}

fn wait_for_service_endpoint(
    service_id: u64,
    pid: i32,
    deadline_ns: Option<u64>,
) -> Result<u64, i32> {
    let args = RustosIpcWaitServiceEndpointArgs {
        abi_version: IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION,
        service_id,
        expected_pid: u64::try_from(pid).map_err(|_| libc::EINVAL)?,
        timeout_ms: bounded_timeout_ms(deadline_ns)?,
        ..RustosIpcWaitServiceEndpointArgs::default()
    };
    // SAFETY: `args` is a fully initialized fixed ABI record that stays live for the
    // synchronous call; the kernel copies it by value and bounds the wait itself.
    let result = unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT as libc::c_long,
            (&args as *const RustosIpcWaitServiceEndpointArgs) as u64,
        ) as i64
    };
    let result = libc_syscall_status(result);
    if result < 0 {
        Err((-result) as i32)
    } else if result == 0 {
        Err(libc::ENOENT)
    } else {
        Ok(result as u64)
    }
}

fn copy_cstring_blob(values: &[CString], dest: &mut [u8], capacity: usize) -> Result<u32, i32> {
    let mut offset = 0usize;
    for value in values {
        let bytes = value.as_bytes();
        let next = offset
            .checked_add(bytes.len())
            .and_then(|value| value.checked_add(1))
            .ok_or(libc::E2BIG)?;
        if next > capacity || next > dest.len() {
            return Err(libc::E2BIG);
        }
        dest[offset..offset + bytes.len()].copy_from_slice(bytes);
        dest[offset + bytes.len()] = 0;
        offset = next;
    }
    u32::try_from(offset).map_err(|_| libc::E2BIG)
}

/// Runtime catalog metadata can request ordinary fair-share weight, but it
/// cannot grant strict System scheduling. The sole exception is the fixed UI
/// server executable, whose launch is created by the trusted session path and
/// whose exact value is pinned here. This prevents a writable/compromised
/// desktop entry from starving input, bootstrap, or recovery by requesting a
/// large `X-RustOS-WeightMicros` value.
fn admitted_task_weight_micros(exec_path: &str, weight_micros: u64) -> u64 {
    if exec_path == UI_SERVER_EXEC_PATH {
        return UI_SERVER_TASK_WEIGHT_MICROS;
    }
    let requested = if weight_micros == 0 {
        DEFAULT_USER_TASK_WEIGHT_MICROS
    } else {
        weight_micros
    };
    requested.clamp(
        MIN_EFFECTIVE_TASK_WEIGHT_MICROS,
        MAX_UNTRUSTED_TASK_WEIGHT_MICROS,
    )
}

pub(super) fn lookup_service_endpoint(service_id: u64) -> i64 {
    // SAFETY: raw lookup syscall taking one integer service id and no pointers.
    libc_syscall_status(unsafe {
        libc::syscall(
            SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT as libc::c_long,
            service_id,
        ) as i64
    })
}

fn lookup_loader_endpoint() -> Result<u64, i32> {
    let cached = LOADER_ENDPOINT_CACHE.load(Ordering::Relaxed);
    if cached != 0 {
        return Ok(cached);
    }
    let endpoint = lookup_service_endpoint(IPC_SERVICE_LOADERD);
    if endpoint < 0 {
        return Err((-endpoint) as i32);
    }
    let endpoint = endpoint as u64;
    if endpoint != 0 {
        LOADER_ENDPOINT_CACHE.store(endpoint, Ordering::Relaxed);
    }
    Ok(endpoint)
}

pub(super) fn loader_endpoint_ready() -> bool {
    lookup_loader_endpoint().is_ok()
}

pub(super) fn debug_line(message: &str) {
    super::debug_line(message);
}

pub(super) fn terminate_pid(pid: i32) -> Result<(), i32> {
    if pid <= 0 {
        return Err(libc::EINVAL);
    }
    // Send to the whole process even if its leader thread already exited.
    // SAFETY: kill(positive_pid, SIGKILL) targets the named process, not its caller's process group.
    let rc = unsafe { libc::syscall(libc::SYS_kill as libc::c_long, pid, libc::SIGKILL) as i32 };
    if rc < 0 {
        return Err(last_errno());
    }
    Ok(())
}

// --- console lifecycle (owned by runtimed's session policy endpoint) ---

fn allocate_console_session(state: &mut BrokerState) -> Result<u64, i32> {
    // Never wrap an externally visible session handle. A live or stale
    // capability must never alias the next launch through u64 wraparound.
    let session = state.next_session_handle.max(1);
    let next = session.checked_add(1).ok_or(libc::EOVERFLOW)?;
    // Atomicity at the loop-owned boundary: on denial, both the next handle
    // and session graph are unchanged. We do not spawn a child without a
    // matching owned console session.
    state.session_runtime.create_session(session)?;
    state.next_session_handle = next;
    Ok(session)
}

#[cfg(test)]
mod session_budget_tests {
    use super::*;

    #[test]
    fn exhausted_handle_space_refuses_without_reusing_an_old_session() {
        let mut state = BrokerState::default();
        state.next_session_handle = u64::MAX;
        assert_eq!(allocate_console_session(&mut state), Err(libc::EOVERFLOW));
        assert_eq!(state.next_session_handle, u64::MAX);
        assert!(state.session_runtime.sessions_is_empty_for_test());
    }

    #[test]
    fn session_allocation_is_monotonic_and_is_only_committed_on_success() {
        let mut state = BrokerState::default();
        let first = allocate_console_session(&mut state).unwrap();
        assert_ne!(first, 0);
        assert_eq!(state.next_session_handle, first + 1);
        state.session_runtime.remove_session(first);
        let next = allocate_console_session(&mut state).unwrap();
        assert_eq!(next, first + 1);
    }
}

fn build_exec_argv(exec_path: &str, argv: &[String]) -> Result<Vec<CString>, i32> {
    use super::MAX_EXEC_ARG_COUNT;
    if !valid_exec_text(exec_path, false) {
        return Err(libc::EINVAL);
    }
    if argv.len() > MAX_EXEC_ARG_COUNT {
        return Err(libc::E2BIG);
    }
    if argv.is_empty() {
        return CString::new(exec_path)
            .map(|value| vec![value])
            .map_err(|_| libc::EINVAL);
    }
    argv.iter()
        .map(|arg| {
            if !valid_exec_text(arg.as_str(), false) {
                return Err(libc::EINVAL);
            }
            CString::new(arg.as_str()).map_err(|_| libc::EINVAL)
        })
        .collect()
}

fn build_exec_env(extra_env: &[String], logical_admin: bool) -> Result<Vec<CString>, i32> {
    use runtime_control::{
        load_runtime_default_env, RuntimeEnvScope, DEFAULT_RUNTIME_ENV_REGISTRY_PATH,
    };
    let default_env =
        load_runtime_default_env(DEFAULT_RUNTIME_ENV_REGISTRY_PATH, RuntimeEnvScope::Runtime)
            .map_err(runtime_registry_errno)?;
    build_exec_env_with_defaults(
        extra_env,
        &default_env,
        &mut super::launch_profile::SystemLaunchHost::for_launch(logical_admin),
    )
}

/// Merges the catalog entry's environment over the registry defaults (entry
/// value wins, entry order first) and resolves the result against the launch's
/// session profile; see `launch_profile`. Both inputs are templates.
pub(super) fn build_exec_env_with_defaults(
    extra_env: &[String],
    default_env: &[String],
    host: &mut impl super::launch_profile::LaunchHost,
) -> Result<Vec<CString>, i32> {
    use super::MAX_EXEC_ENV_COUNT;
    if extra_env.len() > MAX_EXEC_ENV_COUNT {
        return Err(libc::E2BIG);
    }
    let mut env: Vec<&str> = Vec::with_capacity(extra_env.len().saturating_add(default_env.len()));
    for item in extra_env {
        if !valid_exec_text(item.as_str(), true) {
            return Err(libc::EINVAL);
        }
        env.push(item.as_str());
    }
    for item in default_env {
        if !valid_exec_text(item.as_str(), true) {
            return Err(libc::EINVAL);
        }
        push_env_if_missing(&mut env, item.as_str())?;
    }
    super::launch_profile::resolve_launch_env(&env, extra_env.len(), host)
}

fn push_env_if_missing<'a>(env: &mut Vec<&'a str>, item: &'a str) -> Result<(), i32> {
    use super::MAX_EXEC_ENV_COUNT;
    let key = env_key(item);
    if env.iter().any(|candidate| env_key(candidate) == key) {
        return Ok(());
    }
    if env.len() >= MAX_EXEC_ENV_COUNT {
        return Err(libc::E2BIG);
    }
    env.push(item);
    Ok(())
}

fn env_key(value: &str) -> &str {
    value.split_once('=').map(|(key, _)| key).unwrap_or(value)
}

fn runtime_registry_errno(error: std::io::Error) -> i32 {
    match error.raw_os_error() {
        Some(errno) if errno > 0 => errno,
        _ => libc::EIO,
    }
}

fn valid_exec_text(value: &str, require_env_assignment: bool) -> bool {
    use super::MAX_EXEC_TEXT_BYTES;
    if value.is_empty() || value.len() > MAX_EXEC_TEXT_BYTES {
        return false;
    }
    if !value
        .bytes()
        .all(|byte| matches!(byte, b' '..=b'~') && byte != b'\\')
    {
        return false;
    }
    !require_env_assignment || valid_env_assignment(value)
}

fn valid_env_assignment(value: &str) -> bool {
    let Some((key, _)) = value.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

pub(super) fn is_permanent_launch_failure(errno: i32) -> bool {
    matches!(
        errno,
        libc::EOPNOTSUPP | libc::ENOEXEC | libc::EINVAL | libc::ENOENT | libc::EACCES
    )
}

// Restore the kernel's negative-errno representation immediately after libc,
// before another syscall or logging can overwrite this thread's errno.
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

#[cfg(test)]
#[path = "spawn_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "launch_bookkeeping_tests.rs"]
mod launch_bookkeeping_tests;
