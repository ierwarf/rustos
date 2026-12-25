//! Bounded restart backoff, cooperative loaderd spawning, and deferred activation.
//!
//! - **Owner:** `rootd` owns the root service-authority graph and policy.
//! - **Boundary:** Kernel-stamped sender identity, loader results, child exits,
//!   readiness claims, and checkpoint records are untrusted until exact lease
//!   and generation admission.
//! - **Lifecycle:** Seal bootstrap owner, supervise core and post-init leases,
//!   revoke on exit, reconcile checkpoints/health, and fail closed on root loss.
//! - **Concurrency:** No local policy/state lock is held across discovery or
//!   synchronous service IPC; nested loader calls use the static worker mailbox.
//! - **Failure:** Malformed requests, foreign reporters, stale generations, and
//!   exhausted restart budgets return explicit errors or terminate cleanly.
//! - **Forbidden:** No executable-path authority, PID-only lease, infinite
//!   wait, undeclared bootstrap dependency, or weaker fallback service.
//! - **Evidence:** `service-bootstrap`, `service-restart`,
//!   `post-init-service-authority`, and `root-authority`.

use super::*;

pub(super) fn restart_failed_leases(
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
pub(super) const RESTART_BUDGET_MAX: u32 = 3;

/// Credit rule for the restart budget. A lease that stays `RUNNING` for
/// `SERVICE_HEALTHY_FORGIVENESS_MS` since it was first observed running with a
/// partly spent budget gets the full budget back; any other state restarts the
/// observation, so a crash loop (short incarnations) still exhausts and a
/// terminal `FAILED` lease is never revived. Returns whether it replenished.
pub(super) fn replenish_healthy_budget(lease: &mut Lease, now_ns: u64) -> bool {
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
pub(super) enum RestartError {
    DependenciesNotReady,
    Failed(i64),
}

impl From<i64> for RestartError {
    fn from(errno: i64) -> Self {
        Self::Failed(errno)
    }
}

pub(super) fn account_restart_error(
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
pub(super) const RESTART_RETIRE_RETRY_MAX: u32 = 64;

/// Retire the lease's job before a respawn attempt. Returns `false` when the
/// kill was only partial (`EBUSY`) and the attempt should be retried after the
/// backoff without spending `restart_budget`. Other errors, and `EBUSY` beyond
/// the retry cap, proceed so the restart path charges the budget as a failure.
pub(super) fn restart_retire_gate(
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

pub(super) fn restart_deadline_ns(now_ns: &mut Option<u64>, backoff_ms: u32) -> u64 {
    let now = *now_ns.get_or_insert_with(rustos_svc_runtime::syscall::monotonic_nanos);
    now.saturating_add(u64::from(backoff_ms) * 1_000_000).max(1)
}

pub(super) fn cleanup_failed_restart_activation(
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

pub(super) fn cleanup_failed_initial_activation(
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
pub(super) fn bootstrap_idle_boundary(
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
pub(super) fn bootstrap_idle_ms(leases: &[Lease], core_readiness_ns: u64, now_ns: u64) -> u64 {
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

pub(super) fn restart_lease(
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

pub(super) fn spawn_exec_via_loaderd_cooperative(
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

pub(super) fn with_loader_supervision(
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
pub(super) fn submit_loader_work(endpoint: u64, job: LoaderJob) -> Result<(), i64> {
    // Only the supervisor can start or submit from this call path. The static
    // worker lives until process exit and never borrows the supervisor stack.
    // ORDERING: Acquire pairs with the Release store that binds the worker endpoint.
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
pub(super) fn submit_loader_work(_endpoint: u64, _job: LoaderJob) -> Result<(), i64> { Err(38) }

#[cfg(not(test))]
pub(super) extern "C" fn loader_worker_entry() -> ! {
    // ORDERING: Acquire observes the published rootd endpoint before worker work.
    let endpoint = LOADER_WORKER_ENDPOINT.load(Ordering::Acquire);
    loop {
        // Sample before inspecting the queue: a submission after either read
        // is visible in the mailbox or makes the kernel futex compare fail.
        // ORDERING: Acquire pairs with the Release fetch_add before futex wake.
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

pub(super) fn spawn_exec_via_loaderd_blocking(path: &'static [u8], weight_micros: u64, job_handle: u64) -> Result<u64, i64> {
    let expected_job = jobs::info(job_handle)?.id;
    let endpoint = syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, IPC_SERVICE_LOADERD);
    if endpoint <= 0 {
        return Err(if endpoint < 0 { -endpoint } else { 11 });
    }
    let path = trim_nul(path);
    if path.is_empty() || path.len() >= LOADER_SPAWN_ARG_BYTES {
        return Err(22);
    }
    // SAFETY: only the private loader worker uses this request buffer,
    // and the one-slot mailbox admits just one operation.
    let request = unsafe { &mut *SUPERVISOR_LOADER_REQUEST.0.get() };
    *request = LoaderSpawnRequest::SPAWN;
    set_spawn_path(request, path).map_err(i64::from)?;
    let requester_pid = syscall0(SYS_GETPID);
    if requester_pid <= 0 {
        return Err(22);
    }
    request.requester_pid = requester_pid as u64;
    let canonical_path = &request.exec_path[..request.exec_path_len as usize];
    request.scheduling_context = register_scheduling_context_authority(
        canonical_path,
        request.requester_pid,
        scheduling_context_policy_for_exec(canonical_path),
    )
    .map_err(i64::from)?;
    request.flags = SPAWN_FLAG_LOGICAL_ADMIN as u32 | LOADER_SPAWN_FLAG_DEFER_START;
    request.weight_micros = weight_micros;
    request.argv_count = 1;
    request.argv_bytes_len = pack_cstrings([path], &mut request.argv_bytes).map_err(i64::from)?;

    // SAFETY: only the private loader worker uses this response buffer,
    // and the blocking call returns before the next job.
    let response = unsafe { &mut *SUPERVISOR_LOADER_RESPONSE.0.get() };
    *response = LoaderSpawnResponse::EMPTY;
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

pub(super) fn activate_own_deferred_exec(pid: u64) -> Result<(), i64> {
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

