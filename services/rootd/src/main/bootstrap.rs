//! Bootstrap lease construction, core service spawning, and readiness polling.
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

pub(super) fn loader_realm_pending(leases: &[Lease]) -> bool {
    leases.iter().any(|lease| lease.service_id == IPC_SERVICE_LOADERD
        && lease.pid != 0 && lease.state == ROOTD_LEASE_STATE_RUNNING
        && !lease.application_realm_configured)
}

pub(super) fn supervisor_due_ns(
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

pub(super) fn lease(spec: BootstrapServiceSpec) -> Lease {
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

pub(super) fn post_init_lease(spec: PostInitServiceSpec) -> PostInitLease {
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

pub(super) fn create_rootd_endpoint() -> u64 {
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

pub(super) fn spawn_core_service_without_wait(lease: &mut Lease) {
    if service_ready(lease.service_id) {
        lease.state = ROOTD_LEASE_STATE_RUNNING;
        return;
    }
    if spawn_tracked_with_attempts(lease, BOOTSTRAP_SPAWN_MAX_ATTEMPTS).is_err() {
        fail_closed(b"rootd: fatal bootstrap service spawn failed\n");
    }
}

pub(super) fn spawn_tracked_with_attempts(lease: &mut Lease, max_attempts: u32) -> Result<(), i64> {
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

pub(super) fn spawn_exec(path: &'static [u8], weight_micros: u64, job_handle: u64, service: u64) -> Result<u64, i64> {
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
    Ok(result as u64)
}

pub(super) fn spawn_initd_via_loaderd(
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

pub(super) fn service_ready(service_id: u64) -> bool {
    if service_id == INITD_LEASE_ID {
        return false;
    }
    syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, service_id) > 0
}

pub(super) fn readiness_timeout_due(lease: &mut Lease, ready: bool) -> bool {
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

pub(super) fn supervise_core_readiness(leases: &mut [Lease], next_poll_ns: &mut u64) {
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

pub(super) fn supervise_core_readiness_with(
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

pub(super) fn service_dependencies_ready(index: usize) -> bool {
    let mask = BOOTSTRAP_MANIFEST[index].dependency_mask;
    (mask & DEP_SYSCALLD == 0 || service_ready(IPC_SERVICE_LINUX_SYSCALLD))
        && (mask & DEP_VFSD == 0 || service_ready(IPC_SERVICE_VFSD))
        && (mask & DEP_LOADERD == 0 || service_ready(IPC_SERVICE_LOADERD))
        && (mask & DEP_PAGERD == 0 || service_ready(IPC_SERVICE_PAGERD))
}

