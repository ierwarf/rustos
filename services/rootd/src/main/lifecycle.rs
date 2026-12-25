//! Lifecycle exit draining, orphan adoption grace, health, and endpoint revocation.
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

pub(super) fn drain_lifecycle_events(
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
                if lease.service_id == IPC_SERVICE_SESSION_RUNTIME {
                    // Sessiond's authority has ended. All outstanding
                    // client-Job charges are retired immediately, including
                    // clients whose process-exit notification arrived earlier.
                    service_checkpoints.sessions.owner_exited(
                        event.pid,
                        |job, provider, token| jobs::release_client_session(job, provider, token)
                            .map(|_| ())
                            .map_err(|err| err as i32),
                    ).unwrap_or_else(|_| {
                        fail_closed(b"rootd: fatal runtimed charge settlement failed\n")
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
pub(super) fn adopt_running_bootstrap_services(leases: &[Lease], store: &mut ServiceCheckpointStore) {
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
pub(super) fn supervise_update_deadlines(store: &mut ServiceCheckpointStore) {
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    for service in store.updates.expired(now_ns).into_iter().flatten() {
        let _ = service;
        debug_line(b"rootd: image trial deadline expired; rollback required\n");
    }
}

pub(super) fn supervise_service_health(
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
        if service == IPC_SERVICE_SESSION_RUNTIME {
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
pub(super) fn orphan_post_init_dependents(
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
pub(super) fn adopt_orphaned_post_init_lease(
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
pub(super) fn supervise_orphaned_post_init(post_init_leases: &mut [PostInitLease], now_ns: u64) {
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

pub(super) fn supervise_orphaned_post_init_with(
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

pub(super) fn revoke_post_init_dependents(post_init_leases: &mut [PostInitLease], reporter_pid: u64) {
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
pub(super) fn collect_post_init_descendants(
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

pub(super) fn revoke_post_init_dependents_with(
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

pub(super) fn revoke_service_endpoint(service_id: u64) -> Result<(), i32> {
    let status = syscall2(SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT, service_id, 0);
    if status < 0 {
        Err((-status) as i32)
    } else {
        Ok(())
    }
}

