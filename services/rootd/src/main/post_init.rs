//! Post-init service lease registration, reclamation, reporter auth, and payload utils.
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

pub(super) fn register_post_init_service_lease(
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

pub(super) fn validate_deferred_spawn_provenance(target_pid: u64, requester_pid: u64) -> Result<(), i32> {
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

pub(super) fn register_post_init_service_lease_with_provenance(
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
pub(super) fn fill_post_init_lease_snapshot_batch(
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

pub(super) fn query_post_init_lease<'a>(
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

pub(super) fn reclaim_post_init_lease(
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
pub(super) fn reclaim_post_init_lease_with(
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

pub(super) fn authorize_current_initd(leases: &[Lease], sender: IpcSenderIdentity) -> Result<(), i32> {
    let initd = lease_by_service_or_index(leases, INITD_LEASE_ID, INITD_LEASE_INDEX)?;
    if initd.pid == sender.pid && initd.state == ROOTD_LEASE_STATE_RUNNING {
        Ok(())
    } else {
        Err(13)
    }
}

pub(super) fn initd_manages_post_init_service(service_id: u64) -> bool {
    component_policy::reporter_service_id(service_id) == Some(INITD_LEASE_ID)
}

pub(super) fn authorize_post_init_lease_reporter(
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
pub(super) fn declared_reporter_is_live(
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

pub(super) fn post_init_lease_reporter_is_live(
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
pub(super) fn personality_principal(pid: u64) -> Result<rustos_component_model::personality::Principal, i32> {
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
pub(super) fn authorize_sender_slow_grant(
    leases: &[Lease],
    post_init: &[PostInitLease],
    sender: IpcSenderIdentity,
    operation: rustos_component_model::policy_ops::SlowBrokerOperation,
) -> Result<u64, i32> {
    authorize_sender_slow_grants(leases, post_init, sender, &[operation])
}

pub(super) fn authorize_sender_slow_grants(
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
pub(super) fn authorize_service_slow_grant(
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

pub(super) fn current_service_id_for_sender(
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

pub(super) fn service_name(path: &'static [u8]) -> &'static [u8] {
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

pub(super) fn copy_label(src: &[u8], dest: &mut [u8], len: &mut u16) {
    let count = src.len().min(dest.len());
    dest[..count].copy_from_slice(&src[..count]);
    *len = count as u16;
}

pub(super) fn write_manifest_payload(leases: &[Lease], dest: &mut [u8]) -> usize {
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

pub(super) fn write_payload_struct<T>(value: &T, dest: &mut [u8]) -> u32 {
    // SAFETY: `value` is a live `&T` and the view is exactly `size_of::<T>()` bytes,
    // read-only and copied immediately. Callers pass padding-free `repr(C)` wire
    // structs (CoreServiceLeaseWire, RustosSchedulingContextAuthority).
    let bytes = unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    let count = bytes.len().min(dest.len());
    dest[..count].copy_from_slice(&bytes[..count]);
    count as u32
}

pub(super) fn trim_nul(bytes: &[u8]) -> &[u8] {
    if bytes.last() == Some(&0) {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    }
}

