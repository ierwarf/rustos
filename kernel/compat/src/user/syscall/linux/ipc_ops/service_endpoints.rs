//! User IPC endpoint creation, coalescing notifications, and service lookup/wait syscalls.
//!
//! - **Owner:** `kernel-compat` owns the syscall envelopes for endpoint
//!   creation, notification grants, registration bridges, lookup, owner
//!   validation, and bounded wait-for-publication; the IPC runtime owns
//!   endpoint objects and `rootd` owns authorization policy.
//! - **Boundary:** user pointers, handle limits, service IDs, timeouts, and
//!   expected owner PIDs are untrusted and bounded before arming or lookup.
//! - **Lifecycle:** wait-for-publication arms the scheduler block before
//!   inserting the waiter, re-checks publication after arming, and removes
//!   both waiter and sleep timer on every exit path.
//! - **Concurrency:** publication notifications snapshot `(endpoint, owner)`
//!   together and never hold the registry lock across wake delivery.
//! - **Failure:** invalid ABI shapes, foreign owners, exiting targets, or
//!   expired wait deadlines fail with explicit Linux errnos.
//! - **Forbidden:** no unbounded service wait, no leaked waiter entry, and no
//!   notification grant for an out-of-range service slot.
//! - **Evidence:** `endpoint-lifecycle`, `root-authority`, and
//!   `service-call-authority`.

use super::*;

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_validate_service_owner(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let args: RustosIpcValidateServiceOwnerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != IPC_ABI_VERSION
            || args.reserved0 != 0
            || args.flags != 0
            || args.process_id == 0
            || args.reserved1 != 0
            || service_index(args.service_id).is_none()
        {
            return Err(LINUX_EINVAL);
        }
        if !process_owns_stable_live_service_endpoint(args.process_id, args.service_id) {
            return Err(LINUX_EPERM);
        }
        Ok(())
    })())
}


pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_endpoint_create() -> u64 {
    syscall_linux_rustos_ipc_endpoint_create_with_limits(
        rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES as u64,
        rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES as u64,
    )
}

/// Latches a coalescing notification on an endpoint the caller's process owns,
/// or one whose owner allowed a service the caller currently owns
/// (`SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW`), and wakes its parked receivers. It
/// never blocks, creates no reply and reads no user memory; a bounded receive
/// consumes it as an early `EAGAIN`.
pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_endpoint_notify(endpoint: u64) -> u64 {
    linux_unit_result((|| {
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let handle = KernelEndpointHandle::from_raw(endpoint);
        // Which of the owner's allowed services does the caller own right now?
        // Judged outside the endpoint slot guard, from the registry's stable
        // publication tuple, so a mutation in flight fails closed.
        let allowed = kernel_ipc_runtime::api::endpoint::notify_services(handle);
        let mut caller_services = 0u64;
        for service_id in (0..MAX_SERVICE_ENDPOINTS as u64).filter(|id| allowed & (1 << id) != 0) {
            if process_owns_stable_live_service_endpoint(process_id, service_id) {
                caller_services |= 1 << service_id;
            }
        }
        let wake = kernel_ipc_runtime::api::endpoint::notify_endpoint(
            handle,
            process_id,
            caller_services,
        )
        .map_err(ipc_error_to_linux_errno)?;
        let mut woke = false;
        for task_id in wake.receivers() {
            // A receiver that is not yet committed to blocking withdraws its arm
            // here and re-reads the latch; one already woken is a no-op.
            woke |= multitask::wake_task(*task_id);
        }
        if woke {
            multitask::request_deferred_reschedule();
        }
        Ok(())
    })())
}

/// Wake the currently published root supervisor after lifecycle or service
/// endpoint evidence is published. Snapshot endpoint and owner together; endpoint generation and owner
/// checks in the IPC runtime prevent a stale snapshot from notifying a reused
/// handle. A replacement rootd drains its queue on startup.
pub(in crate::user::syscall::linux) fn notify_rootd_supervisor() {
    let index = linux_abi::IPC_SERVICE_ROOTD as usize;
    let Some(publication) = stable_published_service_endpoint(index) else { return; };
    let Ok(wake) = kernel_ipc_runtime::api::endpoint::notify_endpoint(
        KernelEndpointHandle::from_raw(publication.endpoint), publication.owner, 0,
    ) else { return; };
    let mut woke = false;
    for task_id in wake.receivers() {
        woke |= multitask::wake_task(*task_id);
    }
    if woke { multitask::request_deferred_reschedule(); }
}

/// Latches the coalescing notification on `endpoint` as its owner process
/// `owner_pid` and wakes its parked receivers. For kernel-originated edges
/// (memory pressure) from a normal-context task that holds no lock: the
/// endpoint generation and owner checks fail a stale registration closed
/// instead of notifying a reused handle. Never blocks.
pub(crate) fn notify_owned_endpoint(endpoint: u64, owner_pid: u64) -> Result<(), i64> {
    let wake = kernel_ipc_runtime::api::endpoint::notify_endpoint(
        KernelEndpointHandle::from_raw(endpoint),
        owner_pid,
        0,
    )
    .map_err(ipc_error_to_linux_errno)?;
    let mut woke = false;
    for task_id in wake.receivers() {
        woke |= multitask::wake_task(*task_id);
    }
    if woke {
        multitask::request_deferred_reschedule();
    }
    Ok(())
}

/// Lets the process owning service `service_id` notify `endpoint`; owner only.
pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_endpoint_notify_allow(endpoint: u64, service_id: u64) -> u64 {
    linux_unit_result((|| {
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        service_index(service_id).ok_or(LINUX_EINVAL)?;
        kernel_ipc_runtime::api::endpoint::allow_notify_service(
            KernelEndpointHandle::from_raw(endpoint),
            process_id,
            service_id,
        )
        .map_err(ipc_error_to_linux_errno)
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_endpoint_create_with_limits(bytes: u64, handles: u64) -> u64 {
    linux_result((|| {
        let (bytes, handles) = (
            usize::try_from(bytes).map_err(|_| LINUX_EINVAL)?,
            usize::try_from(handles).map_err(|_| LINUX_EINVAL)?,
        );
        if bytes == 0
            || bytes > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES
            || handles > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES
        {
            return Err(LINUX_EINVAL);
        }
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        ipc_trace!("ipc endpoint create: process={}", process_id);
        // Bill the endpoint's reserved queues to the caller's Job; a process with
        // no resolvable job (exiting) falls back to the unbilled owner path.
        let endpoint = kernel_ipc_runtime::api::endpoint::create_for_process_with_limits(
            process_id,
            bytes,
            handles,
            multitask::process_job(process_id).map(|job| job.charge_group()),
        )
        .map_err(ipc_error_to_linux_errno)?;
        ipc_trace!(
            "ipc endpoint created: process={} endpoint={}",
            process_id,
            endpoint.raw()
        );
        Ok(endpoint.raw())
    })())
}

// RING3-MIGRATION-REFERENCE START: rootd should own service endpoint
// registration, lookup, and capability assignment. Ring0 keeps this bridge
// only while core services still register directly with the IPC substrate.

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_register_linux_syscall_endpoint(endpoint: u64) -> u64 {
    linux_unit_result(if endpoint == 0 {
        Err(LINUX_EINVAL)
    } else {
        register_service_endpoint_publication(linux_abi::IPC_SERVICE_LINUX_SYSCALLD, endpoint)
    })
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_register_service_endpoint(
    service_id: u64,
    endpoint: u64,
) -> u64 {
    linux_unit_result(if endpoint == 0 {
        revoke_service_endpoint_publication(service_id)
    } else {
        register_service_endpoint_publication(service_id, endpoint)
    })
}


pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_lookup_service_endpoint(service_id: u64) -> u64 {
    ipc_trace!("ipc lookup service endpoint: service={}", service_id);
    linux_result((|| {
        // Rootd is the authorization broker for service lookup, so its own
        // endpoint must remain directly discoverable as bootstrap substrate.
        if service_id != linux_abi::IPC_SERVICE_ROOTD {
            if let Some(endpoint) = current_process_granted_service_endpoint(service_id)? {
                return Ok(endpoint);
            }
            if !current_process_can_lookup_service_endpoint() {
                authorize_service_lookup(service_id)?;
            }
        }
        grant_current_process_service_call(service_id, None)
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_wait_service_endpoint(args_ptr: u64) -> u64 {
    let args: RustosIpcWaitServiceEndpointArgs = match read_user_struct_as(args_ptr) {
        Ok(args) => args,
        Err(errno) => return linux_errno(errno),
    };
    let any_owner = args.flags == rustos_user_abi::syscall::IPC_WAIT_SERVICE_ENDPOINT_FLAG_ANY_OWNER;
    if args.abi_version != IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION
        || args.reserved0 != 0
        || (args.flags != 0 && !any_owner)
        || service_index(args.service_id).is_none()
        || (args.expected_pid == 0) != any_owner
        || args.timeout_ms == 0
        || args.timeout_ms > IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS
    {
        return linux_errno(LINUX_EINVAL);
    }
    let authorize = || {
        if args.service_id == linux_abi::IPC_SERVICE_ROOTD
            || current_process_can_lookup_service_endpoint()
        {
            Ok(())
        } else {
            authorize_service_lookup(args.service_id)
        }
    };
    if let Err(errno) = authorize() {
        return linux_errno(errno);
    }
    let expected_exit = || !any_owner && multitask::is_user_process_exiting(args.expected_pid);

    let Some(task_id) = multitask::current_task_id() else {
        return linux_errno(LINUX_EINVAL);
    };
    let deadline_at = service_ipc_deadline_after(args.timeout_ms);

    loop {
        // This deadline must enclose the successful-registry / failed-grant
        // retry as well as the ordinary wait path. A live endpoint whose grant
        // repeatedly races revocation otherwise loops forever on EAGAIN,
        // without reaching the timeout check further below.
        if expected_exit() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ESRCH);
        }
        if deadline_at.reached() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ETIMEDOUT);
        }
        match service_endpoint_for_expected_process(args.service_id, args.expected_pid) {
            Ok(Some(publication)) => {
                if let Err(errno) = authorize() {
                    return linux_errno(errno);
                }
                let endpoint = match grant_current_process_service_call(args.service_id, Some(publication)) {
                    Ok(endpoint) => endpoint,
                    Err(LINUX_EAGAIN) => {
                        // A generation change is not a busy-loop exemption:
                        // let the publishing CPU finish its registry transaction.
                        multitask::yield_now();
                        continue;
                    },
                    Err(LINUX_ESRCH) if any_owner => continue,
                    Err(errno) => return linux_errno(errno),
                };
                remove_service_endpoint_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return endpoint;
            }
            Ok(None) => {}
            Err(errno) => return linux_errno(errno),
        }
        if expected_exit() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ESRCH);
        }
        if deadline_at.reached() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ETIMEDOUT);
        }
        if !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(task_id) {
                return linux_errno(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !register_service_endpoint_waiter(ServiceEndpointWaiter {
            task_id,
            service_id: args.service_id,
            expected_pid: args.expected_pid,
        }) {
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_EBUSY);
        }

        // Close the register-before-sleep race: endpoint registration may
        // have completed between the first check and waiter insertion.
        match service_endpoint_for_expected_process(args.service_id, args.expected_pid) {
            Ok(Some(_)) => {
                remove_service_endpoint_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                continue;
            }
            Ok(None) => {}
            Err(errno) => {
                remove_service_endpoint_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                return linux_errno(errno);
            }
        }
        if expected_exit() || deadline_at.reached() {
            remove_service_endpoint_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline_at) {
            remove_service_endpoint_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                remove_service_endpoint_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return linux_errno(LINUX_EINVAL);
            }
        }
        remove_service_endpoint_waiter(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
    }
}

fn service_endpoint_for_expected_process(
    service_id: u64,
    expected_pid: u64,
) -> Result<Option<(u64, u64, u64)>, i64> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held; Acquire pairs with the Release endpoint publication.
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    if endpoint == 0 {
        return Ok(None);
    }
    // ORDERING: lock held, so no re-registration interleaves; Acquire pairs with
    // the Release owner store.
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    if expected_pid != 0 && owner != expected_pid {
        return Err(LINUX_EBUSY);
    }
    if multitask::is_user_process_exiting(owner) {
        return if expected_pid == 0 { Ok(None) } else { Err(LINUX_ESRCH) };
    }
    // ORDERING: the registry lock also pins the epoch to this endpoint and
    // owner. A withdraw/re-publish of the same endpoint must recheck policy.
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    Ok(Some((endpoint, owner, epoch)))
}
