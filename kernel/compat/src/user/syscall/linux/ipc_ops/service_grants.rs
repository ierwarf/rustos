//! Service-endpoint call grants, authorization cache, waiter table, and epoch rules.
//!
//! - **Owner:** `kernel-compat` owns per-process service-call grant records,
//!   the direct-mapped grant cache, waiter registrations, and endpoint
//!   authorization decisions; `rootd` owns the underlying routing policy.
//! - **Boundary:** endpoint handles, service IDs, and caller process IDs are
//!   untrusted inputs validated against the published registry snapshot.
//! - **Lifecycle:** grants bind `(process_id, service_id, endpoint_epoch)` and
//!   are invalidated by epoch advancement on revoke or process exit.
//! - **Concurrency:** registry mutation holds `SERVICE_ENDPOINT_REGISTRY_MUTATION`;
//!   `SERVICE_CALL_GRANTS` and `SERVICE_ENDPOINT_WAITERS` hold narrower locks and
//!   cached `(epoch, pid)` words publish with Release/Acquire pairing.
//! - **Failure:** unknown services, exiting owners, stale rootd epochs, or
//!   ungranted endpoints fail closed with explicit Linux errnos.
//! - **Forbidden:** no wildcard grant, no epoch wrap to zero, and no cross-epoch
//!   cached authorization hit.
//! - **Evidence:** `service-call-authority`, `root-authority`, and
//!   `endpoint-lifecycle`.

use super::*;

pub(in crate::user::syscall::linux) fn record_service_endpoint_milestone(
    name: &'static str,
    service_id: u64,
    process_id: u64,
    endpoint_or_status: u64,
) {
    debug::record_milestone(
        debug::LogCategory::Compat,
        name,
        service_id,
        ((process_id & 0xffff_ffff) << 32) | (endpoint_or_status & 0xffff_ffff),
    );
}

#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) struct ServiceEndpointWaiter {
    pub(in crate::user::syscall::linux) task_id: u64,
    pub(in crate::user::syscall::linux) service_id: u64,
    pub(in crate::user::syscall::linux) expected_pid: u64,
}

pub(in crate::user::syscall::linux) struct ServiceEndpointWaiterTable {
    slots: Vec<ServiceEndpointWaiter>,
}

impl ServiceEndpointWaiterTable {
    pub(in crate::user::syscall::linux) const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub(in crate::user::syscall::linux) fn register(&mut self, waiter: ServiceEndpointWaiter) -> bool {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|current| current.task_id == waiter.task_id)
        {
            *slot = waiter;
            return true;
        }
        if self.slots.try_reserve(1).is_err() {
            return false;
        }
        self.slots.push(waiter);
        true
    }

    fn remove_task(&mut self, task_id: u64) -> usize {
        let before = self.slots.len();
        self.slots.retain(|waiter| waiter.task_id != task_id);
        before - self.slots.len()
    }

    pub(in crate::user::syscall::linux) fn take_matching(
        &mut self,
        mut predicate: impl FnMut(ServiceEndpointWaiter) -> bool,
    ) -> Vec<u64> {
        let mut tasks = Vec::new();
        let mut idx = 0usize;
        while idx < self.slots.len() {
            if predicate(self.slots[idx]) {
                tasks.push(self.slots.swap_remove(idx).task_id);
            } else {
                idx += 1;
            }
        }
        tasks
    }
}

#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) struct ServiceCallGrant {
    process_id: u64,
    service_id: u64,
    endpoint_epoch: u64,
}

impl ServiceCallGrant {
    pub(in crate::user::syscall::linux) const fn empty() -> Self {
        Self {
            process_id: 0,
            service_id: 0,
            endpoint_epoch: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) struct ServiceCapabilityAuthorization {
    pub(in crate::user::syscall::linux) capability: ServiceCapabilitySet,
    pub(in crate::user::syscall::linux) rootd_epoch: Option<u64>,
}

#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) struct PublishedServiceEndpoint {
    pub(in crate::user::syscall::linux) endpoint: u64,
    pub(in crate::user::syscall::linux) owner: u64,
    pub(in crate::user::syscall::linux) epoch: u64,
}

static SERVICE_ENDPOINT_WAITERS: TrackedSpinLock<
    ServiceEndpointWaiterTable,
    { LockClass::ServiceEndpointWaiter as u8 },
> = TrackedSpinLock::new(ServiceEndpointWaiterTable::new());

pub(in crate::user::syscall::linux) fn rootd_bootstrap_owner_allows(sealed_owner: u64, candidate: u64) -> bool {
    candidate != 0 && (sealed_owner == 0 || sealed_owner == candidate)
}

pub(in crate::user::syscall::linux) fn record_service_call_grant(
    grants: &mut [ServiceCallGrant],
    process_id: u64,
    service_id: u64,
    endpoint_epoch: u64,
) -> Result<(), i64> {
    if process_id == 0 || endpoint_epoch == 0 {
        return Err(LINUX_EINVAL);
    }
    if let Some(grant) = grants
        .iter_mut()
        .find(|grant| grant.process_id == process_id && grant.service_id == service_id)
    {
        grant.endpoint_epoch = endpoint_epoch;
        return Ok(());
    }
    let Some(grant) = grants.iter_mut().find(|grant| grant.process_id == 0) else {
        return Err(LINUX_ENOSPC);
    };
    *grant = ServiceCallGrant {
        process_id,
        service_id,
        endpoint_epoch,
    };
    Ok(())
}

pub(in crate::user::syscall::linux) fn has_service_call_grant(
    grants: &[ServiceCallGrant],
    process_id: u64,
    service_id: u64,
    endpoint_epoch: u64,
) -> bool {
    process_id != 0
        && endpoint_epoch != 0
        && grants.iter().any(|grant| {
            grant.process_id == process_id
                && grant.service_id == service_id
                && grant.endpoint_epoch == endpoint_epoch
        })
}

pub(in crate::user::syscall::linux) fn clear_service_call_grants(grants: &mut [ServiceCallGrant], process_id: u64) {
    for grant in grants
        .iter_mut()
        .filter(|grant| grant.process_id == process_id)
    {
        *grant = ServiceCallGrant::empty();
    }
}

pub(in crate::user::syscall::linux) fn rootd_authorization_epoch_matches(
    expected_epoch: u64,
    endpoint: u64,
    owner: u64,
    current_epoch: u64,
    owner_exiting: bool,
) -> bool {
    endpoint != 0
        && owner != 0
        && current_epoch == expected_epoch
        && expected_epoch != 0
        && !owner_exiting
}

/// Called only while `SERVICE_ENDPOINT_REGISTRY_MUTATION` is held.
pub(in crate::user::syscall::linux) fn service_authorization_is_current(authorization: ServiceCapabilityAuthorization) -> bool {
    let Some(expected_epoch) = authorization.rootd_epoch else {
        return true;
    };
    let index = linux_abi::IPC_SERVICE_ROOTD as usize;
    // ORDERING: caller holds the registry lock; Acquire pairs with the Release
    // publication stores (owner before endpoint) for a coherent pair.
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    rootd_authorization_epoch_matches(
        expected_epoch,
        endpoint,
        owner,
        // ORDERING: Acquire pairs with advance_service_endpoint_epoch's Release store;
        // the value is compared with the epoch rootd's authorization captured.
        SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire),
        multitask::is_user_process_exiting(owner),
    )
}

pub(in crate::user::syscall::linux) fn validate_endpoint_publication_owner(endpoint: u64, process_id: u64) -> Result<(), i64> {
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(
        KernelEndpointHandle::from_raw(endpoint),
        process_id,
    )
    .map_err(ipc_error_to_linux_errno)
}

pub(in crate::user::syscall::linux) fn grant_current_process_service_call(
    service_id: u64,
    expected_publication: Option<(u64, u64, u64)>,
) -> Result<u64, i64> {
    let Some(index) = service_index(service_id) else {
        return Err(LINUX_EINVAL);
    };
    let Some(process_id) = multitask::current_user_process_id() else {
        return Err(LINUX_EINVAL);
    };
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held, so no publish/revoke interleaves; Acquire pairs with
    // the Release publication stores (epoch, caps, owner, endpoint last).
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    if expected_publication.is_some_and(|expected| expected != (endpoint, owner, epoch)) {
        return Err(LINUX_EAGAIN);
    }
    if endpoint == 0 || owner == 0 || epoch == 0 {
        return Err(if expected_publication.is_some() {
            LINUX_EAGAIN
        } else {
            LINUX_ENOSYS
        });
    }
    if multitask::is_user_process_exiting(owner) {
        return Err(LINUX_ESRCH);
    }
    {
        let mut grants = SERVICE_CALL_GRANTS.lock();
        record_service_call_grant(grants.as_mut_slice(), process_id, service_id, epoch)?;
    }
    cache_service_grant(index, process_id, epoch);
    Ok(endpoint)
}

pub(in crate::user::syscall::linux) fn current_process_granted_service_endpoint(service_id: u64) -> Result<Option<u64>, i64> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
    let Some(publication) = stable_published_service_endpoint(index) else {
        return Err(LINUX_ENOSYS);
    };
    if publication.owner == process_id || service_grant_cached(index, process_id, publication.epoch)
    {
        return Ok(Some(publication.endpoint));
    }
    let granted = {
        let grants = SERVICE_CALL_GRANTS.lock();
        has_service_call_grant(grants.as_slice(), process_id, service_id, publication.epoch)
    };
    if !granted {
        return Ok(None);
    }
    cache_service_grant(index, process_id, publication.epoch);
    Ok(Some(publication.endpoint))
}

pub(in crate::user::syscall::linux) fn authorize_current_process_ipc_call(
    endpoint: u64,
) -> Result<(multitask::RetainedCurrentUserAddressSpace, Option<u64>), i64> {
    if endpoint == 0 {
        return Err(LINUX_EINVAL);
    }
    let retained_mm =
        usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
    let service = authorize_ipc_call_for_process(endpoint, retained_mm.process_id())?;
    Ok((retained_mm, service))
}

/// Shared authority transaction for buffer and register IPC. No user-memory
/// bind is needed to authorize an endpoint for an exact live Current process.
pub(in crate::user::syscall::linux) fn authorize_ipc_call_for_process(endpoint: u64, process_id: u64) -> Result<Option<u64>, i64> {
    if endpoint == 0 {
        return Err(LINUX_EINVAL);
    }
    for index in 0..MAX_SERVICE_ENDPOINTS {
        // Cheap prefilter: the stable snapshot below also checks the owner's
        // exit state, which only matters for the slot that names this endpoint.
        if SERVICE_ENDPOINTS[index].load(Ordering::Relaxed) != endpoint {
            continue;
        }
        let Some(publication) = stable_published_service_endpoint(index) else {
            continue;
        };
        if publication.endpoint != endpoint {
            continue;
        }
        if publication.owner == process_id
            || service_grant_cached(index, process_id, publication.epoch)
        {
            return Ok(Some(index as u64));
        }
        let granted = {
            let grants = SERVICE_CALL_GRANTS.lock();
            has_service_call_grant(
                grants.as_slice(),
                process_id,
                index as u64,
                publication.epoch,
            )
        };
        if !granted {
            return Err(LINUX_EACCES);
        }
        cache_service_grant(index, process_id, publication.epoch);
        return Ok(Some(index as u64));
    }
    validate_endpoint_publication_owner(endpoint, process_id)
        .map_err(|_| LINUX_EACCES)
        .map(|_| None)
}

/// One cache word for an exact `(process, epoch)` grant; `None` when either is
/// zero or does not fit, in which case the grant table stays the only path.
pub(in crate::user::syscall::linux) const fn packed_service_grant(process_id: u64, endpoint_epoch: u64) -> Option<u64> {
    if process_id == 0
        || endpoint_epoch == 0
        || process_id > u32::MAX as u64
        || endpoint_epoch > u32::MAX as u64
    {
        return None;
    }
    Some((endpoint_epoch << 32) | process_id)
}

pub(in crate::user::syscall::linux) fn service_grant_cached(index: usize, process_id: u64, endpoint_epoch: u64) -> bool {
    let Some(key) = packed_service_grant(process_id, endpoint_epoch) else {
        return false;
    };
    // ORDERING: Acquire pairs with the Release publication of a recorded grant.
    SERVICE_GRANT_CACHE[index]
        .iter()
        .any(|way| way.load(Ordering::Acquire) == key)
}

/// Called only after the exact grant table admitted this tuple.
pub(in crate::user::syscall::linux) fn cache_service_grant(index: usize, process_id: u64, endpoint_epoch: u64) {
    if let Some(key) = packed_service_grant(process_id, endpoint_epoch) {
        // Direct-mapped by process: distinct concurrent clients of one service
        // land in different ways instead of evicting each other.
        let way = (process_id as usize) % SERVICE_GRANT_CACHE_WAYS;
        // ORDERING: Release publishes the admitted tuple as one word.
        SERVICE_GRANT_CACHE[index][way].store(key, Ordering::Release);
    }
}

/// Called with the registry mutation lock held on process exit.
pub(in crate::user::syscall::linux) fn forget_cached_service_grants(process_id: u64) {
    for row in &SERVICE_GRANT_CACHE {
        for way in row.iter() {
            // ORDERING: runs under the registry lock on process exit. A cache word is a
            // self-contained packed (epoch, pid) tuple with no dependent data; Release
            // clearing makes later Acquire hits in service_grant_cached miss.
            if way.load(Ordering::Acquire) & u64::from(u32::MAX) == process_id {
                way.store(0, Ordering::Release);
            }
        }
    }
}

/// Called only while `SERVICE_ENDPOINT_REGISTRY_MUTATION` is held.
pub(in crate::user::syscall::linux) fn advance_service_endpoint_epoch(index: usize) -> Result<u64, i64> {
    let (current, next) = service_publication_words(index)
        .advance_epoch()
        .ok_or(LINUX_EOVERFLOW)?;
    if current != 0 {
        multitask::drop_ipc_transfers_for_service_epoch(index as u64, current);
    }
    Ok(next)
}

pub(in crate::user::syscall::linux) fn register_service_endpoint_waiter(waiter: ServiceEndpointWaiter) -> bool {
    SERVICE_ENDPOINT_WAITERS.lock().register(waiter)
}

pub(in crate::user::syscall::linux) fn remove_service_endpoint_waiter(task_id: u64) -> usize {
    SERVICE_ENDPOINT_WAITERS.lock().remove_task(task_id)
}

pub(in crate::user::syscall::linux) fn service_endpoint_waiter_matches(waiter: ServiceEndpointWaiter, service_id: u64, owner_pid: u64) -> bool {
    waiter.service_id == service_id && (waiter.expected_pid == 0 || waiter.expected_pid == owner_pid)
}

pub(in crate::user::syscall::linux) fn wake_registered_service_endpoint_waiters(service_id: u64, owner_pid: u64) {
    let tasks = SERVICE_ENDPOINT_WAITERS.lock().take_matching(|waiter| {
        service_endpoint_waiter_matches(waiter, service_id, owner_pid)
    });
    for task_id in tasks {
        if multitask::wake_task(task_id) {
            multitask::set_next_pick_hint(task_id);
        }
    }
}

pub(in crate::user::syscall::linux) fn wake_exited_service_endpoint_waiters(process_id: u64) {
    let tasks = SERVICE_ENDPOINT_WAITERS
        .lock()
        .take_matching(|waiter| waiter.expected_pid == process_id);
    let mut woke = false;
    for task_id in tasks {
        if multitask::wake_task(task_id) {
            multitask::set_next_pick_hint(task_id);
            woke = true;
        }
    }
    if woke {
        multitask::request_deferred_reschedule();
    }
}
// RING3-MIGRATION-REFERENCE END: rootd-owned service lookup and capability checks.

pub(in crate::user::syscall::linux) fn validate_commercial_response_envelope(
    request: &CommercialMaxProtocolRequest,
    response: &CommercialMaxProtocolResponse,
) -> Result<(), i64> {
    if !response.is_valid_envelope_for(request) {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

