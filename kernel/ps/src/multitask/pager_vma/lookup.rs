//! Lock-free exception-time VMA lookup and fault-install validation.
//!
//! - **Owner:** `kernel-ps` owns exact identity, access, and permit validation.
//! - **Boundary:** Exception-time readers run strictly with atomics under
//!   `read_rewrite_epoch` and never acquire `ProcessStateLock`.
//! - **Lifecycle:** Validate handle/identity, traverse B-tree, verify atomic
//!   slot snapshot, check exact identity/access/object/offset, acquire permit.
//! - **Concurrency:** At most bounded atomic reads; concurrent writers surface
//!   as `PagerVmaError::Unstable` (restartable), never `Stale`.
//! - **Failure:** Missing, stale, denied, malformed, or unstable observations
//!   fail closed without installing unauthorized leaves.
//! - **Forbidden:** No merging `region_matches_identity` or `admit_access` into
//!   callers (registered mutation anchors), and no PID-only authority.
//! - **Evidence:** `pager-vma-publication-identity-bypass`,
//!   `pager-vma-publication-permission-bypass`, and `pager_vma::tests`.

use rustos_user_abi::pager::{
    PAGER_PAGE_BYTES, PagerVmRegionWire, VM_ACCESS_EXECUTE, VM_ACCESS_KNOWN, VM_ACCESS_READ,
    VM_ACCESS_WRITE, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
};

use super::{
    PagerFaultInstallPermit, PagerVmaError, PagerVmaSnapshot, ProcessHandle, ProcessIdentity,
    process_slots, read_rewrite_epoch,
};

/// Whether a published region still belongs to this exact process incarnation.
///
/// One definition and three callers, deliberately. A second copy of this
/// comparison is not a cheap guard: a duplicate keeps rejecting when the real
/// one is broken, which is exactly how the registered `identityExact` mutant
/// survived a duplicated pre-filter once already. A filter may narrow by
/// address extent; it may never restate an authority decision.
///
/// This function is the registered implementation-mutation anchor
/// `pager-vma-publication-identity-bypass`.
pub(super) fn region_matches_identity(
    region: PagerVmRegionWire,
    process_slot: u64,
    identity: ProcessIdentity,
) -> bool {
    region.process_handle == process_slot
        && region.process_generation == u64::from(identity.process_generation())
        && region.mm_generation == u64::from(identity.mm_generation())
}

/// Decides whether `access` is permitted by this region's protection.
///
/// Split out so the decision keeps its own statement. That statement is the
/// registered implementation-mutation anchor
/// `pager-vma-publication-permission-bypass`, whose witness proves a
/// permission escalation fails closed; inlining it into a caller that also
/// returns a slot index would silently retire that witness.
fn admit_access(
    region: PagerVmRegionWire,
    access: u16,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    if !region.is_committed() {
        return Err(PagerVmaError::Denied);
    }
    let allowed = (access == VM_ACCESS_READ && region.prot & VM_PROT_READ != 0)
        || (access == VM_ACCESS_WRITE && region.prot & VM_PROT_WRITE != 0)
        || (access == VM_ACCESS_EXECUTE && region.prot & VM_PROT_EXECUTE != 0);
    return allowed.then_some(region).ok_or(PagerVmaError::Denied);
}

pub(in crate::multitask) fn lookup(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    address: u64,
    access: u16,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    lookup_slot(handle, identity, address, access).map(|(_, region)| region)
}

/// Finds the committed publication covering `address`, regardless of which
/// access bit (`read`/`write`/`execute`) faulted. Used by `PAGE_GUARD`
/// handling so even a write to `PAGE_READONLY | PAGE_GUARD` triggers and
/// clears the guard before restoring the underlying protection.
pub(in crate::multitask) fn lookup_committed(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    address: u64,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    read_rewrite_epoch(handle, || {
        let Some(index_tree) = slots.index() else {
            return Err(PagerVmaError::Stale);
        };
        let Some(index) = index_tree.find_containing(address)? else {
            return Err(PagerVmaError::Stale);
        };
        let slot = slots.get(index).ok_or(PagerVmaError::Unstable)?;
        if !slot.may_cover(address) {
            return Err(PagerVmaError::Stale);
        }
        let Some(region) = slot.snapshot()? else {
            return Err(PagerVmaError::Stale);
        };
        if !region_matches_identity(region, process.slot(), identity) {
            return Err(PagerVmaError::Stale);
        }
        if region.contains(address) && region.is_committed() {
            return Ok(region);
        }
        Err(PagerVmaError::Stale)
    })
}

/// Finds the publication covering `address`, and reports *which slot* holds it.
///
/// Uses the per-process lock-free-readable B-tree inside `read_rewrite_epoch`
/// so fault lookup is O(log N) in the live VMA count (at most 5 node hops at
/// 65,536 VMAs) and touches only the single candidate slot's atomic payload.
/// Returning the slot index lets `acquire_fault_install` go straight to that
/// exact slot for its permit.
pub(in crate::multitask) fn lookup_slot(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    address: u64,
    access: u16,
) -> Result<(usize, PagerVmRegionWire), PagerVmaError> {
    if access == 0 || access & !VM_ACCESS_KNOWN != 0 || access.count_ones() != 1 {
        return Err(PagerVmaError::Malformed);
    }
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    read_rewrite_epoch(handle, || {
        let Some(index_tree) = slots.index() else {
            return Err(PagerVmaError::Stale);
        };
        let Some(index) = index_tree.find_containing(address)? else {
            return Err(PagerVmaError::Stale);
        };
        let slot = slots.get(index).ok_or(PagerVmaError::Unstable)?;
        if !slot.may_cover(address) {
            return Err(PagerVmaError::Stale);
        }
        let Some(region) = slot.snapshot()? else {
            return Err(PagerVmaError::Stale);
        };
        // B-tree index and extent filtering are not authority. The candidate
        // still needs the exact process/MM, VMA, protection and commit checks.
        if !region_matches_identity(region, process.slot(), identity) {
            return Err(PagerVmaError::Stale);
        }
        if region.contains(address) {
            return admit_access(region, access).map(|region| (index, region));
        }
        Err(PagerVmaError::Stale)
    })
}

/// Acquires one exact VMA publication permit for an IRQ-off prepared-leaf
/// install.  This validates the same generation/object/offset tuple carried by
/// the fault request, but intentionally does not enter `ProcessStateLock`.
///
/// The two failure classes are not interchangeable, and the caller must not
/// collapse them:
///
/// - [`PagerVmaError::Unstable`] means the range *is* published but a writer
///   is mid-edit, so no permit can be issued this instant. The faulting
///   instruction must be restarted, not killed.
/// - Every other error means this fault carries no authority for this address,
///   and the thread is retired.
///
/// Returning `Stale` for contention is what makes a concurrent `munmap` or
/// `mprotect` anywhere in the same process able to SIGSEGV an unrelated,
/// perfectly valid first touch.
pub(in crate::multitask) fn acquire_fault_install(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    request: rustos_user_abi::pager::PagerFaultRequestWire,
) -> Result<(PagerFaultInstallPermit, PagerVmRegionWire), PagerVmaError> {
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let (slot_index, region) =
        lookup_slot(handle, identity, request.virtual_address, request.access)?;
    let delta = request
        .virtual_address
        .checked_sub(region.start)
        .ok_or(PagerVmaError::Stale)?;
    if region.vma_generation != request.vma_generation
        || region.mm_generation != request.mm_generation
        || region.object != request.object
        || region
            .object_offset
            .checked_add(delta)
            .ok_or(PagerVmaError::Stale)?
            != request.object_offset
    {
        return Err(PagerVmaError::Stale);
    }
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    // Exactly one slot, the one the scan above already identified. Sweeping
    // every slot here re-read the whole table for a permit whose owner was
    // already known.
    let slot = slots.get(slot_index).ok_or(PagerVmaError::Stale)?;
    slot.try_acquire_fault_install(region)
        // `lookup_slot` already proved this exact region published in this
        // exact slot, so a refusal means a writer changed the publication
        // under us between the two. That is contention, not absent authority.
        .map_err(|_| PagerVmaError::Unstable)
        .map(|permit| (permit, region))
}

/// Revalidates every authority carried by a dispatched request immediately
/// before a pager reply may mutate its address space.
pub fn validate_fault_request(
    request: rustos_user_abi::pager::PagerFaultRequestWire,
) -> Result<PagerVmaSnapshot, PagerVmaError> {
    let index = usize::try_from(
        request
            .process_handle
            .checked_sub(1)
            .ok_or(PagerVmaError::Stale)?,
    )
    .map_err(|_| PagerVmaError::Stale)?;
    let generation = u32::try_from(request.process_generation).map_err(|_| PagerVmaError::Stale)?;
    let handle = ProcessHandle::new(index, generation);
    let identity =
        super::super::process_table::mm_owner_identity(handle).ok_or(PagerVmaError::Stale)?;
    let region = lookup(handle, identity, request.virtual_address, request.access)?;
    let delta = request
        .virtual_address
        .checked_sub(region.start)
        .ok_or(PagerVmaError::Stale)?;
    if region.vma_generation != request.vma_generation
        || region.mm_generation != request.mm_generation
        || region.object != request.object
        || region
            .object_offset
            .checked_add(delta)
            .ok_or(PagerVmaError::Stale)?
            != request.object_offset
    {
        return Err(PagerVmaError::Stale);
    }
    Ok(PagerVmaSnapshot {
        task_id: request.task_id,
        process_id: identity.process_id(),
        region,
    })
}

/// Account a cache miss to the exact faulting process, not the pager worker.
pub fn fault_charge_group(
    request: rustos_user_abi::pager::PagerFaultRequestWire,
) -> Result<usize, PagerVmaError> {
    let handle = ProcessHandle::new(
        usize::try_from(request.process_handle.checked_sub(1).ok_or(PagerVmaError::Stale)?)
            .map_err(|_| PagerVmaError::Stale)?,
        u32::try_from(request.process_generation).map_err(|_| PagerVmaError::Stale)?,
    );
    let job = super::super::process_table::published_process_job(handle).ok_or(PagerVmaError::Stale)?;
    // Preserve `PagerVmaError::Unstable` so a concurrent mmap/munmap/mprotect
    // in a multi-threaded process triggers a retry instead of a fatal ESTALE denial.
    validate_fault_request(request)?;
    (super::super::process_table::published_process_job(handle) == Some(job))
        .then(|| job.charge_group())
        .ok_or(PagerVmaError::Stale)
}

/// Executes one address-space mutation while process, MM, VMA, object, and
/// access authority are all revalidated under the exact process-state lock.
pub fn with_validated_fault_address_space<R>(
    request: rustos_user_abi::pager::PagerFaultRequestWire,
    f: impl FnOnce(
        u64,
        crate::memory::paging::UserRegion,
        &mut crate::memory::paging::ProcessAddressSpace,
    ) -> R,
) -> Result<R, PagerVmaError> {
    let index = usize::try_from(
        request
            .process_handle
            .checked_sub(1)
            .ok_or(PagerVmaError::Stale)?,
    )
    .map_err(|_| PagerVmaError::Stale)?;
    let generation = u32::try_from(request.process_generation).map_err(|_| PagerVmaError::Stale)?;
    let handle = ProcessHandle::new(index, generation);
    let expected =
        super::super::process_table::mm_owner_identity(handle).ok_or(PagerVmaError::Stale)?;
    let process = super::super::process_table::retain_process(handle).ok_or(PagerVmaError::Stale)?;
    process
        .with_exact_mm_owner_state_mut(expected, |process_id, state| {
            let region = lookup(handle, expected, request.virtual_address, request.access)?;
            let delta = request
                .virtual_address
                .checked_sub(region.start)
                .ok_or(PagerVmaError::Stale)?;
            if region.vma_generation != request.vma_generation
                || region.mm_generation != request.mm_generation
                || region.object != request.object
                || region
                    .object_offset
                    .checked_add(delta)
                    .ok_or(PagerVmaError::Stale)?
                    != request.object_offset
            {
                return Err(PagerVmaError::Stale);
            }
            // The exact span the validated VMA covers. Mapping helpers take it
            // so a leaf can never be installed past the VMA the fault was
            // validated against, whatever run length a caller computed.
            let page_count = region
                .end
                .checked_sub(region.start)
                .and_then(|bytes| usize::try_from(bytes / PAGER_PAGE_BYTES).ok())
                .ok_or(PagerVmaError::Stale)?;
            let extent = crate::memory::paging::UserRegion {
                start: x86_64::VirtAddr::new(region.start),
                page_count,
            };
            Ok(f(process_id, extent, state.address_space_mut()))
        })
        .ok_or(PagerVmaError::Stale)?
}
