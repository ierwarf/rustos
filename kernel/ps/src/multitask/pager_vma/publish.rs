//! Canonical template validation, generation stamping, and VMA publication.
//!
//! - **Owner:** `kernel-ps` stamps process/MM/VMA generations before publish.
//! - **Boundary:** Rejects non-canonical templates, overlaps, policy violations,
//!   and counts exceeding the caller's policy `ceiling`.
//! - **Lifecycle:** Preflight slots/nodes/headroom, enter `RangeRewrite`, publish
//!   atomically with rollback on error, then update the B-tree index.
//! - **Concurrency:** Serialized per process by `PAGER_VMA_WRITERS`; `VmaStableNotify`
//!   fires only after writer lock and rewrite epoch drop.
//! - **Failure:** Refusals leave existing publications untouched; `Unstable`
//!   disarms self-notification on batch reclaim failure.
//! - **Forbidden:** No unauthorized W+X publication, no generation wrap/reuse,
//!   and no leaving half-published batches on slot publish failure.
//! - **Evidence:** `pager_vma::tests` and `pager-vma-publication-*`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use kernel_mm::api::address_space::ExecMemoryPolicy;
use rustos_user_abi::pager::{
    PAGER_PAGE_BYTES, PagerVmRegionWire, VM_COMMIT_COMMITTED, VM_COMMIT_RESERVED,
    VM_SHARING_PRIVATE, VM_SHARING_SHARED, vm_prot_is_rwx,
};

use super::{
    BTreeEntry, MAX_PAGER_VMAS_PER_PROCESS, MAX_PUBLICATION_SEQUENCE, PagerVmaError,
    ProcessHandle, ProcessIdentity, RangeRewrite, VmaChunkBox, VmaStableNotify,
    build_default_vma_chunk, process_slots, reclaim_stale_incarnation, writer_lock,
};

pub(super) fn template_is_canonical(region: PagerVmRegionWire) -> bool {
    region.start != 0
        && region.start < region.end
        && region.start.is_multiple_of(PAGER_PAGE_BYTES)
        && region.end.is_multiple_of(PAGER_PAGE_BYTES)
        && region.object_offset.is_multiple_of(PAGER_PAGE_BYTES)
        && region.object.has_authority()
        // `PROT_NONE` is still an authoritative reservation and may also be a
        // committed guard mapping. Access is denied later by the exact VMA
        // protection check; rejecting it here loses the reservation during
        // fork and recreates a split address-space authority.
        && region.prot & !rustos_user_abi::pager::VM_PROT_KNOWN == 0
        && region.prot & !region.object.rights == 0
        && ((!vm_prot_is_rwx(region.prot) && !vm_prot_is_rwx(region.object.rights))
            || region.is_owned_private_anonymous())
        && (region.sharing == VM_SHARING_PRIVATE || region.sharing == VM_SHARING_SHARED)
        && (region.commit_state == VM_COMMIT_RESERVED || region.commit_state == VM_COMMIT_COMMITTED)
        && region.reserved1 == [0; 2]
        && region.vma_generation == 0
        && region.process_handle == 0
        && region.process_generation == 0
        && region.mm_generation == 0
        && region.fault_endpoint.has_authority()
}

pub(in crate::multitask) fn stamped_region(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    mut template: PagerVmRegionWire,
    vma_generation: u64,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    if !template_is_canonical(template) || vma_generation == 0 {
        return Err(PagerVmaError::Malformed);
    }
    let process = handle.object_identity().ok_or(PagerVmaError::Malformed)?;
    if process.generation() != u64::from(identity.process_generation()) {
        return Err(PagerVmaError::Stale);
    }
    template.vma_generation = vma_generation;
    template.process_handle = process.slot();
    template.process_generation = process.generation();
    template.mm_generation = u64::from(identity.mm_generation());
    template
        .is_canonical()
        .then_some(template)
        .ok_or(PagerVmaError::Malformed)
}

fn regions_mergeable(left: PagerVmRegionWire, right: PagerVmRegionWire) -> bool {
    left.end == right.start
        && left
            .object_offset
            .checked_add(left.end - left.start)
            .is_some_and(|next| next == right.object_offset)
        && left.object == right.object
        && left.prot == right.prot
        && left.sharing == right.sharing
        && left.commit_state == right.commit_state
        && left.vma_generation == right.vma_generation
        && left.process_handle == right.process_handle
        && left.process_generation == right.process_generation
        && left.mm_generation == right.mm_generation
        && left.fault_endpoint == right.fault_endpoint
        && left.reserved1 == right.reserved1
}

/// Coalesces fragments from one publication generation in place.
///
/// Merging is deliberately identity-preserving: independently published VMAs
/// are not silently restamped. Range edits therefore cannot leave permanent
/// slot fragmentation when protection or commit state returns to its original
/// value.
pub(in crate::multitask) fn merge_adjacent_regions(regions: &mut Vec<PagerVmRegionWire>) {
    let mut write = 0_usize;
    for read in 0..regions.len() {
        let region = regions[read];
        if write != 0 && regions_mergeable(regions[write - 1], region) {
            regions[write - 1].end = region.end;
        } else {
            regions[write] = region;
            write += 1;
        }
    }
    regions.truncate(write);
}

/// Publishes one region, refusing beyond `ceiling` live regions.
///
/// `ceiling` is policy and arrives from the caller; this table only enforces
/// it and clamps to `MAX_PAGER_VMAS_PER_PROCESS` (the directory ceiling).
/// When all currently allocated chunks are full and `live < ceiling`, one
/// additional chunk is allocated before publishing; on policy limit or OOM,
/// existing mappings are left untouched.
#[cfg(test)]
pub(in crate::multitask) fn publish(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    template: PagerVmRegionWire,
    ceiling: usize,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    publish_for_policy(handle, identity, template, ceiling, ExecMemoryPolicy::StrictWx)
}

pub(in crate::multitask) fn publish_for_policy(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    template: PagerVmRegionWire,
    ceiling: usize,
    policy: ExecMemoryPolicy,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    if (vm_prot_is_rwx(template.prot) || vm_prot_is_rwx(template.object.rights))
        && (policy != ExecMemoryPolicy::AllowRwx || !template.is_owned_private_anonymous()) {
        return Err(PagerVmaError::Denied);
    }
    publish_with_builder(handle, identity, template, ceiling, build_default_vma_chunk)
}

pub(in crate::multitask) fn publish_batch_for_policy(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    templates: &[PagerVmRegionWire],
    ceiling: usize,
    policy: ExecMemoryPolicy,
) -> Result<(), PagerVmaError> {
    if templates.is_empty() {
        return Ok(());
    }
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let ceiling = ceiling.min(MAX_PAGER_VMAS_PER_PROCESS);
    if ceiling == 0 {
        return Err(PagerVmaError::Pressure);
    }
    let mut bounds: Vec<(u64, u64)> = Vec::new();
    bounds
        .try_reserve_exact(templates.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for &template in templates {
        if (vm_prot_is_rwx(template.prot) || vm_prot_is_rwx(template.object.rights))
            && (policy != ExecMemoryPolicy::AllowRwx || !template.is_owned_private_anonymous())
        {
            return Err(PagerVmaError::Denied);
        }
        if !template_is_canonical(template) {
            return Err(PagerVmaError::Malformed);
        }
        bounds.push((template.start, template.end));
    }
    bounds.sort_unstable();
    for pair in bounds.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PagerVmaError::Overlap);
        }
    }

    let mut vma_notify = VmaStableNotify::armed();
    let mut writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    if let Err(err) = reclaim_stale_incarnation(handle, slots, &mut writer, process.slot(), identity)
    {
        if err == PagerVmaError::Unstable {
            vma_notify.disarm();
        }
        return Err(err);
    }

    let next_live = writer
        .live_count
        .checked_add(templates.len())
        .filter(|&count| count <= ceiling)
        .ok_or(PagerVmaError::Pressure)?;
    if let Some(index) = slots.index() {
        for &(start, end) in &bounds {
            if let Some(existing) = index.first_ending_after(start)
                && start < existing.end
                && existing.start < end
            {
                return Err(PagerVmaError::Overlap);
            }
        }
    }
    writer.ensure_free_slots(slots, templates.len(), build_default_vma_chunk)?;
    let index = slots.ensure_index()?;
    index.ensure_node_headroom(&mut writer, next_live)?;

    let free_len = writer.free_slots.len();
    let free_base = free_len.saturating_sub(templates.len());
    let mut prepared: Vec<(usize, PagerVmRegionWire)> = Vec::new();
    prepared
        .try_reserve_exact(templates.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for (offset, &template) in templates.iter().enumerate() {
        let slot_index = writer.free_slots[free_base + offset] as usize;
        let slot = slots.get(slot_index).ok_or(PagerVmaError::Pressure)?;
        let sequence = slot.sequence.load(Ordering::Relaxed);
        let generation = sequence
            .checked_div(2)
            .and_then(|value| value.checked_add(1))
            .ok_or(PagerVmaError::Pressure)?;
        let region = stamped_region(handle, identity, template, generation)?;
        prepared.push((slot_index, region));
    }

    let _publish_rewrite = RangeRewrite::begin(handle)?;
    let mut published = 0_usize;
    for &(slot_index, region) in &prepared {
        let slot = &slots[slot_index];
        if let Err(err) = slot.publish(Some(region)) {
            for &(undo_slot, undo_region) in prepared.iter().take(published).rev() {
                let _ = index.remove(&mut writer, undo_region.start);
                let _ = slots[undo_slot].publish(None);
            }
            return Err(err);
        }
        index.insert(
            &mut writer,
            BTreeEntry {
                start: region.start,
                end: region.end,
                slot: slot_index as u32,
            },
        );
        published += 1;
    }
    writer.free_slots.truncate(free_base);
    writer.live_count = next_live;
    Ok(())
}

pub(super) fn publish_with_builder(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    template: PagerVmRegionWire,
    ceiling: usize,
    build: fn() -> Option<VmaChunkBox>,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let ceiling = ceiling.min(MAX_PAGER_VMAS_PER_PROCESS);
    if ceiling == 0 {
        return Err(PagerVmaError::Pressure);
    }
    let _vma_notify = VmaStableNotify::armed();
    let mut writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    reclaim_stale_incarnation(handle, slots, &mut writer, process.slot(), identity)?;

    if let Some(index) = slots.index()
        && let Some(existing) = index.first_ending_after(template.start)
    {
        if template.start < existing.end && existing.start < template.end {
            return Err(PagerVmaError::Overlap);
        }
    }
    if writer.live_count >= ceiling {
        return Err(PagerVmaError::Pressure);
    }
    writer.ensure_free_slots(slots, 1, build)?;
    let index = slots.ensure_index()?;
    let next_live = writer.live_count + 1;
    index.ensure_node_headroom(&mut writer, next_live)?;

    let slot_index = *writer.free_slots.last().ok_or(PagerVmaError::Pressure)? as usize;
    let slot = slots.get(slot_index).ok_or(PagerVmaError::Pressure)?;
    let sequence = slot.sequence.load(Ordering::Relaxed);
    let generation = sequence
        .checked_div(2)
        .and_then(|value| value.checked_add(1))
        .ok_or(PagerVmaError::Pressure)?;
    let region = stamped_region(handle, identity, template, generation)?;

    let _publish_rewrite = RangeRewrite::begin(handle)?;
    slot.publish(Some(region))?;
    index.insert(
        &mut writer,
        BTreeEntry {
            start: region.start,
            end: region.end,
            slot: slot_index as u32,
        },
    );
    let _ = writer.free_slots.pop();
    writer.live_count += 1;
    Ok(region)
}

