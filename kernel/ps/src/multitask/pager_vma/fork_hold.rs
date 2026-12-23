//! VMA publication hold for fork snapshots and leaf-only discard.
//!
//! - **Owner:** `kernel-ps` owns the exact VMA snapshot and hold.
//! - **Boundary:** Only the exact process/MM generation may enter the hold.
//! - **Lifecycle:** Snapshot, publish touched slots odd, drain installers, run the
//!   address-space callback, then publish the next even sequence without changing region identity.
//! - **Concurrency:** The per-process writer serializes the set and establishes
//!   process state -> VMA writer -> installer drain -> TLB -> descriptor order.
//! - **Failure:** Partial hold acquisition unwinds in reverse and calls no body.
//! - **Forbidden:** The callback cannot recursively acquire a VMA writer.
//! - **Evidence:** `fork_hold_makes_fault_readers_retry_without_publishing_a_hole`.

use super::*;

/// Holds selected live regions at an odd publication sequence while the
/// page-table operation runs. Fork holds every region; discard holds only
/// the intersecting regions and preserves their mapping metadata.
///
/// `lookup` answers "which VMA covers this address"; fork needs the whole set,
/// because what a child inherits is the reservation, not the pages the parent
/// happened to have touched. The writer lock makes the set one reading rather
/// than a scan racing an `mmap` in another thread of the same process.
///
/// The input is bounded by the fixed per-process slot count. Residue left by a
/// previous occupant is skipped by the same identity comparison `lookup_slot`
/// uses, so it is never inherited.
pub(in crate::multitask) fn with_held_regions<R>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    range: Option<(u64, u64)>,
    f: impl FnOnce(&[PagerVmRegionWire]) -> R,
) -> Result<R, PagerVmaError> {
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    // Declared before `writer` so `RES_VMA_STABLE` fires strictly after all
    // odd-sequence holds finish and `PAGER_VMA_WRITERS` is released.
    let mut vma_notify = VmaStableNotify::armed();
    let writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    let mut regions = Vec::new();
    let mut slot_indices = Vec::new();
    if writer.live_count > 0
        && writer.matches_owner(process.slot(), identity)
        && let Some(index) = slots.index()
    {
        let mut entries = Vec::new();
        if let Some((start, end)) = range {
            index.collect_range(start, end, false, &mut entries)?;
        } else {
            entries
                .try_reserve_exact(writer.live_count)
                .map_err(|_| PagerVmaError::Pressure)?;
            index.collect_all(&mut entries)?;
        }
        regions
            .try_reserve_exact(entries.len())
            .map_err(|_| PagerVmaError::Pressure)?;
        slot_indices
            .try_reserve_exact(entries.len())
            .map_err(|_| PagerVmaError::Pressure)?;
        for entry in entries {
            let slot_index = entry.slot as usize;
            let Some(region) = slots[slot_index].snapshot()? else {
                continue;
            };
            if region_matches_identity(region, process.slot(), identity) {
                regions.push(region);
                slot_indices.push(slot_index);
            }
        }
    }

    let mut held = Vec::new();
    held.try_reserve_exact(slot_indices.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for (position, slot_index) in slot_indices.iter().copied().enumerate() {
        match slots[slot_index].begin_fork_hold(regions[position]) {
            Ok(before) => held.push((slot_index, before)),
            Err(error) => {
                if error == PagerVmaError::Unstable && held.is_empty() {
                    vma_notify.disarm();
                }
                for (held_index, before) in held.iter().rev().copied() {
                    slots[held_index].finish_fork_hold(before);
                }
                return Err(error);
            }
        }
    }
    let result = f(&regions);
    for (slot_index, before) in held.iter().rev().copied() {
        slots[slot_index].finish_fork_hold(before);
    }
    Ok(result)
}
