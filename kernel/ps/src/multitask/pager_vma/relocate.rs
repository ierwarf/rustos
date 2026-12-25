//! VMA relocation, occupancy queries, snapshots, and exact-generation revoke.
//!
//! - **Owner:** `kernel-ps` owns atomic source-to-destination VMA relocation,
//!   range inspection, and single-region revocation.
//! - **Boundary:** Validates non-overlapping aligned ranges, `ExpectedMm`,
//!   policy `ceiling`, and exact process/MM/VMA generations.
//! - **Lifecycle:** Plan splits/translations, preflight destination and slots,
//!   hold `RangeRewrite`, withdraw source, run `mutate`, publish remainders and
//!   moved regions, then update B-tree; rollback restores source on error.
//! - **Concurrency:** Lock order matches `rewrite.rs`; `visit_regions_in_range`
//!   avoids full-process allocation while holding the writer lock.
//! - **Failure:** Overlapping destination, pressure, or `mutate` failure leaves
//!   source publications intact.
//! - **Forbidden:** No exposing moved regions before `mutate` shootdown finishes
//!   and no revoking a region without exact `region_matches_identity`.
//! - **Evidence:** `pager_vma::tests` and `pager-vma-publication-*`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rustos_user_abi::pager::{
    PAGER_PAGE_BYTES, PagerRangeEdit, PagerRegionEdit, PagerVmRegionWire, apply_region_edit,
};

use super::{
    BTreeEntry, ExpectedMm, FileVmaPins, MAX_PAGER_VMAS_PER_PROCESS, MAX_PUBLICATION_SEQUENCE,
    PagerVmaError, ProcessHandle, ProcessIdentity, RangeRewrite, VmaChunkBox, VmaStableNotify,
    build_default_vma_chunk, process_slots, reclaim_stale_incarnation, region_matches_identity,
    stamped_region, writer_lock,
};

/// Relocates `[old_start, old_end)` to `new_start` while enforcing `ceiling`
/// on any resulting VMA growth, and (through `mutate`, run under the same
/// locks) its page-table leaves and descriptor claims. Returns how many VMAs
/// were moved.
///
/// **Invariant: concurrent threads see the old mapping or fault into the new
/// one, never a copy.** Lock order is process state -> per-process VMA writer ->
/// installer drain -> address-space mutation (TLB) -> frame descriptor. Within
/// the writer, the whole VMA set is held at an odd rewrite epoch, so an
/// exception-time lookup returns `Unstable` and restarts rather than reading a
/// mixture. The overlapping publications are withdrawn (draining installers)
/// *before* `mutate` runs, so no installer holds a prepared leaf of the old
/// range while it moves; the new publications appear only after `mutate`
/// finished its shootdown, so the first access through the new address finds
/// both leaf and VMA. A store racing through a stale translation lands in the
/// frame that is the new mapping, so no store is lost.
///
/// The destination must hold no VMA; the source may contain holes (reserved
/// ranges that have no publication, image or legacy leaves are `mutate`'s
/// business). Nothing changes on any `Err`.
pub fn move_for_process_with_ceiling(
    process_id: u64,
    expected: Option<ExpectedMm>,
    old_start: u64,
    old_end: u64,
    new_start: u64,
    ceiling: usize,
    mutate: impl FnOnce(&mut super::super::UserProcessState) -> Result<(), PagerVmaError>,
) -> Result<usize, PagerVmaError> {
    let retained =
        super::super::process_table::retain_process_by_pid(process_id).ok_or(PagerVmaError::Stale)?;
    let identity = retained.live_identity().ok_or(PagerVmaError::Stale)?;
    ExpectedMm::check(expected, identity)?;
    let (vma_handle, vma_identity) = retained.vma_owner().ok_or(PagerVmaError::Stale)?;
    retained.with_published_vma_state_mut(identity, (vma_handle, vma_identity), |state| {
        let mut mutate = Some(mutate);
        relocate_range_with(
            vma_handle,
            vma_identity,
            old_start,
            old_end,
            new_start,
            ceiling,
            build_default_vma_chunk,
            || {
                let Some(f) = mutate.take() else {
                    panic!(
                        "pager_vma::relocate: relocation mutation consumed twice (pid={process_id}, old={old_start:#x}..{old_end:#x}, new={new_start:#x})"
                    );
                };
                f(state)
            },
        )
    }).ok_or(PagerVmaError::Unstable)?
}

/// The geometry half of a relocation: which publications survive where.
///
/// Pure so that the split/translate rule is testable without a process.
/// Returns `(remainders, moved)`: the pieces left outside `[old_start,
/// old_end)` at their old addresses (same publication generation), and the
/// clipped pieces already translated to the destination (generation unstamped).
pub(super) fn plan_relocation(
    overlapping: &[PagerVmRegionWire],
    old_start: u64,
    old_end: u64,
    new_start: u64,
) -> Result<(Vec<PagerVmRegionWire>, Vec<PagerVmRegionWire>), PagerVmaError> {
    let mut remainders = Vec::new();
    let mut moved = Vec::new();
    remainders
        .try_reserve_exact(overlapping.len().saturating_add(2))
        .map_err(|_| PagerVmaError::Pressure)?;
    moved
        .try_reserve_exact(overlapping.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for region in overlapping.iter().copied() {
        if !(old_start < region.end && region.start < old_end) {
            return Err(PagerVmaError::Stale);
        }
        let edit = PagerRangeEdit {
            start: old_start,
            end: old_end,
            replacement_prot: None,
        };
        match apply_region_edit(region, edit) {
            PagerRegionEdit::Removed => {}
            PagerRegionEdit::Replaced(only) => remainders.push(only),
            PagerRegionEdit::Split { left, right } => {
                remainders.push(left);
                remainders.push(right);
            }
            PagerRegionEdit::Untouched(_)
            | PagerRegionEdit::ProtectedSplit { .. }
            | PagerRegionEdit::Denied => return Err(PagerVmaError::Stale),
            PagerRegionEdit::Malformed => return Err(PagerVmaError::Malformed),
        }
        let clipped_start = region.start.max(old_start);
        let clipped_end = region.end.min(old_end);
        let mut piece = region;
        piece.object_offset = region
            .object_offset
            .checked_add(clipped_start - region.start)
            .ok_or(PagerVmaError::Malformed)?;
        let (translated_start, translated_end) = if new_start >= old_start {
            let delta = new_start - old_start;
            (
                clipped_start.checked_add(delta),
                clipped_end.checked_add(delta),
            )
        } else {
            let delta = old_start - new_start;
            (
                clipped_start.checked_sub(delta),
                clipped_end.checked_sub(delta),
            )
        };
        piece.start = translated_start.ok_or(PagerVmaError::Malformed)?;
        piece.end = translated_end.ok_or(PagerVmaError::Malformed)?;
        piece.vma_generation = 0;
        piece.process_handle = 0;
        piece.process_generation = 0;
        piece.mm_generation = 0;
        moved.push(piece);
    }
    Ok((remainders, moved))
}

#[cfg(test)]
pub(super) fn relocate_range<F>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    old_start: u64,
    old_end: u64,
    new_start: u64,
    mutate: F,
) -> Result<usize, PagerVmaError>
where
    F: FnOnce() -> Result<(), PagerVmaError>,
{
    relocate_range_with(
        handle,
        identity,
        old_start,
        old_end,
        new_start,
        MAX_PAGER_VMAS_PER_PROCESS,
        build_default_vma_chunk,
        mutate,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal relocation core parameterized by policy ceiling and chunk builder"
)]
pub(super) fn relocate_range_with<F>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    old_start: u64,
    old_end: u64,
    new_start: u64,
    ceiling: usize,
    build: fn() -> Option<VmaChunkBox>,
    mutate: F,
) -> Result<usize, PagerVmaError>
where
    F: FnOnce() -> Result<(), PagerVmaError>,
{
    let aligned = |value: u64| value.is_multiple_of(PAGER_PAGE_BYTES);
    if old_start == 0
        || new_start == 0
        || old_start >= old_end
        || !aligned(old_start)
        || !aligned(old_end)
        || !aligned(new_start)
    {
        return Err(PagerVmaError::Malformed);
    }
    let new_end = new_start
        .checked_add(old_end - old_start)
        .ok_or(PagerVmaError::Malformed)?;
    if new_start < old_end && old_start < new_end {
        return Err(PagerVmaError::Overlap);
    }
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let ceiling = ceiling.min(MAX_PAGER_VMAS_PER_PROCESS);

    let _vma_notify = VmaStableNotify::armed();
    let mut writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    let live_process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    reclaim_stale_incarnation(handle, slots, &mut writer, live_process.slot(), identity)?;

    // O(log N) destination overlap check and O(log N + K) source range query.
    let mut source_entries: Vec<BTreeEntry> = Vec::new();
    if let Some(index) = slots.index() {
        if let Some(dest) = index.first_ending_after(new_start)
            && new_start < dest.end
            && dest.start < new_end
        {
            return Err(PagerVmaError::Overlap);
        }
        index.collect_range(old_start, old_end, false, &mut source_entries)?;
    }
    let mut overlapping: Vec<(usize, PagerVmRegionWire)> = Vec::new();
    overlapping
        .try_reserve_exact(source_entries.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    let mut regions: Vec<PagerVmRegionWire> = Vec::new();
    regions
        .try_reserve_exact(source_entries.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for entry in source_entries {
        let slot_index = entry.slot as usize;
        let Some(region) = slots[slot_index].snapshot()? else {
            return Err(PagerVmaError::Stale);
        };
        overlapping.push((slot_index, region));
        regions.push(region);
    }
    let live_total = writer.live_count;
    let (remainders, moved) = plan_relocation(&regions, old_start, old_end, new_start)?;
    let publications = remainders.len() + moved.len();
    let new_live = live_total
        .checked_sub(overlapping.len())
        .and_then(|rest| rest.checked_add(publications))
        .ok_or(PagerVmaError::Pressure)?;
    if publications > overlapping.len() && new_live > ceiling {
        return Err(PagerVmaError::Pressure);
    }
    let extra_needed = publications.saturating_sub(overlapping.len());
    if extra_needed > 0 {
        writer.ensure_free_slots(slots, extra_needed, build)?;
    }
    let freed_on_shrink = overlapping.len().saturating_sub(publications);
    if freed_on_shrink > 0 {
        writer
            .free_slots
            .try_reserve(freed_on_shrink)
            .map_err(|_| PagerVmaError::Pressure)?;
    }
    if publications > 0 {
        let index = slots.ensure_index()?;
        index.ensure_node_headroom(&mut writer, live_total.max(new_live))?;
    }

    let free_len = writer.free_slots.len();
    let mut targets: Vec<usize> = Vec::new();
    targets
        .try_reserve_exact(publications)
        .map_err(|_| PagerVmaError::Pressure)?;
    for idx in 0..publications {
        let slot_index = if idx < overlapping.len() {
            overlapping[idx].0
        } else {
            writer.free_slots[free_len - 1 - (idx - overlapping.len())] as usize
        };
        let sequence = slots[slot_index].sequence.load(Ordering::Relaxed);
        if sequence & 1 != 0 || sequence > MAX_PUBLICATION_SEQUENCE - 2 {
            return Err(PagerVmaError::Pressure);
        }
        targets.push(slot_index);
    }
    // Stamp the moved pieces up front so a refusal cannot leave a half-built
    // publication set; each takes the generation its own slot will commit.
    let mut stamped_moved: Vec<PagerVmRegionWire> = Vec::new();
    stamped_moved
        .try_reserve_exact(moved.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for (offset, piece) in moved.iter().copied().enumerate() {
        let slot = &slots[targets[remainders.len() + offset]];
        let generation = slot
            .sequence
            .load(Ordering::Relaxed)
            .checked_div(2)
            .and_then(|value| value.checked_add(1))
            .ok_or(PagerVmaError::Pressure)?;
        stamped_moved.push(stamped_region(handle, identity, piece, generation)?);
    }

    // Whole-set odd interval: fault-time misses are restartable until every
    // publication below (or the rollback) is committed.
    let _move_rewrite = RangeRewrite::begin(handle)?;
    let _file_pins = FileVmaPins::capture(overlapping.iter().map(|(_, r)| r));
    for (position, (slot_index, _)) in overlapping.iter().copied().enumerate() {
        let Err(error) = slots[slot_index].publish(None) else {
            continue;
        };
        for (restore_index, region) in overlapping[..position].iter().copied() {
            let _ = slots[restore_index].publish(Some(region));
        }
        return Err(error);
    }
    if let Err(error) = mutate() {
        for (slot_index, region) in overlapping.iter().copied() {
            let _ = slots[slot_index].publish(Some(region));
        }
        return Err(error);
    }
    for (idx, region) in remainders.iter().copied().enumerate() {
        slots[targets[idx]].publish(Some(region))?;
    }
    for (offset, region) in stamped_moved.iter().copied().enumerate() {
        slots[targets[remainders.len() + offset]].publish(Some(region))?;
    }
    if let Some(index) = slots.index() {
        for (_, old_region) in overlapping.iter().copied() {
            let _ = index.remove(&mut writer, old_region.start);
        }
        for _ in 0..extra_needed {
            let _ = writer.free_slots.pop();
        }
        for (slot_index, _) in overlapping[publications.min(overlapping.len())..]
            .iter()
            .copied()
        {
            writer.free_slots.push(slot_index as u32);
        }
        for (idx, region) in remainders.iter().copied().enumerate() {
            index.insert(
                &mut writer,
                BTreeEntry {
                    start: region.start,
                    end: region.end,
                    slot: targets[idx] as u32,
                },
            );
        }
        for (offset, region) in stamped_moved.iter().copied().enumerate() {
            index.insert(
                &mut writer,
                BTreeEntry {
                    start: region.start,
                    end: region.end,
                    slot: targets[remainders.len() + offset] as u32,
                },
            );
        }
        writer.live_count = new_live;
    }
    Ok(stamped_moved.len())
}

/// Reports the first occupied extent intersecting a page-aligned query.
/// This is advisory geometry, not placement or mapping authority. Ring3 picks
/// addresses; a later installer must revalidate overlap under its own custody.
/// Includes demand/PROT_NONE reservations even when they have no leaf PTEs.
pub fn first_mapping_conflict(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    use crate::memory::paging::{USER_SPACE_BASE, USER_SPACE_END_EXCLUSIVE};
    if start < USER_SPACE_BASE || start >= end || end > USER_SPACE_END_EXCLUSIVE
        || !start.is_multiple_of(PAGER_PAGE_BYTES) || !end.is_multiple_of(PAGER_PAGE_BYTES)
    {
        return Err(PagerVmaError::Malformed);
    }
    let retained = super::super::process_table::retain_process_by_pid(process_id)
        .ok_or(PagerVmaError::Stale)?;
    let identity = retained.live_identity().ok_or(PagerVmaError::Stale)?;
    ExpectedMm::check(expected, identity)?;
    let (vma_handle, vma_identity) = retained.vma_owner().ok_or(PagerVmaError::Stale)?;
    let process = vma_handle.object_identity().ok_or(PagerVmaError::Stale)?;
    retained.with_published_vma_state_mut(identity, (vma_handle, vma_identity), |state| {
        let writer = writer_lock(vma_handle).ok_or(PagerVmaError::Stale)?.lock();
        let slots = process_slots(vma_handle).ok_or(PagerVmaError::Stale)?;
        let mut first: Option<(u64, u64)> = None;
        if writer.live_count > 0
            && writer.matches_owner(process.slot(), vma_identity)
            && let Some(index) = slots.index()
            && let Some(candidate) = index.first_ending_after(start)
            && candidate.start < end
        {
            if let Some(region) = slots[candidate.slot as usize].snapshot()?
                && region.start < end
                && start < region.end
                && region_matches_identity(region, process.slot(), vma_identity)
            {
                first = Some((region.start, region.end));
            }
        }
        if first.is_some_and(|range| range.0 <= start) {
            return Ok(first);
        }
        // Process custody excludes destructive PTE edits. Demand faults may
        // only add leaves within the reservations already checked above.
        let scan_end = first.map_or(end, |range| range.0.min(end));
        let count = usize::try_from((scan_end - start) / PAGER_PAGE_BYTES)
            .map_err(|_| PagerVmaError::Malformed)?;
        let space = state.address_space();
        let mapped = space.first_mapped_user_page(x86_64::VirtAddr::new(start), count)
            .map_err(|_| PagerVmaError::Stale)?;
        if let Some(mapped) = mapped {
            // Skip a dense image/data extent in one sparse walk, rather than
            // forcing a service to issue one native query per occupied page.
            let count = usize::try_from((USER_SPACE_END_EXCLUSIVE - mapped.as_u64()) / PAGER_PAGE_BYTES)
                .map_err(|_| PagerVmaError::Malformed)?;
            let gap = space.first_unmapped_user_page(mapped, count)
                .map_err(|_| PagerVmaError::Stale)?;
            return Ok(Some((mapped.as_u64(), gap.map_or(USER_SPACE_END_EXCLUSIVE, |v| v.as_u64()))));
        }
        Ok(first)
    }).ok_or(PagerVmaError::Stale)?
}

/// Returns every region this process has published as one stable reading.
pub(in crate::multitask) fn snapshot_regions(
    handle: ProcessHandle,
    identity: ProcessIdentity,
) -> Result<Vec<PagerVmRegionWire>, PagerVmaError> {
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    let writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    if writer.live_count == 0 || !writer.matches_owner(process.slot(), identity) {
        return Ok(Vec::new());
    }
    let Some(index) = slots.index() else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(writer.live_count)
        .map_err(|_| PagerVmaError::Pressure)?;
    index.collect_all(&mut entries)?;
    let mut regions = Vec::new();
    regions
        .try_reserve_exact(entries.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for entry in entries {
        let Some(region) = slots[entry.slot as usize].snapshot()? else {
            continue;
        };
        if !region_matches_identity(region, process.slot(), identity) {
            continue;
        }
        regions.push(region);
    }
    Ok(regions)
}

/// Visits live regions overlapping `[start, end)` in ascending order without
/// allocating a full-process `Vec`.
pub(in crate::multitask) fn visit_regions_in_range(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    start: u64,
    end: u64,
    mut f: impl FnMut(&PagerVmRegionWire),
) -> Result<(), PagerVmaError> {
    if start >= end {
        return Ok(());
    }
    if handle.generation() != identity.process_generation() {
        return Err(PagerVmaError::Stale);
    }
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    let writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    if writer.live_count == 0 || !writer.matches_owner(process.slot(), identity) {
        return Ok(());
    }
    let Some(index) = slots.index() else {
        return Ok(());
    };
    index.visit_range(start, end, false, &mut |entry| {
        if let Some(region) = slots[entry.slot as usize].snapshot()?
            && region_matches_identity(region, process.slot(), identity)
        {
            f(&region);
        }
        Ok(())
    })
}

pub(in crate::multitask) fn revoke(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    start: u64,
    vma_generation: u64,
) -> Result<PagerVmRegionWire, PagerVmaError> {
    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    let _vma_notify = VmaStableNotify::armed();
    let mut writer = writer_lock(handle).ok_or(PagerVmaError::Stale)?.lock();
    let slots = process_slots(handle).ok_or(PagerVmaError::Stale)?;
    if writer.live_count == 0 || !writer.matches_owner(process.slot(), identity) {
        return Err(PagerVmaError::Stale);
    }
    let Some(index) = slots.index() else {
        return Err(PagerVmaError::Stale);
    };
    let Some(entry) = index.find_exact(start) else {
        return Err(PagerVmaError::Stale);
    };
    let slot = &slots[entry.slot as usize];
    let Some(region) = slot.snapshot()? else {
        return Err(PagerVmaError::Stale);
    };
    // Through the single identity definition like every other authority
    // decision here. This also adds the exact process-slot comparison the
    // open-coded version omitted, so residue left by a previous occupant
    // of these slots can no longer be revoked through this handle.
    if region.start == start
        && region.vma_generation == vma_generation
        && region_matches_identity(region, process.slot(), identity)
    {
        writer
            .free_slots
            .try_reserve(1)
            .map_err(|_| PagerVmaError::Pressure)?;
        let _revoke_rewrite = RangeRewrite::begin(handle)?;
        slot.publish(None)?;
        let _ = index.remove(&mut writer, start);
        writer.free_slots.push(entry.slot);
        writer.live_count -= 1;
        return Ok(region);
    }
    Err(PagerVmaError::Stale)
}

