//! Range protection, commit/decommit, and unmap rewrite transactions.
//!
//! - **Owner:** `kernel-ps` owns all-or-nothing VMA withdrawal and republication.
//! - **Boundary:** Enforces caller policy `ceiling`, `ExecMemoryPolicy`, and
//!   optional `ExpectedMm` before touching publications or PTEs.
//! - **Lifecycle:** Preflight splits/slots/headroom, hold `RangeRewrite`, withdraw
//!   all overlapping slots (restoring on drain timeout), run `mutate`, publish
//!   replacements, then update B-tree and free-slot lists.
//! - **Concurrency:** Lock order is `ProcessStateLock` -> `PAGER_VMA_WRITERS` ->
//!   installer drain -> address-space mutation -> frame descriptor.
//! - **Failure:** Drain timeout or `mutate` error restores withdrawn publications
//!   before returning; `Unstable` remains distinct from `Stale`.
//! - **Forbidden:** No leaving partially withdrawn ranges on error and no
//!   mutating PTEs before overlapping publications are withdrawn.
//! - **Evidence:** `pager_vma::tests` and `pager-vma-publication-*`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use kernel_mm::api::address_space::ExecMemoryPolicy;
use rustos_user_abi::pager::{
    PAGER_MAX_REGION_GROWTH_PER_PROTECT, PAGER_MAX_REGION_GROWTH_PER_UNMAP, PAGER_PAGE_BYTES,
    PagerRangeEdit, PagerRegionEdit, PagerVmRegionWire, VM_COMMIT_COMMITTED, VM_COMMIT_RESERVED,
    VM_PROT_EXECUTE, VM_PROT_WRITE, apply_region_edit, vm_prot_is_rwx,
};

use super::{
    BTreeEntry, ExpectedMm, FileVmaPins, MAX_PAGER_VMAS_PER_PROCESS, MAX_PUBLICATION_SEQUENCE,
    PagerVmaError, ProcessHandle, ProcessIdentity, RangeRewrite, VmaChunkBox, VmaStableNotify,
    build_default_vma_chunk, merge_adjacent_regions, process_slots, reclaim_stale_incarnation,
    region_matches_identity, writer_lock,
};

pub(super) fn rewrite_range<F>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    start: u64,
    end: u64,
    replacement_prot: Option<u32>,
    replacement_commit_state: Option<u16>,
    ceiling: usize,
    build: fn() -> Option<VmaChunkBox>,
    mutate: F,
) -> Result<bool, PagerVmaError>
where F: FnOnce() -> Result<(), PagerVmaError>,
{
    rewrite_range_for_policy(handle, identity, start, end, replacement_prot, replacement_commit_state, ceiling, build, ExecMemoryPolicy::StrictWx, mutate)
}

#[expect(clippy::too_many_arguments, reason = "exact range and policy admission")]
pub(super) fn rewrite_range_for_policy<F>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    start: u64,
    end: u64,
    replacement_prot: Option<u32>,
    replacement_commit_state: Option<u16>,
    ceiling: usize,
    build: fn() -> Option<VmaChunkBox>,
    policy: ExecMemoryPolicy,
    mutate: F,
) -> Result<bool, PagerVmaError>
where
    F: FnOnce() -> Result<(), PagerVmaError>,
{
    if start == 0
        || start >= end
        || !start.is_multiple_of(PAGER_PAGE_BYTES)
        || !end.is_multiple_of(PAGER_PAGE_BYTES)
    {
        return Err(PagerVmaError::Malformed);
    }
    if replacement_prot.is_some_and(|prot| {
        prot & !rustos_user_abi::pager::VM_PROT_KNOWN != 0
            || (vm_prot_is_rwx(prot) && policy != ExecMemoryPolicy::AllowRwx)
    }) {
        return Err(PagerVmaError::Denied);
    }
    if replacement_commit_state
        .is_some_and(|state| state != VM_COMMIT_RESERVED && state != VM_COMMIT_COMMITTED)
    {
        return Err(PagerVmaError::Malformed);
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
    if writer.live_count == 0 {
        return Ok(false);
    }
    let Some(btree_index) = slots.index() else {
        return Ok(false);
    };
    // O(log N + K) in-order query of overlapping and adjacent (merge-candidate)
    // regions. Entries arrive sorted by `start`, so no sort is required.
    let mut candidates: Vec<BTreeEntry> = Vec::new();
    btree_index.collect_range(start, end, true, &mut candidates)?;
    // Adjacent regions are merge candidates, not authority for the requested
    // interval. Repeating an unmap of an existing hole must not withdraw its
    // neighbors or report a stale process/MM incarnation.
    if !candidates
        .iter()
        .any(|entry| start < entry.end && entry.start < end)
    {
        return Ok(false);
    }
    let mut overlapping: Vec<(usize, PagerVmRegionWire)> = Vec::new();
    overlapping
        .try_reserve_exact(candidates.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    for entry in candidates {
        let slot_index = entry.slot as usize;
        let Some(region) = slots[slot_index].snapshot()? else {
            return Err(PagerVmaError::Stale);
        };
        overlapping.push((slot_index, region));
    }
    let live_total = writer.live_count;
    let overlapping_len = overlapping.len();
    let removing = replacement_prot.is_none() && replacement_commit_state.is_none();

    let process = handle.object_identity().ok_or(PagerVmaError::Stale)?;
    let mut cursor = start;
    let mut rewritten: Vec<PagerVmRegionWire> = Vec::new();
    let maximum_growth = if replacement_prot.is_none() && replacement_commit_state.is_none() {
        PAGER_MAX_REGION_GROWTH_PER_UNMAP
    } else {
        PAGER_MAX_REGION_GROWTH_PER_PROTECT
    };
    rewritten
        .try_reserve_exact(
            overlapping_len
                .checked_add(maximum_growth)
                .ok_or(PagerVmaError::Pressure)?,
        )
        .map_err(|_| PagerVmaError::Pressure)?;
    for (_, region) in overlapping.iter().copied() {
        if !region_matches_identity(region, process.slot(), identity) {
            return Err(PagerVmaError::Stale);
        }
        let intersects = start < region.end && region.start < end;
        if !intersects {
            rewritten.push(region);
            continue;
        }
        if !removing && region.start > cursor {
            return Err(PagerVmaError::Stale);
        }
        // The split/trim/remove rule is the shared ABI one. pagerd applies the
        // same call to its own replica of this region, so the two tables
        // cannot disagree about what an edit leaves behind - which is exactly
        // what happened while each side derived its own remainders.
        // A commit/decommit edit preserves protection. Supplying the region's
        // existing protection to the shared splitter distinguishes this from
        // unmap while keeping the geometry rule identical for both ABIs.
        let edit = PagerRangeEdit {
            start,
            end,
            replacement_prot: replacement_prot
                .or_else(|| replacement_commit_state.map(|_| region.prot)),
        };
        let mut push = |mut fragment: PagerVmRegionWire| {
            if let Some(commit_state) = replacement_commit_state
                && fragment.start >= start
                && fragment.end <= end
            {
                fragment.commit_state = commit_state;
            }
            rewritten.push(fragment);
        };
        match apply_region_edit(region, edit) {
            PagerRegionEdit::Untouched(_) => return Err(PagerVmaError::Stale),
            PagerRegionEdit::Removed => {}
            PagerRegionEdit::Replaced(only) => push(only),
            PagerRegionEdit::Split { left, right } => {
                push(left);
                push(right);
            }
            PagerRegionEdit::ProtectedSplit {
                left,
                middle,
                right,
            } => {
                push(left);
                push(middle);
                push(right);
            }
            PagerRegionEdit::Denied => return Err(PagerVmaError::Denied),
            PagerRegionEdit::Malformed => return Err(PagerVmaError::Malformed),
        }
        cursor = cursor.max(end.min(region.end));
    }
    merge_adjacent_regions(&mut rewritten);
    let rewritten_len = rewritten.len();
    debug_assert!(
        rewritten_len <= overlapping_len + maximum_growth,
        "one range edit may add at most one interior split's fragments"
    );
    if !removing && cursor < end {
        return Err(PagerVmaError::Stale);
    }
    let new_live = live_total
        .checked_sub(overlapping_len)
        .and_then(|rest| rest.checked_add(rewritten_len))
        .ok_or(PagerVmaError::Pressure)?;
    if rewritten_len > overlapping_len && new_live > ceiling {
        return Err(PagerVmaError::Pressure);
    }
    let extra_needed = rewritten_len.saturating_sub(overlapping_len);
    if extra_needed > 0 {
        writer.ensure_free_slots(slots, extra_needed, build)?;
    }
    let freed_on_shrink = overlapping_len.saturating_sub(rewritten_len);
    if freed_on_shrink > 0 {
        writer
            .free_slots
            .try_reserve(freed_on_shrink)
            .map_err(|_| PagerVmaError::Pressure)?;
    }
    btree_index.ensure_node_headroom(&mut writer, live_total.max(new_live))?;

    let free_len = writer.free_slots.len();
    let mut targets: Vec<usize> = Vec::new();
    targets
        .try_reserve_exact(rewritten_len)
        .map_err(|_| PagerVmaError::Pressure)?;
    for idx in 0..rewritten_len {
        let target_slot = if idx < overlapping_len {
            overlapping[idx].0
        } else {
            writer.free_slots[free_len - 1 - (idx - overlapping_len)] as usize
        };
        let sequence = slots[target_slot].sequence.load(Ordering::Relaxed);
        if sequence & 1 != 0 || sequence > MAX_PUBLICATION_SEQUENCE - 2 {
            return Err(PagerVmaError::Pressure);
        }
        targets.push(target_slot);
    }

    // A stable empty per-slot publication during withdrawal is NOT a real
    // unmap. Retain the whole-set odd interval through mutate and all rollback
    // or replacement publications so fault-time misses are restartable.
    let _rewrite = RangeRewrite::begin(handle)?;

    let _file_pins = FileVmaPins::capture(overlapping.iter().map(|(_, r)| r));
    // Withdrawal is all-or-nothing across the overlapping slots.
    //
    // `publish(None)` can fail after this writer has already withdrawn an
    // earlier slot, because withdrawal drains exception-time installers and
    // that drain can time out. Propagating straight out of the loop would
    // leave those earlier regions withdrawn and never restored: their pages
    // stay mapped in the address space but no longer fault, and no later
    // `munmap` can name them. Restore what this attempt withdrew before
    // reporting the failure, so a refused edit changes nothing at all.
    for (position, (slot_index, _)) in overlapping.iter().copied().enumerate() {
        let Err(error) = slots[slot_index].publish(None) else {
            continue;
        };
        for (restore_index, region) in overlapping[..position].iter().copied() {
            // Republication cannot drain, and its sequence headroom was
            // preflighted above, so this restore does not fail for a reason
            // the withdrawal just created.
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
    for index in 0..rewritten_len {
        slots[targets[index]].publish(Some(rewritten[index]))?;
    }
    // Update the O(log N) B-tree index and free-slot list only after `mutate`
    // and every replacement publication succeeded (still inside `_rewrite`).
    for (_, old_region) in overlapping.iter().copied() {
        let _ = btree_index.remove(&mut writer, old_region.start);
    }
    for _ in 0..extra_needed {
        let _ = writer.free_slots.pop();
    }
    for (slot_index, _) in overlapping[rewritten_len.min(overlapping_len)..]
        .iter()
        .copied()
    {
        writer.free_slots.push(slot_index as u32);
    }
    for idx in 0..rewritten_len {
        btree_index.insert(
            &mut writer,
            BTreeEntry {
                start: rewritten[idx].start,
                end: rewritten[idx].end,
                slot: targets[idx] as u32,
            },
        );
    }
    writer.live_count = new_live;
    Ok(true)
}

pub(super) fn rewrite_attenuated_range<F>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    start: u64,
    end: u64,
    replacement_prot: Option<u32>,
    mutate: F,
) -> Result<bool, PagerVmaError>
where
    F: FnOnce() -> Result<(), PagerVmaError>,
{
    rewrite_range(
        handle,
        identity,
        start,
        end,
        replacement_prot,
        None,
        MAX_PAGER_VMAS_PER_PROCESS,
        build_default_vma_chunk,
        mutate,
    )
}

pub(super) fn rewrite_attenuated_range_with_ceiling<F>(
    handle: ProcessHandle,
    identity: ProcessIdentity,
    start: u64,
    end: u64,
    replacement_prot: Option<u32>,
    ceiling: usize,
    mutate: F,
) -> Result<bool, PagerVmaError>
where
    F: FnOnce() -> Result<(), PagerVmaError>,
{
    rewrite_range(
        handle,
        identity,
        start,
        end,
        replacement_prot,
        None,
        ceiling,
        build_default_vma_chunk,
        mutate,
    )
}

/// Narrows protection over one exact range while enforcing `ceiling` on any
/// resulting VMA split.
///
/// Returning the stamped `(process_handle, process_generation)` lets the caller
/// publish the same narrowing to the pager under the identity ring0 actually
/// edited, rather than re-deriving one that could disagree - the same reason
/// [`unmap_for_process`] returns it.
pub fn protect_for_process_with_ceiling(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
    prot: u32,
    page_flags: x86_64::structures::paging::PageTableFlags,
    ceiling: usize,
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    let retained =
        super::super::process_table::retain_process_by_pid(process_id).ok_or(PagerVmaError::Stale)?;
    let identity = retained.live_identity().ok_or(PagerVmaError::Stale)?;
    ExpectedMm::check(expected, identity)?;
    let (vma_handle, vma_identity) = retained.vma_owner().ok_or(PagerVmaError::Stale)?;
    let page_count = end
        .checked_sub(start)
        .and_then(|bytes| usize::try_from(bytes / PAGER_PAGE_BYTES).ok())
        .ok_or(PagerVmaError::Malformed)?;
    let process = vma_handle
        .object_identity()
        .ok_or(PagerVmaError::Stale)?;
    let rewritten = retained.with_published_vma_state_mut(identity, (vma_handle, vma_identity), |state| {
        let policy = state.address_space().exec_memory_policy();
        if !policy.permits(prot & VM_PROT_WRITE != 0, prot & VM_PROT_EXECUTE != 0) {
            return Err(PagerVmaError::Denied);
        }
        rewrite_range_for_policy(
            vma_handle,
            vma_identity,
            start,
            end,
            Some(prot),
            None,
            ceiling,
            build_default_vma_chunk,
            policy,
            || {
                state
                    .address_space_mut()
                    .protect_present_prepared_pager_fault_pages_at(
                        x86_64::VirtAddr::new(start),
                        page_count,
                        page_flags,
                    )
                    .map(|_| ())
                    .map_err(|_| PagerVmaError::Stale)
            },
        )
    }).ok_or(PagerVmaError::Unstable)??;
    Ok(rewritten.then(|| (process.slot(), process.generation())))
}

/// Cleans up pager-owned leaves after a failed mapping publication.
pub fn unmap_for_process(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    let pages = end
        .checked_sub(start)
        .and_then(|bytes| usize::try_from(bytes / PAGER_PAGE_BYTES).ok())
        .ok_or(PagerVmaError::Malformed)?;
    unmap_for_process_inner(
        process_id,
        expected,
        start,
        end,
        false,
        |state| {
            state
                .address_space_mut()
                .unmap_present_prepared_pager_fault_pages_at(x86_64::VirtAddr::new(start), pages)
                .map(|_| ())
                .map_err(|_| PagerVmaError::Stale)
        },
        |_| {},
    )
}

/// Unmaps pager publications and caller-owned PTEs under one process-state
/// lock. `mutate` must preflight the ENTIRE sparse/mixed range before removing
/// any leaf, preserve borrowed backing through TLB ACK, and never yield/IPC.
/// `release` drops mapping records only after the VMA writer/epoch has ended,
/// still under the same process-state lock (no mmap may fill a hole between).
/// The returned identity names pager publication work, not whether PTE work ran.
pub fn unmap_for_process_with(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
    mutate: impl FnOnce(&mut super::super::UserProcessState) -> Result<(), PagerVmaError>,
    release: impl FnOnce(&mut super::super::UserProcessState),
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    unmap_for_process_inner(process_id, expected, start, end, true, mutate, release)
}

/// Unmaps pager publications and caller-owned PTEs while enforcing `ceiling` on
/// any interior VMA split.
pub fn unmap_for_process_with_ceiling(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
    ceiling: usize,
    mutate: impl FnOnce(&mut super::super::UserProcessState) -> Result<(), PagerVmaError>,
    release: impl FnOnce(&mut super::super::UserProcessState),
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    unmap_for_process_inner_with_ceiling(
        process_id,
        expected,
        start,
        end,
        true,
        Some(ceiling),
        mutate,
        release,
    )
}

fn unmap_for_process_inner(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
    mutate_without_publication: bool,
    mutate: impl FnOnce(&mut super::super::UserProcessState) -> Result<(), PagerVmaError>,
    release: impl FnOnce(&mut super::super::UserProcessState),
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    unmap_for_process_inner_with_ceiling(
        process_id,
        expected,
        start,
        end,
        mutate_without_publication,
        None,
        mutate,
        release,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared unmap transaction core supporting both default and explicit policy ceiling"
)]
fn unmap_for_process_inner_with_ceiling(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
    mutate_without_publication: bool,
    ceiling: Option<usize>,
    mutate: impl FnOnce(&mut super::super::UserProcessState) -> Result<(), PagerVmaError>,
    release: impl FnOnce(&mut super::super::UserProcessState),
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    let retained =
        super::super::process_table::retain_process_by_pid(process_id).ok_or(PagerVmaError::Stale)?;
    let identity = retained.live_identity().ok_or(PagerVmaError::Stale)?;
    ExpectedMm::check(expected, identity)?;
    let (vma_handle, vma_identity) = retained.vma_owner().ok_or(PagerVmaError::Stale)?;
    let process = vma_handle
        .object_identity()
        .ok_or(PagerVmaError::Stale)?;
    let unmapped = retained.with_published_vma_state_mut(identity, (vma_handle, vma_identity), |state| {
        let mut mutate = Some(mutate);
        let rewritten = match ceiling {
            None => rewrite_attenuated_range(vma_handle, vma_identity, start, end, None, || {
                {
                    let Some(f) = mutate.take() else {
                        panic!(
                            "pager_vma::rewrite: unmap mutation consumed twice (pid={process_id}, range={start:#x}..{end:#x})"
                        );
                    };
                    f(state)
                }
            })?,
            Some(ceiling) => rewrite_attenuated_range_with_ceiling(
                vma_handle,
                vma_identity,
                start,
                end,
                None,
                ceiling,
                || {
                    let Some(f) = mutate.take() else {
                        panic!(
                            "pager_vma::rewrite: unmap mutation consumed twice (pid={process_id}, range={start:#x}..{end:#x})"
                        );
                    };
                    f(state)
                },
            )?,
        };
        // No intersecting pager VMA is still a valid sparse/legacy unmap.
        if mutate_without_publication {
            if let Some(mutate) = mutate {
                mutate(state)?;
            }
        }
        release(state);
        Ok::<_, PagerVmaError>(rewritten)
    }).ok_or(PagerVmaError::Unstable)??;
    Ok(unmapped.then(|| (process.slot(), process.generation())))
}

/// Commits or decommits one fully reserved range without changing ownership.
///
/// A reserved range remains the VMA authority but refuses every access.
/// Decommit first removes any resident leaves; commit publishes only the state
/// transition and lets later faults populate backing. This is the primitive
/// required by Windows `MEM_RESERVE`/`MEM_COMMIT` and is also usable by future
/// Linux decommit policy without creating another allocation ledger.
pub fn set_commit_state_for_process(
    process_id: u64,
    start: u64,
    end: u64,
    commit_state: u16,
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    commit_and_protect_for_process_with_ceiling(
        process_id,
        None,
        start,
        end,
        None,
        None,
        commit_state,
        MAX_PAGER_VMAS_PER_PROCESS,
    )
}

/// Atomically updates `commit_state` (and optionally `prot` + present PTE flags)
/// over `[start, end)` while honoring the target process's `ExecMemoryPolicy`.
pub fn commit_and_protect_for_process_with_ceiling(
    process_id: u64,
    expected: Option<ExpectedMm>,
    start: u64,
    end: u64,
    prot: Option<u32>,
    page_flags: Option<x86_64::structures::paging::PageTableFlags>,
    commit_state: u16,
    ceiling: usize,
) -> Result<Option<(u64, u64)>, PagerVmaError> {
    let retained =
        super::super::process_table::retain_process_by_pid(process_id).ok_or(PagerVmaError::Stale)?;
    let identity = retained.live_identity().ok_or(PagerVmaError::Stale)?;
    ExpectedMm::check(expected, identity)?;
    let (vma_handle, vma_identity) = retained.vma_owner().ok_or(PagerVmaError::Stale)?;
    let page_count = end
        .checked_sub(start)
        .and_then(|bytes| usize::try_from(bytes / PAGER_PAGE_BYTES).ok())
        .ok_or(PagerVmaError::Malformed)?;
    let process = vma_handle
        .object_identity()
        .ok_or(PagerVmaError::Stale)?;
    let ceiling = ceiling.min(MAX_PAGER_VMAS_PER_PROCESS);
    let rewritten = retained.with_published_vma_state_mut(identity, (vma_handle, vma_identity), |state| {
        let policy = state.address_space().exec_memory_policy();
        if let Some(p) = prot
            && !policy.permits(p & VM_PROT_WRITE != 0, p & VM_PROT_EXECUTE != 0)
        {
            return Err(PagerVmaError::Denied);
        }
        rewrite_range_for_policy(
            vma_handle,
            vma_identity,
            start,
            end,
            prot,
            Some(commit_state),
            ceiling,
            build_default_vma_chunk,
            policy,
            || {
                if commit_state == VM_COMMIT_RESERVED {
                    return state
                        .address_space_mut()
                        .unmap_present_prepared_pager_fault_pages_at(
                            x86_64::VirtAddr::new(start),
                            page_count,
                        )
                        .map(|_| ())
                        .map_err(|_| PagerVmaError::Stale);
                }
                if let Some(flags) = page_flags {
                    return state
                        .address_space_mut()
                        .protect_present_prepared_pager_fault_pages_at(
                            x86_64::VirtAddr::new(start),
                            page_count,
                            flags,
                        )
                        .map(|_| ())
                        .map_err(|_| PagerVmaError::Stale);
                }
                Ok(())
            },
        )
    }).ok_or(PagerVmaError::Unstable)??;
    Ok(rewritten.then(|| (process.slot(), process.generation())))
}

