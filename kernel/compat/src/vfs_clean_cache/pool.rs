//! Clean-cache lifecycle controls: `inotify` barrier, retirement, binding, growth, and reclaim.
//!
//! - **Owner:** `kernel-compat::vfs_clean_cache` enforces `vfsd` admission and
//!   memory-pressure reclaim without moving filesystem policy into Ring 0.
//! - **Boundary:** Accepts `vfsd`-authenticated epochs, identities, remote IDs,
//!   and reclaim counts; never touches paths or user memory.
//! - **Lifecycle:** `bind_remote_with_mode` installs remote bindings after
//!   dirty-identity checks; `ensure_pool_frames` grows hash buckets and frame
//!   slabs outside `CACHE`; `reclaim_clean_pages` returns unpinned clean/free
//!   frames outside `CACHE`.
//! - **Concurrency:** `INOTIFY_WATCHES_ACTIVE` toggles under `CACHE` so new
//!   read/write batches serialize against watch activation. All allocations and
//!   frame frees occur strictly outside `CACHE`.
//! - **Failure:** Conflicting dirty identities fail closed with `Invalid`;
//!   bucket/frame allocation pressure caps growth and triggers reclaim cleanly.
//! - **Forbidden:** Holding `CACHE` across bucket/frame alloc/free or
//!   `memory_pressure` checks, or reclaiming `Dirty`, `Filling`, `RetiredPinned`,
//!   or pinned slots.
//! - **Evidence:** `formal/vfs-clean-cache-audit.md` and
//!   `vfs_clean_cache::tests::low_memory_reclaim_keeps_dirty_and_pinned_pages_intact`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::backing::{
    FrameBacking, bucket_count_for, is_under_pressure, low_pressure_from_watermarks,
    max_clean_pages_for_usable, memory_snapshot,
};
use super::state::{FileMeta, RemoteBinding, Slot, SlotState};
use super::{
    CACHE, CleanCacheError, DirtyIdentity, EMPTY_BUCKET, INOTIFY_WATCHES_ACTIVE, NO_SLOT,
    POOL_AT_CAPACITY, RECLAIM_BATCH, SLAB_ALLOC_PAGES,
};

pub(crate) fn set_inotify_active(active: bool) {
    // Serialize the admission boundary with writes committing under CACHE
    // and reads acquiring a new batch of pins. In-flight, admitted reads may
    // finish copying their pins, but no new batch bypasses an active watch.
    let _cache = CACHE.lock();
    // ORDERING: pairs with Acquire loads in `inotify_active` to publish watch state.
    INOTIFY_WATCHES_ACTIVE.store(active, Ordering::Release);
}

#[inline]
pub(crate) fn inotify_active() -> bool {
    // ORDERING: pairs with Release store in `set_inotify_active`.
    INOTIFY_WATCHES_ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn retire(vfsd_epoch: u64, volume: u64, object: u64, generation: u64) {
    let mut cache = CACHE.lock();
    cache.sync_epoch(vfsd_epoch);
    if volume == 0 && object == 0 {
        // Global retirement is not an acknowledgement: dirty pages must stay
        // drainable, and pinned readers must retain their frames until unpin.
        cache.bindings.clear();
        let keys: Vec<(u64, u64)> = cache.files.keys().copied().collect();
        for (volume, object) in keys {
            cache.retire_file(volume, object, 0, false);
            if let Some(meta) = cache.files.get_mut(&(volume, object)) {
                // Reject a fill already copying outside the lock.
                meta.proof_serial = 0;
            }
        }
        return;
    }
    cache.retire_file(volume, object, generation, false);
}

#[cfg(test)]
pub(crate) fn bind_remote(
    vfsd_epoch: u64,
    remote_id: u64,
    volume: u64,
    object: u64,
    generation: u64,
    proof_serial: u64,
    file_len: u64,
) -> Result<(), CleanCacheError> {
    bind_remote_with_mode(
        vfsd_epoch,
        remote_id,
        volume,
        object,
        generation,
        1,
        proof_serial,
        file_len,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn bind_remote_with_mode(
    vfsd_epoch: u64,
    remote_id: u64,
    volume: u64,
    object: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    writable: bool,
) -> Result<(), CleanCacheError> {
    if vfsd_epoch == 0
        || remote_id == 0
        || volume == 0
        || object == 0
        || generation == 0
        || dvm_generation == 0
        || proof_serial == 0
    {
        return Err(CleanCacheError::Invalid);
    }
    let mut cache = CACHE.lock();
    cache.sync_epoch(vfsd_epoch);
    let key = (volume, object);
    if generation <= cache.tombstones.retired_through(key) {
        return Ok(());
    }
    if !cache.dirty_identity_allows(
        key,
        DirtyIdentity {
            generation,
            dvm_generation,
            proof_serial,
        },
    ) {
        return Err(CleanCacheError::Invalid);
    }
    if let Some(existing) = cache.files.get(&key).copied() {
        if existing.generation != generation
            || existing.dvm_generation != dvm_generation
            || existing.proof_serial != proof_serial
        {
            cache.retire_file(volume, object, existing.generation, false);
            let surviving_head = cache.files.get(&key).map_or(NO_SLOT, |meta| meta.head);
            cache.files.insert(
                key,
                FileMeta {
                    vfsd_epoch,
                    generation,
                    dvm_generation,
                    proof_serial,
                    file_len,
                    writable_len: if writable { file_len } else { 0 },
                    head: surviving_head,
                },
            );
        } else if let Some(entry) = cache.files.get_mut(&key) {
            entry.file_len = file_len;
            if writable {
                entry.writable_len = file_len;
            }
        }
    } else {
        cache.files.insert(
            key,
            FileMeta {
                vfsd_epoch,
                generation,
                dvm_generation,
                proof_serial,
                file_len,
                writable_len: if writable { file_len } else { 0 },
                head: NO_SLOT,
            },
        );
    }
    cache.bindings.insert(
        remote_id,
        RemoteBinding {
            vfsd_epoch,
            volume,
            object,
            writable,
        },
    );
    Ok(())
}

pub(super) fn ensure_pool_frames(
    vfsd_epoch: u64,
    min_free: usize,
    target_total: usize,
    retired_check: Option<((u64, u64), u64)>,
) -> bool {
    enum Step {
        Done,
        GrowBuckets(usize),
        AllocFrames(usize),
    }

    loop {
        let (usable, free, min_free_bytes, sub_low) = memory_snapshot();
        let ceiling = max_clean_pages_for_usable(usable);
        let under_pressure = low_pressure_from_watermarks(free, min_free_bytes, sub_low);
        if under_pressure {
            let _ = reclaim_clean_pages(RECLAIM_BATCH);
            return true;
        }
        let limit = target_total.min(ceiling);
        let step = {
            let mut cache = CACHE.lock();
            cache.sync_epoch(vfsd_epoch);
            if let Some((key, generation)) = retired_check {
                if generation <= cache.tombstones.retired_through(key) {
                    return false;
                }
            }
            let free_deficit = min_free.saturating_sub(cache.free_slots.len());
            let total_deficit = limit.saturating_sub(cache.backed_frames);
            let headroom = super::backing::compute_additional_growth_pages(
                cache.backed_frames,
                usable,
                free,
                min_free_bytes,
            );
            // ORDERING: hint read by `try_write_range` before attempting pool growth.
            if cache.backed_frames >= ceiling {
                POOL_AT_CAPACITY.store(true, Ordering::Release);
            } else {
                POOL_AT_CAPACITY.store(false, Ordering::Release);
            }
            let need_alloc = if headroom == 0 || (free_deficit == 0 && total_deficit == 0) {
                0
            } else if free_deficit == 0 {
                total_deficit.min(headroom).min(SLAB_ALLOC_PAGES)
            } else {
                headroom.min(SLAB_ALLOC_PAGES)
            };
            let extra_slots = need_alloc.saturating_sub(cache.unbacked_slots.len());
            let desired_slot_cap = cache.slots.len().saturating_add(extra_slots);
            let want_buckets = if desired_slot_cap == 0 && cache.buckets.is_empty() {
                0
            } else {
                bucket_count_for(desired_slot_cap)
            };
            if want_buckets > cache.buckets.len() {
                Step::GrowBuckets(want_buckets)
            } else if need_alloc > 0 {
                Step::AllocFrames(need_alloc)
            } else {
                Step::Done
            }
        };
        match step {
            Step::Done => return true,
            Step::GrowBuckets(new_len) => {
                let mut new_buckets = Vec::new();
                if new_buckets.try_reserve_exact(new_len).is_err() {
                    return true;
                }
                new_buckets.resize(new_len, EMPTY_BUCKET);
                let old_buckets = {
                    let mut cache = CACHE.lock();
                    cache.sync_epoch(vfsd_epoch);
                    cache.install_buckets(new_buckets)
                };
                drop(old_buckets);
            }
            Step::AllocFrames(need_alloc) => {
                let mut batch = Vec::new();
                FrameBacking::alloc_batch(need_alloc, &mut batch);
                if batch.is_empty() {
                    return true;
                }
                let mut overflow = Vec::new();
                {
                    let mut cache = CACHE.lock();
                    cache.sync_epoch(vfsd_epoch);
                    for frame in batch {
                        if cache.backed_frames >= ceiling {
                            overflow.push(frame);
                            continue;
                        }
                        if let Some(idx) = cache.unbacked_slots.pop() {
                            let slot = &mut cache.slots[idx as usize];
                            debug_assert_eq!(slot.state, SlotState::Free);
                            debug_assert!(slot.frame.is_none());
                            slot.frame = Some(frame);
                            cache.free_slots.push(idx);
                            cache.backed_frames += 1;
                        } else {
                            let idx = cache.slots.len() as u32;
                            cache.slots.push(Slot::new(frame));
                            cache.free_slots.push(idx);
                            cache.backed_frames += 1;
                        }
                    }
                    if cache.backed_frames >= ceiling {
                        // ORDERING: hint read by `try_write_range` to skip redundant growth checks.
                        POOL_AT_CAPACITY.store(true, Ordering::Release);
                    }
                }
                for frame in overflow {
                    frame.release();
                }
            }
        }
    }
}

/// Reclaims up to `max_pages` unpinned clean or free frames back to the
/// physical allocator. Never touches `Dirty`, `Filling`, `RetiredPinned`, or
/// pinned (`pin_count > 0`) slots, and never frees frames under `CACHE.lock()`.
pub(crate) fn reclaim_clean_pages(max_pages: usize) -> usize {
    if max_pages == 0 {
        return 0;
    }
    let mut total_reclaimed = 0usize;
    while total_reclaimed < max_pages {
        let want = (max_pages - total_reclaimed).min(RECLAIM_BATCH);
        let mut chunk = Vec::with_capacity(want);
        {
            let mut cache = CACHE.lock();
            while chunk.len() < want {
                let Some(idx) = cache.free_slots.pop() else {
                    break;
                };
                let slot = &mut cache.slots[idx as usize];
                debug_assert_eq!(slot.state, SlotState::Free);
                debug_assert_eq!(slot.pin_count, 0);
                if let Some(frame) = slot.frame.take() {
                    cache.unbacked_slots.push(idx);
                    cache.backed_frames = cache.backed_frames.saturating_sub(1);
                    chunk.push(frame);
                }
            }
            let len = cache.slots.len();
            if chunk.len() < want && len > 0 {
                let max_steps = len * 2;
                let mut steps = 0usize;
                while chunk.len() < want && steps < max_steps {
                    steps += 1;
                    let idx = cache.clock_hand % len;
                    cache.clock_hand = (idx + 1) % len;
                    let (is_victim, referenced) = {
                        let slot = &cache.slots[idx];
                        (
                            slot.state == SlotState::Resident && slot.pin_count == 0,
                            slot.referenced,
                        )
                    };
                    if !is_victim {
                        continue;
                    }
                    if referenced {
                        cache.slots[idx].referenced = false;
                        continue;
                    }
                    cache.detach_slot(idx as u32, false);
                    let pos = cache.free_slots.iter().rposition(|&s| s == idx as u32);
                    if let Some(free_pos) = pos {
                        let free_idx = cache.free_slots.swap_remove(free_pos);
                        let slot = &mut cache.slots[free_idx as usize];
                        if let Some(frame) = slot.frame.take() {
                            cache.unbacked_slots.push(free_idx);
                            cache.backed_frames = cache.backed_frames.saturating_sub(1);
                            chunk.push(frame);
                        }
                    }
                }
            }
            if !chunk.is_empty() {
                // ORDERING: hint tells `try_write_range` the pool now has headroom again.
                POOL_AT_CAPACITY.store(false, Ordering::Release);
            }
        }
        let got = chunk.len();
        for frame in chunk {
            frame.release();
        }
        if got == 0 {
            break;
        }
        total_reclaimed += got;
    }
    total_reclaimed
}

/// Reclaims up to `max_pages` clean unpinned frames only when `memory_pressure`
/// or physical free-page watermarks report low memory.
pub(crate) fn reclaim_under_pressure(max_pages: usize) -> usize {
    if is_under_pressure() {
        reclaim_clean_pages(max_pages)
    } else {
        0
    }
}

pub(crate) fn prewarm(vfsd_epoch: u64, target_pages: usize) -> Result<(), CleanCacheError> {
    if vfsd_epoch == 0 {
        return Err(CleanCacheError::Invalid);
    }
    let _ = ensure_pool_frames(vfsd_epoch, 0, target_pages, None);
    Ok(())
}

pub(crate) fn unbind_remote(remote_id: u64) {
    if remote_id == 0 {
        return;
    }
    let removed = CACHE.lock().bindings.remove(&remote_id);
    let _ = removed;
}
