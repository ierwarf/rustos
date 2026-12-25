//! Clean-page population and zero-copy bridge transfer to `library_cache`.
//!
//! - **Owner:** `kernel-compat::vfs_clean_cache` fills resident clean frames from
//!   `vfsd` and hands eligible uncontended frames to `library_cache` callers.
//! - **Boundary:** Callers pass validated offsets/lengths, copy callbacks, and
//!   live-proof predicates; no `library_cache` lock is acquired here.
//! - **Lifecycle:** `supply_pages` reserves `Filling` slots, copies outside
//!   `CACHE`, then publishes `Resident` slots (or rolls back on error/retire).
//!   `prepare_clean_bridge_batch` pins resident pages, verifies proof off-lock,
//!   then detaches uncontended frames (`Owned`) or keeps pins (`Copy`).
//! - **Concurrency:** Never holds `CACHE` across `copy_from_src`,
//!   `verify_live_proof`, or frame release; `CleanBridgeBatch::drop` unpins
//!   `Copy` slots and restores unconsumed `Owned` frames.
//! - **Failure:** Overflow, invalid alignment, stale epochs/tombstones, dirty
//!   files, active `inotify`, or failed proofs abort without publishing partial
//!   or stale pages; unbacked overflow frames are released outside `CACHE`.
//! - **Forbidden:** Panicking on slot/frame absence, mutating `Dirty` slots
//!   during `supply_pages`, or holding `CACHE` alongside `library_cache::REGISTRY`.
//! - **Evidence:** `vfs_clean_cache::tests::clean_bridge_rechecks_identity_proof_dirty_state_and_inotify`
//!   and `clean_bridge_batch_detaches_uncontended_pages_falls_back_when_pinned_and_restores_unused`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::backing::{FrameBacking, max_clean_pages};
use super::pool::{ensure_pool_frames, inotify_active};
use super::state::{FileMeta, PinBatchGuard, PinnedSlice, RemoteBinding, Slot, SlotState, hash_lookup};
use super::{CACHE, CleanCacheError, CleanFileKey, DirtyIdentity, NO_SLOT, PAGE_SIZE, POOL_AT_CAPACITY};

#[derive(Clone, Copy)]
struct PreparedPage {
    slot_idx: u32,
    frame_token: u64,
    page_index: u64,
    valid_bytes: usize,
    src_offset: usize,
}

/// Populates up to `MAX_SUPPLY_PAGES` pages cleanly using `copy_from_src(src_off, dst)`
/// outside the cache mutex. `offset` must be 4 KiB-aligned.
#[allow(clippy::too_many_arguments)]
pub(crate) fn supply_pages(
    vfsd_epoch: u64,
    volume: u64,
    object: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    offset: u64,
    data_len: usize,
    remote_id: u64,
    mut copy_from_src: impl FnMut(usize, &mut [u8]) -> Result<(), i64>,
) -> Result<(), CleanCacheError> {
    let end = offset.checked_add(data_len as u64).ok_or(CleanCacheError::Invalid)?;
    if vfsd_epoch == 0
        || volume == 0
        || object == 0
        || generation == 0
        || dvm_generation == 0
        || proof_serial == 0
        || !offset.is_multiple_of(PAGE_SIZE as u64)
        || data_len == 0
        || data_len > 512 * 1024
        || end > file_len
        || (!data_len.is_multiple_of(PAGE_SIZE) && end != file_len)
    {
        return Err(CleanCacheError::Invalid);
    }

    let page_count = data_len.div_ceil(PAGE_SIZE);
    let start_page = offset / PAGE_SIZE as u64;
    let key = (volume, object);

    // Ensure enough frames exist in the pool before acquiring Filling slots.
    if !ensure_pool_frames(vfsd_epoch, page_count, 0, Some((key, generation))) {
        return Ok(());
    }

    let mut prepared: Vec<PreparedPage> = Vec::with_capacity(page_count);
    {
        let mut cache_guard = CACHE.lock();
        let cache = &mut *cache_guard;
        cache.sync_epoch(vfsd_epoch);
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
            }
        }
        let surviving_head = cache.files.get(&key).map_or(NO_SLOT, |meta| meta.head);
        cache
            .files
            .entry(key)
            .and_modify(|meta| {
                meta.vfsd_epoch = vfsd_epoch;
                meta.file_len = file_len;
                meta.generation = generation;
                meta.dvm_generation = dvm_generation;
                meta.proof_serial = proof_serial;
            })
            .or_insert(FileMeta {
                vfsd_epoch,
                generation,
                dvm_generation,
                proof_serial,
                file_len,
                writable_len: 0,
                head: surviving_head,
            });
        if remote_id != 0 {
            let keep_writable = cache
                .bindings
                .get(&remote_id)
                .is_some_and(|b| b.writable && b.volume == volume && b.object == object);
            cache.bindings.insert(
                remote_id,
                RemoteBinding {
                    vfsd_epoch,
                    volume,
                    object,
                    writable: keep_writable,
                },
            );
        }

        for page_i in 0..page_count {
            let page_index = start_page + page_i as u64;
            let src_offset = page_i * PAGE_SIZE;
            let valid_bytes = (data_len - src_offset).min(PAGE_SIZE);
            if let Some(existing_idx) =
                hash_lookup(&cache.buckets, &cache.slots, volume, object, page_index)
            {
                let slot = &mut cache.slots[existing_idx as usize];
                if slot.state == SlotState::Dirty {
                    continue;
                }
                if slot.state == SlotState::Resident
                    && slot.generation == generation
                    && slot.proof_serial == proof_serial
                    && valid_bytes == PAGE_SIZE
                {
                    slot.referenced = true;
                    continue;
                }
                cache.detach_slot(existing_idx, false);
            }
            let Some(slot_idx) = cache.acquire_free_or_evict() else {
                break;
            };
            let frame_token = {
                let slot = &mut cache.slots[slot_idx as usize];
                let Some(frame) = slot.frame.as_ref() else {
                    cache.unbacked_slots.push(slot_idx);
                    continue;
                };
                let token = frame.addr_token();
                slot.state = SlotState::Filling;
                slot.volume = volume;
                slot.object = object;
                slot.page_index = page_index;
                slot.generation = generation;
                slot.proof_serial = proof_serial;
                slot.valid_bytes = valid_bytes as u16;
                slot.pin_count = 0;
                slot.referenced = false;
                token
            };
            prepared.push(PreparedPage {
                slot_idx,
                frame_token,
                page_index,
                valid_bytes,
                src_offset,
            });
        }
    }

    if prepared.is_empty() {
        return Ok(());
    }

    let mut copy_err: Option<i64> = None;
    for item in &prepared {
        // SAFETY: `slot_idx` is in `Filling`, unreachable from index, eviction, or readers.
        let buf = unsafe { FrameBacking::mut_slice_from_token(item.frame_token) };
        if let Err(errno) = copy_from_src(item.src_offset, &mut buf[..item.valid_bytes]) {
            copy_err = Some(errno);
            break;
        }
        if item.valid_bytes < PAGE_SIZE {
            buf[item.valid_bytes..PAGE_SIZE].fill(0);
        }
    }

    let mut cache_guard = CACHE.lock();
    let cache = &mut *cache_guard;
    let aborted = copy_err.is_some()
        || cache.last_vfsd_epoch != vfsd_epoch
        || generation <= cache.tombstones.retired_through(key)
        || cache
            .files
            .get(&key)
            .is_none_or(|m| m.generation != generation || m.proof_serial != proof_serial);

    if aborted {
        for item in prepared {
            let slot = &mut cache.slots[item.slot_idx as usize];
            slot.state = SlotState::Free;
            slot.volume = 0;
            slot.object = 0;
            slot.generation = 0;
            slot.proof_serial = 0;
            slot.valid_bytes = 0;
            slot.file_prev = NO_SLOT;
            slot.file_next = NO_SLOT;
            cache.free_slots.push(item.slot_idx);
        }
        return match copy_err {
            Some(errno) => Err(CleanCacheError::Fault(errno)),
            None => Ok(()),
        };
    }

    for item in prepared {
        if let Some(dup_idx) =
            hash_lookup(&cache.buckets, &cache.slots, volume, object, item.page_index)
        {
            if cache.slots[dup_idx as usize].state == SlotState::Dirty {
                let slot = &mut cache.slots[item.slot_idx as usize];
                slot.state = SlotState::Free;
                slot.volume = 0;
                slot.object = 0;
                slot.generation = 0;
                slot.proof_serial = 0;
                slot.valid_bytes = 0;
                slot.file_prev = NO_SLOT;
                slot.file_next = NO_SLOT;
                cache.free_slots.push(item.slot_idx);
                continue;
            }
            cache.detach_slot(dup_idx, false);
        }
        if !cache.can_hash_insert() {
            let slot = &mut cache.slots[item.slot_idx as usize];
            slot.state = SlotState::Free;
            slot.volume = 0;
            slot.object = 0;
            slot.generation = 0;
            slot.proof_serial = 0;
            slot.valid_bytes = 0;
            slot.file_prev = NO_SLOT;
            slot.file_next = NO_SLOT;
            cache.free_slots.push(item.slot_idx);
            continue;
        }
        {
            let slot = &mut cache.slots[item.slot_idx as usize];
            slot.state = SlotState::Resident;
            slot.valid_bytes = item.valid_bytes as u16;
            slot.referenced = true;
        }
        cache.insert_index(item.slot_idx);
        cache.link_slot_to_file(volume, object, item.slot_idx);
    }
    Ok(())
}

/// Maximum contiguous pages transferred or pinned in one clean-cache ->
/// `library_cache` bridge pass.
pub(crate) const CLEAN_BRIDGE_MAX_PAGES: usize = 8;

/// One clean page prepared for bridging into a `library_cache` demand object.
pub(crate) enum BridgedCleanPage {
    /// Exclusively detached clean frame owned by the caller until either
    /// transferred into `frame_source::supply_frame_source_owned` or restored
    /// via [`restore_unbacked_frames`]. Zero 4 KiB memcpy and zero frame alloc.
    Owned {
        page_index: u64,
        valid_bytes: usize,
        frame: FrameBacking,
    },
    /// Pinned clean frame that could not be detached (e.g. a concurrent reader
    /// holds another pin). Valid until the owning [`CleanBridgeBatch`] drops.
    Copy {
        page_index: u64,
        frame_token: u64,
        valid_bytes: usize,
    },
}

/// Allocation-free batch of clean pages prepared for `library_cache` bridging.
/// Dropping unpins every `Copy` slot and restores any unconsumed `Owned`
/// frames outside any `library_cache` lock.
pub(crate) struct CleanBridgeBatch {
    pages: [Option<BridgedCleanPage>; CLEAN_BRIDGE_MAX_PAGES],
    count: usize,
    copy_slots: [u32; CLEAN_BRIDGE_MAX_PAGES],
    copy_count: usize,
}

impl CleanBridgeBatch {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub(crate) fn take(&mut self, index: usize) -> Option<BridgedCleanPage> {
        self.pages.get_mut(index).and_then(Option::take)
    }
}

impl Drop for CleanBridgeBatch {
    fn drop(&mut self) {
        if self.copy_count > 0 {
            let mut cache = CACHE.lock();
            for &slot_idx in &self.copy_slots[..self.copy_count] {
                cache.unpin_slot(slot_idx);
            }
            self.copy_count = 0;
        }
        let mut leftovers = [const { None::<FrameBacking> }; CLEAN_BRIDGE_MAX_PAGES];
        let mut n = 0;
        for slot in &mut self.pages[..self.count] {
            if let Some(BridgedCleanPage::Owned { frame, .. }) = slot.take() {
                leftovers[n] = Some(frame);
                n += 1;
            }
        }
        if n > 0 {
            restore_unbacked_frames(&mut leftovers[..n]);
        }
    }
}

/// Returns unconsumed or rejected detached frames back to `vfs_clean_cache`'s
/// free frame pool (respecting the usable-RAM ceiling) and frees any overflow
/// strictly outside `CACHE.lock()`.
pub(crate) fn restore_unbacked_frames(frames: &mut [Option<FrameBacking>]) {
    let mut overflow = [const { None::<FrameBacking> }; CLEAN_BRIDGE_MAX_PAGES];
    let mut overflow_len = 0;
    let ceiling = max_clean_pages();
    {
        let mut cache = CACHE.lock();
        for item in frames.iter_mut() {
            let Some(frame) = item.take() else { continue };
            if cache.backed_frames >= ceiling {
                if overflow_len < overflow.len() {
                    overflow[overflow_len] = Some(frame);
                    overflow_len += 1;
                } else {
                    drop(cache);
                    frame.release();
                    cache = CACHE.lock();
                }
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
        if cache.backed_frames < ceiling {
            // ORDERING: hint tells `try_write_range` the pool now has headroom again.
            POOL_AT_CAPACITY.store(false, Ordering::Release);
        }
    }
    for slot in &mut overflow[..overflow_len] {
        if let Some(frame) = slot.take() {
            frame.release();
        }
    }
}

/// Prepares up to `max_pages` (capped at [`CLEAN_BRIDGE_MAX_PAGES`]) clean
/// resident pages for zero-copy transfer into `library_cache`.
///
/// Only pages whose bit is set in `missing_mask` are detached or returned.
/// When a page has no competing reader (`pin_count == 1`), its exclusive
/// `FrameBacking` is detached directly (`BridgedCleanPage::Owned`) so
/// `library_cache` adopts the physical frame with zero 4 KiB memcpy and zero
/// `alloc_frame()`. Concurrent-reader pages fall back cleanly to
/// `BridgedCleanPage::Copy`. Never holds `CACHE.lock()` across
/// `verify_live_proof` or any `library_cache` operation.
pub(crate) fn prepare_clean_bridge_batch(
    key: CleanFileKey,
    first_page: u64,
    max_pages: usize,
    missing_mask: u8,
    mut verify_live_proof: impl FnMut(u64, u64, u64) -> bool,
) -> Option<CleanBridgeBatch> {
    if max_pages == 0
        || missing_mask == 0
        || inotify_active()
        || key.volume == 0
        || key.object == 0
        || key.generation == 0
        || key.storage_epoch == 0
        || key.file_len == 0
    {
        return None;
    }
    let start_offset = first_page.checked_mul(PAGE_SIZE as u64)?;
    if start_offset >= key.file_len {
        return None;
    }
    let limit = max_pages.min(CLEAN_BRIDGE_MAX_PAGES);
    let mut guard = PinBatchGuard::new();

    let batch_meta = {
        let mut cache = CACHE.lock();
        if inotify_active() {
            return None;
        }
        let fkey = (key.volume, key.object);
        if key.generation <= cache.tombstones.retired_through(fkey) {
            return None;
        }
        if cache
            .dirty_index
            .range((key.volume, key.object, 0)..=(key.volume, key.object, u64::MAX))
            .next()
            .is_some()
        {
            return None;
        }
        let file = cache.files.get(&fkey).copied()?;
        if file.vfsd_epoch == 0
            || file.vfsd_epoch != cache.last_vfsd_epoch
            || file.generation != key.generation
            || file.dvm_generation != key.storage_epoch
            || file.proof_serial == 0
            || file.file_len != key.file_len
        {
            return None;
        }
        let mut count = 0usize;
        while count < limit {
            let Some(page_index) = first_page.checked_add(count as u64) else {
                break;
            };
            let Some(page_offset) = page_index.checked_mul(PAGE_SIZE as u64) else {
                break;
            };
            if page_offset >= key.file_len {
                break;
            }
            let expected_valid = (key.file_len - page_offset).min(PAGE_SIZE as u64) as usize;
            let Some(slot_idx) =
                hash_lookup(&cache.buckets, &cache.slots, key.volume, key.object, page_index)
            else {
                break;
            };
            let slot = &mut cache.slots[slot_idx as usize];
            if slot.state != SlotState::Resident
                || slot.generation != key.generation
                || slot.proof_serial != file.proof_serial
                || slot.valid_bytes as usize != expected_valid
            {
                break;
            }
            let Some(frame) = slot.frame.as_ref() else {
                break;
            };
            slot.pin_count += 1;
            slot.referenced = true;
            guard.slices[count].write(PinnedSlice {
                slot_idx,
                frame_token: frame.addr_token(),
                page_off: 0,
                len: expected_valid,
            });
            count += 1;
        }
        if count == 0 {
            None
        } else {
            guard.count = count;
            guard.active = true;
            Some((file.vfsd_epoch, file.dvm_generation, file.proof_serial))
        }
    };

    let (vfsd_epoch, dvm_generation, proof_serial) = batch_meta?;
    if !verify_live_proof(vfsd_epoch, dvm_generation, proof_serial) {
        guard.release();
        return None;
    }

    let pinned_count = guard.count;
    // Take ownership of the pin batch manually so each slot is either detached
    // (dropping our pin to 0), retained in `batch.copy_slots`, or unpinned here.
    guard.active = false;
    guard.count = 0;

    let mut batch = CleanBridgeBatch {
        pages: [const { None }; CLEAN_BRIDGE_MAX_PAGES],
        count: 0,
        copy_slots: [0; CLEAN_BRIDGE_MAX_PAGES],
        copy_count: 0,
    };

    let mut unpin_only = [0_u32; CLEAN_BRIDGE_MAX_PAGES];
    let mut unpin_only_count = 0;

    {
        let mut cache = CACHE.lock();
        let fkey = (key.volume, key.object);
        let still_valid = !inotify_active()
            && cache.last_vfsd_epoch == vfsd_epoch
            && key.generation > cache.tombstones.retired_through(fkey)
            && cache
                .dirty_index
                .range((key.volume, key.object, 0)..=(key.volume, key.object, u64::MAX))
                .next()
                .is_none()
            && cache.files.get(&fkey).is_some_and(|file| {
                file.vfsd_epoch == vfsd_epoch
                    && file.generation == key.generation
                    && file.dvm_generation == dvm_generation
                    && file.proof_serial == proof_serial
                    && file.file_len == key.file_len
            });

        for i in 0..pinned_count {
            // SAFETY: `0..pinned_count` were initialized under `CACHE.lock()`.
            let item = unsafe { guard.slices[i].assume_init() };
            let want = (missing_mask & (1_u8 << i)) != 0;
            if !still_valid || !want {
                unpin_only[unpin_only_count] = item.slot_idx;
                unpin_only_count += 1;
                continue;
            }
            let stolen_frame = {
                let slot = &mut cache.slots[item.slot_idx as usize];
                if slot.state == SlotState::Resident
                    && slot.pin_count == 1
                    && slot.generation == key.generation
                    && slot.proof_serial == proof_serial
                    && slot.valid_bytes as usize == item.len
                {
                    slot.frame.take()
                } else {
                    None
                }
            };
            if let Some(frame) = stolen_frame {
                let (vol, obj, page_idx, prev, next) = {
                    let slot = &cache.slots[item.slot_idx as usize];
                    (
                        slot.volume,
                        slot.object,
                        slot.page_index,
                        slot.file_prev,
                        slot.file_next,
                    )
                };
                cache.remove_index(vol, obj, page_idx);
                if prev != NO_SLOT {
                    cache.slots[prev as usize].file_next = next;
                } else if let Some(file) = cache.files.get_mut(&(vol, obj))
                    && file.head == item.slot_idx
                {
                    file.head = next;
                }
                if next != NO_SLOT {
                    cache.slots[next as usize].file_prev = prev;
                }
                {
                    let slot = &mut cache.slots[item.slot_idx as usize];
                    slot.pin_count = 0;
                    slot.state = SlotState::Free;
                    slot.volume = 0;
                    slot.object = 0;
                    slot.generation = 0;
                    slot.proof_serial = 0;
                    slot.valid_bytes = 0;
                    slot.referenced = false;
                    slot.file_prev = NO_SLOT;
                    slot.file_next = NO_SLOT;
                }
                cache.unbacked_slots.push(item.slot_idx);
                cache.backed_frames = cache.backed_frames.saturating_sub(1);
                batch.pages[batch.count] = Some(BridgedCleanPage::Owned {
                    page_index: first_page + i as u64,
                    valid_bytes: item.len,
                    frame,
                });
                batch.count += 1;
            } else {
                let can_copy = {
                    let slot = &cache.slots[item.slot_idx as usize];
                    slot.state == SlotState::Resident
                        && slot.generation == key.generation
                        && slot.proof_serial == proof_serial
                        && slot.valid_bytes as usize == item.len
                        && slot.frame.is_some()
                };
                if can_copy {
                    batch.copy_slots[batch.copy_count] = item.slot_idx;
                    batch.copy_count += 1;
                    batch.pages[batch.count] = Some(BridgedCleanPage::Copy {
                        page_index: first_page + i as u64,
                        frame_token: item.frame_token,
                        valid_bytes: item.len,
                    });
                    batch.count += 1;
                } else {
                    unpin_only[unpin_only_count] = item.slot_idx;
                    unpin_only_count += 1;
                }
            }
        }

        for &slot_idx in &unpin_only[..unpin_only_count] {
            cache.unpin_slot(slot_idx);
        }
        if cache.backed_frames < max_clean_pages() {
            // ORDERING: hint tells `try_write_range` the pool now has headroom again.
            POOL_AT_CAPACITY.store(false, Ordering::Release);
        }
    }

    // Defense-in-depth: guarantee any short EOF tail is strictly zeroed on our
    // now-exclusively-owned detached frame before handing it to `frame_source`.
    for slot in &batch.pages[..batch.count] {
        if let Some(BridgedCleanPage::Owned {
            valid_bytes, frame, ..
        }) = slot
            && *valid_bytes < PAGE_SIZE
        {
            // SAFETY: detached exclusively owned frame; no other reader can reach it.
            let buf = unsafe { FrameBacking::mut_slice_from_token(frame.addr_token()) };
            buf[*valid_bytes..PAGE_SIZE].fill(0);
        }
    }

    if batch.count == 0 {
        None
    } else {
        Some(batch)
    }
}
