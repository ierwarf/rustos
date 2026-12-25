//! Data-plane read, write, dirty-drain, and dirty-ACK operations.
//!
//! - **Owner:** `kernel-compat::vfs_clean_cache` serves pinned reads and
//!   buffered dirty writes; `vfsd` owns live-proof checks and durable flush.
//! - **Boundary:** All user copyin/copyout and proof checks execute via caller
//!   closures strictly outside `CACHE`.
//! - **Lifecycle:** `try_read_range` pins resident/dirty pages in `PIN_BATCH`
//!   chunks and releases pins via `PinBatchGuard`; `try_write_range` copies into
//!   a stack page buffer before mutating matching slots; `drain_dirty` pins and
//!   emits dirty snapshots; `ack_dirty` clears matching `write_seq` entries.
//! - **Concurrency:** Serialized by `CACHE` for metadata checks/transitions and
//!   never held across user copies, `verify_live_proof`, or `emit_page`.
//! - **Failure:** Active `inotify`, stale proof/epoch, missing binding, or
//!   unbacked cold partial writes fail closed to `Miss`; short writes or stale
//!   ACK sequences preserve newer `Dirty` state.
//! - **Forbidden:** Holding `CACHE` across caller callbacks, dropping dirty
//!   slots on stale ACK sequences, or leaking popped free slots when unbacked.
//! - **Evidence:** `formal/vfs-clean-cache-audit.md`,
//!   `vfs_clean_cache::tests::dirty_write_read_drain_ack_and_epoch_recovery`, and
//!   `retired_dirty_ack_keeps_concurrent_drain_pin`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::backing::FrameBacking;
use super::pool::{ensure_pool_frames, inotify_active};
use super::state::{PinBatchGuard, PinnedSlice, SlotState, hash_lookup};
use super::{
    CACHE, CacheReadOutcome, CacheWriteOutcome, CleanCacheError, DRAIN_BATCH, MAX_DIRTY_PAGES,
    NO_SLOT, PAGE_SIZE, PIN_BATCH, POOL_AT_CAPACITY,
};

pub(crate) fn try_read_range(
    remote_id: u64,
    offset: u64,
    len: usize,
    mut verify_live_proof: impl FnMut(u64, u64, u64) -> bool,
    mut copy_to_caller: impl FnMut(usize, &[u8]) -> Result<(), i64>,
) -> Result<CacheReadOutcome, i64> {
    if len == 0 || inotify_active() {
        return Ok(CacheReadOutcome::Miss);
    }

    let mut total_copied = 0usize;
    let mut guard = PinBatchGuard::new();

    while total_copied < len {
        let cur_offset = match offset.checked_add(total_copied as u64) {
            Some(v) => v,
            None => break,
        };
        let remaining = len - total_copied;

        let (batch_meta, eof_after_batch) = {
            let mut cache = CACHE.lock();
            if inotify_active() {
                break;
            }
            let Some(binding) = cache.bindings.get(&remote_id).copied() else {
                break;
            };
            let Some(file) = cache.files.get(&(binding.volume, binding.object)).copied() else {
                break;
            };
            if file.vfsd_epoch != binding.vfsd_epoch
                || file.generation == 0
                || file.dvm_generation == 0
                || file.proof_serial == 0
            {
                break;
            }
            if cur_offset >= file.file_len {
                (
                    Some((file.vfsd_epoch, file.dvm_generation, file.proof_serial)),
                    true,
                )
            } else {
                let avail = (file.file_len - cur_offset).min(remaining as u64) as usize;
                let mut batch_bytes = 0usize;
                let mut count = 0usize;
                while batch_bytes < avail && count < PIN_BATCH {
                    let pos = cur_offset + batch_bytes as u64;
                    let page_index = pos / PAGE_SIZE as u64;
                    let page_off = (pos % PAGE_SIZE as u64) as usize;
                    let take = (avail - batch_bytes).min(PAGE_SIZE - page_off);
                    let Some(slot_idx) = hash_lookup(
                        &cache.buckets,
                        &cache.slots,
                        binding.volume,
                        binding.object,
                        page_index,
                    ) else {
                        break;
                    };
                    let slot = &mut cache.slots[slot_idx as usize];
                    if !matches!(slot.state, SlotState::Resident | SlotState::Dirty)
                        || slot.generation != file.generation
                        || slot.proof_serial != file.proof_serial
                    {
                        break;
                    }
                    let Some(frame) = slot.frame.as_ref() else {
                        break;
                    };
                    let frame_token = frame.addr_token();
                    slot.pin_count += 1;
                    slot.referenced = true;
                    guard.slices[count].write(PinnedSlice {
                        slot_idx,
                        frame_token,
                        page_off,
                        len: take,
                    });
                    count += 1;
                    batch_bytes += take;
                }
                if count == 0 {
                    (None, false)
                } else {
                    guard.count = count;
                    guard.active = true;
                    let hit_eof = cur_offset + batch_bytes as u64 >= file.file_len;
                    (
                        Some((file.vfsd_epoch, file.dvm_generation, file.proof_serial)),
                        hit_eof,
                    )
                }
            }
        };

        let Some((vfsd_epoch, dvm_generation, proof_serial)) = batch_meta else {
            break;
        };

        if !verify_live_proof(vfsd_epoch, dvm_generation, proof_serial) {
            guard.release();
            if total_copied == 0 {
                return Ok(CacheReadOutcome::Miss);
            }
            return Ok(CacheReadOutcome::Hit {
                copied: total_copied,
                eof: false,
            });
        }

        if guard.count == 0 && eof_after_batch {
            return Ok(CacheReadOutcome::Hit {
                copied: total_copied,
                eof: true,
            });
        }

        for i in 0..guard.count {
            // SAFETY: indices `0..guard.count` were initialized under `CACHE.lock()`
            // and remain pinned for the duration of this copyout loop.
            let item = unsafe { guard.slices[i].assume_init() };
            let page = unsafe { FrameBacking::slice_from_token(item.frame_token) };
            if let Err(errno) =
                copy_to_caller(total_copied, &page[item.page_off..item.page_off + item.len])
            {
                if total_copied > 0 {
                    return Ok(CacheReadOutcome::Hit {
                        copied: total_copied,
                        eof: false,
                    });
                }
                return Err(errno);
            }
            total_copied += item.len;
        }
        guard.release();

        if eof_after_batch {
            return Ok(CacheReadOutcome::Hit {
                copied: total_copied,
                eof: true,
            });
        }
    }

    if total_copied == 0 {
        Ok(CacheReadOutcome::Miss)
    } else {
        Ok(CacheReadOutcome::Hit {
            copied: total_copied,
            eof: false,
        })
    }
}

pub(crate) fn try_write_range(
    remote_id: u64,
    offset: u64,
    len: usize,
    mut verify_live_proof: impl FnMut(u64, u64, u64) -> bool,
    mut read_from_caller: impl FnMut(usize, &mut [core::mem::MaybeUninit<u8>]) -> Result<(), i64>,
) -> Result<CacheWriteOutcome, i64> {
    if len == 0 || inotify_active() {
        return Ok(CacheWriteOutcome::Miss);
    }

    let (vfsd_epoch, volume, object, generation, dvm_generation, proof_serial) = {
        let cache = CACHE.lock();
        let Some(binding) = cache.bindings.get(&remote_id).copied() else {
            return Ok(CacheWriteOutcome::Miss);
        };
        if !binding.writable {
            return Ok(CacheWriteOutcome::Miss);
        }
        let Some(file) = cache.files.get(&(binding.volume, binding.object)).copied() else {
            return Ok(CacheWriteOutcome::Miss);
        };
        if file.vfsd_epoch != binding.vfsd_epoch
            || file.vfsd_epoch != cache.last_vfsd_epoch
            || file.generation == 0
            || file.dvm_generation == 0
            || file.proof_serial == 0
            || file.writable_len == 0
            || offset.checked_add(len as u64).is_none_or(|end| end > file.writable_len)
        {
            return Ok(CacheWriteOutcome::Miss);
        }
        (
            file.vfsd_epoch,
            binding.volume,
            binding.object,
            file.generation,
            file.dvm_generation,
            file.proof_serial,
        )
    };

    if !verify_live_proof(vfsd_epoch, dvm_generation, proof_serial) {
        return Ok(CacheWriteOutcome::Miss);
    }

    // ORDERING: hint avoids calling `ensure_pool_frames` when already at RAM ceiling.
    if !POOL_AT_CAPACITY.load(Ordering::Acquire) {
        let max_pages =
            (offset + len as u64 - 1) / PAGE_SIZE as u64 - (offset / PAGE_SIZE as u64) + 1;
        let _ = ensure_pool_frames(
            vfsd_epoch,
            usize::try_from(max_pages).unwrap_or(16).min(16),
            0,
            None,
        );
    }

    let mut written = 0usize;
    let mut page_buf = [const { core::mem::MaybeUninit::<u8>::uninit() }; PAGE_SIZE];
    while written < len {
        let Some(pos) = offset.checked_add(written as u64) else {
            break;
        };
        let page_index = pos / PAGE_SIZE as u64;
        let page_off = (pos % PAGE_SIZE as u64) as usize;
        let take = (len - written).min(PAGE_SIZE - page_off);
        if let Err(errno) = read_from_caller(written, &mut page_buf[..take]) {
            return if written > 0 {
                Ok(CacheWriteOutcome::Hit { written })
            } else {
                Err(errno)
            };
        }
        // SAFETY: `read_from_caller` succeeded and initialized the exact prefix
        // `&mut page_buf[..take]`.
        let page_slice =
            unsafe { core::slice::from_raw_parts(page_buf.as_ptr().cast::<u8>(), take) };

        let mut cache_guard = CACHE.lock();
        let cache = &mut *cache_guard;
        if inotify_active() || cache.last_vfsd_epoch != vfsd_epoch {
            break;
        }
        let Some(binding) = cache.bindings.get(&remote_id).copied() else {
            break;
        };
        if !binding.writable || binding.volume != volume || binding.object != object {
            break;
        }
        let Some(file) = cache.files.get(&(volume, object)).copied() else {
            break;
        };
        if file.vfsd_epoch != vfsd_epoch
            || file.generation != generation
            || file.proof_serial != proof_serial
            || file.writable_len < pos + take as u64
        {
            break;
        }

        if let Some(slot_idx) =
            hash_lookup(&cache.buckets, &cache.slots, volume, object, page_index)
        {
            let can_write = {
                let slot = &cache.slots[slot_idx as usize];
                slot.pin_count == 0
                    && matches!(slot.state, SlotState::Resident | SlotState::Dirty)
                    && slot.generation == generation
                    && slot.proof_serial == proof_serial
            };
            if !can_write {
                break;
            }
            let was_dirty = cache.slots[slot_idx as usize].state == SlotState::Dirty;
            if !was_dirty && cache.dirty_index.len() >= MAX_DIRTY_PAGES {
                break;
            }
            let seq = cache.alloc_write_seq();
            let slot = &mut cache.slots[slot_idx as usize];
            let Some(frame) = slot.frame.as_ref() else {
                break;
            };
            // SAFETY: `CACHE` is held and `slot.pin_count == 0`, so access is exclusive.
            let frame_slice = unsafe { FrameBacking::mut_slice_from_token(frame.addr_token()) };
            frame_slice[page_off..page_off + take].copy_from_slice(page_slice);
            slot.valid_bytes = slot.valid_bytes.max((page_off + take) as u16);
            slot.write_seq = seq;
            slot.state = SlotState::Dirty;
            slot.referenced = true;
            if !was_dirty {
                cache.dirty_index.insert((volume, object, page_index), slot_idx);
            }
            written += take;
            continue;
        }

        if page_off != 0
            || take != PAGE_SIZE
            || cache.dirty_index.len() >= MAX_DIRTY_PAGES
            || !cache.can_hash_insert()
        {
            break;
        }
        let Some(slot_idx) = cache.acquire_free_or_evict() else {
            break;
        };
        let seq = cache.alloc_write_seq();
        {
            let slot = &mut cache.slots[slot_idx as usize];
            let Some(frame) = slot.frame.as_ref() else {
                cache.unbacked_slots.push(slot_idx);
                break;
            };
            // SAFETY: `slot_idx` was detached/free with `pin_count == 0` under `CACHE`.
            let frame_slice = unsafe { FrameBacking::mut_slice_from_token(frame.addr_token()) };
            frame_slice.copy_from_slice(page_slice);
            slot.state = SlotState::Dirty;
            slot.volume = volume;
            slot.object = object;
            slot.page_index = page_index;
            slot.generation = generation;
            slot.proof_serial = proof_serial;
            slot.write_seq = seq;
            slot.valid_bytes = PAGE_SIZE as u16;
            slot.pin_count = 0;
            slot.referenced = true;
        }
        cache.insert_index(slot_idx);
        cache.link_slot_to_file(volume, object, slot_idx);
        cache.dirty_index.insert((volume, object, page_index), slot_idx);
        written += take;
    }

    if written == 0 {
        Ok(CacheWriteOutcome::Miss)
    } else {
        Ok(CacheWriteOutcome::Hit { written })
    }
}

pub(crate) fn drain_dirty(
    vfsd_epoch: u64,
    filter_volume: u64,
    filter_object: u64,
    max_pages: usize,
    mut emit_page: impl FnMut(
        usize,
        rustos_user_abi::syscall::RustosVfsCleanDirtyEntry,
        &[u8],
    ) -> Result<(), i64>,
) -> Result<usize, CleanCacheError> {
    if vfsd_epoch == 0 || max_pages == 0 {
        return Err(CleanCacheError::Invalid);
    }
    let limit = max_pages.min(DRAIN_BATCH);
    let mut entries = [rustos_user_abi::syscall::RustosVfsCleanDirtyEntry::default(); DRAIN_BATCH];
    let mut slices = [PinnedSlice {
        slot_idx: NO_SLOT,
        frame_token: 0,
        page_off: 0,
        len: 0,
    }; DRAIN_BATCH];
    let count = {
        let mut cache = CACHE.lock();
        cache.sync_epoch(vfsd_epoch);
        let mut picked = 0usize;
        let range = if filter_volume == 0 && filter_object == 0 {
            cache.dirty_index.range(..)
        } else {
            cache
                .dirty_index
                .range((filter_volume, filter_object, 0)..=(filter_volume, filter_object, u64::MAX))
        };
        let keys: Vec<(u64, u64, u64, u32)> = range
            .take(limit)
            .map(|(&(v, o, p), &idx)| (v, o, p, idx))
            .collect();
        for (v, o, p, slot_idx) in keys {
            let slot = &mut cache.slots[slot_idx as usize];
            if slot.state != SlotState::Dirty {
                continue;
            }
            let Some(frame) = slot.frame.as_ref() else {
                continue;
            };
            let frame_token = frame.addr_token();
            let valid = (slot.valid_bytes as usize).clamp(1, PAGE_SIZE);
            slot.pin_count += 1;
            entries[picked] = rustos_user_abi::syscall::RustosVfsCleanDirtyEntry {
                volume: v,
                object: o,
                page_index: p,
                write_seq: slot.write_seq,
                valid_bytes: valid as u32,
                flags: 0,
            };
            slices[picked] = PinnedSlice {
                slot_idx,
                frame_token,
                page_off: 0,
                len: valid,
            };
            picked += 1;
        }
        picked
    };

    if count == 0 {
        return Ok(0);
    }

    let mut emit_err: Option<i64> = None;
    for i in 0..count {
        // SAFETY: `slices[0..count]` hold live pins acquired under `CACHE` above.
        let page = unsafe { FrameBacking::slice_from_token(slices[i].frame_token) };
        if let Err(errno) = emit_page(i, entries[i], &page[..slices[i].len]) {
            emit_err = Some(errno);
            break;
        }
    }

    CACHE.lock().unpin_slices(&slices[..count]);
    if let Some(errno) = emit_err {
        return Err(CleanCacheError::Fault(errno));
    }
    Ok(count)
}

pub(crate) fn ack_dirty(
    vfsd_epoch: u64,
    entries: &[rustos_user_abi::syscall::RustosVfsCleanDirtyEntry],
) -> Result<(), CleanCacheError> {
    if vfsd_epoch == 0 {
        return Err(CleanCacheError::Invalid);
    }
    let mut cache = CACHE.lock();
    cache.sync_epoch(vfsd_epoch);
    for entry in entries {
        let dkey = (entry.volume, entry.object, entry.page_index);
        let Some(&slot_idx) = cache.dirty_index.get(&dkey) else {
            continue;
        };
        let matches = {
            let slot = &cache.slots[slot_idx as usize];
            slot.state == SlotState::Dirty && slot.write_seq == entry.write_seq
        };
        if matches {
            let slot = &cache.slots[slot_idx as usize];
            let live_file = cache
                .files
                .get(&(entry.volume, entry.object))
                .is_some_and(|meta| {
                    meta.proof_serial != 0
                        && meta.proof_serial == slot.proof_serial
                        && meta.generation == slot.generation
                });
            if live_file {
                cache.dirty_index.remove(&dkey);
                cache.slots[slot_idx as usize].state = SlotState::Resident;
                cache.slots[slot_idx as usize].referenced = true;
            } else {
                // A retired page may still be pinned by a concurrent drain.
                cache.detach_slot(slot_idx, true);
            }
        }
    }
    Ok(())
}
