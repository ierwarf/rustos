//! Buffered block-device wrapper, read windows, and writeback queue for `FatVolume`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::min;
use core::sync::atomic::{AtomicU64, Ordering};

use fatfs::{IoBase, Read, Seek, SeekFrom, Write};
use storage_core::{BlockDevice, BlockWrite, IoResult, StorageError, WriteBatchError};

use crate::{
    dirty_cache, file_pages, map_registry, read_map, BarrierFn, CachedDirIndex, FnPark, ParkGuard,
    ParkMutex, WriteBatchFn, FAT_LOGICAL_BLOCK_SIZES,
};

/// Bytes fetched per read-ahead window. This matches the largest inline
/// storaged bulk reply (60 KiB), so a sequential refill is one provider call.
pub(crate) const READ_WINDOW_BYTES: usize = 60 * 1024;

/// One contiguous run of device blocks held after a read.
///
/// fatfs reads a file one cluster at a time and consults the FAT between
/// clusters, so a single-block cache made every cluster cost two device
/// round trips (data, then a re-read of the FAT sector). Several windows keep
/// the FAT region, the directory clusters a path walk revisits and the data
/// region resident at once; a window that follows directly on a previous one
/// grows to the full read-ahead size, and a miss elsewhere reads around the
/// wanted block (an aligned window) because FAT and directory structures are
/// dense, so one fetch serves the neighbouring entries of the next lookups.
/// Resident read windows (LRU). Path resolution touches the FAT, a few
/// directory clusters per component and the file data; two windows made every
/// `openat` of a deep path re-fetch metadata over storaged IPC.
pub(crate) const READ_WINDOW_COUNT: usize = 256;

pub(crate) struct ReadWindow {
    start_lba: u64,
    pub(super) blocks: usize,
    stamp: u64,
    data: Vec<u8>,
}

impl ReadWindow {
    fn empty() -> Self {
        Self {
            start_lba: 0,
            blocks: 0,
            stamp: 0,
            data: Vec::new(),
        }
    }

    fn contains(&self, lba: u64) -> bool {
        self.blocks != 0 && lba >= self.start_lba && lba - self.start_lba < self.blocks as u64
    }
}

pub(crate) struct SharedDevice<D> {
    pub(crate) device: D,
    pub(crate) identity: u64,
    pub(crate) block_size: usize,
    pub(crate) bytes_len: u64,
    /// Registered read-map dependencies. A write revokes exactly the maps whose
    /// extents, FAT entries or directory entry it overlaps.
    pub(crate) maps: map_registry::MapRegistry,
    /// Metadata-only dependencies (`FAT + dir entry`) for in-place mapped writes.
    pub(crate) write_maps: map_registry::MapRegistry,
    pub(crate) cached_geometry: Option<read_map::FatGeometry>,
    /// Bounded directory path -> `(first_cluster, canonical, stamp)` cache.
    pub(crate) dir_cache: BTreeMap<String, (u32, String, u64)>,
    /// Per-directory child name -> byte offset index & free-slot tracker.
    pub(crate) dir_index: BTreeMap<u32, CachedDirIndex>,
    /// Coalesced dirty blocks shared by `FatDisk` and mapped reads/writes.
    pub(crate) dirty: dirty_cache::DirtyCache,
    /// True strictly while a decoupled `write_batch` callback is executing
    /// outside `self.device.lock()`. While true, `write_span` stages writes
    /// into `dirty` instead of bypassing to `device.write_blocks`.
    pub(crate) flush_in_flight: bool,
    /// Optional lock-free write-batch callback and its max batch size in bytes.
    /// Executed strictly under `DeviceCell::flush_mu` without holding `fs` or
    /// `device` locks.
    pub(crate) write_batch: Option<(WriteBatchFn, usize)>,
    pub(crate) windows: [ReadWindow; READ_WINDOW_COUNT],
    pub(crate) tick: u64,
    /// One flushed file tail, protected by the same volume lock as namespace
    /// changes. FatDisk invalidates it even before an uncertain mutation.
    pub(crate) append_cursor: Option<fatfs::FileAppendCursor>,
    pub(crate) file_pages: file_pages::FilePages,
    pub(crate) readers: read_map::ReaderPool,
    pub(crate) scratch: Vec<u8>,
    pub(crate) clean_cache_retire: Option<fn(u64, u64, u64)>,
    pub(crate) use_local_file_pages: bool,
    pub(crate) read_only: bool,
    pub(crate) immutable_generation: u64,
}

impl<D: BlockDevice> SharedDevice<D> {
    #[inline]
    pub(crate) fn window_index(&self, lba: u64) -> Option<usize> {
        self.windows.iter().position(|window| window.contains(lba))
    }

    pub(crate) fn read_blocks_overlay(&mut self, lba: u64, out: &mut [u8]) -> IoResult<bool> {
        let block_size = self.block_size;
        let blocks = out.len() / block_size;
        if blocks == 0 || self.dirty.is_empty() {
            self.device.read_blocks(lba, out)?;
            return Ok(false);
        }
        let end_lba = lba.saturating_add(blocks as u64);
        if self.dirty.first_in(lba..end_lba).is_none() {
            self.device.read_blocks(lba, out)?;
            return Ok(false);
        }
        let mut cursor = 0usize;
        while cursor < blocks {
            let cur_lba = lba + cursor as u64;
            if let Some((dirty_lba, bytes)) = self.dirty.runs(cur_lba..end_lba).next()
                && dirty_lba == cur_lba
            {
                let start = cursor * block_size;
                out[start..start + bytes.len()].copy_from_slice(bytes);
                cursor += bytes.len() / block_size;
                continue;
            }
            let next_dirty = self.dirty.first_in(cur_lba..end_lba).unwrap_or(end_lba);
            let clean_blocks = (next_dirty - cur_lba) as usize;
            let dst = &mut out[cursor * block_size..(cursor + clean_blocks) * block_size];
            self.device.read_blocks(cur_lba, dst)?;
            cursor += clean_blocks;
        }
        Ok(true)
    }

    pub(crate) fn fill_window(&mut self, lba: u64, need_blocks: usize) -> IoResult<()> {
        let window_blocks = (READ_WINDOW_BYTES / self.block_size).max(1);
        let total_blocks = self.bytes_len / self.block_size as u64;
        let sequential = self
            .windows
            .iter()
            .any(|window| window.blocks != 0 && window.start_lba + window.blocks as u64 == lba);
        let (start, span) = if sequential {
            (lba, window_blocks)
        } else {
            let around = lba - lba % window_blocks as u64;
            let wanted_end = lba + need_blocks.min(window_blocks) as u64;
            (around, ((wanted_end - around) as usize).max(window_blocks))
        };
        let span = (span.max(1) as u64).min(total_blocks.saturating_sub(start)) as usize;
        if span == 0 || start + span as u64 <= lba {
            return Err(StorageError::InvalidInput);
        }
        self.load_window(start, span).map(|_| ())
    }

    pub(crate) fn load_window(&mut self, lba: u64, span: usize) -> IoResult<usize> {
        let victim = self
            .windows
            .iter()
            .enumerate()
            .min_by_key(|(_, window)| (window.blocks != 0, window.stamp))
            .map_or(0, |(index, _)| index);
        let block_size = self.block_size;
        let want_bytes = span * block_size;
        let mut buf = core::mem::take(&mut self.windows[victim].data);
        self.windows[victim].blocks = 0;
        buf.resize(want_bytes, 0);
        if let Err(err) = self.read_blocks_overlay(lba, &mut buf) {
            self.windows[victim].data = buf;
            return Err(err);
        }
        self.tick += 1;
        let window = &mut self.windows[victim];
        window.data = buf;
        window.start_lba = lba;
        window.blocks = span;
        window.stamp = self.tick;
        Ok(victim)
    }

    pub(crate) fn update_windows(&mut self, byte_pos: u64, bytes: &[u8]) {
        let block_size = self.block_size as u64;
        for window in &mut self.windows {
            if window.blocks == 0 {
                continue;
            }
            let win_start = window.start_lba * block_size;
            let win_end = win_start + window.data.len() as u64;
            let start = byte_pos.max(win_start);
            let end = (byte_pos + bytes.len() as u64).min(win_end);
            if start < end {
                window.data[(start - win_start) as usize..(end - win_start) as usize]
                    .copy_from_slice(&bytes[(start - byte_pos) as usize..(end - byte_pos) as usize]);
            }
        }
    }

    pub(crate) fn drop_windows(&mut self) {
        for window in &mut self.windows {
            window.blocks = 0;
        }
    }

    pub(crate) fn stage_dirty_write(&mut self, lba: u64, off: usize, bytes: &[u8]) -> IoResult<()> {
        let block_size = self.block_size;
        if let Some(block) = self.dirty.get_mut(lba) {
            block[off..off + bytes.len()].copy_from_slice(bytes);
            return Ok(());
        }
        let index = match self.window_index(lba) {
            Some(index) => index,
            None => self.load_window(lba, 1)?,
        };
        self.tick += 1;
        let window = &mut self.windows[index];
        window.stamp = self.tick;
        let start = (lba - window.start_lba) as usize * block_size;
        self.dirty.store(lba, &window.data[start..start + block_size]);
        let Some(staged) = self.dirty.get_mut(lba) else {
            return Err(StorageError::DeviceFault);
        };
        staged[off..off + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn write_span(
        &mut self,
        start_pos: u64,
        buf: &[u8],
        direct_threshold: Option<usize>,
    ) -> IoResult<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.write_span_step(start_pos + done as u64, &buf[done..], direct_threshold, false)?;
            done += n;
            if done < buf.len() {
                self.flush_dirty()?;
            }
        }
        Ok(())
    }

    /// Writes up to `buf.len()` bytes into dirty cache (or directly to the
    /// device when eligible and no decoupled flush is in flight). When a
    /// decoupled `write_batch` callback is configured and the dirty cache
    /// reaches `DIRTY_CACHE_BYTES`, returns early with the bytes written so
    /// the caller can drop `self.device.lock()` and flush under `flush_mu`.
    pub(crate) fn write_span_step(
        &mut self,
        start_pos: u64,
        buf: &[u8],
        direct_threshold: Option<usize>,
        force_step: bool,
    ) -> IoResult<usize> {
        let block_size = self.block_size;
        let decoupled = self.write_batch.is_some();
        let mut pos = start_pos;
        let mut done = 0usize;
        while done < buf.len() {
            let lba = pos / block_size as u64;
            let off = (pos as usize) % block_size;
            let remaining = buf.len() - done;
            if let Some(threshold) = direct_threshold
                && !self.flush_in_flight
                && off == 0
                && remaining >= threshold
            {
                let n = (remaining / block_size) * block_size;
                let end_lba = lba + (n / block_size) as u64;
                self.dirty.discard(lba..end_lba);
                if let Err(error) = self.device.write_blocks(lba, &buf[done..done + n]) {
                    self.dirty.clear();
                    self.drop_windows();
                    return Err(error);
                }
                pos += n as u64;
                done += n;
                continue;
            }
            if decoupled
                && self.dirty.resident_bytes() >= DIRTY_CACHE_BYTES
                && (done > 0 || !force_step)
            {
                break;
            }
            let n = if off == 0 && remaining >= block_size {
                let blocks = (remaining / block_size).min(self.dirty.blocks_to_boundary(lba));
                let n = blocks * block_size;
                self.dirty.store(lba, &buf[done..done + n]);
                n
            } else {
                let n = min(block_size - off, remaining);
                if let Err(error) = self.stage_dirty_write(lba, off, &buf[done..done + n]) {
                    self.dirty.clear();
                    self.drop_windows();
                    return Err(error);
                }
                n
            };
            pos += n as u64;
            done += n;
            if self.dirty.resident_bytes() >= DIRTY_CACHE_BYTES {
                if decoupled {
                    break;
                }
                self.flush_dirty()?;
            }
        }
        if done > 0 {
            self.update_windows(start_pos, &buf[..done]);
        }
        Ok(done)
    }

    pub(crate) fn flush_dirty(&mut self) -> IoResult<()> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        use storage_core::{BlockWrite, MAX_WRITE_RUNS};

        let block_size = self.block_size;
        let max_bytes = self
            .device
            .max_write_batch_bytes()
            .max(FLUSH_BATCH_BYTES)
            .max(block_size);
        let per_run_blocks = if max_bytes > FLUSH_BATCH_BYTES {
            (64 * 1024 / block_size).max(1)
        } else {
            (max_bytes / block_size).max(1)
        };
        // Fast path: a single dirty slice (common on 4 KiB random write+fsync
        // and small metadata flushes) can be submitted straight from the dirty
        // cache without copying into `self.scratch`.
        let single_res = {
            let mut it = self.dirty.runs(0..u64::MAX);
            if let Some((lba, data)) = it.next()
                && it.next().is_none()
            {
                let max_run_bytes = per_run_blocks.min(max_bytes / block_size) * block_size;
                if data.len() <= max_run_bytes {
                    let blocks = data.len() / block_size;
                    Some((blocks, self.device.write_batch(&[BlockWrite { lba, bytes: data }])))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((blocks, res)) = single_res {
            match res {
                Ok(()) => {
                    self.dirty.discard_prefix(blocks);
                    return Ok(());
                }
                Err(error) => {
                    if error.completed > 0 {
                        self.dirty.discard_prefix(blocks);
                    }
                    self.drop_windows();
                    return Err(error.error);
                }
            }
        }
        let mut bytes = core::mem::take(&mut self.scratch);
        if bytes.capacity() < max_bytes {
            bytes.reserve(max_bytes - bytes.capacity());
        }
        let res = (|| -> IoResult<()> {
            while !self.dirty.is_empty() {
                let mut runs = [(0_u64, 0_usize, 0_usize); MAX_WRITE_RUNS];
                let mut count = 0;
                bytes.clear();
                'pack: for (lba, data) in self.dirty.runs(0..u64::MAX) {
                    let mut cur_lba = lba;
                    let mut cur = data;
                    while !cur.is_empty() {
                        let total_rem_blocks = (max_bytes.saturating_sub(bytes.len())) / block_size;
                        if total_rem_blocks == 0 {
                            break 'pack;
                        }
                        if count == 0
                            || runs[count - 1].0 + runs[count - 1].2 as u64 != cur_lba
                            || runs[count - 1].2 >= per_run_blocks
                        {
                            if count == MAX_WRITE_RUNS {
                                break 'pack;
                            }
                            runs[count] = (cur_lba, bytes.len(), 0);
                            count += 1;
                        }
                        let run_rem_blocks = per_run_blocks - runs[count - 1].2;
                        let take_blocks =
                            (cur.len() / block_size).min(run_rem_blocks).min(total_rem_blocks);
                        if take_blocks == 0 {
                            break 'pack;
                        }
                        let n = take_blocks * block_size;
                        runs[count - 1].2 += take_blocks;
                        bytes.extend_from_slice(&cur[..n]);
                        cur_lba += take_blocks as u64;
                        cur = &cur[n..];
                    }
                }
                let mut group = [BlockWrite { lba: 0, bytes: &[] }; MAX_WRITE_RUNS];
                for (out, &(lba, start, blocks)) in group.iter_mut().zip(&runs[..count]) {
                    *out = BlockWrite {
                        lba,
                        bytes: &bytes[start..start + blocks * block_size],
                    };
                }
                let result = self.device.write_batch(&group[..count]);
                let completed = match result {
                    Ok(()) => count,
                    Err(error) if error.completed < count => error.completed,
                    Err(_) => 0,
                };
                let pop_count: usize = runs[..completed].iter().map(|&(_, _, blocks)| blocks).sum();
                self.dirty.discard_prefix(pop_count);
                if let Err(error) = result {
                    self.drop_windows();
                    return Err(error.error);
                }
            }
            Ok(())
        })();
        bytes.clear();
        bytes.resize(block_size, 0);
        self.scratch = bytes;
        res
    }
}

/// The park strategy belongs to the embedding runtime. A Ring3 filesystem
/// supplies a futex park/wake pair because a holder may be blocked in device
/// IPC: contended waiters sleep until the release instead of polling, and busy
/// spinning at a higher scheduling class would prevent the holder's progress.
pub(crate) struct DeviceCell<D> {
    pub(crate) inner: ParkMutex<SharedDevice<D>, FnPark>,
    /// Serializes dirty writeback and media barriers without holding `inner`
    /// across decoupled `write_batch` or `barrier` IPC round trips.
    /// Lock order: `FatVolume::fs` -> `DeviceCell::flush_mu` -> `DeviceCell::inner`.
    /// Owns the writeback packing scratch buffer so `flush_dirty_under_flush_mu`
    /// never steals `SharedDevice::scratch` across an unlocked `write_batch` IPC.
    pub(crate) flush_mu: ParkMutex<Vec<u8>, FnPark>,
    pub(crate) park: FnPark,
}
impl<D> DeviceCell<D> {
    pub(crate) fn lock(&self) -> ParkGuard<'_, SharedDevice<D>, FnPark> {
        self.inner.lock()
    }
    pub(crate) fn into_inner(self) -> SharedDevice<D> { self.inner.into_inner() }
}

impl<D: BlockDevice> DeviceCell<D> {
    pub(crate) fn flush_dirty_unlocked(&self) -> IoResult<()> {
        let mut flush_scratch = self.flush_mu.lock();
        self.flush_dirty_under_flush_mu(&mut flush_scratch)
    }

    pub(crate) fn flush_and_barrier(&self, barrier: Option<&BarrierFn>) -> IoResult<()> {
        let mut flush_scratch = self.flush_mu.lock();
        self.flush_dirty_under_flush_mu(&mut flush_scratch)?;
        if let Some(barrier) = barrier {
            barrier()
        } else {
            self.inner.lock().device.flush()
        }
    }

    pub(crate) fn flush_dirty_under_flush_mu(&self, scratch: &mut Vec<u8>) -> IoResult<()> {
        use storage_core::MAX_WRITE_RUNS;

        struct InFlightGuard<'a, D> {
            cell: &'a DeviceCell<D>,
            active: bool,
        }
        impl<D> Drop for InFlightGuard<'_, D> {
            fn drop(&mut self) {
                if self.active {
                    self.cell.inner.lock().flush_in_flight = false;
                }
            }
        }

        let (write_batch_fn, configured_max_bytes, block_size, needed_bytes) = {
            let mut dev = self.inner.lock();
            if dev.dirty.is_empty() {
                return Ok(());
            }
            let Some((wb, max_bytes)) = dev.write_batch.clone() else {
                return dev.flush_dirty();
            };
            let needed = dev.dirty.resident_bytes();
            (wb, max_bytes, dev.block_size, needed)
        };
        let max_bytes = configured_max_bytes.max(FLUSH_BATCH_BYTES).max(block_size);
        let per_run_blocks = if max_bytes > FLUSH_BATCH_BYTES {
            (64 * 1024 / block_size).max(1)
        } else {
            (max_bytes / block_size).max(1)
        };
        let mut guard = InFlightGuard {
            cell: self,
            active: false,
        };
        let want_cap = needed_bytes.max(block_size).min(max_bytes);
        if scratch.capacity() < want_cap {
            scratch.reserve(want_cap - scratch.capacity());
        }

        let mut cursor_lba = 0_u64;
        loop {
            let mut runs = [(0_u64, 0_usize, 0_usize); MAX_WRITE_RUNS];
            let mut count = 0usize;
            let snapshot_gen;
            {
                let mut dev = self.inner.lock();
                scratch.clear();
                if dev.dirty.is_empty() {
                    break;
                }
                snapshot_gen = dev.dirty.current_gen();
                'pack: for (lba, data) in dev.dirty.runs(cursor_lba..u64::MAX) {
                    let mut cur_lba = lba;
                    let mut cur = data;
                    while !cur.is_empty() {
                        let total_rem_blocks =
                            (max_bytes.saturating_sub(scratch.len())) / block_size;
                        if total_rem_blocks == 0 {
                            break 'pack;
                        }
                        if count == 0
                            || runs[count - 1].0 + runs[count - 1].2 as u64 != cur_lba
                            || runs[count - 1].2 >= per_run_blocks
                        {
                            if count == MAX_WRITE_RUNS {
                                break 'pack;
                            }
                            runs[count] = (cur_lba, scratch.len(), 0);
                            count += 1;
                        }
                        let run_rem_blocks = per_run_blocks - runs[count - 1].2;
                        let take_blocks = (cur.len() / block_size)
                            .min(run_rem_blocks)
                            .min(total_rem_blocks);
                        if take_blocks == 0 {
                            break 'pack;
                        }
                        let n = take_blocks * block_size;
                        runs[count - 1].2 += take_blocks;
                        scratch.extend_from_slice(&cur[..n]);
                        cur_lba += take_blocks as u64;
                        cur = &cur[n..];
                    }
                }
                if count == 0 {
                    break;
                }
                dev.flush_in_flight = true;
                guard.active = true;
            }
            // `self.inner` (device lock) is NOT held during the write_batch IPC.
            // Every snapshotted block stays in `dev.dirty` until confirmed written,
            // so concurrent readers always see either these exact bytes or a newer
            // overwrite with a higher generation.
            let mut group = [BlockWrite { lba: 0, bytes: &[] }; MAX_WRITE_RUNS];
            for (out, &(lba, start, blocks)) in group.iter_mut().zip(&runs[..count]) {
                *out = BlockWrite {
                    lba,
                    bytes: &scratch[start..start + blocks * block_size],
                };
            }
            let result = write_batch_fn(&group[..count]);
            let completed = match result {
                Ok(()) => count,
                Err(error) if error.completed < count => error.completed,
                Err(_) => 0,
            };
            {
                let mut dev = self.inner.lock();
                dev.flush_in_flight = false;
                guard.active = false;
                for &(lba, _, blocks) in &runs[..completed] {
                    dev.dirty.retire_range_if_gen_le(lba, blocks, snapshot_gen);
                }
                if let Err(error) = result {
                    dev.drop_windows();
                    return Err(error.error);
                }
            }
            let last = runs[count - 1];
            match last.0.checked_add(last.2 as u64) {
                Some(next_lba) => cursor_lba = next_lba,
                None => break,
            }
        }
        Ok(())
    }
}

static NEXT_DEVICE_ID: AtomicU64 = AtomicU64::new(1);

/// Bounded dirty-block writeback buffer drained on explicit `flush()` or
/// capacity pressure in contiguous multi-block bulk batches.
pub(crate) const DIRTY_CACHE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const FLUSH_BATCH_BYTES: usize = 63 * 1024;

pub struct FatDisk<D: BlockDevice> {
    pub(crate) dev: Arc<DeviceCell<D>>,
    pub(crate) pos: u64,
    pub(crate) block_size: usize,
    pub(crate) bytes_len: u64,
    pub(crate) writeback_no_barrier: bool,
}

impl<D: BlockDevice> FatDisk<D> {
    pub fn new(dev: D) -> IoResult<Self> {
        Self::new_with_park(dev, FnPark::SPIN)
    }

    pub fn new_with_park(dev: D, park: FnPark) -> IoResult<Self> {
        let block_size = dev.logical_block_size();
        let block_count = dev.block_count();
        if !FAT_LOGICAL_BLOCK_SIZES.contains(&block_size) || block_count == 0 {
            return Err(StorageError::InvalidInput);
        }
        let bytes_len = block_count
            .checked_mul(block_size as u64)
            .ok_or(StorageError::InvalidInput)?;
        let identity = NEXT_DEVICE_ID.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
            |next| next.checked_add(1)).map_err(|_| StorageError::InvalidInput)?;
        Ok(Self {
            dev: Arc::new(DeviceCell {
                inner: ParkMutex::new(SharedDevice {
                    device: dev,
                    identity,
                    block_size,
                    bytes_len,
                    maps: map_registry::MapRegistry::new(),
                    write_maps: map_registry::MapRegistry::new(),
                    cached_geometry: None,
                    dir_cache: BTreeMap::new(),
                    dir_index: BTreeMap::new(),
                    dirty: dirty_cache::DirtyCache::new(block_size),
                    flush_in_flight: false,
                    write_batch: None,
                    windows: core::array::from_fn(|_| ReadWindow::empty()),
                    tick: 0,
                    append_cursor: None,
                    file_pages: file_pages::FilePages::new(),
                    readers: read_map::ReaderPool::default(),
                    scratch: vec![0_u8; block_size],
                    clean_cache_retire: None,
                    use_local_file_pages: true,
                    read_only: false,
                    immutable_generation: 0,
                }, park),
                flush_mu: ParkMutex::new(Vec::new(), park),
                park,
            }),
            pos: 0,
            block_size,
            bytes_len,
            writeback_no_barrier: false,
        })
    }

    pub fn into_inner(self) -> D {
        let _ = self.dev.flush_dirty_unlocked();
        // The only extra device reference belongs to a FatVolume, which never
        // exposes its internal FatDisk. A standalone disk is uniquely owned.
        Arc::try_unwrap(self.dev).ok().expect("standalone FAT disk").into_inner().device
    }

    pub(crate) fn bytes_len(&self) -> u64 {
        self.bytes_len
    }

    fn ensure_in_range(&self, pos: u64) -> IoResult<()> {
        if pos <= self.bytes_len() {
            Ok(())
        } else {
            Err(StorageError::InvalidInput)
        }
    }
}

impl<D: BlockDevice> IoBase for FatDisk<D> {
    type Error = StorageError;
}

impl<D: BlockDevice> Read for FatDisk<D> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let disk_len = self.bytes_len();
        if self.pos >= disk_len {
            return Ok(0);
        }

        let max_read = min(buf.len() as u64, disk_len - self.pos) as usize;
        let block_size = self.block_size;
        let mut dev = self.dev.lock();
        let mut done = 0usize;
        while done < max_read {
            let lba = self.pos / block_size as u64;
            let off = (self.pos as usize) % block_size;
            if let Some(dirty_block) = dev.dirty.get(lba) {
                let n = min(block_size - off, max_read - done);
                buf[done..done + n].copy_from_slice(&dirty_block[off..off + n]);
                self.pos += n as u64;
                done += n;
                continue;
            }
            let remaining = max_read - done;
            let clean_until_lba = dev
                .dirty
                .first_in((lba + 1)..u64::MAX)
                .unwrap_or(u64::MAX);
            let max_clean_bytes = usize::try_from(clean_until_lba.saturating_sub(lba))
                .ok()
                .and_then(|blocks| blocks.checked_mul(block_size))
                .map_or(usize::MAX, |span| span.saturating_sub(off));
            let clean_cap = remaining.min(max_clean_bytes);
            if let Some(index) = dev.window_index(lba) {
                dev.tick += 1;
                let stamp = dev.tick;
                let window = &mut dev.windows[index];
                window.stamp = stamp;
                let start = (lba - window.start_lba) as usize * block_size + off;
                let n = min(window.data.len() - start, clean_cap);
                buf[done..done + n].copy_from_slice(&window.data[start..start + n]);
                self.pos += n as u64;
                done += n;
                continue;
            }
            if off == 0 {
                let direct_len = (clean_cap / block_size) * block_size;
                if direct_len >= READ_WINDOW_BYTES {
                    dev.device
                        .read_blocks(lba, &mut buf[done..done + direct_len])?;
                    self.pos += direct_len as u64;
                    done += direct_len;
                    continue;
                }
            }
            dev.fill_window(lba, (off + clean_cap).div_ceil(block_size))?;
        }

        Ok(done)
    }
}

impl<D: BlockDevice> Write for FatDisk<D> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let disk_len = self.bytes_len();
        if self.pos >= disk_len {
            return Ok(0);
        }

        // Revoke every read map that depends on the touched bytes before any
        // potentially partial mutation reaches the media.
        let max_write = min(buf.len() as u64, disk_len - self.pos) as usize;
        let direct_threshold = if self.writeback_no_barrier {
            Some(256 * 1024)
        } else {
            Some(READ_WINDOW_BYTES.max(self.block_size))
        };
        let mut done = 0usize;
        let mut flushed_once = false;
        while done < max_write {
            let mut dev = self.dev.lock();
            if dev.read_only {
                return Err(StorageError::Unsupported);
            }
            if done == 0 {
                dev.append_cursor = None;
                dev.write_maps.revoke_into(self.pos, self.pos + max_write as u64, None);
                let hook = dev.clean_cache_retire;
                let mut revoked = Vec::new();
                dev.maps.revoke_into(
                    self.pos,
                    self.pos + max_write as u64,
                    hook.is_some().then_some(&mut revoked),
                );
                if let Some(hook) = hook && !revoked.is_empty() {
                    let identity = dev.identity;
                    drop(dev);
                    for (obj, generation) in revoked {
                        hook(identity, obj, generation);
                    }
                    continue;
                }
            }
            if dev.write_batch.is_some() {
                let n = dev.write_span_step(
                    self.pos + done as u64,
                    &buf[done..max_write],
                    direct_threshold,
                    flushed_once,
                )?;
                done += n;
                flushed_once = false;
                if done < max_write {
                    drop(dev);
                    self.dev.flush_dirty_unlocked()?;
                    flushed_once = true;
                }
            } else {
                dev.write_span(self.pos + done as u64, &buf[done..max_write], direct_threshold)?;
                done = max_write;
            }
        }
        self.pos += max_write as u64;
        Ok(max_write)
    }

    fn flush(&mut self) -> IoResult<()> {
        if self.writeback_no_barrier {
            return Ok(());
        }
        self.dev.flush_and_barrier(None)
    }
}

impl<D: BlockDevice> Seek for FatDisk<D> {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        let len = self.bytes_len() as i128;
        let cur = self.pos as i128;
        let next = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(delta) => len
                .checked_add(delta as i128)
                .ok_or(StorageError::InvalidInput)?,
            SeekFrom::Current(delta) => cur
                .checked_add(delta as i128)
                .ok_or(StorageError::InvalidInput)?,
        };
        if next < 0 {
            return Err(StorageError::InvalidInput);
        }
        let next_u64 = next as u64;
        self.ensure_in_range(next_u64)?;
        self.pos = next_u64;
        Ok(self.pos)
    }
}
