#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

mod civil_date;
mod dirty_cache;
mod file_pages;
mod fs_volume;
pub use fs_volume::{
    format_orphan_name, is_orphan_dir_name, is_orphan_file_name, FatOpenOutcome, ORPHAN_DIR_NAME,
    ORPHAN_FILE_PREFIX,
};
mod map_registry;
mod park_mutex;
pub use park_mutex::{FnPark, Park, ParkGuard, ParkMutex};
mod read_map;
pub use read_map::{FatReadView, FatReadSource, MappedReadOutcome};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::min;
use core::convert::TryFrom;

use fatfs::{IoBase, Read, Seek, SeekFrom, Write};
use storage_core::{BlockDevice, BlockSlice, BlockWrite, IoResult, StorageError, WriteBatchError};

pub type FatError = fatfs::Error<StorageError>;
const FILE_READ_CHUNK_CAP: usize = 256 * 1024;
const FAT_LOGICAL_BLOCK_SIZES: [usize; 4] = [512, 1024, 2048, 4096];
const MAX_DIR_INDEX_DIRS: usize = 128;
const MAX_DIR_INDEX_ENTRIES_PER_DIR: usize = 16_384;
// Retain decoded slots only for a bounded prefix of each immutable directory.
const MAX_DIR_SNAPSHOTS_PER_DIR: usize = 1024;

struct IndexedDirEntry {
    begin_offset: u64,
    short_alias: Option<String>,
    snapshot: Option<alloc::boxed::Box<fatfs::DirEntrySnapshot>>,
}

#[derive(Default, Eq, PartialEq)]
enum DirNameCoverage {
    #[default]
    Ascii,
    NeedsMediaCheck,
}

#[derive(Default)]
struct CachedDirIndex {
    entries: BTreeMap<String, IndexedDirEntry>,
    short_aliases: BTreeMap<String, String>,
    short_names: BTreeSet<[u8; 11]>,
    free_runs: Vec<(u64, u32)>,
    end_pos: u64,
    stamp: u64,
    snapshot_proof: Option<u64>,
    scan_only: bool,
    name_coverage: DirNameCoverage,
}

impl CachedDirIndex {
    fn disable_index(&mut self) {
        self.scan_only = true;
        self.entries.clear();
        self.short_aliases.clear();
        self.short_names.clear();
        self.free_runs.clear();
    }

    fn insert_entry(
        &mut self,
        file_name: &str,
        short_name_str: &str,
        short_name: [u8; 11],
        begin_offset: u64,
        snapshot: Option<alloc::boxed::Box<fatfs::DirEntrySnapshot>>,
    ) {
        // For negative mutation proofs, FAT's Unicode uppercase fold can
        // otherwise make a non-ASCII LFN match an ASCII spelling.
        if !file_name.is_ascii() || !short_name_str.is_ascii() || !short_name.is_ascii() {
            self.name_coverage = DirNameCoverage::NeedsMediaCheck;
        }
        // A non-ASCII long name can still have an ASCII 8.3 alias.
        let lower = file_name.to_ascii_lowercase();
        let alias = short_name_str.is_ascii().then(|| short_name_str.to_ascii_lowercase())
            .filter(|alias| alias != &lower);
        // Distinct on-media entries can fold to the same key, including
        // lossy UTF-16 names. This index cannot preserve first-match order in
        // an ambiguous directory; keep the authoritative bounded scan.
        if self.short_aliases.contains_key(&lower)
            || alias.as_ref().is_some_and(|alias| self.entries.contains_key(alias))
            || !self.short_names.insert(short_name)
        {
            self.disable_index();
            return;
        }
        if let Some(ref alias) = alias {
            if self.short_aliases.insert(alias.clone(), lower.clone()).is_some() {
                self.disable_index();
                return;
            }
        }
        if self
            .entries
            .insert(
                lower,
                IndexedDirEntry {
                    begin_offset,
                    short_alias: alias,
                    snapshot,
                },
            )
            .is_some()
        {
            self.disable_index();
        }
    }

    fn proves_ascii_absence(&self, name: &str) -> bool {
        !self.scan_only
            && self.name_coverage == DirNameCoverage::Ascii
            && name.is_ascii()
            && self.find(&name.to_ascii_lowercase()).is_none()
    }

    fn has_sfn_collision(&self, candidate: &[u8; 11]) -> bool {
        // The raw short-name generator resolves bit-level collision, but a
        // logical alias must also avoid every long name and existing alias.
        if self.short_names.contains(candidate) || !candidate.is_ascii() {
            return true;
        }
        let base = candidate[..8].iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
        let ext = candidate[8..].iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
        let mut lower = [0_u8; 12];
        lower[..base].copy_from_slice(&candidate[..base]);
        let len = if ext == 0 {
            base
        } else {
            lower[base] = b'.';
            lower[base + 1..base + 1 + ext].copy_from_slice(&candidate[8..8 + ext]);
            base + 1 + ext
        };
        lower[..len].make_ascii_lowercase();
        core::str::from_utf8(&lower[..len]).map_or(true, |name| self.find(name).is_some())
    }

    fn find(&self, lower: &str) -> Option<&IndexedDirEntry> {
        self.entries.get(lower).or_else(|| {
            self.entries.get(self.short_aliases.get(lower)?)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FatNodeKind {
    File,
    Directory,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FatDirEntry {
    pub name: String,
    pub kind: FatNodeKind,
    pub len: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FatMetadata {
    pub kind: FatNodeKind,
    pub len: u64,
}

/// Bytes fetched per read-ahead window. This matches the largest inline
/// storaged bulk reply (60 KiB), so a sequential refill is one provider call.
const READ_WINDOW_BYTES: usize = 60 * 1024;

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
const READ_WINDOW_COUNT: usize = 256;

struct ReadWindow {
    start_lba: u64,
    blocks: usize,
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

struct SharedDevice<D> {
    device: D,
    identity: u64,
    block_size: usize,
    bytes_len: u64,
    /// Registered read-map dependencies. A write revokes exactly the maps whose
    /// extents, FAT entries or directory entry it overlaps.
    maps: map_registry::MapRegistry,
    /// Metadata-only dependencies (`FAT + dir entry`) for in-place mapped writes.
    write_maps: map_registry::MapRegistry,
    cached_geometry: Option<read_map::FatGeometry>,
    /// Bounded directory path -> `(first_cluster, canonical, stamp)` cache.
    dir_cache: BTreeMap<String, (u32, String, u64)>,
    /// Per-directory child name -> byte offset index & free-slot tracker.
    dir_index: BTreeMap<u32, CachedDirIndex>,
    /// Coalesced dirty blocks shared by `FatDisk` and mapped reads/writes.
    dirty: dirty_cache::DirtyCache,
    /// True strictly while a decoupled `write_batch` callback is executing
    /// outside `self.device.lock()`. While true, `write_span` stages writes
    /// into `dirty` instead of bypassing to `device.write_blocks`.
    flush_in_flight: bool,
    /// Optional lock-free write-batch callback and its max batch size in bytes.
    /// Executed strictly under `DeviceCell::flush_mu` without holding `fs` or
    /// `device` locks.
    write_batch: Option<(WriteBatchFn, usize)>,
    windows: [ReadWindow; READ_WINDOW_COUNT],
    tick: u64,
    /// One flushed file tail, protected by the same volume lock as namespace
    /// changes. FatDisk invalidates it even before an uncertain mutation.
    append_cursor: Option<fatfs::FileAppendCursor>,
    file_pages: file_pages::FilePages,
    readers: read_map::ReaderPool,
    scratch: Vec<u8>,
    clean_cache_retire: Option<fn(u64, u64, u64)>,
    use_local_file_pages: bool,
    read_only: bool,
    immutable_generation: u64,
}

impl<D: BlockDevice> SharedDevice<D> {
    #[inline]
    fn window_index(&self, lba: u64) -> Option<usize> {
        self.windows.iter().position(|window| window.contains(lba))
    }

    fn read_blocks_overlay(&mut self, lba: u64, out: &mut [u8]) -> IoResult<bool> {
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

    fn fill_window(&mut self, lba: u64, need_blocks: usize) -> IoResult<()> {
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

    fn load_window(&mut self, lba: u64, span: usize) -> IoResult<usize> {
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

    fn update_windows(&mut self, byte_pos: u64, bytes: &[u8]) {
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

    fn drop_windows(&mut self) {
        for window in &mut self.windows {
            window.blocks = 0;
        }
    }

    fn stage_dirty_write(&mut self, lba: u64, off: usize, bytes: &[u8]) -> IoResult<()> {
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
        self.dirty.get_mut(lba).expect("staged block")[off..off + bytes.len()]
            .copy_from_slice(bytes);
        Ok(())
    }

    fn write_span(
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
    fn write_span_step(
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

    fn flush_dirty(&mut self) -> IoResult<()> {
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
struct DeviceCell<D> {
    inner: ParkMutex<SharedDevice<D>, FnPark>,
    /// Serializes dirty writeback and media barriers without holding `inner`
    /// across decoupled `write_batch` or `barrier` IPC round trips.
    /// Lock order: `FatVolume::fs` -> `DeviceCell::flush_mu` -> `DeviceCell::inner`.
    /// Owns the writeback packing scratch buffer so `flush_dirty_under_flush_mu`
    /// never steals `SharedDevice::scratch` across an unlocked `write_batch` IPC.
    flush_mu: ParkMutex<Vec<u8>, FnPark>,
    park: FnPark,
}
impl<D> DeviceCell<D> {
    fn lock(&self) -> ParkGuard<'_, SharedDevice<D>, FnPark> {
        self.inner.lock()
    }
    fn into_inner(self) -> SharedDevice<D> { self.inner.into_inner() }
}

impl<D: BlockDevice> DeviceCell<D> {
    fn flush_dirty_unlocked(&self) -> IoResult<()> {
        let mut flush_scratch = self.flush_mu.lock();
        self.flush_dirty_under_flush_mu(&mut flush_scratch)
    }

    fn flush_and_barrier(&self, barrier: Option<&BarrierFn>) -> IoResult<()> {
        let mut flush_scratch = self.flush_mu.lock();
        self.flush_dirty_under_flush_mu(&mut flush_scratch)?;
        if let Some(barrier) = barrier {
            barrier()
        } else {
            self.inner.lock().device.flush()
        }
    }

    fn flush_dirty_under_flush_mu(&self, scratch: &mut Vec<u8>) -> IoResult<()> {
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
const DIRTY_CACHE_BYTES: usize = 8 * 1024 * 1024;
const FLUSH_BATCH_BYTES: usize = 63 * 1024;

pub struct FatDisk<D: BlockDevice> {
    dev: Arc<DeviceCell<D>>,
    pos: u64,
    block_size: usize,
    bytes_len: u64,
    writeback_no_barrier: bool,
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

    fn bytes_len(&self) -> u64 {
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

type FatFs<D> = fatfs::FileSystem<FatDisk<D>>;
type InnerFile<'a, D> =
    fatfs::File<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>;
type InnerDir<'a, D> =
    fatfs::Dir<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>;

pub type BarrierFn = Arc<dyn Fn() -> IoResult<()> + Send + Sync>;
pub type WriteBatchFn = Arc<dyn Fn(&[BlockWrite<'_>]) -> Result<(), WriteBatchError> + Send + Sync>;

pub struct FatVolume<D: BlockDevice> {
    fs: ParkMutex<FatFs<D>, FnPark>,
    /// Size of the underlying device in bytes; no valid file can be larger.
    device_bytes: u64,
    device: Arc<DeviceCell<D>>,
    read_only: bool,
    /// Optional device barrier callback that runs after `fs.flush_disk()` and
    /// `dev.flush_dirty()` without holding either `self.fs` or `self.device`.
    /// Callers must guarantee the barrier orders all writes already accepted
    /// by the underlying device before returning `Ok(())`.
    barrier: Option<BarrierFn>,
}

pub struct FatFile<'a, D: BlockDevice>(InnerFile<'a, D>);

impl<D: BlockDevice> FatVolume<D> {
    pub fn new(device: D) -> Result<Self, FatError> {
        Self::new_with_park(device, FnPark::SPIN)
    }

    /// `park` must let a blocked device holder run and must not re-enter this
    /// filesystem. Blocking Ring3 devices park on a futex rather than spin.
    pub fn new_with_park(device: D, park: FnPark) -> Result<Self, FatError> {
        Self::new_with_park_and_mode(device, park, false)
    }

    pub fn new_with_park_and_mode(
        device: D,
        park: FnPark,
        read_only: bool,
    ) -> Result<Self, FatError> {
        let disk = FatDisk::new_with_park(device, park).map_err(fatfs::Error::Io)?;
        Self::from_disk(disk).map(|vol| vol.with_read_only(read_only))
    }

    pub fn with_barrier(mut self, barrier: Option<BarrierFn>) -> Self {
        self.barrier = barrier;
        self
    }

    /// Configures a lock-free write-batch callback (and its max batch size in
    /// bytes) so dirty writeback runs under `flush_mu` without holding `fs` or
    /// `device` locks across device IPC.
    pub fn with_write_batch(self, write_batch: Option<(WriteBatchFn, usize)>) -> Self {
        self.device.lock().write_batch = write_batch;
        self
    }

    pub fn from_disk(mut disk: FatDisk<D>) -> Result<Self, FatError> {
        disk.writeback_no_barrier = true;
        let device_bytes = disk.bytes_len();
        let device = disk.dev.clone();
        let park = device.park;
        let fs = fatfs::FileSystem::new(disk, fatfs::FsOptions::new())?;
        Ok(Self {
            fs: ParkMutex::new(fs, park),
            device_bytes,
            device,
            read_only: false,
            barrier: None,
        })
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.set_read_only(read_only);
        self
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        if self.read_only == read_only {
            return;
        }
        self.read_only = read_only;
        let (identity, hook, retired) = {
            let mut dev = self.device.lock();
            let hook = dev.clean_cache_retire;
            let mut retired = Vec::new();
            dev.maps.clear_into(hook.is_some().then_some(&mut retired));
            dev.write_maps.clear_into(None);
            dev.read_only = read_only;
            if read_only {
                dev.immutable_generation = dev.maps.allocate_generation();
            } else {
                let _ = dev.maps.allocate_generation();
            }
            (dev.identity, hook, retired)
        };
        if let Some(hook) = hook {
            for (obj, generation) in retired {
                hook(identity, obj, generation);
            }
        }
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn prewarm_file_pages(&self) {
        let mut dev = self.device.lock();
        if dev.use_local_file_pages {
            dev.file_pages.prewarm();
        }
    }

    pub fn configure_clean_cache(
        &self,
        retire_hook: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) {
        let mut dev = self.device.lock();
        dev.clean_cache_retire = retire_hook;
        dev.use_local_file_pages = use_local_file_pages;
        if !use_local_file_pages {
            dev.file_pages.observe(0);
        }
    }

    fn lock_fs(&self) -> ParkGuard<'_, FatFs<D>, FnPark> {
        self.fs.lock()
    }

    pub fn from_partition(
        device: D,
        start_lba: u64,
        block_count: u64,
    ) -> Result<FatVolume<BlockSlice<D>>, FatError> {
        let slice = BlockSlice::new(device, start_lba, block_count).map_err(fatfs::Error::Io)?;
        FatVolume::new(slice)
    }

    fn max_dir_entries(&self) -> u64 {
        self.device_bytes / 32 + 1
    }

    pub fn open_file(&mut self, path: &str) -> Result<FatFile<'_, D>, FatError> {
        let normalized = normalize_fat_path_cow(path);
        self.fs
            .get_mut()
            .root_dir()
            .open_file(normalized.as_ref())
            .map(FatFile)
    }

    pub fn open_file_with_len(&mut self, path: &str) -> Result<(FatFile<'_, D>, u64), FatError> {
        let limit = self.max_dir_entries();
        Self::open_file_with_len_in(self.fs.get_mut(), limit, path)
    }
}

pub(crate) enum WarmDirLookup<'a, D: BlockDevice> {
    /// Directory cache missed (or non-ASCII / scan-only index); fall back to full walk.
    Miss,
    /// Directory cluster hit `dir_cache`, but `dir_index` could not answer directly.
    DirOnly {
        dir: InnerDir<'a, D>,
        parent_canon: String,
    },
    /// Both `dir_cache` and `dir_index` answered in a single `self.device.lock()`.
    Hit {
        dir: InnerDir<'a, D>,
        parent_canon: String,
        entry: Result<
            fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
            FatError,
        >,
    },
}

fn lowercase_ascii_into<'a>(
    input: &str,
    stack: &'a mut [u8; 64],
    owned: &'a mut Option<String>,
) -> &'a str {
    if input.len() <= stack.len() {
        for (dst, src) in stack[..input.len()].iter_mut().zip(input.bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        // SAFETY: callers check `is_ascii()`, and ASCII lowercasing preserves UTF-8.
        core::str::from_utf8(&stack[..input.len()]).expect("ascii")
    } else {
        *owned = Some(input.to_ascii_lowercase());
        owned.as_deref().expect("just inserted")
    }
}

impl<D: BlockDevice> FatVolume<D> {
    /// Single-lock warm lookup combining `dir_cache`, `dir_index` freshness, and
    /// entry resolution (positive or negative) into one `self.device.lock()`
    /// acquisition instead of three.
    pub(crate) fn open_dir_and_lookup_warm<'a>(
        &self,
        fs: &'a FatFs<D>,
        normalized_dir: &str,
        name: &str,
        for_rename: bool,
    ) -> Result<WarmDirLookup<'a, D>, FatError> {
        let is_root = normalized_dir.is_empty();
        if !is_root && !normalized_dir.is_ascii() {
            return Ok(WarmDirLookup::Miss);
        }
        let name_ascii = name.is_ascii();
        let mut dir_stack = [0_u8; 64];
        let mut dir_owned = None;
        let dir_key = if is_root {
            ""
        } else {
            lowercase_ascii_into(normalized_dir, &mut dir_stack, &mut dir_owned)
        };
        let mut name_stack = [0_u8; 64];
        let mut name_owned = None;
        let name_lower = if name_ascii {
            lowercase_ascii_into(name, &mut name_stack, &mut name_owned)
        } else {
            ""
        };
        let root_dir = is_root.then(|| fs.root_dir());
        let root_cluster_key = root_dir.as_ref().map(|d| d.dir_cluster_key());

        enum FastDecision<'a, D: BlockDevice> {
            Miss,
            DirOnly(Option<u32>, String),
            NotFound(Option<u32>, String),
            Cached(
                InnerDir<'a, D>,
                String,
                fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
            ),
            AtOffset(Option<u32>, u32, String, u64),
        }

        let decision = {
            let mut dev = self.device.lock();
            dev.tick = dev.tick.wrapping_add(1);
            let stamp = dev.tick;
            let (cluster_opt, cluster_key, parent_canon) = if let Some(rk) = root_cluster_key {
                (None, rk, String::new())
            } else {
                let Some(entry) = dev.dir_cache.get_mut(dir_key) else {
                    return Ok(WarmDirLookup::Miss);
                };
                entry.2 = stamp;
                (Some(entry.0), entry.0, entry.1.clone())
            };
            if !name_ascii {
                FastDecision::DirOnly(cluster_opt, parent_canon)
            } else {
                let proof = dev
                    .dir_index
                    .get(&cluster_key)
                    .and_then(|index| index.snapshot_proof);
                if proof.is_some()
                    && dev.device.read_cache_proof().map_err(fatfs::Error::Io)? != proof
                {
                    return Err(fatfs::Error::Io(StorageError::WouldBlock));
                }
                match dev.dir_index.get_mut(&cluster_key) {
                    Some(index)
                        if !index.scan_only
                            && (!for_rename || index.name_coverage == DirNameCoverage::Ascii) =>
                    {
                        index.stamp = stamp;
                        match index.find(name_lower) {
                            None => FastDecision::NotFound(cluster_opt, parent_canon),
                            Some(indexed) => {
                                if let Some(snapshot) = indexed.snapshot.as_deref() {
                                    let dir_opt = match cluster_opt {
                                        None => root_dir.clone(),
                                        Some(cluster) => fs.dir_from_cluster(cluster),
                                    };
                                    match dir_opt {
                                        Some(dir) => {
                                            let entry = dir.cached_entry(snapshot);
                                            FastDecision::Cached(dir, parent_canon, entry)
                                        }
                                        None => FastDecision::Miss,
                                    }
                                } else {
                                    FastDecision::AtOffset(
                                        cluster_opt,
                                        cluster_key,
                                        parent_canon,
                                        indexed.begin_offset,
                                    )
                                }
                            }
                        }
                    }
                    _ => FastDecision::DirOnly(cluster_opt, parent_canon),
                }
            }
        };

        let resolve_dir = |cluster_opt: Option<u32>| -> Option<InnerDir<'a, D>> {
            match cluster_opt {
                None => root_dir.clone(),
                Some(cluster) => fs.dir_from_cluster(cluster),
            }
        };

        match decision {
            FastDecision::Miss => Ok(WarmDirLookup::Miss),
            FastDecision::DirOnly(cluster_opt, parent_canon) => match resolve_dir(cluster_opt) {
                Some(dir) => Ok(WarmDirLookup::DirOnly { dir, parent_canon }),
                None => Ok(WarmDirLookup::Miss),
            },
            FastDecision::NotFound(cluster_opt, parent_canon) => match resolve_dir(cluster_opt) {
                Some(dir) => Ok(WarmDirLookup::Hit {
                    dir,
                    parent_canon,
                    entry: Err(fatfs::Error::NotFound),
                }),
                None => Ok(WarmDirLookup::Miss),
            },
            FastDecision::Cached(dir, parent_canon, entry) => Ok(WarmDirLookup::Hit {
                dir,
                parent_canon,
                entry: Ok(entry),
            }),
            FastDecision::AtOffset(cluster_opt, cluster_key, parent_canon, begin_offset) => {
                let Some(dir) = resolve_dir(cluster_opt) else {
                    return Ok(WarmDirLookup::Miss);
                };
                if let Some(entry) = dir.entry_at(begin_offset)? {
                    if entry_matches(&entry, name) {
                        return Ok(WarmDirLookup::Hit {
                            dir,
                            parent_canon,
                            entry: Ok(entry),
                        });
                    }
                }
                self.device.lock().dir_index.remove(&cluster_key);
                let scanned = if for_rename {
                    dir.find_entry_bounded(name, self.max_dir_entries())
                } else {
                    find_entry_case_insensitive(&dir, name, self.max_dir_entries())
                };
                Ok(WarmDirLookup::Hit {
                    dir,
                    parent_canon,
                    entry: scanned,
                })
            }
        }
    }

    pub(crate) fn ensure_dir_indexed(&self, dir: &InnerDir<'_, D>, cluster_key: u32) -> Result<(), FatError> {
        {
            let mut dev = self.device.lock();
            dev.tick = dev.tick.wrapping_add(1);
            let stamp = dev.tick;
            if let Some(index) = dev.dir_index.get_mut(&cluster_key) {
                index.stamp = stamp;
                return Ok(());
            }
        }
        let limit = self.max_dir_entries();
        let max_raw_slots = limit.saturating_mul(21).max(65_536);
        let snapshot_proof = if self.read_only {
            self.device.lock().device.read_cache_proof().map_err(fatfs::Error::Io)?
        } else {
            None
        };
        let mut index = CachedDirIndex { snapshot_proof, ..Default::default() };
        let mut seen = 0usize;
        let (free_runs, end_pos) = dir.scan_slots(max_raw_slots, |entry| {
            check_dir_walk(seen, limit)?;
            seen += 1;
            if !index.scan_only {
                if index.entries.len() >= MAX_DIR_INDEX_ENTRIES_PER_DIR {
                    index.disable_index();
                } else {
                    let name = entry.file_name();
                    let short_str = entry.short_file_name();
                    index.insert_entry(
                        &name,
                        &short_str,
                        entry.short_name_raw(),
                        entry.dir_stream_start(),
                        (snapshot_proof.is_some() && seen <= MAX_DIR_SNAPSHOTS_PER_DIR)
                            .then(|| alloc::boxed::Box::new(entry.snapshot())),
                    );
                }
            }
            Ok(())
        })?;
        if !index.scan_only {
            index.free_runs = free_runs;
            index.end_pos = end_pos;
        }
        let mut dev = self.device.lock();
        if snapshot_proof.is_some()
            && dev.device.read_cache_proof().map_err(fatfs::Error::Io)? != snapshot_proof
        {
            return Err(fatfs::Error::Io(StorageError::WouldBlock));
        }
        if dev.dir_index.len() >= MAX_DIR_INDEX_DIRS {
            if let Some((&victim, _)) = dev.dir_index.iter().min_by_key(|(_, index)| index.stamp) {
                dev.dir_index.remove(&victim);
            }
        }
        index.stamp = dev.tick;
        dev.dir_index.insert(cluster_key, index);
        Ok(())
    }

    pub(crate) fn lookup_entry_in_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        name: &str,
    ) -> Result<
        fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        FatError,
    > {
        self.lookup_in_dir_with_authority(dir, name, false)
    }

    pub(crate) fn lookup_rename_entry_in_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        name: &str,
    ) -> Result<
        fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        FatError,
    > {
        self.lookup_in_dir_with_authority(dir, name, true)
    }

    fn lookup_in_dir_with_authority<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        name: &str,
        for_rename: bool,
    ) -> Result<
        fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        FatError,
    > {
        let scan = || {
            if for_rename {
                dir.find_entry_bounded(name, self.max_dir_entries())
            } else {
                find_entry_case_insensitive(dir, name, self.max_dir_entries())
            }
        };
        if !name.is_ascii() {
            return scan();
        }
        let cluster_key = dir.dir_cluster_key();
        self.ensure_dir_indexed(dir, cluster_key)?;
        let mut lower_buf = [0_u8; 64];
        let lower_owned;
        let lower: &str = if name.len() <= lower_buf.len() {
            for (dst, src) in lower_buf[..name.len()].iter_mut().zip(name.bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            // SAFETY: `name` is verified ASCII above, and lowercasing ASCII preserves UTF-8.
            core::str::from_utf8(&lower_buf[..name.len()]).expect("ascii")
        } else {
            lower_owned = name.to_ascii_lowercase();
            &lower_owned
        };
        let loc = {
            let mut dev = self.device.lock();
            // Linearize a cached lookup (including a negative result) against
            // the same proof that admitted its immutable directory snapshot.
            let proof = dev.dir_index.get(&cluster_key).and_then(|index| index.snapshot_proof);
            if proof.is_some() && dev.device.read_cache_proof().map_err(fatfs::Error::Io)? != proof {
                return Err(fatfs::Error::Io(StorageError::WouldBlock));
            }
            match dev.dir_index.get(&cluster_key) {
                Some(index) if !index.scan_only
                    && (!for_rename || index.name_coverage == DirNameCoverage::Ascii) => Some(index.find(lower).map(|entry| {
                    let cached = entry.snapshot.as_deref().map(|snapshot| dir.cached_entry(snapshot));
                    (entry.begin_offset, cached)
                })),
                _ => None,
            }
        };
        let Some(begin_opt) = loc else {
            return scan();
        };
        let Some((begin_offset, cached)) = begin_opt else {
            return Err(fatfs::Error::NotFound);
        };
        if let Some(entry) = cached {
            return Ok(entry);
        }
        if let Some(entry) = dir.entry_at(begin_offset)? {
            if entry_matches(&entry, name) {
                return Ok(entry);
            }
        }
        self.device.lock().dir_index.remove(&cluster_key);
        scan()
    }

    pub(crate) fn create_file_in_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        child: &str,
    ) -> Result<(), FatError> {
        self.create_file_in_dir_inner(dir, child, false)
    }

    pub(crate) fn create_file_in_indexed_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        child: &str,
    ) -> Result<(), FatError> {
        self.create_file_in_dir_inner(dir, child, true)
    }

    fn create_file_in_dir_inner<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        child: &str,
        already_indexed: bool,
    ) -> Result<(), FatError> {
        let cluster_key = dir.dir_cluster_key();
        if !child.is_ascii() {
            // Drop the proof before the fallback mutates media; even an error
            // can leave a partially landed directory change.
            self.device.lock().dir_index.remove(&cluster_key);
            let mut file = dir.create_file(child)?;
            file.flush()?;
            return Ok(());
        }
        if !already_indexed {
            self.ensure_dir_indexed(dir, cluster_key)?;
        }
        let needed_slots = (child.encode_utf16().count().div_ceil(13) as u32).saturating_add(1);
        let plan = {
            let dev = self.device.lock();
            match dev.dir_index.get(&cluster_key) {
                Some(index) if !index.scan_only && index.entries.len() < MAX_DIR_INDEX_ENTRIES_PER_DIR => {
                    let sfn = dir.generate_short_name_with(child, |cand| index.short_names.contains(cand))?;
                    let free_run_idx = index
                        .free_runs
                        .iter()
                        .position(|&(_, count)| count >= needed_slots);
                    let start_pos = match free_run_idx {
                        Some(idx) => index.free_runs[idx].0,
                        None => index.end_pos,
                    };
                    Some((sfn, free_run_idx, start_pos))
                }
                _ => None,
            }
        };
        let Some((short_name, free_run_idx, start_pos)) = plan else {
            // Drop the proof before the fallback mutates media; even an error
            // can leave a partially landed directory change.
            self.device.lock().dir_index.remove(&cluster_key);
            let mut file = dir.create_file(child)?;
            file.flush()?;
            return Ok(());
        };
        let entry = match dir.write_new_file_at(child, short_name, start_pos) {
            Ok(entry) => entry,
            Err(err) => {
                self.device.lock().dir_index.remove(&cluster_key);
                return Err(err);
            }
        };
        let mut dev = self.device.lock();
        if let Some(index) = dev.dir_index.get_mut(&cluster_key) {
            match free_run_idx {
                Some(idx) if idx < index.free_runs.len() => {
                    let (run_off, run_count) = index.free_runs[idx];
                    if run_count == needed_slots {
                        index.free_runs.swap_remove(idx);
                    } else {
                        index.free_runs[idx] = (
                            run_off + u64::from(needed_slots) * 32,
                            run_count - needed_slots,
                        );
                    }
                }
                _ => {
                    index.end_pos = entry.dir_stream_end();
                }
            }
            let exact_name = entry.file_name();
            let short_str = entry.short_file_name();
            index.insert_entry(
                &exact_name,
                &short_str,
                entry.short_name_raw(),
                entry.dir_stream_start(),
                None,
            );
        }
        Ok(())
    }

    /// Drops any cached `DirEntrySnapshot` for an existing indexed entry whose
    /// SFN metadata was overwritten in place (same name, short name, and slot).
    pub(crate) fn invalidate_indexed_entry_snapshot(
        &self,
        cluster_key: u32,
        exact_name: &str,
        begin_offset: u64,
    ) {
        let mut dev = self.device.lock();
        let Some(index) = dev.dir_index.get_mut(&cluster_key) else {
            return;
        };
        if index.scan_only {
            dev.dir_index.remove(&cluster_key);
            return;
        }
        let mut lower_stack = [0_u8; 64];
        let mut lower_owned = None;
        let lower = lowercase_ascii_into(exact_name, &mut lower_stack, &mut lower_owned);
        match index.entries.get_mut(lower) {
            Some(entry) if entry.begin_offset == begin_offset => {
                entry.snapshot = None;
            }
            _ => {
                dev.dir_index.remove(&cluster_key);
            }
        }
    }

    /// Plans an O(1) indexed directory insertion for `dst_name` when `dst_cluster`
    /// has a complete ASCII-covering `CachedDirIndex` proving `dst_name` is absent.
    pub(crate) fn plan_indexed_file_insert<'a>(
        &self,
        dst_dir: &InnerDir<'a, D>,
        dst_cluster: u32,
        dst_name: &str,
    ) -> Result<Option<([u8; 11], Option<usize>, u64, u32)>, FatError> {
        if !dst_name.is_ascii() {
            return Ok(None);
        }
        let needed_slots = (dst_name.encode_utf16().count().div_ceil(13) as u32).saturating_add(1);
        let dev = self.device.lock();
        match dev.dir_index.get(&dst_cluster) {
            Some(index)
                if index.proves_ascii_absence(dst_name)
                    && index.entries.len() < MAX_DIR_INDEX_ENTRIES_PER_DIR =>
            {
                let sfn = dst_dir.generate_short_name_with(dst_name, |cand| {
                    index.has_sfn_collision(cand)
                })?;
                let free_run_idx = index
                    .free_runs
                    .iter()
                    .position(|&(_, count)| count >= needed_slots);
                let start_pos = match free_run_idx {
                    Some(idx) => index.free_runs[idx].0,
                    None => index.end_pos,
                };
                Ok(Some((sfn, free_run_idx, start_pos, needed_slots)))
            }
            _ => Ok(None),
        }
    }

    /// Commits a previously planned indexed directory insertion after media write.
    pub(crate) fn commit_indexed_file_insert(
        &self,
        dst_cluster: u32,
        free_run_idx: Option<usize>,
        needed_slots: u32,
        exact_name: &str,
        short_str: &str,
        short_name: [u8; 11],
        start_offset: u64,
        end_offset: u64,
    ) {
        let mut dev = self.device.lock();
        if let Some(index) = dev.dir_index.get_mut(&dst_cluster) {
            if index.scan_only {
                dev.dir_index.remove(&dst_cluster);
                return;
            }
            match free_run_idx {
                Some(idx) if idx < index.free_runs.len() => {
                    let (run_off, run_count) = index.free_runs[idx];
                    if run_count == needed_slots {
                        index.free_runs.swap_remove(idx);
                    } else {
                        index.free_runs[idx] = (
                            run_off + u64::from(needed_slots) * 32,
                            run_count - needed_slots,
                        );
                    }
                }
                _ => {
                    index.end_pos = end_offset;
                }
            }
            index.insert_entry(exact_name, short_str, short_name, start_offset, None);
        }
    }

    pub(crate) fn remove_indexed_entry(
        &self,
        cluster_key: u32,
        child: &str,
        start_offset: u64,
        end_offset: u64,
        short_name: [u8; 11],
    ) {
        let mut dev = self.device.lock();
        let Some(index) = dev.dir_index.get_mut(&cluster_key) else {
            return;
        };
        if index.scan_only {
            dev.dir_index.remove(&cluster_key);
            return;
        }
        let mut lower_stack = [0_u8; 64];
        let mut lower_owned = None;
        let lower = lowercase_ascii_into(child, &mut lower_stack, &mut lower_owned);
        let removed_entry = if let Some(entry) = index.entries.remove(lower) {
            Some(entry)
        } else if let Some(canon_lower) = index.short_aliases.remove(lower) {
            index.entries.remove(&canon_lower)
        } else {
            None
        };
        if let Some(entry) = removed_entry {
            if let Some(alias) = entry.short_alias {
                if alias != lower {
                    index.short_aliases.remove(&alias);
                }
            }
        }
        index.short_names.remove(&short_name);
        let slots = ((end_offset.saturating_sub(start_offset)) / 32) as u32;
        if slots > 0 {
            if end_offset == index.end_pos {
                index.end_pos = start_offset;
                // Fold any adjacent trailing free runs back into `end_pos` so
                // repeated create+unlink cycles never accumulate free-list gaps.
                loop {
                    let Some(pos) = index.free_runs.iter().position(|&(off, count)| {
                        off + u64::from(count) * 32 == index.end_pos
                    }) else {
                        break;
                    };
                    let (off, _) = index.free_runs.swap_remove(pos);
                    index.end_pos = off;
                }
            } else {
                // Coalesce with an existing adjacent free run if present.
                let mut merged_start = start_offset;
                let mut merged_slots = slots;
                let mut i = 0;
                while i < index.free_runs.len() {
                    let (off, count) = index.free_runs[i];
                    let run_end = off + u64::from(count) * 32;
                    let merged_end = merged_start + u64::from(merged_slots) * 32;
                    if run_end == merged_start {
                        merged_start = off;
                        merged_slots = merged_slots.saturating_add(count);
                        index.free_runs.swap_remove(i);
                    } else if off == merged_end {
                        merged_slots = merged_slots.saturating_add(count);
                        index.free_runs.swap_remove(i);
                    } else {
                        i += 1;
                    }
                }
                if merged_start + u64::from(merged_slots) * 32 == index.end_pos {
                    index.end_pos = merged_start;
                } else {
                    index.free_runs.push((merged_start, merged_slots));
                }
            }
        }
    }

    pub(crate) fn open_file_with_len_indexed_in<'a>(
        &self,
        fs: &'a FatFs<D>,
        path: &str,
    ) -> Result<(FatFile<'a, D>, u64), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let (parent, child) =
            split_parent_child(normalized.as_ref()).ok_or(fatfs::Error::InvalidInput)?;
        let limit = self.max_dir_entries();
        let mut dir = fs.root_dir();
        for component in parent.split('/').filter(|c| !c.is_empty()) {
            check_dir_walk(0, limit)?;
            let entry = self.lookup_entry_in_dir(&dir, component)?;
            if !entry.is_dir() {
                return Err(fatfs::Error::InvalidInput);
            }
            dir = entry.to_dir();
        }
        let entry = self.lookup_entry_in_dir(&dir, child)?;
        if entry.is_dir() {
            return Err(fatfs::Error::InvalidInput);
        }
        let len = entry.len();
        Ok((FatFile(entry.to_file()), len))
    }

    pub(crate) fn open_file_with_len_in<'a>(
        fs: &'a FatFs<D>,
        limit: u64,
        path: &str,
    ) -> Result<(FatFile<'a, D>, u64), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let mut components = normalized
            .split('/')
            .filter(|component| !component.is_empty());
        let Some(first) = components.next() else {
            return Err(fatfs::Error::InvalidInput);
        };

        let mut dir = fs.root_dir();
        let mut component = first;
        loop {
            let next = components.next();
            let want_dir = next.is_some();
            let entry = find_entry_case_insensitive(&dir, component, limit)?;
            if want_dir {
                if !entry.is_dir() {
                    return Err(fatfs::Error::InvalidInput);
                }
                dir = entry.to_dir();
                component = next.unwrap();
                continue;
            }

            if entry.is_dir() {
                return Err(fatfs::Error::InvalidInput);
            }
            let len = entry.len();
            return Ok((FatFile(entry.to_file()), len));
        }
    }

    pub fn create_file(&mut self, path: &str) -> Result<FatFile<'_, D>, FatError> {
        self.device.lock().dir_index.clear();
        let normalized = normalize_fat_path_cow(path);
        self.fs
            .get_mut()
            .root_dir()
            .create_file(normalized.as_ref())
            .map(FatFile)
    }

    pub fn metadata(&self, path: &str) -> Result<FatMetadata, FatError> {
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Ok(FatMetadata {
                kind: FatNodeKind::Directory,
                len: 0,
            });
        }
        let (parent, child) =
            split_parent_child(normalized.as_ref()).ok_or(fatfs::Error::InvalidInput)?;
        let fs = self.lock_fs();
        let limit = self.max_dir_entries();
        let mut dir = fs.root_dir();
        for component in parent.split('/').filter(|c| !c.is_empty()) {
            check_dir_walk(0, limit)?;
            let entry = self.lookup_entry_in_dir(&dir, component)?;
            if !entry.is_dir() {
                return Err(fatfs::Error::InvalidInput);
            }
            dir = entry.to_dir();
        }
        let entry = self.lookup_entry_in_dir(&dir, child)?;
        Ok(FatMetadata {
            kind: if entry.is_dir() {
                FatNodeKind::Directory
            } else {
                FatNodeKind::File
            },
            len: if entry.is_dir() { 0 } else { entry.len() },
        })
    }

    /// Resolves `path` to the one spelling the volume stores: every component
    /// replaced by its on-disk (long) name. Case variants and 8.3 aliases of
    /// the same node all resolve to the same string, so callers can key caches
    /// and derive identities from it without the aliases splitting an object
    /// into several. The returned path has no leading separator.
    pub fn canonical_path(&self, path: &str) -> Result<String, FatError> {
        let normalized = normalize_fat_path_cow(path);
        let mut canonical = String::with_capacity(normalized.len());
        let fs = self.lock_fs();
        let mut dir = fs.root_dir();
        let mut components = normalized.split('/').filter(|c| !c.is_empty()).peekable();
        while let Some(component) = components.next() {
            let entry = self.lookup_entry_in_dir(&dir, component)?;
            if !canonical.is_empty() {
                canonical.push('/');
            }
            canonical.push_str(&entry.file_name());
            if components.peek().is_some() {
                if !entry.is_dir() {
                    return Err(fatfs::Error::InvalidInput);
                }
                dir = entry.to_dir();
            }
        }
        Ok(canonical)
    }

    pub fn read_dir(&self, path: &str) -> Result<Vec<FatDirEntry>, FatError> {
        let normalized = normalize_fat_path_cow(path);
        let fs = self.lock_fs();
        let dir = Self::open_dir_by_path_in(&fs, normalized.as_ref())?;

        let mut entries = Vec::new();
        let limit = self.max_dir_entries();
        for (seen, entry_result) in dir.iter().enumerate() {
            check_dir_walk(seen, limit)?;
            let entry = entry_result?;
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            entries
                .try_reserve(1)
                .map_err(|_| fatfs::Error::NotEnoughSpace)?;
            entries.push(FatDirEntry {
                name,
                kind: if entry.is_dir() {
                    FatNodeKind::Directory
                } else {
                    FatNodeKind::File
                },
                len: if entry.is_dir() { 0 } else { entry.len() },
            });
        }
        Ok(entries)
    }

    pub fn create_dir(&self, path: &str) -> Result<(), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let fs = self.lock_fs();
        self.device.lock().dir_index.clear();
        fs.root_dir().create_dir(normalized.as_ref())?;
        Ok(())
    }

    pub fn remove_file(&self, path: &str) -> Result<(), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let fs = self.lock_fs();
        {
            let mut dev = self.device.lock();
            dev.dir_index.clear();
            dev.dir_cache.clear();
        }
        let root = fs.root_dir();
        let entry = root.open_file(normalized.as_ref())?;
        drop(entry);
        root.remove(normalized.as_ref())
    }

    pub fn remove_dir(&self, path: &str) -> Result<(), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let fs = self.lock_fs();
        {
            let mut dev = self.device.lock();
            dev.dir_index.clear();
            dev.dir_cache.clear();
        }
        let root = fs.root_dir();
        let dir = root.open_dir(normalized.as_ref())?;
        drop(dir);
        root.remove(normalized.as_ref())
    }

    pub fn rename(&self, src: &str, dst: &str) -> Result<(), FatError> {
        let src = normalize_fat_path_cow(src);
        let dst = normalize_fat_path_cow(dst);
        let (dst_parent, dst_name) =
            split_parent_child(dst.as_ref()).ok_or(fatfs::Error::InvalidInput)?;
        let fs = self.lock_fs();
        {
            let mut dev = self.device.lock();
            dev.dir_index.clear();
            dev.dir_cache.clear();
        }
        let root = fs.root_dir();
        let dst_dir = if dst_parent.is_empty() {
            root.clone()
        } else {
            root.open_dir(dst_parent)?
        };
        root.rename(src.as_ref(), &dst_dir, dst_name)
    }

    pub fn read_file_to_vec(&self, path: &str) -> Result<Vec<u8>, FatError> {
        let fs = self.lock_fs();
        let (mut file, len) = self.open_file_with_len_indexed_in(&fs, path)?;
        // The directory-entry size is untrusted (up to 4 GiB); a file cannot
        // exceed the device, so refuse before allocating.
        if len > self.device_bytes {
            return Err(fatfs::Error::InvalidInput);
        }
        let expected_len = usize::try_from(len).map_err(|_| fatfs::Error::InvalidInput)?;
        // The device may be far larger than free memory; report exhaustion
        // instead of aborting the service.
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected_len)
            .map_err(|_| fatfs::Error::NotEnoughSpace)?;
        bytes.resize(expected_len, 0);
        let mut done = 0usize;
        while done < bytes.len() {
            let chunk_len = (bytes.len() - done).min(FILE_READ_CHUNK_CAP);
            let count = file.read(&mut bytes[done..done + chunk_len])?;
            if count == 0 {
                return Err(fatfs::Error::InvalidInput);
            }
            done += count;
        }
        Ok(bytes)
    }

    pub fn read_file_into(&self, path: &str, dest: &mut [u8]) -> Result<usize, FatError> {
        let fs = self.lock_fs();
        // Bounded walk: fatfs's own path lookup follows a cyclic directory
        // cluster chain forever when the name is absent.
        let (mut file, _) = self.open_file_with_len_indexed_in(&fs, path)?;
        let mut done = 0usize;
        while done < dest.len() {
            let chunk_len = (dest.len() - done).min(FILE_READ_CHUNK_CAP);
            let count = file.read(&mut dest[done..done + chunk_len])?;
            if count == 0 {
                break;
            }
            done += count;
        }
        Ok(done)
    }

    pub fn read_file_range_into(
        &self,
        path: &str,
        offset: u64,
        dest: &mut [u8],
    ) -> Result<usize, FatError> {
        let fs = self.lock_fs();
        let (mut file, _) = self.open_file_with_len_indexed_in(&fs, path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut done = 0usize;
        while done < dest.len() {
            let chunk_len = (dest.len() - done).min(FILE_READ_CHUNK_CAP);
            let count = file.read(&mut dest[done..done + chunk_len])?;
            if count == 0 {
                break;
            }
            done += count;
        }
        Ok(done)
    }

    pub fn unmount(self) -> Result<(), FatError> {
        let device = self.device.clone();
        let barrier = self.barrier.clone();
        self.fs.into_inner().unmount()?;
        // The disk runs without per-operation barriers, so unmount flushes any
        // buffered dirty blocks and issues the final device barrier.
        device.flush_and_barrier(barrier.as_ref()).map_err(fatfs::Error::Io)
    }

    fn open_dir_by_path_in<'a>(
        fs: &'a FatFs<D>,
        normalized_path: &str,
    ) -> Result<InnerDir<'a, D>, FatError> {
        if normalized_path.is_empty() {
            Ok(fs.root_dir())
        } else {
            fs.root_dir().open_dir(normalized_path)
        }
    }
}

impl<D: BlockDevice> IoBase for FatFile<'_, D> {
    type Error = FatError;
}

impl<D: BlockDevice> Read for FatFile<'_, D> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, FatError> {
        self.0.read(buf)
    }
}

impl<D: BlockDevice> Write for FatFile<'_, D> {
    fn write(&mut self, buf: &[u8]) -> Result<usize, FatError> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> Result<(), FatError> {
        self.0.flush()
    }
}

impl<D: BlockDevice> Seek for FatFile<'_, D> {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64, FatError> {
        self.0.seek(pos)
    }
}

impl<D: BlockDevice> FatFile<'_, D> {
    pub fn truncate(&mut self) -> Result<(), FatError> {
        self.0.truncate()
    }
}

pub fn normalize_fat_path(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    for component in path.split(['/', '\\']) {
        if component.is_empty() || component == "." {
            continue;
        }
        if !normalized.is_empty() {
            normalized.push('/');
        }
        normalized.push_str(component);
    }
    normalized
}

fn normalize_fat_path_cow(path: &str) -> Cow<'_, str> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if !trimmed.starts_with('/')
        && !trimmed.ends_with('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("//")
        && trimmed != "."
        && !trimmed.starts_with("./")
        && !trimmed.ends_with("/.")
        && !trimmed.contains("/./")
    {
        return Cow::Borrowed(trimmed);
    }
    Cow::Owned(normalize_fat_path(path))
}

/// A directory cannot hold more 32-byte records than fit on the device; a walk
/// past that bound means a cyclic cluster chain in untrusted metadata.
fn check_dir_walk(seen: usize, limit: u64) -> Result<(), FatError> {
    if seen as u64 >= limit {
        return Err(fatfs::Error::CorruptedFileSystem);
    }
    Ok(())
}

fn split_parent_child(path: &str) -> Option<(&str, &str)> {
    match path.rsplit_once('/') {
        Some((parent, child)) if !child.is_empty() => Some((parent, child)),
        None if !path.is_empty() => Some(("", path)),
        _ => None,
    }
}

fn find_entry_case_insensitive<'a, D: BlockDevice>(
    dir: &InnerDir<'a, D>,
    name: &str,
    limit: u64,
) -> Result<
    fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
    FatError,
> {
    for (seen, entry) in dir.iter().enumerate() {
        check_dir_walk(seen, limit)?;
        let entry = entry?;
        if entry_matches(&entry, name) {
            return Ok(entry);
        }
    }
    Err(fatfs::Error::NotFound)
}

/// True when `name` designates `entry`: its long name or its 8.3 short alias,
/// compared ASCII-case-insensitively exactly as fatfs's own path lookup does.
fn entry_matches<D: BlockDevice>(
    entry: &fatfs::DirEntry<'_, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
    name: &str,
) -> bool {
    if name.is_ascii() {
        let name_bytes = name.as_bytes();
        if let Some(lfn) = entry.long_file_name_as_ucs2_units() {
            if lfn.len() == name_bytes.len()
                && lfn
                    .iter()
                    .zip(name_bytes.iter())
                    .all(|(&u, &b)| u <= 0x7f && (u as u8).eq_ignore_ascii_case(&b))
            {
                return true;
            }
        }
        let short = entry.short_file_name_as_bytes();
        if short.is_ascii() {
            return short.eq_ignore_ascii_case(name_bytes);
        }
    }
    entry.file_name().eq_ignore_ascii_case(name)
        || entry.short_file_name().eq_ignore_ascii_case(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use storage_core::MemBlockDevice;

    struct GeometryOnlyDevice {
        block_size: usize,
        block_count: u64,
    }

    impl BlockDevice for GeometryOnlyDevice {
        fn logical_block_size(&self) -> usize {
            self.block_size
        }

        fn block_count(&self) -> u64 {
            self.block_count
        }

        fn read_blocks(&mut self, _lba: u64, _out: &mut [u8]) -> IoResult<()> {
            Err(StorageError::NotPresent)
        }

        fn write_blocks(&mut self, _lba: u64, _input: &[u8]) -> IoResult<()> {
            Err(StorageError::NotPresent)
        }
    }

    pub(crate) struct CountingBlockDevice {
        pub(crate) inner: MemBlockDevice,
        pub(crate) reads: usize,
    }

    impl BlockDevice for CountingBlockDevice {
        fn logical_block_size(&self) -> usize {
            self.inner.logical_block_size()
        }

        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }

        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
            self.reads += 1;
            self.inner.read_blocks(lba, out)
        }

        fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
            self.inner.write_blocks(lba, input)
        }

        fn flush(&mut self) -> IoResult<()> {
            self.inner.flush()
        }
    }

    pub(crate) fn format_disk(block_size: usize, block_count: u64, volume_id: u32) -> MemBlockDevice {
        let mut disk = MemBlockDevice::new_zeroed(block_size, block_count);
        let mut formatter = FatDisk::new(disk).expect("valid FAT disk geometry");
        fatfs::format_volume(
            &mut formatter,
            fatfs::FormatVolumeOptions::new()
                .bytes_per_sector(block_size as u16)
                .volume_id(volume_id),
        )
        .expect("format FAT volume");
        disk = formatter.into_inner();
        disk
    }

    #[test]
    fn fat_disk_rejects_untrusted_or_overflowing_geometry_before_allocation() {
        for (block_size, block_count) in [(0, 1), (511, 1), (8192, 1), (512, 0), (4096, u64::MAX)] {
            assert!(
                FatDisk::new(GeometryOnlyDevice {
                    block_size,
                    block_count,
                })
                .is_err()
            );
        }

        let disk = FatDisk::new(GeometryOnlyDevice {
            block_size: 4096,
            block_count: 1024,
        })
        .expect("valid bounded geometry");
        assert_eq!(disk.bytes_len(), 4 * 1024 * 1024);
    }

    #[test]
    fn fat_flush_groups_disjoint_runs_in_order_and_retires_only_confirmed_sectors() {
        use storage_core::{BlockWrite, WriteBatchError};

        struct Recorder(Vec<Vec<(u64, usize)>>);
        impl BlockDevice for Recorder {
            fn logical_block_size(&self) -> usize { 512 }
            fn block_count(&self) -> u64 { 24 }
            fn read_blocks(&mut self, _: u64, _: &mut [u8]) -> IoResult<()> { unreachable!() }
            fn write_blocks(&mut self, _: u64, _: &[u8]) -> IoResult<()> { unreachable!() }
            fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
                self.0.push(group.iter().map(|run| (run.lba, run.bytes.len())).collect());
                if self.0.len() == 1 {
                    return Err(WriteBatchError { completed: 1, error: StorageError::DeviceFault });
                }
                Ok(())
            }
        }
        let mut disk = FatDisk::new(Recorder(Vec::new())).unwrap();
        for (sector, blocks) in [(12, 1), (2, 2), (8, 1)] {
            disk.seek(SeekFrom::Start(sector * 512)).unwrap();
            disk.write(&alloc::vec![0x55; blocks * 512]).unwrap();
        }
        assert_eq!(disk.flush(), Err(StorageError::DeviceFault));
        assert_eq!(disk.dev.lock().dirty.runs(0..u64::MAX).map(|(lba, _)| lba).collect::<Vec<_>>(), [8, 12]);
        disk.flush().unwrap();
        assert_eq!(disk.into_inner().0, [alloc::vec![(2, 1024), (8, 512), (12, 512)],
            alloc::vec![(8, 512), (12, 512)]]);
    }

    #[test]
    fn partial_writes_reuse_one_exact_sector_after_each_flush() {
        let inner = MemBlockDevice::new_zeroed(512, 512);
        let mut disk = FatDisk::new(CountingBlockDevice { inner, reads: 0 }).unwrap();
        for (offset, data) in [(515, &b"first"[..]), (525, &b"second"[..])] {
            disk.seek(SeekFrom::Start(offset)).unwrap();
            assert_eq!(disk.write(data).unwrap(), data.len());
            disk.flush().unwrap();
        }
        {
            let dev = disk.dev.lock();
            let window = &dev.windows[dev.window_index(1).unwrap()];
            assert_eq!(window.blocks, 1);
            assert_eq!(dev.device.reads, 1);
        }
        let mut block = [0; 512];
        disk.into_inner().inner.read_blocks(1, &mut block).unwrap();
        assert_eq!(&block[3..8], b"first");
        assert_eq!(&block[13..19], b"second");
        assert_eq!(block[12], 0);
    }

    #[test]
    fn fat_disk_reuses_one_block_for_small_reads_and_keeps_writes_coherent() {
        let mut inner = MemBlockDevice::new_zeroed(512, 8);
        let initial = (0..512)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        inner.write_blocks(0, &initial).expect("seed first block");
        let mut disk =
            FatDisk::new(CountingBlockDevice { inner, reads: 0 }).expect("valid counting disk");

        let mut first = [0_u8; 16];
        disk.seek(SeekFrom::Start(3)).expect("seek first range");
        disk.read(&mut first).expect("read first range");
        assert_eq!(&first, &initial[3..19]);
        assert_eq!(disk.dev.lock().device.reads, 1);

        let mut second = [0_u8; 16];
        disk.seek(SeekFrom::Start(100)).expect("seek same block");
        disk.read(&mut second).expect("read same block");
        assert_eq!(&second, &initial[100..116]);
        assert_eq!(disk.dev.lock().device.reads, 1);

        disk.seek(SeekFrom::Start(8)).expect("seek partial write");
        disk.write(b"cache").expect("write cached block");
        let mut updated = [0_u8; 5];
        disk.seek(SeekFrom::Start(8)).expect("seek updated bytes");
        disk.read(&mut updated).expect("read updated bytes");
        assert_eq!(&updated, b"cache");
        assert_eq!(disk.dev.lock().device.reads, 1);

        disk.seek(SeekFrom::Start(0)).expect("seek full write");
        disk.write(&[0xa5; 512]).expect("replace full block");
        disk.seek(SeekFrom::Start(7)).expect("seek replacement");
        let mut replacement = [0_u8; 4];
        disk.read(&mut replacement).expect("read replacement");
        assert_eq!(replacement, [0xa5; 4]);
        // Writes go through the cached window, so no device re-read is needed.
        assert_eq!(disk.dev.lock().device.reads, 1);
    }

    #[test]
    fn sequential_small_reads_and_interleaved_fat_reads_batch_into_windows() {
        let mut inner = MemBlockDevice::new_zeroed(512, 2048);
        let pattern = (0..512 * 2048).map(|i| (i % 253) as u8).collect::<Vec<_>>();
        inner.write_blocks(0, &pattern).expect("seed");
        let mut disk =
            FatDisk::new(CountingBlockDevice { inner, reads: 0 }).expect("valid counting disk");
        let mut chunk = [0_u8; 4096];
        // Data stream at 64 KiB.., with a "FAT" probe at sector 1 between each
        // cluster-sized read, as fatfs does.
        for index in 0..32u64 {
            let at = 65536 + index * 4096;
            disk.seek(SeekFrom::Start(at)).expect("seek data");
            disk.read(&mut chunk).expect("read data");
            assert_eq!(&chunk[..], &pattern[at as usize..at as usize + 4096]);
            let mut fat = [0_u8; 4];
            disk.seek(SeekFrom::Start(512 + 4 * index)).expect("seek fat");
            disk.read(&mut fat).expect("read fat");
            assert_eq!(&fat[..], &pattern[(512 + 4 * index) as usize..][..4]);
        }
        // 128 KiB of data plus the FAT probes: a handful of window fills.
        let reads = disk.dev.lock().device.reads;
        assert!(reads <= 6, "reads = {reads}");
    }

    #[test]
    fn scattered_metadata_probes_read_around_and_stay_resident() {
        // A path walk probes a few scattered 512-byte spots (FAT sector,
        // directory clusters). Each used to cost one device call per probe and
        // two windows thrashed; read-around windows serve neighbours and the
        // resident set serves repeats.
        let mut inner = MemBlockDevice::new_zeroed(512, 4096);
        let pattern = (0..512 * 4096).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        inner.write_blocks(0, &pattern).expect("seed");
        let mut disk =
            FatDisk::new(CountingBlockDevice { inner, reads: 0 }).expect("valid counting disk");
        let spots = [3_u64, 700, 1500, 2300, 3100, 3900, 5, 710, 1512, 2310, 3110, 3910];
        let mut sector = [0_u8; 512];
        for round in 0..4 {
            for &lba in &spots {
                let at = lba * 512;
                disk.seek(SeekFrom::Start(at)).expect("seek");
                disk.read(&mut sector).expect("read");
                assert_eq!(&sector[..], &pattern[at as usize..at as usize + 512], "round {round}");
            }
        }
        // Six distinct 60 KiB regions; one fill each, nothing refetched.
        let reads = disk.dev.lock().device.reads;
        assert!(reads <= 6, "reads = {reads}");
    }

    #[test]
    fn read_only_directory_slots_are_reused_only_under_the_same_proof() {
        use storage_core::fs::{FsError, FsVolume};

        struct ProofDisk { inner: MemBlockDevice, proof: u64 }
        impl BlockDevice for ProofDisk {
            fn logical_block_size(&self) -> usize { self.inner.logical_block_size() }
            fn block_count(&self) -> u64 { self.inner.block_count() }
            fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
                self.inner.read_blocks(lba, out)
            }
            fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> IoResult<()> {
                self.inner.write_blocks(lba, bytes)
            }
            fn read_cache_proof(&mut self) -> IoResult<Option<u64>> { Ok(Some(self.proof)) }
        }
        let mut volume = FatVolume::new(ProofDisk { inner: format_disk(512, 4096, 46), proof: 1 }).unwrap();
        {
            let mut file = volume.create_file("Long file name.txt").unwrap();
            assert_eq!(file.write(b"abc").unwrap(), 3);
            file.flush().unwrap();
        }
        // Freeze the fully initialized fixture for read-only namespace use.
        volume.read_only = true;
        assert_eq!(FsVolume::metadata(&volume, "long file name.txt").unwrap().len, 3);
        let alias = {
            let dev = volume.device.lock();
            let index = dev.dir_index.values().next().unwrap();
            assert!(index.find("long file name.txt").unwrap().snapshot.is_some());
            index.short_aliases.keys().next().unwrap().clone()
        };
        assert_eq!(FsVolume::metadata(&volume, &alias).unwrap().len, 3);
        volume.device.lock().device.proof = 2;
        assert!(matches!(FsVolume::metadata(&volume, &alias), Err(FsError::Io(StorageError::WouldBlock))));
        assert!(matches!(FsVolume::metadata(&volume, "missing"), Err(FsError::Io(StorageError::WouldBlock))));
    }

    #[test]
    fn ambiguous_directory_keys_do_not_alias_the_wrong_slot() {
        let mut index = CachedDirIndex::default();
        // These may be two different on-media UTF-16 names that both decode
        // to the replacement character, with otherwise distinct short names.
        index.insert_entry("a\u{fffd}.txt", "FIRST.TXT", *b"FIRST   TXT", 32, None);
        index.insert_entry("a\u{fffd}.txt", "SECOND.TXT", *b"SECOND  TXT", 64, None);
        assert!(index.scan_only);
        assert!(index.find("first.txt").is_none());
        assert!(index.find("second.txt").is_none());

        let mut index = CachedDirIndex::default();
        index.insert_entry("long file.txt", "FIRST.TXT", *b"FIRST   TXT", 32, None);
        index.insert_entry("first.txt", "SECOND.TXT", *b"SECOND  TXT", 64, None);
        assert!(index.scan_only, "short alias conflicts with a later long name");
    }

    #[test]
    fn remove_indexed_entry_drops_short_alias_in_log_time() {
        let disk = format_disk(512, 4096, 0x0A0B_0C0E);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        {
            let mut f1 = volume.create_file("Very Long Alpha.txt").expect("create f1");
            f1.write_all(b"a").expect("write f1");
            f1.flush().expect("flush f1");
        }
        {
            let mut f2 = volume.create_file("Very Long Beta.txt").expect("create f2");
            f2.write_all(b"b").expect("write f2");
            f2.flush().expect("flush f2");
        }
        // Populate the directory index and capture both 8.3 aliases.
        assert_eq!(volume.metadata("Very Long Alpha.txt").unwrap().len, 1);
        assert_eq!(volume.metadata("Very Long Beta.txt").unwrap().len, 1);
        let (alpha_alias, beta_alias, cluster, alpha_off, alpha_sfn) = {
            let dev = volume.device.lock();
            let (&cluster, index) = dev.dir_index.iter().next().expect("indexed root");
            let alpha = index.find("very long alpha.txt").expect("alpha indexed");
            let beta = index.find("very long beta.txt").expect("beta indexed");
            let alpha_alias = alpha.short_alias.clone().expect("alpha short alias");
            let beta_alias = beta.short_alias.clone().expect("beta short alias");
            (alpha_alias, beta_alias, cluster, alpha.begin_offset, [0_u8; 11])
        };
        // Unlink by canonical long name removes its short alias and keeps beta's.
        volume.remove_indexed_entry(cluster, "Very Long Alpha.txt", alpha_off, alpha_off, alpha_sfn);
        {
            let dev = volume.device.lock();
            let index = dev.dir_index.get(&cluster).expect("index kept");
            assert!(index.find("very long alpha.txt").is_none());
            assert!(index.find(&alpha_alias).is_none());
            assert!(!index.short_aliases.contains_key(&alpha_alias));
            assert!(index.short_aliases.contains_key(&beta_alias));
            assert!(index.find(&beta_alias).is_some());
        }
        // Unlink by short alias removes both canonical entry and alias.
        let beta_off = {
            let dev = volume.device.lock();
            dev.dir_index.get(&cluster).unwrap().find(&beta_alias).unwrap().begin_offset
        };
        volume.remove_indexed_entry(cluster, &beta_alias, beta_off, beta_off, [0_u8; 11]);
        {
            let dev = volume.device.lock();
            let index = dev.dir_index.get(&cluster).expect("index kept");
            assert!(index.entries.is_empty());
            assert!(index.short_aliases.is_empty());
        }
    }

    #[test]
    fn case_variants_and_short_aliases_resolve_to_one_canonical_path() {
        let disk = format_disk(512, 4096, 0x0A0B_0C0D);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("Program Files").expect("create dir");
        {
            let mut file = volume
                .create_file("Program Files/Very Long Name.txt")
                .expect("create long-named file");
            file.write_all(b"x").expect("write");
            file.flush().expect("flush");
        }
        let canonical = "Program Files/Very Long Name.txt";
        let short_dir = volume
            .read_dir("")
            .expect("root listing")
            .into_iter()
            .next()
            .expect("one entry");
        assert_eq!(short_dir.name, "Program Files");
        for alias in [
            "program files/very long name.txt",
            "PROGRAM FILES\\VERY LONG NAME.TXT",
            "/Program Files/Very Long Name.txt",
            "PROGRA~1/VERYLO~1.TXT",
            "progra~1/verylo~1.txt",
        ] {
            assert_eq!(
                volume.canonical_path(alias).expect(alias),
                canonical,
                "{alias}"
            );
            // stat must agree with open for every alias.
            let meta = volume.metadata(alias).expect(alias);
            assert_eq!((meta.kind, meta.len), (FatNodeKind::File, 1), "{alias}");
        }
        assert!(volume.canonical_path("Program Files/missing").is_err());
        assert!(
            volume
                .canonical_path("Program Files/Very Long Name.txt/below-a-file")
                .is_err()
        );
        volume.unmount().expect("unmount");
    }

    #[test]
    fn read_file_into_terminates_on_cyclic_directory_chain() {
        let disk = format_disk(512, 4096, 0x0BAD_C0DE);
        let volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("d").expect("create dir");
        volume.device.lock().flush_dirty().expect("flush");
        let mut bytes = volume.device.lock().device.as_bytes().to_vec();
        drop(volume);
        let reserved = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
        let fats = bytes[16] as usize;
        let root_entries = u16::from_le_bytes([bytes[17], bytes[18]]) as usize;
        let fat_sectors = u16::from_le_bytes([bytes[22], bytes[23]]) as usize;
        let cluster_bytes = 512 * bytes[13] as usize;
        let data_start = (reserved + fats * fat_sectors + (root_entries * 32).div_ceil(512)) * 512;
        // Directory "d" owns cluster 2: fill it with deleted entries (no end
        // marker) and link the cluster to itself.
        for entry in bytes[data_start..data_start + cluster_bytes].chunks_exact_mut(32) {
            entry.fill(0);
            entry[0] = 0xe5;
        }
        let fat_start = reserved * 512;
        bytes[fat_start + 4..fat_start + 6].copy_from_slice(&2_u16.to_le_bytes());
        let device = MemBlockDevice::from_bytes(512, bytes).expect("device");
        let volume = FatVolume::new(device).expect("remount");
        let mut dest = [0_u8; 8];
        assert!(volume.read_file_into("d/missing.txt", &mut dest).is_err());
        assert!(volume.read_file_range_into("d/missing.txt", 0, &mut dest).is_err());
    }

    #[test]
    fn malformed_fat_boot_sector_fails_without_mounting() {
        let disk = MemBlockDevice::new_zeroed(512, 4096);
        assert!(FatVolume::new(disk).is_err());
    }

    #[test]
    fn write_truncate_append_persists_after_reopen() {
        let disk = format_disk(512, 4096, 0x1234_5678);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("logs").expect("create logs dir");
        {
            let mut file = volume
                .create_file("logs/test.txt")
                .expect("create log file");
            assert_eq!(file.write(b"old boot\n").expect("write log"), 9);
            file.flush().expect("flush log");
        }
        {
            let mut file = volume.create_file("logs/test.txt").expect("reopen log");
            file.truncate().expect("truncate log");
            assert_eq!(file.write(b"new boot\n").expect("rewrite log"), 9);
            file.flush().expect("flush log");
        }
        let bytes = volume
            .read_file_to_vec("logs/test.txt")
            .expect("read rewritten log");
        assert_eq!(bytes, b"new boot\n");
        volume.unmount().expect("unmount");
    }

    #[test]
    fn create_dir_rename_remove_round_trip() {
        let disk = format_disk(512, 4096, 0x0102_0304);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("configs").expect("create configs dir");
        {
            let mut file = volume
                .create_file("configs/system.ini")
                .expect("create file");
            file.write(b"[boot]\n").expect("write file");
            file.flush().expect("flush file");
        }
        volume
            .rename("configs/system.ini", "configs/system.old")
            .expect("rename file");
        let entries = volume.read_dir("configs").expect("read configs dir");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "system.old");
        volume
            .remove_file("configs/system.old")
            .expect("remove file");
        volume.remove_dir("configs").expect("remove dir");
        volume.unmount().expect("unmount");
    }

    #[test]
    fn rename_between_directories_preserves_long_filenames() {
        let disk = format_disk(512, 4096, 0x0ace_feed);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume
            .create_dir("/configs")
            .expect("create configs directory");
        volume
            .create_dir("/archive")
            .expect("create archive directory");
        {
            let mut file = volume
                .create_file("//configs/very-long-config-name.toml")
                .expect("create long filename");
            file.write(b"title = \"kernel\"\n").expect("write config");
            file.flush().expect("flush config");
        }

        volume
            .rename(
                "configs/very-long-config-name.toml",
                "archive/very-long-config-name.bak",
            )
            .expect("rename across directories");

        let entries = volume.read_dir("archive").expect("read archive");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "very-long-config-name.bak");
        assert_eq!(
            volume
                .read_file_to_vec("archive/very-long-config-name.bak")
                .expect("read renamed file"),
            b"title = \"kernel\"\n"
        );
        volume.unmount().expect("unmount");
    }

    #[test]
    fn remove_dir_rejects_non_empty_directory() {
        let disk = format_disk(512, 4096, 0x4444_5555);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("logs").expect("create logs");
        {
            let mut file = volume.create_file("logs/boot.txt").expect("create file");
            file.write(b"boot\n").expect("write file");
            file.flush().expect("flush file");
        }

        assert!(volume.remove_dir("logs").is_err());
        volume
            .remove_file("logs/boot.txt")
            .expect("remove nested file");
        volume.remove_dir("logs").expect("remove empty dir");
        volume.unmount().expect("unmount");
    }

    #[test]
    fn supports_4k_block_devices() {
        let disk = format_disk(4096, 1024, 0x0bad_cafe);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        {
            let mut file = volume
                .create_file("nucleus.elf")
                .expect("create nucleus file");
            file.write(b"ELF").expect("write nucleus");
            file.flush().expect("flush nucleus");
        }
        let bytes = volume
            .read_file_to_vec("nucleus.elf")
            .expect("read nucleus");
        assert_eq!(bytes, b"ELF");
        volume.unmount().expect("unmount");
    }

    #[test]
    fn read_file_to_vec_reads_entire_large_file() {
        let disk = format_disk(512, 16384, 0xfeed_beef);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        let expected = vec![0x5a; 128 * 1024];
        {
            let mut file = volume.create_file("system.bin").expect("create file");
            let mut written = 0usize;
            while written < expected.len() {
                let count = file.write(&expected[written..]).expect("write large file");
                assert!(count != 0);
                written += count;
            }
            file.flush().expect("flush large file");
        }

        let actual = volume
            .read_file_to_vec("system.bin")
            .expect("read large file");
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual, expected);
        volume.unmount().expect("unmount");
    }

    #[test]
    fn read_file_into_reads_entire_large_file() {
        let disk = format_disk(512, 16384, 0xfeed_beee);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        let expected = vec![0xa5; 128 * 1024 + 17];
        {
            let mut file = volume.create_file("kernel.bin").expect("create file");
            let mut written = 0usize;
            while written < expected.len() {
                let count = file.write(&expected[written..]).expect("write large file");
                assert!(count != 0);
                written += count;
            }
            file.flush().expect("flush large file");
        }

        let mut actual = vec![0_u8; expected.len() + 64];
        let read = volume
            .read_file_into("kernel.bin", &mut actual)
            .expect("read large file into");
        assert_eq!(read, expected.len());
        assert_eq!(&actual[..read], expected.as_slice());
        assert!(actual[read..].iter().all(|byte| *byte == 0));
        volume.unmount().expect("unmount");
    }

    #[test]
    fn read_file_range_into_reads_middle_window() {
        let disk = format_disk(512, 16384, 0xfeed_beee);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        let expected = (0..(192 * 1024))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        {
            let mut file = volume.create_file("range.bin").expect("create file");
            let mut written = 0usize;
            while written < expected.len() {
                let count = file.write(&expected[written..]).expect("write large file");
                assert!(count != 0);
                written += count;
            }
            file.flush().expect("flush large file");
        }

        let mut actual = vec![0_u8; 64 * 1024];
        let read = volume
            .read_file_range_into("range.bin", 73_211, &mut actual)
            .expect("read range into");
        assert_eq!(read, actual.len());
        assert_eq!(&actual[..], &expected[73_211..73_211 + actual.len()]);
        volume.unmount().expect("unmount");
    }

    #[test]
    fn metadata_reads_file_length_from_directory_entry() {
        let disk = format_disk(512, 4096, 0x1234_abcd);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("services").expect("create services dir");
        {
            let mut file = volume
                .create_file("services/initd.elf")
                .expect("create initd image");
            file.write(b"0123456789abcdef").expect("write image");
            file.flush().expect("flush image");
        }

        let file_meta = volume
            .metadata("services/initd.elf")
            .expect("read file metadata");
        assert_eq!(
            file_meta,
            FatMetadata {
                kind: FatNodeKind::File,
                len: 16,
            }
        );

        let dir_meta = volume.metadata("services").expect("read dir metadata");
        assert_eq!(
            dir_meta,
            FatMetadata {
                kind: FatNodeKind::Directory,
                len: 0,
            }
        );

        let entries = volume.read_dir("services").expect("read services dir");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "initd.elf");
        assert_eq!(entries[0].kind, FatNodeKind::File);
        assert_eq!(entries[0].len, 16);
        volume.unmount().expect("unmount");
    }

    #[test]
    fn open_file_reads_nested_path_via_directory_entries() {
        let disk = format_disk(512, 4096, 0x1234_dcba);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("services").expect("create services dir");
        {
            let mut file = volume
                .create_file("services/testapp.elf")
                .expect("create fixture image");
            file.write(b"ELF!").expect("write image");
            file.flush().expect("flush image");
        }

        let (mut file, len) = volume
            .open_file_with_len("services/testapp.elf")
            .expect("open nested image with len");
        assert_eq!(len, 4);
        let mut buf = [0_u8; 4];
        let read = file.read(&mut buf).expect("read nested image");
        assert_eq!(read, 4);
        assert_eq!(&buf, b"ELF!");
        drop(file);
        volume.unmount().expect("unmount");
    }

    #[test]
    fn repeated_reopen_and_seek_on_nested_file_succeeds() {
        let disk = format_disk(512, 16384, 0x5566_7788);
        let mut volume = FatVolume::new(disk).expect("open FAT volume");
        volume.create_dir("services").expect("create services dir");
        volume
            .create_dir("services/initd")
            .expect("create initd dir");

        let mut expected = vec![0u8; 96 * 1024];
        for (index, byte) in expected.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        {
            let mut file = volume
                .create_file("services/initd/initd.elf")
                .expect("create initd image");
            let mut written = 0usize;
            while written < expected.len() {
                let count = file.write(&expected[written..]).expect("write large image");
                assert_ne!(count, 0);
                written += count;
            }
            file.flush().expect("flush large image");
        }

        let mut scratch = [0u8; 4096];
        for offset in (0..expected.len()).step_by(scratch.len()) {
            let mut file = volume
                .open_file("services/initd/initd.elf")
                .expect("reopen initd image");
            assert_eq!(
                file.seek(SeekFrom::Start(offset as u64))
                    .expect("seek reopened image"),
                offset as u64
            );
            let mut done = 0usize;
            while done < scratch.len() {
                let count = file
                    .read(&mut scratch[done..])
                    .expect("read reopened image chunk");
                assert_ne!(count, 0, "offset={offset} done={done}");
                done += count;
            }
            assert_eq!(&scratch[..], &expected[offset..offset + scratch.len()]);
        }

        volume.unmount().expect("unmount");
    }

    #[test]
    fn normalize_fat_path_cow_matches_owned_and_borrows_clean_paths() {
        for clean in ["", "/", "/bin/ls", "bin/ls", "a", "/a", "a/../b", "/a/../b"] {
            let cow = normalize_fat_path_cow(clean);
            assert!(matches!(cow, Cow::Borrowed(_)), "expected borrow for {clean:?}");
            assert_eq!(cow.as_ref(), normalize_fat_path(clean));
        }
        for dirty in [
            "//bin/ls",
            "/bin//ls",
            "/bin/ls/",
            "\\bin\\ls",
            ".",
            "./bin/ls",
            "/./bin/ls",
            "/bin/./ls",
            "/bin/.",
        ] {
            let cow = normalize_fat_path_cow(dirty);
            assert_eq!(cow.as_ref(), normalize_fat_path(dirty));
        }
    }

    #[test]
    fn flush_dirty_batches_up_to_device_max_write_batch_bytes_within_run_cap() {
        extern crate std;
        use storage_core::{BlockWrite, WriteBatchError};
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        struct StagedCapDevice {
            storage: Vec<u8>,
            batches: std::sync::Arc<std::sync::Mutex<Vec<(usize, usize)>>>,
        }

        impl BlockDevice for StagedCapDevice {
            fn logical_block_size(&self) -> usize {
                512
            }

            fn block_count(&self) -> u64 {
                (self.storage.len() / 512) as u64
            }

            fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
                let start = lba as usize * 512;
                out.copy_from_slice(&self.storage[start..start + out.len()]);
                Ok(())
            }

            fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
                let start = lba as usize * 512;
                self.storage[start..start + input.len()].copy_from_slice(input);
                Ok(())
            }

            fn max_write_batch_bytes(&self) -> usize {
                2 * 1024 * 1024
            }

            fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
                let total: usize = group.iter().map(|run| run.bytes.len()).sum();
                self.batches.lock().unwrap().push((group.len(), total));
                for run in group {
                    assert!(run.bytes.len() <= 64 * 1024);
                    let start = run.lba as usize * 512;
                    self.storage[start..start + run.bytes.len()].copy_from_slice(run.bytes);
                }
                Ok(())
            }

            fn flush(&mut self) -> IoResult<()> {
                Ok(())
            }
        }

        let dev = StagedCapDevice {
            storage: vec![0_u8; 4 * 1024 * 1024],
            batches: recorded.clone(),
        };
        let disk = FatDisk::new(dev).unwrap();
        let pattern = vec![0x5A_u8; 512 * 1024];
        disk.dev.lock().write_span(0, &pattern, None).unwrap();
        disk.dev.lock().flush_dirty().unwrap();

        assert_eq!(*recorded.lock().unwrap(), vec![(8, 512 * 1024)]);
        assert_eq!(disk.dev.lock().scratch.len(), 512);
        let mut readback = vec![0_u8; 512 * 1024];
        disk.dev.lock().device.read_blocks(0, &mut readback).unwrap();
        assert_eq!(readback, pattern);
    }

    #[test]
    fn decoupled_write_batch_releases_device_lock_and_preserves_concurrent_overwrites() {
        extern crate std;
        use std::sync::{Arc as StdArc, Mutex as StdMutex};
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering};
        use storage_core::fs::{FsOpenOptions, FsVolume};

        let base = format_disk(512, 8192, 0xCAFE_0001);
        let media = StdArc::new(StdMutex::new(base.as_bytes().to_vec()));
        let entered = StdArc::new(AtomicBool::new(false));
        let release = StdArc::new(AtomicBool::new(false));
        let batches_seen = StdArc::new(AtomicUsize::new(0));
        let barriers_seen = StdArc::new(AtomicUsize::new(0));
        let order_log = StdArc::new(StdMutex::new(Vec::<&'static str>::new()));

        let write_batch: WriteBatchFn = {
            let (media, entered, release, batches_seen, order_log) = (
                media.clone(),
                entered.clone(),
                release.clone(),
                batches_seen.clone(),
                order_log.clone(),
            );
            Arc::new(move |group: &[BlockWrite<'_>]| {
                let batch_idx = batches_seen.fetch_add(1, StdOrdering::SeqCst);
                if batch_idx == 0 {
                    entered.store(true, StdOrdering::SeqCst);
                    while !release.load(StdOrdering::SeqCst) {
                        std::thread::yield_now();
                    }
                }
                let mut disk = media.lock().unwrap();
                for run in group {
                    let start = run.lba as usize * 512;
                    disk[start..start + run.bytes.len()].copy_from_slice(run.bytes);
                }
                order_log.lock().unwrap().push("write_batch");
                Ok(())
            })
        };
        let barrier: BarrierFn = {
            let (barriers_seen, order_log) = (barriers_seen.clone(), order_log.clone());
            Arc::new(move || {
                barriers_seen.fetch_add(1, StdOrdering::SeqCst);
                order_log.lock().unwrap().push("barrier");
                Ok(())
            })
        };

        let vol = Arc::new(
            FatVolume::new_with_park(base, FnPark::SPIN)
                .expect("mount")
                .with_barrier(Some(barrier))
                .with_write_batch(Some((write_batch, 256 * 1024))),
        );
        let create = FsOpenOptions {
            create: true,
            create_new: true,
            write: true,
            ..Default::default()
        };
        vol.open_prepare("sentinel.txt", create).unwrap();
        vol.write_at("sentinel.txt", 0, b"ok").unwrap();
        vol.open_prepare("target.bin", create).unwrap();
        vol.write_at("target.bin", 0, &[0x11_u8; 4096]).unwrap();

        let flusher = {
            let vol = vol.clone();
            std::thread::spawn(move || vol.flush())
        };
        while !entered.load(StdOrdering::SeqCst) {
            std::thread::yield_now();
        }

        // 1. Same-volume metadata and cached reads complete while write_batch is blocked.
        // Mapped reads also depend on `dev.scratch` remaining block-sized while
        // `flush_dirty_under_flush_mu` packs into `flush_mu`'s separate buffer.
        assert_eq!(vol.device.lock().scratch.len(), 512);
        let sentinel_map = vol.plan_read("sentinel.txt", 4096).unwrap();
        let mut sbuf_mapped = [0_u8; 2];
        assert_eq!(vol.read_mapped_at(&sentinel_map, 0, &mut sbuf_mapped).unwrap(), 2);
        assert_eq!(&sbuf_mapped, b"ok");
        assert_eq!(vol.metadata("sentinel.txt").unwrap().len, 2);
        let mut sbuf = [0_u8; 2];
        assert_eq!(vol.read_at("sentinel.txt", 0, &mut sbuf).unwrap(), 2);
        assert_eq!(&sbuf, b"ok");
        assert_eq!(barriers_seen.load(StdOrdering::SeqCst), 0);

        // 2. Concurrent overwrite of the exact block currently in flight in write_batch.
        let mut updated = [0x22_u8; 4096];
        updated[100] = 0x7E;
        vol.write_at("target.bin", 0, &updated).unwrap();
        // Readers immediately observe the newer bytes while the older snapshot is in flight.
        let mut rbuf = [0_u8; 4096];
        assert_eq!(vol.read_at("target.bin", 0, &mut rbuf).unwrap(), 4096);
        assert_eq!(rbuf, updated);

        order_log.lock().unwrap().push("concurrent-done");
        release.store(true, StdOrdering::SeqCst);
        flusher.join().unwrap().unwrap();

        // After the first flush completes, the newer overwrite MUST still be dirty and readable!
        let mut rbuf2 = [0_u8; 4096];
        assert_eq!(vol.read_at("target.bin", 0, &mut rbuf2).unwrap(), 4096);
        assert_eq!(rbuf2, updated);
        assert!(
            !vol.device.lock().dirty.is_empty(),
            "concurrently overwritten block must remain dirty after earlier snapshot retires"
        );
        assert_eq!(
            *order_log.lock().unwrap(),
            vec!["concurrent-done", "write_batch", "barrier"]
        );

        // Second flush writes the newer overwrite to media and empties the dirty cache.
        vol.flush().unwrap();
        assert!(vol.device.lock().dirty.is_empty());
        assert_eq!(barriers_seen.load(StdOrdering::SeqCst), 2);
        assert_eq!(batches_seen.load(StdOrdering::SeqCst), 2);

        // Remount directly from the backing media bytes to prove durability of the overwrite.
        let media_bytes = media.lock().unwrap().clone();
        let remounted = FatVolume::new(MemBlockDevice::from_bytes(512, media_bytes).unwrap()).unwrap();
        let mut persisted = [0_u8; 4096];
        assert_eq!(remounted.read_at("target.bin", 0, &mut persisted).unwrap(), 4096);
        assert_eq!(persisted, updated);
    }

    #[test]
    fn decoupled_write_batch_retains_dirty_blocks_on_error_and_retries_cleanly() {
        extern crate std;
        use std::sync::{Arc as StdArc, Mutex as StdMutex};
        use core::sync::atomic::{AtomicUsize, Ordering as StdOrdering};

        let storage = StdArc::new(StdMutex::new(vec![0_u8; 64 * 512]));
        let attempt = StdArc::new(AtomicUsize::new(0));
        let write_batch: WriteBatchFn = {
            let (storage, attempt) = (storage.clone(), attempt.clone());
            Arc::new(move |group: &[BlockWrite<'_>]| {
                let n = attempt.fetch_add(1, StdOrdering::SeqCst);
                if n == 0 {
                    // Fail before any run completes.
                    return Err(WriteBatchError {
                        completed: 0,
                        error: StorageError::DeviceFault,
                    });
                }
                if n == 1 {
                    // Confirm only the first run, fail before the rest.
                    assert!(group.len() >= 2, "expected multiple disjoint runs");
                    let mut disk = storage.lock().unwrap();
                    let first = &group[0];
                    let start = first.lba as usize * 512;
                    disk[start..start + first.bytes.len()].copy_from_slice(first.bytes);
                    return Err(WriteBatchError {
                        completed: 1,
                        error: StorageError::DeviceFault,
                    });
                }
                let mut disk = storage.lock().unwrap();
                for run in group {
                    let start = run.lba as usize * 512;
                    disk[start..start + run.bytes.len()].copy_from_slice(run.bytes);
                }
                Ok(())
            })
        };

        let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 64)).unwrap();
        disk.dev.lock().write_batch = Some((write_batch, 64 * 1024));
        for (lba, byte) in [(2_u64, 0xA1_u8), (10, 0xB2), (20, 0xC3)] {
            disk.seek(SeekFrom::Start(lba * 512)).unwrap();
            disk.write(&[byte; 512]).unwrap();
        }

        // Attempt 0: complete failure retains all 3 dirty blocks.
        assert_eq!(disk.dev.flush_dirty_unlocked(), Err(StorageError::DeviceFault));
        assert_eq!(
            disk.dev.lock().dirty.runs(0..u64::MAX).map(|(l, _)| l).collect::<Vec<_>>(),
            vec![2, 10, 20]
        );
        // Attempt 1: partial completion retires only block 2, retains 10 and 20.
        assert_eq!(disk.dev.flush_dirty_unlocked(), Err(StorageError::DeviceFault));
        assert_eq!(
            disk.dev.lock().dirty.runs(0..u64::MAX).map(|(l, _)| l).collect::<Vec<_>>(),
            vec![10, 20]
        );
        // Attempt 2: retry flushes 10 and 20 cleanly.
        disk.dev.flush_dirty_unlocked().unwrap();
        assert!(disk.dev.lock().dirty.is_empty());
        let media = storage.lock().unwrap();
        assert_eq!(&media[2 * 512..3 * 512], &[0xA1; 512]);
        assert_eq!(&media[10 * 512..11 * 512], &[0xB2; 512]);
        assert_eq!(&media[20 * 512..21 * 512], &[0xC3; 512]);
    }

    #[test]
    fn decoupled_write_batch_prevents_direct_write_bypass_while_in_flight() {
        extern crate std;
        use std::sync::{Arc as StdArc, Mutex as StdMutex};
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering};

        let media = StdArc::new(StdMutex::new(vec![0_u8; 512 * 512]));
        let direct_writes = StdArc::new(AtomicUsize::new(0));
        let entered = StdArc::new(AtomicBool::new(false));
        let release = StdArc::new(AtomicBool::new(false));
        let batches = StdArc::new(AtomicUsize::new(0));

        struct TrackedDev {
            media: StdArc<StdMutex<Vec<u8>>>,
            direct_writes: StdArc<AtomicUsize>,
        }
        impl BlockDevice for TrackedDev {
            fn logical_block_size(&self) -> usize { 512 }
            fn block_count(&self) -> u64 { 512 }
            fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
                let start = lba as usize * 512;
                out.copy_from_slice(&self.media.lock().unwrap()[start..start + out.len()]);
                Ok(())
            }
            fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
                self.direct_writes.fetch_add(1, StdOrdering::SeqCst);
                let start = lba as usize * 512;
                self.media.lock().unwrap()[start..start + input.len()].copy_from_slice(input);
                Ok(())
            }
            fn flush(&mut self) -> IoResult<()> { Ok(()) }
        }

        let write_batch: WriteBatchFn = {
            let (media, entered, release, batches) = (
                media.clone(),
                entered.clone(),
                release.clone(),
                batches.clone(),
            );
            Arc::new(move |group: &[BlockWrite<'_>]| {
                if batches.fetch_add(1, StdOrdering::SeqCst) == 0 {
                    entered.store(true, StdOrdering::SeqCst);
                    while !release.load(StdOrdering::SeqCst) {
                        std::thread::yield_now();
                    }
                }
                let mut disk = media.lock().unwrap();
                for run in group {
                    let start = run.lba as usize * 512;
                    disk[start..start + run.bytes.len()].copy_from_slice(run.bytes);
                }
                Ok(())
            })
        };

        let mut disk = FatDisk::new(TrackedDev {
            media: media.clone(),
            direct_writes: direct_writes.clone(),
        })
        .unwrap();
        let dev = disk.dev.clone();
        dev.lock().write_batch = Some((write_batch, 256 * 1024));
        // Stage initial block 0.
        disk.write(&[0x11_u8; 512]).unwrap();

        let flusher = {
            let dev = dev.clone();
            std::thread::spawn(move || dev.flush_dirty_unlocked())
        };
        while !entered.load(StdOrdering::SeqCst) {
            std::thread::yield_now();
        }

        // Write a >= 60 KiB span overlapping block 0 while flush_in_flight == true.
        // It must stage into dirty rather than bypassing to device.write_blocks.
        disk.seek(SeekFrom::Start(0)).unwrap();
        disk.write(&[0x99_u8; 64 * 1024]).unwrap();
        assert_eq!(direct_writes.load(StdOrdering::SeqCst), 0);

        release.store(true, StdOrdering::SeqCst);
        flusher.join().unwrap().unwrap();
        // Second flush persists the newer 0x99 bytes so the earlier 0x11 snapshot cannot win.
        dev.flush_dirty_unlocked().unwrap();
        assert_eq!(&media.lock().unwrap()[..64 * 1024], &[0x99_u8; 64 * 1024]);
    }
}
