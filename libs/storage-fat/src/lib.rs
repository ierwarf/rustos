#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::borrow::Cow;
#[cfg(test)]
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
#[cfg(test)]
use core::sync::atomic::{AtomicU64, Ordering};

mod civil_date;
mod dir_index;
pub(crate) use dir_index::{CachedDirIndex, WarmDirLookup};
mod dirty_cache;
mod disk;
pub use disk::FatDisk;
pub(crate) use disk::{DeviceCell, SharedDevice, DIRTY_CACHE_BYTES};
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
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
#[cfg(test)]
use core::cmp::min;
use core::convert::TryFrom;

use fatfs::{IoBase, Read, Seek, SeekFrom, Write};
use storage_core::{BlockDevice, BlockSlice, BlockWrite, IoResult, StorageError, WriteBatchError};

pub type FatError = fatfs::Error<StorageError>;
const FILE_READ_CHUNK_CAP: usize = 256 * 1024;
const FAT_LOGICAL_BLOCK_SIZES: [usize; 4] = [512, 1024, 2048, 4096];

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


pub(crate) type FatFs<D> = fatfs::FileSystem<FatDisk<D>>;
pub(crate) type InnerFile<'a, D> =
    fatfs::File<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>;
pub(crate) type InnerDir<'a, D> =
    fatfs::Dir<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>;

pub type BarrierFn = Arc<dyn Fn() -> IoResult<()> + Send + Sync>;
pub type WriteBatchFn = Arc<dyn Fn(&[BlockWrite<'_>]) -> Result<(), WriteBatchError> + Send + Sync>;

pub struct FatVolume<D: BlockDevice> {
    pub(crate) fs: ParkMutex<FatFs<D>, FnPark>,
    /// Size of the underlying device in bytes; no valid file can be larger.
    pub(crate) device_bytes: u64,
    pub(crate) device: Arc<DeviceCell<D>>,
    pub(crate) read_only: bool,
    /// Optional device barrier callback that runs after `fs.flush_disk()` and
    /// `dev.flush_dirty()` without holding either `self.fs` or `self.device`.
    /// Callers must guarantee the barrier orders all writes already accepted
    /// by the underlying device before returning `Ok(())`.
    pub(crate) barrier: Option<BarrierFn>,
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

    pub(crate) fn lock_fs(&self) -> ParkGuard<'_, FatFs<D>, FnPark> {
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

    pub(crate) fn max_dir_entries(&self) -> u64 {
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

impl<D: BlockDevice> FatVolume<D> {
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

pub(crate) fn normalize_fat_path_cow(path: &str) -> Cow<'_, str> {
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
pub(crate) fn check_dir_walk(seen: usize, limit: u64) -> Result<(), FatError> {
    if seen as u64 >= limit {
        return Err(fatfs::Error::CorruptedFileSystem);
    }
    Ok(())
}

pub(crate) fn split_parent_child(path: &str) -> Option<(&str, &str)> {
    match path.rsplit_once('/') {
        Some((parent, child)) if !child.is_empty() => Some((parent, child)),
        None if !path.is_empty() => Some(("", path)),
        _ => None,
    }
}

pub(crate) fn find_entry_case_insensitive<'a, D: BlockDevice>(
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
pub(crate) fn entry_matches<D: BlockDevice>(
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
mod tests;
