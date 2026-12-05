//! Multi-mount table and filesystem-neutral volume helpers for `vfsd`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use storage_core::file_io::{FileReadMap, RangeError, ReadAt};
use storage_core::fs::{CasePolicy, FsCreateAttrs, FsError, FsTimestamp, FsVolume};
use storage_core::{detect_partitions, BlockDevice, BlockSlice, BlockWrite, IoResult, WriteBatchError};
use storage_fat::{FatError, FatVolume, FnPark, MappedReadOutcome, ParkMutex};

use crate::tmpfs::{
    SharedFramesFactory, TmpFs, TmpFsConfig, DEV_SHM_MAX_INODES, DEV_SHM_QUOTA_BYTES, RUN_MAX_INODES,
    RUN_QUOTA_BYTES,
    TMP_MAX_INODES, TMP_QUOTA_BYTES,
};
use crate::{map_storage_error, EIO};
use rustos_user_abi::desktop_session::{
    RuntimeDir, DESKTOP_SESSION_GID, DESKTOP_SESSION_UID, TEMP_DIR,
};

/// One boot-time memory filesystem mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TmpfsMountSpec {
    pub mount_point: &'static str,
    pub quota_bytes: u64,
    pub max_inodes: u64,
    pub root_mode: u32,
}

/// `/tmp` and `/dev/shm` are world-writable with the sticky bit; `/run` is
/// root-owned and only populated by named services.
pub const TMPFS_MOUNTS: [TmpfsMountSpec; 3] = [
    TmpfsMountSpec {
        mount_point: TEMP_DIR,
        quota_bytes: TMP_QUOTA_BYTES,
        max_inodes: TMP_MAX_INODES,
        root_mode: 0o1777,
    },
    TmpfsMountSpec {
        mount_point: "/dev/shm",
        quota_bytes: DEV_SHM_QUOTA_BYTES,
        max_inodes: DEV_SHM_MAX_INODES,
        root_mode: 0o1777,
    },
    TmpfsMountSpec {
        mount_point: "/run",
        quota_bytes: RUN_QUOTA_BYTES,
        max_inodes: RUN_MAX_INODES,
        root_mode: 0o755,
    },
];

/// Whether a checkpointed path belongs to a filesystem lost on restart.
pub fn is_volatile_mount_path(path: &str) -> bool {
    TMPFS_MOUNTS.iter().any(|spec| {
        path == spec.mount_point
            || path.strip_prefix(spec.mount_point).is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Directories created at boot inside `/run`: `(path relative to /run, mode,
/// uid, gid)`. vfsd seeds the desktop session's `/run/user/<uid>` (the
/// directory uiserver binds its compositor socket in) so it exists before any
/// launch; runtimed ensures and verifies the directory of every other launch
/// uid. The path comes from the shared `RuntimeDir` derivation.
pub fn run_boot_directories() -> [(String, u32, u32, u32); 2] {
    let session = RuntimeDir(DESKTOP_SESSION_UID).to_string();
    let relative = String::from(session.strip_prefix("/run/").unwrap_or(&session));
    [
        (String::from("user"), 0o755, 0, 0),
        (relative, 0o700, DESKTOP_SESSION_UID, DESKTOP_SESSION_GID),
    ]
}

/// One `/proc/mounts` row source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountInfo<'a> {
    pub mount_point: &'a str,
    pub fs_type: &'static str,
    pub read_only: bool,
}

pub type CacheKey = (u64, String);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenNodeState {
    pub refs: u64,
    pub live_len: u64,
    pub pending_unlink: bool,
}

/// Shareable `BlockDevice` wrapper so GPT-partitioned disks can expose multiple
/// `BlockSlice`s over one underlying transport.
/// One device shared by the FAT volumes mounted from its partitions. The lock
/// is held across the device's IPC round trip, so a contended waiter parks
/// (`park`) and the release wakes it; it must never spin.
pub struct SharedBlockDevice<D: BlockDevice> {
    inner: Arc<ParkMutex<D, FnPark>>,
    park: FnPark,
    logical_block_size: usize,
    block_count: u64,
}

impl<D: BlockDevice> Clone for SharedBlockDevice<D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            park: self.park,
            logical_block_size: self.logical_block_size,
            block_count: self.block_count,
        }
    }
}

impl<D: BlockDevice> SharedBlockDevice<D> {
    pub fn new(device: D, park: FnPark) -> Self {
        let logical_block_size = device.logical_block_size();
        let block_count = device.block_count();
        Self {
            inner: Arc::new(ParkMutex::new(device, park)),
            park,
            logical_block_size,
            block_count,
        }
    }

    /// How contended waiters of this device (and of the volumes over it) park.
    pub fn park(&self) -> FnPark {
        self.park
    }
}

impl<D: BlockDevice> BlockDevice for SharedBlockDevice<D> {
    fn logical_block_size(&self) -> usize {
        self.logical_block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        self.inner.lock().read_blocks(lba, out)
    }

    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        self.inner.lock().write_blocks(lba, input)
    }

    fn read_cache_proof(&mut self) -> IoResult<Option<u64>> { self.inner.lock().read_cache_proof() }

    fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
        self.inner.lock().write_batch(group)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush()
    }
}

pub trait ReadMapSupport: Send + Sync {
    fn plan_read(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError>;
    fn read_map_is_current(&self, map: &FileReadMap) -> bool;
    fn read_source(
        &self,
        map: Arc<FileReadMap>,
    ) -> Result<Box<dyn ReadAt<Error = RangeError> + Send>, RangeError>;
    fn read_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, RangeError>;
    fn read_mapped_at_tracked(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<MappedReadOutcome, RangeError>;
    fn plan_write_map(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError>;
    fn write_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError>;
    fn write_mapped_at_drained(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError>;
    fn current_cache_proof(&self) -> Result<Option<u64>, RangeError>;
    fn configure_clean_cache(
        &self,
        retire_hook: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    );
}

impl<D: BlockDevice + Send + 'static> ReadMapSupport for FatVolume<D> {
    fn plan_read(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError> {
        FatVolume::plan_read(self, path, max_map_bytes)
    }

    fn read_map_is_current(&self, map: &FileReadMap) -> bool {
        FatVolume::read_map_is_current(self, map)
    }

    fn read_source(
        &self,
        map: Arc<FileReadMap>,
    ) -> Result<Box<dyn ReadAt<Error = RangeError> + Send>, RangeError> {
        Ok(Box::new(FatVolume::read_source(self, map)?))
    }

    fn read_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, RangeError> {
        FatVolume::read_mapped_at(self, map, offset, output)
    }

    fn read_mapped_at_tracked(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<MappedReadOutcome, RangeError> {
        FatVolume::read_mapped_at_tracked(self, map, offset, output)
    }

    fn plan_write_map(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError> {
        FatVolume::plan_write_map(self, path, max_map_bytes)
    }

    fn write_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError> {
        FatVolume::write_mapped_at(self, map, offset, data)
    }

    fn write_mapped_at_drained(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError> {
        FatVolume::write_mapped_at_drained(self, map, offset, data)
    }

    fn current_cache_proof(&self) -> Result<Option<u64>, RangeError> {
        FatVolume::current_cache_proof(self)
    }

    fn configure_clean_cache(
        &self,
        retire_hook: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) {
        FatVolume::configure_clean_cache(self, retire_hook, use_local_file_pages);
    }
}

pub struct MountEntry {
    pub id: u64,
    pub mount_point: String,
    pub volume: Arc<dyn FsVolume>,
    pub read_map_source: Option<Arc<dyn ReadMapSupport>>,
    pub storage_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataMountStatus {
    NotConfigured,
    Mounted,
    Unavailable(i32),
}

pub struct MountTable {
    entries: Vec<MountEntry>,
    next_id: u64,
    data_mount: DataMountStatus,
}

impl MountTable {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
            data_mount: DataMountStatus::NotConfigured,
        }
    }

    /// Preserve the optional mount's failure without denying access to `/`.
    pub fn data_mount_error(&self, path: &str) -> Option<i32> {
        if path == "/data" || path.starts_with("/data/") {
            if let DataMountStatus::Unavailable(errno) = self.data_mount {
                return Some(errno);
            }
        }
        None
    }

    /// Remove a writable /data mount whose recovery could not be completed.
    /// Store its error so neither mount selection nor readiness can fall back
    /// to the boot volume for this path.
    pub fn quarantine_data(&mut self, errno: i32) {
        self.entries.retain(|entry| entry.mount_point != "/data");
        self.data_mount = DataMountStatus::Unavailable(errno);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether the boot volume is mounted at `/`.
    pub fn has_root(&self) -> bool {
        self.entries.iter().any(|entry| entry.mount_point == "/")
    }

    /// Mounted filesystems for `/proc/mounts`, root first, then by mount point.
    pub fn mount_infos(&self) -> Vec<MountInfo<'_>> {
        let mut infos: Vec<MountInfo<'_>> = self
            .entries
            .iter()
            .map(|entry| {
                let caps = entry.volume.capabilities();
                MountInfo {
                    mount_point: entry.mount_point.as_str(),
                    fs_type: if caps.posix_nodes() { "tmpfs" } else { "vfat" },
                    read_only: caps.read_only,
                }
            })
            .collect();
        infos.sort_by(|a, b| {
            (a.mount_point != "/", a.mount_point).cmp(&(b.mount_point != "/", b.mount_point))
        });
        infos
    }

    /// Mounts the boot-time memory filesystems and creates their fixed
    /// directories. Idempotent: an already mounted point is left untouched.
    pub fn mount_tmpfs_defaults(
        &mut self,
        clock: fn() -> FsTimestamp,
        shared_frames: Option<SharedFramesFactory>,
    ) -> Result<(), FsError> {
        for spec in TMPFS_MOUNTS {
            if self.entries.iter().any(|e| e.mount_point == spec.mount_point) {
                continue;
            }
            let mut fs = TmpFs::new(TmpFsConfig {
                quota_bytes: spec.quota_bytes,
                max_inodes: spec.max_inodes,
                root_mode: spec.root_mode,
                root_uid: 0,
                root_gid: 0,
                clock,
            });
            if let Some(factory) = shared_frames {
                fs = fs.with_shared_frames(factory);
            }
            let fs = Arc::new(fs);
            if spec.mount_point == "/run" {
                for (dir, mode, uid, gid) in run_boot_directories() {
                    fs.mkdir_with(&dir, FsCreateAttrs::new(mode, uid, gid))?;
                }
            }
            self.mount(spec.mount_point, fs, None, 0);
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Drop every mount backed by the storage provider (`storage_epoch != 0`),
    /// keeping the memory filesystems, and forget the `/data` verdict. Returns
    /// the removed mount ids so the caller can purge what it cached under them.
    pub fn remove_volume_backed(&mut self) -> Vec<u64> {
        let removed = self
            .entries
            .iter()
            .filter(|entry| entry.storage_epoch != 0)
            .map(|entry| entry.id)
            .collect();
        self.entries.retain(|entry| entry.storage_epoch == 0);
        self.data_mount = DataMountStatus::NotConfigured;
        removed
    }

    pub fn data_status(&self) -> DataMountStatus {
        self.data_mount
    }

    pub fn mount(
        &mut self,
        mount_point: &str,
        volume: Arc<dyn FsVolume>,
        read_map_source: Option<Arc<dyn ReadMapSupport>>,
        storage_epoch: u64,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1).max(1);
        self.entries.retain(|entry| entry.mount_point != mount_point);
        self.entries.push(MountEntry {
            id,
            mount_point: String::from(mount_point),
            volume,
            read_map_source,
            storage_epoch,
        });
        id
    }

    pub fn by_id(&self, id: u64) -> Option<&MountEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Resolves an absolute normalized path to `(mount_entry, relative_path)`
    /// using longest mount-point prefix matching.
    pub fn resolve<'a>(&'a self, abs_path: &'a str) -> Option<(&'a MountEntry, &'a str)> {
        if self.data_mount_error(abs_path).is_some() {
            return None;
        }
        let mut best: Option<(&MountEntry, &str)> = None;
        for entry in &self.entries {
            let rel = if entry.mount_point == "/" {
                let Some(rel) = abs_path.strip_prefix('/') else {
                    continue;
                };
                rel
            } else if abs_path == entry.mount_point {
                ""
            } else if let Some(rest) = abs_path.strip_prefix(entry.mount_point.as_str()) {
                let Some(rel) = rest.strip_prefix('/') else {
                    continue;
                };
                rel
            } else {
                continue;
            };
            if best.is_none_or(|(prev, _)| entry.mount_point.len() > prev.mount_point.len()) {
                best = Some((entry, rel));
            }
        }
        best
    }

    /// Returns immediate mount children, with identities stable over table edits.
    pub fn submounts_at(&self, abs_dir: &str) -> Vec<(u64, &str)> {
        let mut names = Vec::new();
        for entry in &self.entries {
            if entry.mount_point == "/" {
                continue;
            }
            let child = if abs_dir == "/" {
                entry.mount_point.strip_prefix('/')
            } else {
                entry
                    .mount_point
                    .strip_prefix(abs_dir)
                    .and_then(|rest| rest.strip_prefix('/'))
            };
            if let Some(name) = child {
                if !name.is_empty() && !name.contains('/') {
                    names.push((entry.id, name));
                }
            }
        }
        names.sort_unstable_by_key(|(id, _)| *id);
        names
    }

    #[cfg(test)]
    fn submount_names_at(&self, abs_dir: &str) -> Vec<&str> {
        self.submounts_at(abs_dir).into_iter().map(|(_, name)| name).collect()
    }

    /// Mounts the FAT boot disk into this table, keeping every mount already
    /// present (the memory filesystems exist before the disk does).
    pub fn mount_fat_disk_into<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
    ) -> Result<DataMountStatus, i32> {
        self.mount_fat_disk_with_clean_cache(
            shared_dev,
            device_read_only,
            storage_epoch,
            None,
            true,
        )
    }

    pub fn mount_fat_disk_with_clean_cache<D: BlockDevice + Send + 'static>(
        &mut self,
        mut shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) -> Result<DataMountStatus, i32> {
        let park = shared_dev.park();
        let total_blocks = shared_dev.block_count();
        let partitions = detect_partitions(&mut shared_dev).map_err(map_storage_error)?;
        let table = self;
        let mut data = DataMountStatus::NotConfigured;
        if partitions.is_empty() {
            let slice =
                BlockSlice::new(shared_dev, 0, total_blocks).map_err(map_storage_error)?;
            let vol = FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                .map_err(map_fat_err_to_errno)?;
            vol.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol = Arc::new(vol);
            table.mount("/", vol.clone(), Some(vol), storage_epoch);
        } else if partitions.len() == 1 {
            let p0 = partitions[0];
            let slice = BlockSlice::new(shared_dev, p0.start_lba, p0.block_count)
                .map_err(map_storage_error)?;
            let vol = FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                .map_err(map_fat_err_to_errno)?;
            vol.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol = Arc::new(vol);
            table.mount("/", vol.clone(), Some(vol), storage_epoch);
        } else {
            let p0 = partitions[0];
            let slice0 = BlockSlice::new(shared_dev.clone(), p0.start_lba, p0.block_count)
                .map_err(map_storage_error)?;
            // Force read-only on partition 0 when a second partition exists for /data.
            let vol0 = FatVolume::new_with_park_and_mode(slice0, park, true)
                .map_err(map_fat_err_to_errno)?;
            vol0.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol0 = Arc::new(vol0);
            table.mount("/", vol0.clone(), Some(vol0), storage_epoch);

            let p1 = partitions[1];
            let volume = BlockSlice::new(shared_dev, p1.start_lba, p1.block_count)
                .map_err(map_storage_error)
                .and_then(|slice| FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                    .map_err(map_fat_err_to_errno));
            data = match volume {
                Ok(volume) => {
                    volume.configure_clean_cache(clean_cache_retire, use_local_file_pages);
                    if !device_read_only && use_local_file_pages {
                        volume.prewarm_file_pages();
                    }
                    let volume = Arc::new(volume);
                    table.mount("/data", volume.clone(), Some(volume), storage_epoch);
                    DataMountStatus::Mounted
                }
                Err(errno) => DataMountStatus::Unavailable(errno),
            };
        }
        table.data_mount = data;
        Ok(data)
    }
}

pub fn map_fat_err_to_errno(err: FatError) -> i32 {
    match err {
        fatfs::Error::Io(e) => map_storage_error(e),
        fatfs::Error::NotFound => crate::ENOENT,
        fatfs::Error::AlreadyExists => 17,       // EEXIST
        fatfs::Error::DirectoryIsNotEmpty => 39, // ENOTEMPTY
        fatfs::Error::NotEnoughSpace => 28,      // ENOSPC
        fatfs::Error::InvalidFileNameLength => 36, // ENAMETOOLONG
        fatfs::Error::InvalidInput | fatfs::Error::UnsupportedFileNameCharacter => 22, // EINVAL
        fatfs::Error::UnexpectedEof | fatfs::Error::WriteZero | fatfs::Error::CorruptedFileSystem => EIO,
        _ => 22,
    }
}

pub fn cache_key_for_mount(mount_id: u64, case_policy: CasePolicy, rel_path: &str) -> CacheKey {
    let normalized = rel_path.trim_matches('/');
    let key_str = match case_policy {
        CasePolicy::Exact => String::from(normalized),
        CasePolicy::AsciiInsensitive => normalized.to_ascii_lowercase(),
        // Two spellings that differ only by non-ASCII case name one file, so
        // they must share one cache key or an invalidation through one
        // spelling would leave the other's cached answer stale.
        CasePolicy::UnicodePreservingInsensitive => normalized.to_lowercase(),
    };
    (mount_id, key_str)
}

/// Keys strictly below `key` in a path-keyed cache.
///
/// Keys order by `(mount_id, path)`, so every descendant `p/...` lies in the
/// contiguous range `[p/, p0)` (`'0'` is the byte after `'/'`), and the mount
/// root (empty path) owns every other key of its mount. This is an
/// `O(log n + matches)` range walk where a `retain` over the whole map cost
/// `O(n)` on every rename and rmdir.
pub fn descendant_keys<V>(map: &BTreeMap<CacheKey, V>, key: &CacheKey) -> Vec<CacheKey> {
    if key.1.is_empty() {
        return map
            .range((key.0, String::new())..)
            .take_while(|(k, _)| k.0 == key.0)
            .filter(|(k, _)| !k.1.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
    }
    let low = (key.0, format!("{}/", key.1));
    let high = (key.0, format!("{}0", key.1));
    map.range(low..high).map(|(k, _)| k.clone()).collect()
}

pub fn parent_rel_path(rel_path: &str) -> Option<&str> {
    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind('/') {
        Some(idx) => Some(&trimmed[..idx]),
        None => Some(""),
    }
}

pub fn read_volume_file_to_vec(
    volume: &dyn FsVolume,
    rel_path: &str,
    expected_len: usize,
) -> Result<Vec<u8>, i32> {
    let mut out = vec![0_u8; expected_len];
    let mut done = 0usize;
    while done < expected_len {
        let read = volume
            .read_at(rel_path, done as u64, &mut out[done..])
            .map_err(crate::map_fs_error)?;
        if read == 0 {
            return Err(EIO);
        }
        done += read;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{
        DvmBlockInfoWire, BLOCK_BROKER_INFO_FLAG_READ_ONLY,
    };
    use storage_core::fs::{FsError, FsOpenOptions, FsTimestamp};
    use storage_core::MemBlockDevice;
    use storage_fat::FatDisk;

    fn format_fat_mem_disk(block_count: u64) -> MemBlockDevice {
        let dev = MemBlockDevice::new_zeroed(512, block_count);
        let mut disk = FatDisk::new(dev).expect("fat disk");
        fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format fat");
        disk.into_inner()
    }

    fn build_mbr_two_partition_disk(p0_blocks: u64, p1_blocks: u64) -> MemBlockDevice {
        let p0_start = 2048_u64;
        let p1_start = p0_start + p0_blocks;
        let total = p1_start + p1_blocks + 64;
        let mut disk = MemBlockDevice::new_zeroed(512, total);

        // Format partition 0 and partition 1 as FAT and copy them into the MBR disk.
        let p0_img = format_fat_mem_disk(p0_blocks);
        let p1_img = format_fat_mem_disk(p1_blocks);
        {
            let bytes = disk.as_bytes_mut();
            let p0_off = (p0_start as usize) * 512;
            bytes[p0_off..p0_off + p0_img.as_bytes().len()].copy_from_slice(p0_img.as_bytes());
            let p1_off = (p1_start as usize) * 512;
            bytes[p1_off..p1_off + p1_img.as_bytes().len()].copy_from_slice(p1_img.as_bytes());

            // Write MBR partition table entries (type 0x0c = FAT32 LBA)
            let write_mbr_entry = |buf: &mut [u8], idx: usize, start: u32, count: u32| {
                let off = 446 + idx * 16;
                buf[off + 4] = 0x0c;
                buf[off + 8..off + 12].copy_from_slice(&start.to_le_bytes());
                buf[off + 12..off + 16].copy_from_slice(&count.to_le_bytes());
            };
            write_mbr_entry(bytes, 0, p0_start as u32, p0_blocks as u32);
            write_mbr_entry(bytes, 1, p1_start as u32, p1_blocks as u32);
            bytes[510] = 0x55;
            bytes[511] = 0xaa;
        }
        disk
    }

    #[test]
    fn block_geometry_allows_rw_zero_or_ro_flag_and_rejects_unknown() {
        let info_rw = DvmBlockInfoWire {
            generation: 3,
            capacity_sectors: 4096,
            logical_block_size: 512,
            physical_block_size: 512,
            flags: 0,
            ..DvmBlockInfoWire::default()
        };
        assert_eq!(
            crate::admit_dvm_block_geometry_with_allowed_flags(
                info_rw,
                3,
                4096,
                64 * 1024,
                BLOCK_BROKER_INFO_FLAG_READ_ONLY
            ),
            Ok((512, 4096))
        );
        let info_ro = DvmBlockInfoWire {
            flags: BLOCK_BROKER_INFO_FLAG_READ_ONLY,
            ..info_rw
        };
        assert_eq!(
            crate::admit_dvm_block_geometry_with_allowed_flags(
                info_ro,
                3,
                4096,
                64 * 1024,
                BLOCK_BROKER_INFO_FLAG_READ_ONLY
            ),
            Ok((512, 4096))
        );
        let info_bad = DvmBlockInfoWire { flags: 3, ..info_rw };
        assert!(crate::admit_dvm_block_geometry_with_allowed_flags(
            info_bad,
            3,
            4096,
            64 * 1024,
            BLOCK_BROKER_INFO_FLAG_READ_ONLY
        )
        .is_err());
    }

    #[test]
    fn mount_table_longest_prefix_and_submount_listing() {
        let d1 = SharedBlockDevice::new(format_fat_mem_disk(4096), FnPark::SPIN);
        let d2 = SharedBlockDevice::new(format_fat_mem_disk(4096), FnPark::SPIN);
        let v1 = Arc::new(FatVolume::new_with_park_and_mode(d1, FnPark::SPIN, true).unwrap());
        let v2 = Arc::new(FatVolume::new_with_park_and_mode(d2, FnPark::SPIN, false).unwrap());

        let mut table = MountTable::new();
        let id1 = table.mount("/", v1.clone(), Some(v1), 1);
        let id2 = table.mount("/data", v2.clone(), Some(v2), 1);

        let (m, rel) = table.resolve("/bin/ls").unwrap();
        assert_eq!(m.id, id1);
        assert_eq!(rel, "bin/ls");

        let (m, rel) = table.resolve("/data").unwrap();
        assert_eq!(m.id, id2);
        assert_eq!(rel, "");

        let (m, rel) = table.resolve("/data/sub/file.txt").unwrap();
        assert_eq!(m.id, id2);
        assert_eq!(rel, "sub/file.txt");

        // `/database` must NOT match `/data`
        let (m, rel) = table.resolve("/database/x").unwrap();
        assert_eq!(m.id, id1);
        assert_eq!(rel, "database/x");

        assert_eq!(table.submount_names_at("/"), alloc::vec!["data"]);
        assert!(table.submount_names_at("/data").is_empty());
    }

    #[test]
    fn bad_secondary_fat_is_reported_without_losing_root_or_publishing_data() {
        let mut disk = build_mbr_two_partition_disk(4096, 4096);
        let data_boot_sector = (2048 + 4096) * 512;
        disk.as_bytes_mut()[data_boot_sector..data_boot_sector + 512].fill(0);
        let mut table = MountTable::new();
        let status = table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
        let DataMountStatus::Unavailable(errno) = status else { panic!("unexpected outcome: {status:?}"); };
        assert!(table.has_root());
        assert!(!table.submount_names_at("/").contains(&"data"));
        assert_eq!(table.data_mount_error("/data"), Some(errno));
        assert_eq!(table.data_mount_error("/data/home"), Some(errno));
        assert_eq!(table.data_mount_error("/database"), None);
    }

    #[test]
    fn failed_dirty_recovery_quarantines_data_without_root_fallback() {
        let disk = build_mbr_two_partition_disk(4096, 4096);
        let mut table = MountTable::new();
        table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
        let (mounted, _) = table.resolve("/data").unwrap();
        let id = mounted.id;
        table.quarantine_data(116);
        assert_eq!(table.data_status(), DataMountStatus::Unavailable(116));
        assert!(table.by_id(id).is_none());
        assert!(table.resolve("/data/home").is_none());
        assert!(table.resolve("/database").is_some());
        assert!(table.has_root());
        assert!(!table.submount_names_at("/").contains(&"data"));
    }

    #[test]
    fn removing_volume_mounts_keeps_memory_filesystems_and_forgets_data() {
        let disk = build_mbr_two_partition_disk(4096, 4096);
        let mut table = MountTable::new();
        table.mount_tmpfs_defaults(zero_clock, None).unwrap();
        let memory_mounts = table.mount_infos().len();
        table
            .mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9)
            .unwrap();
        assert!(table.has_root());
        assert_eq!(table.data_status(), DataMountStatus::Mounted);
        let removed = table.remove_volume_backed();
        assert_eq!(removed.len(), 2, "root and /data");
        assert!(!table.has_root());
        assert_eq!(table.data_status(), DataMountStatus::NotConfigured);
        assert_eq!(table.mount_infos().len(), memory_mounts, "tmpfs mounts survive a provider replacement");
        assert!(table.remove_volume_backed().is_empty(), "idempotent");
    }

    #[test]
    fn multi_partition_disk_mounts_root_ro_and_data_rw() {
        let disk = build_mbr_two_partition_disk(4096, 4096);
        let shared = SharedBlockDevice::new(disk, FnPark::SPIN);
        let mut table = MountTable::new();
        table.mount_fat_disk_into(shared, false, 9).unwrap();

        let (root_m, _) = table.resolve("/").unwrap();
        assert!(root_m.volume.is_immutable());
        assert!(root_m.volume.capabilities().read_only);

        let (data_m, _) = table.resolve("/data").unwrap();
        assert!(!data_m.volume.is_immutable());
        assert!(!data_m.volume.capabilities().read_only);

        // Mutations on `/` fail with ReadOnly; mutations on `/data` succeed.
        assert_eq!(
            root_m.volume.mkdir("nope"),
            Err(FsError::ReadOnly)
        );
        data_m.volume.mkdir("logs").unwrap();
        let meta = data_m
            .volume
            .open_prepare(
                "logs/app.txt",
                FsOpenOptions {
                    create: true,
                    create_new: true,
                    truncate: false,
                    write: true,
                    append: false,
                },
            )
            .unwrap();
        assert_eq!(meta.len, 0);
        let (written, new_len) = data_m.volume.write_at("logs/app.txt", 0, b"hello world").unwrap();
        assert_eq!(written, 11);
        assert_eq!(new_len, 11);
        let truncated = data_m.volume.truncate("logs/app.txt", 5).unwrap();
        assert_eq!(truncated, 5);
        let mut buf = [0_u8; 8];
        let n = data_m.volume.read_at("logs/app.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");

        // Rename + RENAME_NOREPLACE + unlink + rmdir + statfs + set_times + symlink
        data_m
            .volume
            .rename("logs/app.txt", "logs/renamed.txt", true, false)
            .unwrap();
        assert_eq!(
            data_m
                .volume
                .rename("logs/renamed.txt", "logs/renamed.txt", false, true),
            Err(FsError::AlreadyExists)
        );
        let st = data_m.volume.statfs().unwrap();
        assert!(st.total_blocks > 0);
        assert!(st.block_size >= 512);
        assert_eq!(
            data_m.volume.symlink("target", "logs/sym"),
            Err(FsError::Unsupported)
        );
        data_m
            .volume
            .set_times(
                "logs/renamed.txt",
                Some(FsTimestamp { secs: 1_700_000_000, nanos: 0 }),
                Some(FsTimestamp { secs: 1_700_000_000, nanos: 0 }),
                None,
            )
            .unwrap();
        data_m.volume.unlink("logs/renamed.txt").unwrap();
        data_m.volume.rmdir("logs").unwrap();
        data_m.volume.flush().unwrap();
    }

    #[test]
    fn cache_key_respects_case_policy_and_parent_rel_path() {
        assert_eq!(
            cache_key_for_mount(2, CasePolicy::AsciiInsensitive, "Logs/APP.txt"),
            (2, String::from("logs/app.txt"))
        );
        assert_eq!(
            cache_key_for_mount(3, CasePolicy::Exact, "Logs/APP.txt"),
            (3, String::from("Logs/APP.txt"))
        );
        assert_eq!(parent_rel_path("foo.txt"), Some(""));
        assert_eq!(parent_rel_path("a/b/c"), Some("a/b"));
        assert_eq!(parent_rel_path(""), None);
    }

    #[test]
    fn unicode_insensitive_keys_fold_non_ascii_case() {
        assert_eq!(
            cache_key_for_mount(2, CasePolicy::UnicodePreservingInsensitive, "Dir/\u{c9}t\u{e9}.TXT"),
            cache_key_for_mount(2, CasePolicy::UnicodePreservingInsensitive, "dir/\u{e9}t\u{c9}.txt"),
        );
        assert_ne!(
            cache_key_for_mount(2, CasePolicy::AsciiInsensitive, "\u{c9}"),
            cache_key_for_mount(2, CasePolicy::AsciiInsensitive, "\u{e9}"),
        );
    }

    #[test]
    fn descendant_keys_cover_exactly_the_strict_subtree() {
        let mut map: BTreeMap<CacheKey, u8> = BTreeMap::new();
        for (mount, path) in [
            (1, ""), (1, "a"), (1, "a-b"), (1, "a/b"), (1, "a/b/c"), (1, "a0"), (1, "a.txt"),
            (1, "b"), (2, ""), (2, "a"), (2, "a/x"), (0, "a/z"),
        ] {
            map.insert((mount, String::from(path)), 0);
        }
        let below = |m: u64, p: &str| -> Vec<(u64, String)> {
            descendant_keys(&map, &(m, String::from(p)))
        };
        let k = |m: u64, p: &str| (m, String::from(p));
        assert_eq!(below(1, "a"), [k(1, "a/b"), k(1, "a/b/c")]);
        assert_eq!(below(1, "a/b"), [k(1, "a/b/c")]);
        assert!(below(1, "a/b/c").is_empty());
        assert!(below(1, "missing").is_empty());
        // The root owns every other key of its mount and nothing of another.
        assert_eq!(
            below(1, ""),
            [k(1, "a"), k(1, "a-b"), k(1, "a.txt"), k(1, "a/b"), k(1, "a/b/c"), k(1, "a0"), k(1, "b")]
        );
        assert_eq!(below(2, ""), [k(2, "a"), k(2, "a/x")]);
        assert_eq!(below(u64::MAX, ""), []);
    }

    fn zero_clock() -> FsTimestamp {
        FsTimestamp::default()
    }

    fn tmpfs_table() -> MountTable {
        let mut table = MountTable::new();
        table.mount_tmpfs_defaults(zero_clock, None).unwrap();
        table
    }

    #[test]
    fn boot_tmpfs_mounts_exist_without_a_disk() {
        let table = tmpfs_table();
        assert!(!table.has_root());
        let points: Vec<&str> = table.mount_infos().iter().map(|i| i.mount_point).collect();
        assert_eq!(points, ["/dev/shm", "/run", "/tmp"]);
        assert!(table.mount_infos().iter().all(|i| i.fs_type == "tmpfs" && !i.read_only));
        // Idempotent: a second call mounts nothing new and keeps contents.
        let (entry, _) = table.resolve("/tmp/x").unwrap();
        entry.volume.mkdir("keep").unwrap();
        let mut again = table;
        again.mount_tmpfs_defaults(zero_clock, None).unwrap();
        let (entry, rel) = again.resolve("/tmp/keep").unwrap();
        assert_eq!(rel, "keep");
        assert!(entry.volume.metadata(rel).is_ok());
    }

    #[test]
    fn tmpfs_roots_have_required_modes_and_run_user_is_precreated() {
        let table = tmpfs_table();
        for point in ["/tmp", "/dev/shm"] {
            let (entry, rel) = table.resolve(point).unwrap();
            let meta = entry.volume.metadata(rel).unwrap();
            assert_eq!((meta.mode, meta.uid), (0o1777, 0), "{point}");
        }
        let (run, rel) = table.resolve("/run").unwrap();
        assert_eq!(run.volume.metadata(rel).unwrap().mode, 0o755);
        let runtime_dir = RuntimeDir(DESKTOP_SESSION_UID).to_string();
        let (entry, rel) = table.resolve(&runtime_dir).unwrap();
        let meta = entry.volume.metadata(rel).unwrap();
        assert_eq!(
            (meta.mode, meta.uid, meta.gid),
            (0o700, DESKTOP_SESSION_UID, DESKTOP_SESSION_GID)
        );
        let user = entry.volume.metadata("user").unwrap();
        assert_eq!((user.mode, user.uid), (0o755, 0));
        // /dev/shm is a submount of /dev; /tmp and /run are listed at the root.
        assert_eq!(table.submount_names_at("/dev"), ["shm"]);
        let mut root = table.submount_names_at("/");
        root.sort();
        assert_eq!(root, ["run", "tmp"]);
    }

    #[test]
    fn tmpfs_quotas_are_per_mount_and_match_the_named_constants() {
        let table = tmpfs_table();
        let blocks = |path: &str| {
            let (entry, _) = table.resolve(path).unwrap();
            entry.volume.statfs().unwrap().total_blocks * 4096
        };
        assert_eq!(blocks("/tmp"), crate::tmpfs::TMP_QUOTA_BYTES);
        assert_eq!(blocks("/dev/shm"), crate::tmpfs::DEV_SHM_QUOTA_BYTES);
        assert_eq!(blocks("/run"), crate::tmpfs::RUN_QUOTA_BYTES);
        // Filling /run does not touch /tmp.
        let (run, _) = table.resolve("/run/f").unwrap();
        run.volume
            .open_prepare("f", FsOpenOptions { create: true, write: true, ..FsOpenOptions::default() })
            .unwrap();
        run.volume.fallocate("f", 0, crate::tmpfs::RUN_QUOTA_BYTES, false).unwrap();
        assert_eq!(run.volume.fallocate("f", crate::tmpfs::RUN_QUOTA_BYTES, 1, false), Err(FsError::NoSpace));
        let (tmp, _) = table.resolve("/tmp/g").unwrap();
        assert_eq!(tmp.volume.statfs().unwrap().free_blocks * 4096, crate::tmpfs::TMP_QUOTA_BYTES);
    }

    #[test]
    fn tmpfs_mounts_are_distinct_volumes_with_exdev_boundaries() {
        let table = tmpfs_table();
        let (tmp, _) = table.resolve("/tmp/a").unwrap();
        let (shm, _) = table.resolve("/dev/shm/a").unwrap();
        assert_ne!(tmp.id, shm.id);
        // A path below /dev/shm belongs to the shm mount, not to any /dev tree.
        assert_eq!(table.resolve("/dev/shm/x/y").unwrap().1, "x/y");
        assert_eq!(table.resolve("/dev/null").map(|(e, _)| e.id), None);
    }

    #[test]
    fn volatile_mount_path_requires_component_boundary() {
        for path in ["/tmp", "/tmp/a", "/run/user/1000", "/dev/shm/a"] {
            assert!(is_volatile_mount_path(path));
        }
        for path in ["/", "/tmpfile", "/runtime", "/dev/shmem"] {
            assert!(!is_volatile_mount_path(path));
        }
    }

    #[test]
    fn mount_infos_reports_fat_and_tmpfs_flags() {
        let dev = format_fat_mem_disk(2048);
        let mut table = tmpfs_table();
        table
            .mount_fat_disk_into(SharedBlockDevice::new(dev, FnPark::SPIN), true, 7)
            .unwrap();
        assert!(table.has_root());
        let infos = table.mount_infos();
        assert_eq!(infos[0].mount_point, "/");
        assert_eq!((infos[0].fs_type, infos[0].read_only), ("vfat", true));
        assert_eq!(infos.len(), 4);
        // Mount ids stay stable: tmpfs first, the disk after.
        assert_eq!(table.resolve("/").unwrap().0.id, 4);
        assert!(table.resolve("/tmp/x").unwrap().0.id < 4);
    }
}
