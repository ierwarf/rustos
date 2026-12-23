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
use storage_core::fs::{dos_attrs, FsOpenOptions};
use storage_core::{
    detect_partitions, fat_volume_id_from_boot_sector, BlockDevice, BlockSlice, BlockWrite, IoResult,
    PartitionInfo, WriteBatchError,
};
use storage_fat::{FatError, FatVolume, FnPark, MappedReadOutcome, ParkMutex};

use crate::drive_letters::{
    drive_mount_point, is_drive_c_path, LetterBook, VolumeKey, DRIVES_ROOT, DRIVE_C_MOUNT,
    DRIVE_C_RAM_MAX_INODES, DRIVE_C_RAM_QUOTA_BYTES, LETTER_BOOK_DIR, LETTER_BOOK_MAX_BYTES,
    LETTER_BOOK_PATH, LETTER_BOOK_TEMP_PATH,
};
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
pub const TMPFS_MOUNTS: [TmpfsMountSpec; 4] = [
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
    // Carries the drive letters as mount points (`crate::drive_letters`); it
    // holds no files of its own, so the quota only has to fit the mount-point
    // directories a tmpfs root needs.
    TmpfsMountSpec {
        mount_point: DRIVES_ROOT,
        quota_bytes: 64 * 1024,
        max_inodes: 32,
        root_mode: 0o755,
    },
];

/// Whether a checkpointed path belongs to a filesystem lost on restart.
/// `DRIVES_ROOT` (`/partitions`) is only a volatile carrier directory itself;
/// mounted partitions beneath it (`/partitions/C`, `/partitions/D`, ...) are
/// persistent volumes unless backed by a RAM drive.
pub fn is_volatile_mount_path(path: &str) -> bool {
    TMPFS_MOUNTS.iter().any(|spec| {
        if spec.mount_point == DRIVES_ROOT {
            path == spec.mount_point
        } else {
            path == spec.mount_point
                || path.strip_prefix(spec.mount_point).is_some_and(|rest| rest.starts_with('/'))
        }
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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OpenNodeState {
    pub refs: u64,
    pub writable_refs: u64,
    pub live_len: u64,
    pub pending_unlink: bool,
    /// Unique `storage_fat::ORPHAN_DIR_NAME/<name>` path while this open node
    /// is parked for deferred last-close unlink on a `!supports_unlink_while_open`
    /// volume. Paired with the node's `(mount_id, _)` cache key.
    pub orphan_rel: Option<String>,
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
    fn independent_reader(&self) -> Option<Box<dyn BlockDevice>> {
        self.inner.lock().independent_reader()
    }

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

    fn max_write_batch_bytes(&self) -> usize {
        self.inner.lock().max_write_batch_bytes()
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush()
    }
}

pub trait ReadMapSupport: Send + Sync {
    fn plan_read(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError>;
    fn read_map_is_current(&self, map: &FileReadMap) -> bool;
    fn try_read_map_is_current(&self, map: &FileReadMap) -> Option<bool>;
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
    /// Single-lookup open/create returning creation state and parent node id
    /// when the backing volume supports it (FAT).
    fn open_prepare_detailed(
        &self,
        _path: &str,
        _opts: storage_core::fs::FsOpenOptions,
    ) -> Option<Result<storage_fat::FatOpenOutcome, storage_core::fs::FsError>> {
        None
    }
    /// Single-lookup metadata + parent node id when the backing volume
    /// supports it (FAT).
    fn metadata_and_parent(
        &self,
        _path: &str,
    ) -> Option<Result<(storage_core::fs::FsMetadata, u64), storage_core::fs::FsError>> {
        None
    }
    /// Single-lookup rename returning whether the source entry was a directory
    /// when the backing volume supports it (FAT).
    fn rename_detailed(
        &self,
        _src: &str,
        _dst: &str,
        _replace_existing: bool,
        _no_replace: bool,
    ) -> Option<Result<bool, storage_core::fs::FsError>> {
        None
    }
}

impl<D: BlockDevice + Send + 'static> ReadMapSupport for FatVolume<D> {
    fn plan_read(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError> {
        FatVolume::plan_read(self, path, max_map_bytes)
    }

    fn read_map_is_current(&self, map: &FileReadMap) -> bool {
        FatVolume::read_map_is_current(self, map)
    }

    fn try_read_map_is_current(&self, map: &FileReadMap) -> Option<bool> {
        FatVolume::try_read_map_is_current(self, map)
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

    fn open_prepare_detailed(
        &self,
        path: &str,
        opts: storage_core::fs::FsOpenOptions,
    ) -> Option<Result<storage_fat::FatOpenOutcome, storage_core::fs::FsError>> {
        Some(FatVolume::open_prepare_detailed(self, path, opts))
    }

    fn metadata_and_parent(
        &self,
        path: &str,
    ) -> Option<Result<(storage_core::fs::FsMetadata, u64), storage_core::fs::FsError>> {
        Some(FatVolume::metadata_and_parent(self, path))
    }

    fn rename_detailed(
        &self,
        src: &str,
        dst: &str,
        replace_existing: bool,
        no_replace: bool,
    ) -> Option<Result<bool, storage_core::fs::FsError>> {
        Some(FatVolume::rename_detailed(
            self,
            src,
            dst,
            replace_existing,
            no_replace,
        ))
    }
}

pub struct MountEntry {
    pub id: u64,
    pub mount_point: String,
    pub volume: Arc<dyn FsVolume>,
    pub read_map_source: Option<Arc<dyn ReadMapSupport>>,
    pub storage_epoch: u64,
    /// Whether Ring 0 may hold dirty pages of this volume. Only boot-disk
    /// volumes: their dirty-page recovery runs when `C:` is admitted, before
    /// any disk behind the OS disk is mounted, so a recovered page of another
    /// disk would have no target and quarantine `C:`. Other disks still use
    /// the clean (read) cache.
    pub dirty_cache: bool,
}

impl MountEntry {
    /// Namespace-only check: a detached reader must still name the same
    /// mounted device, but must not acquire its device lock while checking.
    pub fn has_detached_read_source(&self, id: u64, source: &Arc<dyn ReadMapSupport>) -> bool {
        self.id == id && self.read_map_source.as_ref().is_some_and(|live| Arc::ptr_eq(live, source))
    }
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
    /// Letters whose partition was present but did not mount, with the errno.
    drive_failures: Vec<(char, i32)>,
    /// Which partition owns which letter after `C:`; persisted on `C:`.
    letters: LetterBook,
    /// Whether the book on `C:` was read (or found absent), so that writing it
    /// back cannot clobber a book that exists but could not be read.
    letters_storable: bool,
    letter_notice: Option<(i32, usize)>,
}

impl MountTable {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
            data_mount: DataMountStatus::NotConfigured,
            drive_failures: Vec::new(),
            letters: LetterBook::new(),
            letters_storable: false,
            letter_notice: None,
        }
    }

    /// Preserve the optional mount's failure without denying access to `/`.
    pub fn data_mount_error(&self, path: &str) -> Option<i32> {
        // `C:` is the data volume when there is one: its failure is `C:`'s
        // failure, never a reason to answer from some other volume.
        if is_drive_c_path(path) {
            if let DataMountStatus::Unavailable(errno) = self.data_mount {
                return Some(errno);
            }
        }
        None
    }

    /// Remove a writable `C:` mount whose recovery could not be completed.
    /// Store its error so neither mount selection nor readiness can fall back
    /// to the carrier or boot volume for this path.
    pub fn quarantine_data(&mut self, errno: i32) {
        self.entries.retain(|entry| entry.mount_point != DRIVE_C_MOUNT);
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
        crate::drive_letters::forget_lettered_drives();
        let removed = self
            .entries
            .iter()
            .filter(|entry| entry.storage_epoch != 0)
            .map(|entry| entry.id)
            .collect();
        self.entries.retain(|entry| entry.storage_epoch == 0);
        self.data_mount = DataMountStatus::NotConfigured;
        self.drive_failures.clear();
        self.letters = LetterBook::new();
        self.letters_storable = false;
        self.letter_notice = None;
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
            dirty_cache: true,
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

    /// Partitions that were present but did not mount, as `(letter, errno)`.
    pub fn drive_failures(&self) -> &[(char, i32)] {
        &self.drive_failures
    }

    /// Whether `C:` still has nothing behind it: no data volume mounted, none
    /// that failed (that failure is `C:`'s answer), and no RAM drive yet.
    pub fn drive_c_needs_ram(&self) -> bool {
        self.data_mount == DataMountStatus::NotConfigured
            && !self.entries.iter().any(|entry| entry.mount_point == DRIVE_C_MOUNT)
    }

    /// Mounts the RAM drive that stands in for `C:` when the boot disk has no
    /// writable data volume. Idempotent.
    pub fn mount_drive_c_ram(
        &mut self,
        clock: fn() -> FsTimestamp,
        shared_frames: Option<SharedFramesFactory>,
    ) {
        if !self.drive_c_needs_ram() {
            return;
        }
        let mut fs = TmpFs::new(TmpFsConfig {
            quota_bytes: DRIVE_C_RAM_QUOTA_BYTES,
            max_inodes: DRIVE_C_RAM_MAX_INODES,
            // The drive root is where every Windows user creates `users\\`,
            // `ProgramData\\` and the rest, so it is world-writable like `/tmp`.
            root_mode: 0o1777,
            root_uid: 0,
            root_gid: 0,
            clock,
        });
        if let Some(factory) = shared_frames {
            fs = fs.with_shared_frames(factory);
        }
        self.mount(DRIVE_C_MOUNT, Arc::new(fs), None, 0);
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

    /// Mounts every volume of a disk behind the OS disk, each at the letter its
    /// partition owns in the letter book (the whole disk when it has no
    /// partition table). A volume that does not mount keeps its letter
    /// unassigned and reported (`drive_failures`); an unreadable partition
    /// table is the disk's error and assigns nothing.
    pub fn mount_extra_disk<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) -> Result<(), i32> {
        self.mount_extra_disk_with_barrier(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            None,
        )
    }

    pub fn mount_extra_disk_with_barrier<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
    ) -> Result<(), i32> {
        self.mount_extra_disk_with_decoupled_io(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            barrier,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mount_extra_disk_with_decoupled_io<D: BlockDevice + Send + 'static>(
        &mut self,
        mut shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
        write_batch: Option<(storage_fat::WriteBatchFn, usize)>,
    ) -> Result<(), i32> {
        let total_blocks = shared_dev.block_count();
        let partitions = detect_partitions(&mut shared_dev).map_err(map_storage_error)?;
        if partitions.is_empty() {
            self.mount_lettered(
                shared_dev,
                PartitionInfo::unidentified(0, total_blocks),
                device_read_only,
                storage_epoch,
                clean_cache_retire,
                use_local_file_pages,
                false,
                barrier,
                write_batch,
            );
            return Ok(());
        }
        for part in partitions {
            if !self.mount_lettered(
                shared_dev.clone(),
                part,
                device_read_only,
                storage_epoch,
                clean_cache_retire,
                use_local_file_pages,
                false,
                barrier.clone(),
                write_batch.clone(),
            ) {
                break;
            }
        }
        Ok(())
    }

    /// What `part` is known by across boots: its GPT GUID, else the serial of
    /// the FAT volume it holds.
    fn volume_key<D: BlockDevice>(
        dev: &SharedBlockDevice<D>,
        part: &PartitionInfo,
    ) -> Option<VolumeKey> {
        if let Some(guid) = part.guid.filter(|guid| *guid != [0; 16]) {
            return Some(VolumeKey::Gpt(guid));
        }
        let mut slice = BlockSlice::new(dev.clone(), part.start_lba, part.block_count).ok()?;
        let mut sector = vec![0_u8; slice.logical_block_size()];
        slice.read_blocks(0, &mut sector).ok()?;
        fat_volume_id_from_boot_sector(&sector).map(VolumeKey::Serial)
    }

    /// Mounts one FAT volume at the letter its partition owns. `false` once
    /// every letter up to `Y:` is taken.
    #[allow(clippy::too_many_arguments)]
    fn mount_lettered<D: BlockDevice + Send + 'static>(
        &mut self,
        dev: SharedBlockDevice<D>,
        part: PartitionInfo,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        dirty_cache: bool,
        barrier: Option<storage_fat::BarrierFn>,
        write_batch: Option<(storage_fat::WriteBatchFn, usize)>,
    ) -> bool {
        let key = Self::volume_key(&dev, &part);
        let Some(letter) = self.letters.letter_for(key) else {
            return false;
        };
        let park = dev.park();
        let block_size = dev.logical_block_size();
        let sliced_wb =
            slice_write_batch(write_batch.as_ref(), block_size, part.start_lba, part.block_count);
        let mounted = BlockSlice::new(dev, part.start_lba, part.block_count)
            .map_err(map_storage_error)
            .and_then(|slice| {
                FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                    .map(|vol| vol.with_barrier(barrier).with_write_batch(sliced_wb))
                    .map_err(map_fat_err_to_errno)
            });
        match mounted {
            Ok(volume) => {
                volume.configure_clean_cache(clean_cache_retire, use_local_file_pages);
                let volume = Arc::new(volume);
                let id = self.mount(&drive_mount_point(letter), volume.clone(), Some(volume), storage_epoch);
                if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
                    entry.dirty_cache = dirty_cache;
                }
                crate::drive_letters::note_lettered_drive(letter, true);
            }
            Err(errno) => self.drive_failures.push((letter, errno)),
        }
        true
    }

    /// Reads the letter book from `C:`. An absent book is an empty one; a book
    /// that exists but cannot be read leaves persistence off for this boot so
    /// the stored assignments are not overwritten. The error is the reason
    /// (`errno`, or `0` for a book that parsed with dropped lines).
    fn load_letter_book(&mut self) -> Option<(i32, usize)> {
        self.letters = LetterBook::new();
        self.letters_storable = false;
        let Some(volume) = self.entries.iter().find(|e| e.mount_point == DRIVE_C_MOUNT).map(|e| e.volume.clone())
        else {
            return None;
        };
        let meta = match volume.metadata(LETTER_BOOK_PATH) {
            Ok(meta) => meta,
            Err(FsError::NotFound) | Err(FsError::NotADirectory) => {
                self.letters_storable = true;
                return None;
            }
            Err(err) => return Some((crate::map_fs_error(err), 0)),
        };
        let Ok(len) = usize::try_from(meta.len) else {
            return Some((crate::EIO, 0));
        };
        if len > LETTER_BOOK_MAX_BYTES {
            return Some((crate::EIO, 0));
        }
        let mut bytes = vec![0_u8; len];
        let mut read = 0;
        while read < len {
            match volume.read_at(LETTER_BOOK_PATH, read as u64, &mut bytes[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(err) => return Some((crate::map_fs_error(err), 0)),
            }
        }
        bytes.truncate(read);
        let Ok(text) = core::str::from_utf8(&bytes) else {
            // Our own writer never emits it: not a book, so not ours to replace
            // silently. Persistence stays off.
            return Some((crate::EIO, 0));
        };
        let (book, rejected) = LetterBook::parse(text);
        self.letters = book;
        self.letters_storable = true;
        (rejected > 0).then_some((0, rejected))
    }

    /// Writes the letter book back to `C:` when it gained entries. `Ok(false)`:
    /// nothing to store, or storing is off (no writable `C:`, or the stored
    /// book was unreadable). The previous book stays until the new one is
    /// complete.
    pub fn persist_drive_letters(&mut self) -> Result<bool, i32> {
        if !self.letters.is_dirty() || !self.letters_storable || self.data_mount != DataMountStatus::Mounted {
            return Ok(false);
        }
        let Some(volume) = self.entries.iter().find(|e| e.mount_point == DRIVE_C_MOUNT).map(|e| e.volume.clone())
        else {
            return Ok(false);
        };
        if volume.capabilities().read_only {
            return Ok(false);
        }
        let text = self.letters.render();
        let store = || -> Result<(), FsError> {
            match volume.mkdir(LETTER_BOOK_DIR) {
                Ok(()) => {
                    // Best effort: keep the state directory out of Explorer's way.
                    let _ = volume.set_dos_attrs(LETTER_BOOK_DIR, dos_attrs::HIDDEN | dos_attrs::SYSTEM);
                }
                Err(FsError::AlreadyExists) => {}
                Err(err) => return Err(err),
            }
            volume.open_prepare(
                LETTER_BOOK_TEMP_PATH,
                FsOpenOptions { create: true, truncate: true, write: true, ..Default::default() },
            )?;
            let mut written = 0;
            while written < text.len() {
                let (n, _) = volume.write_at(LETTER_BOOK_TEMP_PATH, written as u64, &text.as_bytes()[written..])?;
                if n == 0 {
                    return Err(FsError::NoSpace);
                }
                written += n;
            }
            volume.flush()?;
            volume.rename(LETTER_BOOK_TEMP_PATH, LETTER_BOOK_PATH, true, false)?;
            volume.flush()
        };
        match store() {
            Ok(()) => {
                self.letters.mark_stored();
                Ok(true)
            }
            Err(err) => {
                let _ = volume.unlink(LETTER_BOOK_TEMP_PATH);
                Err(crate::map_fs_error(err))
            }
        }
    }

    /// The letters recorded for partitions found this boot, as `<letter> <key>`
    /// lines joined by `; ` (boot log evidence of what is persisted).
    pub fn drive_letter_report(&self) -> String {
        self.letters.render().lines().skip(1).collect::<Vec<_>>().join("; ")
    }

    /// What was wrong with the stored letter book at the last boot-disk mount:
    /// `(errno, dropped_lines)`. `errno != 0` means it could not be read and
    /// will not be overwritten; `errno == 0` means it was read but had
    /// `dropped_lines` unusable lines.
    pub fn letter_book_notice(&self) -> Option<(i32, usize)> {
        self.letter_notice
    }

    pub fn mount_fat_disk_with_clean_cache<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) -> Result<DataMountStatus, i32> {
        self.mount_fat_disk_with_barrier(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            None,
        )
    }

    pub fn mount_fat_disk_with_barrier<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
    ) -> Result<DataMountStatus, i32> {
        self.mount_fat_disk_with_decoupled_io(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            barrier,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mount_fat_disk_with_decoupled_io<D: BlockDevice + Send + 'static>(
        &mut self,
        mut shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
        write_batch: Option<(storage_fat::WriteBatchFn, usize)>,
    ) -> Result<DataMountStatus, i32> {
        let park = shared_dev.park();
        let block_size = shared_dev.logical_block_size();
        let total_blocks = shared_dev.block_count();
        let partitions = detect_partitions(&mut shared_dev).map_err(map_storage_error)?;
        let table = self;
        let mut data = DataMountStatus::NotConfigured;
        if partitions.is_empty() {
            let sliced_wb = slice_write_batch(write_batch.as_ref(), block_size, 0, total_blocks);
            let slice =
                BlockSlice::new(shared_dev, 0, total_blocks).map_err(map_storage_error)?;
            let vol = FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                .map(|vol| vol.with_barrier(barrier).with_write_batch(sliced_wb))
                .map_err(map_fat_err_to_errno)?;
            vol.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol = Arc::new(vol);
            table.mount("/", vol.clone(), Some(vol), storage_epoch);
        } else if partitions.len() == 1 {
            let p0 = partitions[0];
            let sliced_wb =
                slice_write_batch(write_batch.as_ref(), block_size, p0.start_lba, p0.block_count);
            let slice = BlockSlice::new(shared_dev, p0.start_lba, p0.block_count)
                .map_err(map_storage_error)?;
            let vol = FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                .map(|vol| vol.with_barrier(barrier).with_write_batch(sliced_wb))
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
            let extra_dev = shared_dev.clone();
            let sliced_wb =
                slice_write_batch(write_batch.as_ref(), block_size, p1.start_lba, p1.block_count);
            let volume = BlockSlice::new(shared_dev, p1.start_lba, p1.block_count)
                .map_err(map_storage_error)
                .and_then(|slice| FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                    .map(|vol| vol.with_barrier(barrier.clone()).with_write_batch(sliced_wb))
                    .map_err(map_fat_err_to_errno));
            data = match volume {
                Ok(volume) => {
                    volume.configure_clean_cache(clean_cache_retire, use_local_file_pages);
                    if !device_read_only && use_local_file_pages {
                        volume.prewarm_file_pages();
                    }
                    let volume = Arc::new(volume);
                    table.mount(DRIVE_C_MOUNT, volume.clone(), Some(volume), storage_epoch);
                    DataMountStatus::Mounted
                }
                Err(errno) => DataMountStatus::Unavailable(errno),
            };
            // `D:` and later: the remaining partitions of this disk, at the
            // letters their identities own. `C:` is the data volume above and
            // never enters the letter book.
            table.letter_notice = if data == DataMountStatus::Mounted {
                table.load_letter_book()
            } else {
                None
            };
            for part in &partitions[2..] {
                if !table.mount_lettered(
                    extra_dev.clone(),
                    *part,
                    device_read_only,
                    storage_epoch,
                    clean_cache_retire,
                    use_local_file_pages,
                    true,
                    barrier.clone(),
                    write_batch.clone(),
                ) {
                    break;
                }
            }
        }
        table.data_mount = data;
        Ok(data)
    }
}

/// Adapts a disk-absolute `WriteBatchFn` to a partition slice by validating
/// every run against `[0, block_count)` and offsetting its LBA by `start_lba`.
fn slice_write_batch(
    base: Option<&(storage_fat::WriteBatchFn, usize)>,
    block_size: usize,
    start_lba: u64,
    block_count: u64,
) -> Option<(storage_fat::WriteBatchFn, usize)> {
    let (wb, max_bytes) = base?;
    if start_lba == 0 {
        return Some((wb.clone(), *max_bytes));
    }
    let wb = wb.clone();
    let wrapped: storage_fat::WriteBatchFn = Arc::new(move |group| {
        storage_core::validate_write_batch(block_size, block_count, group)?;
        let mut translated = [BlockWrite { lba: 0, bytes: &[] }; storage_core::MAX_WRITE_RUNS];
        for (out, run) in translated.iter_mut().zip(group) {
            let lba = start_lba
                .checked_add(run.lba)
                .ok_or(storage_core::StorageError::InvalidInput)?;
            *out = BlockWrite { lba, bytes: run.bytes };
        }
        wb(&translated[..group.len()])
    });
    Some((wrapped, *max_bytes))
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
pub struct Descendants(CacheKey);

impl Descendants {
    /// Build one lower bound for all caches invalidated by a mutation. Stop
    /// at the first non-descendant rather than formatting an upper bound.
    pub fn of(key: &CacheKey) -> Self {
        let prefix = if key.1.is_empty() { String::new() } else { format!("{}/", key.1) };
        Self((key.0, prefix))
    }

    pub fn entries<'a, V>(&'a self, map: &'a BTreeMap<CacheKey, V>)
        -> impl Iterator<Item = (&'a CacheKey, &'a V)>
    {
        use core::ops::Bound::{Included, Unbounded};
        let (mount, prefix) = &self.0;
        map.range::<CacheKey, _>((Included(&self.0), Unbounded))
            .take_while(move |(k, _)| k.0 == *mount && k.1.starts_with(prefix))
            .filter(|(k, _)| !k.1.is_empty())
    }

    pub fn keys<V>(&self, map: &BTreeMap<CacheKey, V>) -> Vec<CacheKey> {
        self.entries(map).map(|(key, _)| key.clone()).collect()
    }
}

pub fn descendant_keys<V>(map: &BTreeMap<CacheKey, V>, key: &CacheKey) -> Vec<CacheKey> {
    if map.is_empty() { return Vec::new() }
    Descendants::of(key).keys(map)
}

/// Fixed-size, zero-allocation over-approximation of every slash-delimited
/// proper ancestor prefix that has at least one negative entry cached below it
/// in `metadata_cache`.
///
/// Regular-file mutations (`open(O_CREAT)`, `unlink`, `rename` of a file) can
/// have no positive cached descendants, so they only need a subtree scan of
/// `metadata_cache` when a negative entry may lie below `key`. False positives
/// only trigger the exact `descendant_keys` scan; false negatives are
/// impossible until [`Self::clear`] accompanies clearing `metadata_cache`.
pub struct NegativeAncestorFilter {
    bits: [u64; 8],
}

impl NegativeAncestorFilter {
    pub const fn new() -> Self {
        Self { bits: [0; 8] }
    }

    pub fn clear(&mut self) {
        self.bits = [0; 8];
    }

    fn hashes(mount_id: u64, prefix: &str) -> (usize, usize) {
        let mut h1 = 0xcbf2_9ce4_8422_2325_u64;
        let mut h2 = 0x517c_c1b7_2722_0a95_u64;
        for b in mount_id.to_le_bytes() {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x1000_0000_01b3);
            h2 = h2.wrapping_add(u64::from(b)).rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        for b in prefix.bytes() {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x1000_0000_01b3);
            h2 = h2.wrapping_add(u64::from(b)).rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        ((h1 as usize) & 511, (h2 as usize) & 511)
    }

    fn set_bit(&mut self, idx: usize) {
        self.bits[idx >> 6] |= 1_u64 << (idx & 63);
    }

    fn test_bit(&self, idx: usize) -> bool {
        (self.bits[idx >> 6] & (1_u64 << (idx & 63))) != 0
    }

    pub fn insert_ancestors(&mut self, key: &CacheKey) {
        let path = key.1.as_str();
        for (pos, byte) in path.bytes().enumerate() {
            if byte == b'/' && pos > 0 {
                let (b1, b2) = Self::hashes(key.0, &path[..pos]);
                self.set_bit(b1);
                self.set_bit(b2);
            }
        }
    }

    pub fn might_contain(&self, key: &CacheKey) -> bool {
        if key.1.is_empty() {
            return self.bits.iter().any(|&w| w != 0);
        }
        let (b1, b2) = Self::hashes(key.0, &key.1);
        self.test_bit(b1) && self.test_bit(b2)
    }
}

impl Default for NegativeAncestorFilter {
    fn default() -> Self {
        Self::new()
    }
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
        build_mbr_disk(&[p0_blocks, p1_blocks])
    }

    /// An MBR disk with one FAT volume per entry of `blocks` (at most four).
    fn build_mbr_disk(blocks: &[u64]) -> MemBlockDevice {
        assert!(blocks.len() <= 4);
        let mut starts = Vec::new();
        let mut next = 2048_u64;
        for count in blocks {
            starts.push(next);
            next += count;
        }
        let mut disk = MemBlockDevice::new_zeroed(512, next + 64);
        let bytes = disk.as_bytes_mut();
        for (idx, (start, count)) in starts.iter().zip(blocks).enumerate() {
            let image = format_fat_mem_disk(*count);
            let off = (*start as usize) * 512;
            bytes[off..off + image.as_bytes().len()].copy_from_slice(image.as_bytes());
            // MBR partition entry (type 0x0c = FAT32 LBA).
            let entry = 446 + idx * 16;
            bytes[entry + 4] = 0x0c;
            bytes[entry + 8..entry + 12].copy_from_slice(&(*start as u32).to_le_bytes());
            bytes[entry + 12..entry + 16].copy_from_slice(&(*count as u32).to_le_bytes());
        }
        bytes[510] = 0x55;
        bytes[511] = 0xaa;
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
            disk_count: 1,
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
        for disk_count in [0, crate::MAX_DISKS + 1] {
            let info_disks = DvmBlockInfoWire { disk_count, ..info_rw };
            assert_eq!(
                crate::admit_dvm_block_geometry_with_allowed_flags(
                    info_disks,
                    3,
                    4096,
                    64 * 1024,
                    BLOCK_BROKER_INFO_FLAG_READ_ONLY
                ),
                Err(crate::EIO),
                "a transport reports between 1 and {} disks",
                crate::MAX_DISKS
            );
        }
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

        let mut table = tmpfs_table();
        let id1 = table.mount("/", v1.clone(), Some(v1), 1);
        let id2 = table.mount("/partitions/C", v2.clone(), Some(v2), 1);

        let (m, rel) = table.resolve("/bin/ls").unwrap();
        assert_eq!(m.id, id1);
        assert_eq!(rel, "bin/ls");

        let (m, rel) = table.resolve("/partitions/C").unwrap();
        assert_eq!(m.id, id2);
        assert_eq!(rel, "");

        let (m, rel) = table.resolve("/partitions/C/sub/file.txt").unwrap();
        assert_eq!(m.id, id2);
        assert_eq!(rel, "sub/file.txt");

        // `/partitions/Cextra` must NOT match `/partitions/C`
        let (m, rel) = table.resolve("/partitions/Cextra/x").unwrap();
        assert_eq!(m.mount_point, "/partitions");
        assert_eq!(rel, "Cextra/x");

        assert_eq!(table.submount_names_at("/partitions"), alloc::vec!["C"]);
        assert!(table.submount_names_at("/partitions/C").is_empty());
    }

    #[test]
    fn detached_reader_requires_exact_live_mount_and_source() {
        let volume = |bytes: &[u8]| {
            let disk = SharedBlockDevice::new(format_fat_mem_disk(4096), FnPark::SPIN);
            let volume = FatVolume::new_with_park_and_mode(disk, FnPark::SPIN, false).unwrap();
            volume.open_prepare("same.dat", FsOpenOptions { create: true, write: true, ..Default::default() }).unwrap();
            volume.write_at("same.dat", 0, bytes).unwrap();
            Arc::new(volume)
        };
        let first = volume(b"old");
        let next = volume(b"new");
        let first_source: Arc<dyn ReadMapSupport> = first.clone();
        let next_source: Arc<dyn ReadMapSupport> = next.clone();
        let read_map = first_source.plan_read("same.dat", 4096).unwrap();
        let mut table = MountTable::new();
        let first_mount = table.mount("/", first, Some(first_source.clone()), 3);
        assert!(table.by_id(first_mount).is_some_and(|mount| mount.has_detached_read_source(first_mount, &first_source)));
        assert!(!table.by_id(first_mount).is_some_and(|mount| mount.has_detached_read_source(first_mount, &next_source)));

        // The device lease can remain live in a worker while the old mount
        // is retired, even if the new mount uses the same path and epoch.
        let next_mount = table.mount("/", next, Some(next_source.clone()), 3);
        let mut bytes = [0; 3];
        assert_eq!(first_source.read_mapped_at_tracked(&read_map, 0, &mut bytes).unwrap().bytes, 3);
        assert_eq!(&bytes, b"old");
        assert!(table.by_id(next_mount).is_some_and(|mount| mount.has_detached_read_source(next_mount, &next_source)));
        assert!(!table.by_id(first_mount).is_some_and(|mount| mount.has_detached_read_source(first_mount, &first_source)));
        assert!(!table.by_id(next_mount).is_some_and(|mount| mount.has_detached_read_source(next_mount, &first_source)));
    }

    #[test]
    fn bad_secondary_fat_is_reported_without_losing_root_or_publishing_data() {
        let mut disk = build_mbr_two_partition_disk(4096, 4096);
        let data_boot_sector = (2048 + 4096) * 512;
        disk.as_bytes_mut()[data_boot_sector..data_boot_sector + 512].fill(0);
        let mut table = tmpfs_table();
        let status = table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
        let DataMountStatus::Unavailable(errno) = status else { panic!("unexpected outcome: {status:?}"); };
        assert!(table.has_root());
        assert!(!table.submount_names_at("/partitions").contains(&"C"));
        assert_eq!(table.data_mount_error("/partitions/C"), Some(errno));
        assert_eq!(table.data_mount_error("/partitions/C/home"), Some(errno));
        assert_eq!(table.data_mount_error("/partitions/Cextra"), None);
    }

    #[test]
    fn failed_dirty_recovery_quarantines_data_without_root_fallback() {
        let disk = build_mbr_two_partition_disk(4096, 4096);
        let mut table = tmpfs_table();
        table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
        let (mounted, _) = table.resolve("/partitions/C").unwrap();
        let id = mounted.id;
        table.quarantine_data(116);
        assert_eq!(table.data_status(), DataMountStatus::Unavailable(116));
        assert!(table.by_id(id).is_none());
        assert!(table.resolve("/partitions/C/home").is_none());
        assert!(table.resolve("/partitions/Cextra").is_some());
        assert!(table.has_root());
        assert!(!table.submount_names_at("/partitions").contains(&"C"));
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
        assert_eq!(removed.len(), 2, "root and /partitions/C");
        assert!(!table.has_root());
        assert_eq!(table.data_status(), DataMountStatus::NotConfigured);
        assert_eq!(table.mount_infos().len(), memory_mounts, "tmpfs mounts survive a provider replacement");
        assert!(table.remove_volume_backed().is_empty(), "idempotent");
    }

    #[test]
    fn c_drive_is_the_data_volume_itself_and_later_partitions_take_d_and_e() {
        let disk = build_mbr_disk(&[4096, 4096, 4096, 4096]);
        let mut table = tmpfs_table();
        let status = table
            .mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9)
            .unwrap();
        assert_eq!(status, DataMountStatus::Mounted);

        // `C:` is mounted directly at `/partitions/C`.
        let (data, _) = table.resolve("/partitions/C/a").unwrap();
        let data_id = data.id;
        data.volume.mkdir("shared").unwrap();
        let (c, rel) = table.resolve("/partitions/C/shared/x").unwrap();
        assert_eq!((c.id, rel), (data_id, "shared/x"));
        assert_eq!(table.resolve("/partitions/C").map(|(e, r)| (e.id, r)), Some((data_id, "")));
        assert!(table.resolve("/partitions/CD").is_none_or(|(e, _)| e.mount_point == "/partitions"));
        assert!(!table.drive_c_needs_ram());

        // The remaining partitions follow in disk order, each its own volume.
        let (d, drel) = table.resolve("/partitions/D/f").unwrap();
        let (e, _) = table.resolve("/partitions/E/f").unwrap();
        assert_eq!((d.mount_point.as_str(), drel, e.mount_point.as_str()), ("/partitions/D", "f", "/partitions/E"));
        assert_ne!(d.id, e.id);
        assert!(table.drive_failures().is_empty());

        // The directory listing of `/partitions` names every assigned letter.
        assert_eq!(table.submount_names_at("/partitions"), ["C", "D", "E"]);
    }

    #[test]
    fn disks_behind_the_boot_disk_continue_the_letters_in_disk_order() {
        let mut table = tmpfs_table();
        // Boot disk: boot, data, and one more partition -> C: (data) and D:.
        let boot = build_mbr_disk(&[4096, 4096, 4096]);
        table
            .mount_fat_disk_into(SharedBlockDevice::new(boot, FnPark::SPIN), false, 9)
            .unwrap();
        // Second disk: two volumes -> E:, F:. Third disk: no partition table -> G:.
        let second = build_mbr_disk(&[4096, 4096]);
        table
            .mount_extra_disk(SharedBlockDevice::new(second, FnPark::SPIN), false, 9, None, true)
            .unwrap();
        let third = format_fat_mem_disk(4096);
        table
            .mount_extra_disk(SharedBlockDevice::new(third, FnPark::SPIN), false, 9, None, true)
            .unwrap();

        let mount_ids: Vec<u64> = ["D", "E", "F", "G"]
            .iter()
            .map(|letter| {
                let path = format!("/partitions/{letter}/x");
                let (entry, rel) = table.resolve(&path).unwrap();
                assert_eq!(entry.mount_point, format!("/partitions/{letter}"));
                assert_eq!(rel, "x");
                entry.id
            })
            .collect();
        let mut unique = mount_ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 4, "every letter is its own volume");
        assert!(table.resolve("/partitions/H/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
        assert_eq!(table.submount_names_at("/partitions"), ["C", "D", "E", "F", "G"]);
        assert!(table.drive_failures().is_empty());

        // Writes land on the disk behind the letter.
        let (e, _) = table.resolve("/partitions/E/f").unwrap();
        e.volume.mkdir("only-on-e").unwrap();
        let (f, _) = table.resolve("/partitions/F/f").unwrap();
        assert!(f.volume.metadata("only-on-e").is_err());
        assert!(e.volume.metadata("only-on-e").is_ok());
    }

    #[test]
    fn extra_disk_letters_stop_at_y_and_a_dropped_volume_set_restarts_at_d() {
        let mut table = tmpfs_table();
        for _ in 0..22 {
            let disk = format_fat_mem_disk(4096);
            table
                .mount_extra_disk(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9, None, true)
                .unwrap();
        }
        assert!(table.resolve("/partitions/D/x").is_some());
        assert!(table.resolve("/partitions/Y/x").is_some_and(|(e, _)| e.mount_point == "/partitions/Y"));
        // The 23rd volume finds no letter left and is not mounted anywhere.
        let extra = format_fat_mem_disk(4096);
        table
            .mount_extra_disk(SharedBlockDevice::new(extra, FnPark::SPIN), false, 9, None, true)
            .unwrap();
        assert!(table.resolve("/partitions/Z/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
        table.remove_volume_backed();
        let again = format_fat_mem_disk(4096);
        table
            .mount_extra_disk(SharedBlockDevice::new(again, FnPark::SPIN), false, 9, None, true)
            .unwrap();
        assert!(table.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"));
    }

    #[test]
    fn without_a_data_volume_c_is_a_ram_drive_with_room_for_a_windows_install() {
        let mut table = tmpfs_table();
        let disk = build_mbr_disk(&[4096]);
        let status = table
            .mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), true, 9)
            .unwrap();
        assert_eq!(status, DataMountStatus::NotConfigured);
        assert!(table.drive_c_needs_ram());
        table.mount_drive_c_ram(zero_clock, None);
        assert!(!table.drive_c_needs_ram());
        let (c, rel) = table.resolve("/partitions/C/users").unwrap();
        assert_eq!((c.mount_point.as_str(), rel), ("/partitions/C", "users"));
        let free = c.volume.statfs().unwrap().free_blocks * 4096;
        assert!(free > 200 * 1024 * 1024, "KakaoTalk refuses to start below 200 MB free");
        assert_eq!(c.volume.metadata("").unwrap().mode, 0o1777, "any session user creates the tree");
        // Idempotent: a second call keeps the same mount.
        let id = c.id;
        table.mount_drive_c_ram(zero_clock, None);
        assert_eq!(table.resolve("/partitions/C").map(|(e, _)| e.id), Some(id));
    }

    #[test]
    fn a_failed_data_volume_is_c_failing_never_a_ram_drive() {
        let mut table = tmpfs_table();
        table.quarantine_data(5);
        assert!(!table.drive_c_needs_ram());
        assert_eq!(table.data_mount_error("/partitions/C/x"), Some(5));
        assert!(table.resolve("/partitions/C/x").is_none());
        // Other letters are unaffected by the data volume's verdict.
        assert_eq!(table.data_mount_error("/partitions/D/x"), None);
    }

    #[test]
    fn dropping_volume_mounts_forgets_the_c_alias_and_failures() {
        let disk = build_mbr_disk(&[4096, 4096]);
        let mut table = tmpfs_table();
        table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
        assert!(table.resolve("/partitions/C").is_some());
        table.remove_volume_backed();
        assert!(table.resolve("/partitions/C").is_none_or(|(e, _)| e.mount_point == "/partitions"));
        assert!(table.drive_c_needs_ram());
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

        let (data_m, _) = table.resolve("/partitions/C").unwrap();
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
        data_m.volume.symlink("target", "logs/sym").unwrap();
        assert_eq!(data_m.volume.readlink("logs/sym").unwrap(), "target");
        let link = storage_core::fs::FsNodeKind::Symlink;
        assert_eq!(data_m.volume.metadata("logs/sym").unwrap().kind, link);
        let listing = data_m.volume.read_dir("logs").unwrap();
        assert!(listing.iter().any(|entry| entry.name == "sym" && entry.kind == link));
        data_m.volume.unlink("logs/sym").unwrap();
        assert!(!data_m.volume.read_dir("logs").unwrap().iter().any(|entry| entry.name == "sym"));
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

    #[test]
    fn negative_ancestor_filter_tracks_proper_prefixes_and_clears() {
        let mut filter = NegativeAncestorFilter::new();
        let neg_key = (7_u64, String::from("dir/sub/missing.txt"));
        assert!(!filter.might_contain(&(7, String::from("dir"))));
        filter.insert_ancestors(&neg_key);
        assert!(filter.might_contain(&(7, String::from("dir"))));
        assert!(filter.might_contain(&(7, String::from("dir/sub"))));
        assert!(filter.might_contain(&(7, String::from(""))));
        assert!(!filter.might_contain(&(7, String::from("dir/sub/missing.txt"))));
        assert!(!filter.might_contain(&(7, String::from("dir/other.txt"))));
        assert!(!filter.might_contain(&(8, String::from("dir/sub"))));
        filter.clear();
        assert!(!filter.might_contain(&(7, String::from("dir"))));
        assert!(!filter.might_contain(&(7, String::from("dir/sub"))));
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
        assert_eq!(points, ["/dev/shm", "/partitions", "/run", "/tmp"]);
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
        // /dev/shm is a submount of /dev; /partitions, /tmp and /run are listed at the root.
        assert_eq!(table.submount_names_at("/dev"), ["shm"]);
        let mut root = table.submount_names_at("/");
        root.sort();
        assert_eq!(root, ["partitions", "run", "tmp"]);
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
        for path in ["/tmp", "/tmp/a", "/run/user/1000", "/dev/shm/a", "/partitions"] {
            assert!(is_volatile_mount_path(path));
        }
        for path in ["/", "/tmpfile", "/runtime", "/dev/shmem", "/partitionsx", "/partitions/C/x", "/partitions/D/x"] {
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
        let memory_mounts = TMPFS_MOUNTS.len();
        assert_eq!(infos.len(), memory_mounts + 1);
        // Mount ids stay stable: tmpfs first, the disk after.
        assert_eq!(table.resolve("/").unwrap().0.id, memory_mounts as u64 + 1);
        assert!(table.resolve("/tmp/x").unwrap().0.id <= memory_mounts as u64);
    }
}

/// Drive letters keyed by partition identity, persisted on `C:`.
#[cfg(test)]
mod letter_book_tests {
    use super::*;
    use storage_core::fs::FsTimestamp;
    use storage_core::MemBlockDevice;
    use storage_fat::FatDisk;

    type Shared = SharedBlockDevice<MemBlockDevice>;

    fn zero_clock() -> FsTimestamp {
        FsTimestamp::default()
    }

    fn format_fat_mem_disk(block_count: u64) -> MemBlockDevice {
        let dev = MemBlockDevice::new_zeroed(512, block_count);
        let mut disk = FatDisk::new(dev).expect("fat disk");
        fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format fat");
        disk.into_inner()
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0_u32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
            }
        }
        !crc
    }

    /// A GPT disk with one FAT volume per `(blocks, guid_seed)` entry; the
    /// partition GUID is `guid_seed` repeated.
    fn gpt_disk(parts: &[(u64, u8)]) -> MemBlockDevice {
        const FIRST: u64 = 2048;
        let mut starts = Vec::new();
        let mut next = FIRST;
        for (count, _) in parts {
            starts.push(next);
            next += count;
        }
        let last = next - 1;
        let total = last + 1 + 32 + 1;
        let mut disk = MemBlockDevice::new_zeroed(512, total);
        let bytes = disk.as_bytes_mut();
        let mut entries = vec![0_u8; 128 * 128];
        for (idx, ((count, seed), start)) in parts.iter().zip(&starts).enumerate() {
            let image = format_fat_mem_disk(*count);
            let off = (*start as usize) * 512;
            bytes[off..off + image.as_bytes().len()].copy_from_slice(image.as_bytes());
            let entry = &mut entries[idx * 128..(idx + 1) * 128];
            entry[..16].fill(0xEB); // basic data type GUID, any non-zero value
            entry[16..32].fill(*seed);
            entry[32..40].copy_from_slice(&start.to_le_bytes());
            entry[40..48].copy_from_slice(&(start + count - 1).to_le_bytes());
        }
        bytes[450] = 0xee;
        bytes[510] = 0x55;
        bytes[511] = 0xaa;
        let entries_crc = crc32(&entries);
        for (header_lba, alternate, array_lba) in [(1_u64, total - 1, 2_u64), (total - 1, 1, total - 33)] {
            let mut header = [0_u8; 512];
            header[..8].copy_from_slice(b"EFI PART");
            header[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
            header[12..16].copy_from_slice(&92_u32.to_le_bytes());
            header[24..32].copy_from_slice(&header_lba.to_le_bytes());
            header[32..40].copy_from_slice(&alternate.to_le_bytes());
            header[40..48].copy_from_slice(&34_u64.to_le_bytes());
            header[48..56].copy_from_slice(&last.to_le_bytes());
            header[72..80].copy_from_slice(&array_lba.to_le_bytes());
            header[80..84].copy_from_slice(&128_u32.to_le_bytes());
            header[84..88].copy_from_slice(&128_u32.to_le_bytes());
            header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
            let crc = crc32(&header[..92]);
            header[16..20].copy_from_slice(&crc.to_le_bytes());
            let at = header_lba as usize * 512;
            bytes[at..at + 512].copy_from_slice(&header);
            let at = array_lba as usize * 512;
            bytes[at..at + entries.len()].copy_from_slice(&entries);
        }
        disk
    }

    /// OS disk: system, `C:`, and one more partition owning a letter.
    fn os_disk() -> Shared {
        SharedBlockDevice::new(gpt_disk(&[(4096, 0x01), (4096, 0x02), (4096, 0x03)]), FnPark::SPIN)
    }

    fn extra(seed: u8) -> Shared {
        SharedBlockDevice::new(gpt_disk(&[(4096, seed)]), FnPark::SPIN)
    }

    /// One boot: the OS disk, then the extra disks in the given order.
    fn boot(os: &Shared, extras: &[&Shared], read_only: bool) -> MountTable {
        let mut table = MountTable::new();
        table.mount_tmpfs_defaults(zero_clock, None).unwrap();
        table.mount_fat_disk_into(os.clone(), read_only, 9).unwrap();
        for disk in extras {
            table.mount_extra_disk((*disk).clone(), read_only, 9, None, true).unwrap();
        }
        table
    }

    fn marker(table: &MountTable, letter: char, name: &str) -> bool {
        let mount = drive_mount_point(letter);
        let path = format!("{mount}/{name}");
        table.resolve(&path).is_some_and(|(entry, rel)| {
            entry.mount_point == mount && entry.volume.metadata(&rel).is_ok()
        })
    }

    fn put_book(table: &MountTable, bytes: &[u8]) {
        let (data, _) = table.resolve("/partitions/C/x").unwrap();
        let _ = data.volume.mkdir(".rustos");
        data.volume
            .open_prepare(
                LETTER_BOOK_PATH,
                FsOpenOptions { create: true, truncate: true, write: true, ..Default::default() },
            )
            .unwrap();
        data.volume.write_at(LETTER_BOOK_PATH, 0, bytes).unwrap();
        data.volume.flush().unwrap();
    }

    fn book_bytes(table: &MountTable) -> Option<Vec<u8>> {
        let (data, _) = table.resolve("/partitions/C/x").unwrap();
        let len = data.volume.metadata(LETTER_BOOK_PATH).ok()?.len as usize;
        let mut out = vec![0_u8; len];
        let n = data.volume.read_at(LETTER_BOOK_PATH, 0, &mut out).ok()?;
        out.truncate(n);
        Some(out)
    }

    #[test]
    fn a_letter_follows_its_partition_across_boots_and_disk_order() {
        let (os, a, b) = (os_disk(), extra(0xA0), extra(0xB0));
        let mut first = boot(&os, &[&a, &b], false);
        // OS disk's third partition, then disk a, then disk b.
        assert!(first.drive_failures().is_empty());
        assert_eq!(first.persist_drive_letters(), Ok(true));
        first.resolve("/partitions/E/x").unwrap().0.volume.mkdir("on-a").unwrap();
        first.resolve("/partitions/F/x").unwrap().0.volume.mkdir("on-b").unwrap();
        first.resolve("/partitions/D/x").unwrap().0.volume.mkdir("on-os3").unwrap();
        for letter in ["D", "E", "F"] {
            first.resolve(&format!("/partitions/{letter}/x")).unwrap().0.volume.flush().unwrap();
        }
        drop(first);

        // The disks swap places and a new disk is attached before both.
        let c = extra(0xC0);
        let mut second = boot(&os, &[&c, &b, &a], false);
        assert!(marker(&second, 'd', "on-os3"));
        assert!(marker(&second, 'e', "on-a"), "a stays E: wherever it is attached");
        assert!(marker(&second, 'f', "on-b"));
        assert_eq!(second.resolve("/partitions/G/x").unwrap().0.mount_point, "/partitions/G", "newcomer takes the next letter");
        assert_eq!(second.persist_drive_letters(), Ok(true));
        let stored = String::from_utf8(book_bytes(&second).unwrap()).unwrap();
        assert!(stored.contains("d gpt:03030303"), "{stored}");
        assert!(stored.contains("g gpt:c0c0c0c0"), "{stored}");
        drop(second);

        // A disk that is absent keeps its letter reserved for a later return.
        let third = boot(&os, &[&b], false);
        assert!(marker(&third, 'f', "on-b"));
        assert!(third.resolve("/partitions/E/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
        let d = extra(0xD0);
        let fourth = boot(&os, &[&d, &a], false);
        assert!(marker(&fourth, 'e', "on-a"));
        assert_eq!(fourth.resolve("/partitions/H/x").unwrap().0.mount_point, "/partitions/H");
    }

    #[test]
    fn a_partition_that_fails_to_mount_keeps_its_letter_and_shifts_nothing() {
        let os = os_disk();
        let bad = SharedBlockDevice::new(gpt_disk(&[(4096, 0x40), (4096, 0x41)]), FnPark::SPIN);
        // Break the first volume's boot sector.
        {
            let mut dev = bad.clone();
            dev.write_blocks(2048, &[0_u8; 512]).unwrap();
        }
        let mut first = boot(&os, &[&bad], false);
        // D: is the OS disk's third partition; the broken volume is E:.
        assert_eq!(first.drive_failures().len(), 1);
        assert_eq!(first.drive_failures()[0].0, 'e');
        assert!(first.resolve("/partitions/E/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
        first.resolve("/partitions/F/x").unwrap().0.volume.mkdir("second").unwrap();
        first.resolve("/partitions/F/x").unwrap().0.volume.flush().unwrap();
        assert_eq!(first.persist_drive_letters(), Ok(true));
        drop(first);

        // Again, with another disk in front: nothing shifts, the newcomer is G:.
        let fresh = extra(0x50);
        let second = boot(&os, &[&fresh, &bad], false);
        assert_eq!(second.drive_failures().iter().map(|f| f.0).collect::<Vec<_>>(), ['e']);
        assert!(marker(&second, 'f', "second"));
        assert_eq!(second.resolve("/partitions/G/x").unwrap().0.mount_point, "/partitions/G");
    }

    #[test]
    fn a_missing_book_is_created_and_a_complete_one_is_not_rewritten() {
        let os = os_disk();
        let mut first = boot(&os, &[], false);
        assert!(book_bytes(&first).is_none());
        assert_eq!(first.persist_drive_letters(), Ok(true));
        assert_eq!(first.persist_drive_letters(), Ok(false), "nothing new to store");
        let stored = book_bytes(&first).unwrap();
        assert!(String::from_utf8(stored.clone()).unwrap().starts_with("# rustos drive letters v1\nd gpt:"));
        let (data, _) = first.resolve("/partitions/C/x").unwrap();
        assert!(data.volume.metadata(LETTER_BOOK_TEMP_PATH).is_err(), "the temp file is renamed away");
        drop(first);
        let mut second = boot(&os, &[], false);
        assert_eq!(second.letter_book_notice(), None);
        assert_eq!(second.persist_drive_letters(), Ok(false));
        assert_eq!(book_bytes(&second).unwrap(), stored);
    }

    #[test]
    fn an_unreadable_book_is_never_overwritten_and_letters_still_work() {
        let os = os_disk();
        let first = boot(&os, &[], false);
        put_book(&first, b"\xff\xfe not a book \x00");
        drop(first);
        let mut second = boot(&os, &[&extra(0x70)], false);
        assert_eq!(second.letter_book_notice(), Some((crate::EIO, 0)));
        assert!(second.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"));
        assert!(second.resolve("/partitions/E/x").is_some_and(|(e, _)| e.mount_point == "/partitions/E"));
        assert_eq!(second.persist_drive_letters(), Ok(false));
        assert_eq!(book_bytes(&second).unwrap(), b"\xff\xfe not a book \x00");
    }

    #[test]
    fn unusable_lines_are_dropped_but_good_entries_keep_their_letters() {
        let os = os_disk();
        let first = boot(&os, &[], false);
        // The OS disk's third partition (GUID 03..) was recorded as H:.
        put_book(&first, b"# rustos drive letters v1\nh gpt:03030303030303030303030303030303\nnonsense\n");
        drop(first);
        let mut second = boot(&os, &[&extra(0x71)], false);
        assert_eq!(second.letter_book_notice(), Some((0, 1)));
        assert!(second.resolve("/partitions/H/x").is_some_and(|(e, _)| e.mount_point == "/partitions/H"));
        assert!(second.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"), "newcomer takes the lowest free");
        assert_eq!(second.persist_drive_letters(), Ok(true));
        let stored = String::from_utf8(book_bytes(&second).unwrap()).unwrap();
        assert!(stored.contains("h gpt:03030303") && stored.contains("d gpt:71717171"), "{stored}");
        assert!(!stored.contains("nonsense"));
    }

    #[test]
    fn a_read_only_c_drive_assigns_letters_without_storing_them() {
        let os = os_disk();
        let mut table = boot(&os, &[&extra(0x72)], true);
        assert!(table.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"));
        assert!(table.resolve("/partitions/E/x").is_some_and(|(e, _)| e.mount_point == "/partitions/E"));
        assert_eq!(table.persist_drive_letters(), Ok(false));
        let (data, _) = table.resolve("/partitions/C/x").unwrap();
        assert!(data.volume.metadata(".rustos").is_err());
    }

    #[test]
    fn dropping_volume_mounts_forgets_the_book_state() {
        let os = os_disk();
        let mut table = boot(&os, &[], false);
        assert_eq!(table.persist_drive_letters(), Ok(true));
        table.remove_volume_backed();
        assert_eq!(table.persist_drive_letters(), Ok(false));
        assert_eq!(table.letter_book_notice(), None);
    }
}
