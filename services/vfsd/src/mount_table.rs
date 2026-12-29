//! Multi-mount table and filesystem-neutral volume helpers for `vfsd`.

#[cfg(test)]
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

#[cfg(test)]
use storage_core::file_io::{FileReadMap, RangeError, ReadAt};
use storage_core::fs::{CasePolicy, FsCreateAttrs, FsError, FsTimestamp, FsVolume};
#[cfg(test)]
use storage_core::fs::{dos_attrs, FsOpenOptions};
#[cfg(test)]
use storage_core::{
    detect_partitions, fat_volume_id_from_boot_sector, BlockDevice, BlockSlice, BlockWrite,
    IoResult, PartitionInfo, WriteBatchError,
};
use storage_fat::FatError;
#[cfg(test)]
use storage_fat::{FatVolume, FnPark, MappedReadOutcome, ParkMutex};

use crate::drive_letters::{
    is_drive_c_path, LetterBook, DRIVES_ROOT, DRIVE_C_MOUNT, DRIVE_C_RAM_MAX_INODES,
    DRIVE_C_RAM_QUOTA_BYTES,
};
#[cfg(test)]
use crate::drive_letters::{
    drive_mount_point, VolumeKey, LETTER_BOOK_DIR, LETTER_BOOK_MAX_BYTES, LETTER_BOOK_PATH,
    LETTER_BOOK_TEMP_PATH,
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

mod device;
mod mount_ops;

pub use device::{ReadMapSupport, SharedBlockDevice};

pub struct MountTable {
    pub(super) entries: Vec<MountEntry>,
    pub(super) next_id: u64,
    pub(super) data_mount: DataMountStatus,
    /// Letters whose partition was present but did not mount, with the errno.
    pub(super) drive_failures: Vec<(char, i32)>,
    /// Which partition owns which letter after `C:`; persisted on `C:`.
    pub(super) letters: LetterBook,
    /// Whether the book on `C:` was read (or found absent), so that writing it
    /// back cannot clobber a book that exists but could not be read.
    pub(super) letters_storable: bool,
    pub(super) letter_notice: Option<(i32, usize)>,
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
mod tests;

#[cfg(test)]
mod letter_book_tests;
