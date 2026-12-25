//! Persistent orphan parking and retry custody for deferred last-close cleanup.
//!
//! - **Owner:** `vfsd`. `VfsStorage` owns the live [`OrphanReclaimQueue`] and
//!   holds `VFS_STORAGE` only for short enqueue/claim/settle transitions; actual
//!   flush, dirty-drain, and `unlink` I/O run outside `VFS_STORAGE`.
//! - **Why:** on `!supports_unlink_while_open` volumes (FAT), leaving a
//!   `pending_unlink` flag on the reusable original path allows a recreated file
//!   at that path to collide with deferred cleanup of the unlinked file.
//!   Parking into `storage_fat::ORPHAN_DIR_NAME/<seq>` at `unlink()`/`rename()`
//!   time gives every unlinked-while-open file a unique immutable name.
//! - **Failure:** a failed shared-mapping flush, Ring 0 dirty drain, or `unlink`
//!   never silently drops custody or invalidates caches as if it succeeded.
//!   Failed drains never advance to `unlink`. Entries remain in the bounded
//!   queue with capped exponential backoff until success, `NotFound`, or mount
//!   generation teardown.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use storage_core::fs::{CasePolicy, FsError, FsNodeKind, FsVolume};

use crate::map_fs_error;
use crate::mount_table::{cache_key_for_mount, CacheKey, ReadMapSupport};

const EIO: i32 = 5;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;

/// Initial backoff after the first failed reclaim attempt (50 ms).
// timing(backoff): initial retry delay after a failed orphan flush or unlink.
pub const RECLAIM_BACKOFF_INITIAL_NS: u64 = 50 * 1_000_000;
/// Maximum backoff between retries (5 s); custody is retained while retrying.
// timing(backoff): ceiling for exponential retry backoff on persistent reclaim errors.
pub const RECLAIM_BACKOFF_MAX_NS: u64 = 5_000 * 1_000_000;
/// Maximum distinct pending reclaim records tracked in memory at once.
pub const MAX_PENDING_ORPHAN_RECLAIMS: usize = 256;
/// Attempts to allocate a non-colliding orphan file name on `EEXIST`.
const MAX_ORPHAN_ALLOC_ATTEMPTS: usize = 8;

/// Exponential retry delay in nanoseconds, capped at [`RECLAIM_BACKOFF_MAX_NS`].
pub const fn reclaim_backoff_ns(failures: u32) -> u64 {
    if failures == 0 {
        return 0;
    }
    let shift = if failures - 1 > 8 { 8 } else { failures - 1 };
    let delay = RECLAIM_BACKOFF_INITIAL_NS.saturating_mul(1_u64 << shift);
    if delay > RECLAIM_BACKOFF_MAX_NS {
        RECLAIM_BACKOFF_MAX_NS
    } else {
        delay
    }
}

/// Limits repeated failure diagnostics to the first four events and powers of two.
pub const fn diagnostic_due(count: u64) -> bool {
    count <= 4 || count.is_power_of_two()
}

/// Lifecycle phase for one deferred close/orphan cleanup item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReclaimPhase {
    /// Shared-mapping flush and/or Ring 0 dirty-page drain has not yet
    /// succeeded. `unlink` MUST NOT run while in this phase.
    DrainPending,
    /// Required dirty flushes/drains succeeded; ready to unlink `rel_path`.
    UnlinkPending,
    /// Terminal state: all required flush/drain/unlink work is finished.
    Reclaimed,
}

/// Custody record for a file whose close-time flush or unlink has not yet
/// completed.
#[derive(Clone, Debug)]
pub struct PendingOrphanReclaim<V> {
    pub id: u64,
    pub mount_id: u64,
    pub mount_generation: u64,
    pub key: CacheKey,
    pub parent_key: Option<CacheKey>,
    /// Unique `storage_fat::ORPHAN_DIR_NAME/<name>` path when
    /// `is_orphan_parked` is `true`, otherwise the volume-relative path.
    pub rel_path: String,
    pub is_orphan_parked: bool,
    pub needs_shared_flush: bool,
    pub needs_dirty_drain: bool,
    pub needs_unlink: bool,
    pub phase: ReclaimPhase,
    pub failures: u32,
    pub last_errno: i32,
    pub retry_after_ns: u64,
    pub volume: V,
}

impl<V> PendingOrphanReclaim<V> {
    pub fn drain_pending(
        mount_id: u64,
        mount_generation: u64,
        key: CacheKey,
        parent_key: Option<CacheKey>,
        rel_path: String,
        is_orphan_parked: bool,
        needs_shared_flush: bool,
        needs_dirty_drain: bool,
        needs_unlink: bool,
        failures: u32,
        last_errno: i32,
        retry_after_ns: u64,
        volume: V,
    ) -> Self {
        let phase = if needs_shared_flush || needs_dirty_drain {
            ReclaimPhase::DrainPending
        } else if needs_unlink {
            ReclaimPhase::UnlinkPending
        } else {
            ReclaimPhase::Reclaimed
        };
        Self {
            id: 0,
            mount_id,
            mount_generation,
            key,
            parent_key,
            rel_path,
            is_orphan_parked,
            needs_shared_flush,
            needs_dirty_drain,
            needs_unlink,
            phase,
            failures,
            last_errno,
            retry_after_ns,
            volume,
        }
    }

    pub fn unlink_pending(
        mount_id: u64,
        mount_generation: u64,
        key: CacheKey,
        parent_key: Option<CacheKey>,
        rel_path: String,
        is_orphan_parked: bool,
        failures: u32,
        last_errno: i32,
        retry_after_ns: u64,
        volume: V,
    ) -> Self {
        Self {
            id: 0,
            mount_id,
            mount_generation,
            key,
            parent_key,
            rel_path,
            is_orphan_parked,
            needs_shared_flush: false,
            needs_dirty_drain: false,
            needs_unlink: true,
            phase: ReclaimPhase::UnlinkPending,
            failures,
            last_errno,
            retry_after_ns,
            volume,
        }
    }
}

struct ReclaimSlot<V> {
    item: PendingOrphanReclaim<V>,
    in_flight: bool,
}

/// Bounded, generation-scoped retry queue of deferred close/orphan cleanups.
///
/// Entries are deduplicated by `(mount_id, mount_generation, key)` so repeated
/// orphan scans or retries cannot fill the queue with copies of the same file.
pub struct OrphanReclaimQueue<V> {
    entries: Vec<ReclaimSlot<V>>,
    next_id: u64,
    overflow_count: u64,
    needs_orphan_rescan: bool,
}

impl<V> Default for OrphanReclaimQueue<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> OrphanReclaimQueue<V> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
            overflow_count: 0,
            needs_orphan_rescan: false,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    pub fn take_needs_orphan_rescan(&mut self) -> bool {
        core::mem::take(&mut self.needs_orphan_rescan)
    }

    /// True if `key` is waiting to be unlinked so path lookups/opens must
    /// continue treating it as unlinked while reclaim is pending.
    /// Shared-flush-only entries represent live files and do NOT block opens.
    pub fn blocks_path(&self, key: &CacheKey) -> bool {
        self.entries
            .iter()
            .any(|slot| slot.item.needs_unlink && slot.item.key == *key)
    }

    /// Earliest `retry_after_ns` among non-in-flight entries, or `None` when
    /// the queue is empty. Returns `Some(u64::MAX)` when entries exist but all
    /// are currently in flight.
    pub fn next_due_ns(&self) -> Option<u64> {
        if self.entries.is_empty() {
            return None;
        }
        let mut earliest = u64::MAX;
        for slot in &self.entries {
            if !slot.in_flight && slot.item.retry_after_ns < earliest {
                earliest = slot.item.retry_after_ns;
            }
        }
        Some(earliest)
    }

    /// Enqueues `item` (or merges it into an existing entry with the same
    /// `(mount_id, mount_generation, key)`). Returns the assigned `id`, or
    /// returns `item` back if the queue is at [`MAX_PENDING_ORPHAN_RECLAIMS`].
    pub fn enqueue_or_merge(
        &mut self,
        item: PendingOrphanReclaim<V>,
    ) -> Result<u64, PendingOrphanReclaim<V>> {
        self.enqueue_inner(item, false)
    }

    /// Enqueues `item` already claimed by the caller so it can be executed
    /// immediately outside `VFS_STORAGE` while retaining queue custody if the
    /// attempt fails.
    pub fn enqueue_in_flight(
        &mut self,
        item: PendingOrphanReclaim<V>,
    ) -> Result<u64, PendingOrphanReclaim<V>> {
        self.enqueue_inner(item, true)
    }

    fn enqueue_inner(
        &mut self,
        mut item: PendingOrphanReclaim<V>,
        in_flight: bool,
    ) -> Result<u64, PendingOrphanReclaim<V>> {
        if let Some(existing) = self.entries.iter_mut().find(|slot| {
            slot.item.mount_id == item.mount_id
                && slot.item.mount_generation == item.mount_generation
                && slot.item.key == item.key
        }) {
            existing.item.is_orphan_parked |= item.is_orphan_parked;
            existing.item.needs_shared_flush |= item.needs_shared_flush;
            existing.item.needs_dirty_drain |= item.needs_dirty_drain;
            existing.item.needs_unlink |= item.needs_unlink;
            existing.item.phase = if existing.item.needs_shared_flush || existing.item.needs_dirty_drain {
                ReclaimPhase::DrainPending
            } else if existing.item.needs_unlink {
                ReclaimPhase::UnlinkPending
            } else {
                ReclaimPhase::Reclaimed
            };
            if item.last_errno != 0 {
                existing.item.last_errno = item.last_errno;
            }
            if existing.item.failures < item.failures {
                existing.item.failures = item.failures;
            }
            if item.retry_after_ns < existing.item.retry_after_ns {
                existing.item.retry_after_ns = item.retry_after_ns;
            }
            return Ok(existing.item.id);
        }
        if self.entries.len() >= MAX_PENDING_ORPHAN_RECLAIMS {
            self.overflow_count = self.overflow_count.saturating_add(1);
            if item.is_orphan_parked {
                self.needs_orphan_rescan = true;
            }
            return Err(item);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        item.id = id;
        self.entries.push(ReclaimSlot { item, in_flight });
        Ok(id)
    }

    /// Claims the earliest due non-in-flight entry at or before `now_ns`.
    pub fn claim_due(&mut self, now_ns: u64) -> Option<PendingOrphanReclaim<V>>
    where
        V: Clone,
    {
        let mut best: Option<(usize, u64)> = None;
        for (idx, slot) in self.entries.iter().enumerate() {
            if slot.in_flight || slot.item.retry_after_ns > now_ns {
                continue;
            }
            if best.is_none_or(|(_, best_due)| slot.item.retry_after_ns < best_due) {
                best = Some((idx, slot.item.retry_after_ns));
            }
        }
        let (idx, _) = best?;
        self.entries[idx].in_flight = true;
        Some(self.entries[idx].item.clone())
    }

    /// Removes and returns the completed entry identified by `id`.
    pub fn settle_success(&mut self, id: u64) -> Option<PendingOrphanReclaim<V>> {
        let idx = self.entries.iter().position(|slot| slot.item.id == id)?;
        Some(self.entries.swap_remove(idx).item)
    }

    /// Records a failed reclaim step and schedules its next retry with
    /// exponential backoff. Returns the updated failure count if the entry is
    /// still present in the queue.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_retry(
        &mut self,
        id: u64,
        phase: ReclaimPhase,
        needs_shared_flush: bool,
        needs_dirty_drain: bool,
        needs_unlink: bool,
        errno: i32,
        now_ns: u64,
    ) -> Option<u32> {
        let slot = self.entries.iter_mut().find(|slot| slot.item.id == id)?;
        slot.in_flight = false;
        slot.item.phase = phase;
        slot.item.needs_shared_flush = needs_shared_flush;
        slot.item.needs_dirty_drain = needs_dirty_drain;
        slot.item.needs_unlink = needs_unlink;
        slot.item.failures = slot.item.failures.saturating_add(1);
        slot.item.last_errno = errno;
        slot.item.retry_after_ns = now_ns.saturating_add(reclaim_backoff_ns(slot.item.failures));
        Some(slot.item.failures)
    }

    /// Releases an in-flight claim after transient lock contention without
    /// incrementing its failure count.
    pub fn settle_requeue_unchanged(
        &mut self,
        id: u64,
        needs_shared_flush: bool,
        retry_after_ns: u64,
    ) {
        if let Some(slot) = self.entries.iter_mut().find(|slot| slot.item.id == id) {
            slot.in_flight = false;
            slot.item.needs_shared_flush = needs_shared_flush;
            slot.item.retry_after_ns = retry_after_ns;
        }
    }

    /// Drops entries from superseded mount generations after volume teardown.
    pub fn retain_generation(&mut self, mount_generation: u64) {
        self.entries
            .retain(|slot| slot.item.mount_generation == mount_generation);
    }
}

/// Outcome of the Ring 0 dirty-drain callback in [`execute_reclaim_step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainStepResult {
    Ok,
    Contended,
    StaleGeneration,
    Err(i32),
}

/// Result of running one unlocked reclaim step on a claimed entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReclaimStepOutcome {
    Reclaimed {
        /// True when `unlink` returned `NotFound` for a non-parked path.
        vanished_non_parked: bool,
    },
    Retry {
        phase: ReclaimPhase,
        needs_shared_flush: bool,
        needs_dirty_drain: bool,
        needs_unlink: bool,
        errno: i32,
    },
    Contended {
        needs_shared_flush: bool,
    },
    StaleGeneration,
}

/// Executes one reclaim step following `DrainPending -> UnlinkPending -> Reclaimed`.
///
/// Guarantees that `unlink` is never called while either `shared_flush` or
/// `dirty_drain` is still pending or returned an error.
pub fn execute_reclaim_step<V>(
    item: &PendingOrphanReclaim<V>,
    mut shared_flush: impl FnMut(&PendingOrphanReclaim<V>) -> Result<(), i32>,
    mut dirty_drain: impl FnMut(&PendingOrphanReclaim<V>) -> DrainStepResult,
    mut unlink: impl FnMut(&PendingOrphanReclaim<V>) -> Result<(), FsError>,
) -> ReclaimStepOutcome {
    let mut needs_shared_flush = item.needs_shared_flush;
    let needs_dirty_drain = item.needs_dirty_drain;

    if item.phase == ReclaimPhase::Reclaimed {
        return ReclaimStepOutcome::Reclaimed {
            vanished_non_parked: false,
        };
    }

    if item.phase == ReclaimPhase::DrainPending {
        if needs_shared_flush {
            if let Err(errno) = shared_flush(item) {
                return ReclaimStepOutcome::Retry {
                    phase: ReclaimPhase::DrainPending,
                    needs_shared_flush: true,
                    needs_dirty_drain,
                    needs_unlink: item.needs_unlink,
                    errno,
                };
            }
            needs_shared_flush = false;
        }
        if needs_dirty_drain {
            match dirty_drain(item) {
                DrainStepResult::Ok => {}
                DrainStepResult::Contended => {
                    return ReclaimStepOutcome::Contended { needs_shared_flush };
                }
                DrainStepResult::StaleGeneration => {
                    return ReclaimStepOutcome::StaleGeneration;
                }
                DrainStepResult::Err(errno) => {
                    return ReclaimStepOutcome::Retry {
                        phase: ReclaimPhase::DrainPending,
                        needs_shared_flush: false,
                        needs_dirty_drain: true,
                        needs_unlink: item.needs_unlink,
                        errno,
                    };
                }
            }
        }
        if !item.needs_unlink {
            return ReclaimStepOutcome::Reclaimed {
                vanished_non_parked: false,
            };
        }
    }

    if !item.needs_unlink {
        return ReclaimStepOutcome::Reclaimed {
            vanished_non_parked: false,
        };
    }

    match unlink(item) {
        Ok(()) => ReclaimStepOutcome::Reclaimed {
            vanished_non_parked: false,
        },
        Err(FsError::NotFound) => ReclaimStepOutcome::Reclaimed {
            vanished_non_parked: !item.is_orphan_parked,
        },
        Err(err) => ReclaimStepOutcome::Retry {
            phase: ReclaimPhase::UnlinkPending,
            needs_shared_flush: false,
            needs_dirty_drain: false,
            needs_unlink: true,
            errno: map_fs_error(err),
        },
    }
}

/// Metadata identifying an open file that was moved into
/// [`storage_fat::ORPHAN_DIR_NAME`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParkedOrphan {
    pub rel: String,
    pub abs: String,
    pub key: CacheKey,
    pub parent_key: CacheKey,
}

/// Ensures [`storage_fat::ORPHAN_DIR_NAME`] exists as a directory on `volume`.
pub fn ensure_orphan_dir(volume: &dyn FsVolume) -> Result<(), i32> {
    match volume.metadata(storage_fat::ORPHAN_DIR_NAME) {
        Ok(meta) if meta.kind == FsNodeKind::Directory => Ok(()),
        Ok(_) => Err(EIO),
        Err(FsError::NotFound) => match volume.mkdir(storage_fat::ORPHAN_DIR_NAME) {
            Ok(()) | Err(FsError::AlreadyExists) => Ok(()),
            Err(err) => Err(map_fs_error(err)),
        },
        Err(err) => Err(map_fs_error(err)),
    }
}

/// Renames one volume entry using `ReadMapSupport::rename_detailed` when
/// available, otherwise `FsVolume::rename`. Returns whether the moved entry is
/// a directory.
pub fn rename_one_entry(
    volume: &dyn FsVolume,
    rms: Option<&Arc<dyn ReadMapSupport>>,
    src_rel: &str,
    dst_rel: &str,
    replace_existing: bool,
    no_replace: bool,
    old_known_file: bool,
) -> Result<bool, i32> {
    match rms {
        Some(rms) => match rms.rename_detailed(src_rel, dst_rel, replace_existing, no_replace) {
            Some(Ok(dir)) => Ok(dir),
            Some(Err(err)) => Err(map_fs_error(err)),
            None => volume
                .rename(src_rel, dst_rel, replace_existing, no_replace)
                .map(|()| !old_known_file)
                .map_err(map_fs_error),
        },
        None => volume
            .rename(src_rel, dst_rel, replace_existing, no_replace)
            .map(|()| !old_known_file)
            .map_err(map_fs_error),
    }
}

/// Moves `target_rel` into a unique `storage_fat::ORPHAN_DIR_NAME/<seq>` entry
/// on a `!supports_unlink_while_open` volume.
#[allow(clippy::too_many_arguments)]
pub fn park_target_as_orphan(
    volume: &dyn FsVolume,
    rms: Option<&Arc<dyn ReadMapSupport>>,
    mount_id: u64,
    case_policy: CasePolicy,
    mount_point: &str,
    target_rel: &str,
    next_seq: &AtomicU64,
) -> Result<ParkedOrphan, i32> {
    ensure_orphan_dir(volume)?;
    for _ in 0..MAX_ORPHAN_ALLOC_ATTEMPTS {
        let seq = next_seq.fetch_add(1, Ordering::Relaxed);
        let orphan_name = storage_fat::format_orphan_name(seq);
        let orphan_rel = format!("{}/{orphan_name}", storage_fat::ORPHAN_DIR_NAME);
        match rename_one_entry(volume, rms, target_rel, &orphan_rel, false, true, true) {
            Ok(_) => {
                let orphan_abs = if mount_point == "/" {
                    format!("/{orphan_rel}")
                } else {
                    format!("{mount_point}/{orphan_rel}")
                };
                let orphan_key = cache_key_for_mount(mount_id, case_policy, &orphan_rel);
                let orphan_parent_key = cache_key_for_mount(
                    mount_id,
                    case_policy,
                    storage_fat::ORPHAN_DIR_NAME,
                );
                return Ok(ParkedOrphan {
                    rel: orphan_rel,
                    abs: orphan_abs,
                    key: orphan_key,
                    parent_key: orphan_parent_key,
                });
            }
            Err(EEXIST) => continue,
            Err(errno) => return Err(errno),
        }
    }
    Err(EBUSY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;
    use storage_core::fs::{
        FsCapabilities, FsDirEntry, FsMetadata, FsOpenOptions, FsStatFs, FsTimestamp,
    };
    use storage_core::StorageError;

    struct MockFatVolume {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        dirs: Mutex<Vec<String>>,
        unlink_results: Mutex<Vec<Result<(), FsError>>>,
        unlink_calls: Mutex<Vec<String>>,
    }

    impl core::fmt::Debug for MockFatVolume {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("MockFatVolume").finish_non_exhaustive()
        }
    }

    impl MockFatVolume {
        fn new() -> Self {
            Self {
                files: Mutex::new(BTreeMap::new()),
                dirs: Mutex::new(alloc::vec![String::new()]),
                unlink_results: Mutex::new(Vec::new()),
                unlink_calls: Mutex::new(Vec::new()),
            }
        }

        fn insert_file(&self, rel: &str, bytes: &[u8]) {
            self.files.lock().insert(rel.to_string(), bytes.to_vec());
        }

        fn read_file(&self, rel: &str) -> Option<Vec<u8>> {
            self.files.lock().get(rel).cloned()
        }

        fn push_unlink_result(&self, res: Result<(), FsError>) {
            self.unlink_results.lock().push(res);
        }

        fn take_unlink_calls(&self) -> Vec<String> {
            core::mem::take(&mut *self.unlink_calls.lock())
        }
    }

    impl FsVolume for MockFatVolume {
        fn capabilities(&self) -> FsCapabilities {
            FsCapabilities {
                read_only: false,
                case_policy: CasePolicy::AsciiInsensitive,
                supports_symlinks: false,
                supports_hardlinks: false,
                supports_unlink_while_open: false,
                supports_sparse: false,
                supports_nt_attrs: false,
                supports_streams: false,
                supports_share_modes: false,
                max_name_len: 255,
            }
        }

        fn is_immutable(&self) -> bool {
            false
        }

        fn canonical_key(&self, path: &str) -> Result<String, FsError> {
            Ok(path.to_ascii_lowercase())
        }

        fn metadata(&self, path: &str) -> Result<FsMetadata, FsError> {
            let zero = FsTimestamp { secs: 0, nanos: 0 };
            if self.dirs.lock().iter().any(|d| d == path) {
                return Ok(FsMetadata {
                    node_id: 1,
                    kind: FsNodeKind::Directory,
                    len: 0,
                    allocation_size: 0,
                    nlink: 1,
                    mode: 0o040755,
                    uid: 0,
                    gid: 0,
                    dos_attrs: 0,
                    atime: zero,
                    mtime: zero,
                    ctime: zero,
                    crtime: zero,
                });
            }
            if let Some(bytes) = self.files.lock().get(path) {
                return Ok(FsMetadata {
                    node_id: 2,
                    kind: FsNodeKind::File,
                    len: bytes.len() as u64,
                    allocation_size: bytes.len() as u64,
                    nlink: 1,
                    mode: 0o100644,
                    uid: 0,
                    gid: 0,
                    dos_attrs: 0,
                    atime: zero,
                    mtime: zero,
                    ctime: zero,
                    crtime: zero,
                });
            }
            Err(FsError::NotFound)
        }

        fn read_dir(&self, _path: &str) -> Result<Vec<FsDirEntry>, FsError> {
            Err(FsError::Unsupported)
        }

        fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
            let files = self.files.lock();
            let data = files.get(path).ok_or(FsError::NotFound)?;
            let start = offset as usize;
            if start >= data.len() {
                return Ok(0);
            }
            let n = out.len().min(data.len() - start);
            out[..n].copy_from_slice(&data[start..start + n]);
            Ok(n)
        }

        fn write_at(&self, _path: &str, _offset: u64, _data: &[u8]) -> Result<(usize, u64), FsError> {
            Err(FsError::Unsupported)
        }

        fn open_prepare(&self, path: &str, opts: FsOpenOptions) -> Result<FsMetadata, FsError> {
            if opts.create {
                self.files.lock().entry(path.to_string()).or_default();
            }
            self.metadata(path)
        }

        fn truncate(&self, _path: &str, _len: u64) -> Result<u64, FsError> {
            Err(FsError::Unsupported)
        }

        fn mkdir(&self, path: &str) -> Result<(), FsError> {
            let mut dirs = self.dirs.lock();
            if dirs.iter().any(|d| d == path) {
                return Err(FsError::AlreadyExists);
            }
            dirs.push(path.to_string());
            Ok(())
        }

        fn unlink(&self, path: &str) -> Result<(), FsError> {
            self.unlink_calls.lock().push(path.to_string());
            let mut results = self.unlink_results.lock();
            if !results.is_empty() {
                return results.remove(0);
            }
            if self.files.lock().remove(path).is_some() {
                Ok(())
            } else {
                Err(FsError::NotFound)
            }
        }

        fn rmdir(&self, _path: &str) -> Result<(), FsError> {
            Err(FsError::Unsupported)
        }

        fn rename(
            &self,
            old_path: &str,
            new_path: &str,
            replace_existing: bool,
            no_replace: bool,
        ) -> Result<(), FsError> {
            let mut files = self.files.lock();
            if !files.contains_key(old_path) {
                return Err(FsError::NotFound);
            }
            if files.contains_key(new_path) && (no_replace || !replace_existing) {
                return Err(FsError::AlreadyExists);
            }
            let data = files.remove(old_path).unwrap();
            files.insert(new_path.to_string(), data);
            Ok(())
        }

        fn flush(&self) -> Result<(), FsError> {
            Ok(())
        }

        fn statfs(&self) -> Result<FsStatFs, FsError> {
            Err(FsError::Unsupported)
        }
    }

    #[test]
    fn fat_unlink_while_open_parks_orphan_and_preserves_recreated_file() {
        let vol = Arc::new(MockFatVolume::new());
        let seq = AtomicU64::new(1);
        vol.insert_file("data.txt", b"old-unlinked");
        // Seed a colliding orphan name at seq=1 to verify EEXIST retry picks seq=2.
        vol.mkdir(storage_fat::ORPHAN_DIR_NAME).unwrap();
        let colliding = format!(
            "{}/{}",
            storage_fat::ORPHAN_DIR_NAME,
            storage_fat::format_orphan_name(1)
        );
        vol.insert_file(&colliding, b"existing-orphan");

        let parked = park_target_as_orphan(
            &*vol,
            None,
            7,
            CasePolicy::AsciiInsensitive,
            "/partitions/C",
            "data.txt",
            &seq,
        )
        .expect("park should skip EEXIST and succeed");
        let expected_rel = format!(
            "{}/{}",
            storage_fat::ORPHAN_DIR_NAME,
            storage_fat::format_orphan_name(2)
        );
        assert_eq!(parked.rel, expected_rel);
        assert_eq!(parked.abs, format!("/partitions/C/{expected_rel}"));
        assert!(vol.read_file("data.txt").is_none());
        assert_eq!(vol.read_file(&parked.rel).as_deref(), Some(b"old-unlinked".as_slice()));

        // Recreate a brand-new file at the original path before closing the old handle.
        vol.insert_file("data.txt", b"brand-new");

        let mut queue = OrphanReclaimQueue::new();
        let id = queue
            .enqueue_or_merge(PendingOrphanReclaim::unlink_pending(
                7,
                1,
                parked.key.clone(),
                Some(parked.parent_key.clone()),
                parked.rel.clone(),
                true,
                0,
                0,
                10,
                vol.clone(),
            ))
            .unwrap();
        let claimed = queue.claim_due(10).expect("entry must be due");
        assert_eq!(claimed.id, id);
        let outcome = execute_reclaim_step(
            &claimed,
            |_| Ok(()),
            |_| DrainStepResult::Ok,
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            outcome,
            ReclaimStepOutcome::Reclaimed {
                vanished_non_parked: false
            }
        );
        assert!(queue.settle_success(claimed.id).is_some());
        assert!(queue.is_empty());
        assert!(vol.read_file(&parked.rel).is_none());
        assert_eq!(vol.read_file("data.txt").as_deref(), Some(b"brand-new".as_slice()));
        assert_eq!(vol.take_unlink_calls(), alloc::vec![expected_rel]);
    }

    #[test]
    fn dirty_drain_error_blocks_unlink_and_retains_custody() {
        let vol = Arc::new(MockFatVolume::new());
        let orphan_rel = format!(
            "{}/{}",
            storage_fat::ORPHAN_DIR_NAME,
            storage_fat::format_orphan_name(9)
        );
        vol.insert_file(&orphan_rel, b"dirty");
        let key = cache_key_for_mount(3, CasePolicy::AsciiInsensitive, &orphan_rel);
        let mut queue = OrphanReclaimQueue::new();
        let id = queue
            .enqueue_or_merge(PendingOrphanReclaim::drain_pending(
                3,
                1,
                key.clone(),
                None,
                orphan_rel.clone(),
                true,
                false,
                true,
                true,
                0,
                0,
                100,
                vol.clone(),
            ))
            .unwrap();
        assert!(queue.blocks_path(&key));

        let claimed = queue.claim_due(100).unwrap();
        let outcome = execute_reclaim_step(
            &claimed,
            |_| Ok(()),
            |_| DrainStepResult::Err(EIO),
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            outcome,
            ReclaimStepOutcome::Retry {
                phase: ReclaimPhase::DrainPending,
                needs_shared_flush: false,
                needs_dirty_drain: true,
                needs_unlink: true,
                errno: EIO,
            }
        );
        assert!(vol.take_unlink_calls().is_empty(), "drain error must never unlink");
        assert!(vol.read_file(&orphan_rel).is_some());

        let failures = queue
            .settle_retry(id, ReclaimPhase::DrainPending, false, true, true, EIO, 100)
            .expect("custody retained");
        assert_eq!(failures, 1);
        assert!(queue.claim_due(100 + RECLAIM_BACKOFF_INITIAL_NS - 1).is_none());

        let retry = queue
            .claim_due(100 + RECLAIM_BACKOFF_INITIAL_NS)
            .expect("due after backoff");
        let outcome = execute_reclaim_step(
            &retry,
            |_| Ok(()),
            |_| DrainStepResult::Ok,
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            outcome,
            ReclaimStepOutcome::Reclaimed {
                vanished_non_parked: false
            }
        );
        assert!(queue.settle_success(retry.id).is_some());
        assert!(vol.read_file(&orphan_rel).is_none());
        assert!(queue.is_empty());
    }

    #[test]
    fn transient_unlink_error_retries_and_not_found_completes_cleanly() {
        let vol = Arc::new(MockFatVolume::new());
        let orphan_rel = format!(
            "{}/{}",
            storage_fat::ORPHAN_DIR_NAME,
            storage_fat::format_orphan_name(11)
        );
        vol.insert_file(&orphan_rel, b"payload");
        vol.push_unlink_result(Err(FsError::Io(StorageError::DeviceFault)));
        vol.push_unlink_result(Err(FsError::Io(StorageError::DeviceFault)));
        let key = cache_key_for_mount(4, CasePolicy::AsciiInsensitive, &orphan_rel);
        let mut queue = OrphanReclaimQueue::new();
        let id = queue
            .enqueue_or_merge(PendingOrphanReclaim::drain_pending(
                4,
                2,
                key,
                None,
                orphan_rel.clone(),
                true,
                false,
                true,
                true,
                0,
                0,
                0,
                vol.clone(),
            ))
            .unwrap();

        let mut drain_calls = 0usize;
        let c1 = queue.claim_due(0).unwrap();
        let out1 = execute_reclaim_step(
            &c1,
            |_| Ok(()),
            |_| {
                drain_calls += 1;
                DrainStepResult::Ok
            },
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(drain_calls, 1);
        assert_eq!(
            out1,
            ReclaimStepOutcome::Retry {
                phase: ReclaimPhase::UnlinkPending,
                needs_shared_flush: false,
                needs_dirty_drain: false,
                needs_unlink: true,
                errno: EIO,
            }
        );
        assert_eq!(
            queue.settle_retry(id, ReclaimPhase::UnlinkPending, false, false, true, EIO, 0),
            Some(1)
        );

        let t2 = reclaim_backoff_ns(1);
        let c2 = queue.claim_due(t2).unwrap();
        let out2 = execute_reclaim_step(
            &c2,
            |_| Ok(()),
            |_| {
                drain_calls += 1;
                DrainStepResult::Ok
            },
            |item| item.volume.unlink(&item.rel_path),
        );
        // Once DrainPending succeeded, UnlinkPending retries do not re-drain.
        assert_eq!(drain_calls, 1);
        assert!(matches!(out2, ReclaimStepOutcome::Retry { phase: ReclaimPhase::UnlinkPending, .. }));
        assert_eq!(
            queue.settle_retry(id, ReclaimPhase::UnlinkPending, false, false, true, EIO, t2),
            Some(2)
        );

        let t3 = t2 + reclaim_backoff_ns(2);
        let c3 = queue.claim_due(t3).unwrap();
        let out3 = execute_reclaim_step(
            &c3,
            |_| Ok(()),
            |_| DrainStepResult::Ok,
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            out3,
            ReclaimStepOutcome::Reclaimed {
                vanished_non_parked: false
            }
        );
        assert!(queue.settle_success(id).is_some());
        assert!(vol.read_file(&orphan_rel).is_none());

        // NotFound on an already-parked orphan is terminal success.
        let orphan_missing = format!(
            "{}/{}",
            storage_fat::ORPHAN_DIR_NAME,
            storage_fat::format_orphan_name(12)
        );
        let id2 = queue
            .enqueue_or_merge(PendingOrphanReclaim::unlink_pending(
                4,
                2,
                cache_key_for_mount(4, CasePolicy::AsciiInsensitive, &orphan_missing),
                None,
                orphan_missing,
                true,
                0,
                0,
                t3,
                vol,
            ))
            .unwrap();
        let c4 = queue.claim_due(t3).unwrap();
        let out4 = execute_reclaim_step(
            &c4,
            |_| Ok(()),
            |_| DrainStepResult::Ok,
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            out4,
            ReclaimStepOutcome::Reclaimed {
                vanished_non_parked: false
            }
        );
        assert!(queue.settle_success(id2).is_some());
        assert!(queue.is_empty());
    }

    #[test]
    fn shared_flush_error_is_retained_and_retried_without_blocking_live_path() {
        let vol = Arc::new(MockFatVolume::new());
        let key = cache_key_for_mount(5, CasePolicy::AsciiInsensitive, "shared.bin");
        let mut queue = OrphanReclaimQueue::new();
        let id = queue
            .enqueue_or_merge(PendingOrphanReclaim::drain_pending(
                5,
                1,
                key.clone(),
                None,
                "shared.bin".to_string(),
                false,
                true,
                false,
                false,
                0,
                0,
                50,
                vol.clone(),
            ))
            .unwrap();
        assert!(
            !queue.blocks_path(&key),
            "shared flush retry for a live file must not hide the path"
        );

        let c1 = queue.claim_due(50).unwrap();
        let out1 = execute_reclaim_step(
            &c1,
            |_| Err(EIO),
            |_| DrainStepResult::Ok,
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            out1,
            ReclaimStepOutcome::Retry {
                phase: ReclaimPhase::DrainPending,
                needs_shared_flush: true,
                needs_dirty_drain: false,
                needs_unlink: false,
                errno: EIO,
            }
        );
        assert!(vol.take_unlink_calls().is_empty());
        assert_eq!(
            queue.settle_retry(id, ReclaimPhase::DrainPending, true, false, false, EIO, 50),
            Some(1)
        );

        let c2 = queue.claim_due(50 + reclaim_backoff_ns(1)).unwrap();
        let out2 = execute_reclaim_step(
            &c2,
            |_| Ok(()),
            |_| DrainStepResult::Ok,
            |item| item.volume.unlink(&item.rel_path),
        );
        assert_eq!(
            out2,
            ReclaimStepOutcome::Reclaimed {
                vanished_non_parked: false
            }
        );
        assert!(queue.settle_success(id).is_some());
        assert!(queue.is_empty());
    }

    #[test]
    fn queue_deduplicates_retains_generation_and_caps_backoff() {
        let vol = Arc::new(MockFatVolume::new());
        let mut queue = OrphanReclaimQueue::new();
        let key = cache_key_for_mount(1, CasePolicy::AsciiInsensitive, "a");
        let id1 = queue
            .enqueue_or_merge(PendingOrphanReclaim::unlink_pending(
                1, 10, key.clone(), None, "a".to_string(), true, 0, 0, 200, vol.clone(),
            ))
            .unwrap();
        let id2 = queue
            .enqueue_or_merge(PendingOrphanReclaim::drain_pending(
                1, 10, key.clone(), None, "a".to_string(), true, false, true, true, 1, EIO, 50, vol.clone(),
            ))
            .unwrap();
        assert_eq!(id1, id2);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.next_due_ns(), Some(50));

        let stale_key = cache_key_for_mount(1, CasePolicy::AsciiInsensitive, "old");
        queue
            .enqueue_or_merge(PendingOrphanReclaim::unlink_pending(
                1, 9, stale_key, None, "old".to_string(), true, 0, 0, 1, vol,
            ))
            .unwrap();
        queue.retain_generation(10);
        assert_eq!(queue.len(), 1);
        assert!(queue.blocks_path(&key));

        assert_eq!(reclaim_backoff_ns(0), 0);
        assert_eq!(reclaim_backoff_ns(1), RECLAIM_BACKOFF_INITIAL_NS);
        assert_eq!(reclaim_backoff_ns(2), RECLAIM_BACKOFF_INITIAL_NS * 2);
        assert_eq!(reclaim_backoff_ns(100), RECLAIM_BACKOFF_MAX_NS);
    }
}
