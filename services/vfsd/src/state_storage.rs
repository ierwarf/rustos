// SPDX-License-Identifier: MIT

use super::state_checkpoint::VfsCheckpointMirror;
use super::storage_owner;
use super::{
    block, call_rootd_charge_and_checkpoint_batch, checkpoint_handle_key, checkpoint_handle_record,
    checkpoint_suboperation, clean_cache, close_fd, debug_line, devmgrd, duplicate_snapshot_fd,
    early_system, format_kernel_proc_snapshot, insert_proc_snapshot, is_input_device_node,
    online_cpu_mask, read_proc_snapshot_range, shared_frames, tmpfs_clock, volume_watch,
    AttrTarget, DirEntry, ExecutableSnapshot, Metadata, RemoteHandle, RemoteKind,
    RootdCheckpointTransport, VfsState, EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EINVAL, EIO, EISDIR,
    ELOOP, ENODEV, ENOENT, ENOEXEC, ENOMEM, ENOTDIR, ENXIO, EOPNOTSUPP, EOVERFLOW, EPERM, EROFS,
    ESTALE, EXDEV, EXECUTABLE_SNAPSHOT_CACHE_BUDGET_BYTES, O_DIRECTORY,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use super::block::BootBlockDevice;
use core::str;
use super::devmgrd::devmgrd_dir_entries;
use rustos_svc_runtime::ipc;
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    VfsExecutableSnapshotRequest, VfsFileIdentityWire, VfsIpcRequest, VfsStatFsWire,
    PRODUCT_MILESTONE_BOOTSTRAP_EXECUTABLE_SNAPSHOT_SEALED, SERVICE_CHECKPOINT_VALUE_CAPACITY,
    VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION, VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
    VFS_EXECUTABLE_SNAPSHOT_OP_OPEN, VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
    VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME, VFS_IPC_OP_FCNTL, VFS_IPC_OP_INOTIFY_INIT,
    VFS_IPC_OP_OPENAT, VFS_IPC_OP_PREAD64, VFS_IPC_PATH_CAPACITY,
};
use super::snapshot_output::ExecutableSnapshotOpen;
use storage_core::fs::{FsCreateAttrs, FsNodeKind, FsOpenOptions, FsTimestamp};
use super::storage_owner::{
    lock_vfs_storage, next_executable_snapshot_request_id, ExecutableSnapshotAdmission,
    ExecutableSnapshotPlan, ImmutableFatReadLease, ReadResolveEntry, VfsStorage,
};
use super::util::{encode_dirent_into, is_at_fdcwd, map_fat_error, normalize_absolute_path, path_inode};
use vfsd::checkpoint_wire::copy_file_cache_range;
use vfsd::mount_table::{
    cache_key_for_mount, parent_rel_path, read_volume_file_to_vec, CacheKey, OpenNodeState,
    SharedBlockDevice,
};
use vfsd::{
    cacheable_metadata_errno, executable_snapshot_marker, executable_snapshot_resolution_base,
    should_materialize_file_cache, ExecutableSnapshotBacking, FILE_BYTES_CACHE_BUDGET_BYTES,
    VFSD_OPEN_CHECKPOINT_VERSION, VFSD_OPEN_MUTATION_OPEN,
};

use rustos_user_abi::syscall::{
    ProductExecutableSnapshotEvidence, VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT,
    VFS_PREAD_HINT_SEQUENTIAL,
};
use vfsd::read_ahead::ReadAheadWindow;

static DATA_FAT_MOUNTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Whether `path` lies inside an admitted FAT data drive (`C:` after dirty
/// recovery, or any mounted lettered drive). These paths exclude `/proc` and
/// tmpfs only AFTER symlink expansion. FAT links can cross mount boundaries.
fn on_admitted_data_drive(path: &str) -> bool {
    (DATA_FAT_MOUNTED.load(core::sync::atomic::Ordering::Acquire)
        && path.starts_with("/partitions/C/"))
        || vfsd::drive_letters::on_lettered_data_drive(path)
}

pub(super) static SHARED_PATH_FILES: spin::Mutex<vfsd::tmpfs::SharedPathStore<CacheKey>> =
    spin::Mutex::new(vfsd::tmpfs::SharedPathStore::new());

/// Mirrors whether `SHARED_PATH_FILES` may hold any entry so `open`, `read`,
/// `pwrite`, `stat`, and demoted `fsync-worker` calls skip the spinlock when
/// no `MAP_SHARED` file backing is active.
///
/// Protocol: mutations (`insert`, `remove`, `rename`) and clearing this flag
/// back to `false` occur only while `VFS_STORAGE` is held; `flush` reads it
/// without `VFS_STORAGE` and never stores `false`.
static SHARED_PATH_FILES_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Tracks whether Ring 0 clean-cache dirty pages may exist so `fsync` and
/// `rename` skip `DRAIN_GATE`, the 256 KiB staging resize, and the
/// `OP_DRAIN_DIRTY` broker syscall when no writable binding is registered and
/// every retired binding has already been verified drained.
///
/// Ordering protocol:
/// - On insert into `dirty_keys`: increment `DIRTY_KEYS_COUNT` (`Release`).
/// - On removal/clear from `dirty_keys` (or `retire_all` when writable bound):
///   increment `DIRTY_RETIRE_SEQ` (`AcqRel`) BEFORE decrementing/zeroing
///   `DIRTY_KEYS_COUNT` (`AcqRel`/`Release`).
/// - Readers check `DIRTY_KEYS_COUNT` (`Acquire`) FIRST, then compare
///   `DIRTY_RETIRE_SEQ` vs `DIRTY_VERIFIED_SEQ` (`Acquire`). Seeing count == 0
///   synchronizes-with the removal and guarantees observing its bumped
///   `DIRTY_RETIRE_SEQ`.
/// - Global drains capture `retired_before = DIRTY_RETIRE_SEQ.load(Acquire)`
///   before calling `OP_DRAIN_DIRTY` and advance `DIRTY_VERIFIED_SEQ` with
///   `fetch_max(retired_before, Release)` only after `drain_dirty` returns `Ok(())`.
static DIRTY_KEYS_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static DIRTY_RETIRE_SEQ: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static DIRTY_VERIFIED_SEQ: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Monotonic sequence bumped on every path/file mutation in `invalidate_path_exact`
/// so off-lock non-mapped `shared_backing` populates detect concurrent writes
/// (including same-length, same-second overwrites) before publishing.
static NON_MAPPED_WRITE_SEQ: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Maximum `file_bytes_cache` entry cloned into an off-lock `shared_backing`
/// populate; larger files stream directly off-lock via `read_mapped_at_tracked`.
const SHARED_BACKING_CACHE_CLONE_MAX_BYTES: u64 = 8 * 1024 * 1024;

#[inline]
fn dirty_drain_might_have_pages() -> bool {
    if !clean_cache::has_writable_bound() {
        return false;
    }
    if DIRTY_KEYS_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0 {
        return true;
    }
    let retired = DIRTY_RETIRE_SEQ.load(core::sync::atomic::Ordering::Acquire);
    let verified = DIRTY_VERIFIED_SEQ.load(core::sync::atomic::Ordering::Acquire);
    retired != verified
}

#[inline]
fn record_dirty_drain_verified(retired_before: u64) {
    DIRTY_VERIFIED_SEQ.fetch_max(retired_before, core::sync::atomic::Ordering::Release);
}

#[inline]
fn with_active_shared_path_files<R>(
    mount_generation: u64,
    f: impl FnOnce(&mut vfsd::tmpfs::SharedPathStore<CacheKey>) -> R,
) -> Option<R> {
    if !SHARED_PATH_FILES_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        return None;
    }
    let mut shared = SHARED_PATH_FILES.lock();
    shared.sync_generation(mount_generation);
    let result = f(&mut shared);
    if shared.is_empty() {
        SHARED_PATH_FILES_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
    }
    Some(result)
}

pub(super) fn shared_path_files_has_key(key: &CacheKey, mount_generation: u64) -> bool {
    with_active_shared_path_files(mount_generation, |shared| shared.contains(key))
        .unwrap_or(false)
}

pub(super) type PendingOrphanReclaimItem =
    vfsd::orphan_reclaim::PendingOrphanReclaim<alloc::sync::Arc<dyn storage_core::fs::FsVolume>>;

/// Lock-free mirrors of `VfsStorage::pending_orphan_reclaims` so the receive
/// loop pays one `Acquire` load when no close/orphan cleanup is pending.
/// Updated only while `VFS_STORAGE` is held.
static PENDING_ORPHAN_RECLAIMS_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static PENDING_ORPHAN_RECLAIMS_NEXT_DUE_NS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);
static RECLAIM_DIAG_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static UNPIN_DIAG_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[inline]
fn sync_pending_orphan_reclaim_atomics(
    queue: &vfsd::orphan_reclaim::OrphanReclaimQueue<
        alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    >,
) {
    let len = queue.len();
    let next_due = queue.next_due_ns().unwrap_or(u64::MAX);
    // Publish next_due before len so a reader seeing len > 0 sees an initialized due time.
    PENDING_ORPHAN_RECLAIMS_NEXT_DUE_NS.store(next_due, core::sync::atomic::Ordering::Release);
    PENDING_ORPHAN_RECLAIMS_COUNT.store(len, core::sync::atomic::Ordering::Release);
}

#[inline]
pub(super) fn has_pending_orphan_reclaims() -> bool {
    PENDING_ORPHAN_RECLAIMS_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// Timeout in milliseconds until the next pending orphan reclaim is due, or
/// `None` when the queue is empty. Clamped to `[1, 5_000]` so idle retries
/// neither busy-poll nor exceed bounded receive limits.
pub(super) fn next_pending_orphan_reclaim_wait_ms(now_ns: u64) -> Option<u64> {
    if PENDING_ORPHAN_RECLAIMS_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    let next_due = PENDING_ORPHAN_RECLAIMS_NEXT_DUE_NS.load(core::sync::atomic::Ordering::Acquire);
    if next_due == u64::MAX {
        return Some(1_000);
    }
    let remaining_ns = next_due.saturating_sub(now_ns);
    let ms = remaining_ns.div_ceil(1_000_000);
    Some(ms.clamp(1, 5_000))
}

#[inline]
fn reclaim_diag_due() -> bool {
    let n = RECLAIM_DIAG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    vfsd::orphan_reclaim::diagnostic_due(n)
}

struct SharedBackingPopulatePlan {
    key: CacheKey,
    rel_path: String,
    volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    mapped: Option<(
        alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
        alloc::sync::Arc<storage_core::file_io::FileReadMap>,
    )>,
    cached_bytes: Option<Vec<u8>>,
    meta: storage_core::fs::FsMetadata,
    mount_generation: u64,
    dvm_storage_epoch: u64,
    write_seq: u64,
}

enum SharedBackingPlan {
    Ready(storage_core::fs::FsSharedBacking),
    Populate(SharedBackingPopulatePlan),
}

enum SharedBackingCommit {
    Ready(
        storage_core::fs::FsSharedBacking,
        Option<alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>>,
    ),
    Retry(Option<alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>>),
    Error(i32, Option<alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>>),
}

/// Resolves and populates a `MAP_SHARED` file backing without holding
/// `VFS_STORAGE` or `SHARED_PATH_FILES` across memfd creation, `storaged`
/// reads, or memfd writes. Revalidates generation, dirty state, pending unlink,
/// and map/metadata currency under `VFS_STORAGE` before publishing.
pub(super) fn shared_backing_path_unlocked(
    abs_path: &str,
    writable: bool,
) -> Result<storage_core::fs::FsSharedBacking, i32> {
    const MAX_ATTEMPTS: usize = 4;
    for _attempt in 0..MAX_ATTEMPTS {
        let plan = match storage_owner::run_with_drain_retry(|storage, drain_held| {
            storage.plan_shared_backing_path(abs_path, writable, drain_held)
        })? {
            SharedBackingPlan::Ready(backing) => return Ok(backing),
            SharedBackingPlan::Populate(plan) => plan,
        };

        let populate_res = if let Some(cached) = plan.cached_bytes.as_deref() {
            vfsd::tmpfs::populate_shared_frames(
                plan.meta.len,
                shared_frames::create_memfd_frames,
                |offset, output| {
                    let start = usize::try_from(offset)
                        .map_err(|_| storage_core::fs::FsError::InvalidInput)?;
                    let end = start.saturating_add(output.len()).min(cached.len());
                    if start >= end {
                        return Ok(0);
                    }
                    let n = end - start;
                    output[..n].copy_from_slice(&cached[start..end]);
                    Ok(n)
                },
            )
            .map_err(vfsd::map_fs_error)
        } else {
            vfsd::tmpfs::populate_shared_frames(
                plan.meta.len,
                shared_frames::create_memfd_frames,
                |offset, output| {
                    if let Some((rms, map)) = &plan.mapped {
                        rms.read_mapped_at_tracked(map, offset, output)
                            .map(|outcome| outcome.bytes)
                            .map_err(|error| match error {
                                storage_core::file_io::RangeError::Stale => {
                                    storage_core::fs::FsError::Busy
                                }
                                storage_core::file_io::RangeError::Io(io) => {
                                    storage_core::fs::FsError::Io(io)
                                }
                                _ => storage_core::fs::FsError::Io(
                                    storage_core::StorageError::DeviceFault,
                                ),
                            })
                    } else {
                        plan.volume.read_at(&plan.rel_path, offset, output)
                    }
                },
            )
            .map_err(vfsd::map_fs_error)
        };
        let frames = match populate_res {
            Ok(frames) => frames,
            Err(EBUSY) if plan.mapped.is_some() => continue,
            Err(errno) => return Err(errno),
        };

        let commit = {
            let mut storage = lock_vfs_storage();
            storage.commit_shared_backing_path(&plan, frames, writable)
        };
        match commit {
            SharedBackingCommit::Ready(backing, unused) => {
                drop(unused);
                return Ok(backing);
            }
            SharedBackingCommit::Retry(unused) => {
                drop(unused);
                continue;
            }
            SharedBackingCommit::Error(errno, unused) => {
                drop(unused);
                return Err(errno);
            }
        }
    }
    Err(EAGAIN)
}

enum DirtyWriteMapDelta {
    None,
    Insert(alloc::sync::Arc<storage_core::file_io::FileReadMap>),
    Remove,
}

/// Drains all Ring 0 dirty pages while the caller already holds `DRAIN_GATE`
/// and does not hold [`lock_vfs_storage`].
pub(super) fn drain_dirty_all_with_gate_held(staging: &mut Vec<u8>) -> Result<(), i32> {
    if !dirty_drain_might_have_pages() {
        return Ok(());
    }
    let retired_before = DIRTY_RETIRE_SEQ.load(core::sync::atomic::Ordering::Acquire);
    clean_cache::drain_dirty(0, 0, false, staging, flush_dirty_batch_unlocked)?;
    record_dirty_drain_verified(retired_before);
    Ok(())
}

/// Drains all Ring 0 dirty pages without holding [`lock_vfs_storage`] across
/// broker syscalls (`OP_DRAIN_DIRTY` / `OP_ACK_DIRTY`) or storage writeback.
/// Serialized by `DRAIN_GATE` so two drains can never reorder writes to the
/// same file.
pub(super) fn drain_dirty_all_unlocked(staging: &mut Vec<u8>) -> Result<(), i32> {
    if !dirty_drain_might_have_pages() {
        return Ok(());
    }
    let _drain = storage_owner::lock_drain_gate();
    drain_dirty_all_with_gate_held(staging)
}

/// Flushes shared-mapping dirty pages for `object_id` without holding
/// `VFS_STORAGE` across chunked memfd writeback or `FsVolume::flush`.
pub(super) fn sync_shared_backing_by_object_unlocked(object_id: u64) -> Result<(), i32> {
    if !SHARED_PATH_FILES_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    let targets = {
        let storage = lock_vfs_storage();
        let mount_gen = storage.mount_generation;
        with_active_shared_path_files(mount_gen, |shared| {
            let mut out = Vec::new();
            for key in shared.matching_keys_by_object_id(object_id) {
                if let Some(entry) = storage.mounts.by_id(key.0) {
                    out.push((key, entry.volume.clone()));
                }
            }
            (mount_gen, out)
        })
    };
    let Some((mount_gen, targets)) = targets else {
        return Ok(());
    };
    if targets.is_empty() {
        return Ok(());
    }
    let mut shared = SHARED_PATH_FILES.lock();
    shared.sync_generation(mount_gen);
    for (key, volume) in targets {
        shared
            .flush_entry(&key, &*volume)
            .map_err(vfsd::map_fs_error)?;
    }
    Ok(())
}

/// Writes any shared-mapping dirty pages and issues `FsVolume::flush` for
/// `key` without holding [`lock_vfs_storage`].
pub(super) fn flush_shared_entry_for_key(
    key: &CacheKey,
    mount_generation: u64,
    volume: &dyn storage_core::fs::FsVolume,
) -> Result<(), i32> {
    if !SHARED_PATH_FILES_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    let mut shared = SHARED_PATH_FILES.lock();
    shared.sync_generation(mount_generation);
    shared
        .flush_entry(key, volume)
        .map_err(vfsd::map_fs_error)
}

/// Writes any shared-mapping dirty pages for `key` into `volume` without
/// holding [`lock_vfs_storage`] and without issuing a duplicate
/// `FsVolume::flush`.
pub(super) fn flush_shared_entry_data_for_key(
    key: &CacheKey,
    mount_generation: u64,
    volume: &dyn storage_core::fs::FsVolume,
) -> Result<(), i32> {
    if !SHARED_PATH_FILES_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    let mut shared = SHARED_PATH_FILES.lock();
    shared.sync_generation(mount_generation);
    shared
        .flush_entry_data(key, volume)
        .map_err(vfsd::map_fs_error)
}

fn flush_dirty_batch_unlocked(
    descs: &[rustos_user_abi::syscall::RustosVfsCleanDirtyEntry],
    data: &[u8],
) -> Result<(), i32> {
    struct PlannedRun {
        mount_id: u64,
        rel_path: String,
        key: CacheKey,
        rms: Option<alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
        wmap: Option<alloc::sync::Arc<storage_core::file_io::FileReadMap>>,
        offset: u64,
        slice_start: usize,
        slice_end: usize,
    }

    let mut runs = Vec::new();
    {
        let storage = lock_vfs_storage();
        if !vfsd::dirty_drain_targets_known(descs, |entry| {
            storage
                .dirty_targets
                .get(&(entry.volume, entry.object))
                .is_some_and(|(mount, _, _)| storage.mounts.by_id(*mount).is_some())
        }) {
            return Err(ESTALE);
        }
        let mut i = 0usize;
        while i < descs.len() {
            let first = descs[i];
            let mut end_idx = i;
            while end_idx + 1 < descs.len() {
                let prev = descs[end_idx];
                let next = descs[end_idx + 1];
                if next.volume == first.volume
                    && next.object == first.object
                    && prev.valid_bytes == 4096
                    && next.page_index == prev.page_index + 1
                {
                    end_idx += 1;
                } else {
                    break;
                }
            }
            let last = descs[end_idx];
            let (mount_id, rel_path, key) = storage
                .dirty_targets
                .get(&(first.volume, first.object))
                .cloned()
                .ok_or(ESTALE)?;
            let mount = storage.mounts.by_id(mount_id).ok_or(ESTALE)?;
            let wmap = storage.write_maps.get(&key).cloned();
            runs.push(PlannedRun {
                mount_id,
                rel_path,
                key,
                rms: mount.read_map_source.clone(),
                volume: mount.volume.clone(),
                wmap,
                offset: first.page_index * 4096,
                slice_start: i * 4096,
                slice_end: end_idx * 4096 + last.valid_bytes as usize,
            });
            i = end_idx + 1;
        }
    }

    let mut deltas: Vec<(u64, CacheKey, DirtyWriteMapDelta)> = Vec::with_capacity(runs.len());
    if !runs.is_empty() {
        NON_MAPPED_WRITE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    let mut write_err: Option<i32> = None;
    for run in runs {
        let slice = &data[run.slice_start..run.slice_end];
        let mut delta = DirtyWriteMapDelta::None;
        let mut wrote = false;
        if let Some(rms) = &run.rms {
            let mut active_wmap = run.wmap;
            if active_wmap.is_none() {
                if let Ok(wmap) =
                    rms.plan_write_map(&run.rel_path, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                {
                    let arc = alloc::sync::Arc::new(wmap);
                    delta = DirtyWriteMapDelta::Insert(arc.clone());
                    active_wmap = Some(arc);
                }
            }
            if let Some(wmap) = active_wmap {
                match rms.write_mapped_at_drained(&wmap, run.offset, slice) {
                    Ok(bytes) => {
                        if let Err(errno) = vfsd::dirty_drain_exact_write(bytes, slice.len()) {
                            write_err = Some(errno);
                            deltas.push((run.mount_id, run.key, delta));
                            break;
                        }
                        wrote = true;
                    }
                    Err(storage_core::file_io::RangeError::Stale) => {
                        delta = DirtyWriteMapDelta::Remove;
                        if let Ok(wmap2) = rms.plan_write_map(
                            &run.rel_path,
                            vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                        ) {
                            if let Ok(bytes) =
                                rms.write_mapped_at_drained(&wmap2, run.offset, slice)
                            {
                                if let Err(errno) =
                                    vfsd::dirty_drain_exact_write(bytes, slice.len())
                                {
                                    write_err = Some(errno);
                                    deltas.push((run.mount_id, run.key, delta));
                                    break;
                                }
                                wrote = true;
                            }
                            delta = DirtyWriteMapDelta::Insert(alloc::sync::Arc::new(wmap2));
                        }
                    }
                    Err(storage_core::file_io::RangeError::Invalid) => {
                        delta = DirtyWriteMapDelta::Remove;
                    }
                    Err(err) => {
                        write_err = Some(map_range_error(err));
                        deltas.push((run.mount_id, run.key, delta));
                        break;
                    }
                }
            }
        }
        if !wrote {
            match run
                .volume
                .write_at(&run.rel_path, run.offset, slice)
                .map_err(vfsd::map_fs_error)
                .and_then(|(bytes, _)| vfsd::dirty_drain_exact_write(bytes, slice.len()))
            {
                Ok(()) => {}
                Err(errno) => {
                    write_err = Some(errno);
                    deltas.push((run.mount_id, run.key, delta));
                    break;
                }
            }
        }
        deltas.push((run.mount_id, run.key, delta));
    }

    if !deltas.is_empty() {
        let mut storage = lock_vfs_storage();
        for (mount_id, key, delta) in deltas {
            if storage.mounts.by_id(mount_id).is_some() {
                match delta {
                    DirtyWriteMapDelta::None => {}
                    DirtyWriteMapDelta::Insert(wmap) => {
                        if !storage.write_maps.contains_key(&key) && storage.write_maps.len() >= 64 {
                            storage.write_maps.clear();
                        }
                        storage.write_maps.insert(key.clone(), wmap);
                    }
                    DirtyWriteMapDelta::Remove => {
                        storage.write_maps.remove(&key);
                    }
                }
            }
            storage.invalidate_write_data_caches_keep_clean(&key);
        }
    }
    match write_err {
        Some(errno) => Err(errno),
        None => Ok(()),
    }
}
pub(super) fn map_range_error(error: storage_core::file_io::RangeError) -> i32 {
    use storage_core::file_io::RangeError;
    match error {
        RangeError::Stale => EAGAIN,
        RangeError::Budget | RangeError::NoMemory => ENOMEM,
        RangeError::Invalid => EIO,
        RangeError::Io(error) => map_fat_error(storage_fat::FatError::Io(error)),
    }
}

/// Whether an `open` metadata errno is an answer rather than a fault.
///
/// `open` is how a caller asks whether a path exists, so `ENOENT` is the
/// defined reply to a probe and not something the filesystem got wrong -
/// Linux logs nothing for it either. Storage that has not finished coming up
/// is likewise a retry, not a fault. Both arrive at a steady cadence from
/// pollers, and every line they write competes for the one serialized debug
/// sink that carries the acceptance evidence, so logging them turns a normal
/// probe into evidence loss. Genuine faults still get a line.
fn open_metadata_errno_is_routine(errno: i32) -> bool {
    errno == ENOENT || errno == EEXIST || block::is_transient_storage_not_ready(errno)
}

pub(super) fn credentials(request: &VfsIpcRequest, real: bool) -> vfsd::permissions::Credentials {
    if real { vfsd::permissions::Credentials { uid: request.uid, gid: request.gid } }
    else { vfsd::permissions::Credentials { uid: request.euid, gid: request.egid } }
}
pub(super) fn check_metadata_permission(metadata: Metadata, request: &VfsIpcRequest, bits: u32, real: bool) -> Result<(), i32> {
    if metadata.fs.is_some_and(|fs| !vfsd::permissions::permits(fs, credentials(request, real), bits)) { Err(EACCES) } else { Ok(()) }
}
pub(super) fn check_owner(metadata: Metadata, request: &VfsIpcRequest) -> Result<(), i32> {
    if metadata.fs.is_some_and(|fs| !vfsd::permissions::owner(fs, credentials(request, false))) { Err(EPERM) } else { Ok(()) }
}
fn parent_for_permission(path: &str) -> &str {
    let end = path.rfind('/').unwrap_or(0);
    if end == 0 { "/" } else { &path[..end] }
}

fn writable_parent(storage: &mut VfsStorage, parent: &str, request: &VfsIpcRequest) -> Result<Metadata, i32> {
    let dir = storage.metadata(parent)?;
    if dir.kind != RemoteKind::Directory {
        return Err(ENOTDIR);
    }
    check_metadata_permission(dir, request, 3, false)?;
    Ok(dir)
}

fn check_sticky_victim(dir: Metadata, child: Metadata, request: &VfsIpcRequest) -> Result<(), i32> {
    if let (Some(dir), Some(child)) = (dir.fs, child.fs) {
        if !vfsd::permissions::sticky_allows(dir, child, credentials(request, false)) {
            return Err(EPERM);
        }
    }
    Ok(())
}

pub(super) fn check_parent(storage: &mut VfsStorage, path: &str, request: &VfsIpcRequest, victim: bool) -> Result<(), i32> {
    let dir = writable_parent(storage, parent_for_permission(path), request)?;
    if victim {
        let child = storage.metadata(path)?;
        check_sticky_victim(dir, child, request)?;
    }
    Ok(())
}

/// Both paths were resolved with the normal traversal and credentials. The
/// receive owner holds the storage gate across these checks and the mutation,
/// so the exact same parent and its checked mode cannot change between them.
pub(super) fn check_rename_permissions(
    storage: &mut VfsStorage,
    old: &str,
    new: &str,
    request: &VfsIpcRequest,
) -> Result<(), i32> {
    if storage.can_skip_rename_perm_check(old, new) {
        return Ok(());
    }
    let old_parent = parent_for_permission(old);
    let new_parent = parent_for_permission(new);
    let old_dir = writable_parent(storage, old_parent, request)?;
    let old_victim = storage.metadata(old)?;
    check_sticky_victim(old_dir, old_victim, request)?;
    let new_dir = if old_parent == new_parent {
        old_dir
    } else {
        writable_parent(storage, new_parent, request)?
    };
    match storage.metadata(new) {
        Ok(victim) => check_sticky_victim(new_dir, victim, request),
        Err(ENOENT) => Ok(()),
        Err(errno) => Err(errno),
    }
}

impl VfsState {
    /// Converts an executable request into one canonical absolute path while
    /// the namespace receive owner has exclusive access to cwd state. The
    /// worker receives only this resolved request and therefore cannot invent
    /// a second cwd authority while performing bulk I/O.
    pub(super) fn resolve_executable_snapshot_request(
        &mut self,
        mut request: VfsExecutableSnapshotRequest,
    ) -> Result<VfsExecutableSnapshotRequest, i32> {
        if request.version != VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION
            || request.op != VFS_EXECUTABLE_SNAPSHOT_OP_OPEN
            || request.flags != 0
            || request.reserved0 != 0
            || request.job_id != 0
            || request.deadline_ns == 0
            || request.path_len == 0
            || request.path_len as usize > request.path.len()
        {
            return Err(EINVAL);
        }
        let raw_path = core::str::from_utf8(&request.path[..request.path_len as usize])
            .map_err(|_| EINVAL)?;
        if raw_path.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        let cwd = if !raw_path.starts_with('/') && request.target_pid != 0
            && is_at_fdcwd(request.dirfd)
        {
            self.cwd.override_for(request.target_pid)?
        } else {
            None
        };
        let base = executable_snapshot_resolution_base(
            raw_path,
            request.target_pid,
            request.dirfd == VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT,
            is_at_fdcwd(request.dirfd),
            cwd,
        )?;
        let resolved = normalize_absolute_path(base, raw_path)?;
        request.path.fill(0);
        request.path_len = resolved.len() as u32;
        request.path[..resolved.len()].copy_from_slice(resolved.as_bytes());
        Ok(request)
    }

    pub(super) fn cwd_for_pid(&self, pid: u64) -> Result<&str, i32> {
        self.cwd.path_for(pid)
    }

    pub(super) fn chdir(&mut self, pid: u64, path: &str) -> i32 {
        match lock_vfs_storage().metadata(path) {
            Ok(metadata) if metadata.kind == RemoteKind::Directory => {
                self.cwd.set_path(pid, path).err().unwrap_or(0)
            }
            Ok(_) => ENOTDIR,
            Err(errno) => errno,
        }
    }

    /// Preserve the raw component order until after symlink expansion.
    pub(super) fn resolve_path_follow(
        &mut self,
        request: &VfsIpcRequest,
        dirfd: u64,
        path: &str,
        follow_last: bool,
    ) -> Result<String, i32> {
        vfsd::path::check_path_capacity(path.len())?;
        if path.is_empty() || path.bytes().any(|b| b == 0 || b == b'\\')
        {
            return Err(EINVAL);
        }
        // Root bypasses DAC, not symlink traversal. An admitted data drive
        // can now contain persistent links at any component.
        use alloc::borrow::Cow;
        let raw = if path.starts_with('/') {
            Cow::Borrowed(path)
        } else {
            let base = self.resolve_path_with_base(request.pid, dirfd, request.remote_id, ".")?;
            Cow::Owned(if base == "/" { format!("/{path}") } else { format!("{base}/{path}") })
        };
        // Check search at every step, including before `..` and on each
        // symlink target, rather than only on the normalized final path.
        let mut pending = vfsd::path::SymlinkComponents::new(&raw);
        let mut current = String::with_capacity(raw.len().max(1).min(VFS_IPC_PATH_CAPACITY));
        current.push('/');
        let mut storage = lock_vfs_storage();
        let mut expansions = 0;
        while let Some(component) = pending.next_component() {
            if storage.tmpfs_owns(&current) {
                let dir = storage.metadata(&current)?;
                if dir.kind != RemoteKind::Directory { return Err(ENOTDIR); }
                check_metadata_permission(dir, request, 1, false)?;
            }
            if component == "." { continue; }
            if component == ".." {
                let end = current.rfind('/').unwrap_or(0); current.truncate(end.max(1)); continue;
            }
            if current.len() > 1 { current.push('/'); }
            current.push_str(component);
            vfsd::path::check_path_capacity(current.len())?;
            // Virtual namespaces (`/dev`, `/proc`, `/sys`, excluding tmpfs
            // overlays such as `/dev/shm`) are not stored on the root volume;
            // skip probing `/` for them even when `/` supports symlinks.
            if storage.is_virtual_path(&current) { continue; }
            if !follow_last && pending.is_empty() { continue; }
            let Some((entry, rel)) = storage.mounts.resolve(&current) else { continue; };
            let caps = entry.volume.capabilities();
            if !caps.supports_symlinks { continue; }
            let mount_id = entry.id;
            let key = cache_key_for_mount(mount_id, caps.case_policy, rel);
            if storage.is_pending_unlink_key(&key) {
                if pending.is_empty() { continue; }
                return Err(ENOENT);
            }
            if matches!(storage.metadata_cache.get(&key), Some(Ok(meta)) if meta.kind == RemoteKind::Directory) {
                storage.metadata_cache_lru.touch(&key);
                continue;
            }
            let meta_result = entry.volume.metadata(rel);
            match meta_result {
                Ok(meta) if meta.kind == FsNodeKind::Symlink => {
                    expansions += 1;
                    if expansions > vfsd::SYMLINK_FOLLOW_MAX { return Err(ELOOP); }
                    let target = entry.volume.readlink(rel).map_err(vfsd::map_fs_error)?;
                    if target.is_empty() || target.bytes().any(|b| b == 0 || b == b'\\') { return Err(EINVAL); }
                    let end = current.rfind('/').unwrap_or(0); current.truncate(end.max(1));
                    if target.starts_with('/') { current.truncate(1); }
                    pending.prepend_target(target);
                }
                Ok(meta) if !pending.is_empty() && meta.kind != FsNodeKind::Directory => return Err(ENOTDIR),
                Ok(meta) => {
                    // Cache non-POSIX (FAT) directory hits so repeated ancestor
                    // walks for symlink-capable volumes avoid `lock_fs()`.
                    // Only directories prove a reusable ancestor traversal.
                    if meta.kind == FsNodeKind::Directory && !caps.posix_nodes() {
                        let inode = vfsd::path::path_inode_for_policy(current.as_bytes(), caps.case_policy);
                        let directory = Metadata::mounted(
                            RemoteKind::Directory, 0, inode, entry.volume.is_immutable(), meta.mtime,
                        );
                        storage.insert_metadata_cache(key, Ok(directory));
                    }
                },
                Err(storage_core::FsError::NotFound) if pending.is_empty() => {},
                Err(storage_core::FsError::NotFound) => {
                    // Synthetic carrier directories (e.g. `/partitions` or
                    // `/drives`) may have child mounts even without an on-disk
                    // directory entry on `/`.
                    if !storage.mounts.submounts_at(&current).is_empty() {
                        continue;
                    }
                    return Err(ENOENT);
                }
                Err(e) => return Err(vfsd::map_fs_error(e)),
            }
        }
        Ok(current)
    }

    fn resolve_path_with_base(
        &mut self,
        pid: u64,
        dirfd: u64,
        base_remote_id: u64,
        path: &str,
    ) -> Result<String, i32> {
        vfsd::path::check_path_capacity(path.len())?;
        if path.is_empty() {
            return Err(EINVAL);
        }
        let base: &str = if path.starts_with('/') {
            "/"
        } else if is_at_fdcwd(dirfd) {
            if let Some(cwd) = self.cwd.override_for(pid)? {
                cwd
            } else {
                let mut clean_relative = !path.starts_with('/');
                for component in path.split('/') {
                    if component.is_empty() || component == "." || component == ".." {
                        clean_relative = false;
                        break;
                    }
                }
                if clean_relative {
                    // The fast path must honour the same bound and NUL
                    // rejection as `normalize_absolute_path`; it skips the
                    // normalizer only because the path has no `.`/`..`.
                    vfsd::path::check_path_capacity(path.len() + 1)?;
                    if path.as_bytes().iter().any(|&b| b == 0 || b == b'\\')
                    {
                        return Err(EINVAL);
                    }
                    let mut resolved = String::with_capacity(path.len() + 1);
                    resolved.push('/');
                    resolved.push_str(path);
                    return Ok(resolved);
                }
                return normalize_absolute_path("/", path);
            }
        } else {
            let base_handle_id = if base_remote_id != 0 {
                base_remote_id
            } else {
                dirfd
            };
            let handle = self.handles.get(&base_handle_id).ok_or(EBADF)?;
            if handle.stale {
                return Err(ESTALE);
            }
            if handle.kind != RemoteKind::Directory {
                return Err(ENOTDIR);
            }
            if handle.node != 0 {
                let storage = lock_vfs_storage();
                let mount = storage.mounts.by_id(handle.mount_id).ok_or(ESTALE)?;
                let relative = mount.volume.directory_path_node(handle.node).map_err(vfsd::map_fs_error)?;
                let base = if relative.is_empty() { mount.mount_point.clone() }
                    else if mount.mount_point == "/" { format!("/{relative}") }
                    else { format!("{}/{relative}", mount.mount_point) };
                return normalize_absolute_path(&base, path);
            }
            handle.path.as_str()
        };
        normalize_absolute_path(base, path)
    }

    /// Only fresh admission from the boot-image branch carries a length
    /// proof. A path name or replayed description is not provenance.
    pub(super) fn open_remote_checkpointed(
        &mut self,
        request: &VfsIpcRequest,
        path: &str,
        flags: u64,
        want_create_verdict: bool,
    ) -> OpenResult {
        let id = request.arg3;
        if id == 0 {
            return Err(EINVAL);
        }
        if let Some(handle) = self.handles.get(&id).cloned() {
            if handle.stale {
                return Err(ESTALE);
            }
            let chunk_count = handle
                .path
                .len()
                .div_ceil(SERVICE_CHECKPOINT_VALUE_CAPACITY);
            let (operation_hi, operation_lo) =
                checkpoint_suboperation(request, chunk_count as u64 + 1);
            let key = checkpoint_handle_key(id);
            let Some(current) = self.checkpoint_records.get(&key).copied() else {
                return Err(EIO);
            };
            let mut expected =
                checkpoint_handle_record(id, &handle, VFSD_OPEN_MUTATION_OPEN, flags, 0)?;
            expected.revision = current.revision;
            expected.operation_hi = operation_hi;
            expected.operation_lo = operation_lo;
            return if current == expected && handle.path == path {
                // An idempotent open replay may arrive after a lost receipt
                // or a restarted vfsd. Rebuild immutable attributes only after
                // matching the exact OPEN, never from unverified replay bytes.
                if handle.mount_id == 0 && matches!(handle.kind, RemoteKind::File | RemoteKind::Directory) {
                    let mtime = lock_vfs_storage().replay_image_mtime(&handle)?;
                    self.handles.get_mut(&id).ok_or(ESTALE)?.image_mtime = mtime;
                }
                self.bill_open_description(id, request.pid)?;
                Ok((id, None, None, Some(false)))
            } else {
                Err(EINVAL)
            };
        }

        let accmode = flags & linux_abi::O_ACCMODE;
        if !matches!(
            accmode,
            linux_abi::O_RDONLY | linux_abi::O_WRONLY | linux_abi::O_RDWR
        ) {
            return Err(EINVAL);
        }
        let writable = accmode != linux_abi::O_RDONLY;
        let append = (flags & linux_abi::O_APPEND) != 0;
        let create = (flags & linux_abi::O_CREAT) != 0;
        let create_new = create && (flags & linux_abi::O_EXCL) != 0;
        let truncate = (flags & linux_abi::O_TRUNC) != 0;

        let mut mount_id = 0_u64;
        let mut reset_live_len = false;
        let mut open_inotify: Option<OpenInotifyContext> = None;
        let mut open_created_override: Option<bool> = None;
        let data_fast_mounted = on_admitted_data_drive(path);
        // `O_TMPFILE` = `O_DIRECTORY | __O_TMPFILE`: `path` names a directory
        // and the result is an unnamed regular file inside it.
        const O_TMPFILE_MASK: u64 = 0o20_200_000;
        let is_tmpfile = flags & O_TMPFILE_MASK == O_TMPFILE_MASK;
        let create_attrs = FsCreateAttrs::new(request.arg1 as u32, request.euid, request.egid);
        let mut tmpfs_owned = false;
        let mut tmpfs_opened: Option<OpenMountResult> = None;
        if !data_fast_mounted
            && path != "/proc"
            && !path.starts_with("/proc/")
            && path != "/sys"
            && !path.starts_with("/sys/")
        {
            // Keep tmpfs ownership check, permission validation, and open in
            // one storage acquisition instead of three.
            let mut storage = lock_vfs_storage();
            if storage.tmpfs_owns(path) {
                tmpfs_owned = true;
                let mut existed_before_create = None;
                if is_tmpfile {
                    check_metadata_permission(storage.metadata(path)?, request, 3, false)?;
                } else {
                    match storage.metadata(path) {
                        Ok(meta) => {
                            if create_new {
                                return Err(EEXIST);
                            }
                            existed_before_create = Some(true);
                            let needed = (if accmode != linux_abi::O_WRONLY { 4 } else { 0 })
                                | (if writable || truncate { 2 } else { 0 });
                            check_metadata_permission(meta, request, needed, false)?;
                        }
                        Err(ENOENT) if create => {
                            check_parent(&mut storage, path, request, false)?;
                            existed_before_create = Some(false);
                        }
                        Err(e) => return Err(e),
                    }
                }
                let opened = if is_tmpfile {
                    storage.open_tmpfile_on_mount(path, writable, create_attrs)
                } else {
                    storage.open_on_mount(
                        path,
                        FsOpenOptions {
                            create,
                            create_new,
                            truncate,
                            write: writable,
                            append,
                        },
                        flags & O_DIRECTORY != 0,
                        create_attrs,
                    )
                }
                .inspect_err(|&errno| {
                    if errno == EBUSY {
                        debug_line(&format!("vfsd: open busy stage=mount-open pid={} tid={} operation={:016x}{:016x}",
                            request.pid, request.tid, request.operation_hi, request.operation_lo));
                    }
                    if !open_metadata_errno_is_routine(errno) {
                        debug_line(&format!(
                            "vfsd: open failed stage=metadata errno={errno} path={path}"
                        ));
                    }
                })?;
                if create && !is_tmpfile {
                    open_created_override = existed_before_create.map(|existed| !existed);
                }
                tmpfs_opened = Some(opened);
            }
        }
        let mut pending_proc_snapshot: Option<Vec<u8>> = None;
        let mut immutable_boot_len = None;
        let mut mounted_resolved: Option<alloc::sync::Arc<ReadResolveEntry>> = None;
        let metadata = if let Some(opened) = tmpfs_opened {
            mount_id = opened.mount_id;
            reset_live_len = opened.reset_live_len;
            open_inotify = opened.inotify;
            if open_created_override.is_none() {
                open_created_override = opened.created_override;
            }
            mounted_resolved = opened.resolved;
            opened.metadata
        } else {
            match vfsd::proc_fs::lookup(path, request.pid) {
            Some(Ok(node)) => {
                const LINUX_O_NOFOLLOW: u64 = 0o400_000;
                const ELOOP: i32 = 40;
                match node {
                    vfsd::proc_fs::ProcNode::SelfLink => {
                        if flags & LINUX_O_NOFOLLOW != 0 {
                            return Err(ELOOP);
                        }
                        Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes()))
                    }
                    vfsd::proc_fs::ProcNode::PidDir
                    | vfsd::proc_fs::ProcNode::NsDir
                    | vfsd::proc_fs::ProcNode::SysDir
                    | vfsd::proc_fs::ProcNode::SysFsDir
                    | vfsd::proc_fs::ProcNode::SysKernelDir
                    | vfsd::proc_fs::ProcNode::SysFsInotifyDir => {
                        if writable || create || truncate {
                            return Err(EACCES);
                        }
                        Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes()))
                    }
                    vfsd::proc_fs::ProcNode::ExeLink => {
                        return Err(if flags & LINUX_O_NOFOLLOW != 0 {
                            ELOOP
                        } else {
                            ENOENT
                        });
                    }
                    // Namespace links name a namespace object RustOS does not
                    // expose as a file; `readlink` is the supported access.
                    vfsd::proc_fs::ProcNode::NsLink(_) => {
                        return Err(if flags & LINUX_O_NOFOLLOW != 0 {
                            ELOOP
                        } else {
                            EOPNOTSUPP
                        });
                    }
                    // Kernel-fact nodes are delegated by `vfs_openat` before
                    // an open description exists; reaching here means a
                    // caller bypassed that, which must not mint a handle.
                    vfsd::proc_fs::ProcNode::Kernel(kernel, number) => {
                        if !vfsd::proc_fs::is_ring3_formatted(kernel) || writable {
                            return Err(EOPNOTSUPP);
                        }
                        if flags & O_DIRECTORY != 0 {
                            return Err(ENOTDIR);
                        }
                        if create || truncate {
                            return Err(EACCES);
                        }
                        let bytes = format_kernel_proc_snapshot(
                            request.pid,
                            request.tid,
                            kernel,
                            number,
                        )?;
                        let len = bytes.len() as u64;
                        pending_proc_snapshot = Some(bytes);
                        Metadata::plain(
                            RemoteKind::File,
                            len,
                            rustos_user_abi::procfs::node_inode(request.pid, kernel, number),
                        )
                    }
                    file => {
                        if flags & O_DIRECTORY != 0 {
                            return Err(ENOTDIR);
                        }
                        if create || truncate {
                            return Err(EROFS);
                        }
                        if writable {
                            return Err(EACCES);
                        }
                        let bytes = match try_stateless_proc_virtual_file_bytes(file) {
                            Some(res) => res?,
                            None => lock_vfs_storage().proc_virtual_file_bytes(file)?,
                        };
                        let len = bytes.len() as u64;
                        pending_proc_snapshot = Some(bytes);
                        Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes()))
                    }
                }
            }
            Some(Err(errno)) => return Err(errno),
            None => {
                if let Some(sys_file) = vfsd::proc_fs::sys_virtual_file(path) {
                    if flags & O_DIRECTORY != 0 {
                        return Err(ENOTDIR);
                    }
                    if writable {
                        return Err(EACCES);
                    }
                    if create || truncate {
                        return Err(EROFS);
                    }
                    let bytes = sys_virtual_file_bytes_unlocked(sys_file, path)?;
                    let len = bytes.len() as u64;
                    pending_proc_snapshot = Some(bytes);
                    Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes()))
                } else if path == "/sys" || path.starts_with("/sys/") {
                    if writable {
                        return Err(EACCES);
                    }
                    if create || truncate {
                        return Err(EROFS);
                    }
                    lock_vfs_storage().metadata(path)?
                } else if !tmpfs_owned
                    && (path == "/" || path == "/proc" || path == "/dev" || path.starts_with("/dev/"))
                {
                    let meta = path_metadata(path).inspect_err(|&errno| {
                        if !open_metadata_errno_is_routine(errno) {
                            debug_line(&format!(
                                "vfsd: open failed stage=metadata errno={errno} path={path}"
                            ));
                        }
                    })?;
                    if (create || truncate) && meta.kind != RemoteKind::Device {
                        return Err(EROFS);
                    }
                    meta
                } else if let Some(image_len) = if tmpfs_owned || data_fast_mounted {
                    None
                } else {
                    early_system::file_len(path)?
                } {
                    if writable || create || truncate {
                        return Err(EROFS);
                    }
                    immutable_boot_len = Some(image_len);
                    Metadata::plain(RemoteKind::File, image_len, path_inode(path.as_bytes()))
                } else {
                    // On the delegated path, `commit_delegated_open` is a pure
                    // local ring0 table syscall (no rootd IPC and no callback
                    // into vfsd). Keep `VFS_STORAGE` held across it so a warm
                    // FAT open takes 1 lock + 1 mount resolve instead of 2.
                    let opts = FsOpenOptions {
                        create,
                        create_new,
                        truncate,
                        write: writable,
                        append,
                    };
                    let dir_only = flags & O_DIRECTORY != 0;
                    if self.delegated && request.op == VFS_IPC_OP_OPENAT {
                        let res = self
                            .open_and_publish_delegated_on_mount(
                                request,
                                id,
                                path,
                                flags,
                                is_tmpfile,
                                writable,
                                opts,
                                dir_only,
                                create_attrs,
                                want_create_verdict,
                            )
                            .inspect_err(|&errno| {
                                if errno == EBUSY {
                                    debug_line(&format!("vfsd: open busy stage=mount-open pid={} tid={} operation={:016x}{:016x}",
                                        request.pid, request.tid, request.operation_hi, request.operation_lo));
                                }
                                if !open_metadata_errno_is_routine(errno) {
                                    debug_line(&format!(
                                        "vfsd: open failed stage=mount-open errno={errno} path={path}"
                                    ));
                                }
                            })?;
                        return Ok((id, None, res.inotify, res.created_override));
                    }
                    let opened = Self::open_on_mount_with_drain(
                        path,
                        is_tmpfile,
                        writable,
                        opts,
                        dir_only,
                        create_attrs,
                        want_create_verdict,
                    )
                    .inspect_err(|&errno| {
                        if errno == EBUSY {
                            debug_line(&format!("vfsd: open busy stage=mount-open pid={} tid={} operation={:016x}{:016x}",
                                request.pid, request.tid, request.operation_hi, request.operation_lo));
                        }
                        if !open_metadata_errno_is_routine(errno) {
                            debug_line(&format!(
                                "vfsd: open failed stage=mount-open errno={errno} path={path}"
                            ));
                        }
                    })?;
                    mount_id = opened.mount_id;
                    reset_live_len = opened.reset_live_len;
                    open_inotify = opened.inotify;
                    open_created_override = opened.created_override;
                    mounted_resolved = opened.resolved;
                    opened.metadata
                }
            }
        }
        };
        // A memory-filesystem open is already pinned by `open_on_mount`; every
        // failure from here on must drop that pin again.
        let node = metadata.fs.map_or(0, |fs| fs.node_id);
        let result = self.publish_open_handle_inner(
            request,
            id,
            path,
            flags,
            metadata,
            (mount_id, node),
            reset_live_len,
            is_tmpfile,
            mounted_resolved.as_deref(),
            None,
        );
        if result.is_err() && node != 0 {
            lock_vfs_storage().unpin_node(mount_id, node);
        }
        if let (Ok(_), Some(bytes)) = (&result, pending_proc_snapshot) {
            insert_proc_snapshot(id, bytes);
        }
        result.map(|id| (id, immutable_boot_len, open_inotify, open_created_override))
    }

    #[allow(clippy::too_many_arguments)]
    fn open_and_publish_delegated_on_mount(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        path: &str,
        flags: u64,
        is_tmpfile: bool,
        writable: bool,
        opts: FsOpenOptions,
        dir_only: bool,
        create_attrs: FsCreateAttrs,
        want_create_verdict: bool,
    ) -> Result<OpenMountResult, i32> {
        for drain_held in [false, true] {
            let _drain = drain_held.then(storage_owner::lock_drain_gate);
            let mut storage = lock_vfs_storage();
            let opened = if is_tmpfile {
                storage
                    .open_tmpfile_on_mount(path, writable, create_attrs)
                    .map(Some)?
            } else {
                storage.open_on_mount_with_drain(
                    path,
                    opts,
                    dir_only,
                    create_attrs,
                    drain_held,
                    want_create_verdict,
                )?
            };
            let Some(opened) = opened else {
                continue;
            };
            let node = opened.metadata.fs.map_or(0, |fs| fs.node_id);
            let result = self.publish_open_handle_inner(
                request,
                id,
                path,
                flags,
                opened.metadata,
                (opened.mount_id, node),
                opened.reset_live_len,
                is_tmpfile,
                opened.resolved.as_deref(),
                Some(&mut storage),
            );
            if result.is_err() && node != 0 {
                storage.unpin_node(opened.mount_id, node);
            }
            result?;
            return Ok(opened);
        }
        unreachable!("drain_held=true must finish open")
    }

    fn open_on_mount_with_drain(
        path: &str,
        is_tmpfile: bool,
        writable: bool,
        opts: FsOpenOptions,
        dir_only: bool,
        create_attrs: FsCreateAttrs,
        want_create_verdict: bool,
    ) -> Result<OpenMountResult, i32> {
        storage_owner::run_with_drain_retry(|storage, drain_held| {
            if is_tmpfile {
                storage
                    .open_tmpfile_on_mount(path, writable, create_attrs)
                    .map(Some)
            } else {
                storage.open_on_mount_with_drain(
                    path,
                    opts,
                    dir_only,
                    create_attrs,
                    drain_held,
                    want_create_verdict,
                )
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn publish_open_handle(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        path: &str,
        flags: u64,
        metadata: Metadata,
        (mount_id, node): (u64, u64),
        reset_live_len: bool,
        is_tmpfile: bool,
    ) -> Result<u64, i32> {
        self.publish_open_handle_inner(
            request,
            id,
            path,
            flags,
            metadata,
            (mount_id, node),
            reset_live_len,
            is_tmpfile,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn publish_open_handle_inner(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        path: &str,
        flags: u64,
        metadata: Metadata,
        (mount_id, node): (u64, u64),
        reset_live_len: bool,
        is_tmpfile: bool,
        resolved: Option<&ReadResolveEntry>,
        held_storage: Option<&mut VfsStorage>,
    ) -> Result<u64, i32> {
        let accmode = flags & linux_abi::O_ACCMODE;
        let writable = accmode != linux_abi::O_RDONLY;
        let append = (flags & linux_abi::O_APPEND) != 0;
        if !is_tmpfile && flags & O_DIRECTORY != 0 && metadata.kind != RemoteKind::Directory {
            return Err(ENOTDIR);
        }
        if metadata.kind == RemoteKind::Directory && writable {
            return Err(EISDIR);
        }
        let handle = RemoteHandle {
            checkpoint_version: VFSD_OPEN_CHECKPOINT_VERSION,
            stale: false,
            kind: metadata.kind,
            mount_id,
            writable: writable && metadata.kind != RemoteKind::Directory,
            append,
            path: path.to_string(),
            node,
            cursor: 0,
            len: metadata.len,
            image_mtime: metadata.image_mtime,
            refs: 1,
            status_flags: flags & !linux_abi::O_CLOEXEC,
            last_mutation: VFSD_OPEN_MUTATION_OPEN,
            last_start: flags,
            last_result: 0,
        };
        // Never expose a description before charging the exact client Job.
        // The storage metadata lock is not held across cross-service IPC.
        // Route OPENAT, INOTIFY_INIT, and FCNTL reopen through the delegated
        // kernel description ledger so opens and closes avoid synchronous
        // rootd checkpoint/release RPCs (and their journal stalls).
        if self.delegated
            && matches!(
                request.op,
                VFS_IPC_OP_OPENAT | VFS_IPC_OP_INOTIFY_INIT | VFS_IPC_OP_FCNTL
            )
        {
            self.commit_delegated_open(request, id, &handle)?;
        } else {
            // The legacy measurement control continues to use rootd.
            debug_assert!(held_storage.is_none());
            self.commit_legacy_open(request, id, &handle)?;
        }
        if self.handles.insert(id, handle).is_some() {
            debug_line(&format!(
                "vfsd: open failed stage=install errno={EIO} path={path}"
            ));
            return Err(EIO);
        }
        let allow_clean_bind =
            (!writable || (flags & linux_abi::O_ACCMODE) != linux_abi::O_WRONLY)
                && self.inotify.total_watch_count() == 0;
        let allow_writable_bind =
            writable && !append && self.inotify.total_watch_count() == 0;
        if mount_id != 0 && node == 0 {
            if let Some(storage) = held_storage {
                if let Some(resolved) = resolved {
                    storage.note_open_node_and_bind_resolved(
                        resolved,
                        metadata.len,
                        reset_live_len,
                        id,
                        writable,
                        allow_clean_bind,
                        allow_writable_bind,
                    );
                } else {
                    storage.note_open_node_and_bind(
                        path,
                        metadata.len,
                        reset_live_len,
                        id,
                        writable,
                        allow_clean_bind,
                        allow_writable_bind,
                    );
                }
            } else if let Some(resolved) = resolved {
                lock_vfs_storage().note_open_node_and_bind_resolved(
                    resolved,
                    metadata.len,
                    reset_live_len,
                    id,
                    writable,
                    allow_clean_bind,
                    allow_writable_bind,
                );
            } else {
                lock_vfs_storage().note_open_node_and_bind(
                    path,
                    metadata.len,
                    reset_live_len,
                    id,
                    writable,
                    allow_clean_bind,
                    allow_writable_bind,
                );
            }
        }
        Ok(id)
    }

    fn commit_legacy_open(
        &mut self, request: &VfsIpcRequest, id: u64, handle: &RemoteHandle,
    ) -> Result<(), i32> {
        let checkpoint_res = match self.prepare_open_charge(id, request.pid) {
            Ok(Ok(())) => self.checkpoint_open_description(request, id, handle),
            Ok(Err(charge_frame)) => {
                let items = self.checkpoint_open_items(request, id, handle)?;
                let (pending, first_limit) = {
                    let mirror = VfsCheckpointMirror {
                        volatile_operations: &mut self.volatile_checkpoint_operations,
                        records: &mut self.checkpoint_records,
                    };
                    (
                        vfsd::checkpoint_batch::prepare_ordered(&mirror, &items)?,
                        rustos_user_abi::syscall::COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY
                            .saturating_sub(rustos_component_model::provider_wire::BYTES),
                    )
                };
                if pending.is_empty() {
                    self.bill_open_description(id, request.pid)?;
                    Ok(())
                } else {
                    let (framed0, count0) =
                        vfsd::checkpoint_batch::take_chunk_for_limit(&pending, first_limit)?;
                    let (chunk0, tail) = pending.split_at(count0);
                    let (ack_opt, batch_reply) =
                        call_rootd_charge_and_checkpoint_batch(charge_frame, &framed0)?;
                    let Some(ack) = ack_opt else {
                        return Err(EIO);
                    };
                    self.commit_open_charge(id, ack)?;
                    let applied = usize::try_from(batch_reply.applied).map_err(|_| EIO)?;
                    if applied > count0 || (batch_reply.status == 0 && applied != count0) {
                        Err(EIO)
                    } else {
                        for record in &chunk0[..applied] {
                            self.publish_checkpoint_record(*record);
                        }
                        if batch_reply.status != 0 {
                            Err(batch_reply.status)
                        } else if !tail.is_empty() {
                            let mut mirror = VfsCheckpointMirror {
                                volatile_operations: &mut self.volatile_checkpoint_operations,
                                records: &mut self.checkpoint_records,
                            };
                            vfsd::checkpoint_batch::commit_prepared(
                                &mut mirror,
                                &mut RootdCheckpointTransport,
                                tail,
                            )
                        } else {
                            Ok(())
                        }
                    }
                }
            }
            Err(errno) => {
                if errno == EBUSY {
                    debug_line(&format!(
                        "vfsd: open busy stage=billing pid={} tid={} operation={:016x}{:016x}",
                        request.pid, request.tid, request.operation_hi, request.operation_lo
                    ));
                }
                return Err(errno);
            }
        };
        if let Err(errno) = checkpoint_res {
            // A checkpoint partial write can be replayed, but its unexposed
            // session charge must not leak when an OPEN did not complete.
            // The exact ticket survives if the refund ACK is ambiguous.
            if errno == EBUSY {
                debug_line(&format!("vfsd: open busy stage=checkpoint pid={} tid={} operation={:016x}{:016x}",
                    request.pid, request.tid, request.operation_hi, request.operation_lo));
            }
            let refund = self.cancel_unpublished_open_description(id);
            if let Err(refund_errno) = refund {
                debug_line(&format!(
                    "vfsd: open checkpoint cancellation unconfirmed pid={} tid={} operation={:016x}{:016x} checkpoint_errno={} cancel_errno={}",
                    request.pid, request.tid, request.operation_hi, request.operation_lo,
                    errno, refund_errno
                ));
            }
            return Err(vfsd::open_billing::failed_open_checkpoint_errno(errno, refund));
        }
        Ok(())
    }

    pub(super) fn read_remote_into(
        &self,
        request: &VfsIpcRequest,
        offset: Option<u64>,
        len: usize,
        dest: &mut [u8],
    ) -> Result<usize, i32> {
        let id = request.remote_id;
        let handle = self.handles.get(&id).ok_or(EBADF)?;
        if handle.kind == RemoteKind::Device && is_input_device_node(handle.path.as_str()) {
            return Err(EAGAIN);
        }
        if handle.kind == RemoteKind::Device && handle.path == "/dev/null" {
            return Ok(0);
        }
        if handle.kind == RemoteKind::Device
            && matches!(handle.path.as_str(), "/dev/zero" | "/dev/full")
        {
            let count = len.min(dest.len());
            dest[..count].fill(0);
            return Ok(count);
        }
        if handle.kind != RemoteKind::File {
            return Err(EISDIR);
        }
        let start = vfsd::cursor_sync::admit_regular_file_read_offset(offset)?;
        let count = len.min(dest.len());
        if count == 0 {
            return Ok(0);
        }
        let dest = &mut dest[..count];
        if handle.path.starts_with("/proc/") {
            if let Some(read) = read_proc_snapshot_range(id, start, dest) {
                return Ok(read);
            }
        }
        if handle.node != 0 {
            let storage = lock_vfs_storage();
            let file_len = storage
                .node_len(handle.mount_id, handle.node)
                .ok_or(ESTALE)?;
            let available = file_len.saturating_sub(start);
            let want = dest.len().min(usize::try_from(available).unwrap_or(usize::MAX));
            if want == 0 {
                return Ok(0);
            }
            return storage.read_node(handle.mount_id, handle.node, start, &mut dest[..want]);
        }
        let sequential = request.op == VFS_IPC_OP_PREAD64
            && request.arg2 == VFS_PREAD_HINT_SEQUENTIAL
            && self.inotify.total_watch_count() == 0;
        let mount_id = handle.mount_id;
        let path = handle.path.as_str();
        let fallback_len = handle.len;
        let pid = request.pid;
        let mut readahead_buf = Vec::new();
        read_open_path_unlocked(
            mount_id,
            path,
            fallback_len,
            pid,
            id,
            true,
            sequential,
            start,
            dest,
            &mut readahead_buf,
        )
    }
}

/// Computes `/proc` virtual files that do not depend on `VFS_STORAGE` without
/// acquiring the global storage gate. Returns `None` only for mount-table views.
pub(super) fn try_stateless_proc_virtual_file_bytes(
    node: vfsd::proc_fs::ProcNode,
) -> Option<Result<Vec<u8>, i32>> {
    use vfsd::proc_fs::{self, MemInfoSnapshot, ProcNode};
    Some(match node {
        ProcNode::MeminfoFile => {
            let mut info = linux_abi::LinuxSysinfo::default();
            let status = unsafe {
                rustos_svc_runtime::syscall::syscall1(
                    linux_abi::SYS_SYSINFO,
                    (&mut info as *mut linux_abi::LinuxSysinfo) as u64,
                )
            };
            if status != 0 {
                return Some(Err(EIO));
            }
            let unit = u64::from(info.mem_unit.max(1));
            Ok(proc_fs::format_meminfo(&MemInfoSnapshot {
                mem_total_bytes: info.totalram.saturating_mul(unit),
                mem_free_bytes: info.freeram.saturating_mul(unit),
                buffers_bytes: info.bufferram.saturating_mul(unit),
                swap_total_bytes: info.totalswap.saturating_mul(unit),
                swap_free_bytes: info.freeswap.saturating_mul(unit),
            }))
        }
        ProcNode::CpuinfoFile => match online_cpu_mask() {
            Some(mask) => Ok(proc_fs::format_cpuinfo(mask)),
            None => Err(EIO),
        },
        ProcNode::InotifySysctl(kind) => Ok(proc_fs::format_inotify_sysctl(kind)),
        ProcNode::FilesystemsFile => Ok(proc_fs::format_filesystems().to_vec()),
        ProcNode::CgroupFile => Ok(proc_fs::format_cgroup()),
        ProcNode::SysKernelFile(kind) => Ok(proc_fs::format_sys_kernel(kind)),
        ProcNode::UptimeFile => {
            Ok(proc_fs::format_uptime(rustos_svc_runtime::syscall::monotonic_nanos()))
        }
        ProcNode::MountsFile | ProcNode::MountInfoFile => return None,
        ProcNode::SelfLink
        | ProcNode::PidDir
        | ProcNode::ExeLink
        | ProcNode::SysDir
        | ProcNode::SysFsDir
        | ProcNode::SysFsInotifyDir
        | ProcNode::SysKernelDir
        | ProcNode::NsDir
        | ProcNode::NsLink(_)
        | ProcNode::Kernel(..) => Err(EINVAL),
    })
}

/// Fast-path length for `stat` on `/proc` virtual files without locking
/// `VFS_STORAGE` or allocating bodies for constant nodes.
pub(super) fn try_stateless_proc_virtual_file_len(
    node: vfsd::proc_fs::ProcNode,
) -> Option<Result<u64, i32>> {
    use vfsd::proc_fs::{self, ProcNode};
    match node {
        ProcNode::FilesystemsFile => Some(Ok(proc_fs::format_filesystems().len() as u64)),
        ProcNode::InotifySysctl(kind) => Some(Ok(proc_fs::format_inotify_sysctl(kind).len() as u64)),
        ProcNode::SysKernelFile(kind) => Some(Ok(proc_fs::format_sys_kernel(kind).len() as u64)),
        ProcNode::CgroupFile => Some(Ok(proc_fs::format_cgroup().len() as u64)),
        ProcNode::MountsFile | ProcNode::MountInfoFile => None,
        other => try_stateless_proc_virtual_file_bytes(other).map(|res| res.map(|b| b.len() as u64)),
    }
}

pub(super) fn sys_virtual_file_bytes_unlocked(
    file: vfsd::proc_fs::SysFile,
    path: &str,
) -> Result<Vec<u8>, i32> {
    if file == vfsd::proc_fs::SysFile::RenderAttr {
        return match vfsd::sys_render::lookup(path, crate::render_identity().as_ref()) {
            Some(vfsd::sys_render::SysNode::File(bytes)) => Ok(bytes),
            _ => Err(ENOENT),
        };
    }
    let mask = online_cpu_mask().ok_or(EIO)?;
    Ok(vfsd::proc_fs::format_cpulist(mask))
}

impl VfsStorage {
    pub(super) fn proc_virtual_file_bytes(&self, node: vfsd::proc_fs::ProcNode) -> Result<Vec<u8>, i32> {
        if let Some(res) = try_stateless_proc_virtual_file_bytes(node) {
            return res;
        }
        use vfsd::proc_fs::{self, ProcNode};
        match node {
            ProcNode::MountsFile => Ok(proc_fs::format_mounts(&self.mounts.mount_infos())),
            ProcNode::MountInfoFile => Ok(proc_fs::format_mountinfo(&self.mounts.mount_infos())),
            _ => Err(EINVAL),
        }
    }

    fn sys_virtual_file_bytes(&self, file: vfsd::proc_fs::SysFile, path: &str) -> Result<Vec<u8>, i32> {
        sys_virtual_file_bytes_unlocked(file, path)
    }

    pub(super) fn read_proc_file_into(
        &self,
        node: vfsd::proc_fs::ProcNode,
        start: u64,
        dest: &mut [u8],
    ) -> Result<usize, i32> {
        let bytes = self.proc_virtual_file_bytes(node)?;
        Ok(copy_file_cache_range(&bytes, start, dest))
    }

    pub(super) fn read_sys_file_into(
        &self,
        file: vfsd::proc_fs::SysFile,
        path: &str,
        start: u64,
        dest: &mut [u8],
    ) -> Result<usize, i32> {
        let bytes = self.sys_virtual_file_bytes(file, path)?;
        Ok(copy_file_cache_range(&bytes, start, dest))
    }

    pub(super) fn read_file_slice_into_with_drain(
        &mut self,
        path: &str,
        file_len: u64,
        start: u64,
        dest: &mut [u8],
        drain_held: bool,
    ) -> Result<Option<usize>, i32> {
        if let Some(read) = early_system::read(path, start, dest)? {
            return Ok(Some(read));
        }
        self.read_mounted_path_into(path, file_len, false, 0, false, start, dest, drain_held)
    }
}

/// One planned regular-file read whose backing I/O executes outside
/// [`lock_vfs_storage`] so unrelated metadata lookups and cold faults do not
/// stall behind `storaged`.
pub(super) enum PreadPlan {
    /// Bytes were already copied (or EOF / zero-length) under the short lock.
    Immediate(usize),
    /// The file has dirty Ring 0 pages; drain outside `VFS_STORAGE` and replan.
    NeedsDrain,
    /// Execute a mapped `storaged` read outside `VFS_STORAGE` and revalidate.
    Mapped {
        mount_id: u64,
        mount_generation: u64,
        storage_epoch: u64,
        rms: alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
        map: alloc::sync::Arc<storage_core::file_io::FileReadMap>,
        remote_id: u64,
        file_len: u64,
        start: u64,
        want: usize,
        small_immutable_stream: bool,
        clean_cacheable: bool,
    },
    /// Execute an unmapped `FsVolume::read_at` outside `VFS_STORAGE` and revalidate.
    Volume {
        mount_id: u64,
        mount_generation: u64,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
        rel_path: String,
        start: u64,
        want: usize,
    },
}

/// Plans an off-lock read for `path`. When `dest` is `Some`, immediate sources
/// (`/proc`, `/sys`, `early_system`, `posix_nodes`, `shared_path_files`,
/// `file_bytes_cache`) are filled directly under the brief lock. When `dest` is
/// `None` (used to decide whether to offload `PREAD64` to `read_lane`), returns
/// `Ok(None)` for those fast paths so the receive owner answers inline.
#[allow(clippy::too_many_arguments)]
fn plan_open_path_read(
    mount_id: u64,
    path: &str,
    fallback_len: u64,
    pid: u64,
    remote_id: u64,
    resolve_open_len: bool,
    sequential: bool,
    start: u64,
    mut dest: Option<&mut [u8]>,
) -> Result<Option<PreadPlan>, i32> {
    if mount_id == 0 && !on_admitted_data_drive(path) {
        let is_proc = vfsd::proc_fs::lookup(path, pid)
            .is_some_and(|res| res.is_ok_and(vfsd::proc_fs::is_virtual_file));
        let is_sys = vfsd::proc_fs::sys_virtual_file(path).is_some();
        if !is_proc && !is_sys {
            // `early_system::read` touches only static boot memory; keep it outside `VFS_STORAGE`.
            if let Some(buf) = dest.as_deref_mut() {
                if let Some(read) = early_system::read(path, start, buf)? {
                    return Ok(Some(PreadPlan::Immediate(read)));
                }
            } else if early_system::file_len(path)?.is_some() {
                return Ok(None);
            }
        }
    }
    let mut storage = lock_vfs_storage();
    if mount_id == 0 && !on_admitted_data_drive(path) {
        if let Some(Ok(node)) = vfsd::proc_fs::lookup(path, pid) {
            if vfsd::proc_fs::is_virtual_file(node) {
                return match dest {
                    Some(buf) => storage
                        .read_proc_file_into(node, start, buf)
                        .map(|n| Some(PreadPlan::Immediate(n))),
                    None => Ok(None),
                };
            }
        }
        if let Some(file) = vfsd::proc_fs::sys_virtual_file(path) {
            return match dest {
                Some(buf) => storage
                    .read_sys_file_into(file, path, start, buf)
                    .map(|n| Some(PreadPlan::Immediate(n))),
                None => Ok(None),
            };
        }
    }
    let resolved = storage.resolve_mount_for_read(path)?;
    if resolved.caps.posix_nodes() {
        return match dest {
            Some(buf) => {
                let file_len = if resolve_open_len {
                    storage.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
                } else {
                    fallback_len
                };
                let available = file_len.saturating_sub(start);
                let want = buf.len().min(usize::try_from(available).unwrap_or(usize::MAX));
                if want == 0 {
                    return Ok(Some(PreadPlan::Immediate(0)));
                }
                resolved
                    .volume
                    .read_at(&resolved.rel_path, start, &mut buf[..want])
                    .map(|n| Some(PreadPlan::Immediate(n)))
                    .map_err(vfsd::map_fs_error)
            }
            None => Ok(None),
        };
    }
    if let Some(buf) = dest {
        if let Some(res) = with_active_shared_path_files(storage.mount_generation, |shared| {
            shared.read_at(&resolved.key, start, buf)
        })
        .flatten()
        {
            return res.map(|n| Some(PreadPlan::Immediate(n))).map_err(vfsd::map_fs_error);
        }
        let file_len = if resolve_open_len {
            storage.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
        } else {
            fallback_len
        };
        let available = file_len.saturating_sub(start);
        let want = buf.len().min(usize::try_from(available).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(Some(PreadPlan::Immediate(0)));
        }
        if clean_cache::has_writable_bound() && storage.dirty_keys.contains_key(&resolved.key) {
            return Ok(Some(PreadPlan::NeedsDrain));
        }
        if let Some(bytes) = storage.file_bytes_cache.get(&resolved.key) {
            let read = copy_file_cache_range(bytes, start, &mut buf[..want]);
            storage.file_bytes_cache_lru.touch(&resolved.key);
            return Ok(Some(PreadPlan::Immediate(read)));
        }
        let clean_cacheable = resolved.is_immutable
            || (!storage.dirty_keys.contains_key(&resolved.key)
                && !storage.is_pending_unlink_key(&resolved.key)
                && storage
                    .open_nodes
                    .get(&resolved.key)
                    .is_none_or(|node| node.writable_refs == 0));
        if let Some(rms) = resolved.read_map_source.clone() {
            if storage.ensure_read_map(&resolved.rel_path, &resolved.key, &*rms, file_len).is_ok() {
                if let Some(map) = storage
                    .read_maps
                    .get(&resolved.key)
                    .filter(|map| map.len() == file_len)
                    .cloned()
                {
                    return Ok(Some(PreadPlan::Mapped {
                        mount_id: resolved.mount_id,
                        mount_generation: storage.mount_generation,
                        storage_epoch: storage.dvm_storage_epoch,
                        rms,
                        map,
                        remote_id,
                        file_len,
                        start,
                        want,
                        small_immutable_stream: sequential && clean_cacheable,
                        clean_cacheable,
                    }));
                }
            }
        }
        Ok(Some(PreadPlan::Volume {
            mount_id: resolved.mount_id,
            mount_generation: storage.mount_generation,
            volume: resolved.volume.clone(),
            rel_path: resolved.rel_path.clone(),
            start,
            want,
        }))
    } else {
        // Header-only probe for `read_lane` admission: keep fast in-memory
        // hits and dirty keys on the receive owner.
        if shared_path_files_has_key(&resolved.key, storage.mount_generation) {
            return Ok(None);
        }
        let file_len = if resolve_open_len {
            storage.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
        } else {
            fallback_len
        };
        if file_len <= start {
            return Ok(None);
        }
        if clean_cache::has_writable_bound() && storage.dirty_keys.contains_key(&resolved.key) {
            return Ok(None);
        }
        if storage.file_bytes_cache.contains_key(&resolved.key) {
            return Ok(None);
        }
        let clean_cacheable = resolved.is_immutable
            || (!storage.dirty_keys.contains_key(&resolved.key)
                && !storage.is_pending_unlink_key(&resolved.key)
                && storage
                    .open_nodes
                    .get(&resolved.key)
                    .is_none_or(|node| node.writable_refs == 0));
        if let Some(rms) = resolved.read_map_source.clone() {
            if storage.ensure_read_map(&resolved.rel_path, &resolved.key, &*rms, file_len).is_ok() {
                if let Some(map) = storage
                    .read_maps
                    .get(&resolved.key)
                    .filter(|map| map.len() == file_len)
                    .cloned()
                {
                    return Ok(Some(PreadPlan::Mapped {
                        mount_id: resolved.mount_id,
                        mount_generation: storage.mount_generation,
                        storage_epoch: storage.dvm_storage_epoch,
                        rms,
                        map,
                        remote_id,
                        file_len,
                        start,
                        want: 0, // populated by caller from `request.arg1` & `file_len`
                        small_immutable_stream: sequential && clean_cacheable,
                        clean_cacheable,
                    }));
                }
            }
        }
        Ok(Some(PreadPlan::Volume {
            mount_id: resolved.mount_id,
            mount_generation: storage.mount_generation,
            volume: resolved.volume.clone(),
            rel_path: resolved.rel_path.clone(),
            start,
            want: 0, // populated by caller from `request.arg1` & `file_len`
        }))
    }
}

/// Header-only offload planner for stateless `PREAD64` requests. Returns `Some`
/// only when the read genuinely needs `storaged` I/O outside `VFS_STORAGE`.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_pread_offload_target(
    mount_id: u64,
    path: &str,
    fallback_len: u64,
    pid: u64,
    remote_id: u64,
    sequential: bool,
    start: u64,
    max_len: usize,
) -> Result<Option<PreadPlan>, i32> {
    let Some(mut plan) = plan_open_path_read(
        mount_id,
        path,
        fallback_len,
        pid,
        remote_id,
        true,
        sequential,
        start,
        None,
    )?
    else {
        return Ok(None);
    };
    match &mut plan {
        PreadPlan::Mapped { file_len, want, .. } => {
            let available = file_len.saturating_sub(start);
            *want = max_len.min(usize::try_from(available).unwrap_or(usize::MAX));
            if *want == 0 {
                return Ok(None);
            }
        }
        PreadPlan::Volume { want, .. } => {
            *want = max_len;
        }
        PreadPlan::Immediate(_) | PreadPlan::NeedsDrain => return Ok(None),
    }
    Ok(Some(plan))
}

/// Executes a single [`PreadPlan`] outside [`lock_vfs_storage`] and revalidates
/// mount generation / storage epoch before returning or populating `clean_cache`.
/// Returns `Ok(None)` when a mapped read became stale so the caller can replan.
pub(super) fn execute_pread_plan_once(
    plan: PreadPlan,
    dest: &mut [u8],
    readahead_buf: &mut Vec<u8>,
) -> Result<Option<usize>, i32> {
    match plan {
        PreadPlan::Immediate(read) => Ok(Some(read)),
        PreadPlan::NeedsDrain => Ok(None),
        PreadPlan::Mapped {
            mount_id,
            mount_generation,
            storage_epoch,
            rms,
            map,
            remote_id,
            file_len,
            start,
            want,
            small_immutable_stream,
            clean_cacheable,
        } => {
            let want = want.min(dest.len());
            if want == 0 {
                return Ok(Some(0));
            }
            let out = &mut dest[..want];
            let revalidate = || {
                let mut storage = lock_vfs_storage();
                storage.invalidate_caches_if_remounted();
                storage.validate_detached_read_source(
                    storage.mounts.by_id(mount_id),
                    mount_id,
                    mount_generation,
                    storage_epoch,
                    &rms,
                )
            };
            // Optional bounded read-ahead fill strictly outside `VFS_STORAGE`.
            if remote_id != 0 && clean_cache::is_enabled() {
                if let Some(window) =
                    ReadAheadWindow::plan(file_len, start, want, small_immutable_stream)
                {
                    if readahead_buf.len() < window.len {
                        if readahead_buf
                            .try_reserve_exact(window.len - readahead_buf.len())
                            .is_ok()
                        {
                            readahead_buf.resize(window.len, 0);
                        }
                    }
                    if readahead_buf.len() >= window.len {
                        let staged = &mut readahead_buf[..window.len];
                        if let Ok(outcome) = rms.read_mapped_at_tracked(&map, window.offset, staged)
                        {
                            if let (Some(proof_serial), Some(demand)) = (
                                outcome.proof_serial,
                                window.demand(staged.get(..outcome.bytes).unwrap_or(&[]), want),
                            ) {
                                if let Err(errno) = revalidate() {
                                    out.fill(0);
                                    return Err(errno);
                                }
                                out.copy_from_slice(demand);
                                if !outcome.from_local_cache || clean_cacheable {
                                    let id = map.identity();
                                    clean_cache::supply(
                                        id.volume,
                                        id.object,
                                        id.generation,
                                        storage_epoch,
                                        proof_serial,
                                        file_len,
                                        window.offset,
                                        staged,
                                        remote_id,
                                    );
                                }
                                return Ok(Some(want));
                            }
                        }
                    }
                }
            }
            let outcome = match rms.read_mapped_at_tracked(&map, start, out) {
                Ok(outcome) => outcome,
                Err(storage_core::file_io::RangeError::Stale) => return Ok(None),
                Err(err) => return Err(map_range_error(err)),
            };
            if let Err(errno) = revalidate() {
                out.fill(0);
                return Err(errno);
            }
            if let Some(proof_serial) = outcome.proof_serial {
                let can_supply_shape = !out[..outcome.bytes].is_empty()
                    && start.is_multiple_of(4096)
                    && start
                        .checked_add(outcome.bytes as u64)
                        .is_some_and(|end| {
                            end <= file_len
                                && (outcome.bytes.is_multiple_of(4096) || end == file_len)
                        });
                if can_supply_shape
                    && (!outcome.from_local_cache || (remote_id != 0 && clean_cacheable))
                {
                    let id = map.identity();
                    clean_cache::supply(
                        id.volume,
                        id.object,
                        id.generation,
                        storage_epoch,
                        proof_serial,
                        file_len,
                        start,
                        &out[..outcome.bytes],
                        remote_id,
                    );
                }
            }
            Ok(Some(outcome.bytes))
        }
        PreadPlan::Volume {
            mount_id,
            mount_generation,
            volume,
            rel_path,
            start,
            want,
        } => {
            let want = want.min(dest.len());
            if want == 0 {
                return Ok(Some(0));
            }
            let out = &mut dest[..want];
            let read = volume
                .read_at(&rel_path, start, out)
                .map_err(vfsd::map_fs_error)?;
            let still_valid = {
                let mut storage = lock_vfs_storage();
                storage.invalidate_caches_if_remounted();
                storage.mount_generation == mount_generation
                    && storage.mounts.by_id(mount_id).is_some()
            };
            if !still_valid {
                out.fill(0);
                return Err(EAGAIN);
            }
            Ok(Some(read))
        }
    }
}

/// Reads an open or path-addressed regular file without holding `VFS_STORAGE`
/// across `storaged` I/O or Ring 0 dirty drains.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_open_path_unlocked(
    mount_id: u64,
    path: &str,
    fallback_len: u64,
    pid: u64,
    remote_id: u64,
    resolve_open_len: bool,
    sequential: bool,
    start: u64,
    dest: &mut [u8],
    readahead_buf: &mut Vec<u8>,
) -> Result<usize, i32> {
    let mut drain_buf = Vec::new();
    for _attempt in 0..4 {
        let plan = plan_open_path_read(
            mount_id,
            path,
            fallback_len,
            pid,
            remote_id,
            resolve_open_len,
            sequential,
            start,
            Some(&mut *dest),
        )?
        .ok_or(EAGAIN)?;
        if matches!(plan, PreadPlan::NeedsDrain) {
            drain_dirty_all_unlocked(&mut drain_buf)?;
            continue;
        }
        if let Some(read) = execute_pread_plan_once(plan, dest, readahead_buf)? {
            return Ok(read);
        }
    }
    Err(EAGAIN)
}

impl VfsStorage {
    fn resolve_mount_for_read(&mut self, path: &str) -> Result<alloc::sync::Arc<ReadResolveEntry>, i32> {
        self.invalidate_caches_if_remounted();
        for slot in &self.read_resolve_cache {
            if let Some(entry) = slot {
                if entry.path == path {
                    return Ok(entry.clone());
                }
            }
        }
        self.ensure_tmpfs_mounts();
        if let Some(errno) = self.mounts.data_mount_error(path) {
            return Err(errno);
        }
        if !self.on_memory_mount(path) {
            self.ensure_mounted()?;
        }
        if let Some(errno) = self.mounts.data_mount_error(path) {
            return Err(errno);
        }
        let resolved = {
            let (entry, rel) = self.mounts.resolve(path).ok_or(ENOENT)?;
            let caps = entry.volume.capabilities();
            let key = cache_key_for_mount(entry.id, caps.case_policy, rel);
            let parent_key =
                parent_rel_path(rel).map(|p| cache_key_for_mount(entry.id, caps.case_policy, p));
            alloc::sync::Arc::new(ReadResolveEntry {
                mount_id: entry.id,
                path: path.to_string(),
                rel_path: rel.to_string(),
                key,
                parent_key,
                caps,
                is_immutable: entry.volume.is_immutable(),
                volume: entry.volume.clone(),
                read_map_source: entry.read_map_source.clone(),
            })
        };
        let slot = self.read_resolve_next % self.read_resolve_cache.len();
        self.read_resolve_cache[slot] = Some(resolved.clone());
        self.read_resolve_next = slot.wrapping_add(1);
        Ok(resolved)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_mounted_path_into(
        &mut self,
        path: &str,
        fallback_len: u64,
        resolve_open_len: bool,
        remote_id: u64,
        sequential: bool,
        start: u64,
        dest: &mut [u8],
        drain_held: bool,
    ) -> Result<Option<usize>, i32> {
        let resolved = self.resolve_mount_for_read(path)?;
        if resolved.caps.posix_nodes() {
            let file_len = if resolve_open_len {
                self.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
            } else {
                fallback_len
            };
            let available = file_len.saturating_sub(start);
            let want = dest.len().min(usize::try_from(available).unwrap_or(usize::MAX));
            if want == 0 {
                return Ok(Some(0));
            }
            return resolved
                .volume
                .read_at(&resolved.rel_path, start, &mut dest[..want])
                .map(Some)
                .map_err(vfsd::map_fs_error);
        }
        if let Some(res) =
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.read_at(&resolved.key, start, dest)
            })
            .flatten()
        {
            return res.map(Some).map_err(vfsd::map_fs_error);
        }
        let file_len = if resolve_open_len {
            self.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
        } else {
            fallback_len
        };
        let available = file_len.saturating_sub(start);
        let want = dest.len().min(usize::try_from(available).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(Some(0));
        }
        let dest = &mut dest[..want];
        self.read_volume_slice_resolved(
            &resolved.rel_path,
            &resolved.key,
            resolved.is_immutable,
            &resolved.volume,
            resolved.read_map_source.as_deref(),
            remote_id,
            sequential,
            file_len,
            start,
            dest,
            drain_held,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_volume_slice_resolved(
        &mut self,
        rel_path: &str,
        key: &CacheKey,
        is_immutable: bool,
        volume: &alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
        read_map_source: Option<&dyn vfsd::mount_table::ReadMapSupport>,
        remote_id: u64,
        sequential: bool,
        file_len: u64,
        start: u64,
        dest: &mut [u8],
        drain_held: bool,
    ) -> Result<Option<usize>, i32> {
        if !self.try_drain_dirty_key(key, drain_held)? {
            return Ok(None);
        }
        let cached = self
            .file_bytes_cache
            .get(key)
            .map(|bytes| copy_file_cache_range(bytes, start, dest));
        if let Some(read) = cached {
            self.file_bytes_cache_lru.touch(key);
            return Ok(Some(read));
        }

        let clean_cacheable = is_immutable
            || (!self.dirty_keys.contains_key(key)
                && !self.is_pending_unlink_key(key)
                && self
                    .open_nodes
                    .get(key)
                    .is_none_or(|node| node.writable_refs == 0));
        let cacheable_len = if clean_cacheable {
            should_materialize_file_cache(file_len, start, dest.len())
        } else {
            None
        };
        if let Some(expected_len) = cacheable_len {
            let bytes = read_volume_file_to_vec(&**volume, rel_path, expected_len)?;
            let read = copy_file_cache_range(&bytes, start, dest);
            while self
                .file_bytes_cache_bytes
                .checked_add(bytes.len())
                .is_none_or(|total| total > FILE_BYTES_CACHE_BUDGET_BYTES)
            {
                let Some(evict_key) = self.file_bytes_cache_lru.pop_lru() else {
                    self.file_bytes_cache.clear();
                    self.file_bytes_cache_bytes = 0;
                    break;
                };
                if let Some(old) = self.file_bytes_cache.remove(&evict_key) {
                    self.file_bytes_cache_bytes =
                        self.file_bytes_cache_bytes.saturating_sub(old.len());
                }
            }
            if bytes.len() <= FILE_BYTES_CACHE_BUDGET_BYTES {
                self.file_bytes_cache_bytes += bytes.len();
                self.file_bytes_cache_lru.touch(key);
                self.file_bytes_cache.insert(key.clone(), bytes);
            }
            return Ok(Some(read));
        }

        if let Some(rms) = read_map_source {
            return self
                .read_mapped_file_on(
                    rel_path,
                    key,
                    rms,
                    remote_id,
                    file_len,
                    start,
                    dest,
                    sequential && clean_cacheable,
                    clean_cacheable,
                )
                .map(Some);
        }
        volume
            .read_at(rel_path, start, dest)
            .map(Some)
            .map_err(vfsd::map_fs_error)
    }

    /// Plans and caches the on-volume read map of `path` (bounded; evicts the
    /// whole set when full). The map is the storage layer's identity of the
    /// file: its volume/object/generation never alias a different file.
    pub(super) fn ensure_read_map(
        &mut self,
        rel_path: &str,
        key: &CacheKey,
        read_map_source: &dyn vfsd::mount_table::ReadMapSupport,
        len: u64,
    ) -> Result<(), i32> {
        // A revoked map (its file, FAT chain or directory entry was written)
        // is dropped here and replanned, instead of failing every later read.
        if self
            .read_maps
            .get(key)
            .is_some_and(|map| !read_map_source.read_map_is_current(map))
        {
            self.read_maps_lru.remove(key);
            if self.last_read_map_key.as_ref() == Some(key) {
                self.last_read_map_key = None;
            }
            if let Some(old) = self.read_maps.remove(key) {
                self.read_map_bytes = self.read_map_bytes.saturating_sub(old.metadata_bytes());
                let id = old.identity();
                clean_cache::retire_hook(id.volume, id.object, id.generation);
            }
        }
        if !self.read_maps.contains_key(key) {
            let map = read_map_source
                .plan_read(rel_path, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                .map_err(map_range_error)?;
            if map.len() != len {
                return Err(EIO);
            }
            self.retain_read_map(key, alloc::sync::Arc::new(map));
        } else {
            self.read_maps_lru.touch(key);
        }
        Ok(())
    }

    /// Retain a map only after the caller has established live ownership.
    /// Read-only detached callers validate their source and never replace a
    /// different map. Locked callers have retired an old map before entry.
    pub(super) fn retain_read_map(
        &mut self, key: &CacheKey, map: alloc::sync::Arc<storage_core::file_io::FileReadMap>,
    ) {
        if self.read_maps.contains_key(key) {
            self.read_maps_lru.touch(key);
            return;
        }
        let cost = map.metadata_bytes();
        while self.read_maps.len() >= 4096
            || self
                .read_map_bytes
                .checked_add(cost)
                .is_none_or(|n| n > 8 * 1024 * 1024)
        {
            let Some(evict_key) = self.read_maps_lru.pop_lru() else {
                self.read_maps.clear();
                self.read_map_bytes = 0;
                self.last_read_map_key = None;
                clean_cache::retire_all();
                break;
            };
            if self.last_read_map_key.as_ref() == Some(&evict_key) {
                self.last_read_map_key = None;
            }
            if let Some(old) = self.read_maps.remove(&evict_key) {
                self.read_map_bytes = self.read_map_bytes.saturating_sub(old.metadata_bytes());
                let id = old.identity();
                clean_cache::retire_hook(id.volume, id.object, id.generation);
            }
        }
        self.read_map_bytes += cost;
        self.read_maps_lru.touch(key);
        self.read_maps.insert(key.clone(), map);
    }

    /// Attests the backing file of an open description for the shared library
    /// cache.
    pub(super) fn file_identity(&mut self, path: &str, len: u64) -> Result<VfsFileIdentityWire, i32> {
        self.invalidate_caches_if_remounted();
        if let Some(image_len) = early_system::file_len(path)? {
            if image_len != len {
                return Err(EIO);
            }
            return Ok(vfsd::early_system_identity(path, len));
        }
        let (mount_id, rel_path, key, _parent_key, caps, is_immutable, volume, read_map_source) =
            self.resolve_mount(path)?;
        if caps.posix_nodes() {
            // A memory filesystem has no storage epoch; its identity is the
            // per-mount node id and is always mutable, hence never cached.
            let node_id = volume.metadata(&rel_path).map_err(vfsd::map_fs_error)?.node_id;
            return Ok(VfsFileIdentityWire {
                volume: mount_id,
                object: node_id,
                generation: self.mount_generation,
                storage_epoch: 0,
                mount_generation: self.mount_generation,
                len,
                flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            });
        }
        if self.dvm_storage_epoch == 0 {
            return Err(EIO);
        }
        if !is_immutable {
            if !caps.posix_nodes()
                && mount_id != 0
                && self.dvm_storage_epoch != 0
                && len >= 4096
                && !self.dirty_keys.contains_key(&key)
                && !self.is_pending_unlink_key(&key)
                && self
                    .open_nodes
                    .get(&key)
                    .is_none_or(|node| node.writable_refs == 0)
            {
                let in_shared = with_active_shared_path_files(self.mount_generation, |shared| {
                    shared.contains(&key)
                })
                .unwrap_or(false);
                if !in_shared {
                    if let Some(rms) = read_map_source {
                        if let Some(existing) = self.read_maps.get(&key) {
                            if existing.len() != len || !rms.read_map_is_current(existing) {
                                self.read_maps_lru.remove(&key);
                                if self.last_read_map_key.as_ref() == Some(&key) {
                                    self.last_read_map_key = None;
                                }
                                if let Some(removed) = self.read_maps.remove(&key) {
                                    self.read_map_bytes =
                                        self.read_map_bytes.saturating_sub(removed.metadata_bytes());
                                }
                            }
                        }
                        if self.ensure_read_map(&rel_path, &key, &*rms, len).is_ok() {
                            if let Some(map) = self.read_maps.get(&key) {
                                if map.len() == len && rms.read_map_is_current(map) {
                                    let identity = map.identity();
                                    return Ok(VfsFileIdentityWire {
                                        volume: identity.volume,
                                        object: identity.object,
                                        generation: identity.generation,
                                        storage_epoch: self.dvm_storage_epoch,
                                        mount_generation: self.mount_generation,
                                        len,
                                        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME
                                            | rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_DEMAND_MAP,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            let node_id = volume
                .metadata(&rel_path)
                .map(|m| m.node_id)
                .unwrap_or_else(|_| path_inode(path.as_bytes()));
            return Ok(VfsFileIdentityWire {
                volume: mount_id,
                object: node_id,
                generation: self.mount_generation,
                storage_epoch: self.dvm_storage_epoch,
                mount_generation: self.mount_generation,
                len,
                flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            });
        }
        let rms = read_map_source.ok_or(EOPNOTSUPP)?;
        self.ensure_read_map(&rel_path, &key, &*rms, len)?;
        let identity = self.read_maps.get(&key).ok_or(EIO)?.identity();
        Ok(VfsFileIdentityWire {
            volume: identity.volume,
            object: identity.object,
            generation: identity.generation,
            storage_epoch: self.dvm_storage_epoch,
            mount_generation: self.mount_generation,
            len,
            flags: VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
        })
    }

    /// Only the namespace owns mount, epoch and source identity. A detached
    /// reader checks file-map currency under the device lock, not here.
    pub(super) fn validate_detached_read_source(
        &self,
        mount: Option<&vfsd::mount_table::MountEntry>,
        mount_id: u64,
        mount_generation: u64,
        storage_epoch: u64,
        source: &alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
    ) -> Result<(), i32> {
        if self.mount_generation != mount_generation
            || self.dvm_storage_epoch != storage_epoch
            || !mount.is_some_and(|entry| entry.has_detached_read_source(mount_id, source))
        {
            return Err(EAGAIN);
        }
        Ok(())
    }

    /// Resolve an already-admitted cold fault without mounting, attesting,
    /// or acquiring a device lock under the VFS namespace lock.
    pub(super) fn resolve_cold_library_mount(&self, path: &str) -> Result<ReadResolveEntry, i32> {
        if let Some(errno) = self.mounts.data_mount_error(path) {
            return Err(errno);
        }
        let (entry, rel_path) = self.mounts.resolve(path).ok_or(EAGAIN)?;
        let caps = entry.volume.capabilities();
        let key = cache_key_for_mount(entry.id, caps.case_policy, rel_path);
        Ok(ReadResolveEntry {
            mount_id: entry.id,
            path: path.to_string(),
            rel_path: rel_path.to_string(),
            key,
            // Unlike ordinary reads, the fault does not propagate a parent
            // metadata-cache miss or mutate directory cache state.
            parent_key: None,
            caps,
            is_immutable: entry.volume.is_immutable(),
            volume: entry.volume.clone(),
            read_map_source: entry.read_map_source.clone(),
        })
    }

    /// Before and after detached cold-fault bytes, check the same mounted
    /// source and exact map. A mutable map may serve only while all higher
    /// level overlays remain excluded, as at the original VFS attestation.
    pub(super) fn validate_cold_library_map(
        &self,
        resolved: &ReadResolveEntry,
        map: Option<&storage_core::file_io::FileReadMap>,
        expected: VfsFileIdentityWire,
    ) -> Result<(), i32> {
        if resolved.is_immutable != expected.is_immutable()
            || map.is_some_and(|map| {
                let id = map.identity();
                id.volume != expected.volume || id.object != expected.object
                    || id.generation != expected.generation || map.len() != expected.len
            })
        {
            return Err(EAGAIN);
        }
        let (mount, _) = self.mounts.resolve(resolved.path.as_str()).ok_or(EAGAIN)?;
        let source = resolved.read_map_source.as_ref().ok_or(EAGAIN)?;
        self.validate_detached_read_source(
            Some(mount), resolved.mount_id, expected.mount_generation, expected.storage_epoch, source,
        )?;
        if map.is_some_and(|map| source.try_read_map_is_current(map) != Some(true)) {
            return Err(EAGAIN);
        }
        if !resolved.is_immutable {
            if self.dirty_keys.contains_key(&resolved.key)
                || self.is_pending_unlink_key(&resolved.key)
                || self.open_nodes.get(&resolved.key).is_some_and(|node| node.writable_refs != 0)
            {
                return Err(EAGAIN);
            }
            if with_active_shared_path_files(self.mount_generation, |shared| {
                shared.contains(&resolved.key)
            })
            .unwrap_or(false)
            {
                return Err(EAGAIN);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn read_mapped_with_readahead(
        &mut self,
        read_map_source: &dyn vfsd::mount_table::ReadMapSupport,
        map: &storage_core::file_io::FileReadMap,
        remote_id: u64,
        len: u64,
        offset: u64,
        output: &mut [u8],
        small_immutable_stream: bool,
        clean_cacheable: bool,
        bind_if_unsupplied: bool,
    ) -> Result<usize, storage_core::file_io::RangeError> {
        let filled = (|| -> Option<usize> {
            if remote_id == 0 || !clean_cache::is_enabled() {
                return None;
            }
            let window = ReadAheadWindow::plan(len, offset, output.len(), small_immutable_stream)?;
            if self.readahead_buf.len() < window.len {
                self.readahead_buf
                    .try_reserve_exact(window.len - self.readahead_buf.len())
                    .ok()?;
                self.readahead_buf.resize(window.len, 0);
            }
            let staged = &mut self.readahead_buf[..window.len];
            let outcome = read_map_source.read_mapped_at_tracked(map, window.offset, staged).ok()?;
            let proof_serial = outcome.proof_serial?;
            output.copy_from_slice(window.demand(staged.get(..outcome.bytes)?, output.len())?);
            // `from_local_cache` refers to FatVolume's local page cache, not
            // Ring 0's clean cache. If a PREAD64 reached vfsd, Ring 0 missed,
            // so supplying here both populates Ring 0 and binds `remote_id`.
            if !outcome.from_local_cache || clean_cacheable {
                let id = map.identity();
                clean_cache::supply(
                    id.volume,
                    id.object,
                    id.generation,
                    self.dvm_storage_epoch,
                    proof_serial,
                    len,
                    window.offset,
                    staged,
                    remote_id,
                );
            }
            Some(output.len())
        })();
        if let Some(bytes) = filled {
            return Ok(bytes);
        }
        // Speculation cannot shorten a successful demand or surface an
        // error reading bytes beyond it. Retry exactly the requested span.
        let outcome = read_map_source.read_mapped_at_tracked(map, offset, output)?;
        if let Some(proof_serial) = outcome.proof_serial {
            let can_supply_shape = !output[..outcome.bytes].is_empty()
                && offset.is_multiple_of(4096)
                && offset
                    .checked_add(outcome.bytes as u64)
                    .is_some_and(|end| {
                        end <= len && (outcome.bytes.is_multiple_of(4096) || end == len)
                    });
            if can_supply_shape
                && (!outcome.from_local_cache || (remote_id != 0 && clean_cacheable))
            {
                let id = map.identity();
                clean_cache::supply(
                    id.volume,
                    id.object,
                    id.generation,
                    self.dvm_storage_epoch,
                    proof_serial,
                    len,
                    offset,
                    &output[..outcome.bytes],
                    remote_id,
                );
            } else if bind_if_unsupplied
                && clean_cacheable
                && remote_id != 0
                && len >= 4096
                && clean_cache::is_enabled()
            {
                // Freshly mapped partial/unaligned reads cannot call OP_SUPPLY,
                // so bind `remote_id` once here so subsequent reads reuse Ring 0.
                let id = map.identity();
                clean_cache::bind(
                    remote_id,
                    id.volume,
                    id.object,
                    id.generation,
                    self.dvm_storage_epoch,
                    proof_serial,
                    len,
                    false,
                );
            }
        }
        Ok(outcome.bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_mapped_file_on(
        &mut self,
        rel_path: &str,
        key: &CacheKey,
        read_map_source: &dyn vfsd::mount_table::ReadMapSupport,
        remote_id: u64,
        len: u64,
        offset: u64,
        output: &mut [u8],
        small_immutable_stream: bool,
        clean_cacheable: bool,
    ) -> Result<usize, i32> {
        if let Some(map) = self.read_maps.get(key).cloned() {
            if map.len() == len {
                match self.read_mapped_with_readahead(
                    read_map_source,
                    &map,
                    remote_id,
                    len,
                    offset,
                    output,
                    small_immutable_stream,
                    clean_cacheable,
                    false,
                ) {
                    Ok(bytes) => {
                        if self.last_read_map_key.as_ref() != Some(key) {
                            self.read_maps_lru.touch(key);
                            self.last_read_map_key = Some(key.clone());
                        }
                        return Ok(bytes);
                    }
                    Err(storage_core::file_io::RangeError::Stale) => {}
                    Err(err) => return Err(map_range_error(err)),
                }
            }
        }
        for _attempt in 0..3 {
            let newly_mapped = !self.read_maps.contains_key(key);
            self.ensure_read_map(rel_path, key, read_map_source, len)?;
            let map = self.read_maps.get(key).cloned().ok_or(EIO)?;
            if map.len() != len {
                return Err(EIO);
            }
            self.last_read_map_key = Some(key.clone());
            match self.read_mapped_with_readahead(
                read_map_source,
                &map,
                remote_id,
                len,
                offset,
                output,
                small_immutable_stream,
                clean_cacheable,
                newly_mapped,
            ) {
                Ok(bytes) => return Ok(bytes),
                Err(storage_core::file_io::RangeError::Stale) => continue,
                Err(err) => return Err(map_range_error(err)),
            }
        }
        Err(EAGAIN)
    }

    /// Resolves a snapshot request into either a warm cache hit or an
    /// immutable read plan, holding storage only for that resolution.
    ///
    /// The bulk read deliberately happens outside this call. Holding the single
    /// storage owner across a multi-megabyte volume read would block every
    /// namespace request behind it, which is the head-of-line stall this
    /// service is required not to have.
    pub(super) fn plan_executable_snapshot(
        &mut self,
        request: &VfsExecutableSnapshotRequest,
    ) -> Result<ExecutableSnapshotAdmission, i32> {
        if request.version != VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION
            || request.op != VFS_EXECUTABLE_SNAPSHOT_OP_OPEN
            || request.flags != 0
            || request.reserved0 != 0
            || request.requester_pid == 0
            || request.requester_tid == 0
            || request.max_bytes == 0
            || request.max_bytes > VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES
            || request.path_len == 0
            || request.path_len as usize > request.path.len()
        {
            return Err(EINVAL);
        }
        let raw_path =
            core::str::from_utf8(&request.path[..request.path_len as usize]).map_err(|_| EINVAL)?;
        if raw_path.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        if !raw_path.starts_with('/') {
            return Err(EINVAL);
        }
        let path = normalize_absolute_path("/", raw_path)?;
        let early_system_owned = early_system::file_len(path.as_str())?.is_some();

        self.invalidate_caches_if_remounted();
        let mut immutable_lease = if early_system_owned { None } else {
            ImmutableFatReadLease::admit(self, path.as_str()).ok()
        };
        let (mount_id, rel_path, cache_key, read_map_source) = if early_system_owned {
            (0_u64, String::new(), (0_u64, path.clone()), None)
        } else if let Some(lease) = immutable_lease.as_ref() {
            (lease.mount_id, String::new(), lease.key.clone(), None)
        } else {
            let (mid, rel, key, _pk, caps, is_immutable, _vol, rms) = self.resolve_mount(path.as_str())?;
            if caps.posix_nodes() {
                // A mutable memory file must never be sealed into the
                // mount-generation snapshot cache.
                return Err(EOPNOTSUPP);
            }
            // resolve_mount may have admitted the first boot-volume epoch.
            // Defer FAT metadata/map even on that first snapshot request.
            if is_immutable && caps.read_only {
                immutable_lease = ImmutableFatReadLease::admit(self, path.as_str()).ok();
            }
            (mid, rel, key, rms)
        };
        if let Some(snapshot) = self.executable_snapshot_cache.get_mut(&cache_key) {
            self.executable_snapshot_cache_seq =
                self.executable_snapshot_cache_seq.wrapping_add(1);
            snapshot.last_used_seq = self.executable_snapshot_cache_seq;
            let cached_fd = snapshot.fd;
            let cached_bytes = snapshot.file_bytes;
            return ExecutableSnapshotOpen::duplicate_cached(
                cached_fd,
                cached_bytes,
                self.mount_generation,
                request.max_bytes,
                duplicate_snapshot_fd,
                close_fd as fn(i32),
            ).map(ExecutableSnapshotAdmission::Cached);
        }

        if let Some(lease) = immutable_lease {
            return Ok(ExecutableSnapshotAdmission::Immutable {
                lease,
                request_id: next_executable_snapshot_request_id()?,
                max_bytes: request.max_bytes,
            });
        }
        let metadata = self.metadata(path.as_str())?;
        if metadata.kind != RemoteKind::File {
            return Err(EISDIR);
        }
        if metadata.len == 0 || metadata.len > request.max_bytes {
            return Err(if metadata.len == 0 { ENOEXEC } else { EOVERFLOW });
        }
        let file_len = usize::try_from(metadata.len).map_err(|_| EOVERFLOW)?;
        let product_interactive_snapshot = path == "/partitions/C/apps/wayclick/wayclick.elf";
        let backing = if early_system_owned {
            ExecutableSnapshotBacking::EarlySystem
        } else {
            ExecutableSnapshotBacking::DvmVolume
        };
        let storage_epoch = match backing {
            ExecutableSnapshotBacking::EarlySystem => 0,
            ExecutableSnapshotBacking::DvmVolume => {
                if self.dvm_storage_epoch == 0 {
                    return Err(EIO);
                }
                self.dvm_storage_epoch
            }
        };
        let request_id = next_executable_snapshot_request_id()?;
        let read_map = if backing == ExecutableSnapshotBacking::DvmVolume {
            let rms = read_map_source.ok_or(EOPNOTSUPP)?;
            let map = rms
                .plan_read(rel_path.as_str(), vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                .map_err(map_range_error)?;
            if map.len() != metadata.len { return Err(EIO); }
            Some(alloc::sync::Arc::new(map))
        } else { None };
        Ok(ExecutableSnapshotAdmission::Read(ExecutableSnapshotPlan {
            path,
            mount_id,
            cache_key,
            file_len,
            read_map,
            immutable_lease: None,
            metadata_len: metadata.len,
            verbose: !early_system_owned || product_interactive_snapshot,
            backing,
            storage_epoch,
            request_id,
            mount_generation: self.mount_generation,
        }))
    }

    /// Only the epoch check requires namespace ownership; detached device I/O
    /// occurs after the caller releases it.
    pub(super) fn validate_executable_snapshot_plan(
        &mut self,
        plan: &ExecutableSnapshotPlan,
    ) -> Result<(), i32> {
        self.invalidate_caches_if_remounted();
        if let Some(lease) = plan.immutable_lease.as_ref() {
            lease.validate(self)?;
        }
        if plan.mount_generation != self.mount_generation
            || (plan.backing == ExecutableSnapshotBacking::DvmVolume && plan.storage_epoch != self.dvm_storage_epoch)
        { return Err(EAGAIN); }
        Ok(())
    }

    /// Seals the completed image and admits it to the mount-generation cache.
    ///
    /// The plan was resolved against a mount generation that the bulk read ran
    /// outside of. A remount in between makes the bytes stale, and sealing them
    /// would place an image from the previous volume into the current
    /// generation's cache where no invalidation would ever reach it. The caller
    /// re-plans instead; that is a transient condition, not a failed open.
    pub(super) fn commit_executable_snapshot(
        &mut self,
        plan: &ExecutableSnapshotPlan,
        snapshot: &ExecutableSnapshotOpen,
        digest_bytes: Option<[u8; 32]>,
    ) -> Result<Option<ExecutableSnapshotOpen>, i32> {
        self.invalidate_caches_if_remounted();
        if !vfsd::snapshot_plan_is_current(plan.mount_generation, self.mount_generation)
            || (plan.backing == ExecutableSnapshotBacking::DvmVolume
                && plan.storage_epoch != self.dvm_storage_epoch)
        {
            return Err(EAGAIN);
        }
        if let Some(lease) = plan.immutable_lease.as_ref() {
            lease.validate(self)?;
        } else if let Some(map) = plan.read_map.as_ref() {
            let is_current = self
                .mounts
                .by_id(plan.mount_id)
                .and_then(|m| m.read_map_source.as_ref())
                .is_some_and(|rms| rms.read_map_is_current(map));
            if !is_current {
                return Err(EAGAIN);
            }
        }
        let path = plan.path.clone();
        let file_len = plan.file_len;
        // Another worker may have published the same path while this plan
        // read without storage ownership. Reuse that entry instead of leaking
        // its descriptor and counting the same image twice.
        if let Some(snapshot) = self
            .executable_snapshot_cache
            .get(&plan.cache_key)
            .copied()
        {
            return ExecutableSnapshotOpen::duplicate_cached(
                snapshot.fd,
                snapshot.file_bytes,
                plan.mount_generation,
                plan.metadata_len,
                duplicate_snapshot_fd,
                close_fd as fn(i32),
            ).map(Some);
        }
        if snapshot.file_bytes() != plan.metadata_len || snapshot.mount_generation() != plan.mount_generation {
            return Err(EIO);
        }
        let fd = snapshot.fd();
        if plan.verbose {
            ipc::debug_line(
                executable_snapshot_marker(
                    path.as_str(),
                    file_len,
                    plan.backing,
                    plan.mount_generation,
                )
                .as_str(),
            );
            match plan.backing {
                ExecutableSnapshotBacking::EarlySystem => {
                    let _ = ipc::product_milestone(
                        PRODUCT_MILESTONE_BOOTSTRAP_EXECUTABLE_SNAPSHOT_SEALED,
                        file_len as u64,
                        plan.mount_generation,
                    );
                }
                ExecutableSnapshotBacking::DvmVolume => {
                    // Product evidence must carry a real digest; a plan that
                    // skipped hashing cannot produce it.
                    let Some(digest) = digest_bytes else {
                        return Err(EIO);
                    };
                    let evidence = ProductExecutableSnapshotEvidence {
                        storage_epoch: plan.storage_epoch,
                        mount_generation: plan.mount_generation,
                        request_id: plan.request_id,
                        file_bytes: file_len as u64,
                        digest,
                        ..ProductExecutableSnapshotEvidence::default()
                    };
                    if ipc::product_executable_snapshot_evidence(&evidence) != 0 {
                        return Err(EIO);
                    }
                }
            }
        }

        if file_len > EXECUTABLE_SNAPSHOT_CACHE_BUDGET_BYTES {
            return Ok(None);
        }
        // Cache admission is optional. The request still owns the original
        // sealed fd if descriptor pressure refuses the separate cache handle.
        let cache_fd = match duplicate_snapshot_fd(fd) {
            Ok(fd) => fd,
            Err(_) => return Ok(None),
        };
        while self
            .executable_snapshot_cache_bytes
            .checked_add(file_len)
            .is_none_or(|total| total > EXECUTABLE_SNAPSHOT_CACHE_BUDGET_BYTES)
        {
            let Some(oldest_key) = self
                .executable_snapshot_cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(evicted) = self.executable_snapshot_cache.remove(&oldest_key) {
                self.retire_snapshot_fd(evicted.fd);
                self.executable_snapshot_cache_bytes = self
                    .executable_snapshot_cache_bytes
                    .saturating_sub(evicted.file_bytes as usize);
            }
        }
        self.executable_snapshot_cache_seq = self.executable_snapshot_cache_seq.wrapping_add(1);
        self.executable_snapshot_cache.insert(
            plan.cache_key.clone(),
            ExecutableSnapshot {
                fd: cache_fd,
                file_bytes: plan.metadata_len,
                last_used_seq: self.executable_snapshot_cache_seq,
            },
        );
        self.executable_snapshot_cache_bytes += file_len;
        Ok(None)
    }
}

impl VfsState {
    pub(super) fn render_getdents_payload(
        handle: &RemoteHandle,
        caller_pid: u64,
        cursor: u64,
        user_len: usize,
        payload: &mut [u8],
    ) -> Result<(usize, u64, bool), i32> {
        if user_len < 24 {
            return Err(EINVAL);
        }
        if handle.kind != RemoteKind::Directory {
            return Err(ENOTDIR);
        }
        // Discover virtual inventory before entering the storage owner: the
        // /dev inventory can make a synchronous call to devmgrd.
        let virtual_entries = if handle.node == 0 {
            virtual_dir_entries(&handle.path, caller_pid)?
        } else {
            None
        };
        let limit = user_len.min(payload.len());
        lock_vfs_storage().visit_directory(handle, virtual_entries, cursor, &mut payload[..limit])
    }
}

/// Inotify/directory-watch context captured directly by `open_prepare_detailed`
/// so `vfs_openat(O_CREAT)` emits `IN_CREATE`/`IN_OPEN` with zero extra lookups.
#[derive(Clone, Copy)]
pub(super) struct OpenInotifyContext {
    pub(super) created: bool,
    pub(super) mount_id: u64,
    pub(super) mount_generation: u64,
    pub(super) node: u64,
    pub(super) parent_node: u64,
    pub(super) is_dir: bool,
}

impl OpenInotifyContext {
    pub(super) fn as_tuple(self) -> (u64, u64, u64, u64, bool) {
        (
            self.mount_id,
            self.mount_generation,
            self.node,
            self.parent_node,
            self.is_dir,
        )
    }
}

pub(super) type OpenResult = Result<(u64, Option<u64>, Option<OpenInotifyContext>, Option<bool>), i32>;

struct OpenMountResult {
    mount_id: u64,
    metadata: Metadata,
    reset_live_len: bool,
    resolved: Option<alloc::sync::Arc<ReadResolveEntry>>,
    inotify: Option<OpenInotifyContext>,
    created_override: Option<bool>,
}

/// Metadata-only callers can classify a delegated `/dev` path while holding
/// storage, then release the gate before waiting for devmgrd. The tmpfs
/// overlay (e.g. `/dev/shm`) keeps precedence and is observed under that gate.
pub(super) fn path_metadata(path: &str) -> Result<Metadata, i32> {
    let mut storage = lock_vfs_storage();
    if devmgrd::owns_virtual_path(path) && !storage.tmpfs_owns(path) {
        drop(storage);
        return devmgrd::metadata(path);
    }
    storage.metadata(path)
}

impl VfsStorage {
    /// Mounts the boot-time memory filesystems (`/tmp`, `/dev/shm`, `/run`).
    /// They need no storage device, so they exist before the boot disk does.
    pub(super) fn ensure_tmpfs_mounts(&mut self) {
        if self.tmpfs_ready {
            return;
        }
        match self.mounts.mount_tmpfs_defaults(tmpfs_clock, Some(shared_frames::create_memfd_frames)) {
            Ok(()) => self.tmpfs_ready = true,
            Err(err) => debug_line(&format!("vfsd: tmpfs mount failed err={err}")),
        }
    }

    /// A memory-filesystem path never needs the boot disk, except the drive
    /// namespace: which volume (or RAM drive) a letter names is decided only
    /// once the disk has been admitted, and until then `/drives/<x>` would
    /// resolve to the empty `/drives` carrier.
    fn on_memory_mount(&self, abs_path: &str) -> bool {
        !vfsd::drive_letters::is_drive_path(abs_path)
            && matches!(
                self.mounts.resolve(abs_path),
                Some((entry, _))
                    if entry.mount_point != "/" && entry.volume.capabilities().posix_nodes()
            )
    }

    /// Whether `abs_path` lies on a memory-filesystem mount (and therefore is
    /// never one of the virtual `/dev`, `/proc`, `/sys` trees or boot FAT).
    pub(super) fn tmpfs_owns(&mut self, abs_path: &str) -> bool {
        self.ensure_tmpfs_mounts();
        // Until the disk is admitted `/drives/<x>` would resolve to the empty
        // `/drives` carrier and a request would land in it instead of on the
        // volume the letter names; settle the letters first. A disk that is
        // not ready answers `false`, and the volume path reports why.
        if vfsd::drive_letters::is_drive_path(abs_path) && self.ensure_mounted().is_err() {
            return false;
        }
        matches!(
            self.mounts.resolve(abs_path),
            Some((entry, _))
                if entry.mount_point != "/" && entry.volume.capabilities().posix_nodes()
        )
    }

    fn posix_metadata(mount_id: u64, meta: storage_core::fs::FsMetadata) -> Metadata {
        Metadata {
            kind: RemoteKind::from_fs(meta.kind),
            len: meta.len,
            // Unique across mounts: node ids are per mount.
            inode: (mount_id << 40) | (meta.node_id & ((1 << 40) - 1)),
            fs: Some(meta),
            image_mtime: None,
            dev: mount_id,
            rdev: None,
        }
    }

    pub(super) fn node_volume(
        &self,
        mount_id: u64,
    ) -> Result<alloc::sync::Arc<dyn storage_core::fs::FsVolume>, i32> {
        self.mounts
            .by_id(mount_id)
            .map(|entry| entry.volume.clone())
            .ok_or(ESTALE)
    }

    /// Synchronous node operations finish under this storage hold. Borrow the
    /// mount's existing volume instead of incrementing/decrementing its Arc on
    /// every metadata lookup and data chunk. node_volume serves owned leases.
    fn node_volume_ref(&self, mount_id: u64) -> Result<&dyn storage_core::fs::FsVolume, i32> {
        self.mounts.by_id(mount_id).map(|entry| entry.volume.as_ref()).ok_or(ESTALE)
    }

    pub(super) fn node_metadata(&self, mount_id: u64, node: u64) -> Result<Metadata, i32> {
        let meta = self
            .node_volume_ref(mount_id)?
            .metadata_node(node)
            .map_err(vfsd::map_fs_error)?;
        Ok(Self::posix_metadata(mount_id, meta))
    }

    pub(super) fn node_len(&self, mount_id: u64, node: u64) -> Option<u64> {
        self.node_metadata(mount_id, node).ok().map(|m| m.len)
    }

    /// Stable `(mount_id, node_id)` identity of the file behind a path-based
    /// (non-pinned) open description, for the advisory lock table. It is the
    /// same identity `file_identity` reports for a mutable volume: the volume's
    /// node id, or the path hash when the volume has none. The read-only
    /// early-system image has no mount and uses mount `0` with the path hash.
    pub(super) fn lock_identity(&mut self, path: &str) -> Result<(u64, u64), i32> {
        if early_system::file_len(path)?.is_some() {
            return Ok((0, path_inode(path.as_bytes())));
        }
        let (mount_id, rel_path, _key, _parent, _caps, _immutable, volume, _map) =
            self.resolve_mount(path)?;
        let node = volume
            .metadata(&rel_path)
            .map(|m| m.node_id)
            .unwrap_or_else(|_| path_inode(path.as_bytes()));
        Ok((mount_id, node))
    }

    pub(super) fn read_node(&self, mount_id: u64, node: u64, start: u64, dest: &mut [u8]) -> Result<usize, i32> {
        self.node_volume_ref(mount_id)?
            .read_node_at(node, start, dest)
            .map_err(vfsd::map_fs_error)
    }

    pub(super) fn write_node(
        &self,
        mount_id: u64,
        node: u64,
        offset: Option<u64>,
        data: &[u8],
    ) -> Result<(u64, usize, u64), i32> {
        let volume = self.node_volume_ref(mount_id)?;
        // `None` appends: length and write are one storage hold, so two
        // O_APPEND writers can never pick the same offset.
        let start = match offset {
            Some(start) => start,
            None => volume.metadata_node(node).map_err(vfsd::map_fs_error)?.len,
        };
        let (written, new_len) = volume
            .write_node_at(node, start, data)
            .map_err(vfsd::map_fs_error)?;
        Ok((start, written, new_len))
    }

    pub(super) fn unpin_node(&self, mount_id: u64, node: u64) {
        match self.node_volume_ref(mount_id) {
            Ok(volume) => volume.release_node(node),
            Err(errno) => {
                let n = UNPIN_DIAG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
                if vfsd::orphan_reclaim::diagnostic_due(n) {
                    debug_line(&format!(
                        "vfsd: unpin_node missing volume mount_id={mount_id} node={node} errno={errno} count={n}"
                    ));
                }
            }
        }
    }

    pub(super) fn ensure_mounted(&mut self) -> Result<(), i32> {
        if !self.mounts.has_root() {
            let device = BootBlockDevice::open_disk(0).inspect_err(|&errno| {
                if !block::is_transient_storage_not_ready(errno) {
                    debug_line(&format!(
                        "vfsd: volume unavailable stage=block-info errno={errno}"
                    ));
                }
            })?;
            let storage_epoch = device.generation;
            let disk_count = device.disk_count;
            let cache_proof = device.mount_cache_proof;
            let device_read_only = device.read_only;
            let barrier = device.barrier_fn();
            let write_batch = device.write_batch_fn();
            let shared_dev = SharedBlockDevice::new(device, crate::futex_park::FAT_LOCK_PARK);
            let use_ring0_clean_cache = clean_cache::is_enabled();
            let data = self.mounts
                .mount_fat_disk_with_decoupled_io(
                    shared_dev,
                    device_read_only,
                    storage_epoch,
                    use_ring0_clean_cache.then_some(clean_cache::retire_hook as fn(u64, u64, u64)),
                    !use_ring0_clean_cache,
                    Some(barrier),
                    write_batch,
                )
                .inspect_err(|&errno| {
                    debug_line(&format!(
                        "vfsd: volume unavailable stage=fat-admission errno={errno}"
                    ));
                })?;
            if let vfsd::mount_table::DataMountStatus::Unavailable(errno) = data {
                DATA_FAT_MOUNTED.store(false, core::sync::atomic::Ordering::Release);
                debug_line(&format!("vfsd: /partitions/C volume unavailable stage=fat-admission errno={errno}"));
            } else if matches!(data, vfsd::mount_table::DataMountStatus::Mounted) {
                let recovery = if !device_read_only && use_ring0_clean_cache {
                    clean_cache::prewarm(8192);
                    self.drain_dirty_all(true)
                } else {
                    Ok(())
                };
                if let Err(errno) = recovery {
                    // Preserve unacknowledged broker entries. Never fall through
                    // to the carrier or root filesystem for an unavailable C: mount.
                    self.mounts.quarantine_data(errno);
                    debug_line(&format!("vfsd: /partitions/C volume unavailable stage=dirty-recovery errno={errno}"));
                } else if !device_read_only {
                    if let Some((entry, _)) = self.mounts.resolve(vfsd::drive_letters::DRIVE_C_MOUNT) {
                        let mount_id = entry.id;
                        let volume = entry.volume.clone();
                        self.cleanup_mount_orphans(mount_id, volume);
                    }
                }
                DATA_FAT_MOUNTED.store(recovery.is_ok(), core::sync::atomic::Ordering::Release);
            }
            // Disks behind the OS disk follow `C:` and the OS disk's own later
            // partitions; every volume takes the letter its partition owns in
            // the letter book. They use no Ring0 clean cache: its proof covers
            // the OS disk only.
            for disk in 1..disk_count {
                match BootBlockDevice::open_disk(disk) {
                    Ok(extra) if extra.generation == storage_epoch => {
                        let extra_read_only = extra.read_only;
                        // The kernel clean-cache proof covers the storage
                        // generation every disk of this transport shares, so
                        // these volumes cache clean pages like `C:`. Dirty
                        // pages stay on the boot disk (`MountEntry::dirty_cache`).
                        let extra_ring0_cache = use_ring0_clean_cache && extra.mount_cache_proof.is_some();
                        let extra_barrier = extra.barrier_fn();
                        let extra_write_batch = extra.write_batch_fn();
                        let shared = SharedBlockDevice::new(extra, crate::futex_park::FAT_LOCK_PARK);
                        if let Err(errno) = self.mounts.mount_extra_disk_with_decoupled_io(
                            shared,
                            extra_read_only,
                            storage_epoch,
                            extra_ring0_cache.then_some(clean_cache::retire_hook as fn(u64, u64, u64)),
                            !extra_ring0_cache,
                            Some(extra_barrier),
                            extra_write_batch,
                        ) {
                            debug_line(&format!(
                                "vfsd: disk {disk} unavailable stage=partition-scan errno={errno}"
                            ));
                        }
                    }
                    Ok(_) => debug_line(&format!(
                        "vfsd: disk {disk} unavailable stage=block-info errno={}",
                        crate::ESTALE
                    )),
                    Err(errno) => debug_line(&format!(
                        "vfsd: disk {disk} unavailable stage=block-info errno={errno}"
                    )),
                }
            }
            let drive_mounts: Vec<_> = self
                .mounts
                .submounts_at(vfsd::drive_letters::DRIVES_ROOT)
                .into_iter()
                .filter_map(|(drive_mount_id, _)| {
                    self.mounts
                        .by_id(drive_mount_id)
                        .map(|entry| (entry.id, entry.volume.clone()))
                })
                .collect();
            for (drive_mount_id, volume) in drive_mounts {
                self.cleanup_mount_orphans(drive_mount_id, volume);
            }
            match self.mounts.letter_book_notice() {
                Some((errno, _)) if errno != 0 => debug_line(&format!(
                    "vfsd: drive letter book unreadable errno={errno}; letters are not persisted this boot"
                )),
                Some((_, dropped)) => debug_line(&format!(
                    "vfsd: drive letter book had {dropped} unusable line(s); they were dropped"
                )),
                None => {}
            }
            match self.mounts.persist_drive_letters() {
                Err(errno) => debug_line(&format!(
                    "vfsd: drive letter book not stored errno={errno}; letters are not persisted this boot"
                )),
                Ok(stored) => {
                    let report = self.mounts.drive_letter_report();
                    if stored || !report.is_empty() {
                        debug_line(&format!(
                            "vfsd: drive letters stored={stored} book=[{report}]"
                        ));
                    }
                }
            }
            for &(letter, errno) in self.mounts.drive_failures() {
                debug_line(&format!(
                    "vfsd: drive {}: volume unavailable stage=fat-admission errno={errno}",
                    letter.to_ascii_uppercase()
                ));
            }
            // `C:` is the data volume when the disk has one, else a RAM drive.
            self.mounts.mount_drive_c_ram(tmpfs_clock, Some(shared_frames::create_memfd_frames));
            self.dvm_storage_epoch = storage_epoch;
            self.dvm_cache_proof = cache_proof;
            self.read_resolve_cache = [const { None }; 16];
            // The mount is admitted against exactly this provider generation;
            // tell the readiness board (signalled after the gate is released
            // by the watcher, or by `note_lazy_mount` for a request-driven
            // mount).
            volume_watch::note_lazy_mount(self);
        }
        Ok(())
    }

    /// Drop every volume-backed mount: the storage provider was replaced,
    /// revoked or recovered, so nothing admitted against the old proof may
    /// serve another request. Open handles on the removed mounts fail closed
    /// (`ESTALE`: the mount id no longer resolves) and every cache and shared
    /// mapping keyed to the old generation is purged by the generation bump.
    /// Memory filesystems are untouched.
    pub(super) fn invalidate_volume_mounts(&mut self) {
        DATA_FAT_MOUNTED.store(false, core::sync::atomic::Ordering::Release);
        let had_volume = self.dvm_storage_epoch != 0 || self.mounts.has_root();
        let removed = self.mounts.remove_volume_backed();
        self.dvm_storage_epoch = 0;
        self.dvm_cache_proof = None;
        if had_volume || !removed.is_empty() {
            self.mount_generation = self.mount_generation.wrapping_add(1).max(1);
            clean_cache::retire_all();
            if !self.dirty_keys.is_empty() || clean_cache::has_writable_bound() {
                DIRTY_RETIRE_SEQ.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            }
            self.dirty_targets.clear();
            self.dirty_keys.clear();
            DIRTY_KEYS_COUNT.store(0, core::sync::atomic::Ordering::Release);
            self.pending_orphan_reclaims.retain_generation(self.mount_generation);
            sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
            self.invalidate_caches_if_remounted();
        }
    }

    /// A checkpoint carries no mount binding. Only the immutable image can
    /// restore an open-time attribute by name. In particular, never look up a
    /// replaced or unlinked mutable FAT file to recover an old descriptor.
    fn replay_image_mtime(&mut self, handle: &RemoteHandle) -> Result<Option<FsTimestamp>, i32> {
        let path = handle.path.as_str();
        if self.is_virtual_path(path) || early_system::file_len(path)?.is_some() {
            return Ok(None);
        }
        self.prepare_mount_lookup(path)?;
        let (mount, rel) = self.mounts.resolve(path).ok_or(ESTALE)?;
        if !mount.volume.is_immutable() {
            return Ok(None);
        }
        let meta = mount.volume.metadata(rel).map_err(vfsd::map_fs_error)?;
        if RemoteKind::from_fs(meta.kind) != handle.kind || meta.len != handle.len {
            return Err(ESTALE);
        }
        Ok(Some(meta.mtime))
    }

    fn prepare_mount_lookup(&mut self, abs_path: &str) -> Result<(), i32> {
        self.ensure_tmpfs_mounts();
        if !self.on_memory_mount(abs_path) {
            self.ensure_mounted()?;
        }
        if let Some(errno) = self.mounts.data_mount_error(abs_path) {
            return Err(errno);
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn resolve_mount(
        &mut self,
        abs_path: &str,
    ) -> Result<
        (
            u64,
            String,
            CacheKey,
            Option<CacheKey>,
            storage_core::fs::FsCapabilities,
            bool,
            alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
            Option<alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
        ),
        i32,
    > {
        self.prepare_mount_lookup(abs_path)?;
        let (entry, rel) = self.mounts.resolve(abs_path).ok_or(ENOENT)?;
        let caps = entry.volume.capabilities();
        let is_immutable = entry.volume.is_immutable();
        let key = cache_key_for_mount(entry.id, caps.case_policy, rel);
        let parent_key =
            parent_rel_path(rel).map(|p| cache_key_for_mount(entry.id, caps.case_policy, p));
        Ok((
            entry.id,
            rel.to_string(),
            key,
            parent_key,
            caps,
            is_immutable,
            entry.volume.clone(),
            entry.read_map_source.clone(),
        ))
    }

    fn remove_write_map(&mut self, key: &CacheKey) {
        if let Some(wmap) = self.write_maps.remove(key) {
            let id = wmap.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
        }
        if let Some(id_pair) = self.dirty_keys.remove(key) {
            self.dirty_targets.remove(&id_pair);
            // Bump retired sequence before decrementing count so a lock-free
            // reader observing count == 0 is guaranteed to see the new seq.
            DIRTY_RETIRE_SEQ.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            DIRTY_KEYS_COUNT.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        }
    }

    fn invalidate_path_caches(
        &mut self,
        key: &CacheKey,
        parent_key: Option<&CacheKey>,
    ) {
        self.invalidate_path_exact(key);
        // A node change can also change cached negative answers below it
        // (e.g. ENOENT becomes ENOTDIR). Skip the range scan and prefix
        // allocation when no negative entry can lie below `key`.
        if !key.1.is_empty() && self.metadata_neg_ancestors.might_contain(key) {
            for k in vfsd::mount_table::descendant_keys(&self.metadata_cache, key) {
                self.metadata_cache.remove(&k);
                self.metadata_cache_lru.remove(&k);
            }
        }
        if let Some(parent_key) = parent_key {
            self.invalidate_parent_metadata(parent_key);
        }
    }

    fn invalidate_parent_metadata(&mut self, key: &CacheKey) {
        self.dir_entries_cache.remove(key);
        self.dir_entries_cache_lru.remove(key);
        // A child change invalidates the listing, not a FAT directory's
        // path-derived identity and zero length. Direct rename/unlink and
        // remount still retire the directory itself and its descendants.
        if !matches!(self.metadata_cache.get(key), Some(Ok(meta))
            if meta.kind == RemoteKind::Directory && meta.fs.is_none() && meta.len == 0)
        {
            self.metadata_cache.remove(key);
            self.metadata_cache_lru.remove(key);
        }
    }

    fn invalidate_path_exact(&mut self, key: &CacheKey) {
        NON_MAPPED_WRITE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
        self.metadata_cache.remove(key);
        self.metadata_cache_lru.remove(key);
        self.dir_entries_cache.remove(key);
        self.dir_entries_cache_lru.remove(key);
        self.file_bytes_cache_lru.remove(key);
        if let Some(bytes) = self.file_bytes_cache.remove(key) {
            self.file_bytes_cache_bytes = self.file_bytes_cache_bytes.saturating_sub(bytes.len());
        }
        self.read_maps_lru.remove(key);
        if self.last_read_map_key.as_ref() == Some(key) {
            self.last_read_map_key = None;
        }
        if let Some(map) = self.read_maps.remove(key) {
            self.read_map_bytes = self.read_map_bytes.saturating_sub(map.metadata_bytes());
            let id = map.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
        }
        self.remove_write_map(key);
        if let Some(snapshot) = self.executable_snapshot_cache.remove(key) {
            self.retire_snapshot_fd(snapshot.fd);
            self.executable_snapshot_cache_bytes = self
                .executable_snapshot_cache_bytes
                .saturating_sub(snapshot.file_bytes as usize);
        }
    }

    // Parent metadata is invalidated by the caller. Walk strict descendants
    // once per cache; exact entries (including dirty custody) are handled here.
    fn invalidate_subtree_caches(&mut self, key: &CacheKey) {
        self.invalidate_path_exact(key);
        let descendants = vfsd::mount_table::Descendants::of(key);
        if !self.metadata_cache.is_empty() {
            for k in descendants.keys(&self.metadata_cache) {
                self.metadata_cache.remove(&k);
                self.metadata_cache_lru.remove(&k);
            }
        }
        if !self.dir_entries_cache.is_empty() {
            for k in descendants.keys(&self.dir_entries_cache) {
                self.dir_entries_cache.remove(&k);
                self.dir_entries_cache_lru.remove(&k);
            }
        }
        if !self.file_bytes_cache.is_empty() {
            for k in descendants.keys(&self.file_bytes_cache) {
                self.file_bytes_cache_lru.remove(&k);
                if let Some(bytes) = self.file_bytes_cache.remove(&k) {
                    self.file_bytes_cache_bytes =
                        self.file_bytes_cache_bytes.saturating_sub(bytes.len());
                }
            }
        }
        if !self.read_maps.is_empty() {
            for k in descendants.keys(&self.read_maps) {
                self.read_maps_lru.remove(&k);
                if self.last_read_map_key.as_ref() == Some(&k) {
                    self.last_read_map_key = None;
                }
                if let Some(map) = self.read_maps.remove(&k) {
                    self.read_map_bytes =
                        self.read_map_bytes.saturating_sub(map.metadata_bytes());
                    let id = map.identity();
                    clean_cache::retire_hook(id.volume, id.object, id.generation);
                }
            }
        }
        if !self.write_maps.is_empty() {
            for k in descendants.keys(&self.write_maps) {
                self.write_maps.remove(&k);
            }
        }
        if !self.executable_snapshot_cache.is_empty() {
            for k in descendants.keys(&self.executable_snapshot_cache) {
                if let Some(snapshot) = self.executable_snapshot_cache.remove(&k) {
                    self.retire_snapshot_fd(snapshot.fd);
                    self.executable_snapshot_cache_bytes = self
                        .executable_snapshot_cache_bytes
                        .saturating_sub(snapshot.file_bytes as usize);
                }
            }
        }
    }

    fn open_on_mount(
        &mut self,
        abs_path: &str,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
    ) -> Result<OpenMountResult, i32> {
        self.open_on_mount_with_drain(abs_path, opts, dir_only, attrs, false, false)
            .map(|opt| opt.expect("open_on_mount must wait outside storage for drain"))
    }

    fn open_on_mount_with_drain(
        &mut self,
        abs_path: &str,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
        drain_held: bool,
        want_create_verdict: bool,
    ) -> Result<Option<OpenMountResult>, i32> {
        let resolved = self.resolve_mount_for_read(abs_path)?;
        let mount_id = resolved.mount_id;
        let rel_path = &resolved.rel_path;
        let key = &resolved.key;
        let parent_key = resolved.parent_key.as_ref();
        let caps = resolved.caps;
        let volume = &resolved.volume;
        if caps.posix_nodes() {
            return Self::open_posix_node(mount_id, rel_path, &**volume, opts, dir_only, attrs)
                .map(|(mount_id, metadata, reset_live_len)| {
                    Some(OpenMountResult {
                        mount_id,
                        metadata,
                        reset_live_len,
                        resolved: Some(resolved.clone()),
                        inotify: None,
                        created_override: None,
                    })
                });
        }
        if self.is_pending_unlink_key(key) {
            return Err(if opts.create { EBUSY } else { ENOENT });
        }
        if dir_only {
            if opts.write || opts.create || opts.truncate {
                return Err(EISDIR);
            }
            let (meta, parent_node) = match resolved
                .read_map_source
                .as_ref()
                .and_then(|rms| rms.metadata_and_parent(rel_path))
            {
                Some(res) => res.map_err(vfsd::map_fs_error)?,
                None => (volume.metadata(rel_path).map_err(vfsd::map_fs_error)?, 0),
            };
            if meta.kind != FsNodeKind::Directory {
                return Err(ENOTDIR);
            }
            let inotify = resolved.read_map_source.is_some().then_some(OpenInotifyContext {
                created: false,
                mount_id,
                mount_generation: self.mount_generation,
                node: meta.node_id,
                parent_node,
                is_dir: true,
            });
            return Ok(Some(OpenMountResult {
                mount_id,
                metadata: Metadata::mounted(
                    RemoteKind::Directory,
                    0,
                    path_inode(abs_path.as_bytes()),
                    resolved.is_immutable,
                    meta.mtime,
                ),
                reset_live_len: false,
                resolved: Some(resolved),
                inotify,
                created_override: Some(false),
            }));
        }
        if (opts.create || opts.truncate || opts.write) && caps.read_only {
            if let Ok(meta) = volume.metadata(rel_path) {
                if meta.kind == FsNodeKind::Directory && opts.write {
                    return Err(EISDIR);
                }
            }
            return Err(EROFS);
        }
        if opts.truncate {
            let key_owned = key.clone();
            if !self.try_drain_dirty_key(&key_owned, drain_held)? {
                return Ok(None);
            }
        }
        let (fs_meta, created, parent_node_id, has_fat_detail) = match resolved
            .read_map_source
            .as_ref()
            .and_then(|rms| rms.open_prepare_detailed(rel_path, opts))
        {
            Some(res) => {
                let outcome = res.map_err(vfsd::map_fs_error)?;
                (outcome.metadata, outcome.created, outcome.parent_node_id, true)
            }
            None => {
                let existed = if want_create_verdict && opts.create && !opts.create_new {
                    Some(volume.metadata(rel_path).is_ok())
                } else if opts.create_new {
                    Some(false)
                } else {
                    None
                };
                let meta = volume
                    .open_prepare(rel_path, opts)
                    .map_err(vfsd::map_fs_error)?;
                (meta, existed.is_some_and(|e| !e), 0, false)
            }
        };
        if opts.create || opts.truncate {
            let key_owned = key.clone();
            let parent_owned = parent_key.cloned();
            self.invalidate_path_caches(&key_owned, parent_owned.as_ref());
        }
        let mut live_len = fs_meta.len;
        if let Some(res) = with_active_shared_path_files(self.mount_generation, |shared| {
            if opts.truncate {
                shared.truncate(key, 0).map(Ok)
            } else {
                shared.len_of(key).map(Err)
            }
        })
        .flatten()
        {
            match res {
                Ok(trunc_res) => live_len = trunc_res.map_err(vfsd::map_fs_error)?,
                Err(len) => live_len = len,
            }
        }
        let kind = match fs_meta.kind {
            FsNodeKind::File | FsNodeKind::Symlink | FsNodeKind::Socket | FsNodeKind::Fifo => {
                RemoteKind::File
            }
            FsNodeKind::Directory => RemoteKind::Directory,
        };
        let inotify = has_fat_detail.then_some(OpenInotifyContext {
            created,
            mount_id,
            mount_generation: self.mount_generation,
            node: fs_meta.node_id,
            parent_node: parent_node_id,
            is_dir: kind == RemoteKind::Directory,
        });
        let created_override = (want_create_verdict && !has_fat_detail).then_some(created);
        Ok(Some(OpenMountResult {
            mount_id,
            metadata: Metadata::mounted(
                kind,
                live_len,
                vfsd::path::path_inode_for_policy(abs_path.as_bytes(), caps.case_policy),
                resolved.is_immutable,
                fs_meta.mtime,
            ),
            reset_live_len: opts.truncate,
            resolved: Some(resolved),
            inotify,
            created_override,
        }))
    }

    /// Opens a node of a memory filesystem and pins it. The returned
    /// `Metadata::fs` carries the pinned node id; the caller owns one pin.
    fn open_posix_node(
        mount_id: u64,
        rel_path: &str,
        volume: &dyn storage_core::fs::FsVolume,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
    ) -> Result<(u64, Metadata, bool), i32> {
        if dir_only && (opts.write || opts.create || opts.truncate) {
            return Err(EISDIR);
        }
        let meta = volume
            .open_prepare_with(rel_path, opts, attrs)
            .map_err(vfsd::map_fs_error)?;
        match meta.kind {
            FsNodeKind::Directory => {}
            _ if dir_only => return Err(ENOTDIR),
            // Resolution already followed links; a symlink here means
            // `O_NOFOLLOW`, and a socket/fifo inode cannot be opened for I/O.
            FsNodeKind::Symlink => return Err(ELOOP),
            FsNodeKind::Socket | FsNodeKind::Fifo => return Err(ENXIO),
            FsNodeKind::File => {}
        }
        // Pin by path in the same storage hold that resolved it, so the node
        // named by `meta.node_id` cannot change in between.
        let node = volume.retain_node(rel_path).map_err(vfsd::map_fs_error)?;
        debug_assert_eq!(node, meta.node_id);
        Ok((mount_id, Self::posix_metadata(mount_id, meta), opts.truncate))
    }

    /// `O_TMPFILE`: an unnamed, already pinned regular file inside `abs_dir`.
    fn open_tmpfile_on_mount(
        &mut self,
        abs_dir: &str,
        writable: bool,
        attrs: FsCreateAttrs,
    ) -> Result<OpenMountResult, i32> {
        if !writable {
            return Err(EINVAL);
        }
        let (mount_id, rel_path, _key, _pk, caps, _imm, volume, _rms) =
            self.resolve_mount(abs_dir)?;
        if !caps.posix_nodes() {
            return Err(EOPNOTSUPP);
        }
        let node = volume
            .open_unnamed(&rel_path, attrs)
            .map_err(vfsd::map_fs_error)?;
        match volume.metadata_node(node) {
            Ok(meta) => Ok(OpenMountResult {
                mount_id,
                metadata: Self::posix_metadata(mount_id, meta),
                reset_live_len: false,
                resolved: None,
                inotify: None,
                created_override: None,
            }),
            Err(err) => {
                volume.release_node(node);
                Err(vfsd::map_fs_error(err))
            }
        }
    }

    fn note_open_node_and_bind(
        &mut self,
        abs_path: &str,
        len: u64,
        reset_len: bool,
        remote_id: u64,
        writable: bool,
        allow_clean_bind: bool,
        allow_writable_bind: bool,
    ) {
        if let Ok(resolved) = self.resolve_mount_for_read(abs_path) {
            self.note_open_node_and_bind_resolved(
                &resolved,
                len,
                reset_len,
                remote_id,
                writable,
                allow_clean_bind,
                allow_writable_bind,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn note_open_node_and_bind_resolved(
        &mut self,
        resolved: &ReadResolveEntry,
        len: u64,
        reset_len: bool,
        remote_id: u64,
        writable: bool,
        allow_clean_bind: bool,
        allow_writable_bind: bool,
    ) {
        {
            let key = &resolved.key;
            let entry = self.open_nodes.entry(key.clone()).or_insert(OpenNodeState {
                refs: 0,
                writable_refs: 0,
                live_len: len,
                pending_unlink: false,
                orphan_rel: None,
            });
            entry.refs = entry.refs.saturating_add(1);
            if writable {
                entry.writable_refs = entry.writable_refs.saturating_add(1);
            }
            if reset_len || entry.refs == 1 {
                entry.live_len = len;
            }
            if writable {
                let key_owned = key.clone();
                self.file_bytes_cache_lru.remove(&key_owned);
                if let Some(bytes) = self.file_bytes_cache.remove(&key_owned) {
                    self.file_bytes_cache_bytes =
                        self.file_bytes_cache_bytes.saturating_sub(bytes.len());
                }
            }
            let allow_writable_bind = allow_writable_bind
                && self.mounts.by_id(resolved.mount_id).is_some_and(|mount| mount.dirty_cache);
            if (allow_clean_bind || allow_writable_bind) && clean_cache::is_enabled() && remote_id != 0 {
                // shared_backing_path_with_drain refuses immutable volumes;
                // do not wait behind an unrelated shared-file flush here.
                let in_shared = !resolved.is_immutable
                    && shared_path_files_has_key(key, self.mount_generation);
                if !in_shared {
                    if let Some(rms) = &resolved.read_map_source {
                        if allow_writable_bind && len >= 4096 {
                            let stale_wmap = self
                                .write_maps
                                .get(key)
                                .is_some_and(|wmap| wmap.len() != len);
                            if stale_wmap {
                                self.remove_write_map(key);
                            }
                            if !self.write_maps.contains_key(key) {
                                if let Ok(wmap) = rms.plan_write_map(
                                    &resolved.rel_path,
                                    vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                                ) {
                                    if self.write_maps.len() >= 64 {
                                        self.write_maps.clear();
                                    }
                                    self.write_maps.insert(key.clone(), alloc::sync::Arc::new(wmap));
                                }
                            }
                            let bind_id = self
                                .read_maps
                                .get(key)
                                .filter(|m| m.len() == len && rms.read_map_is_current(m))
                                .map(|m| m.identity())
                                .or_else(|| {
                                    self.write_maps
                                        .get(key)
                                        .filter(|w| w.len() == len)
                                        .map(|w| w.identity())
                                });
                            if let Some(id) = bind_id {
                                if let Ok(Some(proof)) = rms.current_cache_proof() {
                                    if clean_cache::bind(
                                        remote_id,
                                        id.volume,
                                        id.object,
                                        id.generation,
                                        self.dvm_storage_epoch,
                                        proof,
                                        len,
                                        true,
                                    ) {
                                        self.dirty_targets.insert(
                                            (id.volume, id.object),
                                            (resolved.mount_id, resolved.rel_path.clone(), key.clone()),
                                        );
                                        if self.dirty_keys.insert(key.clone(), (id.volume, id.object)).is_none() {
                                            DIRTY_KEYS_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
                                        }
                                    }
                                }
                            }
                        } else if allow_clean_bind {
                            if let Some(map) = self.read_maps.get(key) {
                                if map.len() == len {
                                    // Never wait on a worker's device lock during immutable
                                    // root publication. The optional fast binding needs the
                                    // same live, generation-bound local proof as the disk.
                                    let proof = if resolved.is_immutable && self.mounts.by_id(resolved.mount_id)
                                        .is_some_and(|mount| mount.mount_point == "/")
                                    {
                                        self.dvm_cache_proof.filter(|&proof| {
                                            rms.try_read_map_is_current(map) == Some(true)
                                                && block::query_cache_proof(self.dvm_storage_epoch) == Ok(proof)
                                        })
                                    } else if rms.read_map_is_current(map) {
                                        rms.current_cache_proof().ok().flatten()
                                    } else {
                                        None
                                    };
                                    if let Some(proof) = proof {
                                        let id = map.identity();
                                        clean_cache::bind(
                                            remote_id,
                                            id.volume,
                                            id.object,
                                            id.generation,
                                            self.dvm_storage_epoch,
                                            proof,
                                            len,
                                            false,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[inline]
    pub(super) fn is_pending_unlink_key(&self, key: &CacheKey) -> bool {
        self.open_nodes.get(key).is_some_and(|n| n.pending_unlink)
            || (!self.pending_orphan_reclaims.is_empty()
                && self.pending_orphan_reclaims.blocks_path(key))
    }

    pub(super) fn note_close_node(
        &mut self,
        mount_id: u64,
        abs_path: &str,
        writable: bool,
    ) -> Option<PendingOrphanReclaimItem> {
        let (resolved_mount_id, resolved_rel, key, parent_key, case_policy, volume) =
            match self.resolve_mount_for_read(abs_path) {
                Ok(resolved) => (
                    resolved.mount_id,
                    resolved.rel_path.clone(),
                    resolved.key.clone(),
                    resolved.parent_key.clone(),
                    resolved.caps.case_policy,
                    resolved.volume.clone(),
                ),
                Err(errno) => {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: note_close_node resolve failed mount_id={mount_id} path={abs_path} errno={errno}"
                        ));
                    }
                    let Some(entry) = self.mounts.by_id(mount_id) else {
                        return None;
                    };
                    let rel = if entry.mount_point == "/" {
                        abs_path.strip_prefix('/')
                    } else if abs_path == entry.mount_point {
                        Some("")
                    } else {
                        abs_path
                            .strip_prefix(entry.mount_point.as_str())
                            .and_then(|rest| rest.strip_prefix('/'))
                    };
                    let Some(rel) = rel else {
                        if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: note_close_node mount mismatch mount_id={mount_id} mount={} path={abs_path}",
                                entry.mount_point
                            ));
                        }
                        return None;
                    };
                    let case_policy = entry.volume.capabilities().case_policy;
                    let key = cache_key_for_mount(entry.id, case_policy, rel);
                    let parent_key =
                        parent_rel_path(rel).map(|p| cache_key_for_mount(entry.id, case_policy, p));
                    (
                        entry.id,
                        rel.to_string(),
                        key,
                        parent_key,
                        case_policy,
                        entry.volume.clone(),
                    )
                }
            };

        let mut should_unlink = false;
        let mut last_ref_closed = false;
        let mut orphan_rel: Option<String> = None;
        if let Some(entry) = self.open_nodes.get_mut(&key) {
            entry.refs = entry.refs.saturating_sub(1);
            if writable {
                entry.writable_refs = entry.writable_refs.saturating_sub(1);
            }
            if entry.refs == 0 {
                last_ref_closed = true;
                should_unlink = entry.pending_unlink;
                orphan_rel = entry.orphan_rel.clone();
            }
        }
        if !last_ref_closed {
            return None;
        }

        let is_orphan_parked = orphan_rel.is_some();
        let reclaim_rel = orphan_rel.unwrap_or(resolved_rel);
        let reclaim_parent_key = if is_orphan_parked {
            Some(cache_key_for_mount(
                resolved_mount_id,
                case_policy,
                storage_fat::ORPHAN_DIR_NAME,
            ))
        } else {
            parent_key
        };

        if !should_unlink {
            let flush_err = with_active_shared_path_files(self.mount_generation, |shared| {
                shared.flush_entry(&key, &*volume)
            })
            .and_then(Result::err);
            if let Some(fs_err) = flush_err {
                let errno = vfsd::map_fs_error(fs_err);
                let now_ns = super::monotonic_nanos();
                let item = vfsd::orphan_reclaim::PendingOrphanReclaim::drain_pending(
                    resolved_mount_id,
                    self.mount_generation,
                    key.clone(),
                    reclaim_parent_key,
                    reclaim_rel,
                    false,
                    true,
                    false,
                    false,
                    1,
                    errno,
                    now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                    volume,
                );
                if let Err(dropped) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: reclaim queue full (shared flush) mount_id={resolved_mount_id} path={} errno={errno} overflow={}",
                            dropped.rel_path,
                            self.pending_orphan_reclaims.overflow_count()
                        ));
                    }
                } else if reclaim_diag_due() {
                    debug_line(&format!(
                        "vfsd: close shared flush retained for retry mount_id={resolved_mount_id} errno={errno}"
                    ));
                }
                sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
            }
            self.open_nodes.remove(&key);
            return None;
        }

        // Remove any shared mapping before deferred unlink completes; Ring 0
        // dirty pages are tracked separately via `dirty_keys`.
        with_active_shared_path_files(self.mount_generation, |shared| {
            shared.remove(&key);
        });

        match self.try_drain_dirty_key(&key, false) {
            Ok(false) => {
                let now_ns = super::monotonic_nanos();
                let mut item = vfsd::orphan_reclaim::PendingOrphanReclaim::drain_pending(
                    resolved_mount_id,
                    self.mount_generation,
                    key.clone(),
                    reclaim_parent_key,
                    reclaim_rel,
                    is_orphan_parked,
                    false,
                    true,
                    true,
                    0,
                    0,
                    now_ns,
                    volume,
                );
                let claimed = match self.pending_orphan_reclaims.enqueue_in_flight(item.clone()) {
                    Ok(id) => {
                        item.id = id;
                        Some(item)
                    }
                    Err(full) => {
                        if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: reclaim queue full (drain contended) mount_id={resolved_mount_id} path={} overflow={}",
                                full.rel_path,
                                self.pending_orphan_reclaims.overflow_count()
                            ));
                        }
                        None
                    }
                };
                self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                self.open_nodes.remove(&key);
                sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
                claimed
            }
            Err(errno) => {
                // Dirty drain failed: NEVER unlink and NEVER invalidate caches.
                // Move ownership into `pending_orphan_reclaims` for retry.
                let now_ns = super::monotonic_nanos();
                let item = vfsd::orphan_reclaim::PendingOrphanReclaim::drain_pending(
                    resolved_mount_id,
                    self.mount_generation,
                    key.clone(),
                    reclaim_parent_key,
                    reclaim_rel.clone(),
                    is_orphan_parked,
                    false,
                    true,
                    true,
                    1,
                    errno,
                    now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                    volume,
                );
                if let Err(full) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: reclaim queue full (drain err) mount_id={resolved_mount_id} path={} errno={errno} overflow={}",
                            full.rel_path,
                            self.pending_orphan_reclaims.overflow_count()
                        ));
                    }
                } else if reclaim_diag_due() {
                    debug_line(&format!(
                        "vfsd: close dirty drain failed; retaining unlink custody mount_id={resolved_mount_id} path={reclaim_rel} errno={errno}"
                    ));
                }
                self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                self.open_nodes.remove(&key);
                sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
                None
            }
            Ok(true) => {
                match volume.unlink(&reclaim_rel) {
                    Ok(()) => {
                        self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        self.open_nodes.remove(&key);
                        self.invalidate_path_caches(&key, reclaim_parent_key.as_ref());
                    }
                    Err(storage_core::fs::FsError::NotFound) => {
                        if !is_orphan_parked && reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: close unlink target vanished (non-parked) mount_id={resolved_mount_id} path={reclaim_rel}"
                            ));
                        }
                        self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        self.open_nodes.remove(&key);
                        self.invalidate_path_caches(&key, reclaim_parent_key.as_ref());
                    }
                    Err(fs_err) => {
                        let errno = vfsd::map_fs_error(fs_err);
                        let now_ns = super::monotonic_nanos();
                        let item = vfsd::orphan_reclaim::PendingOrphanReclaim::unlink_pending(
                            resolved_mount_id,
                            self.mount_generation,
                            key.clone(),
                            reclaim_parent_key,
                            reclaim_rel.clone(),
                            is_orphan_parked,
                            1,
                            errno,
                            now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                            volume,
                        );
                        if let Err(full) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                            if reclaim_diag_due() {
                                debug_line(&format!(
                                    "vfsd: reclaim queue full (unlink err) mount_id={resolved_mount_id} path={} errno={errno} overflow={}",
                                    full.rel_path,
                                    self.pending_orphan_reclaims.overflow_count()
                                ));
                            }
                        } else if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: close unlink failed; retaining orphan custody mount_id={resolved_mount_id} path={reclaim_rel} errno={errno}"
                            ));
                        }
                        self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        self.open_nodes.remove(&key);
                        sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
                    }
                }
                None
            }
        }
    }

    fn park_open_target_as_orphan(
        &self,
        mount_id: u64,
        case_policy: storage_core::fs::CasePolicy,
        volume: &dyn storage_core::fs::FsVolume,
        rms: Option<&alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
        target_rel: &str,
    ) -> Result<vfsd::orphan_reclaim::ParkedOrphan, i32> {
        let mount_point = self
            .mounts
            .by_id(mount_id)
            .map(|entry| entry.mount_point.as_str())
            .ok_or(ENOENT)?;
        vfsd::orphan_reclaim::park_target_as_orphan(
            volume,
            rms,
            mount_id,
            case_policy,
            mount_point,
            target_rel,
            &ORPHAN_NEXT_SEQ,
        )
    }

    fn cleanup_mount_orphans(
        &mut self,
        mount_id: u64,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    ) {
        let caps = volume.capabilities();
        if caps.read_only || caps.supports_unlink_while_open {
            return;
        }
        let entries = match volume.read_dir(storage_fat::ORPHAN_DIR_NAME) {
            Ok(entries) => entries,
            Err(storage_core::fs::FsError::NotFound) => return,
            Err(fs_err) => {
                if reclaim_diag_due() {
                    debug_line(&format!(
                        "vfsd: orphan dir read failed mount_id={mount_id} errno={}",
                        vfsd::map_fs_error(fs_err)
                    ));
                }
                return;
            }
        };
        let orphan_pk = cache_key_for_mount(
            mount_id,
            caps.case_policy,
            storage_fat::ORPHAN_DIR_NAME,
        );
        for entry in entries {
            if entry.kind == FsNodeKind::File && storage_fat::is_orphan_file_name(&entry.name) {
                let rel = format!("{}/{}", storage_fat::ORPHAN_DIR_NAME, entry.name);
                match volume.unlink(&rel) {
                    Ok(()) | Err(storage_core::fs::FsError::NotFound) => {}
                    Err(fs_err) => {
                        let errno = vfsd::map_fs_error(fs_err);
                        let now_ns = super::monotonic_nanos();
                        let orphan_key = cache_key_for_mount(mount_id, caps.case_policy, &rel);
                        let item = vfsd::orphan_reclaim::PendingOrphanReclaim::unlink_pending(
                            mount_id,
                            self.mount_generation,
                            orphan_key,
                            Some(orphan_pk.clone()),
                            rel.clone(),
                            true,
                            1,
                            errno,
                            now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                            volume.clone(),
                        );
                        if let Err(full) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                            if reclaim_diag_due() {
                                debug_line(&format!(
                                    "vfsd: reclaim queue full (mount orphan sweep) mount_id={mount_id} path={} errno={errno} overflow={}",
                                    full.rel_path,
                                    self.pending_orphan_reclaims.overflow_count()
                                ));
                            }
                        } else if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: mount orphan unlink failed; retaining custody mount_id={mount_id} path={rel} errno={errno}"
                            ));
                        }
                    }
                }
            }
        }
        sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
    }
}

/// Handle path retargets produced by a cross-path rename or open-file unlink
/// on a path-addressed volume (FAT) where open source and/or destination
/// handles stay live.
#[derive(Clone, Debug)]
pub(super) struct OpenRenameRetarget {
    pub(super) old_key: CacheKey,
    pub(super) new_key: CacheKey,
    pub(super) new_abs: String,
    pub(super) move_old: bool,
    pub(super) orphan_target: Option<(CacheKey, String)>,
}

pub(super) struct UnlinkOutcome {
    pub(super) status: i32,
    pub(super) retarget: Option<OpenRenameRetarget>,
}

pub(super) struct RenameOutcome {
    pub(super) status: i32,
    pub(super) retarget: Option<OpenRenameRetarget>,
}

static ORPHAN_NEXT_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Runs at most one due pending orphan reclaim strictly outside `VFS_STORAGE`.
pub(super) fn service_pending_orphan_reclaims(now_ns: u64) {
    if !has_pending_orphan_reclaims() {
        return;
    }
    let claimed = {
        let mut storage = lock_vfs_storage();
        let item = storage.pending_orphan_reclaims.claim_due(now_ns);
        sync_pending_orphan_reclaim_atomics(&storage.pending_orphan_reclaims);
        item
    };
    if let Some(item) = claimed {
        finish_pending_orphan_reclaim_unlocked(item);
    }
}

/// Finishes a claimed deferred flush/drain/unlink without holding `VFS_STORAGE`
/// across shared-file flushes, Ring 0 dirty-page drains, or `FsVolume::unlink`.
/// Any failure settles back into `pending_orphan_reclaims` with exponential
/// backoff; caches are never invalidated on failure.
pub(super) fn finish_pending_orphan_reclaim_unlocked(pending: PendingOrphanReclaimItem) {
    let outcome = vfsd::orphan_reclaim::execute_reclaim_step(
        &pending,
        |item| flush_shared_entry_for_key(&item.key, item.mount_generation, &*item.volume),
        |item| {
            let Some(_drain) = storage_owner::try_lock_drain_gate() else {
                return vfsd::orphan_reclaim::DrainStepResult::Contended;
            };
            let dirty_target = {
                let storage = lock_vfs_storage();
                if storage.mount_generation != item.mount_generation {
                    return vfsd::orphan_reclaim::DrainStepResult::StaleGeneration;
                }
                clean_cache::has_writable_bound()
                    .then(|| storage.dirty_keys.get(&item.key).copied())
                    .flatten()
            };
            if let Some((vol, obj)) = dirty_target {
                let mut staging = Vec::new();
                if let Err(errno) = clean_cache::drain_dirty(
                    vol,
                    obj,
                    false,
                    &mut staging,
                    flush_dirty_batch_unlocked,
                ) {
                    return vfsd::orphan_reclaim::DrainStepResult::Err(errno);
                }
            }
            vfsd::orphan_reclaim::DrainStepResult::Ok
        },
        |item| item.volume.unlink(&item.rel_path),
    );

    let now_ns = super::monotonic_nanos();
    let mut storage = lock_vfs_storage();
    match outcome {
        vfsd::orphan_reclaim::ReclaimStepOutcome::StaleGeneration => {
            let _ = storage.pending_orphan_reclaims.settle_success(pending.id);
        }
        vfsd::orphan_reclaim::ReclaimStepOutcome::Reclaimed { vanished_non_parked } => {
            if vanished_non_parked && reclaim_diag_due() {
                debug_line(&format!(
                    "vfsd: deferred unlink target vanished (non-parked) mount_id={} path={}",
                    pending.mount_id, pending.rel_path
                ));
            }
            if storage.pending_orphan_reclaims.settle_success(pending.id).is_some()
                && storage.mount_generation == pending.mount_generation
                && pending.needs_unlink
            {
                storage.invalidate_path_caches(&pending.key, pending.parent_key.as_ref());
            }
            if storage.pending_orphan_reclaims.take_needs_orphan_rescan() {
                let mount_ids: Vec<_> = storage
                    .mounts
                    .submounts_at(vfsd::drive_letters::DRIVES_ROOT)
                    .into_iter()
                    .filter_map(|(id, _)| {
                        storage.mounts.by_id(id).map(|entry| (entry.id, entry.volume.clone()))
                    })
                    .collect();
                for (mid, vol) in mount_ids {
                    storage.cleanup_mount_orphans(mid, vol);
                }
            }
        }
        vfsd::orphan_reclaim::ReclaimStepOutcome::Contended { needs_shared_flush } => {
            if storage.mount_generation == pending.mount_generation {
                storage.pending_orphan_reclaims.settle_requeue_unchanged(
                    pending.id,
                    needs_shared_flush,
                    now_ns.saturating_add(vfsd::orphan_reclaim::RECLAIM_BACKOFF_INITIAL_NS),
                );
            } else {
                let _ = storage.pending_orphan_reclaims.settle_success(pending.id);
            }
        }
        vfsd::orphan_reclaim::ReclaimStepOutcome::Retry {
            phase,
            needs_shared_flush,
            needs_dirty_drain,
            needs_unlink,
            errno,
        } => {
            if storage.mount_generation == pending.mount_generation {
                if let Some(failures) = storage.pending_orphan_reclaims.settle_retry(
                    pending.id,
                    phase,
                    needs_shared_flush,
                    needs_dirty_drain,
                    needs_unlink,
                    errno,
                    now_ns,
                ) {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: orphan reclaim retry mount_id={} path={} phase={phase:?} errno={errno} failures={failures}",
                            pending.mount_id, pending.rel_path
                        ));
                    }
                }
            } else {
                let _ = storage.pending_orphan_reclaims.settle_success(pending.id);
            }
        }
    }
    sync_pending_orphan_reclaim_atomics(&storage.pending_orphan_reclaims);
}

impl VfsStorage {

    pub(super) fn live_len_for_path(&mut self, abs_path: &str, fallback: u64) -> u64 {
        if let Ok((_mid, _rel, key, _pk, _caps, _imm, _vol, _rms)) = self.resolve_mount(abs_path) {
            if let Some(len) =
                with_active_shared_path_files(self.mount_generation, |shared| shared.len_of(&key))
                    .flatten()
            {
                return len;
            }
            if let Some(node) = self.open_nodes.get(&key) {
                return node.live_len;
            }
        }
        fallback
    }

    pub(super) fn live_stat_for_path(&mut self, abs_path: &str, fallback_len: u64) -> (u64, u64) {
        if let Ok((_mid, _rel, key, _pk, caps, _imm, _vol, _rms)) = self.resolve_mount(abs_path) {
            let len = with_active_shared_path_files(self.mount_generation, |shared| {
                shared.len_of(&key)
            })
            .flatten()
            .unwrap_or_else(|| {
                self.open_nodes
                    .get(&key)
                    .map_or(fallback_len, |node| node.live_len)
            });
            let inode = vfsd::path::path_inode_for_policy(abs_path.as_bytes(), caps.case_policy);
            return (len, inode);
        }
        (fallback_len, path_inode(abs_path.as_bytes()))
    }

    fn invalidate_write_data_caches_keep_clean(&mut self, key: &CacheKey) {
        NON_MAPPED_WRITE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
        self.metadata_cache.remove(key);
        self.metadata_cache_lru.remove(key);
        self.file_bytes_cache_lru.remove(key);
        if let Some(bytes) = self.file_bytes_cache.remove(key) {
            self.file_bytes_cache_bytes = self.file_bytes_cache_bytes.saturating_sub(bytes.len());
        }
        self.read_maps_lru.remove(key);
        if self.last_read_map_key.as_ref() == Some(key) {
            self.last_read_map_key = None;
        }
        if let Some(map) = self.read_maps.remove(key) {
            self.read_map_bytes = self.read_map_bytes.saturating_sub(map.metadata_bytes());
        }
        if let Some(snapshot) = self.executable_snapshot_cache.remove(key) {
            self.retire_snapshot_fd(snapshot.fd);
            self.executable_snapshot_cache_bytes = self
                .executable_snapshot_cache_bytes
                .saturating_sub(snapshot.file_bytes as usize);
        }
    }

    fn try_drain_dirty_key(&mut self, key: &CacheKey, drain_held: bool) -> Result<bool, i32> {
        if !clean_cache::has_writable_bound() {
            return Ok(true);
        }
        let Some(&(vol, obj)) = self.dirty_keys.get(key) else {
            return Ok(true);
        };
        let _guard = if drain_held {
            None
        } else {
            match storage_owner::try_lock_drain_gate() {
                Some(guard) => Some(guard),
                None => return Ok(false),
            }
        };
        let mut staging = core::mem::take(&mut self.dirty_drain_buf);
        let res = clean_cache::drain_dirty(vol, obj, false, &mut staging, |descs, data| {
            self.flush_dirty_batch(descs, data)
        });
        self.dirty_drain_buf = staging;
        res.map(|()| true)
    }

    fn drain_dirty_all(&mut self, force: bool) -> Result<(), i32> {
        assert!(
            self.try_drain_dirty_all(force, false)?,
            "drain_dirty_all called without outer drain gate during contention"
        );
        Ok(())
    }

    fn try_drain_dirty_all(&mut self, force: bool, drain_held: bool) -> Result<bool, i32> {
        if !force && !dirty_drain_might_have_pages() {
            return Ok(true);
        }
        let _guard = if drain_held {
            None
        } else {
            match storage_owner::try_lock_drain_gate() {
                Some(guard) => Some(guard),
                None => return Ok(false),
            }
        };
        let retired_before = DIRTY_RETIRE_SEQ.load(core::sync::atomic::Ordering::Acquire);
        let mut staging = core::mem::take(&mut self.dirty_drain_buf);
        let res = clean_cache::drain_dirty(0, 0, force, &mut staging, |descs, data| {
            self.flush_dirty_batch(descs, data)
        });
        self.dirty_drain_buf = staging;
        res.map(|()| {
            record_dirty_drain_verified(retired_before);
            true
        })
    }

    fn flush_dirty_batch(
        &mut self,
        descs: &[rustos_user_abi::syscall::RustosVfsCleanDirtyEntry],
        data: &[u8],
    ) -> Result<(), i32> {
        if !vfsd::dirty_drain_targets_known(descs, |entry| {
            self.dirty_targets.get(&(entry.volume, entry.object)).is_some_and(
                |(mount, _, _)| self.mounts.by_id(*mount).is_some(),
            )
        }) {
            return Err(ESTALE);
        }
        let mut i = 0usize;
        while i < descs.len() {
            let first = descs[i];
            let mut end_idx = i;
            while end_idx + 1 < descs.len() {
                let prev = descs[end_idx];
                let next = descs[end_idx + 1];
                if next.volume == first.volume
                    && next.object == first.object
                    && prev.valid_bytes == 4096
                    && next.page_index == prev.page_index + 1
                {
                    end_idx += 1;
                } else {
                    break;
                }
            }
            let last = descs[end_idx];
            let slice_start = i * 4096;
            let slice_end = end_idx * 4096 + last.valid_bytes as usize;
            let slice = &data[slice_start..slice_end];
            let offset = first.page_index * 4096;

            if let Some((mount_id, rel_path, key)) =
                self.dirty_targets.get(&(first.volume, first.object)).cloned()
            {
                let (rms, volume) = {
                    let mount = self.mounts.by_id(mount_id).ok_or(ESTALE)?;
                    (mount.read_map_source.clone(), mount.volume.clone())
                };
                let mut wrote = false;
                if let Some(rms) = rms {
                    if !self.write_maps.contains_key(&key) {
                        if let Ok(wmap) =
                            rms.plan_write_map(&rel_path, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                        {
                            if self.write_maps.len() >= 64 {
                                self.write_maps.clear();
                            }
                            self.write_maps.insert(key.clone(), alloc::sync::Arc::new(wmap));
                        }
                    }
                    if let Some(wmap) = self.write_maps.get(&key).cloned() {
                        match rms.write_mapped_at_drained(&wmap, offset, slice) {
                            Ok(bytes) => {
                                vfsd::dirty_drain_exact_write(bytes, slice.len())?;
                                wrote = true;
                            }
                            Err(storage_core::file_io::RangeError::Stale) => {
                                self.write_maps.remove(&key);
                                if let Ok(wmap2) = rms.plan_write_map(
                                    &rel_path,
                                    vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                                ) {
                                    if let Ok(bytes) = rms.write_mapped_at_drained(&wmap2, offset, slice) {
                                        vfsd::dirty_drain_exact_write(bytes, slice.len())?;
                                        wrote = true;
                                    }
                                    self.write_maps.insert(key.clone(), alloc::sync::Arc::new(wmap2));
                                }
                            }
                            Err(storage_core::file_io::RangeError::Invalid) => {
                                self.write_maps.remove(&key);
                            }
                            Err(err) => return Err(map_range_error(err)),
                        }
                    }
                }
                if !wrote {
                    let (bytes, _) = volume
                        .write_at(&rel_path, offset, slice)
                        .map_err(vfsd::map_fs_error)?;
                    vfsd::dirty_drain_exact_write(bytes, slice.len())?;
                }
                self.invalidate_write_data_caches_keep_clean(&key);
            } else {
                return Err(ESTALE);
            }
            i = end_idx + 1;
        }
        Ok(())
    }

    fn invalidate_write_data_caches(&mut self, key: &CacheKey) {
        self.metadata_cache.remove(key);
        self.metadata_cache_lru.remove(key);
        self.file_bytes_cache_lru.remove(key);
        if let Some(bytes) = self.file_bytes_cache.remove(key) {
            self.file_bytes_cache_bytes = self.file_bytes_cache_bytes.saturating_sub(bytes.len());
        }
        self.read_maps_lru.remove(key);
        if self.last_read_map_key.as_ref() == Some(key) {
            self.last_read_map_key = None;
        }
        if let Some(map) = self.read_maps.remove(key) {
            self.read_map_bytes = self.read_map_bytes.saturating_sub(map.metadata_bytes());
            let id = map.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
        }
        if let Some(snapshot) = self.executable_snapshot_cache.remove(key) {
            self.retire_snapshot_fd(snapshot.fd);
            self.executable_snapshot_cache_bytes = self
                .executable_snapshot_cache_bytes
                .saturating_sub(snapshot.file_bytes as usize);
        }
    }

    /// Writes through the mount's volume (or the live shared mapping of the
    /// path). Admission is per mount: a read-only mount is `EROFS`, a writable
    /// FAT volume mutates in place. FAT has no journal, so durability is only
    /// what [`drain_dirty_all_unlocked`] + [`flush_shared_entry_data_for_key`]
    /// plus the volume flush (device barrier) of `fsync` establishes.
    pub(super) fn write_at_path_with_drain(
        &mut self,
        abs_path: &str,
        offset: u64,
        data: &[u8],
        drain_held: bool,
    ) -> Result<Option<(usize, u64)>, i32> {
        let resolved = self.resolve_mount_for_read(abs_path)?;
        if resolved.caps.read_only {
            return Err(EROFS);
        }
        let key = &resolved.key;
        let key_owned = key.clone();
        if !self.try_drain_dirty_key(&key_owned, drain_held)? {
            return Ok(None);
        }
        let shared_res = with_active_shared_path_files(self.mount_generation, |shared| {
            shared.write_at(key, offset, data)
        })
        .flatten();
        if shared_res.is_none() && !resolved.is_immutable {
            if let Some(rms) = &resolved.read_map_source {
                let live_len = self.open_nodes.get(key).map_or(0, |node| node.live_len);
                if live_len >= 4096 && offset.saturating_add(data.len() as u64) <= live_len {
                    if !self.write_maps.contains_key(key) {
                        if let Ok(wmap) = rms.plan_write_map(
                            &resolved.rel_path,
                            vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                        ) {
                            if self.write_maps.len() >= 64 {
                                self.write_maps.clear();
                            }
                            self.write_maps.insert(key.clone(), alloc::sync::Arc::new(wmap));
                        }
                    }
                    if let Some(wmap) = self.write_maps.get(key).cloned() {
                        if wmap.len() == live_len {
                            match rms.write_mapped_at(&wmap, offset, data) {
                                Ok(written) => {
                                    let key_owned = key.clone();
                                    self.invalidate_write_data_caches(&key_owned);
                                    return Ok(Some((written, live_len)));
                                }
                                Err(storage_core::file_io::RangeError::Stale)
                                | Err(storage_core::file_io::RangeError::Invalid) => {
                                    self.remove_write_map(key);
                                }
                                Err(err) => return Err(map_range_error(err)),
                            }
                        } else {
                            self.remove_write_map(key);
                        }
                    }
                }
            }
        }
        let (written, new_len) = match shared_res {
            Some(res) => res.map_err(vfsd::map_fs_error)?,
            None => resolved
                .volume
                .write_at(&resolved.rel_path, offset, data)
                .map_err(vfsd::map_fs_error)?,
        };
        if let Some(node) = self.open_nodes.get_mut(key) {
            node.live_len = new_len;
        }
        let key_owned = key.clone();
        self.invalidate_path_caches(&key_owned, None);
        Ok(Some((written, new_len)))
    }

    pub(super) fn truncate_path_with_drain(
        &mut self,
        abs_path: &str,
        new_len: u64,
        drain_held: bool,
    ) -> Result<Option<u64>, i32> {
        let (_mid, rel_path, key, _parent_key, caps, _imm, volume, _rms) =
            self.resolve_mount(abs_path)?;
        if caps.read_only {
            return Err(EROFS);
        }
        if !self.try_drain_dirty_key(&key, drain_held)? {
            return Ok(None);
        }
        let shared_res = with_active_shared_path_files(self.mount_generation, |shared| {
            shared.truncate(&key, new_len)
        })
        .flatten();
        let actual_len = match shared_res {
            Some(res) => res.map_err(vfsd::map_fs_error)?,
            None => volume
                .truncate(&rel_path, new_len)
                .map_err(vfsd::map_fs_error)?,
        };
        if let Some(node) = self.open_nodes.get_mut(&key) {
            node.live_len = actual_len;
        }
        self.invalidate_path_caches(&key, None);
        Ok(Some(actual_len))
    }

    /// Captures the exact volume, path key, and mount generation needed to
    /// execute an fsync outside [`lock_vfs_storage`]. Runs zero I/O, zero
    /// broker syscalls, and does not lock `SHARED_PATH_FILES`, so concurrent
    /// opens on unrelated paths or namespaces never stall behind fsync
    /// preparation on the receive owner.
    pub(super) fn fsync_target(&mut self, abs_path: &str) -> Result<storage_owner::FsyncTarget, i32> {
        let owned = self.tmpfs_owns(abs_path);
        if !owned
            && (abs_path == "/proc"
                || abs_path.starts_with("/proc/")
                || abs_path == "/sys"
                || abs_path.starts_with("/sys/")
                || abs_path == "/dev"
                || abs_path.starts_with("/dev/")
                || early_system::file_len(abs_path)?.is_some())
        {
            return Err(EINVAL);
        }
        let (_mid, _rel, key, _pk, _caps, _imm, volume, _rms) = self.resolve_mount(abs_path)?;
        Ok(storage_owner::FsyncTarget {
            key,
            volume,
            mount_generation: self.mount_generation,
            memory_only: owned,
        })
    }

    /// Paths vfsd serves itself (never a writable volume): the synthetic root,
    /// `/dev`, `/proc`, `/sys`. A memory-filesystem mount that overlays part
    /// of that namespace (`/dev/shm`) is not virtual.
    fn is_virtual_path(&mut self, p: &str) -> bool {
        !self.tmpfs_owns(p)
            && (p == "/"
                || p == "/dev"
                || p.starts_with("/dev/")
                || p == "/proc"
                || p.starts_with("/proc/")
                || p == "/sys"
                || p.starts_with("/sys/"))
    }

    /// True when `path` and its immediate parent resolve to the same writable,
    /// non-POSIX mount (where `Metadata::plain` has `fs: None` and the volume
    /// itself enforces parent existence and `ENOTDIR`).
    pub(super) fn can_skip_parent_perm_check(&mut self, path: &str) -> bool {
        if self.is_virtual_path(path) {
            return false;
        }
        if !self.tmpfs_owns(path) && !matches!(early_system::file_len(path), Ok(None)) {
            return false;
        }
        match self.resolve_mount_for_read(path) {
            Ok(resolved) => {
                resolved.parent_key.is_some()
                    && !resolved.caps.posix_nodes()
                    && !resolved.caps.read_only
            }
            Err(_) => false,
        }
    }

    /// True when both rename paths and their immediate parents resolve to the
    /// same writable, non-POSIX mount.
    pub(super) fn can_skip_rename_perm_check(&mut self, old: &str, new: &str) -> bool {
        if self.is_virtual_path(old) || self.is_virtual_path(new) {
            return false;
        }
        if (!self.tmpfs_owns(old) && !matches!(early_system::file_len(old), Ok(None)))
            || (!self.tmpfs_owns(new) && !matches!(early_system::file_len(new), Ok(None)))
        {
            return false;
        }
        let (old_r, new_r) = match (
            self.resolve_mount_for_read(old),
            self.resolve_mount_for_read(new),
        ) {
            (Ok(o), Ok(n)) => (o, n),
            _ => return false,
        };
        old_r.mount_id == new_r.mount_id
            && old_r.parent_key.is_some()
            && new_r.parent_key.is_some()
            && !old_r.caps.posix_nodes()
            && !old_r.caps.read_only
    }

    pub(super) fn mkdir_path(&mut self, abs_path: &str, attrs: FsCreateAttrs, request: &VfsIpcRequest) -> i32 {
        if self.tmpfs_owns(abs_path) {
            let end = abs_path.rfind('/').unwrap_or(0);
            let parent = if end == 0 { "/" } else { &abs_path[..end] };
            let dir = match self.metadata(parent) {
                Ok(dir) if dir.kind == RemoteKind::Directory => dir,
                Ok(_) => return ENOTDIR,
                Err(errno) => return errno,
            };
            // Linux name lookup reports an existing target before testing
            // parent write permission, but still requires directory search.
            if let Err(errno) = check_metadata_permission(dir, request, 1, false) {
                return errno;
            }
            match self.metadata(abs_path) {
                Ok(_) => return EEXIST,
                Err(ENOENT) => {}
                Err(errno) => return errno,
            }
            if let Err(errno) = check_metadata_permission(dir, request, 2, false) {
                return errno;
            }
        } else if let Err(errno) = check_parent(self, abs_path, request, false) {
            return errno;
        }
        if self.is_virtual_path(abs_path) {
            return EROFS;
        }
        if !self.tmpfs_owns(abs_path) && matches!(early_system::file_len(abs_path), Ok(Some(_))) {
            return EEXIST;
        }
        let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
            match self.resolve_mount(abs_path) {
                Ok(resolved) => resolved,
                Err(errno) => return errno,
            };
        if caps.read_only {
            return EROFS;
        }
        match volume.mkdir_with(&rel_path, attrs) {
            Ok(()) => {
                self.invalidate_path_caches(&key, parent_key.as_ref());
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(super) fn unlink_path_with_drain(
        &mut self,
        abs_path: &str,
        remove_dir: bool,
        drain_held: bool,
    ) -> Option<UnlinkOutcome> {
        let err_outcome = |status: i32| Some(UnlinkOutcome { status, retarget: None });
        if self.is_virtual_path(abs_path) {
            return err_outcome(EROFS);
        }
        if !self.tmpfs_owns(abs_path) && matches!(early_system::file_len(abs_path), Ok(Some(_))) {
            return err_outcome(EROFS);
        }
        let resolved = match self.resolve_mount_for_read(abs_path) {
            Ok(resolved) => resolved,
            Err(errno) => return err_outcome(errno),
        };
        let (rel_path, key, parent_key, caps, volume, rms) = (
            &resolved.rel_path,
            &resolved.key,
            &resolved.parent_key,
            resolved.caps,
            &resolved.volume,
            resolved.read_map_source.as_ref(),
        );
        if caps.read_only {
            return err_outcome(EROFS);
        }
        if self.is_pending_unlink_key(key) {
            return err_outcome(ENOENT);
        }
        if remove_dir {
            if rel_path.is_empty() {
                return err_outcome(EBUSY);
            }
            // Drop `VFS_STORAGE` before draining all dirty pages so unrelated
            // lookups and cold faults do not stall behind writeback.
            if !drain_held && dirty_drain_might_have_pages() {
                return None;
            }
            match self.try_drain_dirty_all(false, drain_held) {
                Ok(true) => {}
                Ok(false) => return None,
                Err(errno) => return err_outcome(errno),
            }
            return err_outcome(match volume.rmdir(rel_path) {
                Ok(()) => {
                    self.invalidate_subtree_caches(key);
                    if let Some(parent) = parent_key.as_ref() {
                        self.invalidate_parent_metadata(parent);
                    }
                    0
                }
                Err(err) => vfsd::map_fs_error(err),
            });
        }
        // Even a deferred unlink invalidates the write map and dirty target.
        // Do not retire that identity on contention or failed writeback.
        match self.try_drain_dirty_key(key, drain_held) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(errno) => return err_outcome(errno),
        }
        if !caps.supports_unlink_while_open && self.open_nodes.get(key).is_some_and(|n| n.refs > 0) {
            match volume.metadata(rel_path) {
                Ok(meta) if meta.kind == FsNodeKind::Directory => return err_outcome(EISDIR),
                Ok(_) => {}
                Err(err) => return err_outcome(vfsd::map_fs_error(err)),
            }
            // Retire clean_cache/read_maps/write_maps after the dirty drain and
            // before parking the directory entry under `ORPHAN_DIR_NAME`.
            self.invalidate_path_exact(key);
            let parked = match self.park_open_target_as_orphan(
                resolved.mount_id,
                caps.case_policy,
                &**volume,
                rms,
                rel_path,
            ) {
                Ok(parked) => parked,
                Err(errno) => return err_outcome(errno),
            };
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.rename(key, parked.key.clone(), parked.rel.clone());
            });
            if let Some(mut node) = self.open_nodes.remove(key) {
                if !node.pending_unlink {
                    node.pending_unlink = true;
                    self.pending_unlink_count = self.pending_unlink_count.saturating_add(1);
                }
                node.orphan_rel = Some(parked.rel.clone());
                self.open_nodes.insert(parked.key.clone(), node);
            }
            self.invalidate_path_caches(key, parent_key.as_ref());
            self.invalidate_path_caches(&parked.key, None);
            self.invalidate_parent_metadata(&parked.parent_key);
            return Some(UnlinkOutcome {
                status: 0,
                retarget: Some(OpenRenameRetarget {
                    old_key: key.clone(),
                    new_key: key.clone(),
                    new_abs: String::new(),
                    move_old: false,
                    orphan_target: Some((parked.key, parked.abs)),
                }),
            });
        }
        err_outcome(match volume.unlink(rel_path) {
            Ok(()) => {
                with_active_shared_path_files(self.mount_generation, |shared| {
                    shared.remove(key);
                });
                self.invalidate_path_caches(key, parent_key.as_ref());
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        })
    }

    pub(super) fn canonical_key_for_path(&mut self, abs_path: &str) -> Option<CacheKey> {
        self.resolve_mount_for_read(abs_path).ok().map(|r| r.key.clone())
    }

    pub(super) fn rename_paths_with_drain_detailed(
        &mut self,
        old_abs: &str,
        new_abs: &str,
        no_replace: bool,
        drain_held: bool,
    ) -> Option<RenameOutcome> {
        let err_outcome = |status: i32| Some(RenameOutcome { status, retarget: None });
        if self.is_virtual_path(old_abs) || self.is_virtual_path(new_abs) {
            return err_outcome(EROFS);
        }
        let early_owned = |path: &str| matches!(early_system::file_len(path), Ok(Some(_)));
        if (!self.tmpfs_owns(old_abs) && early_owned(old_abs))
            || (!self.tmpfs_owns(new_abs) && early_owned(new_abs))
        {
            return err_outcome(EROFS);
        }
        // Only mount routing and normalized keys are generation-cached.
        // Permissions, open nodes, writeback and the rename stay live.
        let old = match self.resolve_mount_for_read(old_abs) {
            Ok(r) => r,
            Err(e) => return err_outcome(e),
        };
        let new = match self.resolve_mount_for_read(new_abs) {
            Ok(r) => r,
            Err(e) => return err_outcome(e),
        };
        let (old_key, new_key) = (&old.key, &new.key);
        let (old_rel, new_rel) = (&old.rel_path, &new.rel_path);
        let (old_pk, new_pk) = (&old.parent_key, &new.parent_key);
        let (old_caps, volume) = (old.caps, &old.volume);
        if old.mount_id != new.mount_id {
            return err_outcome(EXDEV);
        }
        if old_caps.read_only {
            return err_outcome(EROFS);
        }
        if self.is_pending_unlink_key(old_key) {
            return err_outcome(ENOENT);
        }
        // Renaming a file onto itself without RENAME_NOREPLACE is a POSIX
        // no-op even when the file is open on a path-addressed volume.
        if old_key == new_key && !no_replace {
            return err_outcome(match volume.metadata(old_rel) {
                Ok(_) => 0,
                Err(err) => vfsd::map_fs_error(err),
            });
        }
        let old_open = self.open_nodes.get(old_key).is_some_and(|n| n.refs > 0);
        let new_open = self.open_nodes.get(new_key).is_some_and(|n| n.refs > 0);
        let new_pending_unlink = self.is_pending_unlink_key(new_key);
        let mut old_known_file = matches!(
            self.metadata_cache.get(old_key),
            Some(Ok(meta)) if meta.kind == RemoteKind::File
        );
        let open_fat_rename = !old_caps.supports_unlink_while_open && (old_open || new_open);
        let mut new_exists = false;
        if open_fat_rename {
            let old_meta = match volume.metadata(old_rel) {
                Ok(meta) => meta,
                Err(err) => return err_outcome(vfsd::map_fs_error(err)),
            };
            // Renaming an open directory (or replacing with a directory) stays
            // EBUSY on path-addressed FAT volumes.
            if old_meta.kind == storage_core::fs::FsNodeKind::Directory {
                return err_outcome(EBUSY);
            }
            old_known_file = true;
            match volume.metadata(new_rel) {
                Ok(new_meta) => {
                    if new_meta.kind == storage_core::fs::FsNodeKind::Directory {
                        return err_outcome(EISDIR);
                    }
                    if no_replace && !new_pending_unlink {
                        return err_outcome(EEXIST);
                    }
                    new_exists = true;
                }
                Err(storage_core::fs::FsError::NotFound) => {
                    if new_open {
                        // Do not overwrite a live open_nodes record whose
                        // backing path already vanished externally.
                        return err_outcome(EBUSY);
                    }
                }
                Err(err) => return err_outcome(vfsd::map_fs_error(err)),
            }
        }
        // A path-addressed volume cannot rename a directory out from under
        // descriptors that name their file by path.
        if !old_caps.supports_unlink_while_open
            && !old_known_file
            && !old_key.1.is_empty()
            && !self.open_nodes.is_empty()
            && vfsd::mount_table::Descendants::of(old_key)
                .entries(&self.open_nodes)
                .any(|(_, node)| node.refs > 0)
        {
            return err_outcome(EBUSY);
        }
        // FAT 8.3 aliases are distinct vfsd path keys. A path-only drain
        // could miss dirty data for the same directory entry, so keep the
        // global writeback barrier until rename can fence physical identities.
        // Drop `VFS_STORAGE` before draining all dirty pages so unrelated
        // lookups and cold faults do not stall behind writeback.
        if !drain_held && dirty_drain_might_have_pages() {
            return None;
        }
        let rms = old.read_map_source.as_ref();
        if open_fat_rename {
            let need_orphan = new_open && new_exists;
            let mount_point = if need_orphan {
                match self.mounts.by_id(old.mount_id) {
                    Some(entry) => entry.mount_point.clone(),
                    None => return err_outcome(ENOENT),
                }
            } else {
                String::new()
            };
            let run_open_rename = || -> Result<(bool, Option<vfsd::orphan_reclaim::ParkedOrphan>), (i32, Option<vfsd::orphan_reclaim::ParkedOrphan>)> {
                if need_orphan {
                    let parked = match vfsd::orphan_reclaim::park_target_as_orphan(
                        &**volume,
                        rms,
                        old.mount_id,
                        old_caps.case_policy,
                        &mount_point,
                        new_rel,
                        &ORPHAN_NEXT_SEQ,
                    ) {
                        Ok(parked) => parked,
                        Err(errno) => return Err((errno, None)),
                    };
                    match vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, old_rel, new_rel, true, false, true) {
                        Ok(is_dir) => Ok((is_dir, Some(parked))),
                        Err(errno) => {
                            // Best-effort rollback so a failed move leaves dst intact.
                            if vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, &parked.rel, new_rel, false, true, true).is_ok() {
                                Err((errno, None))
                            } else {
                                // Rollback failed: keep live dst handles pointing at the orphan.
                                Err((errno, Some(parked)))
                            }
                        }
                    }
                } else {
                    vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, old_rel, new_rel, !no_replace, no_replace, true)
                        .map(|is_dir| (is_dir, None))
                        .map_err(|errno| (errno, None))
                }
            };
            // Retire clean_cache/read_maps/write_maps after the dirty drain and
            // before mutating directory entries so Ring 0 can never serve stale pages.
            let res = if drain_held {
                if let Err(errno) = self.try_drain_dirty_all(false, true) {
                    return err_outcome(errno);
                }
                self.invalidate_path_exact(old_key);
                if old_key != new_key {
                    self.invalidate_path_exact(new_key);
                }
                run_open_rename()
            } else {
                self.invalidate_path_exact(old_key);
                if old_key != new_key {
                    self.invalidate_path_exact(new_key);
                }
                run_open_rename()
            };
            let (status, move_old, orphan_info) = match res {
                Ok((_, orphan_info)) => (0, old_open, orphan_info),
                Err((errno, orphan_info)) => (errno, false, orphan_info),
            };
            let retarget = if status == 0 || orphan_info.is_some() {
                let orphan_target = if let Some(parked) = orphan_info {
                    with_active_shared_path_files(self.mount_generation, |shared| {
                        shared.rename(new_key, parked.key.clone(), parked.rel.clone());
                    });
                    if let Some(mut node) = self.open_nodes.remove(new_key) {
                        if !node.pending_unlink {
                            node.pending_unlink = true;
                            self.pending_unlink_count = self.pending_unlink_count.saturating_add(1);
                        }
                        node.orphan_rel = Some(parked.rel.clone());
                        self.open_nodes.insert(parked.key.clone(), node);
                    }
                    self.invalidate_path_caches(&parked.key, None);
                    self.invalidate_parent_metadata(&parked.parent_key);
                    Some((parked.key, parked.abs))
                } else {
                    None
                };
                if move_old {
                    with_active_shared_path_files(self.mount_generation, |shared| {
                        shared.rename(old_key, new_key.clone(), new_rel.clone());
                    });
                    if let Some(mut node) = self.open_nodes.remove(old_key) {
                        if self.open_nodes.get(new_key).is_some_and(|n| n.pending_unlink) {
                            self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        }
                        node.pending_unlink = false;
                        node.orphan_rel = None;
                        self.open_nodes.insert(new_key.clone(), node);
                    }
                } else if status == 0 {
                    with_active_shared_path_files(self.mount_generation, |shared| {
                        shared.rename(old_key, new_key.clone(), new_rel.clone());
                    });
                }
                self.invalidate_path_caches(old_key, None);
                if old_key != new_key {
                    self.invalidate_path_caches(new_key, None);
                }
                if let Some(parent) = old_pk.as_ref() {
                    self.invalidate_parent_metadata(parent);
                }
                if new_pk != old_pk {
                    if let Some(parent) = new_pk.as_ref() {
                        self.invalidate_parent_metadata(parent);
                    }
                }
                Some(OpenRenameRetarget {
                    old_key: old_key.clone(),
                    new_key: new_key.clone(),
                    new_abs: new_abs.to_string(),
                    move_old,
                    orphan_target,
                })
            } else {
                None
            };
            return Some(RenameOutcome { status, retarget });
        }
        let mut renamed_is_dir = true;
        let do_rename = |is_dir: &mut bool| {
            vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, old_rel, new_rel, !no_replace, no_replace, old_known_file)
                .map(|dir| {
                    *is_dir = dir;
                })
        };
        let renamed = if drain_held {
            vfsd::rename_after_dirty_drain(
                || self.try_drain_dirty_all(false, true).map(|_| ()),
                || do_rename(&mut renamed_is_dir),
            )
        } else {
            do_rename(&mut renamed_is_dir)
        };
        Some(match renamed {
            Ok(()) => {
                with_active_shared_path_files(self.mount_generation, |shared| {
                    shared.rename(old_key, new_key.clone(), new_rel.clone());
                });
                if renamed_is_dir {
                    self.invalidate_subtree_caches(old_key);
                    if old_key != new_key {
                        self.invalidate_subtree_caches(new_key);
                    }
                } else {
                    self.invalidate_path_caches(old_key, None);
                    if old_key != new_key {
                        self.invalidate_path_caches(new_key, None);
                    }
                }
                if let Some(parent) = old_pk.as_ref() {
                    self.invalidate_parent_metadata(parent);
                }
                if new_pk != old_pk {
                    if let Some(parent) = new_pk.as_ref() {
                        self.invalidate_parent_metadata(parent);
                    }
                }
                RenameOutcome { status: 0, retarget: None }
            }
            Err(errno) => RenameOutcome { status: errno, retarget: None },
        })
    }

    pub(super) fn statfs_path(&mut self, abs_path: &str) -> Result<VfsStatFsWire, i32> {
        if self.is_virtual_path(abs_path) {
            return Ok(VfsStatFsWire {
                f_type: 0x0102_1994,
                f_bsize: 4096,
                f_namelen: 255,
                f_frsize: 4096,
                ..VfsStatFsWire::default()
            });
        }
        let (mid, _rel, _key, _pk, _caps, is_immutable, volume, _rms) =
            self.resolve_mount(abs_path)?;
        let st = volume.statfs().map_err(vfsd::map_fs_error)?;
        Ok(VfsStatFsWire {
            f_type: st.fs_type_magic as i64,
            f_bsize: st.block_size as i64,
            f_blocks: st.total_blocks,
            f_bfree: st.free_blocks,
            f_bavail: st.avail_blocks,
            f_files: st.total_inodes,
            f_ffree: st.free_inodes,
            f_fsid: [0, mid as i32],
            f_namelen: i64::from(st.max_name_len),
            f_frsize: st.block_size as i64,
            f_flags: if is_immutable { 1 } else { 0 },
            f_spare: [0; 4],
        })
    }

    pub(super) fn symlink_path(&mut self, target: &str, link_abs: &str, attrs: FsCreateAttrs) -> i32 {
        if self.is_virtual_path(link_abs) {
            return EROFS;
        }
        let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
            match self.resolve_mount(link_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        if caps.read_only {
            return EROFS;
        }
        match volume.symlink_with(target, &rel_path, attrs) {
            Ok(()) => {
                self.invalidate_path_caches(&key, parent_key.as_ref());
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(super) fn readlink_path(&mut self, abs_path: &str) -> Result<String, i32> {
        let (_mid, rel_path, _key, _pk, caps, _imm, volume, _rms) = self.resolve_mount(abs_path)?;
        if !caps.supports_symlinks {
            // Existing non-link nodes are EINVAL, missing ones ENOENT.
            return Err(match volume.metadata(&rel_path) {
                Ok(_) => EINVAL,
                Err(err) => vfsd::map_fs_error(err),
            });
        }
        volume.readlink(&rel_path).map_err(vfsd::map_fs_error)
    }

    pub(super) fn mknod_path(
        &mut self,
        abs_path: &str,
        mode: u64,
        attrs: FsCreateAttrs,
    ) -> Result<Option<(u64, u64)>, i32> {
        use rustos_user_abi::syscall::{vfs_mknod_kind, VfsMknodKind};
        let kind = vfs_mknod_kind(mode).ok_or(EINVAL)?;
        if kind == VfsMknodKind::Device {
            return Err(EPERM);
        }
        if self.is_virtual_path(abs_path) {
            return Err(EROFS);
        }
        let (mount, rel_path, key, parent_key, caps, _imm, volume, _rms) =
            self.resolve_mount(abs_path)?;
        if caps.read_only {
            return Err(EROFS);
        }
        let result = match kind {
            VfsMknodKind::Socket => volume.mknod_socket(&rel_path, attrs)
                .map(|node| Some((mount, node))),
            VfsMknodKind::Fifo => volume.mknod_fifo(&rel_path, attrs).map(|_| None),
            VfsMknodKind::Regular => volume
                .open_prepare_with(
                    &rel_path,
                    FsOpenOptions {
                        create: true,
                        create_new: true,
                        ..FsOpenOptions::default()
                    },
                    attrs,
                )
                .map(|_| None),
            VfsMknodKind::Device => unreachable!(),
        };
        let socket = result.map_err(vfsd::map_fs_error)?;
        self.invalidate_path_caches(&key, parent_key.as_ref());
        Ok(socket)
    }

    pub(super) fn chmod_path(&mut self, abs_path: &str, mode: u32) -> i32 {
        if self.is_virtual_path(abs_path) {
            return EROFS;
        }
        let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
            match self.resolve_mount(abs_path) {
                Ok(r) => r,
                Err(e) => return e,
            };
        if caps.read_only {
            return EROFS;
        }
        match volume.chmod(&rel_path, mode) {
            Ok(()) => {
                self.invalidate_path_caches(&key, parent_key.as_ref());
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(super) fn chmod_node(&mut self, mount_id: u64, node: u64, mode: u32) -> i32 {
        match self
            .node_volume(mount_id)
            .and_then(|volume| volume.chmod_node(node, mode).map_err(vfsd::map_fs_error))
        {
            Ok(()) => 0,
            Err(errno) => errno,
        }
    }

    /// `chown(2)` of a resolved path or a pinned node. One storage hold judges
    /// the credentials and applies the change.
    ///
    /// A volume that stores POSIX owners records the ids. One that cannot (FAT)
    /// reports owner 0 / group 0 for every node, so the call succeeds as a
    /// no-op when it asks for exactly that and is `EPERM` otherwise, which is
    /// what Linux vfat does for a request that differs from the mount's own
    /// owner. Read-only mounts and virtual trees are `EROFS`.
    pub(super) fn chown_target(
        &mut self,
        target: AttrTarget<'_>,
        cred: vfsd::permissions::OwnerCredentials,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> i32 {
        let (volume, posix, owner, key) = match target {
            AttrTarget::Node(mount_id, node) => {
                let volume = match self.node_volume(mount_id) {
                    Ok(volume) => volume,
                    Err(errno) => return errno,
                };
                let meta = match volume.metadata_node(node) {
                    Ok(meta) => meta,
                    Err(err) => return vfsd::map_fs_error(err),
                };
                (volume, true, (meta.uid, meta.gid), None)
            }
            AttrTarget::Path(abs_path) => {
                if self.is_virtual_path(abs_path) {
                    return EROFS;
                }
                let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
                    match self.resolve_mount(abs_path) {
                        Ok(r) => r,
                        Err(e) => return e,
                    };
                if caps.read_only {
                    return EROFS;
                }
                let posix = caps.posix_nodes();
                let owner = if posix {
                    match volume.metadata(&rel_path) {
                        Ok(meta) => (meta.uid, meta.gid),
                        Err(err) => return vfsd::map_fs_error(err),
                    }
                } else {
                    match volume.metadata(&rel_path) {
                        Ok(_) => (0, 0),
                        Err(err) => return vfsd::map_fs_error(err),
                    }
                };
                (volume, posix, owner, Some((key, parent_key, rel_path)))
            }
        };
        if !vfsd::permissions::chown_allowed(owner.0, owner.1, cred, uid, gid) {
            return EPERM;
        }
        if !posix {
            let unchanged = |id: Option<u32>| id.is_none_or(|id| id == 0);
            return if unchanged(uid) && unchanged(gid) { 0 } else { EPERM };
        }
        let result = match (target, &key) {
            (AttrTarget::Node(_, node), _) => volume.chown_node(node, uid, gid),
            (AttrTarget::Path(_), Some((_, _, rel_path))) => volume.chown(rel_path, uid, gid),
            (AttrTarget::Path(_), None) => return EINVAL,
        };
        match result {
            Ok(()) => {
                if let Some((key, parent_key, _)) = key {
                    self.invalidate_path_caches(&key, parent_key.as_ref());
                }
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    /// `link(2)` of two resolved paths. Hard links exist on volumes with POSIX
    /// nodes only (`EPERM` on FAT, as Linux vfat); two mounts are `EXDEV`.
    pub(super) fn link_paths(&mut self, old_abs: &str, new_abs: &str) -> i32 {
        if self.is_virtual_path(old_abs) || self.is_virtual_path(new_abs) {
            return EPERM;
        }
        let (old_mount, old_rel, _k, _pk, _caps, _imm, volume, _rms) =
            match self.resolve_mount(old_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        let (new_mount, new_rel, key, parent_key, caps, _imm, _volume, _rms) =
            match self.resolve_mount(new_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        if old_mount != new_mount {
            return EXDEV;
        }
        if caps.read_only {
            return EROFS;
        }
        if !caps.posix_nodes() {
            return EPERM;
        }
        let status = Self::link_status(volume.link(&old_rel, &new_rel));
        if status == 0 {
            self.invalidate_path_caches(&key, parent_key.as_ref());
        }
        status
    }

    /// Gives the pinned node of an open description a new name
    /// (`O_TMPFILE`, `linkat` through `/proc/self/fd`).
    pub(super) fn link_node_path(&mut self, mount_id: u64, node: u64, new_abs: &str) -> i32 {
        if self.is_virtual_path(new_abs) {
            return EPERM;
        }
        let (new_mount, new_rel, key, parent_key, caps, _imm, volume, _rms) =
            match self.resolve_mount(new_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        if new_mount != mount_id {
            return EXDEV;
        }
        if caps.read_only {
            return EROFS;
        }
        if !caps.posix_nodes() {
            return EPERM;
        }
        let status = Self::link_status(volume.link_node(node, &new_rel));
        if status == 0 {
            self.invalidate_path_caches(&key, parent_key.as_ref());
        }
        status
    }

    /// `link(2)` errno of a volume result: a directory source is `EPERM`
    /// (the volume's `PermissionDenied`), a full link count `EMLINK`.
    fn link_status(result: Result<(), storage_core::fs::FsError>) -> i32 {
        use storage_core::fs::FsError;
        const EMLINK: i32 = 31;
        match result {
            Ok(()) => 0,
            Err(FsError::PermissionDenied) => EPERM,
            Err(FsError::TooBig) => EMLINK,
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(super) fn fallocate_node(
        &mut self,
        mount_id: u64,
        node: u64,
        keep_size: bool,
        offset: u64,
        len: u64,
    ) -> Result<u64, i32> {
        self.node_volume(mount_id)?
            .fallocate_node(node, offset, len, keep_size)
            .map_err(vfsd::map_fs_error)
    }

    /// Moves a pinned TmpFs node's bytes into shared frames (idempotent) and
    /// names them for the mapping broker. A volume without shared frames
    /// (the early-system image) is `ENODEV`: the caller keeps its
    /// existing private-copy policy.
    pub(super) fn shared_backing_node(
        &mut self,
        mount_id: u64,
        node: u64,
    ) -> Result<storage_core::fs::FsSharedBacking, i32> {
        self.node_volume(mount_id)?
            .shared_backing_node(node)
            .map_err(|err| match err {
                storage_core::fs::FsError::Unsupported => ENODEV,
                other => vfsd::map_fs_error(other),
            })
    }

    pub(super) fn supports_shared_backing_path(&mut self, abs_path: &str) -> bool {
        if self.is_virtual_path(abs_path)
            || matches!(early_system::file_len(abs_path), Ok(Some(_)))
        {
            return false;
        }
        matches!(
            self.resolve_mount(abs_path),
            Ok((_, _, _, _, _, false, _, _))
        )
    }

    fn plan_shared_backing_path(
        &mut self,
        abs_path: &str,
        writable: bool,
        drain_held: bool,
    ) -> Result<Option<SharedBackingPlan>, i32> {
        if self.is_virtual_path(abs_path) || early_system::file_len(abs_path)?.is_some() {
            return Err(ENODEV);
        }
        let (_mid, rel_path, key, _pk, _caps, is_immutable, volume, rms) =
            self.resolve_mount(abs_path)?;
        if is_immutable {
            return Err(ENODEV);
        }
        if self.is_pending_unlink_key(&key) {
            return Err(ENOENT);
        }
        if !self.try_drain_dirty_key(&key, drain_held)? {
            return Ok(None);
        }
        let meta = vfsd::tmpfs::validate_shared_path_access(&*volume, &rel_path, writable)
            .map_err(vfsd::map_fs_error)?;
        if let Some(existing) =
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.get_shared(&key, writable, self.mount_generation)
            })
            .flatten()
        {
            return Ok(Some(SharedBackingPlan::Ready(existing)));
        }
        let write_seq = NON_MAPPED_WRITE_SEQ.load(core::sync::atomic::Ordering::Acquire);
        let cached_bytes = if meta.len <= SHARED_BACKING_CACHE_CLONE_MAX_BYTES {
            self.file_bytes_cache
                .get(&key)
                .filter(|bytes| bytes.len() as u64 == meta.len)
                .cloned()
        } else {
            None
        };
        let mapped = if cached_bytes.is_none() && block::uses_file_pages() {
            if let Some(rms) = rms {
                match self.ensure_read_map(&rel_path, &key, &*rms, meta.len) {
                    Ok(()) => Some((rms, self.read_maps.get(&key).ok_or(EIO)?.clone())),
                    // A bounded cache-plan budget is not a reason to deny
                    // the already supported mapping of a fragmented file.
                    Err(ENOMEM) => None,
                    Err(errno) => return Err(errno),
                }
            } else {
                None
            }
        } else {
            None
        };
        Ok(Some(SharedBackingPlan::Populate(SharedBackingPopulatePlan {
            key,
            rel_path,
            volume,
            mapped,
            cached_bytes,
            meta,
            mount_generation: self.mount_generation,
            dvm_storage_epoch: self.dvm_storage_epoch,
            write_seq,
        })))
    }

    fn commit_shared_backing_path(
        &mut self,
        plan: &SharedBackingPopulatePlan,
        frames: alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>,
        writable: bool,
    ) -> SharedBackingCommit {
        if self.mount_generation != plan.mount_generation
            || self.dvm_storage_epoch != plan.dvm_storage_epoch
        {
            return SharedBackingCommit::Retry(Some(frames));
        }
        if self.is_pending_unlink_key(&plan.key) {
            return SharedBackingCommit::Error(ENOENT, Some(frames));
        }
        if self.dirty_keys.contains_key(&plan.key) {
            return SharedBackingCommit::Retry(Some(frames));
        }
        let meta_after = match vfsd::tmpfs::validate_shared_path_access(
            &*plan.volume,
            &plan.rel_path,
            writable,
        ) {
            Ok(meta) => meta,
            Err(err) => return SharedBackingCommit::Error(vfsd::map_fs_error(err), Some(frames)),
        };
        // If a racer already published this key while we populated off-lock,
        // keep the winner and return our unused frames to drop outside the lock.
        if let Some(existing) =
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.get_shared(&plan.key, writable, self.mount_generation)
            })
            .flatten()
        {
            return SharedBackingCommit::Ready(existing, Some(frames));
        }
        // Revalidate currency before publishing so a concurrent write/truncate/
        // rename never exposes stale bytes.
        let still_current = if let Some((rms, map)) = &plan.mapped {
            rms.read_map_is_current(map)
        } else {
            NON_MAPPED_WRITE_SEQ.load(core::sync::atomic::Ordering::Acquire) == plan.write_seq
                && meta_after.kind == storage_core::fs::FsNodeKind::File
                && meta_after.len == plan.meta.len
                && meta_after.node_id == plan.meta.node_id
                && meta_after.mtime == plan.meta.mtime
                && meta_after.ctime == plan.meta.ctime
        };
        if !still_current {
            return SharedBackingCommit::Retry(Some(frames));
        }
        if let Some(map) = self.read_maps.get(&plan.key) {
            let id = map.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
        }
        let mut shared = SHARED_PATH_FILES.lock();
        let (backing, unused) = shared.publish_shared(
            plan.key.clone(),
            &plan.rel_path,
            frames,
            plan.meta.len,
            writable,
            self.mount_generation,
        );
        if !shared.is_empty() {
            SHARED_PATH_FILES_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
        }
        SharedBackingCommit::Ready(backing, unused)
    }

    pub(super) fn truncate_node(&mut self, mount_id: u64, node: u64, new_len: u64) -> Result<u64, i32> {
        self.node_volume(mount_id)?
            .truncate_node(node, new_len)
            .map_err(vfsd::map_fs_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn set_attrs_path(
        &mut self,
        target: AttrTarget<'_>,
        mask: u64,
        atime_secs: i64,
        mtime_secs: i64,
        packed: u64,
    ) -> i32 {
        use rustos_user_abi::syscall::{VFS_ATTR_ATIME_NOW, VFS_ATTR_MTIME_NOW};
        let now = (mask & (VFS_ATTR_ATIME_NOW | VFS_ATTR_MTIME_NOW) != 0).then(tmpfs_clock);
        let atime = (mask & 1 != 0).then(|| now.filter(|_| mask & VFS_ATTR_ATIME_NOW != 0).unwrap_or(FsTimestamp {
            secs: atime_secs,
            nanos: packed as u32,
        }));
        let mtime = (mask & 2 != 0).then(|| now.filter(|_| mask & VFS_ATTR_MTIME_NOW != 0).unwrap_or(FsTimestamp {
            secs: mtime_secs,
            nanos: (packed >> 32) as u32,
        }));
        let crtime = (mask & 4 != 0).then_some(FsTimestamp { secs: mtime_secs, nanos: 0 });
        let dos_attrs = packed as u32;
        match target {
            AttrTarget::Node(mount_id, node) => {
                let volume = match self.node_volume(mount_id) {
                    Ok(volume) => volume,
                    Err(errno) => return errno,
                };
                if mask & (4 | 8) != 0 {
                    return EOPNOTSUPP;
                }
                if mask & 7 != 0 {
                    if let Err(err) = volume.set_times_node(node, atime, mtime) {
                        return vfsd::map_fs_error(err);
                    }
                }
                0
            }
            AttrTarget::Path(abs_path) => {
                if self.is_virtual_path(abs_path) {
                    return EROFS;
                }
                let (_mid, rel_path, key, _parent_key, caps, _imm, volume, _rms) =
                    match self.resolve_mount(abs_path) {
                        Ok(r) => r,
                        Err(e) => return e,
                    };
                if caps.read_only {
                    return EROFS;
                }
                if mask & 7 != 0 {
                    if let Err(err) = volume.set_times(&rel_path, atime, mtime, crtime) {
                        return vfsd::map_fs_error(err);
                    }
                }
                if mask & 8 != 0 {
                    if let Err(err) = volume.set_dos_attrs(&rel_path, dos_attrs) {
                        return vfsd::map_fs_error(err);
                    }
                }
                self.invalidate_path_caches(&key, None);
                0
            }
        }
    }

    pub(super) fn metadata(&mut self, path: &str) -> Result<Metadata, i32> {
        let owned = self.tmpfs_owns(path);
        if !owned && (path == "/" || path == "/proc") {
            return Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())));
        }
        if !owned && vfsd::proc_fs::proc_sys_dir_children(path).is_some() {
            return Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())));
        }
        if !owned {
            if let Some(Ok(node)) = vfsd::proc_fs::lookup(path, 0) {
                if vfsd::proc_fs::is_virtual_file(node) {
                    let len = match try_stateless_proc_virtual_file_len(node) {
                        Some(res) => res?,
                        None => self.proc_virtual_file_bytes(node)?.len() as u64,
                    };
                    return Ok(Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes())));
                }
            }
        }
        if owned {
            // Memory filesystem: authoritative and mutable, so never cached.
            // tmpfs_owns already admitted this mount. No path-keyed cache is
            // used here, so avoid constructing relative/parent/cache Strings
            // and cloning the volume for every search-permission check.
            if let Some(errno) = self.mounts.data_mount_error(path) {
                return Err(errno);
            }
            let (mount, rel_path) = self.mounts.resolve(path).ok_or(ENOENT)?;
            return mount.volume
                .metadata(rel_path)
                .map(|meta| Self::posix_metadata(mount.id, meta))
                .map_err(vfsd::map_fs_error);
        }
        if path == "/sys" || path.starts_with("/sys/") {
            if let Some(file) = vfsd::proc_fs::sys_virtual_file(path) {
                let len = self.sys_virtual_file_bytes(file, path)?.len() as u64;
                return Ok(Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes())));
            }
            if vfsd::proc_fs::sys_dir_children(path).is_some() {
                return Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())));
            }
            return match vfsd::sys_render::lookup(path, crate::render_identity().as_ref()) {
                Some(vfsd::sys_render::SysNode::Dir(_)) => {
                    Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())))
                }
                Some(vfsd::sys_render::SysNode::Symlink(target)) => {
                    Ok(Metadata::plain(RemoteKind::Symlink, target.len() as u64, path_inode(path.as_bytes())))
                }
                _ => Err(ENOENT),
            };
        }
        if devmgrd::owns_virtual_path(path) {
            // Compound namespace mutations still use their storage-locked
            // observation; metadata-only entry points use `path_metadata`.
            return devmgrd::metadata(path);
        }
        self.invalidate_caches_if_remounted();
        if let Some(len) = early_system::file_len(path)? {
            // Never cached: this answer is a table lookup, and a `(0, path)`
            // entry has no reader, so inserting one only evicts useful entries
            // when the bounded cache fills.
            return Ok(Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes())));
        }
        // Metadata does not retain the volume or use the parent key.
        self.prepare_mount_lookup(path)?;
        let (mount, rel_path) = self.mounts.resolve(path).ok_or(ENOENT)?;
        let case_policy = mount.volume.capabilities().case_policy;
        let key = cache_key_for_mount(mount.id, case_policy, rel_path);
        if self.is_pending_unlink_key(&key) {
            return Err(ENOENT);
        }
        let shared_len =
            with_active_shared_path_files(self.mount_generation, |shared| shared.len_of(&key))
                .flatten();
        if let Some(entry) = self.metadata_cache.get(&key).copied() {
            self.metadata_cache_lru.touch(&key);
            return match (entry, shared_len) {
                (Ok(mut meta), Some(len)) => {
                    meta.len = len;
                    Ok(meta)
                }
                (other, _) => other,
            };
        }
        let result = match mount.volume.metadata(rel_path) {
            Ok(meta) => Ok(Metadata::mounted(
                RemoteKind::from_fs(meta.kind),
                shared_len.unwrap_or(meta.len),
                vfsd::path::path_inode_for_policy(path.as_bytes(), case_policy),
                mount.volume.is_immutable(),
                meta.mtime,
            )),
            Err(err) => Err(vfsd::map_fs_error(err)),
        };
        if result.is_ok()
            || result
                .as_ref()
                .is_err_and(|errno| cacheable_metadata_errno(*errno))
        {
            self.insert_metadata_cache(key, result);
        }
        result
    }

    /// Negative and positive answers are keyed by `(mount_id, canonical_rel_path)`,
    /// so the cache must have a hard entry bound or a path-probing client could
    /// exhaust the namespace service heap.
    fn insert_metadata_cache(&mut self, key: CacheKey, result: Result<Metadata, i32>) {
        // Replacing an existing answer does not grow the cache, so it must not
        // evict an unrelated entry.
        while !self.metadata_cache.contains_key(&key)
            && self.metadata_cache.len() >= vfsd::METADATA_CACHE_MAX_ENTRIES
        {
            let Some(evict_key) = self.metadata_cache_lru.pop_lru() else {
                self.metadata_cache.clear();
                self.metadata_neg_ancestors.clear();
                break;
            };
            self.metadata_cache.remove(&evict_key);
        }
        self.metadata_cache_lru.touch(&key);
        if result.is_err() {
            self.metadata_neg_ancestors.insert_ancestors(&key);
        }
        self.metadata_cache.insert(key, result);
    }

    pub(super) fn inotify_target_for_path(
        &mut self,
        path: &str,
        only_dir: bool,
    ) -> Result<vfsd::inotify::WatchTarget, i32> {
        let meta = self.metadata(path)?;
        let is_dir = meta.kind == RemoteKind::Directory;
        if only_dir && !is_dir {
            return Err(ENOTDIR);
        }
        let (mount_id, mount_generation, node) = if let Ok((mid, _, _, _, _, _, _, _)) = self.resolve_mount(path) {
            (mid, self.mount_generation, meta.fs.map_or(0, |f| f.node_id))
        } else {
            (0, 1, 0)
        };
        Ok(vfsd::inotify::WatchTarget {
            mount_id,
            mount_generation,
            node,
            canonical_path: path.to_string(),
            is_dir,
        })
    }

    pub(super) fn insert_dir_entries_cache(&mut self, key: CacheKey, entries: Vec<DirEntry>) {
        while !self.dir_entries_cache.contains_key(&key)
            && self.dir_entries_cache.len() >= vfsd::DIR_ENTRIES_CACHE_MAX_ENTRIES
        {
            let Some(evict_key) = self.dir_entries_cache_lru.pop_lru() else {
                self.dir_entries_cache.clear();
                break;
            };
            self.dir_entries_cache.remove(&evict_key);
        }
        self.dir_entries_cache_lru.touch(&key);
        self.dir_entries_cache.insert(key, vfsd::directory::CachedDirectory::new(entries));
    }

    /// Returns `(mount_id, mount_generation, node, parent_node, is_dir)` for `path`.
    pub(super) fn inotify_path_context_locked(&mut self, path: &str) -> (u64, u64, u64, u64, bool) {
        let Ok(resolved) = self.resolve_mount_for_read(path) else {
            let meta = self.metadata(path).ok();
            let is_dir = meta.is_some_and(|m| m.kind == RemoteKind::Directory);
            let node = meta.and_then(|m| m.fs.map(|f| f.node_id)).unwrap_or(0);
            return (0, 1, node, 0, is_dir);
        };
        let rel = resolved.rel_path.as_str();
        if let Some(Ok((meta, parent_node))) = resolved
            .read_map_source
            .as_ref()
            .and_then(|rms| rms.metadata_and_parent(rel))
        {
            let is_dir = meta.kind == storage_core::fs::FsNodeKind::Directory;
            return (
                resolved.mount_id,
                self.mount_generation,
                meta.node_id,
                if path == "/" || rel.is_empty() { 0 } else { parent_node },
                is_dir,
            );
        }
        let meta = resolved.volume.metadata(rel).ok();
        let is_dir = meta.is_some_and(|m| m.kind == storage_core::fs::FsNodeKind::Directory);
        let node = meta.map_or(0, |m| m.node_id);
        let parent_node = if path == "/" || rel.is_empty() {
            0
        } else if let Some(pos) = rel.rfind('/') {
            let parent_rel = &rel[..pos];
            resolved
                .volume
                .metadata(parent_rel)
                .ok()
                .map_or(0, |m| m.node_id)
        } else {
            // Direct child of this mount's root directory: node_id 1 on FAT.
            resolved.volume.metadata("").ok().map_or(0, |m| m.node_id)
        };
        (resolved.mount_id, self.mount_generation, node, parent_node, is_dir)
    }

    fn visit_directory(
        &mut self,
        handle: &RemoteHandle,
        virtual_entries: Option<Vec<DirEntry>>,
        cursor: u64,
        payload: &mut [u8],
    ) -> Result<(usize, u64, bool), i32> {
        use storage_core::fs::CasePolicy;
        self.ensure_tmpfs_mounts();
        if let Some(entries) = virtual_entries {
            let (written, end) = visit_directory_entries(
                cursor, &self.directory_overlay(Some(&handle.path)), CasePolicy::Exact,
                entries.iter().enumerate().map(|(i, entry)| (i as u64 + 1, entry)), payload,
            )?;
            return Ok((written, end, false));
        }
        if handle.node != 0 {
            let mount = self.mounts.by_id(handle.mount_id).ok_or(ESTALE)?;
            let path = match mount.volume.directory_path_node(handle.node) {
                Ok(rel) if rel.is_empty() => Some(mount.mount_point.clone()),
                Ok(rel) if mount.mount_point == "/" => Some(format!("/{rel}")),
                Ok(rel) => Some(format!("{}/{rel}", mount.mount_point)),
                // An open directory may be detached. Do not inject mounts
                // using its former name (which can now refer to another node).
                Err(storage_core::FsError::NotFound) => None,
                Err(err) => return Err(vfsd::map_fs_error(err)),
            };
            let entries: Vec<_> = mount.volume.read_dir_node(handle.node)
                .map_err(vfsd::map_fs_error)?.into_iter().map(DirEntry::from_fs).collect();
            let (written, end) = visit_directory_entries(
                cursor, &self.directory_overlay(path.as_deref()), mount.volume.capabilities().case_policy,
                entries.iter().map(|entry| (entry.cookie, entry)), payload,
            )?;
            return Ok((written, end, false));
        }
        let resolved = self.resolve_mount_for_read(&handle.path)?;
        let (mount_id, caps, key) = (resolved.mount_id, resolved.caps, &resolved.key);
        let (rel_path, volume) = (&resolved.rel_path, &resolved.volume);
        // The second call after a complete FAT page normally probes EOF.
        // All overlay cookies precede backing cookies; once past the last
        // position neither shadowing nor a visibility filter can add rows.
        // Recheck the live listing under the owner lock on *every* call:
        // mutation or remount removes it and must force fresh enumeration.
        if !caps.posix_nodes() && cursor >= vfsd::directory::FILE_COOKIE_BASE
            && self.dir_entries_cache.get(key).is_some_and(|cached| {
                cached.entries().last().is_none_or(|last| {
                    vfsd::directory::backing_cookie(last.cookie).is_some_and(|end| cursor >= end)
                })
            })
        {
            self.dir_entries_cache_lru.touch(key);
            return Ok((0, cursor, false));
        }
        let overlay = self.directory_overlay(Some(&handle.path));
        if caps.posix_nodes() {
            let entries: Vec<_> = volume.read_dir(rel_path).map_err(vfsd::map_fs_error)?
                .into_iter().map(DirEntry::from_fs).collect();
            let (written, end) = visit_directory_entries(
                cursor, &overlay, caps.case_policy, entries.iter().map(|entry| (entry.cookie, entry)), payload,
            )?;
            return Ok((written, end, false));
        }
        let cached = if let Some(entries) = self.dir_entries_cache.get_mut(key) {
            self.dir_entries_cache_lru.touch(key);
            entries
        } else {
            let entries = volume.read_dir(rel_path).map_err(vfsd::map_fs_error)?;
            // Directory positions are stable, strictly increasing offsets;
            // validate once, before admitting a snapshot for binary seeks.
            if !entries.windows(2).all(|pair| pair[0].cookie < pair[1].cookie) {
                return Err(EIO);
            }
            self.insert_dir_entries_cache(key.clone(), entries.into_iter().map(DirEntry::from_fs).collect());
            self.dir_entries_cache.get_mut(key).ok_or(EIO)?
        };
        let hide_failed_data = handle.path == vfsd::drive_letters::DRIVES_ROOT
            && self.mounts.data_mount_error(vfsd::drive_letters::DRIVE_C_MOUNT).is_some();
        // Avoid scanning `open_nodes` or constructing per-entry keys when no
        // open node is pending unlink (common case).
        let has_pending_unlink =
            self.pending_unlink_count != 0 || !self.pending_orphan_reclaims.is_empty();
        if overlay.is_empty() && !hide_failed_data && !has_pending_unlink {
            let (written, end) = cached.unfiltered_page(cursor, payload, |entry| entry.cookie, |entries, dest| {
                visit_directory_entries(cursor, &[], caps.case_policy,
                    entries.iter().map(|entry| (entry.cookie, entry)), dest)
            })?;
            let eof = cached.entries().last().is_none_or(|last| {
                vfsd::directory::backing_cookie(last.cookie).is_some_and(|last_end| end >= last_end)
            });
            return Ok((written, end, eof));
        }
        let open_nodes = &self.open_nodes;
        let pending_reclaims = &self.pending_orphan_reclaims;
        let remaining = vfsd::directory::backing_suffix(cached.entries(), cursor, |entry| entry.cookie);
        let visible = remaining.iter().filter(|entry| {
            // A configured but failed data mount must not masquerade as a
            // same-name placeholder on the carrier filesystem.
            if hide_failed_data && entry.name.eq_ignore_ascii_case("C") {
                return false;
            }
            if !has_pending_unlink {
                return true;
            }
            let child_rel = if rel_path.is_empty() { entry.name.clone() }
                else { format!("{rel_path}/{}", entry.name) };
            let child = cache_key_for_mount(mount_id, caps.case_policy, &child_rel);
            !open_nodes.get(&child).is_some_and(|node| node.pending_unlink)
                && !pending_reclaims.blocks_path(&child)
        });
        let (written, end) = visit_directory_entries(cursor, &overlay, caps.case_policy,
            visible.map(|entry| (entry.cookie, entry)), payload)?;
        Ok((written, end, false))
    }

    fn directory_overlay(&self, path: Option<&str>) -> Vec<(u64, DirEntry)> {
        let Some(path) = path else { return Vec::new() };
        const ROOT_VIRTUAL: [&str; 3] = ["dev", "proc", "sys"];
        let mut entries = Vec::new();
        if path == "/" {
            entries.extend(ROOT_VIRTUAL.iter().enumerate().map(|(i, name)|
                (i as u64 + 1, DirEntry::new(name, RemoteKind::Directory))));
        }
        entries.extend(self.mounts.submounts_at(path).into_iter().filter_map(|(id, name)| {
            if path == "/" && ROOT_VIRTUAL.contains(&name) { return None; }
            let cookie = id.checked_add(ROOT_VIRTUAL.len() as u64)?;
            (cookie < vfsd::directory::FILE_COOKIE_BASE)
                .then(|| (cookie, DirEntry::new(name, RemoteKind::Directory)))
        }));
        entries
    }
}


fn visit_directory_entries<'a>(
    cursor: u64,
    overlay: &'a [(u64, DirEntry)],
    case_policy: storage_core::fs::CasePolicy,
    entries: impl IntoIterator<Item = (u64, &'a DirEntry)>,
    payload: &mut [u8],
) -> Result<(usize, u64), i32> {
    let mut written = 0;
    let mut next = cursor;
    vfsd::directory::visit_merged_borrowed(cursor, overlay, entries, |a, b| match case_policy {
        storage_core::fs::CasePolicy::Exact => a.name == b.name,
        storage_core::fs::CasePolicy::AsciiInsensitive => a.name.eq_ignore_ascii_case(&b.name),
        storage_core::fs::CasePolicy::UnicodePreservingInsensitive =>
            a.name.eq_ignore_ascii_case(&b.name) || a.name.to_lowercase() == b.name.to_lowercase(),
    }, |cookie, entry| {
        let Some(len) = encode_dirent_into(entry, cookie, &mut payload[written..]) else {
            return if written == 0 { Err(EINVAL) } else { Ok(false) };
        };
        written += len;
        next = cookie;
        Ok(true)
    })?;
    Ok((written, next))
}

/// The virtual directories here and devmgrd's advertised device directory
/// are fixed tables. Their slots are stable within a running image.
fn virtual_dir_entries(path: &str, caller_pid: u64) -> Result<Option<Vec<DirEntry>>, i32> {
    if matches!(path, "/dev" | "/dev/input" | "/dev/dri") {
        return devmgrd_dir_entries(path).map(Some);
    }
    if path == "/proc" {
        return Ok(Some(["cpuinfo", "filesystems", "meminfo", "mounts", "self", "sys", "uptime"].into_iter()
            .map(|name| DirEntry::new(name, match name {
                "self" => RemoteKind::Symlink,
                "sys" => RemoteKind::Directory,
                _ => RemoteKind::File,
            }))
            .collect()));
    }
    if let Some(children) = vfsd::proc_fs::proc_sys_dir_children(path) {
        return Ok(Some(children.iter().map(|&(name, dt)| {
            DirEntry::new(name, if dt == rustos_user_abi::procfs::DT_DIR {
                RemoteKind::Directory
            } else {
                RemoteKind::File
            })
        }).collect()));
    }
    if let Some(Ok(node @ (vfsd::proc_fs::ProcNode::PidDir | vfsd::proc_fs::ProcNode::SelfLink
        | vfsd::proc_fs::ProcNode::NsDir))) = vfsd::proc_fs::lookup(path, caller_pid)
    {
        let entries = if node == vfsd::proc_fs::ProcNode::NsDir { vfsd::proc_fs::ns_dir_entries() }
            else { vfsd::proc_fs::pid_dir_entries() };
        return Ok(Some(entries.into_iter().map(|(name, kind)| DirEntry::new(name, match kind {
            rustos_user_abi::procfs::DT_DIR => RemoteKind::Directory,
            rustos_user_abi::procfs::DT_LNK => RemoteKind::Symlink,
            _ => RemoteKind::File,
        })).collect()));
    }
    if let Some(children) = vfsd::proc_fs::sys_dir_children(path) {
        return Ok(Some(children.iter().map(|name| {
            let child = format!("{path}/{name}");
            let kind = if vfsd::proc_fs::sys_virtual_file(&child).is_some() { RemoteKind::File }
                else { RemoteKind::Directory };
            DirEntry::new(name, kind)
        }).collect()));
    }
    if let Some(vfsd::sys_render::SysNode::Dir(entries)) =
        vfsd::sys_render::lookup(path, crate::render_identity().as_ref())
    {
        return Ok(Some(entries.into_iter().map(|(name, kind)| DirEntry::new(&name, match kind {
            vfsd::sys_render::SysKind::Dir => RemoteKind::Directory,
            vfsd::sys_render::SysKind::File => RemoteKind::File,
            vfsd::sys_render::SysKind::Symlink => RemoteKind::Symlink,
        })).collect()));
    }
    if path.starts_with("/sys/") { return Err(ENOENT); }
    Ok(None)
}
