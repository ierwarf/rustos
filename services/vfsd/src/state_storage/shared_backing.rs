// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: shared-backing coordination and unlocked dirty-page drain helpers.
//!
//! - **Owner:** `vfsd` owns mounted filesystem state, clean/write caches,
//!   shared-backing coordination, and open-node tracking behind `VFS_STORAGE`.
//! - **Boundary:** Paths, mount sources, remote IDs, read/write offsets, and
//!   provider proofs from callers or `storaged` are untrusted.
//! - **Lifecycle:** Mounts attach after admission and detach cleanly on reset
//!   or quarantine; unlinked-while-open FAT entries park as bounded orphans.
//! - **Concurrency:** Operations drop `VFS_STORAGE` before synchronous IPC,
//!   dirty drains, or orphan reclaims, and recheck authority on re-entry.
//! - **Failure:** Ambiguous or failed drains, proofs, checkpoints, or volume
//!   calls fail closed with explicit errnos and never fabricate success.
//! - **Forbidden:** Holding `VFS_STORAGE` across cross-service IPC waits,
//!   bypassing permission/proof rechecks, or losing pending orphan custody.
//! - **Evidence:** `vfsd::tests`, `w13_vfsd_dirty_keys`, `fsync_decoupling_tests`,
//!   and `executable_snapshot_marker_binds_source_and_mount_identity`.

use super::super::state_checkpoint::VfsCheckpointMirror;
use super::super::storage_owner;
use super::super::{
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
use super::super::block::BootBlockDevice;
use core::str;
use super::super::devmgrd::devmgrd_dir_entries;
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
use super::super::snapshot_output::ExecutableSnapshotOpen;
use storage_core::fs::{FsCreateAttrs, FsNodeKind, FsOpenOptions, FsTimestamp};
use super::super::storage_owner::{
    lock_vfs_storage, next_executable_snapshot_request_id, ExecutableSnapshotAdmission,
    ExecutableSnapshotPlan, ImmutableFatReadLease, ReadResolveEntry, VfsStorage,
};
use super::super::util::{encode_dirent_into, is_at_fdcwd, map_fat_error, normalize_absolute_path, path_inode};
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


use super::{
    check_metadata_permission, check_owner, check_parent, check_rename_permissions,
    check_sticky_victim, credentials, dirty_drain_might_have_pages, has_pending_orphan_reclaims,
    next_pending_orphan_reclaim_wait_ms, on_admitted_data_drive, open_metadata_errno_is_routine,
    parent_for_permission, path_metadata, reclaim_diag_due, record_dirty_drain_verified,
    shared_path_files_has_key, sync_pending_orphan_reclaim_atomics, with_active_shared_path_files,
    writable_parent, OpenInotifyContext, OpenMountResult, OpenRenameRetarget, OpenResult,
    PendingOrphanReclaimItem, RenameOutcome, UnlinkOutcome, DATA_FAT_MOUNTED,
    NON_MAPPED_WRITE_SEQ, PENDING_ORPHAN_RECLAIMS_COUNT, PENDING_ORPHAN_RECLAIMS_NEXT_DUE_NS,
    RECLAIM_DIAG_COUNT, SHARED_PATH_FILES, SHARED_PATH_FILES_ACTIVE, UNPIN_DIAG_COUNT,
};
use super::mount_open_close::{finish_pending_orphan_reclaim_unlocked, service_pending_orphan_reclaims};
use super::metadata_dir::{visit_directory_entries, virtual_dir_entries};
use super::read_plan::{
    execute_pread_plan_once, plan_open_path_read, plan_pread_offload_target, read_open_path_unlocked,
    sys_virtual_file_bytes_unlocked, try_stateless_proc_virtual_file_bytes,
    try_stateless_proc_virtual_file_len, PreadPlan,
};

pub(crate) struct SharedBackingPopulatePlan {
    pub(super) key: CacheKey,
    pub(super) rel_path: String,
    pub(super) volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    pub(super) mapped: Option<(
        alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
        alloc::sync::Arc<storage_core::file_io::FileReadMap>,
    )>,
    pub(super) cached_bytes: Option<Vec<u8>>,
    pub(super) meta: storage_core::fs::FsMetadata,
    pub(super) mount_generation: u64,
    pub(super) dvm_storage_epoch: u64,
    pub(super) write_seq: u64,
}

pub(crate) enum SharedBackingPlan {
    Ready(storage_core::fs::FsSharedBacking),
    Populate(SharedBackingPopulatePlan),
}

pub(crate) enum SharedBackingCommit {
    Ready(
        storage_core::fs::FsSharedBacking,
        Option<alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>>,
    ),
    Retry(Option<alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>>, &'static str),
    Error(i32, Option<alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>>),
}

/// Resolves and populates a `MAP_SHARED` file backing without holding
/// `VFS_STORAGE` or `SHARED_PATH_FILES` across memfd creation, `storaged`
/// reads, or memfd writes. Revalidates generation, dirty state, pending unlink,
/// and map/metadata currency under `VFS_STORAGE` before publishing.
pub(crate) fn shared_backing_path_unlocked(
    abs_path: &str,
    writable: bool,
) -> Result<storage_core::fs::FsSharedBacking, i32> {
    const MAX_ATTEMPTS: usize = 4;
    let mut last_reason = "unknown";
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
            Err(EBUSY) if plan.mapped.is_some() => {
                last_reason = "populate_stale";
                continue;
            }
            Err(errno) => {
                static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                if LOGGED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
                    debug_line(&format!(
                        "vfsd: shared_backing stage=populate errno={errno} writable={writable} mapped={} cached={} len={} path={abs_path}",
                        plan.mapped.is_some(),
                        plan.cached_bytes.is_some(),
                        plan.meta.len
                    ));
                }
                return Err(errno);
            }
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
            SharedBackingCommit::Retry(unused, reason) => {
                last_reason = reason;
                drop(unused);
                continue;
            }
            SharedBackingCommit::Error(errno, unused) => {
                drop(unused);
                return Err(errno);
            }
        }
    }
    static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if LOGGED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
        debug_line(&format!(
            "vfsd: shared_backing stage=retry_exhausted reason={last_reason} attempts={MAX_ATTEMPTS} writable={writable} path={abs_path}"
        ));
    }
    Err(EAGAIN)
}

pub(crate) enum DirtyWriteMapDelta {
    None,
    Insert(alloc::sync::Arc<storage_core::file_io::FileReadMap>),
    Remove,
}

/// Drains all Ring 0 dirty pages while the caller already holds `DRAIN_GATE`
/// and does not hold [`lock_vfs_storage`].
pub(crate) fn drain_dirty_all_with_gate_held(staging: &mut Vec<u8>) -> Result<(), i32> {
    if !dirty_drain_might_have_pages() {
        return Ok(());
    }
    let retired_before = super::dirty_retire_seq_snapshot();
    clean_cache::drain_dirty(0, 0, false, staging, flush_dirty_batch_unlocked)?;
    record_dirty_drain_verified(retired_before);
    Ok(())
}

/// Drains all Ring 0 dirty pages without holding [`lock_vfs_storage`] across
/// broker syscalls (`OP_DRAIN_DIRTY` / `OP_ACK_DIRTY`) or storage writeback.
/// Serialized by `DRAIN_GATE` so two drains can never reorder writes to the
/// same file.
pub(crate) fn drain_dirty_all_unlocked(staging: &mut Vec<u8>) -> Result<(), i32> {
    if !dirty_drain_might_have_pages() {
        return Ok(());
    }
    let _drain = storage_owner::lock_drain_gate();
    drain_dirty_all_with_gate_held(staging)
}

/// Flushes shared-mapping dirty pages for `object_id` without holding
/// `VFS_STORAGE` across chunked memfd writeback or `FsVolume::flush`.
pub(crate) fn sync_shared_backing_by_object_unlocked(object_id: u64) -> Result<(), i32> {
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
    let snapshots = {
        let mut shared = SHARED_PATH_FILES.lock();
        shared.sync_generation(mount_gen);
        let mut out = Vec::with_capacity(targets.len());
        for (key, volume) in targets {
            match shared.snapshot_for_flush(&key) {
                Some(Ok(snapshot)) => out.push((key, volume, Some(snapshot))),
                Some(Err(())) => {}
                None => out.push((key, volume, None)),
            }
        }
        out
    };
    for (key, volume, snapshot) in snapshots {
        if let Some(snapshot) = snapshot {
            vfsd::tmpfs::flush_shared_snapshot(&snapshot, &*volume, true)
                .map_err(vfsd::map_fs_error)?;
        } else {
            let mut shared = SHARED_PATH_FILES.lock();
            shared.sync_generation(mount_gen);
            shared
                .flush_entry(&key, &*volume)
                .map_err(vfsd::map_fs_error)?;
        }
    }
    Ok(())
}

/// Writes any shared-mapping dirty pages and issues `FsVolume::flush` for
/// `key` without holding [`lock_vfs_storage`] or `SHARED_PATH_FILES` across I/O.
pub(crate) fn flush_shared_entry_for_key(
    key: &CacheKey,
    mount_generation: u64,
    volume: &dyn storage_core::fs::FsVolume,
) -> Result<(), i32> {
    flush_shared_entry_with_barrier(key, mount_generation, volume, true)
}

/// Writes any shared-mapping dirty pages for `key` into `volume` without
/// holding [`lock_vfs_storage`] or `SHARED_PATH_FILES` across I/O and without
/// issuing a duplicate `FsVolume::flush`.
pub(crate) fn flush_shared_entry_data_for_key(
    key: &CacheKey,
    mount_generation: u64,
    volume: &dyn storage_core::fs::FsVolume,
) -> Result<(), i32> {
    flush_shared_entry_with_barrier(key, mount_generation, volume, false)
}

fn flush_shared_entry_with_barrier(
    key: &CacheKey,
    mount_generation: u64,
    volume: &dyn storage_core::fs::FsVolume,
    include_barrier: bool,
) -> Result<(), i32> {
    if !SHARED_PATH_FILES_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    let snapshot = {
        let mut shared = SHARED_PATH_FILES.lock();
        shared.sync_generation(mount_generation);
        match shared.snapshot_for_flush(key) {
            Some(Ok(snapshot)) => Some(snapshot),
            Some(Err(())) => return Ok(()),
            None => {
                // Non-MemfdFrames test double: fallback runs under ParkMutex.
                return if include_barrier {
                    shared.flush_entry(key, volume)
                } else {
                    shared.flush_entry_data(key, volume)
                }
                .map_err(vfsd::map_fs_error);
            }
        }
    };
    if let Some(snapshot) = snapshot {
        vfsd::tmpfs::flush_shared_snapshot(&snapshot, volume, include_barrier)
            .map_err(vfsd::map_fs_error)?;
    }
    Ok(())
}

pub(crate) fn flush_dirty_batch_unlocked(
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
                        storage.insert_write_map(key.clone(), wmap);
                    }
                    DirtyWriteMapDelta::Remove => {
                        storage.write_maps.remove(&key);
                        storage.write_maps_lru.remove(&key);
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
pub(crate) fn map_range_error(error: storage_core::file_io::RangeError) -> i32 {
    use storage_core::file_io::RangeError;
    match error {
        RangeError::Stale => EAGAIN,
        RangeError::Budget | RangeError::NoMemory => ENOMEM,
        RangeError::Invalid => EIO,
        RangeError::Io(error) => map_fat_error(storage_fat::FatError::Io(error)),
    }
}
