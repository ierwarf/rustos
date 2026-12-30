// SPDX-License-Identifier: MIT

use super::{
    block, clean_cache, devmgrd, Metadata, RemoteKind, EACCES, EEXIST, ENOENT, ENOTDIR, EPERM,
};
use alloc::string::String;
use core::str;
use rustos_user_abi::syscall::VfsIpcRequest;
use super::storage_owner::{
    lock_vfs_storage, ReadResolveEntry, VfsStorage,
};
use vfsd::mount_table::CacheKey;


pub(super) static DATA_FAT_MOUNTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Whether `path` lies inside an admitted FAT data drive (`C:` after dirty
/// recovery, or any mounted lettered drive). These paths exclude `/proc` and
/// tmpfs only AFTER symlink expansion. FAT links can cross mount boundaries.
pub(super) fn on_admitted_data_drive(path: &str) -> bool {
    (DATA_FAT_MOUNTED.load(core::sync::atomic::Ordering::Acquire)
        && path.starts_with("/partitions/C/"))
        || vfsd::drive_letters::on_lettered_data_drive(path)
}

pub(super) static SHARED_PATH_FILES: rustos_svc_runtime::park_mutex::ParkMutex<
    vfsd::tmpfs::SharedPathStore<CacheKey>,
> = rustos_svc_runtime::park_mutex::ParkMutex::new(vfsd::tmpfs::SharedPathStore::new());

/// Mirrors whether `SHARED_PATH_FILES` may hold any entry so `open`, `read`,
/// `pwrite`, `stat`, and demoted `fsync-worker` calls skip the spinlock when
/// no `MAP_SHARED` file backing is active.
///
/// Protocol: mutations (`insert`, `remove`, `rename`) and clearing this flag
/// back to `false` occur only while `VFS_STORAGE` is held; `flush` reads it
/// without `VFS_STORAGE` and never stores `false`.
pub(super) static SHARED_PATH_FILES_ACTIVE: core::sync::atomic::AtomicBool =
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
pub(super) static NON_MAPPED_WRITE_SEQ: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Maximum `file_bytes_cache` entry cloned into an off-lock `shared_backing`
/// populate; larger files stream directly off-lock via `read_mapped_at_tracked`.
const SHARED_BACKING_CACHE_CLONE_MAX_BYTES: u64 = 8 * 1024 * 1024;

#[inline]
pub(super) fn dirty_drain_might_have_pages() -> bool {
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
pub(super) fn record_dirty_drain_verified(retired_before: u64) {
    DIRTY_VERIFIED_SEQ.fetch_max(retired_before, core::sync::atomic::Ordering::Release);
}

#[inline]
pub(super) fn dirty_retire_seq_snapshot() -> u64 {
    // ORDERING: Acquire observes every retirement published before this drain snapshot.
    DIRTY_RETIRE_SEQ.load(core::sync::atomic::Ordering::Acquire)
}

#[inline]
pub(super) fn note_dirty_key_inserted() {
    // ORDERING: Release publishes the `dirty_keys` insertion before incrementing count.
    DIRTY_KEYS_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
}

#[inline]
pub(super) fn note_dirty_key_removed() {
    // ORDERING: AcqRel bumps retired seq before decrementing count so readers
    // observing count == 0 are guaranteed to observe the new seq.
    {
        {
            DIRTY_RETIRE_SEQ.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            DIRTY_KEYS_COUNT.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        }
    }
}

#[inline]
pub(super) fn note_dirty_keys_cleared(bump_retire_seq: bool) {
    if bump_retire_seq {
        // ORDERING: AcqRel bumps retired seq before zeroing count below.
        DIRTY_RETIRE_SEQ.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }
    // ORDERING: Release pairs with Acquire in `dirty_drain_might_have_pages`.
    DIRTY_KEYS_COUNT.store(0, core::sync::atomic::Ordering::Release);
}

#[inline]
pub(super) fn with_active_shared_path_files<R>(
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
pub(super) static PENDING_ORPHAN_RECLAIMS_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
pub(super) static PENDING_ORPHAN_RECLAIMS_NEXT_DUE_NS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);
pub(super) static RECLAIM_DIAG_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(super) static UNPIN_DIAG_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[inline]
pub(super) fn sync_pending_orphan_reclaim_atomics(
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
pub(super) fn reclaim_diag_due() -> bool {
    let n = RECLAIM_DIAG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    vfsd::orphan_reclaim::diagnostic_due(n)
}


/// `open` is how a caller asks whether a path exists, so `ENOENT` is the
/// defined reply to a probe and not something the filesystem got wrong -
/// Linux logs nothing for it either. Storage that has not finished coming up
/// is likewise a retry, not a fault. Both arrive at a steady cadence from
/// pollers, and every line they write competes for the one serialized debug
/// sink that carries the acceptance evidence, so logging them turns a normal
/// probe into evidence loss. Genuine faults still get a line.
pub(super) fn open_metadata_errno_is_routine(errno: i32) -> bool {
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
pub(super) fn parent_for_permission(path: &str) -> &str {
    let end = path.rfind('/').unwrap_or(0);
    if end == 0 { "/" } else { &path[..end] }
}

pub(super) fn writable_parent(storage: &mut VfsStorage, parent: &str, request: &VfsIpcRequest) -> Result<Metadata, i32> {
    let dir = storage.metadata(parent)?;
    if dir.kind != RemoteKind::Directory {
        return Err(ENOTDIR);
    }
    check_metadata_permission(dir, request, 3, false)?;
    Ok(dir)
}

pub(super) fn check_sticky_victim(dir: Metadata, child: Metadata, request: &VfsIpcRequest) -> Result<(), i32> {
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

/// Unlocked equivalent of [`check_parent`] for callers outside `VFS_STORAGE`.
/// Uses [`path_metadata`] so `devmgrd` IPC and per-mount media metadata probes
/// never hold the global storage gate.
pub(super) fn check_parent_unlocked(
    path: &str,
    request: &VfsIpcRequest,
    victim: bool,
) -> Result<(), i32> {
    let dir = path_metadata(parent_for_permission(path))?;
    if dir.kind != RemoteKind::Directory {
        return Err(ENOTDIR);
    }
    check_metadata_permission(dir, request, 3, false)?;
    if victim {
        let child = path_metadata(path)?;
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

pub(super) struct OpenMountResult {
    pub(super) mount_id: u64,
    pub(super) metadata: Metadata,
    pub(super) reset_live_len: bool,
    pub(super) resolved: Option<alloc::sync::Arc<ReadResolveEntry>>,
    pub(super) inotify: Option<OpenInotifyContext>,
    pub(super) created_override: Option<bool>,
}

/// Metadata-only callers classify `/dev`, virtual trees, and cache hits while
/// holding `VFS_STORAGE` briefly, then release `VFS_STORAGE` before any
/// `devmgrd` IPC or per-mount `FsVolume::metadata` media call, and finally
/// commit cacheable results only if `(mount_generation, cache_generation)` are
/// unchanged.
pub(super) fn path_metadata(path: &str) -> Result<Metadata, i32> {
    let plan = {
        let mut storage = lock_vfs_storage();
        if devmgrd::owns_virtual_path(path) && !storage.tmpfs_owns(path) {
            drop(storage);
            return devmgrd::metadata(path);
        }
        storage.plan_metadata_lookup(path)?
    };
    match plan {
        metadata_dir::MetadataLookupPlan::Ready(meta) => Ok(meta),
        metadata_dir::MetadataLookupPlan::Probe(probe) => {
            let result = probe.execute();
            if !probe.posix_nodes {
                let mut storage = lock_vfs_storage();
                storage.commit_metadata_probe(probe, result);
            }
            result
        }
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

mod metadata_dir;
mod mount_lifecycle;
mod mount_open_close;
mod namespace_ops;
mod open_publish;
mod posix_ops;
mod read_map;
mod read_plan;
mod resolve;
mod shared_backing;
mod snapshot;
mod write_flush;

pub(crate) use mount_open_close::{
    finish_pending_orphan_reclaim_unlocked, service_pending_orphan_reclaims,
};
pub(crate) use read_plan::{
    execute_pread_plan_once, plan_pread_offload_target, read_open_path_unlocked,
    try_stateless_proc_virtual_file_len, PreadPlan,
};
pub(crate) use shared_backing::{
    drain_dirty_all_unlocked, drain_dirty_all_with_gate_held, flush_shared_entry_data_for_key, map_range_error, shared_backing_path_unlocked,
    sync_shared_backing_by_object_unlocked,
};
