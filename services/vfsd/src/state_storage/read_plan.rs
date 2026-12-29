// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: virtual proc/sys reads and unlocked `pread` offload planning/execution.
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
    RECLAIM_DIAG_COUNT, SHARED_BACKING_CACHE_CLONE_MAX_BYTES, SHARED_PATH_FILES, SHARED_PATH_FILES_ACTIVE, UNPIN_DIAG_COUNT,
};
use super::mount_open_close::{finish_pending_orphan_reclaim_unlocked, service_pending_orphan_reclaims};
use super::metadata_dir::{visit_directory_entries, virtual_dir_entries};
use super::shared_backing::{
    drain_dirty_all_unlocked, drain_dirty_all_with_gate_held, flush_dirty_batch_unlocked,
    flush_shared_entry_data_for_key, flush_shared_entry_for_key, map_range_error,
    shared_backing_path_unlocked, sync_shared_backing_by_object_unlocked, DirtyWriteMapDelta,
    SharedBackingCommit, SharedBackingPlan, SharedBackingPopulatePlan,
};

/// Computes `/proc` virtual files that do not depend on `VFS_STORAGE` without
pub(crate) fn try_stateless_proc_virtual_file_bytes(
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
pub(crate) fn try_stateless_proc_virtual_file_len(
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

pub(crate) fn sys_virtual_file_bytes_unlocked(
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
    pub(crate) fn proc_virtual_file_bytes(&self, node: vfsd::proc_fs::ProcNode) -> Result<Vec<u8>, i32> {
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

    pub(crate) fn sys_virtual_file_bytes(&self, file: vfsd::proc_fs::SysFile, path: &str) -> Result<Vec<u8>, i32> {
        sys_virtual_file_bytes_unlocked(file, path)
    }

    pub(crate) fn read_proc_file_into(
        &self,
        node: vfsd::proc_fs::ProcNode,
        start: u64,
        dest: &mut [u8],
    ) -> Result<usize, i32> {
        let bytes = self.proc_virtual_file_bytes(node)?;
        Ok(copy_file_cache_range(&bytes, start, dest))
    }

    pub(crate) fn read_sys_file_into(
        &self,
        file: vfsd::proc_fs::SysFile,
        path: &str,
        start: u64,
        dest: &mut [u8],
    ) -> Result<usize, i32> {
        let bytes = self.sys_virtual_file_bytes(file, path)?;
        Ok(copy_file_cache_range(&bytes, start, dest))
    }

    pub(crate) fn read_file_slice_into_with_drain(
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
pub(crate) enum PreadPlan {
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
pub(crate) fn plan_open_path_read(
    mount_id: u64,
    path: &str,
    fallback_len: u64,
    pid: u64,
    remote_id: u64,
    resolve_open_len: bool,
    sequential: bool,
    start: u64,
    mut dest: Option<&mut [u8]>,
    allow_dirty_drain: bool,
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
        if allow_dirty_drain
            && clean_cache::has_writable_bound()
            && storage.dirty_keys.contains_key(&resolved.key)
        {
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
pub(crate) fn plan_pread_offload_target(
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
        false,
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
pub(crate) fn execute_pread_plan_once(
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
pub(crate) fn read_open_path_unlocked(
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
    let mut drained_dirty = false;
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
            !drained_dirty,
        )?
        .ok_or(EAGAIN)?;
        if matches!(plan, PreadPlan::NeedsDrain) {
            // `dirty_keys` stays populated while a writable Ring 0 binding is
            // retained, so drain once and then proceed to read without looping
            // on `NeedsDrain` until retries exhaust into `EAGAIN`.
            drain_dirty_all_unlocked(&mut drain_buf)?;
            drained_dirty = true;
            continue;
        }
        if let Some(read) = execute_pread_plan_once(plan, dest, readahead_buf)? {
            return Ok(read);
        }
    }
    Err(EAGAIN)
}

