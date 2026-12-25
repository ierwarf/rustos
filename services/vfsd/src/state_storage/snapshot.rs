// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: executable snapshot planning, validation, and commit.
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
use super::read_plan::{
    execute_pread_plan_once, plan_open_path_read, plan_pread_offload_target, read_open_path_unlocked,
    sys_virtual_file_bytes_unlocked, try_stateless_proc_virtual_file_bytes,
    try_stateless_proc_virtual_file_len, PreadPlan,
};
use super::shared_backing::{
    drain_dirty_all_unlocked, drain_dirty_all_with_gate_held, flush_dirty_batch_unlocked,
    flush_shared_entry_data_for_key, flush_shared_entry_for_key, map_range_error,
    shared_backing_path_unlocked, sync_shared_backing_by_object_unlocked, DirtyWriteMapDelta,
    SharedBackingCommit, SharedBackingPlan, SharedBackingPopulatePlan,
};

impl VfsStorage {
    pub(crate) fn plan_executable_snapshot(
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
    pub(crate) fn validate_executable_snapshot_plan(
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
    pub(crate) fn commit_executable_snapshot(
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

