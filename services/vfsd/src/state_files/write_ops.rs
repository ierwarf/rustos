// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: mkdir, unlink, write, pwrite, ftruncate, fsync, rename, and statfs handlers.
//!
//! - **Owner:** `vfsd` owns open-description policy, path resolution, cursor
//!   settle semantics, and per-operation permission checks.
//! - **Boundary:** All IPC requests, paths, flags, offsets, remote IDs, and
//!   payload lengths from clients are untrusted and validated before mutation.
//! - **Lifecycle:** Open descriptions are published only after reservation and
//!   retired on final close with confirmed tombstone checkpoints.
//! - **Concurrency:** No storage gate is held across synchronous cross-service
//!   IPC (`rootd`, `devmgrd`, `pagerd`) or dirty-page drains.
//! - **Failure:** Drain, checkpoint, permission, and payload errors fail closed
//!   with explicit Linux errnos and never fabricate success.
//! - **Forbidden:** Unchecked payload slices, skipping permission rechecks
//!   after dropping the storage gate, or holding locks across IPC waits.
//! - **Evidence:** `vfsd::tests`, `vfs-open-description-recovery`, and `fsync_decoupling_tests`.

use super::super::state_storage::{
    self, check_metadata_permission, check_owner, check_parent, check_rename_permissions,
    credentials, map_range_error, path_metadata, shared_path_files_has_key,
};
use super::super::{
    block, bulk_read_worker, call_rootd_checkpoint_mutate_and_release, call_rootd_compact_batch,
    checkpoint_handle_key, checkpoint_handle_tombstone, checkpoint_suboperation, clean_cache,
    control_profile, cursor_mutation_prepared, debug_line, device_access_for_path, early_system,
    has_proc_snapshot, operation_end, remove_proc_snapshot, snapshot_cache, storage_owner, util,
    AttrTarget, Metadata, RemoteHandle, RemoteKind, VfsState, DEFAULT_BLOCK_SIZE, EACCES, EAGAIN,
    EBADF, EBUSY, EINVAL, EIO, EISDIR, EMFILE, ENODEV, ENOENT, ENOMEM, ENOSPC, ENOTDIR, ENXIO,
    EOPNOTSUPP, EOVERFLOW, EPERM, EPROTO, ESPIPE, ESTALE, ETIMEDOUT,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    decode_two_path_payload, ServiceCheckpointRecordWire, VfsFileIdentityWire, VfsIpcRequest,
    VfsIpcResponse, IPC_SERVICE_PAGERD, LINUX_STATX_SIZE, LINUX_STAT_SIZE,
    SERVICE_CHECKPOINT_FLAG_TOMBSTONE, SERVICE_CHECKPOINT_VALUE_CAPACITY, VFS_BULK_READ_MAX_BYTES,
    VFS_CURSOR_SETTLE_CANCEL, VFS_CURSOR_SETTLE_COMMIT, VFS_CURSOR_SETTLE_SYNC,
    VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME, VFS_IPC_OP_CLOSE, VFS_IPC_OP_STATX,
    VFS_IPC_PAYLOAD_CAPACITY, VFS_LIBRARY_READ_MAX_BYTES,
};
use storage_core::fs::FsCreateAttrs;
use super::super::storage_owner::{lock_vfs_storage, VfsStorage};
use super::super::util::{
    build_linux_stat, build_linux_statx, device_rdev_for_path, handle_kind_u16, is_at_fdcwd,
    normalize_absolute_path, path_inode, vfs_request_path, write_vfs_payload_bytes,
};
use vfsd::linux_types::validate_vfs_request;
use vfsd::{
    checked_seek_position, SeekPositionError, VFSD_CHECKPOINT_HANDLE_TAG,
    VFSD_OPEN_CHECKPOINT_VERSION, VFSD_OPEN_MUTATION_FCNTL, VFSD_OPEN_MUTATION_GETDENTS,
    VFSD_OPEN_MUTATION_LSEEK, VFSD_OPEN_MUTATION_STABLE,
};

use super::{finish_fsync_target, mark_path_reply_cacheable, path_has_dynamic_metadata, path_reply_cacheable, volume_flush_status, FsyncPlan};

impl VfsState {
    pub(crate) fn vfs_mkdir(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(path) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let path = match self.resolve_path_follow(request, request.dirfd, path, false) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let attrs = FsCreateAttrs::new(request.arg0 as u32, request.euid, request.egid);
        let mut storage = lock_vfs_storage();
        response.status = storage.mkdir_path(&path, attrs, request);
        drop(storage);
        if response.status == 0 {
            self.emit_inotify(&path, linux_abi::IN_CREATE | linux_abi::IN_ISDIR, true);
        }
    }

    pub(crate) fn linux_mount_vfs(&mut self, response: &mut VfsIpcResponse) {
        response.status = EOPNOTSUPP;
    }

    pub(crate) fn linux_umount_vfs(&mut self, response: &mut VfsIpcResponse) {
        response.status = EOPNOTSUPP;
    }

    pub(crate) fn vfs_unlinkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(path) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let path = match self.resolve_path_follow(request, request.dirfd, path, false) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let rollback = request.op == rustos_user_abi::syscall::VFS_IPC_OP_UNIX_SOCKET_ROLLBACK;
        if rollback && (request.flags != 0 || request.remote_id != 0 || !is_at_fdcwd(request.dirfd)
            || request.arg0 != 0 || request.payload_len != 0)
        {
            response.status = EINVAL;
            return;
        }
        let remove_dir = (request.flags & linux_abi::AT_REMOVEDIR as u32) != 0;
        let check_rollback = |storage: &mut storage_owner::VfsStorage| -> Result<(), i32> {
            // A delayed bind rollback may not unlink a replacement inode.
            if request.arg1 == 0 || request.arg2 == 0 {
                return Err(EINVAL);
            }
            match storage.metadata(path.as_str()) {
                Ok(metadata) if vfsd::socket_rollback_matches(
                    (request.arg1, request.arg2),
                    (metadata.dev, metadata.fs.map_or(0, |fs| fs.node_id)),
                    metadata.kind == RemoteKind::Socket,
                ) => Ok(()),
                Ok(_) => Err(ESTALE),
                Err(errno) => Err(errno),
            }
        };
        let mut storage = lock_vfs_storage();
        if !storage.can_skip_parent_perm_check(&path) {
            if let Err(e) = check_parent(&mut storage, &path, request, true) {
                response.status = e;
                return;
            }
        }
        if rollback {
            if let Err(e) = check_rollback(&mut storage) {
                response.status = e;
                return;
            }
        }
        let mut pre_ctx = if self.inotify.total_watch_count() > 0 {
            Some(storage.inotify_path_context_locked(path.as_str()))
        } else {
            None
        };
        let outcome = match storage.unlink_path_with_drain(path.as_str(), remove_dir, false) {
            Some(outcome) => outcome,
            None => {
                drop(storage);
                let _drain = storage_owner::lock_drain_gate();
                if remove_dir {
                    let mut staging = Vec::new();
                    if let Err(errno) =
                        super::super::state_storage::drain_dirty_all_with_gate_held(&mut staging)
                    {
                        response.status = errno;
                        return;
                    }
                }
                storage = lock_vfs_storage();
                // Dropping storage invalidated the parent/sticky check, the
                // socket rollback identity check, and the inotify context.
                // Recheck them under the drain gate before unlinking.
                let perm = if storage.can_skip_parent_perm_check(&path) {
                    Ok(())
                } else {
                    check_parent(&mut storage, &path, request, true)
                };
                match perm.and_then(|()| {
                    if rollback {
                        check_rollback(&mut storage)
                    } else {
                        Ok(())
                    }
                }) {
                    Err(e) => state_storage::UnlinkOutcome {
                        status: e,
                        retarget: None,
                    },
                    Ok(()) => {
                        if pre_ctx.is_some() {
                            pre_ctx = Some(storage.inotify_path_context_locked(path.as_str()));
                        }
                        storage
                            .unlink_path_with_drain(path.as_str(), remove_dir, true)
                            .unwrap_or(state_storage::UnlinkOutcome {
                                status: EIO,
                                retarget: None,
                            })
                    }
                }
            }
        };
        if let Some(retarget) = outcome.retarget.as_ref() {
            self.retarget_renamed_handles(&mut storage, retarget);
        }
        drop(storage);
        response.status = outcome.status;
        if response.status == 0 {
            if let Some(ctx) = pre_ctx {
                self.emit_inotify_with_ctx(path.as_str(), ctx, linux_abi::IN_DELETE, remove_dir, 0, None);
            }
        }
    }

    pub(crate) fn vfs_write(
        &mut self,
        request: &VfsIpcRequest,
        large_data: Option<&[u8]>,
        response: &mut VfsIpcResponse,
    ) {
        let Some(handle) = self.handles.get(&request.remote_id).cloned() else {
            response.status = EBADF;
            return;
        };
        // `write` on a read-only description is EBADF for devices too.
        if !handle.writable {
            response.status = EBADF;
            return;
        }
        if handle.kind == RemoteKind::Device {
            if large_data.is_some() {
                response.status = EINVAL;
                return;
            }
            match handle.path.as_str() {
                "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/random" => {
                    response.value = u64::from(request.payload_len);
                    return;
                }
                "/dev/full" => {
                    response.status = if request.payload_len == 0 { 0 } else { ENOSPC };
                    return;
                }
                _ => {
                    response.status = EINVAL;
                    return;
                }
            }
        }
        if handle.kind != RemoteKind::File {
            response.status = EISDIR;
            return;
        }
        let sync_cursor = (request.flags & rustos_user_abi::syscall::VFS_WRITE_FLAG_CURSOR_SYNC) != 0;
        let base_cursor = match vfsd::cursor_sync::resolve_write_base_cursor(
            request.flags,
            request.arg0,
            handle.cursor,
        ) {
            Ok(cursor) => cursor,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        if self.checkpoint_operation_replayed(request, checkpoint_handle_key(request.remote_id)) {
            if handle.last_mutation != VFSD_OPEN_MUTATION_STABLE {
                response.status = EIO;
                return;
            }
            response.value = handle.last_result;
            response.aux = handle.cursor;
            return;
        }
        if cursor_mutation_prepared(&handle) {
            response.status = EBUSY;
            return;
        }
        let data = large_data.unwrap_or(&request.payload[..request.payload_len as usize]);
        let len = data.len();
        if len == 0 {
            if sync_cursor {
                let mut candidate = handle;
                candidate.cursor = base_cursor;
                candidate.last_mutation = VFSD_OPEN_MUTATION_STABLE;
                candidate.last_start = base_cursor;
                candidate.last_result = 0;
                if let Err(errno) = self.checkpoint_handle_state(
                    request,
                    request.remote_id,
                    &candidate,
                    VFSD_OPEN_MUTATION_STABLE,
                    base_cursor,
                    0,
                ) {
                    response.status = errno;
                    return;
                }
                response.value = 0;
                response.aux = candidate.cursor;
                self.handles.insert(request.remote_id, candidate);
            } else {
                response.value = 0;
                response.aux = handle.cursor;
            }
            return;
        }
        let (start, written, new_len) = {
            let mut storage = lock_vfs_storage();
            if handle.node != 0 {
                let est_start = if handle.append {
                    match storage.node_len(handle.mount_id, handle.node) {
                        Some(l) => l,
                        None => {
                            response.status = ESTALE;
                            return;
                        }
                    }
                } else {
                    base_cursor
                };
                if vfsd::cursor_after_write(base_cursor, est_start, len, len).is_none() {
                    response.status = EOVERFLOW;
                    return;
                }
                let offset = if handle.append { None } else { Some(base_cursor) };
                match storage.write_node(handle.mount_id, handle.node, offset, data) {
                    Ok(result) => result,
                    Err(errno) => {
                        response.status = errno;
                        return;
                    }
                }
            } else {
                let start = if handle.append {
                    storage.live_len_for_path(handle.path.as_str(), handle.len)
                } else {
                    base_cursor
                };
                if vfsd::cursor_after_write(base_cursor, start, len, len).is_none() {
                    response.status = EOVERFLOW;
                    return;
                }
                match storage.write_at_path_with_drain(handle.path.as_str(), start, data, false) {
                    Ok(Some((written, new_len))) => (start, written, new_len),
                    Ok(None) => {
                        drop(storage);
                        let _drain = storage_owner::lock_drain_gate();
                        let mut storage = lock_vfs_storage();
                        match storage.write_at_path_with_drain(handle.path.as_str(), start, data, true) {
                            Ok(Some((written, new_len))) => (start, written, new_len),
                            Ok(None) => unreachable!("drain_held=true must finish write"),
                            Err(errno) => {
                                response.status = errno;
                                return;
                            }
                        }
                    }
                    Err(errno) => {
                        response.status = errno;
                        return;
                    }
                }
            }
        };
        let commit = match vfsd::cursor_sync::plan_write_commit(
            base_cursor, start, len, written, handle.append, sync_cursor,
        ) {
            Ok(commit) => commit,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let mut candidate = handle;
        candidate.cursor = commit.next_cursor;
        candidate.len = new_len;
        candidate.last_mutation = VFSD_OPEN_MUTATION_STABLE;
        candidate.last_start = start;
        candidate.last_result = written as u64;
        if commit.replay == vfsd::cursor_sync::WriteReplay::LiveOperation {
            self.volatile_checkpoint_operations.insert(
                checkpoint_handle_key(request.remote_id),
                (request.operation_hi, request.operation_lo),
            );
        } else if let Err(errno) = self.checkpoint_handle_state(
            request,
            request.remote_id,
            &candidate,
            VFSD_OPEN_MUTATION_STABLE,
            start,
            written as u64,
        ) {
            response.status = errno;
            return;
        }
        let event_path = (written > 0 && self.inotify.total_watch_count() != 0)
            .then(|| candidate.path.clone());
        response.value = written as u64;
        response.aux = candidate.cursor;
        self.handles.insert(request.remote_id, candidate);
        if let Some(event_path) = event_path {
            self.emit_inotify(event_path.as_str(), linux_abi::IN_MODIFY, false);
        }
    }

    pub(crate) fn vfs_pwrite64(
        &mut self,
        request: &VfsIpcRequest,
        large_data: Option<&[u8]>,
        response: &mut VfsIpcResponse,
    ) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        // `write` on a read-only description is EBADF for devices too.
        if !handle.writable {
            response.status = EBADF;
            return;
        }
        if handle.kind == RemoteKind::Device {
            if large_data.is_some() {
                response.status = EINVAL;
                return;
            }
            match handle.path.as_str() {
                "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/random" => {
                    response.value = u64::from(request.payload_len);
                    return;
                }
                "/dev/full" => {
                    response.status = if request.payload_len == 0 { 0 } else { ENOSPC };
                    return;
                }
                _ => {
                    response.status = EINVAL;
                    return;
                }
            }
        }
        if handle.kind != RemoteKind::File {
            response.status = EISDIR;
            return;
        }
        // A negative off_t offset is EINVAL.
        if request.arg0 > i64::MAX as u64 {
            response.status = EINVAL;
            return;
        }
        let len = (request.arg1 as usize)
            .min(request.payload_len as usize)
            .min(request.payload.len());
        let data = large_data.unwrap_or(&request.payload[..len]);
        let event_path = (self.inotify.total_watch_count() != 0).then(|| handle.path.clone());
        let result = if handle.node != 0 {
            lock_vfs_storage()
                .write_node(handle.mount_id, handle.node, Some(request.arg0), data)
                .map(|(_, written, new_len)| (written, new_len))
        } else {
            storage_owner::run_with_drain_retry(|storage, drain_held| {
                storage.write_at_path_with_drain(
                    handle.path.as_str(),
                    request.arg0,
                    data,
                    drain_held,
                )
            })
        };
        match result {
            Ok((written, new_len)) => {
                if let Some(entry) = self.handles.get_mut(&request.remote_id) {
                    entry.len = new_len;
                }
                response.value = written as u64;
                if written > 0 {
                    if let Some(event_path) = event_path {
                        self.emit_inotify(event_path.as_str(), linux_abi::IN_MODIFY, false);
                    }
                }
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(crate) fn vfs_ftruncate(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        if !handle.writable || handle.kind != RemoteKind::File {
            response.status = EINVAL;
            return;
        }
        // A length with the sign bit set is a negative off_t: EINVAL, not EFBIG.
        if request.arg0 > i64::MAX as u64 {
            response.status = EINVAL;
            return;
        }
        let event_path = (self.inotify.total_watch_count() != 0).then(|| handle.path.clone());
        let result = if handle.node != 0 {
            lock_vfs_storage().truncate_node(handle.mount_id, handle.node, request.arg0)
        } else {
            storage_owner::run_with_drain_retry(|storage, drain_held| {
                storage.truncate_path_with_drain(handle.path.as_str(), request.arg0, drain_held)
            })
        };
        match result {
            Ok(actual_len) => {
                if let Some(entry) = self.handles.get_mut(&request.remote_id) {
                    entry.len = actual_len;
                }
                response.value = 0;
                if let Some(event_path) = event_path {
                    self.emit_inotify(event_path.as_str(), linux_abi::IN_MODIFY, false);
                }
            }
            Err(errno) => response.status = errno,
        }
    }

    /// Admits an fsync on the receive owner: captures the exact volume, key,
    /// and mount generation without performing dirty drains, shared flushes,
    /// broker syscalls, or media barriers. All I/O runs strictly before the
    /// reply on the fsync lane (or inline fallback when saturated).
    pub(crate) fn fsync_admit(&mut self, request: &VfsIpcRequest) -> Result<FsyncPlan, i32> {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            return Err(EBADF);
        };
        if handle.kind == RemoteKind::Device {
            return Err(EINVAL);
        }
        if handle.node != 0 {
            // Memory-backed: a completed write is already as durable as it
            // gets, and the pinned node needs no path to flush.
            return Ok(FsyncPlan::Done);
        }
        let path = handle.path.clone();
        // Pure in-memory resolution; the gate is released before any flush.
        let target = lock_vfs_storage().fsync_target(path.as_str())?;
        Ok(if target.memory_only { FsyncPlan::Inline(target) } else { FsyncPlan::Barrier(target) })
    }

    /// Serves fsync on the receive owner: the dirty drain, shared flush, and
    /// barrier run inline. This is the path for a saturated or unstartable
    /// fsync lane, never an early reply.
    pub(crate) fn vfs_fsync(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        response.status = match self.fsync_admit(request) {
            Ok(FsyncPlan::Done) => 0,
            Ok(FsyncPlan::Inline(target)) => {
                finish_fsync_target(&target, false, &mut Vec::new())
            }
            Ok(FsyncPlan::Barrier(target)) => {
                finish_fsync_target(&target, true, &mut Vec::new())
            }
            Err(errno) => errno,
        };
    }

    pub(crate) fn vfs_renameat2(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let payload = &request.payload[..(request.payload_len as usize).min(request.payload.len())];
        let Some((old_bytes, new_bytes)) = decode_two_path_payload(payload) else {
            response.status = EINVAL;
            return;
        };
        let (Ok(old_raw), Ok(new_raw)) = (str::from_utf8(old_bytes), str::from_utf8(new_bytes)) else {
            response.status = EINVAL;
            return;
        };
        if let Some(errno) = vfsd::permissions::renameat2_flags_errno(request.arg1) {
            response.status = errno;
            return;
        }
        let no_replace = (request.arg1 & linux_abi::RENAME_NOREPLACE as u64) != 0;
        let old_path = match self.resolve_path_follow(request, request.dirfd, old_raw, false) {
            Ok(path) => path,
            Err(errno) => { response.status = errno; return; }
        };
        let mut new_request = *request;
        new_request.remote_id = request.arg2;
        let new_path = match self.resolve_path_follow(&new_request, request.arg0, new_raw, false) {
            Ok(path) => path,
            Err(errno) => { response.status = errno; return; }
        };
        let mut storage = lock_vfs_storage();
        let mut pre_old_ctx = if self.inotify.total_watch_count() > 0 {
            Some(storage.inotify_path_context_locked(&old_path))
        } else {
            None
        };
        let check = check_rename_permissions(&mut storage, &old_path, &new_path, request);
        let outcome = match check {
            Ok(()) => match storage.rename_paths_with_drain_detailed(&old_path, &new_path, no_replace, false)
            {
                Some(outcome) => outcome,
                None => {
                    drop(storage);
                    let _drain = storage_owner::lock_drain_gate();
                    let mut staging = Vec::new();
                    if let Err(errno) =
                        super::super::state_storage::drain_dirty_all_with_gate_held(&mut staging)
                    {
                        response.status = errno;
                        return;
                    }
                    storage = lock_vfs_storage();
                    // Dropping storage invalidated the permission check and
                    // the observed victim. Recheck under the mutation gate.
                    match check_rename_permissions(&mut storage, &old_path, &new_path, request) {
                        Err(errno) => state_storage::RenameOutcome {
                            status: errno,
                            retarget: None,
                        },
                        Ok(()) => {
                            if pre_old_ctx.is_some() {
                                pre_old_ctx = Some(storage.inotify_path_context_locked(&old_path));
                            }
                            storage
                                .rename_paths_with_drain_detailed(&old_path, &new_path, no_replace, true)
                                .unwrap_or(state_storage::RenameOutcome {
                                    status: EIO,
                                    retarget: None,
                                })
                        }
                    }
                }
            },
            Err(e) => state_storage::RenameOutcome {
                status: e,
                retarget: None,
            },
        };
        if let Some(retarget) = outcome.retarget.as_ref() {
            self.retarget_renamed_handles(&mut storage, retarget);
        }
        response.status = outcome.status;
        let new_ctx = if response.status == 0 && pre_old_ctx.is_some() {
            Some(storage.inotify_path_context_locked(&new_path))
        } else {
            None
        };
        drop(storage);
        if response.status == 0 {
            if let (Some(old_ctx), Some(new_ctx)) = (pre_old_ctx, new_ctx) {
                let cookie = self.inotify.alloc_cookie();
                let is_dir = old_ctx.4;
                self.emit_inotify_with_ctx(
                    &old_path,
                    old_ctx,
                    linux_abi::IN_MOVED_FROM,
                    is_dir,
                    cookie,
                    Some(&new_path),
                );
                self.emit_inotify_with_ctx(
                    &new_path,
                    new_ctx,
                    linux_abi::IN_MOVED_TO,
                    is_dir,
                    cookie,
                    None,
                );
            }
        }
    }

    pub(crate) fn retarget_renamed_handles(
        &mut self,
        storage: &mut VfsStorage,
        retarget: &state_storage::OpenRenameRetarget,
    ) {
        // Retarget destination handles to the orphan path before source handles
        // move onto `new_abs` so the two sets never alias.
        for handle in self.handles.values_mut() {
            if handle.node != 0 || handle.mount_id != retarget.old_key.0 {
                continue;
            }
            let Some(key) = storage.canonical_key_for_path(handle.path.as_str()) else {
                continue;
            };
            if let Some((_, orphan_abs)) = retarget.orphan_target.as_ref() {
                if key == retarget.new_key {
                    handle.path = orphan_abs.clone();
                    continue;
                }
            }
            if retarget.move_old && key == retarget.old_key {
                handle.path = retarget.new_abs.clone();
            }
        }
    }

    pub(crate) fn vfs_statfs(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let path = match request.arg0 {
            0 => {
                let Some(raw) = vfs_request_path(request) else {
                    response.status = EINVAL;
                    return;
                };
                match self.resolve_path_follow(request, request.dirfd, raw, true) {
                    Ok(p) => p,
                    Err(errno) => {
                        response.status = errno;
                        return;
                    }
                }
            }
            1 => {
                let Some(handle) = self.handles.get(&request.remote_id) else {
                    response.status = EBADF;
                    return;
                };
                handle.path.clone()
            }
            _ => {
                response.status = EINVAL;
                return;
            }
        };
        if request.arg0 == 0 {
            // Path form only; the descriptor form is cached per description.
            let raw = vfs_request_path(request).unwrap_or("");
            mark_path_reply_cacheable(
                response,
                path_reply_cacheable(raw) && !path_has_dynamic_metadata(&path),
            );
        }
        match lock_vfs_storage().statfs_path(path.as_str()) {
            Ok(wire) => {
                let bytes = wire.to_bytes();
                response.payload[..bytes.len()].copy_from_slice(&bytes);
                response.payload_len = bytes.len() as u32;
            }
            Err(errno) => response.status = errno,
        }
    }

}
