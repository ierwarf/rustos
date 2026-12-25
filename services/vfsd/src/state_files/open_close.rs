// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: openat, close, fcntl, cursor settle, and checkpoint ack handlers.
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
    pub(crate) fn vfs_openat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(path) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        // Absolute paths are canonicalized too: the open-description path is
        // the key for device routing, caches and checkpoint replay, so a raw
        // `/dev/../x` or `//x` must never become a handle path.
        // `O_NOFOLLOW` and `O_CREAT|O_EXCL` keep a trailing symlink as the
        // opened (or colliding) name instead of following it.
        const O_NOFOLLOW: u64 = 0o400_000;
        let follow_last = request.arg0 & O_NOFOLLOW == 0
            && request.arg0 & (linux_abi::O_CREAT | linux_abi::O_EXCL)
                != (linux_abi::O_CREAT | linux_abi::O_EXCL);
        let resolved_path =
            match self.resolve_path_follow(request, request.dirfd, path, follow_last) {
                Ok(path) => path,
                Err(errno) => {
                    if errno == EBUSY {
                        debug_line(&format!("vfsd: open busy stage=resolve pid={} tid={} operation={:016x}{:016x}",
                            request.pid, request.tid, request.operation_hi, request.operation_lo));
                    }
                    response.status = errno;
                    return;
                }
            };
        let path = resolved_path.as_str();
        // Kernel-fact `/proc/<pid>` nodes have no vfsd-side description: the
        // kernel builds a snapshot for the caller and holds it locally.
        if let Some(Ok(node)) = vfsd::proc_fs::lookup(path, request.pid) {
            if let Some(aux) = vfsd::proc_fs::open_delegate_for_flags(node, request.arg0) {
                match vfsd::proc_fs::delegated_open_errno(node, request.arg0) {
                    Some(errno) => response.status = errno,
                    None => response.aux = aux,
                }
                return;
            }
        }
        // A Win32 directory watch needs the same "did this open create the
        // file" verdict as an inotify watch: without it `IN_CREATE` is never
        // emitted and `FILE_ACTION_ADDED` is never delivered. On FAT,
        // `open_prepare_detailed` returns `(created, metadata, parent_node_id)`
        // in the single open lookup; on non-FAT mounts, the check runs inside
        // the same storage hold as `open_on_mount_with_drain` instead of a
        // separate `path_metadata` pre-probe.
        let watches_active =
            self.inotify.total_watch_count() > 0 || self.win32_dir_watches.has_any();
        let want_create_verdict = watches_active
            && (request.arg0 & linux_abi::O_CREAT) != 0
            && !self.handles.contains_key(&request.arg3);
        let result = self.open_remote_checkpointed(request, path, request.arg0, want_create_verdict);
        self.finish_open(request, path, response, want_create_verdict, result);
    }

    pub(crate) fn finish_open(
        &mut self,
        request: &VfsIpcRequest,
        path: &str,
        response: &mut VfsIpcResponse,
        want_create_verdict: bool,
        result: super::super::state_storage::OpenResult,
    ) {
        let watches_active = self.inotify.total_watch_count() > 0 || self.win32_dir_watches.has_any();
        match result {
            Ok((id, immutable_boot_len, open_inotify, created_override)) => {
                let handle = &self.handles[&id];
                response.remote_id = id;
                response.handle_kind = handle_kind_u16(handle.kind);
                // Node-backed descriptions require a live volume/node check.
                // For the other regular files SET/CUR uses no provider data.
                response.aux = if handle.kind == RemoteKind::Directory && request.arg0 & linux_abi::O_PATH == 0 {
                    rustos_user_abi::syscall::VFS_OPEN_AUX_POSITIONED_DIR
                } else if Self::kernel_file_cursor_eligible(&handle) {
                    if handle.node != 0 {
                        rustos_user_abi::syscall::VFS_OPEN_AUX_PINNED_FILE_SEEK
                    } else if immutable_boot_len == Some(handle.len) {
                        rustos_user_abi::syscall::VFS_OPEN_AUX_IMMUTABLE_SEEK
                    } else {
                        rustos_user_abi::syscall::VFS_OPEN_AUX_KERNEL_SEEK
                    }
                } else {
                    device_access_for_path(handle.path.as_str())
                };
                if matches!(response.aux,
                    rustos_user_abi::syscall::VFS_OPEN_AUX_KERNEL_SEEK
                    | rustos_user_abi::syscall::VFS_OPEN_AUX_IMMUTABLE_SEEK
                    | rustos_user_abi::syscall::VFS_OPEN_AUX_PINNED_FILE_SEEK)
                    && !has_proc_snapshot(id)
                    && !path.starts_with("/proc/")
                    && !path.starts_with("/sys/")
                {
                    // `vfs_fstat`/`statfs` for these read only node or path
                    // state, never the caller's identity.
                    response.aux |= rustos_user_abi::syscall::VFS_OPEN_AUX_ATTR_CACHE;
                }
                write_vfs_payload_bytes(response, handle.path.as_bytes());
                // After the payload write: it sets `value` to the payload
                // length, which used to leave every open description's length
                // equal to its path length.
                response.value = handle.len;
                if watches_active
                    && matches!(handle.kind, RemoteKind::File | RemoteKind::Directory)
                    && !has_proc_snapshot(id)
                    && !path.starts_with("/proc/")
                    && !path.starts_with("/sys/")
                {
                    let is_dir = handle.kind == RemoteKind::Directory;
                    let (ctx, created) = if let Some(info) = open_inotify {
                        (info.as_tuple(), want_create_verdict && info.created)
                    } else {
                        (
                            lock_vfs_storage().inotify_path_context_locked(path),
                            want_create_verdict && created_override == Some(true),
                        )
                    };
                    if created {
                        self.emit_inotify_with_ctx(path, ctx, linux_abi::IN_CREATE, is_dir, 0, None);
                    }
                    self.emit_inotify_with_ctx(path, ctx, linux_abi::IN_OPEN, is_dir, 0, None);
                }
            }
            Err(errno) => {
                if errno == EBUSY {
                    debug_line(&format!("vfsd: open busy stage=open pid={} tid={} operation={:016x}{:016x}",
                        request.pid, request.tid, request.operation_hi, request.operation_lo));
                }
                response.status = errno;
            }
        }
    }

    pub(crate) fn vfs_close(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let key = checkpoint_handle_key(request.remote_id);
        let Some(handle) = self.handles.get(&request.remote_id) else {
            let Some(record) = self.checkpoint_records.get(&key).copied() else {
                response.status = if self.delegated {
                    match self.close_delegated_description(request) {
                        Ok(()) => 0,
                        Err(ENOENT | ESTALE) => EBADF,
                        Err(errno) => errno,
                    }
                } else {
                    EBADF
                };
                return;
            };
            if record.flags & SERVICE_CHECKPOINT_FLAG_TOMBSTONE != 0 {
                if (record.operation_hi, record.operation_lo)
                    != (request.operation_hi, request.operation_lo)
                {
                    response.status = EBADF;
                } else if let Err(errno)=self.refund_open_description(request.remote_id) {
                    // The close is already persistent, but a lost refund ACK
                    // may still be pending in the provider's local token book.
                    // A retry with the same close operation is allowed to
                    // settle precisely that receipt, never a second charge.
                    response.status = errno;
                }
                return;
            }
            if let Err(errno) = self.checkpoint_close_description(request, request.remote_id) {
                response.status = errno;
            } else if let Err(errno)=self.refund_open_description(request.remote_id) {
                response.status=errno;
            }
            return;
        };
        if cursor_mutation_prepared(handle) {
            response.status = EBUSY;
            return;
        }
        if self.delegated_descriptions.contains_key(&request.remote_id) {
            if let Err(errno) = self.close_delegated_description(request) {
                response.status = errno;
            }
            return;
        }
        let tombstone = match checkpoint_handle_tombstone(request.remote_id)
            .and_then(|rec| self.prepare_checkpoint_mutate(rec, request.operation_hi, request.operation_lo))
        {
            Ok(Ok(prepared)) => Some(prepared),
            Ok(Err(_replayed)) => None,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        match (tombstone, self.prepare_close_refund(request.remote_id)) {
            (Some(prepared), Ok(Some(release_frame))) => {
                match call_rootd_checkpoint_mutate_and_release(&prepared, release_frame) {
                    Ok((_, _, Some(ack), 0)) => {
                        self.publish_checkpoint_record(prepared);
                        self.retire_closed_handle(request.remote_id);
                        if let Err(errno) = self.commit_close_refund(request.remote_id, ack) {
                            response.status = errno;
                        }
                        return;
                    }
                    Ok((_, _, None, errno)) => {
                        self.publish_checkpoint_record(prepared);
                        self.retire_closed_handle(request.remote_id);
                        response.status = errno;
                        return;
                    }
                    Ok((_, _, Some(_), _)) => {
                        response.status = EPROTO;
                        return;
                    }
                    Err(errno) => {
                        response.status = errno;
                        return;
                    }
                }
            }
            // Fall through to the sequential checkpoint-then-refund path so the
            // tombstone always commits before surfacing any release error.
            (Some(_), Ok(None)) | (None, Ok(_)) | (_, Err(_)) => {}
        }
        match self.checkpoint_close_description(request, request.remote_id) {
            Ok(_) => {
                self.retire_closed_handle(request.remote_id);
                // A committed tombstone is a final reference, not just a
                // request to close. The rootd receipt remains replayable.
                if let Err(errno)=self.refund_open_description(request.remote_id){
                    response.status=errno;
                }
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(crate) fn retire_closed_handle(&mut self, remote_id: u64) {
        if let Some(closed) = self.handles.remove(&remote_id) {
            let had_proc_snap = has_proc_snapshot(remote_id);
            remove_proc_snapshot(remote_id);
            // Final close of the description: its OFD and flock locks.
            self.locks.release_description(remote_id);
            if closed.kind == RemoteKind::Inotify {
                self.inotify.remove_instance(remote_id);
                let _ = clean_cache::sync_inotify(
                    self.inotify.total_watch_count() != 0 || self.win32_dir_watches.has_any(),
                );
            } else {
                self.win32_dir_watches.remove_handle(remote_id);
                if self.inotify.total_watch_count() == 0 && !self.win32_dir_watches.has_any() {
                    let _ = clean_cache::sync_inotify(false);
                }
                if matches!(closed.kind, RemoteKind::File | RemoteKind::Directory)
                    && !had_proc_snap
                    && (self.inotify.total_watch_count() > 0 || self.win32_dir_watches.has_any())
                {
                    let is_dir = closed.kind == RemoteKind::Directory;
                    let mask = if !is_dir && closed.writable {
                        linux_abi::IN_CLOSE_WRITE
                    } else {
                        linux_abi::IN_CLOSE_NOWRITE
                    };
                    self.emit_inotify(closed.path.as_str(), mask, is_dir);
                }
            }
            if closed.node != 0 {
                lock_vfs_storage().unpin_node(closed.mount_id, closed.node);
            } else if closed.mount_id != 0 {
                let pending = lock_vfs_storage().note_close_node(
                    closed.mount_id,
                    closed.path.as_str(),
                    closed.writable,
                );
                if let Some(pending) = pending {
                    super::super::state_storage::finish_pending_orphan_reclaim_unlocked(pending);
                }
            }
        }
    }


    pub(crate) fn vfs_fcntl(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        const F_SETFL_MUTABLE_MASK: u64 = linux_abi::O_APPEND | linux_abi::O_NONBLOCK;
        let Some(handle) = self.handles.get(&request.remote_id).cloned() else {
            response.status = EBADF;
            return;
        };
        if cursor_mutation_prepared(&handle)
            && !self
                .checkpoint_operation_replayed(request, checkpoint_handle_key(request.remote_id))
        {
            response.status = EBUSY;
            return;
        }
        match request.arg0 {
            // Private VFS operation, not a Linux fcntl command. The kernel
            // supplies an existing funded description and a fresh remote id.
            0x5255_0001 => self.vfs_reopen_description(request, response, &handle),
            linux_abi::F_GETFL => response.value = handle.status_flags,
            linux_abi::FIONREAD => {
                if handle.kind == RemoteKind::Inotify {
                    response.value = self.inotify.pending_bytes(request.remote_id).unwrap_or(0) as u64;
                } else {
                    response.status = EINVAL;
                }
            }
            linux_abi::F_SETFL => {
                if self.checkpoint_operation_replayed(
                    request,
                    checkpoint_handle_key(request.remote_id),
                ) {
                    if handle.last_mutation != VFSD_OPEN_MUTATION_FCNTL
                        || handle.last_start != request.arg0
                        || handle.last_result != request.arg1
                    {
                        response.status = EIO;
                        return;
                    }
                    response.value = handle.status_flags;
                    return;
                }
                let mut candidate = handle;
                candidate.status_flags = (candidate.status_flags & !F_SETFL_MUTABLE_MASK)
                    | (request.arg1 & F_SETFL_MUTABLE_MASK);
                candidate.append = (candidate.status_flags & linux_abi::O_APPEND) != 0;
                candidate.last_mutation = VFSD_OPEN_MUTATION_FCNTL;
                candidate.last_start = request.arg0;
                candidate.last_result = request.arg1;
                if let Err(errno) = self.checkpoint_handle_state(
                    request,
                    request.remote_id,
                    &candidate,
                    VFSD_OPEN_MUTATION_FCNTL,
                    request.arg0,
                    request.arg1,
                ) {
                    response.status = errno;
                    return;
                }
                response.value = candidate.status_flags;
                self.handles.insert(request.remote_id, candidate);
            }
            _ => response.status = EINVAL,
        }
    }

    pub(crate) fn vfs_reopen_description(
        &mut self,
        request: &VfsIpcRequest,
        response: &mut VfsIpcResponse,
        source: &RemoteHandle,
    ) {
        let flags = request.arg1;
        let id = request.arg2;
        let allowed = linux_abi::O_ACCMODE | linux_abi::O_APPEND | linux_abi::O_NONBLOCK
            | linux_abi::O_CLOEXEC | linux_abi::O_DIRECTORY | 0o100000;
        if id == 0 || id == request.remote_id || request.arg3 != 0 || flags & !allowed != 0 {
            response.status = EINVAL;
            return;
        }
        let access = flags & linux_abi::O_ACCMODE;
        let original = source.status_flags & linux_abi::O_ACCMODE;
        if access > linux_abi::O_RDWR
            || (access != linux_abi::O_WRONLY && original == linux_abi::O_WRONLY)
            || (access != linux_abi::O_RDONLY && original == linux_abi::O_RDONLY)
        {
            response.status = EACCES;
            return;
        }
        if source.node == 0 {
            response.status = EOPNOTSUPP;
            return;
        }
        let metadata = match lock_vfs_storage().node_metadata(source.mount_id, source.node) {
            Ok(metadata) => metadata,
            Err(errno) => { response.status = errno; return; }
        };
        let needed = (if access != linux_abi::O_WRONLY { 4 } else { 0 })
            | (if access != linux_abi::O_RDONLY { 2 } else { 0 });
        if let Err(errno) = check_metadata_permission(metadata, request, needed, false) {
            response.status = errno; return;
        }
        // Checkpoint records encode OPEN's flags in arg0; retain the same
        // suboperation token while using the requested flags for this record.
        let mut open_request = *request;
        open_request.arg0 = flags;
        let result = if let Some(existing) = self.handles.get(&id) {
            let chunks = existing.path.len().div_ceil(SERVICE_CHECKPOINT_VALUE_CAPACITY);
            let operation = checkpoint_suboperation(&open_request, chunks as u64 + 1);
            let record = self.checkpoint_records.get(&checkpoint_handle_key(id));
            if existing.stale || existing.mount_id != source.mount_id || existing.node != source.node
                || existing.status_flags != flags & !linux_abi::O_CLOEXEC
                || record.is_none_or(|r| (r.operation_hi, r.operation_lo) != operation)
            {
                Err(EINVAL)
            } else {
                Ok(id)
            }
        } else {
            let retained = lock_vfs_storage().node_volume(source.mount_id)
                .and_then(|volume| volume.retain_node_id(source.node).map_err(vfsd::map_fs_error));
            match retained {
                Err(errno) => Err(errno),
                Ok(()) => {
                    let opened = self.publish_open_handle(&open_request, id, &source.path, flags,
                        metadata, (source.mount_id, source.node), false, false);
                    if opened.is_err() {
                        lock_vfs_storage().unpin_node(source.mount_id, source.node);
                    }
                    opened
                }
            }
        };
        match result {
            Ok(id) => {
                let handle = &self.handles[&id];
                response.remote_id = id;
                response.handle_kind = handle_kind_u16(handle.kind);
                response.aux = device_access_for_path(&handle.path);
                write_vfs_payload_bytes(response, handle.path.as_bytes());
                response.value = handle.len;
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(crate) fn vfs_cursor_settle(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id).cloned() else {
            response.status = EBADF;
            return;
        };
        let key = checkpoint_handle_key(request.remote_id);
        let replayed = self.checkpoint_operation_replayed(request, key);
        if request.arg2 == VFS_CURSOR_SETTLE_SYNC {
            match vfsd::cursor_sync::plan_cursor_settle_sync(
                handle.kind == RemoteKind::File,
                handle.last_mutation,
                handle.cursor,
                replayed,
                request.arg0,
                request.arg1,
                request.arg3,
                request.path_len,
                request.payload_len,
            ) {
                Ok(vfsd::cursor_sync::SettleSyncOutcome::ReplayHit(cursor)) => {
                    response.value = cursor;
                }
                Ok(vfsd::cursor_sync::SettleSyncOutcome::CommitCursor(cursor)) => {
                    let mut candidate = handle;
                    candidate.cursor = cursor;
                    candidate.last_mutation = VFSD_OPEN_MUTATION_STABLE;
                    candidate.last_start = 0;
                    candidate.last_result = 0;
                    if let Err(errno) = self.checkpoint_handle_state(
                        request,
                        request.remote_id,
                        &candidate,
                        VFSD_OPEN_MUTATION_STABLE,
                        0,
                        0,
                    ) {
                        response.status = errno;
                        return;
                    }
                    response.value = candidate.cursor;
                    self.handles.insert(request.remote_id, candidate);
                }
                Err(errno) => response.status = errno,
            }
            return;
        }
        if replayed {
            if handle.last_mutation != VFSD_OPEN_MUTATION_STABLE {
                response.status = EIO;
            } else {
                response.value = handle.cursor;
            }
            return;
        }
        if !cursor_mutation_prepared(&handle)
            || self.checkpoint_operation(key) != Some((request.arg0, request.arg1))
            || !matches!(
                request.arg2,
                VFS_CURSOR_SETTLE_COMMIT | VFS_CURSOR_SETTLE_CANCEL
            )
            || request.arg3 != 0
            || request.path_len != 0
            || request.payload_len != 0
        {
            response.status = EINVAL;
            return;
        }
        let mut candidate = handle;
        if request.arg2 == VFS_CURSOR_SETTLE_CANCEL {
            candidate.cursor = candidate.last_start;
        }
        candidate.last_mutation = VFSD_OPEN_MUTATION_STABLE;
        candidate.last_start = 0;
        candidate.last_result = 0;
        if let Err(errno) = self.checkpoint_handle_state(
            request,
            request.remote_id,
            &candidate,
            VFSD_OPEN_MUTATION_STABLE,
            0,
            0,
        ) {
            response.status = errno;
            return;
        }
        response.value = candidate.cursor;
        self.handles.insert(request.remote_id, candidate);
    }

    pub(crate) fn vfs_checkpoint_ack(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Ok(original_op) = u16::try_from(request.arg2) else {
            response.status = EINVAL;
            return;
        };
        if (request.arg0 == 0 && request.arg1 == 0)
            || request.fd != 0
            || request.path_len != 0
            || request.payload_len != 0
            || original_op != VFS_IPC_OP_CLOSE
            || request.arg3 != 0
        {
            response.status = EINVAL;
            return;
        }
        let receipt = rustos_user_abi::syscall::VfsCloseAck {
            remote_id: request.remote_id,
            operation_hi: request.arg0,
            operation_lo: request.arg1,
        };
        if let Some(proof) = self.confirmed_close_proof(receipt) {
            if let Err(errno) = self.compact_checkpoint_proof(proof) {
                response.status = errno;
            }
        }
    }

    pub(crate) fn confirmed_close_proof(&self, receipt: rustos_user_abi::syscall::VfsCloseAck)
        -> Option<ServiceCheckpointRecordWire>
    {
        self.checkpoint_records.get(&checkpoint_handle_key(receipt.remote_id)).copied().filter(|record| {
            record.flags & SERVICE_CHECKPOINT_FLAG_TOMBSTONE != 0
                && (record.operation_hi, record.operation_lo) == (receipt.operation_hi, receipt.operation_lo)
                && record.parent_hi == 0 && record.parent_lo == 0
                && record.key_hi == receipt.remote_id && record.key_lo == VFSD_CHECKPOINT_HANDLE_TAG
        })
    }

    pub(crate) fn vfs_checkpoint_ack_batch(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        use rustos_user_abi::syscall::{VFS_CLOSE_ACK_BATCH_MAX, VfsCloseAck};
        let len = request.payload_len as usize;
        let count = len / VfsCloseAck::BYTES;
        if request.pid != 0 || request.flags != 0 || request.path_len != 0
            || request.fd != 0 || request.dirfd != 0 || request.remote_id != 0
            || request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0 || request.arg3 != 0
            || !len.is_multiple_of(VfsCloseAck::BYTES) || !(2..=VFS_CLOSE_ACK_BATCH_MAX).contains(&count)
        {
            response.status = EINVAL;
            return;
        }
        let mut receipts = [VfsCloseAck::default(); VFS_CLOSE_ACK_BATCH_MAX];
        for (index, bytes) in request.payload[..len].chunks_exact(VfsCloseAck::BYTES).enumerate() {
            let Some(receipt) = VfsCloseAck::decode(bytes) else {
                response.status = EINVAL;
                return;
            };
            if receipts[..index].iter().any(|earlier| earlier.remote_id == receipt.remote_id) {
                response.status = EINVAL;
                return;
            }
            receipts[index] = receipt;
        }

        let mut proofs = Vec::new();
        if proofs.try_reserve_exact(count).is_err() {
            response.status = ENOMEM;
            return;
        }
        let mut indices = [0; VFS_CLOSE_ACK_BATCH_MAX];
        let mut settled = 0;
        for (index, &receipt) in receipts[..count].iter().enumerate() {
            if let Some(proof) = self.confirmed_close_proof(receipt) {
                indices[proofs.len()] = index;
                proofs.push(proof);
            } else {
                // Same as scalar ACK replay: no matching tombstone to compact.
                settled |= 1 << index;
            }
        }
        if !proofs.is_empty() {
            match call_rootd_compact_batch(&proofs) {
                Ok(mask) => {
                    for (bit, proof) in proofs.into_iter().enumerate() {
                        if mask & (1 << bit) != 0 {
                            self.forget_compacted_record(proof);
                            settled |= 1 << indices[bit];
                        }
                    }
                }
                Err(errno) => {
                    response.status = errno;
                    return;
                }
            }
        }
        response.value = settled;
    }

}
