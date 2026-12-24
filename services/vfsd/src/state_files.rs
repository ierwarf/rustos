// SPDX-License-Identifier: MIT

use super::state_storage::{
    self, check_metadata_permission, check_owner, check_parent, check_rename_permissions,
    credentials, map_range_error, path_metadata, shared_path_files_has_key,
};
use super::{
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
use super::storage_owner::{lock_vfs_storage, VfsStorage};
use super::util::{
    build_linux_stat, build_linux_statx, device_rdev_for_path, handle_kind_u16, is_at_fdcwd,
    normalize_absolute_path, path_inode, vfs_request_path, write_vfs_payload_bytes,
};
use vfsd::linux_types::validate_vfs_request;
use vfsd::{
    checked_seek_position, SeekPositionError, VFSD_CHECKPOINT_HANDLE_TAG,
    VFSD_OPEN_CHECKPOINT_VERSION, VFSD_OPEN_MUTATION_FCNTL, VFSD_OPEN_MUTATION_GETDENTS,
    VFSD_OPEN_MUTATION_LSEEK, VFSD_OPEN_MUTATION_STABLE,
};

/// The errno-style status of one volume flush (0 on success).
pub(super) fn volume_flush_status(volume: &dyn storage_core::fs::FsVolume) -> i32 {
    volume.flush().err().map_or(0, vfsd::map_fs_error)
}

/// Executes the unlocked half of an fsync strictly before replying:
/// 1. Drain Ring 0 dirty pages (if non-tmpfs) without holding `lock_vfs_storage`.
/// 2. Write shared-mapping dirty pages into the volume (without a duplicate flush).
/// 3. Execute `FsVolume::flush` (dirty writeback + device barrier).
///
/// Any failure is returned immediately and never acknowledged as success.
pub(super) fn finish_fsync_target(
    target: &storage_owner::FsyncTarget,
    drain_dirty: bool,
    staging: &mut Vec<u8>,
) -> i32 {
    if drain_dirty {
        if let Err(errno) = super::state_storage::drain_dirty_all_unlocked(staging) {
            return errno;
        }
    }
    if let Err(errno) = super::state_storage::flush_shared_entry_data_for_key(
        &target.key,
        target.mount_generation,
        &*target.volume,
    ) {
        return errno;
    }
    volume_flush_status(&*target.volume)
}

/// What an admitted fsync still owes the device.
pub(super) enum FsyncPlan {
    /// Nothing: the object is memory-backed and every completed write is as
    /// durable as it gets.
    Done,
    /// The volume's flush is memory-only (tmpfs): cheaper to run than to hand
    /// off.
    Inline(storage_owner::FsyncTarget),
    /// Dirty drain, shared flush, and the device barrier of this volume, at
    /// unbounded latency. Needs no storage gate held across I/O or syscalls,
    /// so it runs on the fsync lane off the receive owner.
    Barrier(storage_owner::FsyncTarget),
}

impl VfsState {
    fn emit_inotify_with_ctx(
        &mut self,
        path: &str,
        ctx: (u64, u64, u64, u64, bool),
        event_mask: u32,
        is_dir: bool,
        cookie: u32,
        new_path_on_move_self: Option<&str>,
    ) {
        if self.inotify.total_watch_count() == 0 && !self.win32_dir_watches.has_any() {
            return;
        }
        let (mount_id, mount_generation, node, parent_node, _) = ctx;
        let (parent_path, child_name) = if path == "/" {
            (None, None)
        } else if let Some(pos) = path.rfind('/') {
            let parent = if pos == 0 { "/" } else { &path[..pos] };
            let name = &path[pos + 1..];
            (Some(parent), (!name.is_empty()).then_some(name.as_bytes()))
        } else {
            (None, None)
        };
        let mut woken = self.inotify.emit_path_event(
            mount_id,
            mount_generation,
            node,
            path,
            parent_node,
            parent_path,
            child_name,
            event_mask,
            is_dir,
            cookie,
            new_path_on_move_self,
        );
        let win32_woken = self
            .win32_dir_watches
            .emit_path_event(path, event_mask, is_dir);
        for id in win32_woken {
            if !woken.contains(&id) {
                woken.push(id);
            }
        }
        if !woken.is_empty() {
            self.advance_readiness_generation(&woken);
        }
    }

    fn emit_inotify(&mut self, path: &str, event_mask: u32, is_dir: bool) {
        if self.inotify.total_watch_count() == 0 && !self.win32_dir_watches.has_any() {
            return;
        }
        let ctx = lock_vfs_storage().inotify_path_context_locked(path);
        self.emit_inotify_with_ctx(path, ctx, event_mask, is_dir, 0, None);
    }

    pub(super) fn vfs_win32_dir_notify_poll(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id).cloned() else {
            response.status = EBADF;
            return;
        };
        if handle.kind != RemoteKind::Directory {
            response.status = ENOTDIR;
            return;
        }
        let filter = request.arg0 as u32;
        if filter == 0 {
            response.status = EINVAL;
            return;
        }
        if let Err(errno) = clean_cache::sync_inotify(true) {
            response.status = errno;
            return;
        }
        let watch_tree = request.arg1 != 0;
        let drain = request.arg2 != 0;
        let max_bytes = (request.arg3 as usize).min(VFS_IPC_PAYLOAD_CAPACITY);
        if let Err(errno) =
            self.win32_dir_watches
                .arm_or_update(request.remote_id, &handle.path, filter, watch_tree)
        {
            if self.inotify.total_watch_count() == 0 && !self.win32_dir_watches.has_any() {
                let _ = clean_cache::sync_inotify(false);
            }
            response.status = errno;
            return;
        }
        response.aux = self.readiness_generation;
        if drain {
            if let Some((bytes, overflowed)) =
                self.win32_dir_watches.drain_serialized(request.remote_id, max_bytes)
            {
                if !bytes.is_empty() {
                    write_vfs_payload_bytes(response, &bytes);
                }
                // After the payload write: it sets `value` to the payload
                // length, which the caller would read as "overflowed".
                response.value = u64::from(overflowed);
                response.status = 0;
                return;
            }
        }
        response.value = 0;
        response.status = -EAGAIN;
    }

    pub(super) fn vfs_inotify_init(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let id = request.arg3;
        if id == 0 || request.arg0 & !(linux_abi::IN_NONBLOCK | linux_abi::IN_CLOEXEC) != 0 {
            response.status = EINVAL;
            return;
        }
        if let Some(existing) = self.handles.get(&id).cloned() {
            if existing.kind != RemoteKind::Inotify {
                response.status = EINVAL;
                return;
            }
            if let Err(errno) = self.bill_open_description(id, request.pid) {
                response.status = errno;
                return;
            }
            response.remote_id = id;
            response.handle_kind = handle_kind_u16(existing.kind);
            write_vfs_payload_bytes(response, existing.path.as_bytes());
            response.value = 0;
            return;
        }
        if self.inotify.instance_count() >= vfsd::inotify::MAX_USER_INSTANCES {
            response.status = EMFILE;
            return;
        }
        let open_flags = linux_abi::O_RDONLY | (request.arg0 & linux_abi::O_NONBLOCK);
        match self.publish_open_handle(
            request,
            id,
            "/anon_inode/inotify",
            open_flags,
            Metadata::plain(RemoteKind::Inotify, 0, id),
            (0, 0),
            false,
            false,
        ) {
            Ok(id) => {
                if let Err(errno) = self.inotify.create_instance(id) {
                    self.handles.remove(&id);
                    response.status = errno;
                    return;
                }
                let handle = &self.handles[&id];
                response.remote_id = id;
                response.handle_kind = handle_kind_u16(handle.kind);
                write_vfs_payload_bytes(response, handle.path.as_bytes());
                response.value = 0;
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(super) fn vfs_inotify_add_watch(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        if handle.kind != RemoteKind::Inotify {
            response.status = EINVAL;
            return;
        }
        let Some(raw) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let mask = request.arg0 as u32;
        let follow_last = (mask & linux_abi::IN_DONT_FOLLOW) == 0;
        let resolved = match self.resolve_path_follow(request, request.dirfd, raw, follow_last) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        // inotify_add_watch(2): read access to the target is required.
        {
            let mut storage = lock_vfs_storage();
            if let Ok(meta) = storage.metadata(resolved.as_str()) {
                if let Err(errno) = check_metadata_permission(meta, request, 4, false) {
                    response.status = errno;
                    return;
                }
            }
        }
        let target = match lock_vfs_storage()
            .inotify_target_for_path(resolved.as_str(), (mask & linux_abi::IN_ONLYDIR) != 0)
        {
            Ok(target) => target,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        // Stop admitting kernel cache bypass operations before publishing the
        // first watch. A refused broker transition must not leave a watch
        // whose events can be bypassed while reporting successful admission.
        if let Err(errno) = clean_cache::sync_inotify(true) {
            response.status = errno;
            return;
        }
        match self.inotify.add_watch(request.remote_id, target, mask) {
            Ok(wd) => response.value = wd as u64,
            Err(errno) => {
                if self.inotify.total_watch_count() == 0 && !self.win32_dir_watches.has_any() {
                    let _ = clean_cache::sync_inotify(false);
                }
                response.status = errno;
            }
        }
    }

    pub(super) fn vfs_inotify_rm_watch(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        if handle.kind != RemoteKind::Inotify {
            response.status = EINVAL;
            return;
        }
        let wd = request.arg0 as u32 as i32;
        match self.inotify.rm_watch(request.remote_id, wd) {
            Ok(changed) => {
                // A failed deactivation leaves cache bypass disabled.
                let _ = clean_cache::sync_inotify(
                    self.inotify.total_watch_count() != 0 || self.win32_dir_watches.has_any(),
                );
                if changed {
                    self.advance_readiness_generation(&[request.remote_id]);
                }
                response.value = 0;
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(super) fn vfs_openat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn finish_open(
        &mut self,
        request: &VfsIpcRequest,
        path: &str,
        response: &mut VfsIpcResponse,
        want_create_verdict: bool,
        result: super::state_storage::OpenResult,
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

    pub(super) fn vfs_close(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn retire_closed_handle(&mut self, remote_id: u64) {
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
                    super::state_storage::finish_pending_orphan_reclaim_unlocked(pending);
                }
            }
        }
    }

    pub(super) fn vfs_read(
        &mut self,
        request: &VfsIpcRequest,
        response: &mut VfsIpcResponse,
        offset: Option<u64>,
    ) {
        if let Some(handle) = self.handles.get(&request.remote_id) {
            if handle.kind == RemoteKind::Inotify {
                if offset.is_some() {
                    response.status = ESPIPE;
                    return;
                }
                let len = request.arg1.min(VFS_IPC_PAYLOAD_CAPACITY as u64) as usize;
                response.aux = self.readiness_generation;
                match self
                    .inotify
                    .read_events(request.remote_id, &mut response.payload[..len])
                {
                    Ok(read) => {
                        response.payload_len = read as u32;
                        response.value = read as u64;
                    }
                    Err(errno) => response.status = errno,
                }
                return;
            }
        }
        let len = request.arg1.min(VFS_IPC_PAYLOAD_CAPACITY as u64) as usize;
        match self.read_remote_into(request, offset, len, &mut response.payload) {
            Ok(read) => {
                response.payload_len = read as u32;
                response.value = read as u64;
                if read > 0 && self.inotify.total_watch_count() != 0 {
                    if let Some(path) = self
                        .handles
                        .get(&request.remote_id)
                        .filter(|handle| handle.kind == RemoteKind::File)
                        .map(|handle| handle.path.clone())
                    {
                        self.emit_inotify(path.as_str(), linux_abi::IN_ACCESS, false);
                    }
                }
            }
            Err(errno) => {
                // A revoked proof or I/O error can be detected after a
                // backend wrote private staging. Never send those bytes in
                // the padded legacy reply, even to a raw IPC caller.
                response.payload[..len].fill(0);
                response.status = errno;
            }
        }
    }

    /// Admits a stateless `VFS_IPC_OP_PREAD64` for off-thread execution on
    /// `read_lane`. Returns `None` for refusals, inotify-watched files, `/proc`,
    /// `/sys`, tmpfs, dirty keys, and in-memory cache hits so the receive owner
    /// answers those immediately inline.
    pub(super) fn plan_pread64_offload(
        &self,
        request: &VfsIpcRequest,
    ) -> Option<(usize, super::state_storage::PreadPlan)> {
        if self.request_refusal(request).is_some() || self.inotify.total_watch_count() != 0 {
            return None;
        }
        let handle = self.handles.get(&request.remote_id)?;
        if handle.kind != RemoteKind::File
            || handle.node != 0
            || handle.path.starts_with("/proc/")
        {
            return None;
        }
        let start = vfsd::cursor_sync::admit_regular_file_read_offset(Some(request.arg0)).ok()?;
        let len = request.arg1.min(VFS_IPC_PAYLOAD_CAPACITY as u64) as usize;
        if len == 0 {
            return None;
        }
        let sequential = request.arg2 == rustos_user_abi::syscall::VFS_PREAD_HINT_SEQUENTIAL;
        let plan = super::state_storage::plan_pread_offload_target(
            handle.mount_id,
            handle.path.as_str(),
            handle.len,
            request.pid,
            request.remote_id,
            sequential,
            start,
            len,
        )
        .ok()??;
        Some((len, plan))
    }

    /// Validates and plans a `VFS_IPC_OP_BULK_READ` on the receive owner under
    /// one short `VFS_STORAGE` hold so the transient worker can execute the
    /// multi-hundred-KiB transfer without head-of-line blocking `serve()`.
    pub(super) fn plan_bulk_read(
        &mut self,
        reply_cap: u64,
        request: &VfsIpcRequest,
    ) -> Result<bulk_read_worker::BulkReadPlan, i32> {
        let id = request.remote_id;
        let handle = self.handles.get(&id).ok_or(EBADF)?;
        if handle.kind != RemoteKind::File {
            return Err(if handle.kind == RemoteKind::Directory {
                EISDIR
            } else {
                EOPNOTSUPP
            });
        }
        if has_proc_snapshot(id) {
            return Err(EOPNOTSUPP);
        }
        let subthreshold = request.arg1 < rustos_user_abi::syscall::VFS_BULK_READ_MIN_BYTES as u64;
        if subthreshold && self.inotify.total_watch_count() != 0 {
            // Newly eligible requests must retain the inline IN_ACCESS path.
            return Err(EOPNOTSUPP);
        }
        let path = handle.path.clone();
        let mount_id = handle.mount_id;
        let node = handle.node;
        let handle_len = handle.len;
        let offset = request.arg0;

        let mut storage = lock_vfs_storage();
        storage.invalidate_caches_if_remounted();
        let file_len = if node != 0 {
            storage.node_len(mount_id, node).ok_or(ESTALE)?
        } else {
            storage.live_len_for_path(path.as_str(), handle_len)
        };
        let count = vfsd::validate_bulk_read_request_bounds(
            offset,
            request.arg1,
            file_len,
            VFS_BULK_READ_MAX_BYTES,
        )?;
        if count == 0 {
            return Ok(bulk_read_worker::BulkReadPlan::Eof { file_len });
        }

        let source = if node != 0 {
            bulk_read_worker::BulkReadSource::TmpfsNode { mount_id, node }
        } else if vfsd::proc_fs::lookup(path.as_str(), request.pid)
            .is_some_and(|res| res.is_ok_and(vfsd::proc_fs::is_virtual_file))
            || vfsd::proc_fs::sys_virtual_file(path.as_str()).is_some()
        {
            return Err(EOPNOTSUPP);
        } else if early_system::file_len(path.as_str())?.is_some() {
            bulk_read_worker::BulkReadSource::EarlySystem { path }
        } else {
            let (resolved_mount_id, rel_path, key, _parent_key, caps, _is_immutable, _volume, read_map_source) =
                storage.resolve_mount(path.as_str())?;
            let mount_generation = storage.mount_generation;
            let in_shared_path = shared_path_files_has_key(&key, mount_generation);
            let in_bytes_cache = storage.file_bytes_cache.contains_key(&key);
            let mapped = if !caps.posix_nodes()
                && !in_shared_path
                && !in_bytes_cache
                && storage.dvm_storage_epoch != 0
            {
                if let Some(rms) = read_map_source {
                    let cached = storage.ensure_read_map(&rel_path, &key, &*rms, file_len)
                        .ok()
                        .and_then(|()| storage.read_maps.get(&key))
                        .filter(|map| map.len() == file_len)
                        .cloned();
                    if let Some(read_map) = cached {
                        Some(bulk_read_worker::BulkReadSource::Mapped {
                            mount_id: resolved_mount_id,
                            read_map,
                            rms,
                            remote_id: id,
                            mount_generation,
                            storage_epoch: storage.dvm_storage_epoch,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            mapped.unwrap_or(bulk_read_worker::BulkReadSource::PathChunked {
                path,
                pid: request.pid,
                file_len,
                mount_generation,
            })
        };

        if subthreshold && !matches!(&source, bulk_read_worker::BulkReadSource::Mapped { .. }) {
            return Err(EOPNOTSUPP);
        }
        Ok(bulk_read_worker::BulkReadPlan::Job(
            bulk_read_worker::BulkReadJob {
                reply_cap,
                offset,
                count,
                file_len,
                source,
            },
        ))
    }

    fn kernel_file_cursor_eligible(handle: &RemoteHandle) -> bool {
        handle.kind == RemoteKind::File && handle.status_flags & linux_abi::O_PATH == 0
            && (handle.node == 0 || lock_vfs_storage().mounts.by_id(handle.mount_id)
                .is_some_and(|mount| mount.storage_epoch == 0 && mount.volume.capabilities().posix_nodes()))
        // Driver-volume replacement retains these memory mounts; the open
        // description pins its inode (even after unlink) until the last close.
    }

    pub(super) fn vfs_lseek(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let mut profile = control_profile::Span::new(control_profile::Kind::Seek, request.pid);
        let Some(handle) = self.handles.get(&request.remote_id).cloned() else {
            response.status = EBADF;
            return;
        };
        if handle.kind == RemoteKind::Inotify {
            response.status = ESPIPE;
            return;
        }
        let query_end = request.flags & rustos_user_abi::syscall::VFS_LSEEK_FLAG_QUERY_END != 0;
        let query_dir = request.flags & rustos_user_abi::syscall::VFS_LSEEK_FLAG_QUERY_DIR != 0;
        let query = query_end || query_dir;
        if query_end && !Self::kernel_file_cursor_eligible(&handle)
            || query_end && request.arg1 != linux_abi::SEEK_END
            || query_dir && (handle.kind != RemoteKind::Directory || handle.status_flags & linux_abi::O_PATH != 0)
            || query && request.flags & rustos_user_abi::syscall::VFS_LSEEK_FLAG_SYNC_CURSOR == 0
        {
            response.status = EINVAL;
            return;
        }
        let base_cursor = match vfsd::cursor_sync::resolve_lseek_base_cursor(
            request.flags,
            request.arg2,
            handle.cursor,
        ) {
            Ok(cursor) => cursor,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        if !query && self.checkpoint_operation_replayed(request, checkpoint_handle_key(request.remote_id)) {
            if handle.last_mutation != VFSD_OPEN_MUTATION_LSEEK
                || handle.last_start != request.arg0
                || handle.last_result != request.arg1
            {
                response.status = EIO;
                return;
            }
            response.value = handle.cursor;
            return;
        }
        if cursor_mutation_prepared(&handle) {
            response.status = EBUSY;
            return;
        }
        let file_len = if handle.kind != RemoteKind::File {
            handle.len
        } else if handle.node != 0 {
            match lock_vfs_storage().node_len(handle.mount_id, handle.node) {
                Some(len) => len,
                None => {
                    response.status = ESTALE;
                    return;
                }
            }
        } else {
            lock_vfs_storage().live_len_for_path(handle.path.as_str(), handle.len)
        };
        let next = match checked_seek_position(
            base_cursor,
            file_len,
            request.arg0 as i64,
            request.arg1,
        ) {
            Ok(next) => next,
            Err(SeekPositionError::InvalidWhence | SeekPositionError::Negative) => {
                response.status = EINVAL;
                return;
            }
            Err(SeekPositionError::Overflow) => {
                response.status = EOVERFLOW;
                return;
            }
            Err(SeekPositionError::NoSuchPosition) => {
                response.status = ENXIO;
                return;
            }
        };
        profile.mark();
        if query {
            // Length remains vfsd-owned; no service position is committed
            // for this query. Compat applies the result to its live cursor.
            response.value = next;
            return;
        }
        let mut candidate = handle;
        candidate.cursor = next;
        candidate.last_mutation = VFSD_OPEN_MUTATION_LSEEK;
        candidate.last_start = request.arg0;
        candidate.last_result = request.arg1;
        if let Err(errno) = self.checkpoint_handle_state(
            request,
            request.remote_id,
            &candidate,
            VFSD_OPEN_MUTATION_LSEEK,
            request.arg0,
            request.arg1,
        ) {
            response.status = errno;
            return;
        }
        response.value = candidate.cursor;
        self.handles.insert(request.remote_id, candidate);
    }

    /// Serves one bounded chunk of a file to the pager service for the shared
    /// library cache, together with the vfsd identity of that file. Only the
    /// current pager service owner may ask, so a path alone never grants read
    /// access to anyone else; vfsd, not the pager, decides which files are on
    /// the immutable volume (`aux == 1`).
    pub(super) fn vfs_library_read(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        if rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_PAGERD, request.pid) < 0 {
            response.status = EACCES;
            return;
        }
        let span = match LibraryReadSpan::parse(request) {
            Ok(span) => span,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let path = span.path.as_str();
        if request.arg3 != 0 {
            response.status = EINVAL;
            return;
        }
        // Only the exact queued receive shape may enter the cold lane.
        if request.arg2 != 0 || request.payload_len != 0 {
            response.status = EINVAL;
            return;
        }
        let mut storage = lock_vfs_storage();
        let metadata = match storage.metadata(path) {
            Ok(metadata) if metadata.kind == RemoteKind::File => metadata,
            Ok(_) => {
                response.status = EISDIR;
                return;
            }
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        // Identity first: refusal for a non-volume file is data, not an error,
        // because the pager also reads its own (bootstrap-image) manifest here.
        let (identity, attested) = match storage.file_identity(path, metadata.len) {
            Ok(identity) if identity.allows_demand_map() => {
                (identity, 1)
            }
            Ok(_) | Err(EOPNOTSUPP | ENOENT | EIO | EINVAL) => (VfsFileIdentityWire::default(), 0),
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let count = span.bounded_count(metadata.len);
        let read = if count == 0 {
            0
        } else {
            let file_len = metadata.len;
            match storage.read_file_slice_into_with_drain(
                path,
                file_len,
                span.offset,
                library_read_output(response, count),
                false,
            ) {
                Ok(Some(read)) => read,
                Ok(None) => {
                    drop(storage);
                    let _drain = storage_owner::lock_drain_gate();
                    storage = lock_vfs_storage();
                    match storage.read_file_slice_into_with_drain(
                        path,
                        file_len,
                        span.offset,
                        library_read_output(response, count),
                        true,
                    ) {
                        Ok(Some(read)) => read,
                        Ok(None) => unreachable!("drain_held=true must finish library read"),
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
        };
        finish_library_read(response, identity, metadata.len, attested, read);
    }

    /// Reports which immutable-volume file this open description names. Pure
    /// metadata: no cursor, checkpoint or charge state changes, so a lost or
    /// repeated request is harmless.
    pub(super) fn vfs_file_identity(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        if handle.kind != RemoteKind::File {
            response.status = EINVAL;
            return;
        }
        let (path, len) = (handle.path.clone(), handle.len);
        if handle.node != 0 {
            let (mount_id, node) = (handle.mount_id, handle.node);
            let storage = lock_vfs_storage();
            let Some(len) = storage.node_len(mount_id, node) else {
                response.status = ESTALE;
                return;
            };
            let bytes = VfsFileIdentityWire {
                volume: mount_id,
                object: node,
                generation: storage.mount_generation,
                storage_epoch: 0,
                mount_generation: storage.mount_generation,
                len,
                flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            }
            .to_bytes();
            response.payload[..bytes.len()].copy_from_slice(&bytes);
            response.payload_len = bytes.len() as u32;
            return;
        }
        match lock_vfs_storage().file_identity(path.as_str(), len) {
            Ok(identity) => {
                let bytes = identity.to_bytes();
                response.payload[..bytes.len()].copy_from_slice(&bytes);
                response.payload_len = bytes.len() as u32;
            }
            Err(errno) => response.status = errno,
        }
    }

    /// `VFS_IPC_OP_SHARED_BACKING`: names the memfd that now holds a pinned
    /// TmpFs or FAT file's bytes so the mapping broker can map it `MAP_SHARED`.
    /// The description, not a path, selects the file, so unlink/rename races
    /// cannot redirect the mapping. A description that cannot write is refused
    /// a writable backing here as well as in the kernel. When
    /// `VFS_SHARED_BACKING_FLAG_SYNC` is set (`remote_id == 0`), flushes the
    /// shared-backed FAT file identified by `arg1` (memfd object id) to disk.
    pub(super) fn vfs_shared_backing(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        use rustos_user_abi::syscall::{
            VFS_SHARED_BACKING_FLAG_SYNC, VFS_SHARED_BACKING_FLAG_WRITE,
        };
        if request.arg0 == VFS_SHARED_BACKING_FLAG_SYNC && request.remote_id == 0 {
            if let Err(errno) = super::state_storage::sync_shared_backing_by_object_unlocked(request.arg1) {
                response.status = errno;
            }
            return;
        }
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        let (kind, writable, mount_id, node, path) = (
            handle.kind,
            handle.writable,
            handle.mount_id,
            handle.node,
            handle.path.clone(),
        );
        let mut storage = lock_vfs_storage();
        let supports_shared = node != 0 || storage.supports_shared_backing_path(path.as_str());
        if let Err(errno) = vfsd::shared_backing_admission(
            kind == RemoteKind::File,
            request.arg0,
            writable,
            supports_shared,
        ) {
            response.status = errno;
            return;
        }
        drop(storage);
        let result = if node != 0 {
            lock_vfs_storage().shared_backing_node(mount_id, node)
        } else {
            let want_write = request.arg0 & VFS_SHARED_BACKING_FLAG_WRITE != 0;
            super::state_storage::shared_backing_path_unlocked(path.as_str(), want_write)
        };
        match result {
            Ok(backing) => {
                response.value = backing.token;
                response.aux = backing.object;
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(super) fn vfs_fstat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        if handle.kind == RemoteKind::Inotify {
            let stat = vfsd::linux_types::LinuxStat {
                st_ino: request.remote_id,
                st_nlink: 1,
                st_mode: 0o100_600,
                st_blksize: DEFAULT_BLOCK_SIZE as i64,
                ..vfsd::linux_types::LinuxStat::default()
            };
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&stat as *const vfsd::linux_types::LinuxStat).cast::<u8>(),
                    LINUX_STAT_SIZE,
                )
            };
            response.payload_len = LINUX_STAT_SIZE as u32;
            response.payload[..LINUX_STAT_SIZE].copy_from_slice(bytes);
            return;
        }
        if handle.node != 0 {
            match lock_vfs_storage().node_metadata(handle.mount_id, handle.node) {
                Ok(metadata) => {
                    response.payload_len = LINUX_STAT_SIZE as u32;
                    response.payload[..LINUX_STAT_SIZE]
                        .copy_from_slice(&build_linux_stat(metadata));
                }
                Err(errno) => response.status = errno,
            }
            return;
        }
        if has_proc_snapshot(request.remote_id) {
            if let Some(Ok(node)) = vfsd::proc_fs::lookup(handle.path.as_str(), request.pid) {
                let stat = vfsd::proc_fs::node_stat(node, request.pid, 0);
                response.payload_len = LINUX_STAT_SIZE as u32;
                response.payload[..LINUX_STAT_SIZE].copy_from_slice(&stat);
                return;
            }
        }
        let (len, inode) = if handle.kind == RemoteKind::File {
            lock_vfs_storage().live_stat_for_path(handle.path.as_str(), handle.len)
        } else {
            (handle.len, path_inode(handle.path.as_bytes()))
        };
        let mut metadata = Metadata::plain(handle.kind, len, inode);
        metadata.image_mtime = handle.image_mtime;
        if handle.kind == RemoteKind::Device {
            metadata.rdev = device_rdev_for_path(handle.path.as_str());
        }
        let stat = build_linux_stat(metadata);
        response.payload_len = LINUX_STAT_SIZE as u32;
        response.payload[..LINUX_STAT_SIZE].copy_from_slice(&stat);
    }

    pub(super) fn vfs_getdents64(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let mut profile = control_profile::Span::new(control_profile::Kind::Getdents, request.pid);
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        let requested = request.arg1.min(response.payload.len() as u64) as usize;
        let positioned = request.flags & rustos_user_abi::syscall::VFS_GETDENTS_FLAG_POSITIONED != 0;
        if positioned && (handle.kind != RemoteKind::Directory
            || handle.status_flags & linux_abi::O_PATH != 0 || request.arg0 > i64::MAX as u64)
        {
            response.status = EINVAL;
            return;
        }
        let replayed = !positioned
            && self.checkpoint_operation_replayed(request, checkpoint_handle_key(request.remote_id));
        if cursor_mutation_prepared(handle) && !replayed {
            response.status = EBUSY;
            return;
        }
        let start = if replayed {
            if handle.checkpoint_version != VFSD_OPEN_CHECKPOINT_VERSION
                || handle.last_mutation != VFSD_OPEN_MUTATION_GETDENTS
                || vfsd::directory::checkpoint_request_size(handle.last_result) != requested
            {
                response.status = EIO;
                return;
            }
            handle.last_start
        } else if positioned {
            request.arg0
        } else {
            handle.cursor
        };
        let (written, end, eof) = match Self::render_getdents_payload(
            handle,
            request.pid,
            start,
            requested,
            &mut response.payload,
        ) {
            Ok(result) => result,
            Err(errno) => {
                // The exact prepared reply is no longer reproducible. The
                // compat caller cancels this operation and restores `start`.
                response.status = if replayed { EIO } else { errno };
                return;
            }
        };
        profile.mark();
        if positioned {
            response.aux = end;
            response.payload_len = written as u32;
            response.value = written as u64;
            if eof {
                response.reply_flags |= rustos_user_abi::syscall::VFS_REPLY_FLAG_DIR_EOF;
            }
            return;
        }
        let bytes = &response.payload[..written];
        if replayed {
            if !vfsd::directory::replay_matches(handle.last_result, handle.cursor, requested, end, bytes) {
                response.status = EIO;
                return;
            }
        } else {
            let Some(result) = vfsd::directory::checkpoint_reply(requested, bytes) else {
                response.status = EOVERFLOW;
                return;
            };
            // Only a fresh checkpoint changes the service-owned handle.
            let mut candidate = handle.clone();
            candidate.cursor = end;
            candidate.checkpoint_version = VFSD_OPEN_CHECKPOINT_VERSION;
            candidate.last_mutation = VFSD_OPEN_MUTATION_GETDENTS;
            candidate.last_start = start;
            candidate.last_result = result;
            if let Err(errno) = self.checkpoint_handle_state(
                request,
                request.remote_id,
                &candidate,
                VFSD_OPEN_MUTATION_GETDENTS,
                start,
                candidate.last_result,
            ) {
                response.status = errno;
                return;
            }
            self.handles.insert(request.remote_id, candidate);
        }
        response.payload_len = written as u32;
        response.value = written as u64;
    }

    pub(super) fn vfs_fcntl(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    fn vfs_reopen_description(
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

    pub(super) fn vfs_cursor_settle(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn vfs_checkpoint_ack(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    fn confirmed_close_proof(&self, receipt: rustos_user_abi::syscall::VfsCloseAck)
        -> Option<ServiceCheckpointRecordWire>
    {
        self.checkpoint_records.get(&checkpoint_handle_key(receipt.remote_id)).copied().filter(|record| {
            record.flags & SERVICE_CHECKPOINT_FLAG_TOMBSTONE != 0
                && (record.operation_hi, record.operation_lo) == (receipt.operation_hi, receipt.operation_lo)
                && record.parent_hi == 0 && record.parent_lo == 0
                && record.key_hi == receipt.remote_id && record.key_lo == VFSD_CHECKPOINT_HANDLE_TAG
        })
    }

    pub(super) fn vfs_checkpoint_ack_batch(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn vfs_path_stat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(raw) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        if request.arg2 > 1 {
            response.status = EINVAL;
            return;
        }
        // Compat normalizes its path before sending; arg2 preserves the
        // directory requirement. Raw service clients can still send the tail.
        let require_dir = request.arg2 == 1 || linux_abi::stat_path_requires_directory(raw);
        let follow = require_dir || request.flags & linux_abi::AT_SYMLINK_NOFOLLOW as u32 == 0;
        let statx = request.op == VFS_IPC_OP_STATX;
        let cacheable = path_reply_cacheable(raw);
        let path = match self.resolve_path_follow(request, request.dirfd, raw, follow) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                mark_path_reply_cacheable(response, cacheable && !path_has_dynamic_metadata(raw));
                return;
            }
        };
        if self.proc_path_stat(request, &path, statx, follow, response) {
            let min_len = if statx { 30 } else { 28 };
            if require_dir && response.status == 0 && response.payload_len >= min_len {
                let mode = if statx {
                    u16::from_ne_bytes(response.payload[28..30].try_into().unwrap()) as u32
                } else {
                    u32::from_ne_bytes(response.payload[24..28].try_into().unwrap())
                };
                if mode & 0o170000 != 0o040000 {
                    response.status = ENOTDIR;
                    response.payload_len = 0;
                }
            }
            return;
        }
        self.finish_path_stat(response, statx, require_dir, cacheable && !path_has_dynamic_metadata(&path), path_metadata(&path));
    }

    pub(super) fn finish_path_stat(
        &self,
        response: &mut VfsIpcResponse,
        statx: bool,
        require_dir: bool,
        cacheable: bool,
        result: Result<Metadata, i32>,
    ) {
        mark_path_reply_cacheable(response, cacheable);
        match result {
            Ok(metadata) if require_dir && metadata.kind != RemoteKind::Directory => response.status = ENOTDIR,
            Ok(metadata) => {
                if statx {
                    response.payload_len = LINUX_STATX_SIZE as u32;
                    response.payload[..LINUX_STATX_SIZE].copy_from_slice(&build_linux_statx(metadata));
                } else {
                    response.payload_len = LINUX_STAT_SIZE as u32;
                    response.payload[..LINUX_STAT_SIZE].copy_from_slice(&build_linux_stat(metadata));
                }
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(super) fn vfs_lookup_unix_socket(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        const ECONNREFUSED: i32 = 111;
        let result = (|| {
            if request.flags != 0 || request.remote_id != 0 || !is_at_fdcwd(request.dirfd)
                || request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0 || request.payload_len != 0
            {
                return Err(EINVAL);
            }
            let raw = vfs_request_path(request).ok_or(EINVAL)?;
            let path = self.resolve_path_follow(request, request.dirfd, raw, true)?;
            // Check kind, permission and identity from the same metadata.
            // Do not authorize one pathname observation and return another.
            let metadata = path_metadata(&path)?;
            if metadata.kind != RemoteKind::Socket {
                return Err(ECONNREFUSED);
            }
            let inode = metadata.fs.ok_or(EIO)?;
            check_metadata_permission(metadata, request, 2, false)?;
            Ok((metadata.dev, inode.node_id))
        })();
        match result {
            Ok((mount, node)) => { response.value = mount; response.aux = node; }
            Err(errno) => response.status = errno,
        }
    }

    fn resolve_proc_exe_target(
        &self,
        request: &VfsIpcRequest,
        node: vfsd::proc_fs::ProcNode,
    ) -> Result<String, i32> {
        let exec = vfsd::proc_fs::attached_exec_path(&request.payload, request.payload_len as usize);
        match vfsd::proc_fs::link_target(node, request.pid, exec)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|target| normalize_absolute_path("/", target.as_str()))
        {
            Some(Ok(target)) => Ok(target),
            Some(Err(errno)) => Err(errno),
            None => Err(ENOENT),
        }
    }

    pub(super) fn vfs_access(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(path) = vfs_request_path(request) else { response.status = EINVAL; return; };
        const AT_EMPTY_PATH: u32 = 0x1000;
        if request.arg0 & !7 != 0 || request.flags & !(0x200 | 0x100 | AT_EMPTY_PATH) != 0 { response.status = EINVAL; return; }
        let real = request.flags & 0x200 == 0;
        let mut traversal_request = *request;
        if real { traversal_request.euid = request.uid; traversal_request.egid = request.gid; }
        let path = if path.is_empty() {
            if request.flags & AT_EMPTY_PATH == 0 {
                response.status = ENOENT;
                return;
            }
            if request.remote_id != 0 {
                match self.handles.get(&request.remote_id) {
                    Some(handle) => handle.path.clone(),
                    None => { response.status = EBADF; return; }
                }
            } else if request.dirfd == linux_abi::AT_FDCWD as u64 {
                match self.cwd_for_pid(request.pid) {
                    Ok(cwd) => cwd.to_string(),
                    Err(errno) => {
                        response.status = errno;
                        return;
                    }
                }
            } else {
                response.status = EBADF;
                return;
            }
        } else {
            match self.resolve_path_follow(&traversal_request, request.dirfd, path, request.flags & 0x100 == 0) {
                Ok(path) => path, Err(errno) => { response.status = errno; return; }
            }
        };
        match vfsd::proc_fs::lookup(&path, request.pid) {
            Some(Ok(vfsd::proc_fs::ProcNode::ExeLink)) => {
                response.status = self.resolve_proc_exe_target(request, vfsd::proc_fs::ProcNode::ExeLink)
                    .and_then(|target| path_metadata(&target))
                    .and_then(|m| check_metadata_permission(m, request, request.arg0 as u32, real))
                    .err().unwrap_or(0);
            }
            Some(Ok(node)) => { if let Some(aux) = vfsd::proc_fs::kernel_only_delegate(node) { response.aux = aux; } },
            Some(Err(errno)) => response.status = errno,
            None => {
                self.finish_path_access(request, response, &path, path_metadata(&path));
            }
        }
    }

    pub(super) fn finish_path_access(
        &self,
        request: &VfsIpcRequest,
        response: &mut VfsIpcResponse,
        path: &str,
        result: Result<Metadata, i32>,
    ) {
        let real = request.flags & 0x200 == 0;
        response.status = result.and_then(|m| check_metadata_permission(m, request, request.arg0 as u32, real))
            .err().unwrap_or(0);
        let raw = vfs_request_path(request).unwrap_or("");
        mark_path_reply_cacheable(response, path_reply_cacheable(raw) && !path_has_dynamic_metadata(path));
    }

    /// Serves `/proc` nodes for `newfstatat`/`statx`. Returns true when the
    /// path belongs to procfs and `response` is filled (success or errno).
    fn proc_path_stat(
        &mut self,
        request: &VfsIpcRequest,
        path: &str,
        statx: bool,
        follow: bool,
        response: &mut VfsIpcResponse,
    ) -> bool {
        use vfsd::proc_fs::{self, ProcNode};
        let node = match proc_fs::lookup(path, request.pid) {
            None => return false,
            Some(Err(errno)) => {
                response.status = errno;
                return true;
            }
            Some(Ok(node)) => node,
        };
        if let Some(aux) = proc_fs::kernel_only_delegate(node) {
            response.aux = aux;
            return true;
        }
        let exec = proc_fs::attached_exec_path(&request.payload, request.payload_len as usize);
        if let (true, ProcNode::NsLink(index)) = (follow, node) {
            if statx {
                response.payload_len = LINUX_STATX_SIZE as u32;
                response.payload[..LINUX_STATX_SIZE]
                    .copy_from_slice(&proc_fs::ns_target_statx(index));
            } else {
                response.payload_len = LINUX_STAT_SIZE as u32;
                response.payload[..LINUX_STAT_SIZE]
                    .copy_from_slice(&proc_fs::ns_target_stat(index));
            }
            return true;
        }
        if follow && node == ProcNode::ExeLink {
            // Stat the target as an ordinary path; its own metadata is real.
            let target = match self.resolve_proc_exe_target(request, node) {
                Ok(target) => target,
                Err(errno) => {
                    response.status = errno;
                    return true;
                }
            };
            match path_metadata(&target) {
                Ok(metadata) if statx => {
                    response.payload_len = LINUX_STATX_SIZE as u32;
                    response.payload[..LINUX_STATX_SIZE]
                        .copy_from_slice(&build_linux_statx(metadata));
                }
                Ok(metadata) => {
                    response.payload_len = LINUX_STAT_SIZE as u32;
                    response.payload[..LINUX_STAT_SIZE]
                        .copy_from_slice(&build_linux_stat(metadata));
                }
                Err(errno) => response.status = errno,
            }
            return true;
        }
        let (shown, size) = match node {
            // `/proc/self` followed is the caller's pid directory.
            ProcNode::SelfLink if follow => (ProcNode::PidDir, 0),
            ProcNode::PidDir => (ProcNode::PidDir, 0),
            ProcNode::NsDir => (ProcNode::NsDir, 0),
            // Static kernel-fact files report size 0 like procfs; the
            // kernel-only subtrees were delegated above.
            kernel @ ProcNode::Kernel(..) => (kernel, 0),
            file if proc_fs::is_virtual_file(file) => {
                let len = match super::state_storage::try_stateless_proc_virtual_file_len(file) {
                    Some(res) => res,
                    None => lock_vfs_storage()
                        .proc_virtual_file_bytes(file)
                        .map(|bytes| bytes.len() as u64),
                };
                match len {
                    Ok(size) => (file, size),
                    Err(errno) => {
                        response.status = errno;
                        return true;
                    }
                }
            }
            link => match proc_fs::link_target(link, request.pid, exec) {
                Ok(target) => (link, target.len() as u64),
                Err(errno) => {
                    response.status = errno;
                    return true;
                }
            },
        };
        if statx {
            response.payload_len = LINUX_STATX_SIZE as u32;
            response.payload[..LINUX_STATX_SIZE]
                .copy_from_slice(&proc_fs::node_statx(shown, request.pid, size));
        } else {
            response.payload_len = LINUX_STAT_SIZE as u32;
            response.payload[..LINUX_STAT_SIZE]
                .copy_from_slice(&proc_fs::node_stat(shown, request.pid, size));
        }
        true
    }

    /// `readlinkat` on `/proc` nodes; every other path is not a symlink.
    pub(super) fn vfs_readlinkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
        let node = match vfsd::proc_fs::lookup(path.as_str(), request.pid) {
            Some(Ok(node)) => node,
            Some(Err(errno)) => {
                response.status = errno;
                return;
            }
            // Not a procfs node: existing paths are not symlinks (EINVAL),
            // missing ones are ENOENT.
            None => {
                // Memory-filesystem symlinks are read through the volume;
                // anything else that exists is not a link (EINVAL).
                let cacheable = vfs_request_path(request)
                    .is_some_and(|raw| path_reply_cacheable(raw))
                    && !path_has_dynamic_metadata(&path);
                let mut storage = lock_vfs_storage();
                if storage.tmpfs_owns(path.as_str()) {
                    match storage.readlink_path(path.as_str()) {
                        Ok(target) => write_vfs_payload_bytes(response, target.as_bytes()),
                        Err(errno) => response.status = errno,
                    }
                    mark_path_reply_cacheable(response, cacheable);
                    return;
                }
                if path.starts_with("/sys/") {
                    drop(storage);
                    match vfsd::sys_render::lookup(path.as_str(), crate::render_identity().as_ref()) {
                        Some(vfsd::sys_render::SysNode::Symlink(target)) => {
                            write_vfs_payload_bytes(response, target.as_bytes());
                            return;
                        }
                        Some(_) => {
                            response.status = EINVAL;
                            return;
                        }
                        None => {}
                    }
                    storage = lock_vfs_storage();
                }
                match storage.readlink_path(path.as_str()) {
                    Ok(target) => write_vfs_payload_bytes(response, target.as_bytes()),
                    Err(errno) => response.status = errno,
                }
                mark_path_reply_cacheable(response, cacheable);
                return;
            }
        };
        if let Some(aux) = vfsd::proc_fs::kernel_only_delegate(node) {
            response.aux = aux;
            return;
        }
        let exec = vfsd::proc_fs::attached_exec_path(&request.payload, request.payload_len as usize);
        match vfsd::proc_fs::link_target(node, request.pid, exec) {
            Ok(target) => {
                // readlink(2) truncates silently to the caller's buffer; the
                // kernel front-end applies the user length bound.
                write_vfs_payload_bytes(response, &target);
            }
            Err(errno) => response.status = errno,
        }
    }

    pub(super) fn vfs_getcwd(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        match self.cwd_for_pid(request.pid) {
            Ok(cwd) => write_vfs_payload_bytes(response, cwd.as_bytes()),
            Err(errno) => response.status = errno,
        }
    }

    pub(super) fn vfs_chdir(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(path) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let path = match self.resolve_path_follow(request, request.dirfd, path, true) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let result = path_metadata(&path).and_then(|m| check_metadata_permission(m, request, 1, false));
        if let Err(errno) = result { response.status = errno; return; }
        response.status = self.chdir(request.pid, path.as_str());
    }

    pub(super) fn vfs_mkdir(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn linux_mount_vfs(&mut self, response: &mut VfsIpcResponse) {
        response.status = EOPNOTSUPP;
    }

    pub(super) fn linux_umount_vfs(&mut self, response: &mut VfsIpcResponse) {
        response.status = EOPNOTSUPP;
    }

    pub(super) fn vfs_unlinkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
                        super::state_storage::drain_dirty_all_with_gate_held(&mut staging)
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
                            .expect("drain_held=true must finish unlink")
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

    pub(super) fn vfs_write(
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

    pub(super) fn vfs_pwrite64(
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

    pub(super) fn vfs_ftruncate(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(super) fn fsync_admit(&mut self, request: &VfsIpcRequest) -> Result<FsyncPlan, i32> {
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
    pub(super) fn vfs_fsync(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn vfs_renameat2(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
                        super::state_storage::drain_dirty_all_with_gate_held(&mut staging)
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
                                .expect("drain_held=true must finish rename")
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

    fn retarget_renamed_handles(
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

    pub(super) fn vfs_statfs(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(super) fn vfs_symlinkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let payload = &request.payload[..(request.payload_len as usize).min(request.payload.len())];
        let Some((target_bytes, link_bytes)) = decode_two_path_payload(payload) else {
            response.status = EINVAL;
            return;
        };
        let (Ok(target), Ok(link_raw)) = (str::from_utf8(target_bytes), str::from_utf8(link_bytes)) else {
            response.status = EINVAL;
            return;
        };
        let link_path = match self.resolve_path_follow(request, request.dirfd, link_raw, false) {
            Ok(p) => p,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let attrs = FsCreateAttrs::new(0o777, request.euid, request.egid);
        let mut storage = lock_vfs_storage();
        response.status = match check_parent(&mut storage, &link_path, request, false) { Ok(()) => storage.symlink_path(target, &link_path, attrs), Err(e) => e };
        drop(storage);
        if response.status == 0 {
            self.emit_inotify(&link_path, linux_abi::IN_CREATE, false);
        }
    }

    pub(super) fn vfs_set_attrs(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        use rustos_user_abi::syscall::{VFS_ATTR_ATIME, VFS_ATTR_MTIME, VFS_ATTR_ATIME_NOW, VFS_ATTR_MTIME_NOW};
        let mask = request.arg0;
        if mask & !0x3f != 0
            || (mask & VFS_ATTR_ATIME_NOW != 0 && mask & VFS_ATTR_ATIME == 0)
            || (mask & VFS_ATTR_MTIME_NOW != 0 && mask & VFS_ATTR_MTIME == 0)
            || (mask & 8 != 0 && mask & 3 != 0)
            || (mask & VFS_ATTR_ATIME != 0 && mask & VFS_ATTR_ATIME_NOW == 0 && request.arg3 as u32 >= 1_000_000_000)
            || (mask & VFS_ATTR_MTIME != 0 && mask & VFS_ATTR_MTIME_NOW == 0 && (request.arg3 >> 32) >= 1_000_000_000)
        {
            response.status = EINVAL;
            return;
        }
        // Both times `UTIME_OMIT`: utimensat(2) returns success before it
        // looks at the target, and nothing changed, so no `IN_ATTRIB` either.
        if mask == 0 {
            return;
        }
        let path;
        // A path request carries its directory base in `remote_id` too, so the
        // open-description form (futimens) is the one with no path at all.
        let target = if request.path_len == 0 && request.remote_id != 0 {
            let Some(handle) = self.handles.get(&request.remote_id) else {
                response.status = EBADF;
                return;
            };
            if handle.node != 0 {
                AttrTarget::Node(handle.mount_id, handle.node)
            } else {
                path = handle.path.clone();
                AttrTarget::Path(path.as_str())
            }
        } else {
            let Some(raw) = vfs_request_path(request) else {
                response.status = EINVAL;
                return;
            };
            // `utimensat(.., AT_SYMLINK_NOFOLLOW)` stamps the link itself.
            let follow_last = request.flags & linux_abi::AT_SYMLINK_NOFOLLOW as u32 == 0;
            path = match self.resolve_path_follow(request, request.dirfd, raw, follow_last) {
                Ok(p) => p,
                Err(errno) => {
                    response.status = errno;
                    return;
                }
            };
            AttrTarget::Path(path.as_str())
        };
        let mut event_path: Option<String> = None;
        let mut is_dir = false;
        let mut storage = lock_vfs_storage();
        let metadata = match target {
            AttrTarget::Node(mount, node) => storage.node_metadata(mount, node),
            AttrTarget::Path(path) => storage.metadata(path),
        };
        match metadata {
            Ok(metadata) if mask != 0 && {
                let both_now = vfsd::permissions::utimes_touch_only(mask);
                match metadata.fs {
                    Some(fs) => !vfsd::permissions::set_times_allowed(fs, credentials(request, false), both_now),
                    // Plain metadata is reported as uid/gid 0 with the mode
                    // synthesized by stat; apply the same ownership policy.
                    None => request.euid != 0 && !(both_now && util::mode_bits(metadata.kind) & if request.egid == 0 { 0o020 } else { 0o002 } != 0),
                }
            } => {
                let both_now = vfsd::permissions::utimes_touch_only(mask);
                response.status = if both_now { EACCES } else { EPERM };
            }
            Ok(meta) => {
                response.status = storage.set_attrs_path(
                    target,
                    request.arg0,
                    request.arg1 as i64,
                    request.arg2 as i64,
                    request.arg3,
                );
                if response.status == 0 {
                    is_dir = meta.kind == RemoteKind::Directory;
                    event_path = match target {
                        AttrTarget::Path(p) => Some(p.to_string()),
                        AttrTarget::Node(..) => self.handles.get(&request.remote_id).map(|h| h.path.clone()),
                    };
                }
            }
            Err(errno) => response.status = errno,
        }
        drop(storage);
        if let Some(ep) = event_path {
            self.emit_inotify(ep.as_str(), linux_abi::IN_ATTRIB, is_dir);
        }
    }

    /// `VFS_IPC_OP_MKNOD`: create a socket (or empty regular) inode at a path.
    pub(super) fn vfs_mknod(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(raw) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let path = match self.resolve_path_follow(request, request.dirfd, raw, false) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let attrs = FsCreateAttrs::new(request.arg0 as u32, request.euid, request.egid);
        let mut storage = lock_vfs_storage();
        match check_parent(&mut storage, &path, request, false)
            .and_then(|()| storage.mknod_path(&path, request.arg0, attrs))
        {
            Ok(Some((mount, node))) => { response.value = mount; response.aux = node; }
            Ok(None) => {}
            Err(errno) => response.status = errno,
        }
        drop(storage);
        if response.status == 0 {
            self.emit_inotify(&path, linux_abi::IN_CREATE, false);
        }
    }

    /// `VFS_IPC_OP_CHMOD`: permission bits of the node at a path.
    pub(super) fn vfs_chmod(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(raw) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let path = match self.resolve_path_follow(request, request.dirfd, raw, true) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let mut storage = lock_vfs_storage();
        let is_dir = match storage.metadata(path.as_str()) {
            Ok(metadata) if check_owner(metadata, request).is_err() => {
                response.status = EPERM;
                false
            }
            Ok(metadata) => {
                response.status = storage.chmod_path(path.as_str(), request.arg0 as u32);
                metadata.kind == RemoteKind::Directory
            }
            Err(errno) => {
                response.status = errno;
                false
            }
        };
        drop(storage);
        if response.status == 0 {
            self.emit_inotify(path.as_str(), linux_abi::IN_ATTRIB, is_dir);
        }
    }

    /// `VFS_IPC_OP_FCHMOD`: permission bits of an open description's node.
    pub(super) fn vfs_fchmod(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        let event_path = handle.path.clone();
        let is_dir = handle.kind == RemoteKind::Directory;
        if handle.node != 0 {
            let (mount_id, node) = (handle.mount_id, handle.node);
            let mut storage = lock_vfs_storage();
            match storage.node_metadata(mount_id, node) {
                Ok(metadata) if check_owner(metadata, request).is_err() => response.status = EPERM,
                Ok(_) => response.status = storage.chmod_node(mount_id, node, request.arg0 as u32),
                Err(errno) => response.status = errno,
            }
        } else if handle.kind == RemoteKind::Device || handle.kind == RemoteKind::Inotify {
            response.status = EINVAL;
        } else {
            let path = handle.path.clone();
            let mut storage = lock_vfs_storage();
            response.status = match storage.metadata(&path).and_then(|m| check_owner(m, request)) {
                Ok(()) => storage.chmod_path(&path, request.arg0 as u32), Err(e) => e,
            };
        }
        if response.status == 0 {
            self.emit_inotify(event_path.as_str(), linux_abi::IN_ATTRIB, is_dir);
        }
    }

    /// `(uid, gid)` of a `CHOWN`/`FCHOWN` request; `None` is "unchanged".
    fn chown_ids(request: &VfsIpcRequest) -> Option<(Option<u32>, Option<u32>)> {
        use rustos_user_abi::syscall::VFS_ID_UNCHANGED;
        let id = |raw: u64| match raw {
            VFS_ID_UNCHANGED => Some(None),
            raw => u32::try_from(raw).ok().map(Some),
        };
        Some((id(request.arg0)?, id(request.arg1)?))
    }

    fn owner_credentials(request: &VfsIpcRequest) -> vfsd::permissions::OwnerCredentials {
        vfsd::permissions::OwnerCredentials { euid: request.euid, egid: request.egid, gid: request.gid }
    }

    /// `VFS_IPC_OP_CHOWN`: owner and group of the node at a path.
    pub(super) fn vfs_chown(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some((uid, gid)) = Self::chown_ids(request) else {
            response.status = EINVAL;
            return;
        };
        if request.flags & !rustos_user_abi::syscall::VFS_CHOWN_FLAG_NOFOLLOW != 0 {
            response.status = EINVAL;
            return;
        }
        let Some(raw) = vfs_request_path(request) else {
            response.status = EINVAL;
            return;
        };
        let follow_last = request.flags & rustos_user_abi::syscall::VFS_CHOWN_FLAG_NOFOLLOW == 0;
        let path = match self.resolve_path_follow(request, request.dirfd, raw, follow_last) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        response.status = lock_vfs_storage().chown_target(
            AttrTarget::Path(path.as_str()),
            Self::owner_credentials(request),
            uid,
            gid,
        );
        if response.status == 0 {
            let is_dir = lock_vfs_storage()
                .metadata(path.as_str())
                .is_ok_and(|m| m.kind == RemoteKind::Directory);
            self.emit_inotify(path.as_str(), linux_abi::IN_ATTRIB, is_dir);
        }
    }

    /// `VFS_IPC_OP_FCHOWN`: owner and group of an open description's node.
    pub(super) fn vfs_fchown(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some((uid, gid)) = Self::chown_ids(request) else {
            response.status = EINVAL;
            return;
        };
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        let event_path = handle.path.clone();
        let is_dir = handle.kind == RemoteKind::Directory;
        let cred = Self::owner_credentials(request);
        if handle.node != 0 {
            let (mount_id, node) = (handle.mount_id, handle.node);
            response.status =
                lock_vfs_storage().chown_target(AttrTarget::Node(mount_id, node), cred, uid, gid);
        } else if handle.kind == RemoteKind::Device || handle.kind == RemoteKind::Inotify {
            response.status = EINVAL;
        } else {
            let path = handle.path.clone();
            response.status =
                lock_vfs_storage().chown_target(AttrTarget::Path(path.as_str()), cred, uid, gid);
        }
        if response.status == 0 {
            self.emit_inotify(event_path.as_str(), linux_abi::IN_ATTRIB, is_dir);
        }
    }

    /// `VFS_IPC_OP_LINKAT`: a new hard link to a path or to an open description.
    pub(super) fn vfs_linkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        use rustos_user_abi::syscall::VFS_LINKAT_FLAG_SOURCE_DESCRIPTION;
        let payload = &request.payload[..(request.payload_len as usize).min(request.payload.len())];
        let Some((old_bytes, new_bytes)) = decode_two_path_payload(payload) else {
            response.status = EINVAL;
            return;
        };
        let (Ok(old_raw), Ok(new_raw)) = (str::from_utf8(old_bytes), str::from_utf8(new_bytes)) else {
            response.status = EINVAL;
            return;
        };
        let by_description = request.flags & VFS_LINKAT_FLAG_SOURCE_DESCRIPTION != 0;
        if request.flags & !VFS_LINKAT_FLAG_SOURCE_DESCRIPTION != 0
            || request.arg1 & !(linux_abi::AT_SYMLINK_FOLLOW) != 0
            || (by_description && !old_raw.is_empty())
            || new_raw.is_empty()
        {
            response.status = EINVAL;
            return;
        }
        let mut new_request = *request;
        new_request.remote_id = request.arg2;
        let new_path = match self.resolve_path_follow(&new_request, request.arg0, new_raw, false) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let creds = credentials(request, false);
        if by_description {
            let Some(handle) = self.handles.get(&request.remote_id) else {
                response.status = EBADF;
                return;
            };
            if handle.node == 0 || handle.kind != RemoteKind::File {
                // Only a pinned file node can gain a name; FAT, devices and
                // directories cannot.
                response.status = EPERM;
                return;
            }
            let (mount_id, node) = (handle.mount_id, handle.node);
            let mut storage = lock_vfs_storage();
            response.status = match storage.node_metadata(mount_id, node) {
                Ok(meta) if meta.fs.is_some_and(|fs| !vfsd::permissions::hardlink_source_allowed(fs, creds)) => EPERM,
                Ok(_) => match check_parent(&mut storage, &new_path, request, false) {
                    Ok(()) => storage.link_node_path(mount_id, node, &new_path),
                    Err(errno) => errno,
                },
                Err(errno) => errno,
            };
            drop(storage);
            if response.status == 0 {
                self.emit_inotify(&new_path, linux_abi::IN_CREATE, false);
            }
            return;
        }
        if old_raw.is_empty() {
            response.status = ENOENT;
            return;
        }
        let follow_last = request.arg1 & linux_abi::AT_SYMLINK_FOLLOW != 0;
        let old_path = match self.resolve_path_follow(request, request.dirfd, old_raw, follow_last) {
            Ok(path) => path,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        let mut storage = lock_vfs_storage();
        response.status = match storage.metadata(old_path.as_str()) {
            Ok(meta) if meta.kind == RemoteKind::Directory => EPERM,
            Ok(meta) if meta.fs.is_some_and(|fs| !vfsd::permissions::hardlink_source_allowed(fs, creds)) => EPERM,
            Ok(_) => match check_parent(&mut storage, &new_path, request, false) {
                Ok(()) => storage.link_paths(&old_path, &new_path),
                Err(errno) => errno,
            },
            Err(errno) => errno,
        };
        drop(storage);
        if response.status == 0 {
            self.emit_inotify(&new_path, linux_abi::IN_CREATE, false);
        }
    }

    /// `VFS_IPC_OP_FALLOCATE`: mode 0 and `KEEP_SIZE` on a memory-filesystem
    /// file; reply `value` is the resulting length.
    pub(super) fn vfs_fallocate(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        let Some(handle) = self.handles.get(&request.remote_id) else {
            response.status = EBADF;
            return;
        };
        if !handle.writable {
            response.status = EBADF;
            return;
        }
        if handle.kind != RemoteKind::File {
            response.status = ENODEV;
            return;
        }
        let Some(keep_size) = rustos_user_abi::syscall::vfs_fallocate_keep_size(request.arg0) else {
            response.status = EOPNOTSUPP;
            return;
        };
        if handle.node == 0 {
            response.status = EOPNOTSUPP;
            return;
        }
        // Negative offset or length (sign bit set) is EINVAL; an in-range pair
        // whose end overflows off_t stays EFBIG from the volume.
        if request.arg1 > i64::MAX as u64 || request.arg2 > i64::MAX as u64 {
            response.status = EINVAL;
            return;
        }
        let (mount_id, node) = (handle.mount_id, handle.node);
        match lock_vfs_storage().fallocate_node(mount_id, node, keep_size, request.arg1, request.arg2) {
            Ok(len) => {
                if let Some(entry) = self.handles.get_mut(&request.remote_id) {
                    entry.len = len;
                }
                response.value = len;
            }
            Err(errno) => response.status = errno,
        }
    }

}

/// The warm discovery and exact cold read share span/response layout, not
/// admission. Warm opens a pathname; cold must not rediscover its identity.
struct LibraryReadSpan {
    path: String,
    offset: u64,
    wanted: usize,
}

impl LibraryReadSpan {
    fn parse(request: &VfsIpcRequest) -> Result<Self, i32> {
        let wanted = usize::try_from(request.arg1).map_err(|_| EINVAL)?;
        if wanted > VFS_LIBRARY_READ_MAX_BYTES || request.arg0 % 4096 != 0 {
            return Err(EINVAL);
        }
        let raw_path = vfs_request_path(request).filter(|path| path.starts_with('/')).ok_or(EINVAL)?;
        let path = normalize_absolute_path("/", raw_path)?;
        Ok(Self { path, offset: request.arg0, wanted })
    }

    fn bounded_count(&self, len: u64) -> usize {
        let available = len.saturating_sub(self.offset);
        self.wanted.min(usize::try_from(available).unwrap_or(usize::MAX))
    }
}

const LIBRARY_READ_IDENTITY_BYTES: usize = VfsFileIdentityWire::WIRE_BYTES;

fn library_read_output(response: &mut VfsIpcResponse, count: usize) -> &mut [u8] {
    &mut response.payload[LIBRARY_READ_IDENTITY_BYTES..LIBRARY_READ_IDENTITY_BYTES + count]
}

fn finish_library_read(
    response: &mut VfsIpcResponse,
    identity: VfsFileIdentityWire,
    file_len: u64,
    attested: u64,
    read: usize,
) {
    response.payload[..LIBRARY_READ_IDENTITY_BYTES].copy_from_slice(&identity.to_bytes());
    response.payload_len = (LIBRARY_READ_IDENTITY_BYTES + read) as u32;
    response.value = file_len;
    response.aux = attested;
}

/// Optional warm discovery runs off the VFS receive owner. Its path is
/// authoritative only for discovery of an immutable source; mutable and
/// synthetic paths explicitly use their old request lane in pagerd.
pub(super) fn read_detached_warm_library(
    request: &VfsIpcRequest, response: &mut VfsIpcResponse,
) -> Result<(), i32> {
    let span = LibraryReadSpan::parse(request)?;
    let path = span.path.as_str();
    let end = request.arg2;
    let check_end = || {
        let now = rustos_svc_runtime::syscall::try_monotonic_nanos().map_err(|_| EIO)?;
        if now >= end { Err(ETIMEDOUT) } else { Ok(()) }
    };
    check_end()?;
    let _operation = operation_end::enter(block::current_tid(), end).ok_or(EAGAIN)?;
    if path == "/" || vfsd::path::path_has_virtual_metadata(path) {
        return Err(EOPNOTSUPP);
    }
    if let Some(file) = early_system::open(path)? {
        let count = span.bounded_count(file.len());
        let bytes = file.read_before(span.offset, library_read_output(response, count), end)?;
        check_end()?;
        if bytes != count { return Err(EIO); }
        finish_library_read(response, vfsd::early_system_identity(path, file.len()), file.len(), 1, bytes);
        return Ok(());
    }
    let (lease, cached) = {
        let storage = storage_owner::lock_vfs_storage_before(end)?;
        let lease = storage_owner::ImmutableFatReadLease::admit(&storage, path)?;
        let cached = storage.read_maps.get(&lease.key).cloned();
        (lease, cached)
    };
    check_end()?;
    let map = match cached {
        Some(map) => map,
        None => lease.prepare_map(u64::MAX, false)?,
    };
    let count = span.bounded_count(map.len());
    check_end()?;
    let bytes = if count == 0 {
        if !lease.source().read_map_is_current(&map) {
            return Err(EAGAIN);
        }
        0
    } else {
        // The read owns the exact FAT currency check internally.
        lease.source().read_mapped_at(&map, span.offset, library_read_output(response, count))
            .map_err(map_range_error)?
    };
    if bytes != count { return Err(EIO); }
    let identity = {
        let mut storage = storage_owner::lock_vfs_storage_before(end)?;
        lease.validate(&storage)?;
        storage.retain_read_map(&lease.key, map.clone());
        let id = map.identity();
        VfsFileIdentityWire {
            volume: id.volume, object: id.object, generation: id.generation,
            storage_epoch: lease.storage_epoch, mount_generation: lease.mount_generation,
            len: map.len(),
            flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
        }
    };
    check_end()?;
    finish_library_read(response, identity, identity.len, 1, bytes);
    Ok(())
}

/// Cold file faults already name an exact backing. Unlike the path-based
/// background warmer, they may not read a replacement path or materialize a
/// fresh whole-file cache entry. A FAT lease owns the map and its device, not
/// the namespace lock; mutable sources must stay clear of VFS write overlays.
pub(super) fn read_cold_library(request: &VfsIpcRequest, response: &mut VfsIpcResponse) -> Result<(), i32> {
    validate_vfs_request(request)?;
    let span = LibraryReadSpan::parse(request)?;
    let path = span.path.as_str();
    let end_ns = request.arg2;
    let check_end = || -> Result<(), i32> {
        let now = rustos_svc_runtime::syscall::try_monotonic_nanos().map_err(|_| EIO)?;
        if now >= end_ns { return Err(ETIMEDOUT); }
        Ok(())
    };
    let now_ns = rustos_svc_runtime::syscall::try_monotonic_nanos().map_err(|_| EIO)?;
    let identity = vfsd::linux_types::cold_library_identity(request, now_ns)?;
    let count = span.bounded_count(identity.len);
    if count == 0 {
        return Err(EINVAL);
    }
    let _end = operation_end::enter(block::current_tid(), end_ns).ok_or(EAGAIN)?;
    let dest = library_read_output(response, count);
    let bytes = if let Some(file) = early_system::open(path)? {
        if vfsd::early_system_identity(path, file.len()) != identity {
            return Err(EAGAIN);
        }
        file.read_before(span.offset, dest, end_ns)?
    } else {
        let (resolved, map) = {
            let storage = storage_owner::lock_vfs_storage_before(end_ns)?;
            let resolved = storage.resolve_cold_library_mount(path)?;
            let map = storage.read_maps.get(&resolved.key).cloned();
            // The initial check only takes namespace custody. A map currency
            // check here would contend with active media I/O; the backing
            // operation and the late commit both validate the exact source.
            storage.validate_cold_library_map(&resolved, None, identity)?;
            (resolved, map)
        };
        check_end()?;
        let rms = resolved.read_map_source.as_ref().ok_or(EAGAIN)?;
        let map = match map {
            Some(map) => map,
            None => alloc::sync::Arc::new(
                rms.plan_read(&resolved.rel_path, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                    .map_err(map_range_error)?,
            ),
        };
        let map_id = map.identity();
        if map_id.volume != identity.volume || map_id.object != identity.object
            || map_id.generation != identity.generation || map.len() != identity.len
        {
            return Err(EAGAIN);
        }
        check_end()?;
        // Reuse an already-sealed immutable executable snapshot only when
        // every storage identity field matches. No path-only/mutable reuse.
        let cached = identity.is_immutable().then(|| snapshot_cache::duplicate_exact_map(
            resolved.mount_id, map.identity(), identity.len, identity.mount_generation,
            identity.storage_epoch,
        )).flatten();
        let n = if let Some(fd) = cached {
            fd.pread_at(span.offset, dest)?
        } else {
            // Concurrent clean reads release the FAT device lock across the
            // storaged IPC wait via the bounded independent reader pool and
            // revalidate map currency and cache proof before returning bytes.
            rms.read_mapped_at_tracked(&map, span.offset, dest)
                .map_err(map_range_error)?
                .bytes
        };
        // Retire/remount/overlay changes win over publication even if the old
        // device can still finish reading through the owned Arc.
        let storage = storage_owner::lock_vfs_storage_before(end_ns)?;
        // Never park for the FAT device while holding VFS_STORAGE.
        // Busy or stale both reject the unpublished fault run.
        storage.validate_cold_library_map(&resolved, Some(&map), identity)?;
        n
    };
    check_end()?;
    if bytes != count {
        return Err(EIO);
    }
    finish_library_read(response, identity, identity.len, 1, bytes);
    Ok(())
}

/// Whether a path-metadata reply depends only on what the kernel keys its
/// cache by (path, flags, arguments, credentials): an absolute request path.
fn path_reply_cacheable(raw: &str) -> bool {
    raw.starts_with('/')
}

/// Synthetic trees whose metadata changes without a VFS request.
fn path_has_dynamic_metadata(path: &str) -> bool {
    vfsd::path::path_has_virtual_metadata(path)
}

fn mark_path_reply_cacheable(response: &mut VfsIpcResponse, cacheable: bool) {
    if cacheable {
        response.reply_flags |= rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE;
    }
}
