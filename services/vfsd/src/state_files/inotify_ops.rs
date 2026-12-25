// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: inotify and Win32 directory-change notification handlers.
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
    pub(crate) fn emit_inotify_with_ctx(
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

    pub(crate) fn emit_inotify(&mut self, path: &str, event_mask: u32, is_dir: bool) {
        if self.inotify.total_watch_count() == 0 && !self.win32_dir_watches.has_any() {
            return;
        }
        let ctx = lock_vfs_storage().inotify_path_context_locked(path);
        self.emit_inotify_with_ctx(path, ctx, event_mask, is_dir, 0, None);
    }

    pub(crate) fn vfs_win32_dir_notify_poll(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(crate) fn vfs_inotify_init(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(crate) fn vfs_inotify_add_watch(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(crate) fn vfs_inotify_rm_watch(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

}
