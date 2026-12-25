// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: symlink, utimens/attrs, mknod, chmod, chown, hardlink, and fallocate handlers.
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
    pub(crate) fn vfs_symlinkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(crate) fn vfs_set_attrs(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_mknod(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_chmod(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_fchmod(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn chown_ids(request: &VfsIpcRequest) -> Option<(Option<u32>, Option<u32>)> {
        use rustos_user_abi::syscall::VFS_ID_UNCHANGED;
        let id = |raw: u64| match raw {
            VFS_ID_UNCHANGED => Some(None),
            raw => u32::try_from(raw).ok().map(Some),
        };
        Some((id(request.arg0)?, id(request.arg1)?))
    }

    pub(crate) fn owner_credentials(request: &VfsIpcRequest) -> vfsd::permissions::OwnerCredentials {
        vfsd::permissions::OwnerCredentials { euid: request.euid, egid: request.egid, gid: request.gid }
    }

    /// `VFS_IPC_OP_CHOWN`: owner and group of the node at a path.
    pub(crate) fn vfs_chown(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_fchown(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_linkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_fallocate(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
