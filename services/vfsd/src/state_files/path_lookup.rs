// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: path stat, unix socket lookup, access, proc stat, readlink, getcwd, and chdir.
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
    check_metadata_permission, path_metadata,
};
use super::super::{
    Metadata, RemoteKind, VfsState,
    EBADF, EINVAL, EIO, ENOENT, ENOTDIR,
};
use alloc::string::{String, ToString};
use core::str;
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    VfsIpcRequest,
    VfsIpcResponse, LINUX_STATX_SIZE, LINUX_STAT_SIZE, VFS_IPC_OP_STATX,
};
use super::super::storage_owner::lock_vfs_storage;
use super::super::util::{
    build_linux_stat, build_linux_statx, is_at_fdcwd,
    normalize_absolute_path, vfs_request_path, write_vfs_payload_bytes,
};

use super::{mark_path_reply_cacheable, path_has_dynamic_metadata, path_reply_cacheable};

impl VfsState {
    pub(crate) fn vfs_path_stat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
                    let Some(bytes) = response.payload.get(28..30).and_then(|s| s.try_into().ok()) else {
                        response.status = EIO;
                        response.payload_len = 0;
                        return;
                    };
                    u16::from_ne_bytes(bytes) as u32
                } else {
                    let Some(bytes) = response.payload.get(24..28).and_then(|s| s.try_into().ok()) else {
                        response.status = EIO;
                        response.payload_len = 0;
                        return;
                    };
                    u32::from_ne_bytes(bytes)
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

    pub(crate) fn finish_path_stat(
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

    pub(crate) fn vfs_lookup_unix_socket(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(crate) fn resolve_proc_exe_target(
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

    pub(crate) fn vfs_access(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

    pub(crate) fn finish_path_access(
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
    pub(crate) fn proc_path_stat(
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
                let len = match super::super::state_storage::try_stateless_proc_virtual_file_len(file) {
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
    pub(crate) fn vfs_readlinkat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
                let tmpfs_owned = lock_vfs_storage().tmpfs_owns(path.as_str());
                if tmpfs_owned {
                    match super::super::storage_owner::VfsStorage::readlink_path_unlocked(path.as_str()) {
                        Ok(target) => write_vfs_payload_bytes(response, target.as_bytes()),
                        Err(errno) => response.status = errno,
                    }
                    mark_path_reply_cacheable(response, cacheable);
                    return;
                }
                if path.starts_with("/sys/") {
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
                }
                match super::super::storage_owner::VfsStorage::readlink_path_unlocked(path.as_str()) {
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

    pub(crate) fn vfs_getcwd(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        match self.cwd_for_pid(request.pid) {
            Ok(cwd) => write_vfs_payload_bytes(response, cwd.as_bytes()),
            Err(errno) => response.status = errno,
        }
    }

    pub(crate) fn vfs_chdir(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

}
