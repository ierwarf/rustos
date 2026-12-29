// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: path/symlink resolution, cwd handling, and `read_remote_into`.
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

use super::super::{
    is_input_device_node, read_proc_snapshot_range, Metadata, RemoteKind, VfsState, EAGAIN, EBADF, EINVAL, EISDIR,
    ELOOP, ENOENT, ENOTDIR,
    ESTALE,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;
use rustos_user_abi::syscall::{
    VfsExecutableSnapshotRequest, VfsIpcRequest,
    VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION,
    VFS_EXECUTABLE_SNAPSHOT_OP_OPEN, VFS_IPC_OP_PREAD64, VFS_IPC_PATH_CAPACITY,
};
use storage_core::fs::FsNodeKind;
use super::super::storage_owner::lock_vfs_storage;
use super::super::util::{is_at_fdcwd, normalize_absolute_path};
use vfsd::mount_table::cache_key_for_mount;
use vfsd::executable_snapshot_resolution_base;

use rustos_user_abi::syscall::{
    VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT,
    VFS_PREAD_HINT_SEQUENTIAL,
};


use super::check_metadata_permission;
use super::read_plan::read_open_path_unlocked;

impl VfsState {
    /// Converts an executable request into one canonical absolute path while
    /// the namespace receive owner has exclusive access to cwd state. The
    /// worker receives only this resolved request and therefore cannot invent
    /// a second cwd authority while performing bulk I/O.
    pub(crate) fn resolve_executable_snapshot_request(
        &mut self,
        mut request: VfsExecutableSnapshotRequest,
    ) -> Result<VfsExecutableSnapshotRequest, i32> {
        if request.version != VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION
            || request.op != VFS_EXECUTABLE_SNAPSHOT_OP_OPEN
            || request.flags != 0
            || request.reserved0 != 0
            || request.job_id != 0
            || request.deadline_ns == 0
            || request.path_len == 0
            || request.path_len as usize > request.path.len()
        {
            return Err(EINVAL);
        }
        let raw_path = core::str::from_utf8(&request.path[..request.path_len as usize])
            .map_err(|_| EINVAL)?;
        if raw_path.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        let cwd = if !raw_path.starts_with('/') && request.target_pid != 0
            && is_at_fdcwd(request.dirfd)
        {
            self.cwd.override_for(request.target_pid)?
        } else {
            None
        };
        let base = executable_snapshot_resolution_base(
            raw_path,
            request.target_pid,
            request.dirfd == VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT,
            is_at_fdcwd(request.dirfd),
            cwd,
        )?;
        let resolved = normalize_absolute_path(base, raw_path)?;
        request.path.fill(0);
        request.path_len = resolved.len() as u32;
        request.path[..resolved.len()].copy_from_slice(resolved.as_bytes());
        Ok(request)
    }

    pub(crate) fn cwd_for_pid(&self, pid: u64) -> Result<&str, i32> {
        self.cwd.path_for(pid)
    }

    pub(crate) fn chdir(&mut self, pid: u64, path: &str) -> i32 {
        match lock_vfs_storage().metadata(path) {
            Ok(metadata) if metadata.kind == RemoteKind::Directory => {
                self.cwd.set_path(pid, path).err().unwrap_or(0)
            }
            Ok(_) => ENOTDIR,
            Err(errno) => errno,
        }
    }

    /// Preserve the raw component order until after symlink expansion.
    pub(crate) fn resolve_path_follow(
        &mut self,
        request: &VfsIpcRequest,
        dirfd: u64,
        path: &str,
        follow_last: bool,
    ) -> Result<String, i32> {
        vfsd::path::check_path_capacity(path.len())?;
        if path.is_empty() || path.bytes().any(|b| b == 0 || b == b'\\')
        {
            return Err(EINVAL);
        }
        // Root bypasses DAC, not symlink traversal. An admitted data drive
        // can now contain persistent links at any component.
        use alloc::borrow::Cow;
        let raw = if path.starts_with('/') {
            Cow::Borrowed(path)
        } else {
            let base = self.resolve_path_with_base(request.pid, dirfd, request.remote_id, ".")?;
            Cow::Owned(if base == "/" { format!("/{path}") } else { format!("{base}/{path}") })
        };
        // Check search at every step, including before `..` and on each
        // symlink target, rather than only on the normalized final path.
        let mut pending = vfsd::path::SymlinkComponents::new(&raw);
        let mut current = String::with_capacity(raw.len().max(1).min(VFS_IPC_PATH_CAPACITY));
        current.push('/');
        let mut storage = lock_vfs_storage();
        let mut expansions = 0;
        while let Some(component) = pending.next_component() {
            if storage.tmpfs_owns(&current) {
                let dir = storage.metadata(&current)?;
                if dir.kind != RemoteKind::Directory { return Err(ENOTDIR); }
                check_metadata_permission(dir, request, 1, false)?;
            }
            if component == "." { continue; }
            if component == ".." {
                let end = current.rfind('/').unwrap_or(0); current.truncate(end.max(1)); continue;
            }
            if current.len() > 1 { current.push('/'); }
            current.push_str(component);
            vfsd::path::check_path_capacity(current.len())?;
            // Virtual namespaces (`/dev`, `/proc`, `/sys`, excluding tmpfs
            // overlays such as `/dev/shm`) are not stored on the root volume;
            // skip probing `/` for them even when `/` supports symlinks.
            if storage.is_virtual_path(&current) { continue; }
            if !follow_last && pending.is_empty() { continue; }
            let Some((entry, rel)) = storage.mounts.resolve(&current) else { continue; };
            let caps = entry.volume.capabilities();
            if !caps.supports_symlinks { continue; }
            let mount_id = entry.id;
            let key = cache_key_for_mount(mount_id, caps.case_policy, rel);
            if storage.is_pending_unlink_key(&key) {
                if pending.is_empty() { continue; }
                return Err(ENOENT);
            }
            if matches!(storage.metadata_cache.get(&key), Some(Ok(meta)) if meta.kind == RemoteKind::Directory) {
                storage.metadata_cache_lru.touch(&key);
                continue;
            }
            // Drop `VFS_STORAGE` before per-mount `volume.metadata`/`readlink`
            // so media IPC never blocks unrelated mounts or workers.
            let volume = entry.volume.clone();
            let is_immutable = entry.volume.is_immutable();
            let rel_owned = rel.to_string();
            let captured_mount_gen = storage.mount_generation;
            let captured_cache_gen = storage.cache_generation;
            drop(storage);
            let meta_result = volume.metadata(&rel_owned);
            let symlink_target = match &meta_result {
                Ok(meta) if meta.kind == FsNodeKind::Symlink => {
                    expansions += 1;
                    if expansions > vfsd::SYMLINK_FOLLOW_MAX { return Err(ELOOP); }
                    let target = volume.readlink(&rel_owned).map_err(vfsd::map_fs_error)?;
                    if target.is_empty() || target.bytes().any(|b| b == 0 || b == b'\\') {
                        return Err(EINVAL);
                    }
                    Some(target)
                }
                _ => None,
            };
            storage = lock_vfs_storage();
            if let Some(target) = symlink_target {
                let end = current.rfind('/').unwrap_or(0); current.truncate(end.max(1));
                if target.starts_with('/') { current.truncate(1); }
                pending.prepend_target(target);
                continue;
            }
            match meta_result {
                Ok(meta) if !pending.is_empty() && meta.kind != FsNodeKind::Directory => return Err(ENOTDIR),
                Ok(meta) => {
                    // Cache non-POSIX (FAT) directory hits so repeated ancestor
                    // walks for symlink-capable volumes avoid `lock_fs()`.
                    // Only directories prove a reusable ancestor traversal.
                    if meta.kind == FsNodeKind::Directory
                        && !caps.posix_nodes()
                        && storage.mount_generation == captured_mount_gen
                        && storage.cache_generation == captured_cache_gen
                        && !storage.is_pending_unlink_key(&key)
                    {
                        let inode = vfsd::path::path_inode_for_policy(current.as_bytes(), caps.case_policy);
                        let directory = Metadata::mounted(
                            RemoteKind::Directory, 0, inode, is_immutable, meta.mtime,
                        );
                        storage.insert_metadata_cache(key, Ok(directory));
                    }
                },
                Err(storage_core::FsError::NotFound) if pending.is_empty() => {},
                Err(storage_core::FsError::NotFound) => {
                    // Synthetic carrier directories (e.g. `/partitions` or
                    // `/drives`) may have child mounts even without an on-disk
                    // directory entry on `/`.
                    if !storage.mounts.submounts_at(&current).is_empty() {
                        continue;
                    }
                    return Err(ENOENT);
                }
                Err(e) => return Err(vfsd::map_fs_error(e)),
            }
        }
        Ok(current)
    }

    pub(crate) fn resolve_path_with_base(
        &mut self,
        pid: u64,
        dirfd: u64,
        base_remote_id: u64,
        path: &str,
    ) -> Result<String, i32> {
        vfsd::path::check_path_capacity(path.len())?;
        if path.is_empty() {
            return Err(EINVAL);
        }
        let base: &str = if path.starts_with('/') {
            "/"
        } else if is_at_fdcwd(dirfd) {
            if let Some(cwd) = self.cwd.override_for(pid)? {
                cwd
            } else {
                let mut clean_relative = !path.starts_with('/');
                for component in path.split('/') {
                    if component.is_empty() || component == "." || component == ".." {
                        clean_relative = false;
                        break;
                    }
                }
                if clean_relative {
                    // The fast path must honour the same bound and NUL
                    // rejection as `normalize_absolute_path`; it skips the
                    // normalizer only because the path has no `.`/`..`.
                    vfsd::path::check_path_capacity(path.len() + 1)?;
                    if path.as_bytes().iter().any(|&b| b == 0 || b == b'\\')
                    {
                        return Err(EINVAL);
                    }
                    let mut resolved = String::with_capacity(path.len() + 1);
                    resolved.push('/');
                    resolved.push_str(path);
                    return Ok(resolved);
                }
                return normalize_absolute_path("/", path);
            }
        } else {
            let base_handle_id = if base_remote_id != 0 {
                base_remote_id
            } else {
                dirfd
            };
            let handle = self.handles.get(&base_handle_id).ok_or(EBADF)?;
            if handle.stale {
                return Err(ESTALE);
            }
            if handle.kind != RemoteKind::Directory {
                return Err(ENOTDIR);
            }
            if handle.node != 0 {
                let (mount_point, volume) = {
                    let storage = lock_vfs_storage();
                    let mount = storage.mounts.by_id(handle.mount_id).ok_or(ESTALE)?;
                    (mount.mount_point.clone(), mount.volume.clone())
                };
                let relative = volume.directory_path_node(handle.node).map_err(vfsd::map_fs_error)?;
                let base = if relative.is_empty() { mount_point }
                    else if mount_point == "/" { format!("/{relative}") }
                    else { format!("{mount_point}/{relative}") };
                return normalize_absolute_path(&base, path);
            }
            handle.path.as_str()
        };
        normalize_absolute_path(base, path)
    }

    /// Only fresh admission from the boot-image branch carries a length
    /// proof. A path name or replayed description is not provenance.

    pub(crate) fn read_remote_into(
        &self,
        request: &VfsIpcRequest,
        offset: Option<u64>,
        len: usize,
        dest: &mut [u8],
    ) -> Result<usize, i32> {
        let id = request.remote_id;
        let handle = self.handles.get(&id).ok_or(EBADF)?;
        if handle.kind == RemoteKind::Device && is_input_device_node(handle.path.as_str()) {
            return Err(EAGAIN);
        }
        if handle.kind == RemoteKind::Device && handle.path == "/dev/null" {
            return Ok(0);
        }
        if handle.kind == RemoteKind::Device
            && matches!(handle.path.as_str(), "/dev/zero" | "/dev/full")
        {
            let count = len.min(dest.len());
            dest[..count].fill(0);
            return Ok(count);
        }
        if handle.kind != RemoteKind::File {
            return Err(EISDIR);
        }
        let start = vfsd::cursor_sync::admit_regular_file_read_offset(offset)?;
        let count = len.min(dest.len());
        if count == 0 {
            return Ok(0);
        }
        let dest = &mut dest[..count];
        if handle.path.starts_with("/proc/") {
            if let Some(read) = read_proc_snapshot_range(id, start, dest) {
                return Ok(read);
            }
        }
        if handle.node != 0 {
            let storage = lock_vfs_storage();
            let file_len = storage
                .node_len(handle.mount_id, handle.node)
                .ok_or(ESTALE)?;
            let available = file_len.saturating_sub(start);
            let want = dest.len().min(usize::try_from(available).unwrap_or(usize::MAX));
            if want == 0 {
                return Ok(0);
            }
            return storage.read_node(handle.mount_id, handle.node, start, &mut dest[..want]);
        }
        let sequential = request.op == VFS_IPC_OP_PREAD64
            && request.arg2 == VFS_PREAD_HINT_SEQUENTIAL
            && self.inotify.total_watch_count() == 0;
        let mount_id = handle.mount_id;
        let path = handle.path.as_str();
        let fallback_len = handle.len;
        let pid = request.pid;
        let mut readahead_buf = Vec::new();
        read_open_path_unlocked(
            mount_id,
            path,
            fallback_len,
            pid,
            id,
            true,
            sequential,
            start,
            dest,
            &mut readahead_buf,
        )
    }
}
