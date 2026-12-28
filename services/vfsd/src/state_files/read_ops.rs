// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: read, pread offload planning, lseek, library read, identity, shared backing, fstat, and getdents64.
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

use super::library_read::{finish_library_read, library_read_output, LibraryReadSpan};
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
use super::library_read::{read_cold_library, read_detached_warm_library};

impl VfsState {
    pub(crate) fn vfs_read(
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
    pub(crate) fn plan_pread64_offload(
        &self,
        request: &VfsIpcRequest,
    ) -> Option<(usize, super::super::state_storage::PreadPlan)> {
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
        let plan = super::super::state_storage::plan_pread_offload_target(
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
    pub(crate) fn plan_bulk_read(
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

    pub(crate) fn kernel_file_cursor_eligible(handle: &RemoteHandle) -> bool {
        handle.kind == RemoteKind::File && handle.status_flags & linux_abi::O_PATH == 0
            && (handle.node == 0 || lock_vfs_storage().mounts.by_id(handle.mount_id)
                .is_some_and(|mount| mount.storage_epoch == 0 && mount.volume.capabilities().posix_nodes()))
        // Driver-volume replacement retains these memory mounts; the open
        // description pins its inode (even after unlink) until the last close.
    }

    pub(crate) fn vfs_lseek(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_library_read(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_file_identity(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
    pub(crate) fn vfs_shared_backing(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
        use rustos_user_abi::syscall::{
            VFS_SHARED_BACKING_FLAG_SYNC, VFS_SHARED_BACKING_FLAG_WRITE,
        };
        if request.arg0 == VFS_SHARED_BACKING_FLAG_SYNC && request.remote_id == 0 {
            if let Err(errno) = super::super::state_storage::sync_shared_backing_by_object_unlocked(request.arg1) {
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
            if !(errno == ENODEV && !writable) {
                static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                if LOGGED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
                    debug_line(&format!(
                        "vfsd: shared_backing refused stage=admit errno={errno} writable={writable} node={node} path={path}"
                    ));
                }
            }
            response.status = errno;
            return;
        }
        drop(storage);
        let result = if node != 0 {
            lock_vfs_storage().shared_backing_node(mount_id, node)
        } else {
            let want_write = request.arg0 & VFS_SHARED_BACKING_FLAG_WRITE != 0;
            super::super::state_storage::shared_backing_path_unlocked(path.as_str(), want_write)
        };
        match result {
            Ok(backing) => {
                response.value = backing.token;
                response.aux = backing.object;
            }
            Err(errno) => {
                static LOGGED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                if LOGGED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
                    debug_line(&format!(
                        "vfsd: shared_backing failed errno={errno} writable={writable} node={node} path={path}"
                    ));
                }
                response.status = errno;
            }
        }
    }

    pub(crate) fn vfs_fstat(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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
            // SAFETY: `LinuxStat` is a `#[repr(C)]` plain integer struct with
            // explicit padding fields (`__pad0`, `__glibc_reserved`); `stat` is
            // fully initialized via `Default::default()` and outlives `bytes`.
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

    pub(crate) fn vfs_getdents64(&mut self, request: &VfsIpcRequest, response: &mut VfsIpcResponse) {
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

}
