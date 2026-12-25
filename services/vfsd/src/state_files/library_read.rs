// SPDX-License-Identifier: MIT
//! `vfsd` file/path IPC handler submodule: warm and cold read-only shared-library read paths.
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


/// The warm discovery and exact cold read share span/response layout, not
/// admission. Warm opens a pathname; cold must not rediscover its identity.
pub(crate) struct LibraryReadSpan {
    pub(super) path: String,
    pub(super) offset: u64,
    pub(super) wanted: usize,
}

impl LibraryReadSpan {
    pub(super) fn parse(request: &VfsIpcRequest) -> Result<Self, i32> {
        let wanted = usize::try_from(request.arg1).map_err(|_| EINVAL)?;
        if wanted > VFS_LIBRARY_READ_MAX_BYTES || request.arg0 % 4096 != 0 {
            return Err(EINVAL);
        }
        let raw_path = vfs_request_path(request).filter(|path| path.starts_with('/')).ok_or(EINVAL)?;
        let path = normalize_absolute_path("/", raw_path)?;
        Ok(Self { path, offset: request.arg0, wanted })
    }

    pub(super) fn bounded_count(&self, len: u64) -> usize {
        let available = len.saturating_sub(self.offset);
        self.wanted.min(usize::try_from(available).unwrap_or(usize::MAX))
    }
}

const LIBRARY_READ_IDENTITY_BYTES: usize = VfsFileIdentityWire::WIRE_BYTES;

pub(crate) fn library_read_output(response: &mut VfsIpcResponse, count: usize) -> &mut [u8] {
    &mut response.payload[LIBRARY_READ_IDENTITY_BYTES..LIBRARY_READ_IDENTITY_BYTES + count]
}

pub(crate) fn finish_library_read(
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
pub(crate) fn read_detached_warm_library(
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
pub(crate) fn read_cold_library(request: &VfsIpcRequest, response: &mut VfsIpcResponse) -> Result<(), i32> {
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

