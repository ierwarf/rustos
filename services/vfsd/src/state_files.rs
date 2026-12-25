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


mod attr_ops;
mod inotify_ops;
mod library_read;
mod open_close;
mod path_lookup;
mod read_ops;
mod write_ops;

pub(crate) use library_read::{read_cold_library, read_detached_warm_library};

/// Whether a path-metadata reply depends only on what the kernel keys its
/// cache by (path, flags, arguments, credentials): an absolute request path.
pub(super) fn path_reply_cacheable(raw: &str) -> bool {
    raw.starts_with('/')
}

/// Synthetic trees whose metadata changes without a VFS request.
pub(super) fn path_has_dynamic_metadata(path: &str) -> bool {
    vfsd::path::path_has_virtual_metadata(path)
}

pub(super) fn mark_path_reply_cacheable(response: &mut VfsIpcResponse, cacheable: bool) {
    if cacheable {
        response.reply_flags |= rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE;
    }
}
