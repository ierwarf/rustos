//! Linux VFS/socket descriptor operations over service-owned open descriptions.
//!
//! - **Owner:** Compat owns fd and copyin/copyout semantics; `vfsd`/`netd` own
//!   namespace, cursor, socket, and provider policy.
//! - **Boundary:** User fds, buffers, flags, addresses, and service envelopes
//!   are untrusted.
//! - **Lifecycle:** Resolve an exact open description, prepare remote mutation,
//!   copy/commit, and settle dup/fork/exec/final-close references.
//! - **Concurrency:** Descriptor-table mutation and service calls are separated;
//!   provider restart is bound by epoch and finite deadline.
//! - **Failure:** Short I/O, copy failure, timeout, restart, capacity, and
//!   close races preserve cursor/reference ownership and Linux errno.
//! - **Forbidden:** No raw fd as provider token, partial handle installation,
//!   synchronous call under table lock, or polling fallback.
//! - **Evidence:** `vfs-open-description`.
// RING3-MIGRATION-REFERENCE START: vfsd/netd fd-usercopy substrate exception.
// vfsd/netd own file/socket policy. Ring0 keeps current-process user-copy,
// fd-table mutation, and remote-handle/socket-token installation substrate.
use super::*;
use rustos_user_abi::syscall::{
    VFS_DEVICE_ACCESS_DRM_COMPAT, VFS_DEVICE_ACCESS_DRM_RENDER, VFS_IPC_HANDLE_KIND_INOTIFY,
    VFS_IPC_OP_CHMOD, VFS_IPC_OP_CHOWN, VFS_IPC_OP_FSYNC, VFS_IPC_OP_INOTIFY_ADD_WATCH,
    VFS_IPC_OP_INOTIFY_INIT, VFS_IPC_OP_INOTIFY_RM_WATCH, VFS_IPC_OP_LINKAT, VFS_IPC_OP_MKNOD,
    VFS_IPC_OP_PWRITE64, VFS_IPC_OP_RENAMEAT2, VFS_IPC_OP_SET_ATTRS, VFS_IPC_OP_SYMLINKAT,
    VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL, VFS_LARGE_WRITE_GRANULE_BYTES, VFS_LARGE_WRITE_MAX_BYTES,
    VFS_LARGE_WRITE_MIN_BYTES, VFS_LINKAT_FLAG_SOURCE_DESCRIPTION,
};

mod descriptor_ops;
mod netd_refs;
mod notify;
mod open_close;
mod read_write;
mod ref_count;
mod remote_io;
mod remote_registry;
mod socket_io;
mod vectored_io;

use ref_count::RefCount;

pub(crate) use netd_refs::wait_for_pending_closes_on_enfile;
pub(in crate::user::syscall::linux) use netd_refs::{
    cancel_initial as cancel_initial_netd_socket_ref,
    is_live as live_netd_socket_ref,
    note_wait_generation as note_netd_wait_generation,
    on_close_ring_mapped as on_netd_close_ring_mapped,
    on_close_ring_wake as on_netd_close_ring_wake,
    release_lane_clear as netd_release_lane_clear,
    reserve_initial as reserve_initial_netd_socket_ref,
    throttle_socket_creation_backlog as netd_throttle_socket_creation_backlog,
    wait_generation as netd_wait_generation,
};
pub(super) use netd_refs::{pin as pin_netd_socket_ref, release as release_netd_socket_ref};

pub use descriptor_ops::{
    syscall_linux_vfs_fadvise64, syscall_linux_vfs_fcntl, syscall_linux_vfs_fsync,
    syscall_linux_vfs_fsync_mode, syscall_linux_vfs_sync, syscall_linux_vfs_syncfs,
};
pub(in crate::user::syscall::linux) use descriptor_ops::syscall_linux_vfs_dup;
pub(super) use descriptor_ops::{
    current_fd_exists, proc_fd_link_text, validate_memfd_reopen_flags,
};
#[cfg(test)]
use descriptor_ops::{
    duplicate_install_errno, validate_fcntl_dupfd_min, validate_syncfs_descriptor,
};

pub use notify::{
    syscall_linux_inotify_add_watch, syscall_linux_inotify_init, syscall_linux_inotify_init1,
    syscall_linux_inotify_rm_watch,
};
pub(crate) use notify::{
    Win32DirNotifyPollResult, kernel_vfs_local_dir_path, kernel_vfs_win32_dir_notify_poll,
    kernel_vfs_win32_dir_notify_wait,
};
pub(super) use notify::try_inotify_fionread;
use notify::read_inotify_vfs;

pub use open_close::{
    ServiceHandleRef, acquire_cloned_service_handle_refs,
    acquire_cloned_service_handle_refs_table, acquire_service_handle_ref,
    purge_closed_console_handles, release_all_service_handle_refs, release_closed_handle_report,
    release_closed_handles, release_service_handle_refs, release_service_handle_refs_bounded,
    service_handle_ref_for_handle, syscall_linux_vfs_close, syscall_linux_vfs_close_range,
    syscall_linux_vfs_openat, syscall_linux_vfs_openat_str,
};
pub(super) use open_close::{
    CloseMode, acquire_descriptor_ref_for_handle, call_vfs_remote_close_bounded, reopen_remote_vfs,
    retire_descriptor_handles,
};
use open_close::{
    VFS_DEVICE_ACCESS_FULL, VFS_DEVICE_ACCESS_NULL, VFS_DEVICE_ACCESS_URANDOM,
    VFS_DEVICE_ACCESS_ZERO, call_remote_vfs_open_and_check, install_remote_vfs_response,
};
#[cfg(test)]
use open_close::{
    service_handle_refs_from_handles, service_handle_refs_from_table, validate_close_range,
};

pub use read_write::{
    kernel_vfs_dup, kernel_vfs_read_user, kernel_vfs_result, kernel_vfs_write_user,
    syscall_linux_vfs_pread64, syscall_linux_vfs_pwrite64, syscall_linux_vfs_read,
    syscall_linux_vfs_write,
};
pub(in crate::user::syscall::linux) use read_write::write_win32_ui_memfd;
pub(super) use read_write::current_handle_and_rights;
use read_write::partial_or_err;

pub use vectored_io::{
    syscall_linux_vfs_preadv, syscall_linux_vfs_preadv2, syscall_linux_vfs_pwritev,
    syscall_linux_vfs_pwritev2, syscall_linux_vfs_readv, syscall_linux_vfs_writev,
};
use vectored_io::{iovecs_total_len, validate_handle_entry_for_io};
#[cfg(test)]
use vectored_io::preadv2_validate_offset_and_flags;

pub use remote_io::kernel_vfs_pread_bytes;
pub(super) use remote_io::kernel_vfs_pread_bytes_pinned;
use remote_io::{pwrite_remote_vfs_pinned, read_remote_vfs_with_pin, write_remote_vfs_with_pin};
#[cfg(test)]
use remote_io::{
    INLINE_ALIGNED_READ_BYTES, MAPPED_FILE_BULK_READ_MIN_BYTES, RegularFileReadTransport,
    RegularReadChunk, RegularReadOutput, read_remote_vfs_file_loop,
};

pub use remote_registry::call_pinned_remote_vfs_request;
pub(super) use remote_registry::RemoteVfsRefGuard;
use remote_registry::{
    acquire_remote_vfs_descriptor_ref, acquire_remote_vfs_descriptor_refs_batch,
    pin_remote_vfs_descriptor_ref, register_remote_vfs_open_description_meta,
    retire_remote_vfs_inner,
};
#[cfg(test)]
use remote_registry::{
    REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY, RemoteVfsRefRegistry, pinned_remote_vfs_fd,
    register_remote_vfs_open_description, release_remote_vfs_descriptor_ref,
};

pub use socket_io::{NetdPollOutcome, poll_netd_socket_batch};
use socket_io::{call_netd_socket_payload, read_socket_writev_payload, socket_read_with_length};

pub(in crate::user::syscall::linux) fn service_deferred_netd_refs() -> usize {
    netd_refs::service()
}

#[cfg(test)]
mod tests;
// RING3-MIGRATION-REFERENCE END: vfsd/netd fd-usercopy substrate exception.
