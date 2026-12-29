//! Linux VFS metadata, path mutation, `ioctl`, and `netd` socket offload hub.
//!
//! - **Owner:** `kernel-compat` owns fd validation, caching stamps, `ioctl`
//!   authority, and user-copy wire framing; `vfsd`/`netd`/`devmgrd` own policy.
//! - **Boundary:** All user paths, buffers, iovecs, ioctl requests, and service
//!   replies are untrusted and validated in their owning submodules.
//! - **Lifecycle:** Re-exports the cohesive `vfs_meta::*` submodules without
//!   changing external or test module paths.
//! - **Concurrency:** Submodules separate handle-table/cache lookups from
//!   blocking service IPC and keep deadlines immutable across retries.
//! - **Failure:** Explicit Linux errno returns across all boundaries with zero
//!   production panics on untrusted input.
//! - **Forbidden:** No policy shortcuts moved into Ring0, no silent fallback
//!   after unknown byte-moving timeouts, and no raw transfer byte reinterpretation.
//! - **Evidence:** `ipc-handle-transfer/IpcHandleTransfer`,
//!   `ipc-transfer-authority/IpcTransferAuthority`, and
//!   `netd-deferred-reply/NetdDeferredReply`.

use super::*;

mod inet_datagram;
mod ioctl_ops;
mod net_dispatch;
mod net_fastpath;
mod net_wire;
mod path_ops;
mod seek_dir;
mod stat_ops;

pub use ioctl_ops::{
    current_epoll_handle, current_kernel_handle, current_memfd_handle,
    current_memfd_handle_with_rights, memfd_error_to_linux_errno, read_linux_epoll_event,
    syscall_linux_ioctl, write_linux_epoll_event,
};
#[cfg(test)]
use ioctl_ops::{
    ioctl_is_direct_display_present, ioctl_is_display_policy_request, is_console_handle,
};

pub use net_dispatch::{syscall_linux_net4, syscall_linux_net6, syscall_linux_net6_with_timeout};
pub(crate) use net_dispatch::{kernel_netd_poll_fd, kernel_netd_raw_socket_op};
pub(super) use net_dispatch::{
    NETD_NANOS_PER_MILLI, STREAM_BREAK_ABANDONED_IN_FLIGHT, current_fd_allows_write,
    netd_deadline_after_class, netd_deadline_after_ms, netd_deadline_remaining_ms,
    netd_deadline_remaining_ms_at, netd_monotonic_nanos, netd_nonblocking_stream_reply_limit_ms,
    netd_socket_write_bytes, record_stream_break_fields, socket_op_moves_stream_bytes,
};

use net_fastpath::{
    inet_projection, try_compact_udp_sendto, try_stream_recv, try_stream_recvmsg, try_stream_send,
    try_stream_sendmsg, try_udp_receive, try_udp_send,
};

pub(super) use net_wire::{
    SocketSnapshot, UserCopyMode, consume_netd_release_payload_header,
    copy_iovec_prefix_with_mode, iovec_payload_total_len, missing_socket_snapshot_errno,
    read_current_iovecs_inline_with_mode, read_current_iovecs_payload,
    read_current_iovecs_with_mode, read_iovec_prefix_with_mode, snapshot_socket,
    write_current_sockaddr_payload, write_iovec_payload_with_mode, write_msghdr_name,
    write_sockaddr_payload_with_mode, write_sockopt_payload,
};
use net_wire::{
    consume_netd_response_payload, populate_netd_request_payload, populate_netd_socket_token,
    read_current_iovec_payload, write_current_iovec_payload, write_current_sockopt_payload,
};
#[cfg(test)]
use net_wire::sendmsg_data_capacity;

pub use path_ops::{
    syscall_linux_vfs_chdir, syscall_linux_vfs_fchdir, syscall_linux_vfs_fstatfs,
    syscall_linux_vfs_ftruncate, syscall_linux_vfs_getcwd, syscall_linux_vfs_mkdir,
    syscall_linux_vfs_mount, syscall_linux_vfs_renameat2, syscall_linux_vfs_statfs,
    syscall_linux_vfs_symlinkat, syscall_linux_vfs_truncate, syscall_linux_vfs_umount2,
    syscall_linux_vfs_unlinkat,
};
pub(crate) use path_ops::{
    kernel_vfs_fstatfs, kernel_vfs_mkdir_path, kernel_vfs_rename_paths, kernel_vfs_renameat2,
    kernel_vfs_statfs_path, kernel_vfs_unlink_path,
};

pub use seek_dir::{syscall_linux_vfs_getdents64, syscall_linux_vfs_lseek};
pub(crate) use seek_dir::{kernel_vfs_ensure_shared_memfd, kernel_vfs_getdents_raw};
#[cfg(test)]
use seek_dir::{checked_local_seek, install_positioned_dir_page};

pub use stat_ops::{
    kernel_vfs_fstat, kernel_vfs_is_directory, kernel_vfs_remote_kind, kernel_vfs_statx_path,
    syscall_linux_vfs_access, syscall_linux_vfs_fstat, syscall_linux_vfs_newfstatat,
    syscall_linux_vfs_readlinkat, syscall_linux_vfs_statx, syscall_linux_vfs_statx_str,
};
pub(super) use stat_ops::remote_fstat_bytes;

#[cfg(test)]
mod tests;
