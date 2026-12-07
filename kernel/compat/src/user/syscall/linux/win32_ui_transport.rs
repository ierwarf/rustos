//! Ordinary handle transport for a PE Wayland client. No Windows input, window
//! policy, Wayland object ids or pixel interpretation cross this boundary.
use rustos_user_abi::syscall::{
    WIN32_UI_CLOSE, WIN32_UI_CONNECT, WIN32_UI_MEMFD_CREATE, WIN32_UI_MEMFD_WRITE,
    WIN32_UI_RECVMSG, WIN32_UI_RECVMSG_UNTIL, WIN32_UI_SENDMSG, WIN32_UI_SOCKET,
};

use super::{
    SyscallFrame,
    debug_ops::linux_errno,
    error_ops::*,
    linux_abi,
    service_ops::{local_unix, vfs_socket},
};

pub(in crate::user::syscall) fn dispatch_win32_ui(frame: &SyscallFrame) -> u64 {
    let (a, b, c) = (frame.rsi, frame.rdx, frame.r10);
    match frame.rdi {
        WIN32_UI_SOCKET => local_unix::syscall_linux_unix_socket(
            linux_abi::SOCK_STREAM | linux_abi::SOCK_CLOEXEC,
            0,
        ),
        WIN32_UI_CONNECT => local_unix::try_connect(a, b, c).unwrap_or_else(bad_fd),
        WIN32_UI_SENDMSG => {
            local_unix::try_sendmsg(a, b, linux_abi::MSG_NOSIGNAL).unwrap_or_else(bad_fd)
        }
        WIN32_UI_RECVMSG => {
            local_unix::try_recvmsg(a, b, linux_abi::MSG_CMSG_CLOEXEC).unwrap_or_else(bad_fd)
        }
        WIN32_UI_RECVMSG_UNTIL => local_unix::try_recvmsg_until(
            a,
            b,
            linux_abi::MSG_CMSG_CLOEXEC,
            Some(crate::arch::rtc::Deadline::at_monotonic_nanos(c)),
        )
        .unwrap_or_else(bad_fd),
        WIN32_UI_MEMFD_CREATE => {
            super::syscalld_ops::syscall_linux_memfd_create(a, linux_abi::MFD_CLOEXEC)
        }
        WIN32_UI_MEMFD_WRITE => vfs_socket::write_win32_ui_memfd(a, b, c),
        WIN32_UI_CLOSE => vfs_socket::syscall_linux_vfs_close(a),
        _ => linux_errno(LINUX_ENOSYS),
    }
}

fn bad_fd() -> u64 {
    linux_errno(LINUX_EBADF)
}
