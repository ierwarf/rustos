//! Ordinary handle transport for a PE Wayland client. No Windows input, window
//! policy, Wayland object ids or pixel interpretation cross this boundary.
use rustos_user_abi::syscall::{
    WIN32_UI_CLOSE, WIN32_UI_CONNECT, WIN32_UI_MEMFD_CREATE, WIN32_UI_MEMFD_WRITE,
    WIN32_UI_PIPE, WIN32_UI_PUBLISH_EVENT, WIN32_UI_RECVMSG, WIN32_UI_RECVMSG_UNTIL,
    WIN32_UI_SENDMSG, WIN32_UI_SOCKET,
};

use crate::user::syscall::windows;

use super::{
    SyscallFrame,
    debug_ops::linux_errno,
    error_ops::*,
    linux_abi,
    service_ops::{local_fd, local_unix, vfs_socket},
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
        WIN32_UI_PUBLISH_EVENT => match windows::winsrv_publish_event(a) {
            Ok(token) => u64::from(token),
            Err(error) => wake_errno(error),
        },
        WIN32_UI_PIPE => local_fd::syscall_linux_pipe2(a, linux_abi::O_CLOEXEC),
        _ => linux_errno(LINUX_ENOSYS),
    }
}

/// `SYS_RUSTOS_WINSRV_SIGNAL`: wake the queue event the peer of socket `fd`
/// published as `token`.
pub(in crate::user::syscall) fn syscall_rustos_winsrv_signal(fd: u64, token: u64) -> u64 {
    let Ok(token) = u32::try_from(token) else {
        return linux_errno(LINUX_EINVAL);
    };
    let Some(peer_pid) = local_unix::connected_peer_pid(fd) else {
        return linux_errno(LINUX_EBADF);
    };
    match windows::winsrv_signal_event(token, peer_pid) {
        Ok(()) => 0,
        Err(error) => wake_errno(error),
    }
}

/// `SYS_RUSTOS_WINSRV_SESSION_PUBLISH`: register memfd `fd` as the session
/// section. Only the sealed `winsrvd` executable may call it.
pub(in crate::user::syscall) fn syscall_rustos_winsrv_session_publish(fd: u64) -> u64 {
    let published = crate::multitask::with_current_user_process_state(|_, _, state| {
        if state.exec_path() != rustos_user_abi::syscall::WINSRV_EXEC_PATH {
            return Err(LINUX_EPERM);
        }
        match state.handles().get_entry(fd).map(|entry| entry.handle()) {
            Some(crate::multitask::KernelHandle::Memfd(memfd)) => Ok(memfd.clone()),
            Some(_) => Err(LINUX_EINVAL),
            None => Err(LINUX_EBADF),
        }
    });
    match published {
        Some(Ok(memfd)) => {
            windows::winsrv_publish_session(memfd);
            0
        }
        Some(Err(errno)) => linux_errno(errno),
        None => linux_errno(LINUX_ESRCH),
    }
}

fn wake_errno(error: windows::WinsrvWakeError) -> u64 {
    use windows::WinsrvWakeError as E;
    linux_errno(match error {
        E::BadToken | E::NotAnEvent => LINUX_EINVAL,
        E::NotOwner => LINUX_EPERM,
        E::Gone => LINUX_ESRCH,
        E::Full => LINUX_ENOSPC,
    })
}

fn bad_fd() -> u64 {
    linux_errno(LINUX_EBADF)
}

/// `SYS_RUSTOS_WIN32_PLATFORM_PUBLISH`: publish the Windows platform profile
/// (`WINDOWS_PLATFORM_BYTES` at `ptr`, `len` bytes). Only the sealed `loaderd`
/// executable may call it, and different bytes cannot replace a published one.
pub(in crate::user::syscall) fn syscall_rustos_win32_platform_publish(ptr: u64, len: u64) -> u64 {
    use rustos_user_abi::platform::{WindowsPlatform, WINDOWS_PLATFORM_BYTES};
    let authorised = crate::multitask::with_current_user_process_state(|_, _, state| {
        // Bootstrap-spawned services record their path without the leading
        // slash, catalog-spawned ones with it.
        let publisher = rustos_user_abi::syscall::PLATFORM_PUBLISHER_EXEC_PATH;
        state.exec_path().trim_start_matches('/') == publisher.trim_start_matches('/')
    });
    match authorised {
        Some(true) => {}
        Some(false) => return linux_errno(LINUX_EPERM),
        None => return linux_errno(LINUX_ESRCH),
    }
    if len != WINDOWS_PLATFORM_BYTES as u64 {
        return linux_errno(LINUX_EINVAL);
    }
    let mut bytes = [0_u8; WINDOWS_PLATFORM_BYTES];
    if crate::user::sysops::usermem::copy_from_current_user_exact(ptr, &mut bytes).is_err() {
        return linux_errno(LINUX_EFAULT);
    }
    let Ok(platform) = WindowsPlatform::decode(&bytes) else {
        return linux_errno(LINUX_EINVAL);
    };
    match windows::publish_platform(platform) {
        Ok(()) => 0,
        Err(()) => linux_errno(LINUX_EBUSY),
    }
}
