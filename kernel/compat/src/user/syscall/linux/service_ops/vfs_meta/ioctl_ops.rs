//! `ioctl` routing, console-graph wait authority, and handle/epoll lookups.
//!
//! - **Owner:** `kernel-compat` owns fd-kind authority checks, direct display
//!   route admission, and `ioctl` dispatch; `devmgrd`/`sessiond` own policy.
//! - **Boundary:** User `ioctl` request codes, arguments, and console-graph
//!   wait requests are untrusted and validated against live handle kinds.
//! - **Lifecycle:** Route kernel-local fds, inotify/inet `FIONREAD`, direct
//!   `CONSOLE_IOCTL_WAIT_GRAPH`, and devmgrd/sessiond routes cleanly.
//! - **Concurrency:** Console-graph wait bypasses `devmgrd`'s serialized loop
//!   to avoid head-of-line blocking unrelated device ioctls.
//! - **Failure:** Missing fds return `EBADF`, wrong handle kinds return `ENOTTY`,
//!   missing `UiPolicy` returns `EPERM`, and refusal logs are rate-bounded.
//! - **Forbidden:** Never treat a shell console handle as the console device
//!   handle, forward blocking graph waits through `devmgrd`, or flood debugcon.
//! - **Evidence:** `userspace-wait-set/UserspaceWaitSet` and `vfs_meta::tests`.

use super::*;

pub fn current_memfd_handle(fd: u64) -> Option<multitask::MemfdHandle> {
    current_memfd_handle_with_rights(fd).map(|(memfd, _)| memfd)
}

pub fn current_memfd_handle_with_rights(
    fd: u64,
) -> Option<(
    multitask::MemfdHandle,
    kernel_object::api::handle::HandleRights,
)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::Memfd(memfd) => Some((memfd.clone(), entry.rights())),
            _ => None,
        }
    })
    .flatten()
}

pub fn current_epoll_handle(fd: u64) -> Option<multitask::EpollHandle> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        match process_state.handles().get(fd) {
            Some(multitask::KernelHandle::Epoll(epoll)) => Some(epoll.clone()),
            _ => None,
        }
    })
    .flatten()
}

pub fn read_linux_epoll_event(user_ptr: u64) -> Result<(u32, u64), paging::AddressSpaceError> {
    let mut bytes = [0_u8; size_of::<linux_abi::LinuxEpollEvent>()];
    usermem::copy_from_current_user_exact(user_ptr, &mut bytes)?;
    let mut event_bytes = [0_u8; 4];
    event_bytes.copy_from_slice(&bytes[0..4]);
    let mut data_bytes = [0_u8; 8];
    data_bytes.copy_from_slice(&bytes[4..12]);
    Ok((
        u32::from_le_bytes(event_bytes),
        u64::from_le_bytes(data_bytes),
    ))
}

pub fn write_linux_epoll_event(
    user_ptr: u64,
    events: u32,
    data: u64,
) -> Result<(), paging::AddressSpaceError> {
    let mut bytes = [0_u8; size_of::<linux_abi::LinuxEpollEvent>()];
    bytes[0..4].copy_from_slice(&events.to_le_bytes());
    bytes[4..12].copy_from_slice(&data.to_le_bytes());
    usermem::write_current_user_bytes(user_ptr, &bytes)
}

pub fn current_kernel_handle(fd: u64) -> Option<multitask::KernelHandle> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get(fd).cloned()
    })
    .flatten()
}

pub fn memfd_error_to_linux_errno(err: multitask::MemfdError) -> i64 {
    match err {
        multitask::MemfdError::Busy => LINUX_EBUSY,
        multitask::MemfdError::InvalidArgument => LINUX_EINVAL,
        multitask::MemfdError::NoMemory => LINUX_ENOMEM,
        multitask::MemfdError::PermissionDenied => LINUX_EACCES,
    }
}

/// Copy the caller's wait request in, hold it in the console broker until the
/// graph moves past the generation it presented, and copy the answer back.
fn console_wait_graph(arg: u64) -> Result<u64, i64> {
    let mut request =
        read_user_struct_as::<rustos_user_abi::console::ConsoleWaitGraphRequest>(arg)?;
    if request.reserved != 0 {
        return Err(LINUX_EINVAL);
    }
    request.generation = super::super::ipc_helpers::console_graph_readiness_via_sessiond(
        request.generation,
        u64::from(request.wait_ms),
    )?;
    write_user_struct_as(arg, &request)?;
    Ok(0)
}

pub fn syscall_linux_ioctl(fd: u64, request_number: u64, arg: u64) -> u64 {
    // Pipes and eventfds are kernel-local: devmgrd has nothing to route.
    if let Some(local) = super::super::local_fd::current_local_fd(fd) {
        return super::super::local_fd::ioctl(&local, request_number, arg);
    }
    #[cfg(rustos_kcov)]
    if let Some(multitask::KernelHandle::Kcov(kcov)) = current_kernel_handle(fd) {
        return super::super::kcov_ops::ioctl_kcov(&kcov, request_number, arg);
    }
    if let Some(multitask::KernelHandle::VirtgpuPrime(prime)) = current_kernel_handle(fd) {
        return super::super::sync_file::dma_buf_ioctl(&prime, request_number, arg);
    }
    if request_number == linux_abi::FIONREAD
        && let Some(result) = super::super::vfs_socket::try_inotify_fionread(fd, arg)
    {
        return result;
    }
    if request_number == linux_abi::FIONREAD
        && let Some(token) = current_kernel_handle(fd).and_then(|handle| match handle {
            multitask::KernelHandle::InetSocket(socket) => Some(socket.token_id()),
            _ => None,
        })
    {
        return linux_unit_result((|| {
            let (_, payload) = kernel_netd_raw_socket_op(
                rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL,
                fd,
                [request_number, 0, 0, 0, 0],
                &[],
                None,
            )?;
            let mut val = decode_fixed_response::<i32>(&payload)?;
            if crate::user::syscall::linux::stream_tx::enabled()
                && let Some(avail) = crate::user::syscall::linux::stream_tx::rx_avail(token)
            {
                val = val.saturating_add(i32::try_from(avail).unwrap_or(i32::MAX));
            }
            write_user_struct_as(arg, &val)
        })());
    }
    // A console-graph wait is answered by the console broker holding the reply
    // until the graph moves. Asking devmgrd to authorize and forward it would
    // park devmgrd's single serving loop for the whole wait, stalling every
    // unrelated device ioctl behind a call whose entire purpose is to block.
    // Console read, write, and per-session readiness already take this direct
    // rail for the same reason. The console handle is the authority: a caller
    // without one is refused here, before the broker is reached.
    if request_number == rustos_user_abi::console::CONSOLE_IOCTL_WAIT_GRAPH {
        return linux_result(
            console_graph_wait_authority(fd).and_then(|()| console_wait_graph(arg)),
        );
    }
    linux_result((|| {
        let route = if ioctl_is_direct_display_present(request_number)
            || ioctl_is_display_policy_request(request_number)
                && ipc_ops::current_process_has_service_capability(ServiceCapability::UiPolicy)
        {
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DIRECT
        } else {
            match ioctl_route_via_devmgrd(fd, request_number) {
                Ok(route) => route,
                Err(_) if !ipc_ops::service_registered(linux_abi::IPC_SERVICE_DEVMGRD) => {
                    rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DIRECT
                }
                Err(errno) => return Err(errno),
            }
        };
        match route {
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY => {
                if !current_kernel_handle(fd).is_some_and(|handle| is_console_handle(&handle)) {
                    return Err(LINUX_ENOTTY);
                }
                ioctl_tty_via_sessiond(fd, request_number, arg)
            }
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DEVMGRD
            | rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT => {
                ioctl_device_via_devmgrd(fd, request_number, arg)
            }
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DIRECT => {
                crate::user::sysops::device::ioctl_current_process_fd(fd, request_number, arg)
                    .map_err(crate::user::syscall::linux::broker_ops::device_sysop_error_to_linux_errno)
            }
            _ => Err(LINUX_EINVAL),
        }
    })())
}

pub(super) fn is_console_handle(handle: &multitask::KernelHandle) -> bool {
    matches!(handle, multitask::KernelHandle::Console(_))
}

/// True for a handle opened on the console *device*, which is what a process
/// that serves the console gets from `open(CONSOLE_PATH)`.
///
/// This is deliberately not [`is_console_handle`]. That one is true only for a
/// process's own stdin/stdout/stderr, the handles a shell holds for its single
/// session; the compositor never has one, because it reaches the console as a
/// device. Guarding a compositor-only call with the shell's handle kind is how
/// the graph wait came to fail `ENOTTY` on every call it ever received.
fn is_console_device_handle(handle: &multitask::KernelHandle) -> bool {
    matches!(handle, multitask::KernelHandle::Device(device)
        if device.device_id() == crate::io::device::DeviceId::Console)
}

/// Identifies the handle kind behind an fd, for refusal diagnostics only.
///
/// The milestone log carries integers, not strings, so a refusal reports which
/// kind it actually found rather than only that it found the wrong one. Naming
/// the kind is the whole diagnostic: the guard that failed here was rejecting
/// a handle nobody had yet established the kind of.
fn kernel_handle_kind_code(handle: &multitask::KernelHandle) -> u64 {
    match handle {
        multitask::KernelHandle::Console(_) => rustos_user_abi::handle_kind::HANDLE_KIND_CONSOLE,
        multitask::KernelHandle::Device(_) => rustos_user_abi::handle_kind::HANDLE_KIND_DEVICE,
        multitask::KernelHandle::Epoll(_) => rustos_user_abi::handle_kind::HANDLE_KIND_EPOLL,
        multitask::KernelHandle::InetSocket(_) => rustos_user_abi::handle_kind::HANDLE_KIND_INET_SOCKET,
        multitask::KernelHandle::Memfd(_) => rustos_user_abi::handle_kind::HANDLE_KIND_MEMFD,
        multitask::KernelHandle::KernelVfs(_) => {
            rustos_user_abi::handle_kind::HANDLE_KIND_KERNEL_VFS
        }
        multitask::KernelHandle::RemoteVfs(_) => rustos_user_abi::handle_kind::HANDLE_KIND_REMOTE_VFS,
        multitask::KernelHandle::UnixSocket(_) => {
            rustos_user_abi::handle_kind::HANDLE_KIND_SOCKET
        }
        multitask::KernelHandle::VfsDirectory(_) => rustos_user_abi::handle_kind::HANDLE_KIND_VFS_DIRECTORY,
        multitask::KernelHandle::DisplaySurface(_) => rustos_user_abi::handle_kind::HANDLE_KIND_DISPLAY_SURFACE,
        multitask::KernelHandle::DeviceBuffer(_) => rustos_user_abi::handle_kind::HANDLE_KIND_DEVICE_BUFFER,
        multitask::KernelHandle::VirtgpuPrime(_) => rustos_user_abi::handle_kind::HANDLE_KIND_VIRTGPU_PRIME,
        multitask::KernelHandle::Pipe(_) => rustos_user_abi::handle_kind::HANDLE_KIND_PIPE,
        multitask::KernelHandle::EventFd(_) => rustos_user_abi::handle_kind::HANDLE_KIND_EVENTFD,
        multitask::KernelHandle::SyncFile(_) => rustos_user_abi::handle_kind::HANDLE_KIND_SYNC_FILE,
        multitask::KernelHandle::TimerFd(_) => rustos_user_abi::handle_kind::HANDLE_KIND_TIMERFD,
        multitask::KernelHandle::Kcov(_) => rustos_user_abi::handle_kind::HANDLE_KIND_MEMFD,
        multitask::KernelHandle::Job(_) => rustos_user_abi::handle_kind::HANDLE_KIND_JOB,
    }
}

const CONSOLE_GRAPH_REFUSAL_NO_HANDLE: u64 = 1;
const CONSOLE_GRAPH_REFUSAL_WRONG_HANDLE_KIND: u64 = 2;
const CONSOLE_GRAPH_REFUSAL_NO_CAPABILITY: u64 = 3;

/// May this caller wait on the console graph?
///
/// The refusals are deliberately distinguishable, and a refused wait is
/// reported rather than merely returned. The single caller of this rail turns
/// a failed wait into a polling fallback, so a refusal that says nothing here
/// is indistinguishable from an idle console at every layer above - which is
/// exactly how a rail that had never once answered went unnoticed while the
/// compositor polled the broker roughly two hundred times a second.
fn console_graph_wait_authority(fd: u64) -> Result<(), i64> {
    let Some(handle) = current_kernel_handle(fd) else {
        report_console_graph_wait_refusal(CONSOLE_GRAPH_REFUSAL_NO_HANDLE, 0);
        return Err(LINUX_EBADF);
    };
    if !is_console_device_handle(&handle) {
        report_console_graph_wait_refusal(
            CONSOLE_GRAPH_REFUSAL_WRONG_HANDLE_KIND,
            kernel_handle_kind_code(&handle),
        );
        return Err(LINUX_ENOTTY);
    }
    // The graph is every session at once, which is the display policy owner's
    // subject and no single session's. A shell holds a console handle for its
    // own session and is served by the per-session readiness subject instead.
    if !ipc_ops::current_process_has_service_capability(
        ServiceCapability::UiPolicy,
    ) {
        report_console_graph_wait_refusal(CONSOLE_GRAPH_REFUSAL_NO_CAPABILITY, 0);
        return Err(LINUX_EPERM);
    }
    Ok(())
}

/// Reports the first few graph-wait refusals, then falls silent. A refusal
/// repeats at the caller's polling rate, so this must never be unbounded.
///
/// `arg0` carries the refusing process, `arg1` packs the reason in its high
/// half and, for a wrong handle kind, the kind that was actually found in its
/// low half.
fn report_console_graph_wait_refusal(reason: u64, handle_kind: u64) {
    use core::sync::atomic::{AtomicU64, Ordering};
    const REPORTED_REFUSAL_BUDGET: u64 = 4;
    // ORDERING: Relaxed is exact; this counter owns diagnostics only.
    static REPORTED_REFUSALS: AtomicU64 = AtomicU64::new(0);
    if REPORTED_REFUSALS.fetch_add(1, Ordering::Relaxed) >= REPORTED_REFUSAL_BUDGET {
        return;
    }
    let process_id = multitask::current_user_snapshot()
        .map(|snapshot| snapshot.process_id())
        .unwrap_or(0);
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "console-graph-wait-refused",
        process_id,
        (reason << 32) | (handle_kind & 0xffff_ffff),
    );
}

pub(super) fn ioctl_is_direct_display_present(request_number: u64) -> bool {
    rustos_user_abi::device::display_ioctl_is_present_path(request_number)
}

pub(super) fn ioctl_is_display_policy_request(request_number: u64) -> bool {
    rustos_user_abi::device::display_ioctl_is_known(request_number)
}
