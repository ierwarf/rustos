//! Fd-dispatch read/write/vectored syscalls and kernel-local console/memfd/kvfs I/O.
//!
//! - **Owner:** `kernel-compat` owns fd rights validation, user-copy bounds,
//!   virtual device semantics, and vectored stepping.
//! - **Boundary:** User pointers, lengths, offsets, and iovec arrays are
//!   untrusted and checked for overflow and address-space bounds.
//! - **Lifecycle:** Pin descriptor handle and rights once per call, route local
//!   vs. remote I/O, and report partial byte counts before trailing errors.
//! - **Concurrency:** Console, memfd, kernel-VFS, and remote-VFS operations
//!   never hold the process handle-table lock across blocking I/O or copyin/out.
//! - **Failure:** Rights mismatches return `EBADF`, non-seekable positional calls
//!   return `ESPIPE`, and `iov_len` sums above `isize::MAX` return `EINVAL`.
//! - **Forbidden:** Never retry a committed write after copyout failure, skip
//!   rights checks on positional/vectored calls, or overflow cursor offsets.
//! - **Evidence:** `vfs-open-description-recovery/VfsOpenDescriptionRecovery`,
//!   `vfs_socket::tests`, and `socket_io::datagram_regression_tests`.

use super::*;

const MAX_RW_COUNT: usize = 0x7fff_f000;

#[inline]
pub(super) fn partial_or_err(completed: usize, errno: i64) -> LinuxResult<u64> {
    if completed > 0 {
        Ok(completed as u64)
    } else {
        Err(errno)
    }
}

fn current_handle_and_rights_pinned(
    fd: u64,
    need_read: bool,
    need_write: bool,
) -> Result<
    (
        multitask::KernelHandle,
        kernel_object::api::HandleRights,
        u64,
        Option<RemoteVfsRefGuard>,
    ),
    i64,
> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
        let handle = entry.handle().clone();
        let rights = entry.rights();
        let status_flags = entry.status_flags();
        if let multitask::KernelHandle::RemoteVfs(ref remote) = handle {
            if need_read && !rights.allows_read() {
                return Err(LINUX_EBADF);
            }
            if need_write && !rights.allows_write() {
                return Err(LINUX_EBADF);
            }
            if remote.kind() != multitask::RemoteVfsHandleKind::Inotify {
                let remote_id = remote.remote_id();
                let slot = pin_remote_vfs_descriptor_ref(remote_id)?;
                return Ok((
                    handle,
                    rights,
                    status_flags,
                    Some(RemoteVfsRefGuard { remote_id, slot: Some(slot) }),
                ));
            }
        }
        Ok((handle, rights, status_flags, None))
    })
    .ok_or(LINUX_EBADF)?
}

pub(in crate::user::syscall::linux::service_ops) fn current_handle_and_rights(
    fd: u64,
) -> Option<(multitask::KernelHandle, kernel_object::api::HandleRights, u64)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        Some((entry.handle().clone(), entry.rights(), entry.status_flags()))
    })
    .flatten()
}

fn read_console_fd(
    console: &multitask::ConsoleHandle,
    status_flags: u64,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    if console.stream() != multitask::ConsoleStreamKind::Input {
        return Err(LINUX_EBADF);
    }
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    let nonblocking = status_flags & linux_abi::O_NONBLOCK != 0;
    if !current_console_session_is_system() {
        return console_read_via_sessiond(user_ptr, user_len, nonblocking);
    }
    match crate::user::sysops::console::read_into_current_process(user_ptr, user_len, nonblocking) {
        Ok(0) if nonblocking => Err(LINUX_EAGAIN),
        Ok(read) => Ok(read as u64),
        Err(err) => Err(address_space_error_to_linux_errno(err)),
    }
}

fn write_console_fd(
    console: &multitask::ConsoleHandle,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    if !matches!(
        console.stream(),
        multitask::ConsoleStreamKind::Output | multitask::ConsoleStreamKind::Error
    ) {
        return Err(LINUX_EBADF);
    }
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    if !current_console_session_is_system() {
        return console_write_via_sessiond(user_ptr, user_len);
    }
    crate::user::sysops::console::write_from_current_process(user_ptr, user_len)
        .map(|written| written as u64)
        .map_err(address_space_error_to_linux_errno)
}

pub fn syscall_linux_vfs_read(fd: u64, user_ptr: u64, user_len: u64) -> u64 {
    if let Some(result) = super::super::local_fd::read(fd, user_ptr, user_len) {
        return result;
    }
    linux_result((|| {
        let (handle, rights, status_flags, pin) = current_handle_and_rights_pinned(fd, true, false)?;
        match handle {
            multitask::KernelHandle::Console(console) => {
                read_console_fd(&console, status_flags, user_ptr, user_len)
            }
            multitask::KernelHandle::InetSocket(_) => kernel_vfs_result(socket_read_with_length(
                user_len,
                || {
                    super::super::vfs_meta::syscall_linux_net6(
                        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
                        fd,
                        user_ptr,
                        user_len,
                        0,
                        0,
                        0,
                    )
                },
            )),
            multitask::KernelHandle::Memfd(mut memfd) => {
                if !rights.allows_read() {
                    return Err(LINUX_EBADF);
                }
                kernel_vfs_result(super::super::local_memfd_io::read(&mut memfd, user_ptr, user_len))
            }
            multitask::KernelHandle::Device(device)
                if device.device_id() == kernel_object::api::device::DeviceId::Input =>
            {
                if !rights.allows_read() {
                    return Err(LINUX_EBADF);
                }
                let access = match device.access_kind() {
                    kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
                    kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
                };
                kernel_vfs_result(read_input_device_via_inputd(
                    fd,
                    user_ptr,
                    user_len,
                    access,
                    status_flags,
                    crate::user::syscall::linux::broker_ops::input_broker_ops::InputReadDescription::Native(device.token_id()),
                ))
            }
            multitask::KernelHandle::KernelVfs(kv) => {
                if !rights.allows_read() {
                    return Err(LINUX_EBADF);
                }
                kvfs_read_to_user(&kv, user_ptr, user_len, None)
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if !rights.allows_read() {
                    // A write-only or O_PATH description cannot be read.
                    return Err(LINUX_EBADF);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Device {
                    match remote.device_access() {
                        access @ (INPUTD_ACCESS_NATIVE | INPUTD_ACCESS_EVDEV) => {
                            return kernel_vfs_result(read_input_device_via_inputd(
                                fd,
                                user_ptr,
                                user_len,
                                access,
                                status_flags,
                                crate::user::syscall::linux::broker_ops::input_broker_ops::InputReadDescription::Remote(remote.token_id()),
                            ));
                        }
                        access => {
                            if let Some(result) = try_read_virtual_device(access, user_ptr, user_len)
                            {
                                return result;
                            }
                        }
                    }
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Inotify {
                    return read_inotify_vfs(
                        fd,
                        remote.remote_id(),
                        remote.durable_epoch(),
                        user_ptr,
                        user_len,
                    );
                }
                read_remote_vfs_with_pin(fd, &remote, user_ptr, user_len, None, pin)
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

fn zero_fill_current_user(user_ptr: u64, user_len: u64) -> LinuxResult<u64> {
    const ZEROS: [u8; 4096] = [0u8; 4096];
    let len = usize::try_from(user_len)
        .map(|len| len.min(MAX_RW_COUNT))
        .map_err(|_| LINUX_EINVAL)?;
    let mut written = 0usize;
    while written < len {
        let chunk = (len - written).min(ZEROS.len());
        let Some(dest_ptr) = user_ptr.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EFAULT);
        };
        if let Err(errno) = write_user_bytes_as(dest_ptr, &ZEROS[..chunk]) {
            return partial_or_err(written, errno);
        }
        written += chunk;
    }
    Ok(written as u64)
}

fn try_write_virtual_device(
    access: u16,
    user_ptr: u64,
    user_len: u64,
) -> Option<LinuxResult<u64>> {
    if !matches!(
        access,
        VFS_DEVICE_ACCESS_NULL
            | VFS_DEVICE_ACCESS_URANDOM
            | VFS_DEVICE_ACCESS_ZERO
            | VFS_DEVICE_ACCESS_FULL
    ) {
        return None;
    }
    let len = match usize::try_from(user_len).map(|len| len.min(MAX_RW_COUNT)) {
        Ok(len) => len,
        Err(_) => return Some(Err(LINUX_EINVAL)),
    };
    if len > 0 {
        let mut probe = [0u8; 1];
        if let Err(errno) = read_user_bytes_as(user_ptr, &mut probe) {
            return Some(Err(errno));
        }
        if access == VFS_DEVICE_ACCESS_FULL {
            return Some(Err(LINUX_ENOSPC));
        }
    }
    Some(Ok(len as u64))
}

fn try_read_virtual_device(
    access: u16,
    user_ptr: u64,
    user_len: u64,
) -> Option<LinuxResult<u64>> {
    match access {
        VFS_DEVICE_ACCESS_NULL => {
            let Ok(len) = usize::try_from(user_len) else {
                return Some(Err(LINUX_EINVAL));
            };
            if len > 0
                && let Err(errno) = validate_user_write_as(user_ptr, 1)
            {
                return Some(Err(errno));
            }
            Some(Ok(0))
        }
        VFS_DEVICE_ACCESS_ZERO | VFS_DEVICE_ACCESS_FULL => {
            Some(zero_fill_current_user(user_ptr, user_len))
        }
        VFS_DEVICE_ACCESS_URANDOM => Some(kernel_vfs_result(
            crate::user::syscall::linux::syscalld_ops::syscall_linux_syscalld_getrandom(user_ptr, user_len, 0),
        )),
        _ => None,
    }
}

pub fn syscall_linux_vfs_pread64(fd: u64, user_ptr: u64, user_len: u64, offset: u64) -> u64 {
    linux_result((|| {
        if offset > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        if let Some(result) = super::super::local_fd::not_seekable(fd) {
            return kernel_vfs_result(result);
        }
        let (handle, rights, _, pin) = current_handle_and_rights_pinned(fd, true, false)?;
        validate_handle_entry_for_io(&handle, rights, false, true)?;
        match handle {
            multitask::KernelHandle::Memfd(memfd) => {
                let offset = usize::try_from(offset).map_err(|_| LINUX_EINVAL)?;
                kernel_vfs_result(super::super::local_memfd_io::read_at(
                    &memfd, user_ptr, user_len, offset,
                ))
            }
            multitask::KernelHandle::DeviceBuffer(buffer) => kernel_vfs_result(
                super::super::local_memfd_io::read_device_buffer_at(&buffer, user_ptr, user_len, offset),
            ),
            multitask::KernelHandle::KernelVfs(kv) => {
                kvfs_read_to_user(&kv, user_ptr, user_len, Some(offset))
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if remote.kind() == multitask::RemoteVfsHandleKind::Device
                    && let Some(result) =
                        try_read_virtual_device(remote.device_access(), user_ptr, user_len)
                {
                    return result;
                }
                read_remote_vfs_with_pin(fd, &remote, user_ptr, user_len, Some(offset), pin)
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

fn kvfs_read_to_user(
    kv: &multitask::KernelVfsHandle,
    user_ptr: u64,
    user_len: u64,
    fixed_offset: Option<u64>,
) -> LinuxResult<u64> {
    let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(kv).ok_or(LINUX_EBADF)?;
    let len = usize::try_from(user_len)
        .map(|l| l.min(MAX_RW_COUNT))
        .map_err(|_| LINUX_EINVAL)?;
    if len == 0 {
        let mut empty = [0_u8; 0];
        let _ = match fixed_offset {
            Some(off) => desc.pread(off, &mut empty)?,
            None => desc.read(&mut empty)?,
        };
        return Ok(0);
    }
    if let Some(slice) = desc.early_slice() {
        let offset = match fixed_offset {
            Some(off) => off,
            None => desc.cursor(),
        };
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= slice.len() {
            return Ok(0);
        }
        let count = len.min(slice.len() - off);
        write_user_bytes_as(user_ptr, &slice[off..off + count])?;
        if fixed_offset.is_none() {
            desc.set_cursor(offset.saturating_add(count as u64))?;
        }
        return Ok(count as u64);
    }
    let mut stack = [0_u8; 4096];
    let mut total = 0_usize;
    while total < len {
        let chunk = (len - total).min(stack.len());
        let n = match fixed_offset {
            Some(base) => desc.pread(base.saturating_add(total as u64), &mut stack[..chunk]),
            None => desc.read(&mut stack[..chunk]),
        };
        let n = match n {
            Ok(n) => n,
            Err(e) => return partial_or_err(total, e),
        };
        if n == 0 {
            break;
        }
        let Some(dst) = user_ptr.checked_add(total as u64) else {
            return partial_or_err(total, LINUX_EFAULT);
        };
        if let Err(e) = write_user_bytes_as(dst, &stack[..n]) {
            if fixed_offset.is_none() {
                if let Err(rewind) = desc.set_cursor(desc.cursor().saturating_sub(n as u64)) {
                    return partial_or_err(total, rewind);
                }
            }
            return partial_or_err(total, e);
        }
        total += n;
        if n < chunk {
            break;
        }
    }
    Ok(total as u64)
}

fn kvfs_write_from_user(
    kv: &multitask::KernelVfsHandle,
    user_ptr: u64,
    user_len: u64,
    fixed_offset: Option<u64>,
) -> LinuxResult<u64> {
    let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(kv).ok_or(LINUX_EBADF)?;
    let len = usize::try_from(user_len)
        .map(|l| l.min(MAX_RW_COUNT))
        .map_err(|_| LINUX_EINVAL)?;
    if len == 0 {
        let _ = match fixed_offset {
            Some(off) => desc.pwrite(off, &[])?,
            None => desc.write(&[])?,
        };
        return Ok(0);
    }
    let mut stack = [0_u8; 4096];
    let mut total = 0_usize;
    while total < len {
        let chunk = (len - total).min(stack.len());
        let Some(src) = user_ptr.checked_add(total as u64) else {
            return partial_or_err(total, LINUX_EFAULT);
        };
        if let Err(e) = read_user_bytes_as(src, &mut stack[..chunk]) {
            return partial_or_err(total, e);
        }
        let n = match fixed_offset {
            Some(base) => desc.pwrite(base.saturating_add(total as u64), &stack[..chunk]),
            None => desc.write(&stack[..chunk]),
        };
        let n = match n {
            Ok(n) => n,
            Err(e) => return partial_or_err(total, e),
        };
        total += n;
        if n < chunk {
            break;
        }
    }
    Ok(total as u64)
}

pub fn kernel_vfs_result(raw: u64) -> Result<u64, i64> {
    let signed = raw as i64;
    if (-4095..=-1).contains(&signed) {
        Err(-signed)
    } else {
        Ok(raw)
    }
}

pub fn kernel_vfs_dup(oldfd: u64) -> Result<u64, i64> {
    kernel_vfs_result(syscall_linux_vfs_dup(oldfd, 0, 0, VfsDupMode::Dup))
}

pub fn kernel_vfs_read_user(
    fd: u64,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
) -> Result<u64, i64> {
    let raw = match offset {
        Some(pos) => syscall_linux_vfs_pread64(fd, user_ptr, user_len, pos),
        None => syscall_linux_vfs_read(fd, user_ptr, user_len),
    };
    kernel_vfs_result(raw)
}

pub fn kernel_vfs_write_user(
    fd: u64,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
) -> Result<u64, i64> {
    let raw = match offset {
        Some(pos) => syscall_linux_vfs_pwrite64(fd, user_ptr, user_len, pos),
        None => syscall_linux_vfs_write(fd, user_ptr, user_len),
    };
    kernel_vfs_result(raw)
}

pub fn syscall_linux_vfs_write(fd: u64, user_ptr: u64, user_len: u64) -> u64 {
    if let Some(result) = super::super::local_fd::write(fd, user_ptr, user_len) {
        return result;
    }
    linux_result((|| {
        let (handle, rights, _, pin) = current_handle_and_rights_pinned(fd, false, true)?;
        match handle {
            multitask::KernelHandle::Console(console) => {
                write_console_fd(&console, user_ptr, user_len)
            }
            multitask::KernelHandle::InetSocket(_) => {
                // A compositor writing events to a client whose receive buffer is full
                // is the textbook Wayland head-of-line block - one slow client stops
                // every other client and the compositor with it, which is what
                // `V5-WAYLAND-HOL-013` names. The bound that prevents it is applied in
                // `syscall_linux_net6_with_timeout` for every socket data operation,
                // not just this one.
                kernel_vfs_result(super::super::vfs_meta::syscall_linux_net6(
                    SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                    fd,
                    user_ptr,
                    user_len,
                    0,
                    0,
                    0,
                ))
            }
            multitask::KernelHandle::Memfd(mut memfd) => {
                if !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                kernel_vfs_result(super::super::local_memfd_io::write(&mut memfd, user_ptr, user_len))
            }
            multitask::KernelHandle::KernelVfs(kv) => {
                if !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                kvfs_write_from_user(&kv, user_ptr, user_len, None)
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Inotify {
                    return Err(LINUX_ESPIPE);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Device
                    && let Some(result) =
                        try_write_virtual_device(remote.device_access(), user_ptr, user_len)
                {
                    return result;
                }
                write_remote_vfs_with_pin(fd, &remote, user_ptr, user_len, pin)
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

/// Write a prefix of a window buffer. Resolve and retain one exact Memfd
/// description: a concurrent close/reuse cannot redirect the write to a file.
pub(in crate::user::syscall::linux) fn write_win32_ui_memfd(
    fd: u64, user_ptr: u64, user_len: u64,
) -> u64 {
    linux_result((|| {
        let (handle, rights, _, _pin) = current_handle_and_rights_pinned(fd, false, true)?;
        validate_handle_entry_for_io(&handle, rights, true, true)?;
        let multitask::KernelHandle::Memfd(memfd) = handle else {
            return Err(LINUX_EBADF);
        };
        kernel_vfs_result(super::super::local_memfd_io::write_at(&memfd, user_ptr, user_len, 0))
    })())
}

pub fn syscall_linux_vfs_pwrite64(fd: u64, user_ptr: u64, user_len: u64, offset: u64) -> u64 {
    linux_result((|| {
        if offset > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        if let Some(result) = super::super::local_fd::not_seekable(fd) {
            return kernel_vfs_result(result);
        }
        let (handle, rights, _, pin) = current_handle_and_rights_pinned(fd, false, true)?;
        validate_handle_entry_for_io(&handle, rights, true, true)?;
        match handle {
            multitask::KernelHandle::Memfd(memfd) => kernel_vfs_result(
                super::super::local_memfd_io::write_at(&memfd, user_ptr, user_len, offset),
            ),
            multitask::KernelHandle::KernelVfs(kv) => {
                kvfs_write_from_user(&kv, user_ptr, user_len, Some(offset))
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if remote.kind() == multitask::RemoteVfsHandleKind::Device
                    && let Some(result) =
                        try_write_virtual_device(remote.device_access(), user_ptr, user_len)
                {
                    return result;
                }
                let len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
                if len == 0 {
                    return Ok(0);
                }
                let remote_id = remote.remote_id();
                let _pin = match pin {
                    Some(guard) => guard,
                    None => RemoteVfsRefGuard::acquire(fd, remote_id)?,
                };
                pwrite_remote_vfs_pinned(
                    fd, remote_id, user_ptr, len, offset,
                    remote.kind() == multitask::RemoteVfsHandleKind::File,
                )
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}
