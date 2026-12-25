//! Vectored VFS/socket I/O syscalls and handle rights/seekability validation.
//!
//! - **Owner:** `kernel-compat` owns handle-entry I/O admission, `iovec` bounds,
//!   and sequential/positional vectored stepping across local and remote fds.
//! - **Boundary:** User `iovec` pointers, counts, lengths, offsets, and `RWF_*`
//!   flags are untrusted and validated against `isize::MAX` and `i64::MAX`.
//! - **Lifecycle:** Validate fd rights and seekability once, gather bounded
//!   local/socket payloads, and step per-iovec while preserving partial counts.
//! - **Concurrency:** Releases local fd handles before falling back to per-iovec
//!   syscalls; never holds handle-table locks across user copies or IPC.
//! - **Failure:** Rights mismatches return `EBADF`, non-seekable positional calls
//!   return `ESPIPE`, unsupported `RWF_*` flags return `EOPNOTSUPP`, and short
//!   or failing steps return the exact prefix copied so far.
//! - **Forbidden:** Never split a datagram `writev`, overflow `iov_len` sums, or
//!   skip `O_PATH`/write-only rights checks on vectored paths.
//! - **Evidence:** `vfs_socket::tests` and `socket_io::datagram_regression_tests`.

use super::*;

pub(super) fn validate_handle_entry_for_io(
    handle: &multitask::KernelHandle,
    rights: kernel_object::api::HandleRights,
    write: bool,
    seek: bool,
) -> LinuxResult<()> {
    match handle {
        multitask::KernelHandle::Pipe(pipe) => {
            let expected = if write {
                kernel_ps::api::PipeRole::Write
            } else {
                kernel_ps::api::PipeRole::Read
            };
            if pipe.role() != expected {
                return Err(LINUX_EBADF);
            }
            if seek {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::EventFd(_)
        | multitask::KernelHandle::SyncFile(_)
        | multitask::KernelHandle::TimerFd(_)
        | multitask::KernelHandle::UnixSocket(_)
        | multitask::KernelHandle::InetSocket(_) => {
            if seek {
                Err(LINUX_ESPIPE)
            } else {
                Ok(())
            }
        }
        multitask::KernelHandle::Console(console) => {
            let readable = console.stream() == multitask::ConsoleStreamKind::Input;
            if write == readable {
                return Err(LINUX_EBADF);
            }
            if seek {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::Epoll(_) => Err(if seek { LINUX_ESPIPE } else { LINUX_EBADF }),
        multitask::KernelHandle::KernelVfs(_) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if allowed { Ok(()) } else { Err(LINUX_EBADF) }
        }
        multitask::KernelHandle::RemoteVfs(remote) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if !allowed {
                return Err(LINUX_EBADF);
            }
            if (seek || write) && remote.kind() == multitask::RemoteVfsHandleKind::Inotify {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::Memfd(_) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if allowed { Ok(()) } else { Err(LINUX_EBADF) }
        }
        multitask::KernelHandle::Device(_) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if !allowed {
                return Err(LINUX_EBADF);
            }
            if seek {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::DeviceBuffer(_) => {
            if !write && rights.allows_read() {
                Ok(())
            } else {
                Err(LINUX_EBADF)
            }
        }
        _ => Err(LINUX_EBADF),
    }
}

fn validate_vectored_fd(fd: u64, write: bool, seek: bool) -> LinuxResult<()> {
    let (handle, rights, _) = current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
    validate_handle_entry_for_io(&handle, rights, write, seek)
}

fn vectored_positional_rw(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    offset: u64,
    write: bool,
    step: impl FnMut(u64, u64, u64, Option<u64>) -> u64,
) -> LinuxResult<u64> {
    if offset > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    validate_vectored_fd(fd, write, true)?;
    vectored_io_at(fd, iov_ptr, iovcnt, Some(offset), step)
}

pub fn syscall_linux_vfs_readv(fd: u64, iov_ptr: u64, iovcnt: u64) -> u64 {
    linux_result((|| {
        validate_vectored_fd(fd, false, false)?;
        vectored_io_at(fd, iov_ptr, iovcnt, None, |fd, ptr, len, _| {
            syscall_linux_vfs_read(fd, ptr, len)
        })
    })())
}

pub fn syscall_linux_vfs_preadv(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> u64 {
    linux_result(vectored_positional_rw(
        fd,
        iov_ptr,
        iovcnt,
        offset,
        false,
        |fd, ptr, len, pos| syscall_linux_vfs_pread64(fd, ptr, len, pos.unwrap_or(offset)),
    ))
}

pub fn syscall_linux_vfs_pwritev(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> u64 {
    linux_result(vectored_positional_rw(
        fd,
        iov_ptr,
        iovcnt,
        offset,
        true,
        |fd, ptr, len, pos| syscall_linux_vfs_pwrite64(fd, ptr, len, pos.unwrap_or(offset)),
    ))
}

pub(super) fn preadv2_validate_offset_and_flags(pos_l: u64, flags: u64) -> Result<Option<u64>, i64> {
    const ACCEPTED_RWF_FLAGS: u64 = linux_abi::RWF_HIPRI
        | linux_abi::RWF_DSYNC
        | linux_abi::RWF_SYNC
        | linux_abi::RWF_NOWAIT
        | linux_abi::RWF_APPEND;
    if flags & !ACCEPTED_RWF_FLAGS != 0 {
        return Err(LINUX_EOPNOTSUPP);
    }
    if pos_l == u64::MAX {
        Ok(None)
    } else if pos_l > i64::MAX as u64 {
        Err(LINUX_EINVAL)
    } else {
        Ok(Some(pos_l))
    }
}

pub fn syscall_linux_vfs_preadv2(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    pos_l: u64,
    _pos_h: u64,
    flags: u64,
) -> u64 {
    linux_result((|| {
        match preadv2_validate_offset_and_flags(pos_l, flags)? {
            Some(pos) => kernel_vfs_result(syscall_linux_vfs_preadv(fd, iov_ptr, iovcnt, pos)),
            None => kernel_vfs_result(syscall_linux_vfs_readv(fd, iov_ptr, iovcnt)),
        }
    })())
}

pub fn syscall_linux_vfs_pwritev2(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    pos_l: u64,
    _pos_h: u64,
    flags: u64,
) -> u64 {
    linux_result((|| {
        match preadv2_validate_offset_and_flags(pos_l, flags)? {
            Some(pos) => kernel_vfs_result(syscall_linux_vfs_pwritev(fd, iov_ptr, iovcnt, pos)),
            None => kernel_vfs_result(syscall_linux_vfs_writev(fd, iov_ptr, iovcnt)),
        }
    })())
}

pub fn syscall_linux_vfs_writev(fd: u64, iov_ptr: u64, iovcnt: u64) -> u64 {
    linux_result((|| {
        if let Some(snapshot) = super::super::vfs_meta::snapshot_socket(fd) {
            let bytes = read_socket_writev_payload(iov_ptr, iovcnt, snapshot.is_datagram())?;
            if snapshot.is_datagram() && iovcnt != 0 {
                let sent = call_netd_socket_payload(
                    &snapshot,
                    fd,
                    SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                    &bytes,
                )?;
                return if sent == bytes.len() as u64 {
                    Ok(sent)
                } else {
                    Err(LINUX_EIO)
                };
            }
            if bytes.is_empty() {
                return Ok(0);
            }
            let mut written = 0usize;
            while written < bytes.len() {
                let chunk = &bytes[written..];
                let count = match call_netd_socket_payload(
                    &snapshot,
                    fd,
                    SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                    chunk,
                ) {
                    Ok(count) => count as usize,
                    Err(errno) => return partial_or_err(written, errno),
                };
                if count == 0 {
                    break;
                }
                written = written.saturating_add(count);
            }
            return Ok(written as u64);
        }
        validate_vectored_fd(fd, true, false)?;
        if let Some(local) = super::super::local_fd::current_local_fd(fd) {
            match local {
                super::super::local_fd::LocalFd::UnixSocket(ref sock) => {
                    let iovecs = super::super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
                    let total = iovecs_total_len(&iovecs)?;
                    if sock.socket_type() != kernel_ps::api::UnixSocketType::Stream
                        && total > super::super::local_unix::MAX_UNIX_IO_BYTES
                    {
                        return Err(LINUX_EMSGSIZE);
                    }
                    if total == 0 {
                        return Ok(0);
                    }
                    if total <= 4096 {
                        let mut stack = [0_u8; 4096];
                        gather_iovecs_into(&iovecs, &mut stack[..total])?;
                        return super::super::local_fd::write_pinned_local(&local, &stack[..total])
                            .map(|n| n as u64);
                    }
                    if total <= super::super::local_unix::MAX_UNIX_IO_BYTES {
                        let payload = super::super::vfs_meta::read_iovec_prefix_with_mode(
                            &iovecs,
                            total,
                            super::super::vfs_meta::UserCopyMode::AddressSpace,
                        )?;
                        return super::super::local_fd::write_pinned_local(&local, &payload)
                            .map(|n| n as u64);
                    }
                    drop(local);
                    return vectored_io_with_iovecs(fd, iovecs, None, |f, p, l, _| {
                        syscall_linux_vfs_write(f, p, l)
                    });
                }
                super::super::local_fd::LocalFd::Pipe(_) => {
                    let iovecs = super::super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
                    let total = iovecs_total_len(&iovecs)?;
                    if total == 0 {
                        return Ok(0);
                    }
                    if total <= kernel_ps::api::PIPE_BUF {
                        let mut stack = [0_u8; kernel_ps::api::PIPE_BUF];
                        gather_iovecs_into(&iovecs, &mut stack[..total])?;
                        return super::super::local_fd::write_pinned_local(&local, &stack[..total])
                            .map(|n| n as u64);
                    }
                    drop(local);
                    return vectored_io_with_iovecs(fd, iovecs, None, |f, p, l, _| {
                        syscall_linux_vfs_write(f, p, l)
                    });
                }
                super::super::local_fd::LocalFd::EventFd(_)
                | super::super::local_fd::LocalFd::SyncFile(_)
                | super::super::local_fd::LocalFd::TimerFd(_) => {}
            }
        }
        vectored_io_at(fd, iov_ptr, iovcnt, None, |f, p, l, _| {
            syscall_linux_vfs_write(f, p, l)
        })
    })())
}

fn gather_iovecs_into(iovecs: &[linux_abi::LinuxIovec], dest: &mut [u8]) -> LinuxResult<()> {
    let mut offset = 0usize;
    for iov in iovecs {
        if offset >= dest.len() {
            break;
        }
        let len = usize::try_from(iov.iov_len)
            .map_err(|_| LINUX_EINVAL)?
            .min(dest.len() - offset);
        if len == 0 {
            continue;
        }
        read_user_bytes_as(iov.iov_base, &mut dest[offset..offset + len])?;
        offset += len;
    }
    Ok(())
}

pub(super) fn iovecs_total_len(iovecs: &[linux_abi::LinuxIovec]) -> LinuxResult<usize> {
    let mut total = 0_usize;
    for iov in iovecs {
        total = total
            .checked_add(usize::try_from(iov.iov_len).map_err(|_| LINUX_EINVAL)?)
            .filter(|total| *total <= isize::MAX as usize)
            .ok_or(LINUX_EINVAL)?;
    }
    Ok(total)
}

fn vectored_io_at(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    current_offset: Option<u64>,
    step: impl FnMut(u64, u64, u64, Option<u64>) -> u64,
) -> LinuxResult<u64> {
    let iovecs = super::super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
    vectored_io_with_iovecs(fd, iovecs, current_offset, step)
}

fn vectored_io_with_iovecs(
    fd: u64,
    iovecs: Vec<linux_abi::LinuxIovec>,
    mut current_offset: Option<u64>,
    mut step: impl FnMut(u64, u64, u64, Option<u64>) -> u64,
) -> LinuxResult<u64> {
    if iovecs_total_len(&iovecs)? == 0 {
        return Ok(0);
    }
    let mut total = 0_usize;
    for iov in iovecs {
        let mut done_for_iov = 0_u64;
        while done_for_iov < iov.iov_len {
            let Some(chunk_ptr) = iov.iov_base.checked_add(done_for_iov) else {
                return partial_or_err(total, LINUX_EFAULT);
            };
            let chunk_len = iov.iov_len - done_for_iov;
            if let Some(pos) = current_offset
                && pos > i64::MAX as u64
            {
                return partial_or_err(total, LINUX_EOVERFLOW);
            }
            let result = match kernel_vfs_result(step(fd, chunk_ptr, chunk_len, current_offset)) {
                Ok(count) => count,
                Err(errno) => return partial_or_err(total, errno),
            };
            if result == 0 {
                return Ok(total as u64);
            }
            let step_bytes = usize::try_from(result).map_err(|_| LINUX_EINVAL)?;
            total = total.checked_add(step_bytes).ok_or(LINUX_EINVAL)?;
            if let Some(pos) = &mut current_offset {
                let Some(next) = pos.checked_add(result) else {
                    return partial_or_err(total, LINUX_EOVERFLOW);
                };
                *pos = next;
            }
            done_for_iov = done_for_iov.checked_add(result).ok_or(LINUX_EINVAL)?;
            if result < chunk_len {
                return Ok(total as u64);
            }
        }
    }
    Ok(total as u64)
}
