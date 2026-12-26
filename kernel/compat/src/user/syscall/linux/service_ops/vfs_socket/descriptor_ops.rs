//! Descriptor duplication, `fcntl`, `/proc/<pid>/fd` links, sync, and `fadvise`.
//!
//! - **Owner:** `kernel-compat` owns fd-table flags, duplication transactions,
//!   and memfd reopen validation; `vfsd` owns remote file status and fsync.
//! - **Boundary:** User fd numbers, `dup` targets, `fcntl` commands/args, and
//!   `syncfs`/`fadvise64` arguments are untrusted.
//! - **Lifecycle:** Pin source service reference before duplicating, recheck the
//!   exact fd token on install, and retire replaced descriptions outside locks.
//! - **Concurrency:** Source reference acquisition runs before mutating the fd
//!   table; `fsync` takes the remote pin and cursor gate before RPC.
//! - **Failure:** Full table returns `EMFILE` on `dup`/`F_DUPFD*` and `EBADF`
//!   on out-of-range `dup2`/`dup3`; reserved targets return `EBUSY`.
//! - **Forbidden:** Never widen rights on reopen, commit a concurrently reused
//!   source fd, or treat `O_PATH` descriptors as `syncfs`-eligible.
//! - **Evidence:** `ipc-endpoint-ownership/IpcEndpointOwnership`,
//!   `userspace-wait-set/UserspaceWaitSet`, and `vfs_socket::tests`.

use super::*;

pub(in crate::user::syscall::linux) fn syscall_linux_vfs_dup(
    oldfd: u64,
    newfd: u64,
    flags: u64,
    mode: VfsDupMode,
) -> u64 {
    linux_result((|| {
        if matches!(mode, VfsDupMode::Dup3)
            && (oldfd == newfd || flags & !linux_abi::O_CLOEXEC != 0)
        {
            return Err(LINUX_EINVAL);
        }
        if matches!(mode, VfsDupMode::Dup2) && oldfd == newfd {
            return current_fd_exists(oldfd).then_some(oldfd).ok_or(LINUX_EBADF);
        }
        if matches!(mode, VfsDupMode::Dup2 | VfsDupMode::Dup3)
            && newfd > multitask::MAX_DYNAMIC_FD
        {
            return Err(LINUX_EBADF);
        }
        let target = match mode {
            VfsDupMode::Dup => FdDupTarget::Minimum(0),
            VfsDupMode::Dup2 | VfsDupMode::Dup3 => FdDupTarget::Exact(newfd),
        };
        let close_on_exec =
            matches!(mode, VfsDupMode::Dup3) && (flags & linux_abi::O_CLOEXEC != 0);
        duplicate_fd_transaction(oldfd, target, close_on_exec, duplicate_install_errno(mode))
    })())
}

pub(super) fn validate_fcntl_dupfd_min(arg: u64) -> LinuxResult<u64> {
    if arg > multitask::MAX_DYNAMIC_FD {
        return Err(LINUX_EINVAL);
    }
    Ok(arg)
}

fn new_vfs_fcntl_request(
    fd: u64,
    remote_id: u64,
    cmd: u64,
    arg: u64,
) -> alloc::boxed::Box<VfsIpcRequest> {
    let mut request = new_vfs_request(VFS_IPC_OP_FCNTL);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = cmd;
    request.arg1 = arg;
    request
}

fn call_vfs_fd_fcntl(fd: u64, remote_id: u64, cmd: u64, arg: u64) -> LinuxResult<u64> {
    let request = new_vfs_fcntl_request(fd, remote_id, cmd, arg);
    Ok(call_vfs_checked(&request)?.value)
}

fn fcntl_non_local(fd: u64, cmd: u64, arg: u64) -> LinuxResult<u64> {
    match cmd {
        linux_abi::F_DUPFD | linux_abi::F_DUPFD_CLOEXEC => {
            if !current_fd_exists(fd) {
                return Err(LINUX_EBADF);
            }
            let min_fd = validate_fcntl_dupfd_min(arg)?;
            duplicate_fd_transaction(
                fd,
                FdDupTarget::Minimum(min_fd),
                cmd == linux_abi::F_DUPFD_CLOEXEC,
                LINUX_EMFILE,
            )
        }
        linux_abi::F_GETFD | linux_abi::F_SETFD | linux_abi::F_GETFL | linux_abi::F_SETFL => {
            if matches!(cmd, linux_abi::F_GETFL | linux_abi::F_SETFL)
                && let Some((kv, rights)) = multitask::with_current_user_process_state(|_, _, ps| {
                    let entry = ps.handles().get_entry(fd)?;
                    match entry.handle() {
                        multitask::KernelHandle::KernelVfs(kv) => Some((kv.clone(), entry.rights())),
                        _ => None,
                    }
                })
                .flatten()
            {
                let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                if cmd == linux_abi::F_GETFL {
                    let acc = if !rights.allows_read() && !rights.allows_write() {
                        linux_abi::O_PATH
                    } else if rights.allows_read() && rights.allows_write() {
                        linux_abi::O_RDWR
                    } else if rights.allows_write() {
                        linux_abi::O_WRONLY
                    } else {
                        linux_abi::O_RDONLY
                    };
                    return Ok(acc | u64::from(desc.status_flags()));
                }
                desc.set_status_flags(arg as u32);
                let _ = multitask::with_current_user_process_state_mut(|_, _, ps| {
                    if let Some(entry) = ps.handles_mut().get_entry_mut(fd) {
                        entry.set_status_flags(arg);
                    }
                });
                return Ok(0);
            }
            if matches!(cmd, linux_abi::F_GETFL | linux_abi::F_SETFL)
                && let Some(remote) = current_remote_vfs_handle(fd)
            {
                let remote_id = remote.remote_id();
                if cmd == linux_abi::F_GETFL {
                    return call_vfs_fd_fcntl(fd, remote_id, cmd, arg);
                }
                let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
                let _cursor = acquire_vfs_cursor_gate(remote_id)?;
                let request = new_vfs_fcntl_request(fd, remote_id, cmd, arg);
                let response = call_vfs_ipc_request(&request)?;
                ensure_vfs_status(&response)?;
                let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                    if let Some(entry) = process_state.handles_mut().get_entry_mut(fd)
                        && matches!(
                            entry.handle(),
                            multitask::KernelHandle::RemoteVfs(current)
                                if current.remote_id() == remote_id
                        )
                    {
                        entry.set_status_flags(response.value);
                    }
                });
                return Ok(0);
            }
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let entry = process_state.handles_mut().get_entry_mut(fd)?;
                Some(match cmd {
                    linux_abi::F_GETFD => entry.fd_flags() as u64,
                    linux_abi::F_SETFD => {
                        entry.set_fd_flags(arg as u32);
                        0
                    }
                    linux_abi::F_GETFL => entry.status_flags(),
                    linux_abi::F_SETFL => {
                        entry.set_status_flags(arg);
                        0
                    }
                    _ => unreachable!(),
                })
            })
            .flatten()
            .ok_or(LINUX_EBADF)
        }
        _ => {
            if let Some((memfd, rights)) = current_memfd_handle_with_rights(fd) {
                return match cmd {
                    linux_abi::F_GET_SEALS => Ok(memfd.seals() as u64),
                    linux_abi::F_ADD_SEALS => {
                        if !rights.allows_write() {
                            return Err(LINUX_EPERM);
                        }
                        let seals = u32::try_from(arg).map_err(|_| LINUX_EINVAL)?;
                        memfd
                            .add_seals(seals)
                            .map_err(memfd_error_to_linux_errno)?;
                        Ok(0)
                    }
                    _ => Err(LINUX_EINVAL),
                };
            }
            if let Some(remote) = current_remote_vfs_handle(fd) {
                return call_vfs_fd_fcntl(fd, remote.remote_id(), cmd, arg);
            }
            Err(if current_fd_exists(fd) {
                LINUX_EINVAL
            } else {
                LINUX_EBADF
            })
        }
    }
}

pub fn syscall_linux_vfs_fcntl(fd: u64, cmd: u64, arg: u64) -> u64 {
    // Advisory record locks (F_GETLK/F_SETLK[W], F_OFD_*): vfsd owns the policy.
    if let Some(result) = crate::user::syscall::linux::file_lock_ops::fcntl(fd, cmd, arg) {
        return result;
    }
    // Status flags and pipe sizing live on the kernel-local open description.
    if let Some(local) = super::super::local_fd::current_local_fd(fd)
        && let Some(result) = super::super::local_fd::fcntl(&local, cmd, arg)
    {
        return result;
    }
    linux_result(fcntl_non_local(fd, cmd, arg))
}

pub(super) fn duplicate_install_errno(mode: VfsDupMode) -> i64 {
    match mode {
        VfsDupMode::Dup => LINUX_EMFILE,
        VfsDupMode::Dup2 | VfsDupMode::Dup3 => LINUX_EBADF,
    }
}

#[derive(Clone, Copy)]
enum FdDupTarget {
    Minimum(u64),
    Exact(u64),
}

struct ServiceRefGuard<'a>(Option<&'a ServiceHandleRef>);

impl<'a> ServiceRefGuard<'a> {
    fn acquire(handle_ref: Option<&'a ServiceHandleRef>) -> LinuxResult<Self> {
        if let Some(handle_ref) = handle_ref {
            acquire_service_handle_ref(handle_ref)?;
        }
        Ok(Self(handle_ref))
    }

    fn commit(mut self) {
        self.0 = None;
    }
}

impl Drop for ServiceRefGuard<'_> {
    fn drop(&mut self) {
        if let Some(handle_ref) = self.0 {
            release_service_handle_refs_bounded(core::slice::from_ref(handle_ref));
        }
    }
}

fn duplicate_fd_transaction(
    oldfd: u64,
    target: FdDupTarget,
    close_on_exec: bool,
    install_errno: i64,
) -> Result<u64, i64> {
    let source = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(oldfd).cloned()
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    let source_token = source.token();
    let source_ref = service_handle_ref_for_handle(source.handle());
    let source_guard = ServiceRefGuard::acquire(source_ref.as_ref())?;

    let (fd, replaced) = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        if process_state
            .handles()
            .get_entry(oldfd)
            .map(|entry| entry.token())
            != Some(source_token)
        {
            return Err(LINUX_EBADF);
        }
        match target {
            FdDupTarget::Minimum(min_fd) => process_state
                .handles_mut()
                .duplicate_min(oldfd, min_fd, close_on_exec)
                .map(|fd| (fd, None))
                .ok_or(install_errno),
            FdDupTarget::Exact(newfd) => {
                if process_state.handles().is_reserved(newfd) {
                    return Err(LINUX_EBUSY);
                }
                process_state
                    .handles_mut()
                    .duplicate_exact_with_replaced(oldfd, newfd, close_on_exec)
                    .map(|(fd, replaced)| {
                        (
                            fd,
                            replaced.map(|handle| process_state.defer_handle_drop_if_pinned(handle)),
                        )
                    })
                    .ok_or(install_errno)
            }
        }
    })
    .unwrap_or(Err(LINUX_EBADF))?;
    source_guard.commit();

    if let Some((replaced, release_now)) = replaced {
        crate::user::syscall::linux::file_lock_ops::note_fd_closed(&replaced);
        if release_now {
            release_closed_handles(core::iter::once(replaced));
        }
    }
    Ok(fd)
}

pub fn syscall_linux_vfs_fsync(fd: u64) -> u64 {
    syscall_linux_vfs_fsync_mode(fd, false)
}

pub fn syscall_linux_vfs_fsync_mode(fd: u64, datasync: bool) -> u64 {
    linux_unit_result((|| {
        let (handle, rights, _) = current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
        let remote = match handle {
            multitask::KernelHandle::Pipe(_)
            | multitask::KernelHandle::EventFd(_)
            | multitask::KernelHandle::SyncFile(_)
            | multitask::KernelHandle::TimerFd(_)
            | multitask::KernelHandle::Epoll(_)
            | multitask::KernelHandle::UnixSocket(_)
            | multitask::KernelHandle::InetSocket(_)
            | multitask::KernelHandle::Console(_) => return Err(LINUX_EINVAL),
            multitask::KernelHandle::KernelVfs(kv) => {
                if !rights.allows_read() && !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                if kv.kind() == multitask::RemoteVfsHandleKind::Device {
                    return Err(LINUX_EINVAL);
                }
                return Ok(());
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if !rights.allows_read() && !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Device {
                    return Err(LINUX_EINVAL);
                }
                remote
            }
            _ => return Ok(()),
        };
        let remote_id = remote.remote_id();
        let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
        let _cursor = acquire_vfs_cursor_gate(remote_id)?;
        if remote.kind() == multitask::RemoteVfsHandleKind::File {
            let current_epoch = ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD).unwrap_or(0);
            if remote.is_dirty(current_epoch) {
                let settled = settle_vfs_cursor_sync(fd, remote_id, remote.cursor())?;
                remote.mark_settled(settled, current_epoch);
            }
        }
        let mut request = new_vfs_request(VFS_IPC_OP_FSYNC);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg0 = u64::from(datasync);
        let response = call_vfs_ipc_request(&request)?;
        ensure_vfs_status(&response)
    })())
}

pub fn syscall_linux_vfs_sync() -> u64 {
    0
}

pub(super) fn validate_syncfs_descriptor(status_flags: Option<u64>) -> LinuxResult<()> {
    status_flags
        .filter(|flags| flags & linux_abi::O_PATH == 0)
        .map(|_| ())
        .ok_or(LINUX_EBADF)
}

pub fn syscall_linux_vfs_syncfs(fd: u64) -> u64 {
    // Linux fdget excludes FMODE_PATH, not ordinary read-only descriptions.
    // This is descriptor admission only; the filesystem-wide writeback
    // and error-sequence contract remains unimplemented.
    let flags = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).map(|entry| entry.status_flags())
    }).flatten();
    linux_unit_result(validate_syncfs_descriptor(flags))
}

pub fn syscall_linux_vfs_fadvise64(fd: u64, _offset: u64, len: u64, advice: u64) -> u64 {
    linux_unit_result((|| {
        let (handle, _, _) = current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
        if matches!(
            handle,
            multitask::KernelHandle::Pipe(_)
                | multitask::KernelHandle::EventFd(_)
                | multitask::KernelHandle::SyncFile(_)
                | multitask::KernelHandle::TimerFd(_)
                | multitask::KernelHandle::Epoll(_)
                | multitask::KernelHandle::UnixSocket(_)
                | multitask::KernelHandle::InetSocket(_)
        ) {
            return Err(LINUX_ESPIPE);
        }
        if (len as i64) < 0 || advice > linux_abi::POSIX_FADV_NOREUSE {
            return Err(LINUX_EINVAL);
        }
        Ok(())
    })())
}

pub(in crate::user::syscall::linux::service_ops) fn current_fd_exists(fd: u64) -> bool {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).is_some()
    })
    .unwrap_or(false)
}

/// The `readlink` text of `/proc/<own pid>/fd/<target_fd>`.
pub(in crate::user::syscall::linux::service_ops) fn proc_fd_link_text(target_fd: u64) -> Result<alloc::string::String, i64> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let Some(entry) = process_state.handles().get_entry(target_fd) else {
            return Err(LINUX_ENOENT);
        };
        Ok(match entry.handle() {
            multitask::KernelHandle::Memfd(memfd) => {
                let raw = memfd.path();
                if let Some(name) = raw
                    .strip_prefix("anon_inode:[memfd:")
                    .and_then(|s| s.strip_suffix(']'))
                {
                    alloc::format!("/memfd:{name} (deleted)")
                } else {
                    raw
                }
            }
            multitask::KernelHandle::Pipe(pipe) => alloc::format!("pipe:[{}]", pipe.inode()),
            multitask::KernelHandle::EventFd(_) => {
                alloc::string::String::from("anon_inode:[eventfd]")
            }
            multitask::KernelHandle::SyncFile(_) => alloc::string::String::from("anon_inode:[sync_file]"),
            multitask::KernelHandle::TimerFd(_) => {
                alloc::string::String::from("anon_inode:[timerfd]")
            }
            multitask::KernelHandle::Epoll(_) => {
                alloc::string::String::from("anon_inode:[eventpoll]")
            }
            multitask::KernelHandle::UnixSocket(socket) => {
                alloc::format!("socket:[{}]", socket.token_id())
            }
            multitask::KernelHandle::InetSocket(socket) => {
                alloc::format!("socket:[{}]", socket.token_id())
            }
            multitask::KernelHandle::Kcov(_) => {
                alloc::string::String::from(super::super::kcov_ops::KCOV_PATH)
            }
            multitask::KernelHandle::KernelVfs(kv) => alloc::string::String::from(kv.path()),
            multitask::KernelHandle::RemoteVfs(remote) => remote.path(),
            multitask::KernelHandle::VfsDirectory(dir) => alloc::string::String::from(dir.path()),
            multitask::KernelHandle::Console(_) => alloc::string::String::from("/dev/console0"),
            multitask::KernelHandle::DeviceBuffer(_) => {
                alloc::string::String::from("/dev/dri/card0")
            }
            multitask::KernelHandle::VirtgpuPrime(_) => {
                alloc::string::String::from("/dev/dri/renderD128")
            }
            _ => alloc::string::String::from("anon_inode:[handle]"),
        })
    })
    .unwrap_or(Err(LINUX_ENOENT))
}

pub(in crate::user::syscall::linux::service_ops) fn validate_memfd_reopen_flags(
    flags: u64,
    source_rights: kernel_object::api::handle::HandleRights,
) -> Result<bool, i64> {
    const LINUX_O_EXCL: u64 = 0o200;
    if flags & linux_abi::O_DIRECTORY != 0 {
        return Err(LINUX_ENOTDIR);
    }
    if flags & linux_abi::O_CREAT != 0 && flags & LINUX_O_EXCL != 0 {
        return Err(LINUX_EEXIST);
    }
    if flags & linux_abi::O_PATH != 0 {
        return Ok(false);
    }
    let (wants_read, wants_write) = match flags & linux_abi::O_ACCMODE {
        linux_abi::O_RDONLY => (true, false),
        linux_abi::O_WRONLY => (false, true),
        linux_abi::O_RDWR => (true, true),
        _ => return Err(LINUX_EINVAL),
    };
    if (wants_read && !source_rights.allows_read())
        || (wants_write && !source_rights.allows_write())
    {
        return Err(LINUX_EACCES);
    }
    let truncate = flags & linux_abi::O_TRUNC != 0;
    if truncate && !wants_write {
        return Err(LINUX_EACCES);
    }
    Ok(truncate)
}
