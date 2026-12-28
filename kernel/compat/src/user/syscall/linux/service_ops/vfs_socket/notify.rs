//! `inotify` descriptor syscalls and Win32 directory-change notification polling.
//!
//! - **Owner:** `kernel-compat` owns waitset arm/recheck blocking and local tmpfs
//!   inotify dispatch; `vfsd` owns remote filesystem watch queues.
//! - **Boundary:** User watch masks, pathnames, event buffer lengths, and `vfsd`
//!   generation/payload replies are untrusted and bounded.
//! - **Lifecycle:** Validate handle kind, pin remote description across RPC and
//!   wait loops, and unregister waiter guards on every return path.
//! - **Concurrency:** Blocking waits use check-register-recheck-arm-recheck
//!   against both waitset and tmpfs inotify generations without polling loops.
//! - **Failure:** Nonblocking empty reads return `EAGAIN`, unmasked signals
//!   return `EINTR`, and short inotify buffers return `EINVAL`.
//! - **Forbidden:** Never block without rechecking generation after arming,
//!   leak waiter registrations on early return, or accept non-inotify/dir fds.
//! - **Evidence:** `userspace-wait-set/UserspaceWaitSet`.

use super::*;

pub fn syscall_linux_inotify_init() -> u64 {
    syscall_linux_inotify_init1(0)
}

pub fn syscall_linux_inotify_init1(flags: u64) -> u64 {
    linux_result((|| {
        if flags & !(linux_abi::IN_NONBLOCK | linux_abi::IN_CLOEXEC) != 0 {
            return Err(LINUX_EINVAL);
        }
        let mut request = new_vfs_request(VFS_IPC_OP_INOTIFY_INIT);
        request.arg0 = flags;
        request.arg3 = mint_service_object_id();
        let (response, epoch) = call_remote_vfs_open_and_check(&request, request.arg3)
            .inspect_err(|&errno| {
                if errno == LINUX_EIO {
                    log_unexpected_inotify_errno(flags, errno);
                }
            })?;
        let open_flags = linux_abi::O_RDONLY | (flags & (linux_abi::O_NONBLOCK | linux_abi::O_CLOEXEC));
        install_remote_vfs_response(response, request.arg3, open_flags, false, epoch)
            .inspect_err(|&errno| {
                if errno == LINUX_EIO {
                    log_unexpected_inotify_errno(flags, errno);
                }
            })
    })())
}

fn log_unexpected_inotify_errno(flags: u64, errno: i64) {
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
        crate::debug::write_debugcon_only_line(
            alloc::format!("fuzz-oracle: unexpected errno op=inotify_init1 flags={flags:#x} errno={errno}")
                .as_bytes(),
        );
    }
}

fn current_inotify_handle(fd: u64) -> LinuxResult<multitask::RemoteVfsHandle> {
    let Some(remote) = current_remote_vfs_handle(fd) else {
        return Err(if current_fd_exists(fd) { LINUX_EINVAL } else { LINUX_EBADF });
    };
    if remote.kind() != multitask::RemoteVfsHandleKind::Inotify {
        return Err(LINUX_EINVAL);
    }
    Ok(remote)
}

pub fn syscall_linux_inotify_add_watch(fd: u64, pathname: u64, mask: u64) -> u64 {
    linux_result((|| {
        let remote = current_inotify_handle(fd)?;
        let mask_u32 = mask as u32;
        if (mask_u32 & (linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE))
            == (linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE)
        {
            return Err(LINUX_EINVAL);
        }
        let allowed = linux_abi::IN_ALL_EVENTS
            | linux_abi::IN_UNMOUNT
            | linux_abi::IN_Q_OVERFLOW
            | linux_abi::IN_IGNORED
            | linux_abi::IN_ONLYDIR
            | linux_abi::IN_DONT_FOLLOW
            | linux_abi::IN_EXCL_UNLINK
            | linux_abi::IN_MASK_CREATE
            | linux_abi::IN_MASK_ADD
            | linux_abi::IN_ISDIR
            | linux_abi::IN_ONESHOT;
        if mask_u32 & !allowed != 0 || mask_u32 & linux_abi::IN_ALL_EVENTS == 0 {
            return Err(LINUX_EINVAL);
        }
        let path = copy_current_user_path(pathname, VFS_IPC_PATH_CAPACITY)?;
        let epoch = remote.durable_epoch();
        if let Some(local) = crate::user::syscall::linux::kernel_vfs::try_inotify_add_watch(
            epoch,
            remote.remote_id(),
            i64::from(linux_abi::AT_FDCWD),
            &path,
            mask_u32,
        ) {
            return local.map(|wd| wd as u64);
        }
        let mut request = new_vfs_request(VFS_IPC_OP_INOTIFY_ADD_WATCH);
        request.fd = fd;
        request.remote_id = remote.remote_id();
        request.arg0 = u64::from(mask_u32);
        populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &path)?;
        Ok(call_vfs_checked(&request)?.value)
    })())
}

pub fn syscall_linux_inotify_rm_watch(fd: u64, wd: u64) -> u64 {
    linux_unit_result((|| {
        let remote = current_inotify_handle(fd)?;
        let wd_i32 = wd as u32 as i32;
        if wd_i32 <= 0 {
            return Err(LINUX_EINVAL);
        }
        if crate::user::syscall::linux::kernel_vfs::inotify::is_tmpfs_wd(wd_i32) {
            let epoch = remote.durable_epoch();
            return crate::user::syscall::linux::kernel_vfs::inotify::rm_watch(epoch, remote.remote_id(), wd_i32);
        }
        call_vfs_fd_status(VFS_IPC_OP_INOTIFY_RM_WATCH, fd, remote.remote_id(), |request| {
            request.arg0 = u64::from(wd_i32 as u32);
        })
    })())
}

pub(in crate::user::syscall::linux::service_ops) fn try_inotify_fionread(fd: u64, arg: u64) -> Option<u64> {
    let remote = current_remote_vfs_handle(fd)?;
    if remote.kind() != multitask::RemoteVfsHandleKind::Inotify {
        return None;
    }
    Some(linux_unit_result((|| {
        let epoch = remote.durable_epoch();
        let local_bytes = crate::user::syscall::linux::kernel_vfs::inotify::pending_bytes(epoch, remote.remote_id());
        let mut request = new_vfs_request(VFS_IPC_OP_FCNTL);
        request.fd = fd;
        request.remote_id = remote.remote_id();
        request.arg0 = linux_abi::FIONREAD;
        let remote_bytes = call_vfs_checked(&request)?.value as usize;
        let bytes = local_bytes.saturating_add(remote_bytes).min(i32::MAX as usize) as i32;
        write_user_bytes_as(arg, &bytes.to_le_bytes())
    })()))
}

struct WaitsetWaitersGuard(u64);

impl Drop for WaitsetWaitersGuard {
    fn drop(&mut self) {
        crate::user::syscall::linux::broker_ops::waitset_broker_ops::remove_waitset_waiters(self.0);
    }
}

pub(super) fn read_inotify_vfs(
    fd: u64,
    remote_id: u64,
    epoch: u64,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    read_inotify_vfs_pinned(fd, remote_id, epoch, user_ptr, user_len)
}

fn read_inotify_vfs_pinned(
    fd: u64,
    remote_id: u64,
    epoch: u64,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len < core::mem::size_of::<linux_abi::LinuxInotifyEventHeader>() {
        return Err(LINUX_EINVAL);
    }
    validate_user_write_as(user_ptr, user_len)?;
    let chunk_len = user_len.min(VFS_IPC_PAYLOAD_CAPACITY);
    let issue_read = || -> LinuxResult<VfsServiceResponse> {
        let mut request = new_vfs_request(VFS_IPC_OP_READ);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg1 = chunk_len as u64;
        call_vfs_ipc_request(&request)
    };
    let copy_events = |response: &VfsServiceResponse| -> LinuxResult<u64> {
        let count = response.payload_len as usize;
        if count == 0 || count > chunk_len || count > response.payload.len() {
            return Err(LINUX_EINVAL);
        }
        write_user_bytes_as(user_ptr, &response.payload[..count])?;
        Ok(count as u64)
    };
    let mut local_buf = [0_u8; 512];
    let local_cap = user_len.min(local_buf.len());
    loop {
        if let Some(count) = crate::user::syscall::linux::kernel_vfs::inotify::drain_events(
            epoch,
            remote_id,
            &mut local_buf[..local_cap],
        )? {
            write_user_bytes_as(user_ptr, &local_buf[..count])?;
            return Ok(count as u64);
        }
        let response = issue_read()?;
        match check_ipc_status(response.status) {
            Ok(()) => return copy_events(&response),
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        let status_flags = current_fd_status_flags(fd).ok_or(LINUX_EBADF)?;
        if status_flags & linux_abi::O_NONBLOCK != 0 {
            return Err(LINUX_EAGAIN);
        }
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let observation = [crate::user::syscall::linux::broker_ops::waitset_broker_ops::ProviderObservation {
            provider: rustos_user_abi::syscall::WAITSET_PROVIDER_VFSD,
            object_id: remote_id,
            generation: response.aux.max(1),
        }];
        crate::user::syscall::linux::broker_ops::waitset_broker_ops::register_waitset_waiters(
            task_id,
            process_id,
            &observation,
        )?;
        let waiters = WaitsetWaitersGuard(task_id);
        let inotify_waiters = crate::user::syscall::linux::kernel_vfs::inotify::WaiterGuard::register_vfsd_ids(
            task_id,
            epoch,
            core::iter::once(remote_id),
        );
        if crate::user::syscall::linux::kernel_vfs::inotify::pending_bytes(epoch, remote_id) > 0 {
            continue;
        }
        let second = issue_read()?;
        match check_ipc_status(second.status) {
            Ok(()) => return copy_events(&second),
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        if second.aux.max(1) != observation[0].generation
            || crate::user::syscall::linux::kernel_vfs::inotify::pending_bytes(epoch, remote_id) > 0
        {
            continue;
        }
        if !multitask::arm_block_current_task() {
            drop(inotify_waiters);
            drop(waiters);
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !crate::user::syscall::linux::broker_ops::waitset_broker_ops::waitset_waiters_match(
            task_id,
            process_id,
            &observation,
        ) || !inotify_waiters.still_matches()
        {
            drop(inotify_waiters);
            drop(waiters);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if super::super::poll_epoll::has_unmasked_pending_signal() {
            drop(waiters);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            continue;
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) | Some(false) => {}
            None => return Err(LINUX_EINVAL),
        }
        drop(waiters);
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
    }
}

pub(crate) struct Win32DirNotifyPollResult {
    pub remote_id: u64,
    pub ready: bool,
    pub overflowed: bool,
    pub payload: Vec<u8>,
}

fn issue_win32_dir_notify_poll(
    fd: u64,
    remote_id: u64,
    filter: u32,
    watch_tree: bool,
    drain: bool,
    max_payload: usize,
) -> Result<VfsServiceResponse, i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = u64::from(filter);
    request.arg1 = u64::from(watch_tree);
    request.arg2 = u64::from(drain);
    request.arg3 = max_payload.min(VFS_IPC_PAYLOAD_CAPACITY) as u64;
    call_vfs_ipc_request(&request)
}

pub(crate) fn kernel_vfs_local_dir_path(fd: u64) -> Result<Option<String>, i64> {
    let kv = multitask::with_current_user_process_state(|_, _, st| {
        let entry = st.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::KernelVfs(kv) => Some(kv.clone()),
            _ => None,
        }
    })
    .flatten();
    let Some(kv) = kv else {
        return Ok(None);
    };
    let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
        .ok_or(LINUX_EBADF)?;
    if desc.kind() != multitask::RemoteVfsHandleKind::Directory {
        return Err(LINUX_ENOTDIR);
    }
    Ok(Some(String::from(desc.path())))
}

pub(crate) fn kernel_vfs_win32_dir_notify_poll(
    fd: u64,
    filter: u32,
    watch_tree: bool,
    drain: bool,
    max_payload: usize,
) -> Result<Win32DirNotifyPollResult, i64> {
    let Some(remote) = current_remote_vfs_handle(fd) else {
        return Err(if current_fd_exists(fd) { LINUX_ENOTDIR } else { LINUX_EBADF });
    };
    if remote.kind() != multitask::RemoteVfsHandleKind::Directory {
        return Err(LINUX_ENOTDIR);
    }
    let remote_id = remote.remote_id();
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    let response = issue_win32_dir_notify_poll(fd, remote_id, filter, watch_tree, drain, max_payload)?;
    match check_ipc_status(response.status) {
        Ok(()) => {
            let count = (response.payload_len as usize).min(response.payload.len());
            Ok(Win32DirNotifyPollResult {
                remote_id,
                ready: true,
                overflowed: response.value != 0,
                payload: response.payload[..count].to_vec(),
            })
        }
        Err(LINUX_EAGAIN) => Ok(Win32DirNotifyPollResult {
            remote_id,
            ready: false,
            overflowed: false,
            payload: Vec::new(),
        }),
        Err(errno) => Err(errno),
    }
}

pub(crate) fn kernel_vfs_win32_dir_notify_wait(
    fd: u64,
    filter: u32,
    watch_tree: bool,
    max_payload: usize,
) -> Result<Win32DirNotifyPollResult, i64> {
    let Some(remote) = current_remote_vfs_handle(fd) else {
        return Err(if current_fd_exists(fd) { LINUX_ENOTDIR } else { LINUX_EBADF });
    };
    if remote.kind() != multitask::RemoteVfsHandleKind::Directory {
        return Err(LINUX_ENOTDIR);
    }
    let remote_id = remote.remote_id();
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    loop {
        let response =
            issue_win32_dir_notify_poll(fd, remote_id, filter, watch_tree, true, max_payload)?;
        match check_ipc_status(response.status) {
            Ok(()) => {
                let count = (response.payload_len as usize).min(response.payload.len());
                return Ok(Win32DirNotifyPollResult {
                    remote_id,
                    ready: true,
                    overflowed: response.value != 0,
                    payload: response.payload[..count].to_vec(),
                });
            }
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let observation = [crate::user::syscall::linux::broker_ops::waitset_broker_ops::ProviderObservation {
            provider: rustos_user_abi::syscall::WAITSET_PROVIDER_VFSD,
            object_id: remote_id,
            generation: response.aux.max(1),
        }];
        crate::user::syscall::linux::broker_ops::waitset_broker_ops::register_waitset_waiters(
            task_id,
            process_id,
            &observation,
        )?;
        let waiters = WaitsetWaitersGuard(task_id);
        let second =
            issue_win32_dir_notify_poll(fd, remote_id, filter, watch_tree, true, max_payload)?;
        match check_ipc_status(second.status) {
            Ok(()) => {
                let count = (second.payload_len as usize).min(second.payload.len());
                return Ok(Win32DirNotifyPollResult {
                    remote_id,
                    ready: true,
                    overflowed: second.value != 0,
                    payload: second.payload[..count].to_vec(),
                });
            }
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        if second.aux.max(1) != observation[0].generation {
            continue;
        }
        if !multitask::arm_block_current_task() {
            drop(waiters);
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !crate::user::syscall::linux::broker_ops::waitset_broker_ops::waitset_waiters_match(
            task_id,
            process_id,
            &observation,
        ) {
            drop(waiters);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) | Some(false) => {}
            None => return Err(LINUX_EINVAL),
        }
        drop(waiters);
    }
}
