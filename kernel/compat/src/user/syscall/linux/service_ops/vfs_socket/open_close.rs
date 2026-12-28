//! Remote VFS open, response installation, reopen, close, and handle retirement.
//!
//! - **Owner:** `kernel-compat` owns fd installation and local reference
//!   retirement; `vfsd`/`devmgrd`/`netd` own backing object state.
//! - **Boundary:** Provider replies, handle kinds, paths, and close ranges are
//!   untrusted and verified before descriptor installation or teardown.
//! - **Lifecycle:** Mint ID, open/reopen, register custody, install fd (or roll
//!   back on failure), and retire dup/fork/exit/close handles via worklist.
//! - **Concurrency:** Handle-table mutation is separated from provider IPC;
//!   fork acquires refs from the frozen child snapshot, never the live parent.
//! - **Failure:** Rejected opens perform bounded remote close (except `EEXIST`);
//!   table exhaustion returns `EMFILE` and never leaks provider references.
//! - **Forbidden:** Never expose partial installs, invoke `vfsd` IPC under the
//!   handle-table lock, or discard deferred close custody silently.
//! - **Evidence:** `ipc-endpoint-ownership/IpcEndpointOwnership`,
//!   `userspace-wait-set/UserspaceWaitSet`, and `vfs_socket::tests`.

use super::*;
use alloc::collections::BTreeMap;

pub(super) const VFS_DEVICE_ACCESS_NULL: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 1;
pub(super) const VFS_DEVICE_ACCESS_URANDOM: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 2;
pub(super) const VFS_DEVICE_ACCESS_ZERO: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 3;
pub(super) const VFS_DEVICE_ACCESS_FULL: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 4;

pub(super) fn call_remote_vfs_open_and_check(
    request: &VfsIpcRequest,
    minted_id: u64,
) -> LinuxResult<(VfsServiceResponse, u64)> {
    let epoch_before = ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD);
    match call_vfs_checked(request) {
        Ok(response) => {
            // Never stamp an old OPEN reply with a replacement provider's
            // epoch. An overlapping replacement can only disable local seek.
            Ok((response, epoch_before.unwrap_or(0)))
        }
        Err(errno) => {
            let _ = call_vfs_remote_close_bounded(minted_id);
            Err(errno)
        }
    }
}

pub fn syscall_linux_vfs_openat(dirfd: u64, path_ptr: u64, flags: u64, mode: u64) -> u64 {
    linux_result((|| {
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        syscall_linux_vfs_openat_str(dirfd, path.as_str(), flags, mode)
    })())
}

pub fn syscall_linux_vfs_openat_str(
    dirfd: u64,
    path: &str,
    flags: u64,
    mode: u64,
) -> Result<u64, i64> {
    let timing = vfs_outer_timing_start();
    if path.contains("startup-programs") || path.contains("runtime-env") {
        crate::debug::info!(
            compat,
            "bootstrap path probe: op=openat dirfd={:#x} flags={:#x} path={}",
            dirfd,
            flags,
            path
        );
    }
    let effective_path_storage: alloc::string::String;
    let effective_dirfd: u64;
    let effective_path: &str;
    match crate::user::syscall::linux::kernel_vfs::openat(dirfd as i64, path, flags, mode as u32) {
        crate::user::syscall::linux::kernel_vfs::OpenLocalOutcome::OpenedFd(result) => return result,
        crate::user::syscall::linux::kernel_vfs::OpenLocalOutcome::FallbackRemote { canonical } => {
            effective_path_storage = canonical;
            effective_dirfd = linux_abi::AT_FDCWD as u64;
            effective_path = &effective_path_storage;
        }
    }
    let mut request = new_vfs_request(VFS_IPC_OP_OPENAT);
    request.arg0 = flags;
    request.arg1 = mode;
    // The proposed remote id is a boot-entropy-backed capability. vfsd owns
    // the object state, while dup/fork/transfer preserve this exact token.
    request.arg3 = mint_service_object_id();
    populate_vfs_path_base(&mut request, effective_dirfd, effective_path)?;
    let (response, epoch) = call_remote_vfs_open_and_check(&request, request.arg3)?;
    // vfsd creates no description for a kernel-fact `/proc/<pid>` node; the
    // delegation in `aux` makes this front-end build the snapshot itself.
    if let Some(result) = proc_identity::complete_open(response.aux, flags) {
        return result;
    }
    let result = install_remote_vfs_response(response, request.arg3, flags, true, epoch);
    vfs_outer_timing_finish(VFS_IPC_OP_OPENAT, request.arg3, timing);
    result
}

#[inline]
fn vfs_outer_timing_start() -> Option<u64> {
    option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some().then(crate::arch::rtc::monotonic_nanos)
}

fn vfs_outer_timing_finish(op: u16, id: u64, begin: Option<u64>) {
    if let Some(begin) = begin.filter(|_| rustos_user_abi::syscall::vfs_sample_control_description(id)) {
        let end = crate::arch::rtc::monotonic_nanos();
        crate::debug::write_debugcon_only_line(alloc::format!(
            "vfs-turn stage=kernel-outer op={op} id={id:016x} begin={begin} end={end}"
        ).as_bytes());
    }
}

pub(super) fn install_remote_vfs_response(
    response: VfsServiceResponse,
    expected_id: u64,
    flags: u64,
    allow_device_handoff: bool,
    vfsd_epoch: u64,
) -> Result<u64, i64> {
    let remote_id = response.remote_id;
    if remote_id == 0 || remote_id != expected_id {
        let _ = call_vfs_remote_close_bounded(expected_id);
        return Err(LINUX_EINVAL);
    }
    let kind = match response.handle_kind {
        VFS_IPC_HANDLE_KIND_FILE => multitask::RemoteVfsHandleKind::File,
        VFS_IPC_HANDLE_KIND_DIR => multitask::RemoteVfsHandleKind::Directory,
        VFS_IPC_HANDLE_KIND_DEVICE => multitask::RemoteVfsHandleKind::Device,
        VFS_IPC_HANDLE_KIND_INOTIFY => multitask::RemoteVfsHandleKind::Inotify,
        _ => {
            let _ = call_vfs_remote_close_bounded(remote_id);
            return Err(LINUX_EINVAL);
        }
    };
    let handle_path = match response
        .payload
        .get(..response.payload_len as usize)
        .map(core::str::from_utf8)
    {
        Some(Ok(path)) if !path.is_empty() && path.starts_with('/') => {
            alloc::string::String::from(path)
        }
        _ => {
            let _ = call_vfs_remote_close_bounded(remote_id);
            return Err(LINUX_EINVAL);
        }
    };
    // vfsd owns namespace resolution and declares whether the resolved node is
    // a device. Compat performs only the handle-transfer substrate after that
    // service decision; it must not classify caller path strings in ring0.
    if kind == multitask::RemoteVfsHandleKind::Device
        && !matches!(
            response.aux as u16,
            VFS_DEVICE_ACCESS_DRM_COMPAT
                | VFS_DEVICE_ACCESS_DRM_RENDER
                | VFS_DEVICE_ACCESS_NULL
                | VFS_DEVICE_ACCESS_URANDOM
                | VFS_DEVICE_ACCESS_ZERO
                | VFS_DEVICE_ACCESS_FULL
        )
    {
        let _ = call_vfs_remote_close_bounded(remote_id);
        return if allow_device_handoff {
            open_device_via_devmgrd(handle_path.as_str(), flags)
        } else {
            Err(LINUX_EOPNOTSUPP)
        };
    }
    let is_render = crate::user::sysops::render_node::is_render_route(kind, response.aux as u16);
    if is_render && !allow_device_handoff {
        let _ = call_vfs_remote_close_bounded(remote_id);
        return Err(LINUX_EOPNOTSUPP);
    }
    if let Err(errno) = register_remote_vfs_open_description_meta(
        remote_id,
        vfsd_epoch,
        is_render,
        kind == multitask::RemoteVfsHandleKind::Inotify,
    ) {
        // EEXIST is a capability collision and must not close the already
        // tracked description. Other local admission failures retire the new
        // provider object so they cannot leak it.
        if errno != LINUX_EEXIST {
            let _ = call_vfs_remote_close_bounded(remote_id);
        }
        return Err(errno);
    }
    let registered = RemoteVfsRefGuard::from_registered(remote_id);
    let remote_handle = multitask::RemoteVfsHandle::new_with_epoch(
        remote_id,
        kind,
        handle_path,
        response.value,
        response.aux as u16,
        vfsd_epoch,
    )
    .ok_or(LINUX_EOVERFLOW)?;
    let remote_handle = if kind == multitask::RemoteVfsHandleKind::File {
        let attr_cache = response.aux & rustos_user_abi::syscall::VFS_OPEN_AUX_ATTR_CACHE != 0;
        let remote_handle = match response.aux & !rustos_user_abi::syscall::VFS_OPEN_AUX_ATTR_CACHE {
            rustos_user_abi::syscall::VFS_OPEN_AUX_IMMUTABLE_SEEK => {
                remote_handle.with_immutable_seek_len(vfsd_epoch)
            }
            rustos_user_abi::syscall::VFS_OPEN_AUX_KERNEL_SEEK => {
                remote_handle.with_local_seek_epoch(vfsd_epoch)
            }
            rustos_user_abi::syscall::VFS_OPEN_AUX_PINNED_FILE_SEEK
                if option_env!("RUSTOS_VFS_LEGACY_DIRECTORY_AND_TMPFS_CURSOR").is_none() =>
            {
                remote_handle.with_local_seek_epoch(vfsd_epoch)
            }
            _ => remote_handle,
        };
        if attr_cache { remote_handle.with_attr_cache() } else { remote_handle }
    } else if kind == multitask::RemoteVfsHandleKind::Directory
        && response.aux == rustos_user_abi::syscall::VFS_OPEN_AUX_POSITIONED_DIR
        && option_env!("RUSTOS_VFS_LEGACY_DIRECTORY_AND_TMPFS_CURSOR").is_none()
    {
        remote_handle.with_positioned_directory(vfsd_epoch)
    } else {
        remote_handle
    };
    if is_render {
        crate::user::sysops::render_node::admit(&remote_handle, flags)?;
    }
    let handle = multitask::KernelHandle::RemoteVfs(remote_handle);
    let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .install_with_open_flags(handle, flags)
    });
    match installed {
        Some(Some(fd)) => {
            registered.commit();
            Ok(fd)
        }
        failed => {
            drop(registered);
            Err(if failed.is_none() { LINUX_EINVAL } else { LINUX_EMFILE })
        }
    }
}

/// Reopen a pinned provider object, never its recorded pathname.
pub(in crate::user::syscall::linux::service_ops) fn reopen_remote_vfs(fd: u64, remote_id: u64, flags: u64) -> Result<u64, i64> {
    let new_id = mint_service_object_id();
    let mut request = new_vfs_request(VFS_IPC_OP_FCNTL);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = rustos_user_abi::syscall::VFS_FCNTL_REOPEN;
    request.arg1 = flags;
    request.arg2 = new_id;
    let (response, epoch) = call_remote_vfs_open_and_check(&request, new_id)?;
    install_remote_vfs_response(response, new_id, flags, false, epoch)
}

pub fn syscall_linux_vfs_close(fd: u64) -> u64 {
    linux_unit_result((|| {
        let timing = vfs_outer_timing_start();
        let (closed_handle, release_now) =
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                process_state.close_handle_respecting_fork_pin(fd)
            })
            .flatten()
            .ok_or(LINUX_EBADF)?;
        // POSIX record locks go with any close of the file, before the description
        // reference (which may be the last) is dropped.
        crate::user::syscall::linux::file_lock_ops::note_fd_closed(&closed_handle);
        if !release_now {
            return Ok(());
        }
        let timing_id = match &closed_handle {
            multitask::KernelHandle::RemoteVfs(remote) => Some(remote.remote_id()),
            _ => None,
        };
        let result = retire_descriptor_handles(
            core::iter::once(closed_handle),
            CloseMode::Explicit,
        );
        if let Some(id) = timing_id {
            vfs_outer_timing_finish(VFS_IPC_OP_CLOSE, id, timing);
        }
        result
    })())
}

pub(super) fn validate_close_range(first: u64, last: u64, flags: u64) -> LinuxResult<bool> {
    if flags & !linux_abi::CLOSE_RANGE_CLOEXEC != 0 || first > last {
        return Err(LINUX_EINVAL);
    }
    Ok(flags & linux_abi::CLOSE_RANGE_CLOEXEC != 0)
}

pub fn syscall_linux_vfs_close_range(first: u64, last: u64, flags: u64) -> u64 {
    linux_unit_result((|| {
        let cloexec = validate_close_range(first, last, flags)?;
        if cloexec {
            let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let matching: Vec<u64> = process_state
                    .handles()
                    .fd_numbers()
                    .into_iter()
                    .filter(|fd| (first..=last).contains(fd))
                    .collect();
                for fd in matching {
                    if let Some(entry) = process_state.handles_mut().get_entry_mut(fd) {
                        entry.set_fd_flags(entry.fd_flags() | multitask::FD_CLOEXEC);
                    }
                }
            });
            return Ok(());
        }
        let (closed_for_locks, release_now) =
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let matching: Vec<u64> = process_state
                    .handles()
                    .fd_numbers()
                    .into_iter()
                    .filter(|fd| (first..=last).contains(fd))
                    .collect();
                let mut lock_handles = Vec::with_capacity(matching.len());
                let mut release_handles = Vec::with_capacity(matching.len());
                for fd in matching {
                    if let Some((handle, release_now)) =
                        process_state.close_handle_respecting_fork_pin(fd)
                    {
                        if release_now {
                            release_handles.push(handle.clone());
                        }
                        lock_handles.push(handle);
                    }
                }
                (lock_handles, release_handles)
            })
            .unwrap_or_default();
        for handle in &closed_for_locks {
            crate::user::syscall::linux::file_lock_ops::note_fd_closed(handle);
        }
        if !release_now.is_empty() {
            release_closed_handles(release_now);
        }
        Ok(())
    })())
}

pub(in crate::user::syscall::linux::service_ops) fn call_vfs_remote_close_bounded(remote_id: u64) -> Result<(), i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_CLOSE);
    request.remote_id = remote_id;
    // Implicit/failure cleanup: the fd is retired and nobody consumes the
    // result, so keep the short rail; a timeout is replayed by housekeeping
    // under the state-mutation lease.
    call_vfs_ipc_request_with_timeout(&request,
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS)
        .and_then(|response| ensure_vfs_status(&response))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceHandleRef {
    Socket(u64),
    RemoteVfs(u64),
    Epoll(multitask::EpollHandle),
    Input(u64),
    Pipe(multitask::PipeHandle),
    EventFd(multitask::EventFdHandle),
    SyncFile(kernel_ps::api::SyncFileHandle),
    TimerFd(multitask::TimerFdHandle),
    UnixSocket(multitask::UnixSocketHandle),
}

pub(super) fn service_handle_refs_from_table(handles: &multitask::HandleTable) -> Vec<ServiceHandleRef> {
    handles
        .entries_snapshot(false)
        .into_iter()
        .filter_map(|(_, entry)| service_handle_ref_for_handle(entry.handle()))
        .collect()
}

#[cfg(test)]
pub(super) fn service_handle_refs_from_handles(handles: &[multitask::KernelHandle]) -> Vec<ServiceHandleRef> {
    handles
        .iter()
        .filter_map(service_handle_ref_for_handle)
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::linux::service_ops) enum CloseMode {
    /// Explicit `close(2)`: propagates `vfsd`'s close reply status and uses
    /// the standard RPC timeout.
    Explicit,
    /// Deferred/implicit teardown (`dup2` replacement, `close_range`, exit,
    /// rollback, or guard drop): uses the bounded interactive close rail.
    Deferred,
}

enum RetireItem {
    Handle(multitask::KernelHandle),
    Ref(ServiceHandleRef),
}

pub fn acquire_cloned_service_handle_refs(
    child_state: &multitask::UserProcessState,
) -> Result<Vec<ServiceHandleRef>, i64> {
    // The handles in `child_state` are the exact snapshot that fork will
    // publish. Never resnapshot the live parent after cloning: a sibling can
    // close/reuse an fd in between and redirect the provider refs to a
    // different open description than the one installed in the child.
    acquire_cloned_service_handle_refs_table(child_state.handles())
}

pub fn acquire_cloned_service_handle_refs_table(
    handles: &multitask::HandleTable,
) -> Result<Vec<ServiceHandleRef>, i64> {
    let refs = service_handle_refs_from_table(handles);
    let mut remote_ids = Vec::new();
    let mut socket_tokens = Vec::new();
    for handle_ref in &refs {
        match handle_ref {
            ServiceHandleRef::RemoteVfs(remote_id) => remote_ids.push(*remote_id),
            ServiceHandleRef::Socket(token) => socket_tokens.push(*token),
            _ => {}
        }
    }
    acquire_remote_vfs_descriptor_refs_batch(&remote_ids)?;
    if let Err(errno) = netd_refs::acquire_batch(&socket_tokens) {
        let remote_refs: Vec<ServiceHandleRef> = remote_ids
            .iter()
            .copied()
            .map(ServiceHandleRef::RemoteVfs)
            .collect();
        release_service_handle_refs(&remote_refs);
        return Err(errno);
    }
    let mut acquired_other =
        Vec::with_capacity(refs.len().saturating_sub(remote_ids.len() + socket_tokens.len()));
    for handle_ref in &refs {
        if matches!(
            handle_ref,
            ServiceHandleRef::RemoteVfs(_) | ServiceHandleRef::Socket(_)
        ) {
            continue;
        }
        if let Err(errno) = acquire_service_handle_ref(handle_ref) {
            release_service_handle_refs(&acquired_other);
            let batched_refs: Vec<ServiceHandleRef> = remote_ids
                .iter()
                .copied()
                .map(ServiceHandleRef::RemoteVfs)
                .chain(socket_tokens.iter().copied().map(ServiceHandleRef::Socket))
                .collect();
            release_service_handle_refs(&batched_refs);
            return Err(errno);
        }
        acquired_other.push(handle_ref.clone());
    }
    Ok(refs)
}

pub(in crate::user::syscall::linux::service_ops) fn retire_descriptor_handles(
    handles: impl IntoIterator<Item = multitask::KernelHandle>,
    mode: CloseMode,
) -> Result<(), i64> {
    let worklist: Vec<RetireItem> = handles.into_iter().map(RetireItem::Handle).collect();
    if worklist.is_empty() {
        return Ok(());
    }
    retire_worklist(worklist, mode)
}

fn retire_service_handle_refs(refs: &[ServiceHandleRef], mode: CloseMode) -> Result<(), i64> {
    if refs.is_empty() {
        return Ok(());
    }
    let worklist: Vec<RetireItem> = refs.iter().cloned().map(RetireItem::Ref).collect();
    retire_worklist(worklist, mode)
}

fn retire_worklist(mut worklist: Vec<RetireItem>, mode: CloseMode) -> Result<(), i64> {
    let mut first_result = Ok(());
    let mut need_render_reap = false;
    let mut closed_consoles: Vec<multitask::ConsoleHandle> = Vec::new();
    let reap_now = matches!(mode, CloseMode::Explicit);
    while let Some(item) = worklist.pop() {
        match item {
            RetireItem::Handle(handle) => {
                if let Some(effects) = handle.release_local_descriptor_ref() {
                    let drained = super::super::local_fd::settle_release_effects(effects);
                    for passed in drained.iter() {
                        worklist.push(RetireItem::Handle(passed.handle().clone()));
                    }
                    drop(drained);
                    continue;
                }
                match handle {
                    multitask::KernelHandle::InetSocket(socket) => {
                        netd_refs::release(socket.token_id());
                    }
                    multitask::KernelHandle::RemoteVfs(remote) => {
                        let id = remote.remote_id();
                        let known_epoch = remote.durable_epoch();
                        let is_render = crate::user::sysops::render_node::is_render_handle(&remote);
                        let is_inotify = remote.kind() == multitask::RemoteVfsHandleKind::Inotify;
                        let (res, reap) = retire_remote_vfs_inner(
                            id,
                            known_epoch,
                            is_render,
                            is_inotify,
                            mode,
                            Some(multitask::KernelHandle::RemoteVfs(remote)),
                            reap_now,
                        );
                        if first_result.is_ok() && res.is_err() {
                            first_result = res;
                        }
                        need_render_reap |= reap;
                    }
                    multitask::KernelHandle::Device(device)
                        if device.device_id() == kernel_object::api::device::DeviceId::Input =>
                    {
                        if crate::user::syscall::linux::broker_ops::waitset_broker_ops::release_input_open_description(
                            device.token_id(),
                        ) == Ok(true)
                        {
                            purge_kernel_epoll_object(WAITSET_PROVIDER_INPUTD, device.token_id());
                        }
                    }
                    multitask::KernelHandle::Console(console) => {
                        // `HandleTable::close*` already decremented the console
                        // open-description refcount; only purge epoll on final ref.
                        closed_consoles.push(console);
                    }
                    _ => {}
                }
            }
            RetireItem::Ref(handle_ref) => match handle_ref {
                ServiceHandleRef::Socket(token) => {
                    netd_refs::release(token);
                }
                ServiceHandleRef::RemoteVfs(remote_id) => {
                    let (res, reap) = retire_remote_vfs_inner(
                        remote_id, 0, false, false, mode, None, reap_now,
                    );
                    if first_result.is_ok() && res.is_err() {
                        first_result = res;
                    }
                    need_render_reap |= reap;
                }
                ServiceHandleRef::Epoll(epoll) => {
                    let drained = super::super::local_fd::settle_release_effects(
                        epoll.release_descriptor_reference_effects(),
                    );
                    debug_assert!(drained.is_empty(), "epoll release must not drain passed handles");
                }
                ServiceHandleRef::Input(token) => {
                    if crate::user::syscall::linux::broker_ops::waitset_broker_ops::release_input_open_description(
                        token,
                    ) == Ok(true)
                    {
                        purge_kernel_epoll_object(WAITSET_PROVIDER_INPUTD, token);
                    }
                }
                ServiceHandleRef::Pipe(pipe) => {
                    let drained = super::super::local_fd::settle_release_effects(
                        pipe.release_descriptor_reference_effects(),
                    );
                    debug_assert!(drained.is_empty(), "pipe release must not drain passed handles");
                }
                ServiceHandleRef::EventFd(eventfd) => {
                    let drained = super::super::local_fd::settle_release_effects(
                        eventfd.release_descriptor_reference_effects(),
                    );
                    debug_assert!(
                        drained.is_empty(),
                        "eventfd release must not drain passed handles"
                    );
                }
                ServiceHandleRef::SyncFile(fence) => {
                    let drained = super::super::local_fd::settle_release_effects(
                        fence.release_descriptor_reference_effects(),
                    );
                    debug_assert!(
                        drained.is_empty(),
                        "sync_file release must not drain passed handles"
                    );
                }
                ServiceHandleRef::TimerFd(timerfd) => {
                    let drained = super::super::local_fd::settle_release_effects(
                        timerfd.release_descriptor_reference_effects(),
                    );
                    debug_assert!(
                        drained.is_empty(),
                        "timerfd release must not drain passed handles"
                    );
                }
                ServiceHandleRef::UnixSocket(sock) => {
                    let drained = super::super::local_fd::settle_release_effects(
                        sock.release_descriptor_reference_effects(),
                    );
                    for passed in drained.iter() {
                        worklist.push(RetireItem::Handle(passed.handle().clone()));
                    }
                    drop(drained);
                }
            },
        }
    }
    if !closed_consoles.is_empty() {
        purge_closed_console_handles(closed_consoles, true);
    }
    if need_render_reap {
        crate::user::sysops::render_node::reap_closed();
    }
    first_result
}

pub fn release_closed_handles(handles: impl IntoIterator<Item = multitask::KernelHandle>) {
    let _ = retire_descriptor_handles(handles, CloseMode::Deferred);
}

pub fn release_closed_handle_report(report: kernel_ps::user::handles::HandleReleaseReport) {
    let kernel_ps::user::handles::HandleReleaseReport {
        closed,
        final_consoles,
    } = report;
    if !closed.is_empty() {
        let worklist: Vec<RetireItem> = closed
            .into_iter()
            .filter(|handle| !matches!(handle, multitask::KernelHandle::Console(_)))
            .map(RetireItem::Handle)
            .collect();
        if !worklist.is_empty() {
            let _ = retire_worklist(worklist, CloseMode::Deferred);
        }
    }
    for token in final_consoles {
        purge_kernel_epoll_object(WAITSET_PROVIDER_SESSIOND, token);
    }
}

pub fn release_all_service_handle_refs(process_id: u64) {
    // vfsd drops this process's POSIX locks from the lifecycle exit event; only
    // the kernel-side "may hold locks" mark must not outlive the pid.
    crate::user::syscall::linux::file_lock_ops::forget_process(process_id);
    // Callers have already sealed the process as exiting, which revokes its
    // visibility; the teardown accessor is the one path that still reaches the
    // handle table, so every open-description reference is released exactly
    // once here instead of leaking with the process object.
    let (report, deferred) = multitask::with_process_state_for_teardown_mut(process_id, |state| {
        let report = state.handles_mut().close_all_with_report();
        let deferred = state.take_deferred_fork_handle_drops();
        (report, deferred)
    })
    .unwrap_or_else(|| {
        (
            kernel_ps::user::handles::HandleReleaseReport {
                closed: Vec::new(),
                final_consoles: Vec::new(),
            },
            Vec::new(),
        )
    });
    // Derive provider releases from the exact handles removed under the
    // process-state mutation. A pre-close snapshot races dup/close/fd reuse
    // and can release the wrong service object or leak the one actually
    // removed during exit.
    release_closed_handle_report(report);
    if !deferred.is_empty() {
        release_closed_handles(deferred);
    }
}

pub fn purge_closed_console_handles(handles: Vec<multitask::ConsoleHandle>, _bounded: bool) {
    let mut descriptions = BTreeMap::new();
    for handle in handles {
        descriptions.insert(handle.token_id(), handle);
    }
    for (token, handle) in descriptions {
        if !handle.is_last_reference() {
            continue;
        }
        purge_kernel_epoll_object(WAITSET_PROVIDER_SESSIOND, token);
    }
}

pub fn release_service_handle_refs(refs: &[ServiceHandleRef]) {
    let _ = retire_service_handle_refs(refs, CloseMode::Deferred);
}

pub fn release_service_handle_refs_bounded(refs: &[ServiceHandleRef]) {
    let _ = retire_service_handle_refs(refs, CloseMode::Deferred);
}

pub fn service_handle_ref_for_handle(handle: &multitask::KernelHandle) -> Option<ServiceHandleRef> {
    match handle {
        multitask::KernelHandle::InetSocket(socket) => {
            Some(ServiceHandleRef::Socket(socket.token_id()))
        }
        multitask::KernelHandle::RemoteVfs(remote) => {
            Some(ServiceHandleRef::RemoteVfs(remote.remote_id()))
        }
        multitask::KernelHandle::Epoll(epoll) => Some(ServiceHandleRef::Epoll(epoll.clone())),
        multitask::KernelHandle::Pipe(pipe) => Some(ServiceHandleRef::Pipe(pipe.clone())),
        multitask::KernelHandle::EventFd(eventfd) => {
            Some(ServiceHandleRef::EventFd(eventfd.clone()))
        }
        multitask::KernelHandle::SyncFile(fence) => Some(ServiceHandleRef::SyncFile(fence.clone())),
        multitask::KernelHandle::TimerFd(timerfd) => {
            Some(ServiceHandleRef::TimerFd(timerfd.clone()))
        }
        multitask::KernelHandle::UnixSocket(sock) => {
            Some(ServiceHandleRef::UnixSocket(sock.clone()))
        }
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            Some(ServiceHandleRef::Input(device.token_id()))
        }
        _ => None,
    }
}

pub(in crate::user::syscall::linux::service_ops) fn acquire_descriptor_ref_for_handle(
    handle: &multitask::KernelHandle,
) -> Result<(), i64> {
    if let Some(acquired) = handle.try_acquire_local_descriptor_ref() {
        return acquired.then_some(()).ok_or(LINUX_EBADF);
    }
    match handle {
        multitask::KernelHandle::InetSocket(socket) => netd_refs::acquire(socket.token_id()),
        multitask::KernelHandle::RemoteVfs(remote) => {
            acquire_remote_vfs_descriptor_ref(remote.remote_id())
        }
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            crate::user::syscall::linux::broker_ops::waitset_broker_ops::acquire_input_open_description(
                device.token_id(),
            )
        }
        multitask::KernelHandle::Console(console) => console
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        _ => Err(LINUX_EPERM),
    }
}

pub fn acquire_service_handle_ref(handle_ref: &ServiceHandleRef) -> Result<(), i64> {
    match handle_ref {
        ServiceHandleRef::Socket(token) => {
            netd_refs::acquire(*token)
        }
        ServiceHandleRef::RemoteVfs(remote_id) => acquire_remote_vfs_descriptor_ref(*remote_id),
        ServiceHandleRef::Epoll(epoll) => epoll
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::Input(token) => {
            crate::user::syscall::linux::broker_ops::waitset_broker_ops::acquire_input_open_description(*token)
        }
        ServiceHandleRef::Pipe(pipe) => pipe
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::EventFd(eventfd) => eventfd
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::SyncFile(fence) => fence
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::TimerFd(timerfd) => timerfd
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::UnixSocket(sock) => sock
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
    }
}
