//! Kernel epoll instance creation, interest control, target pinning, and teardown.
//!
//! - **Owner:** Compat owns Linux `epoll_create1`/`epoll_ctl` ABI validation and
//!   open-description target pinning; `kernel-ps` owns the epoll registry.
//! - **Boundary:** Flags, target fds, `epoll_event` payloads, `EPOLLEXCLUSIVE`
//!   restrictions, and provider epochs are validated before mutating registry
//!   state.
//! - **Lifecycle:** Create instance charged to caller job, pin target
//!   open-description across ADD/MOD (DEL needs no live provider epoch), apply
//!   mutation, notify waiters on generation advance, and retire/purge on close.
//! - **Concurrency:** Target guards keep the underlying description alive across
//!   concurrent final close; local wake fires only after registry commit.
//! - **Failure:** Self-registration, invalid ops/masks, closed vs non-epoll fds
//!   (`EBADF` vs `EINVAL`), and capacity errors release temporary tokens cleanly.
//! - **Forbidden:** No charging persistent epoll control mutations to the 16 ms
//!   readiness rail, no requiring a live provider epoch on `EPOLL_CTL_DEL`, and
//!   no unguarded target registration racing final close.
//! - **Evidence:** `waitset`, `service-mutation-recovery`, and
//!   `service_ops/poll_epoll/control.rs`.
use super::*;

pub(super) fn epoll_error_to_linux_errno(err: multitask::EpollError) -> i64 {
    match err {
        multitask::EpollError::Busy => LINUX_EBUSY,
        multitask::EpollError::Capacity => LINUX_ENOSPC,
        multitask::EpollError::Exists => LINUX_EEXIST,
        multitask::EpollError::InvalidArgument => LINUX_EINVAL,
        multitask::EpollError::NotFound => LINUX_ENOENT,
    }
}

pub fn syscall_linux_epoll_create1(flags: u64) -> u64 {
    linux_result((|| {
        if flags & !linux_abi::EPOLL_CLOEXEC != 0 {
            return Err(LINUX_EINVAL);
        }
        let epoll = multitask::EpollHandle::create(multitask::current_user_job_charge_group()).map_err(|err| match err {
            multitask::EpollError::Capacity => LINUX_EMFILE,
            other => epoll_error_to_linux_errno(other),
        })?;
        let epoll_token = epoll.token_id();
        let fd_flags = if flags & linux_abi::EPOLL_CLOEXEC != 0 {
            multitask::FD_CLOEXEC
        } else {
            0
        };
        let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state
                .handles_mut()
                .install_entry(multitask::HandleEntry::new(
                    multitask::KernelHandle::Epoll(epoll),
                    fd_flags,
                    linux_abi::O_RDONLY,
                ))
        });
        match installed {
            Some(Some(fd)) => Ok(fd),
            Some(None) => {
                retire_kernel_epoll(epoll_token);
                Err(LINUX_EMFILE)
            }
            None => {
                retire_kernel_epoll(epoll_token);
                Err(LINUX_ENOSYS)
            }
        }
    })())
}

pub fn syscall_linux_epoll_ctl(epfd: u64, op: u64, fd: u64, event_ptr: u64) -> u64 {
    linux_unit_result((|| {
        if epfd == fd {
            return Err(LINUX_EINVAL);
        }
        let epoll = epoll_handle_or_errno(epfd)?;

        if !matches!(
            op,
            linux_abi::EPOLL_CTL_ADD | linux_abi::EPOLL_CTL_MOD | linux_abi::EPOLL_CTL_DEL
        ) {
            return Err(LINUX_EINVAL);
        }
        let target = epoll_interest_target(fd)?;
        let provider_epoch = if epoll_ctl_requires_live_provider_epoch(op) {
            waitset_provider_epoch(target.provider)?
        } else {
            // DEL is keyed only by target fd plus open-description identity. Keep
            // the record structurally valid without making cleanup depend on a live
            // provider or its replacement epoch.
            1
        };

        let (events, data) = match op {
            linux_abi::EPOLL_CTL_ADD | linux_abi::EPOLL_CTL_MOD => {
                if event_ptr == 0 {
                    return Err(LINUX_EINVAL);
                }
                let (events, data) =
                    read_linux_epoll_event(event_ptr).map_err(user_pointer_error_to_linux_errno)?;
                // Linux: EPOLLEXCLUSIVE is ADD-only and combines only with the
                // bits that make a wake-one hint meaningful. An interest added
                // that way is later immutable (the kernel registry rejects MOD too).
                if events & linux_abi::EPOLLEXCLUSIVE != 0
                    && (op == linux_abi::EPOLL_CTL_MOD
                        || events & !linux_abi::EPOLLEXCLUSIVE_OK_BITS != 0)
                {
                    return Err(LINUX_EINVAL);
                }
                // EPOLLWAKEUP needs CAP_BLOCK_SUSPEND; RustOS has no suspend
                // blockers, so it is dropped exactly as for an unprivileged caller.
                (events & !linux_abi::EPOLLWAKEUP, data)
            }
            linux_abi::EPOLL_CTL_DEL => (0, 0),
            _ => unreachable!(),
        };

        let record = multitask::EpollInterestRecord {
            key: multitask::EpollInterestKey {
                target_fd: fd,
                provider: target.provider,
                object_id: target.object_id,
            },
            provider_epoch,
            events,
            data,
        };

        let guard = if epoll_ctl_requires_live_provider_epoch(op) {
            Some(acquire_epoll_target_guard(&target.handle)?)
        } else {
            None
        };
        let notified = op != linux_abi::EPOLL_CTL_DEL
            && local_read_notification_interest(&target.handle, events);
        let result = multitask::epoll_ctl_with_notifications(epoll.token_id(), op, record, notified);
        if result.is_ok() && op != linux_abi::EPOLL_CTL_DEL {
            super::super::local_fd::note_epoll_registered(&target.handle);
        }
        if let Ok(new_gen) = result {
            super::super::super::broker_ops::waitset_broker_ops::wake_local_fd_object(
                epoll.token_id(),
                new_gen,
            );
        }
        if let Some(guard) = guard {
            release_epoll_target_guard(guard);
        }
        result.map(|_| ()).map_err(epoll_error_to_linux_errno)
    })())
}

/// Linux reports a descriptor that is not open as EBADF and one that is open
/// but not an epoll instance as EINVAL; runtimes branch on the difference.
pub(super) fn epoll_handle_or_errno(epfd: u64) -> Result<multitask::EpollHandle, i64> {
    if let Some(epoll) = current_epoll_handle(epfd) {
        return Ok(epoll);
    }
    let open = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get(epfd).is_some()
    })
    .unwrap_or(false);
    Err(if open { LINUX_EINVAL } else { LINUX_EBADF })
}

pub(super) fn epoll_ctl_requires_live_provider_epoch(op: u64) -> bool {
    op != linux_abi::EPOLL_CTL_DEL
}

struct EpollInterestTarget {
    provider: u16,
    object_id: u64,
    handle: multitask::KernelHandle,
}

pub(super) enum EpollTargetGuard {
    Handle(multitask::KernelHandle),
    Console(multitask::ConsoleHandle),
}

fn epoll_interest_target(fd: u64) -> Result<EpollInterestTarget, i64> {
    let entry = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).cloned()
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    let handle = entry.handle().clone();
    let (provider, object_id) = match &handle {
        multitask::KernelHandle::InetSocket(socket) => (WAITSET_PROVIDER_NETD, socket.token_id()),
        multitask::KernelHandle::Device(device)
            if entry.rights().allows_read()
                && device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            let access = match device.access_kind() {
                kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
                kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
            };
            if super::super::super::broker_ops::waitset_broker_ops::input_open_description_access(
                device.token_id(),
            ) != Some(access)
            {
                return Err(LINUX_EBADF);
            }
            (WAITSET_PROVIDER_INPUTD, device.token_id())
        }
        multitask::KernelHandle::Console(console) if !current_console_session_is_system() => {
            (WAITSET_PROVIDER_SESSIOND, console.token_id())
        }
        multitask::KernelHandle::RemoteVfs(remote)
            if remote.kind() == multitask::RemoteVfsHandleKind::Inotify =>
        {
            (WAITSET_PROVIDER_VFSD, remote.remote_id())
        }
        multitask::KernelHandle::Pipe(_)
        | multitask::KernelHandle::EventFd(_)
        | multitask::KernelHandle::TimerFd(_)
        | multitask::KernelHandle::SyncFile(_)
        | multitask::KernelHandle::UnixSocket(_) => (
            WAITSET_PROVIDER_KERNEL,
            super::super::local_fd::waitset_object(&handle).ok_or(LINUX_EBADF)?,
        ),
        _ => return Err(LINUX_EPERM),
    };
    Ok(EpollInterestTarget {
        provider,
        object_id,
        handle,
    })
}

pub(super) fn acquire_epoll_target_guard(handle: &multitask::KernelHandle) -> Result<EpollTargetGuard, i64> {
    acquire_descriptor_ref_for_handle(handle)?;
    if let multitask::KernelHandle::Console(console) = handle {
        return Ok(EpollTargetGuard::Console(console.clone()));
    }
    Ok(EpollTargetGuard::Handle(handle.clone()))
}

fn release_epoll_target_guard(guard: EpollTargetGuard) {
    match guard {
        EpollTargetGuard::Handle(handle) => {
            let _ = retire_descriptor_handles(core::iter::once(handle), CloseMode::Deferred);
        }
        EpollTargetGuard::Console(console) => {
            if console.release_descriptor_reference() {
                purge_kernel_epoll_object(WAITSET_PROVIDER_SESSIOND, console.token_id());
            }
        }
    }
}


/// Fail closed to the ordinary scan for any interest whose positive readiness
/// transitions are not covered by the local wake path. In particular write
/// readiness can change via socket options without a corresponding wake.
fn local_read_notification_interest(handle: &multitask::KernelHandle, events: u32) -> bool {
    const READ_BITS: u32 = linux_abi::EPOLLIN | linux_abi::EPOLLRDNORM;
    if events & READ_BITS == 0
        || events & !(READ_BITS | linux_abi::EPOLLERR | linux_abi::EPOLLHUP) != 0
    {
        return false;
    }
    match handle {
        multitask::KernelHandle::EventFd(_) => true,
        multitask::KernelHandle::UnixSocket(socket) => socket.has_epoll_read_notifications(),
        _ => false,
    }
}

pub fn retire_kernel_epoll(token: u64) {
    if let Some(new_gen) = multitask::epoll_retire(token) {
        super::super::super::broker_ops::waitset_broker_ops::wake_local_fd_object(token, new_gen);
    }
}

pub fn purge_kernel_epoll_object(provider: u16, object_id: u64) {
    if provider == 0 || object_id == 0 {
        return;
    }
    let wakes = multitask::epoll_purge_object(provider, object_id);
    for (epoll_token, new_gen) in wakes {
        super::super::super::broker_ops::waitset_broker_ops::wake_local_fd_object(epoll_token, new_gen);
    }
}
