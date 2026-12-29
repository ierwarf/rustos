// RING3-MIGRATION-REFERENCE START: decode exception: syscalld owns Win32
// syscall routing policy. Ring0 keeps module dispatch substrate.
mod afd_args;
mod api;
mod dir_notify;
mod drive_map;
mod dispatch;
mod fs_object;
mod job;
mod net_socket;
mod nt_dispatch;
mod platform;
mod process_thread;
mod registry;
mod sync;
mod token;
mod va_search;

pub use api::Api;
pub(crate) use dispatch::dispatch_syscall;
pub(in crate::user::syscall) use nt_dispatch::find_ntdll_export_in_address_space;
pub(crate) use process_thread::try_dispatch_windows_user_exception;
pub(in crate::user::syscall) use sync::{
    WinsrvWakeError, winsrv_publish_event, winsrv_signal_event,
};

/// Registers `memfd` as the read-only session section of the window server.
pub(in crate::user::syscall) fn winsrv_publish_session(memfd: crate::multitask::MemfdHandle) {
    let size = memfd.len() as u64;
    fs_object::publish_reserved_section(
        rustos_user_abi::syscall::WINSRV_SESSION_SECTION,
        memfd,
        size,
        rustos_user_abi::windows::PAGE_READONLY,
    );
}

/// Publishes the Windows platform profile (`runtimed` only; the caller checks).
pub(in crate::user::syscall) fn publish_platform(
    platform: rustos_user_abi::platform::WindowsPlatform,
) -> Result<(), ()> {
    platform::publish(platform).map_err(|_| ())
}

pub(crate) fn notify_vfs_dir_change(remote_id: u64) {
    dir_notify::notify_vfs_dir_change(remote_id);
}

pub(crate) fn notify_local_dir_change(path: &str, action: u32, filter: u32) {
    dir_notify::notify_local_dir_change(path, action, filter);
}

/// Releases Win32 compat state keyed by `pid` that is not owned by the process
/// object itself. Called from the common process-termination funnel.
pub(crate) fn forget_process(pid: u64) {
    nt_dispatch::forget_delete_on_close_process(pid);
    fs_object::forget_process(pid);
    dir_notify::forget_process(pid);
    let dropped_jobs = crate::multitask::with_process_state_for_teardown_mut(pid, |st| {
        let jobs = &mut st.win32_objects_mut().jobs;
        if jobs.is_empty() {
            return alloc::vec::Vec::new();
        }
        let mut out = alloc::vec::Vec::with_capacity(jobs.len());
        while let Some(entry) = jobs.pop() {
            out.push(entry.job_id);
        }
        out
    })
    .unwrap_or_default();
    if !dropped_jobs.is_empty() {
        job::on_process_exit(pid, &dropped_jobs);
    } else {
        job::on_process_exit(pid, &[]);
    }
    sync::notify_task_exited(pid, 0, true);
}
// RING3-MIGRATION-REFERENCE END: syscalld-owned Win32 routing decode exception.
