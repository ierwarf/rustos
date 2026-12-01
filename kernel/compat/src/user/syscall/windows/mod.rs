// RING3-MIGRATION-REFERENCE START: decode exception: syscalld owns Win32
// syscall routing policy. Ring0 keeps module dispatch substrate.
mod api;
mod dispatch;
mod fs_object;
mod net_socket;
mod nt_dispatch;
mod process_thread;
mod registry;
mod sync;

pub use api::Api;
pub(crate) use dispatch::dispatch_syscall;

/// Releases Win32 compat state keyed by `pid` that is not owned by the process
/// object itself. Called from the common process-termination funnel.
pub(crate) fn forget_process(pid: u64) {
    nt_dispatch::forget_delete_on_close_process(pid);
}
// RING3-MIGRATION-REFERENCE END: syscalld-owned Win32 routing decode exception.
