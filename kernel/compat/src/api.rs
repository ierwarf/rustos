pub mod console_host {
    pub use crate::user::console_host::{
        ConsoleHostError, ConsoleProgramSpec, LoadedExecutableImage, load_executable_image_by_path,
        spawn_program_in_session,
    };
}

pub mod syscall {
    pub use crate::user::syscall::init;

    /// Classify one x86 user exception and commit Linux process cleanup only
    /// after the scheduler actually retires its final thread.
    pub fn retire_current_linux_task_due_to_fault(
        vector: u8,
        error_code: Option<u64>,
        cr2: u64,
        rip: u64,
        rsp: u64,
    ) -> kernel_ps::api::UserFaultDisposition {
        crate::user::syscall::retire_current_linux_task_due_to_fault(
            vector, error_code, cr2, rip, rsp,
        )
    }

    /// Attempts lock-free redirection of a Windows PE user-mode hardware
    /// exception onto `ntdll!KiUserExceptionDispatcher` for SEH/VEH handling.
    pub fn try_dispatch_windows_user_exception(
        vector: u8,
        error_code: Option<u64>,
        cr2: u64,
        guard_page: bool,
        frame: &mut kernel_hal::api::UserExceptionFrame,
        xmm: &[u8; 256],
    ) -> bool {
        crate::user::syscall::windows::try_dispatch_windows_user_exception(
            vector, error_code, cr2, guard_page, frame, xmm,
        )
    }

    /// Non-blocking GPU pool housekeeping: revoke leases of an ended provider
    /// generation, open the window barrier and hand finished shares back.
    pub fn service_gpu_pool() {
        crate::user::sysops::amdgpu_render::pump();
    }

    pub fn service_deferred_transfer_releases() -> usize {
        crate::user::syscall::linux::service_deferred_transfer_releases()
    }

    /// Bounded teardown of closed render-node DVM contexts and devmgrd leases
    /// off the foreground ioctl path.
    pub fn service_deferred_render_contexts() -> usize {
        crate::user::sysops::virtgpu_render::reap_dead_contexts_bounded(4)
    }

    pub fn service_deferred_netd_refs() -> usize {
        crate::user::syscall::linux::service_deferred_netd_refs()
    }

    /// Emits the bounded per-second IPC call-path cycle attribution. This is
    /// diagnostics only; nothing consumes it to make a decision.
    pub fn drain_syscall_profile() -> usize {
        crate::user::syscall::drain_syscall_profile()
    }

    pub fn drain_ipc_call_profile() -> usize {
        crate::user::syscall::linux::drain_ipc_call_profile()
    }

    /// Emits the bounded per-second IPC receive/reply-path cycle attribution.
    /// This is diagnostics only; nothing consumes it to make a decision.
    pub fn drain_ipc_server_profile() -> usize {
        crate::user::syscall::linux::ipc_server_profile::drain_ipc_server_profile()
    }

    pub const RETIRED_TASK_CLEANUP_BUDGET: usize =
        crate::user::syscall::linux::RETIRED_TASK_CLEANUP_BUDGET;

    /// Called after actual task/process reclamation, never under a PS lock.
    /// The latch is a capacity hint; loaderd still owns grant/collection.
    pub fn notify_application_capacity_release() {
        crate::user::syscall::linux::ipc_ops::notify_application_capacity_release();
    }

    pub fn service_retired_task_runtime_cleanup(limit: usize) -> usize {
        crate::user::syscall::linux::service_retired_task_runtime_cleanup(limit)
    }
}

pub use syscall::init as init_syscalls;

/// Ring0 fallback for the root supervisor's memory-pressure policy. See
/// `crate::oom_watchdog`.
pub mod oom {
    pub use crate::oom_watchdog::OomWatchdog;

    /// Called from the IRQ-off fault gate when a frame is refused. Two relaxed
    /// stores; no lock, allocation, or process lookup.
    pub fn note_refused_fault(process_id: u64, now_ms: u64) {
        crate::oom_watchdog::note_refused_fault(process_id, now_ms);
    }

    /// One pass from the normal-context fault-frame producer task.
    pub fn service(watchdog: &mut OomWatchdog) -> usize {
        crate::oom_watchdog::service(watchdog)
    }
}

/// Free-page pressure subscriptions for the Ring 3 policy services. See
/// `crate::memory_pressure`.
pub mod pressure {
    /// One normal-context observation pass; latches the subscribers' endpoints
    /// on a threshold edge. Returns the edges latched, for idle accounting.
    pub fn service() -> usize {
        crate::memory_pressure::service()
    }
}

pub mod pager {
    /// Runs a fixed amount of normal-time pager work from nucleus housekeeping.
    ///
    /// Returns the number of dispatch and adoption steps performed, so the
    /// housekeeping caller can account for the work it drove.
    pub fn service_deferred_work() -> usize {
        crate::pager::service_deferred_work()
    }

    pub use crate::pager::{AnonymousFaultOutcome, GuardFaultOutcome, PopulateOutcome, serve_private_file_fault};

    /// Resolves a present `PAGE_GUARD` leaf fault under `IF=0`.
    pub fn serve_present_guard_page_fault(
        request: rustos_user_abi::pager::PagerFaultRequestWire,
        region: rustos_user_abi::pager::PagerVmRegionWire,
    ) -> GuardFaultOutcome {
        crate::pager::serve_present_guard_page_fault(request, region)
    }

    /// Resolves a lazy non-present `PAGE_GUARD` fault under `IF=0`.
    pub fn serve_lazy_guard_page_fault(
        request: rustos_user_abi::pager::PagerFaultRequestWire,
        region: rustos_user_abi::pager::PagerVmRegionWire,
    ) -> GuardFaultOutcome {
        crate::pager::serve_lazy_guard_page_fault(request, region)
    }

    /// Makes one page of the calling task's anonymous mapping resident from syscall context.
    pub fn populate_current_anonymous_page(page: u64, write: bool) -> PopulateOutcome {
        crate::pager::populate_current_anonymous_page(page, write)
    }

    /// Publishes one census of the ring0 anonymous fault path. See
    /// `crate::pager::record_anonymous_fault_census`.
    pub fn record_anonymous_fault_census() {
        crate::pager::record_anonymous_fault_census();
    }

    /// Serves one anonymous first-touch fault in the faulting task's own
    /// context, with no pager round trip. See
    /// `crate::pager::serve_anonymous_first_touch`.
    pub fn serve_anonymous_first_touch(
        request: rustos_user_abi::pager::PagerFaultRequestWire,
        prot: u32,
    ) -> AnonymousFaultOutcome {
        crate::pager::serve_anonymous_first_touch(request, prot)
    }

    /// Resolves one exact anonymous-fork or private-file COW write in the
    /// faulting task, using the bounded IRQ-safe frame and ledger path.
    pub fn serve_private_cow_write(
        request: rustos_user_abi::pager::PagerFaultRequestWire,
        kind: kernel_mm::api::phys::CowFrameKind,
    ) -> AnonymousFaultOutcome {
        crate::pager::serve_private_cow_write(request, kind)
    }
}
