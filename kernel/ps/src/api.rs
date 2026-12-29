//! Public scheduler, process, address-space, and user-state substrate API.
//!
//! - **Owner:** `kernel-ps`; cross-crate kernel callers use this facade.
//! - **Boundary:** Exported task/process IDs never bypass generation, current
//!   context, or lifecycle admission.
//! - **Lifecycle:** APIs expose explicit create/publish, arm/commit/wake,
//!   exec/exit, cleanup acknowledgement, and reclaim operations.
//! - **Concurrency:** Each function documents interrupt, lock, blocking, and
//!   callback context and adds no hidden policy-service wait.
//! - **Failure:** Stale or missing state fails without manufacturing exit,
//!   readiness, or authority.
//! - **Forbidden:** No private scheduler reach-through, split block/yield, or
//!   service policy in ring0.
//! - **Evidence:** `scheduler-lifecycle`,
//!   `process-address-space-lifecycle`, `syscall-simd-lifecycle`, and
//!   `user-memory-access`.
pub use crate::multitask::{
    SleepGuard, SleepLock,
    adopt_ipc_register_simd, begin_ipc_register_simd, IpcRegisterSimdGuard,
    activate_suspended_user_task, activate_suspended_user_tasks,
    activate_suspended_user_tasks_with_commit, arm_block_current_task,
    current_debug_regs, set_current_debug_regs, take_current_user_rax_override,
    win32_park_if_self_suspended, win32_resume_thread, win32_suspend_count, win32_suspend_thread,
    win32_with_stopped_context, StoppedUserContext, Win32SuspendError,
    arm_block_current_task_on_endpoint, arm_block_current_task_on_pager_fault,
    arm_block_current_task_on_pager_service, arm_block_current_task_on_reply,
    attach_reserved_ipc_priority, bind_reserved_ipc_priority, cancel_block_current_task,
    cancel_ipc_priority_reservation, cancel_pager_fault, cancel_process_spawn,
    claim_pager_fault_reply_from_pager, commit_block_current_task_and_yield,
    commit_block_current_task_direct,
    commit_block_current_task_with_fast_reply_and_yield,
    commit_block_current_task_with_fast_reply_direct, commit_fast_ipc_call_handoff_and_yield,
    commit_fast_ipc_call_handoff_direct, commit_ipc_call_handoff, commit_pager_fault_block_and_yield, PagerContinuation,
    complete_fast_ipc_reply_wake_handoff_with_custody, complete_ipc_reply_wake_handoff,
    fast_ipc_reply_deferred, publish_fast_ipc_reply, publish_ipc_reply, settle_deferred_fast_ipc_reply,
    take_deferred_fast_ipc_reply,
    complete_ipc_reply_wake_handoff_with_custody, complete_pager_fault_wake_handoff,
    complete_retired_task_cleanup, consume_pager_fault_reply, current_linux_thread_state,
    take_capacity_release_pending,
    commit_and_protect_pager_vma_for_process_with_ceiling, consume_current_guard_page,
    current_has_guard_page, current_pager_charge_snapshot, current_pager_committed_vma_snapshot,
    current_pager_fault_install_permit, current_pager_vma_snapshot, current_process_has_write_watch,
    current_range_has_guard_page,
    current_thread_may_have_pending_signals, current_user_address_space,
    current_user_ipc_entry, current_user_ipc_identity, current_user_job_charge_group, live_user_thread_ids, current_user_job_policy_allows,
    current_user_process_identity, current_user_process_thread_count, current_user_stack_state,
    current_user_thread_id, current_user_wait_binding, current_windows_exception_dispatcher,
    demote_current_user_task_to_user_class, enter_netd_maint_domain,
    pre_admit_netd_maint_domain, pre_admit_user_workload_domain,
    drain_scheduler_runtime_profile, endpoint_receive_wait, receiver_wait_snapshot, ReceiveWait, exec_current_user_process,
    exec_user_process_by_pid, exec_user_process_by_pid_checked, exit_current_user_process,
    exit_current_user_task, exit_current_user_task_with_status,
    abort_suspended_user_process, abort_suspended_user_thread,
    quiesce_process_siblings_off_cpu, SiblingQuiesceOutcome,
    hardware_rsp_arrivals, inherit_ipc_priority,
    inherit_pager_fault_priority, is_guard_page_armed_for_process, is_user_process_exiting,
    is_user_task_alive, linux_task_affinity, mark_current_process_write_watch,
    update_guard_pages_for_process,
    user_target_abi_if_alive,
    linux_thread_runnable_by_ids, linux_thread_snapshot_by_ids, set_linux_thread_comm_by_ids, live_user_process_identity_by_pid,
    live_user_process_identity_with_exact_exec_path,
    live_process_incarnation, mark_user_process_exiting_once, next_retired_task_cleanup,
    note_process_exit_status, pending_exit_status_of, try_claim_process_termination,
    ProcessTerminationClaim,
    process_generation_by_pid,
    first_user_mapping_conflict, move_pager_vma_range_for_process_with_ceiling, pager_fault_snapshot, pager_vma_regions_for_process, protect_pager_vma_for_process_with_ceiling,
    publish_inherited_pager_vma_for_process, publish_inherited_pager_vmas_for_process,
    publish_pager_vma_for_process, publish_resident_pager_vma_for_process,
    queue_linux_process_sigchld, queue_linux_process_signal, queue_linux_signal,
    register_pager_fault_waiter, release_ipc_priority,
    reserve_ipc_call_donation, reserve_ipc_priority, reserve_pager_fault_with_dispatch_grant,
    reserve_process_spawn, reserve_process_spawn_in, revoke_pager_vma_for_process,
    set_current_linux_tls_fs_base, set_linux_task_affinity, set_next_latency_pick_hint,
    set_next_pick_hint, set_next_process_pick_hint, set_next_spawn_pick_hint,
    set_pager_vma_commit_state_for_process, set_windows_current_thread_affinity,
    set_windows_process_affinity, settle_cancelled_ipc_reply_scheduling_context,
    settle_ipc_reply_scheduling_context,
    spawn_user_process_state_suspended_with_parent_reservation,
    spawn_user_process_suspended_with_scheduling_context,
    spawn_user_process_with_scheduling_context,
    spawn_user_process_without_deferred_reschedule_with_scheduling_context,
    spawn_user_thread_suspended, stop_current_linux_process, take_next_pager_fault_for_rendezvous,
    take_pager_fault_waiter_for, task_has_system_scheduling_class, terminate_user_process,
    terminate_user_process_once, TerminateOutcome,
    terminate_user_task, unmap_pager_vma_for_process, unmap_pager_vma_for_process_with, unmap_pager_vma_for_process_with_ceiling,
    unregister_pager_fault_waiter, validate_fault_request, wake_pager_service_waiter_for_process,
    wake_task, wake_user_task, windows_process_affinity, with_current_mm,
    with_current_process_state, with_current_user_linux_state_mut,
    with_current_user_process_and_linux_thread_state_mut, with_current_user_process_state,
    with_fork_parent_state, with_fork_parent_state_split, with_pager_region_range_held,
    with_process_state_by_pid, with_process_state_by_pid_mut,
    with_process_state_for_teardown_mut,
    with_process_state_by_generation_mut,
    with_validated_fault_address_space, ExecRefusal,
};
#[cfg(rustos_ipc_phase_profile)]
pub use crate::multitask::{diag_switch_call_once, diag_switch_server_loop, diag_switch_stop};
pub use crate::multitask::{
    AffinityCommit, AffinityError, CurrentUserSnapshot, FastIpcCallHandoffOutcome,
    PagerChargeSnapshot, PagerFaultReservation, PagerFaultSlotError, PagerFaultState,
    ExpectedMm, FileVmaPins, fault_charge_group, PagerVmaError, PagerVmaSnapshot, ProcessAffinitySnapshot, RetainedCurrentUserAddressSpace,
    RetainedCurrentUserProcessState, RetiredTaskCleanup, SchedulingContextAdmission,
    SpawnTaskError, Thread, UserFaultDisposition, UserStackState, UserTaskBootstrap,
    UserTaskRegisters, WaitChildResult, DEFAULT_USER_TASK_WEIGHT_MICROS,
};
pub use crate::multitask::{ProcessIdentity, SpawnReservation};
pub use crate::user::abi::UserAbi;
pub use crate::user::epoll::{
    epoll_claim, epoll_create, epoll_ctl, epoll_ctl_with_notifications, epoll_notify_local_object,
    epoll_purge_object, epoll_ready_snapshot, epoll_retire, epoll_snapshot,
    epoll_validate_ready_snapshot, EpollError, EpollHandle, EpollInterestKey, EpollInterestRecord,
    EpollProbeBatch, EpollReadyProbe, EpollReadySnapshot, EpollRegistry, EpollReportState,
};
pub use crate::user::handles::{
    bind_ipc_transfer_receiver_by_tickets, bind_ipc_transfer_tickets,
    claim_ipc_transfer_entries_by_tickets, commit_ipc_transfer_enqueue,
    drop_ipc_transfer_descriptors, drop_ipc_transfer_tickets, drop_ipc_transfers_for_service_epoch,
    reclaim_unbound_socket_transfers, register_ipc_transfer_entries,
    register_new_inet_socket_transfer, take_deferred_ipc_transfer_drops, take_ipc_transfer_entries,
    ConsoleHandle, ConsoleStreamKind, DisplaySurfaceHandle, FileHandleSeekError,
    FileHandleSeekWhence, HandleEntry, HandleReleaseReport, HandleTable, InetSocketHandle,
    IpcTransferRegistryError, KernelHandle, KernelVfsHandle, KernelVfsObject, RemoteVfsAttrStamp,
    RemoteVfsHandle, RemoteVfsHandleKind, SingleHandleRelease, TransferredHandleEntry,
    VfsDirectoryEntry, VfsDirectoryEntryKind, VfsDirectoryHandle,
    FD_CLOEXEC, FIRST_DYNAMIC_FD, MAX_DYNAMIC_FD,
};

pub fn service_deferred_shared_region_reclaims(max_pages: usize) -> usize {
    kernel_ipc_runtime::api::service_deferred_shared_region_reclaims(max_pages)
}
pub use crate::user::linux::{
    LinuxMemoryMapState, LinuxProcessImageInfo, LinuxProcessLaunch, LinuxProcessState,
    LinuxRuntimeProfile, LinuxSigAction, LinuxSignalStack, LinuxTermios, LinuxThreadState,
    LinuxVma, LinuxVmaFlags, LinuxVmaName,
};
pub use crate::user::eventfd::{EventFdError, EventFdHandle, EVENTFD_MAX_COUNTER};
pub use crate::user::sync_file::{
    FenceSource, FenceState, SyncFileHandle, combine_fence_states, has_dynamic_sync_files,
};
pub use crate::user::timerfd::{TimerFdError, TimerFdHandle, TimerFdRead, TimerFdSpec};
pub use crate::user::local_wait::{
    deadline_ns_of as local_fd_deadline_ns_of, readiness_of as local_fd_readiness_of,
    LocalReadiness, LocalRelease, LocalReleaseEffects, LocalWake,
};
pub use crate::user::kcov::{
    KCOV_DISABLE, KCOV_ENABLE, KCOV_INIT_TRACE64, KCOV_MAX_ENTRIES, KCOV_RESET_TRACE,
    KCOV_TRACE_CMP, KCOV_TRACE_PC, KcovError, KcovHandle,
    attach_proxy_for_ipc as attach_proxy_kcov_for_ipc,
    detach_current_task as detach_current_kcov,
    detach_proxy_current_task as detach_proxy_kcov_current_task,
    has_active_cmp as has_active_kcov_cmp,
    submit_user_trace as submit_user_kcov_trace,
};
pub use crate::user::memfd::{
    MemfdError, MemfdHandle, MemfdMappingHold, MemfdObjectRef, ProcSnapshotInfo, WeakMemfdObject,
};
pub use crate::user::pipe::{
    PipeCapacityError, PipeError, PipeHandle, PipeReadError, PipeProgress, PipeRole, PIPE_BUF,
    PIPE_MAX_CAPACITY,
};
pub use crate::multitask::{any_visible_process, for_each_visible_process};
pub use crate::user::process_state::{
    LinuxCapabilities, LinuxPosixPolicy, ProcessSecurityContext, SharedFutexBackingKey,
    UserProcessState, LINUX_DEFAULT_UMASK, LINUX_RLIMIT_COUNT,
};
pub use crate::user::vma_map::{
    UserVma, UserVmaKind, UserVmaMap, MAX_USER_VMA_RECORDS, USER_VMA_SPLIT_HEADROOM,
};
pub use crate::user::socket::{PassedHandle, SocketCredentials};
pub use crate::user::unix_socket::{
    UnixAddress, UnixNamespaceKey, UnixReceivedMessage, UnixRecvIntoOutcome, UnixSendOutcome,
    UnixSocketError,
    UnixSocketHandle, UnixSocketType, UNIX_DEFAULT_BACKLOG, UNIX_DEFAULT_BUF_SIZE,
    UNIX_MAX_BACKLOG, UNIX_MAX_BUF_SIZE, UNIX_MAX_PATH_LEN, UNIX_MAX_SCM_RIGHTS,
    UNIX_MIN_BUF_SIZE, UNIX_SOCK_SEQPACKET,
};
pub use x86_64::VirtAddr;

pub fn current_console_session() -> Option<kernel_object::api::session::ConsoleSessionHandle> {
    crate::multitask::current_console_session()
}

pub fn claim_interruptible_syscall_reschedule() -> bool {
    crate::multitask::claim_interruptible_syscall_reschedule()
}

pub fn request_deferred_reschedule() {
    crate::multitask::request_deferred_reschedule();
}

/// Give an existing local IRQ wake request an earlier scheduler safe point.
/// Does not publish a request, grant priority, or reschedule a remote CPU.
pub fn expedite_pending_device_irq_reschedule() {
    crate::multitask::expedite_pending_device_irq_reschedule();
}

pub use crate::multitask::{
    housekeeping_kicked, kick_housekeeping, kick_netd_close, kick_service_cleanup,
    netd_close_kicked, register_housekeeping_task, register_netd_close_task,
    register_pager_refill_task, register_service_cleanup_task, service_cleanup_kicked,
    take_housekeeping_kick, take_netd_close_kick, take_pager_refill_kick,
    take_service_cleanup_kick, task_slot_available,
};
pub use crate::multitask::{register_child_waiter, unregister_child_waiter, wake_child_waiters};
pub use crate::multitask::{
    notify_resource, snapshot_resource_epochs, wait_for_resource, wait_for_resource_change,
    ResourceEpochSnapshot, RES_COW_MAPPINGS, RES_FRAMES, RES_JOB_PROCESS, RES_PROCESS_SLOT,
    RES_SIBLING_EXIT, RES_TASK_SLOT, RES_VFS_CURSOR, RES_VMA_STABLE,
};
pub use crate::multitask::{
    begin_vfork_wait, cancel_vfork_wait, complete_vfork, live_process_count,
    spawn_user_process_vfork_suspended_with_parent_reservation, take_vfork_done,
    with_fork_parent_vfork_state, with_fork_parent_vfork_state_split, LinuxThreadSnapshot,
};
pub use crate::multitask::{MemoryAccount, MemoryCensusEntry, memory_account, memory_census};
pub use crate::multitask::retirement_work_pending;
pub use crate::multitask::{
    task_capacity_snapshot, CapacityLimit, TaskCapacity, TaskCapacitySnapshot, task_capacity,
};
pub use crate::multitask::{
    job_admits_process, job_collect_members, job_create_child, job_create_application_realm,
    job_create_strict_child,
    job_exec_memory_policy, job_info, job_is_within, job_state,
    job_kill_begin, job_set_limits, JobLimits, LimitMask, LIMIT_UNSET,
    job_drain_killing_pids, job_events_info, job_set_critical, job_wait_events, JobEventsInfo,
    job_session_info, job_set_session_limit, job_charge_client_session,
    job_release_client_session, JobSessionInfo,
    job_memory_qos, job_set_memory_qos, JobMemoryQos,
    job_kmem_class_info, job_kmem_info, job_kmem_total_info, job_set_kmem_class_limit, job_set_kmem_process_limit, job_set_kmem_total_limit, JobKmemInfo,
    acknowledge_vfs_description, reserve_vfs_description_slots, transact_vfs_description,
    DescriptionError, job_charge_client_session_token, job_release_client_session_token,
    job_drain_client_session_tokens,
    job_policy_allows, job_policy_check_shadow, job_policy_info, job_policy_info_for_process,
    job_policy_shadow_divergences, job_set_policy, JobPolicy, JobPolicyInfo,
    job_subtree_contains_process,
    process_job, JobError, JobId, JobInfo, JobState, ROOT_JOB,
};

pub fn request_yield_reschedule() {
    crate::multitask::request_yield_reschedule();
}

pub fn request_user_return_reschedule() {
    crate::multitask::request_user_return_reschedule();
}

pub fn reschedule_if_requested() {
    crate::multitask::reschedule_if_requested();
}

pub fn cond_resched() {
    crate::multitask::cond_resched();
}

pub fn mark_root_idle() {
    crate::multitask::mark_root_idle();
}

pub fn idle_wait_iteration() {
    crate::multitask::idle_wait_iteration();
}

pub mod abi {
    pub use crate::user::abi::*;
}

pub mod epoll {
    pub use crate::user::epoll::*;
}

pub mod handles {
    pub use crate::user::handles::*;
}

pub mod pool_lease {
    pub use crate::user::pool_lease::*;
}

pub mod alarm {
    pub use crate::user::alarm::set;

    /// Deliver every due `SIGALRM`; housekeeping only (it looks processes up
    /// and queues signals).
    pub fn service() -> usize {
        crate::user::alarm::service(crate::arch::clock::monotonic_nanos())
    }
}

pub mod linux {
    pub use crate::user::linux::*;
}

pub mod memfd {
    pub use crate::user::memfd::*;
}

pub mod process_state {
    pub use crate::user::process_state::*;
}

pub mod socket {
    pub use crate::user::socket::*;
}

pub mod syscall {
    pub use crate::user::syscall::*;
}

pub mod sysops {
    pub mod usermem {
        pub use crate::user::sysops::usermem::*;
    }
}

pub mod boot {
    pub fn start(entry: fn(u64)) -> ! {
        crate::multitask::start(entry)
    }

    pub fn start_secondary_cpu() -> ! {
        crate::multitask::start_secondary_cpu()
    }

    pub fn is_initialized() -> bool {
        crate::multitask::is_initialized()
    }

    pub fn service_deferred_work() -> usize {
        crate::multitask::service_deferred_work()
    }
}

pub mod fault {
    use super::UserFaultDisposition;

    pub fn retire_current_user_task_due_to_fault(
        vector: u8,
        error_code: Option<u64>,
        cr2: u64,
        rip: u64,
        rsp: u64,
    ) -> UserFaultDisposition {
        crate::multitask::retire_current_user_task_due_to_fault(vector, error_code, cr2, rip, rsp)
    }

    pub fn halt_current_retired_task() -> ! {
        crate::multitask::halt_current_retired_task()
    }
}

pub mod process {
    use super::{SchedulingContextAdmission, SpawnReservation, SpawnTaskError, UserTaskBootstrap};

    pub fn spawn_user_process_with_scheduling_context(
        address_space: crate::memory::paging::ProcessAddressSpace,
        bootstrap: UserTaskBootstrap,
        weight_micros: u64,
        admission: SchedulingContextAdmission,
        spawn_reservation: SpawnReservation,
    ) -> Result<u64, SpawnTaskError> {
        crate::multitask::spawn_user_process_with_scheduling_context(
            address_space,
            bootstrap,
            weight_micros,
            admission,
            spawn_reservation,
        )
    }

    pub fn spawn_user_process_without_deferred_reschedule_with_scheduling_context(
        address_space: crate::memory::paging::ProcessAddressSpace,
        bootstrap: UserTaskBootstrap,
        weight_micros: u64,
        admission: SchedulingContextAdmission,
        spawn_reservation: SpawnReservation,
    ) -> Result<u64, SpawnTaskError> {
        crate::multitask::spawn_user_process_without_deferred_reschedule_with_scheduling_context(
            address_space,
            bootstrap,
            weight_micros,
            admission,
            spawn_reservation,
        )
    }

    pub fn spawn_user_process_suspended_with_scheduling_context(
        address_space: crate::memory::paging::ProcessAddressSpace,
        bootstrap: UserTaskBootstrap,
        weight_micros: u64,
        admission: SchedulingContextAdmission,
        spawn_reservation: SpawnReservation,
    ) -> Result<u64, SpawnTaskError> {
        crate::multitask::spawn_user_process_suspended_with_scheduling_context(
            address_space,
            bootstrap,
            weight_micros,
            admission,
            spawn_reservation,
        )
    }

    pub fn current_windows_exception_dispatcher() -> Option<u64> {
        crate::multitask::current_windows_exception_dispatcher()
    }
}

pub mod snapshot {
    use super::{
        CurrentUserSnapshot, LinuxProcessState, LinuxThreadState, ProcessSecurityContext,
        RetainedCurrentUserAddressSpace, RetainedCurrentUserProcessState, UserAbi,
        UserProcessState,
    };
    use crate::memory::paging::ProcessAddressSpace;

    pub fn current_user_snapshot() -> Option<CurrentUserSnapshot> {
        crate::multitask::current_user_snapshot()
    }

    pub fn current_user_abi() -> Option<UserAbi> {
        crate::multitask::current_user_abi()
    }

    pub fn current_user_id() -> Option<u64> {
        crate::multitask::current_user_id()
    }

    pub fn current_task_id() -> Option<u64> {
        crate::multitask::current_task_id()
    }

    pub fn current_kernel_stack_guard_probe_address() -> Option<u64> {
        crate::multitask::current_kernel_stack_guard_probe_address()
    }

    pub fn current_scheduling_context_runtime_snapshot()
    -> Option<crate::multitask::SchedulingContextRuntimeSnapshot> {
        crate::multitask::current_scheduling_context_runtime_snapshot()
    }

    pub fn current_process_cpu_time_ns() -> Option<u64> {
        crate::multitask::current_process_cpu_time_ns()
    }

    pub fn current_thread_cpu_time_ns() -> Option<u64> {
        crate::multitask::current_thread_cpu_time_ns()
    }

    pub fn current_user_ipc_identity() -> Option<(u64, crate::multitask::ProcessIdentity)> {
        crate::multitask::current_user_ipc_identity()
    }

    pub fn current_user_log_ids() -> Option<(u64, u64)> {
        crate::multitask::current_user_log_ids()
    }

    pub fn user_log_ids_for_task(task_id: u64) -> Option<(u64, u64)> {
        crate::multitask::user_log_ids_for_task(task_id)
    }

    /// Exact live IPC sender. Kernel tasks use PID zero and their nonzero task
    /// ID; absent, incomplete, closing, and recycled identities return None.
    pub fn ipc_sender_ids_for_task(task_id: u64) -> Option<(u64, u64)> {
        crate::multitask::ipc_sender_ids_for_task(task_id)
    }

    pub fn current_user_process_id() -> Option<u64> {
        crate::multitask::current_user_process_id()
    }

    pub fn parent_process_id_of(process_id: u64) -> Option<u64> {
        crate::multitask::parent_process_id_of(process_id)
    }

    pub fn retain_current_user_process_state() -> Option<RetainedCurrentUserProcessState> {
        crate::multitask::retain_current_user_process_state()
    }

    pub fn current_user_address_space() -> Option<RetainedCurrentUserAddressSpace> {
        crate::multitask::current_user_address_space()
    }

    pub fn with_current_user_process_state<R>(
        f: impl FnOnce(u64, UserAbi, &UserProcessState) -> R,
    ) -> Option<R> {
        crate::multitask::with_current_user_process_state(f)
    }

    pub fn with_current_user_process_state_mut<R>(
        f: impl FnOnce(u64, UserAbi, &mut UserProcessState) -> R,
    ) -> Option<R> {
        crate::multitask::with_current_user_process_state_mut(f)
    }

    pub fn with_current_user_linux_state_mut<R>(
        f: impl FnOnce(
            u64,
            u64,
            UserAbi,
            &mut ProcessAddressSpace,
            &mut Option<LinuxProcessState>,
            &mut Option<LinuxThreadState>,
        ) -> R,
    ) -> Option<R> {
        crate::multitask::with_current_user_linux_state_mut(f)
    }

    pub fn with_current_user_process_and_linux_thread_state_mut<R>(
        f: impl FnOnce(u64, u64, UserAbi, &mut UserProcessState, &mut Option<LinuxThreadState>) -> R,
    ) -> Option<R> {
        crate::multitask::with_current_user_process_and_linux_thread_state_mut(f)
    }

    pub fn with_current_mm<R>(f: impl FnOnce(&ProcessAddressSpace) -> R) -> Option<R> {
        crate::multitask::with_current_mm(f)
    }

    pub fn with_process_state_by_pid_mut<R>(
        process_id: u64,
        f: impl FnOnce(&mut UserProcessState) -> R,
    ) -> Option<R> {
        crate::multitask::with_process_state_by_pid_mut(process_id, f)
    }

    pub fn with_current_process_credentials<R>(
        f: impl FnOnce(ProcessSecurityContext) -> R,
    ) -> Option<R> {
        crate::multitask::with_current_process_credentials(f)
    }
}

pub mod task {
    pub fn timer_interrupt_handler_addr() -> u64 {
        crate::multitask::timer_interrupt_handler_addr()
    }

    pub fn rtc_interrupt_handler_addr() -> u64 {
        crate::multitask::rtc_interrupt_handler_addr()
    }

    pub fn software_schedule_interrupt_handler_addr() -> u64 {
        crate::multitask::software_schedule_interrupt_handler_addr()
    }

    pub fn yield_now() {
        crate::multitask::yield_now();
    }

    pub fn arm_block_current_task() -> bool {
        crate::multitask::arm_block_current_task()
    }

    pub fn cancel_block_current_task() -> bool {
        crate::multitask::cancel_block_current_task()
    }

    pub fn wake_task(task_id: u64) -> bool {
        crate::multitask::wake_task(task_id)
    }
}

pub mod wait {
    use super::WaitChildResult;

    pub fn wait_for_child(
        parent_process_id: u64,
        target_pid: i64,
        include_stopped: bool,
        include_continued: bool,
    ) -> WaitChildResult {
        crate::multitask::wait_for_child(
            parent_process_id,
            target_pid,
            include_stopped,
            include_continued,
        )
    }
}

pub use crate::multitask::active_task_count;
pub use crate::user::sysops::{drain_user_copy_profile, force_drain_user_copy_profile};

pub use boot::{is_initialized, service_deferred_work, start, start_secondary_cpu};
pub use fault::{halt_current_retired_task, retire_current_user_task_due_to_fault};
pub use snapshot::{
    current_process_cpu_time_ns, current_scheduling_context_runtime_snapshot, current_task_id, current_thread_cpu_time_ns,
    current_user_abi, current_user_id, current_user_log_ids, current_user_process_id,
    current_user_snapshot, parent_process_id_of, retain_current_user_process_state,
    user_log_ids_for_task, with_current_process_credentials, with_current_user_process_state_mut,
};
pub use task::{
    rtc_interrupt_handler_addr, software_schedule_interrupt_handler_addr,
    timer_interrupt_handler_addr, yield_now,
};
pub use wait::wait_for_child;
