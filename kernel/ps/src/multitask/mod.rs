pub(crate) mod slot_dir;
pub(in crate::multitask) mod irq_pool;
pub(in crate::multitask) mod task_table;
#[cfg(rustos_kcov)]
pub(crate) use self::task_table::{kcov_slots_for_task, kcov_view_for_slot};
mod child_wait;
mod child_waiter_table;
mod resource_wait;
mod resource_wait_table;
mod context;
pub use self::child_wait::{register_child_waiter, unregister_child_waiter, wake_child_waiters};
pub use self::resource_wait::{
    notify_resource, snapshot_resource_epochs, wait_for_resource, wait_for_resource_change,
    ResourceEpochSnapshot, RES_COW_MAPPINGS, RES_FRAMES, RES_JOB_PROCESS, RES_PROCESS_SLOT,
    RES_SIBLING_EXIT, RES_TASK_SLOT, RES_VFS_CURSOR, RES_VMA_STABLE,
};
mod vfork_wait;
mod vfork_table;
pub use self::vfork_wait::{
    begin_vfork_wait, cancel_vfork_wait, complete_vfork, take_vfork_done,
};
mod housekeeping_kick;
mod kick_slot;
pub use self::housekeeping_kick::{
    housekeeping_kicked, kick_housekeeping, kick_housekeeping_executor, kick_netd_close,
    kick_service_cleanup, netd_close_kicked, prioritize_housekeeping, register_housekeeping_task,
    register_netd_close_task, register_pager_refill_task, register_service_cleanup_task,
    service_cleanup_kicked, take_housekeeping_kick, take_netd_close_kick, take_pager_refill_kick,
    take_service_cleanup_kick, task_slot_available,
};
mod cpu_local;
pub(crate) use cpu_local::current_cpu_task_slot;
mod current;
mod user_copy;
pub(crate) use {current::with_current_user_copy_mm, user_copy::UserCopyAddressSpace};
mod current_identity;
mod deferred_wake;
mod guard_pages;
mod irq;
mod irq_leaf;
mod pager_fault;
mod pager_vma;
mod process_placement;
mod process_state_lock;
pub use process_state_lock::{SleepGuard, SleepLock};
mod process_state_wait;
mod process_state_word;
mod process_table;
pub use task_table::active_task_count;
mod reschedule_observation;
mod request_word;
mod retirement;
mod run_authority;
mod scheduler;
mod scheduling_api;
mod spawn;
mod task_capacity;
mod task_id;

use core::{cell::Cell, mem, sync::atomic::AtomicU64};

use x86_64::instructions::{hlt, interrupts};
use x86_64::registers::rflags::RFlags;
use x86_64::VirtAddr;

use self::cpu_local::{
    current_cpu_task_slot_admitted, scheduler_initialized, task_slot_is_running,
};
use self::task_id::{allocate_task_id, NEXT_TASK_ID};
use crate::io::session::ConsoleSessionHandle;
use crate::memory::paging::ProcessAddressSpace;
use crate::user::abi::UserAbi;
use crate::user::linux::{
    LinuxMemoryMapState, LinuxProcessState, LinuxRuntimeProfile, LinuxThreadState,
};
use crate::user::process_state::{
    ProcessSecurityContext, UserProcessState, WindowsProcessRuntimeState, WindowsThreadRuntimeState,
};

pub use self::current::{
    MemoryAccount, MemoryCensusEntry, memory_account, memory_census,
    activate_suspended_user_task, activate_suspended_user_tasks,
    activate_suspended_user_tasks_with_commit, arm_block_current_task,
    arm_block_current_task_on_endpoint, arm_block_current_task_on_pager_fault,
    arm_block_current_task_on_pager_service, arm_block_current_task_on_reply,
    attach_reserved_ipc_priority, bind_reserved_ipc_priority, cancel_block_current_task,
    cancel_ipc_priority_reservation, commit_ipc_call_handoff,
    complete_fast_ipc_reply_wake_handoff_with_custody, complete_ipc_reply_wake_handoff,
    fast_ipc_reply_deferred, publish_fast_ipc_reply, publish_ipc_reply, settle_deferred_fast_ipc_reply,
    take_deferred_fast_ipc_reply,
    complete_ipc_reply_wake_handoff_with_custody, complete_pager_fault_wake_handoff,
    complete_retired_task_cleanup, current_console_session, current_linux_thread_state,
    current_pager_charge_snapshot, current_pager_committed_vma_snapshot,
    current_pager_fault_install_permit, current_pager_vma_snapshot,
    current_process_cpu_time_ns, current_scheduling_context_runtime_snapshot, current_thread_cpu_time_ns,
    current_kernel_stack_guard_probe_address, current_task_id,
    current_thread_may_have_pending_signals, current_user_abi, current_user_address_space,
    current_user_id, current_user_ipc_entry, current_user_ipc_identity, current_user_job_charge_group, live_user_thread_ids, current_user_job_policy_allows, current_user_log_ids, current_user_process_id, current_user_process_identity,
    current_user_process_thread_count, current_user_snapshot, current_user_stack_state,
    current_user_thread_id, current_user_wait_binding, current_windows_exception_dispatcher,
    demote_current_user_task_to_user_class, enter_netd_maint_domain,
    pre_admit_netd_maint_domain, pre_admit_user_workload_domain,
    endpoint_receive_wait, receiver_wait_snapshot, ReceiveWait, exec_current_user_process, exec_user_process_by_pid,
    exec_user_process_by_pid_checked, exit_current_user_process, exit_current_user_task,
    exit_current_user_task_with_status, abort_suspended_user_process, abort_suspended_user_thread,
    quiesce_process_siblings_off_cpu, SiblingQuiesceOutcome,
    halt_current_retired_task, inherit_ipc_priority, inherit_pager_fault_priority,
    is_user_process_exiting, is_user_task_alive, ipc_sender_ids_for_task, linux_task_affinity, linux_thread_runnable_by_ids, linux_thread_snapshot_by_ids, set_linux_thread_comm_by_ids,
    user_target_abi_if_alive,
    live_user_process_identity_by_pid, live_user_process_identity_with_exact_exec_path,
    mark_user_process_exiting_once, next_retired_task_cleanup, retirement_work_pending,
    note_process_exit_status, pending_exit_status_of, try_claim_process_termination,
    pager_vma_regions_for_process, parent_process_id_of, process_generation_by_pid,
    publish_inherited_pager_vma_for_process, publish_inherited_pager_vmas_for_process,
    publish_pager_vma_for_process, publish_resident_pager_vma_for_process,
    queue_linux_process_sigchld, queue_linux_process_signal, queue_linux_signal,
    release_ipc_priority, reserve_ipc_call_donation,
    reserve_ipc_priority, retain_current_user_process_state, retire_current_user_task_due_to_fault,
    revoke_pager_vma_for_process, service_deferred_work, take_capacity_release_pending,
    set_current_linux_tls_fs_base, set_linux_task_affinity, set_next_latency_pick_hint,
    set_next_pick_hint, set_next_process_pick_hint, set_next_spawn_pick_hint,
    set_windows_current_thread_affinity, set_windows_process_affinity,
    settle_cancelled_ipc_reply_scheduling_context, settle_ipc_reply_scheduling_context,
    stop_current_linux_process, task_has_system_scheduling_class, terminate_user_process,
    terminate_user_process_once, TerminateOutcome,
    terminate_user_task, user_log_ids_for_task, wait_for_child,
    wake_pager_service_waiter_for_process, wake_task, wake_user_task, windows_process_affinity,
    with_current_mm, with_current_process_credentials, with_current_process_state,
    with_current_user_linux_state_mut,
    with_current_user_process_and_linux_thread_state_mut, with_current_user_process_state,
    with_current_user_process_state_mut, with_fork_parent_state, with_fork_parent_state_split,
    with_fork_parent_vfork_state, with_fork_parent_vfork_state_split, with_pager_region_range_held,
    with_process_state_by_pid,
    with_process_state_by_pid_mut, with_process_state_for_teardown_mut, with_process_state_by_generation_mut, ExecRefusal, PagerChargeSnapshot,
};
pub use self::process_table::{
    any_visible_process, for_each_visible_process, for_each_visible_process_state_mut,
    live_process_count, live_process_incarnation,
};
pub use self::pager_fault::{
    cancel_pager_fault, claim_pager_fault_reply_from_pager, consume_pager_fault_reply,
    mark_pager_fault_blocked, pager_fault_snapshot, register_pager_fault_waiter,
    reserve_pager_fault_with_dispatch_grant,
    take_next_pager_fault_for_rendezvous, take_pager_fault_waiter_for,
    unregister_pager_fault_waiter, PagerFaultReservation, PagerFaultSlotError, PagerFaultState,
};
pub use self::guard_pages::{
    consume_current_guard_page, current_has_guard_page, current_process_has_write_watch,
    current_range_has_guard_page, is_guard_page_armed_for_process,
    mark_current_process_write_watch, update_guard_pages_for_process,
};
pub use self::pager_vma::{
    FileVmaPins, fault_charge_group,
    commit_and_protect_for_process_with_ceiling as commit_and_protect_pager_vma_for_process_with_ceiling,
    first_mapping_conflict as first_user_mapping_conflict,
    move_for_process_with_ceiling as move_pager_vma_range_for_process_with_ceiling,
    protect_for_process_with_ceiling as protect_pager_vma_for_process_with_ceiling,
    set_commit_state_for_process as set_pager_vma_commit_state_for_process,
    unmap_for_process as unmap_pager_vma_for_process,
    unmap_for_process_with as unmap_pager_vma_for_process_with,
    unmap_for_process_with_ceiling as unmap_pager_vma_for_process_with_ceiling,
    validate_fault_request,
    with_validated_fault_address_space, ExpectedMm, PagerFaultInstallPermit, PagerVmaError, PagerVmaSnapshot,
};
pub use self::process_table::{
    cancel_spawn as cancel_process_spawn, reserve_spawn as reserve_process_spawn,
    reserve_spawn_in as reserve_process_spawn_in, ProcessIdentity, ProcessTerminationClaim,
    SpawnReservation,
};
pub use self::process_table::jobs::{
    job_admits_process, job_collect_members, job_create_child, job_create_application_realm,
    job_create_strict_child,
    job_exec_memory_policy, job_info, job_is_within, job_state,
    job_kill_begin, job_set_limits, JobLimits, LimitMask, LIMIT_UNSET,
    job_drain_killing_pids, job_events_info, job_set_critical, job_wait_events, JobEventsInfo,
    job_policy_allows, job_policy_check_shadow, job_policy_info, job_policy_info_for_process,
    job_policy_shadow_divergences, job_set_policy, JobPolicy, JobPolicyInfo,
    job_subtree_contains_process, job_session_info, job_set_session_limit,
    job_charge_client_session, job_release_client_session, JobSessionInfo,
    job_memory_qos, job_set_memory_qos, JobMemoryQos,
    job_kmem_class_info, job_kmem_info, job_kmem_total_info, job_set_kmem_class_limit, job_set_kmem_process_limit, job_set_kmem_total_limit, JobKmemInfo,
    acknowledge_vfs_description, reserve_vfs_description_slots, transact_vfs_description,
    DescriptionError, job_charge_client_session_token, job_release_client_session_token,
    job_drain_client_session_tokens,
    process_job, JobError, JobId, JobInfo, JobState, JOB_MAX_DEPTH, ROOT_JOB,
};
pub use self::retirement::UserFaultDisposition;
pub use self::scheduler::rsp_handoff::hardware_rsp_arrivals;
pub use self::scheduler::smp::drain_fast_ipc_eligibility_rejections;
pub use self::scheduler::{
    adopt_ipc_register_simd, begin_ipc_register_simd, IpcRegisterSimdGuard,
    drain_scheduler_runtime_profile, AffinityCommit, AffinityError, FastIpcCallHandoffOutcome,
    ProcessAffinitySnapshot, StoppedUserContext, Win32SuspendError, current_debug_regs,
    set_current_debug_regs, take_current_user_rax_override, win32_park_if_self_suspended,
    win32_resume_thread, win32_suspend_count, win32_suspend_thread, win32_with_stopped_context,
};
pub use self::scheduling_api::{SchedulingContextAdmission, SchedulingContextRuntimeSnapshot};

pub use self::task_capacity::{
    capacity as task_capacity, task_capacity_snapshot, CapacityLimit, TaskCapacity,
    TaskCapacitySnapshot,
};

pub(crate) fn expedite_pending_device_irq_reschedule() {
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    if nucleus_core::util::lockdep::irq_context_depth() != 0
        && reschedule_observation::request_pending(cpu)
    {
        crate::arch::timer::request_local_device_wake_edge();
    }
}

pub(crate) use self::irq::{
    claim_interruptible_syscall_reschedule, cond_resched, request_deferred_reschedule,
    request_user_return_reschedule, request_yield_reschedule, reschedule_if_requested,
};
pub use self::irq::{
    commit_block_current_task_and_yield, commit_block_current_task_direct,
    commit_block_current_task_with_fast_reply_and_yield,
    commit_block_current_task_with_fast_reply_direct, commit_fast_ipc_call_handoff_and_yield,
    commit_fast_ipc_call_handoff_direct, commit_pager_fault_block_and_yield, PagerContinuation,
    rtc_interrupt_handler_addr, software_schedule_interrupt_handler_addr,
    timer_interrupt_handler_addr, yield_now,
};
#[cfg(rustos_ipc_phase_profile)]
pub use self::irq::{diag_switch_call_once, diag_switch_server_loop, diag_switch_stop};
pub use self::spawn::{
    spawn_user_process_state_suspended_with_parent_reservation,
    spawn_user_process_vfork_suspended_with_parent_reservation,
    spawn_user_process_suspended_with_scheduling_context,
    spawn_user_process_with_scheduling_context,
    spawn_user_process_without_deferred_reschedule_with_scheduling_context,
    spawn_user_thread_suspended, start, start_secondary_cpu,
};

// The scheduler quantum lives with the clockevent (`arch::timer::QUANTUM_NANOS`,
// four milliseconds: a one-millisecond edge spent a material fraction of a vCPU
// re-entering the scheduler with no competing task, and four keeps worst-case
// fair-class dispatch latency well inside a 60 Hz frame). Explicit wakeups, IPC
// handoffs, and remote mailbox notifications use immediate software/IPI safe
// points and are not delayed by it. The root thread's *weight* is independent.
const MAIN_THREAD_WEIGHT_MICROS: u64 = 4_000;
const MIN_THREAD_WEIGHT_MICROS: u64 = 1;
const MAX_THREAD_WEIGHT_MICROS: u64 = 10_000;
pub const DEFAULT_USER_TASK_WEIGHT_MICROS: u64 = 100;
const USER_TASK_EXEC_PATH_CAPACITY: usize = 192;

static USER_RETURN_RESCHEDULE_ARMED: [nucleus_core::util::cache_padded::CachePadded<AtomicU64>; nucleus_core::util::lockdep::MAX_TRACKED_CPUS] =
    [const { nucleus_core::util::cache_padded::CachePadded::new(AtomicU64::new(0)) }; nucleus_core::util::lockdep::MAX_TRACKED_CPUS];

pub fn is_initialized() -> bool {
    scheduler_initialized()
}

pub fn mark_root_idle() {
    assert!(scheduler::current_observation::mark_root_idle(), "root idle lost original Current custody");
    crate::debug::record_milestone(crate::debug::LogCategory::Sched, "smp-cpu-idle-enter", 0, 1);
}

pub fn idle_wait_iteration() {
    #[cfg(not(test))]
    {
        let cpu = nucleus_core::util::lockdep::current_cpu_index();
        if scheduler_initialized() && scheduler::idle_poll::adaptive_poll_before_hlt(cpu) {
            irq::yield_now();
            return;
        }
        if scheduler_initialized() {
            let _ = kernel_mm::api::phys::zero_pool_scrub_step(16);
        }
        x86_64::instructions::interrupts::disable();
        if scheduler_initialized()
            && (scheduler::other_dispatch_work_pending(cpu)
                || reschedule_observation::request_pending(cpu))
        {
            x86_64::instructions::interrupts::enable();
            irq::yield_now();
            return;
        }
        let sleep_start = crate::arch::clock::monotonic_nanos();
        // Suppress periodic 4 ms LAPIC ticks while idle (NO_HZ_IDLE) once this
        // CPU has delivered its boot-time first clockevent: APs disarm the
        // deadline MSR completely until an IPI/IRQ arrives, and the BSP sleeps
        // until the earliest of the next sleeper deadline or its coarse idle
        // horizon (15.6 ms if a Windows KUSER_SHARED_DATA consumer exists, else
        // 250 ms; kept at 4 ms if pager-fault refill is pending).
        const BSP_IDLE_TICK_BACKSTOP_NANOS: u64 = 250_000_000;
        const BSP_IDLE_TICK_WINDOWS_KUSER_NANOS: u64 = 15_625_000;
        if scheduler_initialized() && irq::first_clockevent_recorded(cpu) {
            let bsp_horizon = if cpu == 0 {
                if kernel_mm::api::frame_capability::pager_fault_frame_refill_requested() {
                    None
                } else if crate::user::windows_kuser::is_active() {
                    Some(BSP_IDLE_TICK_WINDOWS_KUSER_NANOS)
                } else {
                    Some(BSP_IDLE_TICK_BACKSTOP_NANOS)
                }
            } else {
                None
            };
            crate::arch::timer::enter_tickless_idle(bsp_horizon);
        }
        x86_64::instructions::interrupts::enable_and_hlt();
        x86_64::instructions::interrupts::without_interrupts(
            crate::arch::timer::exit_tickless_idle,
        );
        if scheduler_initialized() {
            scheduler::idle_poll::record_idle_hlt_sleep(cpu, sleep_start);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnTaskError {
    InvalidWeightMicros,
    /// No dynamic task slot could be reserved (the scheduler task table is
    /// exhausted, or the only free slot's producer row has not drained yet).
    NoFreeTaskSlot,
    MemoryQuota,
    /// A new process would exceed the `processes.max` of its Job or of an
    /// ancestor (or the root process directory ceiling).
    ProcessLimit,
    /// The kernel stack backing for the new thread could not be allocated.
    ThreadStackAllocation,
    /// The process's Job, or an ancestor Job, is at its `threads.max` limit.
    JobThreadLimit,
    /// The process's Job is at its thread kernel-memory budget, so the new
    /// thread's stack cannot be charged to it.
    JobThreadMemory,
    /// The process is exiting, already reaped, or its pin is closed.
    ProcessExiting,
    /// The process is replacing its image (exec) and admits no new thread.
    ProcessExecInProgress,
    /// The creating thread is not a live, admitted user task of the process
    /// (its identity retired, or its address-space generation changed).
    ThreadCreatorUnavailable,
    /// The reserved thread was refused at suspended publication (the process
    /// began exiting, scheduling-context admission, or no usable CPU
    /// affinity), or its producer custody was abandoned.
    ThreadPublicationRefused,
    /// The thread's Windows TEB/thread identity could not be materialized in
    /// the exact process address-space generation.
    ThreadMaterializationFailed,
}

pub use retirement::RetiredTaskCleanup;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentUserSnapshot {
    abi: UserAbi,
    thread_id: u64,
    process_id: u64,
    process_generation: u64,
    console_session: ConsoleSessionHandle,
    security: ProcessSecurityContext,
}

pub struct RetainedCurrentUserProcessState {
    process_id: u64,
    abi: UserAbi,
    process: process_table::ProcessRef,
}

pub struct RetainedCurrentUserAddressSpace {
    abi: UserAbi,
    process_id: u64,
    thread_id: u64,
    identity: ProcessIdentity,
    process: process_table::ProcessRef,
}

pub enum WaitChildResult {
    Exited { pid: u64, status: i32 },
    StateChanged { pid: u64, status: i32 },
    Pending,
    NoMatchingChild,
}

impl RetainedCurrentUserProcessState {
    pub const fn process_id(&self) -> u64 {
        self.process_id
    }

    pub const fn abi(&self) -> UserAbi {
        self.abi
    }

    pub fn with_process_state<R>(&self, f: impl FnOnce(&UserProcessState) -> R) -> R {
        let Some(result) = self.process.with_visible_state(|_, state| f(state)) else {
            panic!(
                "multitask: retained current process {:?} crossed an exec staging boundary",
                self.process.handle()
            );
        };
        result
    }

    pub fn with_process_state_mut<R>(&self, f: impl FnOnce(&mut UserProcessState) -> R) -> R {
        let Some(result) = self.process.with_visible_state_mut(|_, state| f(state)) else {
            panic!(
                "multitask: retained current process {:?} crossed an exec staging boundary",
                self.process.handle()
            );
        };
        result
    }

    pub fn try_with_process_state<R>(&self, f: impl FnOnce(&UserProcessState) -> R) -> Option<R> {
        self.process.with_visible_state(|_, state| f(state))
    }

    pub fn try_with_process_state_mut<R>(
        &self,
        f: impl FnOnce(&mut UserProcessState) -> R,
    ) -> Option<R> {
        self.process.with_visible_state_mut(|_, state| f(state))
    }

    pub fn live_identity_generations(&self) -> Option<(u32, u32)> {
        self.process
            .live_identity()
            .map(|id| (id.process_generation(), id.mm_generation()))
    }

    pub fn visit_pager_vma_regions_in_range(
        &self,
        start: u64,
        end: u64,
        f: impl FnMut(&rustos_user_abi::pager::PagerVmRegionWire),
    ) -> Result<(), pager_vma::PagerVmaError> {
        let (vma_handle, vma_identity) = self
            .process
            .vma_owner()
            .ok_or(pager_vma::PagerVmaError::Stale)?;
        pager_vma::visit_regions_in_range(vma_handle, vma_identity, start, end, f)
    }
}

impl RetainedCurrentUserAddressSpace {
    pub const fn abi(&self) -> UserAbi {
        self.abi
    }

    pub const fn process_id(&self) -> u64 {
        self.process_id
    }

    pub const fn thread_id(&self) -> u64 {
        self.thread_id
    }

    pub const fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    pub fn with_process_state<R>(&self, f: impl FnOnce(&UserProcessState) -> R) -> R {
        let Some(result) = self
            .process
            .with_exact_visible_state(self.identity, |_, state| f(state))
        else {
            panic!(
                "multitask: retained current process {:?} crossed its exact MM generation",
                self.identity
            );
        };
        result
    }

    pub fn try_with_process_state<R>(&self, f: impl FnOnce(&UserProcessState) -> R) -> Option<R> {
        self.process
            .with_exact_visible_state(self.identity, |_, state| f(state))
    }

    pub fn try_with_address_space<R>(
        &self,
        f: impl FnOnce(&ProcessAddressSpace) -> R,
    ) -> Option<R> {
        self.process
            .with_exact_visible_state(self.identity, |_, state| f(state.address_space()))
    }
}

impl SpawnTaskError {
    /// The capacity-authority limit that produced this refusal, if one did.
    /// Job limits (`threads.max`, thread kernel-memory budget) are granted by
    /// Ring3 policy and are not authority-derived, so they name none; the
    /// caller reports the value through `TaskCapacity::limit_value`.
    pub const fn rejecting_limit(self) -> Option<CapacityLimit> {
        match self {
            Self::NoFreeTaskSlot => Some(CapacityLimit::TaskDirectory),
            Self::ProcessLimit => Some(CapacityLimit::ProcessDirectory),
            Self::ThreadStackAllocation => Some(CapacityLimit::KernelStack),
            Self::InvalidWeightMicros
            | Self::MemoryQuota
            | Self::JobThreadLimit
            | Self::JobThreadMemory
            | Self::ProcessExiting
            | Self::ProcessExecInProgress
            | Self::ThreadCreatorUnavailable
            | Self::ThreadPublicationRefused
            | Self::ThreadMaterializationFailed => None,
        }
    }

    pub fn summary(&self) -> &'static str {
        match self {
            Self::InvalidWeightMicros => "thread weight is outside the supported range",
            Self::NoFreeTaskSlot => "scheduler task table is full",
            Self::MemoryQuota => "process memory or kernel memory quota exceeded",
            Self::ProcessLimit => "job process limit reached",
            Self::ThreadStackAllocation => "kernel stack allocation for the thread failed",
            Self::JobThreadLimit => "job threads limit reached",
            Self::JobThreadMemory => "job thread kernel-memory budget exhausted",
            Self::ProcessExiting => "process is exiting",
            Self::ProcessExecInProgress => "process exec is in progress",
            Self::ThreadCreatorUnavailable => "creating thread is not a live admitted user task",
            Self::ThreadPublicationRefused => "thread publication was refused",
            Self::ThreadMaterializationFailed => "thread identity could not be materialized",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UserTaskRegisters {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct UserStackState {
    pub reserve_start: u64,
    pub reserve_end: u64,
    pub committed_start: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct LinuxThreadSnapshot {
    pub process_id: u64,
    pub thread_id: u64,
    pub console_session: ConsoleSessionHandle,
    pub user_stack: Option<UserStackState>,
    pub thread_state: LinuxThreadState,
}

impl UserStackState {
    pub const fn new(reserve_start: u64, reserve_end: u64, committed_start: u64) -> Self {
        Self {
            reserve_start,
            reserve_end,
            committed_start,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UserTaskBootstrap {
    pub abi: UserAbi,
    pub entry: VirtAddr,
    pub stack_pointer: VirtAddr,
    pub registers: UserTaskRegisters,
    pub user_stack: Option<UserStackState>,
    pub linux_process_state: Option<LinuxProcessState>,
    pub linux_memory_map: Option<LinuxMemoryMapState>,
    pub linux_runtime_profile: Option<LinuxRuntimeProfile>,
    pub linux_thread_state: Option<LinuxThreadState>,
    pub windows_runtime: Option<WindowsProcessRuntimeState>,
    pub windows_thread_state: Option<WindowsThreadRuntimeState>,
    pub console_session: ConsoleSessionHandle,
    pub logical_admin: bool,
    /// Kernel bootstrap grant, never derived from a user path or admin flag.
    pub root_job_authority: bool,
    exec_path: [u8; USER_TASK_EXEC_PATH_CAPACITY],
    exec_path_len: usize,
}

impl UserTaskBootstrap {
    pub fn new(abi: UserAbi, entry: VirtAddr, stack_pointer: VirtAddr) -> Self {
        Self {
            abi,
            entry,
            stack_pointer,
            registers: UserTaskRegisters::default(),
            user_stack: None,
            linux_process_state: None,
            linux_memory_map: None,
            linux_runtime_profile: None,
            linux_thread_state: None,
            windows_runtime: None,
            windows_thread_state: None,
            console_session: ConsoleSessionHandle::SYSTEM,
            logical_admin: false,
            root_job_authority: false,
            exec_path: [0; USER_TASK_EXEC_PATH_CAPACITY],
            exec_path_len: 0,
        }
    }

    pub fn set_exec_path(&mut self, exec_path: &str) {
        self.exec_path.fill(0);
        self.exec_path_len = 0;
        for byte in exec_path.bytes() {
            if self.exec_path_len == self.exec_path.len() {
                break;
            }
            self.exec_path[self.exec_path_len] = match byte {
                b' '..=b'~' => byte,
                _ => b'?',
            };
            self.exec_path_len += 1;
        }
    }

    pub fn exec_path(&self) -> &str {
        core::str::from_utf8(&self.exec_path[..self.exec_path_len]).unwrap_or("")
    }
}

pub struct Thread {
    entry: fn(u64),
    id: u64,
    weight_code: u16,
    slot: Cell<Option<usize>>,
}

impl Thread {
    pub fn new(entry: fn(u64), weight_micros: u64) -> Self {
        let Some(id) = allocate_task_id() else {
            panic!("multitask: kernel task identity exhausted");
        };
        let Ok(weight_code) = checked_thread_weight_code(weight_micros) else {
            panic!(
                "multitask: kernel thread weight {weight_micros} violates scheduler limits"
            );
        };
        Self {
            entry: kernel_fn_in_higher_half(entry),
            id,
            weight_code,
            slot: Cell::new(None),
        }
    }
}

#[cfg(test)]
mod identity_tests;

fn checked_thread_weight_code(weight_micros: u64) -> Result<u16, SpawnTaskError> {
    if !thread_weight_is_valid(weight_micros) {
        return Err(SpawnTaskError::InvalidWeightMicros);
    }

    let value = weight_micros & rustos_user_abi::syscall::TASK_WEIGHT_VALUE_MASK;
    let code = scheduler::weight_code_from_micros(value).ok_or(SpawnTaskError::InvalidWeightMicros)?;
    Ok(
        if weight_micros & rustos_user_abi::syscall::TASK_WEIGHT_INTERACTIVE_FLAG != 0 {
            code | scheduler::INTERACTIVE_WEIGHT_CODE_FLAG
        } else {
            code
        },
    )
}

pub const fn thread_weight_is_valid(weight_micros: u64) -> bool {
    let value = weight_micros & rustos_user_abi::syscall::TASK_WEIGHT_VALUE_MASK;
    let known_bits = rustos_user_abi::syscall::TASK_WEIGHT_VALUE_MASK
        | rustos_user_abi::syscall::TASK_WEIGHT_INTERACTIVE_FLAG;
    weight_micros & !known_bits == 0
        && value >= MIN_THREAD_WEIGHT_MICROS
        && value <= MAX_THREAD_WEIGHT_MICROS
}

fn initial_task_rflags() -> RFlags {
    const RESERVED_BIT_1: u64 = 1 << 1;
    RFlags::from_bits_retain(RESERVED_BIT_1 | RFlags::INTERRUPT_FLAG.bits())
}

fn kernel_fn_in_higher_half(entry: fn(u64)) -> fn(u64) {
    let high_addr = crate::memory::paging::higher_half_addr(entry as usize as u64);
    unsafe { mem::transmute::<usize, fn(u64)>(high_addr as usize) }
}

fn kernel_task_entry_trampoline_addr() -> u64 {
    crate::memory::paging::higher_half_addr(task_entry_trampoline as *const () as usize as u64)
}

fn noop_task_entry(_id: u64) {
    loop {
        hlt();
    }
}

// ASSEMBLY: Initial frames address this trampoline; no ordinary Rust call edge exists.
#[allow(dead_code)]
extern "C" fn task_entry_trampoline() -> ! {
    let task =
        interrupts::without_interrupts(scheduler::stack_resources::task_start::current_entry);
    let Some(task) = task else {
        current::exit_current_task();
    };

    (task.entry)(task.id);
    current::exit_current_task();
}
