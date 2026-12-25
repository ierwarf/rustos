//! Linux process termination coordination and sibling off-CPU quiescing.
//!
//! - **Owner:** `kernel-ps` owns the once-per-process terminal election,
//!   write-once exit status, and Class55 group-exit quiescence; `kernel-compat`
//!   owns descriptor, endpoint, broker, and Windows-personality teardown plus
//!   `LIFECYCLE_EVENT_EXIT` / `SIGCHLD` publication.
//! - **Boundary:** callers pass syscall or fault wait statuses and exact
//!   process IDs; sibling retirement state is trusted only from
//!   `multitask::quiesce_process_siblings_off_cpu`.
//! - **Lifecycle:** `try_claim_process_termination` (`Won` / `DeferredForExec` /
//!   `AlreadyTerminated` / `Missing`) → off-CPU sibling quiesce → teardown →
//!   `offload_ops::record_process_exit` → write-once `note_process_exit_status`
//!   → `SIGCHLD` (exactly once when `note_process_exit_status == Some(true)`).
//! - **Concurrency:** no raw spin lock is held across sibling quiesce, service
//!   close IPC, or lifecycle event publication.
//! - **Failure:** `ExecPending` and `TimedOut` skip shared descriptor/endpoint
//!   teardown and emit explicit diagnostic milestones instead of proceeding
//!   under live siblings or active exec state.
//! - **Forbidden:** polling sibling lists with a timeout as proof of
//!   withdrawal, overwriting a winning exit status, emitting duplicate `EXIT`
//!   or `SIGCHLD`, or finalizing aborted pre-activation spawns.
//! - **Evidence:** `ProcessLifecycleTransaction`, `CrossCpuTaskRetirement`,
//!   `ProcessSignalDelivery`, `OomTerminationOwner`, and
//!   `process_termination_tests`.
use super::*;

#[cfg(test)]
pub(super) fn should_record_process_exit(exit_group: bool, thread_count: Option<usize>) -> bool {
    exit_group || thread_count == Some(1)
}

/// Fast lock-free check for whether the calling thread's process is already
/// sealed as exiting.
///
/// The O(1) published live identity proves `!exiting && !exec_in_progress`;
/// only when publication is revoked (exiting or mid-exec) does this consult
/// `is_user_process_exiting` so an exec transition is never mistaken for exit.
pub(super) fn current_process_is_exiting() -> bool {
    if multitask::current_user_ipc_identity().is_some() {
        return false;
    }
    multitask::current_user_process_id().is_some_and(multitask::is_user_process_exiting)
}

/// Retires the calling thread of an already-exiting process without returning a
/// spurious teardown error (`EIO`, `EFAULT`, `EBADF`, ...) to userspace and
/// without launching a competing group-exit that could preempt the winning
/// terminator mid-cleanup.
pub(super) fn retire_exiting_sibling_thread() -> ! {
    cleanup_linux_thread_exit();
    // If the group terminator already marked this task Retired, yielding
    // switches it off-CPU immediately instead of waiting in halt.
    multitask::yield_now();
    multitask::exit_current_user_task()
}

/// Retires the calling thread if its process is already exiting.
pub(super) fn retire_if_current_process_exiting() {
    if current_process_is_exiting() {
        retire_exiting_sibling_thread();
    }
}

/// Decides whether a caller that lost `try_claim_process_termination` must
/// immediately retire only itself instead of falling through to
/// `exit_current_user_process`.
///
/// A losing thread of an already-exiting process must NOT fall through to
/// `exit_current_user_process` (whose group-exit worker could retire the
/// winning terminator while it is still running `finish_linux_process_termination`).
/// When `exec_in_progress` returned `DeferredForExec` (or for a non-member
/// caller), we must NOT self-retire here.
pub(super) fn should_retire_losing_exit_caller(
    caller_pid: Option<u64>,
    target_pid: u64,
    process_is_exiting: bool,
) -> bool {
    caller_pid == Some(target_pid) && process_is_exiting
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TerminationClaimAction {
    Finalize,
    RetireSelf,
    Return,
}

pub(super) fn termination_claim_action(
    claim: multitask::ProcessTerminationClaim,
    caller_pid: Option<u64>,
    target_pid: u64,
    process_is_exiting: bool,
) -> TerminationClaimAction {
    match claim {
        multitask::ProcessTerminationClaim::Won => TerminationClaimAction::Finalize,
        multitask::ProcessTerminationClaim::AlreadyTerminated
            if should_retire_losing_exit_caller(caller_pid, target_pid, process_is_exiting) =>
        {
            TerminationClaimAction::RetireSelf
        }
        multitask::ProcessTerminationClaim::AlreadyTerminated
        | multitask::ProcessTerminationClaim::DeferredForExec
        | multitask::ProcessTerminationClaim::Missing => TerminationClaimAction::Return,
    }
}

/// Returns true only when sibling quiescence proved no live sibling thread
/// remains executing against shared process descriptors, epoll instances, or
/// service endpoints.
pub(super) fn should_teardown_after_sibling_quiesce(
    outcome: multitask::SiblingQuiesceOutcome,
) -> bool {
    matches!(
        outcome,
        multitask::SiblingQuiesceOutcome::Quiesced
            | multitask::SiblingQuiesceOutcome::NoLiveProcess
    )
}

/// Returns true when the write-once exit status publication won and the parent
/// is nonzero, so `SIGCHLD` is emitted at most once per process.
pub(super) fn should_queue_exit_sigchld(note_result: Option<bool>, parent_pid: u64) -> bool {
    note_result == Some(true) && parent_pid != 0
}

/// Releases process-scoped diagnostic, handle, endpoint, broker, and Win32
/// registries once sibling threads are off-CPU.
pub(super) fn teardown_process_resources(process_id: u64, wait_status: i32) {
    debug_ops::record_process_termination_diagnostic(process_id, wait_status);
    release_all_service_handle_refs(process_id);
    ipc_ops::cleanup_service_endpoints_for_process(process_id);
    cleanup_proc_broker_state_for_process(process_id);
    crate::user::syscall::windows::forget_process(process_id);
}

pub(crate) fn record_linux_process_termination(process_id: u64, wait_status: i32) {
    let claim = multitask::try_claim_process_termination(process_id, wait_status);
    let action = termination_claim_action(
        claim,
        multitask::current_user_process_id(),
        process_id,
        claim == multitask::ProcessTerminationClaim::AlreadyTerminated
            && multitask::is_user_process_exiting(process_id),
    );
    match action {
        TerminationClaimAction::Finalize => {
            finish_linux_process_termination(process_id, wait_status);
        }
        TerminationClaimAction::RetireSelf => {
            retire_exiting_sibling_thread();
        }
        TerminationClaimAction::Return => {}
    }
}

/// Claims termination of foreign `process_id` with `wait_status`, invokes
/// `on_claimed` only for the winning claimant (before `windows::forget_process`
/// inspects Win32 exit state), and runs the unified teardown and exit finalizer.
/// Losing callers join the existing group exit without duplicating teardown or
/// status publication.
pub(crate) fn terminate_process_with_status_once_and_finalize(
    process_id: u64,
    wait_status: i32,
    on_claimed: impl FnOnce(),
) -> bool {
    match multitask::try_claim_process_termination(process_id, wait_status) {
        multitask::ProcessTerminationClaim::Won => {
            on_claimed();
            finish_linux_process_termination(process_id, wait_status);
            true
        }
        multitask::ProcessTerminationClaim::AlreadyTerminated => {
            let _ = multitask::terminate_user_process(process_id);
            false
        }
        multitask::ProcessTerminationClaim::DeferredForExec
        | multitask::ProcessTerminationClaim::Missing => false,
    }
}

/// Finalizes an `exec` `exit_pending` exit that already won its process claim
/// inside `kernel-ps` with no compat caller running `finish_linux_process_termination`.
pub(crate) fn finish_claimed_exec_exit_termination(process_id: u64, wait_status: i32) {
    finish_linux_process_termination(process_id, wait_status);
}

/// Everything after the once-per-process exiting election: off-CPU sibling
/// quiesce, service-handle and endpoint teardown, wait status, lifecycle
/// record, and write-once parent notification.
fn finish_linux_process_termination(process_id: u64, wait_status: i32) {
    let quiesce = multitask::quiesce_process_siblings_off_cpu(process_id);
    if !should_teardown_after_sibling_quiesce(quiesce) {
        // Never tear down shared descriptors, epoll instances, or endpoints
        // under an active exec boundary or a sibling that failed to drain
        // off-CPU within the 30 s deadlock ceiling; emit an explicit bounded
        // diagnostic instead of silently continuing.
        let milestone = match quiesce {
            multitask::SiblingQuiesceOutcome::ExecPending => "process-teardown-skipped-exec-pending",
            multitask::SiblingQuiesceOutcome::TimedOut => "process-teardown-skipped-quiesce-timeout",
            multitask::SiblingQuiesceOutcome::Quiesced
            | multitask::SiblingQuiesceOutcome::NoLiveProcess => unreachable!(),
        };
        crate::debug::record_milestone(
            crate::debug::LogCategory::Process,
            milestone,
            process_id,
            wait_status as u64,
        );
        return;
    }
    teardown_process_resources(process_id, wait_status);
    let parent = multitask::parent_process_id_of(process_id).unwrap_or(0);
    // Queue the lifecycle EXIT before the zombie becomes visible to `wait4`:
    // service policy (vfsd advisory locks) must observe the exit no later than
    // any waiter, or a parent that returns from `wait4` can still see the dead
    // child's locks.
    offload_ops::record_process_exit(process_id, parent, wait_status);
    if should_queue_exit_sigchld(
        multitask::note_process_exit_status(process_id, wait_status),
        parent,
    ) {
        multitask::queue_linux_process_sigchld(
            parent,
            rustos_user_abi::syscall::PROCD_SIGCHLD_EVENT_EXIT,
        );
    }
    // If the exiting process was critical to its Job, `note_process_exit_status`
    // transitioned that Job to `Killing`. Drain up to 16 remaining members here
    // outside `PROCESS_TABLE`.
    let mut kill_pids = [0_u64; 16];
    let kill_count = multitask::job_drain_killing_pids(&mut kill_pids);
    for &victim in &kill_pids[..kill_count] {
        if victim != process_id {
            let _ = super::terminate_process_once_and_finalize(victim);
        }
    }
}

/// `sealed`: the faulting task already won the scheduler's first-wins terminal
/// seal (the process was marked exiting at fault time), so the exiting election
/// must not be repeated; the seal is the once-per-process gate.
pub(crate) fn record_linux_process_fault_termination(process_id: u64, vector: u8, sealed: bool) {
    let status = linux_fault_wait_status(vector);
    if sealed {
        finish_linux_process_termination(process_id, status);
    } else {
        record_linux_process_termination(process_id, status);
    }
}

pub(super) fn linux_fault_wait_status(vector: u8) -> i32 {
    // Linux reports the terminating signal in the low seven wait-status
    // bits. Match its x86 exception classes for the traps RustOS retires
    // directly instead of delivering a catchable signal frame.
    match vector {
        0 | 9 | 16 | 19 => 8, // SIGFPE
        1 | 3 => 5,           // SIGTRAP
        6 => 4,               // SIGILL
        11 | 12 | 17 => 7,    // SIGBUS
        _ => 11,              // SIGSEGV
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn losing_exit_caller_self_retires_only_for_own_exiting_process() {
        // Sibling of an already-exiting process must self-retire rather than
        // starting a competing group-exit against the winning terminator.
        assert!(should_retire_losing_exit_caller(Some(42), 42, true));
        // Concurrent exec_in_progress returned DeferredForExec without setting
        // exiting: must NOT self-retire; fall through to group_exit::exit_current.
        assert!(!should_retire_losing_exit_caller(Some(42), 42, false));
        // External / kernel-cleanup caller or different PID must never self-retire.
        assert!(!should_retire_losing_exit_caller(None, 42, true));
        assert!(!should_retire_losing_exit_caller(Some(99), 42, true));
    }

    #[test]
    fn current_process_is_exiting_is_false_without_active_user_task() {
        assert!(!current_process_is_exiting());
    }
}
