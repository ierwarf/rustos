//! Owner: durable process-row group exit admission, not a yielding caller's stack.
//! Boundary: exact Current/ledger input -> short seal -> process mark -> queued pin -> Copy receipt.
//! Lifecycle: non-yielding admission transfers ownership before any wait; worker owns census/ACK.
//! Concurrency: approved creators ACK, fresh joins refuse; waits carry no references or raw guards.
//! Failure: external pending-exec refusal preserves its existing owner; partial worker effects poison.
//! Forbidden: backing pins as resume permission, directory-held drain, absence as completion.
//! Evidence: independent original-census/terminal worker; native CPU/IRQ ACKs remain modeled.
use super::super::process_placement::exit_membership::{self, PendingExit, Reason, Receipt};
use super::*;

/// Original non-yielding admission transfers its membership pin to the row.
/// The receipt alone may cross a yield; requester PID is diagnostic data. Also
/// says whether this call published the termination.
///
/// A request that finds one already queued returns that request's receipt, so
/// two terminators both wait for the same exit. Only the one that published it
/// may then run the once-per-process revocation and exit record; the other must
/// not repeat them.
pub(in crate::multitask) fn request_marked(
    scope: &nucleus_core::util::lockdep::DispatchPreemption<'_>,
    pid: u64,
    requested_by_pid: Option<u64>,
) -> Option<(Receipt, bool)> {
    if scope.cpu() != nucleus_core::util::lockdep::current_cpu_index()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0 { return None; }
    let (handle, member) = exit_membership::target_by_pid(pid)?;
    if let Some(receipt) = exit_membership::queued_for(handle) { return Some((receipt, false)); }
    let pending = PendingExit::begin(handle, member)?;
    // Non-sleeping exact-handle command; no census leaf spans it. Do not mask
    // caller-enabled IPIs during the process table leaf acquisition.
    match super::super::process_table::try_claim_process_termination_for_handle(handle, pid, None) {
        super::super::process_table::ProcessTerminationClaim::Won => {
            Some((pending.publish(pid, Reason::Terminated { requested_by_pid }), true))
        }
        super::super::process_table::ProcessTerminationClaim::AlreadyTerminated => {
            // Another exit_group, fault, or abort already claimed the process.
            // Still publish the group stop so callers wait for siblings while
            // reporting `fresh = false` (`AlreadyQueued`).
            Some((pending.publish(pid, Reason::Terminated { requested_by_pid }), false))
        }
        super::super::process_table::ProcessTerminationClaim::DeferredForExec
        | super::super::process_table::ProcessTerminationClaim::Missing => None,
    }
}

/// Requests process termination while preserving `wait_status` if no earlier
/// claimant, fault seal, or abort owns the process status.
fn request_marked_with_status(
    scope: &nucleus_core::util::lockdep::DispatchPreemption<'_>,
    pid: u64,
    wait_status: i32,
    requested_by_pid: Option<u64>,
) -> Option<(Receipt, bool)> {
    if scope.cpu() != nucleus_core::util::lockdep::current_cpu_index()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return None;
    }
    let (handle, member) = exit_membership::target_by_pid(pid)?;
    let _ = super::super::process_table::set_pending_exit_status_if_absent(handle, pid, wait_status);
    if let Some(receipt) = exit_membership::queued_for(handle) {
        return Some((receipt, false));
    }
    let pending = PendingExit::begin(handle, member)?;
    match super::super::process_table::try_claim_process_termination_for_handle(
        handle,
        pid,
        Some(wait_status),
    ) {
        super::super::process_table::ProcessTerminationClaim::Won => {
            let _ = super::super::process_table::mark_exec_exit_finalizer_owed_for_handle(
                handle, pid,
            );
            Some((
                pending.publish(pid, Reason::Terminated { requested_by_pid }),
                true,
            ))
        }
        super::super::process_table::ProcessTerminationClaim::AlreadyTerminated => Some((
            pending.publish(pid, Reason::Terminated { requested_by_pid }),
            false,
        )),
        super::super::process_table::ProcessTerminationClaim::DeferredForExec
        | super::super::process_table::ProcessTerminationClaim::Missing => None,
    }
}

/// Fault-time publication of the thread-group exit. The faulting thread is a
/// member and stays one; the caller stops it itself. IF-clear and non-waiting:
/// the durable row is serviced by `service_deferred`. A concurrent admission
/// holding the unpublished seal is non-yielding on its CPU, so a short bounded
/// spin waits it out. Returns whether a group exit is queued for the process.
pub(in crate::multitask) fn publish_for_fault(
    handle: crate::multitask::process_table::ProcessHandle,
    slot: usize,
    task_id: u64,
    process_id: u64,
) -> bool {
    for _ in 0..100_000 {
        if exit_membership::queued_for(handle).is_some() { return true; }
        if let Some(pending) = PendingExit::begin(handle, (slot, task_id)) {
            let _ = pending.publish(process_id, Reason::Terminated { requested_by_pid: None });
            return true;
        }
        if !exit_membership::publication_in_flight(handle) { return false; }
        core::hint::spin_loop();
    }
    false
}

pub(super) fn terminate(pid: u64) -> bool {
    terminate_marked(pid).is_some()
}

pub(super) fn terminate_with_status(pid: u64, wait_status: i32) -> bool {
    let requested_by_pid = super::current_user_id();
    let (receipt, fresh) = {
        let preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
        let Some(res) =
            request_marked_with_status(&preemption, pid, wait_status, requested_by_pid)
        else {
            return false;
        };
        res
    };
    wait(receipt);
    #[cfg(not(test))]
    if fresh {
        super::super::yield_now();
        let mut scope = nucleus_core::util::lockdep::DispatchPreemption::enter();
        scope.mask_irqs();
        let _ = super::super::scheduler::group_exit::service_deferred(&scope);
    }
    #[cfg(test)]
    let _ = fresh;
    true
}

/// Outcome of [`quiesce_process_siblings_off_cpu`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiblingQuiesceOutcome {
    /// Every non-self sibling is logically stopped, off-CPU, drained of all
    /// execution borrowers, has no frozen outgoing image, and has no deferred
    /// terminal producer.
    Quiesced,
    /// No matching process exists in the process table.
    NoLiveProcess,
    /// An exec transaction currently owns the process.
    ExecPending,
    /// The deadlock deadline expired before all siblings drained off-CPU.
    TimedOut,
}

/// Stops all non-self members of `process_id` (using the frozen Class55
/// membership census) and waits until every non-self member is both logically
/// stopped and completely off-CPU and borrower-drained.
///
/// Must be called with no raw spin lock held (`held_spin_lock_depth() == 0`).
/// Never lies and reports `Quiesced` on timeout.
pub(super) fn quiesce_process_siblings_off_cpu(process_id: u64) -> SiblingQuiesceOutcome {
    assert_eq!(
        nucleus_core::util::lockdep::held_spin_lock_depth(),
        0,
        "quiesce_process_siblings_off_cpu called with a raw spin lock held"
    );
    let Some(retained) = super::super::process_table::retain_process_by_pid(process_id) else {
        return SiblingQuiesceOutcome::NoLiveProcess;
    };
    let handle = retained.handle();
    drop(retained);
    if super::super::process_table::is_exec_in_progress_for_handle(handle) {
        return SiblingQuiesceOutcome::ExecPending;
    }
    let exclude = interrupts::without_interrupts(|| {
        let slot = cpu_local::current_cpu_task_slot()?;
        let (tid, _, cur_handle, _) = owned_current_user_binding()?;
        (cur_handle == handle).then_some((slot, tid))
    });
    match super::super::process_table::try_claim_process_termination_for_handle(
        handle,
        process_id,
        None,
    ) {
        super::super::process_table::ProcessTerminationClaim::Won
        | super::super::process_table::ProcessTerminationClaim::AlreadyTerminated => {}
        super::super::process_table::ProcessTerminationClaim::DeferredForExec => {
            return SiblingQuiesceOutcome::ExecPending;
        }
        super::super::process_table::ProcessTerminationClaim::Missing => {
            return SiblingQuiesceOutcome::NoLiveProcess;
        }
    }
    // External/cleanup callers stop non-stopped members through the durable
    // `exit_membership` row so `service_deferred` retires them even if a step
    // must yield while waiting for a remote CPU.
    if exclude.is_none() && exit_membership::queued_for(handle).is_none() {
        let requested_by_pid = super::current_user_id();
        let preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
        if let Some((target_handle, member)) = exit_membership::target_by_pid(process_id)
            && target_handle == handle
            && let Some(pending) = PendingExit::begin(handle, member)
        {
            let _ = pending.publish(process_id, Reason::Terminated { requested_by_pid });
        }
        drop(preemption);
    }
    let mut members = alloc::vec::Vec::with_capacity(16);
    let start = crate::arch::clock::monotonic_nanos();
    let deadline = start.saturating_add(GROUP_EXIT_DEADLOCK_NS);
    let mut yielded = false;
    let mut diag = super::super::scheduler::group_exit::QuiesceLoopDiagnostics::default();
    let mut max_step_ns = 0_u64;
    let mut max_wait_ns = 0_u64;
    loop {
        diag.iters = diag.iters.saturating_add(1);
        let step_start = crate::arch::clock::monotonic_nanos();
        let step = {
            let mut scope = nucleus_core::util::lockdep::DispatchPreemption::enter();
            scope.mask_irqs();
            let result = super::super::scheduler::group_exit::quiesce_siblings_step(
                &scope,
                handle,
                exclude,
                &mut members,
                &mut diag.stats,
            );
            drop(scope);
            #[cfg(not(test))]
            crate::multitask::irq::flush_deferred_target_reschedules();
            result
        };
        let now = crate::arch::clock::monotonic_nanos();
        max_step_ns = max_step_ns.max(now.saturating_sub(step_start));
        match step {
            Ok(true) => {
                #[cfg(rustos_kcov)]
                for &((slot, _), _) in &members {
                    crate::user::kcov::detach_task_slot(slot);
                }
                return SiblingQuiesceOutcome::Quiesced;
            }
            Ok(false) => {}
            Err(needed) => {
                if now < deadline {
                    grow_members_buffer(&mut members, needed);
                    continue;
                }
            }
        }
        if now >= deadline {
            diag.elapsed_ms = now.saturating_sub(start) / 1_000_000;
            diag.max_step_ms = max_step_ns / 1_000_000;
            diag.max_wait_ms = max_wait_ns / 1_000_000;
            super::super::scheduler::group_exit::report_unquiesced_siblings(
                process_id,
                handle,
                exclude,
                &members,
                &diag,
            );
            crate::debug::record_milestone(
                crate::debug::LogCategory::Process,
                "sibling-quiesce-timeout",
                process_id,
                members.len() as u64,
            );
            return SiblingQuiesceOutcome::TimedOut;
        }
        if !yielded {
            yielded = true;
            let yield_start = crate::arch::clock::monotonic_nanos();
            super::super::yield_now();
            diag.yield_ms =
                crate::arch::clock::monotonic_nanos().saturating_sub(yield_start) / 1_000_000;
            continue;
        }
        let step_deadline = deadline.min(now.saturating_add(1_000_000));
        let wait_start = crate::arch::clock::monotonic_nanos();
        let _: Option<()> = super::super::resource_wait::wait_for_resource(
            super::super::resource_wait::RES_SIBLING_EXIT,
            step_deadline,
            || {},
            || None,
        );
        max_wait_ns = max_wait_ns.max(
            crate::arch::clock::monotonic_nanos().saturating_sub(wait_start),
        );
    }
}

/// Terminates `pid` and reports whether this call was the one that started it.
pub(super) fn terminate_marked(pid: u64) -> Option<bool> {
    let (receipt, fresh) = {
        let preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
        request_marked(&preemption, pid, super::current_user_id())?
    };
    wait(receipt);
    #[cfg(not(test))]
    if fresh {
        // Give remote CPUs that just received reschedule IPIs for executing
        // siblings a turn to switch off-CPU, then drain any newly quiescent
        // deferred producers before returning to process-wide teardown.
        super::super::yield_now();
        let mut scope = nucleus_core::util::lockdep::DispatchPreemption::enter();
        scope.mask_irqs();
        let _ = super::super::scheduler::group_exit::service_deferred(&scope);
    }
    Some(fresh)
}

pub(super) fn exit_current() -> ! {
    let receipt = {
        let preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
        let binding = interrupts::without_interrupts(|| {
            let slot = cpu_local::current_cpu_task_slot()?;
            let (tid, _, handle, _) = owned_current_user_binding()?;
            let pid = current_process_id_for_handle(handle)?;
            Some((slot, tid, handle, pid))
        });
        let Some((slot, tid, handle, pid)) = binding else {
            drop(preemption);
            super::exit_current_task();
        };
        loop {
            if let Some(receipt) = exit_membership::queued_for(handle) {
                break receipt;
            }
            if let Some(pending) = PendingExit::begin(handle, (slot, tid)) {
                // A concurrent exec can retain exit_pending. The durable work waits
                // for its census release and successful process mark before effects.
                let _ =
                    super::super::process_table::mark_process_exiting_for_handle(handle, pid);
                break pending.publish(
                    pid,
                    Reason::Exited {
                        slot,
                        task_id: tid,
                        process_id: pid,
                        logical_cpu: preemption.cpu(),
                    },
                );
            }
            // A sibling terminator on another CPU may hold the unpublished seal
            // (non-yielding); it publishes or rolls back shortly. Any other
            // refusal is a genuinely lost seal.
            assert!(
                exit_membership::publication_in_flight(handle),
                "self exit lost exact publication seal"
            );
            core::hint::spin_loop();
        }
    };
    wait(receipt);
    // Preserve existing eager kernel-side revocation before the terminal halt.
    // This consumer still belongs to the separate cleanup ownership cutover.
    super::handoff_retired_task_to_housekeeping();
    super::halt_current_retired_task()
}

/// Ensures `members.capacity() >= needed`. `Vec::reserve` takes an additional
/// count relative to `len()`, not `capacity()`, so clearing before reserving
/// avoids a silent no-op (and infinite livelock) whenever `len() < capacity()`.
fn grow_members_buffer(members: &mut alloc::vec::Vec<((usize, u64), bool)>, needed: usize) {
    members.clear();
    members.reserve(needed);
}

const GROUP_EXIT_DEADLOCK_NS: u64 = 30_000_000_000;

#[cfg(test)]
mod tests {
    use super::grow_members_buffer;

    #[test]
    fn grow_members_buffer_exceeds_existing_capacity_when_empty() {
        let mut members = alloc::vec::Vec::with_capacity(16);
        assert_eq!(members.len(), 0);
        assert_eq!(members.capacity(), 16);
        grow_members_buffer(&mut members, 17);
        assert!(members.capacity() >= 17);
        grow_members_buffer(&mut members, 33);
        assert!(members.capacity() >= 33);
    }

    #[test]
    fn grow_members_buffer_exceeds_existing_capacity_when_partially_filled() {
        let mut members = alloc::vec::Vec::with_capacity(16);
        members.push(((1, 1), false));
        grow_members_buffer(&mut members, 17);
        assert_eq!(members.len(), 0);
        assert!(members.capacity() >= 17);
    }
}

fn wait(receipt: Receipt) {
    let start = crate::arch::clock::monotonic_nanos();
    while !receipt.complete() {
        // Only this non-yielding effect transaction retains CPU custody.
        // The worker ACKs or hands the ORIGINAL census/pin back to its row;
        // neither raw guards nor binding loans survive the following safe point.
        let mut scope = nucleus_core::util::lockdep::DispatchPreemption::enter();
        scope.mask_irqs();
        let _ = super::super::scheduler::group_exit::service_deferred(&scope);
        drop(scope);
        if receipt.complete() {
            break;
        }
        // A deadlock detector, not a latency bound: a host that deschedules
        // a vCPU (or a loaded KVM guest) must not turn a slow ACK into a panic.
        assert!(
            crate::arch::clock::monotonic_nanos().saturating_sub(start) < GROUP_EXIT_DEADLOCK_NS,
            "group exit timed out; durable process-row ownership retained"
        );
        // The ACK comes from tasks on this or another CPU; spinning on an
        // already-requested reschedule would hold a single CPU for a quantum.
        super::super::yield_now();
    }
}
