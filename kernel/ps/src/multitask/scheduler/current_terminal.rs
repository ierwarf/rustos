//! Owner: original Current fault/exit and exact target task termination.
//! Boundary: original parked allocation/MM, UID permit and interval, not a catalog.
//! Lifecycle: original Current/target loan -> terminal Producer -> durable consumers.
//! Concurrency: original masked CPU borrows both banks through final stop effects;
//! target binding transfers to Producer before borrower drain. No raw leaf crosses work.
//! Failure: incomplete Current, overlapping interval borrow or foreign target refuses.
//! Forbidden: scalar UID/generation as lifetime, new MM activation, early interval charge.
//! Evidence: born resources/native original bank tests; hardware RSP ACK remains separate.
use super::{TaskContext, TaskRetireReason, execution_interval, retirement_cleanup, runqueue,
    runqueue_policy, stack_resources, terminal_publication, terminal_quarantine};
use retirement_cleanup::producer::CurrentStop;
use crate::multitask::{UserFaultDisposition, cpu_local, current_identity as identity, process_table};
use nucleus_core::util::lockdep::DispatchPreemption;

/// All three loans borrow ORIGINAL parked non-Copy units under the SAME scope.
/// The interval's unique borrow excludes consumption until the last effect;
/// terminal close does not force fresh identity/physical/MM admission.
pub(super) struct OriginalCurrent<'scope, 'irq> {
    allocation: stack_resources::cpu_leases::CurrentAllocation<'scope, 'irq>,
    permit: identity::execution::banks::CurrentPermit<'scope, 'irq>,
    interval: execution_interval::CurrentInterval<'scope, 'irq>,
    scope: &'scope DispatchPreemption<'irq>,
}
impl<'scope, 'irq> OriginalCurrent<'scope, 'irq> {
    pub(super) fn borrow(scope: &'scope DispatchPreemption<'irq>) -> Option<Self> {
        let allocation = stack_resources::cpu_leases::CurrentAllocation::borrow(scope)?;
        let slot = allocation.slot();
        if cpu_local::current_cpu_task_slot() != Some(slot) { return None; }
        let permit = identity::execution::banks::CurrentPermit::borrow(scope, slot)?;
        let owner = runqueue::owner(slot);
        if !(owner.state == runqueue::RunOwnerState::Running && owner.cpu == Some(scope.cpu()))
            && !owner.state.is_terminal() { return None; }
        let interval = execution_interval::CurrentInterval::borrow(scope, slot, allocation.id())?;
        Some(Self { allocation, permit, interval, scope })
    }
    pub(super) fn check(&self) {
        assert!(self.scope.is_masked());
        assert_eq!(self.scope.cpu(), nucleus_core::util::lockdep::current_cpu_index());
        self.allocation.check();
        self.permit.check();
        self.interval.check();
        assert_eq!(cpu_local::current_cpu_task_slot(), Some(self.allocation.slot()));
    }
    pub(super) fn context(&self) -> TaskContext { self.check(); self.allocation.context() }
    pub(super) fn runtime_snapshot(&self) -> Option<crate::multitask::SchedulingContextRuntimeSnapshot> {
        self.check();
        self.interval.runtime_snapshot()
    }
    pub(super) fn member(&self) -> (usize, u64) {
        self.check(); (self.allocation.slot(), self.allocation.id())
    }
    fn stopped(&self) -> bool {
        self.check();
        runqueue::owner(self.allocation.slot()).state.is_terminal()
            || identity::terminal_retired_matches(self.allocation.slot(), self.allocation.id())
    }
    fn stop(&self, reason: TaskRetireReason) -> bool {
        self.check();
        let slot = self.allocation.slot();
        let id = self.allocation.id();
        assert_ne!(slot, super::ROOT_TASK_SLOT, "scheduler root kernel task cannot exit");
        if self.stopped() {
            retirement_cleanup::mark_reap_pending();
            return true;
        }
        let producer = match terminal_quarantine::begin_current(slot, id, reason) {
            CurrentStop::Owner(owner) => owner,
            CurrentStop::Joined => return true,
            // A peer can publish the whole stop between the first Current
            // check and the row admission, leaving no producer left to join.
            CurrentStop::Refused if self.stopped() => {
                retirement_cleanup::mark_reap_pending();
                return true;
            }
            CurrentStop::Refused => return false,
        };
        // SAFETY: SAME original masked scope and both parked Current units plus
        // unconsumed interval remain borrowed through source and recipient work.
        unsafe { terminal_publication::guarded(producer, &runqueue_policy::online_affinity_mask); }
        self.check();
        true
    }
}

pub(in crate::multitask) fn fault(
    vector: u8, error_code: Option<u64>, cr2: u64, rip: u64, _rsp: u64,
) -> UserFaultDisposition {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    fault_in(&scope, vector, error_code, cr2, rip)
}
fn fault_in(scope: &DispatchPreemption<'_>, vector: u8, error_code: Option<u64>, cr2: u64, rip: u64)
    -> UserFaultDisposition {
    let Some(current) = OriginalCurrent::borrow(scope) else {
        // A user fault must never take the kernel down. The borrow fails while a
        // remote stop of this very task holds the parked units it would borrow;
        // the owner word then already says the task is on its way out, and the
        // answer is the one for a task that is stopped: do not resume it.
        return if current_task_is_being_stopped(scope) {
            UserFaultDisposition::Retired
        } else {
            UserFaultDisposition::Unhandled
        };
    };
    if !current.context().user_mode { return UserFaultDisposition::Unhandled; }
    if !current.stopped() { claim_group_fault(&current, vector); }
    if current.stopped() || current.stop(TaskRetireReason::UserFault { vector, error_code, cr2, rip }) {
        UserFaultDisposition::Retired
    } else { UserFaultDisposition::Unhandled }
}

/// A fatal user fault terminates the whole thread group, like Linux's default
/// action for SIGSEGV/SIGILL/SIGBUS/SIGFPE. Exactly one terminal event per
/// process wins the `PROCESS_TABLE` seal (fault vs fault vs exit_group vs
/// external terminate); only the winner publishes the durable group exit that
/// `service_deferred_work` drains. No wait: this runs IF-clear on the exception
/// stack, and the faulting thread itself is stopped by the caller. The winner's
/// retirement row carries the wait status to the runtime cleanup consumer.
fn claim_group_fault(current: &OriginalCurrent<'_, '_>, vector: u8) {
    let context = current.context();
    let (Some(handle), Some(process_id)) = (context.process_handle, context.process_id) else {
        return;
    };
    let (slot, id) = current.member();
    if process_table::seal_fault_termination(handle, process_id, id, vector)
        != process_table::FaultSeal::First { return; }
    if process_table::thread_count_by_pid(process_id).is_some_and(|threads| threads > 1) {
        // Only the seal winner reaches here, so a queued or in-flight
        // publication can only be a racing external terminator that sealed
        // nothing; either way siblings are then already being terminated.
        let _ = crate::multitask::current::group_exit::publish_for_fault(handle, slot, id, process_id);
    }
}

/// Whether this CPU's Current already has a terminal run owner, i.e. another CPU
/// is (or has finished) stopping it. Reads only the CPU's published Current slot
/// and its owner word, so it needs none of the custody a stop holds.
fn current_task_is_being_stopped(scope: &DispatchPreemption<'_>) -> bool {
    debug_assert!(scope.is_masked());
    cpu_local::current_cpu_task_slot().is_some_and(|slot| runqueue::owner(slot).state.is_terminal())
}

pub(in crate::multitask) fn exit() {
    exit_with_reason(TaskRetireReason::Exited);
}

pub(in crate::multitask) fn exit_with_status(wait_status: i32) {
    exit_with_reason(TaskRetireReason::ExitedWithStatus { wait_status });
}

fn exit_with_reason(reason: TaskRetireReason) {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    let Some(current) = OriginalCurrent::borrow(&scope) else {
        panic!("scheduler::current_terminal: task exit lacks original Current custody");
    };
    assert!(current.stop(reason),
        "task exit lost original terminal producer slot={} id={} cpu={}",
        current.allocation.slot(), current.allocation.id(), scope.cpu());
}

struct TargetStop {
    binding: identity::execution::BindingPin,
    context: TaskContext,
}
impl TargetStop {
    fn capture(id: u64) -> Option<Self> {
        super::task_directory::candidates(id).find_map(|slot| {
            let binding = identity::execution::pin_donation(slot, id)?;
            let context = stack_resources::context::read(binding.slot())?;
            if !context.user_mode { return None; }
            Some(Self { binding, context })
        })
    }
    fn capture_exact(identity: process_table::ProcessIdentity) -> Option<Self> {
        let pid = identity.process_id();
        super::task_directory::candidates(pid).find_map(|slot| {
            let binding = identity::execution::pin_donation(slot, pid)?;
            let context = stack_resources::context::read(binding.slot())?;
            if !context.user_mode || context.process_id != Some(pid) {
                return None;
            }
            let handle = context.process_handle?;
            if process_table::live_process_identity(handle) != Some(identity) {
                return None;
            }
            let lifecycle = identity::lifecycle(binding.slot());
            if !lifecycle.suspended || lifecycle.retired {
                return None;
            }
            Some(Self { binding, context })
        })
    }
    fn capture_thread_exact(task_id: u64, process_id: u64) -> Option<Self> {
        super::task_directory::candidates(task_id).find_map(|slot| {
            let binding = identity::execution::pin_donation(slot, task_id)?;
            let context = stack_resources::context::read(binding.slot())?;
            if !context.user_mode || context.process_id != Some(process_id) {
                return None;
            }
            context.process_handle?;
            let lifecycle = identity::lifecycle(binding.slot());
            if !lifecycle.suspended || lifecycle.retired {
                return None;
            }
            Some(Self { binding, context })
        })
    }
    fn producer(self, requested_by_pid: Option<u64>) -> Option<retirement_cleanup::producer::Producer> {
        let (slot, id) = (self.binding.slot(), self.binding.id());
        if let Some((handle, pid)) = self.context.process_handle.zip(self.context.process_id) {
            let authorization = crate::multitask::process_placement::terminal::Turn::begin(handle, (slot, id))?;
            if authorization.last_desired()
                && process_table::mark_process_exiting_for_handle(handle, pid).is_none() { return None; }
            // Exit authorization is not final stop election. This original
            // census lives through process mark; final Producer elects afresh
            // after old binding drain while retaining its own original census.
            drop(authorization);
        }
        let producer = terminal_quarantine::begin(slot, Some(id),
            TaskRetireReason::Terminated { requested_by_pid }, false);
        // Transfer to ORIGINAL terminal producer before releasing target loan.
        drop(self);
        producer
    }
}

pub(in crate::multitask) fn terminate(id: u64) -> bool {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    terminate_in(&scope, id)
}
fn terminate_in(scope: &DispatchPreemption<'_>, id: u64) -> bool {
    if !scope.is_masked() || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0 { return false; }
    let requested_by_pid = {
        let current = OriginalCurrent::borrow(scope);
        current.as_ref().and_then(|current| current.context().process_id)
    };
    let Some(target) = TargetStop::capture(id) else { return false; };
    let Some(producer) = target.producer(requested_by_pid) else { return false; };
    // SAFETY: original target Producer owns all stop effects; SAME masked caller
    // remains alive until recipient work/consumer publication completes.
    unsafe { terminal_publication::guarded(producer, &runqueue_policy::online_affinity_mask); }
    true
}

pub(in crate::multitask) fn abort_suspended_process(
    identity: process_table::ProcessIdentity,
) -> bool {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    abort_suspended_process_in(&scope, identity)
}

fn abort_suspended_process_in(
    scope: &DispatchPreemption<'_>,
    identity: process_table::ProcessIdentity,
) -> bool {
    if !scope.is_masked()
        || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return false;
    }
    let Some(target) = TargetStop::capture_exact(identity) else {
        return false;
    };
    let (slot, id) = (target.binding.slot(), target.binding.id());
    let (Some(handle), Some(pid)) = (target.context.process_handle, target.context.process_id)
    else {
        return false;
    };
    let Some(authorization) =
        crate::multitask::process_placement::terminal::Turn::begin(handle, (slot, id))
    else {
        return false;
    };
    if !authorization.last_desired() || !process_table::can_abort_process_for_handle(handle, pid) {
        return false;
    }
    drop(authorization);
    let Some(producer) =
        terminal_quarantine::begin_suspended(slot, id, TaskRetireReason::Aborted)
    else {
        return false;
    };
    drop(target);
    // Mark aborted only after activation is atomically closed under Identity51.
    // Still finalize the stopped producer so a withdrawn task is never stranded.
    let marked_aborted = process_table::mark_process_aborted_for_handle(handle, pid);
    // SAFETY: original target Producer owns all stop effects; SAME masked caller
    // remains alive until recipient work/consumer publication completes.
    unsafe {
        terminal_publication::guarded(producer, &runqueue_policy::online_affinity_mask);
    }
    marked_aborted
}

pub(in crate::multitask) fn abort_suspended_thread(task_id: u64, process_id: u64) -> bool {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    abort_suspended_thread_in(&scope, task_id, process_id)
}

fn abort_suspended_thread_in(
    scope: &DispatchPreemption<'_>,
    task_id: u64,
    process_id: u64,
) -> bool {
    if !scope.is_masked()
        || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return false;
    }
    let Some(target) = TargetStop::capture_thread_exact(task_id, process_id) else {
        return false;
    };
    let (slot, id) = (target.binding.slot(), target.binding.id());
    let Some(handle) = target.context.process_handle else {
        return false;
    };
    let Some(authorization) =
        crate::multitask::process_placement::terminal::Turn::begin(handle, (slot, id))
    else {
        return false;
    };
    // Thread-only abort must never kill the last live member of a process.
    if authorization.last_desired() {
        return false;
    }
    drop(authorization);
    let Some(producer) =
        terminal_quarantine::begin_suspended(slot, id, TaskRetireReason::Aborted)
    else {
        return false;
    };
    drop(target);
    // SAFETY: original target Producer owns all stop effects; SAME masked caller
    // remains alive until recipient work/consumer publication completes.
    unsafe {
        terminal_publication::guarded(producer, &runqueue_policy::online_affinity_mask);
    }
    true
}

#[cfg(test)]
pub(super) mod tests;
