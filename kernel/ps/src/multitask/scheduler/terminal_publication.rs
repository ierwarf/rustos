//! Owner: original terminal producer through election, side effects and final publication.
//! Boundary: exact terminal seal, retained physical context and original process turn.
//! Lifecycle: reserve/claim -> borrower drain -> withdraw -> effects -> both consumers.
//! Concurrency: leaves release before queues/signals/donation; seal excludes fresh wake loans.
//! Failure: busy election/foreign execution defer SAME producer; consumer ACK is external.
//! Forbidden: descriptor absence, copied slot receipts, or deferred emptiness as reuse grants.
//! Evidence: actual terminal/process/cleanup owners and original masked caller custody.
use super::*;
use crate::multitask::{cpu_local, current_identity as identity};
use retirement_cleanup::producer::Producer;

fn quiescent(slot: usize) -> bool {
    // Preserve the SAME terminal producer until the outgoing image has been
    // sealed/published. Detaching its process metadata mid-return is forbidden.
    if outgoing_image::frozen(slot) {
        return false;
    }
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    let own_current = cpu_local::task_execution_owner(slot)
        == Some(cpu_local::TaskExecutionOwner::Current(cpu))
        && stack_resources::cpu_leases::owns_current(cpu, slot);
    if cpu_local::task_execution_owner(slot).is_some() && !own_current {
        return false;
    }
    // Only the original own-CPU Current permit may survive final effects.
    // Native physical bank fixtures model Current without a permit; zero is
    // therefore their explicit input, not a fabricated executing grant.
    let current_ref = u32::from(own_current && identity::execution::banks::owns_current(cpu, slot));
    identity::execution::count(slot) == current_ref
}

fn defer(owner: Producer) {
    let target = cpu_local::task_execution_owner(owner.slot()).map(|role| match role {
        cpu_local::TaskExecutionOwner::Current(cpu)
        | cpu_local::TaskExecutionOwner::Transition(cpu) => cpu,
    });
    terminal_quarantine::publish(owner);
    #[cfg(not(test))]
    if let Some(cpu) = target {
        crate::multitask::irq::request_target_reschedule(cpu);
    }
    #[cfg(test)]
    let _ = target;
}

/// # Safety
/// Caller retains original same-CPU masked IRQ/preemption through all effects.
/// Original terminal seal plus drained borrowers retain source lifetime;
/// original process census fences physical member reuse through publication.
/// Recipient wake loans/readers, not a global serializer, own recipient access.
/// Own Current is permitted only with its original physical bank; foreign
/// execution and every extra binding/Cohort borrower must drain first.
pub(super) unsafe fn guarded(owner: Producer, eligible_cpus: &dyn Fn(usize) -> u64) {
    // SAFETY: same original scheduler custody required by this entry.
    unsafe {
        guarded_with_cleanup_wake(owner, eligible_cpus, crate::multitask::kick_service_cleanup);
    }
}

/// # Safety
/// Same original scheduler/CPU custody as `guarded`. The injected wake is a
/// nonblocking producer notification, not an inline service cleanup turn.
unsafe fn guarded_with_cleanup_wake(
    mut owner: Producer, eligible_cpus: &dyn Fn(usize) -> u64, wake_cleanup: impl FnOnce(),
) {
    let slot = owner.slot();
    let Some(id) = owner.task_id() else {
        panic!("scheduler::terminal_publication: terminal producer lacks original UID (slot={slot})");
    };
    assert_ne!(
        slot, ROOT_TASK_SLOT,
        "scheduler root kernel task cannot be retired"
    );
    assert!(
        stack_resources::terminal_binding_matches(slot, Some(id)),
        "terminal producer lost original resource custody"
    );
    assert_eq!(
        stack_resources::task_start::read(slot).map(|s| s.id),
        Some(id),
        "terminal producer lost slot binding before effects"
    );
    assert_eq!(
        nucleus_core::util::lockdep::irq_context_depth(),
        0,
        "task retirement finalization must run outside hardware interrupt context slot={} reason={:?}",
        slot,
        owner.reason()
    );
    // Close ALL fresh identity/CPU/Cohort admission before checking the old
    // borrower count. A Terminal50 seal alone only excludes terminal/reset,
    // kernel Executor and wake captures, not every independent constructor.
    owner = match terminal_quarantine::retain_for_finalization(owner) {
        Ok(owner) => owner,
        Err(owner) => {
            // Another CPU's dispatch claim of this task is in flight. Park the
            // untouched stop; it restarts once that CPU has published the task.
            owner.park_unwithdrawn();
            return;
        }
    };
    if !quiescent(slot) {
        defer(owner);
        return;
    }
    let Some(context) = stack_resources::context::read(slot) else {
        panic!("scheduler::terminal_publication: terminal producer lost retained context (slot={slot}, id={id})");
    };
    let mut process_turn = if context.user_mode {
        let Some(handle) = context.process_handle else {
            panic!("scheduler::terminal_publication: user terminal election lacks process handle (slot={slot}, id={id})");
        };
        let Some(turn) =
            crate::multitask::process_placement::terminal::Turn::begin(handle, (slot, id))
        else {
            defer(owner);
            return;
        };
        owner.bind_process_turn(turn.credential());
        Some(turn)
    } else {
        None
    };
    let rust_stack_pointer: usize;
    // SAFETY: scalar register read only, no memory or stack modification.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rust_stack_pointer,
        options(nomem, nostack, preserves_flags));
    }
    if rust_stack_pointer & 0xF != 0 {
        match owner.reason() {
            TaskRetireReason::UserFault { vector, rip, .. } => panic!(
                "user-fault retirement entered Rust with a misaligned call stack: vector={} rip={:#x}",
                vector, rip
            ),
            TaskRetireReason::Terminated { .. } => {
                panic!("termination retirement entered Rust with a misaligned call stack")
            }
            TaskRetireReason::CorruptedContext { .. } => {
                panic!("corrupted-context retirement entered Rust with a misaligned call stack")
            }
            TaskRetireReason::Exited => {
                panic!("task-exit retirement entered Rust with a misaligned call stack")
            }
            TaskRetireReason::ExitedWithStatus { .. } => {
                panic!("task-exit retirement entered Rust with a misaligned call stack")
            }
            TaskRetireReason::Aborted => {
                panic!("task-abort retirement entered Rust with a misaligned call stack")
            }
        }
    }
    let process_terminal = process_turn.as_ref().is_some_and(|turn| turn.last());
    let aborted = matches!(owner.reason(), TaskRetireReason::Aborted);
    let fault_status_sealed = !aborted
        && matches!(owner.reason(), TaskRetireReason::UserFault { .. })
        && context.process_handle.is_some_and(|handle| {
            crate::multitask::process_table::fault_termination_owner(handle, id).is_some()
        });
    let (exit_wait_status, exec_exit_finalizer_owed) =
        if !process_terminal || aborted || fault_status_sealed {
            (None, false)
        } else {
            let reason_status = match owner.reason() {
                TaskRetireReason::ExitedWithStatus { wait_status } => Some(wait_status),
                _ => None,
            };
            match context.process_handle {
                Some(handle) => crate::multitask::process_table::take_terminal_exit_custody_for_handle(
                    handle,
                    context.process_id.unwrap_or(0),
                    reason_status,
                ),
                None => (reason_status, false),
            }
        };
    let linux = if aborted {
        None
    } else {
        linux_thread_state::terminal_snapshot(&owner)
    };
    let cleanup = context
        .user_mode
        .then(|| crate::multitask::RetiredTaskCleanup {
            task_id: id,
            process_id: match context.process_id {
                Some(pid) => pid,
                None => panic!("scheduler::terminal_publication: live user task retirement requires process identity (slot={slot}, id={id})"),
            },
            process_terminal,
            user_fault_vector: match owner.reason() {
                TaskRetireReason::UserFault { vector, .. } => Some(vector),
                _ => None,
            },
            fault_status_sealed,
            exit_wait_status,
            exec_exit_finalizer_owed,
            aborted,
            clear_child_tid: linux.map(|state| state.clear_child_tid).unwrap_or(0),
            robust_list_head: linux.map(|state| state.robust_list_head).unwrap_or(0),
            robust_list_len: linux.map(|state| state.robust_list_len).unwrap_or(0),
        });
    owner.begin_effects();
    runqueue::retire(slot, runqueue::weight::value(slot));
    assert!(
        identity::update_live_lifecycle(slot, id, identity::LifecycleGate::Retired, true),
        "terminal producer lost exact lifecycle authority"
    );
    crate::multitask::task_table::get(slot).win32_stop.mark_retired();
    if let Some(turn) = process_turn.as_mut() {
        turn.mark_stopped();
    }
    // SAFETY: fresh source wake loans excluded by original seal; all old source
    // borrowers drained, and original masked CPU caller custody still retained.
    unsafe {
        linux_thread_state::transfer_terminal_sigchld(&owner, eligible_cpus);
    }
    donation_ledger::release_task(id);
    runqueue::wait::set_ready_since_ticks(slot, 0);
    runqueue::wait::set_blocked(slot, false);
    runqueue::wait::set_blocked_since_ticks(slot, 0);
    runqueue::wait::set_armed(slot, false);
    runqueue::wait::set_reason(slot, 0, 0);
    let terminal_pid = context.process_id.filter(|_| process_terminal);
    if terminal_pid.is_some() {
        let Some(census) = process_turn.as_ref() else {
            panic!("scheduler::terminal_publication: process terminal lost original census (slot={slot}, id={id})");
        };
        for &(_, member_id) in census.final_donation_members() {
            donation_ledger::release_task(member_id);
        }
    }
    let mut effects = reclaim::RetirementSideEffect::new(Some(id), terminal_pid);
    if owner.detach() {
        if let Some(handle) = context.process_handle {
            // Capture original detach payload BEFORE losing descriptor metadata.
            effects.defer_process_detach(handle);
            if stack_resources::context::detach_process(slot, id, handle).is_none() {
                panic!("scheduler::terminal_publication: exec sibling lost exact context binding (slot={slot}, id={id})");
            }
            let Some(mut metadata) = identity::read(slot) else {
                panic!("scheduler::terminal_publication: terminal detach lost original identity (slot={slot}, id={id})");
            };
            assert_eq!(metadata.task_id, Some(id));
            metadata.process_handle = None;
            identity::publish_metadata(slot, Some(metadata));
        }
    }
    // Both consumers are visible only after every effect and detach payload.
    let publication = owner.publish(cleanup, effects);
    if let Some(turn) = process_turn {
        turn.finish(publication);
    }
    if cleanup.is_some() {
        // Reservation can wake the worker before either consumer is
        // claimable. Re-arm it after publication, including a deferred stop
        // completed by another CPU. No policy call or leaf crosses the wake.
        wake_cleanup();
    }
}

/// # Safety
/// Same original masked IRQ/preemption custody as `guarded`.
pub(super) unsafe fn drain_guarded(eligible_cpus: &dyn Fn(usize) -> u64) {
    assert_eq!(
        nucleus_core::util::lockdep::irq_context_depth(),
        0,
        "deferred task retirement drained from interrupt context"
    );
    // Only a row with a claimable deferred producer can succeed in `claim`.
    for slot in crate::multitask::task_table::deferred_claimable_slots()
        .filter(|&slot| slot >= super::FIRST_DYNAMIC_TASK_SLOT)
    {
        let id = stack_resources::task_start::read(slot).map(|s| s.id);
        let Some(owner) = terminal_quarantine::claim(slot, id) else {
            continue;
        };
        // A deferred stop has exactly one of three origins, and the lifecycle
        // must agree with it: only a withdrawn stop has retired the lifecycle;
        // an executor wait and a park behind another CPU's in-flight dispatch
        // claim are untouched. The claimant restarts the withdrawal from the top.
        let Some(origin) = owner.origin() else {
            panic!("scheduler::terminal_publication: claimed deferred retirement lacks its origin (slot={slot})");
        };
        assert_eq!(
            identity::lifecycle(slot).retired,
            origin.withdrawn(),
            "deferred retirement origin {origin:?} disagrees with its terminal lifecycle"
        );
        // SAFETY: same caller custody and same original claimed producer.
        unsafe {
            guarded(owner, eligible_cpus);
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
