//! Owner: independent consumption of durable process group exit requests.
//! Boundary: original census/process pin, exact member backing loan -> terminal producer.
//! Lifecycle: claim -> effects -> original suspension or exact desired-stop ACK.
//! Concurrency: creators drain before collection; no raw leaf spans observation or stop effects.
//! Failure: competing terminal/exec admission hands back the SAME census, never a fresh lookup.
//! Forbidden: Scheduler authority, copied PID as lifetime, absence as ACK, or yielding with loans.
//! Evidence: actual census/pin/terminal witnesses; IRQ/topology/external consumer ACKs remain models.
use super::*;
use crate::multitask::current_identity as identity;
use crate::multitask::process_placement::exit_membership::{self, ExitMembership, Reason};
use nucleus_core::util::lockdep::{DispatchPreemption, SchedulerObservation as Observation};

/// Borrows the original census as well as retaining the exact physical member.
/// Its copied context is attribution only, never an execution/stop permission.
struct MemberLoan<'census> {
    census: &'census ExitMembership,
    pin: identity::execution::BindingPin,
    context: TaskContext,
}
impl<'census> MemberLoan<'census> {
    fn capture(census: &'census ExitMembership, slot: usize, id: u64) -> Option<Self> {
        assert!(census.members().contains(&(slot, id)), "foreign group member");
        let pin = identity::execution::pin_donation(slot, id)?;
        let context = stack_resources::context::read(pin.slot())?;
        assert!(context.user_mode && context.process_handle == Some(census.handle()),
            "group exit lost exact pinned process member");
        Some(Self { census, pin, context })
    }
    fn observe(&self, reason: Reason) {
        let Reason::Exited { slot, task_id, process_id, logical_cpu } = reason else { return; };
        let member = self.pin.slot();
        if member == slot { return; }
        let ready_since_ticks = runqueue::wait::ready_since_ticks(member);
        let blocked_since_ticks = runqueue::wait::blocked_since_ticks(member);
        let lifecycle = identity::lifecycle(member);
        let state_flags = (u64::from(ready_since_ticks != 0) * Observation::STATE_READY)
            | (u64::from(runqueue::wait::blocked(member)) * Observation::STATE_BLOCKED)
            | (u64::from(runqueue::wait::armed(member)) * Observation::STATE_WAKE_ARMED)
            | (u64::from(lifecycle.suspended) * Observation::STATE_SUSPENDED)
            | (u64::from(lifecycle.job_stopped) * Observation::STATE_STOPPED)
            | (u64::from(lifecycle.retired) * Observation::STATE_RETIRED);
        nucleus_core::util::lockdep::record_scheduler_observation(logical_cpu, Observation {
            kind: nucleus_core::util::lockdep::SchedulerObservationKind::ExitSnapshot,
            subject_task: self.pin.id(), subject_pid: self.context.process_id.unwrap_or(0),
            subject_slot: member, peer_task: task_id, peer_pid: process_id, peer_slot: slot,
            elapsed_ms: 0, state_flags, ready_since_ticks, blocked_since_ticks,
        });
    }
    fn stop(self, reason: TaskRetireReason) -> Option<retirement_cleanup::producer::Producer> {
        assert!(!self.census.member_stopped((self.pin.slot(), self.pin.id())),
            "group member stopped before original loan transfer");
        // Original loan survives terminal admission. Drop it before borrower
        // drain; the original producer now excludes every new binding/reset.
        let producer = terminal_quarantine::begin(self.pin.slot(), Some(self.pin.id()), reason, false);
        drop(self);
        producer
    }
}

fn done(census: &ExitMembership, member: (usize, u64)) -> bool {
    census.member_stopped(member)
        || crate::multitask::current_identity::terminal_retired_matches(member.0, member.1)
}

/// The caller's original scope is retained through census handback/ACK and all
/// terminal effects. Current slot is an ordering observation only; the actual
/// terminal engine requires the physical bank for an own-Current retirement.
pub(in crate::multitask) fn service(scope: &DispatchPreemption<'_>) -> bool {
    assert!(scope.is_masked(), "group effects require original masked CPU scope");
    #[cfg(not(test))]
    assert_eq!(scope.cpu(), nucleus_core::util::lockdep::current_cpu_index());
    assert_eq!(nucleus_core::util::lockdep::held_spin_lock_depth(), 0,
        "group worker entered with a raw leaf");
    let Some((mut census, reason)) = exit_membership::claim_next() else { return false; };
    let current = crate::multitask::cpu_local::published_current_slot(scope.cpu());
    let retire_reason = match reason {
        Reason::Exited { .. } => TaskRetireReason::Exited,
        Reason::Terminated { requested_by_pid } => TaskRetireReason::Terminated { requested_by_pid },
    };
    if !census.effects_started() { census.begin_effects(); }
    // Two bounded passes: non-Current first, Current last. No UID is inferred
    // from requester/PID and no resumed census is recollected from live slots.
    for current_pass in [false, true] {
        for index in 0..census.members().len() {
            let member = census.members()[index];
            if (Some(member.0) == current) != current_pass || done(&census, member) { continue; }
            let Some(loan) = MemberLoan::capture(&census, member.0, member.1) else {
                if done(&census, member) { continue; }
                census.suspend();
                return false;
            };
            loan.observe(reason);
            let Some(producer) = loan.stop(retire_reason) else {
                if done(&census, member) { continue; }
                census.suspend();
                return false;
            };
            // SAFETY: borrowed ORIGINAL masked same-CPU scope remains live;
            // original producer, not a raw directory, owns source lifetime.
            unsafe { terminal_publication::guarded(producer, &runqueue_policy::online_affinity_mask); }
            if !done(&census, member) {
                // Only one outcome leaves a member neither stopped nor withdrawn:
                // its stop parked untouched behind another CPU's dispatch claim
                // that is still in flight. That producer is the member's retained
                // deferred stop, so resume this census once the claim has
                // published instead of treating the member as lost.
                census.suspend();
                return false;
            }
        }
    }
    census.finish();
    true
}

/// Non-yielding housekeeping also resumes original terminal producers whose
/// old callers cannot acquire a new executor. No external cleanup loan here.
pub(in crate::multitask) fn service_deferred(scope: &DispatchPreemption<'_>) -> bool {
    let completed = service(scope);
    // SAFETY: service validated this SAME borrowed masked CPU scope; no raw
    // leaf or member loan remains, and it is retained until the drain finishes.
    unsafe { terminal_publication::drain_guarded(&runqueue_policy::online_affinity_mask); }
    completed
}

fn request_member_owner(slot: usize) {
    let target = crate::multitask::cpu_local::task_execution_owner(slot)
        .map(|role| match role {
            crate::multitask::cpu_local::TaskExecutionOwner::Current(cpu)
            | crate::multitask::cpu_local::TaskExecutionOwner::Transition(cpu) => cpu,
        })
        .or_else(|| runqueue::owner(slot).cpu);
    #[cfg(not(test))]
    if let Some(cpu) = target {
        crate::multitask::irq::request_target_reschedule(cpu);
    }
    #[cfg(test)]
    let _ = target;
}

/// One non-allocating step of the exact off-CPU and borrower-drained sibling
/// quiesce barrier. Returns:
/// - `Ok(true)` when every non-`exclude` member is logically stopped AND
///   off-CPU with zero execution borrowers, no frozen outgoing image, and no
///   deferred terminal producer,
/// - `Ok(false)` when at least one creator join or non-`exclude` member is
///   still stopping or draining,
/// - `Err(needed)` when `members` needs more capacity outside masked context.
pub(in crate::multitask) fn quiesce_siblings_step(
    scope: &DispatchPreemption<'_>,
    handle: crate::multitask::process_table::ProcessHandle,
    exclude: Option<(usize, u64)>,
    members: &mut alloc::vec::Vec<((usize, u64), bool)>,
) -> Result<bool, usize> {
    assert!(
        scope.is_masked(),
        "sibling quiesce requires original masked CPU scope"
    );
    #[cfg(not(test))]
    assert_eq!(scope.cpu(), nucleus_core::util::lockdep::current_cpu_index());
    assert_eq!(
        nucleus_core::util::lockdep::held_spin_lock_depth(),
        0,
        "sibling quiesce entered with a raw leaf"
    );
    // Drain any deferred producers first. For external callers, also advance
    // any durable `exit_membership` request without touching a self-caller.
    if exclude.is_none() {
        let _ = service_deferred(scope);
    } else {
        // SAFETY: validated same-CPU masked scope with zero raw leaves held.
        unsafe {
            terminal_publication::drain_guarded(&runqueue_policy::online_affinity_mask);
        }
    }
    let joins_pending = match exit_membership::snapshot_members(handle, exclude, members) {
        Ok(Some(pending)) => pending,
        Ok(None) => return Ok(true),
        Err(needed) => return Err(needed),
    };
    if joins_pending {
        return Ok(false);
    }
    let mut waiting = false;
    for &((slot, id), row_stopped) in members.iter() {
        if stack_resources::task_start::read(slot).map(|s| s.id) != Some(id) {
            if stack_resources::task_start::read(slot).is_none()
                && (crate::multitask::cpu_local::task_execution_owner(slot).is_some()
                    || identity::execution::count(slot) != 0
                    || outgoing_image::frozen(slot)
                    || retirement_cleanup::deferred(slot).is_some())
            {
                waiting = true;
                request_member_owner(slot);
            }
            continue;
        }
        let Some(context) = stack_resources::context::read(slot) else {
            waiting = true;
            request_member_owner(slot);
            continue;
        };
        let retired = identity::lifecycle(slot).retired;
        if context.process_handle != Some(handle) && !(retired && context.process_handle.is_none())
        {
            continue;
        }
        let logically_stopped = row_stopped || identity::terminal_retired_matches(slot, id);
        if !logically_stopped {
            waiting = true;
            if exclude.is_some() {
                if let Some(pin) = identity::execution::pin_donation(slot, id) {
                    let producer =
                        terminal_quarantine::begin(slot, Some(id), TaskRetireReason::Exited, false);
                    drop(pin);
                    if let Some(producer) = producer {
                        // SAFETY: original masked same-CPU scope retained;
                        // producer owns source lifetime across stop effects.
                        unsafe {
                            terminal_publication::guarded(
                                producer,
                                &runqueue_policy::online_affinity_mask,
                            );
                        }
                    }
                }
            }
            request_member_owner(slot);
            continue;
        }
        let off_cpu_and_drained =
            crate::multitask::cpu_local::task_execution_owner(slot).is_none()
                && identity::execution::count(slot) == 0
                && !outgoing_image::frozen(slot)
                && retirement_cleanup::deferred(slot).is_none();
        if !off_cpu_and_drained {
            waiting = true;
            request_member_owner(slot);
        }
    }
    Ok(!waiting)
}

/// Emits a bounded, lock-free diagnostic summary for up to 4 unquiesced
/// sibling tasks when `quiesce_process_siblings_off_cpu` hits its deadline.
pub(in crate::multitask) fn report_unquiesced_siblings(
    process_id: u64,
    handle: crate::multitask::process_table::ProcessHandle,
    exclude: Option<(usize, u64)>,
    members: &[((usize, u64), bool)],
) {
    let mut reported = 0usize;
    let mut stuck_total = 0usize;
    for &((slot, id), row_stopped) in members {
        if exclude == Some((slot, id)) {
            continue;
        }
        let start_id = stack_resources::task_start::read(slot).map(|s| s.id);
        let exec_owner = crate::multitask::cpu_local::task_execution_owner(slot);
        let exec_count = identity::execution::count(slot);
        let frozen = outgoing_image::frozen(slot);
        let deferred = retirement_cleanup::deferred(slot).is_some();
        let drained = exec_owner.is_none() && exec_count == 0 && !frozen && !deferred;
        let reason = if start_id != Some(id) {
            if start_id.is_none() && !drained {
                "start-cleared-draining"
            } else {
                continue;
            }
        } else if let Some(context) = stack_resources::context::read(slot) {
            let retired = identity::lifecycle(slot).retired;
            if context.process_handle != Some(handle)
                && !(retired && context.process_handle.is_none())
            {
                continue;
            }
            let logically_stopped = row_stopped || identity::terminal_retired_matches(slot, id);
            if !logically_stopped {
                "not-stopped"
            } else if !drained {
                "still-draining"
            } else {
                continue;
            }
        } else {
            "no-context"
        };
        stuck_total += 1;
        if reported >= 4 {
            continue;
        }
        reported += 1;
        let owner = runqueue::owner(slot);
        let (wait_kind, wait_obj) = runqueue::wait::reason_snapshot(slot);
        let blocked = runqueue::wait::blocked(slot);
        let armed = runqueue::wait::armed(slot);
        let retired = identity::lifecycle(slot).retired;
        let exec_cpu = match exec_owner {
            Some(crate::multitask::cpu_local::TaskExecutionOwner::Current(cpu)) => (cpu as i64, "cur"),
            Some(crate::multitask::cpu_local::TaskExecutionOwner::Transition(cpu)) => (cpu as i64, "trn"),
            None => (-1, "none"),
        };
        let rq_cpu = owner.cpu.map_or(-1i64, |c| c as i64);
        let line = alloc::format!(
            "sibling-quiesce-stuck pid={process_id} tid={id} slot={slot} reason={reason} row_stopped={} retired={} exec_owner={}:{} rq_cpu={rq_cpu} rq_state={} exec_count={exec_count} frozen={} deferred={} blocked={} armed={} wait_kind={wait_kind} wait_obj={wait_obj:#x}",
            u8::from(row_stopped),
            u8::from(retired),
            exec_cpu.1,
            exec_cpu.0,
            owner.state as u8,
            u8::from(frozen),
            u8::from(deferred),
            u8::from(blocked),
            u8::from(armed),
        );
        crate::debug::write_debugcon_only_line(line.as_bytes());
    }
    let summary = alloc::format!(
        "sibling-quiesce-summary pid={process_id} members={} stuck={stuck_total} reported={reported} exclude={:?}",
        members.len(),
        exclude,
    );
    crate::debug::write_debugcon_only_line(summary.as_bytes());
}

#[cfg(test)]
mod tests;
