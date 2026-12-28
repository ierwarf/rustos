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
            if Some(member.0) != current
                && nucleus_core::util::lockdep::task_holds_sleepable_lock(
                    member.1.saturating_add(1),
                )
            {
                // Let the sibling finish and drop its sleepable kernel lock(s)
                // before retiring it; skipping Drop would permanently strand the lock.
                request_member_owner(member.0);
                census.suspend();
                return false;
            }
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

/// Exact wait cause captured inside `quiesce_siblings_step` while IRQs are
/// still masked, so a member that finishes draining before the post-timeout
/// diagnostic scan cannot mask why the step returned `Ok(false)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::multitask) struct QuiesceWaitSnapshot {
    pub(in crate::multitask) reason: &'static str,
    pub(in crate::multitask) slot: usize,
    pub(in crate::multitask) tid: u64,
    pub(in crate::multitask) row_stopped: bool,
    pub(in crate::multitask) retired: bool,
    pub(in crate::multitask) has_exec_owner: bool,
    pub(in crate::multitask) exec_count: u32,
    pub(in crate::multitask) frozen: bool,
    pub(in crate::multitask) deferred: bool,
}

/// Bounded scalar telemetry collected across `quiesce_process_siblings_off_cpu`
/// iterations without locking or allocating.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::multitask) struct QuiesceStepStats {
    pub(in crate::multitask) joins_pending_hits: u64,
    pub(in crate::multitask) pin_none_hits: u64,
    pub(in crate::multitask) last_wait: Option<QuiesceWaitSnapshot>,
}

impl QuiesceStepStats {
    fn record_wait(&mut self, wait: QuiesceWaitSnapshot) {
        self.last_wait = Some(wait);
    }
}

fn check_member_drained(slot: usize) -> (bool, bool, u32, bool, bool) {
    let has_exec_owner = crate::multitask::cpu_local::task_execution_owner(slot).is_some();
    let exec_count = identity::execution::count(slot);
    let frozen = outgoing_image::frozen(slot);
    let deferred = retirement_cleanup::deferred(slot).is_some();
    let drained = !has_exec_owner && exec_count == 0 && !frozen && !deferred;
    (drained, has_exec_owner, exec_count, frozen, deferred)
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
    stats: &mut QuiesceStepStats,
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
        stats.joins_pending_hits = stats.joins_pending_hits.saturating_add(1);
        stats.record_wait(QuiesceWaitSnapshot {
            reason: "joins-pending",
            slot: 0,
            tid: 0,
            row_stopped: false,
            retired: false,
            has_exec_owner: false,
            exec_count: 0,
            frozen: false,
            deferred: false,
        });
        return Ok(false);
    }
    let mut waiting = false;
    for &((slot, id), row_stopped) in members.iter() {
        if stack_resources::task_start::read(slot).map(|s| s.id) != Some(id) {
            if stack_resources::task_start::read(slot).is_none() {
                let (drained, has_exec_owner, exec_count, frozen, deferred) =
                    check_member_drained(slot);
                if !drained {
                    waiting = true;
                    stats.record_wait(QuiesceWaitSnapshot {
                        reason: "start-cleared-draining",
                        slot,
                        tid: id,
                        row_stopped,
                        retired: identity::lifecycle(slot).retired,
                        has_exec_owner,
                        exec_count,
                        frozen,
                        deferred,
                    });
                    request_member_owner(slot);
                }
            }
            continue;
        }
        let Some(context) = stack_resources::context::read(slot) else {
            let (_, has_exec_owner, exec_count, frozen, deferred) = check_member_drained(slot);
            waiting = true;
            stats.record_wait(QuiesceWaitSnapshot {
                reason: "no-context",
                slot,
                tid: id,
                row_stopped,
                retired: identity::lifecycle(slot).retired,
                has_exec_owner,
                exec_count,
                frozen,
                deferred,
            });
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
            if exclude.is_some() {
                if nucleus_core::util::lockdep::task_holds_sleepable_lock(id.saturating_add(1)) {
                    let (_, has_exec_owner, exec_count, frozen, deferred) =
                        check_member_drained(slot);
                    waiting = true;
                    stats.record_wait(QuiesceWaitSnapshot {
                        reason: "holding-sleepable-lock",
                        slot,
                        tid: id,
                        row_stopped,
                        retired: identity::lifecycle(slot).retired,
                        has_exec_owner,
                        exec_count,
                        frozen,
                        deferred,
                    });
                    request_member_owner(slot);
                    continue;
                }
                let mut pin_none = false;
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
                } else {
                    pin_none = true;
                }
                // Re-evaluate after our own stop attempt so retiring the final
                // sibling completes in this step instead of returning Ok(false)
                // (which could trigger a spurious TimedOut with stuck=0).
                let start_now = stack_resources::task_start::read(slot).map(|s| s.id);
                let (drained, has_exec_owner, exec_count, frozen, deferred) =
                    check_member_drained(slot);
                if start_now != Some(id) {
                    if start_now.is_none() && !drained {
                        waiting = true;
                        stats.record_wait(QuiesceWaitSnapshot {
                            reason: "start-cleared-draining",
                            slot,
                            tid: id,
                            row_stopped,
                            retired: identity::lifecycle(slot).retired,
                            has_exec_owner,
                            exec_count,
                            frozen,
                            deferred,
                        });
                        request_member_owner(slot);
                    }
                    continue;
                }
                let stopped_now = row_stopped || identity::terminal_retired_matches(slot, id);
                if stopped_now && drained {
                    continue;
                }
                let reason = if !stopped_now {
                    if pin_none {
                        stats.pin_none_hits = stats.pin_none_hits.saturating_add(1);
                        "not-stopped-pin-none"
                    } else if deferred {
                        "not-stopped-deferred"
                    } else {
                        "not-stopped"
                    }
                } else {
                    "still-draining"
                };
                waiting = true;
                stats.record_wait(QuiesceWaitSnapshot {
                    reason,
                    slot,
                    tid: id,
                    row_stopped,
                    retired: identity::lifecycle(slot).retired,
                    has_exec_owner,
                    exec_count,
                    frozen,
                    deferred,
                });
                request_member_owner(slot);
                continue;
            }
            let (_, has_exec_owner, exec_count, frozen, deferred) = check_member_drained(slot);
            waiting = true;
            stats.record_wait(QuiesceWaitSnapshot {
                reason: "not-stopped",
                slot,
                tid: id,
                row_stopped,
                retired,
                has_exec_owner,
                exec_count,
                frozen,
                deferred,
            });
            request_member_owner(slot);
            continue;
        }
        let (off_cpu_and_drained, has_exec_owner, exec_count, frozen, deferred) =
            check_member_drained(slot);
        if !off_cpu_and_drained {
            waiting = true;
            stats.record_wait(QuiesceWaitSnapshot {
                reason: "still-draining",
                slot,
                tid: id,
                row_stopped,
                retired,
                has_exec_owner,
                exec_count,
                frozen,
                deferred,
            });
            request_member_owner(slot);
        }
    }
    Ok(!waiting)
}

/// Loop timing and last in-scope wait cause emitted on sibling quiesce timeout.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::multitask) struct QuiesceLoopDiagnostics {
    pub(in crate::multitask) iters: u64,
    pub(in crate::multitask) elapsed_ms: u64,
    pub(in crate::multitask) max_step_ms: u64,
    pub(in crate::multitask) max_wait_ms: u64,
    pub(in crate::multitask) yield_ms: u64,
    pub(in crate::multitask) stats: QuiesceStepStats,
}

/// Emits a bounded, lock-free diagnostic summary for up to 4 unquiesced
/// sibling tasks when `quiesce_process_siblings_off_cpu` hits its deadline.
pub(in crate::multitask) fn report_unquiesced_siblings(
    process_id: u64,
    handle: crate::multitask::process_table::ProcessHandle,
    exclude: Option<(usize, u64)>,
    members: &[((usize, u64), bool)],
    diag: &QuiesceLoopDiagnostics,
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
    let last_wait_text = match diag.stats.last_wait {
        Some(w) => alloc::format!(
            "{}:tid={}:slot={}:rs={}:ret={}:own={}:ec={}:frz={}:def={}",
            w.reason,
            w.tid,
            w.slot,
            u8::from(w.row_stopped),
            u8::from(w.retired),
            u8::from(w.has_exec_owner),
            w.exec_count,
            u8::from(w.frozen),
            u8::from(w.deferred),
        ),
        None => alloc::string::String::from("none"),
    };
    let summary = alloc::format!(
        "sibling-quiesce-summary pid={process_id} members={} stuck={stuck_total} reported={reported} exclude={:?} iters={} elapsed_ms={} max_step_ms={} max_wait_ms={} yield_ms={} joins_hits={} pin_none_hits={} last_wait={last_wait_text}",
        members.len(),
        exclude,
        diag.iters,
        diag.elapsed_ms,
        diag.max_step_ms,
        diag.max_wait_ms,
        diag.yield_ms,
        diag.stats.joins_pending_hits,
        diag.stats.pin_none_hits,
    );
    crate::debug::write_debugcon_only_line(summary.as_bytes());
}

#[cfg(test)]
mod tests;
