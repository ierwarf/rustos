//! Which retirement rows are not idle, maintained at every row-leaf release.
//!
//! - **Owner:** each row's own leaf: the bit is recomputed from the row's
//!   state while that leaf is still held, so it can never lag a release.
//! - **Boundary:** an observation for scanners, never a claim. Every claimant
//!   still takes the row leaf and re-checks the exact state it needs.
//! - **Invariant:** a row that is claimable by any scanner is not idle, so its
//!   bit is set from the release that made it claimable until the release that
//!   returned it to idle. A row that turns busy after a scanner's snapshot is
//!   seen by the next scan, exactly as with the full walk this replaces.
//! - **Evidence:** the eight-vCPU lock-site census: the four retirement
//!   scanners (cleanup, kernel effects, terminal drain, plus its resource
//!   probe) walked all 127 rows on every futex call and housekeeping turn,
//!   ~0.5M leaf acquisitions a second with nothing to retire.

use core::ops::{Deref, DerefMut};

use super::SlotState;
use crate::multitask::irq_leaf::{Guard, IrqLeaf};
use crate::multitask::task_table;

pub(super) struct StateGuard<'a, const CLASS: u8> {
    slot: Option<usize>,
    guard: Guard<'a, SlotState, CLASS>,
}

impl<const CLASS: u8> Deref for StateGuard<'_, CLASS> {
    type Target = SlotState;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<const CLASS: u8> DerefMut for StateGuard<'_, CLASS> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

/// Read-only view of a row leaf whose drop performs no state write and
/// therefore skips summary-bit recomputation and publication.
pub(super) struct ReadGuard<'a, const CLASS: u8> {
    guard: Guard<'a, SlotState, CLASS>,
}

impl<const CLASS: u8> Deref for ReadGuard<'_, CLASS> {
    type Target = SlotState;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

/// A row leaf whose release republishes the row's busy bit. The owner names
/// the lock class; this wrapper only adds the release-time publication.
pub(in crate::multitask) struct StateLeaf<const CLASS: u8> {
    slot: Option<u32>,
    leaf: IrqLeaf<SlotState, CLASS>,
}

impl<const CLASS: u8> StateLeaf<CLASS> {
    #[cfg(test)]
    pub(super) const fn new() -> Self {
        Self { slot: None, leaf: IrqLeaf::new(SlotState::new()) }
    }
    pub(in crate::multitask) const fn new_for_slot(slot: u32) -> Self {
        Self { slot: Some(slot), leaf: IrqLeaf::new(SlotState::new()) }
    }
    #[track_caller]
    pub(super) fn lock(&self) -> StateGuard<'_, CLASS> {
        StateGuard { slot: self.slot.map(|s| s as usize), guard: self.leaf.lock() }
    }
    #[track_caller]
    pub(super) fn lock_read(&self) -> ReadGuard<'_, CLASS> {
        ReadGuard { guard: self.leaf.lock() }
    }
}

impl<const CLASS: u8> Drop for StateGuard<'_, CLASS> {
    fn drop(&mut self) {
        // Runs before `guard` is released: the summary bits and the state they
        // summarize change under the same leaf, using `SlotState`'s shared predicates.
        let Some(slot) = self.slot else { return; };
        let summary = self.guard.summary(slot);
        task_table::set_cleanup_busy(slot, summary.busy);
        task_table::set_cleanup_claimable(slot, summary.cleanup_claimable);
        task_table::set_kernel_claimable(slot, summary.kernel_claimable);
        task_table::set_deferred_claimable(slot, summary.deferred_claimable);
        super::super::reaper::set_retired_candidate(slot, summary.reap_candidate);
    }
}

/// Slots whose row was not idle at its last release, ascending.
pub(super) fn slots() -> impl Iterator<Item = usize> {
    task_table::cleanup_busy_slots()
}

#[cfg(test)]
mod tests {
    use super::super::{CleanupState, KernelState, SlotState, TaskRetireReason};
    use crate::multitask::RetiredTaskCleanup;
    use crate::multitask::scheduler::reclaim::RetirementSideEffect;

    #[test]
    fn row_summary_matches_every_claim_and_reuse_predicate_across_transitions() {
        let slot = super::super::FIRST_DYNAMIC_TASK_SLOT;
        let mut row = SlotState::new();
        let cleanup_token = RetiredTaskCleanup {
            task_id: 42,
            process_id: 42,
            process_terminal: false,
            user_fault_vector: None,
            fault_status_sealed: false,
            exit_wait_status: None,
            exec_exit_finalizer_owed: false,
            aborted: false,
            clear_child_tid: 0,
            robust_list_head: 0,
            robust_list_len: 0,
        };

        let s0 = row.summary(slot);
        assert!(!s0.busy && !s0.cleanup_claimable && !s0.kernel_claimable && !s0.deferred_claimable && !s0.reap_candidate);

        // Deferred task waiting for reclaim: not claimable without a producer record.
        row.task_id = Some(42);
        row.reason = Some(TaskRetireReason::Terminated { requested_by_pid: None });
        row.deferred = Some(TaskRetireReason::Terminated { requested_by_pid: None });
        let s1 = row.summary(slot);
        assert!(s1.busy && !s1.cleanup_claimable && !s1.kernel_claimable && !s1.deferred_claimable && !s1.reap_candidate);

        // Published terminal cleanup + kernel revocation pending.
        row.deferred = None;
        row.cleanup = CleanupState::Pending(cleanup_token);
        row.kernel = KernelState::Pending(RetirementSideEffect::new(Some(42), None));
        let s2 = row.summary(slot);
        assert!(s2.busy && s2.cleanup_claimable && s2.kernel_claimable && !s2.deferred_claimable && !s2.reap_candidate);

        // Claimed states stop being claimable while staying busy and non-reapable.
        row.cleanup = CleanupState::Claimed(cleanup_token);
        row.kernel = KernelState::Claimed(RetirementSideEffect::new(Some(42), None));
        let s3 = row.summary(slot);
        assert!(s3.busy && !s3.cleanup_claimable && !s3.kernel_claimable && !s3.deferred_claimable && !s3.reap_candidate);

        // Completed states become reapable, never claimable.
        row.cleanup = CleanupState::Complete;
        row.kernel = KernelState::Complete;
        let s4 = row.summary(slot);
        assert!(s4.busy && !s4.cleanup_claimable && !s4.kernel_claimable && !s4.deferred_claimable && s4.reap_candidate);

        // Reset seal blocks reapability while keeping the row busy.
        row.reset_seal = Some(1);
        let s5 = row.summary(slot);
        assert!(s5.busy && !s5.reap_candidate);
        assert!(row.is_custody_drained());

        // Returning to vacant & unsealed clears every bit.
        row.reset_seal = None;
        row.task_id = None;
        row.reason = None;
        row.cleanup = CleanupState::Vacant;
        row.kernel = KernelState::Vacant;
        let s6 = row.summary(slot);
        assert!(!s6.busy && !s6.cleanup_claimable && !s6.kernel_claimable && !s6.deferred_claimable && !s6.reap_candidate);
    }
}
