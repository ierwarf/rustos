//! Wait arm / cancel / commit / wake protocol over one owner word and its epoch leaf.
//!
//! - **Owner:** `wait.rs` owns the per-slot payload and the typed wake; this
//!   file owns the order of the three accesses that decide a wait: the epoch
//!   leaf, the reason-id payload and the packed owner-word CAS
//!   (`RunOwnerWord::{publish_wait_arm, clear_wait_arm, commit_wait,
//!   wake_wait_locked}`), taking the word, leaf and payload as parameters so the
//!   shipped sequences run unchanged on a model slot.
//! - **Boundary:** scalar state only; no queue, frame, resource or IRQ work
//!   runs inside the leaf.
//! - **Concurrency:** arm, cancel and wake run under the epoch leaf. A cancel
//!   succeeds only before the original arm has been committed or woken. Commit is
//!   a single owner-word CAS without the leaf. A wake clears the arm in the
//!   same word that carries run intent, so a commit that follows refuses to
//!   sleep (`WakeWon`) and a commit that won is observed by the wake's later
//!   queue publication. Exactly one of commit and wake owns the continuation.
//! - **Failure:** a refused arm restores the previous reason id; an exhausted
//!   epoch serial refuses the arm and panics the unconditional operations.
//! - **Forbidden:** holding the leaf across queue/frame work; arming while a
//!   typed wake is pending.
//! - **Evidence:** the `ps2-wait-*` proofs in `formal/ring-proofs.d/ps2.tsv`.
use core::sync::atomic::{AtomicU64, Ordering};

use super::super::ownership::RunOwnerWord;
use crate::multitask::irq_leaf::IrqLeaf;
use nucleus_core::util::lockdep::LockClass;

pub(in crate::multitask) struct State {
    pub(super) serial: u64,
    pub(super) pending: Option<u64>,
}
impl State {
    pub(in crate::multitask) const fn new() -> Self {
        Self {
            serial: 0,
            pending: None,
        }
    }
    pub(super) fn advance(&mut self) -> bool {
        let Some(next) = self.serial.checked_add(1) else {
            return false;
        };
        self.serial = next;
        true
    }
    pub(super) fn can_arm(&self) -> bool {
        self.pending.is_none()
    }
}
pub(in crate::multitask) type WaitEpochLeaf =
    IrqLeaf<State, { LockClass::TaskWaitEpoch as u8 }>;

pub(in crate::multitask) const fn new_wait_epoch_leaf() -> WaitEpochLeaf {
    IrqLeaf::new(State::new())
}

pub(super) fn with_epoch<R>(epoch: &WaitEpochLeaf, f: impl FnOnce(&mut State) -> R) -> R {
    f(&mut epoch.lock())
}

/// Restores the partner's wait under the same leaf that protects exact wake
/// observation. Changing only physical owner custody does not end a wait.
pub(super) fn restore_paired_wait<R>(
    owner: &RunOwnerWord,
    epoch: &WaitEpochLeaf,
    reason_id: &AtomicU64,
    kind: u8,
    id: u64,
    break_to_blocked: impl FnOnce() -> R,
) -> R {
    with_epoch(epoch, |state| {
        let previous_kind = owner.load().wait_reason_kind;
        // ORDERING: reads the reason id after the packed reason kind, under the same leaf.
        let previous_id = reason_id.load(Ordering::Acquire);
        if (previous_kind, previous_id) != (kind, id) {
            assert!(state.advance(), "paired break wait epoch exhausted");
        }
        let blocked = break_to_blocked();
        // ORDERING: publish the reason id before the kind, still under the leaf.
        reason_id.store(if kind == 0 { 0 } else { id }, Ordering::Release);
        if kind != 0 {
            owner.set_wait_reason(kind);
        }
        blocked
    })
}

/// Publishes an arm and its exact reason in one owner-word edit. Refuses while
/// a typed wake is pending, when the epoch is exhausted, or when the task is not
/// `Running` with run intent (a terminal stop or a raced wake).
pub(super) fn try_publish_arm(
    owner: &RunOwnerWord,
    epoch: &WaitEpochLeaf,
    reason_id: &AtomicU64,
    kind: u8,
    id: u64,
) -> bool {
    with_epoch(epoch, |state| {
        let Some(next) = state.serial.checked_add(1) else {
            return false;
        };
        if !state.can_arm() {
            return false;
        }
        // ORDERING: same epoch leaf owns payload through the arm/reason CAS.
        // A pending typed wake cannot be overtaken by any later arm.
        let previous_id = reason_id.swap(id, Ordering::AcqRel);
        if owner.publish_wait_arm(kind) {
            state.serial = next;
            return true;
        }
        // ORDERING: refused Running admission must not rewrite a blocked wait.
        // Every exact payload reader borrows this same leaf, so rollback is
        // invisible; terminal/return CAS never treats the scalar ID as custody.
        reason_id.store(previous_id, Ordering::Release);
        false
    })
}

/// Forces withdrawal of wait metadata in an owner-word edit (fixtures only).
#[cfg(test)]
pub(super) fn clear_arm(owner: &RunOwnerWord, epoch: &WaitEpochLeaf) {
    with_epoch(epoch, |state| {
        assert!(state.advance(), "scheduler wait cancel epoch exhausted");
        owner.clear_wait_arm();
    });
}

/// Cancels an uncommitted arm and invalidates its exact epoch only on success.
pub(super) fn try_cancel_arm(owner: &RunOwnerWord, epoch: &WaitEpochLeaf) -> bool {
    with_epoch(epoch, |state| {
        let Some(next) = state.serial.checked_add(1) else {
            return false;
        };
        if !owner.try_cancel_arm() {
            return false;
        }
        state.serial = next;
        true
    })
}

/// A successful untyped wake invalidates typed admission. A Paired owner
/// can refuse the CAS, so leave the live epoch untouched on refusal.
pub(super) fn wake(owner: &RunOwnerWord, epoch: &WaitEpochLeaf) {
    with_epoch(epoch, |state| {
        let next = state.serial.checked_add(1).expect("scheduler wait wake epoch exhausted");
        if owner.wake_wait_locked() {
            state.serial = next;
        }
    });
}

/// The wake CAS plus the scalar payload withdrawal, inside the SAME leaf.
pub(super) fn clear_wake_locked(
    owner: &RunOwnerWord,
    reason_id: &AtomicU64,
    blocked_since: &AtomicU64,
) -> bool {
    if !owner.wake_wait_locked() {
        return false;
    }
    // ORDERING: all scalar payload withdrawal remains inside this SAME leaf.
    blocked_since.store(0, Ordering::Release);
    reason_id.store(0, Ordering::Release);
    true
}

pub(super) fn clear_wake(
    owner: &RunOwnerWord,
    epoch: &WaitEpochLeaf,
    reason_id: &AtomicU64,
    blocked_since: &AtomicU64,
) -> bool {
    with_epoch(epoch, |state| {
        let next = state.serial.checked_add(1).expect("scheduler wait wake epoch exhausted");
        if !clear_wake_locked(owner, reason_id, blocked_since) {
            return false;
        }
        state.serial = next;
        true
    })
}
