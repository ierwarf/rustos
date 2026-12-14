//! Owner: exact wait-payload epoch and original typed wake publication phase.
//! Boundary: original Binding loan -> per-slot Wait58 scalar leaf -> queue after unlock.
//! Lifecycle: checked epoch arm -> exact match -> pending wake -> clear/publish -> release.
//! Concurrency: pending wake excludes new arms without holding a raw leaf through work.
//! Failure: exhausted nonce, changed/cleared wait or terminal owner cannot match or rearm.
//! Forbidden: RunOwner generation changes, copied payload grants, leaves across frame/IRQ.
//! Evidence: actual shared wait CAS and original physical Binding; native entry is modeled.
use super::*;
use crate::multitask::scheduler::wake_publication::Binding;
use crate::multitask::task_table;

pub(in crate::multitask) use super::protocol::{State, WaitEpochLeaf, new_wait_epoch_leaf};
pub(in crate::multitask::scheduler) use super::protocol::WaitInstance;

pub(super) fn with<R>(slot: usize, f: impl FnOnce(&mut State) -> R) -> R {
    super::protocol::with_epoch(&task_table::get(slot).wait_epoch, f)
}

/// Read-only observation of the slot's current wait instance. The epoch serial
/// advances on every arm, cancel and wake, so an equal serial with the same
/// reason is the same, still-uncompleted wait. Grants no wake or custody.
pub(in crate::multitask::scheduler) fn wait_instance(slot: usize) -> WaitInstance {
    let task = task_table::get(slot);
    super::protocol::wait_instance(&task.owner, &task.wait_epoch, &task.wait_reason_id)
}

/// The typed receive wake of a parked task, fused: capture, publish and clear
/// under the one epoch leaf, without a `Binding` or a pending phase.
///
/// The IPC lane holds the target's resident loans (a pin and a permit keep its
/// identity and backing alive), and the leaf is held across the owner CAS, so
/// nothing can arm, capture or clear this wait in between. A refusal changes
/// nothing; success advances the epoch and clears the wait payload exactly as
/// `TypedWake::publish_and_clear` does.
pub(in crate::multitask::scheduler) fn lane_wake_clear<R>(
    slot: usize,
    kind: u8,
    id: u64,
    publish: impl FnOnce() -> Option<R>,
) -> Option<R> {
    with(slot, |state| {
        if state.pending.is_some()
            || super::reason_locked(slot) != (kind, id)
            || owner(slot).state.is_terminal()
        {
            return None;
        }
        let result = publish()?;
        assert!(state.advance(), "scheduler wait epoch exhausted during lane wake");
        super::clear_wake_locked(slot);
        Some(result)
    })
}

/// Non-Copy pending publication borrows the ORIGINAL actual wake binding.
/// A nonce/payload alone is not wake, frame, execution or reuse permission.
pub(in crate::multitask::scheduler) struct TypedWake<'a> {
    binding: &'a Binding,
    serial: u64,
    kind: u8,
    id: u64,
    cleared: core::cell::Cell<bool>,
}
impl<'a> TypedWake<'a> {
    /// Negative receive observation only: a timer/other original wake already
    /// withdrew the endpoint arm while its runtime waiter was still published.
    /// This does NOT wake, bind funding or grant execution. The caller can keep
    /// its exact queued reply AwaitingReceiver for a later actual receive.
    pub(in crate::multitask::scheduler) fn receive_was_withdrawn(binding: &Binding) -> bool {
        with(binding.slot(), |state| {
            let owner = owner(binding.slot());
            state.pending.is_none()
                && super::reason_locked(binding.slot()) == (REASON_NONE, 0)
                && !owner.wait_armed && !super::super::wait_blocked(owner)
                && owner.runnable && !owner.state.is_terminal()
        })
    }

    pub(in crate::multitask::scheduler) fn capture(
        binding: &'a Binding,
        kind: u8,
        id: u64,
    ) -> Option<Self> {
        Self::capture_expected(binding, kind, id, None)
    }

    /// A retry must acquire the pending phase at its observed epoch, not a
    /// newer same-kind/object wait that raced the caller's preliminary check.
    pub(in crate::multitask::scheduler) fn capture_at_serial(
        binding: &'a Binding, kind: u8, id: u64, serial: u64,
    ) -> Option<Self> {
        Self::capture_expected(binding, kind, id, Some(serial))
    }

    fn capture_expected(
        binding: &'a Binding, kind: u8, id: u64, expected_serial: Option<u64>,
    ) -> Option<Self> {
        let task = task_table::get(binding.slot());
        let serial = super::protocol::try_begin_pending(
            &task.owner,
            &task.wait_epoch,
            &task.wait_reason_id,
            kind,
            id,
            expected_serial,
        )?;
        Some(Self {
            binding,
            serial,
            kind,
            id,
            cleared: core::cell::Cell::new(false),
        })
    }
    pub(in crate::multitask::scheduler) fn clear(&self) -> bool {
        self.publish_and_clear(|| Some(())).is_some()
    }

    pub(in crate::multitask::scheduler) fn try_clear_if_custody(&self) -> super::super::WakeWaitCustody {
        if self.cleared.get() {
            return super::super::WakeWaitCustody::Refused;
        }
        let task = task_table::get(self.binding.slot());
        let custody = super::protocol::try_clear_typed_if_custody(
            &task.owner,
            &task.wait_epoch,
            &task.wait_reason_id,
            &task.wait_blocked_since,
            self.serial,
            self.kind,
            self.id,
        );
        if custody == super::super::WakeWaitCustody::Cleared {
            self.cleared.set(true);
        }
        custody
    }

    pub(in crate::multitask::scheduler) fn clear_after_blocked_publish(&self) -> bool {
        if self.cleared.get() {
            return false;
        }
        let task = task_table::get(self.binding.slot());
        let cleared = super::protocol::clear_typed_after_blocked_publish(
            &task.owner,
            &task.wait_epoch,
            &task.wait_reason_id,
            &task.wait_blocked_since,
            self.serial,
            self.kind,
            self.id,
        );
        if cleared {
            self.cleared.set(true);
        }
        cleared
    }

    /// Join only a scalar owner CAS to this ORIGINAL pending wait. No queue,
    /// resource, donation, frame, allocation or notification work enters `publish`.
    /// A refused CAS leaves both the wait epoch and payload untouched.
    pub(in crate::multitask::scheduler) fn publish_and_clear<R>(
        &self,
        publish: impl FnOnce() -> Option<R>,
    ) -> Option<R> {
        if self.cleared.get() {
            return None;
        }
        let result = with(self.binding.slot(), |state| {
            if state.pending != Some(self.serial)
                || state.serial != self.serial
                || super::reason_locked(self.binding.slot()) != (self.kind, self.id)
                || owner(self.binding.slot()).state.is_terminal()
            {
                return None;
            }
            let result = publish()?;
            assert!(
                state.advance(),
                "scheduler wait epoch exhausted during matched wake"
            );
            super::clear_wake_locked(self.binding.slot());
            Some(result)
        });
        if result.is_some() {
            self.cleared.set(true);
        }
        result
    }
}
impl Drop for TypedWake<'_> {
    fn drop(&mut self) {
        let task = task_table::get(self.binding.slot());
        super::protocol::release_pending(&task.wait_epoch, self.serial);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multitask::scheduler::{root_creation, runqueue};
    #[test]
    fn actual_exhausted_wait_epoch_refuses_capture_and_arm_before_payload_or_pending_effects() {
        let id = 81700;
        root_creation::tests::exec_root(
            id,
            true,
            root_creation::tests::bootstrap(crate::user::abi::UserAbi::Linux),
            |slot, _| {
                runqueue::test_running_claim(slot, 0, runqueue::weight::value(slot));
                assert!(try_publish_arm(slot, REASON_PAGER_FAULT, 901));
                let binding = Binding::capture(slot, id).unwrap();
                let owner = owner(slot);
                // Explicit native exhausted-nonce input; physical original loan is real.
                let original = with(slot, |state| {
                    let original = state.serial;
                    state.serial = u64::MAX;
                    original
                });
                assert!(TypedWake::capture(&binding, REASON_PAGER_FAULT, 901).is_none());
                assert!(!try_publish_arm(slot, REASON_PAGER_FAULT, 902));
                assert_eq!(reason(slot), (REASON_PAGER_FAULT, 901));
                assert_eq!(runqueue::owner(slot), owner);
                with(slot, |state| {
                    assert!(state.pending.is_none());
                    // Fixture-only negative input recovery, never a production nonce reset.
                    state.serial = original;
                });
            },
        );
    }
}
