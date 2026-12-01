//! Teardown epoch and single parked waiter for device-buffer custody.
//!
//! `device_buffer` bumps the epoch after every capability or mapping reference
//! to an app buffer is released, then wakes the one armed waiter. A consumer
//! arms its waiter, rechecks the epoch, and only then parks. This file depends
//! only on `core`, so the ring-proof lane runs this exact protocol under loom
//! and shuttle (`formal/ring-proofs.d/lf_b.tsv`).
//!
//! - **Arm:** the waiter slot is claimed by CAS (0 -> task). A live other task
//!   keeps it, a dead one is replaced, and the same task re-arms idempotently.
//! - **Publish:** bump the epoch, then read the waiter. A registered waiter is
//!   swapped out and woken once. The epoch and waiter accesses are all SeqCst,
//!   so a consumer that rechecks an old epoch is seen by the producer's read.
//! - **Revoke notice:** swap the waiter out and wake it without advancing the
//!   epoch. The waiter revalidates its own owner state after arming.

use core::sync::atomic::{AtomicU64, Ordering};

pub struct TeardownGate {
    epoch: AtomicU64,
    waiter: AtomicU64,
}

impl TeardownGate {
    pub const fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            waiter: AtomicU64::new(0),
        }
    }

    /// Raw epoch. Callers mask it before handing it to userspace.
    pub fn epoch(&self) -> u64 {
        // ORDERING: SeqCst pairs with the SeqCst waiter registration in `arm_waiter`
        // (store-buffering: the consumer registers then rechecks this epoch; the
        // producer bumps it then reads the registration).
        self.epoch.load(Ordering::SeqCst)
    }

    /// Registers `task` to be woken by the next publish. The caller must recheck
    /// `epoch` after this returns true and before parking. Fails when another
    /// live task is already registered.
    pub fn arm_waiter(&self, task: u64, alive: impl Fn(u64) -> bool) -> bool {
        if task == 0 {
            return false;
        }
        let current = self.waiter.load(Ordering::SeqCst);
        if current == task || (current != 0 && alive(current)) {
            return current == task;
        }
        // ORDERING: SeqCst CAS publishes the registration before the caller's epoch
        // recheck; a failed CAS means another arm won the slot.
        self.waiter
            .compare_exchange(current, task, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    pub fn disarm_waiter(&self, task: u64) {
        // ORDERING: SeqCst, same total order as the registration it removes.
        let _ = self
            .waiter
            .compare_exchange(task, 0, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// Advances the epoch and wakes the registered waiter, if any. Called only
    /// after the released reference is gone.
    pub fn publish(&self, wake: impl FnOnce(u64)) {
        // ORDERING: SeqCst epoch bump then SeqCst waiter read; see `epoch`. The wake
        // runs outside every lock of the caller.
        self.epoch.fetch_add(1, Ordering::SeqCst);
        if self.waiter.load(Ordering::SeqCst) != 0 {
            let task = self.waiter.swap(0, Ordering::SeqCst);
            if task != 0 {
                wake(task);
            }
        }
    }

    /// Wakes the registered waiter without advancing the epoch: service retirement
    /// is not a buffer release.
    pub fn notify_owner_revoked(&self, wake: impl FnOnce(u64)) {
        // ORDERING: SeqCst swap takes the registration out atomically with respect to
        // `arm_waiter`; the waiter revalidates its owner state after it arms.
        let task = self.waiter.swap(0, Ordering::SeqCst);
        if task != 0 {
            wake(task);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TeardownGate;
    use core::sync::atomic::Ordering;

    #[test]
    fn publish_wakes_an_armed_waiter_once_and_skips_an_unarmed_one() {
        let gate = TeardownGate::new();
        gate.epoch.store(5, Ordering::SeqCst);
        gate.publish(|_| panic!("nobody armed"));
        assert_eq!(gate.epoch(), 6);
        assert!(gate.arm_waiter(9, |_| true));
        assert!(
            gate.arm_waiter(9, |_| true),
            "re-arming the same task is idempotent"
        );
        assert!(
            !gate.arm_waiter(10, |_| true),
            "a live waiter is not displaced"
        );
        assert!(
            gate.arm_waiter(10, |t| t != 9),
            "a dead waiter is reclaimed"
        );
        let mut wakes = 0;
        let mut last = 0;
        gate.publish(|t| {
            wakes += 1;
            last = t;
        });
        gate.publish(|t| {
            wakes += 1;
            last = t;
        });
        assert_eq!(wakes, 1);
        assert_eq!(last, 10);
        assert_eq!(gate.epoch(), 8);
        assert!(!gate.arm_waiter(0, |_| true));
    }

    #[test]
    fn revoke_notice_wakes_without_advancing_the_epoch() {
        let gate = TeardownGate::new();
        assert!(gate.arm_waiter(3, |_| true));
        let mut woke = 0;
        gate.notify_owner_revoked(|t| {
            assert_eq!(t, 3);
            woke += 1;
        });
        assert_eq!(woke, 1);
        assert_eq!(gate.epoch(), 0);
        gate.notify_owner_revoked(|_| panic!("already woken"));
        assert!(
            gate.arm_waiter(4, |_| true),
            "the slot is free after the notice"
        );
    }
}
