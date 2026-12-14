// IRQ notification for concurrent fence waits. A doorbell is a hint;
// waiters still validate the exact completion under the transport lock.
use core::sync::atomic::{AtomicU64, Ordering, fence};

pub(super) fn publish_irq(epoch: &AtomicU64) {
    epoch.fetch_add(1, Ordering::Release);
    // Either the IRQ sees a published waiter or its post-arm check sees
    // this epoch. Same handshake for request and fence waiters.
    fence(Ordering::SeqCst);
}

pub(super) fn irq_after_arm(epoch: &AtomicU64, seen: u64) -> bool {
    fence(Ordering::SeqCst);
    epoch.load(Ordering::Acquire) != seen
}

/// Wait on either the exact predicate or an IRQ hint. Both levels must
/// recognize the hint: the inner check cancels a racing scheduler arm, while
/// the outer check exits the slice so its caller can drain/re-arm at a fresh
/// epoch. Otherwise an unrelated completion keeps canceling every arm until
/// the timer expires, turning the 20 ms fallback into a spin loop.
pub(super) fn with_irq_recheck(
    epoch: &AtomicU64,
    ready: impl Fn() -> bool,
    wait: impl FnOnce(&dyn Fn() -> bool, &dyn Fn() -> bool),
) {
    let seen = epoch.load(Ordering::Acquire);
    wait(
        &|| epoch.load(Ordering::Acquire) != seen || ready(),
        &|| irq_after_arm(epoch, seen),
    );
}

pub(super) struct FenceWaiters<const N: usize> {
    active: AtomicU64,
    tasks: [AtomicU64; N],
}

impl<const N: usize> FenceWaiters<N> {
    pub(super) const fn new() -> Self {
        assert!(N <= u64::BITS as usize);
        Self { active: AtomicU64::new(0), tasks: [const { AtomicU64::new(0) }; N] }
    }

    pub(super) fn arm(&self, task: u64) -> Option<FenceWait<'_, N>> {
        if task == 0 {
            return None;
        }
        for (slot, entry) in self.tasks.iter().enumerate() {
            if entry.compare_exchange(0, task, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                self.active.fetch_or(1 << slot, Ordering::Release);
                return Some(FenceWait { waiters: self, slot });
            }
        }
        None
    }

    pub(super) fn wake(&self, mut notify: impl FnMut(u64)) {
        let mut active = self.active.load(Ordering::Acquire);
        while active != 0 {
            let slot = active.trailing_zeros() as usize;
            active &= active - 1;
            // Racing disarm/rearm can give us zero or a newer task. Waking
            // that task early is harmless; the IRQ never clears a registration.
            let task = self.tasks[slot].load(Ordering::Acquire);
            if task != 0 {
                notify(task);
            }
        }
    }
}

pub(super) struct FenceWait<'a, const N: usize> {
    waiters: &'a FenceWaiters<N>,
    slot: usize,
}

impl<const N: usize> Drop for FenceWait<'_, N> {
    fn drop(&mut self) {
        self.waiters.active.fetch_and(!(1 << self.slot), Ordering::Relaxed);
        self.waiters.tasks[self.slot].store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_irq_disarms_and_ends_wait_slice() {
        let epoch = AtomicU64::new(0);
        with_irq_recheck(&epoch, || false, |abort, post_arm_abort| {
            assert!(!abort());
            publish_irq(&epoch);
            assert!(post_arm_abort());
            assert!(abort());
        });
        with_irq_recheck(&epoch, || false, |abort, post_arm_abort| {
            assert!(!abort());
            assert!(!post_arm_abort());
        });
    }
}
