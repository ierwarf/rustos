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
        if task == 0 || N == 0 {
            return None;
        }
        // Spread concurrent waiters across slots and test before CAS so busy
        // poll loops stop bouncing cache lines on slot 0.
        let start = ((task.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 56) as usize % N;
        for offset in 0..N {
            let slot = (start + offset) % N;
            let entry = &self.tasks[slot];
            if entry.load(Ordering::Relaxed) != 0 {
                continue;
            }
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

/// Bounded adaptive polling budget for fast completions before parking the
/// caller in `sleep_slice`. Strictly a performance hint: every wait still
/// validates exact completion under the transport lock and parks in
/// `sleep_slice` once the window expires.
pub(super) struct AdaptivePoll {
    budget_ns: AtomicU64,
    min_ns: u64,
    max_ns: u64,
}

impl AdaptivePoll {
    pub(super) const fn new(initial_ns: u64, min_ns: u64, max_ns: u64) -> Self {
        Self { budget_ns: AtomicU64::new(initial_ns), min_ns, max_ns }
    }

    pub(super) fn budget_ns(&self) -> u64 {
        self.budget_ns.load(Ordering::Relaxed).clamp(self.min_ns, self.max_ns)
    }

    pub(super) fn record_hit(&self, elapsed_ns: u64) {
        let current = self.budget_ns();
        let target = elapsed_ns.saturating_add(16_000);
        let next = if target >= current {
            target
        } else {
            // Smoothly decay toward faster hits instead of latching at max_ns.
            (current.saturating_mul(3).saturating_add(target)) / 4
        };
        self.budget_ns.store(next.clamp(self.min_ns, self.max_ns), Ordering::Relaxed);
    }

    pub(super) fn record_miss(&self) {
        let next = (self.budget_ns() / 2).clamp(self.min_ns, self.max_ns);
        self.budget_ns.store(next, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_poll_stays_bounded_and_decays_on_miss() {
        let poll = AdaptivePoll::new(64_000, 16_000, 200_000);
        assert_eq!(poll.budget_ns(), 64_000);
        poll.record_hit(100_000);
        assert_eq!(poll.budget_ns(), 116_000);
        poll.record_hit(u64::MAX);
        assert_eq!(poll.budget_ns(), 200_000);
        // Fast hits decay smoothly instead of staying pinned at max_ns.
        poll.record_hit(20_000);
        assert_eq!(poll.budget_ns(), 159_000);
        for _ in 0..8 {
            poll.record_miss();
        }
        assert_eq!(poll.budget_ns(), 16_000);
    }

    #[test]
    fn fence_waiters_hash_spread_fill_wake_and_release() {
        let waiters: FenceWaiters<4> = FenceWaiters::new();
        assert!(waiters.arm(0).is_none());
        let g1 = waiters.arm(1).unwrap();
        let g2 = waiters.arm(2).unwrap();
        let g3 = waiters.arm(3).unwrap();
        let g4 = waiters.arm(4).unwrap();
        assert!(waiters.arm(5).is_none(), "full table rejects extra waiter");
        let mut woken = [false; 5];
        waiters.wake(|tid| woken[tid as usize] = true);
        assert_eq!(woken, [false, true, true, true, true]);
        drop(g2);
        let g5 = waiters.arm(5).unwrap();
        assert!(g5.slot < 4);
        drop((g1, g3, g4, g5));
        let mut count = 0;
        waiters.wake(|_| count += 1);
        assert_eq!(count, 0);
    }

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
