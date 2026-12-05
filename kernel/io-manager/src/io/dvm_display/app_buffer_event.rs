//! IRQ-safe wake hints for the app-buffer mailbox. The mailbox remains the
//! authority; an interrupt may concern any display operation.
//! The broker arms before rechecking and the scheduler must preserve a wake
//! between its block-arm and block-commit. Loom and Shuttle exercise the slot
//! transitions in `app_buffer_waiters_tests`, with an abstract completion edge;
//! they do not establish device MMIO ordering or scheduler wake correctness.
use core::sync::atomic::{AtomicU64, Ordering};

#[path = "app_buffer_waiters.rs"]
mod app_buffer_waiters;
use app_buffer_waiters::Waiters;

static WAITERS: Waiters<64> = Waiters([const { AtomicU64::new(0) }; 64]);

pub(crate) fn arm(task: u64) -> bool { WAITERS.arm(task, crate::multitask::is_user_task_alive) }
pub(crate) fn disarm(task: u64) { WAITERS.disarm(task); }
pub(super) fn publish() { WAITERS.wake(|task| { let _ = crate::multitask::wake_task(task); }); }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_before_or_after_registration_is_observable() {
        let waiters = Waiters::<64>([const { AtomicU64::new(0) }; 64]);
        let completed = AtomicU64::new(0);
        // Completion before registration is found by the caller's recheck.
        completed.store(7, Ordering::Release);
        waiters.wake(|_| panic!("no waiter yet"));
        assert!(waiters.arm(1, |_| true));
        assert_eq!(completed.load(Ordering::Acquire), 7);
        waiters.disarm(1);
        // Completion after registration removes and wakes the armed waiter.
        assert!(waiters.arm(2, |_| true));
        completed.store(8, Ordering::Release);
        let mut woken = 0;
        waiters.wake(|id| woken = id);
        assert_eq!(woken, 2);
        assert_eq!(completed.load(Ordering::Acquire), 8);
    }
    #[test]
    fn wake_is_one_shot_and_dead_waiters_are_reclaimed() {
        let waiters = Waiters::<64>([const { AtomicU64::new(0) }; 64]);
        assert!(waiters.arm(1, |_| true));
        assert!(waiters.arm(2, |id| id != 1));
        let mut seen = alloc::vec::Vec::new();
        waiters.wake(|id| seen.push(id));
        waiters.wake(|id| seen.push(id));
        assert_eq!(seen, [2]);
        assert!(waiters.arm(3, |_| true));
        waiters.disarm(3);
        waiters.wake(|id| seen.push(id));
        assert_eq!(seen, [2]);
    }
}
