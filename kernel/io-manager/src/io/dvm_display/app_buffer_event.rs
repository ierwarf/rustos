//! IRQ-safe wake hints for the app-buffer mailbox. The mailbox remains the
//! authority; an interrupt may concern any display operation.
use core::sync::atomic::{AtomicU64, Ordering};

// The broker has one mailbox transaction; bound concurrent observers rather
// than allocate in interrupt context.
struct Waiters([AtomicU64; 64]);
impl Waiters {
    const fn new() -> Self { Self([const { AtomicU64::new(0) }; 64]) }
    fn arm(&self, task: u64, alive: impl Fn(u64) -> bool) -> bool {
        if task == 0 { return false; }
        for slot in &self.0 {
            let current = slot.load(Ordering::Acquire);
            if current != 0 && !alive(current) {
                let _ = slot.compare_exchange(current, 0, Ordering::AcqRel, Ordering::Acquire);
            }
            if slot.compare_exchange(0, task, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return true;
            }
        }
        false
    }
    fn disarm(&self, task: u64) {
        for slot in &self.0 {
            let _ = slot.compare_exchange(task, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
    fn wake(&self, mut wake: impl FnMut(u64)) {
        for slot in &self.0 {
            let task = slot.swap(0, Ordering::AcqRel);
            if task != 0 { wake(task); }
        }
    }
}
static WAITERS: Waiters = Waiters::new();

pub(crate) fn arm(task: u64) -> bool { WAITERS.arm(task, crate::multitask::is_user_task_alive) }
pub(crate) fn disarm(task: u64) { WAITERS.disarm(task); }
pub(super) fn publish() { WAITERS.wake(|task| { let _ = crate::multitask::wake_task(task); }); }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_before_or_after_registration_is_observable() {
        let waiters = Waiters::new();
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
        let waiters = Waiters::new();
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
