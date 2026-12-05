use super::{AtomicU64, Ordering};

// The broker has one mailbox transaction; bound concurrent observers rather
// than allocate in interrupt context.
pub(super) struct Waiters<const N: usize>(pub(super) [AtomicU64; N]);
impl<const N: usize> Waiters<N> {
    pub(super) fn arm(&self, task: u64, alive: impl Fn(u64) -> bool) -> bool {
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
    pub(super) fn disarm(&self, task: u64) {
        for slot in &self.0 {
            let _ = slot.compare_exchange(task, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
    pub(super) fn wake(&self, mut wake: impl FnMut(u64)) {
        for slot in &self.0 {
            let task = slot.swap(0, Ordering::AcqRel);
            if task != 0 { wake(task); }
        }
    }
}
