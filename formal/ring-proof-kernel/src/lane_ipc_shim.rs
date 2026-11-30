// Items the lane_ipc sources reach through `super::`. Included once per variant.
//
// `tool` is `core`, `loom` or `shuttle`. The kernel's `TrackedSpinLock` is a
// `spin::Mutex` plus lock-order bookkeeping; the model is the same spin lock
// built from the tool's atomics, so the tool schedules every acquisition and a
// missing Acquire/Release pair on it is a visible bug rather than a hidden one.

pub const MAX_TRACKED_CPUS: usize = 2;

/// Every modelled CPU is CPU 0: all inserters share one placement cursor, the
/// most contended arrangement of the per-CPU hint.
pub fn current_cpu_index() -> usize {
    0
}

#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

pub struct TrackedSpinLock<T, const CLASS: u8> {
    locked: tool::sync::atomic::AtomicBool,
    value: core::cell::UnsafeCell<T>,
}

// SAFETY: `value` is only reached through a guard that holds `locked`.
unsafe impl<T: Send, const CLASS: u8> Sync for TrackedSpinLock<T, CLASS> {}
// SAFETY: moving the lock moves its value.
unsafe impl<T: Send, const CLASS: u8> Send for TrackedSpinLock<T, CLASS> {}

pub struct TrackedSpinGuard<'a, T, const CLASS: u8> {
    lock: &'a TrackedSpinLock<T, CLASS>,
}

impl<T, const CLASS: u8> TrackedSpinLock<T, CLASS> {
    pub fn new(value: T) -> Self {
        Self {
            locked: tool::sync::atomic::AtomicBool::new(false),
            value: core::cell::UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> TrackedSpinGuard<'_, T, CLASS> {
        // A failed compare-exchange is a read; a failed `swap` would be a store
        // per spin and overflow loom's per-atomic history.
        while self
            .locked
            .compare_exchange(
                false,
                true,
                tool::sync::atomic::Ordering::Acquire,
                tool::sync::atomic::Ordering::Relaxed,
            )
            .is_err()
        {
            tool::hint::spin_loop();
        }
        TrackedSpinGuard { lock: self }
    }
}

impl<T, const CLASS: u8> core::ops::Deref for TrackedSpinGuard<'_, T, CLASS> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T, const CLASS: u8> core::ops::DerefMut for TrackedSpinGuard<'_, T, CLASS> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock exclusively.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T, const CLASS: u8> Drop for TrackedSpinGuard<'_, T, CLASS> {
    fn drop(&mut self) {
        self.lock.locked.store(false, tool::sync::atomic::Ordering::Release);
    }
}
