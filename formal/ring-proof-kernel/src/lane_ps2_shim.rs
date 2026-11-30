// Items the lane_ps2 sources reach through `super::`. Included once per variant.

/// `task_table` as `ownership.rs` names it. Only the slot-indexed free
/// functions of `ownership.rs` reach it, and the proofs drive the word-level
/// methods instead, so the table is never consulted.
pub mod task_table {
    pub struct Task {
        pub(crate) owner: super::ps2_ownership::RunOwnerWord,
    }
    pub fn get(_slot: usize) -> &'static Task {
        unreachable!("the slot-indexed task table is outside the proof model")
    }
    pub fn allocated_slots() -> core::ops::Range<usize> {
        0..0
    }
}

/// The wait-epoch leaf: a spin lock like `TrackedSpinLock` under `IrqLeaf`
/// (the IRQ mask is a local effect and has no meaning in the model).
pub struct Leaf<T> {
    locked: tool::sync::atomic::AtomicBool,
    value: core::cell::UnsafeCell<T>,
}

// SAFETY: `value` is only reached through a guard that holds `locked`.
unsafe impl<T: Send> Sync for Leaf<T> {}
// SAFETY: moving the lock moves its value.
unsafe impl<T: Send> Send for Leaf<T> {}

pub struct LeafGuard<'a, T> {
    lock: &'a Leaf<T>,
}

impl<T> Leaf<T> {
    pub fn new(value: T) -> Self {
        Self {
            locked: tool::sync::atomic::AtomicBool::new(false),
            value: core::cell::UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> LeafGuard<'_, T> {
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
        LeafGuard { lock: self }
    }
}

impl<T> core::ops::Deref for LeafGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> core::ops::DerefMut for LeafGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock exclusively.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for LeafGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, tool::sync::atomic::Ordering::Release);
    }
}
