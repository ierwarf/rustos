//! Append-only directory for cold COW record blocks. Readers never wait for
//! growth and a published block is never moved or freed.

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingGrowth {
    Added,
    Busy,
    Unavailable,
}

pub(super) struct GrowthDirectory<T, const N: usize> {
    growing: AtomicBool,
    chunks: [AtomicPtr<T>; N],
}

impl<T, const N: usize> GrowthDirectory<T, N> {
    pub const fn new() -> Self {
        Self { growing: AtomicBool::new(false), chunks: [const { AtomicPtr::new(ptr::null_mut()) }; N] }
    }

    pub fn get(&self, slot: usize) -> Option<*mut T> {
        // ORDERING: an observed pointer pins the initialized permanent block.
        let ptr = self.chunks.get(slot)?.load(Ordering::Acquire);
        (!ptr.is_null()).then_some(ptr)
    }

    /// Only the active grower may publish its next, previously empty slot.
    pub fn publish(&self, slot: usize, ptr: *mut T) {
        assert!(!ptr.is_null() && self.chunks[slot].load(Ordering::Relaxed).is_null());
        // ORDERING: publish initialized records before readers can discover them.
        self.chunks[slot].store(ptr, Ordering::Release);
    }

    pub fn try_grow(&self, grow: impl FnOnce(usize) -> bool) -> MappingGrowth {
        // ORDERING: the next grower sees the previous grower's directory writes.
        if self.growing.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return MappingGrowth::Busy;
        }
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                // ORDERING: publish directory growth and clear `growing` before
                // yielding writer ownership and notifying waiters whose post-arm
                // `SeqCst` fence observes either the new records/`growing == false`
                // or this wake.
                self.0.store(false, Ordering::Release);
                if nucleus_core::util::lockdep::held_spin_lock_depth() == 0
                    && nucleus_core::util::lockdep::irq_context_depth() == 0
                {
                    kernel_hal::api::notify_resource_returned(kernel_hal::api::RES_COW_MAPPINGS);
                }
            }
        }
        let _release = Release(&self.growing);
        match (0..N).find(|&slot| self.get(slot).is_none()) {
            Some(slot) if grow(slot) => MappingGrowth::Added,
            _ => MappingGrowth::Unavailable,
        }
    }
}

/// Insert an inaccessible, initialized chain ahead of the concurrent free
/// list. A failed CAS only changes the private tail's link, never a live node.
pub(super) fn prepend_chain(
    head: &AtomicU64,
    tail_next: &AtomicU64,
    first: u32,
    head_id: impl Fn(u64) -> u32,
    advance_head: impl Fn(u64, u32) -> u64,
) {
    let mut observed = head.load(Ordering::Acquire);
    loop {
        tail_next.store(u64::from(head_id(observed)), Ordering::Relaxed);
        // ORDERING: the pop's acquire observes every link, not just the ID.
        match head.compare_exchange_weak(observed, advance_head(observed, first), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(new) => observed = new,
        }
    }
}
