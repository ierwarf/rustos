use alloc::boxed::Box;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct WaitNode {
    task_id: u64,
    next: Option<NonNull<WaitNode>>,
    prev: Option<NonNull<WaitNode>>,
}

impl WaitNode {
    pub(super) fn new(task_id: u64) -> Self {
        Self {
            task_id,
            next: None,
            prev: None,
        }
    }
}

pub(super) struct WaitQueue {
    head: Option<NonNull<WaitNode>>,
    tail: Option<NonNull<WaitNode>>,
    free_head: Option<NonNull<WaitNode>>,
    pub(super) len: usize,
}

// SAFETY: `WaitQueue` is guarded by `RawSpinMutex` and owns every linked `WaitNode`.
unsafe impl Send for WaitQueue {}

impl WaitQueue {
    pub(super) const fn new() -> Self {
        Self {
            head: None,
            tail: None,
            free_head: None,
            len: 0,
        }
    }

    fn contains(&self, task_id: u64) -> bool {
        let mut cursor = self.head;
        while let Some(node) = cursor {
            // SAFETY: `node` is owned by this `WaitQueue` while linked.
            let n = unsafe { node.as_ref() };
            if n.task_id == task_id {
                return true;
            }
            cursor = n.next;
        }
        false
    }

    pub(super) fn push_unique_with_spare(
        &mut self,
        task_id: u64,
        spare: Box<WaitNode>,
    ) -> Option<Box<WaitNode>> {
        if self.contains(task_id) {
            return Some(spare);
        }
        let raw = Box::into_raw(spare);
        // SAFETY: `raw` was produced by `Box::into_raw` and is non-null.
        let mut node_ptr = unsafe { NonNull::new_unchecked(raw) };
        {
            // SAFETY: exclusive ownership of fresh `node_ptr`.
            let node = unsafe { node_ptr.as_mut() };
            node.task_id = task_id;
            node.prev = self.tail;
            node.next = None;
        }
        if let Some(mut tail) = self.tail {
            // SAFETY: `tail` is a live linked node in this `WaitQueue`.
            unsafe { tail.as_mut() }.next = Some(node_ptr);
        } else {
            self.head = Some(node_ptr);
        }
        self.tail = Some(node_ptr);
        self.len += 1;
        None
    }

    fn unlink_node(&mut self, mut node_ptr: NonNull<WaitNode>) -> Box<WaitNode> {
        // SAFETY: `node_ptr` is linked in this `WaitQueue`.
        let node = unsafe { node_ptr.as_ref() };
        let prev = node.prev;
        let next = node.next;
        if let Some(mut p) = prev {
            // SAFETY: `p` is a live linked node in this `WaitQueue`.
            unsafe { p.as_mut() }.next = next;
        } else {
            self.head = next;
        }
        if let Some(mut n) = next {
            // SAFETY: `n` is a live linked node in this `WaitQueue`.
            unsafe { n.as_mut() }.prev = prev;
        } else {
            self.tail = prev;
        }
        self.len -= 1;
        // SAFETY: `node_ptr` is unlinked and was originally created with `Box::into_raw`.
        unsafe {
            node_ptr.as_mut().prev = None;
            node_ptr.as_mut().next = None;
            Box::from_raw(node_ptr.as_ptr())
        }
    }

    pub(super) fn remove(&mut self, task_id: u64) -> Option<Box<WaitNode>> {
        let mut cursor = self.head;
        while let Some(node_ptr) = cursor {
            // SAFETY: `node_ptr` is a live linked node in this `WaitQueue`.
            let node = unsafe { node_ptr.as_ref() };
            if node.task_id == task_id {
                return Some(self.unlink_node(node_ptr));
            }
            cursor = node.next;
        }
        None
    }

    pub(super) fn take_retired_spare(&mut self) -> Option<Box<WaitNode>> {
        let mut head = self.free_head?;
        // SAFETY: `free_head` nodes remain owned `WaitNode` allocations until reclaimed here.
        let next = unsafe { head.as_ref().next };
        self.free_head = next;
        // SAFETY: `head` was originally allocated with `Box::into_raw` and is now detached.
        Some(unsafe {
            head.as_mut().next = None;
            head.as_mut().prev = None;
            Box::from_raw(head.as_ptr())
        })
    }

    pub(super) fn pop_front_to_freelist(&mut self) -> Option<u64> {
        let mut head_ptr = self.head?;
        // SAFETY: `head_ptr` is linked in this `WaitQueue`.
        let task_id = unsafe { head_ptr.as_ref().task_id };
        let next = unsafe { head_ptr.as_ref().next };
        if let Some(mut n) = next {
            // SAFETY: `n` is the successor in this `WaitQueue`.
            unsafe { n.as_mut() }.prev = None;
        } else {
            self.tail = None;
        }
        self.head = next;
        self.len -= 1;
        // Park the popped node on the lock-local freelist so IRQ-context unlocks
        // never call into the kernel heap allocator.
        // SAFETY: `head_ptr` was unlinked above and stays owned by `self.free_head`.
        unsafe {
            head_ptr.as_mut().prev = None;
            head_ptr.as_mut().next = self.free_head;
        }
        self.free_head = Some(head_ptr);
        Some(task_id)
    }

    #[cfg(test)]
    pub(super) fn push_unique(&mut self, task_id: u64) -> bool {
        let spare = self
            .take_retired_spare()
            .unwrap_or_else(|| Box::new(WaitNode::new(task_id)));
        let _unused = self.push_unique_with_spare(task_id, spare);
        true
    }
}

#[cfg(test)]
impl Drop for WaitQueue {
    fn drop(&mut self) {
        while let Some(head) = self.head {
            drop(self.unlink_node(head));
        }
        while let Some(spare) = self.take_retired_spare() {
            drop(spare);
        }
    }
}

pub(super) const UNLOCKED: usize = 0;
pub(super) const LOCKED: usize = 1;

pub(super) fn try_acquire(state: &AtomicUsize) -> bool {
    state
        .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

pub(super) fn unlock(state: &AtomicUsize) {
    state.store(UNLOCKED, Ordering::Release);
}

pub(super) trait PrepareWait {
    type Acquired;
    fn arm(&mut self) -> bool;
    fn publish(&mut self);
    fn try_acquire(&mut self) -> Option<Self::Acquired>;
    fn remove(&mut self);
    fn cancel(&mut self);
}

pub(super) enum Prepared<T> {
    Refused,
    Acquired(T),
    Published,
}

// Caller masks local interrupts throughout this transaction. Wake may race on
// another CPU, and must cancel the scheduler arm or wake the committed task.
pub(super) fn prepare<W: PrepareWait>(waiter: &mut W) -> Prepared<W::Acquired> {
    if !waiter.arm() {
        return Prepared::Refused;
    }
    waiter.publish();
    if let Some(acquired) = waiter.try_acquire() {
        waiter.remove();
        waiter.cancel();
        Prepared::Acquired(acquired)
    } else {
        Prepared::Published
    }
}

pub(super) fn wake_first_live_waiter(
    mut pop: impl FnMut() -> Option<u64>,
    mut wake: impl FnMut(u64) -> bool,
) -> usize {
    let mut stale = 0;
    loop {
        let Some(task_id) = pop() else {
            return stale;
        };
        if wake(task_id) {
            return stale;
        }
        stale += 1;
    }
}
