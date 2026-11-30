//! Lock-free fixed table of parked `wait4` parents (the algorithm of `child_wait`).
//!
//! - **Owner:** `child_wait.rs` owns the one static instance and the free
//!   functions the rest of the kernel calls; this file owns the table protocol so
//!   the ring-proof crate can instantiate it per iteration and drive the wake
//!   through a callback instead of the scheduler.
//! - **Boundary:** an entry is a wake hint keyed by parent PID and grants no
//!   authority; the woken task re-runs `wait_for_child`, which alone consumes a
//!   child's status.
//! - **Lifecycle:** register (after arming the block) -> re-check the child table
//!   -> commit the block -> unregister. State producers wake after publishing.
//! - **Concurrency:** a slot is claimed by a CAS on `task`, then `parent` is
//!   stored. Both sides separate their store and their load with a SeqCst fence:
//!   the registrant fences after its `parent` store and before its re-check, the
//!   producer fences after publishing and before it reads `task`/`parent`. So
//!   either the producer's scan sees the registrant's `parent`, or the
//!   registrant's re-check sees the published state. A scan that observes `task`
//!   already set but `parent` still stale (zero or the previous occupant's)
//!   only wakes a task spuriously or skips an entry whose registrant has not
//!   yet fenced, which is covered by the re-check.
//! - **Failure:** a full table makes `register` fail and the caller falls back to
//!   yield polling; a spurious or stale wake costs one extra re-check.
//! - **Forbidden:** consuming child status, blocking, allocating or taking a
//!   lock: producers run under the process-table leaf's caller context.
//! - **Evidence:** the `ps-child-waiters-*` proofs in `formal/ring-proofs.d/ps.tsv`.
use core::sync::atomic::{AtomicU64, Ordering, fence};

struct Slot {
    task: AtomicU64,
    parent: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            task: AtomicU64::new(0),
            parent: AtomicU64::new(0),
        }
    }
}

pub(super) struct ChildWaiters<const N: usize> {
    slots: [Slot; N],
}

impl<const N: usize> ChildWaiters<N> {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { Slot::new() }; N],
        }
    }

    /// Publishes `task_id` as waiting for a child of `parent_pid`. The caller
    /// must have armed its block already and must re-check the child table
    /// afterwards.
    pub(super) fn register(&self, parent_pid: u64, task_id: u64) -> bool {
        if task_id == 0 {
            return false;
        }
        for slot in &self.slots {
            if slot
                .task
                .compare_exchange(0, task_id, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                slot.parent.store(parent_pid, Ordering::Release);
                // ORDERING: pairs with the fence in `wake`; the re-check the
                // caller performs after this returns is the load of that pair.
                fence(Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    /// Withdraws every entry of `task_id`.
    pub(super) fn unregister(&self, task_id: u64) {
        for slot in &self.slots {
            if slot.task.load(Ordering::Relaxed) == task_id {
                let _ =
                    slot.task
                        .compare_exchange(task_id, 0, Ordering::Release, Ordering::Relaxed);
            }
        }
    }

    /// Calls `wake` for every task registered for `parent_pid`.
    pub(super) fn wake(&self, parent_pid: u64, mut wake: impl FnMut(u64)) {
        if parent_pid == 0 {
            return;
        }
        // ORDERING: pairs with the fence in `register`; the producer's state
        // publication precedes this fence in program order.
        fence(Ordering::SeqCst);
        for slot in &self.slots {
            let task = slot.task.load(Ordering::Acquire);
            if task != 0 && slot.parent.load(Ordering::Acquire) == parent_pid {
                wake(task);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn occupied(&self, task_id: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.task.load(Ordering::Relaxed) == task_id)
    }
}
