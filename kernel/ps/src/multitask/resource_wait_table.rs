//! Lock-free fixed table of tasks waiting on kernel resource availability.
//!
//! - **Owner:** `resource_wait.rs` owns the static instance and scheduler
//!   block/wake integration; this file owns the `core`-only waiter and epoch
//!   protocol so unit tests and ring proofs can drive wakes through a callback.
//! - **Boundary:** An entry is a wake hint keyed by a resource bitmask and
//!   grants no authority; the woken task always re-evaluates its predicate.
//! - **Lifecycle:** snapshot epochs -> arm block -> register (with SeqCst
//!   fence) -> recheck epochs/predicate -> commit block -> unregister.
//! - **Concurrency:** Per-kind monotonic `AtomicU64` epochs plus a global
//!   `AtomicUsize` `waiting_count` give O(1) zero-scan notification when nobody
//!   is parked. Both sides separate their store and load with a `SeqCst` fence:
//!   the registrant stores `slot.task`, `slot.mask`, increments `waiting_count`,
//!   fences `SeqCst`, and then loads epochs/predicate; the producer publishes
//!   state, advances epochs, fences `SeqCst`, and then loads `waiting_count` and
//!   scans slots. Thus either the producer sees the registrant or the registrant
//!   observes the bumped epoch (or ready state).
//! - **Failure:** A full table makes `register` return `false` and the caller
//!   falls back to a bounded sleep retry; spurious wakes cost one re-check.
//! - **Forbidden:** Blocking, allocating, taking locks, or owning resource
//!   state inside this table.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use nucleus_core::util::cache_padded::CachePadded;

struct Slot {
    task: AtomicU64,
    mask: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            task: AtomicU64::new(0),
            mask: AtomicU64::new(0),
        }
    }
}

pub(super) struct ResourceWaiters<const N: usize, const K: usize> {
    epochs: [CachePadded<AtomicU64>; K],
    waiting_count: CachePadded<AtomicUsize>,
    slots: [Slot; N],
}

impl<const N: usize, const K: usize> ResourceWaiters<N, K> {
    pub(super) const fn new() -> Self {
        Self {
            epochs: [const { CachePadded::new(AtomicU64::new(0)) }; K],
            waiting_count: CachePadded::new(AtomicUsize::new(0)),
            slots: [const { Slot::new() }; N],
        }
    }

    /// Snapshots every per-kind epoch before checking a predicate and arming.
    pub(super) fn snapshot_epochs(&self) -> [u64; K] {
        let mut snap = [0u64; K];
        for (idx, dst) in snap.iter_mut().enumerate() {
            // ORDERING: Acquire pairs with producer Release epoch increments.
            *dst = self.epochs[idx].load(Ordering::Acquire);
        }
        snap
    }

    /// Returns `true` if any epoch selected by `mask` advanced since `snapshot`.
    pub(super) fn epochs_changed(&self, mask: u64, snapshot: &[u64; K]) -> bool {
        let mut bits = mask;
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if bit >= K {
                continue;
            }
            // ORDERING: Acquire pairs with producer Release increments after
            // the registrant's SeqCst fence.
            if self.epochs[bit].load(Ordering::Acquire) != snapshot[bit] {
                return true;
            }
        }
        false
    }

    /// Advances every epoch selected by `mask` without scanning or waking.
    /// Safe in any context (including under raw spin locks and in IRQs).
    pub(super) fn advance_epochs(&self, mask: u64) {
        let mut bits = mask;
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if bit >= K {
                continue;
            }
            // ORDERING: Release publishes prior resource state changes before
            // the epoch advance becomes visible to waiters.
            self.epochs[bit].fetch_add(1, Ordering::Release);
        }
    }

    /// Registers `task_id` for wakeups matching any bit in `mask`.
    /// The caller must already have armed its scheduler block and must re-check
    /// epochs/predicate after this returns `true`.
    pub(super) fn register(&self, mask: u64, task_id: u64) -> bool {
        if task_id == 0 || mask == 0 {
            return false;
        }
        for slot in &self.slots {
            // ORDERING: Acquire claims an empty slot before writing `mask`.
            if slot
                .task
                .compare_exchange(0, task_id, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                // ORDERING: Release publishes `mask` before `waiting_count`
                // and the SeqCst fence advertise this waiter to producers.
                slot.mask.store(mask, Ordering::Release);
                // ORDERING: Release pairs with producer's Acquire load of
                // `waiting_count` after the producer's SeqCst fence.
                self.waiting_count.fetch_add(1, Ordering::Release);
                // ORDERING: pairs with the SeqCst fence in `notify`; the
                // caller's post-arm epoch/predicate recheck follows this fence.
                fence(Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    /// Withdraws every waiter entry owned by `task_id`.
    pub(super) fn unregister(&self, task_id: u64) {
        if task_id == 0 {
            return;
        }
        for slot in &self.slots {
            // ORDERING: Relaxed pre-filter; the AcqRel CAS below is authoritative.
            if slot.task.load(Ordering::Relaxed) == task_id
                && slot
                    .task
                    .compare_exchange(task_id, 0, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                // ORDERING: Release matches the increment and keeps the count
                // exact once the slot is released for reuse.
                self.waiting_count.fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Advances epochs for `mask` and invokes `wake` for every matching waiter.
    /// In steady state with no waiters, returns in O(1) without scanning slots.
    pub(super) fn notify(&self, mask: u64, mut wake: impl FnMut(u64)) {
        if mask == 0 {
            return;
        }
        self.advance_epochs(mask);
        // ORDERING: pairs with the SeqCst fence in `register`; prior resource
        // state publication and epoch advances precede this fence.
        fence(Ordering::SeqCst);
        // ORDERING: Acquire pairs with registrant's Release increment; zero
        // proves no waiter had fenced before our epoch advance.
        if self.waiting_count.load(Ordering::Acquire) == 0 {
            return;
        }
        for slot in &self.slots {
            // ORDERING: Acquire pairs with slot claim in `register` before
            // reading the slot's bitmask.
            let task = slot.task.load(Ordering::Acquire);
            if task != 0 && (slot.mask.load(Ordering::Acquire) & mask) != 0 {
                wake(task);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn waiting_count(&self) -> usize {
        self.waiting_count.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn occupied(&self, task_id: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.task.load(Ordering::Acquire) == task_id)
    }
}

#[cfg(test)]
mod tests {
    use super::ResourceWaiters;
    use std::vec::Vec;

    const A: u64 = 1 << 0;
    const B: u64 = 1 << 1;

    #[test]
    fn zero_waiters_skips_scan_and_still_advances_epoch() {
        let table: ResourceWaiters<8, 4> = ResourceWaiters::new();
        let snap = table.snapshot_epochs();
        let mut wakes = 0usize;
        table.notify(A, |_| wakes += 1);
        assert_eq!(wakes, 0);
        assert_eq!(table.waiting_count(), 0);
        assert!(table.epochs_changed(A, &snap));
        assert!(!table.epochs_changed(B, &snap));
    }

    #[test]
    fn register_notify_filters_mask_and_unregister_restores_zero_count() {
        let table: ResourceWaiters<8, 4> = ResourceWaiters::new();
        assert!(table.register(A, 11));
        assert!(table.register(B, 22));
        assert!(table.register(A | B, 33));
        assert_eq!(table.waiting_count(), 3);
        assert!(table.occupied(11));

        let mut woken = Vec::new();
        table.notify(A, |tid| woken.push(tid));
        woken.sort_unstable();
        assert_eq!(woken, [11, 33]);

        table.unregister(11);
        table.unregister(22);
        table.unregister(33);
        // Duplicate unregister must not underflow waiting_count.
        table.unregister(11);
        assert_eq!(table.waiting_count(), 0);
        assert!(!table.occupied(11));
    }

    #[test]
    fn full_table_reports_pressure_and_zero_task_or_mask_refuse() {
        let table: ResourceWaiters<2, 4> = ResourceWaiters::new();
        assert!(!table.register(A, 0));
        assert!(!table.register(0, 1));
        assert!(table.register(A, 1));
        assert!(table.register(A, 2));
        assert!(!table.register(A, 3));
        assert_eq!(table.waiting_count(), 2);
        table.unregister(1);
        assert!(table.register(B, 3));
        assert_eq!(table.waiting_count(), 2);
    }

    #[test]
    fn concurrent_register_and_notify_never_lose_a_wake_or_corrupt_count() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;

        for _ in 0..64 {
            let table = Arc::new(ResourceWaiters::<8, 4>::new());
            let ready = Arc::new(AtomicBool::new(false));
            let woke = Arc::new(AtomicBool::new(false));
            let t_prod = Arc::clone(&table);
            let r_prod = Arc::clone(&ready);
            let w_prod = Arc::clone(&woke);
            let producer = thread::spawn(move || {
                r_prod.store(true, Ordering::Release);
                t_prod.notify(A, |tid| {
                    if tid == 77 {
                        w_prod.store(true, Ordering::Release);
                    }
                });
            });
            let snap = table.snapshot_epochs();
            assert!(table.register(A, 77));
            let saw_ready = ready.load(Ordering::Acquire);
            let saw_epoch = table.epochs_changed(A, &snap);
            producer.join().unwrap();
            let saw_wake = woke.load(Ordering::Acquire);
            table.unregister(77);
            assert_eq!(table.waiting_count(), 0);
            assert!(
                saw_ready || saw_epoch || saw_wake,
                "lost wake: producer finished without setting ready, bumping epoch, or waking waiter"
            );
        }
    }
}
