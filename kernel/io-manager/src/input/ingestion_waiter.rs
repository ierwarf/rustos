//! The one wake slot of inputd's DVM ingestion worker.
//!
//! - **Owner:** `wait_queue` owns the one instance; inputd's capability-gated
//!   worker is the only task that may hold it. `dvm_network` reuses the same slot
//!   type for its single receive waiter (`holder` is the interrupt-side peek).
//! - **Lifecycle:** `arm` claims the slot (reclaiming a dead predecessor),
//!   `disarm` releases it by its holder, `take` empties it for the wake sweep.
//! - **Concurrency:** every change is one compare-exchange or swap on the single
//!   word, so a claim, a release and a wake sweep are totally ordered and a wake
//!   is delivered to the holder at most once.
//! - **Failure:** a live holder refuses a different claimant; a dead holder is
//!   replaced only by compare-exchange against the exact value read.
//! - **Forbidden:** claiming without the compare-exchange; waking without `take`.
//! - **Evidence:** `formal/ring-proofs.d/ipc.tsv` (`ipc-ingestion-*`).

use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct IngestionWaiter {
    task: AtomicU64,
}

impl IngestionWaiter {
    pub(crate) const fn new() -> Self {
        Self { task: AtomicU64::new(0) }
    }

    /// Reserve the slot for `task_id`. A dead predecessor is reclaimed; a live
    /// different task is a split-brain service violation and is refused.
    pub(crate) fn arm(&self, task_id: u64, is_alive: impl Fn(u64) -> bool) -> bool {
        if task_id == 0 {
            return false;
        }
        loop {
            // ORDERING: Acquire pairs with the AcqRel claim/release below.
            let current = self.task.load(Ordering::Acquire);
            if current == task_id {
                return true;
            }
            if current != 0 && is_alive(current) {
                return false;
            }
            if self
                .task
                // ORDERING: AcqRel claims against the exact value just read.
                .compare_exchange(current, task_id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub(crate) fn disarm(&self, task_id: u64) -> bool {
        if task_id != 0 {
            return self
                .task
                // ORDERING: AcqRel releases only the caller's own claim.
                .compare_exchange(task_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
        }
        false
    }

    /// The current holder (0 when none), without changing the slot: the
    /// interrupt-context wake of a single waiter.
    pub(crate) fn holder(&self) -> u64 {
        // ORDERING: Acquire pairs with the AcqRel claim; the holder id is the
        // only datum, so a stale answer is a spurious or missed-by-design wake.
        self.task.load(Ordering::Acquire)
    }

    /// Empties the slot and returns its holder (0 when none) for the wake sweep.
    pub(crate) fn take(&self) -> u64 {
        // ORDERING: AcqRel swap hands the holder to exactly one sweep.
        self.task.swap(0, Ordering::AcqRel)
    }
}
