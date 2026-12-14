//! One target CPU's mailbox. The caller holds the same mailbox leaf across
//! record mutation, count/mask publication and 0↔1 edge changes. The IPI
//! itself runs after unlocking.
//!
//! - **Owner:** the target CPU's `RunQueue`; `runqueue.rs` owns the lock and the
//!   `pending` edge word this module mutates.
//! - **Boundary:** private to the scheduler runqueue; producers reach it only
//!   after winning the owner-word CAS for the exact task generation.
//! - **Lifecycle:** a record is published, coalesced by slot (newer generation
//!   wins), drained in batches and adopted by the target under its rq lock.
//! - **Concurrency:** every writer of `pending` holds the mailbox leaf, so a
//!   plain Relaxed load plus Release store is the 0<->1 edge; the IPI is sent
//!   by the caller after unlocking.
//! - **Failure:** slab-pool exhaustion panics rather than dropping the only
//!   runnable record; a partial drain keeps `pending` set.
//! - **Forbidden:** overwriting a live successor generation with a late
//!   duplicate; clearing `pending` while records remain; sending the IPI under
//!   the leaf.
//! - **Evidence:** `scheduler-owner-word/SchedulerOwnerWord` and
//!   `multitask::scheduler::runqueue::tests::delayed_mailbox_duty_*`.
use core::sync::atomic::{AtomicU64, Ordering};

use crate::multitask::irq_pool::{SlabPool, SlabQueue};

#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RunTransfer {
    pub(super) slot: usize,
    pub(super) generation: u64,
    pub(super) weight: u32,
}

pub(super) struct RemoteWakeMailbox {
    records: SlabQueue<RunTransfer>,
}

impl RemoteWakeMailbox {
    pub(super) const fn new() -> Self {
        Self { records: SlabQueue::new() }
    }

    pub(super) fn clear(&mut self, pool: &SlabPool<RunTransfer>) {
        self.records.clear(pool);
    }

    /// A duty captured before retirement can reach this leaf after the slot
    /// has already been republished. Do not overwrite its successor record.
    pub(super) fn publish(
        &mut self,
        pool: &SlabPool<RunTransfer>,
        pending: &AtomicU64,
        record: RunTransfer,
        publish_count_and_mask: impl FnOnce(usize),
    ) -> bool {
        if !self.records.update_first(
            pool,
            |queued| queued.slot == record.slot,
            |existing| {
                if record.generation > existing.generation {
                    *existing = record;
                }
            },
        ) {
            assert!(self.records.push_back(pool, record), "scheduler remote wake mailbox slab pool exhausted");
        }
        publish_count_and_mask(self.records.len());
        // All writers of pending serialize here or in drain_batch. No locked
        // RMW is needed: the edge's only outgoing obligation is one IPI.
        // ORDERING: Relaxed is exact because the mailbox leaf serializes writers.
        if pending.load(Ordering::Relaxed) == 0 {
            // ORDERING: Release publishes the records written above to the drainer.
            pending.store(1, Ordering::Release);
            true
        } else {
            false
        }
    }

    pub(super) fn drain_batch(
        &mut self,
        pool: &SlabPool<RunTransfer>,
        pending: &AtomicU64,
        batch: &mut [RunTransfer],
        publish_count_and_mask: impl FnOnce(usize),
    ) -> (usize, bool) {
        let mut taken = 0;
        for slot in batch {
            let Some(record) = self.records.pop_front(pool) else { break };
            *slot = record;
            taken += 1;
        }
        let left = self.records.len();
        publish_count_and_mask(left);
        if left == 0 {
            // ORDERING: Release orders the pops before the edge clears, so a
            // producer that sees 0 also sees the emptied queue.
            pending.store(0, Ordering::Release);
        }
        (taken, left == 0)
    }

    pub(super) fn holds_generation(&self, pool: &SlabPool<RunTransfer>, slot: usize, generation: u64) -> bool {
        self.records.any(pool, |record| record.slot == slot && record.generation == generation)
    }
}
