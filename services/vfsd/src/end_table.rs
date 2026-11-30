//! The slot protocol behind `operation_end`: claim, lookup, clear.
//!
//! - **Owner:** `operation_end` owns the static table and the `Guard`; this file
//!   owns only the per-slot protocol, over any `&[Slot]`, so the ring-proof lane
//!   (`lane_r3`) runs it unmodified under Kani, loom and shuttle.
//! - **Concurrency:** a slot belongs to the thread whose `tid` it holds, from
//!   the claiming compare-exchange until `clear`; only that thread writes its
//!   `end_ns`, and `lookup` answers a thread only for its own `tid`.
//! - **Failure:** a full table yields `None`, never a shared slot.
//! - **Forbidden:** a `lookup` that returns another thread's end, a slot that
//!   keeps an old end after `clear`.

use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct Slot {
    tid: AtomicU64,
    end_ns: AtomicU64,
}

impl Slot {
    pub(crate) const fn new() -> Self {
        Self { tid: AtomicU64::new(0), end_ns: AtomicU64::new(0) }
    }
}

/// Claims a slot of `table` for `tid`; the table is a parameter so the
/// ring-proof lane (`lane_r3`) can run the protocol over its own slots.
pub(crate) fn claim(table: &[Slot], tid: u64, end_ns: u64) -> Option<usize> {
    if tid == 0 || end_ns == 0 {
        return None;
    }
    for (index, slot) in table.iter().enumerate() {
        // ORDERING: AcqRel makes the claim exclusive; the end below is published
        // by the Release store and is read only by this same thread.
        if slot
            .tid
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.end_ns.store(end_ns, Ordering::Release);
            return Some(index);
        }
    }
    None
}

pub(crate) fn lookup(table: &[Slot], tid: u64) -> u64 {
    if tid == 0 {
        return 0;
    }
    for slot in table {
        if slot.tid.load(Ordering::Acquire) == tid {
            return slot.end_ns.load(Ordering::Acquire);
        }
    }
    0
}

/// Frees the slot `claim` returned: the end first, so a later claimant of the
/// slot can never be read with this operation's end.
pub(crate) fn clear(table: &[Slot], index: usize) {
    let slot = &table[index];
    slot.end_ns.store(0, Ordering::Release);
    slot.tid.store(0, Ordering::Release);
}
