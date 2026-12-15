//! Fresh-slot reservation and the live-slot census of the task table.
//!
//! - **Owner:** `task_table` owns the monotonic fresh-slot index and the count
//!   of slots whose `active_mask` bit is set.
//! - **Boundary:** pure `core` atomics; the caller supplies the mask word and
//!   the idempotent slot materializer.
//! - **Concurrency:** the mask transition (`fetch_or`/`fetch_and`) is the single
//!   source of truth; each CPU adjusts the census by the transition it
//!   observed. Adjustments from different CPUs commute but are not atomic with
//!   the mask transition, so the census is a signed sum that may be briefly
//!   negative (a clear can land before the set it follows has added its +1).
//!   An unsigned counter wrapped to `usize::MAX` there, which scheduler loop
//!   budgets (`active_task_count().max(64)`) then took as a bound.
//! - **Failure:** a failed materialization never consumes a fresh index.
//! - **Evidence:** `ps-slot-census-*` Loom/Shuttle proofs.

use core::sync::atomic::{AtomicIsize, AtomicU32, AtomicU64, Ordering};

/// Count of slots whose active bit is set, tolerant of reordered adjustments.
pub(super) struct ActiveCensus {
    live: AtomicIsize,
}

impl ActiveCensus {
    pub(super) const fn new() -> Self {
        Self { live: AtomicIsize::new(0) }
    }

    /// Sets or clears `bit` in `mask`; returns whether this call changed it.
    pub(super) fn set(&self, mask: &AtomicU64, bit: u64, active: bool) -> bool {
        if active {
            // ORDERING: AcqRel serializes the bit transition with scanners.
            let prev = mask.fetch_or(bit, Ordering::AcqRel);
            if prev & bit == 0 {
                self.live.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        } else {
            // ORDERING: AcqRel releases slot teardown state before the bit
            // disappears from scanners.
            let prev = mask.fetch_and(!bit, Ordering::AcqRel);
            if prev & bit != 0 {
                self.live.fetch_sub(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Never negative: a clear that overtook its set's `+1` reads as zero.
    pub(super) fn count(&self) -> usize {
        // ORDERING: Acquire observes the adjustments synchronized before it.
        usize::try_from(self.live.load(Ordering::Acquire)).unwrap_or(0)
    }
}

/// Reserves the next never-used slot index below `limit`.
///
/// The candidate is materialized (`ensure`, idempotent) before its index is
/// reserved: the index is monotonic and never returned, so reserving first
/// would burn one slot per failed allocation. A racing claimant that wins the
/// index finds the slot already built.
pub(super) fn reserve_fresh_slot(
    next: &AtomicU32,
    limit: usize,
    mut ensure: impl FnMut(usize) -> bool,
) -> Option<usize> {
    loop {
        // ORDERING: Acquire pairs with the AcqRel index reservation below.
        let cur = next.load(Ordering::Acquire);
        let candidate = usize::try_from(cur).ok().filter(|&n| n < limit)?;
        if !ensure(candidate) {
            return None;
        }        // ORDERING: AcqRel uniquely reserves the next monotonic dynamic slot index.
        if next
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(candidate);
        }
    }
}
