//! Shared state of one frame-shortage episode of the anonymous pager.
//!
//! - **Owner:** `compat::pager` owns the fault flow; this module owns only the
//!   two words that remember when the current episode began and when it was
//!   last extended. The decision itself is `geometry::shortage_window`.
//! - **Boundary:** Clock readings from the faulting CPU; nothing a user controls.
//! - **Lifecycle:** An empty frame supply opens or extends an episode, the next
//!   fault that finds a frame closes it, and a gap longer than the episode gap
//!   starts a new one.
//! - **Concurrency:** Any number of CPUs fault concurrently with IRQs off. The
//!   episode start is the only word that must not be overwritten with a stale
//!   value, so it moves by compare-exchange from the value the decision read;
//!   the last-seen clock is a monotone-enough hint.
//! - **Failure:** A decision that lost a race is recomputed from the new start,
//!   so a recovery that ran in between is never undone and the next shortage
//!   gets its full grace window instead of an already-expired one.
//! - **Forbidden:** Plain stores of the episode start from a stale read, and any
//!   lock: this runs in exception context.
//! - **Evidence:** `b-pager-shortage-*` Loom/Shuttle proofs, the Kani proof of
//!   `shortage_window`, and the pager unit tests.

use core::sync::atomic::{AtomicU64, Ordering};

use super::geometry::shortage_window;

pub(super) struct ShortageEpisode {
    /// Start of the open episode in monotonic nanoseconds; zero when closed.
    since: AtomicU64,
    /// Clock of the most recent empty supply.
    last: AtomicU64,
}

impl ShortageEpisode {
    pub(super) const fn new() -> Self {
        Self {
            since: AtomicU64::new(0),
            last: AtomicU64::new(0),
        }
    }

    /// One fault found no frame at `now`: returns the episode start and whether
    /// the fault is still inside its grace window.
    pub(super) fn record_empty_supply(&self, now: u64) -> (u64, bool) {
        let mut observed = self.since.load(Ordering::Relaxed);
        loop {
            let (since, within_grace) =
                shortage_window(observed, self.last.load(Ordering::Relaxed), now);
            // Publish the start only if no other fault opened, extended or closed
            // the episode since `observed` was read. A plain store here could put
            // back a start that a concurrent recovery had just cleared.
            match self.since.compare_exchange(
                observed,
                since,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.last.store(now, Ordering::Relaxed);
                    return (since, within_grace);
                }
                Err(current) => observed = current,
            }
        }
    }

    /// A fault found a frame: the episode, if any, is over.
    pub(super) fn recovered(&self) {
        // The read keeps the common no-shortage path free of stores to a line
        // every CPU shares.
        //
        // A read-modify-write, not a plain store: it joins the compare-exchange
        // chain of `record_empty_supply` in one total order, so a fault that
        // decided from the old start either completes before the clear or fails
        // its compare-exchange; it can never be ordered after the clear without
        // having observed it.
        if self.since.load(Ordering::Relaxed) != 0 {
            self.since.swap(0, Ordering::Relaxed);
        }
    }
}
