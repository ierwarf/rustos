//! The one shared EOF-guard frame cell, separated from the page-table code so the
//! ring-proof lane compiles the shipped publication protocol
//! (`formal/ring-proofs.d/mm_stack.tsv`, `eof-guard-publication`).
//!
//! - **Owner:** `kernel-mm` (`eof_guard.rs` is the only user).
//! - **Concurrency:** the first mapping that needs the frame allocates and zeroes
//!   one, then publishes it with a single CAS from zero. A loser hands its frame
//!   back; every caller returns the winner. The frame is never freed or replaced.
//! - **Forbidden:** publishing a frame that has not been zeroed, or freeing a
//!   published frame.
use core::sync::atomic::{AtomicU64, Ordering};

/// Physical address of the one guard frame, or zero before first use.
pub(super) struct GuardFrameCell(AtomicU64);

impl GuardFrameCell {
    pub(super) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// The published frame, or zero.
    #[inline]
    pub(super) fn get(&self) -> u64 {
        // ORDERING: Acquire pairs with the Release publication in `get_or_publish` so
        // the zeroed frame contents are visible to any CPU that reads the address.
        self.0.load(Ordering::Acquire)
    }

    /// Returns the published frame, building and publishing one on first use.
    /// `make` must return a frame that is already zeroed; a frame that loses the
    /// publication race goes back through `release` and is never mapped.
    pub(super) fn get_or_publish(
        &self,
        make: impl FnOnce() -> Option<u64>,
        release: impl FnOnce(u64),
    ) -> Option<u64> {
        let existing = self.get();
        if existing != 0 {
            return Some(existing);
        }
        let frame = make()?;
        match self.0.compare_exchange(0, frame, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Some(frame),
            Err(winner) => {
                // Lost the publication race; our frame was never published.
                release(frame);
                Some(winner)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn set_for_test(&self, frame: u64) {
        self.0.store(frame, Ordering::Release);
    }
}
