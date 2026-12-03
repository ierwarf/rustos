//! Reference count for a fixed remote-open-description slot.
//!
//! The owning registry lock serializes initialization, acquisition and final
//! release. Holders may release without that lock only when their CAS leaves
//! at least one reference behind. A held reference prevents slot reuse.
use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct RefCount(AtomicU64);

impl RefCount {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(crate) fn initialize_locked(&self) {
        debug_assert_eq!(self.0.load(Ordering::Relaxed), 0);
        // The registry lock publishes the initialized slot together with its ID.
        self.0.store(1, Ordering::Relaxed);
    }

    pub(crate) fn acquire_locked(&self) -> bool {
        let n = self.0.load(Ordering::Relaxed);
        if n == 0 || n == u64::MAX {
            return false;
        }
        // While this lock is held, only nonfinal decrements can race. The
        // checked count can't become zero or overflow before the increment.
        self.0.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// `Some(true)` gives the registry the unique final-release ownership.
    pub(crate) fn release_locked(&self) -> Option<bool> {
        // Acquire observes releases by earlier holders before retiring the ID.
        if self.0.load(Ordering::Relaxed) == 0 {
            return None;
        }
        // Nonfinal releases can't consume the reference this caller owns.
        Some(self.0.fetch_sub(1, Ordering::AcqRel) == 1)
    }

    /// The caller owns one live reference. A lost race is cheap and must be
    /// resolved by the locked path; no CAS here writes zero.
    pub(crate) fn try_release_nonfinal(&self) -> bool {
        let n = self.0.load(Ordering::Relaxed);
        n > 1 && self.0.compare_exchange(n, n - 1, Ordering::Release, Ordering::Relaxed).is_ok()
    }
}
