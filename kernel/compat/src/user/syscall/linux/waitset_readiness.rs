//! The wait-set signal epoch and exact-live-socket generation update.
//! Netd's generation belongs to the existing descriptor custody slot; no
//! global cache of historical socket tokens is needed to arm ring readers.

use core::sync::atomic::{AtomicU64, Ordering};

/// Monotonic count of every waitset signal or provider revocation delivered
/// through the broker. Sampled before a blocking `epoll_wait` scan and
/// re-checked after `register_waitset_waiters`'s `SeqCst` fence so an
/// undisturbed wait skips the redundant second readiness scan without risking
/// a lost wakeup.
pub(super) struct SignalEpoch {
    value: AtomicU64,
}

impl SignalEpoch {
    pub(super) const fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
        }
    }

    pub(super) fn load(&self) -> u64 {
        // ORDERING: Acquire pairs with `SeqCst` increments in `bump` and follows the
        // `SeqCst` fence in `register_waitset_waiters`.
        self.value.load(Ordering::Acquire)
    }

    pub(super) fn bump(&self) {
        // ORDERING: SeqCst participates in the total order with
        // `register_waitset_waiters`'s `SeqCst` fence so a waiter either sees the
        // bumped epoch or has its registration visible to the wake that follows.
        self.value.fetch_add(1, Ordering::SeqCst);
    }
}

/// Caller holds the descriptor custody lock after resolving the exact token.
/// A publication captured before a restart can still update an old live row,
/// but can never leave a generation behind for a reused slot or token.
pub(crate) fn advance_netd_wait_generation(
    current: &mut u64,
    live_epoch: Option<u64>,
    publishing_epoch: u64,
    next: u64,
) {
    if live_epoch == Some(publishing_epoch) && next > *current {
        *current = next;
    }
}
