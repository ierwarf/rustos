//! BSP timer rearm versus a concurrent earlier sleeper registration.
//! The table lock serializes registry writers, not the BSP clockevent reader.
use core::sync::atomic::{AtomicU64, Ordering, fence};

/// Invalidate the old edge *before* sampling the registry. An AP seeing the
/// in-progress sentinel must kick, even if the old edge was early enough.
pub(super) fn begin_rearm(edge: &AtomicU64) {
    edge.store(u64::MAX, Ordering::Release);
    // ORDERING: paired StoreLoad barriers: either the BSP sees the new due
    // time or the AP sees the invalidation (or a later committed edge).
    fence(Ordering::SeqCst);
}

/// Called after publishing the registry minimum. Zero means not initialized.
pub(super) fn needs_kick(edge: &AtomicU64, due: u64) -> bool {
    // ORDERING: see begin_rearm. Release/Acquire alone permits both old loads.
    fence(Ordering::SeqCst);
    due < edge.load(Ordering::Acquire)
}
