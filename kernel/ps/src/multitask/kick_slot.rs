//! One event-wake slot: a coalescing "work may be ready" flag plus the id of the
//! task to wake (the mechanism behind `housekeeping_kick`).
//!
//! - **Owner:** `housekeeping_kick.rs` owns the two static instances and the
//!   public kick functions; this file owns the flag/target protocol.
//! - **Boundary:** a kick is a hint; it grants no authority.
//! - **Concurrency:** the producer publishes its work, then `arm_and_target`
//!   swaps the flag to set (AcqRel); the consumer's `take_kick` swaps it clear
//!   (AcqRel) before scanning. A producer whose swap saw the flag already set
//!   is ordered before the consumer's clearing swap in the flag's modification
//!   order, so the consumer's scan observes that producer's work; a producer
//!   whose swap saw it clear re-arms the flag and wakes the registered task.
//! - **Failure:** a lost or spurious kick costs at most the existing nap.
//! - **Evidence:** the `ps-kick-slot-*` proofs in `formal/ring-proofs.d/ps.tsv`.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(super) struct KickSlot {
    pub(super) task: AtomicU64,
    pub(super) kicked: AtomicBool,
}

impl KickSlot {
    pub(super) const fn new() -> Self {
        Self {
            task: AtomicU64::new(0),
            kicked: AtomicBool::new(false),
        }
    }

    pub(super) fn register(&self, id: u64) {
        // ORDERING: Release publishes the identity before any kick can read it.
        self.task.store(id, Ordering::Release);
    }

    pub(super) fn arm_and_target(&self) -> Option<u64> {
        // ORDERING: Release publishes the producer's work before the flag; the
        // consumer clears the flag (Acquire) before it scans for that work.
        if self.kicked.swap(true, Ordering::AcqRel) {
            return None;
        }
        // ORDERING: Acquire pairs with the registration store.
        let id = self.task.load(Ordering::Acquire);
        (id != 0).then_some(id)
    }

    pub(super) fn is_kicked(&self) -> bool {
        // ORDERING: Acquire pairs with the producer's AcqRel flag swap.
        self.kicked.load(Ordering::Acquire)
    }

    pub(super) fn take_kick(&self) -> bool {
        // ORDERING: AcqRel clears the flag before the caller scans: a producer
        // whose swap saw the flag set is ordered before this swap and visible.
        self.kicked.swap(false, Ordering::AcqRel)
    }
}
