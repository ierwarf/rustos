//! The lock-free slot bitmap behind a bounded pool of per-waiter resources.
//!
//! - **Owner:** `completion_wait` keeps the bitmap and the per-slot endpoints;
//!   this module owns only claim and release, so they run unmodified under the
//!   Kani/loom/shuttle ring-proof lane (`formal/ring-proofs.toml`).
//! - **Concurrency:** a slot belongs to exactly one claimant from a successful
//!   [`claim_slot`] until its [`release_slot`]; Acquire/Release pair the
//!   previous holder's stores with the next holder's.
use core::sync::atomic::{AtomicU32, Ordering};

const ALL: u32 = u32::MAX;

/// Claims the lowest free slot of `busy`, or `None` when every slot is taken.
pub(crate) fn claim_slot(busy: &AtomicU32) -> Option<usize> {
    let mut seen = busy.load(Ordering::Relaxed);
    loop {
        let free = !seen & ALL;
        if free == 0 {
            return None;
        }
        let bit = free & free.wrapping_neg();
        // ORDERING: Acquire pairs with the Release in `release_slot`, so the
        // previous holder's endpoint/grant stores are visible to the new one.
        match busy.compare_exchange_weak(seen, seen | bit, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return Some(bit.trailing_zeros() as usize),
            Err(now) => seen = now,
        }
    }
}

pub(crate) fn release_slot(busy: &AtomicU32, slot: usize) {
    // ORDERING: Release publishes this holder's endpoint/grant stores.
    busy.fetch_and(!(1u32 << slot), Ordering::Release);
}
