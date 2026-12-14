//! Generation quarantine word of the DVM block provider.
//!
//! - **Owner:** `storaged` block policy; the word is a single `AtomicU64` that
//!   holds the highest quarantined provider generation (zero when none).
//! - **Boundary:** The generation comes from a DVM ticket or signed geometry
//!   and is untrusted until the broker validated it.
//! - **Lifecycle:** A timed-out or uncertain operation latches its generation;
//!   only a strictly newer, proven generation lifts the latch.
//! - **Concurrency:** Latch is `fetch_max`, lift is a compare-exchange of the
//!   exact value it read, so a racing newer latch always survives a lift.
//! - **Failure:** Admission of a quarantined (or older) generation is `EIO`.
//! - **Forbidden:** A late older timeout lowering a newer latch, or a lift
//!   that clears a generation not older than the one it was granted for.
//! - **Evidence:** `storaged-quarantine-*` ring proofs and the `block` tests.

use core::sync::atomic::{AtomicU64, Ordering};

pub(crate) fn require_unquarantined_for(
    quarantined_gen: &AtomicU64,
    generation: u64,
) -> Result<(), i32> {
    // ORDERING: Acquire pairs with the Release publication in `latch_quarantine`,
    // so a request admitted after the quarantine sees it.
    let q = quarantined_gen.load(Ordering::Acquire);
    if q != 0 && generation <= q {
        Err(libc::EIO)
    } else {
        Ok(())
    }
}

pub(crate) fn lift_for_new_generation(quarantined_gen: &AtomicU64, new_generation: u64) {
    // ORDERING: Acquire read of the quarantined generation published by
    // `latch_quarantine`.
    let q = quarantined_gen.load(Ordering::Acquire);
    if q != 0 && new_generation > q {
        // ORDERING: AcqRel CAS lifts exactly the generation read above; a
        // concurrent newer quarantine makes it fail and stays in force.
        let _ = quarantined_gen.compare_exchange(q, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}

pub(crate) fn latch_quarantine(quarantined: &AtomicU64, generation: u64) {
    // ORDERING: Release publishes quarantine before cache invalidation. An
    // older completion timeout must never overwrite a newer quarantine and
    // accidentally readmit that newer, still-uncertain provider generation.
    quarantined.fetch_max(generation.max(1), Ordering::AcqRel);
}
