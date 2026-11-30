//! The consumer half of inputd's arm/recheck handshake with the L0 input relay.
//!
//! - **Owner:** `dvm_ring` owns the shared wake-generation word and the
//!   kernel-private generation counter; this file owns the two atomic
//!   protocols over them so they run unchanged under the ring-proof model
//!   checkers (`formal/ring-proofs.d/ipc2.tsv`, `ipc2-wake-*`).
//! - **Lifecycle:** an armer claims a unique, strictly increasing generation from
//!   the counter, raises the shared word to it (never lowers it), fences, and
//!   then rechecks the ring. L0 stores the producer cursor, fences, and rings
//!   when the word differs from the generation it last rang for.
//! - **Concurrency:** a store-buffering (Dekker) pair: armer `word = g; fence;
//!   read producer` against L0 `producer = p; fence; read word`. Both fences
//!   are `SeqCst`, so one side sees the other: a waiter that missed the
//!   record is rung. `Acquire`/`Release` alone do not forbid both sides
//!   missing; the locked RMW that implements the raise on x86 hides it.
//! - **Failure:** a counter at `u64::MAX` returns `None` (the caller revokes the
//!   transport); an untrusted word already at or above the value is left alone.
//! - **Forbidden:** lowering the shared word, handing one generation to two
//!   armers, rechecking the ring without the `SeqCst` fence.
//! - **Evidence:** `formal/ring-proofs.d/ipc2.tsv` (`ipc2-wake-*`).

use core::sync::atomic::{AtomicU64, Ordering, fence};

/// Claims the next generation: unique and strictly increasing across armers.
pub(super) fn claim_next_generation(counter: &AtomicU64) -> Option<u64> {
    // ORDERING: Acquire pairs with the AcqRel claims below.
    let mut current = counter.load(Ordering::Acquire);
    loop {
        let next = current.checked_add(1)?;
        match counter.compare_exchange_weak(
            current,
            next,
            // ORDERING: AcqRel claims against every other armer; a failed
            // attempt only needs Acquire to see the winner's value.
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(next),
            Err(observed) => current = observed,
        }
    }
}

/// Monotonic raise of a shared little-endian control word (compare-exchange max).
pub(super) fn raise_max(word: &AtomicU64, value: u64) {
    // ORDERING: Acquire pairs with the publishing CAS below and with L0's stores.
    let mut observed = word.load(Ordering::Acquire);
    while u64::from_le(observed) < value {
        match word.compare_exchange_weak(
            observed,
            value.to_le(),
            // ORDERING: Release publishes the registered waiter before L0's
            // Acquire read of the word; Acquire sees L0's latest value.
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => observed = actual,
        }
    }
}

/// Publishes `value` as the armed generation and orders it before the caller's
/// ring recheck (the armer's half of the store-buffering pair).
pub(super) fn publish_armed_generation(word: &AtomicU64, value: u64) {
    raise_max(word, value);
    // ORDERING: SeqCst fence between the generation store and the caller's
    // producer-cursor recheck, pairing with L0's fence between its cursor store
    // and generation load: at least one side observes the other.
    fence(Ordering::SeqCst);
}
