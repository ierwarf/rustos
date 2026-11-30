//! Kani harnesses over the verbatim `kernel-ps` atomic modules (`lane_ps::kv`).
//!
//! Kani models atomics sequentially and mis-reports `compare_exchange`, so every
//! harness that reaches a CAS or `fetch_update` carries the matching stub from
//! `rustos-kani-stubs`. Interleavings are the loom/shuttle tests' job; these
//! prove the arithmetic for every 64-bit value.
use core::sync::atomic::{AtomicU64, Ordering};
use rustos_kani_stubs::{cas_weak_u64, update_u64};

use crate::lane_ps::kv::ps_request_word::{
    MAX_REQUEST_SEQUENCE, PENDING_BIT, RequestWord, request_sequence,
};
use crate::lane_ps::kv::ps_task_id::allocate_task_id_from;
use crate::lane_ps::kv::ps_vfork_table::{state_gen, state_tag, state_word};

/// From any request word, a publication moves to `(sequence + 1, pending)`,
/// reports `newly_pending` exactly when no edge was pending, and the claim that
/// follows returns that sequence and leaves `(sequence, not pending)`.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU64::compare_exchange_weak, cas_weak_u64)]
fn request_word_publish_then_claim_returns_the_published_sequence() {
    let start: u64 = kani::any();
    kani::assume(request_sequence(start) < MAX_REQUEST_SEQUENCE);
    let word = RequestWord(AtomicU64::new(start));
    let was_pending = start & PENDING_BIT != 0;
    let published = word.publish();
    assert!(published.sequence == request_sequence(start) + 1);
    assert!(published.newly_pending == !was_pending);
    assert!(word.pending());
    assert!(word.sequence() == published.sequence);
    let claimed = word.claim();
    assert!(claimed == Some(published.sequence));
    assert!(!word.pending());
    assert!(word.sequence() == published.sequence);
    assert!(word.claim().is_none());
    kani::cover!(was_pending);
    kani::cover!(!was_pending && request_sequence(start) > 0);
}

/// A claim of a non-pending word returns nothing and changes nothing.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU64::compare_exchange_weak, cas_weak_u64)]
fn request_word_claim_without_an_edge_changes_nothing() {
    let start: u64 = kani::any();
    kani::assume(start & PENDING_BIT == 0);
    let word = RequestWord(AtomicU64::new(start));
    assert!(word.claim().is_none());
    assert!(word.load() == start);
    kani::cover!(start != 0);
}

/// Task ids are issued exactly once from the counter and never wrap: the
/// counter advances by one per id, and at `u64::MAX` the allocation is refused
/// and the counter stays put.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU64::fetch_update, update_u64)]
fn task_id_allocation_advances_by_one_and_refuses_instead_of_wrapping() {
    let start: u64 = kani::any();
    let counter = AtomicU64::new(start);
    let got = allocate_task_id_from(&counter);
    if start == u64::MAX {
        assert!(got.is_none());
        assert!(counter.load(Ordering::Relaxed) == u64::MAX);
    } else {
        assert!(got == Some(start));
        assert!(counter.load(Ordering::Relaxed) == start + 1);
    }
    kani::cover!(start == u64::MAX);
    kani::cover!(start == 0);
}

/// The vfork state word is injective in (generation, tag): a CAS carrying a
/// stale generation or tag can never match the live word, which is what stops a
/// delayed completer from touching a reused slot.
#[kani::proof]
fn vfork_state_word_distinguishes_every_generation_and_tag() {
    let (g1, g2): (u64, u64) = (kani::any(), kani::any());
    let (t1, t2): (u64, u64) = (kani::any(), kani::any());
    kani::assume(g1 < (1 << 62) && g2 < (1 << 62) && t1 < 4 && t2 < 4);
    let (w1, w2) = (state_word(g1, t1), state_word(g2, t2));
    assert!(state_gen(w1) == g1 && state_tag(w1) == t1);
    assert!((w1 == w2) == (g1 == g2 && t1 == t2));
    kani::cover!(g1 != g2 && t1 == t2);
    kani::cover!(g1 == g2 && t1 != t2);
}

/// Publishing at the last representable sequence panics instead of wrapping
/// the sequence into the pending bit.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(3)]
#[kani::stub(AtomicU64::compare_exchange_weak, cas_weak_u64)]
fn request_word_refuses_to_wrap_the_sequence() {
    let word = RequestWord(AtomicU64::new(MAX_REQUEST_SEQUENCE << 1));
    kani::cover!(true);
    let _ = word.publish();
}
