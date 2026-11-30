//! Kani harnesses of lane_mm.
//!
//! Atomics are sequential under Kani and `compare_exchange*` needs the stubs of
//! `rustos-kani-stubs`; each harness therefore proves the single-threaded
//! transition relation for an arbitrary starting word. The interleavings are the
//! loom/shuttle tests' job.
use core::sync::atomic::{AtomicUsize, Ordering};
use rustos_kani_stubs::{cas_usize, cas_weak_usize, update_usize};

use crate::lane_mm::kv::mm_execution_refs::{CLOSED, COUNT, Refs};
use crate::lane_mm::kv::mm_grant_registry::{
    FRAME_GRANT_FREE, HANDLE_INDEX_BITS, HANDLE_INDEX_MASK, HANDLE_MAX_GENERATION,
    MAX_PAGER_FRAME_GRANTS, decode_handle, encode_handle, slot_generation, slot_state, slot_word,
};

/// Physical references: acquire admits exactly while open and below saturation
/// (adding one, never touching CLOSED), release subtracts one and reports the
/// last holder, seal sets CLOSED on both words and keeps the counts.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicUsize::compare_exchange_weak, cas_weak_usize)]
fn exec_state_word_never_carries_into_closed_and_admits_only_while_open() {
    let refs = Refs::new();
    let state: usize = kani::any();
    let activation: usize = kani::any();
    refs.state.store(state, Ordering::Relaxed);
    refs.activation.store(activation, Ordering::Relaxed);
    let count = state & COUNT;
    let closed = state & CLOSED != 0;
    match kani::any::<u8>() % 3 {
        0 => {
            let admitted = refs.acquire();
            let after = refs.state.load(Ordering::Relaxed);
            assert!(admitted == (!closed && count != 0 && count != COUNT));
            if admitted {
                assert!(after == state + 1 && after & CLOSED == state & CLOSED);
            } else {
                assert!(after == state);
            }
            kani::cover!(admitted && count == COUNT - 1);
            kani::cover!(!admitted && count == COUNT);
        }
        1 => {
            kani::assume(count != 0);
            kani::assume(!(count == 1 && !closed));
            let last = refs.release();
            let after = refs.state.load(Ordering::Relaxed);
            assert!(after == state - 1 && after & CLOSED == state & CLOSED);
            assert!(last == (count == 1));
            kani::cover!(last);
            kani::cover!(!last && closed);
        }
        _ => {
            refs.seal();
            let after_state = refs.state.load(Ordering::Relaxed);
            let after_activation = refs.activation.load(Ordering::Relaxed);
            assert!(after_state == state | CLOSED && after_activation == activation | CLOSED);
            kani::cover!(!closed && activation & CLOSED == 0);
        }
    }
}

/// Activation grants: a refused grant leaves both words untouched (no grant or
/// reference left behind), an admitted one adds exactly one to each, and an
/// activation close is all-or-nothing: it closes both words only when no grant
/// is in flight (or the word is already closed), and a refusal changes nothing.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicUsize::compare_exchange_weak, cas_weak_usize)]
#[kani::stub(AtomicUsize::compare_exchange, cas_usize)]
#[kani::stub(AtomicUsize::fetch_update, update_usize)]
fn exec_activation_is_all_or_nothing() {
    let refs = Refs::new();
    let state: usize = kani::any();
    let activation: usize = kani::any();
    refs.state.store(state, Ordering::Relaxed);
    refs.activation.store(activation, Ordering::Relaxed);
    let act_open = activation & CLOSED == 0;
    let phys_ok = state & CLOSED == 0 && state & COUNT != 0 && state & COUNT != COUNT;
    if kani::any::<bool>() {
        let granted = refs.try_activate();
        let (after_state, after_activation) =
            (refs.state.load(Ordering::Relaxed), refs.activation.load(Ordering::Relaxed));
        assert!(granted == (act_open && activation & COUNT != COUNT && phys_ok));
        if granted {
            assert!(after_state == state + 1 && after_activation == activation + 1);
        } else {
            assert!(after_state == state && after_activation == activation, "refusal left residue");
        }
        kani::cover!(granted);
        kani::cover!(!granted && act_open && activation & COUNT != COUNT && !phys_ok);
    } else {
        let closed = refs.try_seal_activation();
        let (after_state, after_activation) =
            (refs.state.load(Ordering::Relaxed), refs.activation.load(Ordering::Relaxed));
        assert!(closed == (activation == 0 || activation == CLOSED));
        if closed {
            assert!(after_activation == CLOSED && after_state == state | CLOSED);
        } else {
            assert!(after_state == state && after_activation == activation, "partial seal");
        }
        kani::cover!(closed && activation == 0);
        kani::cover!(!closed && activation & COUNT != 0);
    }
}

/// The grant handle codec: encode succeeds exactly for a non-zero generation
/// within 48 bits and an index that fits, decode inverts it for every index the
/// table owns, and decode accepts nothing that encode could not have produced.
#[kani::proof]
fn grant_handle_codec_is_an_exact_inverse() {
    let index: usize = kani::any();
    let generation: u64 = kani::any();
    let encoded = encode_handle(index, generation);
    let representable = generation != 0
        && generation <= HANDLE_MAX_GENERATION
        && index.checked_add(1).is_some_and(|slot| (slot as u64) <= HANDLE_INDEX_MASK);
    assert!(encoded.is_some() == representable);
    if let Some(handle) = encoded {
        assert!(handle >> HANDLE_INDEX_BITS == generation);
        if index < MAX_PAGER_FRAME_GRANTS {
            let (back_index, back_generation) = decode_handle(handle).unwrap();
            assert!(back_index == index && back_generation == generation);
        } else {
            assert!(decode_handle(handle).is_none(), "decode accepted a slot the table does not own");
        }
    }
    let handle: u64 = kani::any();
    if let Some((slot, generation)) = decode_handle(handle) {
        assert!(slot < MAX_PAGER_FRAME_GRANTS && generation != 0);
        assert!(encode_handle(slot, generation) == Some(handle), "decode accepted a non-canonical handle");
    }
    kani::cover!(encoded.is_some() && index < MAX_PAGER_FRAME_GRANTS);
    kani::cover!(decode_handle(handle).is_some());
    kani::cover!(generation == HANDLE_MAX_GENERATION && encoded.is_some());
    kani::cover!(generation == HANDLE_MAX_GENERATION + 1 && encoded.is_none());
}

/// The slot word packs `generation << 8 | state` without losing either field
/// for every generation a handle can carry (the 48-bit maximum included), so a
/// claim's compare-exchange names the generation it validated.
#[kani::proof]
fn grant_slot_word_keeps_generation_and_state_apart() {
    let generation: u64 = kani::any();
    kani::assume(generation <= HANDLE_MAX_GENERATION);
    let state: u8 = kani::any();
    let word = slot_word(generation, state);
    assert!(slot_generation(word) == generation && slot_state(word) == state);
    let other: u64 = kani::any();
    kani::assume(other <= HANDLE_MAX_GENERATION && other != generation);
    assert!(slot_word(other, state) != word, "two generations share a word");
    kani::cover!(generation == HANDLE_MAX_GENERATION && state == FRAME_GRANT_FREE);
}
