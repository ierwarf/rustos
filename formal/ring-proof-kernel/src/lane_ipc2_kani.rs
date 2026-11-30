//! Kani harnesses of lane_ipc2 over the verbatim (`kv`) modules.
use core::sync::atomic::{AtomicU64, Ordering};
use rustos_kani_stubs::cas_weak_u64;

use crate::lane_ipc2::kv::ipc2_virtual_table::{
    decode_token, is_virtual_reply_token, VirtualSlotData, MAX_VIRTUAL_GENERATION,
};
use crate::lane_ipc2::kv::ipc2_wake_generation::{claim_next_generation, raise_max};

/// Every issuable token (generation `1..=MAX`, slot `< 256`) is virtual, has
/// zero low 16 bits and decodes back to its slot and generation; and no value
/// whose low 16 bits are a slab handle's (`slot + 1`, nonzero) is virtual, so a
/// virtual token never aliases a `REPLIES` handle.
#[kani::proof]
#[kani::unwind(3)]
fn ipc2_vr_token_codec_is_exact_and_disjoint_from_slab_handles() {
    let generation: u64 = kani::any();
    kani::assume(generation >= 1 && generation <= MAX_VIRTUAL_GENERATION);
    let index: usize = kani::any();
    kani::assume(index < 256);
    let mut data = VirtualSlotData::new();
    data.generation = generation;
    let token = data.token(index);
    assert!(is_virtual_reply_token(token));
    assert!(token & 0xffff == 0);
    assert!(decode_token(token) == Some((index, generation)));
    let raw: u64 = kani::any();
    kani::assume(raw & 0xffff != 0);
    assert!(!is_virtual_reply_token(raw));
    assert!(decode_token(raw).is_none());
    kani::cover!(generation == MAX_VIRTUAL_GENERATION);
    kani::cover!(index == 255 && generation == 1);
}

/// Retirement advances the generation by one, and from the last generation goes
/// to the dead zero that no token carries: a retired generation is never issued
/// again, and the dead one never forms a virtual token.
#[kani::proof]
#[kani::unwind(3)]
fn ipc2_vr_generation_retire_never_reissues_a_token() {
    let generation: u64 = kani::any();
    kani::assume(generation >= 1 && generation <= MAX_VIRTUAL_GENERATION);
    let mut data = VirtualSlotData::new();
    data.generation = generation;
    data.retire_generation();
    if generation == MAX_VIRTUAL_GENERATION {
        assert!(data.generation == 0);
        let index: usize = kani::any();
        kani::assume(index < 256);
        assert!(!is_virtual_reply_token(data.token(index)));
    } else {
        assert!(data.generation == generation + 1);
    }
    assert!(data.generation != generation);
    kani::cover!(generation == MAX_VIRTUAL_GENERATION);
    kani::cover!(generation == 1);
}

/// For every word and value the raise ends at `max(word, value)`, a word that
/// is already at or above the value is not written, and the claimed generation
/// is the counter plus one (refused at `u64::MAX`, counter untouched).
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU64::compare_exchange_weak, cas_weak_u64)]
fn ipc2_wake_raise_is_max_and_claim_never_wraps() {
    let start: u64 = kani::any();
    let value: u64 = kani::any();
    let word = AtomicU64::new(start.to_le());
    raise_max(&word, value);
    let after = u64::from_le(word.load(Ordering::SeqCst));
    assert!(after == if start < value { value } else { start });
    let counter = AtomicU64::new(start);
    match claim_next_generation(&counter) {
        Some(next) => assert!(start != u64::MAX && next == start + 1 && counter.load(Ordering::SeqCst) == next),
        None => assert!(start == u64::MAX && counter.load(Ordering::SeqCst) == start),
    }
    kani::cover!(start < value);
    kani::cover!(start >= value && start != u64::MAX);
    kani::cover!(start == u64::MAX);
}
