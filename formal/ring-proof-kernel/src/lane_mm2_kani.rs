//! Kani harnesses of lane_mm2.
//!
//! Atomics are sequential under Kani; each harness proves a pure arithmetic or
//! single-threaded transition relation for arbitrary inputs. The interleavings
//! are the loom/shuttle tests' job.
use core::sync::atomic::{AtomicU64, Ordering};

use rustos_kani_stubs::cas_weak_u64;

use rustos_user_abi::pager::{
    PagerObjectIdentityWire, PagerVmRegionWire, VM_ACCESS_WRITE, VM_COMMIT_COMMITTED, VM_OBJECT_ANONYMOUS,
    VM_PROT_EXECUTE, VM_PROT_WRITE, VM_SHARING_PRIVATE,
};

use crate::lane_mm2::kv::mm2_free_word_index::{
    ALL_FREE_THRESHOLDS, all_free_order_for, all_free_order_mask, all_free_starts_in_word,
    exact_run_starts_in_word, run_order_mask,
};
use crate::lane_mm2::kv::mm2_frame_source::{
    FrameSourceError, GEN_MAX, INDEX_BITS, REF_MAX, REF_ONE, STATE_MASK, Table, generation, handle, references, word,
};
use crate::lane_mm2::kv::mm2_heap_tracker::{
    ACTIVE_ALLOCATION_SLOTS, TRACKER_SHARDS, home_slot_from_hash, tracker_shard_from_hash,
};
use crate::lane_mm2::kv::mm2_pager_geometry::{
    FRAME_SHORTAGE_GRACE_NS, SHORTAGE_EPISODE_GAP_NS, anon_folio_start, anon_huge_start, shortage_window,
};

/// `exact_run_starts_in_word` is the definition of a run start: bit `i` is set
/// exactly when bits `[i, i + k)` of the 128-bit window are all set.
#[kani::proof]
#[kani::unwind(8)]
fn free_run_starts_are_exactly_the_all_ones_windows() {
    let free_w: u64 = kani::any();
    let free_next: u64 = kani::any();
    let k: usize = kani::any();
    kani::assume(k >= 1 && k <= 64);
    let i: u32 = kani::any();
    kani::assume(i < 64);
    let window = (free_w as u128) | ((free_next as u128) << 64);
    let mask = if k == 64 { u64::MAX as u128 } else { (1_u128 << k) - 1 };
    let expected = (window >> i) & mask == mask;
    let starts = exact_run_starts_in_word(free_w, free_next, k);
    assert!((((starts >> i) & 1) == 1) == expected);
    kani::cover!(expected & (k > 32));
    kani::cover!(!expected && starts != 0);
}

/// The cheap per-word order summary agrees with the exact run test for every
/// order: bit `k` of `run_order_mask` is set exactly when some run of at least
/// `1 << k` free frames starts in the word.
#[kani::proof]
#[kani::unwind(8)]
fn free_run_order_mask_matches_the_exact_run_test() {
    let free_w: u64 = kani::any();
    let free_next: u64 = kani::any();
    let order: usize = kani::any();
    kani::assume(order < 7);
    let mask = run_order_mask(free_w, free_next);
    let exact = exact_run_starts_in_word(free_w, free_next, 1 << order) != 0;
    assert!((((mask >> order) & 1) == 1) == exact);
    assert!(mask >> 7 == 0);
    kani::cover!(exact & (order == 6));
    kani::cover!(!exact && free_w != 0);
}

/// The all-free thresholds (1, 2, 4, 7, 16 consecutive empty used-words): the
/// shifted-AND forms select exactly the starts of that many consecutive set
/// bits, the mask summarizes them, and the threshold selector never rounds up.
#[kani::proof]
#[kani::unwind(18)]
fn all_free_thresholds_select_exactly_the_consecutive_runs() {
    let af_w: u64 = kani::any();
    let af_next: u64 = kani::any();
    let order: usize = kani::any();
    kani::assume(order < ALL_FREE_THRESHOLDS.len());
    let start: u32 = kani::any();
    kani::assume(start < 64);
    let threshold = ALL_FREE_THRESHOLDS[order];
    let window = (af_w as u128) | ((af_next as u128) << 64);
    let mut run = true;
    let mut offset = 0;
    while offset < threshold {
        run &= (window >> (start as usize + offset)) & 1 == 1;
        offset += 1;
    }
    let starts = all_free_starts_in_word(af_w, af_next, order);
    assert!((((starts >> start) & 1) == 1) == run);
    let mask = all_free_order_mask(af_w, af_next);
    assert!((((mask >> order) & 1) == 1) == (starts != 0));
    assert!(mask >> ALL_FREE_THRESHOLDS.len() == 0);
    // The selector returns the tightest tracked threshold not above the request.
    let min_words: usize = kani::any();
    kani::assume(min_words >= 1 && min_words <= 4096);
    let (index, words) = all_free_order_for(min_words);
    assert!(words == ALL_FREE_THRESHOLDS[index] && words <= min_words);
    assert!(index + 1 == ALL_FREE_THRESHOLDS.len() || ALL_FREE_THRESHOLDS[index + 1] > min_words);
    kani::cover!(run && order == 3);
    kani::cover!(!run && starts != 0);
}

/// Token and word codecs of the frame-source table: a token names exactly one
/// `(index, generation)` and decodes back to it, a packed word keeps generation,
/// references and state apart, and a pin or release never carries across them.
#[kani::proof]
fn source_token_and_word_codecs_are_exact() {
    let index: usize = kani::any();
    kani::assume(index < 4);
    let generation_in: u64 = kani::any();
    kani::assume(generation_in >= 1 && generation_in <= GEN_MAX);
    let token = handle(index, generation_in);
    assert!(Table::<4>::decode(token) == Ok((index, generation_in)));
    // Only a canonical token decodes: re-encoding a decoded token is the identity.
    let any_token: u64 = kani::any();
    if let Ok((i, g)) = Table::<4>::decode(any_token) {
        assert!(handle(i, g) == any_token);
        assert!(g >= 1 && g <= GEN_MAX && i < 4);
    } else {
        kani::cover!(any_token & ((1 << INDEX_BITS) - 1) != 0);
    }
    let refs: u64 = kani::any();
    kani::assume(refs <= REF_MAX);
    let state: u64 = kani::any();
    kani::assume(state <= STATE_MASK);
    let packed = word(generation_in, refs, state);
    assert!(generation(packed) == generation_in);
    assert!(references(packed) == refs);
    assert!(packed & STATE_MASK == state);
    if refs < REF_MAX {
        let pinned = packed + REF_ONE;
        assert!(generation(pinned) == generation_in && references(pinned) == refs + 1 && pinned & STATE_MASK == state);
    }
    if refs > 0 {
        let released = packed - REF_ONE;
        assert!(generation(released) == generation_in && references(released) == refs - 1 && released & STATE_MASK == state);
    }
    kani::cover!(refs == REF_MAX && generation_in == GEN_MAX);
}

/// A pin that finds the reference field saturated refuses instead of carrying
/// into the generation.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(AtomicU64::compare_exchange_weak, cas_weak_u64)]
fn source_pin_refuses_at_saturation() {
    let table = Table::<1>::new();
    let initial: u64 = kani::any();
    table.slots[0].word.store(initial, Ordering::Relaxed);
    let expected_generation = generation(initial);
    kani::assume(expected_generation >= 1);
    let token = handle(0, expected_generation);
    let live = initial & STATE_MASK == 2;
    let result = table.pin_raw(token);
    let after = table.slots[0].word.load(Ordering::Relaxed);
    let refused_overflow = matches!(result, Err(FrameSourceError::RefOverflow));
    match result {
        Ok(pin) => {
            assert!(live && references(initial) < REF_MAX);
            assert!(after == initial + REF_ONE);
            core::mem::forget(pin);
        }
        Err(FrameSourceError::RefOverflow) => assert!(live && references(initial) == REF_MAX && after == initial),
        Err(FrameSourceError::Stale) => assert!(!live && after == initial),
        Err(_) => unreachable!(),
    }
    kani::cover!(refused_overflow);
}

/// Check the production shard and slot geometry for every possible hash. The
/// multiplier need not be modeled to prove bounds on the output indices.
#[kani::proof]
fn heap_tracker_hash_stays_in_range() {
    let hash = kani::any();
    let slot = home_slot_from_hash(hash);
    let shard = tracker_shard_from_hash(hash);
    assert!(slot < ACTIVE_ALLOCATION_SLOTS);
    assert!(shard < TRACKER_SHARDS);
    kani::cover!(slot == ACTIVE_ALLOCATION_SLOTS - 1 && shard == TRACKER_SHARDS - 1);
}

fn any_region() -> PagerVmRegionWire {
    let mut object = PagerObjectIdentityWire::default();
    object.object_type = kani::any();
    let mut region = PagerVmRegionWire::default();
    region.start = kani::any();
    region.end = kani::any();
    region.prot = kani::any();
    region.sharing = kani::any();
    region.commit_state = kani::any();
    region.object = object;
    region
}

/// A 2 MiB first-touch block is granted only when the whole aligned block lies
/// inside one committed, private, anonymous, writable-not-executable VMA and
/// contains the faulting page.
#[kani::proof]
fn anon_huge_start_stays_inside_one_authorizing_vma() {
    let region = any_region();
    let fault: u64 = kani::any();
    let access: u16 = kani::any();
    let flags: u16 = kani::any();
    let enabled: u32 = kani::any();
    const BLOCK: u64 = 2 * 1024 * 1024;
    let base = fault - fault % BLOCK;
    let covered = region.start <= base && u128::from(base) + u128::from(BLOCK) <= u128::from(region.end);
    let authorized = access == VM_ACCESS_WRITE && flags == 0 && enabled == 1 && fault % 4096 == 0
        && region.prot & VM_PROT_WRITE != 0 && region.prot & VM_PROT_EXECUTE == 0
        && region.object.object_type == VM_OBJECT_ANONYMOUS
        && region.sharing == VM_SHARING_PRIVATE && region.commit_state == VM_COMMIT_COMMITTED;
    let result = anon_huge_start(region, fault, access, flags, enabled);
    assert!(result == (covered && authorized).then_some(base));
    kani::cover!(authorized && covered && fault > base);
    kani::cover!(authorized && !covered);
}

/// A fault-around folio is granted only inside one committed private anonymous
/// writable VMA of at least 2 MiB, never beyond its end, never wrapping.
#[kani::proof]
fn anon_folio_start_stays_inside_one_authorizing_vma() {
    let region = any_region();
    let fault: u64 = kani::any();
    let access: u16 = kani::any();
    let run_pages: u32 = kani::any();
    const BLOCK: u64 = 16 * 4096;
    let base = fault - fault % BLOCK;
    let covered = region.start <= base && u128::from(base) + u128::from(BLOCK) <= u128::from(region.end)
        && u128::from(region.start) + 2 * 1024 * 1024 <= u128::from(region.end);
    let authorized = access == VM_ACCESS_WRITE && run_pages == 16 && fault % 4096 == 0
        && region.prot & VM_PROT_WRITE != 0 && region.object.object_type == VM_OBJECT_ANONYMOUS
        && region.sharing == VM_SHARING_PRIVATE && region.commit_state == VM_COMMIT_COMMITTED;
    let result = anon_folio_start(region, fault, access, run_pages);
    assert!(result == (covered && authorized).then_some(base));
    kani::cover!(authorized && covered && fault > base);
    kani::cover!(authorized && !covered);
}

/// The frame-shortage window: the remembered episode start is either the old
/// one or now, a retry is granted only strictly inside the grace measured from
/// that start, and an episode that began long ago is never extended by a fault
/// that arrives within the gap.
#[kani::proof]
fn shortage_window_never_retries_past_its_grace() {
    let since: u64 = kani::any();
    let last: u64 = kani::any();
    let now: u64 = kani::any();
    let (kept, retry) = shortage_window(since, last, now);
    assert!(kept == since || kept == now);
    if retry {
        assert!(now.saturating_sub(kept) < FRAME_SHORTAGE_GRACE_NS);
    }
    if since != 0 && now.saturating_sub(last) <= SHORTAGE_EPISODE_GAP_NS {
        assert!(kept == since);
        if now.saturating_sub(since) >= FRAME_SHORTAGE_GRACE_NS {
            assert!(!retry);
        }
    }
    if since == 0 {
        assert!(kept == now && retry);
    }
    kani::cover!(retry && kept == since && since != 0);
    kani::cover!(!retry);
}
