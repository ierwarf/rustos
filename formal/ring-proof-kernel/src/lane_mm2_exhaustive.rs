//! Exhaustive-enumeration tests of lane_mm2.
//!
//! Every operation sequence up to a fixed depth is replayed against a fresh
//! instance of the real (verbatim) state machine and a small sequential model;
//! the two must agree after every step. The concurrency tests cover the
//! interleavings, these cover every sequential history.

use std::collections::VecDeque;

use core::alloc::Layout;

use crate::lane_mm2::kv::frame_capability::{FRAME_RIGHT_EXECUTE, FRAME_RIGHT_READ, FRAME_RIGHT_WRITE};
use crate::lane_mm2::kv::mm2_frame_source::{
    FrameSourceError, FrameSourceKey, FrameSourceOwner, Pin, Table, handle,
};
use crate::lane_mm2::kv::mm2_free_word_index::{ALL_FREE_THRESHOLDS, FreeRunIndex, MAX_LEVELS};
use crate::lane_mm::kv::mm_grant_registry::{FrameGrantBinding, FrameGrantError, FrameGrantTable};
use crate::lane_mm2::kv::mm2_heap_tracker::{
    ACTIVE_ALLOCATION_SLOTS, AllocationTracker, FREED_QUARANTINE_SLOTS, HeapViolationKind, home_slot,
};
use crate::lane_mm2::kv::BitmapView;

// ---------------------------------------------------------------------------
// FreeRunIndex against the used bitmap it summarizes.
// ---------------------------------------------------------------------------

fn with_fresh_index(words: usize, f: impl FnOnce(BitmapView, FreeRunIndex)) {
    let mut used = vec![u64::MAX; words];
    let mut backing = vec![0_u64; FreeRunIndex::backing_words(words).unwrap()];
    let view = BitmapView::from_raw(used.as_mut_ptr(), words);
    // SAFETY: the backing span is zeroed, correctly sized, and has no other
    // owner. Both allocations outlive the callback; neither view is retained.
    let index = unsafe { FreeRunIndex::from_raw(backing.as_mut_ptr(), words) };
    f(view, index);
}

/// Scan frame bits in reverse to count consecutive free frames without using
/// any of the index's run predicates. Exercise the allocator-facing queries.
fn assert_index_matches_scan(view: BitmapView, index: &FreeRunIndex) {
    const ORDERS: [usize; 7] = [1, 2, 4, 8, 16, 32, 64];
    const THRESHOLDS: [usize; 5] = [1, 2, 4, 7, 16];
    assert_eq!(ALL_FREE_THRESHOLDS, THRESHOLDS);
    let mut first_run_word = [None; ORDERS.len()];
    let mut first_all_free_word = [None; THRESHOLDS.len()];
    let mut run = 0;
    let mut all_free_run = 0;
    for first in (0..=view.words + 1).rev() {
        if first < view.words {
            let used = view.load_word(first);
            all_free_run = if used == 0 { all_free_run + 1 } else { 0 };
            for (order, threshold) in THRESHOLDS.into_iter().enumerate() {
                if all_free_run >= threshold {
                    first_all_free_word[order] = Some(first);
                }
            }
            for bit in (0..64).rev() {
                run = if used & (1 << bit) == 0 { run + 1 } else { 0 };
                for (order, threshold) in ORDERS.into_iter().enumerate() {
                    if run >= threshold {
                        first_run_word[order] = Some(first);
                    }
                }
            }
        }
        let mut reads = 0;
        assert_eq!(index.next_available(first, &mut reads), first_run_word[0]);
        assert!(reads <= 2 * MAX_LEVELS - 1);
        for (order, expected) in first_run_word.into_iter().enumerate() {
            let mut reads = 0;
            assert_eq!(index.next_word_with_run_order(order, first, &mut reads), expected,
                "run order {order} at word {first}");
            assert!(reads <= 2 * MAX_LEVELS - 1);
        }
        for (order, expected) in first_all_free_word.into_iter().enumerate() {
            let mut reads = 0;
            assert_eq!(index.next_all_free_run(order, first, &mut reads), expected,
                "all-free order {order} at word {first}");
            assert!(reads <= 2 * MAX_LEVELS + 3);
        }
    }
}

/// The production update order: store the word, then update the summaries.
fn change_word(view: BitmapView, index: &mut FreeRunIndex, word: usize, value: u64) {
    let before = view.load_word(word);
    view.store_word(word, value);
    index.on_used_word_changed(view, word, before, value);
}

const PALETTE: [u64; 6] = [
    0,
    u64::MAX,
    1,
    1 << 63,
    0x0000_0000_FFFF_FFFF,
    0x8000_0000_0000_0001,
];

#[test]
fn free_run_index_agrees_with_its_bitmap_on_every_single_word_transition() {
    const WORDS: usize = 3;
    with_fresh_index(WORDS, |view, mut index| {
        // 63 contiguous bits on the left need exactly one more on the right.
        // Changing the right word must add and then remove the left summary.
        change_word(view, &mut index, 0, 1);
        assert_index_matches_scan(view, &index);
        change_word(view, &mut index, 1, u64::MAX ^ 1);
        assert_index_matches_scan(view, &index);
        change_word(view, &mut index, 1, u64::MAX);
        assert_index_matches_scan(view, &index);
    });
    for state in 0..PALETTE.len().pow(WORDS as u32) {
        with_fresh_index(WORDS, |view, mut index| {
            let mut digits = state;
            for word in 0..WORDS {
                change_word(view, &mut index, word, PALETTE[digits % PALETTE.len()]);
                digits /= PALETTE.len();
            }
            assert_index_matches_scan(view, &index);
            for word in 0..WORDS {
                for value in PALETTE {
                    let before = view.load_word(word);
                    change_word(view, &mut index, word, value);
                    assert_index_matches_scan(view, &index);
                    change_word(view, &mut index, word, before);
                    assert_index_matches_scan(view, &index);
                }
            }
        });
    }
}

#[test]
fn free_run_index_agrees_with_its_bitmap_across_summary_word_boundaries() {
    // 140 words: the all-free summary spans three words, so thresholded
    // all-free runs (up to 16 words) cross the 64-word summary boundaries.
    const WORDS: usize = 140;
    with_fresh_index(WORDS, |view, mut index| {
        // Search from the empty first summary word: six complete words in
        // the second one are not enough for the seven-word threshold.
        for word in 68..74 {
            change_word(view, &mut index, word, 0);
        }
        assert_index_matches_scan(view, &index);
        change_word(view, &mut index, 74, 0);
        assert_index_matches_scan(view, &index);
        for word in 68..=74 {
            change_word(view, &mut index, word, u64::MAX);
        }
        assert_index_matches_scan(view, &index);
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let palette = [0, 0, 0, u64::MAX, 1, 1 << 63, 0xFF00_FF00_FF00_FF00, u64::MAX << 1];
        for word in (50..80).chain(118..140) {
            change_word(view, &mut index, word, 0);
            assert_index_matches_scan(view, &index);
        }
        for step in 0..900 {
            let word = match step % 3 {
                0 => 60 + next() % 10,
                1 => 120 + next() % 10,
                _ => next() % WORDS,
            };
            change_word(view, &mut index, word, palette[next() % palette.len()]);
            assert_index_matches_scan(view, &index);
        }
    });
}

#[test]
fn grant_refuses_each_mismatching_binding_field_without_consuming_the_grant() {
    let binding = FrameGrantBinding {
        fault_token: 1,
        process_generation: 3,
        mm_generation: 5,
        vma_generation: 7,
        pager_epoch: 11,
    };
    for mismatch in [
        FrameGrantBinding { fault_token: 2, ..binding },
        FrameGrantBinding { process_generation: 4, ..binding },
        FrameGrantBinding { mm_generation: 6, ..binding },
        FrameGrantBinding { vma_generation: 8, ..binding },
        FrameGrantBinding { pager_epoch: 12, ..binding },
    ] {
        let table = FrameGrantTable::new();
        let handle = table.publish(0x1000, binding, FRAME_RIGHT_READ, false).unwrap();
        assert_eq!(table.take(handle, mismatch, FRAME_RIGHT_READ).err(), Some(FrameGrantError::Stale),
            "accepted binding {mismatch:?}");
        assert_eq!(table.take(handle, binding, FRAME_RIGHT_READ).unwrap().frame_phys, 0x1000);
    }
}

// ---------------------------------------------------------------------------
// Heap tracker against a map plus a bounded quarantine ring.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum HeapOp {
    Alloc(usize, usize),
    Free(usize, usize),
}

/// Pointers whose home slots cluster at the end of the (tiny) table so probe
/// chains wrap around the array.
fn clustered_pointers() -> Vec<usize> {
    let mut by_home: Vec<Vec<usize>> = vec![Vec::new(); ACTIVE_ALLOCATION_SLOTS];
    for k in 0..4096_usize {
        let ptr = 0x10_0000 + k * 16;
        by_home[home_slot(ptr)].push(ptr);
    }
    let last = ACTIVE_ALLOCATION_SLOTS - 1;
    let mut out = Vec::new();
    out.extend_from_slice(&by_home[last][..3]);
    out.extend_from_slice(&by_home[last - 1][..2]);
    out.extend_from_slice(&by_home[0][..1]);
    out
}

#[test]
fn heap_tracker_agrees_with_a_map_and_a_bounded_quarantine_on_every_short_history() {
    let pointers = clustered_pointers();
    let sizes = [16_usize, 32];
    let mut ops = Vec::new();
    for &ptr in &pointers {
        for size in sizes {
            ops.push(HeapOp::Alloc(ptr, size));
            ops.push(HeapOp::Free(ptr, size));
        }
    }
    let depth = 6_u32;
    let total = ops.len().pow(depth);
    // seen: full refusal, mismatch, double free, invalid free, quarantine eviction
    let mut seen = [0_u64; 5];
    for history in 0..total {
        let mut tracker = AllocationTracker::new();
        let mut live: Vec<(usize, usize)> = Vec::new();
        let mut quarantine: VecDeque<(usize, usize)> = VecDeque::new();
        let mut code = history;
        for _ in 0..depth {
            let op = ops[code % ops.len()];
            code /= ops.len();
            match op {
                HeapOp::Alloc(ptr, size) => {
                    let layout = Layout::from_size_align(size, 8).unwrap();
                    let known = live.iter().position(|e| e.0 == ptr);
                    let admitted = tracker.record_alloc(ptr, layout);
                    match known {
                        Some(at) => {
                            assert!(admitted, "re-recording a live pointer must succeed");
                            live[at].1 = size;
                        }
                        None if live.len() == ACTIVE_ALLOCATION_SLOTS => {
                            assert!(!admitted, "a full table admitted a new pointer");
                            seen[0] += 1;
                        }
                        None => {
                            assert!(admitted, "a table with room refused a pointer");
                            live.push((ptr, size));
                        }
                    }
                }
                HeapOp::Free(ptr, size) => {
                    let layout = Layout::from_size_align(size, 8).unwrap();
                    let got = tracker.begin_dealloc(ptr, layout);
                    let want = match live.iter().position(|e| e.0 == ptr) {
                        Some(at) if live[at].1 == size => {
                            live.remove(at);
                            quarantine.push_back((ptr, size));
                            if quarantine.len() > FREED_QUARANTINE_SLOTS {
                                quarantine.pop_front();
                                seen[4] += 1;
                            }
                            Ok(())
                        }
                        Some(_) => {
                            seen[1] += 1;
                            Err(HeapViolationKind::LayoutMismatch)
                        }
                        None if quarantine.iter().any(|e| e.0 == ptr) => {
                            seen[2] += 1;
                            Err(HeapViolationKind::DoubleFree)
                        }
                        None => {
                            seen[3] += 1;
                            Err(HeapViolationKind::InvalidFree)
                        }
                    };
                    assert_eq!(got, want, "classification of {op:?} diverged");
                }
            }
            // Every live pointer is findable (probe chains survived every
            // backward shift) and nothing else is.
            for &ptr in &pointers {
                let expect = live.iter().find(|e| e.0 == ptr);
                assert_eq!(
                    tracker.find_active_slot(ptr).is_some(),
                    expect.is_some(),
                    "probe chain lost or invented {ptr:#x}"
                );
                if let Some(&(_, size)) = expect {
                    assert_eq!(tracker.expected_layout(ptr), Some((size, 8)));
                } else {
                    // Not live: the newest quarantined free decides the layout.
                    let newest = quarantine.iter().rev().find(|e| e.0 == ptr).map(|e| (e.1, 8));
                    assert_eq!(tracker.expected_layout(ptr), newest, "stale quarantine layout for {ptr:#x}");
                }
            }
            let occupancy = tracker.occupancy();
            assert_eq!(occupancy.active_count, live.len());
            assert_eq!(occupancy.occupied_slots, live.len(), "tombstone or leaked slot");
        }
    }
    assert!(seen.iter().all(|&n| n > 0), "histories never reached every refusal class: {seen:?}");
}

// ---------------------------------------------------------------------------
// Frame-source table against a sequential model.
// ---------------------------------------------------------------------------

const OWNER: FrameSourceOwner = FrameSourceOwner { service_slot: 7, service_generation: 11 };
const OTHER_OWNER: FrameSourceOwner = FrameSourceOwner { service_slot: 8, service_generation: 11 };
const KEY: FrameSourceKey = FrameSourceKey {
    namespace: 2,
    object: 3,
    object_generation: 4,
    content_generation: 5,
    page_offset: 4096,
};
const OTHER_KEY: FrameSourceKey = FrameSourceKey { content_generation: 6, ..KEY };

#[derive(Clone, Copy, Debug)]
enum SourceOp {
    Publish,
    Pin(usize),
    PinWrongOwner,
    PinWrongKey,
    PinWriteRights,
    DropPin(usize),
    Retire(usize),
    RetireWrongOwner,
    Reclaim(usize),
}

const SOURCE_OPS: [SourceOp; 13] = [
    SourceOp::Publish,
    SourceOp::Pin(0),
    SourceOp::Pin(1),
    SourceOp::Pin(2),
    SourceOp::PinWrongOwner,
    SourceOp::PinWrongKey,
    SourceOp::PinWriteRights,
    SourceOp::DropPin(0),
    SourceOp::DropPin(1),
    SourceOp::Retire(0),
    SourceOp::Retire(1),
    SourceOp::RetireWrongOwner,
    SourceOp::Reclaim(1),
];

#[derive(Clone, Copy, Default)]
struct ModelSlot {
    generation: u64,
    live: bool,
    retiring: bool,
    refs: u32,
    frame: u64,
}

#[test]
fn frame_source_table_agrees_with_its_sequential_model_on_every_short_history() {
    const SLOTS: usize = 2;
    let total = (SOURCE_OPS.len() + 1).pow(6);
    // seen: published, pinned, authority refusal, mismatch refusal, retired, reclaimed, stale pin
    let mut seen = [0_u64; 7];
    for history in 0..total {
        let table = Table::<SLOTS>::new();
        let mut model = [ModelSlot::default(); SLOTS];
        let mut cursor = 0_usize;
        let mut backlog: Vec<usize> = Vec::new();
        let mut ready: Vec<usize> = Vec::new();
        let mut tokens: Vec<u64> = Vec::new();
        let mut pins: Vec<(Pin<'_, SLOTS>, usize)> = Vec::new();
        let mut released: Vec<(u64, u64, usize)> = Vec::new();
        let mut expected_released: Vec<(u64, u64, usize)> = Vec::new();
        let mut next_frame = 0x1000_u64;
        let mut code = history;
        for _ in 0..6 {
            let pick = code % (SOURCE_OPS.len() + 1);
            code /= SOURCE_OPS.len() + 1;
            let Some(&op) = SOURCE_OPS.get(pick) else { continue };
            match op {
                SourceOp::Publish => {
                    let start = cursor % SLOTS;
                    cursor += 1;
                    let frame = next_frame;
                    let got = table.publish(OWNER, KEY, FRAME_RIGHT_READ | FRAME_RIGHT_EXECUTE, 9, |_| Ok(frame));
                    let free = (0..SLOTS).map(|o| (start + o) % SLOTS).find(|&i| !model[i].live && !model[i].retiring && model[i].refs == 0);
                    match (got, free) {
                        (Ok(token), Some(i)) => {
                            model[i] = ModelSlot { generation: model[i].generation + 1, live: true, retiring: false, refs: 1, frame };
                            assert_eq!(token, handle(i, model[i].generation));
                            seen[0] += 1;
                            tokens.push(token);
                            next_frame += 0x1000;
                        }
                        (Err(FrameSourceError::NoSlots), None) => {}
                        (got, free) => panic!("publish diverged: {got:?} vs free slot {free:?}"),
                    }
                }
                SourceOp::Pin(_) | SourceOp::PinWrongOwner | SourceOp::PinWrongKey | SourceOp::PinWriteRights => {
                    let which = if let SourceOp::Pin(w) = op { w } else { 0 };
                    let Some(&token) = tokens.get(which) else { continue };
                    let (owner, key, rights) = match op {
                        SourceOp::PinWrongOwner => (OTHER_OWNER, KEY, FRAME_RIGHT_READ),
                        SourceOp::PinWrongKey => (OWNER, OTHER_KEY, FRAME_RIGHT_READ),
                        SourceOp::PinWriteRights => (OWNER, KEY, FRAME_RIGHT_WRITE),
                        _ => (OWNER, KEY, FRAME_RIGHT_READ),
                    };
                    let index = ((token & 0x1_FFFF) - 1) as usize;
                    let generation = token >> 17;
                    let admitted = model[index].generation == generation && model[index].live;
                    let result = table.pin(token, owner, key, rights);
                    match (&result, admitted) {
                        (Ok(pin), true) => {
                            assert!(matches!(op, SourceOp::Pin(_)), "{op:?} pinned despite wrong authority");
                            assert_eq!(pin.source.frame, model[index].frame);
                            model[index].refs += 1;
                            seen[1] += 1;
                        }
                        (Err(FrameSourceError::Stale), false) => seen[6] += 1,
                        (Err(FrameSourceError::Authority), true) => {
                            seen[2] += 1;
                            assert!(matches!(op, SourceOp::PinWrongOwner))
                        }
                        (Err(FrameSourceError::Mismatch), true) => {
                            seen[3] += 1;
                            assert!(matches!(op, SourceOp::PinWrongKey | SourceOp::PinWriteRights))
                        }
                        (other, admitted) => panic!("pin diverged: {:?} admitted={admitted}", other.as_ref().map(|_| ())),
                    }
                    // A refused authority check drops its raw pin at once; the
                    // slot is LIVE then, so the owner reference keeps it alive.
                    if let Ok(pin) = result {
                        pins.push((pin, index));
                    }
                }
                SourceOp::DropPin(which) => {
                    if which < pins.len() {
                        let (pin, index) = pins.remove(which);
                        drop(pin);
                        model[index].refs -= 1;
                        if model[index].refs == 0 {
                            assert!(model[index].retiring);
                            ready.push(index);
                        }
                    }
                }
                SourceOp::Retire(_) | SourceOp::RetireWrongOwner => {
                    let which = if let SourceOp::Retire(w) = op { w } else { 0 };
                    let Some(&token) = tokens.get(which) else { continue };
                    let owner = if matches!(op, SourceOp::RetireWrongOwner) { OTHER_OWNER } else { OWNER };
                    let index = ((token & 0x1_FFFF) - 1) as usize;
                    let generation = token >> 17;
                    let admitted = model[index].generation == generation && model[index].live;
                    let result = table.retire(token, owner);
                    match (result, admitted) {
                        (Ok(()), true) => {
                            assert!(matches!(op, SourceOp::Retire(_)));
                            seen[4] += 1;
                            model[index].live = false;
                            model[index].retiring = true;
                            model[index].refs -= 1;
                            if model[index].refs == 0 {
                                ready.push(index);
                            }
                        }
                        (Err(FrameSourceError::Stale), false) => {}
                        (Err(FrameSourceError::Authority), true) => assert!(matches!(op, SourceOp::RetireWrongOwner)),
                        (other, admitted) => panic!("retire diverged: {other:?} admitted={admitted}"),
                    }
                }
                SourceOp::Reclaim(budget) => {
                    let got = table.reclaim(budget, |frame, token, group| released.push((frame, token, group)));
                    let mut want = 0;
                    while want < budget {
                        if backlog.is_empty() {
                            if ready.is_empty() {
                                break;
                            }
                            backlog = ready.drain(..).rev().collect();
                        }
                        let index = backlog.remove(0);
                        expected_released.push((model[index].frame, handle(index, model[index].generation), 9));
                        model[index] = ModelSlot { generation: model[index].generation, ..ModelSlot::default() };
                        want += 1;
                    }
                    seen[5] += got as u64;
                    assert_eq!(got, want, "reclaim count diverged");
                    assert_eq!(released, expected_released, "reclaimed set or order diverged");
                }
            }
            for (index, slot) in model.iter().enumerate() {
                let value = table.slots[index].word.load(core::sync::atomic::Ordering::Relaxed);
                let refs = ((value >> 2) & 0xFFFF) as u32;
                let state = value & 3;
                let want_refs = if slot.live || slot.retiring { slot.refs } else { 0 };
                assert_eq!(refs, want_refs, "slot {index} reference count diverged");
                assert_eq!(value >> 18, slot.generation, "slot {index} generation diverged");
                let want_state = if slot.live { 2 } else if slot.retiring { 3 } else { 0 };
                assert_eq!(state, want_state, "slot {index} state diverged");
            }
        }
    }
    assert!(seen.iter().all(|&n| n > 0), "histories never reached every outcome: {seen:?}");
}
