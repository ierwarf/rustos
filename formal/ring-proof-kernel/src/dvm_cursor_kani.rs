//! Kani harnesses over the verbatim DVM ring cursor arithmetic
//! (`kernel/io-manager/src/io/dvm_cursor.rs`). Every cursor, depth and geometry
//! value is fully symbolic: the peer that writes them is untrusted, so the
//! properties must hold for every `u64`/`u32`, not for sampled values.

use crate::kani_src::dvm_cursor::{
    CURSOR_MISMATCH_CONSUMER, CURSOR_MISMATCH_GENERATION, CURSOR_MISMATCH_OUTSTANDING,
    CURSOR_MISMATCH_PRODUCER_BEHIND, drain_count, input_cursor_mismatch, outstanding_u64,
    entry_span, outstanding_wrapping_u32, ring_entry_start, ring_has_space_u64, ring_has_space_wrapping_u32,
};

/// `outstanding_u64` is exact: Some(d) iff consumer <= producer and the distance
/// is at most `depth`, and then `consumer + d == producer` (no wrap).
#[kani::proof]
fn outstanding_u64_is_exact_for_any_cursor_pair() {
    let producer: u64 = kani::any();
    let consumer: u64 = kani::any();
    let depth: u64 = kani::any();
    match outstanding_u64(producer, consumer, depth) {
        Some(distance) => {
            kani::cover!(distance == depth && depth != 0);
            assert!(producer >= consumer);
            assert!(distance <= depth);
            assert!(consumer.checked_add(distance) == Some(producer));
        }
        None => {
            kani::cover!(producer < consumer);
            kani::cover!(producer >= consumer && producer - consumer > depth);
            assert!(producer < consumer || producer - consumer > depth);
        }
    }
}

/// `ring_has_space_u64` admits only an in-order cursor pair with room; the next
/// producer value neither wraps nor exceeds `depth` outstanding.
#[kani::proof]
fn ring_has_space_u64_never_admits_a_forged_cursor() {
    let producer: u64 = kani::any();
    let consumer: u64 = kani::any();
    let depth: u64 = kani::any();
    if ring_has_space_u64(producer, consumer, depth) {
        kani::cover!(depth > 1 && producer > consumer);
        assert!(consumer <= producer);
        assert!(producer != u64::MAX);
        assert!(producer - consumer < depth);
        let next = producer + 1;
        assert!(next - consumer <= depth);
        // After publishing, the same pair is a valid outstanding state.
        assert!(outstanding_u64(next, consumer, depth).is_some());
    } else {
        kani::cover!(consumer > producer);
        kani::cover!(consumer <= producer && producer - consumer >= depth);
    }
}

/// Wrapping 32-bit cursors (netd RX/TX): the distance helpers bound it by
/// `slots`, and publishing one more record keeps the pair within `slots`.
#[kani::proof]
fn wrapping_u32_cursors_bound_the_distance() {
    let producer: u32 = kani::any();
    let consumer: u32 = kani::any();
    let slots: u32 = kani::any();
    match outstanding_wrapping_u32(producer, consumer, slots) {
        Some(distance) => {
            kani::cover!(distance == slots && slots != 0);
            assert!(distance <= slots);
            assert!(consumer.wrapping_add(distance) == producer);
        }
        None => {
            assert!(producer.wrapping_sub(consumer) > slots);
        }
    }
    if ring_has_space_wrapping_u32(producer, consumer, slots) {
        kani::cover!(slots > 1 && producer != consumer);
        assert!(producer.wrapping_sub(consumer) < slots);
        let next = producer.wrapping_add(1);
        assert!(next.wrapping_sub(consumer) <= slots);
        assert!(outstanding_wrapping_u32(next, consumer, slots).is_some());
    }
}

/// For ANY 64-bit ring offset, index, entry size and region size, a returned
/// `entry_span` start never wraps below the ring offset and the whole entry
/// `[start, start + entry_bytes)` lies inside the region (no overflowing sum is
/// ever accepted). Fully symbolic 64-bit operands; the exact value is the
/// narrower-width harness below.
#[kani::proof]
fn entry_span_never_returns_an_entry_outside_the_region() {
    let ring_offset: u64 = kani::any();
    let index: u64 = kani::any();
    let entry_bytes: u64 = kani::any();
    let region_bytes: u64 = kani::any();
    match entry_span(ring_offset, index, entry_bytes, region_bytes) {
        Some(start) => {
            kani::cover!(entry_bytes != 0 && start != ring_offset);
            assert!(start >= ring_offset);
            assert!(start.checked_add(entry_bytes).is_some_and(|end| end <= region_bytes));
        }
        None => {
            kani::cover!(index != 0 && entry_bytes != 0);
        }
    }
}

/// For ANY full 64-bit `ring_offset`, `index` and `region_bytes` across every
/// production DVM entry size (`32, 64, 128, 256, 2048, 4096`) plus edge sizes
/// (`0, 1, 37`), `entry_span` is exact: `Some(start)` iff the entry fits, with
/// `start == ring_offset + index * entry_bytes` (no overflow).
#[kani::proof]
fn entry_span_is_exact_for_ring_geometry() {
    let ring_offset: u64 = kani::any();
    let index: u64 = kani::any();
    let region_bytes: u64 = kani::any();
    let size_choice: u8 = kani::any();
    kani::assume(size_choice < 9);
    let entry_bytes: u64 = match size_choice {
        0 => 0,
        1 => 1,
        2 => 32,
        3 => 37,
        4 => 64,
        5 => 128,
        6 => 256,
        7 => 2048,
        _ => 4096,
    };
    let exact_start = u128::from(ring_offset) + u128::from(index) * u128::from(entry_bytes);
    let exact_end = exact_start + u128::from(entry_bytes);
    match entry_span(ring_offset, index, entry_bytes, region_bytes) {
        Some(start) => {
            kani::cover!(entry_bytes != 0 && start != ring_offset);
            assert!(u128::from(start) == exact_start);
            assert!(exact_end <= u128::from(region_bytes));
        }
        None => {
            kani::cover!(exact_end > u128::from(region_bytes) && exact_end <= u128::from(u64::MAX));
            kani::cover!(exact_end > u128::from(u64::MAX));
            assert!(exact_end > u128::from(region_bytes));
        }
    }
}

/// `ring_entry_start` refuses depth 0 and otherwise addresses entry `sequence % depth`
/// for any full `u64` sequence, ring offset and region size across every production
/// power-of-two DVM ring depth (`1, 64, 256, 1024, 2048`) plus `0`.
#[kani::proof]
fn ring_entry_start_reduces_the_sequence_modulo_the_depth() {
    let ring_offset: u64 = kani::any();
    let sequence: u64 = kani::any();
    let region_bytes: u64 = kani::any();
    let choice: u8 = kani::any();
    kani::assume(choice < 6);
    macro_rules! check_case {
        ($depth:expr, $entry:expr) => {{
            let depth: u64 = $depth;
            let entry_bytes: u64 = $entry;
            let result = ring_entry_start(ring_offset, sequence, depth, entry_bytes, region_bytes);
            if depth == 0 {
                kani::cover!(true);
                assert!(result.is_none());
            } else {
                let index = sequence & (depth - 1);
                assert!(index < depth);
                assert!(result == entry_span(ring_offset, index, entry_bytes, region_bytes));
                kani::cover!(result.is_some() && sequence >= depth);
            }
        }};
    }
    match choice {
        0 => check_case!(0, 64),
        1 => check_case!(1, 32),
        2 => check_case!(64, 64),
        3 => check_case!(256, 64),
        4 => check_case!(1024, 2048),
        _ => check_case!(2048, 32),
    }
}

/// The input-ring drain turn (`service_pending`): the input ring geometry is the
/// production one (2048 slots of 32 bytes at offset 4096 in a 128 KiB aperture);
/// the peer header and both cursors are arbitrary.
#[kani::proof]
fn input_ring_drain_window_is_bounded_for_any_peer_header() {
    const SLOTS: u64 = 2048;
    const RECORD_BYTES: u64 = 32;
    const RECORDS_OFFSET: u64 = 4096;
    const APERTURE: u64 = 128 * 1024;
    const PER_TURN: u64 = 256;

    let header_generation: u64 = kani::any();
    let header_consumer: u64 = kani::any();
    let header_producer: u64 = kani::any();
    let generation: u64 = kani::any();
    let consumer: u64 = kani::any();
    let room: u64 = kani::any();

    let mismatch = input_cursor_mismatch(
        header_generation,
        header_consumer,
        header_producer,
        generation,
        consumer,
        SLOTS,
    );
    // Each failed check is reported, and any failed check refuses the drain.
    if header_generation != generation {
        assert!(mismatch & CURSOR_MISMATCH_GENERATION != 0);
    }
    if header_consumer != consumer {
        assert!(mismatch & CURSOR_MISMATCH_CONSUMER != 0);
    }
    if header_producer < consumer {
        assert!(mismatch & CURSOR_MISMATCH_PRODUCER_BEHIND != 0);
    }
    if header_producer >= consumer && header_producer - consumer > SLOTS {
        assert!(mismatch & CURSOR_MISMATCH_OUTSTANDING != 0);
    }
    if mismatch != 0 {
        kani::cover!(mismatch == CURSOR_MISMATCH_GENERATION);
        kani::cover!(mismatch & CURSOR_MISMATCH_OUTSTANDING != 0);
        return;
    }
    // Accepted: the pair is a valid ring state, for this lease and software cursor.
    kani::cover!(header_producer > consumer);
    assert!(header_generation == generation);
    assert!(header_consumer == consumer);
    assert!(header_producer >= consumer);
    let Some(available) = outstanding_u64(header_producer, consumer, SLOTS) else {
        // `service_pending` revokes on this arm; with mismatch == 0 it is unreachable.
        panic!("accepted header has no valid outstanding count");
    };
    assert!(available == header_producer - consumer);
    assert!(available <= SLOTS);
    let count = drain_count(available, PER_TURN, room);
    assert!(count <= available);
    assert!(count <= PER_TURN);
    assert!(count <= room);
    assert!(count <= SLOTS);
    // The copied window [consumer, consumer + count) never overflows and stays at or
    // below the producer: records are only taken from committed slots.
    let end = consumer.checked_add(count);
    assert!(end.is_some());
    assert!(end.unwrap() <= header_producer);
    // Every record offset in the window lies wholly inside the aperture, is
    // record-aligned, and sits in the records region.
    let step: u64 = kani::any();
    kani::assume(step < count);
    kani::cover!(step > 0);
    let Some(offset) = ring_entry_start(RECORDS_OFFSET, consumer + step, SLOTS, RECORD_BYTES, APERTURE) else {
        panic!("a drained record offset left the aperture");
    };
    assert!(offset >= RECORDS_OFFSET);
    assert!(offset + RECORD_BYTES <= APERTURE);
    assert!((offset - RECORDS_OFFSET) % RECORD_BYTES == 0);
    // Distinct records of one window map to distinct slots: no slot is copied twice
    // and none overlaps a record the producer may still overwrite (count <= SLOTS).
    let other: u64 = kani::any();
    kani::assume(other < count && other != step);
    assert!((consumer + step) % SLOTS != (consumer + other) % SLOTS);
}
