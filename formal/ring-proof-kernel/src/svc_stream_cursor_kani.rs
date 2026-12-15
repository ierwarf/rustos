//! Kani harnesses for `services/netd/src/stream_cursor.rs`: the cursor
//! arithmetic netd applies to producer-written head/tail words before it turns
//! them into slice lengths. The ring size is a power of two; the harness uses a
//! symbolic exponent so the proof is not tied to one ring constant.
use crate::kani_src::svc_stream_cursor::{pending, split};

fn ring_bytes() -> usize {
    let shift: u32 = kani::any();
    kani::assume(shift <= 24);
    1usize << shift
}

/// The distance is clamped to the ring and exact when it fits.
#[kani::proof]
fn stream_cursor_pending_never_exceeds_the_ring() {
    let ring = ring_bytes();
    let (head, tail): (u32, u32) = (kani::any(), kani::any());
    let available = pending(head, tail, ring);
    assert!(available <= ring);
    let distance = head.wrapping_sub(tail) as usize;
    if distance <= ring {
        assert!(available == distance);
    } else {
        assert!(available == ring, "a corrupt cursor reads exactly one ring");
    }
    kani::cover!(distance > ring);
    kani::cover!(distance <= ring && distance > 0);
    kani::cover!(distance == 0);
}

/// Both spans stay inside the ring and never overlap: the second wraps to the
/// ring start and ends at or before the first span's start.
#[kani::proof]
fn stream_cursor_split_stays_inside_the_ring() {
    let ring = ring_bytes();
    let start: u32 = kani::any();
    let len: usize = kani::any();
    let (offset, first, rest) = split(start, len, ring);
    assert!(offset < ring);
    assert!(offset + first <= ring);
    assert!(rest <= offset, "the wrapped span ends before the first begins");
    assert!(first + rest == len.min(ring));
    let (_, f, r) = split(start, pending(kani::any(), kani::any(), ring), ring);
    assert!(f + r <= ring);
    kani::cover!(rest > 0);
    kani::cover!(rest == 0 && first > 0);
    kani::cover!(len > ring);
}
