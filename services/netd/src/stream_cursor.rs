//! Cursor arithmetic of a shared-memory stream ring, on the consumer side of
//! `netd` (`stream_tx.rs`).
//!
//! The head and tail words live in memory a Ring 0 producer (or any other
//! mapper) can write, so the distance `head - tail` is *input*, not an
//! invariant: a garbage or stale head can make it up to `u32::MAX`. Every
//! reader of the ring must clamp it to the ring size before it becomes a slice
//! length or an allocation size, otherwise a bad cursor reads past the mapping
//! (`from_raw_parts`) or asks for gigabytes (`VecDeque::reserve_exact`).
//!
//! - **Owner:** `stream_tx.rs` includes this file; the ring-proof lane
//!   (`svc_stream_cursor`) builds it unmodified (core only).
//! - **Invariant:** for a power-of-two `ring_bytes`, `pending` never exceeds
//!   `ring_bytes`, and `split` of any such length yields two spans that lie
//!   inside the ring and do not overlap each other.

/// Bytes the consumer may read between `tail` and `head`: the wrapping
/// distance, clamped to the ring size. A distance above `ring_bytes` is a
/// corrupt cursor; the consumer sees at most one full ring of data and never
/// more than the ring holds.
#[inline]
pub(crate) fn pending(head: u32, tail: u32, ring_bytes: usize) -> usize {
    (head.wrapping_sub(tail) as usize).min(ring_bytes)
}

/// Splits `len` bytes starting at ring position `start` into the span up to the
/// ring end and the wrapped remainder: `(offset, first, rest)`. `len` is
/// clamped to the ring size, so `offset + first <= ring_bytes` and
/// `rest <= offset`. `ring_bytes` must be a power of two.
#[inline]
pub(crate) fn split(start: u32, len: usize, ring_bytes: usize) -> (usize, usize, usize) {
    let len = len.min(ring_bytes);
    let offset = (start as usize) & (ring_bytes - 1);
    let first = len.min(ring_bytes - offset);
    (offset, first, len - first)
}
