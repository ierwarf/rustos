//! One central-to-cache frame transfer. Caller holds the central and slot locks.
//!
//! A successful cached claim precedes the central used-bit and accounting
//! changes. An existing claim belongs to another path; leave all state intact.
//! The caller owns selection and appending the returned frame to its magazine.

pub(super) trait RefillBackend {
    fn try_mark_cached(&mut self, frame: usize) -> bool;
    fn mark_used(&mut self, word: usize, before: u64, after: u64);
    fn accounting(&mut self) -> (&mut usize, &mut usize);
}

#[inline]
pub(super) fn refill_frame(
    backend: &mut impl RefillBackend,
    word: usize,
    used: u64,
    bit: usize,
) -> Option<(usize, u64)> {
    let frame = word * 64 + bit;
    if !backend.try_mark_cached(frame) {
        return None;
    }
    let after = used | (1_u64 << bit);
    backend.mark_used(word, used, after);
    let (free_frames, next_hint) = backend.accounting();
    *free_frames -= 1;
    *next_hint = frame + 1;
    Some((frame, after))
}
