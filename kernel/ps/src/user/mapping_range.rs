//! Range arithmetic for the per-process external mapping records (shared
//! memfd/region, DMA-BUF, GPU pool, fixed physical window, display surface).
//!
//! - **Owner:** `process_state.rs` uses these for every overlap query and for
//!   the split performed by munmap/mprotect on a record.  The file depends only
//!   on `core` so `formal/ring-proofs.d/kload_mapping_range.tsv` proves the
//!   shipped code.
//! - **Convention:** every range is half-open `[start, end)` and **every**
//!   overlap result is `(start, end)`, never `(start, len)`.  A `(start, len)`
//!   result for one record kind and `(start, end)` for another made
//!   `external_physical_overlap_segments` return a length where
//!   `unmap_present_user_pages_with_external_at` expected an end.
//! - **Forbidden:** unchecked `start + len` on a record (saturate via
//!   [`end_of`]) and arithmetic on a non-overlapping pair.

/// End of a record, saturating so a corrupt `(start, len)` cannot wrap below
/// its start.
pub(crate) const fn end_of(start: u64, len: u64) -> u64 {
    start.saturating_add(len)
}

/// Intersection of a record `[mapping_start, mapping_end)` with the request
/// `[requested_start, requested_end)` as `(start, end)`, or `None` when empty.
pub(crate) fn overlap_segment(
    mapping_start: u64,
    mapping_end: u64,
    requested_start: u64,
    requested_end: u64,
) -> Option<(u64, u64)> {
    let overlap_start = mapping_start.max(requested_start);
    let overlap_end = mapping_end.min(requested_end);
    if overlap_start >= overlap_end {
        return None;
    }
    Some((overlap_start, overlap_end))
}

/// The pieces left when `[remove_start, remove_end)` is cut out of the record
/// `[start, end)`.  `delta` is the distance from the record start to the piece
/// start (the amount a backing offset advances).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Split {
    /// Piece kept below the cut: starts at the record start.
    pub(crate) left_len: Option<u64>,
    /// The cut itself, as `(start, len, delta)`.
    pub(crate) middle: (u64, u64, u64),
    /// Piece kept above the cut: starts at `remove_end`, as `(len, delta)`.
    pub(crate) right: Option<(u64, u64)>,
}

/// `None` when the request does not overlap the record (nothing to cut).
pub(crate) fn split_around(
    start: u64,
    end: u64,
    remove_start: u64,
    remove_end: u64,
) -> Option<Split> {
    let (mid_start, mid_end) = overlap_segment(start, end, remove_start, remove_end)?;
    let left_len = if remove_start > start {
        Some(remove_start - start)
    } else {
        None
    };
    let right = if remove_end < end {
        Some((end - remove_end, remove_end - start))
    } else {
        None
    };
    Some(Split {
        left_len,
        middle: (mid_start, mid_end - mid_start, mid_start - start),
        right,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_is_start_end_not_start_len() {
        // Regression: `(start, len)` was handed to a consumer that wanted `end`.
        assert_eq!(overlap_segment(0x1000, 0x3000, 0x2000, 0x4000), Some((0x2000, 0x3000)));
        assert_eq!(overlap_segment(0x1000, 0x2000, 0x2000, 0x4000), None);
    }

    #[test]
    fn middle_cut_leaves_two_pieces_with_advancing_offsets() {
        let s = split_around(0x1000, 0x5000, 0x2000, 0x3000).unwrap();
        assert_eq!(s.left_len, Some(0x1000));
        assert_eq!(s.middle, (0x2000, 0x1000, 0x1000));
        assert_eq!(s.right, Some((0x2000, 0x2000)));
        assert_eq!(split_around(0x1000, 0x2000, 0x2000, 0x3000), None);
    }
}
