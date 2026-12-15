//! Kani harnesses for the verbatim Win32 first-fit VA search
//! (`windows/va_search.rs`).

use crate::kani_src::kfs_win32_va_search::{VaAperture, next_candidate, search_va};
use core::ops::Range;

const PAGE: u64 = 4096;
const GRANULE: u64 = 64 * 1024;
const MASK: u64 = GRANULE - 1;

/// A blocked candidate always yields a strictly progressing, aligned,
/// non-wrapping next candidate - for any oracle answer, even one that does not
/// cut the span (the progress guard turns that into a refusal).
#[kani::proof]
fn win32_va_next_candidate_is_aligned_progressing_and_never_wraps() {
    let start: u64 = kani::any();
    let len: u64 = kani::any();
    let top_down: bool = kani::any();
    let occ_start: u64 = kani::any();
    let occ_end: u64 = kani::any();
    kani::assume(start & MASK == 0);
    let occupied: Range<u64> = occ_start..occ_end;
    match next_candidate(start, len, top_down, MASK, &occupied) {
        Some(next) => {
            kani::cover!(top_down, "top-down step");
            kani::cover!(!top_down, "bottom-up step");
            assert!(next & MASK == 0);
            if top_down {
                assert!(next < start);
                assert!(next as u128 + len as u128 <= occ_start as u128);
            } else {
                assert!(next > start);
                assert!(next >= occ_end);
            }
        }
        None => {
            kani::cover!(true, "refused");
        }
    }
}

/// Whole search over a symbolic aperture with up to two oracle conflicts that
/// each cut the queried span, as the production oracle (VMA map or page table)
/// guarantees.
#[kani::proof]
#[kani::unwind(6)]
fn win32_va_search_result_is_aligned_in_aperture_and_conflict_free() {
    let user_base: u64 = kani::any();
    let user_end: u64 = kani::any();
    kani::assume(user_base % PAGE == 0 && user_end % PAGE == 0 && user_base < user_end);
    let aperture = VaAperture { user_base, user_end, page_size: PAGE, granularity: GRANULE };
    let pages: u64 = kani::any();
    kani::assume(pages <= (1 << 36));
    let len = pages * PAGE;
    let top_down: bool = kani::any();
    let conflicts_wanted: u8 = kani::any();
    kani::assume(conflicts_wanted <= 2);
    let mut seen: u8 = 0;
    let mut probed = false;
    let mut last_conflict: Option<Range<u64>> = None;
    let result = search_va::<()>(aperture, len, top_down, |start, end| {
        probed = true;
        // The span handed to the oracle is exactly one in-aperture candidate.
        assert!(start % GRANULE == 0 && end - start == len);
        assert!(start >= user_base && end <= user_end);
        if seen < conflicts_wanted {
            seen += 1;
            // A conflicting range cuts [start, end): pick any such range.
            let a: u64 = kani::any();
            let b: u64 = kani::any();
            kani::assume(a < end && b > start && a < b);
            let range = a..b;
            last_conflict = Some(range.clone());
            Ok(Some(range))
        } else {
            Ok(None)
        }
    });
    kani::cover!(len == 0, "unusable length");
    kani::cover!(result.is_some() && top_down && seen == 2, "top-down skipped two conflicts");
    kani::cover!(result.is_some() && !top_down && seen == 1, "bottom-up skipped one conflict");
    kani::cover!(result.is_some() && !top_down && seen == 2, "bottom-up skipped two conflicts");
    kani::cover!(result.is_some() && top_down && seen == 1, "top-down skipped one conflict");
    kani::cover!(result.is_some() && seen == 0, "free at first probe");
    if len == 0 {
        assert!(result.is_none() && !probed);
    } else if let Some(found) = result {
        assert!(found % GRANULE == 0);
        assert!(found >= user_base && found as u128 + len as u128 <= user_end as u128);
        // Only the oracle's "free" answer ends the search.
        assert!(seen == conflicts_wanted);
        if let Some(range) = last_conflict {
            // First-fit: the answer lies strictly beyond the last conflict in
            // the search direction.
            if top_down {
                assert!(found as u128 + len as u128 <= range.start as u128);
            } else {
                assert!(found >= range.end);
            }
        }
    }
}
