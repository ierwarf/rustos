//! First-fit virtual-address search for Win32 `NtAllocateVirtualMemory`-style
//! reservations and section views.
//!
//! Core-only so `formal/ring-proofs.d/kfs_win32_va_search.tsv` compiles this
//! exact file under Kani. The caller supplies the conflict oracle (VMA map plus
//! page tables); this file owns only the candidate arithmetic.

use core::ops::Range;

/// Aperture and granularity constants of the search.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaAperture {
    /// Lowest admitted user address.
    pub user_base: u64,
    /// One past the highest admitted user address.
    pub user_end: u64,
    /// Page size; `len` must be a non-zero multiple of it.
    pub page_size: u64,
    /// Allocation granularity (a power of two); candidates are aligned to it.
    pub granularity: u64,
}

/// Next candidate after `occupied` blocked the span `[start, start + len)`.
///
/// Every step must move strictly in the search direction: a conflict oracle
/// that returns a range which does not cut the candidate span would otherwise
/// make the caller's loop spin forever in the kernel, so such a range ends the
/// search instead.
pub fn next_candidate(
    start: u64,
    len: u64,
    top_down: bool,
    mask: u64,
    occupied: &Range<u64>,
) -> Option<u64> {
    let next = if top_down {
        occupied.start.checked_sub(len)? & !mask
    } else {
        occupied.end.checked_add(mask)? & !mask
    };
    let progressed = if top_down { next < start } else { next > start };
    progressed.then_some(next)
}

/// Searches only the admitted user aperture shared by PE startup and Win32 VM.
/// A conflict names an occupied range intersecting the candidate. Skipping
/// past it preserves first-fit in either direction without probing unmappable
/// or already reserved space one allocation granule at a time.
pub fn search_va<E>(
    aperture: VaAperture,
    len: u64,
    top_down: bool,
    mut conflict: impl FnMut(u64, u64) -> Result<Option<Range<u64>>, E>,
) -> Option<u64> {
    if len == 0 || !len.is_multiple_of(aperture.page_size) {
        return None;
    }
    let mask = aperture.granularity - 1;
    let lowest = aperture.user_base.checked_add(mask)? & !mask;
    let highest = aperture.user_end.checked_sub(len)? & !mask;
    let mut start = if top_down { highest } else { lowest };
    while (lowest..=highest).contains(&start) {
        let Some(occupied) = conflict(start, start + len).ok()? else {
            return Some(start);
        };
        start = next_candidate(start, len, top_down, mask, &occupied)?;
    }
    None
}
