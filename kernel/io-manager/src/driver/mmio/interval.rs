//! Pure interval arithmetic of the device-mapping registry.
//!
//! - **Owner:** `driver::mmio` owns the registry and the page tables; this module
//!   owns only the decisions about physical byte ranges, the pages they touch,
//!   and the sorted direct-map override table.
//! - **Boundary:** Physical addresses and sizes from enumerated devices, still
//!   untrusted: every sum is checked and an overflow is treated as an overlap.
//! - **Lifecycle:** Evaluated under the registry lock; nothing persists here.
//! - **Concurrency:** None; the caller holds `MMIO_REGISTRY`.
//! - **Failure:** Overflow and unrepresentable page counts yield `None` or
//!   "overlaps", never a smaller range than the caller asked for.
//! - **Forbidden:** Global state, allocation, and page-table access.
//! - **Evidence:** `b_mmio_*` Kani proofs in `formal/ring-proofs.d` and the MMIO
//!   unit tests.

pub(super) const PAGE_4KIB: u64 = 4096;
pub(super) const WINDOW_PAGE_BYTES: u64 = 2 * 1024 * 1024;

/// One temporary cache-mode override of a run of direct-map pages. `F` is the
/// page-table flag type that must be restored; the interval logic never reads it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirectMapOverrideInterval<F> {
    pub(super) phys_page_base: u64,
    pub(super) page_count: usize,
    pub(super) original_cache_flags: F,
}

/// The 4 KiB pages `[phys_start, phys_start + size)` touches in the direct map:
/// `(page_base, page_count)`, or `None` when the range wraps or leaves the map.
pub(super) fn direct_map_page_span(phys_start: u64, size: usize) -> Option<(u64, usize)> {
    let last = phys_start.checked_add(size.saturating_sub(1) as u64)?;
    if last >= crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT {
        return None;
    }

    let page_base = align_down(phys_start, PAGE_4KIB);
    let page_end = align_up(last.checked_add(1)?, PAGE_4KIB)?;
    let page_count = ((page_end - page_base) / PAGE_4KIB) as usize;
    Some((page_base, page_count))
}

pub(super) fn direct_map_interval_end(phys_page_base: u64, page_count: usize) -> Option<u64> {
    let byte_len = u64::try_from(page_count).ok()?.checked_mul(PAGE_4KIB)?;
    phys_page_base.checked_add(byte_len)
}

/// Where a new interval would be inserted into the table sorted by base, or
/// `None` when it duplicates a base, overlaps a neighbour, or cannot be
/// represented.
pub(super) fn direct_map_override_insert_index<F>(
    overrides: &[DirectMapOverrideInterval<F>],
    page_base: u64,
    page_count: usize,
) -> Option<usize> {
    let page_end = direct_map_interval_end(page_base, page_count)?;
    let insert_index =
        match overrides.binary_search_by_key(&page_base, |entry| entry.phys_page_base) {
            Ok(_) => return None,
            Err(index) => index,
        };
    if let Some(prev) = insert_index
        .checked_sub(1)
        .and_then(|index| overrides.get(index))
    {
        let prev_end = direct_map_interval_end(prev.phys_page_base, prev.page_count)?;
        if prev_end > page_base {
            return None;
        }
    }
    if let Some(next) = overrides.get(insert_index)
        && page_end > next.phys_page_base
    {
        return None;
    }
    Some(insert_index)
}

pub(super) fn find_direct_map_override<F: Copy>(
    overrides: &[DirectMapOverrideInterval<F>],
    page_base: u64,
    page_count: usize,
) -> Option<(usize, DirectMapOverrideInterval<F>)> {
    if page_count == 0 {
        return None;
    }
    let index = overrides
        .binary_search_by_key(&page_base, |entry| entry.phys_page_base)
        .ok()?;
    let entry = overrides[index];
    (entry.page_count == page_count).then_some((index, entry))
}

pub(super) fn physical_ranges_overlap(
    left_start: u64,
    left_size: usize,
    right_start: u64,
    right_size: usize,
) -> bool {
    if left_size == 0 || right_size == 0 {
        return false;
    }
    let Some(left_end) = left_start.checked_add(left_size as u64) else {
        return true;
    };
    let Some(right_end) = right_start.checked_add(right_size as u64) else {
        return true;
    };
    left_start < right_end && right_start < left_end
}

pub(super) fn physical_pages_overlap(
    left_start: u64,
    left_size: usize,
    right_start: u64,
    right_size: usize,
) -> bool {
    if left_size == 0 || right_size == 0 {
        return false;
    }
    let Some(left_last) = left_start.checked_add((left_size - 1) as u64) else {
        return true;
    };
    let Some(right_last) = right_start.checked_add((right_size - 1) as u64) else {
        return true;
    };
    // The high MMIO window maps 2 MiB leaves, unlike the direct map's
    // potentially split 4 KiB leaves. Enforce the wider actual alias span.
    let granularity = if left_start >= crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT
        || right_start >= crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT
    {
        WINDOW_PAGE_BYTES
    } else {
        PAGE_4KIB
    };
    align_down(left_start, granularity) <= align_down(right_last, granularity)
        && align_down(right_start, granularity) <= align_down(left_last, granularity)
}

pub(super) const fn physical_range_straddles_direct_map_limit(
    start: u64,
    end_exclusive: u64,
) -> bool {
    start < crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT
        && end_exclusive > crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT
}

pub(super) fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value & !(align - 1)
}

pub(super) fn align_up(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    value
        .checked_add(align - 1)
        .map(|aligned| aligned & !(align - 1))
}
