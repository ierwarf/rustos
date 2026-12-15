//! Kani proofs over the verbatim app-buffer aperture verification and physical
//! bounds arithmetic (`kernel/io-manager/src/io/dvm_display/app_buffer_state.rs`).

use crate::kani_src::w3_dvm_app_buffer::{
    APP_BUFFER_APERTURE_BYTES, APP_BUFFER_PAGE_BYTES, ApertureLatch, SCRUB_CHUNK_MAX_BYTES,
    next_scrub_chunk,
};

/// For ANY verification state, optional 64-bit aperture base, offset, and
/// length, `resolve_phys` is exact: returns `Some(phys)` iff verified,
/// `len != 0`, `offset + len <= 512 MiB`, `aperture_base = Some(base)`, and
/// `[phys, phys + len)` lies strictly in `u64` without overflow.
#[kani::proof]
fn w3_dvm_app_buffer_resolve_phys_is_exact_and_overflow_free() {
    let verified: bool = kani::any();
    let has_base: bool = kani::any();
    let base: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();

    let latch = ApertureLatch::new();
    if verified {
        // Use a known valid base to flip the one-way latch, then test arbitrary bases below.
        assert!(latch.try_verify(0x1_2000_0000, false, true));
    }
    let aperture_base = if has_base { Some(base) } else { None };
    let res = latch.resolve_phys(aperture_base, offset, len);

    let exact_end = u128::from(offset) + u128::from(len);
    let exact_phys = u128::from(base) + u128::from(offset);
    let exact_phys_end = exact_phys + u128::from(len);
    let should_accept = verified
        && has_base
        && len != 0
        && exact_end <= u128::from(APP_BUFFER_APERTURE_BYTES)
        && exact_phys_end <= u128::from(u64::MAX);

    match res {
        Some(phys) => {
            kani::cover!(offset != 0 && len > 4096);
            assert!(should_accept);
            assert!(u128::from(phys) == exact_phys);
            assert!(phys.checked_add(len).is_some());
            assert!(u128::from(phys) + u128::from(len) <= u128::from(base) + u128::from(APP_BUFFER_APERTURE_BYTES));
        }
        None => {
            kani::cover!(!verified && has_base && len == 4096 && offset == 0);
            kani::cover!(verified && has_base && len == 0);
            kani::cover!(verified && has_base && exact_end > u128::from(APP_BUFFER_APERTURE_BYTES));
            kani::cover!(verified && has_base && exact_end <= u128::from(APP_BUFFER_APERTURE_BYTES) && exact_phys_end > u128::from(u64::MAX));
            assert!(!should_accept);
        }
    }
}

/// Any base admitted by `ApertureLatch::is_valid_base` is page-aligned and
/// non-wrapping across the entire 512 MiB aperture, so every in-bounds
/// `(offset, len)` resolves without overflow.
#[kani::proof]
fn w3_dvm_app_buffer_valid_base_covers_full_aperture_without_wrap() {
    let base: u64 = kani::any();
    let overlaps: bool = kani::any();
    let exact_pmem: bool = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();

    let latch = ApertureLatch::new();
    let ok = latch.try_verify(base, overlaps, exact_pmem);
    if ok {
        kani::cover!(base >= 0x1_2000_0000);
        assert!(!overlaps && exact_pmem);
        assert!(base % APP_BUFFER_PAGE_BYTES == 0);
        assert!(base.checked_add(APP_BUFFER_APERTURE_BYTES).is_some());
        if len != 0 && offset.checked_add(len).is_some_and(|e| e <= APP_BUFFER_APERTURE_BYTES) {
            let phys = latch.resolve_phys(Some(base), offset, len);
            assert!(phys == Some(base + offset));
            assert!(phys.unwrap().checked_add(len).is_some());
        }
    } else {
        kani::cover!(base % APP_BUFFER_PAGE_BYTES != 0);
        kani::cover!(base.checked_add(APP_BUFFER_APERTURE_BYTES).is_none());
        assert!(!latch.is_verified());
        assert!(latch.resolve_phys(Some(base), offset, len).is_none());
    }
}

/// `next_scrub_chunk` strictly progresses for any `done < len`, caps chunks at
/// `SCRUB_CHUNK_MAX_BYTES`, never overflows `done + chunk`, and terminates at `done >= len`.
#[kani::proof]
fn w3_dvm_app_buffer_next_scrub_chunk_bounds_and_progresses() {
    let done: u64 = kani::any();
    let len: u64 = kani::any();
    match next_scrub_chunk(done, len) {
        Some(chunk) => {
            kani::cover!(chunk == SCRUB_CHUNK_MAX_BYTES);
            kani::cover!(chunk < SCRUB_CHUNK_MAX_BYTES && done > 0);
            assert!(done < len);
            assert!(chunk != 0);
            assert!(chunk <= SCRUB_CHUNK_MAX_BYTES);
            assert!(done.checked_add(chunk).is_some_and(|next| next <= len));
        }
        None => {
            kani::cover!(done == len);
            kani::cover!(done > len);
            assert!(done >= len);
        }
    }
}
