//! Kani harnesses over verbatim untrusted Multiboot2 tag walker, alignment,
//! entry stride, and memory-region bounds (`kernel/nucleus-core/src/multiboot2_walk.rs`).

use crate::kani_src::w3_hal_multiboot2::{
    MB2_HEADER_BYTES, MB2_MIN_TOTAL_SIZE, MB2_TAG_ALIGN, MB2_TAG_END, MB2_TAG_HEADER_BYTES,
    PAGE_SIZE, TagStep, align_up_8, align_up_page, efi_range_valid, multiboot_range_pages,
    step_entry, step_tag, walk_tags_slice,
};

/// `align_up_8` and `align_up_page` never wrap, are idempotent, produce aligned
/// results `>= value`, and return `None` iff the exact aligned result exceeds `MAX`.
#[kani::proof]
fn w3_hal_mb2_align_up_never_wraps_and_is_exact() {
    let v: usize = kani::any();
    match align_up_8(v) {
        Some(aligned) => {
            assert!(aligned >= v);
            assert!(aligned - v < MB2_TAG_ALIGN);
            assert!(aligned & (MB2_TAG_ALIGN - 1) == 0);
            assert!(align_up_8(aligned) == Some(aligned));
            kani::cover!(aligned > v);
            kani::cover!(aligned == v);
        }
        None => {
            assert!(v > usize::MAX - (MB2_TAG_ALIGN - 1));
            kani::cover!(true);
        }
    }

    let p: u64 = kani::any();
    match align_up_page(p) {
        Some(aligned) => {
            assert!(aligned >= p);
            assert!(aligned - p < PAGE_SIZE);
            assert!(aligned & (PAGE_SIZE - 1) == 0);
            assert!(align_up_page(aligned) == Some(aligned));
            kani::cover!(aligned > p);
        }
        None => {
            assert!(p > u64::MAX - (PAGE_SIZE - 1));
            kani::cover!(true);
        }
    }
}

/// `step_tag` over ANY symbolic `(offset, total_size, ty, size)`:
/// - rejects out-of-bounds headers, `size < 8`, `offset + size > total_size`,
///   or overflowing alignment;
/// - stops on `MB2_TAG_END`;
/// - on `TagStep::Tag(t)`, strictly advances `next_offset >= offset + 8` with
///   8-byte alignment and no wrap, keeping `[t.offset, t.offset + t.size)` inside
///   `[0, total_size)`.
#[kani::proof]
fn w3_hal_mb2_step_tag_enforces_bounds_and_strict_progress() {
    let offset: usize = kani::any();
    let total_size: usize = kani::any();
    let ty: u32 = kani::any();
    let size: u32 = kani::any();

    match step_tag(offset, total_size, ty, size) {
        TagStep::End => {
            assert!(ty == MB2_TAG_END);
            assert!(offset.checked_add(MB2_TAG_HEADER_BYTES).is_some_and(|e| e <= total_size));
            kani::cover!(true);
        }
        TagStep::Invalid => {
            kani::cover!(ty != MB2_TAG_END && (size as usize) < MB2_TAG_HEADER_BYTES);
            kani::cover!(ty != MB2_TAG_END && offset.checked_add(size as usize).is_none());
            kani::cover!(
                ty != MB2_TAG_END
                    && (size as usize) >= MB2_TAG_HEADER_BYTES
                    && offset.checked_add(size as usize).is_some_and(|e| e > total_size)
            );
        }
        TagStep::Tag(t) => {
            assert!(t.offset == offset);
            assert!(t.ty == ty && ty != MB2_TAG_END);
            assert!(t.size == size as usize);
            assert!(t.size >= MB2_TAG_HEADER_BYTES);
            let tag_end = t.offset.checked_add(t.size).unwrap();
            assert!(tag_end <= total_size);
            assert!(t.next_offset >= tag_end);
            assert!(t.next_offset >= t.offset + MB2_TAG_HEADER_BYTES);
            assert!(t.next_offset > t.offset);
            assert!(t.next_offset & (MB2_TAG_ALIGN - 1) == 0);
            kani::cover!(t.size > MB2_TAG_HEADER_BYTES && (t.size & 7) != 0);
        }
    }
}

/// Over ANY arbitrary 48-byte untrusted bootloader buffer and slice length,
/// `walk_tags_slice` never reads out of bounds, terminates in at most 5 tags,
/// strictly increases tag offsets, and yields only tags wholly inside
/// `[8, total_size)`.
#[kani::proof]
#[kani::unwind(8)]
fn w3_hal_mb2_walk_tags_slice_terminates_in_bounds_on_arbitrary_bytes() {
    let raw: [u8; 48] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 48);
    let slice = &raw[..len];

    let mut visited: usize = 0;
    let mut prev_end: usize = MB2_HEADER_BYTES;
    let total_size = if len >= 4 {
        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize
    } else {
        0
    };

    let ok = walk_tags_slice(slice, |tag| {
        assert!(total_size >= MB2_MIN_TOTAL_SIZE && total_size <= len);
        assert!(tag.offset >= prev_end);
        assert!(tag.offset & (MB2_TAG_ALIGN - 1) == 0);
        assert!(tag.size >= MB2_TAG_HEADER_BYTES);
        assert!(tag.offset + tag.size <= total_size);
        assert!(tag.next_offset >= tag.offset + tag.size);
        prev_end = tag.next_offset;
        visited += 1;
        true
    });

    assert!(visited <= 5);
    kani::cover!(ok && visited >= 2);
    kani::cover!(!ok && len >= MB2_MIN_TOTAL_SIZE);
}

/// Entry-stride stepping (`step_entry`) never wraps or exceeds `tag_size`, and
/// `multiboot_range_pages` / `efi_range_valid` admit only non-empty,
/// page-aligned physical regions whose end address never overflows `u64`.
#[kani::proof]
fn w3_hal_mb2_entry_stride_and_region_bounds_never_overflow() {
    let offset: usize = kani::any();
    let tag_size: usize = kani::any();
    let stride: usize = kani::any();
    let min_stride: usize = kani::any();
    match step_entry(offset, tag_size, stride, min_stride) {
        Some(next) => {
            assert!(min_stride > 0 && stride >= min_stride);
            assert!(next > offset);
            assert!(next - offset == stride);
            assert!(next <= tag_size);
            kani::cover!(stride > min_stride);
        }
        None => {
            assert!(
                min_stride == 0
                    || stride < min_stride
                    || offset.checked_add(stride).is_none_or(|n| n > tag_size)
            );
            kani::cover!(stride == 0);
        }
    }

    let phys_start: u64 = kani::any();
    let len: u64 = kani::any();
    if let Some((aligned_start, pages)) = multiboot_range_pages(phys_start, len) {
        assert!(aligned_start >= phys_start);
        assert!(aligned_start & (PAGE_SIZE - 1) == 0);
        assert!(pages > 0);
        let bytes = pages.checked_mul(PAGE_SIZE).unwrap();
        let aligned_end = aligned_start.checked_add(bytes).unwrap();
        assert!(aligned_end <= phys_start.checked_add(len).unwrap());
        kani::cover!((phys_start & (PAGE_SIZE - 1)) != 0);
    }

    let efi_start: u64 = kani::any();
    let efi_pages: u64 = kani::any();
    if efi_range_valid(efi_start, efi_pages) {
        assert!(efi_pages > 0);
        assert!(efi_start & (PAGE_SIZE - 1) == 0);
        assert!(efi_pages.checked_mul(PAGE_SIZE).and_then(|b| efi_start.checked_add(b)).is_some());
        kani::cover!(true);
    } else {
        kani::cover!(efi_pages > 0 && (efi_start & (PAGE_SIZE - 1)) == 0);
    }
}
