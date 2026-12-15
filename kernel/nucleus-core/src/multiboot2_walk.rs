//! Pure core-only Multiboot2 tag walker, alignment, entry-stride, and memory
//! region bounds validation over untrusted bootloader structures.
//!
//! - **Owner:** `multiboot2` reads raw boot-information bytes from early-boot
//!   identity-mapped memory; this module owns every offset, size, alignment,
//!   and range-bounds calculation.
//! - **Boundary:** `core` only, zero `unsafe`, so Kani verifies this exact
//!   source verbatim against arbitrary symbolic untrusted inputs.

pub const MB2_HEADER_BYTES: usize = 8;
pub const MB2_MIN_TOTAL_SIZE: usize = 16;
pub const MB2_TAG_HEADER_BYTES: usize = 8;
pub const MB2_TAG_ALIGN: usize = 8;
pub const MB2_TAG_END: u32 = 0;
pub const PAGE_SIZE: u64 = 4096;

/// Aligns `value` up to an 8-byte boundary without wrapping.
#[inline]
pub const fn align_up_8(value: usize) -> Option<usize> {
    match value.checked_add(MB2_TAG_ALIGN - 1) {
        Some(v) => Some(v & !(MB2_TAG_ALIGN - 1)),
        None => None,
    }
}

/// Aligns `value` up to a 4 KiB page boundary without wrapping.
#[inline]
pub const fn align_up_page(value: u64) -> Option<u64> {
    match value.checked_add(PAGE_SIZE - 1) {
        Some(v) => Some(v & !(PAGE_SIZE - 1)),
        None => None,
    }
}

/// Returns `true` iff an 8-byte tag header at `offset` lies wholly inside
/// `[0, total_size)` without addition overflow.
#[inline]
pub const fn tag_header_in_bounds(offset: usize, total_size: usize) -> bool {
    match offset.checked_add(MB2_TAG_HEADER_BYTES) {
        Some(hdr_end) => hdr_end <= total_size,
        None => false,
    }
}

/// Bounds of one validated Multiboot2 tag inside `[0, total_size)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatedTag {
    pub offset: usize,
    pub ty: u32,
    pub size: usize,
    pub next_offset: usize,
}

/// Result of validating one raw Multiboot2 tag header `(ty, size)` at `offset`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TagStep {
    End,
    Tag(ValidatedTag),
    Invalid,
}

/// Validates one raw Multiboot2 tag header at `offset` inside a structure of
/// `total_size` bytes and computes the 8-byte-aligned offset of the next tag.
///
/// Guarantees for `TagStep::Tag(t)`:
/// - `t.size >= 8`
/// - `t.offset + t.size <= total_size` (no overflow)
/// - `t.next_offset >= t.offset + t.size >= t.offset + 8 > t.offset` (strict
///   forward progress, 8-byte aligned, no wrap)
pub const fn step_tag(offset: usize, total_size: usize, ty: u32, size: u32) -> TagStep {
    if !tag_header_in_bounds(offset, total_size) {
        return TagStep::Invalid;
    }
    if ty == MB2_TAG_END {
        return TagStep::End;
    }
    let size = size as usize;
    if size < MB2_TAG_HEADER_BYTES {
        return TagStep::Invalid;
    }
    let Some(tag_end) = offset.checked_add(size) else {
        return TagStep::Invalid;
    };
    if tag_end > total_size {
        return TagStep::Invalid;
    }
    let Some(next_offset) = align_up_8(tag_end) else {
        return TagStep::Invalid;
    };
    TagStep::Tag(ValidatedTag {
        offset,
        ty,
        size,
        next_offset,
    })
}

/// Walks tags inside a Multiboot2 structure of `total_size` bytes using
/// `read_header(offset)` to fetch `(ty, size)`.
///
/// `read_header` is only ever called with `offset` satisfying
/// `offset + 8 <= total_size`. `on_tag` returns `true` to continue walking or
/// `false` to stop early. Returns `false` if a malformed tag is encountered.
pub fn walk_tags_with(
    total_size: usize,
    mut read_header: impl FnMut(usize) -> (u32, u32),
    mut on_tag: impl FnMut(ValidatedTag) -> bool,
) -> bool {
    if total_size < MB2_MIN_TOTAL_SIZE {
        return false;
    }
    let mut offset = MB2_HEADER_BYTES;
    while tag_header_in_bounds(offset, total_size) {
        let (ty, size) = read_header(offset);
        match step_tag(offset, total_size, ty, size) {
            TagStep::End => return true,
            TagStep::Invalid => return false,
            TagStep::Tag(tag) => {
                if !on_tag(tag) {
                    return true;
                }
                offset = tag.next_offset;
            }
        }
    }
    true
}

/// Walks tags inside an untrusted byte slice whose leading `u32` is
/// `total_size`. Never panics or reads past `min(total_size, buf.len())`.
// TEST-HARNESS: exercise walk_tags_with using bounded bytes instead of a physical pointer.
#[allow(dead_code)]
pub fn walk_tags_slice(buf: &[u8], on_tag: impl FnMut(ValidatedTag) -> bool) -> bool {
    if buf.len() < MB2_MIN_TOTAL_SIZE {
        return false;
    }
    let total_size = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if total_size < MB2_MIN_TOTAL_SIZE || total_size > buf.len() {
        return false;
    }
    walk_tags_with(
        total_size,
        |offset| {
            let ty = u32::from_le_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            let size = u32::from_le_bytes([
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            (ty, size)
        },
        on_tag,
    )
}

/// Validates one fixed-stride entry at `offset` inside a tag of `tag_size`
/// bytes and returns the next entry offset (`offset + stride`), or `None` if
/// `stride < min_stride` (or `min_stride == 0`) or the entry exceeds `tag_size`.
#[inline]
pub const fn step_entry(
    offset: usize,
    tag_size: usize,
    stride: usize,
    min_stride: usize,
) -> Option<usize> {
    if min_stride == 0 || stride < min_stride {
        return None;
    }
    match offset.checked_add(stride) {
        Some(next) if next <= tag_size => Some(next),
        _ => None,
    }
}

/// Rounds an arbitrary physical byte range `[phys_start, phys_start + len)`
/// inward to whole 4 KiB pages, returning `(aligned_start, page_count)`.
/// Returns `None` on empty range, overflow, or when no whole page fits inside.
pub const fn multiboot_range_pages(phys_start: u64, len: u64) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    let Some(aligned_start) = align_up_page(phys_start) else {
        return None;
    };
    let Some(end) = phys_start.checked_add(len) else {
        return None;
    };
    let aligned_end = end & !(PAGE_SIZE - 1);
    if aligned_end <= aligned_start {
        return None;
    }
    Some((aligned_start, (aligned_end - aligned_start) / PAGE_SIZE))
}

/// Validates an EFI memory descriptor's `(phys_start, page_count)` pair:
/// non-empty, page-aligned, and `phys_start + page_count * 4096` representable.
pub const fn efi_range_valid(phys_start: u64, page_count: u64) -> bool {
    if page_count == 0 || (phys_start & (PAGE_SIZE - 1)) != 0 {
        return false;
    }
    let Some(bytes) = page_count.checked_mul(PAGE_SIZE) else {
        return false;
    };
    phys_start.checked_add(bytes).is_some()
}
