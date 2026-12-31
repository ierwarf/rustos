//! Core-only framebuffer geometry, present-rectangle containment, user-mapping
//! bounds, external PRIME source layout, and scanout format checks for
//! `io::device::display`.
//!
//! - **Owner:** `io::device::display` calls every helper in this file so Kani
//!   proves the exact shipped arithmetic (`formal/ring-proofs.d/w3_dvm_device_display.tsv`).
//! - **Boundary:** Userspace ioctl requests (`x`, `y`, `width`, `height`,
//!   `stride_bytes`, `damage_count`, `external_source_count`, pointers, and
//!   pixel formats) are untrusted.
//! - **Failure:** Zero/empty dimensions, overflows, out-of-bounds rectangles,
//!   undersized mappings, and channel-swapping/alpha-inventing formats fail closed.

pub(super) const PAGE_BYTES: u64 = 4096;
pub(super) const MAX_RENDER_DIMENSION: u32 = 8_192;
pub(super) const MAX_RENDER_SOURCES: u32 = 9;
pub(super) const RENDER_HEADER_BYTES: usize = 64;
pub(super) const RENDER_SOURCE_BYTES: usize = 64;
pub(super) const PIXEL_FORMAT_BGRA8888: u32 = 1;
pub(super) const PIXEL_FORMAT_BGRX8888: u32 = 2;
pub(super) const PIXEL_FORMAT_RGBA8888: u32 = 3;
pub(super) const PIXEL_FORMAT_RGBX8888: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PresentRect {
    Empty,
    Valid { x_end: usize, y_end: usize },
    Invalid,
}

/// Round `value` up to the next 4 KiB page boundary without overflow.
pub(super) const fn align_up_page(value: u64) -> Option<u64> {
    match value.checked_add(PAGE_BYTES - 1) {
        Some(rounded) => Some(rounded & !(PAGE_BYTES - 1)),
        None => None,
    }
}

/// Validate surface geometry and compute `(frame_len, mapping_len)` where
/// `frame_len = stride_bytes * height > 0`, `stride_bytes >= width * bpp`,
/// and `mapping_len = align_up_page(frame_len) >= frame_len`.
pub(super) const fn surface_frame_and_mapping_len(
    width: u32,
    height: u32,
    stride_bytes: u32,
    bytes_per_pixel: u32,
) -> Option<(u64, u64)> {
    if width == 0 || height == 0 || bytes_per_pixel == 0 {
        return None;
    }
    let Some(min_row_bytes) = (width as u64).checked_mul(bytes_per_pixel as u64) else {
        return None;
    };
    if (stride_bytes as u64) < min_row_bytes {
        return None;
    }
    let Some(frame_len) = (stride_bytes as u64).checked_mul(height as u64) else {
        return None;
    };
    let Some(mapping_len) = align_up_page(frame_len) else {
        return None;
    };
    Some((frame_len, mapping_len))
}

/// Verify that a mapped user region `[region_start, region_start + page_count * 4096)`
/// is non-empty, covers `mapping_len` bytes, and does not wrap `u64`.
pub(super) const fn user_mapping_covers_surface(
    region_start: u64,
    region_page_count: usize,
    mapping_len: u64,
) -> bool {
    if mapping_len == 0 {
        return false;
    }
    let Some(mapped_len) = (region_page_count as u64).checked_mul(PAGE_BYTES) else {
        return false;
    };
    if mapped_len < mapping_len {
        return false;
    }
    region_start.checked_add(mapping_len).is_some()
}

/// Validate a damage/present rectangle strictly against `(surface_width, surface_height)`.
/// Zero-area rectangles are treated as an inert no-op (`PresentRect::Empty`).
pub(super) const fn validate_present_rect(
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    surface_width: u32,
    surface_height: u32,
) -> PresentRect {
    if width == 0 || height == 0 {
        return PresentRect::Empty;
    }
    let Some(x_end) = x.checked_add(width) else {
        return PresentRect::Invalid;
    };
    let Some(y_end) = y.checked_add(height) else {
        return PresentRect::Invalid;
    };
    let sw = surface_width as usize;
    let sh = surface_height as usize;
    if x >= sw || y >= sh || x_end > sw || y_end > sh {
        return PresentRect::Invalid;
    }
    PresentRect::Valid { x_end, y_end }
}

/// Validate an untrusted user pointer/count pair for an array of `elem_size`-byte
/// records and compute the exact byte length without wrapping `usize` or `u64`.
pub(super) const fn user_array_byte_len(
    ptr: u64,
    count: usize,
    elem_size: usize,
    max_count: usize,
) -> Option<usize> {
    if count > max_count || (count != 0) != (ptr != 0) {
        return None;
    }
    if count == 0 {
        return Some(0);
    }
    let Some(bytes_len) = count.checked_mul(elem_size) else {
        return None;
    };
    if ptr.checked_add(bytes_len as u64).is_none() {
        return None;
    }
    Some(bytes_len)
}

/// Validate external virgl PRIME source geometry and compute the minimum
/// backing byte length `(height - 1) * stride_bytes + width * 4`.
pub(super) const fn external_source_required_bytes(
    width: u32,
    height: u32,
    stride_bytes: u32,
) -> Option<u64> {
    if width == 0
        || height == 0
        || width > MAX_RENDER_DIMENSION
        || height > MAX_RENDER_DIMENSION
        || !stride_bytes.is_multiple_of(4)
    {
        return None;
    }
    let row_bytes = (width as u64) * 4;
    if (stride_bytes as u64) < row_bytes {
        return None;
    }
    let Some(prior_rows) = ((height - 1) as u64).checked_mul(stride_bytes as u64) else {
        return None;
    };
    prior_rows.checked_add(row_bytes)
}

/// Compute the byte range `[start, end)` inside an encoded GPU render batch
/// for external source slot `source_index` (`1..source_count`), proving it
/// never aliases the batch header or overflows `batch_len`.
pub(super) const fn external_source_batch_span(
    source_index: u32,
    source_count: u32,
    batch_len: usize,
) -> Option<(usize, usize)> {
    if source_index == 0 || source_index >= source_count || source_count > MAX_RENDER_SOURCES {
        return None;
    }
    let Some(slot_bytes) = (source_index as usize).checked_mul(RENDER_SOURCE_BYTES) else {
        return None;
    };
    let Some(start) = RENDER_HEADER_BYTES.checked_add(slot_bytes) else {
        return None;
    };
    let Some(end) = start.checked_add(RENDER_SOURCE_BYTES) else {
        return None;
    };
    if end > batch_len {
        return None;
    }
    Some((start, end))
}

/// Virgl resource format numbers from `virgl_hw.h`. An XRGB/XBGR view may
/// discard alpha, but cannot invent it or swap the red/blue byte lanes.
pub(super) const fn prime_scanout_format_matches(virgl_format: u32, pixel_format: u32) -> bool {
    match pixel_format {
        PIXEL_FORMAT_BGRA8888 => matches!(virgl_format, 1 | 100),
        PIXEL_FORMAT_BGRX8888 => matches!(virgl_format, 1 | 2 | 100 | 101),
        PIXEL_FORMAT_RGBA8888 => matches!(virgl_format, 67 | 104),
        PIXEL_FORMAT_RGBX8888 => matches!(virgl_format, 67 | 104 | 134 | 230),
        _ => false,
    }
}

/// Admitted 32-bpp linear scanout pixel formats for native byte-oriented PRIME
/// BOs (such as `amdgpu` GEM objects whose 2D geometry is supplied by Wayland
/// `zwp_linux_dmabuf_v1` and checked against `prime.size_bytes()`).
pub(super) const fn native_prime_scanout_format_valid(pixel_format: u32) -> bool {
    matches!(
        pixel_format,
        PIXEL_FORMAT_BGRA8888
            | PIXEL_FORMAT_BGRX8888
            | PIXEL_FORMAT_RGBA8888
            | PIXEL_FORMAT_RGBX8888
    )
}
