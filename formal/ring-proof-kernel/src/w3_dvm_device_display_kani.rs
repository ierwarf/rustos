//! Kani proofs over the verbatim display device geometry, present-rect,
//! user-mapping, external PRIME source, and format checks
//! (`kernel/io-manager/src/io/device/display_bounds.rs`).

use crate::kani_src::w3_dvm_device_display::{
    MAX_RENDER_DIMENSION, MAX_RENDER_SOURCES, PAGE_BYTES, PIXEL_FORMAT_BGRA8888,
    PIXEL_FORMAT_BGRX8888, PIXEL_FORMAT_RGBA8888, PIXEL_FORMAT_RGBX8888, PresentRect,
    RENDER_HEADER_BYTES, RENDER_SOURCE_BYTES, align_up_page, external_source_batch_span,
    external_source_required_bytes, prime_scanout_format_matches, surface_frame_and_mapping_len,
    user_array_byte_len, user_mapping_covers_surface, validate_present_rect,
};

/// For ANY 32-bit surface dimensions and stride across bytes-per-pixel values
/// `{0, 1, 2, 3, 4, 8}` (covering BGRA8888=4 and edge values), plus arbitrary
/// 64-bit region start and page count, `surface_frame_and_mapping_len` and
/// `user_mapping_covers_surface` never overflow and guarantee non-empty
/// page-aligned framebuffer coverage.
#[kani::proof]
fn w3_dvm_device_display_surface_geometry_and_mapping_bounds() {
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let stride_bytes: u32 = kani::any();
    let bpp_sel: u8 = kani::any();
    kani::assume(bpp_sel < 6);
    let bpp: u32 = match bpp_sel {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        _ => 8,
    };
    let region_start: u64 = kani::any();
    let page_count: usize = kani::any();

    match surface_frame_and_mapping_len(width, height, stride_bytes, bpp) {
        Some((frame_len, mapping_len)) => {
            kani::cover!(width == 1600 && height == 900 && bpp == 4);
            kani::cover!(frame_len % PAGE_BYTES != 0);
            assert!(width != 0 && height != 0 && bpp != 0);
            let min_row = u64::from(width) * u64::from(bpp);
            assert!(u64::from(stride_bytes) >= min_row);
            assert!(frame_len >= u64::from(stride_bytes));
            assert!(frame_len >= min_row);
            assert!(mapping_len >= frame_len);
            assert!(mapping_len % PAGE_BYTES == 0);
            assert!(mapping_len - frame_len < PAGE_BYTES);
            assert!(align_up_page(frame_len) == Some(mapping_len));

            if user_mapping_covers_surface(region_start, page_count, mapping_len) {
                kani::cover!(region_start != 0 && page_count > 1);
                let exact_mapped = (page_count as u64).checked_mul(PAGE_BYTES);
                assert!(exact_mapped.is_some_and(|m| m >= mapping_len));
                assert!(region_start.checked_add(mapping_len).is_some());
            } else {
                kani::cover!(true);
            }
        }
        None => {
            kani::cover!(width == 0 || height == 0 || bpp == 0);
            kani::cover!(width != 0 && bpp != 0 && u64::from(stride_bytes) < u64::from(width) * u64::from(bpp));
            assert!(!user_mapping_covers_surface(region_start, page_count, 0));
        }
    }
}

/// Any non-empty present rectangle admitted by `validate_present_rect` against
/// a valid framebuffer (full 32/64-bit coordinates across representative
/// production and edge strides `{4, 16, 1024, 6400, 7168, 32768}` and bpp
/// `{1, 2, 4, 8}`) lies strictly inside `(surface_width, surface_height)` and
/// every pixel byte `[first_byte, last_byte_end)` fits inside `frame_len <= mapping_len`.
#[kani::proof]
fn w3_dvm_device_display_present_rect_fits_inside_framebuffer_bytes() {
    let surface_width: u32 = kani::any();
    let surface_height: u32 = kani::any();
    let stride_sel: u8 = kani::any();
    kani::assume(stride_sel < 6);
    let stride_bytes: u32 = match stride_sel {
        0 => 4,
        1 => 16,
        2 => 1024,
        3 => 6400,
        4 => 7168,
        _ => 32768,
    };
    let bpp_sel: u8 = kani::any();
    kani::assume(bpp_sel < 4);
    let bpp: u32 = match bpp_sel {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let Some((frame_len, mapping_len)) =
        surface_frame_and_mapping_len(surface_width, surface_height, stride_bytes, bpp)
    else {
        return;
    };

    let x: usize = kani::any();
    let y: usize = kani::any();
    let width: usize = kani::any();
    let height: usize = kani::any();

    match validate_present_rect(x, y, width, height, surface_width, surface_height) {
        PresentRect::Empty => {
            kani::cover!(width == 0 || height == 0);
            assert!(width == 0 || height == 0);
        }
        PresentRect::Valid { x_end, y_end } => {
            kani::cover!(x > 0 && y > 0 && width > 1 && height > 1);
            assert!(width != 0 && height != 0);
            assert!(x < surface_width as usize && y < surface_height as usize);
            assert!(x_end == x + width && x_end <= surface_width as usize);
            assert!(y_end == y + height && y_end <= surface_height as usize);
            let first_byte = u64::from(y as u32) * u64::from(stride_bytes)
                + u64::from(x as u32) * u64::from(bpp);
            let last_byte_end = u64::from((y_end - 1) as u32) * u64::from(stride_bytes)
                + u64::from(x_end as u32) * u64::from(bpp);
            assert!(first_byte < last_byte_end);
            assert!(last_byte_end <= frame_len);
            assert!(last_byte_end <= mapping_len);
        }
        PresentRect::Invalid => {
            kani::cover!(width != 0 && height != 0);
            assert!(width != 0 && height != 0);
            assert!(
                x.checked_add(width).is_none_or(|e| e > surface_width as usize)
                    || y.checked_add(height).is_none_or(|e| e > surface_height as usize)
            );
        }
    }
}

/// External PRIME source byte requirements, batch-slot slice bounds, user
/// array pointer/count bounds, and virgl-to-scanout pixel-format isolation.
#[kani::proof]
fn w3_dvm_device_display_external_source_and_format_isolation() {
    // 1. External source required backing bytes (width/height bounded <= 8192 by validator).
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let stride_bytes: u32 = kani::any();
    match external_source_required_bytes(width, height, stride_bytes) {
        Some(req) => {
            kani::cover!(height > 1 && u64::from(stride_bytes) > u64::from(width) * 4);
            assert!(width >= 1 && width <= MAX_RENDER_DIMENSION);
            assert!(height >= 1 && height <= MAX_RENDER_DIMENSION);
            assert!(stride_bytes % 4 == 0);
            assert!(u64::from(stride_bytes) >= u64::from(width) * 4);
            // req = (height - 1) * stride_bytes + width * 4 <= (height - 1) * stride_bytes + stride_bytes = height * stride_bytes
            let slack = u64::from(stride_bytes) - u64::from(width) * 4;
            assert!(req != 0);
            assert!(req >= u64::from(width) * 4);
            assert!(req.checked_add(slack).is_some());
        }
        None => {
            kani::cover!(width == 0 || width > MAX_RENDER_DIMENSION);
        }
    }

    // 2. External source slice inside encoded render batch.
    let source_index: u32 = kani::any();
    let source_count: u32 = kani::any();
    let batch_len: usize = kani::any();
    match external_source_batch_span(source_index, source_count, batch_len) {
        Some((start, end)) => {
            kani::cover!(source_index >= 1 && source_index < MAX_RENDER_SOURCES);
            assert!(source_index >= 1 && source_index < source_count);
            assert!(source_count <= MAX_RENDER_SOURCES);
            assert!(start >= RENDER_HEADER_BYTES + RENDER_SOURCE_BYTES);
            assert!(end - start == RENDER_SOURCE_BYTES);
            assert!(end <= batch_len);
        }
        None => {
            kani::cover!(source_index == 0);
        }
    }

    // 3. User array pointer/count byte-length validation (for damage=16B and ext_source=32B).
    let ptr: u64 = kani::any();
    let count: usize = kani::any();
    let is_ext: bool = kani::any();
    let (elem_size, max_count) = if is_ext { (32usize, 8usize) } else { (16usize, 64usize) };
    match user_array_byte_len(ptr, count, elem_size, max_count) {
        Some(bytes) => {
            kani::cover!(count > 0 && ptr != 0);
            assert!(count <= max_count);
            assert!((count != 0) == (ptr != 0));
            assert!(bytes == count * elem_size);
            assert!(ptr.checked_add(bytes as u64).is_some());
        }
        None => {
            kani::cover!(count > max_count);
        }
    }

    // 4. Virgl format isolation: BGR vs RGB never cross, BGRA/RGBA never accept X-only formats.
    let virgl_fmt: u32 = kani::any();
    let bgra = prime_scanout_format_matches(virgl_fmt, PIXEL_FORMAT_BGRA8888);
    let bgrx = prime_scanout_format_matches(virgl_fmt, PIXEL_FORMAT_BGRX8888);
    let rgba = prime_scanout_format_matches(virgl_fmt, PIXEL_FORMAT_RGBA8888);
    let rgbx = prime_scanout_format_matches(virgl_fmt, PIXEL_FORMAT_RGBX8888);
    // Disjoint R/B lane families.
    assert!(!(bgrx && rgbx));
    // Alpha-preserving formats are strict subsets of their X-counterparts.
    assert!(!bgra || bgrx);
    assert!(!rgba || rgbx);
    // Unknown scanout format always rejected.
    let other_fmt: u32 = kani::any();
    kani::assume(
        other_fmt != PIXEL_FORMAT_BGRA8888
            && other_fmt != PIXEL_FORMAT_BGRX8888
            && other_fmt != PIXEL_FORMAT_RGBA8888
            && other_fmt != PIXEL_FORMAT_RGBX8888,
    );
    assert!(!prime_scanout_format_matches(virgl_fmt, other_fmt));
}
