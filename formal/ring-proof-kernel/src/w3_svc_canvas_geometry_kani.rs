//! Kani harnesses over `services/uiserver/src/canvas_geometry.rs`.

use crate::kani_src::w3_svc_canvas_geometry::{
    blit_row_span, cursor_dirty_rect, div255_round, fragment_target_geometry,
    sanitized_surface_geometry, Rect,
};

#[kani::proof]
fn w3_svc_canvas_rect_intersect_and_union_are_exact() {
    let a = Rect {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    let b = Rect {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    let px: u32 = kani::any();
    let py: u32 = kani::any();

    let inter = a.intersect(b);
    assert!(inter.x.checked_add(inter.width).is_some());
    assert!(inter.y.checked_add(inter.height).is_some());
    assert!(inter.contains(px, py) == (a.contains(px, py) && b.contains(px, py)));
    if !inter.is_empty() {
        kani::cover!(true);
        assert!(inter.x >= a.x && inter.x >= b.x);
        assert!(inter.y >= a.y && inter.y >= b.y);
    } else {
        kani::cover!(true);
    }

    let uni = a.union(b);
    if !a.is_empty() && !b.is_empty() {
        kani::cover!(true);
        assert!(uni.x.checked_add(uni.width).is_some());
        assert!(uni.y.checked_add(uni.height).is_some());
    }
    if a.contains(px, py) || b.contains(px, py) {
        kani::cover!(true);
        assert!(uni.contains(px, py));
    }
}

#[kani::proof]
fn w3_svc_canvas_sanitized_geometry_bounds_every_pixel_index() {
    // 32-bit pixel buffer length covers up to 4 billion pixels (16 GiB BGRA,
    // 256x larger than uiserver's 64 MiB MAX_SURFACE_MAPPING_BYTES).
    let pixels_len: usize = (kani::any::<u32>()) as usize;
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let stride_choice: u8 = kani::any();
    kani::assume(stride_choice < 8);
    let stride_pixels: usize = match stride_choice {
        0 => 0,
        1 => 1,
        2 => 217,
        3 => 640,
        4 => 1280,
        5 => 1920,
        6 => 3840,
        _ => 7680,
    };

    let (sw, sh, rect) = sanitized_surface_geometry(pixels_len, width, height, stride_pixels);
    assert!(rect.x == 0 && rect.y == 0);
    assert!(rect.width == sw as usize && rect.height == sh as usize);
    assert!(sw <= width && sh <= height);
    if !rect.is_empty() {
        kani::cover!(stride_pixels > 0 && pixels_len > 0);
        assert!(rect.width <= stride_pixels);
        let x: usize = (kani::any::<u32>()) as usize;
        let y: usize = (kani::any::<u32>()) as usize;
        kani::assume(x < rect.width && y < rect.height);
        let idx = y.checked_mul(stride_pixels).and_then(|r| r.checked_add(x));
        assert!(idx.is_some_and(|i| i < pixels_len));
    } else {
        kani::cover!(stride_pixels == 0 || pixels_len < stride_pixels);
    }
}

#[kani::proof]
fn w3_svc_canvas_blit_row_span_never_overflows_or_exceeds_src() {
    // 32-bit dimensions and strides cover all Wayland/display surfaces while
    // keeping CBMC bit-blasting of the two stride multiplications tractable.
    let src_len: usize = (kani::any::<u32>()) as usize;
    let src_width: usize = (kani::any::<u32>()) as usize;
    let src_height: usize = (kani::any::<u32>()) as usize;
    let src_stride_pixels: usize = (kani::any::<u32>()) as usize;
    let dst_x: usize = (kani::any::<u32>()) as usize;
    let dst_y: usize = (kani::any::<u32>()) as usize;
    let clip = Rect {
        x: (kani::any::<u32>()) as usize,
        y: (kani::any::<u32>()) as usize,
        width: (kani::any::<u32>()) as usize,
        height: (kani::any::<u32>()) as usize,
    };
    let row: usize = (kani::any::<u32>()) as usize;

    match blit_row_span(
        src_len,
        src_width,
        src_height,
        src_stride_pixels,
        dst_x,
        dst_y,
        clip,
        row,
    ) {
        Some((start, end)) => {
            kani::cover!(start > 0 && end < src_len);
            kani::cover!(end == src_len);
            let dst_rect = Rect {
                x: dst_x,
                y: dst_y,
                width: src_width,
                height: src_height,
            }
            .intersect(clip);
            assert!(!dst_rect.is_empty());
            assert!(row < dst_rect.height);
            assert!(start < end);
            assert!(end <= src_len);
            assert!(end - start == dst_rect.width);
        }
        None => {
            kani::cover!(src_stride_pixels < src_width || src_width == 0);
        }
    }

    let lw: u32 = kani::any();
    let lh: u32 = kani::any();
    let (frag_clip, ox, oy) = fragment_target_geometry(lw, lh, clip, dst_x, dst_y);
    if !frag_clip.is_empty() {
        kani::cover!(true);
        assert!(frag_clip.x + frag_clip.width <= lw as usize);
        assert!(frag_clip.y + frag_clip.height <= lh as usize);
        let cx: usize = kani::any();
        let cy: usize = kani::any();
        kani::assume(cx >= frag_clip.x && cx < frag_clip.x + frag_clip.width);
        kani::assume(cy >= frag_clip.y && cy < frag_clip.y + frag_clip.height);
        if let (Ok(cx_i), Ok(cy_i)) = (isize::try_from(cx), isize::try_from(cy)) {
            if let (Some(tx), Some(ty)) = (cx_i.checked_add(ox), cy_i.checked_add(oy)) {
                assert!(tx >= 0 && ty >= 0);
            }
        }
    }
}

#[kani::proof]
fn w3_svc_canvas_cursor_dirty_rect_and_div255_round_are_exact() {
    let cx: u32 = kani::any();
    let cy: u32 = kani::any();
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let dirty = cursor_dirty_rect(cx, cy, w, h);
    assert!(dirty.x.checked_add(dirty.width).is_some_and(|e| e <= w as usize));
    assert!(dirty.y.checked_add(dirty.height).is_some_and(|e| e <= h as usize));
    kani::cover!(!dirty.is_empty() && cx == 0 && cy == 0);
    kani::cover!(!dirty.is_empty() && cx >= w);

    let v: u32 = kani::any();
    kani::assume(v <= 255 * 255);
    assert!(div255_round(v) == (v + 127) / 255);
    kani::cover!(v == 0);
    kani::cover!(v == 255 * 255);
}
