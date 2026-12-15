//! Pure surface geometry, damage/clip rectangle algebra, blit row bounds, and
//! alpha rounding for uiserver (`services/uiserver/src/canvas.rs`).
//!
//! - **Owner:** `canvas.rs` re-exports `Rect`, `CURSOR_VISUAL_RADIUS`,
//!   `CURSOR_TEXTURE_SIZE`, `cursor_dirty_rect`, and `div255_round`, and calls
//!   the bounds helpers on every client-supplied surface blit.
//! - **Boundary:** `core` only; proved verbatim with Kani in
//!   `formal/ring-proofs.d/w3_svc_canvas_geometry.tsv`.

pub const CURSOR_VISUAL_RADIUS: usize = 108;
pub const CURSOR_TEXTURE_SIZE: usize = CURSOR_VISUAL_RADIUS * 2 + 1;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

impl Rect {
    pub const fn empty() -> Self {
        Self {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }
    }

    pub fn contains(&self, px: u32, py: u32) -> bool {
        let px = px as usize;
        let py = py as usize;
        px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.width)
            && py < self.y.saturating_add(self.height)
    }

    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn intersect(&self, other: Rect) -> Rect {
        let start_x = self.x.max(other.x);
        let start_y = self.y.max(other.y);
        let end_x = self
            .x
            .saturating_add(self.width)
            .min(other.x.saturating_add(other.width));
        let end_y = self
            .y
            .saturating_add(self.height)
            .min(other.y.saturating_add(other.height));
        if start_x >= end_x || start_y >= end_y {
            return Rect::empty();
        }

        Rect {
            x: start_x,
            y: start_y,
            width: end_x - start_x,
            height: end_y - start_y,
        }
    }

    pub fn union(&self, other: Rect) -> Rect {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return *self;
        }

        let start_x = self.x.min(other.x);
        let start_y = self.y.min(other.y);
        let end_x = self
            .x
            .saturating_add(self.width)
            .max(other.x.saturating_add(other.width));
        let end_y = self
            .y
            .saturating_add(self.height)
            .max(other.y.saturating_add(other.height));

        Rect {
            x: start_x,
            y: start_y,
            width: end_x.saturating_sub(start_x),
            height: end_y.saturating_sub(start_y),
        }
    }
}

/// Minimum pixel count required in a strided source buffer of `(width, height)`
/// where the final row need not carry trailing stride padding.
pub fn surface_required_len(width: usize, height: usize, stride_pixels: usize) -> Option<usize> {
    if width == 0 || height == 0 || stride_pixels < width {
        return None;
    }
    stride_pixels
        .checked_mul(height - 1)?
        .checked_add(width)
}

/// Computes the exact in-bounds source pixel slice `[start, end)` for row `row`
/// of a clipped surface blit, or `None` when the geometry or row is invalid.
#[allow(clippy::too_many_arguments)]
pub fn blit_row_span(
    src_len: usize,
    src_width: usize,
    src_height: usize,
    src_stride_pixels: usize,
    dst_x: usize,
    dst_y: usize,
    clip_rect: Rect,
    row: usize,
) -> Option<(usize, usize)> {
    let required = surface_required_len(src_width, src_height, src_stride_pixels)?;
    if src_len < required {
        return None;
    }
    let dst_rect = Rect {
        x: dst_x,
        y: dst_y,
        width: src_width,
        height: src_height,
    }
    .intersect(clip_rect);
    if dst_rect.is_empty() || row >= dst_rect.height {
        return None;
    }
    let src_x = dst_rect.x - dst_x;
    let src_y = dst_rect.y - dst_y;
    let src_row = src_y
        .checked_add(row)?
        .checked_mul(src_stride_pixels)?
        .checked_add(src_x)?;
    let src_end = src_row.checked_add(dst_rect.width)?;
    (src_end <= src_len).then_some((src_row, src_end))
}

/// Clamps untrusted surface dimensions to a safe rectangle whose every pixel
/// index `y * stride_pixels + x` lies strictly inside `0..pixels_len`.
pub fn sanitized_surface_geometry(
    pixels_len: usize,
    width: u32,
    height: u32,
    stride_pixels: usize,
) -> (u32, u32, Rect) {
    if stride_pixels == 0 || pixels_len == 0 {
        return (0, 0, Rect::empty());
    }

    let requested_width = width as usize;
    let requested_height = height as usize;
    let safe_width = requested_width.min(stride_pixels);
    let safe_height = requested_height.min(pixels_len / stride_pixels);
    let safe_width_u32 = safe_width.min(u32::MAX as usize) as u32;
    let safe_height_u32 = safe_height.min(u32::MAX as usize) as u32;

    (
        safe_width_u32,
        safe_height_u32,
        Rect {
            x: 0,
            y: 0,
            width: safe_width,
            height: safe_height,
        },
    )
}

/// Computes clipped rectangle and signed coordinate translation for painting a
/// window-space fragment directly into a display surface.
pub fn fragment_target_geometry(
    logical_width: u32,
    logical_height: u32,
    source_clip: Rect,
    dst_x: usize,
    dst_y: usize,
) -> (Rect, isize, isize) {
    let screen_rect = Rect {
        x: 0,
        y: 0,
        width: logical_width as usize,
        height: logical_height as usize,
    };
    let clipped = screen_rect.intersect(source_clip);
    let offset_x = isize::try_from(dst_x)
        .ok()
        .zip(isize::try_from(source_clip.x).ok())
        .and_then(|(d, s)| d.checked_sub(s));
    let offset_y = isize::try_from(dst_y)
        .ok()
        .zip(isize::try_from(source_clip.y).ok())
        .and_then(|(d, s)| d.checked_sub(s));
    match (offset_x, offset_y) {
        (Some(ox), Some(oy)) if !clipped.is_empty() => (clipped, ox, oy),
        _ => (Rect::empty(), 0, 0),
    }
}

/// Computes the display-clipped cursor damage rectangle centered on
/// `(cursor_x, cursor_y)`.
pub fn cursor_dirty_rect(cursor_x: u32, cursor_y: u32, width: u32, height: u32) -> Rect {
    let radius = CURSOR_VISUAL_RADIUS;
    Rect {
        x: (cursor_x as usize).saturating_sub(radius),
        y: (cursor_y as usize).saturating_sub(radius),
        width: radius.saturating_mul(2).saturating_add(1),
        height: radius.saturating_mul(2).saturating_add(1),
    }
    .intersect(Rect {
        x: 0,
        y: 0,
        width: width as usize,
        height: height as usize,
    })
}

/// Exact `(value + 127) / 255` for `value in 0..=65025` without hardware division.
#[inline]
pub fn div255_round(value: u32) -> u32 {
    let t = value + 128;
    (t + (t >> 8)) >> 8
}
