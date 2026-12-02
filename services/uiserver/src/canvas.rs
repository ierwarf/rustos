use core::convert::Infallible;
use std::borrow::Cow;
use std::sync::OnceLock;

use embedded_graphics::draw_target::DrawTarget;
use embedded_graphics::geometry::{OriginDimensions, Size};
use embedded_graphics::pixelcolor::Rgb888;
use embedded_graphics::prelude::{Pixel, RgbColor};

use crate::app::CursorMotion;
use crate::cursor_sprites::{
    CURSOR_SPRITE_ALPHA, CURSOR_SPRITE_CHANNELS, CURSOR_SPRITE_MAX_DISTANCE, CURSOR_SPRITE_SIZE,
};
use crate::simd;

const COLOR_CURSOR_BLUE: u32 = 0x000e_2678;
const COLOR_CURSOR_WHITE: u32 = 0x00ec_faff;
const CURSOR_ROTATION_FP: i32 = 1024;
const CURSOR_SCALE_NUM: i32 = 3;
const CURSOR_SCALE_DEN: i32 = 2;
const CURSOR_SUBPIXEL_FP: i32 = 256;
pub(crate) const CURSOR_VISUAL_RADIUS: usize = 108;
pub(crate) const CURSOR_TEXTURE_SIZE: usize = CURSOR_VISUAL_RADIUS * 2 + 1;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Rect {
    pub(crate) x: usize,
    pub(crate) y: usize,
    pub(crate) width: usize,
    pub(crate) height: usize,
}

impl Rect {
    pub(crate) const fn empty() -> Self {
        Self {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }
    }

    pub(crate) fn contains(&self, px: u32, py: u32) -> bool {
        let px = px as usize;
        let py = py as usize;
        px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.width)
            && py < self.y.saturating_add(self.height)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub(crate) fn intersect(&self, other: Rect) -> Rect {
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

    pub(crate) fn union(&self, other: Rect) -> Rect {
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

pub(crate) struct SurfaceCanvas<'a> {
    pixels: &'a mut [u32],
    width: u32,
    height: u32,
    stride_pixels: usize,
    clip_rect: Rect,
    offset_x: isize,
    offset_y: isize,
}

impl<'a> SurfaceCanvas<'a> {
    pub(crate) fn new(
        pixels: &'a mut [u32],
        width: u32,
        height: u32,
        stride_pixels: usize,
    ) -> Self {
        let (width, height, clip_rect) =
            sanitized_surface_geometry(pixels.len(), width, height, stride_pixels);

        Self {
            pixels,
            width,
            height,
            stride_pixels,
            clip_rect,
            offset_x: 0,
            offset_y: 0,
        }
    }

    pub(crate) fn with_clip(
        pixels: &'a mut [u32],
        width: u32,
        height: u32,
        stride_pixels: usize,
        clip_rect: Rect,
    ) -> Self {
        let (width, height, screen_rect) =
            sanitized_surface_geometry(pixels.len(), width, height, stride_pixels);

        Self {
            pixels,
            width,
            height,
            stride_pixels,
            clip_rect: screen_rect.intersect(clip_rect),
            offset_x: 0,
            offset_y: 0,
        }
    }

    /// Paint a clipped window-space `source_clip` directly into `pixels` at
    /// `(dst_x, dst_y)` without allocating an intermediate window raster.
    pub(crate) fn with_fragment_target(
        pixels: &'a mut [u32],
        logical_width: u32,
        logical_height: u32,
        stride_pixels: usize,
        source_clip: Rect,
        dst_x: usize,
        dst_y: usize,
    ) -> Self {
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
        let (clip_rect, offset_x, offset_y) = match (offset_x, offset_y) {
            (Some(ox), Some(oy)) if !clipped.is_empty() => (clipped, ox, oy),
            _ => (Rect::empty(), 0, 0),
        };
        Self {
            pixels,
            width: logical_width,
            height: logical_height,
            stride_pixels,
            clip_rect,
            offset_x,
            offset_y,
        }
    }

    fn target_coords(&self, canvas_x: usize, canvas_y: usize) -> Option<(usize, usize)> {
        let tx = isize::try_from(canvas_x).ok()?.checked_add(self.offset_x)?;
        let ty = isize::try_from(canvas_y).ok()?.checked_add(self.offset_y)?;
        Some((usize::try_from(tx).ok()?, usize::try_from(ty).ok()?))
    }

    fn row_slice_mut(&mut self, canvas_x: usize, canvas_y: usize, width: usize) -> Option<&mut [u32]> {
        let (tx, ty) = self.target_coords(canvas_x, canvas_y)?;
        let row_start = ty.checked_mul(self.stride_pixels)?.checked_add(tx)?;
        let row_end = row_start.checked_add(width)?;
        self.pixels.get_mut(row_start..row_end)
    }

    fn pixel_index(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || y < 0 || x as u32 >= self.width || y as u32 >= self.height {
            return None;
        }
        if !self.clip_rect.contains(x as u32, y as u32) {
            return None;
        }
        let (tx, ty) = self.target_coords(x as usize, y as usize)?;
        ty.checked_mul(self.stride_pixels)?.checked_add(tx)
    }

    pub(crate) fn clip_rect(&self) -> Rect {
        self.clip_rect
    }

    pub(crate) fn fill_rect(&mut self, rect: Rect, color: u32) {
        let rect = rect.intersect(self.clip_rect);
        if rect.is_empty() {
            return;
        }

        for row in rect.y..rect.y.saturating_add(rect.height) {
            let Some(row_pixels) = self.row_slice_mut(rect.x, row, rect.width) else {
                return;
            };
            row_pixels.fill(color);
        }
    }

    pub(crate) fn fill_rect_alpha(&mut self, rect: Rect, color: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        if alpha == u8::MAX {
            self.fill_rect(rect, color);
            return;
        }

        let rect = rect.intersect(self.clip_rect);
        if rect.is_empty() {
            return;
        }

        for row in rect.y..rect.y.saturating_add(rect.height) {
            let Some(row_pixels) = self.row_slice_mut(rect.x, row, rect.width) else {
                return;
            };
            simd::blend_solid_bgr(row_pixels, color, alpha);
        }
    }

    pub(crate) fn fill_rounded_rect_alpha(
        &mut self,
        rect: Rect,
        color: u32,
        alpha: u8,
        radius: usize,
    ) {
        if alpha == 0 || rect.is_empty() {
            return;
        }
        let r = radius.min(rect.width / 2).min(rect.height / 2);
        if r == 0 {
            self.fill_rect_alpha(rect, color, alpha);
            return;
        }

        let middle = Rect {
            x: rect.x,
            y: rect.y.saturating_add(r),
            width: rect.width,
            height: rect.height.saturating_sub(r.saturating_mul(2)),
        };
        if !middle.is_empty() {
            self.fill_rect_alpha(middle, color, alpha);
        }

        // For commonly-used radii we precompute the per-row (inset, AA alpha)
        // table once at startup so dragging windows or repainting large
        // rounded shadows doesn't pay a sqrt + float-floor per row per
        // layer per frame.
        let profile = corner_profile(r);

        for (dy, row) in profile.iter().copied().enumerate().take(r) {
            let inset = row.inset as usize;
            if inset >= rect.width {
                continue;
            }
            let row_width = rect.width.saturating_sub(inset.saturating_mul(2));
            let row_x = rect.x.saturating_add(inset);
            let top_y = rect.y.saturating_add(dy);
            let bot_y = rect
                .y
                .saturating_add(rect.height)
                .saturating_sub(1)
                .saturating_sub(dy);
            if row_width > 0 {
                self.fill_rect_alpha(
                    Rect {
                        x: row_x,
                        y: top_y,
                        width: row_width,
                        height: 1,
                    },
                    color,
                    alpha,
                );
                if bot_y != top_y {
                    self.fill_rect_alpha(
                        Rect {
                            x: row_x,
                            y: bot_y,
                            width: row_width,
                            height: 1,
                        },
                        color,
                        alpha,
                    );
                }
            }

            let aa_q8 = row.aa_alpha_q8 as u32;
            if aa_q8 != 0 && inset > 0 {
                let aa_alpha = (((alpha as u32) * aa_q8 + 128) >> 8).min(255) as u8;
                if aa_alpha > 0 {
                    let left_x = row_x.saturating_sub(1);
                    let right_x = rect.x.saturating_add(rect.width).saturating_sub(inset);
                    self.put_pixel_alpha(left_x as i32, top_y as i32, color, aa_alpha);
                    if right_x < rect.x.saturating_add(rect.width) {
                        self.put_pixel_alpha(right_x as i32, top_y as i32, color, aa_alpha);
                    }
                    if bot_y != top_y {
                        self.put_pixel_alpha(left_x as i32, bot_y as i32, color, aa_alpha);
                        if right_x < rect.x.saturating_add(rect.width) {
                            self.put_pixel_alpha(right_x as i32, bot_y as i32, color, aa_alpha);
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn fill_v_gradient(&mut self, rect: Rect, top_color: u32, bottom_color: u32) {
        let rect = rect.intersect(self.clip_rect);
        if rect.is_empty() {
            return;
        }
        let top_r = ((top_color >> 16) & 0xff) as i32;
        let top_g = ((top_color >> 8) & 0xff) as i32;
        let top_b = (top_color & 0xff) as i32;
        let bot_r = ((bottom_color >> 16) & 0xff) as i32;
        let bot_g = ((bottom_color >> 8) & 0xff) as i32;
        let bot_b = (bottom_color & 0xff) as i32;
        let span = rect.height.max(1) as i32;
        for dy in 0..rect.height {
            let t = dy as i32;
            let inv = span - t;
            let r = ((top_r * inv + bot_r * t) / span) as u32 & 0xff;
            let g = ((top_g * inv + bot_g * t) / span) as u32 & 0xff;
            let b = ((top_b * inv + bot_b * t) / span) as u32 & 0xff;
            let row_color = (r << 16) | (g << 8) | b;
            let Some(row_pixels) = self.row_slice_mut(rect.x, rect.y + dy, rect.width) else {
                return;
            };
            row_pixels.fill(row_color);
        }
    }

    pub(crate) fn draw_cursor(&mut self, cursor_x: u32, cursor_y: u32, motion: CursorMotion) {
        let center_x = cursor_x as i32;
        let center_y = cursor_y as i32;
        for_each_cursor_pixel(motion, |local_x, local_y, blue_alpha, white_alpha| {
            let px = center_x.saturating_add(local_x);
            let py = center_y.saturating_add(local_y);
            self.put_pixel_alpha(px, py, COLOR_CURSOR_BLUE, blue_alpha);
            self.put_pixel_alpha(px, py, COLOR_CURSOR_WHITE, white_alpha);
        });
    }

    pub(crate) fn draw_surface(
        &mut self,
        src_pixels: &[u32],
        src_width: usize,
        src_height: usize,
        src_stride_pixels: usize,
        dst_x: usize,
        dst_y: usize,
    ) {
        if src_width == 0 || src_height == 0 {
            return;
        }
        if src_stride_pixels < src_width {
            return;
        }
        let Some(required_len) = src_stride_pixels
            .checked_mul(src_height.saturating_sub(1))
            .and_then(|prefix| prefix.checked_add(src_width))
        else {
            return;
        };
        if src_pixels.len() < required_len {
            return;
        }

        let dst_rect = Rect {
            x: dst_x,
            y: dst_y,
            width: src_width,
            height: src_height,
        }
        .intersect(self.clip_rect);
        if dst_rect.is_empty() {
            return;
        }

        let src_x = dst_rect.x.saturating_sub(dst_x);
        let src_y = dst_rect.y.saturating_sub(dst_y);

        for row in 0..dst_rect.height {
            let Some(src_row) = (src_y + row)
                .checked_mul(src_stride_pixels)
                .and_then(|offset| offset.checked_add(src_x))
            else {
                return;
            };
            let Some(src_end) = src_row.checked_add(dst_rect.width) else {
                return;
            };
            let Some(src) = src_pixels.get(src_row..src_end) else {
                return;
            };
            let Some(dst) = self.row_slice_mut(dst_rect.x, dst_rect.y + row, dst_rect.width) else {
                return;
            };
            simd::copy_u32s(src, dst);
        }
    }

    /// Composite premultiplied Wayland ARGB pixels onto the opaque canvas.
    pub(crate) fn draw_surface_premultiplied(
        &mut self,
        src: &[u32],
        width: usize,
        height: usize,
        stride: usize,
        x: usize,
        y: usize,
    ) {
        if width == 0 || height == 0 || stride < width {
            return;
        }
        let Some(required) = stride
            .checked_mul(height - 1)
            .and_then(|v| v.checked_add(width))
        else {
            return;
        };
        if src.len() < required {
            return;
        }
        let rect = Rect {
            x,
            y,
            width,
            height,
        }
        .intersect(self.clip_rect);
        if rect.is_empty() {
            return;
        }
        let src_x = rect.x - x;
        let src_y = rect.y - y;
        for row in 0..rect.height {
            let Some(source) = (src_y + row)
                .checked_mul(stride)
                .and_then(|offset| offset.checked_add(src_x))
            else {
                return;
            };
            let Some(source_end) = source.checked_add(rect.width) else {
                return;
            };
            let Some(src_row) = src.get(source..source_end) else {
                return;
            };
            let Some(dst) = self.row_slice_mut(rect.x, rect.y + row, rect.width) else {
                return;
            };
            simd::blend_premultiplied_bgr(src_row, dst);
        }
    }

    pub(crate) fn blit_alpha_mask(
        &mut self,
        alpha: &[u8],
        src_width: usize,
        src_height: usize,
        dst_x: usize,
        dst_y: usize,
        color: u32,
    ) {
        if src_width == 0 || src_height == 0 {
            return;
        }
        let required_len = match src_width.checked_mul(src_height) {
            Some(len) => len,
            None => return,
        };
        if alpha.len() < required_len {
            return;
        }

        let dst_rect = Rect {
            x: dst_x,
            y: dst_y,
            width: src_width,
            height: src_height,
        }
        .intersect(self.clip_rect);
        if dst_rect.is_empty() {
            return;
        }

        let src_x = dst_rect.x.saturating_sub(dst_x);
        let src_y = dst_rect.y.saturating_sub(dst_y);

        // Row-based access: take one slice per row so the inner loop only
        // sees plain index iteration without per-pixel bounds checks. With
        // ~470 k iterations per shadow blit this used to dominate the drag
        // hot path.
        for row in 0..dst_rect.height {
            let src_row_start = match (src_y + row).checked_mul(src_width) {
                Some(offset) => offset.saturating_add(src_x),
                None => return,
            };
            let Some(src_row) =
                alpha.get(src_row_start..src_row_start.saturating_add(dst_rect.width))
            else {
                return;
            };
            let Some(dst_row) = self.row_slice_mut(dst_rect.x, dst_rect.y + row, dst_rect.width)
            else {
                return;
            };
            simd::blend_alpha_mask_bgr(src_row, dst_row, color);
        }
    }

    fn put_pixel(&mut self, x: i32, y: i32, color: u32) {
        let Some(index) = self.pixel_index(x, y) else {
            return;
        };
        if let Some(pixel) = self.pixels.get_mut(index) {
            *pixel = color;
        }
    }

    fn put_pixel_alpha(&mut self, x: i32, y: i32, color: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        let Some(index) = self.pixel_index(x, y) else {
            return;
        };
        if let Some(pixel) = self.pixels.get_mut(index) {
            blend_pixel(pixel, color, alpha);
        }
    }
}

fn cursor_motion_rotation(motion: CursorMotion) -> (i32, i32) {
    if motion.sprite_index == 0 || (motion.dx == 0 && motion.dy == 0) {
        return (CURSOR_ROTATION_FP, 0);
    }

    let dx = i64::from(motion.dx);
    let dy = i64::from(motion.dy);
    let length_sq = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
    let length = integer_sqrt(length_sq).max(1) as i64;
    (
        ((dx * i64::from(CURSOR_ROTATION_FP)) / length) as i32,
        ((dy * i64::from(CURSOR_ROTATION_FP)) / length) as i32,
    )
}

type CursorRasterKey = (usize, i32, i32);
const CURSOR_CACHE_ENTRIES: usize = 8;
const CURSOR_RASTER_PIXELS: usize = CURSOR_TEXTURE_SIZE * CURSOR_TEXTURE_SIZE;

struct CursorRasterCache {
    keys: [Option<CursorRasterKey>; CURSOR_CACHE_ENTRIES],
    next: usize,
    pixels: Vec<u32>,
}

static CURSOR_RASTER_CACHE: std::sync::Mutex<Option<CursorRasterCache>> =
    std::sync::Mutex::new(None);

pub(crate) fn cursor_raster_key(motion: CursorMotion) -> CursorRasterKey {
    let index = motion.sprite_index.min(CURSOR_SPRITE_MAX_DISTANCE) as usize;
    let (cos, sin) = cursor_motion_rotation(motion);
    (index, cos, sin)
}

#[cfg(test)]
pub(crate) fn render_cursor_bgra(pixels: &mut [u32], motion: CursorMotion) -> bool {
    if pixels.len() != CURSOR_TEXTURE_SIZE * CURSOR_TEXTURE_SIZE {
        return false;
    }
    render_cursor_bgra_strided(pixels, CURSOR_TEXTURE_SIZE, motion)
}

/// Paint into an atlas region without a temporary packed image. Only the
/// CURSOR_TEXTURE_SIZE visible pixels of each row are touched; padding and
/// adjacent atlas regions remain intact. The final row need not have padding.
pub(crate) fn render_cursor_bgra_strided(
    pixels: &mut [u32],
    stride_pixels: usize,
    motion: CursorMotion,
) -> bool {
    if stride_pixels < CURSOR_TEXTURE_SIZE {
        return false;
    }
    let Some(required) = stride_pixels
        .checked_mul(CURSOR_TEXTURE_SIZE - 1)
        .and_then(|prefix| prefix.checked_add(CURSOR_TEXTURE_SIZE))
    else {
        return false;
    };
    if pixels.len() < required {
        return false;
    }
    let key = cursor_raster_key(motion);
    // A concurrent scene builder must not park the presentation owner on a
    // cache lock. An exact bounded raster is safe even without a cache hit.
    if let Ok(mut cache) = CURSOR_RASTER_CACHE.try_lock() {
        let cache = cache.get_or_insert_with(|| CursorRasterCache {
            keys: [None; CURSOR_CACHE_ENTRIES],
            next: 0,
            pixels: vec![0; CURSOR_CACHE_ENTRIES * CURSOR_RASTER_PIXELS],
        });
        let hit = cache.keys.iter().position(|&k| k == Some(key));
        let slot = hit.unwrap_or(cache.next);
        let from = slot * CURSOR_RASTER_PIXELS;
        let cached = &mut cache.pixels[from..from + CURSOR_RASTER_PIXELS];
        if hit.is_none() {
            cache.keys[slot] = None;
            if !rasterize_cursor_bgra(cached, CURSOR_TEXTURE_SIZE, motion) {
                return false;
            }
            cache.keys[slot] = Some(key);
            cache.next = (slot + 1) % CURSOR_CACHE_ENTRIES;
        }
        if stride_pixels == CURSOR_TEXTURE_SIZE {
            simd::copy_u32s(cached, &mut pixels[..required]);
        } else {
            for (src, dst) in cached.chunks_exact(CURSOR_TEXTURE_SIZE)
                .zip(pixels.chunks_mut(stride_pixels))
            {
                simd::copy_u32s(src, &mut dst[..CURSOR_TEXTURE_SIZE]);
            }
        }
        return true;
    }
    rasterize_cursor_bgra(pixels, stride_pixels, motion)
}

fn rasterize_cursor_bgra(
    pixels: &mut [u32],
    stride_pixels: usize,
    motion: CursorMotion,
) -> bool {
    for row in 0..CURSOR_TEXTURE_SIZE {
        let start = row * stride_pixels;
        pixels[start..start + CURSOR_TEXTURE_SIZE].fill(0);
    }
    let radius = CURSOR_VISUAL_RADIUS as i32;
    for_each_cursor_pixel(motion, |local_x, local_y, blue_alpha, white_alpha| {
        let index =
            (local_y + radius) as usize * stride_pixels + (local_x + radius) as usize;
        premultiplied_source_over(&mut pixels[index], COLOR_CURSOR_BLUE, blue_alpha);
        premultiplied_source_over(&mut pixels[index], COLOR_CURSOR_WHITE, white_alpha);
    })
}

const CURSOR_SOURCE_STEP: i32 =
    CURSOR_ROTATION_FP * CURSOR_SCALE_NUM / (CURSOR_SCALE_DEN * CURSOR_SUBPIXEL_FP);
const CURSOR_SOURCE_HOTSPOT: i32 = (CURSOR_SPRITE_SIZE / 2) as i32 * CURSOR_SUBPIXEL_FP;
const _: () = assert!(CURSOR_ROTATION_FP * CURSOR_SCALE_NUM
    == CURSOR_SOURCE_STEP * CURSOR_SCALE_DEN * CURSOR_SUBPIXEL_FP);

/// All texels that can contribute to the bilinear sample, including one tap
/// of transparent margin. Derive from the bundled bytes once, not from an
/// assumption about the shape of future sprite assets.
fn cursor_source_support() -> [i32; 4] {
    static SUPPORT: OnceLock<[i32; 4]> = OnceLock::new();
    *SUPPORT.get_or_init(|| {
        let size = CURSOR_SPRITE_SIZE as i32;
        let mut left = size;
        let mut top = size;
        let mut right = 0;
        let mut bottom = 0;
        for (i, alpha) in CURSOR_SPRITE_ALPHA.chunks_exact(CURSOR_SPRITE_CHANNELS).enumerate() {
            if alpha[0] != 0 || alpha[1] != 0 {
                let i = (i % (CURSOR_SPRITE_SIZE * CURSOR_SPRITE_SIZE)) as i32;
                let x = i % size;
                let y = i / size;
                left = left.min(x);
                top = top.min(y);
                right = right.max(x);
                bottom = bottom.max(y);
            }
        }
        // Convert to the unrounded rotated domain. Rounding towards the
        // nearest source subpixel can shift each edge by at most half a step.
        let lower = |p| ((p - 1) * CURSOR_SUBPIXEL_FP - CURSOR_SOURCE_HOTSPOT)
            * CURSOR_SOURCE_STEP - CURSOR_SOURCE_STEP / 2;
        let upper = |p| (((p + 1) * CURSOR_SUBPIXEL_FP - 1) - CURSOR_SOURCE_HOTSPOT)
            * CURSOR_SOURCE_STEP + CURSOR_SOURCE_STEP / 2;
        [lower(left), lower(top), upper(right), upper(bottom)]
    })
}

/// Intersect an inclusive integer interval with `min <= a*x + b <= max`.
fn clip_cursor_axis(lo: &mut i32, hi: &mut i32, a: i32, b: i32, min: i32, max: i32) {
    let (a, min, max) = if a < 0 { (-a, b - max, b - min) } else { (a, min - b, max - b) };
    if a == 0 {
        if min > 0 || max < 0 {
            *hi = *lo - 1;
        }
    } else {
        *lo = (*lo).max(-(-min).div_euclid(a));
        *hi = (*hi).min(max.div_euclid(a));
    }
}

/// Conservative projected support in texture coordinates. The determinant
/// is positive even for non-unit rotations from integer normalization.
pub(crate) fn cursor_raster_bounds(motion: CursorMotion) -> Rect {
    let (_, cos, sin) = cursor_raster_key(motion);
    let [left, top, right, bottom] = cursor_source_support();
    let det = cos * cos + sin * sin;
    let r = CURSOR_VISUAL_RADIUS as i32;
    let mut x0 = r;
    let mut y0 = r;
    let mut x1 = -r;
    let mut y1 = -r;
    for x in [left, right] {
        for y in [top, bottom] {
            let xx = x * cos - y * sin;
            let yy = x * sin + y * cos;
            x0 = x0.min(xx.div_euclid(det));
            y0 = y0.min(yy.div_euclid(det));
            x1 = x1.max(-(-xx).div_euclid(det));
            y1 = y1.max(-(-yy).div_euclid(det));
        }
    }
    let x0 = x0.clamp(-r, r);
    let y0 = y0.clamp(-r, r);
    Rect { x: (x0 + r) as usize, y: (y0 + r) as usize,
        width: (x1.clamp(-r, r) - x0 + 1) as usize,
        height: (y1.clamp(-r, r) - y0 + 1) as usize }
}

fn for_each_cursor_pixel(
    motion: CursorMotion,
    mut emit: impl FnMut(i32, i32, u8, u8),
) -> bool {
    let sprite_index = motion.sprite_index.min(CURSOR_SPRITE_MAX_DISTANCE) as usize;
    let sprite_area = CURSOR_SPRITE_SIZE
        .saturating_mul(CURSOR_SPRITE_SIZE)
        .saturating_mul(CURSOR_SPRITE_CHANNELS);
    let sprite_offset = sprite_index.saturating_mul(sprite_area);
    let Some(sprite_alpha) =
        CURSOR_SPRITE_ALPHA.get(sprite_offset..sprite_offset.saturating_add(sprite_area))
    else {
        return false;
    };
    let (cos, sin) = cursor_motion_rotation(motion);
    let radius = CURSOR_VISUAL_RADIUS as i32;
    let [left, top, right, bottom] = cursor_source_support();
    let bounds = cursor_raster_bounds(motion);
    for local_y in bounds.y as i32 - radius..(bounds.y + bounds.height) as i32 - radius {
        let mut lo = -radius;
        let mut hi = radius;
        // |cos| and |sin| are at most 1024, and local coordinates at most 108.
        let x_offset = local_y * sin;
        let y_offset = local_y * cos;
        clip_cursor_axis(&mut lo, &mut hi, cos, x_offset, left, right);
        clip_cursor_axis(&mut lo, &mut hi, -sin, y_offset, top, bottom);
        let mut rot_x = lo * cos + x_offset;
        let mut rot_y = y_offset - lo * sin;
        for local_x in lo..=hi {
            let sx = div_round(rot_x, CURSOR_SOURCE_STEP) + CURSOR_SOURCE_HOTSPOT;
            let sy = div_round(rot_y, CURSOR_SOURCE_STEP) + CURSOR_SOURCE_HOTSPOT;
            let (blue, white) = sample_cursor_alpha_bilinear(sprite_alpha, sx, sy);
            if blue != 0 || white != 0 {
                emit(local_x, local_y, blue, white);
            }
            rot_x += cos;
            rot_y -= sin;
        }
    }
    true
}

fn sample_cursor_alpha_bilinear(sprite_alpha: &[u8], sx_fp: i32, sy_fp: i32) -> (u8, u8) {
    let x0 = sx_fp.div_euclid(CURSOR_SUBPIXEL_FP);
    let y0 = sy_fp.div_euclid(CURSOR_SUBPIXEL_FP);
    if x0 < -1
        || y0 < -1
        || x0 >= CURSOR_SPRITE_SIZE as i32
        || y0 >= CURSOR_SPRITE_SIZE as i32
    {
        return (0, 0);
    }
    let fx = sx_fp.rem_euclid(CURSOR_SUBPIXEL_FP);
    let fy = sy_fp.rem_euclid(CURSOR_SUBPIXEL_FP);
    // Most contributing samples have all four taps in-bounds. Interleave
    // the two channels without four coordinate tests or dynamic weights.
    if (x0 as usize) < CURSOR_SPRITE_SIZE - 1 && (y0 as usize) < CURSOR_SPRITE_SIZE - 1 {
        let stride = CURSOR_SPRITE_SIZE * CURSOR_SPRITE_CHANNELS;
        let index = y0 as usize * stride + x0 as usize * CURSOR_SPRITE_CHANNELS;
        let top = &sprite_alpha[index..index + 4];
        let bottom = &sprite_alpha[index + stride..index + stride + 4];
        let lerp = |a: u8, b: u8| i32::from(a) * CURSOR_SUBPIXEL_FP + (i32::from(b) - i32::from(a)) * fx;
        let channel = |i| {
            let a = lerp(top[i], top[i + 2]);
            let b = lerp(bottom[i], bottom[i + 2]);
            ((a * CURSOR_SUBPIXEL_FP + (b - a) * fy + 32768) >> 16) as u8
        };
        return (channel(0), channel(1));
    }
    sample_cursor_edge(sprite_alpha, x0, y0, fx, fy)
}

fn sample_cursor_edge(sprite_alpha: &[u8], x0: i32, y0: i32, fx: i32, fy: i32) -> (u8, u8) {
    let wx0 = CURSOR_SUBPIXEL_FP - fx;
    let wy0 = CURSOR_SUBPIXEL_FP - fy;
    let weights = [wx0 * wy0, fx * wy0, wx0 * fy, fx * fy];
    let coords = [(x0, y0), (x0 + 1, y0), (x0, y0 + 1), (x0 + 1, y0 + 1)];
    let mut blue_acc = 0_i32;
    let mut white_acc = 0_i32;
    for ((sx, sy), weight) in coords.into_iter().zip(weights) {
        if sx < 0
            || sy < 0
            || sx as usize >= CURSOR_SPRITE_SIZE
            || sy as usize >= CURSOR_SPRITE_SIZE
        {
            continue;
        }
        let alpha_index = (sy as usize)
            .saturating_mul(CURSOR_SPRITE_SIZE)
            .saturating_add(sx as usize)
            .saturating_mul(CURSOR_SPRITE_CHANNELS);
        blue_acc += i32::from(sprite_alpha[alpha_index]) * weight;
        white_acc += i32::from(sprite_alpha[alpha_index + 1]) * weight;
    }
    let blue = ((blue_acc + (CURSOR_SUBPIXEL_FP * CURSOR_SUBPIXEL_FP / 2)) >> 16).min(255) as u8;
    let white = ((white_acc + (CURSOR_SUBPIXEL_FP * CURSOR_SUBPIXEL_FP / 2)) >> 16).min(255) as u8;
    (blue, white)
}

fn premultiplied_source_over(destination: &mut u32, color: u32, alpha: u8) {
    if alpha == 0 {
        return;
    }
    let alpha = u32::from(alpha);
    let inverse = 255 - alpha;
    let dst = *destination;
    let destination_alpha = dst >> 24;
    let source_r = ((color >> 16) & 0xff) * alpha / 255;
    let source_g = ((color >> 8) & 0xff) * alpha / 255;
    let source_b = (color & 0xff) * alpha / 255;
    let out_r = source_r + div255_round(((dst >> 16) & 0xff) * inverse);
    let out_g = source_g + div255_round(((dst >> 8) & 0xff) * inverse);
    let out_b = source_b + div255_round((dst & 0xff) * inverse);
    let out_alpha = alpha + div255_round(destination_alpha * inverse);
    *destination = (out_alpha.min(255) << 24)
        | (out_r.min(255) << 16)
        | (out_g.min(255) << 8)
        | out_b.min(255);
}

fn integer_sqrt(value: i64) -> u64 {
    if value <= 0 {
        return 0;
    }

    let mut estimate = value as u64;
    let mut next = estimate.div_ceil(2);
    while next < estimate {
        estimate = next;
        next = (estimate + value as u64 / estimate) / 2;
    }
    estimate
}

fn div_round(value: i32, divisor: i32) -> i32 {
    if value >= 0 {
        value.saturating_add(divisor / 2) / divisor
    } else {
        value.saturating_sub(divisor / 2) / divisor
    }
}

// Maximum radius we keep in the precomputed corner-profile cache. Anything
// larger falls back to the float path; in practice the UI uses radii ≤ 24.
const MAX_CACHED_RADIUS: usize = 32;

#[derive(Clone, Copy)]
struct CornerRow {
    /// How many columns from the corner this row sits inside the body
    /// (i.e. the corner triangle eats `inset` pixels at each side).
    inset: u16,
    /// Sub-pixel coverage of the boundary pixel, scaled to Q8 (0..=256).
    /// Multiplied into the caller's alpha to produce an antialiased edge.
    aa_alpha_q8: u16,
}

static CORNER_CACHE: OnceLock<Vec<Vec<CornerRow>>> = OnceLock::new();

fn corner_profile(radius: usize) -> Cow<'static, [CornerRow]> {
    let cache =
        CORNER_CACHE.get_or_init(|| (0..=MAX_CACHED_RADIUS).map(build_corner_rows).collect());
    if let Some(profile) = cache.get(radius) {
        Cow::Borrowed(profile.as_slice())
    } else {
        Cow::Owned(build_corner_rows(radius))
    }
}

fn build_corner_rows(radius: usize) -> Vec<CornerRow> {
    if radius == 0 {
        return Vec::new();
    }
    let r = radius;
    let r2 = (r as f32) * (r as f32);
    (0..r)
        .map(|dy| {
            // Sample at the vertical center of row `dy` so row 0 is not clipped
            // out and horizontal tangents receive smooth subpixel coverage.
            let dy_from_center = (r as f32) - (dy as f32 + 0.5);
            let max_extent_sq = r2 - dy_from_center * dy_from_center;
            if max_extent_sq <= 0.0 {
                return CornerRow {
                    inset: r as u16,
                    aa_alpha_q8: 0,
                };
            }
            let max_extent_f = max_extent_sq.sqrt();
            let max_extent = (max_extent_f.floor() as usize).min(r);
            let inset = (r - max_extent) as u16;
            let frac = max_extent_f - max_extent as f32;
            let aa_alpha_q8 = (frac * 256.0).round().clamp(0.0, 255.0) as u16;
            CornerRow { inset, aa_alpha_q8 }
        })
        .collect()
}

/// Exact `(value + 127) / 255` for `value in 0..=65025` without hardware division.
#[inline]
pub(crate) fn div255_round(value: u32) -> u32 {
    let t = value + 128;
    (t + (t >> 8)) >> 8
}

fn blend_pixel(dst: &mut u32, src: u32, alpha: u8) {
    if alpha == 0 {
        return;
    }
    if alpha == u8::MAX {
        *dst = src;
        return;
    }

    let alpha = u32::from(alpha);
    let inv = 255 - alpha;
    let src_r = (src >> 16) & 0xff;
    let src_g = (src >> 8) & 0xff;
    let src_b = src & 0xff;
    let dst_v = *dst;
    let dst_r = (dst_v >> 16) & 0xff;
    let dst_g = (dst_v >> 8) & 0xff;
    let dst_b = dst_v & 0xff;

    let out_r = div255_round(src_r * alpha + dst_r * inv);
    let out_g = div255_round(src_g * alpha + dst_g * inv);
    let out_b = div255_round(src_b * alpha + dst_b * inv);
    *dst = (out_r << 16) | (out_g << 8) | out_b;
}

impl DrawTarget for SurfaceCanvas<'_> {
    type Color = Rgb888;
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(point, color) in pixels {
            self.put_pixel(
                point.x,
                point.y,
                ((color.r() as u32) << 16) | ((color.g() as u32) << 8) | color.b() as u32,
            );
        }
        Ok(())
    }
}

impl OriginDimensions for SurfaceCanvas<'_> {
    fn size(&self) -> Size {
        Size::new(self.width, self.height)
    }
}

pub(crate) fn cursor_dirty_rect(cursor_x: u32, cursor_y: u32, width: u32, height: u32) -> Rect {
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

fn sanitized_surface_geometry(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipped_cursor_matches_full_exact_bilinear_raster() {
        let mut clipped = vec![(0, 0); CURSOR_RASTER_PIXELS];
        let r = CURSOR_VISUAL_RADIUS as i32;
        let area = CURSOR_SPRITE_SIZE * CURSOR_SPRITE_SIZE * CURSOR_SPRITE_CHANNELS;
        for index in [0, 1, 6, 31, 60, 255_u8] {
            let i = index.min(CURSOR_SPRITE_MAX_DISTANCE) as usize;
            let sprite = &CURSOR_SPRITE_ALPHA[i * area..(i + 1) * area];
            for (dx, dy) in [(0, 0), (3, 0), (-4, 0), (0, -5), (0, 2), (1, 1),
                (-2, 1), (9, -4), (-11, -13), (i32::MIN, i32::MAX)] {
                let motion = CursorMotion { dx, dy, sprite_index: index };
                let (cos, sin) = cursor_motion_rotation(motion);
                let bound = cursor_raster_bounds(motion);
                clipped.fill((0, 0));
                assert!(for_each_cursor_pixel(motion, |x, y, b, w| {
                    assert!(bound.contains((x + r) as u32, (y + r) as u32));
                    clipped[(y + r) as usize * CURSOR_TEXTURE_SIZE + (x + r) as usize] = (b, w);
                }));
                for y in -r..=r {
                    for x in -r..=r {
                        let point = |rot: i32| {
                            div_round(rot * CURSOR_SCALE_DEN * CURSOR_SUBPIXEL_FP,
                                CURSOR_ROTATION_FP * CURSOR_SCALE_NUM) + CURSOR_SOURCE_HOTSPOT
                        };
                        let sx = point(x * cos + y * sin);
                        let sy = point(y * cos - x * sin);
                        let (x0, fx) = (sx.div_euclid(256), sx.rem_euclid(256));
                        let (y0, fy) = (sy.div_euclid(256), sy.rem_euclid(256));
                        let expected = if (-1..100).contains(&x0) && (-1..100).contains(&y0) {
                            sample_cursor_edge(sprite, x0, y0, fx, fy)
                        } else { (0, 0) };
                        assert_eq!(clipped[(y + r) as usize * CURSOR_TEXTURE_SIZE + (x + r) as usize], expected,
                            "{motion:?} at ({x},{y})");
                    }
                }
            }
        }
    }

    #[test]
    fn strided_cursor_matches_packed_pixels_without_touching_padding() {
        let mut packed = vec![0; CURSOR_TEXTURE_SIZE * CURSOR_TEXTURE_SIZE];
        let motion = CursorMotion::stationary();
        assert!(render_cursor_bgra(&mut packed, motion));
        let stride = CURSOR_TEXTURE_SIZE + 19;
        let required = stride * (CURSOR_TEXTURE_SIZE - 1) + CURSOR_TEXTURE_SIZE;
        let mut strided = vec![0xdead_beef; required + 11];
        assert!(render_cursor_bgra_strided(&mut strided, stride, motion));
        for row in 0..CURSOR_TEXTURE_SIZE {
            let start = row * stride;
            assert_eq!(
                &strided[start..start + CURSOR_TEXTURE_SIZE],
                &packed[row * CURSOR_TEXTURE_SIZE..(row + 1) * CURSOR_TEXTURE_SIZE],
            );
            let padding_end = ((row + 1) * stride).min(strided.len());
            assert!(strided[start + CURSOR_TEXTURE_SIZE..padding_end]
                .iter()
                .all(|pixel| *pixel == 0xdead_beef));
        }
        let before = strided.clone();
        assert!(!render_cursor_bgra_strided(&mut strided[..required - 1], stride, motion));
        assert_eq!(strided, before);
        assert!(!render_cursor_bgra_strided(&mut strided, usize::MAX, motion));
        assert_eq!(strided, before);
    }

    #[test]
    fn cursor_texture_scales_sprite_one_point_five_times_with_navy_and_white_center() {
        assert_eq!(CURSOR_VISUAL_RADIUS, 108);
        assert_eq!(CURSOR_TEXTURE_SIZE, 217);
        let mut pixels = vec![0_u32; CURSOR_TEXTURE_SIZE * CURSOR_TEXTURE_SIZE];
        assert!(render_cursor_bgra(&mut pixels, CursorMotion::stationary()));

        let center = pixels[CURSOR_VISUAL_RADIUS * CURSOR_TEXTURE_SIZE + CURSOR_VISUAL_RADIUS];
        let center_rgb = center & 0x00ff_ffff;
        assert_eq!(center >> 24, 0xff);
        assert_eq!(center_rgb, COLOR_CURSOR_WHITE);

        let mut min_x = usize::MAX;
        let mut max_x = 0_usize;
        let mut min_y = usize::MAX;
        let mut max_y = 0_usize;
        for y in 0..CURSOR_TEXTURE_SIZE {
            for x in 0..CURSOR_TEXTURE_SIZE {
                if pixels[y * CURSOR_TEXTURE_SIZE + x] != 0 {
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y);
                    max_y = max_y.max(y);
                }
            }
        }
        let mut src_min_x = usize::MAX;
        let mut src_max_x = 0_usize;
        let mut src_min_y = usize::MAX;
        let mut src_max_y = 0_usize;
        for y in 0..CURSOR_SPRITE_SIZE {
            for x in 0..CURSOR_SPRITE_SIZE {
                let idx = (y * CURSOR_SPRITE_SIZE + x) * CURSOR_SPRITE_CHANNELS;
                if CURSOR_SPRITE_ALPHA[idx] != 0 || CURSOR_SPRITE_ALPHA[idx + 1] != 0 {
                    src_min_x = src_min_x.min(x);
                    src_max_x = src_max_x.max(x);
                    src_min_y = src_min_y.min(y);
                    src_max_y = src_max_y.max(y);
                }
            }
        }
        let unscaled_w = src_max_x - src_min_x + 1;
        let unscaled_h = src_max_y - src_min_y + 1;
        assert!(max_x - min_x + 1 >= unscaled_w * 3 / 2);
        assert!(max_y - min_y + 1 >= unscaled_h * 3 / 2);
    }

    #[test]
    fn cached_cursor_raster_equals_a_fresh_raster() {
        let moving = CursorMotion { dx: 7, dy: -3, sprite_index: 2 };
        let mut first = vec![0_u32; CURSOR_TEXTURE_SIZE * CURSOR_TEXTURE_SIZE];
        let mut second = first.clone();
        assert!(render_cursor_bgra(&mut first, moving));
        assert!(render_cursor_bgra(&mut second, moving));
        assert_eq!(first, second);
        let mut other = vec![0_u32; first.len()];
        assert!(render_cursor_bgra(&mut other, CursorMotion::stationary()));
        assert!(render_cursor_bgra(&mut second, moving));
        assert_eq!(first, second);
    }

    #[test]
    fn div255_round_matches_exact_rounding_over_full_u8_product_range() {
        for value in 0..=255_u32 * 255 {
            assert_eq!(div255_round(value), (value + 127) / 255, "value={value}");
        }
    }

    #[test]
    fn draw_surface_premultiplied_handles_transparent_opaque_and_clipped_pixels() {
        let mut dst = vec![0x0020_4060_u32; 4 * 4];
        let src = [
            0x0000_0000_u32,
            0xff12_3456_u32,
            0x8040_2010_u32,
            0xffaa_bbcc_u32,
        ];
        {
            let mut canvas = SurfaceCanvas::with_clip(
                &mut dst,
                4,
                4,
                4,
                Rect {
                    x: 1,
                    y: 1,
                    width: 2,
                    height: 2,
                },
            );
            canvas.draw_surface_premultiplied(&src, 2, 2, 2, 1, 1);
            // Empty clip / zero-size rect is a safe no-op.
            canvas.draw_surface_premultiplied(&src, 2, 2, 2, 10, 10);
        }
        assert_eq!(dst[5], 0x0020_4060);
        assert_eq!(dst[6], 0x0012_3456);
        assert_eq!(dst[2 * 4 + 2], 0x00aa_bbcc);
        let blended = dst[9];
        let inv = 255 - 0x80_u32;
        let expected_r = (0x40 + (0x20 * inv + 127) / 255).min(255);
        let expected_g = (0x20 + (0x40 * inv + 127) / 255).min(255);
        let expected_b = (0x10 + (0x60 * inv + 127) / 255).min(255);
        assert_eq!(blended, (expected_r << 16) | (expected_g << 8) | expected_b);
    }

    #[test]
    fn large_radius_rounded_rect_uses_unleaked_profile() {
        let mut pixels = vec![0_u32; 96 * 96];
        let mut canvas = SurfaceCanvas::new(&mut pixels, 96, 96, 96);
        canvas.fill_rounded_rect_alpha(
            Rect {
                x: 4,
                y: 4,
                width: 88,
                height: 88,
            },
            0x00ff_ffff,
            200,
            40,
        );
        assert_eq!(pixels[4 * 96 + 4], 0);
        assert_ne!(pixels[48 * 96 + 48], 0);
    }
}
