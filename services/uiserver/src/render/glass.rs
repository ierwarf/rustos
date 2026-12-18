//! Frosted-glass painting helpers.
//!
//! Chrome that floats over the wallpaper samples a blurred copy of the pixels
//! beneath it, then adds a dark shade, a white tint, a soft sheen and a
//! one-pixel edge. The wallpaper is static, so the blur only runs when the
//! chrome is rebuilt, never per frame. Everything is integer math: edge
//! coverage uses 1/256-pixel fixed point.

use crate::canvas::{Rect, SurfaceCanvas};

use super::colors::{COLOR_GLASS_DARK, COLOR_PANEL_HIGHLIGHT, COLOR_SHADOW};

/// The unblurred wallpaper that glass panels sample.
#[derive(Clone, Copy)]
pub(super) struct Backdrop<'a> {
    pub(super) pixels: &'a [u32],
    pub(super) stride: usize,
}

impl Backdrop<'_> {
    pub(super) fn bounds(&self) -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: self.stride,
            height: self.pixels.len() / self.stride.max(1),
        }
    }
}

/// How a glass panel looks. Alphas are 0..=255.
#[derive(Clone, Copy)]
pub(super) struct GlassStyle {
    pub(super) radius: usize,
    /// Dark shade laid over the blur so white text keeps its contrast.
    pub(super) shade_alpha: u8,
    /// White tint that gives the frosted-milk look.
    pub(super) tint_alpha: u8,
    /// Peak alpha of the one-pixel edge; it fades toward the bottom.
    pub(super) edge_alpha: u8,
}

const BLUR_RADIUS: usize = 10;
const BLUR_PASSES: usize = 2;
/// Fixed-point units per pixel for edge coverage.
const FP: i64 = 256;
const SHEEN_ALPHA: u8 = 26;

/// Paints a frosted glass panel over `rect`. `canvas` must be the surface
/// that `backdrop` describes, with the panel area still showing the wallpaper.
#[cfg(test)]
pub(super) fn draw_glass_panel(
    canvas: &mut SurfaceCanvas<'_>,
    backdrop: Backdrop<'_>,
    rect: Rect,
    style: GlassStyle,
) {
    let rect = rect.intersect(backdrop.bounds());
    if rect.width < 4 || rect.height < 4 {
        return;
    }
    let radius = style.radius.min(rect.width / 2).min(rect.height / 2);
    let surface = panel_surface(backdrop, rect, radius, style);
    canvas.draw_surface(
        &surface,
        rect.width,
        rect.height,
        rect.width,
        rect.x,
        rect.y,
    );
}

/// A small frosted chip that sits on top of an already-glass surface, so it
/// needs no backdrop of its own: a translucent tint with a bright top edge.
pub(super) fn draw_glass_chip(
    canvas: &mut SurfaceCanvas<'_>,
    rect: Rect,
    radius: usize,
    tint_alpha: u8,
) {
    // A ring tint instead of a straight highlight that ends at the curve.
    paint_glass_shape(canvas, rect, rect, radius, false, false, |row| {
        let edge = 220 * (rect.height - row) as u32 / rect.height as u32;
        let body = mix(COLOR_GLASS_DARK, COLOR_PANEL_HIGHLIGHT, 215);
        (body, tint_alpha, edge)
    });
}

/// A single rounded fill and highlight. Compose the gradient and ring before
/// applying shape coverage so overlays cannot add opacity at the silhouette.
pub(super) fn fill_glossy_tile(
    canvas: &mut SurfaceCanvas<'_>,
    rect: Rect,
    radius: usize,
    color: u32,
    alpha: u8,
) {
    if rect.width < 4 || rect.height < 4 || alpha == 0 {
        return;
    }
    paint_glass_shape(canvas, rect, rect, radius, false, false, |row| {
        let percent = (row * 100 / rect.height) as u32;
        let color = if percent < 50 {
            mix(color, COLOR_PANEL_HIGHLIGHT, 64 * (50 - percent) / 50)
        } else {
            mix(color, COLOR_SHADOW, 48 * (percent - 50) / 50)
        };
        let span = rect.height as u32 * 2;
        (color, alpha, 130 * (span - row as u32) / span)
    });
}

/// Shade the rounded shape only inside `paint`, using the original geometry
/// for every fragment. `mask_later` is for a straight-color GPU window atlas,
/// whose final alpha pass applies the same coverage after all content is drawn.
pub(super) fn paint_glass_shape(
    canvas: &mut SurfaceCanvas<'_>,
    shape: Rect,
    paint: Rect,
    radius: usize,
    bottom_only: bool,
    mask_later: bool,
    mut row_style: impl FnMut(usize) -> (u32, u8, u32),
) {
    let clipped = shape.intersect(paint).intersect(canvas.clip_rect());
    if clipped.is_empty() {
        return;
    }
    let radius = radius.min(shape.width / 2).min(shape.height / 2);
    for abs_y in clipped.y..clipped.y + clipped.height {
        let y = abs_y - shape.y;
        let r = if bottom_only && y < shape.height - radius {
            0
        } else {
            radius
        };
        let (base, opacity, edge) = row_style(y);
        let side = if y < r || y >= shape.height - r {
            r.max(1)
        } else {
            1
        };
        let left = clipped.x - shape.x;
        let right = left + clipped.width;
        let body_start = side.clamp(left, right);
        let body_end = (shape.width - side).clamp(body_start, right);
        let pixel_style = |outer, inner| {
            // Normalize the ring within the covered portion of the pixel;
            // apply outer coverage just once even at a fractional edge.
            let highlight = edge * (outer - inner) / outer;
            let alpha = if mask_later {
                opacity
            } else {
                ((u32::from(opacity) * outer + 127) / 255) as u8
            };
            (mix(base, COLOR_PANEL_HIGHLIGHT, highlight), alpha)
        };
        let mut draw_span = |x, width, outer, inner| {
            if outer == 0 || width == 0 {
                return;
            }
            let (color, alpha) = pixel_style(outer, inner);
            canvas.fill_rect_alpha(
                Rect {
                    x: shape.x + x,
                    y: abs_y,
                    width,
                    height: 1,
                },
                color,
                alpha,
            );
        };
        for x in (left..body_start).chain(body_end..right) {
            let (outer, inner) = edge_coverage(x, y, shape.width, shape.height, r);
            draw_span(x, 1, outer, inner);
        }
        let straight_inner = if y == 0 || y + 1 == shape.height {
            0
        } else {
            255
        };
        draw_span(body_start, body_end - body_start, 255, straight_inner);
    }
}

/// How opaque each part of a window texture is. The body and client area are
/// fully opaque; the title band is translucent glass so the desktop shows
/// through it, and the rounded corners fall away to transparent.
#[derive(Clone, Copy, Debug)]
pub(super) struct WindowAlpha {
    pub(super) title_height: usize,
    pub(super) radius: usize,
    /// Opacity at the top and bottom of the title band.
    pub(super) title_top: u8,
    pub(super) title_bottom: u8,
    /// Minimum title opacity on the one-pixel outer stroke.
    pub(super) title_edge: u8,
    /// Rectangles (window-local) that stay at least this opaque, so caption
    /// buttons read as solid glass rather than see-through shapes.
    pub(super) solid: [Rect; 3],
    pub(super) solid_alpha: u8,
}

/// Convert an opaque window texture into premultiplied-alpha form in place.
///
/// `pixels` covers a `width` x `height` region with `stride` pixels per row,
/// so this works directly on an atlas region. Existing alpha bits are ignored;
/// the color channels are read as opaque and premultiplied by the computed
/// alpha. Apply it exactly once after the whole region has been written, never
/// to already-premultiplied pixels.
#[cfg(test)]
pub(super) fn apply_window_alpha(
    pixels: &mut [u32],
    stride: usize,
    width: usize,
    height: usize,
    spec: WindowAlpha,
) {
    let _ = apply_window_alpha_region(
        pixels,
        stride,
        width,
        height,
        Rect {
            x: 0,
            y: 0,
            width,
            height,
        },
        spec,
        false,
    );
}

/// Apply the same window-local alpha profile to one retained fragment. The
/// slice begins at the fragment's first pixel; `region` locates that fragment
/// in the original window, not in the atlas. Hidden texels never need a
/// temporary full-window copy or an alpha pass. `alpha_is_opaque` requires
/// that the caller proved every input alpha byte is 255 before copying it.
pub(super) fn apply_window_alpha_region(
    pixels: &mut [u32],
    stride: usize,
    width: usize,
    height: usize,
    region: Rect,
    spec: WindowAlpha,
    alpha_is_opaque: bool,
) -> bool {
    if region.is_empty() {
        return true;
    }
    if stride < region.width
        || region
            .x
            .checked_add(region.width)
            .is_none_or(|right| right > width)
        || region
            .y
            .checked_add(region.height)
            .is_none_or(|bottom| bottom > height)
    {
        return false;
    }
    let Some(required) = (region.height - 1)
        .checked_mul(stride)
        .and_then(|prefix| prefix.checked_add(region.width))
    else {
        return false;
    };
    if required > pixels.len() {
        return false;
    }
    let radius = spec.radius.min(width / 2).min(height / 2);
    let title_height = spec.title_height.min(height);
    for row_index in 0..region.height {
        let y = region.y + row_index;
        let start = row_index * stride;
        let row = &mut pixels[start..start + region.width];
        let row_alpha = title_row_alpha(&spec, y, title_height);
        // Straight edges are fully covered; only the corner squares need the
        // rounded-rectangle distance.
        let corner_row = y <= radius || y >= height.saturating_sub(radius + 1);
        if row_alpha == 255 && !corner_row {
            // The opaque body: premultiplying by 255 only sets the alpha byte.
            // Authenticated opaque Wayland damage already has that byte, so
            // skip touching those cache lines a second time after the blit.
            if !alpha_is_opaque {
                for pixel in row.iter_mut() {
                    *pixel |= 0xff00_0000;
                }
            }
            continue;
        }
        for (offset, pixel) in row.iter_mut().enumerate() {
            let x = region.x + offset;
            let (outer, inner) = if (corner_row
                && (x <= radius || x >= width.saturating_sub(radius + 1)))
                || x == 0
                || x + 1 == width
            {
                edge_coverage(x, y, width, height, radius)
            } else {
                (255, if y == 0 || y + 1 == height { 0 } else { 255 })
            };
            if outer == 0 {
                *pixel = 0;
                continue;
            }
            let mut alpha = row_alpha;
            if y < title_height && spec.solid.iter().any(|rect| contains(rect, x, y)) {
                alpha = alpha.max(u32::from(spec.solid_alpha));
            }
            let edge_alpha = if y < title_height {
                alpha.max(u32::from(spec.title_edge))
            } else {
                alpha
            };
            let final_alpha = div255_floor(alpha * inner + edge_alpha * (outer - inner));
            if final_alpha == 255 {
                if !alpha_is_opaque {
                    *pixel |= 0xff00_0000;
                }
            } else {
                *pixel = premultiply(*pixel & 0x00ff_ffff, final_alpha);
            }
        }
    }
    true
}

fn title_row_alpha(spec: &WindowAlpha, y: usize, title_height: usize) -> u32 {
    if y >= title_height {
        return 255;
    }
    let (top, bottom) = (i64::from(spec.title_top), i64::from(spec.title_bottom));
    let blended = top + (bottom - top) * y as i64 / title_height.max(1) as i64;
    blended.clamp(0, 255) as u32
}

fn contains(rect: &Rect, x: usize, y: usize) -> bool {
    x >= rect.x
        && x < rect.x.saturating_add(rect.width)
        && y >= rect.y
        && y < rect.y.saturating_add(rect.height)
}

/// Exact `value / 255` for `value in 0..=65025` without hardware division.
#[inline]
fn div255_floor(value: u32) -> u32 {
    (value + 1 + (value >> 8)) >> 8
}

fn premultiply(rgb: u32, alpha: u32) -> u32 {
    let r = div255_floor(((rgb >> 16) & 0xff) * alpha) << 16;
    let g = div255_floor(((rgb >> 8) & 0xff) * alpha) << 8;
    let b = div255_floor((rgb & 0xff) * alpha);
    (alpha << 24) | r | g | b
}

/// Blur, tint, sheen and outline share a single final coverage mask.
pub(super) fn panel_surface(backdrop: Backdrop<'_>, rect: Rect, radius: usize, style: GlassStyle) -> Vec<u32> {
    let mut surface = blurred_rect(backdrop, rect);
    let (width, height) = (rect.width, rect.height);
    let span = height as u32 * 2;
    let sheen_rows = height / 2;
    for y in 0..height {
        let sheen =
            u32::from(SHEEN_ALPHA) * sheen_rows.saturating_sub(y) as u32 / sheen_rows.max(1) as u32;
        let edge = u32::from(style.edge_alpha) * (span - y as u32) / span;
        let side = if y < radius || y >= height - radius {
            radius.max(1)
        } else {
            1
        };
        let straight_inner = if y == 0 || y + 1 == height { 0 } else { 255 };
        let source_row = (rect.y + y) * backdrop.stride + rect.x;
        for (x, pixel) in surface[y * width..(y + 1) * width].iter_mut().enumerate() {
            let (outer, inner) = if x < side || x >= width - side {
                edge_coverage(x, y, width, height, radius)
            } else {
                (255, straight_inner)
            };
            let background = backdrop.pixels[source_row + x];
            if outer == 0 {
                *pixel = background;
                continue;
            }
            let body = mix(*pixel, COLOR_GLASS_DARK, u32::from(style.shade_alpha));
            let body = mix(body, COLOR_PANEL_HIGHLIGHT, u32::from(style.tint_alpha));
            let body = mix(body, COLOR_PANEL_HIGHLIGHT, sheen);
            let body = mix(body, COLOR_PANEL_HIGHLIGHT, edge * (outer - inner) / outer);
            *pixel = mix(background, body, outer);
        }
    }
    surface
}

/// Coverage (0..=255) of the rounded rectangle and of the same rectangle
/// shrunk by one pixel, at the center of pixel (`px`, `py`). Their difference
/// is the one-pixel outline.
fn edge_coverage(px: usize, py: usize, width: usize, height: usize, radius: usize) -> (u32, u32) {
    let half_w = width as i64 * FP / 2;
    let half_h = height as i64 * FP / 2;
    let rr = radius as i64 * FP;
    let cx = px as i64 * FP + FP / 2 - half_w;
    let cy = py as i64 * FP + FP / 2 - half_h;
    let qx = cx.abs() - (half_w - rr);
    let qy = cy.abs() - (half_h - rr);
    let (ox, oy) = (qx.max(0), qy.max(0));
    let length = if ox == 0 || oy == 0 {
        ox + oy
    } else {
        isqrt((ox * ox + oy * oy) as u64) as i64
    };
    let distance = length + qx.max(qy).min(0) - rr;
    (coverage(distance), coverage(distance + FP))
}

/// 255 well inside the shape, 0 well outside, antialiased across one pixel.
fn coverage(distance: i64) -> u32 {
    ((FP / 2 - distance).clamp(0, FP) * 255 / FP) as u32
}

/// Per-channel blend: `amount` 0 keeps `base`, 255 gives `over`.
pub(super) fn mix(base: u32, over: u32, amount: u32) -> u32 {
    let amount = amount.min(255);
    let channel = |shift: u32| {
        let a = (base >> shift) & 0xff;
        let b = (over >> shift) & 0xff;
        ((a * (255 - amount) + b * amount) / 255) << shift
    };
    channel(16) | channel(8) | channel(0)
}

pub(super) fn isqrt(value: u64) -> u64 {
    if value < 2 {
        return value;
    }
    // Start from a power of two at or above the root so Newton's iteration
    // descends to the floor in a handful of steps instead of ~log2(value).
    let mut x = 1_u64 << (64 - value.leading_zeros()).div_ceil(2);
    let mut y = (x + value / x) / 2;
    while y < x {
        x = y;
        y = (x + value / x) / 2;
    }
    x
}

/// A box-blurred copy of the wallpaper under `rect`. The source region is
/// padded so the edges of `rect` see real neighbours instead of smearing.
fn blurred_rect(backdrop: Backdrop<'_>, rect: Rect) -> Vec<u32> {
    let bounds = backdrop.bounds();
    let pad = BLUR_RADIUS * BLUR_PASSES;
    let x0 = rect.x.saturating_sub(pad);
    let y0 = rect.y.saturating_sub(pad);
    let x1 = (rect.x + rect.width + pad).min(bounds.width);
    let y1 = (rect.y + rect.height + pad).min(bounds.height);
    let (width, height) = (x1 - x0, y1 - y0);

    let mut buffer = Vec::with_capacity(width * height);
    for y in y0..y1 {
        let start = y * backdrop.stride + x0;
        buffer.extend_from_slice(&backdrop.pixels[start..start + width]);
    }
    let mut scratch = vec![0_u32; buffer.len()];
    let mut columns = vec![[0_u32; 3]; width];
    for _ in 0..BLUR_PASSES {
        box_blur::<BLUR_RADIUS>(&mut buffer, &mut scratch, &mut columns, width, height);
    }

    let mut out = Vec::with_capacity(rect.width * rect.height);
    for y in rect.y..rect.y + rect.height {
        let start = (y - y0) * width + (rect.x - x0);
        out.extend_from_slice(&buffer[start..start + rect.width]);
    }
    out
}

// The shipped radius is fixed. Specialize it so integer channel division
// becomes constant multiplication/shift without changing pixel rounding.
fn box_blur<const RADIUS: usize>(
    buffer: &mut [u32],
    scratch: &mut [u32],
    columns: &mut [[u32; 3]],
    width: usize,
    height: usize,
) {
    let radius = RADIUS;
    if width == 0 || height == 0 {
        return;
    }
    for y in 0..height {
        let row = y * width;
        blur_line::<RADIUS>(
            width,
            |x| buffer[row + x],
            |x, v| scratch[row + x] = v,
        );
    }
    // Keep vertical sums per column, then visit whole contiguous rows. The
    // previous column-at-a-time pass touched one pixel per cache line on a
    // wide panel and revisited those same lines for every neighbouring column.
    // Edge replication and integer division remain identical to blur_line.
    columns.fill([0; 3]);
    let window = (radius * 2 + 1) as u32;
    let first_weight = (radius + 1) as u32;
    for (sum, &pixel) in columns.iter_mut().zip(&scratch[..width]) {
        *sum = [
            ((pixel >> 16) & 0xff) * first_weight,
            ((pixel >> 8) & 0xff) * first_weight,
            (pixel & 0xff) * first_weight,
        ];
    }
    for y in 1..=radius {
        let start = y.min(height - 1) * width;
        for (sum, &pixel) in columns.iter_mut().zip(&scratch[start..start + width]) {
            sum[0] += (pixel >> 16) & 0xff;
            sum[1] += (pixel >> 8) & 0xff;
            sum[2] += pixel & 0xff;
        }
    }
    for y in 0..height {
        let row_start = y * width;
        let incoming_start = (y + radius + 1).min(height - 1) * width;
        let outgoing_start = y.saturating_sub(radius) * width;
        let incoming = &scratch[incoming_start..incoming_start + width];
        let outgoing = &scratch[outgoing_start..outgoing_start + width];
        for (((pixel, sum), &add), &remove) in buffer[row_start..row_start + width]
            .iter_mut()
            .zip(columns.iter_mut())
            .zip(incoming)
            .zip(outgoing)
        {
            *pixel = ((sum[0] / window) << 16) | ((sum[1] / window) << 8) | (sum[2] / window);
            sum[0] = sum[0] + ((add >> 16) & 0xff) - ((remove >> 16) & 0xff);
            sum[1] = sum[1] + ((add >> 8) & 0xff) - ((remove >> 8) & 0xff);
            sum[2] = sum[2] + (add & 0xff) - (remove & 0xff);
        }
    }
}

/// One-dimensional box blur with edge replication, using a sliding window.
fn blur_line<const RADIUS: usize>(
    len: usize,
    load: impl Fn(usize) -> u32,
    mut store: impl FnMut(usize, u32),
) {
    if len == 0 {
        return;
    }
    let last = len as isize - 1;
    let sample = |index: isize| load(index.clamp(0, last) as usize);
    let r = RADIUS as isize;
    let window = (2 * r + 1) as u32;
    let (mut red, mut green, mut blue) = (0_u32, 0_u32, 0_u32);
    for index in -r..=r {
        let pixel = sample(index);
        red += (pixel >> 16) & 0xff;
        green += (pixel >> 8) & 0xff;
        blue += pixel & 0xff;
    }
    for x in 0..len as isize {
        store(
            x as usize,
            ((red / window) << 16) | ((green / window) << 8) | (blue / window),
        );
        let incoming = sample(x + r + 1);
        let outgoing = sample(x - r);
        red = red + ((incoming >> 16) & 0xff) - ((outgoing >> 16) & 0xff);
        green = green + ((incoming >> 8) & 0xff) - ((outgoing >> 8) & 0xff);
        blue = blue + (incoming & 0xff) - (outgoing & 0xff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WALLPAPER: u32 = 0x0040_5080;

    fn luma(pixel: u32) -> u32 {
        ((pixel >> 16) & 0xff) + ((pixel >> 8) & 0xff) + (pixel & 0xff)
    }

    #[test]
    fn integer_square_root_is_exact_on_squares_and_floors_otherwise() {
        for value in [
            0_u64,
            1,
            2,
            3,
            4,
            15,
            16,
            17,
            255,
            256,
            1 << 20,
            (1 << 20) + 7,
        ] {
            let root = isqrt(value);
            assert!(
                root * root <= value && (root + 1) * (root + 1) > value,
                "{value}"
            );
        }
    }

    fn spec() -> WindowAlpha {
        WindowAlpha {
            title_height: 12,
            radius: 6,
            title_top: 160,
            title_bottom: 100,
            title_edge: 220,
            solid: [
                Rect {
                    x: 40,
                    y: 2,
                    width: 8,
                    height: 8,
                },
                Rect::empty(),
                Rect::empty(),
            ],
            solid_alpha: 230,
        }
    }

    #[test]
    fn window_alpha_leaves_the_body_opaque_and_the_title_band_translucent() {
        let (width, height) = (64_usize, 40_usize);
        let mut pixels = vec![0x0040_5080_u32; width * height];
        apply_window_alpha(&mut pixels, width, width, height, spec());

        let body = pixels[30 * width + 32];
        assert_eq!(
            body, 0xff40_5080,
            "body pixels become opaque, color unchanged"
        );

        let glass = pixels[6 * width + 20];
        let alpha = glass >> 24;
        assert!(
            (100..=160).contains(&alpha),
            "title glass is partly transparent: {alpha}"
        );
        assert_eq!(
            (glass >> 16) & 0xff,
            0x40 * alpha / 255,
            "color is premultiplied by the alpha"
        );
    }

    #[test]
    fn window_alpha_makes_the_corners_transparent_and_the_edge_crisp() {
        let (width, height) = (64_usize, 40_usize);
        let mut pixels = vec![0x00ff_ffff_u32; width * height];
        apply_window_alpha(&mut pixels, width, width, height, spec());

        assert_eq!(pixels[0], 0, "the outer corner pixel is fully transparent");
        assert_eq!(pixels[(height - 1) * width], 0, "so is the bottom corner");
        let edge = pixels[20] >> 24;
        let band = pixels[6 * width + 20] >> 24;
        assert!(
            edge > band,
            "the title's top edge row is more opaque than the band"
        );
    }

    #[test]
    fn window_alpha_keeps_caption_buttons_more_opaque_than_the_glass() {
        let (width, height) = (64_usize, 40_usize);
        let mut pixels = vec![0x00ff_ffff_u32; width * height];
        apply_window_alpha(&mut pixels, width, width, height, spec());
        let button = pixels[6 * width + 44] >> 24;
        let glass = pixels[6 * width + 20] >> 24;
        assert!(button >= 230 && button > glass);
    }

    #[test]
    fn window_alpha_respects_stride_and_leaves_neighbouring_pixels_alone() {
        let (stride, width, height) = (80_usize, 64_usize, 40_usize);
        let mut pixels = vec![0x1234_5678_u32; stride * height];
        apply_window_alpha(&mut pixels, stride, width, height, spec());
        for y in 0..height {
            for x in width..stride {
                assert_eq!(pixels[y * stride + x], 0x1234_5678, "padding at ({x},{y})");
            }
        }
        // Degenerate inputs never panic.
        apply_window_alpha(&mut pixels, stride, 0, 0, spec());
        apply_window_alpha(&mut pixels, 10, 64, 40, spec());
    }

    #[test]
    fn fragment_alpha_matches_the_original_window_coordinates_and_preserves_padding() {
        let (width, height) = (64, 40);
        let source: Vec<u32> = (0..width * height)
            .map(|index| (index as u32).wrapping_mul(2_654_435_761))
            .collect();
        let mut expected = source.clone();
        reference_window_alpha(&mut expected, width, width, height, &spec());
        for region in [
            Rect {
                x: 0,
                y: 0,
                width: 7,
                height: 10,
            },
            Rect {
                x: 40,
                y: 2,
                width: 12,
                height: 9,
            },
            Rect {
                x: 8,
                y: 16,
                width: 20,
                height: 12,
            },
            Rect {
                x: 57,
                y: 32,
                width: 7,
                height: 8,
            },
        ] {
            let stride = region.width + 5;
            let mut fragment = vec![0xfeed_beef; stride * region.height];
            for y in 0..region.height {
                let start = (region.y + y) * width + region.x;
                fragment[y * stride..y * stride + region.width]
                    .copy_from_slice(&source[start..start + region.width]);
            }
            assert!(apply_window_alpha_region(
                &mut fragment,
                stride,
                width,
                height,
                region,
                spec(),
                false,
            ));
            for y in 0..region.height {
                let start = (region.y + y) * width + region.x;
                assert_eq!(
                    &fragment[y * stride..y * stride + region.width],
                    &expected[start..start + region.width],
                    "fragment {region:?}, row {y}",
                );
                assert!(
                    fragment[y * stride + region.width..(y + 1) * stride]
                        .iter()
                        .all(|&pixel| pixel == 0xfeed_beef)
                );
            }
        }
        let mut invalid = vec![0x1234_5678; 10];
        assert!(!apply_window_alpha_region(
            &mut invalid,
            4,
            width,
            height,
            Rect {
                x: 60,
                y: 39,
                width: 4,
                height: 2
            },
            spec(),
            false,
        ));
        assert!(invalid.iter().all(|&pixel| pixel == 0x1234_5678));
    }

    #[test]
    fn blurring_a_flat_wallpaper_changes_nothing() {
        let pixels = vec![WALLPAPER; 64 * 64];
        let backdrop = Backdrop {
            pixels: &pixels,
            stride: 64,
        };
        let blurred = blurred_rect(
            backdrop,
            Rect {
                x: 8,
                y: 8,
                width: 32,
                height: 16,
            },
        );
        assert_eq!(blurred.len(), 32 * 16);
        assert!(blurred.iter().all(|pixel| *pixel == WALLPAPER));
    }

    #[test]
    fn row_major_blur_matches_column_sliding_windows_at_all_edges() {
        fn check<const RADIUS: usize>(width: usize, height: usize) {
            let source: Vec<u32> = (0..width * height)
                .map(|index| (index as u32).wrapping_mul(2_654_435_761) & 0x00ff_ffff)
                .collect();
            let mut reference = source.clone();
            let mut horizontal = vec![0; source.len()];
            for y in 0..height {
                blur_line::<RADIUS>(
                    width,
                    |x| source[y * width + x],
                    |x, value| {
                        horizontal[y * width + x] = value;
                    },
                );
            }
            for x in 0..width {
                blur_line::<RADIUS>(
                    height,
                    |y| horizontal[y * width + x],
                    |y, value| {
                        reference[y * width + x] = value;
                    },
                );
            }
            let mut actual = source;
            let mut scratch = vec![0; actual.len()];
            let mut columns = vec![[0; 3]; width];
            box_blur::<RADIUS>(&mut actual, &mut scratch, &mut columns, width, height);
            assert_eq!(actual, reference, "{width}x{height}, radius={RADIUS}");
        }
        check::<10>(1, 1);
        check::<10>(7, 3);
        check::<0>(13, 17);
        check::<10>(97, 61);
    }

    #[test]
    fn blurring_spreads_a_bright_block_to_its_neighbours() {
        let (width, height) = (96_usize, 64_usize);
        let mut pixels = vec![0_u32; width * height];
        for y in 24..40 {
            for x in 40..56 {
                pixels[y * width + x] = 0x00ff_ffff;
            }
        }
        let backdrop = Backdrop {
            pixels: &pixels,
            stride: width,
        };
        let rect = Rect {
            x: 8,
            y: 8,
            width: 80,
            height: 48,
        };
        let blurred = blurred_rect(backdrop, rect);
        let at = |x: usize, y: usize| blurred[(y - rect.y) * rect.width + (x - rect.x)];
        assert!(
            luma(at(48, 32)) < 0xff * 3,
            "the block's peak is attenuated"
        );
        assert!(luma(at(48, 32)) > 0, "the block's center keeps its light");
        assert!(luma(at(36, 32)) > 0, "light spreads past the block edge");
        assert_eq!(at(8, 8), 0, "a corner beyond the blur reach stays dark");
    }

    #[test]
    fn chrome_shading_and_one_pixel_stroke_apply_the_same_coverage() {
        let rect = Rect {
            x: 0,
            y: 0,
            width: 48,
            height: 36,
        };
        let background = 0x0012_2539;
        let base = 0x0044_6988;
        let mut pixels = vec![background; rect.width * rect.height];
        for radius in [0, 5, 12, 18] {
            pixels.fill(background);
            let mut canvas = SurfaceCanvas::new(&mut pixels, 48, 36, 48);
            paint_glass_shape(&mut canvas, rect, rect, radius, false, false, |_| {
                (base, 255, 128)
            });
            let mut fractional = 0;
            for y in 0..rect.height {
                for x in 0..rect.width {
                    let (outer, inner) = edge_coverage(x, y, rect.width, rect.height, radius);
                    let pixel = pixels[y * rect.width + x] & 0x00ff_ffff;
                    if outer == 0 {
                        assert_eq!(pixel, background);
                        continue;
                    }
                    fractional += usize::from(outer != 255);
                    let shade = mix(base, COLOR_PANEL_HIGHLIGHT, 128 * (outer - inner) / outer);
                    let expected = mix(background, shade, outer);
                    for bit in [0, 8, 16] {
                        let actual = (pixel >> bit) & 255;
                        let expected = (expected >> bit) & 255;
                        assert!(actual.abs_diff(expected) <= 1, "({x},{y}), radius {radius}");
                    }
                }
            }
            assert!(radius == 0 || fractional > 0);
        }
    }

    #[test]
    fn panel_keeps_wallpaper_in_the_cut_corners_and_brightens_the_edge() {
        let pixels = vec![WALLPAPER; 128 * 96];
        let mut canvas_pixels = pixels.clone();
        let rect = Rect {
            x: 20,
            y: 20,
            width: 80,
            height: 48,
        };
        {
            let mut canvas = SurfaceCanvas::new(canvas_pixels.as_mut_slice(), 128, 96, 128);
            draw_glass_panel(
                &mut canvas,
                Backdrop {
                    pixels: &pixels,
                    stride: 128,
                },
                rect,
                GlassStyle {
                    radius: 14,
                    shade_alpha: 40,
                    tint_alpha: 40,
                    edge_alpha: 160,
                },
            );
        }
        let at = |x: usize, y: usize| canvas_pixels[y * 128 + x];
        assert_eq!(
            at(rect.x, rect.y),
            WALLPAPER,
            "outer corner pixel is untouched"
        );
        assert_eq!(at(0, 0), WALLPAPER, "outside the panel is untouched");
        let edge = at(rect.x + rect.width / 2, rect.y);
        let interior = at(rect.x + rect.width / 2, rect.y + 6);
        assert!(
            luma(edge) > luma(interior),
            "top edge is brighter than the body"
        );
        assert_ne!(interior, WALLPAPER, "body is tinted");
    }

    #[test]
    fn panels_too_small_to_hold_an_edge_are_skipped() {
        let pixels = vec![WALLPAPER; 32 * 32];
        let mut canvas_pixels = pixels.clone();
        let mut canvas = SurfaceCanvas::new(canvas_pixels.as_mut_slice(), 32, 32, 32);
        draw_glass_panel(
            &mut canvas,
            Backdrop {
                pixels: &pixels,
                stride: 32,
            },
            Rect {
                x: 4,
                y: 4,
                width: 3,
                height: 3,
            },
            GlassStyle {
                radius: 8,
                shade_alpha: 60,
                tint_alpha: 60,
                edge_alpha: 200,
            },
        );
        assert_eq!(canvas_pixels, pixels);
    }

    #[test]
    fn integer_square_root_is_exact_over_a_wide_range() {
        for value in (0..200_000_u64).chain([u64::MAX, u64::MAX - 1, 1 << 62, (1 << 62) - 1]) {
            let root = isqrt(value);
            assert!(
                u128::from(root) * u128::from(root) <= u128::from(value)
                    && u128::from(root + 1) * u128::from(root + 1) > u128::from(value),
                "{value}"
            );
        }
    }

    /// The straightforward per-pixel form the fast paths must reproduce.
    fn reference_window_alpha(
        pixels: &mut [u32],
        stride: usize,
        width: usize,
        height: usize,
        spec: &WindowAlpha,
    ) {
        let radius = spec.radius.min(width / 2).min(height / 2);
        let title_height = spec.title_height.min(height);
        for y in 0..height {
            let row_alpha = title_row_alpha(spec, y, title_height);
            for x in 0..width {
                let (outer, inner) = edge_coverage(x, y, width, height, radius);
                let mut alpha = row_alpha;
                if y < title_height && spec.solid.iter().any(|rect| contains(rect, x, y)) {
                    alpha = alpha.max(u32::from(spec.solid_alpha));
                }
                let pixel = &mut pixels[y * stride + x];
                let outline = if y < title_height {
                    alpha.max(u32::from(spec.title_edge))
                } else {
                    alpha
                };
                let covered = (alpha * inner + outline * (outer - inner)) / 255;
                *pixel = premultiply(*pixel & 0x00ff_ffff, covered);
            }
        }
    }

    #[test]
    fn the_window_alpha_fast_paths_match_the_per_pixel_form() {
        for (width, height, radius) in [(97, 61, 12), (64, 40, 0), (30, 30, 20), (200, 120, 14)] {
            let stride = width + 3;
            let source: Vec<u32> = (0..stride * height)
                .map(|index| 0xff00_0000 ^ (index as u32).wrapping_mul(2_654_435_761))
                .collect();
            let spec = WindowAlpha {
                title_height: 24,
                radius,
                title_top: 196,
                title_bottom: 150,
                title_edge: 238,
                solid: [
                    Rect {
                        x: 4,
                        y: 2,
                        width: 10,
                        height: 8,
                    },
                    Rect {
                        x: 20,
                        y: 2,
                        width: 10,
                        height: 8,
                    },
                    Rect {
                        x: 40,
                        y: 2,
                        width: 10,
                        height: 8,
                    },
                ],
                solid_alpha: 226,
            };
            let (mut fast, mut slow) = (source.clone(), source);
            apply_window_alpha(&mut fast, stride, width, height, spec);
            reference_window_alpha(&mut slow, stride, width, height, &spec);
            assert_eq!(fast, slow, "{width}x{height} radius {radius}");
        }
    }
}
