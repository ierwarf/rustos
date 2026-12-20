//! Chrome painting: the topbar, the dock, individual windows, and the
//! traffic-light controls. The rendering primitives are all
//! `fill_rounded_rect_alpha` / `fill_rect_alpha` against a SurfaceCanvas;
//! no shape larger than a rounded rectangle is needed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::app::ConsoleWindow;
use crate::canvas::{Rect, SurfaceCanvas};
use crate::clock::ClockReading;
use crate::font::{self, TextStyle};
use crate::layout::{
    HomeCell, HomeClock, WINDOW_SHADOW_STEPS, rail_radius, window_button_cluster_width,
    window_client_rect, window_close_button_rect, window_maximize_button_rect,
    window_minimize_button_rect, window_radius, window_title_bar_rect,
};
use crate::ui_config::FontRole;
use crate::ui_scale;
use crate::wayland::WaylandWindowSnapshot;

use super::colors::{
    COLOR_AERO_CLOSE_BOTTOM, COLOR_AERO_CLOSE_TOP, COLOR_AERO_DEEP, COLOR_AERO_GLASS,
    COLOR_AERO_GLASS_IDLE, COLOR_AERO_TEXT, COLOR_AERO_TEXT_IDLE, COLOR_BG_DEEP, COLOR_GLASS_DARK,
    COLOR_GLASS_DEEP, COLOR_ICON_GLYPH, COLOR_PANEL_HIGHLIGHT, COLOR_SHADOW, COLOR_TEXT_DIM,
    COLOR_TEXT_PRIMARY,
};
#[cfg(test)]
use super::glass::apply_window_alpha;
use super::glass::{
    Backdrop, GlassStyle, WindowAlpha, apply_window_alpha_region, draw_glass_chip,
    mix, paint_glass_shape, panel_surface,
};
use super::icons::{draw_app_icon, stroke_line};
use super::{wayland_window_client_rect_for, wayland_window_outer_rect};

// ---- top-level rails (topbar / dock) ----

/// Wallpaper-derived premultiplied rail pixels. Geometry and radius are
/// checked at install/use because configured scale can arrive after bootstrap.
pub(crate) struct RailSurface {
    rect: Rect,
    radius: usize,
    pixels: Vec<u32>,
}

pub(super) fn prepare_rail_surface(backdrop: Backdrop<'_>, rect: Rect) -> Option<RailSurface> {
    let rect = rect.intersect(backdrop.bounds());
    if rect.width < 4 || rect.height < 4 {
        return None;
    }
    let radius = rail_radius().min(rect.width / 2).min(rect.height / 2);
    let style = GlassStyle { radius, shade_alpha: 46, tint_alpha: 34, edge_alpha: 150 };
    Some(RailSurface { rect, radius, pixels: panel_surface(backdrop, rect, radius, style) })
}

/// The wallpaper owner invalidates this cache whenever the wallpaper changes.
/// A late scale change can miss once, but launcher/title changes do not blur the
/// same wallpaper again.
pub(super) fn draw_rail_panel(
    canvas: &mut SurfaceCanvas<'_>, backdrop: Backdrop<'_>, rect: Rect,
    retained: &mut Option<RailSurface>,
) {
    if rect.is_empty() {
        return;
    }
    draw_panel_shadow(canvas, rect);
    draw_rail_surface(canvas, backdrop, rect, retained);
}

fn draw_panel_shadow(canvas: &mut SurfaceCanvas<'_>, rect: Rect) {
    for step in 0..4 {
        draw_panel_shadow_step(canvas, rect, step);
    }
}

pub(super) fn draw_panel_shadow_step(canvas: &mut SurfaceCanvas<'_>, rect: Rect, step: usize) {
    let radius = rail_radius();
    let alpha = 36u32.saturating_sub((step as u32).saturating_mul(8)) as u8;
    if alpha == 0 {
        return;
    }
    let shadow = Rect {
        x: rect.x.saturating_sub(step),
        y: rect.y.saturating_sub(step / 2).saturating_add(2),
        width: rect.width.saturating_add(step * 2),
        height: rect.height.saturating_add(step + 1),
    };
    canvas.fill_rounded_rect_alpha(shadow, COLOR_SHADOW, alpha, radius + step);
}

pub(super) fn draw_rail_surface(
    canvas: &mut SurfaceCanvas<'_>, backdrop: Backdrop<'_>, rect: Rect,
    retained: &mut Option<RailSurface>,
) {
    if rect.is_empty() {
        return;
    }
    let clipped = rect.intersect(backdrop.bounds());
    let radius = rail_radius().min(clipped.width / 2).min(clipped.height / 2);
    if retained.as_ref().is_none_or(|rail| rail.rect != clipped || rail.radius != radius) {
        *retained = prepare_rail_surface(backdrop, rect);
    }
    if let Some(rail) = retained {
        canvas.draw_surface(&rail.pixels, rail.rect.width, rail.rect.height, rail.rect.width,
                            rail.rect.x, rail.rect.y);
    }
}

/// One home-screen launcher: a large glass icon tile with its name centered
/// underneath, in the same style as a tablet home screen.
pub(super) fn draw_home_launcher(canvas: &mut SurfaceCanvas<'_>, home: HomeCell, title: &str) {
    if home.icon.is_empty() {
        return;
    }
    draw_app_icon(canvas, home.icon, title, 255);

    let label = home.label;
    let text = if title.trim().is_empty() {
        "App"
    } else {
        title.trim()
    };
    let width = font::text_width(text, TextStyle::ui_medium(COLOR_TEXT_PRIMARY)).min(label.width);
    let x = label.x + label.width.saturating_sub(width) / 2;
    let shadow_px = ui_scale::px(1);
    // A subtle dark offset keeps the label readable on any wallpaper glow.
    font::draw_text_clipped(
        canvas,
        x + shadow_px,
        label.y + shadow_px * 2,
        text,
        label.width,
        TextStyle::ui_medium(COLOR_ICON_GLYPH),
    );
    font::draw_text_clipped(
        canvas,
        x,
        label.y + shadow_px,
        text,
        label.width,
        TextStyle::ui_medium(COLOR_TEXT_PRIMARY),
    );
}

/// The tablet-style clock at the top of the home screen: the time of day large
/// and light, the date under it, both centered on the desktop.
///
/// Digits sit in equal-width cells so the time does not shift sideways as they
/// change; the colon takes its own natural width.
pub(super) fn draw_home_clock(
    canvas: &mut SurfaceCanvas<'_>,
    clock: HomeClock,
    reading: &ClockReading,
) {
    let time = reading.time_text();
    let time_style = TextStyle::clock(COLOR_TEXT_PRIMARY);
    let digit_cell = font::widest_digit(time_style.role);
    let cell_width = |ch: char| {
        if ch.is_ascii_digit() {
            digit_cell
        } else {
            font::glyph_advance(ch, time_style)
        }
    };
    let time_width: usize = time.chars().map(cell_width).sum();
    let line = font::line_height(time_style.role);
    let time_y = clock.time.y + clock.time.height.saturating_sub(line) / 2;
    let start_x = clock.time.x + clock.time.width.saturating_sub(time_width) / 2;
    let clock_shadow_y = ui_scale::px(2);
    for (dx, dy, color) in [
        (0, clock_shadow_y, COLOR_ICON_GLYPH),
        (0, 0, COLOR_TEXT_PRIMARY),
    ] {
        let mut x = start_x;
        for ch in time.chars() {
            let cell = cell_width(ch);
            font::draw_glyph_centered(
                canvas,
                x + dx,
                time_y + dy,
                cell,
                ch,
                TextStyle::clock(color),
            );
            x += cell;
        }
    }

    let date = reading.date_text();
    let date_style = TextStyle::ui_large(COLOR_TEXT_DIM);
    let date_width = font::text_width(&date, date_style).min(clock.date.width);
    let date_line = font::line_height(date_style.role);
    let date_x = clock.date.x + clock.date.width.saturating_sub(date_width) / 2;
    let date_y = clock.date.y + clock.date.height.saturating_sub(date_line) / 2;
    let date_shadow = ui_scale::px(1);
    font::draw_text_clipped(
        canvas,
        date_x + date_shadow,
        date_y + date_shadow,
        &date,
        clock.date.width,
        TextStyle::ui_large(COLOR_ICON_GLYPH),
    );
    font::draw_text_clipped(canvas, date_x, date_y, &date, clock.date.width, date_style);
}

pub(super) fn draw_dock_slot(
    canvas: &mut SurfaceCanvas<'_>,
    rect: Rect,
    title: &str,
    focused: bool,
    minimized: bool,
) {
    if rect.is_empty() {
        return;
    }

    let alpha = if minimized { 150 } else { 255 };
    if focused {
        let chip_pad_x = ui_scale::px(5);
        let chip_pad_y = ui_scale::px(4);
        // The focused window's slot sits in a frosted pill.
        draw_glass_chip(
            canvas,
            Rect {
                x: rect.x.saturating_sub(chip_pad_x),
                y: rect.y.saturating_sub(chip_pad_y),
                width: rect.width + chip_pad_x * 2,
                height: rect.height + chip_pad_y * 2,
            },
            ui_scale::px(12),
            46,
        );
    }
    draw_app_icon(canvas, rect, title, alpha);

    let indicator_y = rect
        .y
        .saturating_add(rect.height)
        .saturating_add(ui_scale::px(3));
    let dot_height = ui_scale::px(2).max(2);
    let dot_radius = ui_scale::px(1);
    if focused {
        let dot_width = ui_scale::px(12);
        let dot_x = rect.x + (rect.width.saturating_sub(dot_width)) / 2;
        canvas.fill_rounded_rect_alpha(
            Rect {
                x: dot_x,
                y: indicator_y,
                width: dot_width,
                height: dot_height,
            },
            COLOR_PANEL_HIGHLIGHT,
            255,
            dot_radius,
        );
    } else if !minimized {
        let dot_width = ui_scale::px(4);
        let dot_x = rect.x + (rect.width.saturating_sub(dot_width)) / 2;
        canvas.fill_rounded_rect_alpha(
            Rect {
                x: dot_x,
                y: indicator_y,
                width: dot_width,
                height: dot_height,
            },
            COLOR_TEXT_DIM,
            220,
            dot_radius,
        );
    }
}

// ---- window chrome ----

pub(super) fn draw_console_window(
    canvas: &mut SurfaceCanvas<'_>,
    window: &mut ConsoleWindow,
    focused: bool,
) {
    rebuild_console_window_surface(window, focused);
    draw_window_shadow(canvas, window.frame);
    canvas.draw_surface(
        &window.surface_cache.pixels,
        window.surface_cache.width,
        window.surface_cache.height,
        window.surface_cache.width,
        window.frame.x,
        window.frame.y,
    );
}

pub(super) fn draw_wayland_window(
    canvas: &mut SurfaceCanvas<'_>,
    window: &WaylandWindowSnapshot,
    focused: bool,
) {
    if window.width == 0 || window.height == 0 {
        return;
    }

    let outer = wayland_window_outer_rect(window);
    let client_rect = wayland_window_client_rect_for(window, outer);
    let title = if window.title.is_empty() {
        "Wayland App"
    } else {
        window.title.as_str()
    };

    if window.server_decoration {
        draw_window_shadow(canvas, outer);
        paint_window_chrome_rounded(
            canvas,
            outer,
            client_rect,
            title,
            focused,
            window_radius(),
            false,
        );
    }

    // The client may have committed a buffer larger than what the desktop
    // can hold (e.g. wayclick hardcodes 800×520 and ignores our configure).
    // Cap the blit at the clamped client rectangle so it can never spill
    // into the topbar or dock.
    let blit_w = window.width.min(client_rect.width);
    let blit_h = window.height.min(client_rect.height);
    if blit_w == 0 || blit_h == 0 || window.pixels.is_empty() {
        return;
    }
    canvas.draw_surface_premultiplied(
        window.pixels.as_slice(),
        blit_w,
        blit_h,
        window.stride_pixels,
        client_rect.x,
        client_rect.y,
    );
}

pub(crate) fn rebuild_console_window_surface(window: &mut ConsoleWindow, focused: bool) {
    let width = window.frame.width;
    let height = window.frame.height;
    if width == 0 || height == 0 {
        window.surface_cache.valid = false;
        return;
    }

    let resized = window.surface_cache.width != width || window.surface_cache.height != height;
    if resized {
        window.surface_cache.width = width;
        window.surface_cache.height = height;
        window
            .surface_cache
            .pixels
            .resize(width.saturating_mul(height), 0);
        window.surface_cache.valid = false;
    }

    let outer = Rect {
        x: 0,
        y: 0,
        width,
        height,
    };
    let client_rect = window_client_rect(outer);
    let font_asset_revision = font::asset_revision();
    let font_assets_changed = window.surface_cache.font_asset_revision != font_asset_revision;
    let terminal_needs_rebuild = font_assets_changed
        || window.terminal_dirty
        || window.terminal.needs_layout_rebuild(client_rect);

    if window.surface_cache.valid
        && window.surface_cache.focused == focused
        && !terminal_needs_rebuild
    {
        window.terminal.set_client_rect(client_rect);
        window.terminal.set_focused(focused);
        return;
    }

    if window.surface_cache.valid
        && !terminal_needs_rebuild
        && window.terminal.grid_is_contained_by_client(client_rect)
        && !client_rect.is_empty()
        && outer.intersect(client_rect) == client_rect
    {
        repaint_console_focus(window, outer, client_rect, focused);
        // The chrome damage surrounds the client; retain the existing
        // conservative full-frame publication until atlas strips are tracked.
        window.surface_cache.focused = focused;
        window.surface_cache.record_damage(None);
        return;
    }

    let mut canvas = SurfaceCanvas::new(
        window.surface_cache.pixels.as_mut_slice(),
        width as u32,
        height as u32,
        width,
    );
    // Clear the cache so the new rounded outer doesn't expose stale pixels
    // in the corner triangles.
    canvas.fill_rect(outer, COLOR_BG_DEEP);

    paint_window_chrome_rounded(
        &mut canvas,
        outer,
        client_rect,
        window.title.as_str(),
        focused,
        0,
        false,
    );

    if terminal_needs_rebuild {
        window
            .terminal
            .rebuild_from_bytes(client_rect, focused, &window.output_cache);
        window.terminal_dirty = false;
    } else {
        window.terminal.set_client_rect(client_rect);
        window.terminal.set_focused(focused);
    }
    window.terminal.render(&mut canvas);

    window.surface_cache.focused = focused;
    window.surface_cache.font_asset_revision = font_asset_revision;
    window.surface_cache.valid = true;
    window.surface_cache.record_damage(None);
}

/// For a focus-only transition the terminal body is already exact. The
/// focused-dependent pixels are chrome outside the client and one cursor cell.
fn repaint_console_focus(window: &mut ConsoleWindow, outer: Rect, client: Rect, focused: bool) {
    let bottom = client.y + client.height;
    let right = client.x + client.width;
    let strips = [
        Rect { height: client.y, ..outer },
        Rect { y: bottom, height: outer.height - bottom, ..outer },
        Rect { y: client.y, width: client.x, height: client.height, ..outer },
        Rect { x: right, y: client.y, width: outer.width - right, height: client.height },
    ];
    let pixels = &mut window.surface_cache.pixels;
    let width = outer.width;
    let height = outer.height;
    for clip in strips.into_iter().filter(|rect| !rect.is_empty()) {
        let mut canvas = SurfaceCanvas::with_clip(
            pixels, width as u32, height as u32, width, clip,
        );
        // Start the strip at the same opaque base as a complete rebuild.
        canvas.fill_rect(outer, COLOR_BG_DEEP);
        paint_window_chrome_rounded(
            &mut canvas, outer, client, &window.title, focused, 0, false,
        );
    }
    window.terminal.set_focused(focused);
    if let Some(cell) = window.terminal.cursor_cell_rect() {
        let mut canvas = SurfaceCanvas::with_clip(
            pixels, width as u32, height as u32, width, cell,
        );
        window.terminal.render_cursor_cell(&mut canvas);
    }
}

pub(super) fn paint_window_chrome(
    canvas: &mut SurfaceCanvas<'_>,
    outer: Rect,
    client_rect: Rect,
    title: &str,
    focused: bool,
) {
    paint_window_chrome_rounded(
        canvas,
        outer,
        client_rect,
        title,
        focused,
        window_radius(),
        true,
    );
}

/// Paint window chrome with one coverage mask. GPU window fragments defer
/// that mask to the final atlas alpha pass; software paints directly.
fn paint_window_chrome_rounded(
    canvas: &mut SurfaceCanvas<'_>,
    outer: Rect,
    client_rect: Rect,
    title: &str,
    focused: bool,
    radius: usize,
    mask_later: bool,
) {
    let title_rect = window_title_bar_rect(outer);
    let title_base = if focused {
        COLOR_AERO_GLASS
    } else {
        COLOR_AERO_GLASS_IDLE
    };
    let title_start = title_rect.y.saturating_sub(outer.y);
    paint_glass_shape(canvas, outer, outer, radius, false, mask_later, |row| {
        let in_title = row >= title_start && row - title_start < title_rect.height;
        let (base, opacity) = if in_title {
            let percent = (row - title_start) as u32 * 100 / title_rect.height as u32;
            let color = if percent < 50 {
                mix(title_base, COLOR_PANEL_HIGHLIGHT, (50 - percent) * 130 / 50)
            } else {
                mix(title_base, COLOR_AERO_DEEP, (percent - 50) * 110 / 50)
            };
            (color, 255)
        } else {
            (COLOR_GLASS_DARK, if mask_later { 255 } else { 250 })
        };
        let peak = if focused { 190 } else { 122 };
        let edge = peak - (peak - 34) * row as u32 / outer.height.max(1) as u32;
        (base, opacity, edge)
    });
    if !title_rect.is_empty() {
        // The separator is internal; the outer stroke follows the full arc.
        canvas.fill_rect_alpha(
            Rect {
                x: title_rect.x.saturating_add(1),
                y: title_rect.y + title_rect.height - 1,
                width: title_rect.width.saturating_sub(2),
                height: 1,
            },
            COLOR_PANEL_HIGHLIGHT,
            150,
        );
    }

    let title_color = if focused {
        COLOR_AERO_TEXT
    } else {
        COLOR_AERO_TEXT_IDLE
    };
    let button_cluster_width = window_button_cluster_width() + ui_scale::px(8);
    let title_pad_x = ui_scale::px(12);
    let title_line_h = font::line_height(FontRole::UiMedium);
    let text_x = title_rect.x + title_pad_x;
    let text_y = title_rect.y + title_rect.height.saturating_sub(title_line_h) / 2;
    let text_width = title_rect
        .width
        .saturating_sub(button_cluster_width + title_pad_x);
    let glow = ui_scale::px(1);
    // A soft white glow under dark text keeps the title legible on any glass.
    for (dx, dy) in [(glow, glow), (0, glow), (glow, 0)] {
        font::draw_text_clipped(
            canvas,
            text_x + dx,
            text_y + dy,
            title,
            text_width,
            TextStyle::ui_medium(COLOR_PANEL_HIGHLIGHT),
        );
    }
    font::draw_text_clipped(
        canvas,
        text_x,
        text_y,
        title,
        text_width,
        TextStyle::ui_medium(title_color),
    );
    draw_window_controls(canvas, outer);

    // Pre-fill so the area shows the right backdrop before the terminal /
    // Wayland buffer paints over it.
    canvas.fill_rect(client_rect, COLOR_GLASS_DEEP);
}

/// The alpha profile of a window texture: translucent glass in the title band
/// and opaque everywhere else, with the caption buttons kept more solid.
pub(super) fn window_texture_alpha(width: usize, height: usize, focused: bool) -> WindowAlpha {
    let local = Rect {
        x: 0,
        y: 0,
        width,
        height,
    };
    WindowAlpha {
        title_height: window_title_bar_rect(local).height,
        radius: window_radius(),
        title_top: if focused { 196 } else { 164 },
        title_bottom: if focused { 150 } else { 124 },
        title_edge: if focused { 238 } else { 196 },
        solid: [
            window_minimize_button_rect(local),
            window_maximize_button_rect(local),
            window_close_button_rect(local),
        ],
        solid_alpha: 226,
    }
}

/// Make a freshly written window texture region translucent where it should be.
/// Call once per full write of the region, on opaque pixels.
#[cfg(test)]
pub(super) fn apply_window_texture_alpha(
    pixels: &mut [u32],
    stride: usize,
    width: usize,
    height: usize,
    focused: bool,
) {
    apply_window_alpha(
        pixels,
        stride,
        width,
        height,
        window_texture_alpha(width, height, focused),
    );
}

pub(super) fn apply_window_texture_alpha_region(
    pixels: &mut [u32],
    stride: usize,
    width: usize,
    height: usize,
    region: Rect,
    focused: bool,
    alpha_is_opaque: bool,
) -> bool {
    apply_window_alpha_region(
        pixels,
        stride,
        width,
        height,
        region,
        window_texture_alpha(width, height, focused),
        alpha_is_opaque,
    )
}

fn draw_window_controls(canvas: &mut SurfaceCanvas<'_>, outer: Rect) {
    let minimize = window_minimize_button_rect(outer);
    let maximize = window_maximize_button_rect(outer);
    let close = window_close_button_rect(outer);
    let group = minimize.union(maximize).union(close);
    draw_caption_button(canvas, group, minimize, CaptionGlyph::Minimize, false, true);
    draw_caption_button(
        canvas,
        group,
        maximize,
        CaptionGlyph::Maximize,
        false,
        false,
    );
    draw_caption_button(canvas, group, close, CaptionGlyph::Close, true, false);
}

#[derive(Clone, Copy)]
enum CaptionGlyph {
    Minimize,
    Maximize,
    Close,
}

/// Corner radius of the caption group's outer bottom corners.
fn caption_radius() -> usize {
    ui_scale::px(5)
}

/// One glass caption button. The group's outer bottom corners are rounded;
/// `red` paints the close button's red glass instead of the neutral glass.
fn draw_caption_button(
    canvas: &mut SurfaceCanvas<'_>,
    group: Rect,
    rect: Rect,
    glyph: CaptionGlyph,
    red: bool,
    first: bool,
) {
    if rect.is_empty() {
        return;
    }
    let (top, bottom) = if red {
        (COLOR_AERO_CLOSE_TOP, COLOR_AERO_CLOSE_BOTTOM)
    } else {
        (
            mix(COLOR_AERO_GLASS, COLOR_PANEL_HIGHLIGHT, 150),
            mix(COLOR_AERO_GLASS, COLOR_AERO_DEEP, 120),
        )
    };
    paint_glass_shape(canvas, group, rect, caption_radius(), true, false, |row| {
        let percent = (row * 100 / group.height) as u32;
        let base = mix(top, bottom, percent * 255 / 100);
        let color = if percent < 48 {
            mix(base, COLOR_PANEL_HIGHLIGHT, (48 - percent) * 90 / 48)
        } else {
            base
        };
        (color, 255, 150 - percent)
    });
    if !first {
        canvas.fill_rect_alpha(
            Rect {
                x: rect.x,
                width: 1,
                ..rect
            },
            COLOR_SHADOW,
            70,
        );
    }
    draw_caption_glyph(canvas, rect, glyph);
}

/// White glyph with a subtle dark offset so it reads on light and red glass.
fn draw_caption_glyph(canvas: &mut SurfaceCanvas<'_>, rect: Rect, glyph: CaptionGlyph) {
    let (glyph_w, glyph_h) = match glyph {
        CaptionGlyph::Minimize => (ui_scale::px(9), ui_scale::px(2).max(2)),
        CaptionGlyph::Maximize => (ui_scale::px(10), ui_scale::px(9)),
        CaptionGlyph::Close => (ui_scale::px(9), ui_scale::px(8)),
    };
    let x = rect.x + rect.width.saturating_sub(glyph_w) / 2;
    let y = match glyph {
        CaptionGlyph::Minimize => {
            rect.y + rect.height.saturating_sub(glyph_h) / 2 + ui_scale::px(3)
        }
        _ => rect.y + rect.height.saturating_sub(glyph_h) / 2,
    };
    let shadow_dy = ui_scale::px(1);
    for (offset, color, alpha) in [
        (shadow_dy, COLOR_ICON_GLYPH, 150_u8),
        (0, COLOR_PANEL_HIGHLIGHT, 255),
    ] {
        draw_glyph_strokes(canvas, glyph, x, y + offset, glyph_w, glyph_h, color, alpha);
    }
}

fn draw_glyph_strokes(
    canvas: &mut SurfaceCanvas<'_>,
    glyph: CaptionGlyph,
    x: usize,
    y: usize,
    glyph_w: usize,
    glyph_h: usize,
    color: u32,
    alpha: u8,
) {
    let mut fill = |x: usize, y: usize, width: usize, height: usize| {
        canvas.fill_rect_alpha(
            Rect {
                x,
                y,
                width,
                height,
            },
            color,
            alpha,
        );
    };
    match glyph {
        CaptionGlyph::Minimize => fill(x, y, glyph_w, glyph_h),
        CaptionGlyph::Maximize => {
            let top_bar = ui_scale::px(2).max(2).min(glyph_h);
            let side = ui_scale::px(1).min(glyph_w / 2);
            let body_h = glyph_h.saturating_sub(top_bar);
            fill(x, y, glyph_w, top_bar);
            fill(x, y + top_bar, side, body_h);
            fill(x + glyph_w.saturating_sub(side), y + top_bar, side, body_h);
            fill(x, y + glyph_h.saturating_sub(side), glyph_w, side);
        }
        CaptionGlyph::Close => {
            // Two crossing strokes with edge coverage, so the X reads as
            // smooth lines and not a staircase of steps.
            let (left, top) = (x as i64 * 8, y as i64 * 8);
            let right = left + glyph_w as i64 * 8;
            let bottom = top + glyph_h as i64 * 8;
            let scale = i64::from(ui_scale::current().percent());
            let inset = (4 * scale / 100).max(4);
            let thickness = (14 * scale / 100).max(8);
            for (from, to) in [
                ((left + inset, top + inset), (right - inset, bottom - inset)),
                ((right - inset, top + inset), (left + inset, bottom - inset)),
            ] {
                stroke_line(canvas, from, to, thickness, color, alpha);
            }
        }
    }
}

// ---- shadow mask cache ----
//
// The drop shadow under a window used to be six stacked
// `fill_rounded_rect_alpha` passes — about 2.8 M SIMD-blended pixels per
// frame for an 800-wide wayclick window. Since every layer paints the
// same color (black) at different alphas, we precompute the *combined*
// alpha mask once per outer-rect size and blit it as a single alpha-only
// stamp. The on-screen result is identical; the cost drops to a single
// per-pixel scalar blend pass.

const SHADOW_PAD_LEFT: usize = 6;
const SHADOW_PAD_RIGHT: usize = 12;
const SHADOW_PAD_TOP: usize = 0;
const SHADOW_PAD_BOTTOM: usize = 8;

struct ShadowMask {
    alpha: Vec<u8>,
    width: usize,
    height: usize,
}

/// Window sizes are client-chosen, so the mask cache is bounded: it keeps the
/// most recently used masks and never grows past either limit. A mask too
/// large to retain is built, used once, and dropped.
const MAX_SHADOW_MASKS: usize = 16;
const MAX_SHADOW_MASK_CACHE_BYTES: usize = 32 * 1024 * 1024;

struct ShadowMaskCache {
    entries: HashMap<(usize, usize, u32), (Arc<ShadowMask>, u64)>,
    bytes: usize,
    clock: u64,
    max_entries: usize,
    max_bytes: usize,
}

impl ShadowMaskCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            clock: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&mut self, key: (usize, usize, u32)) -> Option<Arc<ShadowMask>> {
        self.clock += 1;
        let clock = self.clock;
        self.entries.get_mut(&key).map(|(mask, used)| {
            *used = clock;
            Arc::clone(mask)
        })
    }

    /// Cache `mask`, evicting the least recently used masks to make room.
    /// Returns the mask to use, which is the cached one if another thread
    /// built the same size first.
    fn insert(&mut self, key: (usize, usize, u32), mask: Arc<ShadowMask>) -> Arc<ShadowMask> {
        if let Some(existing) = self.get(key) {
            return existing;
        }
        let size = mask.alpha.len();
        if size > self.max_bytes {
            return mask;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries || self.bytes + size > self.max_bytes)
        {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key)
            else {
                break;
            };
            if let Some((evicted, _)) = self.entries.remove(&oldest) {
                self.bytes -= evicted.alpha.len();
            }
        }
        self.clock += 1;
        self.bytes += size;
        self.entries.insert(key, (Arc::clone(&mask), self.clock));
        mask
    }
}

fn shadow_mask_cache() -> &'static Mutex<ShadowMaskCache> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<ShadowMaskCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(ShadowMaskCache::new(
            MAX_SHADOW_MASKS,
            MAX_SHADOW_MASK_CACHE_BYTES,
        ))
    })
}

fn ensure_shadow_mask(outer_w: usize, outer_h: usize) -> Arc<ShadowMask> {
    let key = (outer_w, outer_h, ui_scale::current().percent());
    if let Ok(mut cache) = shadow_mask_cache().lock() {
        if let Some(mask) = cache.get(key) {
            return mask;
        }
    }
    // Build outside the lock so a slow build can't stall other paints, then
    // insert under the lock.
    let mask = Arc::new(build_shadow_mask(outer_w, outer_h));
    match shadow_mask_cache().lock() {
        Ok(mut cache) => cache.insert(key, mask),
        Err(_) => mask,
    }
}

fn build_shadow_mask(outer_w: usize, outer_h: usize) -> ShadowMask {
    let mask_w = outer_w + SHADOW_PAD_LEFT + SHADOW_PAD_RIGHT;
    let mask_h = outer_h + SHADOW_PAD_TOP + SHADOW_PAD_BOTTOM;
    // Paint shadow layers onto a white scratch surface; after blending,
    // each pixel's red channel records (255 − combined_shadow_alpha).
    let mut scratch = vec![0x00ff_ffff_u32; mask_w * mask_h];
    {
        let mut canvas =
            SurfaceCanvas::new(scratch.as_mut_slice(), mask_w as u32, mask_h as u32, mask_w);
        let local_rect = Rect {
            x: SHADOW_PAD_LEFT,
            y: SHADOW_PAD_TOP,
            width: outer_w,
            height: outer_h,
        };
        for step in 0..WINDOW_SHADOW_STEPS {
            let alpha = 52u32.saturating_sub((step as u32).saturating_mul(7)) as u8;
            if alpha == 0 {
                break;
            }
            let inset = step + 1;
            let layer = Rect {
                x: local_rect.x.saturating_sub(inset),
                y: local_rect.y.saturating_sub(inset / 2).saturating_add(3),
                width: local_rect.width.saturating_add(inset * 2),
                height: local_rect.height.saturating_add(inset + 2),
            };
            canvas.fill_rounded_rect_alpha(layer, COLOR_SHADOW, alpha, window_radius() + step);
        }
    }
    let alpha: Vec<u8> = scratch
        .iter()
        .map(|p| 255u8.saturating_sub(((p >> 16) & 0xff) as u8))
        .collect();
    ShadowMask {
        alpha,
        width: mask_w,
        height: mask_h,
    }
}

pub(super) fn draw_window_shadow(canvas: &mut SurfaceCanvas<'_>, rect: Rect) {
    if rect.is_empty() {
        return;
    }
    let mask = ensure_shadow_mask(rect.width, rect.height);
    let dst_x = rect.x.saturating_sub(SHADOW_PAD_LEFT);
    let dst_y = rect.y.saturating_add(SHADOW_PAD_TOP);
    canvas.blit_alpha_mask(
        &mask.alpha,
        mask.width,
        mask.height,
        dst_x,
        dst_y,
        COLOR_SHADOW,
    );
}

#[cfg(test)]
mod shadow_cache_tests {
    use super::*;

    fn mask(width: usize, height: usize) -> Arc<ShadowMask> {
        Arc::new(build_shadow_mask(width, height))
    }

    #[test]
    fn the_cache_never_holds_more_than_its_entry_limit() {
        let mut cache = ShadowMaskCache::new(4, usize::MAX);
        for width in 40..80 {
            cache.insert((width, 50, 200), mask(width, 50));
        }
        assert_eq!(cache.entries.len(), 4);
        let counted: usize = cache.entries.values().map(|(m, _)| m.alpha.len()).sum();
        assert_eq!(cache.bytes, counted, "byte accounting matches the entries");
    }

    #[test]
    fn the_least_recently_used_mask_is_evicted_first() {
        let mut cache = ShadowMaskCache::new(2, usize::MAX);
        cache.insert((40, 50, 200), mask(40, 50));
        cache.insert((41, 50, 200), mask(41, 50));
        assert!(cache.get((40, 50, 200)).is_some(), "touch the older entry");
        cache.insert((42, 50, 200), mask(42, 50));
        assert!(
            cache.get((40, 50, 200)).is_some(),
            "recently used entry survives"
        );
        assert!(
            cache.get((41, 50, 200)).is_none(),
            "the idle entry was evicted"
        );
    }

    #[test]
    fn a_mask_over_the_byte_limit_is_used_but_not_retained() {
        let mut cache = ShadowMaskCache::new(8, 1024);
        let big = mask(200, 200);
        assert!(big.alpha.len() > 1024);
        let used = cache.insert((200, 200, 200), Arc::clone(&big));
        assert!(Arc::ptr_eq(&used, &big));
        assert!(cache.entries.is_empty() && cache.bytes == 0);
    }

    #[test]
    fn inserting_a_size_twice_keeps_the_first_mask() {
        let mut cache = ShadowMaskCache::new(4, usize::MAX);
        let first = cache.insert((40, 50, 200), mask(40, 50));
        let second = cache.insert((40, 50, 200), mask(40, 50));
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.entries.len(), 1);
    }
}

#[cfg(test)]
mod rail_cache_tests {
    use super::*;

    #[test]
    fn prepared_rail_matches_previous_path_and_can_be_reused() {
        let mut background = vec![0x00112233; 64 * 32];
        for (i, pixel) in background.iter_mut().enumerate() {
            *pixel ^= (i as u32 * 7) & 0xff;
        }
        let rect = Rect { x: 3, y: 12, width: 57, height: 8 };
        let backdrop = || Backdrop { pixels: &background, stride: 64 };
        let mut reference = background.clone();
        let mut canvas = SurfaceCanvas::new(&mut reference, 64, 32, 64);
        draw_panel_shadow(&mut canvas, rect);
        super::super::glass::draw_glass_panel(
            &mut canvas, backdrop(), rect,
            GlassStyle { radius: rail_radius(), shade_alpha: 46, tint_alpha: 34, edge_alpha: 150 },
        );
        let mut retained = prepare_rail_surface(backdrop(), rect);
        let ptr = retained.as_ref().unwrap().pixels.as_ptr();
        for _ in 0..2 {
            let mut pixels = background.clone();
            let mut canvas = SurfaceCanvas::new(&mut pixels, 64, 32, 64);
            draw_rail_panel(&mut canvas, backdrop(), rect, &mut retained);
            assert_eq!(pixels, reference);
            assert_eq!(retained.as_ref().unwrap().pixels.as_ptr(), ptr);
        }
        let moved = Rect { y: 14, ..rect };
        let mut pixels = background.clone();
        draw_rail_panel(&mut SurfaceCanvas::new(&mut pixels, 64, 32, 64),
                        backdrop(), moved, &mut retained);
        assert_eq!(retained.unwrap().rect, moved);
    }
}
