//! Renderer module root: orchestrates the per-frame paint pipeline and
//! re-exports the public surface used by other modules. The actual
//! drawing primitives live in focused submodules:
//!
//! * [`colors`] — the glass palette.
//! * [`background`] — mesh-gradient wallpaper with soft glows.
//! * [`glass`] — frosted glass panels: blurred backdrop, tint, edge.
//! * [`chrome`] — topbar, dock, home grid, window chrome, shadows.
//! * [`icons`] — app icon themes and shape glyphs.

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::app::{
    AppState, ConsoleWindow, CursorMotion, DesktopChromeBuild, DesktopChromeBuildPhase,
    DesktopSurfaceCache, WindowId,
};
use crate::canvas::{
    CURSOR_TEXTURE_SIZE, CURSOR_VISUAL_RADIUS, Rect, SurfaceCanvas, cursor_raster_bounds,
    cursor_raster_key, render_cursor_bgra_strided,
};
use crate::gpu_scene::{
    AtlasLayoutPacker, GpuAtlasPacker, GpuExternalVirglRegion, GpuLayerKind, GpuLayerTransform,
    GpuSceneError, GpuSceneLayer, GpuTextureCapability, GpuTextureRegion,
};
use crate::layout::{
    WINDOW_SHADOW_STEPS, clamp_window_rect,
    default_console_window_rect as layout_default_console_window_rect, desktop_bounds, home_cell,
    home_clock, launcher_button_rect as layout_launcher_button_rect, taskbar_rail_rect,
    taskbar_slot_rect as layout_taskbar_slot_rect,
    wayland_client_rect as layout_wayland_client_rect,
    wayland_outer_rect as layout_wayland_outer_rect,
};
use crate::sys::{ConsoleSessionHandle, diag_line, ui_profile_enabled};
use crate::wayland::{VirglSurfaceSnapshot, WaylandWindowSnapshot};

mod background;
mod chrome;
mod colors;
mod fragments;
mod glass;
mod icons;

mod atlas_scene;
mod atlas_updates;
mod software_scene;
mod wayland_layers;

pub(crate) use atlas_scene::{build_gpu_atlas_scene, has_visible_virgl_window, build_composited_gpu_atlas_scene, PlannedWindow, gpu_window_draw_plan, gpu_scene_layout_signature, gpu_scene_reuse_signature, gpu_dock_layout_signature, gpu_dock_reuse_signature};
use atlas_scene::*;
pub(crate) use atlas_updates::{update_gpu_desktop_clock, update_dock_gpu_texture, update_cropped_dock_texture, update_gpu_layer_destinations, update_wayland_gpu_textures_ext, update_cropped_wayland_textures, update_cropped_console_textures, update_cropped_console_windows_textures, update_console_gpu_textures};
use atlas_updates::*;
pub(crate) use wayland_layers::{update_gpu_cursor_texture, gpu_cursor_layer};
use wayland_layers::*;
pub(crate) use software_scene::{render_boot_frame, render_rect, step_desktop_chrome_build};
use software_scene::*;
pub(crate) use background::{DesktopBackground, start_desktop_background_loader};
pub(crate) use chrome::RailSurface;
pub(crate) use fragments::WaylandOpaqueCacheEntry;

const SLOW_DESKTOP_REFRESH_THRESHOLD: Duration = Duration::from_millis(8);
const MAX_DESKTOP_REFRESH_LOGS: usize = 6;
const MAX_DESKTOP_PENDING_LOGS: usize = 3;

static DESKTOP_REFRESH_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
static DESKTOP_PENDING_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);

// ----- public geometry wrappers -----
//
// Several callers across `app/`, `main.rs`, and `wayland.rs` reach into
// the renderer for these geometry helpers. They live in `crate::layout`
// these days; the wrappers here keep the existing call sites intact and
// can be removed once everything switches over.

/// Everything a launcher-list change repaints: the home-screen grid, which
/// fills the desktop.
pub(crate) fn launcher_dirty_rect(width: u32, height: u32) -> Rect {
    desktop_bounds(width, height)
}

pub(crate) fn taskbar_dirty_rect(width: u32, height: u32) -> Rect {
    shadow_bounds(taskbar_rail_rect(width as usize, height as usize), 3)
}

pub(crate) fn console_window_dirty_rect(rect: Rect) -> Rect {
    shadow_bounds(rect, WINDOW_SHADOW_STEPS)
}

pub(crate) fn wayland_window_dirty_rect(window: &WaylandWindowSnapshot) -> Rect {
    shadow_bounds(wayland_window_outer_rect(window), WINDOW_SHADOW_STEPS)
}

pub(crate) fn default_console_window_rect(width: u32, height: u32, index: usize) -> Rect {
    layout_default_console_window_rect(width, height, index)
}

pub(crate) fn clamp_console_window_rect(width: u32, height: u32, rect: Rect) -> Rect {
    clamp_window_rect(width, height, rect)
}

/// Chrome outer rect of a Wayland surface.
///
/// We use the *frame* dimensions stored on the surface — which the
/// compositor clamps to the available desktop region on every commit — so
/// even a client that ignores our `xdg_toplevel.configure` cannot push its
/// chrome over the topbar or dock.
pub(crate) fn wayland_window_outer_rect(window: &WaylandWindowSnapshot) -> Rect {
    let client_w = window.width.min(window.frame.width);
    let client_h = window.height.min(window.frame.height);
    if window.server_decoration {
        layout_wayland_outer_rect(window.frame.x, window.frame.y, client_w, client_h)
    } else {
        Rect {
            x: window.frame.x,
            y: window.frame.y,
            width: client_w,
            height: client_h,
        }
    }
}

pub(crate) fn wayland_window_client_rect(outer: Rect) -> Rect {
    layout_wayland_client_rect(outer)
}

pub(crate) fn wayland_window_client_rect_for(window: &WaylandWindowSnapshot, outer: Rect) -> Rect {
    if window.server_decoration {
        wayland_window_client_rect(outer)
    } else {
        outer
    }
}

pub(crate) fn wayland_window_damage_rect(window: &WaylandWindowSnapshot, damage: Rect) -> Rect {
    if damage.is_empty() {
        return Rect::empty();
    }

    let client = wayland_window_client_rect_for(window, wayland_window_outer_rect(window));
    Rect {
        x: client.x.saturating_add(damage.x),
        y: client.y.saturating_add(damage.y),
        width: damage.width,
        height: damage.height,
    }
    .intersect(client)
}

pub(crate) fn launcher_button_rect(width: u32, height: u32, count: usize, index: usize) -> Rect {
    layout_launcher_button_rect(width, height, count, index)
}

pub(crate) fn taskbar_slot_rect(width: u32, height: u32, index: usize) -> Rect {
    layout_taskbar_slot_rect(width, height, index)
}

// ----- top-level entry points -----

pub(crate) fn render_frame(state: &mut AppState) {
    refresh_desktop_surface(state);

    let width = state.surface.width;
    let height = state.surface.height;
    let stride_pixels = state.surface.stride_bytes as usize / 4;
    let order = state.window_draw_order();
    let pixels = state.frame.pixels_mut();
    let mut canvas = SurfaceCanvas::new(pixels, width, height, stride_pixels);

    render_scene(
        &mut canvas,
        width,
        height,
        state.cursor_x,
        state.cursor_y,
        state.cursor_motion,
        state.focused_session_handle,
        state.focused_wayland_surface_id,
        &state.desktop_cache,
        &mut state.console_windows,
        &state.wayland_windows,
        &order,
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtlasRegionKind {
    Desktop,
    WaylandCsd {
        surface_id: u32,
    },
    WaylandSsd {
        surface_id: u32,
        focused: bool,
        outer_width: usize,
        outer_height: usize,
        title_hash: u64,
    },
    Console {
        session_handle: u64,
        focused: bool,
    },
    Dock,
    Cursor {
        sprite_index: u8,
        cos: i32,
        sin: i32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AtlasRegionEntry {
    pub(crate) atlas_rect: Rect,
    pub(crate) source_rect: Rect,
    pub(crate) kind: AtlasRegionKind,
    pub(crate) content_version: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetainedAtlasAction {
    ReuseAll,
    ReuseInteriorOnly,
    WriteAndDiff,
}

pub(crate) fn cursor_region_kind(motion: CursorMotion) -> AtlasRegionKind {
    let (index, cos, sin) = cursor_raster_key(motion);
    AtlasRegionKind::Cursor { sprite_index: index as u8, cos, sin }
}

pub(super) fn wayland_ssd_title_hash(window: &WaylandWindowSnapshot) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |value: u64| {
        hash ^= value;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    mix(crate::font::asset_revision());
    for &byte in window.title.as_bytes() {
        mix(u64::from(byte));
    }
    hash
}

pub(super) fn padded_outer_rect(inner: Rect) -> Rect {
    Rect {
        x: inner.x.saturating_sub(AtlasLayoutPacker::PADDING),
        y: inner.y.saturating_sub(AtlasLayoutPacker::PADDING),
        width: inner.width.saturating_add(AtlasLayoutPacker::PADDING * 2),
        height: inner.height.saturating_add(AtlasLayoutPacker::PADDING * 2),
    }
}

/// A window relayout can coincide with a new wallpaper. The full desktop
/// is always packed first. Keep its actual predecessor version only when
/// both its source and its atlas placement match exactly. The submitter
/// schedules the outstanding version through the bounded desktop patcher.
fn desktop_for_relayout(
    retained: Option<&[AtlasRegionEntry]>,
    next: AtlasRegionEntry,
) -> AtlasRegionEntry {
    retained.unwrap_or_default().iter().copied().find(|previous| {
        previous.kind == AtlasRegionKind::Desktop
            && previous.atlas_rect == next.atlas_rect
            && previous.source_rect == next.source_rect
    }).unwrap_or(next)
}

pub(super) fn classify_retained_atlas_region(
    retained: Option<&[AtlasRegionEntry]>,
    next: &AtlasRegionEntry,
) -> RetainedAtlasAction {
    let Some(retained) = retained else {
        return RetainedAtlasAction::WriteAndDiff;
    };
    let mut interior_match = false;
    for prev in retained {
        if prev.kind != next.kind || prev.content_version != next.content_version {
            continue;
        }
        if prev.atlas_rect == next.atlas_rect && prev.source_rect == next.source_rect {
            return RetainedAtlasAction::ReuseAll;
        }
        let pa = prev.atlas_rect;
        let na = next.atlas_rect;
        if na.x >= pa.x
            && na.y >= pa.y
            && na.x + na.width <= pa.x + pa.width
            && na.y + na.height <= pa.y + pa.height
        {
            let dx = na.x - pa.x;
            let dy = na.y - pa.y;
            if next.source_rect.x == prev.source_rect.x.saturating_add(dx)
                && next.source_rect.y == prev.source_rect.y.saturating_add(dy)
                && next.source_rect.width == na.width
                && next.source_rect.height == na.height
            {
                interior_match = true;
            }
        }
    }
    if interior_match {
        RetainedAtlasAction::ReuseInteriorOnly
    } else {
        RetainedAtlasAction::WriteAndDiff
    }
}

pub(crate) struct GpuAtlasScene {
    pub(crate) cropped: bool,
    pub(crate) used_height: usize,
    pub(crate) dock_source_rect: Option<Rect>,
    /// Cropped scenes only: retained fragment placement for the dock so
    /// title/focus changes patch visible dock fragments instead of rebuilding.
    pub(crate) cropped_dock_destination: Rect,
    pub(crate) cropped_dock_fragments: Vec<(Rect, Rect)>,
    pub(crate) layers: Vec<GpuSceneLayer>,
    pub(crate) cursor_source_rect: Rect,
    pub(crate) wayland_bindings: Vec<WaylandAtlasBinding>,
    pub(crate) console_bindings: Vec<ConsoleAtlasBinding>,
    pub(crate) virgl_holds: Vec<VirglSurfaceSnapshot>,
    /// Cropped scenes only: retained fragment placement per visible Wayland
    /// window, so a client commit patches its fragments instead of
    /// rebuilding the whole atlas.
    pub(crate) cropped_wayland_bindings: Vec<CroppedWaylandBinding>,
    /// Cropped scenes only: retained fragment placement per visible console
    /// window, so terminal updates patch only that console's fragments instead
    /// of forcing a full rebuild on every frame.
    pub(crate) cropped_console_bindings: Vec<CroppedConsoleBinding>,
    pub(crate) cropped_reusable: bool,
    /// Provenance of every region placed in this scene.
    pub(crate) regions: Vec<AtlasRegionEntry>,
    /// Incremental rebuild only: padded outer rectangles written into the
    /// scratch atlas that must be diffed and committed into the retained atlas.
    pub(crate) changed_outer_rects: Vec<Rect>,
    /// Incremental rebuild only: inner atlas rectangles whose interior already
    /// lives in the retained atlas and only need their 1-px padding border zeroed.
    pub(crate) border_only_rects: Vec<Rect>,
}

/// One visible Wayland window inside a cropped (occlusion-fragment) scene.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CroppedWaylandBinding {
    pub(crate) surface_id: u32,
    pub(crate) content_version: u64,
    /// Outer window rectangle the fragments were cut from.
    pub(crate) outer: Rect,
    pub(crate) focused: bool,
    /// Exact client-local subrectangle proven opaque and used to occlude lower
    /// layers. Translucent damage outside this box (e.g. CSD rounded corners)
    /// does not invalidate occlusion.
    pub(crate) opaque_local: Rect,
    /// `(source rect in outer-window coordinates, atlas region)`.
    pub(crate) fragments: Vec<(Rect, Rect)>,
}

/// One visible console window inside a cropped (occlusion-fragment) scene.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CroppedConsoleBinding {
    pub(crate) session_handle: u64,
    pub(crate) content_version: u64,
    pub(crate) outer: Rect,
    pub(crate) focused: bool,
    /// `(source rect in outer-window coordinates, atlas region)`.
    pub(crate) fragments: Vec<(Rect, Rect)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WaylandAtlasBinding {
    pub(crate) surface_id: u32,
    pub(crate) content_version: u64,
    pub(crate) source_rect: Rect,
    pub(crate) outer_size: (usize, usize),
    pub(crate) client_size: (usize, usize),
    pub(crate) layer_index: usize,
    pub(crate) focused: bool,
    pub(crate) external_virgl: bool,
    pub(crate) server_decoration: bool,
}

fn virgl_external_region(snapshot: &VirglSurfaceSnapshot) -> GpuExternalVirglRegion {
    let token = u64::try_from(snapshot.spec.fd.as_raw_fd())
        .ok()
        .and_then(|raw| raw.checked_add(1))
        .unwrap_or(1);
    GpuExternalVirglRegion {
        token,
        generation: 1,
        width: snapshot.spec.width,
        height: snapshot.spec.height,
        stride_bytes: snapshot.spec.stride_bytes,
        pixel_format: snapshot.spec.pixel_format,
        source_rect: snapshot.source_rect,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConsoleAtlasBinding {
    pub(crate) session_handle: u64,
    pub(crate) content_version: u64,
    pub(crate) source_rect: Rect,
    pub(crate) layer_index: usize,
    pub(crate) focused: bool,
}


#[cfg(test)]
mod tests;
