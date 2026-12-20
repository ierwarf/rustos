mod bootstrap;
mod input;
mod launch;
mod runtime;
mod stacking;

pub(crate) use stacking::{WindowId, WindowStack, window_hit_test};

pub(crate) use bootstrap::start_launcher_program_loader;
pub(crate) use runtime::{
    ConsoleCommandDispatcher, ConsoleCommandSnapshot, drain_console_refreshes,
    start_console_command_dispatcher, start_console_refresh_worker,
};

use std::os::fd::OwnedFd;
use std::string::String;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use std::vec::Vec;

use crate::canvas;
use crate::cursor_sprites::CURSOR_SPRITE_MAX_DISTANCE;
use crate::gpu_runtime::GpuCompositorRuntime;
use crate::profile;
use crate::sys::{
    ConsoleSessionHandle, DisplayInfo, DisplaySurfaceCreate, SurfaceMapping, diag_line,
};
use crate::terminal::TerminalState;
use crate::wayland::WaylandWindowSnapshot;

pub(crate) const INPUT_EVENT_BATCH: usize = 256;
pub(crate) const MAX_INPUT_READ_BATCHES_PER_TICK: usize = 8;
pub(crate) const MAX_RUNNING_PROGRAMS: usize = 8;
pub(crate) const INPUT_PROCESS_BUDGET: Duration = Duration::from_millis(8);
pub(crate) const CONSOLE_POLL_SLEEP: Duration = Duration::from_millis(16);
pub(crate) const CURSOR_BLINK_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const CURSOR_MOTION_SETTLE_INTERVAL: Duration = Duration::from_micros(8_333);
pub(crate) const HIDDEN_RUNTIME_PROGRAM_TITLES: &[&str] = &["UI Server"];

const PAGE_SIZE: usize = 4096;
const MAX_DISPLAY_WIDTH: u32 = 7680;
const MAX_DISPLAY_HEIGHT: u32 = 4320;
const CURSOR_MOTION_HOLD_TICKS: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CursorMotion {
    pub(crate) dx: i32,
    pub(crate) dy: i32,
    pub(crate) sprite_index: u8,
}

impl CursorMotion {
    pub(crate) const fn stationary() -> Self {
        Self {
            dx: 1,
            dy: 0,
            sprite_index: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct InputProcessingResult {
    pub(crate) visual_update: VisualUpdate,
    pub(crate) backlog_remaining: bool,
    pub(crate) input_events: u64,
    pub(crate) pointer_motion_events: u64,
    pub(crate) pointer_position_events: u64,
}

const MAX_PARTIAL_RECTS: usize = 32;
const MAX_PARTIAL_RECT_PIXELS: u64 = 16 * 1024;
const PARTIAL_RECT_MERGE_NUMERATOR: u64 = 5;
const PARTIAL_RECT_MERGE_DENOMINATOR: u64 = 4;
const FULL_REDRAW_PROMOTION_NUMERATOR: u64 = 9;
const FULL_REDRAW_PROMOTION_DENOMINATOR: u64 = 10;
const MAX_WAYLAND_SYNC_LOGS: usize = 8;

static WAYLAND_SYNC_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Debug, Default)]
pub(crate) struct VisualUpdate {
    pub(crate) needs_full_redraw: bool,
    partial_rects: Vec<canvas::Rect>,
    scene_dirty: bool,
}

impl VisualUpdate {
    pub(crate) fn full() -> Self {
        Self {
            needs_full_redraw: true,
            partial_rects: Vec::new(),
            scene_dirty: true,
        }
    }

    pub(crate) fn partial(rect: canvas::Rect) -> Self {
        let mut update = Self::default();
        update.add_partial_rect(rect);
        update
    }

    pub(crate) fn cursor(rect: canvas::Rect) -> Self {
        let mut update = Self::default();
        update.add_cursor_rect(rect);
        update
    }

    pub(crate) fn copy_from(&mut self, other: &Self) {
        self.needs_full_redraw = other.needs_full_redraw;
        self.scene_dirty = other.scene_dirty;
        self.partial_rects.clone_from(&other.partial_rects);
    }

    pub(crate) fn add_cursor_rect(&mut self, rect: canvas::Rect) {
        if !self.needs_full_redraw {
            self.merge_partial_rect(rect);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.needs_full_redraw && self.partial_rects.is_empty()
    }

    pub(crate) fn absorb(&mut self, other: Self) {
        self.scene_dirty |= other.scene_dirty;
        if self.needs_full_redraw || other.needs_full_redraw {
            self.request_full();
            return;
        }

        for rect in other.partial_rects {
            self.merge_partial_rect(rect);
        }
    }

    pub(crate) fn add_partial_rect(&mut self, rect: canvas::Rect) {
        // Content damage must refresh retained textures even when no window
        // moved. Cursor-only damage uses `cursor` and never enters this path.
        self.scene_dirty |= !rect.is_empty();
        if self.needs_full_redraw {
            return;
        }
        self.merge_partial_rect(rect);
    }

    pub(crate) fn partial_rects(&self) -> &[canvas::Rect] {
        &self.partial_rects
    }

    pub(crate) fn scene_dirty(&self) -> bool {
        self.scene_dirty
    }

    pub(crate) fn request_full(&mut self) {
        self.needs_full_redraw = true;
        self.scene_dirty = true;
        self.partial_rects.clear();
    }

    pub(crate) fn promote_large_partial(&mut self, width: u32, height: u32) {
        if self.needs_full_redraw || self.partial_rects.is_empty() {
            return;
        }

        let screen_area = u64::from(width) * u64::from(height);
        let dirty_area = self
            .partial_rects
            .iter()
            .fold(0_u64, |area, rect| area.saturating_add(rect_area(*rect)));
        if dirty_area.saturating_mul(FULL_REDRAW_PROMOTION_DENOMINATOR)
            >= screen_area.saturating_mul(FULL_REDRAW_PROMOTION_NUMERATOR)
        {
            self.request_full();
        }
    }

    pub(crate) fn split_large_partials(&mut self, split: &mut Vec<canvas::Rect>) {
        if self.needs_full_redraw || self.partial_rects.is_empty() {
            return;
        }

        split.clear();
        split.reserve(self.partial_rects.len());
        for rect in self.partial_rects.drain(..) {
            let area = rect_area(rect);
            if area <= MAX_PARTIAL_RECT_PIXELS || rect.width == 0 {
                split.push(rect);
                continue;
            }

            let strip_height = ((MAX_PARTIAL_RECT_PIXELS / rect.width as u64) as usize)
                .max(1)
                .min(rect.height);
            let mut y = rect.y;
            let end_y = rect.y.saturating_add(rect.height);
            while y < end_y {
                let height = strip_height.min(end_y - y);
                split.push(canvas::Rect {
                    x: rect.x,
                    y,
                    width: rect.width,
                    height,
                });
                y = y.saturating_add(height);
            }
        }
        core::mem::swap(&mut self.partial_rects, split);
    }

    pub(crate) fn coalesce_tight_partials(&mut self) {
        if self.needs_full_redraw || self.partial_rects.len() < 2 {
            return;
        }

        let mut index = 0;
        while index < self.partial_rects.len() {
            let mut merged = false;
            let mut other = index + 1;
            while other < self.partial_rects.len() {
                let a = self.partial_rects[index];
                let b = self.partial_rects[other];
                let union = a.union(b);
                let separate_area = rect_area(a)
                    .saturating_add(rect_area(b))
                    .saturating_sub(rect_area(a.intersect(b)));
                if should_merge_partial_rects(union, separate_area) {
                    self.partial_rects[index] = union;
                    self.partial_rects.swap_remove(other);
                    merged = true;
                    break;
                }
                other += 1;
            }
            if !merged {
                index += 1;
            }
        }
    }

    pub(crate) fn clear(&mut self) {
        self.needs_full_redraw = false;
        self.partial_rects.clear();
        self.scene_dirty = false;
    }

    fn merge_partial_rect(&mut self, rect: canvas::Rect) {
        if rect.is_empty() {
            return;
        }

        if let Some(index) = self.tight_merge_target(rect) {
            self.partial_rects[index] = self.partial_rects[index].union(rect);
            return;
        }

        if self.partial_rects.len() < MAX_PARTIAL_RECTS {
            self.partial_rects.push(rect);
            return;
        }

        let index = self.lowest_growth_merge_target(rect).unwrap_or(0);
        self.partial_rects[index] = self.partial_rects[index].union(rect);
    }

    fn tight_merge_target(&self, rect: canvas::Rect) -> Option<usize> {
        self.partial_rects.iter().position(|existing| {
            let union = existing.union(rect);
            let separate_area = rect_area(*existing)
                .saturating_add(rect_area(rect))
                .saturating_sub(rect_area(existing.intersect(rect)));
            should_merge_partial_rects(union, separate_area)
        })
    }

    fn lowest_growth_merge_target(&self, rect: canvas::Rect) -> Option<usize> {
        self.partial_rects
            .iter()
            .enumerate()
            .min_by_key(|(_, existing)| {
                rect_area(existing.union(rect)).saturating_sub(rect_area(**existing))
            })
            .map(|(index, _)| index)
    }
}

fn rect_area(rect: canvas::Rect) -> u64 {
    (rect.width as u64).saturating_mul(rect.height as u64)
}

fn should_merge_partial_rects(union: canvas::Rect, separate_area: u64) -> bool {
    rect_area(union).saturating_mul(PARTIAL_RECT_MERGE_DENOMINATOR)
        <= separate_area.saturating_mul(PARTIAL_RECT_MERGE_NUMERATOR)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LauncherProgram {
    pub(crate) desktop_file_id: String,
    pub(crate) title: String,
}

#[derive(Default)]
pub(crate) struct WindowSurfaceCache {
    pub(crate) font_asset_revision: u64,
    pub(crate) pixels: Vec<u32>,
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) focused: bool,
    pub(crate) valid: bool,
    pub(crate) content_version: u64,
    // Only safe for a consumer that holds the exact previous surface version.
    last_partial: Option<(u64, canvas::Rect)>,
}

impl WindowSurfaceCache {
    pub(crate) fn record_damage(&mut self, partial: Option<canvas::Rect>) {
        self.last_partial = partial.map(|rect| (self.content_version, rect));
        self.content_version = self.content_version.wrapping_add(1).max(1);
    }

    pub(crate) fn damage_since(&self, version: u64) -> canvas::Rect {
        if let Some((base, rect)) = self.last_partial {
            if base == version {
                return rect;
            }
        }
        canvas::Rect { x: 0, y: 0, width: self.width, height: self.height }
    }
}

pub(crate) enum DesktopChromeBuildPhase {
    CopyRows { next_row: usize },
    DrawRailShadow { step: usize },
    DrawRailSurface,
    DrawLauncher { next_index: usize },
    DrawClock,
}

/// Off-frame staging buffer for time-sliced desktop wallpaper/chrome rebuilds.
/// While this advances one small slice per UI turn, `DesktopSurfaceCache.pixels`
/// remains a complete, valid desktop so pointer/window frames never stall.
pub(crate) struct DesktopChromeBuild {
    pub(crate) background_pixels: Option<Vec<u32>>,
    pub(crate) rail: Option<crate::render::RailSurface>,
    pub(crate) pixels: Vec<u32>,
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) phase: DesktopChromeBuildPhase,
    pub(crate) asset_revision: u64,
    pub(crate) launchers_signature: u64,
}

#[derive(Default)]
pub(crate) struct DesktopSurfaceCache {
    // Composite output, ready to blit into the framebuffer surface.
    pub(crate) pixels: Vec<u32>,
    // Background-only render (gradient bands + grid). Kept separately so a
    // launcher list change only repaints the topbar strip on top of a clean
    // background copy instead of regenerating ~5 MiB of alpha blends.
    pub(crate) background_pixels: Vec<u32>,
    pub(crate) rail: Option<crate::render::RailSurface>,
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) background_valid: bool,
    pub(crate) chrome_valid: bool,
    /// Fresh worker-prepared exact wallpaper; consumed before the first repaint.
    pub(crate) clean_substrate: bool,
    /// Staged wallpaper/chrome rebuild advanced in small UI-loop slices.
    pub(crate) pending_chrome_build: Option<DesktopChromeBuild>,
    /// Chrome needs a sliced rebuild while keeping the current `pixels` live.
    pub(crate) pending_chrome_dirty: bool,
    pub(crate) content_version: u64,
    /// The last full repaint. Later versions of the same chrome differ only
    /// in the clock block and do not affect atlas layout or the dock backdrop.
    pub(crate) chrome_version: u64,
    /// The local minute the cached chrome's clock shows, or `None` when it
    /// shows no clock. A different minute means the chrome is stale.
    pub(crate) clock_minute: Option<i64>,
    /// The clock block is a minute behind. Only that block is repainted; the
    /// rails and launchers (the bulk of a chrome rebuild) stay cached.
    pub(crate) clock_stale: bool,
    /// When the system clock was last compared with `clock_minute`.
    pub(crate) clock_checked: Option<std::time::Instant>,
}

impl DesktopSurfaceCache {
    pub(crate) fn invalidate_all(&mut self) {
        self.rail = None;
        self.background_valid = false;
        self.chrome_valid = false;
        self.clean_substrate = false;
        self.pending_chrome_build = None;
        self.pending_chrome_dirty = false;
    }

    pub(crate) fn invalidate_chrome(&mut self) {
        self.chrome_valid = false;
        self.pending_chrome_build = None;
        self.pending_chrome_dirty = false;
    }

    pub(crate) fn queue_chrome_rebuild(&mut self) {
        if self.fully_valid() {
            self.pending_chrome_dirty = true;
            self.pending_chrome_build = None;
        } else {
            self.invalidate_chrome();
        }
    }

    pub(crate) fn queue_background_upgrade(&mut self, background: crate::render::DesktopBackground) {
        self.pending_chrome_dirty = false;
        self.pending_chrome_build = Some(DesktopChromeBuild {
            background_pixels: Some(background.pixels),
            rail: background.rail,
            pixels: background.composite_seed,
            width: background.width,
            height: background.height,
            phase: DesktopChromeBuildPhase::DrawRailShadow { step: 0 },
            asset_revision: 0,
            launchers_signature: 0,
        });
    }

    pub(crate) fn has_pending_chrome_build(&self) -> bool {
        self.pending_chrome_dirty || self.pending_chrome_build.is_some()
    }

    pub(crate) fn fully_valid(&self) -> bool {
        self.background_valid && self.chrome_valid
    }

    /// Invalidate the chrome when the clock it shows is a minute behind.
    /// Returns whether it did. The system clock is only consulted once per
    /// [`CLOCK_POLL_INTERVAL`]: reading it every loop pass would cost a
    /// syscall per frame for a value that changes once a minute.
    pub(crate) fn refresh_clock(
        &mut self,
        now: std::time::Instant,
        clock_shown: bool,
        reading: impl FnOnce() -> Option<crate::clock::ClockReading>,
    ) -> bool {
        if self
            .clock_checked
            .is_some_and(|last| now.saturating_duration_since(last) < CLOCK_POLL_INTERVAL)
        {
            return false;
        }
        self.clock_checked = Some(now);
        // A pending rebuild will draw whatever minute it is by then, and a
        // display too small for a clock has nothing to keep fresh.
        if !self.chrome_valid || self.clock_stale || !clock_shown {
            return false;
        }
        if reading().map(|reading| reading.minute_key) == self.clock_minute {
            return false;
        }
        self.clock_stale = true;
        true
    }
}

pub(crate) const CLOCK_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) struct ConsoleWindow {
    pub(crate) session_handle: ConsoleSessionHandle,
    pub(crate) title: String,
    pub(crate) frame: canvas::Rect,
    pub(crate) minimized: bool,
    /// Saved frame from before the most recent maximize; `Some` while the
    /// window is currently maximized so the second click on the maximize
    /// button can restore it.
    pub(crate) pre_maximize_frame: Option<canvas::Rect>,
    pub(crate) terminal: TerminalState,
    pub(crate) output_cache: Vec<u8>,
    pub(crate) output_generation: u64,
    pub(crate) terminal_dirty: bool,
    pub(crate) surface_cache: WindowSurfaceCache,
}

impl ConsoleWindow {
    pub(crate) fn new(
        session_handle: ConsoleSessionHandle,
        title: String,
        frame: canvas::Rect,
        output_generation: u64,
    ) -> Self {
        Self {
            session_handle,
            title,
            frame,
            minimized: false,
            pre_maximize_frame: None,
            terminal: TerminalState::new(),
            output_cache: Vec::new(),
            output_generation,
            terminal_dirty: true,
            surface_cache: WindowSurfaceCache::default(),
        }
    }

    pub(crate) fn invalidate_surface(&mut self) {
        self.surface_cache.valid = false;
    }

    fn repaint_cursor_surface(&mut self) -> Option<canvas::Rect> {
        if !self.surface_cache.valid
            || self.surface_cache.width == 0
            || self.surface_cache.height == 0
        {
            return None;
        }
        let rect = self.terminal.cursor_cell_rect()?;
        let mut canvas = canvas::SurfaceCanvas::with_clip(
            self.surface_cache.pixels.as_mut_slice(),
            self.surface_cache.width as u32,
            self.surface_cache.height as u32,
            self.surface_cache.width,
            rect,
        );
        self.terminal.render_cursor_cell(&mut canvas);
        self.surface_cache.record_damage(Some(rect));
        Some(canvas::Rect {
            x: self.frame.x + rect.x,
            y: self.frame.y + rect.y,
            width: rect.width,
            height: rect.height,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DragTarget {
    Console(ConsoleSessionHandle),
    ConsoleResize {
        session_handle: ConsoleSessionHandle,
        edge: crate::layout::ResizeEdge,
        start_x: u32,
        start_y: u32,
        start_frame: canvas::Rect,
    },
    Wayland(u32),
    WaylandResize {
        surface_id: u32,
        edge: crate::layout::ResizeEdge,
        start_x: u32,
        start_y: u32,
        start_outer: canvas::Rect,
    },
}

impl DragTarget {
    pub(crate) fn console_session(self) -> Option<ConsoleSessionHandle> {
        match self {
            Self::Console(id)
            | Self::ConsoleResize {
                session_handle: id, ..
            } => Some(id),
            Self::Wayland(_) | Self::WaylandResize { .. } => None,
        }
    }

    pub(crate) fn wayland_surface(self) -> Option<u32> {
        match self {
            Self::Wayland(id) | Self::WaylandResize { surface_id: id, .. } => Some(id),
            Self::Console(_) | Self::ConsoleResize { .. } => None,
        }
    }
}

impl AppState {
    pub(crate) fn reveal_focused_terminal_cursor(&mut self) -> Option<canvas::Rect> {
        let window = self
            .console_windows
            .iter_mut()
            .find(|window| window.session_handle == self.focused_session_handle)?;
        if !window.terminal.show_cursor() {
            return None;
        }
        window.repaint_cursor_surface().or_else(|| {
            window.invalidate_surface();
            Some(window.frame)
        })
    }

    pub(crate) fn toggle_focused_terminal_cursor(&mut self) -> Option<canvas::Rect> {
        let window = self
            .console_windows
            .iter_mut()
            .find(|window| window.session_handle == self.focused_session_handle)?;
        if !window.terminal.toggle_cursor() {
            return None;
        }
        window.repaint_cursor_surface().or_else(|| {
            window.invalidate_surface();
            Some(window.frame)
        })
    }
}

pub(crate) struct AppState {
    pub(crate) display: DisplayInfo,
    pub(crate) surface: DisplaySurfaceCreate,
    display_fd: OwnedFd,
    gpu_compositor: Option<GpuCompositorRuntime>,
    display_presented_once: bool,
    pub(crate) input_fds: Vec<OwnedFd>,
    console_commands: ConsoleCommandDispatcher,
    surface_fd: OwnedFd,
    pub(crate) frame: SurfaceMapping,
    pub(crate) cursor_x: u32,
    pub(crate) cursor_y: u32,
    pub(crate) cursor_motion: CursorMotion,
    cursor_motion_hold_ticks: u8,
    pub(crate) left_button_down: bool,
    pub(crate) focused_session_handle: ConsoleSessionHandle,
    pub(crate) focused_wayland_surface_id: Option<u32>,
    pending_console_focus: Option<ConsoleSessionHandle>,
    pub(crate) desktop_cache: DesktopSurfaceCache,
    pub(crate) launcher_programs: Vec<LauncherProgram>,
    pub(crate) console_windows: Vec<ConsoleWindow>,
    window_stack: WindowStack,
    pending_wayland_placements: Vec<(u32, usize, usize)>,
    closing_console_sessions: Vec<ConsoleSessionHandle>,
    pub(crate) next_console_snapshot_index: usize,
    pub(crate) wayland_windows: Vec<WaylandWindowSnapshot>,
    pub(crate) wayland_opaque_cache: Vec<crate::render::WaylandOpaqueCacheEntry>,
    /// Client damage accepted from the compositor but not yet copied into the
    /// retained GPU atlas. A snapshot carries only the damage since the
    /// previous sync, while a present can be deferred by backpressure; without
    /// this accumulator a deferred present would drop a commit's damage and
    /// leave stale atlas pixels.
    pub(crate) wayland_pending_damage: Vec<(u32, canvas::Rect)>,
    dragging_window: Option<DragTarget>,
    drag_offset_x: usize,
    drag_offset_y: usize,
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    if align == 0 {
        return None;
    }
    let remainder = value % align;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(align - remainder)
    }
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

impl AppState {
    pub(crate) fn console_command_snapshot(&self) -> ConsoleCommandSnapshot {
        self.console_commands.snapshot()
    }

    /// Remove and return the undelivered client damage of one surface.
    pub(crate) fn take_wayland_pending_damage(&mut self, surface_id: u32) -> Option<canvas::Rect> {
        let index = self
            .wayland_pending_damage
            .iter()
            .position(|(id, _)| *id == surface_id)?;
        Some(self.wayland_pending_damage.swap_remove(index).1)
    }

    fn accumulate_wayland_damage(&mut self, windows: &[WaylandWindowSnapshot]) {
        self.wayland_pending_damage
            .retain(|(id, _)| windows.iter().any(|window| window.surface_id == *id));
        for window in windows {
            if window.damage.is_empty() {
                continue;
            }
            match self
                .wayland_pending_damage
                .iter_mut()
                .find(|(id, _)| *id == window.surface_id)
            {
                Some((_, pending)) => *pending = pending.union(window.damage),
                None => self
                    .wayland_pending_damage
                    .push((window.surface_id, window.damage)),
            }
        }
    }

    pub(crate) fn sync_wayland_windows(
        &mut self,
        windows: Vec<WaylandWindowSnapshot>,
    ) -> canvas::Rect {
        let before_dirty = self
            .wayland_stack_dirty_rect()
            .union(self.wayland_taskbar_dirty_rect());
        self.accumulate_wayland_damage(&windows);
        self.plan_new_wayland_placements(&windows);
        let previous_windows = std::mem::take(&mut self.wayland_windows);
        let previous_dragging = self.dragging_window;
        let previous_focus = self.focused_wayland_surface_id;
        let has_damage = windows.iter().any(|window| !window.damage.is_empty());
        let order_unchanged = previous_windows.len() == windows.len()
            && previous_windows
                .iter()
                .zip(windows.iter())
                .all(|(previous, next)| previous.surface_id == next.surface_id);
        if let Some(surface_id) = self.dragging_window.and_then(DragTarget::wayland_surface) {
            if windows
                .iter()
                .all(|window| window.surface_id != surface_id || window.minimized)
            {
                self.dragging_window = None;
            }
        }
        if let Some(surface_id) = self.focused_wayland_surface_id {
            if windows
                .iter()
                .all(|window| window.surface_id != surface_id || window.minimized)
            {
                self.focused_wayland_surface_id = None;
            }
        }

        if order_unchanged
            && previous_windows == windows
            && previous_dragging == self.dragging_window
            && previous_focus == self.focused_wayland_surface_id
            && !has_damage
        {
            // A Wayland turn may have returned our pixel aliases so a partial
            // commit can update its uniquely owned storage. Even unchanged
            // geometry must restore the current complete pixel snapshots.
            self.wayland_windows = windows;
            return canvas::Rect::empty();
        }

        if !order_unchanged {
            // A newly mapped toplevel Wayland window takes focus and rises to
            // the front, matching newly opened console windows and standard
            // desktop behavior.
            let newly_mapped = newly_mapped_focus_target(&previous_windows, &windows);
            self.wayland_windows = windows;
            if let Some(surface_id) = newly_mapped {
                self.focus_wayland_window(surface_id);
            } else {
                self.reconcile_window_stack();
            }
            return before_dirty
                .union(self.wayland_stack_dirty_rect())
                .union(self.wayland_taskbar_dirty_rect());
        }

        let mut dirty = canvas::Rect::empty();
        for (previous, window) in previous_windows.iter().zip(windows.iter()) {
            if previous.minimized != window.minimized
                || previous.frame != window.frame
                || previous.server_decoration != window.server_decoration
            {
                dirty = dirty.union(crate::render::wayland_window_dirty_rect(previous));
                dirty = dirty.union(crate::render::wayland_window_dirty_rect(window));
                continue;
            }

            if previous.title != window.title {
                let outer = crate::render::wayland_window_outer_rect(window);
                dirty = dirty.union(outer);
                dirty = dirty.union(self.wayland_taskbar_dirty_rect());
                continue;
            }

            if previous.content_version != window.content_version || !window.damage.is_empty() {
                let outer = crate::render::wayland_window_outer_rect(window);
                let rect = if window.damage.is_empty() {
                    crate::render::wayland_window_client_rect_for(window, outer)
                } else {
                    crate::render::wayland_window_damage_rect(window, window.damage)
                };
                dirty = dirty.union(rect);
            }
        }

        self.wayland_windows = windows;
        self.reconcile_window_stack();
        let focus_or_drag_changed = previous_dragging != self.dragging_window
            || previous_focus != self.focused_wayland_surface_id;
        let returned_dirty = if focus_or_drag_changed {
            before_dirty
                .union(dirty)
                .union(self.wayland_stack_dirty_rect())
                .union(self.wayland_taskbar_dirty_rect())
        } else {
            dirty
        };
        if profile::enabled() && has_damage {
            let log_index = WAYLAND_SYNC_LOG_COUNT.fetch_add(1, Ordering::Relaxed);
            if log_index < MAX_WAYLAND_SYNC_LOGS {
                diag_line(
                    format!(
                        "uiserver: wayland sync damage dirty={}x{}@{},{} returned={}x{}@{},{} stack_included={} windows={} focused_wayland={:?}",
                        dirty.width,
                        dirty.height,
                        dirty.x,
                        dirty.y,
                        returned_dirty.width,
                        returned_dirty.height,
                        returned_dirty.x,
                        returned_dirty.y,
                        focus_or_drag_changed,
                        self.wayland_windows.len(),
                        self.focused_wayland_surface_id,
                    )
                    .as_str(),
                );
            }
        }
        returned_dirty
    }

    pub(crate) fn record_cursor_motion(&mut self, previous_x: u32, previous_y: u32) {
        if previous_x == self.cursor_x && previous_y == self.cursor_y {
            return;
        }

        let dx = self.cursor_x as i64 - previous_x as i64;
        let dy = self.cursor_y as i64 - previous_y as i64;
        let distance = integer_sqrt(dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy)));
        self.cursor_motion = CursorMotion {
            dx: dx.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            dy: dy.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            sprite_index: distance.min(u64::from(CURSOR_SPRITE_MAX_DISTANCE)) as u8,
        };
        self.cursor_motion_hold_ticks = CURSOR_MOTION_HOLD_TICKS;
    }

    pub(crate) fn settle_cursor_motion(&mut self, width: u32, height: u32) -> canvas::Rect {
        if self.cursor_motion.sprite_index == 0 {
            return canvas::Rect::empty();
        }
        if self.cursor_motion_hold_ticks != 0 {
            self.cursor_motion_hold_ticks = self.cursor_motion_hold_ticks.saturating_sub(1);
            return canvas::Rect::empty();
        }

        let before = self.cursor_visual_dirty_rect(width, height);
        self.cursor_motion = CursorMotion::stationary();
        before.union(self.cursor_visual_dirty_rect(width, height))
    }

    pub(crate) fn cursor_motion_active(&self) -> bool {
        self.cursor_motion.sprite_index != 0
    }

    pub(crate) fn cursor_visual_dirty_rect(&self, width: u32, height: u32) -> canvas::Rect {
        canvas::cursor_dirty_rect(self.cursor_x, self.cursor_y, width, height)
    }

    pub(crate) fn wayland_stack_dirty_rect(&self) -> canvas::Rect {
        self.wayland_windows
            .iter()
            .fold(canvas::Rect::empty(), |dirty, window| {
                if window.minimized {
                    dirty
                } else {
                    dirty.union(crate::render::wayland_window_dirty_rect(window))
                }
            })
    }

    pub(crate) fn wayland_taskbar_dirty_rect(&self) -> canvas::Rect {
        crate::render::taskbar_dirty_rect(self.display.width, self.display.height)
    }

    pub(crate) fn wayland_window_rect_for_surface(&self, surface_id: u32) -> canvas::Rect {
        self.wayland_windows
            .iter()
            .find(|window| !window.minimized && window.surface_id == surface_id)
            .map(crate::render::wayland_window_dirty_rect)
            .unwrap_or_default()
    }

    pub(crate) fn wayland_visual_dirty_rect(&self) -> canvas::Rect {
        self.wayland_stack_dirty_rect()
            .union(self.wayland_taskbar_dirty_rect())
    }
}

#[cfg(test)]
mod visual_update_tests {
    use super::{VisualUpdate, canvas::Rect};

    fn damage() -> Rect {
        Rect {
            x: 40,
            y: 60,
            width: 80,
            height: 20,
        }
    }

    #[test]
    fn console_content_damage_refreshes_retained_scene_without_window_motion() {
        // apply_console_refresh starts with a default update and adds damage.
        let mut update = VisualUpdate::default();
        update.add_partial_rect(damage());
        assert!(update.scene_dirty());
        assert!(!update.needs_full_redraw);
        assert_eq!(update.partial_rects(), &[damage()]);

        let mut pending = VisualUpdate::default();
        pending.absorb(update);
        assert!(pending.scene_dirty());
        pending.clear();
        assert!(!pending.scene_dirty());
        assert!(pending.is_empty());
    }

    #[test]
    fn cursor_only_damage_keeps_retained_scene_fast_path() {
        let mut update = VisualUpdate::cursor(damage());
        update.absorb(VisualUpdate::cursor(damage()));
        assert!(!update.scene_dirty());
        assert!(!update.is_empty());
        update.add_partial_rect(damage());
        assert!(
            update.scene_dirty(),
            "content after cursor motion must not be lost"
        );
    }

    #[test]
    fn empty_damage_never_invalidates_the_scene() {
        let mut update = VisualUpdate::default();
        update.add_partial_rect(Rect::empty());
        assert!(update.is_empty());
        assert!(!update.scene_dirty());
    }

    #[test]
    fn newly_mapped_toplevel_wayland_window_becomes_focus_target() {
        use crate::wayland::WaylandWindowSnapshot;
        use std::sync::Arc;
        let win = |id, drag_icon, minimized| WaylandWindowSnapshot {
            surface_id: id,
            title: format!("win-{id}"),
            frame: Rect { x: 0, y: 0, width: 100, height: 100 },
            width: 100,
            height: 100,
            stride_pixels: 100,
            pixels: Arc::new(Vec::new()),
            virgl_dmabuf: None,
            has_alpha: true,
            content_version: 1,
            damage: Rect::empty(),
            minimized,
            server_decoration: true,
            drag_icon,
            popup: false,
            parent_surface_id: None,
        };
        let w1 = win(1, false, false);
        let w2 = win(2, false, false);
        let drag = win(3, true, false);
        let hidden = win(4, false, true);
        assert_eq!(super::newly_mapped_focus_target(&[], &[w1.clone()]), Some(1));
        assert_eq!(super::newly_mapped_focus_target(&[w1.clone()], &[w1.clone(), w2.clone()]), Some(2));
        assert_eq!(super::newly_mapped_focus_target(&[w1.clone(), w2.clone()], &[w2.clone(), w1.clone()]), None);
        assert_eq!(super::newly_mapped_focus_target(&[w1.clone()], &[w1.clone(), drag, hidden]), None);
        // A popup mapping over its parent never steals focus from it.
        let mut popup = win(5, false, false);
        popup.popup = true;
        assert_eq!(super::newly_mapped_focus_target(&[w1.clone()], &[w1.clone(), popup]), None);
    }
}

/// Returns the newest newly mapped, visible, non-drag-icon Wayland window so
/// opening an application raises and focuses it automatically.
fn newly_mapped_focus_target(
    previous: &[WaylandWindowSnapshot],
    next: &[WaylandWindowSnapshot],
) -> Option<u32> {
    next.iter().rev().find_map(|window| {
        (!window.drag_icon
            && !window.popup
            && !window.minimized
            && !previous
                .iter()
                .any(|old| old.surface_id == window.surface_id))
        .then_some(window.surface_id)
    })
}

#[cfg(test)]
mod clock_refresh_tests {
    use super::{CLOCK_POLL_INTERVAL, DesktopSurfaceCache};
    use crate::clock::ClockReading;
    use std::time::{Duration, Instant};

    fn reading(minute: i64) -> Option<ClockReading> {
        Some(ClockReading::from_unix(minute * 60, 0))
    }

    fn shown_at(minute: i64) -> DesktopSurfaceCache {
        DesktopSurfaceCache {
            chrome_valid: true,
            clock_minute: Some(minute),
            ..DesktopSurfaceCache::default()
        }
    }

    #[test]
    fn a_new_minute_marks_only_the_clock_stale_once() {
        let start = Instant::now();
        let mut cache = shown_at(100);
        assert!(
            !cache.refresh_clock(start, true, || reading(100)),
            "same minute"
        );
        assert!(cache.chrome_valid);

        let later = start + CLOCK_POLL_INTERVAL;
        assert!(
            cache.refresh_clock(later, true, || reading(101)),
            "next minute"
        );
        assert!(
            cache.chrome_valid && cache.clock_stale,
            "only the clock block is stale; the rails stay cached"
        );

        // The rebuild has not happened yet, so a second poll must not ask for
        // another repaint.
        let again = later + CLOCK_POLL_INTERVAL;
        assert!(!cache.refresh_clock(again, true, || reading(101)));
    }

    #[test]
    fn the_system_clock_is_not_read_more_than_once_per_interval() {
        let start = Instant::now();
        let mut cache = shown_at(100);
        assert!(!cache.refresh_clock(start, true, || reading(100)));
        let mut reads = 0;
        let soon = start + CLOCK_POLL_INTERVAL - Duration::from_millis(1);
        assert!(!cache.refresh_clock(soon, true, || {
            reads += 1;
            reading(999)
        }));
        assert_eq!(reads, 0);
        assert!(cache.chrome_valid, "a skipped poll changes nothing");
    }

    #[test]
    fn nothing_is_refreshed_without_a_clock_or_while_a_rebuild_is_pending() {
        let start = Instant::now();
        let mut hidden = shown_at(100);
        assert!(!hidden.refresh_clock(start, false, || reading(500)));

        let mut pending = shown_at(100);
        pending.chrome_valid = false;
        assert!(!pending.refresh_clock(start, true, || reading(500)));
    }

    #[test]
    fn a_clock_that_was_never_drawn_is_drawn_once_time_is_known() {
        let start = Instant::now();
        let mut cache = DesktopSurfaceCache {
            chrome_valid: true,
            ..DesktopSurfaceCache::default()
        };
        assert!(
            !cache.refresh_clock(start, true, || None),
            "no time, no clock"
        );
        let later = start + CLOCK_POLL_INTERVAL;
        assert!(cache.refresh_clock(later, true, || reading(7)));
    }
}
