//! Boot frame rendering, software desktop composition, and progressive chrome build.
//!
//! - **Owner:** `uiserver::render` owns boot/software rendering, home clock
//!   repaints, and stepped desktop chrome buffer construction.
//! - **Boundary:** Dirty rects, clip bounds, and desktop surface dimensions are
//!   clamped before every pixel write or row copy.
//! - **Lifecycle:** Build desktop chrome progressively in bounded row slices,
//!   refresh desktop surface, repaint home clock, and render clipped scenes.
//! - **Concurrency:** Single-threaded UI owner; stepped builds avoid long frame
//!   stalls without spawning extra threads.
//! - **Failure:** Frame/drain errors during `render_boot_frame` propagate directly.
//! - **Forbidden:** No unbounded single-frame chrome copy stall and no silent
//!   failure suppression in `render_boot_frame`.
//! - **Evidence:** `render::tests` and `check-performance-contracts.sh`.

use super::*;

pub(crate) fn render_boot_frame(
    state: &mut AppState,
    mut drain: impl FnMut(&mut AppState) -> Result<(), i32>,
) -> Result<(), i32> {
    let width = state.surface.width;
    let height = state.surface.height;
    let stride_pixels = state.surface.stride_bytes as usize / 4;
    // Input is live before the cold fill. Yield between strips, not while
    // borrowing pixels; only the completed invitation may reach PRESENT.
    const ROWS: usize = 64;
    for y in (0..height as usize).step_by(ROWS) {
        drain(state)?;
        let clip = Rect { x: 0, y, width: width as usize, height: ROWS };
        let mut canvas = SurfaceCanvas::with_clip(
            state.frame.pixels_mut(), width, height, stride_pixels, clip,
        );
        background::paint_sky_gradient(&mut canvas, width as usize, height as usize);
    }
    Ok(())
}

pub(crate) fn render_rect(state: &mut AppState, rect: Rect) {
    if rect.is_empty() {
        return;
    }

    refresh_desktop_surface(state);

    let width = state.surface.width;
    let height = state.surface.height;
    let stride_pixels = state.surface.stride_bytes as usize / 4;
    let order = state.window_draw_order();
    let pixels = state.frame.pixels_mut();
    let mut canvas = SurfaceCanvas::with_clip(pixels, width, height, stride_pixels, rect);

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

#[allow(clippy::too_many_arguments)]
pub(super) fn render_scene(
    canvas: &mut SurfaceCanvas<'_>,
    width: u32,
    height: u32,
    cursor_x: u32,
    cursor_y: u32,
    cursor_motion: CursorMotion,
    focused_session_handle: ConsoleSessionHandle,
    focused_wayland_surface_id: Option<u32>,
    desktop_cache: &DesktopSurfaceCache,
    console_windows: &mut [ConsoleWindow],
    wayland_windows: &[WaylandWindowSnapshot],
    order: &[WindowId],
) {
    render_scene_layers(
        canvas,
        width,
        height,
        focused_session_handle,
        focused_wayland_surface_id,
        desktop_cache,
        console_windows,
        wayland_windows,
        order,
    );
    let clip_rect = canvas.clip_rect();
    if rect_intersects_clip(
        clip_rect,
        crate::canvas::cursor_dirty_rect(cursor_x, cursor_y, width, height),
    ) {
        canvas.draw_cursor(cursor_x, cursor_y, cursor_motion);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_scene_layers(
    canvas: &mut SurfaceCanvas<'_>,
    width: u32,
    height: u32,
    focused_session_handle: ConsoleSessionHandle,
    focused_wayland_surface_id: Option<u32>,
    desktop_cache: &DesktopSurfaceCache,
    console_windows: &mut [ConsoleWindow],
    wayland_windows: &[WaylandWindowSnapshot],
    order: &[WindowId],
) {
    let clip_rect = canvas.clip_rect();
    if desktop_cache.background_valid {
        canvas.draw_surface(
            &desktop_cache.pixels,
            desktop_cache.width,
            desktop_cache.height,
            desktop_cache.width,
            0,
            0,
        );
    } else if ui_profile_enabled()
        && DESKTOP_PENDING_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < MAX_DESKTOP_PENDING_LOGS
    {
        diag_line("uiserver: desktop background not ready; skipping desktop blit");
    }

    for planned in gpu_window_draw_plan(
        wayland_windows,
        console_windows,
        focused_wayland_surface_id,
        focused_session_handle,
        order,
    ) {
        match planned {
            PlannedWindow::Wayland { index, focused } => {
                let window = &wayland_windows[index];
                if rect_intersects_clip(
                    clip_rect,
                    shadow_bounds(wayland_window_outer_rect(window), WINDOW_SHADOW_STEPS),
                ) {
                    chrome::draw_wayland_window(canvas, window, focused);
                }
            }
            PlannedWindow::Console { index, focused } => {
                let window = &mut console_windows[index];
                if rect_intersects_clip(clip_rect, shadow_bounds(window.frame, WINDOW_SHADOW_STEPS))
                {
                    chrome::draw_console_window(canvas, window, focused);
                }
            }
        }
    }

    // Dock slots — one per console window, then one per wayland window.
    for (index, window) in console_windows.iter().enumerate() {
        let rect = taskbar_slot_rect(width, height, index);
        if rect_intersects_clip(clip_rect, shadow_bounds(rect, 2)) {
            chrome::draw_dock_slot(
                canvas,
                rect,
                window.title.as_str(),
                !window.minimized && window.session_handle == focused_session_handle,
                window.minimized,
            );
        }
    }
    for (index, window) in wayland_windows
        .iter()
        .filter(|window| window.has_taskbar_slot())
        .enumerate()
    {
        let rect = taskbar_slot_rect(width, height, console_windows.len().saturating_add(index));
        if rect_intersects_clip(clip_rect, shadow_bounds(rect, 2)) {
            let title = if window.title.is_empty() {
                "Wayland App"
            } else {
                window.title.as_str()
            };
            chrome::draw_dock_slot(
                canvas,
                rect,
                title,
                !window.minimized && Some(window.surface_id) == focused_wayland_surface_id,
                window.minimized,
            );
        }
    }
}

pub(super) fn rect_intersects_clip(clip_rect: Rect, rect: Rect) -> bool {
    !clip_rect.intersect(rect).is_empty()
}

pub(super) fn shadow_bounds(rect: Rect, steps: usize) -> Rect {
    if rect.is_empty() {
        return rect;
    }
    Rect {
        x: rect.x.saturating_sub(steps),
        y: rect.y.saturating_sub(steps),
        width: rect
            .width
            .saturating_add(steps.saturating_mul(2).saturating_add(2)),
        height: rect.height.saturating_add(
            steps
                .saturating_mul(2)
                .saturating_add(steps)
                .saturating_add(2),
        ),
    }
}

/// Make `pixels` an exact copy of the clean wallpaper, resizing it if needed.
pub(super) fn reset_desktop_pixels(pixels: &mut Vec<u32>, background: &[u32]) {
    if pixels.len() == background.len() {
        pixels.copy_from_slice(background);
    } else {
        pixels.clear();
        pixels.extend_from_slice(background);
    }
}

/// Lazily rebuilds the cached desktop composite (background + chrome
/// strips) whenever the launchers or display geometry change. The
/// expensive aurora background is built once on a background thread and
/// the chrome strips are repainted on demand.
/// Repaint only the clock block on top of the clean wallpaper. The clock
/// block is disjoint from the launcher grid and the rail, so a minute change
/// never needs the glass-rail rebuild.
pub(super) fn repaint_home_clock(state: &mut AppState) {
    let width = state.desktop_cache.width;
    let height = state.desktop_cache.height;
    let block = crate::layout::home_clock_dirty_rect(width as u32, height as u32).intersect(Rect {
        x: 0,
        y: 0,
        width,
        height,
    });
    let clock = home_clock(width as u32, height as u32);
    let reading = crate::clock::ClockReading::now();
    let (Some(clock), Some(reading)) = (clock, reading.as_ref()) else {
        // Nothing to draw this pass; stay stale so the next poll retries.
        state.desktop_cache.clock_stale = false;
        state.desktop_cache.clock_minute = None;
        return;
    };
    for row in block.y..block.y + block.height {
        let start = row * width + block.x;
        let end = start + block.width;
        let (Some(source), Some(destination)) = (
            state.desktop_cache.background_pixels.get(start..end),
            state.desktop_cache.pixels.get_mut(start..end),
        ) else {
            state.desktop_cache.invalidate_chrome();
            return;
        };
        destination.copy_from_slice(source);
    }
    let mut canvas = SurfaceCanvas::new(
        state.desktop_cache.pixels.as_mut_slice(),
        width as u32,
        height as u32,
        width,
    );
    chrome::draw_home_clock(&mut canvas, clock, reading);
    state.desktop_cache.clock_minute = Some(reading.minute_key);
    state.desktop_cache.clock_stale = false;
    state.desktop_cache.content_version =
        state.desktop_cache.content_version.wrapping_add(1).max(1);
}

pub(super) const DESKTOP_CHROME_COPY_ROWS_PER_STEP: usize = 64;

pub(super) fn launchers_signature(launchers: &[crate::app::LauncherProgram]) -> u64 {
    let mut sig = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |v: u64| {
        sig ^= v;
        sig = sig.wrapping_mul(0x0000_0100_0000_01b3);
    };
    mix(launchers.len() as u64);
    for p in launchers {
        mix(p.title.len() as u64);
        for b in p.title.as_bytes() {
            mix(u64::from(*b));
        }
    }
    sig
}

/// Advances any staged wallpaper/chrome rebuild by one small UI-thread slice.
/// Returns `true` when the build completed and swapped into `desktop_cache`.
pub(crate) fn step_desktop_chrome_build(state: &mut AppState) -> bool {
    step_desktop_chrome_build_into(
        &mut state.desktop_cache,
        state.surface.width as usize,
        state.surface.height as usize,
        &state.launcher_programs,
    )
}

pub(super) fn step_desktop_chrome_build_into(
    desktop_cache: &mut DesktopSurfaceCache,
    width: usize,
    height: usize,
    launcher_programs: &[crate::app::LauncherProgram],
) -> bool {
    if width == 0 || height == 0 || !desktop_cache.background_valid {
        return false;
    }
    let asset_rev = crate::font::asset_revision();
    let launch_sig = launchers_signature(launcher_programs);

    if desktop_cache.pending_chrome_build.is_none() {
        if !desktop_cache.pending_chrome_dirty && desktop_cache.chrome_valid {
            return false;
        }
        let total = width.saturating_mul(height);
        if desktop_cache.background_pixels.len() != total {
            desktop_cache.pending_chrome_dirty = false;
            return false;
        }
        desktop_cache.pending_chrome_dirty = false;
        // The initial worker already supplied a complete second copy. Only
        // move it when there is no live desktop whose pixels must be retained.
        let (pixels, phase) = if !desktop_cache.chrome_valid
            && core::mem::take(&mut desktop_cache.clean_substrate)
            && desktop_cache.pixels.len() == total
        {
            (core::mem::take(&mut desktop_cache.pixels), DesktopChromeBuildPhase::DrawRailShadow { step: 0 })
        } else {
            (vec![0_u32; total], DesktopChromeBuildPhase::CopyRows { next_row: 0 })
        };
        desktop_cache.pending_chrome_build = Some(DesktopChromeBuild {
            background_pixels: None,
            rail: None,
            pixels,
            width,
            height,
            phase,
            asset_revision: asset_rev,
            launchers_signature: launch_sig,
        });
    }

    let Some(mut build) = desktop_cache.pending_chrome_build.take() else {
        return false;
    };
    if build.width != width || build.height != height {
        desktop_cache.pending_chrome_dirty = true;
        return false;
    }
    if build.asset_revision == 0 && build.launchers_signature == 0 {
        build.asset_revision = asset_rev;
        build.launchers_signature = launch_sig;
    } else if build.asset_revision != asset_rev || build.launchers_signature != launch_sig {
        build.asset_revision = asset_rev;
        build.launchers_signature = launch_sig;
        build.phase = DesktopChromeBuildPhase::CopyRows { next_row: 0 };
    }

    let bg = build
        .background_pixels
        .as_deref()
        .unwrap_or(desktop_cache.background_pixels.as_slice());
    let total = width.saturating_mul(height);
    if bg.len() != total || build.pixels.len() != total {
        return false;
    }
    let taskbar = taskbar_rail_rect(width, height);
    let mut done = false;
    match build.phase {
        DesktopChromeBuildPhase::CopyRows { next_row } => {
            let end_row = (next_row + DESKTOP_CHROME_COPY_ROWS_PER_STEP).min(height);
            let start = next_row * width;
            let end = end_row * width;
            build.pixels[start..end].copy_from_slice(&bg[start..end]);
            build.phase = if end_row < height {
                DesktopChromeBuildPhase::CopyRows { next_row: end_row }
            } else {
                DesktopChromeBuildPhase::DrawRailShadow { step: 0 }
            };
        }
        DesktopChromeBuildPhase::DrawRailShadow { step } => {
            if !taskbar.is_empty() {
                let mut canvas = SurfaceCanvas::new(
                    build.pixels.as_mut_slice(),
                    width as u32,
                    height as u32,
                    width,
                );
                chrome::draw_panel_shadow_step(&mut canvas, taskbar, step);
            }
            build.phase = if step + 1 < 4 && !taskbar.is_empty() {
                DesktopChromeBuildPhase::DrawRailShadow { step: step + 1 }
            } else {
                DesktopChromeBuildPhase::DrawRailSurface
            };
        }
        DesktopChromeBuildPhase::DrawRailSurface => {
            if !taskbar.is_empty() {
                let mut canvas = SurfaceCanvas::new(
                    build.pixels.as_mut_slice(),
                    width as u32,
                    height as u32,
                    width,
                );
                let backdrop = glass::Backdrop {
                    pixels: bg,
                    stride: width,
                };
                if build.rail.is_none() && build.background_pixels.is_none() {
                    chrome::draw_rail_surface(
                        &mut canvas,
                        backdrop,
                        taskbar,
                        &mut desktop_cache.rail,
                    );
                } else {
                    chrome::draw_rail_surface(&mut canvas, backdrop, taskbar, &mut build.rail);
                }
            }
            build.phase = if launcher_programs.is_empty() {
                DesktopChromeBuildPhase::DrawClock
            } else {
                DesktopChromeBuildPhase::DrawLauncher { next_index: 0 }
            };
        }
        DesktopChromeBuildPhase::DrawLauncher { next_index } => {
            let launcher_count = launcher_programs.len();
            if let Some(program) = launcher_programs.get(next_index) {
                if let Some(home) = home_cell(width as u32, height as u32, launcher_count, next_index)
                {
                    let mut canvas = SurfaceCanvas::new(
                        build.pixels.as_mut_slice(),
                        width as u32,
                        height as u32,
                        width,
                    );
                    chrome::draw_home_launcher(&mut canvas, home, program.title.as_str());
                }
            }
            build.phase = if next_index + 1 < launcher_count {
                DesktopChromeBuildPhase::DrawLauncher {
                    next_index: next_index + 1,
                }
            } else {
                DesktopChromeBuildPhase::DrawClock
            };
        }
        DesktopChromeBuildPhase::DrawClock => {
            let reading = crate::clock::ClockReading::now();
            desktop_cache.clock_minute = None;
            if let (Some(clock), Some(reading)) =
                (home_clock(width as u32, height as u32), reading.as_ref())
            {
                let mut canvas = SurfaceCanvas::new(
                    build.pixels.as_mut_slice(),
                    width as u32,
                    height as u32,
                    width,
                );
                chrome::draw_home_clock(&mut canvas, clock, reading);
                desktop_cache.clock_minute = Some(reading.minute_key);
            }
            done = true;
        }
    }

    if done {
        desktop_cache.width = width;
        desktop_cache.height = height;
        if let Some(new_bg) = build.background_pixels {
            desktop_cache.background_pixels = new_bg;
            desktop_cache.rail = build.rail;
        }
        desktop_cache.pixels = build.pixels;
        desktop_cache.clean_substrate = false;
        desktop_cache.background_valid = true;
        desktop_cache.chrome_valid = true;
        desktop_cache.clock_stale = false;
        desktop_cache.content_version =
            desktop_cache.content_version.wrapping_add(1).max(1);
        desktop_cache.chrome_version = desktop_cache.content_version;
        true
    } else {
        desktop_cache.pending_chrome_build = Some(build);
        false
    }
}

pub(super) fn refresh_desktop_surface(state: &mut AppState) {
    let refresh_started = Instant::now();
    let width = state.surface.width as usize;
    let height = state.surface.height as usize;
    let resized = state.desktop_cache.width != width || state.desktop_cache.height != height;
    if resized {
        state.desktop_cache.width = width;
        state.desktop_cache.height = height;
        let total = width.saturating_mul(height);
        state.desktop_cache.pixels.resize(total, 0);
        state.desktop_cache.background_pixels.resize(total, 0);
        state.desktop_cache.invalidate_all();
    }
    if state.desktop_cache.fully_valid() {
        if state.desktop_cache.clock_stale {
            repaint_home_clock(state);
        }
        return;
    }
    let mut chrome_split: Option<(Duration, Duration, Duration, usize)> = None;

    if !state.desktop_cache.background_valid {
        if ui_profile_enabled()
            && DESKTOP_REFRESH_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < MAX_DESKTOP_REFRESH_LOGS
        {
            diag_line(
                format!(
                    "uiserver: desktop background pending width={} height={} resized={} chrome_valid={} pixels_len={}",
                    width,
                    height,
                    resized,
                    state.desktop_cache.chrome_valid,
                    state.desktop_cache.pixels.len(),
                )
                .as_str(),
            );
        }
        return;
    }

    if !state.desktop_cache.chrome_valid {
        // Start from a full copy of the clean wallpaper so the chrome paints
        // over a fresh substrate instead of accumulating alpha across
        // rebuilds. Restoring only the chrome's own strips left every pixel
        // outside them at its initial zero, which showed up as black bands
        // between the desktop and the dock.
        if !core::mem::take(&mut state.desktop_cache.clean_substrate) {
            reset_desktop_pixels(
                &mut state.desktop_cache.pixels,
                &state.desktop_cache.background_pixels,
            );
        }
        let taskbar = taskbar_rail_rect(width, height);

        let strips_elapsed = refresh_started.elapsed();
        let mut canvas = SurfaceCanvas::new(
            state.desktop_cache.pixels.as_mut_slice(),
            width as u32,
            height as u32,
            width,
        );

        let rails_started = Instant::now();
        let backdrop = glass::Backdrop {
            pixels: state.desktop_cache.background_pixels.as_slice(),
            stride: width,
        };
        chrome::draw_rail_panel(&mut canvas, backdrop, taskbar, &mut state.desktop_cache.rail);
        let rails_elapsed = rails_started.elapsed();

        let launchers_started = Instant::now();
        let launcher_count = state.launcher_programs.len();
        for (index, program) in state.launcher_programs.iter().enumerate() {
            if let Some(home) = home_cell(width as u32, height as u32, launcher_count, index) {
                chrome::draw_home_launcher(&mut canvas, home, program.title.as_str());
            }
        }
        // A full chrome repaint draws the current minute too.
        let reading = crate::clock::ClockReading::now();
        state.desktop_cache.clock_minute = None;
        if let (Some(clock), Some(reading)) =
            (home_clock(width as u32, height as u32), reading.as_ref())
        {
            chrome::draw_home_clock(&mut canvas, clock, reading);
            state.desktop_cache.clock_minute = Some(reading.minute_key);
        }
        chrome_split = Some((
            strips_elapsed,
            rails_elapsed,
            launchers_started.elapsed(),
            state.launcher_programs.len(),
        ));
        state.desktop_cache.chrome_valid = true;
        state.desktop_cache.clock_stale = false;
        state.desktop_cache.content_version =
            state.desktop_cache.content_version.wrapping_add(1).max(1);
        state.desktop_cache.chrome_version = state.desktop_cache.content_version;
    }

    let refresh_elapsed = refresh_started.elapsed();
    if refresh_elapsed >= SLOW_DESKTOP_REFRESH_THRESHOLD
        && DESKTOP_REFRESH_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < MAX_DESKTOP_REFRESH_LOGS
    {
        diag_line(
            format!(
                "uiserver: desktop refresh elapsed_ms={} resized={} background_valid={} chrome_valid={} background_pixels={} composite_pixels={}",
                refresh_elapsed.as_millis(),
                resized,
                state.desktop_cache.background_valid,
                state.desktop_cache.chrome_valid,
                state.desktop_cache.background_pixels.len(),
                state.desktop_cache.pixels.len(),
            )
            .as_str(),
        );
        // The total alone never said which half was slow, which is the only
        // question a slow retained-chrome rebuild raises.
        if let Some((strips, rails, launchers, launcher_count)) = chrome_split {
            diag_line(
                format!(
                    "uiserver: desktop refresh split strips_us={} rails_us={} launchers_us={} launchers={}",
                    strips.as_micros(),
                    rails.as_micros(),
                    launchers.as_micros(),
                    launcher_count,
                )
                .as_str(),
            );
        }
    }
}
