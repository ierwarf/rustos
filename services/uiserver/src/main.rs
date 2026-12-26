mod acceptance_profile;
mod app;
mod boot_volume;
mod canvas;
mod canvas_geometry;
mod clock;
mod cursor_sprites;
mod diagnostics;
mod display_policy_snapshot;
mod font;
mod glyph_atlas;
mod gpu_runtime;
mod gpu_scene;
mod input_loop;
mod input_completion;
mod input_evidence;
mod input_handoff;
mod keytrace;
mod layout;
mod loop_timing;
mod pixel_probe;
mod profile;
mod render;
mod runtime_sync;
mod startup;
mod simd;
mod sys;
mod terminal;
mod ui_assets;
mod ui_config;
mod ui_scale;
mod ui_wait;
mod ui_wake;
mod wayland;
mod wayland_accept;
mod wayland_accept_tokens;

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use app::{
    start_console_refresh_worker, start_launcher_program_loader, AppState, VisualUpdate,
    CURSOR_BLINK_INTERVAL, CURSOR_MOTION_SETTLE_INTERVAL,
};
use diagnostics::{install_panic_hook, log_frame_sample, log_slow_console_refresh, log_slow_runtime_refresh, log_slow_present, log_boot_stage, phase_result, log_pointer_moved_once};
use loop_timing::{log_slow_loop_iteration, LoopPhaseTimings};
use render::start_desktop_background_loader;
use render::{render_boot_frame, render_frame, render_rect};
use runtime_sync::{refresh_runtime_state, start_runtime_sync, RuntimeState};
use startup::Dependency;
use sys::{
    background_thread_demotion_count, boot_line, diag_line, heartbeat_line,
    spawn_ui_thread, UiThreadRole,
};
use wayland::WaylandCompositor;

const SLOW_CONSOLE_REFRESH_THRESHOLD: Duration = Duration::from_millis(12);
const SLOW_PRESENT_THRESHOLD: Duration = Duration::from_millis(16);
const SLOW_RUNTIME_REFRESH_THRESHOLD: Duration = Duration::from_millis(100);
const UI_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
// timing(heartbeat): UI phase watchdog sampling cadence inside the 3 s panic threshold.
const UI_WATCHDOG_CHECK_INTERVAL: Duration = Duration::from_millis(1_000);
const UI_PHASE_PANIC_THRESHOLD_MS: u64 = 3_000;
/// Longest a nonblocking netd stream `sendmsg`/`recvmsg` may legitimately take
/// to return: the 5 s state-mutation lease the kernel grants byte-moving
/// socket operations (`docs/ai/session-handoff.md`, "Stream deadline"). The
/// Wayland protocol runs over such sockets on the UI thread, so a stall that
/// the lease is designed to ride out must not trip the 3 s phase watchdog.
const NETD_STREAM_LEASE_MS: u64 = 5_000;
/// Slack on top of the lease for scheduling and the reply path.
const NETD_STREAM_LEASE_SLACK_MS: u64 = 2_000;

/// Stall budget for the current UI phase. A phase blocked inside a Wayland
/// socket call is judged against that call's own bound; everything else keeps
/// the strict budget.
fn ui_phase_panic_threshold_ms(phase_id: usize, wayland_step: usize) -> u64 {
    if phase_id == UI_PHASE_WAYLAND && wayland_step != WAYLAND_STEP_NONE {
        NETD_STREAM_LEASE_MS + NETD_STREAM_LEASE_SLACK_MS
    } else {
        UI_PHASE_PANIC_THRESHOLD_MS
    }
}
const WAYLAND_BACKLOG_SERVICE_INTERVAL: Duration = Duration::from_millis(4);
// Phase-lock callbacks to the 15 ms DVM presentation clock; a 16/15 ms beat
// can miss adjacent permits and violate the 50 ms latency contract.
const WAYLAND_FRAME_CALLBACK_INTERVAL: Duration = Duration::from_millis(15);
const PARTIAL_RENDER_BUDGET: Duration = Duration::from_millis(8);
/// Longest an idle main loop parks when no timer is nearer. Events wake it; this
/// only bounds how long the watchdog and periodic reports can go unfed.
// timing(heartbeat): idle backstop that keeps the phase watchdog fed.
const UI_IDLE_BACKSTOP: Duration = Duration::from_millis(500);
const DISPLAY_BACKPRESSURE_RETRY_DELAY: Duration = Duration::from_millis(1);
const SLOW_LOOP_THRESHOLD: Duration = Duration::from_millis(50);
/// Input consumption to accepted display submission. GPU scanout completion
/// is a later exact receipt, so this must not be labelled input-to-present.
const INPUT_TO_SUBMIT_REPORT_THRESHOLD: Duration = Duration::from_millis(20);
/// How long a keystroke trace waits for its echo before reporting what it did
/// see. A key whose echo never lands - a modifier, or one the shell discards -
/// must not silence the trace for every key after it.
///
/// This has to sit clear of the stall being measured, not near it. At 500 ms
/// it truncated exactly the samples that mattered: a burst of keystrokes that
/// stalled and then arrived together all reported the budget rather than their
/// own latency, which read as a cluster at the cap instead of as a tail.
const KEY_ECHO_TRACE_BUDGET: Duration = Duration::from_millis(2_000);

const UI_PHASE_IDLE: usize = 0;
const UI_PHASE_INPUT: usize = 1;
const UI_PHASE_WAYLAND: usize = 2;
const UI_PHASE_RUNTIME: usize = 3;
const UI_PHASE_CONSOLE: usize = 4;
const UI_PHASE_MAIN_PRESENT: usize = 5;
const UI_PHASE_WAIT_CHECK: usize = 6;
const UI_PHASE_WAIT_DEADLINE: usize = 7;
const UI_PHASE_WAIT_RECHECK: usize = 8;
const UI_PHASE_WAIT_PARK: usize = 9;
const UI_PHASE_WAIT_RETURNED: usize = 10;

/// Which call inside the Wayland phase the main loop is currently in.
///
/// The phase alone said "wayland" for a 3010 ms stall that killed the
/// compositor mid-proof, and that is not enough to act on: the phase covers a
/// client accept, a per-client dispatch, a pointer flush, and a socket flush,
/// and every one of them reaches netd, which owns the AF_UNIX socket the
/// protocol runs over. The watchdog reports this alongside the phase so the
/// panic names the exact call rather than the span containing it.
static WAYLAND_STEP: AtomicUsize = AtomicUsize::new(0);

pub(crate) const WAYLAND_STEP_NONE: usize = 0;
pub(crate) const WAYLAND_STEP_ACCEPT: usize = 1;
pub(crate) const WAYLAND_STEP_DISPATCH: usize = 2;
pub(crate) const WAYLAND_STEP_POINTER_FLUSH: usize = 3;
pub(crate) const WAYLAND_STEP_FLUSH: usize = 4;
pub(crate) const WAYLAND_STEP_SEND_CALLBACKS: usize = 5;

pub(crate) fn note_wayland_step(step: usize) {
    WAYLAND_STEP.store(step, Ordering::Release);
}

static PRESENT_STEP: AtomicUsize = AtomicUsize::new(0);

pub(crate) const PRESENT_STEP_NONE: usize = 0;
pub(crate) const PRESENT_STEP_RETIRE: usize = 1;
pub(crate) const PRESENT_STEP_SCENE: usize = 2;
pub(crate) const PRESENT_STEP_DIFF: usize = 3;
pub(crate) const PRESENT_STEP_COPY: usize = 4;
pub(crate) const PRESENT_STEP_SUBMIT: usize = 5;
pub(crate) const PRESENT_STEP_COMMIT: usize = 6;

pub(crate) fn note_present_step(step: usize) {
    PRESENT_STEP.store(step, Ordering::Release);
}

fn present_step_name(step: usize) -> &'static str {
    match step {
        PRESENT_STEP_RETIRE => "retire",
        PRESENT_STEP_SCENE => "scene",
        PRESENT_STEP_DIFF => "diff",
        PRESENT_STEP_COPY => "copy",
        PRESENT_STEP_SUBMIT => "submit",
        PRESENT_STEP_COMMIT => "commit",
        _ => "none",
    }
}

fn wayland_step_name(step: usize) -> &'static str {
    match step {
        WAYLAND_STEP_ACCEPT => "accept",
        WAYLAND_STEP_DISPATCH => "dispatch",
        WAYLAND_STEP_POINTER_FLUSH => "pointer-flush",
        WAYLAND_STEP_FLUSH => "flush",
        WAYLAND_STEP_SEND_CALLBACKS => "send-callbacks",
        _ => "none",
    }
}


enum PresentUpdateResult {
    Idle,
    Rendered { deferred_update: VisualUpdate },
    Backpressured,
    StaleSurface,
}

#[derive(Clone)]
struct UiLoopWatchdog {
    boot_started: Instant,
    phase: Arc<AtomicUsize>,
    phase_started_ms: Arc<AtomicU64>,
    last_progress_ms: Arc<AtomicU64>,
    loop_seq: Arc<AtomicU64>,
}

impl UiLoopWatchdog {
    fn start(boot_started: Instant) -> Self {
        let watchdog = Self {
            boot_started,
            phase: Arc::new(AtomicUsize::new(UI_PHASE_IDLE)),
            phase_started_ms: Arc::new(AtomicU64::new(0)),
            last_progress_ms: Arc::new(AtomicU64::new(elapsed_ms_since(boot_started))),
            loop_seq: Arc::new(AtomicU64::new(0)),
        };
        let phase = Arc::clone(&watchdog.phase);
        let phase_started_ms = Arc::clone(&watchdog.phase_started_ms);
        let last_progress_ms = Arc::clone(&watchdog.last_progress_ms);
        let loop_seq = Arc::clone(&watchdog.loop_seq);
        let thread_started = boot_started;
        let _ = spawn_ui_thread(UiThreadRole::Watchdog, "uiserver-watchdog", move || loop {
            // timing(heartbeat): UI phase watchdog sampling cadence.
            thread::sleep(UI_WATCHDOG_CHECK_INTERVAL);
            let phase_id = phase.load(Ordering::Acquire);
            let now_ms = elapsed_ms_since(thread_started);
            let elapsed_ms = if phase_id == UI_PHASE_IDLE {
                now_ms.saturating_sub(last_progress_ms.load(Ordering::Acquire))
            } else {
                now_ms.saturating_sub(phase_started_ms.load(Ordering::Acquire))
            };
            let wayland_step = WAYLAND_STEP.load(Ordering::Acquire);
            if elapsed_ms < ui_phase_panic_threshold_ms(phase_id, wayland_step) {
                continue;
            }
            let step_name = if phase_id == UI_PHASE_MAIN_PRESENT {
                present_step_name(PRESENT_STEP.load(Ordering::Acquire))
            } else {
                wayland_step_name(wayland_step)
            };
            diag_line(format!(
                "uiserver watchdog panic: phase={} step={} elapsed_ms={} loop_seq={}",
                ui_phase_name(phase_id),
                step_name,
                elapsed_ms,
                loop_seq.load(Ordering::Acquire),
            ));
            std::process::exit(134);
        });
        watchdog
    }

    fn begin_loop(&self, loop_id: u64) {
        self.last_progress_ms
            .store(elapsed_ms_since(self.boot_started), Ordering::Release);
        self.loop_seq.store(loop_id, Ordering::Release);
    }

    fn enter(&self, phase: usize) {
        self.phase_started_ms
            .store(elapsed_ms_since(self.boot_started), Ordering::Release);
        self.phase.store(phase, Ordering::Release);
    }

    fn leave(&self) {
        self.phase.store(UI_PHASE_IDLE, Ordering::Release);
    }
}

fn elapsed_ms_since(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn ui_phase_name(phase: usize) -> &'static str {
    match phase {
        UI_PHASE_INPUT => "input",
        UI_PHASE_WAYLAND => "wayland",
        UI_PHASE_RUNTIME => "runtime",
        UI_PHASE_CONSOLE => "console",
        UI_PHASE_MAIN_PRESENT => "main-present",
        UI_PHASE_WAIT_CHECK => "wait-check",
        UI_PHASE_WAIT_DEADLINE => "wait-deadline",
        UI_PHASE_WAIT_RECHECK => "wait-recheck",
        UI_PHASE_WAIT_PARK => "wait-park",
        UI_PHASE_WAIT_RETURNED => "wait-returned",
        _ => "idle",
    }
}

fn prepare_drawable_update(
    state: &AppState,
    pending_update: &VisualUpdate,
    presented_cursor_x: u32,
    presented_cursor_y: u32,
    drawable_update: &mut VisualUpdate,
    split_scratch: &mut Vec<canvas::Rect>,
) {
    drawable_update.copy_from(pending_update);
    if presented_cursor_x != state.cursor_x || presented_cursor_y != state.cursor_y {
        drawable_update.add_cursor_rect(canvas::cursor_dirty_rect(
            presented_cursor_x,
            presented_cursor_y,
            state.surface.width,
            state.surface.height,
        ));
        drawable_update.add_cursor_rect(
            state.cursor_visual_dirty_rect(state.surface.width, state.surface.height),
        );
    }
    // GPU presentation derives its own atlas-space damage from retained
    // bindings. Screen-space strip allocation/coalescing is CPU-only work.
    if state.gpu_admits_cpu_present() {
        drawable_update.coalesce_tight_partials();
        drawable_update.promote_large_partial(state.surface.width, state.surface.height);
        drawable_update.split_large_partials(split_scratch);
    }
}

fn install_desktop_background(state: &mut AppState, background: render::DesktopBackground) -> bool {
    if !background.fits(state.surface.width as usize, state.surface.height as usize) {
        return false;
    }
    let same_dimensions = state.desktop_cache.width == background.width
        && state.desktop_cache.height == background.height;
    if state.desktop_cache.fully_valid()
        && same_dimensions
        && (state.display_has_presented() || state.display_has_submitted())
    {
        state.desktop_cache.queue_background_upgrade(background);
        return false;
    }
    state.desktop_cache.width = background.width;
    state.desktop_cache.height = background.height;
    state.desktop_cache.background_pixels = background.pixels;
    state.desktop_cache.pixels = background.composite_seed;
    state.desktop_cache.clean_substrate = true;
    state.desktop_cache.rail = background.rail;
    state.desktop_cache.background_valid = true;
    state.desktop_cache.chrome_valid = false;
    state.desktop_cache.pending_chrome_build = None;
    state.desktop_cache.pending_chrome_dirty = false;
    true
}

fn apply_ready_desktop_backgrounds(
    state: &mut AppState,
    backgrounds: &std::sync::mpsc::Receiver<render::DesktopBackground>,
) -> bool {
    let mut ready = false;
    while let Ok(background) = backgrounds.try_recv() {
        ready |= install_desktop_background(state, background);
    }
    ready
}

fn present_drawable_update(
    state: &mut AppState,
    drawable_update: &VisualUpdate,
    interactive: bool,
) -> Result<PresentUpdateResult, i32> {
    if !drawable_update.needs_full_redraw && drawable_update.partial_rects().is_empty() {
        return Ok(PresentUpdateResult::Idle);
    }

    let gpu_started = Instant::now();
    match state.present_gpu_update(drawable_update.scene_dirty(), interactive) {
        Ok(Some(stats)) => {
            let elapsed = gpu_started.elapsed();
            let rect_count = stats.damage_rects.max(1);
            profile::record_present(
                drawable_update.needs_full_redraw,
                rect_count,
                stats.damage_pixels,
                Duration::ZERO,
                elapsed,
            );
            if elapsed >= SLOW_PRESENT_THRESHOLD {
                log_slow_present(
                    state,
                    elapsed,
                    Duration::ZERO,
                    elapsed,
                    drawable_update.needs_full_redraw,
                    stats.damage_rect,
                    rect_count,
                    stats.damage_pixels,
                    0,
                );
            }
            return Ok(PresentUpdateResult::Rendered {
                deferred_update: VisualUpdate::default(),
            });
        }
        Ok(None) if !state.gpu_admits_cpu_present() => {
            return Ok(PresentUpdateResult::Backpressured)
        }
        Ok(None) => {}
        Err(crate::sys::EAGAIN) => return Ok(PresentUpdateResult::Backpressured),
        Err(err) if state.recover_if_stale_surface_error(err)? => {
            return Ok(PresentUpdateResult::StaleSurface);
        }
        Err(err) => return Err(err),
    }

    if drawable_update.needs_full_redraw {
        let render_started = Instant::now();
        render_frame(state);
        let render_elapsed = render_started.elapsed();
        log_frame_sample("full", state);
        let present_started = Instant::now();
        match state.present() {
            Ok(()) => {}
            Err(crate::sys::EAGAIN) => return Ok(PresentUpdateResult::Backpressured),
            Err(err) if state.recover_if_stale_surface_error(err)? => {
                return Ok(PresentUpdateResult::StaleSurface);
            }
            Err(err) => return Err(err),
        }
        let present_elapsed = present_started.elapsed();
        profile::record_present(
            true,
            1,
            u64::from(state.surface.width) * u64::from(state.surface.height),
            render_elapsed,
            present_elapsed,
        );
        let total_elapsed = render_elapsed + present_elapsed;
        if total_elapsed >= SLOW_PRESENT_THRESHOLD {
            log_slow_present(
                state,
                total_elapsed,
                render_elapsed,
                present_elapsed,
                true,
                None,
                1,
                u64::from(state.surface.width) * u64::from(state.surface.height),
                0,
            );
        }
        return Ok(PresentUpdateResult::Rendered {
            deferred_update: VisualUpdate::default(),
        });
    }

    let render_rects = drawable_update.partial_rects();
    let mut render_elapsed = Duration::ZERO;
    let mut present_elapsed = Duration::ZERO;
    let mut present_union = canvas::Rect::empty();
    let mut deferred_update = VisualUpdate::default();

    for (index, rect) in render_rects.iter().enumerate() {
        present_union = present_union.union(*rect);

        let render_started = Instant::now();
        render_rect(state, *rect);
        render_elapsed += render_started.elapsed();
        if index + 1 < render_rects.len() && render_elapsed >= PARTIAL_RENDER_BUDGET {
            for deferred_rect in &render_rects[index + 1..] {
                deferred_update.add_partial_rect(*deferred_rect);
            }
            break;
        }
    }

    let present_started = Instant::now();
    // The GUI-DVM transport admits one bounded damage descriptor per slot.
    // Submitting each logical damage rectangle separately made a single UI
    // frame non-atomic: the first ioctls could commit and a later one could
    // hit EAGAIN, forcing the same prefix to be submitted forever. Render the
    // precise rectangles locally, then publish their bounded union once.
    match state.present_rect(present_union) {
        Ok(()) => {}
        Err(crate::sys::EAGAIN) => return Ok(PresentUpdateResult::Backpressured),
        Err(err) if state.recover_if_stale_surface_error(err)? => {
            return Ok(PresentUpdateResult::StaleSurface);
        }
        Err(err) => return Err(err),
    }
    present_elapsed += present_started.elapsed();
    let rect_count = 1;
    let pixel_count = present_union.width.saturating_mul(present_union.height) as u64;
    profile::record_present(
        false,
        rect_count,
        pixel_count,
        render_elapsed,
        present_elapsed,
    );
    let total_elapsed = render_elapsed + present_elapsed;
    if total_elapsed >= SLOW_PRESENT_THRESHOLD {
        log_slow_present(
            state,
            total_elapsed,
            render_elapsed,
            present_elapsed,
            false,
            Some(present_union),
            rect_count,
            pixel_count,
            deferred_update.partial_rects().len(),
        );
    }
    Ok(PresentUpdateResult::Rendered { deferred_update })
}

#[allow(clippy::too_many_arguments)]
fn drain_extra_input(
    state: &mut AppState,
    wayland: &mut WaylandCompositor,
    input_events: &input_loop::InputReader,
    watchdog: &UiLoopWatchdog,
    input: &mut app::InputProcessingResult,
    pending_update: &mut VisualUpdate,
    input_events_window: &mut u64,
    last_input_processed_at: &mut Option<Instant>,
    max_input_gap_ms_window: &mut u64,
    input_awaiting_present: &mut Option<Instant>,
    phase_timings: &mut LoopPhaseTimings,
) -> Result<(), i32> {
    if !input_events.has_pending() {
        return Ok(());
    }
    let extra_started = Instant::now();
    let extra_cursor_before = (state.cursor_x, state.cursor_y);
    watchdog.enter(UI_PHASE_INPUT);
    let extra = phase_result(
        "input",
        input_loop::process_pending_input(state, Some(wayland), input_events),
    )?;
    note_present_step(PRESENT_STEP_NONE);
    watchdog.leave();
    if extra.input_events > 0 {
        let now = Instant::now();
        if let Some(previous) = *last_input_processed_at {
            *max_input_gap_ms_window = (*max_input_gap_ms_window)
                .max(previous.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        }
        *last_input_processed_at = Some(now);
        input.input_events = input.input_events.saturating_add(extra.input_events);
        input.backlog_remaining |= extra.backlog_remaining;
        *input_events_window = input_events_window.saturating_add(extra.input_events);
        if extra_cursor_before != (state.cursor_x, state.cursor_y) {
            input_completion::input(
                extra_started,
                extra.pointer_motion_events.saturating_add(extra.pointer_position_events),
                state.cursor_x,
                state.cursor_y,
            );
        }
        let extra_visual = should_arm_input_to_submit(
            !extra.visual_update.is_empty(),
            extra_cursor_before != (state.cursor_x, state.cursor_y),
        );
        pending_update.absorb(extra.visual_update);
        if extra_visual && input_awaiting_present.is_none() {
            *input_awaiting_present = Some(extra_started);
        }
        watchdog.enter(UI_PHASE_WAYLAND);
        note_wayland_step(WAYLAND_STEP_FLUSH);
        wayland.flush_clients();
        note_wayland_step(WAYLAND_STEP_NONE);
        watchdog.leave();
    }
    phase_timings.input += extra_started.elapsed();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn commit_rendered_update(
    state: &AppState,
    pending_update: &mut VisualUpdate,
    deferred_update: VisualUpdate,
    presented_cursor_x: &mut u32,
    presented_cursor_y: &mut u32,
    frames_rendered_window: &mut u64,
    cursor_moves_window: &mut u64,
) {
    *frames_rendered_window = frames_rendered_window.saturating_add(1);
    let previous_presented_cursor_x = *presented_cursor_x;
    let previous_presented_cursor_y = *presented_cursor_y;
    let cursor_moved = previous_presented_cursor_x != state.cursor_x
        || previous_presented_cursor_y != state.cursor_y;
    pending_update.clear();
    pending_update.absorb(deferred_update);
    *presented_cursor_x = state.cursor_x;
    *presented_cursor_y = state.cursor_y;
    if cursor_moved {
        *cursor_moves_window = cursor_moves_window.saturating_add(1);
        log_pointer_moved_once(state);
    }
}

fn run() -> Result<(), i32> {
    let boot_started = Instant::now();
    boot_line("uiserver: run initialize begin");
    diag_line("uiserver: run initialize begin");
    boot_line("uiserver: run diagnostic worker ready");
    // The private compiler contract does not depend on a live display provider.
    // Prove it before display discovery so headless KVM can distinguish a
    // compiler-contract failure from the intentionally absent live submit path.
    if !gpu_scene::validate_boot_contract(64, 64) {
        diag_line("uiserver: private gpu-scene compiler contract rejected");
        return Err(libc::EPROTO);
    }
    const GPU_SCENE_READY: &str =
        "uiserver: gpu-scene compiler ready contract=3 public-abi=0 dvm-submit=1";
    // The service can still fail later when a headless boot has no display
    // provider. Emit this contract proof synchronously before also queuing the
    // normal asynchronous production diagnostic.
    sys::debug_line(GPU_SCENE_READY);
    diag_line(GPU_SCENE_READY);
    // Bundled atlases and their configured clock offset are immediately usable.
    // Load overrides off-thread and promote them only between rendered frames.
    let ui_assets_loaded = ui_assets::start_asset_loader();
    let mut state = AppState::initialize()?;
    // Input ingress is independent of runtime catalog and Wayland startup.
    // Arm it immediately after the display/input handles are validated so a
    // slow policy socket or compositor bootstrap cannot leave the DVM relay
    // without a live consumer. The bounded reader channel safely queues and
    // coalesces events until the render loop begins draining it.
    boot_line("uiserver: input reader spawn begin");
    let composed_wait = cfg!(rustos_ui_soft_wake)
        && sys::running_on_rustos()
        && state.display.flags & rustos_user_abi::device::DISPLAY_INFO_FLAG_DVM_SCANOUT != 0;
    #[cfg(rustos_ui_soft_wake)]
    let mut ui_wait = if composed_wait {
        let wait = phase_result("composed-display-wait-admission", ui_wait::UiWait::composed())?;
        sys::debug_line("uiserver: composed display wait active backend=soft-hint-v2");
        wait
    } else {
        ui_wait::UiWait::new()
    };
    #[cfg(not(rustos_ui_soft_wake))]
    let mut ui_wait = ui_wait::UiWait::new();
    let input_events =
        input_loop::start_input_reader(std::mem::take(&mut state.input_fds), ui_wait.sender())?;
    ui_wait::publish_main_loop_waker(ui_wait.sender());
    boot_line("uiserver: input reader spawn done");
    if !composed_wait {
        gpu_runtime::start_gpu_control_listener()?;
    }
    // Admit the protocol owner before optional background loaders and GPU
    // activation. Thread creation crosses procd and may require a scheduler
    // turn; placing Wayland behind those jobs made a valid desktop miss the
    // finite product-readiness deadline without any protocol failure.
    diag_line("uiserver: wayland initialize begin");
    let startup = startup::global();
    startup.begin(Dependency::Wayland);
    let wayland_init_started = Instant::now();
    let mut wayland = WaylandCompositor::initialize(
        state.display.width,
        state.display.height,
        ui_wait.sender(),
    )
    .map_err(|err| {
        let errno = err.raw_os_error().unwrap_or(libc::EIO);
        sys::debug_line(&format!("uiserver: mandatory Wayland initialization failed: {err}"));
        startup.fail(Dependency::Wayland, errno, false);
        errno
    })?;
    wayland
        .attach_readiness_waker(ui_wait.sender())
        .map_err(|err| {
            diag_line(format!(
                "uiserver: Wayland readiness waiter initialization failed: {err}"
            ));
            startup.fail(Dependency::Wayland, libc::EIO, false);
            libc::EIO
        })?;
    startup.succeed(Dependency::Wayland);
    diag_line("uiserver: wayland initialize done");
    log_boot_stage(wayland_init_started, "wayland_initialize");
    boot_line("uiserver: run initialize done");
    sys::publish_display_policy_metadata(state.display);
    diag_line("uiserver: run initialize done");
    log_boot_stage(boot_started, "initialize");
    // The reader is live. Keep one input timeline across the invitation and
    // steady-state dispatch, including pending damage and the first timestamp.
    let mut pending_update = VisualUpdate::default();
    if !state.gpu_admits_cpu_present() {
        pending_update.request_full();
    }
    let mut presented_cursor_x = state.cursor_x;
    let mut presented_cursor_y = state.cursor_y;
    let mut input_events_window = 0_u64;
    let mut last_input_processed_at = None;
    let mut input_awaiting_present = None;
    let mut max_input_gap_ms_window = 0_u64;
    let watchdog = UiLoopWatchdog::start(boot_started);
    let mut boot_input = app::InputProcessingResult::default();
    let mut boot_timings = LoopPhaseTimings::default();
    let mut drain_boot_input = |state: &mut AppState| {
        drain_extra_input(
            state, &mut wayland, &input_events, &watchdog, &mut boot_input,
            &mut pending_update, &mut input_events_window, &mut last_input_processed_at,
            &mut max_input_gap_ms_window, &mut input_awaiting_present, &mut boot_timings,
        )
    };
    drain_boot_input(&mut state)?;
    boot_line("uiserver: desktop background worker spawn begin");
    let desktop_background = start_desktop_background_loader(
        state.surface.width as usize,
        state.surface.height as usize,
    );
    boot_line("uiserver: desktop background worker spawn done");
    boot_line("uiserver: boot frame begin");
    diag_line("uiserver: boot frame begin");
    render_boot_frame(&mut state, &mut drain_boot_input)?;
    drain_boot_input(&mut state)?;
    log_frame_sample("boot", &mut state);
    diag_line("uiserver: boot frame done");
    boot_line("uiserver: boot frame done");
    log_boot_stage(boot_started, "boot_frame");
    diag_line("uiserver: first present begin");
    boot_line("uiserver: first present begin");
    let first_present_started = Instant::now();
    let mut boot_present = if state.gpu_admits_cpu_present() {
        state.present()?;
        log_boot_stage(first_present_started, "first_present");
        None
    } else {
        Some(state.start_boot_present()?)
    };

    // The first GPU submission follows the ordinary input drain and retry
    // path, too. An eager submit here could block the entire reader queue
    // and treated a valid activation EAGAIN as a fatal startup error.
    diag_line("uiserver: post-present init begin");
    drain_boot_input(&mut state)?;
    let mut drawable_update = VisualUpdate::default();
    let mut split_scratch = Vec::new();
    // The runtime link (ready notification and running-set watch) runs on its
    // own worker under the `Runtime` dependency's retry policy; nothing on this
    // thread waits for runtimed.
    diag_line("uiserver: runtime link start");
    let mut runtime_state = RuntimeState::default();
    let runtime_sync = start_runtime_sync();
    sys::mark_display_policy_ready();
    diag_line("uiserver: post-present init done");
    log_boot_stage(boot_started, "post_present_init");
    drain_boot_input(&mut state)?;
    let launcher_programs = start_launcher_program_loader();
    drain_boot_input(&mut state)?;
    let console_refreshes = start_console_refresh_worker(ui_wait.sender());
    let mut next_cursor_blink = Instant::now() + CURSOR_BLINK_INTERVAL;
    let mut next_cursor_motion_settle = Instant::now() + CURSOR_MOTION_SETTLE_INTERVAL;
    let mut next_loop_summary = Instant::now() + UI_HEARTBEAT_INTERVAL;
    let mut loop_summary_started = Instant::now();
    let mut heartbeat_sequence = 0_u64;
    let mut next_wayland_backlog_service = Instant::now();
    let mut wayland_callback_pending = false;
    let mut wayland_callbacks = WaylandCallbackPacer::new(Instant::now());
    let mut cursor_preparation = std::cell::OnceCell::<canvas::CursorPreparation>::new();
    let mut total_loop_count = 0_u64;
    let mut frames_rendered_window = 0_u64;
    let mut cursor_moves_window = 0_u64;
    drain_boot_input(&mut state)?;

    sys::debug_line("uiserver: main loop entered");
    'main_loop: loop {
        total_loop_count = total_loop_count.saturating_add(1);
        watchdog.begin_loop(total_loop_count);
        // A required dependency that spent its owned budget (or whose worker
        // vanished) is a published, typed failure: leave with its errno so the
        // supervisor sees the cause instead of an unexplained hang.
        if let Some((dependency, errno)) = startup.poll_failure() {
            diag_line(format!(
                "uiserver: required dependency failed dependency={} errno={errno}",
                dependency.name()
            ));
            return Err(errno);
        }
        let iteration_started = Instant::now();
        let mut phase_timings = LoopPhaseTimings {
            frame_seq: loop_timing::next_frame_seq(),
            ..LoopPhaseTimings::default()
        };

        let gpu_completion_started = Instant::now();
        if let Some(pending) = &boot_present {
            match pending.try_recv() {
                Ok(result) => {
                    phase_result("boot-present", result)?;
                    boot_present = None;
                    diag_line("uiserver: first present done");
                    boot_line("uiserver: first present done");
                    log_boot_stage(first_present_started, "first_present");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(libc::EIO),
            }
        }
        if boot_present.is_none() && phase_result("gpu-completion", state.poll_gpu_completions())? {
            pending_update.request_full();
        }
        phase_timings.gpu_completion = gpu_completion_started.elapsed();

        let background_ready = apply_ready_desktop_backgrounds(&mut state, &desktop_background);
        if background_ready {
            diag_line("uiserver: desktop background ready");
            pending_update.request_full();
        }

        if let Ok(load) = ui_assets_loaded.try_recv() {
            match load {
                ui_assets::AssetLoad::Ready(loaded) => {
                    let loaded_scale = loaded.display_scale();
                    if ui_assets::promote_for_scene(
                        loaded,
                        &mut state.desktop_cache,
                        &mut state.console_windows,
                        &state.wayland_windows,
                        &state.launcher_programs,
                    ) {
                        let _ = ui_assets::apply_scale(
                            loaded_scale,
                            &mut state.desktop_cache,
                            &mut state.console_windows,
                            Some(&mut wayland),
                        );
                        pending_update.request_full();
                    }
                }
                ui_assets::AssetLoad::Failed(reason) => {
                    diag_line(format!("uiserver: ui assets {reason}"));
                }
            }
        }

        while let Ok(programs) = launcher_programs.try_recv() {
            if state.apply_launcher_programs(programs) && !state.desktop_cache.has_pending_chrome_build() {
                pending_update.absorb(VisualUpdate::partial(render::launcher_dirty_rect(
                    state.surface.width,
                    state.surface.height,
                )));
            }
        }

        if state.refresh_clock(Instant::now(), clock::ClockReading::now) {
            pending_update.absorb(VisualUpdate::partial(layout::home_clock_dirty_rect(
                state.surface.width,
                state.surface.height,
            )));
        }

        let input_started = Instant::now();
        let cursor_before_input = (state.cursor_x, state.cursor_y);
        watchdog.enter(UI_PHASE_INPUT);
        let mut input = phase_result(
            "input",
            input_loop::process_pending_input(
                &mut state,
                Some(&mut wayland),
                &input_events,
            ),
        )?;
        note_present_step(PRESENT_STEP_NONE);
        watchdog.leave();
        if input.input_events > 0 {
            let now = Instant::now();
            if let Some(previous) = last_input_processed_at {
                max_input_gap_ms_window = max_input_gap_ms_window
                    .max(previous.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
            }
            last_input_processed_at = Some(now);
        }
        if cursor_before_input != (state.cursor_x, state.cursor_y) {
            input_completion::input(
                input_started,
                input.pointer_motion_events.saturating_add(input.pointer_position_events),
                state.cursor_x, state.cursor_y,
            );
        }
        input_events_window = input_events_window.saturating_add(input.input_events);
        let input_caused_visual_work = should_arm_input_to_submit(
            !input.visual_update.is_empty(),
            cursor_before_input != (state.cursor_x, state.cursor_y),
        );
        pending_update.absorb(std::mem::take(&mut input.visual_update));
        // Keep input urgency through backpressure, independently of whether
        // profiling is enabled. Measure up to the next accepted display submit
        // for inputs that actually produce compositor visual work (cursor
        // motion, drag/resize, focus/chrome updates, console scroll/reveal).
        // Non-visual inputs forwarded to clients (e.g. launcher clicks, key
        // releases, or Wayland client keys whose redraw belongs to the client)
        // must not stay armed across idle turns and conflate client think time
        // with compositor submit latency; console key-echo is traced separately
        // by `keytrace`.
        if input_caused_visual_work && input_awaiting_present.is_none() {
            input_awaiting_present = Some(input_started);
        }
        phase_timings.input = input_started.elapsed();

        // Overlap the motion raster with protocol, runtime and console work.
        // This is only a cache hint: it never consumes pending damage.
        if state.cursor_motion_active() && !pending_update.is_empty() {
            if let Some(preparation) = cursor_preparation.get_mut() {
                preparation.request(state.cursor_motion);
            }
        }

        let wayland_started = Instant::now();
        let now = wayland_started;
        let service_wayland = !input.backlog_remaining || now >= next_wayland_backlog_service;
        watchdog.enter(UI_PHASE_WAYLAND);
        // No frame callback before the display provider has presented once: a
        // client reports its "first frame" on that callback, and the product
        // first-frame evidence must not precede the display it names.
        let display_presented = state.display_has_presented();
        let callback_due = wayland_callbacks.due(now, display_presented, wayland_callback_pending);
        let input_timer_due = wayland
            .next_input_timer()
            .is_some_and(|deadline| now >= deadline);
        let protocol_input = wayland.has_pending_protocol_input();
        if service_wayland
            && wayland_service_required(
                protocol_input,
                input.input_events,
                callback_due,
                input_timer_due,
            )
        {
            wayland.set_window_cascade_base(state.console_windows.len());
            // Tick may return our pixel aliases while applying completed
            // patches. Its result then requires complete snapshot restoration
            // before any renderer can borrow them again.
            let wayland_changed = wayland.tick(&mut state.wayland_windows);
            if wayland_changed {
                let wayland_dirty = state.sync_wayland_windows(wayland.window_snapshots());
                wayland.clear_window_damage();
                let focus_dirty = phase_result(
                    "wayland-focus",
                    state.recover_focus_after_wayland_change(Some(&mut wayland)),
                )?;
                let mut update = VisualUpdate::partial(wayland_dirty);
                update.add_partial_rect(focus_dirty);
                pending_update.absorb(update);
            }
            wayland_callback_pending = wayland.pending_frame_callback_work(false).is_some();
            if wayland_callbacks.take(Instant::now(), display_presented, wayland_callback_pending) {
                wayland.consume_frame_callback_permit();
                wayland_callback_pending = false;
            }
            next_wayland_backlog_service = now + WAYLAND_BACKLOG_SERVICE_INTERVAL;
            // Protocol dispatch, releases, focus and frame callbacks generated
            // in this turn all share one flush, after the last producer.
            note_wayland_step(WAYLAND_STEP_FLUSH);
            wayland.flush_clients();
            note_wayland_step(WAYLAND_STEP_NONE);
        } else if input.input_events != 0 {
            note_wayland_step(WAYLAND_STEP_FLUSH);
            wayland.flush_clients();
            note_wayland_step(WAYLAND_STEP_NONE);
        }
        note_present_step(PRESENT_STEP_NONE);
        watchdog.leave();
        phase_timings.wayland = wayland_started.elapsed();

        // Drain events that arrived during Wayland dispatch before running
        // runtime/console work or a potentially slow scene rebuild.
        drain_extra_input(
            &mut state,
            &mut wayland,
            &input_events,
            &watchdog,
            &mut input,
            &mut pending_update,
            &mut input_events_window,
            &mut last_input_processed_at,
            &mut max_input_gap_ms_window,
            &mut input_awaiting_present,
            &mut phase_timings,
        )?;

        let runtime_phase_started = Instant::now();
        watchdog.enter(UI_PHASE_RUNTIME);
        {
            // The runtime sync worker publishes, then wakes this loop; the
            // refresh is a try_lock plus a generation compare, so it runs on
            // every turn instead of on a timer.
            let refresh_started = Instant::now();
            let runtime_changed = phase_result(
                "runtime-refresh",
                refresh_runtime_state(&runtime_sync, &mut runtime_state),
            )?;
            let apply_update = state.apply_runtime_state(&mut runtime_state);
            let apply_changed = !apply_update.is_empty();
            let refresh_elapsed = refresh_started.elapsed();
            profile::record_runtime_refresh(refresh_elapsed);
            if refresh_elapsed >= SLOW_RUNTIME_REFRESH_THRESHOLD {
                log_slow_runtime_refresh(&state, refresh_elapsed, runtime_changed, apply_changed);
            }
            pending_update.absorb(apply_update);
        }
        note_present_step(PRESENT_STEP_NONE);
        watchdog.leave();
        phase_timings.runtime = runtime_phase_started.elapsed();

        let console_phase_started = Instant::now();
        watchdog.enter(UI_PHASE_CONSOLE);
        // Drain on arrival, not on the interval: the refresh worker publishes a
        // readiness edge, and gating on the poll would hold its output past it.
        let refresh_started = Instant::now();
        let mut console_update = VisualUpdate::default();
        let drained = phase_result(
            "console-refresh",
            app::drain_console_refreshes(&mut state, &console_refreshes, &mut console_update),
        )?;
        if drained {
            let changed = !console_update.is_empty();
            pending_update.absorb(console_update);
            let refresh_elapsed = refresh_started.elapsed();
            profile::record_console_refresh(refresh_elapsed, changed);
            if refresh_elapsed >= SLOW_CONSOLE_REFRESH_THRESHOLD {
                log_slow_console_refresh(&state, refresh_elapsed);
            }
        }
        note_present_step(PRESENT_STEP_NONE);
        watchdog.leave();
        phase_timings.console = console_phase_started.elapsed();

        // UI owns cross-protocol placement. Keep the last acknowledged geometry
        // until the Wayland owner publishes the move in its next snapshot.
        let mut placement_changed = false;
        for &(id, x, y) in state.pending_wayland_placements() {
            placement_changed |= wayland.move_surface(id, x, y);
        }
        if placement_changed {
            let placement_dirty = state.sync_wayland_windows(wayland.window_snapshots());
            pending_update.absorb(VisualUpdate::partial(placement_dirty));
        }
        state.sync_wayland_input_focus(&mut wayland);

        let cursor_phase_started = Instant::now();
        let now = cursor_phase_started;
        if now >= next_cursor_blink {
            if let Some(rect) = state.toggle_focused_terminal_cursor() {
                pending_update.absorb(VisualUpdate::partial(rect));
            }
            next_cursor_blink = now + CURSOR_BLINK_INTERVAL;
        }
        if state.cursor_motion_active() && now >= next_cursor_motion_settle {
            let cursor_dirty_rect =
                state.settle_cursor_motion(state.surface.width, state.surface.height);
            pending_update.absorb(VisualUpdate::cursor(cursor_dirty_rect));
            next_cursor_motion_settle = now + CURSOR_MOTION_SETTLE_INTERVAL;
        }
        // Final nonblocking input check before entering present/scene rebuild
        // so ready events do not wait behind a full GPU atlas rebuild.
        drain_extra_input(
            &mut state,
            &mut wayland,
            &input_events,
            &watchdog,
            &mut input,
            &mut pending_update,
            &mut input_events_window,
            &mut last_input_processed_at,
            &mut max_input_gap_ms_window,
            &mut input_awaiting_present,
            &mut phase_timings,
        )?;
        prepare_drawable_update(
            &state,
            &pending_update,
            presented_cursor_x,
            presented_cursor_y,
            &mut drawable_update,
            &mut split_scratch,
        );
        phase_timings.cursor = cursor_phase_started.elapsed();

        let main_present_started = Instant::now();
        watchdog.enter(UI_PHASE_MAIN_PRESENT);
        let mut backpressured = false;
        // The cold GPU desktop has no live predecessor. Build its rail and
        // launcher tiles one step per input turn, even under continuous input.
        let cold_chrome = !state.display_has_submitted()
            && state.desktop_cache.background_valid
            && !state.desktop_cache.chrome_valid;
        let present = if cold_chrome {
            if state.desktop_cache.background_pixels.len()
                != (state.surface.width as usize).saturating_mul(state.surface.height as usize)
            {
                return Err(libc::EINVAL);
            }
            if render::step_desktop_chrome_build(&mut state) {
                pending_update.request_full();
            }
            Ok(PresentUpdateResult::Backpressured)
        } else if boot_present.is_some() {
            Ok(PresentUpdateResult::Backpressured)
        } else {
            if let Some(preparation) = cursor_preparation.get_mut() {
                // Both extra input drains and motion settle can supersede the hint.
                preparation.collect(state.cursor_motion);
            }
            present_drawable_update(&mut state, &drawable_update, input_awaiting_present.is_some())
        };
        let rendered = match phase_result("main-present", present)? {
            PresentUpdateResult::Rendered { deferred_update } => {
                note_present_step(PRESENT_STEP_COMMIT);
                commit_rendered_update(
                    &state,
                    &mut pending_update,
                    deferred_update,
                    &mut presented_cursor_x,
                    &mut presented_cursor_y,
                    &mut frames_rendered_window,
                    &mut cursor_moves_window,
                );
                wayland_callbacks.presented();
                true
            }
            PresentUpdateResult::StaleSurface => {
                note_present_step(PRESENT_STEP_NONE);
                watchdog.leave();
                pending_update.request_full();
                continue 'main_loop;
            }
            PresentUpdateResult::Backpressured => {
                // The independent callback clock still makes protocol
                // progress; retrying a GPU submit is not a fresh frame permit.
                profile::record_backpressure_retry();
                profile::maybe_emit();
                backpressured = true;
                false
            }
            PresentUpdateResult::Idle => {
                // An idle turn is not a frame. A callback-only client waits
                // on the same bounded clock rather than looping at IPC speed.
                input_awaiting_present = None;
                false
            }
        };
        note_present_step(PRESENT_STEP_NONE);
        watchdog.leave();

        phase_timings.main_present = main_present_started.elapsed();

        let armed_input = if rendered {
            input_awaiting_present.take()
        } else {
            None
        };
        if let Some(armed) = armed_input {
            let input_to_submit = armed.elapsed();
            profile::record_input_to_submit(input_to_submit);
            if input_to_submit >= INPUT_TO_SUBMIT_REPORT_THRESHOLD {
                diag_line(format!(
                    "uiserver: input-to-submit us={} input_us={} wayland_us={} console_us={} submit_us={}",
                    input_to_submit.as_micros(),
                    phase_timings.input.as_micros(),
                    phase_timings.wayland.as_micros(),
                    phase_timings.console.as_micros(),
                    phase_timings.main_present.as_micros(),
                ));
            }
        }

        // The keystroke round trip, reported on the frame that carries the
        // echo rather than on the first frame after the key. The phase figures
        // above time this loop's own work; these time the hand-offs between it
        // and the broker, which is where the wait actually is.
        let key_hops = if rendered {
            keytrace::report_if_echoed()
        } else {
            None
        };
        if let Some(hops) = key_hops.or_else(|| keytrace::report_if_stale(KEY_ECHO_TRACE_BUDGET)) {
            diag_line(format!("uiserver: key-to-echo {hops}"));
        }

        let input_reader = input_events.snapshot();
        input_completion::health(input_reader.queue_drops, input_reader.errors);
        profile::record_input_health(
            input_reader.last_delivery_age_ms,
            input_reader.queue_drops,
            input_reader.slow_reads,
            input_reader.errors,
            state.cursor_x,
            state.cursor_y,
            presented_cursor_x,
            presented_cursor_y,
            state.cursor_x == presented_cursor_x && state.cursor_y == presented_cursor_y,
        );

        // The batch is frozen before synchronous export; no debug-port writes
        // from this benchmark occur inside any collected input/frame interval.
        if input_completion::maybe_emit(input_events.handoff_ready()) {
            input_events.emit_handoff();
        }
        let summary_now = Instant::now();
        if summary_now >= next_loop_summary {
            let heartbeat_elapsed_ms = summary_now
                .duration_since(loop_summary_started)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            heartbeat_sequence = heartbeat_sequence.saturating_add(1);
            heartbeat_line(&UiHeartbeat {
                sequence: heartbeat_sequence,
                elapsed_ms: heartbeat_elapsed_ms,
                frames: frames_rendered_window,
                moves: cursor_moves_window,
                cursor: (state.cursor_x, state.cursor_y),
                submitted_cursor: (presented_cursor_x, presented_cursor_y),
                backlog: input.backlog_remaining,
                events: input_events_window,
                gap_ms: max_input_gap_ms_window,
                age_ms: input_reader.last_delivery_age_ms,
                dropped: input_reader.queue_drops != 0,
                slow: input_reader.slow_reads != 0,
                failed: input_reader.errors != 0,
                demotions: background_thread_demotion_count(),
            }.line());
            if profile::enabled() {
                let cmd = state.console_command_snapshot();
                diag_line(format!(concat!(
                    "uiserver profile console: pending={} accepted={} completed={} rejected={} ",
                    "slow={} errors={} active={} active_ms={}"),
                    cmd.pending, cmd.accepted, cmd.completed, cmd.rejected,
                    cmd.slow_commands, cmd.errors, cmd.active, cmd.active_elapsed_ms,
                ));
                diag_line(format!(
                    "uiserver profile reader: wait_active={} wait_ms={} waits={}/{}",
                    input_reader.wait_active, input_reader.wait_elapsed_ms,
                    input_reader.completed_waits, input_reader.wait_attempts,
                ));
            }
            next_loop_summary = summary_now + UI_HEARTBEAT_INTERVAL;
            loop_summary_started = summary_now;
            frames_rendered_window = 0;
            cursor_moves_window = 0;
            input_events_window = 0;
            max_input_gap_ms_window = 0;
        }

        // Retiring a GPU slot or replacing the retained scene can drop the
        // client's last buffer lease outside a Wayland dispatch turn. Do not
        // make the client wait for the next callback or pointer event to
        // receive wl_buffer.release and start its next swap.
        if wayland.has_queued_render_releases() {
            watchdog.enter(UI_PHASE_WAYLAND);
            note_wayland_step(WAYLAND_STEP_FLUSH);
            wayland.flush_clients();
            note_wayland_step(WAYLAND_STEP_NONE);
            watchdog.leave();
        }
        // Advance staged desktop/chrome work in small slices only when no
        // input event is waiting, keeping input dequeue latency sub-millisecond.
        if !input_events.has_pending() {
            if display_presented && !state.gpu_admits_cpu_present() {
                cursor_preparation.get_or_init(canvas::CursorPreparation::start);
            }
            if state.display_has_presented() && state.desktop_cache.has_pending_chrome_build() {
                if render::step_desktop_chrome_build(&mut state) {
                    pending_update.request_full();
                }
            } else if state.has_pending_desktop_patch_ready()
                && phase_result("desktop-patch", state.advance_pending_desktop_patch())?
            {
                pending_update.request_full();
            }
        }
        let background_slice_ready = cold_chrome || (state.display_has_presented()
            && state.desktop_cache.has_pending_chrome_build())
            || state.has_pending_desktop_patch_ready();
        let sleep_started = Instant::now();
        let now = sleep_started;
        let callback_permit_ready =
            wayland_callbacks.due(now, state.display_has_presented(), wayland_callback_pending);
        let idle_wait = !rendered
            && drawable_update.is_empty()
            && pending_update.is_empty()
            && !input.backlog_remaining
            && !background_slice_ready;
        let backpressure_wait =
            backpressured && !input.backlog_remaining && !callback_permit_ready && !background_slice_ready;
        if backpressure_wait || (idle_wait && !callback_permit_ready) {
            // Every producer wakes this loop after publishing (input, Wayland,
            // console refresh, runtime sync, asset/launcher/background/GPU
            // workers, startup failure), so the deadlines below are real
            // timers, not polls of those sources: the cursor blink, the
            // loop summary, the clock minute, the GPU provider's own
            // probe/retirement timers and the startup expiry guard.
            // timing(heartbeat): the idle backstop keeps the phase watchdog
            // (3 s) fed and bounds profile/summary emission; it is the
            // fallback, not the primary wake.
            let mut sleep_deadline = next_cursor_blink
                .min(next_loop_summary)
                .min(now + UI_IDLE_BACKSTOP);
            if let Some(clock) = state.clock_deadline() {
                sleep_deadline = sleep_deadline.min(clock);
            }
            if let Some(gpu) = state.gpu_poll_deadline(now) {
                sleep_deadline = sleep_deadline.min(gpu);
            }
            if let Some(expiry) = startup.next_expiry() {
                sleep_deadline = sleep_deadline.min(expiry);
            }
            // Before the display has presented, the callback pulse cannot fire
            // (the tick withholds callbacks), and its deadline stays in the
            // past: sleeping on it would turn the wait for the first present
            // into a busy loop. The runtime poll deadline still bounds the sleep.
            if wayland_callback_pending && state.display_has_presented() {
                // Input readiness remains the primary wake source, but a
                // callback-only client must never sleep past its compositor
                // clock merely because no input or runtime poll is pending.
                sleep_deadline = sleep_deadline.min(wayland_callbacks.next_pulse);
            }
            if let Some(expiry) = wayland.next_snapshot_deadline() {
                sleep_deadline = sleep_deadline.min(expiry);
            }
            if let Some(input_timer) = wayland.next_input_timer() {
                sleep_deadline = sleep_deadline.min(input_timer);
            }
            if state.cursor_motion_active() {
                sleep_deadline = sleep_deadline.min(next_cursor_motion_settle);
            }
            if backpressure_wait && boot_present.is_none() {
                let retry_deadline = state
                    .gpu_retry_deadline(now, input_awaiting_present.is_some())
                    .unwrap_or(now + DISPLAY_BACKPRESSURE_RETRY_DELAY);
                sleep_deadline = sleep_deadline.min(retry_deadline);
            }
            let wait_result = ui_wait.wait_until(sleep_deadline, |phase| {
                watchdog.enter(match phase {
                    ui_wait::UiWaitPhase::CheckGeneration => UI_PHASE_WAIT_CHECK,
                    ui_wait::UiWaitPhase::ComputeDeadline => UI_PHASE_WAIT_DEADLINE,
                    ui_wait::UiWaitPhase::RecheckGeneration => UI_PHASE_WAIT_RECHECK,
                    ui_wait::UiWaitPhase::Park => UI_PHASE_WAIT_PARK,
                    ui_wait::UiWaitPhase::Returned => UI_PHASE_WAIT_RETURNED,
                });
            });
            note_present_step(PRESENT_STEP_NONE);
            watchdog.leave();
            phase_result("ui-wait", wait_result)?;
        }
        phase_timings.sleep = sleep_started.elapsed();

        let iteration_elapsed = iteration_started.elapsed();
        let active_elapsed = phase_timings.total_excluding_sleep();
        if active_elapsed >= SLOW_LOOP_THRESHOLD {
            log_slow_loop_iteration(
                &state,
                iteration_elapsed,
                &phase_timings,
                input.backlog_remaining,
            );
        }
        profile::maybe_emit();
    }
}

/// One complete acceptance sample per kernel debug record. Verbose per-loop
/// diagnostics can span multiple 256-byte records; this one cannot.
struct UiHeartbeat {
    sequence: u64,
    elapsed_ms: u64,
    frames: u64,
    moves: u64,
    cursor: (u32, u32),
    submitted_cursor: (u32, u32),
    backlog: bool,
    events: u64,
    gap_ms: u64,
    age_ms: u64,
    dropped: bool,
    slow: bool,
    failed: bool,
    demotions: u64,
}

impl UiHeartbeat {
    fn line(&self) -> String {
        let bounded = |value: u64| value.min(u64::from(u32::MAX));
        format!(concat!(
            "uiserver: update tick v=2 q={} ms={} f={} m={} c={},{} pc={},{} ",
            "b={} n={} gap={} age={} d={} s={} e={} dem={}"),
            bounded(self.sequence), bounded(self.elapsed_ms), bounded(self.frames), bounded(self.moves),
            self.cursor.0, self.cursor.1, self.submitted_cursor.0, self.submitted_cursor.1,
            u8::from(self.backlog), bounded(self.events), bounded(self.gap_ms),
            bounded(self.age_ms), u8::from(self.dropped), u8::from(self.slow),
            u8::from(self.failed), bounded(self.demotions),
        )
    }
}

/// One permit per successful submit, or one fallback pulse per interval.
/// Neither idleness nor GPU backpressure can mint a permit. Both still leave
/// the callback timer armed so a client need not wait on GPU progress.
struct WaylandCallbackPacer {
    permit: bool,
    next_pulse: Instant,
}

impl WaylandCallbackPacer {
    fn new(now: Instant) -> Self {
        Self { permit: false, next_pulse: now }
    }

    fn presented(&mut self) {
        self.permit = true;
    }

    fn due(&self, now: Instant, display_presented: bool, pending: bool) -> bool {
        display_presented && pending && (self.permit || now >= self.next_pulse)
    }

    fn take(&mut self, now: Instant, display_presented: bool, pending: bool) -> bool {
        if !self.due(now, display_presented, pending) { return false; }
        self.permit = false;
        self.next_pulse = now + WAYLAND_FRAME_CALLBACK_INTERVAL;
        true
    }
}

fn should_arm_input_to_submit(visual_update_non_empty: bool, cursor_moved: bool) -> bool {
    visual_update_non_empty || cursor_moved
}

fn wayland_service_required(
    protocol_input: bool,
    input_events: u64,
    callback_due: bool,
    input_timer_due: bool,
) -> bool {
    protocol_input || input_events != 0 || callback_due || input_timer_due
}

#[cfg(test)]
mod main_loop_tests {
    use super::{
        should_arm_input_to_submit, ui_phase_panic_threshold_ms, wayland_service_required,
        NETD_STREAM_LEASE_MS, UI_PHASE_INPUT, UI_PHASE_PANIC_THRESHOLD_MS, UI_PHASE_WAYLAND,
        WAYLAND_STEP_DISPATCH, WAYLAND_STEP_NONE,
    };

    #[test]
    fn watchdog_budget_outlasts_the_netd_stream_lease_only_inside_a_socket_call() {
        // A nonblocking stream call may legitimately take the whole lease.
        assert!(
            ui_phase_panic_threshold_ms(UI_PHASE_WAYLAND, WAYLAND_STEP_DISPATCH)
                > NETD_STREAM_LEASE_MS
        );
        // Anything that is not inside such a call keeps the strict budget.
        assert_eq!(
            ui_phase_panic_threshold_ms(UI_PHASE_WAYLAND, WAYLAND_STEP_NONE),
            UI_PHASE_PANIC_THRESHOLD_MS
        );
        assert_eq!(
            ui_phase_panic_threshold_ms(UI_PHASE_INPUT, WAYLAND_STEP_DISPATCH),
            UI_PHASE_PANIC_THRESHOLD_MS
        );
    }

    #[test]
    fn wayland_dispatch_requires_protocol_input_server_events_or_due_callback() {
        assert!(!wayland_service_required(false, 0, false, false));
        assert!(wayland_service_required(true, 0, false, false));
        assert!(wayland_service_required(false, 1, false, false));
        assert!(wayland_service_required(false, 0, true, false));
        assert!(wayland_service_required(false, 0, false, true));
    }

    #[test]
    fn heartbeat_fits_one_debug_record_even_with_saturated_counters() {
        let line = super::UiHeartbeat {
            sequence: u64::MAX, elapsed_ms: u64::MAX, frames: u64::MAX, moves: u64::MAX,
            cursor: (u32::MAX, u32::MAX), submitted_cursor: (u32::MAX, u32::MAX),
            backlog: true, events: u64::MAX, gap_ms: u64::MAX, age_ms: u64::MAX,
            dropped: true, slow: true, failed: true, demotions: u64::MAX,
        }.line();
        assert!(line.len() < 256); // includes room for debug_line's newline
        assert!(line.ends_with("dem=4294967295"));
    }

    #[test]
    fn idle_or_backpressured_turns_cannot_forge_frame_permits() {
        let start = std::time::Instant::now();
        let mut pacer = super::WaylandCallbackPacer::new(start);
        assert!(!pacer.take(start, false, true)); // before display activation
        assert!(pacer.take(start, true, true));
        let deadline = start + super::WAYLAND_FRAME_CALLBACK_INTERVAL;
        for _ in 0..1024 {
            assert!(!pacer.take(start, true, true));
        }
        assert!(pacer.take(deadline, true, true)); // no successful submit needed
        assert!(!pacer.take(deadline, true, true));
        pacer.presented();
        pacer.presented();
        assert!(pacer.take(deadline, true, true)); // two grants coalesce
        assert!(!pacer.take(deadline, true, true));
    }

    #[test]
    fn input_to_submit_arms_only_when_input_produces_compositor_visual_work() {
        assert!(!should_arm_input_to_submit(false, false));
        assert!(should_arm_input_to_submit(true, false));
        assert!(should_arm_input_to_submit(false, true));
        assert!(should_arm_input_to_submit(true, true));
    }
}

fn start_supervisor_heartbeat()->Result<(),std::io::Error>{
    // Exact-incarnation slow control. This independent worker does not own
    // service request locks, fd handles or a fast syscall path.
    sys::spawn_ui_thread(sys::UiThreadRole::Background, "uiserver-health", ||{
            let mut heartbeat=rustos_svc_runtime::heartbeat::Heartbeat::new(
                rustos_user_abi::syscall::IPC_SERVICE_UISERVER,
            );
            loop {
                let now=rustos_svc_runtime::syscall::monotonic_nanos();
                let _=heartbeat.poll(now);
                // timing(heartbeat): supervisor liveness pulse independent of UI work.
                thread::sleep(Duration::from_millis(1_000));
            }
        }).map(|_|())
}

fn main() {
    rustos_svc_runtime::kcov::init_tag("uiserver");
    boot_line("uiserver: main enter");
    install_panic_hook();
    boot_line("uiserver: panic hook installed");
    if let Err(err) = sys::start_display_policy_endpoint() {
        sys::debug_line(&format!(
            "uiserver: display policy endpoint failed errno={err}"
        ));
        diag_line(format!(
            "uiserver: display policy endpoint failed errno={err}"
        ));
        std::process::exit(err);
    }
    // vfsd admits boot-volume readiness subscribers by service ownership, so
    // the acceptance watch starts only once uiserver owns its service endpoint.
    acceptance_profile::start_late_watcher();
    acceptance_profile::announce_if_enabled();
    if let Err(error)=start_supervisor_heartbeat() {
        sys::debug_line(&format!("uiserver: heartbeat worker failed {error}"));
        std::process::exit(libc::EIO);
    }
    let exit_code = match run() {
        Ok(()) => 0,
        Err(code) => code,
    };
    if exit_code != 0 {
        sys::debug_line(&format!(
            "uiserver: exiting with nonzero status errno={exit_code}"
        ));
        diag_line(format!(
            "uiserver: exiting with nonzero status errno={exit_code}"
        ));
    }
    std::process::exit(exit_code);
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
