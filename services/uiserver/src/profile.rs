use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::acceptance_profile;
use crate::sys::{background_thread_demotion_count, profile_line};

#[derive(Default)]
struct ProfileWindow {
    started_at: Option<Instant>,
    input_loops: u64,
    input_loop_micros: u64,
    input_events: u64,
    last_input_at: Option<Instant>,
    input_gap_millis: u64,
    input_last_age_millis: u64,
    input_drops: u64,
    input_slow: u64,
    input_errors: u64,
    input_counter_baseline_valid: bool,
    last_input_drops: u64,
    last_input_slow: u64,
    last_input_errors: u64,
    cursor_mismatches: u64,
    cursor_x: u32,
    cursor_y: u32,
    presented_cursor_x: u32,
    presented_cursor_y: u32,
    pointer_motion_events: u64,
    pointer_position_events: u64,
    other_events: u64,
    backlog_loops: u64,
    cursor_moves: u64,
    wayland_motion_calls: u64,
    wayland_motion_micros: u64,
    runtime_refresh_calls: u64,
    runtime_refresh_micros: u64,
    console_refresh_calls: u64,
    console_refresh_changed: u64,
    console_refresh_micros: u64,
    full_presents: u64,
    partial_presents: u64,
    present_rects: u64,
    render_micros: u64,
    present_micros: u64,
    full_render_micros: u64,
    full_present_micros: u64,
    partial_render_micros: u64,
    partial_present_micros: u64,
    present_pixels: u64,
    throttle_spins: u64,
    /// Wayland protocol turns that dispatched or probed at least one client.
    wl_turns: u64,
    wl_requests: u64,
    wl_requests_max_turn: u64,
    wl_slices: u64,
    wl_exhausted_slices: u64,
    wl_empty_slices: u64,
    wl_deferred_max: u64,
    wl_requeued_max: u64,
    wl_ready_max: u64,
    wl_ready_poll_failures: u64,
    wl_turn_micros_max: u64,
    /// Input consumption to the accepted display submit it caused, for every
    /// armed input (the slow-only `input-to-submit` diagnostic has a threshold).
    its_count: u64,
    its_micros_sum: u64,
    its_micros_max: u64,
    snap: SnapshotWindow,
}

/// One stage of the commit pipeline: sum and maximum in microseconds.
#[derive(Default, Clone, Copy)]
struct Stage {
    sum: u64,
    max: u64,
}

impl Stage {
    fn add(&mut self, duration: Duration) {
        let micros = duration_micros(duration);
        self.sum = self.sum.saturating_add(micros);
        self.max = self.max.max(micros);
    }

    fn avg(self, jobs: u64) -> u64 {
        self.sum.checked_div(jobs).unwrap_or(0)
    }
}

/// `wl_surface.commit` pixel transactions finished in this window.
#[derive(Default)]
struct SnapshotWindow {
    jobs: u64,
    full_jobs: u64,
    bytes: u64,
    reads: u64,
    wait: Stage,
    read: Stage,
    convert: Stage,
    pickup: Stage,
    apply: Stage,
    total: Stage,
    /// Output mapping inside a full-buffer `apply` (sum over full commits).
    map: Stage,
}

/// One finished commit transaction split into its stages.
pub(crate) struct SnapshotSample {
    pub(crate) full: bool,
    pub(crate) bytes: usize,
    pub(crate) reads: u32,
    /// Submit until a worker started the job.
    pub(crate) wait: Duration,
    /// Time inside `pread`.
    pub(crate) read: Duration,
    /// Worker time outside `pread` (allocation, alpha fix, row copy).
    pub(crate) convert: Duration,
    /// Worker finished until the UI thread began applying it.
    pub(crate) pickup: Duration,
    /// UI-thread application of the pixels.
    pub(crate) apply: Duration,
    /// Submit until applied.
    pub(crate) total: Duration,
}

/// One bounded Wayland protocol turn, as measured by the compositor.
pub(crate) struct WaylandDispatchSample {
    pub(crate) requests: usize,
    pub(crate) slices: usize,
    pub(crate) exhausted_slices: usize,
    pub(crate) empty_slices: usize,
    pub(crate) deferred: usize,
    pub(crate) requeued: usize,
    pub(crate) ready: usize,
    pub(crate) ready_poll_failed: bool,
    pub(crate) elapsed: Duration,
}

fn window() -> &'static Mutex<ProfileWindow> {
    static WINDOW: OnceLock<Mutex<ProfileWindow>> = OnceLock::new();
    WINDOW.get_or_init(|| Mutex::new(ProfileWindow::default()))
}

fn duration_micros(duration: Duration) -> u64 {
    duration.as_micros().min(u128::from(u64::MAX)) as u64
}

fn record_input_arrival(window: &mut ProfileWindow, input_events: u64, now: Instant) {
    if input_events == 0 {
        return;
    }
    if let Some(previous) = window.last_input_at.replace(now) {
        window.input_gap_millis = window
            .input_gap_millis
            .max(duration_micros(now.duration_since(previous)) / 1_000);
    }
}

fn record_input_counter_sample(
    window: &mut ProfileWindow,
    input_drops: u64,
    input_slow: u64,
    input_errors: u64,
) {
    if window.input_counter_baseline_valid {
        window.input_drops = window
            .input_drops
            .saturating_add(input_drops.saturating_sub(window.last_input_drops));
        window.input_slow = window
            .input_slow
            .saturating_add(input_slow.saturating_sub(window.last_input_slow));
        window.input_errors = window
            .input_errors
            .saturating_add(input_errors.saturating_sub(window.last_input_errors));
    } else {
        window.input_counter_baseline_valid = true;
    }
    window.last_input_drops = input_drops;
    window.last_input_slow = input_slow;
    window.last_input_errors = input_errors;
}

pub(crate) fn enabled() -> bool {
    acceptance_profile::enabled()
}

pub(crate) fn record_input_loop(
    elapsed: Duration,
    input_events: u64,
    pointer_motion_events: u64,
    pointer_position_events: u64,
    other_events: u64,
    backlog_remaining: bool,
    cursor_moved: bool,
) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.input_loops = window.input_loops.saturating_add(1);
    window.input_loop_micros = window
        .input_loop_micros
        .saturating_add(duration_micros(elapsed));
    window.input_events = window.input_events.saturating_add(input_events);
    // Record arrival at the actual queue-consumption boundary. A later GPU
    // backpressure retry may intentionally leave the main loop before its
    // end-of-turn health snapshot; measuring there fabricated an input gap
    // even though the cursor update and redraw debt were already retained.
    record_input_arrival(&mut window, input_events, Instant::now());
    window.pointer_motion_events = window
        .pointer_motion_events
        .saturating_add(pointer_motion_events);
    window.pointer_position_events = window
        .pointer_position_events
        .saturating_add(pointer_position_events);
    window.other_events = window.other_events.saturating_add(other_events);
    if backlog_remaining {
        window.backlog_loops = window.backlog_loops.saturating_add(1);
    }
    if cursor_moved {
        window.cursor_moves = window.cursor_moves.saturating_add(1);
    }
}

pub(crate) fn record_wayland_motion(elapsed: Duration) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.wayland_motion_calls = window.wayland_motion_calls.saturating_add(1);
    window.wayland_motion_micros = window
        .wayland_motion_micros
        .saturating_add(duration_micros(elapsed));
}

/// Captures the input-side safety and latency state in the same bounded
/// profile window as FPS.  The KVM gate consumes this record rather than a
/// best-effort boot diagnostic channel, so it cannot mistake missing
/// observability for healthy input.
// Keep each acceptance counter and cursor coordinate explicit so callers
// cannot accidentally report a partially initialized aggregate snapshot.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_input_health(
    input_last_age_millis: u64,
    input_drops: u64,
    input_slow: u64,
    input_errors: u64,
    cursor_x: u32,
    cursor_y: u32,
    presented_cursor_x: u32,
    presented_cursor_y: u32,
    cursor_synchronized: bool,
) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.input_last_age_millis = window.input_last_age_millis.max(input_last_age_millis);
    record_input_counter_sample(&mut window, input_drops, input_slow, input_errors);
    window.cursor_x = cursor_x;
    window.cursor_y = cursor_y;
    window.presented_cursor_x = presented_cursor_x;
    window.presented_cursor_y = presented_cursor_y;
    if !cursor_synchronized {
        window.cursor_mismatches = window.cursor_mismatches.saturating_add(1);
    }
}

pub(crate) fn record_runtime_refresh(elapsed: Duration) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.runtime_refresh_calls = window.runtime_refresh_calls.saturating_add(1);
    window.runtime_refresh_micros = window
        .runtime_refresh_micros
        .saturating_add(duration_micros(elapsed));
}

pub(crate) fn record_console_refresh(elapsed: Duration, changed: bool) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.console_refresh_calls = window.console_refresh_calls.saturating_add(1);
    if changed {
        window.console_refresh_changed = window.console_refresh_changed.saturating_add(1);
    }
    window.console_refresh_micros = window
        .console_refresh_micros
        .saturating_add(duration_micros(elapsed));
}

pub(crate) fn record_present(
    full: bool,
    rect_count: u64,
    pixel_count: u64,
    render_elapsed: Duration,
    present_elapsed: Duration,
) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    if full {
        window.full_presents = window.full_presents.saturating_add(1);
        window.full_render_micros = window
            .full_render_micros
            .saturating_add(duration_micros(render_elapsed));
        window.full_present_micros = window
            .full_present_micros
            .saturating_add(duration_micros(present_elapsed));
    } else {
        window.partial_presents = window.partial_presents.saturating_add(1);
        window.partial_render_micros = window
            .partial_render_micros
            .saturating_add(duration_micros(render_elapsed));
        window.partial_present_micros = window
            .partial_present_micros
            .saturating_add(duration_micros(present_elapsed));
    }
    window.present_rects = window.present_rects.saturating_add(rect_count);
    window.present_pixels = window.present_pixels.saturating_add(pixel_count);
    window.render_micros = window
        .render_micros
        .saturating_add(duration_micros(render_elapsed));
    window.present_micros = window
        .present_micros
        .saturating_add(duration_micros(present_elapsed));
}

/// Account one Wayland turn into the window. Turns that visited no client are
/// not counted, so `wl_turns` is the number of turns that did protocol work and
/// `wl_turn_max_us` bounds the longest time the UI loop spent inside dispatch.
pub(crate) fn record_wayland_dispatch(sample: WaylandDispatchSample) {
    if !enabled() || (sample.slices == 0 && !sample.ready_poll_failed) {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    accumulate_wayland_dispatch(&mut window, &sample);
}

fn accumulate_wayland_dispatch(window: &mut ProfileWindow, sample: &WaylandDispatchSample) {
    let count = |value: usize| u64::try_from(value).unwrap_or(u64::MAX);
    window.wl_turns = window.wl_turns.saturating_add(1);
    window.wl_requests = window.wl_requests.saturating_add(count(sample.requests));
    window.wl_requests_max_turn = window.wl_requests_max_turn.max(count(sample.requests));
    window.wl_slices = window.wl_slices.saturating_add(count(sample.slices));
    window.wl_exhausted_slices = window
        .wl_exhausted_slices
        .saturating_add(count(sample.exhausted_slices));
    window.wl_empty_slices = window
        .wl_empty_slices
        .saturating_add(count(sample.empty_slices));
    window.wl_deferred_max = window.wl_deferred_max.max(count(sample.deferred));
    window.wl_requeued_max = window.wl_requeued_max.max(count(sample.requeued));
    window.wl_ready_max = window.wl_ready_max.max(count(sample.ready));
    if sample.ready_poll_failed {
        window.wl_ready_poll_failures = window.wl_ready_poll_failures.saturating_add(1);
    }
    window.wl_turn_micros_max = window
        .wl_turn_micros_max
        .max(duration_micros(sample.elapsed));
}

/// Input consumption to display submit for one armed input.
pub(crate) fn record_input_to_submit(elapsed: Duration) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.its_count = window.its_count.saturating_add(1);
    window.its_micros_sum = window.its_micros_sum.saturating_add(duration_micros(elapsed));
    window.its_micros_max = window.its_micros_max.max(duration_micros(elapsed));
}

/// Account one finished commit transaction. Callers skip it when profiling is
/// off, so the stage clocks are never read in a normal run.
pub(crate) fn record_snapshot(sample: SnapshotSample) {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    let snap = &mut window.snap;
    snap.jobs = snap.jobs.saturating_add(1);
    snap.full_jobs = snap.full_jobs.saturating_add(u64::from(sample.full));
    snap.bytes = snap.bytes.saturating_add(u64::try_from(sample.bytes).unwrap_or(u64::MAX));
    snap.reads = snap.reads.saturating_add(u64::from(sample.reads));
    snap.wait.add(sample.wait);
    snap.read.add(sample.read);
    snap.convert.add(sample.convert);
    snap.pickup.add(sample.pickup);
    snap.apply.add(sample.apply);
    snap.total.add(sample.total);
}

/// Time one full-buffer commit spent mapping its pixels to the output.
pub(crate) fn record_snapshot_map(elapsed: Duration) {
    if !enabled() {
        return;
    }
    window().lock().unwrap_or_else(|p| p.into_inner()).snap.map.add(elapsed);
}

/// A separate, short record so the stage split fits one debugcon chunk and the
/// long summary line keeps its existing fields.
fn snapshot_line(snap: &SnapshotWindow) -> Option<String> {
    if snap.jobs == 0 {
        return None;
    }
    let stage = |name: &str, stage: Stage| format!("{name}={}/{}", stage.avg(snap.jobs), stage.max);
    Some(format!(
        "uiserver profile snapshots: jobs={} full={} kb={} preads={} us_avg/max {} {} {} {} {} {}",
        snap.jobs,
        snap.full_jobs,
        snap.bytes / 1024,
        snap.reads,
        stage("wait", snap.wait),
        stage("read", snap.read),
        stage("conv", snap.convert),
        stage("pickup", snap.pickup),
        stage("apply", snap.apply),
        stage("total", snap.total),
    ) + &format!(" map_us_sum/max={}/{}", snap.map.sum, snap.map.max))
}

pub(crate) fn record_backpressure_retry() {
    if !enabled() {
        return;
    }
    let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
    window.throttle_spins = window.throttle_spins.saturating_add(1);
}

pub(crate) fn maybe_emit() {
    if !enabled() {
        return;
    }

    let (line, snapshot_line) = {
        let mut window = window().lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let started_at = window.started_at.get_or_insert(now);
        let elapsed = now.duration_since(*started_at);
        if elapsed < Duration::from_secs(1) {
            return;
        }

        let elapsed_micros = duration_micros(elapsed).max(1);
        let presents = window.full_presents.saturating_add(window.partial_presents);
        // Frames per second scaled by 1,000 keeps the KVM gate integer-only
        // while retaining enough precision for the release criterion.
        let frame_hz_milli = presents
            .saturating_mul(1_000_000_000)
            .saturating_div(elapsed_micros);

        let line = format!(
            "uiserver profile: elapsed_ms={} frame_hz_milli={} loops={} input_events={} input_ms={} input_gap_ms={} input_last_age_ms={} input_drops={} input_slow={} input_errors={} cursor_mismatches={} cursor={},{} presented_cursor={},{} background_thread_demotions={} motion={} position={} other={} backlog={} cursor_moves={} wayland_calls={} wayland_ms={} runtime_calls={} runtime_ms={} con_calls={} con_chg={} con_ms={} full={} part={} rects={} full_ren_ms={} full_prs_ms={} part_ren_ms={} part_prs_ms={} mpix={} spins={} wl_turns={} wl_req={} wl_req_max_turn={} wl_slices={} wl_exh={} wl_empty={} wl_deferred_max={} wl_requeued_max={} wl_ready_max={} wl_ready_fail={} wl_turn_max_us={} its_n={} its_avg_us={} its_max_us={}",
            elapsed_micros / 1_000,
            frame_hz_milli,
            window.input_loops,
            window.input_events,
            window.input_loop_micros / 1000,
            window.input_gap_millis,
            window.input_last_age_millis,
            window.input_drops,
            window.input_slow,
            window.input_errors,
            window.cursor_mismatches,
            window.cursor_x,
            window.cursor_y,
            window.presented_cursor_x,
            window.presented_cursor_y,
            background_thread_demotion_count(),
            window.pointer_motion_events,
            window.pointer_position_events,
            window.other_events,
            window.backlog_loops,
            window.cursor_moves,
            window.wayland_motion_calls,
            window.wayland_motion_micros / 1000,
            window.runtime_refresh_calls,
            window.runtime_refresh_micros / 1000,
            window.console_refresh_calls,
            window.console_refresh_changed,
            window.console_refresh_micros / 1000,
            window.full_presents,
            window.partial_presents,
            window.present_rects,
            window.full_render_micros / 1000,
            window.full_present_micros / 1000,
            window.partial_render_micros / 1000,
            window.partial_present_micros / 1000,
            window.present_pixels / 1_000_000,
            window.throttle_spins,
            window.wl_turns,
            window.wl_requests,
            window.wl_requests_max_turn,
            window.wl_slices,
            window.wl_exhausted_slices,
            window.wl_empty_slices,
            window.wl_deferred_max,
            window.wl_requeued_max,
            window.wl_ready_max,
            window.wl_ready_poll_failures,
            window.wl_turn_micros_max,
            window.its_count,
            window.its_micros_sum.checked_div(window.its_count).unwrap_or(0),
            window.its_micros_max,
        );
        let snapshot_line = snapshot_line(&window.snap);
        let last_input_at = window.last_input_at;
        let input_counter_baseline_valid = window.input_counter_baseline_valid;
        let last_input_drops = window.last_input_drops;
        let last_input_slow = window.last_input_slow;
        let last_input_errors = window.last_input_errors;
        *window = ProfileWindow {
            started_at: Some(now),
            // Preserve the boundary timestamp so a stall spanning two
            // one-second samples cannot disappear from both windows.
            last_input_at,
            input_counter_baseline_valid,
            last_input_drops,
            last_input_slow,
            last_input_errors,
            ..ProfileWindow::default()
        };
        (line, snapshot_line)
    };
    // The nonblocking profile channel is deliberately used after releasing
    // the accounting lock: observability can never hold up render statistics
    // or a future profiling consumer.
    profile_line(&line);
    if let Some(snapshot_line) = snapshot_line {
        profile_line(&snapshot_line);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        accumulate_wayland_dispatch, record_input_arrival, record_input_counter_sample,
        snapshot_line, ProfileWindow, SnapshotWindow, WaylandDispatchSample,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn snapshot_stages_report_average_and_maximum_per_job() {
        assert!(snapshot_line(&SnapshotWindow::default()).is_none(), "no commits, no line");
        let mut snap = SnapshotWindow { jobs: 2, full_jobs: 1, bytes: 4096, reads: 3, ..SnapshotWindow::default() };
        snap.read.add(Duration::from_micros(100));
        snap.read.add(Duration::from_micros(300));
        let line = snapshot_line(&snap).expect("line");
        assert!(line.contains("jobs=2 full=1 kb=4 preads=3"), "{line}");
        assert!(line.contains("read=200/300"), "{line}");
        assert!(line.contains("wait=0/0"), "{line}");
    }

    #[test]
    fn input_gap_is_measured_at_queue_consumption() {
        let mut window = ProfileWindow::default();
        let start = Instant::now();

        record_input_arrival(&mut window, 1, start);
        record_input_arrival(&mut window, 3, start + Duration::from_millis(27));
        record_input_arrival(&mut window, 0, start + Duration::from_millis(200));

        assert_eq!(window.input_gap_millis, 27);
        assert_eq!(
            window.last_input_at,
            Some(start + Duration::from_millis(27))
        );
    }

    #[test]
    fn cumulative_input_health_is_reported_as_window_delta() {
        let mut window = ProfileWindow::default();
        record_input_counter_sample(&mut window, 2, 3, 4);
        assert_eq!(
            (window.input_drops, window.input_slow, window.input_errors),
            (0, 0, 0)
        );
        record_input_counter_sample(&mut window, 2, 4, 4);
        assert_eq!(
            (window.input_drops, window.input_slow, window.input_errors),
            (0, 1, 0)
        );
        record_input_counter_sample(&mut window, 3, 4, 6);
        assert_eq!(
            (window.input_drops, window.input_slow, window.input_errors),
            (1, 1, 2)
        );
    }

    #[test]
    fn wayland_dispatch_window_keeps_totals_and_per_turn_maxima() {
        let mut window = ProfileWindow::default();
        let sample = |requests, requeued, micros| WaylandDispatchSample {
            requests,
            slices: 4,
            exhausted_slices: 1,
            empty_slices: 0,
            deferred: 2,
            requeued,
            ready: 3,
            ready_poll_failed: false,
            elapsed: Duration::from_micros(micros),
        };
        accumulate_wayland_dispatch(&mut window, &sample(64, 1, 900));
        accumulate_wayland_dispatch(&mut window, &sample(10, 0, 300));
        assert_eq!(window.wl_turns, 2);
        assert_eq!(window.wl_requests, 74);
        assert_eq!(window.wl_requests_max_turn, 64);
        assert_eq!(window.wl_requeued_max, 1);
        assert_eq!(window.wl_turn_micros_max, 900);
        assert_eq!(window.wl_slices, 8);
    }
}
