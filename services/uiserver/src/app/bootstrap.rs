use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::mpsc::{self, Receiver};
use std::time::Instant;

use runtime_control::{
    DEFAULT_APPLICATIONS_DIR, EXTERNAL_APPS_DIR, StartupMode, load_desktop_program_entries,
    load_external_app_entries, merge_external_entries,
};

use super::{
    AppState, CursorMotion, DesktopSurfaceCache, LauncherProgram, MAX_DISPLAY_HEIGHT,
    MAX_DISPLAY_WIDTH, PAGE_SIZE, align_up, start_console_command_dispatcher,
};
use crate::clock::ClockReading;
use crate::gpu_runtime::GpuCompositorRuntime;
use crate::layout::home_clock;
use crate::sys::{
    DisplayInfo, DisplaySurfaceCreate, EAGAIN, ENODEV, ESTALE, PIXEL_FORMAT_BGRA8888,
    SurfaceMapping, UiThreadRole, boot_line, debug_line, diag_line, display_create_surface,
    display_get_info, display_present, display_present_rect, map_surface, open_console,
    open_display, open_input, spawn_ui_thread,
};
const SURFACE_CREATE_RETRIES: usize = 4;
// The wait for a primary display provider (for example the DVM display
// aperture) is owned by `crate::startup::Dependency::Display`: its budget and
// backoff live in one policy table instead of a private attempt counter. The
// earliest snapshot may still be the kernel firmware framebuffer, or GET_INFO
// may return EAGAIN/ENODEV before the provider is published; both are
// retryable inside that budget, anything else fails immediately with its errno.

/// Display validation outcome split between "wait and retry" failures (the
/// primary provider has not yet registered) and hard configuration errors
/// that should propagate to the runtime.
enum DisplayValidationError {
    NotPrimaryYet,
    Fatal(i32),
}

fn display_info_unavailable_is_retryable(errno: i32) -> bool {
    matches!(errno, EAGAIN | ENODEV)
}

fn validate_display_info_with_retry(
    display: &DisplayInfo,
) -> Result<usize, DisplayValidationError> {
    if !display.is_primary_provider() {
        // Don't log on every retry: that floods debugcon during the wait.
        return Err(DisplayValidationError::NotPrimaryYet);
    }
    validate_display_info(display).map_err(DisplayValidationError::Fatal)
}

struct DisplaySurfaceState {
    display: DisplayInfo,
    surface: DisplaySurfaceCreate,
    surface_fd: OwnedFd,
    frame: SurfaceMapping,
}

fn validate_display_info(display: &DisplayInfo) -> Result<usize, i32> {
    if display.width == 0
        || display.height == 0
        || display.width > MAX_DISPLAY_WIDTH
        || display.height > MAX_DISPLAY_HEIGHT
        || display.bytes_per_pixel != 4
        || display.pixel_format != PIXEL_FORMAT_BGRA8888
        || display.generation == 0
        || !display.is_primary_provider()
    {
        diag_line("uiserver: unsupported display format");
        return Err(14);
    }

    let display_stride_bytes = usize::try_from(display.stride_bytes).map_err(|_| {
        diag_line("uiserver: display stride overflow");
        16
    })?;
    if display_stride_bytes % 4 != 0 {
        diag_line("uiserver: display stride alignment invalid");
        return Err(16);
    }
    let required_display_stride = usize::try_from(display.width)
        .ok()
        .and_then(|width| width.checked_mul(4))
        .ok_or_else(|| {
            diag_line("uiserver: display stride requirement overflow");
            16
        })?;
    if display_stride_bytes < required_display_stride {
        diag_line("uiserver: display stride too small");
        return Err(16);
    }

    Ok(display_stride_bytes)
}

fn validate_surface_metadata(
    display: &DisplayInfo,
    surface: &DisplaySurfaceCreate,
    display_stride_bytes: usize,
) -> Result<usize, i32> {
    let surface_stride_bytes = usize::try_from(surface.stride_bytes).map_err(|_| {
        diag_line("uiserver: surface stride overflow");
        16
    })?;
    if surface.bytes_per_pixel != 4 || surface_stride_bytes % 4 != 0 {
        diag_line("uiserver: invalid surface pixel layout");
        return Err(16);
    }

    let required_stride_bytes = usize::try_from(surface.width)
        .ok()
        .and_then(|width| width.checked_mul(usize::try_from(surface.bytes_per_pixel).ok()?))
        .ok_or_else(|| {
            diag_line("uiserver: surface stride requirement overflow");
            16
        })?;
    let surface_mapping_len = usize::try_from(surface.mapping_len).map_err(|_| {
        diag_line("uiserver: surface mapping length overflow");
        16
    })?;
    if surface_mapping_len == 0 || surface_mapping_len % PAGE_SIZE != 0 {
        diag_line("uiserver: invalid surface mapping length");
        return Err(16);
    }
    let required_mapping_len = surface_stride_bytes
        .checked_mul(usize::try_from(surface.height).map_err(|_| {
            diag_line("uiserver: surface height overflow");
            16
        })?)
        .ok_or_else(|| {
            diag_line("uiserver: surface mapping requirement overflow");
            16
        })?;
    let expected_mapping_len = align_up(required_mapping_len, PAGE_SIZE).ok_or_else(|| {
        diag_line("uiserver: surface mapping alignment overflow");
        16
    })?;
    if surface.width != display.width
        || surface.height != display.height
        || surface.bytes_per_pixel != display.bytes_per_pixel
        || surface.pixel_format != display.pixel_format
        || surface_stride_bytes != display_stride_bytes
        || surface_stride_bytes < required_stride_bytes
        || surface_mapping_len != expected_mapping_len
        || surface.generation != display.generation
    {
        diag_line("uiserver: surface metadata mismatch");
        return Err(16);
    }

    Ok(surface_mapping_len)
}

/// Wait budget for re-acquiring the primary display after a stale surface. The
/// recovery runs inside the main-present phase, so it must stay under the 3 s
/// UI watchdog; a provider that is still gone after this fails the service
/// with its errno for the supervisor to restart.
const DISPLAY_RECOVERY_BUDGET: std::time::Duration = std::time::Duration::from_millis(2_000);
const DISPLAY_RECOVERY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(25);

/// Retry `operation` while it fails with a retryable errno, for at most
/// `budget`. The startup readiness machine cannot drive this: `Display` is
/// already terminal once the first surface was published, so
/// `StartupDriver::drive` refuses (ECANCELED) every later attempt.
fn retry_within_budget<T>(
    budget: std::time::Duration,
    backoff: std::time::Duration,
    retryable: impl Fn(i32) -> bool,
    mut operation: impl FnMut() -> Result<T, i32>,
) -> Result<T, i32> {
    let started = Instant::now();
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(errno) if retryable(errno) && started.elapsed() < budget => {
                // timing(backoff): display provider re-acquisition after a stale surface;
                // bounded by DISPLAY_RECOVERY_BUDGET (under the 3 s UI watchdog).
                std::thread::sleep(backoff);
            }
            Err(errno) => return Err(errno),
        }
    }
}

fn probe_primary_display(
    display_fd: i32,
    first_wait_logged: &mut bool,
) -> Result<(DisplayInfo, usize), i32> {
    let mut note = |detail: String| {
        if !std::mem::replace(first_wait_logged, true) {
            diag_line(
                format!("uiserver: waiting for primary display provider ({detail})").as_str(),
            );
        }
    };
    match display_get_info(display_fd) {
        Ok(display) => match validate_display_info_with_retry(&display) {
            Ok(stride) => Ok((display, stride)),
            Err(DisplayValidationError::Fatal(err)) => Err(err),
            Err(DisplayValidationError::NotPrimaryYet) => {
                note(format!(
                    "initial flags={:#x} gen={}",
                    display.flags, display.generation
                ));
                Err(EAGAIN)
            }
        },
        Err(errno) if display_info_unavailable_is_retryable(errno) => {
            note(format!("get-info errno={errno}"));
            Err(EAGAIN)
        }
        Err(errno) => {
            debug_line(&format!("uiserver: display_get_info failed errno={errno}"));
            diag_line("uiserver: display_get_info failed");
            Err(13)
        }
    }
}

fn wait_for_primary_display(display_fd: i32) -> Result<(DisplayInfo, usize), i32> {
    use crate::startup::{Dependency, global};
    let mut first_wait_logged = false;
    global().drive(
        Dependency::Display,
        |errno| errno == EAGAIN,
        || probe_primary_display(display_fd, &mut first_wait_logged),
    )
}

fn recover_primary_display(display_fd: i32) -> Result<(DisplayInfo, usize), i32> {
    let mut first_wait_logged = false;
    retry_within_budget(
        DISPLAY_RECOVERY_BUDGET,
        DISPLAY_RECOVERY_BACKOFF,
        |errno| errno == EAGAIN,
        || probe_primary_display(display_fd, &mut first_wait_logged),
    )
}

fn fetch_surface_state(display_fd: i32, recovering: bool) -> Result<DisplaySurfaceState, i32> {
    // Wait for the primary display provider to register before we attempt
    // surface creation. This guards against the boot-time race where
    // `runtimed` can spawn uiserver before the DVM/hardware display provider
    // is published, leaving only the firmware fallback for which surface
    // creation is unsupported.
    for attempt in 0..SURFACE_CREATE_RETRIES {
        // Re-fetch display info each surface attempt: after a generation
        // mismatch (or the primary-provider wait below) the geometry may have
        // changed and we need fresh dimensions for create_surface.
        let (display, display_stride_bytes) = if recovering {
            recover_primary_display(display_fd)?
        } else {
            wait_for_primary_display(display_fd)?
        };

        let display_contract = format!(
            "uiserver: display_get_info attempt={} width={} height={} stride={} bpp={} fmt={} flags={:#x} gen={}",
            attempt + 1,
            display.width,
            display.height,
            display.stride_bytes,
            display.bytes_per_pixel,
            display.pixel_format,
            display.flags,
            display.generation,
        );
        // Early fatal diagnostics cannot rely only on the asynchronous
        // observability queue: the process may exit before that worker drains.
        // This bounded contract snapshot is also the KVM acceptance evidence.
        debug_line(&display_contract);
        diag_line(display_contract);

        let surface =
            display_create_surface(display_fd, display.width, display.height).map_err(|errno| {
                debug_line(&format!(
                    "uiserver: display_create_surface failed errno={errno}"
                ));
                diag_line("uiserver: display_create_surface failed");
                15
            })?;
        let surface_contract = format!(
            "uiserver: display_create_surface attempt={} width={} height={} stride={} handle={} bpp={} fmt={} flags={:#x} slot={} map_len={} gen={}",
            attempt + 1,
            surface.width,
            surface.height,
            surface.stride_bytes,
            surface.handle,
            surface.bytes_per_pixel,
            surface.pixel_format,
            surface.flags,
            surface.reserved,
            surface.mapping_len,
            surface.generation,
        );
        debug_line(&surface_contract);
        diag_line(surface_contract);
        let surface_handle = i32::try_from(surface.handle).map_err(|_| {
            diag_line("uiserver: surface handle overflow");
            16
        })?;
        if surface_handle < 3 {
            diag_line("uiserver: invalid surface handle");
            return Err(16);
        }
        let surface_fd = unsafe { OwnedFd::from_raw_fd(surface_handle) };

        if surface.generation != display.generation {
            diag_line(
                format!(
                    "uiserver: surface generation mismatch attempt={} display_gen={} surface_gen={}",
                    attempt + 1,
                    display.generation,
                    surface.generation,
                )
                .as_str(),
            );
            continue;
        }

        let surface_mapping_len =
            validate_surface_metadata(&display, &surface, display_stride_bytes)?;
        let frame = map_surface(surface_fd.as_raw_fd(), surface_mapping_len).map_err(|errno| {
            debug_line(&format!("uiserver: map_surface failed errno={errno}"));
            diag_line("uiserver: map_surface failed");
            17
        })?;
        return Ok(DisplaySurfaceState {
            display,
            surface,
            surface_fd,
            frame,
        });
    }

    diag_line("uiserver: display surface generation kept changing");
    Err(16)
}

impl AppState {
    pub(crate) fn initialize() -> Result<Self, i32> {
        diag_line("uiserver: init open_display begin");
        boot_line("uiserver: init open_display begin");
        let display_fd = open_display().map_err(|errno| {
            debug_line(&format!("uiserver: open_display failed errno={errno}"));
            diag_line("uiserver: open_display failed");
            boot_line("uiserver: open_display failed");
            10
        })?;
        diag_line("uiserver: init open_display done");
        boot_line("uiserver: init open_display done");
        // GPU admission depends only on the stable display contract, not on
        // input, console, or the CPU scanout surface. Start its one-shot
        // worker now so atlas creation and DVM priming overlap those serial
        // device opens. The worker result is still revalidated against the
        // final surface generation before it becomes active authority.
        let (gpu_display, _) = wait_for_primary_display(display_fd.as_raw_fd())?;
        boot_line("uiserver: gpu compositor init begin");
        // The GPU compositor owns its internal deadlines (`GPU_READY_TIMEOUT`,
        // `GPU_FIRST_FRAME_TIMEOUT`); the readiness machine only observes it,
        // and its own budget guards a worker that never reports.
        let startup = crate::startup::global();
        startup.begin(crate::startup::Dependency::Gpu);
        let gpu_compositor = Some(GpuCompositorRuntime::new(
            display_fd.as_raw_fd(),
            gpu_display,
        ).inspect_err(|errno| {
            startup.fail(crate::startup::Dependency::Gpu, *errno, false);
        })?);
        boot_line("uiserver: gpu compositor init done");
        diag_line("uiserver: init open_input begin");
        boot_line("uiserver: init open_input begin");
        let input_fds = open_input().map_err(|errno| {
            debug_line(&format!("uiserver: open_input failed errno={errno}"));
            diag_line("uiserver: open_input failed");
            boot_line("uiserver: open_input failed");
            11
        })?;
        diag_line("uiserver: init open_input done");
        boot_line("uiserver: init open_input done");
        diag_line("uiserver: init open_console begin");
        boot_line("uiserver: init open_console begin");
        let console_fd = open_console().map_err(|errno| {
            debug_line(&format!("uiserver: open_console failed errno={errno}"));
            diag_line("uiserver: open_console failed");
            boot_line("uiserver: open_console failed");
            12
        })?;
        diag_line("uiserver: init open_console done");
        boot_line("uiserver: init open_console done");

        diag_line("uiserver: init fetch_surface begin");
        boot_line("uiserver: init fetch_surface begin");
        let surface_state = fetch_surface_state(display_fd.as_raw_fd(), false)?;
        diag_line("uiserver: init fetch_surface done");
        boot_line("uiserver: init fetch_surface done");
        crate::startup::global().succeed(crate::startup::Dependency::Display);
        diag_line(
            format!(
                "uiserver: init surface meta display={}x{} stride={} gen={} surface={}x{} stride={} handle={} map_len={} gen={}",
                surface_state.display.width,
                surface_state.display.height,
                surface_state.display.stride_bytes,
                surface_state.display.generation,
                surface_state.surface.width,
                surface_state.surface.height,
                surface_state.surface.stride_bytes,
                surface_state.surface.handle,
                surface_state.surface.mapping_len,
                surface_state.surface.generation,
            )
            .as_str(),
        );
        boot_line("uiserver: console command dispatcher spawn begin");
        let console_commands = start_console_command_dispatcher(console_fd);
        boot_line("uiserver: console command dispatcher spawn done");
        Ok(Self {
            display: surface_state.display,
            surface: surface_state.surface,
            display_fd: display_fd.into(),
            gpu_compositor,
            display_presented_once: false,
            input_fds,
            console_commands,
            surface_fd: surface_state.surface_fd.into(),
            frame: surface_state.frame,
            cursor_x: surface_state.display.width / 2,
            cursor_y: surface_state.display.height / 2,
            cursor_motion: CursorMotion::stationary(),
            cursor_motion_hold_ticks: 0,
            left_button_down: false,
            focused_session_handle: 0,
            focused_wayland_surface_id: None,
            pending_console_focus: None,
            desktop_cache: DesktopSurfaceCache::default(),
            launcher_programs: Vec::new(),
            console_windows: Vec::new(),
            window_stack: super::WindowStack::default(),
            pending_wayland_placements: Vec::new(),
            closing_console_sessions: Vec::new(),
            next_console_snapshot_index: 0,
            wayland_windows: Vec::new(),
            wayland_opaque_cache: Vec::new(),
            wayland_pending_damage: Vec::new(),
            dragging_window: None,
            drag_offset_x: 0,
            drag_offset_y: 0,
        })
    }

    pub(crate) fn refresh_display_surface(&mut self) -> Result<(), i32> {
        self.gpu_compositor = None;
        let surface_state = fetch_surface_state(self.display_fd.as_raw_fd(), true)?;
        self.display = surface_state.display;
        self.surface = surface_state.surface;
        self.surface_fd = surface_state.surface_fd.into();
        self.frame = surface_state.frame;
        self.gpu_compositor = Some(GpuCompositorRuntime::new(
            self.display_fd.as_raw_fd(),
            self.display,
        )?);
        self.cursor_x = self.cursor_x.min(self.display.width.saturating_sub(1));
        self.cursor_y = self.cursor_y.min(self.display.height.saturating_sub(1));
        self.dragging_window = None;
        self.desktop_cache.invalidate_all();
        for window in &mut self.console_windows {
            window.invalidate_surface();
        }
        Ok(())
    }

    pub(crate) fn present_gpu_update(
        &mut self,
        scene_dirty: bool,
        interactive: bool,
    ) -> Result<Option<crate::gpu_runtime::GpuPresentStats>, i32> {
        let mut runtime = self.gpu_compositor.take().ok_or(22)?;
        let result = runtime.present(self, scene_dirty, interactive);
        self.gpu_compositor = Some(runtime);
        result
    }

    /// Latches once the display provider has presented a frame. The latch is
    /// never cleared: after the first presentation, protocol progress must not
    /// depend on a later provider recovery (see the frame-permit arms in main).
    pub(crate) fn display_has_presented(&mut self) -> bool {
        if !self.display_presented_once {
            self.display_presented_once = self
                .gpu_compositor
                .as_ref()
                .is_some_and(GpuCompositorRuntime::has_presented);
        }
        self.display_presented_once
    }

    /// True once a frame has been presented or submitted (including the first
    /// GPU frame while it is in flight awaiting DVM completion).
    pub(crate) fn display_has_submitted(&self) -> bool {
        self.display_presented_once
            || self
                .gpu_compositor
                .as_ref()
                .is_some_and(GpuCompositorRuntime::has_submitted_frame)
    }

    pub(crate) fn has_pending_desktop_patch_ready(&self) -> bool {
        self.gpu_compositor
            .as_ref()
            .is_some_and(GpuCompositorRuntime::has_pending_desktop_patch_ready)
    }

    pub(crate) fn advance_pending_desktop_patch(&mut self) -> Result<bool, i32> {
        let Some(mut runtime) = self.gpu_compositor.take() else {
            return Ok(false);
        };
        let result = runtime.advance_pending_desktop_patch(self);
        self.gpu_compositor = Some(runtime);
        result
    }

    pub(crate) fn gpu_admits_cpu_present(&self) -> bool {
        self.gpu_compositor
            .as_ref()
            .is_some_and(GpuCompositorRuntime::admits_cpu_present)
    }

    pub(crate) fn gpu_retry_deadline(&self, now: Instant, interactive: bool) -> Option<Instant> {
        self.gpu_compositor
            .as_ref()
            .and_then(|runtime| runtime.next_retry_deadline(now, interactive))
    }

    /// When the home clock must next be checked for a new minute.
    pub(crate) fn clock_deadline(&self) -> Option<Instant> {
        self.desktop_cache
            .clock_checked
            .map(|checked| checked + super::CLOCK_POLL_INTERVAL)
    }

    pub(crate) fn gpu_poll_deadline(&self, now: Instant) -> Option<Instant> {
        self.gpu_compositor
            .as_ref()
            .and_then(|runtime| runtime.next_poll_deadline(now))
    }

    pub(crate) fn poll_gpu_completions(&mut self) -> Result<bool, i32> {
        let mut runtime = self.gpu_compositor.take().ok_or(22)?;
        let result = runtime.poll(self.display_fd.as_raw_fd(), &mut self.display);
        self.gpu_compositor = Some(runtime);
        result
    }

    /// Publish the immutable invitation snapshot without blocking input on
    /// the first cold 20 MiB copy. Both handles remain owned through ioctl,
    /// including on early UI teardown. No GPU submission or surface mutation
    /// may overtake the result; the normal startup deadline still applies.
    pub(crate) fn start_boot_present(&self) -> Result<Receiver<Result<(), i32>>, i32> {
        let display = self.display_fd.clone();
        let surface = self.surface_fd.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        spawn_ui_thread(UiThreadRole::BootstrapGpu, "uiserver-boot-present", move || {
            let result = display_present(display.as_raw_fd(), surface.as_raw_fd() as u32);
            let _ = tx.send(result);
            crate::ui_wait::wake_main_loop();
        }).map_err(|err| err.raw_os_error().unwrap_or(EAGAIN))?;
        Ok(rx)
    }

    pub(crate) fn present(&self) -> Result<(), i32> {
        let _keep_surface_alive = self.surface_fd.as_raw_fd();
        display_present(self.display_fd.as_raw_fd(), self.surface.handle)
    }

    pub(crate) fn present_rect(&self, rect: crate::canvas::Rect) -> Result<(), i32> {
        if self.surface.width == 0 || self.surface.height == 0 {
            return Ok(());
        }
        let screen_rect = rect.intersect(crate::canvas::Rect {
            x: 0,
            y: 0,
            width: self.surface.width as usize,
            height: self.surface.height as usize,
        });
        if screen_rect.is_empty() {
            return Ok(());
        }

        display_present_rect(
            self.display_fd.as_raw_fd(),
            self.surface.handle,
            u32::try_from(screen_rect.x).map_err(|_| 22)?,
            u32::try_from(screen_rect.y).map_err(|_| 22)?,
            u32::try_from(screen_rect.width).map_err(|_| 22)?,
            u32::try_from(screen_rect.height).map_err(|_| 22)?,
        )
    }

    pub(crate) fn recover_if_stale_surface_error(&mut self, err: i32) -> Result<bool, i32> {
        if err != ESTALE {
            return Ok(false);
        }
        diag_line("uiserver: stale display surface detected, rebuilding");
        self.refresh_display_surface()?;
        Ok(true)
    }

    pub(crate) fn apply_launcher_programs(
        &mut self,
        launcher_programs: Vec<LauncherProgram>,
    ) -> bool {
        if launcher_programs == self.launcher_programs {
            return false;
        }
        self.launcher_programs = launcher_programs;
        // Background bands are unaffected by launcher changes — only the
        // chrome layer holds launcher tiles. Once live, stage the repaint so
        // the UI loop never blocks input dequeue behind a full icon pass.
        if (self.display_presented_once || self.display_has_submitted()) && self.desktop_cache.fully_valid() {
            self.desktop_cache.queue_chrome_rebuild();
        } else {
            self.desktop_cache.invalidate_chrome();
        }
        true
    }
}

impl AppState {
    /// Whether the home screen clock shows a stale minute, in which case the
    /// chrome is invalidated so the next frame repaints it. `reading` supplies
    /// the current time and is only called when the poll interval has elapsed.
    pub(crate) fn refresh_clock(
        &mut self,
        now: Instant,
        reading: impl FnOnce() -> Option<ClockReading>,
    ) -> bool {
        let clock_shown = home_clock(self.surface.width, self.surface.height).is_some();
        self.desktop_cache.refresh_clock(now, clock_shown, reading)
    }
}

pub(crate) fn start_launcher_program_loader() -> Receiver<Vec<LauncherProgram>> {
    let (sender, receiver) = mpsc::channel();
    spawn_ui_thread(
        UiThreadRole::Background,
        "uiserver-launcher-loader",
        move || {
            let mut shown = load_launcher_programs();
            let _ = sender.send(shown.clone());
            crate::ui_wait::wake_main_loop();
            // timing(backoff): initial external-app rescan delay while waiting for C: mount.
            let mut delay = std::time::Duration::from_secs(1);
            loop {
                // timing(backoff): slow-poll for late C: volume mount without blocking UI loop.
                std::thread::sleep(delay);
                // timing(backoff): cap external-app rescan interval at 30s once mounted or absent.
                delay = (delay * 2).min(std::time::Duration::from_secs(30));
                let next = load_launcher_programs();
                if next == shown {
                    continue;
                }
                if sender.send(next.clone()).is_err() {
                    return;
                }
                shown = next;
                crate::ui_wait::wake_main_loop();
            }
        },
    )
    .unwrap_or_else(|_| std::process::exit(134));
    receiver
}

fn load_launcher_programs() -> Vec<LauncherProgram> {
    let Ok(mut entries) = load_desktop_program_entries(DEFAULT_APPLICATIONS_DIR) else {
        return Vec::new();
    };
    // Unsigned applications installed by hand on `C:`; a missing volume only
    // means there are none to show yet. Log rejections/unexpected errors once.
    match load_external_app_entries(EXTERNAL_APPS_DIR) {
        Ok(scan) => {
            for (folder, reason) in &scan.rejected {
                static LOGGED_REJECTED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !LOGGED_REJECTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    diag_line(format!("uiserver: external app {folder} refused: {reason}"));
                }
                break;
            }
            let external = merge_external_entries(&entries, scan.entries);
            entries.extend(external);
        }
        Err(error) => {
            static LOGGED_ERR: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !LOGGED_ERR.swap(true, std::sync::atomic::Ordering::Relaxed) {
                diag_line(format!("uiserver: external apps scan failed: {error}"));
            }
        }
    }

    let mut programs = Vec::new();
    for entry in entries {
        if entry.hidden || entry.no_display || entry.startup != StartupMode::None {
            continue;
        }
        if programs
            .iter()
            .any(|existing: &LauncherProgram| existing.desktop_file_id == entry.desktop_file_id)
        {
            continue;
        }
        programs.push(LauncherProgram {
            desktop_file_id: entry.desktop_file_id,
            title: entry.display_name,
        });
    }

    programs
}

#[cfg(test)]
mod tests {
    use super::{display_info_unavailable_is_retryable, validate_surface_metadata};
    use crate::sys::{
        DisplayInfo, DisplaySurfaceCreate, EAGAIN, EINVAL, ENODEV, PIXEL_FORMAT_BGRA8888,
    };

    fn padded_display() -> DisplayInfo {
        DisplayInfo {
            width: 1600,
            height: 900,
            stride_bytes: 7168,
            bytes_per_pixel: 4,
            pixel_format: PIXEL_FORMAT_BGRA8888,
            flags: rustos_user_abi::device::DISPLAY_INFO_FLAG_PRIMARY_PROVIDER,
            generation: 1,
        }
    }

    fn padded_surface() -> DisplaySurfaceCreate {
        DisplaySurfaceCreate {
            width: 1600,
            height: 900,
            pixel_format: PIXEL_FORMAT_BGRA8888,
            flags: 0,
            handle: 6,
            bytes_per_pixel: 4,
            stride_bytes: 7168,
            reserved: 0,
            mapping_len: 6_451_200,
            generation: 1,
        }
    }

    #[test]
    fn surface_metadata_accepts_provider_padding() {
        assert_eq!(
            validate_surface_metadata(&padded_display(), &padded_surface(), 7168),
            Ok(6_451_200)
        );
    }

    #[test]
    fn display_provider_wait_retries_only_transient_absence() {
        assert!(display_info_unavailable_is_retryable(ENODEV));
        assert!(display_info_unavailable_is_retryable(EAGAIN));
        assert!(!display_info_unavailable_is_retryable(EINVAL));
        // The wait is bounded, and by a budget that survives a loaded boot: a
        // 1 s private counter used to turn a slow provider into a dead service.
        let policy = crate::startup::Dependency::Display.policy();
        assert!(policy.total_budget >= std::time::Duration::from_secs(10));
        assert!(policy.total_budget <= std::time::Duration::from_secs(60));
    }

    #[test]
    fn recovery_retry_is_bounded_and_ignores_the_terminal_startup_state() {
        use std::time::Duration;
        // Display is already Ready after the first surface; recovery must not
        // route through the startup driver (which would answer ECANCELED).
        let mut calls = 0;
        let ok = super::retry_within_budget(
            Duration::from_secs(5),
            Duration::ZERO,
            |errno| errno == EAGAIN,
            || {
                calls += 1;
                if calls < 3 { Err(EAGAIN) } else { Ok(calls) }
            },
        );
        assert_eq!(ok, Ok(3));
        let fatal: Result<(), i32> = super::retry_within_budget(
            Duration::from_secs(5),
            Duration::ZERO,
            |errno| errno == EAGAIN,
            || Err(EINVAL),
        );
        assert_eq!(fatal, Err(EINVAL));
        let exhausted: Result<(), i32> = super::retry_within_budget(
            Duration::ZERO,
            Duration::ZERO,
            |errno| errno == EAGAIN,
            || Err(EAGAIN),
        );
        assert_eq!(exhausted, Err(EAGAIN));
    }

    #[test]
    fn surface_metadata_rejects_pitch_drift() {
        let mut surface = padded_surface();
        surface.stride_bytes = 6400;
        surface.mapping_len = 5_763_072;
        assert_eq!(
            validate_surface_metadata(&padded_display(), &surface, 7168),
            Err(16)
        );
    }
}
