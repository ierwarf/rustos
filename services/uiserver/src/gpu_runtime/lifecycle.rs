//! GPU compositor runtime state machine, provider initialization, and cold desktop staging.
//!
//! - **Owner:** `uiserver::gpu_runtime` owns the bounded provider admission
//!   state machine, surface creation, and progressive cold-desktop patching.
//! - **Boundary:** Provider display info, surface fds, and init worker results
//!   are untrusted until checked against the expected display contract.
//! - **Lifecycle:** Start bounded boot-class init worker, validate exact display
//!   contract, map atlas slots, stage cold desktop progressively, and revoke or
//!   drop cleanly on provider loss.
//! - **Concurrency:** Init worker communicates only through an `mpsc` channel;
//!   the UI thread never blocks on allocation or slow provider replies.
//! - **Failure:** Init timeout, contract mismatch, or device loss retains the
//!   last valid state or transitions to explicit retry/offline revocation.
//! - **Forbidden:** No CPU-render success fallback and no reuse of slots from a
//!   withdrawn provider epoch.
//! - **Evidence:** `dvm-display-ingress`, `gpu-frame-lifecycle`, and `commercial-product-boot`.

use super::*;

pub(crate) enum GpuCompositorRuntime {
    SoftwareFallback,
    Waiting {
        deadline: Instant,
        next_probe: Instant,
        initialization: Option<Receiver<GpuInitializationResult>>,
    },
    Active(Box<GpuCompositor>),
}

impl GpuCompositorRuntime {
    /// CPU presentation is a provider, not a retry path. Once the display
    /// contract requires the DVM compositor, Waiting and paced Active turns
    /// must retain the last valid front buffer instead of silently performing
    /// the same full scene on the UI thread.
    pub(crate) fn admits_cpu_present(&self) -> bool {
        matches!(self, Self::SoftwareFallback)
    }

    /// Whether a frame has reached the display through this provider. A
    /// client's first frame callback is withheld until then: it is the
    /// product's first-frame evidence, and a callback sent while the DVM
    /// compositor is still priming or recovering would claim a frame that
    /// nothing has presented.
    pub(crate) fn has_presented(&self) -> bool {
        match self {
            Self::SoftwareFallback => true,
            Self::Waiting { .. } => false,
            Self::Active(compositor) => compositor.active,
        }
    }

    /// Whether at least one frame has been submitted through this provider,
    /// including a first frame that is still in flight awaiting completion.
    /// Background upgrades arriving in that window must stage through
    /// `DesktopChromeBuild` rather than invalidating the live chrome cache.
    pub(crate) fn has_submitted_frame(&self) -> bool {
        match self {
            Self::SoftwareFallback => true,
            Self::Waiting { .. } => false,
            Self::Active(compositor) => compositor.active || !compositor.pending.is_empty(),
        }
    }

    /// Next pacing deadline when an active GPU compositor deferred submission
    /// solely for its frame interval. Returning `Some(deadline)` lets the UI
    /// loop park cleanly until either that deadline or an input/Wayland wake
    /// instead of spin-sleeping on a 1 ms timer.
    pub(crate) fn next_retry_deadline(&self, now: Instant, interactive: bool) -> Option<Instant> {
        let Self::Active(compositor) = self else { return None };
        // A private row slice made progress: return through input dispatch
        // without a timer delay. No DVM lease is outstanding at this point.
        if !compositor.active && compositor.slots.iter().any(|slot| slot.cold_desktop.is_some()) {
            return Some(now);
        }
        let deadline = compositor.pacing.deadline(interactive, compositor.pending.is_empty());
        (compositor.active && deadline > now).then_some(deadline)
    }

    /// Earliest instant at which `poll` has work that no event announces: the
    /// provider health probe, the retirement of an outstanding frame, the first
    /// frame's readiness deadline and, while recovering, the next probe. The
    /// initialization worker wakes the loop itself, so a pending initialization
    /// only needs its overall deadline.
    pub(crate) fn next_poll_deadline(&self, _now: Instant) -> Option<Instant> {
        match self {
            Self::SoftwareFallback => None,
            Self::Waiting {
                deadline,
                next_probe,
                initialization,
            } => Some(if initialization.is_some() {
                *deadline
            } else {
                (*next_probe).min(*deadline)
            }),
            Self::Active(compositor) => {
                let mut next = compositor.next_health_probe;
                if compositor.active {
                    if let Some(frame) = compositor.pending.first() {
                        next = next.min(completion_query_deadline(
                            completion_wait_origin(frame.submitted_at, compositor.last_completion_at),
                            compositor.stall_requery_at,
                        ));
                    }
                }
                if !compositor.active {
                    next = next.min(compositor.activation_deadline);
                }
                Some(next)
            }
        }
    }

    pub(crate) fn new(display_fd: RawFd, display: DisplayInfo) -> Result<Self, i32> {
        let now = Instant::now();
        match gpu_provider_admission(display) {
            GpuProviderAdmission::SoftwareFallback => Ok(Self::SoftwareFallback),
            GpuProviderAdmission::WaitForDvmGpu | GpuProviderAdmission::Ready => {
                debug_line("uiserver: waiting for mandatory DVM GPU compositor");
                debug_line("uiserver: GPU atlas initialization dispatched during boot");
                Ok(Self::Waiting {
                    deadline: now + GPU_READY_TIMEOUT,
                    next_probe: now + GPU_READY_RETRY,
                    initialization: Some(start_gpu_initialization(display_fd, display)?),
                })
            }
            GpuProviderAdmission::Invalid => Err(EINVAL),
        }
    }

    pub(crate) fn poll(
        &mut self,
        display_fd: RawFd,
        display: &mut DisplayInfo,
    ) -> Result<bool, i32> {
        match self {
            Self::SoftwareFallback => Ok(false),
            Self::Active(compositor) => {
                let now = Instant::now();
                if now >= compositor.next_health_probe {
                    compositor.next_health_probe = now + GPU_PROVIDER_HEALTH_INTERVAL;
                    let current_display = display_get_info(display_fd)?;
                    if !same_display_contract(*display, current_display) {
                        return Err(ESTALE);
                    }
                    if gpu_provider_admission(current_display) != GpuProviderAdmission::Ready {
                        debug_line(
                            "uiserver: DVM GPU provider lease withdrawn; bounded recovery started",
                        );
                        *self = Self::waiting(now);
                        return Ok(false);
                    }
                }
                match compositor.poll_completions() {
                    Ok(()) => Ok(false),
                    Err(ENODEV) => {
                        debug_line(
                            "uiserver: DVM GPU compositor offline; bounded recovery started",
                        );
                        *self = Self::waiting(Instant::now());
                        Ok(false)
                    }
                    Err(err) => Err(err),
                }
            }
            Self::Waiting {
                deadline,
                next_probe,
                initialization,
            } => {
                let now = Instant::now();
                if now >= *deadline {
                    debug_line("uiserver: mandatory DVM GPU compositor readiness timed out");
                    return Err(ETIMEDOUT);
                }
                if let Some(receiver) = initialization.as_ref() {
                    match receiver.try_recv() {
                        Ok(Ok(Some(initialized))) => {
                            if !same_display_contract(*display, initialized.display) {
                                return Err(ESTALE);
                            }
                            *display = initialized.display;
                            *self = Self::Active(Box::new(initialized.compositor));
                            debug_line(
                                "uiserver: GPU atlas initialization completed off UI thread",
                            );
                            return Ok(true);
                        }
                        Ok(Ok(None)) => {
                            *initialization = None;
                            *next_probe = now + GPU_READY_RETRY;
                            return Ok(false);
                        }
                        Ok(Err(err)) => return Err(err),
                        Err(TryRecvError::Empty) => return Ok(false),
                        Err(TryRecvError::Disconnected) => return Err(EIO),
                    }
                }
                if now < *next_probe {
                    return Ok(false);
                }
                *next_probe = now + GPU_READY_RETRY;
                let Some(current_display) = provider_snapshot(display_get_info(display_fd))? else {
                    return Ok(false);
                };
                if !same_display_contract(*display, current_display) {
                    return Err(ESTALE);
                }
                match gpu_provider_admission(current_display) {
                    GpuProviderAdmission::Ready => {
                        debug_line("uiserver: GPU atlas initialization dispatched off UI thread");
                        *initialization =
                            Some(start_gpu_initialization(display_fd, current_display)?);
                    }
                    GpuProviderAdmission::WaitForDvmGpu => {}
                    GpuProviderAdmission::SoftwareFallback | GpuProviderAdmission::Invalid => {
                        return Err(ESTALE);
                    }
                }
                Ok(false)
            }
        }
    }

    pub(crate) fn present(
        &mut self,
        state: &mut AppState,
        scene_dirty: bool,
        interactive: bool,
    ) -> Result<Option<GpuPresentStats>, i32> {
        match self {
            Self::Active(compositor) => match compositor.present(state, scene_dirty, interactive) {
                Ok(presented) => Ok(presented),
                Err(ENODEV) => {
                    debug_line("uiserver: DVM GPU compositor lost during submit; recovering");
                    *self = Self::waiting(Instant::now());
                    Ok(None)
                }
                Err(err) => Err(err),
            },
            Self::SoftwareFallback | Self::Waiting { .. } => Ok(None),
        }
    }

    pub(crate) fn has_pending_desktop_patch_ready(&self) -> bool {
        match self {
            Self::Active(compositor) => compositor.has_pending_desktop_patch_ready(),
            Self::SoftwareFallback | Self::Waiting { .. } => false,
        }
    }

    pub(crate) fn advance_pending_desktop_patch(
        &mut self,
        state: &mut AppState,
    ) -> Result<bool, i32> {
        match self {
            Self::Active(compositor) => compositor.advance_pending_desktop_patch(state),
            Self::SoftwareFallback | Self::Waiting { .. } => Ok(false),
        }
    }

    pub(super) fn waiting(now: Instant) -> Self {
        Self::Waiting {
            deadline: now + GPU_READY_TIMEOUT,
            next_probe: now,
            initialization: None,
        }
    }
}

pub(super) fn start_gpu_initialization(
    display_fd: RawFd,
    expected_display: DisplayInfo,
) -> Result<Receiver<GpuInitializationResult>, i32> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let role = if GPU_INITIALIZATION_RETAINS_BOOT_CLASS {
        UiThreadRole::BootstrapGpu
    } else {
        UiThreadRole::Background
    };
    spawn_ui_thread(role, "uiserver-gpu-init", move || {
        debug_line("uiserver: GPU initialization worker started");
        let deadline = Instant::now() + GPU_READY_TIMEOUT;
        let mut attempts = 0_u32;
        let result = loop {
            match GpuCompositor::try_initialize(display_fd, expected_display) {
                Ok(None) if Instant::now() < deadline => {
                    attempts = attempts.saturating_add(1);
                    if attempts == 1 || attempts.is_power_of_two() {
                        debug_line(&format!(
                            "uiserver: GPU provider pending attempt={attempts}"
                        ));
                    }
                    // timing(backoff): the DVM GPU provider publishes no availability edge
                    // to uiserver; exponential (gpu_ready_retry_backoff, capped) and bounded
                    // by GPU_READY_TIMEOUT, on a worker that never blocks the UI loop.
                    thread::sleep(gpu_ready_retry_backoff(attempts));
                }
                Ok(None) => break Err(ETIMEDOUT),
                terminal => break terminal,
            }
        };
        let _ = sender.send(result);
        crate::ui_wait::wake_main_loop();
    })
    .map_err(|_| EAGAIN)?;
    Ok(receiver)
}

// Boot PRESENT serializes provider replacement while copying the invitation.
// The kernel's nonblocking snapshot can therefore be unavailable even after
// GPU_GET_INFO succeeded. Retry only admission ioctls, within the original
// readiness budget. Dropping a partial attempt releases all slots and the
// next attempt starts with a fresh generation check, never with slot N.
pub(super) fn provider_snapshot<T>(result: Result<T, i32>) -> Result<Option<T>, i32> {
    match result {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(EAGAIN | ENODEV) => Ok(None),
        Err(errno) => Err(errno),
    }
}

impl GpuCompositor {
    pub(super) fn try_initialize(display_fd: RawFd, expected_display: DisplayInfo) -> GpuInitializationResult {
        let Some(current_display) = provider_snapshot(display_get_info(display_fd))? else {
            return Ok(None);
        };
        if !same_display_contract(expected_display, current_display) {
            return Err(ESTALE);
        }
        let info = match gpu_provider_admission(current_display) {
            GpuProviderAdmission::Ready => match provider_snapshot(display_gpu_get_info(display_fd))? {
                Some(info) => info,
                None => return Ok(None),
            },
            GpuProviderAdmission::WaitForDvmGpu => return Ok(None),
            GpuProviderAdmission::SoftwareFallback | GpuProviderAdmission::Invalid => {
                return Err(ESTALE);
            }
        };
        debug_line(&format!(
            "uiserver: GPU initialization stage=gpu-info done slots={} atlas={}x{} stride={}",
            info.slot_count, info.atlas_width, info.atlas_height, info.atlas_stride_bytes,
        ));
        if info.generation != current_display.generation {
            return Err(ESTALE);
        }
        debug_line(&format!(
            "uiserver: display_get_info gpu-ready width={} height={} stride={} bpp={} fmt={} flags={:#x} gen={}",
            current_display.width,
            current_display.height,
            current_display.stride_bytes,
            current_display.bytes_per_pixel,
            current_display.pixel_format,
            current_display.flags,
            current_display.generation,
        ));
        // The provider descriptor is untrusted: a zero slot count would make
        // every later `% slots.len()` divide by zero, and an unbounded atlas
        // would turn one descriptor into an arbitrary-size allocation.
        let row_bytes = (info.atlas_width as usize).checked_mul(size_of::<u32>());
        if info.slot_count == 0
            || info.slot_count > DVM_GPU_RENDER_MAX_IN_FLIGHT
            || info.atlas_width == 0
            || info.atlas_height == 0
            || info.atlas_stride_bytes as usize % size_of::<u32>() != 0
            || row_bytes.is_none_or(|row| (info.atlas_stride_bytes as usize) < row)
        {
            debug_line("uiserver: GPU initialization rejected stage=atlas-geometry");
            return Err(EINVAL);
        }
        let logical_bytes = usize::try_from(info.atlas_stride_bytes)
            .ok()
            .and_then(|stride| stride.checked_mul(info.atlas_height as usize))
            .filter(|bytes| *bytes <= MAX_GPU_ATLAS_BYTES)
            .ok_or_else(|| {
                debug_line("uiserver: GPU initialization rejected stage=atlas-size-overflow");
                EINVAL
            })?;
        if logical_bytes == 0 || !logical_bytes.is_multiple_of(size_of::<u32>()) {
            debug_line(&format!(
                "uiserver: GPU initialization rejected stage=atlas-size bytes={logical_bytes}"
            ));
            return Err(EINVAL);
        }
        let mut slots = Vec::with_capacity(info.slot_count as usize);
        for slot_index in 0..info.slot_count {
            debug_line(&format!(
                "uiserver: GPU initialization stage=atlas-create begin slot={slot_index}"
            ));
            let Some(surface) = provider_snapshot(display_create_gpu_atlas_surface(display_fd, info))
                .map_err(|errno| {
                    debug_line(&format!(
                        "uiserver: GPU initialization rejected stage=create-atlas slot={slot_index} errno={errno}"
                    ));
                    errno
                })?
            else {
                return Ok(None);
            };
            debug_line(&format!(
                "uiserver: GPU initialization stage=atlas-create done slot={slot_index} bytes={}",
                surface.mapping_len,
            ));
            let raw_fd = i32::try_from(surface.handle).map_err(|_| {
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=atlas-fd slot={slot_index} handle={}",
                    surface.handle
                ));
                EINVAL
            })?;
            // SAFETY: `surface.handle` is the descriptor DISPLAY_IOCTL_CREATE_SURFACE just
            // created for this process; it was validated non-zero and fits i32, and nothing
            // else closes it, so `OwnedFd` takes unique ownership (closed on any later
            // error return or when the slot drops).
            let surface_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let mapping_len = usize::try_from(surface.mapping_len)
                .ok()
                .filter(|len| *len >= logical_bytes)
                .ok_or_else(|| {
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=atlas-map-size slot={slot_index} bytes={}",
                    surface.mapping_len
                ));
                EINVAL
            })?;
            debug_line(&format!(
                "uiserver: GPU initialization stage=atlas-map begin slot={slot_index} bytes={mapping_len}"
            ));
            let mapping = map_surface(surface_fd.as_raw_fd(), mapping_len).map_err(|errno| {
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=atlas-map slot={slot_index} errno={errno}"
                ));
                errno
            })?;
            debug_line(&format!(
                "uiserver: GPU initialization stage=atlas-map done slot={slot_index}"
            ));
            slots.push(GpuAtlasSlot {
                surface,
                _surface_fd: surface_fd,
                mapping,
                content_epoch: 0,
                cold_clear_credit: false,
                cold_desktop: None,
                external_holds: Vec::new(),
            });
        }
        slots.sort_by_key(|slot| slot.surface.reserved);
        if slots.len() != info.slot_count as usize
            || slots
                .iter()
                .enumerate()
                .any(|(index, slot)| slot.surface.reserved as usize != index)
        {
            debug_line("uiserver: GPU initialization rejected stage=atlas-slot-identity");
            return Err(EINVAL);
        }
        let mut compiler =
            GpuSceneCompiler::new(info.context_id, info.context_epoch).map_err(|error| {
                let errno = gpu_scene_errno(error);
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=compiler-create errno={errno}"
                ));
                errno
            })?;
        compiler
            .begin_prime(info.prime_fence_value)
            .map_err(|error| {
                let errno = gpu_scene_errno(error);
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=compiler-prime-begin errno={errno}"
                ));
                errno
            })?;
        // GPU_GET_INFO carries the DVM-produced, kernel-module-validated
        // completion for the fixed GLES pipeline and initial KMS frame. The
        // local scheduler advances only from that measured transport record.
        let submit_flags = match info.flags {
            rustos_user_abi::device::DISPLAY_GPU_INFO_FLAG_STAGED_COPY => {
                driver_domain_protocol::DVM_GPU_ATLAS_SUBMIT_FLAG_STAGED_COPY
            }
            rustos_user_abi::device::DISPLAY_GPU_INFO_FLAG_DIRECT_DMABUF => {
                driver_domain_protocol::DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF
            }
            _ => {
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=provider-flags flags={:#x}",
                    info.flags
                ));
                return Err(EINVAL);
            }
        };
        compiler
            .complete_prime(DvmGpuPrimeCompletion {
                context_id: info.context_id,
                context_epoch: info.context_epoch,
                status: DvmGpuPrimeCompletionStatus::Ready,
                submit_flags,
                fence_value: info.prime_fence_value,
                duration_ns: info.prime_duration_ns,
            })
            .map_err(|error| {
                let errno = gpu_scene_errno(error);
                debug_line(&format!(
                    "uiserver: GPU initialization rejected stage=compiler-prime-complete errno={errno}"
                ));
                errno
            })?;
        let atlas_pixels = logical_bytes / size_of::<u32>();
        // The activation path selects slot zero first. It is still private
        // to this worker and cannot be leased to the DVM before submit.
        slots[0].mapping.pixels_mut()[..atlas_pixels].fill(0);
        slots[0].cold_clear_credit = true;
        let atlas = vec![0_u32; atlas_pixels];
        let scratch_atlas = vec![0_u32; atlas_pixels];
        debug_line("uiserver: GPU initialization stage=atlas-buffers done");
        Ok(Some(GpuInitialization {
            display: current_display,
            compositor: Self {
                display_fd,
                info,
                slots,
                compiler,
                atlas,
                mapped_atlas_slot: None,
                private_atlas_epoch: 0,
                scratch_atlas,
                atlas_used_height: info.atlas_height as usize,
                scratch_used_height: info.atlas_height as usize,
                dock_source_rect: None,
                cropped_dock_destination: Rect::empty(),
                cropped_dock_fragments: Vec::new(),
                retained_dock_signature: 0,
                retained_dock_layout_signature: 0,
                retained_regions: Vec::new(),
                layers: Vec::new(),
                submission_layers: Vec::new(),
                submission_batch: GpuSceneBatch::empty(),
                encoded_batch: Vec::new(),
                damage_scratch: Vec::new(),
                submission_damage: Vec::new(),
                cursor_source_rect: None,
                cursor_motion: CursorMotion::stationary(),
                retained_scene_signature: 0,
                retained_layout_signature: 0,
                retained_chrome_version: 0,
                pending_desktop_patch: None,
                pending_desktop_damage: Vec::new(),
                pending_desktop_damage_bounds: Rect::empty(),
                pending_desktop_damage_collapsed: false,
                desktop_patch_row_scratch: Vec::new(),
                cropped: false,
                cropped_reusable: false,
                cropped_wayland_bindings: Vec::new(),
                cropped_console_bindings: Vec::new(),
                capacity_pressure_logged_at: None,
                wayland_bindings: Vec::new(),
                console_bindings: Vec::new(),
                virgl_holds: Vec::new(),
                next_slot: 0,
                next_content_epoch: 1,
                damage_history: VecDeque::with_capacity(info.slot_count as usize + 1),
                pending: Vec::with_capacity(info.slot_count as usize),
                force_full_snapshot: false,
                active: false,
                activation_epoch: 0,
                activation_damage_rects: 0,
                activation_deadline: Instant::now() + GPU_FIRST_FRAME_TIMEOUT,
                next_health_probe: Instant::now() + GPU_PROVIDER_HEALTH_INTERVAL,
                last_completion_at: Instant::now(),
                completion_stall_logged: false,
                stall_requery_at: None,
                pacing: FramePacer::ready(Instant::now()),
                scene_wait_logged: false,
            },
        }))
    }

    pub(crate) fn present(
        &mut self,
        state: &mut AppState,
        scene_dirty: bool,
        interactive: bool,
    ) -> Result<Option<GpuPresentStats>, i32> {
        let total_started = Instant::now();
        // The owner already polls completions at the start of every turn.
        // Do not query a second time from a pacing-blocked presentation.
        // The boot path still polls and checks its activation deadline.
        if self.active && interactive && self.pending.is_empty() {
            self.pacing.observe_input(total_started);
        }
        if self.active && total_started < self.pacing.deadline(interactive, self.pending.is_empty()) {
            return Err(EAGAIN);
        }
        crate::note_present_step(crate::PRESENT_STEP_RETIRE);
        while self.retire_oldest()? {}
        if !self.active && !self.pending.is_empty() {
            // The activation frame is in flight; submitting another full
            // snapshot would race it. `retire_oldest` above already reports
            // the first-frame timeout.
            return Err(EAGAIN);
        }
        let retire_elapsed = total_started.elapsed();
        let submission_started = Instant::now();
        if submission_started < self.pacing.deadline(interactive && self.active, self.pending.is_empty()) {
            return Err(EAGAIN);
        }
        // refresh_desktop_surface cannot build valid chrome without a
        // background. Avoid consuming the worker's clean slot (or clearing
        // the whole atlas on every retry) before a wallpaper is installed.
        if !self.active && !state.desktop_cache.background_valid {
            return self.initial_scene_pending(submission_started);
        }
        let Some(slot_index) = self.select_submission_slot()? else {
            // Steady-state completion waits never own the UI thread. The
            // retained update is retried after the next input/Wayland turn.
            return Err(EAGAIN);
        };
        if !self.active && !self.stage_cold_desktop(state, slot_index)? {
            return Err(EAGAIN);
        }
        let direct = !self.active || self.mapped_atlas_slot == Some(slot_index);
        let result = self.submit_selected(
            state, scene_dirty, slot_index, direct, total_started, submission_started, retire_elapsed,
        );
        if result.is_err() {
            // Pixel edits can precede encode or ioctl failure. The DVM never
            // accepted them; do not reuse the modified slot as a predecessor.
            if direct {
                self.slots[slot_index].content_epoch = 0;
                self.mapped_atlas_slot = None;
            } else {
                self.private_atlas_epoch = 0;
            }
            self.force_full_snapshot = true;
            self.retained_regions.clear();
            self.clear_pending_desktop_patch();
        }
        result
    }

    pub(super) fn stage_cold_desktop(&mut self, state: &AppState, index: usize) -> Result<bool, i32> {
        let cache = &state.desktop_cache;
        let slot = &mut self.slots[index];
        let (width, height) = (cache.width, cache.height);
        if !cache.fully_valid() || cache.clock_stale
            || width != state.surface.width as usize || height != state.surface.height as usize
            || slot.cold_desktop.as_ref().is_some_and(|seed| {
                seed.entry.atlas_rect.width != width || seed.entry.atlas_rect.height != height
            })
        {
            // A partially populated mapping no longer has clear credit. The
            // ordinary builder must clear it before trying another geometry.
            slot.cold_desktop = None;
            return Ok(true);
        }
        if slot.cold_clear_credit {
            let mut layout = AtlasLayoutPacker::new(
                self.info.atlas_width as usize, self.info.atlas_height as usize,
            ).map_err(gpu_scene_errno)?;
            // A desktop that cannot fit may still use the cropped builder.
            let Ok(atlas_rect) = layout.reserve(width, height) else { return Ok(true) };
            slot.cold_clear_credit = false;
            slot.cold_desktop = Some(ColdDesktop {
                entry: AtlasRegionEntry {
                    atlas_rect, source_rect: Rect { x: 0, y: 0, width, height },
                    kind: AtlasRegionKind::Desktop, content_version: cache.content_version,
                },
                next_row: 0,
            });
        }
        let Some(seed) = &mut slot.cold_desktop else { return Ok(true) };
        seed.advance(
            cache.content_version, &cache.pixels,
            &mut slot.mapping.pixels_mut()[..self.atlas.len()],
            self.info.atlas_stride_bytes as usize / size_of::<u32>(),
        )
    }

    pub(super) fn clear_pending_desktop_patch(&mut self) {
        self.pending_desktop_patch = None;
        self.pending_desktop_damage.clear();
        self.pending_desktop_damage_bounds = Rect::empty();
        self.pending_desktop_damage_collapsed = false;
    }

    pub(super) fn has_pending_desktop_patch_ready(&self) -> bool {
        if self.pending_desktop_patch.is_none() || !self.active || self.force_full_snapshot {
            return false;
        }
        if let Some(slot_index) = self.mapped_atlas_slot {
            !self.pending.iter().any(|frame| frame.slot_index == slot_index)
        } else {
            true
        }
    }

    /// Advances a chrome/wallpaper-only desktop update by one bounded row slice
    /// directly into the idle canonical atlas buffer (avoiding a 20+ MiB full
    /// scene rebuild on the UI thread). Returns `true` when the patch finishes.
    pub(super) fn advance_pending_desktop_patch(&mut self, state: &mut AppState) -> Result<bool, i32> {
        let Some(mut patch) = self.pending_desktop_patch else {
            return Ok(false);
        };
        if !self.active || self.force_full_snapshot {
            self.clear_pending_desktop_patch();
            return Ok(false);
        }
        if !state.desktop_cache.fully_valid()
            || gpu_scene_layout_signature(state, self.cropped) != self.retained_layout_signature
        {
            // The canonical atlas may already contain unpublished rows. A
            // rebuild diffs against those pixels, not the DVM predecessor.
            // Preserve the damage until the next successful submission.
            self.pending_desktop_patch = None;
            return Ok(true);
        }
        if state.desktop_cache.chrome_version != patch.target_chrome_version
            || state.desktop_cache.content_version != patch.target_content_version
            || state.desktop_cache.width != patch.desktop_width
            || state.desktop_cache.height != patch.desktop_height
        {
            patch = PendingDesktopPatch::new(state);
        }
        let target_slot = self.mapped_atlas_slot;
        if let Some(slot_index) = target_slot {
            if self.pending.iter().any(|frame| frame.slot_index == slot_index) {
                self.pending_desktop_patch = Some(patch);
                return Ok(false);
            }
        }
        let stride_pixels = self.info.atlas_stride_bytes as usize / size_of::<u32>();
        let atlas_len = self.atlas.len();
        let atlas_width = self.info.atlas_width as usize;
        let atlas_height = self.info.atlas_height as usize;
        let atlas: &mut [u32] = if let Some(slot_index) = target_slot {
            &mut self.slots[slot_index].mapping.pixels_mut()[..atlas_len]
        } else {
            self.atlas.as_mut_slice()
        };

        if patch.dock_pending {
            let dock_changed = if let Some(dock_rect) = self.dock_source_rect {
                match update_dock_gpu_texture(
                    state,
                    atlas,
                    atlas_width,
                    atlas_height,
                    stride_pixels,
                    dock_rect,
                )
                .map_err(gpu_scene_errno)?
                {
                    true => {
                        append_damage_rects(
                            &mut self.pending_desktop_damage,
                            &[damage_from_rect(dock_rect)],
                        );
                        true
                    }
                    false => {
                        self.clear_pending_desktop_patch();
                        self.force_full_snapshot = true;
                        return Ok(false);
                    }
                }
            } else if self.cropped {
                match update_cropped_dock_texture(
                    state,
                    atlas,
                    atlas_width,
                    atlas_height,
                    stride_pixels,
                    self.cropped_dock_destination,
                    self.cropped_dock_fragments.as_slice(),
                )
                .map_err(gpu_scene_errno)?
                {
                    Some(changed) => {
                        for rect in changed {
                            append_damage_rects(
                                &mut self.pending_desktop_damage,
                                &[damage_from_rect(rect)],
                            );
                        }
                        true
                    }
                    None => {
                        self.clear_pending_desktop_patch();
                        self.force_full_snapshot = true;
                        return Ok(false);
                    }
                }
            } else {
                true
            };
            if dock_changed {
                let dock_sig = gpu_dock_reuse_signature(state);
                self.retained_dock_signature = dock_sig;
                self.retained_dock_layout_signature = gpu_dock_layout_signature(state);
                for entry in &mut self.retained_regions {
                    match entry.kind {
                        AtlasRegionKind::Desktop => {
                            entry.content_version = patch.target_content_version;
                        }
                        AtlasRegionKind::Dock => entry.content_version = dock_sig,
                        _ => {}
                    }
                }
                self.retained_chrome_version = patch.target_chrome_version;
                self.retained_scene_signature = gpu_scene_reuse_signature(state, self.cropped);
            }
            self.pending_desktop_patch = None;
            return Ok(true);
        }

        let cache = &state.desktop_cache;
        let mut advanced = false;
        while patch.region_index < self.retained_regions.len() {
            let entry = self.retained_regions[patch.region_index];
            if entry.kind != AtlasRegionKind::Desktop || entry.source_rect.is_empty() {
                patch.region_index += 1;
                patch.next_row = 0;
                continue;
            }
            let src_rect = entry.source_rect;
            let dst_rect = entry.atlas_rect;
            if src_rect.width != dst_rect.width
                || src_rect.height != dst_rect.height
                || src_rect.x + src_rect.width > cache.width
                || src_rect.y + src_rect.height > cache.height
                || dst_rect.x + dst_rect.width > atlas_width
                || dst_rect.y + dst_rect.height > atlas_height
            {
                self.clear_pending_desktop_patch();
                self.force_full_snapshot = true;
                return Ok(false);
            }
            let row_start = patch.next_row;
            let row_end = (row_start + DESKTOP_PATCH_ROWS).min(src_rect.height);
            if self.desktop_patch_row_scratch.len() < src_rect.width {
                self.desktop_patch_row_scratch.resize(src_rect.width, 0);
            }
            let opaque_row = &mut self.desktop_patch_row_scratch[..src_rect.width];
            for row in row_start..row_end {
                let src_offset = (src_rect.y + row) * cache.width + src_rect.x;
                let Some(src_slice) = cache.pixels.get(src_offset..src_offset + src_rect.width)
                else {
                    self.clear_pending_desktop_patch();
                    self.force_full_snapshot = true;
                    return Ok(false);
                };
                crate::simd::copy_xrgb_opaque_row_u32(src_slice, opaque_row);
                let dst_offset = (dst_rect.y + row) * stride_pixels + dst_rect.x;
                let Some(dst_slice) = atlas.get_mut(dst_offset..dst_offset + src_rect.width) else {
                    self.clear_pending_desktop_patch();
                    self.force_full_snapshot = true;
                    return Ok(false);
                };
                crate::simd::diff_and_commit_rect_u32(
                    dst_slice,
                    opaque_row,
                    0,
                    0,
                    src_rect.width,
                    1,
                    src_rect.width,
                    |_, first, last| {
                        push_damage_span(
                            &mut self.pending_desktop_damage,
                            &mut self.pending_desktop_damage_bounds,
                            &mut self.pending_desktop_damage_collapsed,
                            dst_rect.y + row,
                            dst_rect.x + first,
                            dst_rect.x + last,
                        );
                    },
                );
            }
            advanced = true;
            if row_end < src_rect.height {
                patch.next_row = row_end;
            } else {
                patch.region_index += 1;
                patch.next_row = 0;
            }
            break;
        }
        if !advanced || patch.region_index >= self.retained_regions.len() {
            patch.dock_pending = true;
        }
        self.pending_desktop_patch = Some(patch);
        Ok(false)
    }

    pub(super) fn initial_scene_pending(&mut self, now: Instant) -> Result<Option<GpuPresentStats>, i32> {
        if now >= self.activation_deadline {
            debug_line("uiserver: first GPU frame readiness timed out");
            return Err(ETIMEDOUT);
        }
        if !self.scene_wait_logged {
            debug_line("uiserver: first GPU frame waiting for retained scene");
            self.scene_wait_logged = true;
        }
        Ok(None)
    }

}

impl Drop for GpuCompositor {
    fn drop(&mut self) {
        // Even an idle provider reset after warmup invalidates the cohort;
        // limiting cancellation to outstanding tickets would miss that case.
        crate::input_completion::provider_lost();
    }
}
