//! Bounded GPU/DVM provider admission, submission, completion, and revoke.
//!
//! - **Owner:** `uiserver` owns scene/frame policy; the DVM owns driver/GPU
//!   execution and ring0 exposes fixed address-free substrate.
//! - **Boundary:** Provider descriptors, surface generations, damage, command
//!   batches, acquire/completion/present fences, and timings are untrusted.
//! - **Lifecycle:** Prime provider, admit exact context/slot, submit bounded
//!   frame, accept exact completion, present/release, timeout/revoke epoch, and
//!   re-prime before new admission.
//! - **Concurrency:** UI thread never blocks on late allocation or unbounded
//!   fence work; old and new provider epochs cannot share authority.
//! - **Failure:** Prime/frame timeout, malformed completion, device loss,
//!   restart, stale fence, and slot mismatch retain the last valid front or
//!   revoke explicitly.
//! - **Forbidden:** No CPU-render success fallback, client shader/raw command,
//!   address-bearing submit, clear-only prime, or stale completion revival.
//! - **Evidence:** `dvm-display-ingress`, `gpu-frame-lifecycle`, and
//!   `commercial-product-boot`.
use core::mem::size_of;
use std::boxed::Box;
use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};
use std::vec::Vec;

use driver_domain_protocol::{
    DVM_GPU_RENDER_MAX_IN_FLIGHT, DvmGpuAtlasCompletion, DvmGpuAtlasDamage, DvmGpuPrimeCompletion,
    DvmGpuPrimeCompletionStatus,
};
use rustos_user_abi::device::{DISPLAY_INFO_FLAG_DVM_SCANOUT, DISPLAY_INFO_FLAG_GPU_COMPOSITOR};
use rustos_user_abi::syscall::PRODUCT_MILESTONE_DISPLAY_READY;

use crate::app::{AppState, CursorMotion};
use crate::canvas::Rect;
use crate::gpu_scene::{
    AtlasLayoutPacker, GpuLayerKind, GpuSceneBatch, GpuSceneCompiler, GpuSceneError, GpuSceneLayer,
    GpuTextureCapability,
};
use crate::render::{
    AtlasRegionEntry, AtlasRegionKind, ConsoleAtlasBinding, CroppedConsoleBinding,
    CroppedWaylandBinding, GpuAtlasScene, WaylandAtlasBinding, build_gpu_atlas_scene,
    cursor_region_kind, gpu_cursor_layer, gpu_dock_layout_signature, gpu_dock_reuse_signature,
    gpu_scene_layout_signature, gpu_scene_reuse_signature, update_console_gpu_textures,
    update_cropped_console_textures, update_cropped_dock_texture, update_cropped_wayland_textures,
    update_dock_gpu_texture, update_gpu_cursor_texture, update_gpu_desktop_clock,
    update_gpu_layer_destinations, update_wayland_gpu_textures_ext,
};
use crate::sys::{
    DisplayGpuExternalSource, DisplayGpuInfo, DisplayInfo, DisplaySurfaceCreate, EAGAIN, EINVAL,
    ENODEV, ESTALE, SurfaceMapping, UiThreadRole, debug_line, diag_line,
    display_create_gpu_atlas_surface, display_get_info, display_gpu_get_info,
    display_gpu_query_completion, display_gpu_submit_ext, map_surface, spawn_ui_thread,
};
use crate::wayland::VirglSurfaceSnapshot;


mod damage;
mod lifecycle;
mod submit;

pub(crate) use lifecycle::GpuCompositorRuntime;
use damage::*;
use lifecycle::*;
use submit::*;

// Upper bound on one atlas backing (the shipped atlas is 2048x2048 BGRA, 16 MiB).
pub(super) const MAX_GPU_ATLAS_BYTES: usize = 256 * 1024 * 1024;
pub(super) const GPU_READY_RETRY: Duration = Duration::from_millis(50);
pub(super) const GPU_READY_RETRY_MAX: Duration = Duration::from_millis(400);
pub(super) const GPU_READY_TIMEOUT: Duration = Duration::from_secs(20);
pub(super) const GPU_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
// This one-shot worker is the mandatory boot compositor, not background
// policy. It inherits uiserver's admitted boot-critical class only until it
// publishes one result and exits; steady-state GPU work remains on the UI
// owner, while every unrelated long-lived helper demotes normally.
pub(super) const GPU_INITIALIZATION_RETAINS_BOOT_CLASS: bool = true;
// An idle desktop may have no completion syscall to drain the kernel's
// wake-only DVM offline IRQ. Probe the descriptor at a bounded low rate so
// process replacement is detected without adding one syscall to every frame.
pub(super) const GPU_PROVIDER_HEALTH_INTERVAL: Duration = Duration::from_millis(100);
// Bound on the time the DVM may go without completing ANY frame while one is
// outstanding. The DVM serialises frames, each waiting for a page flip (up to
// 100 ms in its own fence deadline), and up to `slot_count` frames queue
// behind that. Measuring from each frame's submit time made a healthy,
// vblank-paced pipeline (66.7 Hz submit vs. ~60 Hz flip) saturate its queue
// and trip a 50 ms limit a few seconds after activation. A dead DVM is
// reported by the kernel as ENODEV; this only catches a silent stall.

// timing(expiry): bound silent DVM completion stalls without tripping on transient virglrenderer contention.
pub(super) const GPU_COMPLETION_TIMEOUT: Duration = Duration::from_millis(2000);

// timing(expiry): after the completion deadline elapsed, re-query a stalled DVM
// at the kernel's own re-doorbell interval (1 s) instead of spinning on an
// already-expired deadline. A healthy completion is woken by the GPU control
// worker below, never by a timer.
pub(super) const GPU_STALL_REQUERY: Duration = Duration::from_secs(1);

/// The worker relays display control IRQ epochs to the UI thread. The IRQ and
/// this worker never retire a fence or release an atlas slot.
pub(crate) fn start_gpu_control_listener() -> Result<(), i32> {
    if !crate::sys::running_on_rustos() { return Ok(()); }
    crate::sys::spawn_ui_thread(crate::sys::UiThreadRole::Background, "uiserver-gpu-control", || {
        let mut seen = 0;
        let mut notified = false;
        loop {
            // Bounded to revalidate service authority after a silent revoke.
            // SAFETY: `SYS_RUSTOS_DISPLAY_GPU_WAIT` accepts only scalar arguments
            // (`seen` cursor and timeout ms) and dereferences no user pointers.
            let result = unsafe { libc::syscall(
                rustos_user_abi::syscall::SYS_RUSTOS_DISPLAY_GPU_WAIT as libc::c_long, seen, 1000u64,
            ) };
            if result > 0 {
                if seen != 0 && !notified {
                    debug_line("uiserver: GPU control notification received");
                    notified = true;
                }
                seen = result as u64;
                crate::ui_wait::wake_main_loop();
            } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::ETIMEDOUT) {
                // timing(backoff): rejected syscall, not a healthy fence wait.
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }).map(|_| ()).map_err(|err| err.raw_os_error().unwrap_or(libc::EAGAIN))
}
pub(super) const GPU_SLOW_SUBMIT_THRESHOLD: Duration = Duration::from_millis(8);
pub(super) const MAX_GPU_SLOW_SUBMIT_LOGS: usize = 24;
pub(super) const MAX_RECONSTRUCTION_DAMAGE_NUMERATOR: u64 = 1;
pub(super) const MAX_RECONSTRUCTION_DAMAGE_DENOMINATOR: u64 = 8;
// QEMU has no trustworthy display-vblank clock to export to uiserver yet.
// Pace the private compositor at 66.7 Hz instead of submitting at the
// input-source rate. Until the DVM exports a trustworthy vblank deadline, the
// 1.67 ms lead is the bounded scheduling/render margin needed to complete a
// nominal 60 Hz frame before scanout. FramePacer accounts for input lead
// against this same budget; a long idle never accumulates missed frames.
pub(super) const GPU_FRAME_INTERVAL: Duration = Duration::from_millis(15);
// timing(pace): nominal 60 Hz scanout until the provider supplies vblank deadlines.
pub(super) const NOMINAL_SCANOUT: Duration = Duration::from_nanos(1_000_000_000 / 60);
pub(super) const ETIMEDOUT: i32 = 110;
pub(super) const EIO: i32 = 5;
pub(super) static GPU_SLOW_SUBMIT_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
pub(super) static VIRGL_SUBMIT_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
pub(super) static VIRGL_SUBMIT_ERROR_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);

pub(super) const DESKTOP_PATCH_ROWS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PendingDesktopPatch {
    pub(super) target_content_version: u64,
    pub(super) target_chrome_version: u64,
    pub(super) desktop_width: usize,
    pub(super) desktop_height: usize,
    pub(super) region_index: usize,
    pub(super) next_row: usize,
    pub(super) dock_pending: bool,
}

impl PendingDesktopPatch {
    pub(super) fn new(state: &AppState) -> Self {
        Self {
            target_content_version: state.desktop_cache.content_version,
            target_chrome_version: state.desktop_cache.chrome_version,
            desktop_width: state.desktop_cache.width,
            desktop_height: state.desktop_cache.height,
            region_index: 0,
            next_row: 0,
            dock_pending: false,
        }
    }
}

pub(super) fn append_damage_rects(dst: &mut Vec<DvmGpuAtlasDamage>, extra: &[DvmGpuAtlasDamage]) {
    if extra.is_empty() {
        return;
    }
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    if dst.len().saturating_add(extra.len()) <= limit {
        dst.extend_from_slice(extra);
        return;
    }
    let mut bounds = Rect::empty();
    for rect in dst.iter().chain(extra.iter()) {
        bounds = bounds.union(Rect {
            x: rect.x as usize,
            y: rect.y as usize,
            width: rect.width as usize,
            height: rect.height as usize,
        });
    }
    dst.clear();
    if !bounds.is_empty() {
        dst.push(damage_from_rect(bounds));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GpuProviderAdmission {
    SoftwareFallback,
    WaitForDvmGpu,
    Ready,
    Invalid,
}

pub(super) fn clear_atlas_for_rebuild(atlas: &mut [u32], clear_len: usize, already_zero: bool, direct: bool) {
    if already_zero || clear_len == 0 {
        return;
    }
    let slice = &mut atlas[..clear_len];
    #[cfg(target_arch = "x86_64")]
    if direct && slice.len() >= 256 && crate::simd::avx2_enabled() {
        // SAFETY: Runtime probe verified AVX2 + OS XSAVE support. Streaming
        // zero stores avoid read-for-ownership traffic across a large direct
        // atlas mapping before the scene builder populates it.
        unsafe { zero_wc_avx2(slice) };
        finish_atlas_streaming_stores(true);
        return;
    }
    let _ = direct;
    slice.fill(0);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn zero_wc_avx2(destination: &mut [u32]) {
    use core::arch::x86_64::{__m256i, _mm256_setzero_si256, _mm256_stream_si256};

    let prefix = (((32 - (destination.as_mut_ptr() as usize & 31)) & 31)
        / size_of::<u32>())
    .min(destination.len());
    destination[..prefix].fill(0);
    // SAFETY: AVX2 is active; prefix aligns `destination.as_mut_ptr().add(i)`
    // to 32 bytes and every unrolled write stays within `destination.len()`.
    unsafe {
        let zero = _mm256_setzero_si256();
        let mut i = prefix;
        while i + 32 <= destination.len() {
            let to = destination.as_mut_ptr().add(i).cast::<__m256i>();
            _mm256_stream_si256(to, zero);
            _mm256_stream_si256(to.add(1), zero);
            _mm256_stream_si256(to.add(2), zero);
            _mm256_stream_si256(to.add(3), zero);
            i += 32;
        }
        while i + 8 <= destination.len() {
            _mm256_stream_si256(destination.as_mut_ptr().add(i).cast::<__m256i>(), zero);
            i += 8;
        }
        destination[i..].fill(0);
    }
}

pub(super) fn gpu_provider_admission(display: DisplayInfo) -> GpuProviderAdmission {
    match (
        display.flags & DISPLAY_INFO_FLAG_DVM_SCANOUT != 0,
        display.flags & DISPLAY_INFO_FLAG_GPU_COMPOSITOR != 0,
    ) {
        (false, false) => GpuProviderAdmission::SoftwareFallback,
        (true, false) => GpuProviderAdmission::WaitForDvmGpu,
        (true, true) => GpuProviderAdmission::Ready,
        (false, true) => GpuProviderAdmission::Invalid,
    }
}

pub(super) fn same_display_contract(expected: DisplayInfo, current: DisplayInfo) -> bool {
    expected.width == current.width
        && expected.height == current.height
        && expected.stride_bytes == current.stride_bytes
        && expected.bytes_per_pixel == current.bytes_per_pixel
        && expected.pixel_format == current.pixel_format
        && expected.generation == current.generation
}

/// Private first-frame work, not a submitted epoch or permission to reuse a
/// DVM lease. The slot was zeroed by the worker, including all padding.
pub(super) struct ColdDesktop {
    pub(super) entry: AtlasRegionEntry,
    pub(super) next_row: usize,
}

impl ColdDesktop {
    pub(super) fn advance(
        &mut self, version: u64, source: &[u32], atlas: &mut [u32], stride: usize,
    ) -> Result<bool, i32> {
        if self.entry.content_version != version {
            self.entry.content_version = version;
            self.next_row = 0;
        }
        let rect = self.entry.atlas_rect;
        let end = (self.next_row + DESKTOP_PATCH_ROWS).min(rect.height);
        for row in self.next_row..end {
            let src = row * rect.width;
            let dst = (rect.y + row) * stride + rect.x;
            crate::simd::copy_xrgb_opaque_row_u32(
                source.get(src..src + rect.width).ok_or(EINVAL)?,
                atlas.get_mut(dst..dst + rect.width).ok_or(EINVAL)?,
            );
        }
        self.next_row = end;
        Ok(end == rect.height)
    }
}

pub(super) struct GpuAtlasSlot {
    pub(super) surface: DisplaySurfaceCreate,
    pub(super) _surface_fd: OwnedFd,
    pub(super) mapping: SurfaceMapping,
    /// Last complete atlas snapshot retained by this specific backing slot.
    /// Zero means the slot has never carried a submitted snapshot.
    pub(super) content_epoch: u64,
    // The initialization worker prepared this exact, never-submitted mapping.
    // Consume the fact before the first writer, even on a failed build.
    pub(super) cold_clear_credit: bool,
    pub(super) cold_desktop: Option<ColdDesktop>,
    pub(super) external_holds: Vec<VirglSurfaceSnapshot>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PendingGpuFrame {
    pub(super) slot_index: usize,
    pub(super) surface_handle: u32,
    pub(super) submitted_at: Instant,
    pub(super) input_completion: Option<crate::input_completion::Ticket>,
}

/// The instant from which the head frame's completion deadline runs: a frame
/// queued behind others cannot start before its predecessor completes.
pub(super) fn completion_wait_origin(submitted_at: Instant, last_completion_at: Instant) -> Instant {
    submitted_at.max(last_completion_at)
}

/// When the loop must next query the head frame: its completion deadline, but
/// never earlier than the throttled stall re-query once that deadline passed.
pub(super) fn completion_query_deadline(origin: Instant, stall_requery_at: Option<Instant>) -> Instant {
    let deadline = origin + GPU_COMPLETION_TIMEOUT;
    stall_requery_at.map_or(deadline, |at| deadline.max(at))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AtlasDamageEpoch {
    pub(super) epoch: u64,
    pub(super) damage: Vec<DvmGpuAtlasDamage>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct GpuPresentStats {
    pub(crate) damage_rect: Option<Rect>,
    pub(crate) damage_rects: u64,
    pub(crate) damage_pixels: u64,
}

pub(crate) struct GpuCompositor {
    pub(super) display_fd: RawFd,
    pub(super) info: DisplayGpuInfo,
    pub(super) slots: Vec<GpuAtlasSlot>,
    pub(super) compiler: GpuSceneCompiler,
    pub(super) atlas: Vec<u32>,
    /// The live atlas can reside directly in one coherent shared slot.
    /// It is writable only after that exact slot has retired.
    pub(super) mapped_atlas_slot: Option<usize>,
    /// Epoch of the private fallback when it is not the live atlas.
    pub(super) private_atlas_epoch: u64,
    pub(super) scratch_atlas: Vec<u32>,
    pub(super) atlas_used_height: usize,
    pub(super) scratch_used_height: usize,
    pub(super) dock_source_rect: Option<Rect>,
    pub(super) cropped_dock_destination: Rect,
    pub(super) cropped_dock_fragments: Vec<(Rect, Rect)>,
    pub(super) retained_dock_signature: u64,
    pub(super) retained_dock_layout_signature: u64,
    pub(super) retained_regions: Vec<AtlasRegionEntry>,
    pub(super) layers: Vec<GpuSceneLayer>,
    pub(super) submission_layers: Vec<GpuSceneLayer>,
    pub(super) submission_batch: GpuSceneBatch,
    pub(super) encoded_batch: Vec<u8>,
    pub(super) damage_scratch: Vec<DvmGpuAtlasDamage>,
    pub(super) submission_damage: Vec<DvmGpuAtlasDamage>,
    pub(super) cursor_source_rect: Option<Rect>,
    pub(super) cursor_motion: CursorMotion,
    pub(super) retained_scene_signature: u64,
    pub(super) retained_layout_signature: u64,
    pub(super) retained_chrome_version: u64,
    pub(super) pending_desktop_patch: Option<PendingDesktopPatch>,
    pub(super) pending_desktop_damage: Vec<DvmGpuAtlasDamage>,
    pub(super) pending_desktop_damage_bounds: Rect,
    pub(super) pending_desktop_damage_collapsed: bool,
    pub(super) desktop_patch_row_scratch: Vec<u32>,
    pub(super) cropped: bool,
    pub(super) cropped_reusable: bool,
    pub(super) cropped_wayland_bindings: Vec<CroppedWaylandBinding>,
    pub(super) cropped_console_bindings: Vec<CroppedConsoleBinding>,
    pub(super) capacity_pressure_logged_at: Option<Instant>,
    pub(super) wayland_bindings: Vec<WaylandAtlasBinding>,
    pub(super) console_bindings: Vec<ConsoleAtlasBinding>,
    pub(super) virgl_holds: Vec<VirglSurfaceSnapshot>,
    pub(super) next_slot: usize,
    pub(super) next_content_epoch: u64,
    pub(super) damage_history: VecDeque<AtlasDamageEpoch>,
    pub(super) pending: Vec<PendingGpuFrame>,
    /// A locally prepared scene may outlive a transport rejection, but the
    /// next accepted submit must then replay the complete atlas rather than
    /// treating the rejected damage as externally committed.
    pub(super) force_full_snapshot: bool,
    pub(super) active: bool,
    pub(super) activation_epoch: u64,
    pub(super) activation_damage_rects: usize,
    pub(super) activation_deadline: Instant,
    pub(super) next_health_probe: Instant,
    pub(super) last_completion_at: Instant,
    pub(super) completion_stall_logged: bool,
    /// Set once the head frame outlived its deadline; throttles re-queries.
    pub(super) stall_requery_at: Option<Instant>,
    pub(super) pacing: FramePacer,
    pub(super) scene_wait_logged: bool,
}

pub(crate) struct GpuInitialization {
    pub(super) display: DisplayInfo,
    pub(super) compositor: GpuCompositor,
}

pub(crate) type GpuInitializationResult = Result<Option<GpuInitialization>, i32>;


pub(super) fn gpu_ready_retry_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(3);
    GPU_READY_RETRY
        .checked_mul(1_u32 << shift)
        .unwrap_or(GPU_READY_RETRY_MAX)
        .min(GPU_READY_RETRY_MAX)
}

pub(super) fn gpu_completion_timed_out(
    submitted_at: Instant,
    activation_deadline: Instant,
    active: bool,
    now: Instant,
) -> bool {
    if active {
        now.saturating_duration_since(submitted_at) >= GPU_COMPLETION_TIMEOUT
    } else {
        // Initial provider activation already has a product-bounded deadline.
        // Reusing the steady-state 50 ms recovery limit here made a healthy
        // first frame fail nondeterministically under host scheduling load,
        // despite the explicit five-second first-frame contract.
        now >= activation_deadline
    }
}

/// One virtual frame clock, with at most one frame of input lead. Repeated
/// relative sleeps drift against a periodic input source. When the provider
/// has retired the predecessor, fresh visual input may spend the next slot
/// early. Charge the full interval to the virtual clock, not to the early
/// start. Client-only frames, activation and capacity retries cannot borrow.
pub(super) struct FramePacer {
    pub(super) regular: Instant,
    pub(super) input: Instant,
    pub(super) blocked_input: Option<Instant>,
    pub(super) observed: bool,
    pub(super) client_deadline: Instant,
}

impl FramePacer {
    pub(super) fn ready(now: Instant) -> Self {
        Self {
            regular: now, input: now, blocked_input: None, observed: false, client_deadline: now,
        }
    }

    // A periodic source can arrive just before an exhausted lead forever:
    // both clocks advance exactly 15 ms, so every event pays the same wait.
    // On successive phase-locked arrivals, coalesce one turn instead of
    // granting another frame of credit. Keep the oldest input ticket and
    // the newest visual state. Neither retries nor a faster source should
    // keep moving the deadline, and the regular clock must never advance.
    pub(super) fn observe_input(&mut self, now: Instant) {
        if self.observed { return; }
        self.observed = true;
        let margin = NOMINAL_SCANOUT - GPU_FRAME_INTERVAL;
        let wait = self.input.saturating_duration_since(now);
        let prior = self.blocked_input.take();
        if wait < margin || wait > GPU_FRAME_INTERVAL / 2
            || self.input + GPU_FRAME_INTERVAL != self.regular
        {
            return;
        }
        if prior.is_some_and(|t| now.saturating_duration_since(t).abs_diff(GPU_FRAME_INTERVAL) <= margin) {
            self.input = self.regular.min(now + GPU_FRAME_INTERVAL + margin);
        } else {
            self.blocked_input = Some(now);
        }
    }

    pub(super) fn deadline(&self, interactive: bool, retired: bool) -> Instant {
        if !interactive {
            self.client_deadline
        } else if retired {
            self.input
        } else {
            self.regular
        }
    }

    pub(super) fn accepted(&mut self, started: Instant) {
        // Never catch up missed ticks. No two starts closer than half an
        // interval, even on a completely idle and immediately retiring GPU.
        self.input = self.regular.max(started + GPU_FRAME_INTERVAL / 2);
        self.regular = self.regular.max(started) + GPU_FRAME_INTERVAL;
        // Do not let an unrelated clock repaint take the next input slot
        // on the leading edge of a periodic stream. Allow one nominal scanout
        // for coalescing, never delay the input itself for this reservation.
        self.client_deadline = if self.observed {
            self.regular.max(started + NOMINAL_SCANOUT)
        } else {
            self.blocked_input = None;
            self.regular
        };
        self.observed = false;
    }

    pub(super) fn defer(&mut self, now: Instant) {
        self.regular = self.regular.max(now + GPU_FRAME_INTERVAL);
        self.input = self.regular;
        self.client_deadline = self.regular;
        self.observed = false;
        self.blocked_input = None;
    }
}


/// Malformed scenes are contract failures. Representability pressure is
/// handled before this conversion as retryable whole-scene backpressure.
pub(super) fn gpu_scene_errno(error: GpuSceneError) -> i32 {
    debug_line(&format!("uiserver: gpu scene rejected reason={error:?}"));
    EINVAL
}

#[cfg(test)]
#[path = "gpu_runtime_tests.rs"]
mod tests;
