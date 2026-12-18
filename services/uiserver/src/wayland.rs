//! Wayland client object, buffer, callback, and disconnect state machine.
//!
//! - **Owner:** `uiserver` owns compositor-side Wayland policy and object
//!   lifetime; clients own only their admitted protocol objects and SHM bytes.
//! - **Boundary:** Socket frames, object IDs, opcodes, SHM layouts, damage,
//!   commits, callbacks, and disconnect timing are untrusted.
//! - **Lifecycle:** Accept client, create typed objects, attach/damage/commit,
//!   present, callback/release, destroy, and revoke every object on disconnect.
//! - **Concurrency:** Client fd readiness composes with input/runtime deadlines;
//!   callbacks and releases bind exact surface/buffer generations.
//! - **Failure:** Malformed request, capacity, stale ID, short frame, client
//!   death, provider revoke, and queue pressure isolate the exact client.
//! - **Forbidden:** No client pointer, unbounded object table, callback without
//!   matching release, periodic scan as readiness, or whole-compositor failure.
//! - **Evidence:** `wayland-client-ingress`, `ui-main-loop-wakeup`, and
//!   `gpu-frame-lifecycle`.
use std::collections::VecDeque;
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use std::{
    fs,
    path::{Component, Path},
};

use wayland_protocols::wp::linux_dmabuf::zv1::server::zwp_linux_dmabuf_v1;
use wayland_protocols::wp::text_input::zv3::server::zwp_text_input_manager_v3;
use wayland_protocols::wp::viewporter::server::{wp_viewport, wp_viewporter};
use wayland_protocols::xdg::decoration::zv1::server::{
    zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1,
};
use wayland_protocols::xdg::shell::server::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use wayland_server::backend::{Backend, ClientData, ClientId, ObjectId};
use wayland_server::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_data_device_manager, wl_keyboard, wl_output,
    wl_pointer, wl_region, wl_seat, wl_shm, wl_shm_pool, wl_subcompositor, wl_subsurface,
    wl_surface,
};
use wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, New, Resource, WEnum,
};

use crate::canvas::Rect;
use crate::input_loop::UiWakeSender;
use crate::ui_wake::WaylandReadinessEdge;
use crate::layout::{
    self, ResizeEdge, clamp_wayland_frame_with_decoration, maximized_wayland_client_rect,
    wayland_client_size_for_buffer_with_decoration, wayland_max_client_size,
    wayland_max_client_size_with_decoration, window_border, window_title_height,
};
use crate::sys::{
    diag_line, spawn_ui_thread, ui_profile_enabled, InputEvent, UiThreadRole, INPUT_ACTION_PRESSED,
    INPUT_ACTION_RELEASED, INPUT_ACTION_REPEATED, INPUT_KIND_KEYBOARD,
};
use crate::wayland_accept::{start_wayland_acceptor, WaylandAcceptor};

mod buffer;
mod commit;
mod compositor;
mod data_device;
mod dispatch_budget;
mod dmabuf;
mod extensions;
mod hangul;
mod input;
mod keyboard;
mod output;
mod popup;
mod seat;
mod shm;
mod snapshot;
mod snapshot_custody;
mod snapshot_queue;
mod snapshot_releases;
mod state;
mod subsurface;
mod surface;
mod text_input;
#[cfg(test)]
mod tests;
mod viewport;
mod windows;
mod xdg;

use self::buffer::*;
use self::commit::CommitSlot;
use self::data_device::{DataDeviceResource, DragState, Selection};
use self::dispatch_budget::{
    DispatchScheduler, Slice, SliceDispatcher, TurnOutcome, MAX_WAYLAND_REQUESTS_PER_SLICE,
    MAX_WAYLAND_REQUESTS_PER_TURN,
};
use self::popup::PopupState;
use self::subsurface::SubsurfaceState;
use self::snapshot::{SnapshotLayout, SnapshotPixels, SnapshotService, SnapshotSpec};
use self::viewport::{map_buffer_for_output, ViewportState};

use rustos_user_abi::desktop_session::{RuntimeDir, WAYLAND_SOCKET_NAME};
const LINUX_BTN_LEFT: u32 = 0x110;
const LINUX_BTN_RIGHT: u32 = 0x111;
const LINUX_BTN_MIDDLE: u32 = 0x112;
const LINUX_BTN_SIDE: u32 = 0x113;
const LINUX_BTN_EXTRA: u32 = 0x114;
const WAYLAND_AXIS_PIXELS_PER_STEP: f64 = 15.0;
const MAX_WAYLAND_SHM_POOL_BYTES: usize = 64 * 1024 * 1024;
const MAX_WAYLAND_BUFFER_DIMENSION: usize = 8192;
const MAX_WAYLAND_BUFFER_PIXELS: usize = MAX_WAYLAND_SHM_POOL_BYTES / 4;
const MAX_WAYLAND_CLIENT_ACCEPTS_PER_TICK: usize = 8;
const MAX_WAYLAND_SURFACES: usize = 256;
/// One client may not consume the whole compositor-wide surface table.
const MAX_WAYLAND_SURFACES_PER_CLIENT: usize = 128;
/// Compositor-wide ceiling on retained surface snapshots (4-byte pixels).
/// Each surface may hold up to `MAX_WAYLAND_BUFFER_PIXELS`; without a shared
/// ceiling 64 surfaces could pin 4 GiB of heap.
const MAX_WAYLAND_TOTAL_SURFACE_PIXELS: usize = 4 * MAX_WAYLAND_BUFFER_PIXELS;
const MAX_WAYLAND_CLIENTS: usize = 64;
/// Live `wl_shm_pool` backing descriptors one client may pin. A pool's fd stays
/// open until its last `wl_buffer` is gone, so the count tracks the fd, not the
/// protocol object.
const MAX_WAYLAND_SHM_POOLS_PER_CLIENT: usize = 128;
/// Compositor-wide ceiling on pinned shm descriptors; the process descriptor
/// table is shared with input, GPU and service IPC.
const MAX_WAYLAND_SHM_POOLS_TOTAL: usize = 512;
const MAX_WAYLAND_BUFFERS_PER_CLIENT: usize = 512;
const MAX_WAYLAND_REGIONS_PER_CLIENT: usize = 256;
const MAX_WAYLAND_DECORATIONS_PER_CLIENT: usize = 128;
const MAX_WAYLAND_VIEWPORTS_PER_CLIENT: usize = 256;
const MAX_WAYLAND_POSITIONERS_PER_CLIENT: usize = 128;
const MAX_WAYLAND_OUTSTANDING_CONFIGURES: usize = 512;
const MAX_WAYLAND_TITLE_BYTES: usize = 256;
/// Tracked output, pointer or keyboard objects one client may hold at once.
const MAX_WAYLAND_RESOURCES_PER_CLIENT: usize = 8;
const MAX_WAYLAND_OUTPUT_RESOURCES: usize = 64;
const MAX_WAYLAND_POINTER_RESOURCES: usize = 64;
const MAX_WAYLAND_KEYBOARD_RESOURCES: usize = 64;
const MAX_WAYLAND_FRAME_CALLBACKS_PER_SURFACE: usize = 8;
const MAX_WAYLAND_DISPATCH_LOGS: usize = 16;
/// Per-callback identity lines are bounded like every other diagnostic here.
///
/// They were unbounded, so a client running at 60 Hz put 60 lines per second on
/// the debug transport for `done` alone. Every debugcon byte is a port write
/// that exits to the host, under one global lock held with interrupts disabled,
/// and the acceptance proof reads the same transport - so the frame evidence
/// was crowding out the window records the proof counts. The identity of an
/// individual callback mattered once, for the `Invalid new_id: 15` failure the
/// comment in `send_frame_callbacks` records; a bounded prefix keeps that
/// evidence for the case it was built for.
const MAX_WAYLAND_CALLBACK_ID_LOGS: usize = 32;
const MAX_WAYLAND_SLOW_TICK_LOGS: usize = 8;
const SLOW_WAYLAND_TICK_MS: u128 = 16;
// Coalesce high-rate pointer motion independently of display pacing. A
// Wayland client should not wait a full refresh period just to see the event;
// focus transitions and button/axis ordering still flush as before.
// timing(pace): cap pointer-motion deferral for compositor clients; buttons and axes flush before delivery.
const WAYLAND_POINTER_FRAME_INTERVAL: Duration = Duration::from_millis(4);
const WAYLAND_READINESS_TRANSIENT_FAILURE_LIMIT: usize = 8;
const WAYLAND_READINESS_RETRY_DELAY: Duration = Duration::from_millis(1);

static WAYLAND_DISPATCH_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
static WAYLAND_CALLBACK_ID_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
static WAYLAND_SLOW_TICK_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);
static WAYLAND_READINESS_WAKE_LOGGED: AtomicBool = AtomicBool::new(false);

fn take_callback_id_log_slot(counter: &AtomicUsize) -> bool {
    // The limit is lifetime-wide for both creation and completion. Once it
    // is reached, leave the counter untouched on the hot frame path.
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
            (used < MAX_WAYLAND_CALLBACK_ID_LOGS).then(|| used + 1)
        })
        .is_ok()
}

/// Observe the backend epoll descriptor without removing a client event.
/// The dispatch owner is the only consumer of the backend ready list.
fn observe_backend_readiness(fd: BorrowedFd<'_>, timeout_ms: i32) -> std::io::Result<bool> {
    let mut pollfd = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: the descriptor is borrowed and pollfd is one live entry.
    let count = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    if count < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if pollfd.revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EBADF));
    }
    if pollfd.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(pollfd.revents & libc::POLLIN != 0)
}

fn note_first_configure(surface: u32, serial: u32, ack: bool) {
    static SENT_LOGS: AtomicUsize = AtomicUsize::new(0);
    static ACK_LOGS: AtomicUsize = AtomicUsize::new(0);
    let (count, stage) = if ack { (&ACK_LOGS, "acked") } else { (&SENT_LOGS, "sent") };
    if count.fetch_add(1, Ordering::Relaxed) < 12 {
        crate::sys::debug_line(&format!("uiserver: xdg first configure {stage} surface={surface} serial={serial}"));
    }
}

fn transient_wayland_readiness_error(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::BrokenPipe | ErrorKind::TimedOut)
}

/// Every global this compositor advertises, in one place so tests exercise the
/// same set a client sees.
fn create_wayland_globals(handle: &DisplayHandle) {
    handle.create_global::<WaylandState, wl_compositor::WlCompositor, _>(6, ());
    handle.create_global::<WaylandState, wl_shm::WlShm, _>(1, ());
    handle.create_global::<WaylandState, wl_output::WlOutput, _>(4, ());
    handle.create_global::<WaylandState, wl_seat::WlSeat, _>(7, ());
    handle.create_global::<WaylandState, xdg_wm_base::XdgWmBase, _>(6, ());
    handle.create_global::<WaylandState, zxdg_decoration_manager_v1::ZxdgDecorationManagerV1, _>(
        1,
        (),
    );
    handle.create_global::<WaylandState, wl_subcompositor::WlSubcompositor, _>(1, ());
    handle.create_global::<WaylandState, wp_viewporter::WpViewporter, _>(1, ());
    handle.create_global::<WaylandState, wl_data_device_manager::WlDataDeviceManager, _>(3, ());
    // Version 3: format/modifier events only, no feedback objects. No
    // format is advertised because nothing is importable (dmabuf.rs).
    handle.create_global::<WaylandState, zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1, _>(3, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::wp::content_type::v1::server::wp_content_type_manager_v1::WpContentTypeManagerV1,
        _,
    >(1, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::wp::fractional_scale::v1::server::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1,
        _,
    >(1, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::wp::cursor_shape::v1::server::wp_cursor_shape_manager_v1::WpCursorShapeManagerV1,
        _,
    >(2, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::wp::single_pixel_buffer::v1::server::wp_single_pixel_buffer_manager_v1::WpSinglePixelBufferManagerV1,
        _,
    >(1, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::xdg::activation::v1::server::xdg_activation_v1::XdgActivationV1,
        _,
    >(1, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::wp::idle_inhibit::zv1::server::zwp_idle_inhibit_manager_v1::ZwpIdleInhibitManagerV1,
        _,
    >(1, ());
    handle.create_global::<
        WaylandState,
        wayland_protocols::ext::idle_notify::v1::server::ext_idle_notifier_v1::ExtIdleNotifierV1,
        _,
    >(2, ());
    handle.create_global::<WaylandState, zwp_text_input_manager_v3::ZwpTextInputManagerV3, _>(1, ());
}

fn post_protocol_error<I: Resource>(resource: &I, message: String) {
    diag_line(format!("uiserver: wayland protocol error: {message}"));
    resource.post_error(0_u32, message);
}

fn post_pool_resize_error(resource: &wl_shm_pool::WlShmPool, message: String) {
    diag_line(format!("uiserver: wayland protocol error: {message}"));
    // Match libwayland's WL_SHM_ERROR_INVALID_FD for pool resize.
    resource.post_error(wl_shm::Error::InvalidFd, message);
}

#[derive(Debug)]
pub(crate) struct VirglDmabufSpec {
    pub(crate) fd: std::os::fd::OwnedFd,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) stride_bytes: u32,
    pub(crate) pixel_format: u32,
    lease: Mutex<std::sync::Weak<VirglBufferLease>>,
}

impl VirglDmabufSpec {
    fn acquire_lease(&self, buffer: wl_buffer::WlBuffer) -> Arc<VirglBufferLease> {
        // Attachments are created by the Wayland owner. Reuse an existing lease
        // even when the same wl_buffer is attached to another surface.
        let mut active = self.lease.lock().unwrap();
        if let Some(lease) = active.upgrade() {
            return lease;
        }
        let lease = Arc::new(VirglBufferLease(buffer));
        *active = Arc::downgrade(&lease);
        lease
    }
}

thread_local! {
    // The UI owner takes every attach/scene/slot hold and retires it on this
    // thread. This is an outbound flush hint, not buffer lifetime authority.
    static VIRGL_RELEASE_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Debug)]
struct VirglBufferLease(wl_buffer::WlBuffer);

impl Drop for VirglBufferLease {
    fn drop(&mut self) {
        if self.0.is_alive() {
            self.0.release();
            VIRGL_RELEASE_PENDING.with(|pending| pending.set(true));
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct VirglSurfaceSnapshot {
    pub(crate) spec: Arc<VirglDmabufSpec>,
    pub(crate) source_rect: Rect,
    /// The final attachment, scene or in-flight slot sends `wl_buffer.release`.
    lease: Arc<VirglBufferLease>,
}

impl PartialEq for VirglSurfaceSnapshot {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.spec, &other.spec)
            && self.source_rect == other.source_rect
            && Arc::ptr_eq(&self.lease, &other.lease)
    }
}

impl Eq for VirglSurfaceSnapshot {}

#[derive(Clone, Debug)]
pub(crate) struct WaylandWindowSnapshot {
    pub(crate) surface_id: u32,
    pub(crate) title: String,
    pub(crate) frame: Rect,
    pub(crate) minimized: bool,
    pub(crate) server_decoration: bool,
    pub(crate) drag_icon: bool,
    /// `xdg_popup`: borderless, painted above its parent, never focused by click.
    pub(crate) popup: bool,
    /// The toplevel this one is a transient of (`xdg_toplevel.set_parent`), the
    /// Windows owner: the window is painted right above it, raised with it,
    /// hidden with it, and has no taskbar button of its own.
    pub(crate) parent_surface_id: Option<u32>,
    pub(crate) content_version: u64,
    pub(crate) damage: Rect,
    pub(crate) pixels: Arc<Vec<u32>>,
    pub(crate) virgl_dmabuf: Option<VirglSurfaceSnapshot>,
    pub(crate) has_alpha: bool,
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) stride_pixels: usize,
}

impl PartialEq for WaylandWindowSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.surface_id == other.surface_id
            && self.title == other.title
            && self.frame == other.frame
            && self.minimized == other.minimized
            && self.server_decoration == other.server_decoration
            && self.drag_icon == other.drag_icon
            && self.popup == other.popup
            && self.parent_surface_id == other.parent_surface_id
            && self.content_version == other.content_version
            && self.virgl_dmabuf == other.virgl_dmabuf
            && self.has_alpha == other.has_alpha
            && self.width == other.width
            && self.height == other.height
            && self.stride_pixels == other.stride_pixels
    }
}

impl Eq for WaylandWindowSnapshot {}

impl WaylandWindowSnapshot {
    /// Whether the window is listed in the taskbar.
    pub(crate) fn has_taskbar_slot(&self) -> bool {
        !self.drag_icon && !self.popup && self.parent_surface_id.is_none()
    }
}

/// The UI owner does not render while dispatching a Wayland turn. Return its
/// pixel aliases before applying completed patches, then replace every window
/// snapshot from the compositor before rendering again. Other readers retain
/// their own Arcs and still get ordinary copy-on-write isolation.
pub(crate) fn release_window_snapshot_pixels(windows: &mut [WaylandWindowSnapshot]) {
    static EMPTY: std::sync::OnceLock<Arc<Vec<u32>>> = std::sync::OnceLock::new();
    let empty = EMPTY.get_or_init(|| Arc::new(Vec::new()));
    for window in windows {
        window.pixels = Arc::clone(empty);
    }
}

/// Adapter from the scheduler to the patched backend's limited dispatch.
struct BackendSlices<'a> {
    backend: &'a mut Backend<WaylandState>,
    state: &'a mut WaylandState,
}

impl SliceDispatcher<ClientId> for BackendSlices<'_> {
    fn dispatch_slice(&mut self, client: &ClientId, max_requests: usize) -> std::io::Result<Slice> {
        let (dispatched, exhausted) =
            self.backend
                .dispatch_single_client_limited(self.state, client.clone(), max_requests)?;
        Ok(Slice {
            dispatched,
            exhausted,
        })
    }
}

struct BudgetedTurn {
    stats: dispatch_budget::TurnStats,
    failed: Vec<(ClientId, std::io::Error)>,
    ready: usize,
    ready_poll_failed: bool,
}

/// One bounded protocol turn: at most `MAX_WAYLAND_REQUESTS_PER_TURN`
/// requests, only from clients the backend reports readable (when
/// `socket_input`) or that already hold requeued requests.
fn dispatch_budgeted_turn(
    display: &mut Display<WaylandState>,
    state: &mut WaylandState,
    clients: &mut DispatchScheduler<ClientId>,
    socket_input: bool,
    ui_wake: &UiWakeSender,
) -> BudgetedTurn {
    if !socket_input && !clients.has_requeued() {
        return BudgetedTurn {
            stats: Default::default(),
            failed: Vec::new(),
            ready: 0,
            ready_poll_failed: false,
        };
    }
    let mut ready_poll_failed = false;
    let ready = if socket_input {
        match display.backend().ready_clients(MAX_WAYLAND_CLIENTS) {
            Ok(ready) => Some(ready),
            Err(err) => {
                // Readiness is unknown, not absent: visit every client (one
                // WouldBlock probe each) rather than strand a readable one.
                ready_poll_failed = true;
                diag_line(format!("uiserver: wayland readiness query failed: {err}"));
                None
            }
        }
    } else {
        Some(Vec::new())
    };
    let ready_count = ready.as_ref().map_or(0, Vec::len);
    let TurnOutcome { stats, failed } = clients.run_turn(
        &mut BackendSlices {
            backend: display.backend(),
            state,
        },
        ready.as_deref(),
        MAX_WAYLAND_REQUESTS_PER_TURN,
        MAX_WAYLAND_REQUESTS_PER_SLICE,
    );
    if clients.has_requeued() {
        // Return to the UI loop so input, presentation and callbacks run
        // between slices. Requeued requests are already in the backend's
        // memory, so no socket edge will announce them: the wake generation
        // makes the loop's next idle wait return immediately.
        ui_wake.signal();
    }
    BudgetedTurn {
        stats,
        failed,
        ready: ready_count,
        ready_poll_failed,
    }
}

pub(crate) struct WaylandCompositor {
    display: Display<WaylandState>,
    acceptor: WaylandAcceptor,
    /// Round-robin ring plus requeue set; see `dispatch_budget`.
    clients: DispatchScheduler<ClientId>,
    state: WaylandState,
    /// Signals the UI loop when a client's buffered requests need another
    /// turn without any socket edge.
    ui_wake: UiWakeSender,
    readiness: Option<WaylandReadiness>,
}

struct WaylandReadiness {
    rearm_sender: SyncSender<()>,
    edge: Arc<WaylandReadinessEdge>,
}

impl WaylandCompositor {
    pub(crate) fn initialize(
        display_width: u32,
        display_height: u32,
        ui_wake_sender: UiWakeSender,
    ) -> std::io::Result<Self> {
        let runtime_dir = current_runtime_dir();
        let socket_path = format!("{runtime_dir}/{WAYLAND_SOCKET_NAME}");
        let display = match Display::new() {
            Ok(display) => display,
            Err(err) => {
                return Err(std::io::Error::other(format!("Wayland display: {err}")));
            }
        };
        let listener = match bind_wayland_listener(runtime_dir.as_str(), socket_path.as_str()) {
            Ok(listener) => listener,
            Err(err) => {
                crate::sys::debug_line(&format!("uiserver: wayland bind path={socket_path}: {err}"));
                return Err(err);
            }
        };
        if let Err(err) = set_fd_nonblocking(listener.as_raw_fd()) {
            diag_line(format!(
                "uiserver: wayland listener nonblocking failed path={} err={err}",
                socket_path
            ));
            return Err(err);
        }
        let snapshot_waker = ui_wake_sender.clone();
        let requeue_waker = ui_wake_sender.clone();
        let acceptor = match start_wayland_acceptor(listener, ui_wake_sender) {
            Ok(acceptor) => acceptor,
            Err(err) => {
                diag_line(format!(
                    "uiserver: wayland accept worker start failed path={} err={err}",
                    socket_path
                ));
                return Err(err);
            }
        };
        let mut state = WaylandState::new(display_width, display_height);
        state.display_handle = Some(display.handle());
        state.snapshots.set_waker(snapshot_waker);
        create_wayland_globals(&display.handle());
        diag_line(format!(
            "uiserver: wayland compositor ready on {}/{}",
            runtime_dir, WAYLAND_SOCKET_NAME
        ));
        crate::sys::debug_line("uiserver: wayland compositor ready");

        Ok(Self {
            display,
            acceptor,
            clients: DispatchScheduler::new(),
            state,
            ui_wake: requeue_waker,
            readiness: None,
        })
    }

    pub(crate) fn attach_readiness_waker(
        &mut self,
        ui_wake_sender: UiWakeSender,
    ) -> std::io::Result<()> {
        if self.readiness.is_some() {
            return Err(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "Wayland readiness waiter already attached",
            ));
        }
        let poll_fd = self.display.backend().poll_fd().as_raw_fd();
        // SAFETY: `poll_fd` is the live epoll descriptor borrowed from `self.display`;
        // `F_DUPFD_CLOEXEC` only takes integers and returns a new descriptor (or -1).
        let duplicated = unsafe { libc::fcntl(poll_fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicated < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `duplicated` is a fresh descriptor returned by `fcntl` (checked
        // non-negative above) that nothing else owns, so `OwnedFd` owns and closes it
        // exactly once; it is independent of the display's own descriptor.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(duplicated) };
        let (rearm_sender, rearm_receiver) = sync_channel::<()>(1);
        let edge = Arc::new(WaylandReadinessEdge::new());
        let worker_edge = Arc::clone(&edge);
        spawn_ui_thread(UiThreadRole::Protocol, "wayland-readiness", move || {
            let mut consecutive_transient_failures = 0_usize;
            loop {
                match observe_backend_readiness(owned_fd.as_fd(), -1) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        if transient_wayland_readiness_error(err.kind())
                            && consecutive_transient_failures
                                < WAYLAND_READINESS_TRANSIENT_FAILURE_LIMIT
                        {
                            consecutive_transient_failures =
                                consecutive_transient_failures.saturating_add(1);
                            if consecutive_transient_failures == 1 {
                                diag_line(format!(
                                    "uiserver: Wayland readiness transient wait failure: {err}"
                                ));
                            }
                            // timing(backoff): bounded transient poll failures, then exit.
                            thread::sleep(WAYLAND_READINESS_RETRY_DELAY);
                            continue;
                        }
                        diag_line(format!("uiserver: Wayland readiness wait failed: {err}"));
                        std::process::exit(134);
                    }
                }
                consecutive_transient_failures = 0;
                // ORDERING: one-shot log latch; nothing depends on it, so the swap order is
                // irrelevant to correctness and AcqRel is simply the conservative form.
                if !WAYLAND_READINESS_WAKE_LOGGED.swap(true, Ordering::AcqRel) {
                    diag_line("uiserver: Wayland readiness wake observed");
                }
                worker_edge.publish();
                ui_wake_sender.signal();
                if rearm_receiver.recv().is_err() {
                    break;
                }
            }
        })?;
        self.readiness = Some(WaylandReadiness { rearm_sender, edge });
        diag_line("uiserver: Wayland readiness waiter ready");
        Ok(())
    }

    /// Whether an external edge authorizes a potentially consuming protocol
    /// turn. `wayland-server` documents `poll_fd()` as the dispatch authority;
    /// probing every UI turn would add empty nonblocking AF_UNIX reads and
    /// scheduler churn to the kernel-local socket path.
    pub(crate) fn has_pending_protocol_input(&self) -> bool {
        self.acceptor.has_pending()
            || self.state.snapshots_need_service()
            || self.has_socket_input()
            || self.clients.has_requeued()
    }

    pub(crate) fn next_snapshot_deadline(&self) -> Option<Instant> {
        self.state.snapshots.next_deadline()
    }

    fn has_socket_input(&self) -> bool {
        self.readiness.as_ref().is_some_and(|readiness| readiness.edge.pending())
    }

    pub(crate) fn tick(&mut self, windows: &mut [WaylandWindowSnapshot]) -> bool {
        let tick_started = Instant::now();
        let accept_started = tick_started;
        crate::note_wayland_step(crate::WAYLAND_STEP_ACCEPT);
        let mut accepted = 0_usize;
        while accepted < MAX_WAYLAND_CLIENT_ACCEPTS_PER_TICK {
            match self.acceptor.try_recv() {
                Ok(stream) => {
                    accepted = accepted.saturating_add(1);
                    if self.clients.len() >= MAX_WAYLAND_CLIENTS {
                        // Each client pins a descriptor and protocol state;
                        // shed the newcomer instead of exhausting the table
                        // that input, GPU and service IPC also draw from.
                        diag_line("uiserver: wayland client limit reached; connection closed");
                        continue;
                    }
                    match self
                        .display
                        .handle()
                        .insert_client(stream, Arc::new(WaylandClientState::default()))
                    {
                        Ok(client) => {
                            self.clients.insert(client.id());
                            diag_line("uiserver: wayland client accepted");
                            crate::sys::debug_line("uiserver: wayland client accepted");
                            self.state.dirty = true;
                        }
                        Err(err) => {
                            diag_line(format!("uiserver: wayland insert_client failed: {err}"));
                        }
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        // A burst can leave streams in the admission channel even when all
        // producer wake tokens were coalesced into the current turn.
        if accepted == MAX_WAYLAND_CLIENT_ACCEPTS_PER_TICK && self.acceptor.has_pending() {
            self.ui_wake.signal();
        }
        let accept_elapsed = accept_started.elapsed();
        // Apply finished client-buffer reads and fail the overdue ones before
        // dispatching new requests, so a completed commit's release and
        // configure precede the next request from the same client.
        let pixels_released = self.state.pump_snapshots(windows);

        let dispatch_started = Instant::now();
        crate::note_wayland_step(crate::WAYLAND_STEP_DISPATCH);
        // Accept and snapshot edges do not authorize AF_UNIX reads. Only the
        // backend's readiness edge, or a requeued client whose requests are
        // already in memory, does. Rearming the level-triggered backend after
        // this turn publishes another edge for any ready client the budget
        // left unvisited.
        let dispatch_permit = self.readiness.as_ref().and_then(|ready| ready.edge.claim());
        let turn = dispatch_budgeted_turn(
            &mut self.display,
            &mut self.state,
            &mut self.clients,
            dispatch_permit.is_some(),
            &self.ui_wake,
        );
        // Only acknowledge the specific edge this turn used. A publication
        // after a snapshot/callback-only turn's claim remains pending.
        if let Some(permit) = dispatch_permit {
            let ready = self.readiness.as_ref().expect("claimed Wayland readiness");
            if permit.acknowledge(|| ready.rearm_sender.try_send(())).is_err() {
                diag_line("uiserver: Wayland readiness rearm failed");
                std::process::exit(134);
            }
        }
        let dispatched_requests = turn.stats.dispatched;
        for (client_id, err) in turn.failed {
            self.state.cleanup_disconnected_client(&client_id);
            if WAYLAND_DISPATCH_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < MAX_WAYLAND_DISPATCH_LOGS
            {
                diag_line(format!("uiserver: wayland client dropped: {err}"));
            }
        }
        if ui_profile_enabled()
            && dispatched_requests > 0
            && WAYLAND_DISPATCH_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < MAX_WAYLAND_DISPATCH_LOGS
        {
            diag_line(format!("uiserver: wayland dispatched count={dispatched_requests}"));
            crate::sys::debug_line("uiserver: wayland dispatched");
        }
        let dispatch_elapsed = dispatch_started.elapsed();
        crate::profile::record_wayland_dispatch(crate::profile::WaylandDispatchSample {
            requests: turn.stats.dispatched,
            slices: turn.stats.slices,
            exhausted_slices: turn.stats.exhausted_slices,
            empty_slices: turn.stats.empty_slices,
            deferred: turn.stats.deferred,
            requeued: turn.stats.requeued,
            ready: turn.ready,
            ready_poll_failed: turn.ready_poll_failed,
            elapsed: dispatch_elapsed,
        });
        // Storage custody is settled by the dispatch that just copied it, so
        // this runs every tick rather than on a frame permit.
        let released = self.state.flush_buffer_releases();
        if released != 0 {
            let frame_seq = crate::loop_timing::current_frame_seq();
            if crate::loop_timing::frame_seq_is_sampled(frame_seq) {
                crate::sys::debug_line(&format!(
                    "uiserver: buffer storage released frame_seq={frame_seq} releases={released}"
                ));
            }
        }
        crate::note_wayland_step(crate::WAYLAND_STEP_POINTER_FLUSH);
        self.state.flush_pointer_motion(false);
        self.state.ime_repeat_tick(Instant::now());
        self.state.update_idle_notifications(Instant::now());
        crate::note_wayland_step(crate::WAYLAND_STEP_NONE);
        let tick_elapsed = tick_started.elapsed();
        if ui_profile_enabled()
            && tick_elapsed.as_millis() >= SLOW_WAYLAND_TICK_MS
            && WAYLAND_SLOW_TICK_LOG_COUNT.fetch_add(1, Ordering::Relaxed)
                < MAX_WAYLAND_SLOW_TICK_LOGS
        {
            diag_line(format!(
                "uiserver: wayland slow tick total_ms={} accept_ms={} accepted={} dispatch_ms={} dispatched={} clients={}",
                tick_elapsed.as_millis(),
                accept_elapsed.as_millis(),
                accepted,
                dispatch_elapsed.as_millis(),
                dispatched_requests,
                self.clients.len(),
            ));
        }
        // Returning pixel custody also requires refreshing AppState even if
        // a failed completion left the protocol metadata unchanged.
        self.state.take_dirty() || pixels_released
    }

    /// Consume one compositor-issued frame permit by sending the pending
    /// one-shot callbacks.
    pub(crate) fn consume_frame_callback_permit(&mut self) {
        crate::note_wayland_step(crate::WAYLAND_STEP_SEND_CALLBACKS);
        self.state.send_frame_callbacks();
        crate::note_wayland_step(crate::WAYLAND_STEP_NONE);
    }

    pub(crate) fn has_queued_render_releases(&self) -> bool {
        VIRGL_RELEASE_PENDING.with(std::cell::Cell::get)
    }

    pub(crate) fn flush_clients(&mut self) {
        VIRGL_RELEASE_PENDING.with(|pending| pending.set(false));
        if let Err(err) = self.display.flush_clients() {
            diag_line(format!("uiserver: wayland flush failed: {err}"));
        }
    }

    pub(crate) fn pending_frame_callback_work(&self, collect_geometry: bool) -> Option<Rect> {
        self.state.pending_frame_callback_work(collect_geometry)
    }

    /// Earliest compositor-side input timer: the batched pointer motion flush
    /// or the held-key repeat of the input method.
    pub(crate) fn next_input_timer(&self) -> Option<Instant> {
        let pointer = self
            .state
            .pointer_motion_pending
            .then_some(self.state.next_pointer_motion_flush);
        [pointer, self.state.next_ime_repeat()]
            .into_iter()
            .flatten()
            .min()
    }

    pub(crate) fn window_snapshots(&self) -> Vec<WaylandWindowSnapshot> {
        self.state.window_snapshots()
    }

    /// Tell the compositor how many non-Wayland windows are already placed, so
    /// new Wayland windows continue the shared cascade.
    pub(crate) fn set_window_cascade_base(&mut self, windows: usize) {
        self.state.cascade_base = windows;
    }

    pub(crate) fn clear_window_damage(&mut self) {
        self.state.clear_window_damage();
    }

    /// UI policy resolves console occlusion and chrome before Wayland routing.
    pub(crate) fn set_pointer_target(&mut self, surface_id: Option<u32>) {
        if surface_id.is_none()
            && self.state.pointer_target.is_none()
            && self.state.pointer_focus.is_none()
        {
            return;
        }
        self.state.pointer_target = surface_id;
        if !self.state.pointer_button_down {
            let hit = self
                .state
                .hit_test_pointer(self.state.pointer_x, self.state.pointer_y);
            self.state.update_pointer_focus(hit);
        }
    }

    pub(crate) fn pointer_motion(&mut self, x: u32, y: u32) {
        self.state.note_input_activity();
        self.state.pointer_motion(x, y);
    }

    pub(crate) fn pointer_button(&mut self, button: u32, pressed: bool) -> bool {
        self.state.note_input_activity();
        self.state.pointer_button(button, pressed)
    }

    pub(crate) fn pointer_scroll(&mut self, vertical: i32, horizontal: i32) -> bool {
        self.state.note_input_activity();
        self.state.pointer_scroll(vertical, horizontal)
    }

    pub(crate) fn set_keyboard_target(&mut self, surface_id: Option<u32>) {
        if surface_id.is_none() && self.state.keyboard_focus.is_none() {
            return;
        }
        let focus = surface_id.and_then(|id| {
            let shared = self.state.find_surface_by_id(id)?;
            let surface = shared.lock().ok()?;
            if surface.minimized || surface.width == 0 || surface.height == 0 {
                return None;
            }
            Some(KeyboardFocus {
                surface: surface.resource.clone()?,
                client_id: surface.client_id.clone()?,
            })
        });
        self.state.set_keyboard_focus(focus);
    }

    pub(crate) fn keyboard_input(&mut self, event: InputEvent) -> bool {
        self.state.note_input_activity();
        self.state.keyboard_input(event)
    }

    pub(crate) fn focus_surface(&mut self, surface_id: u32) -> bool {
        self.state.focus_surface(surface_id)
    }

    pub(crate) fn move_surface(&mut self, surface_id: u32, x: usize, y: usize) -> bool {
        self.state.move_surface(surface_id, x, y)
    }

    pub(crate) fn resize_surface_with_edge(
        &mut self,
        surface_id: u32,
        frame: Rect,
        edge: Option<ResizeEdge>,
    ) -> bool {
        self.state.resize_surface(surface_id, frame, edge)
    }

    pub(crate) fn begin_surface_resize(&mut self, surface_id: u32, edge: ResizeEdge) -> bool {
        self.state.begin_surface_resize(surface_id, edge)
    }

    pub(crate) fn end_surface_resize(&mut self, surface_id: u32) -> bool {
        self.state.end_surface_resize(surface_id)
    }

    pub(crate) fn surface_size_limits(&self, surface_id: u32) -> ((usize, usize), (usize, usize)) {
        self.state.surface_size_limits(surface_id)
    }

    pub(crate) fn take_dirty(&mut self) -> bool {
        self.state.take_dirty()
    }

    pub(crate) fn set_surface_minimized(&mut self, surface_id: u32, minimized: bool) -> bool {
        self.state.set_surface_minimized(surface_id, minimized)
    }

    /// Toggle the surface's maximized state. The first call snapshots the
    /// current frame and resizes it to fill the desktop region; the second
    /// call restores the snapshot.
    pub(crate) fn toggle_surface_maximized(&mut self, surface_id: u32) -> bool {
        self.state.toggle_surface_maximized(surface_id)
    }

    pub(crate) fn close_surface(&mut self, surface_id: u32) -> bool {
        self.state.close_surface(surface_id)
    }

    pub(crate) fn clear_focus(&mut self) {
        self.state.clear_focus();
    }

    /// Dynamically updates the Wayland output scale and re-notifies clients.
    pub(crate) fn set_output_scale(&mut self, output_scale: i32) -> bool {
        let changed = self.state.set_output_scale(output_scale);
        if changed {
            let _ = self.display.flush_clients();
        }
        changed
    }
}

#[cfg(test)]
fn copy_wayland_bgra_row(src: &[u8], dst: &mut [u32], has_alpha: bool) -> bool {
    // SAFETY: MaybeUninit<u32> has the same layout as u32, and the row helper
    // either rejects the layout without writing or initializes every slot.
    let dst = unsafe {
        std::slice::from_raw_parts_mut(
            dst.as_mut_ptr().cast::<std::mem::MaybeUninit<u32>>(),
            dst.len(),
        )
    };
    copy_wayland_bgra_row_uninit(src, dst, has_alpha)
}

/// Decode directly into uninitialized owned storage. ARGB8888 already has
/// RustOS' native little-endian layout; XRGB8888 combines the copy and alpha
/// normalization in one pass, without clearing or rereading the destination.
fn copy_wayland_bgra_row_uninit(
    src: &[u8],
    dst: &mut [std::mem::MaybeUninit<u32>],
    has_alpha: bool,
) -> bool {
    if dst.len().checked_mul(4) != Some(src.len()) {
        return false;
    }
    if has_alpha {
        // SAFETY: the slices are disjoint and the exact byte length was
        // checked above. This initializes every destination slot.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr().cast::<u8>(), src.len());
        }
    } else {
        for (bytes, pixel) in src.chunks_exact(4).zip(dst.iter_mut()) {
            pixel.write(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0xff00_0000);
        }
    }
    true
}

fn set_fd_nonblocking(fd: i32) -> std::io::Result<()> {
    // SAFETY: `F_GETFL` takes only the descriptor integer; a bad `fd` yields EBADF.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `F_SETFL` takes integer arguments only; flags come from the F_GETFL
    // above, so no other status flag is altered.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The session directory the compositor socket lives in. runtimed hands every
/// launch an `XDG_RUNTIME_DIR` derived from the launch uid with the same
/// `RuntimeDir`; when it is absent or unsafe this derives it from this
/// process's own uid, so the clients (same uid, same derivation) still agree.
fn current_runtime_dir() -> String {
    // SAFETY: `getuid` takes no arguments, touches no memory and cannot fail.
    let uid = unsafe { libc::getuid() };
    runtime_dir_from(std::env::var("XDG_RUNTIME_DIR").ok(), uid)
}

fn runtime_dir_from(advertised: Option<String>, uid: u32) -> String {
    advertised
        .filter(|value| safe_runtime_dir(value.as_str()))
        .unwrap_or_else(|| RuntimeDir(uid).to_string())
}

fn bind_wayland_listener(runtime_dir: &str, socket_path: &str) -> std::io::Result<UnixListener> {
    // The session directory is normally pre-created by vfsd. Do not ask to
    // mutate its parent (which is intentionally not writable by the user).
    match fs::metadata(runtime_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR)),
        Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir_all(runtime_dir)?,
        Err(err) => return Err(err),
    }
    match bind_nonblocking_unix_listener(socket_path) {
        Ok(listener) => Ok(listener),
        Err(err) if err.kind() == ErrorKind::AddrInUse => {
            if stale_wayland_socket(runtime_dir, socket_path)? {
                fs::remove_file(socket_path)?;
                bind_nonblocking_unix_listener(socket_path)
            } else {
                Err(err)
            }
        }
        Err(err) => Err(err),
    }
}

fn bind_nonblocking_unix_listener(socket_path: &str) -> std::io::Result<UnixListener> {
    // SAFETY: `socket` takes only integer arguments; the result is checked for failure
    // below and owned by this function until it is closed on error or moved into
    // the UnixListener.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let result = (|| {
        let path = CString::new(socket_path)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let path_bytes = path.as_bytes_with_nul();
        // SAFETY: `sockaddr_un` is a plain C struct of integers and a byte array, for
        // which the all-zero bit pattern is valid.
        let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if path_bytes.len() > addr.sun_path.len() {
            return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        for (index, byte) in path_bytes.iter().enumerate() {
            addr.sun_path[index] = *byte as libc::c_char;
        }

        // SAFETY: `addr` is a live, zero-initialized `sockaddr_un` with a path that was
        // length-checked, and the length passed is exactly its size; `fd` is a valid
        // socket owned by this function.
        //
        // The compositor is a service principal (uid 0) while Wayland clients
        // are desktop sessions (uid 1000), and `connect` needs write permission
        // on the socket inode. `bind` creates it as `0777 & ~umask`, so a
        // default `022` would leave it connectable only by its owner. The
        // `0700` session directory is the access boundary; make the socket
        // `0666` for the duration of the bind and restore the umask after.
        // SAFETY: `umask` takes an integer and cannot fail.
        let previous_umask = unsafe { libc::umask(0o111) };
        let bind_rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        // SAFETY: restores the value `umask` returned above.
        unsafe { libc::umask(previous_umask) };
        if bind_rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `listen` takes the live socket `fd` and an integer backlog.
        if unsafe { libc::listen(fd, 16) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })();

    if let Err(err) = result {
        // SAFETY: `fd` is still exclusively owned here (it was only borrowed by the
        // closure above); closing it once on the error path cannot double-close.
        let _ = unsafe { libc::close(fd) };
        return Err(err);
    }
    // SAFETY: `fd` is a valid, bound, listening socket whose only owner is this
    // function (the error path closed and returned), so the UnixListener takes
    // sole ownership and closes it exactly once.
    Ok(unsafe { UnixListener::from_raw_fd(fd) })
}

fn stale_wayland_socket(runtime_dir: &str, socket_path: &str) -> std::io::Result<bool> {
    let socket = Path::new(socket_path);
    let runtime = Path::new(runtime_dir);
    if !socket.starts_with(runtime) {
        return Ok(false);
    }
    if !fs::symlink_metadata(socket_path)
        .map(|metadata| metadata.file_type().is_socket())
        .unwrap_or(false)
    {
        return Ok(false);
    }

    match UnixStream::connect(socket_path) {
        Ok(_) => Ok(false),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound | ErrorKind::ConnectionReset
            ) =>
        {
            Ok(true)
        }
        Err(err) => Err(err),
    }
}

fn safe_runtime_dir(value: &str) -> bool {
    let path = Path::new(value);
    !value.is_empty()
        && value.len() < 108 - WAYLAND_SOCKET_NAME.len()
        && path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                Component::RootDir | Component::Normal(_) | Component::Prefix(_)
            )
        })
}

fn checked_wayland_pixel_count(width: usize, height: usize) -> Option<usize> {
    if width == 0
        || height == 0
        || width > MAX_WAYLAND_BUFFER_DIMENSION
        || height > MAX_WAYLAND_BUFFER_DIMENSION
    {
        return None;
    }
    let pixels = width.checked_mul(height)?;
    if pixels > MAX_WAYLAND_BUFFER_PIXELS {
        return None;
    }
    Some(pixels)
}

fn wayland_nonnegative_i32(value: i32) -> Option<usize> {
    if value < 0 {
        return None;
    }
    usize::try_from(value).ok()
}

/// Whether a surface may retain `incoming_pixels` given what every other
/// surface already holds.
fn surface_pixel_budget_allows(other_surfaces_pixels: usize, incoming_pixels: usize) -> bool {
    other_surfaces_pixels
        .checked_add(incoming_pixels)
        .is_some_and(|total| total <= MAX_WAYLAND_TOTAL_SURFACE_PIXELS)
}

fn valid_wayland_pool_resize(current_size: usize, new_size: usize) -> bool {
    new_size >= current_size && new_size <= MAX_WAYLAND_SHM_POOL_BYTES
}

fn validate_wayland_buffer_layout(
    offset: usize,
    width: usize,
    height: usize,
    stride: usize,
    pool_len: usize,
) -> Option<usize> {
    let _ = checked_wayland_pixel_count(width, height)?;
    let width_bytes = width.checked_mul(4)?;
    if stride < width_bytes || stride > MAX_WAYLAND_SHM_POOL_BYTES {
        return None;
    }
    let required = stride.checked_mul(height)?;
    if required > MAX_WAYLAND_SHM_POOL_BYTES {
        return None;
    }
    let end = offset.checked_add(required)?;
    if end > pool_len {
        return None;
    }
    Some(required)
}

fn surface_damage_rect(x: i32, y: i32, width: i32, height: i32) -> Option<Rect> {
    if width <= 0 || height <= 0 {
        return None;
    }

    let x0 = x.max(0) as usize;
    let y0 = y.max(0) as usize;
    let x1 = i64::from(x)
        .saturating_add(i64::from(width))
        .max(0)
        .min(MAX_WAYLAND_BUFFER_DIMENSION as i64) as usize;
    let y1 = i64::from(y)
        .saturating_add(i64::from(height))
        .max(0)
        .min(MAX_WAYLAND_BUFFER_DIMENSION as i64) as usize;
    if x0 >= x1 || y0 >= y1 {
        return None;
    }

    Some(Rect {
        x: x0,
        y: y0,
        width: x1 - x0,
        height: y1 - y0,
    })
}

fn scale_damage_rect(damage: Rect, scale: usize) -> Rect {
    if damage.is_empty() || scale <= 1 {
        return damage;
    }
    Rect {
        x: damage.x.saturating_mul(scale),
        y: damage.y.saturating_mul(scale),
        width: damage.width.saturating_mul(scale),
        height: damage.height.saturating_mul(scale),
    }
}

fn linux_pointer_button_code(button: u32) -> Option<u32> {
    Some(match button {
        crate::sys::POINTER_BUTTON_LEFT => LINUX_BTN_LEFT,
        crate::sys::POINTER_BUTTON_RIGHT => LINUX_BTN_RIGHT,
        crate::sys::POINTER_BUTTON_MIDDLE => LINUX_BTN_MIDDLE,
        crate::sys::POINTER_BUTTON_X1 => LINUX_BTN_SIDE,
        crate::sys::POINTER_BUTTON_X2 => LINUX_BTN_EXTRA,
        _ => return None,
    })
}

impl WaylandState {
    fn pointer_button(&mut self, button: u32, pressed: bool) -> bool {
        let Some(linux_button) = linux_pointer_button_code(button) else {
            return false;
        };
        let is_left = button == crate::sys::POINTER_BUTTON_LEFT;

        if pressed {
            let hit = self.hit_test_pointer(self.pointer_x, self.pointer_y);
            self.dismiss_popup_grabs_for_press(hit.as_ref().map(|hit| &hit.client_id));
            let Some(hit) = hit else {
                return false;
            };
            // A popup keeps keyboard focus with its parent unless it grabbed it.
            let hit_popup = hit
                .surface
                .data::<SurfaceData>()
                .is_some_and(|data| Self::is_popup(&data.shared));
            if !hit_popup {
                self.bring_surface_to_front(hit.surface.id().clone());
                self.set_keyboard_focus(Some(KeyboardFocus {
                    surface: hit.surface.clone(),
                    client_id: hit.client_id.clone(),
                }));
            }
            self.update_pointer_focus(Some(hit));
            if is_left {
                self.pointer_button_down = true;
            }
            self.mark_dirty();
        } else if is_left && self.moving_surface.take().is_some() {
            self.pointer_button_down = false;
            self.pointer_grab_serial = None;
            let hit = self.hit_test_pointer(self.pointer_x, self.pointer_y);
            self.update_pointer_focus(hit);
            return true;
        } else if is_left && self.resizing_surface.is_some() {
            let grab = self.resizing_surface.take().expect("checked");
            self.pointer_button_down = false;
            self.pointer_grab_serial = None;
            self.end_surface_resize(grab.surface_id);
            let hit = self.hit_test_pointer(self.pointer_x, self.pointer_y);
            self.update_pointer_focus(hit);
            return true;
        } else if is_left && self.drag.is_some() {
            self.pointer_button_down = false;
            self.pointer_grab_serial = None;
            self.drop_drag();
            let hit = self.hit_test_pointer(self.pointer_x, self.pointer_y);
            self.update_pointer_focus(hit);
            return true;
        } else if is_left {
            if !self.pointer_button_down {
                return false;
            }
            self.pointer_button_down = false;
        }
        // Preserve Wayland input ordering: the latest coalesced coordinates
        // must be visible to the client before the button transition.
        self.flush_pointer_motion(true);

        let Some(focus) = self.pointer_focus.as_ref() else {
            return false;
        };
        let client_id = focus.client_id.clone();
        let serial = self.next_configure_serial();
        let time = self.event_time_ms();
        self.record_input_serial(serial, client_id.clone());
        if is_left {
            self.pointer_grab_serial = if pressed { Some(serial) } else { None };
        }
        let state = if pressed {
            wl_pointer::ButtonState::Pressed
        } else {
            wl_pointer::ButtonState::Released
        };
        for pointer in self
            .pointer_resources
            .iter()
            .filter(|pointer| pointer.client_id == client_id)
        {
            pointer.resource.button(serial, time, linux_button, state);
            if pointer.resource.version() >= 5 {
                pointer.resource.frame();
            }
        }
        true
    }

    fn pointer_scroll(&mut self, vertical: i32, horizontal: i32) -> bool {
        if vertical == 0 && horizontal == 0 {
            return false;
        }
        self.flush_pointer_motion(true);
        let Some(focus) = self.pointer_focus.as_ref() else {
            return false;
        };
        let client_id = focus.client_id.clone();
        let time = self.event_time_ms();
        let mut emitted = false;
        for pointer in self
            .pointer_resources
            .iter()
            .filter(|pointer| pointer.client_id == client_id)
        {
            emitted = true;
            if pointer.resource.version() >= 5 {
                pointer.resource.axis_source(wl_pointer::AxisSource::Wheel);
            }
            if vertical != 0 {
                // Linux evdev REL_WHEEL > 0 means scrolling up; Wayland vertical axis
                // follows surface coordinates where negative values scroll up.
                let value = -f64::from(vertical) * WAYLAND_AXIS_PIXELS_PER_STEP;
                if pointer.resource.version() >= 5 {
                    pointer
                        .resource
                        .axis_discrete(wl_pointer::Axis::VerticalScroll, -vertical);
                }
                pointer
                    .resource
                    .axis(time, wl_pointer::Axis::VerticalScroll, value);
            }
            if horizontal != 0 {
                let value = f64::from(horizontal) * WAYLAND_AXIS_PIXELS_PER_STEP;
                if pointer.resource.version() >= 5 {
                    pointer
                        .resource
                        .axis_discrete(wl_pointer::Axis::HorizontalScroll, horizontal);
                }
                pointer
                    .resource
                    .axis(time, wl_pointer::Axis::HorizontalScroll, value);
            }
            if pointer.resource.version() >= 5 {
                pointer.resource.frame();
            }
        }
        emitted
    }
}

/// Per-client live-object counters. The protocol backend caps neither object
/// count nor pinned descriptors, so a client that never destroys what it
/// creates would otherwise grow compositor memory and the shared fd table
/// without bound.
#[derive(Debug, Default)]
struct WaylandClientState {
    shm_pools: Arc<AtomicUsize>,
    buffers: Arc<AtomicUsize>,
    regions: Arc<AtomicUsize>,
    decorations: Arc<AtomicUsize>,
    viewports: Arc<AtomicUsize>,
    positioners: Arc<AtomicUsize>,
    data_sources: Arc<AtomicUsize>,
    data_devices: Arc<AtomicUsize>,
    data_offers: Arc<AtomicUsize>,
    dmabuf_params: Arc<AtomicUsize>,
}

impl ClientData for WaylandClientState {}

/// Process-wide count of pinned shm pool descriptors (see
/// `MAX_WAYLAND_SHM_POOLS_TOTAL`).
static LIVE_SHM_POOLS: AtomicUsize = AtomicUsize::new(0);

/// RAII admission ticket for one counted client object. The counters are
/// released when the object's user data (or the state it is embedded in) is
/// dropped, so destroy, client disconnect and error paths release exactly once.
struct LiveObjectTicket {
    per_client: Arc<AtomicUsize>,
    global: Option<&'static AtomicUsize>,
}

impl LiveObjectTicket {
    /// Admit one object against `per_client_limit` and, when given, a
    /// process-wide `global` counter. Returns `None` when a limit is reached.
    fn admit(
        per_client: &Arc<AtomicUsize>,
        per_client_limit: usize,
        global: Option<(&'static AtomicUsize, usize)>,
    ) -> Option<Self> {
        // ORDERING: Relaxed - the counters are independent admission counts;
        // they publish no other memory and every update is a single RMW.
        if per_client.fetch_add(1, Ordering::Relaxed) >= per_client_limit {
            per_client.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        if let Some((total, limit)) = global {
            if total.fetch_add(1, Ordering::Relaxed) >= limit {
                total.fetch_sub(1, Ordering::Relaxed);
                per_client.fetch_sub(1, Ordering::Relaxed);
                return None;
            }
        }
        Some(Self {
            per_client: Arc::clone(per_client),
            global: global.map(|(total, _)| total),
        })
    }
}

impl Drop for LiveObjectTicket {
    fn drop(&mut self) {
        // ORDERING: Relaxed, paired with the admission increments above.
        self.per_client.fetch_sub(1, Ordering::Relaxed);
        if let Some(total) = self.global {
            total.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy)]
struct WaylandResizeGrab {
    surface_id: u32,
    edge: ResizeEdge,
    start_x: u32,
    start_y: u32,
    start_frame: Rect,
}

#[derive(Clone, Copy)]
struct ResizeAnchor {
    anchor_right: bool,
    anchor_bottom: bool,
    right_edge: usize,
    bottom_edge: usize,
}

struct WaylandState {
    display_width: u32,
    display_height: u32,
    output_scale: i32,
    next_serial: u32,
    /// Next compositor-unique surface identity. Protocol object ids are
    /// per-client, so two clients routinely own the same `wl_surface` id.
    next_surface_id: u32,
    /// Windows that belong to other owners (console sessions) and occupy the
    /// first cascade slots.
    cascade_base: usize,
    started_at: Instant,
    surfaces: Vec<SurfaceData>,
    output_resources: Vec<OutputResource>,
    pointer_resources: Vec<PointerResource>,
    keyboard_resources: Vec<KeyboardResource>,
    /// `zwp_text_input_v3` objects and the compositor's built-in input method.
    text_inputs: Vec<text_input::TextInputEntry>,
    ime: text_input::ImeState,
    /// Handle used to create server-initiated objects (clipboard offers).
    display_handle: Option<DisplayHandle>,
    data_devices: Vec<DataDeviceResource>,
    selection: Option<Selection>,
    selection_epoch: u64,
    selection_serial: Option<u32>,
    input_serials: Vec<(u32, ClientId)>,
    pointer_grab_serial: Option<u32>,
    drag: Option<DragState>,
    moving_surface: Option<(u32, i64, i64)>,
    resizing_surface: Option<WaylandResizeGrab>,
    pointer_focus: Option<PointerFocus>,
    pointer_target: Option<u32>,
    keyboard_focus: Option<KeyboardFocus>,
    /// Shared `wl_keyboard.keymap` file, created on the first seat bind.
    keymap: Option<keyboard::KeymapFile>,
    /// `(depressed, locked)` XKB modifier masks last announced to clients.
    keyboard_mods: (u32, u32),
    /// Remaining keyboard delivery lines to log (bounded diagnostics).
    keyboard_diag_budget: u8,
    pointer_x: u32,
    pointer_y: u32,
    pointer_button_down: bool,
    pointer_motion_pending: bool,
    next_pointer_motion_flush: Instant,
    last_input_activity: Instant,
    cursor_shape: u32,
    next_activation_token_seq: u64,
    activation_tokens: VecDeque<extensions::StoredActivationToken>,
    idle_notifications: Vec<extensions::IdleNotificationEntry>,
    idle_inhibitors: Vec<extensions::IdleInhibitorEntry>,
    dirty: bool,
    callback_profile_started: Instant,
    callback_profile_count: u64,
    callback_profile_wait_micros: u64,
    callback_profile_max_wait_micros: u64,
    /// Callback `done` to the same surface's next `frame` request.
    client_frame_profile_count: u64,
    client_frame_profile_micros: u64,
    client_frame_profile_max_micros: u64,
    client_frame_profile_late: u64,
    buffer_copy_profile_count: u64,
    buffer_copy_profile_bytes: u64,
    buffer_copy_profile_micros: u64,
    buffer_copy_profile_max_micros: u64,
    /// Off-thread, budgeted client-buffer reads (`wayland/snapshot.rs`).
    snapshots: SnapshotService,
}

#[derive(Clone)]
struct SurfaceData {
    shared: Arc<Mutex<WaylandSurfaceState>>,
}

#[derive(Clone)]
struct PointerResource {
    resource: wl_pointer::WlPointer,
    client_id: ClientId,
}

#[derive(Clone)]
struct OutputResource {
    resource: wl_output::WlOutput,
    client_id: ClientId,
}

#[derive(Clone)]
struct KeyboardResource {
    resource: wl_keyboard::WlKeyboard,
    client_id: ClientId,
}

#[derive(Clone)]
struct PointerHit {
    surface: wl_surface::WlSurface,
    client_id: ClientId,
    surface_x: f64,
    surface_y: f64,
}

#[derive(Clone)]
struct PointerFocus {
    surface: wl_surface::WlSurface,
    client_id: ClientId,
    surface_x: f64,
    surface_y: f64,
}

#[derive(Clone)]
struct KeyboardFocus {
    surface: wl_surface::WlSurface,
    client_id: ClientId,
}

impl PointerFocus {
    fn from_hit(hit: PointerHit) -> Self {
        Self {
            surface: hit.surface,
            client_id: hit.client_id,
            surface_x: hit.surface_x,
            surface_y: hit.surface_y,
        }
    }
}

#[derive(Default)]
struct WaylandSurfaceState {
    /// Compositor-unique identity; the key every external caller (focus,
    /// move, close) uses. Never a protocol object id, which is per-client.
    surface_id: u32,
    title: String,
    frame: Rect,
    minimized: bool,
    maximized: bool,
    fullscreen: bool,
    resizing: bool,
    /// `Some(frame)` while the surface is currently maximized; storing the
    /// pre-maximize frame lets the next maximize click restore it.
    pre_maximize_frame: Option<Rect>,
    pre_fullscreen_frame: Option<Rect>,
    /// Client-declared logical limits converted to physical output pixels; `0` = unbounded.
    min_size: (usize, usize),
    max_size: (usize, usize),
    /// Configure serial of an active resize/maximize/fullscreen transition not yet acked.
    pending_configure_geometry_serial: Option<u32>,
    /// Anchored opposite edges while resizing from left and/or top edges.
    resize_anchor: Option<ResizeAnchor>,
    resource: Option<wl_surface::WlSurface>,
    client_id: Option<ClientId>,
    xdg_surface: Option<xdg_surface::XdgSurface>,
    toplevel: Option<xdg_toplevel::XdgToplevel>,
    popup: Option<PopupState>,
    subsurface: Option<SubsurfaceState>,
    decoration: Option<zxdg_toplevel_decoration_v1::ZxdgToplevelDecorationV1>,
    decoration_requested_server: bool,
    decoration_ack_server: bool,
    decoration_server: bool,
    /// `xdg_toplevel.set_parent`: the toplevel this one is a transient of.
    parent_surface_id: Option<u32>,
    /// The transient has been placed over its parent (done once, when it first
    /// maps).
    placed_over_parent: bool,
    /// Center of the parent the transient was placed on. Every later buffer
    /// size keeps this center (the first commit of a Wine popup is not its
    /// final size), until the user moves or resizes the dialog.
    parent_center: Option<(usize, usize)>,
    decoration_configures: Vec<(u32, bool)>,
    pending_buffer: Option<Option<BufferAttachment>>,
    current_buffer: Option<BufferData>,
    /// Pending `wl_surface.damage` in surface-local logical coordinates.
    pending_surface_damage: Rect,
    /// Pending `wl_surface.damage_buffer` in buffer pixel coordinates.
    pending_buffer_damage: Rect,
    last_damage: Rect,
    pending_callbacks: Vec<PendingFrameCallback>,
    /// When this surface's last frame callback was answered. The next
    /// `wl_surface.frame` request measures the client's frame production time.
    last_frame_done_at: Option<Instant>,
    pending_buffer_releases: Vec<wl_buffer::WlBuffer>,
    /// The commit whose pixels are being read off-thread, and the one queued
    /// behind it (`wayland/commit.rs`).
    commit: CommitSlot,
    pixels: Arc<Vec<u32>>,
    original_pixels: Arc<Vec<u32>>,
    original_width: usize,
    original_height: usize,
    pending_buffer_mapping: BufferMapping,
    buffer_mapping: BufferMapping,
    width: usize,
    height: usize,
    stride_pixels: usize,
    buffer_opaque: bool,
    virgl_dmabuf: Option<VirglSurfaceSnapshot>,
    content_version: u64,
    role_assigned: bool,
    /// The surface was once a `wl_subsurface`. Destroying the role object keeps
    /// the role, so the same surface may be made a subsurface again.
    subsurface_role: bool,
    drag_icon_role: bool,
    /// `wl_pointer.set_cursor` surface: never a window, never focusable.
    cursor_role: bool,
    drag_icon_active: bool,
    drag_icon_offset_x: i64,
    drag_icon_offset_y: i64,
    pending_offset: (i32, i32),
    needs_initial_configure: bool,
    configured_serial: u32,
    acknowledged_serial: u32,
    /// Recently sent, not yet superseded configure serials. A client may
    /// legitimately acknowledge any of them (it can ack an earlier configure
    /// after a later one is already on the wire); only unknown serials are a
    /// protocol error.
    outstanding_configures: Vec<u32>,
    on_output: bool,
    alive: bool,
    /// `wp_viewport` bound to this surface, at most one.
    viewport_resource: Option<wp_viewport::WpViewport>,
    /// Double-buffered viewport: requests write `pending`, commit promotes it.
    pending_viewport: ViewportState,
    viewport: ViewportState,
    content_type_constructed: bool,
    content_type: u32,
    fractional_scale_constructed: bool,
}

impl WaylandSurfaceState {
    fn has_serviceable_frame_callbacks(&self) -> bool {
        self.alive && !self.minimized && !self.pending_callbacks.is_empty()
    }

    fn has_committed_content(&self) -> bool {
        self.width != 0
            && self.height != 0
            && (!self.pixels.is_empty() || self.virgl_dmabuf.is_some())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BufferMapping {
    transform: u32,
    scale: usize,
}

impl Default for BufferMapping {
    fn default() -> Self {
        Self {
            transform: 0,
            scale: 1,
        }
    }
}

#[derive(Clone)]
struct BufferAttachment {
    resource: wl_buffer::WlBuffer,
    data: BufferData,
}

#[derive(Clone)]
struct BufferData {
    shared: Arc<WaylandBufferState>,
}

struct WaylandBufferState {
    pool: Option<Arc<Mutex<WaylandShmPoolState>>>,
    solid_pixel: Option<u32>,
    offset: usize,
    width: usize,
    height: usize,
    stride: usize,
    has_alpha: bool,
    /// Imported from an app DMA-BUF capability (proof markers only).
    app_dmabuf: bool,
    /// Zero-copy DVM virtio-gpu PRIME DMA-BUF exported on `renderD128`.
    virgl_dmabuf: Option<Arc<VirglDmabufSpec>>,
    /// Released when the last reference to this buffer goes away.
    _ticket: LiveObjectTicket,
}

#[derive(Clone)]
struct ShmPoolData {
    shared: Arc<Mutex<WaylandShmPoolState>>,
}

struct WaylandShmPoolState {
    len: usize,
    /// Shared by buffers after pool destruction; never mapped into uiserver.
    /// Reference-counted so a snapshot job that is mid-`pread` keeps the
    /// descriptor open: a closed-and-reused fd number must never be read.
    fd: Arc<OwnedFd>,
    /// Held while the descriptor is open, which outlives the pool object while
    /// any buffer still references it.
    _ticket: LiveObjectTicket,
}

struct RegionData {
    _ticket: LiveObjectTicket,
}

struct DecorationData {
    surface: SurfaceData,
    _ticket: LiveObjectTicket,
}

#[derive(Default)]
struct OutputData;

#[derive(Default)]
struct SeatData;

#[derive(Default)]
struct PointerData;

#[derive(Default)]
struct KeyboardData;

#[derive(Default)]
struct CallbackData;

struct PendingFrameCallback {
    callback: wl_callback::WlCallback,
    requested_at: Instant,
}
