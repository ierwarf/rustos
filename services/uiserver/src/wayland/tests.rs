use super::{
    can_retain_undamaged_buffer, checked_wayland_pixel_count,
    copy_wayland_bgra_row, transient_wayland_readiness_error, valid_wayland_pool_resize,
    validate_wayland_buffer_layout, wayland_nonnegative_i32, WaylandWindowSnapshot,
    MAX_WAYLAND_BUFFER_DIMENSION, MAX_WAYLAND_SHM_POOL_BYTES,
};
use std::io::ErrorKind;
use std::sync::atomic::Ordering;

#[test]
fn new_wayland_window_continues_the_console_cascade() {
    let mut state = super::WaylandState::new(2560, 1440);
    let first = state.allocate_window_frame();
    // With three console windows already placed, the next window must
    // start after them rather than at the desktop origin they began from.
    state.cascade_base = 3;
    let after_consoles = state.allocate_window_frame();
    assert!(after_consoles.x > first.x && after_consoles.y > first.y);
    let console_three = crate::layout::default_console_window_rect(2560, 1440, 3);
    assert_eq!(
        (after_consoles.x, after_consoles.y),
        (console_three.x, console_three.y)
    );
}

#[test]
fn pointer_motion_coalesces_for_four_ms_but_forced_events_do_not_wait() {
    use std::time::{Duration, Instant};
    let mut state = super::WaylandState::new(1024, 768);
    let now = Instant::now();
    state.pointer_motion_pending = true;
    state.flush_pointer_motion_at(now, true);
    assert_eq!(state.next_pointer_motion_flush, now + Duration::from_millis(4));
    state.pointer_motion_pending = true;
    state.flush_pointer_motion_at(now + Duration::from_millis(3), false);
    assert!(state.pointer_motion_pending);
    state.flush_pointer_motion_at(now + Duration::from_millis(4), false);
    assert!(!state.pointer_motion_pending);
    state.pointer_motion_pending = true;
    state.flush_pointer_motion_at(now + Duration::from_millis(5), true);
    assert!(!state.pointer_motion_pending);
}

#[test]
fn wayland_readiness_requires_one_dispatch_before_rearm() {
    let edge = crate::ui_wake::WaylandReadinessEdge::new();
    assert!(edge.claim().is_none());
    edge.publish();
    assert!(edge.pending());
    edge.claim().unwrap().acknowledge(|| ());
    assert!(edge.claim().is_none());
    edge.publish();
    edge.claim().unwrap().acknowledge(|| ());
}

#[test]
fn wayland_readiness_observer_cannot_consume_a_backend_event() {
    use std::io::Write;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    let (readable, mut peer) = UnixStream::pair().unwrap();
    // SAFETY: epoll_create1 returns a fresh descriptor or a negative error.
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(fd >= 0);
    let epoll = unsafe { OwnedFd::from_raw_fd(fd) };
    let marker = 17;
    let mut event = libc::epoll_event {
        events: (libc::EPOLLIN | libc::EPOLLONESHOT) as u32,
        u64: marker,
    };
    // One-shot makes consumption distinguishable even while bytes remain readable.
    assert_eq!(unsafe {
        libc::epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, readable.as_raw_fd(), &mut event)
    }, 0);
    assert!(!super::observe_backend_readiness(epoll.as_fd(), 0).unwrap());
    peer.write_all(&[1]).unwrap();
    assert!(super::observe_backend_readiness(epoll.as_fd(), 0).unwrap());
    assert!(super::observe_backend_readiness(epoll.as_fd(), 0).unwrap());
    // The dispatch owner alone consumes and disarms the event.
    assert_eq!(unsafe { libc::epoll_wait(epoll.as_raw_fd(), &mut event, 1, 0) }, 1);
    let data = event.u64;
    assert_eq!(data, marker);
    assert!(!super::observe_backend_readiness(epoll.as_fd(), 0).unwrap());
}

#[test]
fn wayland_readiness_retries_only_transient_transport_failures() {
    assert!(transient_wayland_readiness_error(ErrorKind::BrokenPipe));
    assert!(transient_wayland_readiness_error(ErrorKind::TimedOut));
    assert!(!transient_wayland_readiness_error(ErrorKind::InvalidInput));
}

use crate::canvas::Rect;
use std::sync::Arc;

#[test]
fn wayland_buffer_limits_reject_oversized_dimensions() {
    assert!(checked_wayland_pixel_count(MAX_WAYLAND_BUFFER_DIMENSION + 1, 1).is_none());
    assert!(checked_wayland_pixel_count(1, MAX_WAYLAND_BUFFER_DIMENSION + 1).is_none());
    assert!(checked_wayland_pixel_count(1920, 1080).is_some());
}

#[test]
fn wayland_buffer_layout_rejects_out_of_bounds_and_bad_stride() {
    assert!(validate_wayland_buffer_layout(0, 128, 128, 128 * 4, 128 * 128 * 4).is_some());
    assert!(validate_wayland_buffer_layout(0, 128, 128, 127 * 4, 128 * 128 * 4).is_none());
    assert!(validate_wayland_buffer_layout(
        MAX_WAYLAND_SHM_POOL_BYTES,
        128,
        128,
        128 * 4,
        MAX_WAYLAND_SHM_POOL_BYTES,
    )
    .is_none());
}

#[test]
fn wayland_pool_resize_never_shrinks_or_exceeds_limit() {
    assert!(!valid_wayland_pool_resize(128, 0));
    assert!(!valid_wayland_pool_resize(128, 127));
    assert!(valid_wayland_pool_resize(128, 128));
    assert!(valid_wayland_pool_resize(128, 129));
    assert!(valid_wayland_pool_resize(128, MAX_WAYLAND_SHM_POOL_BYTES));
    assert!(!valid_wayland_pool_resize(
        128,
        MAX_WAYLAND_SHM_POOL_BYTES + 1
    ));
}

#[test]
fn wayland_integer_args_reject_negative_values() {
    assert_eq!(wayland_nonnegative_i32(0), Some(0));
    assert_eq!(wayland_nonnegative_i32(42), Some(42));
    assert_eq!(wayland_nonnegative_i32(-1), None);
}

#[test]
fn wayland_argb_row_preserves_alpha() {
    let source = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut pixels = [0_u32; 2];
    assert!(copy_wayland_bgra_row(&source, &mut pixels, true));
    assert_eq!(pixels, [0x0403_0201, 0x0807_0605]);
}

#[test]
fn wayland_xrgb_row_forces_opaque_alpha_across_chunk_boundary() {
    let mut source = [0_u8; 20];
    for (index, byte) in source.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let mut pixels = [0_u32; 5];
    assert!(copy_wayland_bgra_row(&source, &mut pixels, false));
    assert_eq!(
        pixels,
        [
            0xff02_0100,
            0xff06_0504,
            0xff0a_0908,
            0xff0e_0d0c,
            0xff12_1110
        ]
    );
}

#[test]
fn undamaged_buffer_reuse_requires_an_exact_existing_layout() {
    assert!(can_retain_undamaged_buffer(
        true, 800, 520, 800, 800, 520, 800
    ));
    assert!(!can_retain_undamaged_buffer(
        false, 800, 520, 800, 800, 520, 800
    ));
    assert!(!can_retain_undamaged_buffer(
        true, 800, 520, 800, 801, 520, 801
    ));
}

#[test]
fn wayland_snapshot_equality_uses_content_version_not_pixels() {
    let mut first = WaylandWindowSnapshot {
        surface_id: 1,
        title: String::from("app"),
        frame: Rect {
            x: 1,
            y: 2,
            width: 3,
            height: 4,
        },
        minimized: false,
        server_decoration: true,
        drag_icon: false,
        popup: false,
        parent_surface_id: None,
        content_version: 7,
        damage: Rect::empty(),
        pixels: Arc::new(vec![1, 2, 3]),
        virgl_dmabuf: None,
        has_alpha: true,
        width: 3,
        height: 1,
        stride_pixels: 3,
    };
    let mut second = first.clone();
    second.pixels = Arc::new(vec![9, 9, 9]);
    assert_eq!(first, second);
    first.content_version = 8;
    assert_ne!(first, second);
}

fn pixel_snapshot(pixels: Arc<Vec<u32>>) -> WaylandWindowSnapshot {
    WaylandWindowSnapshot {
        surface_id: 1,
        title: String::from("pixel-custody"),
        frame: Rect { x: 0, y: 0, width: 4, height: 4 },
        minimized: false,
        server_decoration: false,
        drag_icon: false,
        popup: false,
        parent_surface_id: None,
        content_version: 1,
        damage: Rect::empty(),
        pixels,
        virgl_dmabuf: None,
        has_alpha: true,
        width: 4,
        height: 4,
        stride_pixels: 4,
    }
}

#[test]
fn returning_ui_pixel_custody_keeps_partial_commit_in_the_same_allocation() {
    let mut retained = Arc::new((0..16).collect::<Vec<u32>>());
    let original = Arc::clone(&retained);
    let mut windows = vec![pixel_snapshot(Arc::clone(&retained))];
    let allocation = retained.as_ptr();
    super::release_window_snapshot_pixels(&mut windows);
    // complete_commit also returns its original-image alias before a 1:1 patch.
    drop(original);
    let damage = Rect { x: 1, y: 2, width: 2, height: 1 };
    assert!(super::snapshot::blit_damage(&mut retained, 4, 4, damage, &[90, 91]));
    assert_eq!(retained.as_ptr(), allocation, "ordinary UI custody must not force a frame clone");
    assert_eq!(&retained[8..12], &[8, 90, 91, 11]);
    assert!(windows[0].pixels.is_empty());
    // Metadata equality deliberately ignores pixels: the owner must install
    // these fresh snapshots even when the released metadata compares equal.
    let restored = pixel_snapshot(Arc::clone(&retained));
    assert_eq!(windows[0], restored);
    windows[0] = restored;
    assert_eq!(&windows[0].pixels[9..11], &[90, 91]);
}

#[test]
fn returning_ui_pixels_does_not_mutate_an_independent_retained_reader() {
    let mut retained = Arc::new(vec![7; 16]);
    let independent_reader = Arc::clone(&retained);
    let mut windows = vec![pixel_snapshot(Arc::clone(&retained))];
    super::release_window_snapshot_pixels(&mut windows);
    let damage = Rect { x: 0, y: 0, width: 1, height: 1 };
    assert!(super::snapshot::blit_damage(&mut retained, 4, 4, damage, &[9]));
    assert_eq!(independent_reader.as_slice(), &[7; 16]);
    assert_eq!(retained[0], 9);
    assert!(!Arc::ptr_eq(&retained, &independent_reader));
}

#[test]
fn a_tick_without_completed_snapshots_keeps_the_ui_pixels() {
    let mut state = super::WaylandState::new(1024, 768);
    let pixels = Arc::new(vec![7; 16]);
    let mut windows = vec![pixel_snapshot(Arc::clone(&pixels))];
    assert!(!state.pump_snapshots(&mut windows));
    assert!(Arc::ptr_eq(&windows[0].pixels, &pixels));
}

fn test_ticket() -> super::LiveObjectTicket {
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    super::LiveObjectTicket::admit(&counter, usize::MAX, None).expect("ticket")
}

pub(super) fn test_display() -> wayland_server::Display<super::WaylandState> {
    wayland_server::Display::<super::WaylandState>::new().expect("display")
}

/// Client ids are only unique within one display, so tests that compare
/// clients must insert them into the same display.
pub(super) fn test_client(
    display: &wayland_server::Display<super::WaylandState>,
) -> wayland_server::backend::ClientId {
    use std::os::unix::net::UnixStream;
    let (server_end, _client_end) = UnixStream::pair().expect("socket pair");
    display
        .handle()
        .insert_client(
            server_end,
            std::sync::Arc::new(super::WaylandClientState::default()),
        )
        .expect("client")
        .id()
}

/// Register a surface without a protocol resource, the way a dispatch would
/// after `create_surface_data`.
fn register_surface(
    state: &mut super::WaylandState,
    client: &wayland_server::backend::ClientId,
) -> u32 {
    let surface_id = state.allocate_surface_id();
    state.surfaces.push(super::SurfaceData {
        shared: std::sync::Arc::new(std::sync::Mutex::new(super::WaylandSurfaceState {
            surface_id,
            client_id: Some(client.clone()),
            alive: true,
            ..Default::default()
        })),
    });
    surface_id
}

#[test]
fn surface_identity_is_unique_across_clients() {
    // Protocol object ids are per client, so two clients commonly own the same
    // wl_surface id; the compositor identity must still name exactly one.
    let display = test_display();
    let client_a = test_client(&display);
    let client_b = test_client(&display);
    let mut state = super::WaylandState::new(2560, 1440);
    let a = register_surface(&mut state, &client_a);
    let b = register_surface(&mut state, &client_b);
    assert_ne!(a, b);
    assert_ne!(a, 0);
    let found_a = state.find_surface_by_id(a).expect("a");
    let found_b = state.find_surface_by_id(b).expect("b");
    assert!(!std::sync::Arc::ptr_eq(&found_a, &found_b));
    assert_eq!(found_b.lock().unwrap().client_id.as_ref(), Some(&client_b));
    assert!(state.find_surface_by_id(0).is_none());
    assert!(state.find_surface_by_id(b + 100).is_none());
    // A retired surface can no longer be addressed.
    found_a.lock().unwrap().alive = false;
    assert!(state.find_surface_by_id(a).is_none());
}

#[test]
fn surface_identity_is_never_reissued_while_live() {
    let display = test_display();
    let client = test_client(&display);
    let mut state = super::WaylandState::new(2560, 1440);
    let first = register_surface(&mut state, &client);
    state.next_surface_id = first; // force the counter onto a live id
    let second = state.allocate_surface_id();
    assert_ne!(first, second);
    state.next_surface_id = u32::MAX;
    let wrapped = state.allocate_surface_id();
    assert_eq!(wrapped, u32::MAX);
    let after_wrap = state.allocate_surface_id();
    assert_ne!(after_wrap, 0, "zero is reserved for 'no surface'");
}

#[test]
fn one_client_cannot_exhaust_the_surface_table() {
    let display = test_display();
    let client_a = test_client(&display);
    let client_b = test_client(&display);
    let mut state = super::WaylandState::new(2560, 1440);
    for _ in 0..super::MAX_WAYLAND_SURFACES_PER_CLIENT {
        register_surface(&mut state, &client_a);
    }
    assert_eq!(
        state.client_surface_count(&client_a),
        super::MAX_WAYLAND_SURFACES_PER_CLIENT
    );
    assert_eq!(state.client_surface_count(&client_b), 0);
    const { assert!(super::MAX_WAYLAND_SURFACES_PER_CLIENT < super::MAX_WAYLAND_SURFACES) };
}

#[test]
fn surface_memory_budget_is_shared_across_surfaces() {
    use super::{
        surface_pixel_budget_allows, MAX_WAYLAND_BUFFER_PIXELS, MAX_WAYLAND_TOTAL_SURFACE_PIXELS,
    };
    assert!(surface_pixel_budget_allows(0, MAX_WAYLAND_BUFFER_PIXELS));
    assert!(surface_pixel_budget_allows(
        MAX_WAYLAND_TOTAL_SURFACE_PIXELS - 1,
        1
    ));
    assert!(!surface_pixel_budget_allows(
        MAX_WAYLAND_TOTAL_SURFACE_PIXELS,
        1
    ));
    assert!(
        !surface_pixel_budget_allows(usize::MAX, 1),
        "overflow must reject"
    );
    // Sixty-four maximum-size surfaces must not fit.
    assert!(MAX_WAYLAND_TOTAL_SURFACE_PIXELS < 64 * MAX_WAYLAND_BUFFER_PIXELS);
}

#[test]
fn retained_pixel_accounting_excludes_the_committing_surface() {
    let display = test_display();
    let client = test_client(&display);
    let mut state = super::WaylandState::new(2560, 1440);
    register_surface(&mut state, &client);
    register_surface(&mut state, &client);
    state.surfaces[0].shared.lock().unwrap().pixels = std::sync::Arc::new(vec![0; 100]);
    state.surfaces[1].shared.lock().unwrap().pixels = std::sync::Arc::new(vec![0; 40]);
    let first = state.surfaces[0].shared.clone();
    assert_eq!(state.retained_surface_pixels_excluding(&first), 40);
}

fn shm_file(bytes: &[u8]) -> std::fs::File {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::FileExt;
    let name = std::ffi::CString::new("uiserver-shm-regression").unwrap();
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    file.set_len(bytes.len() as u64).unwrap();
    file.write_all_at(bytes, 0).unwrap();
    file
}

/// Plan and run a full snapshot the way a snapshot worker does.
fn copy_pixels(buffer: &super::BufferData) -> Option<(Arc<Vec<u32>>, usize, usize, usize)> {
    match buffer.plan_full()?.run().ok()? {
        super::SnapshotPixels::Full {
            pixels,
            width,
            height,
            ..
        } => Some((Arc::new(pixels), width, height, width)),
        super::SnapshotPixels::Damage(_) => None,
    }
}

fn shm_buffer(
    pool: Arc<std::sync::Mutex<super::WaylandShmPoolState>>,
    offset: usize,
    width: usize,
    height: usize,
    stride: usize,
) -> super::BufferData {
    super::BufferData {
        shared: Arc::new(super::WaylandBufferState {
            pool: Some(pool),
            solid_pixel: None,
            offset,
            width,
            height,
            stride,
            has_alpha: false,
            app_dmabuf: false,
            virgl_dmabuf: None,
            _ticket: test_ticket(),
        }),
    }
}

#[test]
fn shm_pool_rejects_undersized_backing_and_unseekable_fd() {
    use std::os::fd::OwnedFd;
    let file = shm_file(&[0; 4]);
    assert!(super::WaylandShmPoolState::new(OwnedFd::from(file), 8, test_ticket()).is_err());
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    assert!(super::WaylandShmPoolState::new(OwnedFd::from(socket), 4, test_ticket()).is_err());
}

#[test]
fn shm_truncate_after_pool_admission_never_dereferences_client_pages() {
    use std::os::fd::OwnedFd;
    let file = shm_file(&[1, 2, 3, 0, 4, 5, 6, 0]);
    let pool =
        super::WaylandShmPoolState::new(OwnedFd::from(file.try_clone().unwrap()), 8, test_ticket())
            .unwrap();
    let buffer = shm_buffer(Arc::new(std::sync::Mutex::new(pool)), 0, 1, 2, 4);
    let (pixels, ..) = copy_pixels(&buffer).unwrap();
    assert_eq!(&**pixels, &[0xff03_0201, 0xff06_0504]);
    file.set_len(0).unwrap();
    assert!(copy_pixels(&buffer).is_none());
    assert_eq!(
        &**pixels,
        &[0xff03_0201, 0xff06_0504],
        "owned pixels survive truncate"
    );
}

#[test]
fn shm_failed_damage_read_is_transactional_and_preserves_shared_snapshot() {
    use std::os::fd::OwnedFd;
    let file = shm_file(&[1, 2, 3, 0, 4, 5, 6, 0]);
    let pool =
        super::WaylandShmPoolState::new(OwnedFd::from(file.try_clone().unwrap()), 8, test_ticket())
            .unwrap();
    let buffer = shm_buffer(Arc::new(std::sync::Mutex::new(pool)), 0, 1, 2, 4);
    let retained: Arc<Vec<u32>> = Arc::new(vec![0xff11_1111, 0xff22_2222]);
    let presented = retained.clone();
    file.set_len(4).unwrap(); // first row is readable, second would SIGBUS under mmap
    let damage = Rect {
        x: 0,
        y: 0,
        width: 1,
        height: 2,
    };
    // Planning succeeds; the read then fails short and produces no pixels, so
    // there is nothing to blit into the retained snapshot.
    let super::buffer::DamagePlan::Read(spec) = buffer.plan_damage(1, 2, 1, 2, damage) else {
        panic!("a layout-compatible damage commit plans a read");
    };
    assert!(spec.run().is_err());
    assert_eq!(retained, presented);
    assert!(
        Arc::ptr_eq(&retained, &presented),
        "failed read publishes no new pixels"
    );
}

#[test]
fn shm_pool_growth_validates_backing_before_publication_and_old_buffers_survive() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::FileExt;
    let file = shm_file(&[1, 2, 3, 0]);
    let pool = Arc::new(std::sync::Mutex::new(
        super::WaylandShmPoolState::new(OwnedFd::from(file.try_clone().unwrap()), 4, test_ticket())
            .unwrap(),
    ));
    let old_buffer = shm_buffer(pool.clone(), 0, 1, 1, 4);
    assert!(pool.lock().unwrap().resize(8).is_err());
    assert_eq!(pool.lock().unwrap().len, 4);
    file.set_len(8).unwrap();
    file.write_all_at(&[4, 5, 6, 0], 4).unwrap();
    pool.lock().unwrap().resize(8).unwrap();
    assert!(pool.lock().unwrap().resize(4).is_err());
    assert_eq!(pool.lock().unwrap().len, 8);
    let new_buffer = shm_buffer(pool.clone(), 4, 1, 1, 4);
    assert_eq!(copy_pixels(&old_buffer).unwrap().0[0], 0xff03_0201);
    assert_eq!(copy_pixels(&new_buffer).unwrap().0[0], 0xff06_0504);
    file.set_len(4).unwrap();
    assert!(copy_pixels(&new_buffer).is_none());
}

#[test]
fn shm_pool_destroy_and_client_fd_close_do_not_retire_live_buffers() {
    use std::os::fd::OwnedFd;
    let file = shm_file(&[1, 2, 3, 0]);
    let data = super::ShmPoolData {
        shared: Arc::new(std::sync::Mutex::new(
            super::WaylandShmPoolState::new(
                OwnedFd::from(file.try_clone().unwrap()),
                4,
                test_ticket(),
            )
            .unwrap(),
        )),
    };
    let weak = Arc::downgrade(&data.shared);
    let buffer = shm_buffer(data.shared.clone(), 0, 1, 1, 4);
    drop(data); // wl_shm_pool.destroy
    drop(file); // client disconnect/close
    assert_eq!(copy_pixels(&buffer).unwrap().0[0], 0xff03_0201);
    let attached = buffer.clone();
    drop(buffer); // wl_buffer.destroy while attachment still owns backing
    assert!(weak.upgrade().is_some());
    assert_eq!(copy_pixels(&attached).unwrap().0[0], 0xff03_0201);
    drop(attached);
    assert!(
        weak.upgrade().is_none(),
        "last buffer/attachment retires pool fd"
    );
}

#[test]
fn shm_snapshots_remain_safe_while_another_thread_truncates_and_regrows() {
    use std::os::fd::AsRawFd;
    let file = shm_file(&vec![0x3a; 128 * 1024]);
    let writer = file.try_clone().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            for _ in 0..100 {
                writer.set_len(0).unwrap();
                writer.set_len(128 * 1024).unwrap();
            }
        });
        for _ in 0..100 {
            // A full owned snapshot or explicit short-I/O failure are both safe.
            if let Ok(bytes) = super::shm::read_shm_snapshot(file.as_raw_fd(), 0, 128 * 1024) {
                assert_eq!(bytes.len(), 128 * 1024);
            }
        }
    });
}

#[test]
fn shm_pool_admission_refuses_fds_whose_read_can_block_the_compositor() {
    use std::os::fd::AsRawFd;
    let file = shm_file(&vec![0x3a; 4096]);
    assert!(super::shm::validate_shm_extent(file.as_raw_fd(), 4096).is_ok());

    let mut ends = [0 as libc::c_int; 2];
    // SAFETY: `ends` is a valid two-element out-array.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    for end in ends {
        let error = super::shm::validate_shm_extent(end, 4096).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        let direct_error = super::shm::require_regular_file(end).unwrap_err();
        assert_eq!(direct_error.raw_os_error(), Some(libc::EINVAL));
        // SAFETY: both fds were created above and are closed exactly once.
        unsafe { libc::close(end) };
    }
    let dir = std::fs::File::open(".").expect("open current directory");
    let dir_error = super::shm::validate_shm_extent(dir.as_raw_fd(), 1).unwrap_err();
    assert_eq!(dir_error.raw_os_error(), Some(libc::EINVAL));
}

#[test]
fn revived_toplevel_resets_role_state_but_keeps_surface_identity() {
    use wayland_server::protocol::wl_surface::WlSurface;
    let display = test_display();
    let mut handle = display.handle();
    let (server, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let client = handle
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    let mut state = super::WaylandState::new(1024, 768);
    let surface = state.create_surface_data(&client.id()).unwrap();
    let resource = client
        .create_resource::<WlSurface, _, super::WaylandState>(&handle, 6, surface.clone())
        .unwrap();
    let id = {
        let mut window = surface.shared.lock().unwrap();
        window.resource = Some(resource);
        window.title = String::from("Old title");
        window.decoration_requested_server = false;
        window.pre_maximize_frame = Some(window.frame);
        window.surface_id
    };
    assert!(state.retire_surface(&surface.shared));
    assert!(state.revive_retired_surface(&surface));
    let window = surface.shared.lock().unwrap();
    assert_eq!(window.surface_id, id);
    assert_eq!(window.title, "Wayland App");
    assert!(window.decoration_requested_server);
    assert!(window.pre_maximize_frame.is_none());
    assert!(window.needs_initial_configure);
}

#[test]
fn pointer_routing_requires_exact_ui_target_and_keeps_button_grab_on_original_client() {
    use wayland_server::{protocol::wl_surface::WlSurface, Resource};
    let display = test_display();
    let mut handle = display.handle();
    let mut peers = Vec::new();
    let mut state = super::WaylandState::new(1024, 768);
    for id in 1..=2 {
        let (server, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let client = handle
            .insert_client(server, Arc::new(super::WaylandClientState::default()))
            .unwrap();
        peers.push(peer);
        let surface = super::SurfaceData {
            shared: Arc::new(std::sync::Mutex::new(super::WaylandSurfaceState {
                surface_id: id,
                client_id: Some(client.id()),
                alive: true,
                frame: Rect {
                    x: 10,
                    y: 10,
                    width: 320,
                    height: 240,
                },
                width: 320,
                height: 240,
                ..Default::default()
            })),
        };
        let resource = client
            .create_resource::<WlSurface, _, super::WaylandState>(&handle, 6, surface.clone())
            .unwrap();
        surface.shared.lock().unwrap().resource = Some(resource);
        state.surfaces.push(surface);
    }
    // An occluding console/chrome/desktop is represented by no Wayland target.
    assert!(state.hit_test_pointer(100, 100).is_none());
    state.pointer_target = Some(1);
    let hit = state.hit_test_pointer(100, 100).unwrap();
    let first_resource = state.surfaces[0]
        .shared
        .lock()
        .unwrap()
        .resource
        .clone()
        .unwrap();
    assert_eq!(
        hit.surface.id(),
        first_resource.id(),
        "must not independently choose newer surface 2"
    );
    let first_client = hit.client_id.clone();
    state.update_pointer_focus(Some(hit));
    state.pointer_button_down = true;
    state.pointer_target = Some(2);
    let grabbed = state.hit_test_pointer(900, 700).unwrap();
    assert_eq!(grabbed.surface.id(), first_resource.id());
    assert_eq!(grabbed.client_id, first_client);
    assert!(grabbed.surface_x > 320.0 && grabbed.surface_y > 240.0);
    state.pointer_button_down = false;
    assert!(state.hit_test_pointer(900, 700).is_none());
    state.pointer_target = None;
    assert!(state.hit_test_pointer(100, 100).is_none());
}

#[test]
fn live_object_tickets_enforce_limits_and_release_on_drop() {
    use super::LiveObjectTicket;
    use std::sync::atomic::AtomicUsize;
    static TOTAL: AtomicUsize = AtomicUsize::new(0);
    let per_client = Arc::new(AtomicUsize::new(0));
    let a = LiveObjectTicket::admit(&per_client, 2, Some((&TOTAL, 3))).expect("first");
    let b = LiveObjectTicket::admit(&per_client, 2, Some((&TOTAL, 3))).expect("second");
    assert!(LiveObjectTicket::admit(&per_client, 2, Some((&TOTAL, 3))).is_none());
    assert_eq!(
        per_client.load(Ordering::Relaxed),
        2,
        "rejection must not leak a count"
    );
    // The global ceiling rejects a different client and rolls back its own count.
    let other = Arc::new(AtomicUsize::new(0));
    let c = LiveObjectTicket::admit(&other, 2, Some((&TOTAL, 3))).expect("third global");
    assert!(LiveObjectTicket::admit(&other, 2, Some((&TOTAL, 3))).is_none());
    assert_eq!(other.load(Ordering::Relaxed), 1);
    drop((a, b, c));
    assert_eq!(per_client.load(Ordering::Relaxed), 0);
    assert_eq!(other.load(Ordering::Relaxed), 0);
    assert_eq!(TOTAL.load(Ordering::Relaxed), 0);
}

/// Minimal raw-wire client: enough to prove the extension globals are
/// advertised and that their requests reach the dispatchers.
mod wire {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    pub fn message(object: u32, opcode: u16, args: &[u8]) -> Vec<u8> {
        let size = (8 + args.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&object.to_ne_bytes());
        out.extend_from_slice(&((size << 16) | u32::from(opcode)).to_ne_bytes());
        out.extend_from_slice(args);
        out
    }

    pub fn string(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((value.len() + 1) as u32).to_ne_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    pub fn u32s(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_ne_bytes()).collect()
    }

    pub fn send(stream: &mut UnixStream, bytes: &[u8]) {
        stream.write_all(bytes).unwrap();
    }

    pub fn send_fd(stream: &UnixStream, bytes: &[u8], fd: std::os::fd::RawFd) {
        use std::os::fd::AsRawFd;
        // SAFETY: the iovec, control buffer and descriptor remain live throughout sendmsg.
        unsafe {
            let mut iov = libc::iovec {
                iov_base: bytes.as_ptr() as *mut _,
                iov_len: bytes.len(),
            };
            let mut control = [0usize; 8];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen =
                libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
            assert_eq!(
                libc::sendmsg(stream.as_raw_fd(), &msg, 0),
                bytes.len() as isize
            );
        }
    }

    /// Every event currently readable: `(object, opcode, payload)`.
    pub fn events(stream: &mut UnixStream) -> Vec<(u32, u16, Vec<u8>)> {
        stream.set_nonblocking(true).unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        let mut out = Vec::new();
        let mut at = 0;
        while at + 8 <= bytes.len() {
            let object = u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
            let word = u32::from_ne_bytes(bytes[at + 4..at + 8].try_into().unwrap());
            let (size, opcode) = ((word >> 16) as usize, (word & 0xffff) as u16);
            out.push((object, opcode, bytes[at + 8..at + size].to_vec()));
            at += size;
        }
        out
    }
}

fn pump(
    display: &mut wayland_server::Display<super::WaylandState>,
    state: &mut super::WaylandState,
) {
    display.dispatch_clients(state).unwrap();
    display.flush_clients().unwrap();
}

#[test]
fn chromium_extension_globals_are_advertised_and_dispatch() {
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();

    // wl_display.get_registry(new_id = 2)
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (object, opcode, payload) in wire::events(&mut peer) {
        if object == 2 && opcode == 0 {
            let name = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let len = u32::from_ne_bytes(payload[4..8].try_into().unwrap()) as usize;
            let interface = String::from_utf8(payload[8..8 + len - 1].to_vec()).unwrap();
            names.insert(interface, name);
        }
    }
    for interface in [
        "wp_viewporter",
        "wl_data_device_manager",
        "zwp_linux_dmabuf_v1",
        "zxdg_decoration_manager_v1",
    ] {
        assert!(
            names.contains_key(interface),
            "missing global {interface}: {names:?}"
        );
    }

    let bind = |interface: &str, version: u32, id: u32| {
        let mut args = wire::u32s(&[names[interface]]);
        args.extend(wire::string(interface));
        args.extend(wire::u32s(&[version, id]));
        wire::message(2, 0, &args)
    };

    // zwp_linux_dmabuf_v1 v3: bind, create_params, create(1x1, no planes) -> `failed`.
    wire::send(&mut peer, &bind("zwp_linux_dmabuf_v1", 3, 3));
    wire::send(&mut peer, &wire::message(3, 1, &wire::u32s(&[4])));
    wire::send(&mut peer, &wire::message(4, 2, &wire::u32s(&[1, 1, 0, 0])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let mut advertised = Vec::new();
    for (_, opcode, payload) in events.iter().filter(|(object, _, _)| *object == 3) {
        assert_eq!(*opcode, 1, "v3 must advertise modifiers, not legacy formats");
        let (format, modifier) = payload.split_at(4);
        assert_eq!(modifier, &[0; 8], "only linear modifiers may be advertised");
        advertised.push(u32::from_ne_bytes(format.try_into().unwrap()).to_le_bytes());
    }
    advertised.sort_unstable();
    assert_eq!(advertised, [*b"AB24", *b"AR24", *b"XB24", *b"XR24"]);
    assert!(
        events
            .iter()
            .any(|(object, opcode, _)| *object == 4 && *opcode == 1),
        "create must be answered with `failed`: {events:?}"
    );

    // wl_data_device_manager: an empty MIME type is a protocol error.
    wire::send(&mut peer, &bind("wl_data_device_manager", 3, 5));
    wire::send(&mut peer, &wire::message(5, 0, &wire::u32s(&[6])));
    wire::send(
        &mut peer,
        &wire::message(6, 0, &{
            let mut empty = wire::u32s(&[1]);
            empty.extend([0, 0, 0, 0]);
            empty
        }),
    );
    pump(&mut display, &mut state);
    assert!(
        wire::events(&mut peer)
            .iter()
            .any(|(object, opcode, _)| *object == 1 && *opcode == 0),
        "an empty MIME type must raise wl_display.error"
    );
}

#[test]
fn decoration_preference_is_configured_then_acknowledged_and_committed() {
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (object, opcode, payload) in wire::events(&mut peer) {
        if object == 2 && opcode == 0 {
            let name = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let len = u32::from_ne_bytes(payload[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(payload[8..8 + len - 1].to_vec()).unwrap(),
                name,
            );
        }
    }
    for (interface, version, id) in [
        ("wl_compositor", 6, 3),
        ("xdg_wm_base", 6, 4),
        ("zxdg_decoration_manager_v1", 1, 5),
    ] {
        let mut args = wire::u32s(&[names[interface]]);
        args.extend(wire::string(interface));
        args.extend(wire::u32s(&[version, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[6])));
    wire::send(&mut peer, &wire::message(4, 2, &wire::u32s(&[7, 6])));
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[8])));
    wire::send(&mut peer, &wire::message(5, 1, &wire::u32s(&[9, 8])));
    pump(&mut display, &mut state);
    wire::events(&mut peer);
    wire::send(&mut peer, &wire::message(9, 1, &wire::u32s(&[1])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let deco = events
        .iter()
        .position(|(obj, op, p)| *obj == 9 && *op == 0 && p == &wire::u32s(&[1]))
        .unwrap();
    let config = events
        .iter()
        .position(|(obj, op, _)| *obj == 7 && *op == 0)
        .unwrap();
    assert!(
        deco < config,
        "decoration configure must precede xdg_surface.configure"
    );
    let serial = u32::from_ne_bytes(events[config].2[..4].try_into().unwrap());
    assert!(!state.surfaces[0].shared.lock().unwrap().decoration_server);
    wire::send(&mut peer, &wire::message(7, 4, &wire::u32s(&[serial])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    assert!(!state.surfaces[0].shared.lock().unwrap().decoration_server);
    wire::send(&mut peer, &wire::message(9, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let deco = events
        .iter()
        .position(|(obj, op, p)| *obj == 9 && *op == 0 && p == &wire::u32s(&[2]))
        .unwrap();
    let config = events
        .iter()
        .position(|(obj, op, _)| *obj == 7 && *op == 0)
        .unwrap();
    assert!(deco < config);
    let serial = u32::from_ne_bytes(events[config].2[..4].try_into().unwrap());
    wire::send(&mut peer, &wire::message(7, 4, &wire::u32s(&[serial])));
    wire::send(&mut peer, &wire::message(6, 8, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    assert_eq!(
        state.surfaces[0]
            .shared
            .lock()
            .unwrap()
            .buffer_mapping
            .scale,
        1
    );
    assert!(!state.surfaces[0].shared.lock().unwrap().decoration_server);
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    assert_eq!(
        state.surfaces[0]
            .shared
            .lock()
            .unwrap()
            .buffer_mapping
            .scale,
        2
    );
    assert!(state.surfaces[0].shared.lock().unwrap().decoration_server);
    wire::send(&mut peer, &wire::message(9, 2, &[]));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    assert!(events
        .iter()
        .any(|(obj, op, p)| *obj == 9 && *op == 0 && p == &wire::u32s(&[2])));
    let mut args = wire::u32s(&[names["wl_seat"]]);
    args.extend(wire::string("wl_seat"));
    args.extend(wire::u32s(&[7, 10]));
    wire::send(&mut peer, &wire::message(2, 0, &args));
    pump(&mut display, &mut state);
    let surface_id = {
        let mut surface = state.surfaces[0].shared.lock().unwrap();
        surface.frame = super::Rect {
            x: 100,
            y: 100,
            width: 40,
            height: 40,
        };
        surface.width = 40;
        surface.height = 40;
        surface.stride_pixels = 40;
        surface.pixels = Arc::new(vec![0xff00_0000; 1600]);
        surface.surface_id
    };
    state.pointer_target = Some(surface_id);
    let client_top = (100 + crate::layout::window_title_height() + crate::layout::window_border() + 1) as u32;
    state.pointer_x = 110;
    state.pointer_y = client_top;
    assert!(state.pointer_button(1, true));
    let grab_serial = state.pointer_grab_serial.unwrap();
    wire::send(
        &mut peer,
        &wire::message(8, 5, &wire::u32s(&[10, grab_serial])),
    );
    pump(&mut display, &mut state);
    assert!(state.moving_surface.is_some());
    state.pointer_motion(210, client_top + 100);
    assert!(state.surfaces[0].shared.lock().unwrap().frame.x > 100);
    assert!(state.pointer_button(1, false));
    wire::send(&mut peer, &wire::message(5, 1, &wire::u32s(&[11, 8])));
    pump(&mut display, &mut state);
    assert!(
        wire::events(&mut peer)
            .iter()
            .any(|(obj, op, _)| *obj == 1 && *op == 0),
        "duplicate decoration is an error"
    );
}

#[test]
fn data_device_drag_cross_client_accept_drop_and_finish() {
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    state.display_handle = Some(display.handle());
    let (server_a, mut a) = std::os::unix::net::UnixStream::pair().unwrap();
    let (server_b, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
    for server in [server_a, server_b] {
        display
            .handle()
            .insert_client(server, Arc::new(super::WaylandClientState::default()))
            .unwrap();
    }
    for peer in [&mut a, &mut b] {
        wire::send(peer, &wire::message(1, 1, &wire::u32s(&[2])));
    }
    pump(&mut display, &mut state);
    for peer in [&mut a, &mut b] {
        let mut names = std::collections::HashMap::new();
        for (obj, op, p) in wire::events(peer) {
            if obj == 2 && op == 0 {
                let name = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
                names.insert(String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(), name);
            }
        }
        for (iface, ver, id) in [
            ("wl_compositor", 6, 3),
            ("wl_seat", 7, 4),
            ("wl_data_device_manager", 3, 5),
        ] {
            let mut args = wire::u32s(&[names[iface]]);
            args.extend(wire::string(iface));
            args.extend(wire::u32s(&[ver, id]));
            wire::send(peer, &wire::message(2, 0, &args));
        }
        wire::send(peer, &wire::message(3, 0, &wire::u32s(&[6])));
        wire::send(peer, &wire::message(5, 1, &wire::u32s(&[7, 4])));
    }
    wire::send(&mut b, &wire::message(5, 1, &wire::u32s(&[8, 4])));
    pump(&mut display, &mut state);
    wire::events(&mut a);
    wire::events(&mut b);
    assert_eq!(state.surfaces.len(), 2);
    for (index, surface) in state.surfaces.iter().enumerate() {
        let mut surface = surface.shared.lock().unwrap();
        surface.frame = super::Rect {
            x: 10 + index * 100,
            y: 10,
            width: 50,
            height: 50,
        };
        surface.decoration_server = false;
        surface.width = 50;
        surface.height = 50;
        surface.stride_pixels = 50;
        surface.pixels = Arc::new(vec![0xff00_0000; 2500]);
    }
    let first_id = state.surfaces[0].shared.lock().unwrap().surface_id;
    let second_id = state.surfaces[1].shared.lock().unwrap().surface_id;
    state.pointer_x = 20;
    state.pointer_y = 20;
    state.pointer_target = Some(first_id);
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[8])));
    wire::send(
        &mut a,
        &wire::message(7, 1, &wire::u32s(&[8, serial.wrapping_add(100)])),
    );
    pump(&mut display, &mut state);
    assert!(
        state.selection.is_none(),
        "unrelated input serial must not set selection"
    );
    wire::send(&mut a, &wire::message(7, 1, &wire::u32s(&[8, serial])));
    pump(&mut display, &mut state);
    assert!(state.selection.is_some());
    wire::send(
        &mut a,
        &wire::message(7, 1, &wire::u32s(&[0, serial.wrapping_add(100)])),
    );
    pump(&mut display, &mut state);
    assert!(
        state.selection.is_some(),
        "unrelated input serial must not clear selection"
    );
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[9])));
    wire::send(&mut a, &wire::message(9, 0, &wire::string("text/plain")));
    wire::send(&mut a, &wire::message(9, 2, &wire::u32s(&[3])));
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[9, 6, 0, serial.wrapping_add(100)])),
    );
    pump(&mut display, &mut state);
    assert!(
        state.drag.is_none(),
        "an unrelated serial must not start a drag"
    );
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[9, 6, 0, serial])),
    );
    pump(&mut display, &mut state);
    state.pointer_target = Some(second_id);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    let first_enter = wire::events(&mut b);
    for device in [7, 8] {
        assert!(first_enter
            .iter()
            .any(|(obj, op, _)| *obj == device && *op == 1));
    }
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    display.flush_clients().unwrap();
    let left = wire::events(&mut b);
    for device in [7, 8] {
        assert!(left.iter().any(|(obj, op, _)| *obj == device && *op == 2));
    }
    state.pointer_target = Some(second_id);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    let events = wire::events(&mut b);
    let offer = events
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let enter = events
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 1)
        .unwrap();
    let enter_serial = u32::from_ne_bytes(enter.2[..4].try_into().unwrap());
    let sibling = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let sibling_serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 1)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    assert_ne!(offer, sibling);
    let mut sibling_accept = wire::u32s(&[sibling_serial]);
    sibling_accept.extend(wire::string("text/plain"));
    wire::send(&mut b, &wire::message(sibling, 0, &sibling_accept));
    wire::send(&mut b, &wire::message(sibling, 4, &wire::u32s(&[1, 1])));
    state.pointer_motion(121, 21);
    display.flush_clients().unwrap();
    let motion = wire::events(&mut b);
    for device in [7, 8] {
        assert!(motion.iter().any(|(obj, op, _)| *obj == device && *op == 3));
    }
    let mut accept = wire::u32s(&[enter_serial]);
    accept.extend(wire::string("text/plain"));
    wire::send(&mut b, &wire::message(offer, 0, &accept));
    wire::send(&mut b, &wire::message(offer, 4, &wire::u32s(&[1, 1])));
    pump(&mut display, &mut state);
    assert!(state.pointer_button(1, false));
    display.flush_clients().unwrap();
    let dropped = wire::events(&mut b);
    assert!(dropped.iter().any(|(obj, op, _)| *obj == 7 && *op == 4));
    assert!(!dropped.iter().any(|(obj, op, _)| *obj == 8 && *op == 4));
    for device in [7, 8] {
        assert!(dropped
            .iter()
            .any(|(obj, op, _)| *obj == device && *op == 2));
    }
    wire::events(&mut a);
    // A completed copy cannot be renegotiated to move after drop.
    wire::send(&mut b, &wire::message(offer, 4, &wire::u32s(&[3, 2])));
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut a)
        .iter()
        .any(|(obj, op, _)| *obj == 9 && *op == 5));
    // Losing offers are invalid immediately, even before the winner finishes.
    let (read_end, write_end) = std::os::unix::net::UnixStream::pair().unwrap();
    use std::os::fd::AsRawFd;
    wire::send_fd(
        &b,
        &wire::message(sibling, 1, &wire::string("text/plain")),
        write_end.as_raw_fd(),
    );
    drop(write_end);
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut a)
        .iter()
        .any(|(obj, op, _)| *obj == 9 && *op == 1));
    read_end.set_nonblocking(true).unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(std::io::Read::read(&mut &read_end, &mut byte).unwrap(), 0);
    wire::send(&mut b, &wire::message(offer, 3, &[]));
    pump(&mut display, &mut state);
    assert_eq!(
        wire::events(&mut a)
            .iter()
            .filter(|(obj, op, _)| *obj == 9 && *op == 4)
            .count(),
        1
    );

    // Releasing the winning device does not end its dropped offer; destroying
    // the losing offer has no effect, and destroying the winner cancels.
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[10])));
    wire::send(&mut a, &wire::message(10, 0, &wire::string("text/plain")));
    wire::send(&mut a, &wire::message(10, 2, &wire::u32s(&[1])));
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[10, 6, 0, serial])),
    );
    pump(&mut display, &mut state);
    state.pointer_target = Some(second_id);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    let events = wire::events(&mut b);
    let mut cancel_offers = Vec::new();
    for device in [7, 8] {
        let id = events
            .iter()
            .find(|(obj, op, _)| *obj == device && *op == 0)
            .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
            .unwrap();
        let serial = events
            .iter()
            .find(|(obj, op, _)| *obj == device && *op == 1)
            .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
            .unwrap();
        let mut accept = wire::u32s(&[serial]);
        accept.extend(wire::string("text/plain"));
        wire::send(&mut b, &wire::message(id, 0, &accept));
        wire::send(&mut b, &wire::message(id, 4, &wire::u32s(&[1, 1])));
        cancel_offers.push(id);
    }
    pump(&mut display, &mut state);
    wire::events(&mut a);
    assert!(state.pointer_button(1, false));
    display.flush_clients().unwrap();
    let events = wire::events(&mut b);
    assert!(events.iter().any(|(obj, op, _)| *obj == 7 && *op == 4));
    assert!(!events.iter().any(|(obj, op, _)| *obj == 8 && *op == 4));
    for device in [7, 8] {
        assert!(events.iter().any(|(obj, op, _)| *obj == device && *op == 2));
    }
    wire::events(&mut a);
    // Releasing a device does not destroy its already-dropped offer.
    wire::send(&mut b, &wire::message(7, 2, &[]));
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut a)
        .iter()
        .any(|(obj, op, _)| *obj == 10 && *op == 2));
    wire::send(&mut b, &wire::message(cancel_offers[1], 2, &[]));
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut a)
        .iter()
        .any(|(obj, op, _)| *obj == 10 && *op == 2));
    wire::send(&mut b, &wire::message(cancel_offers[0], 2, &[]));
    pump(&mut display, &mut state);
    assert_eq!(
        wire::events(&mut a)
            .iter()
            .filter(|(obj, op, _)| *obj == 10 && *op == 2)
            .count(),
        1
    );

    // A null-source drag stays inside its originating client and still drops.
    wire::send(&mut a, &wire::message(3, 0, &wire::u32s(&[11])));
    pump(&mut display, &mut state);
    let icon_id = {
        let mut icon = state.surfaces.last().unwrap().shared.lock().unwrap();
        icon.width = 2;
        icon.height = 2;
        icon.stride_pixels = 2;
        icon.frame.width = 2;
        icon.frame.height = 2;
        icon.pixels = Arc::new(vec![1, 2, 3, 4]);
        icon.surface_id
    };
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[0, 6, 11, serial])),
    );
    pump(&mut display, &mut state);
    assert!(state.drag.is_some());
    wire::send(
        &mut a,
        &wire::message(11, 10, &wire::u32s(&[(-21_i32) as u32, (-21_i32) as u32])),
    );
    wire::send(&mut a, &wire::message(11, 6, &[]));
    pump(&mut display, &mut state);
    let icon = state
        .window_snapshots()
        .into_iter()
        .find(|window| window.surface_id == icon_id)
        .unwrap();
    assert_eq!(
        (icon.frame.x, icon.frame.y, icon.width, icon.height),
        (0, 0, 1, 1)
    );
    assert_eq!(icon.pixels.as_ref(), &[4]);
    state.pointer_target = Some(second_id);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    assert!(!wire::events(&mut b)
        .iter()
        .any(|(obj, op, _)| *obj == 7 && *op == 1));
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    assert!(state.pointer_button(1, false));
    display.flush_clients().unwrap();
    assert!(wire::events(&mut a)
        .iter()
        .any(|(obj, op, _)| *obj == 7 && *op == 4));

    assert!(state
        .window_snapshots()
        .iter()
        .all(|window| window.surface_id != icon_id));

    // A v3 source is cancelled when the recipient accepts no offer.
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[12])));
    wire::send(&mut a, &wire::message(12, 2, &wire::u32s(&[1])));
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[12, 6, 0, serial])),
    );
    pump(&mut display, &mut state);
    state.pointer_target = Some(second_id);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    assert!(wire::events(&mut b)
        .iter()
        .any(|(obj, op, _)| *obj == 8 && *op == 1));
    assert!(state.pointer_button(1, false));
    display.flush_clients().unwrap();
    let rejected = wire::events(&mut b);
    assert!(rejected.iter().any(|(obj, op, _)| *obj == 8 && *op == 2));
    assert!(!rejected.iter().any(|(obj, op, _)| *obj == 8 && *op == 4));
    assert!(
        wire::events(&mut a)
            .iter()
            .any(|(obj, op, _)| *obj == 12 && *op == 2),
        "unaccepted v3 drag must be cancelled"
    );

    // Destroying the source while over a recipient ends the drag and leaves
    // every still-live recipient device.
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[13])));
    wire::send(&mut a, &wire::message(13, 2, &wire::u32s(&[1])));
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[13, 6, 0, serial])),
    );
    pump(&mut display, &mut state);
    state.pointer_target = Some(second_id);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    assert!(wire::events(&mut b)
        .iter()
        .any(|(obj, op, _)| *obj == 8 && *op == 1));
    wire::send(&mut a, &wire::message(13, 1, &[]));
    pump(&mut display, &mut state);
    assert!(state.drag.is_none());
    assert!(wire::events(&mut b)
        .iter()
        .any(|(obj, op, _)| *obj == 8 && *op == 2));
    state.pointer_button(1, false);

    // Finishing a sibling after another offer won is a protocol error.
    wire::send(&mut b, &wire::message(sibling, 3, &[]));
    pump(&mut display, &mut state);
    assert!(wire::events(&mut b)
        .iter()
        .any(|(obj, op, _)| *obj == 1 && *op == 0));

    // A surface with an existing role cannot become a drag icon.
    state.pointer_target = Some(first_id);
    state.pointer_motion(20, 20);
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    state
        .surfaces
        .iter()
        .find(|surface| surface.shared.lock().unwrap().surface_id == first_id)
        .unwrap()
        .shared
        .lock()
        .unwrap()
        .role_assigned = true;
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[0, 6, 6, serial])),
    );
    pump(&mut display, &mut state);
    assert!(
        wire::events(&mut a)
            .iter()
            .any(|(obj, op, _)| *obj == 1 && *op == 0),
        "role conflict must be a protocol error"
    );
}

#[test]
fn viewport_only_commit_never_rereads_released_shm() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::FileExt;
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let compositor = events
        .iter()
        .find_map(|(obj, op, p)| {
            if *obj != 2 || *op != 0 {
                return None;
            }
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            (&p[8..8 + len - 1] == b"wl_compositor")
                .then(|| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        })
        .unwrap();
    let mut args = wire::u32s(&[compositor]);
    args.extend(wire::string("wl_compositor"));
    args.extend(wire::u32s(&[6, 3]));
    wire::send(&mut peer, &wire::message(2, 0, &args));
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[4])));
    pump(&mut display, &mut state);
    let file = shm_file(&[1, 2, 3, 0, 4, 5, 6, 0]);
    let pool =
        super::WaylandShmPoolState::new(OwnedFd::from(file.try_clone().unwrap()), 8, test_ticket())
            .unwrap();
    let buffer = shm_buffer(Arc::new(std::sync::Mutex::new(pool)), 0, 2, 1, 8);
    let original = copy_pixels(&buffer).unwrap().0;
    {
        let mut surface = state.surfaces[0].shared.lock().unwrap();
        surface.current_buffer = Some(buffer);
        surface.original_pixels = original.clone();
        surface.original_width = 2;
        surface.original_height = 1;
        surface.pixels = original;
        surface.width = 2;
        surface.height = 1;
        surface.stride_pixels = 2;
        surface.pending_viewport.destination = Some((1, 1));
    }
    file.write_all_at(&[9; 8], 0).unwrap();
    wire::send(&mut peer, &wire::message(4, 6, &[]));
    pump(&mut display, &mut state);
    let surface = state.surfaces[0].shared.lock().unwrap();
    if state.output_scale == 2 {
        assert_eq!(
            surface.pixels.as_ref(),
            &[0xff03_0201, 0xff06_0504, 0xff03_0201, 0xff06_0504]
        );
    } else {
        assert_eq!(surface.pixels.as_ref(), &[0xff06_0504]);
    }
    assert_eq!(
        surface.original_pixels.as_ref(),
        &[0xff03_0201, 0xff06_0504]
    );
    assert!(
        !surface.commit.is_busy(),
        "viewport-only commit must not queue a client-buffer read"
    );
}

#[test]
fn data_device_modern_winner_excludes_legacy_and_incompatible_offers() {
    use std::os::fd::AsRawFd;
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    state.display_handle = Some(display.handle());
    let (server_a, mut a) = std::os::unix::net::UnixStream::pair().unwrap();
    let (server_b, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
    for server in [server_a, server_b] {
        display
            .handle()
            .insert_client(server, Arc::new(super::WaylandClientState::default()))
            .unwrap();
    }
    for peer in [&mut a, &mut b] {
        wire::send(peer, &wire::message(1, 1, &wire::u32s(&[2])));
    }
    pump(&mut display, &mut state);
    for (peer, manager_version) in [(&mut a, 3), (&mut b, 2)] {
        let mut names = std::collections::HashMap::new();
        for (obj, op, p) in wire::events(peer) {
            if obj == 2 && op == 0 {
                let name = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
                names.insert(String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(), name);
            }
        }
        for (iface, ver, id) in [
            ("wl_compositor", 6, 3),
            ("wl_seat", 7, 4),
            ("wl_data_device_manager", manager_version, 5),
        ] {
            let mut args = wire::u32s(&[names[iface]]);
            args.extend(wire::string(iface));
            args.extend(wire::u32s(&[ver, id]));
            wire::send(peer, &wire::message(2, 0, &args));
        }
        wire::send(peer, &wire::message(3, 0, &wire::u32s(&[6])));
        wire::send(peer, &wire::message(5, 1, &wire::u32s(&[7, 4])));
        if manager_version == 2 {
            let mut args = wire::u32s(&[names["wl_data_device_manager"]]);
            args.extend(wire::string("wl_data_device_manager"));
            args.extend(wire::u32s(&[3, 8]));
            wire::send(peer, &wire::message(2, 0, &args));
            wire::send(peer, &wire::message(8, 1, &wire::u32s(&[9, 4])));
            wire::send(peer, &wire::message(5, 1, &wire::u32s(&[10, 4])));
            wire::send(peer, &wire::message(8, 1, &wire::u32s(&[11, 4])));
        }
    }
    pump(&mut display, &mut state);
    wire::events(&mut a);
    wire::events(&mut b);
    for (index, surface) in state.surfaces.iter().enumerate() {
        let mut surface = surface.shared.lock().unwrap();
        surface.frame = Rect {
            x: 10 + index * 100,
            y: 10,
            width: 50,
            height: 50,
        };
        surface.decoration_server = false;
        surface.width = 50;
        surface.height = 50;
        surface.stride_pixels = 50;
        surface.pixels = Arc::new(vec![0xff00_0000; 2500]);
    }
    let first = state.surfaces[0].shared.lock().unwrap().surface_id;
    let second = state.surfaces[1].shared.lock().unwrap().surface_id;
    state.pointer_target = Some(first);
    state.pointer_x = 20;
    state.pointer_y = 20;
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[8])));
    wire::send(&mut a, &wire::message(8, 0, &wire::string("text/plain")));
    wire::send(&mut a, &wire::message(8, 2, &wire::u32s(&[1])));
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[8, 6, 0, serial])),
    );
    pump(&mut display, &mut state);
    state.pointer_target = Some(second);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    let events = wire::events(&mut b);
    let offer = events
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let find_offer = |device| {
        events
            .iter()
            .find(|(obj, op, _)| *obj == device && *op == 0)
            .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
            .unwrap()
    };
    let legacy2 = find_offer(10);
    let modern = find_offer(9);
    let incompatible = find_offer(11);
    let incompatible_serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 11 && *op == 1)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let mut rejected_accept = wire::u32s(&[incompatible_serial]);
    rejected_accept.extend(wire::string("text/plain"));
    wire::send(&mut b, &wire::message(incompatible, 0, &rejected_accept));
    // Move-only support cannot match the copy-only source.
    wire::send(
        &mut b,
        &wire::message(incompatible, 4, &wire::u32s(&[2, 2])),
    );
    let modern_serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 9 && *op == 1)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let mut accept = wire::u32s(&[modern_serial]);
    accept.extend(wire::string("text/plain"));
    wire::send(&mut b, &wire::message(modern, 0, &accept));
    // Source supports copy; destination may ordinarily prefer unsupported move.
    wire::send(&mut b, &wire::message(modern, 4, &wire::u32s(&[3, 2])));
    pump(&mut display, &mut state);
    let negotiation = wire::events(&mut b);
    assert!(negotiation
        .iter()
        .any(|(obj, op, p)| *obj == modern && *op == 2 && p == &wire::u32s(&[1])));
    assert!(!negotiation.iter().any(|(obj, op, _)| *obj == 1 && *op == 0));
    wire::events(&mut a);
    assert!(state.pointer_button(1, false));
    display.flush_clients().unwrap();
    let source_events = wire::events(&mut a);
    assert!(!source_events
        .iter()
        .any(|(obj, op, _)| *obj == 8 && *op == 4));
    let dropped = wire::events(&mut b);
    assert!(dropped.iter().any(|(obj, op, _)| *obj == 9 && *op == 4));
    for device in [7, 10, 11] {
        assert!(!dropped
            .iter()
            .any(|(obj, op, _)| *obj == device && *op == 4));
    }
    let (read_end, write_end) = std::os::unix::net::UnixStream::pair().unwrap();
    for legacy in [offer, legacy2] {
        wire::send_fd(
            &b,
            &wire::message(legacy, 1, &wire::string("text/plain")),
            write_end.as_raw_fd(),
        );
    }
    drop(write_end);
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut a)
        .iter()
        .any(|(obj, op, _)| *obj == 8 && *op == 1));
    read_end.set_nonblocking(true).unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(std::io::Read::read(&mut &read_end, &mut byte).unwrap(), 0);
    wire::send(&mut b, &wire::message(modern, 3, &[]));
    pump(&mut display, &mut state);
    assert_eq!(
        wire::events(&mut a)
            .iter()
            .filter(|(obj, op, _)| *obj == 8 && *op == 4)
            .count(),
        1
    );
}

fn wait_for_snapshot(state: &mut super::WaylandState) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while state
        .surfaces
        .iter()
        .any(|surface| surface.shared.lock().unwrap().commit.is_busy())
    {
        assert!(std::time::Instant::now() < deadline, "snapshot timed out");
        state.pump_snapshots(&mut []);
        std::thread::yield_now();
    }
}

#[test]
fn undamaged_replacement_uses_original_buffer_dimensions_for_viewport() {
    use std::os::fd::AsRawFd;
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (obj, op, p) in wire::events(&mut peer) {
        if obj == 2 && op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(),
                u32::from_ne_bytes(p[..4].try_into().unwrap()),
            );
        }
    }
    for (iface, ver, id) in [
        ("wl_compositor", 6, 3),
        ("wp_viewporter", 1, 4),
        ("wl_shm", 1, 5),
    ] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[6])));
    wire::send(&mut peer, &wire::message(4, 1, &wire::u32s(&[7, 6])));
    let mut bytes = vec![0x11; 8 * 8 * 4];
    bytes.extend(vec![0x22; 4 * 4 * 4]);
    let file = shm_file(&bytes);
    wire::send_fd(
        &peer,
        &wire::message(5, 0, &wire::u32s(&[8, bytes.len() as u32])),
        file.as_raw_fd(),
    );
    wire::send(
        &mut peer,
        &wire::message(8, 0, &wire::u32s(&[9, 0, 8, 8, 32, 1])),
    );
    wire::send(
        &mut peer,
        &wire::message(8, 0, &wire::u32s(&[10, 256, 4, 4, 16, 1])),
    );
    wire::send(&mut peer, &wire::message(7, 2, &wire::u32s(&[4, 4])));
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[9, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    state.flush_buffer_releases();
    display.flush_clients().unwrap();
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 9 && *op == 0));
    assert_eq!(state.surfaces[0].shared.lock().unwrap().original_width, 8);
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    state.flush_buffer_releases();
    display.flush_clients().unwrap();
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 10 && *op == 0));
    wire::send(&mut peer, &wire::message(7, 2, &wire::u32s(&[2, 2])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    let scale = state.output_scale.max(1) as usize;
    let surface = state.surfaces[0].shared.lock().unwrap();
    assert_eq!((surface.original_width, surface.original_height), (4, 4));
    assert_eq!(surface.original_pixels.len(), 16);
    assert_eq!((surface.width, surface.height), (2 * scale, 2 * scale));
    assert_eq!(surface.pixels.as_ref(), &vec![0xff22_2222; 4 * scale * scale][..]);
}

/// A surface that showed content under another role (a subsurface) and then
/// becomes a toplevel starts unmapped, so its decoration is not refused for the
/// stale buffer.
#[test]
fn a_surface_taking_the_toplevel_role_drops_stale_content_before_its_decoration() {
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (object, opcode, payload) in wire::events(&mut peer) {
        if object == 2 && opcode == 0 {
            let name = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let len = u32::from_ne_bytes(payload[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(payload[8..8 + len - 1].to_vec()).unwrap(),
                name,
            );
        }
    }
    for (interface, version, id) in [
        ("wl_compositor", 6, 3),
        ("xdg_wm_base", 6, 4),
        ("zxdg_decoration_manager_v1", 1, 5),
    ] {
        let mut args = wire::u32s(&[names[interface]]);
        args.extend(wire::string(interface));
        args.extend(wire::u32s(&[version, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[6])));
    pump(&mut display, &mut state);
    let file = shm_file(&[1, 2, 3, 0, 4, 5, 6, 0]);
    let pool =
        super::WaylandShmPoolState::new(std::os::fd::OwnedFd::from(file.try_clone().unwrap()), 8, test_ticket())
            .unwrap();
    let buffer = shm_buffer(Arc::new(std::sync::Mutex::new(pool)), 0, 2, 1, 8);
    {
        let mut surface = state.surfaces[0].shared.lock().unwrap();
        surface.current_buffer = Some(buffer);
        surface.width = 2;
        surface.height = 1;
    }
    wire::events(&mut peer);
    wire::send(&mut peer, &wire::message(4, 2, &wire::u32s(&[7, 6])));
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[8])));
    wire::send(&mut peer, &wire::message(5, 1, &wire::u32s(&[9, 8])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    assert!(
        !events.iter().any(|(object, opcode, _)| *object == 1 && *opcode == 0),
        "a decoration for a new toplevel must not raise wl_display.error: {events:?}"
    );
    let surface = state.surfaces[0].shared.lock().unwrap();
    assert!(surface.current_buffer.is_none());
    assert!(surface.decoration.is_some());
}

/// A dialog (`xdg_toplevel.set_parent`) is centered over its parent the first
/// time it maps, and only then; a cycle of parents is a protocol error.
#[test]
fn a_transient_toplevel_is_centered_over_its_parent_once() {
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (object, opcode, payload) in wire::events(&mut peer) {
        if object == 2 && opcode == 0 {
            let name = u32::from_ne_bytes(payload[0..4].try_into().unwrap());
            let len = u32::from_ne_bytes(payload[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(payload[8..8 + len - 1].to_vec()).unwrap(),
                name,
            );
        }
    }
    for (interface, id) in [("wl_compositor", 3), ("xdg_wm_base", 4)] {
        let mut args = wire::u32s(&[names[interface]]);
        args.extend(wire::string(interface));
        args.extend(wire::u32s(&[6, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    // Parent: surface 5, xdg_surface 6, toplevel 7. Dialog: 8, 9, 10.
    for (surface, xdg, toplevel) in [(5, 6, 7), (8, 9, 10)] {
        wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[surface])));
        wire::send(&mut peer, &wire::message(4, 2, &wire::u32s(&[xdg, surface])));
        wire::send(&mut peer, &wire::message(xdg, 1, &wire::u32s(&[toplevel])));
    }
    wire::send(&mut peer, &wire::message(10, 1, &wire::u32s(&[7])));
    pump(&mut display, &mut state);
    wire::events(&mut peer);

    let parent = state.surfaces[0].shared.clone();
    let dialog = state.surfaces[1].shared.clone();
    let parent_id = parent.lock().unwrap().surface_id;
    assert_eq!(dialog.lock().unwrap().parent_surface_id, Some(parent_id));

    parent.lock().unwrap().frame = Rect { x: 400, y: 200, width: 400, height: 300 };
    dialog.lock().unwrap().frame = Rect { x: 10, y: 10, width: 200, height: 100 };
    state.center_over_parent_once(&dialog);
    let placed = dialog.lock().unwrap().frame;
    assert_eq!((placed.x, placed.y), (500, 300), "centered over the parent");

    // A Wine popup first commits a stale, larger buffer: a later buffer of
    // another size keeps the parent's center.
    {
        let mut dialog = dialog.lock().unwrap();
        super::WaylandState::apply_committed_buffer_frame(&mut dialog, 100, 60, 1024, 768);
        let frame = dialog.frame;
        assert_eq!(
            (frame.x + frame.width / 2, frame.y + frame.height / 2),
            (600, 350),
            "still centered after the size changed: {frame:?}"
        );
    }

    // Once: a later move by the user is not undone, nor re-centered.
    let (surface_id, moved_y) = {
        let dialog = dialog.lock().unwrap();
        (dialog.surface_id, dialog.frame.y)
    };
    assert!(state.move_surface(surface_id, 50, moved_y));
    state.center_over_parent_once(&dialog);
    assert_eq!(dialog.lock().unwrap().frame.x, 50);
    super::WaylandState::apply_committed_buffer_frame(&mut dialog.lock().unwrap(), 120, 80, 1024, 768);
    assert_eq!(dialog.lock().unwrap().frame.x, 50);

    // Reproduce the win-ui-test input path: clicking the owner raises it
    // past its dialog. Owner lookup must not re-lock the dialog during a snapshot.
    {
        let mut dialog = dialog.lock().unwrap();
        dialog.width = 1;
        dialog.height = 1;
        dialog.stride_pixels = 1;
        dialog.pixels = Arc::new(vec![0xff00_0000]);
    }
    assert!(state.focus_surface(parent_id));
    assert!(Arc::ptr_eq(&state.surfaces[0].shared, &dialog));
    for minimized in [false, true, false] {
        parent.lock().unwrap().minimized = minimized;
        let snapshots = state.window_snapshots();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].surface_id, surface_id);
        assert_eq!(snapshots[0].minimized, minimized);
    }

    // The parent cannot be made a child of its own descendant.
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[10])));
    pump(&mut display, &mut state);
    assert!(
        wire::events(&mut peer)
            .iter()
            .any(|(object, opcode, _)| *object == 1 && *opcode == 0),
        "a parent cycle must raise wl_display.error"
    );
}

#[test]
fn xdg_ack_survives_later_decoration_configure_and_duplicate_is_error() {
    use std::os::fd::AsRawFd;
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (obj, op, p) in wire::events(&mut peer) {
        if obj == 2 && op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(),
                u32::from_ne_bytes(p[..4].try_into().unwrap()),
            );
        }
    }
    for (iface, ver, id) in [
        ("wl_compositor", 6, 3),
        ("wl_shm", 1, 4),
        ("xdg_wm_base", 6, 5),
        ("zxdg_decoration_manager_v1", 1, 6),
    ] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[7])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[8, 7])));
    wire::send(&mut peer, &wire::message(8, 1, &wire::u32s(&[9])));
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 9])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    wire::send(&mut peer, &wire::message(8, 4, &wire::u32s(&[serial])));
    wire::send(&mut peer, &wire::message(10, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 8 && *op == 0));
    assert_eq!(
        state.surfaces[0].shared.lock().unwrap().acknowledged_serial,
        serial
    );
    let file = shm_file(&[0x33; 16]);
    wire::send_fd(
        &peer,
        &wire::message(4, 0, &wire::u32s(&[11, 16])),
        file.as_raw_fd(),
    );
    wire::send(
        &mut peer,
        &wire::message(11, 0, &wire::u32s(&[12, 0, 2, 2, 8, 1])),
    );
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[12, 0, 0])));
    wire::send(&mut peer, &wire::message(7, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    state.flush_buffer_releases();
    display.flush_clients().unwrap();
    let events = wire::events(&mut peer);
    assert!(!events.iter().any(|(obj, op, _)| *obj == 1 && *op == 0));
    assert!(events.iter().any(|(obj, op, _)| *obj == 12 && *op == 0));
    let scale = state.output_scale.max(1) as usize;
    let surface = state.surfaces[0].shared.lock().unwrap();
    assert_eq!((surface.width, surface.height), (2 * scale, 2 * scale));
    assert!(!surface.decoration_server);
    drop(surface);
    wire::send(&mut peer, &wire::message(8, 4, &wire::u32s(&[serial])));
    pump(&mut display, &mut state);
    let error = wire::events(&mut peer)
        .into_iter()
        .find(|(obj, op, _)| *obj == 1 && *op == 0)
        .unwrap();
    assert_eq!(
        u32::from_ne_bytes(error.2[4..8].try_into().unwrap()),
        4,
        "xdg_surface.invalid_serial"
    );
}

#[test]
fn data_device_dropped_ask_rejects_preferred_action_outside_source_mask() {
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    state.display_handle = Some(display.handle());
    let (server_a, mut a) = std::os::unix::net::UnixStream::pair().unwrap();
    let (server_b, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
    for server in [server_a, server_b] {
        display
            .handle()
            .insert_client(server, Arc::new(super::WaylandClientState::default()))
            .unwrap();
    }
    for peer in [&mut a, &mut b] {
        wire::send(peer, &wire::message(1, 1, &wire::u32s(&[2])));
    }
    pump(&mut display, &mut state);
    for (peer, manager_version) in [(&mut a, 3), (&mut b, 2)] {
        let mut names = std::collections::HashMap::new();
        for (obj, op, p) in wire::events(peer) {
            if obj == 2 && op == 0 {
                let name = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
                names.insert(String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(), name);
            }
        }
        for (iface, ver, id) in [
            ("wl_compositor", 6, 3),
            ("wl_seat", 7, 4),
            ("wl_data_device_manager", manager_version, 5),
        ] {
            let mut args = wire::u32s(&[names[iface]]);
            args.extend(wire::string(iface));
            args.extend(wire::u32s(&[ver, id]));
            wire::send(peer, &wire::message(2, 0, &args));
        }
        wire::send(peer, &wire::message(3, 0, &wire::u32s(&[6])));
        wire::send(peer, &wire::message(5, 1, &wire::u32s(&[7, 4])));
        if manager_version == 2 {
            let mut args = wire::u32s(&[names["wl_data_device_manager"]]);
            args.extend(wire::string("wl_data_device_manager"));
            args.extend(wire::u32s(&[3, 8]));
            wire::send(peer, &wire::message(2, 0, &args));
            wire::send(peer, &wire::message(8, 1, &wire::u32s(&[9, 4])));
            wire::send(peer, &wire::message(5, 1, &wire::u32s(&[10, 4])));
            wire::send(peer, &wire::message(8, 1, &wire::u32s(&[11, 4])));
        }
    }
    pump(&mut display, &mut state);
    wire::events(&mut a);
    wire::events(&mut b);
    for (index, surface) in state.surfaces.iter().enumerate() {
        let mut surface = surface.shared.lock().unwrap();
        surface.frame = Rect {
            x: 10 + index * 100,
            y: 10,
            width: 50,
            height: 50,
        };
        surface.decoration_server = false;
        surface.width = 50;
        surface.height = 50;
        surface.stride_pixels = 50;
        surface.pixels = Arc::new(vec![0xff00_0000; 2500]);
    }
    let first = state.surfaces[0].shared.lock().unwrap().surface_id;
    let second = state.surfaces[1].shared.lock().unwrap().surface_id;
    state.pointer_target = Some(first);
    state.pointer_x = 20;
    state.pointer_y = 20;
    assert!(state.pointer_button(1, true));
    let serial = state.pointer_grab_serial.unwrap();
    wire::send(&mut a, &wire::message(5, 0, &wire::u32s(&[8])));
    wire::send(&mut a, &wire::message(8, 0, &wire::string("text/plain")));
    wire::send(&mut a, &wire::message(8, 2, &wire::u32s(&[5])));
    wire::send(
        &mut a,
        &wire::message(7, 0, &wire::u32s(&[8, 6, 0, serial])),
    );
    pump(&mut display, &mut state);
    state.pointer_target = Some(second);
    state.pointer_motion(120, 20);
    display.flush_clients().unwrap();
    let events = wire::events(&mut b);
    let _offer = events
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let find_offer = |device| {
        events
            .iter()
            .find(|(obj, op, _)| *obj == device && *op == 0)
            .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
            .unwrap()
    };
    let _legacy2 = find_offer(10);
    let modern = find_offer(9);
    let modern_serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 9 && *op == 1)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .unwrap();
    let mut accept = wire::u32s(&[modern_serial]);
    accept.extend(wire::string("text/plain"));
    wire::send(&mut b, &wire::message(modern, 0, &accept));
    // The accepted ask action remains open until a final selection.
    wire::send(&mut b, &wire::message(modern, 4, &wire::u32s(&[5, 4])));
    pump(&mut display, &mut state);
    let negotiation = wire::events(&mut b);
    assert!(negotiation
        .iter()
        .any(|(obj, op, p)| *obj == modern && *op == 2 && p == &wire::u32s(&[4])));
    assert!(!negotiation.iter().any(|(obj, op, _)| *obj == 1 && *op == 0));
    wire::events(&mut a);
    assert!(state.pointer_button(1, false));
    display.flush_clients().unwrap();
    wire::events(&mut a);
    let dropped = wire::events(&mut b);
    assert!(dropped.iter().any(|(obj, op, _)| *obj == 9 && *op == 4));
    wire::send(&mut b, &wire::message(modern, 4, &wire::u32s(&[3, 2])));
    pump(&mut display, &mut state);
    let error = wire::events(&mut b)
        .into_iter()
        .find(|(obj, op, _)| *obj == 1 && *op == 0)
        .unwrap();
    assert_eq!(
        u32::from_ne_bytes(error.2[4..8].try_into().unwrap()),
        2,
        "wl_data_offer.invalid_action"
    );
}

#[test]
fn cleanup_disconnected_client_retires_surfaces_and_clears_focus_and_resources() {
    use std::collections::HashMap;
    use std::os::unix::net::UnixStream;

    let mut display = test_display();
    let mut state = super::WaylandState::new(800, 600);
    state.display_handle = Some(display.handle());
    super::create_wayland_globals(&display.handle());

    let (server_end, mut sock) = UnixStream::pair().expect("socket pair");
    sock.set_nonblocking(true).unwrap();
    let client = display
        .handle()
        .insert_client(server_end, Arc::new(super::WaylandClientState::default()))
        .expect("client");
    let client_id = client.id();

    wire::send(&mut sock, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = HashMap::new();
    for (_, op, p) in wire::events(&mut sock) {
        if op == 0 {
            let name = u32::from_ne_bytes(p[0..4].try_into().unwrap());
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(), name);
        }
    }
    for (iface, ver, id) in [("wl_seat", 7, 3), ("wl_output", 4, 4), ("wl_compositor", 6, 5)] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut sock, &wire::message(2, 0, &args));
    }
    wire::send(&mut sock, &wire::message(3, 0, &wire::u32s(&[6])));
    wire::send(&mut sock, &wire::message(3, 1, &wire::u32s(&[7])));
    wire::send(&mut sock, &wire::message(5, 0, &wire::u32s(&[8])));
    pump(&mut display, &mut state);

    let surface_res = state
        .surfaces
        .last()
        .unwrap()
        .shared
        .lock()
        .unwrap()
        .resource
        .clone()
        .unwrap();
    state.pointer_focus = Some(super::PointerFocus {
        surface: surface_res.clone(),
        client_id: client_id.clone(),
        surface_x: 1.0,
        surface_y: 1.0,
    });
    state.keyboard_focus = Some(super::KeyboardFocus {
        surface: surface_res,
        client_id: client_id.clone(),
    });
    state.pointer_button_down = true;
    state.pointer_grab_serial = Some(42);
    state.record_input_serial(42, client_id.clone());

    state.cleanup_disconnected_client(&client_id);

    assert!(state.surfaces.is_empty());
    assert!(state.pointer_resources.is_empty());
    assert!(state.keyboard_resources.is_empty());
    assert!(state.output_resources.is_empty());
    assert!(state.input_serials.is_empty());
    assert!(state.pointer_focus.is_none());
    assert!(state.keyboard_focus.is_none());
    assert!(!state.pointer_button_down);
    assert!(state.pointer_grab_serial.is_none());
}

#[test]
fn keyboard_is_advertised_gets_a_keymap_and_receives_evdev_keys_with_modifiers() {
    use crate::sys::{InputEvent, INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, INPUT_ACTION_REPEATED, INPUT_KIND_KEYBOARD};
    use keyboard_core::{KeyCode, Modifiers};
    use std::collections::HashMap;
    use std::os::unix::net::UnixStream;

    let mut display = test_display();
    let mut state = super::WaylandState::new(800, 600);
    state.display_handle = Some(display.handle());
    super::create_wayland_globals(&display.handle());
    let (server_end, mut sock) = UnixStream::pair().expect("socket pair");
    sock.set_nonblocking(true).unwrap();
    let client = display
        .handle()
        .insert_client(server_end, Arc::new(super::WaylandClientState::default()))
        .expect("client");
    let client_id = client.id();

    wire::send(&mut sock, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = HashMap::new();
    for (_, op, p) in wire::events(&mut sock) {
        if op == 0 {
            let name = u32::from_ne_bytes(p[0..4].try_into().unwrap());
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(), name);
        }
    }
    for (iface, ver, id) in [("wl_seat", 7, 3), ("wl_compositor", 6, 4)] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut sock, &wire::message(2, 0, &args));
    }
    wire::send(&mut sock, &wire::message(4, 0, &wire::u32s(&[5])));
    pump(&mut display, &mut state);
    let seat_events = wire::events(&mut sock);
    let capabilities = seat_events
        .iter()
        .find(|(object, opcode, _)| *object == 3 && *opcode == 0)
        .expect("wl_seat.capabilities");
    assert_eq!(
        u32::from_ne_bytes(capabilities.2[..4].try_into().unwrap()),
        3,
        "pointer | keyboard"
    );

    // wl_seat.get_keyboard(id = 6)
    wire::send(&mut sock, &wire::message(3, 1, &wire::u32s(&[6])));
    pump(&mut display, &mut state);
    let setup = wire::events(&mut sock);
    let keymap = setup
        .iter()
        .find(|(object, opcode, _)| *object == 6 && *opcode == 0)
        .expect("wl_keyboard.keymap");
    assert_eq!(u32::from_ne_bytes(keymap.2[..4].try_into().unwrap()), 1, "xkb_v1");
    assert!(u32::from_ne_bytes(keymap.2[4..8].try_into().unwrap()) > 1000);
    let repeat = setup
        .iter()
        .find(|(object, opcode, _)| *object == 6 && *opcode == 5)
        .expect("wl_keyboard.repeat_info");
    assert_eq!(repeat.2.len(), 8);

    let surface = state
        .surfaces
        .last()
        .unwrap()
        .shared
        .lock()
        .unwrap()
        .resource
        .clone()
        .unwrap();
    state.set_keyboard_focus(Some(super::KeyboardFocus {
        surface,
        client_id: client_id.clone(),
    }));
    pump(&mut display, &mut state);
    let focus = wire::events(&mut sock);
    assert!(focus.iter().any(|(o, op, _)| *o == 6 && *op == 1), "wl_keyboard.enter");

    let key = |code: KeyCode, action: u16, modifiers: Modifiers| InputEvent {
        kind: INPUT_KIND_KEYBOARD,
        action,
        code: code as u32,
        value0: 0,
        value1: 0,
        modifiers: u32::from(modifiers.bits()),
        text: 0,
    };

    // Q is evdev KEY_Q = 16, not the RustOS enumeration value.
    assert!(state.keyboard_input(key(KeyCode::Q, INPUT_ACTION_PRESSED, Modifiers::empty())));
    pump(&mut display, &mut state);
    let events = wire::events(&mut sock);
    let sent = events
        .iter()
        .find(|(o, op, _)| *o == 6 && *op == 3)
        .expect("wl_keyboard.key");
    assert_eq!(u32::from_ne_bytes(sent.2[8..12].try_into().unwrap()), 16);
    assert_eq!(u32::from_ne_bytes(sent.2[12..16].try_into().unwrap()), 1);
    assert!(
        !events.iter().any(|(o, op, _)| *o == 6 && *op == 4),
        "an unchanged modifier state is not re-announced"
    );

    // Pressing Shift announces the depressed Shift modifier after the key.
    assert!(state.keyboard_input(key(KeyCode::LeftShift, INPUT_ACTION_PRESSED, Modifiers::SHIFT)));
    pump(&mut display, &mut state);
    let events = wire::events(&mut sock);
    let modifiers = events
        .iter()
        .find(|(o, op, _)| *o == 6 && *op == 4)
        .expect("wl_keyboard.modifiers");
    assert_eq!(u32::from_ne_bytes(modifiers.2[4..8].try_into().unwrap()), 1);

    // A server-side repeat is consumed: clients repeat from repeat_info.
    assert!(state.keyboard_input(key(KeyCode::Q, INPUT_ACTION_REPEATED, Modifiers::SHIFT)));
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut sock).iter().any(|(o, op, _)| *o == 6 && *op == 3));

    assert!(state.keyboard_input(key(KeyCode::LeftShift, INPUT_ACTION_RELEASED, Modifiers::empty())));
    pump(&mut display, &mut state);
    let events = wire::events(&mut sock);
    let modifiers = events
        .iter()
        .find(|(o, op, _)| *o == 6 && *op == 4)
        .expect("wl_keyboard.modifiers on release");
    assert_eq!(u32::from_ne_bytes(modifiers.2[4..8].try_into().unwrap()), 0);

    for (code, linux) in [(KeyCode::Hangul, 122), (KeyCode::Hanja, 123)] {
        assert!(state.keyboard_input(key(code, INPUT_ACTION_PRESSED, Modifiers::empty())));
        assert!(state.keyboard_input(key(code, INPUT_ACTION_RELEASED, Modifiers::empty())));
        pump(&mut display, &mut state);
        let edges: Vec<_> = wire::events(&mut sock)
            .into_iter()
            .filter(|(object, opcode, _)| *object == 6 && *opcode == 3)
            .map(|(_, _, data)| {
                (u32::from_ne_bytes(data[8..12].try_into().unwrap()),
                 u32::from_ne_bytes(data[12..16].try_into().unwrap()))
            })
            .collect();
        assert_eq!(edges, [(linux, 1), (linux, 0)]);
    }
}

/// Registry global name for `interface`, via a fresh `wl_registry` (id `registry`).
fn global_name(
    display: &mut wayland_server::Display<super::WaylandState>,
    state: &mut super::WaylandState,
    sock: &mut std::os::unix::net::UnixStream,
    registry: u32,
    interface: &str,
) -> u32 {
    wire::send(sock, &wire::message(1, 1, &wire::u32s(&[registry])));
    pump(display, state);
    for (_, op, p) in wire::events(sock) {
        if op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            if &p[8..8 + len - 1] == interface.as_bytes() {
                return u32::from_ne_bytes(p[..4].try_into().unwrap());
            }
        }
    }
    panic!("{interface} is not advertised");
}

/// A client with a keyboard, an enabled `zwp_text_input_v3` (object 9) and the
/// keyboard focus. Returns the events seen during setup.
fn text_input_client() -> (
    wayland_server::Display<super::WaylandState>,
    super::WaylandState,
    std::os::unix::net::UnixStream,
    Vec<(u32, u16, Vec<u8>)>,
) {
    let (mut display, mut state, mut sock, client_id, surface) = seat_client();
    let name = global_name(&mut display, &mut state, &mut sock, 7, "zwp_text_input_manager_v3");
    let mut args = wire::u32s(&[name]);
    args.extend(wire::string("zwp_text_input_manager_v3"));
    args.extend(wire::u32s(&[1, 8]));
    wire::send(&mut sock, &wire::message(7, 0, &args));
    // get_text_input(id 9, seat 3); enable; commit. `seat_client` made keyboard 6.
    wire::send(&mut sock, &wire::message(8, 1, &wire::u32s(&[9, 3])));
    state.set_keyboard_focus(Some(super::KeyboardFocus { surface, client_id }));
    wire::send(&mut sock, &wire::message(9, 1, &[]));
    wire::send(&mut sock, &wire::message(9, 7, &[]));
    pump(&mut display, &mut state);
    let setup = wire::events(&mut sock);
    (display, state, sock, setup)
}

#[test]
fn a_held_hangul_key_is_repeated_by_the_input_method_until_released() {
    use crate::sys::{InputEvent, INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, INPUT_KIND_KEYBOARD};
    use keyboard_core::{KeyCode, Modifiers};
    use std::time::{Duration, Instant};

    let (mut display, mut state, mut sock, _) = text_input_client();
    let key = |code: KeyCode, action: u16| InputEvent {
        kind: INPUT_KIND_KEYBOARD,
        action,
        code: code as u32,
        value0: 0,
        value1: 0,
        modifiers: u32::from(Modifiers::empty().bits()),
        text: 0,
    };
    let commits = |sock: &mut std::os::unix::net::UnixStream| -> Vec<String> {
        wire::events(sock)
            .into_iter()
            .filter(|(o, op, _)| *o == 9 && *op == 3)
            .filter_map(|(_, _, p)| {
                let len = u32::from_ne_bytes(p[..4].try_into().unwrap()) as usize;
                (len > 0).then(|| String::from_utf8(p[4..4 + len - 1].to_vec()).unwrap())
            })
            .collect()
    };
    assert!(state.keyboard_input(key(KeyCode::Hangul, INPUT_ACTION_PRESSED)));
    assert!(state.keyboard_input(key(KeyCode::Hangul, INPUT_ACTION_RELEASED)));
    for code in [KeyCode::G, KeyCode::K] {
        assert!(state.keyboard_input(key(code, INPUT_ACTION_PRESSED)));
        assert!(state.keyboard_input(key(code, INPUT_ACTION_RELEASED)));
    }
    pump(&mut display, &mut state);
    wire::events(&mut sock);

    // Hold ㅏ: nothing repeats before the delay, then 하 is committed and
    // another ㅏ starts, once per interval.
    assert!(state.keyboard_input(key(KeyCode::K, INPUT_ACTION_PRESSED)));
    let held = Instant::now();
    state.ime_repeat_tick(held);
    pump(&mut display, &mut state);
    assert_eq!(commits(&mut sock), ["하"]);
    assert!(state.next_ime_repeat().unwrap() > held + Duration::from_millis(500));
    state.ime_repeat_tick(held + Duration::from_millis(700));
    pump(&mut display, &mut state);
    assert_eq!(commits(&mut sock), ["ㅏ"], "one repeat per due tick");
    assert!(state.next_ime_repeat().is_some());

    assert!(state.keyboard_input(key(KeyCode::K, INPUT_ACTION_RELEASED)));
    assert!(state.next_ime_repeat().is_none(), "release stops the repeat");
    state.ime_repeat_tick(held + Duration::from_secs(5));
    pump(&mut display, &mut state);
    assert!(commits(&mut sock).is_empty());
}

#[test]
fn text_input_receives_hangul_preedit_and_commits_before_the_key_that_ends_it() {
    use crate::sys::{InputEvent, INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, INPUT_KIND_KEYBOARD};
    use keyboard_core::{KeyCode, Modifiers};

    let (mut display, mut state, mut sock, setup) = text_input_client();
    assert!(setup.iter().any(|e| e.0 == 9 && e.1 == 0), "text_input.enter: {setup:?}");

    let key = |code: KeyCode, action: u16, modifiers: Modifiers| InputEvent {
        kind: INPUT_KIND_KEYBOARD,
        action,
        code: code as u32,
        value0: 0,
        value1: 0,
        modifiers: u32::from(modifiers.bits()),
        text: 0,
    };
    let none = Modifiers::empty();
    let tap = |state: &mut super::WaylandState, code: KeyCode| {
        assert!(state.keyboard_input(key(code, INPUT_ACTION_PRESSED, none)));
        assert!(state.keyboard_input(key(code, INPUT_ACTION_RELEASED, none)));
    };
    // The text-input events of one `done`: (preedit, commit).
    let updates = |sock: &mut std::os::unix::net::UnixStream| {
        let mut out = Vec::new();
        let (mut preedit, mut commit) = (None, None);
        for (object, op, p) in wire::events(sock) {
            let text = |p: &[u8]| {
                let len = u32::from_ne_bytes(p[..4].try_into().unwrap()) as usize;
                (len > 0).then(|| String::from_utf8(p[4..4 + len - 1].to_vec()).unwrap())
            };
            match (object, op) {
                (9, 2) => preedit = text(&p),
                (9, 3) => commit = text(&p),
                (9, 5) => out.push((preedit.take(), commit.take())),
                (6, 3) => out.push((Some(format!("key {}", u32::from_ne_bytes(p[8..12].try_into().unwrap()))), None)),
                _ => {}
            }
        }
        out
    };

    // Latin mode: letters are ordinary wl_keyboard keys.
    tap(&mut state, KeyCode::G);
    pump(&mut display, &mut state);
    assert_eq!(updates(&mut sock), [(Some("key 34".into()), None), (Some("key 34".into()), None)]);

    // The Hangul key is consumed for a text-input client, then ㅎ ㅏ ㄴ.
    tap(&mut state, KeyCode::Hangul);
    for code in [KeyCode::G, KeyCode::K, KeyCode::S] {
        tap(&mut state, code);
    }
    pump(&mut display, &mut state);
    let seen = updates(&mut sock);
    assert_eq!(
        seen,
        [
            (Some("ㅎ".into()), None),
            (Some("하".into()), None),
            (Some("한".into()), None)
        ],
        "no raw wl_keyboard key may leak while composing"
    );

    // ㄴ+ㄱ is not a compound final, so 한 is committed and ㄱ starts the next syllable.
    tap(&mut state, KeyCode::R);
    pump(&mut display, &mut state);
    assert_eq!(updates(&mut sock), [(Some("ㄱ".into()), Some("한".into()))]);

    // Space ends the composition: the commit precedes the forwarded key.
    tap(&mut state, KeyCode::Space);
    pump(&mut display, &mut state);
    assert_eq!(
        updates(&mut sock),
        [(None, Some("ㄱ".into())), (Some("key 57".into()), None), (Some("key 57".into()), None)]
    );

    // Ctrl+letter is a shortcut, never Hangul.
    assert!(state.keyboard_input(key(KeyCode::C, INPUT_ACTION_PRESSED, Modifiers::CTRL)));
    pump(&mut display, &mut state);
    assert_eq!(updates(&mut sock), [(Some("key 46".into()), None)]);
}

#[test]
fn text_input_commits_that_only_publish_state_keep_the_composition() {
    use crate::sys::{InputEvent, INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, INPUT_KIND_KEYBOARD};
    use keyboard_core::{KeyCode, Modifiers};

    let (mut display, mut state, mut sock, _) = text_input_client();
    let key = |code: KeyCode, action: u16| InputEvent {
        kind: INPUT_KIND_KEYBOARD,
        action,
        code: code as u32,
        value0: 0,
        value1: 0,
        modifiers: u32::from(Modifiers::empty().bits()),
        text: 0,
    };
    let tap = |state: &mut super::WaylandState, code: KeyCode| {
        assert!(state.keyboard_input(key(code, INPUT_ACTION_PRESSED)));
        assert!(state.keyboard_input(key(code, INPUT_ACTION_RELEASED)));
    };
    let preedit_and_commit = |sock: &mut std::os::unix::net::UnixStream| {
        let mut last = (None, None);
        for (object, op, p) in wire::events(sock) {
            let text = |p: &[u8]| {
                let len = u32::from_ne_bytes(p[..4].try_into().unwrap()) as usize;
                (len > 0).then(|| String::from_utf8(p[4..4 + len - 1].to_vec()).unwrap())
            };
            match (object, op) {
                (9, 2) => last.0 = text(&p),
                (9, 3) => last.1 = text(&p),
                _ => {}
            }
        }
        last
    };

    tap(&mut state, KeyCode::Hangul);
    // A client publishes state with a bare `commit` after each edit
    // (set_cursor_rectangle, commit): that must not restart the syllable.
    for code in [KeyCode::G, KeyCode::K] {
        tap(&mut state, code);
        wire::send(&mut sock, &wire::message(9, 6, &wire::u32s(&[0, 0, 1, 1])));
        wire::send(&mut sock, &wire::message(9, 7, &[]));
        pump(&mut display, &mut state);
    }
    assert_eq!(preedit_and_commit(&mut sock).0, Some("하".into()));
    tap(&mut state, KeyCode::S);
    pump(&mut display, &mut state);
    assert_eq!(preedit_and_commit(&mut sock), (Some("한".into()), None));

    // Disabling (e.g. the user moved to another field) drops the composition.
    wire::send(&mut sock, &wire::message(9, 2, &[]));
    wire::send(&mut sock, &wire::message(9, 7, &[]));
    wire::send(&mut sock, &wire::message(9, 1, &[]));
    wire::send(&mut sock, &wire::message(9, 7, &[]));
    pump(&mut display, &mut state);
    wire::events(&mut sock);
    tap(&mut state, KeyCode::R);
    pump(&mut display, &mut state);
    assert_eq!(preedit_and_commit(&mut sock), (Some("ㄱ".into()), None), "no stale 한 committed");
}

#[test]
fn hangul_key_reaches_a_client_without_text_input() {
    use crate::sys::{InputEvent, INPUT_ACTION_PRESSED, INPUT_KIND_KEYBOARD};
    use keyboard_core::{KeyCode, Modifiers};

    let (mut display, mut state, mut sock, client_id, surface) = seat_client();
    state.set_keyboard_focus(Some(super::KeyboardFocus { surface, client_id }));
    pump(&mut display, &mut state);
    wire::events(&mut sock);
    let event = |code: KeyCode| InputEvent {
        kind: INPUT_KIND_KEYBOARD,
        action: INPUT_ACTION_PRESSED,
        code: code as u32,
        value0: 0,
        value1: 0,
        modifiers: u32::from(Modifiers::empty().bits()),
        text: 0,
    };
    assert!(state.keyboard_input(event(KeyCode::Hangul)));
    assert!(state.keyboard_input(event(KeyCode::G)));
    pump(&mut display, &mut state);
    let keys: Vec<u32> = wire::events(&mut sock)
        .into_iter()
        .filter(|(o, op, _)| *o == 6 && *op == 3)
        .map(|(_, _, p)| u32::from_ne_bytes(p[8..12].try_into().unwrap()))
        .collect();
    assert_eq!(keys, [122, 34], "a client that composes itself still gets both keys");
}

mod arbitration;
mod dmabuf_import;

#[test]
fn a_destroyed_toplevel_surface_can_be_given_a_new_toplevel_and_shown() {
    use std::os::fd::AsRawFd;
    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1024, 768);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (obj, op, p) in wire::events(&mut peer) {
        if obj == 2 && op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(),
                u32::from_ne_bytes(p[..4].try_into().unwrap()),
            );
        }
    }
    for (iface, ver, id) in [
        ("wl_compositor", 6, 3),
        ("wl_shm", 1, 4),
        ("xdg_wm_base", 6, 5),
    ] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[6])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[7, 6])));
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[8])));
    pump(&mut display, &mut state);
    wire::events(&mut peer);
    // Unmap: destroy the toplevel, then its xdg_surface.
    wire::send(&mut peer, &wire::message(8, 0, &[]));
    wire::send(&mut peer, &wire::message(7, 0, &[]));
    pump(&mut display, &mut state);
    assert!(!state.surfaces[0].shared.lock().unwrap().alive);
    // Map again with a new role object on the same wl_surface.
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[9, 6])));
    wire::send(&mut peer, &wire::message(9, 1, &wire::u32s(&[10])));
    pump(&mut display, &mut state);
    let serial = wire::events(&mut peer)
        .iter()
        .find(|(obj, op, _)| *obj == 9 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .expect("the new toplevel receives its initial configure");
    assert_eq!(state.surfaces.len(), 1);
    assert!(state.surfaces[0].shared.lock().unwrap().alive);
    wire::send(&mut peer, &wire::message(9, 4, &wire::u32s(&[serial])));
    let file = shm_file(&[0x33; 16]);
    wire::send_fd(
        &peer,
        &wire::message(4, 0, &wire::u32s(&[11, 16])),
        file.as_raw_fd(),
    );
    wire::send(
        &mut peer,
        &wire::message(11, 0, &wire::u32s(&[12, 0, 2, 2, 8, 1])),
    );
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[12, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    assert_eq!(state.window_snapshots().len(), 1);
    assert!(!wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 1 && *op == 0));
}

/// Connects one client, binds compositor/shm/xdg_wm_base as objects 3/4/5 and
/// maps a toplevel (wl_surface 6, xdg_surface 7, xdg_toplevel 8, shm pool 11,
/// buffer 12) so popup tests start from a visible parent.
fn client_with_mapped_toplevel(
    display: &mut wayland_server::Display<super::WaylandState>,
    state: &mut super::WaylandState,
) -> (
    std::os::unix::net::UnixStream,
    std::fs::File,
    std::collections::HashMap<String, u32>,
) {
    use std::os::fd::AsRawFd;
    super::create_wayland_globals(&display.handle());
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(display, state);
    let mut names = std::collections::HashMap::new();
    for (obj, op, p) in wire::events(&mut peer) {
        if obj == 2 && op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(),
                u32::from_ne_bytes(p[..4].try_into().unwrap()),
            );
        }
    }
    for (iface, ver, id) in [
        ("wl_compositor", 6, 3),
        ("wl_shm", 1, 4),
        ("xdg_wm_base", 6, 5),
    ] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[6])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[7, 6])));
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[8])));
    pump(display, state);
    let serial = wire::events(&mut peer)
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .expect("toplevel initial configure");
    wire::send(&mut peer, &wire::message(7, 4, &wire::u32s(&[serial])));
    let file = shm_file(&[0x33; 16]);
    wire::send_fd(
        &peer,
        &wire::message(4, 0, &wire::u32s(&[9, 16])),
        file.as_raw_fd(),
    );
    wire::send(
        &mut peer,
        &wire::message(9, 0, &wire::u32s(&[10, 0, 2, 2, 8, 1])),
    );
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(display, state);
    wire::events(&mut peer);
    wait_for_snapshot(state);
    (peer, file, names)
}

#[test]
fn xdg_popup_is_placed_relative_to_its_parent_and_never_decorated() {
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, _names) = client_with_mapped_toplevel(&mut display, &mut state);
    let parent = state.window_snapshots().remove(0);
    // Test clients bind no decoration manager, so the content area is the frame.
    assert!(!parent.server_decoration);
    let (content_x, content_y) = (parent.frame.x, parent.frame.y);
    let scale = state.output_scale.max(1) as usize;

    // positioner 12: 100x40 below the bottom-left corner of (10,20,50,30).
    wire::send(&mut peer, &wire::message(5, 1, &wire::u32s(&[11])));
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[100, 40])));
    wire::send(&mut peer, &wire::message(11, 2, &wire::u32s(&[10, 20, 50, 30])));
    wire::send(&mut peer, &wire::message(11, 3, &wire::u32s(&[6])));
    wire::send(&mut peer, &wire::message(11, 4, &wire::u32s(&[8])));
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[12])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[13, 12])));
    wire::send(&mut peer, &wire::message(13, 2, &wire::u32s(&[14, 7, 11])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    assert!(
        !events.iter().any(|(obj, op, _)| *obj == 1 && *op == 0),
        "get_popup must not raise a protocol error: {events:?}"
    );
    let configure = events
        .iter()
        .find(|(obj, op, _)| *obj == 14 && *op == 0)
        .expect("xdg_popup.configure");
    let ints: Vec<i32> = configure
        .2
        .chunks(4)
        .map(|word| i32::from_ne_bytes(word.try_into().unwrap()))
        .collect();
    assert_eq!(ints, [10, 50, 100, 40]);
    let serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 13 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .expect("popup xdg_surface.configure");

    wire::send(&mut peer, &wire::message(13, 4, &wire::u32s(&[serial])));
    wire::send(
        &mut peer,
        &wire::message(9, 0, &wire::u32s(&[15, 0, 2, 2, 8, 1])),
    );
    wire::send(&mut peer, &wire::message(12, 1, &wire::u32s(&[15, 0, 0])));
    wire::send(&mut peer, &wire::message(12, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);

    let snapshots = state.window_snapshots();
    assert_eq!(snapshots.len(), 2);
    let popup = snapshots.iter().find(|w| w.popup).expect("popup snapshot");
    assert!(!popup.server_decoration && !popup.drag_icon);
    assert_eq!(
        (popup.frame.x, popup.frame.y),
        (content_x + 10 * scale, content_y + 50 * scale)
    );
    assert!(!parent.popup);

    // The popup follows its parent when the parent moves.
    assert!(state.move_surface(parent.surface_id, parent.frame.x + 40, parent.frame.y + 30));
    let moved = state.window_snapshots();
    let popup = moved.iter().find(|w| w.popup).unwrap();
    assert_eq!(
        (popup.frame.x, popup.frame.y),
        (content_x + 40 + 10 * scale, content_y + 30 + 50 * scale)
    );

    // Pointer events inside the popup reach the popup, above its parent.
    // The app layer names the window under the cursor; that is the popup.
    state.pointer_target = Some(popup.surface_id);
    let hit = state
        .hit_test_pointer(popup.frame.x as u32 + 1, popup.frame.y as u32 + 1)
        .expect("popup hit");
    assert_eq!(wayland_server::Resource::id(&hit.surface).protocol_id(), 12);

    // Destroying the popup hides it and leaves the parent mapped.
    wire::send(&mut peer, &wire::message(14, 0, &[]));
    pump(&mut display, &mut state);
    let remaining = state.window_snapshots();
    assert_eq!(remaining.len(), 1);
    assert!(!remaining[0].popup);
}

#[test]
fn xdg_popup_dismissal_sends_popup_done_and_hides_it() {
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    wire::send(&mut peer, &wire::message(5, 1, &wire::u32s(&[11])));
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[20, 20])));
    wire::send(&mut peer, &wire::message(11, 2, &wire::u32s(&[0, 0, 4, 4])));
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[12])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[13, 12])));
    wire::send(&mut peer, &wire::message(13, 2, &wire::u32s(&[14, 7, 11])));
    pump(&mut display, &mut state);
    wire::events(&mut peer);
    let mut args = wire::u32s(&[names["wl_seat"]]);
    args.extend(wire::string("wl_seat"));
    args.extend(wire::u32s(&[7, 15]));
    wire::send(&mut peer, &wire::message(2, 0, &args));
    // A grab that is not backed by a serial the client was given is dismissed.
    wire::send(&mut peer, &wire::message(14, 1, &wire::u32s(&[15, 0xdead])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    assert!(
        events.iter().any(|(obj, op, _)| *obj == 14 && *op == 1),
        "expected xdg_popup.popup_done, got {events:?}"
    );
    assert!(!events.iter().any(|(obj, op, _)| *obj == 1 && *op == 0));
}

#[test]
fn xdg_popup_with_an_incomplete_positioner_is_a_protocol_error_not_a_hang() {
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, _names) = client_with_mapped_toplevel(&mut display, &mut state);
    wire::send(&mut peer, &wire::message(5, 1, &wire::u32s(&[11])));
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[12])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[13, 12])));
    wire::send(&mut peer, &wire::message(13, 2, &wire::u32s(&[14, 7, 11])));
    pump(&mut display, &mut state);
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 1 && *op == 0));
}

fn bind_global(
    peer: &mut std::os::unix::net::UnixStream,
    names: &std::collections::HashMap<String, u32>,
    iface: &str,
    version: u32,
    id: u32,
) {
    let mut args = wire::u32s(&[names[iface]]);
    args.extend(wire::string(iface));
    args.extend(wire::u32s(&[version, id]));
    wire::send(peer, &wire::message(2, 0, &args));
}

#[test]
fn wl_subsurface_is_advertised_and_painted_above_its_parent() {
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    let parent = state.window_snapshots().remove(0);
    let scale = state.output_scale.max(1) as usize;

    // Chrome dereferences a missing wl_subcompositor, so it must be advertised.
    bind_global(&mut peer, &names, "wl_subcompositor", 1, 11);
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[12])));
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[13, 12, 6])));
    wire::send(&mut peer, &wire::message(13, 1, &wire::u32s(&[5, 7])));
    wire::send(
        &mut peer,
        &wire::message(9, 0, &wire::u32s(&[14, 0, 2, 2, 8, 1])),
    );
    wire::send(&mut peer, &wire::message(12, 1, &wire::u32s(&[14, 0, 0])));
    wire::send(&mut peer, &wire::message(12, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    let events = wire::events(&mut peer);
    assert!(
        !events.iter().any(|(obj, op, _)| *obj == 1 && *op == 0),
        "get_subsurface must not raise a protocol error: {events:?}"
    );

    let snapshots = state.window_snapshots();
    assert_eq!(snapshots.len(), 2);
    let child = snapshots.iter().find(|w| w.popup).expect("subsurface snapshot");
    assert!(!child.server_decoration);
    assert_eq!(
        (child.frame.x, child.frame.y),
        (parent.frame.x + 5 * scale, parent.frame.y + 7 * scale)
    );

    // Below its parent it is hidden by the opaque parent, not painted over it.
    wire::send(&mut peer, &wire::message(13, 3, &wire::u32s(&[6])));
    pump(&mut display, &mut state);
    assert_eq!(state.window_snapshots().len(), 1);

    // Destroying the subsurface leaves the parent mapped.
    wire::send(&mut peer, &wire::message(13, 0, &[]));
    pump(&mut display, &mut state);
    let remaining = state.window_snapshots();
    assert_eq!(remaining.len(), 1);
    assert!(!remaining[0].popup);
}

#[test]
fn a_destroyed_wl_subsurface_can_be_given_again_to_the_same_wl_surface() {
    // Chrome re-parents a wl_surface this way when its omnibox popup reopens
    // (a key press); a protocol error here kills the whole browser.
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    bind_global(&mut peer, &names, "wl_subcompositor", 1, 11);
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[12])));
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[13, 12, 6])));
    wire::send(&mut peer, &wire::message(13, 0, &[]));
    pump(&mut display, &mut state);

    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[14, 12, 6])));
    wire::send(&mut peer, &wire::message(14, 1, &wire::u32s(&[5, 7])));
    wire::send(
        &mut peer,
        &wire::message(9, 0, &wire::u32s(&[15, 0, 2, 2, 8, 1])),
    );
    wire::send(&mut peer, &wire::message(12, 1, &wire::u32s(&[15, 0, 0])));
    wire::send(&mut peer, &wire::message(12, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    let events = wire::events(&mut peer);
    assert!(
        !events.iter().any(|(obj, op, _)| *obj == 1 && *op == 0),
        "re-assigning the subsurface role must not be a protocol error: {events:?}"
    );
    assert!(state.window_snapshots().iter().any(|w| w.popup));

    // Only the same role may be reused: a live wl_subsurface still conflicts.
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[16, 12, 6])));
    pump(&mut display, &mut state);
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 1 && *op == 0));
}

#[test]
fn wl_subsurface_rejects_self_parent_and_double_role() {
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    bind_global(&mut peer, &names, "wl_subcompositor", 1, 11);
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[12, 6, 6])));
    pump(&mut display, &mut state);
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 1 && *op == 0));

    // A surface that already is a toplevel cannot become a subsurface.
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    bind_global(&mut peer, &names, "wl_subcompositor", 1, 11);
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[12])));
    wire::send(&mut peer, &wire::message(11, 1, &wire::u32s(&[13, 6, 12])));
    pump(&mut display, &mut state);
    assert!(wire::events(&mut peer)
        .iter()
        .any(|(obj, op, _)| *obj == 1 && *op == 0));
}

#[test]
fn compositor_and_clients_agree_on_the_runtime_dir_by_construction() {
    use rustos_user_abi::desktop_session::{launch_credentials, RuntimeDir};
    // Every graphical client runs as the same identity as the compositor, and
    // both derive `/run/user/<uid>` through the one `RuntimeDir` function.
    assert!(
        include_str!("../../RUSTOS.package.toml").contains("logical_admin = false"),
        "uiserver must run as the desktop identity so its clients share its runtime dir"
    );
    let (uid, _) = launch_credentials(false);
    let advertised = RuntimeDir(uid).to_string();
    assert_eq!(super::runtime_dir_from(None, uid), advertised);
    assert_eq!(super::runtime_dir_from(Some(advertised.clone()), uid), advertised);
    assert_eq!(super::runtime_dir_from(Some(String::from("relative")), uid), advertised);
}

#[test]
fn surface_damage_scales_by_buffer_scale_while_damage_buffer_stays_in_buffer_pixels() {
    check_retained_wire_damage(2);
}

#[test]
fn legacy_shm_damage_upscales_only_the_patch_and_survives_undamaged_commits() {
    check_retained_wire_damage(1);
}

fn check_retained_wire_damage(buffer_scale: usize) {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;

    let mut display = test_display();
    super::create_wayland_globals(&display.handle());
    let mut state = super::WaylandState::new(1440, 900);
    state.set_output_scale(2);
    let (server, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    display
        .handle()
        .insert_client(server, Arc::new(super::WaylandClientState::default()))
        .unwrap();
    wire::send(&mut peer, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = std::collections::HashMap::new();
    for (obj, op, p) in wire::events(&mut peer) {
        if obj == 2 && op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(),
                u32::from_ne_bytes(p[..4].try_into().unwrap()),
            );
        }
    }
    for (iface, ver, id) in [
        ("wl_compositor", 6, 3),
        ("wl_shm", 1, 4),
        ("xdg_wm_base", 6, 5),
    ] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut peer, &wire::message(2, 0, &args));
    }
    wire::send(&mut peer, &wire::message(3, 0, &wire::u32s(&[6])));
    wire::send(&mut peer, &wire::message(5, 2, &wire::u32s(&[7, 6])));
    wire::send(&mut peer, &wire::message(7, 1, &wire::u32s(&[8])));
    pump(&mut display, &mut state);
    let serial = wire::events(&mut peer)
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .expect("initial configure");
    wire::send(&mut peer, &wire::message(7, 4, &wire::u32s(&[serial])));

    // 16x16 ARGB8888, either native physical pixels or a legacy 2x upscale.
    let buf_w = 16_usize;
    let buf_h = 16_usize;
    let stride = buf_w * 4;
    let pool_bytes = 0xff11_1111_u32.to_ne_bytes().repeat(buf_w * buf_h);
    let file = shm_file(&pool_bytes);
    wire::send_fd(
        &peer,
        &wire::message(4, 0, &wire::u32s(&[9, (stride * buf_h) as u32])),
        file.as_raw_fd(),
    );
    wire::send(
        &mut peer,
        &wire::message(
            9,
            0,
            &wire::u32s(&[10, 0, buf_w as u32, buf_h as u32, stride as u32, 0]),
        ),
    );
    wire::send(&mut peer, &wire::message(6, 8, &wire::u32s(&[buffer_scale as u32])));
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    state.clear_window_damage();
    let (original_ptr, physical_ptr) = {
        let surf = state.surfaces[0].shared.lock().unwrap();
        assert!(surf.buffer_opaque, "the worker proved the entire ARGB snapshot opaque");
        (surf.original_pixels.as_ptr(), surf.pixels.as_ptr())
    };

    // Change an undeclared pixel too. A full reread would pick it up.
    let blue = 0xff22_4488_u32.to_ne_bytes();
    file.write_all_at(&blue, 0).unwrap();
    for y in 2 * buffer_scale..3 * buffer_scale {
        for x in 3 * buffer_scale..5 * buffer_scale {
            file.write_all_at(&blue, (y * stride + x * 4) as u64).unwrap();
        }
    }
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 2, &wire::u32s(&[3, 2, 2, 1])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);

    {
        let surf = state.surfaces[0].shared.lock().unwrap();
        assert_eq!(
            surf.last_damage,
            if buffer_scale == 2 {
                Rect { x: 6, y: 4, width: 4, height: 2 }
            } else {
                Rect { x: 5, y: 3, width: 6, height: 4 }
            },
            "logical damage covers the native pixels or the filtered footprint"
        );
        assert!(surf.buffer_opaque, "an opaque patch preserves the proof");
        assert_eq!(surf.original_pixels.as_ptr(), original_ptr);
        assert_eq!(surf.pixels.as_ptr(), physical_ptr);
    }

    // A callback-only commit (even with a same-layout attach) cannot erase
    // unapplied damage. Then a second patch must extend the pending union.
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    let green = 0x8011_6a33_u32.to_ne_bytes();
    file.write_all_at(&green, (stride + 4) as u64).unwrap();
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 9, &wire::u32s(&[1, 1, 1, 1])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);

    let surf = state.surfaces[0].shared.lock().unwrap();
    let union = if buffer_scale == 2 {
        Rect { x: 1, y: 1, width: 9, height: 5 }
    } else {
        Rect { x: 1, y: 1, width: 10, height: 6 }
    };
    assert_eq!(surf.last_damage, union);
    assert!(!surf.buffer_opaque, "one translucent patch invalidates occlusion");
    assert_eq!(surf.original_pixels[buf_w + 1], 0x8011_6a33);
    assert_eq!(surf.original_pixels[0], 0xff11_1111);
    let mapped = super::viewport::map_buffer_for_output(
        &surf.original_pixels, buf_w, buf_h, surf.buffer_mapping, &surf.viewport, 2,
    ).unwrap();
    let expected = mapped.as_ref().map_or(surf.original_pixels.as_slice(), |(p, _, _)| p);
    assert_eq!(surf.pixels.as_slice(), expected, "patches must match a full remap");
    drop(surf);

    // An XRGB patch in a different corner cannot promote the untouched
    // translucent ARGB texel. Only a complete replacement can prove that.
    wire::send(
        &mut peer,
        &wire::message(9, 0, &wire::u32s(&[11, 0, buf_w as u32, buf_h as u32, stride as u32, 1])),
    );
    for (size, expected_alpha) in [(1, true), (16, false)] {
        wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[11, 0, 0])));
        wire::send(&mut peer, &wire::message(6, 9, &wire::u32s(&[0, 0, size, size])));
        wire::send(&mut peer, &wire::message(6, 6, &[]));
        pump(&mut display, &mut state);
        wait_for_snapshot(&mut state);
        let windows = state.window_snapshots();
        assert_eq!(windows[0].has_alpha, expected_alpha);
        assert_eq!(windows[0].pixels.iter().any(|pixel| pixel >> 24 != 255), expected_alpha);
    }
}

/// Bind `wl_seat` (id 3) and `wl_compositor` (id 4), create `wl_surface` 5 and
/// a keyboard (6) and pointer (7). Returns the display pieces and the surface.
fn seat_client() -> (
    wayland_server::Display<super::WaylandState>,
    super::WaylandState,
    std::os::unix::net::UnixStream,
    wayland_server::backend::ClientId,
    wayland_server::protocol::wl_surface::WlSurface,
) {
    use std::collections::HashMap;
    let mut display = test_display();
    let mut state = super::WaylandState::new(800, 600);
    state.display_handle = Some(display.handle());
    super::create_wayland_globals(&display.handle());
    let (server_end, mut sock) = std::os::unix::net::UnixStream::pair().unwrap();
    sock.set_nonblocking(true).unwrap();
    let client_id = display
        .handle()
        .insert_client(server_end, Arc::new(super::WaylandClientState::default()))
        .unwrap()
        .id();
    wire::send(&mut sock, &wire::message(1, 1, &wire::u32s(&[2])));
    pump(&mut display, &mut state);
    let mut names = HashMap::new();
    for (_, op, p) in wire::events(&mut sock) {
        if op == 0 {
            let len = u32::from_ne_bytes(p[4..8].try_into().unwrap()) as usize;
            names.insert(
                String::from_utf8(p[8..8 + len - 1].to_vec()).unwrap(),
                u32::from_ne_bytes(p[..4].try_into().unwrap()),
            );
        }
    }
    for (iface, ver, id) in [("wl_seat", 7, 3), ("wl_compositor", 6, 4)] {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(&mut sock, &wire::message(2, 0, &args));
    }
    wire::send(&mut sock, &wire::message(4, 0, &wire::u32s(&[5])));
    wire::send(&mut sock, &wire::message(3, 1, &wire::u32s(&[6])));
    pump(&mut display, &mut state);
    wire::events(&mut sock);
    let surface = state
        .surfaces
        .last()
        .unwrap()
        .shared
        .lock()
        .unwrap()
        .resource
        .clone()
        .unwrap();
    (display, state, sock, client_id, surface)
}

#[test]
fn keyboard_events_arrive_keymap_first_and_modifiers_follow_enter() {
    let (mut display, mut state, mut sock, client_id, surface) = seat_client();
    state.set_keyboard_focus(Some(super::KeyboardFocus {
        surface,
        client_id,
    }));
    pump(&mut display, &mut state);
    let events = wire::events(&mut sock);
    let order: Vec<u16> = events.iter().filter(|e| e.0 == 6).map(|e| e.1).collect();
    assert_eq!(order, vec![1, 4], "enter then modifiers with one serial: {events:?}");
    let enter = events.iter().find(|e| e.0 == 6 && e.1 == 1).unwrap();
    let modifiers = events.iter().find(|e| e.0 == 6 && e.1 == 4).unwrap();
    assert_eq!(enter.2[..4], modifiers.2[..4]);
    assert_ne!(u32::from_ne_bytes(enter.2[..4].try_into().unwrap()), 0);
}

#[test]
fn cursor_surface_takes_the_cursor_role_and_is_never_a_window_or_focus_target() {
    let (mut display, mut state, mut sock, client_id, surface) = seat_client();
    // wl_seat.get_pointer(7), wl_pointer.set_cursor(serial 1, surface 5, 0, 0)
    wire::send(&mut sock, &wire::message(3, 0, &wire::u32s(&[7])));
    wire::send(&mut sock, &wire::message(7, 0, &wire::u32s(&[1, 5, 0, 0])));
    pump(&mut display, &mut state);
    assert!(!wire::events(&mut sock).iter().any(|e| e.0 == 1 && e.1 == 0), "no wl_display.error");
    {
        let data = state.surfaces.last().unwrap().shared.clone();
        let mut shared = data.lock().unwrap();
        assert!(shared.cursor_role && shared.role_assigned);
        // A 9x16 cursor buffer committed at scale 2.
        shared.width = 18;
        shared.height = 32;
        shared.stride_pixels = 18;
        shared.pixels = Arc::new(vec![0; 18 * 32]);
    }
    assert!(state.window_snapshots().is_empty(), "cursor surface must not be a window");
    state.pointer_target = Some(state.surfaces.last().unwrap().shared.lock().unwrap().surface_id);
    assert!(state.hit_test_pointer(0, 0).is_none());
    state.set_keyboard_focus(Some(super::KeyboardFocus {
        surface,
        client_id,
    }));
    pump(&mut display, &mut state);
    assert!(state.keyboard_focus.is_none());
    assert!(!wire::events(&mut sock).iter().any(|e| e.0 == 6 && e.1 == 1), "no wl_keyboard.enter");
}

#[test]
fn pointer_created_after_focus_receives_enter_and_frame_first() {
    let (mut display, mut state, mut sock, client_id, surface) = seat_client();
    state.pointer_focus = Some(super::PointerFocus {
        surface,
        client_id,
        surface_x: 3.0,
        surface_y: 4.0,
    });
    wire::send(&mut sock, &wire::message(3, 0, &wire::u32s(&[7])));
    pump(&mut display, &mut state);
    let order: Vec<u16> = wire::events(&mut sock)
        .iter()
        .filter(|e| e.0 == 7)
        .map(|e| e.1)
        .collect();
    assert_eq!(order, vec![0, 5], "enter then frame");
}

#[test]
fn keyboard_focus_on_a_destroyed_surface_is_refused() {
    let (mut display, mut state, mut sock, client_id, surface) = seat_client();
    state.surfaces.last().unwrap().shared.lock().unwrap().alive = false;
    state.set_keyboard_focus(Some(super::KeyboardFocus {
        surface,
        client_id,
    }));
    pump(&mut display, &mut state);
    assert!(state.keyboard_focus.is_none());
    assert!(!wire::events(&mut sock).iter().any(|e| e.0 == 6 && e.1 == 1));
}

fn decode_toplevel_configure(payload: &[u8]) -> (i32, i32, Vec<u32>) {
    let w = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
    let h = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
    let len = u32::from_ne_bytes(payload[8..12].try_into().unwrap()) as usize;
    let states = payload[12..12 + len]
        .chunks_exact(4)
        .map(|chunk| u32::from_ne_bytes(chunk.try_into().unwrap()))
        .collect();
    (w, h, states)
}

#[test]
fn csd_toplevel_maximize_unmaximize_fullscreen_and_minimize_update_geometry_and_states() {
    use wayland_protocols::xdg::shell::server::xdg_toplevel;
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, _names) = client_with_mapped_toplevel(&mut display, &mut state);
    let _ = wire::events(&mut peer);
    let scale = state.output_scale.max(1) as usize;
    let initial_frame = state.surfaces[0].shared.lock().unwrap().frame;
    let bounds = crate::layout::desktop_bounds(1024, 768);

    // CSD set_maximized fills the entire desktop bounds and advertises State::Maximized.
    wire::send(&mut peer, &wire::message(8, 9, &[]));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let (w, h, states) = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("toplevel.configure on set_maximized");
    assert_eq!(w as usize * scale, bounds.width);
    assert_eq!(h as usize * scale, bounds.height);
    assert!(states.contains(&(xdg_toplevel::State::Maximized as u32)));
    let max_serial = events
        .iter()
        .find(|(obj, op, _)| *obj == 7 && *op == 0)
        .map(|(_, _, p)| u32::from_ne_bytes(p[..4].try_into().unwrap()))
        .expect("xdg_surface.configure");

    // Stale pre-maximize buffer commit before ack_configure must not shrink frame back.
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[10, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    wait_for_snapshot(&mut state);
    assert_eq!(state.surfaces[0].shared.lock().unwrap().frame, bounds);

    // Ack configure then commit unset_maximized restores original frame cleanly.
    wire::send(&mut peer, &wire::message(7, 4, &wire::u32s(&[max_serial])));
    wire::send(&mut peer, &wire::message(8, 10, &[]));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let (w, h, states) = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("toplevel.configure on unset_maximized");
    assert_eq!((w as usize * scale, h as usize * scale), (initial_frame.width, initial_frame.height));
    assert!(!states.contains(&(xdg_toplevel::State::Maximized as u32)));
    assert_eq!(state.surfaces[0].shared.lock().unwrap().frame, initial_frame);

    // SetFullscreen covers display cleanly with State::Fullscreen, then UnsetFullscreen restores.
    wire::send(&mut peer, &wire::message(8, 11, &wire::u32s(&[0])));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let (w, h, states) = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("toplevel.configure on set_fullscreen");
    assert_eq!((w as usize * scale, h as usize * scale), (1024, 768));
    assert!(states.contains(&(xdg_toplevel::State::Fullscreen as u32)));
    wire::send(&mut peer, &wire::message(8, 12, &[]));
    pump(&mut display, &mut state);
    let _ = wire::events(&mut peer);
    assert_eq!(state.surfaces[0].shared.lock().unwrap().frame, initial_frame);

    // SetMinimized hides the window.
    wire::send(&mut peer, &wire::message(8, 13, &[]));
    pump(&mut display, &mut state);
    assert!(state.surfaces[0].shared.lock().unwrap().minimized);
}

#[test]
fn csd_xdg_toplevel_resize_anchors_opposite_edge_respects_min_size_and_keeps_serial_history() {
    use wayland_protocols::xdg::shell::server::xdg_toplevel;
    let mut display = test_display();
    let mut state = super::WaylandState::new(1600, 1200);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    bind_global(&mut peer, &names, "wl_seat", 7, 11);
    wire::send(&mut peer, &wire::message(11, 0, &wire::u32s(&[12])));
    pump(&mut display, &mut state);
    let _ = wire::events(&mut peer);

    let scale = state.output_scale.max(1) as usize;
    let surface_id = {
        let mut s = state.surfaces[0].shared.lock().unwrap();
        s.frame = super::Rect {
            x: 200,
            y: 100,
            width: 1000,
            height: 700,
        };
        s.width = 1000;
        s.height = 700;
        s.stride_pixels = 1000;
        s.pixels = Arc::new(vec![0xff00_0000; 1000 * 700]);
        s.pending_configure_geometry_serial = None;
        s.surface_id
    };

    // Set min_size in logical pixels (250x200 -> 500x400 at output_scale=2).
    let min_logical_w = 250_usize;
    let min_logical_h = 200_usize;
    wire::send(
        &mut peer,
        &wire::message(8, 8, &wire::u32s(&[min_logical_w as u32, min_logical_h as u32])),
    );
    pump(&mut display, &mut state);

    state.pointer_target = Some(surface_id);
    state.pointer_motion(210, 110);
    assert!(state.pointer_button(crate::sys::POINTER_BUTTON_LEFT, true));
    pump(&mut display, &mut state);
    let _ = wire::events(&mut peer);
    let grab_serial = state.pointer_grab_serial.unwrap();
    // xdg_toplevel.resize(seat=11, serial=grab_serial, edges=TOP_LEFT (5))
    wire::send(&mut peer, &wire::message(8, 6, &wire::u32s(&[11, grab_serial, 5])));
    pump(&mut display, &mut state);
    assert!(state.resizing_surface.is_some());
    let events = wire::events(&mut peer);
    let (_w, _h, states) = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("Resizing configure");
    assert!(states.contains(&(xdg_toplevel::State::Resizing as u32)));
    assert!(states.contains(&(xdg_toplevel::State::Activated as u32)));

    // Drag across 40 steps: must clamp at min_size, keep right/bottom anchored, and not overflow configure serials.
    let mut first_resize_serial = None;
    for step in 1..=40_u32 {
        state.pointer_motion(210 + step * 15, 110 + step * 10);
        pump(&mut display, &mut state);
        for (obj, op, p) in wire::events(&mut peer) {
            assert!(!(obj == 1 && op == 0), "unexpected protocol error: {p:?}");
            if obj == 7 && op == 0 && first_resize_serial.is_none() {
                first_resize_serial = Some(u32::from_ne_bytes(p[..4].try_into().unwrap()));
            }
        }
    }
    let frame = state.surfaces[0].shared.lock().unwrap().frame;
    assert_eq!(frame.x + frame.width, 1200, "right edge stays anchored");
    assert_eq!(frame.y + frame.height, 800, "bottom edge stays anchored");
    assert_eq!(frame.width, min_logical_w * scale);
    assert_eq!(frame.height, min_logical_h * scale);

    // Client can still ack even the earliest resize configure serial (buffer > 16).
    let serial0 = first_resize_serial.expect("first resize configure serial");
    wire::send(&mut peer, &wire::message(7, 4, &wire::u32s(&[serial0])));
    pump(&mut display, &mut state);
    assert!(
        !wire::events(&mut peer)
            .iter()
            .any(|(obj, op, _)| *obj == 1 && *op == 0),
        "early serial ack must not trigger InvalidSerial"
    );

    // Releasing left button clears Resizing state and emits final configure without State::Resizing.
    assert!(state.pointer_button(crate::sys::POINTER_BUTTON_LEFT, false));
    pump(&mut display, &mut state);
    assert!(state.resizing_surface.is_none());
    let events = wire::events(&mut peer);
    let (_w, _h, states) = events
        .iter()
        .rev()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("final un-resizing configure");
    assert!(!states.contains(&(xdg_toplevel::State::Resizing as u32)));
}

#[test]
fn keyboard_focus_updates_activated_state_in_toplevel_configure() {
    use wayland_protocols::xdg::shell::server::xdg_toplevel;
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, _names) = client_with_mapped_toplevel(&mut display, &mut state);
    let _ = wire::events(&mut peer);
    let surface_id = state.surfaces[0].shared.lock().unwrap().surface_id;
    let res = state.surfaces[0]
        .shared
        .lock()
        .unwrap()
        .resource
        .clone()
        .unwrap();
    let client_id = state.surfaces[0]
        .shared
        .lock()
        .unwrap()
        .client_id
        .clone()
        .unwrap();
    assert!(state.focus_surface(surface_id));
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let (_, _, states) = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("Activated configure on focus");
    assert!(states.contains(&(xdg_toplevel::State::Activated as u32)));

    state.set_keyboard_focus(None);
    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    let (_, _, states) = events
        .iter()
        .find(|(obj, op, _)| *obj == 8 && *op == 0)
        .map(|(_, _, p)| decode_toplevel_configure(p))
        .expect("Unactivated configure on focus clear");
    assert!(!states.contains(&(xdg_toplevel::State::Activated as u32)));
    let _ = (res, client_id);
}

#[test]
fn chrome_wayland_extensions_bind_and_execute() {
    let mut display = test_display();
    let mut state = super::WaylandState::new(1024, 768);
    let (mut peer, _file, names) = client_with_mapped_toplevel(&mut display, &mut state);
    let _ = wire::events(&mut peer);
    assert!(names.contains_key("wp_content_type_manager_v1"));
    assert!(names.contains_key("wp_fractional_scale_manager_v1"));
    assert!(names.contains_key("wp_cursor_shape_manager_v1"));
    assert!(names.contains_key("wp_single_pixel_buffer_manager_v1"));
    assert!(names.contains_key("xdg_activation_v1"));
    assert!(names.contains_key("zwp_idle_inhibit_manager_v1"));
    assert!(names.contains_key("ext_idle_notifier_v1"));

    // Bind extension globals to high object IDs cleanly separated from client_with_mapped_toplevel IDs (1..=20).
    let bind = |peer: &mut std::os::unix::net::UnixStream, iface: &str, ver: u32, id: u32| {
        let mut args = wire::u32s(&[names[iface]]);
        args.extend(wire::string(iface));
        args.extend(wire::u32s(&[ver, id]));
        wire::send(peer, &wire::message(2, 0, &args));
    };
    bind(&mut peer, "wl_seat", 7, 11);
    bind(&mut peer, "wp_content_type_manager_v1", 1, 12);
    bind(&mut peer, "wp_fractional_scale_manager_v1", 1, 13);
    bind(&mut peer, "wp_cursor_shape_manager_v1", 2, 14);
    bind(&mut peer, "wp_single_pixel_buffer_manager_v1", 1, 15);
    bind(&mut peer, "xdg_activation_v1", 1, 16);
    bind(&mut peer, "zwp_idle_inhibit_manager_v1", 1, 17);
    bind(&mut peer, "ext_idle_notifier_v1", 2, 18);

    // wl_seat.get_pointer(19) -> wp_cursor_shape_manager_v1.get_pointer(20, 19) -> set_shape(1, 4=pointer)
    wire::send(&mut peer, &wire::message(11, 0, &wire::u32s(&[19])));
    wire::send(&mut peer, &wire::message(14, 1, &wire::u32s(&[20, 19])));
    wire::send(&mut peer, &wire::message(20, 1, &wire::u32s(&[1, 4])));

    // wp_content_type_manager_v1.get_surface_content_type(21, surface=6) -> set_content_type(2=video)
    wire::send(&mut peer, &wire::message(12, 1, &wire::u32s(&[21, 6])));
    wire::send(&mut peer, &wire::message(21, 1, &wire::u32s(&[2])));

    // wp_fractional_scale_manager_v1.get_fractional_scale(22, surface=6)
    wire::send(&mut peer, &wire::message(13, 1, &wire::u32s(&[22, 6])));

    // xdg_activation_v1.get_activation_token(23) -> commit()
    wire::send(&mut peer, &wire::message(16, 1, &wire::u32s(&[23])));
    wire::send(&mut peer, &wire::message(23, 3, &[]));

    // wp_single_pixel_buffer_manager_v1.create_u32_rgba_buffer(24, r, g, b, a)
    wire::send(
        &mut peer,
        &wire::message(15, 1, &wire::u32s(&[24, u32::MAX, 0, 0, u32::MAX])),
    );

    // zwp_idle_inhibit_manager_v1.create_inhibitor(25, surface=6)
    // ext_idle_notifier_v1.get_idle_notification(26, timeout=0, seat=11)
    // ext_idle_notifier_v1.get_input_idle_notification(27, timeout=0, seat=11)
    wire::send(&mut peer, &wire::message(17, 1, &wire::u32s(&[25, 6])));
    wire::send(&mut peer, &wire::message(18, 1, &wire::u32s(&[26, 0, 11])));
    wire::send(&mut peer, &wire::message(18, 2, &wire::u32s(&[27, 0, 11])));

    pump(&mut display, &mut state);
    let events = wire::events(&mut peer);
    assert!(!events.iter().any(|e| e.0 == 1 && e.1 == 0), "no wl_display.error: {events:?}");

    // wp_fractional_scale_v1.preferred_scale(120 * output_scale)
    let scale_ev = events.iter().find(|e| e.0 == 22 && e.1 == 0).expect("preferred_scale");
    let expected_scale = (state.output_scale.max(1) as u32) * 120;
    assert_eq!(
        u32::from_ne_bytes(scale_ev.2[..4].try_into().unwrap()),
        expected_scale
    );

    // xdg_activation_token_v1.done(token)
    let token_ev = events.iter().find(|e| e.0 == 23 && e.1 == 0).expect("activation done");
    let token_len = u32::from_ne_bytes(token_ev.2[..4].try_into().unwrap()) as usize;
    let token = String::from_utf8(token_ev.2[4..4 + token_len - 1].to_vec()).unwrap();

    // Activate clears keyboard focus first, then xdg_activation_v1.activate(token, surface=6) restores it.
    state.set_keyboard_focus(None);
    let mut act_args = wire::string(&token);
    act_args.extend(wire::u32s(&[6]));
    wire::send(&mut peer, &wire::message(16, 2, &act_args));
    pump(&mut display, &mut state);
    assert!(state.keyboard_focus.is_some(), "xdg_activation must focus surface");
    assert!(state.cursor_shape == 4);
    assert_eq!(state.surfaces[0].shared.lock().unwrap().content_type, 2);

    // Input idle notification idles immediately at timeout=0, whereas general notification stays inhibited!
    assert!(events.iter().any(|e| e.0 == 27 && e.1 == 0), "input idle fires when timeout=0");
    assert!(!events.iter().any(|e| e.0 == 26 && e.1 == 0), "general idle inhibited while zwp_idle_inhibitor active");

    // Destroying inhibitor lets general idle notification fire.
    wire::send(&mut peer, &wire::message(25, 0, &[]));
    pump(&mut display, &mut state);
    state.update_idle_notifications(std::time::Instant::now() + std::time::Duration::from_millis(1));
    pump(&mut display, &mut state);
    let events2 = wire::events(&mut peer);
    assert!(events2.iter().any(|e| e.0 == 26 && e.1 == 0), "idle fires once inhibitor destroyed");

    // Commit single-pixel buffer (24) on surface 6 and verify scaled solid red pixels.
    wire::send(&mut peer, &wire::message(6, 1, &wire::u32s(&[24, 0, 0])));
    wire::send(&mut peer, &wire::message(6, 6, &[]));
    pump(&mut display, &mut state);
    let surface = state.surfaces[0].shared.lock().unwrap();
    let expected_dim = state.output_scale.max(1) as usize;
    assert_eq!((surface.width, surface.height), (expected_dim, expected_dim));
    assert_eq!(*surface.pixels, vec![0xffff_0000; expected_dim * expected_dim]);
}

/// Budgeted protocol dispatch against the real (patched) backend over loopback
/// socket pairs. `wl_display.sync` is the flood request: every one is a real
/// decoded request that the backend answers with a `wl_callback.done` on the
/// requested id, so delivery order and count are observable on the peer.
mod budgeted_dispatch {
    use super::{test_display, wire};
    use crate::wayland::dispatch_budget::{
        DispatchScheduler, MAX_WAYLAND_REQUESTS_PER_SLICE, MAX_WAYLAND_REQUESTS_PER_TURN,
    };
    use crate::wayland::{dispatch_budgeted_turn, BudgetedTurn, WaylandClientState, WaylandState};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use wayland_server::backend::ClientId;

    struct Harness {
        display: wayland_server::Display<WaylandState>,
        state: WaylandState,
        clients: DispatchScheduler<ClientId>,
        wake: crate::ui_wait::UiWakeSender,
        wake_generation: Arc<crate::ui_wake::UiWakeEpoch>,
        peers: Vec<UnixStream>,
        /// `done` callback ids observed per client, in arrival order.
        done: Vec<Vec<u32>>,
        next_id: Vec<u32>,
    }

    impl Harness {
        fn new() -> Self {
            let (wake, wake_generation) = crate::ui_wait::UiWakeSender::for_test();
            Self {
                display: test_display(),
                state: WaylandState::new(1024, 768),
                clients: DispatchScheduler::new(),
                wake,
                wake_generation,
                peers: Vec::new(),
                done: Vec::new(),
                next_id: Vec::new(),
            }
        }

        fn connect(&mut self) -> usize {
            let (server, peer) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let id = self
                .display
                .handle()
                .insert_client(server, Arc::new(WaylandClientState::default()))
                .unwrap()
                .id();
            self.clients.insert(id);
            self.peers.push(peer);
            self.done.push(Vec::new());
            self.next_id.push(2);
            self.peers.len() - 1
        }

        /// Queue `count` `wl_display.sync` requests, ids strictly increasing.
        fn flood(&mut self, client: usize, count: u32) -> std::ops::Range<u32> {
            let first = self.next_id[client];
            let mut bytes = Vec::new();
            for id in first..first + count {
                bytes.extend(wire::message(1, 0, &wire::u32s(&[id])));
            }
            self.next_id[client] += count;
            // The peer is nonblocking for reads only; the burst must fit the
            // socket buffer in one write so the test never blocks.
            use std::io::Write;
            let mut stream = &self.peers[client];
            stream.set_nonblocking(false).unwrap();
            stream.write_all(&bytes).unwrap();
            stream.set_nonblocking(true).unwrap();
            first..first + count
        }

        fn turn(&mut self) -> BudgetedTurn {
            let turn = dispatch_budgeted_turn(
                &mut self.display,
                &mut self.state,
                &mut self.clients,
                true,
                &self.wake,
            );
            self.display.flush_clients().unwrap();
            for index in 0..self.peers.len() {
                for (object, opcode, payload) in wire::events(&mut self.peers[index]) {
                    // wl_callback.done is opcode 0 on a client-allocated id.
                    if object != 1 && opcode == 0 {
                        assert_eq!(payload.len(), 4);
                        self.done[index].push(object);
                    }
                }
            }
            turn
        }
    }

    #[test]
    fn blocked_output_retries_on_writable_without_an_inbound_request() {
        use std::io::{Read, Write};
        let mut display = test_display();
        let mut state = WaylandState::new(1024, 768);
        let (server, mut peer) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut fill = server.try_clone().unwrap();
        let client = display.handle().insert_client(server, Arc::new(WaylandClientState::default())).unwrap();
        let mut junk = 0;
        loop {
            match fill.write(&[0xaf; 4096]) {
                Ok(n) if n > 0 => junk += n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                result => panic!("failed to saturate socket: {result:?}"),
            }
        }
        peer.write_all(&wire::message(1, 0, &wire::u32s(&[2]))).unwrap();
        assert_eq!(display.dispatch_clients(&mut state).unwrap(), 1);
        display.flush_clients().unwrap();
        assert!(display.backend().ready_clients(1).unwrap().is_empty());

        // No inbound request after the peer drains the full socket: OUT
        // must drive the release/reply and must not be dispatched for reads.
        let mut drained = vec![0; junk];
        peer.read_exact(&mut drained).unwrap();
        assert!(drained.iter().all(|&byte| byte == 0xaf));
        assert!(display.backend().ready_clients(1).unwrap().is_empty());
        let events = wire::events(&mut peer);
        assert!(events.iter().any(|(id, op, _)| (*id, *op) == (2, 0)));
        // There is now neither IN nor OUT interest ready. A duplicate wake
        // query cannot send the callback twice.
        assert!(display.backend().ready_clients(1).unwrap().is_empty());
        assert!(wire::events(&mut peer).is_empty());
        drop(client);
    }

    #[test]
    fn a_flood_is_bounded_per_turn_and_fully_delivered_in_order() {
        const FLOOD: u32 = 1000;
        let mut harness = Harness::new();
        let chatty = harness.connect();
        let sent = harness.flood(chatty, FLOOD);

        let first = harness.turn();
        assert_eq!(first.stats.dispatched, MAX_WAYLAND_REQUESTS_PER_TURN);
        assert_eq!(harness.done[chatty].len(), MAX_WAYLAND_REQUESTS_PER_TURN);
        assert!(first.stats.slices >= MAX_WAYLAND_REQUESTS_PER_TURN / MAX_WAYLAND_REQUESTS_PER_SLICE);
        assert!(harness.clients.has_requeued(), "remainder must be requeued");

        let mut turns = 1;
        let mut memory_only_turns = 0;
        let mut max_turn = first.stats.dispatched;
        while harness.clients.has_requeued() {
            let turn = harness.turn();
            max_turn = max_turn.max(turn.stats.dispatched);
            // A turn served from memory: the poll fd reported nothing.
            if turn.ready == 0 && turn.stats.dispatched > 0 {
                memory_only_turns += 1;
            }
            turns += 1;
            assert!(turns < 200, "requeued client never drained");
        }
        assert!(max_turn <= MAX_WAYLAND_REQUESTS_PER_TURN);
        assert!(turns >= (FLOOD as usize).div_ceil(MAX_WAYLAND_REQUESTS_PER_TURN));
        assert!(
            memory_only_turns > 0,
            "requeue must serve requests the poll fd cannot report"
        );
        let expected: Vec<u32> = sent.collect();
        assert_eq!(harness.done[chatty], expected, "lost or reordered request");
    }

    #[test]
    fn a_quiet_client_is_served_in_the_same_turn_as_a_flood() {
        let mut harness = Harness::new();
        let chatty = harness.connect();
        let quiet = harness.connect();
        harness.flood(chatty, 1000);
        let quiet_ids = harness.flood(quiet, 1);

        let turn = harness.turn();
        assert!(turn.stats.dispatched <= MAX_WAYLAND_REQUESTS_PER_TURN);
        assert_eq!(
            harness.done[quiet],
            quiet_ids.collect::<Vec<_>>(),
            "quiet client starved behind the flood"
        );
        assert_eq!(
            harness.done[chatty].len() + 1,
            turn.stats.dispatched,
            "the flood gets the rest of the budget, not more"
        );
    }

    #[test]
    fn input_runs_between_slices_and_requeue_wakes_the_loop() {
        let mut harness = Harness::new();
        let chatty = harness.connect();
        harness.flood(chatty, 1000);
        // Model of the main loop: input first, then one bounded Wayland turn,
        // then the rest of the iteration (render/present) before the next.
        let mut input_handled_at = Vec::new();
        let mut wakes_seen = 0;
        for iteration in 0..4 {
            input_handled_at.push((iteration, harness.done[chatty].len()));
            let before = harness.wake_generation.snapshot();
            let turn = harness.turn();
            assert!(turn.stats.dispatched <= MAX_WAYLAND_REQUESTS_PER_TURN);
            if harness.clients.has_requeued() {
                assert!(
                    harness.wake_generation.snapshot() > before,
                    "requeued work must wake the UI loop"
                );
                wakes_seen += 1;
            }
        }
        // Four input slots ran while at most four turns' worth of the flood
        // was dispatched; the flood is still mostly pending.
        assert_eq!(wakes_seen, 4);
        assert_eq!(
            input_handled_at.iter().map(|&(_, done)| done).collect::<Vec<_>>(),
            vec![0, 64, 128, 192]
        );
        assert!(harness.done[chatty].len() < 1000);

        while harness.clients.has_requeued() {
            harness.turn();
        }
        let settled = harness.wake_generation.snapshot();
        let idle = harness.turn();
        assert_eq!(idle.stats.slices, 0, "an idle turn visits nobody");
        assert_eq!(harness.wake_generation.snapshot(), settled);
    }

    #[test]
    fn a_disconnected_client_is_reported_and_forgotten() {
        let mut harness = Harness::new();
        let gone = harness.connect();
        let stay = harness.connect();
        harness.flood(stay, 3);
        drop(harness.peers.swap_remove(gone));
        harness.done.swap_remove(gone);
        harness.next_id.swap_remove(gone);
        let turn = harness.turn();
        assert_eq!(turn.failed.len(), 1);
        assert_eq!(harness.clients.len(), 1);
        assert_eq!(harness.done[0].len(), 3, "surviving client unaffected");
    }
}
