//! Surface table, snapshots, callbacks, output announcement and configure state.

use super::*;

impl WaylandState {
    pub(super) fn new(display_width: u32, display_height: u32) -> Self {
        Self {
            display_width,
            display_height,
            output_scale: crate::ui_scale::current().wayland_output_scale(),
            next_serial: 1,
            next_surface_id: 1,
            cascade_base: 0,
            started_at: Instant::now(),
            surfaces: Vec::new(),
            output_resources: Vec::new(),
            pointer_resources: Vec::new(),
            keyboard_resources: Vec::new(),
            text_inputs: Vec::new(),
            ime: text_input::ImeState::default(),
            display_handle: None,
            data_devices: Vec::new(),
            selection: None,
            selection_epoch: 0,
            selection_serial: None,
            input_serials: Vec::new(),
            pointer_grab_serial: None,
            drag: None,
            moving_surface: None,
            resizing_surface: None,
            pointer_focus: None,
            pointer_target: None,
            keyboard_focus: None,
            keymap: None,
            keyboard_mods: (0, 0),
            keyboard_diag_budget: 24,
            pointer_x: display_width / 2,
            pointer_y: display_height / 2,
            pointer_button_down: false,
            pointer_motion_pending: false,
            next_pointer_motion_flush: Instant::now(),
            last_input_activity: Instant::now(),
            cursor_shape: 1,
            next_activation_token_seq: 1,
            activation_tokens: VecDeque::new(),
            idle_notifications: Vec::new(),
            idle_inhibitors: Vec::new(),
            dirty: false,
            callback_profile_started: Instant::now(),
            callback_profile_count: 0,
            callback_profile_wait_micros: 0,
            callback_profile_max_wait_micros: 0,
            client_frame_profile_count: 0,
            client_frame_profile_micros: 0,
            client_frame_profile_max_micros: 0,
            client_frame_profile_late: 0,
            buffer_copy_profile_count: 0,
            buffer_copy_profile_bytes: 0,
            buffer_copy_profile_micros: 0,
            buffer_copy_profile_max_micros: 0,
            snapshots: SnapshotService::new(),
        }
    }

    pub(super) fn next_configure_serial(&mut self) -> u32 {
        let serial = self.next_serial.max(1);
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        serial
    }

    pub(super) fn allocate_window_frame(&mut self) -> Rect {
        let (max_w, max_h) = wayland_max_client_size(self.display_width, self.display_height);
        // The hint we send to clients is "use 11/20 by 3/5 of the screen",
        // but a misbehaving client may keep its own size — so the hint here
        // also doubles as the upper bound we render at.
        let suggested_w = ((self.display_width as usize).saturating_mul(11) / 20).min(max_w);
        let suggested_h = ((self.display_height as usize).saturating_mul(3) / 5).min(max_h);

        // Continue the cascade after every window already on screen, console
        // windows included, so the new window leaves the title bars of the
        // earlier ones visible instead of covering them exactly.
        let live_surfaces = self
            .surfaces
            .iter()
            .filter(|surface| surface.shared.lock().is_ok_and(|state| state.alive))
            .count();
        let index = self.cascade_base.saturating_add(live_surfaces);

        let desktop = layout::desktop_bounds(self.display_width, self.display_height);
        let (x, y) = layout::cascade_origin(desktop, index);

        layout::clamp_wayland_frame(
            Rect {
                x,
                y,
                width: suggested_w,
                height: suggested_h,
            },
            self.display_width,
            self.display_height,
        )
    }

    /// Allocate a surface identity that no live surface holds.
    pub(super) fn allocate_surface_id(&mut self) -> u32 {
        loop {
            let id = self.next_surface_id.max(1);
            self.next_surface_id = id.wrapping_add(1).max(1);
            let in_use = self.surfaces.iter().any(|surface| {
                surface
                    .shared
                    .lock()
                    .is_ok_and(|state| state.surface_id == id)
            });
            if !in_use {
                return id;
            }
        }
    }

    pub(super) fn client_surface_count(&self, client_id: &ClientId) -> usize {
        self.surfaces
            .iter()
            .filter(|surface| {
                surface
                    .shared
                    .lock()
                    .is_ok_and(|state| state.client_id.as_ref() == Some(client_id))
            })
            .count()
    }

    /// Pixels retained by every surface except `except`.
    pub(super) fn retained_surface_pixels_excluding(
        &self,
        except: &Arc<Mutex<WaylandSurfaceState>>,
    ) -> usize {
        self.surfaces
            .iter()
            .filter(|surface| !Arc::ptr_eq(&surface.shared, except))
            .filter_map(|surface| {
                surface.shared.lock().ok().map(|state| {
                    state.pixels.len().saturating_add(
                        if Arc::ptr_eq(&state.pixels, &state.original_pixels) {
                            0
                        } else {
                            state.original_pixels.len()
                        },
                    )
                })
            })
            .fold(0_usize, usize::saturating_add)
    }

    pub(super) fn create_surface_data(&mut self, client_id: &ClientId) -> Option<SurfaceData> {
        self.prune_surfaces();
        if self.surfaces.len() >= MAX_WAYLAND_SURFACES
            || self.client_surface_count(client_id) >= MAX_WAYLAND_SURFACES_PER_CLIENT
        {
            return None;
        }
        let surface_id = self.allocate_surface_id();
        let data = SurfaceData {
            shared: Arc::new(Mutex::new(WaylandSurfaceState {
                surface_id,
                client_id: Some(client_id.clone()),
                title: String::from("Wayland App"),
                frame: self.allocate_window_frame(),
                alive: true,
                decoration_requested_server: true,
                decoration_ack_server: false,
                decoration_server: false,
                ..WaylandSurfaceState::default()
            })),
        };
        self.surfaces.push(data.clone());
        self.dirty = true;
        Some(data)
    }

    pub(super) fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub(super) fn take_dirty(&mut self) -> bool {
        let dirty = self.dirty;
        self.dirty = false;
        dirty
    }

    pub(super) fn window_snapshots(&self) -> Vec<WaylandWindowSnapshot> {
        let mut snapshots = Vec::new();
        for surface in &self.surfaces {
            let Ok(surface) = surface.shared.lock() else {
                continue;
            };
            if !surface.alive
                || surface.cursor_role
                || (surface.drag_icon_role && !surface.drag_icon_active)
                || !surface.has_committed_content()
                || surface.stride_pixels < surface.width
            {
                continue;
            }
            if surface.virgl_dmabuf.is_none() {
                let Some(required_len) = surface
                    .stride_pixels
                    .checked_mul(surface.height.saturating_sub(1))
                    .and_then(|prefix| prefix.checked_add(surface.width))
                else {
                    continue;
                };
                if required_len > surface.pixels.len() {
                    continue;
                }
            }
            let (pixels, virgl_dmabuf, width, height, stride_pixels, frame, damage) =
                if let Some(virgl) = surface.virgl_dmabuf.clone() {
                    if surface.drag_icon_active {
                        continue;
                    }
                    let Some(frame) = self.surface_frame(&surface, 0) else {
                        continue;
                    };
                    (
                        Arc::default(),
                        Some(virgl),
                        surface.width,
                        surface.height,
                        surface.stride_pixels,
                        frame,
                        surface.last_damage,
                    )
                } else if surface.drag_icon_active
            {
                let x = i64::from(self.pointer_x).saturating_add(surface.drag_icon_offset_x);
                let y = i64::from(self.pointer_y).saturating_add(surface.drag_icon_offset_y);
                let crop_x = if x < 0 {
                    usize::try_from(x.unsigned_abs()).unwrap_or(usize::MAX)
                } else {
                    0
                };
                let crop_y = if y < 0 {
                    usize::try_from(y.unsigned_abs()).unwrap_or(usize::MAX)
                } else {
                    0
                };
                if crop_x >= surface.width || crop_y >= surface.height {
                    continue;
                }
                let width = surface.width - crop_x;
                let height = surface.height - crop_y;
                let mut frame = surface.frame;
                frame.width = width;
                frame.height = height;
                if crop_x == 0 && crop_y == 0 {
                    (
                        surface.pixels.clone(),
                        None,
                        width,
                        height,
                        surface.stride_pixels,
                        frame,
                        surface.last_damage,
                    )
                } else {
                    let mut pixels = Vec::new();
                    if pixels.try_reserve_exact(width * height).is_err() {
                        continue;
                    }
                    for row in crop_y..surface.height {
                        let start = row * surface.stride_pixels + crop_x;
                        pixels.extend_from_slice(&surface.pixels[start..start + width]);
                    }
                    (
                        Arc::new(pixels),
                        None,
                        width,
                        height,
                        width,
                        frame,
                        Rect {
                            x: 0,
                            y: 0,
                            width,
                            height,
                        },
                    )
                }
            } else {
                // A popup follows its parent and is hidden with it.
                let Some(frame) = self.surface_frame(&surface, 0) else {
                    continue;
                };
                (
                    surface.pixels.clone(),
                    None,
                    surface.width,
                    surface.height,
                    surface.stride_pixels,
                    frame,
                    surface.last_damage,
                )
            };
            let mut snapshot = WaylandWindowSnapshot {
                surface_id: surface.surface_id,
                title: surface.title.clone(),
                frame,
                minimized: surface.minimized,
                server_decoration: surface.decoration_server && !surface.fullscreen,
                drag_icon: surface.drag_icon_active,
                popup: surface.is_child(),
                parent_surface_id: surface.parent_surface_id,
                content_version: surface.content_version,
                damage,
                pixels,
                virgl_dmabuf,
                has_alpha: !surface.buffer_opaque,
                width,
                height,
                stride_pixels,
            };
            // Looking up an owner scans the z-order and may lock this very
            // dialog first (e.g. after clicking its owner to raise it).
            drop(surface);
            if !snapshot.minimized && snapshot.parent_surface_id.is_some() {
                snapshot.minimized = self.owner_minimized(&snapshot);
            }
            snapshots.push(snapshot);
        }
        snapshots
    }

    pub(super) fn clear_window_damage(&mut self) {
        for surface in &self.surfaces {
            if let Ok(mut state) = surface.shared.lock() {
                state.last_damage = Rect::empty();
            }
        }
    }

    pub(super) fn event_time_ms(&self) -> u32 {
        let millis = self.started_at.elapsed().as_millis();
        u32::try_from(millis.min(u128::from(u32::MAX))).unwrap_or(u32::MAX)
    }

    pub(super) fn record_buffer_copy(&mut self, elapsed: Duration, bytes: usize) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.buffer_copy_profile_count = self.buffer_copy_profile_count.saturating_add(1);
        self.buffer_copy_profile_bytes = self
            .buffer_copy_profile_bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        self.buffer_copy_profile_micros = self.buffer_copy_profile_micros.saturating_add(micros);
        self.buffer_copy_profile_max_micros = self.buffer_copy_profile_max_micros.max(micros);
    }

    /// Emit `BufferStorageReleased` for every buffer whose contents the
    /// compositor has already copied out.
    ///
    /// `V5-GPU-UI-OWNER-014` §4.2 states the two completions separately and
    /// says release "may precede presentation". It could not: the release
    /// drain shared `send_frame_callbacks`, so a buffer the compositor had
    /// provably finished reading at commit time stayed held until a frame
    /// permit arrived. The client then waited a full presentation for storage
    /// it could already have refilled. Storage custody ends when the copy
    /// ends, and that is a different fact from a frame having been shown.
    pub(crate) fn flush_buffer_releases(&mut self) -> u64 {
        let mut released = 0_u64;
        for surface in &self.surfaces {
            let mut releases = {
                let Ok(mut surface) = surface.shared.lock() else {
                    continue;
                };
                if surface.pending_buffer_releases.is_empty() {
                    continue;
                }
                core::mem::take(&mut surface.pending_buffer_releases)
            };
            for buffer in releases.drain(..) {
                released = released.saturating_add(1);
                super::dmabuf::note_release(&buffer);
                buffer.release();
            }
            if let Ok(mut state) = surface.shared.lock() {
                if state.pending_buffer_releases.is_empty()
                    && state.pending_buffer_releases.capacity() < releases.capacity()
                {
                    state.pending_buffer_releases = releases;
                }
            }
        }
        released
    }

    pub(super) fn send_frame_callbacks(&mut self) {
        let completed_at = Instant::now();
        let time = self.event_time_ms();
        // `V5-UI-PIPELINE-011`: both completions carry the frame identity that
        // produced them. Release may precede presentation, so they are counted
        // separately rather than assumed to move together.
        let frame_seq = crate::loop_timing::current_frame_seq();
        let mut completed = 0_u64;
        let mut max_wait_micros = 0_u64;
        for surface in &self.surfaces {
            let mut callbacks = {
                let Ok(mut surface) = surface.shared.lock() else {
                    continue;
                };
                // Protocol progress must not be gated on render state.
                //
                // This used to also require a populated pixel cache and a
                // non-zero size. A frame requested before the first buffer copy
                // then had its callback withheld indefinitely, and the client
                // reused the protocol id for its next request while the server
                // still held the old object — which is how WayClick died with
                // `wl_display` `Invalid new_id: 15` right after presenting its
                // first frame. The instrumented run shows it plainly: every
                // callback carries protocol id 15, and the two that never
                // received `done` are the ones that stranded it.
                //
                // Visibility is a legitimate reason to withhold a callback; the
                // compositor's own buffer bookkeeping is not, and the audit's
                // `V5-WAYLAND-HOL-013` is exactly this coupling.
                if surface.has_serviceable_frame_callbacks() {
                    core::mem::take(&mut surface.pending_callbacks)
                } else {
                    continue;
                }
            };
            for pending in callbacks.drain(..) {
                let wait_micros =
                    u64::try_from(completed_at.duration_since(pending.requested_at).as_micros())
                        .unwrap_or(u64::MAX);
                self.callback_profile_count = self.callback_profile_count.saturating_add(1);
                self.callback_profile_wait_micros = self
                    .callback_profile_wait_micros
                    .saturating_add(wait_micros);
                self.callback_profile_max_wait_micros =
                    self.callback_profile_max_wait_micros.max(wait_micros);
                completed = completed.saturating_add(1);
                max_wait_micros = max_wait_micros.max(wait_micros);
                if take_callback_id_log_slot(&WAYLAND_CALLBACK_ID_LOG_COUNT) {
                    crate::sys::debug_line(&format!(
                        "uiserver: wayland frame callback done frame_seq={frame_seq} id={:?}",
                        pending.callback.id()
                    ));
                }
                pending.callback.done(time);
            }
            if let Ok(mut state) = surface.shared.lock() {
                state.last_frame_done_at = Some(completed_at);
                if state.pending_callbacks.is_empty()
                    && state.pending_callbacks.capacity() < callbacks.capacity()
                {
                    state.pending_callbacks = callbacks;
                }
            }
        }
        if completed != 0 && crate::loop_timing::frame_seq_is_sampled(frame_seq) {
            crate::sys::debug_line(&format!(
                "uiserver: frame completion frame_seq={frame_seq} callbacks={completed} max_wait_us={max_wait_micros}"
            ));
        }
        let profile_elapsed = self.callback_profile_started.elapsed();
        if ui_profile_enabled() && profile_elapsed >= Duration::from_secs(1) {
            let elapsed_micros = u64::try_from(profile_elapsed.as_micros())
                .unwrap_or(u64::MAX)
                .max(1);
            crate::sys::profile_line(&format!(
                "uiserver wayland callback profile: elapsed_ms={} callback_hz_milli={} avg_wait_ms={} max_wait_ms={} client_frames={} client_avg_us={} client_max_us={} client_late={} shm_copies={} shm_copy_bytes={} shm_copy_avg_us={} shm_copy_max_us={}",
                elapsed_micros / 1_000,
                self.callback_profile_count
                    .saturating_mul(1_000_000_000)
                    .saturating_div(elapsed_micros),
                self.callback_profile_wait_micros / self.callback_profile_count.max(1) / 1_000,
                self.callback_profile_max_wait_micros / 1_000,
                self.client_frame_profile_count,
                self.client_frame_profile_micros / self.client_frame_profile_count.max(1),
                self.client_frame_profile_max_micros,
                self.client_frame_profile_late,
                self.buffer_copy_profile_count,
                self.buffer_copy_profile_bytes,
                self.buffer_copy_profile_micros / self.buffer_copy_profile_count.max(1),
                self.buffer_copy_profile_max_micros,
            ));
            self.callback_profile_started = Instant::now();
            self.callback_profile_count = 0;
            self.callback_profile_wait_micros = 0;
            self.callback_profile_max_wait_micros = 0;
            self.client_frame_profile_count = 0;
            self.client_frame_profile_micros = 0;
            self.client_frame_profile_max_micros = 0;
            self.client_frame_profile_late = 0;
            self.buffer_copy_profile_count = 0;
            self.buffer_copy_profile_bytes = 0;
            self.buffer_copy_profile_micros = 0;
            self.buffer_copy_profile_max_micros = 0;
        }
    }

    /// A client answered its previous frame callback with a new frame request
    /// after `elapsed`: its own frame production time plus protocol transit.
    pub(super) fn record_client_frame(&mut self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.client_frame_profile_count = self.client_frame_profile_count.saturating_add(1);
        self.client_frame_profile_micros = self.client_frame_profile_micros.saturating_add(micros);
        self.client_frame_profile_max_micros = self.client_frame_profile_max_micros.max(micros);
        // Longer than one 60 Hz period on the client side alone.
        if micros > 16_667 {
            self.client_frame_profile_late = self.client_frame_profile_late.saturating_add(1);
        }
    }

    pub(super) fn prune_surfaces(&mut self) {
        self.surfaces.retain(|surface| {
            surface
                .shared
                .lock()
                .map(|state| {
                    state.alive
                        && state
                            .resource
                            .as_ref()
                            .map(|resource| resource.is_alive())
                            .unwrap_or(false)
                })
                .unwrap_or(false)
        });
    }

    pub(super) fn cleanup_disconnected_client(&mut self, client_id: &ClientId) {
        let client_surfaces: Vec<_> = self
            .surfaces
            .iter()
            .filter_map(|surface| {
                let state = surface.shared.lock().ok()?;
                (state.alive && state.client_id.as_ref() == Some(client_id))
                    .then(|| Arc::clone(&surface.shared))
            })
            .collect();
        for shared in client_surfaces {
            self.retire_surface(&shared);
        }
        self.prune_surfaces();
        self.pointer_resources
            .retain(|pointer| pointer.client_id != *client_id && pointer.resource.is_alive());
        self.cleanup_text_input_client(client_id);
        self.keyboard_resources
            .retain(|keyboard| keyboard.client_id != *client_id && keyboard.resource.is_alive());
        self.output_resources
            .retain(|output| output.client_id != *client_id && output.resource.is_alive());
        self.input_serials.retain(|(_, owner)| owner != client_id);
        if self
            .pointer_focus
            .as_ref()
            .is_some_and(|focus| focus.client_id == *client_id)
        {
            self.pointer_focus = None;
            self.pointer_button_down = false;
            self.pointer_grab_serial = None;
            self.pointer_motion_pending = false;
        }
        if self
            .keyboard_focus
            .as_ref()
            .is_some_and(|focus| focus.client_id == *client_id)
        {
            self.keyboard_focus = None;
        }
        self.cleanup_data_client(client_id);
    }

    pub(super) fn prune_surface_callbacks(surface: &mut WaylandSurfaceState) {
        surface
            .pending_callbacks
            .retain(|pending| pending.callback.is_alive());
    }

    pub(super) fn surface_callback_count(surface: &mut WaylandSurfaceState) -> usize {
        Self::prune_surface_callbacks(surface);
        surface.pending_callbacks.len()
    }

    pub(super) fn output_resource_count(&mut self) -> usize {
        self.prune_output_resources();
        self.output_resources.len()
    }

    pub(super) fn pointer_resource_count(&mut self) -> usize {
        self.prune_pointer_resources();
        self.pointer_resources.len()
    }

    pub(super) fn keyboard_resource_count(&mut self) -> usize {
        self.prune_keyboard_resources();
        self.keyboard_resources.len()
    }

    /// Whether `client_id` may add another tracked output. The compositor-wide
    /// ceiling alone let one client fill the table and make every other
    /// client's bind fail (and, for seat devices, die with a protocol error).
    pub(super) fn can_track_output_resource(&mut self, client_id: &ClientId) -> bool {
        self.output_resource_count() < MAX_WAYLAND_OUTPUT_RESOURCES
            && self
                .output_resources
                .iter()
                .filter(|output| &output.client_id == client_id)
                .count()
                < MAX_WAYLAND_RESOURCES_PER_CLIENT
    }

    pub(super) fn can_track_pointer_resource(&mut self, client_id: &ClientId) -> bool {
        self.pointer_resource_count() < MAX_WAYLAND_POINTER_RESOURCES
            && self
                .pointer_resources
                .iter()
                .filter(|pointer| &pointer.client_id == client_id)
                .count()
                < MAX_WAYLAND_RESOURCES_PER_CLIENT
    }

    pub(super) fn can_track_keyboard_resource(&mut self, client_id: &ClientId) -> bool {
        self.keyboard_resource_count() < MAX_WAYLAND_KEYBOARD_RESOURCES
            && self
                .keyboard_resources
                .iter()
                .filter(|keyboard| &keyboard.client_id == client_id)
                .count()
                < MAX_WAYLAND_RESOURCES_PER_CLIENT
    }

    /// Some(empty) is valid protocol work, e.g. a frame callback requested
    /// before the first attach. Without diagnostic geometry, stop at the
    /// first eligible surface; draining callbacks still visits all surfaces.
    pub(super) fn pending_frame_callback_work(&self, collect_geometry: bool) -> Option<Rect> {
        let mut work = None::<Rect>;
        for surface in &self.surfaces {
            let Ok(surface) = surface.shared.lock() else {
                continue;
            };
            if surface.has_serviceable_frame_callbacks() {
                if !collect_geometry {
                    return Some(Rect::empty());
                }
                let rect = work.get_or_insert_with(Rect::empty);
                if surface.has_committed_content() {
                    *rect = rect.union(surface.frame);
                }
            }
        }
        work
    }

    pub(super) fn prune_pointer_resources(&mut self) {
        self.pointer_resources
            .retain(|pointer| pointer.resource.is_alive());
    }

    pub(super) fn prune_output_resources(&mut self) {
        self.output_resources
            .retain(|output| output.resource.is_alive());
    }

    pub(super) fn prune_keyboard_resources(&mut self) {
        self.keyboard_resources
            .retain(|keyboard| keyboard.resource.is_alive());
    }

    pub(super) fn announce_bound_output_to_surfaces(
        &mut self,
        client_id: ClientId,
        output: &wl_output::WlOutput,
    ) {
        let mut enter_targets = Vec::new();
        for surface in &self.surfaces {
            let Ok(state) = surface.shared.lock() else {
                continue;
            };
            if !state.alive || !state.has_committed_content() {
                continue;
            }
            if state.client_id.as_ref() != Some(&client_id) {
                continue;
            }
            let Some(resource) = state.resource.as_ref() else {
                continue;
            };
            enter_targets.push((surface.shared.clone(), resource.clone()));
        }

        for (shared, resource) in enter_targets {
            resource.enter(output);
            if let Ok(mut state) = shared.lock() {
                if state
                    .resource
                    .as_ref()
                    .map(|current| current.id() == resource.id())
                    .unwrap_or(false)
                {
                    state.on_output = true;
                }
            }
        }
    }

    pub(super) fn sync_surface_output(
        &mut self,
        surface: &Arc<Mutex<WaylandSurfaceState>>,
        mapped: bool,
    ) {
        self.prune_output_resources();

        let (resource, client_id, on_output) = {
            let Ok(state) = surface.lock() else {
                return;
            };
            let Some(resource) = state.resource.clone() else {
                return;
            };
            let Some(client_id) = state.client_id.clone() else {
                return;
            };
            (resource, client_id, state.on_output)
        };

        if mapped == on_output {
            return;
        }

        let outputs: Vec<_> = self
            .output_resources
            .iter()
            .filter(|output| output.client_id == client_id)
            .map(|output| output.resource.clone())
            .collect();

        if outputs.is_empty() {
            if let Ok(mut state) = surface.lock() {
                state.on_output = false;
            }
            return;
        }

        for output in outputs {
            if mapped {
                resource.enter(&output);
            } else {
                resource.leave(&output);
            }
        }

        if let Ok(mut state) = surface.lock() {
            state.on_output = mapped;
        }
    }

    pub(super) fn send_toplevel_configure(&mut self, surface: &Arc<Mutex<WaylandSurfaceState>>) {
        let _ = self.send_toplevel_configure_serial(surface);
    }

    pub(super) fn send_toplevel_configure_serial(
        &mut self,
        surface: &Arc<Mutex<WaylandSurfaceState>>,
    ) -> Option<u32> {
        let focused_id = self
            .keyboard_focus
            .as_ref()
            .map(|focus| focus.surface.id());
        let (xdg_surface, toplevel, decoration, decoration_server, width, height, states_bytes, initial) = {
            let Ok(state) = surface.lock() else {
                return None;
            };
            let Some(xdg_surface) = state.xdg_surface.clone() else {
                return None;
            };
            let Some(toplevel) = state.toplevel.clone() else {
                return None;
            };
            let scale = self.output_scale.max(1) as usize;
            let logical_w = (state.frame.width / scale).max(1);
            let logical_h = (state.frame.height / scale).max(1);
            let activated = focused_id.as_ref().is_some_and(|focused| {
                state
                    .resource
                    .as_ref()
                    .is_some_and(|resource| resource.id() == *focused)
            });
            let mut state_words: Vec<u32> = Vec::with_capacity(4);
            if state.maximized {
                state_words.push(xdg_toplevel::State::Maximized as u32);
            }
            if state.fullscreen {
                state_words.push(xdg_toplevel::State::Fullscreen as u32);
            }
            if state.resizing {
                state_words.push(xdg_toplevel::State::Resizing as u32);
            }
            if activated {
                state_words.push(xdg_toplevel::State::Activated as u32);
            }
            let states_bytes: Vec<u8> = state_words
                .into_iter()
                .flat_map(u32::to_ne_bytes)
                .collect();
            (
                xdg_surface,
                toplevel,
                state.decoration.clone(),
                if state.decoration.is_some() {
                    state.decoration_requested_server
                } else {
                    state.decoration_ack_server
                },
                i32::try_from(logical_w).unwrap_or(0),
                i32::try_from(logical_h).unwrap_or(0),
                states_bytes,
                state.needs_initial_configure.then_some(state.surface_id),
            )
        };

        toplevel.configure(width, height, states_bytes);
        if let Some(decoration) = decoration {
            decoration.configure(if decoration_server {
                zxdg_toplevel_decoration_v1::Mode::ServerSide
            } else {
                zxdg_toplevel_decoration_v1::Mode::ClientSide
            });
        }
        let serial = self.next_configure_serial();
        xdg_surface.configure(serial);
        if let Some(surface_id) = initial {
            super::note_first_configure(surface_id, serial, false);
        }

        if let Ok(mut state) = surface.lock() {
            state
                .decoration_configures
                .push((serial, decoration_server));
            if state.decoration_configures.len() > MAX_WAYLAND_OUTSTANDING_CONFIGURES {
                state.decoration_configures.remove(0);
            }
            state.configured_serial = serial;
            if state.outstanding_configures.len() >= MAX_WAYLAND_OUTSTANDING_CONFIGURES {
                state.outstanding_configures.remove(0);
            }
            state.outstanding_configures.push(serial);
            state.needs_initial_configure = false;
        }
        Some(serial)
    }

    /// Dynamically updates the Wayland output scale, notifies every bound
    /// `wl_output` client, rescales existing surface buffers for the new output
    /// scale, and re-configures every toplevel with updated logical dimensions.
    pub(super) fn set_output_scale(&mut self, output_scale: i32) -> bool {
        let next_scale = output_scale.clamp(1, 4);
        if self.output_scale == next_scale {
            return false;
        }
        self.output_scale = next_scale;
        self.output_resources
            .retain(|output| output.resource.is_alive());
        for output in &self.output_resources {
            if output.resource.version() >= 2 {
                output.resource.scale(next_scale);
                output.resource.done();
            }
        }
        let surfaces: Vec<Arc<Mutex<WaylandSurfaceState>>> = self
            .surfaces
            .iter()
            .map(|entry| Arc::clone(&entry.shared))
            .collect();
        for shared in surfaces {
            let remap = {
                let Ok(state) = shared.lock() else {
                    continue;
                };
                if !state.alive {
                    continue;
                }
                (
                    state.original_pixels.clone(),
                    state.original_width,
                    state.original_height,
                    state.buffer_mapping,
                    state.viewport,
                )
            };
            let (original, orig_w, orig_h, mapping, viewport) = remap;
            if orig_w > 0 && orig_h > 0 && !original.is_empty() {
                if let Ok(mapped) = map_buffer_for_output(
                    &original,
                    orig_w,
                    orig_h,
                    mapping,
                    &viewport,
                    next_scale as usize,
                ) {
                    let (pixels, w, h) = match mapped {
                        Some((buf, w, h)) => (Arc::new(buf), w, h),
                        None => (original, orig_w, orig_h),
                    };
                    if let Ok(mut state) = shared.lock() {
                        state.pixels = pixels;
                        state.width = w;
                        state.height = h;
                        state.stride_pixels = w;
                        state.last_damage = Rect { x: 0, y: 0, width: w, height: h };
                        state.content_version = next_content_version(state.content_version);
                        if state.is_child() {
                            state.frame.width = w;
                            state.frame.height = h;
                        } else if !state.drag_icon_role {
                            Self::apply_committed_buffer_frame(
                                &mut state,
                                w,
                                h,
                                self.display_width,
                                self.display_height,
                            );
                        }
                    }
                }
            }
            self.send_toplevel_configure(&shared);
        }
        self.mark_dirty();
        true
    }
}
