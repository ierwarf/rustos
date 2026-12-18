//! Pointer hit testing, pointer focus and keyboard delivery.

use super::*;

impl WaylandState {
    pub(super) fn hit_test_pointer(&self, x: u32, y: u32) -> Option<PointerHit> {
        self.hit_test_pointer_impl(x, y, false)
    }

    pub(super) fn hit_test_drag(&self, x: u32, y: u32) -> Option<PointerHit> {
        self.hit_test_pointer_impl(x, y, true)
    }

    fn hit_test_pointer_impl(&self, x: u32, y: u32, dragging: bool) -> Option<PointerHit> {
        // Popups sit above every toplevel, whatever the toplevel stacking is.
        let popups = self
            .surfaces
            .iter()
            .rev()
            .filter(|surface| Self::is_popup(&surface.shared));
        let others = self
            .surfaces
            .iter()
            .rev()
            .filter(|surface| !Self::is_popup(&surface.shared));
        for surface in popups.chain(others) {
            let Ok(surface) = surface.shared.lock() else {
                continue;
            };
            if surface.drag_icon_role || surface.cursor_role {
                continue;
            }
            // Popups are placed relative to their parent; a hidden one is not hit.
            let Some(frame) = self.surface_frame(&surface, 0) else {
                continue;
            };
            let grabbed = !dragging
                && self.pointer_button_down
                && self.pointer_focus.as_ref().is_some_and(|focus| {
                    surface
                        .resource
                        .as_ref()
                        .is_some_and(|resource| resource.id() == focus.surface.id())
                });
            if (!dragging
                && !grabbed
                && (self.pointer_button_down
                    || self.pointer_target != Some(surface.surface_id)))
                || !surface.alive
                || surface.minimized
                || surface.width == 0
                || surface.height == 0
            {
                continue;
            }
            let Some(resource) = surface.resource.clone() else {
                continue;
            };
            let Some(client_id) = surface.client_id.clone() else {
                continue;
            };
            // The compositor clamps `surface.frame` to the available desktop
            // region; the client buffer might be larger but only the clamped
            // area is actually rendered. Hit-test against that visible area so
            // clicks outside the painted chrome can't fake-hit invisible
            // pixels.
            let visible_w = surface.width.min(frame.width);
            let visible_h = surface.height.min(frame.height);
            let border = window_border();
            let decorated = surface.decoration_server && !surface.fullscreen;
            let client_rect = Rect {
                x: frame.x + if decorated { border } else { 0 },
                y: frame.y
                    + if decorated {
                        window_title_height() + border
                    } else {
                        0
                    },
                width: visible_w,
                height: visible_h,
            };
            if !grabbed && !client_rect.contains(x, y) {
                continue;
            }
            let scale = f64::from(self.output_scale.max(1));
            return Some(PointerHit {
                surface: resource,
                client_id,
                surface_x: (f64::from(x) - client_rect.x as f64) / scale,
                surface_y: (f64::from(y) - client_rect.y as f64) / scale,
            });
        }
        None
    }

    pub(super) fn update_pointer_focus(&mut self, hit: Option<PointerHit>) {
        self.prune_pointer_resources();

        let previous_surface = self
            .pointer_focus
            .as_ref()
            .map(|focus| focus.surface.id().clone());
        let next_surface = hit.as_ref().map(|next| next.surface.id().clone());
        if previous_surface == next_surface {
            if let Some(hit) = hit {
                self.pointer_focus = Some(PointerFocus::from_hit(hit));
            }
            return;
        }

        let leave_serial = self.next_configure_serial();
        if let Some(previous) = self.pointer_focus.take() {
            for pointer in self
                .pointer_resources
                .iter()
                .filter(|pointer| pointer.client_id == previous.client_id)
            {
                pointer.resource.leave(leave_serial, &previous.surface);
                if pointer.resource.version() >= 5 {
                    pointer.resource.frame();
                }
            }
        }

        if let Some(hit) = hit {
            let enter_serial = self.next_configure_serial();
            for pointer in self
                .pointer_resources
                .iter()
                .filter(|pointer| pointer.client_id == hit.client_id)
            {
                pointer
                    .resource
                    .enter(enter_serial, &hit.surface, hit.surface_x, hit.surface_y);
                if pointer.resource.version() >= 5 {
                    pointer.resource.frame();
                }
            }
            self.pointer_focus = Some(PointerFocus::from_hit(hit));
        }
    }

    pub(super) fn pointer_motion(&mut self, x: u32, y: u32) {
        let next_x = x.min(self.display_width.saturating_sub(1));
        let next_y = y.min(self.display_height.saturating_sub(1));
        let previous_x = self.pointer_x;
        let previous_y = self.pointer_y;
        let previous_surface = self
            .pointer_focus
            .as_ref()
            .map(|focus| focus.surface.id().clone());
        self.pointer_x = next_x;
        self.pointer_y = next_y;
        if self.drag.is_some() {
            self.drag_motion();
            return;
        }
        if let Some((id, dx, dy)) = self.moving_surface {
            let x = (i64::from(self.pointer_x) - dx).max(0) as usize;
            let y = (i64::from(self.pointer_y) - dy).max(0) as usize;
            self.move_surface(id, x, y);
            return;
        }
        if let Some(grab) = self.resizing_surface {
            let (min_size, max_size, server_decoration) = self
                .find_surface_by_id(grab.surface_id)
                .and_then(|shared| {
                    shared.lock().ok().map(|s| {
                        (
                            s.min_size,
                            s.max_size,
                            Self::effective_server_decoration(&s),
                        )
                    })
                })
                .unwrap_or(((0, 0), (0, 0), false));
            let dx = i64::from(self.pointer_x) - i64::from(grab.start_x);
            let dy = i64::from(self.pointer_y) - i64::from(grab.start_y);
            let next_frame = layout::resized_wayland_client_frame(
                grab.start_frame,
                grab.edge,
                dx,
                dy,
                min_size,
                max_size,
                server_decoration,
                self.display_width,
                self.display_height,
            );
            self.resize_surface(grab.surface_id, next_frame, Some(grab.edge));
            return;
        }
        let hit = self.hit_test_pointer(self.pointer_x, self.pointer_y);
        self.update_pointer_focus(hit.clone());
        let Some(focus) = self.pointer_focus.as_ref() else {
            self.pointer_motion_pending = false;
            return;
        };
        let focus_unchanged = previous_surface
            .as_ref()
            .is_some_and(|surface| *surface == focus.surface.id());
        if !focus_unchanged {
            // `update_pointer_focus` already emitted an enter event carrying
            // the exact new coordinates.
            self.pointer_motion_pending = false;
            self.next_pointer_motion_flush = Instant::now() + WAYLAND_POINTER_FRAME_INTERVAL;
            return;
        }
        if previous_x == self.pointer_x && previous_y == self.pointer_y {
            return;
        }
        self.pointer_motion_pending = true;
        self.flush_pointer_motion(false);
    }

    pub(super) fn flush_pointer_motion(&mut self, force: bool) {
        if self.pointer_motion_pending {
            self.flush_pointer_motion_at(Instant::now(), force);
        }
    }

    pub(super) fn flush_pointer_motion_at(&mut self, now: Instant, force: bool) {
        if !self.pointer_motion_pending || (!force && now < self.next_pointer_motion_flush) {
            return;
        }
        let time = self.event_time_ms();
        if let Some(focus) = self.pointer_focus.as_ref() {
            for pointer in self
                .pointer_resources
                .iter()
                .filter(|pointer| pointer.client_id == focus.client_id)
            {
                pointer
                    .resource
                    .motion(time, focus.surface_x, focus.surface_y);
                if pointer.resource.version() >= 5 {
                    pointer.resource.frame();
                }
            }
        }
        self.pointer_motion_pending = false;
        self.next_pointer_motion_flush = now + WAYLAND_POINTER_FRAME_INTERVAL;
    }

    /// A surface may take keyboard focus only while it is a live window: not
    /// destroyed, retired, or holding the cursor / drag-icon role. Clients map
    /// `wl_surface` to a window object and would be handed a surface that is
    /// not one.
    fn focusable(focus: &KeyboardFocus) -> bool {
        if !focus.surface.is_alive() {
            return false;
        }
        focus.surface.data::<SurfaceData>().is_some_and(|data| {
            data.shared.lock().is_ok_and(|surface| {
                surface.alive && !surface.cursor_role && !surface.drag_icon_role
            })
        })
    }

    pub(super) fn set_keyboard_focus(&mut self, next: Option<KeyboardFocus>) {
        self.prune_keyboard_resources();
        let next = next.filter(Self::focusable);

        let previous_surface = self
            .keyboard_focus
            .as_ref()
            .map(|focus| focus.surface.id().clone());
        let next_surface = next.as_ref().map(|focus| focus.surface.id().clone());
        if previous_surface == next_surface {
            self.keyboard_focus = next;
            return;
        }

        let old_client = self
            .keyboard_focus
            .as_ref()
            .map(|focus| focus.client_id.clone());
        let new_client = next.as_ref().map(|focus| focus.client_id.clone());
        let client_changed = old_client != new_client;
        if client_changed {
            self.invalidate_selection_offers();
            self.input_serials.clear();
        }
        let old_shared = previous_surface
            .as_ref()
            .and_then(|id| self.find_surface_by_object_id(id));
        let new_shared = next_surface
            .as_ref()
            .and_then(|id| self.find_surface_by_object_id(id));

        let leave_serial = self.next_configure_serial();
        if let Some(previous) = self.keyboard_focus.take() {
            self.text_input_leave(&previous);
            for keyboard in self
                .keyboard_resources
                .iter()
                .filter(|keyboard| keyboard.client_id == previous.client_id)
            {
                keyboard.resource.leave(leave_serial, &previous.surface);
            }
        }

        if let Some(next) = next {
            if client_changed {
                self.send_selection_to_client(&next.client_id);
            }
            let enter_serial = self.next_configure_serial();
            self.record_input_serial(enter_serial, next.client_id.clone());
            let (depressed, locked) = self.keyboard_mods;
            crate::sys::debug_line(&format!(
                "uiserver: wl_keyboard enter focus_client_keyboards={}",
                self.keyboard_resources
                    .iter()
                    .filter(|keyboard| keyboard.client_id == next.client_id)
                    .count()
            ));
            for keyboard in self
                .keyboard_resources
                .iter()
                .filter(|keyboard| keyboard.client_id == next.client_id)
            {
                keyboard
                    .resource
                    .enter(enter_serial, &next.surface, Vec::<u8>::new());
                keyboard
                    .resource
                    .modifiers(enter_serial, depressed, 0, locked, 0);
            }
            self.text_input_enter(&next);
            self.keyboard_focus = Some(next);
        }

        for shared in [old_shared, new_shared].into_iter().flatten() {
            let should_configure = shared.lock().is_ok_and(|surface| {
                surface.alive && surface.toplevel.is_some() && !surface.needs_initial_configure
            });
            if should_configure {
                self.send_toplevel_configure(&shared);
            }
        }
    }

    fn find_surface_by_object_id(&self, object_id: &ObjectId) -> Option<Arc<Mutex<WaylandSurfaceState>>> {
        self.surfaces.iter().find_map(|entry| {
            entry
                .shared
                .lock()
                .ok()
                .is_some_and(|surface| {
                    surface
                        .resource
                        .as_ref()
                        .is_some_and(|resource| resource.id() == *object_id)
                })
                .then(|| Arc::clone(&entry.shared))
        })
    }

    pub(super) fn keyboard_input(&mut self, event: InputEvent) -> bool {
        if event.kind != INPUT_KIND_KEYBOARD {
            return false;
        }

        let Some(focus) = self.keyboard_focus.as_ref() else {
            return false;
        };
        let client_id = focus.client_id.clone();
        let key_state = match event.action {
            INPUT_ACTION_PRESSED => wl_keyboard::KeyState::Pressed,
            INPUT_ACTION_RELEASED => wl_keyboard::KeyState::Released,
            // Clients repeat held keys from `wl_keyboard.repeat_info`; a
            // forwarded repeat would type every character twice.
            INPUT_ACTION_REPEATED => return true,
            _ => return false,
        };
        let masks = super::keyboard::xkb_modifier_masks(event.modifiers);
        // wl_keyboard.key carries evdev codes, not the RustOS key enumeration.
        let Some(code) = crate::sys::rustos_key_code_to_linux(event.code) else {
            self.keyboard_mods = masks;
            return true;
        };
        // A key the input method takes never reaches the client, so it must not
        // advance `keyboard_mods` either: the next forwarded key still has to
        // announce any modifier change that came with it.
        if self.ime_filter_key(
            code,
            key_state == wl_keyboard::KeyState::Pressed,
            keyboard_core::Modifiers::from_bits_truncate(event.modifiers as u8),
        ) {
            return true;
        }
        let serial = self.next_configure_serial();
        let time = self.event_time_ms();
        self.record_input_serial(serial, client_id.clone());
        let modifiers_changed = masks != self.keyboard_mods;
        self.keyboard_mods = masks;
        if self.keyboard_diag_budget > 0 {
            self.keyboard_diag_budget -= 1;
            let delivered = self
                .keyboard_resources
                .iter()
                .filter(|keyboard| keyboard.client_id == client_id)
                .count();
            crate::sys::debug_line(&format!(
                "uiserver: wl_keyboard key code={code} state={key_state:?} mods={masks:?} delivered_to={delivered}"
            ));
        }
        for keyboard in self
            .keyboard_resources
            .iter()
            .filter(|keyboard| keyboard.client_id == client_id)
        {
            keyboard.resource.key(serial, time, code, key_state);
            if modifiers_changed {
                keyboard.resource.modifiers(serial, masks.0, 0, masks.1, 0);
            }
        }
        true
    }
}
