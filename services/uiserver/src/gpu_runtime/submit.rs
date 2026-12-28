//! GPU atlas frame submission, slot selection, completion polling, and retirement.
//!
//! - **Owner:** `uiserver::gpu_runtime` owns in-flight slot custody, frame
//!   submission serialization, completion acceptance, and oldest retirement.
//! - **Boundary:** Provider completions, external virgl sources, and damage
//!   rects are untrusted until matched against the exact live slot and epoch.
//! - **Lifecycle:** Select free/retired slot, copy validated damage, flush
//!   streaming stores, submit bounded command batch, poll completion, and
//!   retire oldest on receipt or timeout.
//! - **Concurrency:** Single-threaded UI owner; streaming writes finish with
//!   `_mm_sfence` before submitting descriptor visibility to the DVM.
//! - **Failure:** Submit error, stall timeout, or malformed completion revokes
//!   or fails explicitly without reviving stale completions.
//! - **Forbidden:** No address-bearing submit, no stale completion revival, and
//!   no reuse of an unretired slot.
//! - **Evidence:** `gpu-frame-lifecycle` and `dvm-display-ingress`.

use super::*;

impl GpuCompositor {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn submit_selected(
        &mut self,
        state: &mut AppState,
        scene_dirty: bool,
        slot_index: usize,
        direct: bool,
        total_started: Instant,
        submission_started: Instant,
        retire_elapsed: Duration,
    ) -> Result<Option<GpuPresentStats>, i32> {
        let following_epoch = self.next_content_epoch.checked_add(1).ok_or(EINVAL)?;
        let prepare_started = Instant::now();
        let cpu_before = crate::input_completion::thread_cpu_ns();
        let mut rebuild_allocate_elapsed = Duration::ZERO;
        let mut rebuild_scene_elapsed = Duration::ZERO;
        let mut rebuild_difference_elapsed = Duration::ZERO;
        let mut damage = core::mem::take(&mut self.damage_scratch);
        damage.clear();
        // Cursor-only turns cannot change window topology or dock content.
        // Avoid allocating draw order and hashing every title at pointer rate.
        let current_scene_signature = if scene_dirty || !self.active {
            gpu_scene_reuse_signature(state, self.cropped)
        } else {
            self.retained_scene_signature
        };
        let current_layout_signature = if scene_dirty || !self.active {
            gpu_scene_layout_signature(state, self.cropped)
        } else {
            self.retained_layout_signature
        };
        let current_dock_signature = if scene_dirty || !self.active {
            gpu_dock_reuse_signature(state)
        } else {
            self.retained_dock_signature
        };
        let current_dock_layout_signature = if scene_dirty || !self.active {
            gpu_dock_layout_signature(state)
        } else {
            self.retained_dock_layout_signature
        };
        let only_chrome_changed = self.active
            && !self.force_full_snapshot
            && scene_dirty
            && !self.retained_regions.is_empty()
            && state.desktop_cache.fully_valid()
            && current_scene_signature != self.retained_scene_signature
            && current_layout_signature == self.retained_layout_signature
            && state.desktop_cache.chrome_version != self.retained_chrome_version
            && !(self.cropped && !self.cropped_reusable);
        if only_chrome_changed {
            let needs_arm = self.pending_desktop_patch.is_none_or(|patch| {
                patch.target_chrome_version != state.desktop_cache.chrome_version
                    || patch.desktop_width != state.desktop_cache.width
                    || patch.desktop_height != state.desktop_cache.height
            });
            if needs_arm {
                self.pending_desktop_patch = Some(PendingDesktopPatch::new(state));
            }
        }
        let mut full_rebuild = !self.active || self.force_full_snapshot
            || (scene_dirty
                && ((self.cropped && !self.cropped_reusable)
                    || self.retained_regions.is_empty()
                    // Full chrome invalidation changes its version only when
                    // repainted. Minute changes can patch the retained atlas.
                    || !state.desktop_cache.fully_valid()
                    || (current_scene_signature != self.retained_scene_signature
                        && !only_chrome_changed)));
        if scene_dirty
            && !full_rebuild
            && !update_gpu_layer_destinations(
                state,
                self.layers.as_mut_slice(),
                self.wayland_bindings.as_slice(),
                self.console_bindings.as_slice(),
            )
        {
            full_rebuild = true;
        }
        let stride_pixels = self.info.atlas_stride_bytes as usize / size_of::<u32>();
        let mut patch_kind = 0;
        let mut virgl_updated = false;
        let cold_direct = !self.active;
        let atlas_len = self.atlas.len();
        if let Some(old_index) = self.mapped_atlas_slot.filter(|_| !direct) {
            // A different slot won admission while the canonical slot still
            // has read authority in the DVM. Bring the private snapshot
            // forward by replaying the bounded damage history. When the
            // history has expired, rebase in full, but never write to the
            // in-flight slot.
            if !self.force_full_snapshot {
                snapshot_damage_for_slot_into(
                    self.private_atlas_epoch,
                    self.next_content_epoch,
                    &[],
                    &self.damage_history,
                    self.info.atlas_width,
                    self.info.atlas_height,
                    &mut self.submission_damage,
                )?;
                if !self.pending_desktop_damage.is_empty() {
                    append_damage_rects(
                        &mut self.submission_damage,
                        self.pending_desktop_damage.as_slice(),
                    );
                }
                rebase_private_atlas(
                    &mut self.atlas,
                    &self.slots[old_index].mapping.pixels()[..atlas_len],
                    stride_pixels,
                    &self.submission_damage,
                );
            }
            self.mapped_atlas_slot = None;
        }
        let capability = self.capability_for_slot(slot_index, self.next_content_epoch)?;
        let seeded = self.slots[slot_index].cold_desktop.take().map(|seed| seed.entry);
        let skip_cold_clear = cold_direct
            && (core::mem::take(&mut self.slots[slot_index].cold_clear_credit) || seeded.is_some());
        let shared = direct.then(|| &mut self.slots[slot_index].mapping.pixels_mut()[..atlas_len]);
        let mut swap_private_buffers = false;
        let (atlas, scratch) = if cold_direct {
            (self.atlas.as_mut_slice(), shared.ok_or(EINVAL)?)
        } else {
            (shared.unwrap_or(self.atlas.as_mut_slice()), self.scratch_atlas.as_mut_slice())
        };
        if scene_dirty && !full_rebuild {
            match update_wayland_gpu_textures_ext(
                state,
                &mut *atlas,
                self.info.atlas_width as usize,
                self.info.atlas_height as usize,
                stride_pixels,
                self.wayland_bindings.as_mut_slice(),
                Some(self.layers.as_mut_slice()),
                Some(&mut self.virgl_holds),
            )
            .map_err(gpu_scene_errno)?
            {
                Some((changed, virgl_changed)) => {
                    damage.extend(changed.into_iter().map(damage_from_rect));
                    virgl_updated = virgl_changed;
                }
                None => full_rebuild = true,
            }
            if !full_rebuild && self.cropped {
                match update_cropped_wayland_textures(
                    state,
                    &mut *atlas,
                    stride_pixels,
                    self.cropped_wayland_bindings.as_mut_slice(),
                )
                .map_err(gpu_scene_errno)?
                {
                    Some(changed) => damage.extend(changed.into_iter().map(damage_from_rect)),
                    None => full_rebuild = true,
                }
            }
            if virgl_updated {
                patch_kind |= 128;
            }
            if !damage.is_empty() {
                patch_kind |= 8;
            }
            let wayland_rects = damage.len();
            if !full_rebuild && self.cropped {
                match update_cropped_console_textures(
                    state,
                    &mut *atlas,
                    stride_pixels,
                    self.cropped_console_bindings.as_mut_slice(),
                )
                .map_err(gpu_scene_errno)?
                {
                    Some(changed) => damage.extend(changed.into_iter().map(damage_from_rect)),
                    None => full_rebuild = true,
                }
            }
            if !full_rebuild {
                match update_console_gpu_textures(
                    state,
                    &mut *atlas,
                    stride_pixels,
                    self.console_bindings.as_mut_slice(),
                )
                .map_err(gpu_scene_errno)?
                {
                    Some(changed) => damage.extend(changed.into_iter().map(damage_from_rect)),
                    None => full_rebuild = true,
                }
            }
            if damage.len() != wayland_rects {
                patch_kind |= 16;
            }
            let console_rects = damage.len();
            let defer_dock_to_desktop_patch = self.pending_desktop_patch.is_some()
                && current_dock_layout_signature == self.retained_dock_layout_signature;
            if !full_rebuild
                && !defer_dock_to_desktop_patch
                && current_dock_signature != self.retained_dock_signature
            {
                if let Some(dock_rect) = self.dock_source_rect {
                    if update_dock_gpu_texture(
                        state,
                        &mut *atlas,
                        self.info.atlas_width as usize,
                        self.info.atlas_height as usize,
                        stride_pixels,
                        dock_rect,
                    )
                    .map_err(gpu_scene_errno)?
                    {
                        damage.push(damage_from_rect(dock_rect));
                        self.retained_dock_signature = current_dock_signature;
                    } else {
                        full_rebuild = true;
                    }
                } else if self.cropped {
                    match update_cropped_dock_texture(
                        state,
                        &mut *atlas,
                        self.info.atlas_width as usize,
                        self.info.atlas_height as usize,
                        stride_pixels,
                        self.cropped_dock_destination,
                        self.cropped_dock_fragments.as_slice(),
                    )
                    .map_err(gpu_scene_errno)?
                    {
                        Some(changed) => {
                            damage.extend(changed.into_iter().map(damage_from_rect));
                            self.retained_dock_signature = current_dock_signature;
                        }
                        None => full_rebuild = true,
                    }
                } else {
                    full_rebuild = true;
                }
            }
            if damage.len() != console_rects {
                patch_kind |= 32;
            }
            if !full_rebuild && self.pending_desktop_patch.is_none() {
                match update_gpu_desktop_clock(
                    state,
                    &mut *atlas,
                    stride_pixels,
                    self.retained_regions.as_mut_slice(),
                )
                .map_err(gpu_scene_errno)?
                {
                    Some(changed) => {
                        if !changed.is_empty() {
                            patch_kind |= 64;
                            damage.extend(changed.into_iter().map(damage_from_rect));
                        }
                    }
                    None => full_rebuild = true,
                }
            }
            if !full_rebuild {
                sync_retained_region_versions(
                    self.retained_regions.as_mut_slice(),
                    state,
                    self.retained_dock_signature,
                );
            } else {
                // Earlier patch functions may already have changed the local
                // atlas before a later binding rejects reuse. A diff against
                // that partially updated atlas cannot describe the published
                // predecessor, so carry a full snapshot into the history too.
                self.force_full_snapshot = true;
                self.retained_regions.clear();
            }
        }
        let cursor_changed = crate::canvas::cursor_raster_key(state.cursor_motion)
            != crate::canvas::cursor_raster_key(self.cursor_motion);
        if full_rebuild {
            self.pending_desktop_patch = None;
            crate::note_present_step(crate::PRESENT_STEP_SCENE);
            let incremental =
                self.active && !self.force_full_snapshot && !self.retained_regions.is_empty();
            let allocate_started = Instant::now();
            if !incremental {
                // Host backing may contain an old session's pixels. A cold
                // direct build initializes every texel before full publication.
                let clear_height = if cold_direct { self.info.atlas_height as usize } else { self.scratch_used_height };
                let clear_len = clear_height
                    .min(self.info.atlas_height as usize)
                    .saturating_mul(stride_pixels)
                    .min(scratch.len());
                clear_atlas_for_rebuild(scratch, clear_len, skip_cold_clear, cold_direct && direct);
                // A rejected build can leave partially placed regions anywhere in
                // the scratch atlas; only a completed build (below) knows the
                // true extent, so assume the whole atlas is dirty until then.
                self.scratch_used_height = self.info.atlas_height as usize;
            }
            rebuild_allocate_elapsed = allocate_started.elapsed();
            let scene_started = Instant::now();
            let mut used_incremental = incremental;
            let GpuAtlasScene {
                layers,
                cursor_source_rect,
                wayland_bindings,
                console_bindings,
                virgl_holds,
                cropped_wayland_bindings,
                cropped_console_bindings,
                cropped_reusable,
                cropped,
                used_height: next_used_height,
                dock_source_rect,
                cropped_dock_destination,
                cropped_dock_fragments,
                regions: next_regions,
                changed_outer_rects,
                border_only_rects,
            } = match build_gpu_atlas_scene(
                state,
                &mut *scratch,
                self.info.atlas_width as usize,
                self.info.atlas_height as usize,
                stride_pixels,
                capability,
                self.cropped && current_scene_signature == self.retained_scene_signature,
                // Seed reuse is a raster optimization only. Activation still
                // publishes full damage and cannot diff against an unseen epoch.
                if incremental { Some(self.retained_regions.as_slice()) } else {
                    seeded.as_ref().map(core::slice::from_ref)
                },
            ) {
                Ok(scene) => {
                    self.capacity_pressure_logged_at = None;
                    scene
                }
                Err(GpuSceneError::SceneNotReady) if !self.active => {
                    return self.initial_scene_pending(Instant::now());
                }
                Err(error @ (GpuSceneError::AtlasFull | GpuSceneError::CommandLimit)) => {
                    let has_external = crate::render::has_visible_virgl_window(state);
                    if used_incremental && !has_external {
                        let clear_len = self
                            .scratch_used_height
                            .min(self.info.atlas_height as usize)
                            .saturating_mul(stride_pixels)
                            .min(scratch.len());
                        scratch[..clear_len].fill(0);
                    }
                    used_incremental = false;
                    let now = Instant::now();
                    if self
                        .capacity_pressure_logged_at
                        .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
                    {
                        let action = if has_external {
                            "retaining previous frame (external virgl has no CPU backing)"
                        } else {
                            "falling back to bounded composited scene"
                        };
                        diag_line(format!("uiserver: gpu scene capacity={error:?}; {action}"));
                        self.capacity_pressure_logged_at = Some(now);
                    }
                    if has_external {
                        self.force_full_snapshot = true;
                        self.retained_regions.clear();
                        self.pacing.defer(now);
                        return Err(EAGAIN);
                    }
                    match crate::render::build_composited_gpu_atlas_scene(
                        state,
                        &mut *scratch,
                        self.info.atlas_width as usize,
                        self.info.atlas_height as usize,
                        stride_pixels,
                        capability,
                    ) {
                        Ok(scene) => scene,
                        Err(GpuSceneError::AtlasFull | GpuSceneError::CommandLimit) => {
                            self.force_full_snapshot = true;
                            self.retained_regions.clear();
                            self.pacing.defer(Instant::now());
                            return Err(EAGAIN);
                        }
                        Err(err) => return Err(gpu_scene_errno(err)),
                    }
                }
                Err(err) => return Err(gpu_scene_errno(err)),
            };
            rebuild_scene_elapsed = scene_started.elapsed();
            crate::note_present_step(crate::PRESENT_STEP_DIFF);
            let difference_started = Instant::now();
            damage.clear();
            if used_incremental {
                diff_and_commit_incremental_rebuild(
                    &mut *atlas,
                    &*scratch,
                    self.info.atlas_width as usize,
                    self.info.atlas_height as usize,
                    stride_pixels,
                    changed_outer_rects.as_slice(),
                    border_only_rects.as_slice(),
                    &mut damage,
                )?;
                self.scratch_used_height = self.info.atlas_height as usize;
                self.atlas_used_height = self.atlas_used_height.max(next_used_height);
            } else {
                let scan_height = self
                    .atlas_used_height
                    .max(next_used_height)
                    .min(self.info.atlas_height as usize);
                if self.active && !self.force_full_snapshot {
                    if !cold_direct && direct {
                        diff_and_commit_full_rebuild(
                            &mut *atlas,
                            &*scratch,
                            self.info.atlas_width as usize,
                            scan_height,
                            stride_pixels,
                            &mut damage,
                        )?;
                        self.scratch_used_height = next_used_height;
                    } else {
                        difference_damage_into(
                            &*atlas,
                            &*scratch,
                            self.info.atlas_width as usize,
                            scan_height,
                            stride_pixels,
                            &mut damage,
                        )?;
                    }
                } else {
                    full_atlas_damage(&mut damage, self.info.atlas_width, self.info.atlas_height);
                }
                if !cold_direct {
                    if direct {
                        if !self.active || self.force_full_snapshot {
                            // Full damage is already recorded; stream scratch
                            // into the direct mapping without RFO traffic.
                            copy_row_to_atlas(atlas, scratch);
                            finish_atlas_streaming_stores(!atlas.is_empty());
                            self.scratch_used_height = next_used_height;
                        }
                    } else {
                        swap_private_buffers = true;
                        self.scratch_used_height = self.atlas_used_height;
                    }
                }
                self.atlas_used_height = next_used_height;
            }
            rebuild_difference_elapsed = difference_started.elapsed();
            self.dock_source_rect = dock_source_rect;
            self.cropped_dock_destination = cropped_dock_destination;
            self.cropped_dock_fragments = cropped_dock_fragments;
            self.retained_dock_signature = gpu_dock_reuse_signature(state);
            self.retained_regions = next_regions;
            self.layers = layers;
            self.cursor_source_rect = Some(cursor_source_rect);
            self.cursor_motion = state.cursor_motion;
            self.wayland_bindings = wayland_bindings;
            self.console_bindings = console_bindings;
            self.virgl_holds = virgl_holds;
            self.cropped = cropped;
            self.cropped_reusable = cropped_reusable;
            self.cropped_wayland_bindings = cropped_wayland_bindings;
            self.cropped_console_bindings = cropped_console_bindings;
            // The rebuilt atlas was cut from the current snapshots, which
            // already contain every accepted commit.
            state.wayland_pending_damage.clear();
            self.retained_scene_signature = gpu_scene_reuse_signature(state, cropped);
            self.retained_layout_signature = gpu_scene_layout_signature(state, cropped);
            self.retained_dock_layout_signature = gpu_dock_layout_signature(state);
            // An incremental relayout can keep the old full desktop in
            // place. Do not claim its new version until the final row and
            // dock are committed, even if no other input follows this turn.
            if used_incremental && !cropped && self.retained_regions.iter().any(|entry| {
                entry.kind == AtlasRegionKind::Desktop
                    && entry.content_version != state.desktop_cache.content_version
            }) {
                self.pending_desktop_patch = Some(PendingDesktopPatch::new(state));
            } else {
                self.retained_chrome_version = state.desktop_cache.chrome_version;
            }
        } else if cursor_changed {
            let cursor_source_rect = self.cursor_source_rect.ok_or(EINVAL)?;
            update_gpu_cursor_texture(
                &mut *atlas,
                self.info.atlas_stride_bytes as usize / size_of::<u32>(),
                cursor_source_rect,
                state.cursor_motion,
            )
            .map_err(gpu_scene_errno)?;
            // Both support rectangles are needed: pixels made transparent
            // by the new sprite must also be overwritten in each DVM slot.
            let support = crate::canvas::cursor_raster_bounds(self.cursor_motion)
                .union(crate::canvas::cursor_raster_bounds(state.cursor_motion));
            damage.push(damage_from_rect(Rect {
                x: cursor_source_rect.x + support.x,
                y: cursor_source_rect.y + support.y,
                ..support
            }));
            self.cursor_motion = state.cursor_motion;
            let next_cursor_kind = cursor_region_kind(state.cursor_motion);
            for entry in &mut self.retained_regions {
                if matches!(entry.kind, AtlasRegionKind::Cursor { .. }) {
                    entry.kind = next_cursor_kind;
                }
            }
        }
        if swap_private_buffers {
            // The completed private rebuild was rendered in scratch.
            core::mem::swap(&mut self.atlas, &mut self.scratch_atlas);
        }
        if !self.pending_desktop_damage.is_empty() {
            append_damage_rects(&mut damage, self.pending_desktop_damage.as_slice());
            self.pending_desktop_damage.clear();
            self.pending_desktop_damage_bounds = Rect::empty();
            self.pending_desktop_damage_collapsed = false;
        }
        // An empty changed rectangle carries no pixels; the wire contract
        // rejects it, and one such rectangle would end the whole present.
        damage.retain(|rect| rect.width != 0 && rect.height != 0);

        let capability = self.capability_for_slot(slot_index, self.next_content_epoch)?;
        let layers = &mut self.submission_layers;
        layers.clear();
        layers.extend_from_slice(&self.layers);
        rebind_layers(layers.as_mut_slice(), capability);
        if let Some(cursor) = gpu_cursor_layer(
            capability,
            self.cursor_source_rect.ok_or(EINVAL)?,
            state.cursor_x,
            state.cursor_y,
            state.surface.width,
            state.surface.height,
            state.cursor_motion,
        ) {
            layers.push(cursor);
        }
        let compiler_checkpoint = self.compiler.checkpoint();
        if let Err(err) = self.compiler.signal_acquire(self.next_content_epoch) {
            self.compiler.restore_rejected_submit(compiler_checkpoint);
            self.force_full_snapshot = true;
            return Err(gpu_scene_errno(err));
        }
        if let Err(err) = self.compiler.compile_into(
            state.surface.width,
            state.surface.height,
            self.next_content_epoch,
            0xff00_0000,
            layers.as_slice(),
            &mut self.submission_batch,
        ) {
            self.compiler.restore_rejected_submit(compiler_checkpoint);
            self.force_full_snapshot = true;
            return Err(gpu_scene_errno(err));
        }
        if let Err(err) = self.submission_batch.encode_into(&mut self.encoded_batch) {
            self.compiler.restore_rejected_submit(compiler_checkpoint);
            self.force_full_snapshot = true;
            return Err(gpu_scene_errno(err));
        }
        // Damage is relative to the immediately preceding complete contents of
        // this backing slot, not merely to the last globally submitted frame.
        // Triple-buffer rotation normally revisits an older slot; in that case
        // a partial patch would expose stale or zero pixels and visibly
        // alternate complete/incomplete frames.  Fail over to a complete
        // snapshot until the selected slot is the exact predecessor.
        let retained_epoch = self.slots[slot_index].content_epoch;
        if self.force_full_snapshot {
            // Rejected submissions may have changed local pixels without an
            // accepted history epoch. Recording only this retry's small delta
            // would later reconstruct stale pixels in another backing slot.
            full_atlas_damage(&mut damage, self.info.atlas_width, self.info.atlas_height);
        }
        let source_damage_pixels = damage.iter().fold(0_u64, |total, rect| {
            total.saturating_add(u64::from(rect.width) * u64::from(rect.height))
        });
        if let Err(err) = snapshot_damage_for_slot_into(
                retained_epoch,
                self.next_content_epoch,
                damage.as_slice(),
                &self.damage_history,
                self.info.atlas_width,
                self.info.atlas_height,
                &mut self.submission_damage,
            ) {
            self.compiler.restore_rejected_submit(compiler_checkpoint);
            self.force_full_snapshot = true;
            return Err(err);
        }
        let submit_damage = &self.submission_damage;
        let prepare_elapsed = prepare_started.elapsed();
        let surface_handle = self.slots[slot_index].surface.handle;
        crate::note_present_step(crate::PRESENT_STEP_COPY);
        let copy_started = Instant::now();
        if !direct {
            if let Err(err) = copy_atlas_damage_to_slot(
                self.slots[slot_index].mapping.pixels_mut(),
                self.atlas.as_slice(),
                self.info.atlas_stride_bytes as usize / size_of::<u32>(),
                submit_damage.as_slice(),
                self.info.atlas_width,
                self.info.atlas_height,
            ) {
                self.compiler.restore_rejected_submit(compiler_checkpoint);
                self.force_full_snapshot = true;
                return Err(err);
            }
        }
        let copy_elapsed = copy_started.elapsed();
        let mut ext_sources = Vec::new();
        let mut slot_ext_holds = Vec::new();
        if self.submission_batch.sources.len() > 1 {
            for (src_index, src) in self.submission_batch.sources.iter().enumerate().skip(1) {
                let Some(hold) = self.virgl_holds.iter().find(|h| {
                    u64::try_from(h.spec.fd.as_raw_fd())
                        .ok()
                        .and_then(|raw| raw.checked_add(1))
                        == Some(src.token)
                }) else {
                    self.compiler.restore_rejected_submit(compiler_checkpoint);
                    self.force_full_snapshot = true;
                    return Err(EINVAL);
                };
                ext_sources.push(DisplayGpuExternalSource {
                    fd: hold.spec.fd.as_raw_fd(),
                    source_index: src_index as u32,
                    width: src.width,
                    height: src.height,
                    stride_bytes: src.stride_bytes,
                    pixel_format: src.pixel_format,
                    reserved: 0,
                });
                slot_ext_holds.push(hold.clone());
            }
        }
        self.slots[slot_index].external_holds = slot_ext_holds;
        crate::note_present_step(crate::PRESENT_STEP_SUBMIT);
        let submit_started = Instant::now();
        if let Err(err) = display_gpu_submit_ext(
            self.display_fd,
            surface_handle,
            submit_damage.as_slice(),
            self.encoded_batch.as_slice(),
            ext_sources.as_slice(),
        ) {
            if !ext_sources.is_empty()
                && VIRGL_SUBMIT_ERROR_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < 3
            {
                diag_line(format!("uiserver: virgl-dmabuf submit rejected sources={} errno={err}",
                    ext_sources.len()));
            }
            self.slots[slot_index].external_holds.clear();
            // The atlas and retained scene describe the desired local state,
            // but neither the timeline nor damage history may claim that the
            // DVM accepted it. Restore admission and force the next retry to
            // publish a complete snapshot into whichever slot becomes free.
            self.compiler.restore_rejected_submit(compiler_checkpoint);
            self.force_full_snapshot = true;
            return Err(err);
        }
        // The diagnostic split ends at successful ioctl return, before slow
        // logging/formatting or pending-frame bookkeeping can run.
        let submit_accepted = Instant::now();
        if !ext_sources.is_empty() && VIRGL_SUBMIT_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < 3 {
            diag_line(format!("uiserver: virgl-dmabuf submit accepted sources={}", ext_sources.len()));
        }
        let frame_cpu_ns = cpu_before.and_then(|before| {
            crate::input_completion::thread_cpu_ns()?.checked_sub(before)
        });
        self.force_full_snapshot = false;
        let submit_elapsed = submit_accepted.duration_since(submit_started);
        let total_elapsed = total_started.elapsed();
        if total_elapsed >= GPU_SLOW_SUBMIT_THRESHOLD
            && GPU_SLOW_SUBMIT_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < MAX_GPU_SLOW_SUBMIT_LOGS
        {
            let damage_pixels = submit_damage.iter().fold(0_u64, |total, rect| {
                total.saturating_add(u64::from(rect.width) * u64::from(rect.height))
            });
            let history_first = self.damage_history.front().map_or(0, |entry| entry.epoch);
            let history_last = self.damage_history.back().map_or(0, |entry| entry.epoch);
            diag_line(format!(
                "uiserver: slow gpu submit total_us={} retire_us={} prepare_us={} rebuild_allocate_us={} rebuild_scene_us={} rebuild_difference_us={} copy_us={} direct_atlas={} ioctl_us={} damage_rects={} damage_pixels={} source_damage_pixels={} full_rebuild={} slot={} retained_epoch={} current_epoch={} history={}..{} batch_bytes={} pending={}",
                total_elapsed.as_micros(),
                retire_elapsed.as_micros(),
                prepare_elapsed.as_micros(),
                rebuild_allocate_elapsed.as_micros(),
                rebuild_scene_elapsed.as_micros(),
                rebuild_difference_elapsed.as_micros(),
                copy_elapsed.as_micros(),
                u8::from(direct),
                submit_elapsed.as_micros(),
                submit_damage.len(),
                damage_pixels,
                source_damage_pixels,
                full_rebuild,
                slot_index,
                retained_epoch,
                self.next_content_epoch,
                history_first,
                history_last,
                self.encoded_batch.len(),
                self.pending.len(),
            ));
        }
        let stats = {
            let mut damage_union = Rect::empty();
            for rect in &damage {
                damage_union = damage_union.union(Rect {
                    x: rect.x as usize,
                    y: rect.y as usize,
                    width: rect.width as usize,
                    height: rect.height as usize,
                });
            }
            GpuPresentStats {
                damage_rect: (!damage_union.is_empty()).then_some(damage_union),
                damage_rects: damage.len() as u64,
                damage_pixels: source_damage_pixels,
            }
        };
        if !direct {
            self.private_atlas_epoch = self.next_content_epoch;
        }
        self.mapped_atlas_slot = Some(slot_index);
        self.slots[slot_index].content_epoch = self.next_content_epoch;
        self.pending.push(PendingGpuFrame {
            slot_index,
            surface_handle,
            submitted_at: submit_accepted,
            // Attach before the first-frame blocking retirement: it can
            // complete synchronously before this present call returns.
            input_completion: crate::input_completion::submitted(
                crate::input_completion::SubmitWork {
                    start: prepare_started,
                    copy: copy_started,
                    ioctl: submit_started,
                    accepted: submit_accepted,
                    cpu_ns: frame_cpu_ns,
                    kind: u8::from(scene_dirty) | (u8::from(full_rebuild) << 1)
                        | (u8::from(cursor_changed) << 2) | patch_kind,
                    upload_pixels: frame_cpu_ns.map_or(0, |_| damage_pixel_count(submit_damage)),
                },
                self.info.generation,
                self.next_content_epoch,
                surface_handle,
            ),
        });
        self.damage_history.push_back(AtlasDamageEpoch {
            epoch: self.next_content_epoch,
            damage,
        });
        while self.damage_history.len() > self.slots.len() {
            if let Some(expired) = self.damage_history.pop_front() {
                self.damage_scratch = expired.damage;
                self.damage_scratch.clear();
            }
        }
        self.pacing.accepted(submission_started);
        if !self.active {
            // The activation frame never blocks the UI thread: the first-frame
            // contract allows 5 s, the UI phase watchdog 3 s. Completion is
            // consumed by `retire_oldest`, which then runs `complete_activation`.
            self.activation_epoch = self.next_content_epoch;
            self.activation_damage_rects = submit_damage.len();
        }
        self.next_slot = (slot_index + 1) % self.slots.len();
        self.next_content_epoch = following_epoch;
        Ok(Some(stats))
    }

    /// Prefer a completed slot that already contains the exact predecessor
    /// snapshot. Reusing it is safe only after the DVM completion releases
    /// that slot, and lets ordinary cursor/damage updates stay incremental
    /// instead of forcing a full atlas copy on every round-robin turn.
    pub(super) fn select_submission_slot(&mut self) -> Result<Option<usize>, i32> {
        let predecessor = self.next_content_epoch.checked_sub(1).ok_or(EINVAL)?;
        let is_pending = |slot_index| {
            self.pending
                .iter()
                .any(|frame| frame.slot_index == slot_index)
        };
        for offset in 0..self.slots.len() {
            let slot_index = (self.next_slot + offset) % self.slots.len();
            if !is_pending(slot_index) && self.slots[slot_index].content_epoch == predecessor {
                return Ok(Some(slot_index));
            }
        }
        if !self.active || self.force_full_snapshot {
            return Ok((0..self.slots.len())
                .map(|offset| (self.next_slot + offset) % self.slots.len())
                .find(|&slot_index| !is_pending(slot_index)));
        }

        let mut best = None;
        for offset in 0..self.slots.len() {
            let slot_index = (self.next_slot + offset) % self.slots.len();
            if is_pending(slot_index) {
                continue;
            }
            snapshot_damage_for_slot_into(
                self.slots[slot_index].content_epoch,
                self.next_content_epoch,
                &[],
                &self.damage_history,
                self.info.atlas_width,
                self.info.atlas_height,
                &mut self.submission_damage,
            )?;
            let pixels = damage_pixel_count(self.submission_damage.as_slice());
            if !reconstruction_damage_within_budget(
                pixels,
                self.info.atlas_width,
                self.info.atlas_height,
            ) {
                continue;
            }
            if best.is_none_or(|(_, best_pixels)| pixels < best_pixels) {
                best = Some((slot_index, pixels));
            }
        }
        Ok(best.map(|(slot_index, _)| slot_index))
    }

    pub(super) fn complete_activation(&mut self) -> Result<(), i32> {
        if self.info.flags != rustos_user_abi::device::DISPLAY_GPU_INFO_FLAG_DIRECT_DMABUF {
            return Err(EINVAL);
        }
        let active_contract = format!(
            "uiserver: gpu-compositor active contract=3 source-path=dmabuf zero-copy=1 public-abi=0 atlas={}x{} damage-rects={}",
            self.info.atlas_width,
            self.info.atlas_height,
            self.activation_damage_rects,
        );
        // This one-shot transition is release evidence. Do not let a full
        // asynchronous observability queue erase it.
        debug_line(&active_contract);
        let _ = rustos_svc_runtime::ipc::product_milestone(
            PRODUCT_MILESTONE_DISPLAY_READY,
            self.info.generation,
            self.activation_epoch,
        );
        crate::startup::global().succeed(crate::startup::Dependency::Gpu);
        self.active = true;
        Ok(())
    }

    pub(crate) fn poll_completions(&mut self) -> Result<(), i32> {
        if !self.active && Instant::now() >= self.activation_deadline {
            debug_line("uiserver: first GPU frame readiness timed out");
            return Err(ETIMEDOUT);
        }
        while self.retire_oldest()? {}
        Ok(())
    }

    pub(super) fn capability_for_slot(
        &self,
        slot_index: usize,
        content_epoch: u64,
    ) -> Result<GpuTextureCapability, i32> {
        let slot = self.slots.get(slot_index).ok_or(EINVAL)?;
        Ok(GpuTextureCapability {
            token: u64::from(slot.surface.handle),
            generation: slot.surface.generation,
            content_epoch,
            binding_slot: slot.surface.reserved,
            width: self.info.atlas_width,
            height: self.info.atlas_height,
            stride_bytes: self.info.atlas_stride_bytes,
        })
    }

    pub(super) fn retire_oldest(&mut self) -> Result<bool, i32> {
        let Some(frame) = self.pending.first().copied() else {
            return Ok(false);
        };
        loop {
            let now = Instant::now();
            let timed_out = gpu_completion_timed_out(
                completion_wait_origin(frame.submitted_at, self.last_completion_at),
                self.activation_deadline,
                self.active,
                now,
            );
            match display_gpu_query_completion(self.display_fd, frame.surface_handle) {
                Ok(query) => {
                    let completion =
                        DvmGpuAtlasCompletion::decode(&query.completion).ok_or(EINVAL)?;
                    self.compiler
                        .complete(completion.render)
                        .map_err(gpu_scene_errno)?;
                    self.compiler
                        .present(completion.present)
                        .map_err(gpu_scene_errno)?;
                    self.pending.remove(0);
                    if let Some(slot) = self.slots.get_mut(frame.slot_index) {
                        slot.external_holds.clear();
                    }
                    self.last_completion_at = Instant::now();
                    self.completion_stall_logged = false;
                    self.stall_requery_at = None;
                    // Both exact render and present receipts validated above.
                    crate::input_completion::completed(frame.input_completion, crate::input_completion::DvmReceipt {
                        sequence: completion.sequence,
                        present_ns: completion.present.present_time_ns,
                        render_ns: completion.render.render_time_ns,
                    });
                    if !self.active {
                        self.complete_activation()?;
                    }
                    return Ok(true);
                }
                Err(EAGAIN) if !timed_out => {
                    return Ok(false);
                }
                // After activation a silent stall must NOT re-initialise: the
                // DVM keeps `expected_submit`, the content epoch and the
                // sequence, while GPU_GET_INFO re-primes a compiler at submit 1
                // / content epoch 1 (and the kernel keeps the stale SUBMITTED
                // slots), so every later batch would fail with EPROTO. Only a
                // DVM restart (kernel epoch reset, reported as ENODEV) makes a
                // fresh context valid. Keep the frame pending, stay alive and
                // keep serving input/Wayland; the queue backpressures with
                // EAGAIN meanwhile.
                Err(EAGAIN) if self.active => {
                    self.stall_requery_at = Some(now + GPU_STALL_REQUERY);
                    if !self.completion_stall_logged {
                        self.completion_stall_logged = true;
                        diag_line(
                            "uiserver: DVM GPU completion stalled; waiting for completion or provider loss",
                        );
                    }
                    return Ok(false);
                }
                Err(EAGAIN) => return Err(ETIMEDOUT),
                Err(err) => return Err(err),
            }
        }
    }
}
