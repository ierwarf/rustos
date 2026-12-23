//! wl_surface.commit as a non-blocking transaction.
//!
//! A commit that needs client pixels is *planned* on the UI thread, read and
//! converted on a snapshot worker (`snapshot.rs`), and *applied* on the UI
//! thread when the worker reports. While one is in flight, later commits on the
//! same surface queue and coalesce (newest attachment wins, damage unions), so
//! per-surface order is preserved and a slow client cannot grow an unbounded
//! backlog. This is the same shape wlroots calls a locked pending state and
//! Mutter a transaction: a commit becomes visible only once its content
//! dependency is satisfied. Nothing in this file waits on a client fd.

use super::snapshot::{blit_damage, Completion, DamageSnapshot, PremapSpec, Premapped, SnapshotLayout};
use super::snapshot_queue::{JobId, Refused};
use super::viewport::{damage_scale, filter_upscale_damage, map_buffer_for_output, ViewportError};
use super::*;

/// The state a `wl_surface.commit` carries, captured at request time.
pub(super) struct PendingCommit {
    /// `Some(None)` is a null attach (unmap); `None` is "no attach request".
    pub(super) attach: Option<Option<BufferAttachment>>,
    pub(super) damage: Rect,
    pub(super) viewport: ViewportState,
    pub(super) mapping: BufferMapping,
    pub(super) decoration_server: bool,
    pub(super) offset: (i64, i64),
}

pub(super) struct InFlightCommit {
    job: JobId,
    resource: wl_surface::WlSurface,
    source: BufferData,
    release: Option<wl_buffer::WlBuffer>,
    started: Instant,
}

#[derive(Default)]
pub(super) struct CommitSlot {
    in_flight: Option<InFlightCommit>,
    queued: Option<PendingCommit>,
}

impl CommitSlot {
    pub(super) fn is_busy(&self) -> bool {
        self.in_flight.is_some()
    }
}

/// Fold a newer commit into a queued older one. Returns the merged commit and
/// the buffer of the superseded attachment, which was never read and can be
/// handed straight back to its client.
pub(super) fn merge_commits(
    old: PendingCommit,
    new: PendingCommit,
) -> (PendingCommit, Option<wl_buffer::WlBuffer>) {
    let damage = old.damage.union(new.damage);
    let offset = (
        old.offset.0.saturating_add(new.offset.0),
        old.offset.1.saturating_add(new.offset.1),
    );
    match new.attach {
        Some(attach) => {
            let released = match old.attach {
                Some(Some(superseded)) => Some(superseded.resource),
                _ => None,
            };
            (
                PendingCommit {
                    attach: Some(attach),
                    damage,
                    viewport: new.viewport,
                    mapping: new.mapping,
                    decoration_server: new.decoration_server,
                    offset,
                },
                released,
            )
        }
        None => (
            PendingCommit {
                attach: old.attach,
                damage,
                viewport: new.viewport,
                mapping: new.mapping,
                decoration_server: new.decoration_server,
                offset,
            },
            None,
        ),
    }
}

/// What a commit turned out to be once it is applied.
#[derive(Default)]
struct Outcome {
    mapped: bool,
    dirty: bool,
    trigger_initial_configure: bool,
    release: Option<wl_buffer::WlBuffer>,
}

/// Split one commit's submit-to-applied time into its stages for the profiler.
/// Costs nothing while profiling is off: the worker leaves `timing` empty.
fn record_snapshot_profile(
    full: bool,
    bytes: usize,
    submitted: Instant,
    timing: super::snapshot::SnapshotTiming,
    apply_start: Instant,
) {
    let (Some(run_start), Some(run_end)) = (timing.run_start, timing.run_end) else {
        return;
    };
    let apply_end = Instant::now();
    crate::profile::record_snapshot(crate::profile::SnapshotSample {
        full,
        bytes,
        reads: timing.reads,
        wait: run_start.saturating_duration_since(submitted),
        read: timing.read,
        convert: run_end.saturating_duration_since(run_start).saturating_sub(timing.read),
        pickup: apply_start.saturating_duration_since(run_end),
        apply: apply_end.saturating_duration_since(apply_start),
        total: apply_end.saturating_duration_since(submitted),
    });
}

fn initial_configure_due(surface: &WaylandSurfaceState, mapped: bool) -> bool {
    surface.needs_initial_configure && !mapped && surface.toplevel.is_some()
}

impl WaylandState {
    pub(super) fn commit_surface(&mut self, resource: &wl_surface::WlSurface, data: &SurfaceData) {
        enum CommitAction {
            Run(PendingCommit),
            ReleaseRetired(wl_buffer::WlBuffer),
            Error(&'static str),
            Done,
        }
        let action = {
            let Ok(mut surface) = data.shared.lock() else {
                post_protocol_error(resource, "wl_surface.commit: surface unavailable".into());
                return;
            };
            let surface_damage = surface.pending_surface_damage;
            let buffer_damage = surface.pending_buffer_damage;
            surface.pending_surface_damage = Rect::empty();
            surface.pending_buffer_damage = Rect::empty();
            let surface_damage_scale = if surface.pending_viewport.destination.is_some() {
                // Surface-local damage is expressed in logical destination
                // coordinates. On a 1:1 HiDPI identity viewport (buffer size
                // equals destination * output_scale), each logical unit spans
                // `output_scale` physical buffer pixels.
                self.output_scale.max(1) as usize
            } else {
                surface.pending_buffer_mapping.scale
            };
            let damage = buffer_damage.union(scale_damage_rect(
                surface_damage,
                surface_damage_scale,
            ));
            let offset = std::mem::take(&mut surface.pending_offset);
            let pending_buffer = surface.pending_buffer.take();
            if !surface.alive {
                // A retired surface (its toplevel was destroyed or it was closed)
                // is never shown again. Retaining a client buffer for it would pin
                // up to 64 MiB until the next prune, so hand the attached buffer
                // straight back.
                match pending_buffer {
                    Some(Some(attachment)) => CommitAction::ReleaseRetired(attachment.resource),
                    _ => CommitAction::Done,
                }
            } else {
                let commits_buffer =
                    matches!(pending_buffer, Some(Some(_))) || !damage.is_empty();
                if commits_buffer
                    && surface.toplevel.is_some()
                    && surface.current_buffer.is_none()
                    && surface.acknowledged_serial == 0
                {
                    CommitAction::Error(
                        "wl_surface.commit: xdg surface buffer committed before configure ack",
                    )
                } else {
                    let commit = PendingCommit {
                        attach: pending_buffer,
                        damage,
                        viewport: surface.pending_viewport,
                        mapping: surface.pending_buffer_mapping,
                        decoration_server: surface.decoration_ack_server,
                        offset: (i64::from(offset.0), i64::from(offset.1)),
                    };
                    if surface.commit.is_busy() {
                        let merged = match surface.commit.queued.take() {
                            Some(old) => {
                                let (merged, released) = merge_commits(old, commit);
                                if let Some(buffer) = released {
                                    surface.pending_buffer_releases.push(buffer);
                                }
                                merged
                            }
                            None => commit,
                        };
                        surface.commit.queued = Some(merged);
                        CommitAction::Done
                    } else {
                        CommitAction::Run(commit)
                    }
                }
            }
        };
        match action {
            CommitAction::Run(commit) => self.run_commit(resource, &data.shared, commit),
            CommitAction::ReleaseRetired(buffer) => buffer.release(),
            CommitAction::Error(message) => post_protocol_error(resource, message.into()),
            CommitAction::Done => {}
        }
    }

    /// Apply a commit now, or plan its read and leave it in flight.
    fn run_commit(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        commit: PendingCommit,
    ) {
        let PendingCommit {
            attach,
            damage,
            viewport,
            mapping,
            decoration_server,
            offset,
        } = commit;
        let has_damage = !damage.is_empty();
        // Promote the captured mapping and surface metadata in one lock.
        let (viewport_changed, icon_offset_changed, decoration_changed) = shared
            .lock()
            .map_or((false, false, false), |mut surface| {
                let viewport_changed =
                    surface.viewport != viewport || surface.buffer_mapping != mapping;
                surface.viewport = viewport;
                surface.buffer_mapping = mapping;

                let icon_offset_changed = if surface.drag_icon_role && offset != (0, 0) {
                    surface.drag_icon_offset_x =
                        surface.drag_icon_offset_x.saturating_add(offset.0);
                    surface.drag_icon_offset_y =
                        surface.drag_icon_offset_y.saturating_add(offset.1);
                    surface.frame.x = (i64::from(self.pointer_x)
                        .saturating_add(surface.drag_icon_offset_x))
                    .max(0) as usize;
                    surface.frame.y = (i64::from(self.pointer_y)
                        .saturating_add(surface.drag_icon_offset_y))
                    .max(0) as usize;
                    surface.drag_icon_active
                } else {
                    false
                };

                let decoration_changed = surface.decoration_server != decoration_server;
                surface.decoration_server = decoration_server;
                if decoration_changed && surface.maximized && !surface.fullscreen {
                    surface.frame = maximized_wayland_client_rect(
                        self.display_width,
                        self.display_height,
                        decoration_server,
                    );
                }

                (viewport_changed, icon_offset_changed, decoration_changed)
            });
        let mut outcome = Outcome {
            dirty: decoration_changed || icon_offset_changed,
            ..Outcome::default()
        };
        let mut copy_source = None::<BufferData>;
        let mut attach_resource = None::<wl_buffer::WlBuffer>;

        match attach {
            Some(Some(BufferAttachment {
                resource: buffer,
                data,
            })) => {
                if data.shared.virgl_dmabuf.is_some() {
                    attach_resource = Some(buffer);
                } else {
                    outcome.release = Some(buffer);
                }
                copy_source = Some(data);
            }
            Some(None) => {
                if let Ok(mut surface) = shared.lock() {
                    surface.virgl_dmabuf = None;
                    surface.current_buffer = None;
                    surface.pixels = Arc::default();
                    surface.original_pixels = Arc::default();
                    surface.original_width = 0;
                    surface.original_height = 0;
                    surface.width = 0;
                    surface.height = 0;
                    surface.stride_pixels = 0;
                    surface.buffer_opaque = false;
                    surface.last_damage = Rect::empty();
                    surface.content_version = next_content_version(surface.content_version);
                    surface.configured_serial = 0;
                    surface.acknowledged_serial = 0;
                    surface.outstanding_configures.clear();
                    surface.decoration_configures.clear();
                    surface.pending_configure_geometry_serial = None;
                    surface.resize_anchor = None;
                    surface.needs_initial_configure = surface.toplevel.is_some();
                    outcome.trigger_initial_configure =
                        surface.needs_initial_configure && surface.toplevel.is_some();
                    outcome.dirty = true;
                }
            }
            None if viewport_changed && !has_damage => {
                let retained = shared.lock().ok().and_then(|surface| {
                    surface.current_buffer.as_ref().map(|buf| {
                        (
                            buf.clone(),
                            surface.buffer_opaque,
                            surface.original_pixels.clone(),
                            surface.original_width,
                            surface.original_height,
                        )
                    })
                });
                if let Some((buf, opaque, pixels, width, height)) = retained {
                    if let Some(virgl) = buf.shared.virgl_dmabuf.clone() {
                        if !self.present_virgl(
                            resource,
                            shared,
                            &buf,
                            &virgl,
                            None,
                            &mut outcome,
                        ) {
                            return;
                        }
                    } else if !self.present_original(
                        resource,
                        shared,
                        pixels,
                        width,
                        height,
                        opaque,
                        None,
                        &mut outcome,
                    ) {
                        return;
                    }
                }
            }
            None if has_damage => {
                copy_source = shared
                    .lock()
                    .ok()
                    .and_then(|surface| surface.current_buffer.clone());
            }
            None => {
                if let Ok(surface) = shared.lock() {
                    outcome.mapped = surface.has_committed_content();
                    outcome.trigger_initial_configure = surface.needs_initial_configure
                        && !outcome.mapped
                        && surface.toplevel.is_some();
                }
            }
        }

        if let Some(source) = copy_source {
            if let Some(virgl) = source.shared.virgl_dmabuf.clone() {
                if !self.present_virgl(
                    resource,
                    shared,
                    &source,
                    &virgl,
                    attach_resource,
                    &mut outcome,
                ) {
                    return;
                }
            } else {
                // Attaching a same-layout buffer with no declared damage changes
                // buffer ownership, not visible pixels. Preserve the compositor
                // snapshot and skip the read. The first buffer or a layout change
                // still needs a complete copy so no undefined pixels become visible.
                let retained = !has_damage
                    && !viewport_changed
                    && shared.lock().is_ok_and(|mut surface| {
                        let can_retain = can_retain_undamaged_buffer(
                            !surface.original_pixels.is_empty(),
                            surface.original_width,
                            surface.original_height,
                            surface.original_width,
                            source.shared.width,
                            source.shared.height,
                            source.shared.width,
                        );
                        if can_retain {
                            surface.current_buffer = Some(source.clone());
                            outcome.mapped = true;
                        }
                        can_retain
                    });
                if !retained {
                    match self.plan_pixels(
                        resource,
                        shared,
                        &source,
                        damage,
                        has_damage && !viewport_changed,
                        &mut outcome,
                    ) {
                        Planned::Done => {}
                        Planned::InFlight(mut spec) => {
                            spec.premap = self.premap_spec(shared, &spec);
                            self.submit_commit(resource, shared, source, spec, outcome);
                            return;
                        }
                        Planned::Abort => return,
                    }
                }
            }
        }
        self.finish_commit(shared, outcome);
        self.start_queued_commit(resource, shared);
    }

    /// The output mapping a worker can compute for this read. The surface
    /// already holds this commit's viewport and buffer mapping (promoted before
    /// planning); `present_original` re-checks them, and the output scale,
    /// against the live state before using the result.
    fn premap_spec(
        &self,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        spec: &super::snapshot::SnapshotSpec,
    ) -> Option<PremapSpec> {
        if !matches!(spec.layout, SnapshotLayout::Full { .. }) {
            return None;
        }
        let surface = shared.lock().ok()?;
        Some(PremapSpec {
            mapping: surface.buffer_mapping,
            viewport: surface.viewport,
            output_scale: self.output_scale.max(1) as usize,
        })
    }

    /// Decide how a commit's pixels are obtained. Damage that lies outside the
    /// buffer is satisfied without a read.
    fn plan_pixels(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        source: &BufferData,
        damage: Rect,
        has_damage: bool,
        outcome: &mut Outcome,
    ) -> Planned {
        if let Some(pixel) = source.shared.solid_pixel {
            let mut present_outcome = Outcome {
                release: outcome.release.take(),
                mapped: false,
                dirty: true,
                trigger_initial_configure: false,
            };
            if !self.present_original(
                resource,
                shared,
                Arc::new(vec![pixel]),
                1,
                1,
                pixel >> 24 == 0xff,
                None,
                &mut present_outcome,
            ) {
                return Planned::Abort;
            }
            if let Ok(mut surface) = shared.lock() {
                surface.current_buffer = Some(source.clone());
                surface.last_damage = Rect {
                    x: 0,
                    y: 0,
                    width: surface.width,
                    height: surface.height,
                };
            }
            *outcome = present_outcome;
            self.record_buffer_copy(Duration::ZERO, 4);
            return Planned::Done;
        }
        let patch_plan = has_damage.then(|| {
            let surface = shared.lock().ok()?;
            damage_scale(
                source.shared.width,
                source.shared.height,
                surface.buffer_mapping,
                &surface.viewport,
                self.output_scale.max(1) as usize,
            )?;
            // Work in buffer coordinates. The retained original is always
            // packed, even when the physical display image is an upscale.
            Some(source.plan_damage(
                surface.original_width,
                surface.original_height,
                surface.original_width,
                surface.original_pixels.len(),
                damage,
            ))
        }).flatten();
        if let Some(plan) = patch_plan {
            match plan {
                DamagePlan::Read(spec) => return Planned::InFlight(spec),
                DamagePlan::Empty => {
                    if let Ok(mut surface) = shared.lock() {
                        surface.current_buffer = Some(source.clone());
                        if surface.width != 0 && surface.height != 0 {
                            let (w, h) = (surface.width, surface.height);
                            Self::apply_committed_buffer_frame(
                                &mut surface,
                                w,
                                h,
                                self.display_width,
                                self.display_height,
                            );
                        }
                        outcome.mapped = true;
                        outcome.dirty = true;
                        outcome.trigger_initial_configure = initial_configure_due(&surface, true);
                    }
                    self.record_buffer_copy(Duration::ZERO, 0);
                    return Planned::Done;
                }
                DamagePlan::NeedsFull => {}
            }
        }
        let incoming_pixels = source.shared.width.saturating_mul(source.shared.height);
        if !surface_pixel_budget_allows(
            self.retained_surface_pixels_excluding(shared),
            incoming_pixels,
        ) {
            post_protocol_error(
                resource,
                "wl_surface.commit: compositor surface memory budget exceeded".into(),
            );
            return Planned::Abort;
        }
        match source.plan_full() {
            Some(spec) => Planned::InFlight(spec),
            None => {
                resource.post_error(
                    wl_shm::Error::InvalidFd,
                    "wl_surface.commit: unreadable or truncated shm buffer".to_string(),
                );
                Planned::Abort
            }
        }
    }

    fn submit_commit(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        source: BufferData,
        spec: SnapshotSpec,
        outcome: Outcome,
    ) {
        let Some(client) = shared
            .lock()
            .ok()
            .and_then(|surface| surface.client_id.clone())
        else {
            return;
        };
        match self.snapshots.submit(client, spec) {
            Ok(job) => {
                if let Ok(mut surface) = shared.lock() {
                    surface.commit.in_flight = Some(InFlightCommit {
                        job,
                        resource: resource.clone(),
                        source,
                        release: outcome.release,
                        started: Instant::now(),
                    });
                }
            }
            Err(refused) => {
                let reason = match refused {
                    Refused::ClientJobs => "too many snapshots in flight",
                    Refused::ClientBytes => "client snapshot byte budget exceeded",
                    Refused::TotalBytes => "compositor snapshot byte budget exceeded",
                    Refused::Resources => "snapshot queue allocation failed",
                    Refused::IdExhausted => "snapshot identity space exhausted",
                };
                resource.post_error(
                    wl_shm::Error::InvalidFd,
                    format!("wl_surface.commit: {reason}"),
                );
            }
        }
    }

    /// Apply the result of a finished snapshot job.
    fn complete_commit(&mut self, completion: Completion) {
        let Some((shared, flight)) = self.take_in_flight(completion.id) else {
            // Cancelled or retired while the read ran.
            return;
        };
        let apply_start = Instant::now();
        let submitted = flight.started;
        let timing = completion.timing;
        let mut outcome = Outcome {
            release: flight.release,
            ..Outcome::default()
        };
        match completion.result {
            Ok(SnapshotPixels::Damage(patch)) => {
                if !self.apply_damage_snapshot(
                    &flight.resource, &shared, &flight.source, &patch, &mut outcome,
                ) {
                    return;
                }
                let bytes = std::mem::size_of_val(patch.rows.as_slice());
                super::dmabuf::note_snapshot(&flight.source, bytes);
                // Include the UI-side application of the completed read;
                // measuring before blit hid copy-on-write and patch costs.
                self.record_buffer_copy(submitted.elapsed(), bytes);
                record_snapshot_profile(false, bytes, submitted, timing, apply_start);
            }
            Ok(SnapshotPixels::Full {
                pixels,
                width,
                height,
                opaque,
                premapped,
            }) => {
                let bytes = pixels.len().saturating_mul(std::mem::size_of::<u32>());
                if !self.present_original(
                    &flight.resource,
                    &shared,
                    Arc::new(pixels),
                    width,
                    height,
                    opaque,
                    premapped,
                    &mut outcome,
                ) {
                    return;
                }
                if let Ok(mut surface) = shared.lock() {
                    surface.current_buffer = Some(flight.source.clone());
                }
                super::dmabuf::note_snapshot(&flight.source, bytes);
                self.record_buffer_copy(submitted.elapsed(), bytes);
                record_snapshot_profile(true, bytes, submitted, timing, apply_start);
            }
            Err(err) => {
                // An expired or unreadable buffer is not a successful
                // commit of the previous pixels.
                let message = if err.kind() == std::io::ErrorKind::TimedOut {
                    "wl_surface.commit: shm snapshot exceeded its time budget"
                } else {
                    "wl_surface.commit: unreadable or truncated shm buffer"
                };
                flight.resource.post_error(wl_shm::Error::InvalidFd, message.to_string());
                return;
            }
        }
        self.finish_commit(&shared, outcome);
        self.start_queued_commit(&flight.resource, &shared);
    }

    fn apply_damage_snapshot(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        source: &BufferData,
        patch: &DamageSnapshot,
        outcome: &mut Outcome,
    ) -> bool {
        let damage = patch.damage;
        let Ok(mut surface) = shared.lock() else {
            return false;
        };
        let (width, height) = (surface.original_width, surface.original_height);
        let (physical_width, physical_height) = (surface.width, surface.height);
        let factor = damage_scale(
            width, height, surface.buffer_mapping, &surface.viewport,
            self.output_scale.max(1) as usize,
        );
        let aliased = Arc::ptr_eq(&surface.pixels, &surface.original_pixels);
        // Release the second Arc before patching the same allocation.
        if aliased {
            surface.pixels = Arc::default();
        }
        if !blit_damage(&mut surface.original_pixels, width, height, damage, &patch.rows) {
            if aliased {
                surface.pixels = surface.original_pixels.clone();
            }
            resource.post_error(
                wl_shm::Error::InvalidFd,
                "wl_surface.commit: damage no longer fits the committed surface".to_string(),
            );
            return false;
        }
        // A new attachment may change formats. Even an XRGB patch cannot
        // certify the untouched pixels of a previously translucent buffer.
        surface.buffer_opaque &= patch.opaque;
        let physical_damage = match factor {
            Some(1) if (physical_width, physical_height) == (width, height) => {
                surface.pixels = surface.original_pixels.clone();
                Some(damage)
            }
            Some(factor) if width.checked_mul(factor) == Some(physical_width)
                && height.checked_mul(factor) == Some(physical_height) => {
                let surface = &mut *surface;
                filter_upscale_damage(&mut surface.pixels, &surface.original_pixels,
                    width, height, damage, factor)
            }
            _ => None,
        };
        if let Some(physical_damage) = physical_damage {
            surface.virgl_dmabuf = None;
            surface.current_buffer = Some(source.clone());
            surface.last_damage = surface.last_damage.union(physical_damage);
            surface.content_version = next_content_version(surface.content_version);
            outcome.mapped = true;
            outcome.dirty = true;
            outcome.trigger_initial_configure = initial_configure_due(&surface, true);
            return true;
        }

        // The output scale can change while the worker is reading. Rebase
        // from the patched original if the new mapping cannot take a patch.
        let original = surface.original_pixels.clone();
        let opaque = surface.buffer_opaque;
        drop(surface);
        if !self.present_original(
            resource,
            shared,
            original,
            width,
            height,
            opaque,
            None,
            outcome,
        ) {
            return false;
        }
        if let Ok(mut surface) = shared.lock() {
            surface.current_buffer = Some(source.clone());
        }
        true
    }

    fn present_virgl(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        source: &BufferData,
        virgl: &Arc<VirglDmabufSpec>,
        attached_buffer: Option<wl_buffer::WlBuffer>,
        outcome: &mut Outcome,
    ) -> bool {
        let new_lease = attached_buffer.map(|buffer| virgl.acquire_lease(buffer));
        let (viewport, mapping, viewport_resource, lease) = match shared.lock() {
            Ok(surface) => (
                surface.viewport,
                surface.buffer_mapping,
                surface.viewport_resource.clone(),
                new_lease.or_else(|| {
                    surface.virgl_dmabuf.as_ref()
                        .filter(|snapshot| Arc::ptr_eq(&snapshot.spec, virgl))
                        .map(|snapshot| Arc::clone(&snapshot.lease))
                }),
            ),
            Err(_) => return false,
        };
        let Some(lease) = lease else { return false };
        let output_scale = self.output_scale.max(1) as usize;
        let (source_rect, width, height) = match super::viewport::virgl_viewport_geometry(
            source.shared.width,
            source.shared.height,
            mapping,
            &viewport,
            output_scale,
        ) {
            Ok(resolved) => resolved,
            Err(error) => {
                super::dmabuf::note_virgl_commit_refusal(resource, &error);
                match error {
                    ViewportError::BufferSize => resource.post_error(
                        wl_surface::Error::InvalidSize,
                        format!(
                            "virgl buffer transform/scale unsupported (buffer={}x{} scale={} transform={})",
                            source.shared.width,
                            source.shared.height,
                            mapping.scale,
                            mapping.transform,
                        ),
                    ),
                    _ => {
                        if let Some(viewport) = viewport_resource {
                            let code = match error {
                                ViewportError::OutOfBuffer => wp_viewport::Error::OutOfBuffer,
                                _ => wp_viewport::Error::BadSize,
                            };
                            viewport.post_error(code, "invalid viewport at commit".to_string());
                        } else {
                            post_protocol_error(resource, "invalid viewport at commit".into());
                        }
                    }
                }
                return false;
            }
        };
        if let Ok(mut surface) = shared.lock() {
            surface.current_buffer = Some(source.clone());
            surface.virgl_dmabuf = Some(VirglSurfaceSnapshot {
                spec: Arc::clone(virgl),
                source_rect,
                lease,
            });
            surface.original_pixels = Arc::default();
            surface.pixels = Arc::default();
            surface.original_width = source.shared.width;
            surface.original_height = source.shared.height;
            surface.width = width;
            surface.height = height;
            surface.stride_pixels = width;
            surface.buffer_opaque = !source.shared.has_alpha;
            surface.content_version = next_content_version(surface.content_version);
            Self::apply_committed_buffer_frame(
                &mut surface,
                width,
                height,
                self.display_width,
                self.display_height,
            );
            surface.last_damage = Rect {
                x: 0,
                y: 0,
                width,
                height,
            };
            let surface_id = surface.surface_id;
            outcome.mapped = true;
            outcome.dirty = true;
            outcome.trigger_initial_configure = initial_configure_due(&surface, true);
            drop(surface);
            super::dmabuf::note_virgl_commit(surface_id, width, height);
            true
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn present_original(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
        original: Arc<Vec<u32>>,
        width: usize,
        height: usize,
        opaque: bool,
        premapped: Option<Premapped>,
        outcome: &mut Outcome,
    ) -> bool {
        let (viewport, mapping, viewport_resource) = match shared.lock() {
            Ok(surface) => (
                surface.viewport,
                surface.buffer_mapping,
                surface.viewport_resource.clone(),
            ),
            Err(_) => return false,
        };
        let (original_width, original_height) = (width, height);
        let output_scale = self.output_scale.max(1) as usize;
        let live = PremapSpec { mapping, viewport, output_scale };
        let mapped = match premapped.filter(|premapped| premapped.spec == live) {
            Some(premapped) => Ok(premapped.output),
            None => {
                let map_started = crate::profile::enabled().then(Instant::now);
                let mapped = map_buffer_for_output(
                    &original,
                    width,
                    height,
                    mapping,
                    &viewport,
                    output_scale,
                );
                if let Some(map_started) = map_started {
                    crate::profile::record_snapshot_map(map_started.elapsed());
                }
                mapped
            }
        };
        let (pixels, width, height) = match mapped {
            Ok(None) => (original.clone(), width, height),
            Ok(Some((pixels, width, height))) => (Arc::new(pixels), width, height),
            Err(ViewportError::BufferSize) => {
                resource.post_error(
                    wl_surface::Error::InvalidSize,
                    format!(
                        "buffer dimensions must be a multiple of scale (buffer={}x{} scale={} transform={} output_scale={})",
                        original_width,
                        original_height,
                        mapping.scale,
                        mapping.transform,
                        self.output_scale
                    ),
                );
                return false;
            }
            Err(error) => {
                if let Some(viewport) = viewport_resource {
                    let code = match error {
                        ViewportError::OutOfBuffer => wp_viewport::Error::OutOfBuffer,
                        _ => wp_viewport::Error::BadSize,
                    };
                    viewport.post_error(code, "invalid viewport at commit".to_string());
                } else {
                    post_protocol_error(resource, "invalid viewport at commit".into());
                }
                return false;
            }
        };
        let retained = original
            .len()
            .saturating_add(if Arc::ptr_eq(&original, &pixels) {
                0
            } else {
                pixels.len()
            });
        if !surface_pixel_budget_allows(self.retained_surface_pixels_excluding(shared), retained) {
            post_protocol_error(
                resource,
                "wl_surface.commit: compositor surface memory budget exceeded".into(),
            );
            return false;
        }
        if let Ok(mut surface) = shared.lock() {
            surface.virgl_dmabuf = None;
            surface.original_pixels = original;
            surface.original_width = original_width;
            surface.original_height = original_height;
            surface.pixels = pixels;
            surface.width = width;
            surface.height = height;
            surface.stride_pixels = width;
            surface.buffer_opaque = opaque;
            surface.content_version = next_content_version(surface.content_version);
            Self::apply_committed_buffer_frame(
                &mut surface,
                width,
                height,
                self.display_width,
                self.display_height,
            );
            surface.last_damage = Rect {
                x: 0,
                y: 0,
                width,
                height,
            };
            outcome.mapped = true;
            outcome.dirty = true;
            outcome.trigger_initial_configure = initial_configure_due(&surface, true);
            true
        } else {
            false
        }
    }

    pub(super) fn apply_committed_buffer_frame(
        surface: &mut WaylandSurfaceState,
        width: usize,
        height: usize,
        display_width: u32,
        display_height: u32,
    ) {
        let decoration_server = surface.decoration_server && !surface.fullscreen;
        let (visible_w, visible_h) = if surface.fullscreen {
            (
                width.min((display_width as usize).max(1)),
                height.min((display_height as usize).max(1)),
            )
        } else {
            wayland_client_size_for_buffer_with_decoration(
                width,
                height,
                display_width,
                display_height,
                decoration_server,
            )
        };
        if surface.drag_icon_role || surface.is_child() {
            surface.frame.width = width;
            surface.frame.height = height;
        } else if surface.pending_configure_geometry_serial.is_none() {
            let mut next_x = surface.frame.x;
            let mut next_y = surface.frame.y;
            if let Some((center_x, center_y)) = surface.parent_center {
                next_x = center_x.saturating_sub(visible_w / 2);
                next_y = center_y.saturating_sub(visible_h / 2);
            }
            if let Some(anchor) = surface.resize_anchor {
                if anchor.anchor_right {
                    let outer_w =
                        visible_w + if decoration_server { window_border() * 2 } else { 0 };
                    next_x = anchor.right_edge.saturating_sub(outer_w);
                }
                if anchor.anchor_bottom {
                    let outer_h = visible_h
                        + if decoration_server {
                            window_border() * 2 + window_title_height()
                        } else {
                            0
                        };
                    next_y = anchor.bottom_edge.saturating_sub(outer_h);
                }
            }
            surface.frame = if surface.fullscreen {
                Rect {
                    x: 0,
                    y: 0,
                    width: visible_w,
                    height: visible_h,
                }
            } else {
                clamp_wayland_frame_with_decoration(
                    Rect {
                        x: next_x,
                        y: next_y,
                        width: visible_w,
                        height: visible_h,
                    },
                    display_width,
                    display_height,
                    decoration_server,
                )
            };
        }
    }

    /// The commit's visible effects, shared by the synchronous and the
    /// completed-snapshot paths.
    fn finish_commit(&mut self, shared: &Arc<Mutex<WaylandSurfaceState>>, mut outcome: Outcome) {
        // Every commit ends here, whether its pixels were read off-thread or
        // retained, so this is the one place the applied content is observed.
        if crate::pixel_probe::enabled() {
            if let Ok(surface) = shared.lock() {
                crate::pixel_probe::observe(
                    surface.surface_id,
                    &surface.title,
                    &surface.pixels,
                    surface.width,
                    surface.height,
                    (surface.original_width, surface.original_height),
                    Arc::ptr_eq(&surface.pixels, &surface.original_pixels),
                );
            }
        }
        let released_fallback = outcome.release.take();
        if released_fallback.is_some() || !outcome.mapped {
            if let Ok(mut surface) = shared.lock() {
                if let Some(buffer) = released_fallback {
                    surface.pending_buffer_releases.push(buffer);
                }
                if !outcome.mapped && surface.has_committed_content() {
                    outcome.mapped = true;
                }
            } else if let Some(buffer) = released_fallback {
                buffer.release();
            }
        }
        if outcome.dirty {
            self.mark_dirty();
        }
        if outcome.mapped {
            self.center_over_parent_once(shared);
        }
        self.sync_surface_output(shared, outcome.mapped);
        if outcome.trigger_initial_configure {
            self.send_toplevel_configure(shared);
        }
    }

    fn start_queued_commit(
        &mut self,
        resource: &wl_surface::WlSurface,
        shared: &Arc<Mutex<WaylandSurfaceState>>,
    ) {
        let next = shared
            .lock()
            .ok()
            .and_then(|mut surface| surface.commit.queued.take());
        if let Some(next) = next {
            self.run_commit(resource, shared, next);
        }
    }

    fn take_in_flight(
        &mut self,
        job: JobId,
    ) -> Option<(Arc<Mutex<WaylandSurfaceState>>, InFlightCommit)> {
        for surface in &self.surfaces {
            let Ok(mut state) = surface.shared.lock() else {
                continue;
            };
            if state
                .commit
                .in_flight
                .as_ref()
                .is_some_and(|flight| flight.job == job)
            {
                let flight = state.commit.in_flight.take()?;
                return Some((Arc::clone(&surface.shared), flight));
            }
        }
        None
    }

    /// Drop every commit a retiring surface still owns and cancel its read.
    pub(super) fn abandon_commits(&mut self, surface: &mut WaylandSurfaceState) {
        if let Some(flight) = surface.commit.in_flight.take() {
            if let Some(buffer) = self.snapshots.cancel_with_release(flight.job, flight.release) {
                surface.pending_buffer_releases.push(buffer);
            }
        }
        if let Some(PendingCommit {
            attach: Some(Some(attachment)),
            ..
        }) = surface.commit.queued.take()
        {
            surface.pending_buffer_releases.push(attachment.resource);
        }
    }

    /// One UI-thread turn of snapshot bookkeeping: apply finished reads and
    /// fail the commits whose read outlived its budget. True means the caller
    /// must restore its window snapshots before rendering, including on an
    /// error that leaves the compositor's previous complete pixels intact.
    pub(super) fn pump_snapshots(&mut self, windows: &mut [WaylandWindowSnapshot]) -> bool {
        for buffer in self.snapshots.take_cancelled_releases() {
            super::dmabuf::note_release(&buffer);
            buffer.release();
        }
        let mut completions = self.snapshots.take_completions();
        let pixels_released = !completions.is_empty();
        if pixels_released {
            release_window_snapshot_pixels(windows);
        }
        for completion in completions.drain(..) {
            self.complete_commit(completion);
        }
        self.snapshots.recycle_completions(completions);
        for expired in self.snapshots.reap_expired() {
            let Some((_, flight)) = self.take_in_flight(expired) else {
                continue;
            };
            if let Some(buffer) = self.snapshots.cancel_with_release(flight.job, flight.release) {
                super::dmabuf::note_release(&buffer);
                buffer.release();
            }
            flight.resource.post_error(
                wl_shm::Error::InvalidFd,
                "wl_surface.commit: shm snapshot exceeded its time budget".to_string(),
            );
        }
        pixels_released
    }

    pub(super) fn snapshots_need_service(&self) -> bool {
        self.snapshots.needs_service()
    }
}

enum Planned {
    /// Satisfied without a read.
    Done,
    /// Read this on a snapshot worker.
    InFlight(SnapshotSpec),
    /// A protocol error was posted; the commit is abandoned.
    Abort,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: usize, y: usize, width: usize, height: usize) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn coalescing_unions_damage_and_keeps_the_newest_attachment() {
        let old = PendingCommit {
            attach: None,
            damage: rect(0, 0, 10, 10),
            viewport: ViewportState::default(),
            mapping: BufferMapping::default(),
            decoration_server: true,
            offset: (0, 0),
        };
        let new = PendingCommit {
            attach: Some(None),
            damage: rect(20, 20, 5, 5),
            viewport: ViewportState {
                destination: Some((7, 8)),
                ..Default::default()
            },
            mapping: BufferMapping::default(),
            decoration_server: true,
            offset: (0, 0),
        };
        let (merged, released) = merge_commits(old, new);
        assert!(released.is_none());
        assert!(matches!(merged.attach, Some(None)));
        assert_eq!(merged.damage, rect(0, 0, 25, 25));
        assert_eq!(merged.viewport.destination, Some((7, 8)));
    }

    #[test]
    fn a_later_damage_only_commit_keeps_the_queued_attachment() {
        let old = PendingCommit {
            attach: Some(None),
            damage: Rect::empty(),
            viewport: ViewportState::default(),
            mapping: BufferMapping::default(),
            decoration_server: true,
            offset: (0, 0),
        };
        let new = PendingCommit {
            attach: None,
            damage: rect(1, 1, 2, 2),
            viewport: ViewportState::default(),
            mapping: BufferMapping::default(),
            decoration_server: true,
            offset: (0, 0),
        };
        let (merged, _) = merge_commits(old, new);
        assert!(
            matches!(merged.attach, Some(None)),
            "null attach must survive"
        );
        assert_eq!(merged.damage, rect(1, 1, 2, 2));
    }
}
