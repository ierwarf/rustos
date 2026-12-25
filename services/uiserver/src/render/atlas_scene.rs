//! GPU atlas scene compilation, cropped fallback selection, and reuse signatures.
//!
//! - **Owner:** `uiserver::render` owns full and cropped GPU atlas scene layout
//!   and deterministic layout/dock reuse signatures.
//! - **Boundary:** Window geometry, virgl external regions, and atlas bounds
//!   are validated before packing layers or emitting reuse signatures.
//! - **Lifecycle:** Validate atlas geometry, attempt full-layer scene packing,
//!   degrade only on capacity failures (`AtlasFull`/`CommandLimit`) to cropped
//!   fragments, and emit deterministic signatures for incremental reuse.
//! - **Concurrency:** Single-threaded UI owner; pure scene construction over
//!   immutable snapshots and bounded atlas buffers.
//! - **Failure:** Non-capacity geometry/layer errors propagate explicitly
//!   without falling back to cropped scenes.
//! - **Forbidden:** No masking malformed layer errors as capacity pressure and
//!   no unbounded atlas growth.
//! - **Evidence:** `gpu-frame-lifecycle` and `check-performance-contracts.sh`.

use super::*;

/// Build the retained desktop/window portion of one private GPU frame. Each
/// returned texture is an independently rasterized layer inside `atlas`; no
/// layer is painted at its final destination and no inter-window z-order blend
/// happens on the CPU. Dynamic dock entries are rasterized as one retained
/// taskbar texture, while the premultiplied cursor occupies a stable atlas
/// region so pointer movement normally changes commands without repacking the
/// desktop scene.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_gpu_atlas_scene(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
    atlas: GpuTextureCapability,
    reuse_cropped_layout: bool,
    retained_regions: Option<&[AtlasRegionEntry]>,
) -> Result<GpuAtlasScene, GpuSceneError> {
    validate_gpu_atlas_geometry(atlas, atlas_width, atlas_height, atlas_stride_pixels)?;
    refresh_desktop_surface(state);
    if !state.desktop_cache.fully_valid() {
        return Err(GpuSceneError::SceneNotReady);
    }
    let has_external = has_visible_virgl_window(state);
    if reuse_cropped_layout && !has_external {
        return fragments::build_cropped_gpu_atlas_scene(
            state,
            atlas_pixels,
            atlas_width,
            atlas_height,
            atlas_stride_pixels,
            atlas,
            retained_regions,
        );
    }
    match build_full_gpu_atlas_scene(
        state,
        atlas_pixels,
        atlas_width,
        atlas_height,
        atlas_stride_pixels,
        atlas,
        retained_regions,
    ) {
        Err(error) if !has_external && degrades_to_cropped_scene(error) => {
            // `build_full_gpu_atlas_scene` runs pure-geometry reservation
            // before writing any pixels, so `atlas_pixels` is untouched on
            // capacity failure and needs no second full-atlas zero fill.
            fragments::build_cropped_gpu_atlas_scene(
                state,
                atlas_pixels,
                atlas_width,
                atlas_height,
                atlas_stride_pixels,
                atlas,
                retained_regions,
            )
        }
        result => result,
    }
}

pub(crate) fn has_visible_virgl_window(state: &AppState) -> bool {
    state
        .wayland_windows
        .iter()
        .any(|window| !window.minimized && window.virgl_dmabuf.is_some())
}

/// Bounded capacity recovery when both full-layer and cropped-fragment scenes
/// overflow the DVM atlas or command wire limit. Composites desktop, windows,
/// and dock into one screen-sized atlas layer plus the cursor layer.
pub(crate) fn build_composited_gpu_atlas_scene(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
    atlas: GpuTextureCapability,
) -> Result<GpuAtlasScene, GpuSceneError> {
    validate_gpu_atlas_geometry(atlas, atlas_width, atlas_height, atlas_stride_pixels)?;
    // PRIME surfaces have no CPU pixels. Keep the previous frame under
    // capacity pressure rather than pretending a desktop with holes is valid.
    if has_visible_virgl_window(state) {
        return Err(GpuSceneError::AtlasFull);
    }
    refresh_desktop_surface(state);
    if !state.desktop_cache.fully_valid() {
        return Err(GpuSceneError::SceneNotReady);
    }
    let width = state.surface.width;
    let height = state.surface.height;
    let destination = Rect {
        x: 0,
        y: 0,
        width: width as usize,
        height: height as usize,
    };
    if destination.is_empty() {
        return Err(GpuSceneError::InvalidLayer);
    }
    let mut packer =
        GpuAtlasPacker::new(atlas_pixels, atlas_width, atlas_height, atlas_stride_pixels)?;
    let source_rect = packer.reserve(destination.width, destination.height)?;
    let cursor_source_rect = packer.reserve(CURSOR_TEXTURE_SIZE, CURSOR_TEXTURE_SIZE)?;
    let order = state.window_draw_order();
    let (pixels, stride) = packer.pixels_mut();
    update_gpu_cursor_texture(pixels, stride, cursor_source_rect, state.cursor_motion)?;
    {
        let mut canvas = SurfaceCanvas::with_fragment_target(
            pixels,
            width,
            height,
            stride,
            destination,
            source_rect.x,
            source_rect.y,
        );
        render_scene_layers(
            &mut canvas,
            width,
            height,
            state.focused_session_handle,
            state.focused_wayland_surface_id,
            &state.desktop_cache,
            &mut state.console_windows,
            &state.wayland_windows,
            &order,
        );
    }
    let mut wayland_bindings = Vec::new();
    for window in &state.wayland_windows {
        if !window.minimized {
            wayland_bindings.push(WaylandAtlasBinding {
                surface_id: window.surface_id,
                content_version: window.content_version,
                source_rect: Rect::empty(),
                outer_size: (window.frame.width, window.frame.height),
                client_size: (window.width, window.height),
                layer_index: 0,
                focused: Some(window.surface_id) == state.focused_wayland_surface_id,
                external_virgl: false,
                server_decoration: window.server_decoration,
            });
        }
    }
    let mut console_bindings = Vec::new();
    for window in &state.console_windows {
        if !window.minimized {
            console_bindings.push(ConsoleAtlasBinding {
                session_handle: window.session_handle,
                content_version: window.surface_cache.content_version,
                source_rect: Rect::empty(),
                layer_index: 0,
                focused: window.session_handle == state.focused_session_handle,
            });
        }
    }
    Ok(GpuAtlasScene {
        cropped: false,
        used_height: packer.used_height(),
        dock_source_rect: None,
        cropped_dock_destination: Rect::empty(),
        cropped_dock_fragments: Vec::new(),
        layers: vec![GpuSceneLayer {
            destination,
            opacity: u8::MAX,
            source_over: false,
            transform: GpuLayerTransform::flat(),
            kind: GpuLayerKind::Texture {
                region: GpuTextureRegion { atlas, source_rect },
            },
        }],
        cursor_source_rect,
        wayland_bindings,
        console_bindings,
        virgl_holds: Vec::new(),
        cropped_wayland_bindings: Vec::new(),
        cropped_console_bindings: Vec::new(),
        cropped_reusable: false,
        regions: Vec::new(),
        changed_outer_rects: Vec::new(),
        border_only_rects: Vec::new(),
    })
}

/// A full-window scene that does not fit the atlas or command budget is
/// retried as occlusion-aware cropped fragments; any other failure is a real
/// scene error and must reach the caller unchanged.
pub(super) fn degrades_to_cropped_scene(error: GpuSceneError) -> bool {
    matches!(
        error,
        GpuSceneError::AtlasFull | GpuSceneError::CommandLimit
    )
}

pub(super) fn validate_gpu_atlas_geometry(
    atlas: GpuTextureCapability,
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
) -> Result<(), GpuSceneError> {
    if usize::try_from(atlas.width).ok() != Some(atlas_width)
        || usize::try_from(atlas.height).ok() != Some(atlas_height)
        || usize::try_from(atlas.stride_bytes).ok() != atlas_stride_pixels.checked_mul(4)
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_full_gpu_atlas_scene(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
    atlas: GpuTextureCapability,
    retained_regions: Option<&[AtlasRegionEntry]>,
) -> Result<GpuAtlasScene, GpuSceneError> {
    let desktop_dest = Rect {
        x: 0,
        y: 0,
        width: state.surface.width as usize,
        height: state.surface.height as usize,
    };
    if desktop_dest.is_empty()
        || desktop_dest.width != state.desktop_cache.width
        || desktop_dest.height != state.desktop_cache.height
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    let dock_dest = taskbar_dirty_rect(state.surface.width, state.surface.height).intersect(desktop_dest);
    let plan = gpu_window_draw_plan(
        &state.wayland_windows,
        &state.console_windows,
        state.focused_wayland_surface_id,
        state.focused_session_handle,
        &state.window_draw_order(),
    );
    let dock_count = usize::from(!dock_dest.is_empty());
    if plan.len().saturating_mul(5) + 1 + dock_count + 2
        > driver_domain_protocol::DVM_GPU_RENDER_MAX_COMMANDS as usize
    {
        return Err(GpuSceneError::CommandLimit);
    }

    // Pure-geometry reservation phase: prove desktop + dock + cursor + every
    // visible window fit the atlas BEFORE copying a single pixel. On a HiDPI
    // desktop with a maximized client this rejects in microseconds instead of
    // copying 20+ MiB of wallpaper only to discard it.
    let mut layout = AtlasLayoutPacker::new(atlas_width, atlas_height)?;
    let desktop_source_rect = layout.reserve(desktop_dest.width, desktop_dest.height)?;
    let dock_source_rect = if dock_dest.is_empty() {
        None
    } else {
        Some(layout.reserve(dock_dest.width, dock_dest.height)?)
    };
    let cursor_source_rect = layout.reserve(CURSOR_TEXTURE_SIZE, CURSOR_TEXTURE_SIZE)?;

    let mut planned_window_rects: Vec<Option<(Rect, Rect)>> = vec![None; plan.len()];
    let mut planned_virgl_windows: Vec<Option<(Rect, Option<Rect>, VirglSurfaceSnapshot)>> =
        vec![None; plan.len()];
    let max_ext_sources = driver_domain_protocol::DVM_GPU_RENDER_MAX_SOURCES as usize - 1;
    let mut ext_fds = Vec::new();
    // Pack atlas slots in stable window-identity order while still emitting draw
    // commands in `plan` Z-order, so focus changes or transient popups never shift
    // retained window coordinates and invalidate megabytes of unchanged pixels.
    let mut pack_order: Vec<usize> = (0..plan.len()).collect();
    pack_order.sort_by_key(|&plan_index| match plan[plan_index] {
        PlannedWindow::Console { index, .. } => (0_u8, state.console_windows[index].session_handle),
        PlannedWindow::Wayland { index, .. } => (1_u8, u64::from(state.wayland_windows[index].surface_id)),
    });
    for plan_index in pack_order {
        match plan[plan_index] {
            PlannedWindow::Wayland { index, .. } => {
                let window = &state.wayland_windows[index];
                let outer = wayland_window_outer_rect(window);
                if outer.is_empty() {
                    continue;
                }
                if let Some(virgl) = window.virgl_dmabuf.clone() {
                    let fd = virgl.spec.fd.as_raw_fd();
                    if !ext_fds.contains(&fd) {
                        if ext_fds.len() == max_ext_sources {
                            return Err(GpuSceneError::CommandLimit);
                        }
                        ext_fds.push(fd);
                    }
                    let title_rect = if window.server_decoration {
                        let local_outer = Rect { x: 0, y: 0, ..outer };
                        let local_client = wayland_window_client_rect_for(window, local_outer);
                        let top_h = local_client.y.min(outer.height);
                        if top_h > 0 {
                            Some(layout.reserve(outer.width, top_h)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    planned_virgl_windows[plan_index] = Some((outer, title_rect, virgl));
                    continue;
                }
                let source_rect = layout.reserve(outer.width, outer.height)?;
                planned_window_rects[plan_index] = Some((outer, source_rect));
            }
            PlannedWindow::Console { index, .. } => {
                let outer = state.console_windows[index].frame;
                if outer.is_empty() {
                    continue;
                }
                let source_rect = layout.reserve(outer.width, outer.height)?;
                planned_window_rects[plan_index] = Some((outer, source_rect));
            }
        }
    }
    let used_height = layout.used_height();

    // Ensure every visible console window has an up-to-date surface cache so
    // provenance matches the exact pixels we are about to commit.
    for (plan_index, planned) in plan.iter().enumerate() {
        if planned_window_rects[plan_index].is_none() {
            continue;
        }
        if let PlannedWindow::Console { index, focused } = *planned {
            let window = &mut state.console_windows[index];
            chrome::rebuild_console_window_surface(window, focused);
            if !window.surface_cache.valid {
                planned_window_rects[plan_index] = None;
            }
        }
    }

    let dock_signature = gpu_dock_reuse_signature(state);
    let mut packer =
        GpuAtlasPacker::new(atlas_pixels, atlas_width, atlas_height, atlas_stride_pixels)?;
    let mut layers = Vec::with_capacity(plan.len() * 5 + 2);
    let mut wayland_bindings = Vec::new();
    let mut console_bindings = Vec::new();
    let mut virgl_holds = Vec::new();
    let mut region_entries = Vec::with_capacity(plan.len() + 3);
    let mut changed_outer_rects = Vec::new();
    let mut border_only_rects = Vec::new();

    let desktop_entry = desktop_for_relayout(retained_regions, AtlasRegionEntry {
        atlas_rect: desktop_source_rect,
        source_rect: desktop_dest,
        kind: AtlasRegionKind::Desktop,
        content_version: state.desktop_cache.content_version,
    });
    region_entries.push(desktop_entry);
    match classify_retained_atlas_region(retained_regions, &desktop_entry) {
        RetainedAtlasAction::ReuseAll => {}
        RetainedAtlasAction::ReuseInteriorOnly => border_only_rects.push(desktop_source_rect),
        RetainedAtlasAction::WriteAndDiff => {
            packer.write_xrgb_at(
                desktop_source_rect,
                state.desktop_cache.pixels.as_slice(),
                state.desktop_cache.width,
            )?;
            changed_outer_rects.push(padded_outer_rect(desktop_source_rect));
        }
    }
    layers.push(GpuSceneLayer {
        destination: desktop_dest,
        opacity: u8::MAX,
        source_over: false,
        transform: GpuLayerTransform::flat(),
        kind: GpuLayerKind::Texture {
            region: GpuTextureRegion {
                atlas,
                source_rect: desktop_source_rect,
            },
        },
    });

    let cursor_entry = AtlasRegionEntry {
        atlas_rect: cursor_source_rect,
        source_rect: Rect {
            x: 0,
            y: 0,
            width: CURSOR_TEXTURE_SIZE,
            height: CURSOR_TEXTURE_SIZE,
        },
        kind: cursor_region_kind(state.cursor_motion),
        content_version: 1,
    };
    region_entries.push(cursor_entry);
    match classify_retained_atlas_region(retained_regions, &cursor_entry) {
        RetainedAtlasAction::ReuseAll => {}
        RetainedAtlasAction::ReuseInteriorOnly => border_only_rects.push(cursor_source_rect),
        RetainedAtlasAction::WriteAndDiff => {
            packer.zero_padding_border(cursor_source_rect)?;
            let (pixels, stride) = packer.pixels_mut();
            update_gpu_cursor_texture(pixels, stride, cursor_source_rect, state.cursor_motion)?;
            changed_outer_rects.push(padded_outer_rect(cursor_source_rect));
        }
    }

    for (plan_index, (planned, placement)) in
        plan.iter().zip(planned_window_rects).enumerate()
    {
        if let Some((outer, title_rect_opt, virgl)) = planned_virgl_windows[plan_index].take() {
            if let PlannedWindow::Wayland { index, focused } = *planned {
                let window = &state.wayland_windows[index];
                let client_dest = if window.server_decoration {
                    let local_outer = Rect {
                        x: 0,
                        y: 0,
                        width: outer.width,
                        height: outer.height,
                    };
                    let local_client = wayland_window_client_rect_for(window, local_outer);
                    let top_h = local_client.y.min(outer.height);
                    if top_h > 0 {
                        if let Some(title_source_rect) = title_rect_opt {
                            let local_top = Rect {
                                x: 0,
                                y: 0,
                                width: outer.width,
                                height: top_h,
                            };
                            let entry = AtlasRegionEntry {
                                atlas_rect: title_source_rect,
                                source_rect: local_top,
                                kind: AtlasRegionKind::WaylandSsd {
                                    surface_id: window.surface_id,
                                    focused,
                                    outer_width: outer.width,
                                    outer_height: top_h,
                                    title_hash: wayland_ssd_title_hash(window),
                                },
                                content_version: 1,
                            };
                            region_entries.push(entry);
                            match classify_retained_atlas_region(retained_regions, &entry) {
                                RetainedAtlasAction::ReuseAll => {}
                                RetainedAtlasAction::ReuseInteriorOnly => {
                                    border_only_rects.push(title_source_rect)
                                }
                                RetainedAtlasAction::WriteAndDiff => {
                                    packer.zero_padding_border(title_source_rect)?;
                                    let (atlas_pixels, stride) = packer.pixels_mut();
                                    render_wayland_gpu_texture_fragment_at(
                                        atlas_pixels,
                                        stride,
                                        title_source_rect,
                                        local_top,
                                        window,
                                        focused,
                                    )?;
                                    changed_outer_rects.push(padded_outer_rect(title_source_rect));
                                }
                            }
                            layers.push(GpuSceneLayer {
                                destination: Rect {
                                    x: outer.x,
                                    y: outer.y,
                                    width: outer.width,
                                    height: top_h,
                                },
                                opacity: u8::MAX,
                                source_over: true,
                                transform: GpuLayerTransform::flat(),
                                kind: GpuLayerKind::Texture {
                                    region: GpuTextureRegion {
                                        atlas,
                                        source_rect: title_source_rect,
                                    },
                                },
                            });
                        }
                    }
                    let border = crate::layout::window_border();
                    let border_rgba = if focused {
                        colors::COLOR_AERO_DEEP | 0xff00_0000
                    } else {
                        colors::COLOR_GLASS_DEEP | 0xff00_0000
                    };
                    let abs_client = wayland_window_client_rect_for(window, outer);
                    if border > 0 {
                        for border_rect in [
                            Rect {
                                x: outer.x,
                                y: abs_client.y,
                                width: abs_client.x.saturating_sub(outer.x),
                                height: abs_client.height,
                            },
                            Rect {
                                x: abs_client.x + abs_client.width,
                                y: abs_client.y,
                                width: (outer.x + outer.width)
                                    .saturating_sub(abs_client.x + abs_client.width),
                                height: abs_client.height,
                            },
                            Rect {
                                x: outer.x,
                                y: abs_client.y + abs_client.height,
                                width: outer.width,
                                height: (outer.y + outer.height)
                                    .saturating_sub(abs_client.y + abs_client.height),
                            },
                        ] {
                            if !border_rect.is_empty() {
                                layers.push(GpuSceneLayer {
                                    destination: border_rect,
                                    opacity: u8::MAX,
                                    source_over: false,
                                    transform: GpuLayerTransform::flat(),
                                    kind: GpuLayerKind::Solid { rgba: border_rgba },
                                });
                            }
                        }
                    }
                    abs_client
                } else {
                    outer
                };
                layers.push(GpuSceneLayer {
                    destination: client_dest,
                    opacity: u8::MAX,
                    source_over: window.has_alpha,
                    transform: GpuLayerTransform::flat(),
                    kind: GpuLayerKind::ExternalVirgl {
                        region: virgl_external_region(&virgl),
                    },
                });
                let layer_index = layers.len() - 1;
                wayland_bindings.push(WaylandAtlasBinding {
                    surface_id: window.surface_id,
                    content_version: window.content_version,
                    source_rect: title_rect_opt.unwrap_or(Rect::empty()),
                    outer_size: (outer.width, outer.height),
                    client_size: (window.width, window.height),
                    layer_index,
                    focused,
                    external_virgl: true,
                    server_decoration: window.server_decoration,
                });
                virgl_holds.push(virgl);
                continue;
            }
        }
        let Some((outer, source_rect)) = placement else {
            continue;
        };
        let local_source = Rect {
            x: 0,
            y: 0,
            width: outer.width,
            height: outer.height,
        };
        match *planned {
            PlannedWindow::Wayland { index, focused } => {
                let window = &state.wayland_windows[index];
                let kind = if window.server_decoration {
                    AtlasRegionKind::WaylandSsd {
                        surface_id: window.surface_id,
                        focused,
                        outer_width: outer.width,
                        outer_height: outer.height,
                        title_hash: wayland_ssd_title_hash(window),
                    }
                } else {
                    AtlasRegionKind::WaylandCsd {
                        surface_id: window.surface_id,
                    }
                };
                let entry = AtlasRegionEntry {
                    atlas_rect: source_rect,
                    source_rect: local_source,
                    kind,
                    content_version: window.content_version,
                };
                region_entries.push(entry);
                match classify_retained_atlas_region(retained_regions, &entry) {
                    RetainedAtlasAction::ReuseAll => {}
                    RetainedAtlasAction::ReuseInteriorOnly => border_only_rects.push(source_rect),
                    RetainedAtlasAction::WriteAndDiff => {
                        if window.server_decoration {
                            packer.zero_padding_border(source_rect)?;
                            let (atlas_pixels, stride) = packer.pixels_mut();
                            render_wayland_gpu_texture_at(
                                atlas_pixels,
                                stride,
                                source_rect,
                                window,
                                focused,
                            )?;
                        } else {
                            packer.write_bgra_at(
                                source_rect,
                                &window.pixels,
                                window.stride_pixels,
                            )?;
                        }
                        changed_outer_rects.push(padded_outer_rect(source_rect));
                    }
                }
                layers.push(GpuSceneLayer {
                    destination: outer,
                    opacity: u8::MAX,
                    source_over: true,
                    transform: GpuLayerTransform::flat(),
                    kind: GpuLayerKind::Texture {
                        region: GpuTextureRegion { atlas, source_rect },
                    },
                });
                let layer_index = layers.len() - 1;
                wayland_bindings.push(WaylandAtlasBinding {
                    surface_id: window.surface_id,
                    content_version: window.content_version,
                    source_rect,
                    outer_size: (outer.width, outer.height),
                    client_size: (window.width, window.height),
                    layer_index,
                    focused,
                    external_virgl: false,
                    server_decoration: window.server_decoration,
                });
            }
            PlannedWindow::Console { index, focused } => {
                let window = &state.console_windows[index];
                let entry = AtlasRegionEntry {
                    atlas_rect: source_rect,
                    source_rect: local_source,
                    kind: AtlasRegionKind::Console {
                        session_handle: window.session_handle,
                        focused,
                    },
                    content_version: window.surface_cache.content_version,
                };
                region_entries.push(entry);
                match classify_retained_atlas_region(retained_regions, &entry) {
                    RetainedAtlasAction::ReuseAll => {}
                    RetainedAtlasAction::ReuseInteriorOnly => border_only_rects.push(source_rect),
                    RetainedAtlasAction::WriteAndDiff => {
                        packer.write_xrgb_at(
                            source_rect,
                            window.surface_cache.pixels.as_slice(),
                            window.surface_cache.width,
                        )?;
                        let (atlas_pixels, stride) = packer.pixels_mut();
                        apply_atlas_window_alpha(atlas_pixels, stride, source_rect, focused)?;
                        changed_outer_rects.push(padded_outer_rect(source_rect));
                    }
                }
                layers.push(GpuSceneLayer {
                    destination: outer,
                    opacity: u8::MAX,
                    source_over: true,
                    transform: GpuLayerTransform::flat(),
                    kind: GpuLayerKind::Texture {
                        region: GpuTextureRegion { atlas, source_rect },
                    },
                });
                let layer_index = layers.len() - 1;
                console_bindings.push(ConsoleAtlasBinding {
                    session_handle: window.session_handle,
                    content_version: window.surface_cache.content_version,
                    source_rect,
                    layer_index,
                    focused,
                });
            }
        }
    }

    if let Some(dock_rect) = dock_source_rect {
        let entry = AtlasRegionEntry {
            atlas_rect: dock_rect,
            source_rect: Rect {
                x: 0,
                y: 0,
                width: dock_dest.width,
                height: dock_dest.height,
            },
            kind: AtlasRegionKind::Dock,
            content_version: dock_signature,
        };
        region_entries.push(entry);
        match classify_retained_atlas_region(retained_regions, &entry) {
            RetainedAtlasAction::ReuseAll => {}
            RetainedAtlasAction::ReuseInteriorOnly => border_only_rects.push(dock_rect),
            RetainedAtlasAction::WriteAndDiff => {
                let (_, dock_pixels) = render_dock_gpu_texture(state)?;
                packer.write_xrgb_at(dock_rect, &dock_pixels, dock_dest.width)?;
                changed_outer_rects.push(padded_outer_rect(dock_rect));
            }
        }
        layers.push(GpuSceneLayer {
            destination: dock_dest,
            opacity: u8::MAX,
            source_over: false,
            transform: GpuLayerTransform::flat(),
            kind: GpuLayerKind::Texture {
                region: GpuTextureRegion {
                    atlas,
                    source_rect: dock_rect,
                },
            },
        });
    }

    Ok(GpuAtlasScene {
        cropped: false,
        used_height,
        dock_source_rect,
        cropped_dock_destination: Rect::empty(),
        cropped_dock_fragments: Vec::new(),
        layers,
        cursor_source_rect,
        wayland_bindings,
        console_bindings,
        virgl_holds,
        cropped_wayland_bindings: Vec::new(),
        cropped_console_bindings: Vec::new(),
        cropped_reusable: true,
        regions: region_entries,
        changed_outer_rects,
        border_only_rects,
    })
}

/// One window of the GPU scene, in the order it is drawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PlannedWindow {
    Wayland { index: usize, focused: bool },
    Console { index: usize, focused: bool },
}

/// Shared CPU/GPU draw plan: exact unified identity order, back to front.
pub(crate) fn gpu_window_draw_plan(
    wayland_windows: &[WaylandWindowSnapshot],
    console_windows: &[ConsoleWindow],
    focused_wayland: Option<u32>,
    focused_session: ConsoleSessionHandle,
    order: &[WindowId],
) -> Vec<PlannedWindow> {
    order
        .iter()
        .filter_map(|id| match *id {
            WindowId::Wayland(id) => wayland_windows
                .iter()
                .position(|w| w.surface_id == id && !w.minimized)
                .map(|index| PlannedWindow::Wayland {
                    index,
                    focused: focused_wayland == Some(id),
                }),
            WindowId::Console(id) => console_windows
                .iter()
                .position(|w| w.session_handle == id && !w.minimized)
                .map(|index| PlannedWindow::Console {
                    index,
                    focused: focused_wayland.is_none() && focused_session == id,
                }),
        })
        .collect()
}

/// Identity of everything a retained scene depends on besides pixel content
/// that a binding patches. A cropped scene cuts fragments from the exact
/// visible geometry, so unlike an uncropped scene (whose retained commands are
/// re-targeted by `update_gpu_layer_destinations`) it also depends on every
/// window position and on console output.
/// A cropped (occlusion-fragment) scene stores each window as fragments cut at
/// its exact geometry, so only that scene's reuse signature depends on window
/// positions. The structural signature of the uncropped scene must stay
/// position-free so dragging a window never forces a full rebuild; keeping the
/// packing here keeps the two cases apart (see `check-performance-contracts.sh`).
pub(super) fn cropped_scene_position_key(x: usize, y: usize) -> u64 {
    ((x as u64) << 32) ^ (y as u64)
}

pub(crate) fn gpu_scene_layout_signature(state: &AppState, cropped: bool) -> u64 {
    let mut signature = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |value: u64| {
        signature ^= value;
        signature = signature.wrapping_mul(0x0000_0100_0000_01b3);
    };
    // Configured-font promotion must rebuild both Wayland title rasters and
    // console bindings, even when every window/content version is unchanged.
    mix(crate::font::asset_revision());
    mix(u64::from(state.surface.width));
    mix(u64::from(state.surface.height));
    mix(state.focused_session_handle);
    mix(u64::from(state.focused_wayland_surface_id.unwrap_or(0)));
    state.visit_window_draw_order(|id| match id {
        WindowId::Console(id) => {
            mix(0);
            mix(id);
        }
        WindowId::Wayland(id) => {
            mix(1);
            mix(u64::from(id));
        }
    });
    mix(state.console_windows.len() as u64);
    for window in &state.console_windows {
        mix(window.session_handle);
        mix(window.frame.width as u64);
        mix(window.frame.height as u64);
        mix(window.minimized as u64);
        for byte in window.title.as_bytes() {
            mix(u64::from(*byte));
        }
    }
    mix(state.wayland_windows.len() as u64);
    for window in &state.wayland_windows {
        mix(u64::from(window.surface_id));
        mix(window.width as u64);
        mix(window.height as u64);
        mix(window.frame.width as u64);
        mix(window.frame.height as u64);
        mix(window.minimized as u64);
        mix(window.virgl_dmabuf.is_some() as u64);
        mix(window.server_decoration as u64);
        if window.server_decoration {
            for byte in window.title.as_bytes() {
                mix(u64::from(*byte));
            }
        }
    }
    // Launcher tiles are baked into desktop chrome, not window geometry.
    // Its committed chrome_version covers count, title and icon changes.
    if cropped {
        for window in &state.wayland_windows {
            let outer = wayland_window_outer_rect(window);
            mix(cropped_scene_position_key(outer.x, outer.y));
        }
        for window in &state.console_windows {
            mix(cropped_scene_position_key(window.frame.x, window.frame.y));
        }
    }
    signature
}

pub(super) fn mix_chrome_version(signature: u64, chrome_version: u64) -> u64 {
    (signature ^ chrome_version).wrapping_mul(0x0000_0100_0000_01b3)
}

pub(crate) fn gpu_scene_reuse_signature(state: &AppState, cropped: bool) -> u64 {
    mix_chrome_version(
        gpu_scene_layout_signature(state, cropped),
        state.desktop_cache.chrome_version,
    )
}

pub(crate) fn gpu_dock_layout_signature(state: &AppState) -> u64 {
    let mut signature = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |value: u64| {
        signature ^= value;
        signature = signature.wrapping_mul(0x0000_0100_0000_01b3);
    };
    mix(crate::font::asset_revision());
    mix(u64::from(state.surface.width));
    mix(u64::from(state.surface.height));
    mix(state.focused_session_handle);
    mix(u64::from(state.focused_wayland_surface_id.unwrap_or(0)));
    mix(state.console_windows.len() as u64);
    for window in &state.console_windows {
        mix(window.session_handle);
        mix(window.minimized as u64);
        for byte in window.title.as_bytes() {
            mix(u64::from(*byte));
        }
    }
    mix(state.wayland_windows.len() as u64);
    for window in &state.wayland_windows {
        mix(u64::from(window.surface_id));
        mix(window.minimized as u64);
        for byte in window.title.as_bytes() {
            mix(u64::from(*byte));
        }
    }
    signature
}

pub(crate) fn gpu_dock_reuse_signature(state: &AppState) -> u64 {
    mix_chrome_version(
        gpu_dock_layout_signature(state),
        state.desktop_cache.chrome_version,
    )
}
