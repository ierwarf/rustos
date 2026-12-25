//! Incremental GPU atlas updates for desktop clock, dock, console, and Wayland layers.
//!
//! - **Owner:** `uiserver::render` owns partial damage copies into retained
//!   atlas slots and layer destination updates across full and cropped scenes.
//! - **Boundary:** Pending damage rectangles, window dimensions, and atlas
//!   slices are clamped and checked before copying pixels.
//! - **Lifecycle:** Patch clock/dock fragments, update Wayland/console dirty
//!   rectangles into retained atlas regions or fragments, and update layer
//!   destinations without full repacking when reuse signatures match.
//! - **Concurrency:** Single-threaded UI owner writing CPU staging atlas before
//!   streaming copyout to mapped DVM slots.
//! - **Failure:** Out-of-bounds atlas rects or invalid layer indices return
//!   `GpuSceneError` explicitly.
//! - **Forbidden:** No silent truncation of invalid atlas rects and no full
//!   atlas clear on ordinary window damage.
//! - **Evidence:** `gpu-frame-lifecycle` and `check-performance-contracts.sh`.

use super::*;

/// The scene signature already proves the full chrome version is unchanged.
/// Repaint the minute and patch only desktop fragments that intersect the clock.
pub(crate) fn update_gpu_desktop_clock(
    state: &mut AppState,
    atlas: &mut [u32],
    stride: usize,
    regions: &mut [AtlasRegionEntry],
) -> Result<Option<Vec<Rect>>, GpuSceneError> {
    if state.desktop_cache.clock_stale {
        repaint_home_clock(state);
        if !state.desktop_cache.fully_valid() {
            return Ok(None);
        }
    }
    let cache = &state.desktop_cache;
    let mut damage = Vec::new();
    for entry in regions {
        if entry.kind != AtlasRegionKind::Desktop || entry.content_version == cache.content_version {
            continue;
        }
        let clock = crate::layout::home_clock_dirty_rect(state.surface.width, state.surface.height);
        if let Some(rect) = patch_desktop_fragment(cache, atlas, stride, entry, clock)? {
            damage.push(rect);
        }
        entry.content_version = cache.content_version;
    }
    Ok(Some(damage))
}

pub(super) fn patch_desktop_fragment(
    cache: &crate::app::DesktopSurfaceCache,
    atlas: &mut [u32],
    stride: usize,
    entry: &AtlasRegionEntry,
    clock: Rect,
) -> Result<Option<Rect>, GpuSceneError> {
    let patch = clock.intersect(entry.source_rect);
    if patch.is_empty() {
        return Ok(None);
    }
    let dst = Rect {
        x: entry.atlas_rect.x + (patch.x - entry.source_rect.x),
        y: entry.atlas_rect.y + (patch.y - entry.source_rect.y),
        ..patch
    };
    // Do not call the atlas packer's region writer: it zeroes padding, and
    // this patch is inside a region with live pixels outside the rectangle.
    if patch.x + patch.width > cache.width || dst.x + dst.width > stride {
        return Err(GpuSceneError::InvalidLayer);
    }
    // Most of the clock block is unchanged wallpaper. Compare bounded row
    // chunks, then publish only a conservative bound on the changed pixels.
    const CHUNK: usize = 32;
    let mut opaque = [0_u32; CHUNK];
    let mut changed = Rect::empty();
    for row in 0..patch.height {
        let src = (patch.y + row) * cache.width + patch.x;
        let pos = (dst.y + row) * stride + dst.x;
        let source = cache.pixels.get(src..src + patch.width).ok_or(GpuSceneError::InvalidLayer)?;
        let target = atlas.get_mut(pos..pos + dst.width).ok_or(GpuSceneError::InvalidLayer)?;
        for (chunk, (source, target)) in source.chunks(CHUNK).zip(target.chunks_mut(CHUNK)).enumerate() {
            // XRGB cache pixels are not premultiplied atlas pixels. Compare
            // in the destination format, or equal RGB still looks dirty.
            let opaque = &mut opaque[..source.len()];
            crate::simd::copy_xrgb_opaque_row_u32(source, opaque);
            if opaque == target {
                continue;
            }
            target.copy_from_slice(opaque);
            changed = changed.union(Rect {
                x: dst.x + chunk * CHUNK,
                y: dst.y + row,
                width: source.len(),
                height: 1,
            });
        }
    }
    Ok((!changed.is_empty()).then_some(changed))
}

pub(crate) fn update_dock_gpu_texture(
    state: &AppState,
    atlas_pixels: &mut [u32],
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
    dock_source_rect: Rect,
) -> Result<bool, GpuSceneError> {
    let (destination, pixels) = render_dock_gpu_texture(state)?;
    if destination.is_empty()
        || destination.width != dock_source_rect.width
        || destination.height != dock_source_rect.height
    {
        return Ok(false);
    }
    let mut packer =
        GpuAtlasPacker::new(atlas_pixels, atlas_width, atlas_height, atlas_stride_pixels)?;
    packer.write_xrgb_at(dock_source_rect, &pixels, destination.width)?;
    Ok(true)
}

/// Patch only the visible dock fragments in a cropped scene. When the dock is
/// completely occluded (empty fragment list), title/focus changes require zero
/// pixel work and never force a full atlas rebuild.
pub(crate) fn update_cropped_dock_texture(
    state: &AppState,
    atlas_pixels: &mut [u32],
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
    expected_destination: Rect,
    fragments: &[(Rect, Rect)],
) -> Result<Option<Vec<Rect>>, GpuSceneError> {
    let current_destination =
        taskbar_dirty_rect(state.surface.width, state.surface.height).intersect(Rect {
            x: 0,
            y: 0,
            width: state.surface.width as usize,
            height: state.surface.height as usize,
        });
    if current_destination != expected_destination {
        return Ok(None);
    }
    if fragments.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let (destination, pixels) = render_dock_gpu_texture(state)?;
    if destination != expected_destination || destination.is_empty() {
        return Ok(None);
    }
    let mut packer =
        GpuAtlasPacker::new(atlas_pixels, atlas_width, atlas_height, atlas_stride_pixels)?;
    let mut damage = Vec::with_capacity(fragments.len());
    for &(source_rect, atlas_rect) in fragments {
        if source_rect.width != atlas_rect.width || source_rect.height != atlas_rect.height {
            return Ok(None);
        }
        let offset = source_rect
            .y
            .checked_mul(destination.width)
            .and_then(|row| row.checked_add(source_rect.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let source = pixels.get(offset..).ok_or(GpuSceneError::InvalidLayer)?;
        packer.write_xrgb_at(atlas_rect, source, destination.width)?;
        damage.push(atlas_rect);
    }
    Ok(Some(damage))
}

/// Apply position-only window changes to retained GPU commands.
///
/// Atlas pixels are keyed by size, identity, focus, and content version. A
/// drag changes none of those properties, so rebuilding and comparing the
/// entire atlas would turn every pointer motion into an O(atlas pixels) path.
/// Bindings authenticate the exact retained texture layer before its
/// destination is changed; any topology mismatch fails closed into a full
/// scene rebuild.
pub(crate) fn update_gpu_layer_destinations(
    state: &AppState,
    layers: &mut [GpuSceneLayer],
    wayland_bindings: &[WaylandAtlasBinding],
    console_bindings: &[ConsoleAtlasBinding],
) -> bool {
    let focused_wayland = state.focused_wayland_surface_id;
    // Bindings authenticate the exact retained uncropped texture commands.
    for binding in wayland_bindings {
        let Some(window) = state
            .wayland_windows
            .iter()
            .find(|window| !window.minimized && window.surface_id == binding.surface_id)
        else {
            return false;
        };
        let destination = wayland_window_outer_rect(window);
        if (Some(window.surface_id) == focused_wayland) != binding.focused {
            return false;
        }
        if binding.external_virgl {
            let Some(layer) = layers.get_mut(binding.layer_index) else {
                return false;
            };
            if !update_virgl_layer_destination(window, binding, layer, destination) {
                return false;
            }
            continue;
        }
        if !update_gpu_texture_layer_destination(
            layers,
            binding.layer_index,
            binding.source_rect,
            destination,
        ) {
            return false;
        }
    }

    let focused_session = state.focused_session_handle;
    let console_focus_active = focused_wayland.is_none() && focused_session != 0;
    for binding in console_bindings {
        let Some(window) = state
            .console_windows
            .iter()
            .find(|window| !window.minimized && window.session_handle == binding.session_handle)
        else {
            return false;
        };
        let focused = console_focus_active && window.session_handle == focused_session;
        if binding.focused != focused
            || !update_gpu_texture_layer_destination(
                layers,
                binding.layer_index,
                binding.source_rect,
                window.frame,
            )
        {
            return false;
        }
    }
    true
}

pub(super) fn update_virgl_layer_destination(
    window: &WaylandWindowSnapshot,
    binding: &WaylandAtlasBinding,
    layer: &mut GpuSceneLayer,
    outer: Rect,
) -> bool {
    if (outer.width, outer.height) != binding.outer_size
        || window.server_decoration != binding.server_decoration
        || !matches!(layer.kind, GpuLayerKind::ExternalVirgl { .. })
    {
        return false;
    }
    if binding.server_decoration {
        // Decorations must move with the client, but unchanged geometry can
        // reuse them while video updates just the external texture binding.
        layer.destination == wayland_window_client_rect_for(window, outer)
    } else {
        layer.destination = outer;
        true
    }
}

pub(super) fn update_gpu_texture_layer_destination(
    layers: &mut [GpuSceneLayer],
    layer_index: usize,
    source_rect: Rect,
    destination: Rect,
) -> bool {
    if destination.is_empty()
        || destination.width != source_rect.width
        || destination.height != source_rect.height
    {
        return false;
    }
    let Some(layer) = layers.get_mut(layer_index) else {
        return false;
    };
    let GpuLayerKind::Texture { region } = layer.kind else {
        return false;
    };
    if region.source_rect != source_rect {
        return false;
    }
    layer.destination = destination;
    true
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn update_wayland_gpu_textures_ext(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_width: usize,
    atlas_height: usize,
    atlas_stride_pixels: usize,
    bindings: &mut [WaylandAtlasBinding],
    mut layers: Option<&mut [GpuSceneLayer]>,
    mut virgl_holds: Option<&mut Vec<VirglSurfaceSnapshot>>,
) -> Result<Option<(Vec<Rect>, bool)>, GpuSceneError> {
    let focused = state.focused_wayland_surface_id;
    if bindings.iter().any(|binding| {
        state
            .wayland_windows
            .iter()
            .find(|window| !window.minimized && window.surface_id == binding.surface_id)
            .is_none_or(|window| {
                let outer = wayland_window_outer_rect(window);
                (window.server_decoration && (Some(window.surface_id) == focused) != binding.focused)
                    || (binding.external_virgl != window.virgl_dmabuf.is_some())
                    || if binding.external_virgl {
                        (outer.width, outer.height) != binding.outer_size
                            || (window.width, window.height) != binding.client_size
                    } else {
                        outer.width != binding.source_rect.width
                            || outer.height != binding.source_rect.height
                    }
            })
    }) {
        return Ok(None);
    }

    let mut damage = Vec::new();
    let mut virgl_updated = false;
    for binding in bindings.iter_mut() {
        let Some(index) = state
            .wayland_windows
            .iter()
            .position(|window| !window.minimized && window.surface_id == binding.surface_id)
        else {
            return Ok(None);
        };
        if let Some(window) = state.wayland_windows.get(index) {
            binding.focused = Some(window.surface_id) == focused;
        }
        if state.wayland_windows[index].content_version == binding.content_version {
            continue;
        }
        let pending = state.take_wayland_pending_damage(binding.surface_id);
        let window = &state.wayland_windows[index];
        if binding.external_virgl {
            let (Some(virgl), Some(layers_slice)) =
                (window.virgl_dmabuf.as_ref(), layers.as_deref_mut())
            else {
                return Ok(None);
            };
            let Some(layer) = layers_slice.get_mut(binding.layer_index) else {
                return Ok(None);
            };
            if !matches!(layer.kind, GpuLayerKind::ExternalVirgl { .. }) {
                return Ok(None);
            }
            layer.source_over = window.has_alpha;
            layer.kind = GpuLayerKind::ExternalVirgl {
                region: virgl_external_region(virgl),
            };
            binding.content_version = window.content_version;
            virgl_updated = true;
            continue;
        }
        let client_damage = pending_or_whole_client(window, pending);
        let partial = copy_wayland_damage_to_atlas(
            atlas_pixels,
            atlas_stride_pixels,
            binding.source_rect,
            window,
            client_damage,
            !window.server_decoration,
            binding.focused,
        )?;
        if let Some(partial) = partial {
            damage.push(partial);
        } else if window.server_decoration {
            let client = wayland_window_client_rect_for(
                window,
                Rect {
                    x: 0,
                    y: 0,
                    width: binding.source_rect.width,
                    height: binding.source_rect.height,
                },
            );
            let changed = client_damage.intersect(Rect {
                x: 0,
                y: 0,
                width: window.width.min(client.width),
                height: window.height.min(client.height),
            });
            damage.push(render_wayland_gpu_texture_region_at(
                atlas_pixels,
                atlas_stride_pixels,
                binding.source_rect,
                window,
                binding.focused,
                Rect {
                    x: client.x + changed.x,
                    y: client.y + changed.y,
                    width: changed.width,
                    height: changed.height,
                },
            )?);
        } else {
            let mut packer =
                GpuAtlasPacker::new(atlas_pixels, atlas_width, atlas_height, atlas_stride_pixels)?;
            packer.write_bgra_at(
                binding.source_rect,
                &window.pixels,
                window.stride_pixels,
            )?;
            damage.push(padded_atlas_rect(
                binding.source_rect,
                atlas_width,
                atlas_height,
            )?);
        }
        binding.content_version = window.content_version;
    }
    if virgl_updated {
        if let Some(holds) = virgl_holds.as_deref_mut() {
            holds.clear();
            for binding in bindings.iter().filter(|binding| binding.external_virgl) {
                if let Some(virgl) = state
                    .wayland_windows
                    .iter()
                    .find(|w| !w.minimized && w.surface_id == binding.surface_id)
                    .and_then(|w| w.virgl_dmabuf.clone())
                {
                    holds.push(virgl);
                }
            }
        }
    }
    Ok(Some((damage, virgl_updated)))
}

/// A commit whose damage was already consumed (or never reported) still has to
/// reach the atlas: treat it as damaging the whole client.
pub(super) fn pending_or_whole_client(window: &WaylandWindowSnapshot, pending: Option<Rect>) -> Rect {
    pending.filter(|rect| !rect.is_empty()).unwrap_or(Rect {
        x: 0,
        y: 0,
        width: window.width,
        height: window.height,
    })
}

/// Patch the retained fragments of visible Wayland windows in a cropped scene.
///
/// Returns `None` when the change cannot be expressed as a patch of the
/// retained fragment set (window moved/resized/refocused, or an
/// occlusion-proving window became translucent); the caller then rebuilds.
pub(crate) fn update_cropped_wayland_textures(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    bindings: &mut [CroppedWaylandBinding],
) -> Result<Option<Vec<Rect>>, GpuSceneError> {
    let focused = state.focused_wayland_surface_id;
    if bindings.iter().any(|binding| {
        state
            .wayland_windows
            .iter()
            .find(|window| !window.minimized && window.surface_id == binding.surface_id)
            .is_none_or(|window| {
                wayland_window_outer_rect(window) != binding.outer
                    || (window.server_decoration
                        && (Some(window.surface_id) == focused) != binding.focused)
            })
    }) {
        return Ok(None);
    }
    let mut damage = Vec::new();
    for binding in bindings.iter_mut() {
        let Some(index) = state
            .wayland_windows
            .iter()
            .position(|window| window.surface_id == binding.surface_id)
        else {
            return Ok(None);
        };
        if let Some(window) = state.wayland_windows.get(index) {
            binding.focused = Some(window.surface_id) == focused;
        }
        if state.wayland_windows[index].content_version == binding.content_version {
            continue;
        }
        let pending = state.take_wayland_pending_damage(binding.surface_id);
        let previous_version = binding.content_version;
        let window = &state.wayland_windows[index];
        let client_damage = pending_or_whole_client(window, pending);
        if !copy_wayland_damage_to_fragments(
            atlas_pixels,
            atlas_stride_pixels,
            binding,
            window,
            client_damage,
            &mut damage,
        )? {
            return Ok(None);
        }
        fragments::refresh_opaque_wayland_cache_version(
            &mut state.wayland_opaque_cache,
            &state.wayland_windows[index],
            previous_version,
            binding.opaque_local,
        );
        binding.content_version = state.wayland_windows[index].content_version;
    }
    Ok(Some(damage))
}

/// Patch the retained fragments of visible console windows in a cropped scene.
///
/// Returns `None` when the window moved/resized, changed focus, disappeared, or
/// has an incompatible surface cache; the caller then falls back to a full rebuild.
pub(crate) fn update_cropped_console_textures(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    bindings: &mut [CroppedConsoleBinding],
) -> Result<Option<Vec<Rect>>, GpuSceneError> {
    update_cropped_console_windows_textures(
        state.console_windows.as_mut_slice(),
        state.focused_session_handle,
        state.focused_wayland_surface_id,
        atlas_pixels,
        atlas_stride_pixels,
        bindings,
    )
}

pub(crate) fn update_cropped_console_windows_textures(
    console_windows: &mut [ConsoleWindow],
    focused_session: ConsoleSessionHandle,
    focused_wayland_surface_id: Option<u32>,
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    bindings: &mut [CroppedConsoleBinding],
) -> Result<Option<Vec<Rect>>, GpuSceneError> {
    let console_focus_active = focused_wayland_surface_id.is_none() && focused_session != 0;
    if bindings.iter().any(|binding| {
        console_windows
            .iter()
            .find(|window| !window.minimized && window.session_handle == binding.session_handle)
            .is_none_or(|window| {
                let focused = console_focus_active && window.session_handle == focused_session;
                window.frame != binding.outer || focused != binding.focused
            })
    }) {
        return Ok(None);
    }

    let mut damage = Vec::new();
    for binding in bindings.iter_mut() {
        let Some(window) = console_windows
            .iter_mut()
            .find(|window| !window.minimized && window.session_handle == binding.session_handle)
        else {
            return Ok(None);
        };
        let focused = console_focus_active && window.session_handle == focused_session;
        chrome::rebuild_console_window_surface(window, focused);
        if !window.surface_cache.valid
            || window.surface_cache.width != binding.outer.width
            || window.surface_cache.height != binding.outer.height
        {
            return Ok(None);
        }
        if window.surface_cache.content_version == binding.content_version {
            continue;
        }
        let changed = window.surface_cache.damage_since(binding.content_version);
        for &(source, region) in &binding.fragments {
            if source.width != region.width || source.height != region.height {
                return Ok(None);
            }
            if let Some(patched) = copy_console_damage_to_atlas(
                &window.surface_cache, atlas_pixels, atlas_stride_pixels, source, region,
                changed, focused,
            )? {
                damage.push(patched);
            }
        }
        binding.content_version = window.surface_cache.content_version;
    }
    Ok(Some(damage))
}

pub(super) fn copy_wayland_damage_to_fragments(
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    binding: &CroppedWaylandBinding,
    window: &WaylandWindowSnapshot,
    client_damage: Rect,
    damage: &mut Vec<Rect>,
) -> Result<bool, GpuSceneError> {
    let local_outer = Rect {
        x: 0,
        y: 0,
        width: binding.outer.width,
        height: binding.outer.height,
    };
    let local_client = wayland_window_client_rect_for(window, local_outer);
    let visible = Rect {
        x: 0,
        y: 0,
        width: window.width.min(local_client.width),
        height: window.height.min(local_client.height),
    };
    let changed = client_damage.intersect(visible);
    if changed.is_empty() {
        return Ok(true);
    }
    if window.stride_pixels < visible.width {
        return Ok(false);
    }
    let row_range = |row: usize, x: usize, width: usize| {
        row.checked_mul(window.stride_pixels)
            .and_then(|offset| offset.checked_add(x))
            .and_then(|start| Some(start..start.checked_add(width)?))
    };
    // Only damage intersecting the proven-opaque occlusion subrectangle can
    // invalidate occlusion. Translucent pixels outside `binding.opaque_local`
    // (e.g. CSD rounded corners or drop-shadow borders) never occluded layers
    // below and must not force a full atlas rebuild on every commit.
    let opaque_overlap = changed.intersect(binding.opaque_local);
    if window.has_alpha && !opaque_overlap.is_empty() {
        for row in opaque_overlap.y..opaque_overlap.y + opaque_overlap.height {
            let range = row_range(row, opaque_overlap.x, opaque_overlap.width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let row_pixels = window
                .pixels
                .get(range)
                .ok_or(GpuSceneError::InvalidLayer)?;
            if !crate::simd::all_pixels_opaque_u32(row_pixels) {
                return Ok(false);
            }
        }
    }
    // SSD textures contain the client composited over the chrome pre-fill.
    // A translucent texel outside the opaque interior still needs chrome
    // recomposition, not a raw client copy.
    let mut translucent = false;
    if window.has_alpha && window.server_decoration && opaque_overlap != changed {
        for row in changed.y..changed.y + changed.height {
            let range =
                row_range(row, changed.x, changed.width).ok_or(GpuSceneError::InvalidLayer)?;
            let row_pixels = window
                .pixels
                .get(range)
                .ok_or(GpuSceneError::InvalidLayer)?;
            if !crate::simd::all_pixels_opaque_u32(row_pixels) {
                translucent = true;
                break;
            }
        }
    }
    let changed_outer = Rect {
        x: changed.x + local_client.x,
        y: changed.y + local_client.y,
        width: changed.width,
        height: changed.height,
    };
    for &(source, region) in &binding.fragments {
        let part = source.intersect(changed_outer);
        if part.is_empty() {
            continue;
        }
        let atlas_x = region.x + (part.x - source.x);
        let atlas_y = region.y + (part.y - source.y);
        let atlas_damage = Rect {
            x: atlas_x,
            y: atlas_y,
            width: part.width,
            height: part.height,
        };
        if translucent {
            damage.push(render_wayland_gpu_texture_fragment_at(
                atlas_pixels,
                atlas_stride_pixels,
                atlas_damage,
                part,
                window,
                binding.focused,
            )?);
            continue;
        }
        for row in 0..part.height {
            let client_y = part.y - local_client.y + row;
            let client_x = part.x - local_client.x;
            let range = row_range(client_y, client_x, part.width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let source_row = window
                .pixels
                .get(range)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_start = (atlas_y + row)
                .checked_mul(atlas_stride_pixels)
                .and_then(|offset| offset.checked_add(atlas_x))
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_end = destination_start
                .checked_add(part.width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let destination_row = atlas_pixels
                .get_mut(destination_start..destination_end)
                .ok_or(GpuSceneError::InvalidLayer)?;
            crate::simd::copy_u32s(source_row, destination_row);
        }
        if window.server_decoration {
            // Client rectangles can touch rounded bottom corners; restore the
            // same coverage as a complete raster instead of making them opaque.
            apply_atlas_window_fragment_alpha(
                atlas_pixels,
                atlas_stride_pixels,
                atlas_damage,
                part,
                local_outer.width,
                local_outer.height,
                binding.focused,
                true,
            )?;
        }
        damage.push(atlas_damage);
    }
    Ok(true)
}

pub(crate) fn update_console_gpu_textures(
    state: &mut AppState,
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    bindings: &mut [ConsoleAtlasBinding],
) -> Result<Option<Vec<Rect>>, GpuSceneError> {
    let focused_session = state.focused_session_handle;
    let console_focus_active = state.focused_wayland_surface_id.is_none() && focused_session != 0;
    let mut damage = Vec::new();

    for binding in bindings.iter_mut() {
        let Some(window) = state
            .console_windows
            .iter_mut()
            .find(|window| !window.minimized && window.session_handle == binding.session_handle)
        else {
            return Ok(None);
        };
        let focused = console_focus_active && window.session_handle == focused_session;
        if !update_console_gpu_texture(
            window,
            focused,
            atlas_pixels,
            atlas_stride_pixels,
            std::slice::from_mut(binding),
            &mut 0,
            &mut damage,
        )? {
            return Ok(None);
        }
    }
    Ok(Some(damage))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_console_gpu_texture(
    window: &mut ConsoleWindow,
    focused: bool,
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    bindings: &mut [ConsoleAtlasBinding],
    binding_index: &mut usize,
    damage: &mut Vec<Rect>,
) -> Result<bool, GpuSceneError> {
    let Some(binding) = bindings.get_mut(*binding_index) else {
        return Ok(false);
    };
    *binding_index += 1;
    if binding.session_handle != window.session_handle || binding.focused != focused {
        return Ok(false);
    }

    chrome::rebuild_console_window_surface(window, focused);
    if !window.surface_cache.valid
        || window.surface_cache.width != binding.source_rect.width
        || window.surface_cache.height != binding.source_rect.height
    {
        return Ok(false);
    }
    if window.surface_cache.content_version == binding.content_version {
        return Ok(true);
    }

    let changed = window.surface_cache.damage_since(binding.content_version);
    let source = Rect { x: 0, y: 0, ..binding.source_rect };
    if let Some(patched) = copy_console_damage_to_atlas(
        &window.surface_cache, atlas_pixels, atlas_stride_pixels, source, binding.source_rect,
        changed, focused,
    )? {
        damage.push(patched);
    }
    binding.content_version = window.surface_cache.content_version;
    Ok(true)
}

pub(super) fn copy_console_damage_to_atlas(
    cache: &crate::app::WindowSurfaceCache,
    atlas: &mut [u32],
    stride: usize,
    source: Rect,
    region: Rect,
    changed: Rect,
    focused: bool,
) -> Result<Option<Rect>, GpuSceneError> {
    let patch = source.intersect(changed);
    if patch.is_empty() {
        return Ok(None);
    }
    let dst = Rect {
        x: region.x + (patch.x - source.x),
        y: region.y + (patch.y - source.y),
        ..patch
    };
    for row in 0..patch.height {
        let start = (patch.y + row)
            .checked_mul(cache.width)
            .and_then(|offset| offset.checked_add(patch.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let end = start.checked_add(patch.width).ok_or(GpuSceneError::InvalidLayer)?;
        let dst_start = (dst.y + row)
            .checked_mul(stride)
            .and_then(|offset| offset.checked_add(dst.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let dst_end = dst_start.checked_add(dst.width).ok_or(GpuSceneError::InvalidLayer)?;
        atlas.get_mut(dst_start..dst_end).ok_or(GpuSceneError::InvalidLayer)?
            .copy_from_slice(cache.pixels.get(start..end).ok_or(GpuSceneError::InvalidLayer)?);
    }
    apply_atlas_window_fragment_alpha(
        atlas, stride, dst, patch, cache.width, cache.height, focused, false,
    )?;
    Ok(Some(dst))
}

#[cfg(test)]
pub(super) fn copy_opaque_wayland_damage_to_atlas(
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    source_rect: Rect,
    window: &WaylandWindowSnapshot,
) -> Result<Option<Rect>, GpuSceneError> {
    copy_wayland_damage_to_atlas(
        atlas_pixels,
        atlas_stride_pixels,
        source_rect,
        window,
        window.damage,
        false,
        false,
    )
}

pub(super) fn copy_wayland_damage_to_atlas(
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    source_rect: Rect,
    window: &WaylandWindowSnapshot,
    client_damage: Rect,
    allow_translucent: bool,
    focused: bool,
) -> Result<Option<Rect>, GpuSceneError> {
    let local_outer = Rect {
        x: 0,
        y: 0,
        width: source_rect.width,
        height: source_rect.height,
    };
    let local_client = wayland_window_client_rect_for(window, local_outer);
    let visible = Rect {
        x: 0,
        y: 0,
        width: window.width.min(local_client.width),
        height: window.height.min(local_client.height),
    };
    let changed = client_damage.intersect(visible);
    if changed.is_empty() {
        return Ok(Some(Rect::empty()));
    }
    if window.stride_pixels < visible.width {
        return Ok(None);
    }
    if window.has_alpha && (window.server_decoration || !allow_translucent) {
        for row in changed.y..changed.y + changed.height {
            let start = row
                .checked_mul(window.stride_pixels)
                .and_then(|offset| offset.checked_add(changed.x))
                .ok_or(GpuSceneError::InvalidLayer)?;
            let end = start
                .checked_add(changed.width)
                .ok_or(GpuSceneError::InvalidLayer)?;
            let row_pixels = window
                .pixels
                .get(start..end)
                .ok_or(GpuSceneError::InvalidLayer)?;
            if !crate::simd::all_pixels_opaque_u32(row_pixels) {
                return Ok(None);
            }
        }
    }
    let atlas_damage = Rect {
        x: source_rect
            .x
            .checked_add(local_client.x)
            .and_then(|value| value.checked_add(changed.x))
            .ok_or(GpuSceneError::InvalidLayer)?,
        y: source_rect
            .y
            .checked_add(local_client.y)
            .and_then(|value| value.checked_add(changed.y))
            .ok_or(GpuSceneError::InvalidLayer)?,
        width: changed.width,
        height: changed.height,
    };
    for row in 0..changed.height {
        let source_start = (changed.y + row)
            .checked_mul(window.stride_pixels)
            .and_then(|offset| offset.checked_add(changed.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let source_end = source_start
            .checked_add(changed.width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let destination_start = (atlas_damage.y + row)
            .checked_mul(atlas_stride_pixels)
            .and_then(|offset| offset.checked_add(atlas_damage.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let destination_end = destination_start
            .checked_add(changed.width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        atlas_pixels
            .get_mut(destination_start..destination_end)
            .ok_or(GpuSceneError::InvalidLayer)?
            .copy_from_slice(
                window
                    .pixels
                    .get(source_start..source_end)
                    .ok_or(GpuSceneError::InvalidLayer)?,
            );
    }
    if window.server_decoration {
        apply_atlas_window_fragment_alpha(
            atlas_pixels,
            atlas_stride_pixels,
            atlas_damage,
            Rect {
                x: local_client.x + changed.x,
                y: local_client.y + changed.y,
                width: changed.width,
                height: changed.height,
            },
            local_outer.width,
            local_outer.height,
            focused,
            true,
        )?;
    }
    Ok(Some(atlas_damage))
}

pub(super) fn padded_atlas_rect(
    rect: Rect,
    atlas_width: usize,
    atlas_height: usize,
) -> Result<Rect, GpuSceneError> {
    let x = rect.x.checked_sub(1).ok_or(GpuSceneError::InvalidLayer)?;
    let y = rect.y.checked_sub(1).ok_or(GpuSceneError::InvalidLayer)?;
    let right = rect
        .x
        .checked_add(rect.width)
        .and_then(|value| value.checked_add(1))
        .ok_or(GpuSceneError::InvalidLayer)?;
    let bottom = rect
        .y
        .checked_add(rect.height)
        .and_then(|value| value.checked_add(1))
        .ok_or(GpuSceneError::InvalidLayer)?;
    if right > atlas_width || bottom > atlas_height {
        return Err(GpuSceneError::InvalidLayer);
    }
    Ok(Rect {
        x,
        y,
        width: right - x,
        height: bottom - y,
    })
}
