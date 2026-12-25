//! GPU cursor/dock texture rasterization and Wayland layer composition helpers.
//!
//! - **Owner:** `uiserver::render` owns cursor and dock texture rendering plus
//!   alpha-compositing Wayland client buffers into atlas texture regions.
//! - **Boundary:** Client buffer dimensions, strides, and clip rectangles are
//!   bounds-checked before every blend or copy.
//! - **Lifecycle:** Rasterize cursor/dock sprites into atlas slots and paint
//!   Wayland window regions/fragments with premultiplied alpha.
//! - **Concurrency:** Single-threaded UI owner; pixel blends use `crate::simd`.
//! - **Failure:** Invalid layer bounds return `GpuSceneError::InvalidLayer`.
//! - **Forbidden:** No unchecked client buffer indexing or stride overflow.
//! - **Evidence:** `gpu-frame-lifecycle` and `render::tests`.

use super::*;

pub(crate) fn update_gpu_cursor_texture(
    atlas_pixels: &mut [u32],
    atlas_stride_pixels: usize,
    source_rect: Rect,
    motion: CursorMotion,
) -> Result<(), GpuSceneError> {
    if source_rect.width != CURSOR_TEXTURE_SIZE
        || source_rect.height != CURSOR_TEXTURE_SIZE
        || atlas_stride_pixels < source_rect.x.saturating_add(source_rect.width)
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    let start = source_rect
        .y
        .checked_mul(atlas_stride_pixels)
        .and_then(|offset| offset.checked_add(source_rect.x))
        .ok_or(GpuSceneError::InvalidLayer)?;
    let length = (CURSOR_TEXTURE_SIZE - 1)
        .checked_mul(atlas_stride_pixels)
        .and_then(|prefix| prefix.checked_add(CURSOR_TEXTURE_SIZE))
        .ok_or(GpuSceneError::InvalidLayer)?;
    let end = start.checked_add(length).ok_or(GpuSceneError::InvalidLayer)?;
    let pixels = atlas_pixels
        .get_mut(start..end)
        .ok_or(GpuSceneError::InvalidLayer)?;
    if !render_cursor_bgra_strided(pixels, atlas_stride_pixels, motion) {
        return Err(GpuSceneError::InvalidLayer);
    }
    Ok(())
}

pub(super) fn gpu_cursor_layer_for_bounds(
    atlas: GpuTextureCapability,
    source_rect: Rect,
    cursor_x: u32,
    cursor_y: u32,
    output_width: u32,
    output_height: u32,
    local_bounds: Rect,
) -> Option<GpuSceneLayer> {
    let full_local = Rect {
        x: 0,
        y: 0,
        width: source_rect.width,
        height: source_rect.height,
    };
    let tight = local_bounds.intersect(full_local);
    if tight.is_empty() {
        return None;
    }
    // Expand by 1 px inside the cursor atlas region as a safety margin for
    // UV quantization and any linear-filtering halo. The padded texels lie
    // inside the cleared CURSOR_TEXTURE_SIZE region and remain transparent.
    let local_x = tight.x.saturating_sub(1);
    let local_y = tight.y.saturating_sub(1);
    let local_right = tight
        .x
        .checked_add(tight.width)?
        .saturating_add(1)
        .min(full_local.width);
    let local_bottom = tight
        .y
        .checked_add(tight.height)?
        .saturating_add(1)
        .min(full_local.height);
    if local_x >= local_right || local_y >= local_bottom {
        return None;
    }
    let radius = CURSOR_VISUAL_RADIUS as i64;
    let origin_x = i64::from(cursor_x) - radius;
    let origin_y = i64::from(cursor_y) - radius;
    let left = origin_x.checked_add(i64::try_from(local_x).ok()?)?;
    let top = origin_y.checked_add(i64::try_from(local_y).ok()?)?;
    let right = origin_x.checked_add(i64::try_from(local_right).ok()?)?;
    let bottom = origin_y.checked_add(i64::try_from(local_bottom).ok()?)?;
    let visible_left = left.max(0);
    let visible_top = top.max(0);
    let visible_right = right.min(i64::from(output_width));
    let visible_bottom = bottom.min(i64::from(output_height));
    if visible_left >= visible_right || visible_top >= visible_bottom {
        return None;
    }
    let source = Rect {
        x: source_rect
            .x
            .checked_add(local_x)?
            .checked_add(usize::try_from(visible_left - left).ok()?)?,
        y: source_rect
            .y
            .checked_add(local_y)?
            .checked_add(usize::try_from(visible_top - top).ok()?)?,
        width: usize::try_from(visible_right - visible_left).ok()?,
        height: usize::try_from(visible_bottom - visible_top).ok()?,
    };
    Some(GpuSceneLayer {
        destination: Rect {
            x: usize::try_from(visible_left).ok()?,
            y: usize::try_from(visible_top).ok()?,
            width: source.width,
            height: source.height,
        },
        opacity: u8::MAX,
        source_over: true,
        transform: GpuLayerTransform::flat(),
        kind: GpuLayerKind::Texture {
            region: GpuTextureRegion {
                atlas,
                source_rect: source,
            },
        },
    })
}

pub(crate) fn gpu_cursor_layer(
    atlas: GpuTextureCapability,
    source_rect: Rect,
    cursor_x: u32,
    cursor_y: u32,
    output_width: u32,
    output_height: u32,
    motion: CursorMotion,
) -> Option<GpuSceneLayer> {
    let bounds = cursor_raster_bounds(motion);
    gpu_cursor_layer_for_bounds(
        atlas,
        source_rect,
        cursor_x,
        cursor_y,
        output_width,
        output_height,
        bounds,
    )
}

pub(super) fn render_dock_gpu_texture(state: &AppState) -> Result<(Rect, Vec<u32>), GpuSceneError> {
    let destination =
        taskbar_dirty_rect(state.surface.width, state.surface.height).intersect(Rect {
            x: 0,
            y: 0,
            width: state.surface.width as usize,
            height: state.surface.height as usize,
        });
    if destination.is_empty() {
        return Ok((destination, Vec::new()));
    }
    let pixel_count = destination
        .width
        .checked_mul(destination.height)
        .ok_or(GpuSceneError::InvalidLayer)?;
    let mut pixels = vec![0_u32; pixel_count];
    for row in 0..destination.height {
        let source_start = (destination.y + row)
            .checked_mul(state.desktop_cache.width)
            .and_then(|offset| offset.checked_add(destination.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let source_end = source_start
            .checked_add(destination.width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let destination_start = row * destination.width;
        pixels[destination_start..destination_start + destination.width].copy_from_slice(
            state
                .desktop_cache
                .pixels
                .get(source_start..source_end)
                .ok_or(GpuSceneError::InvalidLayer)?,
        );
    }
    {
        let mut canvas = SurfaceCanvas::new(
            pixels.as_mut_slice(),
            destination.width as u32,
            destination.height as u32,
            destination.width,
        );
        for (index, window) in state.console_windows.iter().enumerate() {
            let rect = taskbar_slot_rect(state.surface.width, state.surface.height, index);
            chrome::draw_dock_slot(
                &mut canvas,
                Rect {
                    x: rect.x.saturating_sub(destination.x),
                    y: rect.y.saturating_sub(destination.y),
                    width: rect.width,
                    height: rect.height,
                },
                window.title.as_str(),
                !window.minimized && window.session_handle == state.focused_session_handle,
                window.minimized,
            );
        }
        for (index, window) in state
            .wayland_windows
            .iter()
            .filter(|window| window.has_taskbar_slot())
            .enumerate()
        {
            let rect = taskbar_slot_rect(
                state.surface.width,
                state.surface.height,
                state.console_windows.len().saturating_add(index),
            );
            chrome::draw_dock_slot(
                &mut canvas,
                Rect {
                    x: rect.x.saturating_sub(destination.x),
                    y: rect.y.saturating_sub(destination.y),
                    width: rect.width,
                    height: rect.height,
                },
                if window.title.is_empty() {
                    "Wayland App"
                } else {
                    window.title.as_str()
                },
                !window.minimized && Some(window.surface_id) == state.focused_wayland_surface_id,
                window.minimized,
            );
        }
    }
    Ok((destination, pixels))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn push_xrgb_gpu_layer(
    packer: &mut GpuAtlasPacker<'_>,
    layers: &mut Vec<GpuSceneLayer>,
    atlas: GpuTextureCapability,
    pixels: &[u32],
    width: usize,
    height: usize,
    stride_pixels: usize,
    destination: Rect,
    source_over: bool,
) -> Result<Rect, GpuSceneError> {
    if destination.width == 0
        || destination.height == 0
        || destination.width != width
        || destination.height != height
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    let source_rect = packer.place_xrgb(pixels, width, height, stride_pixels)?;
    layers.push(GpuSceneLayer {
        destination,
        opacity: u8::MAX,
        source_over,
        transform: GpuLayerTransform::flat(),
        kind: GpuLayerKind::Texture {
            region: GpuTextureRegion { atlas, source_rect },
        },
    });
    Ok(source_rect)
}

/// Make the title band and rounded corners of a window texture region in the
/// atlas translucent. The region must have just been written in full with
/// opaque pixels; the pass premultiplies in place, so it never runs twice.
pub(super) fn apply_atlas_window_alpha(
    atlas_pixels: &mut [u32],
    stride_pixels: usize,
    region: Rect,
    focused: bool,
) -> Result<(), GpuSceneError> {
    apply_atlas_window_fragment_alpha(
        atlas_pixels,
        stride_pixels,
        region,
        Rect {
            x: 0,
            y: 0,
            width: region.width,
            height: region.height,
        },
        region.width,
        region.height,
        focused,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_atlas_window_fragment_alpha(
    atlas_pixels: &mut [u32],
    stride_pixels: usize,
    region: Rect,
    source: Rect,
    window_width: usize,
    window_height: usize,
    focused: bool,
    alpha_is_opaque: bool,
) -> Result<(), GpuSceneError> {
    if region.width != source.width
        || region.height != source.height
        || region
            .x
            .checked_add(region.width)
            .is_none_or(|right| right > stride_pixels)
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    let start = region
        .y
        .checked_mul(stride_pixels)
        .and_then(|offset| offset.checked_add(region.x))
        .ok_or(GpuSceneError::InvalidLayer)?;
    let end = region
        .height
        .checked_sub(1)
        .and_then(|rows| rows.checked_mul(stride_pixels))
        .and_then(|prefix| prefix.checked_add(region.width))
        .and_then(|length| start.checked_add(length))
        .ok_or(GpuSceneError::InvalidLayer)?;
    let pixels = atlas_pixels
        .get_mut(start..end)
        .ok_or(GpuSceneError::InvalidLayer)?;
    if !chrome::apply_window_texture_alpha_region(
        pixels,
        stride_pixels,
        window_width,
        window_height,
        source,
        focused,
        alpha_is_opaque,
    ) {
        return Err(GpuSceneError::InvalidLayer);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn push_console_gpu_layer(
    packer: &mut GpuAtlasPacker<'_>,
    layers: &mut Vec<GpuSceneLayer>,
    atlas: GpuTextureCapability,
    window: &mut ConsoleWindow,
    focused: bool,
) -> Result<Option<Rect>, GpuSceneError> {
    chrome::rebuild_console_window_surface(window, focused);
    if !window.surface_cache.valid {
        return Ok(None);
    }
    let source_rect = push_xrgb_gpu_layer(
        packer,
        layers,
        atlas,
        window.surface_cache.pixels.as_slice(),
        window.surface_cache.width,
        window.surface_cache.height,
        window.surface_cache.width,
        window.frame,
        true,
    )?;
    let (atlas_pixels, stride) = packer.pixels_mut();
    apply_atlas_window_alpha(atlas_pixels, stride, source_rect, focused)?;
    Ok(Some(source_rect))
}

#[cfg(test)]
pub(super) fn push_wayland_gpu_layer(
    packer: &mut GpuAtlasPacker<'_>,
    layers: &mut Vec<GpuSceneLayer>,
    atlas: GpuTextureCapability,
    window: &WaylandWindowSnapshot,
    focused: bool,
) -> Result<Option<Rect>, GpuSceneError> {
    let outer = wayland_window_outer_rect(window);
    if outer.is_empty() {
        return Ok(None);
    }
    let source_rect = packer.reserve(outer.width, outer.height)?;
    if window.server_decoration {
        let (atlas_pixels, stride) = packer.pixels_mut();
        render_wayland_gpu_texture_at(atlas_pixels, stride, source_rect, window, focused)?;
    } else {
        packer.write_bgra_at(source_rect, &window.pixels, window.stride_pixels)?;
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
    Ok(Some(source_rect))
}

#[cfg(test)]
pub(super) fn render_wayland_gpu_texture(
    window: &WaylandWindowSnapshot,
    focused: bool,
) -> Result<Vec<u32>, GpuSceneError> {
    let outer = wayland_window_outer_rect(window);
    if outer.is_empty() {
        return Err(GpuSceneError::InvalidLayer);
    }
    if !window.server_decoration {
        let mut pixels = Vec::with_capacity(outer.width.saturating_mul(outer.height));
        for y in 0..outer.height {
            let start = y
                .checked_mul(window.stride_pixels)
                .ok_or(GpuSceneError::InvalidLayer)?;
            pixels.extend_from_slice(
                window
                    .pixels
                    .get(start..start + outer.width)
                    .ok_or(GpuSceneError::InvalidLayer)?,
            );
        }
        return Ok(pixels);
    }
    let pixel_count = outer
        .width
        .checked_mul(outer.height)
        .ok_or(GpuSceneError::InvalidLayer)?;
    let mut pixels = vec![0_u32; pixel_count];
    paint_wayland_gpu_texture(&mut pixels, outer.width, window, focused)?;
    Ok(pixels)
}

/// Repaint a server-decorated texture directly into its retained atlas slot.
/// Every slot has a padding row below it, so a suffix starting at its first
/// texel contains complete canvas strides even when its x origin is nonzero.
/// Canvas clipping keeps those extra stride pixels and neighbouring slots intact.
pub(super) fn render_wayland_gpu_texture_at(
    atlas_pixels: &mut [u32],
    stride: usize,
    region: Rect,
    window: &WaylandWindowSnapshot,
    focused: bool,
) -> Result<(), GpuSceneError> {
    render_wayland_gpu_texture_region_at(
        atlas_pixels,
        stride,
        region,
        window,
        focused,
        Rect {
            x: 0,
            y: 0,
            width: region.width,
            height: region.height,
        },
    )
    .map(|_| ())
}

pub(super) fn render_wayland_gpu_texture_region_at(
    atlas_pixels: &mut [u32],
    stride: usize,
    region: Rect,
    window: &WaylandWindowSnapshot,
    focused: bool,
    local_damage: Rect,
) -> Result<Rect, GpuSceneError> {
    let outer = wayland_window_outer_rect(window);
    if !window.server_decoration
        || region.width != outer.width
        || region.height != outer.height
        || region
            .x
            .checked_add(region.width)
            .is_none_or(|right| right > stride)
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    let changed = local_damage.intersect(Rect {
        x: 0,
        y: 0,
        width: outer.width,
        height: outer.height,
    });
    if changed.is_empty() {
        return Ok(Rect::empty());
    }
    let atlas_damage = Rect {
        x: region.x.checked_add(changed.x).ok_or(GpuSceneError::InvalidLayer)?,
        y: region.y.checked_add(changed.y).ok_or(GpuSceneError::InvalidLayer)?,
        width: changed.width,
        height: changed.height,
    };
    render_wayland_gpu_texture_fragment_at(
        atlas_pixels,
        stride,
        atlas_damage,
        changed,
        window,
        focused,
    )
}

pub(super) fn render_wayland_gpu_texture_fragment_at(
    atlas_pixels: &mut [u32],
    stride: usize,
    region: Rect,
    source: Rect,
    window: &WaylandWindowSnapshot,
    focused: bool,
) -> Result<Rect, GpuSceneError> {
    let outer = wayland_window_outer_rect(window);
    if !window.server_decoration
        || region.width != source.width
        || region.height != source.height
        || source
            .x
            .checked_add(source.width)
            .is_none_or(|right| right > outer.width)
        || source
            .y
            .checked_add(source.height)
            .is_none_or(|bottom| bottom > outer.height)
        || region
            .x
            .checked_add(region.width)
            .is_none_or(|right| right > stride)
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    if source.is_empty() {
        return Ok(Rect::empty());
    }
    let required = region
        .y
        .checked_add(region.height)
        .and_then(|rows| rows.checked_sub(1))
        .and_then(|last_row| last_row.checked_mul(stride))
        .and_then(|offset| offset.checked_add(region.x))
        .and_then(|start| start.checked_add(region.width))
        .ok_or(GpuSceneError::InvalidLayer)?;
    if required > atlas_pixels.len() {
        return Err(GpuSceneError::InvalidLayer);
    }
    let local_outer = Rect {
        x: 0,
        y: 0,
        width: outer.width,
        height: outer.height,
    };
    let local_client = wayland_window_client_rect_for(window, local_outer);
    {
        let mut canvas = SurfaceCanvas::with_fragment_target(
            atlas_pixels,
            outer.width as u32,
            outer.height as u32,
            stride,
            source,
            region.x,
            region.y,
        );
        canvas.fill_rect(local_outer, 0);
        let title = if window.title.is_empty() {
            "Wayland App"
        } else {
            window.title.as_str()
        };
        chrome::paint_window_chrome(&mut canvas, local_outer, local_client, title, focused);
        let width = window.width.min(local_client.width);
        let height = window.height.min(local_client.height);
        if width > 0 && height > 0 && !window.pixels.is_empty() {
            if window.stride_pixels < width {
                return Err(GpuSceneError::InvalidLayer);
            }
            canvas.draw_surface_premultiplied(
                window.pixels.as_slice(),
                width,
                height,
                window.stride_pixels,
                local_client.x,
                local_client.y,
            );
        }
    }
    apply_atlas_window_fragment_alpha(
        atlas_pixels,
        stride,
        region,
        source,
        outer.width,
        outer.height,
        focused,
        false,
    )?;
    Ok(region)
}

#[cfg(test)]
pub(super) fn paint_wayland_gpu_texture(
    pixels: &mut [u32],
    stride: usize,
    window: &WaylandWindowSnapshot,
    focused: bool,
) -> Result<(), GpuSceneError> {
    let outer = wayland_window_outer_rect(window);
    paint_wayland_gpu_texture_region(
        pixels,
        stride,
        window,
        focused,
        Rect {
            x: 0,
            y: 0,
            width: outer.width,
            height: outer.height,
        },
    )
}

#[cfg(test)]
pub(super) fn paint_wayland_gpu_texture_region(
    pixels: &mut [u32],
    stride: usize,
    window: &WaylandWindowSnapshot,
    focused: bool,
    clip: Rect,
) -> Result<(), GpuSceneError> {
    let outer = wayland_window_outer_rect(window);
    if outer.is_empty()
        || !window.server_decoration
        || stride < outer.width
        || outer
            .height
            .checked_mul(stride)
            .is_none_or(|required| required > pixels.len())
    {
        return Err(GpuSceneError::InvalidLayer);
    }
    let local_outer = Rect {
        x: 0,
        y: 0,
        width: outer.width,
        height: outer.height,
    };
    let local_client = wayland_window_client_rect_for(window, local_outer);
    {
        let mut canvas = SurfaceCanvas::with_clip(
            pixels,
            outer.width as u32,
            outer.height as u32,
            stride,
            clip,
        );
        // Full-window rendering previously started with a zeroed Vec. Retained
        // atlas pixels must start with the same backdrop for transparent corners
        // and alpha-blended chrome, regardless of the previous contents.
        canvas.fill_rect(local_outer, 0);
        let title = if window.title.is_empty() {
            "Wayland App"
        } else {
            window.title.as_str()
        };
        chrome::paint_window_chrome(&mut canvas, local_outer, local_client, title, focused);
    }
    composite_wayland_client(pixels, stride, local_client, window, clip)
}

#[cfg(test)]
pub(super) fn composite_wayland_client(
    destination: &mut [u32],
    destination_stride: usize,
    destination_rect: Rect,
    window: &WaylandWindowSnapshot,
    clip: Rect,
) -> Result<(), GpuSceneError> {
    let width = window.width.min(destination_rect.width);
    let height = window.height.min(destination_rect.height);
    if width == 0 || height == 0 {
        return Ok(());
    }
    if window.stride_pixels < width {
        return Err(GpuSceneError::InvalidLayer);
    }
    let changed = Rect {
        width,
        height,
        ..destination_rect
    }.intersect(clip);
    if changed.is_empty() {
        return Ok(());
    }
    let source_x = changed.x - destination_rect.x;
    let source_y = changed.y - destination_rect.y;
    for row in 0..changed.height {
        let source_start = (source_y + row)
            .checked_mul(window.stride_pixels)
            .and_then(|offset| offset.checked_add(source_x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let source_end = source_start
            .checked_add(changed.width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let destination_start = (changed.y + row)
            .checked_mul(destination_stride)
            .and_then(|offset| offset.checked_add(changed.x))
            .ok_or(GpuSceneError::InvalidLayer)?;
        let destination_end = destination_start
            .checked_add(changed.width)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let source = window
            .pixels
            .get(source_start..source_end)
            .ok_or(GpuSceneError::InvalidLayer)?;
        let destination = destination
            .get_mut(destination_start..destination_end)
            .ok_or(GpuSceneError::InvalidLayer)?;
        crate::simd::blend_premultiplied_bgr(source, destination);
    }
    Ok(())
}
