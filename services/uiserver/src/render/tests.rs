use std::sync::Arc;

use super::{
    GpuAtlasPacker, GpuLayerKind, GpuLayerTransform, GpuSceneLayer, GpuTextureCapability,
    GpuTextureRegion, Rect, WaylandWindowSnapshot, copy_opaque_wayland_damage_to_atlas,
    copy_wayland_damage_to_atlas, push_console_gpu_layer, push_wayland_gpu_layer,
    reset_desktop_pixels, update_gpu_texture_layer_destination, wayland_window_client_rect,
    wayland_window_outer_rect,
};

#[test]
fn clock_patch_preserves_fragment_padding_and_unaffected_pixels() {
    use super::{AtlasRegionEntry, AtlasRegionKind, patch_desktop_fragment};
    let cache = crate::app::DesktopSurfaceCache {
        width: 8,
        height: 8,
        pixels: (0..64).collect(),
        ..Default::default()
    };
    let entry = AtlasRegionEntry {
        atlas_rect: Rect { x: 2, y: 1, width: 4, height: 4 },
        source_rect: Rect { x: 3, y: 2, width: 4, height: 4 },
        kind: AtlasRegionKind::Desktop,
        content_version: 1,
    };
    let clock = Rect { x: 1, y: 4, width: 4, height: 3 };
    let mut atlas = vec![0x1234_5678; 80];
    assert_eq!(patch_desktop_fragment(&cache, &mut atlas, 10, &entry, clock).unwrap(),
        Some(Rect { x: 2, y: 3, width: 2, height: 2 }));
    let mut expected = vec![0x1234_5678; 80];
    expected[32..34].copy_from_slice(&[0xff00_0023, 0xff00_0024]);
    expected[42..44].copy_from_slice(&[0xff00_002b, 0xff00_002c]);
    assert_eq!(atlas, expected);
    // All source colors are XRGB (alpha byte 0), while retained atlas
    // texels are opaque. Reapplying an unchanged clock must report no damage.
    assert_eq!(patch_desktop_fragment(&cache, &mut atlas, 10, &entry, clock).unwrap(), None);
    assert_eq!(atlas, expected);
}

#[test]
fn shell_echo_updates_retained_atlas_without_dragging_the_window() {
    use crate::app::{ConsoleWindow, VisualUpdate};
    let frame = Rect {
        x: 40,
        y: 60,
        width: 320,
        height: 180,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), frame, 1);
    window.output_cache.extend_from_slice(b"prompt> ");
    super::chrome::rebuild_console_window_surface(&mut window, true);
    let mut atlas = window.surface_cache.pixels.clone();
    let before = atlas.clone();
    let source_rect = Rect {
        x: 0,
        y: 0,
        width: frame.width,
        height: frame.height,
    };
    let mut bindings = [super::ConsoleAtlasBinding {
        session_handle: 7,
        content_version: window.surface_cache.content_version,
        source_rect,
        layer_index: 0,
        focused: true,
    }];

    window.output_cache.push(b'a');
    window.terminal_dirty = true;
    window.invalidate_surface();
    let mut update = VisualUpdate::default();
    update.add_partial_rect(super::console_window_dirty_rect(frame));
    let mut damage = Vec::new();
    if update.scene_dirty() {
        assert!(
            super::update_console_gpu_texture(
                &mut window,
                true,
                &mut atlas,
                frame.width,
                &mut bindings,
                &mut 0,
                &mut damage,
            )
            .unwrap()
        );
    }
    assert_eq!(window.frame, frame, "echo must not depend on window motion");
    assert_eq!(damage, vec![source_rect]);
    assert_ne!(atlas, before, "new glyph must reach the retained GPU atlas");
}

fn snapshot(pixels: Vec<u32>, damage: Rect) -> WaylandWindowSnapshot {
    WaylandWindowSnapshot {
        surface_id: 7,
        title: String::from("damage-test"),
        frame: Rect {
            x: 20,
            y: 30,
            width: 4,
            height: 3,
        },
        minimized: false,
        server_decoration: true,
        drag_icon: false,
        popup: false,
        parent_surface_id: None,
        content_version: 2,
        damage,
        pixels: Arc::new(pixels),
        virgl_dmabuf: None,
        has_alpha: true,
        width: 4,
        height: 3,
        stride_pixels: 4,
    }
}

#[test]
fn decorated_virgl_frame_reuses_geometry_until_the_window_moves() {
    let window = snapshot(Vec::new(), Rect::empty());
    let outer = wayland_window_outer_rect(&window);
    let client = super::wayland_window_client_rect_for(&window, outer);
    assert_ne!(client, outer);
    let binding = super::WaylandAtlasBinding {
        surface_id: window.surface_id,
        content_version: window.content_version,
        source_rect: Rect::empty(),
        outer_size: (outer.width, outer.height),
        client_size: (window.width, window.height),
        layer_index: 0,
        focused: true,
        external_virgl: true,
        server_decoration: true,
    };
    let mut layer = GpuSceneLayer {
        destination: client,
        opacity: u8::MAX,
        source_over: true,
        transform: GpuLayerTransform::flat(),
        kind: GpuLayerKind::ExternalVirgl {
            region: super::GpuExternalVirglRegion {
                token: 1,
                generation: 1,
                width: 4,
                height: 3,
                stride_bytes: 16,
                pixel_format: driver_domain_protocol::DVM_GPU_PIXEL_FORMAT_BGRA8888,
                source_rect: Rect { x: 0, y: 0, width: 4, height: 3 },
            },
        },
    };
    assert!(super::update_virgl_layer_destination(&window, &binding, &mut layer, outer));
    let moved = Rect { x: outer.x + 1, ..outer };
    assert!(!super::update_virgl_layer_destination(&window, &binding, &mut layer, moved));
    assert_eq!(layer.destination, client);
}

#[test]
fn opaque_wayland_update_copies_only_authenticated_damage() {
    let window = snapshot(
        (0..12).map(|index| 0xff00_0000 | index as u32).collect(),
        Rect {
            x: 1,
            y: 1,
            width: 2,
            height: 1,
        },
    );
    let outer = wayland_window_outer_rect(&window);
    let source_rect = Rect {
        x: 8,
        y: 8,
        width: outer.width,
        height: outer.height,
    };
    let local_client = wayland_window_client_rect(Rect {
        x: 0,
        y: 0,
        width: outer.width,
        height: outer.height,
    });
    let stride = 128;
    let mut atlas = vec![0x1122_3344; stride * 128];
    let before = atlas.clone();
    let damage =
        copy_opaque_wayland_damage_to_atlas(atlas.as_mut_slice(), stride, source_rect, &window)
            .expect("valid damage")
            .expect("opaque damage uses the partial path");
    assert_eq!(
        damage,
        Rect {
            x: source_rect.x + local_client.x + 1,
            y: source_rect.y + local_client.y + 1,
            width: 2,
            height: 1,
        }
    );
    assert_eq!(atlas[damage.y * stride + damage.x], 0xff00_0005);
    assert_eq!(atlas[damage.y * stride + damage.x + 1], 0xff00_0006);
    for (index, (&new, &old)) in atlas.iter().zip(&before).enumerate() {
        let x = index % stride;
        let y = index / stride;
        if y == damage.y && (damage.x..damage.x + damage.width).contains(&x) {
            continue;
        }
        assert_eq!(new, old);
    }
}

#[test]
fn translucent_wayland_damage_falls_back_without_partial_mutation() {
    let mut pixels = vec![0xff00_0000; 12];
    pixels[5] = 0x7f00_0001;
    let window = snapshot(
        pixels,
        Rect {
            x: 1,
            y: 1,
            width: 1,
            height: 1,
        },
    );
    let outer = wayland_window_outer_rect(&window);
    let source_rect = Rect {
        x: 8,
        y: 8,
        width: outer.width,
        height: outer.height,
    };
    let mut atlas = vec![0x5566_7788; 128 * 128];
    let before = atlas.clone();
    assert_eq!(
        copy_opaque_wayland_damage_to_atlas(atlas.as_mut_slice(), 128, source_rect, &window,),
        Ok(None)
    );
    assert_eq!(atlas, before);
}

#[test]
fn translucent_csd_wayland_damage_copies_in_place() {
    let mut pixels = vec![0xff00_0000; 12];
    pixels[5] = 0x7f00_0001;
    let mut window = snapshot(
        pixels,
        Rect {
            x: 1,
            y: 1,
            width: 1,
            height: 1,
        },
    );
    window.server_decoration = false;
    let outer = wayland_window_outer_rect(&window);
    let source_rect = Rect {
        x: 8,
        y: 8,
        width: outer.width,
        height: outer.height,
    };
    let stride = 128;
    let mut atlas = vec![0x5566_7788; stride * 128];
    let damage = copy_wayland_damage_to_atlas(
        atlas.as_mut_slice(),
        stride,
        source_rect,
        &window,
        window.damage,
        true,
        false,
    )
    .expect("valid damage")
    .expect("csd translucent damage uses partial copy");
    assert_eq!(
        damage,
        Rect {
            x: source_rect.x + 1,
            y: source_rect.y + 1,
            width: 1,
            height: 1,
        }
    );
    assert_eq!(atlas[damage.y * stride + damage.x], 0x7f00_0001);
}

#[test]
fn opaque_client_damage_preserves_rounded_corner_alpha() {
    let (width, height) = (64, 48);
    let mut window = snapshot(vec![0xff20_3040; width * height], Rect::empty());
    window.width = width;
    window.height = height;
    window.stride_pixels = width;
    window.frame.width = width;
    window.frame.height = height;
    let outer = wayland_window_outer_rect(&window);
    let mut original = super::render_wayland_gpu_texture(&window, true).unwrap();
    super::chrome::apply_window_texture_alpha(
        &mut original, outer.width, outer.width, outer.height, true,
    );
    let source_rect = Rect { x: 3, y: 4, width: outer.width, height: outer.height };
    let stride = outer.width + 10;
    let mut atlas = vec![0xdead_beef; stride * (outer.height + 8)];
    for row in 0..outer.height {
        let start = (source_rect.y + row) * stride + source_rect.x;
        atlas[start..start + outer.width]
            .copy_from_slice(&original[row * outer.width..(row + 1) * outer.width]);
    }
    let client_damage = Rect { x: 0, y: height - 5, width: 5, height: 5 };
    let pixels = Arc::make_mut(&mut window.pixels);
    for y in client_damage.y..client_damage.y + client_damage.height {
        pixels[y * width..y * width + client_damage.width].fill(0xff90_7050);
    }
    let mut expected = super::render_wayland_gpu_texture(&window, true).unwrap();
    super::chrome::apply_window_texture_alpha(
        &mut expected, outer.width, outer.width, outer.height, true,
    );
    copy_wayland_damage_to_atlas(
        &mut atlas, stride, source_rect, &window, client_damage, false, true,
    ).unwrap().expect("opaque client uses a retained patch");
    for row in 0..outer.height {
        let start = (source_rect.y + row) * stride + source_rect.x;
        assert_eq!(
            &atlas[start..start + outer.width],
            &expected[row * outer.width..(row + 1) * outer.width],
            "partial update must exactly match a full raster, row {row}",
        );
    }
}

#[test]
fn direct_ssd_raster_matches_the_staged_texture_and_preserves_atlas_neighbours() {
    let (width, height) = (64, 48);
    let mut window = snapshot(vec![0x7f20_3040; width * height], Rect::empty());
    window.width = width;
    window.height = height;
    window.stride_pixels = width;
    window.frame.width = width;
    window.frame.height = height;
    let outer = wayland_window_outer_rect(&window);
    let mut expected = super::render_wayland_gpu_texture(&window, true).unwrap();
    super::chrome::apply_window_texture_alpha(
        &mut expected, outer.width, outer.width, outer.height, true,
    );
    let region = Rect { x: 3, y: 4, width: outer.width, height: outer.height };
    let stride = outer.width + 10;
    let mut atlas = vec![0xdead_beef; stride * (outer.height + 8)];
    super::render_wayland_gpu_texture_at(&mut atlas, stride, region, &window, true).unwrap();
    for y in 0..atlas.len() / stride {
        for x in 0..stride {
            let pixel = atlas[y * stride + x];
            if region.contains(x as u32, y as u32) {
                assert_eq!(pixel, expected[(y - region.y) * outer.width + x - region.x]);
            } else {
                assert_eq!(pixel, 0xdead_beef, "unrelated atlas pixel ({x}, {y})");
            }
        }
    }
    let before = atlas.clone();
    Arc::make_mut(&mut window.pixels)[5 * width + 3] = 0x3010_1010;
    let client = super::wayland_window_client_rect_for(
        &window, Rect { x: 0, y: 0, width: outer.width, height: outer.height },
    );
    let local_damage = Rect { x: client.x + 3, y: client.y + 5, width: 1, height: 1 };
    let damage = super::render_wayland_gpu_texture_region_at(
        &mut atlas, stride, region, &window, true, local_damage,
    ).unwrap();
    let mut expected = super::render_wayland_gpu_texture(&window, true).unwrap();
    super::chrome::apply_window_texture_alpha(
        &mut expected, outer.width, outer.width, outer.height, true,
    );
    assert_eq!(damage, Rect {
        x: region.x + local_damage.x,
        y: region.y + local_damage.y,
        width: 1,
        height: 1,
    });
    for (index, (&new, &old)) in atlas.iter().zip(&before).enumerate() {
        if index == damage.y * stride + damage.x {
            assert_eq!(new, expected[local_damage.y * outer.width + local_damage.x]);
        } else {
            assert_eq!(new, old, "translucent SSD patch touched an undamaged texel");
        }
    }
}

#[test]
fn retained_gpu_window_move_updates_only_command_destination() {
    let source_rect = Rect {
        x: 32,
        y: 48,
        width: 96,
        height: 64,
    };
    let capability = GpuTextureCapability {
        token: 7,
        generation: 11,
        content_epoch: 17,
        binding_slot: 0,
        width: 256,
        height: 256,
        stride_bytes: 1024,
    };
    let mut layers = [GpuSceneLayer {
        destination: Rect {
            x: 10,
            y: 20,
            width: 96,
            height: 64,
        },
        opacity: u8::MAX,
        source_over: false,
        transform: GpuLayerTransform::flat(),
        kind: GpuLayerKind::Texture {
            region: GpuTextureRegion {
                atlas: capability,
                source_rect,
            },
        },
    }];
    let moved = Rect {
        x: 700,
        y: 400,
        width: 96,
        height: 64,
    };

    assert!(update_gpu_texture_layer_destination(
        &mut layers,
        0,
        source_rect,
        moved
    ));
    assert_eq!(layers[0].destination, moved);
    assert_eq!(
        layers[0].kind,
        GpuLayerKind::Texture {
            region: GpuTextureRegion {
                atlas: capability,
                source_rect,
            }
        }
    );
    assert!(!update_gpu_texture_layer_destination(
        &mut layers,
        0,
        source_rect,
        Rect { width: 95, ..moved }
    ));
}

#[test]
fn a_window_that_cannot_fit_rejects_the_candidate_for_fragment_retry() {
    // Capacity is handled at the complete-scene boundary, not by silently
    // omitting this window.
    let mut pixels = vec![0_u32; 16 * 16];
    let mut packer = GpuAtlasPacker::new(pixels.as_mut_slice(), 16, 16, 16).expect("packer");
    let mut layers = Vec::new();
    let atlas = GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 16,
        height: 16,
        stride_bytes: 64,
    };

    let window = snapshot(vec![0xff00_0000; 12], Rect::empty());
    let placed = push_wayland_gpu_layer(&mut packer, &mut layers, atlas, &window, false);
    assert_eq!(placed, Err(super::GpuSceneError::AtlasFull));
    assert!(layers.is_empty());
}

#[test]
fn the_desktop_composite_starts_as_a_full_copy_of_the_wallpaper() {
    // Pixels outside the chrome's own strips were never written, so the
    // gaps between the desktop and the dock stayed black.
    let background: Vec<u32> = (0..64 * 36).map(|index| 0x0010_2030 + index).collect();
    let mut pixels = vec![0_u32; 64 * 36];
    reset_desktop_pixels(&mut pixels, &background);
    assert_eq!(pixels, background);
    assert!(
        pixels.iter().all(|pixel| *pixel != 0),
        "no pixel is left black"
    );

    // A rebuild discards stale chrome rather than layering on top of it.
    pixels.iter_mut().for_each(|pixel| *pixel = 0x00ff_ffff);
    reset_desktop_pixels(&mut pixels, &background);
    assert_eq!(pixels, background);

    // A size change resizes the composite to match.
    let smaller = vec![0x0001_0203_u32; 16];
    reset_desktop_pixels(&mut pixels, &smaller);
    assert_eq!(pixels, smaller);
}

#[test]
fn a_console_that_cannot_fit_rejects_the_candidate_for_fragment_retry() {
    // The caller must retry the complete scene with visible fragments.
    use crate::app::ConsoleWindow;
    let mut pixels = vec![0_u32; 16 * 16];
    let mut packer = GpuAtlasPacker::new(pixels.as_mut_slice(), 16, 16, 16).expect("packer");
    let mut layers = Vec::new();
    let atlas = GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 16,
        height: 16,
        stride_bytes: 64,
    };
    let frame = Rect {
        x: 40,
        y: 60,
        width: 320,
        height: 180,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), frame, 1);

    let placed = push_console_gpu_layer(&mut packer, &mut layers, atlas, &mut window, false);
    assert_eq!(placed, Err(super::GpuSceneError::AtlasFull));
    assert!(layers.is_empty());
}

#[test]
fn a_console_window_with_no_surface_is_left_out_rather_than_ending_the_scene() {
    // A zero-sized frame is reachable on a very small display.
    use crate::app::ConsoleWindow;
    let mut pixels = vec![0_u32; 512 * 512];
    let mut packer = GpuAtlasPacker::new(pixels.as_mut_slice(), 512, 512, 512).expect("packer");
    let mut layers = Vec::new();
    let atlas = GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 512,
        height: 512,
        stride_bytes: 2048,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), Rect::empty(), 1);

    let placed = push_console_gpu_layer(&mut packer, &mut layers, atlas, &mut window, false)
        .expect("an empty window is skipped, not rejected");

    assert!(placed.is_none());
    assert!(layers.is_empty());
}

fn alpha_at(atlas: &[u32], stride: usize, x: usize, y: usize) -> u32 {
    atlas[y * stride + x] >> 24
}

#[test]
fn a_console_window_has_translucent_title_glass_and_an_opaque_body() {
    use crate::app::ConsoleWindow;
    let mut pixels = vec![0_u32; 512 * 512];
    let mut packer = GpuAtlasPacker::new(pixels.as_mut_slice(), 512, 512, 512).expect("packer");
    let mut layers = Vec::new();
    let atlas = GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 512,
        height: 512,
        stride_bytes: 2048,
    };
    let frame = Rect {
        x: 40,
        y: 60,
        width: 320,
        height: 180,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), frame, 1);
    let region = push_console_gpu_layer(&mut packer, &mut layers, atlas, &mut window, true)
        .expect("fits")
        .expect("placed");
    assert!(layers[0].source_over, "translucent glass needs blending");
    drop(packer);

    let at = |x: usize, y: usize| alpha_at(&pixels, 512, region.x + x, region.y + y);
    let title = at(100, 12);
    assert!(
        title > 0 && title < 255,
        "title glass is translucent: {title}"
    );
    assert_eq!(at(100, 120), 255, "the body stays opaque");
    assert_eq!(at(0, 0), 0, "the rounded outer corner is transparent");
}

#[test]
fn a_wayland_window_has_translucent_title_glass_and_an_opaque_client() {
    let mut pixels = vec![0_u32; 128 * 128];
    let mut packer = GpuAtlasPacker::new(pixels.as_mut_slice(), 128, 128, 128).expect("packer");
    let mut layers = Vec::new();
    let atlas = GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 128,
        height: 128,
        stride_bytes: 512,
    };
    let window = snapshot(vec![0xff00_0000; 12], Rect::empty());
    let region = push_wayland_gpu_layer(&mut packer, &mut layers, atlas, &window, true)
        .expect("fits")
        .expect("placed");
    assert!(layers[0].source_over);
    drop(packer);

    let at = |x: usize, y: usize| alpha_at(&pixels, 128, region.x + x, region.y + y);
    let title = at(3, 10);
    assert!(
        title > 0 && title < 255,
        "title glass is translucent: {title}"
    );
    let client_y = crate::layout::window_title_height() + crate::layout::window_border() + 1;
    assert_eq!(at(crate::layout::window_border() + 1, client_y), 255, "the client area stays opaque");
}

#[test]
fn a_retained_console_update_keeps_the_title_glass_translucent() {
    use crate::app::ConsoleWindow;
    let frame = Rect {
        x: 40,
        y: 60,
        width: 320,
        height: 180,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), frame, 1);
    window.output_cache.extend_from_slice(b"prompt> ");
    super::chrome::rebuild_console_window_surface(&mut window, true);
    // The atlas holds the cache as an opaque copy before the update.
    let mut atlas: Vec<u32> = window
        .surface_cache
        .pixels
        .iter()
        .map(|pixel| pixel | 0xff00_0000)
        .collect();
    let source_rect = Rect {
        x: 0,
        y: 0,
        width: frame.width,
        height: frame.height,
    };
    let mut bindings = [super::ConsoleAtlasBinding {
        session_handle: 7,
        content_version: window.surface_cache.content_version,
        source_rect,
        layer_index: 0,
        focused: true,
    }];
    window.output_cache.push(b'x');
    window.terminal_dirty = true;
    window.invalidate_surface();
    let mut damage = Vec::new();
    assert!(
        super::update_console_gpu_texture(
            &mut window,
            true,
            &mut atlas,
            frame.width,
            &mut bindings,
            &mut 0,
            &mut damage,
        )
        .unwrap()
    );

    let title = alpha_at(&atlas, frame.width, 100, 12);
    assert!(
        title > 0 && title < 255,
        "title glass is translucent: {title}"
    );
    assert_eq!(alpha_at(&atlas, frame.width, 100, 120), 255);
}

#[test]
fn a_console_window_that_fits_the_atlas_still_gets_its_layer() {
    use crate::app::ConsoleWindow;
    let mut pixels = vec![0_u32; 512 * 512];
    let mut packer = GpuAtlasPacker::new(pixels.as_mut_slice(), 512, 512, 512).expect("packer");
    let mut layers = Vec::new();
    let atlas = GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 512,
        height: 512,
        stride_bytes: 2048,
    };
    let frame = Rect {
        x: 40,
        y: 60,
        width: 320,
        height: 180,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), frame, 1);

    let placed = push_console_gpu_layer(&mut packer, &mut layers, atlas, &mut window, true)
        .expect("fits")
        .expect("a window that fits gets a texture region");

    assert_eq!((placed.width, placed.height), (frame.width, frame.height));
    assert_eq!(layers.len(), 1);
    assert_eq!(layers[0].destination, frame);
}

fn plan_snapshot(surface_id: u32, minimized: bool) -> WaylandWindowSnapshot {
    let mut window = snapshot(vec![0xff00_0000; 12], Rect::empty());
    window.surface_id = surface_id;
    window.minimized = minimized;
    window
}

#[test]
fn gpu_draw_plan_paints_the_focused_window_last_and_packs_it_first() {
    use super::{PlannedWindow, gpu_window_draw_plan};
    use crate::app::ConsoleWindow;
    use crate::app::WindowId::{Console, Wayland};
    let frame = Rect {
        x: 0,
        y: 0,
        width: 64,
        height: 64,
    };
    let consoles = [
        ConsoleWindow::new(1, String::from("a"), frame, 1),
        ConsoleWindow::new(2, String::from("b"), frame, 1),
    ];
    let wayland = [
        plan_snapshot(10, false),
        plan_snapshot(11, true),
        plan_snapshot(12, false),
    ];

    // A Wayland window has focus: unfocused Wayland, then consoles, then it.
    let plan = gpu_window_draw_plan(
        &wayland,
        &consoles,
        Some(12),
        0,
        &[
            Wayland(10),
            Console(1),
            Console(2),
            Wayland(11),
            Wayland(12),
        ],
    );
    assert_eq!(
        plan,
        vec![
            PlannedWindow::Wayland {
                index: 0,
                focused: false
            },
            PlannedWindow::Console {
                index: 0,
                focused: false
            },
            PlannedWindow::Console {
                index: 1,
                focused: false
            },
            PlannedWindow::Wayland {
                index: 2,
                focused: true
            },
        ]
    );
    // Packing runs backwards; a capacity failure retries the complete scene
    // as fragments rather than dropping a window.
    assert_eq!(
        plan.iter().rev().next(),
        Some(&PlannedWindow::Wayland {
            index: 2,
            focused: true
        })
    );

    // A console has focus and the focused Wayland id is gone: the console is
    // last, and a minimized or unknown focus never appears.
    let plan = gpu_window_draw_plan(
        &wayland,
        &consoles,
        None,
        2,
        &[Wayland(10), Console(1), Wayland(12), Console(2)],
    );
    assert_eq!(
        plan.last(),
        Some(&PlannedWindow::Console {
            index: 1,
            focused: true
        })
    );
    assert_eq!(
        plan.len(),
        4,
        "two Wayland, two consoles; the minimized one is skipped"
    );
    let plan = gpu_window_draw_plan(
        &wayland,
        &consoles,
        Some(11),
        1,
        &[
            Wayland(10),
            Console(1),
            Wayland(12),
            Console(2),
            Wayland(11),
        ],
    );
    assert!(
        plan.iter()
            .all(|window| !matches!(window, PlannedWindow::Wayland { index: 1, .. }))
    );
    assert!(
        plan.iter()
            .all(|window| !matches!(window, PlannedWindow::Console { focused: true, .. }))
    );
}

#[test]
fn mixed_draw_order_and_pointer_hits_agree_when_console_occludes_wayland() {
    use super::{PlannedWindow, gpu_window_draw_plan};
    use crate::app::{
        ConsoleWindow,
        WindowId::{Console, Wayland},
        window_hit_test,
    };
    use crate::layout::WindowChromeHit;
    let frame = Rect {
        x: 10,
        y: 10,
        width: 320,
        height: 240,
    };
    let mut consoles = [ConsoleWindow::new(1, "console".into(), frame, 1)];
    let mut wayland = [plan_snapshot(1, false)];
    wayland[0].frame = frame;
    wayland[0].width = frame.width;
    wayland[0].height = frame.height;
    let order = [Wayland(1), Console(1)];
    let hit = window_hit_test(&order, &consoles, &wayland, 100, 100);
    assert_eq!(hit, Some((Console(1), WindowChromeHit::Client)));
    let plan = gpu_window_draw_plan(&wayland, &consoles, None, 1, &order);
    assert_eq!(
        plan.last(),
        Some(&PlannedWindow::Console {
            index: 0,
            focused: true
        })
    );
    // Changing focus/order must expose exactly the window now painted last.
    let raised = [Console(1), Wayland(1)];
    assert_eq!(
        window_hit_test(&raised, &consoles, &wayland, 100, 100),
        Some((Wayland(1), WindowChromeHit::Client))
    );
    assert_eq!(
        gpu_window_draw_plan(&wayland, &consoles, Some(1), 0, &raised).last(),
        Some(&PlannedWindow::Wayland {
            index: 0,
            focused: true
        })
    );
    // Minimize preserves identity position but neither paints nor captures hits.
    consoles[0].minimized = true;
    assert_eq!(
        window_hit_test(&order, &consoles, &wayland, 100, 100),
        Some((Wayland(1), WindowChromeHit::Client))
    );
    assert_eq!(
        gpu_window_draw_plan(&wayland, &consoles, None, 0, &order).len(),
        1
    );
}

#[test]
fn upper_wayland_chrome_occludes_lower_client_area() {
    use crate::app::{WindowId::Wayland, window_hit_test};
    use crate::layout::WindowChromeHit;
    let mut lower = plan_snapshot(1, false);
    lower.frame = Rect {
        x: 10,
        y: 10,
        width: 320,
        height: 240,
    };
    lower.width = 320;
    lower.height = 240;
    let mut upper = plan_snapshot(2, false);
    upper.width = 320;
    upper.height = 240;
    upper.frame = Rect {
        x: 20,
        y: 100,
        width: 320,
        height: 240,
    };
    assert_eq!(
        window_hit_test(&[Wayland(1), Wayland(2)], &[], &[lower, upper], 80, 110),
        Some((Wayland(2), WindowChromeHit::TitleBar))
    );
}

#[test]
fn console_font_asset_revision_rebuilds_unchanged_title_and_terminal_raster() {
    use crate::app::ConsoleWindow;
    let frame = Rect {
        x: 40,
        y: 60,
        width: 320,
        height: 180,
    };
    let mut window = ConsoleWindow::new(7, String::from("Shell"), frame, 1);
    window.output_cache.extend_from_slice(b"unchanged terminal");
    super::chrome::rebuild_console_window_surface(&mut window, true);
    let previous_version = window.surface_cache.content_version;
    assert!(!window.terminal_dirty);
    window.surface_cache.font_asset_revision = crate::font::asset_revision().wrapping_sub(1);
    super::chrome::rebuild_console_window_surface(&mut window, true);
    assert_ne!(window.surface_cache.content_version, previous_version);
    assert_eq!(
        window.surface_cache.font_asset_revision,
        crate::font::asset_revision()
    );
    let current_version = window.surface_cache.content_version;
    super::chrome::rebuild_console_window_surface(&mut window, true);
    assert_eq!(
        window.surface_cache.content_version, current_version,
        "same font revision reuses the raster"
    );
}

#[test]
fn client_decorated_wayland_window_has_no_compositor_chrome() {
    let mut window = snapshot(vec![0xff12_3456; 4], Rect::empty());
    window.width = 2;
    window.height = 2;
    window.stride_pixels = 2;
    window.frame.width = 2;
    window.frame.height = 2;
    window.server_decoration = false;
    assert_eq!(wayland_window_outer_rect(&window), window.frame);
    let pixels = super::render_wayland_gpu_texture(&window, true).unwrap();
    assert_eq!(pixels, vec![0xff12_3456; 4]);
    let hit = crate::app::window_hit_test(
        &[crate::app::WindowId::Wayland(window.surface_id)],
        &[],
        &[window.clone()],
        window.frame.x as u32,
        window.frame.y as u32,
    );
    assert!(matches!(
        hit,
        Some((_, crate::layout::WindowChromeHit::Client))
    ));
}


#[test]
fn focus_only_console_repaint_is_byte_identical_to_full_rebuild() {
    for (width, height) in [(1280, 720), (220, 110), (98, 65)] {
        let frame = Rect { x: 10, y: 20, width, height };
        for content in [
            b"shell> hello\n".as_slice(),
            b"\x1b[44mcolored cursor cell\x1b[0m".as_slice(),
            b"".as_slice(),
        ] {
            let make = || {
                let mut w=crate::app::ConsoleWindow::new(7, "Focus check".into(), frame, 1);
                w.output_cache=content.to_vec();
                w
            };
            let mut fast=make();
            let mut reference=make();
            for (idx, focused) in [false,true,false,true,false].into_iter().enumerate() {
                if idx==3 {
                    fast.terminal.toggle_cursor();
                    reference.terminal.toggle_cursor();
                }
                reference.invalidate_surface();
                super::chrome::rebuild_console_window_surface(&mut fast, focused);
                super::chrome::rebuild_console_window_surface(&mut reference, focused);
                let changed = fast.surface_cache.pixels.iter().zip(&reference.surface_cache.pixels)
                    .enumerate().filter(|(_, (a,b))| a != b).collect::<Vec<_>>();
                if let Some(&(offset, (left,right))) = changed.first() {
                    let max = changed.last().unwrap().0;
                    panic!("focus={focused} dimensions={width}x{height} turn={idx} input_len={} changed={} first=({}, {}) last=({}, {}) fast={left:#x} full={right:#x} client={:?} cursor={:?}",
                        content.len(), changed.len(), offset%width, offset/width, max%width, max/width,
                        crate::layout::window_client_rect(Rect { x:0,y:0,width,height }),
                        fast.terminal.cursor_cell_rect());
                }
            }
        }
    }
}

#[test]
#[ignore = "manual isolated paint benchmark"]
fn focus_only_console_repaint_benchmark() {
    use std::time::Instant;
    const N: usize=128;
    for (width,height) in [(1280,720),(1920,1080)] {
        let frame=Rect { x:0, y:0, width, height };
        let mut fast=crate::app::ConsoleWindow::new(7, "Focus benchmark".into(), frame, 1);
        let mut slow=crate::app::ConsoleWindow::new(8, "Focus benchmark".into(), frame, 1);
        let text=b"terminal rendering test: colored text\n".repeat(100);
        fast.output_cache=text.clone();
        slow.output_cache=text;
        let mut a=[0u128;N];
        let mut b=[0u128;N];
        super::chrome::rebuild_console_window_surface(&mut fast,false);
        super::chrome::rebuild_console_window_surface(&mut slow,false);
        for i in 0..N {
            let focused=i%2==0;
            for cached in [i%2==0,i%2!=0] {
                let win=if cached { &mut fast } else { &mut slow };
                if !cached { win.invalidate_surface(); }
                let t=Instant::now();
                super::chrome::rebuild_console_window_surface(win,focused);
                let elapsed=t.elapsed().as_nanos();
                if cached { a[i]=elapsed; } else { b[i]=elapsed; }
            }
            assert_eq!(fast.surface_cache.pixels,slow.surface_cache.pixels);
        }
        for (tag,v) in [("full",&mut b),("focus-only",&mut a)] {
            v.sort_unstable();
            println!("console-focus {width}x{height} {tag} p50_ns={} p99_ns={} max_ns={}",
                v[(N*50).div_ceil(100)-1],v[(N*99).div_ceil(100)-1],v[N-1]);
        }
    }
}

#[test]
fn relayout_defers_only_an_exact_desktop_predecessor() {
    use super::{AtlasRegionEntry, AtlasRegionKind, desktop_for_relayout};
    let old = AtlasRegionEntry {
        atlas_rect: Rect { x: 1, y: 1, width: 64, height: 48 },
        source_rect: Rect { x: 0, y: 0, width: 64, height: 48 },
        content_version: 2,
        kind: AtlasRegionKind::Desktop,
    };
    let next = AtlasRegionEntry { content_version: 3, ..old };
    assert_eq!(desktop_for_relayout(None, next), next);
    assert_eq!(desktop_for_relayout(Some(&[old]), next), old);
    for other in [
        AtlasRegionEntry { kind: AtlasRegionKind::Dock, ..old },
        AtlasRegionEntry { source_rect: Rect { x: 1, ..old.source_rect }, ..old },
        AtlasRegionEntry { atlas_rect: Rect { y: 2, ..old.atlas_rect }, ..old },
    ] {
        assert_eq!(desktop_for_relayout(Some(&[other]), next), next);
    }
}

#[test]
fn first_chrome_reuses_the_worker_seed_and_commits_only_after_the_last_slice() {
    let pixels = vec![0x0033_2211; 64 * 48];
    let seed = pixels.as_ptr();
    let mut cache = crate::app::DesktopSurfaceCache {
        width: 64, height: 48, background_valid: true, clean_substrate: true,
        background_pixels: pixels.clone(), pixels, ..Default::default()
    };
    assert!(!super::step_desktop_chrome_build_into(&mut cache, 64, 48, &[]));
    assert!(!cache.fully_valid());
    assert!(!cache.clean_substrate);
    assert_eq!(cache.pending_chrome_build.as_ref().unwrap().pixels.as_ptr(), seed);
    for _ in 0..12 {
        if super::step_desktop_chrome_build_into(&mut cache, 64, 48, &[]) { break; }
        assert_eq!(cache.content_version, 0);
    }
    assert!(cache.fully_valid());
    assert_eq!(cache.content_version, 1);
    assert_eq!(cache.pixels.as_ptr(), seed);
}

#[test]
fn staged_desktop_chrome_build_keeps_live_cache_valid_until_commit() {
    let old_bg = vec![0x0011_2233_u32; 64 * 48];
    let old_pixels = vec![0x00aa_bbcc_u32; 64 * 48];
    let mut cache = crate::app::DesktopSurfaceCache {
        width: 64,
        height: 48,
        background_pixels: old_bg,
        pixels: old_pixels.clone(),
        background_valid: true,
        chrome_valid: true,
        content_version: 1,
        chrome_version: 1,
        ..Default::default()
    };
    let launchers = [crate::app::LauncherProgram {
        title: "Shell".into(),
        desktop_file_id: "shell.desktop".into(),
    }];

    let new_bg = vec![0x0044_5566_u32; 64 * 48];
    cache.queue_background_upgrade(crate::render::DesktopBackground {
        width: 64,
        height: 48,
        pixels: new_bg.clone(),
        composite_seed: new_bg.clone(),
        rail: None,
    });

    assert!(!super::step_desktop_chrome_build_into(&mut cache, 64, 48, &[]));
    // A launcher refresh during the background upgrade must not discard it.
    cache.queue_chrome_rebuild();
    let mut steps = 0;
    let mut completed = false;
    while !completed && steps < 64 {
        assert!(
            cache.fully_valid(),
            "live desktop stayed valid during intermediate slice {steps}"
        );
        assert_eq!(cache.content_version, 1);
        completed = super::step_desktop_chrome_build_into(&mut cache, 64, 48, &launchers);
        steps += 1;
    }
    assert!(completed, "staged desktop chrome build must complete");
    assert!(steps > 1, "staged desktop chrome build must run across multiple slices");
    assert!(cache.fully_valid());
    assert_eq!(cache.background_pixels, new_bg);
    assert_ne!(cache.pixels, old_pixels);
    assert_eq!(cache.content_version, 2);
    assert_eq!(cache.chrome_version, 2);
}

#[test]
fn chrome_version_mix_separates_versions_from_layout_signature() {
    let layout = 0x1234_5678_9abc_def0_u64;
    assert_ne!(
        super::mix_chrome_version(layout, 1),
        super::mix_chrome_version(layout, 2)
    );
    assert_eq!(
        super::mix_chrome_version(layout, 2),
        super::mix_chrome_version(layout, 2)
    );
}

fn cursor_test_atlas() -> GpuTextureCapability {
    GpuTextureCapability {
        token: 1,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 2048,
        height: 2048,
        stride_bytes: 2048 * 4,
    }
}

fn cursor_test_source_rect() -> Rect {
    Rect {
        x: 317,
        y: 409,
        width: super::CURSOR_TEXTURE_SIZE,
        height: super::CURSOR_TEXTURE_SIZE,
    }
}

fn full_cursor_layer_reference(
    atlas: GpuTextureCapability,
    source_rect: Rect,
    cursor_x: u32,
    cursor_y: u32,
    output_width: u32,
    output_height: u32,
) -> Option<GpuSceneLayer> {
    let radius = super::CURSOR_VISUAL_RADIUS as i64;
    let left = i64::from(cursor_x) - radius;
    let top = i64::from(cursor_y) - radius;
    let right = left + super::CURSOR_TEXTURE_SIZE as i64;
    let bottom = top + super::CURSOR_TEXTURE_SIZE as i64;
    let visible_left = left.max(0);
    let visible_top = top.max(0);
    let visible_right = right.min(i64::from(output_width));
    let visible_bottom = bottom.min(i64::from(output_height));
    if visible_left >= visible_right || visible_top >= visible_bottom {
        return None;
    }
    let source = Rect {
        x: source_rect.x + usize::try_from(visible_left - left).ok()?,
        y: source_rect.y + usize::try_from(visible_top - top).ok()?,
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

fn assert_cursor_layer_pixel_equivalent(
    motion: crate::app::CursorMotion,
    cursor_x: u32,
    cursor_y: u32,
    output_width: u32,
    output_height: u32,
) {
    let atlas = cursor_test_atlas();
    let atlas_rect = cursor_test_source_rect();
    let size = super::CURSOR_TEXTURE_SIZE;
    let mut pixels = vec![0_u32; size * size];
    assert!(crate::canvas::render_cursor_bgra(&mut pixels, motion));

    let tight = super::gpu_cursor_layer(
        atlas,
        atlas_rect,
        cursor_x,
        cursor_y,
        output_width,
        output_height,
        motion,
    );
    let reference = full_cursor_layer_reference(
        atlas,
        atlas_rect,
        cursor_x,
        cursor_y,
        output_width,
        output_height,
    );
    let sample_at = |layer: Option<GpuSceneLayer>, sx: usize, sy: usize| -> u32 {
        let Some(layer) = layer else {
            return 0;
        };
        if !layer.destination.contains(sx as u32, sy as u32) {
            return 0;
        }
        let region = match layer.kind {
            GpuLayerKind::Texture { region } => region,
            _ => panic!("expected textured cursor layer"),
        };
        assert_eq!(region.atlas, atlas);
        assert_eq!(region.source_rect.width, layer.destination.width);
        assert_eq!(region.source_rect.height, layer.destination.height);
        assert_eq!(layer.opacity, u8::MAX);
        assert!(layer.source_over);
        assert_eq!(layer.transform, GpuLayerTransform::flat());
        let local_x = region.source_rect.x + (sx - layer.destination.x) - atlas_rect.x;
        let local_y = region.source_rect.y + (sy - layer.destination.y) - atlas_rect.y;
        assert!(local_x < size && local_y < size);
        pixels[local_y * size + local_x]
    };

    if let Some(ref_layer) = reference {
        let dst = ref_layer.destination;
        for sy in dst.y..dst.y + dst.height {
            for sx in dst.x..dst.x + dst.width {
                assert_eq!(
                    sample_at(tight, sx, sy),
                    sample_at(reference, sx, sy),
                    "pixel mismatch for {motion:?} cursor=({cursor_x},{cursor_y}) at ({sx},{sy})"
                );
            }
        }
    } else {
        assert!(tight.is_none());
    }
    if let Some(tight_layer) = tight {
        let region = match tight_layer.kind {
            GpuLayerKind::Texture { region } => region,
            _ => panic!("expected textured cursor layer"),
        };
        assert!(region.source_rect.x >= atlas_rect.x);
        assert!(region.source_rect.y >= atlas_rect.y);
        assert!(region.source_rect.x + region.source_rect.width <= atlas_rect.x + atlas_rect.width);
        assert!(
            region.source_rect.y + region.source_rect.height <= atlas_rect.y + atlas_rect.height
        );
    }
}

#[test]
fn gpu_cursor_layer_emits_tight_bounds_with_margin_and_hotspot_alignment() {
    let atlas = cursor_test_atlas();
    let atlas_rect = cursor_test_source_rect();
    let motion = crate::app::CursorMotion::stationary();
    let bounds = crate::canvas::cursor_raster_bounds(motion);
    let layer = super::gpu_cursor_layer(atlas, atlas_rect, 640, 360, 1280, 720, motion)
        .expect("cursor inside output should emit a layer");
    let region = match layer.kind {
        GpuLayerKind::Texture { region } => region,
        _ => panic!("expected textured cursor layer"),
    };
    let expected_lx = bounds.x.saturating_sub(1);
    let expected_ly = bounds.y.saturating_sub(1);
    let expected_r = (bounds.x + bounds.width + 1).min(super::CURSOR_TEXTURE_SIZE);
    let expected_b = (bounds.y + bounds.height + 1).min(super::CURSOR_TEXTURE_SIZE);
    let expected_w = expected_r - expected_lx;
    let expected_h = expected_b - expected_ly;
    assert_eq!(region.source_rect.x, atlas_rect.x + expected_lx);
    assert_eq!(region.source_rect.y, atlas_rect.y + expected_ly);
    assert_eq!(region.source_rect.width, expected_w);
    assert_eq!(region.source_rect.height, expected_h);
    assert!(
        expected_w * expected_h < super::CURSOR_TEXTURE_SIZE * super::CURSOR_TEXTURE_SIZE / 4,
        "stationary cursor quad must be dramatically smaller than full 217x217 quad"
    );
    let radius = super::CURSOR_VISUAL_RADIUS;
    assert_eq!(layer.destination.x, 640 - radius + expected_lx);
    assert_eq!(layer.destination.y, 360 - radius + expected_ly);
    assert_eq!(layer.destination.width, expected_w);
    assert_eq!(layer.destination.height, expected_h);
    // Hotspot (640, 360) must map to atlas center (radius, radius).
    assert!(layer.destination.contains(640, 360));
    let hot_sx = region.source_rect.x + (640 - layer.destination.x);
    let hot_sy = region.source_rect.y + (360 - layer.destination.y);
    assert_eq!(hot_sx, atlas_rect.x + radius);
    assert_eq!(hot_sy, atlas_rect.y + radius);
    assert_cursor_layer_pixel_equivalent(motion, 640, 360, 1280, 720);
}

#[test]
fn gpu_cursor_layer_clips_edges_and_matches_full_quad_for_motion_blur() {
    let motions = [
        crate::app::CursorMotion::stationary(),
        crate::app::CursorMotion {
            dx: 4,
            dy: -3,
            sprite_index: 5,
        },
        crate::app::CursorMotion {
            dx: -12,
            dy: 7,
            sprite_index: 25,
        },
        crate::app::CursorMotion {
            dx: 1,
            dy: 9,
            sprite_index: 60,
        },
    ];
    for motion in motions {
        for (cx, cy) in [(0, 0), (1, 15), (640, 360), (1279, 719), (1260, 0), (0, 710)] {
            assert_cursor_layer_pixel_equivalent(motion, cx, cy, 1280, 720);
        }
    }
    // Off-screen cursor emits no layer.
    let atlas = cursor_test_atlas();
    let atlas_rect = cursor_test_source_rect();
    let stationary = crate::app::CursorMotion::stationary();
    assert!(
        super::gpu_cursor_layer(
            atlas,
            atlas_rect,
            1280 + super::CURSOR_VISUAL_RADIUS as u32 + 5,
            360,
            1280,
            720,
            stationary,
        )
        .is_none()
    );
    // Just past the right edge where the full 217x217 padding would overlap
    // the output, but the tight cursor quad is completely off-screen.
    let bounds = crate::canvas::cursor_raster_bounds(stationary);
    let tight_left_from_hot = super::CURSOR_VISUAL_RADIUS as i64 - bounds.x.saturating_sub(1) as i64;
    let just_offscreen_x = (1280_i64 + tight_left_from_hot) as u32;
    assert!(
        just_offscreen_x < 1280 + super::CURSOR_VISUAL_RADIUS as u32,
        "test setup must fall inside the old full-quad overhang"
    );
    assert!(
        super::gpu_cursor_layer(atlas, atlas_rect, just_offscreen_x, 360, 1280, 720, stationary)
            .is_none()
    );
}

#[test]
fn gpu_cursor_layer_returns_none_for_empty_bounds_or_output() {
    let atlas = cursor_test_atlas();
    let atlas_rect = cursor_test_source_rect();
    let full_bounds = Rect {
        x: 50,
        y: 50,
        width: 20,
        height: 20,
    };
    assert!(
        super::gpu_cursor_layer_for_bounds(atlas, atlas_rect, 100, 100, 1280, 720, Rect::empty())
            .is_none()
    );
    assert!(
        super::gpu_cursor_layer_for_bounds(atlas, atlas_rect, 100, 100, 0, 720, full_bounds)
            .is_none()
    );
    assert!(
        super::gpu_cursor_layer_for_bounds(atlas, atlas_rect, 100, 100, 1280, 0, full_bounds)
            .is_none()
    );
    assert!(
        super::gpu_cursor_layer_for_bounds(
            atlas,
            Rect {
                x: 10,
                y: 10,
                width: 0,
                height: 0,
            },
            100,
            100,
            1280,
            720,
            full_bounds,
        )
        .is_none()
    );
    assert!(
        super::gpu_cursor_layer_for_bounds(
            atlas,
            atlas_rect,
            100,
            100,
            1280,
            720,
            Rect {
                x: super::CURSOR_TEXTURE_SIZE,
                y: super::CURSOR_TEXTURE_SIZE,
                width: 10,
                height: 10,
            },
        )
        .is_none()
    );
}
