use super::*;
use std::sync::Arc;

fn rect(x: usize, y: usize, width: usize, height: usize) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn window(outer: Rect, alpha: u32) -> WaylandWindowSnapshot {
    // The wire snapshot stores client dimensions; outer includes title bar
    // and borders on each side.
    let border = crate::layout::window_border();
    let width = outer.width - border * 2;
    let height = outer.height - crate::layout::window_title_height() - border * 2;
    WaylandWindowSnapshot {
        surface_id: 1,
        title: "fragments".into(),
        frame: rect(outer.x, outer.y, width, height),
        minimized: false,
        server_decoration: true,
        drag_icon: false,
        popup: false,
        parent_surface_id: None,
        content_version: 1,
        damage: Rect::empty(),
        pixels: Arc::new(vec![(alpha << 24) | 0x123456; width * height]),
        virgl_dmabuf: None,
        has_alpha: true,
        width,
        height,
        stride_pixels: width,
    }
}

fn packed(
    layers: &[FragmentLayer],
    output: Rect,
    width: usize,
    height: usize,
) -> Result<(Vec<AtlasFragment>, Vec<Rect>), GpuSceneError> {
    let fragments = visible_fragments(layers, output)?;
    let mut pixels = vec![0; width * height];
    let mut packer = GpuAtlasPacker::new(&mut pixels, width, height, width)?;
    packer.reserve(CURSOR_TEXTURE_SIZE, CURSOR_TEXTURE_SIZE)?;
    reserve_fragments(&mut packer, fragments)
}

#[test]
fn desktop_and_2530x1390_maximized_window_fit_actual_2688x2560_atlas() {
    let output = rect(0, 0, 2560, 1440);
    let upper = window(rect(15, 25, 2530, 1390), 255);
    assert_eq!(wayland_window_outer_rect(&upper), rect(15, 25, 2530, 1390));
    let opaque = opaque_wayland_interior(&upper);
    let layers = [
        FragmentLayer {
            destination: output,
            opaque: output,
        },
        FragmentLayer {
            destination: wayland_window_outer_rect(&upper),
            opaque,
        },
        FragmentLayer {
            destination: taskbar_dirty_rect(2560, 1440).intersect(output),
            opaque: taskbar_dirty_rect(2560, 1440).intersect(output),
        },
    ];
    let (fragments, regions) =
        packed(&layers, output, 2688, 2560).expect("desktop + maximized client + dock + cursor");
    assert!(fragments.iter().any(|f| f.layer_index == 1));
    assert!(
        fragments
            .iter()
            .any(|f| f.layer_index == 0 && f.destination.contains(20, 30)),
        "desktop must remain beneath translucent title/corners"
    );
    assert!(
        fragments
            .iter()
            .filter(|f| f.layer_index == 0)
            .all(|f| f.destination.intersect(opaque).is_empty())
    );
    for (fragment, region) in fragments.iter().zip(&regions) {
        assert_eq!(
            (fragment.destination.width, fragment.destination.height),
            (region.width, region.height)
        );
    }
    let atlas = GpuTextureCapability {
        token: 7,
        generation: 1,
        content_epoch: 1,
        binding_slot: 0,
        width: 2688,
        height: 2560,
        stride_bytes: 2688 * 4,
    };
    let mut commands: Vec<_> = fragments
        .iter()
        .zip(&regions)
        .map(|(fragment, &source_rect)| GpuSceneLayer {
            destination: fragment.destination,
            opacity: 255,
            source_over: fragment.layer_index == 1,
            transform: GpuLayerTransform::flat(),
            kind: GpuLayerKind::Texture {
                region: GpuTextureRegion { atlas, source_rect },
            },
        })
        .collect();
    commands.push(GpuSceneLayer {
        destination: rect(0, 0, 64, 64),
        opacity: 255,
        source_over: true,
        transform: GpuLayerTransform::flat(),
        kind: GpuLayerKind::Texture {
            region: GpuTextureRegion {
                atlas,
                source_rect: rect(1, 1, 64, 64),
            },
        },
    });
    let mut compiler = crate::gpu_scene::GpuSceneCompiler::new(1, 1).unwrap();
    compiler.begin_prime(1).unwrap();
    compiler
        .complete_prime(driver_domain_protocol::DvmGpuPrimeCompletion {
            context_id: 1,
            context_epoch: 1,
            status: driver_domain_protocol::DvmGpuPrimeCompletionStatus::Ready,
            submit_flags: driver_domain_protocol::DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF,
            fence_value: 1,
            duration_ns: 1,
        })
        .unwrap();
    compiler.signal_acquire(1).unwrap();
    let batch = compiler
        .compile(2560, 1440, 1, 0xff000000, &commands)
        .unwrap();
    assert_eq!(
        batch.sources.len(),
        1,
        "one real ABI atlas, not one source per window"
    );
    batch.encode().expect("actual DVM wire validation");
}

#[test]
fn ordinary_overlapping_windows_preserve_every_visible_layer() {
    let output = rect(0, 0, 2560, 1440);
    let windows = [
        window(rect(15, 25, 2530, 1390), 255),
        window(rect(100, 110, 800, 520), 255),
        window(rect(500, 300, 800, 520), 255),
    ];
    let mut layers = vec![FragmentLayer {
        destination: output,
        opaque: output,
    }];
    layers.extend(windows.iter().map(|w| FragmentLayer {
        destination: wayland_window_outer_rect(w),
        opaque: opaque_wayland_interior(w),
    }));
    let dock = taskbar_dirty_rect(2560, 1440).intersect(output);
    layers.push(FragmentLayer {
        destination: dock,
        opaque: dock,
    });
    let (fragments, _) = packed(&layers, output, 2688, 2560)
        .expect("overlapping windows fit without dropping any window");
    for index in 0..layers.len() {
        assert!(fragments.iter().any(|f| f.layer_index == index));
    }
    for (index, layer) in layers.iter().enumerate() {
        for f in fragments.iter().filter(|f| f.layer_index == index) {
            assert_eq!(f.source.x + layer.destination.x, f.destination.x);
            assert_eq!(f.source.y + layer.destination.y, f.destination.y);
            for upper in &layers[index + 1..] {
                assert!(f.destination.intersect(upper.opaque).is_empty());
            }
        }
    }
}

#[test]
fn translucent_argb_never_proves_occlusion_and_titles_and_corners_survive() {
    let output = rect(0, 0, 320, 240);
    let upper = window(rect(10, 20, 200, 160), 127);
    assert!(opaque_wayland_interior(&upper).is_empty());
    let opaque_upper = window(rect(10, 20, 200, 160), 255);
    let interior = opaque_wayland_interior(&opaque_upper);
    let mut raster = render_wayland_gpu_texture(&opaque_upper, true).unwrap();
    for pixel in &mut raster {
        *pixel |= 0xff00_0000;
    }
    chrome::apply_window_texture_alpha(&mut raster, 200, 200, 160, true);
    for y in interior.y..interior.y + interior.height {
        for x in interior.x..interior.x + interior.width {
            assert_eq!(
                raster[(y - 20) * 200 + x - 10] >> 24,
                255,
                "every subtracted texel must be opaque"
            );
        }
    }
    assert!(
        raster[15 * 200 + 100] >> 24 < 255,
        "title glass blends with the lower layer"
    );
    assert!(
        raster[0] >> 24 < 255,
        "rounded corner must not hide desktop"
    );
    let layers = [
        FragmentLayer {
            destination: output,
            opaque: output,
        },
        FragmentLayer {
            destination: wayland_window_outer_rect(&upper),
            opaque: opaque_wayland_interior(&upper),
        },
    ];
    let fragments = visible_fragments(&layers, output).unwrap();
    assert_eq!(fragments[0].destination, output);
    assert_eq!(fragments[1].destination, layers[1].destination);
    // Pressure is explicit for a stack of large transparent surfaces, not a
    // false claim that the lower window/desktop has become invisible.
    let big_output = rect(0, 0, 2560, 1440);
    let transparent = window(rect(15, 25, 2530, 1390), 127);
    assert_eq!(
        packed(
            &[
                FragmentLayer {
                    destination: big_output,
                    opaque: big_output
                },
                FragmentLayer {
                    destination: wayland_window_outer_rect(&transparent),
                    opaque: opaque_wayland_interior(&transparent)
                },
            ],
            big_output,
            2688,
            2560
        )
        .unwrap_err(),
        GpuSceneError::AtlasFull
    );
}

#[test]
fn fragment_copy_uses_exact_source_coordinates_and_preserves_premultiplied_alpha() {
    let output = rect(0, 0, 12, 10);
    let layers = [
        FragmentLayer {
            destination: output,
            opaque: output,
        },
        FragmentLayer {
            destination: rect(3, 2, 7, 6),
            opaque: rect(5, 4, 3, 2),
        },
    ];
    let fragments = visible_fragments(&layers, output).unwrap();
    let mut pixels = vec![0xdeadbeef; 32 * 32];
    let mut packer = GpuAtlasPacker::new(&mut pixels, 32, 32, 32).unwrap();
    let (fragments, regions) = reserve_fragments(&mut packer, fragments).unwrap();
    let desktop: Vec<_> = (0..120).map(|n| n as u32).collect();
    let window: Vec<_> = (0..42).map(|n| 0x7f000000 | n).collect();
    write_fragment_layer(&mut packer, &fragments, &regions, 0, &desktop, 12, true).unwrap();
    write_fragment_layer(&mut packer, &fragments, &regions, 1, &window, 7, false).unwrap();
    let (pixels, stride) = packer.pixels_mut();
    for (f, region) in fragments.iter().zip(regions) {
        let (source, source_stride, alpha) = if f.layer_index == 0 {
            (&desktop, 12, 0xff000000)
        } else {
            (&window, 7, 0)
        };
        for y in 0..region.height {
            for x in 0..region.width {
                assert_eq!(
                    pixels[(region.y + y) * stride + region.x + x],
                    source[(f.source.y + y) * source_stride + f.source.x + x] | alpha
                );
            }
        }
        assert_eq!(
            pixels[(region.y - 1) * stride + region.x],
            0,
            "transparent gutter"
        );
    }
    // All pixels excluded from the lower layer are covered by proven opaque
    // texels above. The translucent remainder still has its lower source.
    for y in 0..10 {
        for x in 0..12 {
            let lower_count = fragments
                .iter()
                .filter(|f| f.layer_index == 0 && f.destination.contains(x, y))
                .count();
            assert_eq!(lower_count, usize::from(!layers[1].opaque.contains(x, y)));
        }
    }
}

#[test]
fn fragmentation_budget_rejects_whole_candidate_and_recovers_without_poisoning_layout() {
    let output = rect(0, 0, 2048, 100);
    let mut layers = vec![FragmentLayer {
        destination: output,
        opaque: output,
    }];
    // Disjoint, full-height occluders produce 511 desktop strips, more than
    // the 510-command budget even before their own visible commands.
    for x in (1..1021).step_by(2) {
        let destination = rect(x, 0, 1, 100);
        layers.push(FragmentLayer {
            destination,
            opaque: destination,
        });
    }
    assert_eq!(
        visible_fragments(&layers, output),
        Err(GpuSceneError::CommandLimit)
    );
    // Rejected scratch planning does not mutate a persistent allocator or
    // reserve commands from the next candidate.
    // Reserved cursor texture (CURSOR_TEXTURE_SIZE=217) plus the 2048px output.
    let recovered = packed(&layers[..2], output, 2300, 256).unwrap();
    assert_eq!(recovered.0.len(), 3);
}

#[test]
fn output_clipping_keeps_source_offset_in_the_independent_layer() {
    let output = rect(20, 30, 100, 80);
    let fragments = visible_fragments(
        &[FragmentLayer {
            destination: rect(10, 15, 200, 160),
            opaque: Rect::empty(),
        }],
        output,
    )
    .unwrap();
    assert_eq!(
        fragments,
        vec![AtlasFragment {
            layer_index: 0,
            destination: output,
            source: rect(10, 15, 100, 80),
        }]
    );
}

#[test]
fn fragmented_gpu_draw_order_matches_independent_layer_source_over_oracle() {
    let output = rect(0, 0, 80, 60);
    let layers = [
        FragmentLayer {
            destination: output,
            opaque: output,
        },
        FragmentLayer {
            destination: rect(5, 7, 68, 48),
            opaque: rect(9, 15, 60, 34),
        },
        FragmentLayer {
            destination: rect(20, 17, 50, 40),
            opaque: Rect::empty(),
        },
        FragmentLayer {
            destination: rect(40, 30, 50, 40),
            opaque: rect(44, 38, 42, 26),
        },
    ];
    let sources: Vec<Vec<u32>> = layers
        .iter()
        .enumerate()
        .map(|(index, layer)| {
            (0..layer.destination.height)
                .flat_map(|y| {
                    (0..layer.destination.width).map(move |x| {
                        let alpha = if index == 0
                            || layer.opaque.contains(
                                (x + layer.destination.x) as u32,
                                (y + layer.destination.y) as u32,
                            ) {
                            255
                        } else {
                            127
                        };
                        (alpha << 24)
                            | (((x as u32 + index as u32 * 11) % 120) << 16)
                            | ((y as u32 % 120) << 8)
                            | index as u32
                    })
                })
                .collect()
        })
        .collect();
    let fragments = visible_fragments(&layers, output).unwrap();
    let mut atlas = vec![0; 128 * 128];
    let mut packer = GpuAtlasPacker::new(&mut atlas, 128, 128, 128).unwrap();
    let (fragments, regions) = reserve_fragments(&mut packer, fragments).unwrap();
    for (index, pixels) in sources.iter().enumerate() {
        write_fragment_layer(
            &mut packer,
            &fragments,
            &regions,
            index,
            pixels,
            layers[index].destination.width,
            false,
        )
        .unwrap();
    }
    let mut reference = vec![0xff000000; output.width * output.height];
    for (layer, pixels) in layers.iter().zip(&sources) {
        for y in 0..output.height {
            for x in 0..output.width {
                if layer.destination.contains(x as u32, y as u32) {
                    let source = pixels[(y - layer.destination.y) * layer.destination.width + x
                        - layer.destination.x];
                    let dest = &mut reference[y * output.width + x];
                    *dest = over(source, *dest);
                }
            }
        }
    }
    let mut actual = vec![0xff000000; output.width * output.height];
    for (fragment, region) in fragments.iter().zip(&regions) {
        for y in 0..region.height {
            for x in 0..region.width {
                let source = atlas[(region.y + y) * 128 + region.x + x];
                let dest = &mut actual
                    [(fragment.destination.y + y) * output.width + fragment.destination.x + x];
                *dest = over(source, *dest);
            }
        }
    }
    assert_eq!(
        actual, reference,
        "fragment selection must not change a single composited output pixel"
    );
}

fn over(source: u32, destination: u32) -> u32 {
    let inverse = 255 - (source >> 24);
    let mut result = 0;
    for shift in [0, 8, 16, 24] {
        let value =
            ((source >> shift) & 255) + (((destination >> shift) & 255) * inverse + 127) / 255;
        result |= value.min(255) << shift;
    }
    result
}

#[test]
fn only_capacity_failures_degrade_to_the_cropped_scene() {
    assert!(crate::render::degrades_to_cropped_scene(
        GpuSceneError::AtlasFull
    ));
    assert!(crate::render::degrades_to_cropped_scene(
        GpuSceneError::CommandLimit
    ));
    assert!(!crate::render::degrades_to_cropped_scene(
        GpuSceneError::InvalidLayer
    ));
    assert!(!crate::render::degrades_to_cropped_scene(
        GpuSceneError::SceneNotReady
    ));
}

#[test]
fn cached_opaque_wayland_interior_hits_and_invalidates_by_content_version() {
    let outer = rect(10, 20, 200, 160);
    let mut win = window(outer, 0xff);
    let mut cache = Vec::new();
    let expected = opaque_wayland_interior(&win);
    assert!(!expected.is_empty());
    assert_eq!(cached_opaque_wayland_interior(&mut cache, &win), expected);
    assert_eq!(cache.len(), 1);
    // Same content_version reuses cached opacity even if pixel alpha changes.
    win.pixels = Arc::new(vec![0x00123456; win.width * win.height]);
    assert_eq!(cached_opaque_wayland_interior(&mut cache, &win), expected);
    // Bumping content_version invalidates the cache entry and recomputes.
    win.content_version = 2;
    assert!(cached_opaque_wayland_interior(&mut cache, &win).is_empty());
}

#[test]
fn desktop_and_maximized_window_at_2880x1800_fit_dynamic_atlas() {
    let output = rect(0, 0, 2880, 1800);
    let upper = window(rect(15, 25, 2850, 1750), 255);
    let opaque = opaque_wayland_interior(&upper);
    let layers = [
        FragmentLayer {
            destination: output,
            opaque: output,
        },
        FragmentLayer {
            destination: wayland_window_outer_rect(&upper),
            opaque,
        },
        FragmentLayer {
            destination: taskbar_dirty_rect(2880, 1800).intersect(output),
            opaque: taskbar_dirty_rect(2880, 1800).intersect(output),
        },
    ];
    let (fragments, regions) =
        packed(&layers, output, 3008, 2944).expect("2880x1800 desktop + maximized client + dock");
    assert_eq!(fragments.len(), regions.len());
    assert!(fragments.iter().any(|f| f.layer_index == 1));
}

#[test]
fn cropped_client_commit_patches_only_damaged_fragment_pixels() {
    let outer = rect(10, 20, 200, 160);
    let mut win = window(outer, 255);
    let client = wayland_window_client_rect_for(&win, rect(0, 0, outer.width, outer.height));
    // Two retained fragments: the left strip and the right strip of the window.
    let left = rect(0, 0, 100, outer.height);
    let right = rect(100, 0, 100, outer.height);
    let stride = 256;
    let left_region = rect(0, 0, 100, outer.height);
    let right_region = rect(120, 0, 100, outer.height);
    let mut atlas = vec![0xdead_beef_u32; stride * 200];
    let binding = super::super::CroppedWaylandBinding {
        surface_id: 1,
        content_version: 1,
        outer,
        focused: true,
        opaque_local: rect(0, 0, win.width, win.height),
        fragments: vec![(left, left_region), (right, right_region)],
    };
    // Client damage straddling the fragment seam, 4x2 at client (client.width/2 - 2, 3).
    let seam = 100 - client.x;
    let damage_rect = rect(seam - 2, 3, 4, 2);
    let width = win.width;
    let mut pixels = vec![0xff11_2233_u32; width * win.height];
    for row in 3..5 {
        for column in seam - 2..seam + 2 {
            pixels[row * width + column] = 0xff00_00ff;
        }
    }
    win.pixels = Arc::new(pixels);
    let mut damage = Vec::new();
    assert!(
        super::super::copy_wayland_damage_to_fragments(
            &mut atlas,
            stride,
            &binding,
            &win,
            damage_rect,
            &mut damage,
        )
        .unwrap()
    );
    assert_eq!(damage.len(), 2, "one patch per touched fragment");
    let touched: usize = damage.iter().map(|r| r.width * r.height).sum();
    assert_eq!(touched, 4 * 2, "only the damaged pixels are copied");
    let changed = atlas.iter().filter(|&&p| p == 0xff00_00ff).count();
    assert_eq!(changed, 8);
    assert_eq!(
        atlas.iter().filter(|&&p| p != 0xdead_beef).count(),
        8,
        "undamaged atlas pixels must not be touched"
    );
    // Exact placement: outer-local (seam+client.x-2, 3+client.y) -> left region.
    let y = 3 + client.y;
    let x = seam + client.x - 2;
    assert_eq!(
        atlas[(left_region.y + y) * stride + left_region.x + x],
        0xff00_00ff
    );
    assert_eq!(
        atlas[(right_region.y + y) * stride + right_region.x + (x + 2 - 100)],
        0xff00_00ff
    );

    // A translucent pixel in an occlusion-proving window invalidates the fragment set.
    let mut translucent = vec![0xff11_2233_u32; width * win.height];
    translucent[3 * width + seam] = 0x7f00_0000;
    win.pixels = Arc::new(translucent);
    let mut ignored = Vec::new();
    assert!(
        !super::super::copy_wayland_damage_to_fragments(
            &mut atlas,
            stride,
            &binding,
            &win,
            damage_rect,
            &mut ignored,
        )
        .unwrap()
    );
}

#[test]
fn cropped_console_binding_skips_unchanged_and_patches_incremental_updates() {
    let outer = rect(40, 40, 240, 180);
    let mut console = crate::app::ConsoleWindow::new(7, "sh".into(), outer, 1);
    crate::render::chrome::rebuild_console_window_surface(&mut console, false);
    assert!(console.surface_cache.valid);

    let mut windows = [console];
    let stride = 300;
    let mut atlas_pixels = vec![0xdead_beef_u32; stride * 240];
    let frag_src = rect(0, 0, 120, outer.height);
    let frag_dst = rect(10, 10, 120, outer.height);
    let mut bindings = [super::super::CroppedConsoleBinding {
        session_handle: 7,
        content_version: windows[0].surface_cache.content_version,
        outer,
        focused: false,
        fragments: vec![(frag_src, frag_dst)],
    }];

    let unchanged = super::super::update_cropped_console_windows_textures(
        &mut windows,
        0,
        Some(1),
        &mut atlas_pixels,
        stride,
        &mut bindings,
    )
    .expect("unchanged console")
    .expect("reusable");
    assert!(unchanged.is_empty(), "unchanged console must copy zero pixels");
    assert!(
        atlas_pixels.iter().all(|&p| p == 0xdead_beef),
        "unchanged console must not touch atlas memory"
    );

    windows[0].output_cache.extend_from_slice(b"hello\n");
    windows[0].terminal_dirty = true;
    let updated = super::super::update_cropped_console_windows_textures(
        &mut windows,
        0,
        Some(1),
        &mut atlas_pixels,
        stride,
        &mut bindings,
    )
    .expect("updated console")
    .expect("reusable after output");
    assert_eq!(updated, vec![frag_dst]);
    assert_eq!(
        bindings[0].content_version,
        windows[0].surface_cache.content_version
    );
    let mut expected = windows[0].surface_cache.pixels.clone();
    chrome::apply_window_texture_alpha(
        &mut expected, outer.width, outer.width, outer.height, false,
    );
    for row in 0..frag_src.height {
        let source_start = (frag_src.y + row) * outer.width + frag_src.x;
        let target_start = (frag_dst.y + row) * stride + frag_dst.x;
        assert_eq!(
            &atlas_pixels[target_start..target_start + frag_src.width],
            &expected[source_start..source_start + frag_src.width],
        );
    }
    // The visible fragment ends mid-patch. Only its intersection should be
    // uploaded, while a consumer which misses a version needs the full fragment.
    let before = atlas_pixels.clone();
    let cursor = rect(118, 84, 8, 9);
    let cache = &mut windows[0].surface_cache;
    for y in cursor.y..cursor.y + cursor.height {
        let start = y * cache.width + cursor.x;
        cache.pixels[start..start + cursor.width].fill(0xffce_ab89);
    }
    cache.record_damage(Some(cursor));
    let updated = super::super::update_cropped_console_windows_textures(
        &mut windows, 0, Some(1), &mut atlas_pixels, stride, &mut bindings,
    ).unwrap().unwrap();
    assert_eq!(updated, vec![rect(128, 94, 2, 9)]);
    let mut expected = windows[0].surface_cache.pixels.clone();
    chrome::apply_window_texture_alpha(&mut expected, outer.width, outer.width, outer.height, false);
    for (index, pixel) in atlas_pixels.iter().enumerate() {
        let (x, y) = (index % stride, index / stride);
        let expected = if (128..130).contains(&x) && (94..103).contains(&y) {
            expected[(y - frag_dst.y) * outer.width + x - frag_dst.x]
        } else {
            before[index]
        };
        assert_eq!(*pixel, expected);
    }
    let cache = &mut windows[0].surface_cache;
    cache.record_damage(Some(cursor));
    cache.record_damage(Some(rect(15, 93, 8, 9)));
    assert_eq!(super::super::update_cropped_console_windows_textures(
        &mut windows, 0, Some(1), &mut atlas_pixels, stride, &mut bindings,
    ).unwrap().unwrap(), vec![frag_dst]);
}

#[test]
fn cropped_translucent_ssd_damage_recomposites_chrome_and_only_changes_damaged_pixels() {
    let outer = rect(10, 20, 200, 160);
    let mut win = window(outer, 255);
    Arc::make_mut(&mut win.pixels)[0] = 0x7f20_3040;
    let binding = CroppedWaylandBinding {
        surface_id: 1,
        content_version: 1,
        outer,
        focused: true,
        opaque_local: Rect::empty(),
        fragments: vec![(rect(0, 0, 200, 160), rect(0, 0, 200, 160))],
    };
    let mut atlas = vec![0xdead_beef; 256 * 200];
    let mut damage = Vec::new();
    assert!(super::super::copy_wayland_damage_to_fragments(
        &mut atlas, 256, &binding, &win, rect(0, 0, 1, 1), &mut damage,
    ).unwrap());
    let client = wayland_window_client_rect_for(&win, rect(0, 0, outer.width, outer.height));
    assert_eq!(damage, vec![rect(client.x, client.y, 1, 1)]);
    let mut expected = render_wayland_gpu_texture(&win, true).unwrap();
    chrome::apply_window_texture_alpha(
        &mut expected, outer.width, outer.width, outer.height, true,
    );
    for (index, &pixel) in atlas.iter().enumerate() {
        if index == client.y * 256 + client.x {
            assert_eq!(pixel, expected[client.y * outer.width + client.x]);
            assert_ne!(pixel, 0x7f20_3040, "SSD must include the chrome beneath the client");
        } else {
            assert_eq!(pixel, 0xdead_beef);
        }
    }
}

#[test]
fn inset_opaque_wayland_window_occludes_interior_despite_transparent_corners() {
    let outer = rect(0, 0, 2880, 1800);
    let mut win = window(rect(0, 0, 2880, 1750), 0xff);
    win.server_decoration = false;
    // Simulate transparent CSD rounded corner pixel while keeping interior opaque.
    Arc::make_mut(&mut win.pixels)[0] = 0x0000_0000;
    let mut cache = Vec::new();
    let opaque = cached_opaque_wayland_interior(&mut cache, &win);
    assert!(!opaque.is_empty(), "opaque interior must still occlude desktop");
    let expected_inset = crate::layout::window_radius().max(24);
    assert_eq!(opaque.x, expected_inset);
    assert_eq!(opaque.y, expected_inset);
    assert_eq!(opaque.width, win.width - expected_inset * 2);
    assert_eq!(opaque.height, win.height - expected_inset * 2);
    let layers = [
        FragmentLayer {
            destination: outer,
            opaque: outer,
        },
        FragmentLayer {
            destination: wayland_window_outer_rect(&win),
            opaque,
        },
    ];
    packed(&layers, outer, 3008, 2944)
        .expect("2880x1750 CSD Chrome with rounded transparent corners must fit 3008x2944 atlas");
}

#[test]
fn cropped_csd_damage_outside_inset_opaque_rect_stays_reusable() {
    let outer = rect(0, 0, 2880, 1750);
    let mut win = window(outer, 0xff);
    win.server_decoration = false;
    win.frame = outer;
    win.width = outer.width;
    win.height = outer.height;
    win.stride_pixels = outer.width;
    let mut pixels = vec![0xff22_3344_u32; outer.width * outer.height];
    // Transparent rounded corners outside the proven opaque inset box.
    pixels[0] = 0x0000_0000;
    pixels[outer.width - 1] = 0x0000_0000;
    win.pixels = Arc::new(pixels);

    let mut cache = Vec::new();
    let opaque_local = cached_opaque_wayland_interior(&mut cache, &win);
    assert!(!opaque_local.is_empty());
    assert!(opaque_local.x > 0 && opaque_local.y > 0);

    let stride = 3008_usize;
    let mut atlas = vec![0_u32; stride * 1800];
    let binding = CroppedWaylandBinding {
        surface_id: 1,
        content_version: 1,
        outer,
        focused: true,
        opaque_local,
        fragments: vec![(outer, rect(1, 1, outer.width, outer.height))],
    };
    let mut damage = Vec::new();
    assert!(
        super::super::copy_wayland_damage_to_fragments(
            &mut atlas,
            stride,
            &binding,
            &win,
            outer,
            &mut damage,
        )
        .unwrap(),
        "full-window CSD commit touching transparent rounded corners must stay reusable"
    );
    assert_eq!(damage, vec![rect(1, 1, outer.width, outer.height)]);

    // A translucent pixel INSIDE `opaque_local` MUST still invalidate occlusion.
    Arc::make_mut(&mut win.pixels)[(opaque_local.y + 1) * outer.width + opaque_local.x + 1] =
        0x7f00_0000;
    let mut invalidated = Vec::new();
    assert!(
        !super::super::copy_wayland_damage_to_fragments(
            &mut atlas,
            stride,
            &binding,
            &win,
            outer,
            &mut invalidated,
        )
        .unwrap(),
        "translucent pixel inside proven opaque interior must invalidate occlusion"
    );
}

#[test]
fn single_pass_opaque_subrect_handles_full_inset_and_translucent_windows() {
    let mut win = window(rect(0, 0, 200, 160), 0xff);
    win.server_decoration = false;
    win.width = 200;
    win.height = 160;
    win.stride_pixels = 200;
    win.pixels = Arc::new(vec![0xff11_2233; 200 * 160]);
    assert_eq!(
        wayland_opaque_subrect_local(&win, 200, 160),
        rect(0, 0, 200, 160),
        "fully opaque window returns full rect"
    );

    // Non-corner border pixel translucent -> falls back to inset box.
    let inset = crate::layout::window_radius().max(24);
    Arc::make_mut(&mut win.pixels)[2 * 200 + 100] = 0x8011_2233;
    assert_eq!(
        wayland_opaque_subrect_local(&win, 200, 160),
        rect(inset, inset, 200 - inset * 2, 160 - inset * 2)
    );

    // Interior pixel translucent -> empty.
    Arc::make_mut(&mut win.pixels)[(inset + 5) * 200 + inset + 5] = 0x8011_2233;
    assert_eq!(wayland_opaque_subrect_local(&win, 200, 160), Rect::empty());

    // XRGB buffers (`!has_alpha`) are opaque in O(1) without pixel scanning.
    win.has_alpha = false;
    assert_eq!(
        wayland_opaque_subrect_local(&win, 200, 160),
        rect(0, 0, 200, 160),
        "XRGB surface must treat the whole frame as opaque in O(1)"
    );
}

#[test]
fn retained_region_classification_reuses_exact_and_subrect_interiors() {
    let prev = [AtlasRegionEntry {
        atlas_rect: rect(1, 220, 2880, 1700),
        source_rect: rect(0, 0, 2880, 1700),
        kind: AtlasRegionKind::WaylandCsd { surface_id: 3 },
        content_version: 42,
    }];
    assert_eq!(
        classify_retained_atlas_region(Some(&prev), &prev[0]),
        RetainedAtlasAction::ReuseAll
    );
    let subrect = AtlasRegionEntry {
        atlas_rect: rect(1, 220, 2880, 800),
        source_rect: rect(0, 0, 2880, 800),
        kind: AtlasRegionKind::WaylandCsd { surface_id: 3 },
        content_version: 42,
    };
    assert_eq!(
        classify_retained_atlas_region(Some(&prev), &subrect),
        RetainedAtlasAction::ReuseInteriorOnly
    );
    let shifted_source = AtlasRegionEntry {
        source_rect: rect(0, 10, 2880, 800),
        ..subrect
    };
    assert_eq!(
        classify_retained_atlas_region(Some(&prev), &shifted_source),
        RetainedAtlasAction::WriteAndDiff
    );
    let newer_version = AtlasRegionEntry {
        content_version: 43,
        ..prev[0]
    };
    assert_eq!(
        classify_retained_atlas_region(Some(&prev), &newer_version),
        RetainedAtlasAction::WriteAndDiff
    );
}
