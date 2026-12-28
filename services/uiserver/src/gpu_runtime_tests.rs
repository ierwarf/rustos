// SPDX-License-Identifier: MIT

use super::{
    AtlasDamageEpoch, DvmGpuAtlasDamage, GPU_COMPLETION_TIMEOUT, GPU_FIRST_FRAME_TIMEOUT,
    GPU_FRAME_INTERVAL, GPU_INITIALIZATION_RETAINS_BOOT_CLASS, GPU_PROVIDER_HEALTH_INTERVAL,
    GpuCompositorRuntime, GpuProviderAdmission, Rect, completion_query_deadline, completion_wait_origin, GPU_STALL_REQUERY,
    copy_atlas_damage_to_slot, diff_and_commit_incremental_rebuild, difference_bounds,
    difference_damage_into, gpu_completion_timed_out, gpu_provider_admission,
    gpu_ready_retry_backoff, FramePacer, reconstruction_damage_within_budget,
    rebase_private_atlas, snapshot_damage_for_slot,
};
use crate::sys::DisplayInfo;
use rustos_user_abi::device::{DISPLAY_INFO_FLAG_DVM_SCANOUT, DISPLAY_INFO_FLAG_GPU_COMPOSITOR};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

fn display_with_flags(flags: u32) -> DisplayInfo {
    DisplayInfo {
        width: 1600,
        height: 900,
        stride_bytes: 7168,
        bytes_per_pixel: 4,
        pixel_format: 1,
        flags,
        generation: 1,
    }
}

#[test]
fn boot_present_contention_retries_provider_admission_but_not_stale_generation() {
    use super::{EAGAIN, EINVAL, ENODEV, ESTALE, provider_snapshot};
    for errno in [EAGAIN, ENODEV] {
        assert_eq!(provider_snapshot::<u32>(Err(errno)), Ok(None));
    }
    for errno in [ESTALE, EINVAL] {
        assert_eq!(provider_snapshot::<u32>(Err(errno)), Err(errno));
    }
    assert_eq!(provider_snapshot(Ok(7)), Ok(Some(7)));
}

#[test]
fn gpu_provider_retry_backoff_is_bounded_and_exponential() {
    assert_eq!(gpu_ready_retry_backoff(1), Duration::from_millis(50));
    assert_eq!(gpu_ready_retry_backoff(2), Duration::from_millis(100));
    assert_eq!(gpu_ready_retry_backoff(3), Duration::from_millis(200));
    assert_eq!(gpu_ready_retry_backoff(4), Duration::from_millis(400));
    assert_eq!(
        gpu_ready_retry_backoff(u32::MAX),
        Duration::from_millis(400)
    );
}

#[test]
fn dvm_gpu_admission_waits_without_hiding_behind_software() {
    assert_eq!(
        gpu_provider_admission(display_with_flags(0)),
        GpuProviderAdmission::SoftwareFallback
    );
    assert_eq!(
        gpu_provider_admission(display_with_flags(DISPLAY_INFO_FLAG_DVM_SCANOUT)),
        GpuProviderAdmission::WaitForDvmGpu
    );
    assert_eq!(
        gpu_provider_admission(display_with_flags(
            DISPLAY_INFO_FLAG_DVM_SCANOUT | DISPLAY_INFO_FLAG_GPU_COMPOSITOR,
        )),
        GpuProviderAdmission::Ready
    );
    assert_eq!(
        gpu_provider_admission(display_with_flags(DISPLAY_INFO_FLAG_GPU_COMPOSITOR)),
        GpuProviderAdmission::Invalid
    );
}

#[test]
fn mandatory_gpu_wait_never_admits_cpu_present_as_retry() {
    assert!(GpuCompositorRuntime::SoftwareFallback.admits_cpu_present());
    let waiting = GpuCompositorRuntime::Waiting {
        deadline: Instant::now() + Duration::from_secs(1),
        next_probe: Instant::now(),
        initialization: None,
    };
    assert!(!waiting.admits_cpu_present());
}

#[test]
fn mandatory_gpu_initialization_retains_boot_critical_class_until_result() {
    assert!(GPU_INITIALIZATION_RETAINS_BOOT_CLASS);
}

#[test]
fn idle_provider_revoke_has_a_bounded_low_rate_probe() {
    assert!(GPU_PROVIDER_HEALTH_INTERVAL <= Duration::from_millis(100));
    assert!(GPU_PROVIDER_HEALTH_INTERVAL >= Duration::from_millis(10));
    assert_eq!(
        gpu_provider_admission(display_with_flags(DISPLAY_INFO_FLAG_DVM_SCANOUT)),
        GpuProviderAdmission::WaitForDvmGpu
    );
}

#[test]
fn difference_bounds_is_empty_for_identical_atlases() {
    let atlas = vec![0_u32; 4 * 3];
    assert_eq!(difference_bounds(&atlas, &atlas, 4, 3, 4), None);
}

#[test]
fn difference_bounds_covers_only_the_changed_rectangle() {
    let previous = vec![0_u32; 6 * 4];
    let mut next = previous.clone();
    next[1 + 6] = 1;
    next[4 + 3 * 6] = 2;
    assert_eq!(
        difference_bounds(&previous, &next, 5, 4, 6),
        Some(Rect {
            x: 1,
            y: 1,
            width: 4,
            height: 3,
        })
    );
}

#[test]
fn difference_bounds_rejects_incompatible_geometry() {
    assert_eq!(difference_bounds(&[0; 4], &[0; 5], 2, 2, 2), None);
    assert_eq!(difference_bounds(&[0; 4], &[0; 4], 3, 2, 2), None);
}

#[test]
fn difference_damage_keeps_distant_bands_and_merges_only_identical_adjacent_spans() {
    let (width, height, stride) = (12, 12, 14);
    let previous = vec![0; stride * height];
    let mut next = previous.clone();
    next[stride + 2..stride + 5].fill(1);
    next[2 * stride + 2..2 * stride + 5].fill(2);
    next[3 * stride + 3..3 * stride + 6].fill(3);
    next[8 * stride + 9] = 4;
    let mut damage = Vec::new();
    difference_damage_into(&previous, &next, width, height, stride, &mut damage).unwrap();
    assert_eq!(damage, vec![
        DvmGpuAtlasDamage { x: 2, y: 1, width: 3, height: 2 },
        DvmGpuAtlasDamage { x: 3, y: 3, width: 3, height: 1 },
        DvmGpuAtlasDamage { x: 9, y: 8, width: 1, height: 1 },
    ]);
    assert!(driver_domain_protocol::dvm_gpu_atlas_damage_is_valid(
        &damage, width as u32, height as u32, false,
    ));
}

#[test]
fn difference_damage_collapses_at_the_wire_cap_and_keeps_later_changes() {
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    let (width, height, stride) = (3, limit * 2 + 3, 5);
    let previous = vec![0; stride * height];
    let mut next = previous.clone();
    for band in 0..limit {
        next[band * 2 * stride + band % width] = 1;
    }
    let mut damage = Vec::new();
    difference_damage_into(&previous, &next, width, height, stride, &mut damage).unwrap();
    assert_eq!(damage.len(), limit, "the exact wire cap is still representable");
    let capacity = damage.capacity();
    next[limit * 2 * stride + 2] = 2;
    next[(height - 1) * stride] = 3;
    difference_damage_into(&previous, &next, width, height, stride, &mut damage).unwrap();
    assert_eq!(damage, vec![DvmGpuAtlasDamage {
        x: 0,
        y: 0,
        width: width as u32,
        height: height as u32,
    }]);
    assert_eq!(damage.capacity(), capacity, "the reusable buffer is retained");
    let mut reconstructed = previous;
    copy_atlas_damage_to_slot(
        &mut reconstructed, &next, stride, &damage, width as u32, height as u32,
    ).unwrap();
    assert_eq!(reconstructed, next);
}

#[test]
fn difference_damage_ignores_stride_padding_and_handles_a_short_final_row() {
    let (width, height, stride) = (5, 4, 8);
    let previous = vec![0; 2 * stride + 3];
    let mut next = previous.clone();
    next[6] = 99; // padding, never sampled by the atlas image
    next[1] = 1;
    next[stride + 4] = 2;
    next[2 * stride + 2] = 3; // final present texel in the truncated third row
    let mut damage = Vec::new();
    difference_damage_into(&previous, &next, width, height, stride, &mut damage).unwrap();
    assert_eq!(damage, vec![
        DvmGpuAtlasDamage { x: 1, y: 0, width: 1, height: 1 },
        DvmGpuAtlasDamage { x: 4, y: 1, width: 1, height: 1 },
        DvmGpuAtlasDamage { x: 2, y: 2, width: 1, height: 1 },
    ]);
    let capacity = damage.capacity();
    difference_damage_into(&next, &next, width, height, stride, &mut damage).unwrap();
    assert!(damage.is_empty(), "a reused output cannot retain old damage");
    assert_eq!(damage.capacity(), capacity);
    assert!(difference_damage_into(
        &previous, &next[..next.len() - 1], width, height, stride, &mut damage,
    ).is_err());
    assert!(damage.is_empty());
}

#[test]
fn cold_desktop_slices_restart_on_version_change_and_leave_padding_clear() {
    let height = super::DESKTOP_PATCH_ROWS + 1;
    let width = 19;
    let mut seed = super::ColdDesktop {
        entry: super::AtlasRegionEntry {
            atlas_rect: Rect { x: 1, y: 1, width, height },
            source_rect: Rect { x: 0, y: 0, width, height },
            kind: super::AtlasRegionKind::Desktop,
            content_version: 1,
        },
        next_row: 0,
    };
    let stride = width + 5;
    let mut atlas = vec![0; stride * (height + 2)];
    let mut pixels = vec![1; width * height];
    assert!(!seed.advance(1, &pixels, &mut atlas, stride).unwrap());
    assert_eq!(atlas[height * stride + 1], 0);
    pixels.fill(2);
    assert!(!seed.advance(2, &pixels, &mut atlas, stride).unwrap());
    assert!(seed.advance(2, &pixels, &mut atlas, stride).unwrap());
    assert_eq!(seed.entry.content_version, 2);
    for (y, row) in atlas.chunks_exact(stride).enumerate() {
        for (x, pixel) in row.iter().enumerate() {
            let inside = (1..=width).contains(&x) && (1..=height).contains(&y);
            assert_eq!(*pixel, if inside { 0xff00_0002 } else { 0 });
        }
    }
}

#[test]
fn frame_deadline_is_spacing_from_submission_not_a_phase_grid() {
    let origin = Instant::now();
    let mut pace = FramePacer::ready(origin);
    pace.accepted(origin);
    assert_eq!(pace.deadline(false, true), origin + GPU_FRAME_INTERVAL);
    let later = origin + Duration::from_millis(49);
    assert!(pace.deadline(false, true) < later);
    pace.accepted(later);
    assert_eq!(pace.deadline(false, true), later + GPU_FRAME_INTERVAL);
}

#[test]
fn input_can_advance_only_a_retired_frame_and_repays_the_entire_interval() {
    let origin = Instant::now();
    let mut pace = FramePacer::ready(origin);
    let mut previous = origin;
    pace.accepted(origin);
    for turn in 1..=128 {
        let regular = origin + GPU_FRAME_INTERVAL * turn;
        assert_eq!(pace.deadline(false, true), regular);
        assert_eq!(pace.deadline(true, false), regular);
        let early = pace.deadline(true, true);
        assert!(early >= previous + GPU_FRAME_INTERVAL / 2);
        assert!(early < regular && early + GPU_FRAME_INTERVAL >= regular);
        pace.accepted(early);
        previous = early;
    }
    pace.defer(previous);
    assert_eq!(pace.deadline(true, true), pace.deadline(false, true));
    assert!(pace.deadline(true, true) >= previous + GPU_FRAME_INTERVAL);
}

#[test]
fn client_repaint_does_not_preempt_the_next_periodic_input() {
    let origin = Instant::now();
    let mut pace = FramePacer::ready(origin);
    pace.observe_input(origin);
    pace.accepted(origin);
    let arrival = origin + GPU_FRAME_INTERVAL + Duration::from_micros(400);
    assert!(pace.deadline(false, true) > arrival);
    assert!(pace.deadline(true, true) <= arrival);
    let client = pace.deadline(false, true);
    assert!(client <= origin + Duration::from_secs(1) / 60);
    pace.accepted(client);
    assert_eq!(pace.deadline(false, true), client + GPU_FRAME_INTERVAL);
}

#[test]
fn periodic_input_escapes_a_fixed_three_ms_phase_without_extra_submits() {
    let origin = Instant::now();
    let mut pace = FramePacer::ready(origin);
    let half = GPU_FRAME_INTERVAL / 2;
    pace.accepted(origin);
    pace.accepted(origin + half);
    pace.accepted(origin + GPU_FRAME_INTERVAL);
    let mut previous = origin + GPU_FRAME_INTERVAL;
    let mut event = origin + GPU_FRAME_INTERVAL * 2 - Duration::from_millis(3);
    let mut merged = 0;
    for frame in 2..130 {
        let regular = origin + GPU_FRAME_INTERVAL * (frame + 1);
        assert_eq!(pace.regular, regular);
        assert_eq!(pace.deadline(false, true), regular.max(previous + Duration::from_secs(1) / 60));
        pace.observe_input(event);
        let deadline = pace.deadline(true, true);
        pace.observe_input(event + Duration::from_micros(100));
        assert_eq!(pace.deadline(true, true), deadline, "retry cannot extend a hold");
        assert_eq!(pace.deadline(true, false), regular);
        let start = deadline.max(event);
        assert!(start >= previous + half && start + GPU_FRAME_INTERVAL >= regular);
        assert!(start - event <= Duration::from_secs(1) / 60);
        if frame > 4 { assert_eq!(start, event); }
        pace.accepted(start);
        previous = start;
        event += GPU_FRAME_INTERVAL;
        if event <= start {
            merged += 1;
            event += GPU_FRAME_INTERVAL;
        }
    }
    assert_eq!(merged, 1);
}

#[test]
fn completion_timeout_separates_activation_from_steady_state() {
    let submitted_at = Instant::now();
    let activation_deadline = submitted_at + GPU_FIRST_FRAME_TIMEOUT;
    assert!(!gpu_completion_timed_out(
        submitted_at,
        activation_deadline,
        true,
        submitted_at + GPU_COMPLETION_TIMEOUT - Duration::from_nanos(1),
    ));
    assert!(gpu_completion_timed_out(
        submitted_at,
        activation_deadline,
        true,
        submitted_at + GPU_COMPLETION_TIMEOUT,
    ));
    assert!(!gpu_completion_timed_out(
        submitted_at,
        activation_deadline,
        false,
        activation_deadline - Duration::from_nanos(1),
    ));
    assert!(gpu_completion_timed_out(
        submitted_at,
        activation_deadline,
        false,
        activation_deadline,
    ));
}

#[test]
fn snapshot_damage_keeps_partial_patch_for_exact_slot_predecessor() {
    let requested = [DvmGpuAtlasDamage {
        x: 7,
        y: 11,
        width: 13,
        height: 17,
    }];
    assert_eq!(
        snapshot_damage_for_slot(8, 9, &requested, &VecDeque::new(), 1600, 900),
        Ok(requested.to_vec())
    );
}

#[test]
fn exact_predecessor_damage_is_normalized_for_the_wire_contract() {
    let requested = [
        DvmGpuAtlasDamage { x: 2, y: 3, width: 8, height: 9 },
        DvmGpuAtlasDamage { x: 5, y: 7, width: 8, height: 9 },
        DvmGpuAtlasDamage { x: 50, y: 60, width: 1, height: 1 },
    ];
    let damage = snapshot_damage_for_slot(8, 9, &requested, &VecDeque::new(), 128, 128)
        .unwrap();
    assert!(driver_domain_protocol::dvm_gpu_atlas_damage_is_valid(
        &damage, 128, 128, false,
    ));
    assert_eq!(damage.len(), 2);
    let source: Vec<u32> = (0..128 * 128).collect();
    let mut destination = vec![u32::MAX; source.len()];
    copy_atlas_damage_to_slot(&mut destination, &source, 128, &damage, 128, 128).unwrap();
    for rect in requested {
        for y in rect.y..rect.y + rect.height {
            let start = (y * 128 + rect.x) as usize;
            let end = start + rect.width as usize;
            assert_eq!(&destination[start..end], &source[start..end]);
        }
    }

    let fragmented: Vec<_> = (0..65).map(|index| DvmGpuAtlasDamage {
        x: index * 2,
        y: 0,
        width: 1,
        height: 1,
    }).collect();
    let damage = snapshot_damage_for_slot(8, 9, &fragmented, &VecDeque::new(), 256, 4)
        .unwrap();
    assert_eq!(damage.len(), 1);
    assert!(damage[0].is_full_atlas(256, 4));
}

#[test]
fn rejected_overlap_never_partially_writes_a_slot() {
    let source = vec![1; 256];
    let mut destination = vec![0; 256];
    let damage = [
        DvmGpuAtlasDamage { x: 0, y: 0, width: 16, height: 8 },
        DvmGpuAtlasDamage { x: 0, y: 4, width: 16, height: 8 },
    ];
    assert_eq!(
        copy_atlas_damage_to_slot(&mut destination, &source, 16, &damage, 16, 16),
        Err(super::EINVAL),
    );
    assert!(destination.iter().all(|&pixel| pixel == 0));
}

#[test]
fn slot_mapping_copy_changes_only_validated_damage() {
    let source = (0_u32..32).collect::<Vec<_>>();
    let mut destination = vec![u32::MAX; 32];
    let damage = [DvmGpuAtlasDamage {
        x: 2,
        y: 1,
        width: 3,
        height: 2,
    }];
    copy_atlas_damage_to_slot(&mut destination, &source, 8, &damage, 8, 4)
        .expect("copy bounded atlas damage");
    for index in 0..32 {
        let x = index % 8;
        let y = index / 8;
        if (2..5).contains(&x) && (1..3).contains(&y) {
            assert_eq!(destination[index], source[index]);
        } else {
            assert_eq!(destination[index], u32::MAX);
        }
    }
}

#[test]
fn slot_mapping_streams_large_unaligned_rows_exactly() {
    let source = (0_u32..257).collect::<Vec<_>>();
    let mut allocation = vec![u32::MAX; 258];
    let destination = &mut allocation[1..258];
    let damage = [DvmGpuAtlasDamage {
        x: 1,
        y: 0,
        width: 255,
        height: 1,
    }];
    copy_atlas_damage_to_slot(destination, &source, 257, &damage, 257, 1)
        .expect("stream bounded atlas damage");
    assert_eq!(destination[0], u32::MAX);
    assert_eq!(&destination[1..256], &source[1..256]);
    assert_eq!(destination[256], u32::MAX);
}

#[test]
fn snapshot_damage_forces_full_copy_for_uninitialized_or_stale_slot() {
    let requested = [DvmGpuAtlasDamage {
        x: 7,
        y: 11,
        width: 13,
        height: 17,
    }];
    let full = vec![DvmGpuAtlasDamage {
        x: 0,
        y: 0,
        width: 1600,
        height: 900,
    }];
    assert_eq!(
        snapshot_damage_for_slot(0, 1, &requested, &VecDeque::new(), 1600, 900),
        Ok(full.clone())
    );
    assert_eq!(
        snapshot_damage_for_slot(6, 9, &requested, &VecDeque::new(), 1600, 900),
        Ok(full)
    );
}

#[test]
fn snapshot_damage_replays_bounded_history_for_rotated_slot() {
    let history = VecDeque::from([
        AtlasDamageEpoch {
            epoch: 7,
            damage: vec![DvmGpuAtlasDamage {
                x: 10,
                y: 20,
                width: 4,
                height: 5,
            }],
        },
        AtlasDamageEpoch {
            epoch: 8,
            damage: vec![DvmGpuAtlasDamage {
                x: 30,
                y: 40,
                width: 6,
                height: 7,
            }],
        },
    ]);
    let requested = [DvmGpuAtlasDamage {
        x: 50,
        y: 60,
        width: 8,
        height: 9,
    }];
    assert_eq!(
        snapshot_damage_for_slot(6, 9, &requested, &history, 1600, 900),
        Ok(vec![
            DvmGpuAtlasDamage {
                x: 10,
                y: 20,
                width: 4,
                height: 5,
            },
            DvmGpuAtlasDamage {
                x: 30,
                y: 40,
                width: 6,
                height: 7,
            },
            DvmGpuAtlasDamage {
                x: 50,
                y: 60,
                width: 8,
                height: 9,
            },
        ])
    );
}

#[test]
fn snapshot_damage_merges_only_overlapping_history() {
    let history = VecDeque::from([AtlasDamageEpoch {
        epoch: 2,
        damage: vec![DvmGpuAtlasDamage {
            x: 10,
            y: 10,
            width: 10,
            height: 10,
        }],
    }]);
    let requested = [DvmGpuAtlasDamage {
        x: 15,
        y: 15,
        width: 10,
        height: 10,
    }];
    assert_eq!(
        snapshot_damage_for_slot(1, 3, &requested, &history, 1600, 900),
        Ok(vec![DvmGpuAtlasDamage {
            x: 10,
            y: 10,
            width: 15,
            height: 15,
        }])
    );
}

#[test]
fn slot_reconstruction_budget_rejects_atlas_amplification() {
    assert!(reconstruction_damage_within_budget(100 * 100, 1600, 900));
    assert!(reconstruction_damage_within_budget(180_000, 1600, 900));
    assert!(!reconstruction_damage_within_budget(180_001, 1600, 900));
    assert!(!reconstruction_damage_within_budget(1600 * 900, 1600, 900));
}

#[test]
fn difference_bounds_matches_a_per_pixel_scan() {
    fn per_pixel(
        previous: &[u32],
        next: &[u32],
        width: usize,
        height: usize,
        stride: usize,
    ) -> Option<Rect> {
        let (mut left, mut top, mut right, mut bottom) = (width, height, 0, 0);
        for y in 0..height {
            for x in 0..width {
                let index = y * stride + x;
                if previous.get(index) != next.get(index) {
                    left = left.min(x);
                    top = top.min(y);
                    right = right.max(x + 1);
                    bottom = bottom.max(y + 1);
                }
            }
        }
        (left < right && top < bottom).then(|| Rect {
            x: left,
            y: top,
            width: right - left,
            height: bottom - top,
        })
    }
    let (width, height, stride) = (37_usize, 23_usize, 41_usize);
    let base: Vec<u32> = (0..stride * height).map(|i| i as u32 * 7).collect();
    for (x, y) in [(0, 0), (36, 22), (5, 9), (36, 0), (0, 22)] {
        let mut next = base.clone();
        next[y * stride + x] ^= 1;
        assert_eq!(
            difference_bounds(&base, &next, width, height, stride),
            per_pixel(&base, &next, width, height, stride),
            "pixel ({x}, {y})"
        );
    }
    let mut next = base.clone();
    next[3 * stride + 30] ^= 1;
    next[17 * stride + 2] ^= 1;
    assert_eq!(
        difference_bounds(&base, &next, width, height, stride),
        per_pixel(&base, &next, width, height, stride)
    );
    // Padding between rows is not part of the image.
    let mut padded = base.clone();
    padded[4 * stride + width + 1] ^= 1;
    assert_eq!(
        difference_bounds(&base, &padded, width, height, stride),
        None
    );
}

#[test]
fn queued_frame_deadline_starts_at_predecessor_completion() {
    let submitted_at = Instant::now();
    let completed_at = submitted_at + Duration::from_millis(40);
    assert_eq!(
        completion_wait_origin(submitted_at, completed_at),
        completed_at
    );
    assert_eq!(
        completion_wait_origin(completed_at, submitted_at),
        completed_at
    );
}

#[test]
fn repacked_fragment_damage_reconstructs_every_rotated_slot_pixel() {
    // Moving an occluder can move cropped sources in atlas space, including
    // clearing old regions. Both writes AND clears must reach an older slot.
    let width = 16;
    let height = 12;
    let mut old = vec![0; width * height];
    old[2 * width + 3..2 * width + 8].fill(0xff123456);
    let mut intermediate = old.clone();
    intermediate[2 * width + 3..2 * width + 8].fill(0);
    intermediate[5 * width + 1..5 * width + 6].fill(0xff123456);
    let mut desired = intermediate.clone();
    desired[10 * width + 11] = 0xff654321;
    let mut first = Vec::new();
    difference_damage_into(&old, &intermediate, width, height, width, &mut first).unwrap();
    let mut requested = Vec::new();
    difference_damage_into(&intermediate, &desired, width, height, width, &mut requested).unwrap();
    let history = VecDeque::from([AtlasDamageEpoch {
        epoch: 2,
        damage: first,
    }]);
    let damage =
        snapshot_damage_for_slot(1, 3, &requested, &history, width as u32, height as u32).unwrap();
    assert_eq!(
        damage.len(),
        3,
        "old clear, repacked content, and distant cursor stay separate"
    );
    copy_atlas_damage_to_slot(
        &mut old,
        &desired,
        width,
        &damage,
        width as u32,
        height as u32,
    )
    .unwrap();
    assert_eq!(
        old, desired,
        "cleared storage cannot reappear on slot rotation"
    );
}

#[test]
fn incremental_diff_and_commit_reconstructs_rotated_slot_across_epochs() {
    let (width, height, stride) = (64_usize, 48_usize, 64_usize);
    // Epoch 1: baseline atlas and Slot 0 snapshot.
    let mut atlas = vec![0_u32; stride * height];
    for y in 1..21 {
        atlas[y * stride + 1..y * stride + 41].fill(0xff11_2233);
    }
    let mut slot0 = atlas.clone();

    // Epoch 2: incremental rebuild with one changed outer region (popup) and one
    // border-only sub-rect (shrunk window at (1, 1, 40, 10) inside (1, 1, 40, 20)).
    let mut scratch = vec![0xdead_beef_u32; stride * height];
    let popup_outer = Rect { x: 42, y: 0, width: 12, height: 12 };
    for y in popup_outer.y..popup_outer.y + popup_outer.height {
        scratch[y * stride + popup_outer.x..y * stride + popup_outer.x + popup_outer.width].fill(0);
    }
    for y in 1..11 {
        scratch[y * stride + 43..y * stride + 53].fill(0xffaa_bbcc);
    }
    let shrunk_inner = Rect { x: 1, y: 1, width: 40, height: 10 };
    let mut damage_e2 = Vec::new();
    diff_and_commit_incremental_rebuild(
        &mut atlas,
        &scratch,
        width,
        height,
        stride,
        &[popup_outer],
        &[shrunk_inner],
        &mut damage_e2,
    )
    .unwrap();
    assert!(driver_domain_protocol::dvm_gpu_atlas_damage_is_valid(
        &damage_e2,
        width as u32,
        height as u32,
        false,
    ));
    // Verify border row y=11 (just below shrunk_inner) was zeroed in atlas.
    assert!(atlas[11 * stride..11 * stride + 42].iter().all(|&p| p == 0));
    // Verify interior of shrunk_inner stayed intact.
    assert!(atlas[5 * stride + 1..5 * stride + 41].iter().all(|&p| p == 0xff11_2233));
    // Verify popup pixels landed in atlas.
    assert!(atlas[5 * stride + 43..5 * stride + 53].iter().all(|&p| p == 0xffaa_bbcc));

    // Epoch 3: popup moves to (42, 20, 12, 12), reusing nothing from epoch 2's popup.
    let popup2_outer = Rect { x: 42, y: 20, width: 12, height: 12 };
    for y in popup2_outer.y..popup2_outer.y + popup2_outer.height {
        scratch[y * stride + popup2_outer.x..y * stride + popup2_outer.x + popup2_outer.width].fill(0);
    }
    for y in 21..31 {
        scratch[y * stride + 43..y * stride + 53].fill(0xff44_5566);
    }
    let mut damage_e3 = Vec::new();
    diff_and_commit_incremental_rebuild(
        &mut atlas,
        &scratch,
        width,
        height,
        stride,
        &[popup2_outer],
        &[],
        &mut damage_e3,
    )
    .unwrap();

    // Replay epochs 2 + 3 into Slot 0 (which still holds epoch 1): slot must equal atlas everywhere.
    let history = VecDeque::from([AtlasDamageEpoch {
        epoch: 2,
        damage: damage_e2,
    }]);
    let replay =
        snapshot_damage_for_slot(1, 3, &damage_e3, &history, width as u32, height as u32).unwrap();
    copy_atlas_damage_to_slot(
        &mut slot0,
        &atlas,
        stride,
        &replay,
        width as u32,
        height as u32,
    )
    .unwrap();
    assert_eq!(slot0, atlas, "rotated slot must match authoritative atlas everywhere");
}

#[test]
fn incremental_diff_collapses_at_wire_cap_and_still_commits_every_pixel() {
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    let (width, height, stride) = (16_usize, limit * 2 + 4, 16_usize);
    let mut atlas = vec![0_u32; stride * height];
    let mut scratch = atlas.clone();
    let mut changed_rects = Vec::new();
    for band in 0..limit + 2 {
        let y = band * 2;
        scratch[y * stride + (band % width)] = 0xff00_0001 + band as u32;
        changed_rects.push(Rect { x: 0, y, width, height: 1 });
    }
    let mut damage = Vec::new();
    diff_and_commit_incremental_rebuild(
        &mut atlas,
        &scratch,
        width,
        height,
        stride,
        &changed_rects,
        &[],
        &mut damage,
    )
    .unwrap();
    assert_eq!(damage.len(), 1, "exceeding wire cap collapses to bounding box");
    assert_eq!(atlas, scratch, "every changed pixel must still commit after collapse");
}

#[test]
fn incremental_diff_on_3008x2944_atlas_matches_full_diff_for_localized_change() {
    let (width, height, stride) = (3008_usize, 2944_usize, 3008_usize);
    let mut atlas = vec![0xff10_2030_u32; stride * height];
    let mut scratch = atlas.clone();
    let popup = Rect { x: 100, y: 200, width: 400, height: 300 };
    for y in popup.y..popup.y + popup.height {
        scratch[y * stride + popup.x..y * stride + popup.x + popup.width].fill(0xffaa_bbcc);
    }

    let mut full_damage = Vec::new();
    difference_damage_into(&atlas, &scratch, width, height, stride, &mut full_damage).unwrap();

    let mut inc_damage = Vec::new();
    diff_and_commit_incremental_rebuild(
        &mut atlas,
        &scratch,
        width,
        height,
        stride,
        &[popup],
        &[],
        &mut inc_damage,
    )
    .unwrap();

    assert_eq!(inc_damage, full_damage);
    assert_eq!(atlas, scratch);
}

#[test]
fn stalled_completion_requery_is_throttled_and_healthy_frame_has_no_cadence_timer() {
    let origin = Instant::now();
    // A healthy outstanding frame is only bounded by the stall deadline.
    assert_eq!(completion_query_deadline(origin, None), origin + GPU_COMPLETION_TIMEOUT);
    // After the deadline elapsed the next query is pushed out, never in the past.
    let now = origin + GPU_COMPLETION_TIMEOUT + Duration::from_millis(3);
    let next = completion_query_deadline(origin, Some(now + GPU_STALL_REQUERY));
    assert!(next > now && next - now >= GPU_STALL_REQUERY);
    assert!(GPU_COMPLETION_TIMEOUT > GPU_FRAME_INTERVAL);
}

#[test]
fn incremental_diff_collapses_per_region_without_spanning_distant_regions() {
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    let width = 32_usize;
    let height = 1000_usize;
    let stride = 32_usize;
    let mut atlas = vec![0_u32; stride * height];
    let mut scratch = atlas.clone();

    // Region A near the top has more span rows than the wire cap (curved/text-like).
    let top_region = Rect {
        x: 0,
        y: 0,
        width: 16,
        height: limit * 2 + 4,
    };
    for band in 0..limit + 2 {
        let y = band * 2;
        scratch[y * stride + (band % 16)] = 0xff11_2233;
    }
    // Region B near the bottom has a small localized change.
    let bottom_region = Rect {
        x: 16,
        y: 900,
        width: 8,
        height: 4,
    };
    for y in 901..903 {
        scratch[y * stride + 18..y * stride + 22].fill(0xff44_5566);
    }

    let mut damage = Vec::new();
    diff_and_commit_incremental_rebuild(
        &mut atlas,
        &scratch,
        width,
        height,
        stride,
        &[top_region, bottom_region],
        &[],
        &mut damage,
    )
    .unwrap();

    assert!(damage.len() <= limit);
    assert!(
        damage.iter().all(|rect| rect.y < 200 || rect.y >= 900),
        "distant untouched atlas rows must not be collapsed into a single full-atlas box: {damage:?}"
    );
    assert_eq!(atlas, scratch);
}


#[test]
fn wide_streaming_copy_preserves_unaligned_prefix_tail_and_guards() {
    for skip in 0..8 {
        for len in [63, 64, 255, 256, 257, 319, 4097] {
            let source: Vec<u32> = (0..len).map(|i| i as u32 ^ 0x52bc_790d).collect();
            let mut pixels = vec![0xaaaaaaaa; len + skip + 8];
            super::copy_row_to_atlas(&mut pixels[skip..skip + len], &source);
            super::finish_atlas_streaming_stores(true);
            assert_eq!(&pixels[skip..skip + len], source.as_slice());
            assert!(pixels[..skip].iter().chain(&pixels[skip + len..]).all(|&p| p == 0xaaaaaaaa));
        }
    }
}

#[test]
fn private_atlas_rebase_only_reads_validated_dirty_pixels() {
    let mut previous = vec![0; 18];
    let latest: Vec<u32> = (0..18).map(|i| i + 1).collect();
    let damage = [
        DvmGpuAtlasDamage { x: 1, y: 0, width: 2, height: 2 },
        DvmGpuAtlasDamage { x: 0, y: 2, width: 6, height: 1 },
    ];
    rebase_private_atlas(&mut previous, &latest, 6, &damage);
    assert_eq!(previous, [0, 2, 3, 0, 0, 0, 0, 8, 9, 0, 0, 0, 13, 14, 15, 16, 17, 18]);
}

#[test]
fn cold_zero_credit_is_single_use_and_failed_scene_is_scrubbed() {
    let mut atlas = [0; 12];
    let mut worker_cleared_exact_slot = true;
    super::clear_atlas_for_rebuild(
        &mut atlas, 12, core::mem::take(&mut worker_cleared_exact_slot), false,
    );
    // Simulate a scene that writes a high row and fails before submission.
    atlas[10] = 0xa3;
    super::clear_atlas_for_rebuild(
        &mut atlas, 12, core::mem::take(&mut worker_cleared_exact_slot), true,
    );
    assert_eq!(atlas, [0; 12]);
}

#[test]
fn diff_and_commit_full_rebuild_matches_diff_and_copy() {
    let (width, height, stride) = (73_usize, 12_usize, 80_usize);
    let initial: Vec<u32> = (0..stride * height).map(|i| i as u32).collect();
    let mut scratch = initial.clone();
    // Modify scattered rows spanning more than 32 pixels (exercises AVX2).
    scratch[1 * stride + 5] ^= 0x10;
    scratch[1 * stride + 70] ^= 0x20;
    scratch[6 * stride + 3] ^= 0x40;
    scratch[6 * stride + 40] ^= 0x80;
    scratch[11 * stride + 72] ^= 0x100;

    let mut expected_atlas = initial.clone();
    let mut expected_damage = Vec::new();
    difference_damage_into(
        &expected_atlas,
        &scratch,
        width,
        height,
        stride,
        &mut expected_damage,
    )
    .unwrap();
    expected_atlas.copy_from_slice(&scratch);

    let mut actual_atlas = initial;
    let mut actual_damage = Vec::new();
    super::diff_and_commit_full_rebuild(
        &mut actual_atlas,
        &scratch,
        width,
        height,
        stride,
        &mut actual_damage,
    )
    .unwrap();
    assert_eq!(actual_damage, expected_damage);
    assert_eq!(actual_atlas, expected_atlas);
}

#[test]
fn append_damage_rects_preserves_wire_limit_and_covers_union() {
    let limit = driver_domain_protocol::DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize;
    let mut dst: Vec<DvmGpuAtlasDamage> = (0..limit)
        .map(|i| DvmGpuAtlasDamage {
            x: 1,
            y: (i as u32) * 2,
            width: 4,
            height: 1,
        })
        .collect();
    let extra = [DvmGpuAtlasDamage {
        x: 20,
        y: 100,
        width: 10,
        height: 5,
    }];
    super::append_damage_rects(&mut dst, &extra);
    let expected_height = (((limit as u32) - 1) * 2 + 1).max(105);
    assert_eq!(dst.len(), 1);
    assert_eq!(
        dst[0],
        DvmGpuAtlasDamage {
            x: 1,
            y: 0,
            width: 29,
            height: expected_height,
        }
    );
}
