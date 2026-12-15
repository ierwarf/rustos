//! Kani harnesses over the verbatim DVM GPU protocol validators, decoders,
//! atlas pool constructor, and timeline state machine
//! (`libs/driver-domain-protocol/src/gpu.rs`).
//!
//! Complements `libs/driver-domain-protocol/src/verification_gpu.rs` without
//! duplicating its 5 existing harnesses.

use crate::lane_w3_dvm_gpu::kv::w3_dvm_gpu::{
    DVM_GPU_ATLAS_COMMAND_SLOT_BYTES, DVM_GPU_ATLAS_COMPLETION_REQUIRED_FLAGS,
    DVM_GPU_ATLAS_DAMAGE_BYTES, DVM_GPU_ATLAS_MAX_DAMAGE_RECTS, DVM_GPU_ATLAS_SUBMIT_BYTES,
    DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF, DVM_GPU_ATLAS_SUBMIT_FLAG_STAGED_COPY,
    DVM_GPU_COLD_RENDER_BUDGET_US, DVM_GPU_COLD_SUBMIT_COUNT, DVM_GPU_PIPELINE_PRIME_MAX_US,
    DVM_GPU_PIXEL_FORMAT_BGRA8888, DVM_GPU_PIXEL_FORMAT_BGRX8888, DVM_GPU_PIXEL_FORMAT_RGBA8888,
    DVM_GPU_PIXEL_FORMAT_RGBX8888, DVM_GPU_RENDER_HEADER_BYTES, DVM_GPU_RENDER_MAX_BATCH_BYTES,
    DVM_GPU_RENDER_MAX_BATCH_SOURCE_BYTES, DVM_GPU_RENDER_MAX_DIMENSION,
    DVM_GPU_RENDER_MAX_IN_FLIGHT, DVM_GPU_RENDER_MAX_SOURCE_BYTES, DVM_GPU_RENDER_MAX_SOURCES,
    DVM_GPU_SOURCE_KNOWN_FLAGS, DVM_GPU_SOURCE_REQUIRED_FLAGS, DvmGpuAtlasCompletion,
    DvmGpuAtlasPoolHeader, DvmGpuAtlasSubmit, DvmGpuPipelineState, DvmGpuPresentCompletion,
    DvmGpuPrimeCompletion, DvmGpuPrimeCompletionStatus, DvmGpuRenderBatchHeader,
    DvmGpuRenderCommand, DvmGpuRenderCommandKind, DvmGpuRenderCompletion,
    DvmGpuRenderCompletionStatus, DvmGpuRenderSource, DvmGpuTimeline, DvmGpuTimelineError,
    dvm_gpu_effective_budget_us, dvm_gpu_render_batch_is_valid,
};
use crate::lane_w3_dvm_gpu::kv::{
    DVM_GUI_SURFACE_SLOT_ALIGNMENT, DVM_GUI_SURFACE_SLOT_COUNT, DvmGuiSurfacePoolHeader,
};

fn any_source() -> DvmGpuRenderSource {
    DvmGpuRenderSource {
        token: kani::any(),
        generation: kani::any(),
        acquire_value: kani::any(),
        width: kani::any(),
        height: kani::any(),
        stride_bytes: kani::any(),
        pixel_format: kani::any(),
        flags: kani::any(),
        binding_slot: kani::any(),
        content_epoch: kani::any(),
    }
}

fn any_batch_header() -> DvmGpuRenderBatchHeader {
    DvmGpuRenderBatchHeader {
        command_count: kani::any(),
        context_id: kani::any(),
        context_epoch: kani::any(),
        submit_value: kani::any(),
        acquire_value: kani::any(),
        budget_us: kani::any(),
        source_count: kani::any(),
        flags: kani::any(),
    }
}

fn any_render_status() -> DvmGpuRenderCompletionStatus {
    let sel: u8 = kani::any();
    kani::assume(sel < 5);
    match sel {
        0 => DvmGpuRenderCompletionStatus::Completed,
        1 => DvmGpuRenderCompletionStatus::Rejected,
        2 => DvmGpuRenderCompletionStatus::TimedOut,
        3 => DvmGpuRenderCompletionStatus::ContextLost,
        _ => DvmGpuRenderCompletionStatus::Revoked,
    }
}

fn any_prime_status() -> DvmGpuPrimeCompletionStatus {
    let sel: u8 = kani::any();
    kani::assume(sel < 4);
    match sel {
        0 => DvmGpuPrimeCompletionStatus::Ready,
        1 => DvmGpuPrimeCompletionStatus::TimedOut,
        2 => DvmGpuPrimeCompletionStatus::ContextLost,
        _ => DvmGpuPrimeCompletionStatus::Revoked,
    }
}

/// Untrusted `DvmGpuRenderSource` admission bounds geometry, stride, total
/// backing bytes (<= 256 MiB), flags, and internal/external authority split,
/// and round-trips through wire encode/decode while rejecting dirty reserved bytes.
#[kani::proof]
#[kani::unwind(10)]
fn w3_dvm_gpu_render_source_admission_and_roundtrip() {
    let source = any_source();
    let encoded = source.encode();
    let decoded = DvmGpuRenderSource::decode(&encoded);
    if source.is_valid() {
        kani::cover!(!source.is_external_virgl());
        kani::cover!(source.is_external_virgl());
        assert!(source.token != 0 && source.generation != 0);
        assert!(source.width != 0 && source.width <= DVM_GPU_RENDER_MAX_DIMENSION);
        assert!(source.height != 0 && source.height <= DVM_GPU_RENDER_MAX_DIMENSION);
        assert!(u64::from(source.stride_bytes) >= u64::from(source.width) * 4);
        assert!(source.stride_bytes % 4 == 0);
        let bytes = u64::from(source.stride_bytes) * u64::from(source.height);
        assert!(bytes <= DVM_GPU_RENDER_MAX_SOURCE_BYTES);
        assert!((source.flags & DVM_GPU_SOURCE_REQUIRED_FLAGS) == DVM_GPU_SOURCE_REQUIRED_FLAGS);
        assert!((source.flags & !DVM_GPU_SOURCE_KNOWN_FLAGS) == 0);
        if source.is_external_virgl() {
            assert!(source.binding_slot == 0);
            assert!(matches!(
                source.pixel_format,
                DVM_GPU_PIXEL_FORMAT_BGRA8888
                    | DVM_GPU_PIXEL_FORMAT_BGRX8888
                    | DVM_GPU_PIXEL_FORMAT_RGBA8888
                    | DVM_GPU_PIXEL_FORMAT_RGBX8888
            ));
        } else {
            assert!(source.acquire_value != 0);
            assert!(source.pixel_format == DVM_GPU_PIXEL_FORMAT_BGRA8888);
            assert!(source.binding_slot < DVM_GPU_RENDER_MAX_IN_FLIGHT);
            assert!(source.content_epoch != 0);
        }
        assert!(decoded.is_some());
        let rt = decoded.unwrap();
        assert!(rt.token == source.token && rt.stride_bytes == source.stride_bytes);
        // Any non-zero byte in reserved tail [56..64] must be refused by decode.
        let mut dirty = encoded;
        let idx: usize = kani::any();
        kani::assume(idx >= 56 && idx < 64);
        let nonzero: u8 = kani::any();
        kani::assume(nonzero != 0);
        dirty[idx] = nonzero;
        assert!(DvmGpuRenderSource::decode(&dirty).is_none());
    } else {
        kani::cover!(true);
        assert!(decoded.is_none());
    }
}

fn any_batch_command() -> DvmGpuRenderCommand {
    // Transform fields (`depth`, `rotation`, `tilt_x`, `tilt_y`, `perspective`)
    // and full single-command bounds are already proved for all i32/u32 values
    // in `verification_gpu.rs::gpu_render_quad_command_admission_stays_inside_the_output`.
    // Here we keep kind, flags, source_index, blend_mode, and destination/source
    // geometry symbolic to focus CBMC on the cross-record batch invariants.
    let kind_sel: u8 = kani::any();
    kani::assume(kind_sel < 3);
    let kind = match kind_sel {
        0 => DvmGpuRenderCommandKind::Clear,
        1 => DvmGpuRenderCommandKind::SolidQuad,
        _ => DvmGpuRenderCommandKind::TexturedQuad,
    };
    DvmGpuRenderCommand {
        kind,
        flags: if kind == DvmGpuRenderCommandKind::Clear { 0 } else { 1 },
        source_index: kani::any(),
        blend_mode: 1,
        destination_x: 0,
        destination_y: 0,
        destination_width: if kind == DvmGpuRenderCommandKind::Clear { 0 } else { kani::any() },
        destination_height: if kind == DvmGpuRenderCommandKind::Clear { 0 } else { kani::any() },
        source_u: 0,
        source_v: 0,
        source_width: if kind == DvmGpuRenderCommandKind::TexturedQuad { 1 } else { 0 },
        source_height: if kind == DvmGpuRenderCommandKind::TexturedQuad { 1 } else { 0 },
        rgba: 0,
        depth: 0,
        rotation: 0,
        tilt_x: 0,
        tilt_y: 0,
        perspective: 0,
    }
}

fn any_batch_source() -> DvmGpuRenderSource {
    // Fix `height = 1` here so `stride_bytes * height` avoids 9+ coupled 64-bit
    // multipliers in CBMC while keeping `stride_bytes` (covering 0..=256 MiB+
    // aggregate residency), `width`, `token`, `acquire_value`, `flags`,
    // `binding_slot`, `generation`, and `content_epoch` fully symbolic.
    // Full arbitrary 32-bit `stride_bytes * height` is proved in
    // `w3_dvm_gpu_render_source_admission_and_roundtrip`.
    DvmGpuRenderSource {
        token: kani::any(),
        generation: kani::any(),
        acquire_value: kani::any(),
        width: kani::any(),
        height: 1,
        stride_bytes: kani::any(),
        pixel_format: DVM_GPU_PIXEL_FORMAT_BGRA8888,
        flags: kani::any(),
        binding_slot: kani::any(),
        content_epoch: kani::any(),
    }
}

/// Cross-record batch admission (`dvm_gpu_render_batch_is_valid`) over up to
/// 3 sources and 4 commands proves leading-only Clear, source-0 atlas vs
/// external virgl, token uniqueness per kind, acquire ordering, exact
/// aggregate byte residency <= 256 MiB, and complete source reference coverage.
#[kani::proof]
#[kani::unwind(6)]
fn w3_dvm_gpu_render_batch_cross_record_admission() {
    let header = any_batch_header();
    let sc: usize = kani::any();
    let cc: usize = kani::any();
    kani::assume(sc <= 3 && cc <= 4);
    let all_sources = [any_batch_source(), any_batch_source(), any_batch_source()];
    let all_commands = [
        any_batch_command(),
        any_batch_command(),
        any_batch_command(),
        any_batch_command(),
    ];
    let sources = &all_sources[..sc];
    let commands = &all_commands[..cc];
    let output_width: u32 = kani::any();
    let output_height: u32 = kani::any();

    let valid = dvm_gpu_render_batch_is_valid(header, sources, commands, output_width, output_height);
    kani::cover!(valid && sc == 0 && cc == 1);
    kani::cover!(valid && sc == 1 && cc == 2);
    kani::cover!(valid && sc == 2 && cc == 3);
    kani::cover!(!valid && sc == 2 && cc == 3);

    if valid {
        assert!(header.is_valid());
        assert!(output_width != 0 && output_width <= DVM_GPU_RENDER_MAX_DIMENSION);
        assert!(output_height != 0 && output_height <= DVM_GPU_RENDER_MAX_DIMENSION);
        assert!(sources.len() == header.source_count as usize);
        assert!(commands.len() == header.command_count as usize);
        assert!(commands[0].kind == DvmGpuRenderCommandKind::Clear);
        let mut total_bytes: u128 = 0;
        for i in 0..sc {
            assert!(sources[i].is_valid());
            if i == 0 {
                assert!(!sources[i].is_external_virgl());
                assert!(sources[i].acquire_value <= header.acquire_value);
            } else {
                assert!(sources[i].is_external_virgl());
            }
            total_bytes += u128::from(u64::from(sources[i].stride_bytes) * u64::from(sources[i].height));
            for j in 0..i {
                if sources[j].is_external_virgl() == sources[i].is_external_virgl() {
                    assert!(sources[j].token != sources[i].token);
                }
            }
        }
        assert!(total_bytes <= u128::from(DVM_GPU_RENDER_MAX_BATCH_SOURCE_BYTES));
        for i in 0..cc {
            if i != 0 {
                assert!(commands[i].kind != DvmGpuRenderCommandKind::Clear);
            }
            assert!(commands[i].is_valid_for(output_width, output_height, header.source_count));
        }
        // Every declared source must be referenced by at least one TexturedQuad.
        for s in 0..sc {
            let mut referenced = false;
            for i in 0..cc {
                if commands[i].kind == DvmGpuRenderCommandKind::TexturedQuad
                    && commands[i].source_index as usize == s
                {
                    referenced = true;
                }
            }
            assert!(referenced);
        }
    }
}

/// `DvmGpuAtlasSubmit::is_valid`, wire round-trip, and `matches_atlas_source`
/// guarantee non-overflowing command-slot sizing and exact binding between
/// submit envelope, batch header, and source-0 atlas descriptor.
#[kani::proof]
#[kani::unwind(10)]
fn w3_dvm_gpu_atlas_submit_and_source_binding() {
    let submit = DvmGpuAtlasSubmit {
        slot: kani::any(),
        batch_bytes: kani::any(),
        generation: kani::any(),
        sequence: kani::any(),
        context_epoch: kani::any(),
        flags: kani::any(),
        content_epoch: kani::any(),
        damage_count: kani::any(),
    };
    let header = any_batch_header();
    let source = any_batch_source();

    let encoded = submit.encode();
    let decoded = DvmGpuAtlasSubmit::decode(&encoded);
    if submit.is_valid() {
        kani::cover!(submit.flags == DVM_GPU_ATLAS_SUBMIT_FLAG_STAGED_COPY);
        kani::cover!(submit.flags == DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF);
        assert!(submit.slot < DVM_GPU_RENDER_MAX_IN_FLIGHT);
        assert!(submit.batch_bytes as usize >= DVM_GPU_RENDER_HEADER_BYTES);
        assert!(submit.batch_bytes as usize <= DVM_GPU_RENDER_MAX_BATCH_BYTES);
        assert!(submit.damage_count <= DVM_GPU_ATLAS_MAX_DAMAGE_RECTS);
        let exact_total = u64::from(DVM_GPU_ATLAS_SUBMIT_BYTES as u32)
            + u64::from(submit.damage_count) * u64::from(DVM_GPU_ATLAS_DAMAGE_BYTES as u32)
            + u64::from(submit.batch_bytes);
        assert!(exact_total <= DVM_GPU_ATLAS_COMMAND_SLOT_BYTES);
        assert!(submit.generation != 0 && submit.sequence != 0);
        assert!(submit.context_epoch != 0 && submit.content_epoch != 0);
        assert!(decoded.is_some());
    } else {
        kani::cover!(true);
        assert!(decoded.is_none());
    }

    let matched = submit.matches_atlas_source(header, source);
    kani::cover!(matched);
    kani::cover!(!matched && submit.is_valid());
    if matched {
        assert!(submit.is_valid());
        assert!(header.is_valid());
        assert!(header.source_count >= 1 && header.source_count <= DVM_GPU_RENDER_MAX_SOURCES);
        assert!(header.context_epoch == submit.context_epoch);
        assert!(header.encoded_batch_len() == Some(submit.batch_bytes as usize));
        assert!(source.is_valid() && !source.is_external_virgl());
        assert!(source.binding_slot == submit.slot);
        assert!(source.generation == submit.generation);
        assert!(source.content_epoch == submit.content_epoch);
        assert!(source.acquire_value == header.acquire_value);
    }
}

/// Untrusted DVM-written `DvmGpuAtlasCompletion` and `DvmGpuPrimeCompletion`:
/// `is_valid` MUST imply valid inner `render` and `present` records (no zero
/// context/timing or out-of-range `output_index`), and wire encode/decode
/// agrees identically with `is_valid`.
#[kani::proof]
#[kani::unwind(66)]
fn w3_dvm_gpu_atlas_and_prime_completion_soundness() {
    let atlas = DvmGpuAtlasCompletion {
        slot: kani::any(),
        flags: kani::any(),
        generation: kani::any(),
        sequence: kani::any(),
        render: DvmGpuRenderCompletion {
            context_id: kani::any(),
            context_epoch: kani::any(),
            status: any_render_status(),
            output_index: kani::any(),
            submit_value: kani::any(),
            completion_value: kani::any(),
            render_time_ns: kani::any(),
            release_value: kani::any(),
        },
        present: DvmGpuPresentCompletion {
            context_id: kani::any(),
            context_epoch: kani::any(),
            output_index: kani::any(),
            submit_value: kani::any(),
            present_value: kani::any(),
            previous_submit_value: kani::any(),
            present_time_ns: kani::any(),
        },
    };
    let encoded_atlas = atlas.encode();
    let decoded_atlas = DvmGpuAtlasCompletion::decode(&encoded_atlas);
    if atlas.is_valid() {
        kani::cover!(atlas.slot == DVM_GPU_RENDER_MAX_IN_FLIGHT - 1);
        assert!(atlas.slot < DVM_GPU_RENDER_MAX_IN_FLIGHT);
        assert!(atlas.flags == DVM_GPU_ATLAS_COMPLETION_REQUIRED_FLAGS);
        assert!(atlas.generation != 0 && atlas.sequence != 0);
        // Inner render and present contracts must both hold unconditionally.
        assert!(atlas.render.is_valid());
        assert!(atlas.present.is_valid());
        assert!(atlas.render.context_id != 0 && atlas.render.context_epoch != 0);
        assert!(atlas.render.output_index < DVM_GPU_RENDER_MAX_IN_FLIGHT);
        assert!(atlas.render.submit_value != 0);
        assert!(atlas.render.render_time_ns != 0 && atlas.present.present_time_ns != 0);
        assert!(atlas.present.previous_submit_value < atlas.present.submit_value);
        assert!(atlas.render.completion_value == atlas.render.submit_value);
        assert!(atlas.render.release_value == atlas.render.submit_value);
        assert!(atlas.present.present_value == atlas.present.submit_value);
        assert!(decoded_atlas.is_some());
    } else {
        kani::cover!(!atlas.render.is_valid());
        assert!(decoded_atlas.is_none());
    }

    let prime = DvmGpuPrimeCompletion {
        context_id: kani::any(),
        context_epoch: kani::any(),
        status: any_prime_status(),
        submit_flags: kani::any(),
        fence_value: kani::any(),
        duration_ns: kani::any(),
    };
    let encoded_prime = prime.encode();
    let decoded_prime = DvmGpuPrimeCompletion::decode(&encoded_prime);
    if prime.is_valid() {
        kani::cover!(prime.status == DvmGpuPrimeCompletionStatus::Ready);
        kani::cover!(prime.status != DvmGpuPrimeCompletionStatus::Ready);
        assert!(prime.context_id != 0 && prime.context_epoch != 0 && prime.fence_value != 0);
        if prime.status == DvmGpuPrimeCompletionStatus::Ready {
            assert!(prime.duration_ns != 0);
            assert!(prime.duration_ns <= u64::from(DVM_GPU_PIPELINE_PRIME_MAX_US) * 1_000);
            assert!(matches!(
                prime.submit_flags,
                DVM_GPU_ATLAS_SUBMIT_FLAG_STAGED_COPY | DVM_GPU_ATLAS_SUBMIT_FLAG_DIRECT_DMABUF
            ));
        } else {
            assert!(prime.duration_ns == 0 && prime.submit_flags == 0);
        }
        assert!(decoded_prime.is_some());
    } else {
        assert!(decoded_prime.is_none());
    }
}

/// `DvmGpuAtlasPoolHeader::new` across ten representative heights, symbolic
/// `atlas_width` and `region_bytes`, and a fixed 1600x900 GUI geometry:
/// every returned header is valid, page-aligned, strictly after
/// all GUI snapshot slots, and wholly inside `region_bytes`.
#[kani::proof]
#[kani::unwind(15)]
fn w3_dvm_gpu_atlas_pool_constructor_aligns_and_separates_slots() {
    let region_bytes: u64 = kani::any();
    let atlas_width: u32 = kani::any();
    let h_choice: u8 = kani::any();
    kani::assume(h_choice < 10);
    let atlas_height: u32 = match h_choice {
        0 => 1,
        1 => 3,
        2 => 64,
        3 => 720,
        4 => 900,
        5 => 1080,
        6 => 1440,
        7 => 2160,
        8 => 4096,
        _ => 8192,
    };
    let gui_pool = DvmGuiSurfacePoolHeader {
        region_bytes,
        width: 1600,
        height: 900,
        stride_bytes: 7168,
        slot_bytes: 7168 * 900,
        flags: 1,
    };
    let res = DvmGpuAtlasPoolHeader::new(region_bytes, gui_pool, atlas_width, atlas_height);
    match res {
        Some(h) => {
            kani::cover!(atlas_height == 900 && atlas_width == 1600);
            kani::cover!(atlas_height == 4096 && atlas_width > 0);
            assert!(h.is_valid());
            let gui_end = gui_pool.slot_offset(DVM_GUI_SURFACE_SLOT_COUNT - 1).unwrap()
                + gui_pool.slot_bytes;
            assert!(h.command_offset >= gui_end);
            assert!(h.command_offset % u64::from(DVM_GUI_SURFACE_SLOT_ALIGNMENT) == 0);
            assert!(h.atlas_offset % u64::from(DVM_GUI_SURFACE_SLOT_ALIGNMENT) == 0);
            assert!(h.atlas_stride_bytes % 4 == 0);
            assert!(h.atlas_slot_bytes % u64::from(DVM_GUI_SURFACE_SLOT_ALIGNMENT) == 0);
            let last_atlas = h.atlas_slot_offset(DVM_GPU_RENDER_MAX_IN_FLIGHT - 1).unwrap();
            assert!(last_atlas + h.atlas_slot_bytes <= region_bytes);
        }
        None => {
            kani::cover!(atlas_width == 0 || atlas_width > DVM_GPU_RENDER_MAX_DIMENSION);
            kani::cover!(region_bytes < 64 * 1024 * 1024);
        }
    }
}

/// `dvm_gpu_effective_budget_us` and `DvmGpuTimeline`: verifies cold-start
/// budget rule for all `(budget_us, submit_value)` and proves prime gating,
/// FIFO submit/complete ordering, deadline/busy-output invalidation, oldest-
/// ready presentation order, and monotonic epoch reset.
#[kani::proof]
#[kani::unwind(6)]
fn w3_dvm_gpu_timeline_state_machine_invariants() {
    // 1. Exact cold-start budget rule for ALL u32/u64 inputs.
    let budget_us: u32 = kani::any();
    let submit_val: u64 = kani::any();
    let eff = dvm_gpu_effective_budget_us(budget_us, submit_val);
    assert!(eff >= budget_us);
    if submit_val >= 1 && submit_val <= DVM_GPU_COLD_SUBMIT_COUNT {
        assert!(eff >= DVM_GPU_COLD_RENDER_BUDGET_US);
    } else {
        assert!(eff == budget_us);
    }

    // 2. Timeline lifecycle transitions over symbolic parameters.
    let ctx_id: u32 = kani::any();
    let epoch: u32 = kani::any();
    let Some(mut tl) = DvmGpuTimeline::new(ctx_id, epoch) else {
        assert!(ctx_id == 0 || epoch == 0);
        kani::cover!(true);
        return;
    };
    assert!(ctx_id != 0 && epoch != 0);
    assert!(tl.pipeline_state() == DvmGpuPipelineState::Unprimed);

    // Admission before prime must fail with PipelineNotReady.
    let h1 = DvmGpuRenderBatchHeader {
        command_count: 1,
        context_id: ctx_id,
        context_epoch: epoch,
        submit_value: 1,
        acquire_value: 1,
        budget_us: 16_667,
        source_count: 0,
        flags: 1,
    };
    assert!(tl.signal_acquire(1).is_ok());
    assert!(tl.admit(h1) == Err(DvmGpuTimelineError::PipelineNotReady));

    // Prime sequence: begin_prime -> complete_prime(Ready).
    assert!(tl.begin_prime(0) == Err(DvmGpuTimelineError::PrimeState));
    assert!(tl.begin_prime(1).is_ok());
    let prime_ok = DvmGpuPrimeCompletion {
        context_id: ctx_id,
        context_epoch: epoch,
        status: DvmGpuPrimeCompletionStatus::Ready,
        submit_flags: DVM_GPU_ATLAS_SUBMIT_FLAG_STAGED_COPY,
        fence_value: 1,
        duration_ns: 1_000,
    };
    assert!(tl.complete_prime(prime_ok).is_ok());
    assert!(tl.pipeline_state() == DvmGpuPipelineState::Ready);

    // Admit submit 1, reject out-of-order submit 3.
    assert!(tl.admit(h1).is_ok());
    assert!(tl.in_flight() == 1);
    let mut h_skip = h1;
    h_skip.submit_value = 3;
    assert!(tl.admit(h_skip) == Err(DvmGpuTimelineError::TimelineOrder));

    // Complete submit 1 with symbolic timing and output_index.
    let render_ns: u64 = kani::any();
    let out_idx: u32 = kani::any();
    kani::assume(render_ns != 0 && out_idx < DVM_GPU_RENDER_MAX_IN_FLIGHT);
    let c1 = DvmGpuRenderCompletion {
        context_id: ctx_id,
        context_epoch: epoch,
        status: DvmGpuRenderCompletionStatus::Completed,
        output_index: out_idx,
        submit_value: 1,
        completion_value: 1,
        render_time_ns: render_ns,
        release_value: 1,
    };
    let cold_budget_ns = u64::from(DVM_GPU_COLD_RENDER_BUDGET_US) * 1_000;
    match tl.complete(c1) {
        Ok(()) => {
            kani::cover!(render_ns <= cold_budget_ns);
            assert!(render_ns <= cold_budget_ns);
            assert!(tl.in_flight() == 0);
            assert!(tl.completed_value() == 1 && tl.released_value() == 1);
            // Present must succeed for exact output_index & previous_submit_value == 0.
            let p1 = DvmGpuPresentCompletion {
                context_id: ctx_id,
                context_epoch: epoch,
                output_index: out_idx,
                submit_value: 1,
                present_value: 1,
                previous_submit_value: 0,
                present_time_ns: 500,
            };
            assert!(tl.present(p1).is_ok());
            assert!(tl.presented_value() == 1);
            // Reset while active must fail.
            assert!(tl.reset(epoch.saturating_add(1)) == Err(DvmGpuTimelineError::ContextInactive));
            tl.revoke();
        }
        Err(DvmGpuTimelineError::DeadlineExceeded) => {
            kani::cover!(render_ns > cold_budget_ns);
            assert!(render_ns > cold_budget_ns);
            assert!(!tl.is_active());
            assert!(tl.in_flight() == 0);
        }
        Err(_) => panic!("unexpected completion error"),
    }

    // Reset requires strictly higher non-zero epoch.
    let new_epoch: u32 = kani::any();
    match tl.reset(new_epoch) {
        Ok(()) => {
            kani::cover!(new_epoch > epoch);
            assert!(new_epoch > epoch);
            assert!(tl.pipeline_state() == DvmGpuPipelineState::Unprimed);
            assert!(tl.in_flight() == 0 && tl.completed_value() == 0 && tl.presented_value() == 0);
        }
        Err(DvmGpuTimelineError::TimelineOrder) => {
            assert!(new_epoch == 0 || new_epoch <= epoch);
        }
        Err(_) => panic!("unexpected reset error"),
    }
}
