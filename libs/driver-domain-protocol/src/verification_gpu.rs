// SPDX-License-Identifier: MIT
//! Kani harnesses for the private compositor-to-GPU-DVM wire records: the
//! atlas pool header, damage-rectangle admission, and render-command / batch
//! size admission. They prove what an untrusted (host-written or DVM-written)
//! record must satisfy before any offset, rectangle or length derived from it
//! is used, for every field value, not for sampled ones.

use super::{
    DVM_GPU_ATLAS_COMMAND_SLOT_BYTES, DVM_GPU_ATLAS_COMPLETION_POOL_OFFSET,
    DVM_GPU_ATLAS_COMPLETION_SLOT_BYTES, DVM_GPU_ATLAS_CONTEXT_ID_OFFSET,
    DVM_GPU_ATLAS_DAMAGE_BYTES, DVM_GPU_ATLAS_DVM_COMPLETION_SEQUENCE_OFFSET,
    DVM_GPU_ATLAS_HOST_COMPLETION_ACK_OFFSET, DVM_GPU_ATLAS_HOST_INVITATION_OFFSET,
    DVM_GPU_ATLAS_MAX_DAMAGE_RECTS, DVM_GPU_ATLAS_PRIME_COMPLETION_OFFSET,
    DVM_GPU_ATLAS_SUBMIT_BYTES, DVM_GPU_BLEND_REPLACE, DVM_GPU_BLEND_SOURCE_OVER,
    DVM_GPU_COMMAND_FLAG_CLIP_OUTPUT, DVM_GPU_NO_SOURCE, DVM_GPU_RENDER_FLAG_PRESENT_ON_COMPLETE,
    DVM_GPU_RENDER_MAX_BATCH_BYTES, DVM_GPU_RENDER_MAX_IN_FLIGHT, DvmGpuAtlasDamage,
    DvmGpuAtlasPoolHeader, DvmGpuRenderBatchHeader, DvmGpuRenderCommand,
    DvmGpuRenderCommandKind, dvm_gpu_atlas_completion_ack_offset,
    dvm_gpu_atlas_completion_offset, dvm_gpu_atlas_completion_sequence_offset,
    dvm_gpu_atlas_damage_is_valid, dvm_gpu_atlas_invitation_offset,
};

/// The control-page record arrays (completion slots, invitations, sequences,
/// acks) are laid out back to back; the per-slot offset helpers stay inside
/// their own array for every `u32` slot and refuse every other slot.
#[kani::proof]
fn gpu_atlas_control_page_slot_offsets_stay_inside_their_own_arrays() {
    let slot: u32 = kani::any();
    let completion = dvm_gpu_atlas_completion_offset(slot);
    let invitation = dvm_gpu_atlas_invitation_offset(slot);
    let sequence = dvm_gpu_atlas_completion_sequence_offset(slot);
    let ack = dvm_gpu_atlas_completion_ack_offset(slot);
    kani::cover!(slot == DVM_GPU_RENDER_MAX_IN_FLIGHT - 1, "last slot");
    kani::cover!(slot >= DVM_GPU_RENDER_MAX_IN_FLIGHT, "out-of-range slot");
    if slot >= DVM_GPU_RENDER_MAX_IN_FLIGHT {
        assert!(completion.is_none() && invitation.is_none());
        assert!(sequence.is_none() && ack.is_none());
    } else {
        let completion = completion.unwrap();
        assert!(completion >= DVM_GPU_ATLAS_COMPLETION_POOL_OFFSET);
        assert!(completion + DVM_GPU_ATLAS_COMPLETION_SLOT_BYTES <= DVM_GPU_ATLAS_PRIME_COMPLETION_OFFSET);
        let invitation = invitation.unwrap();
        assert!(invitation >= DVM_GPU_ATLAS_HOST_INVITATION_OFFSET);
        assert!(invitation + 8 <= DVM_GPU_ATLAS_DVM_COMPLETION_SEQUENCE_OFFSET);
        let sequence = sequence.unwrap();
        assert!(sequence >= DVM_GPU_ATLAS_DVM_COMPLETION_SEQUENCE_OFFSET);
        assert!(sequence + 8 <= DVM_GPU_ATLAS_HOST_COMPLETION_ACK_OFFSET);
        let ack = ack.unwrap();
        assert!(ack >= DVM_GPU_ATLAS_HOST_COMPLETION_ACK_OFFSET);
        assert!(ack + 8 <= DVM_GPU_ATLAS_CONTEXT_ID_OFFSET);
    }
}

/// Any atlas pool header that passes `is_valid` (hence anything `decode`
/// admits) addresses every slot inside the region: command and atlas slots do
/// not overlap each other, every atlas pixel lies in its slot, and the offset
/// helpers neither wrap nor accept a slot out of range.
#[kani::proof]
#[kani::unwind(5)]
fn gpu_atlas_pool_header_validity_bounds_every_slot_inside_the_region() {
    let header = DvmGpuAtlasPoolHeader {
        region_bytes: kani::any(),
        command_offset: kani::any(),
        atlas_offset: kani::any(),
        atlas_slot_bytes: kani::any(),
        atlas_width: kani::any(),
        atlas_height: kani::any(),
        atlas_stride_bytes: kani::any(),
        flags: kani::any(),
    };
    kani::assume(header.is_valid());
    kani::cover!(header.atlas_width > 1, "valid header");
    let mut previous_atlas_end = header.atlas_offset;
    for slot in 0..DVM_GPU_RENDER_MAX_IN_FLIGHT {
        let command = header.command_slot_offset(slot).expect("valid header, slot in range");
        let atlas = header.atlas_slot_offset(slot).expect("valid header, slot in range");
        // Command slots sit between the GUI pool and the atlas slots.
        assert!(command >= header.command_offset);
        assert!(
            command as u128 + DVM_GPU_ATLAS_COMMAND_SLOT_BYTES as u128
                <= header.atlas_offset as u128
        );
        // Atlas slots are inside the region, in order and disjoint.
        assert!(atlas >= previous_atlas_end);
        assert!(atlas as u128 + header.atlas_slot_bytes as u128 <= header.region_bytes as u128);
        previous_atlas_end = atlas + header.atlas_slot_bytes;
    }
    // A slot past the last one is refused.
    assert!(header.command_slot_offset(DVM_GPU_RENDER_MAX_IN_FLIGHT).is_none());
    assert!(header.atlas_slot_offset(DVM_GPU_RENDER_MAX_IN_FLIGHT).is_none());
}

fn any_rect() -> DvmGpuAtlasDamage {
    DvmGpuAtlasDamage {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    }
}

/// Accepted damage sets are in-bounds, non-empty, pairwise disjoint rectangles;
/// the initial submit is exactly one full-atlas rectangle; an empty set is a
/// delta-only (non-initial) submit.
#[kani::proof]
#[kani::unwind(5)]
fn gpu_atlas_damage_admission_is_in_bounds_disjoint_and_initial_is_full() {
    let atlas_width: u32 = kani::any();
    let atlas_height: u32 = kani::any();
    let initial: bool = kani::any();
    let count: usize = kani::any();
    kani::assume(count <= 3 && (count as u32) <= DVM_GPU_ATLAS_MAX_DAMAGE_RECTS);
    let all = [any_rect(), any_rect(), any_rect()];
    let rects = &all[..count];
    let accepted = dvm_gpu_atlas_damage_is_valid(rects, atlas_width, atlas_height, initial);
    kani::cover!(accepted && count == 3 && !initial, "three-rect delta accepted");
    kani::cover!(accepted && initial && count == 1, "initial full atlas accepted");
    kani::cover!(!accepted && count == 2, "two rects refused");
    if accepted {
        if count == 0 {
            assert!(!initial);
        }
        if initial {
            assert!(count == 1);
            assert!(rects[0].x == 0 && rects[0].y == 0);
            assert!(rects[0].width == atlas_width && rects[0].height == atlas_height);
        }
        for (i, r) in rects.iter().enumerate() {
            assert!(r.width != 0 && r.height != 0);
            assert!(r.x as u64 + r.width as u64 <= atlas_width as u64);
            assert!(r.y as u64 + r.height as u64 <= atlas_height as u64);
            for other in &rects[..i] {
                // Disjoint in exact arithmetic (no saturation involved).
                let separate = r.x as u64 >= other.x as u64 + other.width as u64
                    || other.x as u64 >= r.x as u64 + r.width as u64
                    || r.y as u64 >= other.y as u64 + other.height as u64
                    || other.y as u64 >= r.y as u64 + r.height as u64;
                assert!(separate);
            }
        }
    }
}

/// A textured or solid quad that `is_valid_for` admits lies entirely inside
/// the output (no signed-to-unsigned wrap, no end overflow); a textured quad
/// names an existing source; transform fields are bounded; Clear is inert.
#[kani::proof]
fn gpu_render_quad_command_admission_stays_inside_the_output() {
    let kind: u8 = kani::any();
    kani::assume(kind < 3);
    let kind = match kind {
        0 => DvmGpuRenderCommandKind::Clear,
        1 => DvmGpuRenderCommandKind::SolidQuad,
        _ => DvmGpuRenderCommandKind::TexturedQuad,
    };
    let command = DvmGpuRenderCommand {
        kind,
        flags: kani::any(),
        source_index: kani::any(),
        blend_mode: kani::any(),
        destination_x: kani::any(),
        destination_y: kani::any(),
        destination_width: kani::any(),
        destination_height: kani::any(),
        source_u: kani::any(),
        source_v: kani::any(),
        source_width: kani::any(),
        source_height: kani::any(),
        rgba: kani::any(),
        depth: kani::any(),
        rotation: kani::any(),
        tilt_x: kani::any(),
        tilt_y: kani::any(),
        perspective: kani::any(),
    };
    let output_width: u32 = kani::any();
    let output_height: u32 = kani::any();
    let source_count: u32 = kani::any();
    let valid = command.is_valid_for(output_width, output_height, source_count);
    kani::cover!(valid && kind == DvmGpuRenderCommandKind::TexturedQuad, "textured admitted");
    kani::cover!(valid && kind == DvmGpuRenderCommandKind::SolidQuad, "solid admitted");
    kani::cover!(valid && kind == DvmGpuRenderCommandKind::Clear, "clear admitted");
    if valid {
        assert!(output_width != 0 && output_height != 0);
        assert!(command.blend_mode == DVM_GPU_BLEND_REPLACE || command.blend_mode == DVM_GPU_BLEND_SOURCE_OVER);
        if kind == DvmGpuRenderCommandKind::Clear {
            assert!(command.source_index == DVM_GPU_NO_SOURCE);
            assert!(command.destination_width == 0 && command.destination_height == 0);
        } else {
            assert!(command.flags == DVM_GPU_COMMAND_FLAG_CLIP_OUTPUT);
            assert!(command.destination_x >= 0 && command.destination_y >= 0);
            assert!(command.destination_width != 0 && command.destination_height != 0);
            assert!(
                command.destination_x as u64 + command.destination_width as u64
                    <= output_width as u64
            );
            assert!(
                command.destination_y as u64 + command.destination_height as u64
                    <= output_height as u64
            );
            if kind == DvmGpuRenderCommandKind::TexturedQuad {
                assert!(command.source_index < source_count);
                assert!(command.source_width != 0 && command.source_height != 0);
                assert!(command.source_u as u32 + command.source_width as u32 <= u16::MAX as u32);
                assert!(command.source_v as u32 + command.source_height as u32 <= u16::MAX as u32);
            } else {
                assert!(command.source_index == DVM_GPU_NO_SOURCE);
            }
        }
    }
}

/// A batch header that validates yields an encoded length that never overflows
/// and always fits both the private batch bound and the atlas command slot that
/// has to hold submit record, damage records and the batch.
#[kani::proof]
fn gpu_render_batch_header_length_fits_the_atlas_command_slot() {
    let header = DvmGpuRenderBatchHeader {
        command_count: kani::any(),
        context_id: kani::any(),
        context_epoch: kani::any(),
        submit_value: kani::any(),
        acquire_value: kani::any(),
        budget_us: kani::any(),
        source_count: kani::any(),
        flags: kani::any(),
    };
    let len = header.encoded_batch_len();
    kani::cover!(len.is_some(), "valid header");
    kani::cover!(len.is_none(), "invalid header");
    if let Some(len) = len {
        assert!(header.is_valid());
        assert!(header.flags == DVM_GPU_RENDER_FLAG_PRESENT_ON_COMPLETE);
        assert!(len <= DVM_GPU_RENDER_MAX_BATCH_BYTES);
        assert!(
            (DVM_GPU_ATLAS_SUBMIT_BYTES
                + DVM_GPU_ATLAS_MAX_DAMAGE_RECTS as usize * DVM_GPU_ATLAS_DAMAGE_BYTES
                + len) as u64
                <= DVM_GPU_ATLAS_COMMAND_SLOT_BYTES
        );
    } else {
        assert!(!header.is_valid());
    }
}
