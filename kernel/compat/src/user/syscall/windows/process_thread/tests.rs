//! Unit tests for Win32 x64 exception payload layout and APC stack nesting.
//!
//! - **Owner:** Test-only module verifying `exception` and `apc` wire layouts.
//! - **Boundary:** Pure host-runnable checks over in-memory frames.
//! - **Lifecycle:** Stateless test functions.
//! - **Concurrency:** No shared mutable state.
//! - **Failure:** Panics only on test assertion mismatch.
//! - **Forbidden:** Compiled only under `#[cfg(test)]`; never linked into prod.
//! - **Evidence:** Directly asserts Wine x64 `CONTEXT`/`EXCEPTION_RECORD`/`APC`
//!   offsets and selector values.

use super::exception::{
    KI_USER_EXCEPTION_CONTEXT_SIZE, KI_USER_EXCEPTION_FRAME_SIZE,
    KI_USER_EXCEPTION_RECORD_OFFSET, KI_USER_EXCEPTION_RECORD_SIZE,
    build_windows_exception_payload, pack_ki_user_exception_stack_frame,
    windows_exception_for_x86_vector,
};
use kernel_hal::api::UserExceptionFrame;

#[test]
fn windows_exception_mapping_matches_x86_vectors_and_pf_bits() {
    assert_eq!(
        windows_exception_for_x86_vector(14, Some(0x04), 0x0, false, 0x14000_1000),
        Some((0xC000_0005, 2, 0, 0x0, 0x14000_1000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(14, Some(0x06), 0x1234, false, 0x14000_1000),
        Some((0xC000_0005, 2, 1, 0x1234, 0x14000_1000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(14, Some(0x06), 0x1234, true, 0x14000_1000),
        Some((0x8000_0001, 2, 1, 0x1234, 0x14000_1000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(14, Some(0x14), 0x5678, false, 0x14000_1000),
        Some((0xC000_0005, 2, 8, 0x5678, 0x14000_1000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(3, None, 0, false, 0x14000_2001),
        Some((0x8000_0003, 0, 0, 0, 0x14000_2000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(1, None, 0, false, 0x14000_3000),
        Some((0x8000_0004, 0, 0, 0, 0x14000_3000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(6, None, 0, false, 0x14000_4000),
        Some((0xC000_001D, 0, 0, 0, 0x14000_4000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(0, None, 0, false, 0x14000_5000),
        Some((0xC000_0094, 0, 0, 0, 0x14000_5000))
    );
    assert_eq!(
        windows_exception_for_x86_vector(13, Some(0), 0, false, 0x14000_6000),
        Some((0xC000_0096, 0, 0, 0, 0x14000_6000))
    );
}

#[test]
fn windows_exception_payload_and_stack_frame_offsets_match_wine_x64() {
    let frame = UserExceptionFrame {
        r15: 0x15,
        r14: 0x14,
        r13: 0x13,
        r12: 0x12,
        r11: 0x11,
        r10: 0x10,
        r9: 0x09,
        r8: 0x08,
        rbp: 0x06,
        rdi: 0x07,
        rsi: 0x05,
        rdx: 0x02,
        rcx: 0x01,
        rbx: 0x03,
        rax: 0xAA,
        error_code: 0x06,
        rip: 0x14335_4100,
        cs: 0x33,
        rflags: 0x10246,
        user_rsp: 0x7000_1000,
        ss: 0x2b,
    };
    let (ctx, rec, exc_rip) = build_windows_exception_payload(
        14,
        Some(0x06),
        0xDEAD_BEEF,
        false,
        &frame,
        &[0; 256],
        0x1f80,
    )
    .unwrap();
    assert_eq!(exc_rip, frame.rip);
    assert_eq!(ctx.len(), KI_USER_EXCEPTION_CONTEXT_SIZE);
    assert_eq!(rec.len(), KI_USER_EXCEPTION_RECORD_SIZE);
    assert_eq!(u32::from_le_bytes(ctx[0x30..0x34].try_into().unwrap()), 0x0010_001F);
    assert_eq!(u16::from_le_bytes(ctx[0x38..0x3a].try_into().unwrap()), 0x33);
    assert_eq!(u16::from_le_bytes(ctx[0x42..0x44].try_into().unwrap()), 0x2b);
    assert_eq!(u32::from_le_bytes(ctx[0x44..0x48].try_into().unwrap()), 0x10246);
    assert_eq!(u64::from_le_bytes(ctx[0x78..0x80].try_into().unwrap()), 0xAA);
    assert_eq!(u64::from_le_bytes(ctx[0x80..0x88].try_into().unwrap()), 0x01);
    assert_eq!(u64::from_le_bytes(ctx[0x98..0xa0].try_into().unwrap()), 0x7000_1000);
    assert_eq!(u64::from_le_bytes(ctx[0xd0..0xd8].try_into().unwrap()), 0x11);
    assert_eq!(u64::from_le_bytes(ctx[0xf8..0x100].try_into().unwrap()), 0x14335_4100);
    assert_eq!(u32::from_le_bytes(rec[0x00..0x04].try_into().unwrap()), 0xC000_0005);
    assert_eq!(u64::from_le_bytes(rec[0x10..0x18].try_into().unwrap()), 0x14335_4100);
    assert_eq!(u32::from_le_bytes(rec[0x18..0x1c].try_into().unwrap()), 2);
    assert_eq!(u64::from_le_bytes(rec[0x20..0x28].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(rec[0x28..0x30].try_into().unwrap()), 0xDEAD_BEEF);

    let stacked = pack_ki_user_exception_stack_frame(
        &ctx,
        &rec,
        exc_rip,
        frame.cs,
        frame.rflags,
        frame.user_rsp,
        frame.ss,
    );
    assert_eq!(stacked.len(), KI_USER_EXCEPTION_FRAME_SIZE);
    assert_eq!(&stacked[0..KI_USER_EXCEPTION_CONTEXT_SIZE], &ctx[..]);
    assert_eq!(
        &stacked[KI_USER_EXCEPTION_RECORD_OFFSET
            ..KI_USER_EXCEPTION_RECORD_OFFSET + KI_USER_EXCEPTION_RECORD_SIZE],
        &rec[..]
    );
    assert_eq!(u64::from_le_bytes(stacked[0x590..0x598].try_into().unwrap()), 0x14335_4100);
    assert_eq!(u64::from_le_bytes(stacked[0x598..0x5a0].try_into().unwrap()), 0x33);
    assert_eq!(u64::from_le_bytes(stacked[0x5a0..0x5a8].try_into().unwrap()), 0x10246);
    assert_eq!(u64::from_le_bytes(stacked[0x5a8..0x5b0].try_into().unwrap()), 0x7000_1000);
    assert_eq!(u64::from_le_bytes(stacked[0x5b0..0x5b8].try_into().unwrap()), 0x2b);
}

#[test]
fn apc_stack_runs_the_apcs_in_order_then_resumes_the_original_context() {
    use super::super::sync::apc::Apc;
    use super::apc::{ApcReturnState, KI_USER_APC_FRAME_SIZE, build_apc_stack};
    let apcs = [
        Apc { func: 0x1000, args: [1, 2, 3] },
        Apc { func: 0x2000, args: [4, 5, 6] },
        Apc { func: 0x3000, args: [7, 8, 9] },
    ];
    let original = ApcReturnState {
        rip: 0x7000_0010,
        rsp: 0x9000_0000,
        rflags: 0x246,
        rax: 0xc0,
        rbx: 11,
        rdx: 12,
        rbp: 13,
        rsi: 14,
        rdi: 15,
        r8: 16,
        r9: 17,
        r10: 18,
        r12: 19,
        r13: 20,
        r14: 21,
        r15: 22,
    };
    let (dispatcher, top) = (0x5000_0000_u64, 0x8000_0000_u64);
    let (image, first) = build_apc_stack(&apcs, &original, dispatcher, top, 0x23, 0x1b);
    let frame = KI_USER_APC_FRAME_SIZE as usize;
    assert_eq!(first, top - 3 * KI_USER_APC_FRAME_SIZE);
    assert_eq!(first % 16, 0, "the dispatcher is entered with a 16-byte aligned stack");
    assert_eq!(image.len(), 3 * frame);
    let word = |frame_index: usize, offset: usize| {
        u64::from_le_bytes(image[frame_index * frame + offset..][..8].try_into().unwrap())
    };
    for (index, apc) in apcs.iter().enumerate() {
        assert_eq!(
            (word(index, 0), word(index, 8), word(index, 0x10), word(index, 0x18)),
            (apc.args[0], apc.args[1], apc.args[2], apc.func),
            "frame {index} carries its own routine"
        );
        assert_eq!(
            u16::from_le_bytes(image[index * frame + 0x38..][..2].try_into().unwrap()),
            0x23,
            "SegCs is the live user selector, not 0x33"
        );
    }
    // Frames 0 and 1 return into the dispatcher of the frame above them.
    for index in 0..2 {
        assert_eq!(word(index, 0xf8), dispatcher);
        assert_eq!(word(index, 0x98), first + (index as u64 + 1) * KI_USER_APC_FRAME_SIZE);
    }
    // The last one resumes the interrupted code with the wait's status.
    assert_eq!((word(2, 0xf8), word(2, 0x98), word(2, 0x78)), (0x7000_0010, 0x9000_0000, 0xc0));
    assert_eq!((word(2, 0x80), word(2, 0xd0)), (0x7000_0010, 0x246), "rcx and r11 as after `syscall`");
    assert_eq!((word(2, 0x90), word(2, 0xf0)), (11, 22));
}
