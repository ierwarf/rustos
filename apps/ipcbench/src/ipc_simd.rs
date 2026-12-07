//! Untimed ring-3 witnesses for the opt-in FP/vector clobber contract.
use rustos_user_abi::syscall::IpcRegisterResult;

const IMAGE_BYTES: usize = 642; // FXSAVE, ZMM15, ZMM31, K7 (low 16 bits).

#[repr(C, align(64))]
struct Image([u8; IMAGE_BYTES]);

/// Capture immediately after SYSCALL, before Rust may reuse caller-saved XMM.
/// This deliberately seeds physical x87/MMX and both ends of the vector bank.
pub(crate) unsafe fn checked_syscall(
    operation: u64,
    endpoint: u64,
    len: u64,
    words: [u64; 2],
    reply: u64,
    register: bool,
) -> (IpcRegisterResult, bool) {
    unsafe { checked_syscall_mode(operation, endpoint, len, words, reply, register, 0) }
}

/// Buffer slow mode must obey the identical physical-data/control contract,
/// including copy faults and rejected forwarded operations.
pub(crate) unsafe fn checked_buffer_syscall(
    operation: u64,
    args_ptr: u64,
) -> (IpcRegisterResult, bool) {
    unsafe {
        checked_syscall_mode(
            operation,
            args_ptr,
            0,
            [0; 2],
            0,
            true,
            rustos_user_abi::syscall::IPC_REGISTER_BUFFER_MODE,
        )
    }
}

unsafe fn checked_syscall_mode(
    operation: u64,
    endpoint: u64,
    len: u64,
    words: [u64; 2],
    reply: u64,
    register: bool,
    mode: u64,
) -> (IpcRegisterResult, bool) {
    let mut before = Image([0; IMAGE_BYTES]);
    let mut after = Image([0; IMAGE_BYTES]);
    let controls = [
        0x1f80u32 | ((operation as u32 & 3) << 13),
        0x037f | ((operation as u32 & 3) << 10),
    ];
    use core::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};
    let avx512 = __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & (1 << 16) != 0;
    let xcr0 = if __cpuid(1).ecx & (1 << 27) != 0 {
        unsafe { _xgetbv(0) }
    } else {
        0
    };
    assert!(!avx512 || xcr0 & 0xe7 == 0xe7, "AVX512F with XCR0={xcr0:#x}");
    let avx = xcr0 & 6 == 6;
    let mut status = operation;
    let mut word0 = words[0];
    let mut word1 = words[1];
    let mut cap = reply;
    let mut sender_pid = mode;
    let mut sender_tid = len;
    unsafe {
        core::arch::asm!(
            "fxsave64 [r13]",
            "fninit", "fld1", "fld1", "fld1", "fld1",
            "fld1", "fld1", "fld1", "fld1",
            "ldmxcsr [r15]", "fldcw [r15 + 4]",
            "pcmpeqd xmm0, xmm0", "pcmpeqd xmm15, xmm15",
            "test r14d, 2", "jz 2f",
            "vpternlogd zmm15, zmm15, zmm15, 255",
            "vpternlogd zmm31, zmm31, zmm31, 255",
            "kxnorw k7, k7, k7", "jmp 3f",
            "2:", "test r14d, 1", "jz 3f",
            "vpcmpeqd ymm15, ymm15, ymm15",
            "3:", "syscall",
            "fxsave64 [r12]",
            "test r14d, 2", "jz 4f",
            "vmovdqu64 [r12 + 512], zmm15",
            "vmovdqu64 [r12 + 576], zmm31",
            "kmovw [r12 + 640], k7",
            "vpxord zmm15, zmm15, zmm15",
            "vpxord zmm31, zmm31, zmm31",
            "kxorw k7, k7, k7", "jmp 5f",
            "4:", "test r14d, 1", "jz 5f",
            "vmovdqu [r12 + 512], ymm15",
            "5:", "fxrstor64 [r13]",
            in("r12") after.0.as_mut_ptr(), in("r13") before.0.as_mut_ptr(),
            in("r14") (avx as u64) | ((avx512 as u64) << 1), in("r15") controls.as_ptr(),
            inlateout("rax") status, in("rdi") endpoint,
            inlateout("rsi") sender_tid, inlateout("rdx") word0,
            inlateout("r10") word1, inlateout("r8") cap, inlateout("r9") sender_pid,
            clobber_abi("C"), options(nostack),
        );
    }
    let controls_ok = u16::from_le_bytes(after.0[0..2].try_into().unwrap()) == controls[1] as u16
        && u32::from_le_bytes(after.0[24..28].try_into().unwrap()) == controls[0];
    let data_ok = if register {
        after.0[4] == 0 // empty x87 tag word, but physical data must ALSO be zero
            && (0..8).all(|i| after.0[32 + 16*i..42 + 16*i].iter().all(|&b| b == 0))
            && after.0[160..416].iter().all(|&b| b == 0)
            && (!avx || after.0[512..544].iter().all(|&b| b == 0))
    } else {
        after.0[4] == 0xff
            && after.0[160..176].iter().all(|&b| b == 0xff)
            && after.0[400..416].iter().all(|&b| b == 0xff)
            && (!avx || after.0[512..544].iter().all(|&b| b == 0xff))
    };
    let expected = if register { 0 } else { 0xff };
    let avx512_ok = !avx512 || after.0[544..].iter().all(|&b| b == expected);
    if !controls_ok || !data_ok || !avx512_ok {
        eprintln!(
            "ipc SIMD witness op={operation:#x} register={register} controls_ok={controls_ok} data_ok={data_ok} avx512_ok={avx512_ok} cw={:#x} mxcsr={:#x} tag={:#x} x87_nonzero={} xmm_nonzero={} ymm_nonzero={}",
            u16::from_le_bytes(after.0[0..2].try_into().unwrap()),
            u32::from_le_bytes(after.0[24..28].try_into().unwrap()),
            after.0[4],
            (0..8)
                .filter(|&i| after.0[32 + 16 * i..42 + 16 * i].iter().any(|&b| b != 0))
                .count(),
            after.0[160..416].iter().filter(|&&b| b != 0).count(),
            after.0[512..544].iter().filter(|&&b| b != 0).count()
        );
    }
    (
        IpcRegisterResult {
            status: status as i64,
            words: [word0, word1],
            reply: cap,
            sender_pid,
            sender_tid,
        },
        controls_ok && data_ok && avx512_ok,
    )
}
