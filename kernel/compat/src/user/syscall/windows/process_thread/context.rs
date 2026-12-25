//! Win32 x64 `CONTEXT` retrieval and mutation (`NtGetContextThread`,
//! `NtSetContextThread`).
//!
//! - **Owner:** `windows::process_thread` translates between Windows x64
//!   `CONTEXT` buffers and live syscall frames or scheduler-stopped contexts.
//! - **Boundary:** Copies fixed 1232-byte `CONTEXT` buffers through `usermem`;
//!   validates `rip`/`rsp`/`rflags` via `syscall_return_contract` and clamps
//!   debug registers (`DR0..DR3`, `DR7`) to user-space local breakpoints.
//! - **Lifecycle:** Stateless operations over the current syscall frame or the
//!   callback borrow provided by `multitask::win32_with_stopped_context`.
//! - **Concurrency:** Stopped-target mutation runs under the scheduler's
//!   stopped-context callback; self-thread access operates solely on the
//!   caller's own kernel syscall frame.
//! - **Failure:** Returns `STATUS_INVALID_HANDLE`, `STATUS_INVALID_PARAMETER`,
//!   or `STATUS_UNSUCCESSFUL` on bad handles, faults, or invalid control state.
//! - **Forbidden:** Never accept non-canonical `rip`/`rsp`, forbidden `rflags`
//!   bits, or kernel-space `DR0..DR3` breakpoints from Ring 3.
//! - **Evidence:** Checked by `syscall_return_contract` and Windows thread
//!   context/debug tests.

use rustos_user_abi::windows::{STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

use super::super::super::{
    SyscallFrame, USER_RFLAGS_FORBIDDEN_MASK, USER_RFLAGS_RESERVED_BIT_1, current_syscall_xmm_mut,
    stopped_syscall_frame_and_xmm, syscall_return_contract,
};
use super::lifecycle::resolve_thread_target;
use super::{STATUS_UNSUCCESSFUL, user_code_selector, user_data_selector};
use crate::memory::paging;
use crate::multitask;
use crate::user::sysops::usermem;

const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_CONTROL_BIT: u32 = 0x0000_0001;
const CONTEXT_INTEGER_BIT: u32 = 0x0000_0002;
const CONTEXT_SEGMENTS_BIT: u32 = 0x0000_0004;
const CONTEXT_FLOATING_POINT_BIT: u32 = 0x0000_0008;
const CONTEXT_DEBUG_REGISTERS_BIT: u32 = 0x0000_0010;

struct RawRegView {
    rax: u64,
    rcx: u64,
    rdx: u64,
    rbx: u64,
    rsp: u64,
    rbp: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

fn read_u16(ctx: &[u8; 1232], off: usize) -> u16 {
    u16::from_le_bytes([ctx[off], ctx[off + 1]])
}

fn read_u32(ctx: &[u8; 1232], off: usize) -> u32 {
    u32::from_le_bytes([ctx[off], ctx[off + 1], ctx[off + 2], ctx[off + 3]])
}

fn read_u64(ctx: &[u8; 1232], off: usize) -> u64 {
    u64::from_le_bytes([
        ctx[off],
        ctx[off + 1],
        ctx[off + 2],
        ctx[off + 3],
        ctx[off + 4],
        ctx[off + 5],
        ctx[off + 6],
        ctx[off + 7],
    ])
}

fn fill_win32_context(
    ctx: &mut [u8; 1232],
    regs: &RawRegView,
    fcw: u16,
    mxcsr: u32,
    xmm: &[u8; 256],
    dr: &[u64; 6],
) {
    let flags = read_u32(ctx, 0x30);
    if flags & CONTEXT_CONTROL_BIT != 0 {
        ctx[0x38..0x3a].copy_from_slice(&user_code_selector().to_le_bytes());
        ctx[0x42..0x44].copy_from_slice(&user_data_selector().to_le_bytes());
        ctx[0x44..0x48].copy_from_slice(&(regs.rflags as u32).to_le_bytes());
        ctx[0x98..0xa0].copy_from_slice(&regs.rsp.to_le_bytes());
        ctx[0xf8..0x100].copy_from_slice(&regs.rip.to_le_bytes());
    }
    if flags & CONTEXT_SEGMENTS_BIT != 0 {
        let ss = user_data_selector().to_le_bytes();
        ctx[0x3a..0x3c].copy_from_slice(&ss);
        ctx[0x3c..0x3e].copy_from_slice(&ss);
        ctx[0x3e..0x40].copy_from_slice(&0x53_u16.to_le_bytes());
        ctx[0x40..0x42].copy_from_slice(&ss);
    }
    if flags & CONTEXT_INTEGER_BIT != 0 {
        ctx[0x78..0x80].copy_from_slice(&regs.rax.to_le_bytes());
        ctx[0x80..0x88].copy_from_slice(&regs.rcx.to_le_bytes());
        ctx[0x88..0x90].copy_from_slice(&regs.rdx.to_le_bytes());
        ctx[0x90..0x98].copy_from_slice(&regs.rbx.to_le_bytes());
        ctx[0xa0..0xa8].copy_from_slice(&regs.rbp.to_le_bytes());
        ctx[0xa8..0xb0].copy_from_slice(&regs.rsi.to_le_bytes());
        ctx[0xb0..0xb8].copy_from_slice(&regs.rdi.to_le_bytes());
        ctx[0xb8..0xc0].copy_from_slice(&regs.r8.to_le_bytes());
        ctx[0xc0..0xc8].copy_from_slice(&regs.r9.to_le_bytes());
        ctx[0xc8..0xd0].copy_from_slice(&regs.r10.to_le_bytes());
        ctx[0xd0..0xd8].copy_from_slice(&regs.r11.to_le_bytes());
        ctx[0xd8..0xe0].copy_from_slice(&regs.r12.to_le_bytes());
        ctx[0xe0..0xe8].copy_from_slice(&regs.r13.to_le_bytes());
        ctx[0xe8..0xf0].copy_from_slice(&regs.r14.to_le_bytes());
        ctx[0xf0..0xf8].copy_from_slice(&regs.r15.to_le_bytes());
    }
    if flags & CONTEXT_FLOATING_POINT_BIT != 0 {
        ctx[0x34..0x38].copy_from_slice(&mxcsr.to_le_bytes());
        ctx[0x100..0x102].copy_from_slice(&fcw.to_le_bytes());
        ctx[0x118..0x11c].copy_from_slice(&mxcsr.to_le_bytes());
        ctx[0x1a0..0x2a0].copy_from_slice(xmm);
    }
    if flags & CONTEXT_DEBUG_REGISTERS_BIT != 0 {
        ctx[0x48..0x50].copy_from_slice(&dr[0].to_le_bytes());
        ctx[0x50..0x58].copy_from_slice(&dr[1].to_le_bytes());
        ctx[0x58..0x60].copy_from_slice(&dr[2].to_le_bytes());
        ctx[0x60..0x68].copy_from_slice(&dr[3].to_le_bytes());
        ctx[0x68..0x70].copy_from_slice(&dr[4].to_le_bytes());
        ctx[0x70..0x78].copy_from_slice(&dr[5].to_le_bytes());
    }
}

fn sanitize_debug_regs(ctx: &[u8; 1232], dr: &mut [u64; 6]) {
    for (idx, off) in [0x48_usize, 0x50, 0x58, 0x60].into_iter().enumerate() {
        let addr = read_u64(ctx, off);
        dr[idx] = if addr < paging::USER_SPACE_END_EXCLUSIVE {
            addr
        } else {
            0
        };
    }
    dr[4] = read_u64(ctx, 0x68);
    // Keep only user local breakpoint enables, condition/len, and bit 10.
    dr[5] = (read_u64(ctx, 0x70) & 0xffff_20ff) | 0x0400;
}

fn apply_win32_context(
    ctx: &[u8; 1232],
    regs: &mut RawRegView,
    simd_bytes: Option<&mut [u8; 512]>,
    xmm: &mut [u8; 256],
    dr: &mut [u64; 6],
) -> Result<(), u64> {
    let flags = read_u32(ctx, 0x30);
    if flags & CONTEXT_AMD64 == 0 && (flags & 0x1f) == 0 {
        return Ok(());
    }
    if flags & CONTEXT_CONTROL_BIT != 0 {
        let candidate_rsp = read_u64(ctx, 0x98);
        let candidate_rip = read_u64(ctx, 0xf8);
        let candidate_rflags = (u64::from(read_u32(ctx, 0x44)) & !USER_RFLAGS_FORBIDDEN_MASK)
            | USER_RFLAGS_RESERVED_BIT_1
            | (1 << 9);
        let probe = SyscallFrame {
            user_rsp: candidate_rsp,
            rax: 0,
            rbx: 0,
            user_rip: candidate_rip,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            user_rflags: candidate_rflags,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        if syscall_return_contract(&probe).is_none() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        regs.rsp = candidate_rsp;
        regs.rip = candidate_rip;
        regs.rflags = candidate_rflags;
    }
    if flags & CONTEXT_INTEGER_BIT != 0 {
        regs.rax = read_u64(ctx, 0x78);
        regs.rcx = read_u64(ctx, 0x80);
        regs.rdx = read_u64(ctx, 0x88);
        regs.rbx = read_u64(ctx, 0x90);
        regs.rbp = read_u64(ctx, 0xa0);
        regs.rsi = read_u64(ctx, 0xa8);
        regs.rdi = read_u64(ctx, 0xb0);
        regs.r8 = read_u64(ctx, 0xb8);
        regs.r9 = read_u64(ctx, 0xc0);
        regs.r10 = read_u64(ctx, 0xc8);
        regs.r11 = read_u64(ctx, 0xd0);
        regs.r12 = read_u64(ctx, 0xd8);
        regs.r13 = read_u64(ctx, 0xe0);
        regs.r14 = read_u64(ctx, 0xe8);
        regs.r15 = read_u64(ctx, 0xf0);
    }
    if flags & CONTEXT_FLOATING_POINT_BIT != 0 {
        let fcw = read_u16(ctx, 0x100);
        let mxcsr = read_u32(ctx, 0x118);
        xmm.copy_from_slice(&ctx[0x1a0..0x2a0]);
        if let Some(simd) = simd_bytes {
            simd[0..2].copy_from_slice(&fcw.to_le_bytes());
            simd[24..28].copy_from_slice(&mxcsr.to_le_bytes());
            simd[160..416].copy_from_slice(&ctx[0x1a0..0x2a0]);
        }
    }
    if flags & CONTEXT_DEBUG_REGISTERS_BIT != 0 {
        sanitize_debug_regs(ctx, dr);
    }
    Ok(())
}

pub(in crate::user::syscall::windows) fn nt_get_context_thread(
    frame: &mut SyscallFrame,
    thread_handle: u64,
    context_ptr: u64,
) -> u64 {
    let Some((target_pid, target_tid, _)) = resolve_thread_target(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut ctx = [0_u8; 1232];
    if usermem::copy_from_current_user_exact(context_ptr, &mut ctx).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if Some(target_tid) == multitask::current_user_thread_id() {
        let regs = RawRegView {
            rax: frame.rax,
            rcx: frame.user_rip,
            rdx: frame.rdx,
            rbx: frame.rbx,
            rsp: frame.user_rsp,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r11: frame.user_rflags,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
            rip: frame.user_rip,
            rflags: frame.user_rflags,
        };
        let dr = multitask::current_debug_regs();
        // SAFETY: `frame` is the live syscall entry frame on this thread's stack;
        // `current_syscall_xmm_mut` checks that the fast-IPC boundary is inactive
        // and the borrow ends before returning from this handler.
        let xmm = unsafe { current_syscall_xmm_mut(frame) }
            .map(|s| &*s)
            .unwrap_or(&[0_u8; 256]);
        fill_win32_context(&mut ctx, &regs, 0x037f, 0x1f80, xmm, &dr);
        return if usermem::write_current_user_bytes(context_ptr, &ctx).is_err() {
            STATUS_INVALID_PARAMETER
        } else {
            STATUS_SUCCESS
        };
    }

    let res = multitask::win32_with_stopped_context(target_pid, target_tid, |stopped| {
        let fcw = u16::from_le_bytes([stopped.simd_bytes[0], stopped.simd_bytes[1]]);
        let mxcsr = u32::from_le_bytes([
            stopped.simd_bytes[24],
            stopped.simd_bytes[25],
            stopped.simd_bytes[26],
            stopped.simd_bytes[27],
        ]);
        if stopped.saved.cs == u64::from(user_code_selector()) {
            let regs = RawRegView {
                rax: stopped.saved.rax,
                rcx: stopped.saved.rcx,
                rdx: stopped.saved.rdx,
                rbx: stopped.saved.rbx,
                rsp: stopped.saved.rsp,
                rbp: stopped.saved.rbp,
                rsi: stopped.saved.rsi,
                rdi: stopped.saved.rdi,
                r8: stopped.saved.r8,
                r9: stopped.saved.r9,
                r10: stopped.saved.r10,
                r11: stopped.saved.r11,
                r12: stopped.saved.r12,
                r13: stopped.saved.r13,
                r14: stopped.saved.r14,
                r15: stopped.saved.r15,
                rip: stopped.saved.rip,
                rflags: stopped.saved.rflags,
            };
            // SAFETY: `[[u8; 16]; 16]` and `[u8; 256]` have identical size (256),
            // alignment (1), and initialized byte layout.
            let xmm: [u8; 256] =
                unsafe { core::mem::transmute::<[[u8; 16]; 16], [u8; 256]>(stopped.saved.xmm) };
            fill_win32_context(&mut ctx, &regs, fcw, mxcsr, &xmm, stopped.debug_regs);
            Ok(())
        } else if let Some((sys, xmm_tail)) = {
            // SAFETY: target thread is stopped off-CPU under `win32_with_stopped_context`;
            // helper bounds-checks `frame_addr` and `xmm_addr` against the kernel stack.
            unsafe {
                stopped_syscall_frame_and_xmm(
                    stopped.kernel_stack_base,
                    stopped.kernel_stack_top,
                    stopped.saved as *const _ as usize,
                )
            }
        } {
            let regs = RawRegView {
                rax: stopped.override_rax.unwrap_or(sys.rax),
                rcx: sys.user_rip,
                rdx: sys.rdx,
                rbx: sys.rbx,
                rsp: sys.user_rsp,
                rbp: sys.rbp,
                rsi: sys.rsi,
                rdi: sys.rdi,
                r8: sys.r8,
                r9: sys.r9,
                r10: sys.r10,
                r11: sys.user_rflags,
                r12: sys.r12,
                r13: sys.r13,
                r14: sys.r14,
                r15: sys.r15,
                rip: sys.user_rip,
                rflags: sys.user_rflags,
            };
            fill_win32_context(&mut ctx, &regs, fcw, mxcsr, xmm_tail, stopped.debug_regs);
            Ok(())
        } else {
            Err(STATUS_UNSUCCESSFUL)
        }
    });
    match res {
        Some(Ok(())) => {
            if usermem::write_current_user_bytes(context_ptr, &ctx).is_err() {
                STATUS_INVALID_PARAMETER
            } else {
                STATUS_SUCCESS
            }
        }
        Some(Err(err)) => err,
        None => STATUS_UNSUCCESSFUL,
    }
}

pub(in crate::user::syscall::windows) fn nt_set_context_thread(
    frame: &mut SyscallFrame,
    thread_handle: u64,
    context_ptr: u64,
) -> u64 {
    let Some((target_pid, target_tid, _)) = resolve_thread_target(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut ctx = [0_u8; 1232];
    if usermem::copy_from_current_user_exact(context_ptr, &mut ctx).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if Some(target_tid) == multitask::current_user_thread_id() {
        let flags = read_u32(&ctx, 0x30);
        let mut regs = RawRegView {
            rax: frame.rax,
            rcx: frame.user_rip,
            rdx: frame.rdx,
            rbx: frame.rbx,
            rsp: frame.user_rsp,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r11: frame.user_rflags,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
            rip: frame.user_rip,
            rflags: frame.user_rflags,
        };
        let mut dr = multitask::current_debug_regs();
        let mut dummy_xmm = [0_u8; 256];
        // SAFETY: `frame` is the live syscall entry frame on this thread's stack;
        // `current_syscall_xmm_mut` checks that the fast-IPC boundary is inactive
        // and no aliasing reference to the XMM save slot exists during `apply_win32_context`.
        let xmm_ref = unsafe { current_syscall_xmm_mut(frame) }.unwrap_or(&mut dummy_xmm);
        let prev_rip = frame.user_rip;
        let prev_rsp = frame.user_rsp;
        if let Err(err) = apply_win32_context(&ctx, &mut regs, None, xmm_ref, &mut dr) {
            return err;
        }
        if flags & CONTEXT_CONTROL_BIT != 0 {
            frame.user_rip = regs.rip;
            frame.user_rsp = regs.rsp;
            frame.user_rflags = regs.rflags;
        }
        if flags & CONTEXT_INTEGER_BIT != 0 {
            frame.rax = regs.rax;
            frame.rbx = regs.rbx;
            frame.rdx = regs.rdx;
            frame.rbp = regs.rbp;
            frame.rsi = regs.rsi;
            frame.rdi = regs.rdi;
            frame.r8 = regs.r8;
            frame.r9 = regs.r9;
            frame.r10 = regs.r10;
            frame.r12 = regs.r12;
            frame.r13 = regs.r13;
            frame.r14 = regs.r14;
            frame.r15 = regs.r15;
        }
        if flags & CONTEXT_DEBUG_REGISTERS_BIT != 0 {
            multitask::set_current_debug_regs(dr);
        }
        if (flags & CONTEXT_CONTROL_BIT != 0) && (regs.rip != prev_rip || regs.rsp != prev_rsp) {
            return frame.rax;
        }
        return STATUS_SUCCESS;
    }

    let flags = read_u32(&ctx, 0x30);
    let res = multitask::win32_with_stopped_context(target_pid, target_tid, |stopped| {
        if stopped.saved.cs == u64::from(user_code_selector()) {
            let mut regs = RawRegView {
                rax: stopped.saved.rax,
                rcx: stopped.saved.rcx,
                rdx: stopped.saved.rdx,
                rbx: stopped.saved.rbx,
                rsp: stopped.saved.rsp,
                rbp: stopped.saved.rbp,
                rsi: stopped.saved.rsi,
                rdi: stopped.saved.rdi,
                r8: stopped.saved.r8,
                r9: stopped.saved.r9,
                r10: stopped.saved.r10,
                r11: stopped.saved.r11,
                r12: stopped.saved.r12,
                r13: stopped.saved.r13,
                r14: stopped.saved.r14,
                r15: stopped.saved.r15,
                rip: stopped.saved.rip,
                rflags: stopped.saved.rflags,
            };
            // SAFETY: `[[u8; 16]; 16]` and `[u8; 256]` have identical size (256),
            // alignment (1), and initialized byte layout.
            let mut xmm: [u8; 256] =
                unsafe { core::mem::transmute::<[[u8; 16]; 16], [u8; 256]>(stopped.saved.xmm) };
            apply_win32_context(&ctx, &mut regs, Some(stopped.simd_bytes), &mut xmm, stopped.debug_regs)?;
            stopped.saved.rax = regs.rax;
            stopped.saved.rcx = regs.rcx;
            stopped.saved.rdx = regs.rdx;
            stopped.saved.rbx = regs.rbx;
            stopped.saved.rsp = regs.rsp;
            stopped.saved.rbp = regs.rbp;
            stopped.saved.rsi = regs.rsi;
            stopped.saved.rdi = regs.rdi;
            stopped.saved.r8 = regs.r8;
            stopped.saved.r9 = regs.r9;
            stopped.saved.r10 = regs.r10;
            stopped.saved.r11 = regs.r11;
            stopped.saved.r12 = regs.r12;
            stopped.saved.r13 = regs.r13;
            stopped.saved.r14 = regs.r14;
            stopped.saved.r15 = regs.r15;
            stopped.saved.rip = regs.rip;
            stopped.saved.rflags = regs.rflags;
            // SAFETY: `[u8; 256]` and `[[u8; 16]; 16]` have identical size (256),
            // alignment (1), and initialized byte layout.
            stopped.saved.xmm = unsafe { core::mem::transmute::<[u8; 256], [[u8; 16]; 16]>(xmm) };
            Ok(())
        } else if let Some((sys, xmm_tail)) = {
            // SAFETY: target thread is stopped off-CPU under `win32_with_stopped_context`;
            // helper bounds-checks `frame_addr` and `xmm_addr` against the kernel stack.
            unsafe {
                stopped_syscall_frame_and_xmm(
                    stopped.kernel_stack_base,
                    stopped.kernel_stack_top,
                    stopped.saved as *const _ as usize,
                )
            }
        } {
            let mut regs = RawRegView {
                rax: stopped.override_rax.unwrap_or(sys.rax),
                rcx: sys.user_rip,
                rdx: sys.rdx,
                rbx: sys.rbx,
                rsp: sys.user_rsp,
                rbp: sys.rbp,
                rsi: sys.rsi,
                rdi: sys.rdi,
                r8: sys.r8,
                r9: sys.r9,
                r10: sys.r10,
                r11: sys.user_rflags,
                r12: sys.r12,
                r13: sys.r13,
                r14: sys.r14,
                r15: sys.r15,
                rip: sys.user_rip,
                rflags: sys.user_rflags,
            };
            apply_win32_context(&ctx, &mut regs, Some(stopped.simd_bytes), xmm_tail, stopped.debug_regs)?;
            if flags & CONTEXT_CONTROL_BIT != 0 {
                sys.user_rip = regs.rip;
                sys.user_rsp = regs.rsp;
                sys.user_rflags = regs.rflags;
            }
            if flags & CONTEXT_INTEGER_BIT != 0 {
                *stopped.override_rax = Some(regs.rax);
                sys.rbx = regs.rbx;
                sys.rdx = regs.rdx;
                sys.rbp = regs.rbp;
                sys.rsi = regs.rsi;
                sys.rdi = regs.rdi;
                sys.r8 = regs.r8;
                sys.r9 = regs.r9;
                sys.r10 = regs.r10;
                sys.r12 = regs.r12;
                sys.r13 = regs.r13;
                sys.r14 = regs.r14;
                sys.r15 = regs.r15;
            }
            Ok(())
        } else {
            Err(STATUS_UNSUCCESSFUL)
        }
    });
    match res {
        Some(Ok(())) => STATUS_SUCCESS,
        Some(Err(err)) => err,
        None => STATUS_UNSUCCESSFUL,
    }
}
