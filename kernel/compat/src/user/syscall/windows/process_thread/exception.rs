//! Windows SEH/VEH user-mode exception dispatch (`KiUserExceptionDispatcher`
//! redirect from IDT and `NtRaiseException`).
//!
//! - **Owner:** `windows::process_thread` translates x86 hardware faults and
//!   first-chance `NtRaiseException` calls into Wine x64 exception stack frames.
//! - **Boundary:** `try_dispatch_windows_user_exception` runs lock-free from
//!   the IDT path with `IF=0` using `RUSTOS_USER_EXTABLE`-protected user copies;
//!   `nt_raise_exception` uses checked `usermem` copies.
//! - **Lifecycle:** Stateless frame builder; terminates the process when
//!   `NtRaiseException` is unhandled or non-continuable.
//! - **Concurrency:** IDT path takes zero locks and reads only published atomic
//!   ABI/dispatcher metadata; log counter uses `Relaxed` atomics.
//! - **Failure:** Returns `false` from the IDT path when no dispatcher or valid
//!   stack exists (falling back to normal fault handling); `NtRaiseException`
//!   returns `STATUS_INVALID_PARAMETER` or exits the process.
//! - **Forbidden:** Never take locks in `try_dispatch_windows_user_exception`;
//!   never recurse into `KiUserExceptionDispatcher` within its guard span.
//! - **Evidence:** Vector mapping and frame offsets are unit-tested in
//!   `process_thread/tests.rs`.

use core::sync::atomic::{AtomicU32, Ordering};
use rustos_user_abi::windows::STATUS_INVALID_PARAMETER;

use super::super::super::SyscallFrame;
use super::super::nt_dispatch::find_ntdll_export_address;
use super::{user_code_selector, user_data_selector};
use crate::memory::paging;
use crate::multitask;
use crate::user::abi::UserAbi;
use crate::user::sysops::usermem;

pub(in crate::user::syscall::windows) const KI_USER_EXCEPTION_CONTEXT_SIZE: usize = 1232;
pub(in crate::user::syscall::windows) const KI_USER_EXCEPTION_RECORD_SIZE: usize = 152;
pub(in crate::user::syscall::windows) const KI_USER_EXCEPTION_RECORD_OFFSET: usize = 0x4f0;
pub(in crate::user::syscall::windows) const KI_USER_EXCEPTION_FRAME_SIZE: usize = 0x5c0;
const KI_USER_EXCEPTION_DISPATCHER_GUARD_SPAN: u64 = 0x80;

static WIN_EXC_DISPATCH_LOG_COUNT: AtomicU32 = AtomicU32::new(0);

pub(in crate::user::syscall::windows) fn pack_ki_user_exception_stack_frame(
    ctx_buf: &[u8; KI_USER_EXCEPTION_CONTEXT_SIZE],
    rec_buf: &[u8; KI_USER_EXCEPTION_RECORD_SIZE],
    orig_rip: u64,
    orig_cs: u64,
    orig_eflags: u64,
    orig_rsp: u64,
    orig_ss: u64,
) -> [u8; KI_USER_EXCEPTION_FRAME_SIZE] {
    let mut stack_frame = [0_u8; KI_USER_EXCEPTION_FRAME_SIZE];
    stack_frame[0..KI_USER_EXCEPTION_CONTEXT_SIZE].copy_from_slice(ctx_buf);
    stack_frame
        [KI_USER_EXCEPTION_RECORD_OFFSET..KI_USER_EXCEPTION_RECORD_OFFSET + KI_USER_EXCEPTION_RECORD_SIZE]
        .copy_from_slice(rec_buf);
    stack_frame[0x590..0x598].copy_from_slice(&orig_rip.to_le_bytes());
    stack_frame[0x598..0x5a0].copy_from_slice(&orig_cs.to_le_bytes());
    stack_frame[0x5a0..0x5a8].copy_from_slice(&orig_eflags.to_le_bytes());
    stack_frame[0x5a8..0x5b0].copy_from_slice(&orig_rsp.to_le_bytes());
    stack_frame[0x5b0..0x5b8].copy_from_slice(&orig_ss.to_le_bytes());
    stack_frame
}

pub(in crate::user::syscall::windows) fn windows_exception_for_x86_vector(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    rip: u64,
) -> Option<(u32, u32, u64, u64, u64)> {
    const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x8000_0001;
    const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
    const STATUS_BREAKPOINT: u32 = 0x8000_0003;
    const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
    const STATUS_ARRAY_BOUNDS_EXCEEDED: u32 = 0xC000_008C;
    const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xC000_0090;
    const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC000_0094;
    const STATUS_INTEGER_OVERFLOW: u32 = 0xC000_0095;
    const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;

    match vector {
        0 => Some((STATUS_INTEGER_DIVIDE_BY_ZERO, 0, 0, 0, rip)),
        1 => Some((STATUS_SINGLE_STEP, 0, 0, 0, rip)),
        3 => Some((STATUS_BREAKPOINT, 0, 0, 0, rip.wrapping_sub(1))),
        4 => Some((STATUS_INTEGER_OVERFLOW, 0, 0, 0, rip)),
        5 => Some((STATUS_ARRAY_BOUNDS_EXCEEDED, 0, 0, 0, rip)),
        6 | 7 => Some((STATUS_ILLEGAL_INSTRUCTION, 0, 0, 0, rip)),
        11 | 12 => Some((STATUS_ACCESS_VIOLATION, 2, 0, u64::MAX, rip)),
        13 => {
            if error_code == Some(0) {
                Some((STATUS_PRIVILEGED_INSTRUCTION, 0, 0, 0, rip))
            } else {
                Some((STATUS_ACCESS_VIOLATION, 2, 0, u64::MAX, rip))
            }
        }
        14 => {
            let err = error_code.unwrap_or(0);
            let access = if (err & 0x10) != 0 {
                8
            } else if (err & 0x02) != 0 {
                1
            } else {
                0
            };
            let code = if guard_page {
                STATUS_GUARD_PAGE_VIOLATION
            } else {
                STATUS_ACCESS_VIOLATION
            };
            Some((code, 2, access, cr2, rip))
        }
        16 | 19 => Some((STATUS_FLOAT_INVALID_OPERATION, 0, 0, 0, rip)),
        17 => Some((STATUS_DATATYPE_MISALIGNMENT, 0, 0, 0, rip)),
        _ => None,
    }
}

pub(in crate::user::syscall::windows) fn build_windows_exception_payload(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    frame: &kernel_hal::api::UserExceptionFrame,
    xmm: &[u8; 256],
    mxcsr: u32,
) -> Option<(
    [u8; KI_USER_EXCEPTION_CONTEXT_SIZE],
    [u8; KI_USER_EXCEPTION_RECORD_SIZE],
    u64,
)> {
    let (exc_code, num_params, param0, param1, exc_rip) =
        windows_exception_for_x86_vector(vector, error_code, cr2, guard_page, frame.rip)?;

    let mut ctx = [0_u8; KI_USER_EXCEPTION_CONTEXT_SIZE];
    // CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS
    ctx[0x30..0x34].copy_from_slice(&0x0010_001F_u32.to_le_bytes());
    ctx[0x34..0x38].copy_from_slice(&mxcsr.to_le_bytes());
    let cs = (frame.cs as u16).to_le_bytes();
    let ss = (frame.ss as u16).to_le_bytes();
    ctx[0x38..0x3a].copy_from_slice(&cs); // SegCs
    ctx[0x3a..0x3c].copy_from_slice(&ss); // SegDs
    ctx[0x3c..0x3e].copy_from_slice(&ss); // SegEs
    ctx[0x3e..0x40].copy_from_slice(&0x53_u16.to_le_bytes()); // SegFs
    ctx[0x40..0x42].copy_from_slice(&ss); // SegGs
    ctx[0x42..0x44].copy_from_slice(&ss); // SegSs
    ctx[0x44..0x48].copy_from_slice(&(frame.rflags as u32).to_le_bytes());

    ctx[0x78..0x80].copy_from_slice(&frame.rax.to_le_bytes());
    ctx[0x80..0x88].copy_from_slice(&frame.rcx.to_le_bytes());
    ctx[0x88..0x90].copy_from_slice(&frame.rdx.to_le_bytes());
    ctx[0x90..0x98].copy_from_slice(&frame.rbx.to_le_bytes());
    ctx[0x98..0xa0].copy_from_slice(&frame.user_rsp.to_le_bytes());
    ctx[0xa0..0xa8].copy_from_slice(&frame.rbp.to_le_bytes());
    ctx[0xa8..0xb0].copy_from_slice(&frame.rsi.to_le_bytes());
    ctx[0xb0..0xb8].copy_from_slice(&frame.rdi.to_le_bytes());
    ctx[0xb8..0xc0].copy_from_slice(&frame.r8.to_le_bytes());
    ctx[0xc0..0xc8].copy_from_slice(&frame.r9.to_le_bytes());
    ctx[0xc8..0xd0].copy_from_slice(&frame.r10.to_le_bytes());
    ctx[0xd0..0xd8].copy_from_slice(&frame.r11.to_le_bytes());
    ctx[0xd8..0xe0].copy_from_slice(&frame.r12.to_le_bytes());
    ctx[0xe0..0xe8].copy_from_slice(&frame.r13.to_le_bytes());
    ctx[0xe8..0xf0].copy_from_slice(&frame.r14.to_le_bytes());
    ctx[0xf0..0xf8].copy_from_slice(&frame.r15.to_le_bytes());
    ctx[0xf8..0x100].copy_from_slice(&exc_rip.to_le_bytes());
    ctx[0x100..0x102].copy_from_slice(&0x027f_u16.to_le_bytes());
    ctx[0x118..0x11c].copy_from_slice(&mxcsr.to_le_bytes());
    // XMM_SAVE_AREA32.XmmRegisters, which CONTEXT also exposes as Xmm0..Xmm15.
    ctx[0x1a0..0x2a0].copy_from_slice(xmm);

    let mut rec = [0_u8; KI_USER_EXCEPTION_RECORD_SIZE];
    rec[0x00..0x04].copy_from_slice(&exc_code.to_le_bytes());
    rec[0x10..0x18].copy_from_slice(&exc_rip.to_le_bytes());
    rec[0x18..0x1c].copy_from_slice(&num_params.to_le_bytes());
    if num_params >= 1 {
        rec[0x20..0x28].copy_from_slice(&param0.to_le_bytes());
    }
    if num_params >= 2 {
        rec[0x28..0x30].copy_from_slice(&param1.to_le_bytes());
    }
    Some((ctx, rec, exc_rip))
}

/// True when the instruction bytes at a faulting `rip` are privileged or I/O
/// instructions, which raise `#GP(0)` from Ring3 by design.
fn is_privileged_instruction(code: &[u8; 8]) -> bool {
    let mut at = 0;
    // Legacy and REX prefixes do not change the privilege of the opcode.
    while at < 4 && matches!(code[at], 0x66 | 0x67 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x40..=0x4f) {
        at += 1;
    }
    match code[at] {
        0xf4 | 0xfa | 0xfb | 0xe4..=0xe7 | 0xec..=0xef | 0x6c..=0x6f => true,
        0x0f => matches!(
            code[at + 1],
            0x00 | 0x01 | 0x06 | 0x08 | 0x09 | 0x20..=0x23 | 0x30..=0x33 | 0x35 | 0x07 | 0x78 | 0x79
        ),
        _ => false,
    }
}

/// `#GP(0)` is not always a privileged instruction: a non-canonical operand or
/// an unaligned `movaps` raises it too and Windows reports those as access
/// violations.
fn reclassify_general_protection(rec: &mut [u8; KI_USER_EXCEPTION_RECORD_SIZE], code: &[u8; 8]) {
    const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    let current = u32::from_le_bytes(rec[0..4].try_into().unwrap_or([0; 4]));
    if current != STATUS_PRIVILEGED_INSTRUCTION || is_privileged_instruction(code) {
        return;
    }
    rec[0..4].copy_from_slice(&STATUS_ACCESS_VIOLATION.to_le_bytes());
    rec[0x18..0x1c].copy_from_slice(&2_u32.to_le_bytes());
    rec[0x20..0x28].copy_from_slice(&0_u64.to_le_bytes());
    rec[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
}

/// Makes `[start, start + len)` writable by resolving demand-zero faults up
/// front. The exception frame lands just below the user stack pointer, usually
/// on a page that was never touched, and the `IF=0` copy itself cannot fault in.
pub(in crate::user::syscall::windows) fn prefault_user_write(start: u64, len: u64) -> bool {
    use kernel_hal::api::{AnonymousPopulateStatus, populate_current_anonymous_page};
    let first = start & !0xfff;
    let last = (start + len - 1) & !0xfff;
    let mut page = first;
    loop {
        let mut writable = false;
        for _ in 0..4 {
            if kernel_hal::api::arch::user_access::probe_write(page, 1) {
                writable = true;
                break;
            }
            match populate_current_anonymous_page(page, true) {
                AnonymousPopulateStatus::Resident | AnonymousPopulateStatus::Retry => {}
                AnonymousPopulateStatus::NotPopulatable | AnonymousPopulateStatus::NoMemory => break,
            }
        }
        if !writable {
            return false;
        }
        if page == last {
            return true;
        }
        page += 0x1000;
    }
}

/// Attempts lock-free redirection of a user-mode hardware exception onto
/// `ntdll!KiUserExceptionDispatcher` for SEH/VEH handling.
///
/// Called from the IDT entry path with `IF=0`: reads only published atomic
/// process ABI / dispatcher metadata and writes the user exception frame via
/// `copy_to_user` (`RUSTOS_USER_EXTABLE`-protected, zero locks).
pub(crate) fn try_dispatch_windows_user_exception(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    frame: &mut kernel_hal::api::UserExceptionFrame,
    xmm: &[u8; 256],
) -> bool {
    // abi(identity): Windows process and thread creation
    if multitask::current_user_abi() != Some(UserAbi::Windows) {
        return false;
    }
    let Some(ki_disp) = multitask::current_windows_exception_dispatcher() else {
        return false;
    };
    if frame.rip >= ki_disp
        && frame.rip < ki_disp.saturating_add(KI_USER_EXCEPTION_DISPATCHER_GUARD_SPAN)
    {
        return false;
    }
    let frame_size = KI_USER_EXCEPTION_FRAME_SIZE as u64;
    if frame.user_rsp < paging::USER_SPACE_BASE + frame_size + 0x100
        || frame.user_rsp > paging::USER_SPACE_END_EXCLUSIVE
    {
        return false;
    }
    let base_rsp = (frame.user_rsp & !0xf) - frame_size;
    if base_rsp < paging::USER_SPACE_BASE
        || base_rsp.saturating_add(frame_size) > paging::USER_SPACE_END_EXCLUSIVE
    {
        return false;
    }
    // SAFETY: reads MXCSR only; the entry stub has not changed it since the fault.
    #[allow(deprecated)]
    let mxcsr = unsafe { core::arch::x86_64::_mm_getcsr() };
    let Some((ctx_buf, mut rec_buf, exc_rip)) =
        build_windows_exception_payload(vector, error_code, cr2, guard_page, frame, xmm, mxcsr)
    else {
        return false;
    };
    if vector == 13 {
        let mut code = [0_u8; 8];
        if kernel_hal::api::arch::user_access::copy_from_user(&mut code, frame.rip) {
            reclassify_general_protection(&mut rec_buf, &code);
        }
    }
    let stack_frame = pack_ki_user_exception_stack_frame(
        &ctx_buf,
        &rec_buf,
        exc_rip,
        frame.cs,
        frame.rflags,
        frame.user_rsp,
        frame.ss,
    );
    if !prefault_user_write(base_rsp, frame_size)
        || !kernel_hal::api::arch::user_access::copy_to_user(base_rsp, &stack_frame)
    {
        return false;
    }
    if WIN_EXC_DISPATCH_LOG_COUNT.load(Ordering::Relaxed) < 8
        && WIN_EXC_DISPATCH_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < 8
    {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "win-user-exc-dispatch",
            ((vector as u64) << 48) | (frame.rip & 0xffff_ffff_ffff),
            cr2,
        );
    }
    frame.user_rsp = base_rsp;
    frame.rip = ki_disp;
    frame.rcx = base_rsp + KI_USER_EXCEPTION_RECORD_OFFSET as u64;
    frame.rdx = base_rsp;
    // Clear TF (0x100) and DF (0x400) before entering KiUserExceptionDispatcher;
    // original flags stay preserved inside the user CONTEXT and machine frame.
    frame.rflags = (frame.rflags & !0x500) | 0x202;
    true
}

/// Dispatches a first-chance user exception raised via `NtRaiseException` onto
/// `ntdll!KiUserExceptionDispatcher` using Wine's x64 signal-frame stack layout:
/// `[RSP + 0x000] = CONTEXT`, `[RSP + 0x4f0] = EXCEPTION_RECORD`,
/// `[RSP + 0x590] = machine frame (Rip, CS, EFlags, Rsp, SS)`.
pub(in crate::user::syscall::windows) fn nt_raise_exception(
    frame: &mut SyscallFrame,
    exc_record_ptr: u64,
    context_ptr: u64,
    first_chance: u64,
) -> u64 {
    if exc_record_ptr == 0 || context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut rec_buf = [0_u8; KI_USER_EXCEPTION_RECORD_SIZE];
    let mut ctx_buf = [0_u8; KI_USER_EXCEPTION_CONTEXT_SIZE];
    if usermem::copy_from_current_user_exact(exc_record_ptr, &mut rec_buf).is_err()
        || usermem::copy_from_current_user_exact(context_ptr, &mut ctx_buf).is_err()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let exc_code = u32::from_le_bytes(rec_buf[0..4].try_into().unwrap_or([0; 4]));

    let dispatcher = if first_chance != 0 {
        multitask::current_windows_exception_dispatcher().or_else(|| {
            multitask::with_current_user_process_state_mut(|_, _, st| {
                find_ntdll_export_address(st, "KiUserExceptionDispatcher")
            })
            .flatten()
        })
    } else {
        None
    };

    if let Some(ki_disp) = dispatcher {
        let orig_rip = u64::from_le_bytes(ctx_buf[0xf8..0x100].try_into().unwrap_or([0; 8]));
        let orig_rsp = u64::from_le_bytes(ctx_buf[0x98..0xa0].try_into().unwrap_or([0; 8]));
        let orig_eflags = u32::from_le_bytes(ctx_buf[0x44..0x48].try_into().unwrap_or([0; 4]));
        // Wine's KiUserExceptionDispatcher reserves 0x590 bytes before the machine frame,
        // placing CONTEXT at [rsp+0x000] and EXCEPTION_RECORD at [rsp+0x4f0].
        let frame_size = KI_USER_EXCEPTION_FRAME_SIZE as u64;
        let base_rsp = if orig_rsp >= paging::USER_SPACE_BASE + frame_size + 0x100 {
            (orig_rsp & !0xf) - frame_size
        } else {
            (frame.user_rsp & !0xf) - frame_size
        };
        let stack_frame = pack_ki_user_exception_stack_frame(
            &ctx_buf,
            &rec_buf,
            orig_rip,
            u64::from(user_code_selector()),
            orig_eflags as u64,
            orig_rsp,
            u64::from(user_data_selector()),
        );
        if usermem::write_current_user_bytes(base_rsp, &stack_frame).is_ok() {
            frame.user_rsp = base_rsp;
            frame.user_rip = ki_disp;
            frame.rdx = base_rsp;
            return frame.rax;
        }
    }

    if let Some(pid) = multitask::current_user_process_id() {
        super::super::super::linux::record_linux_process_termination(
            pid,
            ((exc_code & 0xff) << 8) as i32,
        );
    }
    multitask::exit_current_user_process()
}
