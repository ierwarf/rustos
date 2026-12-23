//! User-mode hardware exception register-frame capture and pre-dispatch hook.
//!
//! - **Owner:** `kernel-hal` owns CPU-entry frame capture and restoration for
//!   user-catchable exception vectors; fault/signal disposition belongs to
//!   registered `TaskHooks`.
//! - **Boundary:** Untrusted user register state and hardware exception frames
//!   enter Ring0 here on user-catchable vectors.
//! - **Lifecycle:** Kernel-mode exceptions pass straight through to the
//!   original IDT handler; user-mode traps capture `UserExceptionFrame`, invoke
//!   the pre-dispatch hook (and user `#PF` pager first for vector 14), and
//!   either `iretq` with the updated frame or fall through to the original
//!   `default_handler` path.
//! - **Concurrency:** Runs on the task's Ring0 stack with local interrupts
//!   disabled by the interrupt gate (`#PF` first pivots off IST2 in
//!   `rustos_page_fault_entry`).
//! - **Failure:** Unhandled user exceptions fall through to the exact original
//!   `default_handler` diagnostics and task retirement path.
//! - **Forbidden:** No clobbering of captured user GPRs before frame capture
//!   or after unhandled fallback; every IDT/indirect entry retains `endbr64`.
//! - **Evidence:** `UserExceptionFrame` layout/offset tests, `has_error_code`
//!   tests, and `ibt::tests::assembly_entry_symbols_have_endbr64`.

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::VirtAddr;
use x86_64::structures::idt::InterruptDescriptorTable;

/// Full user register image captured on Ring3 -> Ring0 hardware exception entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserExceptionFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub user_rsp: u64,
    pub ss: u64,
}

/// User-catchable x86_64 exception vectors wrapped by this module.
#[cfg(test)]
pub const USER_EXCEPTION_VECTORS: [u8; 14] = [0, 1, 3, 4, 5, 6, 7, 11, 12, 13, 14, 16, 17, 19];

/// Returns `true` if x86_64 hardware pushes an error code for `vector`.
pub const fn has_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

/// Original `default_handler` IDT entry addresses saved during `install`,
/// indexed by architectural vector `0..32`.
static ORIG_HANDLERS: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];

global_asm!(
    r#"
    .text

    .macro USER_EXC_NO_EC vec
        test byte ptr [rsp + 8], 3
        jz 1f
        push 0
        push rax
        mov eax, \vec
        jmp .Luser_exception_common
    1:
        jmp qword ptr [rip + {orig} + \vec * 8]
    .endm

    .macro USER_EXC_EC vec
        test byte ptr [rsp + 16], 3
        jz 1f
        push rax
        mov eax, \vec
        jmp .Luser_exception_common
    1:
        jmp qword ptr [rip + {orig} + \vec * 8]
    .endm

    .macro UNHANDLED_EXIT vec, has_ec
    .Lunhandled_\vec:
        pop r15
        pop r14
        pop r13
        pop r12
        pop r11
        pop r10
        pop r9
        pop r8
        pop rbp
        pop rdi
        pop rsi
        pop rdx
        pop rcx
        pop rbx
        pop rax
        .if \has_ec == 0
            add rsp, 8
        .endif
        jmp qword ptr [rip + {orig} + \vec * 8]
    .endm

    .global user_exception_entry_0
    .type user_exception_entry_0, @function
user_exception_entry_0:
    endbr64
    USER_EXC_NO_EC 0
    .size user_exception_entry_0, . - user_exception_entry_0

    .global user_exception_entry_1
    .type user_exception_entry_1, @function
user_exception_entry_1:
    endbr64
    USER_EXC_NO_EC 1
    .size user_exception_entry_1, . - user_exception_entry_1

    .global user_exception_entry_3
    .type user_exception_entry_3, @function
user_exception_entry_3:
    endbr64
    USER_EXC_NO_EC 3
    .size user_exception_entry_3, . - user_exception_entry_3

    .global user_exception_entry_4
    .type user_exception_entry_4, @function
user_exception_entry_4:
    endbr64
    USER_EXC_NO_EC 4
    .size user_exception_entry_4, . - user_exception_entry_4

    .global user_exception_entry_5
    .type user_exception_entry_5, @function
user_exception_entry_5:
    endbr64
    USER_EXC_NO_EC 5
    .size user_exception_entry_5, . - user_exception_entry_5

    .global user_exception_entry_6
    .type user_exception_entry_6, @function
user_exception_entry_6:
    endbr64
    USER_EXC_NO_EC 6
    .size user_exception_entry_6, . - user_exception_entry_6

    .global user_exception_entry_7
    .type user_exception_entry_7, @function
user_exception_entry_7:
    endbr64
    USER_EXC_NO_EC 7
    .size user_exception_entry_7, . - user_exception_entry_7

    .global user_exception_entry_11
    .type user_exception_entry_11, @function
user_exception_entry_11:
    endbr64
    USER_EXC_EC 11
    .size user_exception_entry_11, . - user_exception_entry_11

    .global user_exception_entry_12
    .type user_exception_entry_12, @function
user_exception_entry_12:
    endbr64
    USER_EXC_EC 12
    .size user_exception_entry_12, . - user_exception_entry_12

    .global user_exception_entry_13
    .type user_exception_entry_13, @function
user_exception_entry_13:
    endbr64
    USER_EXC_EC 13
    .size user_exception_entry_13, . - user_exception_entry_13

    .global user_exception_entry_14
    .type user_exception_entry_14, @function
user_exception_entry_14:
    endbr64
    USER_EXC_EC 14
    .size user_exception_entry_14, . - user_exception_entry_14

    .global user_exception_entry_16
    .type user_exception_entry_16, @function
user_exception_entry_16:
    endbr64
    USER_EXC_NO_EC 16
    .size user_exception_entry_16, . - user_exception_entry_16

    .global user_exception_entry_17
    .type user_exception_entry_17, @function
user_exception_entry_17:
    endbr64
    USER_EXC_EC 17
    .size user_exception_entry_17, . - user_exception_entry_17

    .global user_exception_entry_19
    .type user_exception_entry_19, @function
user_exception_entry_19:
    endbr64
    USER_EXC_NO_EC 19
    .size user_exception_entry_19, . - user_exception_entry_19

.Luser_exception_common:
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    // Latch CR2 before anything that can take a nested kernel #PF overwrites it.
    mov r13, cr2
    mov rbx, rsp
    mov r12d, eax
    mov rdi, rsp
    mov esi, eax
    and rsp, -16
    sub rsp, 256
    movaps [rsp + 0x00], xmm0
    movaps [rsp + 0x10], xmm1
    movaps [rsp + 0x20], xmm2
    movaps [rsp + 0x30], xmm3
    movaps [rsp + 0x40], xmm4
    movaps [rsp + 0x50], xmm5
    movaps [rsp + 0x60], xmm6
    movaps [rsp + 0x70], xmm7
    movaps [rsp + 0x80], xmm8
    movaps [rsp + 0x90], xmm9
    movaps [rsp + 0xa0], xmm10
    movaps [rsp + 0xb0], xmm11
    movaps [rsp + 0xc0], xmm12
    movaps [rsp + 0xd0], xmm13
    movaps [rsp + 0xe0], xmm14
    movaps [rsp + 0xf0], xmm15
    mov rdx, rsp
    mov rcx, r13
    cld
    call {try_user_exception}
    movaps xmm0, [rsp + 0x00]
    movaps xmm1, [rsp + 0x10]
    movaps xmm2, [rsp + 0x20]
    movaps xmm3, [rsp + 0x30]
    movaps xmm4, [rsp + 0x40]
    movaps xmm5, [rsp + 0x50]
    movaps xmm6, [rsp + 0x60]
    movaps xmm7, [rsp + 0x70]
    movaps xmm8, [rsp + 0x80]
    movaps xmm9, [rsp + 0x90]
    movaps xmm10, [rsp + 0xa0]
    movaps xmm11, [rsp + 0xb0]
    movaps xmm12, [rsp + 0xc0]
    movaps xmm13, [rsp + 0xd0]
    movaps xmm14, [rsp + 0xe0]
    movaps xmm15, [rsp + 0xf0]
    mov rsp, rbx

    test rax, rax
    jz .Luser_exception_unhandled

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 8
    iretq

.Luser_exception_unhandled:
    cmp r12d, 0
    je .Lunhandled_0
    cmp r12d, 1
    je .Lunhandled_1
    cmp r12d, 3
    je .Lunhandled_3
    cmp r12d, 4
    je .Lunhandled_4
    cmp r12d, 5
    je .Lunhandled_5
    cmp r12d, 6
    je .Lunhandled_6
    cmp r12d, 7
    je .Lunhandled_7
    cmp r12d, 11
    je .Lunhandled_11
    cmp r12d, 12
    je .Lunhandled_12
    cmp r12d, 13
    je .Lunhandled_13
    cmp r12d, 14
    je .Lunhandled_14
    cmp r12d, 16
    je .Lunhandled_16
    cmp r12d, 17
    je .Lunhandled_17
    cmp r12d, 19
    je .Lunhandled_19
    ud2

    UNHANDLED_EXIT 0, 0
    UNHANDLED_EXIT 1, 0
    UNHANDLED_EXIT 3, 0
    UNHANDLED_EXIT 4, 0
    UNHANDLED_EXIT 5, 0
    UNHANDLED_EXIT 6, 0
    UNHANDLED_EXIT 7, 0
    UNHANDLED_EXIT 11, 1
    UNHANDLED_EXIT 12, 1
    UNHANDLED_EXIT 13, 1
    UNHANDLED_EXIT 14, 1
    UNHANDLED_EXIT 16, 0
    UNHANDLED_EXIT 17, 1
    UNHANDLED_EXIT 19, 0
"#,
    orig = sym ORIG_HANDLERS,
    try_user_exception = sym rustos_try_user_exception,
);

unsafe extern "C" {
    fn user_exception_entry_0();
    fn user_exception_entry_1();
    fn user_exception_entry_3();
    fn user_exception_entry_4();
    fn user_exception_entry_5();
    fn user_exception_entry_6();
    fn user_exception_entry_7();
    fn user_exception_entry_11();
    fn user_exception_entry_12();
    fn user_exception_entry_13();
    fn user_exception_entry_14();
    fn user_exception_entry_16();
    fn user_exception_entry_17();
    fn user_exception_entry_19();
}

/// Dispatches a captured user-mode hardware exception frame before falling
/// back to `default_handler`. Returns `1` if handled (`iretq` with `frame`),
/// or `0` if unhandled.
extern "C" fn rustos_try_user_exception(
    frame: &mut UserExceptionFrame,
    vector: u64,
    xmm: &[u8; 256],
    latched_cr2: u64,
) -> u64 {
    let vector_u8 = vector as u8;
    let error_code = if has_error_code(vector_u8) {
        Some(frame.error_code)
    } else {
        None
    };
    let cr2 = if vector == 14 { latched_cr2 } else { 0 };

    let mut guard_page = false;
    if vector == 14 {
        match crate::hooks::try_handle_current_user_page_fault(
            error_code,
            cr2,
            frame.rip,
            frame.user_rsp,
        ) {
            crate::hooks::UserFaultDisposition::Resumed => return 1,
            crate::hooks::UserFaultDisposition::GuardPage => guard_page = true,
            crate::hooks::UserFaultDisposition::Retired => {
                crate::hooks::halt_current_retired_task();
            }
            crate::hooks::UserFaultDisposition::Unhandled => {}
        }
    }

    if crate::hooks::try_dispatch_user_exception(vector_u8, error_code, cr2, guard_page, frame, xmm) {
        1
    } else if vector == 14 {
        // Never fall back to `ORIG_HANDLERS[14]` for an already-attempted user
        // `#PF`: blocking in the pager fault handler lets another task overwrite
        // hardware `CR2` before `default_handler` reads it.
        super::handlers::handle_unhandled_user_page_fault(
            error_code,
            cr2,
            frame.rip,
            frame.user_rsp,
            frame.cs as u16,
        )
    } else {
        0
    }
}

/// Wraps user-catchable exception vectors `[0, 1, 3, 4, 5, 6, 7, 11, 12, 13, 14, 16, 17, 19]`
/// after `set_general_handler!(&mut idt, default_handler, 0..=31)` has populated
/// the baseline exception handlers.
pub(super) fn install(idt: &mut InterruptDescriptorTable) {
    macro_rules! wrap_entry {
        ($vector:expr, $entry:expr, $stub:ident) => {{
            let original = $entry.handler_addr().as_u64();
            ORIG_HANDLERS[$vector].store(original, Ordering::Release);
            unsafe {
                $entry.set_handler_addr(VirtAddr::new($stub as *const () as usize as u64));
            }
        }};
    }

    wrap_entry!(0, idt.divide_error, user_exception_entry_0);
    wrap_entry!(1, idt.debug, user_exception_entry_1);

    // Keep Ring3 DPL on `#BP` so user `int3` reaches vector 3 instead of #GP.
    let orig_bp = idt.breakpoint.handler_addr().as_u64();
    ORIG_HANDLERS[3].store(orig_bp, Ordering::Release);
    unsafe {
        idt.breakpoint
            .set_handler_addr(VirtAddr::new(
                user_exception_entry_3 as *const () as usize as u64,
            ))
            .set_privilege_level(x86_64::PrivilegeLevel::Ring3);
    }

    wrap_entry!(4, idt.overflow, user_exception_entry_4);
    wrap_entry!(5, idt.bound_range_exceeded, user_exception_entry_5);
    wrap_entry!(6, idt.invalid_opcode, user_exception_entry_6);
    wrap_entry!(7, idt.device_not_available, user_exception_entry_7);
    wrap_entry!(11, idt.segment_not_present, user_exception_entry_11);
    wrap_entry!(12, idt.stack_segment_fault, user_exception_entry_12);
    wrap_entry!(13, idt.general_protection_fault, user_exception_entry_13);

    // Vector 14 (#PF) chains behind `rustos_page_fault_entry` on IST2 so kernel
    // extable fixups, kernel-stack demand commit, and IST2-to-RSP0 pivoting run
    // before `user_exception_entry_14`.
    let orig_pf = idt.page_fault.handler_addr().as_u64();
    ORIG_HANDLERS[14].store(orig_pf, Ordering::Release);
    #[cfg(rustos_boot_image)]
    unsafe {
        let entry14 = user_exception_entry_14 as *const () as usize as u64;
        idt.page_fault
            .set_handler_addr(VirtAddr::new(
                crate::arch::user_access::page_fault_entry_addr(entry14),
            ))
            .set_stack_index(crate::arch::gdt::PAGE_FAULT_IST_INDEX);
    }
    #[cfg(not(rustos_boot_image))]
    unsafe {
        idt.page_fault.set_handler_addr(VirtAddr::new(
            user_exception_entry_14 as *const () as usize as u64,
        ));
    }

    wrap_entry!(16, idt.x87_floating_point, user_exception_entry_16);
    wrap_entry!(17, idt.alignment_check, user_exception_entry_17);
    wrap_entry!(19, idt.simd_floating_point, user_exception_entry_19);
}

#[cfg(test)]
mod tests {
    use core::mem::{offset_of, size_of};

    use super::*;

    #[test]
    fn user_exception_frame_layout_matches_push_order() {
        assert_eq!(size_of::<UserExceptionFrame>(), 21 * 8);
        assert_eq!(size_of::<UserExceptionFrame>(), 168);

        assert_eq!(offset_of!(UserExceptionFrame, r15), 0);
        assert_eq!(offset_of!(UserExceptionFrame, r14), 8);
        assert_eq!(offset_of!(UserExceptionFrame, r13), 16);
        assert_eq!(offset_of!(UserExceptionFrame, r12), 24);
        assert_eq!(offset_of!(UserExceptionFrame, r11), 32);
        assert_eq!(offset_of!(UserExceptionFrame, r10), 40);
        assert_eq!(offset_of!(UserExceptionFrame, r9), 48);
        assert_eq!(offset_of!(UserExceptionFrame, r8), 56);
        assert_eq!(offset_of!(UserExceptionFrame, rbp), 64);
        assert_eq!(offset_of!(UserExceptionFrame, rdi), 72);
        assert_eq!(offset_of!(UserExceptionFrame, rsi), 80);
        assert_eq!(offset_of!(UserExceptionFrame, rdx), 88);
        assert_eq!(offset_of!(UserExceptionFrame, rcx), 96);
        assert_eq!(offset_of!(UserExceptionFrame, rbx), 104);
        assert_eq!(offset_of!(UserExceptionFrame, rax), 112);
        assert_eq!(offset_of!(UserExceptionFrame, error_code), 120);
        assert_eq!(offset_of!(UserExceptionFrame, rip), 128);
        assert_eq!(offset_of!(UserExceptionFrame, cs), 136);
        assert_eq!(offset_of!(UserExceptionFrame, rflags), 144);
        assert_eq!(offset_of!(UserExceptionFrame, user_rsp), 152);
        assert_eq!(offset_of!(UserExceptionFrame, ss), 160);
    }

    #[test]
    fn has_error_code_classifies_all_architectural_vectors() {
        let with_ec = [8_u8, 10, 11, 12, 13, 14, 17, 21, 29, 30];
        for vector in 0..32_u8 {
            assert_eq!(
                has_error_code(vector),
                with_ec.contains(&vector),
                "unexpected error-code classification for vector {vector}"
            );
        }
        assert_eq!(
            USER_EXCEPTION_VECTORS,
            [0, 1, 3, 4, 5, 6, 7, 11, 12, 13, 14, 16, 17, 19]
        );
    }

    #[test]
    fn rustos_try_user_exception_forwards_error_code_presence_for_non_pf_vectors() {
        fn hook(
            vector: u8,
            error_code: Option<u64>,
            cr2: u64,
            _guard_page: bool,
            frame: &mut UserExceptionFrame,
            _xmm: &[u8; 256],
        ) -> bool {
            assert_eq!(cr2, 0);
            match vector {
                3 => {
                    assert_eq!(error_code, None);
                    frame.rax = 0xdead_beef;
                    true
                }
                13 => {
                    assert_eq!(error_code, Some(0x28));
                    false
                }
                _ => false,
            }
        }

        let mut bp_frame = UserExceptionFrame {
            error_code: 0x9999,
            ..UserExceptionFrame::default()
        };
        let mut gp_frame = UserExceptionFrame {
            error_code: 0x28,
            ..UserExceptionFrame::default()
        };

        let _guard = crate::hooks::tests::REGISTRY_TEST.lock().unwrap();
        let saved = crate::hooks::tests::task_hooks_snapshot();
        crate::hooks::register_task_hooks(crate::hooks::TaskHooks {
            try_dispatch_user_exception: Some(hook),
            ..saved
        });
        assert_eq!(rustos_try_user_exception(&mut bp_frame, 3, &[0; 256], 0), 1);
        assert_eq!(bp_frame.rax, 0xdead_beef);
        assert_eq!(rustos_try_user_exception(&mut gp_frame, 13, &[0; 256], 0), 0);
        crate::hooks::register_task_hooks(saved);
    }
}
