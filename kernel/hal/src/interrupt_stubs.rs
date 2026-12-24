//! Ring0 interrupt entry, saved-frame dispatch, and stack-handoff assembly.
//!
//! - **Owner:** kernel-hal owns the x86_64 interrupt stack-switch boundary.
//! - **Boundary:** dispatcher-returned frame pointers cross from Rust policy
//!   back into assembly only after complete saved-context validation.
//! - **Lifecycle:** save the outgoing frame, select an incoming frame, switch
//!   `rsp`, commit scheduler ownership, restore, and `iretq`.
//! - **Concurrency:** the post-`rsp` callback is the only edge allowed to
//!   release the outgoing task stack for another CPU.
//! - **Failure:** invalid frames or missing ownership ordering fail closed in
//!   scheduler validation and transition assertions.
//! - **Forbidden:** no outgoing-stack release before `rsp` changes and no
//!   register restore before transition commit.
//! - **Evidence:** `scheduler-cpu-ownership` and `exception-retirement`.

use core::arch::global_asm;

global_asm!(
    r#"
    .macro SAVE_CONTEXT
        sub rsp, 0x100
        movdqu [rsp + 0x00], xmm0
        movdqu [rsp + 0x10], xmm1
        movdqu [rsp + 0x20], xmm2
        movdqu [rsp + 0x30], xmm3
        movdqu [rsp + 0x40], xmm4
        movdqu [rsp + 0x50], xmm5
        movdqu [rsp + 0x60], xmm6
        movdqu [rsp + 0x70], xmm7
        movdqu [rsp + 0x80], xmm8
        movdqu [rsp + 0x90], xmm9
        movdqu [rsp + 0xA0], xmm10
        movdqu [rsp + 0xB0], xmm11
        movdqu [rsp + 0xC0], xmm12
        movdqu [rsp + 0xD0], xmm13
        movdqu [rsp + 0xE0], xmm14
        movdqu [rsp + 0xF0], xmm15

        push r15
        push r14
        push r13
        push r12
        push r11
        push r10
        push r9
        push r8
        push rbp
        push rdi
        push rsi
        push rdx
        push rcx
        push rbx
        push rax
    .endm

    .macro RESTORE_CONTEXT_AND_IRET frame_offset
        movdqu xmm0, [rsp + 0x78]
        movdqu xmm1, [rsp + 0x88]
        movdqu xmm2, [rsp + 0x98]
        movdqu xmm3, [rsp + 0xA8]
        movdqu xmm4, [rsp + 0xB8]
        movdqu xmm5, [rsp + 0xC8]
        movdqu xmm6, [rsp + 0xD8]
        movdqu xmm7, [rsp + 0xE8]
        movdqu xmm8, [rsp + 0xF8]
        movdqu xmm9, [rsp + 0x108]
        movdqu xmm10, [rsp + 0x118]
        movdqu xmm11, [rsp + 0x128]
        movdqu xmm12, [rsp + 0x138]
        movdqu xmm13, [rsp + 0x148]
        movdqu xmm14, [rsp + 0x158]
        movdqu xmm15, [rsp + 0x168]

        mov rax, [rsp + 0x00]
        mov rbx, [rsp + 0x08]
        mov rcx, [rsp + 0x10]
        mov rdx, [rsp + 0x18]
        mov rsi, [rsp + 0x20]
        mov rdi, [rsp + 0x28]
        mov rbp, [rsp + 0x30]
        mov r8, [rsp + 0x38]
        mov r9, [rsp + 0x40]
        mov r10, [rsp + 0x48]
        mov r11, [rsp + 0x50]
        mov r12, [rsp + 0x58]
        mov r13, [rsp + 0x60]
        mov r14, [rsp + 0x68]
        mov r15, [rsp + 0x70]

        add rsp, \frame_offset
        iretq
    .endm

    // Cooperative kernel-originated switch frame: save the six SysV
    // callee-saved GPRs, record the post-push RSP in `r11`, reserve one
    // 16-byte-aligned SavedContext (`r12`), and initialize only the 7-qword
    // ring0 frame suffix with `rip = coop_switch_resume`. No XMM state is
    // saved because every kernel-frame return path shortcuts back to
    // `coop_switch_resume` without reloading XMM or executing `iretq`.
    // Preserves `rdi, rsi, rdx, rcx, r8` for the call/reply wrappers.
    .macro COOP_SWITCH_FRAME_SETUP
        push rbp
        push rbx
        push r12
        push r13
        push r14
        push r15
        mov r11, rsp
        sub rsp, 0x1b0
        and rsp, -16
        mov r12, rsp
        mov qword ptr [r12 + 0x178], 1
        mov qword ptr [r12 + 0x180], 0
        lea r10, [rip + coop_switch_resume]
        mov [r12 + 0x188], r10
        mov rax, cs
        mov [r12 + 0x190], rax
        pushfq
        pop rax
        btr rax, 9
        or rax, 2
        mov [r12 + 0x198], rax
        mov [r12 + 0x1a0], r11
        mov rax, ss
        mov [r12 + 0x1a8], rax
        mov qword ptr [r12 + 0x00], 0
        cli
        cld
    .endm

    // Shortcut for resuming a cooperative kernel frame without reloading
    // uninitialized XMM slots or executing `iretq`.
    .macro COOP_SWITCH_RESUME_SHORTCUT fallback
        mov rcx, qword ptr [rip + COOP_SWITCH_RESUME_RIP]
        cmp qword ptr [rsp + 0x188], rcx
        jne 9876f
        mov rax, [rsp + 0x00]
        mov rsp, [rsp + 0x1a0]
        jmp rcx
    9876:
    .endm

    .macro COMMIT_CONTEXT_SWITCH
        // A kernel-frame pointer may be only 8-byte aligned. Preserve the
        // exact incoming frame in callee-saved r12 while establishing the
        // SysV-required 16-byte pre-call alignment on the incoming stack.
        mov r12, rsp
        and rsp, -16
        call scheduler_context_switch_commit_dispatch
        mov rsp, r12
    .endm

    .global timer_interrupt_handler
    .type timer_interrupt_handler, @function
    timer_interrupt_handler:
        endbr64
        test byte ptr [rsp + 8], 0x3
        jnz 1f
        push 0
        push 1
1:
        SAVE_CONTEXT

        mov rax, [rsp + 0x178]
        cmp rax, 1
        je 2f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rsi
        mov [rsp + 0x180], rdi
        mov [rsp + 0x188], rax
        mov [rsp + 0x190], rcx
        mov [rsp + 0x198], rdx
2:

        cld
        mov rdi, rsp
        and rsp, -16
        // SysV x86_64 requires 16-byte alignment before `call`.
        call timer_interrupt_dispatch
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH

        test byte ptr [rsp + 0x190], 0x3
        jz 3f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rdx
        mov [rsp + 0x180], rsi
        mov [rsp + 0x188], rdi
        mov [rsp + 0x190], rax
        mov [rsp + 0x198], rcx
        RESTORE_CONTEXT_AND_IRET 0x178
3:
        COOP_SWITCH_RESUME_SHORTCUT 30f
        RESTORE_CONTEXT_AND_IRET 0x188

    .size timer_interrupt_handler, . - timer_interrupt_handler

    .global rtc_scheduler_interrupt_handler
    .type rtc_scheduler_interrupt_handler, @function
    rtc_scheduler_interrupt_handler:
        endbr64
        test byte ptr [rsp + 8], 0x3
        jnz 4f
        push 0
        push 1
4:
        SAVE_CONTEXT

        mov rax, [rsp + 0x178]
        cmp rax, 1
        je 5f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rsi
        mov [rsp + 0x180], rdi
        mov [rsp + 0x188], rax
        mov [rsp + 0x190], rcx
        mov [rsp + 0x198], rdx
5:

        cld
        mov rdi, rsp
        and rsp, -16
        // SysV x86_64 requires 16-byte alignment before `call`.
        call rtc_interrupt_dispatch
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH

        test byte ptr [rsp + 0x190], 0x3
        jz 6f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rdx
        mov [rsp + 0x180], rsi
        mov [rsp + 0x188], rdi
        mov [rsp + 0x190], rax
        mov [rsp + 0x198], rcx
        RESTORE_CONTEXT_AND_IRET 0x178
6:
        COOP_SWITCH_RESUME_SHORTCUT 60f
        RESTORE_CONTEXT_AND_IRET 0x188

    .size rtc_scheduler_interrupt_handler, . - rtc_scheduler_interrupt_handler

    .global software_schedule_interrupt_handler
    .type software_schedule_interrupt_handler, @function
    software_schedule_interrupt_handler:
        endbr64
        test byte ptr [rsp + 8], 0x3
        jnz 7f
        push 0
        push 1
7:
        SAVE_CONTEXT

        mov rax, [rsp + 0x178]
        cmp rax, 1
        je 8f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rsi
        mov [rsp + 0x180], rdi
        mov [rsp + 0x188], rax
        mov [rsp + 0x190], rcx
        mov [rsp + 0x198], rdx
8:

        cld
        mov rdi, rsp
        and rsp, -16
        call software_schedule_interrupt_dispatch
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH

        test byte ptr [rsp + 0x190], 0x3
        jz 9f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rdx
        mov [rsp + 0x180], rsi
        mov [rsp + 0x188], rdi
        mov [rsp + 0x190], rax
        mov [rsp + 0x198], rcx
        RESTORE_CONTEXT_AND_IRET 0x178
9:
        COOP_SWITCH_RESUME_SHORTCUT 90f
        RESTORE_CONTEXT_AND_IRET 0x188

    .size software_schedule_interrupt_handler, . - software_schedule_interrupt_handler

    .global reschedule_ipi_interrupt_handler
    .type reschedule_ipi_interrupt_handler, @function
    reschedule_ipi_interrupt_handler:
        endbr64
        test byte ptr [rsp + 8], 0x3
        jnz 10f
        push 0
        push 1
10:
        SAVE_CONTEXT

        mov rax, [rsp + 0x178]
        cmp rax, 1
        je 11f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rsi
        mov [rsp + 0x180], rdi
        mov [rsp + 0x188], rax
        mov [rsp + 0x190], rcx
        mov [rsp + 0x198], rdx
11:

        cld
        mov rdi, rsp
        and rsp, -16
        call reschedule_ipi_interrupt_dispatch
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH

        test byte ptr [rsp + 0x190], 0x3
        jz 12f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rdx
        mov [rsp + 0x180], rsi
        mov [rsp + 0x188], rdi
        mov [rsp + 0x190], rax
        mov [rsp + 0x198], rcx
        RESTORE_CONTEXT_AND_IRET 0x178
12:
        COOP_SWITCH_RESUME_SHORTCUT 120f
        RESTORE_CONTEXT_AND_IRET 0x188

    .size reschedule_ipi_interrupt_handler, . - reschedule_ipi_interrupt_handler

    .global restore_kernel_saved_context
    .type restore_kernel_saved_context, @function
    restore_kernel_saved_context:
        endbr64
        mov rsp, rdi
        COOP_SWITCH_RESUME_SHORTCUT 15f
        RESTORE_CONTEXT_AND_IRET 0x188
    .size restore_kernel_saved_context, . - restore_kernel_saved_context

    // Syscall entry has already saved the full user GPR/XMM image in the
    // normalized SavedContext layout. Dispatch that frame directly instead
    // of entering through `int 0x30`, which would save a second kernel
    // continuation and duplicate all sixteen XMM stores and loads.
    .global schedule_saved_user_context
    .type schedule_saved_user_context, @function
    schedule_saved_user_context:
        endbr64
        cli
        mov rsp, rdi
        mov rdi, rsp
        and rsp, -16
        call saved_user_context_dispatch
        mov rsp, rax
        // SysV returns the second word of SavedUserContextDispatch in RDX.
        // Preserve it in a callee-saved register across the commit callback;
        // RESTORE_CONTEXT overwrites r13 with the selected user's value.
        mov r13, rdx
        COMMIT_CONTEXT_SWITCH

        test byte ptr [rsp + 0x190], 0x3
        jz 13f
        test r13, r13
        jz 14f
        swapgs
14:
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rdx
        mov [rsp + 0x180], rsi
        mov [rsp + 0x188], rdi
        mov [rsp + 0x190], rax
        mov [rsp + 0x198], rcx
        RESTORE_CONTEXT_AND_IRET 0x178
13:
        COOP_SWITCH_RESUME_SHORTCUT 130f
        RESTORE_CONTEXT_AND_IRET 0x188
    .size schedule_saved_user_context, . - schedule_saved_user_context

    .global coop_switch_resume
    .type coop_switch_resume, @function
    coop_switch_resume:
        endbr64
        pop r15
        pop r14
        pop r13
        pop r12
        pop rbx
        pop rbp
        ret
    .size coop_switch_resume, . - coop_switch_resume

    .global software_schedule_trap
    .type software_schedule_trap, @function
    software_schedule_trap:
        endbr64
        COOP_SWITCH_FRAME_SETUP
        xor eax, eax
        mov ecx, 8
        mov rdi, r12
        rep stosq
        mov rdi, r12
        call software_schedule_interrupt_dispatch
        jmp fast_ipc_dispatch_tail
    .size software_schedule_trap, . - software_schedule_trap

    .global fast_ipc_call_schedule_trap
    .type fast_ipc_call_schedule_trap, @function
    fast_ipc_call_schedule_trap:
        endbr64
        COOP_SWITCH_FRAME_SETUP
        mov r13, rdi
        mov r14, rsi
        mov r15, rdx
        mov rcx, r12
        call direct_ipc_call_dispatch
        cmp rdx, 1
        jne 31f
        jmp fast_ipc_dispatch_tail
31:
        mov r10, rdx
        cld
        xor eax, eax
        mov ecx, 0x2f
        mov rdi, r12
        rep stosq
        movabs rax, {fast_ipc_call_schedule_tag}
        movabs rcx, {fast_ipc_call_generic_tag}
        cmp r10, 2
        cmove rax, rcx
        mov [r12 + 0x00], rax
        mov [r12 + 0x18], r15
        mov [r12 + 0x20], r14
        mov [r12 + 0x28], r13
        mov rdi, r12
        call software_schedule_interrupt_dispatch
        jmp fast_ipc_dispatch_tail
    .size fast_ipc_call_schedule_trap, . - fast_ipc_call_schedule_trap

    .global fast_ipc_reply_schedule_trap
    .type fast_ipc_reply_schedule_trap, @function
    fast_ipc_reply_schedule_trap:
        endbr64
        COOP_SWITCH_FRAME_SETUP
        mov r14, rdi
        mov rbx, rsi
        mov rbp, rdx
        mov r13, rcx
        mov r15, r8
        mov r9, r12
        call direct_ipc_reply_dispatch
        cmp rdx, 1
        jne 32f
        jmp fast_ipc_dispatch_tail
32:
        mov r10, rdx
        cld
        xor eax, eax
        mov ecx, 0x2f
        mov rdi, r12
        rep stosq
        movabs rax, {fast_ipc_reply_schedule_tag}
        movabs rcx, {fast_ipc_reply_generic_tag}
        cmp r10, 2
        cmove rax, rcx
        mov [r12 + 0x00], rax
        mov [r12 + 0x10], r13
        mov [r12 + 0x18], rbp
        mov [r12 + 0x20], rbx
        mov [r12 + 0x28], r14
        mov [r12 + 0x38], r15
        mov rdi, r12
        call software_schedule_interrupt_dispatch
        jmp fast_ipc_dispatch_tail
    .size fast_ipc_reply_schedule_trap, . - fast_ipc_reply_schedule_trap

    // Shared tail of the direct fast-IPC schedule: `rax` names the incoming
    // saved context, IRQs are masked. Same commit/restore sequence as the
    // software-interrupt handler, minus the interrupt-frame save.
    .global fast_ipc_dispatch_tail
    .type fast_ipc_dispatch_tail, @function
    fast_ipc_dispatch_tail:
        endbr64
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH

        // A context that resumes a direct-blocked register-IPC syscall (its RIP
        // is the registered entry) holds no register state: skip the GPR/XMM
        // reload and the `iretq`. The entry runs IRQs masked on the frame, as
        // the `iretq` would have left it.
        mov rcx, qword ptr [rip + FAST_IPC_RESUME_RIP]
        cmp qword ptr [rsp + 0x188], rcx
        jne 21f
        mov rsp, [rsp + 0x1a0]
        jmp rcx
21:
        test byte ptr [rsp + 0x190], 0x3
        jz 22f
        mov rax, [rsp + 0x178]
        mov rcx, [rsp + 0x180]
        mov rdx, [rsp + 0x188]
        mov rsi, [rsp + 0x190]
        mov rdi, [rsp + 0x198]
        mov [rsp + 0x178], rdx
        mov [rsp + 0x180], rsi
        mov [rsp + 0x188], rdi
        mov [rsp + 0x190], rax
        mov [rsp + 0x198], rcx
        RESTORE_CONTEXT_AND_IRET 0x178
22:
        COOP_SWITCH_RESUME_SHORTCUT 220f
        RESTORE_CONTEXT_AND_IRET 0x188
    .size fast_ipc_dispatch_tail, . - fast_ipc_dispatch_tail

    // Direct form of `fast_ipc_call_schedule_trap`: the register-IPC syscall
    // body asks the lane to switch without `int`-style register saving or
    // zeroing the generic 54-word SavedContext prefix on the direct fast path.
    // Only the 7-qword resume/IRET suffix `[r12 + 0x178..0x1b0]` is initialized
    // before invoking the typed `direct_ipc_call_dispatch` boundary. If the lane
    // switches, `rax` holds `next_rsp` (`rdx == 1`) and transfers straight to
    // `fast_ipc_dispatch_tail`; only rare declines/generic fallbacks clear the
    // remaining 47 prefix qwords and enter `software_schedule_interrupt_dispatch`.
    //
    // rdi = endpoint, rsi = reply, rdx = receiver task id,
    // rcx = &DirectResume (resume_rip, frame).
    .global fast_ipc_call_direct_schedule
    .type fast_ipc_call_direct_schedule, @function
    fast_ipc_call_direct_schedule:
        endbr64
        push rbp
        mov rbp, rsp
        push r12
        push r13
        push rdi
        push rsi
        push rdx
        push rcx
        push r8
        mov r10, [rcx]
        mov r11, [rcx + 8]
        sub rsp, 0x1b0
        and rsp, -16
        mov r12, rsp
        mov qword ptr [r12 + 0x178], 1
        mov qword ptr [r12 + 0x180], 0
        mov [r12 + 0x188], r10
        mov rax, cs
        mov [r12 + 0x190], rax
        mov qword ptr [r12 + 0x198], 2
        mov [r12 + 0x1a0], r11
        mov rax, ss
        mov [r12 + 0x1a8], rax
        cli
        cld
        mov rcx, r12
        call direct_ipc_call_dispatch
        cmp rdx, 1
        jne 23f
        jmp fast_ipc_dispatch_tail
23:
        mov r13, rdx
        xor eax, eax
        mov ecx, 0x2f
        mov rdi, r12
        rep stosq
        mov rdi, [rbp - 24]
        mov rsi, [rbp - 32]
        mov rdx, [rbp - 40]
        movabs rax, {fast_ipc_call_schedule_tag}
        movabs rcx, {fast_ipc_call_generic_tag}
        cmp r13, 2
        cmove rax, rcx
        mov [r12 + 0x00], rax
        mov [r12 + 0x18], rdx
        mov [r12 + 0x20], rsi
        mov [r12 + 0x28], rdi
        mov rdi, r12
        call software_schedule_interrupt_dispatch
        cmp rax, r12
        jne 25f
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH
        mov rax, [rsp + 0x00]
        lea rsp, [rbp - 16]
        pop r13
        pop r12
        pop rbp
        ret
25:
        jmp fast_ipc_dispatch_tail
    .size fast_ipc_call_direct_schedule, . - fast_ipc_call_direct_schedule

    // A queued register call or an initial/spurious receive has no peer
    // handoff. Enter the SAME dispatcher and direct-resume tail with a neutral
    // discriminator; the Current wait was already committed with IRQs masked.
    // There is no Rust return even when dispatch selects this task again.
    .global ipc_wait_direct_schedule
    .type ipc_wait_direct_schedule, @function
    ipc_wait_direct_schedule:
        endbr64
        mov r10, [rdi]
        mov r11, [rdi + 8]
        sub rsp, 0x1b0
        and rsp, -16
        mov r12, rsp
        // The generic dispatcher may read GPR arguments even with a neutral
        // tag (Rust then_some evaluates eagerly). Initialize the entire image,
        // including the unused SIMD prefix, without saving physical registers.
        cld
        xor eax, eax
        mov ecx, 0x36
        mov rdi, r12
        rep stosq
        mov qword ptr [r12 + 0x178], 1
        mov qword ptr [r12 + 0x180], 0
        mov [r12 + 0x188], r10
        mov rax, cs
        mov [r12 + 0x190], rax
        mov qword ptr [r12 + 0x198], 2
        mov [r12 + 0x1a0], r11
        mov rax, ss
        mov [r12 + 0x1a8], rax
        cli
        cld
        mov rdi, r12
        call software_schedule_interrupt_dispatch
        jmp fast_ipc_dispatch_tail
    .size ipc_wait_direct_schedule, . - ipc_wait_direct_schedule

    // Direct form of `fast_ipc_reply_schedule_trap`; see the call form.
    // rdi = reply, rsi = caller task id, rdx = context owner task id,
    // rcx = context slot, r8 = context generation,
    // r9 = &DirectResume (resume_rip, frame).
    .global fast_ipc_reply_direct_schedule
    .type fast_ipc_reply_direct_schedule, @function
    fast_ipc_reply_direct_schedule:
        endbr64
        push rbp
        mov rbp, rsp
        push r12
        push r13
        push rdi
        push rsi
        push rdx
        push rcx
        push r8
        mov r10, [r9]
        mov r11, [r9 + 8]
        sub rsp, 0x1b0
        and rsp, -16
        mov r12, rsp
        mov qword ptr [r12 + 0x178], 1
        mov qword ptr [r12 + 0x180], 0
        mov [r12 + 0x188], r10
        mov rax, cs
        mov [r12 + 0x190], rax
        mov qword ptr [r12 + 0x198], 2
        mov [r12 + 0x1a0], r11
        mov rax, ss
        mov [r12 + 0x1a8], rax
        cli
        cld
        mov r9, r12
        call direct_ipc_reply_dispatch
        cmp rdx, 1
        jne 24f
        jmp fast_ipc_dispatch_tail
24:
        mov r13, rdx
        xor eax, eax
        mov ecx, 0x2f
        mov rdi, r12
        rep stosq
        mov rdi, [rbp - 24]
        mov rsi, [rbp - 32]
        mov rdx, [rbp - 40]
        mov rcx, [rbp - 48]
        mov r8, [rbp - 56]
        movabs rax, {fast_ipc_reply_schedule_tag}
        movabs r9, {fast_ipc_reply_generic_tag}
        cmp r13, 2
        cmove rax, r9
        mov [r12 + 0x00], rax
        mov [r12 + 0x10], rcx
        mov [r12 + 0x18], rdx
        mov [r12 + 0x20], rsi
        mov [r12 + 0x28], rdi
        mov [r12 + 0x38], r8
        mov rdi, r12
        call software_schedule_interrupt_dispatch
        cmp rax, r12
        jne 26f
        mov rsp, rax
        COMMIT_CONTEXT_SWITCH
        lea rsp, [rbp - 16]
        pop r13
        pop r12
        pop rbp
        ret
26:
        jmp fast_ipc_dispatch_tail
    .size fast_ipc_reply_direct_schedule, . - fast_ipc_reply_direct_schedule
"#,
    fast_ipc_call_schedule_tag = const kernel_lowlevel::interrupts::FAST_IPC_CALL_SCHEDULE_TAG,
    fast_ipc_call_generic_tag = const kernel_lowlevel::interrupts::FAST_IPC_CALL_GENERIC_TAG,
    fast_ipc_reply_schedule_tag = const kernel_lowlevel::interrupts::FAST_IPC_REPLY_SCHEDULE_TAG,
    fast_ipc_reply_generic_tag = const kernel_lowlevel::interrupts::FAST_IPC_REPLY_GENERIC_TAG,
);

#[cfg(test)]
mod tests {
    #[test]
    fn scheduler_commit_call_aligns_and_restores_incoming_rsp() {
        let source = include_str!("interrupt_stubs.rs")
            .split_once("#[cfg(test)]")
            .expect("interrupt_stubs test module")
            .0;
        let contract = r#".macro COMMIT_CONTEXT_SWITCH
        // A kernel-frame pointer may be only 8-byte aligned. Preserve the
        // exact incoming frame in callee-saved r12 while establishing the
        // SysV-required 16-byte pre-call alignment on the incoming stack.
        mov r12, rsp
        and rsp, -16
        call scheduler_context_switch_commit_dispatch
        mov rsp, r12
    .endm"#;
        assert!(
            source.contains(contract),
            "scheduler stack-commit call lost its aligned incoming-frame boundary"
        );
        assert_eq!(
            source.matches("\n        COMMIT_CONTEXT_SWITCH\n").count(),
            8,
            "every scheduling interrupt return must commit the stack transition"
        );
    }

    #[test]
    fn direct_fast_ipc_schedule_uses_typed_dispatch_and_skips_full_zero_on_hit() {
        let source = include_str!("interrupt_stubs.rs")
            .split_once("#[cfg(test)]")
            .expect("interrupt_stubs test module")
            .0;
        for (leaf, disp) in [
            ("fast_ipc_call_direct_schedule", "call direct_ipc_call_dispatch"),
            ("fast_ipc_reply_direct_schedule", "call direct_ipc_reply_dispatch"),
        ] {
            let body = source
                .split(alloc::format!("{leaf}:").as_str())
                .nth(1)
                .and_then(|rest| rest.split(alloc::format!(".size {leaf}").as_str()).next())
                .expect("direct schedule leaf");
            assert!(!body.contains("SAVE_CONTEXT"), "{leaf} must not save a full interrupt image");
            let typed = body.find(disp).expect("typed direct dispatch");
            let fallback_zero = body.find("rep stosq").expect("fallback zero");
            let fallback_sw = body
                .find("call software_schedule_interrupt_dispatch")
                .expect("fallback scheduler dispatch");
            assert!(typed < fallback_zero && fallback_zero < fallback_sw);
            assert!(!body.contains("mov ecx, 0x36"));
            // Kernel-origin marker words, the resume RIP and the frame as RSP precede dispatch.
            let m0 = body.find("mov qword ptr [r12 + 0x178], 1").unwrap();
            let m1 = body.find("mov qword ptr [r12 + 0x180], 0").unwrap();
            let m2 = body.find("mov [r12 + 0x188], r10").unwrap();
            let m3 = body.find("mov [r12 + 0x1a0], r11").unwrap();
            assert!(m0 < typed && m1 < typed && m2 < typed && m3 < typed);
            // Fast hit jumps straight to fast_ipc_dispatch_tail; decline returns on stack.
            assert!(body.contains("pop rbp\n        ret"));
            assert!(body.contains("jmp fast_ipc_dispatch_tail"));
        }
        let tail = source
            .split("fast_ipc_dispatch_tail:")
            .nth(1)
            .and_then(|rest| rest.split(".size fast_ipc_dispatch_tail").next())
            .expect("direct schedule tail");
        let commit = tail.find("COMMIT_CONTEXT_SWITCH").expect("stack commit");
        let shortcut = tail.find("FAST_IPC_RESUME_RIP").expect("resume shortcut");
        assert!(commit < shortcut, "the outgoing stack is released before any shortcut");
    }

    #[test]
    fn queued_ipc_wait_uses_neutral_dispatch_and_never_returns_to_abandoned_frames() {
        let source = include_str!("interrupt_stubs.rs")
            .split_once("#[cfg(test)]")
            .expect("interrupt_stubs test module")
            .0;
        let body = source.split("ipc_wait_direct_schedule:").nth(1).unwrap()
            .split(".size ipc_wait_direct_schedule").next().unwrap();
        let zero = body.find("rep stosq").expect("initialize every SavedContext word");
        assert!(body.contains("xor eax, eax"));
        assert!(body.contains("mov ecx, 0x36"));
        assert!(zero < body.find("call software_schedule_interrupt_dispatch").unwrap());
        assert!(body.contains("mov [r12 + 0x188], r10"));
        assert!(body.contains("mov [r12 + 0x1a0], r11"));
        assert!(body.contains("call software_schedule_interrupt_dispatch"));
        assert!(body.contains("jmp fast_ipc_dispatch_tail"));
        assert!(!body.contains("SAVE_CONTEXT"));
        assert!(!body.contains("ret\n"));
    }

    #[test]
    fn saved_syscall_user_context_reuses_the_entry_frame() {
        let source = include_str!("interrupt_stubs.rs")
            .split_once("#[cfg(test)]")
            .expect("interrupt_stubs test module")
            .0;
        let entry = source
            .split("schedule_saved_user_context:")
            .nth(1)
            .and_then(|rest| rest.split(".size schedule_saved_user_context").next())
            .expect("saved syscall context entry");
        assert!(entry.contains("call saved_user_context_dispatch"));
        assert!(entry.contains("mov r13, rdx"));
        assert!(entry.contains("test r13, r13\n        jz 14f\n        swapgs"));
        assert!(entry.contains("COMMIT_CONTEXT_SWITCH"));
        assert!(
            !entry.contains("SAVE_CONTEXT"),
            "saved syscall context must not duplicate its GPR/XMM image"
        );
    }

    #[test]
    fn cooperative_schedule_stubs_avoid_xmm_save_and_all_kernel_returns_shortcut() {
        let source = include_str!("interrupt_stubs.rs")
            .split_once("#[cfg(test)]")
            .expect("interrupt_stubs test module")
            .0;
        assert!(!source.contains(".macro SOFTWARE_TRAP"));
        for (leaf, disp) in [
            ("software_schedule_trap", "call software_schedule_interrupt_dispatch"),
            ("fast_ipc_call_schedule_trap", "call direct_ipc_call_dispatch"),
            ("fast_ipc_reply_schedule_trap", "call direct_ipc_reply_dispatch"),
        ] {
            let body = source
                .split(alloc::format!("{leaf}:").as_str())
                .nth(1)
                .and_then(|rest| rest.split(alloc::format!(".size {leaf}").as_str()).next())
                .expect("cooperative schedule leaf");
            assert!(body.contains("COOP_SWITCH_FRAME_SETUP"));
            assert!(body.contains(disp));
            assert!(body.contains("jmp fast_ipc_dispatch_tail"));
            assert!(!body.contains("SAVE_CONTEXT"));
            assert!(!body.contains("iretq"));
        }
        let resume = source
            .split("coop_switch_resume:")
            .nth(1)
            .and_then(|rest| rest.split(".size coop_switch_resume").next())
            .expect("coop_switch_resume");
        assert!(resume.trim_start().starts_with("endbr64"));
        assert!(resume.contains("pop r15"));
        assert!(resume.contains("pop rbp\n        ret"));
        for path in [
            "timer_interrupt_handler",
            "rtc_scheduler_interrupt_handler",
            "software_schedule_interrupt_handler",
            "reschedule_ipi_interrupt_handler",
            "restore_kernel_saved_context",
            "schedule_saved_user_context",
            "fast_ipc_dispatch_tail",
        ] {
            let body = source
                .split(alloc::format!("{path}:").as_str())
                .nth(1)
                .and_then(|rest| rest.split(alloc::format!(".size {path}").as_str()).next())
                .expect("kernel return path");
            let shortcut = body
                .find("COOP_SWITCH_RESUME_SHORTCUT")
                .unwrap_or_else(|| panic!("{path} missing COOP_SWITCH_RESUME_SHORTCUT"));
            let iret = body
                .find("RESTORE_CONTEXT_AND_IRET 0x188")
                .unwrap_or_else(|| panic!("{path} missing kernel IRET"));
            assert!(shortcut < iret, "{path} must check cooperative resume before IRET");
        }
    }
}
