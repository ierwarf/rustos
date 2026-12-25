//! User-mode APC queueing (`NtQueueApcThread*`) and delivery onto
//! `ntdll!KiUserApcDispatcher` at syscall return.
//!
//! - **Owner:** `windows::process_thread` queues normal user APCs in `sync::apc`
//!   and nests up to [`MAX_APC_BATCH`] Wine x64 `apc_stack_layout` frames on
//!   the calling thread's user stack.
//! - **Boundary:** Refuses special user APCs (`flags != 0`) and null routines;
//!   validates user stack bounds and prefaults target pages before copying.
//! - **Lifecycle:** APCs live in `sync::apc` until dequeued on delivery or
//!   dropped when no dispatcher/valid stack is available; racing copy failures
//!   requeue the drained batch.
//! - **Concurrency:** Operates only on the calling thread's own user stack and
//!   syscall frame during return; `sync::apc` synchronizes queue access.
//! - **Failure:** Queueing returns `STATUS_NOT_SUPPORTED`,
//!   `STATUS_INVALID_PARAMETER`, `STATUS_INVALID_HANDLE`, or
//!   `STATUS_THREAD_IS_TERMINATING`.
//! - **Forbidden:** Never deliver special user APCs with normal-wait semantics;
//!   never write APC frames onto an unvalidated user stack pointer.
//! - **Evidence:** Stack nesting and selector layout are unit-tested in
//!   `process_thread/tests.rs`.

use alloc::vec::Vec;
use rustos_user_abi::windows::{
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_THREAD_IS_TERMINATING,
};

use super::super::super::SyscallFrame;
use super::super::api::WineNtApi;
use super::super::nt_dispatch::{find_ntdll_export_address, read_stack_arg};
use super::super::sync::apc;
use super::exception::prefault_user_write;
use super::lifecycle::resolve_thread_id;
use super::{user_code_selector, user_data_selector};
use crate::memory::paging;
use crate::multitask;
use crate::user::sysops::usermem;

pub(in crate::user::syscall::windows) const KI_USER_APC_FRAME_SIZE: u64 = 0x560;
/// APCs run by one delivery. More stay queued for the next alertable wait.
const MAX_APC_BATCH: usize = 8;

/// `NtQueueApcThread`, `NtQueueApcThreadEx` and `NtQueueApcThreadEx2`: queues a
/// user APC for a thread of the calling process. The routine runs the next time
/// that thread enters an alertable wait or calls `NtTestAlert`.
///
/// Special user APCs (`QUEUE_USER_APC_SPECIAL_USER_APC`) and the callback-data
/// form need delivery outside an alertable wait and are refused rather than
/// queued with different semantics.
pub(in crate::user::syscall::windows) fn nt_queue_apc_thread(frame: &SyscallFrame, api: WineNtApi) -> u64 {
    let stack = |index| read_stack_arg(frame, index).unwrap_or(0);
    let (flags, func, args) = match api {
        WineNtApi::NtQueueApcThread => (0, frame.rdx, [frame.r8, frame.r9, stack(4)]),
        WineNtApi::NtQueueApcThreadEx => (0, frame.r8, [frame.r9, stack(4), stack(5)]),
        _ => (frame.r8 as u32, frame.r9, [stack(4), stack(5), stack(6)]),
    };
    if flags != 0 {
        return STATUS_NOT_SUPPORTED;
    }
    if func == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(tid) = resolve_thread_id(frame.r10) else {
        return STATUS_INVALID_HANDLE;
    };
    if !multitask::is_user_task_alive(tid) {
        return STATUS_THREAD_IS_TERMINATING;
    }
    super::super::sync::queue_user_apc(tid, func, args)
}

/// The user state a syscall returns to: what an APC's `CONTEXT` restores.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::windows) struct ApcReturnState {
    pub(in crate::user::syscall::windows) rip: u64,
    pub(in crate::user::syscall::windows) rsp: u64,
    pub(in crate::user::syscall::windows) rflags: u64,
    pub(in crate::user::syscall::windows) rax: u64,
    pub(in crate::user::syscall::windows) rbx: u64,
    pub(in crate::user::syscall::windows) rdx: u64,
    pub(in crate::user::syscall::windows) rbp: u64,
    pub(in crate::user::syscall::windows) rsi: u64,
    pub(in crate::user::syscall::windows) rdi: u64,
    pub(in crate::user::syscall::windows) r8: u64,
    pub(in crate::user::syscall::windows) r9: u64,
    pub(in crate::user::syscall::windows) r10: u64,
    pub(in crate::user::syscall::windows) r12: u64,
    pub(in crate::user::syscall::windows) r13: u64,
    pub(in crate::user::syscall::windows) r14: u64,
    pub(in crate::user::syscall::windows) r15: u64,
}

impl ApcReturnState {
    fn from_syscall(frame: &SyscallFrame, status: u64) -> Self {
        Self {
            rip: frame.user_rip,
            rsp: frame.user_rsp,
            rflags: frame.user_rflags,
            rax: status,
            rbx: frame.rbx,
            rdx: frame.rdx,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
        }
    }

    /// Entering `KiUserApcDispatcher` for the next APC: the dispatcher reads
    /// only its own frame at `rsp`, so every register is zero.
    fn into_dispatcher(dispatcher: u64, rsp: u64) -> Self {
        Self {
            rip: dispatcher,
            rsp,
            rflags: 0x202,
            rax: 0,
            rbx: 0,
            rdx: 0,
            rbp: 0,
            rsi: 0,
            rdi: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        }
    }
}

/// One Wine x64 `apc_stack_layout`: `CONTEXT` with `P1Home..P3Home` = the three
/// arguments and `P4Home` = the routine, `continue_arg` at `+0x4f0` (zero:
/// `KCONTINUE_UNWIND`, no flags) and the machine frame at `+0x530`.
fn build_apc_frame(
    apc: &apc::Apc,
    returns_to: &ApcReturnState,
    cs: u16,
    ss: u16,
) -> [u8; KI_USER_APC_FRAME_SIZE as usize] {
    let mut frame = [0_u8; KI_USER_APC_FRAME_SIZE as usize];
    let mut put = |offset: usize, value: u64| {
        frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(0x00, apc.args[0]);
    put(0x08, apc.args[1]);
    put(0x10, apc.args[2]);
    put(0x18, apc.func);
    put(0x78, returns_to.rax);
    put(0x80, returns_to.rip); // rcx holds the return address across `syscall`
    put(0x88, returns_to.rdx);
    put(0x90, returns_to.rbx);
    put(0x98, returns_to.rsp);
    put(0xa0, returns_to.rbp);
    put(0xa8, returns_to.rsi);
    put(0xb0, returns_to.rdi);
    put(0xb8, returns_to.r8);
    put(0xc0, returns_to.r9);
    put(0xc8, returns_to.r10);
    put(0xd0, returns_to.rflags); // r11 holds the flags across `syscall`
    put(0xd8, returns_to.r12);
    put(0xe0, returns_to.r13);
    put(0xe8, returns_to.r14);
    put(0xf0, returns_to.r15);
    put(0xf8, returns_to.rip);
    put(0x530, returns_to.rip);
    put(0x538, u64::from(cs));
    put(0x540, returns_to.rflags);
    put(0x548, returns_to.rsp);
    put(0x550, u64::from(ss));
    // CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS
    frame[0x30..0x34].copy_from_slice(&0x0010_0007_u32.to_le_bytes());
    frame[0x34..0x38].copy_from_slice(&0x1f80_u32.to_le_bytes()); // MxCsr
    frame[0x38..0x3a].copy_from_slice(&cs.to_le_bytes()); // SegCs
    for offset in [0x3a, 0x3c, 0x40, 0x42] {
        frame[offset..offset + 2].copy_from_slice(&ss.to_le_bytes());
    }
    frame[0x3e..0x40].copy_from_slice(&0x53_u16.to_le_bytes()); // SegFs
    frame[0x44..0x48].copy_from_slice(&(returns_to.rflags as u32).to_le_bytes());
    frame
}

/// The stack image for running `apcs` in order and then resuming `original`.
///
/// Frame `j` sits at `top - (n - j) * FRAME`, so the first APC has the lowest
/// address, which is where the thread enters. Each frame's `CONTEXT` returns into
/// the dispatcher of the next frame (rax, rbx, ... are zero there); the highest
/// one returns to `original`. This is the nesting `KiDeliverApc` produces on
/// Windows. Returns the image and the address of the first frame.
pub(in crate::user::syscall::windows) fn build_apc_stack(
    apcs: &[apc::Apc],
    original: &ApcReturnState,
    dispatcher: u64,
    top: u64,
    cs: u16,
    ss: u16,
) -> (Vec<u8>, u64) {
    let frame = KI_USER_APC_FRAME_SIZE;
    let count = apcs.len() as u64;
    let first = top - count * frame;
    let mut image = Vec::with_capacity((count * frame) as usize);
    for (index, apc) in apcs.iter().enumerate() {
        let returns_to = if index + 1 == apcs.len() {
            *original
        } else {
            let next = first + (index as u64 + 1) * frame;
            ApcReturnState::into_dispatcher(dispatcher, next)
        };
        image.extend_from_slice(&build_apc_frame(apc, &returns_to, cs, ss));
    }
    (image, first)
}

/// Runs the queued user APCs of the calling thread (at most [`MAX_APC_BATCH`])
/// when the syscall in `frame` returns: the thread resumes in
/// `ntdll!KiUserApcDispatcher`, which calls each routine in queue order and then
/// `NtContinueEx`s back to the instruction after the syscall with `status` in
/// `rax`. Returns whether an APC was delivered.
pub(in crate::user::syscall::windows) fn deliver_pending_user_apc(frame: &mut SyscallFrame, status: u64) -> bool {
    let Some(tid) = multitask::current_user_thread_id() else {
        return false;
    };
    if !apc::has_pending(tid) {
        return false;
    }
    let dispatcher = multitask::with_current_user_process_state_mut(|_, _, st| {
        find_ntdll_export_address(st, "KiUserApcDispatcher")
    })
    .flatten();
    let top = frame.user_rsp & !0xf;
    let span = MAX_APC_BATCH as u64 * KI_USER_APC_FRAME_SIZE;
    let stack_ok = frame.user_rsp >= paging::USER_SPACE_BASE + span + 0x100
        && frame.user_rsp <= paging::USER_SPACE_END_EXCLUSIVE
        && prefault_user_write(top - span, span);
    let (Some(dispatcher), true) = (dispatcher, stack_ok) else {
        // The routine cannot run; dropping it keeps the wait from reporting the
        // same APC forever.
        let _ = apc::take(tid);
        nucleus_core::debug::println_serialized(format_args!(
            "WIN_APC_DROP tid={tid} dispatcher={dispatcher:?} rsp={:#x}",
            frame.user_rsp
        ));
        return false;
    };
    let mut queued = Vec::with_capacity(MAX_APC_BATCH);
    while queued.len() < MAX_APC_BATCH {
        match apc::take(tid) {
            Some(next) => queued.push(next),
            None => break,
        }
    }
    if queued.is_empty() {
        return false;
    }
    let (image, first) = build_apc_stack(
        &queued,
        &ApcReturnState::from_syscall(frame, status),
        dispatcher,
        top,
        user_code_selector(),
        user_data_selector(),
    );
    if usermem::write_current_user_bytes(first, &image).is_err() {
        // The stack was prefaulted, so this is a racing unmap; keep the APCs.
        for lost in queued {
            let _ = apc::queue(tid, lost, multitask::is_user_task_alive);
        }
        return false;
    }
    frame.user_rsp = first;
    frame.user_rip = dispatcher;
    // Clear TF and DF as the exception path does; the originals live in the CONTEXT.
    frame.user_rflags = (frame.user_rflags & !0x500) | 0x202;
    true
}
