use super::*;

const LINUX_SI_MAX_SIZE: usize = 128;
const LINUX_SA_ONSTACK: u64 = 0x0800_0000;
const LINUX_SIGNAL_RED_ZONE_SIZE: u64 = 128;
const LINUX_USER_CS: u16 = 0x33;
const LINUX_USER_SS: u16 = 0x2b;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxStackT {
    sp: u64,
    flags: i32,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxSigContext64 {
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rbx: u64,
    rdx: u64,
    rax: u64,
    rcx: u64,
    rsp: u64,
    rip: u64,
    eflags: u64,
    cs: u16,
    gs: u16,
    fs: u16,
    ss: u16,
    err: u64,
    trapno: u64,
    oldmask: u64,
    cr2: u64,
    fpstate: u64,
    reserved1: [u64; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxUContext64 {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: LinuxStackT,
    uc_mcontext: LinuxSigContext64,
    uc_sigmask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LinuxSigInfo {
    bytes: [u8; LINUX_SI_MAX_SIZE],
}

impl LinuxSigInfo {
    fn for_signal(signal: u64) -> Self {
        let mut info = Self::default();
        let signo = (signal as i32).to_le_bytes();
        info.bytes[0..4].copy_from_slice(&signo);
        info
    }
}

impl Default for LinuxSigInfo {
    fn default() -> Self {
        Self {
            bytes: [0; LINUX_SI_MAX_SIZE],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxRtSigFrame {
    pretcode: u64,
    uc: LinuxUContext64,
    info: LinuxSigInfo,
}

// RING3-MIGRATION-REFERENCE START: signal-frame-substrate exception: procd owns
// pending-signal selection and disposition policy. Ring0 keeps rt_sigframe
// construction, current-thread pending-bit clearing, and final register
// mutation substrate.
pub(super) fn deliver_pending_signals_if_needed(frame: &mut SyscallFrame) -> bool {
    deliver_pending_signals_if_needed_with_saved_mask(frame, None)
}

/// Length of the `syscall` instruction; `user_rip` is the address after it.
const SYSCALL_INSTRUCTION_LEN: u64 = 2;

/// Delivers a pending signal to a thread that has just entered `syscall` and
/// has not run it yet.
///
/// The frame still holds the syscall number in `rax`, and a signal frame saves
/// `rax` as the interrupted call's result. Saved as is, `sigreturn` resumes the
/// thread after the `syscall` instruction as if it had returned its own number
/// (`read` -> 0 = EOF, `write` -> 1, `clock_gettime` -> 228). Linux restarts an
/// interrupted-before-start call instead: the saved context points back at the
/// `syscall` instruction with the number in `rax`, so the handler returns into
/// the call and it runs with its original arguments.
pub(super) fn deliver_pending_signals_before_syscall(frame: &mut SyscallFrame) -> bool {
    let resume_rip = frame.user_rip;
    frame.user_rip = resume_rip.wrapping_sub(SYSCALL_INSTRUCTION_LEN);
    if deliver_pending_signals_if_needed(frame) {
        return true;
    }
    frame.user_rip = resume_rip;
    false
}

/// Finishes a syscall whose result is `result`: delivers any pending signal
/// with the result saved in the signal frame, exactly as the dispatcher's tail
/// does. `saved_mask` is the mask `sigreturn` must restore (a syscall that
/// ran under a temporary mask passes its original one). Returns the value the
/// syscall returns and whether a signal frame was installed.
pub(super) fn complete_syscall_with_signals(
    frame: &mut SyscallFrame,
    result: u64,
    saved_mask: Option<u64>,
) -> (u64, bool) {
    // The signal frame saves `frame.rax`: it must hold this syscall's result,
    // not its number, or sigreturn resumes with the wrong value.
    let number = core::mem::replace(&mut frame.rax, result);
    if deliver_pending_signals_if_needed_with_saved_mask(frame, saved_mask) {
        return (frame.rax, true);
    }
    frame.rax = number;
    (result, false)
}

enum LocalSignalDisposition {
    None,
    Terminate {
        signal: u64,
        selected_sigchld_events: u32,
    },
    Stop {
        signal: u64,
        selected_sigchld_events: u32,
    },
    Handler {
        signal: u64,
        selected_sigchld_events: u32,
        saved_mask: u64,
        action: LinuxSigActionWire,
    },
}

fn default_ignore_signal(signal: u64) -> bool {
    matches!(signal, 17 | 18 | 23 | 28)
}

fn select_and_consume_ignored_local_signal(saved_mask_override: Option<u64>) -> LocalSignalDisposition {
    multitask::with_current_user_process_and_linux_thread_state_mut(
        |_, _, _, process_state, linux_thread_state| {
            for _ in 0..=linux_abi::MAX_SIGNAL_NUMBER {
                let Some(state) = linux_thread_state.as_mut() else {
                    return LocalSignalDisposition::None;
                };
                let deliverable = state.pending_signals & !state.signal_mask;
                if deliverable == 0 {
                    return LocalSignalDisposition::None;
                }
                let signal = deliverable.trailing_zeros() as u64 + 1;
                if signal > linux_abi::MAX_SIGNAL_NUMBER as u64 {
                    return LocalSignalDisposition::None;
                }
                let selected_sigchld_events = if signal == linux_abi::SIGCHLD {
                    state.pending_sigchld_events
                } else {
                    0
                };
                let action = process_state
                    .linux_signal_action(signal)
                    .unwrap_or_default();
                let is_uncatchable =
                    signal == linux_abi::SIGKILL || signal == linux_abi::SIGSTOP;
                let ignored = !is_uncatchable
                    && ((signal == linux_abi::SIGCHLD
                        && rustos_user_abi::syscall::procd_sigchld_is_suppressed(
                            selected_sigchld_events,
                            action.flags,
                        ))
                        || action.handler == linux_abi::SIG_IGN
                        || (action.handler == 0 && default_ignore_signal(signal)));
                if ignored {
                    if let Some(bit) = crate::user::sysops::linux::linux_signal_bit(signal) {
                        if signal == linux_abi::SIGCHLD && selected_sigchld_events != 0 {
                            state.pending_sigchld_events &= !selected_sigchld_events;
                            if state.pending_sigchld_events == 0 {
                                state.pending_signals &= !bit;
                            }
                        } else {
                            state.pending_signals &= !bit;
                        }
                    }
                    continue;
                }
                if !is_uncatchable && action.handler != 0 && action.restorer != 0 {
                    return LocalSignalDisposition::Handler {
                        signal,
                        selected_sigchld_events,
                        saved_mask: saved_mask_override.unwrap_or(state.signal_mask),
                        action: LinuxSigActionWire {
                            handler: action.handler,
                            flags: action.flags,
                            restorer: action.restorer,
                            mask: action.mask,
                        },
                    };
                }
                if default_stop_signal(signal) {
                    return LocalSignalDisposition::Stop {
                        signal,
                        selected_sigchld_events,
                    };
                }
                return LocalSignalDisposition::Terminate {
                    signal,
                    selected_sigchld_events,
                };
            }
            LocalSignalDisposition::None
        },
    )
    .unwrap_or(LocalSignalDisposition::None)
}

pub(super) fn deliver_pending_signals_if_needed_with_saved_mask(
    frame: &mut SyscallFrame,
    saved_mask_override: Option<u64>,
) -> bool {
    // Every syscall return reaches here and almost none of them have a signal
    // to deliver. The hint answers the common case without the scheduler lock;
    // only a raised hint checks thread state in ring0.
    if !multitask::current_thread_may_have_pending_signals() {
        return false;
    }
    match select_and_consume_ignored_local_signal(saved_mask_override) {
        LocalSignalDisposition::None => false,
        LocalSignalDisposition::Terminate {
            signal,
            selected_sigchld_events,
        } => {
            clear_current_pending_signal(signal, selected_sigchld_events);
            if let Some(process_id) = multitask::current_user_process_id() {
                let wait_status = signal as i32;
                super::record_linux_process_termination(process_id, wait_status);
            }
            multitask::exit_current_user_process();
        }
        LocalSignalDisposition::Stop {
            signal,
            selected_sigchld_events,
        } => {
            let Some(changed) = multitask::stop_current_linux_process(signal) else {
                return false;
            };
            clear_current_pending_signal(signal, selected_sigchld_events);
            if changed {
                // The current task remains stopped until SIGCONT or SIGKILL
                // clears the process-wide job-control state. The scheduler
                // preserves its pre-stop ready/block state across this yield.
                multitask::yield_now();
            }
            false
        }
        LocalSignalDisposition::Handler {
            signal,
            selected_sigchld_events,
            saved_mask,
            action,
        } => {
            if !valid_user_signal_target(action.handler)
                || !valid_user_signal_target(action.restorer)
            {
                return false;
            }
            if install_rt_signal_frame(frame, signal, saved_mask, action).is_ok() {
                clear_current_pending_signal(signal, selected_sigchld_events);
                return true;
            }
            false
        }
    }
}
// RING3-MIGRATION-REFERENCE END: procd-owned signal-frame substrate exception.

/// Whether a blocking syscall must stop waiting with `EINTR`: some unmasked
/// pending signal would actually be delivered. A pending signal whose
/// disposition is ignore (SIGCHLD by default, an ignored SIGPIPE) is consumed
/// here, as Linux never queues it, instead of interrupting the wait.
pub(super) fn current_wait_interrupted() -> bool {
    if !multitask::current_thread_may_have_pending_signals() {
        return false;
    }
    !matches!(
        select_and_consume_ignored_local_signal(None),
        LocalSignalDisposition::None
    )
}

pub(super) fn syscall_linux_rt_sigreturn(frame: &mut SyscallFrame) -> u64 {
    let saved = match read_rt_signal_frame(frame.user_rsp) {
        Ok(saved) => saved,
        Err(errno) => return linux_errno(errno),
    };
    let restored_rax = saved.uc.uc_mcontext.rax;
    restore_syscall_frame(frame, saved.uc.uc_mcontext);
    let _ = multitask::with_current_user_process_and_linux_thread_state_mut(
        |_, _, _, _, linux_thread_state| {
            if let Some(state) = linux_thread_state.as_mut() {
                state.signal_mask = sanitize_signal_mask(saved.uc.uc_sigmask);
                state.signal_stack = linux_signal_stack_from_stack_t(saved.uc.uc_stack);
            }
        },
    );
    restored_rax
}

fn read_rt_signal_frame(rsp: u64) -> Result<LinuxRtSigFrame, i64> {
    if let Ok(saved) = usermem::read_current_user_struct::<LinuxRtSigFrame>(rsp)
        && validate_rt_signal_frame(&saved)
    {
        return Ok(saved);
    }
    let Some(frame_addr) = rsp.checked_sub(size_of::<u64>() as u64) else {
        return Err(LINUX_EFAULT);
    };
    match usermem::read_current_user_struct::<LinuxRtSigFrame>(frame_addr) {
        Ok(saved) if validate_rt_signal_frame(&saved) => Ok(saved),
        Ok(_) => Err(LINUX_EINVAL),
        Err(err) => Err(user_pointer_error_to_linux_errno(err)),
    }
}

fn validate_rt_signal_frame(frame: &LinuxRtSigFrame) -> bool {
    valid_user_signal_target(frame.pretcode)
        && valid_user_signal_target(frame.uc.uc_mcontext.rip)
        && valid_user_signal_target(frame.uc.uc_mcontext.rsp)
}

fn valid_user_signal_target(address: u64) -> bool {
    (paging::USER_SPACE_BASE..paging::USER_SPACE_END_EXCLUSIVE).contains(&address)
}

fn sanitize_signal_mask(mask: u64) -> u64 {
    let unblockable = crate::user::sysops::linux::linux_signal_bit(linux_abi::SIGKILL).unwrap_or(0)
        | crate::user::sysops::linux::linux_signal_bit(linux_abi::SIGSTOP).unwrap_or(0);
    mask & !unblockable
}

#[cfg(test)]
fn signal_selection_is_current(
    pending: u64,
    mask: u64,
    pending_sigchld_events: u32,
    signal: u64,
    action: u16,
    selected_sigchld_events: u32,
) -> bool {
    let Some(bit) = crate::user::sysops::linux::linux_signal_bit(signal) else {
        return false;
    };
    if pending & bit == 0 || mask & bit != 0 {
        return false;
    }
    if signal == linux_abi::SIGCHLD {
        if selected_sigchld_events & !rustos_user_abi::syscall::PROCD_SIGCHLD_EVENT_MASK != 0
            || selected_sigchld_events & !pending_sigchld_events != 0
            || (pending_sigchld_events != 0 && selected_sigchld_events == 0)
        {
            return false;
        }
    } else if selected_sigchld_events != 0 {
        return false;
    }
    match action {
        PROCD_SELECT_SIGNAL_IGNORE | PROCD_SELECT_SIGNAL_HANDLER => {
            signal != linux_abi::SIGKILL && signal != linux_abi::SIGSTOP
        }
        PROCD_SELECT_SIGNAL_TERMINATE => !default_stop_signal(signal),
        PROCD_SELECT_SIGNAL_STOP => default_stop_signal(signal),
        _ => false,
    }
}

fn default_stop_signal(signal: u64) -> bool {
    matches!(signal, 19..=22)
}

fn install_rt_signal_frame(
    frame: &mut SyscallFrame,
    signal: u64,
    saved_mask: u64,
    action: LinuxSigActionWire,
) -> Result<(), i64> {
    // Resolve the signal bit before the first frame mutation so a refusal can
    // never leave a half-redirected syscall frame behind.
    let signal_bit =
        crate::user::sysops::linux::linux_signal_bit(signal).ok_or(LINUX_EINVAL)?;
    let saved_stack = current_signal_stack()?;
    let using_altstack = should_use_signal_altstack(frame.user_rsp, saved_stack, action.flags);
    let frame_top = signal_frame_top(frame.user_rsp, saved_stack, action.flags)?;
    let signal_frame = LinuxRtSigFrame {
        pretcode: action.restorer,
        uc: LinuxUContext64 {
            uc_flags: 0,
            uc_link: 0,
            uc_stack: stack_t_from_linux_signal_stack(saved_stack),
            uc_mcontext: frame_to_linux_sigcontext(frame, saved_mask),
            uc_sigmask: saved_mask,
        },
        info: LinuxSigInfo::for_signal(signal),
    };
    let frame_size = size_of::<LinuxRtSigFrame>() as u64;
    let aligned_rsp = frame_top
        .checked_sub(LINUX_SIGNAL_RED_ZONE_SIZE)
        .and_then(|rsp| rsp.checked_sub(frame_size))
        .map(|rsp| rsp & !0xf)
        .ok_or(LINUX_EFAULT)?;
    let new_rsp = aligned_rsp
        .checked_sub(size_of::<u64>() as u64)
        .ok_or(LINUX_EFAULT)?;
    usermem::write_current_user_bytes(new_rsp, as_bytes(&signal_frame))
        .map_err(user_pointer_error_to_linux_errno)?;
    frame.user_rsp = new_rsp;
    frame.user_rip = action.handler;
    frame.rax = 0;
    frame.rdi = signal;
    frame.rsi = new_rsp + linux_rt_sigframe_info_offset() as u64;
    frame.rdx = new_rsp + linux_rt_sigframe_ucontext_offset() as u64;
    let _ = multitask::with_current_user_process_and_linux_thread_state_mut(
        |_, _, _, _, linux_thread_state| {
            if let Some(state) = linux_thread_state.as_mut() {
                state.signal_mask = sanitize_signal_mask(saved_mask | action.mask | signal_bit);
                if using_altstack {
                    if saved_stack.flags & linux_abi::SS_AUTODISARM != 0 {
                        state.signal_stack = linux_abi::LinuxSignalStack {
                            sp: 0,
                            flags: linux_abi::SS_DISABLE,
                            _pad: 0,
                            size: 0,
                        };
                    } else {
                        state.signal_stack.flags |= linux_abi::SS_ONSTACK;
                    }
                }
            }
        },
    );
    Ok(())
}

/// Linux restores only the arithmetic/status flags plus AC from a signal frame
/// (user-writable memory); IOPL, NT, VM, TF, DF and IF stay under kernel
/// control. Anything else in the saved image is ignored, not trusted, so a
/// forged `eflags` cannot reach the sysret gate (which would kill the task).
fn sigreturn_user_rflags(current: u64, saved: u64) -> u64 {
    const RESTORABLE: u64 = 0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x800 | 0x4_0000;
    ((current & !RESTORABLE) | (saved & RESTORABLE)) | 0x202
}

fn restore_syscall_frame(frame: &mut SyscallFrame, context: LinuxSigContext64) {
    frame.user_rsp = context.rsp;
    frame.user_rip = context.rip;
    frame.user_rflags = sigreturn_user_rflags(frame.user_rflags, context.eflags);
    frame.rax = context.rax;
    frame.rdi = context.rdi;
    frame.rsi = context.rsi;
    frame.rdx = context.rdx;
    frame.r8 = context.r8;
    frame.r9 = context.r9;
    frame.r10 = context.r10;
    frame.rbx = context.rbx;
    frame.rbp = context.rbp;
    frame.r12 = context.r12;
    frame.r13 = context.r13;
    frame.r14 = context.r14;
    frame.r15 = context.r15;
}

fn frame_to_linux_sigcontext(frame: &SyscallFrame, saved_mask: u64) -> LinuxSigContext64 {
    LinuxSigContext64 {
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.user_rflags,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
        rdi: frame.rdi,
        rsi: frame.rsi,
        rbp: frame.rbp,
        rbx: frame.rbx,
        rdx: frame.rdx,
        rax: frame.rax,
        rcx: frame.user_rip,
        rsp: frame.user_rsp,
        rip: frame.user_rip,
        eflags: frame.user_rflags,
        cs: LINUX_USER_CS,
        gs: 0,
        fs: 0,
        ss: LINUX_USER_SS,
        err: 0,
        trapno: 0,
        oldmask: saved_mask,
        cr2: 0,
        fpstate: 0,
        reserved1: [0; 8],
    }
}

fn current_signal_stack() -> Result<linux_abi::LinuxSignalStack, i64> {
    multitask::current_linux_thread_state()
        .map(|state| state.signal_stack)
        .ok_or(LINUX_EINVAL)
}

fn signal_frame_top(
    current_rsp: u64,
    signal_stack: linux_abi::LinuxSignalStack,
    action_flags: u64,
) -> Result<u64, i64> {
    if should_use_signal_altstack(current_rsp, signal_stack, action_flags) {
        return signal_stack
            .sp
            .checked_add(signal_stack.size)
            .ok_or(LINUX_EFAULT);
    }
    Ok(current_rsp)
}

fn should_use_signal_altstack(
    current_rsp: u64,
    signal_stack: linux_abi::LinuxSignalStack,
    action_flags: u64,
) -> bool {
    action_flags & LINUX_SA_ONSTACK != 0
        && signal_stack.flags & linux_abi::SS_DISABLE == 0
        && signal_stack.sp != 0
        && signal_stack.size != 0
        && !stack_contains(signal_stack, current_rsp)
}

fn stack_contains(signal_stack: linux_abi::LinuxSignalStack, address: u64) -> bool {
    let Some(end) = signal_stack.sp.checked_add(signal_stack.size) else {
        return false;
    };
    address >= signal_stack.sp && address < end
}

fn stack_t_from_linux_signal_stack(stack: linux_abi::LinuxSignalStack) -> LinuxStackT {
    LinuxStackT {
        sp: stack.sp,
        flags: stack.flags as i32,
        size: stack.size,
    }
}

fn linux_signal_stack_from_stack_t(stack: LinuxStackT) -> linux_abi::LinuxSignalStack {
    linux_abi::LinuxSignalStack {
        sp: stack.sp,
        flags: stack.flags as u32,
        _pad: 0,
        size: stack.size,
    }
}

fn linux_rt_sigframe_ucontext_offset() -> usize {
    core::mem::offset_of!(LinuxRtSigFrame, uc)
}

fn linux_rt_sigframe_info_offset() -> usize {
    core::mem::offset_of!(LinuxRtSigFrame, info)
}

pub(super) fn clear_current_pending_signal(signal: u64, selected_sigchld_events: u32) {
    let Some(bit) = crate::user::sysops::linux::linux_signal_bit(signal) else {
        return;
    };
    let _ = multitask::with_current_user_process_and_linux_thread_state_mut(
        |_, _, _, _, linux_thread_state| {
            if let Some(state) = linux_thread_state.as_mut() {
                if signal == linux_abi::SIGCHLD && selected_sigchld_events != 0 {
                    state.pending_sigchld_events &= !selected_sigchld_events;
                    if state.pending_sigchld_events == 0 {
                        state.pending_signals &= !bit;
                    }
                } else {
                    state.pending_signals &= !bit;
                }
            }
        },
    );
}

pub(super) fn syscall_check(frame: &SyscallFrame) -> Result<(), u64> {
    if !super::super::syscall_frame_security_check(frame) {
        super::super::validate_syscall_entry_or_terminate(frame);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_frame(number: u64, user_rip: u64) -> SyscallFrame {
        SyscallFrame {
            user_rsp: 0x7fff_0000,
            rax: number,
            rbx: 0,
            user_rip,
            rdx: 3,
            rsi: 2,
            rdi: 1,
            rbp: 0,
            r8: 5,
            r9: 6,
            r10: 4,
            user_rflags: 0x202,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        }
    }

    #[test]
    fn a_signal_taken_before_the_syscall_runs_resumes_at_the_syscall_instruction() {
        // The context a handler returns into must re-execute the call, not
        // return the syscall number as if it were the call's result.
        let mut frame = entry_frame(228, 0x40_1002);
        let resume_rip = frame.user_rip;
        frame.user_rip = resume_rip.wrapping_sub(SYSCALL_INSTRUCTION_LEN);
        let saved = frame_to_linux_sigcontext(&frame, 0);
        assert_eq!(saved.rip, 0x40_1000, "points at the `syscall` instruction");
        assert_eq!(saved.rax, 228, "the number is in rax for the restart");
        assert_eq!((saved.rdi, saved.rsi, saved.rdx, saved.r10), (1, 2, 3, 4), "arguments survive");
    }

    #[test]
    fn signal_selection_revalidates_pending_mask_and_uncatchable_policy() {
        let catchable = linux_abi::SIGCHLD;
        let catchable_bit = crate::user::sysops::linux::linux_signal_bit(catchable).unwrap();
        assert!(signal_selection_is_current(
            catchable_bit,
            0,
            0,
            catchable,
            PROCD_SELECT_SIGNAL_HANDLER,
            0,
        ));
        assert!(!signal_selection_is_current(
            0,
            0,
            0,
            catchable,
            PROCD_SELECT_SIGNAL_HANDLER,
            0,
        ));
        assert!(!signal_selection_is_current(
            catchable_bit,
            catchable_bit,
            0,
            catchable,
            PROCD_SELECT_SIGNAL_HANDLER,
            0,
        ));

        let kill = linux_abi::SIGKILL;
        let kill_bit = crate::user::sysops::linux::linux_signal_bit(kill).unwrap();
        assert!(!signal_selection_is_current(
            kill_bit,
            0,
            0,
            kill,
            PROCD_SELECT_SIGNAL_IGNORE,
            0,
        ));
        assert!(!signal_selection_is_current(
            kill_bit,
            0,
            0,
            kill,
            PROCD_SELECT_SIGNAL_HANDLER,
            0,
        ));
        assert!(signal_selection_is_current(
            kill_bit,
            0,
            0,
            kill,
            PROCD_SELECT_SIGNAL_TERMINATE,
            0,
        ));

        let stop = linux_abi::SIGSTOP;
        let stop_bit = crate::user::sysops::linux::linux_signal_bit(stop).unwrap();
        assert!(signal_selection_is_current(
            stop_bit,
            0,
            0,
            stop,
            PROCD_SELECT_SIGNAL_STOP,
            0,
        ));
        assert!(!signal_selection_is_current(
            stop_bit,
            0,
            0,
            stop,
            PROCD_SELECT_SIGNAL_TERMINATE,
            0,
        ));
        assert!(!signal_selection_is_current(
            stop_bit,
            0,
            0,
            stop,
            PROCD_SELECT_SIGNAL_IGNORE,
            0,
        ));
    }

    #[test]
    fn sigchld_selection_cannot_clear_unselected_or_future_causes() {
        let bit = crate::user::sysops::linux::linux_signal_bit(linux_abi::SIGCHLD).unwrap();
        let exit = rustos_user_abi::syscall::PROCD_SIGCHLD_EVENT_EXIT;
        let stop = rustos_user_abi::syscall::PROCD_SIGCHLD_EVENT_STOP;
        assert!(signal_selection_is_current(
            bit,
            0,
            exit | stop,
            linux_abi::SIGCHLD,
            PROCD_SELECT_SIGNAL_HANDLER,
            exit,
        ));
        assert!(!signal_selection_is_current(
            bit,
            0,
            stop,
            linux_abi::SIGCHLD,
            PROCD_SELECT_SIGNAL_IGNORE,
            exit,
        ));
        assert!(!signal_selection_is_current(
            bit,
            0,
            stop,
            linux_abi::SIGCHLD,
            PROCD_SELECT_SIGNAL_IGNORE,
            0,
        ));
    }

    #[test]
    fn restored_signal_mask_cannot_block_kill_or_stop() {
        let kill = crate::user::sysops::linux::linux_signal_bit(linux_abi::SIGKILL).unwrap();
        let stop = crate::user::sysops::linux::linux_signal_bit(linux_abi::SIGSTOP).unwrap();
        let catchable = crate::user::sysops::linux::linux_signal_bit(linux_abi::SIGCHLD).unwrap();
        assert_eq!(sanitize_signal_mask(kill | stop | catchable), catchable);
    }
}

#[cfg(test)]
mod sigreturn_rflags_tests {
    use super::sigreturn_user_rflags;

    #[test]
    fn forged_sigreturn_eflags_cannot_set_privileged_bits() {
        let forged = u64::MAX;
        let out = sigreturn_user_rflags(0x202, forged);
        assert_eq!(out & (0x100 | 0x400 | 0x4000 | 0x3000 | 0x2_0000), 0);
        assert_eq!(out & 0x202, 0x202);
        assert_eq!(sigreturn_user_rflags(0x202, 0x1 | 0x40), 0x243);
    }
}

/// A caller's absolute `CLOCK_MONOTONIC` end, carried from a SLOW syscalld
/// request into every nested vfsd/storaged wait of the mapping broker. `0` is
/// "no caller budget" (the class limit alone bounds the wait, as before).
///
/// A nested call may spend only what remains of the budget: it never restarts
/// a fresh class timeout, so a request that waited behind a slow peer cannot
/// outlive the caller that already gave up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CallerDeadline(u64);

impl CallerDeadline {
    pub(super) const NONE: Self = Self(0);

    pub(super) const fn from_wire(deadline_ns: u64) -> Self {
        Self(deadline_ns)
    }

    pub(super) const fn is_bounded(self) -> bool {
        self.0 != 0
    }

    /// Whole milliseconds left at `now_ns`, rounded up so a sub-millisecond
    /// remainder is still a bounded wait. `Ok(None)` is unbounded;
    /// `Err(ETIMEDOUT)` means the budget is already spent.
    pub(super) const fn remaining_ms_at(self, now_ns: u64) -> Result<Option<u64>, i64> {
        if self.0 == 0 {
            return Ok(None);
        }
        if now_ns >= self.0 {
            return Err(LINUX_ETIMEDOUT);
        }
        Ok(Some((self.0 - now_ns).div_ceil(1_000_000)))
    }

    pub(super) fn remaining_ms(self) -> Result<Option<u64>, i64> {
        self.remaining_ms_at(crate::arch::rtc::monotonic_nanos())
    }

    /// The wait one nested call may spend: its own class limit, or what is
    /// left of the caller's budget when that is smaller.
    pub(super) const fn cap_timeout_ms_at(self, class_ms: u64, now_ns: u64) -> Result<u64, i64> {
        match self.remaining_ms_at(now_ns) {
            Ok(Some(remaining)) => Ok(if remaining < class_ms { remaining } else { class_ms }),
            Ok(None) => Ok(class_ms),
            Err(errno) => Err(errno),
        }
    }

    pub(super) fn cap_timeout_ms(self, class_ms: u64) -> Result<u64, i64> {
        self.cap_timeout_ms_at(class_ms, crate::arch::rtc::monotonic_nanos())
    }
}

#[cfg(test)]
mod caller_deadline_tests {
    use super::*;

    #[test]
    fn a_nested_wait_spends_only_the_remaining_caller_budget() {
        let deadline = CallerDeadline::from_wire(10_000_000_000);
        // 4.5 s left: rounded up to whole milliseconds, below the class limit.
        assert_eq!(deadline.remaining_ms_at(5_500_000_000), Ok(Some(4_500)));
        assert_eq!(deadline.remaining_ms_at(9_999_999_001), Ok(Some(1)));
        assert_eq!(deadline.cap_timeout_ms_at(30_000, 5_500_000_000), Ok(4_500));
        // A class limit tighter than the remainder still wins.
        assert_eq!(deadline.cap_timeout_ms_at(1_000, 5_500_000_000), Ok(1_000));
        // A spent budget refuses before any peer is called.
        assert_eq!(deadline.remaining_ms_at(10_000_000_000), Err(LINUX_ETIMEDOUT));
        assert_eq!(deadline.cap_timeout_ms_at(30_000, 11_000_000_000), Err(LINUX_ETIMEDOUT));
        // No wire deadline keeps the previous class-limit behavior.
        assert_eq!(CallerDeadline::NONE.remaining_ms_at(u64::MAX), Ok(None));
        assert_eq!(CallerDeadline::NONE.cap_timeout_ms_at(30_000, 1), Ok(30_000));
        assert!(!CallerDeadline::NONE.is_bounded());
    }
}
