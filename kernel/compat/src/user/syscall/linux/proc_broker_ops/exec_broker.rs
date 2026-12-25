//! Exec ticket authorization, target image replacement, and register handoff.
//!
//! - **Owner:** `syscalld` authorizes exec tickets; `loaderd` prepares the
//!   replacement ELF image; `kernel-compat` enforces one-shot ticket and
//!   register-transition custody across `kernel-ps` exec commit.
//! - **Boundary:** Exec tickets, prepare handles, target PID/TID pairs, and
//!   argv/envp/path pointers are untrusted; self-exec requires requester equal
//!   to target.
//! - **Lifecycle:** Authorize ticket → bind prepare to ticket → consume ticket
//!   and prepare → build address space → publish register transition → commit
//!   exec → publish VMAs, close CLOEXEC locks/handles, retire sibling state →
//!   apply saved registers on syscall return.
//! - **Concurrency:** `EXEC_TICKETS` and `EXEC_TRANSITIONS` share
//!   `LockClass::ProcBrokerRegistry`; neither lock spans address-space
//!   construction, exec commit, or diagnostic logging.
//! - **Failure:** Exited targets, mismatched tickets, busy transitions, or
//!   mapping quota failures retract transitions and return typed errnos.
//! - **Forbidden:** No cross-process exec, no reusing an exec prepare as a
//!   spawn, no overwriting an in-flight transition, and no wrapping ticket IDs.
//! - **Evidence:** `loader-request-authority` and `proc_broker_ops/tests.rs`.

use super::*;
use image_mapping::{address_space_from_mappings, exec_private_ranges, prepare_linux_process_from_state};

const MAX_EXEC_TICKETS: usize = 128;
const MAX_EXEC_TRANSITIONS: usize = MAX_EXEC_TICKETS;

static NEXT_EXEC_TICKET: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct ExecTicketState {
    target_pid: u64,
    target_tid: u64,
}

#[derive(Clone, Copy)]
struct ExecTransitionState {
    target_pid: u64,
    target_tid: u64,
    registers: RustosUserRegisters,
}

type ExecTicketRegistry = FnvIndexMap<u64, ExecTicketState, MAX_EXEC_TICKETS>;
type ExecTransitionRegistry = FnvIndexMap<u64, ExecTransitionState, MAX_EXEC_TRANSITIONS>;

static EXEC_TICKETS: TrackedSpinLock<ExecTicketRegistry, { LockClass::ProcBrokerRegistry as u8 }> =
    TrackedSpinLock::new(FnvIndexMap::new());
static EXEC_TRANSITIONS: TrackedSpinLock<
    ExecTransitionRegistry,
    { LockClass::ProcBrokerRegistry as u8 },
> = TrackedSpinLock::new(FnvIndexMap::new());

pub(super) fn has_exec_ticket(ticket: u64) -> bool {
    EXEC_TICKETS.lock().contains_key(&ticket)
}

pub(in crate::user::syscall::linux) fn authorize_exec_ticket_for_current(
    target_pid: u64,
    target_tid: u64,
) -> Result<u64, i64> {
    if target_pid == 0 || target_tid == 0 {
        return Err(LINUX_EINVAL);
    }
    if multitask::linux_thread_snapshot_by_ids(target_pid, target_tid).is_none()
        || multitask::is_user_process_exiting(target_pid)
    {
        return Err(LINUX_ESRCH);
    }
    let ticket = {
        let mut tickets = EXEC_TICKETS.lock();
        if tickets.len() >= MAX_EXEC_TICKETS {
            return Err(LINUX_EAGAIN);
        }
        let ticket = allocate_exec_ticket(&tickets).ok_or(LINUX_EAGAIN)?;
        tickets
            .insert(
                ticket,
                ExecTicketState {
                    target_pid,
                    target_tid,
                },
            )
            .map_err(|_| LINUX_EAGAIN)?;
        ticket
    };
    if multitask::linux_thread_snapshot_by_ids(target_pid, target_tid).is_none()
        || multitask::is_user_process_exiting(target_pid)
    {
        EXEC_TICKETS.lock().remove(&ticket);
        return Err(LINUX_ESRCH);
    }
    Ok(ticket)
}

pub(in crate::user::syscall::linux) fn cancel_exec_ticket_direct(
    exec_ticket: u64,
    target_pid: u64,
    target_tid: u64,
) {
    if exec_ticket == 0 || target_pid == 0 || target_tid == 0 {
        return;
    }
    let mut tickets = EXEC_TICKETS.lock();
    if let Some(ticket) = tickets.get(&exec_ticket).copied()
        && ticket.target_pid == target_pid
        && ticket.target_tid == target_tid
    {
        tickets.remove(&exec_ticket);
    }
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_authorize_exec_broker(
    args_ptr: u64,
) -> u64 {
    linux_result((|| {
        if !current_process_can_policy() {
            return Err(LINUX_EPERM);
        }
        let args: RustosProcAuthorizeExecBrokerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != PROC_BROKER_ABI_VERSION
            || args.reserved0 != 0
            || args.reserved1 != 0
            || args.target_pid == 0
            || args.target_tid == 0
        {
            return Err(LINUX_EINVAL);
        }
        authorize_exec_ticket_for_current(args.target_pid, args.target_tid)
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_cancel_exec_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        if !current_process_can_policy() {
            return Err(LINUX_EPERM);
        }
        let args: RustosProcCancelExecBrokerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != PROC_BROKER_ABI_VERSION
            || args.reserved0 != 0
            || args.reserved1 != 0
            || args.exec_ticket == 0
            || args.target_pid == 0
            || args.target_tid == 0
        {
            return Err(LINUX_EINVAL);
        }
        let mut tickets = EXEC_TICKETS.lock();
        let ticket = tickets.get(&args.exec_ticket).copied().ok_or(LINUX_EINVAL)?;
        if ticket.target_pid != args.target_pid || ticket.target_tid != args.target_tid {
            return Err(LINUX_EPERM);
        }
        tickets.remove(&args.exec_ticket);
        Ok(())
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_exec_target_broker(
    args_ptr: u64,
) -> u64 {
    linux_result((|| {
        let (loader_pid, args): (u64, RustosProcExecTargetBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        if args.abi_version != PROC_BROKER_ABI_VERSION
            || args.reserved0 != 0
            || args.requester_pid == 0
            || args.target_pid == 0
            || args.target_tid == 0
            || args.exec_ticket == 0
            || args.prepare_handle == 0
        {
            return Err(LINUX_EINVAL);
        }
        if multitask::is_user_process_exiting(args.requester_pid) {
            return Err(LINUX_ESRCH);
        }
        if args.requester_pid != args.target_pid {
            return Err(LINUX_EPERM);
        }
        {
            let mut tickets = EXEC_TICKETS.lock();
            let ticket = tickets.get(&args.exec_ticket).copied().ok_or(LINUX_EINVAL)?;
            if ticket.target_pid != args.target_pid || ticket.target_tid != args.target_tid {
                return Err(LINUX_EPERM);
            }
            tickets.remove(&args.exec_ticket);
        }
        let state = {
            let mut prepares = PROC_PREPARES.lock();
            match prepares.get(&args.prepare_handle) {
                None => return Err(LINUX_EINVAL),
                Some(s) if !prepare_owned_by(s, loader_pid) => return Err(LINUX_EPERM),
                _ => {}
            }
            prepares.remove(&args.prepare_handle).ok_or(LINUX_EINVAL)?
        };
        if !exec_prepare_ticket_matches(state.exec_ticket, args.exec_ticket)
            || state.format != PROC_BROKER_FORMAT_ELF64
            || state.windows_runtime.is_some()
            || state.linux_runtime.is_none()
        {
            return Err(LINUX_EINVAL);
        }
        let vectors = read_exec_vectors(
            args.exec_path_ptr,
            args.exec_path_len,
            args.argv_ptr,
            args.envp_ptr,
        )?;
        let exec_path = vectors.exec_path;
        let argv_refs = vectors.argv.iter().map(String::as_str).collect::<Vec<_>>();
        let env_refs = vectors.env.iter().map(String::as_str).collect::<Vec<_>>();
        let linux_launch = crate::user::linux::LinuxProcessLaunch {
            exec_path: &exec_path,
            argv: argv_refs.as_slice(),
            env: env_refs.as_slice(),
        };
        #[cfg(rustos_lifecycle_trace)]
        let exec_started = crate::arch::clock::monotonic_nanos();
        let address_space = address_space_from_mappings(
            &state.mappings,
            multitask::process_job(args.target_pid),
        )?;
        #[cfg(rustos_lifecycle_trace)]
        let mapped_at = crate::arch::clock::monotonic_nanos();
        let session = if args.console_session == 0 {
            multitask::linux_thread_snapshot_by_ids(args.target_pid, args.target_tid)
                .ok_or(LINUX_EINVAL)?
                .console_session
        } else {
            crate::io::session::ConsoleSessionHandle::from_raw(args.console_session)
        };
        let logical_admin = multitask::with_process_state_by_pid(args.target_pid, |state| {
            state.security().is_logical_admin()
        })
        .unwrap_or(false);
        let launch = crate::user::process::ProcessLaunchOptions {
            registers: crate::user::process::ProcessStartRegisters::new(),
            linux: linux_launch,
            console_session: session,
            logical_admin,
            root_job_authority: false,
        };
        let prepared = prepare_linux_process_from_state(
            &state.mappings,
            state.linux_runtime,
            state.stack_top,
            address_space,
            launch,
        )?;
        #[cfg(rustos_lifecycle_trace)]
        let prepared_at = crate::arch::clock::monotonic_nanos();
        let transition = exec_transition_from_prepared(args.target_pid, args.target_tid, &prepared);
        {
            let mut transitions = EXEC_TRANSITIONS.lock();
            // Publishing the transition before replacing the target address space
            // closes the scheduler-visible window where a new image has no saved
            // user-register handoff. A second concurrent exec for the same thread
            // must not overwrite that handoff.
            if transitions.contains_key(&args.target_tid) {
                return Err(LINUX_EBUSY);
            }
            if transitions.insert(args.target_tid, transition).is_err() {
                return Err(LINUX_EAGAIN);
            }
        }
        let exec_outcome = multitask::exec_user_process_by_pid_checked(
            args.target_pid,
            args.target_tid,
            prepared.address_space,
            prepared.bootstrap,
        );
        #[cfg(rustos_lifecycle_trace)]
        {
            // No prepare/transition/process guard spans diagnostic output. Capture
            // all durations first so console transport is not charged to a phase.
            let committed_at = crate::arch::clock::monotonic_nanos();
            nucleus_core::debug::println_serialized(format_args!(
                "proc-exec-work pid={} map_ns={} prepare_ns={} commit_ns={} ok={}",
                args.target_pid,
                mapped_at.saturating_sub(exec_started),
                prepared_at.saturating_sub(mapped_at),
                committed_at.saturating_sub(prepared_at),
                exec_outcome.is_ok(),
            ));
        }
        match exec_outcome {
            Ok(closed_handles) => {
                // The exec'd thread cannot resume until this call returns, so
                // the new image's VMAs exist before it can touch or fork them.
                if state.format == PROC_BROKER_FORMAT_ELF64 {
                    super::super::mm_broker_ops::publish_exec_image_regions(
                        args.target_pid,
                        &exec_private_ranges(&state.mappings, state.stack_top),
                    );
                }
                offload_ops::record_process_exec(args.target_pid);
                // The process-table commit has already removed CLOEXEC descriptors.
                // Derive cleanup from the exact handles retired by that commit, never
                // from an earlier fd snapshot that a sibling can close/reuse before
                // replacement. A provider restart independently revokes any call that
                // cannot complete this bounded cleanup.
                // POSIX locks die with a close of any fd of the file, including this
                // one; the descriptions are still referenced here, so vfsd still knows
                // them. Runs in the loader's context, hence the explicit pid.
                file_lock_ops::note_exec_cloexec_closed(args.target_pid, &closed_handles);
                release_closed_handles(closed_handles);
                // Linux exec retires every sibling thread. Their exact tickets and
                // handoffs can no longer become valid after the scheduler clears those
                // slots, so release them with the same target identity boundary.
                cleanup_exec_state_for_siblings(args.target_pid, args.target_tid);
                Ok(args.target_pid)
            }
            Err(refusal) => {
                // Names the refusing stage without collapsing quota into a missing target.
                nucleus_core::debug::record_milestone(
                    nucleus_core::debug::LogCategory::Compat,
                    "proc-exec-refused",
                    args.target_pid,
                    refusal.code(),
                );
                EXEC_TRANSITIONS.lock().remove(&args.target_tid);
                Err(exec_refusal_errno(refusal))
            }
        }
    })())
}

pub(super) fn exec_refusal_errno(refusal: multitask::ExecRefusal) -> i64 {
    match refusal {
        multitask::ExecRefusal::MappingQuota => LINUX_ENOMEM,
        _ => LINUX_ESRCH,
    }
}

pub(super) fn exec_prepare_ticket_matches(bound_ticket: Option<u64>, requested_ticket: u64) -> bool {
    requested_ticket != 0 && bound_ticket == Some(requested_ticket)
}

pub(in crate::user::syscall::linux) fn apply_pending_exec_transition(
    frame: &mut SyscallFrame,
) -> bool {
    let Some(tid) = multitask::current_user_thread_id() else {
        return false;
    };
    let Some(transition) = EXEC_TRANSITIONS.lock().remove(&tid) else {
        return false;
    };
    if multitask::current_user_process_id() != Some(transition.target_pid)
        || tid != transition.target_tid
    {
        return false;
    }
    frame.user_rsp = transition.registers.rsp;
    frame.user_rip = transition.registers.rip;
    frame.user_rflags = transition.registers.rflags;
    frame.rax = transition.registers.rax;
    frame.rdi = transition.registers.rdi;
    frame.rsi = transition.registers.rsi;
    frame.rdx = transition.registers.rdx;
    frame.r8 = transition.registers.r8;
    frame.r9 = transition.registers.r9;
    frame.r10 = transition.registers.r10;
    frame.rbx = transition.registers.rbx;
    frame.rbp = transition.registers.rbp;
    frame.r12 = transition.registers.r12;
    frame.r13 = transition.registers.r13;
    frame.r14 = transition.registers.r14;
    frame.r15 = transition.registers.r15;
    true
}

fn exec_transition_from_prepared(
    target_pid: u64,
    target_tid: u64,
    prepared: &crate::user::process::PreparedProcessImage,
) -> ExecTransitionState {
    let registers = prepared.bootstrap.registers;
    ExecTransitionState {
        target_pid,
        target_tid,
        registers: RustosUserRegisters {
            rax: registers.rax,
            rbx: registers.rbx,
            rcx: prepared.entry.as_u64(),
            rdx: registers.rdx,
            rsi: registers.rsi,
            rdi: registers.rdi,
            rbp: registers.rbp,
            rsp: prepared.bootstrap.stack_pointer.as_u64(),
            rip: prepared.entry.as_u64(),
            r8: registers.r8,
            r9: registers.r9,
            r10: registers.r10,
            r11: 0x202,
            r12: registers.r12,
            r13: registers.r13,
            r14: registers.r14,
            r15: registers.r15,
            rflags: 0x202,
        },
    }
}

fn allocate_exec_ticket(tickets: &ExecTicketRegistry) -> Option<u64> {
    for _ in 0..MAX_EXEC_TICKETS {
        let ticket = allocate_nonwrapping_broker_identity(&NEXT_EXEC_TICKET)?;
        if !tickets.contains_key(&ticket) {
            return Some(ticket);
        }
    }
    None
}

pub(super) fn cleanup_exec_state_for_process(process_id: u64) -> (usize, usize) {
    let mut tickets = EXEC_TICKETS.lock();
    let tickets_before = tickets.len();
    tickets.retain(|_, state| state.target_pid != process_id);
    let removed_tickets = tickets_before.saturating_sub(tickets.len());
    drop(tickets);

    let mut transitions = EXEC_TRANSITIONS.lock();
    let transitions_before = transitions.len();
    transitions.retain(|_, state| state.target_pid != process_id);
    let removed_transitions = transitions_before.saturating_sub(transitions.len());

    (removed_tickets, removed_transitions)
}

pub(super) fn cleanup_exec_state_for_thread(process_id: u64, thread_id: u64) -> (usize, usize) {
    let mut tickets = EXEC_TICKETS.lock();
    let tickets_before = tickets.len();
    tickets.retain(|_, state| state.target_pid != process_id || state.target_tid != thread_id);
    let removed_tickets = tickets_before.saturating_sub(tickets.len());
    drop(tickets);

    let mut transitions = EXEC_TRANSITIONS.lock();
    let transitions_before = transitions.len();
    transitions.retain(|_, state| state.target_pid != process_id || state.target_tid != thread_id);
    let removed_transitions = transitions_before.saturating_sub(transitions.len());

    (removed_tickets, removed_transitions)
}

fn cleanup_exec_state_for_siblings(process_id: u64, surviving_thread_id: u64) {
    fork_call::cancel_process(process_id, Some(surviving_thread_id));
    let mut tickets = EXEC_TICKETS.lock();
    tickets.retain(|_, state| {
        state.target_pid != process_id || state.target_tid == surviving_thread_id
    });
    drop(tickets);

    let mut transitions = EXEC_TRANSITIONS.lock();
    transitions.retain(|_, state| {
        state.target_pid != process_id || state.target_tid == surviving_thread_id
    });
}
