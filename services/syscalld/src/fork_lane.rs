//! Linux `fork` plan validation, inline fast-path, and detached slow lane
//! hosted inside the general-purpose `syscalld` service.

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(not(test))]
use core::mem::size_of;
#[cfg(not(test))]
use rustos_svc_runtime::ipc;
use rustos_svc_runtime::syscall::syscall1;
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use rustos_user_abi::syscall::{
    identity_is_exact_sender, ProcdIpcRequest, ProcdIpcResponse, RustosProcForkBrokerArgs,
    PROCD_IPC_ABI_VERSION, PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL, PROCD_OP_FORK,
    PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
    PROC_FORK_FLAG_NONBLOCKING, PROC_FORK_STATUS_WOULD_BLOCK, SYS_RUSTOS_PROC_FORK_BROKER,
};
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

use crate::slow_lane::{Lane, Refusal};

const EINVAL: i32 = 22;
const EACCES: i32 = 13;
const ETIMEDOUT: i32 = 110;
const SIGCHLD: u64 = 17;
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_VFORK: u64 = 0x0000_4000;
// timing(expiry): skip inline nonblocking fork if fewer than 5 ms remain in the caller's deadline budget.
const INLINE_FORK_MIN_REMAINING_NS: u64 = 5 * NANOS_PER_MILLI;
const CLONE_NOT_PLANNED: i64 = -38;

/// Simultaneous blocking `fork` calls running on transient executor threads.
/// Sized for the 8-vCPU SMP envelope (transient demand-committed stacks).
pub const FORK_EXECUTORS: usize = 8;
/// Stack size for one detached fork executor thread.
pub const FORK_STACK_BYTES: usize = 128 * 1024;

pub type ForkLane = Lane<ForkJob, FORK_EXECUTORS, FORK_STACK_BYTES>;
pub static LANE: ForkLane = ForkLane::named("syscalld.fork");

#[derive(Clone, Copy)]
pub struct ForkJob {
    pub reply_cap: u64,
    pub request: ProcdIpcRequest,
    pub deadline: AbsoluteDeadline,
}

pub enum ForkDispatch {
    Reply(ProcdIpcResponse),
    Detached,
}

static FORKS_IN_FLIGHT_COUNT: AtomicU32 = AtomicU32::new(0);
static FORK_COMPLETION_EPOCH: AtomicU32 = AtomicU32::new(0);
static ACTIVE_PARENTS: Mutex<VecDeque<u64>> = Mutex::new(VecDeque::new());

struct ForkGuard(u64);

impl ForkGuard {
    fn try_begin_if_idle(parent: u64) -> Option<Self> {
        let mut active = ACTIVE_PARENTS.lock();
        if active.contains(&parent) {
            return None;
        }
        active.push_back(parent);
        FORKS_IN_FLIGHT_COUNT.fetch_add(1, Ordering::Release);
        Some(Self(parent))
    }

    fn begin(parent: u64) -> Self {
        let mut active = ACTIVE_PARENTS.lock();
        active.push_back(parent);
        FORKS_IN_FLIGHT_COUNT.fetch_add(1, Ordering::Release);
        Self(parent)
    }

    fn finish(parent: u64, bump_epoch: bool) {
        let mut active = ACTIVE_PARENTS.lock();
        if let Some(pos) = active.iter().position(|&p| p == parent) {
            active.remove(pos);
            FORKS_IN_FLIGHT_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
        drop(active);
        if bump_epoch {
            FORK_COMPLETION_EPOCH.fetch_add(1, Ordering::Release);
        }
    }

    fn cancel_without_epoch(self) {
        let parent = self.0;
        core::mem::forget(self);
        Self::finish(parent, false);
    }
}

impl Drop for ForkGuard {
    fn drop(&mut self) {
        Self::finish(self.0, true);
    }
}

pub fn valid_process_fork_plan(request: &ProcdIpcRequest) -> bool {
    const CSIGNAL: u64 = 0xff;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

    let user_ptr_ok = |addr: u64| {
        addr >= PROC_BROKER_USER_SPACE_BASE && addr < PROC_BROKER_USER_SPACE_END_EXCLUSIVE
    };
    let flags = request.arg0;
    // Match Ring 0's `valid_process_fork_plan_locally` exactly so `posix_spawn`
    // (`CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND`) is admitted and half-vfork
    // flags are rejected consistently on both sides of the boundary.
    let is_vfork = flags & (CLONE_VM | CLONE_VFORK) != 0;
    if is_vfork && (flags & (CLONE_VM | CLONE_VFORK)) != (CLONE_VM | CLONE_VFORK) {
        return false;
    }
    let supported = if is_vfork {
        CSIGNAL
            | CLONE_VM
            | CLONE_VFORK
            | CLONE_CLEAR_SIGHAND
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_SETTID
            | CLONE_CHILD_CLEARTID
    } else {
        CSIGNAL | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID
    };
    let exit_signal = flags & CSIGNAL;
    flags & !supported == 0
        && (exit_signal == 0 || exit_signal == SIGCHLD)
        && (request.arg1 == 0 || user_ptr_ok(request.arg1))
        && ((flags & CLONE_PARENT_SETTID == 0 && request.arg2 == 0)
            || (flags & CLONE_PARENT_SETTID != 0 && user_ptr_ok(request.arg2)))
        && request.arg4 == 0
        && (flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID) == 0
            || user_ptr_ok(request.arg3))
}

fn invoke_fork_broker(args: &RustosProcForkBrokerArgs) -> i64 {
    // SAFETY: `args` stays live across the synchronous broker syscall.
    unsafe {
        syscall1(
            SYS_RUSTOS_PROC_FORK_BROKER,
            (args as *const RustosProcForkBrokerArgs) as u64,
        )
    }
}

pub fn execute_fork(request: &ProcdIpcRequest, reply_cap: u64) -> ProcdIpcResponse {
    let mut response = ProcdIpcResponse {
        version: PROCD_IPC_ABI_VERSION,
        op: PROCD_OP_FORK,
        ..ProcdIpcResponse::default()
    };
    if !valid_process_fork_plan(request) {
        response.status = EINVAL;
        return response;
    }
    let _guard = ForkGuard::begin(request.pid);
    let args = RustosProcForkBrokerArgs::for_request(request, reply_cap);
    let pid = invoke_fork_broker(&args);
    if pid < 0 {
        response.status = (-pid) as i32;
    } else {
        response.result = pid;
        crate::linux_policy::handle_process_fork_pid(pid as u64, request.pid);
    }
    response
}

/// Validates and dispatches one `PROCD_OP_FORK` request received by `syscalld`.
/// Tries a nonblocking inline fork on the receive loop when the slow lane is
/// idle; falls back to `LANE` detached executors if the fork would block.
pub fn dispatch_fork(
    request: &ProcdIpcRequest,
    sender_pid: u64,
    sender_tid: u64,
    reply_cap: u64,
    spawn: impl FnOnce(usize) -> Result<(), i64>,
) -> ForkDispatch {
    let mut response = ProcdIpcResponse {
        version: PROCD_IPC_ABI_VERSION,
        op: request.op,
        ..ProcdIpcResponse::default()
    };
    if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
        response.status = EACCES;
        return ForkDispatch::Reply(response);
    }
    if request.version != PROCD_IPC_ABI_VERSION
        || request.op != PROCD_OP_FORK
        || request.payload_len != 0
        || !valid_process_fork_plan(request)
    {
        response.status = EINVAL;
        return ForkDispatch::Reply(response);
    }
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    let deadline = if request.deadline_ns != 0 {
        AbsoluteDeadline::at(request.deadline_ns)
    } else {
        AbsoluteDeadline::after(now_ns, u64::from(request.budget_ms.max(1)) * NANOS_PER_MILLI)
    };
    if deadline.remaining_ns(now_ns).is_none() {
        response.status = ETIMEDOUT;
        return ForkDispatch::Reply(response);
    }
    // Only keep `vfork` (`CLONE_VM | CLONE_VFORK`) inline on the receive loop:
    // full CoW `fork` walks/clones the parent's page tables and must not stall
    // unrelated `syscalld` requests behind one large process's fork.
    let is_vfork = request.arg0 & (CLONE_VM | CLONE_VFORK) == (CLONE_VM | CLONE_VFORK);
    if is_vfork
        && LANE.in_flight() == 0
        && deadline
            .remaining_ns(now_ns)
            .is_some_and(|rem| rem >= INLINE_FORK_MIN_REMAINING_NS)
    {
        if let Some(guard) = ForkGuard::try_begin_if_idle(request.pid) {
            let mut args = RustosProcForkBrokerArgs::for_request(request, reply_cap);
            args.flags |= PROC_FORK_FLAG_NONBLOCKING;
            let pid = invoke_fork_broker(&args);
            if pid == -(PROC_FORK_STATUS_WOULD_BLOCK as i64) {
                guard.cancel_without_epoch();
            } else if pid < 0 {
                response.status = (-pid) as i32;
                return ForkDispatch::Reply(response);
            } else {
                response.result = pid;
                crate::linux_policy::handle_process_fork_pid(pid as u64, request.pid);
                return ForkDispatch::Reply(response);
            }
        }
    }
    let job = ForkJob {
        reply_cap,
        request: *request,
        deadline,
    };
    let Ok(admission) = LANE.admit() else {
        let epoch = FORK_COMPLETION_EPOCH.load(Ordering::Acquire);
        return ForkDispatch::Reply(ProcdIpcResponse::not_accepted(
            PROCD_OP_FORK,
            PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL,
            epoch,
        ));
    };
    match LANE.launch(admission, job, spawn) {
        Ok(()) => ForkDispatch::Detached,
        Err((Refusal::SpawnFailed(CLONE_NOT_PLANNED), job)) => {
            ForkDispatch::Reply(execute_fork(&job.request, job.reply_cap))
        }
        Err(_) => {
            let epoch = FORK_COMPLETION_EPOCH.load(Ordering::Acquire);
            ForkDispatch::Reply(ProcdIpcResponse::not_accepted(
                PROCD_OP_FORK,
                PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL,
                epoch,
            ))
        }
    }
}

/// Runs a detached `PROCD_OP_FORK` executor on `LANE` and replies exactly once.
#[cfg(not(test))]
pub extern "C" fn fork_executor() -> ! {
    let slot = LANE.current_slot();
    if let Some((job, permit)) = LANE.take(slot) {
        let response = execute_fork(&job.request, job.reply_cap);
        // SAFETY: `response` lives until the reply returns and this executor
        // owns the detached one-shot reply capability.
        let _ = unsafe {
            ipc::reply_detached_logged(
                job.reply_cap,
                (&response as *const ProcdIpcResponse).cast::<u8>(),
                size_of::<ProcdIpcResponse>(),
                "syscalld: detached fork reply refused",
            )
        };
        drop(permit);
    }
    LANE.exit_thread(slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_fork_request(pid: u64) -> ProcdIpcRequest {
        ProcdIpcRequest {
            version: PROCD_IPC_ABI_VERSION,
            op: PROCD_OP_FORK,
            pid,
            tid: pid + 1,
            arg0: SIGCHLD,
            ..ProcdIpcRequest::default()
        }
    }

    #[test]
    fn fork_plan_accepts_standard_fork_and_vfork_and_rejects_bad_flags() {
        let mut req = base_fork_request(100);
        assert!(valid_process_fork_plan(&req));

        req.arg0 = SIGCHLD | 0x4000 | 0x0100 | 0x1_0000_0000; // posix_spawn vfork + CLONE_CLEAR_SIGHAND
        assert!(valid_process_fork_plan(&req));

        req.arg0 = SIGCHLD | 0x4000; // half-vfork (missing CLONE_VM)
        assert!(!valid_process_fork_plan(&req));

        req.arg0 = 0x1000_0000; // unsupported clone flag
        assert!(!valid_process_fork_plan(&req));

        req.arg0 = SIGCHLD;
        req.arg4 = 0x1234; // tls without CLONE_SETTLS
        assert!(!valid_process_fork_plan(&req));
    }

    #[test]
    fn fork_guard_tracks_in_flight_count_and_advances_epoch_only_on_complete() {
        let before = FORK_COMPLETION_EPOCH.load(Ordering::Acquire);
        let g = ForkGuard::try_begin_if_idle(901).expect("idle parent");
        assert!(ForkGuard::try_begin_if_idle(901).is_none());
        g.cancel_without_epoch();
        assert_eq!(FORK_COMPLETION_EPOCH.load(Ordering::Acquire), before);
        let g2 = ForkGuard::try_begin_if_idle(901).expect("re-acquired after cancel");
        drop(g2);
        assert_eq!(FORK_COMPLETION_EPOCH.load(Ordering::Acquire), before.wrapping_add(1));
    }
}
