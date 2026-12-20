//! Caller-owned fork settlement. A procd executor can prepare a suspended
//! child, never activate it. Only receipt of that call's successful response
//! takes the child out of the registry. Cancellation takes the same entry;
//! whichever side loses must not publish. No lock spans IPC or task cleanup.
use super::*;
use kernel_ipc_runtime::api::{KernelReplyHandle, endpoint};
use rustos_user_abi::syscall::ProcdIpcRequest;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase<T> {
    Waiting,
    Preparing,
    Suspended(T),
}

impl<T> Phase<T> {
    fn claim(&mut self, exact_call: bool) -> bool {
        if !exact_call || !matches!(self, Self::Waiting) {
            return false;
        }
        *self = Self::Preparing;
        true
    }

    fn unclaim(&mut self, exact_call: bool) -> bool {
        if !exact_call || !matches!(self, Self::Preparing) {
            return false;
        }
        *self = Self::Waiting;
        true
    }

    fn stage(&mut self, child: T) -> bool {
        if !matches!(self, Self::Preparing) {
            return false;
        }
        *self = Self::Suspended(child);
        true
    }

    fn child(self) -> Option<T> {
        match self {
            Self::Suspended(child) => Some(child),
            _ => None,
        }
    }
}

struct Pending {
    owner: multitask::ProcessIdentity,
    plan: RustosProcForkBrokerArgs,
    phase: Phase<multitask::ProcessIdentity>,
}

// At most one synchronous call per source thread. Capacity exhaustion is a
// pre-admission EAGAIN; slots are not allocated under the registry lock.
type Calls = FnvIndexMap<u64, Pending, 256>;
static CALLS: TrackedSpinLock<Calls, { LockClass::ProcBrokerRegistry as u8 }> =
    TrackedSpinLock::new(FnvIndexMap::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

pub(in crate::user::syscall::linux) struct ForkCall {
    tid: u64,
    cookie: u64,
}

impl ForkCall {
    pub(in crate::user::syscall::linux) fn begin(
        request: &mut ProcdIpcRequest,
    ) -> Result<Self, i64> {
        let (tid, owner) = multitask::current_user_ipc_identity().ok_or(LINUX_ESRCH)?;
        if tid != request.tid || owner.process_id() != request.pid {
            return Err(LINUX_ESRCH);
        }
        // ORDERING: Relaxed gives uniqueness only. CALLS publishes the owner
        // and state. Never wrap a late broker call onto a new request.
        let cookie = allocate_nonwrapping_broker_identity(&NEXT).ok_or(LINUX_EAGAIN)?;
        request.arg5 = cookie;
        let plan = RustosProcForkBrokerArgs::for_request(request, 0);
        let mut calls = CALLS.lock();
        if calls.contains_key(&tid) {
            return Err(LINUX_EAGAIN);
        }
        calls
            .insert(
                tid,
                Pending {
                    owner,
                    plan,
                    phase: Phase::Waiting,
                },
            )
            .map_err(|_| LINUX_EAGAIN)?;
        Ok(Self { tid, cookie })
    }

    fn take(&mut self) -> Option<Pending> {
        let cookie = core::mem::take(&mut self.cookie);
        if cookie == 0 {
            return None;
        }
        let mut calls = CALLS.lock();
        if calls.get(&self.tid)?.plan.call_cookie != cookie {
            return None;
        }
        calls.remove(&self.tid)
    }

    pub(in crate::user::syscall::linux) fn accept(mut self, pid: u64) -> u64 {
        let Some(pending) = self.take() else {
            return linux_errno(LINUX_ESRCH);
        };
        let Some(child) = pending.phase.child() else {
            return linux_errno(LINUX_EIO);
        };
        if child.process_id() != pid
            || multitask::current_user_ipc_identity() != Some((self.tid, pending.owner))
            || multitask::live_user_process_identity_by_pid(pid) != Some(child)
            || multitask::is_user_process_exiting(pending.owner.process_id())
        {
            abandon(child);
            return linux_errno(LINUX_EIO);
        }
        fork::publish_and_activate_fork_child(&pending.plan, pid)
    }
}

impl Drop for ForkCall {
    fn drop(&mut self) {
        if let Some(child) = self.take().and_then(|p| p.phase.child()) {
            abandon(child);
        }
    }
}

fn abandon(child: multitask::ProcessIdentity) {
    if multitask::live_user_process_identity_by_pid(child.process_id()) == Some(child) {
        let _ = multitask::terminate_user_task(child.process_id());
    }
}

pub(super) fn cancel_thread(pid: u64, tid: u64) {
    let removed = {
        let mut calls = CALLS.lock();
        if !calls.get(&tid).is_some_and(|p| p.owner.process_id() == pid) {
            return;
        }
        calls.remove(&tid)
    };
    if let Some(child) = removed.and_then(|p| p.phase.child()) {
        abandon(child);
    }
}

/// Exec and process exit may retire a caller without unwinding its stack.
/// Take one entry at a time: terminating a child can enter cleanup again.
pub(super) fn cancel_process(pid: u64, except: Option<u64>) {
    loop {
        let removed = {
            let mut calls = CALLS.lock();
            let key = calls.iter().find_map(|(&tid, call)| {
                (call.owner.process_id() == pid && Some(tid) != except).then_some(tid)
            });
            key.and_then(|tid| calls.remove(&tid))
        };
        let Some(call) = removed else { return };
        if let Some(child) = call.phase.child() {
            abandon(child);
        }
    }
}

pub(super) use rustos_user_abi::syscall::{
    PROC_FORK_FLAG_NONBLOCKING, PROC_FORK_STATUS_WOULD_BLOCK,
};

fn same_plan(plan: &RustosProcForkBrokerArgs, args: &RustosProcForkBrokerArgs) -> bool {
    *plan
        == RustosProcForkBrokerArgs {
            reply_cap: 0,
            flags: args.flags & !PROC_FORK_FLAG_NONBLOCKING,
            ..*args
        }
}

pub(super) fn claim(args: &RustosProcForkBrokerArgs) -> bool {
    let reply = KernelReplyHandle::from_raw(args.reply_cap);
    let Some(receiver) = multitask::current_user_process_id() else {
        return false;
    };
    if endpoint::receiver_process_for_reply(reply) != Some(receiver)
        || !endpoint::received_request_retains_custody(reply, args.source_tid)
        || multitask::is_user_process_exiting(args.source_pid)
    {
        return false;
    }
    let owner = multitask::live_user_process_identity_by_pid(args.source_pid);
    let mut calls = CALLS.lock();
    let Some(call) = calls.get_mut(&args.source_tid) else {
        return false;
    };
    call.phase
        .claim(Some(call.owner) == owner && same_plan(&call.plan, args))
}

/// Reverts a `Preparing` call back to `Waiting` when a nonblocking inline
/// fork attempt deferred before creating a child or mutating parent state.
/// Refuses if the caller cancelled, exited, or changed phase concurrently.
pub(super) fn unclaim(args: &RustosProcForkBrokerArgs) -> bool {
    if multitask::is_user_process_exiting(args.source_pid) {
        return false;
    }
    let owner = multitask::live_user_process_identity_by_pid(args.source_pid);
    let mut calls = CALLS.lock();
    let Some(call) = calls.get_mut(&args.source_tid) else {
        return false;
    };
    call.phase
        .unclaim(Some(call.owner) == owner && same_plan(&call.plan, args))
}

pub(super) fn stage(args: &RustosProcForkBrokerArgs, pid: u64) -> bool {
    let Some(child) = multitask::live_user_process_identity_by_pid(pid) else {
        return false;
    };
    let mut calls = CALLS.lock();
    calls
        .get_mut(&args.source_tid)
        .is_some_and(|call| same_plan(&call.plan, args) && call.phase.stage(child))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executor_can_only_supply_the_received_reply_handle_and_nonblocking_hint() {
        let plan = RustosProcForkBrokerArgs {
            call_cookie: 41,
            ..Default::default()
        };
        let args = RustosProcForkBrokerArgs {
            reply_cap: 81,
            flags: PROC_FORK_FLAG_NONBLOCKING,
            ..plan
        };
        assert!(same_plan(&plan, &args));
        assert!(!same_plan(
            &plan,
            &RustosProcForkBrokerArgs {
                flags: PROC_FORK_FLAG_NONBLOCKING | (1 << 1),
                ..args
            }
        ));
        assert!(!same_plan(
            &plan,
            &RustosProcForkBrokerArgs {
                call_cookie: 42,
                ..args
            }
        ));
        assert!(!same_plan(
            &plan,
            &RustosProcForkBrokerArgs {
                ctid_ptr: 1,
                ..args
            }
        ));
        let mut substituted = args;
        substituted.registers.rip = 1;
        assert!(!same_plan(&plan, &substituted));
    }

    #[test]
    fn unclaim_reverts_only_exact_preparing_phase() {
        let mut phase = Phase::Waiting;
        assert!(!phase.unclaim(true));
        assert!(phase.claim(true));
        assert!(!phase.unclaim(false));
        assert_eq!(phase, Phase::Preparing);
        assert!(phase.unclaim(true));
        assert_eq!(phase, Phase::Waiting);
        assert!(phase.claim(true));
        assert!(phase.stage(17));
        assert!(!phase.unclaim(true));
        assert_eq!(phase.child(), Some(17));
    }

    #[test]
    fn exact_call_can_beat_park_but_cannot_claim_or_stage_twice() {
        let mut phase = Phase::Waiting;
        assert!(!phase.claim(false));
        assert!(phase.claim(true));
        assert!(!phase.claim(true));
        assert!(phase.stage(17));
        assert!(!phase.stage(19));
        assert_eq!(phase.child(), Some(17));
    }

    #[test]
    fn cancellation_and_receipt_compete_for_one_suspended_child() {
        for cancel_before_stage in [true, false] {
            let mut slot = Some(Phase::Preparing);
            let early = cancel_before_stage.then(|| slot.take().unwrap());
            let deposited = slot.as_mut().is_some_and(|p| p.stage(11));
            assert_eq!(deposited, !cancel_before_stage);
            assert_eq!(early.and_then(Phase::child), None);
            let first = slot.take().and_then(Phase::child);
            assert_eq!(first, deposited.then_some(11));
            assert!(slot.take().is_none());
        }
    }
}
