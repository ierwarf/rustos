//! The compat side of a procd call: reply authority per operation and bounded
//! retry of `NotAccepted` refusals inside one absolute deadline.
//!
//! - **Owner:** compat owns the caller side; procd owns admission and answers
//!   `PROCD_STATUS_NOT_ACCEPTED` when it refuses before any side effect
//!   (`OperationPhase::NotAccepted`): its SLOW queue is full, or the caller's
//!   parent is mid-fork and the child's signal policy is not inherited yet.
//! - **Boundary:** a refusal is never an application-visible result. It is
//!   retried with the same request until the call's one absolute deadline
//!   ends; only then does the call fail closed with `EAGAIN`, the errno the
//!   inheritance wait used before refusals existed.
//! - **Lifecycle:** one `AbsoluteDeadline` fixed at the first attempt; every
//!   attempt's timeout and every backoff sleep derive from its remaining time.
//! - **Concurrency:** no local state; the loop holds no lock across a call.
//! - **Failure:** a transport error ends the call at once and is returned
//!   unchanged. Retrying is safe only because a refusal carries no side effect.
//! - **Forbidden:** a fresh constant timeout per retry, a refusal mapped to an
//!   errno, retrying any reply that is not `NotAccepted`.
use super::*;
use rustos_user_abi::deadline::{AbsoluteDeadline, DeadlineExpired, NANOS_PER_MILLI};
use rustos_user_abi::syscall::{
    procd_op_is_slow, PROCD_NOT_ACCEPTED_INHERIT_PENDING,
};

/// Refusals retried back to back (after a scheduler yield) before backing off.
const IMMEDIATE_RETRIES: u32 = 2;
/// Backoff doubles from 1 ms up to this cap.
const BACKOFF_CAP_MS: u64 = 8;

/// SLOW operations are executed by procd executor threads, which reply from a
/// thread other than the receiver, so they cannot use a rendezvous frame pinned
/// to the receiving task. SHORT operations are answered on the receive thread
/// and keep the rendezvous transport.
pub(super) const fn procd_reply_authority(op: u16) -> ipc_ops::ReplyAuthority {
    if procd_op_is_slow(op) {
        ipc_ops::ReplyAuthority::Detachable
    } else {
        ipc_ops::ReplyAuthority::ReceiveThread
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RefusalWait {
    /// Yield the CPU and retry.
    Retry,
    /// Sleep this many milliseconds (already clamped to the remaining budget).
    SleepMs(u64),
}

/// What to do after the `attempt`-th refusal. A fork completing since the last
/// inherit-pending refusal (`epoch_advanced`) is progress, so the retry is
/// immediate; otherwise the first retries yield and later ones back off.
pub(super) fn refusal_wait(
    deadline: &AbsoluteDeadline,
    now_ns: u64,
    attempt: u32,
    epoch_advanced: bool,
) -> Result<RefusalWait, DeadlineExpired> {
    deadline.child_timeout_ns(now_ns, NANOS_PER_MILLI)?;
    if epoch_advanced || attempt < IMMEDIATE_RETRIES {
        return Ok(RefusalWait::Retry);
    }
    let backoff_ms = (1_u64 << (attempt - IMMEDIATE_RETRIES).min(3)).min(BACKOFF_CAP_MS);
    let ns = deadline.retry_backoff_ns(now_ns, backoff_ms * NANOS_PER_MILLI)?;
    Ok(RefusalWait::SleepMs(ns.div_ceil(NANOS_PER_MILLI)))
}

/// Runs `attempt` until it is not refused or `deadline` ends. `attempt`
/// receives the remaining budget in milliseconds (capped by `cap_ms`);
/// `refusal` extracts `(reason, fork_epoch)` from a refused reply.
pub(super) fn call_until_accepted<R>(
    deadline: AbsoluteDeadline,
    cap_ms: u64,
    mut now_ns: impl FnMut() -> u64,
    mut attempt: impl FnMut(u64) -> Result<R, i64>,
    refusal: impl Fn(&R) -> Option<(u16, u32)>,
    mut wait: impl FnMut(RefusalWait),
) -> Result<R, i64> {
    let mut refusals = 0_u32;
    let mut last_inherit_epoch = None;
    loop {
        let budget_ms = match deadline.child_timeout_ms(now_ns(), cap_ms) {
            Ok(ms) => ms,
            Err(DeadlineExpired) if refusals == 0 => return Err(LINUX_ETIMEDOUT),
            Err(DeadlineExpired) => return Err(LINUX_EAGAIN),
        };
        let reply = attempt(budget_ms)?;
        let Some((reason, epoch)) = refusal(&reply) else {
            return Ok(reply);
        };
        let mut epoch_advanced = false;
        if reason == PROCD_NOT_ACCEPTED_INHERIT_PENDING {
            epoch_advanced = last_inherit_epoch.is_some_and(|last| last != epoch);
            last_inherit_epoch = Some(epoch);
        }
        match refusal_wait(&deadline, now_ns(), refusals, epoch_advanced) {
            Ok(next) => wait(next),
            Err(DeadlineExpired) => return Err(LINUX_EAGAIN),
        }
        refusals = refusals.saturating_add(1);
    }
}

pub(super) fn call_procd_impl(
    request: &ProcdIpcRequest,
) -> Result<alloc::boxed::Box<ProcdIpcResponse>, i64> {
    let class = ipc_ops::ServiceIpcClass::BootControl;
    let authority = procd_reply_authority(request.op);
    let mut attempt_request = alloc_box_zeroed::<ProcdIpcRequest>();
    // SAFETY: both pointers are valid, aligned, non-overlapping
    // `ProcdIpcRequest` values; the copy avoids a request-sized stack temporary.
    unsafe { core::ptr::copy_nonoverlapping(request, &mut *attempt_request, 1) };
    let deadline = AbsoluteDeadline::after(
        crate::arch::rtc::monotonic_nanos(),
        class.timeout_ms().saturating_mul(NANOS_PER_MILLI),
    );
    let outcome = call_until_accepted(
        deadline,
        class.timeout_ms(),
        crate::arch::rtc::monotonic_nanos,
        |budget_ms| {
            attempt_request.budget_ms = budget_ms as u32;
            let response: alloc::boxed::Box<ProcdIpcResponse> =
                call_fixed_service_rpc_boxed_with_authority(
                    IPC_SERVICE_PROCD,
                    &*attempt_request,
                    class,
                    budget_ms,
                    authority,
                )?;
            validate_procd_response_envelope(request.op, &response)?;
            Ok(response)
        },
        |response| {
            response
                .not_accepted_reason()
                .map(|reason| (reason, response.result as u32))
        },
        |next| match next {
            RefusalWait::Retry => multitask::yield_now(),
            RefusalWait::SleepMs(ms) => crate::arch::rtc::sleep(ms),
        },
    );
    if let Err(errno) = &outcome {
        diagnostics::log_failed_service_call(
            "procd", request.op,
            deadline.elapsed_ns(crate::arch::rtc::monotonic_nanos()) / NANOS_PER_MILLI,
            request.pid, request.tid, *errno, None,
        );
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{
        PROCD_STATUS_NOT_ACCEPTED, PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL, PROCD_OP_EXECVE, PROCD_OP_EXECVEAT, PROCD_OP_FORK,
        PROCD_OP_RT_SIGACTION, PROCD_OP_SELECT_SIGNAL, PROCD_OP_TGKILL, PROCD_OP_WAIT4,
    };
    use core::cell::{Cell, RefCell};

    const MS: u64 = NANOS_PER_MILLI;

    #[test]
    fn slow_procd_operations_are_detachable_and_never_rendezvous() {
        for op in [PROCD_OP_FORK, PROCD_OP_EXECVE, PROCD_OP_EXECVEAT] {
            let authority = procd_reply_authority(op);
            assert_eq!(authority, ipc_ops::ReplyAuthority::Detachable);
            assert!(!authority.admits_rendezvous());
        }
        for op in [PROCD_OP_RT_SIGACTION, PROCD_OP_TGKILL, PROCD_OP_WAIT4, PROCD_OP_SELECT_SIGNAL]
        {
            let authority = procd_reply_authority(op);
            assert_eq!(authority, ipc_ops::ReplyAuthority::ReceiveThread);
            assert!(authority.admits_rendezvous());
        }
        // The default for a call site that did not choose keeps today's
        // audited allow-list behaviour.
        assert_eq!(
            ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_PROCD),
            ipc_ops::ReplyAuthority::ReceiveThread
        );
        assert_eq!(
            ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_NETD),
            ipc_ops::ReplyAuthority::Detachable
        );
    }

    #[test]
    fn the_wire_status_is_not_an_errno() {
        assert!(i64::from(PROCD_STATUS_NOT_ACCEPTED) > 4095);
        let refused =
            ProcdIpcResponse::not_accepted(PROCD_OP_RT_SIGACTION, PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL, 7);
        assert_eq!(refused.not_accepted_reason(), Some(PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL));
        assert_eq!(refused.result, 7);
        assert_eq!(ProcdIpcResponse::default().not_accepted_reason(), None);
        let errno = ProcdIpcResponse { status: LINUX_EAGAIN as i32, ..ProcdIpcResponse::default() };
        assert_eq!(errno.not_accepted_reason(), None, "a real EAGAIN is not a refusal");
    }

    /// Simulated clock: sleeps and yields advance it, so the loop's total time
    /// is observable.
    struct Clock(Cell<u64>);

    #[test]
    fn retries_spend_only_the_remaining_deadline_and_fail_closed_with_eagain() {
        let clock = Clock(Cell::new(1_000));
        let deadline = AbsoluteDeadline::after(clock.0.get(), 5_000 * MS);
        let budgets = RefCell::new(alloc::vec::Vec::new());
        let result = call_until_accepted(
            deadline,
            5_000,
            || clock.0.get(),
            |budget_ms| {
                budgets.borrow_mut().push(budget_ms);
                // Each refusal costs 3 ms of procd time.
                clock.0.set(clock.0.get() + 3 * MS);
                Ok(())
            },
            |_| Some((PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL, 0)),
            |wait| match wait {
                RefusalWait::Retry => clock.0.set(clock.0.get() + 100_000),
                RefusalWait::SleepMs(ms) => clock.0.set(clock.0.get() + ms * MS),
            },
        );
        assert_eq!(result, Err(LINUX_EAGAIN));
        let budgets = budgets.borrow();
        assert_eq!(budgets[0], 5_000);
        assert!(budgets.windows(2).all(|pair| pair[1] < pair[0]), "remaining budget only shrinks");
        // The loop ended at, never after, the one deadline (+ one attempt).
        assert!(clock.0.get() <= deadline.end_ns() + 3 * MS + 100_000);
        assert!(clock.0.get() >= deadline.end_ns());
    }

    #[test]
    fn an_accepted_reply_returns_at_once_and_a_transport_error_is_not_retried() {
        let attempts = Cell::new(0);
        let ok = call_until_accepted(
            AbsoluteDeadline::after(0, 5_000 * MS),
            5_000,
            || 0,
            |_| {
                attempts.set(attempts.get() + 1);
                Ok(11_u32)
            },
            |_| None,
            |_| panic!("no wait without a refusal"),
        );
        assert_eq!((ok, attempts.get()), (Ok(11), 1));

        let attempts = Cell::new(0);
        let timed_out = call_until_accepted(
            AbsoluteDeadline::after(0, 5_000 * MS),
            5_000,
            || 0,
            |_| {
                attempts.set(attempts.get() + 1);
                Err::<u32, i64>(LINUX_ETIMEDOUT)
            },
            |_| None,
            |_| panic!("no wait on a transport error"),
        );
        assert_eq!((timed_out, attempts.get()), (Err(LINUX_ETIMEDOUT), 1));
    }

    #[test]
    fn a_refusal_then_acceptance_succeeds_and_a_completed_fork_retries_without_sleeping() {
        let calls = Cell::new(0_u32);
        let result = call_until_accepted(
            AbsoluteDeadline::after(0, 5_000 * MS),
            5_000,
            || 0,
            |_| {
                calls.set(calls.get() + 1);
                Ok(calls.get())
            },
            |&n| match n {
                1..=4 => Some((PROCD_NOT_ACCEPTED_INHERIT_PENDING, n)),
                _ => None,
            },
            |wait| {
                // The epoch advances on every refusal, so no retry may sleep.
                assert_eq!(wait, RefusalWait::Retry);
            },
        );
        assert_eq!(result, Ok(5));
    }

    #[test]
    fn backoff_yields_first_then_doubles_to_the_cap_and_is_clamped_to_the_deadline() {
        let deadline = AbsoluteDeadline::after(0, 5_000 * MS);
        let steps: alloc::vec::Vec<_> =
            (0..8).map(|n| refusal_wait(&deadline, 0, n, false).unwrap()).collect();
        assert_eq!(
            steps,
            [
                RefusalWait::Retry,
                RefusalWait::Retry,
                RefusalWait::SleepMs(1),
                RefusalWait::SleepMs(2),
                RefusalWait::SleepMs(4),
                RefusalWait::SleepMs(8),
                RefusalWait::SleepMs(8),
                RefusalWait::SleepMs(8),
            ]
        );
        // A sleep never outlasts the remaining budget; an ended budget is terminal.
        assert_eq!(
            refusal_wait(&deadline, 5_000 * MS - 3 * MS, 7, false),
            Ok(RefusalWait::SleepMs(3))
        );
        assert_eq!(refusal_wait(&deadline, 5_000 * MS, 7, false), Err(DeadlineExpired));
    }
}
