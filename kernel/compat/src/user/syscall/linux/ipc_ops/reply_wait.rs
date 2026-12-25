//! The synchronous reply wait for a `rustos_ipc_call`.
//!
//! - **Owner:** `kernel-compat` owns the caller side of a synchronous call;
//!   the endpoint queue and the wake itself belong to the IPC runtime and the
//!   scheduler.
//! - **Boundary:** the deadline, the handle capacity, and the reply handle all
//!   arrive from an untrusted caller and are bounded before the wait arms.
//! - **Lifecycle:** poll the endpoint, arm the block and the deadline waiter,
//!   re-poll, then block; every exit path disarms the deadline waiter.
//! - **Concurrency:** the post-arm re-poll is the race fix. A reply that lands
//!   between the first take and the block arm must not park the caller.
//! - **Failure:** an expired deadline, a retired caller, or a revoked reply
//!   handle returns an errno rather than parking the task.
//! - **Forbidden:** no wait that can outlive its deadline, and no exit that
//!   leaves a deadline waiter armed.
//! - **Evidence:** `synchronous-ipc-handoff`, `ipc-reply-deadline`.
//!
//! Split out of `ipc_ops.rs` under that file's registered split plan. The wait
//! is a self-contained phase of the call: it neither publishes services nor
//! touches grant state, so it carries none of the anchors the rest of the file
//! does.

use super::*;

/// Polls of the endpoint response queue in one turn of the reply wait.
///
/// The number is the published performance contract, not a local choice, and
/// `PollsPerTurn` in `formal/ipc-reply-deadline/IpcReplyDeadline.tla` is the
/// same one.
const POLLS_PER_WAIT_TURN: u32 = rustos_user_abi::performance::IPC_REPLY_WAIT_POLLS_PER_TURN;

/// A scheduler publication refusal is not an invalid caller argument. Only
/// expiry or loss of the exact Current subject ends its retry authority.
fn reply_arm_retry_admission(expired: bool, exact_caller: bool) -> Result<(), i64> {
    if expired {
        Err(LINUX_ETIMEDOUT)
    } else if !exact_caller {
        Err(LINUX_ESRCH)
    } else {
        Ok(())
    }
}

pub(in crate::user::syscall::linux) fn retry_refused_reply_arm(caller_task_id: u64, deadline_at: crate::arch::rtc::Deadline) -> Result<(), i64> {
    reply_arm_retry_admission(
        reply_deadline_expired(deadline_at),
        multitask::current_task_id() == Some(caller_task_id),
    )?;
    // Scheduler entry services the exact deferred publication that refused
    // this arm. Do not spin under a Current loan or invent another deadline.
    multitask::yield_now();
    Ok(())
}

pub(in crate::user::syscall::linux) fn wait_for_reply_with_deadline(
    reply: KernelReplyHandle,
    handle_capacity: usize,
    deadline_at: Deadline,
) -> Result<(kernel_ipc_runtime::api::EndpointPayload, Vec<KernelTransferredHandle>), i64> {
    let caller_task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
    let mut cycle_mark = phase_mark();
    loop {
        // One turn of this loop polls the response queue exactly twice: once
        // before the block is armed and once after, which is the race fix. A
        // third poll in one turn is a busy-wait, and a busy-wait on this path
        // is invisible in the result -- the caller still gets its reply -- so
        // it is counted and asserted rather than left to a benchmark. Each
        // poll is a reply-object and a message-object acquisition, priced at
        // 3,197 cycles.
        let mut polls = 0_u32;
        // Sample expiry on both sides of the queue take. A reply cannot win
        // if expiry was already visible or becomes visible during the take.
        let expired_before_take = reply_deadline_expired(deadline_at);
        cycle_mark = charge_phase(IpcCallPhase::WaitDeadlineSample, cycle_mark);
        if !rustos_user_abi::deadline::reply_observation_allows_publication(
            expired_before_take,
            false,
        ) {
            cancel_reply_wait(reply, caller_task_id, ReplyCancelReason::DeadlineBeforeArm);
            return Err(LINUX_ETIMEDOUT);
        }
        polls += 1;
        let take = take_endpoint_response_for_wait(reply, handle_capacity);
        cycle_mark = charge_phase(IpcCallPhase::WaitTake, cycle_mark);
        match take {
            Ok(Some(response)) => {
                if !rustos_user_abi::deadline::reply_observation_allows_publication(
                    expired_before_take,
                    reply_deadline_expired(deadline_at),
                ) {
                    diagnostics::note_ready_reply_discarded_at_expiry(reply.raw());
                    disarm_reply_deadline_waiter(caller_task_id);
                    drop_transfer_descriptors(response.1.as_slice());
                    return Err(LINUX_ETIMEDOUT);
                }
                disarm_reply_deadline_waiter(caller_task_id);
                let _ = charge_phase(IpcCallPhase::WaitDisarm, cycle_mark);
                return Ok(response);
            }
            Ok(None) => {}
            Err(errno) => {
                disarm_reply_deadline_waiter(caller_task_id);
                if errno == LINUX_EOVERFLOW {
                    // A byte-only caller cannot own a response descriptor.
                    // Cancel while the reply remains live so the normal
                    // transfer result reaches deferred provider cleanup.
                    cancel_reply_wait(reply, caller_task_id, ReplyCancelReason::TransferCapacity);
                }
                record_ipc_reply_wait_failure(reply, caller_task_id, errno);
                return Err(errno);
            }
        }
        cycle_mark = phase_mark();
        if !multitask::arm_block_current_task_on_reply(reply.raw()) {
            // A previous refused reply wake can still own this slot's
            // publication phase (its retry runs at a scheduler entry), and
            // that refuses every arm until it settles. The request is already
            // enqueued, so cancelling here turned a transient race into a
            // spurious EINVAL for the caller; yield so the publication
            // settles and let the deadline sample at the top bound the retry.
            if let Err(errno) = retry_refused_reply_arm(caller_task_id, deadline_at) {
                let reason = if errno == LINUX_ETIMEDOUT {
                    ReplyCancelReason::DeadlineBeforeArm
                } else {
                    ReplyCancelReason::InvalidArm
                };
                cancel_reply_wait(reply, caller_task_id, reason);
                return Err(errno);
            }
            continue;
        }
        if !arm_reply_deadline_waiter(caller_task_id, deadline_at) {
            let _ = multitask::cancel_block_current_task();
            multitask::yield_now();
            continue;
        }
        cycle_mark = charge_phase(IpcCallPhase::WaitArm, cycle_mark);
        // Re-poll after arming. If the replier completed the response between our
        // first take and arming, the exact reply wake landed before arm_block, so
        // wake_armed would be set but no further wake arrives; re-checking the
        // queue here picks up that response without sleeping.
        let expired_before_take = reply_deadline_expired(deadline_at);
        cycle_mark = charge_phase(IpcCallPhase::WaitDeadlineSample, cycle_mark);
        if !rustos_user_abi::deadline::reply_observation_allows_publication(
            expired_before_take,
            false,
        ) {
            disarm_reply_deadline_waiter(caller_task_id);
            let _ = multitask::wake_task(caller_task_id);
            cancel_reply_wait(reply, caller_task_id, ReplyCancelReason::DeadlineAfterArm);
            return Err(LINUX_ETIMEDOUT);
        }
        polls += 1;
        assert_eq!(
            polls, POLLS_PER_WAIT_TURN,
            "reply wait polled the response queue {polls} times in one turn"
        );
        let take = take_endpoint_response_for_wait(reply, handle_capacity);
        cycle_mark = charge_phase(IpcCallPhase::WaitTake, cycle_mark);
        match take {
            Ok(Some(response)) => {
                if !rustos_user_abi::deadline::reply_observation_allows_publication(
                    expired_before_take,
                    reply_deadline_expired(deadline_at),
                ) {
                    diagnostics::note_ready_reply_discarded_at_expiry(reply.raw());
                    disarm_reply_deadline_waiter(caller_task_id);
                    let _ = multitask::cancel_block_current_task();
                    drop_transfer_descriptors(response.1.as_slice());
                    return Err(LINUX_ETIMEDOUT);
                }
                disarm_reply_deadline_waiter(caller_task_id);
                let _ = multitask::cancel_block_current_task();
                let _ = charge_phase(IpcCallPhase::WaitDisarm, cycle_mark);
                return Ok(response);
            }
            Ok(None) => {}
            Err(errno) => {
                disarm_reply_deadline_waiter(caller_task_id);
                let _ = multitask::cancel_block_current_task();
                if errno == LINUX_EOVERFLOW {
                    // See the pre-arm case: capacity rejection is terminal
                    // for this caller and must retire a prepared reply handle.
                    cancel_reply_wait(reply, caller_task_id, ReplyCancelReason::TransferCapacity);
                }
                record_ipc_reply_wait_failure(reply, caller_task_id, errno);
                return Err(errno);
            }
        }
        if reply_deadline_expired(deadline_at) {
            disarm_reply_deadline_waiter(caller_task_id);
            let _ = multitask::wake_task(caller_task_id);
            cancel_reply_wait(reply, caller_task_id, ReplyCancelReason::DeadlineAfterArm);
            return Err(LINUX_ETIMEDOUT);
        }
        cycle_mark = phase_mark();
        nucleus_core::debug::ipc_tail::record_task_tail_event(
            nucleus_core::debug::ipc_tail::IpcTailEventKind::WaitArm,
            polls as u8,
            caller_task_id as u32,
            reply.raw(),
            deadline_at.as_nanos(),
        );
        let committed = multitask::commit_block_current_task_and_yield();
        cycle_mark = charge_phase(IpcCallPhase::WaitBlocked, cycle_mark);
        match committed {
            Some(true) => {
                nucleus_core::debug::ipc_tail::record_task_tail_event(
                    nucleus_core::debug::ipc_tail::IpcTailEventKind::WaitResume,
                    1,
                    caller_task_id as u32,
                    reply.raw(),
                    polls as u64,
                );
                disarm_reply_deadline_waiter(caller_task_id);
                cycle_mark = charge_phase(IpcCallPhase::WaitDisarm, cycle_mark);
            }
            Some(false) => {
                nucleus_core::debug::ipc_tail::record_task_tail_event(
                    nucleus_core::debug::ipc_tail::IpcTailEventKind::CallerWakeRetry,
                    0,
                    caller_task_id as u32,
                    reply.raw(),
                    polls as u64,
                );
                disarm_reply_deadline_waiter(caller_task_id);
                cycle_mark = charge_phase(IpcCallPhase::WaitDisarm, cycle_mark);
                continue;
            }
            None => {
                disarm_reply_deadline_waiter(caller_task_id);
                cancel_reply_wait(reply, caller_task_id, ReplyCancelReason::InvalidCommit);
                return Err(LINUX_EINVAL);
            }
        }
    }
}

type EndpointWaitResponse = (
    kernel_ipc_runtime::api::EndpointPayload,
    Vec<KernelTransferredHandle>,
);

pub(in crate::user::syscall::linux) fn take_endpoint_response_for_wait(
    reply: KernelReplyHandle,
    handle_capacity: usize,
) -> Result<Option<EndpointWaitResponse>, i64> {
    if kernel_ipc_runtime::api::endpoint::reply_is_known_pending(reply) {
        return Ok(None);
    }
    match kernel_ipc_runtime::api::take_endpoint_response_payload_detailed(reply, handle_capacity) {
        Ok(kernel_ipc_runtime::api::EndpointPayloadTake::Pending) => Ok(None),
        Ok(kernel_ipc_runtime::api::EndpointPayloadTake::Response(response)) => {
            let _ = multitask::release_ipc_priority(reply.raw());
            Ok(Some(response))
        }
        Ok(kernel_ipc_runtime::api::EndpointPayloadTake::Error {
            error,
            discarded_request_handles,
        }) => {
            let _ = multitask::release_ipc_priority(reply.raw());
            drop_transfer_descriptors(discarded_request_handles.as_slice());
            Err(ipc_error_to_linux_errno(error))
        }
        Err(err) => Err(ipc_error_to_linux_errno(err)),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reply_arm_refusal_is_bounded_by_deadline_not_scheduler_turn_count() {
        for _ in 0..4096 {
            assert_eq!(super::reply_arm_retry_admission(false, true), Ok(()));
        }
        assert_eq!(super::reply_arm_retry_admission(true, true), Err(super::LINUX_ETIMEDOUT));
        assert_eq!(super::reply_arm_retry_admission(false, false), Err(super::LINUX_ESRCH));
    }

    /// Witness for the cost invariants in `ipc-reply-deadline`.
    ///
    /// `WaitTurnPollsAtMostTwice` and `TimerArmedOnlyAfterAPoll` are statements
    /// about this function, and TLC checks them against `PollsPerTurn == 2`.
    /// This pins the same number here and pins the shape it describes, so a
    /// third poll or an arm that precedes the first poll fails a test rather
    /// than becoming 3,197 cycles nobody notices.
    ///
    /// The source is split at the test module first: the strings this test
    /// searches for also appear in the test, and counting those would make the
    /// witness pass for the wrong reason.
    #[test]
    fn the_wait_polls_twice_per_turn_and_arms_only_after_the_first_poll() {
        assert_eq!(super::POLLS_PER_WAIT_TURN, 2, "PollsPerTurn in the model");

        let source = include_str!("reply_wait.rs");
        let body = source
            .split("#[cfg(test)]")
            .next()
            .expect("the wait implementation precedes its tests");

        assert_eq!(
            body.matches("take_endpoint_response_for_wait(reply, handle_capacity)")
                .count(),
            2,
            "a turn takes the response queue exactly twice"
        );
        assert_eq!(
            body.matches("polls += 1;").count(),
            2,
            "every take is counted, or the runtime assertion cannot fire"
        );

        let first_poll = body.find("polls += 1;").expect("pre-arm poll");
        let arm = body
            .find("multitask::arm_block_current_task_on_reply(reply.raw())")
            .expect("exact reply arm, shared by ordinary byte and handle RPC waits");
        assert!(!body.contains("multitask::arm_block_current_task()"),
            "a Generic wait cannot be completed by the exact typed reply producer");
        assert!(
            first_poll < arm,
            "the turn polls before it arms: an already completed reply must not \
             pay the arm and disarm pair"
        );

        assert!(!body.contains("MAX_TRANSIENT_ARM_REFUSALS"),
            "scheduler speed is not authority to cancel a live reply");
        let retry = body.find("retry_refused_reply_arm(caller_task_id, deadline_at)")
            .expect("refusal retains the exact original caller and deadline");
        let timer_arm = body.find("if !arm_reply_deadline_waiter(").expect("deadline arm");
        assert!(arm < retry && retry < timer_arm);

        let ceiling = body
            .find("polls, POLLS_PER_WAIT_TURN,")
            .expect("the runtime ceiling assertion");
        assert!(
            arm < ceiling,
            "the ceiling is checked on the post-arm poll, which is the one a \
             busy-wait would repeat"
        );
    }
}

pub(in crate::user::syscall::linux) fn arm_reply_deadline_waiter(task_id: u64, deadline_at: crate::arch::rtc::Deadline) -> bool {
    crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline_at)
}

pub(in crate::user::syscall::linux) fn disarm_reply_deadline_waiter(task_id: u64) {
    crate::arch::rtc::disarm_sleep_waiter(task_id);
}

#[repr(u64)]
#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) enum ReplyCancelReason {
    DeadlineBeforeArm = 1,
    InvalidArm = 2,
    DeadlineAfterArm = 3,
    InvalidCommit = 4,
    TransferCapacity = 5,
    SchedulingCustody = 6,
}

pub(in crate::user::syscall::linux) fn cancel_reply_wait(reply: KernelReplyHandle, caller_task_id: u64, reason: ReplyCancelReason) {
    if matches!(reason, ReplyCancelReason::DeadlineBeforeArm | ReplyCancelReason::DeadlineAfterArm) {
        diagnostics::observe_reply_before_expiry_cancel(reply);
    }
    let result =
        kernel_ipc_runtime::api::cancel_endpoint_call_with_transfers(reply, caller_task_id);
    let mut in_flight = false;
    if let Ok(cancelled) = &result {
        if let Some(custody) = cancelled.scheduling_context {
            assert!(
                multitask::settle_cancelled_ipc_reply_scheduling_context(reply.raw(), custody),
                "cancelled reply returned stale scheduling-context custody"
            );
        } else {
            let _ = multitask::release_ipc_priority(reply.raw());
        }
        drop_transfer_descriptors(cancelled.transfers.as_slice());
        in_flight =
            cancelled.disposition == kernel_ipc_runtime::api::CancelledCallDisposition::InFlight;
        if in_flight {
            diagnostics::note_reply_abandoned_in_flight(reply.raw());
        }
    }
    let status = u64::from(result.is_err());
    let milestone = match reason {
        ReplyCancelReason::DeadlineBeforeArm | ReplyCancelReason::DeadlineAfterArm => {
            "ipc-reply-timeout"
        }
        ReplyCancelReason::InvalidArm
        | ReplyCancelReason::InvalidCommit
        | ReplyCancelReason::TransferCapacity
        | ReplyCancelReason::SchedulingCustody => "ipc-reply-cancelled",
    };
    debug::record_milestone(
        debug::LogCategory::Compat,
        milestone,
        reply.raw(),
        // Bit 0 is the cancellation's own success; bit 1 says the service was
        // already holding the request. Only the second costs a round trip that
        // nobody will accept, so the two must be separable in the record - a
        // run where every cancellation is `in_flight` is a service that cannot
        // catch up, not a caller that is merely impatient.
        ((caller_task_id & 0xffff_ffff) << 32)
            | ((reason as u64) << 2)
            | (u64::from(in_flight) << 1)
            | status,
    );
    ipc_trace!(
        "ipc reply cancellation: reply={} caller={} reason={} cancel={:?}",
        reply.raw(),
        caller_task_id,
        reason as u64,
        result
    );
}

pub(in crate::user::syscall::linux) fn record_ipc_reply_wait_failure(reply: KernelReplyHandle, caller_task_id: u64, errno: i64) {
    debug::record_milestone(
        debug::LogCategory::Compat,
        "ipc-reply-wait-failed",
        reply.raw(),
        ((caller_task_id & 0xffff_ffff) << 32) | (errno.unsigned_abs() & 0xffff_ffff),
    );
}
