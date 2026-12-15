//! One dequeued request's validation, admission and terminal reply custody.
//!
//! - **Owner:** `netd` owns admission of every dequeued request.
//! - **Boundary:** Frames, sender identity (`sender_pid`/`sender_tid`) and the commercial envelope are untrusted.
//! - **Lifecycle:** Receive, validate, check sender, clamp deadline once, dispatch, then reply or explicitly defer.
//! - **Concurrency:** Runs on each fixed receiver thread; shared state is reached only through dispatch.
//! - **Failure:** Negative receives own no reply; every nonnegative result reaches one terminal reply or deferral.
//! - **Forbidden:** No dispatch before sender equality, no unvalidated frame, no silent drop of a received request.
//! - **Evidence:** `receive_custody_tests`, `netd-deferred-reply-lifecycle`.
//!
//! Negative receive errors own no reply. Every nonnegative result, including
//! an empty frame, reaches either one terminal reply or explicit deferral.

use super::*;

// The commercial frame is reinterpreted in place inside the NetdIpcRequest
// receive buffer; the receive capacity must be able to hold (and align) it.
const _: () = assert!(
    size_of::<CommercialMaxProtocolRequest>() <= size_of::<NetdIpcRequest>()
        && align_of::<CommercialMaxProtocolRequest>() <= align_of::<NetdIpcRequest>()
);

pub(super) struct ReceivedNetdRequest<'a> {
    pub result: i64,
    pub request: &'a mut NetdIpcRequest,
    pub reply_cap: u64,
    pub sender_pid: u64,
    pub sender_tid: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum ReceiveTurn {
    Retry,
    Deferred,
    Replied { status: i64, poll_after_reply: bool },
}

pub(super) fn service_received_request_with(
    turn: ReceivedNetdRequest<'_>,
    now: impl FnOnce() -> u64,
    dispatch: impl FnOnce(&NetdIpcRequest, &mut NetdIpcResponse, u64) -> Option<i32>,
    reply: impl FnOnce(u64, &NetdIpcResponse) -> i64,
) -> ReceiveTurn {
    let mut response = NetdIpcResponse::default();
    service_received_request_into(turn, &mut response, now, dispatch, reply)
}

pub(super) fn service_received_request_into(
    turn: ReceivedNetdRequest<'_>,
    response: &mut NetdIpcResponse,
    now: impl FnOnce() -> u64,
    dispatch: impl FnOnce(&NetdIpcRequest, &mut NetdIpcResponse, u64) -> Option<i32>,
    reply: impl FnOnce(u64, &NetdIpcResponse) -> i64,
) -> ReceiveTurn {
    let Ok(received) = usize::try_from(turn.result) else {
        return ReceiveTurn::Retry;
    };
    let request = turn.request;
    if received == size_of::<CommercialMaxProtocolRequest>() {
        // SAFETY: the received length equals the commercial frame size and the
        // module-level assertion proves the buffer holds and aligns it.
        let commercial = unsafe {
            &*((request as *const NetdIpcRequest).cast::<CommercialMaxProtocolRequest>())
        };
        if commercial.header.version == COMMERCIAL_MAX_PROTOCOL_ABI_VERSION
            && commercial.header.protocol == COMMERCIAL_MAX_PROTOCOL_NETD
        {
            let status = if commercial.header.subject_pid == turn.sender_pid
                && commercial.header.subject_tid == turn.sender_tid
            {
                reply_commercial_request(turn.reply_cap, commercial)
            } else {
                reply_commercial_error(turn.reply_cap, commercial, libc::EACCES)
            };
            return ReceiveTurn::Replied {
                status,
                poll_after_reply: false,
            };
        }
    }
    response.version = NETD_IPC_ABI_VERSION;
    response.op = request.op;
    response.status = 0;
    response.reserved0 = 0;
    response.reserved1 = 0;
    response.value = 0;
    response.payload_len = 0;
    response.status = match validate_request(received, request) {
        Err(errno) => errno,
        // Kernel maintenance uses (0, live kernel task ID), as attested by
        // IPC_RECV. Unknown/retired senders remain (0,0) and cannot claim it;
        // a user's fabricated header still disagrees with its stamped PID.
        Ok(()) if request.pid != turn.sender_pid || request.tid != turn.sender_tid => libc::EACCES,
        Ok(()) => {
            // Admission stamps the immutable caller deadline once; retries
            // and deferred queues cannot refresh their service-local budget.
            match clamp_request_deadline_at(request, now()) {
                Err(errno) => errno,
                Ok(()) => match dispatch(request, response, turn.reply_cap) {
                    Some(status) => status,
                    None => return ReceiveTurn::Deferred,
                },
            }
        }
    };
    ReceiveTurn::Replied {
        status: reply(turn.reply_cap, response),
        poll_after_reply: true,
    }
}

pub(super) fn dispatch_admitted_request(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> Option<i32> {
    let status = if request.op == NETD_IPC_OP_DVM_SESSION {
        let status = handle_dvm_session(request, request.pid);
        if status != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "netd: DVM session transition rejected status={status} epoch={} action={}",
                request.arg0,
                request.arg1,
            );
        }
        status
    } else if request.op == SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
        && request.arg2 == NETD_POLL_MODE_WAIT
    {
        if inet_socket_exists(request.socket_token) {
            // One inline evaluation first: a socket that is already ready
            // replies here instead of paying a worker handoff. Only a wait
            // that must block moves to the pool, whose loop evaluates again
            // before it parks, so a change racing this check is not lost.
            let status = handle_poll_socket(request, response);
            if status != 0 || response.value != 0 {
                return Some(status);
            }
            match enqueue_blocking_request(*request, reply_cap) {
                Ok(()) => return None,
                Err(errno) => errno,
            }
        } else {
            // ORDERING: a state commit bumps the generation under the state lock
            // before its own waiter pass runs. Sampling before the evaluation
            // lets us detect a commit whose pass found our (not yet queued)
            // waiter missing.
            let generation_before = READINESS_GENERATION.snapshot();
            let status = handle_poll_socket(request, response);
            if status == 0 && response.value == 0 {
                match defer_local_poll_request(*request, reply_cap) {
                    Ok(()) => {
                        // Transfer reply custody first. Use the revision RMW
                        // handshake with the commit's zero-reservation check.
                        if READINESS_GENERATION.after_local_poll_enrolment() != generation_before {
                            // Re-evaluate now: the waiter is queued and its
                            // reply authority is owned by the queue.
                            service_local_poll_waiters();
                        }
                        return None;
                    }
                    Err(errno) => errno,
                }
            } else {
                if status == 0 {
                    response.reserved1 |= NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF;
                }
                status
            }
        }
    } else if is_accounting_request(request) {
        match enqueue_lifecycle_request(*request, reply_cap) {
            Ok(()) => return None,
            Err(errno) => errno,
        }
    } else if is_blocking_request(request) {
        // Blocking send/recv that can complete now (a datagram fits, data is
        // queued) completes inline like its nonblocking twin. Only `EAGAIN`
        // hands the request to a blocking worker, which retries before it
        // waits. CONNECT is excluded: starting it twice is not idempotent.
        if blocking_request_tries_inline(request) {
            let status = dispatch_request(request, response, reply_cap);
            if status != libc::EAGAIN {
                return Some(status);
            }
        }
        match enqueue_blocking_request(*request, reply_cap) {
            Ok(()) => return None,
            Err(errno) => errno,
        }
    } else {
        dispatch_request(request, response, reply_cap)
    };
    Some(status)
}
