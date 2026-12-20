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
        let trace_inline = socket_trace::ENABLED
            && matches!(
                request.op,
                SYSCALL_OFFLOAD_OP_LINUX_SOCKET | SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
            );
        if trace_inline {
            let now = rustos_svc_runtime::syscall::monotonic_nanos();
            socket_trace::begin(
                "create",
                request.deadline_ns.saturating_sub(
                    rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS * 1_000_000,
                ),
                now,
            );
        }
        let status = dispatch_request(request, response, reply_cap);
        if trace_inline {
            socket_trace::stamp("body");
            socket_trace::end(status);
        }
        status
    };
    Some(status)
}

pub(super) struct UdpTxRegion {
    base: *mut u8,
}

// SAFETY: `base` points to netd's process-lifetime sealed memfd mapping; each
// slot is exclusively stamped by kernel compat under `ClaimedUdpTxSlot` until
// netd copies it and publishes `consumed_seq`.
unsafe impl Send for UdpTxRegion {}
unsafe impl Sync for UdpTxRegion {}

static UDP_TX_REGION: OnceLock<Option<UdpTxRegion>> = OnceLock::new();

pub(super) fn init_udp_tx_region() {
    use rustos_user_abi::syscall::{NET_BROKER_OP_REGISTER_TX_BUFFER, NETD_UDP_TX_REGION_BYTES};
    let _ = UDP_TX_REGION.get_or_init(|| {
        crate::packet_provider::alloc_sealed_memfd_mapping(
            c"netd-udp-tx",
            NETD_UDP_TX_REGION_BYTES,
            |fd| stream_tx::broker(NET_BROKER_OP_REGISTER_TX_BUFFER, fd as u64, 0, 0, 0).map(|_| ()),
        )
        .map(|base| UdpTxRegion { base })
    });
}

fn udp_tx_slot_base(slot_idx: usize) -> Option<*const u8> {
    let region = UDP_TX_REGION.get()?.as_ref()?;
    if slot_idx >= rustos_user_abi::syscall::NETD_UDP_TX_SLOTS {
        return None;
    }
    // SAFETY: `slot_idx < NETD_UDP_TX_SLOTS` within the `NETD_UDP_TX_REGION_BYTES` mapping.
    Some(unsafe { region.base.add(slot_idx * rustos_user_abi::syscall::NETD_UDP_TX_SLOT_BYTES) })
}

/// Processes one 16-byte compact request strictly on the receiving thread.
/// Enforces a closed op whitelist, non-zero `budget_ms`, and exact
/// `sender_pid`/`sender_tid` ownership; never hands off to worker or poll queues.
pub(super) fn service_compact_request(
    request: &rustos_user_abi::syscall::NetdCompactRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> rustos_user_abi::syscall::NetdCompactResponse {
    use rustos_user_abi::syscall::{
        NETD_COMPACT_ABI_VERSION, NETD_COMPACT_OP_POLL_ONE, NETD_COMPACT_OP_UDP_TX_SLOT,
        NetdCompactResponse,
    };

    let op = request.op();
    let error = |errno: i32| NetdCompactResponse::new(op, u16::try_from(errno).unwrap_or(libc::EINVAL as u16), 0, 0);
    if sender_pid == 0 || sender_tid == 0 {
        return error(libc::EACCES);
    }
    if request.version() != NETD_COMPACT_ABI_VERSION || request.budget_ms() == 0 {
        return error(libc::EINVAL);
    }
    match op {
        NETD_COMPACT_OP_POLL_ONE => {
            if request.socket_token() == 0 {
                return error(libc::EINVAL);
            }
            match poll_compact_one(request.socket_token(), request.events()) {
                Ok((revents, generation)) => {
                    NetdCompactResponse::new(NETD_COMPACT_OP_POLL_ONE, 0, revents, generation)
                }
                Err(errno) => error(errno),
            }
        }
        NETD_COMPACT_OP_UDP_TX_SLOT => {
            if request.socket_token() == 0 {
                return error(libc::EINVAL);
            }
            let (slot_idx, msg_flags) = request.udp_tx_slot_and_flags();
            let Some(slot_base) = udp_tx_slot_base(usize::from(slot_idx)) else {
                return error(libc::EINVAL);
            };
            service_compact_udp_tx_from_slot(
                slot_base,
                request.socket_token(),
                msg_flags,
                sender_pid,
                sender_tid,
                |addr, data| {
                    inet_datagram::send_compact_udp(
                        request.socket_token(),
                        u64::from(msg_flags),
                        addr,
                        data,
                    )
                },
            )
        }
        _ => error(libc::EINVAL),
    }
}

pub(super) fn service_compact_udp_tx_from_slot(
    slot_base: *const u8,
    socket_token: u64,
    msg_flags: u16,
    sender_pid: u64,
    sender_tid: u64,
    send: impl FnOnce(&[u8], &[u8]) -> Result<usize, i32>,
) -> rustos_user_abi::syscall::NetdCompactResponse {
    use core::sync::atomic::{AtomicU64, Ordering};
    use rustos_user_abi::syscall::{
        NETD_COMPACT_ABI_VERSION, NETD_COMPACT_OP_UDP_TX_SLOT, NETD_UDP_TX_CONSUMED_SEQ_OFFSET,
        NETD_UDP_TX_HEADER_BYTES, NETD_UDP_TX_MAX_ADDR_BYTES, NETD_UDP_TX_MAX_DATA_BYTES,
        NetdCompactResponse, NetdUdpTxSlotHeader,
    };

    let error = |errno: i32| {
        NetdCompactResponse::new(
            NETD_COMPACT_OP_UDP_TX_SLOT,
            u16::try_from(errno).unwrap_or(libc::EINVAL as u16),
            0,
            0,
        )
    };
    // SAFETY: `slot_base` points to a 4 KiB page >= `NETD_UDP_TX_HEADER_BYTES`.
    let hdr = unsafe { core::ptr::read_volatile(slot_base.cast::<NetdUdpTxSlotHeader>()) };
    if hdr.version != u16::from(NETD_COMPACT_ABI_VERSION)
        || hdr.flags != 0
        || hdr.seq == 0
        || hdr.socket_token != socket_token
        || hdr.msg_flags != u32::from(msg_flags)
    {
        return error(libc::EINVAL);
    }
    if hdr.pid != sender_pid || hdr.tid != sender_tid {
        return error(libc::EACCES);
    }
    let addr_len = hdr.addr_len as usize;
    let data_len = hdr.data_len as usize;
    if !matches!(addr_len, 0 | 16 | 28) || data_len > NETD_UDP_TX_MAX_DATA_BYTES {
        return error(libc::EINVAL);
    }
    let mut addr = [0_u8; NETD_UDP_TX_MAX_ADDR_BYTES];
    let mut data = [0_u8; NETD_UDP_TX_MAX_DATA_BYTES];
    // SAFETY: `NETD_UDP_TX_HEADER_BYTES + addr_len + data_len <= 2140 < 4096`.
    unsafe {
        if addr_len != 0 {
            core::ptr::copy_nonoverlapping(
                slot_base.add(NETD_UDP_TX_HEADER_BYTES),
                addr.as_mut_ptr(),
                addr_len,
            );
        }
        if data_len != 0 {
            core::ptr::copy_nonoverlapping(
                slot_base.add(NETD_UDP_TX_HEADER_BYTES + addr_len),
                data.as_mut_ptr(),
                data_len,
            );
        }
        let consumed = &*slot_base
            .add(NETD_UDP_TX_CONSUMED_SEQ_OFFSET)
            .cast::<AtomicU64>();
        // ORDERING: Release marks this staged slot consumed after copying addr/data out.
        consumed.store(hdr.seq, Ordering::Release);
    }
    match send(&addr[..addr_len], &data[..data_len]) {
        Ok(sent) => NetdCompactResponse::new(NETD_COMPACT_OP_UDP_TX_SLOT, 0, sent as u32, 0),
        Err(errno) => error(errno),
    }
}
