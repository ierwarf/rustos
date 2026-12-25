//! Staged `netd` socket syscall dispatch, blocking waits, and deadline policy.
//!
//! - **Owner:** `kernel-compat` owns monotonic reply deadlines, nonblocking
//!   lease policy, local receive wait slices, and stream-break diagnostics.
//! - **Boundary:** Socket offload ops, arguments, timeouts, and `netd` reply
//!   statuses are untrusted and checked before user-copy completion.
//! - **Lifecycle:** Stamp one absolute monotonic deadline before payload copy;
//!   retry `socket()` once on `ENFILE` only after pending closes actually drain.
//! - **Concurrency:** Stream-break and diagnostic counters use `Relaxed`
//!   atomics with power-of-two sampling; no locks are held across `netd` IPC.
//! - **Failure:** Expired reply waits on byte-moving ops return `ETIMEDOUT`
//!   (unknown outcome), never `EAGAIN`; wait loops honour signals and `SO_RCVTIMEO`.
//! - **Forbidden:** Never refresh a request deadline on retry, fabricate
//!   `EAGAIN` after an in-flight timeout, or emit unbounded debugcon lines.
//! - **Evidence:** `netd-deferred-reply/NetdDeferredReply` and `vfs_meta::tests`.

use super::*;

/// Whether `O_NONBLOCK` on the descriptor forbids this operation from waiting.
///
/// `poll` and `connect` are deliberately absent: waiting is the entire point of
/// one, and the other answers a non-blocking caller with `EINPROGRESS` rather
/// than by returning early.
fn socket_op_honours_nonblock(op: u16) -> bool {
    matches!(
        op,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
            | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
    )
}

pub(crate) fn kernel_netd_poll_fd(fd: u64, events: u32, timeout_ms: u64) -> Result<u32, i64> {
    let snapshot = snapshot_socket(fd).ok_or(LINUX_ENOTSOCK)?;
    let outcomes = super::super::vfs_socket::poll_netd_socket_batch(&[(snapshot.token(), events)], timeout_ms)?;
    match outcomes.first() {
        Some(Ok((revents, _))) => Ok(*revents),
        Some(Err(errno)) => Err(*errno),
        None => Ok(0),
    }
}

pub(crate) fn kernel_netd_raw_socket_op(
    op: u16,
    fd: u64,
    args: [u64; 5],
    in_payload: &[u8],
    timeout_ms: Option<u64>,
) -> Result<(i64, Vec<u8>), i64> {
    let mut request: NetdStagedRequest<512> = new_netd_staged_request(op);
    request.arg0 = fd;
    request.arg1 = args[0];
    request.arg2 = args[1];
    request.arg3 = args[2];
    request.arg4 = args[3];
    request.arg5 = args[4];
    let _socket = populate_netd_socket_token(&mut request.header).ok_or(LINUX_ENOTSOCK)?;
    if in_payload.len() > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    if !in_payload.is_empty() {
        request.write_payload(in_payload)?;
    }
    let deadline_class = timeout_ms.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        super::super::ipc_helpers::deadline::netd_timeout_class(op)
    });
    request.deadline_ns = netd_deadline_after_class(deadline_class, timeout_ms);
    let response = match timeout_ms {
        Some(ms) => call_netd_staged_request_with_timeout(&mut request, ms)?,
        None => call_netd_staged_request(&mut request)?,
    };
    let len = usize::try_from(response.payload_len).map_err(|_| LINUX_EINVAL)?;
    if len > response.payload().len() {
        return Err(LINUX_EINVAL);
    }
    Ok((response.value as i64, response.payload()[..len].to_vec()))
}

pub fn syscall_linux_net4(op: u16, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> u64 {
    syscall_linux_net6(op, arg0, arg1, arg2, arg3, 0, 0)
}

pub fn syscall_linux_net6(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> u64 {
    syscall_linux_net6_with_timeout(op, arg0, arg1, arg2, arg3, arg4, arg5, None)
}

/// The same offload with an explicit completion bound.
///
/// Without one every netd call takes the bulk-data rail, 30 seconds, including
/// a receive on a socket the caller opened non-blocking. uiserver's Wayland
/// dispatch reads its client sockets that way, and the instrumented run named
/// the exact call: "phase=wayland step=dispatch elapsed_ms=3165", the
/// compositor watchdog killing the process inside libwayland's per-client
/// dispatch. `V5-WAYLAND-HOL-013` is that block.
///
/// A caller that declared O_NONBLOCK has already accepted `EAGAIN` as an
/// answer, so bounding its receive costs it nothing it did not agree to - but
/// only if the bound reports `EAGAIN`. The first attempt at this let
/// `ETIMEDOUT` reach the caller and the run came back with a 30-second callback
/// gap and two windows, because the whole Wayland dispatch model is built on
/// `EAGAIN` being the ordinary, non-fatal answer on a ready-but-empty socket
/// and treats anything else as a broken client.
///
/// Callers do not have to ask for the bound. Bounding it at the two `read`/
/// `write` call sites left `sendmsg` and `recvmsg` on the bulk rail, and those
/// are the calls libwayland actually makes - it needs the control message for
/// fd passing, so every compositor flush and every client read is a `sendmsg`
/// or a `recvmsg`, never a `sendto` or a `recvfrom`. The run said so directly:
/// "phase=wayland step=callback-flush elapsed_ms=3075", the watchdog killing
/// uiserver inside `wl_display_flush_clients` at t=33.6s, and WayClick took a
/// broken pipe one line later. So the rail is chosen here, once, from the
/// descriptor's own `O_NONBLOCK` - the single place that already knows both
/// the operation and the flags the caller opened the socket with.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the six-argument Linux socket offload plus its completion bound"
)]
pub fn syscall_linux_net6_with_timeout(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    timeout_ms: Option<u64>,
) -> u64 {
    if timeout_ms.is_none() && op == SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        && arg1 == linux_abi::SOL_SOCKET && arg2 == linux_abi::SO_RCVBUF
        && let Some(buffer) = inet_projection(arg0, false, rustos_user_abi::netd_socket_options::Slot::load)
    {
        return linux_result(write_current_sockopt_payload(arg3, arg4, &buffer.to_ne_bytes()).map(|()| 0));
    }
    if timeout_ms.is_none() && op == SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        && let Some(name) = inet_projection(arg0, true, rustos_user_abi::netd_socket_options::Slot::local_v4)
    {
        return linux_result(write_current_sockaddr_payload(arg1, arg2, &name).map(|()| 0));
    }
    if timeout_ms.is_none() && crate::user::syscall::linux::stream_tx::udp::enabled() {
        if let Some(result) = try_udp_receive(op, arg0, arg1, arg2, arg3, arg4, arg5) {
            return linux_result(result);
        }
        if let Some(result) = try_udp_send(op, arg0, arg1, arg2, arg3, arg4, arg5) {
            return linux_result(result);
        }
    }
    if timeout_ms.is_none() && op == SYSCALL_OFFLOAD_OP_LINUX_SENDTO {
        if let Some(result) = try_compact_udp_sendto(arg0, arg1, arg2, arg3, arg4, arg5) {
            return linux_result(result);
        }
    }
    if crate::user::syscall::linux::stream_tx::enabled() && timeout_ms.is_none() {
        match op {
            SYSCALL_OFFLOAD_OP_LINUX_SENDTO
                if arg2 != 0
                    && arg4 == 0
                    && arg5 == 0
                    && arg3
                        & !(linux_abi::MSG_DONTWAIT
                            | linux_abi::MSG_NOSIGNAL
                            | linux_abi::MSG_MORE)
                        == 0 =>
            {
                if let Some(admitted) = try_stream_send(arg0, arg1, arg2, arg3) {
                    return linux_result(admitted);
                }
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
                if arg2 != 0
                    && arg3
                        & !(linux_abi::MSG_DONTWAIT
                            | linux_abi::MSG_NOSIGNAL
                            | linux_abi::MSG_PEEK)
                        == 0 =>
            {
                if let Some(received) = try_stream_recv(arg0, arg1, arg2, arg3, arg4, arg5, None) {
                    return linux_result(received);
                }
            }
            SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
                if arg2
                    & !(linux_abi::MSG_DONTWAIT
                        | linux_abi::MSG_NOSIGNAL
                        | linux_abi::MSG_MORE)
                    == 0 =>
            {
                if let Some(admitted) = try_stream_sendmsg(arg0, arg1, arg2) {
                    return linux_result(admitted);
                }
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
                if arg2
                    & !(linux_abi::MSG_DONTWAIT
                        | linux_abi::MSG_NOSIGNAL
                        | linux_abi::MSG_PEEK)
                    == 0 =>
            {
                if let Some(received) = try_stream_recvmsg(arg0, arg1, arg2, None) {
                    return linux_result(received);
                }
            }
            _ => {}
        }
    }
    let result = syscall_linux_net6_once(op, arg0, arg1, arg2, arg3, arg4, arg5, timeout_ms);
    if result != linux_errno(LINUX_EAGAIN) || timeout_ms.is_some() {
        return result;
    }
    if op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT {
        let blocking_accept = snapshot_socket(arg0)
            .is_some_and(|snapshot| snapshot.status_flags & linux_abi::O_NONBLOCK == 0);
        if !blocking_accept {
            return result;
        }
        return wait_and_retry_local_receive(arg0, || {
            syscall_linux_net6_once(op, arg0, arg1, arg2, arg3, arg4, arg5, None)
        });
    }
    result
}

/// `SO_RCVTIMEO` (`struct timeval`), the only socket option the wait loop
/// reads from netd.
const LINUX_SO_RCVTIMEO: u64 = 20;
/// Longest single readiness wait: bounds how late a signal or a lapsed
/// `SO_RCVTIMEO` is noticed.
const LOCAL_RECEIVE_WAIT_SLICE_MS: u64 = 100;

/// Receive timeout in milliseconds from netd (`None` = wait forever).
fn local_receive_timeout_ms(fd: u64) -> Option<u64> {
    let args = [linux_abi::SOL_SOCKET, LINUX_SO_RCVTIMEO, 0, 0, 0];
    let (_, payload) = kernel_netd_raw_socket_op(SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT, fd, args, &[], Some(500)).ok()?;
    let seconds = i64::from_ne_bytes(payload.get(0..8)?.try_into().ok()?);
    let micros = i64::from_ne_bytes(payload.get(8..16)?.try_into().ok()?);
    let total_us = seconds.checked_mul(1_000_000)?.checked_add(micros)?;
    (total_us > 0).then(|| (total_us as u64).div_ceil(1000))
}

/// A blocking receive on a local (AF_UNIX / AF_NETLINK) socket that found its
/// queue empty: netd answers `EAGAIN`, so the *caller side* of the syscall owns
/// the wait. It parks on netd's deferred local-poll machinery (the same wait
/// `poll`/`epoll` use) in bounded slices and retries the receive, returning
/// `EINTR` on a deliverable signal and `EAGAIN` once `SO_RCVTIMEO` lapses.
fn wait_and_retry_local_receive(fd: u64, mut receive: impl FnMut() -> u64) -> u64 {
    let start = crate::arch::rtc::ticks();
    let timeout_ms = local_receive_timeout_ms(fd);
    let wait_res: LinuxResult<u64> = (|| loop {
        if super::super::poll_epoll::has_unmasked_pending_signal() {
            return Err(LINUX_EINTR);
        }
        let elapsed = crate::arch::rtc::ticks()
            .saturating_sub(start)
            .saturating_mul(1000)
            .saturating_div(crate::arch::rtc::ticks_per_second().max(1));
        let slice = match timeout_ms {
            Some(limit) if elapsed >= limit => return Err(LINUX_EAGAIN),
            Some(limit) => (limit - elapsed).min(LOCAL_RECEIVE_WAIT_SLICE_MS),
            None => LOCAL_RECEIVE_WAIT_SLICE_MS,
        };
        match kernel_netd_poll_fd(fd, linux_abi::POLLIN as u32, slice.max(1)) {
            // Readable, hung up, or the slice lapsed: either way the receive
            // below is the authority.
            Ok(_) | Err(LINUX_ETIMEDOUT) => {}
            Err(errno) => return Err(errno),
        }
        let result = receive();
        if result != linux_errno(LINUX_EAGAIN) {
            return Ok(result);
        }
    })();
    linux_result(wait_res)
}

pub(in crate::user::syscall::linux::service_ops) fn current_fd_allows_write(fd: u64) -> bool {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).is_some_and(|entry| {
            let rights = entry.rights();
            match rights {
                kernel_object::api::HandleRights::Socket(socket_rights) => {
                    socket_rights.contains(kernel_object::api::SocketHandleRights::SEND)
                }
                _ => rights.allows_write(),
            }
        })
    })
    .unwrap_or(false)
}

pub(in crate::user::syscall::linux::service_ops) fn netd_socket_write_bytes(
    snapshot: &SocketSnapshot,
    fd: u64,
    data: &[u8],
) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    let nonblocking = snapshot.status_flags & linux_abi::O_NONBLOCK != 0;
    let timeout = nonblocking.then_some(netd_nonblocking_stream_reply_limit_ms());
    let class = timeout.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        super::super::ipc_helpers::deadline::netd_timeout_class(SYSCALL_OFFLOAD_OP_LINUX_SENDTO)
    });
    let mut operation = [0_u8; 16];
    nucleus_core::util::random::Random::new().fill_bytes(&mut operation);
    let mut request: NetdStagedRequest<512> = new_netd_staged_request(SYSCALL_OFFLOAD_OP_LINUX_SENDTO);
    request.socket_token = snapshot.token();
    request.deadline_ns = netd_deadline_after_class(class, timeout);
    let [
        b0, b1, b2, b3, b4, b5, b6, b7,
        b8, b9, b10, b11, b12, b13, b14, b15,
    ] = operation;
    request.operation_hi = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    request.operation_lo = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    request.arg0 = fd;
    request.status_flags = snapshot.status_flags;
    if request.operation_hi == 0 && request.operation_lo == 0 {
        request.operation_lo = 1;
    }
    let chunk_len = if snapshot.uses_netd_message() {
        let max_dgram = NETD_IPC_PAYLOAD_CAPACITY
            .saturating_sub(rustos_user_abi::syscall::netd_message::HEADER_SIZE);
        let chunk = &data[..data.len().min(max_dgram)];
        let needed = rustos_user_abi::syscall::netd_message::HEADER_SIZE + chunk.len();
        let dst = request.payload_mut(needed)?;
        request.payload_len = rustos_user_abi::syscall::netd_message::encode(
            dst,
            chunk,
            &[],
            0,
            &[],
        )
        .ok_or(LINUX_EMSGSIZE)? as u32;
        chunk.len()
    } else {
        let chunk = &data[..data.len().min(NETD_IPC_PAYLOAD_CAPACITY)];
        request.write_payload(chunk)?;
        chunk.len()
    };
    // A transport `ETIMEDOUT` here is an `Unknown` outcome: netd still runs the
    // queued send, so reporting `EAGAIN` would invite a duplicate send. Only
    // netd's own delivered `EAGAIN` (socket buffer full, nothing accepted) is
    // the retryable refusal.
    let response = if nonblocking {
        call_netd_staged_request_with_timeout(&mut request, netd_nonblocking_stream_reply_limit_ms())?
    } else {
        call_netd_staged_request(&mut request)?
    };
    if response.value > chunk_len as u64 {
        return Err(LINUX_EIO);
    }
    Ok(response.value as usize)
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the six-argument Linux socket offload plus its completion bound"
)]
fn syscall_linux_net6_once(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    timeout_ms: Option<u64>,
) -> u64 {
    let mut request: NetdStagedRequest<512> = new_netd_staged_request(op);
    request.arg0 = arg0;
    request.arg1 = arg1;
    request.arg2 = arg2;
    request.arg3 = arg3;
    request.arg4 = arg4;
    request.arg5 = arg5;
    let socket_snapshot = populate_netd_socket_token(&mut request.header);
    if socket_snapshot.is_none()
        && !matches!(
            op,
            SYSCALL_OFFLOAD_OP_LINUX_SOCKET | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR
        )
    {
        let errno = multitask::with_current_user_process_state(|_, _, state| {
            missing_socket_snapshot_errno(state.handles(), arg0)
        })
        .unwrap_or(LINUX_EBADF);
        return linux_errno(errno);
    }
    let io_flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => arg2,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => arg3,
        _ => 0,
    };
    use rustos_user_abi::syscall::{NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF, NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF};
    if timeout_ms.is_none()
        && crate::user::syscall::linux::stream_tx::enabled()
        && ((op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM && arg2 != 0)
            || op == SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)
        && io_flags & !(linux_abi::MSG_DONTWAIT | linux_abi::MSG_NOSIGNAL | linux_abi::MSG_PEEK) == 0
    {
        request.flags |= NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF;
    }
    let nonblocking_bound = timeout_ms.is_none()
        && socket_op_honours_nonblock(op)
        && (request.status_flags & linux_abi::O_NONBLOCK != 0
            || io_flags & (linux_abi::MSG_DONTWAIT | linux_abi::MSG_ERRQUEUE) != 0);
    // `O_NONBLOCK` bounds how long netd may wait for the *socket*, not how long
    // the reply may take: a send or receive whose reply deadline expires has
    // already been queued and still runs, so the caller cannot learn whether
    // bytes moved. Byte-moving ops therefore get the state-mutation lease, not
    // the interactive rail.
    let creates_socket=matches!(op,SYSCALL_OFFLOAD_OP_LINUX_SOCKET
        | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR | SYSCALL_OFFLOAD_OP_LINUX_ACCEPT);
    let timeout_ms = if creates_socket {
        Some(timeout_ms.unwrap_or(rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS))
    } else if nonblocking_bound {
        // `socket_op_honours_nonblock` admits only byte-moving ops, so the
        // nonblocking rail is always the stream lease.
        debug_assert!(socket_op_moves_stream_bytes(op));
        Some(netd_nonblocking_stream_reply_limit_ms())
    } else {
        timeout_ms
    };
    // The wire deadline is fixed before payload preparation and is shared by
    // the service-side admission and our reply-cap wait. In particular, the
    // nonblocking rail must not enqueue with a fresh 16 ms wait after copying
    // a large control message.
    let deadline_class = timeout_ms.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        super::super::ipc_helpers::deadline::netd_timeout_class(op)
    });
    request.deadline_ns = netd_deadline_after_class(deadline_class, timeout_ms);
    linux_result((|| {
        populate_netd_request_payload(&mut request, socket_snapshot.as_ref())?;
        let call = |request: &mut NetdStagedRequest<512>| match timeout_ms {
            Some(timeout_ms) => call_netd_staged_request_with_timeout(request, timeout_ms),
            None => call_netd_staged_request(request),
        };
        let mut response = match call(&mut request) {
            Ok(response) => response,
            Err(errno)
                if op == SYSCALL_OFFLOAD_OP_LINUX_SOCKET
                    && errno == super::super::local_fd::LINUX_ENFILE
                    && ipc_ops::service_endpoint_epoch(
                        rustos_user_abi::syscall::IPC_SERVICE_NETD,
                    )
                    .is_some_and(super::super::vfs_socket::wait_for_pending_closes_on_enfile) =>
            {
                request.deadline_ns = netd_deadline_after_class(deadline_class, timeout_ms);
                call(&mut request)?
            }
            Err(errno) => return Err(errno),
        };
        if response.reserved1 & NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF != 0 {
            let token = Some(request.socket_token);
            let fast = if op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM {
                try_stream_recv(arg0, arg1, arg2, arg3, arg4, arg5, token)
            } else {
                try_stream_recvmsg(arg0, arg1, arg2, token)
            };
            if let Some(result) = fast {
                return result;
            }
            // The slot may have retired or reset. A handoff moves no data, so
            // retry the original request at most once, without a handoff.
            request.flags &= !NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF;
            response = call(&mut request)?;
        }
        consume_netd_response_payload(&request.header, &response, socket_snapshot.as_ref())?;
        Ok(response.value)
    })())
}

/// Operations whose completion moves bytes across a stream boundary.
///
/// These are exactly the operations for which "did it happen?" has an
/// observable answer that no later call can recover: a send that was accepted
/// cannot be un-accepted, and a receive that dequeued bytes cannot put them
/// back. `connect`, `bind`, `poll` and the option calls are all safely
/// repeatable and are deliberately absent.
pub(in crate::user::syscall::linux::service_ops) const fn socket_op_moves_stream_bytes(op: u16) -> bool {
    matches!(
        op,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
            | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
    )
}

/// Reply-wait bound of a nonblocking netd stream send/receive.
///
/// `O_NONBLOCK` bounds how long netd may wait for the *socket* (netd answers
/// `EAGAIN` itself, with nothing accepted); it does not bound how long the
/// reply may take. An expired reply wait is an `Unknown` outcome and is
/// reported as `ETIMEDOUT`, never `EAGAIN` (`service-concurrency-contract.md`
/// section 3), so the wait uses the state-mutation lease like the blocking path.
pub(in crate::user::syscall::linux::service_ops) const fn netd_nonblocking_stream_reply_limit_ms() -> u64 {
    rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS
}

pub(in crate::user::syscall::linux::service_ops) const STREAM_BREAK_ABANDONED_IN_FLIGHT: u64 = 5;

/// Names a point where this syscall is about to report an outcome that does not
/// match what netd already did to the stream.
///
/// # Why this exists as its own milestone
///
/// Every site that calls this has the same shape: netd has *already* committed
/// the byte movement, and the compat layer then fails on the way back. A stream
/// caller cannot tell that apart from "nothing happened", so it does the only
/// thing a stream caller can do - it retries. A retried send duplicates bytes on
/// the wire; a failed receive drops them. Both land on the peer as a byte stream
/// that no longer parses, and the peer reports it as a protocol error against
/// whatever message straddles the damage. That report names the victim, never
/// the cause, which is why the cause has to name itself here.
///
/// This is a diagnostic, not a repair. The repair is a replay slot keyed by the
/// stream position that `SocketStreamGuard` already maintains, matching the
/// operation-ID replay slot netd keeps for reference mutations. Until that
/// exists, this milestone is the only evidence that distinguishes a corrupted
/// stream from a misbehaving peer.
///
/// # Why the sampling bound is mandatory, not a nicety
///
/// `record_milestone` writes a synchronous debugcon line, and a debugcon line
/// was measured at roughly 335 us fixed plus 11.1 us per byte. Stream breaks
/// arrive in bursts by their nature - a compositor flush loop that retries a
/// rejected write retries it immediately - so an unbounded record here would
/// spend milliseconds of CPU per event inside a socket syscall and convert a
/// data-integrity fault into a hang. `contracts-abi.md` states the same rule
/// for `ipc-reply-timeout`: a high-frequency milestone stays in the bounded
/// in-kernel ring and must not emit a line per occurrence.
///
/// Each class keeps its own counter so a common class cannot mask a rare one,
/// and `arg1` carries the running total for that class, so a suppressed line is
/// still countable from the lines that do appear.
pub(in crate::user::syscall::linux::service_ops) fn record_stream_break_fields(
    class: u64,
    op: u16,
    socket_token: u64,
    detail: usize,
) {
    use core::sync::atomic::{AtomicU64, Ordering};
    // Indexed by class; slot 0 is unused so a class value maps directly.
    static STREAM_BREAKS: [AtomicU64; 6] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    const EARLY_STREAM_BREAK_SAMPLES: u64 = 8;

    let Some(counter) = STREAM_BREAKS.get(class as usize) else {
        return;
    };
    // ORDERING: Relaxed is exact; this counter owns diagnostics only and
    // orders nothing.
    let total = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_STREAM_BREAK_SAMPLES && !total.is_power_of_two() {
        return;
    }
    // arg0=(class, offload op, running total for this class),
    // arg1=(socket token, class-specific detail: accepted bytes or errno).
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "socket-stream-break",
        (class << 48) | (u64::from(op) << 32) | (total & 0xffff_ffff),
        ((socket_token & 0xffff_ffff) << 32) | (detail as u64 & 0xffff_ffff),
    );
}

pub(in crate::user::syscall::linux::service_ops) const NETD_NANOS_PER_MILLI: u64 = 1_000_000;
const NETD_NANOS_PER_SECOND: u64 = 1_000_000_000;

/// The kernel's `CLOCK_MONOTONIC` conversion is the authority for compat
/// deadlines. It deliberately derives both request wire time and retry
/// accounting from the same RTC tick source that arms the reply waiter.
pub(in crate::user::syscall::linux::service_ops) fn netd_monotonic_nanos() -> u64 {
    let now = super::super::process_time::monotonic_timespec();
    u64::try_from(now.tv_sec)
        .unwrap_or(0)
        .saturating_mul(NETD_NANOS_PER_SECOND)
        .saturating_add(u64::try_from(now.tv_nsec).unwrap_or(0))
}

pub(in crate::user::syscall::linux::service_ops) fn netd_deadline_after_class(
    class: ipc_ops::ServiceIpcClass,
    requested_timeout_ms: Option<u64>,
) -> u64 {
    netd_deadline_after_ms(
        netd_monotonic_nanos(),
        requested_timeout_ms.map_or(class.timeout_ms(), |timeout_ms| {
            class.cap_timeout_ms(timeout_ms)
        }),
    )
}

pub(in crate::user::syscall::linux::service_ops) const fn netd_deadline_after_ms(now_ns: u64, timeout_ms: u64) -> u64 {
    now_ns.saturating_add(timeout_ms.saturating_mul(NETD_NANOS_PER_MILLI))
}

pub(in crate::user::syscall::linux::service_ops) fn netd_deadline_remaining_ms(deadline_ns: u64) -> Option<u64> {
    netd_deadline_remaining_ms_at(deadline_ns, netd_monotonic_nanos())
}

pub(in crate::user::syscall::linux::service_ops) const fn netd_deadline_remaining_ms_at(deadline_ns: u64, now_ns: u64) -> Option<u64> {
    if deadline_ns == 0 || now_ns >= deadline_ns {
        return None;
    }
    Some((deadline_ns - now_ns).div_ceil(NETD_NANOS_PER_MILLI))
}
