//! TCP send, receive, `MSG_WAITALL`, stream-ring handoff, and readiness evaluation.
//!
//! - **Owner:** `netd` owns TCP data-path fencing, pending-RX draining, and readiness levels.
//! - **Boundary:** Request flags, lengths, and ring handoff flags are untrusted.
//! - **Lifecycle:** Fence/drain stream rings before direct smoltcp I/O; re-attach only after drain.
//! - **Concurrency:** Runs under the owning shard lock; marks socket dirty whenever ring/queue transitions.
//! - **Failure:** Explicit errno (`EPIPE`/`ECONNRESET`/`EAGAIN`/`ENODEV`); peek never consumes bytes.
//! - **Forbidden:** Skipping ring fence/drain on non-handoff recv or reporting EOF before pending reset.
//! - **Evidence:** `inet_tcp::tests`.

use super::*;

pub(crate) fn handle_inet_send_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    bytes: &[u8],
    response: &mut NetdIpcResponse,
) -> i32 {
    let flags = request_msg_flags(request);
    // MSG_MORE is a coalescing hint; Nagle already coalesces.
    if flags & !((libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE) as u64) != 0 {
        return libc::EOPNOTSUPP;
    }
    if bytes.is_empty() {
        response.value = 0;
        return 0;
    }
    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else { return libc::EOPNOTSUPP; };
    let options = inet.options;
    if let Err(errno) = state.inet_stack() { return errno; }
    let NetState { inet, stream_tx, inet_sockets, terminations, .. } = state;
    let Some(stack) = inet.as_mut() else { return libc::ENODEV; };
    let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
    let could_send_before = stream_tx.immediate_tx_allowed(request.socket_token, socket);
    if let Err(errno) = stream_tx.fence(request.socket_token, socket) {
        inet_sockets.mark_dirty(request.socket_token);
        return errno;
    }
    if !could_send_before && stream_tx.immediate_tx_allowed(request.socket_token, socket) {
        inet_sockets.mark_dirty(request.socket_token);
    }
    if socket.can_send() {
        match socket.send_slice(bytes) {
            Ok(sent) => {
                response.value = sent as u64;
                // The segments leave on the stack owner's next turn, which the
                // guard drop owes because this request mutated state.
                stream_tx.after_send(request.socket_token, socket, tcp_handle, &options, sent, terminations);
                if !socket.can_send() || stream_tx.contains(request.socket_token) {
                    inet_sockets.mark_dirty(request.socket_token);
                }
                return 0;
            }
            Err(_) => return libc::EPIPE,
        }
    }
    stream_tx.after_send(request.socket_token, socket, tcp_handle, &options, 0, terminations);
    if stream_tx.contains(request.socket_token) {
        inet_sockets.mark_dirty(request.socket_token);
    }
    if !socket.may_send() {
        // A reset not yet reported surfaces as the socket error first.
        if take_tcp_reset_in(terminations, socket, tcp_handle) {
            inet_sockets.mark_dirty(request.socket_token);
            return libc::ECONNRESET;
        }
        libc::EPIPE
    } else {
        libc::EAGAIN
    }
}

pub(crate) fn handle_inet_recv_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    handle_inet_recv_with_wake(state, request, response).0
}

pub(crate) fn handle_inet_recv_with_wake(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> (i32, bool) {
    // RECVMSG carries its length in `payload_len` (arg2 holds the msg flags)
    // and expects the reply to start with the recvmsg envelope header.
    let recvmsg = request.op == SYSCALL_OFFLOAD_OP_LINUX_RECVMSG;
    let (requested, data_start) = if recvmsg {
        (request.payload_len as usize, NETD_RECVMSG_PAYLOAD_HEADER_SIZE)
    } else {
        (usize::try_from(request.arg2).unwrap_or(usize::MAX), 0)
    };
    let limit = requested.min(response.payload.len() - data_start);
    if limit == 0 {
        response.value = 0;
        response.payload_len = data_start as u32;
        response.payload[..data_start].fill(0);
        return (0, false);
    }
    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
        return (libc::EBADF, false);
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else { return (libc::EOPNOTSUPP, false); };
    let options = inet.options;
    if let Err(errno) = state.inet_stack() { return (errno, false); }
    let NetState { inet, stream_tx, inet_sockets, terminations, .. } = state;
    let Some(stack) = inet.as_mut() else { return (libc::ENODEV, false); };
    let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
    let ring_handoff = request.flags & rustos_user_abi::syscall::NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF != 0;
    if ring_handoff && stream_tx.accepts_rx_handoff(request.socket_token) {
        response.reserved1 |= rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF;
        return (0, false);
    }
    if stream_tx.contains(request.socket_token) {
        // A non-handoff recv (such as MSG_WAITALL or SO_RCVTIMEO) or a reset/
        // retired ring must fence and drain any bytes already in rx_ring in
        // FIFO order before reading smoltcp so ring bytes are never leapfrogged
        // or trapped behind a blocking wait.
        if let Err(errno) = stream_tx.retire_and_drain(request.socket_token, socket) {
            return (errno, false);
        }
        inet_sockets.mark_dirty(request.socket_token);
    }
    let flags = request_msg_flags(request);
    let waitall = flags & libc::MSG_WAITALL as u64 != 0;
    let pending_len = stream_tx.pending_rx_len(request.socket_token);
    if pending_len > 0 || socket.can_recv() {
        if tcp_waitall_must_wait_with_prefix(flags, request.status_flags, socket, pending_len, limit)
        {
            return (libc::EAGAIN, false);
        }
        // MSG_PEEK must leave the bytes queued; consuming them would corrupt
        // the stream for liveness probes such as `recv(fd, &b, 1, MSG_PEEK)`.
        let peek = flags & libc::MSG_PEEK as u64 != 0;
        let before_queue = socket.recv_queue();
        let cap = socket.recv_capacity();
        let before_free = cap.saturating_sub(before_queue);
        let dest = &mut response.payload[data_start..data_start + limit];
        let from_pending = if peek {
            stream_tx.peek_pending_rx(request.socket_token, dest)
        } else {
            stream_tx.take_pending_rx(request.socket_token, dest)
        };
        let (from_socket, socket_err) = if from_pending < limit && socket.can_recv() {
            let tail_dest = &mut dest[from_pending..];
            let outcome = if peek {
                socket.peek_slice(tail_dest)
            } else {
                socket.recv_slice(tail_dest)
            };
            match outcome {
                Ok(n) => (n, None),
                Err(_) => (0, Some(libc::ECONNRESET)),
            }
        } else {
            (0, None)
        };
        if from_pending == 0 {
            if let Some(errno) = socket_err {
                return (errno, false);
            }
        }
        let read = from_pending + from_socket;
        response.value = read as u64;
        response.payload_len = (data_start + read) as u32;
        response.payload[..data_start].fill(0);
        if recvmsg {
            response.payload[0..4].copy_from_slice(&(read as u32).to_ne_bytes());
        }
        let after_queue = socket.recv_queue();
        let after_free = cap.saturating_sub(after_queue);
        // A local drain can change readiness without any packet I/O.
        // Record it before the next ingress can make the socket readable again.
        // Draining opens the receive window; wake the owner only when the
        // freed window could trigger an immediate smoltcp window update.
        let drained = !peek && !socket.can_recv() && stream_tx.pending_rx_len(request.socket_token) == 0;
        let wake = !peek
            && from_socket > 0
            && (before_queue > cap / 3 || after_free >= 2 * before_free.max(1));
        if !peek && !waitall {
            stream_tx.try_attach(request.socket_token, socket, tcp_handle, &options, terminations);
        }
        if drained || from_pending > 0 || stream_tx.contains(request.socket_token) {
            inet_sockets.mark_dirty(request.socket_token);
        }
        return (0, wake);
    }
    if !socket.may_recv() {
        if take_tcp_reset_in(terminations, socket, tcp_handle) {
            inet_sockets.mark_dirty(request.socket_token);
            return (libc::ECONNRESET, false);
        }
        response.value = 0;
        response.payload_len = data_start as u32;
        response.payload[..data_start].fill(0);
        (0, false)
    } else {
        if !waitall {
            stream_tx.try_attach(request.socket_token, socket, tcp_handle, &options, terminations);
        }
        if stream_tx.contains(request.socket_token) {
            inet_sockets.mark_dirty(request.socket_token);
        }
        if ring_handoff && stream_tx.accepts_rx_handoff(request.socket_token) {
            // The IPC caller must join the ring wait, not park a worker on
            // smoltcp after the receive queue has moved to the ring.
            response.reserved1 |= rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF;
            return (0, false);
        }
        (libc::EAGAIN, false)
    }
}

/// Linux `tcp_recvmsg` with `MSG_WAITALL` on a blocking socket does not return
/// until `len` bytes are copied (or EOF, error, shutdown, signal). A short read
/// here would hand a protocol that relies on it a truncated header. The
/// request is retried by the blocking worker until the queue holds the whole
/// request (capped at what the receive buffer can ever hold); a peer FIN
/// (CloseWait and later) releases whatever is queued, like Linux's EOF.
/// `MSG_DONTWAIT` and `O_NONBLOCK` keep the immediate partial-read behaviour.
pub(crate) fn tcp_waitall_must_wait(
    msg_flags: u64,
    status_flags: u64,
    socket: &tcp::Socket,
    limit: usize,
) -> bool {
    tcp_waitall_must_wait_with_prefix(msg_flags, status_flags, socket, 0, limit)
}

pub(crate) fn tcp_waitall_must_wait_with_prefix(
    msg_flags: u64,
    status_flags: u64,
    socket: &tcp::Socket,
    pending_prefix: usize,
    limit: usize,
) -> bool {
    if msg_flags & libc::MSG_WAITALL as u64 == 0
        || msg_flags & libc::MSG_DONTWAIT as u64 != 0
        || status_flags & linux_abi::O_NONBLOCK != 0
        // `may_recv` stays true while bytes are queued after the FIN, so the
        // end of the stream is read from the connection state instead.
        || tcp_receive_closed(socket)
        || socket.state() == tcp::State::Closed
    {
        return false;
    }
    let total_avail = pending_prefix.saturating_add(socket.recv_queue());
    let total_cap = pending_prefix.saturating_add(socket.recv_capacity());
    total_avail < limit.min(total_cap)
}

/// The peer's FIN has been received: reads return EOF, so the socket is both
/// readable and `POLLRDHUP`.
pub(crate) fn tcp_receive_closed(socket: &tcp::Socket) -> bool {
    matches!(
        socket.state(),
        tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait
    )
}

/// Readiness of one AF_INET socket with the stack held stable. Records any
/// affected source for the caller's single readiness-generation settlement;
/// IPC poll replies settle before exposing that generation.
pub(crate) fn inet_socket_revents(state: &mut NetState, token: u64, requested: u32) -> Result<u32, i32> {
    let inet = state.inet_sockets.get(&token).ok_or(libc::EBADF)?;
    let transport = inet.transport;
    if transport.is_datagram() {
        return inet_datagram::revents(state, token, requested);
    }
    if inet.listening {
        replenish_tcp_listener_in_state(state, token);
        let stack = state.inet.as_ref().ok_or(libc::ENODEV)?;
        let listener = &stack.listeners[&token];
        let accept_ready = listener.handles.iter().any(|&h| {
            let s = stack.sockets.get::<tcp::Socket>(h);
            matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
        });
        let mut revents = 0_u32;
        if requested & linux_abi::POLLIN as u32 != 0 && accept_ready {
            revents |= linux_abi::POLLIN as u32;
        }
        return Ok(revents);
    }
    let InetTransport::Tcp(tcp_handle) = transport else { unreachable!() };
    state.inet_stack()?;
    let rx_stream_ready =
        requested & linux_abi::POLLIN as u32 != 0 && state.stream_tx.rx_has_data_or_eof(token);
    let attached = state.stream_tx.contains(token);
    let Some(stack) = state.inet.as_mut() else { return Err(libc::ENODEV); };
    let socket = stack.sockets.get::<tcp::Socket>(tcp_handle);
    let writable = requested & linux_abi::POLLOUT as u32 != 0
        && socket.may_send() && state.stream_tx.tx_has_space(token, socket);
    let rx_closed = tcp_receive_closed(socket);
    let mut revents = 0_u32;
    if requested & linux_abi::POLLIN as u32 != 0
        && (socket.can_recv() || rx_closed || rx_stream_ready)
    {
        revents |= linux_abi::POLLIN as u32;
    }
    if writable {
        revents |= linux_abi::POLLOUT as u32;
    }
    if requested & linux_abi::POLLRDHUP as u32 != 0 && rx_closed {
        revents |= linux_abi::POLLRDHUP as u32;
    }
    if tcp_reset_pending_in(&mut state.terminations, socket, tcp_handle) {
        revents |= linux_abi::POLLERR as u32;
    }
    if !socket.is_open() {
        revents |= linux_abi::POLLHUP as u32;
    }
    if attached && (requested & linux_abi::POLLOUT as u32 != 0
        || requested & linux_abi::POLLIN as u32 != 0 && revents & linux_abi::POLLIN as u32 == 0
        // Ring 0 moves a fused stream's bytes and space without netd, and
        // unfused ring cursor progress must also update the readiness observation.
        || state.stream_tx.is_fused(token)
        || state.observed_ring_progress(token) != Some(state.stream_tx.ring_progress(token)))
    {
        // Kernel RX consumption and TX production can remove readiness
        // without a stack mutation. Record that observation before exposing
        // a wait generation so renewed progress advances it. While this
        // lock is held only the kernel can move ring cursors, and it cannot
        // turn either of these false data levels into a true level.
        state.inet_sockets.mark_dirty(token);
    }
    Ok(revents)
}

