//! TCP abortive-close (RST/timeout) tracking and established-timeout policy.
//!
//! - **Owner:** `netd` tracks per-shard `TcpTermination` state because smoltcp collapses RST into `Closed`.
//! - **Boundary:** Transitions are observed under the owning shard lock in ingress order.
//! - **Lifecycle:** Inserted on active/passive state changes, consumed once by `SO_ERROR`/send/recv, cleared on close/reuse.
//! - **Concurrency:** Owned per shard (`ShardState::terminations`); tests use a thread-local table.
//! - **Failure:** Graceful closes never report `ECONNRESET`; resets report once.
//! - **Forbidden:** Losing an intermediate abortive transition or reusing stale reset state across sockets.
//! - **Evidence:** `inet_tcp::tests`.

use super::*;

/// Per-connection record of an abortive close. smoltcp reports an RST (and
/// its own retransmission abort) only as `State::Closed`, which is
/// indistinguishable from an orderly close afterwards, so the transition is
/// recorded while the socket is polled inside each `ShardState`.
#[derive(Clone, Copy)]
pub(crate) struct TcpTermination {
    last: tcp::State,
    reset: bool,
}

#[cfg(test)]
pub(crate) fn with_terminations<R>(f: impl FnOnce(&mut HashMap<SocketHandle, TcpTermination>) -> R) -> R {
    thread_local! {
        static TABLE: std::cell::RefCell<HashMap<SocketHandle, TcpTermination>> =
            std::cell::RefCell::new(HashMap::new());
    }
    TABLE.with(|cell| f(&mut cell.borrow_mut()))
}

/// A synchronized connection that lands in `Closed` was aborted (RST or
/// timeout); the graceful paths end in `LastAck`/`TimeWait`/`Closing` first,
/// and `SynSent` failures are classified by `inet_connect_status`.
pub(crate) fn abortive_close(previous: tcp::State, now: tcp::State) -> bool {
    now == tcp::State::Closed
        && matches!(
            previous,
            tcp::State::SynReceived
                | tcp::State::Established
                | tcp::State::FinWait1
                | tcp::State::FinWait2
                | tcp::State::CloseWait
        )
}

pub(crate) fn note_tcp_state(table: &mut HashMap<SocketHandle, TcpTermination>, handle: SocketHandle, now: tcp::State) -> bool {
    let entry = table.entry(handle).or_insert(TcpTermination {
        last: tcp::State::Closed,
        reset: false,
    });
    // A half-open RST returns smoltcp to Listen; an established RST
    // frees a pending slot. Both matter before the next ingress packet.
    let passive_changed = entry.last != now && (now == tcp::State::SynReceived
        || (entry.last == tcp::State::SynReceived && now == tcp::State::Listen)
        || abortive_close(entry.last, now));
    if abortive_close(entry.last, now) {
        entry.reset = true;
    }
    entry.last = now;
    if now == tcp::State::Closed && !entry.reset {
        table.remove(&handle);
    }
    passive_changed
}

/// Record all transitions, including resets. Ordinary data needs no listener scan.
pub(crate) fn observe_tcp_states_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    sockets: &SocketSet<'_>,
) -> bool {
    let mut consumed = false;
    for (handle, socket) in sockets.iter() {
        if let smoltcp::socket::Socket::Tcp(tcp) = socket {
            consumed |= note_tcp_state(table, handle, tcp.state());
        }
    }
    consumed
}

#[cfg(test)]
pub(crate) fn observe_tcp_states(sockets: &SocketSet<'_>) {
    with_terminations(|table| observe_tcp_states_in(table, sockets));
}

pub(crate) fn forget_tcp_termination_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    handle: SocketHandle,
) {
    table.remove(&handle);
}

#[cfg(test)]
pub(crate) fn forget_tcp_termination(handle: SocketHandle) {
    with_terminations(|table| forget_tcp_termination_in(table, handle));
}

/// Reports (without consuming) that a reset is pending for this socket.
pub(crate) fn tcp_reset_pending_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    socket: &tcp::Socket,
    handle: SocketHandle,
) -> bool {
    note_tcp_state(table, handle, socket.state());
    table.get(&handle).is_some_and(|entry| entry.reset)
}

#[cfg(test)]
pub(crate) fn tcp_reset_pending(socket: &tcp::Socket, handle: SocketHandle) -> bool {
    with_terminations(|table| tcp_reset_pending_in(table, socket, handle))
}

/// Consumes the pending reset, like Linux clearing `sk_err` once reported.
pub(crate) fn take_tcp_reset_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    socket: &tcp::Socket,
    handle: SocketHandle,
) -> bool {
    note_tcp_state(table, handle, socket.state());
    match table.get_mut(&handle) {
        Some(entry) if entry.reset => {
            entry.reset = false;
            table.remove(&handle);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
pub(crate) fn take_tcp_reset(socket: &tcp::Socket, handle: SocketHandle) -> bool {
    with_terminations(|table| take_tcp_reset_in(table, socket, handle))
}

/// `SO_ERROR` for an established-then-reset TCP socket: `ECONNRESET` once.
pub(crate) fn take_tcp_socket_error(state: &mut NetState, token: u64) -> i32 {
    let Some(InetTransport::Tcp(handle)) = state.inet_sockets.get(&token).map(|s| s.transport)
    else {
        return 0;
    };
    let NetState { inet, terminations, inet_sockets, .. } = state;
    let Some(stack) = inet.as_mut() else {
        return 0;
    };
    let socket = stack.sockets.get::<tcp::Socket>(handle);
    if take_tcp_reset_in(terminations, socket, handle) {
        inet_sockets.mark_dirty(token);
        libc::ECONNRESET
    } else {
        0
    }
}

/// The 10 s connect budget is smoltcp's socket timeout, which keeps applying to
/// the established connection (abort when the peer stays silent with data
/// queued). Once the handshake completed, raise it to the Linux
/// `tcp_retries2` horizon so a transient stall does not reset the stream.
pub(crate) fn settle_established_timeout(socket: &mut tcp::Socket) {
    let established = smoltcp::time::Duration::from_secs(INET_ESTABLISHED_TIMEOUT.as_secs());
    if socket.may_send() && socket.timeout().is_some_and(|t| t < established) {
        socket.set_timeout(Some(established));
    }
}

