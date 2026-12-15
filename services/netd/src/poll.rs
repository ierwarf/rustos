//! Socket readiness queries: single, batch and blocking wait.

use super::*;

/// `NETD_IPC_OP_POLL_BATCH`: evaluate every requested socket under one state
/// lock and settle readiness generations once before emitting them. A socket
/// that cannot be evaluated reports its own errno, not its neighbours'.
pub(super) fn handle_poll_batch(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    const QUERY: usize = size_of::<NetdPollQueryWire>();
    const RESULT: usize = size_of::<NetdPollResultWire>();
    let len = request.payload_len as usize;
    let count = len / QUERY;
    if len == 0
        || len % QUERY != 0
        || count > NETD_POLL_BATCH_MAX
        || count * RESULT > response.payload.len()
    {
        return libc::EINVAL;
    }
    let payload = &request.payload[..len];
    for bytes in payload.chunks_exact(QUERY) {
        let socket_token = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let reserved0 = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        if socket_token == 0 || reserved0 != 0 {
            return libc::EINVAL;
        }
    }
    let result_bytes = count * RESULT;
    evaluate_poll_batch(&mut lock_net_state(), payload, &mut response.payload[..result_bytes]);
    response.value = count as u64;
    response.payload_len = result_bytes as u32;
    0
}

#[derive(Default)]
struct PollEffects {
    interfaces_refreshed: bool,
    stack_work: bool,
}

impl PollEffects {
    fn settle(self, state: &mut NetStateGuard<'_>) {
        state.record_readiness_changes();
        if !self.stack_work {
            // Reading readiness or settling reply generations doesn't itself
            // produce packet work. In particular a healthy TCP stream poll
            // must not send an empty endpoint notification back to netd.
            // Readiness publications and stream wake claims are unaffected.
            state.suppress_local_work_wake();
        }
    }
}

fn query_revents(state: &mut NetState, token: u64, events: u32, effects: &mut PollEffects) -> Result<u32, i32> {
    if let Some(socket) = state.inet_sockets.get(&token) {
        // Listener replenishment and lazy installation can create work or
        // change the state the stack owner should see. Plain TCP level
        // evaluation does not; settling its established timeout may only push
        // an already scheduled protocol timer later. Datagram staging moves a
        // received packet (or an ICMP error) out of the stack's queue: UDP and
        // ICMP have no window or acknowledgement, so it emits nothing.
        effects.stack_work |= socket.tcp_listener.is_some() || state.inet.is_none();
        inet_socket_revents(state, token, events)
    } else {
        if !effects.interfaces_refreshed {
            effects.interfaces_refreshed = netlink::refresh_for_member(state, token);
            effects.stack_work |= effects.interfaces_refreshed;
        }
        netlink_socket_revents(state, token, events)
    }
}

pub(super) fn evaluate_poll_batch(state: &mut NetStateGuard<'_>, queries: &[u8], results: &mut [u8]) {
    const QUERY: usize = size_of::<NetdPollQueryWire>();
    const RESULT: usize = size_of::<NetdPollResultWire>();
    let mut effects = PollEffects::default();
    for (query, result) in queries.chunks_exact(QUERY).zip(results.chunks_exact_mut(RESULT)) {
        let token = u64::from_le_bytes(query[..8].try_into().unwrap());
        let events = u32::from_le_bytes(query[8..12].try_into().unwrap());
        let (revents, status) = match query_revents(state, token, events, &mut effects) {
            Ok(revents) => (revents, 0),
            Err(errno) => (0, errno),
        };
        result[8..12].copy_from_slice(&revents.to_le_bytes());
        result[12..].copy_from_slice(&status.to_le_bytes());
    }
    // The stack cannot produce new readiness between query and settlement.
    // For shared TCP rings, the kernel can only consume readiness in this
    // interval, and a false level stays false until netd releases the lock.
    effects.settle(state);
    for (query, result) in queries.chunks_exact(QUERY).zip(results.chunks_exact_mut(RESULT)) {
        let token = u64::from_le_bytes(query[..8].try_into().unwrap());
        let generation = if result[12..] == [0; 4] { state.observed_readiness_generation(token) } else { 0 };
        result[..8].copy_from_slice(&generation.to_le_bytes());
    }
}

pub(super) fn handle_poll_socket(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    let mut state = lock_net_state();
    let mut effects = PollEffects::default();
    let outcome = query_revents(&mut state, request.socket_token, request.arg1 as u32, &mut effects);
    effects.settle(&mut state);
    match outcome {
        Ok(revents) => {
            response.value = revents as u64;
            let generation = state.observed_readiness_generation(request.socket_token);
            response.payload[..8].copy_from_slice(&generation.to_le_bytes());
            response.payload_len = 8;
            0
        }
        Err(errno) => errno,
    }
}

pub(super) fn netlink_socket_revents(state: &NetState, token: u64, requested: u32) -> Result<u32, i32> {
    let socket = state.netlink_sockets.get(&token).ok_or(libc::EBADF)?;
    Ok(netlink_socket_revents_for(socket, requested))
}

pub(super) fn netlink_socket_revents_for(socket: &NetlinkSocket, requested: u32) -> u32 {
    let mut revents = 0_u32;
    if requested & linux_abi::POLLIN as u32 != 0 && socket.state.readable() {
        revents |= linux_abi::POLLIN as u32;
    }
    if requested & linux_abi::POLLOUT as u32 != 0 {
        revents |= linux_abi::POLLOUT as u32;
    }
    revents
}

pub(super) fn wait_for_socket_readiness(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    if !inet_socket_exists(request.socket_token) {
        return libc::EBADF;
    }
    // Event-driven: re-evaluate when the state epoch moves, until the caller's
    // own deadline ends the wait (see `run_blocking_request_at`).
    loop {
        if let Err(errno) = request_deadline_remaining_ns(request) {
            return errno;
        }
        let epoch = state_waiter_epoch();
        let status = handle_poll_socket(request, response);
        if status != 0 || response.value != 0 {
            return status;
        }
        if let Err(errno) = wait_state_within_request_deadline(epoch, request, WAIT_FOR_STATE_CHANGE) {
            return errno;
        }
    }
}
