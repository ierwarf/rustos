//! Socket readiness queries: single, batch and blocking wait.

use super::*;

const QUERY_BYTES: usize = size_of::<NetdPollQueryWire>();
const RESULT_BYTES: usize = size_of::<NetdPollResultWire>();
const NO_SHARD: u8 = u8::MAX;
const END_OF_BUCKET: u16 = u16::MAX;
const _: () = assert!(NETD_POLL_BATCH_MAX < END_OF_BUCKET as usize && sharding::MAX_SHARDS < NO_SHARD as usize);

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let b = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let b = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn query_token(query: &[u8]) -> u64 {
    read_u64_le(query, 0).unwrap_or(0)
}

/// `NETD_IPC_OP_POLL_BATCH`: evaluate every requested socket grouped by owning
/// shard and settle readiness generations once per shard before emitting them.
/// A socket that cannot be evaluated reports its own errno, not its neighbours'.
pub(super) fn handle_poll_batch(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_poll_batch_in(global_cluster(), request, response)
}

pub(super) fn handle_poll_batch_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let len = request.payload_len as usize;
    let count = len / QUERY_BYTES;
    if len == 0
        || len > request.payload.len()
        || len % QUERY_BYTES != 0
        || count > NETD_POLL_BATCH_MAX
        || count * RESULT_BYTES > response.payload.len()
    {
        return libc::EINVAL;
    }
    let payload = &request.payload[..len];
    for bytes in payload.chunks_exact(QUERY_BYTES) {
        let socket_token = query_token(bytes);
        let Some(reserved0) = read_u32_le(bytes, 12) else {
            return libc::EINVAL;
        };
        if socket_token == 0 || reserved0 != 0 {
            return libc::EINVAL;
        }
    }
    let result_bytes = count * RESULT_BYTES;
    let results = &mut response.payload[..result_bytes];
    if cluster.shard_count() == 1 {
        evaluate_poll_batch(&mut cluster.lock_shard(0), payload, results);
    } else {
        evaluate_poll_batch_sharded(cluster, payload, results);
    }
    response.value = count as u64;
    response.payload_len = result_bytes as u32;
    0
}

fn bucket_indices(first: u16, next: &[u16]) -> impl Iterator<Item = usize> + '_ {
    std::iter::successors((first != END_OF_BUCKET).then_some(usize::from(first)), |&i| {
        let link = next[i];
        (link != END_OF_BUCKET).then_some(usize::from(link))
    })
}

fn evaluate_poll_batch_sharded(cluster: &ShardCluster, queries: &[u8], results: &mut [u8]) {
    let query_iter = queries.chunks_exact(QUERY_BYTES);
    let mut shard_ids = [NO_SHARD; NETD_POLL_BATCH_MAX];
    cluster.directory.visit_locations(query_iter.clone().map(query_token), |index, location| {
        shard_ids[index] = location.map_or(NO_SHARD, |loc| loc.shard_id() as u8);
    });
    // Some host fixtures populate Shard 0 directly without a directory entry.
    #[cfg(test)]
    for (query, shard) in query_iter.clone().zip(shard_ids.iter_mut()) {
        if *shard == NO_SHARD {
            *shard = cluster.locate_socket(query_token(query)).map_or(NO_SHARD, |loc| loc.shard_id() as u8);
        }
    }

    // Each bucket holds original wire indices without allocating. Prepending
    // in reverse preserves request order (including duplicate socket tokens)
    // within each shard. We never take a shard lock inside the directory read.
    let mut heads = [END_OF_BUCKET; sharding::MAX_SHARDS];
    let mut next = [END_OF_BUCKET; NETD_POLL_BATCH_MAX];
    for (i, &shard) in shard_ids[..query_iter.len()].iter().enumerate().rev() {
        if shard != NO_SHARD {
            let head = &mut heads[usize::from(shard)];
            next[i] = *head;
            *head = i as u16;
            continue;
        }
        let slot = &mut results[i * RESULT_BYTES..(i + 1) * RESULT_BYTES];
        slot[..12].fill(0);
        slot[12..].copy_from_slice(&libc::EBADF.to_le_bytes());
    }
    for (shard_id, head) in heads.into_iter().enumerate() {
        if head == END_OF_BUCKET {
            continue;
        }
        let mut state = cluster.lock_shard(shard_id);
        let mut effects = PollEffects::default();
        for index in bucket_indices(head, &next) {
            let query = &queries[index * QUERY_BYTES..(index + 1) * QUERY_BYTES];
            let token = query_token(query);
            let events = read_u32_le(query, 8).unwrap_or(0);
            let (revents, status) = match query_revents(&mut state, token, events, &mut effects) {
                Ok(revents) => (revents, 0),
                Err(errno) => (0, errno),
            };
            let slot = &mut results[index * RESULT_BYTES..(index + 1) * RESULT_BYTES];
            slot[8..12].copy_from_slice(&revents.to_le_bytes());
            slot[12..].copy_from_slice(&status.to_le_bytes());
        }
        effects.settle(&mut state);
        for index in bucket_indices(head, &next) {
            let slot = &mut results[index * RESULT_BYTES..(index + 1) * RESULT_BYTES];
            let generation = if slot[12..] == [0; 4] {
                let token = query_token(&queries[index * QUERY_BYTES..]);
                state.observed_readiness_generation(token)
            } else {
                0
            };
            slot[..8].copy_from_slice(&generation.to_le_bytes());
        }
    }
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
        effects.stack_work |= socket.listening || state.inet.is_none();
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
        let token = query_token(query);
        let events = read_u32_le(query, 8).unwrap_or(0);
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
        let token = query_token(query);
        let generation = if result[12..] == [0; 4] { state.observed_readiness_generation(token) } else { 0 };
        result[..8].copy_from_slice(&generation.to_le_bytes());
    }
}

pub(super) fn handle_poll_socket(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_poll_socket_in(global_cluster(), request, response)
}

pub(super) fn handle_poll_socket_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    match poll_compact_one_in(cluster, request.socket_token, request.arg1 as u32) {
        Ok((revents, generation)) => {
            response.value = revents as u64;
            response.payload[..8].copy_from_slice(&generation.to_le_bytes());
            response.payload_len = 8;
            0
        }
        Err(errno) => errno,
    }
}

pub(super) fn poll_compact_one(socket_token: u64, events: u32) -> Result<(u32, u64), i32> {
    poll_compact_one_in(global_cluster(), socket_token, events)
}

pub(super) fn poll_compact_one_in(
    cluster: &ShardCluster,
    socket_token: u64,
    events: u32,
) -> Result<(u32, u64), i32> {
    let Some(loc) = cluster.locate_socket(socket_token) else {
        return Err(libc::EBADF);
    };
    let mut state = cluster.lock_shard(loc.shard_id());
    let mut effects = PollEffects::default();
    let outcome = query_revents(&mut state, socket_token, events, &mut effects);
    effects.settle(&mut state);
    match outcome {
        Ok(revents) => {
            let generation = state.observed_readiness_generation(socket_token);
            Ok((revents, generation))
        }
        Err(errno) => Err(errno),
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
