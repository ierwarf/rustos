//! Reference mutation (dup/close) operation-id replay log and ACK handling.
//!
//! - **Owner:** `netd` owns the per-`(pid, operation_hi, operation_lo)` replay
//!   ledger and reserved capacity for kernel-originated socket custody releases.
//! - **Boundary:** Validates authenticated IPC sender PID, non-zero 128-bit
//!   operation ID, operation code, and socket token before replay or ACK.
//! - **Lifecycle:** Records initial committed DUP/CLOSE outcomes, replays exact
//!   matches on retry, and retires entries only upon explicit exact ACK/batch.
//! - **Concurrency:** Serialized under the `ref_replay_log()` mutex across
//!   dispatcher worker turns.
//! - **Failure:** Operation aliasing, malformed requests, or unreserved user
//!   table saturation return explicit errno without evicting unresolved custody.
//! - **Forbidden:** Evicting un-acknowledged replay records, accepting zero
//!   operation IDs, or cross-PID alias matches.
//! - **Evidence:** `service-mutation-recovery/ServiceMutationRecovery` and
//!   `netd` `ref_replay_tests`.

use super::*;

#[path = "ref_replay_ack.rs"]
mod ref_replay_ack;
use ref_replay_ack::acknowledge_ref_result_in;

pub(super) fn ref_replay_log() -> &'static Mutex<HashMap<(u64, u64, u64), RefReplayEntry>> {
    static LOG: OnceLock<Mutex<HashMap<(u64, u64, u64), RefReplayEntry>>> = OnceLock::new();
    LOG.get_or_init(|| Mutex::new(HashMap::with_capacity(REF_REPLAY_CAPACITY)))
}

pub(super) fn begin_ref_result(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> Result<RefReplayAction, i32> {
    let mut log = ref_replay_log().lock().map_err(|_| libc::EIO)?;
    begin_ref_result_in(&mut log, request, response)
}

pub(super) fn begin_ref_result_in(
    log: &mut HashMap<(u64, u64, u64), RefReplayEntry>,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> Result<RefReplayAction, i32> {
    let key = NetdRefAckWire {
        operation_hi: request.operation_hi, operation_lo: request.operation_lo,
        op: request.op, socket_token: request.socket_token, ..NetdRefAckWire::default()
    };
    reserve_ref(log, request.pid, &key, |entry| {
        response.value = entry.value;
        response.payload[..entry.release.len()].copy_from_slice(entry.release.as_slice());
        response.payload_len = entry.release.len() as u32;
        response.reserved0 = entry.release.len() as u32;
    })
}

type ReplayLog = HashMap<(u64, u64, u64), RefReplayEntry>;

fn reserve_ref(
    log: &mut ReplayLog, pid: u64, request: &NetdRefAckWire,
    replay: impl FnOnce(&RefReplayEntry),
) -> Result<RefReplayAction, i32> {
    if request.operation_hi == 0 && request.operation_lo == 0 {
        return Err(libc::EINVAL);
    }
    // Receive admission matched this PID to the IPC-stamped sender. Kernel
    // PID zero is a separate namespace: a guessed sequence cannot poison or
    // acknowledge another caller's reference mutation.
    let key = (pid, request.operation_hi, request.operation_lo);
    if let Some(entry) = log.get(&key) {
        if entry.operation_hi != request.operation_hi
            || entry.operation_lo != request.operation_lo
            || entry.op != request.op
            || entry.socket_token != request.socket_token
        {
            return Err(libc::EPROTO);
        }
        if !entry.complete {
            return Err(libc::EBUSY);
        }
        replay(entry);
        return Ok(RefReplayAction::Replay(entry.status));
    }
    let limit = if pid == 0 { REF_REPLAY_CAPACITY }
        else { REF_REPLAY_CAPACITY - REF_REPLAY_KERNEL_RESERVE };
    if log.len() >= limit {
        return Err(libc::ENOSPC);
    }
    log.insert(
        key,
        RefReplayEntry {
            operation_hi: request.operation_hi,
            operation_lo: request.operation_lo,
            op: request.op,
            socket_token: request.socket_token,
            status: libc::EINPROGRESS,
            value: 0,
            release: Vec::new(),
            complete: false,
        },
    );
    Ok(RefReplayAction::Execute)
}

pub(super) fn cancel_uncommitted_close(request: &NetdIpcRequest) {
    cancel_close(ref_replay_log(), (request.pid, request.operation_hi, request.operation_lo));
}

fn cancel_close(replay: &Mutex<ReplayLog>, key: (u64, u64, u64)) {
    let Ok(mut log) = replay.lock() else {
        debug_line("netd: ref replay cancellation lock poisoned");
        return;
    };
    let Some(entry) = log.remove(&key) else {
        debug_line("netd: ref replay close reservation lost");
        std::process::exit(134);
    };
    if entry.complete || entry.op != SYSCALL_OFFLOAD_OP_LINUX_CLOSE {
        debug_line("netd: ref replay close reservation corrupt");
        std::process::exit(134);
    }
}

pub(super) fn complete_ref_result(request: &NetdIpcRequest, response: &NetdIpcResponse, status: i32) {
    let release_len = (response.reserved0 as usize).min(response.payload.len());
    finish_ref(ref_replay_log(), (request.pid, request.operation_hi, request.operation_lo),
        status, response.value, &response.payload[..release_len]);
}

fn finish_ref(
    replay: &Mutex<ReplayLog>, key: (u64, u64, u64), status: i32, value: u64, release: &[u8],
) {
    let Ok(mut log) = replay.lock() else {
        debug_line("netd: ref replay completion lock poisoned");
        std::process::exit(134);
    };
    let Some(entry) = log.get_mut(&key) else {
        debug_line("netd: ref replay reservation lost");
        std::process::exit(134);
    };
    entry.status = status;
    entry.value = value;
    entry.release.clear();
    entry.release.extend_from_slice(release);
    entry.complete = true;
}

pub(super) fn acknowledge_ref_result(request: &NetdIpcRequest) -> i32 {
    // `try_from`, not `as u16`: a high-bit-polluted operand must not alias a
    // real op code.
    let acked_op = u16::try_from(request.arg0).ok().filter(|op| {
        matches!(
            *op,
            SYSCALL_OFFLOAD_OP_LINUX_DUP | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        )
    });
    let Some(op) = acked_op else {
        return libc::EINVAL;
    };
    if request.operation_hi == 0 && request.operation_lo == 0 {
        return libc::EINVAL;
    }
    let Ok(mut log) = ref_replay_log().lock() else {
        return libc::EIO;
    };
    acknowledge_ref_result_in(&mut log, request.pid, &NetdRefAckWire {
        operation_hi: request.operation_hi,
        operation_lo: request.operation_lo,
        socket_token: request.socket_token,
        op,
        ..NetdRefAckWire::default()
    })
}


type RefBatch = smallvec::SmallVec<[NetdRefAckWire; NETD_REF_ACK_BATCH_MAX]>;

fn decode_ref_ack_batch(request: &NetdIpcRequest) -> Result<RefBatch, i32> {
    let count = usize::try_from(request.arg0).map_err(|_| libc::EINVAL)?;
    let maintenance = request.op == NETD_IPC_OP_REF_MAINTENANCE;
    if maintenance && (request.pid != 0 || request.tid == 0
        || request.uid != 0 || request.euid != 0 || request.gid != 0 || request.egid != 0
        || request.arg1 > request.arg0 || request.arg0 - request.arg1 > NETD_REF_CLOSE_MAX as u64)
    {
        return Err(libc::EINVAL);
    }
    if count == 0 || count > NETD_REF_ACK_BATCH_MAX
        || request.payload_len as usize != count * size_of::<NetdRefAckWire>()
        || request.socket_token != 0 || request.operation_hi != 0 || request.operation_lo != 0
        || (!maintenance && request.arg1 != 0) || request.arg2 != 0 || request.arg3 != 0
        || request.arg4 != 0 || request.arg5 != 0 || request.status_flags != 0
    {
        return Err(libc::EINVAL);
    }
    let mut batch = RefBatch::new();
    for bytes in request.payload[..request.payload_len as usize].chunks_exact(size_of::<NetdRefAckWire>()) {
        // SAFETY: exact bounded wire record; every field is an integer and the
        // payload need not be naturally aligned for this copied value.
        let ack = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<NetdRefAckWire>()) };
        if ack.reserved0 != 0 || ack.reserved1 != 0
            || ack.operation_hi == 0 && ack.operation_lo == 0
            || !matches!(ack.op, SYSCALL_OFFLOAD_OP_LINUX_DUP | SYSCALL_OFFLOAD_OP_LINUX_CLOSE)
        {
            return Err(libc::EINVAL);
        }
        // An ACK and a CLOSE must never name the same slot or operation:
        // replaying that frame could otherwise erase its own result first.
        if maintenance && (ack.op != SYSCALL_OFFLOAD_OP_LINUX_CLOSE || ack.socket_token == 0
            || ack.operation_hi == 0 || ack.operation_lo == 0
            || batch.iter().any(|prior| prior.operation_hi != ack.operation_hi
                || prior.operation_lo == ack.operation_lo || prior.socket_token == ack.socket_token))
        {
            return Err(libc::EINVAL);
        }
        batch.push(ack);
    }
    Ok(batch)
}

pub(super) fn acknowledge_ref_batch(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    // Validate the entire envelope before changing the replay log. Per-entry
    // EBUSY/EPROTO remains independent, so one bad neighbour cannot block ACKs.
    let batch = match decode_ref_ack_batch(request) {
        Ok(batch) => batch,
        Err(errno) => return errno,
    };
    let Ok(mut log) = ref_replay_log().lock() else { return libc::EIO; };
    apply_ref_ack_batch(&mut log, request.pid, &batch, response);
    0
}

fn apply_ref_ack_batch(
    log: &mut HashMap<(u64, u64, u64), RefReplayEntry>,
    pid: u64,
    batch: &[NetdRefAckWire],
    response: &mut NetdIpcResponse,
) {
    for (index, ack) in batch.iter().enumerate() {
        let status = acknowledge_ref_result_in(log, pid, ack);
        let start = index * size_of::<i32>();
        response.payload[start..start + size_of::<i32>()].copy_from_slice(&status.to_le_bytes());
    }
    response.value = batch.len() as u64;
    response.payload_len = (batch.len() * size_of::<i32>()) as u32;
    response.reserved0 = 0;
}

/// One stamped kernel call: ACK results observed on earlier turns, then
/// reserve/replay independent CLOSEs. Never hold the log across socket locks,
/// notification delivery, or Job retirement. Expiry stops fresh mutations.
pub(super) fn service_ref_batch(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    service_ref_batch_in(request, response, ref_replay_log(),
        rustos_svc_runtime::syscall::monotonic_nanos,
        |token, remaining| socket_lifecycle::close_token_in(global_cluster(), token, remaining))
}

enum ClosePlan {
    Execute,
    Done(i32),
    Finish(i32, u64),
    Cancel(i32),
}

fn service_ref_batch_in(
    request: &NetdIpcRequest, response: &mut NetdIpcResponse, replay: &Mutex<ReplayLog>,
    mut now: impl FnMut() -> u64, mut close: impl FnMut(u64, &mut u64) -> Result<i32, i32>,
) -> i32 {
    if request.op != NETD_IPC_OP_REF_MAINTENANCE { return libc::EINVAL; }
    let keys = match decode_ref_ack_batch(request) {
        Ok(keys) => keys,
        Err(errno) => return errno,
    };
    let (acks, closes) = keys.split_at(request.arg1 as usize);
    let mut plans = smallvec::SmallVec::<[ClosePlan; NETD_REF_CLOSE_MAX]>::new();
    {
        let Ok(mut log) = replay.lock() else { return libc::EIO };
        // Apply previous ACKs strictly before reserving any new CLOSE so
        // freed replay capacity is immediately visible within this batch.
        if !acks.is_empty() {
            if request_deadline_remaining_ns_at(request, now()).is_err() {
                return libc::ETIMEDOUT;
            }
            apply_ref_ack_batch(&mut log, 0, acks, response);
        }
        for key in closes {
            let outcome = request_deadline_remaining_ns_at(request, now())
                .and_then(|_| reserve_ref(&mut log, 0, key, |_| {}));
            let plan = match outcome {
                Ok(RefReplayAction::Execute) => ClosePlan::Execute,
                Ok(RefReplayAction::Replay(errno)) | Err(errno) => ClosePlan::Done(errno),
            };
            plans.push(plan);
        }
    }
    let mut needs_settle = false;
    let mut executed = 0usize;
    for (index, key) in closes.iter().enumerate() {
        if !matches!(plans[index], ClosePlan::Execute) {
            continue;
        }
        // If an earlier close in this batch consumed the remaining budget,
        // cancel subsequent reserved closes before touching socket/Job state.
        if executed > 0 && request_deadline_remaining_ns_at(request, now()).is_err() {
            plans[index] = ClosePlan::Cancel(libc::ETIMEDOUT);
            needs_settle = true;
            continue;
        }
        executed += 1;
        let mut remaining = 0;
        plans[index] = match close(key.socket_token, &mut remaining) {
            Ok(status) => ClosePlan::Finish(status, remaining),
            // Even an EBADF from an uncommitted broker operation
            // must not be mistaken for a confirmed absent socket.
            Err(_) => ClosePlan::Cancel(libc::EAGAIN),
        };
        needs_settle = true;
    }
    if needs_settle {
        let Ok(mut log) = replay.lock() else {
            debug_line("netd: ref replay completion lock poisoned");
            std::process::exit(134);
        };
        for (key, plan) in closes.iter().zip(plans.iter()) {
            let identity = (0, key.operation_hi, key.operation_lo);
            match *plan {
                ClosePlan::Finish(status, remaining) => {
                    let Some(entry) = log.get_mut(&identity) else {
                        debug_line("netd: ref replay reservation lost");
                        std::process::exit(134);
                    };
                    entry.status = status;
                    entry.value = remaining;
                    entry.release.clear();
                    entry.complete = true;
                }
                ClosePlan::Cancel(_) => {
                    let Some(entry) = log.remove(&identity) else {
                        debug_line("netd: ref replay close reservation lost");
                        std::process::exit(134);
                    };
                    if entry.complete || entry.op != SYSCALL_OFFLOAD_OP_LINUX_CLOSE {
                        debug_line("netd: ref replay close reservation corrupt");
                        std::process::exit(134);
                    }
                }
                ClosePlan::Done(_) | ClosePlan::Execute => {}
            }
        }
    }
    for (index, plan) in plans.iter().enumerate() {
        let status = match *plan {
            ClosePlan::Done(errno) | ClosePlan::Finish(errno, _) | ClosePlan::Cancel(errno) => errno,
            ClosePlan::Execute => unreachable!("all executed plans are settled"),
        };
        let start = (acks.len() + index) * size_of::<i32>();
        response.payload[start..start + 4].copy_from_slice(&status.to_le_bytes());
    }
    response.value = keys.len() as u64;
    response.payload_len = (keys.len() * size_of::<i32>()) as u32;
    response.reserved0 = 0;
    0
}

pub(super) fn reserve_ring_close(key: &NetdRefAckWire) -> Result<RefReplayAction, i32> {
    let mut log = ref_replay_log().lock().map_err(|_| libc::EIO)?;
    reserve_ring_close_in(&mut log, key)
}

pub(super) fn reserve_ring_close_in(
    log: &mut ReplayLog,
    key: &NetdRefAckWire,
) -> Result<RefReplayAction, i32> {
    if key.op != SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        || key.socket_token == 0
        || key.operation_hi == 0
        || key.operation_lo == 0
    {
        return Err(libc::EINVAL);
    }
    reserve_ref(log, 0, key, |_| {})
}

pub(super) fn settle_ring_close(key: &NetdRefAckWire, outcome: Result<(i32, u64), i32>) {
    let Ok(mut log) = ref_replay_log().lock() else {
        debug_line("netd: ref replay completion lock poisoned");
        std::process::exit(134);
    };
    settle_ring_close_in(&mut log, key, outcome);
}

pub(super) fn settle_ring_close_in(
    log: &mut ReplayLog,
    key: &NetdRefAckWire,
    outcome: Result<(i32, u64), i32>,
) {
    let identity = (0, key.operation_hi, key.operation_lo);
    match outcome {
        Ok((status, remaining)) => {
            let Some(entry) = log.get_mut(&identity) else {
                debug_line("netd: ref replay reservation lost");
                std::process::exit(134);
            };
            entry.status = status;
            entry.value = remaining;
            entry.release.clear();
            entry.complete = true;
        }
        Err(_) => {
            let Some(entry) = log.remove(&identity) else {
                debug_line("netd: ref replay close reservation lost");
                std::process::exit(134);
            };
            if entry.complete || entry.op != SYSCALL_OFFLOAD_OP_LINUX_CLOSE {
                debug_line("netd: ref replay close reservation corrupt");
                std::process::exit(134);
            }
        }
    }
}

/// Retires replay entries whose `CQ` completion sequence is strictly behind
/// `cq_head` (wrapping `u64` order), avoiding a second ACK IPC roundtrip.
pub(super) fn retire_ring_closes(
    cq_head: u64,
    pending: &mut VecDeque<(u64, u64, u64, u64)>,
) {
    let ready = pending
        .front()
        .is_some_and(|&(cq_seq, ..)| (cq_head.wrapping_sub(cq_seq) as i64) > 0);
    if !ready {
        return;
    }
    let Ok(mut log) = ref_replay_log().lock() else {
        return;
    };
    retire_ring_closes_in(&mut log, cq_head, pending);
}

pub(super) fn retire_ring_closes_in(
    log: &mut ReplayLog,
    cq_head: u64,
    pending: &mut VecDeque<(u64, u64, u64, u64)>,
) {
    while let Some(&(cq_seq, epoch, operation, socket_token)) = pending.front() {
        if (cq_head.wrapping_sub(cq_seq) as i64) <= 0 {
            break;
        }
        pending.pop_front();
        let identity = (0, epoch, operation);
        let matches_completed = log.get(&identity).is_some_and(|entry| {
            entry.complete
                && entry.op == SYSCALL_OFFLOAD_OP_LINUX_CLOSE
                && entry.socket_token == socket_token
        });
        if matches_completed {
            log.remove(&identity);
        }
    }
}

pub(super) fn handle_dup(request: &NetdIpcRequest) -> i32 {
    handle_dup_in(global_cluster(), request)
}

pub(super) fn handle_dup_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let mut state = cluster.lock_shard(loc.shard_id());
    if let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) {
        return increment_socket_refs(&mut socket.refs);
    }
    let Some(socket) = state.netlink_sockets.get_mut(&request.socket_token) else {
        return libc::EBADF;
    };
    increment_socket_refs(&mut socket.refs)
}

pub(super) fn increment_socket_refs(refs: &mut usize) -> i32 {
    match refs.checked_add(1) {
        Some(next) if *refs != 0 => {
            *refs = next;
            0
        }
        _ => libc::EOVERFLOW,
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    fn ack(operation: u64, token: u64) -> NetdRefAckWire {
        NetdRefAckWire {
            operation_hi: 7, operation_lo: operation, socket_token: token,
            op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE, ..NetdRefAckWire::default()
        }
    }

    fn entry(ack: NetdRefAckWire, complete: bool) -> RefReplayEntry {
        RefReplayEntry {
            operation_hi: ack.operation_hi, operation_lo: ack.operation_lo,
            op: ack.op, socket_token: ack.socket_token, status: 0, value: 0,
            release: Vec::new(), complete,
        }
    }

    #[test]
    fn kernel_and_user_replay_identities_cannot_poison_or_acknowledge_each_other() {
        let mut log = HashMap::new();
        let user = NetdIpcRequest {
            pid: 17, op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE, socket_token: 9,
            operation_hi: 7, operation_lo: 1, ..NetdIpcRequest::default()
        };
        let kernel = NetdIpcRequest { pid: 0, ..user };
        for request in [&user, &kernel] {
            assert!(matches!(begin_ref_result_in(&mut log, request,
                &mut NetdIpcResponse::default()), Ok(RefReplayAction::Execute)));
            log.get_mut(&(request.pid, 7, 1)).unwrap().complete = true;
        }
        assert_eq!(acknowledge_ref_result_in(&mut log, 17, &ack(1, 9)), 0);
        assert!(log.contains_key(&(0, 7, 1)));
        assert!(!log.contains_key(&(17, 7, 1)));
        assert_eq!(acknowledge_ref_result_in(&mut log, 99, &ack(1, 9)), 0);
        assert!(log.contains_key(&(0, 7, 1)));
        assert_eq!(acknowledge_ref_result_in(&mut log, 0, &ack(1, 9)), 0);
        assert!(log.is_empty());
    }

    #[test]
    fn ack_batch_progress_is_independent_and_repeating_a_lost_reply_is_idempotent() {
        let mut log = HashMap::new();
        for (operation, complete) in [(1, true), (2, false), (3, true)] {
            log.insert((0, 7, operation), entry(ack(operation, 9), complete));
        }
        let batch = [ack(1, 9), ack(2, 9), ack(3, 10), ack(4, 9)];
        for _ in 0..2 {
            let mut response = NetdIpcResponse::default();
            apply_ref_ack_batch(&mut log, 0, &batch, &mut response);
            let statuses: Vec<i32> = response.payload[..response.payload_len as usize]
                .chunks_exact(4).map(|bytes| i32::from_le_bytes(bytes.try_into().unwrap())).collect();
            assert_eq!(statuses, [0, libc::EBUSY, libc::EPROTO, 0]);
            assert_eq!(response.value, 4);
            assert_eq!(log.len(), 2);
            assert!(log.contains_key(&(0, 7, 2)) && log.contains_key(&(0, 7, 3)));
        }
    }

    #[test]
    fn ack_batch_rejects_truncated_oversized_and_reserved_operands_before_mutation() {
        let mut request = NetdIpcRequest {
            op: NETD_IPC_OP_REF_ACK_BATCH, arg0: 1,
            payload_len: size_of::<NetdRefAckWire>() as u32, ..NetdIpcRequest::default()
        };
        let mut encoded = ack(1, 9);
        // SAFETY: the exact initialized integer-only C record fits the payload.
        unsafe { core::ptr::write_unaligned(request.payload.as_mut_ptr().cast::<NetdRefAckWire>(), encoded); }
        assert_eq!(decode_ref_ack_batch(&request).unwrap().as_slice(), &[encoded]);
        request.arg0 = u64::MAX;
        assert!(matches!(decode_ref_ack_batch(&request), Err(libc::EINVAL)));
        request.arg0 = 1;
        request.payload_len -= 1;
        assert!(matches!(decode_ref_ack_batch(&request), Err(libc::EINVAL)));
        request.payload_len += 1;
        encoded.reserved0 = 1;
        // SAFETY: same bounded initialized wire storage as above.
        unsafe { core::ptr::write_unaligned(request.payload.as_mut_ptr().cast::<NetdRefAckWire>(), encoded); }
        assert!(matches!(decode_ref_ack_batch(&request), Err(libc::EINVAL)));
    }

    fn maintenance(acks: usize, keys: &[NetdRefAckWire]) -> NetdIpcRequest {
        let mut request = NetdIpcRequest {
            version: NETD_IPC_ABI_VERSION, op: NETD_IPC_OP_REF_MAINTENANCE, tid: 42,
            arg0: keys.len() as u64, arg1: acks as u64, deadline_ns: 10,
            payload_len: core::mem::size_of_val(keys) as u32, ..NetdIpcRequest::default()
        };
        for (bytes, key) in request.payload.chunks_exact_mut(size_of::<NetdRefAckWire>()).zip(keys) {
            // SAFETY: a complete integer-only wire key fits this exact chunk.
            unsafe { core::ptr::write_unaligned(bytes.as_mut_ptr().cast::<NetdRefAckWire>(), *key); }
        }
        request
    }

    #[test]
    fn maintenance_replay_retries_only_uncommitted_neighbors_and_never_holds_log_across_close() {
        let log = Mutex::new(ReplayLog::new());
        log.lock().unwrap().insert((0, 7, 1), entry(ack(1, 11), true));
        let keys = [ack(1, 11), ack(2, 12), ack(3, 13), ack(4, 14)];
        let request = maintenance(1, &keys);
        let mut calls = Vec::new();
        for attempt in 0..2 {
            let mut reply = NetdIpcResponse::default();
            assert_eq!(service_ref_batch_in(&request, &mut reply, &log, || 1, |token, _| {
                assert!(log.try_lock().is_ok());
                calls.push(token);
                match token {
                    12 => Ok(libc::EBADF),
                    13 if attempt == 0 => Err(libc::EBADF),
                    _ => Ok(0),
                }
            }), 0);
            assert_eq!((reply.value, reply.payload_len), (4, 16));
            let statuses: Vec<_> = reply.payload[..16].chunks_exact(4)
                .map(|s| i32::from_le_bytes(s.try_into().unwrap())).collect();
            assert_eq!(statuses, [0, libc::EBADF, if attempt == 0 { libc::EAGAIN } else { 0 }, 0]);
        }
        assert_eq!(calls, [12, 13, 14, 13]);
        let acks = maintenance(3, &keys[1..]);
        for _ in 0..2 {
            assert_eq!(service_ref_batch_in(&acks, &mut NetdIpcResponse::default(), &log,
                || 1, |_, _| unreachable!()), 0);
            assert!(log.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn maintenance_rejects_aliases_and_mixed_epochs_before_consuming_any_ack() {
        let log = Mutex::new(ReplayLog::new());
        log.lock().unwrap().insert((0, 7, 1), entry(ack(1, 11), true));
        for other in [ack(1, 12), ack(2, 11), ack(0, 12), ack(2, 0),
            NetdRefAckWire { operation_hi: 8, ..ack(2, 12) },
            NetdRefAckWire { op: SYSCALL_OFFLOAD_OP_LINUX_DUP, ..ack(2, 12) }]
        {
            let request = maintenance(1, &[ack(1, 11), other]);
            assert_eq!(service_ref_batch_in(&request, &mut NetdIpcResponse::default(), &log,
                || 1, |_, _| unreachable!()), libc::EINVAL);
            assert_eq!(log.lock().unwrap().len(), 1);
        }
        let keys: Vec<_> = (1..=9).map(|i| ack(i, i + 10)).collect();
        assert!(decode_ref_ack_batch(&maintenance(0, &keys)).is_err());
        assert!(decode_ref_ack_batch(&maintenance(10, &keys)).is_err());
        let mut forged = maintenance(1, &keys);
        forged.pid = 7;
        assert!(decode_ref_ack_batch(&forged).is_err());
        assert_eq!(validate_request(NETD_IPC_REQUEST_HEADER_SIZE + forged.payload_len as usize,
            &forged), Err(libc::EINVAL));
    }

    #[test]
    fn maintenance_deadline_expires_between_closes_without_losing_committed_prefix() {
        let log = Mutex::new(ReplayLog::new());
        let request = maintenance(0, &[ack(1, 11), ack(2, 12)]);
        let mut times = [9, 10].into_iter();
        let mut response = NetdIpcResponse::default();
        assert_eq!(service_ref_batch_in(&request, &mut response, &log, || times.next().unwrap(),
            |token, _| { assert_eq!(token, 11); Ok(0) }), 0);
        assert_eq!(response.payload[..4], 0i32.to_le_bytes());
        assert_eq!(response.payload[4..8], libc::ETIMEDOUT.to_le_bytes());
        let log = log.lock().unwrap();
        assert!(log[&(0, 7, 1)].complete);
        assert!(!log.contains_key(&(0, 7, 2)));
    }

    #[test]
    fn maintenance_mid_execution_deadline_cancels_remaining_and_acks_precede_closes() {
        let log = Mutex::new(ReplayLog::new());
        let request = maintenance(0, &[ack(1, 11), ack(2, 12)]);
        // Reserve passes both (t=8, 9 < 10); after first close runs, t=10 cancels second.
        let mut times = [8, 9, 10].into_iter();
        let mut response = NetdIpcResponse::default();
        assert_eq!(service_ref_batch_in(&request, &mut response, &log, || times.next().unwrap(),
            |token, _| { assert_eq!(token, 11); Ok(0) }), 0);
        assert_eq!(response.payload[..4], 0i32.to_le_bytes());
        assert_eq!(response.payload[4..8], libc::ETIMEDOUT.to_le_bytes());
        {
            let log = log.lock().unwrap();
            assert!(log[&(0, 7, 1)].complete);
            assert!(!log.contains_key(&(0, 7, 2)));
        }

        // Fill the log to capacity; ACK of (0, 7, 1) must run strictly before CLOSE of (0, 7, 2).
        let mut full = ReplayLog::with_capacity(REF_REPLAY_CAPACITY);
        full.insert((0, 7, 1), entry(ack(1, 11), true));
        for op in 100..(100 + REF_REPLAY_CAPACITY as u64 - 1) {
            full.insert((0, 7, op), entry(ack(op, op + 1000), true));
        }
        assert_eq!(full.len(), REF_REPLAY_CAPACITY);
        let full = Mutex::new(full);
        let batch = maintenance(1, &[ack(1, 11), ack(2, 12)]);
        let mut reply = NetdIpcResponse::default();
        assert_eq!(service_ref_batch_in(&batch, &mut reply, &full, || 1,
            |token, _| { assert_eq!(token, 12); Ok(0) }), 0);
        assert_eq!(reply.payload[..4], 0i32.to_le_bytes());
        assert_eq!(reply.payload[4..8], 0i32.to_le_bytes());
        let full = full.lock().unwrap();
        assert!(!full.contains_key(&(0, 7, 1)));
        assert!(full[&(0, 7, 2)].complete);
    }

    #[test]
    fn non_kernel_backlog_cannot_consume_final_release_reserve() {
        let mut log = HashMap::new();
        for operation in 1..=(REF_REPLAY_CAPACITY - REF_REPLAY_KERNEL_RESERVE) as u64 {
            log.insert((17, 7, operation), entry(ack(operation, 9), true));
        }
        let request = NetdIpcRequest {
            pid: 17, op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE, socket_token: 9,
            operation_hi: 7, operation_lo: u64::MAX, ..NetdIpcRequest::default()
        };
        assert!(matches!(begin_ref_result_in(&mut log, &request,
            &mut NetdIpcResponse::default()), Err(libc::ENOSPC)));
        let kernel = NetdIpcRequest { pid: 0, ..request };
        assert!(matches!(begin_ref_result_in(&mut log, &kernel,
            &mut NetdIpcResponse::default()), Ok(RefReplayAction::Execute)));
    }

    fn insert_inet_shell(cluster: &ShardCluster, token: u64) {
        cluster.directory.with_write(|dir| {
            let mut state = cluster.lock_shard_quiet(0);
            state.inet_stack().expect("shard 0 inet_stack");
            let transport = inet_datagram::add_unbound_socket(
                state.inet.as_mut().unwrap(),
                linux_abi::SOCK_DGRAM,
                0,
            );
            dir.insert_inet(token, 0);
            state.inet_sockets.insert(
                token,
                InetSocket {
                    domain: linux_abi::AF_INET,
                    refs: 1,
                    options: SocketOptions::inet_default(),
                    transport,
                    listening: false,
                    local: None,
                    peer: None,
                    received: None,
                    errors: None,
                    connect_deadline: None,
                    connect_started: None,
                    connect_budget: None,
                    flow_keys: Vec::new(),
                    port_registered: false,
                },
            );
        });
    }

    #[test]
    fn close_retire_transient_error_stays_retryable_in_ref_replay_and_refunds_once() {
        let cluster = ShardCluster::new_for_test(2);
        let token = 0x7101;
        insert_inet_shell(&cluster, token);
        let log = Mutex::new(ReplayLog::new());
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let hook_calls = std::sync::Arc::clone(&calls);
        let _guard = socket_lifecycle::TestRetireGuard::install(move |seen| {
            assert_eq!(seen, token);
            // ORDERING: single-thread unit-test mock counter observed synchronously.
            match hook_calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err(libc::EBADF),
                1 => Err(libc::EIO),
                _ => Ok(()),
            }
        });
        let close_req = maintenance(0, &[ack(1, token)]);
        for attempt in 0..2 {
            let mut reply = NetdIpcResponse::default();
            assert_eq!(
                service_ref_batch_in(&close_req, &mut reply, &log, || 1, |tok, rem| {
                    socket_lifecycle::close_token_in(&cluster, tok, rem)
                }),
                0
            );
            let status = i32::from_le_bytes(reply.payload[..4].try_into().unwrap());
            assert_eq!(status, libc::EAGAIN, "attempt {attempt} must stay retryable");
            assert!(!log.lock().unwrap().contains_key(&(0, 7, 1)));
            assert_eq!(cluster.locate_socket(token), None);
            assert!(cluster.pending_retires.contains(token));
        }
        // ORDERING: single-thread unit-test counter read after synchronous call.
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Retry completes retirement once and caches status 0 for lost-reply replay.
        for _ in 0..2 {
            let mut reply = NetdIpcResponse::default();
            assert_eq!(
                service_ref_batch_in(&close_req, &mut reply, &log, || 1, |tok, rem| {
                    socket_lifecycle::close_token_in(&cluster, tok, rem)
                }),
                0
            );
            let status = i32::from_le_bytes(reply.payload[..4].try_into().unwrap());
            assert_eq!(status, 0);
        }
        // ORDERING: single-thread unit-test counter read after synchronous retries.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(!cluster.pending_retires.contains(token));
        {
            let guard = log.lock().unwrap();
            assert!(guard[&(0, 7, 1)].complete);
            assert_eq!(guard[&(0, 7, 1)].status, 0);
        }

        // Exact ACK clears the completed replay record.
        let ack_req = maintenance(1, &[ack(1, token)]);
        let mut ack_reply = NetdIpcResponse::default();
        assert_eq!(
            service_ref_batch_in(&ack_req, &mut ack_reply, &log, || 1, |_, _| unreachable!()),
            0
        );
        assert_eq!(i32::from_le_bytes(ack_reply.payload[..4].try_into().unwrap()), 0);
        assert!(log.lock().unwrap().is_empty());

        // A distinct CLOSE op after completed retirement returns EBADF without double-refund.
        let stale_req = maintenance(0, &[ack(2, token)]);
        let mut stale_reply = NetdIpcResponse::default();
        assert_eq!(
            service_ref_batch_in(&stale_req, &mut stale_reply, &log, || 1, |tok, rem| {
                socket_lifecycle::close_token_in(&cluster, tok, rem)
            }),
            0
        );
        assert_eq!(i32::from_le_bytes(stale_reply.payload[..4].try_into().unwrap()), libc::EBADF);
        // ORDERING: single-thread unit-test counter read after stale replay call.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn close_with_pending_retire_immediately_frees_inet_capacity_and_blocks_token_reuse() {
        let cluster = ShardCluster::new_for_test(1);
        for token in 1..=MAX_INET_SOCKETS as u64 {
            insert_inet_shell(&cluster, token);
        }
        assert!(!cluster.directory.inet_capacity_available());
        let create_req = NetdIpcRequest {
            arg0: linux_abi::AF_INET,
            arg1: linux_abi::SOCK_DGRAM,
            arg2: 0,
            deadline_ns: u64::MAX,
            ..NetdIpcRequest::default()
        };
        assert_eq!(
            socket_lifecycle::handle_socket_in(&cluster, &create_req, &mut NetdIpcResponse::default(), 0),
            libc::ENFILE
        );

        let target = MAX_INET_SOCKETS as u64;
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let hook_calls = std::sync::Arc::clone(&calls);
        let _guard = socket_lifecycle::TestRetireGuard::install(move |seen| {
            assert_eq!(seen, target);
            // ORDERING: single-thread unit-test mock counter observed synchronously.
            if hook_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(libc::EIO)
            } else {
                Ok(())
            }
        });
        let mut remaining = 0;
        assert_eq!(
            socket_lifecycle::close_token_in(&cluster, target, &mut remaining),
            Err(libc::EIO)
        );
        assert_eq!(cluster.locate_socket(target), None);
        assert!(cluster.pending_retires.contains(target));
        assert!(cluster.directory.inet_capacity_available());
        assert!(cluster.lock_shard_quiet(0).inet_capacity_available());

        // The freed slot is immediately reusable by a new socket while `target` awaits refund retry.
        insert_inet_shell(&cluster, target + 1);
        assert!(!cluster.directory.inet_capacity_available());
        assert_eq!(
            socket_lifecycle::handle_socket_in(&cluster, &create_req, &mut NetdIpcResponse::default(), 0),
            libc::ENFILE
        );

        // Retrying close completes `target` retirement once without touching the replacement socket.
        assert_eq!(
            socket_lifecycle::close_token_in(&cluster, target, &mut remaining),
            Ok(0)
        );
        assert!(!cluster.pending_retires.contains(target));
        assert_eq!(cluster.locate_socket(target + 1), Some(SocketLocation::Inet(0)));
        // ORDERING: single-thread unit-test counter read after synchronous retries.
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn netlink_close_retire_transient_error_stays_retryable_and_frees_capacity() {
        let cluster = ShardCluster::new_for_test(1);
        let token = 0x7201;
        cluster.directory.with_write(|dir| {
            let mut state = cluster.lock_shard_quiet(0);
            dir.insert_netlink(token);
            state.netlink_sockets.insert(
                token,
                NetlinkSocket {
                    refs: 1,
                    options: SocketOptions::default(),
                    state: netlink::NetlinkState::new(libc::SOCK_RAW as u64, 0),
                },
            );
        });
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let hook_calls = std::sync::Arc::clone(&calls);
        let _guard = socket_lifecycle::TestRetireGuard::install(move |seen| {
            assert_eq!(seen, token);
            // ORDERING: single-thread unit-test mock counter observed synchronously.
            if hook_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(libc::EIO)
            } else {
                Ok(())
            }
        });
        let mut remaining = 0;
        assert_eq!(
            socket_lifecycle::close_token_in(&cluster, token, &mut remaining),
            Err(libc::EIO)
        );
        assert_eq!(cluster.locate_socket(token), None);
        assert!(cluster.pending_retires.contains(token));
        assert!(cluster.directory.netlink_capacity_available());
        assert_eq!(
            socket_lifecycle::close_token_in(&cluster, token, &mut remaining),
            Ok(0)
        );
        assert!(!cluster.pending_retires.contains(token));
        assert_eq!(
            socket_lifecycle::close_token_in(&cluster, token, &mut remaining),
            Ok(libc::EBADF)
        );
        // ORDERING: single-thread unit-test counter read after synchronous retries.
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // An in-flight retirement never reports EBADF to a concurrent close.
        let in_flight = 0x7202;
        cluster.pending_retires.mark_in_flight(in_flight);
        assert_eq!(
            socket_lifecycle::close_token_in(&cluster, in_flight, &mut remaining),
            Err(libc::EAGAIN)
        );
    }
}
