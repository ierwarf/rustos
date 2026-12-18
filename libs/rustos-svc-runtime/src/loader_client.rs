//! Synchronous caller view over loaderd's bounded asynchronous image staging.
//! BEGIN may remain parked at loaderd for local capacity under the original
//! deadline; polling never renews the absolute work lease.
use core::mem::size_of;
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use rustos_user_abi::performance::{EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS, IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS};
use rustos_user_abi::syscall::*;

const EPROTO: i32 = 71;
const MAX_LINUX_ERRNO: i32 = 4095;
// timing(backoff): re-read cadence used only when no completion wake is available
const POLL_BACKOFF_MS: u64 = 5;

#[derive(Debug, Eq, PartialEq)]
pub enum ReplyState { Pending(u64), Terminal }
pub fn validate_reply(response: &LoaderSpawnResponse, wire_op: u16, original_op: u16, id: u64) -> Result<ReplyState, i32> {
    if !(0..=MAX_LINUX_ERRNO).contains(&response.status) {
        return Err(EPROTO);
    }
    if response.version != LOADER_REQUEST_ABI_VERSION || response.op != wire_op
        || response.reserved0 != 0 || response.reserved1 != 0 || response.reserved2 != 0
        || response.completed_bytes > response.file_bytes
        || response.file_bytes > VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES
    { return Err(22); }
    if response.status == LOADER_WORK_PENDING {
        if response.work_id == 0 || (id != 0 && response.work_id != id)
            || response.pid != -1 || response.image_format != 0 { return Err(22); }
        return Ok(ReplyState::Pending(response.work_id));
    }
    if response.work_id != 0 { return Err(22); }
    if response.status == 0 {
        if !matches!(response.image_format, PROC_BROKER_FORMAT_ELF64 | PROC_BROKER_FORMAT_PE64)
            || response.file_bytes == 0 || response.completed_bytes != response.file_bytes
            || (original_op == LOADER_OP_SPAWN_EXEC && response.pid <= 0)
            || (original_op == LOADER_OP_EXEC_TARGET && response.pid < 0)
            || (original_op == LOADER_OP_VALIDATE_IMAGE && response.pid != -1)
        { return Err(22); }
    } else if response.pid > 0 { return Err(22); }
    Ok(ReplyState::Terminal)
}
pub fn placement_call_args(endpoint: u64, request: &LoaderSpawnRequest, response: &mut LoaderSpawnResponse,
    fd: &i32, received: &mut u16) -> IpcCallWithHandlesArgs {
    IpcCallWithHandlesArgs { endpoint, request_ptr: request as *const _ as u64,
        request_len: size_of::<LoaderSpawnRequest>() as u64, reply_ptr: response as *mut _ as u64,
        reply_capacity: size_of::<LoaderSpawnResponse>() as u64,
        send_fds_ptr: fd as *const _ as u64, send_fd_count: 1,
        recv_fd_count_ptr: received as *mut _ as u64, ..IpcCallWithHandlesArgs::default() }
}
fn rpc(endpoint: u64, request: &LoaderSpawnRequest, placement: Option<i32>, transport: AbsoluteDeadline) -> Result<LoaderSpawnResponse, i32> {
    let timeout = transport.child_timeout_ms(crate::syscall::monotonic_nanos(), EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS).map_err(|_| 110)?;
    let mut response = LoaderSpawnResponse::default();
    let status = if let Some(fd) = placement {
        let mut received = 0u16;
        let args = placement_call_args(endpoint, request, &mut response, &fd, &mut received);
        // SAFETY: initialized exact wire buffers and one borrowed descriptor
        // remain live/disjoint for the bounded transfer. Replies admit no fd.
        let status = unsafe { crate::syscall::syscall2(SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED,
            &args as *const _ as u64, timeout) };
        if received != 0 { return Err(22); }
        status
    } else {
        // SAFETY: initialized exact-sized records remain live for the call.
        unsafe { crate::syscall::syscall6(SYS_RUSTOS_IPC_CALL_BOUNDED, endpoint,
            request as *const _ as u64, size_of::<LoaderSpawnRequest>() as u64,
            &mut response as *mut _ as u64, size_of::<LoaderSpawnResponse>() as u64, timeout) }
    };
    delivered_rpc_response(status, response)
}

fn delivered_rpc_response(status: i64, response: LoaderSpawnResponse) -> Result<LoaderSpawnResponse, i32> {
    if status < 0 { return Err((-status) as i32); }
    if status as usize != size_of::<LoaderSpawnResponse>() { return Err(22); }
    // The kernel admitted and consumed the reply under the original deadline.
    // A delivered terminal reply transfers child custody. Being scheduled
    // after expiry cannot discard its PID and orphan a committed spawn.
    Ok(response)
}
fn cancellation_deadline(request_end: u64, now: u64) -> AbsoluteDeadline {
    AbsoluteDeadline::at(request_end.min(now.saturating_add(
        IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS * NANOS_PER_MILLI,
    )))
}

struct WorkLease { endpoint: u64, request: LoaderSpawnRequest, active: bool }
impl Drop for WorkLease {
    fn drop(&mut self) {
        if !self.active { return; }
        self.request.op = LOADER_OP_CANCEL_WORK;
        // Cleanup cannot extend the transaction that authorized this ticket.
        // At expiry loaderd/vfsd's independent lease retirement owns cleanup;
        // do not start another full RPC or fabricate time in a destructor.
        let Ok(now) = crate::syscall::try_monotonic_nanos() else { return; };
        let cleanup = cancellation_deadline(self.request.deadline_ns, now);
        if cleanup.remaining_ns(now).is_some() {
            let _ = rpc(self.endpoint, &self.request, None, cleanup);
        }
    }
}
fn begin_work(
    op: u16,
    mut begin: impl FnMut() -> Result<LoaderSpawnResponse, i32>,
    mut wait: impl FnMut(u64) -> Result<(), i32>,
) -> Result<(LoaderSpawnResponse, ReplyState), i32> {
    let mut backoff_ms = 5;
    loop {
        let response = begin()?;
        let state = validate_reply(&response, op, op, 0)?;
        if response.status != LOADER_WORK_BUSY {
            return Ok((response, state));
        }
        // Only the exact no-work admission reply is safe to retry. A
        // transport error or a reply with progress is not that proof.
        if response.pid != -1 || response.image_format != 0
            || response.completed_bytes != 0 || response.file_bytes != 0
        {
            return Err(22);
        }
        wait(backoff_ms)?;
        backoff_ms = (backoff_ms * 2).min(50);
    }
}

/// `placement` is borrowed and exported only on begin attempts. Returned
/// terminal op is the original operation, not the POLL wire envelope. A
/// delivered busy begin can be retried within the original lease; transport
/// errors and terminal polls are never retried. Cancellation also uses only
/// the original lease remainder. Loaderd/vfsd independently expire tickets.
pub fn call(endpoint: u64, request: &LoaderSpawnRequest, placement: Option<i32>) -> Result<LoaderSpawnResponse, i32> {
    if !matches!(request.op, LOADER_OP_SPAWN_EXEC | LOADER_OP_EXEC_TARGET | LOADER_OP_VALIDATE_IMAGE)
        || request.deadline_ns == 0 || request.work_id != 0 || request.requester_pid == 0
    { return Err(22); }
    let deadline = AbsoluteDeadline::at(request.deadline_ns);
    // Loaderd normally wakes us only when its complete PREPARE is resident.
    // Authorize VFSD too: older callers and a loader whose own grant failed
    // keep the direct per-snapshot wake. Missing grants use the fixed delay.
    let mut pacer = crate::completion_wait::CompletionPacer::new(IPC_SERVICE_VFSD);
    let loader_notify = pacer.allow_fallback_notifier(IPC_SERVICE_LOADERD);
    let mut begin_request = *request;
    begin_request.flags &= !LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER;
    if loader_notify {
        begin_request.flags |= LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER;
    }
    begin_request.completion_endpoint = pacer.endpoint();
    let request = &begin_request;
    let (response, state) = begin_work(
        request.op,
        || rpc(endpoint, request, placement, deadline),
        |backoff_ms| {
            let remaining = deadline.remaining_ns(crate::syscall::monotonic_nanos()).ok_or(110)?;
            // Do not spin or send again when the original budget is too short
            // even for a minimal backoff. The next RPC rechecks the deadline.
            let delay_ms = (remaining / NANOS_PER_MILLI).min(backoff_ms);
            if delay_ms == 0 { return Err(110); }
            // timing(backoff): a delivered no-effect refusal (queue saturation or
            // downstream admission) permits retry; an uncertain ACK never does.
            crate::syscall::sleep_millis(delay_ms);
            Ok(())
        },
    )?;
    let id = match state {
        ReplyState::Terminal => return Ok(response), ReplyState::Pending(id) => id,
    };
    let mut lease = WorkLease { endpoint, active: true, request: LoaderSpawnRequest {
        op: LOADER_OP_POLL_WORK, requester_pid: request.requester_pid,
        work_id: id, deadline_ns: request.deadline_ns, ..LoaderSpawnRequest::default()
    } };
    let mut completed = response.completed_bytes;
    let mut total = response.file_bytes;
    loop {
        // Park for the prepared image (or a legacy per-snapshot wake). Only
        // an authenticated terminal POLL can commit or return child custody.
        if pacer.event_driven() {
            let remaining = deadline.remaining_ns(crate::syscall::monotonic_nanos()).ok_or(110)?;
            let remaining_ms = remaining / NANOS_PER_MILLI;
            if remaining_ms == 0 { return Err(110); }
            pacer.wait_event(remaining_ms);
        }
        let mut response = rpc(endpoint, &lease.request, None, deadline)?;
        let state = validate_reply(&response, lease.request.op, request.op, id)?;
        pacer.observe(state == ReplyState::Terminal);
        if matches!(response.status, 0 | LOADER_WORK_PENDING)
            && (response.completed_bytes < completed || (total != 0 && total != response.file_bytes)) { return Err(22); }
        completed = response.completed_bytes;
        total = response.file_bytes;
        match state {
            ReplyState::Pending(_) => {
                if !pacer.event_driven() {
                    let remaining = deadline.remaining_ns(crate::syscall::monotonic_nanos()).ok_or(110)?;
                    let delay_ms = (remaining / NANOS_PER_MILLI).min(POLL_BACKOFF_MS);
                    if delay_ms == 0 { return Err(110); }
                    pacer.sleep_poll(delay_ms);
                }
            }
            ReplyState::Terminal => {
                lease.active = response.status != 0;
                response.op = request.op;
                return Ok(response);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_service_status_cannot_escape_as_a_linux_result() {
        let op = LOADER_OP_EXEC_TARGET;
        let mut response = busy();
        for status in [-1, 4096, i32::MAX] {
            response.status = status;
            assert_eq!(validate_reply(&response, op, op, 0), Err(EPROTO));
        }
        response.status = 4095;
        assert_eq!(validate_reply(&response, op, op, 0), Ok(ReplyState::Terminal));
    }

    #[test]
    fn loader_cancellation_never_remints_the_expired_parent_budget() {
        assert_eq!(cancellation_deadline(100, 99).remaining_ns(99), Some(1));
        assert_eq!(cancellation_deadline(100, 100).remaining_ns(100), None);
        assert_eq!(cancellation_deadline(100, 101).remaining_ns(101), None);
        assert_eq!(cancellation_deadline(u64::MAX, 1).remaining_ns(1), Some(IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS * NANOS_PER_MILLI));
    }
    #[test]
    fn a_delivered_spawn_keeps_child_custody_when_the_client_resumes_after_expiry() {
        let deadline = AbsoluteDeadline::after(0, 100);
        let response = LoaderSpawnResponse {
            version: LOADER_REQUEST_ABI_VERSION, op: LOADER_OP_POLL_WORK,
            pid: 41, image_format: PROC_BROKER_FORMAT_ELF64,
            completed_bytes: 8, file_bytes: 8, ..LoaderSpawnResponse::default()
        };
        // Delivery was settled before expiry; the caller is next scheduled
        // only at 101. The transport result, not a later clock sample, owns PID.
        assert!(deadline.remaining_ns(101).is_none());
        let delivered = delivered_rpc_response(size_of::<LoaderSpawnResponse>() as i64, response).unwrap();
        assert_eq!(validate_reply(&delivered, LOADER_OP_POLL_WORK, LOADER_OP_SPAWN_EXEC, 9), Ok(ReplyState::Terminal));
        assert_eq!(delivered.pid, 41);
    }

    fn busy() -> LoaderSpawnResponse {
        LoaderSpawnResponse {
            version: LOADER_REQUEST_ABI_VERSION, op: LOADER_OP_EXEC_TARGET,
            status: LOADER_WORK_BUSY, pid: -1, ..LoaderSpawnResponse::default()
        }
    }

    #[test]
    fn busy_begin_retries_only_until_admission_or_deadline() {
        let op = LOADER_OP_EXEC_TARGET;
        let admitted = LoaderSpawnResponse { status: LOADER_WORK_PENDING, work_id: 9, ..busy() };
        let mut replies = [busy(), busy(), admitted].into_iter();
        let mut delays = [5, 10].into_iter();
        let (_, state) = begin_work(op, || Ok(replies.next().unwrap()), |delay| {
            assert_eq!(Some(delay), delays.next());
            Ok(())
        }).unwrap();
        assert_eq!(state, ReplyState::Pending(9));
        assert!(replies.next().is_none() && delays.next().is_none());

        let mut delays = [5, 10, 20, 40, 50, 50].into_iter();
        let result = begin_work(op, || Ok(busy()), |delay| {
            assert_eq!(delays.next(), Some(delay));
            if delays.len() == 0 { Err(110) } else { Ok(()) }
        });
        assert!(matches!(result, Err(110)));
    }

    #[test]
    fn begin_never_retries_transport_errors_or_busy_with_progress() {
        let op = LOADER_OP_EXEC_TARGET;
        let result = begin_work(op, || Err(LOADER_WORK_BUSY), |_| panic!("uncertain delivery"));
        assert!(matches!(result, Err(LOADER_WORK_BUSY)));
        let invalid = LoaderSpawnResponse { completed_bytes: 1, file_bytes: 2, ..busy() };
        let result = begin_work(op, || Ok(invalid), |_| panic!("not an empty refusal"));
        assert!(matches!(result, Err(22)));
    }

    #[test]
    fn a_later_prepare_stage_reports_the_complete_primary_image_and_stays_pending() {
        // While loaderd stages the dynamic linker the primary image is complete
        // (completed == file_bytes); the ticket is still PENDING, keeps its id,
        // and the monotonic byte counters never move backwards.
        let stage = |completed, file_bytes| LoaderSpawnResponse {
            version: LOADER_REQUEST_ABI_VERSION, op: LOADER_OP_POLL_WORK,
            status: LOADER_WORK_PENDING, pid: -1, work_id: 9, completed_bytes: completed,
            file_bytes, ..LoaderSpawnResponse::default()
        };
        for response in [stage(5, 8), stage(8, 8), stage(8, 8)] {
            assert_eq!(validate_reply(&response, LOADER_OP_POLL_WORK, LOADER_OP_SPAWN_EXEC, 9), Ok(ReplyState::Pending(9)));
        }
        assert!(validate_reply(&stage(9, 8), LOADER_OP_POLL_WORK, LOADER_OP_SPAWN_EXEC, 9).is_err());
    }

    #[test]
    fn placement_call_sends_exactly_one_borrowed_descriptor() {
        let request = LoaderSpawnRequest::default();
        let mut response = LoaderSpawnResponse::default();
        let descriptor = 9_i32;
        let mut count = 0_u16;
        let args = placement_call_args(7, &request, &mut response, &descriptor, &mut count);
        assert_eq!((args.endpoint, args.send_fd_count, args.recv_fd_capacity, args.reserved0), (7, 1, 0, 0));
        assert_eq!(args.send_fds_ptr, &descriptor as *const _ as u64);
        assert_eq!(args.recv_fd_count_ptr, &mut count as *mut _ as u64);
    }
    #[test]
    fn pending_never_impersonates_a_process_and_requires_exact_work_identity() {
        let mut r = LoaderSpawnResponse { version: LOADER_REQUEST_ABI_VERSION, op: LOADER_OP_SPAWN_EXEC,
            status: LOADER_WORK_PENDING, pid: -1, work_id: 9, ..LoaderSpawnResponse::default() };
        assert_eq!(validate_reply(&r, r.op, r.op, 0), Ok(ReplyState::Pending(9)));
        r.pid = 3;
        assert!(validate_reply(&r, r.op, r.op, 0).is_err());
        r.pid = -1; r.op = LOADER_OP_POLL_WORK;
        assert!(validate_reply(&r, r.op, LOADER_OP_SPAWN_EXEC, 8).is_err());
    }
    #[test]
    fn validate_only_is_distinct_from_spawn_and_terminal_has_no_live_ticket() {
        let mut r = LoaderSpawnResponse { version: LOADER_REQUEST_ABI_VERSION, op: LOADER_OP_POLL_WORK,
            pid: -1, image_format: PROC_BROKER_FORMAT_ELF64, completed_bytes: 8, file_bytes: 8,
            ..LoaderSpawnResponse::default() };
        assert_eq!(validate_reply(&r, r.op, LOADER_OP_VALIDATE_IMAGE, 9), Ok(ReplyState::Terminal));
        assert!(validate_reply(&r, r.op, LOADER_OP_SPAWN_EXEC, 9).is_err());
        r.pid = 3;
        assert!(validate_reply(&r, r.op, LOADER_OP_VALIDATE_IMAGE, 9).is_err());
        assert_eq!(validate_reply(&r, r.op, LOADER_OP_SPAWN_EXEC, 9), Ok(ReplyState::Terminal));
        r.work_id = 9;
        assert!(validate_reply(&r, r.op, LOADER_OP_SPAWN_EXEC, 9).is_err());
    }
}
