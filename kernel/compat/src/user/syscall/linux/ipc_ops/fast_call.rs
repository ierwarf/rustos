//! Synchronous buffer IPC call admission, inline rendezvous wait, and register park records.
//!
//! - **Owner:** `kernel-compat` owns the caller side of buffer IPC calls, the
//!   inline rendezvous retry/rollback sequence, and register-IPC park records;
//!   the IPC runtime owns frame custody and the scheduler owns handoff state.
//! - **Boundary:** request/reply pointers, lengths, capacities, and timeouts
//!   arrive from untrusted callers and are validated before publication.
//! - **Lifecycle:** snapshot user request once under an absolute deadline,
//!   attempt rendezvous with arm/recheck/handoff, cancel unbound reservations
//!   on every pre-handoff exit, or fall back to queued delivery without
//!   re-reading user bytes or renewing the deadline.
//! - **Concurrency:** post-arm recheck closes the reply-before-arm race; direct
//!   park records are written before any non-returning handoff or block commit.
//! - **Failure:** expired deadlines, invalid ranges, overflow, or refused
//!   commits cancel the exact reply wait and return a typed errno.
//! - **Forbidden:** no renewed budget on fallback, no leaked priority
//!   reservation on early exit, and no direct park from non-register callers.
//! - **Evidence:** `ipc-call`, `synchronous-ipc-handoff`, and
//!   `ipc-reply-deadline`.

use super::*;
use super::ipc_call_admission;

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_call(
    endpoint: u64,
    request_ptr: u64,
    request_len: u64,
    reply_ptr: u64,
    reply_capacity: u64,
) -> u64 {
    syscall_linux_rustos_ipc_call_with_timeout(
        endpoint,
        request_ptr,
        request_len,
        reply_ptr,
        reply_capacity,
        SERVICE_IPC_TIMEOUT_MS,
    )
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_call_bounded(
    endpoint: u64,
    request_ptr: u64,
    request_len: u64,
    reply_ptr: u64,
    reply_capacity: u64,
    timeout_ms: u64,
) -> u64 {
    if !bounded_ipc_call_timeout_is_valid(timeout_ms) {
        return linux_errno(LINUX_EINVAL);
    }
    syscall_linux_rustos_ipc_call_with_timeout(
        endpoint,
        request_ptr,
        request_len,
        reply_ptr,
        reply_capacity,
        timeout_ms,
    )
}

pub(in crate::user::syscall::linux) const fn bounded_ipc_call_timeout_is_valid(timeout_ms: u64) -> bool {
    timeout_ms > 0 && timeout_ms <= SERVICE_IPC_TIMEOUT_MS
}

fn syscall_linux_rustos_ipc_call_with_timeout(
    endpoint: u64,
    request_ptr: u64,
    request_len: u64,
    reply_ptr: u64,
    reply_capacity: u64,
    timeout_ms: u64,
) -> u64 {
    linux_result((|| {
        let (retained_mm, authorized_service_id) = authorize_current_process_ipc_call(endpoint)?;
        let (request_len_usize, declared_reply_capacity) =
            validate_call_shape(request_len, reply_capacity)?;
        let endpoint = KernelEndpointHandle::from_raw(endpoint);
        ipc_trace!(
            "ipc call start: endpoint={} request_ptr={:#x} request_len={} reply_ptr={:#x} reply_capacity={}",
            endpoint.raw(),
            request_ptr,
            request_len,
            reply_ptr,
            reply_capacity
        );
        let call_deadline = service_ipc_deadline_after(timeout_ms);
        let start_ticks = crate::arch::rtc::ticks();
        note_fast_ipc(IpcFastCounter::AdmissionAttempt);
        let (request, reply_deadline) = match try_fast_ipc_call(
            endpoint, request_ptr, request_len_usize, reply_ptr, declared_reply_capacity,
            timeout_ms, call_deadline, &retained_mm, authorized_service_id,
        )? {
            UserCall::Completed(len) => return Ok(len as u64),
            UserCall::Queue { request, deadline } => (request, deadline),
        };
        note_fast_ipc(IpcFastCounter::AdmissionFallback);
        let mut cycle_mark = phase_mark();
        let request_len_bytes = request.len();
        // The fast path validates the reply range before the request is
        // published; the queued path must too, or the service executes the request
        // and the caller then fails with EFAULT/EINVAL for a bad output buffer.
        if declared_reply_capacity != 0 {
            usermem::validate_retained_user_write_buffers(
                &retained_mm,
                &[(reply_ptr, declared_reply_capacity)],
            )
            .map_err(user_pointer_error_to_linux_errno)?;
        }
        ipc_trace!(
            "ipc call copied: endpoint={} request_len={}",
            endpoint.raw(),
            request_len_bytes
        );
        let copy_ticks = crate::arch::rtc::ticks();
        if reply_deadline_expired(reply_deadline) {
            return Err(LINUX_ETIMEDOUT);
        }
        cycle_mark = charge_phase(IpcCallPhase::EnqueueDeadline, cycle_mark);
        let QueuedReply { response, send_ticks, .. } = call_queued_and_wait_payload(
            endpoint,
            request,
            &[],
            0,
            reply_deadline,
            QueuedOrigin::Timed(timeout_ms),
        )?;
        let wait_ticks = crate::arch::rtc::ticks();
        let _ = charge_phase(IpcCallPhase::Enqueue, cycle_mark);
        ipc_trace!("ipc call completed: endpoint={}", endpoint.raw());
        finish_ipc_call_response(
            "call",
            endpoint.raw(),
            request_len_bytes,
            response.as_slice(),
            &[],
            reply_ptr,
            declared_reply_capacity,
            None,
            start_ticks,
            copy_ticks,
            copy_ticks,
            send_ticks,
            wait_ticks,
        )
    })())
}

/// A retry carries the exact user snapshot and absolute service deadline.
/// Never fetch user bytes again or renew a shorter service budget on rollback.
enum UserCall {
    Completed(usize),
    Queue { request: kernel_ipc_runtime::api::EndpointPayload, deadline: Deadline },
}

fn try_fast_ipc_call(
    endpoint: KernelEndpointHandle,
    request_ptr: u64,
    request_len: usize,
    reply_ptr: u64,
    declared_capacity: usize,
    timeout_ms: u64,
    call_deadline: Deadline,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    authorized_service_id: Option<u64>,
) -> Result<UserCall, i64> {
    use kernel_ipc_runtime::api::{EndpointPayload, PooledPayloadWriter};
    let copy_mark = phase_mark();
    // No message exceeds `IPC_FAST_MAX_BYTES`, so a larger declared capacity can
    // never be filled: the frame needs no more than that, and the caller's range
    // is still validated at its full declared size below.
    let reply_capacity = declared_capacity.min(kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES);
    let mut inline = [0_u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES];
    let mut spill = EndpointPayload::empty();
    let rejected = |error| {
        note_fast_ipc(IpcFastCounter::CallerMmRejected);
        user_pointer_error_to_linux_errno(error)
    };
    let bytes = if request_len <= inline.len() {
        let request = &mut inline[..request_len];
        usermem::copy_from_retained_user_and_validate_write(
            retained_mm, request_ptr, request, reply_ptr, declared_capacity,
        ).map_err(rejected)?;
        FastBytes::Borrowed(request)
    } else {
        let mut writer = PooledPayloadWriter::try_reserve(request_len)
            .map_err(ipc_error_to_linux_errno)?
            .ok_or(LINUX_EINVAL)?;
        usermem::copy_from_retained_user_uninit_and_validate_write(
            retained_mm, request_ptr, writer.spare_capacity_mut(), reply_ptr, declared_capacity,
        ).map_err(rejected)?;
        // SAFETY: success initialized the entire requested slice, not the class tail.
        spill = EndpointPayload::from_pooled(unsafe { writer.finish() });
        FastBytes::Moving(&mut spill)
    };
    let _ = charge_phase(IpcCallPhase::CopyRequest, copy_mark);
    let request = bytes.as_slice();
    // Never publish a request to a service that detaches replies to worker
    // threads (`LINUX_SYSCALLD`, `NETD`, `DEVMGRD`, `SESSIOND`, or detachable
    // `VFSD` ops such as `FSYNC`/`PREAD64`/detached library reads) as a
    // receiver-task-pinned fast rendezvous frame.
    let detached = authorized_service_id
        .is_some_and(|service| !user_service_call_admits_rendezvous(service, request));
    let deadline = service_reply_deadline_for_authorized_service(
        authorized_service_id, request, timeout_ms,
    ).min(call_deadline);
    if !detached
        && let Some(response) = try_fast_ipc_call_bytes::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            retained_mm.process_id(),
            retained_mm.thread_id(),
            bytes,
            reply_capacity,
            0,
            deadline,
            None,
        )?
    {
        if response.len != 0 {
            usermem::write_retained_user_bytes(retained_mm, reply_ptr, response.data())
                .map_err(user_pointer_error_to_linux_errno)?;
        }
        return Ok(UserCall::Completed(response.len));
    }
    let request = if request_len <= inline.len() {
        EndpointPayload::try_from_slice(&inline[..request_len]).map_err(ipc_error_to_linux_errno)?
    } else {
        assert_eq!(spill.len(), request_len, "queued retry lost the request snapshot");
        spill
    };
    Ok(UserCall::Queue { request, deadline })
}

pub(in crate::user::syscall::linux) struct FastCallResponse<const N: usize> {
    pub(in crate::user::syscall::linux) len: usize,
    pub(in crate::user::syscall::linux) bytes: [u8; N],
    /// The whole response when it is larger than the inline image.
    spill: Option<kernel_ipc_runtime::api::EndpointPayload>,
    /// Broker-prepared descriptors delivered on a handle-capable rendezvous.
    pub(in crate::user::syscall::linux) handles: Vec<KernelTransferredHandle>,
}

impl<const N: usize> FastCallResponse<N> {
    pub(in crate::user::syscall::linux) fn data(&self) -> &[u8] {
        match &self.spill {
            Some(spill) => spill,
            None => &self.bytes[..self.len],
        }
    }

    /// Moves a spilled response out without a copy; an inline one is copied
    /// once into an exact-length vector.
    pub(in crate::user::syscall::linux) fn into_vec(self) -> Vec<u8> {
        match self.spill {
            Some(spill) => spill.into_vec(),
            None => self.bytes[..self.len].to_vec(),
        }
    }
}

pub(in crate::user::syscall::linux) fn try_fast_ipc_call_bytes<const N: usize>(
    endpoint: KernelEndpointHandle,
    caller_process_id: u64,
    task_id: u64,
    mut request: FastBytes<'_>,
    reply_capacity: usize,
    handle_capacity: usize,
    deadline_at: Deadline,
    direct_frame: Option<*mut SyscallFrame>,
) -> Result<Option<FastCallResponse<N>>, i64> {
    // Only the standard inline image can receive a spilled response; the register
    // image (N < 256) keeps its exact inline limit.
    let capacity_limit = if N >= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES {
        kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES
    } else {
        N
    };
    if request.as_slice().len() > kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES || reply_capacity > capacity_limit {
        note_fast_ipc(IpcFastCounter::FallbackShape);
        return Ok(None);
    }
    let mut fast_mark = phase_mark();
    // The deadline is fixed before transport selection, including rollback and
    // queued fallback. Neither a provider restart nor admission retries renew it.
    if reply_deadline_expired(deadline_at) {
        return Err(LINUX_ETIMEDOUT);
    }
    fast_mark = charge_phase(IpcCallPhase::FastDeadline, fast_mark);
    let admission = ipc_call_admission::reserve(task_id)?;
    fast_mark = charge_phase(IpcCallPhase::FastAdmission, fast_mark);
    let (reply, receiver_task_id) =
        match kernel_ipc_runtime::api::endpoint::reserve_fast_call_with_response_capacity(
            endpoint,
            caller_process_id,
            task_id,
            &mut request,
            reply_capacity,
            Some(admission.scheduling_context),
        ) {
            Ok(reservation) => reservation,
            Err(kernel_ipc_runtime::api::IpcError::NoMemory) => {
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                note_fast_ipc(IpcFastCounter::FallbackNoFrame);
                return Ok(None);
            }
            Err(error) => {
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                return Err(ipc_error_to_linux_errno(error));
            }
        };
    fast_mark = charge_phase(IpcCallPhase::FastRuntime, fast_mark);
    note_fast_ipc(IpcFastCounter::ReservationPublished);

    let mut handed_off = true;
    if !multitask::arm_block_current_task_on_reply(reply.raw()) {
        match rollback_fast_call(endpoint, reply, task_id, receiver_task_id, &mut request)? {
            // Nothing was published: the slow path re-arms with its own
            // bounded retry instead of failing the caller on a transient
            // refusal.
            FastRollback::RolledBack => {
                note_fast_ipc(IpcFastCounter::FallbackDeadlineArm);
                return Ok(None);
            }
            FastRollback::ReceiverOwnsRequest => {
                // The receiver already claimed the request, so cancelling on a
                // transient refused reply arm (e.g. a prior wake settling)
                // turns a live IPC into spurious EINVAL ("outcome unknown").
                // Retry with the same bounded helper as `reply_wait.rs`.
                bind_or_cancel_receiver_owned_reservation(reply, task_id, receiver_task_id);
                handed_off = false;
                loop {
                    if let Err(errno) = reply_wait::retry_refused_reply_arm(task_id, deadline_at) {
                        let reason = if errno == LINUX_ETIMEDOUT {
                            ReplyCancelReason::DeadlineBeforeArm
                        } else {
                            ReplyCancelReason::InvalidArm
                        };
                        cancel_reply_wait(reply, task_id, reason);
                        return Err(errno);
                    }
                    if multitask::arm_block_current_task_on_reply(reply.raw()) {
                        break;
                    }
                }
            }
        }
    }
    let handed_off = if !arm_reply_deadline_waiter(task_id, deadline_at) {
        let _ = multitask::cancel_block_current_task();
        if handed_off {
            if rollback_fast_call(endpoint, reply, task_id, receiver_task_id, &mut request)?
                == FastRollback::RolledBack
            {
                note_fast_ipc(IpcFastCounter::FallbackDeadlineArm);
                return Ok(None);
            }
            // A receiver already took the request: falling back to the slow path
            // would send it a second time. Wait for this request's response.
            bind_or_cancel_receiver_owned_reservation(reply, task_id, receiver_task_id);
        }
        false
    } else if !handed_off {
        false
    } else {
        fast_mark = charge_phase(IpcCallPhase::FastArm, fast_mark);
        // The request became visible at `reserve_fast_call_with_response_capacity`
        // before the reply wait was armed. A receiver on another CPU can take,
        // answer, and issue its reply wake (observed as NotWaiting) before
        // `arm_block_current_task_on_reply` executes. Recheck while armed so we
        // never commit a sleep or spurious receiver wake for a reply that is
        // already published and whose wake was already spent.
        let mut reply_handles = Vec::new();
        match observe_inline_reply(deadline_at, Deadline::now, || {
            let response = take_inline_reply::<N>(
                reply,
                task_id,
                reply_capacity,
                handle_capacity,
                InlineReplyTransport::Rendezvous,
                &mut reply_handles,
            );
            fast_mark = charge_phase(IpcCallPhase::FastTake, fast_mark);
            response
        }) {
            Ok(None) => {}
            result => {
                // Neither `commit_fast_ipc_call_handoff_*` nor
                // `bind_or_cancel_receiver_owned_reservation` ran yet, so
                // `task_id`'s unbound donation reservation must be cleared on
                // both early `Ok(Some(_))` and `Err(_)` exits; otherwise
                // `find_reservation` refuses every later IPC call with ENOSPC.
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                return finish_armed_inline_reply(reply, task_id, true, result, &mut reply_handles)
                    .map(|mut response| {
                        response.handles = reply_handles;
                        Some(response)
                    });
            }
        }
        let handoff = match direct_frame {
            // SAFETY: `registers::call` owns no guard below its syscall frame at
            // this point (the SIMD marker is re-adopted by the resume entry); the
            // record is written first, and a committed handoff does not return.
            Some(frame) => unsafe {
                park_register_call(frame, endpoint.raw(), reply.raw(), deadline_at);
                multitask::commit_fast_ipc_call_handoff_direct(
                    endpoint.raw(),
                    reply.raw(),
                    receiver_task_id,
                    crate::user::syscall::fast_ipc_parked_resume_address(),
                    crate::user::syscall::register_ipc_frame_address(&*frame),
                )
            },
            None => multitask::commit_fast_ipc_call_handoff_and_yield(
                endpoint.raw(),
                reply.raw(),
                receiver_task_id,
            ),
        };
        fast_mark = charge_phase(IpcCallPhase::FastHandoff, fast_mark);
        disarm_reply_deadline_waiter(task_id);
        let committed = matches!(
            handoff,
            multitask::FastIpcCallHandoffOutcome::CommittedSameCpu
                | multitask::FastIpcCallHandoffOutcome::CommittedCrossCpu
        );
        if !committed {
            note_fast_ipc(IpcFastCounter::HandoffRejected);
            note_fast_ipc_handoff_rejection(handoff);
            let _ = multitask::cancel_block_current_task();
            if rollback_fast_call(endpoint, reply, task_id, receiver_task_id, &mut request)?
                == FastRollback::RolledBack
            {
                note_fast_ipc(IpcFastCounter::FallbackScheduler);
                return Ok(None);
            }
            // The receiver took the request while the handoff was refused
            // (it was between its receive arm and block commit). Its reply is
            // coming: wait for it instead of resending via the slow path.
            bind_or_cancel_receiver_owned_reservation(reply, task_id, receiver_task_id);
        }
        committed
    };
    if handed_off {
        note_fast_ipc(IpcFastCounter::HandoffCommitted);
    }

    collect_inline_reply::<N>(
        reply, task_id, deadline_at, reply_capacity, handle_capacity, fast_mark,
        InlineReplyTransport::Rendezvous, direct_frame,
    ).map(Some)
}

#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) enum InlineReplyTransport {
    Rendezvous,
    Queued,
}

/// Representation-specific take only; both transports share the deadline,
/// arm/recheck, cancellation and direct-park protocol below. Queued descriptor
/// rejection and ledger settlement stay with the existing owning transaction.
#[inline]
pub(in crate::user::syscall::linux) fn take_inline_reply<const N: usize>(
    reply: KernelReplyHandle,
    task_id: u64,
    reply_capacity: usize,
    handle_capacity: usize,
    transport: InlineReplyTransport,
    out_handles: &mut Vec<KernelTransferredHandle>,
) -> Result<Option<FastCallResponse<N>>, i64> {
    let response = match transport {
        InlineReplyTransport::Rendezvous if handle_capacity == 0 => {
            match kernel_ipc_runtime::api::endpoint::take_fast_response_inline::<N>(reply, task_id)
                .map_err(ipc_error_to_linux_errno)?
            {
                kernel_ipc_runtime::api::FastEndpointResponseTake::Pending => return Ok(None),
                kernel_ipc_runtime::api::FastEndpointResponseTake::Error(error) => {
                    note_fast_ipc(IpcFastCounter::CallerTerminalError);
                    return Err(ipc_error_to_linux_errno(error));
                }
                kernel_ipc_runtime::api::FastEndpointResponseTake::Response {
                    response_len, response,
                } => FastCallResponse {
                    len: response_len,
                    bytes: response,
                    spill: None,
                    handles: Vec::new(),
                },
                kernel_ipc_runtime::api::FastEndpointResponseTake::Spilled(spill) => {
                    FastCallResponse {
                        len: spill.len(),
                        bytes: [0; N],
                        spill: Some(spill),
                        handles: Vec::new(),
                    }
                }
            }
        }
        InlineReplyTransport::Rendezvous => {
            debug_assert!(N >= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES);
            match kernel_ipc_runtime::api::endpoint::take_fast_response_with_handles(
                reply, task_id, handle_capacity,
            )
            .map_err(ipc_error_to_linux_errno)?
            {
                kernel_ipc_runtime::api::FastEndpointResponseWithHandlesTake::Pending => {
                    return Ok(None);
                }
                kernel_ipc_runtime::api::FastEndpointResponseWithHandlesTake::Error {
                    error,
                    handles,
                } => {
                    if !handles.is_empty() {
                        drop_transfer_descriptors(handles.as_slice());
                    }
                    note_fast_ipc(IpcFastCounter::CallerTerminalError);
                    return Err(ipc_error_to_linux_errno(error));
                }
                kernel_ipc_runtime::api::FastEndpointResponseWithHandlesTake::Response {
                    response_len,
                    response,
                    spill,
                    handles,
                } => {
                    if response_len > reply_capacity {
                        if !handles.is_empty() {
                            drop_transfer_descriptors(handles.as_slice());
                        }
                        return Err(LINUX_EOVERFLOW);
                    }
                    let mut out = [0; N];
                    if spill.is_none() {
                        out[..response_len].copy_from_slice(&response[..response_len]);
                    }
                    // Stashed separately so `observe_inline_reply` discarding on
                    // expiry cannot drop descriptors without returning them.
                    *out_handles = handles;
                    FastCallResponse {
                        len: response_len,
                        bytes: out,
                        spill,
                        handles: Vec::new(),
                    }
                }
            }
        }
        InlineReplyTransport::Queued => {
            let Some((bytes, handles)) = reply_wait::take_endpoint_response_for_wait(reply, 0)? else {
                return Ok(None);
            };
            debug_assert!(handles.is_empty());
            copy_inline_reply::<N>(&bytes)?
        }
    };
    if response.len > reply_capacity {
        if !out_handles.is_empty() {
            drop_transfer_descriptors(out_handles.as_slice());
            out_handles.clear();
        }
        return Err(LINUX_EOVERFLOW);
    }
    note_fast_ipc(IpcFastCounter::CallerResponse);
    Ok(Some(response))
}

pub(in crate::user::syscall::linux) fn copy_inline_reply<const N: usize>(bytes: &[u8]) -> Result<FastCallResponse<N>, i64> {
    if bytes.len() > N {
        return Err(LINUX_EOVERFLOW);
    }
    let mut response = FastCallResponse {
        len: bytes.len(),
        bytes: [0; N],
        spill: None,
        handles: Vec::new(),
    };
    response.bytes[..bytes.len()].copy_from_slice(bytes);
    Ok(response)
}

/// The same deadline-observation rule for both transports, independently
/// witnessed with a clock that advances during the take. Never invoke a take
/// after visible expiry and never publish bytes observed across expiry.
pub(in crate::user::syscall::linux) fn observe_inline_reply<T>(
    deadline_at: Deadline,
    mut now: impl FnMut() -> Deadline,
    take: impl FnOnce() -> Result<Option<T>, i64>,
) -> Result<Option<T>, i64> {
    if now() >= deadline_at {
        return Err(LINUX_ETIMEDOUT);
    }
    let response = take();
    if matches!(&response, Ok(Some(_))) && now() >= deadline_at {
        diagnostics::note_ready_reply_discarded_at_expiry(0);
        Err(LINUX_ETIMEDOUT)
    } else {
        response
    }
}

fn finish_armed_inline_reply<const N: usize>(
    reply: KernelReplyHandle,
    task_id: u64,
    armed: bool,
    result: Result<Option<FastCallResponse<N>>, i64>,
    reply_handles: &mut Vec<KernelTransferredHandle>,
) -> Result<FastCallResponse<N>, i64> {
    disarm_reply_deadline_waiter(task_id);
    if armed {
        let _ = multitask::cancel_block_current_task();
    }
    match result {
        Ok(Some(response)) => Ok(response),
        Ok(None) => {
            cancel_reply_wait(reply, task_id, ReplyCancelReason::InvalidCommit);
            Err(LINUX_EINVAL)
        }
        Err(errno) => {
            if !reply_handles.is_empty() {
                drop_transfer_descriptors(reply_handles.as_slice());
                reply_handles.clear();
            }
            let reason = if errno == LINUX_ETIMEDOUT {
                note_fast_ipc(IpcFastCounter::CallerDeadline);
                ReplyCancelReason::DeadlineAfterArm
            } else if errno == LINUX_EOVERFLOW {
                ReplyCancelReason::TransferCapacity
            } else {
                ReplyCancelReason::InvalidCommit
            };
            cancel_reply_wait(reply, task_id, reason);
            Err(errno)
        }
    }
}

/// Common inline reply wait, including queued register calls and spurious
/// resumes. There are at most two takes per turn. Expiry on either side of a
/// take wins over publication, exactly as in the handle-bearing wait.
/// `direct_frame` is register-only; no owned resource may cross its block.
pub(in crate::user::syscall::linux) fn collect_inline_reply<const N: usize>(
    reply: KernelReplyHandle,
    task_id: u64,
    deadline_at: Deadline,
    reply_capacity: usize,
    handle_capacity: usize,
    mut fast_mark: u64,
    transport: InlineReplyTransport,
    direct_frame: Option<*mut SyscallFrame>,
) -> Result<FastCallResponse<N>, i64> {
    debug_assert!(direct_frame.is_none() || handle_capacity == 0);
    if let Some(frame) = direct_frame {
        // SAFETY: register entry/resume owns the live syscall frame. Only this
        // scalar record survives a direct block, including a spurious resume.
        unsafe {
            crate::user::syscall::register_ipc_park_record(frame).write(
                crate::user::syscall::ParkRecord {
                    kind: match transport {
                        InlineReplyTransport::Rendezvous => crate::user::syscall::park_kind::CALL,
                        InlineReplyTransport::Queued => crate::user::syscall::park_kind::CALL_QUEUED,
                    },
                    endpoint: 0,
                    reply: reply.raw(),
                    deadline_at,
                    ..crate::user::syscall::ParkRecord::empty()
                },
            );
        }
    }
    loop {
        for armed in [false, true] {
            let mut reply_handles = Vec::new();
            let take = observe_inline_reply(deadline_at, Deadline::now, || {
                let response = take_inline_reply::<N>(
                    reply, task_id, reply_capacity, handle_capacity, transport, &mut reply_handles,
                );
                fast_mark = charge_phase(IpcCallPhase::FastTake, fast_mark);
                response
            });
            match take {
                Ok(None) => {}
                result => {
                    return finish_armed_inline_reply(
                        reply, task_id, armed, result, &mut reply_handles,
                    )
                    .map(|mut response| {
                        response.handles = reply_handles;
                        response
                    });
                }
            }
            if !armed {
                if !multitask::arm_block_current_task_on_reply(reply.raw()) {
                    // Transient: see `wait_for_reply_with_deadline`.
                    if let Err(errno) = reply_wait::retry_refused_reply_arm(task_id, deadline_at) {
                        let reason = if errno == LINUX_ETIMEDOUT {
                            ReplyCancelReason::DeadlineBeforeArm
                        } else {
                            ReplyCancelReason::InvalidArm
                        };
                        cancel_reply_wait(reply, task_id, reason);
                        return Err(errno);
                    }
                    break;
                }
                if !arm_reply_deadline_waiter(task_id, deadline_at) {
                    let _ = multitask::cancel_block_current_task();
                    multitask::yield_now();
                    break;
                }
            } else {
                let committed = match direct_frame {
                    // SAFETY: only register entry/resume supplies a frame. Its
                    // park record already carries reply/transport/deadline;
                    // all take results and their Vecs were dropped above.
                    Some(frame) => unsafe {
                        multitask::commit_block_current_task_direct(
                            crate::user::syscall::fast_ipc_parked_resume_address(),
                            crate::user::syscall::register_ipc_frame_address(&*frame),
                        )
                    },
                    None => multitask::commit_block_current_task_and_yield(),
                };
                disarm_reply_deadline_waiter(task_id);
                if committed.is_none() {
                    cancel_reply_wait(reply, task_id, ReplyCancelReason::InvalidCommit);
                    return Err(LINUX_EINVAL);
                }
            }
        }
    }
}

/// Describe a register `CALL` that is about to block through the direct schedule.
///
/// # Safety
/// `frame` is the live syscall frame of the calling task's register-IPC syscall.
unsafe fn park_register_call(
    frame: *mut SyscallFrame,
    endpoint: u64,
    reply: u64,
    deadline_at: Deadline,
) {
    // SAFETY: the caller contract above.
    unsafe {
        crate::user::syscall::register_ipc_park_record(frame).write(
            crate::user::syscall::ParkRecord {
                kind: crate::user::syscall::park_kind::CALL,
                endpoint,
                reply,
                deadline_at,
                ..crate::user::syscall::ParkRecord::empty()
            },
        );
    }
}

/// Describe a register `REPLY_RECV` receive that is about to block through the
/// direct schedule.
///
/// # Safety
/// `frame` is the live syscall frame of the calling task's register-IPC syscall.
pub(in crate::user::syscall::linux) unsafe fn park_register_recv(frame: *mut SyscallFrame, endpoint: u64) {
    // SAFETY: the caller contract above.
    unsafe {
        crate::user::syscall::register_ipc_park_record(frame).write(
            crate::user::syscall::ParkRecord {
                kind: if (*frame).rax == rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV {
                    crate::user::syscall::park_kind::RECV
                } else {
                    crate::user::syscall::park_kind::RECV_INITIAL
                },
                endpoint,
                reply: 0,
                deadline_at: Deadline::at_monotonic_nanos(0),
                ..crate::user::syscall::ParkRecord::empty()
            },
        );
    }
}

/// Describe a bounded `IPC_REGISTER_NET_MODE` receive that is about to block
/// through the direct schedule, retaining `RX_WAITER` and `tx_epoch` custody.
///
/// # Safety
/// `frame` is the live syscall frame of the calling task's register-IPC syscall.
pub(in crate::user::syscall::linux) unsafe fn park_register_net_recv(
    frame: *mut SyscallFrame,
    endpoint: u64,
    deadline_at: Option<Deadline>,
    tx_epoch: u64,
    with_net: bool,
    net_wait: kernel_io_manager::api::network::ParkedNetWait,
) {
    let mut net_flags = if deadline_at.is_some() {
        crate::user::syscall::NET_PARK_FLAG_HAS_DEADLINE
    } else {
        0
    };
    if with_net {
        net_flags |= crate::user::syscall::NET_PARK_FLAG_WITH_NET;
    }
    // SAFETY: the caller contract above.
    unsafe {
        crate::user::syscall::register_ipc_park_record(frame).write(
            crate::user::syscall::ParkRecord {
                kind: if (*frame).rax == rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV {
                    crate::user::syscall::park_kind::NET_RECV
                } else {
                    crate::user::syscall::park_kind::NET_RECV_INITIAL
                },
                endpoint,
                reply: 0,
                deadline_at: deadline_at.unwrap_or_else(|| Deadline::at_monotonic_nanos(0)),
                tx_epoch,
                net_flags,
                net_wait,
                _pad: 0,
            },
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FastRollback {
    /// The unpublished request was withdrawn and the receiver re-parked.
    RolledBack,
    /// A receiver already took the request; its response will still arrive.
    ReceiverOwnsRequest,
}

/// A receiver took a fast frame before the sender's handoff committed, so no
/// trap or receive path will bind the caller's `reply == 0` reservation. Bind it
/// to the receiver that now executes the request; when that is no longer
/// possible (the reply already completed or was cancelled) drop the
/// reservation. Either way nothing may outlive the call: `find_reservation`
/// refuses every later call from this task while one is left behind.
fn bind_or_cancel_receiver_owned_reservation(
    reply: KernelReplyHandle,
    caller_task_id: u64,
    receiver_task_id: u64,
) {
    if !multitask::bind_reserved_ipc_priority(reply.raw(), caller_task_id, receiver_task_id) {
        let _ = multitask::cancel_ipc_priority_reservation(caller_task_id);
        return;
    }
    // The receiver may have already replied (and run `release_reply` before
    // this reservation was promoted onto `reply`). Release the late-bound
    // edge immediately so it cannot stay stranded in `DONATION_LEDGER`.
    if kernel_ipc_runtime::api::endpoint_reply_custody_returned(reply, caller_task_id) {
        let _ = multitask::release_ipc_priority(reply.raw());
    }
}

fn rollback_fast_call(
    endpoint: KernelEndpointHandle,
    reply: KernelReplyHandle,
    caller_task_id: u64,
    receiver_task_id: u64,
    request: &mut FastBytes<'_>,
) -> Result<FastRollback, i64> {
    note_fast_ipc(IpcFastCounter::Rollback);
    let rollback = match kernel_ipc_runtime::api::endpoint::rollback_fast_call(
        endpoint,
        reply,
        caller_task_id,
        receiver_task_id,
    ) {
        Ok(rollback) => rollback,
        Err(_)
            if kernel_ipc_runtime::api::endpoint::fast_request_owned_by_receiver(
                reply,
                caller_task_id,
            ) =>
        {
            return Ok(FastRollback::ReceiverOwnsRequest);
        }
        Err(error) => {
            // No reply edge exists yet, so the unbound reservation would
            // otherwise outlive the call and refuse this task's next one.
            let _ = multitask::cancel_ipc_priority_reservation(caller_task_id);
            return Err(ipc_error_to_linux_errno(error));
        }
    };
    if let (FastBytes::Moving(payload), Some(spill)) = (request, rollback.request_spill) {
        **payload = spill;
    }
    if let Some(custody) = rollback.scheduling_context {
        assert!(
            multitask::settle_ipc_reply_scheduling_context(reply.raw(), custody),
            "fast IPC rollback returned stale scheduling-context custody"
        );
    }
    let _ = multitask::cancel_ipc_priority_reservation(caller_task_id);
    Ok(FastRollback::RolledBack)
}

#[cfg(test)]
mod fast_call_pre_handoff_tests {
    #[test]
    fn fast_call_rechecks_published_reply_after_arm_and_before_handoff() {
        let source = include_str!("fast_call.rs");
        let body = source
            .split("fn try_fast_ipc_call_bytes<const N: usize>(")
            .nth(1)
            .unwrap()
            .split("enum InlineReplyTransport")
            .next()
            .unwrap();
        let arm = body
            .find("multitask::arm_block_current_task_on_reply(reply.raw())")
            .expect("reply wait arm");
        let deadline = body
            .find("arm_reply_deadline_waiter(task_id, deadline_at)")
            .expect("deadline arm");
        let recheck = body
            .find("observe_inline_reply(deadline_at, Deadline::now")
            .expect("pre-handoff inline reply recheck");
        let take = body
            .find("take_inline_reply::<N>(")
            .expect("pre-handoff inline reply take");
        let cancel_reservation = body
            .find("multitask::cancel_ipc_priority_reservation(task_id)")
            .expect("pre-handoff early return must cancel unbound reservation");
        let finish = body
            .find("finish_armed_inline_reply(reply, task_id, true, result, &mut reply_handles)")
            .expect("armed reply completion helper");
        let park = body
            .find("park_register_call(")
            .expect("direct park record");
        let handoff_direct = body
            .find("multitask::commit_fast_ipc_call_handoff_direct(")
            .expect("direct handoff");
        let handoff_yield = body
            .find("multitask::commit_fast_ipc_call_handoff_and_yield(")
            .expect("yield handoff");
        assert!(arm < deadline);
        assert!(deadline < recheck);
        assert!(recheck < take);
        assert!(take < finish);
        assert!(finish < park);
        assert!(park < handoff_direct);
        assert!(handoff_direct < handoff_yield);
        let pre_handoff_exit = body
            .split("result => {")
            .nth(1)
            .and_then(|rest| rest.split("let handoff =").next())
            .expect("pre-handoff early exit branch");
        assert!(
            pre_handoff_exit.contains("multitask::cancel_ipc_priority_reservation(task_id);"),
            "pre-handoff early exit must release unbound donation reservation"
        );
        let _ = cancel_reservation;
    }
}

