//! Queued IPC call publication, wake/handoff custody, pager edge, and reply deadlines.
//!
//! - **Owner:** `kernel-compat` owns queued call publication with priority
//!   custody, queue-full retry, post-publish wake/handoff, the pending pager
//!   control-request edge, and caller-side service reply deadlines.
//! - **Boundary:** payloads, attached handle lists, service wire deadlines,
//!   and timeout caps are validated before enqueueing or arming waits.
//! - **Lifecycle:** refuse raw/preemption-disabled callers before enqueue,
//!   retain payload on queue-full retry, transfer custody once on handoff or
//!   cancel the exact reply on refusal, and disarm deadline waiters on exit.
//! - **Concurrency:** `PAGER_CONTROL_REQUEST_PENDING` uses full SeqCst fences
//!   paired with the pager fault wait arm/recheck; `enqueue_wake_after_published`
//!   accepts only proven terminal custody settlement on bind refusal.
//! - **Failure:** allocator failure, missing custody, refused handoff, or
//!   expired deadline returns a typed errno without leaking reservations.
//! - **Forbidden:** no retry of publication after success, no widened wire
//!   deadline past class caps, and no silent bypass of scheduling custody.
//! - **Evidence:** `synchronous-ipc-handoff`, `ipc-reply-deadline`, and
//!   `compat-pager-control-request`.

use super::*;
use super::diagnostics;
use super::ipc_call_admission;
use super::pager_control_request;

/// Diagnostic count of caller-side service reply deadline expiries.
pub(in crate::user::syscall::linux) static SERVICE_REPLY_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
pub(in crate::user::syscall::linux) const EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES: u64 = 8;

/// Publishes one synchronous call from the current task and wakes the parked
/// receiver, reserving the scheduling-context custody every reply completion
/// requires. Kernel-originated callers (the pager dispatch worker) must use
/// this rather than a bare `enqueue_call`, which publishes no custody and
/// panics the reply path.
/// Set when a control request is published to the pager's service endpoint,
/// cleared by the rendezvous wait once it has decided to service it.
///
/// The pager blocks on a fixed fault rendezvous, not on an endpoint receive,
/// so it has two independent arrival sources and can only wait on one of them
/// directly. This is the published edge for the other source: the wait arms,
/// re-checks this flag, and returns `EAGAIN` when it is set, exactly as it
/// already re-checks for a fault reservation after arming.
///
/// A spurious `true` costs one extra loop through the pager's receive path and
/// nothing else. A missed `true` costs a full reply deadline, which is why the
/// flag is published *before* the wake rather than instead of it.
static PAGER_CONTROL_REQUEST_PENDING: pager_control_request::PagerControlRequest =
    pager_control_request::PagerControlRequest::new();

/// Consumes the pending-control-request edge. Called by the rendezvous wait
/// after it has armed, so no request published before the arm is lost.
pub(in crate::user::syscall::linux) fn take_pending_pager_control_request() -> bool {
    // The arm/recheck pair is store-buffering: see `pager_control_request`.
    PAGER_CONTROL_REQUEST_PENDING.take()
}

/// Byte-service and register fallbacks keep their own reply collectors and
/// ordinary wake. Publication, priority custody and backpressure are shared.
pub(in crate::user::syscall::linux) fn enqueue_call_and_wake(
    endpoint: KernelEndpointHandle,
    request: &[u8],
    deadline_at: Deadline,
) -> Result<KernelReplyHandle, i64> {
    let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
    let enqueued = publish_queued_call(
        endpoint, task_id, || kernel_ipc_runtime::api::EndpointPayload::try_from_slice(request),
        &[], deadline_at,
    )?;
    enqueue_wake_after_published(
        endpoint, task_id, enqueued.reply, enqueued.receiver_to_wake,
        enqueued.receiver_owner_process, phase_mark(),
    )
}

/// Service transfers bring an absolute end, not a relative timeout. Keep
/// their trace association on the exact reply returned by publication.
#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) enum QueuedOrigin<'a> {
    Timed(u64),
    ServiceTransfer { service_id: u64, request: &'a [u8], handoff: bool },
}

pub(in crate::user::syscall::linux) struct QueuedReply {
    pub(in crate::user::syscall::linux) response: kernel_ipc_runtime::api::EndpointPayload,
    pub(in crate::user::syscall::linux) handles: Vec<KernelTransferredHandle>,
    /// Publication precedes both the ordinary wake and a blocking handoff.
    pub(in crate::user::syscall::linux) send_ticks: u64,
}

/// Materialize a borrowed request only after raw-context refusal. Retain the
/// exact payload on saturation; success transfers it irrevocably to IPC.
fn publish_queued_call(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    payload: impl FnOnce() -> Result<kernel_ipc_runtime::api::EndpointPayload, kernel_ipc_runtime::api::IpcError>,
    attached_handles: &[KernelTransferredHandle],
    deadline_at: Deadline,
) -> Result<kernel_ipc_runtime::api::EnqueuedCall, i64> {
    if nucleus_core::util::lockdep::preemption_disabled()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return Err(LINUX_ENOSPC);
    }
    let mut req = payload().map_err(ipc_error_to_linux_errno)?;
    let mut retries: u64 = 0;
    loop {
        let admission = ipc_call_admission::reserve(task_id)?;
        let enqueue_mark = phase_mark();
        match kernel_ipc_runtime::api::enqueue_endpoint_call_with_handles_priority_custody_owned(
            endpoint,
            task_id,
            req,
            attached_handles,
            admission.priority,
            admission.scheduling_context,
            multitask::current_user_job_charge_group(),
        ) {
            Ok(enqueued) => {
                let _ = charge_phase(IpcCallPhase::EnqueueRuntime, enqueue_mark);
                return Ok(enqueued);
            }
            Err((error, queue_full, rejected_req)) => {
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                if error != kernel_ipc_runtime::api::IpcError::NoMemory {
                    return Err(ipc_error_to_linux_errno(error));
                }
                // A Job refusal and an allocator failure are terminal even
                // if another producer saturated this endpoint concurrently.
                if !queue_full { return Err(LINUX_ENOMEM); }
                let retry_mark = phase_mark();
                retries = retries.saturating_add(1);
                nucleus_core::debug::ipc_tail::record_task_tail_event(
                    nucleus_core::debug::ipc_tail::IpcTailEventKind::QueueFullRetry,
                    1,
                    0,
                    endpoint.raw(),
                    retries,
                );
                if reply_deadline_expired(deadline_at) { return Err(LINUX_ETIMEDOUT); }
                if retries == 1 {
                    multitask::yield_now();
                } else {
                    let should_wake = || {
                        reply_deadline_expired(deadline_at)
                            || !kernel_ipc_runtime::api::endpoint::pending_queue_full(endpoint)
                    };
                    crate::arch::rtc::sleep_nanos_unless_with_post_arm(
                        1_000_000,
                        should_wake,
                        should_wake,
                    );
                }
                if reply_deadline_expired(deadline_at) {
                    return Err(LINUX_ETIMEDOUT);
                }
                req = rejected_req;
                let _ = charge_phase(IpcCallPhase::CallQueueFullRetry, retry_mark);
            }
        }
    }
}

/// Both handoff and ordinary wake consume the same published reply, including
/// transfer custody. Neither path may retry publication.
pub(in crate::user::syscall::linux) fn call_queued_and_wait_payload(
    endpoint: KernelEndpointHandle,
    request: kernel_ipc_runtime::api::EndpointPayload,
    attached_handles: &[KernelTransferredHandle],
    handle_capacity: usize,
    deadline_at: Deadline,
    origin: QueuedOrigin<'_>,
) -> Result<QueuedReply, i64> {
    let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
    let enqueued = publish_queued_call(endpoint, task_id, || Ok(request), attached_handles, deadline_at)?;
    let wake_mark = phase_mark();
    let kernel_ipc_runtime::api::EnqueuedCall {
        reply,
        receiver_to_wake,
        receiver_owner_process,
    } = enqueued;

    let send_ticks = crate::arch::rtc::ticks();
    let allow_handoff = match origin {
        QueuedOrigin::Timed(_) => true,
        QueuedOrigin::ServiceTransfer { service_id, request, handoff } => {
            #[cfg(rustos_ipc_phase_profile)]
            diagnostics::tag_queued_service_call(reply, service_id, request);
            #[cfg(not(rustos_ipc_phase_profile))]
            let _ = (service_id, request);
            handoff
        }
    };
    let wait = |reply| {
        let (response, handles) = match origin {
            QueuedOrigin::Timed(timeout_ms) => wait_for_service_reply_with_handles_and_deadline_payload(
                reply, handle_capacity, deadline_at, timeout_ms,
            ),
            QueuedOrigin::ServiceTransfer { .. } => {
                wait_for_reply_with_deadline(reply, handle_capacity, deadline_at)
            }
        }?;
        Ok(QueuedReply { response, handles, send_ticks })
    };

    // Q3 fast queued handoff: when an idle server task was popped from the endpoint
    // and we can directly arm + switch to it before any response exists, reuse the
    // scheduler's direct same-CPU IPC switch (`ipc_lane`) instead of doing a
    // generic wakeup followed by a separate blocking yield.
    let mut receiver_to_wake = receiver_to_wake;
    if allow_handoff
        && let Some(receiver_task_id) = receiver_to_wake.as_ref().map(|claim| claim.task_id())
        && !reply_deadline_expired(deadline_at)
        && multitask::arm_block_current_task_on_reply(reply.raw())
    {
        if kernel_ipc_runtime::api::endpoint::reply_is_known_pending(reply)
            && arm_reply_deadline_waiter(task_id, deadline_at)
        {
            let handoff = multitask::commit_fast_ipc_call_handoff_and_yield(
                endpoint.raw(),
                reply.raw(),
                receiver_task_id,
            );
            disarm_reply_deadline_waiter(task_id);
            if matches!(
                handoff,
                multitask::FastIpcCallHandoffOutcome::CommittedSameCpu
                    | multitask::FastIpcCallHandoffOutcome::CommittedCrossCpu
            ) {
                if let Some(claim) = receiver_to_wake.take() {
                    claim.commit();
                }
                let _ = charge_phase(IpcCallPhase::EnqueueWake, wake_mark);
                // The handoff can resume at the deadline. Use the same
                // first poll and retirement rules as an ordinary queued wait.
                return wait(reply);
            }
            kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'q', handoff as u8, receiver_task_id);
        }
        let _ = multitask::cancel_block_current_task();
    }

    let reply = enqueue_wake_after_published(
        endpoint,
        task_id,
        reply,
        receiver_to_wake,
        receiver_owner_process,
        wake_mark,
    )?;
    wait(reply)
}

fn enqueue_wake_after_published(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    reply: KernelReplyHandle,
    receiver_to_wake: Option<kernel_ipc_runtime::api::ReceiverReservation>,
    receiver_process_id: Option<u64>,
    wake_mark: u64,
) -> Result<KernelReplyHandle, i64> {
    // Transfer the temporary reservation to the immutable reply identity as
    // soon as publication returns. A process worker can dequeue on another
    // CPU before this sender reaches its wake transaction; reply ownership
    // makes that race idempotent and gives cancellation an exact edge.
    let mut donation_admitted = multitask::attach_reserved_ipc_priority(reply.raw(), task_id);
    if receiver_to_wake.is_none() {
        // No receiver is parked, so no concrete worker owns this request yet.
        // Keep custody AwaitingReceiver on the reply; selecting an arbitrary
        // runnable process worker here could bind caller budget to a worker
        // still serving a different reply. The exact IPC_RECV worker performs
        // the one allowed bind before it observes the request.
        if let Some(receiver_process_id) = receiver_process_id {
            let _ = multitask::set_next_process_pick_hint(receiver_process_id);
        }
    }
    // The pager's fixed rendezvous wait is not an endpoint receive, so the
    // enqueue above finds no parked receiver for it and the hint path can only
    // publish a pick preference - which cannot unblock a blocked task. pagerd
    // therefore used to serve its control plane only as a side effect of fault
    // traffic: an admission call issued while pagerd was parked waited for the
    // next page fault, or spent its whole reply deadline if none arrived.
    // Anonymous `mmap` admission consequently cost a per-mapping timeout and
    // then fell back to eager mapping, which is how demand paging could be off
    // for a whole boot with nothing reporting it.
    //
    // The exclusion is capability-exact and lock-free, so no other service
    // reaches this and no registry lock is taken on the call path.
    if receiver_to_wake.is_none()
        && let Some(receiver_process_id) = receiver_process_id
        && process_owns_pager_policy(receiver_process_id)
        && {
            // Publish the pending request before the wake. The wake only
            // reaches a pager that is already blocked or armed; a request that
            // lands in the window between the pager's own receive attempt and
            // its next wait arm would otherwise be a lost wakeup, and the
            // caller would spend its whole reply deadline. The rendezvous wait
            // re-checks this flag after arming, which closes that window the
            // same way the fault re-check closes the fault one.
            // The SeqCst fence inside `publish` pairs with the one in
            // take_pending_pager_control_request; the edge is published before
            // the lookup of the armed worker so the re-check cannot miss it.
            PAGER_CONTROL_REQUEST_PENDING.publish();
            true
        }
        && let Some(pager_task_id) =
            multitask::wake_pager_service_waiter_for_process(receiver_process_id)
    {
        // Hint the pager it just woke, not the caller: the caller is about to
        // block on its reply, and the request cannot be served until the pager
        // runs.
        let _ = multitask::set_next_pick_hint(pager_task_id);
        ipc_trace!(
            "ipc call woke parked pager control plane: endpoint={} pager_task={}",
            endpoint.raw(),
            pager_task_id,
        );
    }
    if let Some(claim) = receiver_to_wake {
        let receiver_task_id = claim.task_id();
        // The reply capability is the lifetime authority for this donation.
        // Install it before the wake/handoff so a User-class server that is
        // directly needed by a System caller is eligible for the very next
        // pick, rather than being indefinitely deferred by unrelated System
        // pollers.
        // Original caller funding and exact endpoint receive pending phase
        // span bind/wake/FIFO without a directory guard. This cold producer
        // leaves the sender Running/unarmed; wait_for_reply arbitrates a fast
        // reverse reply and performs the later wait commit and yield.
        let handoff = match ipc_call_admission::retry_transient_receiver_refusal(
            || {
                multitask::commit_ipc_call_handoff(
                    endpoint.raw(),
                    reply.raw(),
                    task_id,
                    receiver_task_id,
                )
            },
            || multitask::endpoint_receive_wait(receiver_task_id, endpoint.raw()).is_waiting(),
        ) {
            Ok(handoff) => handoff,
            Err(refusal) => {
                kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'e', refusal as u8, receiver_task_id);
                // Classify the exact original transport edge only after all
                // scheduler loans returned. This observation is not a wake or
                // permission to replace the original scheduling context.
                if ipc_call_admission::refused_wake_can_keep_delivered_reply(
                    reply,
                    task_id,
                    donation_admitted,
                ) {
                    abort_unwoken_receiver(endpoint, claim);
                    return Ok(reply);
                }
                // Failure-only, after every scheduler loan returned. Preserve
                // exact reply/receiver and the refusal; no success-path output
                // or new scheduling authority is introduced by this record.
                // Bits 8..10 record which keep-delivered-reply proof failed:
                // donation admitted, custody already returned, request taken
                // with custody retained. One failed 8-vCPU boot cancelled an
                // in-flight request here and nothing said which proof missed.
                let proofs = u64::from(donation_admitted) << 8
                    | u64::from(kernel_ipc_runtime::api::endpoint_reply_custody_returned(
                        reply, task_id,
                    )) << 9
                    | u64::from(
                        kernel_ipc_runtime::api::endpoint::received_request_retains_custody(
                            reply, task_id,
                        ),
                    ) << 10
                    | u64::from(
                        kernel_ipc_runtime::api::endpoint::received_request_custody_conditions(
                            reply, task_id,
                        ),
                    ) << 12;
                debug::record_milestone(
                    debug::LogCategory::Compat,
                    "ipc-donation-handoff-refused",
                    reply.raw(),
                    ((receiver_task_id & 0xffff_ffff) << 32) | proofs | refusal as u64,
                );
                cancel_reply_wait(reply, task_id, ReplyCancelReason::SchedulingCustody);
                let wait = multitask::endpoint_receive_wait(receiver_task_id, endpoint.raw());
                claim.abort(wait.is_waiting());
                return Err(LINUX_ENOSPC);
            }
        };
        donation_admitted |= handoff.inherited;
        if handoff.woke {
            claim.commit();
        } else {
            kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'n', u8::from(handoff.inherited), receiver_task_id);
            abort_unwoken_receiver(endpoint, claim);
        }
        ipc_trace!(
            "ipc call wake: endpoint={} receiver_task={} woke={} inherited={}",
            endpoint.raw(),
            receiver_task_id,
            handoff.woke,
            handoff.inherited,
        );
    }
    let _ = charge_phase(IpcCallPhase::EnqueueWake, wake_mark);
    if !donation_admitted {
        // Reply publication and scheduling-context custody are one admission
        // contract. Continuing here would let a passive server consume its
        // native/domain budget for caller work and silently bypass temporal
        // isolation. Reclaim the exact published reply and its custody before
        // reporting bounded capacity failure.
        // A racing receiver may have bound, replied, and settled the exact
        // edge before this sender acquired the scheduler. Accept only the IPC
        // runtime's exact live-reply proof of that terminal transition. Any
        // other missing edge is cancelled fail-closed instead of panicking the
        // whole system or silently running a passive server on native budget.
        if !multitask::attach_reserved_ipc_priority(reply.raw(), task_id) {
            if kernel_ipc_runtime::api::endpoint_reply_custody_returned(reply, task_id) {
                debug::record_milestone(
                    debug::LogCategory::Sched,
                    "ipc-scheduling-custody-settled-before-sender-bind",
                    task_id,
                    reply.raw(),
                );
                return Ok(reply);
            }
            cancel_reply_wait(reply, task_id, ReplyCancelReason::SchedulingCustody);
            return Err(LINUX_ENOSPC);
        }
        cancel_reply_wait(reply, task_id, ReplyCancelReason::SchedulingCustody);
        debug::record_milestone(
            debug::LogCategory::Sched,
            "ipc-scheduling-custody-bind-rejected",
            task_id,
            reply.raw(),
        );
        return Err(LINUX_ENOSPC);
    }
    Ok(reply)
}

/// The enqueue claimed `claim`'s receiver but the handoff left the request
/// queued without delivering a wake (a withdrawn receive phase, a racing
/// receiver, or a refused wake that kept the delivered reply). The entry never
/// left the endpoint's list, so a receiver that still holds its receive wait
/// stays reachable by the next request; release the claim and ask the
/// scheduler to wake it once more (a paired receiver is replayed by the
/// scheduler's wake retry at its owning CPU). A receiver that no longer waits
/// on the endpoint has a stale entry, which the abort withdraws.
fn abort_unwoken_receiver(
    endpoint: KernelEndpointHandle,
    claim: kernel_ipc_runtime::api::ReceiverReservation,
) {
    let receiver = claim.task_id();
    let wait = multitask::endpoint_receive_wait(receiver, endpoint.raw());
    claim.abort(wait.is_waiting());
    if !wait.is_waiting() {
        return;
    }
    if !multitask::wake_task(receiver) && wait != multitask::ReceiveWait::Paired {
        kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'Z', 0, receiver);
        debug::record_milestone(
            debug::LogCategory::Compat,
            "ipc-unwoken-receiver-wake-refused",
            endpoint.raw(),
            receiver,
        );
    }
}


pub(in crate::user::syscall::linux) fn wait_for_service_reply_with_deadline_at(
    reply: KernelReplyHandle,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<Vec<u8>, i64> {
    wait_for_service_reply_with_handles_and_deadline(reply, 0, deadline_at, timeout_ms)
        .map(|(response, _)| response)
}

/// Publishes the exact caller-side deadline that a service reply missed.
///
/// Bounded to the first few occurrences and then to exponentially spaced
/// counts, matching the reply-rejection diagnostics this pairs with.
fn record_service_reply_timeout(reply: KernelReplyHandle, timeout_ms: u64, errno: i64) {
    // ORDERING: Relaxed is exact; this counter owns diagnostics only and
    // orders nothing.
    let total = SERVICE_REPLY_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES && !total.is_power_of_two() {
        return;
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "ipc-service-reply-timeout",
        reply.raw(),
        ((timeout_ms & 0xffff_ffff) << 32) | (errno.unsigned_abs() & 0xffff_ffff),
    );
}

fn wait_for_service_reply_with_handles_and_deadline(
    reply: KernelReplyHandle,
    handle_capacity: usize,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<(Vec<u8>, Vec<KernelTransferredHandle>), i64> {
    wait_for_service_reply_with_handles_and_deadline_payload(
        reply,
        handle_capacity,
        deadline_at,
        timeout_ms,
    )
    .map(|(payload, handles)| (payload.into_vec(), handles))
}

fn wait_for_service_reply_with_handles_and_deadline_payload(
    reply: KernelReplyHandle,
    handle_capacity: usize,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<(kernel_ipc_runtime::api::EndpointPayload, Vec<KernelTransferredHandle>), i64> {
    match reply_wait::wait_for_reply_with_deadline(reply, handle_capacity, deadline_at) {
        Ok(response) => Ok(response),
        Err(errno) => {
            // An abandoned reply capability is the start of a failure chain
            // that surfaces far from here: the service replies late, the reply
            // is rejected, a capability is never installed, and the next call
            // returns a permission error. Recording the exact deadline that
            // expired is what makes that chain attributable to its cause
            // instead of to the permission error it eventually looks like.
            record_service_reply_timeout(reply, timeout_ms, errno);
            Err(errno)
        }
    }
}

pub(in crate::user::syscall::linux) fn service_ipc_deadline_after(timeout_ms: u64) -> crate::arch::rtc::Deadline {
    crate::arch::rtc::Deadline::after_millis(timeout_ms)
}

/// A netd ABI v7 request carries the initiator's `CLOCK_MONOTONIC` end
/// instant. Deadlines are clocksource nanoseconds, so the waiter is armed on
/// exactly that instant and can neither expire early nor outlive the deadline
/// its initiator published.
/// The wire value is clamped to the already-admitted relative class cap, so
/// untrusted input cannot widen a caller's timeout. Other service requests
/// retain their established relative behavior.
pub(in crate::user::syscall::linux) fn netd_deadline_from_request(request: &[u8]) -> Option<crate::arch::rtc::Deadline> {
    if request.len() < NETD_IPC_REQUEST_HEADER_SIZE {
        return None;
    }
    let version = u16::from_ne_bytes(request.get(..size_of::<u16>())?.try_into().ok()?);
    if version != NETD_IPC_ABI_VERSION {
        return None;
    }
    let offset = core::mem::offset_of!(NetdIpcRequest, deadline_ns);
    let bytes = request.get(offset..offset.checked_add(size_of::<u64>())?)?;
    let deadline_ns = u64::from_ne_bytes(bytes.try_into().ok()?);
    (deadline_ns != 0).then(|| crate::arch::rtc::Deadline::at_monotonic_nanos(deadline_ns))
}

pub(in crate::user::syscall::linux) fn bounded_netd_reply_deadline(
    relative_deadline: crate::arch::rtc::Deadline,
    request: &[u8],
) -> crate::arch::rtc::Deadline {
    netd_deadline_from_request(request)
        .map_or(relative_deadline, |wire_deadline| {
            wire_deadline.min(relative_deadline)
        })
}

/// Classify a bounded library read for queued reply authority. Exact cold
/// reads and immutable warm discovery both carry an absolute end. A zero end
/// keeps receive-thread authority. The VFS owner still validates operation and
/// sender; inspect only the already-copied request image.
pub(in crate::user::syscall::linux) fn vfs_detached_library_deadline_ns(service_id: u64, request: &[u8]) -> Option<u64> {
    use rustos_user_abi::syscall::VfsLibraryReadRoute;

    if service_id != linux_abi::IPC_SERVICE_VFSD {
        return None;
    }
    VfsLibraryReadRoute::from_wire(request)?.detached_deadline_ns()
}

pub(in crate::user::syscall::linux) fn service_reply_deadline_for_service(
    service_id: u64,
    request: &[u8],
    timeout_ms: u64,
) -> crate::arch::rtc::Deadline {
    let relative_deadline = service_ipc_deadline_after(timeout_ms);
    if service_id == linux_abi::IPC_SERVICE_NETD {
        return bounded_netd_reply_deadline(relative_deadline, request);
    }
    vfs_detached_library_deadline_ns(service_id, request).map_or(relative_deadline, |end| {
        Deadline::at_monotonic_nanos(end).min(relative_deadline)
    })
}

/// Derives the reply deadline from the service identity captured by call authorization.
/// Re-reading the publication table here would both duplicate the hot-path lookup and
/// risk classifying a different publication epoch than the one that granted the call.

pub(in crate::user::syscall::linux) fn service_reply_deadline_for_authorized_service(
    service_id: Option<u64>,
    request: &[u8],
    timeout_ms: u64,
) -> crate::arch::rtc::Deadline {
    match service_id {
        Some(service_id) => {
            service_reply_deadline_for_service(service_id, request, timeout_ms)
        }
        None => service_ipc_deadline_after(timeout_ms),
    }
}

pub(in crate::user::syscall::linux) fn reply_deadline_expired(deadline_at: crate::arch::rtc::Deadline) -> bool {
    deadline_at.reached()
}
