//! Queued endpoint call validation, enqueueing, receiver authorization,
//! receiver waiter registration, and queued receive entry points.
//!
//! - **Owner:** `kernel-ipc-runtime::ipc` owns queued message admission,
//!   cross-object binding verification, and endpoint-owner authorization.
//! - **Boundary:** Request lengths, transfer-handle counts/rights, and donor
//!   task IDs are validated before allocating or acquiring slot locks.
//! - **Lifecycle:** Bill kmem -> insert unpublished message -> insert reply ->
//!   verify binding and publish under endpoint lock -> return wake reservation.
//! - **Concurrency:** Endpoint lock precedes message lock; no heap allocation
//!   occurs while holding any slot lock.
//! - **Failure:** Any insertion, queue-full, or binding failure removes the
//!   unpublished message/reply, refunds kmem via Drop, and returns the payload.
//! - **Forbidden:** No empty or oversized queued request, no publishing a
//!   mismatched `(endpoint_id, reply_id)` binding, and no stale waiter leak.
//! - **Evidence:** `ipc-call`, `endpoint-lifecycle`, and
//!   `endpoint_enqueue_rejects_cross_endpoint_reply_binding`.

use alloc::vec::Vec;

#[cfg(test)]
use super::EndpointEnqueueBindingFault;
use super::endpoint_priority::{EndpointCallPriority, EndpointObject};
use super::reply_publication::{clear_reply_publication, insert_reply_object};
use super::{
    ENDPOINTS, ENDPOINT_MESSAGES, EndpointMessageObject, EndpointOwner, EndpointPayload,
    EndpointReceivedWithSender, EnqueuedCall, IpcError, KernelEndpointHandle, KernelReplyHandle,
    KernelTransferredHandle, MAX_ENDPOINT_INLINE_MESSAGE_BYTES, MAX_ENDPOINT_PENDING_MESSAGES,
    MAX_ENDPOINT_TRANSFER_HANDLES, MessageKmemGuard, REPLIES, ReceiverReservation, ReplyObject,
    ReplySchedulingContextCustody, endpoint_receive, message_kmem_bytes,
};
#[cfg(test)]
use super::{ENDPOINT_ENQUEUE_BINDING_FAULT, EndpointReceived, IPC_FAST_INLINE_BYTES};

pub fn validate_endpoint_request_shape(
    endpoint: KernelEndpointHandle,
    request_len: usize,
    count: usize,
) -> Result<(), IpcError> {
    ENDPOINTS
        .with(endpoint.raw(), |object| {
            if request_len == 0 || request_len > object.max_request_bytes {
                return Err(IpcError::InvalidArgument);
            }
            if count > object.max_request_handles {
                Err(IpcError::InvalidArgument)
            } else {
                Ok(())
            }
        })
        .ok_or(IpcError::InvalidHandle)?
}

pub(super) fn validate_endpoint_transfer_handles(
    attached_handles: &[KernelTransferredHandle],
) -> Result<(), IpcError> {
    if attached_handles.len() > MAX_ENDPOINT_TRANSFER_HANDLES {
        return Err(IpcError::InvalidArgument);
    }
    if attached_handles
        .iter()
        .any(|handle| !handle.is_transferable())
    {
        return Err(IpcError::InvalidArgument);
    }
    Ok(())
}

pub fn enqueue_endpoint_call(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    enqueue_endpoint_call_with_handles(endpoint, caller_task_id, request, &[])
}

pub fn enqueue_endpoint_call_with_handles(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
    attached_handles: &[KernelTransferredHandle],
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    enqueue_endpoint_call_with_handles_and_priority(
        endpoint,
        caller_task_id,
        request,
        attached_handles,
        EndpointCallPriority::Ordinary,
    )
}

pub fn enqueue_endpoint_call_with_handles_and_priority(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    enqueue_endpoint_call_with_handles_priority_and_optional_custody(
        endpoint,
        caller_task_id,
        request,
        attached_handles,
        priority,
        None,
        None,
    )
}

pub fn enqueue_endpoint_call_with_handles_priority_and_custody(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
    scheduling_context: ReplySchedulingContextCustody,
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    enqueue_endpoint_call_with_handles_priority_custody_in_group(
        endpoint,
        caller_task_id,
        request,
        attached_handles,
        priority,
        scheduling_context,
        None,
    )
}

pub fn enqueue_endpoint_call_with_handles_priority_custody_in_group(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
    scheduling_context: ReplySchedulingContextCustody,
    kmem_group: Option<usize>,
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    if scheduling_context.donor_task_id() != caller_task_id {
        return Err(IpcError::InvalidArgument);
    }
    enqueue_endpoint_call_with_handles_priority_and_optional_custody(
        endpoint,
        caller_task_id,
        request,
        attached_handles,
        priority,
        Some(scheduling_context),
        kmem_group,
    )
}

fn enqueue_endpoint_call_with_handles_priority_and_optional_custody(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
    scheduling_context: Option<ReplySchedulingContextCustody>,
    kmem_group: Option<usize>,
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    enqueue_endpoint_call_with_handles_faultable(
        endpoint,
        caller_task_id,
        request,
        attached_handles,
        priority,
        scheduling_context,
        kmem_group,
        rustos_fault_injection::should_fail("ipc.endpoint.enqueue"),
    )
}

fn endpoint_queue_is_full(endpoint: &EndpointObject) -> bool {
    endpoint.pending_len() >= MAX_ENDPOINT_PENDING_MESSAGES
}

pub fn enqueue_endpoint_call_with_handles_priority_custody_owned(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: EndpointPayload,
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
    scheduling_context: ReplySchedulingContextCustody,
    kmem_group: Option<usize>,
) -> Result<EnqueuedCall, (IpcError, bool, EndpointPayload)> {
    if scheduling_context.donor_task_id() != caller_task_id {
        return Err((IpcError::InvalidArgument, false, request));
    }
    enqueue_endpoint_call_with_handles_owned_faultable(
        endpoint,
        caller_task_id,
        request,
        attached_handles,
        priority,
        Some(scheduling_context),
        kmem_group,
        rustos_fault_injection::should_fail("ipc.endpoint.enqueue"),
    )
}

pub(super) fn enqueue_endpoint_call_with_handles_faultable(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: &[u8],
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
    scheduling_context: Option<ReplySchedulingContextCustody>,
    kmem_group: Option<usize>,
    injected_failure: bool,
) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
    let payload = EndpointPayload::try_from_slice(request)?;
    enqueue_endpoint_call_with_handles_owned_faultable(
        endpoint,
        caller_task_id,
        payload,
        attached_handles,
        priority,
        scheduling_context,
        kmem_group,
        injected_failure,
    )
    .map(|enqueued| (enqueued.reply, enqueued.receiver_to_wake))
    .map_err(|(err, _, _)| err)
}

pub(super) fn enqueue_endpoint_call_with_handles_owned_faultable(
    endpoint: KernelEndpointHandle,
    caller_task_id: u64,
    request: EndpointPayload,
    attached_handles: &[KernelTransferredHandle],
    priority: EndpointCallPriority,
    scheduling_context: Option<ReplySchedulingContextCustody>,
    kmem_group: Option<usize>,
    injected_failure: bool,
) -> Result<EnqueuedCall, (IpcError, bool, EndpointPayload)> {
    if request.is_empty() || request.len() > MAX_ENDPOINT_INLINE_MESSAGE_BYTES {
        return Err((IpcError::InvalidArgument, false, request));
    }
    if let Err(err) = validate_endpoint_transfer_handles(attached_handles) {
        return Err((err, false, request));
    }
    if injected_failure {
        return Err((IpcError::NoMemory, false, request));
    }
    let message_kmem = match kmem_group {
        Some(group) => {
            let bytes = message_kmem_bytes(request.len());
            if !kernel_mm::api::kmem_charge::try_charge(
                kernel_mm::api::kmem_charge::Class::IpcMessage,
                group,
                bytes,
            ) {
                return Err((IpcError::NoMemory, false, request));
            }
            Some((group, bytes))
        }
        None => None,
    };
    let mut kmem_guard = MessageKmemGuard(message_kmem);

    let receiver_owner = match ENDPOINTS.with_mut(endpoint.raw(), |endpoint| {
        if request.len() > endpoint.max_request_bytes {
            return Err((IpcError::InvalidArgument, false));
        }
        if attached_handles.len() > endpoint.max_request_handles {
            return Err((IpcError::InvalidArgument, false));
        }
        if endpoint_queue_is_full(endpoint) {
            endpoint.queue_full_hits = endpoint.queue_full_hits.wrapping_add(1);
            return Err((IpcError::NoMemory, true));
        }
        Ok(endpoint.owner)
    }) {
        Some(Ok(owner)) => owner,
        Some(Err((err, queue_full))) => return Err((err, queue_full, request)),
        None => return Err((IpcError::InvalidHandle, false, request)),
    };
    let receiver_owner_process = match receiver_owner {
        Some(EndpointOwner::Process(pid)) => Some(pid),
        _ => None,
    };

    let mut request_handles = Vec::new();
    if !attached_handles.is_empty() {
        if request_handles
            .try_reserve_exact(attached_handles.len() + MAX_ENDPOINT_TRANSFER_HANDLES)
            .is_err()
        {
            return Err((IpcError::NoMemory, false, request));
        }
        request_handles.extend_from_slice(attached_handles);
    }
    let message_id = match ENDPOINT_MESSAGES.insert(EndpointMessageObject {
        endpoint_id: endpoint.raw(),
        reply_id: 0,
        caller_task_id,
        published: false,
        request,
        attached_handles: request_handles,
        prepared_reply_handles: None,
        response: None,
        #[cfg(rustos_ipc_phase_profile)]
        timing: super::queued_timing::QueuedReplyTiming::default(),
        kmem: kmem_guard.0.take(),
    }) {
        Ok(message_id) => message_id,
        Err(mut rejected_msg) => {
            return Err((
                IpcError::NoMemory,
                false,
                core::mem::take(&mut rejected_msg.request),
            ));
        }
    };
    let reply_id = match insert_reply_object(ReplyObject {
        message_id,
        receiver_owner,
        used: false,
        consumed: false,
        scheduling_context,
        fast_frame: None,
    }) {
        Ok(reply_id) => reply_id,
        Err(_) => {
            let removed_req = ENDPOINT_MESSAGES
                .remove(message_id)
                .map(|mut msg| core::mem::take(&mut msg.request))
                .unwrap_or_default();
            return Err((IpcError::NoMemory, false, removed_req));
        }
    };
    #[cfg(test)]
    let binding_fault = *ENDPOINT_ENQUEUE_BINDING_FAULT.lock();

    let receiver_to_wake = ENDPOINTS.with_mut(endpoint.raw(), |endpoint_object| {
        if endpoint_queue_is_full(endpoint_object) {
            endpoint_object.queue_full_hits = endpoint_object.queue_full_hits.wrapping_add(1);
            return Err(true);
        }
        let published = ENDPOINT_MESSAGES.with_mut(message_id, |message| {
            message.reply_id = reply_id;
            #[cfg(test)]
            match binding_fault {
                Some(EndpointEnqueueBindingFault::EndpointId) => {
                    message.endpoint_id = message.endpoint_id.wrapping_add(1);
                }
                Some(EndpointEnqueueBindingFault::ReplyId) => {
                    message.reply_id = message.reply_id.wrapping_add(1);
                }
                None => {}
            }
            if message.endpoint_id != endpoint.raw() || message.reply_id != reply_id {
                return false;
            }
            message.published = true;
            #[cfg(rustos_ipc_phase_profile)]
            {
                message.timing.enqueued_tsc = nucleus_core::debug::phase_profile::phase_now();
            }
            true
        });
        if published != Some(true) {
            return Err(false);
        }
        endpoint_object.push_pending(priority, message_id);
        let depth = endpoint_object.pending_len() as u64;
        nucleus_core::debug::ipc_tail::record_task_tail_event(
            nucleus_core::debug::ipc_tail::IpcTailEventKind::EnqueueReq,
            priority as u8,
            caller_task_id as u32,
            endpoint.raw(),
            depth,
        );
        let claimed = endpoint_object.reserve_receiver(reply_id, caller_task_id);
        endpoint_object
            .history
            .record(b'E', depth.min(255) as u8, claimed.unwrap_or(0));
        Ok(match claimed {
            Some(task_id) => Some((task_id, reply_id)),
            None => match endpoint_object.owner {
                Some(EndpointOwner::Task(task_id)) if task_id != caller_task_id => {
                    Some((task_id, 0))
                }
                _ => None,
            },
        })
    });
    let receiver_to_wake = match receiver_to_wake {
        Some(Ok(wake)) => wake.map(|(task_id, token)| {
            if token == 0 {
                ReceiverReservation::owner_fallback(endpoint, task_id)
            } else {
                ReceiverReservation::claimed(endpoint, task_id, token)
            }
        }),
        Some(Err(queue_full)) => {
            clear_reply_publication(reply_id);
            let _ = REPLIES.remove(reply_id);
            let removed_req = ENDPOINT_MESSAGES
                .remove(message_id)
                .map(|mut msg| core::mem::take(&mut msg.request))
                .unwrap_or_default();
            return Err((IpcError::NoMemory, queue_full, removed_req));
        }
        None => {
            clear_reply_publication(reply_id);
            let _ = REPLIES.remove(reply_id);
            let removed_req = ENDPOINT_MESSAGES
                .remove(message_id)
                .map(|mut msg| core::mem::take(&mut msg.request))
                .unwrap_or_default();
            return Err((IpcError::InvalidHandle, false, removed_req));
        }
    };

    Ok(EnqueuedCall {
        reply: KernelReplyHandle::from_raw(reply_id),
        receiver_to_wake,
        receiver_owner_process,
    })
}

pub fn endpoint_pending_queue_full(endpoint: KernelEndpointHandle) -> bool {
    ENDPOINTS.with(endpoint.raw(), |endpoint_object| {
        endpoint_queue_is_full(endpoint_object)
    }) == Some(true)
}

pub fn endpoint_queue_full_hits(endpoint: KernelEndpointHandle) -> Option<u64> {
    ENDPOINTS.with(endpoint.raw(), |endpoint_object| {
        endpoint_object.queue_full_hits
    })
}

#[cfg(test)]
pub fn recv_endpoint(
    endpoint: KernelEndpointHandle,
) -> Result<Option<(KernelReplyHandle, Vec<u8>)>, IpcError> {
    recv_endpoint_with_limits(endpoint, usize::MAX)
}

#[cfg(test)]
pub fn recv_endpoint_with_limits(
    endpoint: KernelEndpointHandle,
    request_capacity: usize,
) -> Result<Option<(KernelReplyHandle, Vec<u8>)>, IpcError> {
    let Some((reply, request, _handles)) =
        recv_endpoint_with_limits_and_handles(endpoint, request_capacity, 0)?
    else {
        return Ok(None);
    };
    Ok(Some((reply, request)))
}

#[cfg(test)]
pub fn recv_endpoint_with_limits_and_handles(
    endpoint: KernelEndpointHandle,
    request_capacity: usize,
    handle_capacity: usize,
) -> Result<Option<EndpointReceived>, IpcError> {
    let Some((reply, request, attached_handles, _caller_task_id)) =
        recv_endpoint_with_sender_and_limits(endpoint, request_capacity, handle_capacity)?
    else {
        return Ok(None);
    };
    Ok(Some((reply, request, attached_handles)))
}

pub fn recv_endpoint_with_sender_and_limits(
    endpoint: KernelEndpointHandle,
    request_capacity: usize,
    handle_capacity: usize,
) -> Result<Option<EndpointReceivedWithSender>, IpcError> {
    ENDPOINTS
        .with_mut(endpoint.raw(), |endpoint_object| {
            endpoint_receive::take_queued_request(
                endpoint_object,
                endpoint,
                request_capacity,
                handle_capacity,
            )
        })
        .ok_or(IpcError::InvalidHandle)?
}

#[cfg(test)]
pub fn authorize_endpoint_receiver(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
) -> Result<(), IpcError> {
    ENDPOINTS
        .with(endpoint.raw(), |endpoint_object| {
            endpoint_owner_allows(
                endpoint_object.owner,
                EndpointOwner::Task(receiver_task_id),
            )
        })
        .ok_or(IpcError::InvalidHandle)
        .and_then(|allowed| allowed.then_some(()).ok_or(IpcError::PermissionDenied))
}

pub fn authorize_endpoint_receiver_for_process(
    endpoint: KernelEndpointHandle,
    receiver_process_id: u64,
) -> Result<(), IpcError> {
    ENDPOINTS
        .with(endpoint.raw(), |endpoint_object| {
            endpoint_owner_allows(
                endpoint_object.owner,
                EndpointOwner::Process(receiver_process_id),
            )
        })
        .ok_or(IpcError::InvalidHandle)
        .and_then(|allowed| allowed.then_some(()).ok_or(IpcError::PermissionDenied))
}

pub(super) fn endpoint_owner_allows(owner: Option<EndpointOwner>, receiver: EndpointOwner) -> bool {
    owner.is_none_or(|owner| owner == receiver)
}

#[cfg(test)]
pub fn add_endpoint_receiver_waiter(
    endpoint: KernelEndpointHandle,
    task_id: u64,
) -> Result<bool, IpcError> {
    add_endpoint_receiver_waiter_with_capacity(endpoint, task_id, IPC_FAST_INLINE_BYTES)
}

pub fn add_endpoint_receiver_waiter_with_capacity(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    request_capacity: usize,
) -> Result<bool, IpcError> {
    ENDPOINTS
        .with_mut(endpoint.raw(), |endpoint_object| {
            if endpoint_object.has_pending() {
                return Ok(true);
            }
            if !endpoint_object.register_receiver(task_id, request_capacity) {
                return Err(IpcError::NoMemory);
            }
            Ok(false)
        })
        .ok_or(IpcError::InvalidHandle)?
}
