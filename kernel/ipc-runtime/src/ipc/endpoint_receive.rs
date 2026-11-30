//! Endpoint receive and waiter publication under one object-slot guard.
//!
//! - **Owner:** IPC runtime owns transport; the scheduler owns arm/commit.
//! - **Boundary:** callers authenticate the endpoint and receiver before entry.
//! - **Lifecycle:** after scheduler arm, consume one request or publish one
//!   bounded waiter. A non-waiting result requires the caller to cancel its arm.
//! - **Concurrency:** Endpoint -> Message/Reply; no scheduler or user copy here.
//! - **Failure:** capacity/identity rejection preserves the live request.
//! - **Forbidden:** no allocation, blocking, or policy decisions under the guard.
//! - **Evidence:** endpoint-receiver-wakeup and the receive transaction tests.

use super::*;

/// `Waiting` is endpoint publication, not a scheduler block commit. The caller
/// must still commit its arm; a concurrent wake may already have withdrawn it.
#[derive(Debug)]
pub enum EndpointReceive<const N: usize = IPC_FAST_INLINE_BYTES> {
    Fast(FastEndpointReceived<N>),
    Queued(EndpointReceivedWithSender),
    Waiting,
    Empty,
}

#[derive(Debug)]
pub enum EndpointReceivePayload<const N: usize = IPC_FAST_INLINE_BYTES> {
    Fast(FastEndpointReceived<N>),
    Queued(EndpointReceivedPayloadWithSender),
    Waiting,
    Empty,
}

/// Read-only observation of an already consumed QUEUED request, not a wake or
/// funding grant. A nonempty request was required at enqueue; only actual recv
/// takes it. The advisory message id never authorizes a recycled reply: both
/// exact objects are rejoined under Message -> Reply leaves before accepting.
pub fn received_request_retains_custody(reply: KernelReplyHandle, caller: u64) -> bool {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::received_request_retains_custody(reply.raw(), caller);
    }
    // A fast frame is received once its receiver took it (`RequestTaken` or
    // later) and is still owed a response while the reply is neither used nor
    // consumed. Without this, a call handed off through a fast frame whose
    // receiver had already taken it read as "custody lost" and was cancelled
    // under that receiver; a service launch failing this way stalled boot.
    let fast = REPLIES
        .with(reply.raw(), |object| {
            object.fast_frame.as_ref().map(|frame| {
                frame.caller_task_id == caller
                    && frame.state != FastCallState::RequestReady
                    && !(object.used || object.consumed)
                    && object.scheduling_context.is_some_and(|held| held.caller_task_id() == caller)
            })
        })
        .flatten();
    if let Some(fast) = fast {
        return fast;
    }
    let Some(message_id) = REPLIES.with(reply.raw(), |object| object.message_id) else {
        return false;
    };
    ENDPOINT_MESSAGES.with(message_id, |message| {
        if message.reply_id != reply.raw() || message.caller_task_id != caller
            || !message.published || !message.request.is_empty()
        {
            return false;
        }
        REPLIES.with(reply.raw(), |object| {
            object.message_id == message_id && !object.used && !object.consumed
                && object.fast_frame.is_none()
                && object.scheduling_context.is_some_and(|custody| custody.caller_task_id() == caller)
        }).unwrap_or(false)
    }).unwrap_or(false)
}

/// Read-only observation of a request still QUEUED on its endpoint with this
/// caller's scheduling-context custody on the live reply. A refused directed
/// handoff leaves such a request exactly where an enqueue with no parked
/// receiver leaves it: the next receive takes it and binds that custody, so the
/// caller waits for its reply instead of cancelling it. The check and the
/// eventual take race only toward `received_request_retains_custody`.
pub fn published_request_retains_custody(reply: KernelReplyHandle, caller: u64) -> bool {
    let Some(message_id) = REPLIES.with(reply.raw(), |object| object.message_id) else {
        return false;
    };
    ENDPOINT_MESSAGES.with(message_id, |message| {
        message.reply_id == reply.raw() && message.caller_task_id == caller && message.published
            // Bytes still present: queued, or received by a copying receive.
            // A taking receive is `received_request_retains_custody`'s case.
            && message.request.len() != 0
    }).unwrap_or(false)
        && REPLIES.with(reply.raw(), |object| {
            object.message_id == message_id
                && !(object.used || object.consumed)
                && object.fast_frame.is_none()
                && object.scheduling_context.is_some_and(|held| held.caller_task_id() == caller)
        }).unwrap_or(false)
}

/// Failure-only evidence: which `received_request_retains_custody` condition
/// held, one bit each (message found, identity, published, taken, reply joined,
/// unused, unconsumed, not fast, custody caller). Never an authority.
pub fn received_request_custody_conditions(reply: KernelReplyHandle, caller: u64) -> u16 {
    let Some(message_id) = REPLIES.with(reply.raw(), |object| object.message_id) else {
        return 0;
    };
    let message = ENDPOINT_MESSAGES.with(message_id, |message| {
        (message.reply_id == reply.raw() && message.caller_task_id == caller,
            message.published, message.request.is_empty())
    });
    let Some((identity, published, taken)) = message else {
        return 0;
    };
    let reply_bits = REPLIES.with(reply.raw(), |object| {
        u16::from(object.message_id == message_id) << 4
            | u16::from(!object.used) << 5
            | u16::from(!(object.consumed)) << 6
            | u16::from(object.fast_frame.is_none()) << 7
            | u16::from(object.scheduling_context.is_some_and(|c| c.caller_task_id() == caller)) << 8
    }).unwrap_or(0);
    1 | u16::from(identity) << 1 | u16::from(published) << 2 | u16::from(taken) << 3 | reply_bits
}

/// The receiver must arm its scheduler wait before calling with `may_wait`.
/// A queued request is considered even when `may_wait` is false (e.g. expiry).
/// All output bytes remain kernel-owned until the endpoint guard has dropped.
pub fn receive_or_wait(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
    handle_capacity: usize,
    may_wait: bool,
) -> Result<EndpointReceive, IpcError> {
    receive_or_wait_inline::<IPC_FAST_INLINE_BYTES>(endpoint, receiver_task_id, request_capacity, handle_capacity, may_wait)
}

/// Select a small fixed return image without changing transport or custody.
pub fn receive_or_wait_inline<const N: usize>(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
    handle_capacity: usize,
    may_wait: bool,
) -> Result<EndpointReceive<N>, IpcError> {
    match receive_or_wait_inline_payload::<N>(
        endpoint,
        receiver_task_id,
        request_capacity,
        handle_capacity,
        may_wait,
    )? {
        EndpointReceivePayload::Fast(received) => Ok(EndpointReceive::Fast(received)),
        EndpointReceivePayload::Queued((reply, payload, handles, caller)) => Ok(
            EndpointReceive::Queued((reply, payload.into_vec(), handles, caller)),
        ),
        EndpointReceivePayload::Waiting => Ok(EndpointReceive::Waiting),
        EndpointReceivePayload::Empty => Ok(EndpointReceive::Empty),
    }
}

pub fn receive_or_wait_inline_payload<const N: usize>(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
    handle_capacity: usize,
    may_wait: bool,
) -> Result<EndpointReceivePayload<N>, IpcError> {
    receive_or_wait_payload_with::<N>(
        endpoint,
        receiver_task_id,
        request_capacity,
        handle_capacity,
        may_wait,
        false,
    )
}

/// `receive_or_wait_inline_payload` for a *bounded* receiver that also treats
/// the endpoint's latched owner notification as a wake source.
///
/// A queued or fast request is always offered first. Only when none exists is
/// the latch taken: it is reported exactly like an expired wait
/// (`EndpointReceivePayload::Empty`, no waiter published), so the receiver
/// returns to its caller to look at its other event sources. The latch is read
/// and cleared under the same endpoint guard that publishes the waiter, so a
/// notification posted before the receiver is parked is never lost and one
/// posted after it is parked finds the waiter to wake.
pub fn receive_or_wait_notifiable_inline_payload<const N: usize>(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
    handle_capacity: usize,
    may_wait: bool,
) -> Result<EndpointReceivePayload<N>, IpcError> {
    receive_or_wait_payload_with::<N>(
        endpoint,
        receiver_task_id,
        request_capacity,
        handle_capacity,
        may_wait,
        true,
    )
}

fn receive_or_wait_payload_with<const N: usize>(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
    handle_capacity: usize,
    may_wait: bool,
    consume_notification: bool,
) -> Result<EndpointReceivePayload<N>, IpcError> {
    // The legacy 256-byte fast image also receives larger queued byte messages.
    // Only a smaller compact image narrows the queued admission bound.
    let request_capacity = if N < IPC_FAST_INLINE_BYTES { request_capacity.min(N) } else { request_capacity };
    ENDPOINTS
        .with_mut(endpoint.raw(), |object| {
            if let Some(received) =
                take_fast_request_inline::<N>(object, endpoint, receiver_task_id, request_capacity)?
            {
                return Ok(EndpointReceivePayload::Fast(received));
            }
            if let Some(received) =
                take_queued_request_payload(object, endpoint, request_capacity, handle_capacity)?
            {
                object.history.record(b'T', object.pending_len().min(255) as u8, receiver_task_id);
                return Ok(EndpointReceivePayload::Queued(received));
            }
            // Cleared even when the wait has already expired: the receiver is
            // returning to its sources now, which is what the notification asked.
            let notified = consume_notification && core::mem::take(&mut object.notified);
            if !may_wait || notified {
                return Ok(EndpointReceivePayload::Empty);
            }
            register_receiver(object, receiver_task_id, request_capacity)?;
            Ok(EndpointReceivePayload::Waiting)
        })
        .ok_or(IpcError::InvalidHandle)?
}

/// Receivers parked on an endpoint when it was notified, to be woken by the
/// caller. A receiver stays published until it withdraws itself, exactly as it
/// does after a timer wake, so a request that arrives first still finds it.
#[derive(Clone, Copy, Debug)]
pub struct EndpointNotifyWake {
    receivers: [u64; super::MAX_ENDPOINT_WAITERS],
    len: usize,
}

impl EndpointNotifyWake {
    pub fn receivers(&self) -> &[u64] {
        &self.receivers[..self.len]
    }
}

/// Latch one coalescing notification on `endpoint` and name the receivers to
/// wake. The caller must be the endpoint's owning *process*, or own a service
/// the owner allowed with [`allow_notify_service`] (`caller_services` is the set
/// of services the caller currently owns, judged by the caller's layer). A
/// kernel-owned or task-owned endpoint, or an unlisted caller, is
/// `PermissionDenied`, decided under the same slot guard that latches it. The
/// latch carries no data and grants no authority beyond ending one bounded
/// receive early. Fixed storage keeps the slot guard allocation-free.
pub fn notify_endpoint(
    endpoint: KernelEndpointHandle,
    caller_process_id: u64,
    caller_services: u64,
) -> Result<EndpointNotifyWake, IpcError> {
    ENDPOINTS
        .with_mut(endpoint.raw(), |object| {
            let owner = object.owner == Some(EndpointOwner::Process(caller_process_id));
            if !owner && (object.notify_services & caller_services) == 0 {
                return Err(IpcError::PermissionDenied);
            }
            Ok(latch_notification(object))
        })
        .ok_or(IpcError::InvalidHandle)?
}

fn latch_notification(object: &mut EndpointObject) -> EndpointNotifyWake {
    object.notified = true;
    let mut wake = EndpointNotifyWake { receivers: [0; super::MAX_ENDPOINT_WAITERS], len: 0 };
    for waiter in object.waiting_receivers.iter().take(super::MAX_ENDPOINT_WAITERS) {
        wake.receivers[wake.len] = waiter.task_id;
        wake.len += 1;
    }
    wake
}

/// Publication and withdrawal of an opted-in service are also wake hints.
/// Only kernel lifecycle producers call this. The mask is tested under each
/// live slot's guard, the latch is set there, and wake delivery runs outside
/// the guard. Consumers still authenticate the provider and re-enrol.
pub fn notify_service_lifecycle(service_id: u64, wake: impl FnMut(EndpointNotifyWake)) {
    if service_id >= 64 { return; }
    let bit = 1_u64 << service_id;
    ENDPOINTS.visit_mut_then(
        |_, object| (object.notify_services & bit != 0).then(|| latch_notification(object)),
        wake,
    );
}

/// Lets the process that owns `service_id` notify `endpoint`. Only the
/// endpoint's owning process may grant, and `service_id` must fit the 64-bit
/// set. Idempotent.
pub fn allow_notify_service(
    endpoint: KernelEndpointHandle,
    owner_process_id: u64,
    service_id: u64,
) -> Result<(), IpcError> {
    if service_id >= 64 {
        return Err(IpcError::InvalidArgument);
    }
    ENDPOINTS
        .with_mut(endpoint.raw(), |object| {
            if object.owner != Some(EndpointOwner::Process(owner_process_id)) {
                return Err(IpcError::PermissionDenied);
            }
            object.notify_services |= 1 << service_id;
            Ok(())
        })
        .ok_or(IpcError::InvalidHandle)?
}

/// The services whose owner may notify `endpoint`; zero for a dead handle.
/// Whether `endpoint` is a live endpoint owned by exactly `process_id`. A stale
/// or recycled handle is false (the slot generation is part of the handle).
pub fn is_owned_by_process(endpoint: KernelEndpointHandle, process_id: u64) -> bool {
    ENDPOINTS
        .with(endpoint.raw(), |object| {
            object.owner == Some(EndpointOwner::Process(process_id))
        })
        .unwrap_or(false)
}

pub fn notify_services(endpoint: KernelEndpointHandle) -> u64 {
    ENDPOINTS
        .with(endpoint.raw(), |object| object.notify_services)
        .unwrap_or(0)
}

pub(super) fn take_fast_request_inline<const N: usize>(
    object: &mut EndpointObject,
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
) -> Result<Option<FastEndpointReceived<N>>, IpcError> {
    let Some(reply_id) = object.fast_reply else {
        return Ok(None);
    };
    if virtual_rendezvous::is_virtual_reply_token(reply_id) {
        let received = virtual_rendezvous::take_request::<N>(
            reply_id,
            endpoint.raw(),
            receiver_task_id,
            request_capacity,
        )?;
        if received.is_some() {
            object.fast_reply = None;
            object.settle_reservation_by_token(reply_id, true);
        }
        return Ok(received);
    }
    // LOCK ORDER: Endpoint -> Reply. The frame and endpoint publication are
    // validated and consumed together; no advisory read authorizes a take.
    let received = REPLIES
        .with_mut(reply_id, |reply_object| {
            let frame = reply_object
                .fast_frame
                .as_mut()
                .ok_or(IpcError::InvalidHandle)?;
            if frame.endpoint_id != endpoint.raw() || frame.state != FastCallState::RequestReady {
                return Err(IpcError::InvalidHandle);
            }
            if frame.receiver_task_id != receiver_task_id {
                // This exact fast frame belongs to another authenticated
                // receiver. It must not deny this worker queued work or a
                // waiter registration, nor may this worker consume the frame.
                return Ok(None);
            }
            let spilled = frame.request_len > IPC_FAST_INLINE_BYTES;
            // A spilled request needs a receiver whose inline image is the standard
            // one; the register image (N < 256) can never hold it.
            if frame.request_len > request_capacity
                || (spilled && N < IPC_FAST_INLINE_BYTES)
                || (!spilled && frame.request_len > N)
            {
                return Err(IpcError::BufferTooSmall);
            }
            let mut request = [0; N];
            let spill = if spilled {
                frame.spill.as_mut().map(|spill| core::mem::take(&mut spill.request))
            } else {
                super::copy_uninit_prefix(
                    &frame.request,
                    frame.request_len,
                    &mut request[..frame.request_len],
                );
                None
            };
            frame.state = FastCallState::RequestTaken;
            Ok(Some(FastEndpointReceived {
                reply: KernelReplyHandle::from_raw(reply_id),
                caller_process_id: frame.caller_process_id,
                caller_task_id: frame.caller_task_id,
                request_len: frame.request_len,
                request,
                spill,
            }))
        })
        .ok_or(IpcError::PermissionDenied)??;
    if received.is_some() {
        object.fast_reply = None;
        object.settle_reservation_by_token(reply_id, true);
    }
    Ok(received)
}

pub(super) fn take_queued_request(
    object: &mut EndpointObject,
    endpoint: KernelEndpointHandle,
    request_capacity: usize,
    handle_capacity: usize,
) -> Result<Option<EndpointReceivedWithSender>, IpcError> {
    take_queued_request_payload(object, endpoint, request_capacity, handle_capacity).map(|opt| {
        opt.map(|(reply, payload, handles, caller)| (reply, payload.into_vec(), handles, caller))
    })
}

pub(super) fn take_queued_request_payload(
    object: &mut EndpointObject,
    endpoint: KernelEndpointHandle,
    request_capacity: usize,
    handle_capacity: usize,
) -> Result<Option<EndpointReceivedPayloadWithSender>, IpcError> {
    // Stale identities cannot wedge a lane. Byte and handle capacity refusal
    // both preserve the exact request and its caller-owned transfer custody;
    // a later capable receiver may take it, or the caller may cancel it.
    loop {
        let Some((lane, message_id)) = object.next_pending() else {
            return Ok(None);
        };
        #[cfg(test)]
        inject_endpoint_recv_stale_head_fault(message_id);
        let outcome = ENDPOINT_MESSAGES.with_mut(message_id, |message| {
            if message.endpoint_id != endpoint.raw() {
                return (Err(IpcError::InvalidHandle), false);
            }
            let request_too_large = message.request.len() > request_capacity;
            if request_too_large || message.attached_handles.len() > handle_capacity {
                return (Err(IpcError::BufferTooSmall), true);
            }
            let request = core::mem::take(&mut message.request);
            let attached_handles = core::mem::take(&mut message.attached_handles);
            (
                Ok((
                    KernelReplyHandle::from_raw(message.reply_id),
                    request,
                    attached_handles,
                    message.caller_task_id,
                )),
                false,
            )
        });
        let Some((outcome, preserve_queue)) = outcome else {
            object.consume_pending(lane, message_id);
            continue;
        };
        if preserve_queue {
            return outcome.map(Some);
        }
        object.consume_pending(lane, message_id);
        return outcome.map(Some);
    }
}

pub(super) fn register_receiver(
    object: &mut EndpointObject,
    task_id: u64,
    request_capacity: usize,
) -> Result<(), IpcError> {
    if let Some(waiter) = object
        .waiting_receivers
        .iter_mut()
        .find(|w| w.task_id == task_id)
    {
        waiter.request_capacity = request_capacity;
        // The receiver is polling again; any sender's claim on this entry is
        // moot because its request is already queued where this receive looks.
        waiter.reservation = 0;
        object.history.record(b'r', 0, task_id);
    } else {
        if !object.waiter_capacity_available() {
            return Err(IpcError::NoMemory);
        }
        object
            .waiting_receivers
            .push_back(endpoint_priority::EndpointReceiverWaiter {
                task_id,
                request_capacity,
                reservation: 0,
            });
        object.history.record(b'R', object.waiting_receivers.len().min(255) as u8, task_id);
    }
    Ok(())
}

