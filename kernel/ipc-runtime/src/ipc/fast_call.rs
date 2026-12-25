//! Direct fast-path IPC rendezvous: reserve, rollback, receive, reply, and
//! one-shot response consumption (including virtual-slot bypass and spills).
//!
//! - **Owner:** `kernel-ipc-runtime::ipc` owns single-flight rendezvous frames
//!   and scheduling-context custody handoff.
//! - **Boundary:** Request/response lengths are bounded by `IPC_FAST_MAX_BYTES`
//!   and declared caller/receiver capacities; byte-only takes never drop bound
//!   handles.
//! - **Lifecycle:** `RequestReady` -> rollback OR `RequestTaken` ->
//!   `ResponseReady`/`ErrorReady` -> one-shot remove and off-lock drop.
//! - **Concurrency:** Strict lock order `IpcEndpoint` -> `IpcReply`; no user
//!   copy, allocation, or deallocation occurs under slot locks.
//! - **Failure:** Rollback restores the exact waiter and scheduling custody;
//!   oversized replies turn into `ErrorReady(BufferTooSmall)` and retain
//!   prepared descriptors for caller cancellation cleanup.
//! - **Forbidden:** No bypassing a smaller-capacity front waiter, no silent
//!   loss of `prepared_reply_handles`, and no double consume.
//! - **Evidence:** `ipc-call`, `fast_call_tests`, and `compact_return_tests`.

use alloc::vec::Vec;

use super::endpoint_priority::EndpointReceiverWaiter;
use super::reply_publication::insert_fast_reply_object;
use super::{
    ENDPOINTS, FastBytes, FastCallFrame, FastCallState, FastEndpointReceived, FastEndpointRollback,
    FastEndpointResponseTake, FastEndpointResponseWithHandlesTake, FastReplyCompletion,
    IPC_FAST_INLINE_BYTES, IPC_FAST_MAX_BYTES, IpcError, KernelEndpointHandle, KernelReplyHandle,
    REPLIES, ReplyCompletion, ReplyObject, ReplySchedulingContextCustody, copy_uninit_prefix,
    endpoint_receive, virtual_rendezvous, write_uninit_bytes,
};

#[cfg(test)]
pub fn reserve_fast_endpoint_call(
    endpoint: KernelEndpointHandle,
    caller_process_id: u64,
    caller_task_id: u64,
    request: &[u8],
    scheduling_context: Option<ReplySchedulingContextCustody>,
) -> Result<(KernelReplyHandle, u64), IpcError> {
    reserve_fast_endpoint_call_with_response_capacity(
        endpoint,
        caller_process_id,
        caller_task_id,
        request,
        IPC_FAST_INLINE_BYTES,
        scheduling_context,
    )
}

#[cfg(test)]
pub fn reserve_fast_endpoint_call_with_response_capacity(
    endpoint: KernelEndpointHandle,
    caller_process_id: u64,
    caller_task_id: u64,
    request: &[u8],
    response_capacity: usize,
    scheduling_context: Option<ReplySchedulingContextCustody>,
) -> Result<(KernelReplyHandle, u64), IpcError> {
    reserve_fast_call(
        endpoint,
        caller_process_id,
        caller_task_id,
        &mut FastBytes::Borrowed(request),
        response_capacity,
        scheduling_context,
    )
}

pub fn reserve_fast_call(
    endpoint: KernelEndpointHandle,
    caller_process_id: u64,
    caller_task_id: u64,
    request: &mut FastBytes<'_>,
    response_capacity: usize,
    scheduling_context: Option<ReplySchedulingContextCustody>,
) -> Result<(KernelReplyHandle, u64), IpcError> {
    let request_len = request.as_slice().len();
    if request_len == 0
        || request_len > IPC_FAST_MAX_BYTES
        || response_capacity > IPC_FAST_MAX_BYTES
    {
        return Err(IpcError::InvalidArgument);
    }
    if scheduling_context.is_some_and(|custody| custody.caller_task_id() != caller_task_id) {
        return Err(IpcError::InvalidArgument);
    }
    let mut prepared = request.prepare_borrowed_spill()?;
    ENDPOINTS
        .with_mut(endpoint.raw(), |endpoint_object| {
            if request_len > endpoint_object.max_request_bytes {
                return Err(IpcError::InvalidArgument);
            }
            if endpoint_object.has_pending() {
                return Err(IpcError::NoMemory);
            }
            let waiter_index = endpoint_object
                .waiting_receivers
                .iter()
                .position(|waiter| waiter.reservation == 0)
                .ok_or(IpcError::NoMemory)?;
            let receiver_waiter = endpoint_object.waiting_receivers[waiter_index];
            if receiver_waiter.task_id == caller_task_id
                || request_len > receiver_waiter.request_capacity
            {
                return Err(IpcError::NoMemory);
            }

            // LOCK ORDER: IpcEndpoint precedes IpcReply.
            let receiver_owner = endpoint_object.owner;
            let mut scheduling_context = scheduling_context;
            let reply_id = if let Some(virtual_id) = virtual_rendezvous::try_reserve(
                endpoint.raw(),
                receiver_owner,
                caller_process_id,
                caller_task_id,
                receiver_waiter.task_id,
                receiver_waiter.request_capacity,
                response_capacity,
                request.as_slice(),
                &mut scheduling_context,
            ) {
                virtual_id
            } else {
                insert_fast_reply_object(caller_task_id, || {
                    let mut frame = FastCallFrame {
                        endpoint_id: endpoint.raw(),
                        caller_process_id,
                        caller_task_id,
                        receiver_task_id: receiver_waiter.task_id,
                        receiver_request_capacity: receiver_waiter.request_capacity,
                        caller_response_capacity: response_capacity,
                        request_len,
                        response_len: 0,
                        state: FastCallState::RequestReady,
                        terminal_error: None,
                        request: [const { core::mem::MaybeUninit::uninit() }; IPC_FAST_INLINE_BYTES],
                        response: [const { core::mem::MaybeUninit::uninit() }; IPC_FAST_INLINE_BYTES],
                        spill: request.take_spill(&mut prepared),
                        prepared_reply_handles: None,
                    };
                    if frame.spill.is_none() {
                        write_uninit_bytes(&mut frame.request, request.as_slice());
                    }
                    ReplyObject {
                        message_id: 0,
                        receiver_owner,
                        used: false,
                        consumed: false,
                        scheduling_context,
                        fast_frame: Some(frame),
                    }
                })
                .ok_or(IpcError::NoMemory)?
            };

            endpoint_object.waiting_receivers[waiter_index].reservation = reply_id;
            endpoint_object
                .history
                .record(b'F', 0, receiver_waiter.task_id);
            endpoint_object.fast_reply = Some(reply_id);
            Ok((
                KernelReplyHandle::from_raw(reply_id),
                receiver_waiter.task_id,
            ))
        })
        .ok_or(IpcError::InvalidHandle)?
}

pub fn rollback_fast_endpoint_call(
    endpoint: KernelEndpointHandle,
    reply: KernelReplyHandle,
    caller_task_id: u64,
    receiver_task_id: u64,
) -> Result<FastEndpointRollback, IpcError> {
    let is_virtual = virtual_rendezvous::is_virtual_reply_token(reply.raw());
    let rollback = ENDPOINTS
        .with_mut(endpoint.raw(), |endpoint_object| {
            if endpoint_object.fast_reply != Some(reply.raw()) {
                let exists = if is_virtual {
                    virtual_rendezvous::reply_diagnostic(reply.raw()).is_some()
                } else {
                    REPLIES.with(reply.raw(), |_| ()).is_some()
                };
                return Err(if exists {
                    IpcError::PermissionDenied
                } else {
                    IpcError::InvalidHandle
                });
            }
            let (rollback, capacity) = if is_virtual {
                virtual_rendezvous::rollback(
                    endpoint.raw(),
                    reply.raw(),
                    caller_task_id,
                    receiver_task_id,
                )?
            } else {
                REPLIES
                    .with_mut(reply.raw(), |reply_object| {
                        let frame = reply_object
                            .fast_frame
                            .as_mut()
                            .ok_or(IpcError::InvalidHandle)?;
                        if reply_object.used
                            || reply_object.consumed
                            || frame.endpoint_id != endpoint.raw()
                            || frame.caller_task_id != caller_task_id
                            || frame.receiver_task_id != receiver_task_id
                            || frame.state != FastCallState::RequestReady
                        {
                            return Err(IpcError::PermissionDenied);
                        }
                        let capacity = frame.receiver_request_capacity;
                        debug_assert!(frame.prepared_reply_handles.is_none());
                        reply_object.consumed = true;
                        Ok((
                            FastEndpointRollback {
                                request_spill: frame.spill.take(),
                                receiver_task_id,
                                scheduling_context: reply_object.scheduling_context.take(),
                            },
                            capacity,
                        ))
                    })
                    .ok_or(IpcError::InvalidHandle)??
            };
            endpoint_object.fast_reply = None;
            endpoint_object.history.record(b'B', 0, receiver_task_id);
            if let Some(waiter) = endpoint_object
                .waiting_receivers
                .iter_mut()
                .find(|waiter| waiter.task_id == receiver_task_id)
            {
                waiter.request_capacity = capacity;
                if waiter.reservation == reply.raw() {
                    waiter.reservation = 0;
                }
            } else {
                endpoint_object
                    .waiting_receivers
                    .push_front(EndpointReceiverWaiter {
                        task_id: receiver_task_id,
                        request_capacity: capacity,
                        reservation: 0,
                    });
            }
            Ok(rollback)
        })
        .ok_or(IpcError::InvalidHandle)??;
    if !is_virtual {
        drop(REPLIES.remove(reply.raw()));
    }
    Ok(rollback)
}

pub fn fast_endpoint_request_owned_by_receiver(
    reply: KernelReplyHandle,
    caller_task_id: u64,
) -> bool {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::fast_request_owned_by_receiver(reply.raw(), caller_task_id);
    }
    REPLIES
        .with(reply.raw(), |reply_object| {
            !reply_object.consumed
                && reply_object.fast_frame.as_ref().is_some_and(|frame| {
                    frame.caller_task_id == caller_task_id
                        && frame.state != FastCallState::RequestReady
                })
        })
        .unwrap_or(false)
}

pub fn take_fast_endpoint_request(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
) -> Result<Option<FastEndpointReceived>, IpcError> {
    take_fast_endpoint_request_within(endpoint, receiver_task_id, IPC_FAST_INLINE_BYTES)
}

pub fn take_fast_endpoint_request_within(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
) -> Result<Option<FastEndpointReceived>, IpcError> {
    take_fast_endpoint_request_inline::<IPC_FAST_INLINE_BYTES>(
        endpoint,
        receiver_task_id,
        request_capacity,
    )
}

pub fn take_fast_endpoint_request_inline<const N: usize>(
    endpoint: KernelEndpointHandle,
    receiver_task_id: u64,
    request_capacity: usize,
) -> Result<Option<FastEndpointReceived<N>>, IpcError> {
    ENDPOINTS
        .with_mut(endpoint.raw(), |endpoint_object| {
            let received = endpoint_receive::take_fast_request_inline::<N>(
                endpoint_object,
                endpoint,
                receiver_task_id,
                request_capacity.min(IPC_FAST_MAX_BYTES),
            )?;
            if received.is_none() && endpoint_object.fast_reply.is_some() {
                return Err(IpcError::PermissionDenied);
            }
            Ok(received)
        })
        .ok_or(IpcError::InvalidHandle)?
}

pub fn complete_fast_endpoint_reply_for_task(
    reply: KernelReplyHandle,
    receiver_task_id: u64,
    response: &[u8],
) -> Result<FastReplyCompletion, IpcError> {
    complete_fast_endpoint_reply(reply, receiver_task_id, FastBytes::Borrowed(response))
}

pub fn complete_fast_endpoint_reply_moving(
    reply: KernelReplyHandle,
    receiver_task_id: u64,
    response: &mut super::EndpointPayload,
) -> Result<FastReplyCompletion, IpcError> {
    complete_fast_endpoint_reply(reply, receiver_task_id, FastBytes::Moving(response))
}

fn complete_fast_endpoint_reply(
    reply: KernelReplyHandle,
    receiver_task_id: u64,
    mut response: FastBytes<'_>,
) -> Result<FastReplyCompletion, IpcError> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::complete_reply(
            reply.raw(),
            receiver_task_id,
            response.as_slice(),
        );
    }
    let response_len = response.as_slice().len();
    let capacity =
        if matches!(response, FastBytes::Borrowed(_)) && response_len > IPC_FAST_INLINE_BYTES {
            Some(
                REPLIES
                    .with(reply.raw(), |object| {
                        if object.used || object.consumed {
                            return Err(IpcError::InvalidArgument);
                        }
                        let frame = object.fast_frame.as_ref().ok_or(IpcError::InvalidHandle)?;
                        if frame.receiver_task_id != receiver_task_id
                            || frame.state != FastCallState::RequestTaken
                        {
                            return Err(IpcError::PermissionDenied);
                        }
                        Ok(frame.caller_response_capacity)
                    })
                    .ok_or(IpcError::InvalidHandle)??,
            )
        } else {
            None
        };

    let mut terminal_error = capacity
        .is_some_and(|capacity| response_len > IPC_FAST_MAX_BYTES || response_len > capacity)
        .then_some(IpcError::BufferTooSmall);
    let mut prepared_spill = if terminal_error.is_none() {
        response.prepare_borrowed_spill().unwrap_or_else(|error| {
            terminal_error = Some(error);
            None
        })
    } else {
        None
    };
    let result = REPLIES
        .with_mut(reply.raw(), |reply_object| {
            if reply_object.used || reply_object.consumed {
                return Err(IpcError::InvalidArgument);
            }
            let frame = reply_object
                .fast_frame
                .as_mut()
                .ok_or(IpcError::InvalidHandle)?;
            if frame.receiver_task_id != receiver_task_id
                || frame.state != FastCallState::RequestTaken
            {
                return Err(IpcError::PermissionDenied);
            }
            if capacity.is_some_and(|capacity| frame.caller_response_capacity != capacity) {
                return Err(IpcError::InvalidHandle);
            }
            if response_len > frame.caller_response_capacity {
                terminal_error = Some(IpcError::BufferTooSmall);
            }
            if let Some(error) = terminal_error {
                frame.response_len = 0;
                frame.terminal_error = Some(error);
                frame.state = FastCallState::ErrorReady;
            } else {
                if let Some(spill) = response.take_spill(&mut prepared_spill) {
                    assert!(frame.spill.is_none(), "RequestTaken retained request spill");
                    frame.spill = Some(spill);
                } else {
                    write_uninit_bytes(&mut frame.response, response.as_slice());
                }
                frame.response_len = response_len;
                frame.state = FastCallState::ResponseReady;
            }
            reply_object.used = true;
            Ok(FastReplyCompletion {
                completion: ReplyCompletion {
                    caller_task_id: frame.caller_task_id,
                    scheduling_context: reply_object.scheduling_context.take(),
                },
                terminal_error,
            })
        })
        .ok_or(IpcError::InvalidHandle)?;
    drop(prepared_spill);
    result
}

#[cfg(test)]
pub fn take_fast_endpoint_response(
    reply: KernelReplyHandle,
    caller_task_id: u64,
) -> Result<FastEndpointResponseTake, IpcError> {
    take_fast_endpoint_response_inline::<IPC_FAST_INLINE_BYTES>(reply, caller_task_id)
}

pub fn take_fast_endpoint_response_inline<const N: usize>(
    reply: KernelReplyHandle,
    caller_task_id: u64,
) -> Result<FastEndpointResponseTake<N>, IpcError> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::take_response::<N>(reply.raw(), caller_task_id);
    }
    let (result, retired) = REPLIES
        .with_mut_take(reply.raw(), |reply_object| 'take: {
            let Some(frame) = reply_object.fast_frame.as_ref() else {
                break 'take (Err(IpcError::InvalidHandle), false);
            };
            if frame.caller_task_id != caller_task_id || reply_object.consumed {
                break 'take (Err(IpcError::PermissionDenied), false);
            }
            if frame.state == FastCallState::ErrorReady {
                if frame.prepared_reply_handles.is_some() {
                    break 'take (Err(IpcError::BufferTooSmall), false);
                }
                reply_object.consumed = true;
                break 'take match frame.terminal_error {
                    Some(error) => (Ok(FastEndpointResponseTake::Error(error)), true),
                    None => (Err(IpcError::InvalidHandle), false),
                };
            }
            if frame.state != FastCallState::ResponseReady {
                break 'take (Ok(FastEndpointResponseTake::Pending), false);
            }
            if frame.prepared_reply_handles.is_some() {
                break 'take (Err(IpcError::BufferTooSmall), false);
            }
            reply_object.consumed = true;
            if frame.response_len > IPC_FAST_INLINE_BYTES {
                if N < IPC_FAST_INLINE_BYTES {
                    break 'take (Err(IpcError::BufferTooSmall), true);
                }
                break 'take match reply_object
                    .fast_frame
                    .as_mut()
                    .and_then(|frame| frame.spill.take())
                {
                    Some(bytes) => (Ok(FastEndpointResponseTake::Spilled(bytes)), true),
                    _ => (Err(IpcError::BufferTooSmall), true),
                };
            }
            if frame.response_len > N {
                break 'take (Err(IpcError::BufferTooSmall), true);
            }
            let mut response = [0; N];
            copy_uninit_prefix(
                &frame.response,
                frame.response_len,
                &mut response[..frame.response_len],
            );
            (
                Ok(FastEndpointResponseTake::Response {
                    response_len: frame.response_len,
                    response,
                }),
                true,
            )
        })
        .ok_or(IpcError::InvalidHandle)?;
    drop(retired);
    result
}

pub fn take_fast_endpoint_response_with_handles(
    reply: KernelReplyHandle,
    caller_task_id: u64,
    handle_capacity: usize,
) -> Result<FastEndpointResponseWithHandlesTake, IpcError> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return match virtual_rendezvous::take_response::<IPC_FAST_INLINE_BYTES>(
            reply.raw(),
            caller_task_id,
        )? {
            FastEndpointResponseTake::Pending => Ok(FastEndpointResponseWithHandlesTake::Pending),
            FastEndpointResponseTake::Error(error) => {
                Ok(FastEndpointResponseWithHandlesTake::Error {
                    error,
                    handles: Vec::new(),
                })
            }
            FastEndpointResponseTake::Response {
                response_len,
                response,
            } => Ok(FastEndpointResponseWithHandlesTake::Response {
                response_len,
                response,
                spill: None,
                handles: Vec::new(),
            }),
            FastEndpointResponseTake::Spilled(spill) => {
                Ok(FastEndpointResponseWithHandlesTake::Response {
                    response_len: spill.len(),
                    response: [0; IPC_FAST_INLINE_BYTES],
                    spill: Some(spill),
                    handles: Vec::new(),
                })
            }
        };
    }
    let (result, retired) = REPLIES
        .with_mut_take(reply.raw(), |reply_object| 'take: {
            let Some(frame) = reply_object.fast_frame.as_mut() else {
                break 'take (Err(IpcError::InvalidHandle), false);
            };
            if frame.caller_task_id != caller_task_id || reply_object.consumed {
                break 'take (Err(IpcError::PermissionDenied), false);
            }
            if frame.state == FastCallState::ErrorReady {
                let handles = frame.prepared_reply_handles.take().unwrap_or_default();
                reply_object.consumed = true;
                break 'take match frame.terminal_error {
                    Some(error) => (
                        Ok(FastEndpointResponseWithHandlesTake::Error { error, handles }),
                        true,
                    ),
                    None => (Err(IpcError::InvalidHandle), false),
                };
            }
            if frame.state != FastCallState::ResponseReady {
                break 'take (Ok(FastEndpointResponseWithHandlesTake::Pending), false);
            }
            if frame
                .prepared_reply_handles
                .as_ref()
                .is_some_and(|handles| handles.len() > handle_capacity)
            {
                break 'take (Err(IpcError::BufferTooSmall), false);
            }
            let handles = frame.prepared_reply_handles.take().unwrap_or_default();
            reply_object.consumed = true;
            if frame.response_len > IPC_FAST_INLINE_BYTES {
                break 'take match frame.spill.take() {
                    Some(bytes) => (
                        Ok(FastEndpointResponseWithHandlesTake::Response {
                            response_len: bytes.len(),
                            response: [0; IPC_FAST_INLINE_BYTES],
                            spill: Some(bytes),
                            handles,
                        }),
                        true,
                    ),
                    None => (Err(IpcError::BufferTooSmall), true),
                };
            }
            let mut response = [0; IPC_FAST_INLINE_BYTES];
            copy_uninit_prefix(
                &frame.response,
                frame.response_len,
                &mut response[..frame.response_len],
            );
            (
                Ok(FastEndpointResponseWithHandlesTake::Response {
                    response_len: frame.response_len,
                    response,
                    spill: None,
                    handles,
                }),
                true,
            )
        })
        .ok_or(IpcError::InvalidHandle)?;
    drop(retired);
    result
}
