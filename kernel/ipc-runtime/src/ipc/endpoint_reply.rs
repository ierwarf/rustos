//! Queued reply completion, prepared-reply descriptor binding, and one-shot
//! response consumption.
//!
//! - **Owner:** `kernel-ipc-runtime::ipc` owns single-use queued replies,
//!   bound transfer batches, and response delivery.
//! - **Boundary:** Receiver owner identity, response byte cap, total handle
//!   limit, and caller handle capacity are validated before committing.
//! - **Lifecycle:** Optional `bind_prepared_reply_handles_for_process` ->
//!   one-shot `complete_endpoint_reply*` -> one-shot `take_endpoint_response*`
//!   removing both reply and message slabs and dropping off-lock.
//! - **Concurrency:** Lock order `IpcMessage` -> `IpcReply`; rejected replies
//!   and prepared handles remain owned by the caller or live message for cleanup.
//! - **Failure:** Duplicate replies, wrong owners, stale handles, or
//!   insufficient caller handle capacity leave live state untouched.
//! - **Forbidden:** No dropping prepared or attached descriptors on error, no
//!   reusing consumed replies, and no allocation while holding slot locks.
//! - **Evidence:** `ipc-call`, `ipc-handle-transfer`, and
//!   `prepared_reply_bind_rejects_foreign_and_duplicate_owner_without_mutation`.

use alloc::vec::Vec;

use super::endpoint_enqueue::{endpoint_owner_allows, validate_endpoint_transfer_handles};
use super::reply_publication::{
    clear_reply_publication, note_reply_published, published_reply_message_id,
    reply_is_known_pending,
};
use super::{
    ENDPOINT_MESSAGES, EndpointOwner, EndpointPayload, EndpointPayloadTake, EndpointResponse,
    EndpointResponseTake, FastCallState, IpcError, KernelReplyHandle, KernelTransferredHandle,
    MAX_ENDPOINT_INLINE_MESSAGE_BYTES, MAX_ENDPOINT_TRANSFER_HANDLES,
    PreparedReplyHandleBindError, REPLIES, ReplyCompletion, virtual_rendezvous,
};
#[cfg(test)]
use super::EndpointResponseWithHandles;

pub fn bind_prepared_reply_handles_for_process(
    reply: KernelReplyHandle,
    receiver_process_id: u64,
    handles: Vec<KernelTransferredHandle>,
) -> Result<(), PreparedReplyHandleBindError> {
    if receiver_process_id == 0 || handles.is_empty() {
        return Err(PreparedReplyHandleBindError {
            error: IpcError::InvalidArgument,
            handles,
        });
    }
    if let Err(error) = validate_endpoint_transfer_handles(handles.as_slice()) {
        return Err(PreparedReplyHandleBindError { error, handles });
    }

    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return Err(PreparedReplyHandleBindError {
            error: IpcError::InvalidHandle,
            handles,
        });
    }

    let mut handles = Some(handles);
    let result = REPLIES
        .with_mut(reply.raw(), |reply_object| {
            if reply_object.receiver_owner != Some(EndpointOwner::Process(receiver_process_id)) {
                return Err(IpcError::PermissionDenied);
            }
            if reply_object.used || reply_object.consumed {
                return Err(IpcError::InvalidArgument);
            }
            if let Some(frame) = reply_object.fast_frame.as_mut() {
                if frame.state != FastCallState::RequestTaken
                    || frame.prepared_reply_handles.is_some()
                {
                    return Err(IpcError::InvalidArgument);
                }
                frame.prepared_reply_handles = handles.take();
                return Ok(None);
            }
            Ok(Some(reply_object.message_id))
        })
        .ok_or(IpcError::InvalidHandle)
        .and_then(|result| result)
        .and_then(|maybe_message_id| {
            let Some(message_id) = maybe_message_id else {
                return Ok(());
            };
            ENDPOINT_MESSAGES
                .with_mut(message_id, |message| {
                    REPLIES
                        .with_mut(reply.raw(), |reply_object| {
                            if reply_object.message_id != message_id
                                || reply_object.receiver_owner
                                    != Some(EndpointOwner::Process(receiver_process_id))
                            {
                                return Err(IpcError::PermissionDenied);
                            }
                            if reply_object.used || reply_object.consumed {
                                return Err(IpcError::InvalidArgument);
                            }
                            if !message.published || message.reply_id != reply.raw() {
                                return Err(IpcError::InvalidHandle);
                            }
                            if message.response.is_some()
                                || message.prepared_reply_handles.is_some()
                            {
                                return Err(IpcError::InvalidArgument);
                            }
                            message.prepared_reply_handles = handles.take();
                            Ok(())
                        })
                        .ok_or(IpcError::InvalidHandle)?
                })
                .ok_or(IpcError::InvalidHandle)?
        });
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            let Some(handles) = handles else {
                panic!(
                    "rejected reply-handle bind lost descriptor ownership for reply={}",
                    reply.raw()
                );
            };
            Err(PreparedReplyHandleBindError { error, handles })
        }
    }
}

#[cfg(test)]
pub fn complete_endpoint_reply(reply: KernelReplyHandle, response: &[u8]) -> Result<u64, IpcError> {
    complete_endpoint_reply_with_handles(reply, response, &[])
}

#[cfg(test)]
pub fn complete_endpoint_reply_with_handles(
    reply: KernelReplyHandle,
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
) -> Result<u64, IpcError> {
    ensure_reply_has_no_scheduling_context(reply)?;
    complete_endpoint_reply_with_handles_faultable(
        reply,
        response,
        attached_handles,
        rustos_fault_injection::should_fail("ipc.endpoint.reply"),
    )
}

#[cfg(test)]
pub(super) fn complete_endpoint_reply_with_handles_faultable(
    reply: KernelReplyHandle,
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
    injected_failure: bool,
) -> Result<u64, IpcError> {
    if response.len() > MAX_ENDPOINT_INLINE_MESSAGE_BYTES {
        return Err(IpcError::InvalidArgument);
    }
    validate_endpoint_transfer_handles(attached_handles)?;
    if injected_failure {
        return Err(IpcError::NoMemory);
    }

    complete_endpoint_reply_prepared(
        reply,
        None,
        prepare_endpoint_response(response, attached_handles)?,
    )
    .map(|completion| completion.caller_task_id)
}

#[cfg(test)]
pub fn complete_endpoint_reply_for_task(
    reply: KernelReplyHandle,
    receiver_task_id: u64,
    response: &[u8],
) -> Result<u64, IpcError> {
    complete_endpoint_reply_with_handles_for_owner(
        reply,
        EndpointOwner::Task(receiver_task_id),
        response,
        &[],
    )
}

#[cfg(test)]
pub fn complete_endpoint_reply_for_process(
    reply: KernelReplyHandle,
    receiver_process_id: u64,
    response: &[u8],
) -> Result<u64, IpcError> {
    complete_endpoint_reply_with_handles_for_owner(
        reply,
        EndpointOwner::Process(receiver_process_id),
        response,
        &[],
    )
}

pub fn complete_endpoint_reply_for_process_with_custody(
    reply: KernelReplyHandle,
    receiver_process_id: u64,
    response: &[u8],
) -> Result<ReplyCompletion, IpcError> {
    complete_endpoint_reply_with_handles_for_owner_with_custody(
        reply,
        EndpointOwner::Process(receiver_process_id),
        response,
        &[],
    )
}

pub fn complete_endpoint_reply_payload_for_process_with_custody(
    reply: KernelReplyHandle,
    receiver_process_id: u64,
    response: EndpointPayload,
) -> Result<ReplyCompletion, IpcError> {
    complete_endpoint_reply_with_handles_payload_for_process_with_custody(
        reply,
        receiver_process_id,
        response,
        &[],
    )
}

pub fn complete_endpoint_reply_with_handles_for_process_with_custody(
    reply: KernelReplyHandle,
    receiver_process_id: u64,
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
) -> Result<ReplyCompletion, IpcError> {
    complete_endpoint_reply_with_handles_for_owner_with_custody(
        reply,
        EndpointOwner::Process(receiver_process_id),
        response,
        attached_handles,
    )
}

pub fn complete_endpoint_reply_with_handles_payload_for_process_with_custody(
    reply: KernelReplyHandle,
    receiver_process_id: u64,
    response: EndpointPayload,
    attached_handles: &[KernelTransferredHandle],
) -> Result<ReplyCompletion, IpcError> {
    if response.len() > MAX_ENDPOINT_INLINE_MESSAGE_BYTES {
        return Err(IpcError::InvalidArgument);
    }
    validate_endpoint_transfer_handles(attached_handles)?;
    if rustos_fault_injection::should_fail("ipc.endpoint.reply") {
        return Err(IpcError::NoMemory);
    }
    complete_endpoint_reply_prepared(
        reply,
        Some(EndpointOwner::Process(receiver_process_id)),
        prepare_endpoint_response_payload(response, attached_handles)?,
    )
}

#[cfg(test)]
pub(super) fn ensure_reply_has_no_scheduling_context(
    reply: KernelReplyHandle,
) -> Result<(), IpcError> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return (!virtual_rendezvous::has_scheduling_context(reply.raw())?)
            .then_some(())
            .ok_or(IpcError::InvalidArgument);
    }
    REPLIES
        .with(reply.raw(), |object| object.scheduling_context.is_none())
        .ok_or(IpcError::InvalidHandle)?
        .then_some(())
        .ok_or(IpcError::InvalidArgument)
}

#[cfg(test)]
fn complete_endpoint_reply_with_handles_for_owner(
    reply: KernelReplyHandle,
    receiver_owner: EndpointOwner,
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
) -> Result<u64, IpcError> {
    ensure_reply_has_no_scheduling_context(reply)?;
    complete_endpoint_reply_with_handles_for_owner_faultable(
        reply,
        receiver_owner,
        response,
        attached_handles,
        rustos_fault_injection::should_fail("ipc.endpoint.reply"),
    )
}

fn complete_endpoint_reply_with_handles_for_owner_with_custody(
    reply: KernelReplyHandle,
    receiver_owner: EndpointOwner,
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
) -> Result<ReplyCompletion, IpcError> {
    if response.len() > MAX_ENDPOINT_INLINE_MESSAGE_BYTES {
        return Err(IpcError::InvalidArgument);
    }
    validate_endpoint_transfer_handles(attached_handles)?;
    if rustos_fault_injection::should_fail("ipc.endpoint.reply") {
        return Err(IpcError::NoMemory);
    }
    complete_endpoint_reply_prepared(
        reply,
        Some(receiver_owner),
        prepare_endpoint_response(response, attached_handles)?,
    )
}

#[cfg(test)]
fn complete_endpoint_reply_with_handles_for_owner_faultable(
    reply: KernelReplyHandle,
    receiver_owner: EndpointOwner,
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
    injected_failure: bool,
) -> Result<u64, IpcError> {
    if response.len() > MAX_ENDPOINT_INLINE_MESSAGE_BYTES {
        return Err(IpcError::InvalidArgument);
    }
    validate_endpoint_transfer_handles(attached_handles)?;
    if injected_failure {
        return Err(IpcError::NoMemory);
    }

    complete_endpoint_reply_prepared(
        reply,
        Some(receiver_owner),
        prepare_endpoint_response(response, attached_handles)?,
    )
    .map(|completion| completion.caller_task_id)
}

fn prepare_endpoint_response_payload(
    bytes: EndpointPayload,
    attached_handles: &[KernelTransferredHandle],
) -> Result<EndpointResponse, IpcError> {
    let mut handles = Vec::new();
    if !attached_handles.is_empty() {
        handles
            .try_reserve_exact(MAX_ENDPOINT_TRANSFER_HANDLES)
            .map_err(|_| IpcError::NoMemory)?;
        handles.extend_from_slice(attached_handles);
    }
    Ok(EndpointResponse::Data {
        bytes,
        attached_handles: handles,
        prepared_handles: None,
    })
}

fn prepare_endpoint_response(
    response: &[u8],
    attached_handles: &[KernelTransferredHandle],
) -> Result<EndpointResponse, IpcError> {
    prepare_endpoint_response_payload(EndpointPayload::try_from_slice(response)?, attached_handles)
}

fn complete_endpoint_reply_prepared(
    reply: KernelReplyHandle,
    required_owner: Option<EndpointOwner>,
    response: EndpointResponse,
) -> Result<ReplyCompletion, IpcError> {
    let message_id = published_reply_message_id(reply.raw()).ok_or(IpcError::InvalidHandle)?;
    nucleus_core::debug::ipc_tail::record_task_tail_event(
        nucleus_core::debug::ipc_tail::IpcTailEventKind::ReplyPublish,
        0,
        0,
        reply.raw(),
        message_id,
    );

    let mut response = Some(response);
    let result = ENDPOINT_MESSAGES
        .with_mut(message_id, |message| {
            REPLIES
                .with_mut(reply.raw(), |reply_object| {
                    if reply_object.message_id != message_id || reply_object.consumed {
                        return Err(IpcError::InvalidHandle);
                    }
                    if required_owner.is_some_and(|owner| {
                        !endpoint_owner_allows(reply_object.receiver_owner, owner)
                    }) {
                        return Err(IpcError::PermissionDenied);
                    }
                    if reply_object.used {
                        return Err(IpcError::InvalidArgument);
                    }
                    if message.response.is_some() {
                        return Err(IpcError::InvalidHandle);
                    }
                    if let (
                        Some(EndpointResponse::Data {
                            attached_handles, ..
                        }),
                        Some(prepared_handles),
                    ) = (response.as_mut(), message.prepared_reply_handles.as_ref())
                    {
                        if attached_handles
                            .len()
                            .saturating_add(prepared_handles.len())
                            > MAX_ENDPOINT_TRANSFER_HANDLES
                        {
                            return Err(IpcError::InvalidArgument);
                        }
                    }
                    if let Some(EndpointResponse::Data {
                        prepared_handles: response_prepared,
                        ..
                    }) = response.as_mut()
                    {
                        *response_prepared = message.prepared_reply_handles.take();
                    }
                    let caller_task_id = message.caller_task_id;
                    message.response = response.take();
                    reply_object.used = true;
                    note_reply_published(reply.raw());
                    #[cfg(rustos_ipc_phase_profile)]
                    {
                        message.timing.reply_published_tsc =
                            nucleus_core::debug::phase_profile::phase_now();
                    }
                    Ok(ReplyCompletion {
                        caller_task_id,
                        scheduling_context: reply_object.scheduling_context.take(),
                    })
                })
                .ok_or(IpcError::InvalidHandle)?
        })
        .ok_or(IpcError::InvalidHandle)?;
    drop(response);
    result
}

#[cfg(test)]
pub fn take_endpoint_response(reply: KernelReplyHandle) -> Result<Option<Vec<u8>>, IpcError> {
    let Some((response, _handles)) = take_endpoint_response_with_handle_limit(reply, 0)? else {
        return Ok(None);
    };
    Ok(Some(response))
}

#[cfg(test)]
pub fn take_endpoint_response_with_handle_limit(
    reply: KernelReplyHandle,
    handle_capacity: usize,
) -> Result<Option<EndpointResponseWithHandles>, IpcError> {
    match take_endpoint_response_detailed(reply, handle_capacity)? {
        EndpointResponseTake::Pending => Ok(None),
        EndpointResponseTake::Response(response) => Ok(Some(response)),
        EndpointResponseTake::Error { error, .. } => Err(error),
    }
}

pub fn endpoint_reply_is_known_pending(reply: KernelReplyHandle) -> bool {
    reply_is_known_pending(reply.raw())
}

pub fn take_endpoint_response_detailed(
    reply: KernelReplyHandle,
    handle_capacity: usize,
) -> Result<EndpointResponseTake, IpcError> {
    match take_endpoint_response_payload_detailed(reply, handle_capacity)? {
        EndpointPayloadTake::Pending => Ok(EndpointResponseTake::Pending),
        EndpointPayloadTake::Response((bytes, handles)) => {
            Ok(EndpointResponseTake::Response((bytes.into_vec(), handles)))
        }
        EndpointPayloadTake::Error {
            error,
            discarded_request_handles,
        } => Ok(EndpointResponseTake::Error {
            error,
            discarded_request_handles,
        }),
    }
}

pub fn take_endpoint_response_payload_detailed(
    reply: KernelReplyHandle,
    handle_capacity: usize,
) -> Result<EndpointPayloadTake, IpcError> {
    enum RawTake {
        Pending,
        Response {
            bytes: EndpointPayload,
            attached_handles: Vec<KernelTransferredHandle>,
            prepared_handles: Option<Vec<KernelTransferredHandle>>,
        },
        Error {
            error: IpcError,
            attached_handles: Vec<KernelTransferredHandle>,
            prepared_handles: Option<Vec<KernelTransferredHandle>>,
        },
    }

    let message_id = published_reply_message_id(reply.raw()).ok_or(IpcError::InvalidHandle)?;

    let ((result, retired_reply), retired_message) = ENDPOINT_MESSAGES
        .with_mut_remove_if(message_id, |message| {
            let Some((inner, retired_reply)) =
                REPLIES.with_mut_remove_if(reply.raw(), |reply_object| {
                    if reply_object.message_id != message_id || reply_object.consumed {
                        return (Err(IpcError::InvalidHandle), false);
                    }
                    match message.response.as_ref() {
                        None => (Ok(RawTake::Pending), false),
                        Some(EndpointResponse::Data {
                            attached_handles, ..
                        }) if attached_handles.len() > handle_capacity => {
                            (Err(IpcError::BufferTooSmall), false)
                        }
                        Some(EndpointResponse::Data {
                            attached_handles,
                            prepared_handles,
                            ..
                        }) if prepared_handles.as_ref().is_some_and(|handles| {
                            handles.len() > handle_capacity.saturating_sub(attached_handles.len())
                        }) =>
                        {
                            (Err(IpcError::BufferTooSmall), false)
                        }
                        Some(EndpointResponse::Data { .. }) => match message.response.take() {
                            Some(EndpointResponse::Data {
                                bytes,
                                attached_handles,
                                prepared_handles,
                            }) => {
                                reply_object.consumed = true;
                                (
                                    Ok(RawTake::Response {
                                        bytes,
                                        attached_handles,
                                        prepared_handles,
                                    }),
                                    true,
                                )
                            }
                            _ => (Err(IpcError::InvalidHandle), false),
                        },
                        Some(EndpointResponse::Error(err)) => {
                            let err = *err;
                            message.response.take();
                            let attached_handles = core::mem::take(&mut message.attached_handles);
                            let prepared_handles = message.prepared_reply_handles.take();
                            reply_object.consumed = true;
                            (
                                Ok(RawTake::Error {
                                    error: err,
                                    attached_handles,
                                    prepared_handles,
                                }),
                                true,
                            )
                        }
                    }
                })
            else {
                return ((Err(IpcError::InvalidHandle), None), false);
            };
            if retired_reply.is_some() {
                clear_reply_publication(reply.raw());
            }
            let retire_message = retired_reply.is_some();
            ((inner, retired_reply), retire_message)
        })
        .ok_or(IpcError::InvalidHandle)?;
    drop(retired_reply);
    drop(retired_message);

    let merge_handles = |mut primary: Vec<KernelTransferredHandle>,
                         prepared: Option<Vec<KernelTransferredHandle>>| {
        if let Some(mut extra) = prepared {
            if primary.is_empty() {
                primary = extra;
            } else if !extra.is_empty() {
                assert!(primary.capacity() - primary.len() >= extra.len());
                primary.append(&mut extra);
            }
        }
        primary
    };

    match result? {
        RawTake::Pending => Ok(EndpointPayloadTake::Pending),
        RawTake::Response {
            bytes,
            attached_handles,
            prepared_handles,
        } => Ok(EndpointPayloadTake::Response((
            bytes,
            merge_handles(attached_handles, prepared_handles),
        ))),
        RawTake::Error {
            error,
            attached_handles: request_handles,
            prepared_handles,
        } => Ok(EndpointPayloadTake::Error {
            error,
            discarded_request_handles: merge_handles(request_handles, prepared_handles),
        }),
    }
}
