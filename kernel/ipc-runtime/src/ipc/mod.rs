//! Generational kernel IPC objects, replies, queues, and shared regions.
//!
//! - **Owner:** `kernel-ipc-runtime` owns object identity and transport
//!   mechanics; services own policy and request semantics.
//! - **Boundary:** Endpoint handles, message bytes, transferred capabilities,
//!   owner identities, and shared-region requests cross protection boundaries.
//! - **Lifecycle:** Reserve quota, allocate an unpublished generational slot,
//!   publish, settle reply/close/revoke, remove the exact generation, then
//!   reclaim backing outside the slot lock.
//! - **Concurrency:** Each production object slot has a tracked lock; guarded
//!   closures are bounded, non-blocking, allocation-free, and callback-free.
//! - **Failure:** Queue/capacity exhaustion, peer exit, timeout, duplicate
//!   reply, stale handle, and partial transfer converge without leaked quota or
//!   resurrected authority.
//! - **Forbidden:** No production global object-table lock, allocation under a
//!   raw slot lock, pointer-bearing wire record, or owner identity by PID alone.
//! - **Evidence:** `ipc-call`, `endpoint-lifecycle`,
//!   `ipc-handle-transfer`, `kernel-resource-lifecycle`, `root-authority`, and
//!   `service-call-authority`.

use alloc::vec::Vec;

use nucleus_core::util::lockdep::LockClass;
#[cfg(test)]
use spin::Mutex;

mod endpoint_enqueue;
mod endpoint_lifecycle;
mod endpoint_priority;
mod endpoint_receive;
mod endpoint_reply;
mod fast_call;
mod payload_pool;
pub(crate) mod queued_timing;
mod receiver_reservation;
mod region_admission;
mod reply_mirror;
mod reply_publication;
mod shared_region;
mod shared_region_hold;
mod slab;
mod types;
mod virtual_rendezvous;
mod virtual_slot_table;

pub use endpoint_enqueue::{
    add_endpoint_receiver_waiter_with_capacity, authorize_endpoint_receiver_for_process,
    enqueue_endpoint_call, enqueue_endpoint_call_with_handles,
    enqueue_endpoint_call_with_handles_and_priority,
    enqueue_endpoint_call_with_handles_priority_and_custody,
    enqueue_endpoint_call_with_handles_priority_custody_in_group,
    enqueue_endpoint_call_with_handles_priority_custody_owned, endpoint_pending_queue_full,
    endpoint_queue_full_hits, recv_endpoint_with_sender_and_limits,
    validate_endpoint_request_shape,
};
#[cfg(test)]
pub use endpoint_enqueue::{
    add_endpoint_receiver_waiter, authorize_endpoint_receiver, recv_endpoint,
    recv_endpoint_with_limits, recv_endpoint_with_limits_and_handles,
};
#[cfg(test)]
use endpoint_enqueue::{
    enqueue_endpoint_call_with_handles_faultable,
    enqueue_endpoint_call_with_handles_owned_faultable,
};
#[cfg(test)]
use endpoint_lifecycle::mark_endpoint_call_consumed;
#[cfg(test)]
use endpoint_lifecycle::{endpoint_cancel_binding_matches, ENDPOINT_QUOTAS};
#[cfg(test)]
pub use endpoint_lifecycle::{
    cancel_endpoint_call, create_endpoint, create_endpoint_for_process_in_group,
};
pub use endpoint_lifecycle::{
    CancelledCall, CancelledCallDisposition, cancel_endpoint_call_with_transfers,
    cancel_endpoint_calls_for_task, create_endpoint_for_process,
    create_endpoint_for_process_with_limits, create_endpoint_for_task,
    create_kernel_notify_endpoint, destroy_endpoint, fail_endpoints_owned_by_process,
    fail_endpoints_owned_by_task, remove_endpoint_waiter_for_task,
    remove_endpoint_waiters_for_task,
};
use endpoint_priority::EndpointObject;
pub use endpoint_priority::{EndpointCallPriority, EndpointNotifyWake};
pub use endpoint_receive::{
    EndpointReceive, EndpointReceivePayload, allow_notify_service,
    allow_notify_service_for_kernel_notify, is_owned_by_process, notify_endpoint,
    notify_service_lifecycle, notify_services, published_request_retains_custody,
    receive_or_wait, receive_or_wait_inline, receive_or_wait_inline_payload,
    receive_or_wait_notifiable_inline_payload, received_request_custody_conditions,
    received_request_retains_custody,
};
#[cfg(test)]
pub use endpoint_reply::{
    complete_endpoint_reply, complete_endpoint_reply_for_process,
    complete_endpoint_reply_for_task, complete_endpoint_reply_with_handles,
    take_endpoint_response, take_endpoint_response_with_handle_limit,
};
#[cfg(test)]
use endpoint_reply::complete_endpoint_reply_with_handles_faultable;
pub use endpoint_reply::{
    bind_prepared_reply_handles_for_process, complete_endpoint_reply_for_process_with_custody,
    complete_endpoint_reply_payload_for_process_with_custody,
    complete_endpoint_reply_with_handles_for_process_with_custody,
    complete_endpoint_reply_with_handles_payload_for_process_with_custody,
    endpoint_reply_is_known_pending, take_endpoint_response_detailed,
    take_endpoint_response_payload_detailed,
};
#[cfg(test)]
pub use fast_call::{
    reserve_fast_endpoint_call, reserve_fast_endpoint_call_with_response_capacity,
    take_fast_endpoint_response,
};
pub use fast_call::{
    complete_fast_endpoint_reply_for_task, complete_fast_endpoint_reply_moving,
    fast_endpoint_request_owned_by_receiver, reserve_fast_call, rollback_fast_endpoint_call,
    take_fast_endpoint_request, take_fast_endpoint_request_inline,
    take_fast_endpoint_request_within, take_fast_endpoint_response_inline,
    take_fast_endpoint_response_with_handles,
};
pub use payload_pool::{PooledPayload, PooledPayloadWriter};
pub use receiver_reservation::ReceiverReservation;
#[cfg(test)]
use shared_region::{
    SHARED_REGIONS, SHARED_REGION_ADMISSION, SHARED_REGION_QUOTAS, SHARED_REGION_RECLAIMS,
};
#[cfg(test)]
pub use shared_region::{create_shared_region, shared_region_len};
pub use shared_region::{
    acquire_shared_region_mapping, create_shared_region_for_process, map_shared_region,
    release_shared_region, retain_shared_region, service_deferred_shared_region_reclaims,
    shared_region_frames,
};
pub use shared_region_hold::KernelSharedRegionMappingHold;
use slab::GenerationalSlab;
#[cfg(test)]
use types::EndpointEnqueueBindingFault;
use types::{
    EndpointResponse, FastCallFrame, FastCallState, copy_uninit_prefix, write_uninit_bytes,
};
pub use types::{
    ChannelIdentity, EndpointOwner, EndpointPayload, EndpointPayloadTake, EndpointReceived,
    EndpointReceivedPayloadWithSender, EndpointReceivedWithSender, EndpointResponseTake,
    EndpointResponseWithHandles, EndpointWakeSet, EnqueuedCall, FastBytes, FastEndpointReceived,
    FastEndpointResponseTake, FastEndpointResponseWithHandlesTake, FastEndpointRollback,
    FastReplyCompletion, IPC_FAST_INLINE_BYTES, IPC_FAST_MAX_BYTES, IPC_QUEUED_INLINE_BYTES,
    IpcError, KernelEndpointHandle, KernelReplyHandle, KernelSharedRegionHandle,
    KernelTransferTicket, KernelTransferredHandle, PreparedReplyHandleBindError, ProcessIdentity,
    ReplyCompletion, ReplySchedulingContextCustody, ReplySchedulingContextReturn, ServiceIdentity,
    TransferContext,
};

#[cfg(not(test))]
const PAGE_SIZE: usize = 4096;
const MAX_ENDPOINT_INLINE_MESSAGE_BYTES: usize = rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES;
const MAX_ENDPOINT_PENDING_MESSAGES: usize = 64;
const MAX_ENDPOINT_TRANSFER_HANDLES: usize = 16;
const MAX_ENDPOINT_WAITERS: usize = 64;
const MAX_ENDPOINT_OBJECTS: usize = 512;
const MAX_ENDPOINT_MESSAGE_OBJECTS: usize = 512;
const MAX_REPLY_OBJECTS: usize = MAX_ENDPOINT_MESSAGE_OBJECTS;
const MAX_SHARED_REGION_OBJECTS: usize = 1024;
const MAX_OWNED_ENDPOINT_OBJECTS: usize = MAX_ENDPOINT_OBJECTS - 64;
const MAX_ENDPOINTS_PER_PROCESS: usize = 32;
const MAX_ENDPOINTS_PER_TASK: usize = 8;
const MAX_KERNEL_NOTIFY_ENDPOINTS: usize = 48;
const MAX_KERNEL_NOTIFY_ENDPOINTS_PER_PROCESS: usize = 16;
const KERNEL_NOTIFY_MAX_WAITERS: usize = 4;
const MAX_SHARED_REGION_BYTES: usize = 256 * 1024 * 1024;
const MAX_SHARED_REGION_TOTAL_BYTES: usize = 512 * 1024 * 1024;
const MAX_SHARED_REGIONS_PER_PROCESS: usize = 64;
const MAX_SHARED_REGION_BYTES_PER_PROCESS: usize = 128 * 1024 * 1024;
const MAX_PROCESS_RESOURCE_OWNERS: usize = 128;

struct EndpointMessageObject {
    endpoint_id: u64,
    reply_id: u64,
    caller_task_id: u64,
    published: bool,
    request: EndpointPayload,
    attached_handles: Vec<KernelTransferredHandle>,
    prepared_reply_handles: Option<Vec<KernelTransferredHandle>>,
    response: Option<EndpointResponse>,
    #[cfg(rustos_ipc_phase_profile)]
    timing: queued_timing::QueuedReplyTiming,
    kmem: Option<(usize, u64)>,
}

impl Drop for EndpointMessageObject {
    fn drop(&mut self) {
        if let Some((group, bytes)) = self.kmem.take() {
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::IpcMessage,
                group,
                bytes,
            );
        }
    }
}

/// Refunds a not-yet-moved message charge on an early return.
struct MessageKmemGuard(Option<(usize, u64)>);

impl Drop for MessageKmemGuard {
    fn drop(&mut self) {
        if let Some((group, bytes)) = self.0.take() {
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::IpcMessage,
                group,
                bytes,
            );
        }
    }
}

fn message_kmem_bytes(request_len: usize) -> u64 {
    (core::mem::size_of::<EndpointMessageObject>()
        + request_len
        + MAX_ENDPOINT_TRANSFER_HANDLES.saturating_mul(2)
            * core::mem::size_of::<KernelTransferredHandle>()) as u64
}

struct ReplyObject {
    message_id: u64,
    receiver_owner: Option<EndpointOwner>,
    used: bool,
    consumed: bool,
    scheduling_context: Option<ReplySchedulingContextCustody>,
    fast_frame: Option<FastCallFrame>,
}

static ENDPOINTS: GenerationalSlab<
    EndpointObject,
    MAX_ENDPOINT_OBJECTS,
    { LockClass::IpcEndpoint as u8 },
> = GenerationalSlab::new();
static ENDPOINT_MESSAGES: GenerationalSlab<
    EndpointMessageObject,
    MAX_ENDPOINT_MESSAGE_OBJECTS,
    { LockClass::IpcMessage as u8 },
> = GenerationalSlab::new();
static REPLIES: GenerationalSlab<ReplyObject, MAX_REPLY_OBJECTS, { LockClass::IpcReply as u8 }> =
    GenerationalSlab::new();

#[cfg(test)]
static ENDPOINT_ENQUEUE_BINDING_FAULT: Mutex<Option<EndpointEnqueueBindingFault>> =
    Mutex::new(None);

#[cfg(test)]
static ENDPOINT_CANCEL_REPLY_BINDING_FAULT: Mutex<bool> = Mutex::new(false);

#[cfg(test)]
static ENDPOINT_RECV_STALE_HEAD_FAULT: Mutex<Option<u64>> = Mutex::new(None);

#[cfg(test)]
fn set_endpoint_enqueue_binding_fault(fault: Option<EndpointEnqueueBindingFault>) {
    *ENDPOINT_ENQUEUE_BINDING_FAULT.lock() = fault;
}

#[cfg(test)]
fn set_endpoint_cancel_reply_binding_fault(enabled: bool) {
    *ENDPOINT_CANCEL_REPLY_BINDING_FAULT.lock() = enabled;
}

#[cfg(test)]
fn set_endpoint_recv_stale_head_fault(enabled: bool) {
    *ENDPOINT_RECV_STALE_HEAD_FAULT.lock() = enabled.then_some(0);
}

#[cfg(test)]
fn inject_endpoint_recv_stale_head_fault(message_id: u64) {
    let invalidate = {
        let mut fault = ENDPOINT_RECV_STALE_HEAD_FAULT.lock();
        match *fault {
            Some(0) => {
                *fault = Some(message_id);
                true
            }
            Some(stale_message_id) if stale_message_id == message_id => {
                panic!("stale endpoint queue head was not consumed")
            }
            _ => false,
        }
    };
    if invalidate {
        assert!(
            ENDPOINT_MESSAGES.remove(message_id).is_some(),
            "faulted queue head must name a live endpoint message"
        );
    }
}

/// Returns the process owner of the endpoint bound into a live reply capability.
pub fn endpoint_receiver_process_for_reply(reply: KernelReplyHandle) -> Option<u64> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::endpoint_receiver_process_for_reply(reply.raw());
    }
    REPLIES
        .with(reply.raw(), |reply_object| match reply_object.receiver_owner {
            Some(EndpointOwner::Process(process_id)) => Some(process_id),
            Some(EndpointOwner::Task(_)) | None => None,
            Some(EndpointOwner::KernelNotify { .. }) => None,
        })
        .flatten()
}

/// Read-only diagnostic summary of a reply: `(endpoint id, receiver owner, state bits)`.
pub fn reply_diagnostic(reply: KernelReplyHandle) -> Option<(u64, u64, u64)> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::reply_diagnostic(reply.raw());
    }
    let (message_id, receiver, mut bits, frame_endpoint) = REPLIES.with(reply.raw(), |object| {
        let receiver = match object.receiver_owner {
            Some(EndpointOwner::Process(id)) => id,
            Some(EndpointOwner::Task(id)) => id | (1 << 63),
            Some(EndpointOwner::KernelNotify { process_id }) => process_id | (1 << 62),
            None => 0,
        };
        let mut bits = (u64::from(object.used) << 1)
            | (u64::from(object.consumed) << 3)
            | (u64::from(object.fast_frame.is_some()) << 4);
        let frame_endpoint = object.fast_frame.as_ref().map(|frame| {
            bits |= match frame.state {
                FastCallState::RequestReady => 1 << 0,
                FastCallState::RequestTaken => 1 << 5,
                FastCallState::ResponseReady => (1 << 2) | (1 << 6),
                FastCallState::ErrorReady => (1 << 2) | (1 << 7),
            };
            frame.endpoint_id
        });
        (object.message_id, receiver, bits, frame_endpoint)
    })?;
    let endpoint = if let Some(frame_endpoint) = frame_endpoint {
        frame_endpoint
    } else {
        ENDPOINT_MESSAGES
            .with(message_id, |message| {
                bits |= u64::from(message.published) | u64::from(message.response.is_some()) << 2;
                message.endpoint_id
            })
            .unwrap_or(0)
    };
    Some((endpoint, receiver, bits))
}

pub fn note_endpoint_event(endpoint: KernelEndpointHandle, kind: u8, detail: u8, task: u64) {
    let _ = ENDPOINTS.with_mut(endpoint.raw(), |object| object.history.record(kind, detail, task));
}

pub fn endpoint_history(endpoint: u64) -> Option<[u64; 4]> {
    ENDPOINTS.with(endpoint, |object| object.history.packed())
}

pub fn endpoint_diagnostic(endpoint: u64) -> Option<(u64, u64, u64, bool)> {
    ENDPOINTS.with(endpoint, |object| {
        (
            object.pending_len() as u64,
            object.waiting_receivers.len() as u64,
            object
                .waiting_receivers
                .front()
                .map_or(0, |waiter| waiter.task_id),
            object.fast_reply.is_some(),
        )
    })
}

/// Confirms that the exact live reply already crossed its terminal reply
/// transition and returned scheduling-context custody to `caller_task_id`.
pub fn endpoint_reply_custody_returned(reply: KernelReplyHandle, caller_task_id: u64) -> bool {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::reply_custody_returned(reply.raw(), caller_task_id);
    }
    let Some((fast_caller_matches, message_id, returned)) = REPLIES.with(reply.raw(), |reply_object| {
        (
            reply_object
                .fast_frame
                .as_ref()
                .map(|frame| frame.caller_task_id == caller_task_id),
            reply_object.message_id,
            reply_object.used && reply_object.scheduling_context.is_none(),
        )
    }) else {
        return false;
    };
    if let Some(caller_matches) = fast_caller_matches {
        return returned && caller_matches;
    }
    returned
        && ENDPOINT_MESSAGES
            .with(message_id, |message| {
                message.reply_id == reply.raw() && message.caller_task_id == caller_task_id
            })
            .unwrap_or(false)
}

#[cfg(test)]
mod tests;
