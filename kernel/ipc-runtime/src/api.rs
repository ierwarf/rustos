pub use crate::ipc::{
    CancelledCall, CancelledCallDisposition, ChannelIdentity, EndpointCallPriority, EndpointOwner,
    EndpointPayload, EndpointPayloadTake, EndpointReceived, EndpointReceivedPayloadWithSender,
    EndpointReceivedWithSender, EndpointResponseTake, EndpointResponseWithHandles,
    EndpointWakeSet, EnqueuedCall, FastBytes, FastEndpointReceived, FastEndpointResponseTake,
    FastEndpointResponseWithHandlesTake,
    FastEndpointRollback, FastReplyCompletion, IPC_FAST_INLINE_BYTES, IPC_FAST_MAX_BYTES,
    IPC_QUEUED_INLINE_BYTES, IpcError, KernelEndpointHandle, KernelReplyHandle,
    KernelSharedRegionHandle, KernelSharedRegionMappingHold, KernelTransferTicket,
    KernelTransferredHandle, PooledPayload, PooledPayloadWriter, PreparedReplyHandleBindError,
    ProcessIdentity, ReceiverReservation, ReplyCompletion,
    ReplySchedulingContextCustody, ReplySchedulingContextReturn, ServiceIdentity, TransferContext,
};

pub mod endpoint {
    pub use crate::ipc::{
        EndpointCallPriority, EndpointOwner, EndpointPayload, EndpointPayloadTake,
        EndpointReceive, EndpointReceivePayload, EndpointWakeSet, EnqueuedCall,
        FastEndpointReceived, FastEndpointResponseTake, FastEndpointResponseWithHandlesTake,
        FastEndpointRollback, FastReplyCompletion,
        IpcError, KernelEndpointHandle, KernelReplyHandle, KernelTransferredHandle,
        PreparedReplyHandleBindError, ReceiverReservation, ReplyCompletion,
        ReplySchedulingContextCustody, ReplySchedulingContextReturn, receive_or_wait,
        receive_or_wait_inline, receive_or_wait_inline_payload,
    };
    pub use crate::ipc::{
        EndpointNotifyWake, allow_notify_service, allow_notify_service_for_kernel_notify,
        destroy_endpoint, is_owned_by_process, notify_endpoint, notify_services,
        notify_service_lifecycle, receive_or_wait_notifiable_inline_payload,
    };

    pub fn create_for_task(owner_task_id: u64) -> Result<KernelEndpointHandle, IpcError> {
        crate::ipc::create_endpoint_for_task(Some(owner_task_id))
    }

    pub fn create_for_process(owner_process_id: u64) -> Result<KernelEndpointHandle, IpcError> {
        crate::ipc::create_endpoint_for_process(owner_process_id)
    }

    pub fn create_kernel_notify(process_id: u64) -> Result<KernelEndpointHandle, IpcError> {
        crate::ipc::create_kernel_notify_endpoint(process_id)
    }

    pub fn create_for_process_with_limits(
        owner_process_id: u64,
        max_request_bytes: usize,
        max_request_handles: usize,
        kmem_group: Option<usize>,
    ) -> Result<KernelEndpointHandle, IpcError> {
        crate::ipc::create_endpoint_for_process_with_limits(owner_process_id, max_request_bytes, max_request_handles, kmem_group)
    }

    pub fn validate_request_shape(endpoint: KernelEndpointHandle, request_len: usize, count: usize) -> Result<(), IpcError> {
        crate::ipc::validate_endpoint_request_shape(endpoint, request_len, count)
    }

    pub fn pending_queue_full(endpoint: KernelEndpointHandle) -> bool {
        crate::ipc::endpoint_pending_queue_full(endpoint)
    }

    pub fn queue_full_hits(endpoint: KernelEndpointHandle) -> Option<u64> {
        crate::ipc::endpoint_queue_full_hits(endpoint)
    }

    pub fn enqueue_call(
        endpoint: KernelEndpointHandle,
        caller_task_id: u64,
        request: &[u8],
    ) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
        crate::ipc::enqueue_endpoint_call(endpoint, caller_task_id, request)
    }

    pub fn enqueue_call_with_handles_priority_and_custody(
        endpoint: KernelEndpointHandle,
        caller_task_id: u64,
        request: &[u8],
        attached_handles: &[KernelTransferredHandle],
        priority: EndpointCallPriority,
        scheduling_context: ReplySchedulingContextCustody,
    ) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
        crate::ipc::enqueue_endpoint_call_with_handles_priority_and_custody(
            endpoint,
            caller_task_id,
            request,
            attached_handles,
            priority,
            scheduling_context,
        )
    }

    pub fn enqueue_call_with_handles_priority_custody_in_group(
        endpoint: KernelEndpointHandle,
        caller_task_id: u64,
        request: &[u8],
        attached_handles: &[KernelTransferredHandle],
        priority: EndpointCallPriority,
        scheduling_context: ReplySchedulingContextCustody,
        kmem_group: Option<usize>,
    ) -> Result<(KernelReplyHandle, Option<ReceiverReservation>), IpcError> {
        crate::ipc::enqueue_endpoint_call_with_handles_priority_custody_in_group(
            endpoint,
            caller_task_id,
            request,
            attached_handles,
            priority,
            scheduling_context,
            kmem_group,
        )
    }

    pub fn enqueue_call_with_handles_priority_custody_owned(
        endpoint: KernelEndpointHandle,
        caller_task_id: u64,
        request: EndpointPayload,
        attached_handles: &[KernelTransferredHandle],
        priority: EndpointCallPriority,
        scheduling_context: ReplySchedulingContextCustody,
        kmem_group: Option<usize>,
    ) -> Result<EnqueuedCall, (IpcError, bool, EndpointPayload)> {
        crate::ipc::enqueue_endpoint_call_with_handles_priority_custody_owned(
            endpoint,
            caller_task_id,
            request,
            attached_handles,
            priority,
            scheduling_context,
            kmem_group,
        )
    }

    pub fn receiver_process_for_reply(reply: KernelReplyHandle) -> Option<u64> {
        crate::ipc::endpoint_receiver_process_for_reply(reply)
    }

    #[cfg(rustos_ipc_phase_profile)]
    pub use crate::ipc::queued_timing::note_netd_request_op;
    pub use crate::ipc::queued_timing::{
        for_reply as queued_reply_timing, note_wake_returned as note_queued_reply_wake_returned,
        QueuedReplyTiming,
    };

    /// Stall diagnostics only: `(endpoint, receiver owner, state bits)`.
    pub fn reply_diagnostic(reply: KernelReplyHandle) -> Option<(u64, u64, u64)> {
        crate::ipc::reply_diagnostic(reply)
    }

    /// Stall diagnostics only: `(pending, parked receivers, first parked
    /// receiver task, fast reply present)`.
    pub fn endpoint_diagnostic(endpoint: u64) -> Option<(u64, u64, u64, bool)> {
        crate::ipc::endpoint_diagnostic(endpoint)
    }

    /// Appends one caller-observed transition to the endpoint's history.
    pub fn note_endpoint_event(endpoint: KernelEndpointHandle, kind: u8, detail: u8, task: u64) {
        crate::ipc::note_endpoint_event(endpoint, kind, detail, task)
    }

    /// Stall diagnostics only: the endpoint's last receiver-list transitions.
    pub fn endpoint_history(endpoint: u64) -> Option<[u64; 4]> {
        crate::ipc::endpoint_history(endpoint)
    }

    pub fn reserve_fast_call_with_response_capacity(
        endpoint: KernelEndpointHandle,
        caller_process_id: u64,
        caller_task_id: u64,
        request: &mut super::FastBytes<'_>,
        response_capacity: usize,
        scheduling_context: Option<ReplySchedulingContextCustody>,
    ) -> Result<(KernelReplyHandle, u64), IpcError> {
        crate::ipc::reserve_fast_call(
            endpoint,
            caller_process_id,
            caller_task_id,
            request,
            response_capacity,
            scheduling_context,
        )
    }

    pub fn take_fast_request(
        endpoint: KernelEndpointHandle,
        receiver_task_id: u64,
    ) -> Result<Option<FastEndpointReceived>, IpcError> {
        crate::ipc::take_fast_endpoint_request(endpoint, receiver_task_id)
    }

    pub fn take_fast_request_inline<const N: usize>(
        endpoint: KernelEndpointHandle, receiver_task_id: u64, request_capacity: usize,
    ) -> Result<Option<FastEndpointReceived<N>>, IpcError> {
        crate::ipc::take_fast_endpoint_request_inline::<N>(endpoint, receiver_task_id, request_capacity)
    }

    pub fn rollback_fast_call(
        endpoint: KernelEndpointHandle,
        reply: KernelReplyHandle,
        caller_task_id: u64,
        receiver_task_id: u64,
    ) -> Result<FastEndpointRollback, IpcError> {
        crate::ipc::rollback_fast_endpoint_call(endpoint, reply, caller_task_id, receiver_task_id)
    }

    pub fn fast_request_owned_by_receiver(reply: KernelReplyHandle, caller_task_id: u64) -> bool {
        crate::ipc::fast_endpoint_request_owned_by_receiver(reply, caller_task_id)
    }

    pub fn complete_fast_reply_for_task(
        reply: KernelReplyHandle,
        receiver_task_id: u64,
        response: &[u8],
    ) -> Result<FastReplyCompletion, IpcError> {
        crate::ipc::complete_fast_endpoint_reply_for_task(reply, receiver_task_id, response)
    }

    /// Like [`complete_fast_reply_for_task`] for a response the caller already
    /// owns in a payload: a response above the inline image moves into the frame
    /// spill without a second allocation or copy, and is returned untouched in
    /// `response` on any error so another transport can still carry it.
    pub fn complete_fast_reply_moving(
        reply: KernelReplyHandle,
        receiver_task_id: u64,
        response: &mut EndpointPayload,
    ) -> Result<FastReplyCompletion, IpcError> {
        crate::ipc::complete_fast_endpoint_reply_moving(reply, receiver_task_id, response)
    }

    pub fn take_fast_response_inline<const N: usize>(
        reply: KernelReplyHandle, caller_task_id: u64,
    ) -> Result<FastEndpointResponseTake<N>, IpcError> {
        crate::ipc::take_fast_endpoint_response_inline::<N>(reply, caller_task_id)
    }

    pub fn take_fast_response_with_handles(
        reply: KernelReplyHandle,
        caller_task_id: u64,
        handle_capacity: usize,
    ) -> Result<FastEndpointResponseWithHandlesTake, IpcError> {
        crate::ipc::take_fast_endpoint_response_with_handles(reply, caller_task_id, handle_capacity)
    }

    pub fn reply_custody_returned(reply: KernelReplyHandle, caller_task_id: u64) -> bool {
        crate::ipc::endpoint_reply_custody_returned(reply, caller_task_id)
    }

    /// Observes actual queued-request consumption with the original live
    /// caller custody; this does not bind a worker or grant execution.
    pub fn received_request_retains_custody(reply: KernelReplyHandle, caller_task_id: u64) -> bool {
        crate::ipc::received_request_retains_custody(reply, caller_task_id)
    }

    pub fn queued_request_retains_custody(reply: KernelReplyHandle, caller_task_id: u64) -> bool {
        crate::ipc::published_request_retains_custody(reply, caller_task_id)
    }

    /// Failure-only evidence bits for `received_request_retains_custody`.
    pub fn received_request_custody_conditions(reply: KernelReplyHandle, caller_task_id: u64) -> u16 {
        crate::ipc::received_request_custody_conditions(reply, caller_task_id)
    }

    /// Binds broker-prepared descriptors to one live reply owned by the exact
    /// receiving process.  On error, the returned error retains descriptor
    /// ownership for the broker's unpublished-object rollback path.
    pub fn bind_prepared_reply_handles_for_process(
        reply: KernelReplyHandle,
        receiver_process_id: u64,
        handles: alloc::vec::Vec<KernelTransferredHandle>,
    ) -> Result<(), PreparedReplyHandleBindError> {
        crate::ipc::bind_prepared_reply_handles_for_process(reply, receiver_process_id, handles)
    }

    pub fn recv_with_sender_and_limits(
        endpoint: KernelEndpointHandle,
        request_capacity: usize,
        handle_capacity: usize,
    ) -> Result<Option<super::EndpointReceivedWithSender>, IpcError> {
        crate::ipc::recv_endpoint_with_sender_and_limits(
            endpoint,
            request_capacity,
            handle_capacity,
        )
    }

    pub fn authorize_receiver_for_process(
        endpoint: KernelEndpointHandle,
        receiver_process_id: u64,
    ) -> Result<(), IpcError> {
        crate::ipc::authorize_endpoint_receiver_for_process(endpoint, receiver_process_id)
    }

    pub fn add_receiver_waiter_with_capacity(
        endpoint: KernelEndpointHandle,
        task_id: u64,
        request_capacity: usize,
    ) -> Result<bool, IpcError> {
        crate::ipc::add_endpoint_receiver_waiter_with_capacity(endpoint, task_id, request_capacity)
    }

    pub fn reply_for_process_with_custody(
        reply: KernelReplyHandle,
        receiver_process_id: u64,
        response: &[u8],
    ) -> Result<ReplyCompletion, IpcError> {
        crate::ipc::complete_endpoint_reply_for_process_with_custody(
            reply,
            receiver_process_id,
            response,
        )
    }

    pub fn reply_with_handles_for_process_with_custody(
        reply: KernelReplyHandle,
        receiver_process_id: u64,
        response: &[u8],
        attached_handles: &[KernelTransferredHandle],
    ) -> Result<ReplyCompletion, IpcError> {
        crate::ipc::complete_endpoint_reply_with_handles_for_process_with_custody(
            reply,
            receiver_process_id,
            response,
            attached_handles,
        )
    }

    pub fn reply_payload_for_process_with_custody(
        reply: KernelReplyHandle,
        receiver_process_id: u64,
        response: EndpointPayload,
    ) -> Result<ReplyCompletion, IpcError> {
        crate::ipc::complete_endpoint_reply_payload_for_process_with_custody(
            reply,
            receiver_process_id,
            response,
        )
    }

    pub fn reply_with_handles_payload_for_process_with_custody(
        reply: KernelReplyHandle,
        receiver_process_id: u64,
        response: EndpointPayload,
        attached_handles: &[KernelTransferredHandle],
    ) -> Result<ReplyCompletion, IpcError> {
        crate::ipc::complete_endpoint_reply_with_handles_payload_for_process_with_custody(
            reply,
            receiver_process_id,
            response,
            attached_handles,
        )
    }

    pub fn reply_is_known_pending(reply: KernelReplyHandle) -> bool {
        crate::ipc::endpoint_reply_is_known_pending(reply)
    }

    pub fn take_response_detailed(
        reply: KernelReplyHandle,
        handle_capacity: usize,
    ) -> Result<super::EndpointResponseTake, IpcError> {
        crate::ipc::take_endpoint_response_detailed(reply, handle_capacity)
    }

    pub fn take_response_payload_detailed(
        reply: KernelReplyHandle,
        handle_capacity: usize,
    ) -> Result<super::EndpointPayloadTake, IpcError> {
        crate::ipc::take_endpoint_response_payload_detailed(reply, handle_capacity)
    }

    pub fn cancel_call_with_transfers(
        reply: KernelReplyHandle,
        caller_task_id: u64,
    ) -> Result<crate::ipc::CancelledCall, IpcError> {
        crate::ipc::cancel_endpoint_call_with_transfers(reply, caller_task_id)
    }

    pub fn cancel_calls_for_task(
        task_id: u64,
        release_transfers: impl FnMut(&[KernelTransferredHandle]),
        release_scheduling_context: impl FnMut(KernelReplyHandle, ReplySchedulingContextCustody),
    ) -> usize {
        crate::ipc::cancel_endpoint_calls_for_task(
            task_id,
            release_transfers,
            release_scheduling_context,
        )
    }

    pub fn remove_waiters_for_task(task_id: u64) -> usize {
        crate::ipc::remove_endpoint_waiters_for_task(task_id)
    }

    /// Withdraws one task's receive waiter from one exact endpoint. Prefer this
    /// wherever the endpoint is known; see
    /// `crate::ipc::remove_endpoint_waiter_for_task`.
    pub fn remove_waiter_for_task(endpoint: KernelEndpointHandle, task_id: u64) -> usize {
        crate::ipc::remove_endpoint_waiter_for_task(endpoint, task_id)
    }

    pub fn fail_owned_by_task(task_id: u64, err: IpcError) -> EndpointWakeSet {
        crate::ipc::fail_endpoints_owned_by_task(task_id, err)
    }

    pub fn fail_owned_by_process(process_id: u64, err: IpcError) -> EndpointWakeSet {
        crate::ipc::fail_endpoints_owned_by_process(process_id, err)
    }
}

pub mod region {
    pub use crate::ipc::IpcError;
    pub use crate::ipc::{KernelSharedRegionHandle, KernelSharedRegionMappingHold};

    pub fn create_for_process(
        owner_process_id: u64,
        byte_len: usize,
    ) -> Result<KernelSharedRegionHandle, IpcError> {
        crate::ipc::create_shared_region_for_process(owner_process_id, byte_len)
    }

    pub fn map(region: KernelSharedRegionHandle) -> Option<(*mut u8, usize)> {
        crate::ipc::map_shared_region(region)
    }

    pub fn frames(region: KernelSharedRegionHandle) -> Option<alloc::vec::Vec<u64>> {
        crate::ipc::shared_region_frames(region)
    }

    pub fn retain_descriptor(region: KernelSharedRegionHandle) -> bool {
        crate::ipc::retain_shared_region(region)
    }

    pub fn release_descriptor(region: KernelSharedRegionHandle) {
        crate::ipc::release_shared_region(region);
    }

    pub fn acquire_mapping(
        region: KernelSharedRegionHandle,
    ) -> Option<KernelSharedRegionMappingHold> {
        crate::ipc::acquire_shared_region_mapping(region)
    }

    pub fn service_deferred_reclaims(max_pages: usize) -> usize {
        crate::ipc::service_deferred_shared_region_reclaims(max_pages)
    }
}

pub use endpoint::{
    add_receiver_waiter_with_capacity as add_endpoint_receiver_waiter_with_capacity,
    authorize_receiver_for_process as authorize_endpoint_receiver_for_process,
    allow_notify_service_for_kernel_notify,
    cancel_call_with_transfers as cancel_endpoint_call_with_transfers,
    cancel_calls_for_task as cancel_endpoint_calls_for_task,
    create_for_process as create_endpoint_for_process, create_for_task as create_endpoint_for_task,
    create_kernel_notify as create_kernel_notify_endpoint,
    destroy_endpoint,
    enqueue_call as enqueue_endpoint_call,
    enqueue_call_with_handles_priority_and_custody as enqueue_endpoint_call_with_handles_priority_and_custody,
    enqueue_call_with_handles_priority_custody_in_group as enqueue_endpoint_call_with_handles_priority_custody_in_group,
    enqueue_call_with_handles_priority_custody_owned as enqueue_endpoint_call_with_handles_priority_custody_owned,
    fail_owned_by_process as fail_endpoints_owned_by_process,
    fail_owned_by_task as fail_endpoints_owned_by_task,
    recv_with_sender_and_limits as recv_endpoint_with_sender_and_limits,
    remove_waiter_for_task as remove_endpoint_waiter_for_task,
    remove_waiters_for_task as remove_endpoint_waiters_for_task,
    reply_custody_returned as endpoint_reply_custody_returned,
    reply_for_process_with_custody as complete_endpoint_reply_for_process_with_custody,
    reply_payload_for_process_with_custody as complete_endpoint_reply_payload_for_process_with_custody,
    reply_with_handles_for_process_with_custody as complete_endpoint_reply_with_handles_for_process_with_custody,
    reply_with_handles_payload_for_process_with_custody as complete_endpoint_reply_with_handles_payload_for_process_with_custody,
    take_response_detailed as take_endpoint_response_detailed,
    take_response_payload_detailed as take_endpoint_response_payload_detailed,
};
pub use region::{
    acquire_mapping as acquire_shared_region_mapping,
    create_for_process as create_shared_region_for_process, frames as shared_region_frames,
    map as map_shared_region, release_descriptor as release_shared_region_descriptor,
    retain_descriptor as retain_shared_region_descriptor,
    service_deferred_reclaims as service_deferred_shared_region_reclaims,
};
