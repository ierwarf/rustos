//! Objectless lock-free-of-slab rendezvous slots for register-sized RPCs (`<= 16` bytes).
//!
//! - **Owner:** `kernel-ipc-runtime` owns virtual reply tokens, state machine
//!   transitions, and teardown discovery; `kernel-ps` treats the token cleanly
//!   as an opaque `u64` handle.
//! - **Boundary:** tokens have nonzero 40-bit generation (`bits[24..64]`), an
//!   8-bit slot index (`bits[16..24]`), and zero low 16 bits (`(token & 0xffff) == 0`),
//!   making every valid virtual token strictly disjoint from `REPLIES` slab handles
//!   (where low 16 bits hold `slot_index + 1 in 1..=512`).
//! - **Lifecycle:** `Idle -> RequestReady -> RequestTaken -> ResponseReady | ErrorReady -> Idle`.
//!   Retirement advances the 40-bit generation and permanently retires the slot at
//!   generation wrap (`generation == 0`) so a virtual token value is never reissued.
//! - **Concurrency:** lock order is `IpcEndpoint -> IpcReply` (`LockClass::IpcReply`
//!   on each cache-padded slot). Cancellation drops the slot lock before acquiring
//!   `ENDPOINTS` to recheck `fast_reply` publication, then re-acquires and
//!   re-validates the exact token generation.
//! - **Failure:** saturation across all 256 virtual slots returns `None` from
//!   reservation so callers transparently fall back to the `REPLIES` slab.
//! - **Forbidden:** no slab handle aliasing (low 16 bits must remain zero),
//!   no token reuse after retirement or rollback, no `REPLIES` slab allocation
//!   on virtual reservation, and no holding a virtual slot lock across
//!   `ENDPOINTS` cleanup.
//! - **Layout:** the slot transitions live in `virtual_slot_table.rs` (so the ring-proof
//!   model checkers run them unchanged); this file owns the one `static` table and the
//!   `ENDPOINTS` bridge of cancellation.
//! - **Evidence:** `ipc-register-rendezvous/IpcRegisterRendezvous`,
//!   `virtual_rendezvous_tests`, and the `register-ipc` KVM bench probes.

use super::virtual_slot_table::VirtualTable;
pub use super::virtual_slot_table::is_virtual_reply_token;
#[cfg(test)]
pub(super) use super::virtual_slot_table::{VIRTUAL_MAX_BYTES, VIRTUAL_SLOT_COUNT};
use super::{
    CancelledCall, ENDPOINTS, EndpointOwner, EndpointWakeSet, FastEndpointReceived,
    FastEndpointResponseTake, FastEndpointRollback, FastReplyCompletion, IpcError,
    KernelReplyHandle, ReplySchedulingContextCustody,
};

static VIRTUAL: VirtualTable = VirtualTable::new();

/// Reserves an idle virtual rendezvous slot under `IpcEndpoint -> IpcReply`.
/// Returns `None` if every virtual slot is occupied or permanently retired,
/// letting the caller fall back seamlessly to `REPLIES`.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_reserve(
    endpoint_id: u64,
    receiver_owner: Option<EndpointOwner>,
    caller_process_id: u64,
    caller_task_id: u64,
    receiver_task_id: u64,
    receiver_request_capacity: usize,
    caller_response_capacity: usize,
    request: &[u8],
    scheduling_context: &mut Option<ReplySchedulingContextCustody>,
) -> Option<u64> {
    VIRTUAL.try_reserve(
        endpoint_id,
        receiver_owner,
        caller_process_id,
        caller_task_id,
        receiver_task_id,
        receiver_request_capacity,
        caller_response_capacity,
        request,
        scheduling_context,
    )
}

pub(super) fn rollback(
    endpoint_id: u64,
    reply_id: u64,
    caller_task_id: u64,
    receiver_task_id: u64,
) -> Result<(FastEndpointRollback, usize), IpcError> {
    VIRTUAL.rollback(endpoint_id, reply_id, caller_task_id, receiver_task_id)
}

pub(super) fn take_request<const N: usize>(
    reply_id: u64,
    endpoint_id: u64,
    receiver_task_id: u64,
    request_capacity: usize,
) -> Result<Option<FastEndpointReceived<N>>, IpcError> {
    VIRTUAL.take_request::<N>(reply_id, endpoint_id, receiver_task_id, request_capacity)
}

pub(super) fn complete_reply(
    reply_id: u64,
    receiver_task_id: u64,
    response: &[u8],
) -> Result<FastReplyCompletion, IpcError> {
    VIRTUAL.complete_reply(reply_id, receiver_task_id, response)
}

pub(super) fn take_response<const N: usize>(
    reply_id: u64,
    caller_task_id: u64,
) -> Result<FastEndpointResponseTake<N>, IpcError> {
    VIRTUAL.take_response::<N>(reply_id, caller_task_id)
}

pub(super) fn fast_request_owned_by_receiver(reply_id: u64, caller_task_id: u64) -> bool {
    VIRTUAL.fast_request_owned_by_receiver(reply_id, caller_task_id)
}

pub(super) fn received_request_retains_custody(reply_id: u64, caller_task_id: u64) -> bool {
    VIRTUAL.received_request_retains_custody(reply_id, caller_task_id)
}

pub(super) fn reply_custody_returned(reply_id: u64, caller_task_id: u64) -> bool {
    VIRTUAL.reply_custody_returned(reply_id, caller_task_id)
}

pub(super) fn endpoint_receiver_process_for_reply(reply_id: u64) -> Option<u64> {
    VIRTUAL.endpoint_receiver_process_for_reply(reply_id)
}

pub(super) fn reply_diagnostic(reply_id: u64) -> Option<(u64, u64, u64)> {
    VIRTUAL.reply_diagnostic(reply_id)
}

#[cfg(test)]
pub(super) fn has_scheduling_context(reply_id: u64) -> Result<bool, IpcError> {
    VIRTUAL.has_scheduling_context(reply_id)
}

/// Withdraws a still-queued request from its endpoint (taking `ENDPOINTS`
/// between the table's two slot-lock sections); true when it was queued there.
fn settle_in_endpoint(endpoint_id: u64, reply_id: u64) -> bool {
    let mut reclaimed = false;
    let _ = ENDPOINTS.with_mut(endpoint_id, |endpoint| {
        if endpoint.fast_reply == Some(reply_id) {
            endpoint.fast_reply.take();
            endpoint.settle_reservation_by_token(reply_id, false);
            reclaimed = true;
        }
    });
    reclaimed
}

pub(super) fn cancel_call(reply_id: u64, caller_task_id: u64) -> Result<CancelledCall, IpcError> {
    VIRTUAL.cancel_call(reply_id, caller_task_id, settle_in_endpoint)
}

pub(super) fn cancel_calls_for_task(
    task_id: u64,
    release_scheduling_context: &mut impl FnMut(KernelReplyHandle, ReplySchedulingContextCustody),
) -> usize {
    VIRTUAL.cancel_calls_for_task(task_id, release_scheduling_context, &mut settle_in_endpoint)
}

pub(super) fn occupied_count_estimate() -> usize {
    VIRTUAL.occupied_count_estimate()
}

pub(super) fn fail_endpoints(
    owned_contains: &impl Fn(u64) -> bool,
    err: IpcError,
    wake_set: &mut EndpointWakeSet,
) {
    VIRTUAL.fail_endpoints(owned_contains, err, wake_set);
}

#[cfg(test)]
pub(super) fn clear_all() {
    VIRTUAL.clear_all();
}
