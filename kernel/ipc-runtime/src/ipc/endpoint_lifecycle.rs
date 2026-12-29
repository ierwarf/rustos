//! Endpoint creation, quota accounting, call cancellation, waiter withdrawal,
//! destruction, and owner-exit teardown.
//!
//! - **Owner:** `kernel-ipc-runtime::ipc` owns endpoint slot lifecycle,
//!   per-owner quotas, and terminal cleanup of calls and waiters.
//! - **Boundary:** Owner identity (`Task`, `Process`, `KernelNotify`) and
//!   declared request limits are fixed at creation and checked on destroy.
//! - **Lifecycle:** Reserve quota -> preallocate queues -> bill kmem -> insert
//!   slot; teardown removes exact generations, releases quota/kmem, and fails
//!   all pending or in-flight calls returning wakes outside locks.
//! - **Concurrency:** Each slab slot uses its own tracked lock; teardown
//!   returns `EndpointWakeSet` so scheduler wakes occur strictly off-lock.
//! - **Failure:** Queue/slab/kmem refusal releases reserved quota before
//!   returning `NoMemory`; cancellation never drops request/reply descriptors.
//! - **Forbidden:** No allocation under an endpoint slot lock, no leaking
//!   scheduling-context custody on cancel/exit, and no reviving a destroyed
//!   numeric endpoint.
//! - **Evidence:** `endpoint-lifecycle`, `ipc-endpoint-ownership`, and
//!   `retiring_caller_returns_all_outstanding_transfer_batches`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::endpoint_priority::EndpointObject;
use super::reply_publication::clear_reply_publication;
use super::{
    ENDPOINTS, ENDPOINT_MESSAGES, EndpointMessageObject, EndpointOwner, EndpointResponse,
    EndpointWakeSet, FastCallState, IpcError, KERNEL_NOTIFY_MAX_WAITERS, KernelEndpointHandle,
    KernelReplyHandle, KernelTransferredHandle, MAX_ENDPOINTS_PER_PROCESS, MAX_ENDPOINTS_PER_TASK,
    MAX_ENDPOINT_INLINE_MESSAGE_BYTES, MAX_ENDPOINT_OBJECTS, MAX_ENDPOINT_PENDING_MESSAGES,
    MAX_ENDPOINT_TRANSFER_HANDLES, MAX_ENDPOINT_WAITERS, MAX_KERNEL_NOTIFY_ENDPOINTS,
    MAX_KERNEL_NOTIFY_ENDPOINTS_PER_PROCESS, MAX_OWNED_ENDPOINT_OBJECTS, REPLIES,
    ReplySchedulingContextCustody, slab, virtual_rendezvous,
};
#[cfg(test)]
use super::{ENDPOINT_CANCEL_REPLY_BINDING_FAULT, endpoint_reply::ensure_reply_has_no_scheduling_context};

#[derive(Clone, Copy)]
struct EndpointQuota {
    owner: EndpointOwner,
    count: usize,
}

pub(super) struct EndpointQuotaTable {
    // Dense prefix `entries[..active_len]` holds every live owner so reserve
    // and release avoid scanning all MAX_ENDPOINT_OBJECTS slots.
    entries: [Option<EndpointQuota>; MAX_ENDPOINT_OBJECTS],
    active_len: usize,
    owned_total: usize,
    kernel_notify_total: usize,
}

impl EndpointQuotaTable {
    const fn new() -> Self {
        Self {
            entries: [None; MAX_ENDPOINT_OBJECTS],
            active_len: 0,
            owned_total: 0,
            kernel_notify_total: 0,
        }
    }

    fn reserve(&mut self, owner: EndpointOwner) -> Result<(), IpcError> {
        let is_kernel_notify = matches!(owner, EndpointOwner::KernelNotify { .. });
        if is_kernel_notify {
            if self.kernel_notify_total >= MAX_KERNEL_NOTIFY_ENDPOINTS {
                return Err(IpcError::NoMemory);
            }
        } else if self.owned_total >= MAX_OWNED_ENDPOINT_OBJECTS {
            return Err(IpcError::NoMemory);
        }
        let per_owner_limit = match owner {
            EndpointOwner::Task(_) => MAX_ENDPOINTS_PER_TASK,
            EndpointOwner::Process(_) => MAX_ENDPOINTS_PER_PROCESS,
            EndpointOwner::KernelNotify { .. } => MAX_KERNEL_NOTIFY_ENDPOINTS_PER_PROCESS,
        };
        if let Some(entry) = self.entries[..self.active_len]
            .iter_mut()
            .flatten()
            .find(|entry| entry.owner == owner)
        {
            if entry.count >= per_owner_limit {
                return Err(IpcError::NoMemory);
            }
            entry.count += 1;
            if is_kernel_notify {
                self.kernel_notify_total += 1;
            } else {
                self.owned_total += 1;
            }
            return Ok(());
        }
        if self.active_len >= self.entries.len() {
            return Err(IpcError::NoMemory);
        }
        self.entries[self.active_len] = Some(EndpointQuota { owner, count: 1 });
        self.active_len += 1;
        if is_kernel_notify {
            self.kernel_notify_total += 1;
        } else {
            self.owned_total += 1;
        }
        Ok(())
    }

    fn release(&mut self, owner: EndpointOwner) {
        let is_kernel_notify = matches!(owner, EndpointOwner::KernelNotify { .. });
        for idx in 0..self.active_len {
            let clear = if let Some(entry) = self.entries[idx].as_mut()
                && entry.owner == owner
            {
                let total = if is_kernel_notify {
                    &mut self.kernel_notify_total
                } else {
                    &mut self.owned_total
                };
                if entry.count == 0 || *total == 0 {
                    panic!("endpoint quota accounting underflow for owner {owner:?}");
                }
                entry.count -= 1;
                *total -= 1;
                entry.count == 0
            } else {
                continue;
            };
            if clear {
                let last = self.active_len - 1;
                let moved = self.entries[last].take();
                if idx != last {
                    self.entries[idx] = moved;
                }
                self.active_len = last;
            }
            return;
        }
        panic!("endpoint quota release lost owner accounting for owner {owner:?}");
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.entries[..self.active_len].fill(None);
        self.active_len = 0;
        self.owned_total = 0;
        self.kernel_notify_total = 0;
    }
}

pub(super) static ENDPOINT_QUOTAS: TrackedSpinLock<
    EndpointQuotaTable,
    { LockClass::IpcEndpointQuota as u8 },
> = TrackedSpinLock::new(EndpointQuotaTable::new());

#[cfg(test)]
pub fn create_endpoint() -> Result<KernelEndpointHandle, IpcError> {
    create_endpoint_with_owner(None, None)
}

pub fn create_endpoint_for_task(
    owner_task_id: Option<u64>,
) -> Result<KernelEndpointHandle, IpcError> {
    create_endpoint_with_owner(owner_task_id.map(EndpointOwner::Task), None)
}

pub fn create_endpoint_for_process(
    owner_process_id: u64,
) -> Result<KernelEndpointHandle, IpcError> {
    create_endpoint_with_owner(Some(EndpointOwner::Process(owner_process_id)), None)
}

pub fn create_kernel_notify_endpoint(process_id: u64) -> Result<KernelEndpointHandle, IpcError> {
    let owner = EndpointOwner::KernelNotify { process_id };
    ENDPOINT_QUOTAS.lock().reserve(owner)?;
    let mut waiting_receivers = VecDeque::new();
    if waiting_receivers
        .try_reserve_exact(KERNEL_NOTIFY_MAX_WAITERS)
        .is_err()
    {
        ENDPOINT_QUOTAS.lock().release(owner);
        return Err(IpcError::NoMemory);
    }
    let endpoint = EndpointObject::new_kernel_notify(process_id, waiting_receivers);
    match ENDPOINTS.insert(endpoint) {
        Ok(handle) => Ok(KernelEndpointHandle::from_raw(handle)),
        Err(endpoint) => {
            if let Some(owner) = endpoint.owner {
                ENDPOINT_QUOTAS.lock().release(owner);
            }
            Err(IpcError::NoMemory)
        }
    }
}

#[cfg(test)]
pub fn create_endpoint_for_process_in_group(
    owner_process_id: u64,
    kmem_group: usize,
) -> Result<KernelEndpointHandle, IpcError> {
    create_endpoint_with_owner(
        Some(EndpointOwner::Process(owner_process_id)),
        Some(kmem_group),
    )
}

pub fn create_endpoint_for_process_with_limits(
    owner_process_id: u64,
    max_request_bytes: usize,
    max_request_handles: usize,
    kmem_group: Option<usize>,
) -> Result<KernelEndpointHandle, IpcError> {
    create_endpoint_with_owner_and_limits(
        Some(EndpointOwner::Process(owner_process_id)),
        kmem_group,
        max_request_bytes,
        max_request_handles,
    )
}

fn create_endpoint_with_owner(
    owner: Option<EndpointOwner>,
    kmem_group: Option<usize>,
) -> Result<KernelEndpointHandle, IpcError> {
    create_endpoint_with_owner_and_limits(
        owner,
        kmem_group,
        MAX_ENDPOINT_INLINE_MESSAGE_BYTES,
        MAX_ENDPOINT_TRANSFER_HANDLES,
    )
}

fn create_endpoint_with_owner_and_limits(
    owner: Option<EndpointOwner>,
    kmem_group: Option<usize>,
    max_request_bytes: usize,
    max_request_handles: usize,
) -> Result<KernelEndpointHandle, IpcError> {
    if max_request_handles > MAX_ENDPOINT_TRANSFER_HANDLES
        || max_request_bytes == 0
        || max_request_bytes > MAX_ENDPOINT_INLINE_MESSAGE_BYTES
    {
        return Err(IpcError::InvalidArgument);
    }
    if let Some(owner) = owner {
        ENDPOINT_QUOTAS.lock().reserve(owner)?;
    }
    let endpoint = (|| {
        let mut pending_messages = VecDeque::new();
        pending_messages
            .try_reserve_exact(MAX_ENDPOINT_PENDING_MESSAGES)
            .map_err(|_| IpcError::NoMemory)?;
        let mut pending_system_messages = VecDeque::new();
        pending_system_messages
            .try_reserve_exact(MAX_ENDPOINT_PENDING_MESSAGES)
            .map_err(|_| IpcError::NoMemory)?;
        let mut waiting_receivers = VecDeque::new();
        waiting_receivers
            .try_reserve_exact(MAX_ENDPOINT_WAITERS)
            .map_err(|_| IpcError::NoMemory)?;
        Ok(EndpointObject::new(
            owner,
            pending_messages,
            pending_system_messages,
            waiting_receivers,
        ))
    })();
    let mut endpoint = match endpoint {
        Ok(endpoint) => endpoint,
        Err(error) => {
            if let Some(owner) = owner {
                ENDPOINT_QUOTAS.lock().release(owner);
            }
            return Err(error);
        }
    };
    endpoint.max_request_handles = max_request_handles;
    endpoint.max_request_bytes = max_request_bytes;
    if let Some(group) = kmem_group {
        let bytes = endpoint.reserved_queue_bytes();
        if !kernel_mm::api::kmem_charge::try_charge(
            kernel_mm::api::kmem_charge::Class::IpcEndpoint,
            group,
            bytes,
        ) {
            if let Some(owner) = owner {
                ENDPOINT_QUOTAS.lock().release(owner);
            }
            return Err(IpcError::NoMemory);
        }
        endpoint.kmem = Some((group, bytes));
    }
    match ENDPOINTS.insert(endpoint) {
        Ok(handle) => Ok(KernelEndpointHandle::from_raw(handle)),
        Err(endpoint) => {
            if let Some(owner) = endpoint.owner {
                ENDPOINT_QUOTAS.lock().release(owner);
            }
            endpoint.refund_kmem();
            Err(IpcError::NoMemory)
        }
    }
}

#[cfg(test)]
pub fn cancel_endpoint_call(reply: KernelReplyHandle, caller_task_id: u64) -> Result<(), IpcError> {
    ensure_reply_has_no_scheduling_context(reply)?;
    cancel_endpoint_call_with_transfers(reply, caller_task_id).map(|_| ())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelledCallDisposition {
    Queued,
    InFlight,
}

#[derive(Debug)]
pub struct CancelledCall {
    pub transfers: Vec<KernelTransferredHandle>,
    pub disposition: CancelledCallDisposition,
    pub scheduling_context: Option<ReplySchedulingContextCustody>,
}

pub fn cancel_endpoint_call_with_transfers(
    reply: KernelReplyHandle,
    caller_task_id: u64,
) -> Result<CancelledCall, IpcError> {
    if virtual_rendezvous::is_virtual_reply_token(reply.raw()) {
        return virtual_rendezvous::cancel_call(reply.raw(), caller_task_id);
    }
    enum CancelTarget {
        Fast {
            endpoint_id: u64,
            bound_caller: u64,
            request_was_published: bool,
        },
        Queued {
            message_id: u64,
        },
    }

    let target = REPLIES
        .with(reply.raw(), |reply_object| {
            if let Some(frame) = reply_object.fast_frame.as_ref() {
                Ok(CancelTarget::Fast {
                    endpoint_id: frame.endpoint_id,
                    bound_caller: frame.caller_task_id,
                    request_was_published: frame.state == FastCallState::RequestReady,
                })
            } else if !reply_object.consumed {
                Ok(CancelTarget::Queued {
                    message_id: reply_object.message_id,
                })
            } else {
                Err(IpcError::InvalidHandle)
            }
        })
        .ok_or(IpcError::InvalidHandle)??;

    let message_id = match target {
        CancelTarget::Fast {
            endpoint_id,
            bound_caller,
            request_was_published,
        } => {
            if bound_caller != caller_task_id {
                return Err(IpcError::InvalidArgument);
            }
            let mut was_queued = false;
            let _ = ENDPOINTS.with_mut(endpoint_id, |endpoint| {
                if endpoint.fast_reply == Some(reply.raw()) {
                    endpoint.fast_reply.take();
                    endpoint.settle_reservation_by_token(reply.raw(), false);
                    was_queued = request_was_published;
                }
            });
            let (cancelled, retired) = REPLIES
                .with_mut_remove_if(reply.raw(), |reply_object| {
                    if reply_object.consumed {
                        return (Err(IpcError::InvalidHandle), false);
                    }
                    reply_object.consumed = true;
                    let transfers = reply_object
                        .fast_frame
                        .as_mut()
                        .and_then(|frame| frame.prepared_reply_handles.take())
                        .unwrap_or_default();
                    (Ok((transfers, reply_object.scheduling_context.take())), true)
                })
                .ok_or(IpcError::InvalidHandle)?;
            drop(retired);
            let (transfers, scheduling_context) = cancelled?;
            return Ok(CancelledCall {
                transfers,
                disposition: if was_queued {
                    CancelledCallDisposition::Queued
                } else {
                    CancelledCallDisposition::InFlight
                },
                scheduling_context,
            });
        }
        CancelTarget::Queued { message_id } => message_id,
    };

    #[cfg(test)]
    let binding_reply_id = if *ENDPOINT_CANCEL_REPLY_BINDING_FAULT.lock() {
        reply.raw().wrapping_add(1)
    } else {
        reply.raw()
    };
    #[cfg(not(test))]
    let binding_reply_id = reply.raw();

    let endpoint_id = ENDPOINT_MESSAGES
        .with(message_id, |message| {
            let endpoint_id = (message.caller_task_id == caller_task_id)
                .then_some(message.endpoint_id)
                .ok_or(IpcError::InvalidArgument)?;
            let binding_matches = message.reply_id == binding_reply_id;
            if !binding_matches {
                return Err(IpcError::InvalidHandle);
            }
            Ok(endpoint_id)
        })
        .ok_or(IpcError::InvalidHandle)??;

    let mut marked = false;
    let mut was_queued = false;
    if ENDPOINTS
        .with_mut(endpoint_id, |endpoint| {
            let before = endpoint.pending_len();
            endpoint
                .pending_messages
                .retain(|pending_message_id| *pending_message_id != message_id);
            endpoint
                .pending_system_messages
                .retain(|pending_message_id| *pending_message_id != message_id);
            was_queued = endpoint.pending_len() != before;
            marked = mark_endpoint_call_consumed(message_id, binding_reply_id, caller_task_id);
        })
        .is_none()
    {
        marked = mark_endpoint_call_consumed(message_id, binding_reply_id, caller_task_id);
    }
    if !marked {
        return Err(IpcError::InvalidHandle);
    }

    let message = ENDPOINT_MESSAGES
        .remove(message_id)
        .ok_or(IpcError::InvalidHandle)?;
    clear_reply_publication(reply.raw());
    let reply_object = REPLIES.remove(reply.raw()).ok_or(IpcError::InvalidHandle)?;
    Ok(CancelledCall {
        transfers: transfers_from_message(message),
        disposition: if was_queued {
            CancelledCallDisposition::Queued
        } else {
            CancelledCallDisposition::InFlight
        },
        scheduling_context: reply_object.scheduling_context,
    })
}

pub fn cancel_endpoint_calls_for_task(
    task_id: u64,
    mut release_transfers: impl FnMut(&[KernelTransferredHandle]),
    mut release_scheduling_context: impl FnMut(KernelReplyHandle, ReplySchedulingContextCustody),
) -> usize {
    let mut cancelled = 0usize;
    let mut next_message_index = 0usize;
    while let Some(message_id) = ENDPOINT_MESSAGES.find_handle_from(next_message_index, |message| {
        message.published && message.caller_task_id == task_id
    }) {
        let Some(slot_index) =
            slab::slot_index::<{ super::MAX_ENDPOINT_MESSAGE_OBJECTS }>(message_id)
        else {
            break;
        };
        next_message_index = slot_index + 1;
        let Some(reply_id) = ENDPOINT_MESSAGES.with(message_id, |message| message.reply_id) else {
            continue;
        };
        let cancelled_call = match cancel_endpoint_call_with_transfers(
            KernelReplyHandle::from_raw(reply_id),
            task_id,
        ) {
            Ok(call) => call,
            Err(IpcError::InvalidHandle) => {
                if REPLIES.with(reply_id, |reply| reply.consumed) == Some(true)
                    || ENDPOINT_MESSAGES.with(message_id, |_| ()).is_none()
                {
                    continue;
                }
                panic!(
                    "published task-owned endpoint call lost live cancellation binding task={task_id} reply={reply_id}"
                );
            }
            Err(error) => panic!(
                "published task-owned endpoint call cancellation failed task={task_id} reply={reply_id} error={error:?}"
            ),
        };
        release_transfers(&cancelled_call.transfers);
        if let Some(custody) = cancelled_call.scheduling_context {
            release_scheduling_context(KernelReplyHandle::from_raw(reply_id), custody);
        }
        cancelled += 1;
    }

    let mut next_reply_index = 0usize;
    while let Some(reply_id) = REPLIES.find_handle_from(next_reply_index, |reply| {
        reply
            .fast_frame
            .as_ref()
            .is_some_and(|frame| frame.caller_task_id == task_id && !reply.consumed)
    }) {
        let Some(slot_index) = slab::slot_index::<{ super::MAX_REPLY_OBJECTS }>(reply_id) else {
            break;
        };
        next_reply_index = slot_index + 1;
        let cancelled_call = match cancel_endpoint_call_with_transfers(
            KernelReplyHandle::from_raw(reply_id),
            task_id,
        ) {
            Ok(call) => call,
            Err(IpcError::InvalidHandle) => continue,
            Err(error) => panic!(
                "published task-owned fast call cancellation failed task={task_id} reply={reply_id} error={error:?}"
            ),
        };
        release_transfers(&cancelled_call.transfers);
        if let Some(custody) = cancelled_call.scheduling_context {
            release_scheduling_context(KernelReplyHandle::from_raw(reply_id), custody);
        }
        cancelled += 1;
    }
    cancelled +=
        virtual_rendezvous::cancel_calls_for_task(task_id, &mut release_scheduling_context);
    cancelled
}

fn transfers_from_message(mut message: EndpointMessageObject) -> Vec<KernelTransferredHandle> {
    let mut transfers = core::mem::take(&mut message.attached_handles);
    if let Some(mut prepared_handles) = message.prepared_reply_handles.take() {
        if transfers.capacity() < transfers.len().saturating_add(prepared_handles.len()) {
            core::mem::swap(&mut transfers, &mut prepared_handles);
        }
        transfers.extend(prepared_handles);
    }
    if let Some(EndpointResponse::Data {
        attached_handles: mut response_handles,
        prepared_handles,
        ..
    }) = message.response.take()
    {
        if transfers.capacity() < transfers.len().saturating_add(response_handles.len()) {
            core::mem::swap(&mut transfers, &mut response_handles);
        }
        transfers.extend(response_handles);
        if let Some(mut prepared) = prepared_handles {
            if transfers.capacity() < transfers.len().saturating_add(prepared.len()) {
                core::mem::swap(&mut transfers, &mut prepared);
            }
            transfers.extend(prepared);
        }
    }
    transfers
}

pub fn remove_endpoint_waiter_for_task(endpoint: KernelEndpointHandle, task_id: u64) -> usize {
    ENDPOINTS
        .with_mut(endpoint.raw(), |endpoint_object| {
            let before = endpoint_object.waiting_receivers.len();
            endpoint_object
                .waiting_receivers
                .retain(|waiter| waiter.task_id != task_id);
            let removed = before.saturating_sub(endpoint_object.waiting_receivers.len());
            if removed != 0 {
                endpoint_object
                    .history
                    .record(b'X', removed.min(255) as u8, task_id);
            }
            removed
        })
        .unwrap_or(0)
}

pub fn remove_endpoint_waiters_for_task(task_id: u64) -> usize {
    let mut removed = 0;
    ENDPOINTS.visit_mut(|_, endpoint| {
        let before = endpoint.waiting_receivers.len();
        endpoint
            .waiting_receivers
            .retain(|waiter| waiter.task_id != task_id);
        removed += before.saturating_sub(endpoint.waiting_receivers.len());
    });
    removed
}

pub fn destroy_endpoint(
    endpoint: KernelEndpointHandle,
    owner: EndpointOwner,
) -> Result<EndpointWakeSet, IpcError> {
    let Some((result, removed)) = ENDPOINTS.with_mut_remove_if(endpoint.raw(), |object| {
        if object.owner != Some(owner) {
            (Err(IpcError::PermissionDenied), false)
        } else {
            (Ok(()), true)
        }
    }) else {
        return Err(IpcError::InvalidHandle);
    };
    let removed = match (result, removed) {
        (Ok(()), Some(object)) => object,
        (Err(err), _) => return Err(err),
        (Ok(()), None) => {
            panic!(
                "with_mut_remove_if returned Ok without object for endpoint={}",
                endpoint.raw()
            );
        }
    };
    ENDPOINT_QUOTAS.lock().release(owner);
    removed.refund_kmem();
    let mut wake_set = EndpointWakeSet::default();
    let is_notify_only = removed.is_notify_only();
    if !removed.waiting_receivers.is_empty() {
        wake_set.receivers.reserve(removed.waiting_receivers.len());
        for receiver in removed.waiting_receivers {
            wake_set.push_receiver(receiver.task_id);
        }
    }
    if !is_notify_only {
        let endpoint_id = endpoint.raw();
        let owned_contains = |candidate: u64| candidate == endpoint_id;
        fail_calls_for_endpoints(&owned_contains, IpcError::PeerClosed, &mut wake_set);
    }
    Ok(wake_set)
}

pub fn fail_endpoints_owned_by_task(task_id: u64, err: IpcError) -> EndpointWakeSet {
    fail_endpoints_owned_by(EndpointOwner::Task(task_id), err)
}

pub fn fail_endpoints_owned_by_process(process_id: u64, err: IpcError) -> EndpointWakeSet {
    fail_endpoints_owned_by_predicate(
        |owner| {
            owner == EndpointOwner::Process(process_id)
                || owner == EndpointOwner::KernelNotify { process_id }
        },
        err,
    )
}

fn fail_endpoints_owned_by(owner: EndpointOwner, err: IpcError) -> EndpointWakeSet {
    fail_endpoints_owned_by_predicate(|candidate| candidate == owner, err)
}

fn fail_endpoints_owned_by_predicate(
    matches_owner: impl Fn(EndpointOwner) -> bool,
    err: IpcError,
) -> EndpointWakeSet {
    let mut wake_set = EndpointWakeSet::default();
    let mut owned_inline = [0_u64; MAX_ENDPOINTS_PER_PROCESS];
    let mut owned_inline_len = 0usize;
    let mut owned_overflow = Vec::new();
    let mut any_message_capable = false;

    ENDPOINTS.drain_matching(
        |endpoint| endpoint.owner.is_some_and(&matches_owner),
        |endpoint_id, endpoint| {
            let Some(owner) = endpoint.owner else {
                panic!("matched endpoint {endpoint_id} must have an owner");
            };
            ENDPOINT_QUOTAS.lock().release(owner);
            endpoint.refund_kmem();
            if !endpoint.is_notify_only() {
                any_message_capable = true;
            }
            wake_set.receivers.reserve(endpoint.waiting_receivers.len());
            for receiver in endpoint.waiting_receivers {
                wake_set.push_receiver(receiver.task_id);
            }
            if owned_inline_len < owned_inline.len() {
                owned_inline[owned_inline_len] = endpoint_id;
                owned_inline_len += 1;
            } else {
                owned_overflow.push(endpoint_id);
            }
        },
    );

    if owned_inline_len == 0 || !any_message_capable {
        return wake_set;
    }

    let owned_contains = |endpoint_id: u64| {
        owned_inline[..owned_inline_len].contains(&endpoint_id)
            || owned_overflow.contains(&endpoint_id)
    };
    fail_calls_for_endpoints(&owned_contains, err, &mut wake_set);
    wake_set
}

fn fail_calls_for_endpoints(
    owned_contains: &impl Fn(u64) -> bool,
    err: IpcError,
    wake_set: &mut EndpointWakeSet,
) {
    wake_set.reserve_for_endpoint_teardown(
        REPLIES.occupied_count() + virtual_rendezvous::occupied_count_estimate(),
    );

    virtual_rendezvous::fail_endpoints(owned_contains, err, wake_set);

    REPLIES.visit_mut(|reply_id, reply| {
        let Some(frame) = reply.fast_frame.as_mut() else {
            return;
        };
        if reply.used || reply.consumed || !owned_contains(frame.endpoint_id) {
            return;
        }
        frame.state = FastCallState::ErrorReady;
        frame.terminal_error = Some(err);
        reply.used = true;
        wake_set.push_caller(frame.caller_task_id);
        if let Some(custody) = reply.scheduling_context.take() {
            wake_set.push_scheduling_context(KernelReplyHandle::from_raw(reply_id), custody);
        }
    });
    ENDPOINT_MESSAGES.visit_mut(|message_id, message| {
        if !message.published
            || message.response.is_some()
            || !owned_contains(message.endpoint_id)
        {
            return;
        }
        let failed = REPLIES.with_mut(message.reply_id, |reply| {
            if reply.message_id != message_id || reply.consumed {
                return (false, None);
            }
            reply.used = true;
            message.response = Some(EndpointResponse::Error(err));
            super::reply_publication::note_reply_published(message.reply_id);
            (true, reply.scheduling_context.take())
        });
        if let Some((true, scheduling_context)) = failed {
            wake_set.push_caller(message.caller_task_id);
            if let Some(custody) = scheduling_context {
                wake_set.push_scheduling_context(
                    KernelReplyHandle::from_raw(message.reply_id),
                    custody,
                );
            }
        }
    });
}

pub(super) fn endpoint_cancel_binding_matches(
    message: &EndpointMessageObject,
    reply_id: u64,
    caller_task_id: u64,
) -> bool {
    if message.caller_task_id != caller_task_id || message.reply_id != reply_id {
        return false;
    }
    true
}

pub(super) fn mark_endpoint_call_consumed(message_id: u64, reply_id: u64, caller_task_id: u64) -> bool {
    ENDPOINT_MESSAGES
        .with_mut(message_id, |message| {
            if !endpoint_cancel_binding_matches(message, reply_id, caller_task_id) {
                return false;
            }
            #[cfg(test)]
            let reply_lookup_id = if *ENDPOINT_CANCEL_REPLY_BINDING_FAULT.lock() {
                message.reply_id
            } else {
                reply_id
            };
            #[cfg(not(test))]
            let reply_lookup_id = reply_id;
            REPLIES
                .with_mut(reply_lookup_id, |reply| {
                    if reply.message_id != message_id || reply.consumed {
                        return false;
                    }
                    reply.consumed = true;
                    true
                })
                .unwrap_or(false)
        })
        .unwrap_or(false)
}
