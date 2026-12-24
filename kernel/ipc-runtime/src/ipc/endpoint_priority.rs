//! Scheduler-derived endpoint delivery lanes.
//!
//! - **Owner:** IPC runtime owns bounded transport ordering; the scheduler
//!   owns task-class decisions.
//! - **Boundary:** Compat samples the live kernel class before enqueue; ring3
//!   request bytes never become scheduling authority.
//! - **Lifecycle:** Enqueue in one lane, select one head, validate, consume,
//!   reply or cancel the exact generational message.
//! - **Concurrency:** Both lanes, the burst counter, and committed head pop
//!   remain under one endpoint slot guard.
//! - **Failure:** Capacity and receive-buffer failures preserve both heads and
//!   the burst counter; an impossible selected-head mismatch panics.
//! - **Forbidden:** No untrusted priority field, allocation under the slot
//!   guard, cross-lane FIFO claim, or unbounded strict-priority starvation.
//! - **Evidence:** `IpcPriorityQueue.tla`, its semantic mutant, and
//!   `endpoint_system_calls_bypass_backlog_without_starving_ordinary_lane`.

use alloc::collections::VecDeque;

use super::EndpointOwner;

/// A strict-priority sender may pass at most this many queued ordinary calls
/// before one ordinary call must be delivered. This mirrors the scheduler's
/// two-System/one-User dispatch contract.
const MAX_CONSECUTIVE_PRIORITY_ENDPOINT_CALLS: u8 = 2;
const _: () = assert!(
    super::MAX_ENDPOINT_PENDING_MESSAGES
        >= rustos_user_abi::performance::IPC_CONTROL_DRAIN_BUDGET.saturating_mul(2)
);

/// Trusted queue class sampled from the kernel scheduler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointCallPriority {
    Ordinary,
    System,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndpointQueueLane {
    Ordinary,
    System,
}

/// Receivers published when the endpoint latched a notification. Wake delivery
/// occurs after the caller releases the endpoint guard.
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

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReceiverEnrollment {
    Empty,
    Waiting,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EndpointReceiverWaiter {
    pub(super) task_id: u64,
    pub(super) request_capacity: usize,
    /// Zero, or the token of the one sender (reply id) that has claimed this
    /// receiver and is about to wake it. A claimed entry stays in the list, so
    /// a wake the scheduler refuses never takes the receiver out of reach of
    /// the next request; other senders skip it while the claim is held.
    pub(super) reservation: u64,
}

/// The last few receiver-list transitions of one endpoint, kept under the
/// endpoint's own slot guard so recording costs one array store. A receiver
/// that ends up blocked outside the parked list while requests queue is only
/// attributable from what happened to the list just before; the stall report
/// prints this. Diagnostic only: nothing reads it to decide delivery.
#[derive(Default)]
pub(super) struct WakeHistory {
    next: u32,
    events: [u32; Self::SLOTS],
}

impl WakeHistory {
    const SLOTS: usize = 8;

    /// `kind` is one ASCII letter naming the transition, `detail` a small
    /// transition-specific count, `task` the low 16 bits of the task involved.
    pub(super) fn record(&mut self, kind: u8, detail: u8, task: u64) {
        let event = u32::from(kind) << 24 | u32::from(detail) << 16 | (task & 0xffff) as u32;
        self.events[self.next as usize % Self::SLOTS] = event;
        self.next = self.next.wrapping_add(1);
    }

    /// Oldest first, two events per word (earlier in the high half).
    pub(super) fn packed(&self) -> [u64; Self::SLOTS / 2] {
        let mut out = [0; Self::SLOTS / 2];
        for (index, word) in out.iter_mut().enumerate() {
            let at = |n: usize| self.events[(self.next as usize + n) % Self::SLOTS];
            *word = u64::from(at(index * 2)) << 32 | u64::from(at(index * 2 + 1));
        }
        out
    }
}

#[derive(Default)]
pub(super) struct EndpointObject {
    pub(super) owner: Option<EndpointOwner>,
    /// Immutable transport shape, selected by the owner before publication.
    pub(super) max_request_handles: usize,
    pub(super) max_request_bytes: usize,
    max_waiters: usize,
    pub(super) pending_messages: VecDeque<u64>,
    pub(super) pending_system_messages: VecDeque<u64>,
    consecutive_system_deliveries: u8,
    pub(super) waiting_receivers: VecDeque<EndpointReceiverWaiter>,
    /// One queue-bypassing byte-only synchronous rendezvous. Its reply object
    /// owns the fixed frame; this field is only endpoint publication custody.
    pub(super) fast_reply: Option<u64>,
    /// Job charge group and bytes billed for the reserved queues, if any.
    pub(super) kmem: Option<(usize, u64)>,
    /// Monotonic count of enqueue rejections due to `MAX_ENDPOINT_PENDING_MESSAGES`.
    pub(super) queue_full_hits: u64,
    /// Latched owner notification (`notify_endpoint`). One bit, no payload:
    /// repeated notifications coalesce. Only a bounded receive consumes it,
    /// and only after a queued or fast request has been offered first, so a
    /// notification can never hide or reorder a request.
    notified: bool,
    /// Bit `n` lets the process that currently owns service `n` notify this
    /// endpoint. The owner sets bits (`allow_notify_service`); nothing clears one
    /// short of the endpoint's destruction. The grant names a *service*, not a
    /// pid, so a restarted provider keeps the right and a process that is no
    /// longer the provider loses it without any revoke call.
    pub(super) notify_services: u64,
    pub(super) history: WakeHistory,
}

impl EndpointObject {
    pub(super) fn new(
        owner: Option<EndpointOwner>,
        pending_messages: VecDeque<u64>,
        pending_system_messages: VecDeque<u64>,
        waiting_receivers: VecDeque<EndpointReceiverWaiter>,
    ) -> Self {
        Self {
            owner,
            max_request_handles: super::MAX_ENDPOINT_TRANSFER_HANDLES,
            max_request_bytes: super::MAX_ENDPOINT_INLINE_MESSAGE_BYTES,
            max_waiters: super::MAX_ENDPOINT_WAITERS,
            pending_messages,
            pending_system_messages,
            consecutive_system_deliveries: 0,
            waiting_receivers,
            fast_reply: None,
            kmem: None,
            queue_full_hits: 0,
            notified: false,
            notify_services: 0,
            history: WakeHistory::default(),
        }
    }

    pub(super) fn new_kernel_notify(
        process_id: u64,
        waiting_receivers: VecDeque<EndpointReceiverWaiter>,
    ) -> Self {
        Self {
            owner: Some(EndpointOwner::KernelNotify { process_id }),
            max_request_handles: 0,
            max_request_bytes: 0,
            max_waiters: super::KERNEL_NOTIFY_MAX_WAITERS,
            pending_messages: VecDeque::new(),
            pending_system_messages: VecDeque::new(),
            consecutive_system_deliveries: 0,
            waiting_receivers,
            fast_reply: None,
            kmem: None,
            queue_full_hits: 0,
            notified: false,
            notify_services: 0,
            history: WakeHistory::default(),
        }
    }

    pub(super) fn is_notify_only(&self) -> bool {
        matches!(self.owner, Some(EndpointOwner::KernelNotify { .. }))
    }

    /// Bytes of queue storage reserved up front (capacity, not length).
    pub(super) fn reserved_queue_bytes(&self) -> u64 {
        let messages = self.pending_messages.capacity() + self.pending_system_messages.capacity();
        (messages * core::mem::size_of::<u64>()
            + self.waiting_receivers.capacity() * core::mem::size_of::<EndpointReceiverWaiter>())
            as u64
    }

    pub(super) fn refund_kmem(&self) {
        if let Some((group, bytes)) = self.kmem {
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::IpcEndpoint,
                group,
                bytes,
            );
        }
    }

    // A fast rollback that finds its receiver already withdrawn republishes it
    // in a slot the bound must still have, so a published fast call counts.
    pub(super) fn waiter_capacity_available(&self) -> bool {
        self.waiting_receivers.len() + usize::from(self.fast_reply.is_some())
            < self.max_waiters
    }

    pub(super) fn register_receiver(&mut self, task_id: u64, request_capacity: usize) -> bool {
        if let Some(waiter) = self.waiting_receivers.iter_mut().find(|w| w.task_id == task_id) {
            waiter.request_capacity = request_capacity;
            // A polling receiver has already looked for work from the sender
            // that reserved this entry; the old reservation is no longer live.
            waiter.reservation = 0;
            self.history.record(b'r', 0, task_id);
        } else {
            if !self.waiter_capacity_available() {
                return false;
            }
            // Wake idle server workers LIFO so sequential calls keep hitting
            // the warmest paired worker on the same CPU; queued requests remain
            // strictly FIFO in `pending_messages` / `pending_system_messages`.
            self.waiting_receivers.push_front(EndpointReceiverWaiter {
                task_id,
                request_capacity,
                reservation: 0,
            });
            self.history.record(b'R', self.waiting_receivers.len().min(255) as u8, task_id);
        }
        true
    }

    /// After the caller finds no deliverable request, consume a bounded
    /// receive's latch or enroll the already armed receiver under this guard.
    pub(super) fn enroll_receiver(
        &mut self,
        task_id: u64,
        request_capacity: usize,
        may_wait: bool,
        consume_notification: bool,
    ) -> ReceiverEnrollment {
        // Even an expired bounded receive returns to examine its sources.
        let notified = consume_notification && core::mem::take(&mut self.notified);
        if !may_wait || notified {
            ReceiverEnrollment::Empty
        } else if self.register_receiver(task_id, request_capacity) {
            ReceiverEnrollment::Waiting
        } else {
            ReceiverEnrollment::Full
        }
    }

    pub(super) fn latch_notification(&mut self) -> EndpointNotifyWake {
        self.notified = true;
        let mut wake = EndpointNotifyWake { receivers: [0; super::MAX_ENDPOINT_WAITERS], len: 0 };
        for waiter in self.waiting_receivers.iter().take(super::MAX_ENDPOINT_WAITERS) {
            wake.receivers[wake.len] = waiter.task_id;
            wake.len += 1;
        }
        wake
    }

    /// Claims the first parked receiver that no sender has claimed and that is
    /// not `excluded`, for the one sender identified by `token`. The entry
    /// stays published.
    pub(super) fn reserve_receiver(&mut self, token: u64, excluded: u64) -> Option<u64> {
        debug_assert_ne!(token, 0);
        let waiter = self
            .waiting_receivers
            .iter_mut()
            .find(|waiter| waiter.reservation == 0 && waiter.task_id != excluded)?;
        waiter.reservation = token;
        Some(waiter.task_id)
    }

    /// Ends the claim `token` holds on `task_id`'s entry: `remove` withdraws
    /// the entry (the wake was delivered, or the receiver no longer waits on
    /// this endpoint); otherwise the entry is released for the next sender.
    /// An entry the receiver itself re-registered (which clears the claim) or
    /// withdrew is not touched. Returns whether a claimed entry was found.
    pub(super) fn settle_reservation(&mut self, task_id: u64, token: u64, remove: bool) -> bool {
        let Some(index) = self
            .waiting_receivers
            .iter()
            .position(|waiter| waiter.task_id == task_id && waiter.reservation == token)
        else {
            self.history.record(b'a', u8::from(remove), task_id);
            return false;
        };
        if remove {
            self.waiting_receivers.remove(index);
        } else {
            self.waiting_receivers[index].reservation = 0;
        }
        self.history.record(if remove { b'C' } else { b'A' }, 0, task_id);
        true
    }

    /// Settles whichever entry `token` claims, for a fast request that was
    /// taken or cancelled without the claiming sender being involved.
    pub(super) fn settle_reservation_by_token(&mut self, token: u64, remove: bool) {
        if let Some(task_id) = self
            .waiting_receivers
            .iter()
            .find(|waiter| waiter.reservation == token)
            .map(|waiter| waiter.task_id)
        {
            self.settle_reservation(task_id, token, remove);
        }
    }

    pub(super) fn pending_len(&self) -> usize {
        self.pending_messages
            .len()
            .saturating_add(self.pending_system_messages.len())
    }

    pub(super) fn has_pending(&self) -> bool {
        self.pending_len() != 0 || self.fast_reply.is_some()
    }

    pub(super) fn push_pending(&mut self, priority: EndpointCallPriority, message_id: u64) {
        match priority {
            EndpointCallPriority::Ordinary => self.pending_messages.push_back(message_id),
            EndpointCallPriority::System => self.pending_system_messages.push_back(message_id),
        }
    }

    pub(super) fn next_pending(&self) -> Option<(EndpointQueueLane, u64)> {
        let deliver_system = !self.pending_system_messages.is_empty()
            && (self.pending_messages.is_empty()
                || self.consecutive_system_deliveries < MAX_CONSECUTIVE_PRIORITY_ENDPOINT_CALLS);
        if deliver_system {
            self.pending_system_messages
                .front()
                .copied()
                .map(|message_id| (EndpointQueueLane::System, message_id))
        } else {
            self.pending_messages
                .front()
                .copied()
                .map(|message_id| (EndpointQueueLane::Ordinary, message_id))
        }
    }

    pub(super) fn consume_pending(&mut self, lane: EndpointQueueLane, message_id: u64) {
        let removed = match lane {
            EndpointQueueLane::Ordinary => {
                self.consecutive_system_deliveries = 0;
                self.pending_messages.pop_front()
            }
            EndpointQueueLane::System => {
                self.consecutive_system_deliveries = self
                    .consecutive_system_deliveries
                    .saturating_add(1)
                    .min(MAX_CONSECUTIVE_PRIORITY_ENDPOINT_CALLS);
                self.pending_system_messages.pop_front()
            }
        };
        assert_eq!(
            removed,
            Some(message_id),
            "endpoint priority lane changed before committed receive"
        );
    }
}
