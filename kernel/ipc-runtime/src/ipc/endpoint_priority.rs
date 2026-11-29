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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct EndpointReceiverWaiter {
    pub(super) task_id: u64,
    pub(super) request_capacity: usize,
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
    pub(super) notified: bool,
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
            pending_messages,
            pending_system_messages,
            consecutive_system_deliveries: 0,
            waiting_receivers,
            fast_reply: None,
            kmem: None,
            queue_full_hits: 0,
            notified: false,
            history: WakeHistory::default(),
        }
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

    // A published fast call temporarily owns the waiter's queue slot so that
    // rollback can restore it without allocating or exceeding the bound.
    pub(super) fn waiter_capacity_available(&self) -> bool {
        self.waiting_receivers.len() + usize::from(self.fast_reply.is_some())
            < super::MAX_ENDPOINT_WAITERS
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
