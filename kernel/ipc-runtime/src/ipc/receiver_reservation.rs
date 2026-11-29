//! Claim on one parked receiver while its sender wakes it.
//!
//! - **Owner:** IPC runtime owns the receiver list; the scheduler owns whether
//!   a wake is accepted.
//! - **Lifecycle:** Enqueue claims the first unclaimed waiter entry for the
//!   reply it published and returns a [`ReceiverReservation`]. The sender
//!   wakes the receiver, then `commit`s (the wake reached it) or `abort`s (it
//!   did not). Dropping a reservation aborts it.
//! - **Concurrency:** The entry never leaves the list while claimed, so a
//!   refused wake cannot strand a receiver outside the list; other senders
//!   skip a claimed entry. Settlement matches the claim token, so a receiver
//!   that already re-registered keeps its fresh entry.
//! - **Failure:** An aborted claim whose receiver no longer waits on this
//!   endpoint removes the stale entry; otherwise the entry is released for the
//!   next sender or the scheduler's retry of the refused wake.
//! - **Forbidden:** No pop of a receiver before its wake is delivered.
//! - **Evidence:** `receiver_waiter_tests`; the endpoint wake history ring.

use super::{ENDPOINTS, KernelEndpointHandle};

/// A claimed receiver, or the endpoint owner task that has no waiter entry.
#[derive(Debug)]
#[must_use = "a reservation must be committed or aborted after the wake"]
pub struct ReceiverReservation {
    endpoint: KernelEndpointHandle,
    task_id: u64,
    /// Zero for an owner fallback, which holds no list entry to settle.
    token: u64,
}

impl ReceiverReservation {
    pub(super) fn claimed(endpoint: KernelEndpointHandle, task_id: u64, token: u64) -> Self {
        debug_assert_ne!(token, 0);
        Self { endpoint, task_id, token }
    }

    pub(super) fn owner_fallback(endpoint: KernelEndpointHandle, task_id: u64) -> Self {
        Self { endpoint, task_id, token: 0 }
    }

    /// The task the sender must wake.
    pub fn task_id(&self) -> u64 {
        self.task_id
    }

    /// The wake reached the receiver: withdraw its entry. The receiver
    /// registers a fresh one on its next receive.
    pub fn commit(mut self) {
        self.settle(true);
    }

    /// The wake did not reach the receiver. `still_waiting` says whether it
    /// still holds a receive wait on this endpoint; if so the entry stays
    /// published, otherwise it is stale and is withdrawn.
    pub fn abort(mut self, still_waiting: bool) {
        self.settle(!still_waiting);
    }

    fn settle(&mut self, remove: bool) {
        let token = core::mem::take(&mut self.token);
        if token == 0 {
            return;
        }
        let task_id = self.task_id;
        let _ = ENDPOINTS.with_mut(self.endpoint.raw(), |object| {
            object.settle_reservation(task_id, token, remove)
        });
    }
}

impl Drop for ReceiverReservation {
    fn drop(&mut self) {
        self.settle(false);
    }
}

/// Tests compare enqueue results as a whole; two claims are equal when they
/// name the same receiver.
#[cfg(test)]
impl PartialEq for ReceiverReservation {
    fn eq(&self, other: &Self) -> bool {
        self.task_id == other.task_id
    }
}
