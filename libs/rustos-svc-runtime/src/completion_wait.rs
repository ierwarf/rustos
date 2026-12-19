//! A bounded wait that a provider can end early.
//!
//! - **Owner:** this process. A waiter borrows one pooled private endpoint for
//!   the span of one wait; nothing else ever receives on it or calls it.
//! - **Boundary:** the endpoint carries no data. The provider completes its
//!   work and publishes the result *first*, then notifies the endpoint; the
//!   waiter re-reads the result through its normal request path, never from the
//!   notification.
//! - **Lifecycle:** a notification is a latched bit, so one that lands before
//!   the waiter parks still ends the next wait immediately. A latch left over
//!   from an earlier use of the slot costs one extra poll, never a missed one.
//! - **Failure:** no free slot, a failed endpoint create or a refused grant
//!   degrades to the caller's own fixed delay ([`CompletionWait::acquire`]
//!   returns `None`), so a lost wake costs at most the delay it already paid.
//!
//! Why a pool and not one endpoint: the latch is per endpoint and a bounded
//! receive consumes it, so two threads parked on one endpoint would let one
//! notification wake only one of them. One endpoint per concurrent waiter keeps
//! each wake addressed to the thread that asked for it.

use crate::ipc;
use crate::slot_pool::{claim_slot, release_slot};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rustos_user_abi::timeouts::COMPLETION_WAIT_BACKSTOP_MS;

/// Concurrent waiters per process. Beyond it a waiter uses its own delay.
const SLOTS: usize = 32;

static BUSY: AtomicU32 = AtomicU32::new(0);
static ENDPOINT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// Services already allowed to notify the slot's endpoint (bit per service id).
static ALLOWED: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

/// One borrowed wait endpoint. Dropping it returns the slot to the pool.
pub struct CompletionWait {
    slot: usize,
}

impl CompletionWait {
    /// Borrows a wait endpoint that `notifier_service`'s owner may notify.
    /// `None` means the caller keeps its own fixed delay.
    pub fn acquire(notifier_service: u64) -> Option<Self> {
        if notifier_service >= 64 {
            return None;
        }
        let slot = claim_slot(&BUSY)?;
        let waiter = Self { slot };
        let mut endpoint = ENDPOINT[slot].load(Ordering::Relaxed);
        if endpoint == 0 {
            let created = ipc::endpoint_create();
            if created <= 0 {
                return None;
            }
            endpoint = created as u64;
            ENDPOINT[slot].store(endpoint, Ordering::Relaxed);
        }
        waiter.allow_notifier(notifier_service).then_some(waiter)
    }

    /// Allows a fallback producer to notify the same private wait endpoint.
    /// Grants persist in the pool; notification conveys no result or authority.
    fn allow_notifier(&self, notifier_service: u64) -> bool {
        if notifier_service >= 64 { return false; }
        let slot = self.slot;
        let endpoint = self.endpoint();
        let bit = 1u64 << notifier_service;
        let allowed = ALLOWED[slot].load(Ordering::Relaxed);
        if allowed & bit == 0 {
            if ipc::allow_notify_service(endpoint, notifier_service) < 0 {
                return false;
            }
            // BUSY grants exclusive access to this slot until Drop; the
            // release/acquire handoff publishes the updated grant mask.
            ALLOWED[slot].store(allowed | bit, Ordering::Relaxed);
        }
        true
    }

    /// The endpoint a provider is asked to notify.
    pub fn endpoint(&self) -> u64 {
        ENDPOINT[self.slot].load(Ordering::Relaxed)
    }

    /// Returns to the caller on a notification or when the budget is spent.
    /// Neither result is authoritative; the caller must read the provider.
    pub fn wait_ms(&self, max_ms: u64) {
        ipc::park_on_notify(self.endpoint(), max_ms.max(1));
    }
}

impl Drop for CompletionWait {
    fn drop(&mut self) {
        release_slot(&BUSY, self.slot);
    }
}

/// Paces a "wait for the provider, then re-read" loop.
///
/// - **Owner:** the loop that owns the request. One pacer per request, never
///   shared across threads.
/// - **Event-driven mode:** the loop parks on the provider's notification and
///   re-reads only after it, so a settled system sends no empty reads. The park
///   is bounded by [`COMPLETION_WAIT_BACKSTOP_MS`]; a legitimately long job
///   simply reaches the backstop, re-reads once, and parks again.
/// - **Backstop:** a bounded receive does not establish why it ended. A
///   provider may also publish after the park expires but before the next
///   read. Neither observation may disable notifications for later requests.
/// - **Fallback:** only failure to borrow an endpoint or obtain its grant
///   stops this request from parking. All responses still use the result RPC.
pub struct CompletionPacer {
    wait: Option<CompletionWait>,
}

impl CompletionPacer {
    pub fn new(notifier_service: u64) -> Self {
        Self { wait: CompletionWait::acquire(notifier_service) }
    }

    /// Tries to also authorize a fallback producer. A refused extra grant does
    /// not discard the first; callers can select their compatible wake path.
    pub fn allow_fallback_notifier(&self, service: u64) -> bool {
        self.wait.as_ref().is_some_and(|wait| wait.allow_notifier(service))
    }

    /// The endpoint to hand the provider; zero when unavailable.
    pub fn endpoint(&self) -> u64 {
        self.wait.as_ref().map_or(0, CompletionWait::endpoint)
    }

    /// Whether the loop should park for a notification before each read.
    pub fn event_driven(&self) -> bool {
        self.wait.is_some()
    }

    /// Parks for the provider's notification, at most `remaining_ms` (the
    /// request's own deadline) and at most the backstop.
    pub fn wait_event(&self, remaining_ms: u64) {
        let Some(wait) = &self.wait else { return };
        if remaining_ms != 0 {
            wait.wait_ms(remaining_ms.min(COMPLETION_WAIT_BACKSTOP_MS));
        }
    }

    /// The fixed-cadence delay used when the pacer is not event-driven.
    pub fn sleep_poll(&self, delay_ms: u64) {
        // timing(backoff): fixed re-read delay used only when no wait endpoint is available
        crate::syscall::sleep_millis(delay_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_claimed_lowest_first_and_exhaust() {
        let busy = AtomicU32::new(0);
        let claimed: alloc::vec::Vec<usize> = (0..SLOTS).map(|_| claim_slot(&busy).unwrap()).collect();
        assert_eq!(claimed, (0..SLOTS).collect::<alloc::vec::Vec<_>>());
        assert_eq!(claim_slot(&busy), None, "a full pool refuses instead of sharing");
    }

    #[test]
    fn dropping_a_wait_returns_its_slot_to_the_pool() {
        // Without the Drop impl every request leaked a slot and the pool
        // silently degraded to the fixed cadence after SLOTS requests.
        for _ in 0..(SLOTS * 3) {
            let slot = claim_slot(&BUSY).expect("a slot must be free again after each drop");
            drop(CompletionWait { slot });
        }
        assert_eq!(BUSY.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_released_slot_is_the_next_one_claimed() {
        let busy = AtomicU32::new(0);
        let (a, b) = (claim_slot(&busy).unwrap(), claim_slot(&busy).unwrap());
        release_slot(&busy, a);
        assert_eq!(claim_slot(&busy), Some(a));
        assert_ne!(a, b);
        assert_eq!(busy.load(Ordering::Relaxed).count_ones(), 2);
    }

    #[test]
    fn a_pacer_without_a_wait_endpoint_polls_and_hands_out_no_endpoint() {
        let p = CompletionPacer { wait: None };
        assert!(!p.event_driven());
        assert_eq!(p.endpoint(), 0);
    }
}
