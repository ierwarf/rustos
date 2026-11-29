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
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rustos_user_abi::syscall::{IpcRecvWithSenderArgs, SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED};
use rustos_user_abi::timeouts::COMPLETION_WAIT_BACKSTOP_MS;

/// Concurrent waiters per process. Beyond it a waiter uses its own delay.
const SLOTS: usize = 32;
const ALL: u32 = u32::MAX;

static BUSY: AtomicU32 = AtomicU32::new(0);
static ENDPOINT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// Services already allowed to notify the slot's endpoint (bit per service id).
static ALLOWED: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

/// Claims the lowest free slot of `busy`, or `None` when every slot is taken.
fn claim_slot(busy: &AtomicU32) -> Option<usize> {
    let mut seen = busy.load(Ordering::Relaxed);
    loop {
        let free = !seen & ALL;
        if free == 0 {
            return None;
        }
        let bit = free & free.wrapping_neg();
        // ORDERING: Acquire pairs with the Release in `release_slot`, so the
        // previous holder's endpoint/grant stores are visible to the new one.
        match busy.compare_exchange_weak(seen, seen | bit, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return Some(bit.trailing_zeros() as usize),
            Err(now) => seen = now,
        }
    }
}

fn release_slot(busy: &AtomicU32, slot: usize) {
    // ORDERING: Release publishes this holder's endpoint/grant stores.
    busy.fetch_and(!(1u32 << slot), Ordering::Release);
}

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
        let bit = 1u64 << notifier_service;
        let allowed = ALLOWED[slot].load(Ordering::Relaxed);
        if allowed & bit == 0 {
            if ipc::allow_notify_service(endpoint, notifier_service) < 0 {
                return None;
            }
            // BUSY grants exclusive access to this slot until Drop; the
            // release/acquire handoff publishes the updated grant mask.
            ALLOWED[slot].store(allowed | bit, Ordering::Relaxed);
        }
        Some(waiter)
    }

    /// The endpoint a provider is asked to notify.
    pub fn endpoint(&self) -> u64 {
        ENDPOINT[self.slot].load(Ordering::Relaxed)
    }

    /// Parks until the provider notifies or `max_ms` elapses, whichever is
    /// first, and says which. The caller re-reads the result either way.
    pub fn wait_ms(&self, max_ms: u64) -> WaitEnd {
        let max_ms = max_ms.max(1);
        let started = crate::syscall::monotonic_nanos();
        let mut request = [0u8; 8];
        let mut reply_cap = 0u64;
        let mut sender_pid = 0u64;
        let mut sender_tid = 0u64;
        let args = IpcRecvWithSenderArgs {
            endpoint: self.endpoint(),
            request_ptr: request.as_mut_ptr() as u64,
            request_capacity: request.len() as u64,
            reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
            sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
            sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
        };
        // SAFETY: the request buffer and three output words are live and
        // disjoint for the synchronous call. The result is deliberately
        // ignored: notified, expired and interrupted waits all re-poll.
        let _ = unsafe {
            crate::syscall::syscall2(
                SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                (&args as *const IpcRecvWithSenderArgs) as u64,
                max_ms,
            )
        };
        let elapsed = crate::syscall::monotonic_nanos().saturating_sub(started);
        if elapsed >= max_ms.saturating_mul(1_000_000) {
            WaitEnd::Expired
        } else {
            WaitEnd::Notified
        }
    }
}

impl Drop for CompletionWait {
    fn drop(&mut self) {
        release_slot(&BUSY, self.slot);
    }
}

/// How a [`CompletionWait::wait_ms`] ended. `Notified` also covers an
/// interrupted wait and a stale latch; both only cost one extra read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitEnd {
    Notified,
    Expired,
}

/// Paces a "wait for the provider, then re-read" loop.
///
/// - **Owner:** the loop that owns the request. One pacer per request, never
///   shared across threads.
/// - **Event-driven mode:** the loop parks on the provider's notification and
///   re-reads only after it, so a settled system sends no empty reads. The park
///   is bounded by [`COMPLETION_WAIT_BACKSTOP_MS`]; a legitimately long job
///   simply reaches the backstop, re-reads once, and parks again.
/// - **Lost-wake detection:** a wait that ran the whole backstop and whose very
///   next read finds the work already finished means the provider's
///   notification never arrived ([`CompletionPacer::observe`]). That costs the
///   request at most one backstop. After [`MISSED_WAKE_LIMIT`] such misses in
///   this process, new pacers start degraded: the loop re-reads on its own fixed
///   delay, as it did before the wake existed, and says so once.
/// - **Degraded mode:** also entered when no wait endpoint could be borrowed or
///   granted. It is slower, never wrong: every result is read through the
///   request path.
pub struct CompletionPacer {
    wait: Option<CompletionWait>,
    notifier_service: u64,
    /// The last wait ran to the full backstop with nothing notified.
    backstop_reached: bool,
}

/// Lost wakes tolerated before pacers stop trusting the notification.
const MISSED_WAKE_LIMIT: u32 = 3;
static MISSED_WAKES: AtomicU32 = AtomicU32::new(0);

impl CompletionPacer {
    pub fn new(notifier_service: u64) -> Self {
        let trusted = MISSED_WAKES.load(Ordering::Relaxed) < MISSED_WAKE_LIMIT;
        Self {
            wait: if trusted { CompletionWait::acquire(notifier_service) } else { None },
            notifier_service,
            backstop_reached: false,
        }
    }

    /// The endpoint to hand the provider; zero when degraded or unavailable.
    pub fn endpoint(&self) -> u64 {
        self.wait.as_ref().map_or(0, CompletionWait::endpoint)
    }

    /// Whether the loop should park for a notification before each read.
    pub fn event_driven(&self) -> bool {
        self.wait.is_some()
    }

    /// Parks for the provider's notification, at most `remaining_ms` (the
    /// request's own deadline) and at most the backstop.
    pub fn wait_event(&mut self, remaining_ms: u64) {
        let Some(wait) = &self.wait else { return };
        let limit = remaining_ms.min(COMPLETION_WAIT_BACKSTOP_MS);
        self.backstop_reached =
            wait.wait_ms(limit) == WaitEnd::Expired && limit == COMPLETION_WAIT_BACKSTOP_MS;
    }

    /// Reports what the read after a wait found. `finished` is whether the
    /// provider's work had already ended.
    pub fn observe(&mut self, finished: bool) {
        let missed = core::mem::take(&mut self.backstop_reached) && finished;
        if !missed {
            return;
        }
        let total = MISSED_WAKES.fetch_add(1, Ordering::Relaxed) + 1;
        ipc::debug_line(&alloc::format!(
            "svc-runtime: completion wake missed service={} count={total}{}",
            self.notifier_service,
            if total >= MISSED_WAKE_LIMIT { "; new waits poll on their fixed cadence" } else { "" }
        ));
        self.wait = None;
    }

    /// The fixed-cadence delay used when the pacer is not event-driven.
    pub fn sleep_poll(&self, delay_ms: u64) {
        // timing(backoff): fixed re-read delay used only when no wait endpoint is available or lost wakes were observed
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

    fn pacer(backstop_reached: bool) -> CompletionPacer {
        CompletionPacer { wait: None, notifier_service: 2, backstop_reached }
    }

    #[test]
    fn only_a_full_backstop_followed_by_finished_work_counts_as_a_lost_wake() {
        let base = MISSED_WAKES.load(Ordering::Relaxed);
        pacer(false).observe(true); // woke or returned early: the wake worked
        pacer(true).observe(false); // a long job reached the backstop legitimately
        assert_eq!(MISSED_WAKES.load(Ordering::Relaxed), base);
        let mut lost = pacer(true);
        lost.observe(true);
        assert_eq!(MISSED_WAKES.load(Ordering::Relaxed), base + 1);
        lost.observe(true);
        assert_eq!(MISSED_WAKES.load(Ordering::Relaxed), base + 1, "the flag is consumed once");
    }

    #[test]
    fn a_pacer_without_a_wait_endpoint_polls_and_hands_out_no_endpoint() {
        let p = pacer(false);
        assert!(!p.event_driven());
        assert_eq!(p.endpoint(), 0);
    }
}
