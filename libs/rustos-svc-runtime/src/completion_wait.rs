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
        if ALLOWED[slot].load(Ordering::Relaxed) & bit == 0 {
            if ipc::allow_notify_service(endpoint, notifier_service) < 0 {
                return None;
            }
            ALLOWED[slot].fetch_or(bit, Ordering::Relaxed);
        }
        Some(waiter)
    }

    /// The endpoint a provider is asked to notify.
    pub fn endpoint(&self) -> u64 {
        ENDPOINT[self.slot].load(Ordering::Relaxed)
    }

    /// Parks until the provider notifies or `max_ms` elapses, whichever is
    /// first. Returns either way: the caller re-reads the result.
    pub fn wait_ms(&self, max_ms: u64) {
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
                max_ms.max(1),
            )
        };
    }
}

impl Drop for CompletionWait {
    fn drop(&mut self) {
        release_slot(&BUSY, self.slot);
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
    fn a_released_slot_is_the_next_one_claimed() {
        let busy = AtomicU32::new(0);
        let (a, b) = (claim_slot(&busy).unwrap(), claim_slot(&busy).unwrap());
        release_slot(&busy, a);
        assert_eq!(claim_slot(&busy), Some(a));
        assert_ne!(a, b);
        assert_eq!(busy.load(Ordering::Relaxed).count_ones(), 2);
    }
}
