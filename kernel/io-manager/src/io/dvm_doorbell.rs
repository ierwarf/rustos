//! Dekker-style `doorbell_suppressed` handshake shared by DVM GPU RPC and block rings.
//!
//! - **Owner:** the polling peer owns its `*_DOORBELL_SUPPRESSED` word (`1` when
//!   actively polling, `0` before parking); the sending peer checks it after
//!   publishing its cursor with `Release` ordering.
//! - **Concurrency:** both sides execute a `SeqCst` fence between publication
//!   and the peer load, so at least one side observes the other in the common
//!   `SeqCst` fence order. Nested RustOS completion sleepers are serialized by
//!   their caller's `TrackedSpinLock<u32, _>`.
//! - **Failure:** only exact value `1` suppresses a doorbell; `0` or any
//!   malformed value rings fail-closed.
//! - **Evidence:** `formal/ring-proofs.d/dvm_doorbell.tsv`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

pub(super) const DOORBELL_ENABLED: u32 = 0;
pub(super) const DOORBELL_SUPPRESSED: u32 = 1;

/// Returns `true` when the sender must ring the peer's doorbell after having
/// published its record and `Release`-stored the producer cursor.
#[inline]
pub(super) fn should_ring_after_publish(suppressed: &AtomicU32) -> bool {
    // ORDERING: SeqCst matches the peer's store(1/0, Release) + SeqCst fence +
    // Acquire cursor recheck. Only exact value 1 suppresses the doorbell.
    fence(Ordering::SeqCst);
    suppressed.load(Ordering::Acquire) != DOORBELL_SUPPRESSED
}

/// Records one sleeping waiter under the caller's sleeper-count lock. On the
/// `0 -> 1` transition, re-enables peer completion doorbells, issues the
/// `SeqCst` half of the Dekker handshake, and bumps `irq_epoch` so callers such
/// as `epoll_wait` re-scan once if a completion landed while suppressed.
#[inline]
pub(super) fn enter_cmp_sleep(
    sleepers: &mut u32,
    suppressed: Option<&AtomicU32>,
    irq_epoch: &AtomicU64,
    overflow_msg: &'static str,
) {
    let prev = *sleepers;
    *sleepers = prev.checked_add(1).expect(overflow_msg);
    if prev == 0 {
        if let Some(word) = suppressed {
            word.store(DOORBELL_ENABLED, Ordering::Release);
        }
        // ORDERING: pairs with the peer's Release completion cursor store +
        // SeqCst fence + Acquire load of `CMP_DOORBELL_SUPPRESSED`.
        fence(Ordering::SeqCst);
        irq_epoch.fetch_add(1, Ordering::Release);
    }
}

/// Releases one sleeping waiter under the caller's sleeper-count lock. On the
/// `1 -> 0` transition, re-advertises suppression (`1`) so active polling
/// bursts avoid peer doorbells.
#[inline]
pub(super) fn exit_cmp_sleep(sleepers: &mut u32, suppressed: Option<&AtomicU32>) {
    let next = sleepers.saturating_sub(1);
    *sleepers = next;
    if next == 0 {
        if let Some(word) = suppressed {
            word.store(DOORBELL_SUPPRESSED, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_one_suppresses_doorbell() {
        let word = AtomicU32::new(DOORBELL_ENABLED);
        assert!(should_ring_after_publish(&word));
        word.store(DOORBELL_SUPPRESSED, Ordering::Release);
        assert!(!should_ring_after_publish(&word));
        for bogus in [2u32, 3, u32::MAX] {
            word.store(bogus, Ordering::Release);
            assert!(should_ring_after_publish(&word));
        }
    }

    #[test]
    fn nested_cmp_sleep_transitions_only_at_zero() {
        let mut sleepers = 0u32;
        let suppressed = AtomicU32::new(DOORBELL_SUPPRESSED);
        let epoch = AtomicU64::new(0);
        enter_cmp_sleep(&mut sleepers, Some(&suppressed), &epoch, "overflow");
        assert_eq!(sleepers, 1);
        assert_eq!(suppressed.load(Ordering::Acquire), DOORBELL_ENABLED);
        assert_eq!(epoch.load(Ordering::Acquire), 1);

        enter_cmp_sleep(&mut sleepers, Some(&suppressed), &epoch, "overflow");
        assert_eq!(sleepers, 2);
        assert_eq!(suppressed.load(Ordering::Acquire), DOORBELL_ENABLED);
        assert_eq!(epoch.load(Ordering::Acquire), 1);

        exit_cmp_sleep(&mut sleepers, Some(&suppressed));
        assert_eq!(sleepers, 1);
        assert_eq!(suppressed.load(Ordering::Acquire), DOORBELL_ENABLED);

        exit_cmp_sleep(&mut sleepers, Some(&suppressed));
        assert_eq!(sleepers, 0);
        assert_eq!(suppressed.load(Ordering::Acquire), DOORBELL_SUPPRESSED);
    }
}
