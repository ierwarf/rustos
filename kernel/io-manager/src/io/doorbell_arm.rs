//! Armed-doorbell handshake on the network transport, shared with the Linux relay.
//!
//! - **Owner:** the producer owns the cursor; the consumer owns publication
//!   of the arm before its final ring recheck.
//! - **Lifecycle:** the consumer calls [`publish_wait_arm`] before rechecking
//!   the ring; after publishing the cursor the producer calls
//!   [`take_arm_after_producer_publish`] to decide whether to ring.
//! - **Concurrency:** both sides use a SeqCst fence between publish and
//!   recheck. At least one side observes the other in the common fence
//!   order. The Acquire pre-check avoids a locked swap while the consumer
//!   has not armed.
//! - **Failure:** any arm value other than 1 is ignored, never trusted.
//! - **Forbidden:** relying on an x86 locked RMW instead of the fence pair.
//! - **Evidence:** `formal/ring-proofs.d/ipc.tsv` (`ipc-doorbell-*`).

use core::sync::atomic::{AtomicU32, Ordering, fence};

pub(super) fn publish_wait_arm(arm: &AtomicU32) {
    // ORDERING: the consumer's half of the fence pair, before the cursor read.
    arm.store(1, Ordering::Release);
    fence(Ordering::SeqCst);
}

pub(super) fn take_arm_after_producer_publish(arm: &AtomicU32) -> bool {
    // ORDERING: the producer's half of the fence pair, after cursor publish.
    // Do not issue a locked RMW to the aperture while the consumer is active.
    fence(Ordering::SeqCst);
    // ORDERING: Acquire pre-check; AcqRel swap claims the arm exactly once.
    arm.load(Ordering::Acquire) == 1 && arm.swap(0, Ordering::AcqRel) == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doorbell_consumes_one_arm_only_and_never_trusts_invalid_values() {
        let arm = AtomicU32::new(0);
        assert!(!take_arm_after_producer_publish(&arm));
        arm.store(2, Ordering::Release);
        assert!(!take_arm_after_producer_publish(&arm));
        publish_wait_arm(&arm);
        assert!(take_arm_after_producer_publish(&arm));
        assert!(!take_arm_after_producer_publish(&arm));
    }
}
