//! Shared arm/recheck protocol for the netd stream ring.
//!
//! An armed word is a notification request, not readiness or wait-set custody.
//! Both peers must run the full barrier after publishing either an arm or a
//! cursor/terminal flag and before sampling the other peer's word. Otherwise
//! the waiter can miss the cursor while the producer misses the arm.

use core::sync::atomic::{AtomicU32, Ordering, fence};

#[inline]
pub fn arm<const N: usize>(arms: [Option<&AtomicU32>; N]) {
    for arm in arms.into_iter().flatten() {
        arm.store(1, Ordering::Release);
    }
    publication_barrier();
}

#[inline]
pub fn publication_barrier() {
    fence(Ordering::SeqCst);
}

/// Claim one notification after publishing progress and running the barrier.
#[inline]
pub fn take(arm: &AtomicU32) -> bool {
    arm.load(Ordering::Acquire) == 1 && arm.swap(0, Ordering::AcqRel) == 1
}

/// Any advance can make a full ring writable. An already-armed observer must
/// not depend on more network progress to reach an unrelated batching limit.
#[inline]
pub fn notify_tx_space(arm: &AtomicU32, moved: usize, closed: bool) -> bool {
    (moved != 0 || closed) && take(arm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_byte_of_space_wakes_the_armed_writer_without_another_packet() {
        let wait = AtomicU32::new(0);
        assert!(!notify_tx_space(&wait, 1, false));
        arm([Some(&wait)]);
        assert!(!notify_tx_space(&wait, 0, false));
        assert!(notify_tx_space(&wait, 1, false));
        assert!(!notify_tx_space(&wait, 1, false));
        arm([Some(&wait)]);
        assert!(notify_tx_space(&wait, 0, true));
    }
}
