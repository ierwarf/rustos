//! Publish the permanent KUSER frame and its wall-clock bias as one result.
//! Allocation/initialization occur outside the claim; the winner has only
//! two stores to finish. The production caller masks IRQs across the claim.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const EMPTY: u64 = 0;
const INSTALLING: u64 = 1; // Not a page-aligned frame address.

pub(super) struct PagePublication {
    frame: AtomicU64,
    wall_bias: AtomicU64,
    writing: AtomicBool,
}

impl PagePublication {
    pub(super) const fn new() -> Self {
        Self {
            frame: AtomicU64::new(EMPTY),
            wall_bias: AtomicU64::new(0),
            writing: AtomicBool::new(false),
        }
    }

    pub(super) fn publish(&self, frame: u64, wall_bias: u64) -> bool {
        assert!(frame > INSTALLING);
        // ORDERING: install claim elects exactly one writer; it publishes only
        // after both the frame initialization and the bias store.
        if self.frame.compare_exchange(EMPTY, INSTALLING, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return false;
        }
        // ORDERING: sequenced before the Ready store, read through its Acquire edge.
        self.wall_bias.store(wall_bias, Ordering::Relaxed);
        self.frame.store(frame, Ordering::Release);
        true
    }

    pub(super) fn frame(&self) -> Option<u64> {
        // ORDERING: a frame address acquires its initialization and its bias.
        let frame = self.frame.load(Ordering::Acquire);
        (frame > INSTALLING).then_some(frame)
    }

    /// Run one update if no other updater owns the permanent ready page.
    /// The production caller masks local IRQs for the full closure.
    pub(super) fn try_refresh(&self, refresh: impl FnOnce(u64, u64)) -> bool {
        let Some(frame) = self.frame() else { return false; };
        // ORDERING: Acquire the previous updater's release before touching the page.
        if self.writing.swap(true, Ordering::Acquire) {
            return false;
        }
        refresh(frame, self.wall_bias());
        // ORDERING: publish all writes before another updater acquires the gate.
        self.writing.store(false, Ordering::Release);
        true
    }

    /// Call only after this thread installed or acquired the ready frame.
    pub(super) fn wall_bias(&self) -> u64 {
        // ORDERING: already synchronized through the frame publication.
        self.wall_bias.load(Ordering::Relaxed)
    }
}
