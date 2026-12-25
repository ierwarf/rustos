//! Core-only reader count of one stack-frame resource cell.
//!
//! The caller holds the resource leaf around registration and the claim check,
//! which is what excludes a claim from a reader that is still registering. The
//! count's own transitions are here, so the ring-proof lane retargets this code.
use core::sync::atomic::{AtomicU32, Ordering};

/// Registers one reader. Under the leaf this serializes with the claim check.
pub fn register(readers: &AtomicU32) -> bool {
    // ORDERING: AcqRel; registration and zero-reader admission share the leaf.
    readers.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_add(1)).is_ok()
}

/// Unregisters one reader. Release publishes every byte the reader observed
/// before a claim's Acquire read of zero can activate the frame.
pub fn unregister(readers: &AtomicU32) {
    // ORDERING: Release publishes the reader's observed bytes before the count drops.
    if readers
        .fetch_update(Ordering::Release, Ordering::Relaxed, |count| count.checked_sub(1))
        .is_err()
    {
        panic!("scheduler::stack_resources::frame_count: frame reader released twice");
    }
}

/// Whether exactly `allowed` readers are registered (a consuming claim may keep
/// only its own original reader).
pub fn quiet(readers: &AtomicU32, allowed: u32) -> bool {
    // ORDERING: Acquire pairs with the reader's Release in `unregister`.
    readers.load(Ordering::Acquire) == allowed
}

/// Observation of the registered count (native witnesses).
#[cfg(test)]
pub fn count(readers: &AtomicU32) -> u32 {
    // ORDERING: Acquire pairs with the reader's Release in `unregister`.
    readers.load(Ordering::Acquire)
}
