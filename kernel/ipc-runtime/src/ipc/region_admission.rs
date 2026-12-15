//! Lock-free admission counters and the object reference count of shared
//! regions.
//!
//! `RegionAdmission` bounds the number of live regions and their total bytes
//! with two independent CAS counters; a reservation is all-or-nothing and a
//! release returns exactly what a reservation took. `RegionRefs` is the live
//! reference count of one region object: a retain never resurrects a count
//! that reached zero and exactly one release observes the final drop.
//!
//! Extracted from `mod.rs` so the real code runs in the ring-proof lane
//! (`formal/ring-proofs.d/compat_region_admission.tsv`).
use core::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct RegionAdmission {
    objects: AtomicUsize,
    bytes: AtomicUsize,
}

impl RegionAdmission {
    pub(super) const fn new() -> Self {
        Self {
            objects: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
        }
    }

    /// Reserves one object slot and `byte_len` bytes against the caps, or
    /// neither. The counters only bound admission; the object itself is
    /// published later by the slab insert under its lock.
    pub(super) fn reserve(&self, max_objects: usize, max_bytes: usize, byte_len: usize) -> bool {
        if self
            .objects
            // ORDERING: AcqRel CAS-loop reserves one object slot against the hard cap.
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |admitted| {
                if admitted >= max_objects {
                    return None;
                }
                Some(admitted + 1)
            })
            .is_err()
        {
            return false;
        }
        if self
            .bytes
            // ORDERING: AcqRel CAS-loop reserves the byte budget against the global cap.
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |admitted| {
                admitted.checked_add(byte_len).filter(|bytes| *bytes <= max_bytes)
            })
            .is_err()
        {
            // ORDERING: AcqRel rollback of the object-slot reservation taken above.
            self.objects.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    /// Returns one reservation made by [`Self::reserve`] (also the rollback
    /// when a later per-process quota refuses the region).
    pub(super) fn release(&self, byte_len: usize) {
        // ORDERING: AcqRel decrement returns this region's byte budget; the
        // previous value is only checked for underflow.
        let previous_bytes = self.bytes.fetch_sub(byte_len, Ordering::AcqRel);
        assert!(
            previous_bytes >= byte_len,
            "shared-region admission byte count underflow"
        );
        // ORDERING: AcqRel decrement returns the object slot; checked for
        // underflow only, the freed capacity carries no other published state.
        let previous = self.objects.fetch_sub(1, Ordering::AcqRel);
        assert!(previous != 0, "shared-region admission count underflow");
    }

    /// Test isolation: forget every admission.
    #[cfg(test)]
    pub(super) fn reset(&self) {
        self.objects.store(0, Ordering::Release);
        self.bytes.store(0, Ordering::Release);
    }

    /// `(objects, bytes)` currently admitted.
    #[cfg(test)]
    pub(super) fn snapshot(&self) -> (usize, usize) {
        (
            self.objects.load(Ordering::Acquire),
            self.bytes.load(Ordering::Acquire),
        )
    }
}

pub(super) struct RegionRefs(AtomicUsize);

impl RegionRefs {
    pub(super) const fn new(initial: usize) -> Self {
        Self(AtomicUsize::new(initial))
    }

    /// Takes one more reference unless the count is zero (retired) or full.
    pub(super) fn try_retain(&self) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |references| {
                (references != 0)
                    .then(|| references.checked_add(1))
                    .flatten()
            })
            .is_ok()
    }

    /// Drops one reference; `true` for exactly the release that reached zero.
    pub(super) fn release(&self) -> bool {
        // ORDERING: every retain/release runs inside `SHARED_REGIONS.with`, i.e. under
        // the IpcRegion slab lock, and the last-reference teardown re-takes that lock in
        // `remove`; the lock already orders all holders' accesses before the reclaim.
        // Release is kept so the count stays correct if used outside the lock.
        let previous = self.0.fetch_sub(1, Ordering::Release);
        assert!(previous != 0, "shared-region reference underflow");
        previous == 1
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_is_all_or_nothing_and_release_restores_it() {
        let admission = RegionAdmission::new();
        assert!(admission.reserve(2, 100, 60));
        assert_eq!(admission.snapshot(), (1, 60));
        // Bytes refuse: the object slot taken first must be rolled back.
        assert!(!admission.reserve(2, 100, 41));
        assert_eq!(admission.snapshot(), (1, 60));
        // Overflowing byte length is refused, not wrapped.
        assert!(!admission.reserve(2, usize::MAX, usize::MAX));
        assert_eq!(admission.snapshot(), (1, 60));
        assert!(admission.reserve(2, 100, 40));
        assert!(!admission.reserve(2, 100, 0), "object cap");
        assert_eq!(admission.snapshot(), (2, 100));
        admission.release(40);
        admission.release(60);
        assert_eq!(admission.snapshot(), (0, 0));
    }

    #[test]
    fn retained_region_never_resurrects_after_the_final_release() {
        let refs = RegionRefs::new(1);
        assert!(refs.try_retain());
        assert!(!refs.release());
        assert!(refs.release(), "the last holder observes the final drop");
        assert!(!refs.try_retain(), "a retired object is never resurrected");
        assert_eq!(refs.count(), 0);
        let full = RegionRefs::new(usize::MAX);
        assert!(!full.try_retain(), "saturated count is refused, not wrapped");
    }
}
