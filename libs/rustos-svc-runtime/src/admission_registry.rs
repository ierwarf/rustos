//! Lock-free write-once registration table for per-class admission occupancy.
//!
//! - **Owner:** `admission` owns the process-global `Registry<MAX_REGISTERED>`
//!   instance; this submodule holds only the lock-free slot table so the
//!   ring-proof lane runs it unmodified (`formal/ring-proofs.d/w3_svc_admission.tsv`).
//! - **Concurrency:** each slot transitions monotonically from null to a
//!   `&'static ClassLimit` pointer via `compare_exchange(..., AcqRel, Acquire)`.
//!   Scans stop on the first duplicate pointer or first null slot.
//! - **Evidence:** `w3-svc-admission-*` Loom/Shuttle proofs and
//!   `w3-svc-admission-register-publish` herd7 RC11 litmus pair.

use core::sync::atomic::{AtomicPtr, Ordering};

use crate::class_limit::{ClassLimit, Occupancy};

/// Write-once lock-free table of registered admission classes.
pub(crate) struct Registry<const N: usize> {
    slots: [AtomicPtr<ClassLimit>; N],
}

impl<const N: usize> Registry<N> {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { AtomicPtr::new(core::ptr::null_mut()) }; N],
        }
    }

    /// Registers `class` once. Duplicates and registrations past capacity `N`
    /// are ignored without blocking or overwriting existing entries.
    pub(crate) fn register(&self, class: &'static ClassLimit) {
        let pointer = core::ptr::from_ref(class).cast_mut();
        for slot in &self.slots {
            match slot.compare_exchange(
                core::ptr::null_mut(),
                pointer,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(existing) if existing == pointer => return,
                Err(_) => {}
            }
        }
    }

    /// Walks the contiguous registered prefix and invokes `emit` for each class
    /// whose high-water mark grew or whose refusal count doubled since the last
    /// report.
    pub(crate) fn report_changes(&self, emit: impl FnMut(Occupancy)) {
        let _ = self.report_changes_counted(emit);
    }

    /// Same as [`Self::report_changes`], returning the count of populated
    /// prefix slots visited.
    pub(crate) fn report_changes_counted(&self, mut emit: impl FnMut(Occupancy)) -> usize {
        let mut visited = 0usize;
        for slot in &self.slots {
            let pointer = slot.load(Ordering::Acquire);
            if pointer.is_null() {
                return visited;
            }
            visited += 1;
            // SAFETY: only `register` stores here and it takes `&'static`.
            let class = unsafe { &*pointer };
            let seen = class.occupancy();
            let grown = seen.high_water > class.reported_high_water.load(Ordering::Relaxed);
            let reported_refused = class.reported_refused.load(Ordering::Relaxed);
            let refused = if reported_refused == 0 {
                seen.refused > 0
            } else {
                seen.refused >= reported_refused.saturating_mul(2)
            };
            if grown || refused {
                class.reported_high_water.store(seen.high_water, Ordering::Relaxed);
                class.reported_refused.store(seen.refused, Ordering::Relaxed);
                emit(seen);
            }
        }
        visited
    }

    // TEST-HARNESS: observe slot identity after concurrent duplicate registrations.
    #[allow(dead_code)]
    pub(crate) fn slot_ptr(&self, index: usize) -> *mut ClassLimit {
        self.slots[index].load(Ordering::Acquire)
    }
}
