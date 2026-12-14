//! Serialized rerun protocol and pending-slot counters shared by netd's deferred waiters.
//!
//! - **Owner:** `local_poll` runs the passes; `blocking` reserves and releases the counters.
//! - **Boundary:** the latch and counters are caller-owned atomics and run
//!   under the Kani/loom/shuttle ring-proof lane (`formal/ring-proofs.tsv`).
//! - **Lifecycle:** a caller either claims an idle latch or posts a rerun for
//!   the current owner. The owner releases only if no rerun is pending.
//! - **Concurrency:** election, rerun and release use one atomic word. No
//!   store/load cross-check between separate flags or global SC is needed.
//! - **Failure:** a refused reservation changes nothing; a release past zero is a
//!   defect caught by `debug_assert!` and never wraps.
//! - **Forbidden:** a pass concurrent with itself, a returned call whose request no
//!   pass observes, a counter above its limit.
//! - **Evidence:** `lane_r3` proofs `r3-pass-*` and `r3-pending-*` in
//!   `formal/ring-proofs.d/r3.tsv`, plus `hardening_tests`.

use core::sync::atomic::{AtomicUsize, Ordering};

const RUNNING: usize = 1;
const RERUN: usize = 2;

pub(crate) struct SerializedPass(AtomicUsize);

impl SerializedPass {
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// Runs a pass after each publication, but never overlaps two passes.
    pub(crate) fn run(&self, mut pass: impl FnMut()) {
        let mut word = self.0.load(Ordering::Relaxed);
        loop {
            let next = if word == 0 { RUNNING } else { RUNNING | RERUN };
            // ORDERING: the RMW releases the caller's state publication and
            // acquires the prior owner's release on a successful election.
            match self.0.compare_exchange(word, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) if word == 0 => break,
                Ok(_) => return,
                Err(current) => word = current,
            }
        }
        loop {
            pass();
            // ORDERING: release only RUNNING. A racing request either writes
            // RERUN into this ownership (CAS fails) or elects a new owner.
            if self.0.compare_exchange(RUNNING, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return;
            }
            // ORDERING: acquire every published rerun before evaluating the
            // next pass. A request after this RMW remains pending for later.
            self.0.fetch_and(RUNNING, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

/// The counter covers reserved, queued and detached work. Callers may skip
/// empty work only with a separate publication/enrolment handshake.
pub(crate) fn has_pending_slots(counter: &AtomicUsize) -> bool {
    counter.load(Ordering::Acquire) != 0
}

pub(crate) fn reserve_pending_slot(counter: &AtomicUsize, limit: usize) -> bool {
    // ORDERING: admission produces a slot reservation; reply completion and
    // error cleanup consume it by releasing the counter, so AcqRel prevents
    // two concurrent admissions from exceeding the shared bound.
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
            if pending >= limit {
                return None;
            }
            Some(pending + 1)
        })
        .is_ok()
}

pub(crate) fn release_pending_slot(counter: &AtomicUsize) {
    // ORDERING: completion produces an available slot; a later admission
    // consumes that availability with an acquire failure-order load, so this
    // AcqRel decrement publishes the release before reuse.
    let released = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
        pending.checked_sub(1)
    });
    debug_assert!(released.is_ok(), "pending request counter underflow");
}
