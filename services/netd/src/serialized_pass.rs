//! Serialized rerun protocol and pending-slot counters shared by netd's deferred waiters.
//!
//! - **Owner:** `local_poll` runs the passes; `blocking` reserves and releases the counters.
//! - **Boundary:** the flags and counters are caller-owned atomics, so the protocol
//!   runs unmodified under the Kani/loom/shuttle ring-proof lane (`formal/ring-proofs.tsv`).
//! - **Lifecycle:** a request flag is set before every call; one runner at a time
//!   consumes it and repeats the pass until no request is outstanding.
//! - **Concurrency:** the request/running pair is a store-buffering (Dekker) shape:
//!   the requester stores `requested` then reads `running`; the runner stores
//!   `running = false` then reads `requested`. Acquire/Release alone lets both
//!   read the stale value, so every one of those four accesses is SeqCst.
//! - **Failure:** a refused reservation changes nothing; a release past zero is a
//!   defect caught by `debug_assert!` and never wraps.
//! - **Forbidden:** a pass concurrent with itself, a returned call whose request no
//!   pass observes, a counter above its limit.
//! - **Evidence:** `lane_r3` proofs `r3-pass-*` and `r3-pending-*` in
//!   `formal/ring-proofs.d/r3.tsv`, plus `hardening_tests`.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Runs `pass` at least once after every call, never concurrently with itself.
pub(crate) fn run_serialized_passes(requested: &AtomicBool, running: &AtomicBool, mut pass: impl FnMut()) {
    // ORDERING: SeqCst. The request flag publishes "state changed before this
    // call", and the CAS below is this caller's read of `running`; together with
    // the runner's `running` store and `requested` re-check they form a
    // store-buffering pair that needs the single total order (Acquire/Release
    // lets both sides miss each other and strand the request).
    requested.store(true, Ordering::SeqCst);
    loop {
        // ORDERING: SeqCst on success and failure: see the store above.
        if running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        // ORDERING: AcqRel consumes the requester's store and orders the pass after it.
        while requested.swap(false, Ordering::AcqRel) {
            pass();
        }
        // ORDERING: SeqCst: the store half of the runner's store-buffering pair.
        running.store(false, Ordering::SeqCst);
        // A request that raced with the release above found the pass running
        // and returned; take it over rather than strand it.
        // ORDERING: SeqCst: the load half of the pair; it must not read a value
        // older than a requester whose CAS saw `running == true`.
        if !requested.load(Ordering::SeqCst) {
            return;
        }
    }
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
