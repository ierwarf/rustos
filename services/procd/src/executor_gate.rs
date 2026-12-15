//! Executor-count gate of procd's SLOW executor pool (`main.rs` `pool`).
//!
//! - **Owner:** `pool` in `main.rs` includes this file; stacks, thread spawn and
//!   the exit asm stay there. The file holds only the Dekker pairing between a
//!   producer that queued a job and an executor that wants to retire, so the
//!   ring-proof lane (`procd_executor_gate`) can run it unmodified under Loom
//!   and Shuttle.
//! - **Invariant (no stranded job):** if an executor's `retire_if_idle` returns
//!   `true` (it left the count and saw an empty queue), every producer whose job
//!   was queued before that observation either sees the departure in
//!   [`ExecutorGate::ensure`] and spawns a replacement, or the retiring executor
//!   sees the job and stays. Both sides publish their write (job / departure),
//!   issue a SeqCst fence, then read the other's word.
//! - **Reservation:** `ensure` raises `live` with a CAS before spawning, so
//!   concurrent producers never start more than `need` executors; a failed spawn
//!   returns the reservation and fences, because a producer that read the
//!   transient reservation returned "staffed" and relies on the caller's
//!   refusal of unstarted jobs to see its job.

use core::sync::atomic::{fence, AtomicUsize, Ordering};

pub(crate) struct ExecutorGate {
    /// Executors that are running or reserved for spawn and have not retired.
    live: AtomicUsize,
}

impl ExecutorGate {
    pub(crate) const fn new() -> Self {
        Self { live: AtomicUsize::new(0) }
    }

    /// Executors that exist or are reserved.
    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// An executor's idle-exit decision. Returns `true` (and has already left
    /// the count) only when the queue is empty.
    ///
    /// Dekker pairing with [`ExecutorGate::ensure`]: the retiring executor
    /// publishes its departure and then re-reads the queue; a producer publishes
    /// the job and then reads the executor count. Both sides fence, so either the
    /// executor sees the new job and stays, or the producer sees the departure
    /// and spawns a replacement. A queued job is never stranded.
    pub(crate) fn retire_if_idle(&self, queued: impl Fn() -> usize) -> bool {
        if queued() != 0 {
            return false;
        }
        self.live.fetch_sub(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if queued() != 0 {
            self.live.fetch_add(1, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// Brings live executors up to `need()`. `spawn` starts one executor that
    /// has already been counted; it returns `false` when none can be started, and
    /// then the reservation is returned and `false` is reported so the caller can
    /// refuse jobs nobody will run.
    pub(crate) fn ensure(&self, need: impl Fn() -> usize, mut spawn: impl FnMut() -> bool) -> bool {
        // The caller queued its job before this call; the fence orders that
        // publication before the `live` read below.
        fence(Ordering::SeqCst);
        loop {
            let need = need();
            let live = self.live.load(Ordering::SeqCst);
            if live >= need {
                return true;
            }
            // Reserve the slot first so concurrent producers never spawn more
            // than `need`.
            if self
                .live
                .compare_exchange(live, live + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                continue;
            }
            if !spawn() {
                self.live.fetch_sub(1, Ordering::SeqCst);
                // The caller now refuses the queued jobs nobody will run. A
                // producer that queued a job and read the reservation above
                // returned without spawning, so this departure is the same
                // Dekker edge as `retire_if_idle`: without the fence the refusal
                // can read the queue before that job is visible.
                fence(Ordering::SeqCst);
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn ensure_reserves_up_to_need_and_returns_a_failed_reservation() {
        let gate = ExecutorGate::new();
        let spawned = Cell::new(0);
        assert!(gate.ensure(|| 2, || { spawned.set(spawned.get() + 1); true }));
        assert_eq!((gate.live(), spawned.get()), (2, 2));
        assert!(gate.ensure(|| 2, || unreachable!()));
        assert!(!gate.ensure(|| 3, || false));
        assert_eq!(gate.live(), 2, "a refused spawn returns its reservation");
    }

    #[test]
    fn retire_leaves_only_when_the_queue_stays_empty() {
        let gate = ExecutorGate::new();
        assert!(gate.ensure(|| 1, || true));
        assert!(!gate.retire_if_idle(|| 1));
        assert_eq!(gate.live(), 1);
        let calls = Cell::new(0);
        // A job that lands between the departure and the recheck keeps it.
        assert!(!gate.retire_if_idle(|| { calls.set(calls.get() + 1); usize::from(calls.get() == 2) }));
        assert_eq!(gate.live(), 1);
        assert!(gate.retire_if_idle(|| 0));
        assert_eq!(gate.live(), 0);
    }
}
