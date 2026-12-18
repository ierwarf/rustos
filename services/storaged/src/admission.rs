//! Bounded admission for the single storaged IPC endpoint.
//!
//! The kernel may bind a fast reply to the exact receiver task. Device work
//! and its terminal reply therefore stay on that task; they are not detached
//! into a different thread. Read and mutation permits bound all such media
//! waiters below the receiver count, leaving a receiver for INFO, readiness
//! enrolment and stage registration even when the DVM is stalled.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

pub(super) const READ_LIMIT: usize = 4;
const MUTATION_LIMIT: usize = 2; // one executing and one waiting with a deadline
pub(super) const RECEIVE_THREADS: usize = READ_LIMIT + MUTATION_LIMIT + 1;

pub(super) struct Admission {
    readers: AtomicUsize,
    mutation: Mutex<Mutation>,
    progress: Condvar,
}

#[derive(Default)]
struct Mutation {
    running: bool,
    queued: bool,
}

impl Admission {
    pub(super) const fn new() -> Self {
        Self {
            readers: AtomicUsize::new(0),
            mutation: Mutex::new(Mutation {
                running: false,
                queued: false,
            }),
            progress: Condvar::new(),
        }
    }

    /// Never block the receiver on read admission. On overload a caller sees a
    /// valid, zero-payload not-accepted reply, and no device operation starts.
    pub(super) fn try_read(&self) -> Result<ReadTurn<'_>, i32> {
        let result = self.readers.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < READ_LIMIT).then_some(count + 1)
        });
        result.map(|_| ReadTurn(self)).map_err(|_| libc::EAGAIN)
    }

    /// A bulk/flush request with a wire deadline may wait behind exactly one
    /// mutation. No new caller can overtake its reservation. Legacy requests
    /// without a wire deadline are admitted only if the lane is idle: their
    /// reply could otherwise expire while they wait and still mutate media.
    pub(super) fn mutation(
        &self,
        deadline: Option<Instant>,
    ) -> Result<MutationTurn<'_>, i32> {
        let mut state = self.mutation.lock().map_err(|_| libc::EIO)?;
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(libc::ETIMEDOUT);
        }
        if !state.running && !state.queued {
            state.running = true;
            return Ok(MutationTurn { gate: self, waited: false });
        }
        let Some(deadline) = deadline else {
            return Err(libc::EAGAIN);
        };
        if state.queued {
            return Err(libc::EAGAIN);
        }
        state.queued = true;
        loop {
            let now = Instant::now();
            if now >= deadline {
                state.queued = false;
                return Err(libc::ETIMEDOUT);
            }
            if !state.running {
                state.queued = false;
                state.running = true;
                return Ok(MutationTurn { gate: self, waited: true });
            }
            let (state_after_wait, _) = self.progress.wait_timeout(state, deadline - now)
                .map_err(|_| libc::EIO)?;
            state = state_after_wait;
        }
    }
}

pub(super) struct ReadTurn<'a>(&'a Admission);

impl Drop for ReadTurn<'_> {
    fn drop(&mut self) {
        let previous = self.0.readers.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous != 0);
    }
}

pub(super) struct MutationTurn<'a> {
    gate: &'a Admission,
    pub(super) waited: bool,
}

impl Drop for MutationTurn<'_> {
    fn drop(&mut self) {
        // If the lock is poisoned, the next request must fail closed rather
        // than admit against an unknown turn; still wake a waiting receiver.
        if let Ok(mut state) = self.gate.mutation.lock() {
            state.running = false;
        }
        self.gate.progress.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    fn end() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn bulk_saturation_leaves_a_receiver_and_does_not_share_read_permits_with_mutation() {
        let admission = Admission::new();
        let reads: Vec<_> = (0..READ_LIMIT).map(|_| admission.try_read().unwrap()).collect();
        assert!(matches!(admission.try_read(), Err(libc::EAGAIN)));
        let write = admission.mutation(None).unwrap();
        assert!(matches!(admission.mutation(None), Err(libc::EAGAIN)));
        assert_eq!(RECEIVE_THREADS - reads.len() - MUTATION_LIMIT, 1);
        drop(write);
        let _next_write = admission.mutation(None).unwrap();
        drop(reads);
        assert!(admission.try_read().is_ok());
    }

    #[test]
    fn held_flush_waits_behind_write_and_cannot_be_overtaken() {
        let admission = Admission::new();
        let write = admission.mutation(None).unwrap();
        let (entered, entered_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        thread::scope(|scope| {
            let gate = &admission;
            scope.spawn(move || {
                let _flush = gate.mutation(Some(end())).unwrap();
                entered.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            let expiry = end();
            while !admission.mutation.lock().unwrap().queued {
                assert!(Instant::now() < expiry);
                thread::yield_now();
            }
            assert!(entered_rx.try_recv().is_err());
            assert!(matches!(admission.mutation(Some(end())), Err(libc::EAGAIN)));
            drop(write);
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(admission.mutation(None), Err(libc::EAGAIN)));
            release.send(()).unwrap();
        });
        assert!(admission.mutation(None).is_ok());
    }

    #[test]
    fn expired_queued_mutation_releases_its_turn_without_execution() {
        let admission = Admission::new();
        let write = admission.mutation(None).unwrap();
        thread::scope(|scope| {
            let queued = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_millis(4);
                assert!(matches!(admission.mutation(Some(deadline)), Err(libc::ETIMEDOUT)));
            });
            queued.join().unwrap();
        });
        assert!(!admission.mutation.lock().unwrap().queued);
        drop(write);
        assert!(admission.mutation(None).is_ok());
    }
}
