//! Bounded admission for the single storaged IPC endpoint.
//!
//! The kernel may bind a fast reply to the exact receiver task. Device work
//! and its terminal reply therefore stay on that task; they are not detached
//! into a different thread. Read and mutation permits bound all such media
//! waiters below the receiver count, leaving a receiver for INFO, readiness
//! enrolment and stage registration even when the DVM is stalled.

use crate::block::MAX_DISKS;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

pub(super) const READ_LIMIT: usize = 4;
// Room for two disks each executing a write with a flush queued. This is
// one endpoint-wide budget, not a reservation multiplied by the disk count.
const MUTATION_LIMIT: usize = 4;
pub(super) const RECEIVE_THREADS: usize = READ_LIMIT + MUTATION_LIMIT + 1;

pub(super) struct Admission {
    readers: AtomicUsize,
    // The signed DVM disk index identifies a whole controller-backed disk.
    // Partitions, stages, generations and LBA ranges never create new lanes.
    // Only admission takes this lock; all disks still share one DVM ring.
    mutations: Mutex<[Mutation; MAX_DISKS as usize]>,
    progress: [Condvar; MAX_DISKS as usize],
}

struct Mutation {
    running: bool,
    // Remains set between release and wake to prevent overtaking.
    queued: bool,
}

impl Admission {
    pub(super) const fn new() -> Self {
        Self {
            readers: AtomicUsize::new(0),
            mutations: Mutex::new(
                [const {
                    Mutation {
                        running: false,
                        queued: false,
                    }
                }; MAX_DISKS as usize],
            ),
            progress: [const { Condvar::new() }; MAX_DISKS as usize],
        }
    }

    /// Never block the receiver on read admission. On overload a caller sees a
    /// valid, zero-payload not-accepted reply, and no device operation starts.
    pub(super) fn try_read(&self) -> Result<ReadTurn<'_>, i32> {
        let result = self
            .readers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < READ_LIMIT).then_some(count + 1)
            });
        result.map(|_| ReadTurn(self)).map_err(|_| libc::EAGAIN)
    }

    /// A bulk/flush request with a wire deadline may wait behind exactly one
    /// mutation on its disk. Legacy requests without a wire deadline cannot
    /// queue: their reply could expire while waiting and still mutate media.
    pub(super) fn mutation(
        &self,
        disk: u32,
        deadline: Option<Instant>,
    ) -> Result<MutationTurn<'_>, i32> {
        let index = disk as usize;
        let progress = self.progress.get(index).ok_or(libc::ENODEV)?;
        let mut lanes = self.mutations.lock().map_err(|_| libc::EIO)?;
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(libc::ETIMEDOUT);
        }
        // Count reservations too, including one woken but not yet running.
        let occupied: usize = lanes
            .iter()
            .map(|lane| usize::from(lane.running) + usize::from(lane.queued))
            .sum();
        if occupied >= MUTATION_LIMIT || lanes[index].queued {
            return Err(libc::EAGAIN);
        }
        if !lanes[index].running {
            lanes[index].running = true;
            return Ok(MutationTurn {
                gate: self,
                index,
                waited: false,
            });
        }
        let deadline = deadline.ok_or(libc::EAGAIN)?;
        lanes[index].queued = true;
        loop {
            let now = Instant::now();
            if now >= deadline {
                lanes[index].queued = false;
                return Err(libc::ETIMEDOUT);
            }
            if !lanes[index].running {
                lanes[index].queued = false;
                lanes[index].running = true;
                return Ok(MutationTurn {
                    gate: self,
                    index,
                    waited: true,
                });
            }
            (lanes, _) = progress
                .wait_timeout(lanes, deadline - now)
                .map_err(|_| libc::EIO)?;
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
    index: usize,
    pub(super) waited: bool,
}

impl Drop for MutationTurn<'_> {
    fn drop(&mut self) {
        // If the lock is poisoned, the next request must fail closed rather
        // than admit against an unknown turn; still wake a waiting receiver.
        if let Ok(mut lanes) = self.gate.mutations.lock() {
            lanes[self.index].running = false;
        }
        self.gate.progress[self.index].notify_one();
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

    fn wait_until_queued(gate: &Admission, disk: usize) {
        let expiry = end();
        while !gate.mutations.lock().unwrap()[disk].queued {
            assert!(Instant::now() < expiry);
            thread::yield_now();
        }
    }

    #[test]
    fn bulk_saturation_leaves_a_receiver_and_does_not_share_read_permits_with_mutation() {
        let admission = Admission::new();
        let reads: Vec<_> = (0..READ_LIMIT)
            .map(|_| admission.try_read().unwrap())
            .collect();
        assert!(matches!(admission.try_read(), Err(libc::EAGAIN)));
        let writes: Vec<_> = (0..MUTATION_LIMIT as u32)
            .map(|disk| admission.mutation(disk, None).unwrap())
            .collect();
        assert!(matches!(
            admission.mutation(MAX_DISKS - 1, None),
            Err(libc::EAGAIN)
        ));
        assert!(matches!(
            admission.mutation(0, Some(end())),
            Err(libc::EAGAIN)
        ));
        assert_eq!(RECEIVE_THREADS - reads.len() - writes.len(), 1);
        drop(writes);
        let _next_write = admission.mutation(MAX_DISKS - 1, None).unwrap();
        assert!(matches!(
            admission.mutation(MAX_DISKS, None),
            Err(libc::ENODEV)
        ));
        drop(reads);
        assert!(admission.try_read().is_ok());
    }

    #[test]
    fn held_flush_waits_behind_write_and_cannot_be_overtaken() {
        let admission = Admission::new();
        let write = admission.mutation(1, None).unwrap();
        let (entered, entered_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        thread::scope(|scope| {
            let gate = &admission;
            scope.spawn(move || {
                let flush = gate.mutation(1, Some(end())).unwrap();
                assert!(flush.waited);
                entered.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            wait_until_queued(&admission, 1);
            assert!(entered_rx.try_recv().is_err());
            assert!(matches!(
                admission.mutation(1, Some(end())),
                Err(libc::EAGAIN)
            ));
            assert!(matches!(admission.mutation(1, None), Err(libc::EAGAIN)));
            let independent = admission.mutation(0, None).unwrap();
            assert!(!independent.waited);
            drop(write);
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(admission.mutation(1, None), Err(libc::EAGAIN)));
            release.send(()).unwrap();
        });
        assert!(admission.mutation(1, None).is_ok());
    }

    #[test]
    fn two_queued_flushes_consume_global_budget_and_wake_only_on_their_disk() {
        let admission = Admission::new();
        let a = admission.mutation(0, None).unwrap();
        let b = admission.mutation(1, None).unwrap();
        thread::scope(|scope| {
            let first = scope.spawn(|| admission.mutation(0, Some(end())).unwrap());
            let second = scope.spawn(|| admission.mutation(1, Some(end())).unwrap());
            wait_until_queued(&admission, 0);
            wait_until_queued(&admission, 1);
            assert!(matches!(admission.mutation(2, None), Err(libc::EAGAIN)));
            drop(b);
            let flush = second.join().unwrap();
            assert!(!first.is_finished());
            let _other = admission.mutation(2, None).unwrap();
            assert!(matches!(admission.mutation(1, None), Err(libc::EAGAIN)));
            drop(flush);
            drop(a);
            assert!(first.join().unwrap().waited);
        });
    }

    #[test]
    fn expired_queued_mutation_releases_its_turn_without_execution() {
        let admission = Admission::new();
        let write = admission.mutation(0, None).unwrap();
        let _other = admission.mutation(1, None).unwrap();
        let deadline = Instant::now() + Duration::from_millis(4);
        assert!(matches!(
            admission.mutation(0, Some(deadline)),
            Err(libc::ETIMEDOUT)
        ));
        assert!(!admission.mutations.lock().unwrap()[0].queued);
        assert!(matches!(admission.mutation(1, None), Err(libc::EAGAIN)));
        let _third = admission.mutation(2, None).unwrap();
        let _fourth = admission.mutation(3, None).unwrap();
        drop(write);
        assert!(admission.mutation(0, None).is_ok());
    }
}
