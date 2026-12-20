//! Bounded hand-off of a deferred reply from the receive owner to lane workers.
//!
//! - **Owner:** the vfsd binary owns the worker threads and their stacks
//!   (`lane_threads.rs`) and the job types; this module owns only the slot
//!   state machine, so it runs on the host (the binary target has
//!   `test = false`) and under the ring-proof lane unmodified.
//! - **Contract:** the receive owner admits a request, performs every
//!   in-memory publication the request implies, then moves the exact one-shot
//!   reply capability and the work that remains (media I/O whose latency is
//!   unbounded) into a free slot and returns to its receive loop. A worker
//!   completes the work and sends the sole terminal reply. Admission order, not
//!   completion order, is the ordering the caller observes: work that must be
//!   ordered after an earlier request was already published before that
//!   request's own reply.
//! - **Concurrency:** one submitter (the receive owner) reserves and publishes
//!   through [`SnapshotWorkerAdmission`]; any worker claims a READY slot. A
//!   claimed slot stays occupied until its [`Claim`] is dropped, so at most
//!   `WORKERS` slots are in flight and the rest queue. The wake word is a hint,
//!   never job ownership.
//! - **Failure:** a saturated lane returns the job to the submitter
//!   ([`Err`]), which then serves it on its own thread. That is a slower but
//!   equally correct path, never a dropped or early-acknowledged request. A
//!   worker that finds its caller gone still releases the slot; the reply
//!   outcome is the worker's to classify.
//! - **Forbidden:** replying early to hide latency, a second terminal reply,
//!   reading a job without a successful claim, holding the storage gate across
//!   a lane's media work.
//! - **Evidence:** the host tests below and the vfsd fsync cross-namespace
//!   probe (`tools/bench/vfs-fsync-tail.md`).

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::AtomicU32;

use crate::snapshot_signal::{SnapshotWorkerAdmission, SnapshotWorkerSignal};

struct LaneSlot<J, S> {
    admission: SnapshotWorkerAdmission,
    job: UnsafeCell<MaybeUninit<J>>,
    scratch: UnsafeCell<MaybeUninit<S>>,
}

impl<J, S> LaneSlot<J, S> {
    const fn new() -> Self {
        Self {
            admission: SnapshotWorkerAdmission::new(),
            job: UnsafeCell::new(MaybeUninit::uninit()),
            scratch: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
}

/// `SLOTS` jobs may be admitted at once; `S` is per-slot scratch (for example a
/// reply buffer too large for a worker stack) that exists only while the slot
/// is claimed.
pub struct ReplyLane<J, S, const SLOTS: usize> {
    signal: SnapshotWorkerSignal,
    slots: [LaneSlot<J, S>; SLOTS],
}

// SAFETY: a slot's admission state is the sole publication authority. The
// submitter writes `job` only between a successful `try_reserve` and
// `publish_ready` (Release); one worker moves it out only after a successful
// `try_claim` (Acquire); `scratch` is touched only by that claimant until its
// `Claim` drops and releases the slot. `J` and `S` cross threads by value.
unsafe impl<J: Send, S: Send, const SLOTS: usize> Sync for ReplyLane<J, S, SLOTS> {}

/// Exclusive custody of one admitted job and its slot scratch. The slot returns
/// to the submitter when this is dropped, including on unwinding.
pub struct Claim<'a, J, S> {
    slot: &'a LaneSlot<J, S>,
    /// The moved-out job. Its reply capability is the worker's to complete.
    pub job: J,
}

impl<J, S> Claim<'_, J, S> {
    /// The slot's scratch memory, uninitialised on entry to each claim.
    pub fn scratch(&mut self) -> &mut MaybeUninit<S> {
        // SAFETY: this claim owns the BUSY slot, and `&mut self` makes the
        // returned borrow unique.
        unsafe { &mut *self.slot.scratch.get() }
    }
}

impl<J, S> Drop for Claim<'_, J, S> {
    fn drop(&mut self) {
        self.slot.admission.release();
    }
}

impl<J, S, const SLOTS: usize> ReplyLane<J, S, SLOTS> {
    pub const fn new() -> Self {
        Self {
            signal: SnapshotWorkerSignal::new(),
            slots: [const { LaneSlot::new() }; SLOTS],
        }
    }

    /// Admits `job`. On success the returned word must be woken (one waiter);
    /// on saturation the job comes back unchanged.
    pub fn submit(&self, job: J) -> Result<&AtomicU32, J> {
        for slot in &self.slots {
            if slot.admission.try_reserve() {
                // SAFETY: the successful reservation owns the slot's job write.
                unsafe { (*slot.job.get()).write(job) };
                slot.admission.publish_ready();
                return Ok(self.signal.publish());
            }
        }
        Err(job)
    }

    /// Claims one admitted job if any is READY.
    pub fn claim(&self) -> Option<Claim<'_, J, S>> {
        self.slots.iter().find_map(|slot| {
            if !slot.admission.try_claim() {
                return None;
            }
            // SAFETY: the successful claim moves the initialised job once.
            let job = unsafe { (*slot.job.get()).assume_init_read() };
            Some(Claim { slot, job })
        })
    }

    /// Claims a job, or parks on the wake word when none is READY. The
    /// observation precedes the scan, so a submission racing the scan makes
    /// `wait` return at once (see [`SnapshotWorkerSignal`]).
    pub fn claim_or_wait(
        &self,
        wait: impl FnOnce(&AtomicU32, u32),
    ) -> Option<Claim<'_, J, S>> {
        self.signal.claim_or_wait(|| self.claim(), wait)
    }
}

impl<J, S, const SLOTS: usize> Default for ReplyLane<J, S, SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::vec::Vec;

    type Lane = ReplyLane<usize, (), 3>;

    #[test]
    fn an_admitted_job_is_claimed_exactly_once_and_holds_its_slot() {
        let lane = Lane::new();
        assert!(lane.submit(7).is_ok());
        let claim = lane.claim().expect("ready job");
        assert_eq!(claim.job, 7);
        assert!(lane.claim().is_none(), "a claimed job is not claimable again");
        // The claimed slot stays occupied: two more fit, a third is refused.
        assert!(lane.submit(8).is_ok());
        assert!(lane.submit(9).is_ok());
        assert_eq!(lane.submit(10).err(), Some(10), "saturation returns the job");
        drop(claim);
        assert!(lane.submit(10).is_ok(), "completion frees the slot");
    }

    #[test]
    fn a_dropped_claim_releases_its_slot_even_when_the_caller_is_gone() {
        let lane = Lane::new();
        for job in 0..3 {
            assert!(lane.submit(job).is_ok());
        }
        assert!(lane.submit(3).is_err());
        let gone = lane.claim().unwrap();
        // The worker found a retired reply capability: nothing to deliver, but
        // the slot must still come back.
        drop(gone);
        assert!(lane.submit(3).is_ok());
    }

    #[test]
    fn a_job_that_never_ran_is_not_dropped_by_a_refused_submit() {
        let lane: ReplyLane<std::sync::Arc<()>, (), 1> = ReplyLane::new();
        let marker = Arc::new(());
        assert!(lane.submit(marker.clone()).is_ok());
        let refused = lane.submit(marker.clone()).err().expect("lane is full");
        assert_eq!(Arc::strong_count(&marker), 3, "the refused job is handed back, not leaked or dropped");
        drop(refused);
        drop(lane.claim().unwrap());
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[test]
    fn scratch_is_private_to_the_claim() {
        let lane: ReplyLane<u8, [u8; 4], 2> = ReplyLane::new();
        assert!(lane.submit(1).is_ok());
        assert!(lane.submit(2).is_ok());
        let mut a = lane.claim().unwrap();
        let mut b = lane.claim().unwrap();
        a.scratch().write([1; 4]);
        b.scratch().write([2; 4]);
        // SAFETY: both were just written.
        unsafe {
            assert_eq!(a.scratch().assume_init_ref(), &[1; 4]);
            assert_eq!(b.scratch().assume_init_ref(), &[2; 4]);
        }
    }

    /// The scenario the lane exists for: while a worker is parked inside slow
    /// media work, the submitter keeps admitting and finishing other requests,
    /// and the slow request's reply is sent only after its work completed.
    #[test]
    fn a_slow_job_does_not_stall_the_submitter_and_replies_after_its_work() {
        struct Job {
            id: usize,
            slow: bool,
        }
        let lane: Arc<ReplyLane<Job, (), 4>> = Arc::new(ReplyLane::new());
        let release_slow = Arc::new(AtomicBool::new(false));
        let work_done = Arc::new(AtomicBool::new(false));
        let (replies, replied) = mpsc::channel::<(usize, bool)>();
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (lane, release, done, stop) =
                (lane.clone(), release_slow.clone(), work_done.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let Some(claim) = lane.claim_or_wait(|word, seen| {
                        if word.load(Ordering::Acquire) == seen {
                            std::thread::yield_now();
                        }
                    }) else {
                        continue;
                    };
                    if claim.job.slow {
                        while !release.load(Ordering::Acquire) {
                            std::thread::yield_now();
                        }
                        done.store(true, Ordering::Release);
                    }
                    // The reply carries whether the slow work had completed.
                    let _ = replies.send((claim.job.id, done.load(Ordering::Acquire)));
                }
            })
        };
        // One slow request is admitted first. The worker takes it and blocks.
        assert!(lane.submit(Job { id: 0, slow: true }).is_ok());
        // Unrelated requests are answered by the submitter itself while it is
        // parked: nothing here waits for the slow job.
        let unrelated = (1..=5).map(|id| id * 10).sum::<usize>();
        assert_eq!(unrelated, 150);
        assert!(!work_done.load(Ordering::Acquire));
        assert!(
            replied.try_recv().is_err(),
            "no reply may be sent before the slow work completed"
        );
        release_slow.store(true, Ordering::Release);
        let (id, completed_before_reply) = replied.recv().expect("terminal reply");
        assert_eq!((id, completed_before_reply), (0, true));
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
    }

    #[test]
    fn concurrent_submitters_and_workers_never_duplicate_or_lose_a_job() {
        const JOBS: usize = 20_000;
        let lane: Arc<ReplyLane<usize, (), 8>> = Arc::new(ReplyLane::new());
        let done = Arc::new(AtomicUsize::new(0));
        let sum = Arc::new(AtomicUsize::new(0));
        let workers: Vec<_> = (0..3)
            .map(|_| {
                let (lane, done, sum) = (lane.clone(), done.clone(), sum.clone());
                std::thread::spawn(move || {
                    while done.load(Ordering::Acquire) < JOBS {
                        match lane.claim() {
                            Some(claim) => {
                                sum.fetch_add(claim.job, Ordering::Relaxed);
                                done.fetch_add(1, Ordering::AcqRel);
                            }
                            None => std::thread::yield_now(),
                        }
                    }
                })
            })
            .collect();
        for job in 1..=JOBS {
            let mut pending = job;
            while let Err(back) = lane.submit(pending) {
                pending = back;
                std::thread::yield_now();
            }
        }
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(done.load(Ordering::Acquire), JOBS);
        assert_eq!(sum.load(Ordering::Relaxed), JOBS * (JOBS + 1) / 2);
    }
}
