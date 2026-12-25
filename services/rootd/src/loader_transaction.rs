//! Rootd keeps the receiver and all supervisor state on its original thread.
//! One reusable worker owns only copied loader arguments. The private mailbox,
//! not the coalescing endpoint notification, is the result authority.
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

pub(super) type LoaderResult = Result<u64, i64>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot<J> {
    Idle,
    Queued(J),
    Running,
    Complete(LoaderResult),
}

pub(super) struct Mailbox<J>(Mutex<Slot<J>>);
impl<J: Copy> Mailbox<J> {
    pub(super) const fn new() -> Self {
        Self(Mutex::new(Slot::Idle))
    }

    pub(super) fn submit(&self, job: J) -> Result<(), i64> {
        let mut slot = self.0.lock();
        if !matches!(*slot, Slot::Idle) {
            return Err(16); // EBUSY, no work admitted.
        }
        *slot = Slot::Queued(job);
        Ok(())
    }

    pub(super) fn take_job(&self) -> Option<J> {
        let mut slot = self.0.lock();
        match *slot {
            Slot::Queued(job) => {
                *slot = Slot::Running;
                Some(job)
            }
            _ => None,
        }
    }

    pub(super) fn complete(&self, result: LoaderResult) -> bool {
        let mut slot = self.0.lock();
        if !matches!(*slot, Slot::Running) {
            return false;
        }
        *slot = Slot::Complete(result);
        true
    }

    pub(super) fn take_result(&self) -> Option<LoaderResult> {
        let mut slot = self.0.lock();
        match *slot {
            Slot::Complete(result) => {
                *slot = Slot::Idle;
                Some(result)
            }
            _ => None,
        }
    }
}

/// Initiate once, then continue serving callbacks until the exact slot has a
/// result. Spurious wakeups and request traffic never stand in for completion.
pub(super) fn run(
    start: impl FnOnce() -> Result<(), i64>,
    mut take_result: impl FnMut() -> Option<LoaderResult>,
    mut serve: impl FnMut(),
) -> LoaderResult {
    start()?;
    loop {
        if let Some(result) = take_result() {
            return result;
        }
        serve();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, sync::mpsc, thread, time::{Duration, Instant}};

    #[test]
    fn earlier_spawn_vfs_authorization_can_complete_before_realm_configuration() {
        let (lookup, requests) = mpsc::channel();
        let (approve, approved) = mpsc::channel();
        let (publish, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            lookup.send("vfsd").unwrap();
            approved.recv_timeout(Duration::from_secs(1)).unwrap();
            publish.send(Ok(41)).unwrap();
        });
        let serviced = Cell::new(false);
        let end = Instant::now() + Duration::from_secs(1);
        assert_eq!(run(|| Ok(()), || {
            result.try_recv().ok().or_else(|| (Instant::now() >= end).then_some(Err(110)))
        }, || {
            // The supervisor, not the worker doing the loader call, serves
            // the lookup that lets the earlier spawn finish.
            if !serviced.replace(true) {
                assert_eq!(requests.recv_timeout(Duration::from_secs(1)).unwrap(), "vfsd");
                approve.send(()).unwrap();
            } else {
                thread::yield_now();
            }
        }), Ok(41));
        worker.join().unwrap();
    }

    #[test]
    fn failed_start_never_serves_and_terminal_failure_is_propagated() {
        assert_eq!(run(|| Err(11), || panic!("result before start"), || panic!("serve before start")), Err(11));
        let served = Cell::new(false);
        assert_eq!(run(|| Ok(()), || served.get().then_some(Err(13)), || served.set(true)), Err(13));
        assert!(served.get());
    }

    #[test]
    fn mailbox_has_one_job_and_one_terminal_result_per_submission() {
        let mailbox = Mailbox::new();
        assert_eq!(mailbox.take_result(), None);
        assert!(!mailbox.complete(Ok(99)));
        assert_eq!(mailbox.submit(7), Ok(()));
        assert_eq!(mailbox.submit(8), Err(16));
        assert!(!mailbox.complete(Ok(99)));
        assert_eq!(mailbox.take_job(), Some(7));
        assert_eq!(mailbox.take_job(), None);
        assert_eq!(mailbox.submit(8), Err(16));
        assert!(mailbox.complete(Err(13)));
        assert!(!mailbox.complete(Ok(99)));
        assert_eq!(mailbox.submit(8), Err(16));
        assert_eq!(mailbox.take_result(), Some(Err(13)));
        assert_eq!(mailbox.take_result(), None);
        assert_eq!(mailbox.submit(8), Ok(()));
        assert!(!mailbox.complete(Ok(99)));
        assert_eq!(mailbox.take_job(), Some(8));
    }
}
