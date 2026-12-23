//! Off-loop execution of the launch half of a supervisor transaction.
//!
//! - **Owner:** The broker loop owns every byte of `BrokerState`; this module
//!   owns only the blocking service calls a launch makes.
//! - **Boundary:** The worker never sees `BrokerState`. Everything it needs is
//!   copied into the job, and everything it learns comes back as a message.
//! - **Lifecycle:** One launch per pool lane: submit, spawn, record,
//!   admit the session charge, activate, finish.
//! - **Concurrency:** The worker blocks on the loop's acknowledgement before it
//!   may activate a child, so the ordering the supervisor depends on is a
//!   property of the protocol rather than of who happens to run first.
//! - **Failure:** Every terminal path reports a `Finished` exactly once, so the
//!   loop can never be left holding a launch slot for a worker that has gone.
//!
//! # Why the launch does not run on the broker loop
//! That loop is the console's only receiver. It carries keystroke delivery, the
//! shell's parked reads, and the compositor's parked graph wait, and it visits
//! each of them once per pass. A launch performs four blocking service calls,
//! and running them inline made a pass take 149 ms - measured - during which
//! none of those console callers could be answered, however ready they were.
//!
//! Keeping a receiver always ready is the standing rule for a request broker:
//! QNX states it directly for resource managers, whose thread pool exists to
//! guarantee a thread stays RECEIVE-blocked, and the general remedy for
//! head-of-line blocking is to give long work its own worker rather than to
//! make short work wait behind it. This module is that worker.

use std::cell::Cell;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use crate::kvm_smp_qualification::KvmSmpQualificationContract;
use crate::wake::Wake;
use crate::LaunchEntry;

/// How long the worker will hold a spawned-but-unrecorded child while waiting
/// for the loop to acknowledge it.
///
/// # Why this has a bound at all
/// The child exists and is suspended. If the loop were to vanish between the
/// spawn and the record, an unbounded wait here would leave that child
/// suspended forever with nobody owning it. The budget is generous - the loop
/// answers within a pass under any healthy load - so expiring it is evidence of
/// a broker that has stopped, not of a busy one.
const RECORD_ACK_BUDGET: Duration =
    Duration::from_millis(rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS);

/// One launch, with everything the worker needs already copied out of
/// `BrokerState`.
pub(crate) struct LaunchJob {
    pub(crate) entry: LaunchEntry,
    pub(crate) qualification_contract: Option<KvmSmpQualificationContract>,
    pub(crate) session_handle: Option<u64>,
    pub(crate) is_ui_server: bool,
    pub(crate) deadline: Option<Instant>,
    pub(crate) deadline_ns: Option<u64>,
    pub(crate) report_started: bool,
}

/// What the worker tells the loop.
pub(crate) enum LaunchProgress {
    Started,
    /// The child exists and is start-suspended. The worker is now blocked
    /// waiting for the loop to record it; it cannot activate until then.
    Spawned {
        pid: i32,
        /// This reply belongs only to this child. The channel is never
        /// reused, so a late reply cannot authorize a later launch.
        record_ack: SyncSender<RecordAck>,
    },
    /// Terminal. `pid` is present whenever a child was created, so the loop
    /// knows whether it has a record to drop.
    Finished {
        pid: Option<i32>,
        result: Result<(), i32>,
    },
}

/// The loop's answer to `Spawned`.
#[derive(Debug)]
pub(crate) enum RecordAck {
    /// Recorded, including cancellation custody. The worker may charge the
    /// session and activate only after that admission succeeds.
    Recorded,
    /// Refused - this PID is not ours to activate or signal.
    Duplicate,
}

/// The blocking calls a launch makes, injected so the protocol can be tested
/// without a loader, a console, or ring0.
#[derive(Clone, Copy)]
pub(crate) struct LaunchCalls {
    pub(crate) spawn: fn(&LaunchEntry, u64, Option<u64>) -> Result<i32, i32>,
    pub(crate) charge_session: fn(u64, i32, Option<u64>) -> Result<(), i32>,
    pub(crate) report_lease: fn(&LaunchEntry, i32, Option<u64>) -> Result<(), i32>,
    pub(crate) bind_and_activate: fn(
        i32,
        Option<KvmSmpQualificationContract>,
        Option<u64>,
    ) -> Result<(), (&'static str, i32)>,
    pub(crate) await_endpoint: fn(i32, Option<u64>) -> Result<(), i32>,
    pub(crate) retire: fn(i32, &str),
}

/// Non-reused broker-local identity, independent of PID and RPC replay keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LaunchId(pub(crate) u64);

pub(crate) struct LaunchWorker {
    jobs: SyncSender<(LaunchId, LaunchJob)>,
    progress: Receiver<(LaunchId, LaunchProgress)>,
    /// If the worker exits, its progress channel closes. The supervisor
    /// must not confuse that terminal edge with a still-running job.
    disconnected: Cell<bool>,
}

impl LaunchWorker {
    #[cfg(test)]
    pub(crate) fn closed_for_test() -> Self {
        Self {
            jobs: mpsc::sync_channel(1).0,
            progress: mpsc::sync_channel(1).1,
            disconnected: Cell::new(false),
        }
    }

    /// Hand a launch to the worker. Refuses rather than blocks: the loop must
    /// never wait on the thread whose whole purpose is to wait for it.
    pub(crate) fn submit(&self, id: LaunchId, job: LaunchJob) -> Result<(), i32> {
        match self.jobs.try_send((id, job)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(libc::EBUSY),
            Err(TrySendError::Disconnected(_)) => {
                self.disconnected.set(true);
                Err(libc::EPIPE)
            }
        }
    }

    /// Take whatever the worker has said, without waiting. A closed result
    /// channel is a terminal worker failure, not an empty progress queue.
    pub(crate) fn poll(&self) -> Option<(LaunchId, LaunchProgress)> {
        match self.progress.try_recv() {
            Ok(progress) => Some(progress),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.disconnected.set(true);
                None
            }
        }
    }

    pub(crate) fn disconnected(&self) -> bool {
        self.disconnected.get()
    }
}

/// Where the worker reports. Production reports through a channel *and* wakes
/// the broker loop; tests report through a bare channel.
///
/// # Why the wake follows the send
/// The loop reads the channel, never the notification, so a result is published
/// before anything is signalled. A notification that raced ahead of its result
/// would send the loop back to sleep with the result unseen.
pub(crate) trait ProgressSink {
    fn send(&self, progress: LaunchProgress) -> Result<(), ()>;
}

impl ProgressSink for SyncSender<LaunchProgress> {
    fn send(&self, progress: LaunchProgress) -> Result<(), ()> {
        SyncSender::send(self, progress).map_err(|_| ())
    }
}

struct WakingProgress<'a> {
    id: LaunchId,
    sender: &'a SyncSender<(LaunchId, LaunchProgress)>,
    wake: &'a Wake,
}

impl ProgressSink for WakingProgress<'_> {
    fn send(&self, progress: LaunchProgress) -> Result<(), ()> {
        crate::progress_notify::publish_then_notify(
            || self.sender.send((self.id, progress)).map_err(|_| ()),
            || self.wake.notify(),
        )
    }
}

/// A missing lane is retried by the pool, never run inline by the broker.
pub(crate) fn start(calls: LaunchCalls) -> Option<LaunchWorker> {
    start_with(calls, crate::wake::handle())
}

pub(crate) fn start_with(calls: LaunchCalls, wake: Wake) -> Option<LaunchWorker> {
    // The pool keeps one job per lane through its terminal progress. Each
    // worker stays on the same thread through loader BEGIN/POLL and activation.
    let (job_sender, job_receiver) = mpsc::sync_channel(1);
    let (progress_sender, progress_receiver) = mpsc::sync_channel(2);
    let spawned = thread::Builder::new()
        .name(String::from("runtimed-launch"))
        .spawn(move || {
            while let Ok((id, job)) = job_receiver.recv() {
                let progress = WakingProgress { id, sender: &progress_sender, wake: &wake };
                let outcome = execute(&job, &progress, &calls);
                let _ = progress.send(outcome);
            }
        });
    if spawned.is_err() {
        return None;
    }
    Some(LaunchWorker {
        jobs: job_sender,
        progress: progress_receiver,
        disconnected: Cell::new(false),
    })
}

/// Run one launch, reporting the terminal outcome.
///
/// The shape mirrors the transaction this replaced exactly: create the child
/// suspended, have it recorded, then activate. What changed is only that the
/// record now happens on the other side of a message, which is what lets the
/// loop keep answering the console while this runs.
fn execute(
    job: &LaunchJob,
    progress: &impl ProgressSink,
    calls: &LaunchCalls,
) -> LaunchProgress {
    if job.deadline.is_some_and(|end| Instant::now() >= end) {
        return LaunchProgress::Finished {
            pid: None,
            result: Err(libc::ETIMEDOUT),
        };
    }
    if job.report_started && progress.send(LaunchProgress::Started).is_err() {
        return LaunchProgress::Finished {
            pid: None,
            result: Err(libc::EOWNERDEAD),
        };
    }
    let pid = match (calls.spawn)(&job.entry, job.session_handle.unwrap_or(0), job.deadline_ns) {
        Ok(pid) => pid,
        Err(errno) => {
            return LaunchProgress::Finished {
                pid: None,
                // The spawn boundary can fail after loaderd created a child;
                // its errno alone does not prove that no side effect occurred.
                // `EAGAIN` is the exception: loaderd only returns it from
                // admission (application budget, personality gate), before it
                // creates anything, so the refusal is definite and the caller
                // may submit the launch again once the budget frees up.
                result: Err(if job.report_started && errno != libc::EAGAIN {
                    libc::EOWNERDEAD
                } else {
                    errno
                }),
            };
        }
    };

    if job.deadline.is_some_and(|end| Instant::now() >= end) {
        (calls.retire)(pid, "rpc-deadline");
        return LaunchProgress::Finished {
            pid: Some(pid),
            result: Err(libc::ETIMEDOUT),
        };
    }
    if job.is_ui_server {
        if let Err(errno) = (calls.report_lease)(&job.entry, pid, job.deadline_ns) {
            (calls.retire)(pid, "rootd-lease-report");
            return LaunchProgress::Finished {
                pid: Some(pid),
                result: Err(errno),
            };
        }
    }

    // Nothing below may run until the loop owns this pid. A fresh channel
    // confines the acknowledgement to this launch even if the loop is late.
    let (record_ack, acks) = mpsc::sync_channel(1);
    if progress
        .send(LaunchProgress::Spawned { pid, record_ack })
        .is_err()
    {
        (calls.retire)(pid, "record-channel");
        return LaunchProgress::Finished {
            pid: Some(pid),
            result: Err(libc::EPIPE),
        };
    }
    let ack_budget = job
        .deadline
        .map(|end| end.saturating_duration_since(Instant::now()))
        .unwrap_or(RECORD_ACK_BUDGET)
        .min(RECORD_ACK_BUDGET);
    match acks.recv_timeout(ack_budget) {
        Ok(RecordAck::Recorded) => {}
        Ok(RecordAck::Duplicate) => {
            // RustOS PIDs are non-reused. A duplicate is not evidence of a
            // second child: killing by this PID would target the first owner.
            return LaunchProgress::Finished {
                pid: Some(pid),
                result: Err(libc::EOWNERDEAD),
            };
        }
        Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
            // The child is still suspended, but the loop may already have
            // recorded it. Retire it and return its exact pid so the loop can
            // remove that record even if its acknowledgement arrived late.
            (calls.retire)(pid, "record-ack");
            return LaunchProgress::Finished {
                pid: Some(pid),
                result: Err(libc::ETIMEDOUT),
            };
        }
    }

    if job.deadline.is_some_and(|end| Instant::now() >= end) {
        (calls.retire)(pid, "rpc-deadline");
        return LaunchProgress::Finished {
            pid: Some(pid),
            result: Err(libc::ETIMEDOUT),
        };
    }
    if let Some(token) = job.session_handle {
        // The loop already owns the suspended PID and the obligation to
        // release this token. Install the charge nonce before watch enrollment
        // so the reaper cannot request a refund ahead of the charge.
        if let Err(errno) = (calls.charge_session)(token, pid, job.deadline_ns) {
            (calls.retire)(pid, "session-admission");
            return LaunchProgress::Finished {
                pid: Some(pid),
                result: Err(errno),
            };
        }
    }
    if job.deadline.is_some_and(|end| Instant::now() >= end) {
        (calls.retire)(pid, "rpc-deadline");
        return LaunchProgress::Finished {
            pid: Some(pid),
            result: Err(libc::ETIMEDOUT),
        };
    }
    if let Err((stage, errno)) =
        (calls.bind_and_activate)(pid, job.qualification_contract, job.deadline_ns)
    {
        (calls.retire)(pid, stage);
        return LaunchProgress::Finished {
            pid: Some(pid),
            result: Err(if job.report_started {
                libc::EOWNERDEAD
            } else {
                errno
            }),
        };
    }
    if job.is_ui_server {
        if let Err(errno) = (calls.await_endpoint)(pid, job.deadline_ns) {
            (calls.retire)(pid, "endpoint-wait");
            return LaunchProgress::Finished {
                pid: Some(pid),
                result: Err(if job.report_started {
                    libc::EOWNERDEAD
                } else {
                    errno
                }),
            };
        }
    }
    LaunchProgress::Finished {
        pid: Some(pid),
        result: Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};

    static ORDER: AtomicI32 = AtomicI32::new(0);
    static ACTIVATED_AT: AtomicI32 = AtomicI32::new(-1);

    fn entry() -> LaunchEntry {
        LaunchEntry {
            package_id: String::from("pkg"),
            desktop_file_id: String::from("app.desktop"),
            display_name: String::from("App"),
            exec: String::from("app.elf"),
            runtime_deps: Vec::new(),
            restart: false,
            weight_micros: 100,
            logical_admin: false,
            console_hosted: false,
            args: Vec::new(),
            env: Vec::new(),
            application_request: runtime_control::ApplicationRequest::NONE,
            private_smp_qualification: None,
        }
    }

    fn calls() -> LaunchCalls {
        LaunchCalls {
            spawn: |_, _, _| Ok(41),
            charge_session: |_, _, _| Ok(()),
            report_lease: |_, _, _| Ok(()),
            bind_and_activate: |_, _, _| Ok(()),
            await_endpoint: |_, _| Ok(()),
            retire: |_, _| {},
        }
    }

    #[test]
    fn expired_rpc_job_never_spawns_a_child() {
        let mut calls = calls();
        calls.spawn = |_, _, _| panic!("expired job must not spawn");
        let (sender, _receiver) = mpsc::sync_channel(2);
        let job = LaunchJob {
            entry: entry(),
            qualification_contract: None,
            session_handle: None,
            is_ui_server: false,
            deadline: Some(Instant::now() - Duration::from_millis(1)),
            deadline_ns: Some(1),
            report_started: true,
        };
        assert!(matches!(
            execute(&job, &sender, &calls),
            LaunchProgress::Finished {
                pid: None,
                result: Err(libc::ETIMEDOUT)
            }
        ));
    }

    #[test]
    fn a_budget_refusal_is_definite_but_other_spawn_errors_stay_unknown() {
        for (errno, expected) in [
            (libc::EAGAIN, libc::EAGAIN),
            (libc::ENOMEM, libc::EOWNERDEAD),
            (libc::EIO, libc::EOWNERDEAD),
        ] {
            let mut calls = calls();
            calls.spawn = if errno == libc::EAGAIN {
                |_, _, _| Err(libc::EAGAIN)
            } else if errno == libc::ENOMEM {
                |_, _, _| Err(libc::ENOMEM)
            } else {
                |_, _, _| Err(libc::EIO)
            };
            let (sender, _receiver) = mpsc::sync_channel(2);
            let job = LaunchJob {
                entry: entry(),
                qualification_contract: None,
                session_handle: None,
                is_ui_server: false,
                deadline: None,
                deadline_ns: None,
                report_started: true,
            };
            let LaunchProgress::Finished { pid: None, result } = execute(&job, &sender, &calls) else {
                panic!("a refused spawn finishes without a pid");
            };
            assert_eq!(result, Err(expected), "spawn errno {errno}");
        }
    }

    /// A child may not become runnable before the loop has recorded it.
    ///
    /// This is the invariant the whole handshake exists for. Running the launch
    /// inline used to make it true by construction - the same thread did both
    /// steps in order - and moving the launch off the loop would quietly lose it
    /// if activation did not wait for the record. An app that becomes runnable
    /// before runtimed owns its pid is unsupervised: it can exit into a reaper
    /// that has never heard of it.
    #[test]
    fn a_child_is_never_activated_before_the_loop_has_recorded_it() {
        static CHARGED_AT: AtomicI32 = AtomicI32::new(-1);
        ORDER.store(0, Ordering::SeqCst);
        ACTIVATED_AT.store(-1, Ordering::SeqCst);
        CHARGED_AT.store(-1, Ordering::SeqCst);
        let mut calls = calls();
        calls.charge_session = |token, pid, _| {
            assert_eq!((token, pid), (88, 41));
            CHARGED_AT.store(ORDER.fetch_add(1, Ordering::SeqCst), Ordering::SeqCst);
            Ok(())
        };
        calls.bind_and_activate = |_, _, _| {
            ACTIVATED_AT.store(ORDER.fetch_add(1, Ordering::SeqCst), Ordering::SeqCst);
            Ok(())
        };
        let worker = super::start(calls).expect("worker starts");
        worker
            .submit(LaunchId(1), LaunchJob {
                entry: entry(),
                qualification_contract: None,
                session_handle: Some(88),
                is_ui_server: false,
                deadline: None,
                deadline_ns: None,
                report_started: false,
            })
            .expect("the first job is accepted");

        let spawned = wait_for_progress(&worker);
        let LaunchProgress::Spawned { pid, record_ack } = spawned else {
            panic!("the worker reports the child before activating it");
        };
        assert_eq!(pid, 41);
        assert_eq!(CHARGED_AT.load(Ordering::SeqCst), -1,
            "rootd admission cannot precede the owner's cancellation record");
        assert_eq!(
            ACTIVATED_AT.load(Ordering::SeqCst),
            -1,
            "the worker must still be waiting; activating here would be exactly \
             the unsupervised window the record closes"
        );

        let recorded_at = ORDER.fetch_add(1, Ordering::SeqCst);
        record_ack
            .try_send(RecordAck::Recorded)
            .expect("record acknowledged");

        let finished = wait_for_progress(&worker);
        let LaunchProgress::Finished { pid, result } = finished else {
            panic!("the launch terminates");
        };
        assert_eq!(pid, Some(41));
        assert_eq!(result, Ok(()));
        assert!(recorded_at < CHARGED_AT.load(Ordering::SeqCst));
        assert!(
            CHARGED_AT.load(Ordering::SeqCst) < ACTIVATED_AT.load(Ordering::SeqCst),
            "the charge has to be admitted before activation, after the record"
        );
    }

    /// Spin until `wake` has been notified `count` times. The production loop
    /// parks in the kernel; a counter is the host stand-in for that park.
    fn await_notifications(wake: &Wake, count: u64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while wake.notifications() < count {
            assert!(Instant::now() < deadline, "no notification arrived");
            thread::yield_now();
        }
    }

    /// Every progress record is published before the loop is told to look, so
    /// a wake can never send the loop back to sleep with the record unseen, and
    /// no timer is needed to discover it.
    #[test]
    fn every_progress_record_is_readable_the_moment_its_wake_arrives() {
        let wake = Wake::detached();
        let worker = super::start_with(calls(), wake.clone()).expect("worker starts");
        worker
            .submit(LaunchId(1), LaunchJob {
                entry: entry(),
                qualification_contract: None,
                session_handle: None,
                is_ui_server: false,
                deadline: None,
                deadline_ns: None,
                report_started: true,
            })
            .expect("accepted");

        // Started, then Spawned (which parks the worker on the custody ack).
        await_notifications(&wake, 1);
        assert!(matches!(worker.poll(), Some((LaunchId(1), LaunchProgress::Started))));
        await_notifications(&wake, 2);
        let Some((LaunchId(1), LaunchProgress::Spawned { pid, record_ack })) = worker.poll() else {
            panic!("the wake for the spawn must find the spawn record");
        };
        assert_eq!(pid, 41);
        assert!(worker.poll().is_none(), "the worker is parked on its custody ack");

        // The ack is the event that releases the worker; completion then wakes.
        record_ack.try_send(RecordAck::Recorded).expect("ack");
        await_notifications(&wake, 3);
        assert!(matches!(
            worker.poll(),
            Some((LaunchId(1), LaunchProgress::Finished { pid: Some(41), result: Ok(()) }))
        ));
    }

    /// The launch's absolute deadline reaches the rootd charge, so a nested
    /// call spends only what the transaction has left.
    #[test]
    fn the_session_charge_receives_the_launch_deadline_not_a_fresh_budget() {
        static SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        SEEN.store(0, Ordering::SeqCst);
        let mut calls = calls();
        calls.charge_session = |_, _, deadline| {
            SEEN.store(deadline.unwrap_or(u64::MAX), Ordering::SeqCst);
            Ok(())
        };
        let worker = super::start(calls).expect("worker starts");
        worker
            .submit(LaunchId(1), LaunchJob {
                entry: entry(),
                qualification_contract: None,
                session_handle: Some(88),
                is_ui_server: false,
                deadline: None,
                deadline_ns: Some(777_000_000_000),
                report_started: false,
            })
            .expect("accepted");
        let LaunchProgress::Spawned { record_ack, .. } = wait_for_progress(&worker) else {
            panic!("spawned first");
        };
        record_ack.try_send(RecordAck::Recorded).expect("ack");
        assert!(matches!(
            wait_for_progress(&worker),
            LaunchProgress::Finished { result: Ok(()), .. }
        ));
        assert_eq!(SEEN.load(Ordering::SeqCst), 777_000_000_000);
    }

    #[test]
    fn refused_session_admission_retires_the_recorded_child_without_activation() {
        static RETIRED: AtomicI32 = AtomicI32::new(0);
        RETIRED.store(0, Ordering::SeqCst);
        let mut calls = calls();
        calls.charge_session = |token, pid, _| {
            assert_eq!((token, pid), (99, 41));
            Err(libc::ENOSPC)
        };
        calls.bind_and_activate = |_, _, _| panic!("an uncharged child cannot activate");
        calls.retire = |pid, stage| {
            assert_eq!(stage, "session-admission");
            RETIRED.store(pid, Ordering::SeqCst);
        };
        let worker = super::start(calls).expect("worker starts");
        worker.submit(LaunchId(1), LaunchJob {
            entry: entry(),
            qualification_contract: None,
            session_handle: Some(99),
            is_ui_server: false,
            deadline: None,
            deadline_ns: None,
            report_started: false,
        }).expect("job accepted");
        let LaunchProgress::Spawned { record_ack, .. } = wait_for_progress(&worker) else {
            panic!("the owner records the suspended child first")
        };
        record_ack.try_send(RecordAck::Recorded).expect("record acknowledged");
        let LaunchProgress::Finished { pid, result } = wait_for_progress(&worker) else {
            panic!("refused admission terminates the launch")
        };
        assert_eq!(pid, Some(41));
        assert_eq!(result, Err(libc::ENOSPC));
        assert_eq!(RETIRED.load(Ordering::SeqCst), 41);
    }

    #[test]
    fn a_duplicate_pid_neither_activates_nor_signals_the_original_child() {
        static RETIRED: AtomicI32 = AtomicI32::new(0);
        RETIRED.store(0, Ordering::SeqCst);
        let mut calls = calls();
        calls.retire = |_, _| {
            RETIRED.fetch_add(1, Ordering::SeqCst);
        };
        calls.bind_and_activate = |_, _, _| panic!("a duplicate must never be activated");
        let worker = super::start(calls).expect("worker starts");
        worker
            .submit(LaunchId(1), LaunchJob {
                entry: entry(),
                qualification_contract: None,
                session_handle: None,
                is_ui_server: false,
                deadline: None,
                deadline_ns: None,
                report_started: false,
            })
            .expect("the first job is accepted");

        let LaunchProgress::Spawned { record_ack, .. } = wait_for_progress(&worker) else {
            panic!("the child was spawned");
        };
        record_ack
            .try_send(RecordAck::Duplicate)
            .expect("duplicate refused");
        let LaunchProgress::Finished { pid, result } = wait_for_progress(&worker) else {
            panic!("the launch terminates");
        };
        assert_eq!(
            pid,
            Some(41),
            "terminal bookkeeping preserves the child even when the loop refused it"
        );
        assert_eq!(result, Err(libc::EOWNERDEAD));
        assert_eq!(RETIRED.load(Ordering::SeqCst), 0);
    }

    /// The loop is never made to wait on the worker.
    #[test]
    fn the_lane_transport_refuses_beyond_its_single_queue_slot() {
        let worker = super::start(calls()).expect("worker starts");
        let job = || LaunchJob {
            entry: entry(),
            qualification_contract: None,
            session_handle: None,
            is_ui_server: false,
            deadline: None,
            deadline_ns: None,
            report_started: false,
        };
        worker.submit(LaunchId(1), job()).expect("the first job is accepted");
        // The first job occupies the worker until it is acknowledged, so the
        // queue slot is the only place a second could go.
        let LaunchProgress::Spawned { record_ack, .. } = wait_for_progress(&worker) else {
            panic!("the child was spawned");
        };
        worker.submit(LaunchId(2), job()).expect("the queue slot takes one more");
        assert_eq!(
            worker.submit(LaunchId(3), job()),
            Err(libc::EBUSY),
            "beyond that the loop is told no, rather than blocked"
        );
        record_ack
            .try_send(RecordAck::Recorded)
            .expect("record acknowledged");
    }

    #[test]
    fn a_late_ack_for_a_timed_out_launch_cannot_authorize_the_next_child() {
        static ACTIVATED: AtomicI32 = AtomicI32::new(0);
        static RETIRED: AtomicI32 = AtomicI32::new(0);
        ACTIVATED.store(0, Ordering::SeqCst);
        RETIRED.store(0, Ordering::SeqCst);
        let mut calls = calls();
        calls.spawn = |_, session, _| Ok(session as i32);
        calls.bind_and_activate = |pid, _, _| {
            ACTIVATED.store(pid, Ordering::SeqCst);
            Ok(())
        };
        calls.retire = |pid, stage| {
            assert_eq!(stage, "record-ack");
            RETIRED.store(pid, Ordering::SeqCst);
        };
        let worker = super::start(calls).expect("worker starts");
        let job = |pid| LaunchJob {
            entry: entry(),
            qualification_contract: None,
            session_handle: Some(pid),
            is_ui_server: false,
            deadline: None,
            deadline_ns: None,
            report_started: false,
        };
        worker.submit(LaunchId(1), job(41)).expect("A submitted");
        let LaunchProgress::Spawned {
            pid: 41,
            record_ack: ack_a,
        } = wait_for_progress(&worker)
        else {
            panic!("A was spawned");
        };
        let LaunchProgress::Finished { pid, result } = wait_for_progress(&worker) else {
            panic!("A timed out without a record acknowledgement");
        };
        assert_eq!(pid, Some(41));
        assert_eq!(result, Err(libc::ETIMEDOUT));
        assert_eq!(RETIRED.load(Ordering::SeqCst), 41);

        // A's loop reply arrives after its timeout but before B's bookkeeping.
        assert!(matches!(
            ack_a.try_send(RecordAck::Recorded),
            Err(TrySendError::Disconnected(_))
        ));
        worker.submit(LaunchId(2), job(42)).expect("B submitted");
        let LaunchProgress::Spawned {
            pid: 42,
            record_ack: ack_b,
        } = wait_for_progress(&worker)
        else {
            panic!("B was spawned");
        };
        assert_eq!(ACTIVATED.load(Ordering::SeqCst), 0);
        assert!(
            matches!(
                worker.progress.recv_timeout(Duration::from_millis(25)),
                Err(RecvTimeoutError::Timeout)
            ),
            "B cannot finish before its own record acknowledgement"
        );
        ack_b.try_send(RecordAck::Recorded).expect("B recorded");
        let LaunchProgress::Finished { pid, result } = wait_for_progress(&worker) else {
            panic!("B finishes after its own acknowledgement");
        };
        assert_eq!(pid, Some(42));
        assert_eq!(result, Ok(()));
        assert_eq!(ACTIVATED.load(Ordering::SeqCst), 42);
    }

    #[test]
    fn disconnected_launch_worker_is_not_mistaken_for_idle_progress() {
        let worker = LaunchWorker::closed_for_test();
        assert!(worker.poll().is_none());
        assert!(worker.disconnected());
        assert_eq!(
            worker.submit(LaunchId(1), LaunchJob {
                entry: entry(),
                qualification_contract: None,
                session_handle: None,
                is_ui_server: false,
                deadline: None,
                deadline_ns: None,
                report_started: false,
            }),
            Err(libc::EPIPE),
        );
    }

    fn wait_for_progress(worker: &LaunchWorker) -> LaunchProgress {
        worker
            .progress
            .recv_timeout(RECORD_ACK_BUDGET + Duration::from_secs(2))
            .expect("the worker reports progress").1
    }
}
