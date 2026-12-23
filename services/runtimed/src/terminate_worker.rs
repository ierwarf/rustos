//! Off-loop execution of a terminate transaction.
//!
//! - **Owner:** the broker loop owns `BrokerState`, the admission of a
//!   termination, and everything applied after it; this module owns only the
//!   `kill` calls, which reach procd through syscalld.
//! - **Boundary:** the worker is handed a plain list of pids and an absolute
//!   deadline and returns a plain result list. It never sees `BrokerState`.
//! - **Lifecycle:** admit (loop) -> kill each pid (worker) -> apply (loop). One
//!   termination executes at a time ([`crate::classes::TERMINATE_EXEC_LIMIT`]);
//!   a second is refused with `EBUSY`, which is `NotAccepted`.
//! - **Failure:** nothing is applied to the broker's state until the worker has
//!   reported, so a worker that dies leaves the records exactly as they were
//!   and the transaction `Unknown`. A kill that was delivered is never undone.
//!
//! # Why a worker (R1, R4)
//! `kill` is a service call: it can wait on procd for its whole class deadline,
//! and this loop is also the session endpoint's only receiver. Inline, one
//! slow termination parked every console read and every keystroke behind it.
//! The split follows prepare -> commit: the *kills* are the slow, peer-facing
//! step and run off the loop; the *state commit* (drop the records, refund the
//! session, retire its console) is local, re-reads the live records, and never
//! waits.

use std::time::Instant;

use runtime_control::protocol::{TERMINATE_TARGET_PID, TERMINATE_TARGET_SESSION};

use crate::runtime_transactions::{Outcome, TransactionKey};
use crate::BrokerState;

/// One termination, with everything the worker needs copied out of the loop.
pub(crate) struct TerminateJob {
    /// Pids to signal, in order. A session target lists its live members as
    /// of admission.
    pub(crate) pids: Vec<i32>,
    /// Stop signalling when this passes.
    pub(crate) deadline: Instant,
}

/// What the worker found. `attempted` is in job order and shorter than the job
/// only when the deadline stopped the run.
pub(crate) struct TerminateResult {
    pub(crate) attempted: Vec<(i32, Result<(), i32>)>,
    pub(crate) stopped_by_deadline: bool,
}

/// What the loop remembers about the termination the worker is running.
pub(crate) struct InFlightTerminate {
    pub(crate) key: TransactionKey,
    pub(crate) target_kind: u16,
    pub(crate) target_value: u64,
}

pub(crate) type TerminateWorker = crate::offload::Offload<TerminateResult, TerminateJob>;

pub(crate) fn start() -> Option<TerminateWorker> {
    TerminateWorker::start_job("runtimed-terminate", run_terminate, crate::wake::handle())
}

fn run_terminate(job: TerminateJob) -> TerminateResult {
    run_with(job, crate::spawn::terminate_pid, Instant::now)
}

/// The worker body with its two effects injected, so the deadline and result
/// shape are testable without a kernel.
pub(crate) fn run_with(
    job: TerminateJob,
    kill: impl Fn(i32) -> Result<(), i32>,
    now: impl Fn() -> Instant,
) -> TerminateResult {
    let mut attempted = Vec::with_capacity(job.pids.len());
    for pid in &job.pids {
        if now() >= job.deadline {
            return TerminateResult { attempted, stopped_by_deadline: true };
        }
        attempted.push((*pid, kill(*pid)));
    }
    TerminateResult { attempted, stopped_by_deadline: false }
}

/// Admit one termination: validate the target against the live records and
/// hand the kills to the worker. Never waits.
///
/// Every refusal here happens before a single signal is sent, so each is
/// `NotAccepted`: `EBUSY` while another termination runs, `EAGAIN` when the
/// worker could not be created, and the target errors (`ESRCH`, `EINVAL`,
/// `EOPNOTSUPP`) for a request that names nothing this broker owns.
pub(crate) fn begin(
    state: &mut BrokerState,
    key: TransactionKey,
    target_kind: u16,
    target_value: u64,
    deadline: Instant,
) -> Result<(), i32> {
    if state.terminate_in_flight.is_some() {
        return Err(libc::EBUSY);
    }
    if Instant::now() >= deadline {
        return Err(libc::ETIMEDOUT);
    }
    let pids = match target_kind {
        TERMINATE_TARGET_PID => {
            let pid = i32::try_from(target_value).map_err(|_| libc::EINVAL)?;
            // Runtime policy owns only the programs it launched. A pid it does
            // not track (service, reused pid) is never a kill target.
            let process = state.running.get(&pid).ok_or(libc::ESRCH)?;
            // A launch still owns charge, activation and possible retirement.
            // Do not race it with a second cleanup or an early refund.
            if process.pending_launch.is_some() {
                return Err(libc::EBUSY);
            }
            vec![pid]
        }
        TERMINATE_TARGET_SESSION => {
            if target_value == 0 {
                return Err(libc::EINVAL);
            }
            if state.launches.active().any(|f| f.session_handle == Some(target_value)) {
                return Err(libc::EBUSY);
            }
            let mut pids: Vec<i32> = state
                .running
                .values()
                .filter(|program| program.session_handle == target_value)
                .map(|program| program.pid)
                .collect();
            // Never arm cleanup for a guessed, not-yet-issued session handle.
            if pids.is_empty() { return Err(libc::ESRCH); }
            pids.sort_unstable();
            pids
        }
        _ => return Err(libc::EOPNOTSUPP),
    };
    let Some(worker) = state.terminate_worker.as_ref() else {
        return Err(libc::EAGAIN);
    };
    if !worker.request_job(TerminateJob { pids, deadline }) {
        // Busy cannot happen while `terminate_in_flight` is the only owner of
        // the worker; a disconnected one is recreated by `service`.
        return Err(libc::EAGAIN);
    }
    state.terminate_in_flight = Some(InFlightTerminate { key, target_kind, target_value });
    state
        .runtime_transactions
        .finish(key, Outcome::Admitted);
    Ok(())
}

/// Apply what the worker reported. Returns whether anything was applied.
pub(super) fn service(state: &mut BrokerState) -> crate::turn::Served {
    let Some(worker) = state.terminate_worker.as_ref() else {
        // Recreate on the launch worker's backoff; a termination in flight for
        // a worker that no longer exists can only be `Unknown`.
        return recover_missing_worker(state).into();
    };
    let result = worker.poll();
    if result.is_none() && worker.disconnected() {
        state.terminate_worker = None;
        state.terminate_worker_retry_at = Some(Instant::now() + crate::RETRY_BACKOFF);
        return finish_in_flight(state, Err(libc::EOWNERDEAD)).into();
    }
    let Some(result) = result else {
        return crate::turn::Served::IDLE;
    };
    let outcome = apply(state, &result);
    finish_in_flight(state, outcome).into()
}

fn recover_missing_worker(state: &mut BrokerState) -> bool {
    let mut did_work = false;
    if state.terminate_in_flight.is_some() {
        did_work |= finish_in_flight(state, Err(libc::EOWNERDEAD));
    }
    if state
        .terminate_worker_retry_at
        .is_none_or(|due| Instant::now() >= due)
    {
        state.terminate_worker_retry_at = Some(Instant::now() + crate::RETRY_BACKOFF);
        state.terminate_worker = start();
        did_work |= state.terminate_worker.is_some();
    }
    did_work
}

fn finish_in_flight(state: &mut BrokerState, outcome: Result<(), i32>) -> bool {
    let Some(flight) = state.terminate_in_flight.take() else {
        return false;
    };
    let outcome = match outcome {
        Err(libc::EOWNERDEAD) => Outcome::Unknown,
        result => Outcome::Finished(result),
    };
    state.runtime_transactions.finish(flight.key, outcome);
    true
}

/// The commit step: the same decisions the inline implementation made, applied
/// to the live records after the kills have been reported.
fn apply(state: &mut BrokerState, result: &TerminateResult) -> Result<(), i32> {
    let Some(flight) = state.terminate_in_flight.as_ref() else {
        return Err(libc::EOWNERDEAD);
    };
    let (target_kind, target_value) = (flight.target_kind, flight.target_value);
    let mut terminated = false;
    match target_kind {
        TERMINATE_TARGET_PID => {
            // Any failure of the single kill is ambiguous: the signal may have
            // been delivered before the error reached us.
            match result.attempted.first() {
                Some((_, Ok(()))) => terminated = true,
                Some((_, Err(_))) => return Err(libc::EOWNERDEAD),
                None => return Err(libc::ETIMEDOUT),
            }
        }
        TERMINATE_TARGET_SESSION => {
            for (pid, outcome) in &result.attempted {
                match outcome {
                    Ok(()) => terminated = true,
                    Err(errno) if *errno == libc::ESRCH => {
                        if !state.running.get(pid).is_some_and(|process| process.session_handle == target_value) {
                            continue;
                        }
                        if let Some(process) = crate::session::remove_running_process(state, *pid) {
                            // Removing the record prevents the reaper from
                            // refunding it later; settle its session now.
                            crate::spawn::release_failed_session(
                                state,
                                Some(process.session_handle),
                            );
                        }
                    }
                    Err(_) => return Err(libc::EOWNERDEAD),
                }
            }
            if result.stopped_by_deadline {
                return Err(if terminated { libc::EOWNERDEAD } else { libc::ETIMEDOUT });
            }
            state.session_runtime.remove_session(target_value);
            crate::session::clear_focused_session_if(state, target_value);
            terminated = true;
        }
        _ => return Err(libc::EOPNOTSUPP),
    }
    if !terminated {
        return Err(libc::ESRCH);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::time::Duration;

    fn job(pids: &[i32], budget: Duration) -> TerminateJob {
        TerminateJob { pids: pids.to_vec(), deadline: Instant::now() + budget }
    }

    #[test]
    fn every_listed_pid_is_signalled_in_order_and_reported() {
        let seen = RefCell::new(Vec::new());
        let result = run_with(
            job(&[7, 3, 9], Duration::from_secs(5)),
            |pid| {
                seen.borrow_mut().push(pid);
                if pid == 3 { Err(libc::ESRCH) } else { Ok(()) }
            },
            Instant::now,
        );
        assert_eq!(*seen.borrow(), [7, 3, 9]);
        assert!(!result.stopped_by_deadline);
        assert_eq!(result.attempted, [(7, Ok(())), (3, Err(libc::ESRCH)), (9, Ok(()))]);
    }

    #[test]
    fn the_deadline_stops_the_run_before_the_next_signal() {
        let clock = RefCell::new(Instant::now());
        let start = *clock.borrow();
        let deadline = start + Duration::from_millis(10);
        let result = run_with(
            TerminateJob { pids: vec![1, 2, 3], deadline },
            |pid| {
                // Each kill "takes" 6 ms of the budget.
                *clock.borrow_mut() += Duration::from_millis(6);
                let _ = pid;
                Ok(())
            },
            || *clock.borrow(),
        );
        assert!(result.stopped_by_deadline);
        assert_eq!(result.attempted.len(), 2, "a third signal would outrun the deadline");
    }

    #[test]
    fn an_expired_deadline_sends_no_signal_at_all() {
        let result = run_with(
            TerminateJob { pids: vec![5], deadline: Instant::now() - Duration::from_millis(1) },
            |_| panic!("an expired transaction must not signal"),
            Instant::now,
        );
        assert!(result.attempted.is_empty() && result.stopped_by_deadline);
    }

    #[test]
    fn a_vanished_session_member_is_retired_before_its_session_is_refunded() {
        let source = include_str!("terminate_worker.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let missing = source
            .split_once("Err(errno) if *errno == libc::ESRCH => {")
            .unwrap()
            .1;
        let compact: String = missing.chars().filter(|ch| !ch.is_whitespace()).collect();
        let removed = compact.find("remove_running_process(state,*pid)").unwrap();
        let refunded = compact
            .find("release_failed_session(state,Some(process.session_handle),)")
            .unwrap();
        assert!(removed < refunded);
    }

    fn key(id: u64) -> TransactionKey {
        TransactionKey { peer_pid: 41, id_hi: 1, id_lo: id }
    }

    fn state_with(processes: &[(i32, u64)]) -> BrokerState {
        let mut state = BrokerState::default();
        for (pid, session) in processes {
            state.running.insert(
                *pid,
                crate::RunningProcess {
                    pending_launch: None,
                    pid: *pid,
                    package_id: String::from("pkg"),
                    desktop_file_id: format!("p{pid}.desktop"),
                    display_name: String::from("p"),
                    exec: String::from("p.elf"),
                    session_handle: *session,
                    restart: false,
                    logical_admin: false,
                },
            );
        }
        state
    }

    #[test]
    fn admission_refuses_before_any_signal_and_names_why() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut state = state_with(&[(10, 0)]);
        assert_eq!(
            begin(&mut state, key(1), TERMINATE_TARGET_PID, 99, deadline),
            Err(libc::ESRCH),
            "an untracked pid is never a kill target"
        );
        assert_eq!(
            begin(&mut state, key(1), TERMINATE_TARGET_SESSION, 0, deadline),
            Err(libc::EINVAL)
        );
        assert_eq!(begin(&mut state, key(1), 77, 1, deadline), Err(libc::EOPNOTSUPP));
        assert_eq!(
            begin(&mut state, key(1), TERMINATE_TARGET_PID, 10, Instant::now() - Duration::from_millis(1)),
            Err(libc::ETIMEDOUT)
        );
        assert!(state.terminate_in_flight.is_none(), "a refusal leaves no in-flight record");
    }

    #[test]
    fn a_second_termination_is_refused_busy_while_one_runs() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut state = state_with(&[(10, 0), (11, 0)]);
        // Occupy the execution slot without a real worker.
        state.terminate_in_flight =
            Some(InFlightTerminate { key: key(1), target_kind: TERMINATE_TARGET_PID, target_value: 10 });
        assert_eq!(
            begin(&mut state, key(2), TERMINATE_TARGET_PID, 11, deadline),
            Err(libc::EBUSY),
            "execution limit is one"
        );
        assert_eq!(state.terminate_in_flight.as_ref().unwrap().key, key(1));
    }

    #[test]
    fn a_pid_kill_failure_is_unknown_and_success_is_committed_only_by_the_worker_result() {
        let mut state = state_with(&[(10, 0)]);
        state.terminate_in_flight =
            Some(InFlightTerminate { key: key(1), target_kind: TERMINATE_TARGET_PID, target_value: 10 });
        let failed = TerminateResult { attempted: vec![(10, Err(libc::EIO))], stopped_by_deadline: false };
        assert_eq!(apply(&mut state, &failed), Err(libc::EOWNERDEAD));
        let ok = TerminateResult { attempted: vec![(10, Ok(()))], stopped_by_deadline: false };
        assert_eq!(apply(&mut state, &ok), Ok(()));
        let none = TerminateResult { attempted: vec![], stopped_by_deadline: true };
        assert_eq!(apply(&mut state, &none), Err(libc::ETIMEDOUT));
    }

    #[test]
    fn a_session_commit_drops_vanished_members_and_the_console_only_when_every_kill_landed() {
        let mut state = state_with(&[(10, 5), (11, 5), (12, 6)]);
        state.terminate_in_flight =
            Some(InFlightTerminate { key: key(1), target_kind: TERMINATE_TARGET_SESSION, target_value: 5 });
        // 10 was delivered; 11 had already exited (ESRCH) so its record goes now.
        let result = TerminateResult {
            attempted: vec![(10, Ok(())), (11, Err(libc::ESRCH))],
            stopped_by_deadline: false,
        };
        assert_eq!(apply(&mut state, &result), Ok(()));
        assert!(!state.running.contains_key(&11), "an exited member's record is retired");
        assert!(state.running.contains_key(&10), "a signalled member waits for the reaper");
        assert!(state.running.contains_key(&12), "another session is untouched");

        // A deadline mid-run after one delivered kill is ambiguous, not timed out.
        let mut state = state_with(&[(10, 5), (11, 5)]);
        state.terminate_in_flight =
            Some(InFlightTerminate { key: key(2), target_kind: TERMINATE_TARGET_SESSION, target_value: 5 });
        let partial = TerminateResult { attempted: vec![(10, Ok(()))], stopped_by_deadline: true };
        assert_eq!(apply(&mut state, &partial), Err(libc::EOWNERDEAD));
        let nothing = TerminateResult { attempted: vec![], stopped_by_deadline: true };
        assert_eq!(apply(&mut state, &nothing), Err(libc::ETIMEDOUT));
        let hard = TerminateResult { attempted: vec![(10, Err(libc::EPERM))], stopped_by_deadline: false };
        assert_eq!(apply(&mut state, &hard), Err(libc::EOWNERDEAD));
    }

    #[test]
    fn the_transaction_record_moves_admitted_then_finished_and_unknown_is_never_failure() {
        let mut state = state_with(&[(10, 0)]);
        let now_ns = runtime_control::monotonic_nanos().unwrap();
        let mut request = runtime_control::protocol::RuntimeRequest::default();
        request.op = runtime_control::protocol::OP_REQUEST_TERMINATE;
        request.transaction_id_hi = now_ns;
        request.transaction_id_lo = 1;
        request.transaction_deadline_ns = now_ns + 5_000_000_000;
        let (key, outcome, fresh) = state
            .runtime_transactions
            .admit(41, request, now_ns, false)
            .expect("admit");
        assert_eq!((outcome, fresh), (Outcome::Queued, true));
        begin(
            &mut state,
            key,
            TERMINATE_TARGET_PID,
            10,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("admitted");
        // A worker may be absent in this environment; the contract under test is
        // the record, so drive the finish directly.
        if state.terminate_in_flight.is_none() {
            state.terminate_in_flight = Some(InFlightTerminate {
                key,
                target_kind: TERMINATE_TARGET_PID,
                target_value: 10,
            });
        }
        assert_eq!(
            state.runtime_transactions.admit(41, request, now_ns, true).unwrap().1,
            Outcome::Admitted
        );
        finish_in_flight(&mut state, Err(libc::EOWNERDEAD));
        assert_eq!(
            state.runtime_transactions.admit(41, request, now_ns, true).unwrap().1,
            Outcome::Unknown
        );
        assert!(state.terminate_in_flight.is_none());
    }

    fn instant_kill(job: TerminateJob) -> TerminateResult {
        run_with(job, |_| Ok(()), Instant::now)
    }

    /// The whole path with no timer: admit -> worker kills -> wake -> the loop
    /// applies it and the replay record becomes `Finished(Ok)`.
    #[test]
    fn completion_wakes_the_loop_and_the_next_service_commits_the_record() {
        let wake = crate::wake::Wake::detached();
        let mut state = state_with(&[(10, 0)]);
        state.terminate_worker = TerminateWorker::start_job("runtimed-test-terminate", instant_kill, wake.clone());
        let now_ns = runtime_control::monotonic_nanos().unwrap();
        let mut request = runtime_control::protocol::RuntimeRequest::default();
        request.op = runtime_control::protocol::OP_REQUEST_TERMINATE;
        request.transaction_id_hi = now_ns;
        request.transaction_id_lo = 7;
        request.transaction_deadline_ns = now_ns + 5_000_000_000;
        let (key, _, _) = state.runtime_transactions.admit(41, request, now_ns, false).expect("admit");
        begin(&mut state, key, TERMINATE_TARGET_PID, 10, Instant::now() + Duration::from_secs(5))
            .expect("admitted");
        assert_eq!(
            state.runtime_transactions.admit(41, request, now_ns, true).unwrap().1,
            Outcome::Admitted
        );
        // A second termination is refused while this one runs.
        assert_eq!(
            begin(&mut state, key, TERMINATE_TARGET_PID, 10, Instant::now() + Duration::from_secs(5)),
            Err(libc::EBUSY)
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while wake.notifications() == 0 {
            assert!(Instant::now() < deadline, "the completion never woke the loop");
            std::thread::yield_now();
        }
        assert!(service(&mut state).did_work);
        assert_eq!(
            state.runtime_transactions.admit(41, request, now_ns, true).unwrap().1,
            Outcome::Finished(Ok(()))
        );
        assert!(state.terminate_in_flight.is_none());
        assert_eq!(service(&mut state), crate::turn::Served::IDLE, "nothing left to apply");
    }
}
