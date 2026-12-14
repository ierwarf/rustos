//! loom and shuttle tests of the real scheduler wait protocol (`lane_ps2`).
//!
//! The wait word, its epoch leaf, the commit CAS, the blocked return and the
//! blocked wake are the shipped `ownership.rs` / `wait/protocol.rs` code; only
//! the dispatcher's park (the CPU leaving the task until its wake) is modelled,
//! as a sticky token the wake that claims the `Blocked` task sets. A wake that
//! the protocol loses is a task that never runs again: a detected deadlock.
//!
//! `ps2_concurrency!` runs under loom (honest Acquire/Release) and shuttle;
//! `ps2_sc_concurrency!` holds the tests whose argument needs the SeqCst total
//! order (the lock word's store-buffering pair, the vfork fences), which loom
//! cannot model, so they run under shuttle only.

use crate::lane_ps2::lv as loom_src;
use crate::lane_ps2::sv as shuttle_src;

macro_rules! ps2_task_model {
    ($tool:ident, $src:ident) => {
        use super::$src::ps2_ownership::{
            BlockedReturn, BlockedWake, DutyKind, OwnerEvent, RunOwnerState, RunOwnerWord,
            WaitCommitOutcome, WakeWaitCustody,
        };
        use super::$src::ps2_wait_protocol::{
            self as wait, WaitEpochLeaf, WaitInstance, new_wait_epoch_leaf,
        };
        use $tool::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use $tool::sync::{Arc, Condvar, Mutex};
        use $tool::thread;

        const REASON_GENERIC: u8 = 1;

        /// Sticky run token: set by the wake that moved a `Blocked` task back
        /// to runnable custody, consumed by the blocker's modelled CPU park.
        struct Token {
            lock: Mutex<bool>,
            cv: Condvar,
        }
        impl Token {
            fn new() -> Self {
                Self { lock: Mutex::new(false), cv: Condvar::new() }
            }
            fn set(&self) {
                *self.lock.lock().unwrap() = true;
                self.cv.notify_all();
            }
            fn park(&self) {
                let mut guard = self.lock.lock().unwrap();
                while !*guard {
                    guard = self.cv.wait(guard).unwrap();
                }
                *guard = false;
            }
        }

        /// How the blocker's commit-and-yield ended.
        #[derive(Debug, PartialEq, Eq)]
        enum Slept {
            /// The commit lost to a wake (or the owner is terminal): it ran on.
            Ran,
            /// Committed and parked until a wake claimed it.
            Woken,
            /// Committed and returned `Blocked`, left unparked (exit tests).
            Blocked,
        }

        /// One task's wait protocol state: the real owner word, epoch leaf and
        /// reason payload, plus the model CPU park.
        struct Task {
            owner: RunOwnerWord,
            epoch: WaitEpochLeaf,
            reason: AtomicU64,
            since: AtomicU64,
            run: Token,
            claims: AtomicUsize,
        }

        impl Task {
            /// A task executing on CPU 0 with run intent (`AdmitRunning`).
            fn running() -> Arc<Self> {
                let task = Arc::new(Self {
                    owner: RunOwnerWord::new(),
                    epoch: new_wait_epoch_leaf(),
                    reason: AtomicU64::new(0),
                    since: AtomicU64::new(0),
                    run: Token::new(),
                    claims: AtomicUsize::new(0),
                });
                let dormant = task.owner.load();
                let _ = task
                    .owner
                    .transition(0, dormant, OwnerEvent::AdmitRunning, Some(0), |_, _| {})
                    .ok()
                    .expect("admit running")
                    .settled();
                task
            }

            /// `runqueue::wait_blocked` (mirrored in the registry).
            fn blocked(&self) -> bool {
                let owner = self.owner.load();
                owner.state == RunOwnerState::Blocked
                    || (!owner.runnable && owner.state.holds_run_custody())
            }

            /// `CurrentSlot::arm`.
            fn arm(&self) -> bool {
                if self.blocked() {
                    return false;
                }
                wait::try_publish_arm(&self.owner, &self.epoch, &self.reason, REASON_GENERIC, 0)
            }

            /// `CurrentSlot::cancel` after the physical Current check.
            fn cancel(&self) -> bool {
                wait::try_cancel_arm(&self.owner, &self.epoch)
            }

            /// Once a published wake lets the modeled CPU run, claim the
            /// actual owner word so the next lock/vfork iteration can arm.
            fn resume(&self) {
                loop {
                    let local = self.owner.load();
                    assert_eq!(local.state, RunOwnerState::Local);
                    if let Ok(claimed) = self.owner.transition(
                        0, local, OwnerEvent::Claim, local.cpu, |_, _| {},
                    ) {
                        let _ = claimed.settled();
                        break;
                    }
                }
            }

            /// `CurrentSlot::commit` followed by the dispatcher's return of the
            /// outgoing task (`publish_return` + the rehome of `prologue`).
            fn commit_and_return(&self, allow_local: bool) -> Slept {
                let cpu = self.owner.load().cpu.unwrap_or(0);
                if self.owner.commit_wait() != WaitCommitOutcome::Committed {
                    return Slept::Ran;
                }
                match self.owner.return_blocked(0, cpu, allow_local, |_| {}, |_, _| {}) {
                    BlockedReturn::Terminal => Slept::Ran,
                    BlockedReturn::Local => Slept::Ran,
                    BlockedReturn::Blocked { was_runnable: true } => {
                        // A wake raised intent before the return: the outgoing
                        // CPU republishes the task itself.
                        if let BlockedWake::Claimed(duty) =
                            self.owner.claim_blocked_wake(0, 1, |_| {}, |_, _| {})
                        {
                            duty.into_duty().discharge(DutyKind::RunQueue);
                            self.run.set();
                        }
                        self.run.park();
                        self.resume();
                        Slept::Ran
                    }
                    BlockedReturn::Blocked { was_runnable: false } => Slept::Blocked,
                }
            }

            /// Commit, return, and park the model CPU until a wake claims it.
            fn sleep(&self, allow_local: bool) -> Slept {
                match self.commit_and_return(allow_local) {
                    Slept::Blocked => {
                        self.run.park();
                        self.resume();
                        Slept::Woken
                    }
                    other => other,
                }
            }

            /// `wake_task` for a task that is not in a CPU transition: clear
            /// the wait under the epoch leaf, then publish a `Blocked` task.
            fn wake(&self) -> bool {
                if !wait::clear_wake(&self.owner, &self.epoch, &self.reason, &self.since) {
                    return false;
                }
                match self.owner.claim_blocked_wake(0, 1, |_| {}, |_, _| {}) {
                    BlockedWake::Claimed(duty) => {
                        duty.into_duty().discharge(DutyKind::RunQueue);
                        self.claims.fetch_add(1, Ordering::Relaxed);
                        self.run.set();
                        true
                    }
                    BlockedWake::AlreadyOwned { .. } => true,
                    _ => false,
                }
            }

            /// `CurrentSlot::arm` for an exact typed wait reason.
            fn arm_reason(&self, kind: u8, id: u64) -> bool {
                if self.blocked() {
                    return false;
                }
                wait::try_publish_arm(&self.owner, &self.epoch, &self.reason, kind, id)
            }

            /// Records a fallback retry tuple `(serial, kind, id)` via the real
            /// `wait::wait_instance`, accepting both `Waiting` and `WakePending`.
            fn observe_retry_tuple(&self, expected: (u8, u64)) -> Option<(u64, u8, u64)> {
                let (serial, kind, id) = match wait::wait_instance(
                    &self.owner,
                    &self.epoch,
                    &self.reason,
                ) {
                    WaitInstance::Waiting { serial, kind, id }
                    | WaitInstance::WakePending { serial, kind, id } => (serial, kind, id),
                    WaitInstance::Idle => return None,
                };
                ((kind, id) == expected).then_some((serial, kind, id))
            }

            /// Executes the repaired typed-wake path against a single token:
            /// first clear only if holding run custody (`try_clear_typed_if_custody`),
            /// otherwise publish `Blocked -> Local` and clear only after claim.
            fn wake_typed_instance(&self, serial: u64, kind: u8, id: u64) -> bool {
                match wait::try_clear_typed_if_custody(
                    &self.owner,
                    &self.epoch,
                    &self.reason,
                    &self.since,
                    serial,
                    kind,
                    id,
                ) {
                    WakeWaitCustody::Cleared => true,
                    WakeWaitCustody::Refused => false,
                    WakeWaitCustody::NeedsBlockedPublish => {
                        match self.owner.claim_blocked_wake(0, 1, |_| {}, |_, _| {}) {
                            BlockedWake::Claimed(duty) => {
                                duty.into_duty().discharge(DutyKind::RunQueue);
                                self.claims.fetch_add(1, Ordering::Relaxed);
                                let cleared = wait::clear_typed_after_blocked_publish(
                                    &self.owner,
                                    &self.epoch,
                                    &self.reason,
                                    &self.since,
                                    serial,
                                    kind,
                                    id,
                                );
                                self.run.set();
                                cleared
                            }
                            BlockedWake::AlreadyOwned { .. } => {
                                wait::try_clear_typed_if_custody(
                                    &self.owner,
                                    &self.epoch,
                                    &self.reason,
                                    &self.since,
                                    serial,
                                    kind,
                                    id,
                                ) == WakeWaitCustody::Cleared
                            }
                            _ => false,
                        }
                    }
                }
            }

            fn assert_settled_running_or_queued(&self) {
                let owner = self.owner.load();
                assert!(owner.state != RunOwnerState::Blocked, "task stranded Blocked: {owner:?}");
                assert!(owner.runnable, "task left without run intent: {owner:?}");
                assert!(!owner.wait_armed, "arm outlived the wait: {owner:?}");
            }
        }
    };
}

macro_rules! ps2_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            ps2_task_model!($tool, $src);

            /// Arm, publish the waiter, re-check the condition, commit; a waker
            /// that saw the published waiter clears the wait and publishes. The
            /// waiter is never left `Blocked` with its wake spent, whether the
            /// commit wins (the wake then claims the blocked task) or loses (the
            /// commit refuses to sleep).
            fn blocker_against_waker(allow_local: bool) {
                let task = Task::running();
                let registered = Arc::new(Mutex::new(false));
                let condition = Arc::new(AtomicBool::new(false));
                let waker = {
                    let (task, registered, condition) =
                        (task.clone(), registered.clone(), condition.clone());
                    thread::spawn(move || {
                        condition.store(true, Ordering::Release);
                        if *registered.lock().unwrap() {
                            assert!(task.wake());
                        }
                    })
                };
                assert!(task.arm());
                *registered.lock().unwrap() = true;
                if condition.load(Ordering::Acquire) {
                    // The condition is already true: withdraw the arm.
                    let _ = task.cancel();
                } else {
                    let _ = task.sleep(allow_local);
                }
                waker.join().unwrap();
                task.assert_settled_running_or_queued();
            }

            #[test]
            fn wait_wake_never_strands_a_committed_waiter() {
                $run(|| blocker_against_waker(true));
            }

            /// Same, for a task whose affinity excludes the returning CPU: the
            /// return publishes `Blocked` even with intent raised and the
            /// outgoing CPU republishes it (`prologue`), racing the wake.
            #[test]
            fn wait_wake_never_strands_a_rehomed_waiter() {
                $run(|| blocker_against_waker(false));
            }

            /// A cancel and a wake of the same arm: whichever wins, the task
            /// keeps running with intent, nobody claims a task that never blocked,
            /// and a fresh arm afterwards still works.
            #[test]
            fn wait_cancel_and_wake_exactly_one_effect() {
                $run(|| {
                    let task = Task::running();
                    assert!(task.arm());
                    let waker = {
                        let task = task.clone();
                        thread::spawn(move || {
                            assert!(task.wake());
                        })
                    };
                    let _ = task.cancel();
                    waker.join().unwrap();
                    assert!(!task.cancel(), "a retired arm cannot be cancelled twice");
                    assert_eq!(task.claims.load(Ordering::Relaxed), 0);
                    task.assert_settled_running_or_queued();
                    // The epoch and word are reusable after the race.
                    assert!(task.arm());
                    assert!(task.cancel());
                    task.assert_settled_running_or_queued();
                });
            }

            /// Wake and timeout of one wait: both clear and publish, exactly
            /// one claims the `Blocked` task and the loser is a no-op (no
            /// double enqueue duty, no resurrection of a running task).
            #[test]
            fn wait_two_wakers_claim_exactly_once() {
                $run(|| {
                    let task = Task::running();
                    assert!(task.arm());
                    let wakers: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let task = task.clone();
                            thread::spawn(move || {
                                assert!(task.wake());
                            })
                        })
                        .collect();
                    let slept = task.sleep(true);
                    for waker in wakers {
                        waker.join().unwrap();
                    }
                    let claims = task.claims.load(Ordering::Relaxed);
                    assert_eq!(claims, usize::from(slept == Slept::Woken), "claims {claims} slept {slept:?}");
                    task.assert_settled_running_or_queued();
                });
            }

            /// A wake racing the task's exit: the terminal `Withdraw` and the
            /// wake's `Blocked -> Local` claim are one CAS apart; whichever
            /// order, the task ends `Retiring`, an exited task is never made
            /// runnable again, and an owed duty is always discharged.
            #[test]
            fn wait_wake_after_exit_never_resurrects_the_task() {
                $run(|| {
                    let task = Task::running();
                    let exiter = {
                        let task = task.clone();
                        thread::spawn(move || loop {
                            let observed = task.owner.load();
                            if observed.state.is_terminal() {
                                break;
                            }
                            if let Ok(done) = task.owner.transition(
                                0,
                                observed,
                                OwnerEvent::Withdraw,
                                None,
                                |_, _| {},
                            ) {
                                let _ = done.settled();
                                break;
                            }
                        })
                    };
                    let waker = {
                        let task = task.clone();
                        thread::spawn(move || {
                            let _ = task.wake();
                        })
                    };
                    if task.arm() {
                        let _ = task.commit_and_return(true);
                    }
                    exiter.join().unwrap();
                    waker.join().unwrap();
                    let owner = task.owner.load();
                    assert_eq!(owner.state, RunOwnerState::Retiring, "exit lost: {owner:?}");
                    // A wake after the exit is refused without writing.
                    let before = task.owner.load();
                    assert!(!task.wake());
                    assert_eq!(task.owner.load(), before);
                });
            }

            /// Two concurrent wake producers racing on the same typed wait:
            /// Producer A captures `pending` and drops on a transient refusal;
            /// Producer B hits `pending` and falls back to `wait_instance` retry
            /// capture (`WakePending { serial, kind, id }`). In every interleaving
            /// neither loses the wakeup, and a stale token never wakes a later arm.
            #[test]
            fn wait_pending_typed_wake_preserves_retry_custody() {
                $run(|| {
                    const REPLY_KIND: u8 = 3;
                    const REPLY_ID: u64 = 0x6010e;
                    let task = Task::running();
                    assert!(task.arm_reason(REPLY_KIND, REPLY_ID));
                    assert_eq!(task.commit_and_return(true), Slept::Blocked);

                    let retry_a = Arc::new(Mutex::new(None));
                    let retry_b = Arc::new(Mutex::new(None));

                    let a = {
                        let (task, retry_a) = (task.clone(), retry_a.clone());
                        thread::spawn(move || {
                            if let Some(serial) = wait::try_begin_pending(
                                &task.owner, &task.epoch, &task.reason,
                                REPLY_KIND, REPLY_ID, None,
                            ) {
                                // Simulate transient frame refusal after capturing pending phase.
                                wait::release_pending(&task.epoch, serial);
                            }
                            *retry_a.lock().unwrap() = task.observe_retry_tuple((REPLY_KIND, REPLY_ID));
                        })
                    };
                    let b = {
                        let (task, retry_b) = (task.clone(), retry_b.clone());
                        thread::spawn(move || {
                            if let Some(serial) = wait::try_begin_pending(
                                &task.owner, &task.epoch, &task.reason,
                                REPLY_KIND, REPLY_ID, None,
                            ) {
                                // Transient refusal while holding pending -> record retry before drop.
                                *retry_b.lock().unwrap() =
                                    task.observe_retry_tuple((REPLY_KIND, REPLY_ID));
                                wait::release_pending(&task.epoch, serial);
                            } else {
                                // Racing A's pending phase: fallback MUST still record `(serial, kind, id)`.
                                *retry_b.lock().unwrap() =
                                    task.observe_retry_tuple((REPLY_KIND, REPLY_ID));
                            }
                        })
                    };
                    a.join().unwrap();
                    b.join().unwrap();

                    let token = retry_b
                        .lock()
                        .unwrap()
                        .or(*retry_a.lock().unwrap())
                        .expect("refused typed wake must retain a retry observation while still waiting");
                    let (serial, kind, id) = token;
                    assert!(
                        wait::try_begin_pending(&task.owner, &task.epoch, &task.reason, kind, id, Some(serial))
                            .is_some_and(|captured| {
                                let ok = task.wake_typed_instance(captured, kind, id);
                                wait::release_pending(&task.epoch, captured);
                                ok
                            }),
                        "recorded retry token must rescue the waiting task"
                    );
                    task.run.park();
                    task.resume();
                    task.assert_settled_running_or_queued();

                    // Re-arming the next wait on the same slot cannot be woken by the stale token.
                    assert!(task.arm_reason(REPLY_KIND, REPLY_ID + 1));
                    assert!(wait::try_begin_pending(
                        &task.owner, &task.epoch, &task.reason,
                        REPLY_KIND, REPLY_ID + 1, Some(serial),
                    ).is_none());
                    assert!(task.cancel());
                });
            }

            /// A typed wake racing `PairPark` + `restore_paired_wait` (`Paired -> Blocked`)
            /// must never clear `(kind, id)` or advance `serial` while `Paired` or
            /// when `Blocked -> Local` refuses, so retry after `PairBreakBlocked`
            /// preserves the exact wait identity and wakes cleanly.
            #[test]
            fn wait_blocked_wake_custody_never_erases_refused_reason() {
                $run(|| {
                    const REPLY_KIND: u8 = 3;
                    const REPLY_ID: u64 = 0x60222;
                    let task = Task::running();
                    assert!(task.arm_reason(REPLY_KIND, REPLY_ID));
                    assert_eq!(task.owner.commit_wait(), WaitCommitOutcome::Committed);
                    let running = task.owner.load();
                    let _ = task
                        .owner
                        .transition(0, running, OwnerEvent::PairPark, Some(0), |_, _| {})
                        .unwrap()
                        .settled();

                    let broken = Arc::new(AtomicBool::new(false));
                    let breaker = {
                        let (task, broken) = (task.clone(), broken.clone());
                        thread::spawn(move || {
                            let paired = task.owner.load();
                            assert_eq!(paired.state, RunOwnerState::Paired);
                            let _ = wait::restore_paired_wait(
                                &task.owner,
                                &task.epoch,
                                &task.reason,
                                REPLY_KIND,
                                REPLY_ID,
                                || {
                                    task.owner
                                        .transition(0, paired, OwnerEvent::PairBreakBlocked, None, |_, _| {})
                                        .unwrap()
                                        .settled()
                                },
                            );
                            broken.store(true, Ordering::Release);
                        })
                    };
                    let waker = {
                        let task = task.clone();
                        thread::spawn(move || {
                            let woke = wait::try_begin_pending(
                                &task.owner, &task.epoch, &task.reason,
                                REPLY_KIND, REPLY_ID, None,
                            )
                            .is_some_and(|serial| {
                                let ok = task.wake_typed_instance(serial, REPLY_KIND, REPLY_ID);
                                wait::release_pending(&task.epoch, serial);
                                ok
                            });
                            if !woke {
                                // Refusal while Paired/breaking MUST preserve exact wait identity.
                                assert!(task.observe_retry_tuple((REPLY_KIND, REPLY_ID)).is_some());
                            }
                            woke
                        })
                    };

                    breaker.join().unwrap();
                    let woke_first = waker.join().unwrap();
                    if !woke_first {
                        assert!(broken.load(Ordering::Acquire));
                        let (serial, kind, id) = task
                            .observe_retry_tuple((REPLY_KIND, REPLY_ID))
                            .expect("refused wake must leave (kind, id) intact for retry");
                        let cap = wait::try_begin_pending(
                            &task.owner, &task.epoch, &task.reason, kind, id, Some(serial),
                        )
                        .expect("preserved wait must remain capturable after pair break");
                        assert!(task.wake_typed_instance(cap, kind, id));
                        wait::release_pending(&task.epoch, cap);
                    }
                    task.run.park();
                    task.resume();
                    task.assert_settled_running_or_queued();
                    assert_eq!(task.claims.load(Ordering::Relaxed), 1);
                });
            }

            /// Two-phase reply wait (`Poll 1 -> Arm -> Poll 2 -> Commit/Return`)
            /// racing reply publication + typed wake + fallback `WakePending` retry:
            /// Caller always observes `response_ready` and never strands `Blocked`.
            #[test]
            fn wait_two_phase_reply_poll_vs_concurrent_pending_retry() {
                $run(|| {
                    const REPLY_KIND: u8 = 3;
                    const REPLY_ID: u64 = 0x60333;
                    let task = Task::running();
                    let response_ready = Arc::new(AtomicBool::new(false));
                    let retry_obs = Arc::new(Mutex::new(None));

                    let replier = {
                        let (task, response_ready, retry_obs) =
                            (task.clone(), response_ready.clone(), retry_obs.clone());
                        thread::spawn(move || {
                            response_ready.store(true, Ordering::Release);
                            if let Some(serial) = wait::try_begin_pending(
                                &task.owner, &task.epoch, &task.reason,
                                REPLY_KIND, REPLY_ID, None,
                            ) {
                                // Model transient refusal on first attempt after arm, or direct wake.
                                let woke = task.wake_typed_instance(serial, REPLY_KIND, REPLY_ID);
                                if !woke {
                                    *retry_obs.lock().unwrap() =
                                        task.observe_retry_tuple((REPLY_KIND, REPLY_ID));
                                }
                                wait::release_pending(&task.epoch, serial);
                                woke
                            } else {
                                *retry_obs.lock().unwrap() =
                                    task.observe_retry_tuple((REPLY_KIND, REPLY_ID));
                                false
                            }
                        })
                    };

                    let caller_saw_response = {
                        if response_ready.load(Ordering::Acquire) {
                            true
                        } else if !task.arm_reason(REPLY_KIND, REPLY_ID) {
                            response_ready.load(Ordering::Acquire)
                        } else if response_ready.load(Ordering::Acquire) {
                            let _ = task.cancel();
                            true
                        } else {
                            match task.commit_and_return(true) {
                                Slept::Ran => {
                                    // WakeWon or ReturnLocal raced; retry observer or replier woke us.
                                    false
                                }
                                Slept::Blocked => {
                                    // Blocked after Poll 2: replier / retry service wakes us.
                                    false
                                }
                                Slept::Woken => true,
                            }
                        }
                    };

                    let _ = replier.join().unwrap();
                    if !caller_saw_response {
                        if let Some((serial, kind, id)) = *retry_obs.lock().unwrap() {
                            if let Some(cap) = wait::try_begin_pending(
                                &task.owner, &task.epoch, &task.reason, kind, id, Some(serial),
                            ) {
                                let _ = task.wake_typed_instance(cap, kind, id);
                                wait::release_pending(&task.epoch, cap);
                            }
                        } else if task.owner.load().state == RunOwnerState::Blocked {
                            // Caller committed right after replier's early check: retry observer
                            // captured at scheduler entry rescues the still-Blocked waiter.
                            let (serial, kind, id) = task
                                .observe_retry_tuple((REPLY_KIND, REPLY_ID))
                                .expect("blocked caller must keep retryable wait identity");
                            let cap = wait::try_begin_pending(
                                &task.owner, &task.epoch, &task.reason, kind, id, Some(serial),
                            )
                            .unwrap();
                            assert!(task.wake_typed_instance(cap, kind, id));
                            wait::release_pending(&task.epoch, cap);
                        }
                        if task.owner.load().state == RunOwnerState::Local {
                            task.run.park();
                            task.resume();
                        }
                    }
                    assert!(response_ready.load(Ordering::Acquire));
                    task.assert_settled_running_or_queued();
                });
            }
        }
    };
}

macro_rules! ps2_sc_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            ps2_task_model!($tool, $src);
            use crate::lane_ps::sv::ps_process_state_word::LockWord;
            use crate::lane_ps::sv::ps_vfork_table::VforkTable;
            use crate::lane_ps::sv::ps_irq_pool::{SlabPool, SlabQueue};
            use crate::lane_ps2::sv::ps2_state_wait::{self, Publication, WaitOperations};

            struct Lock {
                word: LockWord,
                pool: SlabPool<usize>,
                queue: Mutex<SlabQueue<usize>>,
                tasks: std::vec::Vec<Arc<Task>>,
            }

            struct PublicationOps<'a>(&'a Lock, usize);
            impl WaitOperations for PublicationOps<'_> {
                fn arm(&self) -> bool { self.0.tasks[self.1].arm() }
                fn enqueue(&self) -> bool {
                    let mut queue = self.0.queue.lock().unwrap();
                    queue.any(&self.0.pool, |&queued| queued == self.1)
                        || queue.push_back(&self.0.pool, self.1)
                }
                fn acquire(&self) -> bool { self.0.word.try_acquire() }
                fn remove(&self) {
                    self.0.queue.lock().unwrap().retain(&self.0.pool, |queued| *queued != self.1);
                }
                fn cancel(&self) { let _ = self.0.tasks[self.1].cancel(); }
            }

            /// `ProcessStateLock::lock_at` after the spin phase: register, arm,
            /// publish on the wait queue, retry the CAS, then commit and sleep.
            fn lock(shared: &Lock, index: usize) {
                loop {
                    if shared.word.try_acquire() {
                        return;
                    }
                    shared.word.waiter_enter();
                    let ops = PublicationOps(shared, index);
                    let publication = ps2_state_wait::publish(&ops);
                    match publication {
                        Publication::Queued => {
                            let _ = shared.tasks[index].sleep(true);
                            ops.remove();
                        }
                        Publication::QueueFull => panic!("one slab node reserved per blocker"),
                        Publication::Acquired | Publication::NotArmed => {}
                    }
                    shared.word.waiter_leave();
                    if publication == Publication::Acquired {
                        return;
                    }
                }
            }

            /// `ProcessStateLock::unlock` and `wake_first_live_waiter`.
            fn unlock(shared: &Lock) {
                if shared.word.release() {
                    loop {
                        let next = shared.queue.lock().unwrap().pop_front(&shared.pool);
                        let Some(waiter) = next else { return };
                        if shared.tasks[waiter].wake() {
                            return;
                        }
                    }
                }
            }

            fn blocking_lock(blockers: usize) {
                let shared = Arc::new(Lock {
                    word: LockWord::new(),
                    pool: SlabPool::new(),
                    queue: Mutex::new(SlabQueue::new()),
                    tasks: (0..blockers).map(|_| Task::running()).collect(),
                });
                shared.pool.preallocate_reserve(blockers);
                assert!(shared.word.try_acquire(), "owner takes the free word");
                let handles: std::vec::Vec<_> = (0..blockers)
                    .map(|index| {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            lock(&shared, index);
                            unlock(&shared);
                        })
                    })
                    .collect();
                unlock(&shared);
                for handle in handles {
                    handle.join().unwrap();
                }
                assert!(shared.word.try_acquire(), "every holder released the word");
                for task in &shared.tasks {
                    task.assert_settled_running_or_queued();
                }
            }

            /// One blocker against the owner's unlock, with the real arm,
            /// commit, return and wake instead of the round-1 token. A blocker
            /// left asleep with the word free is a detected deadlock.
            #[test]
            fn state_lock_blocker_survives_the_real_scheduler_wake() {
                $run(|| blocking_lock(1));
            }

            /// Two blockers and the owner: the wake handed to the first queued
            /// waiter never strands the second, which the first's own unlock
            /// wakes (waiter count and queue stay consistent).
            #[test]
            fn state_lock_two_blockers_survive_the_real_scheduler_wake() {
                $run(|| blocking_lock(2));
            }

            /// A taker for the old child may overlap reuse and completion of
            /// the only slot; it cannot consume that different child's DONE.
            #[test]
            fn vfork_take_does_not_consume_a_reused_slots_completion() {
                $run(|| {
                    let table = Arc::new(VforkTable::<1, 1>::new());
                    assert!(table.begin(11, 7, |_| true));
                    let old_parent = {
                        let table = table.clone();
                        thread::spawn(move || { let _ = table.take(11, 7); })
                    };
                    table.cancel(11, 7);
                    assert!(table.begin(12, 8, |_| true));
                    table.complete(12, |parent| assert_eq!(parent, 8));
                    old_parent.join().unwrap();
                    assert!(!table.begin(13, 9, |_| true), "new DONE was consumed by old take");
                    assert!(table.take(12, 8));
                    assert!(table.begin(13, 9, |_| true));
                });
            }

            /// vfork parent against the child's completion: take, arm, take
            /// again, commit and sleep, take (`wait_for_vfork_completion`),
            /// with the real wait protocol under the table's fence pair.
            #[test]
            fn vfork_parent_survives_the_real_scheduler_wake() {
                $run(|| {
                    let table = Arc::new(VforkTable::<1, 2>::new());
                    assert!(table.begin(11, 7, |_| true));
                    let task = Task::running();
                    let child = {
                        let (table, task) = (table.clone(), task.clone());
                        thread::spawn(move || {
                            table.complete(11, |parent| {
                                assert_eq!(parent, 7);
                                let _ = task.wake();
                            });
                            // exec commit and exit both complete the same child
                            table.complete(11, |_| panic!("duplicate vfork wake"));
                        })
                    };
                    loop {
                        if table.take(11, 7) {
                            break;
                        }
                        assert!(task.arm());
                        if table.take(11, 7) {
                            let _ = task.cancel();
                            break;
                        }
                        let _ = task.sleep(true);
                        if table.take(11, 7) {
                            break;
                        }
                    }
                    child.join().unwrap();
                    task.assert_settled_running_or_queued();
                });
            }
        }
    };
}

#[cfg(test)]
ps2_concurrency!(loom_ps2, loom, loom_src, crate::ring3_concurrency::loom_run);
#[cfg(test)]
ps2_concurrency!(shuttle_ps2, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
ps2_sc_concurrency!(shuttle_ps2_sc, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);

/// loom-only: the pool's node payload is a loom-tracked cell, so a payload
/// access that is not ordered after the previous owner's (the race a plain
/// `next` field inside the payload had) fails the model. loom cannot see the
/// plain `UnsafeCell` of the `ps-irq-pool-*` proofs.
#[cfg(test)]
mod loom_ps2_cell {
    use crate::lane_ps2::lv::ps2_irq_pool_cell::{SlabPool, SlabQueue};
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn slab_pool_payload_accesses_are_ordered_by_the_freelist_handoff() {
        crate::ring3_concurrency::loom_run(|| {
            let pool = Arc::new(SlabPool::<u64>::new());
            pool.preallocate_reserve(1);
            let handles: std::vec::Vec<_> = (1..=2u64)
                .map(|me| {
                    let pool = pool.clone();
                    thread::spawn(move || {
                        let mut queue = SlabQueue::<u64>::new();
                        for round in 0..2u64 {
                            let value = me * 100 + round;
                            assert!(queue.push_back(&pool, value));
                            assert_eq!(queue.front(&pool), Some(value));
                            assert!(queue.update_first(&pool, |&item| item == value, |item| *item += 1));
                            assert_eq!(queue.pop_front(&pool), Some(value + 1));
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
    }
}
