//! loom and shuttle tests of lane_lf agent b: the MSI vector pool
//! (`lfb_msi_vector_pool`, the protocol behind `kernel/hal` `arch::msi`) and the
//! device-buffer teardown gate (`lfb_teardown_gate`). See
//! ../../ring-proofs.d/lf_b.tsv for the registry rows and the bounds.
//!
//! Three layers, instantiated per module:
//! - `lf_b_helpers!`: the probe, the leaked pool and gate, and a Mutex/Condvar
//!   parker (a lost wake shows up as a deadlock, not a timeout).
//! - `lf_b_common_tests!`: protocols whose ordering loom can model (single-word
//!   CAS exclusivity, Release/Acquire hand-off). loom and shuttle both run them.
//! - `lf_b_sc_tests!`: store-buffering protocols (a `SeqCst` store followed by a
//!   `SeqCst` load on each side). loom 0.7 maps `SeqCst` onto acquire/release,
//!   so it rejects the correct code; these run under shuttle, which models all
//!   accesses in one total order. The `SeqCst` sites are pinned by `mirror` rows.
//!
//! Each model builds its own pool and gate, leaked per execution, so production
//! values are never retargeted. The MSI handler is a plain `fn` pointer and
//! cannot capture, so its probe state is a `ProofTable` the model installs first.

macro_rules! lf_b_helpers {
    ($tool:ident, $variant:ident) => {
        use crate::lane_lf::$variant::lfb_msi_vector_pool::{
            MsiHandler, MsiVectorLease, MsiVectorPool,
        };
        use crate::lane_lf::$variant::lfb_teardown_gate::TeardownGate;
        use $tool::hint::spin_loop;
        use $tool::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use $tool::sync::{Arc, Condvar, Mutex};
        use $tool::thread;

        /// What the installed handler reports to the model.
        struct Probe {
            /// Handler invocations inside the handler body right now.
            running: AtomicUsize,
            /// Handler invocations that have entered the body. Its increment is
            /// Release so a model that reads it with Acquire knows the dispatch's
            /// in-flight increment, which precedes the handler, has happened.
            calls: AtomicUsize,
            /// 0 keeps the handler blocked until the model opens it.
            gate: AtomicUsize,
            /// Set by a claimer once it holds the vector again: the old handler
            /// must not enter after this point.
            claimed: AtomicUsize,
        }

        impl Probe {
            fn new(open: usize) -> Self {
                Self {
                    running: AtomicUsize::new(0),
                    calls: AtomicUsize::new(0),
                    gate: AtomicUsize::new(open),
                    claimed: AtomicUsize::new(0),
                }
            }
        }

        static PROBE: crate::ProofTable<Probe> = crate::ProofTable::new();

        /// The registered leaf handler. `running` is Relaxed on purpose: a
        /// claimer's view of it must come from the pool's own Release/Acquire
        /// chain, which is what the model checks.
        fn probe_handler(_vector: u8) {
            let probe = PROBE.table();
            assert_eq!(
                probe.claimed.load(Ordering::Relaxed),
                0,
                "the old handler entered after its vector was claimed again"
            );
            probe.running.fetch_add(1, Ordering::Relaxed);
            probe.calls.fetch_add(1, Ordering::Release);
            while probe.gate.load(Ordering::Relaxed) == 0 {
                spin_loop();
            }
            probe.running.fetch_sub(1, Ordering::Relaxed);
        }

        /// The dispatch body `arch::msi::dispatch` passes to the pool: the
        /// published word is an `MsiHandler` or the pool does not call.
        fn other_handler(_vector: u8) {}

        fn run_handler(vector: u8) -> impl FnOnce(usize) {
            move |raw| {
                // SAFETY: as in `arch::msi::dispatch`, only `install_handler`
                // stores a non-zero word, and only from an `MsiHandler`.
                let handler: MsiHandler = unsafe { core::mem::transmute(raw) };
                handler(vector);
            }
        }

        /// A pool the model owns. Leaked, so a `&'static` reaches the leases
        /// exactly as the system `static` does in production.
        fn fresh_pool() -> &'static MsiVectorPool {
            Box::leak(Box::new(MsiVectorPool::new()))
        }

        fn fresh_gate() -> Arc<TeardownGate> {
            Arc::new(TeardownGate::new())
        }

        /// A one-shot parking spot for the consumer, built from the tool's
        /// Mutex and Condvar: a wake that never comes is a deadlock report.
        struct Parker {
            woke: Mutex<bool>,
            cv: Condvar,
        }

        impl Parker {
            fn new() -> Self {
                Self {
                    woke: Mutex::new(false),
                    cv: Condvar::new(),
                }
            }
            fn wake(&self) {
                *self.woke.lock().unwrap() = true;
                self.cv.notify_one();
            }
            fn wait(&self) {
                let mut woke = self.woke.lock().unwrap();
                while !*woke {
                    woke = self.cv.wait(woke).unwrap();
                }
            }
        }
    };
}

macro_rules! lf_b_common_tests {
    ($tool:ident, $run:path) => {
        /// Two racing claims for the last free vector of a two-vector pool: exactly
        /// one takes it, and the vector is free again once the winner is dropped.
        #[test]
        fn racing_claims_for_the_last_vector_admit_exactly_one() {
            $run(|| {
                let pool = fresh_pool();
                let keep = MsiVectorLease::allocate_from(pool).expect("the first vector");
                let first = thread::spawn(move || MsiVectorLease::allocate_from(pool));
                let second = thread::spawn(move || MsiVectorLease::allocate_from(pool));
                let first = first.join().unwrap();
                let second = second.join().unwrap();
                assert!(
                    first.is_some() ^ second.is_some(),
                    "exactly one racer takes the last vector"
                );
                drop((keep, first, second));
                assert!(
                    MsiVectorLease::allocate_from(pool).is_some(),
                    "dropped leases return their slots"
                );
            });
        }

        /// Two racing installs into one claimed vector: exactly one publishes its
        /// handler word, and a published word is never replaced.
        #[test]
        fn racing_installs_admit_exactly_one_handler() {
            $run(|| {
                let pool = fresh_pool();
                let lease = MsiVectorLease::allocate_from(pool).expect("vector");
                let vector = lease.vector();
                let probe_word = probe_handler as MsiHandler as usize;
                let other_word = other_handler as MsiHandler as usize;
                let a = thread::spawn(move || pool.install_handler(vector, probe_word));
                let b = thread::spawn(move || pool.install_handler(vector, other_word));
                let (a, b) = (a.join().unwrap(), b.join().unwrap());
                assert!(a ^ b, "exactly one racing install publishes a handler");
                let winner = if a { probe_word } else { other_word };
                assert!(pool.holds_handler(vector, winner));
                assert!(
                    !pool.install_handler(vector, winner),
                    "a published handler is never replaced"
                );
                drop(lease);
            });
        }

        /// The owner drops its lease while a dispatch of the vector is in flight
        /// and the handler is still running. The dispatch is known to be in
        /// flight before the drop (the handler announces entry with Release), so
        /// the drain must wait for it. The handler finishes during the drain
        /// window; the reclaim then sees the handler's effects through the pool's
        /// own Release/Acquire chain.
        #[test]
        fn a_completed_drain_publishes_the_handler_effects_to_the_reclaim() {
            let _serial = PROBE.exclusive();
            $run(|| {
                PROBE.install(Probe::new(0));
                let pool = fresh_pool();
                let mut owner = MsiVectorLease::allocate_from(pool).expect("owner");
                assert!(owner.register_handler(probe_handler));
                let keep = MsiVectorLease::allocate_from(pool).expect("the other slot");
                let vector = owner.vector();
                let dispatch = thread::spawn(move || pool.dispatch(vector, run_handler(vector)));
                while PROBE.table().calls.load(Ordering::Acquire) == 0 {
                    spin_loop();
                }
                let opener = thread::spawn(|| PROBE.table().gate.store(1, Ordering::Relaxed));
                drop(owner);
                // Claimed before any join, so only the pool's atomics order it.
                if let Some(next) = MsiVectorLease::allocate_from(pool) {
                    assert_eq!(next.vector(), vector);
                    assert_eq!(
                        PROBE.table().running.load(Ordering::Relaxed),
                        0,
                        "reclaimed before the old handler finished"
                    );
                    PROBE.table().claimed.store(1, Ordering::Relaxed);
                }
                opener.join().unwrap();
                dispatch.join().unwrap();
                drop(keep);
            });
        }

        /// The drain expires while a handler is blocked inside the vector. The
        /// vector is quarantined: no claim gets it while the handler runs, and
        /// the quarantine holds after the handler returns.
        #[test]
        fn an_expired_drain_quarantines_the_vector_while_its_handler_still_runs() {
            let _serial = PROBE.exclusive();
            $run(|| {
                PROBE.install(Probe::new(0));
                let pool = fresh_pool();
                let mut owner = MsiVectorLease::allocate_from(pool).expect("owner");
                assert!(owner.register_handler(probe_handler));
                let keep = MsiVectorLease::allocate_from(pool).expect("the other slot");
                let vector = owner.vector();
                let dispatch = thread::spawn(move || pool.dispatch(vector, run_handler(vector)));
                while PROBE.table().calls.load(Ordering::Acquire) == 0 {
                    spin_loop();
                }
                drop(owner);
                assert!(
                    MsiVectorLease::allocate_from(pool).is_none(),
                    "a quarantined vector was reclaimed while its handler is blocked"
                );
                PROBE.table().gate.store(1, Ordering::Relaxed);
                dispatch.join().unwrap();
                assert!(
                    MsiVectorLease::allocate_from(pool).is_none(),
                    "the quarantine outlives the handler"
                );
                drop(keep);
            });
        }

        /// Registration racing a dispatch: the dispatch runs the installed
        /// handler or nothing, and a dispatch after the publication always runs
        /// it. A second registration of the same lease is refused.
        #[test]
        fn registration_publishes_the_handler_to_a_racing_dispatch() {
            let _serial = PROBE.exclusive();
            $run(|| {
                PROBE.install(Probe::new(1));
                let pool = fresh_pool();
                let mut lease = MsiVectorLease::allocate_from(pool).expect("vector");
                let vector = lease.vector();
                let racing = thread::spawn(move || pool.dispatch(vector, run_handler(vector)));
                assert!(lease.register_handler(probe_handler));
                assert!(
                    !lease.register_handler(probe_handler),
                    "one handler per lease"
                );
                racing.join().unwrap();
                let before = PROBE.table().calls.load(Ordering::Acquire);
                pool.dispatch(vector, run_handler(vector));
                assert_eq!(
                    PROBE.table().calls.load(Ordering::Acquire),
                    before + 1,
                    "a dispatch after the publication did not run the installed handler"
                );
                assert!(lease.is_live());
                drop(lease);
            });
        }

        /// Two racing publishers and one armed waiter: the waiter is woken
        /// exactly once, and each publish advances the epoch exactly once.
        #[test]
        fn one_armed_waiter_is_woken_exactly_once_by_racing_publishers() {
            const TASK: u64 = 9;
            $run(|| {
                let gate = fresh_gate();
                assert!(gate.arm_waiter(TASK, |_| true));
                let wakes = Arc::new(AtomicUsize::new(0));
                let publishers: std::vec::Vec<_> = (0..2)
                    .map(|_| {
                        let (gate, wakes) = (gate.clone(), wakes.clone());
                        thread::spawn(move || {
                            gate.publish(|task| {
                                assert_eq!(task, TASK);
                                wakes.fetch_add(1, Ordering::SeqCst);
                            });
                        })
                    })
                    .collect();
                for publisher in publishers {
                    publisher.join().unwrap();
                }
                assert_eq!(
                    wakes.load(Ordering::SeqCst),
                    1,
                    "one armed waiter is woken exactly once"
                );
                assert_eq!(gate.epoch(), 2);
            });
        }

        /// Two live tasks arm concurrently: exactly one registers, and the next
        /// publish wakes exactly that task.
        #[test]
        fn racing_arms_admit_exactly_one_live_waiter() {
            $run(|| {
                let gate = fresh_gate();
                let arms: std::vec::Vec<_> = (1..=2u64)
                    .map(|task| {
                        let gate = gate.clone();
                        thread::spawn(move || (task, gate.arm_waiter(task, |_| true)))
                    })
                    .collect();
                let results: std::vec::Vec<_> =
                    arms.into_iter().map(|arm| arm.join().unwrap()).collect();
                let winners: std::vec::Vec<_> = results.iter().filter(|(_, won)| *won).collect();
                assert_eq!(winners.len(), 1, "exactly one live arm registers");
                let winner = winners[0].0;
                let mut woken = 0;
                gate.publish(|task| {
                    assert_eq!(task, winner);
                    woken += 1;
                });
                assert_eq!(woken, 1, "the registered task is the one woken");
            });
        }

        /// Task 1 is dead and task 2 tries to replace it while a stale disarm of
        /// task 1 runs. The disarm can only remove task 1, so the successor is
        /// registered exactly when its arm succeeded; a publish then wakes it.
        #[test]
        fn disarm_never_clears_a_successor_registration() {
            $run(|| {
                let gate = fresh_gate();
                assert!(gate.arm_waiter(1, |_| true));
                let stale_disarm = {
                    let gate = gate.clone();
                    thread::spawn(move || gate.disarm_waiter(1))
                };
                let successor = {
                    let gate = gate.clone();
                    thread::spawn(move || gate.arm_waiter(2, |task| task != 1))
                };
                stale_disarm.join().unwrap();
                let armed = successor.join().unwrap();
                let mut woken = 0;
                gate.publish(|task| {
                    assert_eq!(task, 2, "a stale disarm cleared the successor");
                    woken += 1;
                });
                assert_eq!(
                    woken,
                    usize::from(armed),
                    "the successor is woken iff it registered"
                );
            });
        }
    };
}

macro_rules! lf_b_sc_tests {
    ($tool:ident, $run:path) => {
        /// The owner drops its lease while another CPU dispatches the vector,
        /// with no handshake: the dispatch and the drop race on the in-flight
        /// count, which is a store-buffering pair. The reclaim must never see the
        /// handler still running, whichever side wins.
        #[test]
        fn reuse_waits_for_a_dispatch_that_is_running_the_old_handler() {
            let _serial = PROBE.exclusive();
            $run(|| {
                PROBE.install(Probe::new(1));
                let pool = fresh_pool();
                let mut owner = MsiVectorLease::allocate_from(pool).expect("owner");
                assert!(owner.register_handler(probe_handler));
                // Keeps the second slot busy, so any successful claim must be the owner's vector.
                let keep = MsiVectorLease::allocate_from(pool).expect("the other slot");
                let vector = owner.vector();
                let dispatch = thread::spawn(move || pool.dispatch(vector, run_handler(vector)));
                drop(owner);
                if let Some(next) = MsiVectorLease::allocate_from(pool) {
                    assert_eq!(next.vector(), vector);
                    assert_eq!(
                        PROBE.table().running.load(Ordering::Relaxed),
                        0,
                        "reused while the old handler is still running"
                    );
                    PROBE.table().claimed.store(1, Ordering::Relaxed);
                }
                dispatch.join().unwrap();
                drop(keep);
            });
        }

        /// Waiter registration then the epoch recheck, against a publish that
        /// bumps the epoch then reads the registration. The token is read before
        /// the producer exists, as a caller does before its custody check. A
        /// consumer that sees the epoch unchanged must be woken: a lost wake is a
        /// deadlock on the parker.
        #[test]
        fn an_armed_waiter_is_woken_by_a_racing_publish_or_sees_the_epoch() {
            const TASK: u64 = 7;
            $run(|| {
                let gate = fresh_gate();
                let parker = Arc::new(Parker::new());
                let token = gate.epoch();
                let producer = {
                    let (gate, parker) = (gate.clone(), parker.clone());
                    thread::spawn(move || {
                        gate.publish(|task| {
                            assert_eq!(task, TASK);
                            parker.wake();
                        });
                    })
                };
                assert!(gate.arm_waiter(TASK, |_| true));
                if gate.epoch() == token {
                    parker.wait();
                }
                producer.join().unwrap();
                gate.disarm_waiter(TASK);
            });
        }

        /// The owner-revocation notice sets the owner state, then swaps out and
        /// wakes the waiter. A waiter that arms, rechecks the state and still
        /// sees it live must be woken by the notice: arm and state load against
        /// state store and registration swap, a store-buffering pair.
        #[test]
        fn revoke_notice_never_strands_an_armed_waiter() {
            const TASK: u64 = 11;
            $run(|| {
                let gate = fresh_gate();
                let revoked = Arc::new(AtomicBool::new(false));
                let parker = Arc::new(Parker::new());
                let revoker = {
                    let (gate, revoked, parker) = (gate.clone(), revoked.clone(), parker.clone());
                    thread::spawn(move || {
                        revoked.store(true, Ordering::SeqCst);
                        gate.notify_owner_revoked(|task| {
                            assert_eq!(task, TASK);
                            parker.wake();
                        });
                    })
                };
                assert!(gate.arm_waiter(TASK, |_| true));
                if !revoked.load(Ordering::SeqCst) {
                    parker.wait();
                }
                revoker.join().unwrap();
                gate.disarm_waiter(TASK);
            });
        }
    };
}

mod loom_lfb_protocols {
    lf_b_helpers!(loom, lv);
    lf_b_common_tests!(loom, crate::ring3_concurrency::loom_run);
}

mod shuttle_lfb_protocols {
    lf_b_helpers!(shuttle, sv);
    lf_b_common_tests!(shuttle, crate::ring3_concurrency::shuttle_run);
    lf_b_sc_tests!(shuttle, crate::ring3_concurrency::shuttle_run);
}
