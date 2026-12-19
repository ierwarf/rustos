//! Production publication state, with the waiter registry and scheduler
//! represented by model mutexes and stored park tokens. No timer rescues a
//! lost notification. Kernel/FD effects still need native and KVM witnesses.
macro_rules! ui_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_ui::$variant::{
                ui_input_level::InputReadiness,
                ui_wake::{UiEventArm, UiWakeEpoch, WaylandReadinessEdge},
            };
            use $tool::sync::{Arc, Condvar, Mutex, atomic::{AtomicUsize, Ordering}};
            use $tool::thread;

            // Explicit stored token: the same check/consume on both model
            // engines. Also serves as a capacity-one acknowledgement mailbox.
            #[derive(Default)]
            struct Token(Mutex<bool>, Condvar);

            impl Token {
                fn signal(&self) {
                    *self.0.lock().unwrap() = true;
                    self.1.notify_one();
                }

                fn wait(&self) {
                    let mut pending = self.0.lock().unwrap();
                    while !*pending { pending = self.1.wait(pending).unwrap(); }
                    *pending = false;
                }
            }

            #[test]
            fn ui_main_park_cannot_miss_two_coalescing_publications() {
                $run(|| {
                    let state = Arc::new((UiWakeEpoch::new(), AtomicUsize::new(0), Token::default()));
                    let spawn = |bit| {
                        let state = Arc::clone(&state);
                        thread::spawn(move || {
                            state.1.fetch_or(bit, Ordering::Release);
                            state.0.signal(|| state.2.signal());
                        })
                    };
                    let a = spawn(1);
                    let b = spawn(2);
                    let mut seen = 0;
                    while state.1.load(Ordering::Acquire) != 3 {
                        if !state.0.changed(&mut seen) && !state.0.changed(&mut seen) {
                            state.2.wait();
                        }
                    }
                    a.join().unwrap();
                    b.join().unwrap();
                });
            }

            #[test]
            fn ui_composed_work_arm_cannot_miss_the_last_publication() {
                $run(|| {
                    let state = Arc::new((UiWakeEpoch::new(), UiEventArm::new(),
                                         AtomicUsize::new(1), Token::default()));
                    // The hint observed on a previous turn, not a sample taken
                    // after the last userspace workload generation recheck.
                    let prior_hint = state.2.load(Ordering::Acquire);
                    let producer = {
                        let state = state.clone();
                        thread::spawn(move || {
                            state.0.signal(|| {
                                if state.1.should_signal() {
                                    state.2.fetch_add(1, Ordering::Release);
                                    state.3.signal();
                                }
                            });
                        })
                    };
                    let mut seen = 0;
                    if !state.0.changed(&mut seen) {
                        state.1.arm();
                        if !state.0.changed(&mut seen) {
                            if state.2.load(Ordering::Acquire) == prior_hint {
                                state.3.wait();
                            }
                            assert!(state.0.changed(&mut seen));
                        }
                        state.1.disarm();
                    }
                    producer.join().unwrap();
                    assert_eq!(seen, 1);
                });
            }

            #[test]
            fn ui_wayland_ack_requires_a_claimed_edge() {
                $run(|| {
                    let edge = Arc::new(WaylandReadinessEdge::new());
                    let producer = {
                        let edge = edge.clone();
                        thread::spawn(move || edge.publish())
                    };
                    let first = edge.claim();
                    producer.join().unwrap();
                    // A worker publishing after the callback-only turn's
                    // claim still owns its edge. No acknowledgement can be
                    // minted from that turn; the next dispatch must claim it.
                    let second = edge.claim();
                    assert_ne!(first.is_some(), second.is_some());
                    let permit = first.or(second).unwrap();
                    assert!(!edge.pending());
                    permit.acknowledge(|| assert!(edge.claim().is_none()));
                });
            }

            #[test]
            fn ui_wayland_callback_turn_cannot_strand_backend_readiness() {
                $run(|| {
                    let state = Arc::new((
                        WaylandReadinessEdge::new(), UiWakeEpoch::new(),
                        Token::default(), Token::default(),
                    ));
                    let producer = {
                        let state = state.clone();
                        thread::spawn(move || {
                            for _ in 0..2 {
                                state.0.publish();
                                state.1.signal(|| state.2.signal());
                                state.3.wait();
                            }
                        })
                    };
                    let mut observed = 0;
                    for expected in 1..=2 {
                        let permit = loop {
                            // A callback-only turn may run before publication,
                            // but cannot acknowledge without the exact claim.
                            if let Some(permit) = state.0.claim() {
                                break permit;
                            }
                            if state.1.changed(&mut observed) {
                                if observed >= expected {
                                    assert!(state.0.pending());
                                }
                            } else {
                                state.2.wait();
                            }
                        };
                        assert!(!state.0.pending());
                        permit.acknowledge(|| state.3.signal());
                    }
                    producer.join().unwrap();
                    assert_eq!(state.1.snapshot(), 2);
                    assert!(state.0.claim().is_none());
                });
            }

            #[test]
            fn ui_input_restart_does_not_strand_the_first_ready_event() {
                $run(|| {
                    let mut levels = InputReadiness::new();
                    levels.activate(1);
                    levels.publish(1, 0, 100, false).unwrap();
                    let obsolete = levels.level(1, 0).unwrap().revision;
                    let levels = Arc::new(Mutex::new((1, levels)));
                    let waiter = Arc::new(Mutex::new(None::<u64>));
                    let successor = {
                        let levels = levels.clone();
                        let waiter = waiter.clone();
                        let owner = thread::current();
                        thread::spawn(move || {
                            {
                                let (epoch, levels) = &mut *levels.lock().unwrap();
                                *epoch = 3;
                                levels.activate(*epoch);
                            }
                            // Revoke wakes enrolled waiters; the scan/register
                            // race itself is closed by the second scan.
                            if waiter.lock().unwrap().take().is_some() { owner.unpark(); }
                            let revision = levels.lock().unwrap().1.publish(3, 0, 2, true).unwrap();
                            assert!(revision > obsolete);
                            let mut registered = waiter.lock().unwrap();
                            if registered.is_some_and(|seen| seen < revision) {
                                *registered = None;
                                owner.unpark();
                            }
                        })
                    };
                    let stale = {
                        let levels = levels.clone();
                        thread::spawn(move || {
                            let (epoch, levels) = &mut *levels.lock().unwrap();
                            let published = levels.publish(1, 0, 101, false);
                            assert_eq!(published.is_some(), *epoch == 1);
                        })
                    };
                    let scan = || {
                        let (epoch, levels) = &*levels.lock().unwrap();
                        let level = levels.level(*epoch, 0).unwrap();
                        (level.ready, level.revision)
                    };
                    loop {
                        let (ready, seen) = scan();
                        if ready { break; }
                        *waiter.lock().unwrap() = Some(seen);
                        if scan() == (false, seen) && waiter.lock().unwrap().is_some() {
                            thread::park();
                        }
                        waiter.lock().unwrap().take();
                    }
                    successor.join().unwrap();
                    stale.join().unwrap();
                    assert!(scan().0);
                });
            }

            #[test]
            fn ui_input_rejects_a_late_empty_snapshot() {
                $run(|| {
                    let mut levels = InputReadiness::new();
                    levels.activate(1);
                    let levels = Arc::new(Mutex::new(levels));
                    let late_empty = {
                        let levels = levels.clone();
                        thread::spawn(move || { levels.lock().unwrap().publish(1, 1, 2, false); })
                    };
                    assert!(levels.lock().unwrap().publish(1, 1, 3, true).is_some());
                    late_empty.join().unwrap();
                    assert!(levels.lock().unwrap().level(1, 1).unwrap().ready);
                    assert!(!levels.lock().unwrap().level(1, 0).unwrap().ready);
                });
            }
        }
    };
}

ui_concurrency!(loom_ui, lv, loom, crate::ring3_concurrency::loom_run);
ui_concurrency!(shuttle_ui, sv, shuttle, crate::ring3_concurrency::shuttle_run);
