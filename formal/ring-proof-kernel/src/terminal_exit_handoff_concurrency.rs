//! The real Terminal50 admission/rollback policy with a modeled row lock,
//! exact key comparison and terminal consumer. No physical CPU/IRQ modeling.
macro_rules! terminal_exit_handoff {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_ps2::$variant::ps2_current_stop_handoff::{Admission, Handoff, Phase};
            use $tool::{sync::{Arc, Mutex}, thread};

            const ORIGINAL: u64 = 41;
            const LOCAL_REASON: u64 = 15;
            const REMOTE_REASON: u64 = 27;

            struct Record {
                uid: u64,
                reason: u64,
                handoff: Handoff,
            }

            #[derive(Default)]
            struct Row {
                producer: Option<Record>,
                published: Option<(u64, u64)>,
                claimed: bool,
            }

            impl Row {
                fn admit(&mut self, uid: u64, current: bool) -> Admission {
                    let exact = current && self.producer.as_ref().is_some_and(|r| r.uid == uid);
                    let vacant = self.producer.is_none() && self.published.is_none();
                    Handoff::admit(self.producer.as_mut().map(|r| &mut r.handoff), exact, vacant)
                }

                fn rollback(&mut self) {
                    let r = self.producer.as_mut().unwrap();
                    assert_eq!(r.reason, REMOTE_REASON);
                    assert_eq!(r.handoff.phase, Phase::Reserved);
                    if r.handoff.rollback(false, None).is_none() {
                        self.producer = None;
                    }
                }

                fn publish(&mut self) {
                    let r = self.producer.take().unwrap();
                    assert!(self.published.replace((r.uid, r.reason)).is_none());
                }
            }

            fn race(remote_publishes: bool, initial: Option<Phase>) {
                $run(move || {
                    let row = Arc::new(Mutex::new(Row { producer: Some(Record {
                        uid: ORIGINAL, reason: REMOTE_REASON, handoff: Handoff::reserved(),
                    }), ..Row::default() }));
                    if let Some(origin) = initial {
                        let mut row = row.lock().unwrap();
                        row.producer.as_mut().unwrap().handoff.phase = Phase::Claimed;
                        assert!(matches!(origin, Phase::WaitingExecutor | Phase::Deferred));
                    }
                    let peer = {
                        let row = row.clone();
                        thread::spawn(move || {
                            let mut row = row.lock().unwrap();
                            if remote_publishes {
                                row.publish();
                            } else if let Some(origin) = initial {
                                let r = row.producer.as_mut().unwrap();
                                assert_eq!(r.handoff.rollback(false, Some(origin)), Some(origin));
                            } else {
                                row.rollback();
                            }
                        })
                    };
                    let reason = {
                        let mut row = row.lock().unwrap();
                        match row.admit(ORIGINAL, true) {
                            Admission::Joined => row.producer.as_ref().unwrap().reason,
                            Admission::Reserve => {
                                row.producer = Some(Record {
                                    uid: ORIGINAL, reason: LOCAL_REASON, handoff: Handoff::reserved(),
                                });
                                row.publish();
                                LOCAL_REASON
                            }
                            Admission::Refused => {
                                // The fallback checks the already published
                                // terminal owner of the retained Current UID.
                                assert_eq!(row.published, Some((ORIGINAL, REMOTE_REASON)));
                                REMOTE_REASON
                            }
                        }
                    };
                    peer.join().unwrap();
                    let drain = |r: Arc<Mutex<Row>>| thread::spawn(move || {
                        let mut row = r.lock().unwrap();
                        let deferred = row.producer.as_ref().is_some_and(|r| {
                            matches!(r.handoff.phase, Phase::Parked | Phase::WaitingExecutor | Phase::Deferred)
                        });
                        if deferred {
                            assert!(!row.claimed);
                            row.claimed = true;
                            row.publish();
                        }
                    });
                    let a = drain(row.clone());
                    let b = drain(row.clone());
                    a.join().unwrap();
                    b.join().unwrap();
                    let row = row.lock().unwrap();
                    assert_eq!(row.published, Some((ORIGINAL, reason)), "acknowledged Current exit lost its stop");
                    assert!(row.producer.is_none());
                });
            }

            #[test]
            fn terminal_exit_handoff_survives_remote_untouched_rollback() { race(false, None); }

            #[test]
            fn terminal_exit_handoff_can_observe_remote_publication_instead_of_joining() { race(true, None); }

            #[test]
            fn terminal_exit_handoff_restores_the_existing_claim_origin() {
                race(false, Some(Phase::WaitingExecutor));
                race(false, Some(Phase::Deferred));
            }

            #[test]
            fn terminal_exit_handoff_refuses_stale_non_current_and_poisoned_records() {
                $run(|| {
                    let mut row = Row { producer: Some(Record {
                        uid: ORIGINAL, reason: REMOTE_REASON, handoff: Handoff::reserved(),
                    }), ..Row::default() };
                    assert_eq!(row.admit(ORIGINAL + 1, true), Admission::Refused);
                    assert_eq!(row.admit(ORIGINAL, false), Admission::Refused);
                    row.rollback();
                    assert!(row.producer.is_none());
                    let mut h = Handoff::reserved();
                    assert_eq!(Handoff::admit(Some(&mut h), true, false), Admission::Joined);
                    // Abandonment after effects never turns into a retryable
                    // parked record, even when Current joined before that.
                    assert_eq!(h.rollback(true, None), Some(Phase::Poisoned));
                    assert_eq!(Handoff::admit(Some(&mut h), true, false), Admission::Refused);
                });
            }
        }
    };
}

terminal_exit_handoff!(loom_terminal_exit, lv, loom, crate::ring3_concurrency::loom_run);
terminal_exit_handoff!(shuttle_terminal_exit, sv, shuttle, crate::ring3_concurrency::shuttle_run);
