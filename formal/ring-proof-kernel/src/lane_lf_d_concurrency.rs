//! loom and shuttle tests of lane_lf agent d (see ../../ring-proofs.d/lf_d.tsv).
//!
//! Two protocol words of the scheduler's per-CPU state, extracted into core-only
//! files so these models run the shipped code: the paired-execution control word
//! (`scheduler/pair/control.rs`) and the dispatch turn phase word with its claim
//! announcement (`cpu_local/dispatch_turn/turn_phase.rs`).
//!
//! `post_break_flags` decides inside a `fetch_update` closure that performs atomic
//! loads, so the pair tests are loom only: shuttle 0.9.1 does not run that closure
//! atomically (see lane_lf_concurrency.rs).

mod loom_lfd_pair {
    use crate::lane_lf::lv::lfd_pair_control::{FLAG_WAKE_PARTNER, PHASE_BREAKING, PairControl, current_phase};
    use loom::sync::Arc;
    use loom::thread;

    const PARTNER: usize = 3;
    const PARTNER_GEN: u64 = 7;
    const SUCCESSOR: usize = 5;
    const SUCCESSOR_GEN: u64 = 11;

    /// A live pair whose partner is (`PARTNER`, `PARTNER_GEN`).
    fn live_pair() -> PairControl {
        let ctrl = PairControl::new();
        assert!(ctrl.begin_prepare().is_some(), "a fresh descriptor is vacant");
        ctrl.publish_partner(PARTNER, PARTNER_GEN);
        ctrl.make_live();
        ctrl
    }

    /// A remote wake post for the exact partner identity the waiter last saw.
    #[test]
    fn a_break_post_is_recorded_iff_the_dissolve_captures_it() {
        crate::ring3_concurrency::loom_run(|| {
            let ctrl = Arc::new(live_pair());
            let remote = {
                let ctrl = ctrl.clone();
                thread::spawn(move || ctrl.post_break_flags(PARTNER, PARTNER_GEN, FLAG_WAKE_PARTNER))
            };
            let owner = {
                let ctrl = ctrl.clone();
                thread::spawn(move || ctrl.begin_break())
            };
            let posted = remote.join().unwrap();
            let captured = owner.join().unwrap().expect("a live pair dissolves once");
            assert_eq!(
                posted,
                captured & FLAG_WAKE_PARTNER != 0,
                "a recorded wake must be captured by the dissolve, and a refused one must not be"
            );
            assert_eq!(current_phase(ctrl.load()), PHASE_BREAKING);
        });
    }

    /// The owner's warm switch replaces the partner. A wake posted for the old partner
    /// must be captured by a dissolve that still names that partner, or be refused: it
    /// must never be delivered to the successor. The owner runs the production order
    /// (admit the switch while no break is recorded, publish the successor, dissolve).
    /// Without the switching window, loom found a post that read the old partner before
    /// the owner published the successor and won its CAS after it: the wake reached the
    /// successor's dissolve.
    #[test]
    fn a_break_request_never_outlives_the_partner_it_named() {
        crate::ring3_concurrency::loom_run(|| {
            let ctrl = Arc::new(live_pair());
            let remote = {
                let ctrl = ctrl.clone();
                thread::spawn(move || ctrl.post_break_flags(PARTNER, PARTNER_GEN, FLAG_WAKE_PARTNER))
            };
            let owner = {
                let ctrl = ctrl.clone();
                thread::spawn(move || {
                    if ctrl.begin_switch() {
                        ctrl.end_switch(SUCCESSOR, SUCCESSOR_GEN);
                    }
                    let captured = ctrl.begin_break().expect("a live pair dissolves once");
                    (captured, ctrl.holds_partner(PARTNER, PARTNER_GEN))
                })
            };
            let posted = remote.join().unwrap();
            let (captured, old_partner_held) = owner.join().unwrap();
            assert_eq!(
                posted,
                captured & FLAG_WAKE_PARTNER != 0,
                "a recorded wake must be captured by the dissolve, and a refused one must not be"
            );
            if captured & FLAG_WAKE_PARTNER != 0 {
                assert!(old_partner_held, "a wake for the old partner was delivered to the new one");
            }
        });
    }

    /// A stale post for a previous owner generation of the same slot must not land on
    /// a pair formed after the old one dissolved.
    #[test]
    fn a_stale_generation_post_never_lands_on_a_reformed_pair() {
        crate::ring3_concurrency::loom_run(|| {
            let ctrl = Arc::new(live_pair());
            let stale = {
                let ctrl = ctrl.clone();
                thread::spawn(move || ctrl.post_break_flags(PARTNER, PARTNER_GEN, FLAG_WAKE_PARTNER))
            };
            let owner = {
                let ctrl = ctrl.clone();
                thread::spawn(move || {
                    let _ = ctrl.begin_break().expect("a live pair dissolves once");
                    ctrl.vacate();
                    assert!(ctrl.begin_prepare().is_some());
                    ctrl.publish_partner(PARTNER, SUCCESSOR_GEN);
                    ctrl.make_live();
                })
            };
            let _ = stale.join().unwrap();
            owner.join().unwrap();
            assert_eq!(
                ctrl.load() & FLAG_WAKE_PARTNER,
                0,
                "a stale generation marked the reformed pair"
            );
            assert!(ctrl.holds_partner(PARTNER, SUCCESSOR_GEN));
        });
    }
}

macro_rules! lfd_turn_claim_announcement {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfd_turn_phase::TurnPhase;
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicBool, AtomicU64, Ordering};
            use $tool::thread;

            const SLOT: usize = 9;
            const IDLE: u64 = 0;
            const RUNNING: u64 = 1;

            /// The owner CAS that claims a slot happens after the announcement. A remote
            /// that sees the slot Running must see the announcement, or the installation
            /// that ends it (the ghost flag is set before the announcement is cleared).
            #[test]
            fn a_claim_announcement_is_seen_by_whoever_sees_the_claimed_owner() {
                $run(|| {
                    let turn = Arc::new(TurnPhase::new());
                    let owner = Arc::new(AtomicU64::new(IDLE));
                    let installed = Arc::new(AtomicBool::new(false));
                    let claimant = {
                        let (turn, owner, installed) = (turn.clone(), owner.clone(), installed.clone());
                        thread::spawn(move || {
                            assert!(turn.begin());
                            turn.announce(SLOT);
                            owner
                                .compare_exchange(IDLE, RUNNING, Ordering::AcqRel, Ordering::Acquire)
                                .expect("the sole claimant wins the owner word");
                            installed.store(true, Ordering::Release);
                            turn.publish_installed();
                        })
                    };
                    let remote = {
                        let (turn, owner, installed) = (turn.clone(), owner.clone(), installed.clone());
                        thread::spawn(move || {
                            if owner.load(Ordering::Acquire) == RUNNING {
                                let announced = turn.claims(SLOT);
                                let done = installed.load(Ordering::Acquire);
                                assert!(
                                    announced || done,
                                    "a remote saw the claimed owner with neither the announcement nor the installation"
                                );
                            }
                        })
                    };
                    claimant.join().unwrap();
                    remote.join().unwrap();
                });
            }
        }
    };
}

lfd_turn_claim_announcement!(loom_lfd_turn, lv, loom, crate::ring3_concurrency::loom_run);
lfd_turn_claim_announcement!(shuttle_lfd_turn, sv, shuttle, crate::ring3_concurrency::shuttle_run);

macro_rules! lfd_turn_admission {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfd_turn_phase::TurnPhase;
            use $tool::sync::Arc;
            use $tool::thread;

            /// Two producers race to open the CPU's turn: exactly one admission.
            /// After the publication, two consumers race the RSP commit: exactly one.
            #[test]
            fn a_turn_admits_one_producer_and_one_consumer() {
                $run(|| {
                    let turn = Arc::new(TurnPhase::new());
                    let first = {
                        let turn = turn.clone();
                        thread::spawn(move || turn.begin())
                    };
                    let second = {
                        let turn = turn.clone();
                        thread::spawn(move || turn.begin())
                    };
                    let (first, second) = (first.join().unwrap(), second.join().unwrap());
                    assert!(first ^ second, "exactly one producer opens the turn");
                    assert!(turn.seal());
                    turn.publish_installed();
                    let consumer = {
                        let turn = turn.clone();
                        thread::spawn(move || turn.begin_commit())
                    };
                    let direct = turn.begin_commit();
                    let via_thread = consumer.join().unwrap();
                    assert!(direct ^ via_thread, "exactly one consumer commits the RSP");
                    turn.finish_commit();
                    assert!(!turn.claims(0), "a finished turn leaves no claim behind");
                });
            }
        }
    };
}

lfd_turn_admission!(loom_lfd_turn_admission, lv, loom, crate::ring3_concurrency::loom_run);
lfd_turn_admission!(shuttle_lfd_turn_admission, sv, shuttle, crate::ring3_concurrency::shuttle_run);
