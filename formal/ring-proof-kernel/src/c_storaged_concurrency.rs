//! Stream C (Ring3 services) loom and shuttle witnesses for storaged.
//!
//! The quarantine word is the production `services/storaged/src/quarantine.rs`
//! retargeted to the tool's atomics; no model of it is written here.
macro_rules! storaged_quarantine {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/storaged_quarantine.rs"));
            }
            use source::{latch_quarantine, lift_for_new_generation, require_unquarantined_for};

            #[test]
            fn storaged_quarantine_same_generation_is_never_readmitted() {
                $run(|| {
                    let word = Arc::new(AtomicU64::new(0));
                    latch_quarantine(&word, 7);
                    let lift = {
                        let word = word.clone();
                        thread::spawn(move || lift_for_new_generation(&word, 7))
                    };
                    let admit = {
                        let word = word.clone();
                        thread::spawn(move || require_unquarantined_for(&word, 7))
                    };
                    lift.join().unwrap();
                    // The supervisor re-observes the same generation after a
                    // revoke; that is not a newer generation.
                    assert_eq!(admit.join().unwrap(), Err(libc::EIO));
                    assert_eq!(require_unquarantined_for(&word, 7), Err(libc::EIO));
                    assert_eq!(require_unquarantined_for(&word, 0), Err(libc::EIO));
                    assert_eq!(word.load(Ordering::Acquire), 7);
                });
            }

            #[test]
            fn storaged_quarantine_lift_cannot_erase_a_racing_newer_latch() {
                $run(|| {
                    let word = Arc::new(AtomicU64::new(0));
                    latch_quarantine(&word, 5);
                    let lift = {
                        let word = word.clone();
                        thread::spawn(move || lift_for_new_generation(&word, 7))
                    };
                    let latch = {
                        let word = word.clone();
                        thread::spawn(move || latch_quarantine(&word, 7))
                    };
                    lift.join().unwrap();
                    latch.join().unwrap();
                    // Generation 7 was latched after (or before) the lift for
                    // generation 7; either order leaves it quarantined.
                    assert_eq!(require_unquarantined_for(&word, 7), Err(libc::EIO));
                    assert_eq!(require_unquarantined_for(&word, 6), Err(libc::EIO));
                    assert_eq!(require_unquarantined_for(&word, 8), Ok(()));
                });
            }

            #[test]
            fn storaged_quarantine_late_older_timeout_cannot_lower_a_newer_latch() {
                $run(|| {
                    let word = Arc::new(AtomicU64::new(0));
                    let newer = {
                        let word = word.clone();
                        thread::spawn(move || latch_quarantine(&word, 9))
                    };
                    let older = {
                        let word = word.clone();
                        thread::spawn(move || latch_quarantine(&word, 7))
                    };
                    let lift = {
                        let word = word.clone();
                        thread::spawn(move || lift_for_new_generation(&word, 8))
                    };
                    newer.join().unwrap();
                    older.join().unwrap();
                    lift.join().unwrap();
                    // A lift for 8 may clear the older latch it read (7) but
                    // never the newer 9 that landed first or raced it.
                    for generation in [0, 7, 8, 9] {
                        assert_eq!(require_unquarantined_for(&word, generation), Err(libc::EIO));
                    }
                    assert_eq!(require_unquarantined_for(&word, 10), Ok(()));
                });
            }
        }
    };
}
storaged_quarantine!(loom_storaged_quarantine, loom, crate::ring3_concurrency::loom_run);
storaged_quarantine!(shuttle_storaged_quarantine, shuttle, crate::ring3_concurrency::shuttle_run);

macro_rules! storaged_proven_block {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::{Arc, RwLock};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/storaged_proven_block.rs"));
            }
            use source::{Generation, ProvenCell};

            #[derive(Clone, Copy, Debug, PartialEq)]
            struct Info {
                generation: u64,
                // Geometry content other than the generation (capacity, ...).
                stamp: u64,
            }
            impl Generation for Info {
                fn generation(&self) -> u64 {
                    self.generation
                }
            }

            struct Shared {
                cell: ProvenCell<Info>,
                // The broker's live geometry generation and content, observed
                // by `live` at the moment of the call.
                live: AtomicU64,
                live_stamp: AtomicU64,
                // Supervisor progress: 0 before revoke, 1 inside it, 2 after.
                phase: AtomicU64,
            }
            impl Shared {
                fn published(generation: u64) -> Arc<Self> {
                    let shared = Self {
                        cell: ProvenCell::new(),
                        live: AtomicU64::new(generation),
                        live_stamp: AtomicU64::new(0),
                        phase: AtomicU64::new(0),
                    };
                    shared.cell.publish(Info { generation, stamp: 0 });
                    Arc::new(shared)
                }
                fn live(&self) -> Result<Info, i32> {
                    Ok(Info {
                        generation: self.live.load(Ordering::Acquire),
                        stamp: self.live_stamp.load(Ordering::Acquire),
                    })
                }
                // The supervisor observes a successor generation: the broker
                // moves first, then the proof is revoked.
                fn successor_revokes(&self) {
                    self.live.store(2, Ordering::Release);
                    self.phase.store(1, Ordering::Release);
                    self.cell.revoke();
                    self.phase.store(2, Ordering::Release);
                }
            }

            #[test]
            fn storaged_proven_reader_never_sees_a_revoked_generation() {
                $run(|| {
                    let shared = Shared::published(1);
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            shared.successor_revokes();
                            shared.cell.publish(Info { generation: 2, stamp: 0 });
                        })
                    };
                    let reader = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let mut cache = None;
                            for _ in 0..2 {
                                let after_revoke = shared.phase.load(Ordering::Acquire) == 2;
                                match shared.cell.cached(&mut cache, || shared.live()) {
                                    Ok(info) => {
                                        assert!(info.generation == 1 || info.generation == 2);
                                        if after_revoke {
                                            assert_eq!(info.generation, 2, "served a revoked proof");
                                        }
                                    }
                                    Err(errno) => assert_eq!(errno, libc::EAGAIN),
                                }
                            }
                        })
                    };
                    supervisor.join().unwrap();
                    reader.join().unwrap();
                    // Quiescent: the successor is the only admissible proof,
                    // through the shared slot and through a thread cache.
                    let mut cache = None;
                    assert_eq!(shared.cell.cached(&mut cache, || shared.live()), Ok(Info { generation: 2, stamp: 0 }));
                    assert_eq!(shared.cell.cached(&mut cache, || shared.live()), Ok(Info { generation: 2, stamp: 0 }));
                });
            }

            #[test]
            fn storaged_proven_observed_generation_has_its_geometry() {
                $run(|| {
                    let shared = Arc::new(Shared {
                        cell: ProvenCell::new(),
                        live: AtomicU64::new(1),
                        live_stamp: AtomicU64::new(0),
                        phase: AtomicU64::new(0),
                    });
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || shared.cell.publish(Info { generation: 1, stamp: 0 }))
                    };
                    // The geometry observation is refused, so only the
                    // published slot can answer.
                    let seen = shared.cell.ready_generation();
                    let answer = shared.cell.current(|| Err(libc::EIO));
                    if seen == 1 {
                        assert_eq!(answer, Ok(Info { generation: 1, stamp: 0 }));
                    } else {
                        assert!(matches!(answer, Ok(Info { generation: 1, stamp: 0 }) | Err(libc::EIO)));
                    }
                    supervisor.join().unwrap();
                });
            }

            #[test]
            fn storaged_proven_refresh_cannot_resurrect_a_revoked_proof() {
                $run(|| {
                    let shared = Shared::published(1);
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || shared.successor_revokes())
                    };
                    let reader = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let _ = shared.cell.current(|| shared.live());
                        })
                    };
                    supervisor.join().unwrap();
                    reader.join().unwrap();
                    // No generation is published: nothing may be admitted,
                    // whatever the refresh left in the geometry slot.
                    assert_eq!(shared.cell.ready_generation(), 0);
                    assert_eq!(shared.cell.current(|| shared.live()), Err(libc::EAGAIN));
                    let mut cache = None;
                    assert_eq!(shared.cell.cached(&mut cache, || shared.live()), Err(libc::EAGAIN));
                    assert!(!shared.cell.proof_holds(shared.cell.proof_sequence(), 1));
                });
            }

            #[test]
            fn storaged_proven_stale_refresh_is_ignored_after_successor_publish() {
                $run(|| {
                    let shared = Shared::published(1);
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            shared.successor_revokes();
                            shared.cell.publish(Info { generation: 2, stamp: 0 });
                        })
                    };
                    let reader = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let _ = shared.cell.current(|| shared.live());
                        })
                    };
                    supervisor.join().unwrap();
                    reader.join().unwrap();
                    // The refresh may have stored generation 1 geometry after
                    // the successor was published; it must not be served.
                    assert_eq!(shared.cell.current(|| shared.live()), Ok(Info { generation: 2, stamp: 0 }));
                    let mut cache = Some((0, Info { generation: 1, stamp: 0 }));
                    assert_eq!(shared.cell.cached(&mut cache, || shared.live()), Ok(Info { generation: 2, stamp: 0 }));
                });
            }

            // Same-generation recovery: the proof is revoked, the media barrier
            // is rerun and the generation is republished with the geometry the
            // broker reports after it.
            fn same_generation_reproof(shared: &Shared) {
                shared.phase.store(1, Ordering::Release);
                shared.cell.revoke();
                shared.phase.store(2, Ordering::Release);
                shared.live_stamp.store(1, Ordering::Release);
                shared.cell.publish(Info { generation: 1, stamp: 1 });
            }

            #[test]
            fn storaged_proven_cache_proof_does_not_survive_revoke() {
                $run(|| {
                    let shared = Shared::published(1);
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || same_generation_reproof(&shared))
                    };
                    // The proof begins, the broker is consulted, then it is
                    // re-validated, exactly as the BLOCK_INFO handler does.
                    let seq = shared.cell.proof_sequence();
                    // Zero after the read: the revoke had not started, so the
                    // proof began on the proof being revoked.
                    let began_on_old_proof = shared.phase.load(Ordering::Acquire) == 0;
                    let revoke_completed = shared.phase.load(Ordering::Acquire) == 2;
                    let holds = shared.cell.proof_holds(seq, 1);
                    if began_on_old_proof && revoke_completed {
                        assert!(!holds, "a clean-cache proof survived a completed revoke");
                    }
                    supervisor.join().unwrap();
                    if began_on_old_proof {
                        // The generation is published again, but not this proof.
                        assert!(!shared.cell.proof_holds(seq, 1));
                    }
                    assert!(shared.cell.proof_holds(shared.cell.proof_sequence(), 1));
                });
            }

            #[test]
            fn storaged_proven_same_generation_reproof_replaces_cached_geometry() {
                $run(|| {
                    let shared = Shared::published(1);
                    let mut cache = None;
                    assert_eq!(
                        shared.cell.cached(&mut cache, || shared.live()),
                        Ok(Info { generation: 1, stamp: 0 })
                    );
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || same_generation_reproof(&shared))
                    };
                    // A call overlapping the reproof may answer with either
                    // geometry; only the quiescent state is asserted.
                    let _ = shared.cell.cached(&mut cache, || shared.live());
                    supervisor.join().unwrap();
                    assert_eq!(
                        shared.cell.cached(&mut cache, || shared.live()),
                        Ok(Info { generation: 1, stamp: 1 })
                    );
                    let mut fresh = None;
                    assert_eq!(
                        shared.cell.cached(&mut fresh, || shared.live()),
                        Ok(Info { generation: 1, stamp: 1 })
                    );
                });
            }

            #[test]
            fn storaged_proven_late_observation_cannot_overwrite_a_reproof() {
                $run(|| {
                    let shared = Shared::published(1);
                    // A request that found the generation unproven observes the
                    // broker, then stores its observation: it must not land over
                    // geometry the supervisor published in between.
                    let supervisor = {
                        let shared = shared.clone();
                        thread::spawn(move || same_generation_reproof(&shared))
                    };
                    let reader = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let _ = shared.cell.current(|| shared.live());
                        })
                    };
                    supervisor.join().unwrap();
                    reader.join().unwrap();
                    assert_eq!(
                        shared.cell.current(|| shared.live()),
                        Ok(Info { generation: 1, stamp: 1 })
                    );
                });
            }
        }
    };
}
storaged_proven_block!(loom_storaged_proven, loom, crate::ring3_concurrency::loom_run);
storaged_proven_block!(shuttle_storaged_proven, shuttle, crate::ring3_concurrency::shuttle_run);
