//! loom and shuttle tests of lane_mm2 (see `lane!` in lib.rs).
//!
//! One body, two schedulers per macro, as in `ring3_concurrency.rs`. The frame
//! source table is a pure Acquire/Release protocol (one CAS-guarded word per
//! slot plus a CAS-pushed ready stack), so every test runs under loom, which
//! checks the weak-memory outcomes, and under shuttle, which explores many more
//! schedules of the larger thread counts.

/// loom runner with room for the setup that precedes the racing threads.
#[cfg(test)]
pub(crate) fn mm2_loom_run(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.max_branches = 100_000;
    builder.check(f);
}

macro_rules! mm2_source_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm2::kv::frame_capability::FRAME_RIGHT_READ;
            use crate::lane_mm2::$src::mm2_frame_source::{
                FrameSourceError, FrameSourceKey, FrameSourceOwner, Table, handle,
            };
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            const OWNER: FrameSourceOwner = FrameSourceOwner { service_slot: 7, service_generation: 11 };
            const KEY: FrameSourceKey = FrameSourceKey {
                namespace: 2,
                object: 3,
                object_generation: 4,
                content_generation: 5,
                page_offset: 4096,
            };

            fn publish(table: &Table<1>, frame: u64) -> Result<u64, FrameSourceError> {
                table.publish(OWNER, KEY, FRAME_RIGHT_READ, 9, |_| Ok(frame))
            }

            fn drain(table: &Table<1>, into: &Mutex<std::vec::Vec<(u64, u64, usize)>>) -> usize {
                table.reclaim(4, |frame, token, group| into.lock().unwrap().push((frame, token, group)))
            }

            #[test]
            fn source_live_word_publishes_payload_to_a_racing_pin() {
                use $tool::sync::atomic::AtomicU64;

                $run(|| {
                    let table = Arc::new(Table::<1>::new());
                    let board = Arc::new(AtomicU64::new(0));
                    let publisher = {
                        let (table, board) = (table.clone(), board.clone());
                        thread::spawn(move || {
                            let token = publish(&table, 0x1000).unwrap();
                            board.store(token, Ordering::Relaxed);
                        })
                    };
                    // The announcement carries the token, not the payload's
                    // visibility. An admitted pin must acquire that from LIVE.
                    let token = board.load(Ordering::Relaxed);
                    if token != 0 {
                        match table.pin(token, OWNER, KEY, FRAME_RIGHT_READ) {
                            Ok(pin) => {
                                assert_eq!(pin.source.frame, 0x1000);
                                assert_eq!(pin.source.group, 9);
                            }
                            Err(FrameSourceError::Stale) => {} // can miss the Live word itself
                            Err(error) => panic!("a live token exposed a torn source: {error:?}"),
                        }
                    }
                    publisher.join().unwrap();
                    let token = board.load(Ordering::Relaxed);
                    assert_eq!(table.pin(token, OWNER, KEY, FRAME_RIGHT_READ).unwrap().source.frame, 0x1000);
                });
            }

            /// A pin racing the owner's retirement: an admitted pin reads the
            /// published source, the retirement closes admission for good, and
            /// whichever of the two drops the last reference queues the slot
            /// exactly once for cold reclamation.
            #[test]
            fn source_pin_never_outlives_retirement_and_slot_queues_once() {
                $run(|| {
                    let table = Arc::new(Table::<1>::new());
                    let token = publish(&table, 0x1000).unwrap();
                    let pinner = {
                        let table = table.clone();
                        thread::spawn(move || match table.pin(token, OWNER, KEY, FRAME_RIGHT_READ) {
                            Ok(pin) => {
                                assert_eq!(pin.source.frame, 0x1000, "pin saw an unpublished frame");
                                assert_eq!(pin.source.group, 9);
                                assert_eq!(pin.source.key, KEY);
                                true
                            }
                            Err(FrameSourceError::Stale) => false,
                            Err(other) => panic!("pin failed with {other:?}"),
                        })
                    };
                    let retirer = {
                        let table = table.clone();
                        thread::spawn(move || table.retire(token, OWNER))
                    };
                    let _pinned = pinner.join().unwrap();
                    assert_eq!(retirer.join().unwrap(), Ok(()));
                    assert_eq!(table.pin(token, OWNER, KEY, FRAME_RIGHT_READ).err(), Some(FrameSourceError::Stale));
                    let released = Mutex::new(std::vec::Vec::new());
                    assert_eq!(drain(&table, &released), 1, "the retired slot was not queued exactly once");
                    assert_eq!(drain(&table, &released), 0);
                    assert_eq!(*released.lock().unwrap(), std::vec![(0x1000, token, 9)]);
                });
            }

            /// Retirement, a pin and a cold reclaimer race, then the slot is
            /// republished: the reclaimer releases the source exactly once, and
            /// the old token never pins the new tenant.
            #[test]
            fn source_reclaim_races_retire_and_never_crosses_generations() {
                $run(|| {
                    let table = Arc::new(Table::<1>::new());
                    let released = Arc::new(Mutex::new(std::vec::Vec::new()));
                    let old = publish(&table, 0x1000).unwrap();
                    let retirer = {
                        let table = table.clone();
                        thread::spawn(move || table.retire(old, OWNER).unwrap())
                    };
                    let pinner = {
                        let table = table.clone();
                        thread::spawn(move || {
                            if let Ok(pin) = table.pin(old, OWNER, KEY, FRAME_RIGHT_READ) {
                                assert_eq!(pin.source.frame, 0x1000);
                            }
                        })
                    };
                    let reclaimer = {
                        let table = table.clone();
                        let released = released.clone();
                        thread::spawn(move || {
                            let mut total = 0;
                            for _ in 0..2 {
                                total += drain(&table, &released);
                            }
                            total
                        })
                    };
                    retirer.join().unwrap();
                    pinner.join().unwrap();
                    let concurrent = reclaimer.join().unwrap();
                    let late = drain(&table, &released);
                    assert_eq!(concurrent + late, 1, "released {concurrent} + {late} times");
                    assert_eq!(*released.lock().unwrap(), std::vec![(0x1000, old, 9)]);
                    let new = publish(&table, 0x2000).unwrap();
                    assert_eq!(new, handle(0, 2), "the slot did not return under the next generation");
                    assert_eq!(table.pin(old, OWNER, KEY, FRAME_RIGHT_READ).err(), Some(FrameSourceError::Stale));
                    assert_eq!(table.pin(new, OWNER, KEY, FRAME_RIGHT_READ).unwrap().source.frame, 0x2000);
                });
            }

            /// Two retirers and a pinner: exactly one retirement wins, and the
            /// slot is queued once no matter who drops the last reference.
            #[test]
            fn source_racing_retirements_close_the_owner_reference_once() {
                $run(|| {
                    let table = Arc::new(Table::<1>::new());
                    let token = publish(&table, 0x1000).unwrap();
                    let wins = Arc::new(AtomicUsize::new(0));
                    let mut threads = std::vec::Vec::new();
                    for _ in 0..2 {
                        let table = table.clone();
                        let wins = wins.clone();
                        threads.push(thread::spawn(move || match table.retire(token, OWNER) {
                            Ok(()) => {
                                wins.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(FrameSourceError::Stale) => {}
                            Err(other) => panic!("retire failed with {other:?}"),
                        }));
                    }
                    {
                        let table = table.clone();
                        threads.push(thread::spawn(move || {
                            let _ = table.pin(token, OWNER, KEY, FRAME_RIGHT_READ);
                        }));
                    }
                    for thread in threads {
                        thread.join().unwrap();
                    }
                    assert_eq!(wins.load(Ordering::Relaxed), 1, "owner reference released {} times", wins.load(Ordering::Relaxed));
                    let released = Mutex::new(std::vec::Vec::new());
                    assert_eq!(drain(&table, &released), 1);
                    assert_eq!(*released.lock().unwrap(), std::vec![(0x1000, token, 9)]);
                });
            }

            /// Two cold reclaimers race over a queue of two retired sources:
            /// the reclaim lock admits one at a time, a loser leaves the queue
            /// alone, and every source is released exactly once overall.
            #[test]
            fn source_concurrent_reclaimers_release_each_slot_once() {
                $run(|| {
                    let table = Arc::new(Table::<2>::new());
                    let released = Arc::new(Mutex::new(std::vec::Vec::new()));
                    let a = table.publish(OWNER, KEY, FRAME_RIGHT_READ, 9, |_| Ok(0x1000)).unwrap();
                    let b = table.publish(OWNER, KEY, FRAME_RIGHT_READ, 9, |_| Ok(0x2000)).unwrap();
                    table.retire(a, OWNER).unwrap();
                    table.retire(b, OWNER).unwrap();
                    let reclaimers: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let table = table.clone();
                            let released = released.clone();
                            thread::spawn(move || {
                                // Budget one: a winner leaves a backlog for the next pass.
                                table.reclaim(1, |frame, token, group| released.lock().unwrap().push((frame, token, group)))
                            })
                        })
                        .collect();
                    let concurrent: usize = reclaimers.into_iter().map(|r| r.join().unwrap()).sum();
                    let rest = table.reclaim(4, |frame, token, group| released.lock().unwrap().push((frame, token, group)));
                    assert_eq!(concurrent + rest, 2, "{concurrent} + {rest} reclaimed");
                    let mut got = released.lock().unwrap().clone();
                    got.sort();
                    let mut want = std::vec![(0x1000, a, 9), (0x2000, b, 9)];
                    want.sort();
                    assert_eq!(got, want, "a source was released twice or lost");
                });
            }

            /// A provider's exit sweep retires exactly its own sources while a
            /// pin and another service's source are in flight.
            #[test]
            fn source_owner_retirement_is_exact_under_races() {
                $run(|| {
                    let other = FrameSourceOwner { service_slot: 8, service_generation: 11 };
                    let table = Arc::new(Table::<2>::new());
                    let mine = table.publish(OWNER, KEY, FRAME_RIGHT_READ, 9, |_| Ok(0x1000)).unwrap();
                    let theirs = table.publish(other, KEY, FRAME_RIGHT_READ, 9, |_| Ok(0x2000)).unwrap();
                    let sweeper = {
                        let table = table.clone();
                        thread::spawn(move || table.retire_owner(OWNER))
                    };
                    let pinner = {
                        let table = table.clone();
                        thread::spawn(move || {
                            if let Ok(pin) = table.pin(mine, OWNER, KEY, FRAME_RIGHT_READ) {
                                assert_eq!(pin.source.frame, 0x1000);
                            }
                            // The other service's source is never touched by the sweep.
                            assert_eq!(table.pin(theirs, other, KEY, FRAME_RIGHT_READ).unwrap().source.frame, 0x2000);
                        })
                    };
                    assert_eq!(sweeper.join().unwrap(), 1, "the sweep retired a foreign or no source");
                    pinner.join().unwrap();
                    let released = Mutex::new(std::vec::Vec::new());
                    assert_eq!(table.reclaim(4, |f, t, g| released.lock().unwrap().push((f, t, g))), 1);
                    assert_eq!(*released.lock().unwrap(), std::vec![(0x1000, mine, 9)]);
                    assert!(table.pin(theirs, other, KEY, FRAME_RIGHT_READ).is_ok());
                });
            }

            /// Racing publishers on a one-slot table: one wins the slot and its
            /// supplier runs once; the other is refused without running its
            /// supplier (no frame is allocated for a slot that was never owned).
            #[test]
            fn source_publishers_race_for_one_slot_and_supply_once() {
                $run(|| {
                    let table = Arc::new(Table::<1>::new());
                    let supplied = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (0..2_u64)
                        .map(|who| {
                            let table = table.clone();
                            let supplied = supplied.clone();
                            thread::spawn(move || {
                                table.publish(OWNER, KEY, FRAME_RIGHT_READ, 9, |_| {
                                    supplied.fetch_add(1, Ordering::Relaxed);
                                    Ok(0x1000 * (who + 1))
                                })
                            })
                        })
                        .collect();
                    let results: std::vec::Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
                    let won = results.iter().filter(|r| r.is_ok()).count();
                    assert_eq!(won, 1, "{results:?}");
                    assert!(results.iter().any(|r| *r == Err(FrameSourceError::NoSlots)));
                    assert_eq!(supplied.load(Ordering::Relaxed), 1, "a refused publisher still allocated");
                });
            }

            /// A publication whose supplier fails burns its generation and hands
            /// the slot back: a racing publisher either lost to it (NoSlots) or
            /// won first, and a later publication always finds a slot whose
            /// token the failed attempt's token can never match.
            #[test]
            fn source_failed_supply_returns_the_slot_under_a_fresh_generation() {
                $run(|| {
                    let table = Arc::new(Table::<1>::new());
                    let burned = Arc::new(Mutex::new(std::vec::Vec::new()));
                    let failing = {
                        let table = table.clone();
                        let burned = burned.clone();
                        thread::spawn(move || {
                            table.publish(OWNER, KEY, FRAME_RIGHT_READ, 9, |token| {
                                burned.lock().unwrap().push(token);
                                Err(FrameSourceError::NoMemory)
                            })
                        })
                    };
                    let healthy = {
                        let table = table.clone();
                        thread::spawn(move || publish(&table, 0x2000))
                    };
                    let failed = failing.join().unwrap();
                    match failed {
                        // The supplier ran (it owned the slot), or it lost the slot race.
                        Err(FrameSourceError::NoMemory) => assert_eq!(burned.lock().unwrap().len(), 1),
                        Err(FrameSourceError::NoSlots) => assert!(burned.lock().unwrap().is_empty()),
                        other => panic!("failing publish returned {other:?}"),
                    }
                    let first = healthy.join().unwrap();
                    let live = match first {
                        Ok(token) => token,
                        Err(FrameSourceError::NoSlots) => publish(&table, 0x2000).expect("a failed supply leaked the slot"),
                        Err(other) => panic!("publish failed with {other:?}"),
                    };
                    for token in burned.lock().unwrap().iter() {
                        assert_ne!(*token, live, "a burned token was reissued");
                        assert_eq!(table.pin(*token, OWNER, KEY, FRAME_RIGHT_READ).err(), Some(FrameSourceError::Stale));
                    }
                    assert_eq!(table.pin(live, OWNER, KEY, FRAME_RIGHT_READ).unwrap().source.frame, 0x2000);
                });
            }
        }
    };
}

#[cfg(test)]
mm2_source_concurrency!(loom_mm2_source, loom, lv, crate::lane_mm2_concurrency::mm2_loom_run);
#[cfg(test)]
mm2_source_concurrency!(shuttle_mm2_source, shuttle, sv, crate::ring3_concurrency::shuttle_run);

macro_rules! mm2_grant_pool_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$src::mm_grant_registry::{
                FRAME_RIGHT_READ, FaultFramePool, FrameGrantBinding, FrameGrantError,
                FrameGrantTable, MAX_PREALLOCATED_PAGER_FAULT_FRAMES,
            };
            use $tool::{sync::Arc, thread};

            #[test]
            fn grant_racing_publishers_preserve_each_others_payload() {
                $run(|| {
                    let table = Arc::new(FrameGrantTable::new());
                    let publish = |token| {
                        let table = table.clone();
                        thread::spawn(move || {
                            let binding = FrameGrantBinding {
                                fault_token: token,
                                process_generation: 3,
                                mm_generation: 5,
                                vma_generation: 7,
                                pager_epoch: 11,
                            };
                            let frame = token * 4096;
                            (table.publish(frame, binding, FRAME_RIGHT_READ, false).unwrap(), binding, frame)
                        })
                    };
                    let a = publish(1);
                    let b = publish(2);
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert_ne!(a.0, b.0);
                    for (handle, binding, frame) in [a, b] {
                        assert_eq!(table.take(handle, binding, FRAME_RIGHT_READ).unwrap().frame_phys, frame);
                    }
                });
            }

            #[test]
            fn fault_pool_publishes_census_before_a_republished_frame_is_claimable() {
                $run(|| {
                    let pool = Arc::new(FaultFramePool::new());
                    let mut next = 4096;
                    pool.initialize(
                        || {
                            let frame = next;
                            next += 4096;
                            Some(frame)
                        },
                        |_| panic!("clean initialization cannot return a frame"),
                    ).unwrap();
                    for _ in 0..MAX_PREALLOCATED_PAGER_FAULT_FRAMES {
                        pool.reserve().unwrap();
                    }
                    assert_eq!(pool.available(), 0);
                    let producer = {
                        let pool = pool.clone();
                        thread::spawn(move || pool.publish(next).unwrap())
                    };
                    // No producer join or other release/acquire handoff before
                    // this reservation: the ready bit must publish the census.
                    let claimed = match pool.reserve() {
                        Ok(frame) => {
                            assert_eq!(frame, next);
                            assert_eq!(pool.available(), 0);
                            true
                        }
                        Err(FrameGrantError::OutOfFrames) => false,
                        Err(other) => panic!("unexpected reservation error: {other:?}"),
                    };
                    producer.join().unwrap();
                    if !claimed {
                        assert_eq!(pool.reserve(), Ok(next));
                    }
                    assert_eq!(pool.available(), 0);
                });
            }
        }
    };
}

mm2_grant_pool_concurrency!(loom_mm2_grant_pool, loom, lv, crate::lane_mm2_concurrency::mm2_loom_run);
mm2_grant_pool_concurrency!(shuttle_mm2_grant_pool, shuttle, sv, crate::ring3_concurrency::shuttle_run);
