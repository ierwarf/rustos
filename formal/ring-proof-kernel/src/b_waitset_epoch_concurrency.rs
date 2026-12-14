//! Stream B: the wait-set signal epoch, the published provider readiness and the
//! provider's publish -> epoch bump -> wake sequence against an epoll scan.
//!
//! The registry lock is a backend `Mutex` (as in `lane_waitset_audit_concurrency`);
//! the readiness table and the epoch are the production sources
//! (`waitset_readiness.rs`) and the matching rule is the production registry
//! (`waitset_table.rs`, wake only for a strictly newer generation).
//!
//! What the scan models is the order of `collect_epoll_readiness`:
//! sample the epoch, observe `(readiness, generation)` of a netd stream socket,
//! register the observation, recheck the epoch and sleep only if it did not move.
//! The provider models `syscall_linux_rustos_waitset_signal_broker`: the ring
//! changes, the readiness is published under the registry lock, the epoch is
//! bumped, and matching waiters are woken.

macro_rules! b_waitset_tests {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_waitset::$variant::{
                ProviderObservation, b_waitset_readiness::{PublishedReadinessTable, SignalEpoch},
                waitset_table_audit::WaiterTable,
            };
            use $tool::sync::atomic::{AtomicBool, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            const PROVIDER: u16 = 2;
            const OBJECT: u64 = 17;
            const OLD: u64 = 5;
            const NEW: u64 = 9;

            struct World {
                table: Mutex<Box<WaiterTable>>,
                published: PublishedReadinessTable,
                epoch: SignalEpoch,
                ring: AtomicBool,
            }

            /// `sample_first` is the production order of `poll_attached`: the
            /// observed generation is read before the readiness it describes.
            fn scan_against_provider(sample_first: bool) {
                let world = Arc::new(World {
                    table: Mutex::new(WaiterTable::boxed()),
                    published: PublishedReadinessTable::new(),
                    epoch: SignalEpoch::new(),
                    ring: AtomicBool::new(false),
                });
                world.published.publish(PROVIDER, OBJECT, OLD, false);
                let provider = {
                    let w = world.clone();
                    thread::spawn(move || {
                        // netd changes the ring, then signals through the broker.
                        w.ring.store(true, Ordering::Release);
                        {
                            let _claims = w.table.lock().unwrap();
                            w.published.publish(PROVIDER, OBJECT, NEW, true);
                        }
                        w.epoch.bump();
                        let mut batch = [0_u64; 1];
                        w.table
                            .lock()
                            .unwrap()
                            .take_matching_batch(PROVIDER, Some(OBJECT), Some(NEW), &mut batch)
                            .0
                    })
                };
                let scan = {
                    let w = world.clone();
                    thread::spawn(move || {
                        let before = w.epoch.load();
                        let observe = || w.published.observe(PROVIDER, OBJECT).map_or(1, |(_, g)| g);
                        let (ready, generation) = if sample_first {
                            let generation = observe();
                            (w.ring.load(Ordering::Acquire), generation)
                        } else {
                            let ready = w.ring.load(Ordering::Acquire);
                            (ready, observe())
                        };
                        if ready {
                            return false;
                        }
                        let observation = [ProviderObservation {
                            provider: PROVIDER,
                            object_id: OBJECT,
                            generation,
                        }];
                        w.table.lock().unwrap().replace(1, 1, &observation).unwrap();
                        if w.epoch.load() != before {
                            // The second scan: it runs after the bump, and the ring was
                            // changed before the bump.
                            return !w.ring.load(Ordering::Acquire);
                        }
                        true
                    })
                };
                let sleeps = scan.join().unwrap();
                let _woken = provider.join().unwrap();
                let mut table = world.table.lock().unwrap();
                let still_registered = table.count_for_task(1) != 0;
                table.remove_for_task(1);
                assert!(
                    !(sleeps && still_registered),
                    "lost wake: the scan sleeps on a changed ring and the provider has finished"
                );
            }

            #[test]
            fn b_waitset_scan_sampling_generation_first_never_loses_a_wake() {
                $run(|| scan_against_provider(true));
            }

            #[test]
            fn b_waitset_published_state_stays_with_its_object() {
                $run(|| {
                    let table = Arc::new(PublishedReadinessTable::new());
                    let claims = Arc::new(Mutex::new(()));
                    let publishers = [(7_u64, 3_u64), (11, 4)].map(|(object, generation)| {
                        let table = table.clone();
                        let claims = claims.clone();
                        thread::spawn(move || {
                            let _claims = claims.lock().unwrap();
                            table.publish(PROVIDER, object, generation, true);
                        })
                    });
                    // Object 0 is never published (the broker rejects it), so no state
                    // may ever be attributed to it, whatever claim a reader observes.
                    let reader = {
                        let table = table.clone();
                        thread::spawn(move || {
                            assert_eq!(table.observe(PROVIDER, 0), None, "state of an unpublished object");
                            let seven = table.observe(PROVIDER, 7);
                            assert!(seven.is_none() || seven == Some((true, 3)), "object 7 read {seven:?}");
                            let eleven = table.observe(PROVIDER, 11);
                            assert!(eleven.is_none() || eleven == Some((true, 4)), "object 11 read {eleven:?}");
                        })
                    };
                    for publisher in publishers {
                        publisher.join().unwrap();
                    }
                    reader.join().unwrap();
                    assert_eq!(table.observe(PROVIDER, 7), Some((true, 3)));
                    assert_eq!(table.observe(PROVIDER, 11), Some((true, 4)));
                });
            }

            #[test]
            fn b_waitset_published_generation_is_monotonic() {
                $run(|| {
                    let table = Arc::new(PublishedReadinessTable::new());
                    let claims = Arc::new(Mutex::new(()));
                    let publishers = [(6_u64, false), (8, true)].map(|(generation, ready)| {
                        let table = table.clone();
                        let claims = claims.clone();
                        thread::spawn(move || {
                            let _claims = claims.lock().unwrap();
                            table.publish(PROVIDER, OBJECT, generation, ready);
                        })
                    });
                    let reader = {
                        let table = table.clone();
                        thread::spawn(move || {
                            let first = table.observe(PROVIDER, OBJECT).map_or(0, |(_, g)| g);
                            let second = table.observe(PROVIDER, OBJECT).map_or(0, |(_, g)| g);
                            assert!(second >= first, "generation moved backwards: {first} then {second}");
                        })
                    };
                    for publisher in publishers {
                        publisher.join().unwrap();
                    }
                    reader.join().unwrap();
                    // The newest generation wins whatever the arrival order.
                    assert_eq!(table.observe(PROVIDER, OBJECT), Some((true, 8)));
                });
            }
        }
    };
}

b_waitset_tests!(loom_b_waitset, loom, lv, crate::ring3_concurrency::loom_run);
b_waitset_tests!(shuttle_b_waitset, shuttle, sv, crate::ring3_concurrency::shuttle_run);

/// The order the netd stream poll had before the fix: the generation was read
/// after the readiness it describes. A transition published between the two is
/// folded into the observed generation, so the provider's wake (strictly newer
/// only) never matches the sleeping scan.
#[cfg(test)]
mod late_sample {
    use crate::lane_waitset::lv::{
        ProviderObservation, b_waitset_readiness::{PublishedReadinessTable, SignalEpoch},
        waitset_table_audit::WaiterTable,
    };
    use loom::sync::atomic::{AtomicBool, Ordering};
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    #[test]
    #[should_panic(expected = "lost wake")]
    fn b_waitset_scan_sampling_generation_last_loses_a_wake() {
        crate::ring3_concurrency::loom_run(|| {
            struct World {
                table: Mutex<Box<WaiterTable>>,
                published: PublishedReadinessTable,
                epoch: SignalEpoch,
                ring: AtomicBool,
            }
            let world = Arc::new(World {
                table: Mutex::new(WaiterTable::boxed()),
                published: PublishedReadinessTable::new(),
                epoch: SignalEpoch::new(),
                ring: AtomicBool::new(false),
            });
            world.published.publish(2, 17, 5, false);
            let provider = {
                let w = world.clone();
                thread::spawn(move || {
                    w.ring.store(true, Ordering::Release);
                    {
                        let _claims = w.table.lock().unwrap();
                        w.published.publish(2, 17, 9, true);
                    }
                    w.epoch.bump();
                    let mut batch = [0_u64; 1];
                    w.table.lock().unwrap().take_matching_batch(2, Some(17), Some(9), &mut batch).0
                })
            };
            let scan = {
                let w = world.clone();
                thread::spawn(move || {
                    let before = w.epoch.load();
                    let ready = w.ring.load(Ordering::Acquire);
                    let generation = w.published.observe(2, 17).map_or(1, |(_, g)| g);
                    if ready {
                        return false;
                    }
                    let observation = [ProviderObservation { provider: 2, object_id: 17, generation }];
                    w.table.lock().unwrap().replace(1, 1, &observation).unwrap();
                    if w.epoch.load() != before {
                        return !w.ring.load(Ordering::Acquire);
                    }
                    true
                })
            };
            let sleeps = scan.join().unwrap();
            provider.join().unwrap();
            let mut table = world.table.lock().unwrap();
            let still_registered = table.count_for_task(1) != 0;
            table.remove_for_task(1);
            assert!(
                !(sleeps && still_registered),
                "lost wake: the scan sleeps on a changed ring and the provider has finished"
            );
        });
    }
}
