//! Stream B: the wait-set signal epoch, the published provider readiness and the
//! provider's publish -> epoch bump -> wake sequence against an epoll scan.
//!
//! The registry lock is a backend `Mutex` (as in `lane_waitset_audit_concurrency`);
//! the custody-generation update and epoch are the production sources
//! (`waitset_readiness.rs`) and the matching rule is the production registry
//! (`waitset_table.rs`, wake only for a strictly newer generation).
//!
//! What the scan models is the order of `collect_epoll_readiness`:
//! sample the epoch, observe `(readiness, generation)` of a netd stream socket,
//! register the observation, recheck the epoch and sleep only if it did not move.
//! The provider models `syscall_linux_rustos_waitset_signal_broker`: the ring
//! changes, the generation is published under the custody lock, the epoch is
//! bumped, and matching waiters are woken.

macro_rules! b_waitset_tests {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_waitset::$variant::{
                ProviderObservation, b_waitset_readiness::{advance_netd_wait_generation, SignalEpoch},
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
                published: Mutex<u64>,
                epoch: SignalEpoch,
                ring: AtomicBool,
            }

            /// `sample_first` is the production order of `poll_attached`: the
            /// observed generation is read before the readiness it describes.
            fn scan_against_provider(sample_first: bool) {
                let world = Arc::new(World {
                    table: Mutex::new(WaiterTable::boxed()),
                    published: Mutex::new(OLD),
                    epoch: SignalEpoch::new(),
                    ring: AtomicBool::new(false),
                });
                let provider = {
                    let w = world.clone();
                    thread::spawn(move || {
                        // netd changes the ring, then signals through the broker.
                        w.ring.store(true, Ordering::Release);
                        {
                            advance_netd_wait_generation(
                                &mut w.published.lock().unwrap(), Some(1), 1, NEW,
                            );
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
                        let observe = || *w.published.lock().unwrap();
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
                    // A delayed old publication and custody-slot reuse race.
                    // The new socket may have the same raw token but a new
                    // provider epoch (shown here in the simulated slot).
                    let slot = Arc::new(Mutex::new((Some(1), OLD)));
                    let previous = slot.clone();
                    let old_publisher = thread::spawn(move || {
                        let mut slot = previous.lock().unwrap();
                        let live_epoch = slot.0;
                        advance_netd_wait_generation(&mut slot.1, live_epoch, 1, 99);
                    });
                    let replacement = slot.clone();
                    let reuse = thread::spawn(move || {
                        let mut slot = replacement.lock().unwrap();
                        *slot = (Some(2), 1);
                        let live_epoch = slot.0;
                        advance_netd_wait_generation(&mut slot.1, live_epoch, 2, NEW);
                    });
                    old_publisher.join().unwrap();
                    reuse.join().unwrap();
                    assert_eq!(*slot.lock().unwrap(), (Some(2), NEW));
                });
            }

            #[test]
            fn b_waitset_seeded_prepare_preserves_newer_signal_and_wakes_old_observer() {
                $run(|| {
                    let table = Arc::new(Mutex::new(WaiterTable::boxed()));
                    let ready = Arc::new(Mutex::new(1));
                    let epoch = Arc::new(SignalEpoch::new());
                    // Conservative token-reuse case: an older observer is
                    // already installed even though the new FD is not visible.
                    table.lock().unwrap().replace(1, 1, &[ProviderObservation {
                        provider: PROVIDER, object_id: OBJECT, generation: OLD - 1,
                    }]).unwrap();
                    let publishers = [OLD, NEW].map(|generation| {
                        let table = table.clone();
                        let ready = ready.clone();
                        let epoch = epoch.clone();
                        thread::spawn(move || {
                            {
                                advance_netd_wait_generation(
                                    &mut ready.lock().unwrap(), Some(1), 1, generation,
                                );
                            }
                            epoch.bump();
                            let mut ids = [0_u64; 1];
                            table.lock().unwrap().take_matching_batch(
                                PROVIDER, Some(OBJECT), Some(generation), &mut ids,
                            ).0
                        })
                    });
                    let woke: usize = publishers.into_iter().map(|t| t.join().unwrap()).sum();
                    assert_eq!(woke, 1);
                    assert_eq!(*ready.lock().unwrap(), NEW);
                    assert_eq!(table.lock().unwrap().count_for_task(1), 0);
                });
            }

            #[test]
            fn b_waitset_published_generation_is_monotonic() {
                $run(|| {
                    let slot = Arc::new(Mutex::new(1));
                    let publishers = [6_u64, 8].map(|generation| {
                        let slot = slot.clone();
                        thread::spawn(move || {
                            advance_netd_wait_generation(
                                &mut slot.lock().unwrap(), Some(1), 1, generation,
                            );
                        })
                    });
                    let reader = {
                        let slot = slot.clone();
                        thread::spawn(move || {
                            let first = *slot.lock().unwrap();
                            let second = *slot.lock().unwrap();
                            assert!(second >= first, "generation moved backwards: {first} then {second}");
                        })
                    };
                    for publisher in publishers {
                        publisher.join().unwrap();
                    }
                    reader.join().unwrap();
                    assert_eq!(*slot.lock().unwrap(), 8);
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
        ProviderObservation, b_waitset_readiness::{advance_netd_wait_generation, SignalEpoch},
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
                published: Mutex<u64>,
                epoch: SignalEpoch,
                ring: AtomicBool,
            }
            let world = Arc::new(World {
                table: Mutex::new(WaiterTable::boxed()),
                published: Mutex::new(5),
                epoch: SignalEpoch::new(),
                ring: AtomicBool::new(false),
            });
            let provider = {
                let w = world.clone();
                thread::spawn(move || {
                    w.ring.store(true, Ordering::Release);
                    {
                        advance_netd_wait_generation(
                            &mut w.published.lock().unwrap(), Some(1), 1, 9,
                        );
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
                    let generation = *w.published.lock().unwrap();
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
