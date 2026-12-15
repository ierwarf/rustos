//! Loom and Shuttle proofs for `kernel/ps/src/multitask/task_table/slot_census.rs`.

macro_rules! ps_slot_census_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::ps_slot_census::{ActiveCensus, reserve_fresh_slot};
            use $tool::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            struct Table {
                mask: AtomicU64,
                census: ActiveCensus,
            }

            /// A clear that overtakes the set it follows (the set's `+1` has not
            /// landed yet) must not make the census wrap: a concurrent reader
            /// never sees more than the one slot that exists, and once both
            /// complete the census equals the mask population.
            #[test]
            fn ps_slot_census_never_wraps_when_a_clear_overtakes_its_set() {
                $run(|| {
                    let table = Arc::new(Table { mask: AtomicU64::new(0), census: ActiveCensus::new() });
                    let setter = {
                        let table = table.clone();
                        thread::spawn(move || table.census.set(&table.mask, 1 << 5, true))
                    };
                    let clearer = {
                        let table = table.clone();
                        thread::spawn(move || table.census.set(&table.mask, 1 << 5, false))
                    };
                    let reader = {
                        let table = table.clone();
                        thread::spawn(move || {
                            let seen = table.census.count();
                            assert!(seen <= 1, "census wrapped: {seen}");
                        })
                    };
                    setter.join().unwrap();
                    clearer.join().unwrap();
                    reader.join().unwrap();
                    let population = table.mask.load(Ordering::Acquire).count_ones() as usize;
                    assert_eq!(table.census.count(), population);
                });
            }

            /// Two CPUs setting the same bit adjust the census exactly once.
            #[test]
            fn ps_slot_census_counts_one_transition_per_bit() {
                $run(|| {
                    let table = Arc::new(Table { mask: AtomicU64::new(0), census: ActiveCensus::new() });
                    let workers: Vec<_> = (0..2)
                        .map(|_| {
                            let table = table.clone();
                            thread::spawn(move || table.census.set(&table.mask, 1 << 9, true))
                        })
                        .collect();
                    let changed: usize = workers
                        .into_iter()
                        .map(|w| usize::from(w.join().unwrap()))
                        .sum();
                    assert_eq!(changed, 1);
                    assert_eq!(table.census.count(), 1);
                });
            }

            struct Fresh {
                next: AtomicU32,
                built: [AtomicBool; 4],
            }

            /// Three claimants race for two fresh slots: exactly two distinct
            /// in-range slots are handed out, each already materialized when it
            /// is returned, and the loser gets `None` without a burned index.
            #[test]
            fn ps_fresh_slot_reservation_is_unique_bounded_and_built() {
                $run(|| {
                    let fresh = Arc::new(Fresh {
                        next: AtomicU32::new(1),
                        built: core::array::from_fn(|_| AtomicBool::new(false)),
                    });
                    let claimants: Vec<_> = (0..3)
                        .map(|_| {
                            let fresh = fresh.clone();
                            thread::spawn(move || {
                                let slot = reserve_fresh_slot(&fresh.next, 3, |candidate| {
                                    fresh.built[candidate].store(true, Ordering::Release);
                                    true
                                })?;
                                assert!(fresh.built[slot].load(Ordering::Acquire));
                                Some(slot)
                            })
                        })
                        .collect();
                    let mut won: Vec<usize> =
                        claimants.into_iter().filter_map(|c| c.join().unwrap()).collect();
                    won.sort_unstable();
                    assert_eq!(won, vec![1, 2]);
                    assert_eq!(fresh.next.load(Ordering::Acquire), 3);
                });
            }

            /// A failing materializer never consumes the index.
            #[test]
            fn ps_fresh_slot_failed_build_burns_no_index() {
                $run(|| {
                    let next = Arc::new(AtomicU32::new(1));
                    let failing = {
                        let next = next.clone();
                        thread::spawn(move || reserve_fresh_slot(&next, 3, |_| false))
                    };
                    let building = {
                        let next = next.clone();
                        thread::spawn(move || reserve_fresh_slot(&next, 3, |_| true))
                    };
                    assert_eq!(failing.join().unwrap(), None);
                    assert_eq!(building.join().unwrap(), Some(1));
                    assert_eq!(next.load(Ordering::Acquire), 2);
                });
            }
        }
    };
}

ps_slot_census_tests!(loom_ps_slot_census, loom, loom_src, crate::ring3_concurrency::loom_run);
ps_slot_census_tests!(shuttle_ps_slot_census, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
