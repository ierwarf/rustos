//! loom and shuttle tests of the lane_lf_a protocols: the task table's dynamic
//! slot freelist and single-winner publication (`task_slot_protocol.rs`), and the
//! scheduler image's phase machine (`image_phase.rs`).
//!
//! Each body runs under loom (exhaustive, weak memory) and shuttle (random
//! schedules, SeqCst only). A property that needs a weak memory order is in a
//! loom-only module below, because shuttle does not model the order.

macro_rules! lfa_slot_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfa_task_slot_protocol::{SlotFreelist, publish_once};
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
            use $tool::thread;

            const SLOTS: usize = 2;

            /// `links` are the `next` words the task table keeps in each `Task`.
            /// `owners` counts the claimants of each slot: a test oracle, not state
            /// the production code has.
            struct Nodes {
                links: [AtomicU32; SLOTS],
                owners: [AtomicUsize; SLOTS],
            }

            impl Nodes {
                fn new() -> Self {
                    Self {
                        links: core::array::from_fn(|_| AtomicU32::new(u32::MAX)),
                        owners: core::array::from_fn(|_| AtomicUsize::new(0)),
                    }
                }
            }

            /// Pops the head slot and asserts nobody else still holds it.
            fn claim(list: &SlotFreelist, nodes: &Nodes) -> Option<u32> {
                let slot = list.pop(|slot| &nodes.links[slot as usize])?;
                assert_eq!(
                    nodes.owners[slot as usize].fetch_add(1, Ordering::SeqCst),
                    0,
                    "slot {slot} was handed to two owners"
                );
                Some(slot)
            }

            /// Gives the slot up before pushing it, so a new owner cannot observe
            /// the old one still counted.
            fn release(list: &SlotFreelist, nodes: &Nodes, slot: u32) {
                assert_eq!(
                    nodes.owners[slot as usize].fetch_sub(1, Ordering::SeqCst),
                    1,
                    "slot {slot} released by a non-owner"
                );
                list.push(slot, &nodes.links[slot as usize]);
            }

            /// Two claimants churn a two-slot list. A claimant that read the head
            /// and then lost it to a claim and release of the same slot must fail its
            /// CAS (the tag), or it would own a slot the other one still holds.
            #[test]
            fn lfa_freelist_never_hands_a_slot_to_two_owners() {
                $run(|| {
                    let nodes = Arc::new(Nodes::new());
                    let list = Arc::new(SlotFreelist::new());
                    list.push(0, &nodes.links[0]);
                    list.push(1, &nodes.links[1]);
                    let once = {
                        let (nodes, list) = (nodes.clone(), list.clone());
                        thread::spawn(move || {
                            if let Some(slot) = claim(&list, &nodes) {
                                release(&list, &nodes, slot);
                            }
                        })
                    };
                    let twice = {
                        let (nodes, list) = (nodes.clone(), list.clone());
                        thread::spawn(move || {
                            let first = claim(&list, &nodes);
                            let second = claim(&list, &nodes);
                            if let Some(first) = first {
                                release(&list, &nodes, first);
                            }
                            if let Some(third) = claim(&list, &nodes) {
                                release(&list, &nodes, third);
                            }
                            if let Some(second) = second {
                                release(&list, &nodes, second);
                            }
                        })
                    };
                    once.join().unwrap();
                    twice.join().unwrap();
                    // Nothing is lost or duplicated: both slots are back, each once.
                    let mut drained = std::vec::Vec::new();
                    for _ in 0..=SLOTS {
                        if let Some(slot) = claim(&list, &nodes) {
                            drained.push(slot);
                        }
                    }
                    drained.sort_unstable();
                    assert_eq!(drained, [0, 1]);
                });
            }

            /// Two publishers race for one empty cell. Exactly one wins; the loser
            /// keeps its candidate and both observe the winner's pointer.
            #[test]
            fn lfa_publish_once_admits_exactly_one_winner() {
                $run(|| {
                    let cell = Arc::new(AtomicPtr::<u64>::new(core::ptr::null_mut()));
                    let bound = Arc::new(AtomicUsize::new(0));
                    let publishers: [_; 2] = core::array::from_fn(|value| {
                        let (cell, bound) = (cell.clone(), bound.clone());
                        thread::spawn(move || {
                            let candidate = Box::into_raw(Box::new(value as u64 + 1));
                            match publish_once(&cell, &bound, 0, candidate) {
                                Ok(published) => (true, published as usize),
                                Err(winner) => {
                                    // SAFETY: the losing candidate was never published.
                                    drop(unsafe { Box::from_raw(candidate) });
                                    (false, winner as usize)
                                }
                            }
                        })
                    });
                    let [first, second] = publishers.map(|publisher| publisher.join().unwrap());
                    assert!(first.0 ^ second.0, "exactly one publisher wins");
                    let winner = if first.0 { first.1 } else { second.1 };
                    assert_eq!(first.1, winner, "the first publisher saw another pointer");
                    assert_eq!(second.1, winner, "the second publisher saw another pointer");
                    assert_eq!(cell.load(Ordering::Acquire) as usize, winner);
                    assert_eq!(bound.load(Ordering::Acquire), 1);
                    // SAFETY: the winner's candidate is the only object ever published.
                    drop(unsafe { Box::from_raw(winner as *mut u64) });
                });
            }

            /// Each chunk or task index is published by its own publisher. A scanner
            /// that observes a published pointer must also observe a bound covering
            /// its index, or a scan that starts after the publication skips it.
            #[test]
            fn lfa_a_published_chunk_is_always_covered_by_its_bound() {
                $run(|| {
                    let cells: Arc<[AtomicPtr<u64>; SLOTS]> =
                        Arc::new(core::array::from_fn(|_| AtomicPtr::new(core::ptr::null_mut())));
                    let bound = Arc::new(AtomicUsize::new(0));
                    let publishers: [_; SLOTS] = core::array::from_fn(|index| {
                        let (cells, bound) = (cells.clone(), bound.clone());
                        thread::spawn(move || {
                            let candidate = Box::into_raw(Box::new(index as u64));
                            if publish_once(&cells[index], &bound, index, candidate).is_err() {
                                // SAFETY: the candidate lost and was never published.
                                drop(unsafe { Box::from_raw(candidate) });
                            }
                        })
                    });
                    let scanner = {
                        let (cells, bound) = (cells.clone(), bound.clone());
                        thread::spawn(move || {
                            for index in 0..SLOTS {
                                if !cells[index].load(Ordering::Acquire).is_null() {
                                    assert!(
                                        bound.load(Ordering::Acquire) > index,
                                        "index {index} is published outside the scanner bound"
                                    );
                                }
                            }
                        })
                    };
                    scanner.join().unwrap();
                    for publisher in publishers {
                        publisher.join().unwrap();
                    }
                    for cell in cells.iter() {
                        let published = cell.load(Ordering::Acquire);
                        if !published.is_null() {
                            // SAFETY: each cell holds the one object its publisher won.
                            drop(unsafe { Box::from_raw(published) });
                        }
                    }
                });
            }
        }
    };
}

lfa_slot_concurrency!(loom_lfa_slot, lv, loom, crate::ring3_concurrency::loom_run);
lfa_slot_concurrency!(shuttle_lfa_slot, sv, shuttle, crate::ring3_concurrency::shuttle_run);

/// Weak-memory properties: loom only (shuttle runs every access SeqCst).
mod loom_lfa_slot_weak {
    use crate::lane_lf::lv::lfa_task_slot_protocol::SlotFreelist;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use loom::thread;

    /// The releaser's store before its push must be visible to the claimant that
    /// pops the slot, which reads it without any other synchronization.
    #[test]
    fn lfa_freelist_publishes_the_releasers_stores() {
        crate::ring3_concurrency::loom_run(|| {
            let list = Arc::new(SlotFreelist::new());
            let links: Arc<[AtomicU32; 1]> = Arc::new([AtomicU32::new(u32::MAX)]);
            let payload = Arc::new(AtomicUsize::new(0));
            let releaser = {
                let (list, links, payload) = (list.clone(), links.clone(), payload.clone());
                thread::spawn(move || {
                    payload.store(42, Ordering::Relaxed);
                    list.push(0, &links[0]);
                })
            };
            let claimant = {
                let (list, links, payload) = (list.clone(), links.clone(), payload.clone());
                thread::spawn(move || loop {
                    if let Some(slot) = list.pop(|slot| &links[slot as usize]) {
                        assert_eq!(slot, 0);
                        assert_eq!(
                            payload.load(Ordering::Relaxed),
                            42,
                            "the releaser's stores were not visible to the claimant"
                        );
                        return;
                    }
                    thread::yield_now();
                })
            };
            releaser.join().unwrap();
            claimant.join().unwrap();
        });
    }
}

macro_rules! lfa_image_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfa_image_phase::{
                BUILDING, CPU_POISON, ENTERING, ImageCell, POISON, PUBLISHED, READY,
            };
            use $tool::sync::Arc;
            use $tool::sync::atomic::Ordering;
            use $tool::thread;

            /// Admitted generations: CPU 0 (the BSP) and CPU 1 (one AP).
            const GENS: [u64; 2] = [5, 9];

            /// Drives one CPU's producer lifecycle from reservation to PUBLISHED.
            fn publish(image: &ImageCell<2>, cpu: usize, generation: u64, slot: usize, id: u64) {
                assert_eq!(image.reserve_cpu(cpu, slot, id), Some(generation));
                image.cpus[cpu].owner.store(generation, Ordering::Relaxed);
                image.begin_effects(cpu);
                assert!(image.begin_publication(cpu, generation, slot, id));
                assert!(image.complete_publication(cpu).is_ok());
            }

            /// A READY image with both CPUs published.
            fn ready(image: &ImageCell<2>) {
                assert!(image.admit_image(&GENS));
                publish(image, 0, GENS[0], 0, 0);
                publish(image, 1, GENS[1], 1, 11);
                assert!(image.seal());
            }

            /// Two BSP builders race for VACANT. Exactly one is admitted, and the
            /// refused one writes no tuple.
            #[test]
            fn lfa_image_admits_exactly_one_builder() {
                $run(|| {
                    let image = Arc::new(ImageCell::<2>::new());
                    let first = {
                        let image = image.clone();
                        thread::spawn(move || image.admit_image(&[5, 9]))
                    };
                    let second = {
                        let image = image.clone();
                        thread::spawn(move || image.admit_image(&[7, 8]))
                    };
                    let (first, second) = (first.join().unwrap(), second.join().unwrap());
                    assert!(first ^ second, "exactly one builder is admitted");
                    let winner = if first { [5, 9] } else { [7, 8] };
                    assert_eq!(image.phase.load(Ordering::Acquire), BUILDING);
                    assert_eq!(image.count.load(Ordering::Relaxed), 2);
                    assert_eq!(
                        image.cpus[0].generation.load(Ordering::Relaxed),
                        winner[0],
                        "the refused builder wrote a tuple"
                    );
                    assert_eq!(
                        image.cpus[1].generation.load(Ordering::Relaxed),
                        winner[1],
                        "the refused builder wrote a tuple"
                    );
                });
            }

            /// Two AP entries race for one published CPU: exactly one enters.
            #[test]
            fn lfa_ap_entry_admits_one_entrant_per_published_cpu() {
                $run(|| {
                    let image = Arc::new(ImageCell::<2>::new());
                    ready(&image);
                    let entrants: [_; 2] = core::array::from_fn(|_| {
                        let image = image.clone();
                        thread::spawn(move || image.admit_entry(1, 9))
                    });
                    let admitted = entrants
                        .map(|entrant| usize::from(entrant.join().unwrap()))
                        .iter()
                        .sum::<usize>();
                    assert_eq!(admitted, 1, "one AP entry per published CPU");
                    assert_eq!(image.cpus[1].phase.load(Ordering::Acquire), ENTERING);
                });
            }

            /// The BSP abandons CPU 1's producer: the CPU and then the image are
            /// poisoned. Racing admission, entry, a late reservation and seal never
            /// revive it.
            #[test]
            fn lfa_abandoned_publication_poisons_and_never_restarts() {
                $run(|| {
                    let image = Arc::new(ImageCell::<2>::new());
                    assert!(image.admit_image(&GENS));
                    let abandon = {
                        let image = image.clone();
                        thread::spawn(move || {
                            image.reserve_cpu(1, 1, 11).expect("CPU 1 reserves");
                            image.begin_effects(1);
                            // InitialCpu::drop of a live producer: the CPU, then the image.
                            image.poison_cpu(1);
                            image.poison_image();
                        })
                    };
                    let racer = {
                        let image = image.clone();
                        thread::spawn(move || {
                            assert!(!image.admit_image(&GENS), "a claimed image was admitted again");
                            assert!(!image.admit_entry(1, 9), "an AP entered before READY");
                        })
                    };
                    let late = {
                        let image = image.clone();
                        thread::spawn(move || image.reserve_cpu(0, 0, 0))
                    };
                    abandon.join().unwrap();
                    racer.join().unwrap();
                    let _ = late.join().unwrap();
                    assert_eq!(image.phase.load(Ordering::Acquire), POISON);
                    assert_eq!(image.cpus[1].phase.load(Ordering::Acquire), CPU_POISON);
                    assert!(!image.seal(), "a poisoned image sealed");
                    assert!(image.reserve_cpu(0, 0, 0).is_none(), "a poisoned image reserved a CPU");
                    assert!(!image.admit_image(&GENS), "a poisoned image was admitted again");
                });
            }

            /// One AP's entry is admitted and then abandoned, racing a second AP's
            /// entry. The CPU is entered at most once; after an abandonment it is
            /// poisoned and never entered again.
            #[test]
            fn lfa_abandoned_entry_is_never_reentered() {
                $run(|| {
                    let image = Arc::new(ImageCell::<2>::new());
                    ready(&image);
                    let first = {
                        let image = image.clone();
                        thread::spawn(move || {
                            let entered = image.admit_entry(1, 9);
                            if entered {
                                // Entry::drop of an abandoned entrant poisons its CPU.
                                image.poison_cpu(1);
                            }
                            entered
                        })
                    };
                    let second = {
                        let image = image.clone();
                        thread::spawn(move || image.admit_entry(1, 9))
                    };
                    let (first, second) = (first.join().unwrap(), second.join().unwrap());
                    assert!(first ^ second, "exactly one AP enters");
                    assert!(!image.admit_entry(1, 9), "a CPU was entered again");
                    let phase = image.cpus[1].phase.load(Ordering::Acquire);
                    if first {
                        assert_eq!(phase, CPU_POISON);
                    } else {
                        assert_eq!(phase, ENTERING);
                        assert!(image.complete_entry(1).is_ok());
                    }
                });
            }

            /// `seal` races the last CPU's publication. It is admitted only once every
            /// admitted CPU is PUBLISHED, and a refused seal succeeds afterwards.
            #[test]
            fn lfa_seal_only_after_every_cpu_publication() {
                $run(|| {
                    let image = Arc::new(ImageCell::<2>::new());
                    assert!(image.admit_image(&GENS));
                    publish(&image, 0, GENS[0], 0, 0);
                    assert_eq!(image.reserve_cpu(1, 1, 11), Some(GENS[1]));
                    image.begin_effects(1);
                    assert!(image.begin_publication(1, GENS[1], 1, 11));
                    let publisher = {
                        let image = image.clone();
                        thread::spawn(move || assert!(image.complete_publication(1).is_ok()))
                    };
                    let sealed = image.seal();
                    // Checked before the join: the publication may still be running
                    // when the seal is admitted, and PUBLISHED is terminal here, so
                    // a seal that was admitted must have read it.
                    if sealed {
                        assert_eq!(
                            image.cpus[1].phase.load(Ordering::Acquire),
                            PUBLISHED,
                            "sealed before CPU 1 published"
                        );
                    }
                    publisher.join().unwrap();
                    if !sealed {
                        assert!(image.seal(), "a refused seal must succeed once every CPU is published");
                    }
                    assert_eq!(image.phase.load(Ordering::Acquire), READY);
                });
            }
        }
    };
}

lfa_image_concurrency!(loom_lfa_image, lv, loom, crate::ring3_concurrency::loom_run);
lfa_image_concurrency!(shuttle_lfa_image, sv, shuttle, crate::ring3_concurrency::shuttle_run);

/// Weak-memory properties of the scheduler image: loom only.
mod loom_lfa_image_weak {
    use crate::lane_lf::lv::lfa_image_phase::{CpuCell, ImageCell};
    use loom::sync::Arc;
    use loom::sync::atomic::Ordering;
    use loom::thread;

    /// The BSP's bank for CPU 1 is written before its publication. An AP admitted
    /// to READY must see that bank without any other synchronization.
    #[test]
    fn lfa_ready_release_publishes_the_cpu_bank() {
        crate::ring3_concurrency::loom_run(|| {
            let image = Arc::new(ImageCell::<2>::new());
            assert!(image.admit_image(&[5, 9]));
            let bsp = {
                let image = image.clone();
                thread::spawn(move || {
                    assert_eq!(image.reserve_cpu(0, 0, 0), Some(5));
                    image.begin_effects(0);
                    assert!(image.begin_publication(0, 5, 0, 0));
                    assert!(image.complete_publication(0).is_ok());
                    assert_eq!(image.reserve_cpu(1, 1, 11), Some(9));
                    image.cpus[1].owner.store(9, Ordering::Relaxed);
                    image.begin_effects(1);
                    assert!(image.begin_publication(1, 9, 1, 11));
                    assert!(image.complete_publication(1).is_ok());
                    assert!(image.seal());
                })
            };
            let ap = {
                let image = image.clone();
                thread::spawn(move || {
                    while !image.admit_entry(1, 9) {
                        thread::yield_now();
                    }
                    assert_eq!(image.count.load(Ordering::Relaxed), 2);
                    let bank: &CpuCell = &image.cpus[1];
                    assert_eq!(bank.slot.load(Ordering::Relaxed), 1, "the AP saw a stale slot");
                    assert_eq!(bank.id.load(Ordering::Relaxed), 11, "the AP saw a stale UID");
                    assert_eq!(bank.owner.load(Ordering::Relaxed), 9, "the AP saw a stale owner");
                })
            };
            bsp.join().unwrap();
            ap.join().unwrap();
        });
    }
}
