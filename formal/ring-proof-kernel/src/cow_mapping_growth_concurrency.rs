//! Production directory and graft, with two model nodes and a tagged pop.
macro_rules! growth_proofs {
    ($module:ident, $tool:ident, $src:ident, $run:path) => {
        mod $module {
            use crate::$src::cow_mapping_growth::{GrowthDirectory, MappingGrowth, prepend_chain};
            use $tool::sync::{Arc, atomic::{AtomicU64, Ordering}};
            use $tool::thread;

            fn next_head(old: u64, id: u32) -> u64 { ((old >> 32) + 1) << 32 | u64::from(id) }

            #[test]
            fn cow_growth_racing_pop_preserves_the_whole_chain() {
                $run(|| {
                    let directory = Arc::new(GrowthDirectory::<AtomicU64, 1>::new());
                    let head = Arc::new(AtomicU64::new(1));
                    let tail = Arc::new(AtomicU64::new(u64::MAX));
                    let g = (directory.clone(), head.clone(), tail.clone());
                    let grower = thread::spawn(move || {
                        assert_eq!(g.0.try_grow(|slot| {
                            g.0.publish(slot, (&*g.2 as *const AtomicU64).cast_mut());
                            prepend_chain(&g.1, &g.2, 2, |head| head as u32, next_head);
                            true
                        }), MappingGrowth::Added);
                    });
                    let mut observed = head.load(Ordering::Acquire);
                    let popped = loop {
                        let id = observed as u32;
                        let link = if id == 2 {
                            assert_eq!(directory.get(0), Some((&*tail as *const AtomicU64).cast_mut()));
                            tail.load(Ordering::Relaxed)
                        } else {
                            assert_eq!(id, 1);
                            0
                        };
                        assert!(link <= 1, "observed the new ID before initialization");
                        match head.compare_exchange(observed, next_head(observed, link as u32), Ordering::AcqRel, Ordering::Acquire) {
                            Ok(_) => break id,
                            Err(new) => observed = new,
                        }
                    };
                    grower.join().unwrap();
                    assert_eq!(head.load(Ordering::Acquire) as u32, 3 - popped);
                    if popped == 1 { assert_eq!(tail.load(Ordering::Relaxed), 0); }
                });
            }

            #[test]
            fn cow_growth_has_one_writer_for_each_slot() {
                $run(|| {
                    let directory = Arc::new(GrowthDirectory::<AtomicU64, 1>::new());
                    let cell = Arc::new(AtomicU64::new(1));
                    let other = (directory.clone(), cell.clone());
                    let writer = thread::spawn(move || other.0.try_grow(|slot| {
                        other.0.publish(slot, (&*other.1 as *const AtomicU64).cast_mut());
                        true
                    }));
                    let local = directory.try_grow(|slot| {
                        directory.publish(slot, (&*cell as *const AtomicU64).cast_mut());
                        true
                    });
                    assert_ne!(local == MappingGrowth::Added, writer.join().unwrap() == MappingGrowth::Added);
                    assert!(directory.get(0).is_some());
                });
            }
        }
    };
}
growth_proofs!(loom_mapping_growth, loom, loom_src, crate::ring3_concurrency::loom_run);
growth_proofs!(shuttle_mapping_growth, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
