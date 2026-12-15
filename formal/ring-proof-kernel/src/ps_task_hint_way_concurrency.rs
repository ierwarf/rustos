//! Loom and Shuttle proofs for `kernel/ps/src/multitask/scheduler/task_directory/hint_way.rs`.
//!
//! Every pair carries `slot == id * 10`, so a mixture of two publications is
//! detectable. Production callers race freely from several CPUs (task creation
//! and activation call `task_directory::record`), so the model has two writers.

macro_rules! ps_task_hint_way_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::ps_task_hint_way::HintWay;
            use $tool::sync::Arc;
            use $tool::thread;

            fn pair(id: u64) -> (u64, u32) {
                (id, id as u32 * 10)
            }

            fn coherent(seen: Option<(u64, usize)>) {
                if let Some((id, slot)) = seen {
                    assert!(matches!(id, 1..=3), "unknown id {id}");
                    assert_eq!(slot, id as usize * 10, "torn pair ({id}, {slot})");
                }
            }

            #[test]
            fn task_hint_way_reader_never_sees_a_torn_pair() {
                $run(|| {
                    let way = Arc::new(HintWay::new());
                    let (id, slot) = pair(1);
                    assert!(way.store(id, slot));
                    let writers: Vec<_> = [2_u64, 3]
                        .into_iter()
                        .map(|id| {
                            let way = way.clone();
                            thread::spawn(move || {
                                let (id, slot) = pair(id);
                                way.store(id, slot)
                            })
                        })
                        .collect();
                    coherent(way.load());
                    coherent(way.load());
                    for writer in writers {
                        writer.join().unwrap();
                    }
                    coherent(way.load());
                });
            }

            #[test]
            fn task_hint_way_racing_writers_publish_one_coherent_pair() {
                $run(|| {
                    let way = Arc::new(HintWay::new());
                    let writers: Vec<_> = [2_u64, 3]
                        .into_iter()
                        .map(|id| {
                            let way = way.clone();
                            thread::spawn(move || {
                                let (id, slot) = pair(id);
                                way.store(id, slot).then_some(id)
                            })
                        })
                        .collect();
                    let won: Vec<u64> = writers
                        .into_iter()
                        .filter_map(|writer| writer.join().unwrap())
                        .collect();
                    assert!(!won.is_empty(), "an empty way always admits one writer");
                    let seen = way.load().expect("a published way is readable once quiescent");
                    coherent(Some(seen));
                    assert!(won.contains(&seen.0), "published pair belongs to a winning writer");
                    assert!(!way.vacant());
                });
            }
        }
    };
}

ps_task_hint_way_tests!(loom_ps_task_hint_way, loom, loom_src, crate::ring3_concurrency::loom_run);
ps_task_hint_way_tests!(shuttle_ps_task_hint_way, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
