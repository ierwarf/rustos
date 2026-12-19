//! The actual process-placement accounting leaf, under a modeled Class55 turn.
macro_rules! process_cpu_time {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::process_cpu_time::{MemberRow, ProcessCpuTime};
            use $tool::{
                sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}},
                thread,
            };

            #[test]
            fn process_cpu_time_reclaim_retains_exact_original_slot_once() {
                $run(|| {
                    const RESET_BEFORE_TRANSFER: bool = false;
                    let shared = Arc::new((
                        Mutex::new((ProcessCpuTime::new(), vec![
                            MemberRow::new((1, 101)),
                            MemberRow::new((2, 102)),
                        ])),
                        AtomicU64::new(30),
                    ));
                    let writer = shared.clone();
                    let reclaim = thread::spawn(move || {
                        if RESET_BEFORE_TRANSFER {
                            writer.1.store(0, Ordering::Release);
                            thread::yield_now();
                        }
                        {
                            let mut turn = writer.0.lock().unwrap();
                            let (time, rows) = &mut *turn;
                            let settled = writer.1.load(Ordering::Acquire);
                            assert_eq!(time.reserve_reclaim(&mut rows[1], 1, settled), Some(()));
                            assert_eq!(time.reserve_reclaim(&mut rows[1], 2, 999), None);
                        }
                        if !RESET_BEFORE_TRANSFER {
                            writer.1.store(0, Ordering::Release);
                        }
                        thread::yield_now();
                        writer.0.lock().unwrap().1.remove(1);
                        writer.1.store(999, Ordering::Release);
                    });
                    let observer = shared.clone();
                    let read = thread::spawn(move || {
                        let mut turn = observer.0.lock().unwrap();
                        let (time, rows) = &mut *turn;
                        assert_eq!(
                            time.read(rows, (1, 101), 70, |slot| {
                                assert_eq!(slot, 2);
                                observer.1.load(Ordering::Acquire)
                            }),
                            Some(100),
                            "process CPU time lost or inherited recycled slot"
                        );
                    });
                    reclaim.join().unwrap();
                    read.join().unwrap();
                    let mut turn = shared.0.lock().unwrap();
                    let (time, rows) = &mut *turn;
                    assert_eq!(
                        time.read(rows, (1, 101), 71, |_| panic!("retired slot read")),
                        Some(101),
                        "process CPU time lost or inherited recycled slot"
                    );
                });
            }
        }
    };
}

process_cpu_time!(loom_model, loom, loom_src, crate::ring3_concurrency::loom_run);
process_cpu_time!(shuttle_model, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
