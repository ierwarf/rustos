//! Loom + Shuttle concurrency proofs over `ExhaustionLatch` in
//! `kernel/ps/src/multitask/scheduler/scheduling_context.rs`.

macro_rules! exhaustion_latch_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_kern_scheduling_context::{ExhaustionLatch, LATCH_EMPTY};
            use $tool::sync::atomic::Ordering;
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn w3_kern_exhaustion_latch_concurrent_writers_and_reader_yield_untorn_pair() {
                $run(|| {
                    let latch = Arc::new(ExhaustionLatch::new());
                    let w1 = latch.clone();
                    let w2 = latch.clone();
                    let t1 = thread::spawn(move || w1.publish(0x1111, 100));
                    let t2 = thread::spawn(move || w2.publish(0x2222, 200));
                    let first = latch.take();
                    t1.join().unwrap();
                    t2.join().unwrap();
                    let second = latch.take();

                    let mut seen = Vec::new();
                    for pair in [first, second].into_iter().flatten() {
                        assert!(
                            pair == (0x1111, 100) || pair == (0x2222, 200),
                            "observed torn exhaustion pair: {pair:?}"
                        );
                        seen.push(pair);
                    }
                    assert!(!seen.is_empty(), "at least one published pair must be observable");
                    assert!(latch.take().is_none());
                    assert_eq!(latch.state.load(Ordering::Acquire), LATCH_EMPTY);
                });
            }

            #[test]
            fn w3_kern_exhaustion_latch_recycle_prevents_write_overtaking_read() {
                $run(|| {
                    let latch = Arc::new(ExhaustionLatch::new());
                    latch.publish(0xaaaa, 11);

                    let reader_latch = latch.clone();
                    let reader = thread::spawn(move || reader_latch.take());
                    // Second writer races the reader's LATCH_READY -> LATCH_READING -> LATCH_EMPTY.
                    latch.publish(0xbbbb, 22);
                    let first = reader.join().unwrap();
                    assert_eq!(
                        first,
                        Some((0xaaaa, 11)),
                        "reader must observe exact first pair without second writer tearing it"
                    );
                    if let Some(second) = latch.take() {
                        assert_eq!(second, (0xbbbb, 22));
                    }
                    assert_eq!(latch.state.load(Ordering::Acquire), LATCH_EMPTY);
                });
            }

            #[test]
            fn w3_kern_exhaustion_latch_two_readers_consume_once() {
                $run(|| {
                    let latch = Arc::new(ExhaustionLatch::new());
                    let r1_latch = latch.clone();
                    let r2_latch = latch.clone();
                    let r1 = thread::spawn(move || r1_latch.take());
                    let r2 = thread::spawn(move || r2_latch.take());
                    latch.publish(0x4242, 7_000);
                    let a = r1.join().unwrap();
                    let b = r2.join().unwrap();
                    let final_drain = latch.take();

                    let results: Vec<(u64, u64)> = [a, b, final_drain].into_iter().flatten().collect();
                    assert_eq!(results, vec![(0x4242, 7_000)]);
                    assert_eq!(latch.state.load(Ordering::Acquire), LATCH_EMPTY);
                });
            }
        }
    };
}

exhaustion_latch_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
exhaustion_latch_cases!(shuttle_case, shuttle, shuttle_src, |f| shuttle::check_random(f, 1000));
