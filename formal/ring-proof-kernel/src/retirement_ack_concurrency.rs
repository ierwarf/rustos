//! Production ACK transitions under a model terminal lock. The watermark,
//! fence and row reuse are modeled; external revocation is not modeled.
macro_rules! retirement_ack {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/retirement_kernel_ack.rs"));
            }
            use source::KernelState;

            #[test]
            fn production_kernel_ack_fence_and_reuse() {
                $run(|| {
                    struct Row { state: KernelState<u64>, generation: u64, done: u64 }
                    let mut initial = KernelState::Vacant;
                    assert_eq!(initial.claim(1, false), None);
                    initial = KernelState::Pending(7);
                    assert_eq!(initial.claim(1, true), None);
                    let row = Arc::new(Mutex::new(Row { state: initial, generation: 1, done: 0 }));
                    let worker = row.clone();
                    let consumer = thread::spawn(move || {
                        let claim = {
                            let mut r = worker.lock().unwrap();
                            let generation = r.generation;
                            r.state.claim(generation, false)
                        };
                        thread::yield_now();
                        if let Some((generation, effects)) = claim {
                            let mut r = worker.lock().unwrap();
                            let Row { state, generation: current, done } = &mut *r;
                            assert!(!state.complete(*current, generation, effects + 1));
                            assert!(state.complete(*current, generation, effects));
                            *done = generation;
                        }
                    });
                    let observer = row.clone();
                    let fence = thread::spawn(move || {
                        let mut r = observer.lock().unwrap();
                        if r.done >= 1 {
                            assert_eq!(r.state, KernelState::Complete);
                            r.generation = 2;
                            r.state = KernelState::Pending(7);
                            let Row { state, generation, done } = &mut *r;
                            assert_eq!(state.claim(*generation, false), Some((2, 7)));
                            assert!(!state.complete(*generation, 1, 7));
                            assert!(*done < *generation);
                            assert!(state.complete(*generation, 2, 7));
                            *done = 2;
                        } else {
                            assert_ne!(r.state, KernelState::Complete);
                        }
                    });
                    consumer.join().unwrap();
                    fence.join().unwrap();
                    let r = row.lock().unwrap();
                    assert_eq!(r.done, r.generation);
                    assert!(r.generation == 1 || r.generation == 2);
                });
            }
        }
    };
}
retirement_ack!(loom_ack, loom, crate::ring3_concurrency::loom_run);
retirement_ack!(shuttle_ack, shuttle, crate::ring3_concurrency::shuttle_run);
