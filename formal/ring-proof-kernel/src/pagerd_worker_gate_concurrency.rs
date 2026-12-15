//! Loom and Shuttle concurrency proofs for `services/pagerd/src/worker_gate.rs`.

macro_rules! pagerd_worker_gate_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::pagerd_worker_gate::{PagerStateLock, WorkerPoolGate};
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn pagerd_worker_slot_claim_is_exclusive_and_rolls_back_on_error() {
                $run(|| {
                    let gate = Arc::new(WorkerPoolGate::new());
                    let winners = Arc::new(AtomicUsize::new(0));
                    let a = {
                        let gate = gate.clone();
                        let winners = winners.clone();
                        thread::spawn(move || {
                            if gate.try_claim_slot(0) {
                                // Simulate a spawn refusal and rollback.
                                gate.release_slot(0);
                                return true;
                            }
                            let _ = &winners;
                            false
                        })
                    };
                    let b = {
                        let gate = gate.clone();
                        let winners = winners.clone();
                        thread::spawn(move || {
                            if gate.try_claim_slot(0) {
                                winners.fetch_add(1, Ordering::Relaxed);
                            }
                        })
                    };
                    let _ = a.join().unwrap();
                    b.join().unwrap();
                    let claimed_b = winners.load(Ordering::Relaxed);
                    assert!(claimed_b <= 1);
                    // After thread A rolled back, if B did not already keep the slot,
                    // a retry must be able to claim it once.
                    let retry_claimed = gate.try_claim_slot(0);
                    assert_eq!(claimed_b + usize::from(retry_claimed), 1);
                    assert!(!gate.try_claim_slot(0));
                });
            }

            #[test]
            fn pagerd_state_lock_enforces_mutual_exclusion_and_visibility() {
                $run(|| {
                    let lock = Arc::new(PagerStateLock::new());
                    let in_cs = Arc::new(AtomicUsize::new(0));
                    let counter = Arc::new(AtomicUsize::new(0));
                    let workers = [0_usize, 1].map(|_| {
                        let lock = lock.clone();
                        let in_cs = in_cs.clone();
                        let counter = counter.clone();
                        thread::spawn(move || {
                            lock.with_lock(|| {
                                let prev = in_cs.fetch_add(1, Ordering::Relaxed);
                                assert_eq!(prev, 0, "mutual exclusion violated");
                                let cur = counter.load(Ordering::Relaxed);
                                counter.store(cur + 1, Ordering::Relaxed);
                                in_cs.fetch_sub(1, Ordering::Relaxed);
                            });
                        })
                    });
                    for w in workers {
                        w.join().unwrap();
                    }
                    assert_eq!(counter.load(Ordering::Relaxed), 2);
                });
            }

            #[test]
            fn pagerd_endpoint_publication_is_visible_to_workers() {
                $run(|| {
                    let gate = Arc::new(WorkerPoolGate::new());
                    let state_ready = Arc::new(AtomicUsize::new(0));
                    let init = {
                        let gate = gate.clone();
                        let state_ready = state_ready.clone();
                        thread::spawn(move || {
                            state_ready.store(42, Ordering::Relaxed);
                            gate.publish_endpoint(7);
                        })
                    };
                    let worker = {
                        let gate = gate.clone();
                        let state_ready = state_ready.clone();
                        thread::spawn(move || {
                            if gate.endpoint() == 7 {
                                assert_eq!(state_ready.load(Ordering::Relaxed), 42);
                            }
                        })
                    };
                    init.join().unwrap();
                    worker.join().unwrap();
                    assert_eq!(gate.endpoint(), 7);
                });
            }
        }
    };
}

pagerd_worker_gate_tests!(loom_pagerd_worker_gate, loom, loom_src, crate::ring3_concurrency::loom_run);
pagerd_worker_gate_tests!(shuttle_pagerd_worker_gate, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
