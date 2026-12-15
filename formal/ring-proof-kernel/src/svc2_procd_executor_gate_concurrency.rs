//! Loom and Shuttle proofs for `services/procd/src/executor_gate.rs`, the live
//! count of procd's SLOW executor pool.
//!
//! The queue is modelled by one counter published with Release and read with
//! Acquire. The production queue is a mutex-protected ring whose `len()` takes
//! the lock, which is at least that strong, so the model is the weaker (more
//! adversarial) side. Executors are model threads that drain the counter; the
//! real stacks, thread spawn and exit asm are not modelled.

macro_rules! procd_executor_gate_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::procd_executor_gate::ExecutorGate;
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            struct Pool {
                gate: ExecutorGate,
                queued: AtomicUsize,
                processed: AtomicUsize,
                spawned: Mutex<Vec<thread::JoinHandle<()>>>,
            }

            /// `SlowJobQueue::pop`: take one queued job.
            fn pop(pool: &Pool) -> bool {
                let mut seen = pool.queued.load(Ordering::Acquire);
                while seen != 0 {
                    match pool.queued.compare_exchange(seen, seen - 1, Ordering::AcqRel, Ordering::Acquire) {
                        Ok(_) => return true,
                        Err(now) => seen = now,
                    }
                }
                false
            }

            /// The executor thread's loop: drain, then the idle-exit decision.
            fn executor(pool: Arc<Pool>) {
                loop {
                    while pop(&pool) {
                        pool.processed.fetch_add(1, Ordering::Relaxed);
                    }
                    if pool.gate.retire_if_idle(|| pool.queued.load(Ordering::Acquire)) {
                        break;
                    }
                }
            }

            fn spawn_executor(pool: &Arc<Pool>) -> bool {
                let child = pool.clone();
                let handle = thread::spawn(move || executor(child));
                pool.spawned.lock().unwrap().push(handle);
                true
            }

            fn new_pool() -> Arc<Pool> {
                Arc::new(Pool {
                    gate: ExecutorGate::new(),
                    queued: AtomicUsize::new(0),
                    processed: AtomicUsize::new(0),
                    spawned: Mutex::new(Vec::new()),
                })
            }

            fn join_all(pool: &Pool) {
                loop {
                    let handle = pool.spawned.lock().unwrap().pop();
                    match handle {
                        Some(handle) => handle.join().unwrap(),
                        None => break,
                    }
                }
            }

            #[test]
            fn procd_executor_retire_never_strands_a_queued_job() {
                $run(|| {
                    let pool = new_pool();
                    // One executor is already live and about to find the queue empty.
                    assert!(pool.gate.ensure(|| 1, || true));
                    let retiring = {
                        let pool = pool.clone();
                        thread::spawn(move || executor(pool))
                    };
                    // The producer: queue a job, then staff it (`ensure_executors`).
                    pool.queued.fetch_add(1, Ordering::Release);
                    let staffed = {
                        let spawner = pool.clone();
                        pool.gate.ensure(
                            || pool.queued.load(Ordering::Acquire),
                            || spawn_executor(&spawner),
                        )
                    };
                    assert!(staffed);
                    retiring.join().unwrap();
                    join_all(&pool);
                    assert_eq!(pool.queued.load(Ordering::Acquire), 0, "a job was stranded");
                    assert_eq!(pool.processed.load(Ordering::Relaxed), 1);
                    assert_eq!(pool.gate.live(), 0, "every executor retired");
                });
            }

            #[test]
            fn procd_executor_reservation_never_exceeds_need() {
                $run(|| {
                    let gate = Arc::new(ExecutorGate::new());
                    let started = Arc::new(AtomicUsize::new(0));
                    let producers = [true, false].map(|spawn_ok| {
                        let gate = gate.clone();
                        let started = started.clone();
                        thread::spawn(move || {
                            gate.ensure(
                                || 1,
                                || {
                                    if spawn_ok {
                                        started.fetch_add(1, Ordering::Relaxed);
                                    }
                                    spawn_ok
                                },
                            )
                        })
                    });
                    let results = producers.map(|p| p.join().unwrap());
                    let started = started.load(Ordering::Relaxed);
                    assert!(started <= 1, "more executors than needed");
                    assert_eq!(gate.live(), started, "a refused spawn must return its reservation");
                    // The refusing producer reports it only when no executor was live.
                    assert!(results[0], "the spawner always ends staffed");
                });
            }

            /// No executor can start. A producer that queued a job and saw another
            /// producer's transient reservation returns "staffed" without spawning;
            /// the producer whose spawn failed returns the reservation and then
            /// refuses every unstarted job while no executor is live
            /// (`refuse_unstarted_jobs_if_unstaffed`). That refusal must see the
            /// other producer's job, or the job waits for ever.
            #[test]
            fn procd_executor_refusal_sees_jobs_of_producers_that_saw_the_reservation() {
                $run(|| {
                    let pool = new_pool();
                    let refused = Arc::new(AtomicUsize::new(0));
                    let producers = [(), ()].map(|_| {
                        let pool = pool.clone();
                        let refused = refused.clone();
                        thread::spawn(move || {
                            pool.queued.fetch_add(1, Ordering::Release);
                            let staffed = pool.gate.ensure(
                                || pool.queued.load(Ordering::Acquire).min(1),
                                || false,
                            );
                            if !staffed {
                                while pool.gate.live() == 0 && pop(&pool) {
                                    refused.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        })
                    });
                    for producer in producers {
                        producer.join().unwrap();
                    }
                    assert_eq!(pool.queued.load(Ordering::Acquire), 0, "a job was stranded");
                    assert_eq!(refused.load(Ordering::Relaxed), 2);
                });
            }
        }
    };
}

procd_executor_gate_tests!(loom_procd_executor_gate, loom, loom_src, crate::ring3_concurrency::loom_run);
procd_executor_gate_tests!(shuttle_procd_executor_gate, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
