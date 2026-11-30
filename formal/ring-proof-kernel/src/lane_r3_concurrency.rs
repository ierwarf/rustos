//! loom and shuttle tests of lane_r3 (see `lane!` in lib.rs).
//!
//! `lane_r3_concurrency!` bodies run under loom and shuttle; `lane_r3_sc!`
//! bodies depend on the SeqCst total order (store-buffering) and run under
//! shuttle only, because loom 0.7 treats SeqCst as acquire/release.

macro_rules! lane_r3_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_r3::$src::r3_alloc_lock::{AllocLock, CONTENDED};
            use crate::lane_r3::$src::r3_end_table::{claim, clear, lookup, Slot};
            use crate::lane_r3::$src::r3_pressure_gate::{PressureGate, Realm};
            use crate::lane_r3::$src::r3_serialized_pass::{release_pending_slot, reserve_pending_slot};
            use crate::lane_r3::$src::r3_snapshot_budget::SnapshotBudget;
            use $tool::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            /// The futex as the kernel specifies it: compare the word and sleep
            /// atomically with respect to a waker that changed the word first.
            struct Futex {
                lock: Mutex<()>,
                cv: Condvar,
            }
            impl Futex {
                fn new() -> Self {
                    Self { lock: Mutex::new(()), cv: Condvar::new() }
                }
                fn park(&self, word: &AtomicU32, expected: u32) {
                    let guard = self.lock.lock().unwrap();
                    if word.load(Ordering::SeqCst) == expected {
                        drop(self.cv.wait(guard).unwrap());
                    }
                }
                fn wake(&self) {
                    let _guard = self.lock.lock().unwrap();
                    self.cv.notify_one();
                }
            }

            /// The allocator lock under three contenders (one spin, then sleep):
            /// never two holders, no sleeper stranded after the last unlock, and
            /// each holder sees the previous holder's plain read-modify-write of
            /// the protected word (a missing Acquire/Release loses an update).
            #[test]
            fn alloc_lock_is_a_mutex_with_publication_and_no_lost_wake() {
                $run(|| {
                    struct Shared {
                        lock: AllocLock,
                        futex: Futex,
                        data: AtomicUsize,
                        inside: AtomicUsize,
                    }
                    let shared = Arc::new(Shared {
                        lock: AllocLock::new(),
                        futex: Futex::new(),
                        data: AtomicUsize::new(0),
                        inside: AtomicUsize::new(0),
                    });
                    let body = |s: &Shared| {
                        s.lock.lock(1, |word| s.futex.park(word, CONTENDED));
                        // Relaxed on purpose: only the lock may publish `data`.
                        assert_eq!(s.inside.fetch_add(1, Ordering::Relaxed), 0, "two holders");
                        let seen = s.data.load(Ordering::Relaxed);
                        s.data.store(seen + 1, Ordering::Relaxed);
                        s.inside.fetch_sub(1, Ordering::Relaxed);
                        s.lock.unlock(|_| s.futex.wake());
                    };
                    let handles: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let shared = shared.clone();
                            thread::spawn(move || body(&shared))
                        })
                        .collect();
                    body(&shared);
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    assert_eq!(shared.data.load(Ordering::Relaxed), 3, "a critical section's write was lost");
                });
            }

            /// Two threads claim, read and clear the single slot of a table: a
            /// successful claim reads back exactly its own end (never the other
            /// thread's, never a stale one), and the slot is free afterwards.
            #[test]
            fn end_table_slot_handoff_never_leaks_another_threads_end() {
                $run(|| {
                    let table: Arc<std::vec::Vec<Slot>> = Arc::new((0..1).map(|_| Slot::new()).collect());
                    let handles: std::vec::Vec<_> = (1..=2u64)
                        .map(|tid| {
                            let table = table.clone();
                            thread::spawn(move || {
                                if let Some(slot) = claim(&table, tid, tid * 11) {
                                    assert_eq!(lookup(&table, tid), tid * 11, "own end not visible");
                                    assert_eq!(lookup(&table, 3 - tid), 0, "another thread's slot answered");
                                    clear(&table, slot);
                                    assert_eq!(lookup(&table, tid), 0, "end survived clear");
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    assert!(claim(&table, 9, 1).is_some(), "the slot leaked");
                });
            }

            /// Three admitters against a limit of two: `used` never exceeds it
            /// and every refund is exact.
            #[test]
            fn snapshot_budget_never_exceeds_its_limit_and_refunds_exactly() {
                $run(|| {
                    let budget = Arc::new(SnapshotBudget::new(2));
                    let live = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (0..3)
                        .map(|_| {
                            let (budget, live) = (budget.clone(), live.clone());
                            thread::spawn(move || {
                                if let Some(reservation) = budget.reserve(1) {
                                    let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                                    assert!(now <= 2, "budget exceeded: {now} live");
                                    assert!(budget.used() <= 2);
                                    live.fetch_sub(1, Ordering::SeqCst);
                                    drop(reservation);
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    assert_eq!(budget.used(), 0);
                });
            }

            /// The pressure thread's seqlock: a reader that gets a snapshot
            /// while a publish rewrites the pid list and the realm sees one
            /// whole publication (all pids and the realm agree), never a mix.
            #[test]
            fn pressure_gate_seqlock_never_returns_a_torn_snapshot() {
                $run(|| {
                    let gate = Arc::new(PressureGate::new());
                    let writer = {
                        let gate = gate.clone();
                        thread::spawn(move || {
                            gate.publish_protected([7u64, 7].into_iter(), Some(Realm { handle: 7, job: 7 }));
                        })
                    };
                    let mut out = [0u64; 2];
                    if let Some(snapshot) = gate.read_protected(&mut out) {
                        match snapshot.len {
                            0 => assert!(snapshot.realm.is_none() && !snapshot.overflow, "torn empty snapshot"),
                            2 => {
                                assert_eq!(out, [7, 7], "torn pid list");
                                assert_eq!(snapshot.realm, Some(Realm { handle: 7, job: 7 }), "torn realm");
                            }
                            other => panic!("torn length {other}"),
                        }
                    }
                    writer.join().unwrap();
                    let snapshot = gate.read_protected(&mut out).expect("no publish in flight");
                    assert_eq!((snapshot.len, out), (2, [7, 7]));
                });
            }

            /// Two contexts due at the same instant: the pass runs exactly once
            /// (the stale-deadline re-check under the gate), never concurrently.
            #[test]
            fn pressure_gate_runs_a_due_pass_exactly_once() {
                $run(|| {
                    let gate = Arc::new(PressureGate::new());
                    let runs = Arc::new(AtomicUsize::new(0));
                    let inside = Arc::new(AtomicUsize::new(0));
                    let step = |gate: &PressureGate, runs: &AtomicUsize, inside: &AtomicUsize, thread_side: bool| {
                        let pass = || {
                            assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0, "two passes at once");
                            runs.fetch_add(1, Ordering::SeqCst);
                            inside.fetch_sub(1, Ordering::SeqCst);
                        };
                        if thread_side {
                            gate.thread_step(100, 50, pass);
                        } else {
                            gate.inline_tick(100, 50, pass);
                        }
                    };
                    let other = {
                        let (gate, runs, inside) = (gate.clone(), runs.clone(), inside.clone());
                        thread::spawn(move || step(&gate, &runs, &inside, true))
                    };
                    step(&gate, &runs, &inside, false);
                    other.join().unwrap();
                    assert_eq!(runs.load(Ordering::SeqCst), 1, "a due pass ran twice or never");
                });
            }

            /// Two admitters race for the last of two slots, then complete:
            /// the counter never exceeds the limit and returns to zero.
            #[test]
            fn pending_slots_never_exceed_the_limit_and_refund_exactly() {
                $run(|| {
                    let counter = Arc::new(AtomicUsize::new(0));
                    let live = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (0..3)
                        .map(|_| {
                            let (counter, live) = (counter.clone(), live.clone());
                            thread::spawn(move || {
                                if reserve_pending_slot(&counter, 2) {
                                    let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                                    assert!(now <= 2, "limit exceeded: {now} live");
                                    live.fetch_sub(1, Ordering::SeqCst);
                                    release_pending_slot(&counter);
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    assert_eq!(counter.load(Ordering::SeqCst), 0);
                });
            }
        }
    };
}

macro_rules! lane_r3_sc {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_r3::$src::r3_serialized_pass::run_serialized_passes;
            use $tool::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            /// Two callers each commit a state change, then request a pass. Once
            /// both calls returned, some pass started after the *last* commit
            /// (a request is never stranded behind a runner that already left)
            /// and no two passes overlapped. Under loom the pre-fix
            /// Acquire/Release version of `serialized_pass.rs` fails this body
            /// ("commit never seen": the runner's `running = false` store and
            /// `requested` re-check both read stale values); loom also fails the
            /// fixed SeqCst version because it models SeqCst as acquire/release,
            /// so the fixed protocol is checked under shuttle only.
            #[test]
            fn serialized_passes_never_strand_a_request() {
                $run(|| {
                    struct Shared {
                        requested: AtomicBool,
                        running: AtomicBool,
                        committed: AtomicUsize,
                        observed: AtomicUsize,
                        inside: AtomicUsize,
                    }
                    let shared = Arc::new(Shared {
                        requested: AtomicBool::new(false),
                        running: AtomicBool::new(false),
                        committed: AtomicUsize::new(0),
                        observed: AtomicUsize::new(0),
                        inside: AtomicUsize::new(0),
                    });
                    let call = |shared: &Shared| {
                        // The commit a pass must observe: it precedes the call.
                        shared.committed.fetch_add(1, Ordering::SeqCst);
                        run_serialized_passes(&shared.requested, &shared.running, || {
                            assert_eq!(shared.inside.fetch_add(1, Ordering::SeqCst), 0, "two passes at once");
                            let seen = shared.committed.load(Ordering::SeqCst);
                            shared.observed.fetch_max(seen, Ordering::SeqCst);
                            shared.inside.fetch_sub(1, Ordering::SeqCst);
                        });
                    };
                    let other = {
                        let shared = shared.clone();
                        thread::spawn(move || call(&shared))
                    };
                    call(&shared);
                    other.join().unwrap();
                    assert_eq!(
                        shared.observed.load(Ordering::SeqCst),
                        2,
                        "a returned call's commit was never seen by any pass"
                    );
                    assert!(!shared.requested.load(Ordering::SeqCst), "a request is left outstanding");
                });
            }
        }
    };
}

lane_r3_concurrency!(loom_r3, loom, lv, crate::ring3_concurrency::loom_run);
lane_r3_concurrency!(shuttle_r3, shuttle, sv, crate::ring3_concurrency::shuttle_run);
lane_r3_sc!(shuttle_r3_sc, shuttle, sv, crate::ring3_concurrency::shuttle_run);
