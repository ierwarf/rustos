//! loom and shuttle tests of the real Ring 3 state machines.
//!
//! One body, two schedulers: `ring3_concurrency!` instantiates the same tests
//! over loom (exhaustive, models weak memory) and shuttle (randomized, deep).
//! A lost wake shows up as a deadlock in either; an overlap as an assertion.
//! The futex is modelled the way the kernel specifies it: compare the word and
//! sleep atomically with respect to a waker that changed the word first.

macro_rules! ring3_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::bulk_plan::ChunkCursor;
            use crate::$src::class_limit::ClassLimit;
            use crate::$src::remote_vfs_ref_count::RefCount;
            use crate::$src::slot_pool::{claim_slot, release_slot};
            use crate::$src::snapshot_signal::{SnapshotWorkerAdmission, SnapshotWorkerSignal};
            use crate::$src::storage_gate::Gate;
            use crate::$src::transport_lifecycle::TransportLifecycle;
            use $tool::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            #[test]
            fn remote_vfs_fast_unpin_leaves_a_single_final_retirement() {
                $run(|| {
                    struct Shared {
                        count: RefCount,
                        registry: Mutex<()>,
                        published: [AtomicUsize; 3],
                        finals: AtomicUsize,
                    }
                    impl Shared {
                        fn drop_ref(&self, holder: usize, fast: bool) {
                            self.published[holder].store(1, Ordering::Relaxed);
                            if fast && self.count.try_release_nonfinal() {
                                return;
                            }
                            let _guard = self.registry.lock().unwrap();
                            if self.count.release_locked().expect("owns a reference") {
                                for visible in &self.published {
                                    assert_eq!(visible.load(Ordering::Relaxed), 1);
                                }
                                assert_eq!(self.finals.fetch_add(1, Ordering::Relaxed), 0);
                            }
                        }
                    }
                    let shared = Arc::new(Shared {
                        count: RefCount::new(),
                        registry: Mutex::new(()),
                        published: core::array::from_fn(|_| AtomicUsize::new(0)),
                        finals: AtomicUsize::new(0),
                    });
                    // Publish one descriptor plus two pins before racing release.
                    shared.count.initialize_locked();
                    assert!(shared.count.acquire_locked());
                    assert!(shared.count.acquire_locked());
                    let a = shared.clone();
                    let b = shared.clone();
                    let a = thread::spawn(move || a.drop_ref(0, true));
                    let b = thread::spawn(move || b.drop_ref(1, true));
                    shared.drop_ref(2, false);
                    a.join().unwrap();
                    b.join().unwrap();
                    assert_eq!(shared.finals.load(Ordering::Relaxed), 1);
                    assert!(!shared.count.acquire_locked());
                    shared.count.initialize_locked();
                    assert_eq!(shared.count.release_locked(), Some(true));
                });
            }

            struct Futex {
                lock: Mutex<()>,
                cv: Condvar,
            }
            impl Futex {
                fn new() -> Self {
                    Self { lock: Mutex::new(()), cv: Condvar::new() }
                }
                /// Sleeps only while `word == expected`, checked under the lock
                /// the waker also takes after changing the word.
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

            /// Three lockers: never two inside, nobody left parked after the
            /// last release (a lost wake would deadlock the model).
            #[test]
            fn storage_gate_is_a_mutex_without_lost_wakes() {
                $run(|| {
                    struct Shared {
                        gate: Gate,
                        futex: Futex,
                        inside: AtomicU32,
                        total: AtomicU32,
                    }
                    let shared = Arc::new(Shared {
                        gate: Gate::new(),
                        futex: Futex::new(),
                        inside: AtomicU32::new(0),
                        total: AtomicU32::new(0),
                    });
                    let body = |shared: &Shared| {
                        shared
                            .gate
                            .lock(u64::MAX, || 0, |word, expected, _| shared.futex.park(word, expected))
                            .unwrap();
                        assert_eq!(shared.inside.fetch_add(1, Ordering::SeqCst), 0, "two holders at once");
                        shared.total.fetch_add(1, Ordering::SeqCst);
                        shared.inside.fetch_sub(1, Ordering::SeqCst);
                        shared.gate.unlock(|_| shared.futex.wake());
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
                    assert_eq!(shared.total.load(Ordering::SeqCst), 3);
                    assert!(shared.gate.try_lock(), "the gate is free after everyone left");
                });
            }

            /// Two claimants of the last free slot: exactly one wins.
            #[test]
            fn slot_pool_hands_the_last_slot_to_exactly_one_claimant() {
                $run(|| {
                    let busy = Arc::new(AtomicU32::new(u32::MAX >> 1));
                    let wins = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let (busy, wins) = (busy.clone(), wins.clone());
                            thread::spawn(move || {
                                if let Some(slot) = claim_slot(&busy) {
                                    assert_eq!(slot, 31);
                                    wins.fetch_add(1, Ordering::SeqCst);
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    assert_eq!(wins.load(Ordering::SeqCst), 1);
                    assert_eq!(busy.load(Ordering::SeqCst), u32::MAX);
                });
            }

            /// Claim, use, release cycles from two threads never share a slot,
            /// and a slot's previous holder's write is visible to the next.
            #[test]
            fn slot_pool_never_shares_a_slot_and_publishes_the_previous_holders_stores() {
                $run(|| {
                    struct Pool {
                        busy: AtomicU32,
                        owner: [AtomicUsize; 2],
                        marker: [AtomicUsize; 2],
                    }
                    // Two slots are enough to contend: the rest start busy.
                    let pool = Arc::new(Pool {
                        busy: AtomicU32::new(u32::MAX << 2),
                        owner: [AtomicUsize::new(0), AtomicUsize::new(0)],
                        marker: [AtomicUsize::new(0), AtomicUsize::new(0)],
                    });
                    let handles: std::vec::Vec<_> = (1..=2usize)
                        .map(|me| {
                            let pool = pool.clone();
                            thread::spawn(move || {
                                if let Some(slot) = claim_slot(&pool.busy) {
                                    assert_eq!(pool.owner[slot].swap(me, Ordering::Relaxed), 0, "slot shared");
                                    // The previous holder left `marker == its id` before releasing.
                                    let seen = pool.marker[slot].load(Ordering::Relaxed);
                                    assert!(seen == 0 || seen == 3 - me, "stale marker {seen}");
                                    pool.marker[slot].store(me, Ordering::Relaxed);
                                    pool.owner[slot].store(0, Ordering::Relaxed);
                                    release_slot(&pool.busy, slot);
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    assert_eq!(pool.busy.load(Ordering::SeqCst), u32::MAX << 2);
                });
            }

            /// A limit-1 class admits one execution at a time and accounts for
            /// every refusal.
            #[test]
            fn class_limit_admits_one_at_a_time_and_counts_every_refusal() {
                $run(|| {
                    let class = Arc::new(ClassLimit::new(1));
                    let inside = Arc::new(AtomicU32::new(0));
                    let admitted = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let (class, inside, admitted) = (class.clone(), inside.clone(), admitted.clone());
                            thread::spawn(move || {
                                for _ in 0..2 {
                                    if let Some(permit) = class.try_acquire() {
                                        assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0, "limit exceeded");
                                        admitted.fetch_add(1, Ordering::SeqCst);
                                        inside.fetch_sub(1, Ordering::SeqCst);
                                        drop(permit);
                                    }
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    let seen = class.occupancy();
                    assert_eq!(seen.in_flight, 0);
                    assert_eq!(admitted.load(Ordering::SeqCst) as u64 + seen.refused, 4);
                    assert!(seen.high_water == 1);
                });
            }

            /// Receiver publishes a job and wakes; the worker claims it. The
            /// worker never sleeps on a published job, sees the receiver's
            /// payload, and the slot is reusable afterwards.
            #[test]
            fn snapshot_handoff_never_strands_a_published_job() {
                $run(|| {
                    struct Shared {
                        admission: SnapshotWorkerAdmission,
                        signal: SnapshotWorkerSignal,
                        futex: Futex,
                        payload: AtomicUsize,
                    }
                    let shared = Arc::new(Shared {
                        admission: SnapshotWorkerAdmission::new(),
                        signal: SnapshotWorkerSignal::new(),
                        futex: Futex::new(),
                        payload: AtomicUsize::new(0),
                    });
                    let worker = {
                        let shared = shared.clone();
                        thread::spawn(move || loop {
                            let job = shared.signal.claim_or_wait(
                                || shared.admission.try_claim().then_some(()),
                                |word, observed| shared.futex.park(word, observed),
                            );
                            if job.is_some() {
                                // ORDERING: the admission claim must publish the receiver's write.
                                assert_eq!(shared.payload.load(Ordering::Relaxed), 42);
                                shared.admission.release();
                                break;
                            }
                        })
                    };
                    assert!(shared.admission.try_reserve());
                    shared.payload.store(42, Ordering::Relaxed);
                    shared.admission.publish_ready();
                    shared.signal.publish();
                    shared.futex.wake();
                    worker.join().unwrap();
                    assert!(shared.admission.try_reserve(), "the slot is reusable");
                });
            }

            /// Two lanes drain a three-chunk job: every chunk is claimed once,
            /// exactly one completion is the last, the first error wins, and
            /// the last completer sees every chunk's bytes.
            #[test]
            fn bulk_lanes_claim_each_chunk_once_and_the_last_completion_sees_all_bytes() {
                $run(|| {
                    struct Job {
                        cursor: ChunkCursor,
                        seen: [AtomicU32; 3],
                        bytes: [AtomicUsize; 3],
                        lasts: AtomicU32,
                    }
                    let job = Arc::new(Job {
                        cursor: ChunkCursor::new(3).unwrap(),
                        seen: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)],
                        bytes: [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)],
                        lasts: AtomicU32::new(0),
                    });
                    let lane = |job: &Job| {
                        while let Some(index) = job.cursor.claim() {
                            job.seen[index].fetch_add(1, Ordering::SeqCst);
                            // The storaged reply copy: plain data the owner reads after `finished`.
                            job.bytes[index].store(index + 1, Ordering::Relaxed);
                            let result = if index == 1 { Err(7) } else { Ok(()) };
                            if job.cursor.complete(result) {
                                job.lasts.fetch_add(1, Ordering::SeqCst);
                                for (i, byte) in job.bytes.iter().enumerate() {
                                    assert_eq!(byte.load(Ordering::Relaxed), i + 1, "last completer missed a chunk");
                                }
                            }
                        }
                    };
                    let helper = {
                        let job = job.clone();
                        thread::spawn(move || lane(&job))
                    };
                    lane(&job);
                    helper.join().unwrap();
                    for seen in &job.seen {
                        assert_eq!(seen.load(Ordering::SeqCst), 1, "a chunk was claimed twice or never");
                    }
                    assert_eq!(job.lasts.load(Ordering::SeqCst), 1);
                    assert!(job.cursor.finished() && !job.cursor.has_unclaimed());
                    assert_eq!(job.cursor.error(), 7);
                });
            }

            /// Activation racing a drain: the drained word can never be
            /// resurrected by the late commit.
            #[test]
            fn transport_activation_commit_cannot_resurrect_a_drained_word() {
                $run(|| {
                    let lifecycle = Arc::new(TransportLifecycle::detached());
                    let activator = {
                        let lifecycle = lifecycle.clone();
                        thread::spawn(move || lifecycle.activate(2))
                    };
                    lifecycle.request_drain();
                    let activated = activator.join().unwrap();
                    match lifecycle.finish_drain() {
                        Some(epoch) => {
                            assert_eq!(epoch, 2);
                            assert!(lifecycle.try_claim(2).is_none(), "resurrected after revoke");
                        }
                        None => {
                            // The drain ran before activation began, so it drained nothing.
                            assert!(activated && lifecycle.try_claim(2).is_some());
                        }
                    }
                });
            }
        }
    };
}

/// Tests whose correctness argument is a SeqCst total order (a store-buffering
/// pattern). loom 0.7 treats SeqCst as acquire/release, so it reports such a
/// pattern as broken even when it is fixed; these run under shuttle only, which
/// executes schedules sequentially consistently. The pre-fix acquire/release
/// version of `transport_lifecycle.rs` fails the first test under loom, which is
/// how the weak ordering was found.
macro_rules! ring3_sc_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::transport_lifecycle::TransportLifecycle;
            use $tool::sync::atomic::{AtomicU32, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            /// A claimant races a revoker: when the drain finishes, no claim is
            /// live, and afterwards no claim is admitted.
            #[test]
            fn transport_drain_finishes_only_after_every_claim_left() {
                $run(|| {
                    let lifecycle = Arc::new(TransportLifecycle::detached());
                    assert!(lifecycle.activate(1));
                    let held = Arc::new(AtomicU32::new(0));
                    let claimant = {
                        let (lifecycle, held) = (lifecycle.clone(), held.clone());
                        thread::spawn(move || {
                            if let Some(claim) = lifecycle.try_claim(1) {
                                held.fetch_add(1, Ordering::SeqCst);
                                let _ = claim.validate_current();
                                held.fetch_sub(1, Ordering::SeqCst);
                                drop(claim);
                            }
                        })
                    };
                    lifecycle.request_drain();
                    loop {
                        if let Some(epoch) = lifecycle.finish_drain() {
                            assert_eq!(epoch, 1);
                            assert_eq!(held.load(Ordering::SeqCst), 0, "drain finished under a live claim");
                            break;
                        }
                        thread::yield_now();
                    }
                    claimant.join().unwrap();
                    assert!(lifecycle.try_claim(1).is_none(), "a claim was admitted after revocation");
                    assert_eq!(lifecycle.in_flight(), 0);
                });
            }
        }
    };
}

#[cfg(test)]
pub(crate) fn loom_run(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
}

#[cfg(test)]
pub(crate) fn shuttle_run(f: impl Fn() + Sync + Send + 'static) {
    shuttle::check_random(f, 3_000);
}

#[cfg(test)]
ring3_concurrency!(loom_ring3, loom, loom_src, crate::ring3_concurrency::loom_run);
#[cfg(test)]
ring3_concurrency!(shuttle_ring3, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
ring3_sc_concurrency!(shuttle_ring3_sc, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
