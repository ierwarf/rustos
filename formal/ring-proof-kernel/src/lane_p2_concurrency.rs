//! loom and shuttle tests of lane_p2 (see `lane!` in lib.rs).
//!
//! `lane_p2_concurrency!` bodies run under loom and shuttle; `lane_p2_shuttle!`
//! bodies model the kernel's latched notification with a Mutex+Condvar and
//! run under shuttle only. The futex is modelled the way the kernel specifies
//! it: compare the word and sleep atomically with respect to a waker that
//! changed the word first.

macro_rules! lane_p2_concurrency {
    ($name:ident, $tool:ident, $src:ident, $bulk_src:ident, $run:path) => {
        mod $name {
            use crate::$bulk_src::bulk_plan::ChunkCursor;
            use crate::lane_p2::$src::p2_class_limit::ClassLimit;
            use crate::lane_p2::$src::p2_drain_ack::DrainAck;
            use crate::lane_p2::$src::p2_park_mutex::{Park, ParkMutex};
            use crate::lane_p2::$src::p2_pool_start::PoolStart;
            use crate::lane_p2::$src::p2_read_pump_wake::{publish_submission, wait_until_read_work};
            use crate::lane_p2::$src::p2_slow_lane::{Lane, Refusal};
            use $tool::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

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
                fn wake_one(&self) {
                    let _guard = self.lock.lock().unwrap();
                    self.cv.notify_one();
                }
                fn wake_all(&self) {
                    let _guard = self.lock.lock().unwrap();
                    self.cv.notify_all();
                }
            }

            struct ModelPark {
                futex: Arc<Futex>,
            }
            // SAFETY: callbacks neither modify nor retain the mutex word.
            unsafe impl Park for ModelPark {
                fn wait(&self, word: &AtomicU32, expected: u32) {
                    self.futex.park(word, expected);
                }
                fn wake(&self, _word: &AtomicU32) {
                    self.futex.wake_one();
                }
            }

            /// The FAT lock under three contenders (one spin, then park): never
            /// two holders, no waiter stranded after the last unlock, and each
            /// holder sees the previous holder's plain read-modify-write of the
            /// protected word (a missing Acquire/Release loses an update).
            #[test]
            fn park_mutex_is_a_mutex_with_publication_and_no_lost_wake() {
                $run(|| {
                    struct Shared {
                        lock: ParkMutex<(), ModelPark>,
                        data: AtomicUsize,
                        inside: AtomicUsize,
                    }
                    let shared = Arc::new(Shared {
                        lock: ParkMutex::new((), ModelPark { futex: Arc::new(Futex::new()) }),
                        data: AtomicUsize::new(0),
                        inside: AtomicUsize::new(0),
                    });
                    let body = |s: &Shared| {
                        let guard = s.lock.lock();
                        // Relaxed on purpose: only the lock may publish `data`.
                        assert_eq!(s.inside.fetch_add(1, Ordering::Relaxed), 0, "two holders");
                        let seen = s.data.load(Ordering::Relaxed);
                        s.data.store(seen + 1, Ordering::Relaxed);
                        s.inside.fetch_sub(1, Ordering::Relaxed);
                        drop(guard);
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

            /// Racing callers of the pool start: each thread index is spawned
            /// exactly once, every caller returns the started count, and a late
            /// caller parked on `STARTING` is woken by the `READY` publication.
            #[test]
            fn pool_start_spawns_once_and_late_callers_park_without_a_lost_wake() {
                $run(|| {
                    let pool = Arc::new(PoolStart::new());
                    let futex = Arc::new(Futex::new());
                    let spawned = Arc::new(AtomicUsize::new(0));
                    let call = |pool: &PoolStart, futex: &Futex, spawned: &AtomicUsize| {
                        pool.ensure(
                            2,
                            |_| {
                                spawned.fetch_add(1, Ordering::SeqCst);
                                Ok(())
                            },
                            |word, expected| futex.park(word, expected),
                            |_| futex.wake_all(),
                        )
                    };
                    let other = {
                        let (pool, futex, spawned) = (pool.clone(), futex.clone(), spawned.clone());
                        thread::spawn(move || call(&pool, &futex, &spawned))
                    };
                    assert_eq!(call(&pool, &futex, &spawned), 2, "caller saw a short count");
                    assert_eq!(other.join().unwrap(), 2, "caller saw a short count");
                    assert_eq!(spawned.load(Ordering::SeqCst), 2, "a thread was spawned twice or not at all");
                });
            }

            /// A spawn that fails stops the start; both callers read the same
            /// partial count and the failure is never retried.
            #[test]
            fn pool_start_partial_failure_is_published_and_never_retried() {
                $run(|| {
                    let pool = Arc::new(PoolStart::new());
                    let futex = Arc::new(Futex::new());
                    let attempts = Arc::new(AtomicUsize::new(0));
                    let call = |pool: &PoolStart, futex: &Futex, attempts: &AtomicUsize| {
                        pool.ensure(
                            3,
                            |index| {
                                attempts.fetch_add(1, Ordering::SeqCst);
                                if index == 1 { Err(11) } else { Ok(()) }
                            },
                            |word, expected| futex.park(word, expected),
                            |_| futex.wake_all(),
                        )
                    };
                    let other = {
                        let (pool, futex, attempts) = (pool.clone(), futex.clone(), attempts.clone());
                        thread::spawn(move || call(&pool, &futex, &attempts))
                    };
                    assert_eq!(call(&pool, &futex, &attempts), 1);
                    assert_eq!(other.join().unwrap(), 1);
                    assert_eq!(call(&pool, &futex, &attempts), 1);
                    assert_eq!(attempts.load(Ordering::SeqCst), 2, "the failed start was retried");
                });
            }

            #[test]
            fn class_limit_excludes_competing_permits_and_counts_refusals() {
                $run(|| {
                    let class = Arc::new(ClassLimit::new(1));
                    let inside = Arc::new(AtomicUsize::new(0));
                    let attempt = |class: &ClassLimit, inside: &AtomicUsize| {
                        let Some(permit) = class.try_acquire() else { return false };
                        assert_eq!(inside.fetch_add(1, Ordering::Relaxed), 0);
                        assert!(class.try_acquire().is_none(), "admitted above the limit");
                        inside.fetch_sub(1, Ordering::Relaxed);
                        drop(permit);
                        true
                    };
                    let other = {
                        let (class, inside) = (class.clone(), inside.clone());
                        thread::spawn(move || attempt(&class, &inside))
                    };
                    let _ = attempt(&class, &inside);
                    let _ = other.join().unwrap();
                    let occupancy = class.occupancy();
                    // Two outer attempts plus one forced refusal per successful
                    // attempt: the number of refusals is always two.
                    assert_eq!(occupancy.refused, 2);
                    assert_eq!(occupancy.in_flight, 0);
                    assert_eq!(occupancy.high_water, 1);
                    assert!(class.try_acquire().is_some());
                });
            }

            #[test]
            fn bulk_plan_last_chunk_wakes_the_job_owner() {
                $run(|| {
                    let cursor = Arc::new(ChunkCursor::new(2).unwrap());
                    let futex = Arc::new(Futex::new());
                    let bytes = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
                    let other = {
                        let (cursor, futex, bytes) = (cursor.clone(), futex.clone(), bytes.clone());
                        thread::spawn(move || {
                            let index = cursor.claim().unwrap();
                            bytes[index].store(1, Ordering::Relaxed);
                            cursor.complete_and_wake(Ok(()), |_| futex.wake_one());
                        })
                    };
                    let index = cursor.claim().unwrap();
                    bytes[index].store(1, Ordering::Relaxed);
                    cursor.complete_and_wake(Ok(()), |_| futex.wake_one());
                    cursor.wait_until_finished(|word, expected| futex.park(word, expected));
                    assert_eq!(bytes[0].load(Ordering::Relaxed), 1);
                    assert_eq!(bytes[1].load(Ordering::Relaxed), 1);
                    other.join().unwrap();
                });
            }

            #[test]
            fn read_pump_wake_never_sleeps_through_a_submission() {
                $run(|| {
                    let work = Arc::new((Mutex::new(0usize), Condvar::new()));
                    let submitter = {
                        let work = work.clone();
                        thread::spawn(move || {
                            let (count, cv) = &*work;
                            publish_submission(&mut count.lock().unwrap(), || cv.notify_one());
                        })
                    };
                    let (count, cv) = &*work;
                    wait_until_read_work(
                        count.lock().unwrap(),
                        |count| **count != 0,
                        |count| cv.wait(count).unwrap(),
                    );
                    submitter.join().unwrap();
                    assert_eq!(*count.lock().unwrap(), 1);
                });
            }

            fn leak_lane() -> &'static Lane<usize, 1, 8> {
                std::boxed::Box::leak(std::boxed::Box::new(Lane::new()))
            }

            /// Two receive-side admitters against a one-slot lane: never two
            /// admissions at once, every attempt is admitted or counted as a
            /// refusal, and capacity is exactly restored afterwards.
            #[test]
            fn slow_lane_admits_at_most_its_slots_and_every_refusal_is_counted() {
                $run(|| {
                    let lane = leak_lane();
                    let inside = Arc::new(AtomicUsize::new(0));
                    let admitted = Arc::new(AtomicUsize::new(0));
                    let attempt = |inside: &AtomicUsize, admitted: &AtomicUsize| {
                        if let Ok(admission) = lane.admit() {
                            assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0, "two admissions in a one-slot lane");
                            admitted.fetch_add(1, Ordering::SeqCst);
                            inside.fetch_sub(1, Ordering::SeqCst);
                            drop(admission);
                        }
                    };
                    let other = {
                        let (inside, admitted) = (inside.clone(), admitted.clone());
                        thread::spawn(move || attempt(&inside, &admitted))
                    };
                    attempt(&inside, &admitted);
                    other.join().unwrap();
                    let stats = lane.stats();
                    assert_eq!(
                        admitted.load(Ordering::SeqCst) as u64 + stats.refused_saturated + stats.refused_no_slot,
                        2,
                        "an attempt was neither admitted nor counted"
                    );
                    assert_eq!(lane.in_flight(), 0, "a permit leaked");
                    let again = lane.admit();
                    assert!(again.is_ok(), "capacity was not restored: {:?}", again.err());
                });
            }

            /// A launched job runs once on its executor with its own payload.
            /// A concurrent second admission can land only after the first
            /// executor released the slot, so the second payload can never
            /// overwrite a job the first executor has not taken yet.
            #[test]
            fn slow_lane_job_is_taken_once_and_a_slot_is_reused_only_after_release() {
                $run(|| {
                    let lane = leak_lane();
                    let handles = std::cell::RefCell::new(std::vec::Vec::new());
                    let launch = |payload: usize, admission| {
                        lane.launch(admission, payload, |slot| {
                            handles.borrow_mut().push(thread::spawn(move || {
                                let (job, permit) = lane.take(slot).expect("job missing");
                                assert_eq!(job, payload, "an executor took another job's payload");
                                assert!(lane.take(slot).is_none(), "a job was taken twice");
                                drop(permit);
                                lane.release(slot);
                            }));
                            Ok(())
                        })
                        .map_err(|(refusal, _)| refusal)
                        .unwrap();
                    };
                    launch(7, lane.admit().unwrap());
                    match lane.admit() {
                        Ok(admission) => launch(9, admission),
                        Err(refusal) => assert!(matches!(refusal, Refusal::Saturated | Refusal::NoSlot)),
                    }
                    for handle in handles.into_inner() {
                        handle.join().unwrap();
                    }
                    assert_eq!(lane.in_flight(), 0, "a permit leaked");
                });
            }

            /// A drainer racing a producer: every event is applied exactly once
            /// and in order, and a skipped turn implies an empty queue. The
            /// kernel orders enqueue before the sequence bump (Release) and the
            /// drainer samples the sequence (Acquire) before it fetches.
            #[test]
            fn drain_never_skips_a_turn_while_an_event_is_queued() {
                $run(|| {
                    const CAPACITY: usize = 2;
                    struct Shared {
                        queue: Mutex<std::collections::VecDeque<u32>>,
                        seq: AtomicU64,
                    }
                    let shared = Arc::new(Shared {
                        queue: Mutex::new(std::collections::VecDeque::new()),
                        seq: AtomicU64::new(0),
                    });
                    // One drain turn as `DrainCursor::drain_observed` runs it.
                    let turn = |ack: &mut DrainAck, shared: &Shared, applied: &mut std::vec::Vec<u32>| -> bool {
                        let sample = Some(shared.seq.load(Ordering::Acquire));
                        if ack.is_current(sample) {
                            return true;
                        }
                        ack.begin_turn();
                        let batch: std::vec::Vec<u32> = {
                            let mut queue = shared.queue.lock().unwrap();
                            let take = queue.len().min(CAPACITY);
                            queue.drain(..take).collect()
                        };
                        applied.extend_from_slice(&batch);
                        ack.finish_turn(sample, batch.len(), CAPACITY);
                        false
                    };
                    let producer = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            for event in 0..3u32 {
                                shared.queue.lock().unwrap().push_back(event);
                                shared.seq.fetch_add(1, Ordering::Release);
                            }
                        })
                    };
                    let drainer = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let mut ack = DrainAck::new();
                            let mut applied = std::vec::Vec::new();
                            for _ in 0..3 {
                                turn(&mut ack, &shared, &mut applied);
                            }
                            (ack, applied)
                        })
                    };
                    producer.join().unwrap();
                    let (mut ack, mut applied) = drainer.join().unwrap();
                    let mut skipped = false;
                    for _ in 0..6 {
                        if turn(&mut ack, &shared, &mut applied) {
                            skipped = true;
                            break;
                        }
                    }
                    assert!(skipped, "the drain never settled");
                    assert!(shared.queue.lock().unwrap().is_empty(), "a turn was skipped with events queued");
                    assert_eq!(applied, [0, 1, 2], "an event was lost, repeated or reordered");
                });
            }
        }
    };
}

/// The kernel's latched notification as a Mutex+Condvar: `notify` sets the bit
/// and wakes one receiver, `wait` consumes it (a bounded receive that ended).
macro_rules! lane_p2_shuttle {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use $tool::sync::atomic::{AtomicBool, Ordering};
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            struct Latch {
                bit: Mutex<bool>,
                cv: Condvar,
            }
            impl Latch {
                fn new(latched: bool) -> Self {
                    Self { bit: Mutex::new(latched), cv: Condvar::new() }
                }
                fn notify(&self) {
                    *self.bit.lock().unwrap() = true;
                    self.cv.notify_one();
                }
                fn wait(&self) {
                    let mut bit = self.bit.lock().unwrap();
                    while !*bit {
                        bit = self.cv.wait(bit).unwrap();
                    }
                    *bit = false;
                }
            }

            /// Model the publish/notify obligation without the backstop;
            /// a protocol error must not hide behind timer-based progress.
            fn wait_for_completion(latch: &Latch, done: &AtomicBool) {
                loop {
                    latch.wait();
                    if done.load(Ordering::Acquire) {
                        return;
                    }
                }
            }

            /// The provider publishes first and notifies second. Whether the
            /// notification lands before or after the waiter parks, and
            /// whether a stale latch from an earlier use is still set, the
            /// waiter finishes without needing the backstop.
            #[test]
            fn publish_then_notify_never_strands_the_waiter() {
                for stale in [false, true] {
                    $run(move || {
                        let latch = Arc::new(Latch::new(stale));
                        let done = Arc::new(AtomicBool::new(false));
                        let provider = {
                            let (latch, done) = (latch.clone(), done.clone());
                            thread::spawn(move || {
                                done.store(true, Ordering::Release);
                                latch.notify();
                            })
                        };
                        wait_for_completion(&latch, &done);
                        provider.join().unwrap();
                    });
                }
            }

            /// Negative control: a provider that notifies before it publishes
            /// can wake the waiter while the result is still invisible; the
            /// waiter re-parks and the only notification is already spent.
            #[should_panic(expected = "deadlock")]
            #[test]
            fn notify_before_publish_can_strand_the_waiter() {
                $run(|| {
                    let latch = Arc::new(Latch::new(false));
                    let done = Arc::new(AtomicBool::new(false));
                    let provider = {
                        let (latch, done) = (latch.clone(), done.clone());
                        thread::spawn(move || {
                            latch.notify();
                            done.store(true, Ordering::Release);
                        })
                    };
                    wait_for_completion(&latch, &done);
                    provider.join().unwrap();
                });
            }
        }
    };
}

/// Loom 0.7.2 double-panics in `rt/thread.rs:276` (`active.unwrap()`) when a
/// `deadlock` panic unwinds a `MutexGuard` held inside `Condvar::wait`, which
/// aborts the test binary with SIGABRT. For `loom_p2_latch`'s negative control
/// (`stale == false`), detect the exact stranded-waiter state immediately after
/// the single notification is consumed while `done` is still false — re-entering
/// `latch.wait()` from that state is guaranteed to deadlock.
mod loom_p2_latch {
    use loom::sync::atomic::{AtomicBool, Ordering};
    use loom::sync::{Arc, Condvar, Mutex};
    use loom::thread;

    struct Latch {
        bit: Mutex<bool>,
        cv: Condvar,
    }
    impl Latch {
        fn new(latched: bool) -> Self {
            Self { bit: Mutex::new(latched), cv: Condvar::new() }
        }
        fn notify(&self) {
            *self.bit.lock().unwrap() = true;
            self.cv.notify_one();
        }
        fn wait(&self) {
            let mut bit = self.bit.lock().unwrap();
            while !*bit {
                bit = self.cv.wait(bit).unwrap();
            }
            *bit = false;
        }
    }

    fn wait_for_completion(latch: &Latch, done: &AtomicBool) {
        loop {
            latch.wait();
            if done.load(Ordering::Acquire) {
                return;
            }
        }
    }

    #[test]
    fn publish_then_notify_never_strands_the_waiter() {
        for stale in [false, true] {
            crate::ring3_concurrency::loom_run(move || {
                let latch = Arc::new(Latch::new(stale));
                let done = Arc::new(AtomicBool::new(false));
                let provider = {
                    let (latch, done) = (latch.clone(), done.clone());
                    thread::spawn(move || {
                        done.store(true, Ordering::Release);
                        latch.notify();
                    })
                };
                wait_for_completion(&latch, &done);
                provider.join().unwrap();
            });
        }
    }

    #[should_panic(expected = "deadlock")]
    #[test]
    fn notify_before_publish_can_strand_the_waiter() {
        crate::ring3_concurrency::loom_run(|| {
            let latch = Arc::new(Latch::new(false));
            let done = Arc::new(AtomicBool::new(false));
            let provider = {
                let (latch, done) = (latch.clone(), done.clone());
                thread::spawn(move || {
                    latch.notify();
                    done.store(true, Ordering::Release);
                })
            };
            latch.wait();
            assert!(
                done.load(Ordering::Acquire),
                "deadlock: waiter consumed the only notification while done was still false"
            );
            provider.join().unwrap();
        });
    }
}

lane_p2_concurrency!(loom_p2, loom, lv, loom_src, crate::ring3_concurrency::loom_run);
lane_p2_concurrency!(shuttle_p2, shuttle, sv, shuttle_src, crate::ring3_concurrency::shuttle_run);
lane_p2_shuttle!(shuttle_p2_latch, shuttle, sv, crate::ring3_concurrency::shuttle_run);
