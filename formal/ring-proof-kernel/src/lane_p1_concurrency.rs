//! loom and shuttle tests of lane_p1 (see `lane!` in lib.rs).
//!
//! `lane_p1_concurrency!` bodies run under loom and shuttle. The futex is
//! modelled as the kernel specifies it: compare the word and sleep atomically
//! with respect to a waker that changed the word first. A lost wake shows up as
//! a deadlock in either tool; a missing publication as an assertion. Neither
//! test needs the SeqCst total order: each handshake is one word with a
//! Release bump and an Acquire read plus the futex's own compare-then-sleep.

macro_rules! lane_p1_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_p1::$src::p1_child_signals::ChildSignals;
            use $tool::sync::atomic::{AtomicU32, Ordering};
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
                fn wake(&self) {
                    let _guard = self.lock.lock().unwrap();
                    self.cv.notify_all();
                }
            }

            /// The supervisor snapshots the exit epoch, looks for a record and
            /// parks; the reaper pushes the record, bumps and wakes. The
            /// supervisor is never left asleep with a record pending, and a
            /// supervisor that saw the new epoch sees the record (the record is
            /// a plain Relaxed word, so only the epoch's Release/Acquire
            /// publishes it).
            #[test]
            fn child_exit_is_never_slept_through() {
                $run(|| {
                    struct Shared {
                        signals: ChildSignals,
                        futex: Futex,
                        record: AtomicU32,
                    }
                    let shared = Arc::new(Shared {
                        signals: ChildSignals::new(),
                        futex: Futex::new(),
                        record: AtomicU32::new(0),
                    });
                    let reaper = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            shared.record.store(42, Ordering::Relaxed);
                            shared.signals.publish_exit(|_| shared.futex.wake());
                        })
                    };
                    let mut passes = 0;
                    loop {
                        let seen = shared.signals.exit_epoch();
                        // A single consumer: load then clear stands for the queue take.
                        let taken = shared.record.load(Ordering::Relaxed);
                        if taken != 0 {
                            shared.record.store(0, Ordering::Relaxed);
                            assert_eq!(taken, 42);
                            break;
                        }
                        passes += 1;
                        assert!(passes < 8, "supervisor kept waking without a record");
                        shared
                            .signals
                            .wait_exit(seen, u64::MAX, |word, expected, _| shared.futex.park(word, expected));
                    }
                    reaper.join().unwrap();
                });
            }

            /// The reaper snapshots the spawn epoch, finds no child (`ECHILD`)
            /// and parks; the spawner creates the child, bumps and wakes. The
            /// reaper never sleeps while a child exists.
            #[test]
            fn child_spawn_is_never_slept_through() {
                $run(|| {
                    struct Shared {
                        signals: ChildSignals,
                        futex: Futex,
                        child_exists: AtomicU32,
                    }
                    let shared = Arc::new(Shared {
                        signals: ChildSignals::new(),
                        futex: Futex::new(),
                        child_exists: AtomicU32::new(0),
                    });
                    let spawner = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            shared.child_exists.store(1, Ordering::Relaxed);
                            shared.signals.announce_spawn(|_| shared.futex.wake());
                        })
                    };
                    let mut passes = 0;
                    loop {
                        let seen = shared.signals.spawn_epoch();
                        // The blocking wait4: it answers ECHILD only while no child exists.
                        if shared.child_exists.load(Ordering::Relaxed) == 1 {
                            break;
                        }
                        passes += 1;
                        assert!(passes < 8, "reaper kept waking without a child");
                        shared
                            .signals
                            .wait_spawn(seen, u64::MAX, |word, expected, _| shared.futex.park(word, expected));
                    }
                    spawner.join().unwrap();
                });
            }
        }
    };
}

lane_p1_concurrency!(loom_p1, loom, lv, crate::ring3_concurrency::loom_run);
lane_p1_concurrency!(shuttle_p1, shuttle, sv, crate::ring3_concurrency::shuttle_run);
