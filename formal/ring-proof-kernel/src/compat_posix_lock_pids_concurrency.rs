//! Loom and Shuttle proofs for the real `file_lock_ops/posix_lock_pids.rs`
//! (lock-free POSIX record-lock pid set, built with 2 slots).

macro_rules! compat_posix_lock_pids_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::compat_posix_lock_pids::{PosixLockPids, POSIX_LOCK_PID_SLOTS};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn posix_lock_pids_distinct_inserts_claim_distinct_slots_and_refuse_when_full() {
                $run(|| {
                    assert_eq!(POSIX_LOCK_PID_SLOTS, 2);
                    let set = Arc::new(PosixLockPids::new());
                    let spawn = |pid: u64| {
                        let set = set.clone();
                        thread::spawn(move || (pid, set.insert(pid)))
                    };
                    let a = spawn(1);
                    let b = spawn(2);
                    let c = spawn(3);
                    let results = [a.join().unwrap(), b.join().unwrap(), c.join().unwrap()];
                    let winners = results.iter().filter(|(_, ok)| *ok).count();
                    assert_eq!(winners, 2, "two slots admit exactly two distinct pids");
                    for (pid, ok) in results {
                        assert_eq!(set.contains(pid), ok, "contains must equal insert result");
                    }
                    let refused = results.iter().find(|(_, ok)| !*ok).unwrap().0;
                    let released = results.iter().find(|(_, ok)| *ok).unwrap().0;
                    set.remove(released);
                    assert!(set.insert(refused), "a removed slot is reusable");
                    assert!(set.contains(refused) && !set.contains(released));
                });
            }

            #[test]
            fn posix_lock_pids_same_pid_race_is_idempotent_and_remove_clears_every_copy() {
                $run(|| {
                    let set = Arc::new(PosixLockPids::new());
                    let racers = [0, 1].map(|_| {
                        let set = set.clone();
                        thread::spawn(move || set.insert(7))
                    });
                    let third = {
                        let set = set.clone();
                        thread::spawn(move || set.insert(9))
                    };
                    for racer in racers {
                        assert!(racer.join().unwrap(), "idempotent insert never fails");
                    }
                    let third_ok = third.join().unwrap();
                    assert!(set.contains(7));
                    assert!(third_ok && set.contains(9), "a same-pid race must not consume a second slot");
                    set.remove(7);
                    assert!(!set.contains(7), "remove clears every copy of the pid");
                    assert!(set.contains(9));
                    // Both slots are free for a fresh pair once 7 (and 9) are gone.
                    set.remove(9);
                    assert!(set.insert(1) && set.insert(2));
                });
            }

            #[test]
            fn posix_lock_pids_remove_never_clears_another_pid_and_insert_is_visible_before_return() {
                $run(|| {
                    let set = Arc::new(PosixLockPids::new());
                    assert!(set.insert(5));
                    let remover = {
                        let set = set.clone();
                        thread::spawn(move || set.remove(5))
                    };
                    let inserter = {
                        let set = set.clone();
                        thread::spawn(move || {
                            let ok = set.insert(6);
                            // The insert has returned: the pid must be observable to
                            // the same thread, which stands in for the provider
                            // request issued after the insert.
                            assert!(ok && set.contains(6));
                        })
                    };
                    let observer = {
                        let set = set.clone();
                        thread::spawn(move || {
                            // `contains(6)` may be false before the insert, but pid 5's
                            // removal must never make another pid's slot vanish.
                            let _ = set.contains(6);
                        })
                    };
                    remover.join().unwrap();
                    inserter.join().unwrap();
                    observer.join().unwrap();
                    assert!(!set.contains(5));
                    assert!(set.contains(6), "removing pid 5 must not clear pid 6");
                });
            }
        }
    };
}

compat_posix_lock_pids_tests!(loom_compat_posix_lock_pids, loom, loom_src, crate::ring3_concurrency::loom_run);
compat_posix_lock_pids_tests!(shuttle_compat_posix_lock_pids, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
