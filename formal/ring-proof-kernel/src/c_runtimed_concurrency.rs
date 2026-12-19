//! Stream C (Ring3 services) loom and shuttle witnesses for runtimed.
//!
//! The record/retire/refund-transfer protocol is the production
//! `services/runtimed/src/unretired_pids.rs` with the tool's mutex and atomics.
macro_rules! runtimed_unretired {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::{Arc, Mutex, MutexGuard};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/runtimed_unretired_pids.rs"));
            }
            use source::UnretiredPids;

            // Exact confirmation can arrive from a retry or exit TAKE.
            fn retry_round(set: &UnretiredPids, confirmed: impl Fn(i32) -> bool) {
                for pid in set.snapshot() {
                    if confirmed(pid) {
                        let _ = set.retire(pid, None);
                    }
                }
            }

            #[test]
            fn runtimed_refund_transfer_and_retirement_pick_one_owner() {
                $run(|| {
                    let set = Arc::new(UnretiredPids::new());
                    assert!(set.record_watched(41, 7));
                    assert!(set.await_exit_after_signal(41));
                    assert!(!set.pending());
                    assert_eq!(set.retire(41, None), None);
                    assert_eq!(set.retire(41, Some(6)), None);
                    let retire = {
                        let set = set.clone();
                        thread::spawn(move || set.retire(41, Some(7)))
                    };
                    let broker_refund = (!set.defer_refund(41, 88)).then_some(88);
                    let worker_refund = retire.join().unwrap();
                    assert_eq!(broker_refund.into_iter().chain(worker_refund).collect::<Vec<_>>(), [88]);
                    assert!(!set.pending());
                    assert_eq!(set.retire(41, Some(7)), None);
                });
            }

            #[test]
            fn runtimed_unretired_summary_flag_matches_the_set() {
                $run(|| {
                    let set = Arc::new(UnretiredPids::new());
                    assert!(set.record(3));
                    assert!(set.pending());
                    let receiver = {
                        let set = set.clone();
                        thread::spawn(move || {
                            assert!(set.record(5));
                            // A recorded pid is visible as pending to the loop.
                            assert!(set.pending());
                        })
                    };
                    let reaper = {
                        let set = set.clone();
                        thread::spawn(move || retry_round(&set, |pid| pid == 3))
                    };
                    receiver.join().unwrap();
                    reaper.join().unwrap();
                    assert_eq!(set.snapshot(), [5]);
                    assert!(set.pending(), "the flag was cleared while a pid is still unretired");
                    retry_round(&set, |_| true);
                    assert!(set.snapshot().is_empty());
                    assert!(!set.pending(), "the flag stayed set after the last pid retired");
                });
            }

            #[test]
            fn runtimed_unretired_concurrent_records_survive_a_retry_round() {
                $run(|| {
                    let set = Arc::new(UnretiredPids::new());
                    assert!(set.record(1));
                    let first = {
                        let set = set.clone();
                        thread::spawn(move || {
                            set.record(2);
                        })
                    };
                    let second = {
                        let set = set.clone();
                        thread::spawn(move || {
                            set.record(2);
                            set.record(4);
                        })
                    };
                    retry_round(&set, |pid| pid == 1);
                    first.join().unwrap();
                    second.join().unwrap();
                    assert_eq!(set.snapshot(), [2, 4]);
                    assert!(set.pending());
                });
            }
        }
    };
}
runtimed_unretired!(loom_runtimed_unretired, loom, crate::ring3_concurrency::loom_run);
runtimed_unretired!(shuttle_runtimed_unretired, shuttle, crate::ring3_concurrency::shuttle_run);
