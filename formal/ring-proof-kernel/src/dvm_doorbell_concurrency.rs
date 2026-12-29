//! Source-linked proofs for `kernel/io-manager/src/io/dvm_doorbell.rs`.
//! No MMIO, UIO read/write, scheduler park or hardware interrupt delivery runs
//! in these schedules. SeqCst store-buffering pairs run under Shuttle only
//! because Loom 0.7 models `SeqCst` as acquire/release.

macro_rules! dvm_doorbell_dual {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::{
                Arc, Mutex,
                atomic::{AtomicU32, AtomicU64, Ordering},
            };
            use $tool::thread;
            include!(concat!(env!("OUT_DIR"), "/mods_", stringify!($tool), "_lane_dvm_doorbell.rs"));
            use dvm_doorbell::*;

            #[test]
            fn dvm_doorbell_exact_one_only_suppresses() {
                $run(|| {
                    let word = Arc::new(AtomicU32::new(DOORBELL_ENABLED));
                    assert!(should_ring_after_publish(&word));
                    let writer = word.clone();
                    let t = thread::spawn(move || {
                        writer.store(DOORBELL_SUPPRESSED, Ordering::Release);
                        writer.store(2, Ordering::Release);
                    });
                    let _ = should_ring_after_publish(&word);
                    t.join().unwrap();
                    assert!(should_ring_after_publish(&word));
                    word.store(u32::MAX, Ordering::Release);
                    assert!(should_ring_after_publish(&word));
                    word.store(DOORBELL_SUPPRESSED, Ordering::Release);
                    assert!(!should_ring_after_publish(&word));
                });
            }

            #[test]
            fn dvm_doorbell_nested_cmp_sleep_transitions_only_at_zero() {
                $run(|| {
                    struct Shared {
                        sleepers: Mutex<u32>,
                        suppressed: AtomicU32,
                        irq_epoch: AtomicU64,
                    }
                    let shared = Arc::new(Shared {
                        sleepers: Mutex::new(0),
                        suppressed: AtomicU32::new(DOORBELL_SUPPRESSED),
                        irq_epoch: AtomicU64::new(0),
                    });
                    let peer = shared.clone();
                    let t = thread::spawn(move || {
                        {
                            let mut count = peer.sleepers.lock().unwrap();
                            enter_cmp_sleep(
                                &mut count,
                                Some(&peer.suppressed),
                                &peer.irq_epoch,
                                "overflow",
                            );
                            assert_eq!(peer.suppressed.load(Ordering::Acquire), DOORBELL_ENABLED);
                        }
                        {
                            let mut count = peer.sleepers.lock().unwrap();
                            exit_cmp_sleep(&mut count, Some(&peer.suppressed));
                        }
                    });
                    {
                        let mut count = shared.sleepers.lock().unwrap();
                        enter_cmp_sleep(
                            &mut count,
                            Some(&shared.suppressed),
                            &shared.irq_epoch,
                            "overflow",
                        );
                        assert_eq!(shared.suppressed.load(Ordering::Acquire), DOORBELL_ENABLED);
                    }
                    {
                        let mut count = shared.sleepers.lock().unwrap();
                        exit_cmp_sleep(&mut count, Some(&shared.suppressed));
                    }
                    t.join().unwrap();
                    assert_eq!(*shared.sleepers.lock().unwrap(), 0);
                    assert_eq!(shared.suppressed.load(Ordering::Acquire), DOORBELL_SUPPRESSED);
                    let bumps = shared.irq_epoch.load(Ordering::Acquire);
                    assert!(bumps == 1 || bumps == 2);
                });
            }
        }
    };
}

dvm_doorbell_dual!(loom_dvm_doorbell, loom, crate::ring3_concurrency::loom_run);
dvm_doorbell_dual!(shuttle_dvm_doorbell, shuttle, crate::ring3_concurrency::shuttle_run);

mod shuttle_dvm_doorbell_sc {
    use shuttle::sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering, fence},
    };
    use shuttle::thread;
    include!(concat!(env!("OUT_DIR"), "/mods_shuttle_lane_dvm_doorbell.rs"));
    use dvm_doorbell::*;

    #[test]
    fn dvm_doorbell_cmp_arm_vs_completion_no_lost_wake() {
        crate::ring3_concurrency::shuttle_run(|| {
            struct Shared {
                sleepers: Mutex<u32>,
                suppressed: AtomicU32,
                cmp_producer: AtomicU64,
                irq_epoch: AtomicU64,
            }
            let shared = Arc::new(Shared {
                sleepers: Mutex::new(0),
                suppressed: AtomicU32::new(DOORBELL_SUPPRESSED),
                cmp_producer: AtomicU64::new(0),
                irq_epoch: AtomicU64::new(0),
            });
            let dvm = shared.clone();
            let producer = thread::spawn(move || {
                dvm.cmp_producer.store(1, Ordering::Release);
                should_ring_after_publish(&dvm.suppressed)
            });
            let mut count = shared.sleepers.lock().unwrap();
            enter_cmp_sleep(
                &mut count,
                Some(&shared.suppressed),
                &shared.irq_epoch,
                "overflow",
            );
            let saw_completion = shared.cmp_producer.load(Ordering::Acquire) == 1;
            drop(count);
            // The waiter stays armed across its park commit; exit_cmp_sleep
            // runs only after waking (matches `_cmp_armed` scope in callers).
            let rang = producer.join().unwrap();
            {
                let mut count = shared.sleepers.lock().unwrap();
                exit_cmp_sleep(&mut count, Some(&shared.suppressed));
            }
            assert!(rang || saw_completion, "completion lost while arming cmp sleep");
        });
    }

    #[test]
    fn dvm_doorbell_cmp_exit_rearm_vs_completion_no_lost_wake() {
        crate::ring3_concurrency::shuttle_run(|| {
            struct Shared {
                sleepers: Mutex<u32>,
                suppressed: AtomicU32,
                cmp_producer: AtomicU64,
                irq_epoch: AtomicU64,
            }
            let shared = Arc::new(Shared {
                sleepers: Mutex::new(1),
                suppressed: AtomicU32::new(DOORBELL_ENABLED),
                cmp_producer: AtomicU64::new(0),
                irq_epoch: AtomicU64::new(1),
            });
            let dvm = shared.clone();
            let producer = thread::spawn(move || {
                dvm.cmp_producer.store(1, Ordering::Release);
                should_ring_after_publish(&dvm.suppressed)
            });
            // Waiter 1 drops (1 -> 0, writes 1), then Waiter 2 immediately
            // re-arms (0 -> 1, writes 0 + SeqCst + IRQ bump) and rechecks.
            {
                let mut count = shared.sleepers.lock().unwrap();
                exit_cmp_sleep(&mut count, Some(&shared.suppressed));
            }
            let mut count = shared.sleepers.lock().unwrap();
            enter_cmp_sleep(
                &mut count,
                Some(&shared.suppressed),
                &shared.irq_epoch,
                "overflow",
            );
            let saw_completion = shared.cmp_producer.load(Ordering::Acquire) == 1;
            drop(count);
            let rang = producer.join().unwrap();
            assert!(rang || saw_completion, "completion lost across exit/re-arm");
        });
    }

    #[test]
    fn dvm_doorbell_req_suppress_vs_submit_no_lost_wake() {
        crate::ring3_concurrency::shuttle_run(|| {
            struct Shared {
                req_suppressed: AtomicU32,
                req_producer: AtomicU64,
            }
            let shared = Arc::new(Shared {
                req_suppressed: AtomicU32::new(DOORBELL_SUPPRESSED),
                req_producer: AtomicU64::new(0),
            });
            let rustos = shared.clone();
            let submitter = thread::spawn(move || {
                rustos.req_producer.store(1, Ordering::Release);
                should_ring_after_publish(&rustos.req_suppressed)
            });
            // Models DVM park transition: clear suppression, SeqCst fence,
            // then recheck request producer before sleeping in poll/read.
            shared.req_suppressed.store(DOORBELL_ENABLED, Ordering::Release);
            fence(Ordering::SeqCst);
            let dvm_saw_request = shared.req_producer.load(Ordering::Acquire) == 1;
            let rang = submitter.join().unwrap();
            assert!(rang || dvm_saw_request, "request lost while DVM parked");
        });
    }
}
