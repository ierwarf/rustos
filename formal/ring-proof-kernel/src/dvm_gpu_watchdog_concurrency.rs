//! Loom and Shuttle concurrency proofs for `libs/driver-domain-protocol/src/gpu_watchdog.rs`
//! (exact protocol mirrored by `rustos-dvm-display.c` and `rustos-dvm-gpu-runtime.c`).

macro_rules! dvm_gpu_watchdog_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::dvm_gpu_watchdog::{
                GpuWatchdogState, WatchdogMetadata, GPU_WATCHDOG_DISARMED, GPU_WATCHDOG_FIRED,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn dvm_gpu_watchdog_tighten_never_loosens_or_resurrects() {
                $run(|| {
                    let wd = Arc::new(GpuWatchdogState::new());
                    let m1 = WatchdogMetadata { generation: 1, attempt: 1, started_ms: 100 };
                    assert!(wd.arm(1_000, m1));
                    let t1 = {
                        let wd = wd.clone();
                        thread::spawn(move || {
                            let _ = wd.tighten(600);
                            let _ = wd.tighten(900);
                        })
                    };
                    let t2 = {
                        let wd = wd.clone();
                        thread::spawn(move || wd.disarm())
                    };
                    t1.join().unwrap();
                    let disarmed = t2.join().unwrap();
                    assert!(disarmed);
                    let final_d = wd.deadline_ns();
                    // Either disarm ran last (0) or tighten ran before disarm (so still 0),
                    // never loosened to 900 and never resurrected after disarm.
                    assert_eq!(final_d, GPU_WATCHDOG_DISARMED);
                    assert!(!wd.tighten(500));
                    assert_eq!(wd.deadline_ns(), GPU_WATCHDOG_DISARMED);
                });
            }

            #[test]
            fn dvm_gpu_watchdog_disarm_and_expire_have_one_winner() {
                $run(|| {
                    let wd = Arc::new(GpuWatchdogState::new());
                    let m1 = WatchdogMetadata { generation: 7, attempt: 2, started_ms: 42 };
                    assert!(wd.arm(500, m1));
                    let disarmer = {
                        let wd = wd.clone();
                        thread::spawn(move || wd.disarm())
                    };
                    let expirer = {
                        let wd = wd.clone();
                        thread::spawn(move || wd.try_expire(600))
                    };
                    let disarmed = disarmer.join().unwrap();
                    let expired = expirer.join().unwrap();
                    assert!(disarmed ^ expired.is_some());
                    if let Some(meta) = expired {
                        assert_eq!(meta, m1);
                        assert_eq!(wd.deadline_ns(), GPU_WATCHDOG_FIRED);
                        assert!(!wd.tighten(100));
                        assert!(!wd.arm(900, WatchdogMetadata { generation: 8, attempt: 3, started_ms: 99 }));
                        assert_eq!(wd.deadline_ns(), GPU_WATCHDOG_FIRED);
                    } else {
                        assert_eq!(wd.deadline_ns(), GPU_WATCHDOG_DISARMED);
                    }
                });
            }

            #[test]
            fn dvm_gpu_watchdog_rearm_never_tears_expired_metadata() {
                $run(|| {
                    let wd = Arc::new(GpuWatchdogState::new());
                    let m1 = WatchdogMetadata { generation: 1, attempt: 1, started_ms: 10 };
                    let m2 = WatchdogMetadata { generation: 2, attempt: 2, started_ms: 20 };
                    assert!(wd.arm(100, m1));
                    let rearm = {
                        let wd = wd.clone();
                        thread::spawn(move || wd.arm(200, m2))
                    };
                    let expirer = {
                        let wd = wd.clone();
                        thread::spawn(move || wd.try_expire(250))
                    };
                    let rearmed = rearm.join().unwrap();
                    let expired = expirer.join().unwrap();
                    if let Some(meta) = expired {
                        // Must match one exact coherent generation, never mixed fields.
                        assert!(meta == m1 || meta == m2, "torn metadata: {meta:?}");
                        assert_eq!(wd.deadline_ns(), GPU_WATCHDOG_FIRED);
                        if meta == m1 {
                            // If m1 fired before rearm disarmed, rearm must observe FIRED and fail.
                            assert!(!rearmed);
                        }
                    } else {
                        assert!(rearmed);
                        assert_eq!(wd.deadline_ns(), 200);
                    }
                });
            }
        }
    };
}

dvm_gpu_watchdog_tests!(loom_dvm_gpu_watchdog, loom, loom_src, crate::ring3_concurrency::loom_run);
dvm_gpu_watchdog_tests!(shuttle_dvm_gpu_watchdog, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
