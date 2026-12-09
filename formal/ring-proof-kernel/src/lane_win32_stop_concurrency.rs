//! Loom + Shuttle exhaustive concurrency proofs for the real
//! `thread_stop_protocol::ThreadStopWord` state machine.

macro_rules! win32_stop_witness {
    ($name:ident, $tool:ident, $module:ident, $run:path) => {
        mod $name {
            use $tool::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            use crate::lane_win32_stop::$module::win32_stop_protocol::{
                StopPhase, SuspendError, ThreadStopWord, WakeSuspensionDecision,
            };

            #[test]
            fn wake_vs_resume_never_strands_or_double_wakes() {
                $run(|| {
                    let stop = Arc::new(ThreadStopWord::new_running());
                    let wake_deliveries = Arc::new(AtomicUsize::new(0));

                    // Initially suspend the thread before both threads race:
                    assert!(stop.suspend().unwrap().first_stop);

                    let stop_waker = stop.clone();
                    let wakes_waker = wake_deliveries.clone();
                    let waker = thread::spawn(move || {
                        if matches!(
                            stop_waker.defer_wake_if_suspended(),
                            WakeSuspensionDecision::EnqueueNow
                        ) {
                            wakes_waker.fetch_add(1, Ordering::SeqCst);
                        }
                    });

                    let stop_resumer = stop.clone();
                    let wakes_resumer = wake_deliveries.clone();
                    let resumer = thread::spawn(move || {
                        let out = stop_resumer.resume().unwrap();
                        if out.wake_deferred {
                            wakes_resumer.fetch_add(1, Ordering::SeqCst);
                        }
                    });

                    waker.join().unwrap();
                    resumer.join().unwrap();

                    assert_eq!(
                        wake_deliveries.load(Ordering::SeqCst),
                        1,
                        "concurrent defer_wake_if_suspended and 1->0 resume must deliver exactly one wake"
                    );
                    assert_eq!(stop.count(), 0);
                    assert!(!stop.has_pending_wake());
                });
            }

            #[test]
            fn concurrent_suspend_resume_preserves_exact_count_and_retirement() {
                $run(|| {
                    let stop = Arc::new(ThreadStopWord::new_running());
                    assert!(stop.suspend().unwrap().first_stop);

                    let s1 = stop.clone();
                    let t1 = thread::spawn(move || {
                        let _ = s1.suspend();
                        let _ = s1.resume();
                    });

                    let s2 = stop.clone();
                    let t2 = thread::spawn(move || {
                        let _ = s2.suspend();
                        let _ = s2.resume();
                    });

                    t1.join().unwrap();
                    t2.join().unwrap();

                    assert_eq!(stop.count(), 1);
                    let final_res = stop.resume().unwrap();
                    assert!(final_res.clear_suspended_gate);
                    assert_eq!(stop.count(), 0);

                    stop.mark_retired();
                    assert_eq!(stop.suspend(), Err(SuspendError::Retired));
                    assert_eq!(stop.resume(), Err(SuspendError::Retired));
                    assert_eq!(
                        stop.defer_wake_if_suspended(),
                        WakeSuspensionDecision::Retired
                    );
                });
            }

            #[test]
            fn stop_quiescence_excludes_active_execution_during_context_edit() {
                $run(|| {
                    let stop = Arc::new(ThreadStopWord::new_running());
                    let off_cpu = Arc::new(AtomicUsize::new(0));
                    let context_rip = Arc::new(AtomicU64::new(0x1000));

                    let stop_owner = stop.clone();
                    let off_owner = off_cpu.clone();
                    let rip_owner = context_rip.clone();
                    let owner_cpu = thread::spawn(move || {
                        // Wait until suspend requests Stopping, then switch off CPU and publish Stopped.
                        while stop_owner.phase() == StopPhase::Active {
                            $tool::thread::yield_now();
                        }
                        rip_owner.store(0x2000, Ordering::Release);
                        off_owner.store(1, Ordering::Release);
                        assert!(stop_owner.try_mark_stopped());
                        while stop_owner.is_suspended() {
                            $tool::thread::yield_now();
                        }
                        assert_eq!(rip_owner.load(Ordering::Acquire), 0x3000);
                    });

                    let out = stop.suspend().unwrap();
                    assert!(out.first_stop);
                    while !stop.is_stopped() || off_cpu.load(Ordering::Acquire) == 0 {
                        $tool::thread::yield_now();
                    }
                    assert_eq!(context_rip.load(Ordering::Acquire), 0x2000);
                    context_rip.store(0x3000, Ordering::Release);
                    assert!(stop.resume().unwrap().clear_suspended_gate);

                    owner_cpu.join().unwrap();
                });
            }
        }
    };
}

win32_stop_witness!(loom, loom, lv, crate::ring3_concurrency::loom_run);
win32_stop_witness!(shuttle, shuttle, sv, crate::ring3_concurrency::shuttle_run);
