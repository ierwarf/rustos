//! Tracked-UnsafeCell Loom and Shuttle proofs for `services/syscalld/src/slow_lane.rs`.

mod loom_case {
    use crate::lane_p2::lv::w3_svc_slow_lane_loom::{Lane, Refusal};
    use loom::cell::UnsafeCell;
    use loom::sync::Arc;
    use loom::thread;

    struct TrackedStack(UnsafeCell<usize>);
    unsafe impl Sync for TrackedStack {}

    fn run_loom(f: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(f);
    }

    #[test]
    fn w3_svc_slow_lane_tracked_cell_reuse_loom() {
        run_loom(|| {
            let lane: &'static Lane<usize, 1, 8> = Box::leak(Box::new(Lane::new()));
            let stack = Arc::new(TrackedStack(UnsafeCell::new(0)));

            let adm1 = lane.admit().expect("empty lane must admit");
            let stack1 = stack.clone();
            let mut handles = Vec::new();
            lane.launch(adm1, 101, |slot| {
                let s = stack1.clone();
                handles.push(thread::spawn(move || {
                    let (job, permit) = lane.take(slot).expect("launched job must be present");
                    assert_eq!(job, 101);
                    assert!(lane.take(slot).is_none(), "job must be taken once");
                    s.0.with_mut(|p| unsafe { *p = job });
                    drop(permit);
                    lane.release(slot);
                }));
                Ok(())
            })
            .map_err(|(r, _)| r)
            .unwrap();

            // Race a second admit+launch on the same 1-slot lane while the first executor runs.
            match lane.admit() {
                Ok(adm2) => {
                    let stack2 = stack.clone();
                    lane.launch(adm2, 202, |slot| {
                        let s = stack2.clone();
                        handles.push(thread::spawn(move || {
                            let (job, permit) = lane.take(slot).expect("second job must be present");
                            assert_eq!(job, 202);
                            s.0.with_mut(|p| unsafe { *p = job });
                            drop(permit);
                            lane.release(slot);
                        }));
                        Ok(())
                    })
                    .map_err(|(r, _)| r)
                    .unwrap();
                }
                Err(refusal) => {
                    assert!(matches!(refusal, Refusal::Saturated | Refusal::NoSlot));
                }
            }

            for h in handles {
                h.join().unwrap();
            }
            assert_eq!(lane.in_flight(), 0, "permit leaked");
            let final_adm = lane.admit().expect("slot and permit must be free after join");
            drop(final_adm);
            assert_eq!(lane.in_flight(), 0);
        });
    }

    #[test]
    fn w3_svc_slow_lane_spawn_failure_rollback_race_loom() {
        run_loom(|| {
            let lane: &'static Lane<usize, 1, 8> = Box::leak(Box::new(Lane::new()));
            let adm1 = lane.admit().expect("first admit must succeed");

            // Thread 1 tries to launch and fails spawn -> takes job back, drops permit, drops admission (SLOT_FREE).
            let t1 = thread::spawn(move || {
                let err = lane
                    .launch(adm1, 77, |_slot| Err(11))
                    .expect_err("spawn error must return job");
                assert_eq!(err, (Refusal::SpawnFailed(11), 77));
            });

            // Thread 2 races to admit and launch a new job onto the rolled-back slot.
            let mut exec_handle = None;
            match lane.admit() {
                Ok(adm2) => {
                    lane.launch(adm2, 88, |slot| {
                        exec_handle = Some(thread::spawn(move || {
                            let (job, permit) = lane.take(slot).expect("job 88 must be present");
                            assert_eq!(job, 88);
                            drop(permit);
                            lane.release(slot);
                        }));
                        Ok(())
                    })
                    .map_err(|(r, _)| r)
                    .unwrap();
                }
                Err(refusal) => {
                    assert!(matches!(refusal, Refusal::Saturated | Refusal::NoSlot));
                }
            }

            t1.join().unwrap();
            if let Some(h) = exec_handle {
                h.join().unwrap();
            }
            assert_eq!(lane.in_flight(), 0, "capacity not conserved after spawn rollback");
            assert_eq!(lane.stats().refused_spawn, 1);
            let adm = lane.admit().expect("slot must be reusable after rollback");
            drop(adm);
        });
    }
}

mod shuttle_case {
    use crate::lane_p2::sv::w3_svc_slow_lane_shuttle::{Lane, Refusal};
    use shuttle::sync::atomic::{AtomicUsize, Ordering};
    use shuttle::sync::Arc;
    use shuttle::thread;

    #[test]
    fn w3_svc_slow_lane_two_slot_lifecycle_shuttle() {
        shuttle::check_random(
            || {
                let lane: &'static Lane<usize, 2, 8> = Box::leak(Box::new(Lane::new()));
                let active = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
                let ran = Arc::new(AtomicUsize::new(0));

                let make_worker = |id: usize, fail_spawn: bool, drop_early: bool| {
                    let active = active.clone();
                    let ran = ran.clone();
                    thread::spawn(move || {
                        let Ok(adm) = lane.admit() else {
                            return;
                        };
                        if drop_early {
                            drop(adm);
                            return;
                        }
                        let mut exec = None;
                        let res = lane.launch(adm, id, |slot| {
                            if fail_spawn {
                                return Err(12);
                            }
                            let active = active.clone();
                            let ran = ran.clone();
                            exec = Some(thread::spawn(move || {
                                assert_eq!(
                                    active[slot].fetch_add(1, Ordering::SeqCst),
                                    0,
                                    "double claim on slot {slot}"
                                );
                                let (job, permit) = lane.take(slot).expect("job present");
                                assert_eq!(job, id);
                                assert!(lane.take(slot).is_none());
                                ran.fetch_add(1, Ordering::SeqCst);
                                assert_eq!(active[slot].fetch_sub(1, Ordering::SeqCst), 1);
                                drop(permit);
                                lane.release(slot);
                            }));
                            Ok(())
                        });
                        if fail_spawn {
                            assert_eq!(res.unwrap_err(), (Refusal::SpawnFailed(12), id));
                        } else {
                            assert!(res.is_ok());
                        }
                        if let Some(h) = exec {
                            h.join().unwrap();
                        }
                    })
                };

                let t1 = make_worker(1, false, false);
                let t2 = make_worker(2, true, false);
                let t3 = make_worker(3, false, true);
                let t4 = make_worker(4, false, false);
                for t in [t1, t2, t3, t4] {
                    t.join().unwrap();
                }

                assert_eq!(lane.in_flight(), 0, "permit leaked");
                assert_eq!(ran.load(Ordering::SeqCst) as u64, lane.stats().dispatched);
                let a = lane.admit().expect("slot 0 restored");
                let b = lane.admit().expect("slot 1 restored");
                assert_eq!(lane.admit().err(), Some(Refusal::Saturated));
                drop((a, b));
                assert_eq!(lane.in_flight(), 0);
            },
            1500,
        );
    }
}
