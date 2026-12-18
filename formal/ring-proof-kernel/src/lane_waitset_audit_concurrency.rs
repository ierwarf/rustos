//! The lock models the production registry lock, not scheduler wakeup or IPC.
//! Counters in the shim are incidental native atomics; the hint fast paths and
//! epoch optimization are not exercised here. One waiter and one provider only.
macro_rules! waitset_tests {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_waitset::$variant::{ProviderObservation, waitset_table_audit::WaiterTable};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            fn observation(generation: u64) -> ProviderObservation {
                ProviderObservation { provider: 2, object_id: 17, generation }
            }

            #[test]
            fn waitset_enrollment_recheck_and_revoke_are_serialized() {
                $run(|| {
                    // Provider state and the registry are independent, as in production:
                    // revoke publishes its change before taking the registry lock.
                    let table = Arc::new(Mutex::new(WaiterTable::boxed()));
                    let state = Arc::new(Mutex::new(false));
                    let w = table.clone(); let ws = state.clone();
                    let waiter = thread::spawn(move || {
                        let arm = w.lock().unwrap().replace(1, 2, &[observation(7)]).unwrap();
                        let changed = *ws.lock().unwrap();
                        let still_armed = w.lock().unwrap().arm_is_live(arm);
                        (changed, still_armed)
                    });
                    let r = table.clone(); let rs = state.clone();
                    let revoker = thread::spawn(move || {
                        *rs.lock().unwrap() = true;
                        let mut batch = [0; 1];
                        r.lock().unwrap().take_matching_batch(2, None, None, &mut batch).0
                    });
                    let (changed, armed) = waiter.join().unwrap();
                    let removed = revoker.join().unwrap();
                    assert!(changed || !armed || removed == 1);
                    table.lock().unwrap().remove_for_task(1);
                });
            }

            #[test]
            fn waitset_arm_anchor_cannot_alias_replacement_or_survive_non_anchor_wake() {
                $run(|| {
                    let table = Arc::new(Mutex::new(WaiterTable::boxed()));
                    let other = |generation| ProviderObservation {
                        object_id: 18,
                        ..observation(generation)
                    };
                    let old = table.lock().unwrap().replace(1, 2, &[observation(7), other(7)]).unwrap();
                    let replace = table.clone();
                    let publisher = table.clone();
                    let successor = thread::spawn(move || {
                        let mut table = replace.lock().unwrap();
                        let next = table.replace(1, 2, &[observation(9), other(9)]).unwrap();
                        assert!(!table.arm_is_live(old));
                        next
                    });
                    let wake = thread::spawn(move || {
                        let mut batch = [0_u64; 1];
                        publisher.lock().unwrap().take_matching_batch(2, Some(17), Some(8), &mut batch);
                    });
                    let next = successor.join().unwrap();
                    wake.join().unwrap();
                    let mut table = table.lock().unwrap();
                    assert!(!table.arm_is_live(old));
                    assert!(table.arm_is_live(next));
                    let mut batch = [0_u64; 1];
                    assert_eq!(table.take_matching_batch(2, Some(17), Some(10), &mut batch).0, 1);
                    assert!(!table.arm_is_live(next));
                });
            }

            #[test]
            fn waitset_stale_signal_does_not_remove_new_observation() {
                $run(|| {
                    let table = Arc::new(Mutex::new(WaiterTable::boxed()));
                    table.lock().unwrap().replace(1, 2, &[observation(7), observation(7)]).unwrap();
                    assert!(!table.lock().unwrap().matches(1, 2, &[observation(7), observation(9)]));
                    let w = table.clone();
                    let replace = thread::spawn(move || w.lock().unwrap().replace(1, 2, &[observation(9)]).unwrap());
                    let s = table.clone();
                    let signal = thread::spawn(move || {
                        let mut batch = [0; 1];
                        s.lock().unwrap().take_matching_batch(2, Some(17), Some(8), &mut batch);
                    });
                    replace.join().unwrap(); signal.join().unwrap();
                    assert!(table.lock().unwrap().matches(1, 2, &[observation(9)]));
                    table.lock().unwrap().remove_for_task(1);
                });
            }
        }
    };
}
waitset_tests!(loom_waitset, loom, lv, crate::ring3_concurrency::loom_run);
waitset_tests!(shuttle_waitset, shuttle, sv, crate::ring3_concurrency::shuttle_run);
