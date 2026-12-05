macro_rules! snapshot_handoff_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path, $cell:ty, $new:expr, $write:expr, $read:expr) => {
        mod $name {
            use crate::$src::snapshot_handoff_audit::{Startup, claim, publish};
            use crate::$src::snapshot_signal::SnapshotWorkerAdmission;
            use $tool::sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            };
            use $tool::thread;
            struct Payload($cell);
            unsafe impl Sync for Payload {}
            #[test]
            fn snapshot_startup_rollback_never_reports_unstarted_success() {
                $run(|| {
                    let retry = Startup::new();
                    assert_eq!(retry.ensure(|| Err(9), 8), Err(9));
                    assert_eq!(retry.ensure(|| Ok(()), 8), Ok(()));
                    assert_eq!(retry.ensure(|| panic!("running pool restarted"), 8), Ok(()));
                    let startup = Arc::new(Startup::new());
                    let started = Arc::new(AtomicBool::new(false));
                    let s = startup.clone();
                    let fail = thread::spawn(move || s.ensure(|| Err(9), 8));
                    let s = startup.clone();
                    let live = started.clone();
                    let other = thread::spawn(move || {
                        let result = s.ensure(
                            || {
                                live.store(true, Ordering::Release);
                                Ok(())
                            },
                            8,
                        );
                        if result.is_ok() {
                            assert!(live.load(Ordering::Acquire));
                        }
                    });
                    let _ = fail.join().unwrap();
                    other.join().unwrap();
                    startup
                        .ensure(
                            || {
                                started.store(true, Ordering::Release);
                                Ok(())
                            },
                            8,
                        )
                        .unwrap();
                    assert!(started.load(Ordering::Acquire));
                });
            }
            #[test]
            fn snapshot_slot_real_handoff_publishes_and_reuses_payload() {
                $run(|| {
                    let admission = Arc::new(SnapshotWorkerAdmission::new());
                    let payload = Arc::new(Payload(($new)()));
                    let a = admission.clone();
                    let p = payload.clone();
                    let producer =
                        thread::spawn(move || assert!(publish(&a, || ($write)(&p.0, 41))));
                    let a = admission.clone();
                    let p = payload.clone();
                    let worker = thread::spawn(move || {
                        if let Some(value) = claim(&a, || ($read)(&p.0)) {
                            assert_eq!(value, 41);
                            a.release();
                            true
                        } else {
                            false
                        }
                    });
                    producer.join().unwrap();
                    if !worker.join().unwrap() {
                        assert_eq!(claim(&admission, || ($read)(&payload.0)), Some(41));
                        admission.release();
                    }
                    assert!(publish(&admission, || ($write)(&payload.0, 99)));
                    assert_eq!(claim(&admission, || ($read)(&payload.0)), Some(99));
                    admission.release();
                });
            }
        }
    };
}
snapshot_handoff_tests!(
    loom_snapshot_audit,
    loom,
    loom_src,
    crate::ring3_concurrency::loom_run,
    loom::cell::UnsafeCell<u32>,
    || loom::cell::UnsafeCell::new(0),
    |c: &loom::cell::UnsafeCell<u32>, v| c.with_mut(|p| unsafe { *p = v }),
    |c: &loom::cell::UnsafeCell<u32>| c.with(|p| unsafe { *p })
);
snapshot_handoff_tests!(
    shuttle_snapshot_audit,
    shuttle,
    shuttle_src,
    crate::ring3_concurrency::shuttle_run,
    core::cell::UnsafeCell<u32>,
    || core::cell::UnsafeCell::new(0),
    |c: &core::cell::UnsafeCell<u32>, v| unsafe { *c.get() = v },
    |c: &core::cell::UnsafeCell<u32>| unsafe { *c.get() }
);
