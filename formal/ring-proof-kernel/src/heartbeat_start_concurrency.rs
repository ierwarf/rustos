macro_rules! heartbeat_start_tests {
    ($module:ident, $tool:ident, $source:ident, $run:path) => {
        mod $module {
            use crate::$source::heartbeat_start::HeartbeatStart;
            use $tool::{sync::Arc, thread};

            #[test]
            fn heartbeat_start_rollback_and_child_publication() {
                $run(|| {
                    let start = Arc::new(HeartbeatStart::new());
                    assert_eq!(start.start(0, || panic!("zero service cloned")), Err(22));
                    let failing = start.clone();
                    let failure = thread::spawn(move || failing.start(1, || -11));
                    let succeeding = start.clone();
                    let success = thread::spawn(move || {
                        let child_state = succeeding.clone();
                        succeeding.start(2, || {
                            let child = thread::spawn(move || assert_eq!(child_state.service(), 2));
                            child.join().unwrap();
                            1
                        })
                    });
                    let failed = failure.join().unwrap();
                    let succeeded = success.join().unwrap();
                    assert!(failed == Err(11) || failed == Err(16));
                    if succeeded == Err(16) {
                        assert_eq!(failed, Err(11));
                        start.start(2, || 1).unwrap();
                    } else {
                        assert_eq!(succeeded, Ok(()));
                    }
                    assert!(start.started());
                    assert_eq!(start.service(), 2);
                    assert_eq!(start.start(3, || panic!("second worker cloned")), Err(16));
                });
            }
        }
    };
}
heartbeat_start_tests!(loom_heartbeat_start, loom, loom_src, crate::ring3_concurrency::loom_run);
heartbeat_start_tests!(shuttle_heartbeat_start, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
