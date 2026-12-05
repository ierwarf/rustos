//! Models the production session table behind its caller-owned lock. The
//! worker and request owner contend exactly at cancel/finish, not at a mirror.
macro_rules! sessions_model {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_vfs_sessions_audit::$variant::vfs_sessions_audit::{SessionError, SessionPoll, SnapshotSessions};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            #[test]
            fn snapshot_cancel_and_finish_preserve_generation_and_payload() {
                $run(|| {
                    let table = Arc::new(Mutex::new(SnapshotSessions::<u64, 1>::new()));
                    let (old, control) = table.lock().unwrap().begin((1, 2), 100, 0).unwrap();
                    let worker_table = table.clone();
                    let worker = thread::spawn(move || {
                        worker_table.lock().unwrap().finish(old, Ok(42), 1)
                    });
                    // Cancel never frees active work; a ready result remains for
                    // the reaper. In either order there is only one payload owner.
                    table.lock().unwrap().cancel(old, (1, 2), 100).unwrap();
                    assert!(control.cancelled());
                    let returned = worker.join().unwrap();
                    let retired = table.lock().unwrap().expire_one(2);
                    assert_eq!(returned.or(retired), Some(Ok(42)));
                    assert!(!(returned.is_some() && retired.is_some()));
                    let (new, _) = table.lock().unwrap().begin((1, 2), 200, 2).unwrap();
                    assert_ne!(old, new);
                    let mut t = table.lock().unwrap();
                    assert_eq!(t.finish(old, Ok(99), 3), Some(Ok(99)));
                    assert!(matches!(t.cancel(old, (1, 2), 100), Err(SessionError::Unknown)));
                    assert!(matches!(t.poll(new, (1, 2), 200, 3), Ok(SessionPoll::Pending { .. })));
                });
            }
        }
    };
}
sessions_model!(loom_sessions, loom, lv, crate::ring3_concurrency::loom_run);
sessions_model!(shuttle_sessions, shuttle, sv, crate::ring3_concurrency::shuttle_run);
