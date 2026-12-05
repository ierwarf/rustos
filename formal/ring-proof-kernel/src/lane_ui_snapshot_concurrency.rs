//! Models the service lock and UI release queue around the production queue.
//! The FD/pread and Wayland transport are represented by a tracked payload;
//! the real worker and event dispatch are not executed in this harness.
macro_rules! snapshot_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_ui::$variant::ui_snapshot_queue::{FairQueue, Finish, Limits};
            use crate::lane_ui::$variant::ui_snapshot_releases::SnapshotReleases;
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            use std::time::Duration;

            #[test]
            fn ui_snapshot_release_is_returned_once_on_finish_or_cancel() {
                $run(|| {
                    let releases = Arc::new(Mutex::new(SnapshotReleases::new()));
                    let other = releases.clone();
                    let worker = thread::spawn(move || { other.lock().unwrap().finished(7); });
                    {
                        let mut releases = releases.lock().unwrap();
                        // The service passes false when no job remains running.
                        assert_eq!(releases.cancel(8, false, Some(42)), Some(42));
                        assert!(!releases.has_ready());
                    }
                    worker.join().unwrap();
                });
            }

            #[test]
            fn ui_snapshot_cancel_waits_for_running_read() {
                $run(|| {
                    let mut queue = FairQueue::new(Limits { client_jobs: 1, client_bytes: 1, total_bytes: 1 });
                    let id = queue.submit(1, (), 1, Duration::ZERO).unwrap();
                    assert_eq!(queue.next(), Some((id, ())));
                    // deferred and ready model the service's release queues.
                    let state = Arc::new(Mutex::new((queue, SnapshotReleases::new(), false)));
                    let payload = Arc::new(Mutex::new(0usize));
                    let worker = {
                        let state = state.clone();
                        let payload = payload.clone();
                        thread::spawn(move || {
                            *payload.lock().unwrap() = 1; // read has returned
                            let mut s = state.lock().unwrap();
                            let finish = s.0.finish(id, Duration::ZERO);
                            assert!(matches!(finish, Finish::Wanted | Finish::Cancelled));
                            s.1.finished(id);
                        })
                    };
                    {
                        let mut s = state.lock().unwrap();
                        let running = s.0.cancel(id);
                        if s.1.cancel(id, running, Some(())).is_some() { s.2 = true; }
                        if s.2 { assert_eq!(*payload.lock().unwrap(), 1); }
                    }
                    worker.join().unwrap();
                    let mut s = state.lock().unwrap();
                    let releases = s.1.take();
                    assert_eq!(usize::from(s.2) + releases.len(), 1);
                    assert_eq!(*payload.lock().unwrap(), 1);
                });
            }
        }
    }
}
snapshot_concurrency!(loom_ui_snapshot, lv, loom, crate::ring3_concurrency::loom_run);
snapshot_concurrency!(shuttle_ui_snapshot, sv, shuttle, crate::ring3_concurrency::shuttle_run);
