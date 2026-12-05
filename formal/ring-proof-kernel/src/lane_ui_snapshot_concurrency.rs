//! Models the service lock and UI release queue around the production queue.
//! The FD/pread and Wayland transport are represented by a tracked payload;
//! the real worker and event dispatch are not executed in this harness.
macro_rules! snapshot_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path, $cell:ty, $new:expr, $write:expr, $read:expr) => {
        mod $module {
            use crate::lane_ui::$variant::ui_snapshot_queue::{FairQueue, Finish, Limits};
            use crate::lane_ui::$variant::ui_snapshot_releases::SnapshotReleases;
            use crate::lane_ui::$variant::uiserver_buffer_custody_audit as custody;
            struct Payload($cell);
            unsafe impl Sync for Payload {}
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
            fn ui_snapshot_cancelled_late_completion_releases_once() {
                $run(|| {
                    let mut queue = FairQueue::new(Limits { client_jobs: 1, client_bytes: 1, total_bytes: 1 });
                    let mut releases = SnapshotReleases::new();
                    let id = queue.submit(1, (), 1, Duration::ZERO).unwrap();
                    assert_eq!(queue.next(), Some((id, ())));
                    assert_eq!(custody::cancel(&mut queue, &mut releases, id, Some(42)), None);
                    assert!(releases.take().is_empty());
                    assert_eq!(custody::finish(&mut queue, &mut releases, id, Duration::from_secs(13)), (Finish::Cancelled, true));
                    assert_eq!(releases.take(), vec![42]);
                    assert_eq!(custody::finish(&mut queue, &mut releases, id, Duration::from_secs(13)), (Finish::Cancelled, false));
                    assert!(releases.take().is_empty());
                });
            }

            #[test]
            fn ui_snapshot_cancel_waits_for_running_read() {
                $run(|| {
                    let limits = Limits { client_jobs: 1, client_bytes: 1, total_bytes: 1 };
                    // Queued cancellation releases immediately; a late finish
                    // cannot produce a second release or a wanted result.
                    let mut queued = FairQueue::new(limits);
                    let mut releases = SnapshotReleases::new();
                    let queued_id = queued.submit(1, (), 1, Duration::ZERO).unwrap();
                    assert_eq!(custody::cancel(&mut queued, &mut releases, queued_id, Some(42)), Some(42));
                    assert_eq!(custody::finish(&mut queued, &mut releases, queued_id, Duration::ZERO), (Finish::Cancelled, false));
                    assert!(releases.take().is_empty());

                    let mut queue = FairQueue::new(limits);
                    let id = queue.submit(1, (), 1, Duration::ZERO).unwrap();
                    assert_eq!(queue.next(), Some((id, ())));
                    let state = Arc::new(Mutex::new((queue, SnapshotReleases::new())));
                    let payload = Arc::new(Payload(($new)()));
                    let worker = {
                        let state = state.clone();
                        let payload = payload.clone();
                        thread::spawn(move || {
                            ($write)(&payload.0, 1);
                            let mut s = state.lock().unwrap();
                            let (queue, releases) = &mut *s;
                            let (finish, _) = custody::finish(queue, releases, id, Duration::ZERO);
                            finish
                        })
                    };
                    let immediate = {
                        let mut s = state.lock().unwrap();
                        let (queue, releases) = &mut *s;
                        let release = custody::cancel(queue, releases, id, Some(42));
                        if release.is_some() { assert_eq!(($read)(&payload.0), 1); }
                        release
                    };
                    let finish = worker.join().unwrap();
                    assert_eq!(finish, if immediate.is_some() { Finish::Wanted } else { Finish::Cancelled });
                    let mut s = state.lock().unwrap();
                    let ready = s.1.take();
                    assert_eq!(usize::from(immediate.is_some()) + ready.len(), 1);
                    assert_eq!(($read)(&payload.0), 1);
                });
            }
        }
    }
}
snapshot_concurrency!(loom_ui_snapshot, lv, loom, crate::ring3_concurrency::loom_run,
    loom::cell::UnsafeCell<usize>, || loom::cell::UnsafeCell::new(0),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v }),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }));
snapshot_concurrency!(shuttle_ui_snapshot, sv, shuttle, crate::ring3_concurrency::shuttle_run,
    core::cell::UnsafeCell<usize>, || core::cell::UnsafeCell::new(0),
    |c: &core::cell::UnsafeCell<usize>, v| unsafe { *c.get() = v },
    |c: &core::cell::UnsafeCell<usize>| unsafe { *c.get() });
