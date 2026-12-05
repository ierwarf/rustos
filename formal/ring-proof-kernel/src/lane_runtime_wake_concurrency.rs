//! Model one progress message and one broker pass. The queue mutex stands in
//! for mpsc publication; the latch mutex/condvar stands in for kernel endpoint
//! notify and atomic compare-and-park. Neither models a syscall failure or the
//! broker's deadline backstop.

macro_rules! wake_model {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_runtime_wake::$src::runtime_progress_notify::publish_then_notify;
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            #[test]
            fn progress_wake_observes_published_record() {
                $run(|| {
                    let queue = Arc::new(Mutex::new(None));
                    let latch = Arc::new((Mutex::new(false), Condvar::new()));
                    let producer = {
                        let queue = queue.clone();
                        let latch = latch.clone();
                        thread::spawn(move || {
                            publish_then_notify(
                                || { *queue.lock().unwrap() = Some(41); Ok::<_, ()>(()) },
                                || { let (lock, cv) = &*latch; *lock.lock().unwrap() = true; cv.notify_one(); },
                            ).unwrap();
                        })
                    };
                    // The loop may drain before publication and then park. A
                    // notification that raced before the park remains latched.
                    let first = queue.lock().unwrap().take();
                    if first.is_none() {
                        let (lock, cv) = &*latch;
                        let mut notified = lock.lock().unwrap();
                        while !*notified { notified = cv.wait(notified).unwrap(); }
                        drop(notified);
                        assert_eq!(queue.lock().unwrap().take(), Some(41));
                    } else {
                        assert_eq!(first, Some(41));
                    }
                    producer.join().unwrap();
                });
            }

            #[test]
            fn failed_publish_never_notifies() {
                $run(|| {
                    let notified = Mutex::new(false);
                    assert_eq!(publish_then_notify(|| Err(7), || *notified.lock().unwrap() = true), Err(7));
                    assert!(!*notified.lock().unwrap());
                });
            }
        }
    };
}

wake_model!(loom_runtime_wake, loom, lv, crate::ring3_concurrency::loom_run);
wake_model!(shuttle_runtime_wake, shuttle, sv, crate::ring3_concurrency::shuttle_run);
