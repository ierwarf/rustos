//! The real mailbox is protected by scheduler-tracked mutexes in these runs.
//! Kernel notification, worker failure and actual loader execution are outside
//! this bounded test; no fairness or eventual delivery claim is made.
macro_rules! lifecycle_svc_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lifecycle_svc::$variant::lifecycle_loader_mailbox::Mailbox;
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn lifecycle_loader_completion_and_take_cannot_duplicate_result() {
                $run(|| {
                    let mailbox = Arc::new(Mailbox::new());
                    assert_eq!(mailbox.submit(7_u64), Ok(()));
                    assert_eq!(mailbox.take_job(), Some(7));
                    let complete = mailbox.clone();
                    let complete = thread::spawn(move || complete.complete(Err(13)));
                    let take = mailbox.clone();
                    let take = thread::spawn(move || take.take_result());
                    assert!(complete.join().unwrap());
                    let early = take.join().unwrap();
                    let late = mailbox.take_result();
                    assert_ne!(early.is_some(), late.is_some());
                    assert_eq!(early.or(late), Some(Err(13)));
                    assert_eq!(mailbox.take_result(), None);
                });
            }

            #[test]
            fn lifecycle_loader_mailbox_keeps_one_job_and_one_result() {
                $run(|| {
                    let mailbox = Arc::new(Mailbox::new());
                    let a = mailbox.clone();
                    let a = thread::spawn(move || a.submit(11_u64));
                    let b = mailbox.clone();
                    let b = thread::spawn(move || b.submit(22_u64));
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert_ne!(a.is_ok(), b.is_ok());
                    let expected = if a.is_ok() { 11 } else { 22 };
                    assert_eq!(mailbox.submit(33), Err(16));
                    assert!(!mailbox.complete(Ok(99)));

                    let a = mailbox.clone();
                    let a = thread::spawn(move || a.take_job());
                    let b = mailbox.clone();
                    let b = thread::spawn(move || b.take_job());
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert_ne!(a.is_some(), b.is_some());
                    assert_eq!(a.or(b), Some(expected));
                    assert!(mailbox.complete(Ok(expected)));
                    assert!(!mailbox.complete(Err(13)));
                    assert_eq!(mailbox.submit(33), Err(16));
                    assert_eq!(mailbox.take_result(), Some(Ok(expected)));
                    assert_eq!(mailbox.take_result(), None);
                    assert_eq!(mailbox.submit(33), Ok(()));
                    assert_eq!(mailbox.take_job(), Some(33));
                });
            }
        }
    };
}
lifecycle_svc_concurrency!(loom_lifecycle_svc, lv, loom, crate::ring3_concurrency::loom_run);
lifecycle_svc_concurrency!(shuttle_lifecycle_svc, sv, shuttle, crate::ring3_concurrency::shuttle_run);
