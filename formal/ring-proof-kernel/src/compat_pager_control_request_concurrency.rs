//! Loom proofs for the real `ipc_ops/pager_control_request.rs`.
//!
//! The wake lookup of the armed pager worker lives in the scheduler; it is
//! modelled by one `armed` word the publisher loads after `publish()` and the
//! pager stores before `take()`. The invariant is the no-lost-wake property of
//! that store-buffering pair.

mod loom_compat_pager_control_request {
    use crate::loom_src::compat_pager_control_request::PagerControlRequest;
    use loom::sync::atomic::{AtomicBool, Ordering};
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn pager_control_request_publish_and_arm_never_both_miss() {
        crate::ring3_concurrency::loom_run(|| {
            let req = Arc::new(PagerControlRequest::new());
            let armed = Arc::new(AtomicBool::new(false));
            let publisher = {
                let (req, armed) = (req.clone(), armed.clone());
                thread::spawn(move || {
                    req.publish();
                    // The wake lookup: did a pager worker already arm?
                    armed.load(Ordering::Acquire)
                })
            };
            let pager = {
                let (req, armed) = (req.clone(), armed.clone());
                thread::spawn(move || {
                    armed.store(true, Ordering::Release);
                    req.take()
                })
            };
            let woke = publisher.join().unwrap();
            let got = pager.join().unwrap();
            assert!(woke || got, "lost wake: publisher saw no armed pager and the pager saw no request");
        });
    }

    #[test]
    fn pager_control_request_is_consumed_exactly_once() {
        crate::ring3_concurrency::loom_run(|| {
            let req = Arc::new(PagerControlRequest::new());
            req.publish();
            let takers = [0, 1].map(|_| {
                let req = req.clone();
                thread::spawn(move || req.take())
            });
            let taken = takers.into_iter().map(|t| t.join().unwrap()).filter(|t| *t).count();
            assert_eq!(taken, 1, "one published request is consumed by exactly one taker");
            assert!(!req.take(), "the edge stays clear until the next publish");
            req.publish();
            assert!(req.take());
        });
    }
}
