//! Loom and Shuttle proofs for the real `ipc_ops/pager_control_request.rs`.
//!
//! The wake lookup of the armed pager worker lives in the scheduler; it is
//! modelled by one `armed` word the publisher loads after `publish()` and the
//! pager stores before `take()`. The invariant is the no-lost-wake property of
//! that store-buffering pair.

macro_rules! compat_pager_control_request_cases {
    ($module:ident, $tool:ident, $source:ident, $run:path) => {
        mod $module {
            use crate::$source::compat_pager_control_request::PagerControlRequest;
            use $tool::sync::atomic::{AtomicBool, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn pager_control_request_publish_and_arm_never_both_miss() {
                $run(|| {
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
                    assert!(
                        woke || got,
                        "lost wake: publisher saw no armed pager and the pager saw no request"
                    );
                });
            }

            #[test]
            fn pager_control_request_is_consumed_exactly_once() {
                $run(|| {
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
    };
}

compat_pager_control_request_cases!(
    loom_compat_pager_control_request,
    loom,
    loom_src,
    crate::ring3_concurrency::loom_run
);
compat_pager_control_request_cases!(
    shuttle_compat_pager_control_request,
    shuttle,
    shuttle_src,
    crate::ring3_concurrency::shuttle_run
);
