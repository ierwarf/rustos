//! Run the shipped netd refund epoch over either scheduler's mutex/condvar.

macro_rules! refund_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_p3::$variant::p3_refund_wake::RefundWake;
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            #[test]
            fn refund_publication_cannot_be_slept_through() {
                $run(|| {
                    let state = Arc::new((RefundWake::new(), Mutex::new(None)));
                    let producer = {
                        let state = state.clone();
                        thread::spawn(move || {
                            *state.1.lock().unwrap() = Some(42);
                            state.0.signal();
                        })
                    };
                    loop {
                        let seen = state.0.snapshot();
                        let refund = state.1.lock().unwrap().take();
                        if let Some(token) = refund {
                            assert_eq!(token, 42);
                            break;
                        }
                        // No clock/backstop hides a lost notification.
                        state.0.wait(seen, None);
                    }
                    producer.join().unwrap();
                });
            }
        }
    };
}

refund_concurrency!(loom_p3, lv, loom, crate::ring3_concurrency::loom_run);
refund_concurrency!(shuttle_p3, sv, shuttle, crate::ring3_concurrency::shuttle_run);
