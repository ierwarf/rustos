//! Stream C (Ring3 services) loom and shuttle witnesses for uiserver.
//!
//! The token word is the production `services/uiserver/src/wayland_accept_tokens.rs`;
//! the bounded admission channel is a model mutex over a queue of capacity one.
macro_rules! uiserver_accept_tokens {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use std::collections::VecDeque;
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/uiserver_accept_tokens.rs"));
            }
            use source::AcceptTokens;

            const CAPACITY: usize = 1;

            #[test]
            fn uiserver_accept_tokens_never_underflow_and_match_the_queue() {
                $run(|| {
                    let tokens = Arc::new(AcceptTokens::new());
                    let channel = Arc::new(Mutex::new(VecDeque::<u32>::new()));
                    let delivered = Arc::new(AtomicUsize::new(0));
                    let rejected = Arc::new(AtomicUsize::new(0));
                    let worker = {
                        let tokens = tokens.clone();
                        let channel = channel.clone();
                        let rejected = rejected.clone();
                        thread::spawn(move || {
                            for stream in 0..3_u32 {
                                tokens.publish();
                                let sent = {
                                    let mut queue = channel.lock().unwrap();
                                    if queue.len() < CAPACITY {
                                        queue.push_back(stream);
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if !sent {
                                    assert!(tokens.retract(), "retraction underflowed the token count");
                                    rejected.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        })
                    };
                    let ui = {
                        let tokens = tokens.clone();
                        let channel = channel.clone();
                        let delivered = delivered.clone();
                        thread::spawn(move || {
                            for _ in 0..3 {
                                let received = channel.lock().unwrap().pop_front();
                                if received.is_some() {
                                    assert!(tokens.consume(), "a received stream had no published token");
                                    delivered.fetch_add(1, Ordering::Relaxed);
                                }
                                // `has_pending` may be true while the worker is
                                // between publish and send; it is never false
                                // while a stream is queued.
                                let queued = !channel.lock().unwrap().is_empty();
                                if queued {
                                    assert!(tokens.has_pending(), "a queued stream has no token");
                                }
                            }
                        })
                    };
                    worker.join().unwrap();
                    ui.join().unwrap();
                    let queued = channel.lock().unwrap().len();
                    assert_eq!(
                        delivered.load(Ordering::Relaxed) + rejected.load(Ordering::Relaxed) + queued,
                        3
                    );
                    assert_eq!(tokens.has_pending(), queued != 0);
                    // Drain the rest: every queued stream owns exactly one token.
                    for _ in 0..queued {
                        assert!(channel.lock().unwrap().pop_front().is_some());
                        assert!(tokens.consume());
                    }
                    assert!(!tokens.has_pending());
                });
            }
        }
    };
}
uiserver_accept_tokens!(loom_uiserver_accept_tokens, loom, crate::ring3_concurrency::loom_run);
uiserver_accept_tokens!(shuttle_uiserver_accept_tokens, shuttle, crate::ring3_concurrency::shuttle_run);
