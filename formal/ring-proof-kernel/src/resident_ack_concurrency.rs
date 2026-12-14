//! Exercises the ordinary ACK's actual sequencing helper. The owner word and
//! remote schedule here are stand-ins; the resident-cell witnesses separately
//! execute parking, eviction and loan custody on the real owner transitions.
macro_rules! resident_ack {
    ($module:ident, $tool:ident, $src:ident, $run:path) => {
        mod $module {
            use crate::$src::resident_ack::capture_clear_commit;
            use $tool::sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            };
            use $tool::thread;

            #[test]
            fn outgoing_ticket_precedes_transition_clear_and_later_block() {
                $run(|| {
                    let transition = Arc::new(AtomicBool::new(true));
                    let owner = Arc::new(AtomicUsize::new(1));
                    let (remote_transition, remote_owner) = (transition.clone(), owner.clone());
                    let remote = thread::spawn(move || {
                        if !remote_transition.load(Ordering::Acquire) {
                            remote_owner.store(2, Ordering::Release);
                        }
                    });
                    capture_clear_commit(
                        || owner.load(Ordering::Acquire),
                        || transition.store(false, Ordering::Release),
                        |ticket| assert_eq!(ticket, 1, "old ACK adopted a later block"),
                    );
                    remote.join().unwrap();
                });
            }

            #[test]
            fn outgoing_ticket_survives_forced_later_block_before_commit() {
                $run(|| {
                    let owner = AtomicUsize::new(1);
                    capture_clear_commit(
                        || owner.load(Ordering::Acquire),
                        // Force remote wake, execution and reblock immediately
                        // after the clear, before settling the old ticket.
                        || owner.store(2, Ordering::Release),
                        |ticket| {
                            assert_eq!(owner.load(Ordering::Acquire), 2);
                            assert_eq!(ticket, 1, "old ACK adopted a later block");
                        },
                    );
                });
            }
        }
    };
}

resident_ack!(loom_ack, loom, loom_src, crate::ring3_concurrency::loom_run);
resident_ack!(shuttle_ack, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
