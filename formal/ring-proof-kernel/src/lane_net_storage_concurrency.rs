//! Model only the book mutex and notification selection, not IPC delivery.
macro_rules! readiness_tests {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_net_storage::$variant::net_storage_readiness_book::Book;
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            #[test]
            fn readiness_enrol_racing_publish_observes_proof_or_notification() {
                $run(|| {
                    let book = Arc::new(Mutex::new(Book::new()));
                    let publisher = {
                        let book = book.clone();
                        thread::spawn(move || book.lock().unwrap().publish(7))
                    };
                    let proof = book.lock().unwrap().enrol(42);
                    let target = publisher.join().unwrap();
                    assert!(proof.generation == 7 || target == Some(42));
                    assert_eq!(book.lock().unwrap().proof.generation, 7);
                });
            }

            #[test]
            fn enrol_racing_same_generation_recovery_tracks_each_transition() {
                $run(|| {
                    let book = Arc::new(Mutex::new(Book::new()));
                    book.lock().unwrap().publish(7);
                    let recovery = {
                        let book = book.clone();
                        thread::spawn(move || {
                            let revoked = book.lock().unwrap().revoke();
                            let published = book.lock().unwrap().publish(7);
                            (revoked, published)
                        })
                    };
                    let observed = book.lock().unwrap().enrol(42);
                    let (revoked, published) = recovery.join().unwrap();
                    assert!((1..=3).contains(&observed.sequence));
                    assert_eq!(observed.generation, if observed.sequence == 2 { 0 } else { 7 });
                    if observed.sequence < 2 { assert_eq!(revoked, Some(42)); }
                    if observed.sequence < 3 { assert_eq!(published, Some(42)); }
                    assert_eq!(book.lock().unwrap().proof.sequence, 3);
                });
            }

            #[test]
            fn refused_old_endpoint_cannot_remove_replacement() {
                $run(|| {
                    let book = Arc::new(Mutex::new(Book::new()));
                    book.lock().unwrap().enrol(41);
                    let old_target = book.lock().unwrap().publish(7).unwrap();
                    let refusal = {
                        let book = book.clone();
                        thread::spawn(move || book.lock().unwrap().drop_subscriber(old_target))
                    };
                    book.lock().unwrap().enrol(42);
                    refusal.join().unwrap();
                    assert_eq!(book.lock().unwrap().publish(8), Some(42));
                });
            }
        }
    };
}
readiness_tests!(loom_net_storage, lv, loom, crate::ring3_concurrency::loom_run);
readiness_tests!(shuttle_net_storage, sv, shuttle, crate::ring3_concurrency::shuttle_run);
