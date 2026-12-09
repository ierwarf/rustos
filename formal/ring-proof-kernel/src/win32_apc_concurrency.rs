//! Real APC pool at one slot, so reuse is required rather than accidental.
macro_rules! witness {
    ($name:ident, $tool:ident, $run:path) => {
        mod $name {
            use $tool::{sync::{Arc, Mutex}, thread};
            include!(concat!(env!("OUT_DIR"), "/mods_", stringify!($tool), "_win32_apc_audit.rs"));
            use win32_apc_pool::{Apc, ApcPool};

            const OLD: Apc = Apc { func: 10, args: [1, 2, 3] };
            const NEW: Apc = Apc { func: 20, args: [4, 5, 6] };

            #[test]
            fn apc_stale_reclaim_cannot_remove_replacement() {
                $run(|| {
                    let pool = Arc::new(ApcPool::<1>::new());
                    assert!(pool.queue(1, OLD, |_| true));
                    let remote = pool.clone();
                    assert!(!pool.queue(3, OLD, |tid| {
                        assert_eq!(tid, 1);
                        // Let a separate thread replace precisely the publication
                        // whose liveness the reclaimer is still consulting.
                        let remote = remote.clone();
                        thread::spawn(move || {
                            remote.discard_thread(1);
                            assert!(remote.queue(2, NEW, |_| true));
                        }).join().unwrap();
                        false
                    }));
                    assert_eq!(pool.take(2), Some(NEW));
                    assert!(!pool.has_pending(3));
                });
            }

            #[test]
            fn apc_queue_then_notify_cannot_miss_modeled_wait_registration() {
                $run(|| {
                    let pool = Arc::new(ApcPool::<1>::new());
                    // Model only the table lock and its exact alertable target;
                    // the physical scheduler block/wake is not in this test.
                    let waiter = Arc::new(Mutex::new((false, false)));
                    let p = pool.clone();
                    let registration = waiter.clone();
                    let producer = thread::spawn(move || {
                        assert!(p.queue_then_notify(1, NEW, |_| true, || {
                            let mut state = registration.lock().unwrap();
                            state.1 = state.0;
                        }));
                    });
                    let saw_apc = {
                        let mut state = waiter.lock().unwrap();
                        let saw_apc = pool.has_pending(1);
                        state.0 = !saw_apc;
                        saw_apc
                    };
                    producer.join().unwrap();
                    assert!(saw_apc || waiter.lock().unwrap().1, "APC missed the modeled waiter");
                    assert_eq!(pool.take(1), Some(NEW));
                });
            }

            #[test]
            fn apc_parallel_take_delivers_the_exact_payload_once() {
                $run(|| {
                    let pool = Arc::new(ApcPool::<1>::new());
                    let remote = pool.clone();
                    let producer = thread::spawn(move || assert!(remote.queue(1, NEW, |_| true)));
                    let remote = pool.clone();
                    let receiver = thread::spawn(move || remote.take(1));
                    let first = pool.take(1);
                    producer.join().unwrap();
                    let second = receiver.join().unwrap();
                    let third = pool.take(1);
                    assert_eq!([first, second, third].into_iter().flatten().collect::<Vec<_>>(), [NEW]);
                    assert!(!pool.has_pending(1));
                    assert!(pool.queue(2, OLD, |_| true));
                    assert_eq!(pool.take(2), Some(OLD));
                });
            }
        }
    };
}
witness!(loom_apc, loom, crate::ring3_concurrency::loom_run);
witness!(shuttle_apc, shuttle, crate::ring3_concurrency::shuttle_run);
