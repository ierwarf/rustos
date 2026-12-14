//! Ring-3 workers blocked on real queue predicates, not a timer model.

macro_rules! service_queue_wait {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_r3::$variant::{
                devmgrd_app_buffer_wait::{Shared, Step, Work}, inputd_queue_handoff::QueueHandoff,
            };
            use $tool::sync::{Arc, mpsc::channel};
            use $tool::thread;

            fn work(reply_cap: u64) -> Work {
                Work { reply_cap, request: Default::default() }
            }

            #[test]
            fn devmgrd_close_preserves_accepted_replies_and_teardown() {
                $run(|| {
                    let queue = Arc::new(Shared::new());
                    let reader = queue.clone();
                    let worker = thread::spawn(move || {
                        let mut caps = Vec::new();
                        let mut reaps = 0;
                        loop {
                            match reader.next(false) {
                                Step::Work(item) => caps.push(item.reply_cap),
                                Step::Reap => reaps += 1,
                                Step::Closed => break,
                            }
                        }
                        assert_eq!(caps, [19, 27]);
                        assert_eq!(reaps, 1);
                    });
                    queue.try_send(work(19)).unwrap();
                    queue.request_reap();
                    queue.try_send(work(27)).unwrap();
                    queue.close();
                    assert_eq!(queue.try_send(work(41)), Err(41));
                    worker.join().unwrap();
                });
            }

            #[test]
            fn devmgrd_close_race_preserves_exact_reply_custody() {
                $run(|| {
                    let queue = Arc::new(Shared::new());
                    let producer = queue.clone();
                    let sent = thread::spawn(move || producer.try_send(work(19)));
                    let closer = queue.clone();
                    let close = thread::spawn(move || closer.close());
                    let mut processed = None;
                    loop {
                        match queue.next(false) {
                            Step::Work(item) => assert!(processed.replace(item.reply_cap).is_none()),
                            Step::Closed => break,
                            Step::Reap => panic!("unsolicited reap"),
                        }
                    }
                    close.join().unwrap();
                    match sent.join().unwrap() {
                        Ok(()) => assert_eq!(processed, Some(19)),
                        Err(cap) => {
                            assert_eq!(cap, 19);
                            assert_eq!(processed, None);
                        }
                    }
                });
            }

            #[test]
            fn inputd_ingress_intent_unparks_readers_only_after_ingress() {
                $run(|| {
                    let queue = Arc::new(QueueHandoff::<u64>::new());
                    let held = queue.reader().unwrap();
                    let (tx, rx) = channel();
                    let ingress = queue.clone();
                    let producer = thread::spawn(move || {
                        *ingress.ingress_with(|| tx.send(()).unwrap()).unwrap() = 42;
                    });
                    rx.recv().unwrap();
                    let reader = || {
                        let queue = queue.clone();
                        thread::spawn(move || assert_eq!(*queue.reader().unwrap(), 42))
                    };
                    let first = reader();
                    let second = reader();
                    drop(held);
                    producer.join().unwrap();
                    first.join().unwrap();
                    second.join().unwrap();
                });
            }
        }
    };
}

service_queue_wait!(loom_service_queue_wait, lv, loom, crate::ring3_concurrency::loom_run);
service_queue_wait!(shuttle_service_queue_wait, sv, shuttle, crate::ring3_concurrency::shuttle_run);
