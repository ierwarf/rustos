//! Production queue and ClassLimit; the model mutex replaces spin's lock.
//! Jobs stand in for requests/reply caps; no executor or IPC is modeled.
macro_rules! queue_tests {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_p2::$variant::procd_slow_queue::SlowQueue;
            use $tool::thread;

            #[derive(Debug, Eq, PartialEq)]
            struct Job { request: u32, reply: u64 }
            fn job(n: u32) -> Job { Job { request: n, reply: 100 + n as u64 } }

            #[test]
            fn procd_queue_payload_custody() {
                $run(|| {
                    let q = Box::leak(Box::new(SlowQueue::<Job, 2>::new()));
                    assert_eq!(q.try_push(job(1)), Ok(()));
                    assert_eq!(q.try_push(job(2)), Ok(()));
                    assert_eq!(q.try_push(job(3)), Err(job(3)));
                    let q: &'static SlowQueue<Job, 2> = q;
                    let a = thread::spawn(move || q.pop());
                    let b = thread::spawn(move || q.pop());
                    let mut got = [a.join().unwrap().unwrap(), b.join().unwrap().unwrap()];
                    got.sort_by_key(|job| job.request);
                    assert_eq!(got, [job(1), job(2)]);
                    assert!(q.pop().is_none());
                    assert_eq!(q.try_push(job(3)), Ok(()));
                    assert_eq!(q.pop(), Some(job(3)));
                    // All threads joined and all permits dropped; no references escape.
                    unsafe { drop(Box::from_raw(q as *const _ as *mut SlowQueue<Job, 2>)); }
                });
            }

            #[test]
            fn procd_queue_push_pop_race() {
                $run(|| {
                    let q: &'static SlowQueue<Job, 1> = Box::leak(Box::new(SlowQueue::new()));
                    assert_eq!(q.try_push(job(1)), Ok(()));
                    let producer = thread::spawn(move || q.try_push(job(2)));
                    let consumer = thread::spawn(move || q.pop());
                    let submitted = producer.join().unwrap();
                    assert_eq!(consumer.join().unwrap(), Some(job(1)));
                    match submitted {
                        Ok(()) => assert_eq!(q.pop(), Some(job(2))),
                        Err(returned) => { assert_eq!(returned, job(2)); assert!(q.pop().is_none()); }
                    }
                    assert!(q.pop().is_none());
                    assert_eq!(q.try_push(job(3)), Ok(()));
                    assert_eq!(q.pop(), Some(job(3)));
                    // All threads joined and all permits dropped; no references escape.
                    unsafe { drop(Box::from_raw(q as *const _ as *mut SlowQueue<Job, 1>)); }
                });
            }
        }
    };
}
queue_tests!(loom_procd_queue, lv, loom, crate::ring3_concurrency::loom_run);
queue_tests!(shuttle_procd_queue, sv, shuttle, crate::ring3_concurrency::shuttle_run);
