//! Production batch custody and serialized pass; queue locking and readiness
//! publication are modeled, while polling, IPC reply and poison are boundaries.
struct LoomPayload(loom::cell::UnsafeCell<usize>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
    fn visit(&self) { self.0.with_mut(|p| unsafe { *p += 1 }); }
    fn visits(&self) -> usize { self.0.with(|p| unsafe { *p }) }
}
struct ShuttlePayload(std::cell::Cell<usize>);
impl ShuttlePayload {
    fn new() -> Self { Self(std::cell::Cell::new(0)) }
    fn visit(&self) { self.0.set(self.0.get() + 1); }
    fn visits(&self) -> usize { self.0.get() }
}

macro_rules! poll_batch {
    ($module:ident, $variant:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use crate::lane_p3::$variant::netd_local_poll_batch::{LocalPollQueue, service_batch, reattach_batch};
            use crate::lane_r3::$variant::r3_serialized_pass::SerializedPass;
            use $tool::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
            use $tool::thread;
            use std::collections::VecDeque;

            struct Shared {
                pass: SerializedPass,
                queue: Mutex<VecDeque<Payload>>,
                ready: AtomicBool,
                replies: Mutex<Vec<Payload>>,
            }
            fn service(s: &Shared) {
                s.pass.run(|| {
                    let mut pending = std::mem::take(&mut *s.queue.lock().unwrap());
                    service_batch(&mut pending, |waiter| {
                        waiter.visit();
                        if s.ready.load(Ordering::Acquire) {
                            s.replies.lock().unwrap().push(waiter);
                            None
                        } else { Some(waiter) }
                    });
                    reattach_batch(&mut *s.queue.lock().unwrap(), pending);
                });
            }

            #[test]
            fn local_poll_detach_races_publication_without_losing_reply() {
                $run(|| {
                    let s = Arc::new(Shared { pass: SerializedPass::new(), queue: Mutex::new(VecDeque::from([Payload::new()])), ready: AtomicBool::new(false), replies: Mutex::new(Vec::new()) });
                    // Negative path: a non-ready waiter survives a complete pass.
                    service(&s);
                    assert_eq!(s.queue.lock().unwrap().len(), 1);
                    assert!(s.replies.lock().unwrap().is_empty());
                    let other = {
                        let s = s.clone();
                        thread::spawn(move || service(&s))
                    };
                    s.ready.store(true, Ordering::Release);
                    service(&s);
                    other.join().unwrap();
                    assert!(s.queue.lock().unwrap().is_empty());
                    let replies = s.replies.lock().unwrap();
                    assert_eq!(replies.len(), 1);
                    assert!(replies[0].visits() >= 2);
                    assert!(s.pass.is_idle());
                });
            }

            #[test]
            fn detached_deadline_survives_concurrent_receive_and_enqueue() {
                $run(|| {
                    let queue = Arc::new(Mutex::new(LocalPollQueue::new()));
                    queue.lock().unwrap().push_back(7_u64);
                    let q = queue.clone();
                    let executor = thread::spawn(move || {
                        let detached = q.lock().unwrap().detach(|entry| *entry);
                        thread::yield_now();
                        q.lock().unwrap().reattach(detached);
                    });
                    {
                        let mut queue = queue.lock().unwrap();
                        // The oldest request remains live even when its reply
                        // authority is held by the executor, not in the deque.
                        assert_eq!(queue.deadline(|entry| *entry), Some(7));
                        queue.push_back(9);
                        assert_eq!(queue.deadline(|entry| *entry), Some(7));
                    }
                    executor.join().unwrap();
                    let mut queue = queue.lock().unwrap();
                    let mut pending = queue.detach(|entry| *entry);
                    service_batch(&mut pending, |entry| (entry != 7).then_some(entry));
                    queue.reattach(pending);
                    assert_eq!(queue.deadline(|entry| *entry), Some(9));
                });
            }

            #[test]
            fn local_poll_batch_keeps_new_arrivals_and_live_waiters() {
                $run(|| {
                    let mut detached = VecDeque::from([1, 2, 3]);
                    let mut visits = Vec::new();
                    service_batch(&mut detached, |item| {
                        visits.push(item);
                        (item != 2).then_some(item)
                    });
                    let mut queue = VecDeque::from([4]);
                    reattach_batch(&mut queue, detached);
                    assert_eq!(visits, [1, 2, 3]);
                    assert_eq!(queue, VecDeque::from([4, 1, 3]));
                });
            }
        }
    }
}
poll_batch!(loom_poll_batch, lv, loom, LoomPayload, crate::ring3_concurrency::loom_run);
poll_batch!(shuttle_poll_batch, sv, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
