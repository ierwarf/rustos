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
            use crate::lane_p3::$variant::netd_local_poll_batch::{service_batch, reattach_batch};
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
