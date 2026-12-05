//! The queue and prepare/acquire/unlock routines are production source. The
//! scheduler is a single-task arm/commit/wake contract, not its implementation;
//! local IRQ masking, deferred wakes, allocation and dispatch are not modeled.
struct LoomPayload(loom::cell::UnsafeCell<usize>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
    fn load(&self) -> usize { self.0.with(|p| unsafe { *p }) }
    fn store(&self, value: usize) { self.0.with_mut(|p| unsafe { *p = value }); }
}

struct ShuttlePayload(shuttle::sync::atomic::AtomicUsize);
impl ShuttlePayload {
    fn new() -> Self { Self(shuttle::sync::atomic::AtomicUsize::new(0)) }
    fn load(&self) -> usize { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
    fn store(&self, value: usize) { self.0.store(value, shuttle::sync::atomic::Ordering::Relaxed); }
}

macro_rules! wait_handoff {
    ($module:ident, $variant:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use crate::lane_io_wait::$variant::io_wait_protocol::{
                self as protocol, PrepareWait, Prepared, WaitNode, WaitQueue,
            };
            use $tool::sync::atomic::AtomicUsize;
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            struct Shared {
                state: AtomicUsize,
                queue: Mutex<WaitQueue>,
                // One scheduler task's model arm with a sticky wake token.
                armed: Mutex<bool>,
                wake: Condvar,
                payload: Payload,
            }
            struct Waiter<'a> { shared: &'a Shared }
            impl PrepareWait for Waiter<'_> {
                type Acquired = ();
                fn arm(&mut self) -> bool {
                    *self.shared.armed.lock().unwrap() = true;
                    true
                }
                fn publish(&mut self) {
                    assert!(self.shared.queue.lock().unwrap()
                        .push_unique_with_spare(1, Box::new(WaitNode::new(1))).is_none());
                }
                fn try_acquire(&mut self) -> Option<()> {
                    protocol::try_acquire(&self.shared.state).then_some(())
                }
                fn remove(&mut self) { self.shared.queue.lock().unwrap().remove(1); }
                fn cancel(&mut self) { *self.shared.armed.lock().unwrap() = false; }
            }

            #[test]
            fn io_wait_enqueue_recheck_and_park_survive_unlock() {
                $run(|| {
                    let shared = Arc::new(Shared {
                        state: AtomicUsize::new(protocol::LOCKED),
                        queue: Mutex::new(WaitQueue::new()),
                        armed: Mutex::new(false),
                        wake: Condvar::new(),
                        payload: Payload::new(),
                    });
                    let other = shared.clone();
                    let waiter = thread::spawn(move || {
                        match protocol::prepare(&mut Waiter { shared: &other }) {
                            Prepared::Refused => panic!("unexpected arm refusal"),
                            Prepared::Acquired(()) => {}
                            Prepared::Published => {
                                let mut armed = other.armed.lock().unwrap();
                                while *armed { armed = other.wake.wait(armed).unwrap(); }
                                drop(armed);
                                other.queue.lock().unwrap().remove(1);
                                assert!(protocol::try_acquire(&other.state));
                            }
                        }
                        assert_eq!(other.payload.load(), 1);
                        other.payload.store(2);
                        protocol::unlock(&other.state);
                    });
                    shared.payload.store(1);
                    protocol::unlock(&shared.state);
                    protocol::wake_first_live_waiter(
                        || shared.queue.lock().unwrap().pop_front_to_freelist(),
                        |id| {
                            assert_eq!(id, 1);
                            *shared.armed.lock().unwrap() = false;
                            shared.wake.notify_all();
                            true
                        },
                    );
                    waiter.join().unwrap();
                    assert_eq!(shared.payload.load(), 2);
                    assert_eq!(shared.queue.lock().unwrap().len, 0);
                    assert!(!*shared.armed.lock().unwrap());
                });
            }
        }
    };
}
wait_handoff!(loom_handoff, lv, loom, LoomPayload, crate::ring3_concurrency::loom_run);
wait_handoff!(shuttle_handoff, sv, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
