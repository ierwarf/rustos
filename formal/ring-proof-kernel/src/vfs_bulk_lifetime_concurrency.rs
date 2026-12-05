//! Production slot transitions under both schedulers. Loom tracks non-atomic
//! payload accesses; Shuttle checks payload values with a Relaxed atomic.
struct LoomPayload(loom::cell::UnsafeCell<u32>);
impl LoomPayload {
    fn new(v: u32) -> Self { Self(loom::cell::UnsafeCell::new(v)) }
    fn load(&self) -> u32 { self.0.with(|p| unsafe { *p }) }
    fn store(&self, v: u32) { self.0.with_mut(|p| unsafe { *p = v }); }
}

struct ShuttlePayload(shuttle::sync::atomic::AtomicU32);
impl ShuttlePayload {
    fn new(v: u32) -> Self { Self(shuttle::sync::atomic::AtomicU32::new(v)) }
    fn load(&self) -> u32 { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
    fn store(&self, v: u32) { self.0.store(v, shuttle::sync::atomic::Ordering::Relaxed); }
}

fn run_loom(f: impl Fn() + Send + Sync + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.max_branches = 1_000;
    builder.check(f);
}

macro_rules! bulk_lifetime {
    ($module:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use $tool as tool;
            use super::$payload as Payload;
            mod lane {
                use super::{Payload, tool};
                use core::ops::Deref;
                use tool::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
                pub struct LaneJob { payload: Payload }
                const RETIRE_SPIN_BEFORE_PARK: u32 = 0;
                const PARK_NS: i64 = 0;
                fn futex_wait(_: &AtomicU32, _: u32, _: i64) { tool::thread::yield_now(); }
                fn futex_wake(_: &AtomicU32, _: usize) {}
                macro_rules! slot_constructor {
                    () => {
                        pub(super) fn new() -> Self {
                            Self {
                                owned: AtomicBool::new(false),
                                state: AtomicU32::new(0),
                                job: AtomicPtr::new(core::ptr::null_mut()),
                            }
                        }
                    };
                }
                mod source {
                    include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/vfs_lane_slot.rs"));
                }
                use source::JobSlot;

                #[test]
                fn vfs_lane_publication_pin_and_retire_track_payload() {
                    $run(|| {
                        let slot = tool::sync::Arc::new(JobSlot::new());
                        let job = tool::sync::Arc::new(LaneJob { payload: Payload::new(0) });
                        let reserved = slot.reserve().unwrap();
                        let helper_slot = slot.clone();
                        let helper = tool::thread::spawn(move || {
                            if let Some(pin) = helper_slot.pin() {
                                assert_eq!(pin.payload.load(), 17);
                            }
                        });
                        job.payload.store(17);
                        reserved.with_job(&job, tool::thread::yield_now);
                        // Mutate the caller's frame before the helper is joined.
                        job.payload.store(29);
                        helper.join().unwrap();
                        slot.reserve().unwrap().with_job(&job, || {
                            assert_eq!(slot.pin().unwrap().payload.load(), 29);
                        });
                    });
                }
            }
            mod worker {
                use super::{Payload, tool};
                use tool::sync::atomic::{AtomicU32, Ordering};
                macro_rules! slot_constructor {
                    () => {
                        pub(super) fn new() -> Self { Self(AtomicU32::new(STATE_EMPTY)) }
                    };
                }
                mod source {
                    include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/vfs_worker_slot.rs"));
                }
                use source::*;
                struct Shared { slot: BulkReadSlotState, payload: Payload }

                #[test]
                fn vfs_worker_warm_job_and_exit_arbitrate_payload() {
                    $run(|| {
                        let shared = tool::sync::Arc::new(Shared {
                            slot: BulkReadSlotState::new(),
                            payload: Payload::new(1),
                        });
                        assert!(shared.slot.try_claim_empty());
                        let worker_shared = shared.clone();
                        let worker = tool::thread::spawn(move || {
                            // Spawn represents clone handoff, not the real kernel implementation.
                            worker_shared.slot.mark_running();
                            assert_eq!(worker_shared.payload.load(), 1);
                            worker_shared.payload.store(2);
                            worker_shared.slot.park_idle();
                            if worker_shared.slot.try_begin_exit() { return; }
                            while worker_shared.slot.load() != STATE_READY {
                                tool::thread::yield_now();
                            }
                            worker_shared.slot.mark_running();
                            assert_eq!(worker_shared.payload.load(), 3);
                            worker_shared.payload.store(4);
                            worker_shared.slot.park_idle();
                        });
                        let producer_shared = shared.clone();
                        let producer = tool::thread::spawn(move || {
                            while matches!(producer_shared.slot.load(), STATE_STARTING | STATE_RUNNING) {
                                tool::thread::yield_now();
                            }
                            if producer_shared.slot.try_claim_idle() {
                                assert_eq!(producer_shared.payload.load(), 2);
                                producer_shared.payload.store(3);
                                producer_shared.slot.publish_ready();
                                true
                            } else { false }
                        });
                        let admitted = producer.join().unwrap();
                        worker.join().unwrap();
                        assert_eq!(shared.payload.load(), if admitted { 4 } else { 2 });
                        assert_eq!(shared.slot.load(), if admitted { STATE_IDLE } else { STATE_EXITING });
                    });
                }
            }
        }
    };
}
bulk_lifetime!(loom_bulk, loom, LoomPayload, crate::vfs_bulk_lifetime_concurrency::run_loom);
bulk_lifetime!(shuttle_bulk, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
