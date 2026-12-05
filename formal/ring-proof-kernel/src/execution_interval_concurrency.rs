//! Production interval transitions with a modeled funding lease and reclaimer.
macro_rules! interval {
    ($module:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            use $run as run;
            mod transition {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/execution_interval_transfer.rs"));
            }
            include!("execution_interval_model_concurrency.rs");
        }
    };
}
struct LoomPayload(loom::cell::UnsafeCell<u64>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0x1234)) }
    fn check(&self) { self.0.with(|p| assert_eq!(unsafe { *p }, 0x1234)); }
    fn reclaim(&self) { self.0.with_mut(|p| unsafe { *p = 0 }); }
}
struct ShuttlePayload(shuttle::sync::atomic::AtomicU64);
impl ShuttlePayload {
    fn new() -> Self { Self(shuttle::sync::atomic::AtomicU64::new(0x1234)) }
    fn check(&self) { assert_eq!(self.0.load(shuttle::sync::atomic::Ordering::Relaxed), 0x1234); }
    fn reclaim(&self) { self.0.store(0, shuttle::sync::atomic::Ordering::Relaxed); }
}
interval!(loom_funding, loom, LoomPayload, crate::ring3_concurrency::loom_run);
interval!(shuttle_funding, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
