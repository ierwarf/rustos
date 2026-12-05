//! The actual rootd ledger with a modeled kernel debit/refund callback.
struct LoomPayload(loom::cell::UnsafeCell<(u64, u32, u32)>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new((0, 0, 0))) }
    fn with_mut<R>(&self, f: impl FnOnce(&mut (u64, u32, u32)) -> R) -> R {
        self.0.with_mut(|p| f(unsafe { &mut *p }))
    }
}
struct ShuttlePayload(std::cell::Cell<(u64, u32, u32)>);
impl ShuttlePayload {
    fn new() -> Self { Self(std::cell::Cell::new((0, 0, 0))) }
    fn with_mut<R>(&self, f: impl FnOnce(&mut (u64, u32, u32)) -> R) -> R {
        let mut payload = self.0.get();
        let result = f(&mut payload);
        self.0.set(payload);
        result
    }
}
macro_rules! provider_billing {
    ($module:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            mod provider_billing {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/rootd_provider_billing.rs"));
            }
            include!("provider_billing_witness.rs");
            #[test]
            fn provider_billing_charge_cancel_lost_refund() { $run(charge_cancel_lost_refund); }
            #[test]
            fn provider_billing_exact_epoch_and_refund_retry() { $run(exact_epoch_and_refund_retry); }
        }
    };
}
provider_billing!(loom_billing, loom, LoomPayload, crate::ring3_concurrency::loom_run);
provider_billing!(shuttle_billing, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
