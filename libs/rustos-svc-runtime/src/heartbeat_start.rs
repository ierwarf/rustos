//! Exclusive heartbeat worker startup and rollback after a failed clone.
//! A successful clone must never be reported as failed by the clone provider:
//! the child may read `service` immediately and the stack is shared.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(crate) struct HeartbeatStart {
    service: AtomicU64,
    started: AtomicBool,
}

impl HeartbeatStart {
    pub(crate) const fn new() -> Self {
        Self { service: AtomicU64::new(0), started: AtomicBool::new(false) }
    }

    pub(crate) fn start(&self, service: u64, clone: impl FnOnce() -> i64) -> Result<(), i64> {
        if service == 0 { return Err(22); }
        if self.service.compare_exchange(0, service, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Err(16);
        }
        let result = clone();
        if result <= 0 {
            self.service.store(0, Ordering::Release);
            Err(if result < 0 { -result } else { 11 })
        } else {
            self.started.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    pub(crate) fn started(&self) -> bool { self.started.load(Ordering::Relaxed) }
    pub(crate) fn service(&self) -> u64 { self.service.load(Ordering::Acquire) }
}

#[cfg(test)]
mod tests {
    use super::HeartbeatStart;

    #[test]
    fn failed_clone_rolls_back_and_success_keeps_worker_claimed() {
        let start = HeartbeatStart::new();
        assert_eq!(start.start(7, || -11), Err(11));
        assert!(!start.started());
        assert_eq!(start.service(), 0);
        assert_eq!(start.start(8, || 1), Ok(()));
        assert!(start.started());
        assert_eq!(start.service(), 8);
        assert_eq!(start.start(9, || panic!("duplicate clone")), Err(16));
    }
}
