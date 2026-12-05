//! Software state of the rootd watch; IPC delivery and deadlines are external.
use core::sync::atomic::{AtomicBool, Ordering};

pub(super) struct WatchState(AtomicBool);

impl WatchState {
    pub(super) const fn new() -> Self { Self(AtomicBool::new(true)) }
    pub(super) fn take_change(&self) -> bool { self.0.swap(false, Ordering::AcqRel) }
    pub(super) fn changed(&self, wake: impl FnOnce()) {
        // Publish and consume through the same RMW chain. This preserves the
        // coalescing bit and makes the concurrent set/take boundary explicit.
        self.0.fetch_or(true, Ordering::Release);
        wake();
    }
}

/// EAGAIN can be either a notify or an expiry; only an early one stays enrolled.
pub(super) fn receive_action(is_eagain: bool, before_deadline: bool) -> ReceiveAction {
    if is_eagain && before_deadline { ReceiveAction::Notify } else { ReceiveAction::ReRegister { backoff: !is_eagain } }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum ReceiveAction { Notify, ReRegister { backoff: bool } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_dispositions_preserve_reenrollment_and_backoff() {
        assert_eq!(receive_action(true, true), ReceiveAction::Notify);
        assert_eq!(receive_action(true, false), ReceiveAction::ReRegister { backoff: false });
        assert_eq!(receive_action(false, true), ReceiveAction::ReRegister { backoff: true });
        assert_eq!(receive_action(false, false), ReceiveAction::ReRegister { backoff: true });
    }
}
