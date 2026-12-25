//! The pager's "a control request was published" edge.
//!
//! A service call to the pager publishes the edge and then looks for a pager
//! worker that is already armed in its rendezvous wait to wake it. The pager
//! arms first, then re-checks the edge. That is a store-buffering pair: the
//! publisher's `store; load(arm)` against the pager's `store(arm); load(edge)`.
//! Release/Acquire (or an AcqRel exchange on one side only) allows both sides
//! to miss each other, which would strand the call for its whole reply
//! deadline. Full fences on both sides close it; the ring-proof lane checks the
//! pair (`formal/ring-proofs.d/compat_pager_control_request.tsv`).
use core::sync::atomic::{fence, AtomicBool, Ordering};

pub(in crate::user::syscall::linux) struct PagerControlRequest(AtomicBool);

impl PagerControlRequest {
    pub(in crate::user::syscall::linux) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Publishes the edge. The caller looks for an armed pager worker
    /// afterwards, so the edge must be globally visible before that lookup.
    pub(in crate::user::syscall::linux) fn publish(&self) {
        self.0.store(true, Ordering::Release);
        // ORDERING: SeqCst fence pairs with the fence in `take`; without it the
        // lookup of the armed worker may be satisfied before the store drains.
        fence(Ordering::SeqCst);
    }

    /// Consumes the edge. Called after the pager's wait is armed.
    pub(in crate::user::syscall::linux) fn take(&self) -> bool {
        // ORDERING: SeqCst fence orders the wait-arm store before this read,
        // pairing with the fence in `publish`.
        fence(Ordering::SeqCst);
        self.0.swap(false, Ordering::AcqRel)
    }
}
