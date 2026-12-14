//! Ownership tokens of the Wayland accept queue.
//!
//! - **Owner:** The accept worker publishes one token per stream it intends to
//!   queue; the UI thread consumes one token per stream it receives.
//! - **Boundary:** Tokens count streams only; the stream itself travels through
//!   the bounded channel.
//! - **Lifecycle:** `publish` before the channel send, `retract` when the send
//!   fails, `consume` after the UI received the stream.
//! - **Concurrency:** One `AtomicUsize`; every transition is an RMW, so a token
//!   is never lost between the worker and the UI thread.
//! - **Failure:** A transition that would underflow the count reports `false`
//!   and the caller terminates uiserver.
//! - **Forbidden:** Silent underflow, and a token count below the number of
//!   queued streams.
//! - **Evidence:** `uiserver-accept-tokens` ring proof.

use core::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct AcceptTokens {
    pending: AtomicUsize,
}

impl AcceptTokens {
    pub(crate) const fn new() -> Self {
        Self { pending: AtomicUsize::new(0) }
    }

    /// Worker: before the channel send and the coalesced UI wake.
    pub(crate) fn publish(&self) {
        // ORDERING: Release publishes the ownership token
        // before the channel send and coalesced UI wake.
        self.pending.fetch_add(1, Ordering::Release);
    }

    /// Worker: the send failed, so no consumer can observe this stream.
    pub(crate) fn retract(&self) -> bool {
        // ORDERING: AcqRel retracts only this unpublished stream's Release token.
        self.pending.fetch_sub(1, Ordering::AcqRel) != 0
    }

    /// UI thread: after the channel transferred the corresponding stream.
    pub(crate) fn consume(&self) -> bool {
        // ORDERING: AcqRel consumes exactly one Release-published ownership
        // token after the channel has transferred the corresponding stream.
        self.pending.fetch_sub(1, Ordering::AcqRel) != 0
    }

    pub(crate) fn has_pending(&self) -> bool {
        // ORDERING: Acquire pairs with the worker's Release publication; a
        // positive token means a stream is queued or about to be.
        self.pending.load(Ordering::Acquire) != 0
    }
}
