//! Lost-wake detection for a "park for the provider, then re-read" loop.
//!
//! - **Owner:** `completion_wait::CompletionPacer` keeps one [`WakeAudit`] per
//!   request and the process-wide miss counter; this module owns only the
//!   decision, so it runs unmodified under the ring-proof lane (`lane_p2`).
//! - **Boundary:** pure state. It sees how a park ended and what the next read
//!   found, never a clock, an endpoint or a notification.
//! - **Lifecycle:** [`WakeAudit::after_wait`] records whether a park ran its
//!   whole backstop with nothing notified; [`WakeAudit::observe`] consumes that
//!   record against the next read. A miss is reported at most once per wait.
//! - **Concurrency:** none; one audit belongs to one request on one thread.
//! - **Failure:** a legitimately long job reaches the backstop and is not a
//!   miss: only "backstop expired, then the work was already finished" is. The
//!   audit can under-report (a provider that finishes during the final
//!   microseconds) and never over-reports a wait that was notified or cut short
//!   by the request's own deadline.
//! - **Forbidden:** counting an early or notified return as a miss, reporting
//!   the same wait twice.
//! - **Evidence:** `p2-wake-audit-*` in `formal/ring-proofs.d/p2.tsv`.

#[derive(Default)]
pub struct WakeAudit {
    backstop_reached: bool,
}

impl WakeAudit {
    pub const fn new() -> Self {
        Self { backstop_reached: false }
    }

    /// Records how a park of `limit_ms` ended. Only an expiry of a park that was
    /// as long as the full `backstop_ms` counts as "the backstop ran out": a
    /// shorter park ended by the request's own deadline proves nothing.
    pub fn after_wait(&mut self, expired: bool, limit_ms: u64, backstop_ms: u64) {
        self.backstop_reached = expired && limit_ms == backstop_ms;
    }

    /// Reports what the read after a wait found. Returns `true` exactly when the
    /// wake was lost: the park ran the whole backstop and the provider's work
    /// had already finished by the next read.
    pub fn observe(&mut self, finished: bool) -> bool {
        core::mem::take(&mut self.backstop_reached) && finished
    }
}
