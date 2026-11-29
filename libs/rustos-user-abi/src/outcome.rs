//! Outcome vocabulary shared by every service mutation that can lose its reply.
//!
//! A caller that times out must be able to say what it may do next. These four
//! phases are the only answers; see `docs/ai/service-concurrency-contract.md`.

/// How far a mutation got, as far as the *owner* can attest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationPhase {
    /// Refused before any side effect. Retrying the same operation is safe.
    NotAccepted,
    /// Staged and invisible. The owner can commit it or undo it exactly.
    Prepared,
    /// Visible and final. A repeat with the same identity returns this record
    /// and never applies the effect twice.
    Committed,
    /// The reply was lost or the worker died. Query the same identity; never
    /// start a new one and never assume rollback.
    Unknown,
}

impl OperationPhase {
    /// Re-sending the identical request (same identity) cannot double-apply.
    #[must_use]
    pub const fn resend_is_safe(self) -> bool {
        matches!(self, Self::NotAccepted | Self::Committed)
    }

    /// The only legal next step is a query of the same identity.
    #[must_use]
    pub const fn requires_query(self) -> bool {
        matches!(self, Self::Prepared | Self::Unknown)
    }

    /// The effect is final; no retry, undo or query changes it.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::NotAccepted | Self::Committed)
    }
}

#[cfg(test)]
mod tests {
    use super::OperationPhase::*;

    #[test]
    fn a_lost_reply_never_licenses_a_fresh_identity() {
        assert!(NotAccepted.resend_is_safe() && NotAccepted.is_terminal());
        assert!(Committed.resend_is_safe() && Committed.is_terminal());
        for phase in [Prepared, Unknown] {
            assert!(phase.requires_query());
            assert!(!phase.resend_is_safe());
            assert!(!phase.is_terminal());
        }
    }
}
