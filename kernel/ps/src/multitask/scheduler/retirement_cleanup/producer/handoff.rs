//! Terminal50 scalar policy: acknowledge an exact Current exit without
//! transferring the active producer's effect authority. Serialized by the row.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Reserved,
    WaitingExecutor,
    Effects,
    Deferred,
    /// Untouched stop awaiting a new claimant (dispatch claim or exit join).
    Parked,
    Claimed,
    Poisoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Handoff {
    pub(super) phase: Phase,
    current_exit_joined: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admission {
    Reserve,
    Joined,
    Refused,
}

impl Handoff {
    pub(super) const fn reserved() -> Self {
        Self { phase: Phase::Reserved, current_exit_joined: false }
    }

    /// The caller supplies exact slot UID/generation/nonce validation and the
    /// row's independent admission gates. A non-Current caller never joins.
    pub(super) fn admit(
        current_handoff: Option<&mut Self>,
        exact_current: bool,
        vacant: bool,
    ) -> Admission {
        match current_handoff {
            Some(handoff) if exact_current && handoff.phase != Phase::Poisoned => {
                handoff.current_exit_joined = true;
                Admission::Joined
            }
            None if vacant => Admission::Reserve,
            _ => Admission::Refused,
        }
    }

    /// Compute what Drop can return to the row. An untouched reservation
    /// would normally vanish. After an acknowledged Current exit it must
    /// instead remain claimable, without falsely claiming any withdrawal.
    pub(super) fn rollback(&mut self, effects: bool, origin: Option<Phase>) -> Option<Phase> {
        let phase = if effects {
            Phase::Poisoned
        } else if let Some(origin) = origin {
            origin
        } else if self.current_exit_joined {
            Phase::Parked
        } else {
            return None;
        };
        self.phase = phase;
        Some(phase)
    }

    pub(super) fn joined_current_exit(&self) -> bool {
        self.current_exit_joined
    }
}
