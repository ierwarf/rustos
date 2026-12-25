//! Generation-bound claim/revoke primitive for cross-domain transports.
//!
//! Operations may publish shared cursors or slots only while holding a claim
//! for the exact active epoch. Revocation first closes admission, then waits
//! for all existing claims to leave before the owner resets or unmaps shared
//! state. IRQ/NMI callers publish a request bit elsewhere and never wait here.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const STATE_BITS: u32 = 3;
const STATE_MASK: u64 = (1 << STATE_BITS) - 1;
const MAX_EPOCH: u64 = u64::MAX >> STATE_BITS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum TransportState {
    Detached = 0,
    Active = 1,
    Draining = 2,
    Revoked = 3,
    Activating = 4,
}

impl TransportState {
    fn from_word(word: u64) -> Self {
        match (word & STATE_MASK) as u8 {
            0 => Self::Detached,
            1 => Self::Active,
            2 => Self::Draining,
            3 => Self::Revoked,
            4 => Self::Activating,
            _ => panic!("invalid packed transport lifecycle state"),
        }
    }
}

const fn pack(epoch: u64, state: TransportState) -> u64 {
    (epoch << STATE_BITS) | state as u64
}

const fn unpack_epoch(word: u64) -> u64 {
    word >> STATE_BITS
}

pub(crate) struct TransportLifecycle {
    /// The epoch and state have one linearization word. In particular, drain
    /// can replace `Activating(e)` with `Draining(e)` and activation commit
    /// must then fail its exact compare-exchange rather than resurrecting the
    /// transport with an unconditional `ACTIVE` store.
    state_epoch: AtomicU64,
    in_flight: AtomicU32,
    revoke_seq: AtomicU64,
}

impl TransportLifecycle {
    pub(crate) const fn detached() -> Self {
        Self {
            state_epoch: AtomicU64::new(pack(0, TransportState::Detached)),
            in_flight: AtomicU32::new(0),
            revoke_seq: AtomicU64::new(0),
        }
    }

    pub(crate) fn activate_begin(&self, epoch: u64) -> Option<ActivationToken<'_>> {
        if epoch == 0 || epoch > MAX_EPOCH {
            return None;
        }
        loop {
            // ORDERING: acquire the state before classifying any reference
            // counted after the earlier drain finished.
            let current = self.state_epoch.load(Ordering::Acquire);
            let state = TransportState::from_word(current);
            let current_epoch = unpack_epoch(current);
            // A Revoked word proves the preceding epoch had no admitted
            // claims when it retired. A speculative increment delayed past
            // that proof cannot pass its recheck against a newer epoch.
            // ORDERING: otherwise retain the in-flight check, in particular
            // for a reactivation that deliberately retains the same epoch.
            if !(state == TransportState::Revoked && epoch > current_epoch)
                && self.in_flight.load(Ordering::Acquire) != 0
            {
                return None;
            }
            if state == TransportState::Active && current_epoch == epoch {
                return Some(ActivationToken {
                    lifecycle: self,
                    activating_word: current,
                    committed: true,
                });
            }
            if !matches!(state, TransportState::Detached | TransportState::Revoked) {
                return None;
            }
            let activating = pack(epoch, TransportState::Activating);
            // ORDERING: SeqCst: activation is the other side of the
            // revoke/reset store-buffering pair with `request_drain`.
            match self.state_epoch.compare_exchange_weak(
                current,
                activating,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(ActivationToken {
                        lifecycle: self,
                        activating_word: activating,
                        committed: false,
                    });
                }
                Err(_) => continue,
            }
        }
    }

    pub(crate) fn activate(&self, epoch: u64) -> bool {
        self.activate_begin(epoch)
            .is_some_and(ActivationToken::commit)
    }

    pub(crate) fn try_claim(&self, expected_epoch: u64) -> Option<TransportClaim<'_>> {
        if expected_epoch == 0 || expected_epoch > MAX_EPOCH {
            return None;
        }
        let expected = pack(expected_epoch, TransportState::Active);
        if self.state_epoch.load(Ordering::Acquire) != expected {
            return None;
        }
        // ORDERING: store-buffering with `finish_drain`. This side stores
        // `in_flight` then loads the state; the revoker stores the state then
        // loads `in_flight`. Acquire/Release alone lets both read the old value
        // (claim admitted while the drain finishes), so the four accesses are
        // SeqCst. On x86 this is the same locked instruction and a plain load.
        self.in_flight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                current.checked_add(1)
            })
            .ok()?;
        if self.state_epoch.load(Ordering::SeqCst) != expected {
            self.release_claim();
            return None;
        }
        Some(TransportClaim {
            lifecycle: self,
            epoch: expected_epoch,
        })
    }

    pub(crate) fn request_drain(&self) -> u64 {
        let prev = match self
            .revoke_seq
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            }) {
            Ok(prev) => prev,
            Err(current) => {
                panic!("transport lifecycle revoke sequence exhausted (current={current})");
            }
        };
        let Some(sequence) = prev.checked_add(1) else {
            panic!("transport lifecycle revoke sequence wrapped (prev={prev})");
        };
        loop {
            // ORDERING: SeqCst: the first read of the revoke/reset store-buffering
            // pair; the revoker's flag store must precede it in the total order
            // (see `try_claim`).
            let current = self.state_epoch.load(Ordering::SeqCst);
            let state = TransportState::from_word(current);
            if !matches!(state, TransportState::Active | TransportState::Activating) {
                break;
            }
            let draining = pack(unpack_epoch(current), TransportState::Draining);
            // ORDERING: SeqCst pairs with `try_claim`'s re-check (see there).
            if self
                .state_epoch
                .compare_exchange_weak(current, draining, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
        }
        sequence
    }

    /// Returns the retired epoch only after every admitted operation left.
    pub(crate) fn finish_drain(&self) -> Option<u64> {
        let current = self.state_epoch.load(Ordering::Acquire);
        let state = TransportState::from_word(current);
        if state != TransportState::Draining {
            return None;
        }
        // ORDERING: SeqCst pairs with `try_claim`'s re-check (see there).
        if self.in_flight.load(Ordering::SeqCst) != 0 {
            return None;
        }
        let epoch = unpack_epoch(current);
        self.state_epoch
            .compare_exchange(
                current,
                pack(epoch, TransportState::Revoked),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| epoch)
    }

    pub(crate) fn epoch(&self) -> u64 {
        unpack_epoch(self.state_epoch.load(Ordering::Acquire))
    }

    /// A drain reached its terminal state, not merely closed admission.
    pub(crate) fn is_revoked(&self) -> bool {
        // ORDERING: acquire the finished drain's state publication.
        TransportState::from_word(self.state_epoch.load(Ordering::Acquire)) == TransportState::Revoked
    }

    pub(crate) fn in_flight(&self) -> u32 {
        self.in_flight.load(Ordering::Acquire)
    }

    fn release_claim(&self) {
        let prior = self.in_flight.fetch_sub(1, Ordering::Release);
        assert_ne!(prior, 0, "transport lifecycle claim underflow");
    }
}

pub(crate) struct ActivationToken<'a> {
    lifecycle: &'a TransportLifecycle,
    activating_word: u64,
    committed: bool,
}

impl ActivationToken<'_> {
    /// Publish all mapping/header initialization before committing this token.
    /// A drain that wins while activation is in progress changes the exact
    /// packed word, so this operation fails closed and can never reactivate it.
    pub(crate) fn commit(mut self) -> bool {
        if self.committed {
            return true;
        }
        let epoch = unpack_epoch(self.activating_word);
        // ORDERING: SeqCst commit, in the same total order as `request_drain`.
        if self
            .lifecycle
            .state_epoch
            .compare_exchange(
                self.activating_word,
                pack(epoch, TransportState::Active),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            self.committed = true;
            true
        } else {
            false
        }
    }
}

impl Drop for ActivationToken<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let epoch = unpack_epoch(self.activating_word);
        let _ = self.lifecycle.state_epoch.compare_exchange(
            self.activating_word,
            pack(epoch, TransportState::Revoked),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

pub(crate) struct TransportClaim<'a> {
    lifecycle: &'a TransportLifecycle,
    epoch: u64,
}

impl TransportClaim<'_> {
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn validate_current(&self) -> bool {
        self.lifecycle.state_epoch.load(Ordering::Acquire)
            == pack(self.epoch, TransportState::Active)
    }
}

impl Drop for TransportClaim<'_> {
    fn drop(&mut self) {
        self.lifecycle.release_claim();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_claim_epoch_cannot_alias_a_live_epoch() {
        let lifecycle = TransportLifecycle::detached();
        assert!(lifecycle.activate(7));
        assert!(lifecycle.try_claim(7).is_some());
        assert!(lifecycle.try_claim(7 + (1_u64 << (64 - STATE_BITS))).is_none());
        assert_eq!(lifecycle.in_flight(), 0);
    }

    #[test]
    fn drain_closes_admission_and_waits_for_exact_claim() {
        let lifecycle = TransportLifecycle::detached();
        assert!(lifecycle.activate(7));
        let claim = lifecycle.try_claim(7).expect("active claim");
        lifecycle.request_drain();
        assert!(lifecycle.try_claim(7).is_none());
        assert_eq!(lifecycle.finish_drain(), None);
        assert!(!claim.validate_current());
        drop(claim);
        assert_eq!(lifecycle.finish_drain(), Some(7));
        assert_eq!(lifecycle.finish_drain(), None);
        assert!(lifecycle.activate(8));
        assert_eq!(lifecycle.epoch(), 8);
    }

    #[test]
    fn retired_epoch_speculation_cannot_block_a_newer_activation() {
        let lifecycle = TransportLifecycle::detached();
        assert!(lifecycle.activate(7));
        lifecycle.request_drain();
        assert_eq!(lifecycle.finish_drain(), Some(7));

        // A delayed reader saw Active(7) before the drain and has performed
        // its tentative increment but not yet rechecked the state word.
        // ORDERING: emulate the SeqCst increment in try_claim.
        lifecycle.in_flight.fetch_add(1, Ordering::SeqCst);
        assert!(lifecycle.is_revoked());
        assert!(!lifecycle.activate(7), "same-epoch reactivation still waits");
        assert!(lifecycle.activate(8), "speculation cannot use the new epoch");
        assert!(lifecycle.try_claim(7).is_none());
        lifecycle.release_claim();
        assert!(lifecycle.try_claim(8).is_some());
    }

    #[test]
    fn drain_during_activation_cannot_be_overwritten_by_commit() {
        let lifecycle = TransportLifecycle::detached();
        let activation = lifecycle.activate_begin(11).expect("activation token");
        lifecycle.request_drain();
        assert!(!activation.commit());
        assert_eq!(lifecycle.finish_drain(), Some(11));
        assert_eq!(lifecycle.finish_drain(), None);
        assert!(lifecycle.activate(12));
    }
}
