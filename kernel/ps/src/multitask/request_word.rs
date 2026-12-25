//! Durable reschedule-request word of one CPU: pending edge plus request sequence.
//!
//! - **Owner:** `reschedule_observation.rs` owns one word per CPU; this file owns
//!   the publish/claim protocol on it.
//! - **Boundary:** the word is an observation of "a reschedule was requested";
//!   it never grants dispatch authority.
//! - **Concurrency:** bit 0 is the pending edge and bits 1..63 are the monotonic
//!   request sequence, both changed only by AcqRel CAS on this one word. A claim
//!   therefore returns exactly the sequence its pending edge represents: a
//!   publisher that lost the race against the claim observes pending=0 and
//!   creates a new edge, one that won is included in the claimed sequence. The
//!   old `load(goal) -> clear(bit)` lost-generation window cannot be reproduced.
//! - **Failure:** sequence exhaustion panics (2^63 requests per CPU).
//! - **Evidence:** the `ps-request-word-*` proofs in `formal/ring-proofs.d/ps.tsv`.
use core::sync::atomic::{AtomicU64, Ordering};

pub(super) const PENDING_BIT: u64 = 1;
pub(super) const MAX_REQUEST_SEQUENCE: u64 = u64::MAX >> 1;

pub(super) const fn request_sequence(word: u64) -> u64 {
    word >> 1
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RequestPublication {
    pub(super) sequence: u64,
    pub(super) newly_pending: bool,
}

pub(super) struct RequestWord(AtomicU64);

impl RequestWord {
    pub(super) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(super) fn load(&self) -> u64 {
        // ORDERING: Acquire observes the publisher's AcqRel CAS.
        self.0.load(Ordering::Acquire)
    }

    pub(super) fn sequence(&self) -> u64 {
        request_sequence(self.load())
    }

    pub(super) fn pending(&self) -> bool {
        self.load() & PENDING_BIT != 0
    }

    /// Bumps the sequence and sets the pending edge.
    pub(super) fn publish(&self) -> RequestPublication {
        let mut current = self.load();
        loop {
            let Some(sequence) = request_sequence(current)
                .checked_add(1)
                .filter(|sequence| *sequence <= MAX_REQUEST_SEQUENCE)
            else {
                panic!("multitask::request_word: reschedule request sequence exhausted (current={current:#x})");
            };
            let next = (sequence << 1) | PENDING_BIT;
            // ORDERING: AcqRel orders this request after every earlier word
            // change and publishes it to the claimant.
            match self
                .0
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return RequestPublication {
                        sequence,
                        newly_pending: current & PENDING_BIT == 0,
                    };
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Claims the exact sequence represented by the pending edge.
    pub(super) fn claim(&self) -> Option<u64> {
        let mut current = self.load();
        loop {
            if current & PENDING_BIT == 0 {
                return None;
            }
            let claimed = current & !PENDING_BIT;
            // ORDERING: AcqRel makes every publisher included in the claimed
            // sequence visible to the claimant and orders later publishers after.
            match self.0.compare_exchange_weak(
                current,
                claimed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(request_sequence(current)),
                Err(observed) => current = observed,
            }
        }
    }
}
