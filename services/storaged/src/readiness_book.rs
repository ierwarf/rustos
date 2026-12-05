//! Serialized readiness proof and subscriber state owned by storaged.

/// The state a subscriber reconciles against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Proof {
    /// Proven generation, or zero while unproven or revoked.
    pub(crate) generation: u64,
    /// Advances on every publish and every revoke of a proven generation.
    pub(crate) sequence: u64,
}

#[derive(Debug)]
pub(crate) struct Book {
    pub(crate) proof: Proof,
    pub(crate) subscriber: Option<u64>,
}

impl Book {
    pub(crate) const fn new() -> Self {
        Self { proof: Proof { generation: 0, sequence: 0 }, subscriber: None }
    }

    /// Record a newly proven generation. Returns the endpoint to notify once
    /// the caller has dropped the book lock.
    pub(crate) fn publish(&mut self, generation: u64) -> Option<u64> {
        debug_assert_ne!(generation, 0, "zero means unproven; use revoke");
        self.proof.generation = generation;
        self.proof.sequence = self.proof.sequence.wrapping_add(1);
        self.subscriber
    }

    /// Remove the proof. A repeated revoke of an already unproven state is
    /// quiet, so a failing supervisor loop does not become a notify storm.
    pub(crate) fn revoke(&mut self) -> Option<u64> {
        if self.proof.generation == 0 {
            return None;
        }
        self.proof.generation = 0;
        self.proof.sequence = self.proof.sequence.wrapping_add(1);
        self.subscriber
    }

    /// Enrol (or re-enrol) the subscriber and return the proof sampled under the
    /// same lock as the enrolment: a transition either precedes it, so the
    /// returned proof shows it, or follows it and notifies the new endpoint.
    pub(crate) fn enrol(&mut self, endpoint: u64) -> Proof {
        self.subscriber = Some(endpoint);
        self.proof
    }

    pub(crate) fn drop_subscriber(&mut self, endpoint: u64) {
        if self.subscriber == Some(endpoint) {
            self.subscriber = None;
        }
    }
}
