//! Authenticated DVM readiness subscription for vfsd.
//!
//! - **Owner:** storaged's readiness supervisor is the only writer; the receive
//!   threads only enrol the (single, vfsd-owned) subscriber.
//! - **Boundary:** a notification carries no data and no authority. The
//!   subscriber re-reads `(generation, sequence)` through the same
//!   authenticated storaged endpoint (`COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH`).
//! - **Lifecycle:** `publish`/`revoke` change the proof state under the book
//!   lock, drop the lock, and only then notify the enrolled endpoint. The
//!   sequence advances on every real transition, so a revoke followed by a
//!   same-generation republish stays visible to a subscriber that only
//!   observed the end state.
//! - **Failure:** a refused notification drops the enrolment; vfsd re-enrols on
//!   its audit deadline and its next call re-reads the sequence.

use std::sync::Mutex;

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
    proof: Proof,
    subscriber: Option<u64>,
}

impl Book {
    pub(crate) const fn new() -> Self {
        Self { proof: Proof { generation: 0, sequence: 0 }, subscriber: None }
    }

    /// Record a newly proven generation. Returns the endpoint to notify once
    /// the caller has dropped the book lock.
    fn publish(&mut self, generation: u64) -> Option<u64> {
        debug_assert_ne!(generation, 0, "zero means unproven; use revoke");
        self.proof.generation = generation;
        self.proof.sequence = self.proof.sequence.wrapping_add(1);
        self.subscriber
    }

    /// Remove the proof. A repeated revoke of an already unproven state is
    /// quiet, so a failing supervisor loop does not become a notify storm.
    fn revoke(&mut self) -> Option<u64> {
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
    fn enrol(&mut self, endpoint: u64) -> Proof {
        self.subscriber = Some(endpoint);
        self.proof
    }

    fn drop_subscriber(&mut self, endpoint: u64) {
        if self.subscriber == Some(endpoint) {
            self.subscriber = None;
        }
    }
}

static BOOK: Mutex<Book> = Mutex::new(Book::new());

fn lock() -> std::sync::MutexGuard<'static, Book> {
    BOOK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn notify_outside_lock(target: Option<u64>, notify: impl FnOnce(u64) -> i64) {
    if let Some(endpoint) = target {
        if notify(endpoint) < 0 {
            lock().drop_subscriber(endpoint);
        }
    }
}

/// Hook: the supervisor proved `generation` (media barrier done, state stored).
pub(crate) fn publish_proven_generation(generation: u64) {
    publish_with(generation, rustos_svc_runtime::ipc::notify_endpoint);
}

/// Hook: the proof was removed (revoke, fault, detach or successor pending).
pub(crate) fn revoke_proven_generation() {
    revoke_with(rustos_svc_runtime::ipc::notify_endpoint);
}

/// Enrol vfsd's notify endpoint; the caller already authenticated the sender.
pub(crate) fn enrol(endpoint: u64) -> Proof {
    lock().enrol(endpoint)
}

fn publish_with(generation: u64, notify: impl FnOnce(u64) -> i64) {
    let target = lock().publish(generation);
    notify_outside_lock(target, notify);
}

fn revoke_with(notify: impl FnOnce(u64) -> i64) {
    let target = lock().revoke();
    notify_outside_lock(target, notify);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrolment_returns_the_current_proof_and_replaces_the_old_subscriber() {
        let mut book = Book::new();
        assert_eq!(book.publish(7), None, "no subscriber yet");
        assert_eq!(book.enrol(100), Proof { generation: 7, sequence: 1 });
        assert_eq!(book.publish(8), Some(100));
        // A restarted vfsd replaces the dead one; the old endpoint gets nothing.
        assert_eq!(book.enrol(200), Proof { generation: 8, sequence: 2 });
        assert_eq!(book.revoke(), Some(200));
    }

    #[test]
    fn same_generation_recovery_advances_the_sequence() {
        let mut book = Book::new();
        book.enrol(5);
        assert_eq!(book.publish(3), Some(5));
        let before = book.enrol(5);
        assert_eq!(book.revoke(), Some(5));
        assert_eq!(book.publish(3), Some(5));
        let after = book.enrol(5);
        assert_eq!(before.generation, after.generation);
        assert_ne!(before.sequence, after.sequence, "coalesced revoke+republish must be visible");
    }

    #[test]
    fn repeated_revoke_is_quiet() {
        let mut book = Book::new();
        book.enrol(5);
        assert_eq!(book.revoke(), None, "never proven");
        book.publish(2);
        assert_eq!(book.revoke(), Some(5));
        assert_eq!(book.revoke(), None, "already revoked");
        assert_eq!(book.enrol(5).sequence, 2);
    }

    #[test]
    fn refused_notification_drops_only_that_enrolment() {
        let mut book = Book::new();
        book.enrol(5);
        book.drop_subscriber(6);
        assert!(book.subscriber.is_some(), "a different endpoint is not dropped");
        book.drop_subscriber(5);
        assert!(book.subscriber.is_none());
    }

    #[test]
    fn hooks_signal_after_the_lock_is_released() {
        // The notify closure re-takes the book lock, which would deadlock if the
        // hook still held it, and observes the already-published proof.
        enrol(9);
        let mut seen = None;
        publish_with(41, |endpoint| {
            seen = Some((endpoint, lock().proof));
            0
        });
        let (endpoint, proof) = seen.expect("subscriber was notified");
        assert_eq!(endpoint, 9);
        assert_eq!(proof.generation, 41, "state is published before the signal");
        let mut revoked = false;
        revoke_with(|_| {
            revoked = lock().proof.generation == 0;
            -1
        });
        assert!(revoked);
        assert!(lock().subscriber.is_none(), "a refused notify drops the enrolment");
    }
}
