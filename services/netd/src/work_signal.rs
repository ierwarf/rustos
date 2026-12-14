//! Publication of stack work to the single netd packet owner.
//!
//! A turn snapshots before inspecting sockets; a later sequence must not be
//! counted as handled. Remote publishers post an IPC notification after the
//! sequence update, so a publish in the owner check/enrol race is not lost.

use core::sync::atomic::{AtomicU64, Ordering};

/// Revision paired with socket readiness under the state lock. A deferred
/// poll snapshots it before checking readiness and rechecks after installing
/// its reply capability, closing the producer-before-enrolment race.
pub(crate) struct ReadinessRevision(AtomicU64);

impl ReadinessRevision {
    pub(crate) const fn new() -> Self { Self(AtomicU64::new(1)) }

    pub(crate) fn snapshot(&self) -> u64 {
        // ORDERING: observe a state publication before validating enrolment.
        self.0.load(Ordering::Acquire)
    }

    /// Called after reserving the slot and installing reply custody. A load
    /// is insufficient: the commit's empty fast path could then miss the
    /// reservation while the enroller misses the commit. This zero-delta
    /// RMW and `advance` share one modification order. If the enrolment is
    /// first, the commit acquires the reservation; otherwise enrolment sees
    /// the changed revision and explicitly requests a pass.
    pub(crate) fn after_local_poll_enrolment(&self) -> u64 {
        self.0.fetch_add(0, Ordering::AcqRel)
    }

    pub(crate) fn advance(&self) -> Option<u64> {
        // ORDERING: reserve a unique, non-wrapping published generation.
        self.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| old.checked_add(1))
            .ok().map(|old| old + 1)
    }
}

pub(crate) struct StackWorkSignal {
    sequence: AtomicU64,
    endpoint: AtomicU64,
}

impl StackWorkSignal {
    pub(crate) const fn new() -> Self {
        Self { sequence: AtomicU64::new(0), endpoint: AtomicU64::new(0) }
    }

    pub(crate) fn bind(&self, endpoint: u64) {
        // ORDERING: publish the endpoint after the sole owner enrolls itself.
        self.endpoint.store(endpoint, Ordering::Release);
    }

    pub(crate) fn snapshot(&self) -> u64 {
        // ORDERING: readers that see the sequence also see preceding work.
        self.sequence.load(Ordering::Acquire)
    }

    pub(crate) fn publish(&self, is_owner: bool, notify: impl FnOnce(u64)) {
        // ORDERING: publish before notifying the registered receiver; a
        // sender racing initial bind is covered by the initial forced turn.
        self.sequence.fetch_add(1, Ordering::AcqRel);
        if !is_owner {
            let endpoint = self.endpoint.load(Ordering::Acquire);
            if endpoint != 0 {
                notify(endpoint);
            }
        }
    }
}
