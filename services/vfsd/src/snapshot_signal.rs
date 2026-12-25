//! Admission and wake state of the bounded executable-snapshot worker pool.
//!
//! - **Owner:** `snapshot_worker.rs` owns the slots and the worker threads;
//!   this module owns only the two atomic state machines, so they run on the
//!   host and under the Kani/loom/shuttle ring-proof lane
//!   (`formal/ring-proofs.toml`) unmodified.
//! - **Concurrency:** one receiver reserves and publishes, one worker claims
//!   and returns; the signal word is a hint, never job ownership.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

const SNAPSHOT_ADMISSION_IDLE: u8 = 0;
const SNAPSHOT_ADMISSION_WRITING: u8 = 1;
const SNAPSHOT_ADMISSION_READY: u8 = 2;
const SNAPSHOT_ADMISSION_BUSY: u8 = 3;

/// One bounded executable-snapshot handoff from the endpoint receiver to the
/// bulk worker. The atomic state is the slot's publication authority: the
/// receiver reserves before writing and publishes with Release; the sole
/// worker claims with Acquire before reading and returns the slot only after
/// its terminal reply attempt.
pub struct SnapshotWorkerAdmission(AtomicU8);

impl SnapshotWorkerAdmission {
    pub const fn new() -> Self {
        Self(AtomicU8::new(SNAPSHOT_ADMISSION_IDLE))
    }

    pub fn try_reserve(&self) -> bool {
        self.0
            .compare_exchange(
                SNAPSHOT_ADMISSION_IDLE,
                SNAPSHOT_ADMISSION_WRITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn publish_ready(&self) {
        let transitioned = self
            .0
            .compare_exchange(
                SNAPSHOT_ADMISSION_WRITING,
                SNAPSHOT_ADMISSION_READY,
                Ordering::Release,
                Ordering::Acquire,
            )
            .is_ok();
        debug_assert!(transitioned, "snapshot admission published without reservation");
    }

    pub fn try_claim(&self) -> bool {
        self.0
            .compare_exchange(
                SNAPSHOT_ADMISSION_READY,
                SNAPSHOT_ADMISSION_BUSY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn release(&self) {
        let transitioned = self
            .0
            .compare_exchange(
                SNAPSHOT_ADMISSION_BUSY,
                SNAPSHOT_ADMISSION_IDLE,
                Ordering::Release,
                Ordering::Acquire,
            )
            .is_ok();
        debug_assert!(transitioned, "snapshot admission released without worker ownership");
    }
}

impl Default for SnapshotWorkerAdmission {
    fn default() -> Self {
        Self::new()
    }
}

/// Notification hint for the bounded snapshot pool, not job ownership. Workers
/// sample before scanning READY slots, then compare-and-park on that sample.
/// The futex backend must retain a bounded timeout: the epoch may wrap or a
/// wake may be refused, and neither may strand an already admitted request.
pub struct SnapshotWorkerSignal(AtomicU32);

impl SnapshotWorkerSignal {
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Call only after the job's READY publication, then wake the pool on the
    /// returned stable word. Release pairs with a worker's Acquire observation.
    pub fn publish(&self) -> &AtomicU32 {
        self.0.fetch_add(1, Ordering::Release);
        &self.0
    }

    /// The observation precedes the scan. A publication between an empty scan
    /// and the backend's atomic compare-and-park must therefore refuse sleep.
    pub fn claim_or_wait<T>(
        &self,
        claim: impl FnOnce() -> Option<T>,
        wait: impl FnOnce(&AtomicU32, u32),
    ) -> Option<T> {
        let observed = self.0.load(Ordering::Acquire);
        let job = claim();
        if job.is_none() {
            wait(&self.0, observed);
        }
        job
    }
}

impl Default for SnapshotWorkerSignal {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_signal_ready_job_never_parks_or_changes_admission_ownership() {
        let admission = SnapshotWorkerAdmission::new();
        let signal = SnapshotWorkerSignal::new();
        assert!(admission.try_reserve());
        admission.publish_ready();
        signal.publish();
        assert_eq!(
            signal.claim_or_wait(
                || admission.try_claim().then_some(7),
                |_, _| panic!("ready job parked"),
            ),
            Some(7),
        );
        assert!(!admission.try_reserve());
        admission.release();
        assert!(admission.try_reserve());
    }

    #[test]
    fn snapshot_signal_publication_after_empty_scan_refuses_stale_wait() {
        let admission = SnapshotWorkerAdmission::new();
        let signal = SnapshotWorkerSignal::new();
        let job = signal.claim_or_wait(
            || {
                assert!(!admission.try_claim());
                assert!(admission.try_reserve());
                admission.publish_ready();
                signal.publish();
                None::<usize>
            },
            |word, expected| {
                // The kernel FUTEX_WAIT compare rejects this stale sample.
                assert_ne!(word.load(core::sync::atomic::Ordering::Acquire), expected);
            },
        );
        assert_eq!(job, None);
        assert_eq!(
            signal.claim_or_wait(
                || admission.try_claim().then_some(0),
                |_, _| panic!("publication lost"),
            ),
            Some(0),
        );
        admission.release();
    }

    #[test]
    fn snapshot_signal_empty_scan_can_park_and_wrapping_notification_changes_sample() {
        let signal = SnapshotWorkerSignal(AtomicU32::new(u32::MAX));
        assert_eq!(
            signal.claim_or_wait(
                || None::<usize>,
                |word, expected| {
                    assert_eq!(expected, u32::MAX);
                    assert_eq!(word.load(core::sync::atomic::Ordering::Acquire), expected);
                    signal.publish();
                    assert_eq!(word.load(core::sync::atomic::Ordering::Acquire), 0);
                    assert_ne!(word.load(core::sync::atomic::Ordering::Acquire), expected);
                },
            ),
            None,
        );
    }

    #[test]
    fn snapshot_worker_admission_is_single_slot_and_exact_owner() {
        let admission = SnapshotWorkerAdmission::new();
        assert!(admission.try_reserve());
        assert!(!admission.try_reserve());
        assert!(!admission.try_claim());
        admission.publish_ready();
        assert!(admission.try_claim());
        assert!(!admission.try_claim());
        admission.release();
        assert!(admission.try_reserve());
    }

    #[test]
    fn snapshot_worker_admissions_are_independent_slots() {
        // A pool is only a pool if one worker's job cannot occupy another's
        // slot. Reserving one admission must leave the other claimable.
        let pool = [
            SnapshotWorkerAdmission::new(),
            SnapshotWorkerAdmission::new(),
        ];
        assert!(pool[0].try_reserve());
        assert!(pool[1].try_reserve());
        pool[0].publish_ready();
        // Only the published slot may be claimed; the other is still WRITING.
        assert!(pool[0].try_claim());
        assert!(!pool[1].try_claim());
        pool[1].publish_ready();
        assert!(pool[1].try_claim());
        pool[0].release();
        assert!(pool[0].try_reserve());
        assert!(!pool[1].try_reserve());
    }
}
