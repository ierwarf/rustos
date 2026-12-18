//! Per-mount ready snapshot and its subscriber table.
//!
//! - **Owner:** vfsd's volume watcher publishes; the receive owner only enrols
//!   subscribers and reads the snapshot. Both go through one short spin lock
//!   that is never held across a syscall.
//! - **Boundary:** the snapshot is vfsd's verdict about *its own mounts*: a
//!   mount is ready only for the exact mount generation and storaged generation
//!   it was validated against. A subscriber's notification carries no data.
//! - **Lifecycle:** `publish` bumps the epoch only when the verdict changes;
//!   the watcher then collects targets (`take_targets`) after the publish and
//!   notifies them with no lock held. `enrol` registers and samples under the
//!   same lock, so a publish either precedes the sample (visible in it) or
//!   follows the registration (and notifies it): the wake cannot be lost.
//! - **Failure:** a refused notification forgets that subscriber; its next
//!   audit re-enrols. A full table refuses with `ENOSPC` rather than evicting
//!   a live consumer.

use alloc::vec::Vec;

use rustos_user_abi::syscall::{VFS_MOUNT_READY_DATA, VFS_MOUNT_READY_ROOT};

use crate::mount_table::DataMountStatus;

/// Subscribers: uiserver's two watches and runtimed's, with headroom.
pub const MAX_SUBSCRIBERS: usize = 8;

const ENOSPC: i32 = 28;

/// One published verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Published {
    pub epoch: u64,
    pub flags: u64,
    pub mount_generation: u64,
}

/// What a mount-ready verdict needs to know, taken under the storage owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountEvidence {
    /// Storaged's currently proven generation (0 = unproven or revoked).
    pub storaged_generation: u64,
    /// The storaged generation the mounted volume was admitted against
    /// (0 = nothing mounted from the volume).
    pub mounted_epoch: u64,
    pub root_mounted: bool,
    pub data: DataMountStatus,
}

/// The ready bits for `evidence`. A mount is never ready unless it was admitted
/// against exactly the generation storaged currently proves, so a mount that
/// outlived a replacement cannot be declared ready.
pub fn ready_flags(evidence: MountEvidence) -> u64 {
    if evidence.storaged_generation == 0
        || evidence.mounted_epoch != evidence.storaged_generation
        || !evidence.root_mounted
    {
        return 0;
    }
    let mut flags = VFS_MOUNT_READY_ROOT;
    if evidence.data == DataMountStatus::Mounted {
        flags |= VFS_MOUNT_READY_DATA;
    }
    flags
}

/// Decision for a storaged proof observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    /// Same availability sequence as already reconciled: a coalesced or
    /// duplicate wake.
    Unchanged,
    /// The provider changed (new generation, revoke, or same-generation
    /// recovery): drop every volume-backed mount, then mount `generation`
    /// (zero = leave unmounted). `first` is the baseline observation of this
    /// vfsd incarnation: a mount already admitted against `generation` has no
    /// older proof to be stale against and may be adopted.
    Reconcile { generation: u64, first: bool },
}

/// Tracks the last storaged availability sequence vfsd reconciled against.
#[derive(Debug, Default)]
pub struct Reconciler {
    seen_sequence: Option<u64>,
    baselined: bool,
}

impl Reconciler {
    pub const fn new() -> Self {
        Self { seen_sequence: None, baselined: false }
    }

    /// Compare the sequence, not the generation: a revoke followed by a
    /// same-generation republish is visible only as a sequence change, and it
    /// must still drop the old mount (the media barrier ran again).
    pub fn observe(&mut self, generation: u64, sequence: u64) -> Observation {
        if self.seen_sequence == Some(sequence) {
            return Observation::Unchanged;
        }
        let first = !self.baselined;
        self.baselined = true;
        self.seen_sequence = Some(sequence);
        Observation::Reconcile { generation, first }
    }

    /// A failed reconcile must be retried by the next observation even if the
    /// sequence has not moved (for example the mount lost a race with a revoke).
    pub fn forget(&mut self) {
        self.seen_sequence = None;
    }
}

/// The receive owner resolves this from the kernel-attested service owner,
/// never from a wire-supplied role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchOwner {
    UiServer,
    SessionRuntime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Subscriber {
    owner: WatchOwner,
    pid: u64,
    endpoint: u64,
}

pub struct Board {
    published: Published,
    subscribers: [Option<Subscriber>; MAX_SUBSCRIBERS],
    /// Epoch last handed to `take_targets`.
    fanned_out_epoch: u64,
}

impl Board {
    pub const fn new() -> Self {
        Self {
            published: Published { epoch: 1, flags: 0, mount_generation: 1 },
            subscribers: [None; MAX_SUBSCRIBERS],
            fanned_out_epoch: 1,
        }
    }

    pub fn snapshot(&self) -> Published {
        self.published
    }

    /// Publish a verdict. Returns whether it changed (and the epoch advanced).
    pub fn publish(&mut self, flags: u64, mount_generation: u64) -> bool {
        if self.published.flags == flags && self.published.mount_generation == mount_generation {
            return false;
        }
        self.published = Published {
            epoch: self.published.epoch.wrapping_add(1).max(1),
            flags,
            mount_generation,
        };
        true
    }

    /// Register and sample under one lock. Only an exact current role owner
    /// from the single receiving thread may enrol; it supersedes subscribers
    /// for earlier PIDs of that role even if the mount verdict has not changed.
    /// Two endpoints of the same process remain independent subscriptions.
    pub fn enrol(&mut self, owner: WatchOwner, pid: u64, endpoint: u64) -> Result<Published, i32> {
        let wanted = Subscriber { owner, pid, endpoint };
        for slot in &mut self.subscribers {
            if slot.is_some_and(|s| s.owner == owner && s.pid != pid) {
                *slot = None;
            }
        }
        if self.subscribers.iter().flatten().any(|s| *s == wanted) {
            return Ok(self.published);
        }
        let slot = self.subscribers.iter_mut().find(|slot| slot.is_none()).ok_or(ENOSPC)?;
        *slot = Some(wanted);
        Ok(self.published)
    }

    /// The endpoints to notify for a newly published epoch, once. Empty when
    /// nothing changed since the last call.
    pub fn take_targets(&mut self) -> Vec<u64> {
        if self.fanned_out_epoch == self.published.epoch {
            return Vec::new();
        }
        self.fanned_out_epoch = self.published.epoch;
        self.subscribers.iter().flatten().map(|s| s.endpoint).collect()
    }

    pub fn forget(&mut self, endpoint: u64) {
        for slot in &mut self.subscribers {
            if slot.is_some_and(|s| s.endpoint == endpoint) {
                *slot = None;
            }
        }
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers.iter().flatten().count()
    }
}

impl Default for Board {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(storaged: u64, mounted: u64) -> MountEvidence {
        MountEvidence {
            storaged_generation: storaged,
            mounted_epoch: mounted,
            root_mounted: mounted != 0,
            data: DataMountStatus::NotConfigured,
        }
    }

    #[test]
    fn an_old_mount_is_never_ready_across_a_replacement() {
        assert_eq!(ready_flags(evidence(5, 5)), VFS_MOUNT_READY_ROOT);
        assert_eq!(ready_flags(evidence(6, 5)), 0, "mounted against the previous provider");
        assert_eq!(ready_flags(evidence(0, 5)), 0, "revoked provider");
        assert_eq!(ready_flags(evidence(5, 0)), 0, "nothing mounted");
        let mut with_data = evidence(5, 5);
        with_data.data = DataMountStatus::Mounted;
        assert_eq!(ready_flags(with_data), VFS_MOUNT_READY_ROOT | VFS_MOUNT_READY_DATA);
        with_data.data = DataMountStatus::Unavailable(5);
        assert_eq!(ready_flags(with_data), VFS_MOUNT_READY_ROOT, "an unavailable /data never blocks /");
    }

    #[test]
    fn reconciler_coalesces_duplicates_and_sees_same_generation_recovery() {
        let mut r = Reconciler::new();
        assert_eq!(r.observe(7, 1), Observation::Reconcile { generation: 7, first: true });
        assert_eq!(r.observe(7, 1), Observation::Unchanged, "duplicate wake");
        // revoke + republish of the same generation coalesced into one observation
        assert_eq!(r.observe(7, 3), Observation::Reconcile { generation: 7, first: false });
        assert_eq!(r.observe(0, 4), Observation::Reconcile { generation: 0, first: false });
        r.forget();
        assert_eq!(
            r.observe(0, 4),
            Observation::Reconcile { generation: 0, first: false },
            "a failed reconcile is retried and is not a new baseline"
        );
    }

    #[test]
    fn publish_advances_the_epoch_only_on_a_changed_verdict() {
        let mut board = Board::new();
        let start = board.snapshot().epoch;
        assert!(!board.publish(0, 1), "same verdict is quiet");
        assert!(board.publish(VFS_MOUNT_READY_ROOT, 2));
        assert_eq!(board.snapshot().epoch, start + 1);
        assert!(board.publish(0, 3), "a replacement is a new verdict even with equal flags history");
        assert_eq!(board.snapshot().epoch, start + 2);
    }

    #[test]
    fn enrolment_samples_the_verdict_it_registered_against() {
        let mut board = Board::new();
        board.publish(VFS_MOUNT_READY_ROOT, 2);
        let seen = board.enrol(WatchOwner::UiServer, 10, 100).unwrap();
        assert_eq!(seen, board.snapshot());
        // Registered before the next publish: it is a target of that publish.
        board.publish(0, 3);
        assert_eq!(board.take_targets(), [100]);
        assert!(board.take_targets().is_empty(), "one fan-out per epoch");
    }

    #[test]
    fn a_late_enrolment_after_publish_sees_the_new_epoch_without_a_wake() {
        let mut board = Board::new();
        board.publish(VFS_MOUNT_READY_ROOT, 2);
        assert_eq!(board.take_targets(), Vec::<u64>::new(), "nobody enrolled");
        let sample = board.enrol(WatchOwner::UiServer, 10, 100).unwrap();
        assert_eq!(sample.flags, VFS_MOUNT_READY_ROOT);
        assert!(board.take_targets().is_empty());
    }

    #[test]
    fn same_pair_is_idempotent_distinct_endpoints_coexist_and_a_full_table_refuses() {
        let mut board = Board::new();
        board.enrol(WatchOwner::UiServer, 10, 100).unwrap();
        board.enrol(WatchOwner::UiServer, 10, 100).unwrap();
        board.enrol(WatchOwner::UiServer, 10, 101).unwrap();
        assert_eq!(board.subscriber_count(), 2);
        for endpoint in 0..(MAX_SUBSCRIBERS as u64 - 2) {
            board.enrol(WatchOwner::SessionRuntime, 11, 200 + endpoint).unwrap();
        }
        assert_eq!(board.enrol(WatchOwner::UiServer, 10, 300), Err(ENOSPC));
        board.forget(100);
        assert!(board.enrol(WatchOwner::UiServer, 10, 300).is_ok(), "a forgotten (dead) subscriber frees its slot");
    }
    #[test]
    fn restarted_owner_recovers_slots_without_a_mount_transition() {
        let mut board = Board::new();
        board.enrol(WatchOwner::SessionRuntime, 9, 900).unwrap();
        let epoch = board.snapshot().epoch;
        for pid in 20..(20 + MAX_SUBSCRIBERS as u64 * 3) {
            for endpoint in [pid * 2, pid * 2 + 1] {
                assert_eq!(board.enrol(WatchOwner::UiServer, pid, endpoint).unwrap().epoch, epoch);
            }
            assert_eq!(board.subscriber_count(), 3);
        }
        let last = 20 + MAX_SUBSCRIBERS as u64 * 3 - 1;
        assert!(board.publish(VFS_MOUNT_READY_ROOT, 2));
        let mut targets = board.take_targets();
        targets.sort_unstable();
        assert_eq!(targets, [last * 2, last * 2 + 1, 900]);
    }

}
