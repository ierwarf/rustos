//! Serialized cancellation and worker-return custody of client buffers.
use std::hash::Hash;
use std::time::Duration;

use super::snapshot_queue::{FairQueue, Finish, JobId};
use super::snapshot_releases::SnapshotReleases;

/// Caller holds the service lock across the queue and release transitions.
pub(super) fn cancel<K: Clone + Eq + Hash, P, R>(
    queue: &mut FairQueue<K, P>, releases: &mut SnapshotReleases<R>, id: JobId, release: Option<R>,
) -> Option<R> {
    let running = queue.cancel(id);
    releases.cancel(id, running, release)
}

/// Called only after the blocking read returns, under the same service lock.
pub(super) fn finish<K: Clone + Eq + Hash, P, R>(
    queue: &mut FairQueue<K, P>, releases: &mut SnapshotReleases<R>, id: JobId, now: Duration,
) -> (Finish, bool) {
    let result = queue.finish(id, now);
    let release_ready = releases.finished(id);
    (result, release_ready)
}
