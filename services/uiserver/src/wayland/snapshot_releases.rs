//! UI-thread releases deferred while an uninterruptible snapshot is running.
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct SnapshotReleases<T> {
    deferred: HashMap<u64, T>,
    ready: Vec<T>,
}

impl<T> SnapshotReleases<T> {
    pub(super) fn new() -> Self {
        Self { deferred: HashMap::new(), ready: Vec::new() }
    }

    /// Called under the same service lock as cancellation.
    pub(super) fn cancel(&mut self, id: u64, running: bool, release: Option<T>) -> Option<T> {
        if running {
            if let Some(release) = release { self.deferred.insert(id, release); }
            None
        } else {
            release
        }
    }

    /// Called under the same service lock after the read has returned.
    pub(super) fn finished(&mut self, id: u64) -> bool {
        if let Some(release) = self.deferred.remove(&id) {
            self.ready.push(release);
            true
        } else {
            false
        }
    }

    pub(super) fn take(&mut self) -> Vec<T> { std::mem::take(&mut self.ready) }
    pub(super) fn has_ready(&self) -> bool { !self.ready.is_empty() }
}
