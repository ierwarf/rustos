//! Versioned inputd readiness. Serialized by the service endpoint registry:
//! neither a stale owner nor a stale local revision can publish to a successor.

#[derive(Clone, Copy, Debug)]
pub(super) struct InputLevel {
    pub(super) ready: bool,
    pub(super) revision: u64,
    local: u64,
}

pub(super) struct InputReadiness {
    epoch: u64,
    revision: u64,
    levels: [InputLevel; 2],
}

impl InputReadiness {
    pub(super) const fn new() -> Self {
        Self {
            epoch: 0,
            revision: 0,
            levels: [InputLevel { ready: false, revision: 0, local: 0 }; 2],
        }
    }

    pub(super) fn activate(&mut self, epoch: u64) {
        assert!(epoch > self.epoch);
        self.epoch = epoch;
        let revision = self.next_revision();
        self.levels = [InputLevel { ready: false, revision, local: 0 }; 2];
    }

    pub(super) fn level(&self, epoch: u64, index: usize) -> Option<InputLevel> {
        if epoch == 0 || epoch != self.epoch {
            return None;
        }
        self.levels.get(index).copied()
    }

    pub(super) fn publish(&mut self, epoch: u64, index: usize, local: u64, ready: bool) -> Option<u64> {
        if local <= self.level(epoch, index)?.local {
            return None;
        }
        let revision = self.next_revision();
        self.levels[index] = InputLevel { ready, revision, local };
        Some(revision)
    }

    fn next_revision(&mut self) -> u64 {
        self.revision = self.revision.checked_add(1).expect("input readiness revision exhausted");
        self.revision
    }
}
