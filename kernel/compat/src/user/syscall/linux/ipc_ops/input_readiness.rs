//! Versioned inputd readiness. Serialized by the service endpoint registry:
//! neither a stale owner nor a stale local revision can publish to a successor.

#[derive(Clone, Copy, Debug)]
pub(in crate::user::syscall::linux) struct InputLevel {
    pub(in crate::user::syscall::linux) ready: bool,
    pub(in crate::user::syscall::linux) revision: u64,
    local: u64,
}

pub(in crate::user::syscall::linux) struct InputReadiness {
    epoch: u64,
    revision: u64,
    levels: [InputLevel; 2],
}

impl InputReadiness {
    pub(in crate::user::syscall::linux) const fn new() -> Self {
        Self {
            epoch: 0,
            revision: 0,
            levels: [InputLevel { ready: false, revision: 0, local: 0 }; 2],
        }
    }

    pub(in crate::user::syscall::linux) fn activate(&mut self, epoch: u64) {
        assert!(epoch > self.epoch);
        let Some(revision) = self.next_revision() else {
            // Revision exhausted: invalidate the active epoch so every
            // subsequent level() and publish() fails closed instead of wrapping.
            self.epoch = 0;
            return;
        };
        self.epoch = epoch;
        self.levels = [InputLevel { ready: false, revision, local: 0 }; 2];
    }

    pub(in crate::user::syscall::linux) fn level(&self, epoch: u64, index: usize) -> Option<InputLevel> {
        if epoch == 0 || epoch != self.epoch {
            return None;
        }
        self.levels.get(index).copied()
    }

    pub(in crate::user::syscall::linux) fn publish(&mut self, epoch: u64, index: usize, local: u64, ready: bool) -> Option<u64> {
        if local <= self.level(epoch, index)?.local {
            return None;
        }
        let revision = self.next_revision()?;
        self.levels[index] = InputLevel { ready, revision, local };
        Some(revision)
    }

    fn next_revision(&mut self) -> Option<u64> {
        let next = self.revision.checked_add(1)?;
        self.revision = next;
        Some(next)
    }
}
