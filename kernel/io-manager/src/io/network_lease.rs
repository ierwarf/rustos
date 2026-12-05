//! Exact transport-generation lease transitions; callers serialize access.
#[derive(Clone, Copy)]
pub(super) struct TransportLease {
    pub(super) epoch: u32,
    pub(super) revision: u64,
}

impl TransportLease {
    pub(super) const fn inactive() -> Self {
        Self { epoch: 0, revision: 0 }
    }

    pub(super) fn activate(&mut self, epoch: u32) -> bool {
        if epoch == 0 {
            return false;
        }
        if self.epoch != epoch {
            self.epoch = epoch;
            self.revision = self.revision.wrapping_add(1);
        }
        true
    }

    pub(super) fn clear(&mut self) {
        if self.is_active() {
            self.epoch = 0;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub(super) fn revoke_exact(&mut self, epoch: u32) -> bool {
        if epoch == 0 || self.epoch != epoch {
            return false;
        }
        self.clear();
        true
    }

    pub(super) const fn is_active(self) -> bool {
        self.epoch != 0
    }
}
