use super::*;

pub(super) const STATE_EMPTY: u32 = 0;
pub(super) const STATE_STARTING: u32 = 1;
pub(super) const STATE_READY: u32 = 2;
pub(super) const STATE_RUNNING: u32 = 3;
pub(super) const STATE_IDLE: u32 = 4;
pub(super) const STATE_WRITING: u32 = 5;
pub(super) const STATE_EXITING: u32 = 6;

/// Lock-free ownership gate for one bulk-read worker slot and its static stack.
pub(super) struct BulkReadSlotState(pub(super) AtomicU32);

impl BulkReadSlotState {
    slot_constructor!();

    pub(super) fn try_claim_idle(&self) -> bool {
        // ORDERING: AcqRel acquires the worker's completed job drop before the
        // producer writes the next job into the slot.
        self.0
            .compare_exchange(
                STATE_IDLE,
                STATE_WRITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(super) fn publish_ready(&self) {
        // ORDERING: Release publishes the initialized job to the parked worker.
        self.0.store(STATE_READY, Ordering::Release);
    }

    pub(super) fn try_claim_empty(&self) -> bool {
        // ORDERING: AcqRel pairs with `exit_releasing_stack`'s store of
        // `STATE_EMPTY` so the stack is completely unused before cloning.
        self.0
            .compare_exchange(
                STATE_EMPTY,
                STATE_STARTING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(super) fn abort_starting(&self) {
        // ORDERING: Release returns the unused stack slot after clone failure.
        self.0.store(STATE_EMPTY, Ordering::Release);
    }

    pub(super) fn mark_running(&self) {
        // ORDERING: Release marks the job claimed and running.
        self.0.store(STATE_RUNNING, Ordering::Release);
    }

    pub(super) fn park_idle(&self) {
        // ORDERING: Release publishes completion/drop of the prior job before
        // allowing a producer to claim `STATE_IDLE -> STATE_WRITING`.
        self.0.store(STATE_IDLE, Ordering::Release);
    }

    pub(super) fn load(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    pub(super) fn try_begin_exit(&self) -> bool {
        // ORDERING: AcqRel arbitrates exclusively against `try_claim_idle`.
        self.0
            .compare_exchange(
                STATE_IDLE,
                STATE_EXITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[cfg(not(test))]
    pub(super) fn as_atomic(&self) -> &AtomicU32 {
        &self.0
    }
}
