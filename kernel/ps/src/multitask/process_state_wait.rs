//! Ordering of the process-state lock's scheduler boundary.
//!
//! The caller masks local interrupts while `publish` runs. The scheduler must
//! make a wake of an armed task cancel a later block commit.

pub(super) trait WaitOperations {
    fn arm(&self) -> bool;
    fn enqueue(&self) -> bool;
    fn acquire(&self) -> bool;
    fn remove(&self);
    fn cancel(&self);
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Publication {
    NotArmed,
    QueueFull,
    Acquired,
    Queued,
}

pub(super) fn publish(ops: &impl WaitOperations) -> Publication {
    if !ops.arm() {
        return Publication::NotArmed;
    }
    if !ops.enqueue() {
        ops.cancel();
        return Publication::QueueFull;
    }
    if ops.acquire() {
        ops.remove();
        ops.cancel();
        return Publication::Acquired;
    }
    Publication::Queued
}
