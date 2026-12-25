//! Versioned affinity observations. Writers hold the affinity binding lock.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

pub(super) fn store(
    version: &AtomicU64,
    task: &AtomicU64,
    process: &AtomicU64,
    pending: &AtomicBool,
    task_mask: u64,
    process_mask: u64,
    migration_pending: bool,
) {
    let previous = version.load(Ordering::Relaxed);
    assert_eq!(
        previous & 1,
        0,
        "scheduler affinity replacement has an odd writer version"
    );
    let Some(committed) = previous.checked_add(2) else {
        panic!("scheduler::runqueue::affinity_payload::publication: epoch exhausted (previous={previous})");
    };
    version.store(previous + 1, Ordering::Relaxed);
    fence(Ordering::Release);
    task.store(task_mask, Ordering::Relaxed);
    process.store(process_mask, Ordering::Relaxed);
    pending.store(migration_pending, Ordering::Relaxed);
    version.store(committed, Ordering::Release);
}

pub(super) fn snapshot(
    version: &AtomicU64,
    task: &AtomicU64,
    process: &AtomicU64,
    pending: &AtomicBool,
) -> (u64, u64, bool) {
    let before = version.load(Ordering::Acquire);
    if before & 1 != 0 {
        return (0, 0, true);
    }
    let task_mask = task.load(Ordering::Relaxed);
    let process_mask = process.load(Ordering::Relaxed);
    let migration_pending = pending.load(Ordering::Relaxed);
    fence(Ordering::Acquire);
    if version.load(Ordering::Relaxed) != before {
        return (0, 0, true);
    }
    (task_mask, process_mask, migration_pending)
}
