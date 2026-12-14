//! Children whose kill was refused, retried by the reaper until the kernel
//! confirms the kill or reports the pid gone.
//!
//! - **Owner:** runtimed's receiver records; the reaper worker retries and
//!   retires. The receive loop reads only the `pending` summary flag.
//! - **Boundary:** A pid is recorded only after the spawn or cleanup path owned
//!   it; a refused kill never takes the service down.
//! - **Lifecycle:** `record` after a refused kill, `retire` after the kernel
//!   confirmed it, `republish` once a retry round finished.
//! - **Concurrency:** The set lives behind one mutex; the summary flag is
//!   stored while that mutex is held, so it can never be published stale.
//! - **Failure:** A poisoned set is still structurally valid and is used.
//! - **Forbidden:** Publishing the flag after releasing the set's mutex, which
//!   lets a clear overwrite a concurrent record's `true`.
//! - **Evidence:** `runtimed-unretired-*` ring proofs.

use core::sync::atomic::{AtomicBool, Ordering};
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};

pub(crate) struct UnretiredPids {
    pids: Mutex<BTreeSet<i32>>,
    any: AtomicBool,
}

impl UnretiredPids {
    pub(crate) const fn new() -> Self {
        Self {
            pids: Mutex::new(BTreeSet::new()),
            any: AtomicBool::new(false),
        }
    }

    fn pids(&self) -> MutexGuard<'_, BTreeSet<i32>> {
        self.pids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether the pid was newly recorded.
    pub(crate) fn record(&self, pid: i32) -> bool {
        let mut guard = self.pids();
        let inserted = guard.insert(pid);
        // ORDERING: Release publishes non-empty unretired-pid state after mutex insertion.
        // Keep the guard until publication so cleanup cannot clear the set and
        // publish false before this insertion publishes a stale true.
        self.any.store(true, Ordering::Release);
        drop(guard);
        inserted
    }

    pub(crate) fn snapshot(&self) -> Vec<i32> {
        self.pids().iter().copied().collect()
    }

    /// The kernel confirmed the kill (or reported the pid gone).
    pub(crate) fn retire(&self, pid: i32) {
        self.pids().remove(&pid);
    }

    /// Recompute the summary after a retry round, under the set's mutex.
    pub(crate) fn republish(&self) {
        let guard = self.pids();
        // ORDERING: Release pairs with Acquire in `pending` once remaining pids are updated.
        self.any.store(!guard.is_empty(), Ordering::Release);
    }

    pub(crate) fn pending(&self) -> bool {
        // ORDERING: Acquire pairs with the Release stores in `record`/`republish`.
        self.any.load(Ordering::Acquire)
    }
}
