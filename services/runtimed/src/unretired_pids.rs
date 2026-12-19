//! Children whose kill was refused, retried by the reaper until the kernel
//! confirms the kill or reports the pid gone.
//!
//! - **Owner:** runtimed's receiver records; the reaper worker retries and
//!   retires. The broker reads the summary flag and may transfer a session
//!   refund to one exact unretired child.
//! - **Boundary:** A pid is recorded only after the spawn or cleanup path owned
//!   it; a refused kill never takes the service down.
//! - **Lifecycle:** `record` after a refused kill; `retire` only after the
//!   kernel confirms retirement and can release an attached refund. A child
//!   awaiting the watched exit is still owned, but does not need kill retries.
//! - **Concurrency:** The set lives behind one mutex; the summary flag is
//!   stored while that mutex is held, so it can never be published stale.
//! - **Failure:** A poisoned set is still structurally valid and is used.
//! - **Forbidden:** Publishing the flag after releasing the set's mutex, which
//!   lets a clear overwrite a concurrent record's `true`.
//! - **Evidence:** `runtimed-unretired-*` ring proofs.

use core::sync::atomic::{AtomicBool, Ordering};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::{Mutex, MutexGuard};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Retirement {
    NeedsKill(Option<u32>),
    AwaitingExit(u32),
}

impl Retirement {
    fn generation(self) -> Option<u32> {
        match self {
            Self::NeedsKill(generation) => generation,
            Self::AwaitingExit(generation) => Some(generation),
        }
    }
}

struct PendingChild {
    retirement: Retirement,
    refund: Option<u64>,
}

pub(crate) struct UnretiredPids {
    pids: Mutex<BTreeMap<i32, PendingChild>>,
    any: AtomicBool,
}

impl UnretiredPids {
    pub(crate) const fn new() -> Self {
        Self {
            pids: Mutex::new(BTreeMap::new()),
            any: AtomicBool::new(false),
        }
    }

    fn pids(&self) -> MutexGuard<'_, BTreeMap<i32, PendingChild>> {
        self.pids.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn record(&self, pid: i32) -> bool {
        self.record_child(pid, None)
    }

    pub(crate) fn record_watched(&self, pid: i32, generation: u32) -> bool {
        self.record_child(pid, Some(generation))
    }

    fn record_child(&self, pid: i32, generation: Option<u32>) -> bool {
        let mut guard = self.pids();
        match guard.entry(pid) {
            Entry::Occupied(mut entry) => {
                let child = entry.get_mut();
                if let (Retirement::NeedsKill(None), Some(generation)) = (child.retirement, generation) {
                    child.retirement = Retirement::NeedsKill(Some(generation));
                }
                false
            }
            Entry::Vacant(entry) => {
                entry.insert(PendingChild { retirement: Retirement::NeedsKill(generation), refund: None });
                // ORDERING: Release publishes new retry work before its wake.
                self.any.store(true, Ordering::Release);
                true
            }
        }
    }

    /// A watched child is not retired by a successful SIGKILL send.
    /// The real exit observer is now the only owner of its terminal proof.
    pub(crate) fn await_exit_after_signal(&self, pid: i32) -> bool {
        let mut guard = self.pids();
        let Some(child) = guard.get_mut(&pid) else { return false; };
        let Some(generation) = child.retirement.generation() else { return false; };
        child.retirement = Retirement::AwaitingExit(generation);
        self.publish_retry_work(&guard);
        true
    }

    pub(crate) fn snapshot(&self) -> Vec<i32> {
        self.pids().iter()
            .filter_map(|(&pid, child)| matches!(child.retirement, Retirement::NeedsKill(_)).then_some(pid))
            .collect()
    }

    pub(crate) fn contains(&self, pid: i32) -> bool {
        self.pids().contains_key(&pid)
    }

    /// Transfer the nonreusing session token only while this nonreusing PID
    /// still has unconfirmed retirement. False leaves the refund with the
    /// broker: the exact deferred record has already settled (or never existed).
    pub(crate) fn defer_refund(&self, pid: i32, session: u64) -> bool {
        let mut guard = self.pids();
        let Some(child) = guard.get_mut(&pid) else { return false; };
        assert!(child.refund.is_none() || child.refund == Some(session));
        child.refund = Some(session);
        true
    }

    /// Only an exact registered generation settles a watched child; signal
    /// acceptance may finish a *non-watched suspended* cleanup, but cannot
    /// withdraw its watched counterpart or release the watched refund.
    pub(crate) fn retire(&self, pid: i32, generation: Option<u32>) -> Option<u64> {
        let mut guard = self.pids();
        let child = guard.get(&pid)?;
        if child.retirement.generation().is_some_and(|expected| generation != Some(expected)) {
            return None;
        }
        let retired = guard.remove(&pid)?.refund;
        self.publish_retry_work(&guard);
        retired
    }

    fn publish_retry_work(&self, children: &BTreeMap<i32, PendingChild>) {
        let pending = children.values().any(|child| matches!(child.retirement, Retirement::NeedsKill(_)));
        // ORDERING: Release publishes retry work under the mutation lock.
        self.any.store(pending, Ordering::Release);
    }

    pub(crate) fn pending(&self) -> bool {
        // ORDERING: Acquire pairs with Release publication under the ledger lock.
        self.any.load(Ordering::Acquire)
    }
}
