//! Software watch custody. The caller holds the same lock across every
//! transition and its kernel boundary, including TAKE and settlement.
use rustos_user_abi::syscall::RustosProcExitRecord;
use std::collections::BTreeMap;

/// Both the lifetime slot generation returned by ENROLL and the nonreused
/// RustOS PID. A stale cleanup cannot withdraw someone else's ledger row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WatchIdentity {
    pub(crate) pid: i32,
    pub(crate) generation: u32,
}

#[derive(Default)]
pub(super) struct Ledger {
    pub(super) watched: BTreeMap<i32, u32>,
}

impl Ledger {
    pub(super) fn enroll_with<E>(&mut self, pid: i32, call: impl FnOnce() -> Result<u32, E>) -> Result<bool, E> {
        if self.watched.contains_key(&pid) { return Ok(false); }
        let generation = call()?;
        self.watched.insert(pid, generation);
        Ok(true)
    }

    pub(super) fn identity(&self, pid: i32) -> Option<WatchIdentity> {
        Some(WatchIdentity { pid, generation: *self.watched.get(&pid)? })
    }

    pub(super) fn settle(&mut self, records: &[RustosProcExitRecord]) -> Vec<(WatchIdentity, i32)> {
        let mut exited = Vec::new();
        for record in records {
            let Ok(pid) = i32::try_from(record.pid) else { continue };
            if self.watched.get(&pid) == Some(&record.generation) {
                self.watched.remove(&pid);
                exited.push((WatchIdentity { pid, generation: record.generation }, record.status));
            }
        }
        exited
    }
}
