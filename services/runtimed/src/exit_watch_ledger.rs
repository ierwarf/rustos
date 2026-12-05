//! Software watch custody. The caller holds the same lock across every
//! transition and its kernel boundary, including TAKE and settlement.
use rustos_user_abi::syscall::RustosProcExitRecord;
use std::collections::BTreeMap;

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

    pub(super) fn cancel_with(&mut self, pid: i32, call: impl FnOnce()) -> bool {
        if self.watched.remove(&pid).is_none() { return false; }
        call();
        true
    }

    pub(super) fn settle(&mut self, records: &[RustosProcExitRecord]) -> Vec<(i32, i32)> {
        let mut exited = Vec::new();
        for record in records {
            let Ok(pid) = i32::try_from(record.pid) else { continue };
            if self.watched.get(&pid) == Some(&record.generation) {
                self.watched.remove(&pid);
                exited.push((pid, record.status));
            }
        }
        exited
    }
}
