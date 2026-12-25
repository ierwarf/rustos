//! Read-only process memory census and visible state-access bridges.
//!
//! - **Owner:** `kernel-ps` owns process visibility gating and state access.
//! - **Boundary:** Callbacks borrow `UserProcessState` under a retained
//!   `ProcessRef` and its `ProcessStateLock`; census holds only `PROCESS_TABLE`.
//! - **Lifecycle:** Retain before locking, check visibility before callback,
//!   and release the retained reference after returning.
//! - **Concurrency:** Census allocates nothing and takes no per-process state
//!   lock; `try_with_process_state_mut` never parks on contended locks.
//! - **Failure:** Stale handles, invisible/exiting processes, and contention
//!   return `None` without panicking or aliasing reused slots.
//! - **Forbidden:** No exposing raw state pointers, no locking `ProcessStateLock`
//!   inside `PROCESS_TABLE`, and no mutating lifecycle state during queries.
//! - **Evidence:** `process-address-space-lifecycle`, `process_table::tests::census_tests`.

use super::{
    parent_process_id_of, retain_all_visible_processes, retain_process, retain_process_by_pid,
    ProcessHandle, PROCESS_TABLE,
};
use crate::user::process_state::UserProcessState;

/// One live process in a memory census.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryCensusEntry {
    pub process_id: u64,
    pub parent_process_id: u64,
    /// Data leaves whose frames only this process maps (anonymous, and
    /// private-COW copies): what killing it returns. The victim score.
    pub private_pages: u64,
    /// Mapped data leaves whose frames outlive this process: fork-COW aliases
    /// with another mapper and file-backed private COW frames (`RssFile`/
    /// `RssShmem` analogues). Never freed by a kill.
    pub shared_pages: u64,
    /// Whole immutable backing pages (executable snapshots) this process still
    /// retains, mapped or not. Held by their provider; never freed by a kill.
    pub retained_pages: u64,
    /// Raw `JobId` of the process's job.
    pub job: u64,
}

/// Inserts `entry` into `out[..len]`, kept ordered by `private_pages`
/// (largest first, then larger `process_id`), dropping the smallest when full.
/// Returns the new length.
pub(super) fn insert_largest(out: &mut [MemoryCensusEntry], len: usize, entry: MemoryCensusEntry) -> usize {
    let outranks = |a: &MemoryCensusEntry, b: &MemoryCensusEntry| {
        (a.private_pages, a.process_id) > (b.private_pages, b.process_id)
    };
    let mut at = len;
    while at > 0 && outranks(&entry, &out[at - 1]) {
        at -= 1;
    }
    if at == out.len() {
        return len;
    }
    let new_len = (len + 1).min(out.len());
    let mut index = new_len - 1;
    while index > at {
        out[index] = out[index - 1];
        index -= 1;
    }
    out[at] = entry;
    new_len
}

/// Fills `out` with live, non-exiting processes whose death would free the most
/// memory, largest `private_pages` first, and returns how many entries were
/// written.
///
/// This allocates nothing and reads each count from the frame descriptor ledger
/// and pinned-root backing counter without taking any process-state lock, so it
/// may run while a process is faulting, exiting, or being retired. Like Linux
/// `oom_badness()` it ranks by memory the victim alone holds and reports the
/// shared and retained parts beside it instead of in the score.
pub fn memory_census(out: &mut [MemoryCensusEntry]) -> usize {
    let table = PROCESS_TABLE.lock();
    let mut len = 0;
    for slot in table.slots.iter() {
        let Some(object) = slot.object.as_deref() else {
            continue;
        };
        if object.exiting || object.exit_pending {
            continue;
        }
        let leaves = kernel_mm::api::phys::data_leaf_census(object.mm_execution.root_phys())
            .unwrap_or_default();
        len = insert_largest(
            out,
            len,
            MemoryCensusEntry {
                process_id: object.process_id,
                parent_process_id: object.parent_process_id.unwrap_or(0),
                private_pages: leaves.private(),
                shared_pages: leaves.shared,
                retained_pages: object.mm_execution.retained_backing_pages(),
                job: object.job.to_raw(),
            },
        );
    }
    len
}

/// Whole-table totals of a memory census, for diagnostics only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryAccount {
    pub processes: u64,
    pub private_pages: u64,
    pub shared_pages: u64,
}

/// Like [`memory_census`] but also totals every live process, so a boot log can
/// attribute used frames to process-private data, shared aliases and the rest
/// (page tables, executable snapshots, kernel pools).
pub fn memory_account(top: &mut [MemoryCensusEntry]) -> (MemoryAccount, usize) {
    let table = PROCESS_TABLE.lock();
    let mut len = 0;
    let mut total = MemoryAccount::default();
    for slot in table.slots.iter() {
        let Some(object) = slot.object.as_deref() else {
            continue;
        };
        let leaves = kernel_mm::api::phys::data_leaf_census(object.mm_execution.root_phys())
            .unwrap_or_default();
        total.processes += 1;
        total.private_pages += leaves.private();
        total.shared_pages += leaves.shared;
        len = insert_largest(
            top,
            len,
            MemoryCensusEntry {
                process_id: object.process_id,
                parent_process_id: object.parent_process_id.unwrap_or(0),
                private_pages: leaves.private(),
                shared_pages: leaves.shared,
                retained_pages: object.mm_execution.retained_backing_pages(),
                job: object.job.to_raw(),
            },
        );
    }
    (total, len)
}


pub fn with_process_state<R>(
    handle: ProcessHandle,
    f: impl FnOnce(u64, &UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process(handle)?;
    process.with_visible_state(f)
}

pub fn with_process_state_mut<R>(
    handle: ProcessHandle,
    f: impl FnOnce(u64, &mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process(handle)?;
    process.with_visible_state_mut(f)
}

/// Executes one nonblocking process-state mutation.
///
/// Exception recovery uses this instead of waiting on a task-owned lock: a
/// page fault may be interrupted by remote exec/exit, and parking the faulting
/// task before its exception frame has a committed continuation would lose the
/// sole recovery owner. `None` means either a stale process generation or
/// lock contention; both make the user fault fail closed without panicking the
/// kernel.
#[cfg(test)]
pub fn try_with_process_state_mut<R>(
    handle: ProcessHandle,
    f: impl FnOnce(u64, &mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process(handle)?;
    process.try_with_state_mut(f)
}

pub fn with_process_state_by_pid_mut<R>(
    process_id: u64,
    f: impl FnOnce(&mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process_by_pid(process_id)?;
    process.with_visible_state_mut(|_, state| f(state))
}

/// State access for the process's own teardown. `mark_process_exiting`
/// revokes visibility so nothing new is published, but the exit path still
/// owns the handle table and must drain it; the counted reference keeps the
/// state allocation alive and the lock serialises against late syscalls.
pub fn with_process_state_for_teardown_mut<R>(
    process_id: u64,
    f: impl FnOnce(&mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process_by_pid(process_id)?;
    Some(process.with_state_mut(|_, state| f(state)))
}

pub fn with_process_state_by_pid<R>(
    process_id: u64,
    f: impl FnOnce(&UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process_by_pid(process_id)?;
    process.with_visible_state(|_, state| f(state))
}

pub fn any_visible_process(mut pred: impl FnMut(u64, u64, &UserProcessState) -> bool) -> bool {
    for process in retain_all_visible_processes() {
        let pid = process.process_id();
        let parent_pid = parent_process_id_of(pid).unwrap_or(0);
        if process.with_visible_state(|_, state| pred(pid, parent_pid, state)) == Some(true) {
            return true;
        }
    }
    false
}

pub fn for_each_visible_process(mut f: impl FnMut(u64, u64, &UserProcessState)) {
    for process in retain_all_visible_processes() {
        let pid = process.process_id();
        let parent_pid = parent_process_id_of(pid).unwrap_or(0);
        let _ = process.with_visible_state(|_, state| f(pid, parent_pid, state));
    }
}

pub fn for_each_visible_process_state_mut(mut f: impl FnMut(&mut UserProcessState)) {
    for process in retain_all_visible_processes() {
        process.with_visible_state_mut(|_, state| f(state));
    }
}

