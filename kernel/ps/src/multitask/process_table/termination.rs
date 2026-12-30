//! First-wins process termination election, exit status, abort, and fault seal.
//!
//! - **Owner:** `kernel-ps` owns process exiting/aborted/fault-seal latches.
//! - **Boundary:** Exact-handle operations validate slot generation and PID;
//!   PID-based entry points serialize under `PROCESS_TABLE` before publishing.
//! - **Lifecycle:** Claim exiting (or defer during exec via `exit_pending`),
//!   preserve first wait status, resolve `exec_exit_finalizer_owed` once at
//!   last-thread teardown, and publish `exit_status` write-once.
//! - **Concurrency:** All latches transition atomically under `PROCESS_TABLE`;
//!   visibility updates release before waking waiters or completing vfork.
//! - **Failure:** Missing generations, exec deferral, duplicate terminators,
//!   and exhausted transaction IDs return explicit enums without overwriting.
//! - **Forbidden:** No overwriting a published exit status, no losing
//!   `exec_exit_finalizer_owed`, and no reclaiming an aborted check twice.
//! - **Evidence:** `process-address-space-lifecycle`, `process_table::tests`.

use super::{
    allocate_lifecycle_transaction_id, identity, pin_owner, publish_slot_visibility,
    record_lifecycle_marker, ChildStateChange, ProcessHandle, PROCESS_TABLE,
};

/// Write-once publication of a process's wait status. Returns `Some(true)` on
/// the first publication, `Some(false)` if a status was already published or
/// the process was aborted before activation, and `None` if no matching process
/// exists.
pub fn note_process_exit_status(process_id: u64, status: i32) -> Option<bool> {
    let mut table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    let object = table.slots[index].object.as_deref_mut()?;
    if object.aborted || object.exit_status_published {
        return Some(false);
    }
    object.exit_status = Some(status);
    object.exit_status_published = true;
    object.pending_exit_status = None;
    object.child_state_change = None;
    let was_exiting = object.exiting;
    object.exiting = true;
    let parent = object.parent_process_id;
    let job = object.job;
    let generation = table.slots[index].generation;
    if !was_exiting {
        table.note_job_member_exiting(job.index());
    }
    publish_slot_visibility(index, &table.slots[index]);
    let job_notify = super::jobs::job_on_process_exit_locked(&mut table, job, process_id);
    drop(table);
    crate::user::alarm::cancel(process_id, generation);
    super::super::vfork_wait::complete_vfork(process_id);
    if job_notify {
        super::super::resource_wait::notify_resource(
            super::super::resource_wait::RES_JOB_PROCESS,
        );
    }
    // Publish first, wake second: a parent parked in `wait4` re-runs
    // `wait_for_child` and finds this status.
    if let Some(parent) = parent {
        super::super::wake_child_waiters(parent);
    }
    Some(true)
}

/// Result of an atomic first-wins process termination election.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessTerminationClaim {
    /// This call won the terminal election and marked the process exiting.
    Won,
    /// `exit_group`, a fault, abort, or another terminator already claimed it.
    AlreadyTerminated,
    /// An exec transaction currently owns the process; `exit_pending` is set
    /// and the first supplied wait status is preserved until exec completes or
    /// cancels.
    DeferredForExec,
    /// No matching process generation exists (or lifecycle IDs exhausted).
    Missing,
}

/// Atomically claims terminal ownership for `process_id`, preserving
/// `wait_status` if an exec transaction defers exit until completion/cancel.
pub fn try_claim_process_termination(
    process_id: u64,
    wait_status: i32,
) -> ProcessTerminationClaim {
    try_claim_process_termination_inner(process_id, None, Some(wait_status))
}

/// Exact-handle counterpart of [`try_claim_process_termination`].
pub(in crate::multitask) fn try_claim_process_termination_for_handle(
    handle: ProcessHandle,
    process_id: u64,
    wait_status: Option<i32>,
) -> ProcessTerminationClaim {
    try_claim_process_termination_inner(process_id, Some(handle), wait_status)
}

fn try_claim_process_termination_inner(
    process_id: u64,
    expected: Option<ProcessHandle>,
    wait_status: Option<i32>,
) -> ProcessTerminationClaim {
    let mut table = PROCESS_TABLE.lock();
    let index = if let Some(handle) = expected {
        let Some(slot) = table.slots.get(handle.index()) else {
            return ProcessTerminationClaim::Missing;
        };
        if slot.generation != handle.generation()
            || !slot
                .object
                .as_deref()
                .is_some_and(|o| o.process_id == process_id)
        {
            return ProcessTerminationClaim::Missing;
        }
        handle.index()
    } else {
        let Some(index) = table.find_pid_slot(process_id, |_| true) else {
            return ProcessTerminationClaim::Missing;
        };
        index
    };
    let handle = ProcessHandle::new(index, table.slots[index].generation);
    let Some(object) = table.slots[index].object.as_deref_mut() else {
        return ProcessTerminationClaim::Missing;
    };
    if object.exec_in_progress {
        let first = !object.exit_pending;
        if first {
            let Some(tx) = allocate_lifecycle_transaction_id() else {
                return ProcessTerminationClaim::Missing;
            };
            object.pending_exit_transaction_id = Some(tx);
        }
        object.exit_pending = true;
        if object.pending_exit_status.is_none() {
            object.pending_exit_status = wait_status;
        }
        let marker = if first {
            object
                .pending_exit_transaction_id
                .map(|tx| (object.mm_generation, tx))
        } else {
            None
        };
        publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        drop(table);
        if let Some((mm_generation, transaction_id)) = marker {
            record_lifecycle_marker(
                "lifecycle-exit-pending",
                handle,
                mm_generation,
                transaction_id,
            );
        }
        return ProcessTerminationClaim::DeferredForExec;
    }
    if object.exiting {
        return ProcessTerminationClaim::AlreadyTerminated;
    }
    let Some(tx) = allocate_lifecycle_transaction_id() else {
        return ProcessTerminationClaim::Missing;
    };
    let job_index = object.job.index();
    object.lifecycle_transaction_id = tx;
    object.exiting = true;
    if object.pending_exit_status.is_none() {
        object.pending_exit_status = wait_status;
    }
    let marker = (object.mm_generation, tx);
    table.note_job_member_exiting(job_index);
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    super::super::vfork_wait::complete_vfork(process_id);
    record_lifecycle_marker("lifecycle-exit-seal", handle, marker.0, marker.1);
    ProcessTerminationClaim::Won
}

/// Returns the pending exit status stashed by a deferred exec exit or first
/// terminal claimant, if not yet consumed or published.
pub fn pending_exit_status_of(process_id: u64) -> Option<i32> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref()?.pending_exit_status
}

/// Takes the preserved pending exit status for the exact process generation.
pub(in crate::multitask) fn take_pending_exit_status_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> Option<i32> {
    let mut table = PROCESS_TABLE.lock();
    let object = table.lookup_object_mut(handle)?;
    if object.process_id != process_id || object.aborted || object.exit_status_published {
        return None;
    }
    object.pending_exit_status.take()
}

/// Records that an `exec` `exit_pending` termination won the process claim
/// inside `kernel-ps` and owes running the unified compat finalizer once.
pub(in crate::multitask) fn mark_exec_exit_finalizer_owed_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return false;
    };
    if object.process_id != process_id || object.aborted || object.exit_status_published {
        return false;
    }
    object.exec_exit_finalizer_owed = true;
    true
}

/// Atomically resolves terminal exit-status custody for the exact `Turn::last()`
/// task.
///
/// Returns `(exit_wait_status, exec_exit_finalizer_owed)`:
/// - `exec_exit_finalizer_owed == true`: an `exec` `exit_pending` claim won
///   inside `kernel-ps` with no compat caller, so the cleanup worker must run
///   the unified finalizer once using the returned status.
/// - `object.exiting == true` (without `exec_exit_finalizer_owed`): another
///   claimant (`exit_group`, fault seal, `SIGKILL`, or foreign terminate) owns
///   status and finalization, so a racing `ExitedWithStatus` fallback is
///   suppressed.
/// - `object.exiting == false`: unclaimed last-thread `SYS_exit` or
///   `NtTerminateThread`; the returned status is claimed once by cleanup.
pub(in crate::multitask) fn take_terminal_exit_custody_for_handle(
    handle: ProcessHandle,
    process_id: u64,
    reason_status: Option<i32>,
) -> (Option<i32>, bool) {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return (reason_status, false);
    };
    if object.process_id != process_id || object.aborted || object.exit_status_published {
        return (None, false);
    }
    if object.exec_exit_finalizer_owed {
        object.exec_exit_finalizer_owed = false;
        return (
            Some(object.pending_exit_status.take().or(reason_status).unwrap_or(0)),
            true,
        );
    }
    if object.exiting {
        return (None, false);
    }
    (reason_status, false)
}

/// Preserves `status` on `pending_exit_status` only if no status, fault seal,
/// or abort has already claimed this exact process generation.
pub(in crate::multitask) fn set_pending_exit_status_if_absent(
    handle: ProcessHandle,
    process_id: u64,
    status: i32,
) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return false;
    };
    if object.process_id != process_id
        || object.aborted
        || object.exit_status_published
        || object.fault_termination.is_some()
        || object.pending_exit_status.is_some()
    {
        return false;
    }
    object.pending_exit_status = Some(status);
    true
}

/// Whether an exec transaction currently holds `handle`.
pub(in crate::multitask) fn is_exec_in_progress_for_handle(handle: ProcessHandle) -> bool {
    let table = PROCESS_TABLE.lock();
    table
        .lookup_object(handle)
        .is_some_and(|object| object.exec_in_progress)
}

/// Checks whether a newly spawned, un-activated process may be aborted.
pub(in crate::multitask) fn can_abort_process_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> bool {
    let table = PROCESS_TABLE.lock();
    table.lookup_object(handle).is_some_and(|object| {
        object.process_id == process_id
            && !object.exec_in_progress
            && !object.exec_state_staged
            && !object.exiting
            && object.exit_status.is_none()
            && object.thread_count == 1
    })
}

/// Marks a newly spawned, un-activated process as aborted so it is never
/// waitable, refuses exit-status publication, and is reclaimed immediately once
/// its single thread detaches and service cleanup acknowledges it.
pub(in crate::multitask) fn mark_process_aborted_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(slot) = table.slots.get_mut(handle.index()) else {
        return false;
    };
    if slot.generation != handle.generation() {
        return false;
    }
    let Some(object) = slot.object.as_deref_mut() else {
        return false;
    };
    if object.process_id != process_id
        || object.exec_in_progress
        || object.exec_state_staged
        || object.exiting
        || object.exit_status.is_some()
        || object.thread_count != 1
    {
        return false;
    }
    let Some(transaction_id) = allocate_lifecycle_transaction_id() else {
        return false;
    };
    let job_index = object.job.index();
    object.lifecycle_transaction_id = transaction_id;
    object.exiting = true;
    object.aborted = true;
    object.waited = true;
    object.child_state_change = None;
    object.exit_status = None;
    object.pending_exit_status = None;
    let mm_generation = object.mm_generation;
    table.note_job_member_exiting(job_index);
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    super::super::vfork_wait::complete_vfork(process_id);
    record_lifecycle_marker("lifecycle-spawn-abort", handle, mm_generation, transaction_id);
    true
}

/// Record child state under the original census' physical process pin. The
/// parent PID is a notification hint, not authority over a parent allocation.
/// No process-table leaf spans recipient acquisition or signal/wake work.
pub(in crate::multitask) fn note_job_control(
    pin: &pin_owner::ProcessObjectPin,
    process_id: u64,
    stop_signal: Option<u8>,
) -> Option<Option<u64>> {
    let handle = pin.handle();
    let mut table = PROCESS_TABLE.lock();
    let slot = table.slots.get_mut(handle.index())?;
    if slot.generation != handle.generation() { return None; }
    let object = slot.object.as_deref_mut()?;
    if object.process_id != process_id || object.exiting { return None; }
    object.child_state_change = Some(match stop_signal {
        Some(signal) => ChildStateChange::Stopped(signal),
        None => ChildStateChange::Continued,
    });
    Some(object.parent_process_id)
}

/// Mark a process as exiting before callers tear down resources that it owns.
/// The object stays available until its tasks retire and its parent reaps it.
#[cfg(test)]
pub fn mark_process_exiting(process_id: u64) -> Option<()> {
    mark_process_exiting_inner(process_id, None)
}

/// Captured group commands must name the exact physical process generation,
/// not silently recover a foreign allocation through a copied PID.
pub(in crate::multitask) fn mark_process_exiting_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> Option<()> {
    mark_process_exiting_inner(process_id, Some(handle))
}

fn mark_process_exiting_inner(process_id: u64, expected: Option<ProcessHandle>) -> Option<()> {
    match try_claim_process_termination_inner(process_id, expected, None) {
        ProcessTerminationClaim::Won | ProcessTerminationClaim::AlreadyTerminated => Some(()),
        ProcessTerminationClaim::DeferredForExec | ProcessTerminationClaim::Missing => None,
    }
}

/// Result of [`seal_fault_termination`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::multitask) enum FaultSeal {
    /// This fault is the first terminal event of the process: it published the
    /// exiting mark and owns the wait status and the group termination.
    First,
    /// The process was already exiting (exit_group, rootd/watchdog terminate or
    /// an earlier fault); the earlier terminal event owns status and group exit.
    Lost,
    /// Exec transition or exhausted lifecycle ids: no seal was taken.
    Unavailable,
}

/// A fatal user fault's atomic first-wins claim on the process's terminal
/// status. The exiting mark and the fault seal change under one `PROCESS_TABLE`
/// critical section, so concurrent faults, `exit_group` and external
/// terminators elect exactly one owner. Safe with IF clear: the table lock is
/// an ordinary leaf and nothing else is acquired while it is held.
pub(in crate::multitask) fn seal_fault_termination(
    handle: ProcessHandle,
    process_id: u64,
    task_id: u64,
    vector: u8,
) -> FaultSeal {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return FaultSeal::Unavailable;
    };
    if object.process_id != process_id || object.exec_in_progress {
        return FaultSeal::Unavailable;
    }
    if object.exiting {
        return FaultSeal::Lost;
    }
    let Some(transaction_id) = allocate_lifecycle_transaction_id() else {
        return FaultSeal::Unavailable;
    };
    let job_index = object.job.index();
    object.lifecycle_transaction_id = transaction_id;
    object.exiting = true;
    object.fault_termination = Some((task_id, vector));
    let marker = (object.mm_generation, transaction_id);
    table.note_job_member_exiting(job_index);
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    record_lifecycle_marker("lifecycle-exit-seal", handle, marker.0, marker.1);
    FaultSeal::First
}

/// Whether `task_id` holds the process's fault-status seal.
pub(in crate::multitask) fn fault_termination_owner(
    handle: ProcessHandle,
    task_id: u64,
) -> Option<u8> {
    let mut table = PROCESS_TABLE.lock();
    let object = table.lookup_object_mut(handle)?;
    object.fault_termination.filter(|&(owner, _)| owner == task_id).map(|(_, vector)| vector)
}

/// Atomically marks the process exiting and reports whether this call won the
/// transition. Resource owners use the `true` result to perform exactly-once
/// service-side open-description teardown under concurrent exit_group calls.
pub fn mark_process_exiting_once(process_id: u64) -> Option<bool> {
    match try_claim_process_termination_inner(process_id, None, None) {
        ProcessTerminationClaim::Won => Some(true),
        ProcessTerminationClaim::AlreadyTerminated | ProcessTerminationClaim::DeferredForExec => {
            Some(false)
        }
        ProcessTerminationClaim::Missing => None,
    }
}

pub fn is_process_exiting(process_id: u64) -> Option<bool> {
    // Every IPC syscall asks this several times, and it was the single busiest
    // acquisition site in the kernel: a global table lock plus a full slot walk
    // to read one bool. A live publication already means "not exiting", so the
    // affirmative answer needs no lock at all. Only the cases the publication
    // cannot distinguish -- exiting, mid-exec, or unknown -- reach the table.
    if identity::published_process_is_live_by_pid(process_id) {
        return Some(false);
    }
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref().map(|object| object.exiting)
}

