//! Process-table task attachment, vfork borrowing, wait, and reaping.
//!
//! - **Owner:** `kernel-ps` owns process slot lifetimes, thread counts, and reap.
//! - **Boundary:** Only a live `ProcessHandle` authorizes attach/detach/reclaim;
//!   PIDs are lookup labels validated against the slot object.
//! - **Lifecycle:** Attach/detach tasks, borrow parent MM for vfork, consume
//!   child exit status once in `wait_for_child`, and reclaim in bounded batches.
//! - **Concurrency:** `PROCESS_TABLE` is held only across bounded slot ops;
//!   object drops, wakes, and retired-MM draining run after releasing it.
//! - **Failure:** Exhausted IDs, exiting/execing targets, and Job budgets
//!   refuse explicitly without leaving partial refcounts or leaked charges.
//! - **Forbidden:** No dropping `ProcessObject` under `PROCESS_TABLE`, no
//!   reclaiming waited=false children of live parents, and no PID-only authority.
//! - **Evidence:** `process-address-space-lifecycle`, `kernel-resource-lifecycle`.

use alloc::boxed::Box;
use alloc::sync::Arc;

use super::super::process_state_lock::ProcessStateLock;
#[cfg(test)]
use super::{cancel_spawn, publish_spawn, reserve_spawn};
use super::{
    allocate_lifecycle_transaction_id, pin_owner, publish_slot_visibility,
    record_lifecycle_marker, ChildStateChange, ProcessHandle, ProcessObject, ProcessSlot,
    ProcessTable, OCCUPIED_WORDS, PROCESS_TABLE, REAP_BATCH, REAP_QUEUE_CAPACITY,
    REAP_SCAN_STRIDE, THREAD_KMEM_BYTES,
};
use crate::user::process_state::ProcessStateBundle;
#[cfg(test)]
use crate::user::process_state::UserProcessState;

pub(in crate::multitask) struct VforkAttachment {
    pub(in crate::multitask) owner_handle: ProcessHandle,
    pub(in crate::multitask) job_index: usize,
    pub(in crate::multitask) state_lock: Arc<ProcessStateLock<ProcessStateBundle>>,
    pub(in crate::multitask) mm_execution: kernel_mm::api::address_space::ExecutionPin,
    pub(in crate::multitask) address_space_root: u64,
}

pub(in crate::multitask) fn prepare_vfork_attachment(parent_pid: u64) -> Option<VforkAttachment> {
    let table = PROCESS_TABLE.lock();
    let parent_index = table.find_pid_slot(parent_pid, |object| {
        !object.exiting && !object.exec_in_progress && !object.exec_state_staged
    })?;
    let parent_handle = ProcessHandle::new(parent_index, table.slots[parent_index].generation);
    let parent_object = table.slots[parent_index].object.as_deref()?;
    let owner_handle = parent_object.mm_owner.unwrap_or(parent_handle);
    let owner_object = table.lookup_object(owner_handle)?;
    if owner_object.exiting || owner_object.exec_in_progress || owner_object.exec_state_staged {
        return None;
    }
    let mm_execution = owner_object.mm_execution.try_clone()?;
    let address_space_root = mm_execution.root_phys();
    Some(VforkAttachment {
        owner_handle,
        job_index: parent_object.job.index() as usize,
        state_lock: Arc::clone(&owner_object.state_lock),
        mm_execution,
        address_space_root,
    })
}


pub(super) fn release_mm_borrower_ref(owner_handle: ProcessHandle) {
    let mut table = PROCESS_TABLE.lock();
    let should_queue = {
        let Some(object) = table.lookup_object_mut(owner_handle) else {
            return;
        };
        object.mm_borrowers = object.mm_borrowers.saturating_sub(1);
        object.ref_count = object.ref_count.saturating_sub(1);
        let should_queue =
            object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap;
        if should_queue {
            object.queued_for_reap = true;
        }
        should_queue
    };
    publish_slot_visibility(owner_handle.index(), &table.slots[owner_handle.index()]);
    if should_queue {
        table.push_reap_handle(owner_handle);
    }
    drop(table);
    if should_queue {
        super::super::kick_housekeeping();
    }
}

pub(super) fn reclaim_slot(table: &mut ProcessTable, index: usize) -> Option<Box<ProcessObject>> {
    // A child whose parent is gone (or already exiting) can never be waited
    // for. Holding its object until then would pin the whole address space of
    // every orphan, so an OOM kill of a job (parent and children together)
    // would free nothing.
    let parent_gone = match table.slots.get(index)?.object.as_deref()?.parent_process_id {
        None => true,
        Some(parent) => table
            .find_pid_slot(parent, |o| !o.exiting && o.thread_count != 0)
            .is_none(),
    };
    let old_gen = {
        let slot = table.slots.get_mut(index)?;
        let object = slot.object.as_mut()?;
        if object.ref_count != 0 || object.thread_count != 0 {
            object.queued_for_reap = false;
            return None;
        }
        // A child with a live parent cannot be reclaimed before `wait_for_child`
        // consumes it, even in the window after its last thread detaches and
        // before the terminator publishes `exit_status`. An aborted creation
        // never became visible to its parent and is reclaimed immediately.
        if !object.waited && !object.aborted && !parent_gone {
            object.queued_for_reap = false;
            return None;
        }
        slot.generation
    };

    // Close-before-zero prevents a lock-free reader from entering between
    // the reaper's last reference observation and pointer revocation.
    if !pin_owner::close(index, old_gen) {
        return None;
    }
    let object = {
        let slot = table.slots.get_mut(index)?;
        let object = slot.object.take()?;
        // Generation exhaustion permanently retires this slot. Reusing generation
        // one would let a stale ProcessHandle alias a new process.
        slot.generation = ProcessTable::next_generation(slot.generation).unwrap_or(0);
        object
    };
    table.mark_occupied(index, false);
    table.note_job_member_removed(
        object.job.index(),
        object.exiting,
        object.thread_count as u64,
    );
    // The pid index entry dies with the object, in the same locked section.
    table.pid_index_unlink(index, object.process_id);
    publish_slot_visibility(index, &table.slots[index]);
    Some(object)
}

#[cfg(test)]
pub fn create_process(process_id: u64, state: UserProcessState) -> Option<ProcessHandle> {
    create_process_with_parent(process_id, None, state)
}

#[cfg(test)]
pub fn create_process_with_parent(
    process_id: u64,
    parent_process_id: Option<u64>,
    state: UserProcessState,
) -> Option<ProcessHandle> {
    let reservation = reserve_spawn()?;
    let handle = publish_spawn(reservation, process_id, parent_process_id, state);
    if handle.is_none() {
        let _ = cancel_spawn(reservation);
    }
    handle
}

/// Charges one more thread to `handle`. Every refusal is a distinct typed
/// reason so a thread-create failure names the limit it hit instead of
/// collapsing into "task table full".
pub fn attach_task(handle: ProcessHandle) -> Result<(), super::super::SpawnTaskError> {
    use super::super::SpawnTaskError as Refusal;
    let mut table = PROCESS_TABLE.lock();
    if !pin_owner::is_open(handle) {
        return Err(Refusal::ProcessExiting);
    }
    let job_index = {
        let object = table.lookup_object_mut(handle).ok_or(Refusal::ProcessExiting)?;
        if object.exiting {
            return Err(Refusal::ProcessExiting);
        }
        if object.exec_in_progress {
            return Err(Refusal::ProcessExecInProgress);
        }
        object.job.index()
    };
    // Admission checks only Job policy (`threads.max`) across every ancestor
    // and `Class::Thread` kernel memory below; no fixed per-process thread cap.
    if !table.admits_thread(job_index) {
        return Err(Refusal::JobThreadLimit);
    }
    let object = table.lookup_object_mut(handle).ok_or(Refusal::ProcessExiting)?;
    let ref_count = object.ref_count.checked_add(1).ok_or(Refusal::JobThreadLimit)?;
    let thread_count = object.thread_count.checked_add(1).ok_or(Refusal::JobThreadLimit)?;
    // Bill the stack to the process's Job; a Job at its thread-memory budget
    // refuses the thread with its own reason (a memory, not a count, limit).
    // Lock-free.
    if !kernel_mm::api::kmem_charge::try_charge(
        kernel_mm::api::kmem_charge::Class::Thread,
        object.job.index() as usize,
        THREAD_KMEM_BYTES,
    ) {
        return Err(Refusal::JobThreadMemory);
    }
    let job_index = object.job.index();
    object.thread_kmem += THREAD_KMEM_BYTES;
    object.ref_count = ref_count;
    object.thread_count = thread_count;
    table.note_job_member_threads(job_index, 1);
    Ok(())
}

pub fn detach_task(handle: ProcessHandle) -> Option<()> {
    let mut table = PROCESS_TABLE.lock();
    let (should_queue, exited_pid, exit_marker, detached_job, became_exiting) = {
        let object = table.lookup_object_mut(handle)?;
        if object.thread_count == 0 || object.ref_count == 0 {
            return Some(());
        }
        let was_exiting = object.exiting;
        let job_index = object.job.index();
        let final_thread_starts_exit = object.thread_count == 1 && !object.exiting;
        if final_thread_starts_exit {
            object.lifecycle_transaction_id = allocate_lifecycle_transaction_id()?;
        }
        object.thread_count -= 1;
        object.ref_count -= 1;
        if object.thread_kmem >= THREAD_KMEM_BYTES {
            object.thread_kmem -= THREAD_KMEM_BYTES;
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::Thread,
                object.job.index() as usize,
                THREAD_KMEM_BYTES,
            );
        }
        if object.thread_count == 0 {
            object.exiting = true;
        }
        let became_exiting = !was_exiting && object.exiting;
        let exited_pid = (object.thread_count == 0).then_some(object.process_id);
        let should_queue =
            object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap;
        if should_queue {
            object.queued_for_reap = true;
        }
        (
            should_queue,
            exited_pid,
            final_thread_starts_exit
                .then_some((object.mm_generation, object.lifecycle_transaction_id)),
            job_index,
            became_exiting,
        )
    };
    table.note_job_member_threads(detached_job, -1);
    if became_exiting {
        table.note_job_member_exiting(detached_job);
    }
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    if should_queue {
        table.push_reap_handle(handle);
    }
    if exited_pid.is_some() {
        // Its children are now orphans that nothing will wait for.
        table.reap_scan_pending = true;
    }
    drop(table);
    if should_queue || exited_pid.is_some() {
        super::super::kick_housekeeping();
    }
    super::super::resource_wait::notify_resource(super::super::resource_wait::RES_SIBLING_EXIT);
    if let Some(pid) = exited_pid {
        super::super::vfork_wait::complete_vfork(pid);
    }
    if let Some((mm_generation, transaction_id)) = exit_marker {
        record_lifecycle_marker(
            "lifecycle-exit-final-thread",
            handle,
            mm_generation,
            transaction_id,
        );
    }
    Some(())
}

/// Opaque lifetime identity for lock-owner probes. Unlike an address-space
/// lookup, an exec reservation is not death: no state pointer is exposed.
/// Generation zero is retired, and exhausted slots never wrap into reuse.
pub fn live_process_incarnation(process_id: u64) -> Option<u64> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |object| !object.exiting)?;
    Some((u64::from(table.slots[index].generation) << 32) | index as u64)
}

/// Process-table generation of the slot that holds `process_id`, live or
/// already exiting. Retirement publishers use it to bind a terminal record to
/// the exact incarnation that ended: the slot is retained until the process is
/// reaped, which is after every lifecycle publication, so a reused PID cannot
/// answer for an earlier generation.
pub fn process_generation_by_pid(process_id: u64) -> Option<u32> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref()?;
    Some(table.slots[index].generation)
}

pub fn parent_process_id_of(process_id: u64) -> Option<u64> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref()?.parent_process_id
}

/// One live process in a memory census.

pub enum WaitResult {
    Exited { pid: u64, status: i32 },
    StateChanged { pid: u64, status: i32 },
    Pending,
    NoMatchingChild,
}


pub fn thread_count_by_pid(process_id: u64) -> Option<usize> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref().map(|object| object.thread_count)
}

pub fn wait_for_child(
    parent_process_id: u64,
    target_pid: i64,
    include_stopped: bool,
    include_continued: bool,
) -> WaitResult {
    if target_pid == 0 || target_pid < -1 {
        return WaitResult::NoMatchingChild;
    }

    let mut table = PROCESS_TABLE.lock();
    let mut saw_child = false;
    let mut queued_handle = None;
    let mut queued_identity = None;
    let mut exited = None;

    let mut check_slot = |index: usize, slot: &mut ProcessSlot| -> bool {
        let generation = slot.generation;
        let Some(object) = slot.object.as_deref_mut() else {
            return false;
        };
        // Logical wait consumption is final even while references or threads
        // keep the physical process object alive for teardown.
        if object.parent_process_id != Some(parent_process_id) || object.waited || object.aborted {
            return false;
        }
        let pid = object.process_id;
        saw_child = true;
        if let Some(status) = object.exit_status {
            object.waited = true;
            if object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap {
                object.queued_for_reap = true;
                let handle = ProcessHandle::new(index, generation);
                queued_handle = Some(handle);
                queued_identity = Some((
                    handle,
                    object.mm_generation,
                    object.lifecycle_transaction_id,
                ));
            }
            exited = Some(WaitResult::Exited { pid, status });
            return true;
        }
        let status = match object.child_state_change {
            Some(ChildStateChange::Stopped(signal)) if include_stopped => {
                Some((i32::from(signal) << 8) | 0x7f)
            }
            Some(ChildStateChange::Continued) if include_continued => Some(0xffff),
            _ => None,
        };
        if let Some(status) = status {
            object.child_state_change = None;
            exited = Some(WaitResult::StateChanged { pid, status });
            return true;
        }
        false
    };

    if target_pid > 0 {
        if let Some(index) = table.find_pid_slot(target_pid as u64, |object| {
            object.parent_process_id == Some(parent_process_id) && !object.waited && !object.aborted
        }) {
            if let Some(slot) = table.slots.get_mut(index) {
                let _ = check_slot(index, slot);
            }
        }
    } else {
        let word_limit = table.slots.len().div_ceil(64).min(OCCUPIED_WORDS);
        'scan: for word_idx in 0..word_limit {
            let mut bits = table.occupied_mask[word_idx];
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let index = word_idx * 64 + bit;
                if let Some(slot) = table.slots.get_mut(index) {
                    if check_slot(index, slot) {
                        break 'scan;
                    }
                }
            }
        }
    }

    if let Some(handle) = queued_handle {
        table.push_reap_handle(handle);
    }

    drop(table);
    if queued_handle.is_some() {
        super::super::kick_housekeeping();
    }
    if let Some((handle, mm_generation, transaction_id)) = queued_identity {
        record_lifecycle_marker(
            "lifecycle-reap-queued",
            handle,
            mm_generation,
            transaction_id,
        );
    }

    if let Some(result) = exited {
        // Another parent thread may have armed after the exit publication but
        // before this one consumed the last matching child. It must recheck
        // eligibility (and return ECHILD), not wait for physical reclamation.
        super::super::child_wait::wake_child_waiters(parent_process_id);
        return result;
    }

    if saw_child {
        return WaitResult::Pending;
    }
    WaitResult::NoMatchingChild
}

pub fn reap_exited_processes() -> usize {
    // Consume before scanning: a concurrent last-pin release survives for
    // this scan or the next one, never gets erased after the scan.
    let pin_reap_pending = pin_owner::take_reap_notification();
    let mut reaped = 0usize;
    let (queue, queue_len, scan_all) = {
        let mut table = PROCESS_TABLE.lock();
        let queue = core::mem::replace(&mut table.reap_queue, [None; REAP_QUEUE_CAPACITY]);
        let queue_len = core::mem::replace(&mut table.reap_len, 0);
        let scan_all = core::mem::replace(&mut table.reap_scan_pending, false) || pin_reap_pending;
        (queue, queue_len, scan_all)
    };
    let mut queue_next = 0usize;
    let mut scan_next = 0usize;
    loop {
        // Each pass reclaims a bounded batch, so the table lock is never held
        // across an unbounded number of slots and the stack never scales with
        // the number of process slots.
        let mut reclaimed: [Option<Box<ProcessObject>>; REAP_BATCH] =
            [const { None }; REAP_BATCH];
        let mut markers: [Option<(ProcessHandle, u32, u64)>; REAP_BATCH] =
            [const { None }; REAP_BATCH];
        let mut reclaimed_len = 0usize;
        let finished = {
            let mut table = PROCESS_TABLE.lock();
            while queue_next < queue_len && reclaimed_len < REAP_BATCH {
                let handle = queue[queue_next];
                queue_next += 1;
                let Some(handle) = handle else { continue };
                let index = handle.index();
                let Some(slot) = table.lookup_slot_mut(handle) else {
                    continue;
                };
                let identity = slot.object.as_deref().map(|object| {
                    (handle, object.mm_generation, object.lifecycle_transaction_id)
                });
                let Some(object) = reclaim_slot(&mut table, index) else {
                    continue;
                };
                markers[reclaimed_len] = identity;
                reclaimed[reclaimed_len] = Some(object);
                reclaimed_len += 1;
            }
            let mut scanned = 0usize;
            while scan_all
                && queue_next >= queue_len
                && scan_next < table.slots.len()
                && reclaimed_len < REAP_BATCH
                && scanned < REAP_SCAN_STRIDE
            {
                let index = scan_next;
                scan_next += 1;
                scanned += 1;
                let slot = &table.slots[index];
                let handle = ProcessHandle::new(index, slot.generation);
                let identity = slot.object.as_deref().map(|object| {
                    (handle, object.mm_generation, object.lifecycle_transaction_id)
                });
                let Some(object) = reclaim_slot(&mut table, index) else {
                    continue;
                };
                markers[reclaimed_len] = identity;
                reclaimed[reclaimed_len] = Some(object);
                reclaimed_len += 1;
            }
            queue_next >= queue_len && (!scan_all || scan_next >= table.slots.len())
        };
        reaped += reclaimed_len;
        for (handle, mm_generation, transaction_id) in
            markers.into_iter().take(reclaimed_len).flatten()
        {
            record_lifecycle_marker(
                "lifecycle-reap-complete",
                handle,
                mm_generation,
                transaction_id,
            );
        }
        // Objects are destroyed after the table lock is released.
        drop(reclaimed);
        if finished {
            break;
        }
    }
    kernel_mm::api::address_space::drain_retired_address_spaces(16);
    if reaped > 0 {
        super::super::resource_wait::notify_resource(
            super::super::resource_wait::RES_PROCESS_SLOT | super::super::resource_wait::RES_JOB_PROCESS,
        );
    }
    reaped
}

