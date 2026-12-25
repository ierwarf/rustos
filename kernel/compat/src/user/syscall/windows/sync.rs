//! Windows NT synchronization primitives and real scheduler blocking wait queues.
//!
//! Replaces `wineserver` / `ntdll/unix/sync.c` with Ring0 scheduler wait/wake
//! (`arm_block_current_task` / `commit_block_current_task_and_yield` /
//! `wake_user_task`) and per-process / named NT sync objects.

use alloc::string::String;
use crate::arch::rtc::Deadline;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::windows::{
    STATUS_ABANDONED_WAIT_0, STATUS_ALERTED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NO_MEMORY, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_USER_APC, STATUS_WAIT_0, WIN32_EVENT_HANDLE_BASE,
    WIN32_FD_HANDLE_BASE, WIN32_JOB_HANDLE_BASE, WIN32_KEY_HANDLE_BASE, WIN32_PROCESS_HANDLE_BASE,
    WIN32_SECTION_HANDLE_BASE, WIN32_THREAD_HANDLE_BASE, WIN32_IOCP_HANDLE_BASE,
};

use super::nt_dispatch::{current_filetime_100ns, write_user_u64};
use crate::multitask;
use crate::user::process_state::{Win32ProcessObjects, Win32SyncObject};
#[cfg(test)]
use crate::user::process_state::{Win32SyncBody, Win32SyncHandle};
#[cfg(test)]
use alloc::sync::Arc;
#[cfg(test)]
use rustos_user_abi::windows::{WIN32_MUTANT_HANDLE_BASE, WIN32_SEMAPHORE_HANDLE_BASE};
use crate::user::sysops::usermem;

pub(super) mod apc;
mod iocp;
mod objects;
mod timers;
mod winsrv_wake;

pub(in crate::user::syscall) use winsrv_wake::{
    WakeError as WinsrvWakeError, publish as winsrv_publish_event, signal as winsrv_signal_event,
};
pub(super) use iocp::{
    current_iocp_object as resolve_iocp_object, nt_create_io_completion, nt_query_io_completion,
    nt_remove_io_completion, nt_remove_io_completion_ex, nt_set_io_completion,
    post_completion as post_iocp_completion,
};
pub(super) use timers::{nt_cancel_timer, nt_create_timer, nt_query_timer, nt_set_timer};
pub(super) use objects::{
    close_handle as close_sync_handle, duplicate_handle as duplicate_sync_handle,
    modify_event_object, nt_create_event, nt_create_or_open_mutant, nt_create_or_open_semaphore,
    nt_modify_event, nt_query_event, nt_query_mutant, nt_query_semaphore, nt_release_mutant,
    nt_release_semaphore, nt_signal_and_wait, resolve_event_object,
};

const MAX_WAIT_OBJECTS: usize = 64;
/// One more than the handle limit: an alertable wait also waits on the APC queue.
const WAIT_TARGET_SLOTS: usize = MAX_WAIT_OBJECTS + 1;
const SYNC_WAITERS_CAPACITY: usize = 256;
/// Thread/process exits announced by `notify_task_exited` that a waiter may
/// still observe as alive (see `WaiterTable::announced_exits`).
const ANNOUNCED_EXITS_CAPACITY: usize = 64;
const ALERT_SLOTS_CAPACITY: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WaitTarget {
    None,
    Handle { pid: u64, handle: u64 },
    /// A shared sync object (`Win32SyncObject::id`); the same object is the
    /// target whichever process or handle reached it.
    Object { id: u64 },
    AlertTid { tid: u64 },
    Keyed { pid: u64, key: u64, release: bool },
    ThreadExit { tid: u64 },
    ProcessExit { pid: u64 },
    Job { job_id: u64 },
}

#[derive(Clone, Copy, Debug)]
struct SyncWaiter {
    task_id: u64,
    count: usize,
    targets: [WaitTarget; WAIT_TARGET_SLOTS],
    completed: bool,
}

static WIN32_SYNC_WAITERS: TrackedSpinLock<
    WaiterTable,
    { LockClass::FutexWaiter as u8 },
> = TrackedSpinLock::new(WaiterTable::new());

#[derive(Clone, Copy, Debug)]
struct ThreadAlertFlag {
    tid: u64,
    alerted: bool,
}

static WIN32_THREAD_ALERTS: TrackedSpinLock<
    [Option<ThreadAlertFlag>; ALERT_SLOTS_CAPACITY],
    { LockClass::FutexWaiter as u8 },
> = TrackedSpinLock::new([None; ALERT_SLOTS_CAPACITY]);

fn normalize_sync_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub(super) fn deadline_from_nt_timeout(timeout_ptr: u64) -> Result<Option<(Deadline, bool)>, u64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let raw_100ns = usermem::read_current_user_struct::<i64>(timeout_ptr)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    if raw_100ns == 0 {
        return Ok(Some((Deadline::now(), true)));
    }
    let delta_100ns: u64 = if raw_100ns < 0 {
        raw_100ns.unsigned_abs()
    } else {
        let now_ft = current_filetime_100ns();
        if raw_100ns <= now_ft {
            return Ok(Some((Deadline::now(), true)));
        }
        (raw_100ns - now_ft) as u64
    };
    let wait_nanos = delta_100ns.saturating_mul(100);
    Ok(Some((Deadline::after_nanos(wait_nanos), false)))
}

fn wake_tasks(tids: &[u64]) {
    for &tid in tids {
        if tid != 0 {
            let _ = multitask::wake_user_task(tid);
        }
    }
}

/// Parked waiters, one per blocked task. `occupied` is a bitmap of the slots in
/// use, so a wake, a registration or a removal visits only live waiters instead
/// of probing (and, for `Option<SyncWaiter>`, copying) all 256 large slots.
struct WaiterTable {
    slots: [Option<SyncWaiter>; SYNC_WAITERS_CAPACITY],
    occupied: [u64; SYNC_WAITERS_CAPACITY / 64],
    /// The most recent `ThreadExit`/`ProcessExit` announcements, oldest
    /// overwritten first. An entry only has to outlive the short span between
    /// the announcement and the task's retirement, after which the liveness
    /// probe reports the exit by itself. Task ids are never reused, so an old
    /// entry cannot match a new task.
    announced_exits: [WaitTarget; ANNOUNCED_EXITS_CAPACITY],
    next_announced: usize,
}

impl WaiterTable {
    const fn new() -> Self {
        Self {
            slots: [None; SYNC_WAITERS_CAPACITY],
            occupied: [0; SYNC_WAITERS_CAPACITY / 64],
            announced_exits: [WaitTarget::None; ANNOUNCED_EXITS_CAPACITY],
            next_announced: 0,
        }
    }

    fn announce_exit(&mut self, target: WaitTarget) {
        if self.exit_announced(target) {
            return;
        }
        self.announced_exits[self.next_announced] = target;
        self.next_announced = (self.next_announced + 1) % ANNOUNCED_EXITS_CAPACITY;
    }

    fn exit_announced(&self, target: WaitTarget) -> bool {
        target != WaitTarget::None && self.announced_exits.contains(&target)
    }

    /// Indices of the live slots, in ascending order.
    fn live(&self) -> impl Iterator<Item = usize> + use<> {
        // A copy of the 32-byte bitmap, so callers may mutate the slots while
        // walking it; a slot cleared meanwhile reads back as `None`.
        let occupied = self.occupied;
        (0..occupied.len()).flat_map(move |word_index| {
            let mut bits = occupied[word_index];
            core::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                Some(word_index * 64 + bit)
            })
        })
    }

    fn slot_of(&self, task_id: u64) -> Option<usize> {
        self.live().find(|&index| self.slots[index].as_ref().is_some_and(|w| w.task_id == task_id))
    }

    fn first_free(&self) -> Option<usize> {
        self.occupied.iter().enumerate().find_map(|(word_index, word)| {
            (*word != u64::MAX).then(|| word_index * 64 + (!*word).trailing_zeros() as usize)
        })
    }

    fn set_occupied(&mut self, index: usize, live: bool) {
        let (word, bit) = (index / 64, 1_u64 << (index % 64));
        if live {
            self.occupied[word] |= bit;
        } else {
            self.occupied[word] &= !bit;
        }
    }

    /// Registers `waiter`, replacing the task's previous entry. `false` when
    /// the table is full.
    fn insert(&mut self, waiter: SyncWaiter) -> bool {
        let Some(index) = self.slot_of(waiter.task_id).or_else(|| self.first_free()) else {
            return false;
        };
        self.slots[index] = Some(waiter);
        self.set_occupied(index, true);
        true
    }

    /// Removes the task's entry and reports whether it was still incomplete.
    fn remove_task(&mut self, task_id: u64) -> Option<bool> {
        let index = self.slot_of(task_id)?;
        let completed = self.slots[index].take().is_some_and(|w| w.completed);
        self.set_occupied(index, false);
        Some(!completed)
    }
}

/// Elects up to `max_wake` waiters matching `pred`. The caller holds the sync
/// lock, so an object state change and the election are one step.
fn collect_locked<F>(table: &mut WaiterTable, mut pred: F, max_wake: usize) -> Vec<u64>
where
    F: FnMut(&SyncWaiter) -> bool,
{
    let mut wakes = Vec::new();
    for index in table.live() {
        let Some(waiter) = table.slots[index].as_mut() else {
            continue;
        };
        if !waiter.completed && pred(waiter) {
            waiter.completed = true;
            wakes.push(waiter.task_id);
            if wakes.len() >= max_wake {
                break;
            }
        }
    }
    wakes
}

fn collect_waiters_matching<F>(pred: F, max_wake: usize) -> Vec<u64>
where
    F: FnMut(&SyncWaiter) -> bool,
{
    collect_locked(&mut WIN32_SYNC_WAITERS.lock(), pred, max_wake)
}

fn clear_sync_waiter(task_id: u64) {
    let _ = WIN32_SYNC_WAITERS.lock().remove_task(task_id);
}

fn register_locked(table: &mut WaiterTable, waiter: SyncWaiter) -> bool {
    table.insert(waiter)
}

fn register_sync_waiter(waiter: SyncWaiter) -> bool {
    register_locked(&mut WIN32_SYNC_WAITERS.lock(), waiter)
}

/// Wakes any thread waiting in `NtWaitForSingleObject`/`NtWaitForMultipleObjects`
/// on the given exiting `tid` or `pid`.
///
/// Callers announce the exit before the task retires, so the task can still
/// read as alive afterwards. The exit is therefore recorded in the waiter
/// table in the same critical section that collects the waiters; a later
/// waiter checks that record under the same lock, so it either is collected
/// here or sees the exit and does not sleep.
pub(super) fn notify_task_exited(pid: u64, tid: u64, process_exiting: bool) {
    apc::discard_thread(tid);
    let mut table = WIN32_SYNC_WAITERS.lock();
    if tid != 0 {
        table.announce_exit(WaitTarget::ThreadExit { tid });
    }
    if process_exiting {
        table.announce_exit(WaitTarget::ProcessExit { pid });
    }
    let wakes = collect_locked(
        &mut table,
        |w| {
            w.targets[..w.count].iter().any(|t| match *t {
                WaitTarget::ThreadExit { tid: target_tid } => target_tid == tid,
                WaitTarget::ProcessExit { pid: target_pid } => {
                    process_exiting && target_pid == pid
                }
                _ => false,
            })
        },
        SYNC_WAITERS_CAPACITY,
    );
    drop(table);
    wake_tasks(&wakes);
}

pub(super) fn wake_job_waiters(job_id: u64) {
    let wakes = collect_waiters_matching(
        |w| {
            w.targets[..w.count]
                .iter()
                .any(|t| matches!(*t, WaitTarget::Job { job_id: id } if id == job_id))
        },
        SYNC_WAITERS_CAPACITY,
    );
    wake_tasks(&wakes);
}

pub(super) fn wake_handle_waiters(pid: u64, handle: u64) {
    let wakes = collect_waiters_matching(
        |w| {
            w.targets[..w.count]
                .iter()
                .any(|t| matches!(*t, WaitTarget::Handle { pid: wp, handle: wh } if wp == pid && wh == handle))
        },
        SYNC_WAITERS_CAPACITY,
    );
    wake_tasks(&wakes);
}

pub(super) fn wake_alert_waiter(tid: u64) {
    let wakes = collect_waiters_matching(
        |w| {
            w.targets[..w.count]
                .iter()
                .any(|t| matches!(*t, WaitTarget::AlertTid { tid: wt } if wt == tid))
        },
        1,
    );
    wake_tasks(&wakes);
}

fn is_sync_handle(h: u64) -> bool {
    (WIN32_EVENT_HANDLE_BASE..WIN32_IOCP_HANDLE_BASE).contains(&h)
}

fn is_thread_handle(h: u64) -> bool {
    (WIN32_THREAD_HANDLE_BASE..WIN32_PROCESS_HANDLE_BASE).contains(&h)
}

fn is_process_handle(h: u64) -> bool {
    (WIN32_PROCESS_HANDLE_BASE..WIN32_JOB_HANDLE_BASE).contains(&h)
}

fn is_job_handle(h: u64) -> bool {
    (WIN32_JOB_HANDLE_BASE..WIN32_KEY_HANDLE_BASE).contains(&h)
}

/// What a wait needs to know about one handle. Sync objects are read later,
/// under the sync lock; everything else is monotonic or immutable, so it is
/// sampled before the lock without a lost-wake window.
enum Probe<'a> {
    Sync(&'a Win32SyncObject),
    Ready(bool),
    /// A thread or process: retired when sampled, or its exit was announced
    /// to the waiter table (read under the table lock).
    Exit { retired: bool, target: WaitTarget },
}

impl Probe<'_> {
    fn signaled(&self, tid: u64, table: &WaiterTable) -> bool {
        match self {
            Probe::Sync(object) => objects::signaled(object, tid),
            Probe::Ready(ready) => *ready,
            Probe::Exit { retired, target } => *retired || table.exit_announced(*target),
        }
    }

    /// Returns `true` for an abandoned mutant.
    fn acquire(&self, tid: u64) -> bool {
        match self {
            Probe::Sync(object) => objects::acquire(object, tid),
            Probe::Ready(_) | Probe::Exit { .. } => false,
        }
    }
}

fn probe<'a>(objs: &'a Win32ProcessObjects, handle: u64) -> Result<Probe<'a>, u64> {
    if is_sync_handle(handle) {
        let entry = objs
            .sync
            .iter()
            .find(|entry| entry.handle == handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        return Ok(Probe::Sync(&entry.object));
    }
    if is_thread_handle(handle) {
        let Some(th) = objs.threads.iter().find(|t| t.handle == handle) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        return Ok(Probe::Exit {
            retired: !multitask::is_user_task_alive(th.tid),
            target: WaitTarget::ThreadExit { tid: th.tid },
        });
    }
    if is_process_handle(handle) {
        let Some(pr) = objs.processes.iter().find(|p| p.handle == handle) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        return Ok(Probe::Exit {
            retired: multitask::user_target_abi_if_alive(pr.pid, 0).is_none(),
            target: WaitTarget::ProcessExit { pid: pr.pid },
        });
    }
    if is_job_handle(handle) {
        let Some(job) = objs.jobs.iter().find(|j| j.handle == handle) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        return Ok(Probe::Ready(super::job::is_job_signaled(job.job_id)));
    }
    if (WIN32_FD_HANDLE_BASE..WIN32_SECTION_HANDLE_BASE).contains(&handle) {
        let cur_pid = multitask::current_user_process_id().unwrap_or(0);
        if super::dir_notify::has_pending_for_handle(cur_pid, handle) {
            return Ok(Probe::Ready(super::dir_notify::is_ready_for_handle(cur_pid, handle)));
        }
        return Ok(Probe::Ready(true));
    }
    Err(STATUS_INVALID_HANDLE)
}

fn target_for_handle(objs: &Win32ProcessObjects, pid: u64, handle: u64) -> Result<WaitTarget, u64> {
    if is_sync_handle(handle) {
        let entry = objs
            .sync
            .iter()
            .find(|entry| entry.handle == handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(objects::wait_target(&entry.object))
    } else if is_thread_handle(handle) {
        let th = objs
            .threads
            .iter()
            .find(|t| t.handle == handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(WaitTarget::ThreadExit { tid: th.tid })
    } else if is_process_handle(handle) {
        let pr = objs
            .processes
            .iter()
            .find(|p| p.handle == handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(WaitTarget::ProcessExit { pid: pr.pid })
    } else if is_job_handle(handle) {
        let job = objs
            .jobs
            .iter()
            .find(|j| j.handle == handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(WaitTarget::Job { job_id: job.job_id })
    } else if (WIN32_FD_HANDLE_BASE..WIN32_SECTION_HANDLE_BASE).contains(&handle) {
        Ok(WaitTarget::Handle { pid, handle })
    } else {
        Err(STATUS_INVALID_HANDLE)
    }
}

pub(super) fn nt_wait_for_single_object(handle: u64, alertable: bool, timeout_ptr: u64) -> u64 {
    wait_handles_blocking(&[handle], false, alertable, timeout_ptr)
}

pub(super) fn nt_wait_for_multiple_objects(
    count: u64,
    handles_ptr: u64,
    wait_type: u64,
    alertable: bool,
    timeout_ptr: u64,
) -> u64 {
    let count = count as usize;
    if count == 0 || count > MAX_WAIT_OBJECTS || handles_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let wait_all = wait_type == 0; // WaitAll = 0, WaitAny = 1
    let mut raw = [0_u8; MAX_WAIT_OBJECTS * 8];
    let byte_len = count * 8;
    if usermem::copy_from_current_user_exact(handles_ptr, &mut raw[..byte_len]).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut handles = [0_u64; MAX_WAIT_OBJECTS];
    for (idx, chunk) in raw[..byte_len].chunks_exact(8).enumerate() {
        handles[idx] = u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8]));
    }
    wait_handles_blocking(&handles[..count], wait_all, alertable, timeout_ptr)
}

/// Completes the wait if it can, consuming every acquired object. All sync
/// objects are examined and consumed under the sync lock, so a `WaitAll` is one
/// step even when its objects belong to different processes.
fn satisfy_locked(
    table: &WaiterTable,
    probes: &[Option<Probe<'_>>],
    cur_tid: u64,
    wait_all: bool,
) -> Option<u64> {
    let probes = || probes.iter().flatten();
    if wait_all {
        if !probes().all(|probe| probe.signaled(cur_tid, table)) {
            return None;
        }
        let abandoned = probes().fold(false, |abandoned, probe| probe.acquire(cur_tid) | abandoned);
        return Some(if abandoned {
            STATUS_ABANDONED_WAIT_0
        } else {
            STATUS_WAIT_0
        });
    }
    let (index, probe) = probes()
        .enumerate()
        .find(|(_, probe)| probe.signaled(cur_tid, table))?;
    let base = if probe.acquire(cur_tid) {
        STATUS_ABANDONED_WAIT_0
    } else {
        STATUS_WAIT_0
    };
    Some(base + index as u64)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WaitMode {
    /// Complete now or report `None`.
    Poll,
    /// Complete now or leave the caller registered as a waiter, atomically.
    Block,
}

fn wait_attempt(
    objs: &Win32ProcessObjects,
    pid: u64,
    cur_tid: u64,
    handles: &[u64],
    wait_all: bool,
    mode: WaitMode,
    alertable: bool,
    timer_due_ns: &mut Option<u64>,
) -> Result<Option<u64>, u64> {
    let mut probes: [Option<Probe<'_>>; MAX_WAIT_OBJECTS] = [const { None }; MAX_WAIT_OBJECTS];
    for (slot, &handle) in probes.iter_mut().zip(handles) {
        *slot = Some(probe(objs, handle)?);
    }
    let mut waiter = SyncWaiter {
        task_id: cur_tid,
        count: handles.len(),
        targets: [WaitTarget::None; WAIT_TARGET_SLOTS],
        completed: false,
    };
    if mode == WaitMode::Block {
        for (target, &handle) in waiter.targets.iter_mut().zip(handles) {
            *target = target_for_handle(objs, pid, handle)?;
        }
        if alertable {
            // An alertable wait also ends when an APC is queued for this thread.
            waiter.targets[handles.len()] = WaitTarget::AlertTid { tid: cur_tid };
            waiter.count += 1;
        }
    }
    let mut table = WIN32_SYNC_WAITERS.lock();
    if let Some(status) = satisfy_locked(&table, &probes[..handles.len()], cur_tid, wait_all) {
        return Ok(Some(status));
    }
    // The APC test shares this critical section with the registration below, and
    // a producer queues before it takes the table lock to wake, so an APC is
    // either seen here or finds the registered waiter.
    if alertable && apc::has_pending(cur_tid) {
        return Ok(Some(STATUS_USER_APC));
    }
    // A timer signals by the clock, not by an event another thread raises, so
    // the sleep has to end at its next expiry.
    *timer_due_ns = probes[..handles.len()]
        .iter()
        .flatten()
        .filter_map(|probe| match probe {
            Probe::Sync(object) => objects::timer_due_ns(object),
            Probe::Ready(_) | Probe::Exit { .. } => None,
        })
        .min();
    if mode == WaitMode::Block && !register_locked(&mut table, waiter) {
        return Err(STATUS_NO_MEMORY);
    }
    Ok(None)
}

fn wait_handles_blocking(handles: &[u64], wait_all: bool, alertable: bool, timeout_ptr: u64) -> u64 {
    let deadline = match deadline_from_nt_timeout(timeout_ptr) {
        Ok(d) => d,
        Err(status) => return status,
    };
    let pid = multitask::current_user_process_id().unwrap_or(0);
    let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
    if cur_tid == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    loop {
        super::dir_notify::flush_ready_for_current_process();
        let mut timer_due_ns = None;
        while !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(cur_tid) {
                return STATUS_INVALID_PARAMETER;
            }
            if let Some((tick, _)) = deadline
                && tick.reached()
            {
                return STATUS_TIMEOUT;
            }
            multitask::cond_resched();
        }

        let zero_timeout = matches!(deadline, Some((_, true)));
        let mode = if zero_timeout { WaitMode::Poll } else { WaitMode::Block };
        let reg_outcome: Result<Option<u64>, u64> = multitask::with_current_user_process_state_mut(
            |_, _, st| match wait_attempt(
                st.win32_objects(),
                pid,
                cur_tid,
                handles,
                wait_all,
                mode,
                alertable,
                &mut timer_due_ns,
            ) {
                Ok(None) if zero_timeout => Err(STATUS_TIMEOUT),
                other => other,
            },
        )
        .unwrap_or(Err(STATUS_INVALID_HANDLE));

        match reg_outcome {
            Ok(Some(status)) => {
                let _ = multitask::cancel_block_current_task();
                return status;
            }
            Err(status) => {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return status;
            }
            Ok(None) => {}
        }

        if let Some((tick, _)) = deadline
            && tick.reached()
        {
            clear_sync_waiter(cur_tid);
            let _ = multitask::cancel_block_current_task();
            return STATUS_TIMEOUT;
        }
        // Sleep to the earlier of the caller's deadline and the next timer expiry.
        let wake_at = match (deadline, timer_due_ns) {
            (Some((tick, _)), Some(due)) => Some(Deadline::at_monotonic_nanos(due.min(tick.as_nanos()))),
            (Some((tick, _)), None) => Some(tick),
            (None, Some(due)) => Some(Deadline::at_monotonic_nanos(due)),
            (None, None) => None,
        };
        if let Some(wake_at) = wake_at
            && !crate::arch::rtc::arm_sleep_waiter_until(cur_tid, wake_at)
        {
            clear_sync_waiter(cur_tid);
            let _ = multitask::cancel_block_current_task();
            return STATUS_NO_MEMORY;
        }

        let committed = multitask::commit_block_current_task_and_yield();
        clear_sync_waiter(cur_tid);
        if wake_at.is_some() {
            crate::arch::rtc::disarm_sleep_waiter(cur_tid);
        }
        if committed.is_none() {
            return STATUS_INVALID_PARAMETER;
        }
        if let Some((tick, _)) = deadline
            && tick.reached()
        {
            // One final check in case the object became signaled just as the deadline fired.
            let final_check = multitask::with_current_user_process_state_mut(|_, _, st| {
                wait_attempt(
                    st.win32_objects(),
                    pid,
                    cur_tid,
                    handles,
                    wait_all,
                    WaitMode::Poll,
                    alertable,
                    &mut None,
                )
            })
            .unwrap_or(Ok(None));
            if let Ok(Some(status)) = final_check {
                return status;
            }
            return STATUS_TIMEOUT;
        }
    }
}

fn take_thread_alert(tid: u64) -> bool {
    let mut alerts = WIN32_THREAD_ALERTS.lock();
    for slot in alerts.iter_mut() {
        if let Some(entry) = slot.as_mut()
            && entry.tid == tid
        {
            let was = entry.alerted;
            entry.alerted = false;
            return was;
        }
    }
    false
}

fn set_thread_alert(tid: u64) {
    if try_set_thread_alert(tid) {
        return;
    }
    // A thread that exits (or is killed) never clears its flag, so the fixed
    // table would fill with dead tids and silently drop later alerts. Reclaim
    // entries of threads that no longer exist, then retry once. Liveness is
    // queried with the table lock released.
    let mut tids = [0_u64; ALERT_SLOTS_CAPACITY];
    for (copy, slot) in tids.iter_mut().zip(WIN32_THREAD_ALERTS.lock().iter()) {
        *copy = slot.as_ref().map_or(0, |entry| entry.tid);
    }
    for dead in tids
        .into_iter()
        .filter(|&t| t != 0 && !multitask::is_user_task_alive(t))
    {
        let mut alerts = WIN32_THREAD_ALERTS.lock();
        for slot in alerts.iter_mut() {
            if slot.as_ref().is_some_and(|entry| entry.tid == dead) {
                *slot = None;
            }
        }
    }
    let _ = try_set_thread_alert(tid);
}

fn try_set_thread_alert(tid: u64) -> bool {
    let mut alerts = WIN32_THREAD_ALERTS.lock();
    for slot in alerts.iter_mut() {
        if let Some(entry) = slot.as_mut()
            && entry.tid == tid
        {
            entry.alerted = true;
            return true;
        }
    }
    for slot in alerts.iter_mut() {
        if slot.is_none() {
            *slot = Some(ThreadAlertFlag { tid, alerted: true });
            return true;
        }
    }
    false
}

pub(super) fn nt_alert_thread_by_thread_id(tid: u64) -> u64 {
    if tid == 0 || !multitask::is_user_task_alive(tid) {
        return STATUS_INVALID_HANDLE;
    }
    set_thread_alert(tid);
    let wakes = collect_waiters_matching(
        |w| {
            w.targets[..w.count]
                .iter()
                .any(|t| matches!(*t, WaitTarget::AlertTid { tid: wt } if wt == tid))
        },
        1,
    );
    wake_tasks(&wakes);
    STATUS_SUCCESS
}

pub(super) fn nt_alert_multiple_thread_by_thread_id(tids_ptr: u64, count: u32) -> u64 {
    if count == 0 {
        return STATUS_SUCCESS;
    }
    if tids_ptr == 0 {
        return 0xC000_0005; // STATUS_ACCESS_VIOLATION
    }
    if count > 256 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut raw = alloc::vec![0_u8; (count as usize) * 8];
    if usermem::copy_from_current_user_exact(tids_ptr, &mut raw).is_err() {
        return 0xC000_0005; // STATUS_ACCESS_VIOLATION
    }
    let mut tids = Vec::with_capacity(count as usize);
    for chunk in raw.chunks_exact(8) {
        let Some(tid_bytes) = chunk.first_chunk::<8>() else {
            return STATUS_INVALID_PARAMETER;
        };
        let tid = u64::from_le_bytes(*tid_bytes);
        if tid == 0 || !multitask::is_user_task_alive(tid) {
            return 0xC000_000B; // STATUS_INVALID_CID
        }
        tids.push(tid);
    }
    for tid in tids {
        set_thread_alert(tid);
        let wakes = collect_waiters_matching(
            |w| {
                w.targets[..w.count]
                    .iter()
                    .any(|t| matches!(*t, WaitTarget::AlertTid { tid: wt } if wt == tid))
            },
            1,
        );
        wake_tasks(&wakes);
    }
    STATUS_SUCCESS
}

pub(super) fn nt_test_alert() -> u64 {
    let tid = multitask::current_user_thread_id().unwrap_or(0);
    if tid != 0 && take_thread_alert(tid) {
        STATUS_ALERTED
    } else {
        STATUS_SUCCESS
    }
}

/// Queues a user APC for `tid` and wakes the thread if it sits in an alertable
/// wait. The queue entry is published before the waiter table is consulted, and
/// an alertable wait checks the queue under that table's lock before it
/// registers, so the APC is either seen by the wait or finds its registration.
pub(super) fn queue_user_apc(tid: u64, func: u64, args: [u64; 3]) -> u64 {
    apc::queue_then_notify(tid, apc::Apc { func, args }, multitask::is_user_task_alive, || {
        let wakes = collect_waiters_matching(
            |w| {
                w.targets[..w.count]
                    .iter()
                    .any(|t| matches!(*t, WaitTarget::AlertTid { tid: wt } if wt == tid))
            },
            1,
        );
        wake_tasks(&wakes);
    }).map_or_else(|status| status, |()| STATUS_SUCCESS)
}

/// `NtDelayExecution` with `Alertable`: sleeps for the interval, or until a user
/// APC is queued for the thread (`STATUS_USER_APC`).
pub(super) fn nt_delay_alertable(interval_ptr: u64) -> u64 {
    if interval_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    match wait_handles_blocking(&[], false, true, interval_ptr) {
        STATUS_TIMEOUT => STATUS_SUCCESS,
        status => status,
    }
}

pub(super) fn nt_wait_for_alert_by_thread_id(_addr: u64, timeout_ptr: u64) -> u64 {
    let deadline = match deadline_from_nt_timeout(timeout_ptr) {
        Ok(d) => d,
        Err(status) => return status,
    };
    let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
    if cur_tid == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    loop {
        if take_thread_alert(cur_tid) {
            return STATUS_ALERTED;
        }
        if matches!(deadline, Some((_, true))) {
            return STATUS_TIMEOUT;
        }
        while !multitask::arm_block_current_task() {
            if let Some((tick, _)) = deadline
                && tick.reached()
            {
                return STATUS_TIMEOUT;
            }
            multitask::cond_resched();
        }
        if take_thread_alert(cur_tid) {
            let _ = multitask::cancel_block_current_task();
            return STATUS_ALERTED;
        }
        let mut targets = [WaitTarget::None; WAIT_TARGET_SLOTS];
        targets[0] = WaitTarget::AlertTid { tid: cur_tid };
        if !register_sync_waiter(SyncWaiter {
            task_id: cur_tid,
            count: 1,
            targets,
            completed: false,
        }) {
            let _ = multitask::cancel_block_current_task();
            return STATUS_NO_MEMORY;
        }
        // An alert raised after the check above but before the registration
        // found no waiter to wake; the flag is the only trace of it.
        if take_thread_alert(cur_tid) {
            clear_sync_waiter(cur_tid);
            let _ = multitask::cancel_block_current_task();
            return STATUS_ALERTED;
        }
        if let Some((tick, _)) = deadline {
            if tick.reached() {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return STATUS_TIMEOUT;
            }
            if !crate::arch::rtc::arm_sleep_waiter_until(cur_tid, tick) {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return STATUS_NO_MEMORY;
            }
        }
        let committed = multitask::commit_block_current_task_and_yield();
        clear_sync_waiter(cur_tid);
        if deadline.is_some() {
            crate::arch::rtc::disarm_sleep_waiter(cur_tid);
        }
        if committed.is_none() {
            return STATUS_INVALID_PARAMETER;
        }
        if take_thread_alert(cur_tid) {
            return STATUS_ALERTED;
        }
        if let Some((tick, _)) = deadline
            && tick.reached()
        {
            return STATUS_TIMEOUT;
        }
    }
}

pub(super) fn nt_open_keyed_event(handle_ptr: u64) -> u64 {
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    write_user_u64(handle_ptr, WIN32_EVENT_HANDLE_BASE)
}

pub(super) fn nt_keyed_event_op(key: u64, timeout_ptr: u64, is_release: bool) -> u64 {
    if (key & 1) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let deadline = match deadline_from_nt_timeout(timeout_ptr) {
        Ok(d) => d,
        Err(status) => return status,
    };
    let pid = multitask::current_user_process_id().unwrap_or(0);
    let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
    if cur_tid == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    // Check if an opposite-side partner (`Wait` vs `Release`) is already waiting on `(pid, key)`.
    let partner_wakes = collect_waiters_matching(
        |w| {
            w.targets[..w.count].iter().any(|t| {
                matches!(*t, WaitTarget::Keyed { pid: wp, key: wk, release } if wp == pid && wk == key && release != is_release)
            })
        },
        1,
    );
    if !partner_wakes.is_empty() {
        wake_tasks(&partner_wakes);
        return STATUS_SUCCESS;
    }
    if matches!(deadline, Some((_, true))) {
        return STATUS_TIMEOUT;
    }

    while !multitask::arm_block_current_task() {
        if let Some((tick, _)) = deadline
            && tick.reached()
        {
            return STATUS_TIMEOUT;
        }
        multitask::cond_resched();
    }
    let partner_wakes = collect_waiters_matching(
        |w| {
            w.targets[..w.count].iter().any(|t| {
                matches!(*t, WaitTarget::Keyed { pid: wp, key: wk, release } if wp == pid && wk == key && release != is_release)
            })
        },
        1,
    );
    if !partner_wakes.is_empty() {
        let _ = multitask::cancel_block_current_task();
        wake_tasks(&partner_wakes);
        return STATUS_SUCCESS;
    }
    let mut targets = [WaitTarget::None; WAIT_TARGET_SLOTS];
    targets[0] = WaitTarget::Keyed {
        pid,
        key,
        release: is_release,
    };
    if !register_sync_waiter(SyncWaiter {
        task_id: cur_tid,
        count: 1,
        targets,
        completed: false,
    }) {
        let _ = multitask::cancel_block_current_task();
        return STATUS_NO_MEMORY;
    }
    if let Some((tick, _)) = deadline {
        if !crate::arch::rtc::arm_sleep_waiter_until(cur_tid, tick) {
            clear_sync_waiter(cur_tid);
            let _ = multitask::cancel_block_current_task();
            return STATUS_NO_MEMORY;
        }
    }
    let _ = multitask::commit_block_current_task_and_yield();
    let still_waiting = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let found_incomplete = table.remove_task(cur_tid).unwrap_or(false);
        found_incomplete
    };
    if deadline.is_some() {
        crate::arch::rtc::disarm_sleep_waiter(cur_tid);
    }
    if still_waiting
        && deadline.is_some_and(|(tick, _)| tick.reached())
    {
        return STATUS_TIMEOUT;
    }
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_alerts_of_dead_threads_never_exhaust_the_table() {
        const DEAD_BASE: u64 = 0x7e57_0000_0000;
        {
            let mut alerts = WIN32_THREAD_ALERTS.lock();
            for (index, slot) in alerts.iter_mut().enumerate() {
                *slot = Some(ThreadAlertFlag { tid: DEAD_BASE + index as u64, alerted: true });
            }
        }
        let fresh = DEAD_BASE + 0xffff;
        set_thread_alert(fresh);
        assert!(take_thread_alert(fresh), "a full table of dead tids must not drop a new alert");
        let mut alerts = WIN32_THREAD_ALERTS.lock();
        alerts.iter_mut().for_each(|slot| *slot = None);
    }

    fn sync_handle(objs: &mut Win32ProcessObjects, handle: u64, object: Arc<Win32SyncObject>) {
        objs.sync.push(Win32SyncHandle { handle, object });
    }

    fn attempt(objs: &Win32ProcessObjects, tid: u64, handles: &[u64], all: bool) -> Result<Option<u64>, u64> {
        wait_attempt(objs, 1, tid, handles, all, WaitMode::Poll, false, &mut None)
    }

    #[test]
    fn an_announced_exit_signals_a_thread_or_process_that_still_reads_alive() {
        let mut table = WaiterTable::new();
        let thread = Probe::Exit { retired: false, target: WaitTarget::ThreadExit { tid: 77 } };
        let process = Probe::Exit { retired: false, target: WaitTarget::ProcessExit { pid: 76 } };
        assert!(!thread.signaled(1, &table) && !process.signaled(1, &table));
        table.announce_exit(WaitTarget::ThreadExit { tid: 77 });
        assert!(thread.signaled(1, &table), "the exit is announced before the thread retires");
        assert!(!process.signaled(1, &table), "a thread exit is not its process's exit");
        table.announce_exit(WaitTarget::ProcessExit { pid: 76 });
        assert!(process.signaled(1, &table));
        // The ring keeps the newest announcements; a repeat does not take a slot.
        table.announce_exit(WaitTarget::ProcessExit { pid: 76 });
        for tid in 1000..1000 + ANNOUNCED_EXITS_CAPACITY as u64 - 1 {
            table.announce_exit(WaitTarget::ThreadExit { tid });
        }
        assert!(!thread.signaled(1, &table) && process.signaled(1, &table));
        assert!(!table.exit_announced(WaitTarget::None));
    }

    #[test]
    fn wait_satisfaction_tracks_event_mutant_and_semaphore() {
        let mut objs = Win32ProcessObjects::default();
        let (event, mutant, semaphore) = (
            WIN32_EVENT_HANDLE_BASE + 1,
            WIN32_MUTANT_HANDLE_BASE + 1,
            WIN32_SEMAPHORE_HANDLE_BASE + 1,
        );
        sync_handle(&mut objs, event, Win32SyncObject::event(None, false, true));
        sync_handle(&mut objs, mutant, Win32SyncObject::mutant(None, None));
        sync_handle(&mut objs, semaphore, Win32SyncObject::semaphore(None, 2, 2));
        let handles = [event, mutant, semaphore];

        assert_eq!(attempt(&objs, 42, &handles, true), Ok(Some(STATUS_WAIT_0)));
        // WaitAll must now fail because the auto-reset event was consumed,
        // and the failed attempt must not have consumed anything else.
        assert_eq!(attempt(&objs, 42, &handles, true), Ok(None));
        let Win32SyncBody::Semaphore { count, .. } = objs.sync[2].object.body() else { panic!() };
        assert_eq!(count.load(core::sync::atomic::Ordering::Relaxed), 1);
        // Another thread cannot take the mutant held by tid 42; tid 42 can.
        assert_eq!(attempt(&objs, 99, &[mutant], false), Ok(None));
        assert_eq!(attempt(&objs, 42, &[mutant], false), Ok(Some(STATUS_WAIT_0)));
        let Win32SyncBody::Mutant { recursion, .. } = objs.sync[1].object.body() else { panic!() };
        assert_eq!(recursion.load(core::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(attempt(&objs, 42, &[0xdead_beef], false), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn an_alertable_wait_ends_on_a_queued_apc_and_a_plain_wait_does_not() {
        let _pool = apc::PoolTestGuard::acquire();
        let mut objs = Win32ProcessObjects::default();
        let event = WIN32_EVENT_HANDLE_BASE + 1;
        sync_handle(&mut objs, event, Win32SyncObject::event(None, true, false));
        let tid = 7_000_001;
        let alertable = |objs: &Win32ProcessObjects| {
            wait_attempt(objs, 1, tid, &[event], false, WaitMode::Poll, true, &mut None)
        };

        assert_eq!(alertable(&objs), Ok(None));
        apc::queue(tid, apc::Apc { func: 0x1000, args: [1, 2, 3] }, |_| true).unwrap();
        assert_eq!(alertable(&objs), Ok(Some(STATUS_USER_APC)));
        assert_eq!(attempt(&objs, tid, &[event], false), Ok(None), "a plain wait ignores APCs");
        // The wait reports the APC but does not consume it; delivery does.
        assert_eq!(alertable(&objs), Ok(Some(STATUS_USER_APC)));

        // A signaled object still wins: the wait is satisfied, the APC stays queued.
        let Win32SyncBody::Event { signaled, .. } = objs.sync[0].object.body() else { panic!() };
        signaled.store(true, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(alertable(&objs), Ok(Some(STATUS_WAIT_0)));
        assert_eq!(apc::take(tid), Some(apc::Apc { func: 0x1000, args: [1, 2, 3] }));
        signaled.store(false, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(alertable(&objs), Ok(None));
    }

    #[test]
    fn a_duplicate_handle_waits_on_the_state_of_the_original() {
        let mut objs = Win32ProcessObjects::default();
        let first = WIN32_EVENT_HANDLE_BASE + 1;
        sync_handle(&mut objs, first, Win32SyncObject::event(None, true, false));
        let second = duplicate_sync_handle(&mut objs, first).unwrap();
        assert_eq!(attempt(&objs, 1, &[second], false), Ok(None));
        let Win32SyncBody::Event { signaled, .. } = objs.sync[0].object.body() else { panic!() };
        signaled.store(true, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(attempt(&objs, 1, &[second], false), Ok(Some(STATUS_WAIT_0)));
        assert_eq!(
            target_for_handle(&objs, 1, first),
            target_for_handle(&objs, 1, second),
            "both handles name one wait target, so one signal wakes either"
        );
    }

    fn waiter(task_id: u64, object: u64) -> SyncWaiter {
        let mut targets = [WaitTarget::None; WAIT_TARGET_SLOTS];
        targets[0] = WaitTarget::Object { id: object };
        SyncWaiter { task_id, count: 1, targets, completed: false }
    }

    #[test]
    fn waiter_table_replaces_per_task_and_reuses_freed_slots() {
        let mut table = WaiterTable::new();
        assert!(table.insert(waiter(1, 10)));
        assert!(table.insert(waiter(2, 10)));
        assert!(table.insert(waiter(1, 20)), "a task has one entry");
        assert_eq!(table.live().count(), 2);
        assert_eq!(table.remove_task(1), Some(true));
        assert_eq!(table.remove_task(1), None);
        assert!(table.insert(waiter(3, 10)));
        assert_eq!(table.live().collect::<alloc::vec::Vec<_>>(), [0, 1], "slot 0 is reused first");
    }

    #[test]
    fn waiter_table_fills_to_capacity_and_refuses_the_next_task() {
        let mut table = WaiterTable::new();
        for task in 0..SYNC_WAITERS_CAPACITY as u64 {
            assert!(table.insert(waiter(task + 1, 7)));
        }
        assert!(!table.insert(waiter(9999, 7)));
        assert_eq!(table.live().count(), SYNC_WAITERS_CAPACITY);
        assert_eq!(table.remove_task(130), Some(true));
        assert!(table.insert(waiter(9999, 7)));
    }

    #[test]
    fn collect_locked_elects_in_slot_order_and_marks_completion() {
        let mut table = WaiterTable::new();
        for (task, object) in [(1, 5), (2, 6), (3, 5), (4, 5)] {
            assert!(table.insert(waiter(task, object)));
        }
        let woken = collect_locked(&mut table, |w| waits_on_object(w, 5), 2);
        assert_eq!(woken, [1, 3]);
        // Completed waiters are not elected twice; the remaining one is.
        assert_eq!(collect_locked(&mut table, |w| waits_on_object(w, 5), 8), [4]);
        assert_eq!(table.remove_task(1), Some(false), "completed before removal");
    }

    fn waits_on_object(waiter: &SyncWaiter, id: u64) -> bool {
        waiter.targets[..waiter.count].iter().any(|t| *t == WaitTarget::Object { id })
    }
}
