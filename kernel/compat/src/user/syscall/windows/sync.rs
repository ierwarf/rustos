//! Windows NT synchronization primitives and real scheduler blocking wait queues.
//!
//! Replaces `wineserver` / `ntdll/unix/sync.c` with Ring0 scheduler wait/wake
//! (`arm_block_current_task` / `commit_block_current_task_and_yield` /
//! `wake_user_task`) and per-process / named NT sync objects.

use alloc::string::String;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::windows::{
    STATUS_ABANDONED_WAIT_0, STATUS_ALERTED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NO_MEMORY, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_WAIT_0, WIN32_EVENT_HANDLE_BASE,
    WIN32_FD_HANDLE_BASE, WIN32_PROCESS_HANDLE_BASE, WIN32_SECTION_HANDLE_BASE,
    WIN32_THREAD_HANDLE_BASE, WIN32_TIMER_HANDLE_BASE,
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

mod objects;

pub(super) use objects::{
    close_handle as close_sync_handle, duplicate_handle as duplicate_sync_handle,
    nt_create_event, nt_create_or_open_mutant, nt_create_or_open_semaphore, nt_modify_event,
    nt_query_event, nt_query_mutant, nt_query_semaphore, nt_release_mutant, nt_release_semaphore,
};

const MAX_WAIT_OBJECTS: usize = 64;
const SYNC_WAITERS_CAPACITY: usize = 256;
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
}

#[derive(Clone, Copy, Debug)]
struct SyncWaiter {
    task_id: u64,
    count: usize,
    targets: [WaitTarget; MAX_WAIT_OBJECTS],
    completed: bool,
}

static WIN32_SYNC_WAITERS: TrackedSpinLock<
    [Option<SyncWaiter>; SYNC_WAITERS_CAPACITY],
    { LockClass::FutexWaiter as u8 },
> = TrackedSpinLock::new([None; SYNC_WAITERS_CAPACITY]);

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

pub(super) fn deadline_from_nt_timeout(timeout_ptr: u64) -> Result<Option<(u64, bool)>, u64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let raw_100ns = usermem::read_current_user_struct::<i64>(timeout_ptr)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    if raw_100ns == 0 {
        return Ok(Some((crate::arch::rtc::ticks(), true)));
    }
    let delta_100ns: u64 = if raw_100ns < 0 {
        raw_100ns.unsigned_abs()
    } else {
        let now_ft = current_filetime_100ns();
        if raw_100ns <= now_ft {
            return Ok(Some((crate::arch::rtc::ticks(), true)));
        }
        (raw_100ns - now_ft) as u64
    };
    let tps = crate::arch::rtc::ticks_per_second().max(1);
    let wait_ticks = ((delta_100ns as u128)
        .saturating_mul(tps as u128)
        .saturating_add(9_999_999)
        / 10_000_000)
        .min(u64::MAX as u128) as u64;
    let now_tick = crate::arch::rtc::ticks();
    Ok(Some((now_tick.saturating_add(wait_ticks.max(1)), false)))
}

fn wake_tasks(tids: &[u64]) {
    for &tid in tids {
        if tid != 0 {
            let _ = multitask::wake_user_task(tid);
        }
    }
}

type WaiterTable = [Option<SyncWaiter>; SYNC_WAITERS_CAPACITY];

/// Elects up to `max_wake` waiters matching `pred`. The caller holds the sync
/// lock, so an object state change and the election are one step.
fn collect_locked<F>(table: &mut WaiterTable, mut pred: F, max_wake: usize) -> Vec<u64>
where
    F: FnMut(&SyncWaiter) -> bool,
{
    let mut wakes = Vec::new();
    for slot in table.iter_mut() {
        let Some(waiter) = slot.as_mut() else {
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
    let mut table = WIN32_SYNC_WAITERS.lock();
    for slot in table.iter_mut() {
        if slot.is_some_and(|w| w.task_id == task_id) {
            *slot = None;
        }
    }
}

fn register_locked(table: &mut WaiterTable, waiter: SyncWaiter) -> bool {
    for slot in table.iter_mut() {
        if slot.is_some_and(|w| w.task_id == waiter.task_id) {
            *slot = Some(waiter);
            return true;
        }
    }
    for slot in table.iter_mut() {
        if slot.is_none() {
            *slot = Some(waiter);
            return true;
        }
    }
    false
}

fn register_sync_waiter(waiter: SyncWaiter) -> bool {
    register_locked(&mut WIN32_SYNC_WAITERS.lock(), waiter)
}

/// Wakes any thread waiting in `NtWaitForSingleObject`/`NtWaitForMultipleObjects`
/// on the given exiting `tid` or `pid`.
pub(super) fn notify_task_exited(pid: u64, tid: u64, process_exiting: bool) {
    let wakes = collect_waiters_matching(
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
    wake_tasks(&wakes);
}

fn is_sync_handle(h: u64) -> bool {
    (WIN32_EVENT_HANDLE_BASE..WIN32_TIMER_HANDLE_BASE).contains(&h)
}

fn is_thread_handle(h: u64) -> bool {
    (WIN32_THREAD_HANDLE_BASE..WIN32_PROCESS_HANDLE_BASE).contains(&h)
}

fn is_process_handle(h: u64) -> bool {
    (WIN32_PROCESS_HANDLE_BASE..0x5000_0000).contains(&h)
}

/// What a wait needs to know about one handle. Sync objects are read later,
/// under the sync lock; everything else is monotonic or immutable, so it is
/// sampled before the lock without a lost-wake window.
enum Probe<'a> {
    Sync(&'a Win32SyncObject),
    Ready(bool),
}

impl Probe<'_> {
    fn signaled(&self, tid: u64) -> bool {
        match self {
            Probe::Sync(object) => objects::signaled(object, tid),
            Probe::Ready(ready) => *ready,
        }
    }

    /// Returns `true` for an abandoned mutant.
    fn acquire(&self, tid: u64) -> bool {
        match self {
            Probe::Sync(object) => objects::acquire(object, tid),
            Probe::Ready(_) => false,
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
        return Ok(Probe::Ready(!multitask::is_user_task_alive(th.tid)));
    }
    if is_process_handle(handle) {
        let Some(pr) = objs.processes.iter().find(|p| p.handle == handle) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        return Ok(Probe::Ready(multitask::user_target_abi_if_alive(pr.pid, 0).is_none()));
    }
    if (WIN32_FD_HANDLE_BASE..WIN32_SECTION_HANDLE_BASE).contains(&handle) {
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
    } else if (WIN32_FD_HANDLE_BASE..WIN32_SECTION_HANDLE_BASE).contains(&handle) {
        Ok(WaitTarget::Handle { pid, handle })
    } else {
        Err(STATUS_INVALID_HANDLE)
    }
}

pub(super) fn nt_wait_for_single_object(handle: u64, timeout_ptr: u64) -> u64 {
    wait_handles_blocking(&[handle], false, timeout_ptr)
}

pub(super) fn nt_wait_for_multiple_objects(
    count: u64,
    handles_ptr: u64,
    wait_type: u64,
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
    wait_handles_blocking(&handles[..count], wait_all, timeout_ptr)
}

/// Completes the wait if it can, consuming every acquired object. All sync
/// objects are examined and consumed under the sync lock, so a `WaitAll` is one
/// step even when its objects belong to different processes.
fn satisfy_locked(probes: &[Option<Probe<'_>>], cur_tid: u64, wait_all: bool) -> Option<u64> {
    let probes = || probes.iter().flatten();
    if wait_all {
        if !probes().all(|probe| probe.signaled(cur_tid)) {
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
        .find(|(_, probe)| probe.signaled(cur_tid))?;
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
) -> Result<Option<u64>, u64> {
    let mut probes: [Option<Probe<'_>>; MAX_WAIT_OBJECTS] = [const { None }; MAX_WAIT_OBJECTS];
    for (slot, &handle) in probes.iter_mut().zip(handles) {
        *slot = Some(probe(objs, handle)?);
    }
    let mut waiter = SyncWaiter {
        task_id: cur_tid,
        count: handles.len(),
        targets: [WaitTarget::None; MAX_WAIT_OBJECTS],
        completed: false,
    };
    if mode == WaitMode::Block {
        for (target, &handle) in waiter.targets.iter_mut().zip(handles) {
            *target = target_for_handle(objs, pid, handle)?;
        }
    }
    let mut table = WIN32_SYNC_WAITERS.lock();
    if let Some(status) = satisfy_locked(&probes[..handles.len()], cur_tid, wait_all) {
        return Ok(Some(status));
    }
    if mode == WaitMode::Block && !register_locked(&mut table, waiter) {
        return Err(STATUS_NO_MEMORY);
    }
    Ok(None)
}

fn wait_handles_blocking(handles: &[u64], wait_all: bool, timeout_ptr: u64) -> u64 {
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
        while !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(cur_tid) {
                return STATUS_INVALID_PARAMETER;
            }
            if let Some((tick, _)) = deadline
                && crate::arch::rtc::ticks() >= tick
            {
                return STATUS_TIMEOUT;
            }
            multitask::cond_resched();
        }

        let zero_timeout = matches!(deadline, Some((_, true)));
        let mode = if zero_timeout { WaitMode::Poll } else { WaitMode::Block };
        let reg_outcome: Result<Option<u64>, u64> = multitask::with_current_user_process_state_mut(
            |_, _, st| match wait_attempt(st.win32_objects(), pid, cur_tid, handles, wait_all, mode)
            {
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

        if let Some((tick, _)) = deadline {
            if crate::arch::rtc::ticks() >= tick {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return STATUS_TIMEOUT;
            }
            if !crate::arch::rtc::arm_sleep_waiter_until_tick(cur_tid, tick) {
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
        if let Some((tick, _)) = deadline
            && crate::arch::rtc::ticks() >= tick
        {
            // One final check in case the object became signaled just as the deadline fired.
            let final_check = multitask::with_current_user_process_state_mut(|_, _, st| {
                wait_attempt(st.win32_objects(), pid, cur_tid, handles, wait_all, WaitMode::Poll)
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

pub(super) fn nt_test_alert() -> u64 {
    let tid = multitask::current_user_thread_id().unwrap_or(0);
    if tid != 0 && take_thread_alert(tid) {
        STATUS_ALERTED
    } else {
        STATUS_SUCCESS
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
                && crate::arch::rtc::ticks() >= tick
            {
                return STATUS_TIMEOUT;
            }
            multitask::cond_resched();
        }
        if take_thread_alert(cur_tid) {
            let _ = multitask::cancel_block_current_task();
            return STATUS_ALERTED;
        }
        let mut targets = [WaitTarget::None; MAX_WAIT_OBJECTS];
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
        if let Some((tick, _)) = deadline {
            if crate::arch::rtc::ticks() >= tick {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return STATUS_TIMEOUT;
            }
            if !crate::arch::rtc::arm_sleep_waiter_until_tick(cur_tid, tick) {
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
            && crate::arch::rtc::ticks() >= tick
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
            && crate::arch::rtc::ticks() >= tick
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
    let mut targets = [WaitTarget::None; MAX_WAIT_OBJECTS];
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
        if !crate::arch::rtc::arm_sleep_waiter_until_tick(cur_tid, tick) {
            clear_sync_waiter(cur_tid);
            let _ = multitask::cancel_block_current_task();
            return STATUS_NO_MEMORY;
        }
    }
    let _ = multitask::commit_block_current_task_and_yield();
    let still_waiting = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let mut found_incomplete = false;
        for slot in table.iter_mut() {
            if let Some(w) = slot.as_ref()
                && w.task_id == cur_tid
            {
                found_incomplete = !w.completed;
                *slot = None;
            }
        }
        found_incomplete
    };
    if deadline.is_some() {
        crate::arch::rtc::disarm_sleep_waiter(cur_tid);
    }
    if still_waiting
        && deadline.is_some_and(|(tick, _)| crate::arch::rtc::ticks() >= tick)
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
        wait_attempt(objs, 1, tid, handles, all, WaitMode::Poll)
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
}
