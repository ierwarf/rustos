//! Per-process `alarm(2)` timers.
//!
//! - **Owner:** `kernel-ps` mechanism. A process has at most one alarm; arming
//!   replaces it, `0` cancels it. Signal delivery, masking and the default
//!   action stay with the existing Linux signal path, which this module only
//!   asks to queue a process-directed `SIGALRM`.
//! - **Identity:** an alarm belongs to `(pid, process-table generation)`. The
//!   generation is not bumped by `execve`, so a pending alarm survives exec as
//!   Linux specifies, and it is not inherited by a `fork` child (a new pid). A
//!   pid reused by another process never receives the previous owner's alarm.
//! - **Clock:** the monotonic clock. Expiry is serviced by the housekeeping
//!   task, so a signal may arrive up to one housekeeping period (about 200 ms)
//!   after the deadline; `alarm` has whole-second resolution.
//! - **Locking:** [`ALARMS`] is a leaf lock. It is never held while looking up
//!   a process, queueing a signal, or allocating/freeing heap memory.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

const NANOS_PER_SECOND: u64 = 1_000_000_000;
/// `alarm(UINT_MAX)` is clamped like Linux's `INT_MAX` seconds.
const MAX_SECONDS: u64 = i32::MAX as u64;
/// A signal that could not be queued yet is retried after this delay.
const RETRY_NANOS: u64 = 10_000_000;
/// Hard ceiling on simultaneously armed per-process alarms.
const MAX_ALARMS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Alarm {
    process_generation: u32,
    deadline_ns: u64,
}

#[derive(Debug, Default)]
pub struct AlarmTable {
    entries: Vec<(u64, Alarm)>,
}

impl AlarmTable {
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    fn find_index(&self, pid: u64) -> Option<usize> {
        self.entries.iter().position(|(p, _)| *p == pid)
    }

    /// Arm (or with `seconds == 0` cancel) the alarm of `pid`. Returns the whole
    /// seconds the previous alarm still had to run, rounded up, or `0`.
    pub fn set(&mut self, pid: u64, process_generation: u32, seconds: u64, now_ns: u64) -> u64 {
        let idx = self.find_index(pid);
        let remaining = match idx {
            Some(i) if self.entries[i].1.process_generation == process_generation => {
                self.entries[i]
                    .1
                    .deadline_ns
                    .saturating_sub(now_ns)
                    .div_ceil(NANOS_PER_SECOND)
            }
            _ => 0,
        };
        if seconds == 0 {
            if let Some(i) = idx {
                self.entries.swap_remove(i);
            }
        } else {
            let span = seconds.min(MAX_SECONDS) * NANOS_PER_SECOND;
            let alarm = Alarm {
                process_generation,
                deadline_ns: now_ns.saturating_add(span),
            };
            if let Some(i) = idx {
                self.entries[i].1 = alarm;
            } else if self.entries.len() < MAX_ALARMS {
                self.entries.push((pid, alarm));
            }
        }
        remaining
    }

    /// Zero-allocation version of [`Self::set`] for use under raw spinlocks.
    /// Returns `Err(needed_cap)` when `entries` needs to be grown outside the lock.
    fn try_set_no_alloc(
        &mut self,
        pid: u64,
        process_generation: u32,
        seconds: u64,
        now_ns: u64,
        spare: &mut Vec<(u64, Alarm)>,
    ) -> Result<u64, usize> {
        let idx = self.find_index(pid);
        let remaining = match idx {
            Some(i) if self.entries[i].1.process_generation == process_generation => {
                self.entries[i]
                    .1
                    .deadline_ns
                    .saturating_sub(now_ns)
                    .div_ceil(NANOS_PER_SECOND)
            }
            _ => 0,
        };
        if seconds == 0 {
            if let Some(i) = idx {
                self.entries.swap_remove(i);
            }
            return Ok(remaining);
        }
        let span = seconds.min(MAX_SECONDS) * NANOS_PER_SECOND;
        let alarm = Alarm {
            process_generation,
            deadline_ns: now_ns.saturating_add(span),
        };
        if let Some(i) = idx {
            self.entries[i].1 = alarm;
            return Ok(remaining);
        }
        if self.entries.len() >= MAX_ALARMS {
            return Ok(remaining);
        }
        if self.entries.len() == self.entries.capacity() {
            if spare.capacity() <= self.entries.len() {
                return Err(self.entries.len().saturating_mul(2).clamp(16, MAX_ALARMS));
            }
            spare.clear();
            spare.extend_from_slice(&self.entries);
            core::mem::swap(spare, &mut self.entries);
        }
        self.entries.push((pid, alarm));
        Ok(remaining)
    }

    /// Cancel an alarm only if it still belongs to `(pid, process_generation)`.
    pub fn cancel(&mut self, pid: u64, process_generation: u32) -> bool {
        if let Some(i) = self.find_index(pid)
            && self.entries[i].1.process_generation == process_generation
        {
            self.entries.swap_remove(i);
            return true;
        }
        false
    }

    /// Remove and append due alarms into `out` without allocating inside the
    /// table. Returns `Err(needed_cap)` if `out` has insufficient spare capacity.
    fn take_due_into(&mut self, now_ns: u64, out: &mut Vec<(u64, u32)>) -> Result<(), usize> {
        let due_count = self
            .entries
            .iter()
            .filter(|(_, alarm)| alarm.deadline_ns <= now_ns)
            .count();
        if due_count == 0 {
            return Ok(());
        }
        if out.capacity() < due_count {
            return Err(due_count);
        }
        out.clear();
        let mut i = 0;
        while i < self.entries.len() {
            if self.entries[i].1.deadline_ns <= now_ns {
                let (pid, alarm) = self.entries.swap_remove(i);
                out.push((pid, alarm.process_generation));
            } else {
                i += 1;
            }
        }
        Ok(())
    }

    /// Remove and return every alarm that is due at `now_ns`.
    pub fn take_due(&mut self, now_ns: u64) -> Vec<(u64, u32)> {
        let mut out = Vec::with_capacity(self.entries.len());
        let _ = self.take_due_into(now_ns, &mut out);
        out
    }

    /// Copy `(pid, generation)` snapshot into `out` without allocating.
    fn snapshot_into(&self, out: &mut Vec<(u64, u32)>) -> Result<(), usize> {
        if self.entries.is_empty() {
            out.clear();
            return Ok(());
        }
        if out.capacity() < self.entries.len() {
            return Err(self.entries.len());
        }
        out.clear();
        for &(pid, alarm) in &self.entries {
            out.push((pid, alarm.process_generation));
        }
        Ok(())
    }

    /// Put a due alarm back for a later attempt unless the process armed a new
    /// one in the meantime.
    pub fn retry(&mut self, pid: u64, process_generation: u32, now_ns: u64) {
        if self.find_index(pid).is_none() && self.entries.len() < MAX_ALARMS {
            self.entries.push((
                pid,
                Alarm {
                    process_generation,
                    deadline_ns: now_ns.saturating_add(RETRY_NANOS),
                },
            ));
        }
    }

    fn try_retry_no_alloc(
        &mut self,
        pid: u64,
        process_generation: u32,
        now_ns: u64,
        spare: &mut Vec<(u64, Alarm)>,
    ) -> Result<(), usize> {
        if self.find_index(pid).is_some() || self.entries.len() >= MAX_ALARMS {
            return Ok(());
        }
        if self.entries.len() == self.entries.capacity() {
            if spare.capacity() <= self.entries.len() {
                return Err(self.entries.len().saturating_mul(2).clamp(16, MAX_ALARMS));
            }
            spare.clear();
            spare.extend_from_slice(&self.entries);
            core::mem::swap(spare, &mut self.entries);
        }
        self.entries.push((
            pid,
            Alarm {
                process_generation,
                deadline_ns: now_ns.saturating_add(RETRY_NANOS),
            },
        ));
        Ok(())
    }

    /// Drop alarms whose process is gone.
    pub fn retain_live(&mut self, live: impl Fn(u64, u32) -> bool) {
        self.entries
            .retain(|(pid, alarm)| live(*pid, alarm.process_generation));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

static ALARMS: TrackedSpinLock<AlarmTable, { LockClass::KernelAlarm as u8 }> =
    TrackedSpinLock::new(AlarmTable::new());
static ACTIVE_ALARMS: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn sync_active_alarms(table: &AlarmTable) {
    ACTIVE_ALARMS.store(table.len(), Ordering::Release);
}

/// `alarm(seconds)` for the process `(pid, process_generation)`.
pub fn set(pid: u64, process_generation: u32, seconds: u64, now_ns: u64) -> u64 {
    let mut spare: Vec<(u64, Alarm)> = Vec::new();
    let result = loop {
        let attempt = {
            let mut table = ALARMS.lock();
            let res = table.try_set_no_alloc(pid, process_generation, seconds, now_ns, &mut spare);
            if res.is_ok() {
                sync_active_alarms(&table);
            }
            res
        };
        match attempt {
            Ok(remaining) => break remaining,
            Err(needed) => {
                if spare.try_reserve_exact(needed.saturating_sub(spare.len())).is_err() {
                    break 0;
                }
            }
        }
    };
    drop(spare);
    result
}

/// Cancel any pending alarm owned by an exiting `(pid, process_generation)`.
pub fn cancel(pid: u64, process_generation: u32) {
    if ACTIVE_ALARMS.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut table = ALARMS.lock();
    if table.cancel(pid, process_generation) {
        sync_active_alarms(&table);
    }
}

fn retry_global(pid: u64, process_generation: u32, now_ns: u64) {
    let mut spare: Vec<(u64, Alarm)> = Vec::new();
    loop {
        let attempt = {
            let mut table = ALARMS.lock();
            let res = table.try_retry_no_alloc(pid, process_generation, now_ns, &mut spare);
            if res.is_ok() {
                sync_active_alarms(&table);
            }
            res
        };
        match attempt {
            Ok(()) => break,
            Err(needed) => {
                if spare.try_reserve_exact(needed.saturating_sub(spare.len())).is_err() {
                    break;
                }
            }
        }
    }
    drop(spare);
}

/// Deliver every due `SIGALRM`. Returns the number of alarms that fired.
pub fn service(now_ns: u64) -> usize {
    if ACTIVE_ALARMS.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let live = |pid: u64, generation: u32| {
        crate::multitask::live_user_process_identity_by_pid(pid)
            .is_some_and(|identity| identity.process_generation() == generation)
    };
    let mut due: Vec<(u64, u32)> = Vec::new();
    loop {
        let attempt = {
            let mut table = ALARMS.lock();
            let res = table.take_due_into(now_ns, &mut due);
            if res.is_ok() {
                sync_active_alarms(&table);
            }
            res
        };
        match attempt {
            Ok(()) => break,
            Err(needed) => {
                if due.try_reserve_exact(needed.saturating_sub(due.len())).is_err() {
                    return 0;
                }
            }
        }
    }
    let mut fired = 0;
    for &(pid, generation) in &due {
        if !live(pid, generation) {
            continue;
        }
        match crate::multitask::queue_linux_process_signal(pid, crate::user::linux::SIGALRM) {
            Ok(_) => fired += 1,
            // Transient refusal (no signal slot yet): try again shortly.
            Err(()) => retry_global(pid, generation, now_ns),
        }
    }
    // Alarms of exited processes would otherwise sit until their deadline.
    // Snapshot outside the lock and compare exact `(pid, generation)` when
    // removing so `PROCESS_TABLE` is never acquired beneath `ALARMS`.
    if ACTIVE_ALARMS.load(Ordering::Acquire) == 0 {
        return fired;
    }
    let mut snapshot: Vec<(u64, u32)> = Vec::new();
    loop {
        let attempt = {
            let table = ALARMS.lock();
            table.snapshot_into(&mut snapshot)
        };
        match attempt {
            Ok(()) => break,
            Err(needed) => {
                if snapshot
                    .try_reserve_exact(needed.saturating_sub(snapshot.len()))
                    .is_err()
                {
                    return fired;
                }
            }
        }
    }
    let gone: Vec<(u64, u32)> = snapshot
        .into_iter()
        .filter(|&(pid, generation)| !live(pid, generation))
        .collect();
    if !gone.is_empty() {
        let mut table = ALARMS.lock();
        for (pid, gone_generation) in gone {
            // Only remove the exact dead generation; a recycled PID with a new
            // generation keeps its alarm.
            table.cancel(pid, gone_generation);
        }
        sync_active_alarms(&table);
    }
    fired
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = NANOS_PER_SECOND;

    #[test]
    fn arming_returns_the_rounded_up_remainder_of_the_previous_alarm() {
        let mut table = AlarmTable::new();
        assert_eq!(table.set(7, 1, 10, 0), 0);
        assert_eq!(table.set(7, 1, 5, 3 * S + 1), 7, "6.999999999 s left rounds up to 7");
        assert_eq!(table.set(7, 1, 0, 3 * S + 1), 5, "cancel reports the new alarm's remainder");
        assert!(table.is_empty());
        assert_eq!(table.set(7, 1, 0, 0), 0);
    }

    #[test]
    fn an_expired_alarm_that_was_not_yet_serviced_reports_zero() {
        let mut table = AlarmTable::new();
        table.set(1, 1, 2, 0);
        assert_eq!(table.set(1, 1, 4, 5 * S), 0);
    }

    #[test]
    fn due_alarms_are_taken_once_and_only_when_due() {
        let mut table = AlarmTable::new();
        table.set(1, 1, 1, 0);
        table.set(2, 1, 3, 0);
        assert!(table.take_due(S - 1).is_empty());
        assert_eq!(table.take_due(S), [(1, 1)]);
        assert!(table.take_due(2 * S).is_empty());
        assert_eq!(table.take_due(3 * S), [(2, 1)]);
        assert!(table.is_empty());
    }

    #[test]
    fn a_reused_pid_does_not_inherit_or_report_the_old_alarm() {
        let mut table = AlarmTable::new();
        table.set(9, 1, 100, 0);
        assert_eq!(table.set(9, 2, 1, 10 * S), 0, "another generation owns pid 9 now");
        assert_eq!(table.take_due(11 * S), [(9, 2)]);
    }

    #[test]
    fn huge_requests_clamp_like_linux() {
        let mut table = AlarmTable::new();
        table.set(1, 1, u64::from(u32::MAX), 0);
        assert_eq!(table.set(1, 1, 0, 0), MAX_SECONDS);
    }

    #[test]
    fn a_refused_delivery_is_retried_unless_the_process_armed_again() {
        let mut table = AlarmTable::new();
        table.retry(4, 1, 100);
        assert_eq!(table.take_due(100 + RETRY_NANOS), [(4, 1)]);
        table.set(4, 1, 50, 0);
        table.retry(4, 1, 100);
        assert_eq!(table.set(4, 1, 0, 0), 50, "the newer alarm was kept");
    }

    #[test]
    fn dead_processes_are_pruned() {
        let mut table = AlarmTable::new();
        table.set(1, 1, 5, 0);
        table.set(2, 1, 5, 0);
        table.retain_live(|pid, _| pid == 2);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn cancel_only_removes_matching_generation() {
        let mut table = AlarmTable::new();
        table.set(5, 1, 10, 0);
        assert!(!table.cancel(5, 2));
        assert_eq!(table.len(), 1);
        assert!(table.cancel(5, 1));
        assert!(table.is_empty());
    }
}
