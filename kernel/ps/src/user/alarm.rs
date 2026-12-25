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
//!   a process or queueing a signal.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

const NANOS_PER_SECOND: u64 = 1_000_000_000;
/// `alarm(UINT_MAX)` is clamped like Linux's `INT_MAX` seconds.
const MAX_SECONDS: u64 = i32::MAX as u64;
/// A signal that could not be queued yet is retried after this delay.
const RETRY_NANOS: u64 = 10_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Alarm {
    process_generation: u32,
    deadline_ns: u64,
}

#[derive(Debug, Default)]
pub struct AlarmTable {
    by_pid: BTreeMap<u64, Alarm>,
}

impl AlarmTable {
    pub const fn new() -> Self {
        Self { by_pid: BTreeMap::new() }
    }

    /// Arm (or with `seconds == 0` cancel) the alarm of `pid`. Returns the whole
    /// seconds the previous alarm still had to run, rounded up, or `0`.
    pub fn set(&mut self, pid: u64, process_generation: u32, seconds: u64, now_ns: u64) -> u64 {
        let remaining = match self.by_pid.get(&pid) {
            Some(previous) if previous.process_generation == process_generation => {
                previous.deadline_ns.saturating_sub(now_ns).div_ceil(NANOS_PER_SECOND)
            }
            _ => 0,
        };
        if seconds == 0 {
            self.by_pid.remove(&pid);
        } else {
            let span = seconds.min(MAX_SECONDS) * NANOS_PER_SECOND;
            self.by_pid.insert(
                pid,
                Alarm { process_generation, deadline_ns: now_ns.saturating_add(span) },
            );
        }
        remaining
    }

    /// Remove and return every alarm that is due at `now_ns`.
    pub fn take_due(&mut self, now_ns: u64) -> Vec<(u64, u32)> {
        let due: Vec<u64> =
            self.by_pid.iter().filter(|(_, alarm)| alarm.deadline_ns <= now_ns).map(|(pid, _)| *pid).collect();
        due.into_iter()
            .filter_map(|pid| self.by_pid.remove(&pid).map(|alarm| (pid, alarm.process_generation)))
            .collect()
    }

    /// Put a due alarm back for a later attempt unless the process armed a new
    /// one in the meantime.
    pub fn retry(&mut self, pid: u64, process_generation: u32, now_ns: u64) {
        self.by_pid
            .entry(pid)
            .or_insert(Alarm { process_generation, deadline_ns: now_ns.saturating_add(RETRY_NANOS) });
    }

    /// Drop alarms whose process is gone.
    pub fn retain_live(&mut self, live: impl Fn(u64, u32) -> bool) {
        self.by_pid.retain(|pid, alarm| live(*pid, alarm.process_generation));
    }

    pub fn len(&self) -> usize {
        self.by_pid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_pid.is_empty()
    }
}

static ALARMS: TrackedSpinLock<AlarmTable, { LockClass::KernelAlarm as u8 }> =
    TrackedSpinLock::new(AlarmTable::new());

/// `alarm(seconds)` for the process `(pid, process_generation)`.
pub fn set(pid: u64, process_generation: u32, seconds: u64, now_ns: u64) -> u64 {
    ALARMS.lock().set(pid, process_generation, seconds, now_ns)
}

/// Deliver every due `SIGALRM`. Returns the number of alarms that fired.
pub fn service(now_ns: u64) -> usize {
    if ALARMS.lock().is_empty() {
        return 0;
    }
    let live = |pid: u64, generation: u32| {
        crate::multitask::live_user_process_identity_by_pid(pid)
            .is_some_and(|identity| identity.process_generation() == generation)
    };
    let mut table = ALARMS.lock();
    let due = table.take_due(now_ns);
    drop(table);
    let mut fired = 0;
    for (pid, generation) in due {
        if !live(pid, generation) {
            continue;
        }
        match crate::multitask::queue_linux_process_signal(pid, crate::user::linux::SIGALRM) {
            Ok(_) => fired += 1,
            // Transient refusal (no signal slot yet): try again shortly.
            Err(()) => ALARMS.lock().retry(pid, generation, now_ns),
        }
    }
    // Alarms of exited processes would otherwise sit until their deadline.
    let snapshot = ALARMS.lock().by_pid.iter().map(|(pid, alarm)| (*pid, alarm.process_generation)).collect::<Vec<_>>();
    let gone: Vec<u64> = snapshot.into_iter().filter(|(pid, generation)| !live(*pid, *generation)).map(|(pid, _)| pid).collect();
    if !gone.is_empty() {
        let mut table = ALARMS.lock();
        for pid in gone {
            // A process that armed a fresh alarm since the snapshot keeps it.
            if table.by_pid.get(&pid).is_some_and(|alarm| !live(pid, alarm.process_generation)) {
                table.by_pid.remove(&pid);
            }
        }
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
}
