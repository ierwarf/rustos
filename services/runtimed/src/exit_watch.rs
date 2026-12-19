//! Exact exit evidence for the programs this broker launched.
//!
//! - **Owner:** the broker loop drains this ledger; kernel-compat owns the
//!   watch registry and publishes the terminal status
//!   (`SYS_RUSTOS_PROC_EXIT_WATCH`, `docs/ai/abi/loader-scheduling.md`).
//! - **Boundary:** a loader-spawned program is an independent root, not a
//!   `wait4` child, so exit is learned only through a watch enrolled while the
//!   child is still suspended and bound to its exact process generation and to
//!   the broker's own wake endpoint. Nothing here probes a pid.
//! - **Lifecycle:** `enroll` (before activation) -> kernel publishes the
//!   terminal status and notifies the endpoint -> `take` settles the record
//!   against the ledger -> the loop retires the running entry. `cancel`
//!   withdraws a watch for a child the broker retired itself.
//! - **Concurrency:** the ledger mutex covers the enroll and TAKE syscalls,
//!   ledger insertion/settlement, and cancel. Duplicate PID enrollment never
//!   replaces the earlier generation; the loop drains old exit evidence
//!   before admitting a suspended successor with that PID.
//! - **Failure:** a record whose generation differs from the ledger entry (a
//!   reused pid) or that names no ledger entry is dropped, never applied.
//!   Enrollment refusal is a launch failure: an unwatched child is never
//!   activated.
//! - **Forbidden:** pid-only subscription, `kill(pid, 0)` probing, a
//!   timer-driven rediscovery of exits.

use std::collections::BTreeMap;
use std::sync::Mutex;

use rustos_user_abi::syscall::{
    PROC_EXIT_WATCH_ABI_VERSION, PROC_EXIT_WATCH_OP_CANCEL, PROC_EXIT_WATCH_OP_ENROLL,
    PROC_EXIT_WATCH_OP_TAKE, PROC_EXIT_WATCH_TAKE_MAX, RustosProcExitRecord,
    RustosProcExitWatchArgs, SYS_RUSTOS_PROC_EXIT_WATCH, proc_exit_watch_shape_valid,
};

#[path = "exit_watch_ledger.rs"]
mod exit_watch_ledger;
use exit_watch_ledger::Ledger;

static LEDGER: Mutex<Ledger> = Mutex::new(Ledger { watched: BTreeMap::new() });

fn ledger() -> std::sync::MutexGuard<'static, Ledger> {
    LEDGER.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn watch_call(args: &RustosProcExitWatchArgs) -> Result<u64, i32> {
    if !proc_exit_watch_shape_valid(args) {
        return Err(libc::EINVAL);
    }
    // SAFETY: `args` is a fully initialized fixed-layout record that stays live
    // for the synchronous syscall; `out_ptr` (TAKE only) points at a live,
    // writable array of `out_capacity` records owned by the caller.
    let result = unsafe {
        libc::syscall(
            SYS_RUSTOS_PROC_EXIT_WATCH as libc::c_long,
            args as *const RustosProcExitWatchArgs as u64,
        ) as i64
    };
    let status = super::libc_syscall_status(result);
    if status < 0 {
        Err((-status) as i32)
    } else {
        Ok(status as u64)
    }
}

/// Enrolls the exact suspended child `pid` against the broker's wake endpoint.
/// Must run before activation: the kernel refuses a child that already ran.
pub(crate) fn enroll(pid: i32) -> Result<(), i32> {
    let endpoint = crate::wake::bound_endpoint();
    if endpoint == 0 {
        return Err(libc::ENODEV);
    }
    let args = RustosProcExitWatchArgs {
        abi_version: PROC_EXIT_WATCH_ABI_VERSION,
        op: PROC_EXIT_WATCH_OP_ENROLL,
        target_pid: u64::try_from(pid).map_err(|_| libc::EINVAL)?,
        endpoint,
        ..RustosProcExitWatchArgs::default()
    };
    let mut ledger = ledger();
    let enrolled = ledger.enroll_with(pid, || {
        let generation = watch_call(&args)?;
        u32::try_from(generation).map_err(|_| libc::EINVAL)
    })?;
    if !enrolled { return Err(libc::EEXIST); }
    Ok(())
}

/// Withdraws the watch of a child the broker retired itself. The kernel entry
/// may already be gone (the child exited and its record was taken); both are
/// fine.
pub(crate) fn cancel(pid: i32) {
    let Ok(target_pid) = u64::try_from(pid) else { return };
    let mut ledger = ledger();
    ledger.cancel_with(pid, || {
        let args = RustosProcExitWatchArgs {
            abi_version: PROC_EXIT_WATCH_ABI_VERSION,
            op: PROC_EXIT_WATCH_OP_CANCEL,
            target_pid,
            ..RustosProcExitWatchArgs::default()
        };
        let _ = watch_call(&args);
    });
}

#[derive(Default)]
pub(super) struct ExitBatch {
    pub(super) exited: Vec<(i32, i32)>,
    /// A full kernel batch may leave more to take, even when all returned
    /// records were stale and did not produce a user-visible exit.
    pub(super) more: bool,
}

fn take_batch_with(
    ledger: &mut Ledger,
    take: impl FnOnce(&mut [RustosProcExitRecord]) -> Result<u64, i32>,
) -> ExitBatch {
    if ledger.watched.is_empty() {
        return ExitBatch::default();
    }
    let mut records = [RustosProcExitRecord::default(); PROC_EXIT_WATCH_TAKE_MAX as usize];
    let count = match take(&mut records) {
        Ok(count) => usize::try_from(count).unwrap_or(0).min(records.len()),
        Err(_) => 0,
    };
    ExitBatch { exited: ledger.settle(&records[..count]), more: count == records.len() }
}

/// Take at most one ABI batch of terminal records. Keep syscall and settlement
/// in the same ledger lock as enrollment/cancel: neither can replace a
/// generation between removal of the kernel record and local settlement.
pub(super) fn take() -> ExitBatch {
    take_batch_with(&mut ledger(), |records| {
        let args = RustosProcExitWatchArgs {
            abi_version: PROC_EXIT_WATCH_ABI_VERSION,
            op: PROC_EXIT_WATCH_OP_TAKE,
            out_ptr: records.as_mut_ptr() as u64,
            out_capacity: PROC_EXIT_WATCH_TAKE_MAX,
            ..RustosProcExitWatchArgs::default()
        };
        watch_call(&args)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    trait LedgerTestExt {
        fn enroll(&mut self, pid: i32, generation: u32) -> bool;
        fn cancel(&mut self, pid: i32) -> bool;
    }
    impl LedgerTestExt for Ledger {
        fn enroll(&mut self, pid: i32, generation: u32) -> bool {
            self.enroll_with(pid, || Ok::<_, ()>(generation)).unwrap()
        }
        fn cancel(&mut self, pid: i32) -> bool { self.cancel_with(pid, || {}) }
    }

    fn record(pid: u64, generation: u32, status: i32) -> RustosProcExitRecord {
        RustosProcExitRecord { pid, generation, status }
    }

    #[test]
    fn a_full_stale_batch_requeues_without_spending_another_abi_call() {
        let mut ledger = Ledger::default();
        assert!(ledger.enroll(41, 7));
        let full = take_batch_with(&mut ledger, |rows| {
            rows.fill(record(41, 6, 0));
            Ok(rows.len() as u64)
        });
        assert!(full.more);
        assert!(full.exited.is_empty());
        assert_eq!(ledger.watched.get(&41), Some(&7));
        let final_batch = take_batch_with(&mut ledger, |rows| {
            rows[0] = record(41, 7, 0x0b);
            Ok(1)
        });
        assert!(!final_batch.more);
        assert_eq!(final_batch.exited, [(41, 0x0b)]);
        let empty = take_batch_with(&mut ledger, |_| panic!("empty ledger must skip TAKE"));
        assert!(!empty.more);
        assert!(empty.exited.is_empty());
    }

    #[test]
    fn enrollment_failure_and_duplicate_do_not_transfer_custody() {
        let mut ledger = Ledger::default();
        assert_eq!(ledger.enroll_with(41, || Err::<u32, _>(libc::EIO)), Err(libc::EIO));
        assert!(ledger.watched.is_empty());
        assert_eq!(ledger.enroll_with(41, || Ok::<_, i32>(7)), Ok(true));
        assert_eq!(ledger.enroll_with(41, || -> Result<u32, i32> {
            panic!("duplicate must not reach the kernel boundary")
        }), Ok(false));
        assert_eq!(ledger.watched.get(&41), Some(&7));
        assert!(!ledger.cancel_with(42, || panic!("unknown pid must not be cancelled")));
    }

    #[test]
    fn duplicate_enrollment_preserves_the_previous_generation() {
        let mut ledger = Ledger::default();
        assert!(ledger.enroll(41, 7));
        assert!(!ledger.enroll(41, 8));
        assert_eq!(ledger.settle(&[record(41, 7, 0)]), vec![(41, 0)]);
        assert!(ledger.enroll(41, 8));
    }

    #[test]
    fn only_the_exact_generation_settles_and_only_once() {
        let mut ledger = Ledger::default();
        assert!(ledger.enroll(41, 7));
        assert!(ledger.settle(&[record(41, 8, 0)]).is_empty(), "a reused pid is not this child");
        assert_eq!(ledger.watched.get(&41), Some(&7), "a stale record retires nothing");
        assert_eq!(ledger.settle(&[record(41, 7, 0x0b)]), vec![(41, 0x0b)]);
        assert!(ledger.settle(&[record(41, 7, 0x0b)]).is_empty(), "settled exactly once");
        assert!(ledger.watched.is_empty());
    }

    #[test]
    fn an_unwatched_or_cancelled_pid_is_ignored_and_a_batch_settles_in_order() {
        let mut ledger = Ledger::default();
        ledger.enroll(1, 1);
        ledger.enroll(2, 1);
        ledger.enroll(3, 1);
        assert!(ledger.cancel(2));
        assert!(!ledger.cancel(2));
        let settled = ledger.settle(&[record(3, 1, 3), record(2, 1, 2), record(9, 1, 9), record(1, 1, 1)]);
        assert_eq!(settled, vec![(3, 3), (1, 1)]);
    }

    #[test]
    fn take_without_a_watch_performs_no_syscall_and_reports_nothing() {
        // Host test: no kernel behind the syscall, so reaching it would not
        // return an empty answer through the success path.
        let batch = take();
        assert!(batch.exited.is_empty() && !batch.more);
    }

    #[test]
    fn enroll_is_refused_without_a_bound_wake_endpoint() {
        // A detached broker (host test, or endpoint creation failed) cannot
        // receive the notification, so it must not launch an unwatched child.
        assert_eq!(enroll(41), Err(libc::ENODEV));
    }
}
