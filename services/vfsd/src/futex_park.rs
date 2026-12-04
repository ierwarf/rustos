//! Private-futex sleep and wake shared by vfsd's parking primitives.
//!
//! - **Owner:** vfsd. The bulk-read lane pool and the FAT lock park through this
//!   module; the protocols that decide when to park live with those owners.
//! - **Boundary:** a thin wrapper over `SYS_FUTEX`; it carries no state and
//!   decides no policy.
//! - **Concurrency:** the kernel compares the word and registers the waiter
//!   atomically with respect to a waker that changed the word first, so a wake
//!   that lands before the sleep makes the wait return at once.
//! - **Failure:** every wait is bounded by `timeout_ns`. A wake that never
//!   arrives costs that latency, never progress; callers re-check their word
//!   after every return (spurious, `EAGAIN`, `EINTR`, timeout).
//! - **Forbidden:** waiting without a re-check loop, waiting while holding a
//!   lock the waker needs.
//! - **Evidence:** `p2-park-mutex-*` (FAT lock) and `p2-pool-start-*`
//!   (lane pool start) in `formal/ring-proofs.d/p2.tsv`.
use core::sync::atomic::{AtomicU32, Ordering};
use storage_fat::FnPark;

const FUTEX_WAIT_PRIVATE: u64 = 128;
static WAIT_ERRORS: AtomicU32 = AtomicU32::new(0);
static WAKE_ERRORS: AtomicU32 = AtomicU32::new(0);

/// Backstop for every park in vfsd: a lost wake costs this much latency, never
/// progress. Not a polling cadence; a settled system never reaches it.
// timing(park): bounded futex sleep; a wake ends it at once, so it only bounds a lost wake and is never reached by a settled system
pub(crate) const PARK_BACKSTOP_NS: i64 = 1_000_000_000;

/// Sleeps on `word` while it still equals `expected`, for at most `timeout_ns`
/// (relative). Spurious wakes, `EAGAIN` and timeouts all return; every caller
/// re-checks its condition.
pub(crate) fn futex_wait(word: &AtomicU32, expected: u32, timeout_ns: i64) {
    let timeout = [timeout_ns / 1_000_000_000, timeout_ns % 1_000_000_000];
    // SAFETY: `word` is a live aligned `u32`, `timeout` is a live
    // `{tv_sec, tv_nsec}` pair for the duration of the call, and FUTEX_WAIT only
    // reads both.
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall4(
            rustos_svc_runtime::syscall::SYS_FUTEX,
            word.as_ptr() as u64,
            FUTEX_WAIT_PRIVATE,
            u64::from(expected),
            timeout.as_ptr() as u64,
        )
    };
    if !matches!(status, 0 | -11 | -4 | -110) {
        report_futex_error(&WAIT_ERRORS, "wait", status);
        // timing(backoff): refusal of the wait syscall must not turn into a busy loop
        rustos_svc_runtime::syscall::sleep_millis(1);
    }
}

/// Wakes up to `count` waiters of `word`.
pub(crate) fn futex_wake(word: &AtomicU32, count: usize) {
    // SAFETY: `word` is a live aligned `u32`; FUTEX_WAKE never writes it.
    let status = unsafe {
        rustos_svc_runtime::syscall::futex_wake_private(word.as_ptr(), count as u32)
    };
    if status < 0 {
        report_futex_error(&WAKE_ERRORS, "wake", status);
    }
}

fn report_futex_error(counter: &AtomicU32, op: &str, status: i64) {
    // ORDERING: Relaxed telemetry; the counter publishes no state.
    if counter.fetch_add(1, Ordering::Relaxed) == 0 {
        super::debug_line(&alloc::format!(
            "vfsd: futex {op} refused errno={}; waiting falls back to a bounded recheck",
            -status
        ));
    }
}

fn fat_lock_wait(word: &AtomicU32, expected: u32) {
    futex_wait(word, expected, PARK_BACKSTOP_NS);
}

fn fat_lock_wake(word: &AtomicU32) {
    futex_wake(word, 1);
}

/// How the FAT device and filesystem locks park: a contended waiter sleeps on
/// the lock word and the release wakes one, replacing the old 1 ms poll.
pub(crate) const FAT_LOCK_PARK: FnPark =
    // SAFETY: these futex calls neither modify the mutex word nor retain the address.
    unsafe { FnPark::new(fat_lock_wait, fat_lock_wake) };
