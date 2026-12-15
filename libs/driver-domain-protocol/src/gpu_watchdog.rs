// SPDX-License-Identifier: MIT
//! Lock-free deadline watchdog protocol shared between the DVM display relay
//! (`rustos-dvm-display.c`) and GPU batch executor (`rustos-dvm-gpu-runtime.c`).
//!
//! State encoding of `deadline_ns`:
//! - `0`: disarmed.
//! - `1..u64::MAX`: armed monotonic deadline in nanoseconds.
//! - `u64::MAX` (`GPU_WATCHDOG_FIRED`): terminal fired state; once claimed by
//!   the watchdog thread via CAS, no arm, disarm, or tighten may modify
//!   metadata or resurrect the deadline.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const GPU_WATCHDOG_DISARMED: u64 = 0;
pub const GPU_WATCHDOG_FIRED: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WatchdogMetadata {
    pub generation: u64,
    pub attempt: u32,
    pub started_ms: u64,
}

pub struct GpuWatchdogState {
    deadline_ns: AtomicU64,
    generation: AtomicU64,
    attempt: AtomicU32,
    started_ms: AtomicU64,
}

impl GpuWatchdogState {
    pub const fn new() -> Self {
        Self {
            deadline_ns: AtomicU64::new(GPU_WATCHDOG_DISARMED),
            generation: AtomicU64::new(0),
            attempt: AtomicU32::new(0),
            started_ms: AtomicU64::new(0),
        }
    }

    /// Disarms the watchdog unless it has already transitioned to `FIRED`.
    /// Returns `true` if disarmed (or already disarmed), `false` if already fired.
    pub fn disarm(&self) -> bool {
        let mut armed = self.deadline_ns.load(Ordering::Acquire);
        loop {
            if armed == GPU_WATCHDOG_DISARMED {
                return true;
            }
            if armed == GPU_WATCHDOG_FIRED {
                return false;
            }
            match self.deadline_ns.compare_exchange_weak(
                armed,
                GPU_WATCHDOG_DISARMED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => armed = observed,
            }
        }
    }

    /// Arms or re-arms the watchdog with fresh metadata and a valid deadline.
    /// Disarms first so the watchdog thread can never observe torn metadata
    /// from a newer generation while expiring an older deadline.
    pub fn arm(&self, deadline_ns: u64, meta: WatchdogMetadata) -> bool {
        if deadline_ns == GPU_WATCHDOG_DISARMED {
            return self.disarm();
        }
        if deadline_ns == GPU_WATCHDOG_FIRED {
            return false;
        }
        if !self.disarm() {
            return false;
        }
        // ORDERING: Relaxed metadata stores are published by the Release CAS
        // on `deadline_ns` from `DISARMED` to `deadline_ns`. While `deadline_ns`
        // is `DISARMED`, neither `tighten` nor `try_expire` can claim it.
        self.generation.store(meta.generation, Ordering::Relaxed);
        self.attempt.store(meta.attempt, Ordering::Relaxed);
        self.started_ms.store(meta.started_ms, Ordering::Relaxed);
        self.deadline_ns
            .compare_exchange(
                GPU_WATCHDOG_DISARMED,
                deadline_ns,
                Ordering::Release,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Monotonically tightens an armed deadline without loosening it or
    /// resurrecting a disarmed/fired watchdog.
    pub fn tighten(&self, earlier_deadline_ns: u64) -> bool {
        if earlier_deadline_ns == GPU_WATCHDOG_DISARMED
            || earlier_deadline_ns == GPU_WATCHDOG_FIRED
        {
            return false;
        }
        let mut armed = self.deadline_ns.load(Ordering::Acquire);
        while armed != GPU_WATCHDOG_DISARMED
            && armed != GPU_WATCHDOG_FIRED
            && earlier_deadline_ns < armed
        {
            match self.deadline_ns.compare_exchange_weak(
                armed,
                earlier_deadline_ns,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => armed = observed,
            }
        }
        false
    }

    /// Attempts to claim expiration at `now_ns`. Once this returns `Some(meta)`,
    /// the watchdog is permanently in `GPU_WATCHDOG_FIRED` and no concurrent
    /// arm/disarm/tighten can overwrite `meta` or clear the fired state.
    pub fn try_expire(&self, now_ns: u64) -> Option<WatchdogMetadata> {
        let deadline = self.deadline_ns.load(Ordering::Acquire);
        if deadline == GPU_WATCHDOG_DISARMED
            || deadline == GPU_WATCHDOG_FIRED
            || now_ns < deadline
        {
            return None;
        }
        if self
            .deadline_ns
            .compare_exchange(
                deadline,
                GPU_WATCHDOG_FIRED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        Some(WatchdogMetadata {
            generation: self.generation.load(Ordering::Relaxed),
            attempt: self.attempt.load(Ordering::Relaxed),
            started_ms: self.started_ms.load(Ordering::Relaxed),
        })
    }

    pub fn deadline_ns(&self) -> u64 {
        self.deadline_ns.load(Ordering::Acquire)
    }
}
