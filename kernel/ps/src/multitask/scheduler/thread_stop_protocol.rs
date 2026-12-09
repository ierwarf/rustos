//! Lock-free per-thread suspension, deferred-wake handoff, and quiescence
//! handshake protocol.
//!
//! - **Owner:** `kernel-ps` scheduler task table owns one [`ThreadStopWord`]
//!   per task slot and verifies every transition via Kani + Loom + Shuttle.
//! - **Boundary:** Pure `core::sync::atomic` state word encoding suspend count
//!   (`0..=127`), started state, stop phase (`Active | Stopping | Stopped`),
//!   pending wake deferral, and terminal retirement.
//! - **Concurrency:** Every transition executes via a single `AcqRel` CAS on the
//!   word so wake deferral and `1 -> 0` resume can never strand or double-wake.

use core::sync::atomic::{AtomicU64, Ordering};

pub const MAXIMUM_SUSPEND_COUNT: u8 = 127;

const COUNT_MASK: u64 = 0x7f;
const STARTED_BIT: u64 = 1 << 7;
const PHASE_SHIFT: u32 = 8;
const PHASE_MASK: u64 = 0b11 << PHASE_SHIFT;
const PHASE_ACTIVE: u64 = 0 << PHASE_SHIFT;
const PHASE_STOPPING: u64 = 1 << PHASE_SHIFT;
const PHASE_STOPPED: u64 = 2 << PHASE_SHIFT;
const PENDING_WAKE_BIT: u64 = 1 << 10;
const RETIRED_BIT: u64 = 1 << 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPhase {
    Active,
    Stopping,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendError {
    Retired,
    CountExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendOutcome {
    pub previous_count: u8,
    pub new_count: u8,
    pub started: bool,
    pub first_stop: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeOutcome {
    pub previous_count: u8,
    pub new_count: u8,
    pub start_initial: bool,
    pub wake_deferred: bool,
    pub clear_suspended_gate: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeSuspensionDecision {
    EnqueueNow,
    DeferredWhileSuspended,
    Retired,
}

pub struct ThreadStopWord {
    word: AtomicU64,
}

impl ThreadStopWord {
    pub const fn new_running() -> Self {
        Self {
            word: AtomicU64::new(STARTED_BIT | PHASE_ACTIVE),
        }
    }

    pub const fn new_suspended() -> Self {
        Self {
            word: AtomicU64::new(1 | PHASE_STOPPED),
        }
    }

    pub fn reset_running(&self) {
        self.word.store(STARTED_BIT | PHASE_ACTIVE, Ordering::Release);
    }

    pub fn reset_suspended(&self) {
        self.word.store(1 | PHASE_STOPPED, Ordering::Release);
    }

    #[inline]
    fn decode_count(word: u64) -> u8 {
        (word & COUNT_MASK) as u8
    }

    #[inline]
    fn decode_phase(word: u64) -> StopPhase {
        match word & PHASE_MASK {
            PHASE_ACTIVE => StopPhase::Active,
            PHASE_STOPPING => StopPhase::Stopping,
            _ => StopPhase::Stopped,
        }
    }

    pub fn count(&self) -> u8 {
        Self::decode_count(self.word.load(Ordering::Acquire))
    }

    pub fn phase(&self) -> StopPhase {
        Self::decode_phase(self.word.load(Ordering::Acquire))
    }

    pub fn is_started(&self) -> bool {
        (self.word.load(Ordering::Acquire) & STARTED_BIT) != 0
    }

    pub fn is_retired(&self) -> bool {
        (self.word.load(Ordering::Acquire) & RETIRED_BIT) != 0
    }

    pub fn is_suspended(&self) -> bool {
        let word = self.word.load(Ordering::Acquire);
        (word & RETIRED_BIT) == 0 && Self::decode_count(word) > 0
    }

    pub fn is_stopped(&self) -> bool {
        let word = self.word.load(Ordering::Acquire);
        (word & RETIRED_BIT) == 0
            && Self::decode_count(word) > 0
            && Self::decode_phase(word) == StopPhase::Stopped
    }

    pub fn has_pending_wake(&self) -> bool {
        (self.word.load(Ordering::Acquire) & PENDING_WAKE_BIT) != 0
    }

    /// Raises the thread's suspend count up to [`MAXIMUM_SUSPEND_COUNT`].
    pub fn suspend(&self) -> Result<SuspendOutcome, SuspendError> {
        let mut current = self.word.load(Ordering::Acquire);
        loop {
            if (current & RETIRED_BIT) != 0 {
                return Err(SuspendError::Retired);
            }
            let prev = Self::decode_count(current);
            if prev >= MAXIMUM_SUSPEND_COUNT {
                return Err(SuspendError::CountExceeded);
            }
            let new_count = prev + 1;
            let started = (current & STARTED_BIT) != 0;
            let next_phase = if prev == 0 {
                PHASE_STOPPING
            } else {
                current & PHASE_MASK
            };
            let next = (current & !(COUNT_MASK | PHASE_MASK))
                | u64::from(new_count)
                | next_phase;
            match self.word.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(SuspendOutcome {
                        previous_count: prev,
                        new_count,
                        started,
                        first_stop: prev == 0,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Directly transitions a `Stopped`/`Stopping` suspended thread into the
    /// `Stopped` quiesced phase when `self_park` or owner switch completes.
    pub fn try_mark_stopped(&self) -> bool {
        let mut current = self.word.load(Ordering::Acquire);
        loop {
            if (current & RETIRED_BIT) != 0 || Self::decode_count(current) == 0 {
                return false;
            }
            if (current & PHASE_MASK) == PHASE_STOPPED {
                return true;
            }
            let next = (current & !PHASE_MASK) | PHASE_STOPPED;
            match self.word.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Decrements the thread's suspend count. On the `1 -> 0` transition,
    /// atomically consumes any deferred wake bit (`PENDING_WAKE_BIT`) so a
    /// concurrent waker can never strand or duplicate a runqueue enqueue.
    pub fn resume(&self) -> Result<ResumeOutcome, SuspendError> {
        let mut current = self.word.load(Ordering::Acquire);
        loop {
            if (current & RETIRED_BIT) != 0 {
                return Err(SuspendError::Retired);
            }
            let prev = Self::decode_count(current);
            if prev == 0 {
                return Ok(ResumeOutcome {
                    previous_count: 0,
                    new_count: 0,
                    start_initial: false,
                    wake_deferred: false,
                    clear_suspended_gate: false,
                });
            }
            let new_count = prev - 1;
            let was_started = (current & STARTED_BIT) != 0;
            let had_pending_wake = (current & PENDING_WAKE_BIT) != 0;
            let (next, start_initial, wake_deferred, clear_gate) = if new_count == 0 {
                let next_word = (current & !(COUNT_MASK | PHASE_MASK | PENDING_WAKE_BIT))
                    | STARTED_BIT
                    | PHASE_ACTIVE;
                (next_word, !was_started, was_started && had_pending_wake, true)
            } else {
                let next_word = (current & !COUNT_MASK) | u64::from(new_count);
                (next_word, false, false, false)
            };
            match self.word.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(ResumeOutcome {
                        previous_count: prev,
                        new_count,
                        start_initial,
                        wake_deferred,
                        clear_suspended_gate: clear_gate,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Linearization point shared with [`Self::resume`] for blocked tasks woken
    /// while suspended.
    pub fn defer_wake_if_suspended(&self) -> WakeSuspensionDecision {
        let mut current = self.word.load(Ordering::Acquire);
        loop {
            if (current & RETIRED_BIT) != 0 {
                return WakeSuspensionDecision::Retired;
            }
            if Self::decode_count(current) == 0 {
                return WakeSuspensionDecision::EnqueueNow;
            }
            if (current & PENDING_WAKE_BIT) != 0 {
                return WakeSuspensionDecision::DeferredWhileSuspended;
            }
            let next = current | PENDING_WAKE_BIT;
            match self.word.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return WakeSuspensionDecision::DeferredWhileSuspended,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn mark_retired(&self) {
        let mut current = self.word.load(Ordering::Acquire);
        loop {
            if (current & RETIRED_BIT) != 0 {
                return;
            }
            let next = (current & !PENDING_WAKE_BIT) | RETIRED_BIT;
            match self.word.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }
}
