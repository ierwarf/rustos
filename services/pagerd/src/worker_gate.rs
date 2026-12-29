//! Coordination primitives for `pagerd`'s multi-worker fault pool.
//!
//! - `PagerStateLock`: 3-state (`UNLOCKED`/`LOCKED`/`CONTENDED`) futex-parking
//!   mutex serializing shared `PagerState` mutations across the main thread and
//!   extra fault-serving workers without burning `pagerd`'s 3 ms scheduling
//!   budget on unbounded spinning.
//! - `WorkerPoolGate`: endpoint publication (`Release`/`Acquire`) and
//!   CAS-once worker-stack claim with rollback on spawn refusal.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const EXTRA_FAULT_WORKERS: usize = 3;

const UNLOCKED: u32 = 0;
const LOCKED: u32 = 1;
const CONTENDED: u32 = 2;
// timing(park): short bounded TTAS spin before parking on the private futex.
const PAGER_LOCK_SPINS: u32 = 64;

pub struct PagerStateLock {
    state: AtomicU32,
}

impl PagerStateLock {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(UNLOCKED),
        }
    }

    pub fn lock_with(&self, mut park: impl FnMut(&AtomicU32, u32)) {
        // ORDERING: Acquire publishes the previous holder's critical section.
        if self
            .state
            .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        for _ in 0..PAGER_LOCK_SPINS {
            // ORDERING: Relaxed TTAS read avoids RFO storms while held.
            if self.state.load(Ordering::Relaxed) == UNLOCKED
                && self
                    .state
                    .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
        }
        // ORDERING: Acquire pairs with unlock's Release swap to `UNLOCKED`.
        while self.state.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
            park(&self.state, CONTENDED);
        }
    }

    pub fn unlock_with(&self, wake: impl FnOnce(&AtomicU32)) {
        // ORDERING: Release publishes shared `PagerState` mutations before wake.
        if self.state.swap(UNLOCKED, Ordering::Release) == CONTENDED {
            wake(&self.state);
        }
    }

    pub fn with_lock_parked<R>(
        &self,
        park: impl FnMut(&AtomicU32, u32),
        wake: impl FnOnce(&AtomicU32),
        f: impl FnOnce() -> R,
    ) -> R {
        self.lock_with(park);
        let out = f();
        self.unlock_with(wake);
        out
    }

    /// Host/model-checker convenience entrypoint without target futex hooks.
    pub fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        self.with_lock_parked(|_, _| core::hint::spin_loop(), |_| {}, f)
    }
}

pub struct WorkerPoolGate {
    control_endpoint: AtomicU64,
    started: [AtomicBool; EXTRA_FAULT_WORKERS],
}

impl WorkerPoolGate {
    pub const fn new() -> Self {
        Self {
            control_endpoint: AtomicU64::new(0),
            started: [const { AtomicBool::new(false) }; EXTRA_FAULT_WORKERS],
        }
    }

    /// Publishes the control endpoint after shared state initialization.
    pub fn publish_endpoint(&self, endpoint: u64) {
        self.control_endpoint.store(endpoint, Ordering::Release);
    }

    /// Reads the published control endpoint on a newly spawned fault worker.
    pub fn endpoint(&self) -> u64 {
        self.control_endpoint.load(Ordering::Acquire)
    }

    /// Fast relaxed probe for whether the last extra worker slot is claimed.
    pub fn all_started_hint(&self) -> bool {
        self.started[EXTRA_FAULT_WORKERS - 1].load(Ordering::Relaxed)
    }

    /// Atomically claims stack slot `idx` for a single spawn attempt.
    pub fn try_claim_slot(&self, idx: usize) -> bool {
        if idx >= EXTRA_FAULT_WORKERS || self.started[idx].load(Ordering::Relaxed) {
            return false;
        }
        self.started[idx]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Releases stack slot `idx` after a refused spawn so a later retry can
    /// reuse it without aliasing a live thread.
    pub fn release_slot(&self, idx: usize) {
        if idx < EXTRA_FAULT_WORKERS {
            self.started[idx].store(false, Ordering::Release);
        }
    }
}
