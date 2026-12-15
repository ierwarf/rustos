//! Lock-free coordination primitives for `pagerd`'s multi-worker fault pool.
//!
//! - `PagerStateLock`: Acquire/Release spinlock serializing shared `PagerState`
//!   mutations across the main thread and extra fault-serving workers.
//! - `WorkerPoolGate`: endpoint publication (`Release`/`Acquire`) and
//!   CAS-once worker-stack claim with rollback on spawn refusal.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const EXTRA_FAULT_WORKERS: usize = 3;

pub struct PagerStateLock {
    locked: AtomicBool,
}

impl PagerStateLock {
    pub const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    pub fn lock(&self) {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    pub fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }

    pub fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        self.lock();
        let out = f();
        self.unlock();
        out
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
