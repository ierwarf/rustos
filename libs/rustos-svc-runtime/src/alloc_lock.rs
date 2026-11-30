//! The allocator's three-state futex mutex.
//!
//! - **Owner:** `allocator::ReclaimingAllocator` owns one lock word; this module
//!   owns only the acquire/release protocol, so the ring-proof lane (`lane_r3`)
//!   runs it unmodified under Kani, loom and shuttle.
//! - **Boundary:** the sleep and wake primitives are caller-supplied closures
//!   (`futex_wait_private` / `futex_wake_private` in production), so no syscall
//!   is reachable from the protocol itself.
//! - **Lifecycle:** `UNLOCKED -> LOCKED` on an uncontended acquire; a waiter that
//!   gives up spinning swaps in `CONTENDED` and sleeps while the word reads
//!   `CONTENDED`; `unlock` swaps `UNLOCKED` in and wakes one sleeper only when
//!   it displaced `CONTENDED`.
//! - **Concurrency:** Acquire on every successful acquire and Release on the
//!   unlock publish the critical section. A sleeper that observes the word
//!   change before it sleeps returns from the wait at once, so the wake that
//!   precedes the sleep is not lost.
//! - **Failure:** a spurious wake re-runs the swap; the lock never hands out two
//!   owners, and a waiter left asleep after the last unlock is a model deadlock.
//! - **Forbidden:** a wake without the preceding `CONTENDED` swap, a sleep that
//!   does not re-check the word, spinning without bound.
//! - **Evidence:** `r3-alloc-lock-*` in `formal/ring-proofs.d/r3.tsv`.
use core::sync::atomic::{AtomicU32, Ordering};

pub(crate) const UNLOCKED: u32 = 0;
pub(crate) const LOCKED: u32 = 1;
/// Locked with at least one sleeper (or one that is about to sleep).
pub(crate) const CONTENDED: u32 = 2;

pub(crate) struct AllocLock {
    word: AtomicU32,
}

impl AllocLock {
    pub(crate) const fn new() -> Self {
        Self { word: AtomicU32::new(UNLOCKED) }
    }

    /// Acquires the lock. `spins` bounds the optimistic phase; `sleep(word)`
    /// must block while `word == CONTENDED` (it may return spuriously).
    #[inline]
    pub(crate) fn lock(&self, spins: u32, sleep: impl Fn(&AtomicU32)) {
        // ORDERING: Acquire on success makes the previous holder's writes to
        // the protected state visible; the failure path publishes nothing.
        if self
            .word
            .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_contended(spins, sleep);
        }
    }

    #[cold]
    fn lock_contended(&self, spins: u32, sleep: impl Fn(&AtomicU32)) {
        for _ in 0..spins {
            // ORDERING: the Relaxed load is only a hint; the acquiring
            // compare-exchange below is what takes the lock.
            if self.word.load(Ordering::Relaxed) == UNLOCKED
                && self
                    .word
                    // ORDERING: Acquire on success, as in `lock`: the previous holder's
                    // writes become visible; the Relaxed failure path publishes and reads nothing.
                    .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
        }
        // Mark the lock contended before sleeping so the holder's unlock wakes
        // us; the swap also takes the lock if it was released meanwhile.
        // ORDERING: Acquire when the swap observes UNLOCKED, for the same
        // reason as the fast path.
        while self.word.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
            // timing(park): caller-supplied futex sleep on the contended word; the release wakes it
            sleep(&self.word);
        }
    }

    /// Releases the lock; `wake` runs only when a sleeper may exist.
    #[inline]
    pub(crate) fn unlock(&self, wake: impl FnOnce(&AtomicU32)) {
        // ORDERING: Release publishes the critical section's writes to the next
        // acquirer; CONTENDED means someone may be asleep.
        if self.word.swap(UNLOCKED, Ordering::Release) == CONTENDED {
            wake(&self.word);
        }
    }

    /// The raw word, for the unit tests and the Kani harness.
    // TEST-HARNESS: read only by `allocator` tests and the ring-proof Kani lane.
    #[allow(dead_code)]
    pub(crate) fn word(&self) -> &AtomicU32 {
        &self.word
    }
}
