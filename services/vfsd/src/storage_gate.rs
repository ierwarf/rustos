//! The admission gate of the single storage owner: a futex-style mutex.
//!
//! - **Owner:** `storage_owner` keeps the one [`Gate`] and the data it guards.
//!   This module owns only the state machine, so it is testable on the host
//!   (the vfsd binary target sets `test = false`).
//! - **Boundary:** the gate moves no data and does no syscall itself. The caller
//!   passes how to park, wake and read the clock.
//! - **Lifecycle:** FREE -> HELD (uncontended) or HELD_CONTENDED (a waiter may be
//!   parked); release swaps back to FREE and asks for one wake only from
//!   HELD_CONTENDED.
//! - **Failure:** a holder that never releases is not waited out silently:
//!   [`Gate::lock`] reports `Err(Overheld)` once `limit_ns` has passed.

use core::sync::atomic::{AtomicU32, Ordering};

const FREE: u32 = 0;
const HELD: u32 = 1;
/// Held, and at least one thread may be parked. The releaser must wake one. A
/// waiter that wins leaves the word here, costing one spare wake on release,
/// because waiters are not counted.
const HELD_CONTENDED: u32 = 2;

/// Attempts before a waiter parks; short holds resolve inside this.
// timing(park): spin count (not a time) before a waiter parks on the gate word
pub const SPINS_BEFORE_PARK: u32 = 64;

/// The holder did not release within the allowed time.
#[derive(Debug, Eq, PartialEq)]
pub struct Overheld;

pub struct Gate {
    state: AtomicU32,
}

impl Gate {
    pub const fn new() -> Self {
        Self { state: AtomicU32::new(FREE) }
    }

    /// The futex word, for the caller's park and wake.
    pub fn word(&self) -> &AtomicU32 {
        &self.state
    }

    pub fn try_lock(&self) -> bool {
        // ORDERING: Acquire observes the previous holder's complete mutation.
        self.state
            .compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Acquires the gate. `park(word, expected, timeout_ns)` must block while
    /// the word equals `expected` (spurious returns are fine); `now_ns` is a
    /// monotonic clock.
    pub fn lock(
        &self,
        limit_ns: u64,
        mut now_ns: impl FnMut() -> u64,
        mut park: impl FnMut(&AtomicU32, u32, u64),
    ) -> Result<(), Overheld> {
        for _ in 0..SPINS_BEFORE_PARK {
            // ORDERING: Relaxed TTAS read avoids RFO storms while held.
            if self.state.load(Ordering::Relaxed) == FREE && self.try_lock() {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        let started = now_ns();
        loop {
            // Mark contended before parking so the holder knows to wake us;
            // winning the swap away from FREE means we hold the gate.
            if self.state.swap(HELD_CONTENDED, Ordering::Acquire) == FREE {
                return Ok(());
            }
            let waited = now_ns().saturating_sub(started);
            if waited >= limit_ns {
                return Err(Overheld);
            }
            park(&self.state, HELD_CONTENDED, limit_ns - waited);
        }
    }

    /// Releases the gate. `wake` is called once when a waiter may be parked.
    pub fn unlock(&self, wake: impl FnOnce(&AtomicU32)) {
        // ORDERING: Release publishes the holder's mutation to the next
        // acquirer.
        if self.state.swap(FREE, Ordering::Release) == HELD_CONTENDED {
            wake(&self.state);
        }
    }
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;
    use core::sync::atomic::AtomicU64;
    use std::sync::Arc;

    #[test]
    fn an_uncontended_release_asks_for_no_wake() {
        let gate = Gate::new();
        gate.lock(1, || 0, |_, _, _| panic!("must not park")).unwrap();
        let mut woke = false;
        gate.unlock(|_| woke = true);
        assert!(!woke);
        assert!(gate.try_lock(), "released");
    }

    #[test]
    fn a_waiter_that_parked_forces_a_wake_on_release() {
        let gate = Gate::new();
        assert!(gate.try_lock());
        // A second locker with the spin budget spent marks the word contended.
        let mut parked = 0;
        let clock = AtomicU64::new(0);
        let result = gate.lock(
            10,
            || clock.fetch_add(1, Ordering::Relaxed),
            |word, expected, _| {
                parked += 1;
                assert_eq!(word.load(Ordering::Relaxed), expected, "parks on the contended value");
            },
        );
        assert_eq!(result, Err(Overheld), "a holder that never releases is reported, not waited out");
        assert!(parked >= 1);
        let mut woke = 0;
        gate.unlock(|_| woke += 1);
        assert_eq!(woke, 1, "the holder must wake one parked waiter");
    }

    #[test]
    fn contending_threads_never_overlap() {
        struct Shared { gate: Gate, inside: AtomicU32, total: AtomicU64 }
        let shared = Arc::new(Shared { gate: Gate::new(), inside: AtomicU32::new(0), total: AtomicU64::new(0) });
        let started = std::time::Instant::now();
        let handles: Vec<_> = (0..4).map(|_| {
            let shared = shared.clone();
            std::thread::spawn(move || {
                for _ in 0..2_000 {
                    shared.gate.lock(
                        u64::MAX,
                        || started.elapsed().as_nanos() as u64,
                        |_, _, _| std::thread::yield_now(),
                    ).unwrap();
                    assert_eq!(shared.inside.fetch_add(1, Ordering::SeqCst), 0, "two holders at once");
                    shared.total.fetch_add(1, Ordering::Relaxed);
                    shared.inside.fetch_sub(1, Ordering::SeqCst);
                    shared.gate.unlock(|_| {});
                }
            })
        }).collect();
        for handle in handles { handle.join().unwrap(); }
        assert_eq!(shared.total.load(Ordering::Relaxed), 8_000);
    }
}
