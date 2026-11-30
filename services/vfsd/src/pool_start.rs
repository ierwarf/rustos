//! The once-only start of a static-stack thread pool, with parked late callers.
//!
//! - **Owner:** `bulk_lanes` keeps the pool and its stacks; this module owns
//!   only the `NEW -> STARTING -> READY` state word, so the protocol runs
//!   unmodified under the ring-proof lane (`lane_p2`: loom, shuttle, Kani).
//! - **Boundary:** thread creation, sleeping and waking are caller closures; no
//!   syscall is reachable from here.
//! - **Lifecycle:** the first caller wins `NEW -> STARTING`, spawns the threads,
//!   publishes how many started and stores `READY`, then wakes every parked
//!   caller. A caller that finds `STARTING` parks on the word (it used to sleep
//!   1 ms and look again); a caller that finds `READY` reads the count.
//! - **Concurrency:** the `started` store is Released by the `READY` store and
//!   read after an Acquire load of `READY`. The park re-checks the word, so a
//!   `READY` store that lands before the sleep ends the wait at once.
//! - **Failure:** a pool that started nothing stays `READY` with zero threads
//!   (callers then read sequentially); it is not retried on every read. A spawn
//!   closure that never returns would strand late callers: it must be bounded.
//! - **Forbidden:** a second spawner, a wake before `READY` is stored, a wait
//!   that does not re-check the state.
//! - **Evidence:** `p2-pool-start-*` in `formal/ring-proofs.d/p2.tsv`.
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

const NEW: u32 = 0;
const STARTING: u32 = 1;
const READY: u32 = 2;

pub struct PoolStart {
    state: AtomicU32,
    started: AtomicUsize,
}

impl PoolStart {
    pub const fn new() -> Self {
        Self { state: AtomicU32::new(NEW), started: AtomicUsize::new(0) }
    }

    /// Starts up to `wanted` threads once and returns how many are running;
    /// 0 means the pool is unavailable. A partial pool is still correct.
    /// `wait(word, expected)` sleeps while the word equals `expected`;
    /// `wake(word)` wakes every sleeper.
    pub fn ensure(
        &self,
        wanted: usize,
        spawn: impl Fn(usize) -> Result<(), i64>,
        wait: impl Fn(&AtomicU32, u32),
        wake: impl Fn(&AtomicU32),
    ) -> usize {
        loop {
            // ORDERING: Acquire pairs with the Release `READY` store so the
            // `started` count written before it is visible.
            match self.state.load(Ordering::Acquire) {
                READY => return self.started.load(Ordering::Relaxed),
                NEW => {
                    if self
                        .state
                        // ORDERING: AcqRel makes the claim exclusive; the Acquire
                        // failure load re-reads a state another caller published.
                        .compare_exchange(NEW, STARTING, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        continue;
                    }
                    let mut started = 0;
                    while started < wanted && spawn(started).is_ok() {
                        started += 1;
                    }
                    self.started.store(started, Ordering::Relaxed);
                    // ORDERING: Release publishes `started` to every Acquire load
                    // of `READY` above.
                    self.state.store(READY, Ordering::Release);
                    wake(&self.state);
                    return started;
                }
                // Another caller is spawning; parked until it publishes READY.
                _ => wait(&self.state, STARTING),
            }
        }
    }
}

impl Default for PoolStart {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn the_first_caller_spawns_once_and_later_callers_read_the_count() {
        let pool = PoolStart::new();
        let spawned = Cell::new(0);
        let spawn = |_| {
            spawned.set(spawned.get() + 1);
            Ok(())
        };
        let nothing = |_: &AtomicU32, _| unreachable!("a ready pool never parks");
        assert_eq!(pool.ensure(3, spawn, nothing, |_| {}), 3);
        assert_eq!(pool.ensure(3, spawn, nothing, |_| {}), 3);
        assert_eq!(spawned.get(), 3);
    }

    #[test]
    fn a_partial_start_is_ready_and_a_failed_start_is_not_retried() {
        let pool = PoolStart::new();
        let nothing = |_: &AtomicU32, _| unreachable!();
        assert_eq!(pool.ensure(3, |i| if i < 2 { Ok(()) } else { Err(11) }, nothing, |_| {}), 2);
        let none = PoolStart::new();
        assert_eq!(none.ensure(3, |_| Err(11), nothing, |_| {}), 0);
        assert_eq!(none.ensure(3, |_| unreachable!("never retried"), nothing, |_| {}), 0);
    }
}
