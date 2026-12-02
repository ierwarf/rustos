//! Condvar epoch shared by socket waiters and the single refund worker.
//!
//! Callers publish state before advancing the epoch, and sample it before
//! evaluating their predicate. A sleeper is counted under the same lock as
//! publication, so a no-sleeper fast path cannot suppress an owed wake.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

struct Epoch {
    value: u64,
    sleepers: usize,
}

pub(crate) struct EpochWake<const BROADCAST: bool> {
    epoch: Mutex<Epoch>,
    changed: Condvar,
}

impl<const BROADCAST: bool> EpochWake<BROADCAST> {
    pub(crate) const fn new() -> Self {
        Self {
            epoch: Mutex::new(Epoch { value: 0, sleepers: 0 }),
            changed: Condvar::new(),
        }
    }

    pub(crate) fn snapshot(&self) -> u64 {
        self.epoch.lock().unwrap_or_else(|error| error.into_inner()).value
    }

    pub(crate) fn signal(&self) {
        let mut epoch = self.epoch.lock().unwrap_or_else(|error| error.into_inner());
        epoch.value = epoch.value.wrapping_add(1);
        let wake = epoch.sleepers != 0;
        drop(epoch);
        if wake {
            if BROADCAST {
                self.changed.notify_all();
            } else {
                self.changed.notify_one();
            }
        }
    }

    pub(crate) fn wait(&self, seen: u64, limit: Option<Duration>) -> u64 {
        let started = limit.map(|_| Instant::now());
        let mut epoch = self.epoch.lock().unwrap_or_else(|error| error.into_inner());
        while epoch.value == seen {
            if let Some((limit, started)) = limit.zip(started) {
                let remaining = limit.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    break;
                }
                epoch.sleepers += 1;
                let (guard, result) = self.changed.wait_timeout(epoch, remaining)
                    .unwrap_or_else(|error| error.into_inner());
                epoch = guard;
                epoch.sleepers -= 1;
                if result.timed_out() {
                    break;
                }
            } else {
                epoch.sleepers += 1;
                epoch = self.changed.wait(epoch).unwrap_or_else(|error| error.into_inner());
                epoch.sleepers -= 1;
            }
        }
        epoch.value
    }
}
