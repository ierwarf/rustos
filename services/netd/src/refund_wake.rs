//! Readiness epoch for netd's single refund consumer.
//!
//! Publish custody under the accounting lock, drop it, then signal. The consumer
//! snapshots before inspecting custody and parks only for that unchanged epoch.
//! Neither the accounting lock nor an RPC is held across a park.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub(super) struct RefundWake {
    epoch: Mutex<u64>,
    changed: Condvar,
}

impl RefundWake {
    pub(super) const fn new() -> Self {
        Self {
            epoch: Mutex::new(0),
            changed: Condvar::new(),
        }
    }

    pub(super) fn snapshot(&self) -> u64 {
        *self.epoch.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn signal(&self) {
        let mut epoch = self.epoch.lock().unwrap_or_else(|error| error.into_inner());
        *epoch = epoch.wrapping_add(1);
        self.changed.notify_one();
    }

    pub(super) fn wait(&self, seen: u64, limit: Option<Duration>) {
        let started = limit.map(|_| Instant::now());
        let mut epoch = self.epoch.lock().unwrap_or_else(|error| error.into_inner());
        while *epoch == seen {
            if let Some((limit, started)) = limit.zip(started) {
                let remaining = limit.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return;
                }
                let (guard, result) = self
                    .changed
                    .wait_timeout(epoch, remaining)
                    .unwrap_or_else(|error| error.into_inner());
                epoch = guard;
                if result.timed_out() {
                    return;
                }
            } else {
                epoch = self.changed.wait(epoch).unwrap_or_else(|error| error.into_inner());
            }
        }
    }
}
