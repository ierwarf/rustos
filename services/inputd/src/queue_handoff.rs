//! Gives the sole DVM ingress worker precedence over new queue readers while
//! it waits for the current owner. This is a mutex/condition-variable protocol,
//! not a guarantee about host scheduler fairness.

use std::sync::{Condvar, Mutex, MutexGuard};

pub(super) struct QueueHandoff<T> {
    queue: Mutex<T>,
    ingestion_waiting: Mutex<bool>,
    changed: Condvar,
}

impl<T: Default> QueueHandoff<T> {
    pub(super) fn new() -> Self {
        Self {
            queue: Mutex::new(T::default()),
            ingestion_waiting: Mutex::new(false),
            changed: Condvar::new(),
        }
    }
}

impl<T> QueueHandoff<T> {
    pub(super) fn reader(&self) -> Option<MutexGuard<'_, T>> {
        loop {
            let mut waiting = self.ingestion_waiting.lock().ok()?;
            while *waiting {
                waiting = self.changed.wait(waiting).ok()?;
            }
            drop(waiting);
            let guard = self.queue.lock().ok()?;
            // Ingress may have declared its intent since the first check.
            // Release the payload lock before sleeping on its handoff.
            if !*self.ingestion_waiting.lock().ok()? {
                return Some(guard);
            }
            drop(guard);
        }
    }

    pub(super) fn ingress(&self) -> Option<MutexGuard<'_, T>> {
        self.ingress_with(|| {})
    }

    pub(super) fn ingress_with(&self, announced: impl FnOnce()) -> Option<MutexGuard<'_, T>> {
        *self.ingestion_waiting.lock().ok()? = true;
        announced();
        let guard = self.queue.lock().ok()?;
        *self.ingestion_waiting.lock().ok()? = false;
        self.changed.notify_all();
        Some(guard)
    }

    #[cfg(test)]
    pub(super) fn queue_is_unlocked(&self) -> bool {
        self.queue.try_lock().is_ok()
    }
}
