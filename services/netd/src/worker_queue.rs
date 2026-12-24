//! Reply-capability transfer from the IPC front end to one worker.
//!
//! Admission/charges are owned by the caller of `push`. A failed insertion
//! returns the job, so it cannot transfer reply custody or leak a slot.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};

pub(crate) struct WorkerQueue<T> {
    items: Mutex<VecDeque<T>>,
    available: Condvar,
}

impl<T> WorkerQueue<T> {
    pub(crate) fn new() -> Self {
        Self { items: Mutex::new(VecDeque::new()), available: Condvar::new() }
    }

    pub(crate) fn push(&self, item: T) -> Result<(), T> {
        let Ok(mut items) = self.items.lock() else { return Err(item); };
        // Preserve reply custody on allocation failure as well as lock
        // failure; the admission caller rolls back its reserved charges.
        if items.try_reserve(1).is_err() {
            return Err(item);
        }
        items.push_back(item);
        drop(items);
        // Notify for every insertion, not just empty -> nonempty: existing
        // workers can block inside their job while more workers are asleep.
        self.available.notify_one();
        Ok(())
    }

    pub(crate) fn pop(&self) -> T {
        let mut items = self.items.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(item) = items.pop_front() {
                return item;
            }
            items = self.available.wait(items).unwrap_or_else(|p| p.into_inner());
        }
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.items.lock().unwrap().len()
    }
}
