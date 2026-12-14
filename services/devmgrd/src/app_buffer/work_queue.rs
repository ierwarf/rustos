//! App-buffer reply custody and coalesced teardown notifications. The kernel
//! epoch watcher only publishes a reap request; the worker owns every admitted
//! reply and observes work, teardown and close before parking under one lock.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard};
use core::sync::atomic::AtomicBool;
use std::time::Duration;

use rustos_user_abi::syscall::DevmgrdAppBufferRequest;

pub(super) const QUEUE: usize = 4;
// timing(backoff): only a failed or incomplete retirement arms a timed retry.
pub(super) const RETRY_BACKOFF: Duration = Duration::from_millis(250);

pub(crate) struct Work {
    pub(crate) reply_cap: u64,
    pub(crate) request: DevmgrdAppBufferRequest,
}

pub(super) struct Shared {
    inner: Mutex<Inner>,
    wake: Condvar,
    pub(super) watcher_alive: AtomicBool,
}

#[derive(Default)]
pub(super) struct Inner {
    queue: VecDeque<Work>,
    pub(super) reap: bool,
    pub(super) closed: bool,
}

pub(super) enum Step {
    Work(Work),
    Reap,
    Closed,
}

impl Shared {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            wake: Condvar::new(),
            watcher_alive: AtomicBool::new(false),
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn close(&self) {
        self.lock().closed = true;
        self.wake.notify_one();
    }

    pub(super) fn try_send(&self, work: Work) -> Result<(), u64> {
        {
            let mut inner = self.lock();
            if inner.closed || inner.queue.len() >= QUEUE {
                return Err(work.reply_cap);
            }
            inner.queue.push_back(work);
        }
        self.wake.notify_one();
        Ok(())
    }

    pub(super) fn request_reap(&self) {
        self.lock().reap = true;
        self.wake.notify_one();
    }

    pub(super) fn next(&self, retry: bool) -> Step {
        let mut inner = self.lock();
        loop {
            if let Some(work) = inner.queue.pop_front() {
                return Step::Work(work);
            }
            if std::mem::take(&mut inner.reap) {
                return Step::Reap;
            }
            if inner.closed {
                return Step::Closed;
            }
            inner = if retry {
                let (mut guard, timeout) = self.wake.wait_timeout(inner, RETRY_BACKOFF)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if timeout.timed_out() {
                    guard.reap = true;
                }
                guard
            } else {
                self.wake.wait(inner).unwrap_or_else(|poisoned| poisoned.into_inner())
            };
        }
    }
}
