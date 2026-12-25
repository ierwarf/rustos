//! Detached local-poll batch custody, independent of the queue lock and IPC boundary.
use std::collections::VecDeque;

/// The queue lock owns both in-queue work and the deadline of the batch
/// detached by the serialized pass. Detaching only moves reply custody;
/// receivers must still include its deadline in the next IPC receive budget.
pub(crate) struct LocalPollQueue<T> {
    queued: VecDeque<T>,
    detached_deadline: Option<u64>,
}

impl<T> LocalPollQueue<T> {
    pub(crate) fn new() -> Self {
        Self { queued: VecDeque::new(), detached_deadline: None }
    }

    pub(crate) fn push_back(&mut self, entry: T) { self.queued.push_back(entry); }

    pub(crate) fn deadline(&self, deadline_of: impl Fn(&T) -> u64) -> Option<u64> {
        self.queued.iter().map(deadline_of).chain(self.detached_deadline).min()
    }

    pub(crate) fn detach(&mut self, deadline_of: impl Fn(&T) -> u64) -> VecDeque<T> {
        debug_assert!(self.detached_deadline.is_none());
        self.detached_deadline = self.queued.iter().map(deadline_of).min();
        if self.detached_deadline.is_some() {
            std::mem::take(&mut self.queued)
        } else {
            VecDeque::new()
        }
    }

    pub(crate) fn reattach(&mut self, pending: VecDeque<T>) {
        self.detached_deadline = None;
        reattach_batch(&mut self.queued, pending);
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> &VecDeque<T> { &self.queued }
}

/// Visit each detached waiter exactly once, retaining live waiters in FIFO order.
pub(crate) fn service_batch<T>(pending: &mut VecDeque<T>, mut service: impl FnMut(T) -> Option<T>) {
    let batch_len = pending.len();
    for _ in 0..batch_len {
        let Some(waiter) = pending.pop_front() else {
            break;
        };
        if let Some(waiter) = service(waiter) {
            pending.push_back(waiter);
        }
    }
}

/// New arrivals precede the live detached batch; preserve its allocation when idle.
pub(crate) fn reattach_batch<T>(queue: &mut VecDeque<T>, pending: VecDeque<T>) {
    if queue.is_empty() {
        *queue = pending;
    } else {
        queue.extend(pending);
    }
}
