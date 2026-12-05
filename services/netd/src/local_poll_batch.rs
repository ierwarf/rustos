//! Detached local-poll batch custody, independent of the queue lock and IPC boundary.
use std::collections::VecDeque;

/// Visit each detached waiter exactly once, retaining live waiters in FIFO order.
pub(crate) fn service_batch<T>(pending: &mut VecDeque<T>, mut service: impl FnMut(T) -> Option<T>) {
    let batch_len = pending.len();
    for _ in 0..batch_len {
        let waiter = pending.pop_front().unwrap();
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
