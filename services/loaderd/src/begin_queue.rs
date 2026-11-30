//! Bounded original BEGIN custody, owned by the loader receive loop.
use alloc::collections::VecDeque;

pub struct BeginQueue<T> { entries: VecDeque<(u64, T)>, limit: usize }
impl<T> BeginQueue<T> {
    pub fn new(limit: usize) -> Self { Self { entries: VecDeque::new(), limit } }
    pub fn has_room(&self) -> bool { self.entries.len() < self.limit }
    pub fn push(&mut self, deadline: u64, value: T) {
        assert!(self.has_room());
        self.entries.push_back((deadline, value));
    }
    pub fn oldest_expiry(&self) -> Option<u64> { self.entries.iter().map(|entry| entry.0).min() }
    pub fn take_ready(&mut self, now: u64, available: bool) -> Option<T> {
        let index = self.entries.iter().position(|entry| entry.0 <= now)
            .or_else(|| if available && !self.entries.is_empty() { Some(0) } else { None })?;
        self.entries.remove(index).map(|entry| entry.1)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_fifo_and_expiry_without_capacity() {
        let mut queue = BeginQueue::new(2);
        queue.push(100, 1); queue.push(50, 2);
        assert!(!queue.has_room());
        assert_eq!(queue.oldest_expiry(), Some(50));
        assert_eq!(queue.take_ready(49, false), None);
        assert_eq!(queue.take_ready(50, false), Some(2));
        assert!(queue.has_room());
        assert_eq!(queue.take_ready(51, true), Some(1));
        assert_eq!(queue.oldest_expiry(), None);
    }
}
