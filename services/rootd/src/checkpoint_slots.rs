//! Stable indices and insertion-order replay for rootd's serialized ledger.
//! Deleting one acknowledged tombstone touches only the selected slots and
//! their neighbours; key and parent indexes do not need re-numbering.

use alloc::{collections::TryReserveError, vec::Vec};
use core::ops::{Index, IndexMut};

const NONE: usize = usize::MAX;

struct Node<T> {
    value: T,
    prev: usize,
    next: usize,
}

enum Slot<T> {
    Live(Node<T>),
    Free { next: usize },
}

pub(super) struct Slots<T> {
    slots: Vec<Slot<T>>,
    first: usize,
    last: usize,
    free: usize,
    live: usize,
}

impl<T> Slots<T> {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            first: NONE,
            last: NONE,
            free: NONE,
            live: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.live
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub(super) fn reserve_insert(&mut self) -> Result<(), TryReserveError> {
        if self.free == NONE {
            self.slots.try_reserve(1)?;
        }
        Ok(())
    }

    pub(super) fn insert_reserved(&mut self, value: T) -> usize {
        let slot = Slot::Live(Node {
            value,
            prev: self.last,
            next: NONE,
        });
        let index = if self.free == NONE {
            let index = self.slots.len();
            assert!(
                index < self.slots.capacity(),
                "slot insertion must have capacity"
            );
            self.slots.push(slot);
            index
        } else {
            let index = self.free;
            let Slot::Free { next } = core::mem::replace(&mut self.slots[index], slot) else {
                unreachable!("free-list points to a live slot");
            };
            self.free = next;
            index
        };
        if self.last == NONE {
            self.first = index;
        } else {
            self.node_mut(self.last).next = index;
        }
        self.last = index;
        self.live += 1;
        index
    }

    pub(super) fn remove(&mut self, index: usize) -> T {
        let Slot::Live(node) =
            core::mem::replace(&mut self.slots[index], Slot::Free { next: self.free })
        else {
            unreachable!("retiring a vacant checkpoint slot");
        };
        if node.prev == NONE {
            self.first = node.next;
        } else {
            self.node_mut(node.prev).next = node.next;
        }
        if node.next == NONE {
            self.last = node.prev;
        } else {
            self.node_mut(node.next).prev = node.prev;
        }
        self.free = index;
        self.live -= 1;
        node.value
    }

    fn node(&self, index: usize) -> &Node<T> {
        match &self.slots[index] {
            Slot::Live(node) => node,
            Slot::Free { .. } => unreachable!("checkpoint index points to vacancy"),
        }
    }

    fn node_mut(&mut self, index: usize) -> &mut Node<T> {
        match &mut self.slots[index] {
            Slot::Live(node) => node,
            Slot::Free { .. } => unreachable!("checkpoint index points to vacancy"),
        }
    }

    pub(super) fn iter(&self) -> impl ExactSizeIterator<Item = &T> {
        Iter {
            slots: self,
            next: self.first,
            remaining: self.live,
        }
    }
}

impl<T> Index<usize> for Slots<T> {
    type Output = T;
    fn index(&self, index: usize) -> &Self::Output {
        &self.node(index).value
    }
}

impl<T> IndexMut<usize> for Slots<T> {
    fn index_mut(&mut self, index: usize) -> &mut T {
        &mut self.node_mut(index).value
    }
}

struct Iter<'a, T> {
    slots: &'a Slots<T>,
    next: usize,
    remaining: usize,
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            assert_eq!(self.next, NONE);
            return None;
        }
        let node = self.slots.node(self.next);
        self.next = node.next;
        self.remaining -= 1;
        Some(&node.value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl<T> ExactSizeIterator for Iter<'_, T> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_slots_are_reused_without_moving_live_indices_or_replay_order() {
        let mut slots = Slots::new();
        let insert = |slots: &mut Slots<u8>, data| {
            slots.reserve_insert().unwrap();
            slots.insert_reserved(data)
        };
        let a = insert(&mut slots, 10);
        let b = insert(&mut slots, 11);
        let c = insert(&mut slots, 12);
        assert_eq!(slots.remove(b), 11);
        assert_eq!(insert(&mut slots, 13), b);
        assert_eq!(slots[c], 12);
        assert_eq!(slots.iter().copied().collect::<Vec<_>>(), [10, 12, 13]);
        assert_eq!(slots.remove(a), 10);
        assert_eq!(slots.remove(b), 13);
        assert_eq!(slots.iter().copied().collect::<Vec<_>>(), [12]);
        assert_eq!(slots.remove(c), 12);
        assert_eq!(slots.iter().len(), 0);
        assert_eq!(insert(&mut slots, 14), c);
        assert_eq!(slots.iter().copied().collect::<Vec<_>>(), [14]);
    }
}
