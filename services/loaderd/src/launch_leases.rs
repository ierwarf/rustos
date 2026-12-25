//! Receive-owner-only staging leases. No borrowed cwd, retained reply cap or
//! mutable image parser crosses turns. Removing an entry returns its payload
//! for cancellation/descriptor cleanup outside the table operation.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum LeaseError { Full, Exhausted, Unknown, Owner, Lease }
pub struct Entry<T> { pub id: u64, pub owner: (u64, u64), pub end_ns: u64, pub value: T }
pub struct LaunchLeases<T, const N: usize> { slots: [Option<Entry<T>>; N], next_id: u64 }
impl<T, const N: usize> LaunchLeases<T, N> {
    pub const fn new() -> Self { Self { slots: [const { None }; N], next_id: 1 } }
    pub fn check_available(&self) -> Result<(), LeaseError> {
        if self.next_id == u64::MAX {
            Err(LeaseError::Exhausted)
        } else if self.slots.iter().all(Option::is_some) {
            Err(LeaseError::Full)
        } else {
            Ok(())
        }
    }
    /// Records currently held (the occupancy the stage counters report).
    pub fn in_use(&self) -> u32 { self.slots.iter().filter(|e| e.is_some()).count() as u32 }
    pub fn entries(&self) -> impl Iterator<Item = &Entry<T>> {
        self.slots.iter().flatten()
    }
    /// Updates each occupied slot in place without granting mutation of its
    /// identity, owner or lease. The receiver never unpublishes a live ticket
    /// while it installs the next stage.
    pub fn for_each_value_mut(&mut self, mut f: impl FnMut(u64, (u64, u64), u64, &mut T)) {
        for entry in self.slots.iter_mut().flatten() {
            f(entry.id, entry.owner, entry.end_ns, &mut entry.value);
        }
    }
    pub fn insert(&mut self, owner: (u64, u64), end_ns: u64, value: T) -> Result<u64, (LeaseError, T)> {
        let Some(next) = self.next_id.checked_add(1) else { return Err((LeaseError::Exhausted, value)); };
        let Some(index) = self.slots.iter().position(Option::is_none) else { return Err((LeaseError::Full, value)); };
        let id = self.next_id; self.next_id = next;
        self.slots[index] = Some(Entry { id, owner, end_ns, value });
        Ok(id)
    }
    fn index(&self, id: u64, owner: (u64, u64), end_ns: u64) -> Result<usize, LeaseError> {
        let (index, e) = self
            .slots
            .iter()
            .enumerate()
            .find_map(|(i, slot)| slot.as_ref().filter(|e| e.id == id).map(|e| (i, e)))
            .ok_or(LeaseError::Unknown)?;
        if e.owner != owner { return Err(LeaseError::Owner); }
        if e.end_ns != end_ns { return Err(LeaseError::Lease); }
        Ok(index)
    }
    pub fn get_mut(&mut self, id: u64, owner: (u64, u64), end_ns: u64) -> Result<&mut T, LeaseError> {
        let i = self.index(id, owner, end_ns)?;
        self.slots[i].as_mut().map(|e| &mut e.value).ok_or(LeaseError::Unknown)
    }
    pub fn take(&mut self, id: u64, owner: (u64, u64), end_ns: u64) -> Result<Entry<T>, LeaseError> {
        let i = self.index(id, owner, end_ns)?;
        self.slots[i].take().ok_or(LeaseError::Unknown)
    }
    /// Claims a prepared result only for the exact original sender and lease.
    /// An early POLL observes pending without taking custody or renewing it.
    pub fn take_ready(
        &mut self,
        id: u64,
        owner: (u64, u64),
        end_ns: u64,
        ready: impl FnOnce(&T) -> bool,
    ) -> Result<Option<Entry<T>>, LeaseError> {
        let i = self.index(id, owner, end_ns)?;
        let Some(entry) = self.slots[i].as_ref() else {
            return Err(LeaseError::Unknown);
        };
        if ready(&entry.value) {
            Ok(self.slots[i].take())
        } else {
            Ok(None)
        }
    }
    pub fn oldest_expiry(&self) -> Option<u64> {
        self.slots.iter().flatten().map(|entry| entry.end_ns).min()
    }
    pub fn expire_one(&mut self, now: u64) -> Option<Entry<T>> {
        let i = self.slots.iter().position(|e| e.as_ref().is_some_and(|e| e.end_ns <= now))?;
        self.slots[i].take()
    }
    pub fn cancel_owner(&mut self, id: u64, owner: (u64, u64)) -> Option<Entry<T>> {
        let i = self.slots.iter().position(|e| e.as_ref().is_some_and(|e| e.id == id && e.owner == owner))?;
        self.slots[i].take()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_owner_lease_and_non_reused_identity() {
        let mut leases = LaunchLeases::<u32, 1>::new();
        let id = leases.insert((1, 2), 50, 7).unwrap();
        assert_eq!(leases.get_mut(id, (1, 3), 50), Err(LeaseError::Owner));
        assert_eq!(leases.get_mut(id, (1, 2), 51), Err(LeaseError::Lease));
        assert_eq!(leases.check_available(), Err(LeaseError::Full));
        assert!(leases.expire_one(49).is_none());
        assert_eq!(leases.expire_one(50).unwrap().value, 7);
        let next = leases.insert((1, 2), 100, 8).unwrap();
        assert_ne!(next, id);
        assert!(leases.cancel_owner(next, (1, 3)).is_none());
        assert_eq!(leases.take(next, (1, 2), 100).unwrap().value, 8);
        assert_eq!(leases.get_mut(id, (1, 2), 50), Err(LeaseError::Unknown));
    }
    #[test]
    fn a_stage_transition_keeps_identity_owner_and_absolute_lease() {
        let mut leases = LaunchLeases::<u32, 2>::new();
        let id = leases.insert((1, 2), 50, 7).unwrap();
        let other = leases.insert((1, 2), 60, 8).unwrap();
        assert_eq!(leases.in_use(), 2);
        assert_eq!(leases.oldest_expiry(), Some(50));
        leases.for_each_value_mut(|work, owner, end, value| {
            assert_eq!(owner, (1, 2));
            if work == id { assert_eq!(end, 50); *value = 70; }
            else { assert_eq!((work, end, *value), (other, 60, 8)); }
        });
        assert_eq!(leases.get_mut(id, (1, 2), 50), Ok(&mut 70));
        assert_eq!(leases.get_mut(id, (1, 3), 50), Err(LeaseError::Owner));
        assert_eq!(leases.get_mut(id, (1, 2), 99), Err(LeaseError::Lease));
        // Undo is idempotent: a second cancel/expiry finds nothing.
        assert!(leases.cancel_owner(other, (1, 2)).is_some());
        assert!(leases.cancel_owner(other, (1, 2)).is_none());
        assert!(leases.expire_one(1_000).is_some());
        assert!(leases.expire_one(1_000).is_none());
        assert_eq!(leases.in_use(), 0);
    }
    #[test]
    fn only_the_exact_terminal_poll_can_take_the_prepared_image_once() {
        #[derive(Debug, Eq, PartialEq)]
        enum Prepare { Main, Interpreter, Ready(u32) }
        let mut leases = LaunchLeases::<Prepare, 1>::new();
        let owner = (17, 42);
        let end = 80;
        let id = leases.insert(owner, end, Prepare::Main).unwrap();
        let ready = |stage: &Prepare| matches!(stage, Prepare::Ready(_));

        assert!(leases.take_ready(id, owner, end, ready).unwrap().is_none());
        leases.for_each_value_mut(|_, _, _, stage| *stage = Prepare::Interpreter);
        assert!(leases.take_ready(id, owner, end, ready).unwrap().is_none());
        leases.for_each_value_mut(|_, _, _, stage| *stage = Prepare::Ready(4000));

        assert!(matches!(leases.take_ready(id, (17, 43), end, ready), Err(LeaseError::Owner)));
        assert!(matches!(leases.take_ready(id, owner, end + 1, ready), Err(LeaseError::Lease)));
        assert_eq!(leases.take_ready(id, owner, end, ready).unwrap().unwrap().value, Prepare::Ready(4000));
        assert!(matches!(leases.take_ready(id, owner, end, ready), Err(LeaseError::Unknown)));
    }

    #[test]
    fn admission_failure_returns_ownership_and_counter_never_wraps() {
        let mut leases = LaunchLeases::<u32, 1>::new();
        leases.insert((1, 2), 50, 7).unwrap();
        assert_eq!(leases.insert((1, 2), 50, 8), Err((LeaseError::Full, 8)));
        leases.next_id = u64::MAX;
        leases.expire_one(50);
        assert_eq!(leases.check_available(), Err(LeaseError::Exhausted));
        assert_eq!(leases.insert((1, 2), 100, 9), Err((LeaseError::Exhausted, 9)));
    }
}
