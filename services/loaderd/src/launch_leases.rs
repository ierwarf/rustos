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
    /// Puts back a record previously removed by `take`, keeping its identity,
    /// owner and absolute lease: a multi-stage PREPARE advances one stage per
    /// turn without renewing or re-minting the ticket. Refused (value returned)
    /// when the table is full, which cannot follow the `take` it undoes.
    pub fn restore(&mut self, entry: Entry<T>) -> Result<(), Entry<T>> {
        match self.slots.iter().position(Option::is_none) {
            Some(index) => { self.slots[index] = Some(entry); Ok(()) }
            None => Err(entry),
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
        let index = self.slots.iter().position(|e| e.as_ref().is_some_and(|e| e.id == id)).ok_or(LeaseError::Unknown)?;
        let e = self.slots[index].as_ref().unwrap();
        if e.owner != owner { return Err(LeaseError::Owner); }
        if e.end_ns != end_ns { return Err(LeaseError::Lease); }
        Ok(index)
    }
    pub fn get_mut(&mut self, id: u64, owner: (u64, u64), end_ns: u64) -> Result<&mut T, LeaseError> {
        let i = self.index(id, owner, end_ns)?;
        Ok(&mut self.slots[i].as_mut().unwrap().value)
    }
    pub fn take(&mut self, id: u64, owner: (u64, u64), end_ns: u64) -> Result<Entry<T>, LeaseError> {
        let i = self.index(id, owner, end_ns)?;
        Ok(self.slots[i].take().unwrap())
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
        let mut entry = leases.take(id, (1, 2), 50).unwrap();
        entry.value = 70;
        assert!(leases.restore(entry).is_ok());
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
    fn restore_into_a_full_table_returns_the_record() {
        let mut leases = LaunchLeases::<u32, 1>::new();
        let id = leases.insert((1, 2), 50, 7).unwrap();
        let entry = leases.take(id, (1, 2), 50).unwrap();
        leases.insert((1, 2), 60, 8).unwrap();
        assert_eq!(leases.restore(entry).unwrap_err().value, 7);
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
