//! Per-process policy-state ownership across concurrent requests.
//!
//! - **Owner:** syscalld. One record per process holds its VMA/brk policy.
//! - **Boundary:** a request moves the record out for its whole span (no copy of
//!   the VMA table) and puts it back when it ends. While it is out the slot is
//!   `Borrowed`; a second request for the same process is refused as
//!   `NotAccepted` (the caller retries inside its own deadline) instead of
//!   rebuilding competing state from the kernel layout.
//! - **Lifecycle:** with a SLOW executor lane the lending request can outlive a
//!   process exec/exit. Lifecycle events therefore mark a borrowed slot
//!   `retired`; the returning request then discards its state rather than
//!   resurrecting a record for an address space that no longer exists. This is
//!   the exact undo of a lease that lost its process, and it is idempotent.
//! - **Concurrency:** callers hold the table's lock only for these O(log n)
//!   operations, never across a broker call.
//! - **Forbidden:** inserting state for a pid whose slot was removed while the
//!   state was out, and treating a borrowed slot as absent.
use alloc::collections::BTreeMap;

enum Slot<T> {
    Resident(T),
    Borrowed { retired: bool },
}

pub enum Acquire<T> {
    /// The process's retained state, now exclusively owned by the caller.
    Taken(T),
    /// No record: the caller builds one from the kernel layout and `release`s
    /// it. A placeholder reserves the slot meanwhile.
    Fresh,
    /// Another request owns the state: refuse as `NotAccepted`.
    Busy,
}

pub struct MmTable<T> {
    slots: BTreeMap<u64, Slot<T>>,
}

impl<T> MmTable<T> {
    pub const fn new() -> Self {
        Self { slots: BTreeMap::new() }
    }

    pub fn acquire(&mut self, pid: u64) -> Acquire<T> {
        match self.slots.get_mut(&pid) {
            None => {
                self.slots.insert(pid, Slot::Borrowed { retired: false });
                Acquire::Fresh
            }
            Some(Slot::Borrowed { .. }) => Acquire::Busy,
            Some(slot @ Slot::Resident(_)) => {
                let Slot::Resident(state) = core::mem::replace(slot, Slot::Borrowed { retired: false }) else {
                    unreachable!("matched Resident");
                };
                Acquire::Taken(state)
            }
        }
    }

    /// Returns a borrowed state. `true` when it was retained; `false` when the
    /// process was retired meanwhile and the state was discarded.
    pub fn release(&mut self, pid: u64, state: T) -> bool {
        match self.slots.get_mut(&pid) {
            Some(slot @ Slot::Borrowed { retired: false }) => {
                *slot = Slot::Resident(state);
                true
            }
            Some(Slot::Borrowed { retired: true }) => {
                self.slots.remove(&pid);
                false
            }
            // Removed (clear) or somehow resident: a late state is never inserted.
            Some(Slot::Resident(_)) | None => false,
        }
    }

    /// A `Fresh` acquisition failed before any state existed.
    pub fn abandon(&mut self, pid: u64) {
        if matches!(self.slots.get(&pid), Some(Slot::Borrowed { .. })) {
            self.slots.remove(&pid);
        }
    }

    /// Exec or exit: the retained state is dropped; an outstanding borrow is
    /// marked so its return is discarded.
    pub fn retire(&mut self, pid: u64) {
        match self.slots.get_mut(&pid) {
            Some(Slot::Borrowed { retired }) => *retired = true,
            Some(Slot::Resident(_)) => {
                self.slots.remove(&pid);
            }
            None => {}
        }
    }

    pub fn clear(&mut self) {
        self.slots.retain(|_, slot| match slot {
            Slot::Borrowed { retired } => {
                *retired = true;
                true
            }
            Slot::Resident(_) => false,
        });
    }

    /// Fork: the child inherits a copy of the parent's retained state, or no
    /// state when the parent's is out (the child rebuilds from the kernel).
    pub fn fork(&mut self, parent: u64, child: u64)
    where
        T: Clone,
    {
        let inherited = match self.slots.get(&parent) {
            Some(Slot::Resident(state)) => Some(state.clone()),
            _ => None,
        };
        match inherited {
            Some(state) => match self.slots.get_mut(&child) {
                Some(Slot::Borrowed { retired }) => *retired = true,
                _ => {
                    self.slots.insert(child, Slot::Resident(state));
                }
            },
            None => self.retire(child),
        }
    }

    #[cfg(test)]
    fn resident(&self, pid: u64) -> bool {
        matches!(self.slots.get(&pid), Some(Slot::Resident(_)))
    }
}

/// Inspection and seeding for other modules' tests. Production code reaches the
/// table only through `acquire`/`release`/`abandon`/`retire`/`clear`/`fork`.
#[cfg(test)]
impl<T> MmTable<T> {
    pub fn seed(&mut self, pid: u64, state: T) {
        self.slots.insert(pid, Slot::Resident(state));
    }
    pub fn resident_ref(&self, pid: u64) -> Option<&T> {
        match self.slots.get(&pid) {
            Some(Slot::Resident(state)) => Some(state),
            _ => None,
        }
    }
    pub fn resident_mut(&mut self, pid: u64) -> Option<&mut T> {
        match self.slots.get_mut(&pid) {
            Some(Slot::Resident(state)) => Some(state),
            _ => None,
        }
    }
    pub fn is_borrowed(&self, pid: u64) -> bool {
        matches!(self.slots.get(&pid), Some(Slot::Borrowed { .. }))
    }
    pub fn contains(&self, pid: u64) -> bool {
        self.slots.contains_key(&pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_request_for_a_borrowed_process_is_refused_not_rebuilt() {
        let mut table = MmTable::<u32>::new();
        assert!(matches!(table.acquire(7), Acquire::Fresh));
        assert!(matches!(table.acquire(7), Acquire::Busy), "placeholder reserves the slot");
        assert!(table.release(7, 1));
        let Acquire::Taken(state) = table.acquire(7) else { panic!("resident") };
        assert_eq!(state, 1);
        assert!(matches!(table.acquire(7), Acquire::Busy));
        assert!(table.release(7, 2));
        assert!(table.resident(7));
    }

    #[test]
    fn exec_or_exit_while_borrowed_discards_the_returning_state_once() {
        for event in [0, 1] {
            let mut table = MmTable::<u32>::new();
            table.acquire(9);
            table.release(9, 5);
            let Acquire::Taken(_) = table.acquire(9) else { panic!() };
            table.retire(9); // exec/exit arrives while the executor owns the state
            table.retire(9); // idempotent
            if event == 1 {
                table.clear();
            }
            assert!(!table.release(9, 6), "stale state must not be resurrected");
            assert!(!table.release(9, 6), "a second return is also discarded");
            assert!(matches!(table.acquire(9), Acquire::Fresh), "next request rebuilds from the kernel");
        }
    }

    #[test]
    fn a_failed_fresh_build_frees_the_placeholder() {
        let mut table = MmTable::<u32>::new();
        assert!(matches!(table.acquire(3), Acquire::Fresh));
        table.abandon(3);
        assert!(matches!(table.acquire(3), Acquire::Fresh));
    }

    #[test]
    fn fork_copies_resident_state_and_never_a_borrowed_one() {
        let mut table = MmTable::<u32>::new();
        table.acquire(1);
        table.release(1, 10);
        table.fork(1, 2);
        let Acquire::Taken(child) = table.acquire(2) else { panic!("child inherits") };
        assert_eq!(child, 10);
        let Acquire::Taken(_) = table.acquire(1) else { panic!() };
        table.fork(1, 3); // parent's state is out: the child rebuilds
        assert!(matches!(table.acquire(3), Acquire::Fresh));
    }
}
