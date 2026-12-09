//! Token table that lets the Ring3 window server wake a Windows queue event.
//!
//! - **Owner:** compat; the wire vocabulary is `rustos_user_abi::syscall::winsrv`.
//! - **Lifecycle:** `publish` stores a `Weak` reference to the caller's own
//!   unnamed event under a fresh token. The table never keeps an event alive,
//!   so a closed event or an exited process makes the token dead; dead entries
//!   are pruned whenever a publish needs room.
//! - **Concurrency:** the table lock is never held together with
//!   `WIN32_SYNC_WAITERS`: `signal` upgrades the weak reference, drops the table
//!   lock, and only then runs the ordinary event-set path.
//! - **Failure:** per-process and total caps are checked before insertion; a
//!   token of another process is `NotOwner`, an unknown token `BadToken`, a dead
//!   one `Gone`.
//! - **Forbidden:** signalling anything but an event published here, reusing a
//!   token value while it is live, holding the lock across a wake.
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::{WINSRV_WAKE_PER_PROCESS_MAX, WINSRV_WAKE_TOTAL_MAX};

use super::objects::{current_object, modify_event_object};
use crate::user::process_state::{Win32SyncBody, Win32SyncObject};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall) enum WakeError {
    /// Unknown token.
    BadToken,
    /// The token belongs to a process other than the socket peer.
    NotOwner,
    /// The event or its process no longer exists.
    Gone,
    /// The per-process or the total cap is reached.
    Full,
    /// The handle is not an event of the calling process.
    NotAnEvent,
}

struct Entry {
    owner_pid: u64,
    object: Weak<Win32SyncObject>,
}

struct WakeTable {
    entries: BTreeMap<u32, Entry>,
    next: u32,
    per_process_max: usize,
    total_max: usize,
}

impl WakeTable {
    const fn new(per_process_max: usize, total_max: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            next: 1,
            per_process_max,
            total_max,
        }
    }

    fn prune(&mut self) {
        self.entries.retain(|_, entry| entry.object.strong_count() > 0);
    }

    fn insert(&mut self, owner_pid: u64, object: Weak<Win32SyncObject>) -> Result<u32, WakeError> {
        if self.entries.len() >= self.total_max
            || self.live_of(owner_pid) >= self.per_process_max
        {
            self.prune();
        }
        if self.entries.len() >= self.total_max || self.live_of(owner_pid) >= self.per_process_max
        {
            return Err(WakeError::Full);
        }
        // `entries.len() < total_max < u32::MAX`, so a free value exists within
        // one lap. Zero is never a token.
        let token = loop {
            let candidate = self.next;
            self.next = self.next.checked_add(1).unwrap_or(1);
            if candidate != 0 && !self.entries.contains_key(&candidate) {
                break candidate;
            }
        };
        self.entries.insert(token, Entry { owner_pid, object });
        Ok(token)
    }

    fn live_of(&self, owner_pid: u64) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.owner_pid == owner_pid)
            .count()
    }

    fn resolve(&mut self, token: u32, peer_pid: u64) -> Result<Arc<Win32SyncObject>, WakeError> {
        let Some(entry) = self.entries.get(&token) else {
            return Err(WakeError::BadToken);
        };
        if entry.owner_pid != peer_pid {
            return Err(WakeError::NotOwner);
        }
        match entry.object.upgrade() {
            Some(object) => Ok(object),
            None => {
                self.entries.remove(&token);
                Err(WakeError::Gone)
            }
        }
    }
}

static WAKE_TABLE: TrackedSpinLock<WakeTable, { LockClass::CompatWaitset as u8 }> =
    TrackedSpinLock::new(WakeTable::new(WINSRV_WAKE_PER_PROCESS_MAX, WINSRV_WAKE_TOTAL_MAX));

/// Publishes the calling process's event `handle`; returns its token.
pub(in crate::user::syscall) fn publish(handle: u64) -> Result<u32, WakeError> {
    let Some(pid) = crate::multitask::current_user_process_id() else {
        return Err(WakeError::NotAnEvent);
    };
    let object = current_object(handle).ok_or(WakeError::NotAnEvent)?;
    if !matches!(object.body(), Win32SyncBody::Event { .. }) {
        return Err(WakeError::NotAnEvent);
    }
    let weak = Arc::downgrade(&object);
    // Drop the strong reference before taking the table lock: the last strong
    // holder must never be released while the table lock is held.
    drop(object);
    WAKE_TABLE.lock().insert(pid as u64, weak)
}

/// Sets the event published as `token`, provided `peer_pid` published it.
pub(in crate::user::syscall) fn signal(token: u32, peer_pid: u64) -> Result<(), WakeError> {
    let object = WAKE_TABLE.lock().resolve(token, peer_pid)?;
    let result = modify_event_object(&object, true, false);
    // The strong reference may be the last one; release it with no lock held.
    drop(object);
    match result {
        Some(_) => Ok(()),
        None => Err(WakeError::Gone),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Arc<Win32SyncObject> {
        Win32SyncObject::event(None, false, false)
    }

    #[test]
    fn token_is_bound_to_its_publisher() {
        let mut table = WakeTable::new(4, 8);
        let object = event();
        let token = table.insert(7, Arc::downgrade(&object)).unwrap();
        assert_ne!(token, 0);
        assert_eq!(table.resolve(token, 8).err(), Some(WakeError::NotOwner));
        assert!(table.resolve(token, 7).is_ok());
        assert_eq!(table.resolve(token + 1, 7).err(), Some(WakeError::BadToken));
    }

    #[test]
    fn dead_event_is_gone_and_frees_its_slot() {
        let mut table = WakeTable::new(1, 4);
        let object = event();
        let token = table.insert(7, Arc::downgrade(&object)).unwrap();
        assert_eq!(
            table.insert(7, Arc::downgrade(&object)).err(),
            Some(WakeError::Full)
        );
        drop(object);
        assert_eq!(table.resolve(token, 7).err(), Some(WakeError::Gone));
        assert_eq!(table.resolve(token, 7).err(), Some(WakeError::BadToken));
        let fresh = event();
        assert!(table.insert(7, Arc::downgrade(&fresh)).is_ok());
    }

    #[test]
    fn caps_are_enforced_after_pruning_dead_entries() {
        let mut table = WakeTable::new(8, 2);
        let a = event();
        let b = event();
        let ta = table.insert(1, Arc::downgrade(&a)).unwrap();
        let tb = table.insert(2, Arc::downgrade(&b)).unwrap();
        assert_ne!(ta, tb);
        let c = event();
        assert_eq!(table.insert(3, Arc::downgrade(&c)).err(), Some(WakeError::Full));
        drop(a);
        assert!(table.insert(3, Arc::downgrade(&c)).is_ok());
    }
}
