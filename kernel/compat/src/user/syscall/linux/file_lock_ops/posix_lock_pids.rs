//! Lock-free set of pids that took a POSIX record lock.
//!
//! A false positive only costs one vfsd round trip on a close; a false negative
//! would leak a lock, so a pid is inserted *before* the request that may create
//! the lock. Extracted so the real CAS protocol is exercised by the ring-proof
//! lane (`formal/ring-proofs.d/compat_posix_lock_pids.tsv`).
use core::sync::atomic::{AtomicU64, Ordering};

pub(super) const POSIX_LOCK_PID_SLOTS: usize = 256;

pub(super) struct PosixLockPids {
    pub(super) slots: [AtomicU64; POSIX_LOCK_PID_SLOTS],
}

impl PosixLockPids {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { AtomicU64::new(0) }; POSIX_LOCK_PID_SLOTS],
        }
    }

    /// `false` when the set is full (the caller reports `ENOLCK`).
    pub(super) fn insert(&self, pid: u64) -> bool {
        debug_assert!(pid != 0);
        for slot in &self.slots {
            // ORDERING: publish the PID before issuing a provider lock mutation.
            match slot.compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(current) if current == pid => return true,
                Err(_) => {}
            }
        }
        false
    }

    pub(super) fn contains(&self, pid: u64) -> bool {
        // ORDERING: observe the PID published before the potential mutation.
        self.slots.iter().any(|slot| slot.load(Ordering::Acquire) == pid)
    }

    /// Clears every slot naming `pid` (a hole-reuse race can duplicate one).
    pub(super) fn remove(&self, pid: u64) {
        for slot in &self.slots {
            // ORDERING: remove only the retiring subject's published PID.
            let _ = slot.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}
