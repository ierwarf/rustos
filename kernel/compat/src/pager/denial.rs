//! Generation-exact file-fault denial publication between `pagerd` replies
//! and resuming faulting tasks.
//!
//! Each fault token carries a 1-based slot index in its low bits and a
//! monotonic generation in its upper bits. Recording a denied token with
//! `Ordering::Release` before `wake_fault_owner` pairs with `Ordering::Acquire`
//! after wakeup, so a resumed task always observes its own denial and never
//! matches a stale denial from an earlier generation of the same slot.

use core::sync::atomic::{AtomicU64, Ordering};

pub(super) const FILE_FAULT_DENIAL_SLOTS: usize = rustos_user_abi::pager::PAGER_MAX_FAULT_SLOTS;
pub(super) const FILE_FAULT_TOKEN_SLOT_MASK: u64 = rustos_user_abi::pager::PAGER_FAULT_TOKEN_SLOT_MASK;

pub(super) struct FileFaultDenialTable {
    tokens: [AtomicU64; FILE_FAULT_DENIAL_SLOTS],
}

impl FileFaultDenialTable {
    pub(super) const fn new() -> Self {
        Self {
            tokens: [const { AtomicU64::new(0) }; FILE_FAULT_DENIAL_SLOTS],
        }
    }

    fn slot_index(token: u64) -> Option<usize> {
        let slot = usize::try_from(token & FILE_FAULT_TOKEN_SLOT_MASK).ok()?;
        slot.checked_sub(1).filter(|&idx| idx < FILE_FAULT_DENIAL_SLOTS)
    }

    pub(super) fn note_denied(&self, token: u64) {
        if token == 0 {
            return;
        }
        if let Some(slot) = Self::slot_index(token) {
            // ORDERING: Release pairs with `was_denied` across the
            // `wake_fault_owner` -> resume edge; each token carries a monotonic
            // slot generation, so a stale denial can never match a later fault.
            self.tokens[slot].store(token, Ordering::Release);
        }
    }

    pub(super) fn was_denied(&self, token: u64) -> bool {
        if token == 0 {
            return false;
        }
        Self::slot_index(token).is_some_and(|slot| {
            // ORDERING: Acquire pairs with `note_denied`.
            self.tokens[slot].load(Ordering::Acquire) == token
        })
    }
}
