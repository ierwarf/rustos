//! One way of the direct-mapped `(task id, slot)` hint table.
//!
//! Owner: `task_directory.rs` (set selection, record/forget policy).
//! Boundary: core-only so Loom and Shuttle run this production file
//! (`formal/ring-proofs.d/ps_task_hint_way.tsv`).
//! Protocol: a per-way sequence lock. `seq == 0` is empty, odd is a write in
//! flight, even and non-zero is a coherent `(task_id, slot)` pair. A hint is an
//! optional accelerator that every caller revalidates, so a writer that finds
//! another writer in flight simply drops its own update instead of waiting.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub(super) struct HintWay {
    seq: AtomicU32,
    slot: AtomicU32,
    task_id: AtomicU64,
}

impl HintWay {
    pub(super) const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            slot: AtomicU32::new(0),
            task_id: AtomicU64::new(0),
        }
    }

    /// True when no pair is published and no write is in flight.
    pub(super) fn vacant(&self) -> bool {
        // ORDERING: Relaxed probe; the caller only chooses a victim way.
        self.seq.load(Ordering::Relaxed) == 0
    }

    pub(super) fn load(&self) -> Option<(u64, usize)> {
        // ORDERING: Acquire pairs with Release even sequence after publishing payload.
        let s1 = self.seq.load(Ordering::Acquire);
        if s1 == 0 || s1 & 1 != 0 {
            return None;
        }
        let id = self.task_id.load(Ordering::Relaxed);
        let slot = self.slot.load(Ordering::Relaxed);
        // ORDERING: Acquire ensures payload loads precede validating sequence check.
        core::sync::atomic::fence(Ordering::Acquire);
        // ORDERING: Acquire pairs with the writer's odd-sequence claim on overwrite.
        if self.seq.load(Ordering::Acquire) != s1 {
            return None;
        }
        Some((id, slot as usize))
    }

    /// Publishes `(task_id, slot)`. Returns false, leaving the way unchanged,
    /// when another writer holds it: callers race freely from several CPUs and
    /// two interleaved payload writes would publish one id with the other's slot
    /// under a valid even sequence.
    pub(super) fn store(&self, task_id: u64, slot: u32) -> bool {
        let s = self.seq.load(Ordering::Relaxed);
        if s & 1 != 0 {
            return false;
        }
        // ORDERING: Acquire claims the way (odd) against other writers and
        // synchronizes with the previous writer's Release publication.
        if self
            .seq
            .compare_exchange(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        // ORDERING: a Release store of the odd value would not order the later
        // payload stores before it; this fence keeps them after the claim for any
        // reader that validates its sequence behind an Acquire fence.
        core::sync::atomic::fence(Ordering::Release);
        self.task_id.store(task_id, Ordering::Relaxed);
        self.slot.store(slot, Ordering::Relaxed);
        let next = {
            let candidate = s.wrapping_add(2);
            if candidate == 0 { 2 } else { candidate }
        };
        // ORDERING: Release publishes coherent (task_id, slot) under even non-zero seq.
        self.seq.store(next, Ordering::Release);
        true
    }

    #[cfg(test)]
    pub(super) fn clear_if(&self, task_id: u64) {
        let s1 = self.seq.load(Ordering::Relaxed);
        if s1 == 0 || s1 & 1 != 0 {
            return;
        }
        if self.task_id.load(Ordering::Relaxed) == task_id {
            // ORDERING: Release clears empty way (seq = 0).
            let _ = self.seq.compare_exchange(s1, 0, Ordering::Release, Ordering::Relaxed);
        }
    }

    /// Boot-time scheduler reset only; no concurrent reader or writer.
    pub(super) fn clear(&self) {
        // ORDERING: Release clears way on boot reset.
        self.seq.store(0, Ordering::Release);
        self.task_id.store(0, Ordering::Relaxed);
        self.slot.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_writer_never_overwrites_a_way_another_writer_holds() {
        let way = HintWay::new();
        assert!(way.store(7, 70));
        assert_eq!(way.load(), Some((7, 70)));
        // Another CPU claimed the way: its odd sequence is in flight.
        let held = way.seq.load(Ordering::Relaxed).wrapping_add(1);
        way.seq.store(held, Ordering::Relaxed);
        assert!(!way.store(8, 80), "a held way must refuse the second writer");
        assert_eq!(way.seq.load(Ordering::Relaxed), held);
        assert_eq!(way.load(), None, "an in-flight write is never readable");
    }

    #[test]
    fn sequence_wraparound_never_reads_as_empty() {
        let way = HintWay::new();
        way.seq.store(u32::MAX - 1, Ordering::Relaxed);
        assert!(way.store(9, 90));
        assert_eq!(way.load(), Some((9, 90)));
        assert!(!way.vacant());
    }
}
