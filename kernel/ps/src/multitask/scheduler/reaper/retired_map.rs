//! 3-level lock-free radix-64 bitmap of retired-slot reap candidates.
//!
//! Owner: `reaper.rs` (candidate policy, slot range check, `claim_next`).
//! Boundary: core-only so Shuttle runs this production file
//! (`formal/ring-proofs.d/ps_reaper_retired_map.tsv`); production instantiates one
//! static sized from the task table.
//! Protocol: a set publishes bottom-up (leaf, L0 summary, root); a clear removes the
//! leaf bit and, when its word became empty, removes the summary and then re-checks
//! the child with a SeqCst load (Dekker), restoring the summary when a sibling set
//! raced the clear. Summaries may be set over an empty child (the iterator skips
//! empty words) but a set leaf bit is never hidden from the root. Updates of one slot
//! are serialized by the caller (the row's cleanup lock); siblings race freely.

use core::sync::atomic::{AtomicU64, Ordering};

pub(super) struct RetiredMap<const L1: usize, const L0: usize> {
    root: AtomicU64,
    l0: [AtomicU64; L0],
    l1: [AtomicU64; L1],
}

impl<const L1: usize, const L0: usize> RetiredMap<L1, L0> {
    pub(super) const fn new() -> Self {
        Self {
            root: AtomicU64::new(0),
            l0: [const { AtomicU64::new(0) }; L0],
            l1: [const { AtomicU64::new(0) }; L1],
        }
    }

    /// Marks or unmarks `slot`; `slot` must be below `L1 * 64`.
    pub(super) fn set(&self, slot: usize, candidate: bool) {
        let l1_idx = slot >> 6;
        let l1_bit = 1_u64 << (slot & 63);
        // Updates of one slot are serialized by the caller (Cleanup50), so a
        // Relaxed read sees the latest value of `l1_bit` and skips all SeqCst
        // RMW cache-line bouncing whenever the slot's candidate bit is unchanged.
        // ORDERING: Relaxed read of caller-exclusive slot bit; transitions remain SeqCst.
        if (self.l1[l1_idx].load(Ordering::Relaxed) & l1_bit != 0) == candidate {
            return;
        }
        let l0_idx = l1_idx >> 6;
        let l0_bit = 1_u64 << (l1_idx & 63);
        let root_bit = 1_u64 << l0_idx;
        if candidate {
            // ORDERING: SeqCst bottom-up pairs with SeqCst clear + re-check below.
            self.l1[l1_idx].fetch_or(l1_bit, Ordering::SeqCst);
            // ORDERING: SeqCst ensures L0 summary is visible before root summary.
            self.l0[l0_idx].fetch_or(l0_bit, Ordering::SeqCst);
            // ORDERING: SeqCst publishes root bit after lower levels are populated.
            self.root.fetch_or(root_bit, Ordering::SeqCst);
        } else {
            // ORDERING: SeqCst clears leaf bit before Dekker re-check of parent summary.
            let prev_l1 = self.l1[l1_idx].fetch_and(!l1_bit, Ordering::SeqCst);
            if (prev_l1 & !l1_bit) == 0 {
                // ORDERING: SeqCst clears L0 bit before re-reading L1 for concurrent sets.
                let prev_l0 = self.l0[l0_idx].fetch_and(!l0_bit, Ordering::SeqCst);
                // ORDERING: SeqCst Dekker re-check observes any sibling set racing with L0 clear.
                if self.l1[l1_idx].load(Ordering::SeqCst) != 0 {
                    // ORDERING: SeqCst restores L0 summary bit for the racing sibling.
                    self.l0[l0_idx].fetch_or(l0_bit, Ordering::SeqCst);
                    // ORDERING: SeqCst restores root summary bit after L0 restore.
                    self.root.fetch_or(root_bit, Ordering::SeqCst);
                } else if (prev_l0 & !l0_bit) == 0 {
                    // ORDERING: SeqCst clears root bit before Dekker re-check of L0.
                    self.root.fetch_and(!root_bit, Ordering::SeqCst);
                    // ORDERING: SeqCst Dekker re-check observes any sibling L0 set racing with root clear.
                    if self.l0[l0_idx].load(Ordering::SeqCst) != 0 {
                        // ORDERING: SeqCst restores root summary bit for the racing sibling L0 word.
                        self.root.fetch_or(root_bit, Ordering::SeqCst);
                    }
                }
            }
        }
    }

    pub(super) fn snapshot(&self) -> Candidates<'_, L1, L0> {
        Candidates {
            map: self,
            // ORDERING: Acquire pairs with SeqCst root publication to observe L0/L1 updates.
            root: self.root.load(Ordering::Acquire),
            l0_idx: 0,
            l0: 0,
            l1_idx: 0,
            l1: 0,
        }
    }
}

/// Iterates candidate slots in ascending slot order, O(1) per candidate.
pub(super) struct Candidates<'a, const L1: usize, const L0: usize> {
    map: &'a RetiredMap<L1, L0>,
    root: u64,
    l0_idx: usize,
    l0: u64,
    l1_idx: usize,
    l1: u64,
}

impl<const L1: usize, const L0: usize> Iterator for Candidates<'_, L1, L0> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.l1 != 0 {
                let bit = self.l1.trailing_zeros() as usize;
                self.l1 &= self.l1 - 1;
                return Some(self.l1_idx * 64 + bit);
            }
            if self.l0 != 0 {
                let off = self.l0.trailing_zeros() as usize;
                self.l0 &= self.l0 - 1;
                self.l1_idx = self.l0_idx * 64 + off;
                // ORDERING: Acquire pairs with SeqCst leaf publication before candidate capture.
                self.l1 = self.map.l1[self.l1_idx].load(Ordering::Acquire);
                continue;
            }
            if self.root == 0 {
                return None;
            }
            self.l0_idx = self.root.trailing_zeros() as usize;
            self.root &= self.root - 1;
            // ORDERING: Acquire pairs with SeqCst L0 publication before reading L1 words.
            self.l0 = self.map.l0[self.l0_idx].load(Ordering::Acquire);
        }
    }
}
