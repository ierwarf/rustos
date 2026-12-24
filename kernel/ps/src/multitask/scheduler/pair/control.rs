//! Lock-free control word of one CPU's paired execution descriptor (`pair.rs`).
//!
//! - **Owner:** only the owning CPU transitions the phase (`begin_prepare`,
//!   `publish_partner`, `make_live`, `begin_break`, `vacate`). Remote CPUs only
//!   read (`holds_partner`, `break_requested`) or post a break request through
//!   `post_break_flags`, which is a CAS on the word that keeps the phase.
//! - **Word:** bits 0..1 phase, bit 2 `FLAG_BREAK_REQUESTED`, bit 3
//!   `FLAG_WAKE_PARTNER`, bit 4 `FLAG_SWITCHING`, bits 16.. pair generation.
//! - **Partner identity:** `partner_slot_plus1` / `partner_owner_gen` are read
//!   by remote posts next to the word. A post is decided by a CAS on the word it
//!   read, so a partner change must move the word (`begin_switch` /
//!   `end_switch`) and no post may be recorded while the change is in progress.
//! - **Core only:** this file depends on `core::sync::atomic` alone, so the
//!   loom/shuttle proof crate (`formal/ring-proofs.d/lf_d.tsv`) runs this code.
//!   `pair.rs` owns the per-CPU statics and the scheduler-facing protocol.

use core::sync::atomic::{AtomicU64, Ordering};

pub const PHASE_MASK: u64 = 0x3;
pub const PHASE_VACANT: u64 = 0;
pub const PHASE_PREPARING: u64 = 1;
pub const PHASE_LIVE: u64 = 2;
pub const PHASE_BREAKING: u64 = 3;

pub const FLAG_BREAK_REQUESTED: u64 = 1 << 2;
pub const FLAG_WAKE_PARTNER: u64 = 1 << 3;
/// Owner's warm switch in progress: the partner identity is being replaced.
pub const FLAG_SWITCHING: u64 = 1 << 4;
pub const GEN_SHIFT: u32 = 16;

#[inline]
pub fn current_phase(word: u64) -> u64 {
    word & PHASE_MASK
}

pub struct PairControl {
    pub(super) state: AtomicU64,
    pub(super) partner_slot_plus1: AtomicU64,
    pub(super) partner_owner_gen: AtomicU64,
    generation_counter: AtomicU64,
}

impl PairControl {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(PHASE_VACANT),
            partner_slot_plus1: AtomicU64::new(0),
            partner_owner_gen: AtomicU64::new(0),
            generation_counter: AtomicU64::new(1),
        }
    }

    #[inline]
    pub fn pack(phase: u64, flags: u64, pair_gen: u64) -> u64 {
        (pair_gen << GEN_SHIFT) | (flags & !PHASE_MASK & ((1 << GEN_SHIFT) - 1)) | (phase & PHASE_MASK)
    }

    /// Phase and flags of the current word.
    #[inline]
    pub fn load(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Cold formation, owner only: `Vacant -> Preparing` under a fresh pair
    /// generation. Returns that generation, or `None` if the word was not Vacant.
    pub fn begin_prepare(&self) -> Option<u64> {
        // Owner only: single writer avoids a locked `xadd` on cold formation.
        let pair_gen = self.generation_counter.load(Ordering::Relaxed);
        self.generation_counter
            .store(pair_gen.wrapping_add(1), Ordering::Relaxed);
        self.state
            .compare_exchange(
                PHASE_VACANT,
                Self::pack(PHASE_PREPARING, 0, pair_gen),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| pair_gen)
    }

    /// Owner only: returns a Preparing pair whose partner was never published to `Vacant`.
    pub fn abort_prepare(&self) {
        self.state.store(PHASE_VACANT, Ordering::Release);
    }

    /// Owner only: publishes the partner identity `(slot, owner_gen)`.
    pub fn publish_partner(&self, slot: usize, owner_gen: u64) {
        self.partner_slot_plus1.store(slot as u64 + 1, Ordering::Release);
        self.partner_owner_gen.store(owner_gen, Ordering::Release);
    }

    /// Owner only: `Preparing -> Live`, keeping any break flag posted while preparing.
    pub fn make_live(&self) {
        let _ = self
            .state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                Some((word & !PHASE_MASK) | PHASE_LIVE)
            });
    }

    /// Lock-free conservation predicate: true when the word is Preparing, Live or
    /// Breaking and `(slot, expected_gen)` is the published partner.
    pub fn holds_partner(&self, slot: usize, expected_gen: u64) -> bool {
        let phase = current_phase(self.state.load(Ordering::Acquire));
        if !matches!(phase, PHASE_PREPARING | PHASE_LIVE | PHASE_BREAKING) {
            return false;
        }
        let partner = self.partner_slot_plus1.load(Ordering::Acquire);
        let partner_gen = self.partner_owner_gen.load(Ordering::Acquire);
        partner == (slot as u64) + 1 && partner_gen == expected_gen
    }

    #[inline]
    pub fn break_requested(&self) -> bool {
        let word = self.state.load(Ordering::Acquire);
        matches!(current_phase(word), PHASE_PREPARING | PHASE_LIVE)
            && (word & FLAG_BREAK_REQUESTED) != 0
    }

    /// Remote post. Sets `FLAG_BREAK_REQUESTED | add_flags` in the word, as one
    /// CAS, iff the word is Preparing or Live, not switching, and
    /// `(slot, expected_gen)` is the partner. Returns whether the request was recorded.
    pub fn post_break_flags(&self, slot: usize, expected_gen: u64, add_flags: u64) -> bool {
        self.state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                let phase = current_phase(word);
                if !matches!(phase, PHASE_PREPARING | PHASE_LIVE) || word & FLAG_SWITCHING != 0 {
                    return None;
                }
                let p = self.partner_slot_plus1.load(Ordering::Acquire);
                let g = self.partner_owner_gen.load(Ordering::Acquire);
                if p != (slot as u64) + 1 || g != expected_gen {
                    return None;
                }
                Some(word | FLAG_BREAK_REQUESTED | add_flags)
            })
            .is_ok()
    }

    /// Owner only: `Live -> Breaking`. Returns the word it replaced, so the owner
    /// sees every wake flag that a post recorded before this transition.
    pub fn begin_break(&self) -> Option<u64> {
        let mut final_word = 0;
        self.state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                if current_phase(word) != PHASE_LIVE {
                    return None;
                }
                final_word = (word & !PHASE_MASK) | PHASE_BREAKING;
                Some(final_word)
            })
            .ok()?;
        Some(final_word)
    }

    /// Owner only, warm switch: admits the switch iff the word is Live with no
    /// break recorded, and marks it Switching. From here no post is recorded
    /// until `end_switch`, so the partner identity cannot change under a post
    /// that read the word before this point.
    pub fn begin_switch(&self) -> bool {
        self.state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                if current_phase(word) != PHASE_LIVE
                    || word & (FLAG_BREAK_REQUESTED | FLAG_SWITCHING) != 0
                {
                    return None;
                }
                Some(word | FLAG_SWITCHING)
            })
            .is_ok()
    }

    /// Owner only: abandons a switch that has not published a new partner.
    pub fn cancel_switch(&self) {
        self.state.fetch_and(!FLAG_SWITCHING, Ordering::AcqRel);
    }

    /// Owner only, warm switch: publishes the new partner `(slot, owner_gen)`, then
    /// leaves Switching under a fresh pair generation. The new generation makes
    /// every post that read the pre-switch word fail its CAS, even though the
    /// phase and flags look the same again. No post can write the word while it is
    /// Switching, so this store cannot overwrite a recorded request.
    pub fn end_switch(&self, slot: usize, owner_gen: u64) {
        // Owner only: single writer avoids a locked `xadd` on every warm switch.
        let pair_gen = self.generation_counter.load(Ordering::Relaxed);
        self.generation_counter
            .store(pair_gen.wrapping_add(1), Ordering::Relaxed);
        self.publish_partner(slot, owner_gen);
        self.state.store(Self::pack(PHASE_LIVE, 0, pair_gen), Ordering::Release);
    }

    /// Owner only: clears the partner identity, then the word to Vacant.
    pub fn vacate(&self) {
        self.partner_slot_plus1.store(0, Ordering::Release);
        self.partner_owner_gen.store(0, Ordering::Release);
        self.state.store(PHASE_VACANT, Ordering::Release);
    }
}
