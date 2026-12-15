//! GUI snapshot slot protocol: the FREE -> WRITING -> READY claim word, the
//! live capability generation and the retained content generation of one
//! shared-surface pool slot, plus the single host-writer generation word.
//!
//! - **Owner:** `dvm_display` owns the slot table; `publish_frame` (host
//!   writer), `drain_dvm_control` (DVM RELEASE), `reinvite_newest_ready_slot`
//!   and install call this file so the exact transitions run unchanged under
//!   the ring-proof model checkers (`formal/ring-proofs.d/dvm_display_gui_slot.tsv`).
//! - **Lifecycle:** the host writer claims FREE -> WRITING (preferring the slot
//!   whose retained content generation is the immediate predecessor, so only
//!   the damage is patched), writes pixels, then publishes: content generation,
//!   live generation, and READY last (Release). The DVM's RELEASE is accepted
//!   only for a READY slot whose live generation matches; the single control
//!   drainer clears the live generation and then stores FREE. A failed or
//!   superseded write abandons the claim, clearing the content generation first
//!   so the half-written pixels are never an incremental base.
//! - **Concurrency:** the pixel bytes are plain memory ordered by the Release
//!   READY/FREE stores and the AcqRel claim CAS; the generation words are
//!   Release stores before READY. `PUBLISHED_GENERATION` has one host writer;
//!   a second writer loses the AcqRel CAS in `advance_published` and must
//!   abandon its slot.
//! - **Failure:** `try_claim` loses to any non-FREE state; `matches_ready`
//!   refuses a WRITING/FREE slot or a stale generation.
//! - **Forbidden:** storing FREE before the live generation is cleared, reusing
//!   a slot as an incremental base after `abandon`, publishing READY before the
//!   generation words.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

pub(super) const FREE: u8 = 0;
pub(super) const WRITING: u8 = 1;
pub(super) const READY: u8 = 2;

pub(super) struct GuiSlot {
    state: AtomicU8,
    /// Live capability token the DVM RELEASE record must echo; cleared on release.
    generation: AtomicU64,
    /// Pixel contents survive a validated RELEASE even though release authority
    /// does not; a later writer patches only the damage when this is the
    /// immediately preceding snapshot.
    content_generation: AtomicU64,
}

impl GuiSlot {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(FREE),
            generation: AtomicU64::new(0),
            content_generation: AtomicU64::new(0),
        }
    }

    /// Host-writer claim FREE -> WRITING.
    pub(super) fn try_claim(&self) -> bool {
        self.state
            .compare_exchange(
                FREE,
                WRITING,
                // ORDERING: AcqRel claim FREE -> WRITING; Acquire pairs with the Release FREE store that freed the slot
                // (DVM release or abandon), so the earlier owner's bookkeeping is visible. Failure Acquire only reports busy.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// The retained content generation, or 0 when the pixels are not a base.
    pub(super) fn content_generation(&self) -> u64 {
        // ORDERING: Acquire reads the retained content generation; pairs with the Release store at publish.
        self.content_generation.load(Ordering::Acquire)
    }

    /// Gives a WRITING claim back without publishing.
    pub(super) fn abandon(&self) {
        // ORDERING: Release abandons the reserved slot (content generation cleared first, so a half-written slot is never
        // an incremental base); the FREE store pairs with the AcqRel claim CAS.
        self.content_generation.store(0, Ordering::Release);
        self.state.store(FREE, Ordering::Release);
    }

    /// Publishes WRITING -> READY for `generation` after the pixels are written.
    pub(super) fn publish_ready(&self, generation: u64) {
        // ORDERING: Release stores publish the slot, ending with READY; the DVM-visible host record was written before them.
        // `matches_ready` Acquire-loads READY then the generation.
        self.content_generation.store(generation, Ordering::Release);
        self.generation.store(generation, Ordering::Release);
        self.state.store(READY, Ordering::Release);
    }

    /// Whether the DVM may release this slot with `generation`: READY and the
    /// live generation matches. A slot the host never published, or that is
    /// WRITING/FREE, cannot be released by the DVM.
    pub(super) fn matches_ready(&self, generation: u64) -> bool {
        // ORDERING: Acquire of READY then the generation pairs with publish_ready's Release stores (generation before READY).
        self.state.load(Ordering::Acquire) == READY && self.generation.load(Ordering::Acquire) == generation
    }

    /// The live generation when READY, otherwise 0.
    pub(super) fn ready_generation(&self) -> u64 {
        // ORDERING: Acquire of READY then the generation, as in `matches_ready`.
        if self.state.load(Ordering::Acquire) == READY {
            self.generation.load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// Validated DVM release by the single control drainer: clear the live
    /// generation, then store FREE (the content generation is retained).
    pub(super) fn release_ready(&self) {
        // ORDERING: the live generation is cleared, then Release FREE pairs with `try_claim`'s AcqRel CAS.
        self.generation.store(0, Ordering::Release);
        self.state.store(FREE, Ordering::Release);
    }

    /// Install-time reset; no claim or release may be running.
    pub(super) fn reset(&self) {
        // ORDERING: part of the install publication; ordered by the Release INSTALLED store that follows.
        self.state.store(FREE, Ordering::Release);
        self.generation.store(0, Ordering::Release);
        self.content_generation.store(0, Ordering::Release);
    }

    // TEST-HARNESS: only the ring-proof harness reads the words directly.
    #[allow(dead_code)]
    pub(super) fn state(&self) -> u8 {
        // ORDERING: Acquire state read.
        self.state.load(Ordering::Acquire)
    }

    // TEST-HARNESS: only the ring-proof harness reads the words directly.
    #[allow(dead_code)]
    pub(super) fn live_generation(&self) -> u64 {
        // ORDERING: Acquire generation read.
        self.generation.load(Ordering::Acquire)
    }
}

/// Reserves a slot for the host writer: first the FREE slot whose retained
/// content generation is `preferred_generation` (the immediate predecessor),
/// then any FREE slot.
pub(super) fn reserve(slots: &[GuiSlot], preferred_generation: u64) -> Option<usize> {
    if preferred_generation != 0 {
        for (index, slot) in slots.iter().enumerate() {
            if slot.content_generation() == preferred_generation && slot.try_claim() {
                return Some(index);
            }
        }
    }
    for (index, slot) in slots.iter().enumerate() {
        if slot.try_claim() {
            return Some(index);
        }
    }
    None
}

/// The newest live READY generation across the pool (0 when none).
pub(super) fn newest_ready_generation(slots: &[GuiSlot]) -> u64 {
    let mut newest = 0_u64;
    for slot in slots {
        let generation = slot.ready_generation();
        if generation > newest {
            newest = generation;
        }
    }
    newest
}

/// Single-host-writer detection: only the writer whose `preferred` generation is
/// still current advances the published generation.
pub(super) fn advance_published(published: &AtomicU64, preferred: u64, generation: u64) -> bool {
    published
        .compare_exchange(
            preferred,
            generation,
            // ORDERING: AcqRel CAS detects a second host writer: only the writer whose preferred generation
            // is still current succeeds; failure Acquire observes the winner.
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
}
