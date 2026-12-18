//! One GPU atlas submission slot: the FREE -> WRITING -> SUBMITTED claim word
//! and the capability words that identify the submission.
//!
//! - **Owner:** `dvm_display` owns the slot table; the submit, completion and
//!   epoch-reset paths call this file so the exact state transitions run
//!   unchanged under the ring-proof model checkers
//!   (`formal/ring-proofs.d/dvm_display_gpu_slot.tsv`).
//! - **Lifecycle:** a submitter claims FREE -> WRITING, stages the capability
//!   words, then publishes SUBMITTED. A completion querier claims SUBMITTED ->
//!   WRITING (single retirer), validates the DVM's completion against the
//!   words, then clears them and releases FREE, or hands the claim back to
//!   SUBMITTED. Epoch reset and install clear every slot.
//! - **Concurrency:** the words are Release-stored while the state is WRITING
//!   and consumed after the AcqRel claim/publication CAS. FREE is stored last
//!   (Release) so the next claimant's AcqRel CAS observes cleared words.
//!   Callers hold a `TransportClaim` for the whole transition; reset runs only
//!   after the lifecycle drained, so no transition overlaps it.
//! - **Failure:** `claim_write` loses to any non-FREE state; `claim_retire`
//!   distinguishes FREE (the submission was wiped by a reset) from busy.
//! - **Forbidden:** storing FREE before the words are cleared, reading the
//!   words without owning the WRITING claim, resetting under a live claim.

use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

pub(super) const FREE: u8 = 0;
pub(super) const WRITING: u8 = 1;
pub(super) const SUBMITTED: u8 = 2;

/// The identity of one submission as the kernel staged it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SlotCapability {
    pub(super) generation: u64,
    pub(super) sequence: u64,
    pub(super) context_id: u32,
    pub(super) context_epoch: u32,
    pub(super) submit_value: u64,
}

impl SlotCapability {
    // TEST-HARNESS: the proof compares against the cleared capability.
    #[allow(dead_code)]
    pub(super) const CLEARED: Self = Self {
        generation: 0,
        sequence: 0,
        context_id: 0,
        context_epoch: 0,
        submit_value: 0,
    };
}

/// Outcome of the single-retirer claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RetireClaim {
    Claimed,
    /// The submission no longer exists (reset or already retired).
    Free,
    /// Another submitter or retirer owns the slot right now.
    Busy,
}

pub(super) struct GpuSlot {
    state: AtomicU8,
    generation: AtomicU64,
    sequence: AtomicU64,
    context_id: AtomicU32,
    context_epoch: AtomicU32,
    submit_value: AtomicU64,
}

impl GpuSlot {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(FREE),
            generation: AtomicU64::new(0),
            sequence: AtomicU64::new(0),
            context_id: AtomicU32::new(0),
            context_epoch: AtomicU32::new(0),
            submit_value: AtomicU64::new(0),
        }
    }

    /// Submitter claim FREE -> WRITING.
    pub(super) fn claim_write(&self) -> bool {
        self.state
            .compare_exchange(
                FREE,
                WRITING,
                // ORDERING: the AcqRel CAS claims the slot; Acquire pairs with the Release
                // FREE stores (abandon, retirement, reset) so the prior owner's clears
                // happen-before this submitter's writes. Failure Acquire only reports busy.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Gives a WRITING claim back without publishing anything.
    pub(super) fn abandon(&self) {
        // ORDERING: Release orders this owner's earlier writes before the next claimant's
        // AcqRel CAS; nothing reached SUBMITTED.
        self.state.store(FREE, Ordering::Release);
    }

    /// Stages the capability words while the caller owns the WRITING claim.
    pub(super) fn stage(&self, capability: SlotCapability) {
        // ORDERING: Release stores while the state is still WRITING; they become visible to a
        // retirer through the SUBMITTED publication CAS.
        self.generation.store(capability.generation, Ordering::Release);
        self.sequence.store(capability.sequence, Ordering::Release);
        self.context_id.store(capability.context_id, Ordering::Release);
        self.context_epoch.store(capability.context_epoch, Ordering::Release);
        self.submit_value.store(capability.submit_value, Ordering::Release);
    }

    /// Publishes WRITING -> SUBMITTED after `stage`.
    pub(super) fn publish_submitted(&self) -> bool {
        self.state
            .compare_exchange(
                WRITING,
                SUBMITTED,
                // ORDERING: AcqRel publishes SUBMITTED after the staged Release stores;
                // failure Acquire observes a slot that was freed underneath the claim.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Single-retirer claim SUBMITTED -> WRITING.
    pub(super) fn claim_retire(&self) -> RetireClaim {
        match self.state.compare_exchange(
            SUBMITTED,
            WRITING,
            // ORDERING: AcqRel pairs with the publication CAS so the staged words are visible
            // to the retirer; failure Acquire classifies FREE versus busy.
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => RetireClaim::Claimed,
            Err(FREE) => RetireClaim::Free,
            Err(_) => RetireClaim::Busy,
        }
    }

    /// Hands a retire claim back to SUBMITTED.
    pub(super) fn restore_submitted(&self) {
        // ORDERING: AcqRel hands the claim back; failure only observes a slot that was freed.
        let _ = self
            .state
            .compare_exchange(WRITING, SUBMITTED, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Try delivering the receipt while the caller owns the exact retirement
    /// and transport claims. A copyout failure cannot spend the submission.
    /// Success still leaves the slot in WRITING for checked ack and release.
    pub(super) fn try_deliver_retirement<E>(
        &self,
        deliver: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        deliver().map_err(|error| {
            self.restore_submitted();
            error
        })
    }

    pub(super) fn sequence(&self) -> u64 {
        // ORDERING: Acquire pairs with the Release store of the staged sequence.
        self.sequence.load(Ordering::Acquire)
    }

    pub(super) fn context_epoch(&self) -> u32 {
        // ORDERING: Acquire pairs with the Release store of the staged epoch.
        self.context_epoch.load(Ordering::Acquire)
    }

    /// Reads the staged words; valid for the owner of the WRITING claim.
    pub(super) fn capability(&self) -> SlotCapability {
        // ORDERING: Acquire loads pair with the staged Release stores and the claim CAS.
        SlotCapability {
            generation: self.generation.load(Ordering::Acquire),
            sequence: self.sequence.load(Ordering::Acquire),
            context_id: self.context_id.load(Ordering::Acquire),
            context_epoch: self.context_epoch.load(Ordering::Acquire),
            submit_value: self.submit_value.load(Ordering::Acquire),
        }
    }

    /// Clears the words; the caller owns the WRITING claim or the drained epoch.
    pub(super) fn clear_capability(&self) {
        // ORDERING: Release clears precede the Release FREE store in `release`.
        self.generation.store(0, Ordering::Release);
        self.sequence.store(0, Ordering::Release);
        self.context_id.store(0, Ordering::Release);
        self.context_epoch.store(0, Ordering::Release);
        self.submit_value.store(0, Ordering::Release);
    }

    /// Final retirement store; call only after `clear_capability`.
    pub(super) fn release(&self) {
        // ORDERING: Release FREE is last; pairs with the next submitter's AcqRel claim CAS.
        self.state.store(FREE, Ordering::Release);
    }

    // TEST-HARNESS: only the ring-proof harness reads the state word directly.
    #[allow(dead_code)]
    pub(super) fn state(&self) -> u8 {
        // ORDERING: Acquire state read.
        self.state.load(Ordering::Acquire)
    }
}
