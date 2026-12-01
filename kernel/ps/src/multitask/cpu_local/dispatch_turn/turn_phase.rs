//! Phase word and claim announcement of one CPU's dispatch turn (`dispatch_turn.rs`).
//!
//! - **Owner:** the owning CPU drives every phase edge through its own turn
//!   (`begin`, `seal`, `publish_installed` / `publish_unchanged`, `begin_commit`,
//!   `finish_commit`, `poison_*`). Only `claims` is read from another CPU.
//! - **Claim word:** `announce` precedes the owner CAS that claims a slot and
//!   `retract` / the installing publication ends it. Any CPU reads it through
//!   `claims` to tell a claim in flight from an ordinary executing task.
//! - **Core only:** this file depends on `core::sync::atomic` alone, so the
//!   loom/shuttle proof crate (`formal/ring-proofs.d/lf_d.tsv`) runs this code.

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

pub const VACANT: u8 = 0;
pub const OPEN: u8 = 1;
pub const PUBLISHING: u8 = 2;
pub const AWAITING_RSP: u8 = 3;
pub const POISONED: u8 = 4;
pub const COMMITTING: u8 = 5;

pub struct TurnPhase {
    phase: AtomicU8,
    /// The slot this CPU's dispatch is claiming or has claimed and not yet
    /// installed, plus one; zero when none. Readable from any CPU.
    claiming: AtomicUsize,
}

impl TurnPhase {
    pub const fn new() -> Self {
        Self {
            phase: AtomicU8::new(VACANT),
            claiming: AtomicUsize::new(0),
        }
    }

    /// Raw phase word, for assertions and tests.
    #[inline]
    pub fn load(&self, order: Ordering) -> u8 {
        self.phase.load(order)
    }

    /// Whether this turn is Open (its image and grants are still owned by the producer).
    #[inline]
    pub fn is_open(&self) -> bool {
        self.phase.load(Ordering::Acquire) == OPEN
    }

    /// Whether a placement grant may be completed: Publishing or Committing.
    #[inline]
    pub fn in_publication_or_commit(&self) -> bool {
        matches!(self.phase.load(Ordering::Acquire), PUBLISHING | COMMITTING)
    }

    /// `Vacant -> Open`: admits the unique producer of this CPU's turn.
    pub fn begin(&self) -> bool {
        self.phase
            .compare_exchange(VACANT, OPEN, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// `Open -> Publishing`: the producer seals its geometry and starts publication.
    pub fn seal(&self) -> bool {
        self.phase
            .compare_exchange(OPEN, PUBLISHING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// `Publishing -> Awaiting-RSP` for an installed switch. The claim ends
    /// first, so a remote stop sees the installed task as an ordinary executing one.
    pub fn publish_installed(&self) {
        // ORDERING: Release; the claim is installed, so a remote stop may
        // treat the claimed task as an ordinary executing one again.
        self.claiming.store(0, Ordering::Release);
        self.phase.store(AWAITING_RSP, Ordering::Release);
    }

    /// `Publishing -> Vacant` for an unchanged return.
    pub fn publish_unchanged(&self) {
        self.claiming.store(0, Ordering::Release);
        self.phase.store(VACANT, Ordering::Release);
    }

    /// `Awaiting-RSP -> Committing`: admits the unique post-RSP consumer.
    pub fn begin_commit(&self) -> bool {
        self.phase
            .compare_exchange(AWAITING_RSP, COMMITTING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// `Committing -> Vacant`: the consumer finished and reopens the CPU.
    pub fn finish_commit(&self) {
        self.phase.store(VACANT, Ordering::Release);
    }

    /// A dropped producer turn: ends its claim and poisons the CPU.
    pub fn poison_turn(&self) {
        self.claiming.store(0, Ordering::Release);
        self.phase.store(POISONED, Ordering::Release);
    }

    /// A dropped post-RSP consumer: poisons the CPU, without touching any claim.
    pub fn poison_commit(&self) {
        self.phase.store(POISONED, Ordering::Release);
    }

    /// Announces, BEFORE the owner CAS that claims `slot`, that this CPU's
    /// dispatch is about to own it.
    pub fn announce(&self, slot: usize) {
        // ORDERING: Release; precedes the claiming owner CAS in program order.
        self.claiming.store(slot + 1, Ordering::Release);
    }

    /// Withdraws the announcement when the claim fails.
    pub fn retract(&self) {
        self.claiming.store(0, Ordering::Release);
    }

    /// Whether this cell announces a claim of `slot` that is not yet installed.
    pub fn claims(&self, slot: usize) -> bool {
        // ORDERING: Acquire pairs with the announcing store; the caller read the
        // owner word (Acquire) first, which orders this load after the claim.
        self.claiming.load(Ordering::Acquire) == slot + 1
    }
}

#[cfg(test)]
impl TurnPhase {
    /// Isolated fixture recovery only: an exact phase transition, never a production edge.
    pub fn fixture_exchange(&self, from: u8, to: u8) -> Result<u8, u8> {
        self.phase.compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
    }

    /// Isolated fixture restoration only, never a production edge.
    pub fn fixture_store(&self, phase: u8) {
        self.phase.store(phase, Ordering::Release);
    }
}
