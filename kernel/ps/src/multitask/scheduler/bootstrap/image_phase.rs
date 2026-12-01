//! Phase words of the one-shot scheduler image, core-only so that loom and
//! shuttle run the production state machine (`formal/ring-proofs.d/lf_a.tsv`).
//!
//! Owner: `bootstrap.rs` keeps the lifecycle wrappers (`ImageKey`, `InitialCpu`,
//! `Entry`, `ReadyImage`) and every effect they perform; this file owns each
//! phase transition they make. A refused transition writes nothing. Poison is the
//! only exit from an abandoned producer, and nothing here restarts boot.

use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// Image phases: `VACANT -> BUILDING -> READY`, or `POISON` from any abandonment.
pub(super) const VACANT: u8 = 0;
pub(super) const BUILDING: u8 = 1;
pub(super) const READY: u8 = 2;
pub(super) const POISON: u8 = 3;

/// Per-CPU phases: `FREE -> RESERVED -> EFFECTS -> PUBLISHING -> PUBLISHED`, then
/// the AP's `PUBLISHED -> ENTERING -> ONLINE`; `CPU_POISON` on abandonment.
pub(super) const FREE: u8 = 0;
pub(super) const RESERVED: u8 = 1;
pub(super) const EFFECTS: u8 = 2;
pub(super) const PUBLISHING: u8 = 3;
pub(super) const PUBLISHED: u8 = 4;
pub(super) const ENTERING: u8 = 5;
pub(super) const ONLINE: u8 = 6;
pub(super) const CPU_POISON: u8 = 7;

pub(super) struct CpuCell {
    pub(super) phase: AtomicU8,
    pub(super) generation: AtomicU64,
    pub(super) slot: AtomicUsize,
    pub(super) id: AtomicU64,
    pub(super) owner: AtomicU64,
}

impl CpuCell {
    const fn new() -> Self {
        Self {
            phase: AtomicU8::new(FREE),
            generation: AtomicU64::new(0),
            slot: AtomicUsize::new(0),
            id: AtomicU64::new(0),
            owner: AtomicU64::new(0),
        }
    }
}

/// Image phase word, the admitted CPU count, and one `CpuCell` per capacity slot.
pub(super) struct ImageCell<const N: usize> {
    pub(super) phase: AtomicU8,
    pub(super) count: AtomicUsize,
    pub(super) cpus: [CpuCell; N],
}

impl<const N: usize> ImageCell<N> {
    pub(super) const fn new() -> Self {
        Self {
            phase: AtomicU8::new(VACANT),
            count: AtomicUsize::new(0),
            cpus: [const { CpuCell::new() }; N],
        }
    }

    /// `VACANT -> BUILDING`, then records the admitted per-CPU generations. A single
    /// winner; a refused call writes nothing.
    pub(super) fn admit_image(&self, generations: &[u64]) -> bool {
        if generations.is_empty() || generations.len() > N || generations.iter().any(|g| *g == 0)
        {
            return false;
        }
        // ORDERING: AcqRel admits one builder. The tuple below is written after this
        // CAS and reaches APs through the Release in `seal`.
        if self
            .phase
            .compare_exchange(VACANT, BUILDING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        // ORDERING: Relaxed; the BSP is the only reader until `seal` publishes READY.
        self.count.store(generations.len(), Ordering::Relaxed);
        for (cell, generation) in self.cpus.iter().zip(generations) {
            // ORDERING: Relaxed; published to APs by `seal`'s Release.
            cell.generation.store(*generation, Ordering::Relaxed);
        }
        true
    }

    /// AP admission: `READY`, `1 <= cpu < count`, the exact generation, then
    /// `PUBLISHED -> ENTERING`. A single entrant per published CPU.
    pub(super) fn admit_entry(&self, cpu: usize, generation: u64) -> bool {
        // ORDERING: Acquire observes READY, which publishes the tuple and every CPU's
        // bank written before `seal`.
        if self.phase.load(Ordering::Acquire) != READY
            || cpu == 0
            || cpu >= self.count.load(Ordering::Relaxed)
        {
            return false;
        }
        let cell = &self.cpus[cpu];
        // ORDERING: Relaxed; the generation was written before READY.
        if generation == 0 || cell.generation.load(Ordering::Relaxed) != generation {
            return false;
        }
        // ORDERING: AcqRel admits one entrant; Acquire observes the CPU's bank.
        cell.phase
            .compare_exchange(PUBLISHED, ENTERING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// `FREE -> RESERVED` for `cpu`, bound to the producer's `slot` and UID. Returns
    /// the admitted generation. A UID already captured by another CPU is refused.
    pub(super) fn reserve_cpu(&self, cpu: usize, slot: usize, id: u64) -> Option<u64> {
        // ORDERING: Acquire observes the BUILDING admission before the tuple is read.
        if self.phase.load(Ordering::Acquire) != BUILDING
            || cpu >= self.count.load(Ordering::Relaxed)
            || (cpu == 0 && id != 0)
            || (cpu != 0 && id == 0)
        {
            return None;
        }
        // The physical CPU ledger must not alias an already captured task UID.
        if self.cpus.iter().enumerate().any(|(other, c)| {
            // ORDERING: Acquire observes the other CPU's reservation before its UID.
            other != cpu && c.phase.load(Ordering::Acquire) != FREE && c.id.load(Ordering::Relaxed) == id
        }) {
            return None;
        }
        let cell = &self.cpus[cpu];
        // ORDERING: AcqRel admits one producer per CPU; the bank fields follow.
        cell.phase
            .compare_exchange(FREE, RESERVED, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        // ORDERING: Relaxed; published to APs by the PUBLISHED Release and `seal`.
        cell.slot.store(slot, Ordering::Relaxed);
        cell.id.store(id, Ordering::Relaxed);
        Some(cell.generation.load(Ordering::Relaxed))
    }

    /// `RESERVED -> EFFECTS`: the producer may now perform its effects.
    pub(super) fn begin_effects(&self, cpu: usize) {
        // ORDERING: Release publishes the reservation before the owner's effects.
        self.cpus[cpu].phase.store(EFFECTS, Ordering::Release);
    }

    /// `EFFECTS -> PUBLISHING` for the producer `(generation, slot, id)`. A single
    /// winner; the producer must match its reservation exactly.
    pub(super) fn begin_publication(
        &self,
        cpu: usize,
        generation: u64,
        slot: usize,
        id: u64,
    ) -> bool {
        let cell = &self.cpus[cpu];
        // ORDERING: Acquire observes the BUILDING admission; the bank fields are the
        // producer's own writes.
        if self.phase.load(Ordering::Acquire) != BUILDING
            || cell.generation.load(Ordering::Relaxed) != generation
            || cell.slot.load(Ordering::Relaxed) != slot
            || cell.id.load(Ordering::Relaxed) != id
        {
            return false;
        }
        // ORDERING: AcqRel admits one publication per effects phase.
        cell.phase
            .compare_exchange(EFFECTS, PUBLISHING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// `PUBLISHING -> PUBLISHED`: the CPU's bank ACK, which `seal` reads.
    pub(super) fn complete_publication(&self, cpu: usize) -> Result<u8, u8> {
        // ORDERING: Release publishes the bank and owner before any reader that sees
        // PUBLISHED: `seal`, and an AP's `admit_entry` CAS.
        self.cpus[cpu]
            .phase
            .compare_exchange(PUBLISHING, PUBLISHED, Ordering::Release, Ordering::Acquire)
    }

    /// `BUILDING -> READY`, only once every admitted CPU is `PUBLISHED`.
    pub(super) fn seal(&self) -> bool {
        let count = self.count.load(Ordering::Relaxed);
        // ORDERING: Acquire observes each CPU's PUBLISHED Release before the tuple
        // is made visible by READY.
        if self.cpus[..count]
            .iter()
            .any(|c| c.phase.load(Ordering::Acquire) != PUBLISHED)
        {
            return false;
        }
        // ORDERING: Release publishes the tuple and all CPU banks to each AP's READY
        // Acquire in `admit_entry`.
        self.phase
            .compare_exchange(BUILDING, READY, Ordering::Release, Ordering::Acquire)
            .is_ok()
    }

    /// `ENTERING -> ONLINE` after the lifecycle transition.
    pub(super) fn complete_entry(&self, cpu: usize) -> Result<u8, u8> {
        // ORDERING: Release publishes the AP's online transition to the BSP's
        // readiness check.
        self.cpus[cpu]
            .phase
            .compare_exchange(ENTERING, ONLINE, Ordering::Release, Ordering::Acquire)
    }

    /// Abandonment of the image owner: the image never restarts.
    pub(super) fn poison_image(&self) {
        // ORDERING: Release publishes the poison after the owner's effects; it never
        // acknowledges hardware.
        self.phase.store(POISON, Ordering::Release);
    }

    /// Abandonment of one CPU's producer or entrant.
    pub(super) fn poison_cpu(&self, cpu: usize) {
        // ORDERING: Release publishes the poison after the owner's effects; it never
        // acknowledges hardware.
        self.cpus[cpu].phase.store(CPU_POISON, Ordering::Release);
    }
}
