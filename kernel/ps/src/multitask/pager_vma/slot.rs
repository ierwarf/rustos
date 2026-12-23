//! One lock-free published VMA slot: odd/even sequence publication, the
//! exception-time installer permit, and the fork hold.
//!
//! - **Owner:** `kernel-ps` pager VMA publication; the per-process writer lock
//!   in the parent module serializes every writer of one slot.
//! - **Boundary:** Readers and installers use only the slot's atomics; no
//!   reader or installer takes a lock.
//! - **Lifecycle:** Writers publish an odd sequence, drain installers, change
//!   the payload, then commit the next even sequence.
//! - **Concurrency:** Readers retry on any sequence change; installers pair a
//!   registration with a sequence re-read across a SeqCst fence.
//! - **Failure:** An unstable, withdrawn or stale slot fails closed.
//! - **Forbidden:** A payload read accepted across a writer's invalidation.
//! - **Evidence:** `formal/ring-proofs.d/a_pager_slot.tsv` runs this file in
//!   Loom and Shuttle.

use core::sync::atomic::{AtomicU64, Ordering};

use rustos_user_abi::pager::{
    PagerEndpointCapabilityWire, PagerObjectIdentityWire, PagerVmRegionWire,
};

use super::{MAX_PUBLICATION_SEQUENCE, PagerVmaError};

/// How long a withdrawing writer waits for exception-time installers to drop
/// their permits before it fails closed.
///
/// Sized for host vCPU preemption, not for the installer's own work, which is
/// a handful of instructions. Exceeding it means an installer was descheduled
/// for longer than any ordinary host scheduling quantum, and the withdrawal
/// must not proceed on the assumption that it is finished.
#[cfg(rustos_boot_image)]
const INSTALLER_DRAIN_TIMEOUT_NS: u64 = 250_000_000;

pub(super) struct PublishedPagerVma {
    pub(super) sequence: AtomicU64,
    /// Number of exception-time installers that observed this exact published
    /// VMA and may still touch one of its prepared leaves.  A writer withdraws
    /// the publication before changing PTEs, then drains this count; the
    /// installer itself never takes the writer or process-state lock.
    fault_installers: AtomicU64,
    pub(super) start: AtomicU64,
    pub(super) end: AtomicU64,
    object_type: AtomicU64,
    object_rights: AtomicU64,
    backing_service: AtomicU64,
    object_slot: AtomicU64,
    object_generation: AtomicU64,
    pager_epoch: AtomicU64,
    backing_generation: AtomicU64,
    object_offset: AtomicU64,
    prot: AtomicU64,
    sharing: AtomicU64,
    commit_state: AtomicU64,
    vma_generation: AtomicU64,
    process_handle: AtomicU64,
    process_generation: AtomicU64,
    mm_generation: AtomicU64,
    fault_endpoint_slot: AtomicU64,
    fault_endpoint_generation: AtomicU64,
    fault_endpoint_rights: AtomicU64,
}

impl PublishedPagerVma {
    pub(super) const fn empty() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            fault_installers: AtomicU64::new(0),
            start: AtomicU64::new(0),
            end: AtomicU64::new(0),
            object_type: AtomicU64::new(0),
            object_rights: AtomicU64::new(0),
            backing_service: AtomicU64::new(0),
            object_slot: AtomicU64::new(0),
            object_generation: AtomicU64::new(0),
            pager_epoch: AtomicU64::new(0),
            backing_generation: AtomicU64::new(0),
            object_offset: AtomicU64::new(0),
            prot: AtomicU64::new(0),
            sharing: AtomicU64::new(0),
            commit_state: AtomicU64::new(0),
            vma_generation: AtomicU64::new(0),
            process_handle: AtomicU64::new(0),
            process_generation: AtomicU64::new(0),
            mm_generation: AtomicU64::new(0),
            fault_endpoint_slot: AtomicU64::new(0),
            fault_endpoint_generation: AtomicU64::new(0),
            fault_endpoint_rights: AtomicU64::new(0),
        }
    }

    /// An extent prefilter may reject an address only from one unchanged, even
    /// publication. Otherwise let the full snapshot decide; filtering from
    /// stale bounds can turn an in-flight valid first touch into `Stale`.
    pub(super) fn stable_extent(&self) -> Option<(u64, u64)> {
        // ORDERING: the final Acquire rechecks the writer's odd invalidation
        // or next even Release after both Relaxed bounds reads. The first
        // Acquire alone cannot authorize an early negative result.
        let before = self.sequence.load(Ordering::Acquire);
        if before & 1 != 0 {
            return None;
        }
        let start = self.start.load(Ordering::Relaxed);
        let end = self.end.load(Ordering::Relaxed);
        // ORDERING: an Acquire load orders only the operations after it, not
        // the Relaxed bounds reads above. The Acquire fence makes a bound
        // read from a writer's payload store also observe that writer's odd
        // invalidation (fence-to-fence with the writer's SeqCst fence), so the
        // re-read must see the same even publication sampled before the bounds
        // or the filter cannot discard the slot.
        core::sync::atomic::fence(Ordering::Acquire);
        let after = self.sequence.load(Ordering::Relaxed);
        Self::stable_extent_from_samples(before, after, start, end)
    }

    #[inline]
    pub(super) fn stable_extent_from_samples(
        before: u64,
        after: u64,
        start: u64,
        end: u64,
    ) -> Option<(u64, u64)> {
        (before == after && before & 1 == 0).then_some((start, end))
    }

    #[cfg(test)]
    pub(super) fn may_overlap(&self, start: u64, end: u64) -> bool {
        self.stable_extent().is_none_or(|(slot_start, slot_end)| {
            slot_start != 0 && start < slot_end && slot_start < end
        })
    }

    #[cfg(test)]
    pub(super) fn may_overlap_or_touch(&self, start: u64, end: u64) -> bool {
        self.stable_extent().is_none_or(|(slot_start, slot_end)| {
            slot_start != 0 && start <= slot_end && slot_start <= end
        })
    }

    pub(super) fn may_cover(&self, address: u64) -> bool {
        self.stable_extent()
            .is_none_or(|(start, end)| start != 0 && address >= start && address < end)
    }

    pub(super) fn snapshot(&self) -> Result<Option<PagerVmRegionWire>, PagerVmaError> {
        for _ in 0..2 {
            // ORDERING: this acquire observes the writer's final even Release
            // commit before any Relaxed payload field is read; an odd value
            // means no field in this attempt may become a fault authority.
            let before = self.sequence.load(Ordering::Acquire);
            if before & 1 != 0 {
                continue;
            }
            let start = self.start.load(Ordering::Relaxed);
            let region = PagerVmRegionWire {
                start,
                end: self.end.load(Ordering::Relaxed),
                object: PagerObjectIdentityWire {
                    object_type: self.object_type.load(Ordering::Relaxed) as u16,
                    reserved0: 0,
                    rights: self.object_rights.load(Ordering::Relaxed) as u32,
                    backing_service: self.backing_service.load(Ordering::Relaxed),
                    slot: self.object_slot.load(Ordering::Relaxed),
                    generation: self.object_generation.load(Ordering::Relaxed),
                    pager_epoch: self.pager_epoch.load(Ordering::Relaxed),
                    backing_generation: self.backing_generation.load(Ordering::Relaxed),
                },
                object_offset: self.object_offset.load(Ordering::Relaxed),
                prot: self.prot.load(Ordering::Relaxed) as u32,
                sharing: self.sharing.load(Ordering::Relaxed) as u16,
                commit_state: self.commit_state.load(Ordering::Relaxed) as u16,
                vma_generation: self.vma_generation.load(Ordering::Relaxed),
                process_handle: self.process_handle.load(Ordering::Relaxed),
                process_generation: self.process_generation.load(Ordering::Relaxed),
                mm_generation: self.mm_generation.load(Ordering::Relaxed),
                fault_endpoint: PagerEndpointCapabilityWire {
                    slot: self.fault_endpoint_slot.load(Ordering::Relaxed),
                    generation: self.fault_endpoint_generation.load(Ordering::Relaxed),
                    rights: self.fault_endpoint_rights.load(Ordering::Relaxed),
                },
                reserved1: [0; 2],
            };
            // ORDERING: the Acquire fence orders every Relaxed payload read
            // above before this re-read: a payload field that came from a
            // writer's store also carries that writer's odd invalidation
            // (fence-to-fence with the writer's SeqCst fence), so equality
            // proves no writer published or revoked the payload during this
            // snapshot. An Acquire load alone orders only what follows it.
            core::sync::atomic::fence(Ordering::Acquire);
            let after = self.sequence.load(Ordering::Relaxed);
            if before == after {
                return Ok((start != 0).then_some(region));
            }
        }
        Err(PagerVmaError::Unstable)
    }

    pub(super) fn publish(&self, region: Option<PagerVmRegionWire>) -> Result<(), PagerVmaError> {
        let before = self.sequence.load(Ordering::Relaxed);
        if before & 1 != 0 || before > MAX_PUBLICATION_SEQUENCE {
            return Err(PagerVmaError::Pressure);
        }
        // ORDERING: Release publishes the odd invalidation before the payload
        // changes, so a concurrent reader abandons its snapshot rather than
        // accepting a mixture of old and new VMA fields.
        self.sequence.store(before + 1, Ordering::Release);
        // The store above is followed by a load of a **different** location -
        // the installer count - while an installer does the mirror image:
        // register, then load this sequence. Release/Acquire orders neither
        // pair against the other, and x86 TSO permits exactly this StoreLoad
        // reordering, so without a full barrier a writer can read zero
        // installers while an installer reads a stale even sequence and takes
        // a permit. Both then own the same prepared leaf, and the writer
        // reclaims a frame an exception-time CAS is still installing into.
        // `loom-proof-kernel` enumerates that interleaving in one iteration,
        // and `formal/litmus/x86_64/pager_fault_install_permit.litmus` shows
        // its mutant reaching the forbidden state without this fence.
        // ORDERING: SeqCst fence, the store-buffer barrier that orders this
        // writer's odd-sequence store before its load of the installer count.
        core::sync::atomic::fence(Ordering::SeqCst);
        if region.is_none() && !self.drain_fault_installers() {
            // Payload remains intact; restore its prior stable sequence so
            // callers fail closed without publishing a half-withdrawn VMA.
            // ORDERING: Release restores the previously stable payload
            // before readers may accept its even sequence again.
            self.sequence.store(before, Ordering::Release);
            return Err(PagerVmaError::Unstable);
        }
        let region = region.unwrap_or_default();
        super::file_refs::replace(
            self.object_type.load(Ordering::Relaxed),
            self.object_slot.load(Ordering::Relaxed),
            &region,
        );
        self.start.store(region.start, Ordering::Relaxed);
        self.end.store(region.end, Ordering::Relaxed);
        self.object_type
            .store(u64::from(region.object.object_type), Ordering::Relaxed);
        self.object_rights
            .store(u64::from(region.object.rights), Ordering::Relaxed);
        self.backing_service
            .store(region.object.backing_service, Ordering::Relaxed);
        self.object_slot
            .store(region.object.slot, Ordering::Relaxed);
        self.object_generation
            .store(region.object.generation, Ordering::Relaxed);
        self.pager_epoch
            .store(region.object.pager_epoch, Ordering::Relaxed);
        self.backing_generation
            .store(region.object.backing_generation, Ordering::Relaxed);
        self.object_offset
            .store(region.object_offset, Ordering::Relaxed);
        self.prot.store(u64::from(region.prot), Ordering::Relaxed);
        self.sharing
            .store(u64::from(region.sharing), Ordering::Relaxed);
        self.commit_state
            .store(u64::from(region.commit_state), Ordering::Relaxed);
        self.vma_generation
            .store(region.vma_generation, Ordering::Relaxed);
        self.process_handle
            .store(region.process_handle, Ordering::Relaxed);
        self.process_generation
            .store(region.process_generation, Ordering::Relaxed);
        self.mm_generation
            .store(region.mm_generation, Ordering::Relaxed);
        self.fault_endpoint_slot
            .store(region.fault_endpoint.slot, Ordering::Relaxed);
        self.fault_endpoint_generation
            .store(region.fault_endpoint.generation, Ordering::Relaxed);
        self.fault_endpoint_rights
            .store(region.fault_endpoint.rights, Ordering::Relaxed);
        // ORDERING: the final even Release commits every preceding Relaxed
        // payload store; a reader that acquires this exact sequence may admit
        // the VMA only after its matching second sequence observation.
        self.sequence.store(before + 2, Ordering::Release);
        Ok(())
    }

    /// Waits for every installer that observed the now-odd publication to drop
    /// its permit. `false` means one did not, and withdrawal must not commit.
    ///
    /// The bound is wall-clock, not a spin count, and that distinction is the
    /// whole contract. An installer holds its permit across a lock-free frame
    /// reservation and one leaf CAS with interrupts clear: it cannot block,
    /// allocate, or be preempted by this guest, so in *guest* time the drain is
    /// always short. What it can lose is its physical CPU - a KVM host may
    /// deschedule that vCPU mid-permit for milliseconds. A fixed spin count
    /// measures the wrong clock and turns ordinary host scheduling into a
    /// spurious `munmap`/`mprotect` failure, which is exactly the shape that
    /// only appears under a loaded multi-vCPU guest.
    fn drain_fault_installers(&self) -> bool {
        // ORDERING: Acquire observes every installer Drop's Release decrement
        // before this writer changes any PTE topology. The fence in `publish`
        // is what keeps this load from being reordered before the odd-sequence
        // store that must precede it.
        if self.fault_installers.load(Ordering::Acquire) == 0 {
            return true;
        }
        #[cfg(rustos_boot_image)]
        {
            let mut deadline = kernel_hal::api::arch::clock::SpinDeadline::start();
            loop {
                // ORDERING: same Acquire/Release drain contract as the fast
                // path; a drained count means every installer's leaf CAS is
                // already visible to this writer.
                if self.fault_installers.load(Ordering::Acquire) == 0 {
                    return true;
                }
                if deadline.elapsed_nanos() >= INSTALLER_DRAIN_TIMEOUT_NS {
                    return false;
                }
                core::hint::spin_loop();
            }
        }
        #[cfg(not(rustos_boot_image))]
        {
            // Host tests have no monotonic clock and no concurrent installer
            // that outlives its caller, so a fixed bound is exact here.
            for _ in 0..1_000_000 {
                // ORDERING: as above; the host-test bound differs, the drain
                // contract does not.
                if self.fault_installers.load(Ordering::Acquire) == 0 {
                    return true;
                }
                core::hint::spin_loop();
            }
            false
        }
    }

    /// Holds this exact live publication at an odd sequence without clearing
    /// its payload. Fault readers therefore return `Unstable` and restart;
    /// unlike a stable empty publication, the hold can never turn a concurrent
    /// fork-time protection fault into an unmapped-address verdict.
    pub(super) fn begin_fork_hold(&self, expected: PagerVmRegionWire) -> Result<u64, PagerVmaError> {
        // ORDERING: acquire pairs with the prior even publication before the
        // expected payload is validated and converted into a writer hold.
        let before = self.sequence.load(Ordering::Acquire);
        if before == 0
            || before & 1 != 0
            || before > MAX_PUBLICATION_SEQUENCE - 2
            || self.snapshot()? != Some(expected)
        {
            return Err(PagerVmaError::Stale);
        }
        // ORDERING: release publishes the odd hold; the SeqCst fence closes the
        // writer/installer store-buffering cycle before installer drain.
        self.sequence.store(before + 1, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        if !self.drain_fault_installers() {
            // ORDERING: release withdraws the failed odd hold so later readers
            // may again observe the unchanged payload at its prior generation.
            self.sequence.store(before, Ordering::Release);
            return Err(PagerVmaError::Unstable);
        }
        Ok(before)
    }

    pub(super) fn finish_fork_hold(&self, before: u64) {
        // ORDERING: acquire proves this exact odd hold still owns the slot.
        assert_eq!(self.sequence.load(Ordering::Acquire), before + 1);
        // ORDERING: the payload was never changed; release of the next even
        // generation publishes completed parent downgrade and TLB ACK.
        self.sequence.store(before + 2, Ordering::Release);
    }

    pub(super) fn try_acquire_fault_install(
        &'static self,
        expected: PagerVmRegionWire,
    ) -> Result<PagerFaultInstallPermit, PagerVmaError> {
        self.try_acquire_fault_install_with_recheck(expected, || self.snapshot())
    }

    /// `recheck` is the final seqlock read, after registration. The custody
    /// guard must already exist even if that read itself returns an error.
    pub(super) fn try_acquire_fault_install_with_recheck(
        &'static self,
        expected: PagerVmRegionWire,
        recheck: impl FnOnce() -> Result<Option<PagerVmRegionWire>, PagerVmaError>,
    ) -> Result<PagerFaultInstallPermit, PagerVmaError> {
        // ORDERING: Acquire pairs with the publisher's final Release commit
        // before this prospective installer reads an exact VMA snapshot.
        let before = self.sequence.load(Ordering::Acquire);
        if before == 0 || before & 1 != 0 || self.snapshot()? != Some(expected) {
            return Err(PagerVmaError::Stale);
        }
        // ORDERING: AcqRel makes this installer visible to a withdrawing
        // writer before the second sequence check closes the publication race.
        self.fault_installers.fetch_add(1, Ordering::AcqRel);
        let permit = PagerFaultInstallPermit { slot: self };
        // The installer half of the store-buffer barrier described in
        // `publish`. Without it this registration and the sequence load below
        // may be reordered, and a writer whose own pair was reordered would
        // see no installer while this installer sees no withdrawal - each
        // concluding the other is absent.
        // ORDERING: SeqCst fence, ordering this registration before the
        // sequence re-read that decides whether the permit is issued.
        core::sync::atomic::fence(Ordering::SeqCst);
        // ORDERING: Acquire observes a writer's odd invalidation whenever that
        // writer did not observe this installer's count.
        let after = self.sequence.load(Ordering::Acquire);
        if before == after && after & 1 == 0 && recheck()? == Some(expected) {
            return Ok(permit);
        }
        // Both a mismatch here and an error in recheck drop the guard; a
        // rejected installer must never strand a writer or a reused slot.
        Err(PagerVmaError::Stale)
    }
}

/// Exact publication permit for a single IRQ-off prepared-leaf CAS.
///
/// The permit is deliberately neither cloneable nor transferable.  Dropping it
/// is the linearization point that lets a withdrawing VMA writer proceed to
/// ordinary locked PTE mutation and TLB reclamation.
pub struct PagerFaultInstallPermit {
    slot: &'static PublishedPagerVma,
}

impl Drop for PagerFaultInstallPermit {
    fn drop(&mut self) {
        // ORDERING: Release pairs with the withdrawing writer's Acquire drain
        // before it mutates or reclaims the prepared leaf. When the last
        // concurrent installer exits, wake writers waiting on `RES_VMA_STABLE`.
        if self.slot.fault_installers.fetch_sub(1, Ordering::Release) == 1 {
            super::super::resource_wait::notify_resource(
                super::super::resource_wait::RES_VMA_STABLE,
            );
        }
    }
}
