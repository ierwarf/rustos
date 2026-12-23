//! Narrow physical-ledger API used by page-table and fault machinery.
//!
//! - **Owner:** The parent frame descriptor ledger owns every transition.
//! - **Boundary:** Callers provide exact physical root/frame and page VA keys.
//! - **Lifecycle:** Claims must publish or cancel; releases settle one key.
//! - **Concurrency:** Shared operations serialize on the frame role word.
//! - **Failure:** Stale, duplicate, invalid, or exhausted claims fail closed.
//! - **Forbidden:** Callers cannot mutate descriptor payload directly.
//! - **Evidence:** Parent ledger tests and registered COW source witnesses.

use super::*;

pub fn register_lazy_table_root(root_phys: u64) {
    FRAME_DESCRIPTORS.register_root(root_phys);
}

pub fn register_data_leaf_root(root_phys: u64) {
    assert!(FRAME_DESCRIPTORS.verify_root(root_phys).is_some());
}

pub fn claim_lazy_table_record(root_phys: u64, table_phys: u64) -> TableClaim {
    FRAME_DESCRIPTORS.claim_table(root_phys, table_phys)
}

pub fn publish_lazy_table_record(root_phys: u64, table_phys: u64) {
    FRAME_DESCRIPTORS.publish_table(root_phys, table_phys);
}

pub fn cancel_lazy_table_record(root_phys: u64, table_phys: u64) {
    FRAME_DESCRIPTORS.cancel_table(root_phys, table_phys);
}

pub fn lazy_table_record_count(root_phys: u64) -> usize {
    FRAME_DESCRIPTORS.table_count(root_phys)
}

pub fn lazy_table_record_is_owned(root_phys: u64, table_phys: u64) -> bool {
    FRAME_DESCRIPTORS.table_is_owned(root_phys, table_phys)
}

pub fn pop_lazy_table_record(root_phys: u64) -> Option<u64> {
    FRAME_DESCRIPTORS.pop_table(root_phys)
}

/// Removes one specific published lazy table from a live root's list. Caller
/// must serialize removals for `root_phys` (e.g. hold `&mut ProcessAddressSpace`).
pub(crate) fn remove_lazy_table_record(root_phys: u64, table_phys: u64) -> bool {
    super::super::irq_safe(|| FRAME_DESCRIPTORS.remove_table(root_phys, table_phys))
}

pub fn claim_data_leaf(root_phys: u64, virtual_address: u64, frame_phys: u64) -> DataClaim {
    FRAME_DESCRIPTORS.claim_exclusive_data(root_phys, virtual_address, frame_phys, true)
}

pub fn publish_data_leaf(root_phys: u64, virtual_address: u64, frame_phys: u64) {
    FRAME_DESCRIPTORS.publish_exclusive_data(root_phys, virtual_address, frame_phys);
}

pub fn cancel_data_leaf(root_phys: u64, virtual_address: u64, frame_phys: u64) {
    FRAME_DESCRIPTORS.cancel_exclusive_data(root_phys, virtual_address, frame_phys, true);
}

/// Claims at most 512 physically and virtually consecutive 4 KiB leaves with
/// one charge reservation. On failure no descriptor or charge is retained.
pub fn claim_data_leaf_run(root_phys: u64, virtual_address: u64, first_frame: u64, page_count: usize) -> DataClaim {
    FRAME_DESCRIPTORS.claim_exclusive_data_run(root_phys, virtual_address, first_frame, page_count)
}

pub fn publish_data_leaf_run(root_phys: u64, virtual_address: u64, first_frame: u64, page_count: usize) {
    FRAME_DESCRIPTORS.publish_exclusive_data_run(root_phys, virtual_address, first_frame, page_count);
}

pub fn cancel_data_leaf_run(root_phys: u64, virtual_address: u64, first_frame: u64, page_count: usize) {
    FRAME_DESCRIPTORS.cancel_exclusive_data_run(root_phys, virtual_address, first_frame, page_count);
}

pub fn deposit_anon_huge_table(root_phys: u64, virtual_address: u64, first_frame: u64, table_phys: u64) -> bool {
    FRAME_DESCRIPTORS.deposit_anon_huge_table(root_phys, virtual_address, first_frame, table_phys)
}

pub fn anon_huge_table(root_phys: u64, virtual_address: u64, first_frame: u64) -> Option<u64> {
    FRAME_DESCRIPTORS.anon_huge_table(root_phys, virtual_address, first_frame)
}

pub fn take_anon_huge_table(root_phys: u64, virtual_address: u64, first_frame: u64) -> Option<u64> {
    FRAME_DESCRIPTORS.take_anon_huge_table(root_phys, virtual_address, first_frame)
}

/// Claim a replacement backed by the locked COW mapping's existing charge.
pub fn claim_cow_replacement(claim: &CowMappingClaim, frame_phys: u64) -> DataClaim {
    FRAME_DESCRIPTORS.claim_exclusive_data(claim.root_phys, claim.virtual_address, frame_phys, false)
}

pub fn cancel_cow_replacement(claim: &CowMappingClaim, frame_phys: u64) {
    FRAME_DESCRIPTORS.cancel_exclusive_data(claim.root_phys, claim.virtual_address, frame_phys, false);
}

pub fn prepare_shared_alias(
    owner_root: u64,
    owner_va: u64,
    new_root: u64,
    new_va: u64,
    frame_phys: u64,
    kind: CowFrameKind,
    backing_identity: u64,
) -> Option<SharedAliasTicket> {
    FRAME_DESCRIPTORS.prepare_shared_alias(
        owner_root,
        owner_va,
        new_root,
        new_va,
        frame_phys,
        kind,
        backing_identity,
    )
}

pub fn publish_shared_alias(ticket: SharedAliasTicket) {
    FRAME_DESCRIPTORS.publish_shared_alias(ticket);
}

pub fn cancel_shared_alias(ticket: SharedAliasTicket) {
    FRAME_DESCRIPTORS.cancel_shared_alias(ticket);
}

pub fn prepare_shared_alias_run(
    owner_root: u64,
    new_root: u64,
    requests: &[SharedAliasRequest],
    tickets_out: &mut [SharedAliasTicket],
) -> Result<(), SharedAliasRunError> {
    FRAME_DESCRIPTORS.prepare_shared_alias_run(owner_root, new_root, requests, tickets_out)
}

/// Refill after rollback, in normal context outside the VMA, process and
/// address-space mutation locks. Existing claim/publish paths never allocate.
pub fn grow_cow_mapping_pool() -> MappingGrowth {
    FRAME_DESCRIPTORS.grow_mapping_pool()
}

pub fn publish_shared_alias_run(tickets: &[SharedAliasTicket]) {
    FRAME_DESCRIPTORS.publish_shared_alias_run(tickets);
}

pub fn cancel_shared_alias_run(tickets: &[SharedAliasTicket]) {
    FRAME_DESCRIPTORS.cancel_shared_alias_run(tickets);
}

pub fn rollback_shared_alias(ticket: SharedAliasTicket) -> bool {
    FRAME_DESCRIPTORS.rollback_shared_alias(ticket)
}

/// Claims independent cache custody; caller owns the allocated frame and pays
/// its source-residency charge before publication.
pub fn claim_private_file_cache_frame(frame_phys: u64, backing_identity: u64) -> bool {
    super::super::irq_safe(|| FRAME_DESCRIPTORS.claim_private_file_cache(frame_phys, backing_identity))
}

/// Withdraw capability and drain installers before releasing this custody.
/// Existing mapped leaves retain the frame through their own TLB-safe release.
pub fn release_private_file_cache_frame(frame_phys: u64, backing_identity: u64) -> Option<DataLeafRelease> {
    let released = super::super::irq_safe(|| {
        FRAME_DESCRIPTORS.release_private_file_cache(frame_phys, backing_identity)
    });
    if released == Some(DataLeafRelease::FrameRetained) {
        notify_cow_mappings_returned();
    }
    released
}

pub fn data_leaf_is_owned(root_phys: u64, virtual_address: u64, frame_phys: u64) -> bool {
    if let Some(owned) =
        FRAME_DESCRIPTORS.try_exclusive_data_is_owned(root_phys, virtual_address, frame_phys)
    {
        return owned;
    }
    super::super::irq_safe(|| FRAME_DESCRIPTORS.data_is_owned(root_phys, virtual_address, frame_phys))
}

pub fn data_leaf_cow_identity(
    root_phys: u64,
    virtual_address: u64,
    frame_phys: u64,
) -> Option<(CowFrameKind, u64)> {
    super::super::irq_safe(|| FRAME_DESCRIPTORS.cow_identity(root_phys, virtual_address, frame_phys))
}

pub fn try_claim_cow_mapping(
    root_phys: u64,
    virtual_address: u64,
    frame_phys: u64,
) -> Option<CowMappingClaim> {
    FRAME_DESCRIPTORS.try_claim_cow_mapping(root_phys, virtual_address, frame_phys)
}

pub fn cancel_cow_mapping(claim: CowMappingClaim) {
    FRAME_DESCRIPTORS.cancel_cow_mapping(claim);
}

pub fn commit_cow_mapping(claim: CowMappingClaim) -> DataLeafRelease {
    FRAME_DESCRIPTORS.commit_cow_mapping(claim)
}

pub fn promote_cow_mapping_in_place(claim: CowMappingClaim) {
    FRAME_DESCRIPTORS.promote_cow_mapping_in_place(claim);
}

pub fn release_data_leaf(
    root_phys: u64,
    virtual_address: u64,
    frame_phys: u64,
) -> Option<DataLeafRelease> {
    let released = super::super::irq_safe(|| {
        FRAME_DESCRIPTORS.release_data(root_phys, virtual_address, frame_phys)
    });
    if released == Some(DataLeafRelease::FrameRetained) {
        notify_cow_mappings_returned();
    }
    released
}

/// Coalesces descriptor releases for one already-withdrawn, TLB-safe unmap so
/// root leaf count and charge-group uncharging execute once instead of per
/// chunk or per leaf. `Drop` settles any pending count on early return.
pub(crate) struct DeferredDataRelease {
    root_phys: u64,
    released: u64,
    released_cow_mapping: bool,
}

pub(crate) struct DeferredDataReleaseBatch<'a> {
    root_phys: u64,
    valid: bool,
    released: &'a mut u64,
    released_cow_mapping: &'a mut bool,
}

impl DeferredDataRelease {
    pub(crate) fn new(root_phys: u64) -> Self {
        Self {
            root_phys,
            released: 0,
            released_cow_mapping: false,
        }
    }

    /// Runs `f` with local interrupts masked across one bounded chunk of
    /// descriptor releases, verifying `root_phys` once for the chunk.
    pub(crate) fn with_irq_batch(&mut self, f: impl FnOnce(&mut DeferredDataReleaseBatch<'_>)) {
        let root_phys = self.root_phys;
        let released = &mut self.released;
        let released_cow_mapping = &mut self.released_cow_mapping;
        super::super::irq_safe(|| {
            let valid = FRAME_DESCRIPTORS.verify_root(root_phys).is_some();
            let mut batch = DeferredDataReleaseBatch {
                root_phys,
                valid,
                released,
                released_cow_mapping,
            };
            f(&mut batch);
        });
    }

    /// Applies the accumulated `data_leaf_count` decrement and `charge::uncharge`
    /// once. Call this before returning any released frame to `PHYS_POOL`.
    pub(crate) fn finish(mut self) -> u64 {
        let count = core::mem::take(&mut self.released);
        if count != 0 {
            FRAME_DESCRIPTORS.settle_released_data_leaves(self.root_phys, count);
        }
        if core::mem::take(&mut self.released_cow_mapping) {
            notify_cow_mappings_returned();
        }
        count
    }
}

impl Drop for DeferredDataRelease {
    fn drop(&mut self) {
        if self.released != 0 {
            let count = core::mem::take(&mut self.released);
            FRAME_DESCRIPTORS.settle_released_data_leaves(self.root_phys, count);
        }
        if core::mem::take(&mut self.released_cow_mapping) {
            notify_cow_mappings_returned();
        }
    }
}

impl DeferredDataReleaseBatch<'_> {
    pub(crate) fn release_exclusive_prefix(
        &mut self,
        virtual_address: u64,
        first_frame: u64,
        page_count: usize,
    ) -> usize {
        if !self.valid {
            return 0;
        }
        let released = FRAME_DESCRIPTORS.release_exclusive_data_prefix_deferred(
            self.root_phys,
            virtual_address,
            first_frame,
            page_count,
        );
        *self.released += released as u64;
        released
    }

    pub(crate) fn release_leaf(
        &mut self,
        virtual_address: u64,
        frame_phys: u64,
    ) -> Option<DataLeafRelease> {
        if !self.valid {
            return None;
        }
        let result = FRAME_DESCRIPTORS.release_data_deferred(
            self.root_phys,
            virtual_address,
            frame_phys,
        )?;
        *self.released += 1;
        if result == DataLeafRelease::FrameRetained {
            *self.released_cow_mapping = true;
        }
        Some(result)
    }
}

/// Moves one live data mapping's ledger key from `old_va` to `new_va` of the
/// same root (see `FrameDescriptorLedger::rekey_data`). `false` changes nothing.
pub fn rekey_data_leaf(root_phys: u64, old_va: u64, new_va: u64, frame_phys: u64) -> bool {
    super::super::irq_safe(|| FRAME_DESCRIPTORS.rekey_data(root_phys, old_va, new_va, frame_phys))
}

/// Moves a slice of live data mappings belonging to `root_phys`, verifying the
/// root and descriptor table once for the run (see `rekey_data_run`).
/// On `Err(failed_index)`, earlier entries have been rolled back.
pub fn rekey_data_leaf_run(root_phys: u64, entries: &[RekeyRequest]) -> Result<(), usize> {
    super::super::irq_safe(|| FRAME_DESCRIPTORS.rekey_data_run(root_phys, entries))
}

pub fn data_leaf_count(root_phys: u64) -> Option<u64> {
    let root = FRAME_DESCRIPTORS.verify_root(root_phys)?;
    Some(root.data_leaf_count_or_map_head.load(DESCRIPTOR_ACQUIRE))
}

/// Lock-free split of a root's mapped data leaves, read without any lock.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DataLeafCensus {
    /// Every mapped 4 KiB data leaf of the root.
    pub mapped: u64,
    /// Leaves whose frame outlives the root: file-backed private COW frames
    /// and frames with two or more mappers. Killing the root frees none.
    pub shared: u64,
}

impl DataLeafCensus {
    /// Leaves whose frames only this root maps: what teardown returns.
    pub fn private(self) -> u64 {
        self.mapped.saturating_sub(self.shared)
    }
}

pub fn data_leaf_census(root_phys: u64) -> Option<DataLeafCensus> {
    FRAME_DESCRIPTORS.leaf_census(root_phys)
}

pub fn unregister_data_leaf_root(root_phys: u64) {
    FRAME_DESCRIPTORS.unregister_root(root_phys);
}

/// Binds a quiescent address-space root to a charge group and charges the data
/// leaves it already holds. See `charge` for the model.
pub fn bind_root_charge(root_phys: u64, group: usize) -> bool {
    FRAME_DESCRIPTORS.bind_charge(root_phys, group)
}

/// Whether `pages` more data leaves fit under every limit of the root's charge
/// group. Advisory; an unbound root always fits.
pub fn root_admits(root_phys: u64, pages: u64) -> bool {
    FRAME_DESCRIPTORS.root_admits(root_phys, pages)
}
