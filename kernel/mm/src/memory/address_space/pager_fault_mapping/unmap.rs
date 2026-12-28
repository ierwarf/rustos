//! Sparse user-leaf scanning, protection updates, exact unmap withdrawal,
//! deferred descriptor release, relocation dispatch, and dirty-page tracking.
//!
//! - **Owner:** `kernel-mm` owns exact leaf preflight, withdrawal, shootdown
//!   ordering, deferred descriptor release, and bulk frame reclaim.
//! - **Boundary:** External segments must be page-aligned half-open user spans
//!   and must carry neither `ROOT_OWNED_USER_LEAF` nor an exact descriptor claim.
//! - **Lifecycle:** Preflight all present leaves -> withdraw exact PTEs under
//!   mutation guard -> flush TLB -> drop mutation guard -> release descriptors
//!   -> return reusable frames to the physical allocator.
//! - **Concurrency:** Withdrawals preserve A/D races via `fetch_update`; one-bit
//!   write-access protection updates use masked `fetch_and`/`fetch_or`.
//! - **Failure:** Preflight refusal leaves every PTE intact; mid-withdrawal
//!   staleness flushes and reclaims only the withdrawn prefix before returning.
//! - **Forbidden:** No freeing frames before shootdown ACK and descriptor
//!   release, no holding `SPACE_LOCKS` across bulk frame freeing, and no
//!   allocating scan storage proportional to an unpopulated virtual span.
//! - **Evidence:** `PageTableLifecycle`, `CowFrameLifecycle`, and
//!   `user_unmap_withdrawal_leaves_a_replaced_or_retagged_frame_intact`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::structures::paging::page_table::PageTableEntry;

use super::directory::{
    PD_SHIFT, PDPT_SHIFT, read_user_pt_entry_word, read_user_table_entry,
    with_prepared_user_atomic_table, with_user_table_entry_atomic,
};
use super::relocation;
use super::{
    AddressSpaceError, ENTRIES_PER_TABLE, PAGE_4KIB_U64, PageTableFlags, PagerFaultLeaf, PhysAddr,
    ProcessAddressSpace, ROOT_OWNED_USER_LEAF, TABLE_ENTRY_ADDR_MASK, USER_INACCESSIBLE_LEAF,
    USER_PML4_INDEX, USER_SPACE_END_EXCLUSIVE, VirtAddr, begin_address_space_mutation, eof_guard,
    huge, is_page_aligned, is_user_addr, kernel_vm, p1_index, p2_index, p3_index, p4_index,
    page_addr, phys, protect_4k_leaf_flags, validate_user_page_range,
};
use super::directory::pages_to_level_boundary;
use super::directory::PML4_SHIFT;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum LeafCoverage {
    AllMapped,
    PresentOwned,
}

impl ProcessAddressSpace {
    /// Updates protection on the present subset of a prepared pager range.
    pub fn protect_present_prepared_pager_fault_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
        flags: PageTableFlags,
    ) -> Result<usize, AddressSpaceError> {
        if page_count == 0 {
            return Err(AddressSpaceError::ZeroSizedAllocation);
        }
        validate_user_page_range(start, page_count)?;
        let page_flags = self.normalize_owned_user_page_flags(flags)?;
        self.demote_user_huge_pages(start, page_count)?;
        let root = self.root_phys();
        let mut present = 0_usize;
        for_each_user_pt_chunk_in_range(
            root,
            start,
            page_count,
            read_user_table_entry,
            |pt_phys, _, first_entry, entries_here| {
                for idx in first_entry..first_entry + entries_here {
                    let raw = read_user_pt_entry_word(pt_phys, idx);
                    if raw == 0 {
                        continue;
                    }
                    let entry_flags = PageTableFlags::from_bits_truncate(raw);
                    if !entry_flags.contains(PageTableFlags::PRESENT)
                        || raw & TABLE_ENTRY_ADDR_MASK == 0
                    {
                        return Err(AddressSpaceError::InvalidFrameOwnership);
                    }
                    if !entry_flags.contains(ROOT_OWNED_USER_LEAF) {
                        return Err(AddressSpaceError::NotMapped);
                    }
                    present += 1;
                }
                Ok(())
            },
        )?;
        if present == 0 {
            return Ok(0);
        }

        let _mutation = begin_address_space_mutation(root);
        for_each_user_pt_chunk_in_range(
            root,
            start,
            page_count,
            read_user_table_entry,
            |pt_phys, _chunk_virt, first_entry, entries_here| {
                protect_leaf_chunk(
                    pt_phys,
                    first_entry,
                    entries_here,
                    page_flags,
                    LeafCoverage::PresentOwned,
                )
            },
        )?;
        Ok(present)
    }

    /// Revokes the present subset of a prepared pager range and frees only
    /// frames owned by the exact, normal-time-reserved pager-leaf ledger.
    pub fn unmap_present_prepared_pager_fault_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<usize, AddressSpaceError> {
        if page_count == 0 {
            return Err(AddressSpaceError::ZeroSizedAllocation);
        }
        validate_user_page_range(start, page_count)?;
        self.demote_user_huge_pages(start, page_count)?;
        let range_end = pager_fault_range_end(start, page_count)?;
        let leaves = self.pager_fault_leaves_in_range(start.as_u64(), range_end, page_count)?;
        for leaf in leaves.iter().copied() {
            if !phys::data_leaf_is_owned(
                self.pml4_frame_phys,
                leaf.virtual_address,
                leaf.physical_address,
            ) {
                return Err(AddressSpaceError::InvalidFrameOwnership);
            }
        }
        self.unmap_preflighted_user_leaves(leaves, &[])
    }

    /// Unmap every present leaf in the range with no external segments;
    /// holes are tolerated.
    pub fn unmap_present_user_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<usize, AddressSpaceError> {
        self.unmap_present_user_pages_with_external_at(start, page_count, &[])
    }

    /// Revokes present 4 KiB user leaves, treating absent pages as holes.
    pub fn unmap_present_user_pages_with_external_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
        external_segments: &[(u64, u64)],
    ) -> Result<usize, AddressSpaceError> {
        validate_user_page_range(start, page_count)?;
        let range_end = pager_fault_range_end(start, page_count)?;
        let (external_segments, remaining_immutable) =
            self.immutable_unmap_plan(start.as_u64(), range_end, external_segments)?;
        let external_segments = external_segments.as_slice();
        validate_external_user_segments(external_segments)?;
        let direct_huge = match self.plan_user_huge_pages_for_unmap(
            start,
            range_end,
            external_segments,
        )? {
            huge::HugeUnmapPlan::None => Vec::new(),
            huge::HugeUnmapPlan::Direct(planned) => planned,
            huge::HugeUnmapPlan::NeedsDemote => {
                self.demote_user_huge_pages(start, page_count)?;
                Vec::new()
            }
        };
        let leaves = scan_present_user_leaves_with_pt(
            self.root_phys(),
            start.as_u64(),
            range_end,
            page_count,
            &direct_huge,
            read_user_table_entry,
            scan_pt_present_entries,
            |leaf, flags| {
                validate_user_unmap_leaf(
                    leaf,
                    flags,
                    external_segments,
                    phys::data_leaf_is_owned(
                        self.pml4_frame_phys,
                        leaf.virtual_address,
                        leaf.physical_address,
                    ),
                )
            },
        )?;
        let unmapped =
            self.unmap_preflighted_user_leaves_and_huge(leaves, &direct_huge, external_segments)?;
        self.immutable = remaining_immutable;
        Ok(unmapped)
    }

    /// Atomically relocates every present leaf of `[old_start, old_start + n)`
    /// to the same offsets from `new_start`, moving the frame, its protection
    /// and its descriptor claim; no byte is copied.
    pub fn move_present_user_leaves_at(
        &mut self,
        old_start: VirtAddr,
        new_start: VirtAddr,
        page_count: usize,
    ) -> Result<usize, AddressSpaceError> {
        if page_count == 0 {
            return Err(AddressSpaceError::ZeroSizedAllocation);
        }
        validate_user_page_range(old_start, page_count)?;
        validate_user_page_range(new_start, page_count)?;
        let old_end = pager_fault_range_end(old_start, page_count)?;
        let new_end = pager_fault_range_end(new_start, page_count)?;
        if old_start.as_u64() < new_end && new_start.as_u64() < old_end {
            return Err(AddressSpaceError::AlreadyMapped);
        }
        if self.immutable_overlaps(old_start.as_u64(), old_end)
            || self.immutable_overlaps(new_start.as_u64(), new_end)
        {
            return Err(AddressSpaceError::ProtectionViolation);
        }
        if !self.user_range_is_unmapped(new_start, page_count)? {
            return Err(AddressSpaceError::AlreadyMapped);
        }
        self.demote_user_huge_pages(old_start, page_count)?;
        relocation::move_owned(self, old_start, new_start, page_count)
    }

    fn unmap_preflighted_user_leaves(
        &mut self,
        leaves: Vec<PagerFaultLeaf>,
        external_segments: &[(u64, u64)],
    ) -> Result<usize, AddressSpaceError> {
        self.unmap_preflighted_user_leaves_and_huge(leaves, &[], external_segments)
    }

    fn unmap_preflighted_user_leaves_and_huge(
        &mut self,
        mut leaves: Vec<PagerFaultLeaf>,
        direct_huge: &[huge::DirectHugeUnmap],
        external_segments: &[(u64, u64)],
    ) -> Result<usize, AddressSpaceError> {
        let leaf_count = leaves.len();
        let huge_page_count = direct_huge
            .len()
            .saturating_mul(phys::ANON_HUGE_PAGE_COUNT);
        if leaf_count == 0 && direct_huge.is_empty() {
            return Ok(0);
        }
        let root = self.root_phys();
        let mutation = begin_address_space_mutation(root);
        let mut removed = 0usize;
        let result = (|| {
            for group in
                leaves.chunk_by(|a, b| a.virtual_address >> PD_SHIFT == b.virtual_address >> PD_SHIFT)
            {
                with_prepared_user_atomic_table(
                    root,
                    VirtAddr::new(group[0].virtual_address),
                    |table| {
                        for leaf in group {
                            let entry = &table[p1_index(VirtAddr::new(leaf.virtual_address))];
                            let owned =
                                !in_external_user_segment(leaf.virtual_address, external_segments);
                            withdraw_exact_user_leaf(entry, leaf.physical_address, owned)?;
                            removed += 1;
                        }
                        Ok(())
                    },
                )?;
            }
            Ok(())
        })();
        // Only clear full 2 MiB huge PDEs once all 4 KiB withdrawals succeeded.
        let mut cleared_huge = 0usize;
        if result.is_ok() {
            for plan in direct_huge {
                self.clear_planned_huge_pde(plan);
                cleared_huge += 1;
            }
        }
        // Drop the mutation guard immediately after shootdown ACK completes.
        let flushed_mutation = mutation.flush_for_reclaim();
        drop(flushed_mutation);

        // Coalesce descriptor releases strictly before returning frames to PHYS_POOL.
        const IRQ_RELEASE_CHUNK: usize = 128;
        let mut deferred = phys::DeferredDataRelease::new(self.pml4_frame_phys);
        if removed != 0 {
            let allow_prefix = external_segments.is_empty();
            for chunk in leaves[..removed].chunks_mut(IRQ_RELEASE_CHUNK) {
                deferred.with_irq_batch(|batch| {
                    let mut idx = 0usize;
                    while idx < chunk.len() {
                        let mut run_end = idx + 1;
                        while run_end < chunk.len()
                            && chunk[run_end - 1].virtual_address + PAGE_4KIB_U64
                                == chunk[run_end].virtual_address
                            && chunk[run_end - 1].physical_address + PAGE_4KIB_U64
                                == chunk[run_end].physical_address
                        {
                            run_end += 1;
                        }
                        let mut cursor = idx;
                        if allow_prefix && run_end - idx > 1 {
                            while cursor < run_end {
                                let span = (run_end - cursor).min(phys::ANON_HUGE_PAGE_COUNT);
                                let released = batch.release_exclusive_prefix(
                                    chunk[cursor].virtual_address,
                                    chunk[cursor].physical_address,
                                    span,
                                );
                                cursor += released;
                                if released < span {
                                    break;
                                }
                            }
                        }
                        for leaf in &mut chunk[cursor..run_end] {
                            if in_external_user_segment(leaf.virtual_address, external_segments) {
                                leaf.physical_address = 0;
                                continue;
                            }
                            match batch.release_leaf(leaf.virtual_address, leaf.physical_address) {
                                Some(phys::DataLeafRelease::FrameReusable) => {}
                                Some(phys::DataLeafRelease::FrameRetained) => {
                                    leaf.physical_address = 0;
                                }
                                None => panic!("unmapped pager leaf lost exact data descriptor"),
                            }
                        }
                        idx = run_end;
                    }
                });
            }
        }
        if cleared_huge != 0 {
            self.release_cleared_huge_descriptors(&direct_huge[..cleared_huge], &mut deferred);
        }
        deferred.finish();

        // Free reusable 4 KiB frames in bounded bulk batches (>= cache_high).
        if removed != 0 {
            const RECLAIM_BULK_CAP: usize = 1024;
            const RECLAIM_STACK_CAP: usize = 128;
            let cap = removed.min(RECLAIM_BULK_CAP);
            let mut bulk: Vec<PhysAddr> = Vec::new();
            if bulk.try_reserve(cap).is_ok() {
                for leaf in &leaves[..removed] {
                    if leaf.physical_address == 0 {
                        continue;
                    }
                    if bulk.len() == cap {
                        let failed = phys::try_free_frames_batch(&bulk, &mut []);
                        assert_eq!(failed, 0, "unmap rejected an exactly owned frame batch");
                        bulk.clear();
                    }
                    bulk.push(PhysAddr::new(leaf.physical_address));
                }
                if !bulk.is_empty() {
                    let failed = phys::try_free_frames_batch(&bulk, &mut []);
                    assert_eq!(failed, 0, "unmap rejected an exactly owned frame batch");
                }
            } else {
                // OOM fallback: bounded stack batch without heap allocation.
                let mut stack_batch = [PhysAddr::new(0); RECLAIM_STACK_CAP];
                let mut count = 0usize;
                for leaf in &leaves[..removed] {
                    if leaf.physical_address == 0 {
                        continue;
                    }
                    if count == RECLAIM_STACK_CAP {
                        let failed = phys::try_free_frames_batch(&stack_batch, &mut []);
                        assert_eq!(failed, 0, "unmap rejected an exactly owned frame batch");
                        count = 0;
                    }
                    stack_batch[count] = PhysAddr::new(leaf.physical_address);
                    count += 1;
                }
                if count != 0 {
                    let failed = phys::try_free_frames_batch(&stack_batch[..count], &mut []);
                    assert_eq!(failed, 0, "unmap rejected an exactly owned frame batch");
                }
            }
        }
        if cleared_huge != 0 {
            huge::free_cleared_huge_frames(&direct_huge[..cleared_huge]);
        }
        result.map(|()| leaf_count + huge_page_count)
    }

    fn pager_fault_leaves_in_range(
        &self,
        start: u64,
        end: u64,
        maximum_count: usize,
    ) -> Result<Vec<PagerFaultLeaf>, AddressSpaceError> {
        scan_present_user_leaves_in_range(
            self.root_phys(),
            start,
            end,
            maximum_count,
            read_user_table_entry,
            read_user_leaf_entry,
            |_, flags| {
                if flags.contains(ROOT_OWNED_USER_LEAF) {
                    Ok(())
                } else {
                    Err(AddressSpaceError::NotMapped)
                }
            },
        )
    }

    /// Scans present root-owned 4 KiB user PTEs in
    /// `[start, start + page_count * 4096)` for hardware `DIRTY`, demoting any
    /// 2 MiB huge leaves first so write-watch tracking stays 4 KiB-exact.
    pub fn collect_and_maybe_reset_dirty_user_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
        reset: bool,
        mut out: Option<&mut Vec<u64>>,
        max_out: usize,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, page_count)?;
        if page_count == 0 || (out.is_some() && max_out == 0) {
            return Ok(());
        }
        self.demote_user_huge_pages(start, page_count)?;
        let root = self.root_phys();
        let mut mutation: Option<kernel_hal::api::arch::tlb::AddressSpaceMutationGuard> = None;
        let scan_result = for_each_user_pt_chunk_in_range(
            root,
            start,
            page_count,
            read_user_table_entry,
            |pt_phys, chunk_virt, first_entry, entries_here| {
                if out.as_ref().is_some_and(|v| v.len() >= max_out) {
                    return Ok(());
                }
                for offset in 0..entries_here {
                    if out.as_ref().is_some_and(|v| v.len() >= max_out) {
                        break;
                    }
                    let index = first_entry + offset;
                    let entry = read_user_leaf_entry(pt_phys, index);
                    let flags = entry.flags();
                    if entry.is_unused()
                        || !flags.contains(
                            PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF | PageTableFlags::DIRTY,
                        )
                    {
                        continue;
                    }
                    let page_va = chunk_virt.as_u64() + (offset as u64) * PAGE_4KIB_U64;
                    if let Some(buf) = out.as_deref_mut() {
                        buf.try_reserve(1)
                            .map_err(|_| AddressSpaceError::OutOfFrames)?;
                        buf.push(page_va);
                    }
                    if reset {
                        if mutation.is_none() {
                            mutation = Some(begin_address_space_mutation(root));
                        }
                        with_user_table_entry_atomic(pt_phys, index, |atom| {
                            // ORDERING: acquire sees the dirty bit and frame the leaf
                            // publishes before the bit is cleared.
                            let mut current = atom.load(Ordering::Acquire);
                            while (current & PageTableFlags::PRESENT.bits()) != 0
                                && (current & PageTableFlags::DIRTY.bits()) != 0
                            {
                                let next = current & !PageTableFlags::DIRTY.bits();
                                // ORDERING: success releases the cleared dirty bit;
                                // failure acquires the competing leaf update. The held
                                // mutation flushes afterwards.
                                match atom.compare_exchange_weak(
                                    current,
                                    next,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => break,
                                    Err(observed) => current = observed,
                                }
                            }
                        });
                    }
                }
                Ok(())
            },
        );
        if let Some(guard) = mutation {
            guard.flush_for_reclaim();
        }
        scan_result
    }
}

pub(super) fn validate_external_user_segments(
    segments: &[(u64, u64)],
) -> Result<(), AddressSpaceError> {
    for &(start, end) in segments {
        if !is_page_aligned(start) || !is_page_aligned(end) {
            return Err(AddressSpaceError::AddressNotPageAligned);
        }
        if start >= end || !is_user_addr(start) || end > USER_SPACE_END_EXCLUSIVE {
            return Err(AddressSpaceError::AddressOutOfRange);
        }
    }
    Ok(())
}

pub(super) fn in_external_user_segment(virtual_address: u64, segments: &[(u64, u64)]) -> bool {
    segments
        .iter()
        .any(|&(start, end)| start <= virtual_address && virtual_address < end)
}

pub(in crate::memory::address_space) fn validate_user_unmap_leaf(
    leaf: PagerFaultLeaf,
    flags: PageTableFlags,
    external_segments: &[(u64, u64)],
    exact_owned: bool,
) -> Result<(), AddressSpaceError> {
    if leaf.physical_address == 0
        || !leaf.physical_address.is_multiple_of(PAGE_4KIB_U64)
        || !flags.contains(PageTableFlags::PRESENT)
        || if flags.contains(USER_INACCESSIBLE_LEAF) {
            flags.intersects(PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE)
                || !flags.contains(PageTableFlags::NO_EXECUTE)
        } else {
            !flags.contains(PageTableFlags::USER_ACCESSIBLE)
        }
    {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    let tagged = flags.contains(ROOT_OWNED_USER_LEAF);
    if in_external_user_segment(leaf.virtual_address, external_segments) {
        if tagged || exact_owned {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
    } else if !tagged || !exact_owned {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    Ok(())
}

/// Remove only the same present physical frame and role that preflight saw.
pub(super) fn withdraw_exact_user_leaf(
    entry: &AtomicU64,
    frame: u64,
    owned: bool,
) -> Result<(), AddressSpaceError> {
    // ORDERING: AcqRel publishes withdrawal to peer software PTE readers.
    // Failure acquires the concurrently published PTE; each retry checks its
    // frame and role again. Reclaim still waits for the caller's shootdown ACK.
    entry
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |live| {
            let flags = PageTableFlags::from_bits_truncate(live);
            (live & TABLE_ENTRY_ADDR_MASK == frame
                && flags.contains(PageTableFlags::PRESENT)
                && flags.contains(ROOT_OWNED_USER_LEAF) == owned)
                .then_some(0)
        })
        .map(|_| ())
        .map_err(|live| {
            if live & PageTableFlags::PRESENT.bits() == 0 {
                AddressSpaceError::NotMapped
            } else {
                AddressSpaceError::InvalidFrameOwnership
            }
        })
}

fn read_user_leaf_entry(pt_phys: PhysAddr, index: usize) -> PageTableEntry {
    // SAFETY: the scanner admitted a present non-huge user table, and the
    // serialized owner keeps it alive throughout preflight.
    let pt = unsafe { kernel_vm::phys_to_table_ref(pt_phys) };
    pt[index].clone()
}

fn scan_pt_present_entries(
    pt_phys: PhysAddr,
    start_p1: usize,
    end_p1: usize,
    on_entry: &mut dyn FnMut(usize, PageTableEntry) -> Result<(), AddressSpaceError>,
) -> Result<(), AddressSpaceError> {
    const _: () = assert!(core::mem::size_of::<PageTableEntry>() == core::mem::size_of::<u64>());
    const _: () = assert!(core::mem::align_of::<PageTableEntry>() == core::mem::align_of::<u64>());
    // SAFETY: the scanner admitted a present non-huge user table, and the
    // serialized owner keeps it alive throughout preflight.
    let pt = unsafe { kernel_vm::phys_to_table_ref(pt_phys) };
    // SAFETY: size and alignment of `PageTableEntry` match `AtomicU64` (8 B),
    // and we only perform read-only relaxed loads across the 512-entry page.
    let words = unsafe {
        core::slice::from_raw_parts(
            &pt[0] as *const PageTableEntry as *const AtomicU64,
            ENTRIES_PER_TABLE,
        )
    };
    let mut p1 = start_p1;
    while p1 < end_p1 {
        if p1 & 7 == 0 && p1 + 8 <= end_p1 {
            let any = words[p1].load(Ordering::Relaxed)
                | words[p1 + 1].load(Ordering::Relaxed)
                | words[p1 + 2].load(Ordering::Relaxed)
                | words[p1 + 3].load(Ordering::Relaxed)
                | words[p1 + 4].load(Ordering::Relaxed)
                | words[p1 + 5].load(Ordering::Relaxed)
                | words[p1 + 6].load(Ordering::Relaxed)
                | words[p1 + 7].load(Ordering::Relaxed);
            if any == 0 {
                p1 += 8;
                continue;
            }
            for idx in p1..p1 + 8 {
                if words[idx].load(Ordering::Relaxed) != 0 {
                    on_entry(idx, pt[idx].clone())?;
                }
            }
            p1 += 8;
            continue;
        }
        if words[p1].load(Ordering::Relaxed) != 0 {
            on_entry(p1, pt[p1].clone())?;
        }
        p1 += 1;
    }
    Ok(())
}

pub(super) fn scan_present_user_leaves_in_range(
    root_phys: PhysAddr,
    start: u64,
    end: u64,
    maximum_count: usize,
    read_table: impl FnMut(PhysAddr, usize) -> Result<Option<PhysAddr>, AddressSpaceError>,
    read_leaf: impl FnMut(PhysAddr, usize) -> PageTableEntry,
    validate_leaf: impl FnMut(PagerFaultLeaf, PageTableFlags) -> Result<(), AddressSpaceError>,
) -> Result<Vec<PagerFaultLeaf>, AddressSpaceError> {
    scan_present_user_leaves_inner(
        root_phys,
        start,
        end,
        maximum_count,
        &[],
        read_table,
        read_leaf,
        validate_leaf,
    )
}

fn scan_present_user_leaves_inner(
    root_phys: PhysAddr,
    start: u64,
    end: u64,
    maximum_count: usize,
    skip_huge: &[huge::DirectHugeUnmap],
    read_table: impl FnMut(PhysAddr, usize) -> Result<Option<PhysAddr>, AddressSpaceError>,
    mut read_leaf: impl FnMut(PhysAddr, usize) -> PageTableEntry,
    validate_leaf: impl FnMut(PagerFaultLeaf, PageTableFlags) -> Result<(), AddressSpaceError>,
) -> Result<Vec<PagerFaultLeaf>, AddressSpaceError> {
    scan_present_user_leaves_with_pt(
        root_phys,
        start,
        end,
        maximum_count,
        skip_huge,
        read_table,
        |pt_phys, start_p1, end_p1, on_entry| {
            for p1 in start_p1..end_p1 {
                let entry = read_leaf(pt_phys, p1);
                if !entry.is_unused() {
                    on_entry(p1, entry)?;
                }
            }
            Ok(())
        },
        validate_leaf,
    )
}

fn scan_present_user_leaves_with_pt(
    root_phys: PhysAddr,
    start: u64,
    end: u64,
    maximum_count: usize,
    skip_huge: &[huge::DirectHugeUnmap],
    mut read_table: impl FnMut(PhysAddr, usize) -> Result<Option<PhysAddr>, AddressSpaceError>,
    mut scan_pt: impl FnMut(
        PhysAddr,
        usize,
        usize,
        &mut dyn FnMut(usize, PageTableEntry) -> Result<(), AddressSpaceError>,
    ) -> Result<(), AddressSpaceError>,
    mut validate_leaf: impl FnMut(PagerFaultLeaf, PageTableFlags) -> Result<(), AddressSpaceError>,
) -> Result<Vec<PagerFaultLeaf>, AddressSpaceError> {
    let mut leaves = Vec::new();
    let Some(pdpt_phys) = read_table(root_phys, USER_PML4_INDEX)? else {
        return Ok(leaves);
    };
    let mut cached_p3 = usize::MAX;
    let mut pd_phys = None;
    let mut cached_p2 = usize::MAX;
    let mut pt_phys = None;
    let mut huge_idx = 0usize;
    let mut virtual_address = start;
    while virtual_address < end {
        let virt = VirtAddr::new(virtual_address);
        let p3 = p3_index(virt);
        if p3 != cached_p3 {
            pd_phys = read_table(pdpt_phys, p3)?;
            cached_p3 = p3;
            cached_p2 = usize::MAX;
            pt_phys = None;
        }
        let Some(pd_phys) = pd_phys else {
            virtual_address = next_level_boundary(virtual_address, PDPT_SHIFT)?;
            continue;
        };
        let p2 = p2_index(virt);
        if p2 != cached_p2 {
            let block_base = virtual_address & !(huge::ANON_HUGE_BYTES - 1);
            while huge_idx < skip_huge.len() && skip_huge[huge_idx].base < block_base {
                huge_idx += 1;
            }
            if huge_idx < skip_huge.len() && skip_huge[huge_idx].base == block_base {
                huge_idx += 1;
                cached_p2 = p2;
                pt_phys = None;
                virtual_address = next_level_boundary(virtual_address, PD_SHIFT)?;
                continue;
            }
            pt_phys = read_table(pd_phys, p2)?;
            cached_p2 = p2;
        }
        let Some(pt_phys) = pt_phys else {
            virtual_address = next_level_boundary(virtual_address, PD_SHIFT)?;
            continue;
        };
        let pt_end = next_level_boundary(virtual_address, PD_SHIFT)?.min(end);
        let start_p1 = p1_index(virt);
        let end_p1 = start_p1 + ((pt_end - virtual_address) / PAGE_4KIB_U64) as usize;
        let pt_base_va = virtual_address & !((ENTRIES_PER_TABLE as u64 * PAGE_4KIB_U64) - 1);
        scan_pt(pt_phys, start_p1, end_p1, &mut |p1, entry| {
            let leaf_va = pt_base_va + (p1 as u64) * PAGE_4KIB_U64;
            let flags = entry.flags();
            if !flags.contains(PageTableFlags::PRESENT) {
                return Err(AddressSpaceError::InvalidFrameOwnership);
            }
            let leaf = PagerFaultLeaf {
                virtual_address: leaf_va,
                physical_address: entry.addr().as_u64(),
            };
            validate_leaf(leaf, flags)?;
            if leaves.len() == maximum_count {
                return Err(AddressSpaceError::InvalidFrameOwnership);
            }
            if leaves.capacity() == leaves.len() {
                let hint = if leaves.is_empty() {
                    ((end - leaf_va) / PAGE_4KIB_U64)
                        .min(maximum_count as u64)
                        .min(4096) as usize
                } else {
                    1
                };
                if hint <= 1 || leaves.try_reserve(hint).is_err() {
                    leaves
                        .try_reserve(1)
                        .map_err(|_| AddressSpaceError::OutOfFrames)?;
                }
            }
            leaves.push(leaf);
            Ok(())
        })?;
        virtual_address = pt_end;
    }
    Ok(leaves)
}

/// Walks each 2 MiB PT chunk inside `[start, start + page_count * 4 KiB)`,
/// skipping absent upper paging levels in O(1) per absent span.
pub(in crate::memory::address_space) fn for_each_user_pt_chunk_in_range(
    root_phys: PhysAddr,
    start: VirtAddr,
    page_count: usize,
    mut read_table: impl FnMut(PhysAddr, usize) -> Result<Option<PhysAddr>, AddressSpaceError>,
    mut on_chunk: impl FnMut(PhysAddr, VirtAddr, usize, usize) -> Result<(), AddressSpaceError>,
) -> Result<(), AddressSpaceError> {
    let mut page_index = 0_usize;
    let mut cached_p4 = usize::MAX;
    let mut cached_pdpt: Option<PhysAddr> = None;
    let mut cached_p3 = usize::MAX;
    let mut cached_pd: Option<PhysAddr> = None;
    while page_index < page_count {
        let virt = page_addr(start, page_index)?;
        let remaining = page_count - page_index;
        let p4 = p4_index(virt);
        if p4 != cached_p4 {
            cached_pdpt = read_table(root_phys, p4)?;
            cached_p4 = p4;
            cached_p3 = usize::MAX;
            cached_pd = None;
        }
        let Some(pdpt_phys) = cached_pdpt else {
            page_index += pages_to_level_boundary(virt, PML4_SHIFT).min(remaining);
            continue;
        };
        let p3 = p3_index(virt);
        if p3 != cached_p3 {
            cached_pd = read_table(pdpt_phys, p3)?;
            cached_p3 = p3;
        }
        let Some(pd_phys) = cached_pd else {
            page_index += pages_to_level_boundary(virt, PDPT_SHIFT).min(remaining);
            continue;
        };
        let Some(pt_phys) = read_table(pd_phys, p2_index(virt))? else {
            page_index += pages_to_level_boundary(virt, PD_SHIFT).min(remaining);
            continue;
        };
        let first_entry = p1_index(virt);
        let entries_here = (ENTRIES_PER_TABLE - first_entry).min(remaining);
        on_chunk(pt_phys, virt, first_entry, entries_here)?;
        page_index += entries_here;
    }
    Ok(())
}

/// First address past the level-`shift` span containing `virtual_address`.
fn next_level_boundary(virtual_address: u64, shift: u32) -> Result<u64, AddressSpaceError> {
    ((virtual_address >> shift) + 1)
        .checked_mul(1_u64 << shift)
        .ok_or(AddressSpaceError::AddressOverflow)
}

pub(super) fn pager_fault_range_end(
    start: VirtAddr,
    page_count: usize,
) -> Result<u64, AddressSpaceError> {
    let span = (page_count as u64)
        .checked_mul(PAGE_4KIB_U64)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    start
        .as_u64()
        .checked_add(span)
        .ok_or(AddressSpaceError::AddressOverflow)
}

/// The normal address-space write and mutation guards pin this mapped PT span.
pub(in crate::memory::address_space) fn protect_mapped_leaf_chunk(
    table: PhysAddr,
    first: usize,
    len: usize,
    requested: PageTableFlags,
) -> Result<(), AddressSpaceError> {
    protect_leaf_chunk(table, first, len, requested, LeafCoverage::AllMapped)
}

fn protect_leaf_chunk(
    table: PhysAddr,
    first: usize,
    len: usize,
    requested: PageTableFlags,
    coverage: LeafCoverage,
) -> Result<(), AddressSpaceError> {
    // SAFETY: the caller resolved the installed table and checked its span;
    // the address-space owner and mutation guard exclude software PTE changes.
    for entry in unsafe { super::directory::prepared_atomic_leaves(table, first, len) } {
        update_leaf_protection(entry, requested, coverage)?;
    }
    Ok(())
}

/// Change access without dropping backing, ownership or hardware A/D.
pub(super) fn update_leaf_protection(
    entry: &AtomicU64,
    requested: PageTableFlags,
    coverage: LeafCoverage,
) -> Result<(), AddressSpaceError> {
    // ORDERING: acquire observes the currently published PTE.
    let mut current = entry.load(Ordering::Acquire);
    loop {
        let flags = PageTableFlags::from_bits_truncate(current);
        if coverage == LeafCoverage::PresentOwned && !flags.contains(ROOT_OWNED_USER_LEAF) {
            return Ok(());
        }
        if current == 0 {
            return Err(AddressSpaceError::NotMapped);
        }
        let frame = current & TABLE_ENTRY_ADDR_MASK;
        if eof_guard::is_guard_leaf(frame, flags) {
            return Ok(());
        }
        let desired = frame | protect_4k_leaf_flags(flags, requested).bits();
        if desired == current {
            return Ok(());
        }
        if desired ^ current == PageTableFlags::WRITABLE.bits() {
            if desired & PageTableFlags::WRITABLE.bits() == 0 {
                // ORDERING: AcqRel publishes the read-only transition and preserves hardware A/D.
                entry.fetch_and(!PageTableFlags::WRITABLE.bits(), Ordering::AcqRel);
            } else {
                // ORDERING: AcqRel publishes the writable transition and preserves hardware A/D.
                entry.fetch_or(PageTableFlags::WRITABLE.bits(), Ordering::AcqRel);
            }
            return Ok(());
        }
        // ORDERING: AcqRel publishes the new protection; on failure acquire
        // recomputes it from the live leaf, including a hardware A/D update.
        match entry.compare_exchange_weak(current, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(()),
            Err(next) => current = next,
        }
    }
}
