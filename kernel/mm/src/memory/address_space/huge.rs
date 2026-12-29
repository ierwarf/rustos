//! Anonymous 2 MiB leaves with ordinary 4 KiB frame ownership.
//!
//! - **Owner:** `kernel-mm` owns PDE huge-leaf encoding, 512-frame ownership
//!   claims, and pre-deposited split tables.
//! - **Boundary:** Operates only on pagerd-authorized 2 MiB private anonymous
//!   VMAs pinned under the fault-install permit or VMA mutation guard.
//! - **Lifecycle:** Allocates/claims 512 zeroed frames + split table, installs
//!   via single absent-to-present CAS, demotes via deposited table, frees both
//!   on retirement.
//! - **Concurrency:** Concurrent installers race on absent PDE CAS (losers
//!   return claims); demotion completes TLB shootdown before subpage changes.
//! - **Failure:** CAS loss or decode/deposit mismatch fails closed and returns
//!   every unpublished frame claim without partial PTE state.
//! - **Forbidden:** Compound non-4-KiB frame descriptors, demotion allocation,
//!   COW huge leaves, or missing shootdown before split-table mutation.
//! - **Evidence:** `PageTableMapTransaction` and `kernel-mm` huge-leaf tests.

use core::sync::atomic::{AtomicU64, Ordering};

use super::pager_fault_mapping::{
    read_user_pt_entry_word, read_user_table_entry, with_user_table_entry_atomic,
};
use super::*;

pub const ANON_HUGE_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const HUGE_PAGES: usize = phys::ANON_HUGE_PAGE_COUNT;
const HUGE_ADDR_MASK: u64 = 0x000f_ffff_ffe0_0000;
const HUGE_PAT: u64 = 1 << 12;
const AD_BITS: u64 = PageTableFlags::ACCESSED.bits() | PageTableFlags::DIRTY.bits();

/// Whether normalized leaf flags are eligible for a 2 MiB private anonymous leaf.
#[inline]
pub(super) fn huge_flags_eligible(flags: PageTableFlags) -> bool {
    flags.contains(
        PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_EXECUTE
            | ROOT_OWNED_USER_LEAF,
    ) && !flags.intersects(
        COW_USER_LEAF
            | USER_INACCESSIBLE_LEAF
            | PageTableFlags::GLOBAL
            | PageTableFlags::HUGE_PAGE,
    )
}

#[derive(Clone, Copy)]
pub(super) struct HugeLeaf {
    pub(super) head: u64,
    /// Equivalent 4 KiB flags; bit 7 is PAT here, never PS.
    pub(super) page_flags: PageTableFlags,
}

/// Decode only the anonymous leaf encoding owned by this module. Directory
/// frames must never be interpreted as data and unsupported huge leaves fail
/// closed rather than supplying a forged frame identity to a lifetime walk.
pub(super) fn decode_huge_leaf(raw: u64) -> Result<HugeLeaf, AddressSpaceError> {
    let flags = PageTableFlags::from_bits_truncate(raw);
    if !flags.contains(PageTableFlags::PRESENT | PageTableFlags::HUGE_PAGE | ROOT_OWNED_USER_LEAF)
        || flags.intersects(COW_USER_LEAF | PageTableFlags::GLOBAL)
        || raw & 0x001f_e000 != 0
        || raw & HUGE_ADDR_MASK == 0
        || (flags.contains(PageTableFlags::WRITABLE) && !flags.contains(PageTableFlags::NO_EXECUTE))
    {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    // A huge leaf is initially user accessible. Demotion also accepts a future
    // retained PROT_NONE leaf, but never an unexplained supervisor mapping.
    if !flags.contains(PageTableFlags::USER_ACCESSIBLE)
        && !flags.contains(USER_INACCESSIBLE_LEAF)
    {
        return Err(AddressSpaceError::ProtectionViolation);
    }
    let mut page_flags = flags.difference(PageTableFlags::HUGE_PAGE);
    if raw & HUGE_PAT != 0 {
        page_flags |= PageTableFlags::HUGE_PAGE;
    }
    Ok(HugeLeaf { head: raw & HUGE_ADDR_MASK, page_flags })
}

pub(super) fn huge_leaf_at(root: PhysAddr, virt: VirtAddr) -> Result<Option<HugeLeaf>, AddressSpaceError> {
    let Some(pdpt) = read_user_table_entry(root, p4_index(virt))? else { return Ok(None); };
    let Some(pd) = read_user_table_entry(pdpt, p3_index(virt))? else { return Ok(None); };
    let raw = read_user_pt_entry_word(pd, p2_index(virt));
    if raw & PageTableFlags::HUGE_PAGE.bits() == 0 {
        return Ok(None);
    }
    decode_huge_leaf(raw).map(Some)
}

/// Attempts a true 2 MiB anonymous PDE after its two upper directories exist.
/// The caller holds the exact VMA install permit covering the whole block and
/// enforces pagerd's huge-page policy. No existing table/leaf is replaced.
/// `Some(511)` installed a new block; `Some(0)` observed a competing matching
/// block. `None` leaves the ordinary 64 KiB/4 KiB path available.
pub fn try_map_current_anon_huge_at(
    start: VirtAddr,
    flags: PageTableFlags,
    mut supply: impl FnMut() -> Option<u64>,
    mut release: impl FnMut(u64),
) -> Option<u64> {
    if !start.as_u64().is_multiple_of(ANON_HUGE_BYTES) {
        return None;
    }
    validate_user_page_range(start, HUGE_PAGES).ok()?;
    let flags = normalize_user_page_flags(flags).ok()? | ROOT_OWNED_USER_LEAF;
    if !huge_flags_eligible(flags) {
        return None;
    }
    let root = kernel_vm::current_root_phys();
    let root_phys = root.as_u64();
    let base = start.as_u64();
    let pdpt = read_user_table_entry(root, p4_index(start)).ok()??;
    let pd = read_user_table_entry(pdpt, p3_index(start)).ok()??;
    let matches = |raw| {
        decode_huge_leaf(raw).ok().is_some_and(|leaf| {
            leaf.page_flags.difference(PageTableFlags::ACCESSED | PageTableFlags::DIRTY) == flags
        })
    };
    let observed = read_user_pt_entry_word(pd, p2_index(start));
    if observed != 0 {
        return matches(observed).then_some(0);
    }
    if !phys::root_admits(root_phys, HUGE_PAGES as u64) {
        return None;
    }

    // Reserve the future split table up front. It remains unreachable by the
    // hardware while deposited; its existing frame-descriptor record carries
    // custody without an exception-time allocation of metadata.
    let table = supply()?;
    if table == 0 { return None; }
    if !table.is_multiple_of(PAGE_4KIB_U64) {
        release(table);
        return None;
    }
    if phys::claim_lazy_table_record(root_phys, table) != phys::TableClaim::Claimed {
        release(table);
        return None;
    }
    let (head, pre_zeroed) = if let Some(zeroed) = phys::try_pop_zeroed_huge_block_nonblocking() {
        (zeroed, true)
    } else if let Some(raw) = phys::try_alloc_anon_huge_frame() {
        (raw, false)
    } else {
        phys::cancel_lazy_table_record(root_phys, table);
        release(table);
        return None;
    };
    if phys::claim_data_leaf_run(root_phys, base, head.as_u64(), HUGE_PAGES) != phys::DataClaim::Claimed {
        free_huge_run(head.as_u64());
        phys::cancel_lazy_table_record(root_phys, table);
        release(table);
        return None;
    }
    assert!(phys::deposit_anon_huge_table(root_phys, base, head.as_u64(), table));
    if !pre_zeroed {
        // SAFETY: this aligned run is exclusively allocated and descriptor-claimed;
        // no user translation reaches it before the publishing CAS below.
        unsafe { ptr::write_bytes(higher_half_ptr(head), 0, ANON_HUGE_BYTES as usize); }
    }
    let desired = head.as_u64() | flags.bits() | PageTableFlags::HUGE_PAGE.bits();
    let installed = with_user_table_entry_atomic(pd, p2_index(start), |entry| {
        // ORDERING: release publishes the zeroed data and deposit identity;
        // acquire on failure observes a competing directory/huge publication.
        entry.compare_exchange(0, desired, Ordering::AcqRel, Ordering::Acquire)
    });
    match installed {
        Ok(_) => {
            // The VMA permit excludes teardown until both ledgers are live.
            phys::publish_lazy_table_record(root_phys, table);
            phys::publish_data_leaf_run(root_phys, base, head.as_u64(), HUGE_PAGES);
            Some(HUGE_PAGES as u64 - 1)
        }
        Err(winner) => {
            assert_eq!(phys::take_anon_huge_table(root_phys, base, head.as_u64()), Some(table));
            phys::cancel_data_leaf_run(root_phys, base, head.as_u64(), HUGE_PAGES);
            free_huge_run(head.as_u64());
            phys::cancel_lazy_table_record(root_phys, table);
            release(table);
            matches(winner).then_some(0)
        }
    }
}

const HUGE_RECLAIM_BULK_CAP: usize = 1024;

pub(super) struct DirectHugeUnmap {
    pub(super) base: u64,
    pub(super) raw: u64,
    pub(super) head: u64,
    pub(super) table: u64,
    pd: PhysAddr,
}

pub(super) enum HugeUnmapPlan {
    None,
    Direct(Vec<DirectHugeUnmap>),
    NeedsDemote,
}

fn free_huge_run(head: u64) {
    // Small bounded stack batches also preserve the allocator's per-frame
    // ownership validation; no 512-entry failure buffer lives on the IRQ stack.
    let mut frames = [PhysAddr::new(0); FRAME_BATCH_CHUNK];
    let mut failures = [(PhysAddr::new(0), phys::FreeFrameError::AlreadyFree); FRAME_BATCH_CHUNK];
    let mut done = 0;
    while done < HUGE_PAGES {
        let count = (HUGE_PAGES - done).min(FRAME_BATCH_CHUNK);
        for (offset, frame) in frames[..count].iter_mut().enumerate() {
            *frame = PhysAddr::new(head + (done + offset) as u64 * PAGE_4KIB_U64);
        }
        assert_eq!(phys::try_free_frames_batch(&frames[..count], &mut failures), 0);
        done += count;
    }
}

/// Rollback journal for an eager zeroed mapping that mixes 4 KiB leaves and
/// 2 MiB anonymous PDEs.
pub(super) struct ZeroedMapLog {
    pub(super) pages: Vec<(VirtAddr, u64)>,
    pub(super) huge: Vec<DirectHugeUnmap>,
}

impl ZeroedMapLog {
    pub(super) fn with_page_capacity(page_count: usize) -> Result<Self, AddressSpaceError> {
        let mut pages = Vec::new();
        pages
            .try_reserve_exact(page_count)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        Ok(Self {
            pages,
            huge: Vec::new(),
        })
    }

    pub(super) fn rollback(
        self,
        space: &mut ProcessAddressSpace,
        mutation: AddressSpaceMutationGuard,
    ) {
        rollback_user_pages_and_huge(space, &self.pages, &self.huge, mutation);
    }
}

pub(super) fn rollback_user_pages_and_huge(
    space: &mut ProcessAddressSpace,
    pages: &[(VirtAddr, u64)],
    huge_blocks: &[DirectHugeUnmap],
    mutation: AddressSpaceMutationGuard,
) {
    if huge_blocks.is_empty() {
        rollback_user_pages(space, pages, mutation);
        return;
    }
    for &(virt, frame_phys) in pages.iter().rev() {
        let unmapped = space.unmap_user_page(virt);
        if unmapped.map(|phys| phys.as_u64()) != Some(frame_phys) {
            panic!("user page rollback mismatch");
        }
    }
    for block in huge_blocks.iter().rev() {
        space.clear_planned_huge_pde(block);
    }
    let _flushed_mutation = mutation.flush_for_reclaim();
    for &(virt, frame_phys) in pages.iter().rev() {
        assert_eq!(
            phys::release_data_leaf(space.pml4_frame_phys, virt.as_u64(), frame_phys),
            Some(phys::DataLeafRelease::FrameReusable),
            "rolled-back exclusive leaf lost exact data descriptor"
        );
    }
    let mut deferred = phys::DeferredDataRelease::new(space.pml4_frame_phys);
    space.release_cleared_huge_descriptors(huge_blocks, &mut deferred);
    deferred.finish();
    free_rollback_frames_exact(pages.iter().rev().map(|&(_, frame_phys)| frame_phys));
    free_cleared_huge_frames(huge_blocks);
}

/// Attempts to install one 2 MiB anonymous zeroed PDE during an eager
/// `map_zeroed_user_pages_at` transaction. Any alignment, flag, budget,
/// allocation, ledger, existing-entry, or CAS refusal fails closed to `None`
/// with zero partial state so the caller falls back to ordinary 4 KiB pages.
pub(super) fn try_map_owned_anon_huge_block(
    space: &mut ProcessAddressSpace,
    start: VirtAddr,
    page_flags: PageTableFlags,
    mutation: &mut Option<AddressSpaceMutationGuard>,
) -> Option<DirectHugeUnmap> {
    if !start.as_u64().is_multiple_of(ANON_HUGE_BYTES)
        || !huge_flags_eligible(page_flags)
        || validate_user_page_range(start, HUGE_PAGES).is_err()
    {
        return None;
    }
    let root = space.root_phys();
    let root_phys = root.as_u64();
    let base = start.as_u64();
    if !phys::root_admits(root_phys, HUGE_PAGES as u64) {
        return None;
    }
    // Check if an entry already occupies `pd[p2]` before allocating a 2 MiB run;
    // release the mutation guard before allocating and zeroing so unrelated
    // address spaces sharing this stripe are not stalled during a 2 MiB zero.
    let existing_pd = {
        let _guard = mutation.get_or_insert_with(|| begin_address_space_mutation(root));
        let pdpt = ensure_next_table(root_phys, root, p4_index(start)).ok()?;
        let pd = ensure_next_table(root_phys, pdpt, p3_index(start)).ok()?;
        if read_user_pt_entry_word(pd, p2_index(start)) != 0 {
            return None;
        }
        pd
    };
    if let Some(guard) = mutation.take() {
        // SAFETY: no PTE was modified; `ensure_next_table` only publishes absent directories.
        unsafe { guard.finish_without_flush() };
    }
    let table_frame = phys::alloc_frame_user()?;
    let table = table_frame.as_u64();
    if table == 0 || !table.is_multiple_of(PAGE_4KIB_U64) {
        let _ = phys::try_free_frame(table_frame);
        return None;
    }
    if phys::claim_lazy_table_record(root_phys, table) != phys::TableClaim::Claimed {
        let _ = phys::try_free_frame(table_frame);
        return None;
    }
    let (head, pre_zeroed) = if let Some(zeroed) = phys::try_pop_zeroed_huge_block() {
        (zeroed, true)
    } else if let Some(raw) = phys::try_alloc_anon_huge_frame() {
        (raw, false)
    } else {
        phys::cancel_lazy_table_record(root_phys, table);
        let _ = phys::try_free_frame(table_frame);
        return None;
    };
    if phys::claim_data_leaf_run(root_phys, base, head.as_u64(), HUGE_PAGES)
        != phys::DataClaim::Claimed
    {
        free_huge_run(head.as_u64());
        phys::cancel_lazy_table_record(root_phys, table);
        let _ = phys::try_free_frame(table_frame);
        return None;
    }
    assert!(phys::deposit_anon_huge_table(root_phys, base, head.as_u64(), table));
    if !pre_zeroed {
        // SAFETY: exclusively allocated and descriptor-claimed 2 MiB run; no user
        // translation reaches it before the publishing CAS below.
        unsafe {
            ptr::write_bytes(higher_half_ptr(head), 0, ANON_HUGE_BYTES as usize);
        }
    }
    let _guard = mutation.get_or_insert_with(|| begin_address_space_mutation(root));
    let desired = head.as_u64() | page_flags.bits() | PageTableFlags::HUGE_PAGE.bits();
    let installed = with_user_table_entry_atomic(existing_pd, p2_index(start), |entry| {
        // ORDERING: Release publishes zeroed backing and deposit identity;
        // Acquire on failure observes any competing entry.
        entry.compare_exchange(0, desired, Ordering::AcqRel, Ordering::Acquire)
    });
    match installed {
        Ok(_) => {
            phys::publish_lazy_table_record(root_phys, table);
            phys::publish_data_leaf_run(root_phys, base, head.as_u64(), HUGE_PAGES);
            Some(DirectHugeUnmap {
                base,
                raw: desired,
                head: head.as_u64(),
                table,
                pd: existing_pd,
            })
        }
        Err(_) => {
            assert_eq!(
                phys::take_anon_huge_table(root_phys, base, head.as_u64()),
                Some(table)
            );
            phys::cancel_data_leaf_run(root_phys, base, head.as_u64(), HUGE_PAGES);
            free_huge_run(head.as_u64());
            phys::cancel_lazy_table_record(root_phys, table);
            let _ = phys::try_free_frame(table_frame);
            None
        }
    }
}

pub(super) fn free_cleared_huge_frames(cleared: &[DirectHugeUnmap]) {
    if cleared.is_empty() {
        return;
    }
    let total = cleared.len().saturating_mul(HUGE_PAGES + 1);
    let mut bulk: Vec<PhysAddr> = Vec::new();
    let cap = total.min(HUGE_RECLAIM_BULK_CAP);
    if bulk.try_reserve(cap).is_ok() {
        for item in cleared {
            for offset in 0..HUGE_PAGES {
                if bulk.len() == cap {
                    assert_eq!(
                        phys::try_free_frames_batch(&bulk, &mut []),
                        0,
                        "direct huge unmap rejected an owned frame batch"
                    );
                    bulk.clear();
                }
                bulk.push(PhysAddr::new(item.head + offset as u64 * PAGE_4KIB_U64));
            }
            if bulk.len() == cap {
                assert_eq!(
                    phys::try_free_frames_batch(&bulk, &mut []),
                    0,
                    "direct huge unmap rejected an owned frame batch"
                );
                bulk.clear();
            }
            bulk.push(PhysAddr::new(item.table));
        }
        if !bulk.is_empty() {
            assert_eq!(
                phys::try_free_frames_batch(&bulk, &mut []),
                0,
                "direct huge unmap rejected an owned frame batch"
            );
        }
        return;
    }
    // OOM fallback: bounded stack batches without heap allocation.
    for item in cleared {
        free_huge_run(item.head);
        assert_eq!(
            phys::try_free_frames_batch(&[PhysAddr::new(item.table)], &mut []),
            0,
            "direct huge unmap rejected its deposited split table"
        );
    }
}

fn prepare_split_table(pt: &mut PageTable, leaf: HugeLeaf) {
    // A CPU can still set huge A/D until the shootdown. Conservatively retain
    // both for every child; the final flush ends the mixed-size interval.
    let flags = leaf.page_flags | PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
    for (offset, entry) in pt.iter_mut().enumerate() {
        entry.set_addr(PhysAddr::new(leaf.head + offset as u64 * PAGE_4KIB_U64), flags);
    }
}

#[inline]
pub(super) const fn align_down_huge(addr: u64) -> u64 {
    addr & !(ANON_HUGE_BYTES - 1)
}

#[inline]
pub(super) const fn huge_span_end(base: u64) -> Option<u64> {
    base.checked_add(ANON_HUGE_BYTES)
}

#[inline]
pub(super) const fn huge_span_fully_covered(
    base: u64,
    huge_end: u64,
    start: u64,
    end: u64,
) -> bool {
    base >= start && huge_end <= end
}

#[inline]
pub(super) const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && a_end > b_start
}

#[inline]
pub(super) const fn next_aligned_boundary(cursor: u64, shift: u32) -> Option<u64> {
    if shift == 0 || shift >= 64 {
        return None;
    }
    match (cursor >> shift).checked_add(1) {
        Some(next) => {
            if next < (1_u64 << (64 - shift)) {
                Some(next << shift)
            } else {
                None
            }
        }
        None => None,
    }
}

impl ProcessAddressSpace {
    /// Inspects 2 MiB PDEs overlapping `[start, end)` without mutating page
    /// tables. When every huge PDE in the range is fully covered, free of
    /// external/immutable segments, and carries an intact owned deposit, returns
    /// [`HugeUnmapPlan::Direct`] so unmap can clear the PDEs directly with one
    /// shootdown and zero splits. Any partial, external, invalid, or OOM case
    /// falls back to [`HugeUnmapPlan::NeedsDemote`].
    pub(super) fn plan_user_huge_pages_for_unmap(
        &self,
        start: VirtAddr,
        end: u64,
        external_segments: &[(u64, u64)],
    ) -> Result<HugeUnmapPlan, AddressSpaceError> {
        let root = self.root_phys();
        let start_addr = start.as_u64();
        if start_addr >= end {
            return Ok(HugeUnmapPlan::None);
        }
        let mut cursor = align_down_huge(start_addr);
        let mut direct: Vec<DirectHugeUnmap> = Vec::new();
        let mut cached_p4 = usize::MAX;
        let mut cached_pdpt: Option<PhysAddr> = None;
        let mut cached_p3 = usize::MAX;
        let mut cached_pd: Option<PhysAddr> = None;
        while cursor < end {
            let virt = VirtAddr::new(cursor);
            let p4 = p4_index(virt);
            if p4 != cached_p4 {
                cached_pdpt = read_user_table_entry(root, p4)?;
                cached_p4 = p4;
                cached_p3 = usize::MAX;
                cached_pd = None;
            }
            let Some(pdpt) = cached_pdpt else {
                let Some(next) = next_aligned_boundary(cursor, 39) else {
                    break;
                };
                cursor = next;
                continue;
            };
            let p3 = p3_index(virt);
            if p3 != cached_p3 {
                cached_pd = read_user_table_entry(pdpt, p3)?;
                cached_p3 = p3;
            }
            let Some(pd) = cached_pd else {
                let Some(next) = next_aligned_boundary(cursor, 30) else {
                    break;
                };
                cursor = next;
                continue;
            };
            let raw = read_user_pt_entry_word(pd, p2_index(virt));
            if raw & PageTableFlags::HUGE_PAGE.bits() != 0 {
                let huge_end =
                    huge_span_end(cursor).ok_or(AddressSpaceError::AddressOverflow)?;
                if !huge_span_fully_covered(cursor, huge_end, start_addr, end)
                    || external_segments
                        .iter()
                        .any(|&(seg_start, seg_end)| ranges_overlap(seg_start, seg_end, cursor, huge_end))
                {
                    return Ok(HugeUnmapPlan::NeedsDemote);
                }
                let Ok(leaf) = decode_huge_leaf(raw) else {
                    return Ok(HugeUnmapPlan::NeedsDemote);
                };
                let Some(table) = phys::anon_huge_table(self.pml4_frame_phys, cursor, leaf.head)
                else {
                    return Ok(HugeUnmapPlan::NeedsDemote);
                };
                if direct.try_reserve(1).is_err() {
                    return Ok(HugeUnmapPlan::NeedsDemote);
                }
                direct.push(DirectHugeUnmap {
                    base: cursor,
                    raw,
                    head: leaf.head,
                    table,
                    pd,
                });
            }
            cursor = huge_span_end(cursor).ok_or(AddressSpaceError::AddressOverflow)?;
        }
        if direct.is_empty() {
            Ok(HugeUnmapPlan::None)
        } else {
            Ok(HugeUnmapPlan::Direct(direct))
        }
    }

    /// Clears one preflighted 2 MiB anonymous huge PDE under a held
    /// `AddressSpaceMutationGuard`. Only hardware A/D bits may drift while the
    /// caller holds `&mut ProcessAddressSpace` and VMA writer authority.
    pub(super) fn clear_planned_huge_pde(&self, plan: &DirectHugeUnmap) {
        let virt = VirtAddr::new(plan.base);
        with_user_table_entry_atomic(plan.pd, p2_index(virt), |entry| {
            let mut current = plan.raw;
            loop {
                // ORDERING: AcqRel publishes clearing of the huge PDE to peer
                // software readers; Acquire refreshes hardware A/D updates.
                match entry.compare_exchange_weak(current, 0, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(observed) => {
                        assert_eq!(
                            observed & !AD_BITS,
                            plan.raw & !AD_BITS,
                            "direct huge unmap lost VMA ownership"
                        );
                        current = observed;
                    }
                }
            }
        });
    }

    /// Releases deposited split tables and all 512 exclusive data descriptors
    /// for each cleared huge PDE after shootdown ACK has completed. Call
    /// `deferred.finish()` before freeing the frames returned by
    /// [`free_cleared_huge_frames`].
    pub(super) fn release_cleared_huge_descriptors(
        &self,
        cleared: &[DirectHugeUnmap],
        deferred: &mut phys::DeferredDataRelease,
    ) {
        let root_phys = self.pml4_frame_phys;
        for item in cleared {
            assert_eq!(
                phys::take_anon_huge_table(root_phys, item.base, item.head),
                Some(item.table),
                "direct huge unmap lost deposited split table"
            );
            assert!(
                phys::remove_lazy_table_record(root_phys, item.table),
                "direct huge unmap failed to unlink deposited split table"
            );
            deferred.with_irq_batch(|batch| {
                let released = batch.release_exclusive_prefix(item.base, item.head, HUGE_PAGES);
                assert_eq!(
                    released, HUGE_PAGES,
                    "direct huge unmap lost exclusive data descriptors"
                );
            });
        }
    }

    /// Split one already-observed huge PDE into its pre-deposited 4 KiB PT
    /// while the caller holds an active `AddressSpaceMutationGuard` for `self`.
    pub(super) fn demote_huge_pde_locked(
        &self,
        pd: PhysAddr,
        index: usize,
        cursor: u64,
        pd_entries: &[AtomicU64],
    ) -> Result<PhysAddr, AddressSpaceError> {
        // Re-read under the protocol; only hardware A/D bits can change while
        // the caller holds this VMA's writer/fork authority.
        // ORDERING: Acquire re-reads the entry under the protocol; only hardware A/D bits change.
        let raw = pd_entries[index].load(Ordering::Acquire);
        let leaf = decode_huge_leaf(raw)?;
        let table = phys::anon_huge_table(self.pml4_frame_phys, cursor, leaf.head)
            .ok_or(AddressSpaceError::InvalidFrameOwnership)?;
        // Preserve A/D conservatively: a CPU may still use the huge translation
        // until the final shootdown, including a write racing the PDE
        // replacement. Marking every child A/D avoids losing that hardware
        // state without guessing a subpage.
        // SAFETY: the exact head descriptor holds this root-owned deposited
        // table, which has never been hardware-reachable.
        let pt = unsafe { kernel_vm::phys_to_table_mut(PhysAddr::new(table)) };
        prepare_split_table(pt, leaf);
        let desired = table | (user_table_flags() | ROOT_OWNED_USER_TABLE).bits();
        with_user_table_entry_atomic(pd, index, |entry| {
            let mut current = raw;
            loop {
                assert_eq!(current & !AD_BITS, raw & !AD_BITS, "huge split lost VMA ownership");
                // ORDERING: release publishes all 512 initialized PTEs;
                // acquire refreshes hardware A/D updates on CAS retry.
                match entry.compare_exchange_weak(current, desired, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(observed) => current = observed,
                }
            }
        });
        assert_eq!(
            phys::take_anon_huge_table(self.pml4_frame_phys, cursor, leaf.head),
            Some(table)
        );
        Ok(PhysAddr::new(table))
    }

    /// Restore ordinary PTE topology before a 4 KiB-granular mutation. The
    /// caller holds VMA writer/fork authority, excluding fault publication for
    /// these blocks. Deposits make the operation allocation-free even at OOM.
    pub(super) fn demote_user_huge_pages(&self, start: VirtAddr, page_count: usize) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, page_count)?;
        if page_count == 0 {
            return Ok(());
        }
        let end = start.as_u64() + page_count as u64 * PAGE_4KIB_U64;
        let root = self.root_phys();
        let mut cursor = align_down_huge(start.as_u64());
        // Acquire lazily: ordinary 4 KiB ranges add no TLB lock or shootdown.
        let mut mutation: Option<AddressSpaceMutationGuard> = None;
        let mut cached_p4 = usize::MAX;
        let mut cached_pdpt: Option<PhysAddr> = None;
        let mut cached_p3 = usize::MAX;
        let mut cached_pd: Option<PhysAddr> = None;
        while cursor < end {
            let virt = VirtAddr::new(cursor);
            let p4 = p4_index(virt);
            if p4 != cached_p4 {
                cached_pdpt = read_user_table_entry(root, p4)?;
                cached_p4 = p4;
                cached_p3 = usize::MAX;
                cached_pd = None;
            }
            let Some(pdpt) = cached_pdpt else {
                let Some(next) = next_aligned_boundary(cursor, 39) else {
                    break;
                };
                cursor = next;
                continue;
            };
            let p3 = p3_index(virt);
            if p3 != cached_p3 {
                cached_pd = read_user_table_entry(pdpt, p3)?;
                cached_p3 = p3;
            }
            let Some(pd) = cached_pd else {
                let Some(next) = next_aligned_boundary(cursor, 30) else {
                    break;
                };
                cursor = next;
                continue;
            };
            // SAFETY: `pd` came from a present, non-huge PDPT entry pinned by
            // the caller's VMA writer/fork authority; entries are read atomically.
            let pd_entries = unsafe {
                core::slice::from_raw_parts(
                    kernel_vm::higher_half_addr(pd.as_u64()) as *const AtomicU64,
                    ENTRIES_PER_TABLE,
                )
            };
            let mut index = p2_index(virt);
            while index < ENTRIES_PER_TABLE && cursor < end {
                // ORDERING: Acquire observes huge-leaf publication and A/D bits.
                // ORDERING: Acquire re-reads the entry under the protocol; only hardware A/D bits change.
        let raw = pd_entries[index].load(Ordering::Acquire);
                if raw & PageTableFlags::HUGE_PAGE.bits() != 0 {
                    if mutation.is_none() {
                        mutation = Some(begin_address_space_mutation(root));
                    }
                    let _ = self.demote_huge_pde_locked(pd, index, cursor, pd_entries)?;
                }
                cursor = huge_span_end(cursor).ok_or(AddressSpaceError::AddressOverflow)?;
                index += 1;
            }
        }
        // Includes the entire old huge translation on every relevant CPU/PCID.
        // No caller may change a subpage or release a frame before this ends.
        drop(mutation);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn huge(head: u64) -> u64 {
        head | (PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE
            | PageTableFlags::HUGE_PAGE | ROOT_OWNED_USER_LEAF).bits()
    }

    #[test]
    fn huge_decode_preserves_head_and_converts_pat_without_offsetting_backing() {
        let raw = huge(0x200000) | HUGE_PAT;
        let leaf = decode_huge_leaf(raw).unwrap();
        assert_eq!(leaf.head, 0x200000);
        assert!(leaf.page_flags.contains(PageTableFlags::HUGE_PAGE));
        assert!(!decode_huge_leaf(huge(0x200000)).unwrap().page_flags.contains(PageTableFlags::HUGE_PAGE));
    }

    #[test]
    fn split_preserves_all_512_frame_identities_permissions_and_pat() {
        for pat in [0, HUGE_PAT] {
            let leaf = decode_huge_leaf(huge(0x400000) | pat).unwrap();
            let mut table = PageTable::new();
            prepare_split_table(&mut table, leaf);
            for (index, entry) in table.iter().enumerate() {
                assert_eq!(entry.addr().as_u64(), 0x400000 + index as u64 * PAGE_4KIB_U64);
                assert!(entry.flags().contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
                    | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | ROOT_OWNED_USER_LEAF
                    | PageTableFlags::ACCESSED | PageTableFlags::DIRTY));
                assert_eq!(entry.flags().contains(PageTableFlags::HUGE_PAGE), pat != 0);
                assert!(!entry.flags().intersects(COW_USER_LEAF | USER_INACCESSIBLE_LEAF));
            }
            assert_eq!(table[511].addr().as_u64() + PAGE_4KIB_U64, 0x600000);
        }
    }

    #[test]
    fn huge_decode_rejects_nonowned_misaligned_global_and_cow_leaves() {
        for raw in [
            huge(0), huge(0x200000) | (1 << 13),
            huge(0x200000) & !ROOT_OWNED_USER_LEAF.bits(),
            huge(0x200000) | COW_USER_LEAF.bits(),
            huge(0x200000) | PageTableFlags::GLOBAL.bits(),
            huge(0x200000) & !PageTableFlags::PRESENT.bits(),
            huge(0x200000) & !PageTableFlags::NO_EXECUTE.bits(),
        ] {
            assert!(decode_huge_leaf(raw).is_err());
        }
    }

    #[test]
    fn pure_huge_alignment_and_span_helpers_handle_boundaries() {
        assert_eq!(align_down_huge(0x20_0000 + 0x1234), 0x20_0000);
        assert_eq!(huge_span_end(0x20_0000), Some(0x40_0000));
        assert_eq!(huge_span_end(u64::MAX - 0xfff), None);
        assert!(huge_span_fully_covered(0x20_0000, 0x40_0000, 0x20_0000, 0x40_0000));
        assert!(!huge_span_fully_covered(0x20_0000, 0x40_0000, 0x20_1000, 0x40_0000));
        assert!(!huge_span_fully_covered(0x20_0000, 0x40_0000, 0x20_0000, 0x3f_f000));
        assert!(ranges_overlap(0x20_0000, 0x40_0000, 0x3f_f000, 0x41_0000));
        assert!(!ranges_overlap(0x20_0000, 0x40_0000, 0x40_0000, 0x60_0000));
        assert_eq!(next_aligned_boundary(0, 39), Some(1_u64 << 39));
        assert_eq!(next_aligned_boundary(u64::MAX, 39), None);
        assert_eq!(next_aligned_boundary(u64::MAX, 30), None);
    }

    #[test]
    fn huge_flags_eligibility_requires_owned_rw_nx_and_excludes_special_bits() {
        let base = PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_EXECUTE
            | ROOT_OWNED_USER_LEAF;
        assert!(huge_flags_eligible(base));
        assert!(!huge_flags_eligible(base.difference(PageTableFlags::WRITABLE)));
        assert!(!huge_flags_eligible(base.difference(PageTableFlags::NO_EXECUTE)));
        assert!(!huge_flags_eligible(base.difference(ROOT_OWNED_USER_LEAF)));
        assert!(!huge_flags_eligible(base.difference(PageTableFlags::USER_ACCESSIBLE)));
        assert!(!huge_flags_eligible(base.difference(PageTableFlags::PRESENT)));
        assert!(!huge_flags_eligible(base | COW_USER_LEAF));
        assert!(!huge_flags_eligible(base | USER_INACCESSIBLE_LEAF));
        assert!(!huge_flags_eligible(base | PageTableFlags::GLOBAL));
        assert!(!huge_flags_eligible(base | PageTableFlags::HUGE_PAGE));
    }

    #[test]
    fn split_preserves_prot_none_retained_huge_leaf_invariants() {
        let raw = 0x80_0000_u64
            | (PageTableFlags::PRESENT
                | USER_INACCESSIBLE_LEAF
                | PageTableFlags::NO_EXECUTE
                | PageTableFlags::HUGE_PAGE
                | ROOT_OWNED_USER_LEAF)
                .bits();
        let leaf = decode_huge_leaf(raw).expect("retained PROT_NONE huge leaf decodes");
        let mut table = PageTable::new();
        prepare_split_table(&mut table, leaf);
        for (index, entry) in table.iter().enumerate() {
            assert_eq!(entry.addr().as_u64(), 0x80_0000 + index as u64 * PAGE_4KIB_U64);
            let f = entry.flags();
            assert!(f.contains(
                PageTableFlags::PRESENT
                    | USER_INACCESSIBLE_LEAF
                    | PageTableFlags::NO_EXECUTE
                    | ROOT_OWNED_USER_LEAF
            ));
            assert!(!f.intersects(
                PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE | COW_USER_LEAF
            ));
        }
    }

    #[test]
    fn partial_unmap_never_qualifies_for_direct_huge_clear() {
        let base = 0x40_0000_u64;
        let end = base + ANON_HUGE_BYTES;
        // Full coverage qualifies.
        assert!(huge_span_fully_covered(base, end, base, end));
        assert!(huge_span_fully_covered(base, end, base - PAGE_4KIB_U64, end + PAGE_4KIB_U64));
        // Any trim at head or tail forces demotion into 4 KiB leaves.
        assert!(!huge_span_fully_covered(base, end, base + PAGE_4KIB_U64, end));
        assert!(!huge_span_fully_covered(base, end, base, end - PAGE_4KIB_U64));
        assert!(!huge_span_fully_covered(base, end, base + PAGE_4KIB_U64, end - PAGE_4KIB_U64));
    }
}
