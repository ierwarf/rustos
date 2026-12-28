//! Pager-fault leaf preparation and bounded PTE ownership transfer.
//!
//! - **Owner:** `kernel-mm` owns prepared leaf tables, PTE publication, and
//!   exact frame-descriptor transitions; the VMA supplies policy authority.
//! - **Boundary:** Normal-time preparation may allocate tables, while
//!   exception-time install/replacement accepts only an already-present exact
//!   leaf and pre-admitted metadata.
//! - **Lifecycle:** Claim descriptor, install PTE, publish; replacement removes
//!   the old key only after exact TLB acknowledgement.
//! - **Concurrency:** PTE CAS plus the address-space mutation guard serializes
//!   normal writers and gives exception writers a nonblocking retry boundary.
//! - **Failure:** CAS loss, stale PTE/VMA, descriptor mismatch, or contention
//!   returns every unpublished frame and leaves the live mapping unchanged.
//! - **Forbidden:** No exception-time allocation of ownership metadata,
//!   sleepable lock, delegated W+X grant, or present non-COW replacement.
//! - **Evidence:** `CowFrameLifecycle`, `PageTableMapTransaction`, and focused
//!   PTE/COW source mutations.
use core::sync::atomic::{AtomicU64, Ordering};

use super::*;
#[cfg(test)]
use x86_64::structures::paging::page_table::PageTableEntry;

mod cow;
mod directory;
mod relocation;
mod unmap;

pub use cow::{
    CowWriteResult, resolve_current_cow_write_at, try_clear_current_guard_leaf_at,
};
pub(super) use cow::update_fork_leaf_mode;
#[cfg(test)]
use cow::publish_private_cow_leaf;
pub use directory::{ensure_current_fault_directory_at, ensure_current_fault_tables_at};
pub(crate) use directory::{publish_user_table_entry, read_user_table_entry};
use directory::{PD_SHIFT, PDPT_SHIFT, PML4_SHIFT};
pub(super) use directory::{
    LeafTablePage, classify_user_table_entry, prepared_atomic_leaves, read_user_pt_entry_word,
    with_prepared_user_atomic_table, with_prepared_user_leaf_atomic, with_prepared_user_leaf_mut,
    with_prepared_user_leaf_table, with_user_table_entry_atomic,
};
#[cfg(test)]
use directory::pages_to_level_boundary;
use directory::tagged_child_of;
pub(super) use unmap::{
    for_each_user_pt_chunk_in_range, protect_mapped_leaf_chunk, validate_user_unmap_leaf,
};
#[cfg(test)]
use unmap::{
    LeafCoverage, in_external_user_segment, pager_fault_range_end,
    scan_present_user_leaves_in_range, update_leaf_protection, validate_external_user_segments,
    withdraw_exact_user_leaf,
};

/// Software-owned leaf bit for every address-space-owned data frame. It is an
/// x86 available-to-software PTE bit, never consumed by hardware translation
/// or protection.
pub(crate) const ROOT_OWNED_USER_LEAF: PageTableFlags = PageTableFlags::BIT_9;

/// Software-owned leaf bit for an exact read-only COW mapping. Bit 11 is the
/// remaining x86 available-to-software PTE bit; hardware never grants access
/// from it, so the VMA plus shared-frame ledger remain the authority.
pub(crate) const COW_USER_LEAF: PageTableFlags = PageTableFlags::BIT_11;

/// Strips the source root's ownership tag from flags copied out of a live leaf.
///
/// A clone claims a fresh exact descriptor before installing its copy. The
/// source tag is never inherited as frame authority.
pub(crate) fn without_root_owned_user_leaf_tag(flags: PageTableFlags) -> PageTableFlags {
    flags.difference(ROOT_OWNED_USER_LEAF | COW_USER_LEAF)
}

/// Software-owned directory bit for every dynamically published user table.
pub(crate) const ROOT_OWNED_USER_TABLE: PageTableFlags = PageTableFlags::BIT_10;

/// The physical-address field of a paging-structure entry.
const TABLE_ENTRY_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

pub const ANON_FOLIO_BYTES: u64 = phys::ANON_FOLIO_PAGES as u64 * PAGE_4KIB_U64;

/// Policy comes from the exact private-anonymous VMA install permit.
/// Userspace reply rights are never execution-policy authority.
pub fn map_current_prepared_pager_fault_frame_at(
    start: VirtAddr,
    frame_phys: u64,
    flags: PageTableFlags,
    policy: ExecMemoryPolicy,
) -> Result<bool, AddressSpaceError> {
    validate_user_page_range(start, 1)?;
    if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_4KIB_U64) {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    let page_flags = normalize_user_page_flags_with_policy(flags, policy)? | ROOT_OWNED_USER_LEAF;
    let root = kernel_vm::current_root_phys();
    let result = with_prepared_user_leaf_atomic(root, start, |leaf| {
        install_prepared_data_leaf(root, start, frame_phys, page_flags, leaf)
    });
    if matches!(result, Err(AddressSpaceError::NotMapped))
        && huge::huge_leaf_at(root, start)?.is_some()
    {
        return Ok(false);
    }
    result
}

/// Lock-free, allocation-free installation of an already-resident cached private
/// file page (`FrameSourcePin`) as a read-only COW leaf under a held VMA
/// install permit.
pub fn map_current_prepared_cached_file_cow_at(
    start: VirtAddr,
    flags: PageTableFlags,
    policy: ExecMemoryPolicy,
    source: &crate::memory::frame_source::FrameSourcePin,
) -> Result<bool, AddressSpaceError> {
    use crate::memory::frame_capability::{FRAME_RIGHT_EXECUTE, FRAME_RIGHT_READ};
    validate_user_page_range(start, 1)?;
    let frame_phys = source.frame_phys();
    if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_4KIB_U64) {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    let checked = normalize_user_page_flags_with_policy(flags, policy)?;
    let mut needed = FRAME_RIGHT_READ;
    if !checked.contains(PageTableFlags::NO_EXECUTE) {
        needed |= FRAME_RIGHT_EXECUTE;
    }
    if !source.permits(needed) {
        return Err(AddressSpaceError::ProtectionViolation);
    }
    let cow_flags = checked
        .difference(PageTableFlags::WRITABLE)
        .union(ROOT_OWNED_USER_LEAF | COW_USER_LEAF);
    let root = kernel_vm::current_root_phys();
    let root_phys = root.as_u64();
    let backing = source.backing_identity();
    with_prepared_user_leaf_atomic(root, start, |leaf| {
        if !phys::root_admits(root_phys, 1) {
            return Err(AddressSpaceError::OutOfFrames);
        }
        let Some(ticket) = phys::prepare_shared_alias(
            0,
            0,
            root_phys,
            start.as_u64(),
            frame_phys,
            phys::CowFrameKind::PrivateFileSection,
            backing,
        ) else {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        };
        let desired = frame_phys | cow_flags.bits();
        // ORDERING: success releases shared-alias descriptor custody before
        // publishing the present COW leaf; failure acquires any competing leaf.
        let outcome = match leaf.compare_exchange(0, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(true),
            Err(observed) if observed & PageTableFlags::PRESENT.bits() != 0 => Ok(false),
            Err(_) => Err(AddressSpaceError::AlreadyMapped),
        };
        match outcome {
            Ok(true) => {
                phys::publish_shared_alias(ticket);
                Ok(true)
            }
            other => {
                phys::cancel_shared_alias(ticket);
                other
            }
        }
    })
}

fn install_prepared_data_leaf(
    root: PhysAddr,
    start: VirtAddr,
    frame_phys: u64,
    page_flags: PageTableFlags,
    leaf: &AtomicU64,
) -> Result<bool, AddressSpaceError> {
    let root_phys = root.as_u64();
    let virtual_address = start.as_u64();
    if !phys::root_admits(root_phys, 1) {
        return Err(AddressSpaceError::OutOfFrames);
    }
    data_claim_result(phys::claim_data_leaf(
        root_phys,
        virtual_address,
        frame_phys,
    ))?;
    let desired = frame_phys | page_flags.bits();
    // ORDERING: success releases descriptor-admitted frame contents before the
    // present leaf; failure acquires any leaf published by a competing fault.
    let result = match leaf.compare_exchange(0, desired, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(true),
        Err(observed) if observed & PageTableFlags::PRESENT.bits() != 0 => Ok(false),
        Err(_) => Err(AddressSpaceError::AlreadyMapped),
    };
    match result {
        Ok(true) => {
            phys::publish_data_leaf(root_phys, virtual_address, frame_phys);
            Ok(true)
        }
        other => {
            phys::cancel_data_leaf(root_phys, virtual_address, frame_phys);
            other
        }
    }
}

/// Reads the live 4 KiB user leaf flags for `virt` in the current address space,
/// returning `None` if unmapped, non-present, or backed by a huge page.
pub fn current_user_leaf_flags_at(virt: VirtAddr) -> Option<PageTableFlags> {
    if validate_user_page_range(virt, 1).is_err() {
        return None;
    }
    let root_phys = kernel_vm::current_root_phys();
    let raw = with_prepared_user_leaf_atomic(root_phys, virt, |leaf| {
        // ORDERING: acquire observes the flags published by the latest leaf
        // installer; the answer is a snapshot and may be stale on return.
        Ok(leaf.load(Ordering::Acquire))
    })
    .ok()?;
    let flags = PageTableFlags::from_bits_truncate(raw);
    if raw & TABLE_ENTRY_ADDR_MASK == 0 || !flags.contains(PageTableFlags::PRESENT) {
        return None;
    }
    Some(flags)
}

/// Attempts one aligned 64 KiB anonymous folio with ordinary 4 KiB PTEs.
pub fn try_map_current_prepared_anon_folio(
    start: VirtAddr,
    fault: VirtAddr,
    flags: PageTableFlags,
    policy: ExecMemoryPolicy,
) -> Option<u64> {
    const PAGES: usize = phys::ANON_FOLIO_PAGES;
    const BYTES: u64 = ANON_FOLIO_BYTES;
    let offset = fault.as_u64().checked_sub(start.as_u64())?;
    if !start.as_u64().is_multiple_of(BYTES)
        || offset >= BYTES
        || !offset.is_multiple_of(PAGE_4KIB_U64)
    {
        return None;
    }
    validate_user_page_range(start, PAGES).ok()?;
    let flags = normalize_user_page_flags_with_policy(flags, policy).ok()? | ROOT_OWNED_USER_LEAF;
    let root = kernel_vm::current_root_phys();
    let mut unused = [PhysAddr::new(0); PAGES];
    let mut unused_len = 0;
    let result = with_prepared_user_leaf_table(root, start, |table| {
        let first = p1_index(start);
        // SAFETY: The aligned block lies in this one live, permit-pinned PT.
        let leaves = unsafe { prepared_atomic_leaves(table, first, PAGES) };
        if !phys::root_admits(root.as_u64(), PAGES as u64)
            // ORDERING: Advisory check only; the publishing CAS arbitrates.
            || leaves.iter().any(|leaf| leaf.load(Ordering::Relaxed) != 0)
        {
            return Ok(None);
        }
        let Some(head) = phys::try_alloc_anon_folio() else {
            return Ok(None);
        };
        // SAFETY: the allocator just handed us an exclusive, contiguous
        // direct-mapped run. All bytes are zeroed before publishing any PTE.
        unsafe { ptr::write_bytes(higher_half_ptr(head), 0, BYTES as usize) };

        let demand = (offset / PAGE_4KIB_U64) as usize;
        let frame_at = |i| head.as_u64() + i as u64 * PAGE_4KIB_U64;
        if install_prepared_data_leaf(root, fault, frame_at(demand), flags, &leaves[demand])
            != Ok(true)
        {
            for (index, frame) in unused.iter_mut().enumerate() {
                *frame = PhysAddr::new(frame_at(index));
            }
            unused_len = PAGES;
            return Ok(None);
        }
        let mut populated = 0;
        let mut admitted = true;
        for (index, leaf) in leaves.iter().enumerate() {
            if index == demand {
                continue;
            }
            let frame = frame_at(index);
            let addr = VirtAddr::new(start.as_u64() + index as u64 * PAGE_4KIB_U64);
            if admitted {
                match install_prepared_data_leaf(root, addr, frame, flags, leaf) {
                    Ok(true) => {
                        populated += 1;
                        continue;
                    }
                    Ok(false) => {}
                    Err(_) => admitted = false,
                }
            }
            unused[unused_len] = PhysAddr::new(frame);
            unused_len += 1;
        }
        Ok(Some(populated))
    });
    if unused_len != 0 {
        let mut failures = [(PhysAddr::new(0), phys::FreeFrameError::AlreadyFree); PAGES];
        assert_eq!(phys::try_free_frames_batch(&unused[..unused_len], &mut failures), 0);
    }
    result.ok().flatten()
}

impl ProcessAddressSpace {
    /// Highest mapped user-leaf end, derived from the page-table topology.
    pub fn highest_user_mapping_end(&self) -> Result<Option<u64>, AddressSpaceError> {
        if self.pml4_frame_phys == 0 {
            return Ok(None);
        }
        let root = self.root_phys();
        let Some(pdpt_phys) = read_user_table_entry(root, USER_PML4_INDEX)? else {
            return Ok(None);
        };
        for p3 in (0..ENTRIES_PER_TABLE).rev() {
            let Some(pd_phys) = read_user_table_entry(pdpt_phys, p3)? else {
                continue;
            };
            for p2 in (0..ENTRIES_PER_TABLE).rev() {
                let raw = read_user_pt_entry_word(pd_phys, p2);
                if raw & PageTableFlags::HUGE_PAGE.bits() != 0 {
                    huge::decode_huge_leaf(raw)?;
                    let base = ((USER_PML4_INDEX as u64) << 39)
                        | ((p3 as u64) << 30)
                        | ((p2 as u64) << 21);
                    return Ok(Some(base + ANON_HUGE_BYTES));
                }
                let Some(pt_phys) = read_user_table_entry(pd_phys, p2)? else {
                    continue;
                };
                // SAFETY: the three parent entries resolved to present,
                // non-huge user tables owned by this inactive bootstrap state.
                let pt = unsafe { kernel_vm::phys_to_table_ref(pt_phys) };
                for p1 in (0..ENTRIES_PER_TABLE).rev() {
                    let entry = &pt[p1];
                    if entry.is_unused() {
                        continue;
                    }
                    if !entry.flags().contains(PageTableFlags::PRESENT) {
                        return Err(AddressSpaceError::InvalidFrameOwnership);
                    }
                    let start = ((USER_PML4_INDEX as u64) << 39)
                        | ((p3 as u64) << 30)
                        | ((p2 as u64) << 21)
                        | ((p1 as u64) << 12);
                    return start
                        .checked_add(PAGE_4KIB_U64)
                        .map(Some)
                        .ok_or(AddressSpaceError::AddressOverflow);
                }
            }
        }
        Ok(None)
    }

    /// Whether every page of the range is still unmapped, walking only the
    /// tables that already exist.
    pub fn user_range_is_unmapped(
        &self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<bool, AddressSpaceError> {
        self.first_mapped_user_page(start, page_count)
            .map(|page| page.is_none())
    }

    /// Installs one pre-zeroed pager frame at `start`, which must lie inside
    /// `extent`: the VMA span the caller validated the fault against.
    pub fn map_prepared_pager_fault_frame_at(
        &mut self,
        start: VirtAddr,
        frame_phys: u64,
        flags: PageTableFlags,
        extent: UserRegion,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, 1)?;
        if start.as_u64() < extent.start.as_u64() || start.as_u64() >= extent.end().as_u64() {
            return Err(AddressSpaceError::AddressOutOfRange);
        }
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_4KIB_U64) {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        let page_flags = normalize_user_page_flags(flags)? | ROOT_OWNED_USER_LEAF;
        let root = self.root_phys();
        let root_phys = root.as_u64();
        let virtual_address = start.as_u64();
        if !phys::root_admits(root_phys, 1) {
            return Err(AddressSpaceError::OutOfFrames);
        }
        let mutation = begin_address_space_mutation(root);
        if let Err(error) = data_claim_result(phys::claim_data_leaf(
            root_phys,
            virtual_address,
            frame_phys,
        )) {
            // SAFETY: no descriptor claim or directory mutation occurred.
            unsafe {
                mutation.finish_without_flush();
            }
            return Err(error);
        }
        let tables = (|| {
            let pdpt_phys = ensure_next_table(root_phys, root, p4_index(start))?;
            let pd_phys = ensure_next_table(root_phys, pdpt_phys, p3_index(start))?;
            ensure_next_table(root_phys, pd_phys, p2_index(start))
        })();
        if let Err(error) = tables {
            phys::cancel_data_leaf(root_phys, virtual_address, frame_phys);
            // SAFETY: only absent directories may have been published.
            unsafe {
                mutation.finish_without_flush();
            }
            return Err(error);
        }
        let installed = cow::install_prepared_leaf_entry(root, start, frame_phys, page_flags);
        if let Err(error) = installed {
            phys::cancel_data_leaf(root_phys, virtual_address, frame_phys);
            // SAFETY: no leaf was changed and new directories are additive.
            unsafe {
                mutation.finish_without_flush();
            }
            return Err(error);
        }

        phys::publish_data_leaf(root_phys, virtual_address, frame_phys);
        // SAFETY: this path only publishes absent directories and one absent
        // data PTE. It never replaces or releases an old translation.
        unsafe {
            mutation.finish_without_flush();
        }
        Ok(())
    }

    /// Walks the parent's `PML4[USER_PML4_INDEX] -> PDPT -> PD` hierarchy once
    /// for COW fork: lazily demotes any 2 MiB huge leaf under a temporary
    /// mutation guard (released on return before child immutable-alias locking)
    /// and records every present leaf-table page without pre-scanning its 512
    /// PTEs. Pass 1 of `clone_user_space_cow_after_demote` is the sole PT scan
    /// and lazily ensures each child PT only if an owned leaf is present.
    pub(super) fn prepare_fork_leaf_table_pages(
        &self,
    ) -> Result<Vec<LeafTablePage>, AddressSpaceError> {
        let mut pages = Vec::new();
        if self.pml4_frame_phys == 0 {
            return Ok(pages);
        }
        let mut ignore = |_table: u64| {};
        let root = self.root_table_ref();
        let Some(pdpt_phys) = tagged_child_of(&root[USER_PML4_INDEX], &mut ignore)? else {
            return Ok(pages);
        };
        let mut demote_mutation: Option<AddressSpaceMutationGuard> = None;
        const HUGE_BIT: u64 = PageTableFlags::HUGE_PAGE.bits();
        const PRESENT_BIT: u64 = PageTableFlags::PRESENT.bits();
        // SAFETY: the caller holds this address space's fork authority, so the
        // hierarchy is stable and its tables outlive this `&self`.
        let pdpt = unsafe { kernel_vm::phys_to_table_ref(pdpt_phys) };
        for p3 in 0..ENTRIES_PER_TABLE {
            let Some(pd_phys) = tagged_child_of(&pdpt[p3], &mut ignore)? else {
                continue;
            };
            // SAFETY: as above for the next present non-huge directory.
            let pd_entries = unsafe {
                core::slice::from_raw_parts(
                    kernel_vm::higher_half_addr(pd_phys.as_u64()) as *const AtomicU64,
                    ENTRIES_PER_TABLE,
                )
            };
            for p2 in 0..ENTRIES_PER_TABLE {
                // ORDERING: Acquire observes table/huge-leaf publication and A/D bits.
                let raw = pd_entries[p2].load(Ordering::Acquire);
                if raw == 0 {
                    continue;
                }
                let base_virtual_address = ((USER_PML4_INDEX as u64) << PML4_SHIFT)
                    | ((p3 as u64) << PDPT_SHIFT)
                    | ((p2 as u64) << PD_SHIFT);
                let pt_phys = if raw & HUGE_BIT != 0 {
                    if demote_mutation.is_none() {
                        demote_mutation = Some(begin_address_space_mutation(self.root_phys()));
                    }
                    self.demote_huge_pde_locked(pd_phys, p2, base_virtual_address, pd_entries)?
                } else if raw & PRESENT_BIT == 0 {
                    return Err(AddressSpaceError::InvalidFrameOwnership);
                } else {
                    PhysAddr::new(raw & TABLE_ENTRY_ADDR_MASK)
                };
                pages
                    .try_reserve(1)
                    .map_err(|_| AddressSpaceError::ForkMetadataAllocation)?;
                pages.push(LeafTablePage {
                    base_virtual_address,
                    table_phys: pt_phys,
                    child_table: None,
                });
            }
        }
        // Complete any huge-page shootdown before `clone_immutable_mappings_into`
        // acquires the child mutation stripe.
        drop(demote_mutation);
        Ok(pages)
    }

    /// Visits every frame whose page-table tag must agree with a descriptor.
    pub(crate) fn walk_pager_fault_ownership(
        &self,
        mut on_table: impl FnMut(u64),
        mut on_leaf: impl FnMut(PagerFaultLeaf),
    ) -> Result<(), AddressSpaceError> {
        if self.pml4_frame_phys == 0 {
            return Ok(());
        }
        let root = self.root_table_ref();
        let Some(pdpt_phys) = tagged_child_of(&root[USER_PML4_INDEX], &mut on_table)? else {
            return Ok(());
        };
        // SAFETY: this normal-context owner walks its own page-table hierarchy
        // while the address space is provably inactive on every CPU.
        let pdpt = unsafe { kernel_vm::phys_to_table_ref(pdpt_phys) };
        for p3 in 0..ENTRIES_PER_TABLE {
            let Some(pd_phys) = tagged_child_of(&pdpt[p3], &mut on_table)? else {
                continue;
            };
            // SAFETY: as above for the next present non-huge owned table.
            let pd = unsafe { kernel_vm::phys_to_table_ref(pd_phys) };
            for p2 in 0..ENTRIES_PER_TABLE {
                let raw = read_user_pt_entry_word(pd_phys, p2);
                if raw & PageTableFlags::HUGE_PAGE.bits() != 0 {
                    let huge = huge::decode_huge_leaf(raw)?;
                    let base = ((USER_PML4_INDEX as u64) << 39)
                        | ((p3 as u64) << 30)
                        | ((p2 as u64) << 21);
                    let deposit = phys::anon_huge_table(self.pml4_frame_phys, base, huge.head)
                        .ok_or(AddressSpaceError::InvalidFrameOwnership)?;
                    on_table(deposit);
                    for p1 in 0..ENTRIES_PER_TABLE {
                        let offset = p1 as u64 * PAGE_4KIB_U64;
                        on_leaf(PagerFaultLeaf {
                            virtual_address: base + offset,
                            physical_address: huge.head + offset,
                        });
                    }
                    continue;
                }
                let Some(pt_phys) = tagged_child_of(&pd[p2], &mut on_table)? else {
                    continue;
                };
                // SAFETY: as above for the leaf-bearing table.
                let pt = unsafe { kernel_vm::phys_to_table_ref(pt_phys) };
                for p1 in 0..ENTRIES_PER_TABLE {
                    let entry = &pt[p1];
                    if entry.is_unused() || !entry.flags().contains(ROOT_OWNED_USER_LEAF) {
                        continue;
                    }
                    if !entry.flags().contains(PageTableFlags::PRESENT) {
                        return Err(AddressSpaceError::InvalidFrameOwnership);
                    }
                    let virtual_address = ((USER_PML4_INDEX as u64) << 39)
                        | ((p3 as u64) << 30)
                        | ((p2 as u64) << 21)
                        | ((p1 as u64) << 12);
                    on_leaf(PagerFaultLeaf {
                        virtual_address,
                        physical_address: entry.addr().as_u64(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_leaf(frame: u64, owned: bool) -> PageTableEntry {
        let mut entry = PageTableEntry::new();
        let flags = PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE
            | if owned {
                ROOT_OWNED_USER_LEAF
            } else {
                PageTableFlags::empty()
            };
        entry.set_addr(PhysAddr::new(frame), flags);
        entry
    }

    fn fixture_plan(
        entries: &[PageTableEntry],
        descriptor_frames: &[Option<u64>],
        external_segments: &[(u64, u64)],
        maximum_count: usize,
    ) -> Result<Vec<PagerFaultLeaf>, AddressSpaceError> {
        let start = VirtAddr::new(USER_SPACE_BASE);
        validate_user_page_range(start, entries.len())?;
        validate_external_user_segments(external_segments)?;
        scan_present_user_leaves_in_range(
            PhysAddr::new(PAGE_4KIB_U64),
            start.as_u64(),
            pager_fault_range_end(start, entries.len())?,
            maximum_count,
            |parent, _| Ok(Some(PhysAddr::new(parent.as_u64() + PAGE_4KIB_U64))),
            |_, index| entries[index].clone(),
            |leaf, flags| {
                let page = ((leaf.virtual_address - USER_SPACE_BASE) / PAGE_4KIB_U64) as usize;
                validate_user_unmap_leaf(
                    leaf,
                    flags,
                    external_segments,
                    descriptor_frames[page] == Some(leaf.physical_address),
                )
            },
        )
    }

    fn assert_entries_unchanged(entries: &[PageTableEntry], before: &[PageTableEntry]) {
        for (entry, saved) in entries.iter().zip(before) {
            assert_eq!(entry.addr(), saved.addr());
            assert_eq!(entry.flags(), saved.flags());
            assert_eq!(entry.is_unused(), saved.is_unused());
        }
    }

    #[test]
    fn user_leaf_protection_preserves_dirty_pat_and_cow_through_noaccess_round_trip() {
        let frame = 0x9000;
        let ad = PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
        let invariant = PageTableFlags::PRESENT
            | PageTableFlags::NO_EXECUTE
            | PageTableFlags::HUGE_PAGE
            | ROOT_OWNED_USER_LEAF
            | COW_USER_LEAF
            | ad;
        let entry = AtomicU64::new(frame | (invariant | PageTableFlags::USER_ACCESSIBLE).bits());
        update_leaf_protection(
            &entry,
            PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE | USER_INACCESSIBLE_LEAF,
            LeafCoverage::AllMapped,
        )
        .unwrap();
        // ORDERING: observe the published access restriction.
        assert_eq!(
            entry.load(Ordering::Acquire),
            frame | (invariant | USER_INACCESSIBLE_LEAF).bits()
        );
        update_leaf_protection(
            &entry,
            PageTableFlags::PRESENT
                | PageTableFlags::NO_EXECUTE
                | PageTableFlags::USER_ACCESSIBLE
                | PageTableFlags::WRITABLE,
            LeafCoverage::AllMapped,
        )
        .unwrap();
        // ORDERING: observe the restored user permission (not writable until COW).
        assert_eq!(
            entry.load(Ordering::Acquire),
            frame | (invariant | PageTableFlags::USER_ACCESSIBLE).bits()
        );
        assert_eq!(
            update_leaf_protection(
                &AtomicU64::new(0),
                PageTableFlags::PRESENT,
                LeafCoverage::AllMapped
            ),
            Err(AddressSpaceError::NotMapped)
        );
    }

    #[test]
    fn sparse_protection_ignores_absent_and_borrowed_leaves_without_changing_their_flags() {
        let flags = PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_EXECUTE;
        let borrowed = 0x9000 | flags.bits();
        for raw in [0, borrowed] {
            let entry = AtomicU64::new(raw);
            assert_eq!(
                update_leaf_protection(
                    &entry,
                    flags - PageTableFlags::WRITABLE,
                    LeafCoverage::PresentOwned
                ),
                Ok(())
            );
            // ORDERING: the selective pass never changed either leaf.
            assert_eq!(entry.load(Ordering::Acquire), raw);
        }
    }

    #[test]
    fn cow_publication_tolerates_only_hardware_ad_changes_for_copy_and_promotion() {
        let flags = PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | ROOT_OWNED_USER_LEAF
            | COW_USER_LEAF
            | PageTableFlags::NO_EXECUTE;
        let observed = 0x4000 | flags.bits();
        let ad = PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
        for destination in [0x4000, 0x6000] {
            let entry = AtomicU64::new(observed | ad.bits());
            assert!(publish_private_cow_leaf(&entry, observed, destination));
            // ORDERING: acquire the complete replacement and surviving A/D.
            assert_eq!(
                entry.load(Ordering::Acquire),
                destination
                    | (flags.difference(COW_USER_LEAF) | PageTableFlags::WRITABLE | ad).bits()
            );
            for change in [
                0x2000,
                PageTableFlags::PRESENT.bits(),
                PageTableFlags::NO_EXECUTE.bits(),
                PageTableFlags::USER_ACCESSIBLE.bits(),
                COW_USER_LEAF.bits(),
                ROOT_OWNED_USER_LEAF.bits(),
            ] {
                let stale = AtomicU64::new(observed ^ change);
                assert!(!publish_private_cow_leaf(&stale, observed, destination));
                // ORDERING: acquire confirms refusal preserved the competing word.
                assert_eq!(stale.load(Ordering::Acquire), observed ^ change);
            }
        }
    }

    #[test]
    fn fork_downgrade_and_rollback_keep_unrelated_flags_and_hardware_ad() {
        let frame = 0x5000;
        let original = PageTableFlags::PRESENT
            | ROOT_OWNED_USER_LEAF
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_EXECUTE
            | PageTableFlags::ACCESSED;
        let entry = AtomicU64::new(frame | original.bits());
        let old_mode = update_fork_leaf_mode(&entry, frame, PageTableFlags::empty(), false).unwrap();
        assert_eq!(old_mode, PageTableFlags::WRITABLE);
        let expected_cow =
            frame | original.difference(PageTableFlags::WRITABLE).bits() | COW_USER_LEAF.bits();
        // ORDERING: read back the successful acquire-release downgrade.
        assert_eq!(entry.load(Ordering::Acquire), expected_cow);
        // ORDERING: represent a late hardware dirty bit before the rollback.
        entry.fetch_or(PageTableFlags::DIRTY.bits(), Ordering::AcqRel);
        assert_eq!(
            update_fork_leaf_mode(&entry, frame, old_mode, true),
            Ok(COW_USER_LEAF)
        );
        // ORDERING: the rollback preserves both acquired A/D bits.
        assert_eq!(
            entry.load(Ordering::Acquire),
            frame | original.bits() | PageTableFlags::DIRTY.bits()
        );
    }

    #[test]
    fn fork_leaf_mode_refuses_replaced_frames_unowned_leaves_and_wrong_rollback_mode() {
        let frame = 0x5000;
        let expected =
            frame | (PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF | PageTableFlags::WRITABLE).bits();
        let leaf = AtomicU64::new(expected);
        for (paddr, rollback) in [(0x6000, false), (frame, true)] {
            assert_eq!(
                update_fork_leaf_mode(&leaf, paddr, PageTableFlags::WRITABLE, rollback),
                Err(AddressSpaceError::InvalidFrameOwnership)
            );
            // ORDERING: failed exact validation leaves the live word intact.
            assert_eq!(leaf.load(Ordering::Acquire), expected);
        }
        let other = AtomicU64::new(expected & !ROOT_OWNED_USER_LEAF.bits());
        assert_eq!(
            update_fork_leaf_mode(&other, frame, PageTableFlags::empty(), false),
            Err(AddressSpaceError::InvalidFrameOwnership)
        );
    }

    #[test]
    fn user_unmap_withdrawal_leaves_a_replaced_or_retagged_frame_intact() {
        let frame = 0x5000;
        let flags = PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::ACCESSED
            | PageTableFlags::DIRTY;
        for owned in [false, true] {
            let exact = frame | (if owned { flags | ROOT_OWNED_USER_LEAF } else { flags }).bits();
            let entry = AtomicU64::new(exact);
            assert_eq!(
                withdraw_exact_user_leaf(&entry, 0x6000, owned),
                Err(AddressSpaceError::InvalidFrameOwnership)
            );
            // ORDERING: Read back the rejected wrong-frame update with an acquire load.
            assert_eq!(entry.load(Ordering::Acquire), exact);
            assert_eq!(
                withdraw_exact_user_leaf(&entry, frame, !owned),
                Err(AddressSpaceError::InvalidFrameOwnership)
            );
            // ORDERING: Read back the rejected wrong-role update the same way.
            assert_eq!(entry.load(Ordering::Acquire), exact);
            assert_eq!(withdraw_exact_user_leaf(&entry, frame, owned), Ok(()));
            // ORDERING: The same acquire read now observes the successful withdrawal.
            assert_eq!(entry.load(Ordering::Acquire), 0);
            assert_eq!(
                withdraw_exact_user_leaf(&entry, frame, owned),
                Err(AddressSpaceError::NotMapped)
            );
        }
    }

    #[test]
    fn user_unmap_preflights_owned_pages_separated_by_holes() {
        let mut first = fixture_leaf(0x10000, true);
        first.set_flags(first.flags() | PageTableFlags::HUGE_PAGE);
        let entries = [first, PageTableEntry::new(), fixture_leaf(0x12000, true)];
        let leaves = fixture_plan(&entries, &[Some(0x10000), None, Some(0x12000)], &[], 3).unwrap();
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[0].virtual_address, USER_SPACE_BASE);
        assert_eq!(
            leaves[1].virtual_address,
            USER_SPACE_BASE + 2 * PAGE_4KIB_U64
        );
        assert_eq!(leaves[1].physical_address, 0x12000);
    }

    #[test]
    fn user_unmap_preflights_owned_and_borrowed_mix() {
        let entries = [
            fixture_leaf(0x10000, true),
            PageTableEntry::new(),
            fixture_leaf(0x90000, false),
            fixture_leaf(0x13000, true),
        ];
        let segments = [(
            USER_SPACE_BASE + 2 * PAGE_4KIB_U64,
            USER_SPACE_BASE + 3 * PAGE_4KIB_U64,
        )];
        let leaves = fixture_plan(
            &entries,
            &[Some(0x10000), None, None, Some(0x13000)],
            &segments,
            4,
        )
        .unwrap();
        assert_eq!(leaves.len(), 3);
        let reclaimable: Vec<_> = leaves
            .iter()
            .filter(|leaf| !in_external_user_segment(leaf.virtual_address, &segments))
            .map(|leaf| leaf.physical_address)
            .collect();
        assert_eq!(reclaimable, [0x10000, 0x13000]);
    }

    #[test]
    fn user_unmap_repeated_no_present_plans_are_empty() {
        let entries = [PageTableEntry::new(), PageTableEntry::new()];
        for _ in 0..2 {
            assert!(
                fixture_plan(&entries, &[None, None], &[], 2)
                    .unwrap()
                    .is_empty()
            );
        }
        for missing_level in 0..3 {
            let mut level = 0;
            let leaves = scan_present_user_leaves_in_range(
                PhysAddr::new(PAGE_4KIB_U64),
                USER_SPACE_BASE,
                USER_SPACE_BASE + 2 * PAGE_4KIB_U64,
                2,
                |parent, _| {
                    let absent = level == missing_level;
                    level += 1;
                    Ok((!absent).then(|| PhysAddr::new(parent.as_u64() + PAGE_4KIB_U64)))
                },
                |_, _| panic!("absent directory must not read a leaf"),
                |_, _| panic!("absent directory must not validate a leaf"),
            )
            .unwrap();
            assert!(leaves.is_empty());
        }
    }

    #[test]
    fn user_unmap_ownership_refusals_leave_all_entries_intact() {
        let external = [(
            USER_SPACE_BASE + PAGE_4KIB_U64,
            USER_SPACE_BASE + 2 * PAGE_4KIB_U64,
        )];
        for (tagged, exact_frame, segments) in [
            (false, None, &[][..]),
            (false, Some(0x11000), &[][..]),
            (true, None, &[][..]),
            (true, Some(0x99000), &[][..]),
            (true, None, &external[..]),
            (true, Some(0x11000), &external[..]),
            (false, Some(0x11000), &external[..]),
        ] {
            let entries = [fixture_leaf(0x10000, true), fixture_leaf(0x11000, tagged)];
            let before = entries.clone();
            assert!(matches!(
                fixture_plan(&entries, &[Some(0x10000), exact_frame], segments, 2),
                Err(AddressSpaceError::InvalidFrameOwnership)
            ));
            assert_entries_unchanged(&entries, &before);
        }
    }

    #[test]
    fn user_unmap_invalid_leaf_refusal_leaves_all_entries_intact() {
        for (frame, flags) in [
            (
                0x11000,
                PageTableFlags::USER_ACCESSIBLE | ROOT_OWNED_USER_LEAF,
            ),
            (0x11000, PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF),
            (
                0,
                PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | ROOT_OWNED_USER_LEAF,
            ),
        ] {
            let mut invalid = PageTableEntry::new();
            invalid.set_addr(PhysAddr::new(frame), flags);
            let entries = [fixture_leaf(0x10000, true), invalid];
            let before = entries.clone();
            assert!(matches!(
                fixture_plan(&entries, &[Some(0x10000), Some(frame)], &[], 2),
                Err(AddressSpaceError::InvalidFrameOwnership)
            ));
            assert_entries_unchanged(&entries, &before);
        }
    }

    #[test]
    fn user_unmap_late_invalid_directory_refuses_before_mutation() {
        let start = USER_SPACE_BASE + (1 << PD_SHIFT) - PAGE_4KIB_U64;
        for (flags, expected) in [
            (
                user_table_flags() | PageTableFlags::HUGE_PAGE,
                AddressSpaceError::HugePageConflict,
            ),
            (
                user_table_flags().difference(PageTableFlags::PRESENT),
                AddressSpaceError::ProtectionViolation,
            ),
        ] {
            let entry = fixture_leaf(0x10000, true);
            let before = entry.clone();
            let mut validated = 0;
            let result = scan_present_user_leaves_in_range(
                PhysAddr::new(0x1000),
                start,
                start + 2 * PAGE_4KIB_U64,
                2,
                |parent, index| {
                    let child = parent.as_u64() + PAGE_4KIB_U64;
                    let flags = if parent.as_u64() == 0x3000 && index == 1 {
                        flags
                    } else {
                        user_table_flags()
                    };
                    classify_user_table_entry(child | flags.bits()).map(Some)
                },
                |_, _| entry.clone(),
                |leaf, flags| {
                    validated += 1;
                    validate_user_unmap_leaf(leaf, flags, &[], true)
                },
            );
            assert!(matches!(result, Err(error) if error == expected));
            assert_eq!(validated, 1);
            assert_entries_unchanged(&[entry], &[before]);
        }
    }

    #[test]
    fn user_unmap_capacity_refusal_precedes_mutation() {
        let entries = [fixture_leaf(0x10000, true), fixture_leaf(0x11000, true)];
        let before = entries.clone();
        assert!(matches!(
            fixture_plan(&entries, &[Some(0x10000), Some(0x11000)], &[], 1),
            Err(AddressSpaceError::InvalidFrameOwnership)
        ));
        assert_entries_unchanged(&entries, &before);
    }

    #[test]
    fn sparse_unmap_scan_neither_reserves_by_span_nor_walks_absent_pages() {
        const SPAN: u64 = 1 << 40;
        let mut reads = 0_u64;
        let leaves = scan_present_user_leaves_in_range(
            PhysAddr::new(0x1000),
            USER_SPACE_BASE,
            USER_SPACE_BASE + SPAN,
            (SPAN / PAGE_4KIB_U64) as usize,
            |parent, index| {
                reads += 1;
                Ok((parent.as_u64() == 0x1000 && index == USER_PML4_INDEX)
                    .then(|| PhysAddr::new(0x2000)))
            },
            |_, _| panic!("absent directory must not read a leaf"),
            |_, _| panic!("absent directory must not validate a leaf"),
        )
        .unwrap();
        assert!(leaves.is_empty());
        assert_eq!(leaves.capacity(), 0);
        assert!(reads <= 1 + SPAN / (1 << 30));
    }

    #[test]
    fn user_unmap_external_segments_validate_geometry_and_half_open_membership() {
        let base = USER_SPACE_BASE;
        let page = PAGE_4KIB_U64;
        for segments in [
            [(base, base)],
            [(base + page, base)],
            [(base - page, base)],
            [(base, USER_SPACE_END_EXCLUSIVE + page)],
        ] {
            assert_eq!(
                validate_external_user_segments(&segments),
                Err(AddressSpaceError::AddressOutOfRange)
            );
        }
        assert_eq!(
            validate_external_user_segments(&[(base + 1, base + page)]),
            Err(AddressSpaceError::AddressNotPageAligned)
        );
        assert_eq!(
            validate_external_user_segments(&[(base, base + page + 1)]),
            Err(AddressSpaceError::AddressNotPageAligned)
        );
        let segments = [(base + 2 * page, base + 4 * page), (base, base + 3 * page)];
        assert_eq!(validate_external_user_segments(&segments), Ok(()));
        assert!(in_external_user_segment(base, &segments));
        assert!(in_external_user_segment(base + 3 * page, &segments));
        assert!(!in_external_user_segment(base + 4 * page, &segments));
        assert_eq!(
            validate_external_user_segments(&[(base, USER_SPACE_END_EXCLUSIVE)]),
            Ok(())
        );
    }

    #[test]
    fn cloned_leaf_flags_drop_the_root_owned_user_leaf_tag() {
        let tagged = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | ROOT_OWNED_USER_LEAF;
        let cloned = without_root_owned_user_leaf_tag(tagged);
        assert!(!cloned.contains(ROOT_OWNED_USER_LEAF));
        assert_eq!(cloned, tagged.difference(ROOT_OWNED_USER_LEAF));
    }

    #[test]
    fn the_two_software_ownership_tags_are_distinct_available_bits() {
        assert_ne!(ROOT_OWNED_USER_LEAF, ROOT_OWNED_USER_TABLE);
        assert_ne!(ROOT_OWNED_USER_LEAF, COW_USER_LEAF);
        assert_ne!(ROOT_OWNED_USER_TABLE, COW_USER_LEAF);
        let hardware = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITE_THROUGH
            | PageTableFlags::NO_CACHE
            | PageTableFlags::HUGE_PAGE
            | PageTableFlags::GLOBAL
            | PageTableFlags::NO_EXECUTE;
        assert!(!hardware.intersects(ROOT_OWNED_USER_LEAF));
        assert!(!hardware.intersects(ROOT_OWNED_USER_TABLE));
        assert!(!hardware.intersects(COW_USER_LEAF));
    }

    #[test]
    fn a_published_table_entry_must_be_a_present_non_huge_user_table() {
        let table = 0x0000_0000_0020_1000_u64;
        let published = table | user_table_flags().bits();
        assert_eq!(
            classify_user_table_entry(published),
            Ok(PhysAddr::new(table))
        );
        assert_eq!(
            classify_user_table_entry(published | PageTableFlags::HUGE_PAGE.bits()),
            Err(AddressSpaceError::HugePageConflict)
        );
        let without_user_rights =
            table | (PageTableFlags::PRESENT | PageTableFlags::WRITABLE).bits();
        assert_eq!(
            classify_user_table_entry(without_user_rights),
            Err(AddressSpaceError::ProtectionViolation)
        );
        assert_eq!(
            classify_user_table_entry(published | ROOT_OWNED_USER_TABLE.bits()),
            Ok(PhysAddr::new(table))
        );
    }

    #[test]
    fn an_absent_level_skips_its_whole_span_not_one_table() {
        let aligned = VirtAddr::new(USER_SPACE_BASE);
        assert_eq!(pages_to_level_boundary(aligned, PD_SHIFT), 512);
        assert_eq!(pages_to_level_boundary(aligned, PDPT_SHIFT), 512 * 512);
        assert_eq!(
            pages_to_level_boundary(aligned, PML4_SHIFT),
            512 * 512 * 512
        );
    }

    #[test]
    fn a_partial_block_skips_only_to_its_own_boundary() {
        let offset = VirtAddr::new(USER_SPACE_BASE + PAGE_4KIB_U64);
        assert_eq!(pages_to_level_boundary(offset, PD_SHIFT), 511);
        assert_eq!(pages_to_level_boundary(offset, PDPT_SHIFT), 512 * 512 - 1);
    }

    #[test]
    fn pager_fault_range_end_preserves_page_exactness() {
        let start = VirtAddr::new(USER_SPACE_BASE + PAGE_4KIB_U64);
        assert_eq!(
            pager_fault_range_end(start, 3),
            Ok(USER_SPACE_BASE + 4 * PAGE_4KIB_U64)
        );
    }

    #[test]
    fn chunked_pt_walk_skips_absent_levels_and_splits_two_mib_chunks() {
        let start = VirtAddr::new(USER_SPACE_BASE + (511 * PAGE_4KIB_U64));
        let page_count = 1 + 512 + 3;
        let mut table_reads = 0usize;
        let mut chunks = Vec::new();
        for_each_user_pt_chunk_in_range(
            PhysAddr::new(0x1000),
            start,
            page_count,
            |parent, index| {
                table_reads += 1;
                if parent.as_u64() == 0x4000 && index == 1 {
                    return Ok(None);
                }
                Ok(Some(PhysAddr::new(
                    parent.as_u64() + PAGE_4KIB_U64 + (index as u64) * PAGE_4KIB_U64,
                )))
            },
            |pt_phys, chunk_virt, first_entry, entries_here| {
                chunks.push((
                    pt_phys.as_u64(),
                    chunk_virt.as_u64(),
                    first_entry,
                    entries_here,
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].1, start.as_u64());
        assert_eq!((chunks[0].2, chunks[0].3), (511, 1));
        assert_eq!(chunks[1].1, USER_SPACE_BASE + (1024 * PAGE_4KIB_U64));
        assert_eq!((chunks[1].2, chunks[1].3), (0, 3));
        assert_eq!(table_reads, 5);
    }
}
