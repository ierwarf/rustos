//! Intermediate user page-table entry helpers, fault-time directory
//! publication, and pinned table/leaf accessors.
//!
//! - **Owner:** `kernel-mm` owns intermediate user page-table topology and
//!   root-owned lazy-table descriptor pairing.
//! - **Boundary:** Normal-time callers hold the address-space mutation guard;
//!   exception-time callers hold a fault-install permit and only CAS absent
//!   entries from zero to present.
//! - **Lifecycle:** Zeroed frame supplied -> lazy-table descriptor claimed ->
//!   release CAS into absent entry -> descriptor published (or cancelled and
//!   returned to caller on CAS loss).
//! - **Concurrency:** Every software writer accesses intermediate entries via
//!   `AtomicU64::from_ptr` with Acquire/AcqRel ordering; absent-to-present
//!   transitions require no TLB shootdown.
//! - **Failure:** Huge-page conflicts, missing user/present rights, quota
//!   refusals, or invalid frames cancel any claim and leave the entry intact.
//! - **Forbidden:** No non-atomic mutable reference to shared directory slots,
//!   no freeing physical address zero, and no table publication before zeroing.
//! - **Evidence:** `PageTableMapTransaction`, `CowFrameLifecycle`, and
//!   `a_published_table_entry_must_be_a_present_non_huge_user_table`.

use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::structures::paging::page_table::PageTableEntry;

use super::{
    AddressSpaceError, ENTRIES_PER_TABLE, PAGE_4KIB_U64, PhysAddr, ROOT_OWNED_USER_TABLE,
    TABLE_ENTRY_ADDR_MASK, VirtAddr, huge, kernel_vm, p1_index, p2_index, p3_index, p4_index,
    user_table_flags, validate_user_page_range,
};

/// One page-table page that holds root-owned leaves, with the virtual address
/// of its first entry.
#[derive(Clone, Copy)]
pub(in crate::memory::address_space) struct LeafTablePage {
    pub(in crate::memory::address_space) base_virtual_address: u64,
    pub(in crate::memory::address_space) table_phys: PhysAddr,
    /// Set before installing the first owned leaf; used only during unwind.
    pub(in crate::memory::address_space) child_table: Option<PhysAddr>,
}

/// The virtual-address bit position each paging level indexes.
pub(super) const PML4_SHIFT: u32 = 39;
pub(super) const PDPT_SHIFT: u32 = 30;
pub(super) const PD_SHIFT: u32 = 21;

/// Calls `f` with the atomic representation of one intermediate user directory
/// entry.
#[inline]
pub(in crate::memory::address_space) fn with_user_table_entry_atomic<R>(
    parent_phys: PhysAddr,
    index: usize,
    f: impl FnOnce(&AtomicU64) -> R,
) -> R {
    assert!(index < ENTRIES_PER_TABLE);
    let base = kernel_vm::higher_half_addr(parent_phys.as_u64()) as *mut u64;
    // Derive the atomic view from the raw direct-map pointer without first
    // creating a shared non-atomic PageTableEntry reference to mutated storage.
    // SAFETY: caller pins live page-aligned table and in-range index; all
    // concurrent software writers and fault permits use atomic entry ops.
    let entry = unsafe { AtomicU64::from_ptr(base.add(index)) };
    f(entry)
}

/// Decides what an observed non-zero intermediate entry authorizes.
pub(in crate::memory::address_space) fn classify_user_table_entry(
    observed: u64,
) -> Result<PhysAddr, AddressSpaceError> {
    let flags = super::PageTableFlags::from_bits_truncate(observed);
    if flags.contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::HugePageConflict);
    }
    if !flags.contains(user_table_flags()) {
        return Err(AddressSpaceError::ProtectionViolation);
    }
    Ok(PhysAddr::new(observed & TABLE_ENTRY_ADDR_MASK))
}

/// Reads one intermediate user directory entry.
///
/// `Ok(None)` means the level is absent, which is the ordinary demand state
/// once tables are published at fault time rather than at reservation time.
pub(crate) fn read_user_table_entry(
    parent_phys: PhysAddr,
    index: usize,
) -> Result<Option<PhysAddr>, AddressSpaceError> {
    let observed = read_user_pt_entry_word(parent_phys, index);
    if observed == 0 {
        return Ok(None);
    }
    classify_user_table_entry(observed).map(Some)
}

#[inline]
pub(in crate::memory::address_space) fn read_user_pt_entry_word(
    parent_phys: PhysAddr,
    index: usize,
) -> u64 {
    with_user_table_entry_atomic(parent_phys, index, |entry| {
        // ORDERING: acquire observes the table or leaf backing published by
        // the entry's release CAS and the hardware A/D state of that word.
        entry.load(Ordering::Acquire)
    })
}

/// Publishes `table_phys` into an absent intermediate user directory entry.
///
/// `Ok((child, false))` means another installer won this entry first, so
/// `table_phys` was never published and must be returned to its supply.
pub(crate) fn publish_user_table_entry(
    parent_phys: PhysAddr,
    index: usize,
    table_phys: PhysAddr,
    flags: super::PageTableFlags,
) -> Result<(PhysAddr, bool), AddressSpaceError> {
    let desired = table_phys.as_u64() | flags.bits();
    with_user_table_entry_atomic(parent_phys, index, |entry| {
        // ORDERING: AcqRel releases the zeroed table before the entry naming it.
        match entry.compare_exchange(0, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok((table_phys, true)),
            Err(observed) => classify_user_table_entry(observed).map(|child| (child, false)),
        }
    })
}

/// Resolves one intermediate entry during the retirement walk, recording the
/// child frame when the entry says the fault path published it.
#[inline]
pub(super) fn tagged_child_of(
    entry: &PageTableEntry,
    on_table: &mut impl FnMut(u64),
) -> Result<Option<PhysAddr>, AddressSpaceError> {
    if entry.is_unused() {
        return Ok(None);
    }
    let flags = entry.flags();
    if flags.contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::HugePageConflict);
    }
    if !flags.contains(super::PageTableFlags::PRESENT) {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    if flags.contains(ROOT_OWNED_USER_TABLE) {
        on_table(entry.addr().as_u64());
    }
    Ok(Some(entry.addr()))
}

/// Pages remaining from `virt` to the next boundary of the level at `shift`.
pub(super) fn pages_to_level_boundary(virt: VirtAddr, shift: u32) -> usize {
    let span = 1_u64 << shift;
    let offset = virt.as_u64() & (span - 1);
    ((span - offset) / PAGE_4KIB_U64) as usize
}

/// Publishes every intermediate table the active root needs in order to hold a
/// leaf for `start`, and reports how many this caller published.
pub fn ensure_current_fault_tables_at(
    start: VirtAddr,
    supply: impl FnMut() -> Option<u64>,
    release: impl FnMut(u64),
) -> Result<usize, AddressSpaceError> {
    ensure_current_fault_levels_at(start, true, supply, release)
}

/// Prepare only PML4 -> PDPT -> PD so a huge installer can publish directly
/// into an absent PDE without first allocating an unnecessary hardware PT.
pub fn ensure_current_fault_directory_at(
    start: VirtAddr,
    supply: impl FnMut() -> Option<u64>,
    release: impl FnMut(u64),
) -> Result<usize, AddressSpaceError> {
    ensure_current_fault_levels_at(start, false, supply, release)
}

fn ensure_current_fault_levels_at(
    start: VirtAddr,
    include_leaf_table: bool,
    mut supply: impl FnMut() -> Option<u64>,
    mut release: impl FnMut(u64),
) -> Result<usize, AddressSpaceError> {
    validate_user_page_range(start, 1)?;
    let table_flags = user_table_flags() | ROOT_OWNED_USER_TABLE;
    let mut published = 0;
    let root_phys = kernel_vm::current_root_phys().as_u64();
    let mut parent = PhysAddr::new(root_phys);
    let indices = [p4_index(start), p3_index(start), p2_index(start)];
    for (level, &index) in indices[..if include_leaf_table { 3 } else { 2 }]
        .iter()
        .enumerate()
    {
        let child = match read_user_table_entry(parent, index) {
            Err(AddressSpaceError::HugePageConflict) if level == 2 => {
                huge::decode_huge_leaf(read_user_pt_entry_word(parent, index))?;
                return Ok(published);
            }
            result => result?,
        };
        parent = match child {
            Some(child) => child,
            None => {
                let Some(frame) = supply() else {
                    return Err(AddressSpaceError::OutOfFrames);
                };
                // A zero frame is not a frame, so there is nothing to give
                // back; handing it to a release path would free address zero.
                if frame == 0 {
                    return Err(AddressSpaceError::InvalidFrameOwnership);
                }
                if !frame.is_multiple_of(PAGE_4KIB_U64) {
                    release(frame);
                    return Err(AddressSpaceError::InvalidFrameOwnership);
                }
                match crate::memory::phys::claim_lazy_table_record(root_phys, frame) {
                    crate::memory::phys::TableClaim::Claimed => {}
                    crate::memory::phys::TableClaim::Quota => {
                        release(frame);
                        return Err(AddressSpaceError::OutOfFrames);
                    }
                    crate::memory::phys::TableClaim::Invalid => {
                        release(frame);
                        return Err(AddressSpaceError::InvalidFrameOwnership);
                    }
                }
                match publish_user_table_entry(parent, index, PhysAddr::new(frame), table_flags) {
                    Ok((child, true)) => {
                        crate::memory::phys::publish_lazy_table_record(root_phys, frame);
                        published += 1;
                        child
                    }
                    Ok((child, false)) => {
                        crate::memory::phys::cancel_lazy_table_record(root_phys, frame);
                        release(frame);
                        child
                    }
                    Err(error) => {
                        crate::memory::phys::cancel_lazy_table_record(root_phys, frame);
                        release(frame);
                        if error == AddressSpaceError::HugePageConflict && level == 2 {
                            huge::decode_huge_leaf(read_user_pt_entry_word(parent, index))?;
                            return Ok(published);
                        }
                        return Err(error);
                    }
                }
            }
        };
    }
    Ok(published)
}

/// Calls `f` with the atomic representation of an existing 4 KiB user leaf.
pub(in crate::memory::address_space) fn with_prepared_user_leaf_atomic<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&AtomicU64) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    with_prepared_user_leaf_table(pml4_phys, virt, |table| {
        // SAFETY: The permit pins the table and this index names one PTE.
        let leaves = unsafe { prepared_atomic_leaves(table, p1_index(virt), 1) };
        f(&leaves[0])
    })
}

/// Visit the whole live PT once per fork downgrade or unmap run.
pub(in crate::memory::address_space) fn with_prepared_user_atomic_table<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&[AtomicU64]) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    with_prepared_user_leaf_table(pml4_phys, virt, |table| {
        // SAFETY: the VMA hold and mutation authority pin the whole PT.
        f(unsafe { prepared_atomic_leaves(table, 0, ENTRIES_PER_TABLE) })
    })
}

/// # Safety
/// `table` is a live user PT pinned for the borrowed lifetime; `first..first + len`
/// is inside that table. Concurrent fault writers access those leaves atomically.
pub(in crate::memory::address_space) unsafe fn prepared_atomic_leaves<'a>(
    table: PhysAddr,
    first: usize,
    len: usize,
) -> &'a [AtomicU64] {
    debug_assert!(first + len <= ENTRIES_PER_TABLE);
    let base = kernel_vm::higher_half_addr(table.as_u64()) as *const AtomicU64;
    // SAFETY: The table is a page-aligned array of 8-byte PTEs, and the caller
    // pins its backing memory and guarantees the checked span.
    unsafe { core::slice::from_raw_parts(base.add(first), len) }
}

pub(in crate::memory::address_space) fn with_prepared_user_leaf_table<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(PhysAddr) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    // SAFETY: the current root is active on this CPU and the publication permit
    // excludes concurrent topology mutation for the target prepared leaf.
    let root = unsafe { kernel_vm::phys_to_table_ref(pml4_phys) };
    let pml4_entry = &root[p4_index(virt)];
    if pml4_entry.is_unused() || pml4_entry.flags().contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: the permit keeps each prepared parent stable until the CAS ends.
    let pdpt = unsafe { kernel_vm::phys_to_table_ref(pml4_entry.addr()) };
    let pdpt_entry = &pdpt[p3_index(virt)];
    if pdpt_entry.is_unused() || pdpt_entry.flags().contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: as above for the next prepared non-huge parent.
    let pd = unsafe { kernel_vm::phys_to_table_ref(pdpt_entry.addr()) };
    let pd_entry = &pd[p2_index(virt)];
    if pd_entry.is_unused() || pd_entry.flags().contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    f(pd_entry.addr())
}

/// Calls `f` with an existing 4 KiB user leaf entry.
pub(in crate::memory::address_space) fn with_prepared_user_leaf_mut<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&mut PageTableEntry) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    // SAFETY: the caller serializes this address space and supplied its exact
    // owned root. The hierarchy below is validated before each direct-map use.
    let root = unsafe { kernel_vm::phys_to_table_mut(pml4_phys) };
    let pml4_entry = &mut root[p4_index(virt)];
    if pml4_entry.is_unused() || pml4_entry.flags().contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: the present non-huge parent entry was installed by the same
    // address space and remains stable for this serialized PTE update.
    let pdpt = unsafe { kernel_vm::phys_to_table_mut(pml4_entry.addr()) };
    let pdpt_entry = &mut pdpt[p3_index(virt)];
    if pdpt_entry.is_unused() || pdpt_entry.flags().contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: as above, this present non-huge entry names an owned user table.
    let pd = unsafe { kernel_vm::phys_to_table_mut(pdpt_entry.addr()) };
    let pd_entry = &mut pd[p2_index(virt)];
    if pd_entry.is_unused() || pd_entry.flags().contains(super::PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: a prepared leaf requires this final present non-huge page table.
    let pt = unsafe { kernel_vm::phys_to_table_mut(pd_entry.addr()) };
    f(&mut pt[p1_index(virt)])
}
