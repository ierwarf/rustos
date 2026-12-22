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
use x86_64::structures::paging::page_table::PageTableEntry;

mod relocation;

/// Software-owned leaf bit for every address-space-owned data frame. It is an
/// x86 available-to-software PTE bit, never consumed by hardware translation
/// or protection.
pub(crate) const ROOT_OWNED_USER_LEAF: PageTableFlags = PageTableFlags::BIT_9;

/// Software-owned leaf bit for an exact read-only COW mapping. Bit 11 is the
/// remaining x86 available-to-software PTE bit; hardware never grants access
/// from it, so the VMA plus shared-frame ledger remain the authority.
pub(crate) const COW_USER_LEAF: PageTableFlags = PageTableFlags::BIT_11;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CowWriteResult {
    Replaced,
    PromotedInPlace,
    Retry,
    NotCow,
}

/// Strips the source root's ownership tag from flags copied out of a live leaf.
///
/// A clone claims a fresh exact descriptor before installing its copy. The
/// source tag is never inherited as frame authority.
pub(crate) fn without_root_owned_user_leaf_tag(flags: PageTableFlags) -> PageTableFlags {
    flags.difference(ROOT_OWNED_USER_LEAF | COW_USER_LEAF)
}

/// Software-owned directory bit for every dynamically published user table.
///
/// Both normal-time mappers and IRQ-off anonymous faults claim the same
/// root-owned table descriptor before their parent-entry CAS. This x86
/// available-to-software bit is the independent topology witness used to
/// reconcile that descriptor list at retirement; table and data frames occupy
/// mutually exclusive roles in the same physical descriptor catalog.
pub(crate) const ROOT_OWNED_USER_TABLE: PageTableFlags = PageTableFlags::BIT_10;

/// The physical-address field of a paging-structure entry.
const TABLE_ENTRY_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Calls `f` with the atomic representation of one intermediate user directory
/// entry.
///
/// Both installers reach a directory entry through this helper: the normal-time
/// mapping transaction under its mutation guard, and the exception-time path
/// under its fault-install permit.  They therefore contend on one atomic
/// location rather than on a plain store racing a CAS.
pub(super) fn with_user_table_entry_atomic<R>(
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
pub(super) fn classify_user_table_entry(observed: u64) -> Result<PhysAddr, AddressSpaceError> {
    let flags = PageTableFlags::from_bits_truncate(observed);
    if flags.contains(PageTableFlags::HUGE_PAGE) {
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

pub(super) fn read_user_pt_entry_word(parent_phys: PhysAddr, index: usize) -> u64 {
    with_user_table_entry_atomic(parent_phys, index, |entry| {
        // ORDERING: acquire observes the table or leaf backing published by
        // the entry's release CAS and the hardware A/D state of that word.
        entry.load(Ordering::Acquire)
    })
}

/// Publishes `table_phys` into an absent intermediate user directory entry.
///
/// A directory entry moves from not-present to present exactly like a leaf, so
/// no shootdown is owed: the hardware caches neither a TLB entry nor a
/// paging-structure-cache entry for an absent entry, and the release CAS
/// publishes the zeroed table before the entry that names it.
///
/// `Ok((child, false))` means another installer won this entry first, so
/// `table_phys` was never published and must be returned to its supply.
pub(crate) fn publish_user_table_entry(
    parent_phys: PhysAddr,
    index: usize,
    table_phys: PhysAddr,
    flags: PageTableFlags,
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
fn tagged_child_of(
    entry: &PageTableEntry,
    on_table: &mut impl FnMut(u64),
) -> Result<Option<PhysAddr>, AddressSpaceError> {
    if entry.is_unused() {
        return Ok(None);
    }
    let flags = entry.flags();
    if flags.contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::HugePageConflict);
    }
    // Nothing publishes an intermediate entry without `PRESENT`, and nothing
    // clears one to a non-zero value, so this state is corruption rather than
    // an ordinary demand state.
    if !flags.contains(PageTableFlags::PRESENT) {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    if flags.contains(ROOT_OWNED_USER_TABLE) {
        on_table(entry.addr().as_u64());
    }
    Ok(Some(entry.addr()))
}

/// One page-table page that holds root-owned leaves, with the virtual address
/// of its first entry.
#[derive(Clone, Copy)]
pub(super) struct LeafTablePage {
    pub(super) base_virtual_address: u64,
    pub(super) table_phys: PhysAddr,
    /// Set before installing the first owned leaf; used only during unwind.
    pub(super) child_table: Option<PhysAddr>,
}

/// The virtual-address bit position each paging level indexes.
const PML4_SHIFT: u32 = 39;
const PDPT_SHIFT: u32 = 30;
const PD_SHIFT: u32 = 21;

/// Pages remaining from `virt` to the next boundary of the level at `shift`.
///
/// This is what lets an absent level skip its whole span instead of one page
/// table at a time.
fn pages_to_level_boundary(virt: VirtAddr, shift: u32) -> usize {
    let span = 1_u64 << shift;
    let offset = virt.as_u64() & (span - 1);
    ((span - offset) / PAGE_4KIB_U64) as usize
}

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
    // A concurrent fault in the same VMA may have won the absent PDE with a
    // huge leaf after our preparation. It already covers this 4 KiB address;
    // our unpublished frame remains caller-owned just like a lost PTE CAS.
    if matches!(result, Err(AddressSpaceError::NotMapped))
        && huge::huge_leaf_at(root, start)?.is_some()
    {
        return Ok(false);
    }
    result
}

/// Lock-free, allocation-free installation of an already-resident cached private
/// file page (`FrameSourcePin`) as a read-only COW leaf under a held VMA
/// install permit. Returns `Ok(true)` if this CPU installed the leaf,
/// `Ok(false)` if another thread already installed a present leaf, or `Err`
/// when the caller should fall back to normal context (e.g. mapping-pool
/// growth or job quota limit).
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
    // A job's memory limit refuses here like a watermark denial: the caller
    // returns its unpublished frame and reports no frame. Fault-around stops at
    // the same place, so a run cannot overshoot the limit.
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

/// Resolves one exact present-write COW fault in the current address space.
///
/// `replacement` may be absent under memory pressure. It remains caller-owned on `PromotedInPlace`, `Retry`,
/// `NotCow`, or `Err`; only `Replaced` consumes it. A sole anonymous survivor
/// becomes writable without a redundant 4 KiB copy. Exception entry tries the
/// global TLB protocol once and restarts the instruction if another mutation
/// owns it.
pub fn resolve_current_cow_write_at(
    start: VirtAddr,
    replacement: Option<PhysAddr>,
    expected_kind: phys::CowFrameKind,
) -> Result<CowWriteResult, AddressSpaceError> {
    let root_phys = kernel_vm::current_root_phys().as_u64();
    let Some(mutation) =
        kernel_hal::api::arch::tlb::try_begin_address_space_mutation_from_exception(PhysAddr::new(
            root_phys,
        ))
    else {
        return Ok(CowWriteResult::Retry);
    };
    resolve_cow_write_under_mutation(root_phys, start, replacement, expected_kind, mutation)
}

/// Shared exact-root transaction for exception faults and retained copyout.
/// The caller holds logical VMA write authority and the matching root's TLB
/// guard. In particular, retained copyout must never derive its root from CR3.
fn resolve_cow_write_under_mutation(
    root_phys: u64,
    start: VirtAddr,
    replacement: Option<PhysAddr>,
    expected_kind: phys::CowFrameKind,
    mutation: kernel_hal::api::arch::tlb::AddressSpaceMutationGuard,
) -> Result<CowWriteResult, AddressSpaceError> {
    validate_user_page_range(start, 1)?;
    if replacement.is_some_and(|p| p.as_u64() == 0 || !p.as_u64().is_multiple_of(PAGE_4KIB_U64)) {
        return Err(AddressSpaceError::InvalidFrameOwnership);
    }
    with_prepared_user_leaf_atomic(PhysAddr::new(root_phys), start, |leaf| {
        resolve_pinned_cow_leaf(root_phys, start.as_u64(), leaf, replacement, expected_kind, mutation)
    })
}

/// One pinned PTE from the initial observation through the exact replacement.
fn resolve_pinned_cow_leaf(
    root_phys: u64,
    virtual_address: u64,
    leaf: &AtomicU64,
    replacement: Option<PhysAddr>,
    expected_kind: phys::CowFrameKind,
    mutation: kernel_hal::api::arch::tlb::AddressSpaceMutationGuard,
) -> Result<CowWriteResult, AddressSpaceError> {
    // ORDERING: acquire the complete leaf before claiming its exact descriptor.
    let observed = leaf.load(Ordering::Acquire);
    let observed_flags = PageTableFlags::from_bits_truncate(observed);
    if observed & TABLE_ENTRY_ADDR_MASK == 0
        || !observed_flags.contains(
            PageTableFlags::PRESENT
                | PageTableFlags::USER_ACCESSIBLE
                | ROOT_OWNED_USER_LEAF
                | COW_USER_LEAF,
        )
        || observed_flags.contains(PageTableFlags::WRITABLE)
    {
        return Ok(CowWriteResult::NotCow);
    }
    let old_frame_phys = observed & TABLE_ENTRY_ADDR_MASK;
    let Some(claim) = phys::try_claim_cow_mapping(root_phys, virtual_address, old_frame_phys)
    else {
        drop(mutation);
        return Ok(CowWriteResult::Retry);
    };
    // A private file or image-section VMA (`PrivateFileSection`) also holds
    // anonymous-fork aliases: fork shares a process's modified private copies
    // there exactly as it does in an anonymous VMA. The reverse never holds, so
    // an anonymous VMA still refuses a file-cache COW frame.
    let kind_matches = claim.kind() == expected_kind
        || (expected_kind == phys::CowFrameKind::PrivateFileSection
            && claim.kind() == phys::CowFrameKind::AnonymousFork);
    if !kind_matches {
        phys::cancel_cow_mapping(claim);
        drop(mutation);
        return Ok(CowWriteResult::NotCow);
    }

    if claim.can_promote_in_place() {
        if !publish_private_cow_leaf(leaf, observed, old_frame_phys) {
            phys::cancel_cow_mapping(claim);
            drop(mutation);
            return Ok(CowWriteResult::Retry);
        }
        let _flushed = mutation.flush_for_reclaim();
        phys::promote_cow_mapping_in_place(claim);
        return Ok(CowWriteResult::PromotedInPlace);
    }

    let Some(new_frame_phys) = replacement.map(|frame| frame.as_u64()) else {
        phys::cancel_cow_mapping(claim);
        // SAFETY: no PTE was modified; the shared descriptor claim is cancelled.
        unsafe { mutation.finish_without_flush() };
        return Err(AddressSpaceError::OutOfFrames);
    };
    if let Err(error) = data_claim_result(phys::claim_cow_replacement(&claim, new_frame_phys)) {
        phys::cancel_cow_mapping(claim);
        drop(mutation);
        return Err(error);
    }
    // SAFETY: both identities name descriptor-admitted, direct-mapped 4 KiB
    // frames. The destination is unpublished and the shared source is locked
    // against mapping removal while all of its PTEs remain read-only.
    unsafe {
        ptr::copy_nonoverlapping(
            higher_half_ptr(PhysAddr::new(old_frame_phys)),
            higher_half_ptr(PhysAddr::new(new_frame_phys)),
            PAGE_4KIB,
        );
    }

    if !publish_private_cow_leaf(leaf, observed, new_frame_phys) {
        phys::cancel_cow_mapping(claim);
        phys::cancel_cow_replacement(&claim, new_frame_phys);
        drop(mutation);
        return Ok(CowWriteResult::Retry);
    }

    phys::publish_data_leaf(root_phys, virtual_address, new_frame_phys);
    let _flushed = mutation.flush_for_reclaim();
    if phys::commit_cow_mapping(claim) == phys::DataLeafRelease::FrameReusable {
        phys::free_frame(PhysAddr::new(old_frame_phys));
    }
    Ok(CowWriteResult::Replaced)
}

/// Publish only against the exact validated leaf. Hardware A/D updates can
/// race the copy; preserve them, but never inherit a new frame or permission.
fn publish_private_cow_leaf(leaf: &AtomicU64, observed: u64, frame: u64) -> bool {
    const AD: u64 = PageTableFlags::ACCESSED.bits() | PageTableFlags::DIRTY.bits();
    let mut current = observed;
    loop {
        let desired = (current & !(TABLE_ENTRY_ADDR_MASK | COW_USER_LEAF.bits()))
            | frame | PageTableFlags::WRITABLE.bits();
        // ORDERING: release publishes the complete copy or promotion; acquire
        // refreshes A/D and rejects any other change before a retry.
        match leaf.compare_exchange_weak(current, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) if (next ^ observed) & !AD == 0 => current = next,
            Err(_) => return false,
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

/// Atomically clears a one-shot `GUARD_USER_LEAF` on `start` in the current
/// address space and restores `restored_flags` (preserving `COW_USER_LEAF` and
/// `ROOT_OWNED_USER_LEAF`).
///
/// Returns `Ok(Some(true))` if cleared, `Ok(Some(false))` if the page is not a
/// present guard leaf, or `Ok(None)` if the exception should retry.
pub fn try_clear_current_guard_leaf_at(
    start: VirtAddr,
    restored_flags: PageTableFlags,
    policy: ExecMemoryPolicy,
) -> Result<Option<bool>, AddressSpaceError> {
    validate_user_page_range(start, 1)?;
    let normalized = normalize_user_page_flags_with_policy(
        restored_flags.difference(GUARD_USER_LEAF | USER_INACCESSIBLE_LEAF),
        policy,
    )?;
    let root_phys = kernel_vm::current_root_phys();
    let Some(mutation) =
        kernel_hal::api::arch::tlb::try_begin_address_space_mutation_from_exception(root_phys)
    else {
        return Ok(None);
    };
    let cleared = with_prepared_user_leaf_atomic(root_phys, start, |leaf| {
        // ORDERING: acquire validates that the leaf still carries the guard
        // before it is cleared.
        let mut current = leaf.load(Ordering::Acquire);
        loop {
            let flags = PageTableFlags::from_bits_truncate(current);
            if current & TABLE_ENTRY_ADDR_MASK == 0
                || !flags.contains(PageTableFlags::PRESENT | GUARD_USER_LEAF)
            {
                return Ok(false);
            }
            let updated_flags = protect_4k_leaf_flags(flags, normalized);
            let desired = (current & TABLE_ENTRY_ADDR_MASK) | updated_flags.bits();
            // ORDERING: success releases the restored flags through the same
            // leaf; failure acquires the competing leaf mutation. The caller
            // flushes under the held address-space mutation.
            match leaf.compare_exchange_weak(current, desired, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(true),
                Err(next) => current = next,
            }
        }
    });
    match cleared {
        Ok(true) => {
            let _flushed = mutation.flush_for_reclaim();
            Ok(Some(true))
        }
        Ok(false) => {
            drop(mutation);
            Ok(Some(false))
        }
        Err(AddressSpaceError::NotMapped) => {
            drop(mutation);
            Ok(Some(false))
        }
        Err(err) => {
            drop(mutation);
            Err(err)
        }
    }
}

/// Publishes every intermediate table the active root needs in order to hold a
/// leaf for `start`, and reports how many this caller published.
///
/// # Exception-path contract
///
/// This runs at exception entry with interrupts disabled, no address-space
/// lock, and no TLB protocol.  Its only mutations are release CAS publications
/// of absent directory entries, and a not-present-to-present directory
/// transition owes no shootdown for the same reason a leaf does not: the
/// hardware caches neither a translation nor a paging-structure entry for an
/// absent entry, so no stale state can survive the publication.
///
/// `supply` must yield a **zeroed** 4 KiB frame; a table is published only
/// after its contents are, so a CPU that observes the entry observes an empty
/// table.  `release` takes back any frame that lost its CAS, which was never
/// reachable from any root.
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
    for (level, &index) in indices[..if include_leaf_table { 3 } else { 2 }].iter().enumerate() {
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

impl ProcessAddressSpace {
    /// Splits a resident COW page in this retained address space, not the
    /// executor's current CR3. The process owner must hold its state lock and
    /// prove committed private VMA write permission before calling this.
    /// Normal-context contention releases the TLB guard between attempts;
    /// the existing exception entry remains strictly try-only.
    pub fn resolve_cow_write_for_copyout(
        &self,
        start: VirtAddr,
        kind: phys::CowFrameKind,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, 1)?;
        let frame = phys::alloc_frame_user();
        let mut deadline = kernel_hal::api::arch::clock::SpinDeadline::start();
        loop {
            let mutation = kernel_hal::api::arch::tlb::begin_address_space_mutation(PhysAddr::new(
                self.pml4_frame_phys,
            ));
            let result = resolve_cow_write_under_mutation(
                self.pml4_frame_phys,
                start,
                frame,
                kind,
                mutation,
            );
            match result {
                Ok(CowWriteResult::Replaced) => return Ok(()),
                Ok(CowWriteResult::Retry) => {
                    // No mutation guard or shared-frame claim survives here.
                    // A lost descriptor owner is an invariant failure, not
                    // user EFAULT or an unbounded wait under the MM lock.
                    assert!(
                        deadline.elapsed_nanos() < 1_000_000_000,
                        "COW copyout descriptor stalled: root={:#x} va={:#x}",
                        self.pml4_frame_phys,
                        start.as_u64()
                    );
                    core::hint::spin_loop();
                }
                result => {
                    if let Some(frame) = frame { phys::free_frame(frame); }
                    return match result {
                        Ok(CowWriteResult::PromotedInPlace | CowWriteResult::NotCow) => Ok(()),
                        Err(error) => Err(error),
                        _ => unreachable!(),
                    };
                }
            }
        }
    }

    pub(super) fn map_shared_cow_leaf_without_mutation(
        &mut self,
        start: VirtAddr,
        frame_phys: u64,
        flags: PageTableFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, 1)?;
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_4KIB_U64) {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        let page_flags = self.normalize_owned_user_page_flags(flags)?
            .difference(PageTableFlags::WRITABLE)
            .union(ROOT_OWNED_USER_LEAF | COW_USER_LEAF);
        self.map_user_page(start, PhysAddr::new(frame_phys), page_flags)
    }

    /// The typed source borrow retains descriptor custody through publication;
    /// afterwards the exact leaf independently retains its frame.
    pub fn map_cached_private_file_cow_at(
        &mut self,
        start: VirtAddr,
        flags: PageTableFlags,
        source: &crate::memory::frame_source::FrameSourcePin,
    ) -> Result<(), AddressSpaceError> {
        use crate::memory::frame_capability::{FRAME_RIGHT_EXECUTE, FRAME_RIGHT_READ};
        let flags = normalize_user_page_flags(flags)?;
        // Private write permission never authorizes writing the source. The
        // initial PTE stays read-only/COW; a later write allocates an owned page.
        let mut needed = FRAME_RIGHT_READ;
        if !flags.contains(PageTableFlags::NO_EXECUTE) {
            needed |= FRAME_RIGHT_EXECUTE;
        }
        if !source.permits(needed) {
            return Err(AddressSpaceError::ProtectionViolation);
        }
        self.map_private_file_cow_alias_at(
            start,
            0,
            0,
            source.frame_phys(),
            flags,
            source.backing_identity(),
        )
    }

    pub fn map_cached_private_file_cow_batch_at(
        &mut self,
        start: VirtAddr,
        flags: PageTableFlags,
        sources: &[crate::memory::frame_source::FrameSourcePin],
    ) -> Result<(), AddressSpaceError> {
        use crate::memory::frame_capability::{FRAME_RIGHT_EXECUTE, FRAME_RIGHT_READ};
        if sources.is_empty() {
            return Err(AddressSpaceError::ZeroSizedAllocation);
        }
        let flags = normalize_user_page_flags(flags)?;
        let mut needed = FRAME_RIGHT_READ;
        if !flags.contains(PageTableFlags::NO_EXECUTE) {
            needed |= FRAME_RIGHT_EXECUTE;
        }
        for source in sources {
            if !source.permits(needed) {
                return Err(AddressSpaceError::ProtectionViolation);
            }
        }
        validate_user_page_range(start, sources.len())?;
        if !self.user_range_is_unmapped(start, sources.len())? {
            return Err(AddressSpaceError::AlreadyMapped);
        }
        let root = self.root_phys();
        let root_phys = root.as_u64();
        if !phys::root_admits(root_phys, sources.len() as u64) {
            return Err(AddressSpaceError::OutOfFrames);
        }
        let mutation = begin_address_space_mutation(root);
        let mut installed = 0_usize;
        for (index, source) in sources.iter().enumerate() {
            let va = page_addr(start, index)?;
            let frame_phys = source.frame_phys();
            let ticket = match phys::prepare_shared_alias(
                0,
                0,
                root_phys,
                va.as_u64(),
                frame_phys,
                phys::CowFrameKind::PrivateFileSection,
                source.backing_identity(),
            ) {
                Some(ticket) => ticket,
                None => {
                    drop(mutation);
                    if installed > 0 {
                        let _ = self.unmap_present_user_pages_at(start, installed);
                    }
                    return Err(AddressSpaceError::InvalidFrameOwnership);
                }
            };
            let mapped = (|| {
                let pdpt_phys = ensure_next_table(root_phys, root, p4_index(va))?;
                let pd_phys = ensure_next_table(root_phys, pdpt_phys, p3_index(va))?;
                ensure_next_table(root_phys, pd_phys, p2_index(va))?;
                self.map_shared_cow_leaf_without_mutation(va, frame_phys, flags)
            })();
            if let Err(error) = mapped {
                phys::cancel_shared_alias(ticket);
                drop(mutation);
                if installed > 0 {
                    let _ = self.unmap_present_user_pages_at(start, installed);
                }
                return Err(error);
            }
            phys::publish_shared_alias(ticket);
            installed += 1;
        }
        drop(mutation);
        Ok(())
    }

    /// Adds another exact private-file/section mapping of a shared cache frame.
    pub fn map_private_file_cow_alias_at(
        &mut self,
        start: VirtAddr,
        owner_root: u64,
        owner_va: u64,
        frame_phys: u64,
        flags: PageTableFlags,
        backing_identity: u64,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, 1)?;
        let root = self.root_phys();
        let root_phys = root.as_u64();
        let virtual_address = start.as_u64();
        if !phys::root_admits(root_phys, 1) {
            return Err(AddressSpaceError::OutOfFrames);
        }
        let mutation = begin_address_space_mutation(root);
        let Some(ticket) = phys::prepare_shared_alias(
            owner_root,
            owner_va,
            root_phys,
            virtual_address,
            frame_phys,
            phys::CowFrameKind::PrivateFileSection,
            backing_identity,
        ) else {
            drop(mutation);
            return Err(AddressSpaceError::InvalidFrameOwnership);
        };
        let installed = (|| {
            let pdpt_phys = ensure_next_table(root_phys, root, p4_index(start))?;
            let pd_phys = ensure_next_table(root_phys, pdpt_phys, p3_index(start))?;
            ensure_next_table(root_phys, pd_phys, p2_index(start))?;
            self.map_shared_cow_leaf_without_mutation(start, frame_phys, flags)
        })();
        if let Err(error) = installed {
            phys::cancel_shared_alias(ticket);
            drop(mutation);
            return Err(error);
        }
        phys::publish_shared_alias(ticket);
        drop(mutation);
        Ok(())
    }

    /// Highest mapped user-leaf end, derived from the page-table topology.
    ///
    /// This is not a second reservation ledger. Bootstrap uses it only to seed
    /// its cursor before the process has a published VMA set.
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
                        | ((p3 as u64) << 30) | ((p2 as u64) << 21);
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
    ///
    /// This replaces reservation-time page-table preparation. An absent level
    /// means nothing in the span it would cover is mapped, so the scan skips
    /// that whole span: a reservation nobody has touched costs one directory
    /// read rather than one read per page, and costs no frames at all.
    ///
    /// The check is bounded by what is *resident*, not by what is reserved,
    /// which is the property reservation-time preparation could not have.
    pub fn user_range_is_unmapped(
        &self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<bool, AddressSpaceError> {
        self.first_mapped_user_page(start, page_count).map(|page| page.is_none())
    }

    /// Installs one pre-zeroed pager frame at `start`, which must lie inside
    /// `extent`: the VMA span the caller validated the fault against. The
    /// extent is part of the signature so a run length computed by a caller can
    /// never place a leaf in a guard page or hole past that VMA.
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
            unsafe { mutation.finish_without_flush(); }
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
            unsafe { mutation.finish_without_flush(); }
            return Err(error);
        }
        let installed = with_prepared_user_leaf_mut(root, start, |entry| {
            if !entry.is_unused() {
                return Err(AddressSpaceError::AlreadyMapped);
            }
            entry.set_addr(PhysAddr::new(frame_phys), page_flags);
            Ok(())
        });
        if let Err(error) = installed {
            phys::cancel_data_leaf(root_phys, virtual_address, frame_phys);
            // SAFETY: no leaf was changed and new directories are additive.
            unsafe { mutation.finish_without_flush(); }
            return Err(error);
        }

        phys::publish_data_leaf(root_phys, virtual_address, frame_phys);
        // SAFETY: this path only publishes absent directories and one absent
        // data PTE. It never replaces or releases an old translation.
        unsafe { mutation.finish_without_flush(); }
        Ok(())
    }

    /// Updates protection on the present subset of a prepared pager range.
    ///
    /// Missing leaves are the normal demand state and retain no PTE rights;
    /// every present leaf must still have exact pager-ledger ownership before
    /// any mutation is published.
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
                protect_leaf_chunk(pt_phys, first_entry, entries_here, page_flags, LeafCoverage::PresentOwned)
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
    /// holes are tolerated. See [`Self::unmap_present_user_pages_with_external_at`].
    pub fn unmap_present_user_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<usize, AddressSpaceError> {
        self.unmap_present_user_pages_with_external_at(start, page_count, &[])
    }

    /// Revokes present 4 KiB user leaves, treating absent pages as holes.
    ///
    /// `external_segments` are aligned, nonempty half-open user VA intervals;
    /// they may overlap, be unordered, or extend beyond the requested range.
    /// Every present external leaf must be untagged and have no exact owned
    /// descriptor; every other present leaf needs both witnesses of ownership.
    /// Geometry, all leaves, and reclaim capacity are checked before mutation.
    /// Owned descriptors are released only after the normal TLB reclaim barrier;
    /// external backing is never released here. The caller must serialize VMA/
    /// PTE writers and retain external backing leases through this call.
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
        let leaves = scan_present_user_leaves_inner(
            self.root_phys(),
            start.as_u64(),
            range_end,
            page_count,
            &direct_huge,
            read_user_table_entry,
            read_user_leaf_entry,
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
    ///
    /// Callers serialize VMA/PTE writers for this root (process state lock and
    /// the VMA writer withdrawal) exactly as for unmap. Preflight proves, before
    /// any PTE changes, that the ranges are disjoint, the destination is vacant
    /// and not immutable image metadata, and that **every** present source leaf
    /// is address-space owned (PTE tag plus exact `(root, va, frame)` claim);
    /// borrowed or external backing is refused, never moved. Destination tables
    /// are built before the first leaf moves, so the per-leaf step cannot run
    /// out of memory.
    ///
    /// Per leaf, under one address-space mutation: clear the old PTE, re-key the
    /// descriptor, install the new PTE with the identical flags. A store racing
    /// from another CPU through a not-yet-shot-down translation lands in the very
    /// frame that is now the new mapping, so no store is lost; the shootdown
    /// completes before this returns. A failure rolls the moved prefix back.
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
            // Nothing was withdrawn, so a shootdown cannot protect reclaim.
            return Ok(0);
        }
        let root = self.root_phys();
        let mutation = begin_address_space_mutation(root);
        // Withdrawal stops at the first stale leaf. Reclaim the successful
        // prefix only, after the shootdown ACK and before returning its error.
        let mut removed = 0usize;
        let result = (|| {
            for group in
                leaves.chunk_by(|a, b| a.virtual_address >> PD_SHIFT == b.virtual_address >> PD_SHIFT)
            {
                with_prepared_user_atomic_table(root, VirtAddr::new(group[0].virtual_address), |table| {
                    for leaf in group {
                        let entry = &table[p1_index(VirtAddr::new(leaf.virtual_address))];
                        let owned = !in_external_user_segment(leaf.virtual_address, external_segments);
                        withdraw_exact_user_leaf(entry, leaf.physical_address, owned)?;
                        removed += 1;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })();
        // Only clear full 2 MiB huge PDEs once all 4 KiB withdrawals succeeded
        // so a stale 4 KiB leaf never leaves huge blocks partially unmapped.
        let mut cleared_huge = 0usize;
        if result.is_ok() {
            for plan in direct_huge {
                self.clear_planned_huge_pde(plan);
                cleared_huge += 1;
            }
        }
        // Drop the mutation guard immediately after shootdown ACK completes.
        // Every withdrawn leaf/huge PDE has been atomically cleared and flushed
        // on all active CPUs/PCIDs holding `root`. The caller holds `&mut self`
        // (process state lock + VMA writer authority), excluding fork, munmap,
        // mprotect, mremap, and retirement. Any concurrent fault on a cleared VA
        // allocates a distinct frame (ours remain marked used in PHYS_POOL until
        // freed below), and peer-root COW transitions serialize on `frame.role`
        // CAS independently of `SPACE_LOCKS`. Dropping here avoids holding
        // `IF=0`, a shared `GATE` slot, and `SPACE_LOCKS[stripe(root)]` across
        // descriptor release and central allocator locking.
        let flushed_mutation = mutation.flush_for_reclaim();
        drop(flushed_mutation);

        // Coalesce descriptor releases across the entire unmap so root
        // `data_leaf_count` and `charge::uncharge` execute once, strictly
        // before any withdrawn frame returns to `PHYS_POOL`.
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

        // Free reusable 4 KiB frames in bounded bulk batches (>= cache_high) so
        // they go straight to the central allocator with far fewer lock holds.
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

    /// Lists every leaf-bearing page-table page that holds a root-owned leaf.
    ///
    /// Fork duplication walks the parent one 512-entry page at a time from this
    /// list instead of re-translating every virtual address. The scan applies
    /// the post-demotion validity rules (the fork caller first splits every
    /// huge leaf; a remaining huge directory or non-present owned leaf is a
    /// violation), but records
    /// only the page, so its allocation is proportional to the number of
    /// page-table pages rather than to the number of resident leaves.
    pub(super) fn owned_leaf_table_pages(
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
        // SAFETY: the caller holds this address space's fork/mutation authority,
        // so the hierarchy is stable and its tables outlive this `&self`.
        let pdpt = unsafe { kernel_vm::phys_to_table_ref(pdpt_phys) };
        for p3 in 0..ENTRIES_PER_TABLE {
            let Some(pd_phys) = tagged_child_of(&pdpt[p3], &mut ignore)? else {
                continue;
            };
            // SAFETY: as above for the next present non-huge table.
            let pd = unsafe { kernel_vm::phys_to_table_ref(pd_phys) };
            for p2 in 0..ENTRIES_PER_TABLE {
                let Some(pt_phys) = tagged_child_of(&pd[p2], &mut ignore)? else {
                    continue;
                };
                // SAFETY: as above for the leaf-bearing table.
                let pt = unsafe {
                    core::slice::from_raw_parts(
                        kernel_vm::higher_half_addr(pt_phys.as_u64()) as *const u64,
                        ENTRIES_PER_TABLE,
                    )
                };
                const OWNED_BIT: u64 = ROOT_OWNED_USER_LEAF.bits();
                const PRESENT_BIT: u64 = PageTableFlags::PRESENT.bits();
                let mut has_owned_leaf = false;
                for &raw in pt {
                    if raw == 0 || raw & OWNED_BIT == 0 {
                        continue;
                    }
                    if raw & PRESENT_BIT == 0 {
                        return Err(AddressSpaceError::InvalidFrameOwnership);
                    }
                    has_owned_leaf = true;
                }
                if !has_owned_leaf {
                    continue;
                }
                pages
                    .try_reserve(1)
                    .map_err(|_| AddressSpaceError::ForkMetadataAllocation)?;
                pages.push(LeafTablePage {
                    base_virtual_address: ((USER_PML4_INDEX as u64) << PML4_SHIFT)
                        | ((p3 as u64) << PDPT_SHIFT)
                        | ((p2 as u64) << PD_SHIFT),
                    table_phys: pt_phys,
                    child_table: None,
                });
            }
        }
        Ok(pages)
    }

    /// Visits every frame whose page-table tag must agree with a descriptor.
    ///
    /// Every owned leaf carries `ROOT_OWNED_USER_LEAF`. Every dynamically created
    /// user table carries `ROOT_OWNED_USER_TABLE`, regardless of whether a
    /// normal mapper or a fault published it. This normal-context walk is how
    /// retirement reconciles PTE evidence with the physical descriptor catalog.
    ///
    /// A 2 MiB anonymous leaf contributes its deposited table and every 4 KiB
    /// data claim. Other huge leaves and non-present directory entries remain
    /// structural violations, never speculative sources of reclaim authority.
    ///
    /// Nothing is collected, so a caller can settle each one as it is found.
    ///
    /// Retirement uses this to avoid a heap allocation proportional to the
    /// address space at the moment the system is most likely to be short of
    /// memory. A table is reported before the entries beneath it.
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
        // while the address space is provably inactive on every CPU.  VMA
        // writers serialize destructive changes externally.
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
                        | ((p3 as u64) << 30) | ((p2 as u64) << 21);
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

    /// Converts every shared `COW_USER_LEAF` and immutable page in `[start, start + page_count * 4096)`
    /// into an exclusively root-owned writable frame so later permission upgrades can proceed without
    /// modifying shared backing frames.
    pub fn privatize_cow_range_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, page_count)?;
        self.demote_user_huge_pages(start, page_count)?;
        self.privatize_immutable_pages(start, page_count)?;
        let root = self.root_phys();
        for index in 0..page_count {
            let va = page_addr(start, index)?;
            let Some((_, flags)) = self.translate_user_with_flags(va) else {
                continue;
            };
            if !flags.contains(COW_USER_LEAF) {
                continue;
            }
            loop {
                let replacement = phys::alloc_frame_user();
                let mutation = begin_address_space_mutation(root);
                match resolve_cow_write_under_mutation(
                    root.as_u64(),
                    va,
                    replacement,
                    phys::CowFrameKind::PrivateFileSection,
                    mutation,
                ) {
                    Ok(CowWriteResult::Replaced) => break,
                    other => {
                        if let Some(frame) = replacement { phys::free_frame(frame); }
                        if other? != CowWriteResult::Retry { break; }
                    }
                }
            }
        }
        Ok(())
    }

    /// Scans present root-owned 4 KiB user PTEs in `[start, start + page_count * 4096)`
    /// for hardware `DIRTY`, demoting any 2 MiB huge leaves first so write-watch
    /// tracking stays 4 KiB-exact. When `reset` is true, atomically clears `DIRTY`
    /// on each reported (or matched, when `out` is `None`) leaf and flushes the
    /// address space once via `flush_for_reclaim()`.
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
                                    // ORDERING: the success and failure orderings
                                    // are the ones documented above.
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

fn validate_external_user_segments(segments: &[(u64, u64)]) -> Result<(), AddressSpaceError> {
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

fn in_external_user_segment(virtual_address: u64, segments: &[(u64, u64)]) -> bool {
    segments
        .iter()
        .any(|&(start, end)| start <= virtual_address && virtual_address < end)
}

fn validate_user_unmap_leaf(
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
/// Atomic withdrawal preserves hardware A/D races, and a stale preflight
/// cannot remove a different mapping or add it to the reclaim prefix.
fn withdraw_exact_user_leaf(
    entry: &AtomicU64,
    frame: u64,
    owned: bool,
) -> Result<(), AddressSpaceError> {
    // ORDERING: AcqRel publishes withdrawal to peer software PTE readers.
    // Failure acquires the concurrently published PTE; each retry checks its
    // frame and role again. Reclaim still waits for the caller's shootdown ACK.
    entry.fetch_update(Ordering::AcqRel, Ordering::Acquire, |live| {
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

fn scan_present_user_leaves_in_range(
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
    mut read_table: impl FnMut(PhysAddr, usize) -> Result<Option<PhysAddr>, AddressSpaceError>,
    mut read_leaf: impl FnMut(PhysAddr, usize) -> PageTableEntry,
    mut validate_leaf: impl FnMut(PagerFaultLeaf, PageTableFlags) -> Result<(), AddressSpaceError>,
) -> Result<Vec<PagerFaultLeaf>, AddressSpaceError> {
    // Storage grows with the leaves actually present, never with the requested
    // span: a sparse multi-terabyte reservation is a legal `munmap` operand and
    // would otherwise demand `page_count * 16` bytes of kernel heap up front.
    let mut leaves = Vec::new();
    let Some(pdpt_phys) = read_table(root_phys, USER_PML4_INDEX)? else {
        return Ok(leaves);
    };
    // A large sparse reservation used to perform two complete four-level
    // translations per absent page. Cache the two directory decisions that
    // change only at 1-GiB and 2-MiB boundaries, then walk each present PT
    // directly. The caller serializes VMA/PTE mutation for this root.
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
            // An absent page directory answers for its whole 1 GiB span.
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
            // An absent page table answers for its whole 2 MiB span.
            virtual_address = next_level_boundary(virtual_address, PD_SHIFT)?;
            continue;
        };
        let pt_end = next_level_boundary(virtual_address, PD_SHIFT)?.min(end);
        let mut leaf_va = virtual_address;
        let mut p1 = p1_index(virt);
        while leaf_va < pt_end {
            let entry = read_leaf(pt_phys, p1);
            if !entry.is_unused() {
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
            }
            p1 += 1;
            leaf_va = leaf_va
                .checked_add(PAGE_4KIB_U64)
                .ok_or(AddressSpaceError::AddressOverflow)?;
        }
        virtual_address = pt_end;
    }
    Ok(leaves)
}

/// Walks each 2 MiB PT chunk inside `[start, start + page_count * 4 KiB)`,
/// skipping absent upper paging levels in O(1) per absent span.
fn for_each_user_pt_chunk_in_range(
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

fn pager_fault_range_end(start: VirtAddr, page_count: usize) -> Result<u64, AddressSpaceError> {
    let span = (page_count as u64)
        .checked_mul(PAGE_4KIB_U64)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    start
        .as_u64()
        .checked_add(span)
        .ok_or(AddressSpaceError::AddressOverflow)
}

pub const ANON_FOLIO_BYTES: u64 = phys::ANON_FOLIO_PAGES as u64 * PAGE_4KIB_U64;

/// Attempts one aligned 64 KiB anonymous folio with ordinary 4 KiB PTEs.
/// The caller holds the exact VMA install permit and has prepared the table.
/// `Some` means the demand page was installed; the value counts extra pages.
/// Every unpublished frame is freed, including on a competing PTE install.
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

/// Calls `f` with the atomic representation of an existing 4 KiB user leaf.
///
/// A publication permit or the normal VMA and address-space write authority
/// pins the prepared topology. The callback publishes an absent leaf or
/// withdraws an exact live one with an atomic operation.
pub(super) fn with_prepared_user_leaf_atomic<R>(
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum LeafCoverage {
    AllMapped,
    PresentOwned,
}

/// The normal address-space write and mutation guards pin this mapped PT span.
pub(super) fn protect_mapped_leaf_chunk(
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
    for entry in unsafe { prepared_atomic_leaves(table, first, len) } {
        update_leaf_protection(entry, requested, coverage)?;
    }
    Ok(())
}

/// Change access without dropping backing, ownership or hardware A/D.
/// Callers hold both MM writer and TLB mutation ownership, so while the PTE
/// is present the sole concurrent changes possible here are A/D setting.
fn update_leaf_protection(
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
        // A one-bit write-access transition is a masked RMW, not a full
        // store. Hardware A/D bits survive any interleaving, including when
        // both are already set. Changing any other permission still uses the
        // exact full-word CAS below to publish all rights together.
        if desired ^ current == PageTableFlags::WRITABLE.bits() {
            // ORDERING: release publishes the protection change and acquire
            // observes the PTE word used by the masked RMW.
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

/// Visit the whole live PT once per fork downgrade or unmap run. The caller keeps the
/// same VMA and address-space mutation authority as the individual PTE helper.
pub(super) fn with_prepared_user_atomic_table<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&[AtomicU64]) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    with_prepared_user_leaf_table(pml4_phys, virt, |table| {
        // SAFETY: the VMA hold and mutation authority pin the whole PT.
        f(unsafe { prepared_atomic_leaves(table, 0, ENTRIES_PER_TABLE) })
    })
}

/// Change only fork's writable/COW bits on the same exact present owned leaf.
/// A rollback refuses a different mode or frame instead of overwriting it.
/// Return the original mode from the successful compare-exchange.
pub(super) fn update_fork_leaf_mode(
    entry: &AtomicU64,
    frame: u64,
    restore: PageTableFlags,
    rollback: bool,
) -> Result<PageTableFlags, AddressSpaceError> {
    const MODE: u64 = PageTableFlags::WRITABLE.bits() | COW_USER_LEAF.bits();
    // ORDERING: AcqRel publishes only the permission change. A failed CAS
    // acquires and revalidates the live PTE, including any new hardware A/D.
    let old = entry.fetch_update(Ordering::AcqRel, Ordering::Acquire, |raw| {
        let flags = PageTableFlags::from_bits_truncate(raw);
        if raw & TABLE_ENTRY_ADDR_MASK != frame
            || !flags.contains(PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF)
            || rollback && raw & MODE != COW_USER_LEAF.bits()
        {
            return None;
        }
        let replacement = if rollback { restore.bits() & MODE } else { COW_USER_LEAF.bits() };
        Some((raw & !MODE) | replacement)
    });
    old.map(|raw| PageTableFlags::from_bits_truncate(raw & MODE))
        .map_err(|raw| if raw & PageTableFlags::PRESENT.bits() == 0 {
            AddressSpaceError::NotMapped
        } else {
            AddressSpaceError::InvalidFrameOwnership
        })
}

/// # Safety
/// `table` is a live user PT pinned for the borrowed lifetime; `first..first + len`
/// is inside that table. Concurrent fault writers access those leaves atomically.
pub(super) unsafe fn prepared_atomic_leaves<'a>(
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

pub(super) fn with_prepared_user_leaf_table<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(PhysAddr) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    // SAFETY: the current root is active on this CPU and the publication permit
    // excludes concurrent topology mutation for the target prepared leaf.
    let root = unsafe { kernel_vm::phys_to_table_ref(pml4_phys) };
    let pml4_entry = &root[p4_index(virt)];
    if pml4_entry.is_unused() || pml4_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: the permit keeps each prepared parent stable until the CAS ends.
    let pdpt = unsafe { kernel_vm::phys_to_table_ref(pml4_entry.addr()) };
    let pdpt_entry = &pdpt[p3_index(virt)];
    if pdpt_entry.is_unused() || pdpt_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: as above for the next prepared non-huge parent.
    let pd = unsafe { kernel_vm::phys_to_table_ref(pdpt_entry.addr()) };
    let pd_entry = &pd[p2_index(virt)];
    if pd_entry.is_unused() || pd_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    f(pd_entry.addr())
}

/// Calls `f` with an existing 4 KiB user leaf entry.
pub(super) fn with_prepared_user_leaf_mut<R>(
    pml4_phys: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&mut PageTableEntry) -> Result<R, AddressSpaceError>,
) -> Result<R, AddressSpaceError> {
    // SAFETY: the caller serializes this address space and supplied its exact
    // owned root. The hierarchy below is validated before each direct-map use.
    let root = unsafe { kernel_vm::phys_to_table_mut(pml4_phys) };
    let pml4_entry = &mut root[p4_index(virt)];
    if pml4_entry.is_unused() || pml4_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: the present non-huge parent entry was installed by the same
    // address space and remains stable for this serialized PTE update.
    let pdpt = unsafe { kernel_vm::phys_to_table_mut(pml4_entry.addr()) };
    let pdpt_entry = &mut pdpt[p3_index(virt)];
    if pdpt_entry.is_unused() || pdpt_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: as above, this present non-huge entry names an owned user table.
    let pd = unsafe { kernel_vm::phys_to_table_mut(pdpt_entry.addr()) };
    let pd_entry = &mut pd[p2_index(virt)];
    if pd_entry.is_unused() || pd_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::NotMapped);
    }
    // SAFETY: a prepared leaf requires this final present non-huge page table.
    let pt = unsafe { kernel_vm::phys_to_table_mut(pd_entry.addr()) };
    f(&mut pt[p1_index(virt)])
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

    // Exercise the production scanner and ownership preflight without using
    // the kernel direct map, privileged TLB operations, or global descriptors.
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
        let invariant = PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE
            | PageTableFlags::HUGE_PAGE | ROOT_OWNED_USER_LEAF | COW_USER_LEAF | ad;
        let entry = AtomicU64::new(frame | (invariant | PageTableFlags::USER_ACCESSIBLE).bits());
        update_leaf_protection(&entry, PageTableFlags::PRESENT
            | PageTableFlags::NO_EXECUTE | USER_INACCESSIBLE_LEAF, LeafCoverage::AllMapped).unwrap();
        // ORDERING: observe the published access restriction.
        assert_eq!(entry.load(Ordering::Acquire), frame | (invariant | USER_INACCESSIBLE_LEAF).bits());
        update_leaf_protection(&entry, PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE
            | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE, LeafCoverage::AllMapped).unwrap();
        // ORDERING: observe the restored user permission (not writable until COW).
        assert_eq!(entry.load(Ordering::Acquire), frame | (invariant | PageTableFlags::USER_ACCESSIBLE).bits());
        assert_eq!(update_leaf_protection(&AtomicU64::new(0), PageTableFlags::PRESENT, LeafCoverage::AllMapped),
                   Err(AddressSpaceError::NotMapped));
    }

    #[test]
    fn sparse_protection_ignores_absent_and_borrowed_leaves_without_changing_their_flags() {
        let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        let borrowed = 0x9000 | flags.bits();
        for raw in [0, borrowed] {
            let entry = AtomicU64::new(raw);
            assert_eq!(update_leaf_protection(&entry, flags - PageTableFlags::WRITABLE,
                       LeafCoverage::PresentOwned), Ok(()));
            // ORDERING: the selective pass never changed either leaf.
            assert_eq!(entry.load(Ordering::Acquire), raw);
        }
    }

    #[test]
    fn cow_publication_tolerates_only_hardware_ad_changes_for_copy_and_promotion() {
        let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
            | ROOT_OWNED_USER_LEAF | COW_USER_LEAF | PageTableFlags::NO_EXECUTE;
        let observed = 0x4000 | flags.bits();
        let ad = PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
        for destination in [0x4000, 0x6000] {
            let entry = AtomicU64::new(observed | ad.bits());
            assert!(publish_private_cow_leaf(&entry, observed, destination));
            // ORDERING: acquire the complete replacement and surviving A/D.
            assert_eq!(entry.load(Ordering::Acquire), destination
                | (flags.difference(COW_USER_LEAF) | PageTableFlags::WRITABLE | ad).bits());
            for change in [0x2000, PageTableFlags::PRESENT.bits(), PageTableFlags::NO_EXECUTE.bits(),
                PageTableFlags::USER_ACCESSIBLE.bits(), COW_USER_LEAF.bits(), ROOT_OWNED_USER_LEAF.bits()]
            {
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
        let original = PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF
            | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | PageTableFlags::ACCESSED;
        let entry = AtomicU64::new(frame | original.bits());
        let old_mode = update_fork_leaf_mode(&entry, frame, PageTableFlags::empty(), false).unwrap();
        assert_eq!(old_mode, PageTableFlags::WRITABLE);
        let expected_cow = frame | original.difference(PageTableFlags::WRITABLE).bits() | COW_USER_LEAF.bits();
        // ORDERING: read back the successful acquire-release downgrade.
        assert_eq!(entry.load(Ordering::Acquire), expected_cow);
        // ORDERING: represent a late hardware dirty bit before the rollback.
        entry.fetch_or(PageTableFlags::DIRTY.bits(), Ordering::AcqRel);
        assert_eq!(update_fork_leaf_mode(&entry, frame, old_mode, true), Ok(COW_USER_LEAF));
        // ORDERING: the rollback preserves both acquired A/D bits.
        assert_eq!(entry.load(Ordering::Acquire), frame | original.bits() | PageTableFlags::DIRTY.bits());
    }

    #[test]
    fn fork_leaf_mode_refuses_replaced_frames_unowned_leaves_and_wrong_rollback_mode() {
        let frame = 0x5000;
        let expected = frame | (PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF | PageTableFlags::WRITABLE).bits();
        let leaf = AtomicU64::new(expected);
        for (paddr, rollback) in [(0x6000, false), (frame, true)] {
            assert_eq!(update_fork_leaf_mode(&leaf, paddr, PageTableFlags::WRITABLE, rollback),
                       Err(AddressSpaceError::InvalidFrameOwnership));
            // ORDERING: failed exact validation leaves the live word intact.
            assert_eq!(leaf.load(Ordering::Acquire), expected);
        }
        let other = AtomicU64::new(expected & !ROOT_OWNED_USER_LEAF.bits());
        assert_eq!(update_fork_leaf_mode(&other, frame, PageTableFlags::empty(), false),
                   Err(AddressSpaceError::InvalidFrameOwnership));
    }

    #[test]
    fn user_unmap_withdrawal_leaves_a_replaced_or_retagged_frame_intact() {
        let frame = 0x5000;
        let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
        for owned in [false, true] {
            let exact = frame | (if owned { flags | ROOT_OWNED_USER_LEAF } else { flags }).bits();
            let entry = AtomicU64::new(exact);
            assert_eq!(withdraw_exact_user_leaf(&entry, 0x6000, owned),
                Err(AddressSpaceError::InvalidFrameOwnership));
            // ORDERING: Read back the rejected wrong-frame update with an acquire load.
            assert_eq!(entry.load(Ordering::Acquire), exact);
            assert_eq!(withdraw_exact_user_leaf(&entry, frame, !owned),
                Err(AddressSpaceError::InvalidFrameOwnership));
            // ORDERING: Read back the rejected wrong-role update the same way.
            assert_eq!(entry.load(Ordering::Acquire), exact);
            assert_eq!(withdraw_exact_user_leaf(&entry, frame, owned), Ok(()));
            // ORDERING: The same acquire read now observes the successful withdrawal.
            assert_eq!(entry.load(Ordering::Acquire), 0);
            assert_eq!(withdraw_exact_user_leaf(&entry, frame, owned), Err(AddressSpaceError::NotMapped));
        }
    }

    #[test]
    fn user_unmap_preflights_owned_pages_separated_by_holes() {
        let mut first = fixture_leaf(0x10000, true);
        // Bit 7 in a 4 KiB leaf is PAT, not a huge-page directory flag.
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
        // Missing tag, missing/mismatched descriptor, tagged external, and
        // untagged external with a descriptor all fail after the first leaf.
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
        // 1 TiB of address space with every page-directory absent: the scan
        // must cost one directory read per 1 GiB, and its storage must follow
        // the present leaves (none), not the 256 Mi pages requested.
        const SPAN: u64 = 1 << 40;
        let mut reads = 0_u64;
        let leaves = scan_present_user_leaves_in_range(
            PhysAddr::new(0x1000),
            USER_SPACE_BASE,
            USER_SPACE_BASE + SPAN,
            (SPAN / PAGE_4KIB_U64) as usize,
            |parent, index| {
                reads += 1;
                // The PDPT exists; every PD below it is absent.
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
        // Neither may overlap a bit the translation or protection decision
        // reads, or the tag would change what the hardware does.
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
        // The ownership tag must change neither the verdict nor the address.
        assert_eq!(
            classify_user_table_entry(published | ROOT_OWNED_USER_TABLE.bits()),
            Ok(PhysAddr::new(table))
        );
    }

    #[test]
    fn an_absent_level_skips_its_whole_span_not_one_table() {
        // The point of the boundary walk: an untouched 512 GiB reservation is
        // one directory read, not one read per 2 MiB block.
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
        // Span 2 MiB + 4 pages starting 1 page before a 2 MiB boundary, with the
        // second 2 MiB PT absent and the third present.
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
                Ok(Some(PhysAddr::new(parent.as_u64() + PAGE_4KIB_U64 + (index as u64) * PAGE_4KIB_U64)))
            },
            |pt_phys, chunk_virt, first_entry, entries_here| {
                chunks.push((pt_phys.as_u64(), chunk_virt.as_u64(), first_entry, entries_here));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].1, start.as_u64());
        assert_eq!((chunks[0].2, chunks[0].3), (511, 1));
        assert_eq!(chunks[1].1, USER_SPACE_BASE + (1024 * PAGE_4KIB_U64));
        assert_eq!((chunks[1].2, chunks[1].3), (0, 3));
        // 1 PML4 + 1 PDPT + 3 PD lookups (never per-page).
        assert_eq!(table_reads, 5);
    }
}
