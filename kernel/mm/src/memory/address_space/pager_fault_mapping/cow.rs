//! Copy-on-write leaf resolution, guard-leaf clearing, fork-mode updates,
//! and private-file COW alias installation.
//!
//! - **Owner:** `kernel-mm` owns exact COW PTE transitions, replacement frame
//!   copies, and paired shared-alias descriptor claims.
//! - **Boundary:** Exception-time resolution is strictly try-only under the
//!   held VMA authority and returns `Retry` on contention; normal-context
//!   copyout retries outside the TLB guard with a bounded deadline.
//! - **Lifecycle:** Claim exact shared mapping -> verify kind -> either
//!   promote sole anonymous survivor in place or copy into an unpublished
//!   replacement -> release CAS PTE preserving A/D -> flush TLB -> release old
//!   mapping and free frame only when `FrameReusable`.
//! - **Concurrency:** PTE CAS plus `AddressSpaceMutationGuard` serializes
//!   normal writers and protects old-frame reclaim behind shootdown ACK.
//! - **Failure:** CAS loss, kind mismatch, quota refusal, or contention cancels
//!   every unpublished claim and returns replacement frames to the caller.
//! - **Forbidden:** No exception-time allocation, no in-place promotion of
//!   `PrivateFileSection`, and no copyout deriving root from CR3.
//! - **Evidence:** `CowFrameLifecycle` and
//!   `cow_publication_tolerates_only_hardware_ad_changes_for_copy_and_promotion`.

use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use super::directory::{
    with_prepared_user_leaf_atomic, with_prepared_user_leaf_mut,
};
use super::{
    AddressSpaceError, COW_USER_LEAF, ExecMemoryPolicy, PAGE_4KIB, PAGE_4KIB_U64,
    PageTableFlags, PhysAddr, ProcessAddressSpace, ROOT_OWNED_USER_LEAF, TABLE_ENTRY_ADDR_MASK,
    USER_INACCESSIBLE_LEAF, VirtAddr, begin_address_space_mutation, data_claim_result,
    ensure_next_table, higher_half_ptr, kernel_vm, normalize_user_page_flags,
    normalize_user_page_flags_with_policy, p2_index, p3_index, p4_index, page_addr, phys,
    protect_4k_leaf_flags, validate_user_page_range,
};
use super::GUARD_USER_LEAF;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CowWriteResult {
    Replaced,
    PromotedInPlace,
    Retry,
    NotCow,
}

/// Resolves one exact present-write COW fault in the current address space.
///
/// `replacement` may be absent under memory pressure. It remains caller-owned
/// on `PromotedInPlace`, `Retry`, `NotCow`, or `Err`; only `Replaced` consumes
/// it.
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
        resolve_pinned_cow_leaf(
            root_phys,
            start.as_u64(),
            leaf,
            replacement,
            expected_kind,
            mutation,
        )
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
    // anonymous-fork aliases; the reverse never holds.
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
pub(super) fn publish_private_cow_leaf(leaf: &AtomicU64, observed: u64, frame: u64) -> bool {
    const AD: u64 = PageTableFlags::ACCESSED.bits() | PageTableFlags::DIRTY.bits();
    let mut current = observed;
    loop {
        let desired = (current & !(TABLE_ENTRY_ADDR_MASK | COW_USER_LEAF.bits()))
            | frame
            | PageTableFlags::WRITABLE.bits();
        // ORDERING: release publishes the complete copy or promotion; acquire
        // refreshes A/D and rejects any other change before a retry.
        match leaf.compare_exchange_weak(current, desired, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) if (next ^ observed) & !AD == 0 => current = next,
            Err(_) => return false,
        }
    }
}

/// Atomically clears a one-shot `GUARD_USER_LEAF` on `start` in the current
/// address space and restores `restored_flags` (preserving `COW_USER_LEAF` and
/// `ROOT_OWNED_USER_LEAF`).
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
            match leaf.compare_exchange_weak(current, desired, Ordering::AcqRel, Ordering::Acquire)
            {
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

/// Change only fork's writable/COW bits on the same exact present owned leaf.
/// A rollback refuses a different mode or frame instead of overwriting it.
/// Return the original mode from the successful compare-exchange.
pub(in crate::memory::address_space) fn update_fork_leaf_mode(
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
        let replacement = if rollback {
            restore.bits() & MODE
        } else {
            COW_USER_LEAF.bits()
        };
        Some((raw & !MODE) | replacement)
    });
    old.map(|raw| PageTableFlags::from_bits_truncate(raw & MODE))
        .map_err(|raw| {
            if raw & PageTableFlags::PRESENT.bits() == 0 {
                AddressSpaceError::NotMapped
            } else {
                AddressSpaceError::InvalidFrameOwnership
            }
        })
}

impl ProcessAddressSpace {
    /// Splits a resident COW page in this retained address space, not the
    /// executor's current CR3. The process owner must hold its state lock and
    /// prove committed private VMA write permission before calling this.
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
                Ok(CowWriteResult::PromotedInPlace | CowWriteResult::NotCow) => {
                    if let Some(frame) = frame {
                        phys::free_frame(frame);
                    }
                    return Ok(());
                }
                Err(error) => {
                    if let Some(frame) = frame {
                        phys::free_frame(frame);
                    }
                    return Err(error);
                }
            }
        }
    }

    pub(in crate::memory::address_space) fn map_shared_cow_leaf_without_mutation(
        &mut self,
        start: VirtAddr,
        frame_phys: u64,
        flags: PageTableFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, 1)?;
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_4KIB_U64) {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        let page_flags = self
            .normalize_owned_user_page_flags(flags)?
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
        // SAFETY: `user_range_is_unmapped` passed and `map_user_leaf_in_table`
        // only CASes zero->present leaves; `ensure_next_table` only publishes
        // absent directories. No existing translation changed.
        unsafe { mutation.finish_without_flush() };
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
        // SAFETY: `map_user_leaf_in_table` only CASes zero->present leaves and
        // `ensure_next_table` only publishes absent directories; no existing
        // translation was modified or removed.
        unsafe { mutation.finish_without_flush() };
        Ok(())
    }

    /// Converts every shared `COW_USER_LEAF` and immutable page in
    /// `[start, start + page_count * 4096)` into an exclusively root-owned
    /// writable frame.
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
                        if let Some(frame) = replacement {
                            phys::free_frame(frame);
                        }
                        if other? != CowWriteResult::Retry {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Installs one pre-zeroed pager frame at `start` (called from hub helper).
pub(super) fn install_prepared_leaf_entry(
    root: PhysAddr,
    start: VirtAddr,
    frame_phys: u64,
    page_flags: PageTableFlags,
) -> Result<(), AddressSpaceError> {
    with_prepared_user_leaf_mut(root, start, |entry| {
        if !entry.is_unused() {
            return Err(AddressSpaceError::AlreadyMapped);
        }
        entry.set_addr(PhysAddr::new(frame_phys), page_flags);
        Ok(())
    })
}
