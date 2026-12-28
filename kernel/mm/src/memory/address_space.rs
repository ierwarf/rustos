//! Transactional user address-space and page-table ownership.
//!
//! - **Owner:** `kernel-mm` owns PTE mutation; `syscalld` owns mapping policy
//!   and `kernel-ps` owns process-generation lifetime.
//! - **Boundary:** User ranges, protections, backing frames, and replacement
//!   plans are untrusted until complete-span admission.
//! - **Lifecycle:** Reserve/validate the full plan, install atomically, retain
//!   backing, then unmap/protect/reclaim exactly once.
//! - **Concurrency:** Callers serialize process address-space mutation and hold
//!   an exact process generation; no service call occurs under page-table
//!   mutation state.
//! - **Failure:** Overflow, alias, W+X, partial span, and allocation failure
//!   leave the prior mapping unchanged.
//! - **Forbidden:** No destructive `MAP_FIXED` pre-cleanup, partial protection,
//!   guest pointer as frame authority, or hidden identity mapping.
//! - **Evidence:** `memory-map` and `user-memory-access`.
use alloc::vec::Vec;
use core::ptr;

use x86_64::PhysAddr;
use x86_64::VirtAddr;
use x86_64::instructions::interrupts;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{PageTable, PageTableFlags};

use kernel_hal::api::arch::tlb::{AddressSpaceMutationGuard, begin_address_space_mutation};

mod atomic_user;
mod eof_guard;
pub use eof_guard::current_user_leaf_is_eof_guard;
mod execution_lifetime;
mod frame_release;
mod huge;
pub use huge::{ANON_HUGE_BYTES, try_map_current_anon_huge_at};
mod immutable;
pub use immutable::ImmutableBacking;
mod pager_fault_mapping;
mod range_query;
mod retirement;
pub use execution_lifetime::{
    ActivationPin, ExecutionPin, RetirementOwner, drain_retired_address_spaces,
};
mod rollback;
mod user_copy;
use frame_release::{
    FRAME_BATCH_CHUNK, RetiredFrameBatcher, free_frame_buffer_tail, free_removed_frames_exact,
    free_rollback_frames_exact,
};
use pager_fault_mapping::{
    COW_USER_LEAF, ROOT_OWNED_USER_LEAF, ROOT_OWNED_USER_TABLE, publish_user_table_entry,
    read_user_table_entry, without_root_owned_user_leaf_tag,
};
pub use pager_fault_mapping::{
    ANON_FOLIO_BYTES, CowWriteResult, current_user_leaf_flags_at, ensure_current_fault_directory_at,
    ensure_current_fault_tables_at, map_current_prepared_cached_file_cow_at,
    map_current_prepared_pager_fault_frame_at,
    resolve_current_cow_write_at, try_clear_current_guard_leaf_at,
    try_map_current_prepared_anon_folio,
};
use rollback::{rollback_external_user_pages, rollback_user_pages};
pub use user_copy::{UserTranslationMemo, ValidatedUserRead, ValidatedUserWrite};

use crate::memory::{kernel_vm, phys};

const ENTRIES_PER_TABLE: usize = 512;
const PAGE_4KIB: usize = 4096;
const PAGE_4KIB_U64: u64 = PAGE_4KIB as u64;
const USER_PML4_INDEX: usize = 1;
pub const USER_SPACE_BASE: u64 = (USER_PML4_INDEX as u64) << 39;
pub const USER_SPACE_END_EXCLUSIVE: u64 = ((USER_PML4_INDEX + 1) as u64) << 39;
/// A retained leaf whose bytes are inaccessible to userspace (PROT_NONE).
/// Bit 10 is software-defined at leaf level; its directory-level meaning is
/// independently ROOT_OWNED_USER_TABLE. Keep PRESENT for ownership/reclaim,
/// but clear USER_ACCESSIBLE so hardware and checked user-copy both deny it.
pub const USER_INACCESSIBLE_LEAF: PageTableFlags = PageTableFlags::BIT_10;
/// Software-defined bit (bit 52, ignored by hardware when PRESENT=1) marking a
/// one-shot `PAGE_GUARD` leaf. Always paired with `USER_INACCESSIBLE_LEAF`.
pub const GUARD_USER_LEAF: PageTableFlags = PageTableFlags::BIT_52;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PagerFaultLeaf {
    virtual_address: u64,
    physical_address: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressSpaceError {
    ZeroSizedAllocation,
    AddressOverflow,
    AddressOutOfRange,
    AddressNotPageAligned,
    AlreadyMapped,
    NotMapped,
    ProtectionViolation,
    HugePageConflict,
    OutOfFrames,
    InvalidFrameOwnership,
    // Appended: linux-fork-stage has historically packed the discriminant.
    ForkMetadataAllocation,
    CowMappingPoolExhausted,
    ForkRootQuota,
    CowAliasCountOverflow,
}

pub(crate) fn data_claim_result(claim: phys::DataClaim) -> Result<(), AddressSpaceError> {
    match claim {
        phys::DataClaim::Claimed => Ok(()),
        phys::DataClaim::Quota => Err(AddressSpaceError::OutOfFrames),
        phys::DataClaim::Invalid => Err(AddressSpaceError::InvalidFrameOwnership),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserRegion {
    pub start: VirtAddr,
    pub page_count: usize,
}

#[derive(Clone, Copy)]
struct ClonedLeaf {
    virtual_address: VirtAddr,
    child_frame_phys: u64,
    shared_alias: phys::SharedAliasTicket,
    /// The parent's PTE flags before the fork downgrade (restored on failure).
    parent_flags: PageTableFlags,
}

/// Blocks keep rollback storage proportional to parent mode changes. Already
/// protected aliases and eager copies need only the unpublished child PTE.
struct ForkJournal<T> {
    blocks: Vec<Vec<T>>,
    len: usize,
}

impl<T> ForkJournal<T> {
    const BLOCK: usize = 256;

    fn reserve_next(&mut self, count: usize) -> Result<(), AddressSpaceError> {
        let end = self.len.checked_add(count).ok_or(AddressSpaceError::ForkMetadataAllocation)?;
        let missing = end.div_ceil(Self::BLOCK).saturating_sub(self.blocks.len());
        self.blocks.try_reserve(missing).map_err(|_| AddressSpaceError::ForkMetadataAllocation)?;
        for _ in 0..missing {
            let mut block = Vec::new();
            block.try_reserve_exact(Self::BLOCK).map_err(|_| AddressSpaceError::ForkMetadataAllocation)?;
            self.blocks.push(block);
        }
        Ok(())
    }

    fn push_reserved(&mut self, value: T) {
        let block = &mut self.blocks[self.len / Self::BLOCK];
        assert!(block.len() < Self::BLOCK && block.len() < block.capacity());
        block.push(value);
        self.len += 1;
    }

    fn get(&self, index: usize) -> &T {
        &self.blocks[index / Self::BLOCK][index % Self::BLOCK]
    }

    fn get_mut(&mut self, index: usize) -> &mut T {
        &mut self.blocks[index / Self::BLOCK][index % Self::BLOCK]
    }
}

#[derive(Clone, Copy)]
struct PendingSharedLeaf {
    slot: u16,
    parent_flags: PageTableFlags,
    child_flags: PageTableFlags,
}

impl PendingSharedLeaf {
    fn needs_downgrade(&self) -> bool {
        !self.parent_flags.contains(COW_USER_LEAF)
            || self.parent_flags.contains(PageTableFlags::WRITABLE)
    }

    const EMPTY: Self = Self {
        slot: 0,
        parent_flags: PageTableFlags::empty(),
        child_flags: PageTableFlags::empty(),
    };
}

impl UserRegion {
    pub fn len_bytes(&self) -> usize {
        self.page_count.saturating_mul(PAGE_4KIB)
    }

    pub fn end(&self) -> VirtAddr {
        VirtAddr::new(self.start.as_u64() + self.len_bytes() as u64)
    }
}

/// Kernel-assigned execution-memory class. Unbound roots fail closed.
/// Only private, process-owned memory may use the relaxed class. External
/// frame mappings and the kernel keep independent strict checks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ExecMemoryPolicy {
    #[default]
    StrictWx,
    AllowRwx,
}

impl ExecMemoryPolicy {
    #[inline]
    pub const fn permits(self, writable: bool, executable: bool) -> bool {
        !writable || !executable || matches!(self, Self::AllowRwx)
    }
}

#[derive(Debug)]
pub struct ProcessAddressSpace {
    exec_memory_policy: Option<ExecMemoryPolicy>,
    pml4_frame_phys: u64,
    next_user_addr: u64,
    execution: Option<execution_lifetime::Owner>,
    immutable: Vec<immutable::ImmutableMapping>,
}

impl ProcessAddressSpace {
    #[inline(never)]
    pub fn new() -> Result<Self, AddressSpaceError> {
        let pml4_phys = phys::alloc_frame_user().ok_or(AddressSpaceError::OutOfFrames)?;
        phys::register_lazy_table_root(pml4_phys.as_u64());
        phys::register_data_leaf_root(pml4_phys.as_u64());
        // SAFETY: `pml4_phys` is a frame just returned by `alloc_frame_user`: exclusively
        // owned, 4 KiB aligned, direct-mapped, and not yet published in any root, so
        // this `&mut` cannot alias another reference.
        let root = unsafe { kernel_vm::phys_to_table_mut(pml4_phys) };
        root.zero();

        interrupts::without_interrupts(|| {
            let kernel_pml4 = kernel_vm::KERNEL_PML4.lock();
            for index in 0..ENTRIES_PER_TABLE {
                let src = &kernel_pml4.pml4[index];
                let dst = &mut root[index];
                if src.is_unused() {
                    dst.set_unused();
                } else {
                    dst.set_addr(src.addr(), src.flags());
                }
            }
        });

        Ok(Self {
            pml4_frame_phys: pml4_phys.as_u64(),
            next_user_addr: USER_SPACE_BASE,
            execution: Some(execution_lifetime::Owner::new(pml4_phys.as_u64(), true)),
            immutable: Vec::new(),
            exec_memory_policy: None,
        })
    }

    /// Called only by the process lifecycle owner before root publication.
    /// Once bound, a root may never switch execution-memory class, including
    /// when a cloned root is admitted into a Job.
    pub fn bind_exec_memory_policy(&mut self, policy: ExecMemoryPolicy) -> bool {
        match self.exec_memory_policy {
            Some(bound) => bound == policy,
            None => {
                self.exec_memory_policy = Some(policy);
                true
            }
        }
    }

    pub fn exec_memory_policy(&self) -> ExecMemoryPolicy {
        self.exec_memory_policy.unwrap_or_default()
    }

    fn normalize_owned_user_page_flags(&self, flags: PageTableFlags) -> Result<PageTableFlags, AddressSpaceError> {
        normalize_user_page_flags_with_policy(flags, self.exec_memory_policy())
    }

    pub fn root_phys(&self) -> PhysAddr {
        PhysAddr::new(self.pml4_frame_phys)
    }

    /// Keep mapping-accounting custody until this execution root is reclaimed.
    pub fn set_mapping_meter(&mut self, meter: crate::memory::kmem_charge::SharedMeter) {
        let Some(owner) = self.execution.as_mut() else {
            panic!(
                "ProcessAddressSpace::set_mapping_meter called without live MM owner (root={:#x})",
                self.pml4_frame_phys
            );
        };
        owner.set_mapping_meter(meter);
    }

    /// Bind both immutable backing custody and resident ledger atomically for
    /// an unpublished, quiescent root. A refused bind retains no reservation.
    pub fn bind_job_charge(&mut self, group: usize) -> bool {
        let Some(owner) = self.execution.as_mut() else {
            panic!(
                "ProcessAddressSpace::bind_job_charge called without live MM owner (root={:#x}, group={group})",
                self.pml4_frame_phys
            );
        };
        if !owner.bind_backings(group) { return false; }
        if !phys::bind_root_charge(self.pml4_frame_phys, group) {
            owner.unbind_backings();
            return false;
        }
        true
    }

    #[cfg(all(debug_assertions, not(rustos_boot_image)))]
    pub fn bind_job_charge_for_tests(&mut self, group: usize) -> bool {
        let Some(owner) = self.execution.as_mut() else {
            panic!(
                "ProcessAddressSpace::bind_job_charge_for_tests called without test MM owner (root={:#x}, group={group})",
                self.pml4_frame_phys
            );
        };
        owner.bind_backings(group)
    }

    /// Retains the complete owned root/PTE/frame ledger, not mutable mappings.
    pub fn pin_execution(&self) -> Option<ExecutionPin> {
        self.execution.as_ref()?.pin()
    }
    pub fn into_retirement_owner(mut self) -> RetirementOwner {
        self.immutable.clear();
        let Some(owner) = self.execution.take() else {
            panic!(
                "MM retirement owner transferred twice (root={:#x})",
                self.pml4_frame_phys
            );
        };
        RetirementOwner { owner }
    }

    /// Irreversible: captured execution refs survive, new activation refs refuse.
    /// Refuses without closing while claim/architecture/RSP activation custody
    /// is outstanding. The cold caller must cancel/retry before image effects.
    pub fn seal_execution(&self) -> bool {
        let Some(owner) = self.execution.as_ref() else {
            panic!("MM lacks root owner (root={:#x})", self.pml4_frame_phys);
        };
        owner.try_seal_activation()
    }

    #[cfg(not(rustos_boot_image))]
    pub fn modeled_root_for_host(root: u64) -> Self {
        Self {
            pml4_frame_phys: root,
            next_user_addr: USER_SPACE_BASE,
            execution: Some(execution_lifetime::Owner::new(root, false)),
            immutable: Vec::new(),
            exec_memory_policy: None,
        }
    }

    #[cfg(any(test, debug_assertions))]
    pub fn empty_for_tests() -> Self {
        Self {
            pml4_frame_phys: 0,
            next_user_addr: USER_SPACE_BASE,
            execution: Some(execution_lifetime::Owner::new(0, false)),
            immutable: Vec::new(),
            exec_memory_policy: None,
        }
    }

    /// Clones resident leaves, sharing the ranges admitted for anonymous fork
    /// COW and eagerly copying every excluded mapping class.
    ///
    /// The caller holds the parent's VMA publication in an odd-sequence fork
    /// hold, so no new fault installer can enter while the parent PTEs are
    /// downgraded. Existing private-file COW leaves retain their descriptor
    /// kind and backing identity. `eager_private_ranges` names writable pages
    /// that the kernel must mutate before child publication, such as libc's
    /// `CLONE_CHILD_SETTID` word; those pages are copied and made writable
    /// instead of being shared. The child root is unpublished. One mutation
    /// guard batches all parent write protection into one exact shootdown.
    pub fn clone_user_space_cow(
        &mut self,
        cow_ranges: &[UserRegion],
        eager_private_ranges: &[UserRegion],
    ) -> Result<Self, AddressSpaceError> {
        #[cfg(rustos_lifecycle_trace)]
        let started = kernel_hal::api::arch::clock::monotonic_nanos();
        let cloned = Self::new()?;
        self.clone_user_space_cow_after_demote(
            cloned,
            cow_ranges,
            eager_private_ranges,
            #[cfg(rustos_lifecycle_trace)]
            started,
        )
    }

    /// Like [`clone_user_space_cow`], but populates a caller-preallocated,
    /// unpublished `cloned` root (e.g., allocated via `Self::new()?` before
    /// acquiring parent fork locks). On any error, all partial child leaves are
    /// rolled back and `cloned` is dropped cleanly.
    pub fn clone_user_space_cow_into(
        &mut self,
        cloned: Self,
        cow_ranges: &[UserRegion],
        eager_private_ranges: &[UserRegion],
    ) -> Result<Self, AddressSpaceError> {
        #[cfg(rustos_lifecycle_trace)]
        let started = kernel_hal::api::arch::clock::monotonic_nanos();
        self.clone_user_space_cow_after_demote(
            cloned,
            cow_ranges,
            eager_private_ranges,
            #[cfg(rustos_lifecycle_trace)]
            started,
        )
    }

    fn clone_user_space_cow_after_demote(
        &mut self,
        mut cloned: Self,
        cow_ranges: &[UserRegion],
        eager_private_ranges: &[UserRegion],
        #[cfg(rustos_lifecycle_trace)] started: u64,
    ) -> Result<Self, AddressSpaceError> {
        assert!(
            cloned.exec_memory_policy.is_none()
                || cloned.exec_memory_policy == self.exec_memory_policy,
            "preallocated COW root has conflicting exec memory policy"
        );
        assert!(
            cloned.immutable.is_empty(),
            "preallocated COW root must have no immutable mappings"
        );
        assert!(
            cloned.pml4_frame_phys != 0 && cloned.pml4_frame_phys != self.pml4_frame_phys,
            "preallocated COW root must be distinct from parent root"
        );
        cloned.exec_memory_policy = self.exec_memory_policy;
        cloned.next_user_addr = self.next_user_addr;
        // Single directory walk lazily demotes any 2 MiB huge leaves (dropping
        // its mutation guard before child immutable-alias locking) and records
        // present leaf-table pages without pre-scanning their 512 entries.
        let mut leaf_pages = self.prepare_fork_leaf_table_pages()?;
        #[cfg(rustos_lifecycle_trace)]
        let demoted = kernel_hal::api::arch::clock::monotonic_nanos();
        let mut cloned_leaves = ForkJournal { blocks: Vec::new(), len: 0 };
        // The child mapper acquires its own mutation stripe. Clone immutable
        // aliases before taking the parent stripe to avoid nested class-38
        // locks; the caller's fork hold still excludes parent VMA mutation.
        #[cfg(rustos_lifecycle_trace)]
        let scanned = demoted;
        self.clone_immutable_mappings_into(&mut cloned)?;
        #[cfg(rustos_lifecycle_trace)]
        let aliased = kernel_hal::api::arch::clock::monotonic_nanos();
        let mutation = begin_address_space_mutation(self.root_phys());
        let parent_root = self.pml4_frame_phys;
        let child_root = cloned.pml4_frame_phys;
        let mut cow_cursor = RegionCursor::new(cow_ranges);
        let mut eager_cursor = RegionCursor::new(eager_private_ranges);
        // Runs of leaves usually share one flag word, so the normalization of
        // the child's COW flags is computed once per distinct input.
        let mut shared_flags_memo: Option<(PageTableFlags, PageTableFlags)> = None;

        let mut pending_leaves = [PendingSharedLeaf::EMPTY; phys::SHARED_ALIAS_RUN_MAX];
        let mut pending_requests = [phys::SharedAliasRequest::EMPTY; phys::SHARED_ALIAS_RUN_MAX];
        let mut pending_tickets = [phys::SharedAliasTicket::EMPTY; phys::SHARED_ALIAS_RUN_MAX];
        let mut pending_len = 0_usize;
        // Leaves shared copy-on-write vs copied eagerly, for the per-fork
        // `fork-clone-leaves` milestone: a fork that pays for many eager
        // copies shows up in the log instead of as unexplained memory growth.
        let mut shared_leaves = 0_u64;
        let mut eager_leaves = 0_u64;

        macro_rules! fail {
            ($error:expr) => {{
                let error = $error;
                rollback_cloned_leaves(&mut cloned, &leaf_pages, &cloned_leaves);
                drop(mutation);
                return Err(error);
            }};
        }

        macro_rules! flush_shared_run {
            ($child_table:expr) => {{
                if pending_len != 0 {
                    let count = pending_len;
                    pending_len = 0;
                    let changes = pending_leaves[..count].iter()
                        .filter(|leaf| leaf.needs_downgrade()).count();
                    if changes != 0 && let Err(error) = cloned_leaves.reserve_next(changes) {
                        fail!(error);
                    }
                    if let Err(error) = phys::prepare_shared_alias_run(
                        parent_root,
                        child_root,
                        &pending_requests[..count],
                        &mut pending_tickets[..count],
                    ) {
                        let mapped = match error {
                            phys::SharedAliasRunError::RootQuota => AddressSpaceError::ForkRootQuota,
                            phys::SharedAliasRunError::MappingPoolExhausted => AddressSpaceError::CowMappingPoolExhausted,
                            phys::SharedAliasRunError::AliasCountOverflow => AddressSpaceError::CowAliasCountOverflow,
                            phys::SharedAliasRunError::InvalidFrameOwnership => {
                                AddressSpaceError::InvalidFrameOwnership
                            }
                        };
                        fail!(mapped);
                    }
                    // SAFETY: `child_table` is the child's own PT, created or
                    // found by `LeafTableCache::ensure` under the same mutation
                    // stripe; the child root is unpublished and never loaded,
                    // so no CPU can hold a translation that needs a flush.
                    let installed = {
                        let table = unsafe {
                            core::slice::from_raw_parts_mut(
                                kernel_vm::higher_half_addr($child_table.as_u64()) as *mut u64,
                                ENTRIES_PER_TABLE,
                            )
                        };
                        let mut written = 0_usize;
                        while written < count {
                            let slot = pending_leaves[written].slot as usize;
                            if table[slot] != 0 {
                                for undo in &pending_leaves[..written] {
                                    table[undo.slot as usize] = 0;
                                }
                                break;
                            }
                            table[slot] = pending_requests[written].frame_phys
                                | pending_leaves[written].child_flags.bits();
                            written += 1;
                        }
                        written == count
                    };
                    if !installed {
                        phys::cancel_shared_alias_run(&pending_tickets[..count]);
                        fail!(AddressSpaceError::AlreadyMapped);
                    }
                    phys::publish_shared_alias_run(&pending_tickets[..count]);
                    for i in 0..count {
                        // The parent's fork hold and mutation stripe exclude
                        // software writers. A/D updates cannot change its mode.
                        if !pending_leaves[i].needs_downgrade() {
                            continue;
                        }
                        cloned_leaves.push_reserved(ClonedLeaf {
                            virtual_address: VirtAddr::new(pending_requests[i].new_va),
                            child_frame_phys: pending_requests[i].frame_phys,
                            shared_alias: pending_tickets[i],
                            parent_flags: pending_leaves[i].parent_flags,
                        });
                    }
                }
            }};
        }

        let mut child_dir_cache = LeafTableCache::new();
        let eager_empty = eager_private_ranges.is_empty();
        for page_index in 0..leaf_pages.len() {
            let page = leaf_pages[page_index];
            let mut child_table: Option<PhysAddr> = None;
            let page_all_cow =
                cow_cursor.covers_span(page.base_virtual_address, page.base_virtual_address + ANON_HUGE_BYTES);
            // SAFETY: `page.table_phys` is a present, non-huge parent PT
            // recorded under the caller's fork hold; the parent mutation
            // stripe and `&mut self` exclude other normal-time writers and
            // tables are freed only at retirement. Pass 1 only reads these
            // entries and never mutates the parent PT.
            let parent_entries = unsafe {
                core::slice::from_raw_parts(
                    kernel_vm::higher_half_addr(page.table_phys.as_u64()) as *const u64,
                    ENTRIES_PER_TABLE,
                )
            };
            const PRESENT_BIT: u64 = PageTableFlags::PRESENT.bits();
            const OWNED_BIT: u64 = ROOT_OWNED_USER_LEAF.bits();
            const COW_BIT: u64 = COW_USER_LEAF.bits();
            for (chunk_idx, chunk) in parent_entries.chunks_exact(4).enumerate() {
                if (chunk[0] | chunk[1] | chunk[2] | chunk[3]) & OWNED_BIT == 0 {
                    continue;
                }
                // Lazily allocate/lookup the child PT only when this parent PT
                // actually contains at least one root-owned leaf.
                let child_table = match child_table {
                    Some(table) => table,
                    None => match child_dir_cache.ensure(&mut cloned, page.base_virtual_address) {
                        Ok(table) => {
                            child_table = Some(table);
                            leaf_pages[page_index].child_table = Some(table);
                            table
                        }
                        Err(error) => fail!(error),
                    },
                };
                for (offset, &raw) in chunk.iter().enumerate() {
                    let slot = chunk_idx * 4 + offset;
                    if raw == 0 || raw & OWNED_BIT == 0 {
                        continue;
                    }
                    if raw & PRESENT_BIT == 0 {
                        fail!(AddressSpaceError::InvalidFrameOwnership);
                    }
                    let src_phys = PhysAddr::new(raw & 0x000f_ffff_ffff_f000);
                    let flags = PageTableFlags::from_bits_truncate(raw);
                    let virt_address = page.base_virtual_address | ((slot as u64) << 12);
                    let virt = VirtAddr::new(virt_address);

                    let eager_private = !eager_empty && eager_cursor.contains(virt_address);
                    let shared_mode = if eager_private {
                        None
                    } else if raw & COW_BIT != 0 {
                        Some(phys::SharedAliasMode::InheritShared)
                    } else if page_all_cow || cow_cursor.contains(virt_address) {
                        Some(phys::SharedAliasMode::AnonymousFork)
                    } else {
                        None
                    };

                    if shared_mode.is_some() {
                        shared_leaves += 1;
                    } else if !eager_private {
                        eager_leaves += 1;
                    }
                    if let Some(mode) = shared_mode {
                        let child_flags = match shared_flags_memo {
                            Some((input, output)) if input == flags => output,
                            _ => match cloned.normalize_owned_user_page_flags(flags) {
                                Ok(normalized) => {
                                    let output = normalized
                                        .difference(PageTableFlags::WRITABLE)
                                        .union(ROOT_OWNED_USER_LEAF | COW_USER_LEAF);
                                    shared_flags_memo = Some((flags, output));
                                    output
                                }
                                Err(error) => fail!(error),
                            },
                        };
                        pending_leaves[pending_len] = PendingSharedLeaf {
                            slot: slot as u16,
                            parent_flags: flags,
                            child_flags,
                        };
                        pending_requests[pending_len] = phys::SharedAliasRequest {
                            owner_va: virt_address,
                            new_va: virt_address,
                            frame_phys: src_phys.as_u64(),
                            mode,
                        };
                        pending_len += 1;
                        if pending_len == phys::SHARED_ALIAS_RUN_MAX {
                            flush_shared_run!(child_table);
                        }
                        continue;
                    }

                    flush_shared_run!(child_table);
                    if flags.contains(COW_USER_LEAF)
                        && phys::data_leaf_cow_identity(parent_root, virt_address, src_phys.as_u64())
                            .is_none()
                    {
                        fail!(AddressSpaceError::InvalidFrameOwnership);
                    }

                    if !phys::data_leaf_is_owned(parent_root, virt_address, src_phys.as_u64()) {
                        fail!(AddressSpaceError::InvalidFrameOwnership);
                    }
                    let Some(dst_phys) = phys::alloc_frame_user() else {
                        fail!(AddressSpaceError::OutOfFrames);
                    };
                    let claim = phys::claim_data_leaf(child_root, virt_address, dst_phys.as_u64());
                    if claim != phys::DataClaim::Claimed {
                        phys::free_frame(dst_phys);
                        fail!(if claim == phys::DataClaim::Quota {
                            AddressSpaceError::ForkRootQuota
                        } else {
                            AddressSpaceError::InvalidFrameOwnership
                        });
                    }
                    // SAFETY: `src_phys` is the parent's leaf, read from its PTE
                    // under the mutation stripe and ownership-checked above;
                    // `dst_phys` is a fresh exclusive frame from `alloc_frame_user`.
                    // Both are direct-mapped, 4 KiB, and distinct frames, so the
                    // two PAGE_4KIB ranges cannot overlap.
                    unsafe {
                        ptr::copy_nonoverlapping(
                            higher_half_ptr(src_phys),
                            higher_half_ptr(dst_phys),
                            PAGE_4KIB,
                        );
                    }
                    let inherited_flags = without_root_owned_user_leaf_tag(flags);
                    let child_source_flags = if eager_private {
                        inherited_flags
                            .difference(COW_USER_LEAF)
                            .union(PageTableFlags::WRITABLE)
                    } else {
                        inherited_flags
                    };
                    let child_flags = match cloned.normalize_owned_user_page_flags(child_source_flags) {
                        Ok(flags) => flags | ROOT_OWNED_USER_LEAF,
                        Err(error) => {
                            phys::cancel_data_leaf(child_root, virt_address, dst_phys.as_u64());
                            phys::free_frame(dst_phys);
                            fail!(error);
                        }
                    };
                    if let Err(error) = map_user_leaf_in_table(child_table, virt, dst_phys, child_flags) {
                        phys::cancel_data_leaf(child_root, virt_address, dst_phys.as_u64());
                        phys::free_frame(dst_phys);
                        fail!(error);
                    }
                    phys::publish_data_leaf(child_root, virt_address, dst_phys.as_u64());
                }
            }
            if let Some(child_table) = child_table {
                flush_shared_run!(child_table);
            }
        }

        #[cfg(rustos_lifecycle_trace)]
        let copied = kernel_hal::api::arch::clock::monotonic_nanos();
        // Pass 2: write-protect the parent. Both `cloned_leaves` and
        // `leaf_pages` are in ascending address order, so each run reuses the
        // already-recorded parent PT physical address without re-walking the
        // upper directory levels. The flag word is re-read from the live PTE
        // (not the pass-1 snapshot) so hardware accessed/dirty updates survive.
        let mut done = 0_usize;
        let mut lp_cursor = 0_usize;
        while done < cloned_leaves.len {
            let first = cloned_leaves.get(done).virtual_address;
            let table_key = first.as_u64() >> 21;
            let mut run_end = done + 1;
            while run_end < cloned_leaves.len
                && cloned_leaves.get(run_end).virtual_address.as_u64() >> 21 == table_key
            {
                run_end += 1;
            }
            while lp_cursor < leaf_pages.len()
                && (leaf_pages[lp_cursor].base_virtual_address >> 21) < table_key
            {
                lp_cursor += 1;
            }
            let cached_table = leaf_pages
                .get(lp_cursor)
                .filter(|lp| (lp.base_virtual_address >> 21) == table_key)
                .map(|lp| lp.table_phys);
            let update = match cached_table {
                Some(table_phys) => {
                    // SAFETY: `table_phys` was recorded from this root under
                    // the active fork hold and mutation guard, so it remains
                    // pinned and non-huge for the entire pass.
                    let table = unsafe {
                        pager_fault_mapping::prepared_atomic_leaves(table_phys, 0, ENTRIES_PER_TABLE)
                    };
                    let mut res = Ok(());
                    for index in done..run_end {
                        let leaf = cloned_leaves.get_mut(index);
                        match pager_fault_mapping::update_fork_leaf_mode(
                            &table[p1_index(leaf.virtual_address)],
                            leaf.child_frame_phys,
                            PageTableFlags::empty(),
                            false,
                        ) {
                            Ok(old_flags) => {
                                leaf.parent_flags = old_flags;
                                done = index + 1;
                            }
                            Err(error) => {
                                res = Err(error);
                                break;
                            }
                        }
                    }
                    res
                }
                None => pager_fault_mapping::with_prepared_user_atomic_table(
                    self.root_phys(),
                    first,
                    |table| {
                        for index in done..run_end {
                            let leaf = cloned_leaves.get_mut(index);
                            leaf.parent_flags = pager_fault_mapping::update_fork_leaf_mode(
                                &table[p1_index(leaf.virtual_address)],
                                leaf.child_frame_phys,
                                PageTableFlags::empty(),
                                false,
                            )?;
                            // Only successful exact CASes are eligible for rollback.
                            done = index + 1;
                        }
                        Ok(())
                    },
                ),
            };
            if let Err(error) = update {
                restore_parent_flags(self, &cloned_leaves, done);
                fail!(error);
            }
            done = run_end;
        }

        if cloned_leaves.len == 0 {
            // SAFETY: no parent PTE changed since mutation admission. Any
            // huge demotion completed its own shootdown before admission;
            // the child has never been loaded on any CPU.
            unsafe { mutation.finish_without_flush() };
        } else {
            // Wait for every potentially writable parent translation.
            drop(mutation);
        }
        #[cfg(rustos_lifecycle_trace)]
        {
            use core::sync::atomic::{AtomicU64, Ordering};
            static SAMPLE: AtomicU64 = AtomicU64::new(0);
            let finished = kernel_hal::api::arch::clock::monotonic_nanos();
            // ORDERING: Relaxed diagnostic sampling only, never fork authority.
            if SAMPLE.fetch_add(1, Ordering::Relaxed).is_multiple_of(17) {
                for (name, a, b) in [
                    ("fork-setup-ns", demoted - started, scanned - demoted),
                    ("fork-alias-ns", aliased - scanned, copied - aliased),
                    ("fork-protect-ns", finished - copied, cloned_leaves.len as u64),
                    ("fork-share-count", shared_leaves, eager_leaves),
                ] {
                    crate::debug::record_milestone(crate::debug::LogCategory::Memory, name, a, b);
                }
            }
        }
        crate::debug::record_milestone(
            crate::debug::LogCategory::Memory,
            "fork-clone-leaves",
            shared_leaves,
            eager_leaves,
        );
        Ok(cloned)
    }

    /// Returns the child-side leaf page table covering `base_virtual_address`,
    /// creating the directory chain through the unified claim/CAS protocol.
    fn ensure_leaf_table(
        &mut self,
        base_virtual_address: u64,
    ) -> Result<PhysAddr, AddressSpaceError> {
        let virt = VirtAddr::new(base_virtual_address);
        validate_user_page_range(virt, 1)?;
        let root = self.root_phys();
        let root_phys = root.as_u64();
        let pdpt = ensure_next_table(root_phys, root, p4_index(virt))?;
        let pd = ensure_next_table(root_phys, pdpt, p3_index(virt))?;
        ensure_next_table(root_phys, pd, p2_index(virt))
    }

    pub fn alloc_user_bytes(
        &mut self,
        byte_len: usize,
        flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        let page_count = byte_len_to_page_count(byte_len)?;
        self.alloc_user_pages(page_count, flags)
    }

    pub fn alloc_user_pages(
        &mut self,
        page_count: usize,
        flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        if page_count == 0 {
            return Err(AddressSpaceError::ZeroSizedAllocation);
        }

        let start = align_up(self.next_user_addr, PAGE_4KIB_U64)
            .ok_or(AddressSpaceError::AddressOverflow)?;
        let region = self.map_zeroed_user_pages_at(VirtAddr::new(start), page_count, flags)?;
        self.next_user_addr = region.end().as_u64();
        Ok(region)
    }

    pub fn map_zeroed_user_bytes_at(
        &mut self,
        start: VirtAddr,
        byte_len: usize,
        flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        let page_count = byte_len_to_page_count(byte_len)?;
        self.map_zeroed_user_pages_at(start, page_count, flags)
    }

    pub fn map_zeroed_user_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
        flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        validate_user_page_range(start, page_count)?;

        let page_flags = self.normalize_owned_user_page_flags(flags)? | ROOT_OWNED_USER_LEAF;
        let mut mapped = huge::ZeroedMapLog::with_page_capacity(page_count)?;
        let mut mutation: Option<AddressSpaceMutationGuard> = None;

        let mut frame_buffer = [PhysAddr::new(0); FRAME_BATCH_CHUNK];
        let mut frame_buffer_len = 0usize;
        let mut frame_buffer_pos = 0usize;
        let mut leaf_table: Option<(u64, PhysAddr)> = None;
        let huge_eligible = huge::huge_flags_eligible(page_flags);

        let mut page_index = 0usize;
        while page_index < page_count {
            let virt = page_addr(start, page_index)?;
            if huge_eligible
                && frame_buffer_pos == frame_buffer_len
                && virt.as_u64().is_multiple_of(ANON_HUGE_BYTES)
                && page_count - page_index >= huge::HUGE_PAGES
                && mapped.huge.try_reserve(1).is_ok()
            {
                if let Some(block) =
                    huge::try_map_owned_anon_huge_block(self, virt, page_flags, &mut mutation)
                {
                    mapped.huge.push(block);
                    leaf_table = None;
                    page_index += huge::HUGE_PAGES;
                    continue;
                }
            }
            let block = virt.as_u64() / ANON_HUGE_BYTES;
            if mutation.is_none() {
                mutation = Some(begin_address_space_mutation(self.root_phys()));
            }
            let pt_phys = match leaf_table {
                Some((previous, table)) if previous == block => table,
                _ => match self.ensure_leaf_table(virt.as_u64()) {
                    Ok(table) => {
                        leaf_table = Some((block, table));
                        table
                    }
                    Err(error) => {
                        free_frame_buffer_tail(&frame_buffer[frame_buffer_pos..frame_buffer_len]);
                        let guard = mutation.take().unwrap_or_else(|| {
                            begin_address_space_mutation(self.root_phys())
                        });
                        mapped.rollback(self, guard);
                        return Err(if error == AddressSpaceError::HugePageConflict {
                            AddressSpaceError::AlreadyMapped
                        } else {
                            error
                        });
                    }
                },
            };
            if pager_fault_mapping::read_user_pt_entry_word(pt_phys, p1_index(virt)) != 0 {
                free_frame_buffer_tail(&frame_buffer[frame_buffer_pos..frame_buffer_len]);
                let guard = mutation
                    .take()
                    .unwrap_or_else(|| begin_address_space_mutation(self.root_phys()));
                mapped.rollback(self, guard);
                return Err(AddressSpaceError::AlreadyMapped);
            }

            if frame_buffer_pos == frame_buffer_len {
                // Release the stripe guard while allocating and zeroing this
                // batch so unrelated address spaces sharing the stripe proceed.
                if let Some(guard) = mutation.take() {
                    // SAFETY: only absent directories and zero->present leaves were installed.
                    unsafe { guard.finish_without_flush() };
                }
                let want = (page_count - page_index).min(FRAME_BATCH_CHUNK);
                // Admit the whole batch before drawing frames: a refusal then
                // costs no allocation and unwinds like any out-of-frames case.
                if !phys::root_admits(self.pml4_frame_phys, want as u64) {
                    let guard = begin_address_space_mutation(self.root_phys());
                    mapped.rollback(self, guard);
                    return Err(AddressSpaceError::OutOfFrames);
                }
                let n = phys::try_pop_zeroed_frames_batch(&mut frame_buffer[..want]);
                let prezeroed = n > 0;
                frame_buffer_len = if n > 0 { n } else { phys::alloc_frames_batch_user(&mut frame_buffer[..want]) };
                frame_buffer_pos = 0;
                if frame_buffer_len == 0 {
                    let guard = begin_address_space_mutation(self.root_phys());
                    mapped.rollback(self, guard);
                    return Err(AddressSpaceError::OutOfFrames);
                }
                if !prezeroed {
                    for &frame in &frame_buffer[..frame_buffer_len] {
                        // SAFETY: exclusively owned batch frame not yet claimed or mapped.
                        unsafe {
                            ptr::write_bytes(higher_half_ptr(frame), 0, PAGE_4KIB);
                        }
                    }
                }
            }
            if mutation.is_none() {
                mutation = Some(begin_address_space_mutation(self.root_phys()));
            }
            let frame_phys = frame_buffer[frame_buffer_pos];
            frame_buffer_pos += 1;

            let virtual_address = virt.as_u64();
            if let Err(error) = data_claim_result(phys::claim_data_leaf(self.pml4_frame_phys, virtual_address, frame_phys.as_u64())) {
                phys::free_frame(frame_phys);
                free_frame_buffer_tail(&frame_buffer[frame_buffer_pos..frame_buffer_len]);
                let guard = mutation.take().unwrap_or_else(|| begin_address_space_mutation(self.root_phys()));
                mapped.rollback(self, guard);
                return Err(error);
            }
            if let Err(err) = map_user_leaf_in_table(pt_phys, virt, frame_phys, page_flags) {
                phys::cancel_data_leaf(self.pml4_frame_phys, virtual_address, frame_phys.as_u64());
                phys::free_frame(frame_phys);
                free_frame_buffer_tail(&frame_buffer[frame_buffer_pos..frame_buffer_len]);
                let guard = mutation.take().unwrap_or_else(|| begin_address_space_mutation(self.root_phys()));
                mapped.rollback(self, guard);
                return Err(err);
            }
            phys::publish_data_leaf(self.pml4_frame_phys, virtual_address, frame_phys.as_u64());
            mapped.pages.push((virt, frame_phys.as_u64()));
            page_index += 1;
        }

        // SAFETY: this successful transaction only installed zero-to-present
        // leaves and directories. Rollback paths retain the reclaim barrier.
        if let Some(guard) = mutation.take() {
            unsafe { guard.finish_without_flush(); }
        }
        Ok(UserRegion { start, page_count })
    }

    pub fn map_existing_user_pages_at(
        &mut self,
        start: VirtAddr,
        frames: &[u64],
        flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        self.map_existing_user_pages_at_with_leaf_flags(
            start,
            frames,
            flags,
            PageTableFlags::empty(),
        )
    }

    /// Map page-aligned pre-owned frames with the x86 4-KiB PAT selector.
    /// The caller must ensure every alias of these external frames uses the
    /// same write-combine memory type.
    pub fn map_existing_user_pages_at_write_combine(
        &mut self,
        start: VirtAddr,
        frames: &[u64],
        flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        self.map_existing_user_pages_at_with_leaf_flags(
            start,
            frames,
            flags,
            PageTableFlags::HUGE_PAGE,
        )
    }

    fn map_existing_user_pages_at_with_leaf_flags(
        &mut self,
        start: VirtAddr,
        frames: &[u64],
        flags: PageTableFlags,
        leaf_flags: PageTableFlags,
    ) -> Result<UserRegion, AddressSpaceError> {
        if frames.is_empty() {
            return Err(AddressSpaceError::ZeroSizedAllocation);
        }

        validate_user_page_range(start, frames.len())?;
        // The frames are external (a lease, memfd or device aperture), so each
        // must be an encodable leaf target before any PTE changes: an unaligned
        // address makes `set_addr` panic and a too-wide one is a reserved-bit
        // fault the first time the process touches the page.
        let addressable_limit = super::cache_attributes::max_physical_address();
        if frames
            .iter()
            .any(|&frame| !external_frame_is_encodable(frame, addressable_limit))
        {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        let page_flags = normalize_user_page_flags(flags)? | leaf_flags;
        let mut mapped_pages = Vec::new();
        mapped_pages
            .try_reserve_exact(frames.len())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        let mutation = begin_address_space_mutation(self.root_phys());
        let mut leaf_table: Option<(u64, PhysAddr)> = None;

        for (page_index, frame_phys) in frames.iter().copied().enumerate() {
            let virt = page_addr(start, page_index)?;
            let block = virt.as_u64() / ANON_HUGE_BYTES;
            let pt_phys = match leaf_table {
                Some((previous, table)) if previous == block => table,
                _ => match self.ensure_leaf_table(virt.as_u64()) {
                    Ok(table) => { leaf_table = Some((block, table)); table }
                    Err(error) => {
                        rollback_external_user_pages(self, &mapped_pages, mutation);
                        return Err(if error == AddressSpaceError::HugePageConflict {
                            AddressSpaceError::AlreadyMapped
                        } else { error });
                    }
                },
            };
            if let Err(err) = map_user_leaf_in_table(pt_phys, virt, PhysAddr::new(frame_phys), page_flags) {
                rollback_external_user_pages(self, &mapped_pages, mutation);
                return Err(err);
            }
            mapped_pages.push(virt);
        }

        // SAFETY: only absent leaves/directories were published; borrowed
        // backing remains held by the caller. Failure uses rollback's flush.
        unsafe { mutation.finish_without_flush(); }
        Ok(UserRegion {
            start,
            page_count: frames.len(),
        })
    }

    pub fn unmap_user_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<usize, AddressSpaceError> {
        self.demote_user_huge_pages(start, page_count)?;
        let frames = plan_user_page_unmap(start, page_count, |virt| {
            let phys = self
                .translate_user(virt)
                .ok_or(AddressSpaceError::NotMapped)?;
            if phys.as_u64() % PAGE_4KIB_U64 != 0
                || !phys::data_leaf_is_owned(self.pml4_frame_phys, virt.as_u64(), phys.as_u64())
            {
                return Err(AddressSpaceError::InvalidFrameOwnership);
            }
            Ok(phys)
        })?;
        let mut reusable_frames = Vec::new();
        reusable_frames
            .try_reserve_exact(frames.len())
            .map_err(|_| AddressSpaceError::OutOfFrames)?;

        let mutation = begin_address_space_mutation(self.root_phys());
        // Removed pages are a prefix; a failure stops the loop and the prefix is
        // still released through the reclaim barrier before the error returns.
        let mut removed = 0usize;
        let mut failure = None;
        for (page_index, frame_phys) in frames.iter().copied().enumerate() {
            // `plan_user_page_unmap` validated `[start, start + page_count * 4096)`.
            let virtual_address = start.as_u64() + (page_index as u64) * PAGE_4KIB_U64;
            match self.unmap_user_page(VirtAddr::new(virtual_address)) {
                Some(unmapped) => {
                    debug_assert_eq!(unmapped.as_u64(), frame_phys);
                    removed += 1;
                }
                None => {
                    failure = Some(AddressSpaceError::NotMapped);
                    break;
                }
            }
        }
        let _flushed_mutation = mutation.flush_for_reclaim();

        for (page_index, frame_phys) in frames[..removed].iter().copied().enumerate() {
            // Same validated span as the withdrawal loop above.
            let virtual_address = start.as_u64() + (page_index as u64) * PAGE_4KIB_U64;
            match phys::release_data_leaf(self.pml4_frame_phys, virtual_address, frame_phys) {
                Some(phys::DataLeafRelease::FrameReusable) => {
                    reusable_frames.push(frame_phys);
                }
                Some(phys::DataLeafRelease::FrameRetained) => {}
                None => panic!("unmapped data leaf lost exact descriptor ownership"),
            }
        }
        free_removed_frames_exact(&reusable_frames);
        match failure {
            Some(error) => Err(error),
            None => Ok(page_count),
        }
    }

    pub fn protect_user_bytes(
        &mut self,
        start: VirtAddr,
        byte_len: usize,
        flags: PageTableFlags,
    ) -> Result<(), AddressSpaceError> {
        let page_count = byte_len_to_page_count(byte_len)?;
        self.protect_user_pages_at(start, page_count, flags)
    }

    pub fn protect_user_pages_at(
        &mut self,
        start: VirtAddr,
        page_count: usize,
        flags: PageTableFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(start, page_count)?;
        let page_flags = self.normalize_owned_user_page_flags(flags)?;
        if page_count == 0 {
            return Ok(());
        }

        // Fast path for non-writable single-PT protections (e.g. `PROT_READ` /
        // `PROT_NONE`): one walk validates presence, demotes any huge PDE, and
        // updates every leaf in place instead of walking 4 levels three times.
        let start_p1 = p1_index(start);
        if !page_flags.contains(PageTableFlags::WRITABLE) && page_count <= 512 - start_p1 {
            // SAFETY: `root_phys` is this address space's own live PML4; `&mut self`
            // excludes other normal-time writers.
            let root = unsafe { kernel_vm::phys_to_table_mut(self.root_phys()) };
            let pml4_entry = &root[p4_index(start)];
            if pml4_entry.is_unused() || pml4_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                return Err(AddressSpaceError::NotMapped);
            }
            let pdpt = unsafe { kernel_vm::phys_to_table_mut(pml4_entry.addr()) };
            let pdpt_entry = &pdpt[p3_index(start)];
            if pdpt_entry.is_unused() || pdpt_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                return Err(AddressSpaceError::NotMapped);
            }
            let pdpt_phys = pdpt_entry.addr();
            let pd = unsafe { kernel_vm::phys_to_table_mut(pdpt_phys) };
            let pd_entry = &pd[p2_index(start)];
            if pd_entry.is_unused() {
                return Err(AddressSpaceError::NotMapped);
            }
            let pt_phys = if pd_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                self.demote_user_huge_pages(start, page_count)?;
                let pd = unsafe { kernel_vm::phys_to_table_mut(pdpt_phys) };
                pd[p2_index(start)].addr()
            } else {
                pd_entry.addr()
            };
            for index in start_p1..start_p1 + page_count {
                if pager_fault_mapping::read_user_pt_entry_word(pt_phys, index) == 0 {
                    return Err(AddressSpaceError::NotMapped);
                }
            }
            let _mutation = begin_address_space_mutation(self.root_phys());
            pager_fault_mapping::protect_mapped_leaf_chunk(pt_phys, start_p1, page_count, page_flags)?;
            return Ok(());
        }

        if !self.all_user_pages_present(start, page_count) {
            return Err(AddressSpaceError::NotMapped);
        }

        // RWX must never elevate an external/shared/DMA frame. Immutable
        // private aliases are eligible only through transactional copy below.
        if page_flags.contains(PageTableFlags::WRITABLE) && !page_flags.contains(PageTableFlags::NO_EXECUTE) {
            for index in 0..page_count {
                let va = page_addr(start, index)?;
                let (_, old) = self.translate_user_with_flags(va).ok_or(AddressSpaceError::NotMapped)?;
                if !old.contains(ROOT_OWNED_USER_LEAF)
                    && !self.immutable_overlaps(va.as_u64(), va.as_u64() + 1)
                {
                    return Err(AddressSpaceError::ProtectionViolation);
                }
            }
        }
        self.demote_user_huge_pages(start, page_count)?;

        // Private immutable aliases must become owned copies before a write
        // upgrade. Complete-span validation above precedes all allocation/PTEs.
        if page_flags.contains(PageTableFlags::WRITABLE) {
            self.privatize_immutable_pages(start, page_count)?;
        }
        let _mutation = begin_address_space_mutation(self.root_phys());
        let mut done = 0_usize;
        while done < page_count {
            let chunk_start = page_addr(start, done)?;
            let p1 = p1_index(chunk_start);
            let chunk = (512 - p1).min(page_count - done);
            pager_fault_mapping::with_prepared_user_leaf_table(
                self.root_phys(),
                chunk_start,
                |pt_phys| pager_fault_mapping::protect_mapped_leaf_chunk(pt_phys, p1, chunk, page_flags),
            )?;
            done += chunk;
        }

        Ok(())
    }

    pub fn ensure_user_region_mapped(
        &self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<(), AddressSpaceError> {
        match self.first_unmapped_user_page(start, page_count)? {
            Some(_) => Err(AddressSpaceError::NotMapped),
            None => Ok(()),
        }
    }

    pub fn translate_user(&self, virt: VirtAddr) -> Option<PhysAddr> {
        if !is_user_addr(virt.as_u64()) {
            return None;
        }

        let (phys, _) = self.translate_user_with_flags(virt)?;
        Some(phys)
    }

    pub fn translate_user_with_flags(&self, virt: VirtAddr) -> Option<(PhysAddr, PageTableFlags)> {
        if !is_user_addr(virt.as_u64()) {
            return None;
        }
        use pager_fault_mapping::{classify_user_table_entry, read_user_pt_entry_word};
        const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
        let pdpt = read_user_table_entry(self.root_phys(), p4_index(virt)).ok()??;
        let pd = read_user_table_entry(pdpt, p3_index(virt)).ok()??;
        // One atomic snapshot decides whether this is a PT or a 2 MiB leaf.
        // An exception may publish an absent directory without taking the
        // process-state lock, so flags and address must come from one load.
        let directory = read_user_pt_entry_word(pd, p2_index(virt));
        if directory == 0 {
            return None;
        }
        if directory & PageTableFlags::HUGE_PAGE.bits() != 0 {
            let leaf = huge::decode_huge_leaf(directory).ok()?;
            return Some((
                PhysAddr::new(leaf.head + (virt.as_u64() & (ANON_HUGE_BYTES - 1))),
                leaf.page_flags,
            ));
        }
        let table = classify_user_table_entry(directory).ok()?;
        let leaf = read_user_pt_entry_word(table, p1_index(virt));
        if leaf == 0 {
            return None;
        }
        let offset = virt.as_u64() & (PAGE_4KIB_U64 - 1);
        Some((
            PhysAddr::new((leaf & ADDR_MASK) + offset),
            PageTableFlags::from_bits_truncate(leaf),
        ))
    }

    fn root_table_ref(&self) -> &'static PageTable {
        // SAFETY: `root_phys` is this address space's own PML4 frame, allocated in `new`
        // and live until retirement, so the direct-map alias is a valid 4 KiB table.
        unsafe { kernel_vm::phys_to_table_ref(self.root_phys()) }
    }

    fn map_user_page(
        &mut self,
        virt: VirtAddr,
        phys: PhysAddr,
        flags: PageTableFlags,
    ) -> Result<(), AddressSpaceError> {
        validate_user_page_range(virt, 1)?;

        let pml4_phys = self.root_phys();
        let root_phys = pml4_phys.as_u64();
        let pdpt_phys = ensure_next_table(root_phys, pml4_phys, p4_index(virt))?;
        let pd_phys = ensure_next_table(root_phys, pdpt_phys, p3_index(virt))?;
        let pt_phys = ensure_next_table(root_phys, pd_phys, p2_index(virt))?;
        map_user_leaf_in_table(pt_phys, virt, phys, flags)
    }

    fn all_user_pages_present(&self, start: VirtAddr, page_count: usize) -> bool {
        self.first_unmapped_user_page(start, page_count) == Ok(None)
    }

    fn unmap_user_page(&mut self, virt: VirtAddr) -> Option<PhysAddr> {
        if !is_user_addr(virt.as_u64()) {
            return None;
        }

        // SAFETY: `root_phys` is this address space's own PML4 frame, allocated in `new`
        // and live until retirement; `&mut self` plus the mutation guard exclude other
        // normal-time writers (the exception-time installer only CASes empty entries).
        let root = unsafe { kernel_vm::phys_to_table_mut(self.root_phys()) };
        let pml4_entry = &mut root[p4_index(virt)];
        if pml4_entry.is_unused() || pml4_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            return None;
        }

        // SAFETY: the entry above was checked present and non-huge, so `addr()` names a
        // kernel-allocated 4 KiB table frame in the direct map. `&mut self` plus the
        // address-space mutation guard exclude other normal-time writers; the only
        // concurrent writer is the exception-time installer's unused -> table CAS.
        let pdpt = unsafe { kernel_vm::phys_to_table_mut(pml4_entry.addr()) };
        let pdpt_entry = &mut pdpt[p3_index(virt)];
        if pdpt_entry.is_unused() || pdpt_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            return None;
        }

        // SAFETY: the entry above was checked present and non-huge, so `addr()` names a
        // kernel-allocated 4 KiB table frame in the direct map. `&mut self` plus the
        // address-space mutation guard exclude other normal-time writers; the only
        // concurrent writer is the exception-time installer's unused -> table CAS.
        let pd = unsafe { kernel_vm::phys_to_table_mut(pdpt_entry.addr()) };
        let pd_entry = &mut pd[p2_index(virt)];
        if pd_entry.is_unused() || pd_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            return None;
        }

        // SAFETY: the entry above was checked present and non-huge, so `addr()` names a
        // kernel-allocated 4 KiB table frame in the direct map. `&mut self` plus the
        // address-space mutation guard exclude other normal-time writers; the only
        // concurrent writer is the exception-time installer's unused -> table CAS.
        let pt = unsafe { kernel_vm::phys_to_table_mut(pd_entry.addr()) };
        let pt_entry = &mut pt[p1_index(virt)];
        if pt_entry.is_unused() {
            return None;
        }

        let frame_phys = pt_entry.addr();
        pt_entry.set_unused();
        // The caller holds the mutation guard until its batched shootdown;
        // no backing frame can be released before that acknowledgement.
        Some(frame_phys)
    }
}

/// The caller retains a prepared PT and mutation ownership for this address.
/// Reusing it for an entire 2 MiB chunk avoids two root-to-leaf walks per page.
/// The zero-to-present CAS also arbitrates with exception-time installers.
fn map_user_leaf_in_table(
    table: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
    flags: PageTableFlags,
) -> Result<(), AddressSpaceError> {
    use core::sync::atomic::Ordering;
    pager_fault_mapping::with_user_table_entry_atomic(table, p1_index(virt), |entry| {
        // ORDERING: release publishes initialized data before the present PTE;
        // acquire on failure observes a competing fault's complete leaf.
        entry.compare_exchange(0, phys.as_u64() | flags.bits(), Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| AddressSpaceError::AlreadyMapped)
    })
}

/// Membership test over sorted, disjoint regions for queries issued in
/// ascending address order; each query resumes where the last one stopped, so
/// a whole fork walk is linear in `regions + leaves` instead of a binary
/// search per leaf.
/// Caches upper paging-level lookups (`PML4 -> PDPT -> PD`) across ascending
/// or spatially local 2 MiB leaf-table creations on one address space.
pub(super) struct LeafTableCache {
    p4: usize,
    pdpt: Option<PhysAddr>,
    p3: usize,
    pd: Option<PhysAddr>,
}

impl LeafTableCache {
    pub(super) const fn new() -> Self {
        Self {
            p4: usize::MAX,
            pdpt: None,
            p3: usize::MAX,
            pd: None,
        }
    }

    pub(super) fn ensure(
        &mut self,
        space: &mut ProcessAddressSpace,
        base_virtual_address: u64,
    ) -> Result<PhysAddr, AddressSpaceError> {
        let virt = VirtAddr::new(base_virtual_address);
        validate_user_page_range(virt, 1)?;
        let root = space.root_phys();
        let root_phys = root.as_u64();
        let p4 = p4_index(virt);
        let pdpt = match self.pdpt {
            Some(table) if self.p4 == p4 => table,
            _ => {
                let table = ensure_next_table(root_phys, root, p4)?;
                self.p4 = p4;
                self.pdpt = Some(table);
                self.p3 = usize::MAX;
                self.pd = None;
                table
            }
        };
        let p3 = p3_index(virt);
        let pd = match self.pd {
            Some(table) if self.p3 == p3 => table,
            _ => {
                let table = ensure_next_table(root_phys, pdpt, p3)?;
                self.p3 = p3;
                self.pd = Some(table);
                table
            }
        };
        ensure_next_table(root_phys, pd, p2_index(virt))
    }
}

struct RegionCursor<'a> {
    regions: &'a [UserRegion],
    index: usize,
}

impl<'a> RegionCursor<'a> {
    fn new(regions: &'a [UserRegion]) -> Self {
        Self { regions, index: 0 }
    }

    fn contains(&mut self, address: u64) -> bool {
        while self
            .regions
            .get(self.index)
            .is_some_and(|region| region.end().as_u64() <= address)
        {
            self.index += 1;
        }
        self.regions
            .get(self.index)
            .is_some_and(|region| region.start.as_u64() <= address)
    }

    /// True when one region completely covers `[start, end)`. Advances past
    /// regions ending at or before `start`, leaving the covering region active.
    fn covers_span(&mut self, start: u64, end: u64) -> bool {
        while self
            .regions
            .get(self.index)
            .is_some_and(|region| region.end().as_u64() <= start)
        {
            self.index += 1;
        }
        self.regions
            .get(self.index)
            .is_some_and(|region| region.start.as_u64() <= start && region.end().as_u64() >= end)
    }
}

/// Re-installs the pre-fork flags of every parent leaf that pass 2 already
/// downgraded (`leaves` is exactly that prefix).
fn restore_parent_flags(space: &mut ProcessAddressSpace, leaves: &ForkJournal<ClonedLeaf>, done: usize) {
    for leaf in (0..done).rev().map(|index| leaves.get(index)) {
        if let Err(err) = pager_fault_mapping::with_prepared_user_leaf_atomic(
            space.root_phys(),
            leaf.virtual_address,
            |entry| {
                pager_fault_mapping::update_fork_leaf_mode(
                    entry,
                    leaf.child_frame_phys,
                    leaf.parent_flags,
                    true,
                )
            },
        ) {
            panic!(
                "fork COW rollback lost exact parent leaf root={:#x} va={:#x} frame={:#x}: {err:?}",
                space.root_phys().as_u64(),
                leaf.virtual_address.as_u64(),
                leaf.child_frame_phys
            );
        }
    }
}

fn rollback_cloned_leaves(
    space: &mut ProcessAddressSpace,
    pages: &[pager_fault_mapping::LeafTablePage],
    leaves: &ForkJournal<ClonedLeaf>,
) {
    // The unpublished child's owned PTEs are themselves a reverse journal.
    // Immutable aliases are not root-owned. Only a parent mode change can
    // require undoing an exclusive -> shared descriptor conversion.
    let mut remaining = leaves.len;
    for page in pages.iter().rev() {
        let Some(child_table) = page.child_table else { continue };
        // SAFETY: the unpublished child exclusively owns this prepared PT;
        // no CPU can walk it and no fault installer can target it.
        let table = unsafe { kernel_vm::phys_to_table_mut(child_table) };
        for slot in (0..ENTRIES_PER_TABLE).rev() {
            let entry = &mut table[slot];
            let flags = entry.flags();
            if !flags.contains(ROOT_OWNED_USER_LEAF) {
                continue;
            }
            let va = page.base_virtual_address | ((slot as u64) << 12);
            let frame = entry.addr();
            entry.set_unused();
            if remaining != 0 && leaves.get(remaining - 1).virtual_address.as_u64() == va {
                remaining -= 1;
                let leaf = leaves.get(remaining);
                assert_eq!(frame.as_u64(), leaf.child_frame_phys);
                assert!(phys::rollback_shared_alias(leaf.shared_alias), "fork rollback lost alias");
                continue;
            }
            let released = phys::release_data_leaf(space.pml4_frame_phys, va, frame.as_u64());
            if flags.contains(COW_USER_LEAF) {
                // The parent still holds this exact inherited mapping. A third
                // root may have retired and promoted the child alias inline.
                assert_eq!(released, Some(phys::DataLeafRelease::FrameRetained));
            } else {
                assert_eq!(released, Some(phys::DataLeafRelease::FrameReusable));
                phys::free_frame(frame);
            }
        }
    }
    assert_eq!(remaining, 0, "fork rollback lost a journalled child leaf");
}

fn ensure_next_table(
    root_phys: u64,
    parent_phys: PhysAddr,
    index: usize,
) -> Result<PhysAddr, AddressSpaceError> {
    if let Some(child) = read_user_table_entry(parent_phys, index)? {
        return Ok(child);
    }

    let Some(table_phys) = phys::alloc_frame_user() else {
        return Err(AddressSpaceError::OutOfFrames);
    };
    // SAFETY: `table_phys` is a fresh exclusive frame from `alloc_frame_user`, direct-
    // mapped and not yet linked into any table, so zeroing it as a `PageTable`
    // cannot alias another reference and precedes the publishing CAS below.
    unsafe {
        kernel_vm::phys_to_table_mut(table_phys).zero();
    }
    // Every dynamically published user table, regardless of whether a normal
    // mapper or an IRQ-off fault won the directory CAS, has one root-owned
    // descriptor. The claim precedes publication so a reachable table never
    // exists outside that ledger.
    match phys::claim_lazy_table_record(root_phys, table_phys.as_u64()) {
        phys::TableClaim::Claimed => {}
        // The Job's page-table budget refuses like a frame-allocation failure.
        phys::TableClaim::Quota => {
            let _ = phys::try_free_frame(table_phys);
            return Err(AddressSpaceError::OutOfFrames);
        }
        phys::TableClaim::Invalid => {
            let _ = phys::try_free_frame(table_phys);
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
    }

    // The mutation guard excludes every other normal-time writer, but not the
    // exception-time installer, which publishes tables for a pager VMA that can
    // share this 2 MiB block. The CAS is what makes the two agree on one table.
    match publish_user_table_entry(
        parent_phys,
        index,
        table_phys,
        user_table_flags() | ROOT_OWNED_USER_TABLE,
    ) {
        Ok((child, true)) => {
            phys::publish_lazy_table_record(root_phys, table_phys.as_u64());
            Ok(child)
        }
        Ok((child, false)) => {
            phys::cancel_lazy_table_record(root_phys, table_phys.as_u64());
            let _ = phys::try_free_frame(table_phys);
            Ok(child)
        }
        Err(err) => {
            phys::cancel_lazy_table_record(root_phys, table_phys.as_u64());
            let _ = phys::try_free_frame(table_phys);
            Err(err)
        }
    }
}

fn validate_user_page_range(start: VirtAddr, page_count: usize) -> Result<(), AddressSpaceError> {
    if page_count == 0 {
        return Err(AddressSpaceError::ZeroSizedAllocation);
    }
    if !is_page_aligned(start.as_u64()) {
        return Err(AddressSpaceError::AddressNotPageAligned);
    }
    if !is_user_addr(start.as_u64()) {
        return Err(AddressSpaceError::AddressOutOfRange);
    }

    let span = (page_count as u64)
        .checked_mul(PAGE_4KIB_U64)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    let end = start
        .as_u64()
        .checked_add(span)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    if end > USER_SPACE_END_EXCLUSIVE {
        return Err(AddressSpaceError::AddressOutOfRange);
    }

    Ok(())
}

#[cfg(test)]
fn validate_protection_span<F>(page_count: usize, mut page_is_present: F) -> bool
where
    F: FnMut(usize) -> bool,
{
    (0..page_count).all(&mut page_is_present)
}

fn plan_user_page_unmap(
    start: VirtAddr,
    page_count: usize,
    mut resolve_owned: impl FnMut(VirtAddr) -> Result<PhysAddr, AddressSpaceError>,
) -> Result<Vec<u64>, AddressSpaceError> {
    validate_user_page_range(start, page_count)?;
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(page_count)
        .map_err(|_| AddressSpaceError::OutOfFrames)?;
    for page_index in 0..page_count {
        let virt = page_addr(start, page_index)?;
        let phys = resolve_owned(virt)?;
        frames.push(phys.as_u64());
    }
    Ok(frames)
}

/// Whether `frame` is a page-aligned frame wholly below the CPU's physical
/// address ceiling (`limit` is exclusive).
fn external_frame_is_encodable(frame: u64, limit: u64) -> bool {
    frame.is_multiple_of(PAGE_4KIB_U64)
        && frame
            .checked_add(PAGE_4KIB_U64)
            .is_some_and(|end| end <= limit)
}

fn byte_len_to_page_count(byte_len: usize) -> Result<usize, AddressSpaceError> {
    if byte_len == 0 {
        return Err(AddressSpaceError::ZeroSizedAllocation);
    }

    let rounded = byte_len
        .checked_add(PAGE_4KIB - 1)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    Ok(rounded / PAGE_4KIB)
}

fn page_addr(start: VirtAddr, page_index: usize) -> Result<VirtAddr, AddressSpaceError> {
    let delta = (page_index as u64)
        .checked_mul(PAGE_4KIB_U64)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    let addr = start
        .as_u64()
        .checked_add(delta)
        .ok_or(AddressSpaceError::AddressOverflow)?;
    Ok(VirtAddr::new(addr))
}

#[derive(Clone, Copy)]
enum UserBufferAccess {
    Read,
    Write,
}

fn validate_user_page_access(
    flags: PageTableFlags,
    access: UserBufferAccess,
) -> Result<(), AddressSpaceError> {
    let required = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if !flags.contains(required) {
        return Err(AddressSpaceError::ProtectionViolation);
    }

    if matches!(access, UserBufferAccess::Write) && !flags.contains(PageTableFlags::WRITABLE) {
        return Err(AddressSpaceError::ProtectionViolation);
    }

    Ok(())
}

fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value & !(align - 1)
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    value
        .checked_add(align - 1)
        .map(|aligned| aligned & !(align - 1))
}

fn is_page_aligned(addr: u64) -> bool {
    addr & (PAGE_4KIB_U64 - 1) == 0
}

fn is_user_addr(addr: u64) -> bool {
    (USER_SPACE_BASE..USER_SPACE_END_EXCLUSIVE).contains(&addr)
}

fn p4_index(virt: VirtAddr) -> usize {
    ((virt.as_u64() >> 39) & 0x1ff) as usize
}

fn p3_index(virt: VirtAddr) -> usize {
    ((virt.as_u64() >> 30) & 0x1ff) as usize
}

fn p2_index(virt: VirtAddr) -> usize {
    ((virt.as_u64() >> 21) & 0x1ff) as usize
}

fn p1_index(virt: VirtAddr) -> usize {
    ((virt.as_u64() >> 12) & 0x1ff) as usize
}

fn user_table_flags() -> PageTableFlags {
    PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE
}

fn normalize_user_page_flags(flags: PageTableFlags) -> Result<PageTableFlags, AddressSpaceError> {
    normalize_user_page_flags_with_policy(flags, ExecMemoryPolicy::StrictWx)
}

fn normalize_user_page_flags_with_policy(flags: PageTableFlags, policy: ExecMemoryPolicy) -> Result<PageTableFlags, AddressSpaceError> {
    if flags.contains(PageTableFlags::HUGE_PAGE) {
        return Err(AddressSpaceError::HugePageConflict);
    }
    if !policy.permits(flags.contains(PageTableFlags::WRITABLE), !flags.contains(PageTableFlags::NO_EXECUTE)) {
        return Err(AddressSpaceError::ProtectionViolation);
    }

    if flags.contains(GUARD_USER_LEAF) && !flags.contains(USER_INACCESSIBLE_LEAF) {
        return Err(AddressSpaceError::ProtectionViolation);
    }
    if flags.contains(USER_INACCESSIBLE_LEAF) {
        if flags.contains(PageTableFlags::WRITABLE) || !flags.contains(PageTableFlags::NO_EXECUTE) {
            return Err(AddressSpaceError::ProtectionViolation);
        }
        Ok((flags | PageTableFlags::PRESENT).difference(PageTableFlags::USER_ACCESSIBLE))
    } else {
        Ok(flags | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
    }
}

fn protect_4k_leaf_flags(existing: PageTableFlags, requested: PageTableFlags) -> PageTableFlags {
    // Bit 7 is PAT, not the directory's page-size bit, on an existing 4 KiB PTE.
    let preserved = requested | (existing & (PageTableFlags::HUGE_PAGE
        | PageTableFlags::ACCESSED | PageTableFlags::DIRTY
        | ROOT_OWNED_USER_LEAF | COW_USER_LEAF));
    if existing.contains(COW_USER_LEAF) {
        preserved.difference(PageTableFlags::WRITABLE)
    } else {
        preserved
    }
}

fn higher_half_ptr(phys: PhysAddr) -> *mut u8 {
    kernel_vm::higher_half_addr(phys.as_u64()) as *mut u8
}

/// Boot-time proof that a Job's page-table budget actually binds in the real
/// allocator: the root and one directory fit, the next table is refused with
/// `OutOfFrames`, and lifting the limit lets the same mapping succeed. Uses the
/// last charge group, which no Job can hold this early; its retirement drains
/// the charge later and the job layer waits for that before reusing the slot.
fn kmem_limit_smoke() {
    use crate::memory::{charge, kmem_charge};

    const GROUP: usize = charge::CHARGE_GROUPS - 1;
    const TABLE_BYTES: u64 = 4096;
    kmem_charge::init_group(GROUP, None);
    let mut space = match ProcessAddressSpace::new() {
        Ok(space) => space,
        Err(err) => panic!("kmem smoke address space allocation failed: {err:?}"),
    };
    assert!(phys::bind_root_charge(space.root_phys().as_u64(), GROUP));
    assert_eq!(kmem_charge::usage(kmem_charge::Class::PageTable, GROUP), TABLE_BYTES);
    kmem_charge::set_limit(kmem_charge::Class::PageTable, GROUP, 2 * TABLE_BYTES);
    let flags = PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    let refused = space.alloc_user_bytes(4096, flags);
    let held = kmem_charge::usage(kmem_charge::Class::PageTable, GROUP);
    assert!(
        matches!(refused, Err(AddressSpaceError::OutOfFrames)),
        "page-table budget did not refuse the third frame: {refused:?}"
    );
    assert!(held <= 2 * TABLE_BYTES, "page-table usage {held} exceeds its limit");
    kmem_charge::set_limit(kmem_charge::Class::PageTable, GROUP, charge::UNLIMITED);
    if let Err(err) = space.alloc_user_bytes(4096, flags) {
        panic!("mapping failed after page-table budget was lifted: {err:?}");
    }
    // `println!` is compiled out of release images, so the proof is a milestone
    // (refused at `held` bytes, then mapped within the lifted budget).
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Memory,
        "kmem-page-table-limit-smoke",
        held,
        kmem_charge::usage(kmem_charge::Class::PageTable, GROUP),
    );
}

pub fn smoke_test() {
    use crate::debug;

    let mut space = match ProcessAddressSpace::new() {
        Ok(space) => space,
        Err(err) => panic!("process address space allocation failed: {err:?}"),
    };
    let region = match space
        .alloc_user_bytes(8192, PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
    {
        Ok(region) => region,
        Err(err) => panic!("process user region allocation failed: {err:?}"),
    };
    let sample = b"proc-paging-ok";
    if let Err(err) = space.copy_into_user(region.start, sample) {
        panic!("process user copy failed: {err:?}");
    }

    let Some(phys) = space.translate_user(region.start) else {
        panic!("process user translation failed for {:#x}", region.start.as_u64());
    };
    let mut probe = [0_u8; 14];
    // SAFETY: boot smoke test: `phys` is the frame just translated for the mapped
    // user page, direct-mapped and valid for `probe.len()` (14 <= 4096) bytes; the
    // destination is a local array, so the ranges are disjoint.
    unsafe {
        ptr::copy_nonoverlapping(
            higher_half_ptr(phys) as *const u8,
            probe.as_mut_ptr(),
            probe.len(),
        );
    }

    if probe != *sample {
        panic!("process paging smoke test data mismatch");
    }

    // Relocation moves the frame, its flags and its descriptor claim, copying
    // nothing; the old range must stop translating and the bytes stay put.
    let Some((_, before_flags)) = space.translate_user_with_flags(region.start) else {
        panic!("relocation source leaf missing at {:#x}", region.start.as_u64());
    };
    let relocated = VirtAddr::new(region.start.as_u64() + 0x1000_0000);
    let moved = match space.move_present_user_leaves_at(region.start, relocated, region.page_count) {
        Ok(moved) => moved,
        Err(err) => panic!("process leaf relocation failed: {err:?}"),
    };
    assert_eq!(moved, region.page_count, "relocation moved every resident leaf");
    assert!(
        space.translate_user(region.start).is_none(),
        "the old range must be vacant after relocation"
    );
    assert_eq!(
        space.translate_user_with_flags(relocated),
        Some((phys, before_flags)),
        "same frame, same protection at the new address"
    );
    assert!(phys::data_leaf_is_owned(space.pml4_frame_phys, relocated.as_u64(), phys.as_u64()));
    assert!(!phys::data_leaf_is_owned(space.pml4_frame_phys, region.start.as_u64(), phys.as_u64()));
    assert_eq!(
        space.move_present_user_leaves_at(relocated, region.start, region.page_count),
        Ok(region.page_count),
        "relocation back must restore the original mapping"
    );
    assert_eq!(space.translate_user(region.start), Some(phys));

    debug::println!(
        "Process paging smoke test passed: user_va={:#x}, phys={:#x}",
        region.start.as_u64(),
        phys.as_u64()
    );
    kmem_limit_smoke();
    immutable::smoke_test();
}

#[cfg(test)]
mod tests;
