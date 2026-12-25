//! Boot-sized physical-frame descriptors and bounded growable COW records.
//!
//! - **Owner:** `kernel-mm::phys` owns every descriptor role and mapping node.
//! - **Boundary:** A PTE may publish a frame only after its exact descriptor
//!   claim; retirement must reconcile both authorities.
//! - **Lifecycle:** Claim, publish, lock/replace, acknowledge, release, then
//!   return a reusable frame exactly once.
//! - **Concurrency:** Role words serialize shared aliases; root and mapping
//!   intrusive lists are mutated only while the corresponding role is locked.
//! - **Failure:** Capacity, identity, and stale-state failures leave the prior
//!   live descriptor unchanged and return unpublished metadata.
//! - **Forbidden:** No allocator or sleepable lock is entered by descriptor
//!   transitions, and no shared frame is reused before the final mapping ends.
//!   Only the cold replenisher allocates, outside all fork/mutation locks.
//! - **Evidence:** `CowFrameLifecycle`, `PageTableMapTransaction`, and focused
//!   frame-descriptor implementation mutations.

use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use super::PAGE_SIZE;
use crate::memory::{charge, kmem_charge};

mod anon_run;
mod api;
mod data_leaves;
mod encoding;
mod mapping_growth;
mod mapping_pool;
mod shared_alias;
mod tables;

pub use api::*;
use encoding::*;
pub use mapping_growth::MappingGrowth;
use mapping_growth::{GrowthDirectory, prepend_chain};

const GROWTH_RECORDS: usize = 16 * 1024;
const MAX_GROWTH_BLOCKS: usize = 64;

const ROLE_FREE: u64 = 0;
const ROLE_ROOT: u64 = 1;
const ROLE_LAZY_TABLE: u64 = 2;
const ROLE_EXCLUSIVE_DATA_CLAIMED: u64 = 3;
const ROLE_EXCLUSIVE_DATA_LIVE: u64 = 4;
const ROLE_SHARED_ANONYMOUS_LIVE: u64 = 6;
const ROLE_SHARED_ANONYMOUS_LOCKED: u64 = 7;
const ROLE_SHARED_PRIVATE_FILE_LIVE: u64 = 8;
const ROLE_SHARED_PRIVATE_FILE_LOCKED: u64 = 9;

const MAPPING_STATE_MASK: u64 = 0x3;
const MAPPING_STATE_FREE: u64 = 0;
const MAPPING_STATE_CLAIMED: u64 = 1;
const MAPPING_STATE_LIVE: u64 = 2;
const MAPPING_STATE_REPLACING: u64 = 3;
const SHARED_LOCK_SPINS: usize = 100_000_000;
/// Guaranteed AVL height bound for any `u32`-indexed pool (`<= 1.44 * log2(2^32) + 2`).
const AVL_MAX_HEIGHT: usize = 48;

// ORDERING: Acquire observes payload initialized before a descriptor or free-list
// head was release-published.
const DESCRIPTOR_ACQUIRE: Ordering = Ordering::Acquire;
// ORDERING: Release publishes payload cleanup/initialization before role or head.
const DESCRIPTOR_RELEASE: Ordering = Ordering::Release;
// ORDERING: AcqRel is the linearization point for role locks, counts, and ABA heads.
const DESCRIPTOR_ACQ_REL: Ordering = Ordering::AcqRel;

#[inline]
fn notify_cow_mappings_returned() {
    // ORDERING: invoked strictly after mapping records are Release-published
    // back onto `free_mapping_head`, all frame role locks are dropped, and any
    // `irq_safe` region has exited. Pairs with a waiter's post-arm `SeqCst` fence.
    if nucleus_core::util::lockdep::held_spin_lock_depth() == 0
        && nucleus_core::util::lockdep::irq_context_depth() == 0
    {
        kernel_hal::api::notify_resource_returned(kernel_hal::api::RES_COW_MAPPINGS);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CowFrameKind {
    AnonymousFork,
    PrivateFileSection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataLeafRelease {
    FrameRetained,
    FrameReusable,
}

/// Maximum number of shared-alias leaves prepared in one batched ledger run.
pub const SHARED_ALIAS_RUN_MAX: usize = 256;

/// One `(old_va -> new_va)` descriptor relocation entry for `rekey_data_run`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RekeyRequest {
    pub old_va: u64,
    pub new_va: u64,
    pub frame_phys: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedAliasMode {
    /// Convert an exclusive parent leaf or attach to an existing anonymous-fork
    /// shared leaf (`CowFrameKind::AnonymousFork`, backing identity 0).
    AnonymousFork,
    /// Inherit the existing shared COW kind and backing identity from the
    /// parent's live shared descriptor without an extra lock round-trip.
    InheritShared,
    /// Attach with an explicit COW kind and backing identity.
    Explicit {
        kind: CowFrameKind,
        backing_identity: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedAliasRequest {
    pub owner_va: u64,
    pub new_va: u64,
    pub frame_phys: u64,
    pub mode: SharedAliasMode,
}

impl SharedAliasRequest {
    pub const EMPTY: Self = Self {
        owner_va: 0,
        new_va: 0,
        frame_phys: 0,
        mode: SharedAliasMode::AnonymousFork,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedAliasRunError {
    RootQuota,
    MappingPoolExhausted,
    AliasCountOverflow,
    /// Root, mapping key, parent ownership, or shared role validation failed.
    InvalidFrameOwnership,
}

#[derive(Clone, Copy, Debug)]
pub struct SharedAliasTicket {
    frame_phys: u64,
    root_phys: u64,
    virtual_address: u64,
    mapping_id: u32,
    kind: CowFrameKind,
    converted_exclusive: bool,
    owns_frame_lock: bool,
    bump_owner_root: u64,
}

impl SharedAliasTicket {
    pub const EMPTY: Self = Self {
        frame_phys: 0,
        root_phys: 0,
        virtual_address: 0,
        mapping_id: 0,
        kind: CowFrameKind::AnonymousFork,
        converted_exclusive: false,
        owns_frame_lock: false,
        bump_owner_root: 0,
    };
}

#[derive(Clone, Copy, Debug)]
pub struct CowMappingClaim {
    frame_phys: u64,
    root_phys: u64,
    virtual_address: u64,
    mapping_id: u32,
    kind: CowFrameKind,
    mapping_count: u32,
}

impl CowMappingClaim {
    pub const fn kind(self) -> CowFrameKind {
        self.kind
    }

    pub fn can_promote_in_place(self) -> bool {
        self.kind == CowFrameKind::AnonymousFork && self.mapping_count == 1
    }
}

#[repr(C)]
pub struct FrameDescriptorRecord {
    role: AtomicU64,
    owner_or_table_head: AtomicU64,
    next_or_virtual_address: AtomicU64,
    data_leaf_count_or_map_head: AtomicU64,
    shared_backing_identity: AtomicU64,
}

#[repr(C)]
pub struct CowMappingRecord {
    root_and_state: AtomicU64,
    virtual_address: AtomicU64,
    next: AtomicU64,
}

#[cfg(test)]
impl FrameDescriptorRecord {
    const fn empty() -> Self {
        Self {
            role: AtomicU64::new(ROLE_FREE),
            owner_or_table_head: AtomicU64::new(0),
            next_or_virtual_address: AtomicU64::new(0),
            data_leaf_count_or_map_head: AtomicU64::new(0),
            shared_backing_identity: AtomicU64::new(0),
        }
    }
}

#[cfg(test)]
impl CowMappingRecord {
    const fn empty() -> Self {
        Self {
            root_and_state: AtomicU64::new(MAPPING_STATE_FREE),
            virtual_address: AtomicU64::new(0),
            next: AtomicU64::new(0),
        }
    }
}

pub struct FrameDescriptorLedger {
    records: AtomicPtr<FrameDescriptorRecord>,
    frame_count: AtomicUsize,
    mappings: AtomicPtr<CowMappingRecord>,
    mapping_count: AtomicUsize,
    free_mapping_head: AtomicU64,
    growth: GrowthDirectory<CowMappingRecord, MAX_GROWTH_BLOCKS>,
}

impl FrameDescriptorLedger {
    pub const fn empty() -> Self {
        Self {
            records: AtomicPtr::new(ptr::null_mut()),
            frame_count: AtomicUsize::new(0),
            mappings: AtomicPtr::new(ptr::null_mut()),
            mapping_count: AtomicUsize::new(0),
            free_mapping_head: AtomicU64::new(0),
            growth: GrowthDirectory::new(),
        }
    }

    fn record(&self, frame_phys: u64) -> Option<&FrameDescriptorRecord> {
        if !frame_phys.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let index = usize::try_from(frame_phys / PAGE_SIZE).ok()?;
        let frame_count = self.frame_count.load(DESCRIPTOR_ACQUIRE);
        let records = self.records.load(DESCRIPTOR_ACQUIRE);
        if records.is_null() || index >= frame_count {
            return None;
        }
        // SAFETY: bootstrap permanently reserves this whole array.
        Some(unsafe { &*records.add(index) })
    }

    fn mapping(&self, id: u32) -> Option<&CowMappingRecord> {
        let index = usize::try_from(id.checked_sub(1)?).ok()?;
        let count = self.mapping_count.load(DESCRIPTOR_ACQUIRE);
        if index < count {
            let mappings = self.mappings.load(DESCRIPTOR_ACQUIRE);
            // SAFETY: bootstrap publishes and permanently reserves this array.
            return Some(unsafe { &*mappings.add(index) });
        }
        let index = index - count;
        let block = self.growth.get(index / GROWTH_RECORDS)?;
        // SAFETY: every growth block is initialized and kept for kernel lifetime.
        Some(unsafe { &*block.add(index % GROWTH_RECORDS) })
    }

    pub fn install(
        &self,
        records: *mut FrameDescriptorRecord,
        frame_count: usize,
        mappings: *mut CowMappingRecord,
        mapping_count: usize,
    ) {
        assert!(!records.is_null() && frame_count != 0);
        assert!(!mappings.is_null() && mapping_count != 0);
        assert!(mapping_count <= u32::MAX as usize);
        for index in 0..mapping_count {
            // SAFETY: caller supplied this exact permanent zeroed array.
            let mapping = unsafe { &*mappings.add(index) };
            mapping
                .root_and_state
                .store(MAPPING_STATE_FREE, Ordering::Relaxed);
            mapping.virtual_address.store(0, Ordering::Relaxed);
            let next = if index + 1 < mapping_count {
                let Ok(next_id) = u64::try_from(index + 2) else {
                    panic!("COW mapping id overflow at index={index} mapping_count={mapping_count}");
                };
                next_id
            } else {
                0
            };
            mapping.next.store(next, Ordering::Relaxed);
        }
        self.records.store(records, DESCRIPTOR_RELEASE);
        self.frame_count.store(frame_count, DESCRIPTOR_RELEASE);
        self.mappings.store(mappings, DESCRIPTOR_RELEASE);
        self.mapping_count.store(mapping_count, DESCRIPTOR_RELEASE);
        self.free_mapping_head
            .store(pack_free_head(0, 1), DESCRIPTOR_RELEASE);
    }
}

/// Outcome of reserving a data-frame descriptor and its resident quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataClaim {
    Claimed,
    Invalid,
    Quota,
}

/// Outcome of claiming a frame as a lazily published page table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableClaim {
    Claimed,
    /// The root or frame is not claimable (unknown root, frame not free).
    Invalid,
    /// The root's Job refused the page-table frame under its kmem limit.
    Quota,
}

pub static FRAME_DESCRIPTORS: FrameDescriptorLedger = FrameDescriptorLedger::empty();

#[cfg(test)]
mod tests;
