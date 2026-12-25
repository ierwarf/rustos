//! Lock-free publication of pager-owned virtual-memory regions.
//!
//! - **Owner:** `kernel-ps` stamps process/MM/VMA generations; pagerd owns
//!   backing and fault policy carried by each published region.
//! - **Boundary:** Syscall-time writers publish under one bounded raw lock;
//!   exception-time readers use only atomics and exact live process identity.
//! - **Lifecycle:** Validate template, reject overlap, stamp and publish, then
//!   revoke the exact generation before unmap, exec, exit, or pager restart.
//! - **Concurrency:** Each slot is an all-atomic sequence publication. Readers
//!   perform at most two attempts and never acquire `ProcessStateLock`.
//! - **Failure:** Malformed, overlapping, stale, unstable, exhausted, or
//!   unauthorized observations fail closed without blocking the fault path.
//! - **Forbidden:** No plain-data seqlock race, PID-only authority, generation
//!   wrap/reuse, unauthorized W+X publication, physical address, or exception-time wait.
//! - **Evidence:** Focused unit tests plus the `pager-vma-publication-*` formal
//!   and implementation mutations.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::pager::{PAGER_MAX_VMAS_PER_PROCESS, PagerVmRegionWire};

use super::slot_dir::AtomicDir;
use super::process_table::{ProcessHandle, ProcessIdentity};

mod file_refs;
pub use file_refs::FileVmaPins;
mod fork_hold;
mod rewrite_epoch;
mod slot;
pub(super) use fork_hold::with_held_regions;
use rewrite_epoch::{RangeRewrite, read_rewrite_epoch};
pub use slot::PagerFaultInstallPermit;
use slot::PublishedPagerVma;

/// Notifies `RES_VMA_STABLE` strictly after a VMA writer lock (and any
/// `RangeRewrite` / odd-sequence hold) has been dropped.
pub(super) struct VmaStableNotify(bool);

impl VmaStableNotify {
    pub(super) const fn armed() -> Self {
        Self(true)
    }

    /// Suppresses self-notification when a hold or batch aborted with
    /// `PagerVmaError::Unstable` without committing state, so the caller waits
    /// on the racing fault installer's `RES_VMA_STABLE` release instead of
    /// waking itself immediately.
    pub(super) fn disarm(&mut self) {
        self.0 = false;
    }
}

impl Drop for VmaStableNotify {
    fn drop(&mut self) {
        if self.0 {
            super::resource_wait::notify_resource(super::resource_wait::RES_VMA_STABLE);
        }
    }
}

/// Hard per-process directory ceiling for pager VMAs, taken from the shared ABI.
///
/// Matches Linux `vm.max_map_count` (`65536`). Each process's VMA slots grow
/// lazily in `VMA_SLOT_CHUNK`-slot chunks up to this directory ceiling
/// (narrowed by Ring3 policy `ceiling`), indexed by a lock-free-readable
/// per-process B-tree for O(log N) fault lookup and O(log N + K) range edits.
/// `PAGER_MIN_FULLY_TRACKED_PROCESSES` in the ABI remains the cross-process
/// relation with pagerd.
const MAX_PAGER_VMAS_PER_PROCESS: usize = PAGER_MAX_VMAS_PER_PROCESS;
const VMA_SLOT_CHUNK: usize = 128;
const VMA_SLOT_DIR: usize = 512;
const _: () = assert!(
    VMA_SLOT_CHUNK * VMA_SLOT_DIR == MAX_PAGER_VMAS_PER_PROCESS,
    "chunked per-process VMA directory must match the ABI per-process ceiling"
);
const MAX_PUBLICATION_SEQUENCE: u64 = u64::MAX - 3;

/// The exact process and MM incarnation a caller captured before it asked
/// for a range edit. Scalar PIDs identify nothing across `exec`; an edit that
/// names an expectation is refused as `Stale` rather than landing in whatever
/// image now owns the PID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedMm {
    pub process_generation: u32,
    pub mm_generation: u32,
}

impl ExpectedMm {
    pub(super) fn check(
        expected: Option<Self>,
        identity: ProcessIdentity,
    ) -> Result<(), PagerVmaError> {
        match expected {
            Some(expected)
                if expected.process_generation != identity.process_generation()
                    || expected.mm_generation != identity.mm_generation() =>
            {
                Err(PagerVmaError::Stale)
            }
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagerVmaError {
    Malformed,
    Overlap,
    Pressure,
    Stale,
    Unstable,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagerVmaSnapshot {
    pub task_id: u64,
    pub process_id: u64,
    pub region: PagerVmRegionWire,
}

#[expect(
    clippy::declare_interior_mutable_const,
    reason = "initializer for lazily allocated all-atomic VMA slot chunks"
)]
const EMPTY_PAGER_VMA: PublishedPagerVma = PublishedPagerVma::empty();

type VmaChunkBox = alloc::boxed::Box<[PublishedPagerVma]>;

fn build_default_vma_chunk() -> Option<VmaChunkBox> {
    AtomicDir::<PublishedPagerVma, VMA_SLOT_CHUNK, VMA_SLOT_DIR>::build_chunk(|| EMPTY_PAGER_VMA)
}

/// All-atomic B-tree indexing non-overlapping VMA intervals sorted by `start`.
///
/// - Nodes live in a grow-only `AtomicDir`, so they never move or free and
///   exception-time readers never experience use-after-free or plain-data
///   seqlock races.
/// - Writers mutate nodes only while holding the per-process writer spinlock
///   AND an active `RangeRewrite` (odd `REWRITE_EPOCHS`).
/// - Exception-time readers traverse under `read_rewrite_epoch`: every atomic
///   read is bounds-checked and step-bounded (`BTREE_MAX_WALK_STEPS`), so a
///   concurrent writer can never cause a panic or loop and is caught as
///   `PagerVmaError::Unstable` by the enclosing epoch check.

mod btree;
mod lookup;
mod publish;
mod relocate;
mod rewrite;

use btree::{BTreeEntry, VmaIndex};
pub use lookup::{fault_charge_group, validate_fault_request, with_validated_fault_address_space};
pub(in crate::multitask) use lookup::{
    acquire_fault_install, lookup, lookup_committed, lookup_slot,
};
use lookup::region_matches_identity;
#[cfg(test)]
pub(in crate::multitask) use publish::publish;
pub(in crate::multitask) use publish::{
    merge_adjacent_regions, publish_batch_for_policy, publish_for_policy, stamped_region,
};
#[cfg(test)]
use publish::{publish_with_builder, template_is_canonical};
pub use relocate::{first_mapping_conflict, move_for_process_with_ceiling};
pub(in crate::multitask) use relocate::{revoke, snapshot_regions, visit_regions_in_range};
#[cfg(test)]
use relocate::{plan_relocation, relocate_range, relocate_range_with};
pub use rewrite::{
    commit_and_protect_for_process_with_ceiling, protect_for_process_with_ceiling,
    set_commit_state_for_process, unmap_for_process, unmap_for_process_with,
    unmap_for_process_with_ceiling,
};
#[cfg(test)]
use rewrite::{
    rewrite_attenuated_range, rewrite_attenuated_range_with_ceiling, rewrite_range,
    rewrite_range_for_policy,
};

/// One process's chunked publication slots plus lazily-allocated O(log N) B-tree index.
///
/// Starts with zero allocated slot chunks and a null index pointer; normal-context
/// writers append `VMA_SLOT_CHUNK`-slot chunks and index nodes on demand up to
/// the effective policy/directory ceiling. Neither slot chunks nor index nodes
/// are ever moved or freed, so exception-time readers traverse the B-tree and
/// borrow `&'static PublishedPagerVma` without allocating or locking.
struct ProcessVmaTable {
    slots: AtomicDir<PublishedPagerVma, VMA_SLOT_CHUNK, VMA_SLOT_DIR>,
    index: AtomicPtr<VmaIndex>,
}

impl ProcessVmaTable {
    const fn empty() -> Self {
        Self {
            slots: AtomicDir::new(),
            index: AtomicPtr::new(ptr::null_mut()),
        }
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.slots.contiguous_chunks() * VMA_SLOT_CHUNK
    }

    fn get(&self, index: usize) -> Option<&PublishedPagerVma> {
        self.slots.get(index)
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &PublishedPagerVma> + '_ {
        self.slots.iter_contiguous()
    }

    #[inline]
    fn index(&self) -> Option<&VmaIndex> {
        // ORDERING: Acquire pairs with the Release CAS in `ensure_index`, so
        // the initialized `VmaIndex` is visible before its pointer is read.
        let ptr = self.index.load(Ordering::Acquire);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` comes from a leaked 1-element boxed slice of `VmaIndex`
        // published via `ensure_index` and never freed or moved.
        Some(unsafe { &*ptr })
    }

    fn ensure_index(&self) -> Result<&VmaIndex, PagerVmaError> {
        if let Some(index) = self.index() {
            return Ok(index);
        }
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(1)
            .map_err(|_| PagerVmaError::Pressure)?;
        storage.push(VmaIndex::empty());
        let raw = Box::into_raw(storage.into_boxed_slice()).cast::<VmaIndex>();
        // ORDERING: AcqRel publishes the initialized `VmaIndex` to all lock-free readers.
        match self
            .index
            .compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                // SAFETY: `raw` is now leaked permanently in `self.index`.
                Ok(unsafe { &*raw })
            }
            Err(existing) => {
                // SAFETY: `raw` lost the CAS so nothing else references it.
                unsafe {
                    drop(Box::from_raw(ptr::slice_from_raw_parts_mut(raw, 1)));
                }
                // SAFETY: `existing` was published by the winning CAS and is never freed.
                Ok(unsafe { &*existing })
            }
        }
    }

    /// Allocates and appends `count` slot chunks atomically with respect to
    /// OOM and directory bounds. On failure, zero chunks are published.
    fn append_chunks_with(
        &self,
        count: usize,
        mut build: impl FnMut() -> Option<VmaChunkBox>,
    ) -> Result<usize, PagerVmaError> {
        let base_chunk = self.slots.contiguous_chunks();
        if count == 0 {
            return Ok(base_chunk * VMA_SLOT_CHUNK);
        }
        let Some(end_chunk) = base_chunk.checked_add(count) else {
            return Err(PagerVmaError::Pressure);
        };
        if end_chunk > VMA_SLOT_DIR {
            return Err(PagerVmaError::Pressure);
        }
        let mut built = Vec::new();
        built
            .try_reserve_exact(count)
            .map_err(|_| PagerVmaError::Pressure)?;
        for _ in 0..count {
            let chunk = build().ok_or(PagerVmaError::Pressure)?;
            built.push(chunk);
        }
        for (offset, chunk) in built.into_iter().enumerate() {
            if self.slots.publish_chunk(base_chunk + offset, chunk).is_err() {
                return Err(PagerVmaError::Pressure);
            }
        }
        Ok(base_chunk * VMA_SLOT_CHUNK)
    }
}

impl core::ops::Index<usize> for ProcessVmaTable {
    type Output = PublishedPagerVma;
    fn index(&self, index: usize) -> &Self::Output {
        &self.slots[index]
    }
}

/// Writer-private book-keeping guarded by each process's `PAGER_VMA_WRITERS` lock.
///
/// Keeping owner identity, live count, and free-lists for both VMA slots and
/// B-tree nodes here lets every writer perform O(1) slot/node allocation and
/// O(1) incarnation checks without scanning unused slots or taking unsafe
/// interior-mutable shortcuts.
struct VmaWriterState {
    owner_process_slot: u64,
    owner_process_generation: u64,
    owner_mm_generation: u64,
    live_count: usize,
    free_slots: Vec<u32>,
    free_nodes: Vec<u32>,
    nodes_initialized: usize,
}

impl VmaWriterState {
    const fn empty() -> Self {
        Self {
            owner_process_slot: 0,
            owner_process_generation: 0,
            owner_mm_generation: 0,
            live_count: 0,
            free_slots: Vec::new(),
            free_nodes: Vec::new(),
            nodes_initialized: 0,
        }
    }

    #[inline]
    fn matches_owner(&self, process_slot: u64, identity: ProcessIdentity) -> bool {
        self.owner_process_slot == process_slot
            && self.owner_process_generation == u64::from(identity.process_generation())
            && self.owner_mm_generation == u64::from(identity.mm_generation())
    }

    #[inline]
    fn set_owner(&mut self, process_slot: u64, identity: ProcessIdentity) {
        self.owner_process_slot = process_slot;
        self.owner_process_generation = u64::from(identity.process_generation());
        self.owner_mm_generation = u64::from(identity.mm_generation());
    }

    #[inline]
    fn pop_free_node(&mut self) -> u32 {
        let Some(node_idx) = self.free_nodes.pop() else {
            panic!(
                "pager_vma: B-tree node headroom exhausted inside RangeRewrite (owner_slot={}, live={})",
                self.owner_process_slot, self.live_count
            );
        };
        node_idx
    }

    #[inline]
    fn push_free_node(&mut self, node_idx: u32) {
        self.free_nodes.push(node_idx);
    }

    fn ensure_free_slots(
        &mut self,
        slots: &ProcessVmaTable,
        needed: usize,
        build: fn() -> Option<VmaChunkBox>,
    ) -> Result<(), PagerVmaError> {
        if self.free_slots.len() >= needed {
            return Ok(());
        }
        let missing = needed - self.free_slots.len();
        let needed_chunks = missing.div_ceil(VMA_SLOT_CHUNK);
        let new_count = needed_chunks * VMA_SLOT_CHUNK;
        self.free_slots
            .try_reserve(new_count)
            .map_err(|_| PagerVmaError::Pressure)?;
        let first_new_slot = slots.append_chunks_with(needed_chunks, build)?;
        for slot_idx in (first_new_slot..first_new_slot + new_count).rev() {
            self.free_slots.push(slot_idx as u32);
        }
        Ok(())
    }
}

static PAGER_VMAS: AtomicDir<ProcessVmaTable> = AtomicDir::new();
type PagerVmaWriterLock =
    TrackedSpinLock<VmaWriterState, { LockClass::PagerVmaPublication as u8 }>;
/// One publication writer lock **per process**, not one for the system.
///
/// Every `mmap`, `munmap`, and `mprotect` that touches a pager VMA takes this.
/// A single global lock therefore serialized every address-space edit in the
/// machine against every other, on a path that is already hot at 8 vCPUs - and
/// worse, a withdrawal holds it across the installer drain, which is bounded
/// in wall-clock time rather than instructions. One process stalling an
/// installer would stall unrelated processes' `mmap`.
///
/// Per-process is sound because the publication tables are already disjoint:
/// `process_slots` hands each process its own table, and the only shared state
/// a writer touches is `NEXT_ANON_OBJECT_SLOT`, which is a standalone atomic.
#[expect(
    clippy::declare_interior_mutable_const,
    reason = "array initializer for the fixed per-process writer lock table"
)]
const EMPTY_PAGER_VMA_WRITER: PagerVmaWriterLock = TrackedSpinLock::new(VmaWriterState::empty());
static PAGER_VMA_WRITERS: AtomicDir<PagerVmaWriterLock> = AtomicDir::new();

/// Reclaims every published VMA belonging to a previous process or MM
/// incarnation under the caller's writer lock.
///
/// Visits only the `live_count` entries recorded in the B-tree (never scanning
/// unused chunks). If an installer drain fails mid-reclamation, every already-
/// cleared slot has also been removed from the B-tree and returned to
/// `free_slots`, preserving exact consistency.
fn reclaim_stale_incarnation(
    handle: ProcessHandle,
    slots: &ProcessVmaTable,
    writer: &mut VmaWriterState,
    process_slot: u64,
    identity: ProcessIdentity,
) -> Result<(), PagerVmaError> {
    if writer.live_count == 0 {
        writer.set_owner(process_slot, identity);
        return Ok(());
    }
    if writer.matches_owner(process_slot, identity) {
        return Ok(());
    }
    let Some(index) = slots.index() else {
        writer.live_count = 0;
        writer.set_owner(process_slot, identity);
        return Ok(());
    };
    let mut stale = Vec::new();
    stale
        .try_reserve_exact(writer.live_count)
        .map_err(|_| PagerVmaError::Pressure)?;
    index.collect_all(&mut stale)?;
    writer
        .free_slots
        .try_reserve(stale.len())
        .map_err(|_| PagerVmaError::Pressure)?;
    let _reclaim_rewrite = RangeRewrite::begin(handle)?;
    for entry in stale {
        let slot = &slots[entry.slot as usize];
        // A reaped process slot or completed exec may leave an old generation
        // in this table. The writer lock and installer drain make reclamation
        // exact before this slot can be reused by the new live identity.
        slot.publish(None)?;
        let _ = index.remove(writer, entry.start);
        writer.free_slots.push(entry.slot);
        writer.live_count -= 1;
    }
    writer.set_owner(process_slot, identity);
    Ok(())
}

/// Publishes the VMA tables and writer locks covering `index` before that
/// process slot can exist.
pub(super) fn ensure_slot_storage(index: usize) -> bool {
    PAGER_VMAS.ensure(index, ProcessVmaTable::empty)
        && PAGER_VMA_WRITERS.ensure(index, || EMPTY_PAGER_VMA_WRITER)
        && rewrite_epoch::ensure_slot_storage(index)
}

#[cfg(test)]
pub(super) fn slot_storage_exists_for_tests(handle: ProcessHandle) -> bool {
    process_slots(handle).is_some() && writer_lock(handle).is_some()
        && rewrite_epoch::REWRITE_EPOCHS.get(handle.index()).is_some()
}

/// The writer lock guarding one process's publication slots.
fn writer_lock(handle: ProcessHandle) -> Option<&'static PagerVmaWriterLock> {
    PAGER_VMA_WRITERS.get(handle.index())
}

fn process_slots(handle: ProcessHandle) -> Option<&'static ProcessVmaTable> {
    PAGER_VMAS.get(handle.index())
}


#[cfg(test)]
#[path = "pager_vma/tests.rs"]
mod tests;
