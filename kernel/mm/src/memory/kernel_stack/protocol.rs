//! Lock-free and lock-serialized words of the kernel-stack allocator, separated
//! from the page-table and frame mechanics so the ring-proof lane compiles the
//! shipped protocol (`formal/ring-proofs.d/mm_stack.tsv`).
//!
//! - **Owner:** `kernel-mm` (`kernel_stack.rs` is the only user).
//! - **Boundary:** pure words and closures: no `x86_64`, `phys` or TLB types.
//!   The caller supplies frame allocation (`alloc`/`release` closures) and owns
//!   every lock; nothing here takes one.
//! - **Concurrency:** `#PF`/`#DF` read `SlotMeta`, the chunk directory, the
//!   emergency frames and leaf PTEs with no lock; `VslotPool` is only touched
//!   under `STACK_VM_ALLOCATOR`.
//! - **Forbidden:** allocating, locking or panicking in `SlotMeta::snapshot`,
//!   `chunk`, `EmergencyFrames::pop` and the PTE helpers (exception context).

use alloc::boxed::Box;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, AtomicU64, Ordering};

/// Slots per metadata chunk.
pub(super) const CHUNK_SIZE: usize = 256;
/// "No next free slot" link / empty free list.
pub(super) const NO_FREE_SLOT: u32 = u32::MAX;

pub(super) const SLOT_FREE: u8 = 0;
pub(super) const SLOT_ACTIVE: u8 = 1;
pub(super) const SLOT_RECLAIMING: u8 = 2;

/// Physical-address bits of a leaf PTE.
pub(super) const PTE_PHYS_MASK: u64 = 0x000f_ffff_ffff_f000;
pub(super) const PTE_PRESENT: u64 = 1;

#[repr(C)]
pub(super) struct SlotMeta {
    pub(super) state: AtomicU8,
    pub(super) pt_phys: AtomicU64,
    task_id: AtomicU64,
    task_slot: AtomicU32,
    usable_len: AtomicU32,
    committed_pages: AtomicU32,
    pub(super) next_free: AtomicU32,
}

/// What `#PF`/`#DF` diagnostics read of one slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SlotSnapshot {
    pub(super) state: u8,
    pub(super) task_id: u64,
    pub(super) task_slot: u32,
    pub(super) usable_len: u32,
    pub(super) committed_pages: u32,
}

impl SlotMeta {
    /// A free slot with no link. `MetaChunk::boxed` builds the same state in place;
    /// TEST-HARNESS: the ring-proof lane builds proof chunks from this.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) const fn vacant() -> Self {
        Self {
            state: AtomicU8::new(SLOT_FREE),
            pt_phys: AtomicU64::new(0),
            task_id: AtomicU64::new(0),
            task_slot: AtomicU32::new(0),
            usable_len: AtomicU32::new(0),
            committed_pages: AtomicU32::new(0),
            next_free: AtomicU32::new(NO_FREE_SLOT),
        }
    }

    /// Publishes a fully built stack: the binding and geometry first, then `ACTIVE`.
    pub(super) fn publish_active(&self, task_id: u64, task_slot: u32, usable_len: u32, committed_pages: u32) {
        self.task_id.store(task_id, Ordering::Relaxed);
        self.task_slot.store(task_slot, Ordering::Relaxed);
        self.usable_len.store(usable_len, Ordering::Relaxed);
        self.committed_pages.store(committed_pages, Ordering::Relaxed);
        // ORDERING: Release publishes task metadata & precommitted stack before SLOT_ACTIVE.
        self.state.store(SLOT_ACTIVE, Ordering::Release);
    }

    /// Closes the slot to demand-commit before its PTEs are torn down.
    pub(super) fn begin_reclaim(&self) {
        // ORDERING: Release marks the slot reclaiming before tearing down PTEs.
        self.state.store(SLOT_RECLAIMING, Ordering::Release);
    }

    /// Clears the binding, then marks the slot `FREE` (the caller links it afterwards).
    pub(super) fn finish_reclaim(&self) {
        self.task_id.store(0, Ordering::Relaxed);
        self.task_slot.store(0, Ordering::Relaxed);
        self.usable_len.store(0, Ordering::Relaxed);
        self.committed_pages.store(0, Ordering::Relaxed);
        // ORDERING: Release completes teardown before returning `vslot` to the free list.
        self.state.store(SLOT_FREE, Ordering::Release);
    }

    pub(super) fn rebind(&self, task_id: u64, task_slot: u32) {
        self.task_id.store(task_id, Ordering::Relaxed);
        self.task_slot.store(task_slot, Ordering::Relaxed);
    }

    pub(super) fn count_commit(&self) {
        self.committed_pages.fetch_add(1, Ordering::Relaxed);
    }

    /// Lock-free read for fault diagnostics. Fields are those of the incarnation
    /// whose `ACTIVE` store was observed, or of a later one if the slot is
    /// recycled during the read (the diagnostic never dereferences them).
    pub(super) fn snapshot(&self) -> SlotSnapshot {
        // ORDERING: Acquire pairs with Release state/binding stores.
        let state = self.state.load(Ordering::Acquire);
        SlotSnapshot {
            state,
            task_id: self.task_id.load(Ordering::Relaxed),
            task_slot: self.task_slot.load(Ordering::Relaxed),
            usable_len: self.usable_len.load(Ordering::Relaxed),
            committed_pages: self.committed_pages.load(Ordering::Relaxed),
        }
    }
}

pub(super) struct MetaChunk {
    pub(super) slots: [SlotMeta; CHUNK_SIZE],
}

impl MetaChunk {
    pub(super) fn boxed() -> Box<Self> {
        let layout = alloc::alloc::Layout::new::<Self>();
        // SAFETY: `MetaChunk` is an array of all-zero-valid atomics except
        // `next_free = NO_FREE_SLOT` (`u32::MAX`), initialized in-place below.
        let raw = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<Self>();
        if raw.is_null() {
            alloc::alloc::handle_alloc_error(layout);
        }
        // SAFETY: `raw` is a fresh unique allocation properly aligned for `MetaChunk`.
        unsafe {
            for slot in &(*raw).slots {
                slot.next_free.store(NO_FREE_SLOT, Ordering::Relaxed);
            }
            Box::from_raw(raw)
        }
    }
}

/// Reads a published chunk pointer (null while unpublished).
#[inline]
pub(super) fn chunk<T>(cell: &AtomicPtr<T>) -> *mut T {
    // ORDERING: Acquire pairs with Release chunk publication in `ensure_chunk`.
    cell.load(Ordering::Acquire)
}

/// Returns the chunk at `cell`, publishing `make()` if none exists. A loser of the
/// publication race frees only its own candidate. Published chunks are never freed.
pub(super) fn ensure_chunk<T>(cell: &AtomicPtr<T>, make: impl FnOnce() -> Box<T>) -> *mut T {
    let existing = chunk(cell);
    if !existing.is_null() {
        return existing;
    }
    let candidate = Box::into_raw(make());
    // ORDERING: AcqRel publishes initialized chunk contents to lock-free readers.
    match cell.compare_exchange(core::ptr::null_mut(), candidate, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => candidate,
        Err(winner) => {
            // SAFETY: `candidate` lost publication race and is uniquely owned.
            unsafe {
                drop(Box::from_raw(candidate));
            }
            winner
        }
    }
}

/// Virtual-slot free list and bump allocator. Callers serialize it with
/// `STACK_VM_ALLOCATOR`; the list links live in `SlotMeta::next_free`.
pub(super) struct VslotPool {
    free_head: u32,
    next_vslot: u32,
}

impl VslotPool {
    pub(super) const fn new() -> Self {
        Self { free_head: NO_FREE_SLOT, next_vslot: 0 }
    }

    /// Pops a freed slot (reading its link with `take_link`) or bumps a fresh one.
    pub(super) fn alloc(&mut self, max_slots: usize, take_link: impl FnOnce(usize) -> u32) -> Option<usize> {
        if self.free_head != NO_FREE_SLOT {
            let vslot = self.free_head as usize;
            self.free_head = take_link(vslot);
            return Some(vslot);
        }
        let next = self.next_vslot as usize;
        if next >= max_slots {
            return None;
        }
        self.next_vslot = (next + 1) as u32;
        Some(next)
    }

    /// Pushes `vslot`, storing the previous head as its link with `store_link`.
    pub(super) fn free(&mut self, vslot: usize, store_link: impl FnOnce(u32)) {
        store_link(self.free_head);
        self.free_head = vslot as u32;
    }
}

/// Pre-zeroed frames kept for `#PF` handlers that cannot allocate (a spin lock is
/// held or interrupts are off). `0` is an empty cell.
pub(super) struct EmergencyFrames<const N: usize> {
    cells: [AtomicU64; N],
}

impl<const N: usize> EmergencyFrames<N> {
    pub(super) const fn new() -> Self {
        Self { cells: [const { AtomicU64::new(0) }; N] }
    }

    /// Tops the reserve up to `target` frames. `alloc` must return an already
    /// zeroed frame; a frame that finds no empty cell goes back through `release`.
    pub(super) fn replenish(&self, target: usize, mut alloc: impl FnMut() -> Option<u64>, mut release: impl FnMut(u64)) {
        let mut current = 0usize;
        for cell in &self.cells {
            if cell.load(Ordering::Relaxed) != 0 {
                current += 1;
            }
        }
        while current < target {
            let Some(frame) = alloc() else {
                break;
            };
            let mut stored = false;
            for cell in &self.cells {
                if cell.load(Ordering::Relaxed) == 0 {
                    // ORDERING: AcqRel publishes zeroed page contents before any #PF pops it.
                    if cell.compare_exchange(0, frame, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                        stored = true;
                        current += 1;
                        break;
                    }
                }
            }
            if !stored {
                release(frame);
                break;
            }
        }
    }

    /// Returns an unused, still zeroed frame to an empty cell without taking a lock.
    /// `false` means every cell is full; the caller keeps the frame.
    pub(super) fn try_put(&self, frame: u64) -> bool {
        for cell in &self.cells {
            if cell.load(Ordering::Relaxed) == 0 {
                // ORDERING: AcqRel publishes the frame's zeroed contents to the next popper.
                if cell.compare_exchange(0, frame, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    /// Takes one frame, or `None` when the reserve is empty. Never allocates.
    pub(super) fn pop(&self) -> Option<u64> {
        for cell in &self.cells {
            if cell.load(Ordering::Relaxed) != 0 {
                // ORDERING: AcqRel claims unique ownership of the pre-zeroed frame.
                let raw = cell.swap(0, Ordering::AcqRel);
                if raw != 0 {
                    return Some(raw);
                }
            }
        }
        None
    }
}

/// Installs a pre-commit page (the slot is private to its allocator, so a plain
/// release store suffices).
#[inline]
pub(super) fn install_precommit_pte(pte: &AtomicU64, frame: u64, flags: u64) {
    // ORDERING: Release ensures zeroed page contents are visible before PTE PRESENT.
    pte.store(frame | flags, Ordering::Release);
}

/// Demand-commit: installs `frame` only into an empty PTE. `Err` carries the
/// raw PTE that won, and the caller keeps ownership of `frame`.
#[inline]
pub(super) fn demand_commit_pte(pte: &AtomicU64, frame: u64, flags: u64) -> Result<(), u64> {
    // ORDERING: AcqRel publishes zeroed page contents before PTE becomes present.
    pte.compare_exchange(0, frame | flags, Ordering::AcqRel, Ordering::Acquire).map(|_| ())
}

/// Unmaps one leaf PTE and returns the frame it held, if it was present. The
/// caller must shoot the TLB down before freeing the frame.
#[inline]
pub(super) fn take_pte(pte: &AtomicU64) -> Option<u64> {
    // ORDERING: AcqRel unmaps the page before shootdown & physical free.
    let raw = pte.swap(0, Ordering::AcqRel);
    if raw & PTE_PRESENT == 0 {
        return None;
    }
    let phys = raw & PTE_PHYS_MASK;
    (phys != 0).then_some(phys)
}
