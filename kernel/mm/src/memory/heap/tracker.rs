//! Heap allocation provenance: a sharded open-addressed live-span table and a
//! recently-freed quarantine.
//!
//! - **Owner:** `kernel-mm` heap; `heap.rs` owns the shard locks and the block
//!   backends, this module owns the tracker data structure and its hashing.
//! - **Boundary:** Pure data structure over pointer, size and alignment values;
//!   it never dereferences a tracked pointer and never allocates.
//! - **Lifecycle:** `record_alloc` publishes one live span, `begin_dealloc`
//!   validates the exact layout, removes it and quarantines the address.
//! - **Concurrency:** None of its own: one `AllocationTracker` is a leaf behind
//!   its shard mutex in `heap.rs`.
//! - **Failure:** A full table refuses the insertion (overflow count) rather
//!   than evicting a live span; a bad free is classified, never applied.
//! - **Growth:** A shard starts on its inline table. `heap.rs` hands it a
//!   zeroed, larger block from the backend once the load passes
//!   [`GROW_LOAD_NUMERATOR`]/[`GROW_LOAD_DENOMINATOR`]; `install_grown` rehashes
//!   into it and returns the previous block. The tracker never allocates by
//!   itself, so a refused block only leaves the table at its current size.
//! - **Forbidden:** Tombstones, unbounded probing on the success path, and a
//!   quarantine scan on allocation.
//! - **Evidence:** `kernel-mm` heap tracker tests and the `lane_mm2` ring proofs.

use core::alloc::Layout;

/// Independent tracker shards; a pointer always hashes to the same shard.
pub(super) const TRACKER_SHARD_BITS: u32 = 4;
pub(super) const TRACKER_SHARDS: usize = 1 << TRACKER_SHARD_BITS;
/// Live-allocation slots per shard (65,536 across the heap in production).
#[cfg(test)]
pub(super) const ACTIVE_ALLOCATION_SLOTS: usize = 128;
#[cfg(not(test))]
pub(super) const ACTIVE_ALLOCATION_SLOTS: usize = 65_536 / TRACKER_SHARDS;
/// Recently-freed quarantine entries per shard (8,192 across the heap).
#[cfg(test)]
pub(super) const FREED_QUARANTINE_SLOTS: usize = 64;
#[cfg(not(test))]
pub(super) const FREED_QUARANTINE_SLOTS: usize = 8_192 / TRACKER_SHARDS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeapViolationKind {
    DoubleFree,
    InvalidFree,
    LayoutMismatch,
}

#[derive(Clone, Copy)]
pub(super) struct ActiveAllocEntry {
    ptr: usize,
    size: usize,
    align: usize,
    state: ActiveAllocState,
}

impl ActiveAllocEntry {
    const EMPTY: Self = Self {
        ptr: 0,
        size: 0,
        align: 0,
        state: ActiveAllocState::Empty,
    };
}

#[derive(Clone, Copy)]
struct FreedAllocEntry {
    ptr: usize,
    size: usize,
    align: usize,
}

impl FreedAllocEntry {
    const EMPTY: Self = Self {
        ptr: 0,
        size: 0,
        align: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum ActiveAllocState {
    Empty = 0,
    Occupied = 1,
}

/// `log2(ACTIVE_ALLOCATION_SLOTS)`; each shard's table size is a power of two.
const ACTIVE_ALLOCATION_INDEX_BITS: u32 = ACTIVE_ALLOCATION_SLOTS.trailing_zeros();
const _: () = assert!(ACTIVE_ALLOCATION_SLOTS.is_power_of_two());
/// A table is grown once `active_count / slots` reaches this fraction, so probe
/// chains stay short and a refused growth still leaves free slots to insert.
pub(super) const GROW_LOAD_NUMERATOR: usize = 1;
pub(super) const GROW_LOAD_DENOMINATOR: usize = 2;
/// Largest `log2(slots)` of a grown table: the hash leaves
/// `64 - TRACKER_SHARD_BITS` bits for the slot index.
const MAX_ACTIVE_INDEX_BITS: u32 = 40;

pub(super) struct AllocationTracker {
    /// The table every shard starts on; superseded by `grown_base` once set.
    active: [ActiveAllocEntry; ACTIVE_ALLOCATION_SLOTS],
    /// Address of the grown table (zero while on the inline one) and its
    /// `log2(slots)`. An address, so the tracker stays `Send` behind its lock.
    grown_base: usize,
    grown_bits: u32,
    freed: [FreedAllocEntry; FREED_QUARANTINE_SLOTS],
    freed_cursor: usize,
    pub(super) active_count: usize,
    pub(super) peak_active_count: usize,
    pub(super) double_free_count: usize,
    pub(super) invalid_free_count: usize,
    pub(super) layout_mismatch_count: usize,
    pub(super) tracker_overflow_count: usize,
}

impl AllocationTracker {
    pub(super) const fn new() -> Self {
        Self {
            active: [ActiveAllocEntry::EMPTY; ACTIVE_ALLOCATION_SLOTS],
            grown_base: 0,
            grown_bits: 0,
            freed: [FreedAllocEntry::EMPTY; FREED_QUARANTINE_SLOTS],
            freed_cursor: 0,
            active_count: 0,
            peak_active_count: 0,
            double_free_count: 0,
            invalid_free_count: 0,
            layout_mismatch_count: 0,
            tracker_overflow_count: 0,
        }
    }

    fn index_bits(&self) -> u32 {
        if self.grown_base == 0 { ACTIVE_ALLOCATION_INDEX_BITS } else { self.grown_bits }
    }

    fn slots(&self) -> &[ActiveAllocEntry] {
        if self.grown_base == 0 {
            return &self.active;
        }
        // SAFETY: `install_grown` set `grown_base` to a live, zero-initialised
        // block of `1 << grown_bits` entries that only this tracker owns and
        // that stays allocated until `install_grown` returns it.
        unsafe {
            core::slice::from_raw_parts(self.grown_base as *const ActiveAllocEntry, 1 << self.grown_bits)
        }
    }

    fn slots_mut(&mut self) -> &mut [ActiveAllocEntry] {
        if self.grown_base == 0 {
            return &mut self.active;
        }
        // SAFETY: as in `slots`; `&mut self` makes the borrow exclusive.
        unsafe {
            core::slice::from_raw_parts_mut(self.grown_base as *mut ActiveAllocEntry, 1 << self.grown_bits)
        }
    }

    fn home(&self, ptr: usize) -> usize {
        home_slot_from_hash_bits(pointer_hash(ptr), self.index_bits())
    }

    /// Slots in the table currently serving this shard.
    pub(super) fn capacity(&self) -> usize {
        1 << self.index_bits()
    }

    /// Whether the load has passed the growth threshold.
    pub(super) fn wants_growth(&self) -> bool {
        self.active_count * GROW_LOAD_DENOMINATOR >= self.capacity() * GROW_LOAD_NUMERATOR
    }

    /// Layout of the block the next growth step needs, or `None` at the
    /// largest table the hash can index.
    pub(super) fn next_table_layout(&self) -> Option<Layout> {
        let bits = self.index_bits() + 1;
        if bits > MAX_ACTIVE_INDEX_BITS {
            return None;
        }
        let bytes = size_of::<ActiveAllocEntry>().checked_mul(1usize << bits)?;
        Layout::from_size_align(bytes, 4096).ok()
    }

    /// Moves every live span into `block`, which must be `next_table_layout()`
    /// bytes. Returns the block it replaces (none while on the inline table).
    ///
    /// # Safety
    /// `block` is a fresh, exclusively owned allocation of exactly
    /// `next_table_layout()`, valid until it is handed back by a later call.
    pub(super) unsafe fn install_grown(&mut self, block: *mut u8) -> Option<(*mut u8, Layout)> {
        let old_layout = if self.grown_base != 0 {
            let Some(bytes) = (self.grown_bits < usize::BITS)
                .then(|| size_of::<ActiveAllocEntry>().checked_mul(1usize << self.grown_bits))
                .flatten()
            else {
                panic!(
                    "heap tracker: grown table size overflow bits={}",
                    self.grown_bits
                );
            };
            match Layout::from_size_align(bytes, 4096) {
                Ok(layout) => Some(layout),
                Err(error) => panic!(
                    "heap tracker: invalid grown table layout bytes={bytes} bits={}: {error:?}",
                    self.grown_bits
                ),
            }
        } else {
            None
        };
        let bits = self.index_bits() + 1;
        let entries = block as *mut ActiveAllocEntry;
        // SAFETY: the block holds `1 << bits` entries; an all-zero entry is
        // `EMPTY`.
        unsafe { core::ptr::write_bytes(entries, 0, 1usize << bits) };
        // SAFETY: just initialised above, exclusively owned.
        let fresh = unsafe { core::slice::from_raw_parts_mut(entries, 1usize << bits) };
        for entry in self.slots() {
            if entry.state != ActiveAllocState::Occupied {
                continue;
            }
            let mut slot = home_slot_from_hash_bits(pointer_hash(entry.ptr), bits);
            while fresh[slot].state == ActiveAllocState::Occupied {
                slot = (slot + 1) & ((1usize << bits) - 1);
            }
            fresh[slot] = *entry;
        }
        let old_base = self.grown_base;
        self.grown_base = block as usize;
        self.grown_bits = bits;
        old_layout.map(|layout| (old_base as *mut u8, layout))
    }

    pub(super) fn record_alloc(&mut self, ptr: usize, layout: Layout) -> bool {
        self.insert_active(ptr, layout.size(), layout.align())
    }

    pub(super) fn begin_dealloc(&mut self, ptr: usize, layout: Layout) -> Result<(), HeapViolationKind> {
        let Some(slot) = self.find_active_slot(ptr) else {
            if self.is_recently_freed(ptr) {
                self.double_free_count = self.double_free_count.saturating_add(1);
                return Err(HeapViolationKind::DoubleFree);
            }

            self.invalid_free_count = self.invalid_free_count.saturating_add(1);
            return Err(HeapViolationKind::InvalidFree);
        };

        let entry = self.slots()[slot];
        if entry.size != layout.size() || entry.align != layout.align() {
            self.layout_mismatch_count = self.layout_mismatch_count.saturating_add(1);
            return Err(HeapViolationKind::LayoutMismatch);
        }

        self.active_count = self.active_count.saturating_sub(1);
        self.close_deletion_hole(slot);
        self.record_freed(ptr, entry.size, entry.align);
        Ok(())
    }

    pub(super) fn insert_active(&mut self, ptr: usize, size: usize, align: usize) -> bool {
        let mask = self.capacity() - 1;
        let mut slot = self.home(ptr);
        for _ in 0..=mask {
            match self.slots()[slot].state {
                ActiveAllocState::Empty => {
                    self.insert_new_active(slot, ptr, size, align);
                    return true;
                }
                ActiveAllocState::Occupied if self.slots()[slot].ptr == ptr => {
                    let entry = &mut self.slots_mut()[slot];
                    entry.size = size;
                    entry.align = align;
                    return true;
                }
                ActiveAllocState::Occupied => {}
            }
            slot = (slot + 1) & mask;
        }
        self.tracker_overflow_count = self.tracker_overflow_count.saturating_add(1);
        false
    }

    /// Backward-shift deletion for linear probing. Removal leaves no
    /// tombstone, so probe chains stay as short as the live load allows.
    /// Tombstones were never reclaimed: over a long run they consumed every
    /// empty slot and turned each allocation into a full-table scan with
    /// interrupts disabled under the global tracker lock.
    pub(super) fn close_deletion_hole(&mut self, mut hole: usize) {
        let mask = self.capacity() - 1;
        self.slots_mut()[hole] = ActiveAllocEntry::EMPTY;
        let mut scan = (hole + 1) & mask;
        while self.slots()[scan].state == ActiveAllocState::Occupied {
            let home = self.home(self.slots()[scan].ptr);
            let scan_distance = scan.wrapping_sub(home) & mask;
            let hole_distance = hole.wrapping_sub(home) & mask;
            if hole_distance < scan_distance {
                let moved = self.slots()[scan];
                let slots = self.slots_mut();
                slots[hole] = moved;
                slots[scan] = ActiveAllocEntry::EMPTY;
                hole = scan;
            }
            scan = (scan + 1) & mask;
        }
    }

    pub(super) fn insert_new_active(&mut self, slot: usize, ptr: usize, size: usize, align: usize) {
        self.slots_mut()[slot] = ActiveAllocEntry {
            ptr,
            size,
            align,
            state: ActiveAllocState::Occupied,
        };
        self.active_count = self.active_count.saturating_add(1);
        self.peak_active_count = self.peak_active_count.max(self.active_count);
    }

    pub(super) fn find_active_slot(&self, ptr: usize) -> Option<usize> {
        let mask = self.capacity() - 1;
        let mut slot = self.home(ptr);
        for _ in 0..=mask {
            match self.slots()[slot].state {
                ActiveAllocState::Empty => return None,
                ActiveAllocState::Occupied if self.slots()[slot].ptr == ptr => return Some(slot),
                ActiveAllocState::Occupied => {}
            }
            slot = (slot + 1) & mask;
        }
        None
    }

    pub(super) fn is_recently_freed(&self, ptr: usize) -> bool {
        self.freed.iter().any(|entry| entry.ptr == ptr)
    }

    /// Layout of the newest quarantined free of `ptr`. A pointer that was freed,
    /// reallocated with another layout and freed again sits in the ring twice;
    /// a slot-order scan would report the older, stale layout.
    pub(super) fn recent_freed_layout(&self, ptr: usize) -> Option<(usize, usize)> {
        (0..self.freed_cursor.min(FREED_QUARANTINE_SLOTS))
            .map(|age| self.freed[(self.freed_cursor - 1 - age) % FREED_QUARANTINE_SLOTS])
            .find(|entry| entry.ptr == ptr)
            .map(|entry| (entry.size, entry.align))
    }

    pub(super) fn record_freed(&mut self, ptr: usize, size: usize, align: usize) {
        let slot = self.freed_cursor % FREED_QUARANTINE_SLOTS;
        self.freed[slot] = FreedAllocEntry { ptr, size, align };
        self.freed_cursor = self.freed_cursor.wrapping_add(1);
    }

    pub(super) fn expected_layout(&self, ptr: usize) -> Option<(usize, usize)> {
        self.find_active_slot(ptr)
            .map(|slot| {
                let entry = self.slots()[slot];
                (entry.size, entry.align)
            })
            .or_else(|| self.recent_freed_layout(ptr))
    }

    pub(super) fn occupancy(&self) -> TrackerOccupancy {
        let mut occupied = 0usize;
        let mut empty = 0usize;
        for entry in self.slots() {
            match entry.state {
                ActiveAllocState::Occupied => occupied += 1,
                ActiveAllocState::Empty => empty += 1,
            }
        }
        TrackerOccupancy {
            active_count: self.active_count,
            peak_active_count: self.peak_active_count,
            occupied_slots: occupied,
            empty_slots: empty,
            overflow_count: self.tracker_overflow_count,
        }
    }
}

#[derive(Clone, Copy)]
// DIAGNOSTIC: Occupancy fields feed debug-only allocator telemetry.
#[cfg_attr(not(rustos_debug_print_enabled), allow(dead_code))]
pub(super) struct TrackerOccupancy {
    pub(super) active_count: usize,
    pub(super) peak_active_count: usize,
    pub(super) occupied_slots: usize,
    pub(super) empty_slots: usize,
    pub(super) overflow_count: usize,
}

/// Fibonacci hashing of the 16-byte allocation granule. The product's top
/// [`TRACKER_SHARD_BITS`] bits pick the shard and the next
/// `ACTIVE_ALLOCATION_INDEX_BITS` bits are the home slot inside it, so shard
/// and slot are independent. The previous form masked the LOW bits of a product
/// taken over `ptr.rotate_right(17)`; those depend only on pointer bits
/// 17..33, so every allocation inside one 128 KiB window shared a single home
/// slot.
#[inline]
const fn pointer_hash(ptr: usize) -> u64 {
    ((ptr >> 4) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

#[cfg(any(test, kani))]
#[inline]
pub(super) const fn home_slot(ptr: usize) -> usize {
    home_slot_from_hash(pointer_hash(ptr))
}

/// Home slot in a table of `1 << index_bits` slots (grown tables).
#[inline]
const fn home_slot_from_hash_bits(hash: u64, index_bits: u32) -> usize {
    ((hash << TRACKER_SHARD_BITS) >> (64 - index_bits)) as usize
}

#[inline]
pub(super) const fn tracker_shard(ptr: usize) -> usize {
    tracker_shard_from_hash(pointer_hash(ptr))
}

#[cfg(any(test, kani))]
#[inline]
pub(super) const fn home_slot_from_hash(hash: u64) -> usize {
    ((hash << TRACKER_SHARD_BITS) >> (64 - ACTIVE_ALLOCATION_INDEX_BITS)) as usize
}

#[inline]
pub(super) const fn tracker_shard_from_hash(hash: u64) -> usize {
    (hash >> (64 - TRACKER_SHARD_BITS)) as usize
}
