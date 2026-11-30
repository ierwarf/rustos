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
struct ActiveAllocEntry {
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

pub(super) struct AllocationTracker {
    active: [ActiveAllocEntry; ACTIVE_ALLOCATION_SLOTS],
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

        let entry = self.active[slot];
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
        let mut slot = home_slot(ptr);
        for _ in 0..ACTIVE_ALLOCATION_SLOTS {
            match self.active[slot].state {
                ActiveAllocState::Empty => {
                    self.insert_new_active(slot, ptr, size, align);
                    return true;
                }
                ActiveAllocState::Occupied if self.active[slot].ptr == ptr => {
                    self.active[slot].size = size;
                    self.active[slot].align = align;
                    return true;
                }
                ActiveAllocState::Occupied => {}
            }
            slot = (slot + 1) & (ACTIVE_ALLOCATION_SLOTS - 1);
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
        self.active[hole] = ActiveAllocEntry::EMPTY;
        let mut scan = (hole + 1) & (ACTIVE_ALLOCATION_SLOTS - 1);
        while self.active[scan].state == ActiveAllocState::Occupied {
            let home = home_slot(self.active[scan].ptr);
            let scan_distance = scan.wrapping_sub(home) & (ACTIVE_ALLOCATION_SLOTS - 1);
            let hole_distance = hole.wrapping_sub(home) & (ACTIVE_ALLOCATION_SLOTS - 1);
            if hole_distance < scan_distance {
                self.active[hole] = self.active[scan];
                self.active[scan] = ActiveAllocEntry::EMPTY;
                hole = scan;
            }
            scan = (scan + 1) & (ACTIVE_ALLOCATION_SLOTS - 1);
        }
    }

    pub(super) fn insert_new_active(&mut self, slot: usize, ptr: usize, size: usize, align: usize) {
        self.active[slot] = ActiveAllocEntry {
            ptr,
            size,
            align,
            state: ActiveAllocState::Occupied,
        };
        self.active_count = self.active_count.saturating_add(1);
        self.peak_active_count = self.peak_active_count.max(self.active_count);
    }

    pub(super) fn find_active_slot(&self, ptr: usize) -> Option<usize> {
        let mut slot = home_slot(ptr);
        for _ in 0..ACTIVE_ALLOCATION_SLOTS {
            match self.active[slot].state {
                ActiveAllocState::Empty => return None,
                ActiveAllocState::Occupied if self.active[slot].ptr == ptr => return Some(slot),
                ActiveAllocState::Occupied => {}
            }
            slot = (slot + 1) & (ACTIVE_ALLOCATION_SLOTS - 1);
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
                let entry = self.active[slot];
                (entry.size, entry.align)
            })
            .or_else(|| self.recent_freed_layout(ptr))
    }

    pub(super) fn occupancy(&self) -> TrackerOccupancy {
        let mut occupied = 0usize;
        let mut empty = 0usize;
        for entry in &self.active {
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

#[inline]
pub(super) const fn home_slot(ptr: usize) -> usize {
    home_slot_from_hash(pointer_hash(ptr))
}

#[inline]
pub(super) const fn tracker_shard(ptr: usize) -> usize {
    tracker_shard_from_hash(pointer_hash(ptr))
}

#[inline]
pub(super) const fn home_slot_from_hash(hash: u64) -> usize {
    ((hash << TRACKER_SHARD_BITS) >> (64 - ACTIVE_ALLOCATION_INDEX_BITS)) as usize
}

#[inline]
pub(super) const fn tracker_shard_from_hash(hash: u64) -> usize {
    (hash >> (64 - TRACKER_SHARD_BITS)) as usize
}
