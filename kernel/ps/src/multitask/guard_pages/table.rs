//! Per-process `PAGE_GUARD` bitset table: an epoch/reader-count seqlock over
//! 64-page slots (extracted from `guard_pages.rs` so the ring-proof lane
//! compiles the shipped protocol).
//!
//! - **Owner:** `kernel-ps`; `guard_pages.rs` supplies process identity.
//! - **Concurrency:** one writer at a time (the caller holds `ProcessStateLock`)
//!   bumps `epoch` odd, waits for `active_readers == 0`, edits slots and
//!   publishes `epoch` even. Readers (`#PF`, `IF=0`) register in
//!   `active_readers`, re-check `epoch`, read, deregister. Reader registration
//!   (`active_readers` RMW then `epoch` load) and the writer (`epoch` RMW then
//!   `active_readers` load) are a store-buffering pair, so all four accesses are
//!   `SeqCst`.
//! - **Evidence:** `formal/ring-proofs.d/mm_stack.tsv` (`guard-pages-*`) and the
//!   `guard-pages-dekker` herd7 pair.
use core::sync::atomic::{AtomicU64, Ordering};

use crate::multitask::slot_dir::AtomicDir;

/// `(process_generation, mm_generation)` of the owning address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct GuardOwner {
    pub(super) process_generation: u64,
    pub(super) mm_generation: u64,
}

pub(super) const PAGE_SIZE: u64 = 4096;
pub(super) const PAGES_PER_SLOT: u64 = 64;
pub(super) const SLOT_SPAN_BYTES: u64 = PAGES_PER_SLOT * PAGE_SIZE;
const SLOT_CHUNK: usize = 32;
const SLOT_DIR: usize = 32;
const MAX_GUARD_SLOTS: usize = SLOT_CHUNK * SLOT_DIR;

/// Bits `[first_bit, first_bit + page_cnt)` of a 64-page slot word. Callers keep
/// `first_bit + page_cnt <= 64` (a slot never spans past its 64-page chunk).
pub(super) const fn page_mask(first_bit: u32, page_cnt: u32) -> u64 {
    if page_cnt >= 64 { u64::MAX } else { ((1_u64 << page_cnt) - 1) << first_bit }
}

/// One slot-sized piece of a page-aligned range: the 64-page chunk holding
/// `cursor`, clipped to `end`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ChunkStep {
    pub(super) chunk_base: u64,
    pub(super) chunk_end: u64,
    pub(super) first_bit: u32,
    pub(super) page_cnt: u32,
}

/// Next chunk of `[cursor, end)`; `None` when the chunk would wrap past the top
/// of the address space (the range is not a user range).
pub(super) const fn chunk_step(cursor: u64, end: u64) -> Option<ChunkStep> {
    let chunk_base = cursor & !(SLOT_SPAN_BYTES - 1);
    let Some(chunk_top) = chunk_base.checked_add(SLOT_SPAN_BYTES) else {
        return None;
    };
    let chunk_end = if chunk_top < end { chunk_top } else { end };
    Some(ChunkStep {
        chunk_base,
        chunk_end,
        first_bit: ((cursor - chunk_base) / PAGE_SIZE) as u32,
        page_cnt: ((chunk_end - cursor) / PAGE_SIZE) as u32,
    })
}

/// Upper bound on the slots one `[start, end)` arm can claim: one per 64-page
/// chunk the range overlaps. An unaligned range overlaps one more chunk than
/// `pages / 64` rounded up.
pub(super) const fn max_slots_touched(start: u64, end: u64) -> usize {
    (((end - start) / PAGE_SIZE).div_ceil(PAGES_PER_SLOT) + 1) as usize
}

pub(super) struct GuardSlot {
    process_generation: AtomicU64,
    mm_generation: AtomicU64,
    start: AtomicU64,
    end: AtomicU64,
    bits: AtomicU64,
}

impl GuardSlot {
    const fn empty() -> Self {
        Self {
            process_generation: AtomicU64::new(0),
            mm_generation: AtomicU64::new(0),
            start: AtomicU64::new(0),
            end: AtomicU64::new(0),
            bits: AtomicU64::new(0),
        }
    }

    fn clear(&self) {
        self.bits.store(0, Ordering::Relaxed);
        self.start.store(0, Ordering::Relaxed);
        self.end.store(0, Ordering::Relaxed);
        self.process_generation.store(0, Ordering::Relaxed);
        self.mm_generation.store(0, Ordering::Relaxed);
    }
}

pub(super) struct ProcessGuardTable {
    epoch: AtomicU64,
    active_readers: AtomicU64,
    slot_bound: AtomicU64,
    pub(super) write_watch_token: AtomicU64,
    slots: AtomicDir<GuardSlot, SLOT_CHUNK, SLOT_DIR>,
}

impl ProcessGuardTable {
    pub(super) fn empty() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            active_readers: AtomicU64::new(0),
            slot_bound: AtomicU64::new(0),
            write_watch_token: AtomicU64::new(0),
            slots: AtomicDir::new(),
        }
    }

    pub(super) fn with_reader<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let e0 = self.epoch.load(Ordering::Acquire);
        if e0 & 1 != 0 {
            return None;
        }
        self.active_readers.fetch_add(1, Ordering::SeqCst);
        let e1 = self.epoch.load(Ordering::SeqCst);
        if e1 != e0 || (e1 & 1 != 0) {
            self.active_readers.fetch_sub(1, Ordering::Release);
            return None;
        }
        let result = f();
        self.active_readers.fetch_sub(1, Ordering::Release);
        Some(result)
    }

    pub(super) fn begin_write(&self) {
        let prev = self.epoch.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(prev & 1, 0, "guard table write re-entered");
        // ORDERING: SeqCst pairs with the reader's `active_readers` RMW + `epoch` load
        // (store-buffering): an Acquire load here would let the writer read zero readers
        // while a reader still read the old even epoch.
        while self.active_readers.load(Ordering::SeqCst) != 0 {
            core::hint::spin_loop();
        }
    }

    pub(super) fn end_write(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }

    fn find_or_alloc_slot(&self, owner: GuardOwner, chunk_base: u64) -> Option<usize> {
        let bound = self.slot_bound.load(Ordering::Relaxed) as usize;
        let proc_gen = owner.process_generation;
        let mm_gen = owner.mm_generation;
        let mut first_free: Option<usize> = None;
        for idx in 0..bound {
            let Some(slot) = self.slots.get(idx) else {
                continue;
            };
            let s_proc = slot.process_generation.load(Ordering::Relaxed);
            let s_mm = slot.mm_generation.load(Ordering::Relaxed);
            let bits = slot.bits.load(Ordering::Relaxed);
            let s_start = slot.start.load(Ordering::Relaxed);
            if s_proc == proc_gen && s_mm == mm_gen && bits != 0 && s_start == chunk_base {
                return Some(idx);
            }
            if first_free.is_none() && (bits == 0 || s_proc != proc_gen || s_mm != mm_gen) {
                first_free = Some(idx);
            }
        }
        if let Some(idx) = first_free {
            return Some(idx);
        }
        if bound >= MAX_GUARD_SLOTS {
            return None;
        }
        if !self.slots.ensure(bound, GuardSlot::empty) {
            return None;
        }
        self.slot_bound.store((bound + 1) as u64, Ordering::Release);
        Some(bound)
    }

    /// Publishes every directory chunk a `set_range(start, end)` can touch, so the
    /// write epoch never allocates. False means an allocation failed (nothing armed).
    pub(super) fn reserve_slots(&self, start: u64, end: u64) -> bool {
        let slots_needed = max_slots_touched(start, end);
        let cur_bound = self.slot_bound.load(Ordering::Relaxed) as usize;
        for i in 0..slots_needed {
            let idx = cur_bound + i;
            if idx < MAX_GUARD_SLOTS && !self.slots.ensure(idx, GuardSlot::empty) {
                return false;
            }
        }
        true
    }

    pub(super) fn set_range(&self, owner: GuardOwner, start: u64, end: u64) -> bool {
        if start >= end || !start.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE) {
            return false;
        }
        // Pre-ensure chunks for worst-case new slots before taking the write epoch.
        if !self.reserve_slots(start, end) {
            return false;
        }

        self.begin_write();
        let proc_gen = owner.process_generation;
        let mm_gen = owner.mm_generation;
        let mut cursor = start;
        let mut ok = true;
        while cursor < end {
            let Some(step) = chunk_step(cursor, end) else {
                ok = false;
                break;
            };
            let ChunkStep { chunk_base, chunk_end, first_bit, page_cnt } = step;
            let mask = page_mask(first_bit, page_cnt);
            if let Some(idx) = self.find_or_alloc_slot(owner, chunk_base)
                && let Some(slot) = self.slots.get(idx)
            {
                let same_owner = slot.process_generation.load(Ordering::Relaxed) == proc_gen
                    && slot.mm_generation.load(Ordering::Relaxed) == mm_gen
                    && slot.start.load(Ordering::Relaxed) == chunk_base
                    && slot.bits.load(Ordering::Relaxed) != 0;
                if same_owner {
                    let prev_end = slot.end.load(Ordering::Relaxed);
                    slot.end.store(prev_end.max(chunk_end), Ordering::Relaxed);
                    slot.bits.fetch_or(mask, Ordering::Relaxed);
                } else {
                    slot.process_generation.store(proc_gen, Ordering::Relaxed);
                    slot.mm_generation.store(mm_gen, Ordering::Relaxed);
                    slot.start.store(chunk_base, Ordering::Relaxed);
                    slot.end.store(chunk_end, Ordering::Relaxed);
                    slot.bits.store(mask, Ordering::Relaxed);
                }
            } else {
                ok = false;
                break;
            }
            cursor = chunk_end;
        }
        self.end_write();
        ok
    }

    pub(super) fn clear_range(&self, owner: GuardOwner, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.begin_write();
        let bound = self.slot_bound.load(Ordering::Relaxed) as usize;
        let proc_gen = owner.process_generation;
        let mm_gen = owner.mm_generation;
        for idx in 0..bound {
            let Some(slot) = self.slots.get(idx) else {
                continue;
            };
            if slot.process_generation.load(Ordering::Relaxed) != proc_gen
                || slot.mm_generation.load(Ordering::Relaxed) != mm_gen
            {
                continue;
            }
            let bits = slot.bits.load(Ordering::Relaxed);
            if bits == 0 {
                continue;
            }
            let s_start = slot.start.load(Ordering::Relaxed);
            let s_end = slot.end.load(Ordering::Relaxed);
            if end <= s_start || start >= s_end {
                continue;
            }
            let lo = start.max(s_start);
            let hi = end.min(s_end);
            let first_bit = ((lo - s_start) / PAGE_SIZE) as u32;
            let page_cnt = ((hi - lo) / PAGE_SIZE) as u32;
            let mask = page_mask(first_bit, page_cnt);
            let remaining = bits & !mask;
            if remaining == 0 {
                slot.clear();
            } else {
                slot.bits.store(remaining, Ordering::Relaxed);
            }
        }
        self.end_write();
    }

    pub(super) fn check_range(&self, owner: GuardOwner, start: u64, end: u64) -> Option<bool> {
        let bound = self.slot_bound.load(Ordering::Acquire) as usize;
        if bound == 0 {
            return Some(false);
        }
        let proc_gen = owner.process_generation;
        let mm_gen = owner.mm_generation;
        self.with_reader(|| {
            let bound = self.slot_bound.load(Ordering::Acquire) as usize;
            for idx in 0..bound {
                let Some(slot) = self.slots.get(idx) else {
                    continue;
                };
                if slot.process_generation.load(Ordering::Relaxed) != proc_gen
                    || slot.mm_generation.load(Ordering::Relaxed) != mm_gen
                {
                    continue;
                }
                let bits = slot.bits.load(Ordering::Acquire);
                if bits == 0 {
                    continue;
                }
                let s_start = slot.start.load(Ordering::Relaxed);
                let s_end = slot.end.load(Ordering::Relaxed);
                if end <= s_start || start >= s_end {
                    continue;
                }
                let lo = start.max(s_start);
                let hi = end.min(s_end);
                let first_bit = ((lo - s_start) / PAGE_SIZE) as u32;
                let page_cnt = ((hi - lo) / PAGE_SIZE) as u32;
                let mask = page_mask(first_bit, page_cnt);
                if bits & mask != 0 {
                    return true;
                }
            }
            false
        })
    }

    pub(super) fn check_or_consume(&self, owner: GuardOwner, page: u64, consume: bool) -> Option<bool> {
        self.with_reader(|| self.page_state(owner, page, consume))
    }

    /// The reader body of [`Self::check_or_consume`]; only valid inside `with_reader`.
    pub(super) fn page_state(&self, owner: GuardOwner, page: u64, consume: bool) -> bool {
        let proc_gen = owner.process_generation;
        let mm_gen = owner.mm_generation;
        {
            let bound = self.slot_bound.load(Ordering::Acquire) as usize;
            for idx in 0..bound {
                let Some(slot) = self.slots.get(idx) else {
                    continue;
                };
                if slot.process_generation.load(Ordering::Relaxed) != proc_gen
                    || slot.mm_generation.load(Ordering::Relaxed) != mm_gen
                {
                    continue;
                }
                let s_start = slot.start.load(Ordering::Relaxed);
                let s_end = slot.end.load(Ordering::Relaxed);
                if page < s_start || page >= s_end {
                    continue;
                }
                let bit = 1_u64 << ((page - s_start) / PAGE_SIZE);
                if consume {
                    let prev = slot.bits.fetch_and(!bit, Ordering::AcqRel);
                    if prev & bit != 0 {
                        return true;
                    }
                } else if slot.bits.load(Ordering::Acquire) & bit != 0 {
                    return true;
                }
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: GuardOwner = GuardOwner { process_generation: 2, mm_generation: 3 };

    #[test]
    fn page_mask_covers_exactly_the_requested_bits() {
        assert_eq!(page_mask(0, 64), u64::MAX);
        assert_eq!(page_mask(0, 1), 1);
        assert_eq!(page_mask(63, 1), 1 << 63);
        assert_eq!(page_mask(4, 3), 0b111_0000);
    }

    /// Regression: `set_range` reserved `ceil(pages / 64)` directory slots, but an
    /// unaligned range overlaps one more 64-page chunk. At a directory-chunk edge
    /// the last slot's chunk was then allocated inside the write epoch.
    #[test]
    fn reserve_covers_the_extra_slot_of_an_unaligned_range() {
        let table = ProcessGuardTable::empty();
        // Last page of chunk 0 plus the first page of chunk 1: two slots, two pages.
        let start = SLOT_SPAN_BYTES - PAGE_SIZE;
        let end = SLOT_SPAN_BYTES + PAGE_SIZE;
        assert_eq!(max_slots_touched(start, end), 2);
        // Pretend `SLOT_CHUNK - 1` slots are already bound: the next two slots
        // straddle the first and second directory chunk.
        table.slot_bound.store((SLOT_CHUNK - 1) as u64, Ordering::Relaxed);
        assert!(table.slots.ensure(0, GuardSlot::empty));
        assert!(table.reserve_slots(start, end));
        assert!(table.slots.get(SLOT_CHUNK - 1).is_some());
        assert!(table.slots.get(SLOT_CHUNK).is_some(), "second slot's chunk must be reserved before the epoch");
    }

    #[test]
    fn range_crossing_a_chunk_boundary_arms_both_slots() {
        let table = ProcessGuardTable::empty();
        let start = SLOT_SPAN_BYTES - PAGE_SIZE;
        let end = SLOT_SPAN_BYTES + PAGE_SIZE;
        assert!(table.set_range(OWNER, start, end));
        assert_eq!(table.check_or_consume(OWNER, start, true), Some(true));
        assert_eq!(table.check_or_consume(OWNER, SLOT_SPAN_BYTES, true), Some(true));
        assert_eq!(table.check_or_consume(OWNER, start, false), Some(false));
    }

    #[test]
    fn range_at_the_top_of_the_address_space_is_refused_not_wrapped() {
        let table = ProcessGuardTable::empty();
        let start = 0xFFFF_FFFF_FFFF_E000_u64;
        let end = 0xFFFF_FFFF_FFFF_F000_u64;
        assert!(chunk_step(start, end).is_none());
        assert!(!table.set_range(OWNER, start, end));
        assert_eq!(table.check_or_consume(OWNER, start, false), Some(false));
        // A refused arm still leaves the epoch even, so readers are not stuck.
        assert!(table.check_range(OWNER, start, end).is_some());
    }
}
