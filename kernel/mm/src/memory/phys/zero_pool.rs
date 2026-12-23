//! Bounded lock-free background zeroed-frame and 2 MiB block pools.
//!
//! - **Owner:** `kernel-mm` physical allocator; `phys.rs` owns the global
//!   instances and physical-frame lifetime, this module owns the lock-free
//!   pre-zeroed 4 KiB frame ring, 2 MiB contiguous block ring, and
//!   watermark-bounded scrubbing protocol.
//! - **Boundary:** Accepts only naturally aligned, nonzero physical units
//!   exclusively allocated from `PHYS_POOL` and completely zeroed before
//!   publication.
//! - **Lifecycle:** `scrub_step` allocates a bounded batch from `PHYS_POOL`,
//!   releases the allocator lock, zeroes each unit outside any lock, and
//!   publishes it into the ring. Consumers pop exclusively owned all-zero
//!   units. When free memory drops below the low watermark (or on allocator
//!   exhaustion/contiguous/fixed claims), `drain` returns every pooled unit
//!   back to `PHYS_POOL` exactly once.
//! - **Concurrency:** Lock-free bounded Vyukov MPMC ring over power-of-two
//!   slots with sequence numbers. Safe across concurrent scrubbers, poppers,
//!   and drainers with no lockdep class and no spinning under preemption.
//! - **Failure:** Full ring, empty ring, fault injection, misaligned address, or
//!   low-memory watermark returns cleanly without leaking or double-freeing a
//!   frame or block.
//! - **Forbidden:** Never hold the central allocator or frame-cache lock across
//!   `memset`; never publish an unzeroed unit; never starve low-memory
//!   allocations or bypass the kernel reserve watermark for user callers.
//! - **Evidence:** `zero_pool` host unit tests verifying zero contents,
//!   bounded capacity, watermark draining, lock-free scrubbing, accounting
//!   conservation, 2 MiB alignment, and concurrent stress without duplication
//!   or leaks.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use x86_64::PhysAddr;

use super::{ANON_HUGE_PAGE_COUNT, PAGE_SIZE};

/// Byte size of one 2 MiB contiguous zeroed block.
pub(super) const ZERO_HUGE_BLOCK_BYTES: u64 = ANON_HUGE_PAGE_COUNT as u64 * PAGE_SIZE;

/// Default capacity of the global pre-zeroed 4 KiB frame pool (512 * 4 KiB = 2 MiB).
pub const ZERO_POOL_CAPACITY: usize = 512;
/// Frames above `min_free_frames` below which the 4 KiB pool drains back to `PHYS_POOL`.
pub(super) const ZERO_POOL_LOW_HEADROOM: usize = 512;
/// Frames above `min_free_frames` required before 4 KiB `scrub_step` allocates frames.
pub(super) const ZERO_POOL_HIGH_HEADROOM: usize = 1024;

/// Default capacity of the global pre-zeroed 2 MiB contiguous block pool (8 * 2 MiB = 16 MiB).
pub const ZERO_HUGE_POOL_CAPACITY: usize = 8;
/// Frames above `min_free_frames` below which the 2 MiB pool drains back to `PHYS_POOL` (16 MiB).
pub(super) const ZERO_HUGE_POOL_LOW_HEADROOM: usize = 8 * ANON_HUGE_PAGE_COUNT;
/// Frames above `min_free_frames` required before 2 MiB scrubbing allocates blocks (32 MiB).
pub(super) const ZERO_HUGE_POOL_HIGH_HEADROOM: usize = 16 * ANON_HUGE_PAGE_COUNT;

/// Maximum units allocated per batch inside `scrub_step` to bound stack use
/// and keep allocator hold times short.
const SCRUB_BATCH: usize = 32;
/// Maximum CAS retries for a contended slot before returning transiently.
const MAX_SLOT_RETRIES: usize = 16;

/// Diagnostic counters for the background zeroed-frame pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZeroPoolStats {
    pub capacity: usize,
    pub queued: usize,
    pub hits: u64,
    pub misses: u64,
    pub scrubbed: u64,
    pub drained: u64,
    pub watermark_bypasses: u64,
}

#[repr(align(64))]
struct ZeroSlot {
    /// Sequence number authorizing producer write (`seq == pos`) or consumer
    /// read (`seq == pos + 1`). Initialized to the slot index.
    seq: AtomicUsize,
    /// Aligned nonzero physical address of an exclusively owned zeroed 4 KiB frame.
    frame: AtomicU64,
}

impl ZeroSlot {
    const fn new(seq: usize) -> Self {
        Self {
            seq: AtomicUsize::new(seq),
            frame: AtomicU64::new(0),
        }
    }
}

/// Bounded, lock-free MPMC ring of pre-zeroed physical units (`UNIT_BYTES`).
///
/// `CAP` must be a power of two and at least 2; `UNIT_BYTES` must be a nonzero
/// multiple of `PAGE_SIZE` (4 KiB for `ZeroFramePool`, 2 MiB for `ZeroHugePool`).
/// Every unit stored inside a live slot is exclusively owned by this pool
/// (marked used in `PHYS_POOL`, never cached in a CPU magazine).
pub(super) struct ZeroPool<const CAP: usize, const UNIT_BYTES: u64> {
    slots: [ZeroSlot; CAP],
    head: AtomicUsize,
    tail: AtomicUsize,
    low_headroom: usize,
    high_headroom: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    scrubbed: AtomicU64,
    drained: AtomicU64,
    watermark_bypasses: AtomicU64,
}

pub(super) type ZeroFramePool<const CAP: usize> = ZeroPool<CAP, PAGE_SIZE>;
pub(super) type ZeroHugePool<const CAP: usize> = ZeroPool<CAP, ZERO_HUGE_BLOCK_BYTES>;

impl<const CAP: usize, const UNIT_BYTES: u64> ZeroPool<CAP, UNIT_BYTES> {
    const MASK: usize = CAP - 1;
    const UNIT_FRAMES: usize = (UNIT_BYTES / PAGE_SIZE) as usize;

    pub(super) const fn new(low_headroom: usize, high_headroom: usize) -> Self {
        assert!(CAP >= 2 && CAP.is_power_of_two(), "ZeroPool capacity must be power of two >= 2");
        assert!(
            UNIT_BYTES >= PAGE_SIZE && UNIT_BYTES.is_multiple_of(PAGE_SIZE),
            "ZeroPool unit size must be a nonzero multiple of PAGE_SIZE"
        );
        assert!(low_headroom <= high_headroom, "low headroom must not exceed high headroom");
        let mut slots = [const { ZeroSlot::new(0) }; CAP];
        let mut i = 0;
        while i < CAP {
            slots[i] = ZeroSlot::new(i);
            i += 1;
        }
        Self {
            slots,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            low_headroom,
            high_headroom,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            scrubbed: AtomicU64::new(0),
            drained: AtomicU64::new(0),
            watermark_bypasses: AtomicU64::new(0),
        }
    }

    /// Advisory count of queued units. Never underflows or exceeds `CAP`.
    #[inline]
    pub(super) fn queued(&self) -> usize {
        // ORDERING: Relaxed advisory snapshot; race where consumer advances
        // head past tail yields `diff > CAP`, clamped to 0.
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Relaxed);
        let diff = t.wrapping_sub(h);
        if diff > CAP { 0 } else { diff }
    }

    #[inline]
    pub(super) fn stats(&self) -> ZeroPoolStats {
        // ORDERING: Relaxed monotonic diagnostics.
        ZeroPoolStats {
            capacity: CAP,
            queued: self.queued(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            scrubbed: self.scrubbed.load(Ordering::Relaxed),
            drained: self.drained.load(Ordering::Relaxed),
            watermark_bypasses: self.watermark_bypasses.load(Ordering::Relaxed),
        }
    }

    /// Publishes one exclusively owned, already-zeroed physical unit.
    /// Returns `false` if the ring is full, contended beyond the retry cap, or
    /// the address is invalid/misaligned (caller retains ownership and must free it).
    pub(super) fn try_push_zeroed(&self, frame_phys: u64) -> bool {
        if frame_phys == 0 || !frame_phys.is_multiple_of(UNIT_BYTES) {
            return false;
        }
        let mut pos = self.tail.load(Ordering::Relaxed);
        for _ in 0..MAX_SLOT_RETRIES {
            let slot = &self.slots[pos & Self::MASK];
            // ORDERING: Acquire pairs with the consumer's Release store of
            // `pos + CAP` so prior slot reads complete before reuse.
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = (seq as isize).wrapping_sub(pos as isize);
            if diff == 0 {
                match self.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        slot.frame.store(frame_phys, Ordering::Relaxed);
                        // ORDERING: Release publishes the zeroed unit contents
                        // and `slot.frame` before a consumer observes `pos + 1`.
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(observed) => pos = observed,
                }
            } else if diff < 0 {
                return false;
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
        false
    }

    /// Pops one exclusively owned, already-zeroed physical unit without counting
    /// hits/misses (used internally by `drain` and batch pop).
    fn try_pop_raw(&self) -> Option<PhysAddr> {
        let mut pos = self.head.load(Ordering::Relaxed);
        for _ in 0..MAX_SLOT_RETRIES {
            let slot = &self.slots[pos & Self::MASK];
            // ORDERING: Acquire pairs with the producer's Release store of
            // `pos + 1`, ensuring the completed zeroing is visible.
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = (seq as isize).wrapping_sub(pos.wrapping_add(1) as isize);
            if diff == 0 {
                match self.head.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let frame_phys = slot.frame.load(Ordering::Relaxed);
                        // ORDERING: Release returns the empty slot to producers
                        // for the next lap only after reading `slot.frame`.
                        slot.seq.store(pos.wrapping_add(CAP), Ordering::Release);
                        debug_assert!(frame_phys != 0 && frame_phys.is_multiple_of(UNIT_BYTES));
                        return Some(PhysAddr::new(frame_phys));
                    }
                    Err(observed) => pos = observed,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.head.load(Ordering::Relaxed);
            }
        }
        None
    }

    /// Pops one pre-zeroed unit if available, updating hit/miss counters.
    pub(super) fn try_pop_zeroed(&self) -> Option<PhysAddr> {
        let frame = self.try_pop_raw();
        if frame.is_some() {
            // ORDERING: Relaxed diagnostic counter.
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        frame
    }

    /// Pops up to `out.len()` pre-zeroed units, returning the count filled.
    pub(super) fn try_pop_zeroed_batch(&self, out: &mut [PhysAddr]) -> usize {
        let mut filled = 0;
        while filled < out.len() {
            let Some(frame) = self.try_pop_raw() else {
                break;
            };
            out[filled] = frame;
            filled += 1;
        }
        if filled > 0 {
            self.hits.fetch_add(filled as u64, Ordering::Relaxed);
        }
        if filled < out.len() {
            self.misses.fetch_add((out.len() - filled) as u64, Ordering::Relaxed);
        }
        filled
    }

    /// Returns up to `CAP` currently queued units to `free_batch`.
    /// Bounded so concurrent producers cannot starve the drainer.
    pub(super) fn drain_with(&self, mut free_batch: impl FnMut(&[PhysAddr])) -> usize {
        let mut buf = [PhysAddr::new(0); SCRUB_BATCH];
        let mut total = 0usize;
        while total < CAP {
            let limit = (CAP - total).min(SCRUB_BATCH);
            let mut got = 0usize;
            while got < limit {
                let Some(frame) = self.try_pop_raw() else {
                    break;
                };
                buf[got] = frame;
                got += 1;
            }
            if got == 0 {
                break;
            }
            free_batch(&buf[..got]);
            total += got;
            if got < limit {
                break;
            }
        }
        if total > 0 {
            self.drained.fetch_add(total as u64, Ordering::Relaxed);
        }
        total
    }

    /// Allocates up to `max_units`, zeroes each unit *outside* the allocator
    /// lock, and publishes them into the pool.
    ///
    /// If free memory drops below `min_free_frames + low_headroom`, the pool
    /// drains back via `free_batch` and returns `0`. If free memory is at or
    /// below `min_free_frames + high_headroom` (or headroom is smaller than one
    /// unit), scrubbing is bypassed.
    pub(super) fn scrub_step_with(
        &self,
        max_units: usize,
        free_frames: impl Fn() -> usize,
        min_free_frames: usize,
        mut alloc_batch: impl FnMut(&mut [PhysAddr]) -> usize,
        mut zero_unit: impl FnMut(PhysAddr),
        mut free_batch: impl FnMut(&[PhysAddr]),
    ) -> usize {
        if max_units == 0 {
            return 0;
        }
        let low_wm = min_free_frames.saturating_add(self.low_headroom);
        let high_wm = min_free_frames.saturating_add(self.high_headroom);
        let free = free_frames();
        if free < low_wm {
            self.watermark_bypasses.fetch_add(1, Ordering::Relaxed);
            self.drain_with(&mut free_batch);
            return 0;
        }
        if free <= high_wm {
            self.watermark_bypasses.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let headroom_units = free.saturating_sub(high_wm) / Self::UNIT_FRAMES;
        if headroom_units == 0 {
            self.watermark_bypasses.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let room = CAP.saturating_sub(self.queued());
        let mut remaining = max_units.min(room).min(headroom_units);
        if remaining == 0 {
            return 0;
        }

        let mut buf = [PhysAddr::new(0); SCRUB_BATCH];
        let mut published = 0usize;
        while remaining > 0 {
            let want = remaining.min(SCRUB_BATCH);
            let got = alloc_batch(&mut buf[..want]);
            if got == 0 {
                break;
            }
            for i in 0..got {
                let frame = buf[i];
                if frame.as_u64() == 0 || !frame.as_u64().is_multiple_of(UNIT_BYTES) {
                    free_batch(&buf[i..got]);
                    remaining = 0;
                    break;
                }
                // Zero strictly outside any allocator or pool lock.
                zero_unit(frame);
                if !self.try_push_zeroed(frame.as_u64()) {
                    // Pool filled concurrently (or contended); return the rest
                    // cleanly so no unit leaks.
                    free_batch(&buf[i..got]);
                    remaining = 0;
                    break;
                }
                published += 1;
            }
            if remaining == 0 {
                break;
            }
            remaining = remaining.saturating_sub(got);
            if got < want || free_frames() <= high_wm {
                break;
            }
        }
        if published > 0 {
            self.scrubbed.fetch_add(published as u64, Ordering::Relaxed);
        }
        published
    }
}

pub(super) static ZERO_POOL: ZeroFramePool<ZERO_POOL_CAPACITY> =
    ZeroFramePool::new(ZERO_POOL_LOW_HEADROOM, ZERO_POOL_HIGH_HEADROOM);
pub(super) static ZERO_HUGE_POOL: ZeroHugePool<ZERO_HUGE_POOL_CAPACITY> =
    ZeroHugePool::new(ZERO_HUGE_POOL_LOW_HEADROOM, ZERO_HUGE_POOL_HIGH_HEADROOM);

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use std::sync::{Arc, Mutex};

    struct MockBacking {
        free: Vec<usize>,
        pages: Vec<[u8; PAGE_SIZE as usize]>,
        min_free: usize,
        allocs: usize,
        frees: usize,
        double_frees: usize,
        in_use: Vec<bool>,
    }

    impl MockBacking {
        fn new(total_frames: usize, min_free: usize, dirty_byte: u8) -> Self {
            // Skip frame 0 so physical addresses are nonzero.
            let pages = vec![[dirty_byte; PAGE_SIZE as usize]; total_frames + 1];
            let free = (1..=total_frames).rev().collect();
            let in_use = vec![false; total_frames + 1];
            Self {
                free,
                pages,
                min_free,
                allocs: 0,
                frees: 0,
                double_frees: 0,
                in_use,
            }
        }

        fn alloc_batch(&mut self, out: &mut [PhysAddr]) -> usize {
            let mut n = 0;
            while n < out.len() {
                if self.free.len() <= self.min_free {
                    break;
                }
                let Some(idx) = self.free.pop() else {
                    break;
                };
                assert!(!self.in_use[idx], "mock allocated already-live frame {idx}");
                self.in_use[idx] = true;
                self.allocs += 1;
                out[n] = PhysAddr::new(idx as u64 * PAGE_SIZE);
                n += 1;
            }
            n
        }

        fn free_batch(&mut self, frames: &[PhysAddr]) {
            for &phys in frames {
                let idx = (phys.as_u64() / PAGE_SIZE) as usize;
                if !self.in_use[idx] {
                    self.double_frees += 1;
                    panic!("double free of frame {idx}");
                }
                self.in_use[idx] = false;
                self.free.push(idx);
                self.frees += 1;
            }
        }

        fn live_count(&self) -> usize {
            self.in_use.iter().filter(|&&b| b).count()
        }
    }

    #[test]
    fn popped_frames_are_genuinely_all_zero_and_zeroing_runs_unlocked() {
        let pool: ZeroFramePool<16> = ZeroFramePool::new(4, 8);
        let backing = Mutex::new(MockBacking::new(64, 2, 0xA5));
        let zeroed_unlocked = AtomicUsize::new(0);

        let scrubbed = pool.scrub_step_with(
            12,
            || backing.lock().unwrap().free.len(),
            2,
            |out| backing.lock().unwrap().alloc_batch(out),
            |phys| {
                // Verify the mock allocator mutex is NOT held across memset!
                let mut guard = backing
                    .try_lock()
                    .expect("allocator lock must never be held during zeroing");
                let idx = (phys.as_u64() / PAGE_SIZE) as usize;
                guard.pages[idx].fill(0);
                zeroed_unlocked.fetch_add(1, Ordering::Relaxed);
            },
            |frames| backing.lock().unwrap().free_batch(frames),
        );
        assert_eq!(scrubbed, 12);
        assert_eq!(zeroed_unlocked.load(Ordering::Relaxed), 12);
        assert_eq!(pool.stats().queued, 12);
        assert_eq!(pool.stats().scrubbed, 12);
        assert_eq!(backing.lock().unwrap().live_count(), 12);

        let mut popped = Vec::new();
        while let Some(frame) = pool.try_pop_zeroed() {
            let idx = (frame.as_u64() / PAGE_SIZE) as usize;
            let guard = backing.lock().unwrap();
            assert!(
                guard.pages[idx].iter().all(|&b| b == 0),
                "popped frame {idx} was not completely zeroed"
            );
            popped.push(frame);
        }
        assert_eq!(popped.len(), 12);
        assert_eq!(pool.stats().hits, 12);
        assert_eq!(pool.stats().misses, 1);

        backing.lock().unwrap().free_batch(&popped);
        let b = backing.lock().unwrap();
        assert_eq!(b.allocs, b.frees);
        assert_eq!(b.live_count(), 0);
        assert_eq!(b.double_frees, 0);
    }

    #[test]
    fn capacity_is_strictly_bounded_and_overflow_frames_are_returned() {
        let pool: ZeroFramePool<8> = ZeroFramePool::new(2, 4);
        let backing = Mutex::new(MockBacking::new(64, 0, 0xCC));

        let n1 = pool.scrub_step_with(
            32,
            || backing.lock().unwrap().free.len(),
            0,
            |out| backing.lock().unwrap().alloc_batch(out),
            |phys| {
                let mut g = backing.try_lock().unwrap();
                g.pages[(phys.as_u64() / PAGE_SIZE) as usize].fill(0);
            },
            |frames| backing.lock().unwrap().free_batch(frames),
        );
        assert_eq!(n1, 8);
        assert_eq!(pool.stats().queued, 8);

        // Attempting to push one extra frame fails closed without overwriting.
        let mut extra = [PhysAddr::new(0)];
        assert_eq!(backing.lock().unwrap().alloc_batch(&mut extra), 1);
        assert!(!pool.try_push_zeroed(extra[0].as_u64()));
        assert!(!pool.try_push_zeroed(0));
        assert!(!pool.try_push_zeroed(PAGE_SIZE + 8));
        backing.lock().unwrap().free_batch(&extra);

        let drained = pool.drain_with(|frames| backing.lock().unwrap().free_batch(frames));
        assert_eq!(drained, 8);
        assert_eq!(pool.stats().queued, 0);
        assert_eq!(pool.stats().drained, 8);
        let b = backing.lock().unwrap();
        assert_eq!(b.allocs, b.frees);
        assert_eq!(b.live_count(), 0);
        assert_eq!(b.double_frees, 0);
    }

    #[test]
    fn low_watermark_drains_pool_and_high_watermark_bypasses_scrub() {
        let pool: ZeroFramePool<16> = ZeroFramePool::new(10, 20);
        let backing = Mutex::new(MockBacking::new(40, 2, 0x5A));

        // Plenty of free frames (40 > 2 + 20 = 22): scrubs up to free - high_wm = 18 -> capped at 16.
        let scrubbed = pool.scrub_step_with(
            16,
            || backing.lock().unwrap().free.len(),
            2,
            |out| backing.lock().unwrap().alloc_batch(out),
            |phys| {
                let mut g = backing.try_lock().unwrap();
                g.pages[(phys.as_u64() / PAGE_SIZE) as usize].fill(0);
            },
            |frames| backing.lock().unwrap().free_batch(frames),
        );
        assert_eq!(scrubbed, 16);
        assert_eq!(pool.stats().queued, 16);

        // Free memory is 24; reserve 10 external frames so free = 14 (<= high_wm 22, >= low_wm 12).
        let mut pressure = [PhysAddr::new(0); 10];
        assert_eq!(backing.lock().unwrap().alloc_batch(&mut pressure), 10);
        let bypassed = pool.scrub_step_with(
            4,
            || backing.lock().unwrap().free.len(),
            2,
            |out| backing.lock().unwrap().alloc_batch(out),
            |_| panic!("must not allocate or zero in watermark band"),
            |frames| backing.lock().unwrap().free_batch(frames),
        );
        assert_eq!(bypassed, 0);
        assert_eq!(pool.stats().queued, 16, "between low and high stays parked");
        assert_eq!(pool.stats().watermark_bypasses, 1);

        // Push free memory below low watermark (14 - 4 = 10 < 12): scrub_step drains pool!
        let mut more_pressure = [PhysAddr::new(0); 4];
        assert_eq!(backing.lock().unwrap().alloc_batch(&mut more_pressure), 4);
        let drained_on_pressure = pool.scrub_step_with(
            4,
            || backing.lock().unwrap().free.len(),
            2,
            |_| panic!("must not allocate below low watermark"),
            |_| panic!("must not zero below low watermark"),
            |frames| backing.lock().unwrap().free_batch(frames),
        );
        assert_eq!(drained_on_pressure, 0);
        assert_eq!(pool.stats().queued, 0);
        assert_eq!(pool.stats().drained, 16);
        assert_eq!(pool.stats().watermark_bypasses, 2);

        backing.lock().unwrap().free_batch(&more_pressure);
        backing.lock().unwrap().free_batch(&pressure);
        let b = backing.lock().unwrap();
        assert_eq!(b.allocs, b.frees);
        assert_eq!(b.live_count(), 0);
        assert_eq!(b.double_frees, 0);
    }

    #[test]
    fn batch_pop_handles_partial_and_exact_counts() {
        let pool: ZeroFramePool<16> = ZeroFramePool::new(2, 4);
        let backing = Mutex::new(MockBacking::new(32, 0, 0xFF));
        let scrubbed = pool.scrub_step_with(
            5,
            || backing.lock().unwrap().free.len(),
            0,
            |out| backing.lock().unwrap().alloc_batch(out),
            |phys| {
                let mut g = backing.try_lock().unwrap();
                g.pages[(phys.as_u64() / PAGE_SIZE) as usize].fill(0);
            },
            |frames| backing.lock().unwrap().free_batch(frames),
        );
        assert_eq!(scrubbed, 5);

        let mut out = [PhysAddr::new(0); 8];
        let popped = pool.try_pop_zeroed_batch(&mut out);
        assert_eq!(popped, 5);
        assert_eq!(pool.stats().hits, 5);
        assert_eq!(pool.stats().misses, 3);
        backing.lock().unwrap().free_batch(&out[..popped]);
        let b = backing.lock().unwrap();
        assert_eq!(b.allocs, b.frees);
        assert_eq!(b.live_count(), 0);
    }

    #[test]
    fn concurrent_scrub_pop_and_drain_never_duplicates_or_leaks() {
        use std::sync::atomic::AtomicBool;
        const TOTAL: usize = 256;
        let pool = Arc::new(ZeroFramePool::<64>::new(8, 16));
        let backing = Arc::new(Mutex::new(MockBacking::new(TOTAL, 0, 0xDE)));
        let live: Vec<AtomicBool> = (0..=TOTAL).map(|_| AtomicBool::new(false)).collect();
        let live = &live;

        std::thread::scope(|scope| {
            // 2 producer threads scrubbing dirty frames.
            for _ in 0..2 {
                let pool = Arc::clone(&pool);
                let backing = Arc::clone(&backing);
                scope.spawn(move || {
                    let alloc_held = core::cell::Cell::new(false);
                    for _ in 0..200 {
                        pool.scrub_step_with(
                            16,
                            || {
                                alloc_held.set(true);
                                let free = backing.lock().unwrap().free.len();
                                alloc_held.set(false);
                                free
                            },
                            0,
                            |out| {
                                alloc_held.set(true);
                                let mut g = backing.lock().unwrap();
                                let got = g.alloc_batch(out);
                                for &p in &out[..got] {
                                    let idx = (p.as_u64() / PAGE_SIZE) as usize;
                                    g.pages[idx].fill(0x7E);
                                }
                                drop(g);
                                alloc_held.set(false);
                                got
                            },
                            |phys| {
                                assert!(!alloc_held.get(), "no lock across memset");
                                let mut g = backing.lock().unwrap();
                                g.pages[(phys.as_u64() / PAGE_SIZE) as usize].fill(0);
                            },
                            |frames| backing.lock().unwrap().free_batch(frames),
                        );
                    }
                });
            }
            // 3 consumer threads popping single + batch and checking all-zero.
            for tid in 0..3 {
                let pool = Arc::clone(&pool);
                let backing = Arc::clone(&backing);
                scope.spawn(move || {
                    let mut buf = [PhysAddr::new(0); 8];
                    for _ in 0..250 {
                        let got = if tid == 0 {
                            pool.try_pop_zeroed()
                                .map(|f| {
                                    buf[0] = f;
                                    1
                                })
                                .unwrap_or(0)
                        } else {
                            pool.try_pop_zeroed_batch(&mut buf)
                        };
                        for &phys in &buf[..got] {
                            let idx = (phys.as_u64() / PAGE_SIZE) as usize;
                            assert!(
                                !live[idx].swap(true, Ordering::AcqRel),
                                "frame {idx} handed out twice from zero pool"
                            );
                            let g = backing.lock().unwrap();
                            assert!(
                                g.pages[idx].iter().all(|&b| b == 0),
                                "dirty frame {idx} popped from zero pool"
                            );
                        }
                        if got > 0 {
                            for &phys in &buf[..got] {
                                let idx = (phys.as_u64() / PAGE_SIZE) as usize;
                                live[idx].store(false, Ordering::Release);
                            }
                            backing.lock().unwrap().free_batch(&buf[..got]);
                        }
                    }
                });
            }
            // 1 drainer thread.
            {
                let pool = Arc::clone(&pool);
                let backing = Arc::clone(&backing);
                scope.spawn(move || {
                    for _ in 0..80 {
                        pool.drain_with(|frames| {
                            for &phys in frames {
                                let idx = (phys.as_u64() / PAGE_SIZE) as usize;
                                assert!(
                                    !live[idx].swap(true, Ordering::AcqRel),
                                    "frame {idx} duplicated between pop and drain"
                                );
                                live[idx].store(false, Ordering::Release);
                            }
                            backing.lock().unwrap().free_batch(frames);
                        });
                    }
                });
            }
        });

        let _ = pool.drain_with(|frames| backing.lock().unwrap().free_batch(frames));
        let b = backing.lock().unwrap();
        assert_eq!(pool.stats().queued, 0);
        assert_eq!(b.allocs, b.frees);
        assert_eq!(b.live_count(), 0);
        assert_eq!(b.double_frees, 0);
    }

    #[test]
    fn huge_block_pool_enforces_2mib_alignment_headroom_and_pressure_drain() {
        let pool: ZeroHugePool<8> = ZeroHugePool::new(
            2 * ANON_HUGE_PAGE_COUNT,
            4 * ANON_HUGE_PAGE_COUNT,
        );
        // Reject zero and 4 KiB-aligned-but-not-2-MiB-aligned addresses.
        assert!(!pool.try_push_zeroed(0));
        assert!(!pool.try_push_zeroed(PAGE_SIZE));
        assert!(!pool.try_push_zeroed(ZERO_HUGE_BLOCK_BYTES + PAGE_SIZE));

        let live = Mutex::new(Vec::<u64>::new());
        let free_frames = AtomicUsize::new(10 * ANON_HUGE_PAGE_COUNT);
        let next_block = AtomicU64::new(1);
        let zeroed_unlocked = AtomicUsize::new(0);

        // Headroom is 10 - 4 = 6 blocks; requesting 10 caps cleanly at 6.
        let scrubbed = pool.scrub_step_with(
            10,
            || free_frames.load(Ordering::Relaxed),
            0,
            |out| {
                let mut g = live.lock().unwrap();
                let mut n = 0;
                for slot in out.iter_mut() {
                    let b = next_block.fetch_add(1, Ordering::Relaxed);
                    let addr = b * ZERO_HUGE_BLOCK_BYTES;
                    *slot = PhysAddr::new(addr);
                    g.push(addr);
                    free_frames.fetch_sub(ANON_HUGE_PAGE_COUNT, Ordering::Relaxed);
                    n += 1;
                }
                n
            },
            |phys| {
                let _g = live
                    .try_lock()
                    .expect("allocator lock must not be held during 2 MiB zeroing");
                assert!(phys.as_u64().is_multiple_of(ZERO_HUGE_BLOCK_BYTES));
                zeroed_unlocked.fetch_add(1, Ordering::Relaxed);
            },
            |blocks| {
                let mut g = live.lock().unwrap();
                for &b in blocks {
                    let pos = g
                        .iter()
                        .position(|&x| x == b.as_u64())
                        .expect("returned block must be live");
                    g.swap_remove(pos);
                    free_frames.fetch_add(ANON_HUGE_PAGE_COUNT, Ordering::Relaxed);
                }
            },
        );
        // Each iteration consumes 1 block (512 frames), stopping once free <= high_wm (4 blocks).
        assert_eq!(scrubbed, 6);
        assert_eq!(zeroed_unlocked.load(Ordering::Relaxed), 6);
        assert_eq!(pool.stats().queued, 6);
        assert_eq!(free_frames.load(Ordering::Relaxed), 4 * ANON_HUGE_PAGE_COUNT);

        // Drop free below high_wm + 1 block (still above low_wm): bypasses without scrubbing or draining.
        free_frames.store(4 * ANON_HUGE_PAGE_COUNT + 511, Ordering::Relaxed);
        let bypassed = pool.scrub_step_with(
            1,
            || free_frames.load(Ordering::Relaxed),
            0,
            |_| panic!("insufficient headroom for a full 2 MiB block"),
            |_| panic!("must not zero without headroom"),
            |_| panic!("must not drain above low watermark"),
        );
        assert_eq!(bypassed, 0);
        assert_eq!(pool.stats().queued, 6);

        // Drop below low watermark: drains every pooled 2 MiB block cleanly.
        free_frames.store(ANON_HUGE_PAGE_COUNT, Ordering::Relaxed);
        let drained_on_pressure = pool.scrub_step_with(
            1,
            || free_frames.load(Ordering::Relaxed),
            0,
            |_| panic!("must not allocate below low watermark"),
            |_| panic!("must not zero below low watermark"),
            |blocks| {
                let mut g = live.lock().unwrap();
                for &b in blocks {
                    let pos = g.iter().position(|&x| x == b.as_u64()).expect("live block");
                    g.swap_remove(pos);
                    free_frames.fetch_add(ANON_HUGE_PAGE_COUNT, Ordering::Relaxed);
                }
            },
        );
        assert_eq!(drained_on_pressure, 0);
        assert_eq!(pool.stats().queued, 0);
        assert_eq!(pool.stats().drained, 6);
        assert!(live.lock().unwrap().is_empty());
    }

    #[test]
    fn huge_block_pool_concurrent_scrub_pop_and_drain_conserves_every_block() {
        use std::sync::atomic::AtomicBool;
        const BLOCKS: usize = 32;
        let pool = Arc::new(ZeroHugePool::<8>::new(
            2 * ANON_HUGE_PAGE_COUNT,
            4 * ANON_HUGE_PAGE_COUNT,
        ));
        let free_blocks = Arc::new(Mutex::new(
            (1..=BLOCKS).rev().collect::<Vec<usize>>(),
        ));
        let live: Vec<AtomicBool> = (0..=BLOCKS).map(|_| AtomicBool::new(false)).collect();
        let live = &live;
        let zeroed: Vec<AtomicBool> = (0..=BLOCKS).map(|_| AtomicBool::new(false)).collect();
        let zeroed = &zeroed;

        std::thread::scope(|scope| {
            for _ in 0..2 {
                let pool = Arc::clone(&pool);
                let free_blocks = Arc::clone(&free_blocks);
                scope.spawn(move || {
                    let alloc_held = core::cell::Cell::new(false);
                    for _ in 0..120 {
                        pool.scrub_step_with(
                            2,
                            || {
                                alloc_held.set(true);
                                let free = free_blocks.lock().unwrap().len() * ANON_HUGE_PAGE_COUNT;
                                alloc_held.set(false);
                                free
                            },
                            0,
                            |out| {
                                alloc_held.set(true);
                                let mut g = free_blocks.lock().unwrap();
                                let mut n = 0;
                                for slot in out.iter_mut() {
                                    let Some(idx) = g.pop() else { break };
                                    zeroed[idx].store(false, Ordering::Release);
                                    *slot = PhysAddr::new(idx as u64 * ZERO_HUGE_BLOCK_BYTES);
                                    n += 1;
                                }
                                drop(g);
                                alloc_held.set(false);
                                n
                            },
                            |phys| {
                                assert!(!alloc_held.get(), "no lock across memset");
                                let idx = (phys.as_u64() / ZERO_HUGE_BLOCK_BYTES) as usize;
                                zeroed[idx].store(true, Ordering::Release);
                            },
                            |blocks| {
                                let mut g = free_blocks.lock().unwrap();
                                for &b in blocks {
                                    g.push((b.as_u64() / ZERO_HUGE_BLOCK_BYTES) as usize);
                                }
                            },
                        );
                    }
                });
            }
            for _ in 0..2 {
                let pool = Arc::clone(&pool);
                let free_blocks = Arc::clone(&free_blocks);
                scope.spawn(move || {
                    for _ in 0..200 {
                        if let Some(block) = pool.try_pop_zeroed() {
                            let idx = (block.as_u64() / ZERO_HUGE_BLOCK_BYTES) as usize;
                            assert!(
                                !live[idx].swap(true, Ordering::AcqRel),
                                "2 MiB block {idx} handed out twice"
                            );
                            assert!(
                                zeroed[idx].load(Ordering::Acquire),
                                "unzeroed 2 MiB block {idx} popped"
                            );
                            live[idx].store(false, Ordering::Release);
                            free_blocks.lock().unwrap().push(idx);
                        }
                    }
                });
            }
            let pool = Arc::clone(&pool);
            let free_blocks = Arc::clone(&free_blocks);
            scope.spawn(move || {
                for _ in 0..60 {
                    pool.drain_with(|blocks| {
                        let mut g = free_blocks.lock().unwrap();
                        for &b in blocks {
                            let idx = (b.as_u64() / ZERO_HUGE_BLOCK_BYTES) as usize;
                            assert!(
                                !live[idx].swap(true, Ordering::AcqRel),
                                "2 MiB block {idx} duplicated between pop and drain"
                            );
                            live[idx].store(false, Ordering::Release);
                            g.push(idx);
                        }
                    });
                }
            });
        });

        let _ = pool.drain_with(|blocks| {
            let mut g = free_blocks.lock().unwrap();
            for &b in blocks {
                g.push((b.as_u64() / ZERO_HUGE_BLOCK_BYTES) as usize);
            }
        });
        assert_eq!(pool.stats().queued, 0);
        assert_eq!(free_blocks.lock().unwrap().len(), BLOCKS);
    }
}
