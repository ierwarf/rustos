//! Per-CPU physical-frame caches (magazines) in front of the central bitmap.
//!
//! - **Owner:** `kernel-mm` physical allocator; `phys.rs` owns the bitmap and
//!   the frame lifecycle, this module owns the cache tier and its accounting.
//! - **Boundary:** Frame indexes enter a cache only after the same release
//!   validation the central path applies; a cache never mints or hides a frame.
//! - **Lifecycle:** A cached frame is used in the central bitmap, set in the
//!   lock-free `cached` bitmap, and still free memory. It leaves the cache by
//!   allocation, spill at the high mark, or a whole-cache drain.
//! - **Concurrency:** Lock order is cache slot -> central allocator, one slot
//!   at a time. A frame moves central <-> cache only with both locks held.
//!   `free = central + sum(slot counts)` is what the watermark and the memory
//!   pressure reads use.
//! - **Failure:** Exhaustion is reported only after every cache was drained.
//!   Duplicate releases are rejected while the same allocation remains free or
//!   cached, subject to races with reuse. A raw physical address has no
//!   generation: after reuse, a stale release cannot be distinguished from a
//!   release by the new owner. Callers must transfer ownership exactly once.
//! - **Forbidden:** No nested slot locks, no callback or logging beyond the
//!   fault-injection warning under the locks, no frame outside the bitmaps.
//! - **Evidence:** `physical-frame-lifecycle`.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use nucleus_core::util::lockdep::{LockClass, MAX_TRACKED_CPUS, TrackedSpinLock};
use spin::Once;
use x86_64::PhysAddr;

use super::bitmap::FrameScanProfile;
use super::{FixedRangeClaimError, FreeFrameError, Geometry, PAGE_SIZE, PhysAllocatorState};

/// Per-CPU frame cache slots; one per tracked CPU.
pub(super) const FRAME_CACHE_SLOTS: usize = MAX_TRACKED_CPUS;
/// Hard capacity of one magazine; `cache_high` never exceeds it.
/// Sized to match `memfd::STAGE_BATCH_FRAMES` (64) × `FRAME_CACHE_HIGH_FACTOR` (4)
/// so a full 256 KiB staging batch refills and drains in a single central hold.
const FRAME_CACHE_CAPACITY: usize = 256;
/// Refill/spill batch bounds. Linux sizes `pcp->batch` at roughly one 1024th
/// of the zone, capped near 256 KiB (64 pages) and keeps `high` a small
/// multiple of it; capping `batch` at 64 lets each central-lock hold satisfy
/// one full 256 KiB staging batch while bounding idle memory per active CPU.
const FRAME_CACHE_MIN_BATCH: usize = 4;
const FRAME_CACHE_MAX_BATCH: usize = 64;
const FRAME_CACHE_BATCH_DIVISOR: usize = 4096;
const FRAME_CACHE_HIGH_FACTOR: usize = 4;
/// Whole-cache drains an allocation attempts before it reports exhaustion.
const FRAME_CACHE_DRAIN_ROUNDS: usize = 2;
const _: () = assert!(FRAME_CACHE_MAX_BATCH * FRAME_CACHE_HIGH_FACTOR <= FRAME_CACHE_CAPACITY);

/// Refill batch and spill-at-high mark for a machine with `usable_frames`.
pub(super) const fn frame_cache_params(usable_frames: usize) -> (usize, usize) {
    let scaled = usable_frames / FRAME_CACHE_BATCH_DIVISOR;
    let batch = if scaled < FRAME_CACHE_MIN_BATCH {
        FRAME_CACHE_MIN_BATCH
    } else if scaled > FRAME_CACHE_MAX_BATCH {
        FRAME_CACHE_MAX_BATCH
    } else {
        scaled
    };
    (batch, batch * FRAME_CACHE_HIGH_FACTOR)
}

type CentralLock = TrackedSpinLock<PhysAllocatorState, { LockClass::PhysicalAllocator as u8 }>;
type CacheLock = TrackedSpinLock<FrameCache, { LockClass::PhysicalFrameCache as u8 }>;

pub(super) static PHYS_POOL: PhysPool = PhysPool::new();

/// One CPU's magazine: a bounded LIFO of frame indexes.
///
/// Every frame here is marked used in the central bitmap and set in the
/// `cached` bitmap. It is free memory that merely sits closer to its CPU.
struct FrameCache {
    len: usize,
    frames: [usize; FRAME_CACHE_CAPACITY],
}

impl FrameCache {
    const fn new() -> Self {
        Self {
            len: 0,
            frames: [0; FRAME_CACHE_CAPACITY],
        }
    }

    fn push(&mut self, frame: usize) {
        assert!(self.len < FRAME_CACHE_CAPACITY, "frame cache overflow");
        self.frames[self.len] = frame;
        self.len += 1;
    }

    fn pop(&mut self) -> Option<usize> {
        self.len = self.len.checked_sub(1)?;
        Some(self.frames[self.len])
    }
}

/// A cache plus a lock-free copy of its length, padded to its own line so one
/// CPU's traffic never bounces another CPU's slot.
#[repr(align(64))]
struct CacheSlot {
    /// Mirror of `cache.len`, written only under the slot lock. Readers (the
    /// memory-pressure reads and the watermark) tolerate a stale value.
    count: AtomicUsize,
    cache: CacheLock,
}

impl CacheSlot {
    const fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            cache: TrackedSpinLock::new(FrameCache::new()),
        }
    }

    fn publish_count(&self, cache: &FrameCache) {
        // ORDERING: Relaxed; the value is advisory for lock-free readers, and
        // every decision that must be exact re-reads under the locks.
        self.count.store(cache.len, Ordering::Relaxed);
    }
}

/// Counters for the slow paths; they never sit on the cache-hit path.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameCacheStats {
    pub refills: u64,
    pub spills: u64,
    pub drains: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FrameAllocKind {
    Kernel,
    User,
    PagerRefill,
}

impl FrameAllocKind {
    fn uses_user_watermark(self) -> bool {
        self != Self::Kernel
    }

    fn record_user_denial(self, record: impl FnOnce()) {
        if self == Self::User {
            record();
        }
    }
}

#[cfg(test)]
#[test]
fn user_and_maintenance_share_the_watermark_but_not_user_oom_witnesses() {
    let denials = core::cell::Cell::new(0);
    assert!(FrameAllocKind::User.uses_user_watermark());
    assert!(FrameAllocKind::PagerRefill.uses_user_watermark());
    assert!(!FrameAllocKind::Kernel.uses_user_watermark());
    FrameAllocKind::PagerRefill.record_user_denial(|| denials.set(denials.get() + 1));
    FrameAllocKind::Kernel.record_user_denial(|| denials.set(denials.get() + 1));
    assert_eq!(denials.get(), 0);
    FrameAllocKind::User.record_user_denial(|| denials.set(denials.get() + 1));
    assert_eq!(denials.get(), 1);
}

enum AllocPass {
    Done,
    /// The request is admissible but other CPUs' caches hold the frames.
    NeedDrain,
}

/// Number of disjoint physical-frame range arenas behind the per-CPU magazines.
/// Each shard covers a contiguous 16 MiB-aligned span so 64-frame bitmap words
/// and 2 MiB huge blocks never straddle a shard boundary.
pub(super) const MAX_PHYS_SHARDS: usize = 8;
pub(super) const PHYS_SHARD_ALIGN_FRAMES: usize = 4096;

/// One cache-line-aligned central arena owning a disjoint physical frame span.
#[repr(align(64))]
pub(super) struct PhysShard {
    pub(super) state: CentralLock,
    free_frames: AtomicUsize,
    start_frame: AtomicUsize,
    end_frame: AtomicUsize,
    min_free: AtomicUsize,
}

impl PhysShard {
    const fn new() -> Self {
        Self {
            state: TrackedSpinLock::new(PhysAllocatorState::new()),
            free_frames: AtomicUsize::new(0),
            start_frame: AtomicUsize::new(0),
            end_frame: AtomicUsize::new(0),
            min_free: AtomicUsize::new(0),
        }
    }

    fn with_locked<R>(&self, f: impl FnOnce(&mut PhysAllocatorState) -> R) -> R {
        let mut state = self.state.lock();
        let result = f(&mut state);
        // ORDERING: Relaxed; advisory mirror, exact value re-read under lock.
        self.free_frames.store(state.free_frames, Ordering::Relaxed);
        result
    }
}

/// The physical allocator: up to [`MAX_PHYS_SHARDS`] disjoint bitmap arenas,
/// fronted by one bounded frame cache per CPU.
///
/// Lock order is `cache slot -> one shard`, and a thread holds at most one slot
/// and at most one shard at a time, so neither slots nor shards ever nest.
/// `free_total` = sum of shard free counts + the slot counts.
pub(super) struct PhysPool {
    shards: [PhysShard; MAX_PHYS_SHARDS],
    shard_count: AtomicUsize,
    shard_step: AtomicUsize,
    /// Published once, after all shards are installed.
    geo: Once<Geometry>,
    /// Sum of `shard.min_free_frames`, stored once at install.
    pub(super) min_free: AtomicUsize,
    /// Sum of `shard.usable_frames`, stored once at install.
    usable_frames: AtomicUsize,
    slots: [CacheSlot; FRAME_CACHE_SLOTS],
    refills: AtomicU64,
    spills: AtomicU64,
    drains: AtomicU64,
}

impl PhysPool {
    pub(super) const fn new() -> Self {
        Self {
            shards: [const { PhysShard::new() }; MAX_PHYS_SHARDS],
            shard_count: AtomicUsize::new(0),
            shard_step: AtomicUsize::new(0),
            geo: Once::new(),
            min_free: AtomicUsize::new(0),
            usable_frames: AtomicUsize::new(0),
            slots: [const { CacheSlot::new() }; FRAME_CACHE_SLOTS],
            refills: AtomicU64::new(0),
            spills: AtomicU64::new(0),
            drains: AtomicU64::new(0),
        }
    }

    pub(super) fn init_lock(
        &self,
    ) -> nucleus_core::util::lockdep::TrackedSpinGuard<
        '_,
        PhysAllocatorState,
        { LockClass::PhysicalAllocator as u8 },
    > {
        self.shards[0].state.lock()
    }

    fn geometry(&self) -> Option<&Geometry> {
        self.geo.get()
    }

    fn slot(&self, index: usize) -> &CacheSlot {
        &self.slots[index % FRAME_CACHE_SLOTS]
    }

    #[inline]
    fn active_shards(&self) -> usize {
        // ORDERING: Relaxed; immutable after `geo.call_once` Release.
        self.shard_count.load(Ordering::Relaxed).max(1)
    }

    #[inline]
    fn shard_index(&self, global_frame: usize) -> usize {
        let count = self.active_shards();
        if count <= 1 {
            return 0;
        }
        // ORDERING: Relaxed; immutable after `geo.call_once` Release.
        let step = self.shard_step.load(Ordering::Relaxed);
        (global_frame / step).min(count - 1)
    }

    /// Publishes a single-shard state (used by host tests). Caller holds shard 0's lock.
    #[cfg(test)]
    pub(super) fn install_locked(
        &self,
        guard: &mut PhysAllocatorState,
        new_state: PhysAllocatorState,
    ) {
        let geo = new_state.geo;
        let free = new_state.free_frames;
        let min_free = new_state.min_free_frames;
        let usable = new_state.usable_frames;
        let frames = new_state.geo.frame_count;
        *guard = new_state;
        self.shards[0].start_frame.store(0, Ordering::Relaxed);
        self.shards[0].end_frame.store(frames, Ordering::Relaxed);
        self.shards[0].free_frames.store(free, Ordering::Relaxed);
        self.shards[0].min_free.store(min_free, Ordering::Relaxed);
        self.shard_step.store(frames.max(1), Ordering::Relaxed);
        self.shard_count.store(1, Ordering::Relaxed);
        self.min_free.store(min_free, Ordering::Relaxed);
        self.usable_frames.store(usable, Ordering::Relaxed);
        self.geo.call_once(|| geo);
    }

    /// Publishes all disjoint arena shards built during single-CPU boot init.
    /// Caller holds shard 0's lock.
    pub(super) fn install_shards_locked(
        &self,
        shard0_guard: &mut PhysAllocatorState,
        global_geo: Geometry,
        shard_step: usize,
        mut states: [PhysAllocatorState; MAX_PHYS_SHARDS],
        count: usize,
    ) {
        assert!((1..=MAX_PHYS_SHARDS).contains(&count));
        let mut total_min_free = 0_usize;
        let mut total_usable = 0_usize;
        for s in 0..count {
            let st = core::mem::replace(&mut states[s], PhysAllocatorState::new());
            let start = st.frame_base;
            let end = start + st.geo.frame_count;
            let free = st.free_frames;
            let min_free = st.min_free_frames;
            let usable = st.usable_frames;
            if s == 0 {
                *shard0_guard = st;
            } else {
                *self.shards[s].state.lock() = st;
            }
            self.shards[s].start_frame.store(start, Ordering::Relaxed);
            self.shards[s].end_frame.store(end, Ordering::Relaxed);
            self.shards[s].free_frames.store(free, Ordering::Relaxed);
            self.shards[s].min_free.store(min_free, Ordering::Relaxed);
            total_min_free = total_min_free.saturating_add(min_free);
            total_usable = total_usable.saturating_add(usable);
        }
        self.shard_step.store(shard_step.max(1), Ordering::Relaxed);
        self.shard_count.store(count, Ordering::Relaxed);
        // ORDERING: Relaxed; `Once::call_once` below releases all mirrors to
        // every reader that can observe an initialized geometry.
        self.min_free.store(total_min_free, Ordering::Relaxed);
        self.usable_frames.store(total_usable, Ordering::Relaxed);
        self.geo.call_once(|| global_geo);
    }

    pub(super) fn range_is_withheld_from_allocation(&self, phys_start: u64, byte_len: u64) -> bool {
        let Some(geo) = self.geometry() else {
            return false;
        };
        let Ok(start_frame) = usize::try_from(phys_start / PAGE_SIZE) else {
            return false;
        };
        let Ok(pages) = usize::try_from(byte_len / PAGE_SIZE) else {
            return false;
        };
        let end_frame = start_frame.saturating_add(pages);
        let count = self.active_shards();
        (start_frame..end_frame).all(|frame| {
            if frame >= geo.frame_count || !geo.is_boot_usable(frame) {
                return true;
            }
            let s = self.shard_index(frame).min(count - 1);
            let shard = &self.shards[s];
            let base = shard.start_frame.load(Ordering::Relaxed);
            let local = frame - base;
            let state = shard.state.lock();
            state.is_used(local) && !state.geo.cached.get_acquire(local)
        })
    }

    pub(super) fn range_overlaps_boot_usable(&self, phys_start: u64, byte_len: u64) -> bool {
        let Some(geo) = self.geometry() else {
            return false;
        };
        if byte_len == 0
            || !phys_start.is_multiple_of(PAGE_SIZE)
            || !byte_len.is_multiple_of(PAGE_SIZE)
        {
            return false;
        }
        let Some(end_phys) = phys_start.checked_add(byte_len) else {
            return false;
        };
        let start_frame = (phys_start / PAGE_SIZE) as usize;
        let end_frame = (end_phys / PAGE_SIZE) as usize;
        geo.overlaps_boot_usable(start_frame, end_frame.min(geo.frame_count))
    }

    pub(super) fn boot_ram_top(&self) -> Option<u64> {
        self.geometry()
            .map(|geo| geo.frame_count as u64 * PAGE_SIZE)
    }

    pub(super) fn usable_bytes(&self) -> u64 {
        // ORDERING: Relaxed; immutable after install.
        self.usable_frames.load(Ordering::Relaxed) as u64 * PAGE_SIZE
    }

    pub(super) fn drain_scan_profiles(&self) -> [FrameScanProfile; 3] {
        let mut merged = [FrameScanProfile::EMPTY; 3];
        let count = self.active_shards();
        for s in 0..count {
            let Some(mut state) = self.shards[s].state.try_lock() else {
                continue;
            };
            let local = core::mem::replace(&mut state.scan_profiles, [FrameScanProfile::EMPTY; 3]);
            for (dst, src) in merged.iter_mut().zip(local) {
                dst.scans = dst.scans.saturating_add(src.scans);
                dst.distance_sum = dst.distance_sum.saturating_add(src.distance_sum);
                dst.bitmap_words = dst.bitmap_words.saturating_add(src.bitmap_words);
                dst.index_words = dst.index_words.saturating_add(src.index_words);
                if src.max_distance >= dst.max_distance {
                    dst.max_distance = src.max_distance;
                    dst.sample_pages = src.sample_pages;
                    dst.sample_free = src.sample_free;
                    dst.sample_bitmap_words = src.sample_bitmap_words;
                    dst.sample_index_words = src.sample_index_words;
                }
            }
        }
        merged
    }

    fn central_free_total(&self) -> usize {
        let count = self.active_shards();
        // ORDERING: Relaxed; advisory per-shard mirrors.
        (0..count)
            .map(|s| self.shards[s].free_frames.load(Ordering::Relaxed))
            .sum()
    }

    fn cached_elsewhere(&self, own_slot: usize) -> usize {
        let own = own_slot % FRAME_CACHE_SLOTS;
        self.slots
            .iter()
            .enumerate()
            // ORDERING: Relaxed; slot mirrors are advisory counts.
            .map(|(index, slot)| {
                if index == own {
                    0
                } else {
                    slot.count.load(Ordering::Relaxed)
                }
            })
            .sum()
    }

    pub(super) fn cached_total(&self) -> usize {
        // ORDERING: Relaxed; advisory slot mirrors.
        self.slots
            .iter()
            .map(|slot| slot.count.load(Ordering::Relaxed))
            .sum()
    }

    /// Free frames: central plus cached. Exact when the allocator is quiescent;
    /// a concurrent central<->cache move can make it read high by at most one
    /// batch because the two mirrors are stored one after the other.
    pub(super) fn free_total(&self) -> usize {
        self.central_free_total() + self.cached_total()
    }

    pub(super) fn central_free_advisory(&self) -> usize {
        self.central_free_total()
    }

    #[cfg(test)]
    pub(super) fn stats(&self) -> FrameCacheStats {
        // ORDERING: Relaxed; monotonic diagnostics.
        FrameCacheStats {
            refills: self.refills.load(Ordering::Relaxed),
            spills: self.spills.load(Ordering::Relaxed),
            drains: self.drains.load(Ordering::Relaxed),
        }
    }

    pub(super) fn alloc_pager_refill_frames(
        &self,
        slot: usize,
        out: &mut [PhysAddr],
        should_fail: impl FnMut() -> bool,
    ) -> usize {
        self.alloc_frames_for_kind(slot, out, FrameAllocKind::PagerRefill, true, should_fail)
    }

    /// Allocates frames for the background zero-pool scrubber without
    /// recursively draining the zero pool on a short fill.
    pub(super) fn alloc_zero_scrub_frames(
        &self,
        slot: usize,
        out: &mut [PhysAddr],
        should_fail: impl FnMut() -> bool,
    ) -> usize {
        self.alloc_frames_for_kind(slot, out, FrameAllocKind::PagerRefill, false, should_fail)
    }

    /// Fills `out` with single frames. `user` applies the kernel-reserve
    /// watermark. `should_fail` is consulted before every frame and a `true`
    /// stops the fill (fault injection).
    pub(super) fn alloc_frames(
        &self,
        slot: usize,
        out: &mut [PhysAddr],
        user: bool,
        should_fail: impl FnMut() -> bool,
    ) -> usize {
        let kind = if user { FrameAllocKind::User } else { FrameAllocKind::Kernel };
        self.alloc_frames_for_kind(slot, out, kind, true, should_fail)
    }

    fn alloc_frames_for_kind(
        &self,
        slot: usize,
        out: &mut [PhysAddr],
        kind: FrameAllocKind,
        drain_zero: bool,
        mut should_fail: impl FnMut() -> bool,
    ) -> usize {
        let Some(geo) = self.geometry() else {
            return 0;
        };
        let mut filled = 0;
        let mut drains = 0;
        loop {
            match self.alloc_pass(slot, geo, out, &mut filled, kind, drain_zero, &mut should_fail) {
                AllocPass::Done => return filled,
                AllocPass::NeedDrain => {
                    if drains == FRAME_CACHE_DRAIN_ROUNDS {
                        return filled;
                    }
                    drains += 1;
                    self.drain_all();
                    if drain_zero {
                        super::drain_zero_pool();
                    }
                }
            }
        }
    }

    fn alloc_pass(
        &self,
        slot_index: usize,
        geo: &Geometry,
        out: &mut [PhysAddr],
        filled: &mut usize,
        kind: FrameAllocKind,
        drain_zero: bool,
        should_fail: &mut impl FnMut() -> bool,
    ) -> AllocPass {
        let user = kind.uses_user_watermark();
        let slot = self.slot(slot_index);
        let mut cache = slot.cache.lock();

        let count = self.active_shards();
        let home = slot_index % count;
        if cache.len > 0 {
            let reserve = if user {
                // ORDERING: Relaxed; immutable after install.
                self.min_free.load(Ordering::Relaxed) + FRAME_CACHE_SLOTS * geo.cache_high
            } else {
                0
            };
            // Check the local home shard first (single L1 read) before summing
            // all shards when central RAM is tight.
            let central_ok = !user || {
                let home_free = self.shards[home].free_frames.load(Ordering::Relaxed);
                home_free + cache.len > reserve || self.central_free_total() + cache.len > reserve
            };
            if central_ok {
                while *filled < out.len() && cache.len > 0 {
                    let injected = should_fail();
                    if injected {
                        crate::debug::warn!(memory, "fault injection: alloc.frame failed");
                        slot.publish_count(&cache);
                        return AllocPass::Done;
                    }
                    let Some(frame) = cache.pop() else { break };
                    geo.cached.clear(frame);
                    out[*filled] = PhysAddr::new(frame as u64 * PAGE_SIZE);
                    *filled += 1;
                }
                slot.publish_count(&cache);
                if *filled == out.len() {
                    return AllocPass::Done;
                }
            }
        }

        // Stage 2: walk shards starting at `home` (`slot -> one shard` order).
        // Steady state satisfies and refills on `step == 0` with zero cross-CPU
        // central-lock contention.
        let faulted = core::cell::Cell::new(false);
        let mut refilled = false;
        let mut user_denied = false;
        for step in 0..count {
            let s = (home + step) % count;
            let shard = &self.shards[s];
            let mut state = shard.state.lock();
            if *filled < out.len() && !faulted.get() {
                let need = out.len() - *filled;
                let cached_here = if count == 1 {
                    if user
                        && state.free_frames.saturating_add(cache.len)
                            < state.min_free_frames.saturating_add(need)
                    {
                        cache.len + self.cached_elsewhere(slot_index)
                    } else {
                        cache.len
                    }
                } else {
                    0
                };
                let range = *filled..out.len();
                let mut gate = || {
                    let hit = should_fail();
                    if hit {
                        faulted.set(true);
                    }
                    hit
                };
                let from_central = if user {
                    state.alloc_user_frames_locked(
                        &mut out[range],
                        cached_here,
                        &mut gate,
                        || {
                            if step + 1 == count {
                                user_denied = true;
                            }
                        },
                    )
                } else {
                    state.alloc_frames_locked_with_fault_gate(&mut out[range], &mut gate)
                };
                *filled += from_central;
            }
            if *filled == out.len() && !faulted.get() && !refilled {
                let room = geo.cache_high.saturating_sub(cache.len);
                let want = geo.cache_batch.min(room);
                if want == 0 {
                    refilled = true;
                } else if state.free_frames > state.min_free_frames + 2 * geo.cache_batch {
                    let start = cache.len;
                    let taken =
                        state.take_frames_for_cache_locked(&mut cache.frames[start..start + want]);
                    cache.len += taken;
                    if taken != 0 {
                        // ORDERING: Relaxed; diagnostics.
                        self.refills.fetch_add(1, Ordering::Relaxed);
                        refilled = true;
                    }
                }
            }
            // central -> cache: raise the cache count first, then lower the
            // shard mirror, so the free total never reads low.
            slot.publish_count(&cache);
            // ORDERING: Relaxed; advisory mirror.
            shard.free_frames.store(state.free_frames, Ordering::Relaxed);
            drop(state);
            if *filled == out.len() && (refilled || faulted.get()) {
                break;
            }
        }
        // Fallback: if central shards are right at their reserves, spend this
        // CPU's own cached frames (already outside every shard's `free_frames`).
        let mut drained_own_cache = false;
        while !faulted.get() && *filled < out.len() && cache.len > 0 {
            if user && self.central_free_total() + cache.len <= self.min_free.load(Ordering::Relaxed)
            {
                break;
            }
            if should_fail() {
                faulted.set(true);
                break;
            }
            let Some(frame) = cache.pop() else { break };
            geo.cached.clear(frame);
            out[*filled] = PhysAddr::new(frame as u64 * PAGE_SIZE);
            *filled += 1;
            drained_own_cache = true;
        }
        if drained_own_cache {
            slot.publish_count(&cache);
        }
        if *filled < out.len() && !faulted.get() && user_denied {
            let need = out.len() - *filled;
            let total_free = self.central_free_total() + cache.len + self.cached_elsewhere(slot_index);
            let min_free = self.min_free.load(Ordering::Relaxed);
            if total_free < min_free.saturating_add(need) {
                kind.record_user_denial(|| {
                    super::USER_WATERMARK_DENIALS.fetch_add(1, Ordering::Relaxed);
                });
            }
        }
        let satisfied = *filled == out.len();
        let short_on_cached_elsewhere = if !faulted.get() && !satisfied {
            if !user {
                self.cached_elsewhere(slot_index) > 0
            } else {
                let need = out.len() - *filled;
                let elsewhere = self.cached_elsewhere(slot_index);
                let total_free = self.central_free_total() + cache.len + elsewhere;
                elsewhere > 0 && total_free > self.min_free.load(Ordering::Relaxed)
                    && (total_free.saturating_sub(self.min_free.load(Ordering::Relaxed)) > 0)
                    && need > 0
            }
        } else {
            false
        };
        let need_zero_drain =
            drain_zero && !faulted.get() && !satisfied && super::zero_pool_len() > 0;
        if short_on_cached_elsewhere || need_zero_drain {
            AllocPass::NeedDrain
        } else {
            AllocPass::Done
        }
    }

    fn return_frames_to_shards(&self, preferred_home: usize, frames: &[usize]) {
        if frames.is_empty() {
            return;
        }
        let count = self.active_shards();
        if count == 1 {
            let shard = &self.shards[0];
            shard.with_locked(|state| {
                state.return_batch_to_central_locked(frames.iter().copied());
            });
            return;
        }
        let mut mask = 0_u8;
        for &f in frames {
            mask |= 1_u8 << self.shard_index(f);
        }
        if mask.is_power_of_two() {
            let s = mask.trailing_zeros() as usize;
            let shard = &self.shards[s];
            let base = shard.start_frame.load(Ordering::Relaxed);
            shard.with_locked(|state| {
                state.return_batch_to_central_locked(frames.iter().copied().map(|frame| frame - base));
            });
            return;
        }
        for step in 0..count {
            let s = (preferred_home + step) % count;
            if mask & (1_u8 << s) == 0 {
                continue;
            }
            let shard = &self.shards[s];
            let base = shard.start_frame.load(Ordering::Relaxed);
            shard.with_locked(|state| {
                state.return_batch_to_central_locked(
                    frames
                        .iter()
                        .copied()
                        .filter(|&frame| self.shard_index(frame) == s)
                        .map(|frame| frame - base),
                );
            });
        }
    }

    /// Moves a whole slot's cache back to the owning shard bitmaps.
    pub(super) fn drain_slot(&self, slot_index: usize) {
        if self.geometry().is_none() { return; }
        let slot = self.slot(slot_index);
        // ORDERING: Relaxed; a miss only skips frames pushed concurrently.
        if slot.count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut cache = slot.cache.lock();
        if cache.len == 0 {
            return;
        }
        let mut popped = [0usize; FRAME_CACHE_CAPACITY];
        let mut n = 0;
        while let Some(frame) = cache.pop() {
            popped[n] = frame;
            n += 1;
        }
        let home = slot_index % self.active_shards();
        // cache -> central: raise shard mirrors before lowering cache count.
        self.return_frames_to_shards(home, &popped[..n]);
        slot.publish_count(&cache);
        // ORDERING: Relaxed; diagnostics.
        self.drains.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns every cached frame to its owning shard bitmap, one slot at a time.
    pub(super) fn drain_all(&self) {
        for index in 0..FRAME_CACHE_SLOTS {
            self.drain_slot(index);
        }
    }

    /// Releases `frames`, recording rejections into `failures`.
    pub(super) fn release_frames(
        &self,
        slot_index: usize,
        frames: &[PhysAddr],
        failures: &mut [(PhysAddr, FreeFrameError)],
    ) -> usize {
        let Some(geo) = self.geometry() else {
            for (slot, &phys) in failures.iter_mut().zip(frames) {
                *slot = (phys, FreeFrameError::OutsideAllocatorRange);
            }
            return frames.len();
        };
        // A bulk release (address-space teardown / large memfd) bypasses the
        // per-CPU magazine and hits each owning shard directly in one lock hold.
        if frames.len() >= geo.cache_high {
            let max_frames = geo.frame_count;
            let shard_of = |phys: PhysAddr| {
                let frame = (phys.as_u64() / PAGE_SIZE) as usize;
                if frame < max_frames {
                    self.shard_index(frame)
                } else {
                    0
                }
            };
            let mut failed = 0;
            for run in frames.chunk_by(|&a, &b| shard_of(a) == shard_of(b)) {
                let s = shard_of(run[0]);
                let f = self.shards[s].with_locked(|state| {
                    state.free_frames_locked(run, failures.get_mut(failed..).unwrap_or(&mut []))
                });
                failed += f;
            }
            return failed;
        }
        let slot = self.slot(slot_index);
        let mut cache = slot.cache.lock();
        let mut failed = 0;
        for &phys in frames {
            if let Err(err) = self.release_to_cache(slot_index, geo, slot, &mut cache, phys) {
                if let Some(entry) = failures.get_mut(failed) {
                    *entry = (phys, err);
                }
                failed += 1;
            }
        }
        slot.publish_count(&cache);
        failed
    }

    fn release_to_cache(
        &self,
        slot_index: usize,
        geo: &Geometry,
        slot: &CacheSlot,
        cache: &mut FrameCache,
        phys: PhysAddr,
    ) -> Result<(), FreeFrameError> {
        let frame = geo.validate_release(phys)?;
        // The `cached` bit is the single arbiter between concurrent releases
        // of one frame: only the CPU that sets it proceeds.
        if !super::cache_custody::claim_release(
            || geo.cached.test_and_set(frame),
            || geo.used.get(frame),
            || geo.cached.clear(frame),
        ) {
            return Err(FreeFrameError::AlreadyFree);
        }
        if cache.len >= geo.cache_high {
            self.spill(slot_index, geo, slot, cache);
        }
        cache.push(frame);
        Ok(())
    }

    /// Returns the newest `batch` frames of a full cache to their owning shards.
    fn spill(&self, slot_index: usize, geo: &Geometry, slot: &CacheSlot, cache: &mut FrameCache) {
        let mut popped = [0usize; FRAME_CACHE_MAX_BATCH];
        let mut n = 0;
        for _ in 0..geo.cache_batch.min(popped.len()) {
            let Some(frame) = cache.pop() else { break };
            popped[n] = frame;
            n += 1;
        }
        let home = slot_index % self.active_shards();
        // cache -> central: shard mirrors update before lowering cache count.
        self.return_frames_to_shards(home, &popped[..n]);
        slot.publish_count(cache);
        // ORDERING: Relaxed; diagnostics.
        self.spills.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn try_alloc_anon_folio(&self, slot_index: usize) -> Option<PhysAddr> {
        let s = slot_index % self.active_shards();
        let shard = &self.shards[s];
        let mut state = shard.state.try_lock()?;
        let head = state.try_alloc_anon_folio_locked()?;
        // ORDERING: Relaxed mirrors the exact count committed under the lock.
        shard.free_frames.store(state.free_frames, Ordering::Relaxed);
        Some(head)
    }

    pub(super) fn try_alloc_anon_huge_frame(&self, slot_index: usize) -> Option<PhysAddr> {
        let s = slot_index % self.active_shards();
        let shard = &self.shards[s];
        let mut state = shard.state.try_lock()?;
        let head = state.try_alloc_anon_huge_frame_locked()?;
        // ORDERING: Relaxed mirrors the exact count committed under the lock.
        shard.free_frames.store(state.free_frames, Ordering::Relaxed);
        Some(head)
    }

    /// Returns a 2 MiB contiguous block directly to its owning shard bitmap in
    /// one lock hold, bypassing per-CPU magazines so contiguous runs stay intact.
    pub(super) fn release_huge_block(&self, head: PhysAddr) {
        assert!(
            self.geometry().is_some(),
            "zero huge pool drain before phys init"
        );
        assert!(
            head.as_u64() != 0
                && head
                    .as_u64()
                    .is_multiple_of(super::ANON_HUGE_PAGE_COUNT as u64 * PAGE_SIZE),
            "misaligned 2 MiB block release"
        );
        let s = self.shard_index((head.as_u64() / PAGE_SIZE) as usize);
        self.shards[s].with_locked(|state| {
            let mut batch = [PhysAddr::new(0); 32];
            let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
            let mut done = 0;
            while done < super::ANON_HUGE_PAGE_COUNT {
                let count = (super::ANON_HUGE_PAGE_COUNT - done).min(batch.len());
                for (i, dst) in batch[..count].iter_mut().enumerate() {
                    *dst = PhysAddr::new(head.as_u64() + (done + i) as u64 * PAGE_SIZE);
                }
                let failed = state.free_frames_locked(&batch[..count], &mut failures);
                assert_eq!(failed, 0, "zero huge pool drain rejected an owned frame");
                done += count;
            }
        });
    }

    pub(super) fn alloc_contiguous(
        &self,
        slot: usize,
        page_count: usize,
    ) -> Option<PhysAddr> {
        if page_count == 1 {
            let mut out = [PhysAddr::new(0)];
            return (self.alloc_frames(slot, &mut out, false, || false) == 1).then_some(out[0]);
        }
        let count = self.active_shards();
        let home = slot % count;
        for round in 0..=FRAME_CACHE_DRAIN_ROUNDS {
            for step in 0..count {
                let s = (home + step) % count;
                if let Some(found) =
                    self.shards[s].with_locked(|state| state.alloc_contiguous_locked(page_count))
                {
                    return Some(found);
                }
            }
            // Cached and pre-zeroed frames fragment the central set and are
            // free memory a contiguous run may need.
            if round == FRAME_CACHE_DRAIN_ROUNDS
                || (self.cached_total() == 0 && super::zero_pool_len() == 0)
            {
                return None;
            }
            self.drain_all();
            super::drain_zero_pool();
        }
        None
    }

    pub(super) fn claim_fixed_range(
        &self,
        phys_start: u64,
        byte_len: u64,
    ) -> Result<(), FixedRangeClaimError> {
        let Some(geo) = self.geometry() else {
            return Err(FixedRangeClaimError::NotInitialized);
        };
        if byte_len == 0
            || !phys_start.is_multiple_of(PAGE_SIZE)
            || !byte_len.is_multiple_of(PAGE_SIZE)
        {
            return Err(FixedRangeClaimError::InvalidRange);
        }
        let Some(phys_end) = phys_start.checked_add(byte_len) else {
            return Err(FixedRangeClaimError::InvalidRange);
        };
        let allocator_end = (geo.frame_count as u64).checked_mul(PAGE_SIZE);
        if allocator_end.is_none_or(|end| phys_end > end) {
            return Err(FixedRangeClaimError::OutsideUsableMemory);
        }
        let start_shard = self.shard_index((phys_start / PAGE_SIZE) as usize);
        let end_shard = self.shard_index(((phys_end - PAGE_SIZE) / PAGE_SIZE) as usize);
        for round in 0..=FRAME_CACHE_DRAIN_ROUNDS {
            let mut claimed_slices = [(0usize, 0u64, 0u64); MAX_PHYS_SHARDS];
            let mut claimed_count = 0usize;
            let mut outcome = Ok(());
            for s in start_shard..=end_shard {
                let s_start = self.shards[s].start_frame.load(Ordering::Relaxed) as u64 * PAGE_SIZE;
                let s_end = self.shards[s].end_frame.load(Ordering::Relaxed) as u64 * PAGE_SIZE;
                let sub_start = phys_start.max(s_start);
                let sub_end = phys_end.min(s_end);
                if sub_end <= sub_start {
                    continue;
                }
                let sub_len = sub_end - sub_start;
                let res = self.shards[s]
                    .with_locked(|state| state.claim_fixed_range_locked(sub_start, sub_len));
                match res {
                    Ok(()) => {
                        claimed_slices[claimed_count] = (s, sub_start, sub_len);
                        claimed_count += 1;
                    }
                    Err(err) => {
                        outcome = Err(err);
                        break;
                    }
                }
            }
            if outcome.is_ok() {
                return Ok(());
            }
            for &(s, sub_start, sub_len) in &claimed_slices[..claimed_count] {
                self.shards[s]
                    .with_locked(|state| state.release_claimed_range_locked(sub_start, sub_len));
            }
            if outcome != Err(FixedRangeClaimError::AlreadyOwned)
                || round == FRAME_CACHE_DRAIN_ROUNDS
                || (self.cached_total() == 0 && super::zero_pool_len() == 0)
            {
                return outcome;
            }
            self.drain_all();
            super::drain_zero_pool();
        }
        Err(FixedRangeClaimError::AlreadyOwned)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::memory::phys::tests::{assert_index_matches_bitmap, test_state};
    use crate::memory::phys::{BITS_PER_WORD, BitmapView};

    /// A leaked pool over `frames` frames. Leaking keeps the bitmap alive for
    /// the `'static` views and lets scoped threads share it.
    fn test_pool(frames: usize, batch: usize, high: usize, min_free: usize) -> &'static PhysPool {
        let words = frames.div_ceil(BITS_PER_WORD);
        let storage: &'static mut [u64] =
            alloc::boxed::Box::leak(alloc::vec![0_u64; words * 2].into_boxed_slice());
        let (used, cached) = storage.split_at_mut(words);
        used.fill(u64::MAX);
        let cached_view = BitmapView::from_raw(cached.as_mut_ptr(), words);
        let mut state = test_state(used, frames, 0);
        state.geo.cached = cached_view;
        state.geo.cache_batch = batch;
        state.geo.cache_high = high;
        state.min_free_frames = min_free;
        let pool: &'static PhysPool =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(PhysPool::new()));
        let mut guard = pool.shards[0].state.lock();
        pool.install_locked(&mut guard, state);
        drop(guard);
        pool
    }

    fn alloc_one(pool: &PhysPool, slot: usize, user: bool) -> Option<PhysAddr> {
        let mut out = [PhysAddr::new(0)];
        (pool.alloc_frames(slot, &mut out, user, || false) == 1).then_some(out[0])
    }

    fn free_one(pool: &PhysPool, slot: usize, frame: PhysAddr) -> Result<(), FreeFrameError> {
        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree)];
        match pool.release_frames(slot, &[frame], &mut failures) {
            0 => Ok(()),
            _ => Err(failures[0].1),
        }
    }

    /// Every bit in both bitmaps is clear and the counts agree: the allocator
    /// is back to its freshly initialized state.
    fn assert_fully_free(pool: &PhysPool, frames: usize) {
        pool.drain_all();
        assert_eq!(pool.cached_total(), 0);
        assert_eq!(pool.free_total(), frames);
        let state = pool.shards[0].state.lock();
        assert_eq!(state.free_frames, frames);
        assert_index_matches_bitmap(&state);
        for frame in 0..frames {
            assert!(!state.is_used(frame), "frame {frame} leaked in used bitmap");
            assert!(!state.geo.cached.get(frame), "frame {frame} stuck cached");
        }
    }

    #[test]
    fn sharded_pool_allocates_spills_claims_and_releases_across_shards() {
        const SHARDS: usize = 4;
        const STEP: usize = PHYS_SHARD_ALIGN_FRAMES;
        const TOTAL_FRAMES: usize = SHARDS * STEP;
        let words = TOTAL_FRAMES / BITS_PER_WORD;
        let storage: &'static mut [u64] =
            alloc::boxed::Box::leak(alloc::vec![0_u64; words * 2].into_boxed_slice());
        let (used, cached) = storage.split_at_mut(words);
        used.fill(u64::MAX);
        let mut global_geo = Geometry::new();
        global_geo.frame_count = TOTAL_FRAMES;
        global_geo.used = BitmapView::from_raw(used.as_mut_ptr(), words);
        global_geo.cached = BitmapView::from_raw(cached.as_mut_ptr(), words);
        global_geo.usable_range_count = 1;
        global_geo.usable_ranges[0] = super::super::bitmap::UsableFrameRange {
            start_frame: 0,
            page_count: TOTAL_FRAMES,
        };
        global_geo.cache_batch = 16;
        global_geo.cache_high = 64;

        let mut states: [PhysAllocatorState; MAX_PHYS_SHARDS] =
            [const { PhysAllocatorState::new() }; MAX_PHYS_SHARDS];
        for s in 0..SHARDS {
            let s_start = s * STEP;
            let s_words = STEP / BITS_PER_WORD;
            let st = &mut states[s];
            st.frame_base = s_start;
            st.geo.frame_count = STEP;
            // SAFETY: test owns disjoint slices of `used` and `cached` for the test lifetime.
            st.geo.used = BitmapView::from_raw(unsafe { used.as_mut_ptr().add(s_start / BITS_PER_WORD) }, s_words);
            st.geo.cached = BitmapView::from_raw(unsafe { cached.as_mut_ptr().add(s_start / BITS_PER_WORD) }, s_words);
            st.geo.usable_range_count = 1;
            st.geo.usable_ranges[0] = super::super::bitmap::UsableFrameRange {
                start_frame: 0,
                page_count: STEP,
            };
            st.geo.cache_batch = 16;
            st.geo.cache_high = 64;
            let idx_words = super::super::free_word_index::FreeRunIndex::backing_words(s_words).unwrap();
            let idx_buf = alloc::boxed::Box::leak(alloc::vec![0_u64; idx_words].into_boxed_slice());
            // SAFETY: leaked zeroed `idx_buf` provides exclusive backing for `s_words` words.
            st.free_words = unsafe { super::super::free_word_index::FreeRunIndex::from_raw(idx_buf.as_mut_ptr(), s_words) };
            st.mark_range_free(0, STEP);
            st.usable_frames = STEP;
            st.free_frames = STEP;
            st.min_free_frames = 32;
            st.initialized = true;
        }
        let pool: &'static PhysPool =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(PhysPool::new()));
        let mut guard = pool.init_lock();
        pool.install_shards_locked(&mut guard, global_geo, STEP, states, SHARDS);
        drop(guard);

        // Concurrent-CPU home-shard allocation distributes frames across shards.
        let mut a = [PhysAddr::new(0); 80];
        let mut b = [PhysAddr::new(0); 80];
        assert_eq!(pool.alloc_frames(0, &mut a, true, || false), 80);
        assert_eq!(pool.alloc_frames(1, &mut b, true, || false), 80);
        assert_eq!(pool.shard_index((a[0].as_u64() / PAGE_SIZE) as usize), 0);
        assert_eq!(pool.shard_index((b[0].as_u64() / PAGE_SIZE) as usize), 1);

        // Cross-shard fixed claim spanning shards 1 and 2 (disjoint from a/b)
        // succeeds, and rollback on AlreadyOwned preserves free_total.
        let cross_start = (2 * STEP - 4) as u64 * PAGE_SIZE;
        let cross_len = 8 * PAGE_SIZE;
        assert_eq!(pool.claim_fixed_range(cross_start, cross_len), Ok(()));
        assert_eq!(
            pool.claim_fixed_range(cross_start - 2 * PAGE_SIZE, cross_len),
            Err(FixedRangeClaimError::AlreadyOwned)
        );
        // Release cross-shard frames via bulk bypass (>= cache_high).
        let mut bulk: alloc::vec::Vec<PhysAddr> = a.into_iter().chain(b).collect();
        for i in 0..8 {
            bulk.push(PhysAddr::new(cross_start + i * PAGE_SIZE));
        }
        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
        assert_eq!(pool.release_frames(2, &bulk, &mut failures), 0);
        assert_eq!(pool.release_frames(3, &[bulk[0]], &mut failures), 1);
        assert_eq!(failures[0].1, FreeFrameError::AlreadyFree);

        pool.drain_all();
        assert_eq!(pool.free_total(), TOTAL_FRAMES);
        for s in 0..SHARDS {
            let st = pool.shards[s].state.lock();
            assert_eq!(st.free_frames, STEP);
            assert_index_matches_bitmap(&st);
        }
    }

    #[test]
    fn refill_defers_a_central_free_frame_with_an_existing_cache_claim() {
        let pool = test_pool(64, 4, 16, 0);
        let geo = pool.geometry().unwrap();
        // Model a duplicate release paused after claiming a free frame's
        // cached bit but before clearing it. Refill may take frame 1, but
        // must not consume frame 2 or publish it into a magazine.
        assert!(!geo.cached.test_and_set(2));
        let first = alloc_one(pool, 0, false).unwrap();
        assert_eq!(first.as_u64(), 0);
        assert_eq!(pool.cached_total(), 1);
        assert_eq!(pool.free_total(), 63);
        assert!(geo.used.get(1) && geo.cached.get(1));
        assert!(!geo.used.get(2) && geo.cached.get(2));
        assert_index_matches_bitmap(&pool.shards[0].state.lock());

        // Only the existing claim owner clears the bit. The deferred frame
        // remains available to ordinary allocation and the pool conserves it.
        geo.cached.clear(2);
        let second = alloc_one(pool, 0, false).unwrap();
        let third = alloc_one(pool, 0, false).unwrap();
        assert_eq!(second.as_u64(), PAGE_SIZE);
        assert_eq!(third.as_u64(), 2 * PAGE_SIZE);
        for frame in [first, second, third] {
            free_one(pool, 0, frame).unwrap();
        }
        assert_fully_free(pool, 64);
    }

    #[test]
    fn cache_params_scale_with_memory_and_stay_bounded() {
        assert_eq!(
            frame_cache_params(0),
            (FRAME_CACHE_MIN_BATCH, FRAME_CACHE_MIN_BATCH * 4)
        );
        assert_eq!(frame_cache_params(64 * 1024).0, 16);
        let (batch, high) = frame_cache_params(usize::MAX / 2);
        assert_eq!(batch, FRAME_CACHE_MAX_BATCH);
        assert!(high <= FRAME_CACHE_CAPACITY);
    }

    #[test]
    fn single_frame_traffic_hits_the_cache_after_one_refill() {
        let pool = test_pool(512, 8, 32, 0);
        let mut held = alloc::vec::Vec::new();
        for _ in 0..8 {
            held.push(alloc_one(pool, 0, false).unwrap());
        }
        // One refill served all eight; the central lock saw one acquisition's
        // worth of work and the rest stayed in the magazine.
        assert_eq!(pool.stats().refills, 1);
        assert_eq!(pool.free_total(), 512 - 8);
        assert!(pool.cached_total() > 0);
        for frame in held {
            free_one(pool, 0, frame).unwrap();
        }
        assert_eq!(pool.free_total(), 512);
        assert_eq!(pool.stats().refills, 1, "frees must not force a refill");
        assert_fully_free(pool, 512);
    }

    #[test]
    fn free_total_is_exact_through_refill_spill_and_drain() {
        let pool = test_pool(256, 8, 32, 0);
        let mut held = alloc::vec::Vec::new();
        for n in 1..=100 {
            held.push(alloc_one(pool, 1, false).unwrap());
            assert_eq!(pool.free_total(), 256 - n);
        }
        for (n, frame) in held.drain(..).enumerate() {
            free_one(pool, 1, frame).unwrap();
            assert_eq!(pool.free_total(), 256 - 100 + n + 1);
        }
        assert!(
            pool.stats().spills > 0,
            "100 frees overflow a 32-frame magazine"
        );
        assert!(pool.cached_total() <= 32);
        assert_fully_free(pool, 256);
    }

    #[test]
    fn double_free_is_rejected_in_cache_and_after_drain() {
        let pool = test_pool(128, 8, 32, 0);
        let frame = alloc_one(pool, 0, false).unwrap();
        free_one(pool, 0, frame).unwrap();
        // Parked in slot 0's magazine; a second release - even through
        // another CPU's slot - must still be rejected.
        assert_eq!(free_one(pool, 0, frame), Err(FreeFrameError::AlreadyFree));
        assert_eq!(free_one(pool, 3, frame), Err(FreeFrameError::AlreadyFree));
        pool.drain_all();
        assert_eq!(free_one(pool, 0, frame), Err(FreeFrameError::AlreadyFree));
        // A frame that was never allocated, an unaligned and an out-of-range one.
        assert_eq!(
            free_one(pool, 0, PhysAddr::new(100 * PAGE_SIZE)),
            Err(FreeFrameError::AlreadyFree)
        );
        assert_eq!(
            free_one(pool, 0, PhysAddr::new(PAGE_SIZE + 8)),
            Err(FreeFrameError::NonPageAligned)
        );
        assert_eq!(
            free_one(pool, 0, PhysAddr::new(4096 * PAGE_SIZE)),
            Err(FreeFrameError::OutsideAllocatorRange)
        );
        assert_fully_free(pool, 128);
    }

    #[test]
    fn concurrent_valid_cache_and_bulk_releases_preserve_ownership() {
        const FRAMES: usize = 64;
        let pool = test_pool(FRAMES, 4, 8, 0);
        let mut held = [PhysAddr::new(0); 16];
        assert_eq!(pool.alloc_frames(0, &mut held, false, || false), held.len());
        let barrier = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                for &frame in &held[..8] {
                    free_one(pool, 1, frame).unwrap();
                }
            });
            scope.spawn(|| {
                barrier.wait();
                let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 8];
                assert_eq!(pool.release_frames(2, &held[8..], &mut failures), 0);
            });
            scope.spawn(|| {
                barrier.wait();
                for _ in 0..16 {
                    pool.drain_all();
                }
            });
        });
        assert_eq!(pool.free_total(), FRAMES);
        assert!(pool.stats().refills > 0);
        assert!(pool.stats().drains > 0);
        let mut all = alloc::vec::Vec::new();
        while let Some(frame) = alloc_one(pool, 3, false) {
            all.push(frame);
        }
        assert_eq!(all.len(), FRAMES);
        let mut unique: alloc::vec::Vec<_> = all.iter().map(|frame| frame.as_u64()).collect();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), FRAMES, "frame handed out twice");
        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 1];
        assert_eq!(pool.release_frames(3, &all, &mut failures), 0);
        assert_fully_free(pool, FRAMES);
    }

    #[test]
    fn user_watermark_counts_cached_frames_and_is_exact_at_exhaustion() {
        let pool = test_pool(256, 8, 32, 40);
        let mut held = alloc::vec::Vec::new();
        // The reserve is measured against central + cached, so user allocation
        // yields exactly `frames - reserve` even though most of the free
        // frames sit in magazines and the fast path backs off near the reserve.
        while let Some(frame) = alloc_one(pool, 0, true) {
            held.push(frame);
        }
        assert_eq!(held.len(), 256 - 40);
        assert_eq!(pool.free_total(), 40);
        // Kernel class reaches the reserve, wherever its frames are parked.
        let mut kernel = alloc::vec::Vec::new();
        while let Some(frame) = alloc_one(pool, 5, false) {
            kernel.push(frame);
        }
        assert_eq!(kernel.len(), 40);
        assert_eq!(pool.free_total(), 0);
        for frame in held.into_iter().chain(kernel) {
            free_one(pool, 2, frame).unwrap();
        }
        assert_fully_free(pool, 256);
    }

    #[test]
    fn concurrent_user_allocations_preserve_reserve_after_cache_spill() {
        const FRAMES: usize = 96;
        const RESERVE: usize = 24;
        let pool = test_pool(FRAMES, 4, 16, RESERVE);
        let mut warm = [PhysAddr::new(0); 32];
        assert_eq!(pool.alloc_frames(0, &mut warm, false, || false), warm.len());
        for frame in warm {
            free_one(pool, 0, frame).unwrap();
        }
        assert!(pool.stats().spills > 0);
        assert!(pool.cached_total() > 0);

        let barrier = std::sync::Barrier::new(2);
        let held = std::thread::scope(|scope| {
            let run = |slot| {
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut frames = alloc::vec::Vec::new();
                    barrier.wait();
                    while let Some(frame) = alloc_one(pool, slot, true) {
                        frames.push(frame);
                    }
                    frames
                })
            };
            let a = run(0);
            let b = run(1);
            let mut held = a.join().unwrap();
            held.extend(b.join().unwrap());
            held
        });
        assert_eq!(held.len(), FRAMES - RESERVE);
        let mut unique: alloc::vec::Vec<_> = held.iter().map(|p| p.as_u64()).collect();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), held.len(), "duplicate allocated frame");
        assert_eq!(pool.free_total(), RESERVE);
        for frame in held {
            free_one(pool, 1, frame).unwrap();
        }
        assert_fully_free(pool, FRAMES);
    }

    #[test]
    fn exhaustion_is_reported_only_after_other_cpus_caches_are_drained() {
        let pool = test_pool(128, 8, 32, 0);
        // Slot 0 parks frames in its magazine.
        let parked: alloc::vec::Vec<_> = (0..10)
            .map(|_| alloc_one(pool, 0, false).unwrap())
            .collect();
        for frame in parked {
            free_one(pool, 0, frame).unwrap();
        }
        assert!(pool.slot(0).count.load(Ordering::Relaxed) > 0);
        // Slot 1 can still take every frame in the system.
        let mut all = alloc::vec::Vec::new();
        while let Some(frame) = alloc_one(pool, 1, false) {
            all.push(frame);
        }
        assert_eq!(all.len(), 128);
        assert!(pool.stats().drains > 0);
        let mut unique: alloc::vec::Vec<u64> = all.iter().map(|f| f.as_u64()).collect();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 128);
        for frame in all {
            free_one(pool, 1, frame).unwrap();
        }
        assert_fully_free(pool, 128);
    }

    #[test]
    fn contiguous_allocation_and_fixed_claims_see_cached_frames_as_free() {
        let pool = test_pool(64, 8, 32, 0);
        let held = alloc_one(pool, 0, false).unwrap();
        assert!(pool.cached_total() > 0);
        // 63 contiguous frames exist only if the magazine's frames count.
        let run = pool
            .alloc_contiguous(0, 63)
            .expect("cached frames must be reclaimed");
        assert_ne!(run.as_u64(), held.as_u64());
        assert_eq!(pool.free_total(), 0);
        assert_index_matches_bitmap(&pool.shards[0].state.lock());
        for offset in 0..63 {
            free_one(pool, 0, PhysAddr::new(run.as_u64() + offset * PAGE_SIZE)).unwrap();
        }
        free_one(pool, 0, held).unwrap();
        assert_fully_free(pool, 64);

        // A fixed claim over frames a magazine holds must succeed, and the
        // claimed frames must never come back out of a cache.
        let _first = alloc_one(pool, 0, false).unwrap();
        assert!(pool.cached_total() > 0);
        assert_eq!(
            pool.claim_fixed_range(PAGE_SIZE * 40, PAGE_SIZE * 2),
            Ok(())
        );
        assert_eq!(
            pool.claim_fixed_range(PAGE_SIZE * 40, PAGE_SIZE),
            Err(FixedRangeClaimError::AlreadyOwned)
        );
        let mut rest = alloc::vec::Vec::new();
        while let Some(frame) = alloc_one(pool, 1, false) {
            rest.push(frame.as_u64() / PAGE_SIZE);
        }
        assert!(!rest.contains(&40) && !rest.contains(&41));
        assert_eq!(rest.len(), 64 - 2 - 1);
    }

    #[test]
    fn bulk_release_bypasses_the_cache_and_still_detects_duplicates() {
        let pool = test_pool(256, 8, 32, 0);
        let mut frames = alloc::vec::Vec::new();
        let mut out = [PhysAddr::new(0); 64];
        assert_eq!(pool.alloc_frames(0, &mut out, false, || false), 64);
        frames.extend_from_slice(&out);
        let cached_before = pool.cached_total();
        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
        // 64 >= high: one central hold, no spill traffic.
        assert_eq!(pool.release_frames(0, &frames, &mut failures), 0);
        assert_eq!(pool.cached_total(), cached_before);
        assert_eq!(pool.stats().spills, 0);
        assert_eq!(pool.release_frames(0, &frames, &mut failures), 64);
        assert_eq!(failures[0].1, FreeFrameError::AlreadyFree);
        assert_fully_free(pool, 256);
    }

    #[test]
    fn fault_gate_stops_a_cached_fill_without_losing_frames() {
        let pool = test_pool(128, 8, 32, 0);
        // Warm the magazine so the fault lands on the cache-hit path.
        let warm = alloc_one(pool, 0, false).unwrap();
        free_one(pool, 0, warm).unwrap();
        let mut out = [PhysAddr::new(0); 6];
        let mut calls = 0;
        let filled = pool.alloc_frames(0, &mut out, false, || {
            calls += 1;
            calls == 3
        });
        assert_eq!(filled, 2);
        assert_eq!(pool.free_total(), 128 - 2);
        for frame in &out[..filled] {
            free_one(pool, 0, *frame).unwrap();
        }
        assert_fully_free(pool, 128);
    }

    #[test]
    fn uninitialized_pool_refuses_without_panicking() {
        let pool: &'static PhysPool =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(PhysPool::new()));
        let mut out = [PhysAddr::new(0); 2];
        assert_eq!(pool.alloc_frames(0, &mut out, true, || false), 0);
        assert_eq!(
            free_one(pool, 0, PhysAddr::new(0)),
            Err(FreeFrameError::OutsideAllocatorRange)
        );
        assert_eq!(pool.alloc_contiguous(0, 1), None);
        assert_eq!(pool.free_total(), 0);
    }

    /// Threads hammer a small pool across shared and private slots, with user
    /// and kernel classes, batches and singles, bulk and cached releases. An
    /// ownership table proves no frame is ever handed to two holders, and the
    /// closing audit proves nothing leaked.
    #[test]
    fn threaded_stress_never_duplicates_or_leaks_a_frame() {
        use std::sync::atomic::AtomicBool;
        const FRAMES: usize = 1024;
        const THREADS: usize = 8;
        const ROUNDS: usize = 4000;
        let pool = test_pool(FRAMES, 8, 32, 48);
        let owners: alloc::vec::Vec<AtomicBool> =
            (0..FRAMES).map(|_| AtomicBool::new(false)).collect();
        let owners = &owners;
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                scope.spawn(move || {
                    // Threads 0..4 own slots 0..4; threads 4..8 share slot 0..4
                    // too, so slot locks are contended as well as CPU-private.
                    let slot = thread % 4;
                    let mut seed = 0x9E37_79B9_7F4A_7C15_u64 ^ (thread as u64 + 1);
                    let mut next = move || {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed
                    };
                    let mut held: alloc::vec::Vec<PhysAddr> = alloc::vec::Vec::new();
                    for _ in 0..ROUNDS {
                        let r = next();
                        if r % 5 < 3 && held.len() < 96 {
                            let want = 1 + (r >> 8) as usize % if r % 7 == 0 { 70 } else { 3 };
                            let mut out = [PhysAddr::new(0); 70];
                            let user = (r >> 20) % 2 == 0;
                            let got = pool.alloc_frames(slot, &mut out[..want], user, || false);
                            for frame in &out[..got] {
                                let index = (frame.as_u64() / PAGE_SIZE) as usize;
                                // ORDERING: AcqRel pairs with the Release hand-back.
                                assert!(
                                    !owners[index].swap(true, Ordering::AcqRel),
                                    "frame {index} handed out twice"
                                );
                                held.push(*frame);
                            }
                        } else if !held.is_empty() {
                            let count = (1 + (r >> 8) as usize % if r % 11 == 0 { 70 } else { 4 })
                                .min(held.len());
                            let batch: alloc::vec::Vec<PhysAddr> =
                                held.drain(held.len() - count..).collect();
                            for frame in &batch {
                                // ORDERING: Release publishes the hand-back.
                                owners[(frame.as_u64() / PAGE_SIZE) as usize]
                                    .store(false, Ordering::Release);
                            }
                            let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
                            assert_eq!(pool.release_frames(slot, &batch, &mut failures), 0);
                        }
                        if r % 997 == 0 {
                            pool.drain_slot((r >> 4) as usize % 4);
                        }
                    }
                    let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
                    for frame in &held {
                        // ORDERING: Release publishes the hand-back.
                        owners[(frame.as_u64() / PAGE_SIZE) as usize]
                            .store(false, Ordering::Release);
                    }
                    assert_eq!(pool.release_frames(slot, &held, &mut failures), 0);
                });
            }
        });
        assert_fully_free(pool, FRAMES);
        assert!(pool.stats().refills > 0 && pool.stats().spills > 0);
    }
}
