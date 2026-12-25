//! Physical-frame bitmap views, canonical usable-range geometry, scan-profile
//! types, and allocation/release error enums.
//!
//! - **Owner:** `kernel-mm::phys` owns the immutable-after-init memory geometry
//!   and the atomic word views over `used` and `cached` bitmaps.
//! - **Boundary:** Usable ranges are sorted and coalesced into strictly
//!   disjoint ascending intervals before any lookup or fixed claim runs.
//! - **Lifecycle:** Initialized once during boot via `phys::init`; bitmap
//!   backing frames are permanently withheld from ordinary release.
//! - **Concurrency:** `used` mutations occur only under the central allocator
//!   lock; `cached` mutations use `AcqRel`/`Release` atomic bit operations.
//! - **Failure:** Unaligned, out-of-range, reserved, bitmap-backing, and
//!   already-free releases return explicit `FreeFrameError` variants.
//! - **Forbidden:** No freeing bitmap backing, no mutable non-atomic aliasing
//!   of bitmap words, and no allocation inside geometry checks.
//! - **Evidence:** `physical-frame-lifecycle` and
//!   `usable_ranges_sort_merge_and_binary_search_match_linear_oracle`.

use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::PhysAddr;

use super::frame_cache::frame_cache_params;
use super::{BITS_PER_WORD, PAGE_SIZE};

pub(super) const MAX_USABLE_RANGES: usize = 128;
pub(super) const PHYS_ALLOC_SCAN_MILESTONE_FRAMES: usize = 64 * 1024;
pub(super) const PHYS_ALLOC_SCAN_MILESTONE_WORDS: usize =
    PHYS_ALLOC_SCAN_MILESTONE_FRAMES / BITS_PER_WORD;

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum FrameScanKind {
    Independent = 1,
    CacheRefill = 2,
    Contiguous = 3,
}

#[derive(Default)]
pub(super) struct FrameScanWork {
    pub(super) bitmap_words: usize,
    pub(super) index_words: usize,
}

#[derive(Clone, Copy)]
pub(super) struct FrameScanProfile {
    pub(super) scans: u64,
    pub(super) distance_sum: u64,
    pub(super) bitmap_words: u64,
    pub(super) index_words: u64,
    pub(super) max_distance: usize,
    pub(super) sample_pages: usize,
    pub(super) sample_free: usize,
    pub(super) sample_bitmap_words: usize,
    pub(super) sample_index_words: usize,
}

impl FrameScanProfile {
    pub(super) const EMPTY: Self = Self {
        scans: 0,
        distance_sum: 0,
        bitmap_words: 0,
        index_words: 0,
        max_distance: 0,
        sample_pages: 0,
        sample_free: 0,
        sample_bitmap_words: 0,
        sample_index_words: 0,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeFrameError {
    NonPageAligned,
    OutsideAllocatorRange,
    Reserved,
    BitmapBacking,
    AlreadyFree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedRangeClaimError {
    NotInitialized,
    InvalidRange,
    OutsideUsableMemory,
    AlreadyOwned,
}

/// Atomic word view over a frame bitmap that lives in direct-mapped memory.
#[derive(Clone, Copy)]
pub(super) struct BitmapView {
    ptr: *const AtomicU64,
    pub(super) words: usize,
}

// SAFETY: the view only hands out `&AtomicU64`; concurrent access is atomic.
unsafe impl Send for BitmapView {}
// SAFETY: as above.
unsafe impl Sync for BitmapView {}

impl BitmapView {
    /// A view of an allocator that has no cache bitmap: every bit reads clear.
    pub(super) const EMPTY: Self = Self {
        ptr: ptr::null(),
        words: 0,
    };

    pub(super) fn from_raw(ptr: *mut u64, words: usize) -> Self {
        Self {
            ptr: ptr.cast_const().cast::<AtomicU64>(),
            words,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.words == 0 || self.ptr.is_null()
    }

    pub(super) fn word(&self, index: usize) -> &AtomicU64 {
        assert!(index < self.words, "frame bitmap word out of range");
        // SAFETY: `index < words`, and `from_raw` was given `words` live,
        // 8-byte-aligned words of reserved direct-mapped memory that is never
        // freed; `AtomicU64` has the layout of `u64`.
        unsafe { &*self.ptr.add(index) }
    }

    /// Plain word load for a bitmap whose writers hold the central lock.
    pub(super) fn load_word(&self, index: usize) -> u64 {
        // ORDERING: Relaxed; the central lock orders every writer, and a
        // lock-free reader only inspects bits of frames it owns.
        self.word(index).load(Ordering::Relaxed)
    }

    pub(super) fn store_word(&self, index: usize, value: u64) {
        // ORDERING: Relaxed; only the central-lock holder stores, so the lock
        // release publishes the word to the next holder.
        self.word(index).store(value, Ordering::Relaxed);
    }

    pub(super) fn get(&self, frame: usize) -> bool {
        if self.is_empty() {
            return false;
        }
        self.load_word(frame / BITS_PER_WORD) & (1_u64 << (frame % BITS_PER_WORD)) != 0
    }

    /// Sets the bit and returns whether it was already set.
    pub(super) fn test_and_set(&self, frame: usize) -> bool {
        if self.is_empty() {
            return false;
        }
        let bit = 1_u64 << (frame % BITS_PER_WORD);
        // ORDERING: AcqRel makes this the single arbiter between concurrent
        // releases of one frame and publishes the claim before the frame is
        // pushed to a cache.
        self.word(frame / BITS_PER_WORD)
            .fetch_or(bit, Ordering::AcqRel)
            & bit
            != 0
    }

    pub(super) fn clear(&self, frame: usize) {
        if self.is_empty() {
            return;
        }
        // ORDERING: Release orders the preceding central-bitmap update before
        // the frame stops being visible as cached.
        self.word(frame / BITS_PER_WORD)
            .fetch_and(!(1_u64 << (frame % BITS_PER_WORD)), Ordering::Release);
    }

    pub(super) fn get_acquire(&self, frame: usize) -> bool {
        if self.is_empty() {
            return false;
        }
        // ORDERING: Acquire pairs with the Release in `clear`.
        self.word(frame / BITS_PER_WORD).load(Ordering::Acquire)
            & (1_u64 << (frame % BITS_PER_WORD))
            != 0
    }
}

/// Immutable-after-init description of the frame space, copied out of the
/// state so the cache release path can validate a frame without any lock.
#[derive(Clone, Copy)]
pub(super) struct Geometry {
    pub(super) frame_count: usize,
    pub(super) usable_ranges: [UsableFrameRange; MAX_USABLE_RANGES],
    pub(super) usable_range_count: usize,
    pub(super) bitmap_phys_start: u64,
    /// Pages of both bitmaps (`used` then `cached`) and the free-word index.
    pub(super) bitmap_page_count: usize,
    pub(super) used: BitmapView,
    pub(super) cached: BitmapView,
    pub(super) cache_batch: usize,
    pub(super) cache_high: usize,
}

impl Geometry {
    pub(super) const fn new() -> Self {
        let (cache_batch, cache_high) = frame_cache_params(0);
        Self {
            frame_count: 0,
            usable_ranges: [UsableFrameRange::EMPTY; MAX_USABLE_RANGES],
            usable_range_count: 0,
            bitmap_phys_start: 0,
            bitmap_page_count: 0,
            used: BitmapView::EMPTY,
            cached: BitmapView::EMPTY,
            cache_batch,
            cache_high,
        }
    }

    /// Sorts `usable_ranges[..usable_range_count]` by `start_frame` and merges
    /// overlapping or adjacent intervals so lookup and overlap checks are exact
    /// `O(log R)` binary searches over strictly disjoint ascending ranges.
    pub(super) fn sort_and_merge_usable_ranges(&mut self) {
        let count = self.usable_range_count;
        if count == 0 {
            return;
        }
        self.usable_ranges[..count].sort_unstable_by_key(|range| range.start_frame);
        let mut write = 0_usize;
        for read in 0..count {
            let next = self.usable_ranges[read];
            if next.page_count == 0 {
                continue;
            }
            if write > 0 {
                let prev = &mut self.usable_ranges[write - 1];
                let prev_end = prev.end_frame();
                if next.start_frame <= prev_end {
                    let merged_end = prev_end.max(next.end_frame());
                    prev.page_count = merged_end - prev.start_frame;
                    continue;
                }
            }
            self.usable_ranges[write] = next;
            write += 1;
        }
        for slot in &mut self.usable_ranges[write..count] {
            *slot = UsableFrameRange::EMPTY;
        }
        self.usable_range_count = write;
    }

    #[inline]
    pub(super) fn is_boot_usable(&self, frame_index: usize) -> bool {
        let ranges = &self.usable_ranges[..self.usable_range_count];
        let idx = ranges.partition_point(|range| range.end_frame() <= frame_index);
        idx < ranges.len() && ranges[idx].start_frame <= frame_index
    }

    /// True iff `[start_frame, end_frame)` overlaps any canonical boot-usable range.
    #[inline]
    pub(super) fn overlaps_boot_usable(&self, start_frame: usize, end_frame: usize) -> bool {
        if start_frame >= end_frame {
            return false;
        }
        let ranges = &self.usable_ranges[..self.usable_range_count];
        let idx = ranges.partition_point(|range| range.end_frame() <= start_frame);
        idx < ranges.len() && ranges[idx].start_frame < end_frame
    }

    /// True iff every frame in `[start_frame, end_frame)` is boot-usable.
    #[inline]
    pub(super) fn contains_boot_usable_range(&self, start_frame: usize, end_frame: usize) -> bool {
        if start_frame >= end_frame {
            return true;
        }
        let ranges = &self.usable_ranges[..self.usable_range_count];
        let idx = ranges.partition_point(|range| range.end_frame() <= start_frame);
        idx < ranges.len()
            && ranges[idx].start_frame <= start_frame
            && ranges[idx].end_frame() >= end_frame
    }

    /// Every release check that does not depend on allocation state.
    pub(super) fn validate_release(&self, phys: PhysAddr) -> Result<usize, FreeFrameError> {
        let phys_addr = phys.as_u64();
        if !phys_addr.is_multiple_of(PAGE_SIZE) {
            return Err(FreeFrameError::NonPageAligned);
        }
        let frame_index = (phys_addr / PAGE_SIZE) as usize;
        if frame_index >= self.frame_count {
            return Err(FreeFrameError::OutsideAllocatorRange);
        }
        if !self.is_boot_usable(frame_index) {
            return Err(FreeFrameError::Reserved);
        }
        if self.bitmap_phys_start != 0 {
            let bitmap_start = self.bitmap_phys_start;
            let bitmap_end = bitmap_start + self.bitmap_page_count as u64 * PAGE_SIZE;
            if (bitmap_start..bitmap_end).contains(&phys_addr) {
                return Err(FreeFrameError::BitmapBacking);
            }
        }
        Ok(frame_index)
    }
}

#[derive(Clone, Copy)]
pub(super) struct UsableFrameRange {
    pub(super) start_frame: usize,
    pub(super) page_count: usize,
}

impl UsableFrameRange {
    pub(super) const EMPTY: Self = Self {
        start_frame: 0,
        page_count: 0,
    };

    #[inline]
    pub(super) fn end_frame(self) -> usize {
        self.start_frame.saturating_add(self.page_count)
    }
}

pub(super) fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

pub(super) fn align_up(value: u64, align: u64) -> Option<u64> {
    value
        .checked_add(align.checked_sub(1)?)
        .map(|value| align_down(value, align))
}
