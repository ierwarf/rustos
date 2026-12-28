//! Central physical-allocator state machine, multi-order free-run search,
//! fixed claims, batch allocation, and word-run release.
//!
//! - **Owner:** `kernel-mm::phys` owns all central bitmap mutations under the
//!   tracked central pool lock.
//! - **Boundary:** Callers pass physical addresses or page counts validated
//!   against canonical `Geometry` before mutating `used` or `free_frames`.
//! - **Lifecycle:** Reserve boot assets -> allocate single/batch/folio/huge/
//!   contiguous runs -> release once back to free set via `cache_custody`.
//! - **Concurrency:** Entered only under `PHYS_POOL.state` lock; `cached` bit
//!   publication precedes `used` updates on refill, and `used` clearing precedes
//!   `cached` clearing on return.
//! - **Failure:** Exhaustion returns `None`/short fill; invalid or duplicate
//!   releases return `FreeFrameError` without mutating bitmap counts.
//! - **Forbidden:** No diagnostic sink call under the allocator lock, no
//!   speculative cache drain on folio/huge probes, and no silent accounting wrap.
//! - **Evidence:** `physical-frame-lifecycle` and `phys_cache_custody`.

use x86_64::PhysAddr;

use super::bitmap::{
    FixedRangeClaimError, FrameScanKind, FrameScanProfile, FrameScanWork, FreeFrameError, Geometry,
    PHYS_ALLOC_SCAN_MILESTONE_FRAMES, PHYS_ALLOC_SCAN_MILESTONE_WORDS, align_down, align_up,
};
use super::cache_custody;
use super::free_word_index::{self, FreeRunIndex};
use super::refill_transition;
use super::{ANON_FOLIO_PAGES, ANON_HUGE_PAGE_COUNT, BITS_PER_WORD, PAGE_SIZE};

pub(super) struct PhysAllocatorState {
    pub(super) initialized: bool,
    /// Global frame index corresponding to local frame 0 of this shard.
    /// Zero for the single-shard layout and shard 0; always aligned to 4096
    /// frames (16 MiB) for sharded arenas so bitmap words and 2 MiB huge blocks
    /// never straddle a shard boundary.
    pub(super) frame_base: usize,
    pub(super) geo: Geometry,
    pub(super) usable_frames: usize,
    /// Frames free in this shard's central bitmap. Frames parked in a per-CPU
    /// cache are *not* counted here; see [`PhysPool::free_total`].
    pub(super) free_frames: usize,
    /// Frames only kernel-class allocation may consume. See [`super::min_free_for`].
    pub(super) min_free_frames: usize,
    pub(super) next_hint: usize,
    /// Independent scan cursor so a failed huge-page probe does not repeatedly
    /// rescan the same fragmented prefix or move the ordinary-frame cursor.
    pub(super) huge_next_block: usize,
    /// Exact multi-order free-run hierarchy, mutated only with the shard lock.
    pub(super) free_words: FreeRunIndex,
    /// Diagnostic-only windows, copied by housekeeping without rendering under
    /// the allocator lock. One row per FrameScanKind; no hot-path sink calls.
    pub(super) scan_profiles: [FrameScanProfile; 3],
}

// SAFETY: the state is reachable only through the pool's central lock, whose
// tracked raw-spin guard serializes every mutation and pins the holder to one
// CPU. `Geometry` holds bitmap views whose words are atomics.
unsafe impl Send for PhysAllocatorState {}

impl PhysAllocatorState {
    pub(super) const fn new() -> Self {
        Self {
            initialized: false,
            frame_base: 0,
            geo: Geometry::new(),
            usable_frames: 0,
            free_frames: 0,
            min_free_frames: 0,
            next_hint: 0,
            huge_next_block: 1,
            free_words: FreeRunIndex::EMPTY,
            scan_profiles: [FrameScanProfile::EMPTY; 3],
        }
    }

    pub(super) fn set_used(&mut self, frame_index: usize) {
        let word_index = frame_index / BITS_PER_WORD;
        let word = self.geo.used.load_word(word_index);
        self.store_used_word(
            word_index,
            word,
            word | (1_u64 << (frame_index % BITS_PER_WORD)),
        );
    }

    fn set_free(&mut self, frame_index: usize) {
        let word_index = frame_index / BITS_PER_WORD;
        let word = self.geo.used.load_word(word_index);
        self.store_used_word(
            word_index,
            word,
            word & !(1_u64 << (frame_index % BITS_PER_WORD)),
        );
    }

    /// All central bitmap writes pass here, including cache refill/drain and
    /// fixed/huge claims.
    #[inline]
    pub(super) fn store_used_word(&mut self, index: usize, before: u64, after: u64) {
        self.geo.used.store_word(index, after);
        if before != after {
            self.free_words
                .on_used_word_changed(self.geo.used, index, before, after);
        }
    }

    pub(super) fn is_used(&self, frame_index: usize) -> bool {
        self.geo.used.get(frame_index)
    }

    fn update_range_words(&mut self, frame_start: usize, page_count: usize, set: bool) {
        let end = frame_start.saturating_add(page_count);
        let bitmap = self.geo.used;
        let mut frame = frame_start;
        while frame < end {
            let word_index = frame / BITS_PER_WORD;
            let bit_index = frame % BITS_PER_WORD;
            let bits = (BITS_PER_WORD - bit_index).min(end - frame);
            let mask = if bits == BITS_PER_WORD {
                u64::MAX
            } else {
                ((1_u64 << bits) - 1) << bit_index
            };
            let word = bitmap.load_word(word_index);
            self.store_used_word(
                word_index,
                word,
                if set { word | mask } else { word & !mask },
            );
            frame += bits;
        }
    }

    pub(super) fn mark_range_used(&mut self, frame_start: usize, page_count: usize) {
        self.update_range_words(frame_start, page_count, true);
    }

    pub(super) fn mark_range_free(&mut self, frame_start: usize, page_count: usize) {
        self.update_range_words(frame_start, page_count, false);
    }

    #[inline]
    fn global_phys(&self, local_frame: usize) -> PhysAddr {
        PhysAddr::new((self.frame_base + local_frame) as u64 * PAGE_SIZE)
    }

    #[inline]
    fn local_phys(&self, global_phys: PhysAddr) -> Option<PhysAddr> {
        let base_bytes = (self.frame_base as u64).checked_mul(PAGE_SIZE)?;
        global_phys.as_u64().checked_sub(base_bytes).map(PhysAddr::new)
    }

    pub(super) fn reserve_phys_range(&mut self, phys_start: u64, byte_len: u64) -> usize {
        if byte_len == 0 {
            return 0;
        }

        let start = align_down(phys_start, PAGE_SIZE);
        let Some(end) = phys_start
            .checked_add(byte_len)
            .and_then(|end| align_up(end, PAGE_SIZE))
        else {
            return 0;
        };
        if end <= start {
            return 0;
        }

        let shard_start = self.frame_base;
        let shard_end = self.frame_base.saturating_add(self.geo.frame_count);
        let req_start = (start / PAGE_SIZE) as usize;
        let req_end = (end / PAGE_SIZE) as usize;
        let start_frame = req_start.max(shard_start).saturating_sub(shard_start);
        let end_frame = req_end.min(shard_end).saturating_sub(shard_start);
        if end_frame <= start_frame {
            return 0;
        }
        let mut reserved = 0usize;
        for frame_index in start_frame..end_frame {
            if frame_is_boot_usable(self, frame_index) && !self.is_used(frame_index) {
                self.set_used(frame_index);
                reserved += 1;
            }
        }
        self.free_frames = self.free_frames.saturating_sub(reserved);
        reserved
    }

    pub(super) fn claim_fixed_range_locked(
        &mut self,
        phys_start: u64,
        byte_len: u64,
    ) -> Result<(), FixedRangeClaimError> {
        if !self.initialized {
            return Err(FixedRangeClaimError::NotInitialized);
        }
        if byte_len == 0
            || !phys_start.is_multiple_of(PAGE_SIZE)
            || !byte_len.is_multiple_of(PAGE_SIZE)
        {
            return Err(FixedRangeClaimError::InvalidRange);
        }
        let phys_start = self
            .local_phys(PhysAddr::new(phys_start))
            .ok_or(FixedRangeClaimError::OutsideUsableMemory)?
            .as_u64();
        let end = phys_start
            .checked_add(byte_len)
            .ok_or(FixedRangeClaimError::InvalidRange)?;
        let allocator_end = (self.geo.frame_count as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(FixedRangeClaimError::InvalidRange)?;
        if end > allocator_end {
            return Err(FixedRangeClaimError::OutsideUsableMemory);
        }

        let start_frame = usize::try_from(phys_start / PAGE_SIZE)
            .map_err(|_| FixedRangeClaimError::InvalidRange)?;
        let page_count = usize::try_from(byte_len / PAGE_SIZE)
            .map_err(|_| FixedRangeClaimError::InvalidRange)?;
        let end_frame = start_frame
            .checked_add(page_count)
            .ok_or(FixedRangeClaimError::InvalidRange)?;
        if !self.geo.contains_boot_usable_range(start_frame, end_frame) {
            return Err(FixedRangeClaimError::OutsideUsableMemory);
        }
        if (start_frame..end_frame).any(|frame| self.is_used(frame)) {
            return Err(FixedRangeClaimError::AlreadyOwned);
        }

        self.mark_range_used(start_frame, page_count);
        let Some(remaining) = self.free_frames.checked_sub(page_count) else {
            panic!(
                "fixed physical claim accounting corruption: phys_start={phys_start:#x} page_count={page_count} free_frames={}",
                self.free_frames
            );
        };
        self.free_frames = remaining;
        Ok(())
    }

    /// Releases a range previously acquired by `claim_fixed_range_locked`
    /// while rolling back a multi-shard claim.
    pub(super) fn release_claimed_range_locked(&mut self, phys_start: u64, byte_len: u64) {
        let local_start = self
            .local_phys(PhysAddr::new(phys_start))
            .expect("rollback start outside shard")
            .as_u64();
        let start_frame = (local_start / PAGE_SIZE) as usize;
        let page_count = (byte_len / PAGE_SIZE) as usize;
        self.mark_range_free(start_frame, page_count);
        self.free_frames = self.free_frames.saturating_add(page_count);
        self.next_hint = self.next_hint.min(start_frame);
    }

    pub(super) fn alloc_contiguous_locked(&mut self, page_count: usize) -> Option<PhysAddr> {
        let start_frame = self.find_alloc_start_locked(page_count, FrameScanKind::Contiguous)?;
        self.commit_alloc_locked(start_frame, page_count);
        Some(self.global_phys(start_frame))
    }

    /// Speculative 64 KiB allocation: inspect a bounded number of bitmap words
    /// near the normal cursor, with no cache drain or fallback search.
    pub(super) fn try_alloc_anon_folio_locked(&mut self) -> Option<PhysAddr> {
        const SEARCH_WORDS: usize = 8;
        let pages = ANON_FOLIO_PAGES;
        if !self.initialized || self.free_frames.saturating_sub(self.min_free_frames) < pages {
            return None;
        }
        let words = self.geo.frame_count.div_ceil(BITS_PER_WORD);
        let first = (self.next_hint / BITS_PER_WORD).min(words.checked_sub(1)?);
        for offset in 0..words.min(SEARCH_WORDS) {
            let word_index = (first + offset) % words;
            let used = self.geo.used.load_word(word_index);
            for bit in (0..BITS_PER_WORD).step_by(pages) {
                let frame = word_index * BITS_PER_WORD + bit;
                if (self.frame_base == 0 && frame == 0) || frame + pages > self.geo.frame_count {
                    continue;
                }
                let mask = ((1_u64 << pages) - 1) << bit;
                if used & mask == 0 {
                    self.commit_alloc_locked(frame, pages);
                    return Some(self.global_phys(frame));
                }
            }
        }
        None
    }

    /// Bounded opportunistic 2 MiB allocation. Each candidate is eight bitmap
    /// words; failure never drains CPU caches or performs compaction.
    pub(super) fn try_alloc_anon_huge_frame_locked(&mut self) -> Option<PhysAddr> {
        const SEARCH_BLOCKS: usize = 32;
        const WORDS_PER_BLOCK: usize = ANON_HUGE_PAGE_COUNT / BITS_PER_WORD;
        if !self.initialized
            || self.free_frames.saturating_sub(self.min_free_frames) < ANON_HUGE_PAGE_COUNT
        {
            return None;
        }
        let blocks = self.geo.frame_count / ANON_HUGE_PAGE_COUNT;
        let first_block = usize::from(self.frame_base == 0);
        if blocks <= first_block {
            return None;
        }
        let first = self.huge_next_block.clamp(first_block, blocks - 1);
        let mut block = first;
        for _ in 0..(blocks - first_block).min(SEARCH_BLOCKS) {
            self.huge_next_block = if block + 1 == blocks { first_block } else { block + 1 };
            let first_word = block * WORDS_PER_BLOCK;
            if (first_word..first_word + WORDS_PER_BLOCK)
                .all(|word| self.geo.used.load_word(word) == 0)
            {
                let frame = block * ANON_HUGE_PAGE_COUNT;
                self.commit_alloc_locked(frame, ANON_HUGE_PAGE_COUNT);
                return Some(self.global_phys(frame));
            }
            block = self.huge_next_block;
        }
        None
    }

    #[cfg(test)]
    pub(super) fn alloc_frames_locked(&mut self, out: &mut [PhysAddr]) -> usize {
        self.alloc_frames_locked_with_fault_gate(out, || {
            nucleus_core::util::fault_injection::should_fail("alloc.frame")
        })
    }

    /// Like `alloc_frames_locked`, but never dips into the kernel reserve.
    pub(super) fn alloc_user_frames_locked(
        &mut self,
        out: &mut [PhysAddr],
        cached_frames: usize,
        should_fail: impl FnMut() -> bool,
        record_denial: impl FnOnce(),
    ) -> usize {
        let admissible = (self.free_frames + cached_frames).saturating_sub(self.min_free_frames);
        let want = out.len().min(admissible);
        let filled = self.alloc_frames_locked_with_fault_gate(&mut out[..want], should_fail);
        if filled < out.len() && admissible < out.len() {
            record_denial();
        }
        filled
    }

    pub(super) fn alloc_frames_locked_with_fault_gate(
        &mut self,
        out: &mut [PhysAddr],
        mut should_fail: impl FnMut() -> bool,
    ) -> usize {
        let mut filled = 0;
        let mut available = 0_u64;
        let mut word_index = 0;
        let mut used_word = 0_u64;
        let mut word_before = 0_u64;
        let mut word_dirty = false;
        while filled < out.len() {
            if should_fail() {
                if word_dirty {
                    self.store_used_word(word_index, word_before, used_word);
                    word_dirty = false;
                }
                crate::debug::warn!(memory, "fault injection: alloc.frame failed");
                break;
            }
            if available == 0 {
                if word_dirty {
                    self.store_used_word(word_index, word_before, used_word);
                    word_dirty = false;
                }
                let Some(word) = self.free_word_at_hint_locked(FrameScanKind::Independent) else {
                    break;
                };
                (word_index, used_word, available) = word;
                word_before = used_word;
            }
            let bit = available.trailing_zeros() as usize;
            available &= available - 1;
            used_word |= 1_u64 << bit;
            word_dirty = true;
            let frame = word_index * BITS_PER_WORD + bit;
            self.free_frames -= 1;
            self.next_hint = frame + 1;
            out[filled] = self.global_phys(frame);
            filled += 1;
        }
        if word_dirty {
            self.store_used_word(word_index, word_before, used_word);
        }
        filled
    }

    fn free_word_at_hint_locked(&mut self, kind: FrameScanKind) -> Option<(usize, u64, u64)> {
        let first = self.find_alloc_start_locked(1, kind)?;
        let word_index = first / BITS_PER_WORD;
        let used = self.geo.used.load_word(word_index);
        let word_end = ((word_index + 1) * BITS_PER_WORD).min(self.geo.frame_count);
        let valid_bits = word_end - word_index * BITS_PER_WORD;
        let valid = u64::MAX >> (BITS_PER_WORD - valid_bits);
        let available = !used & valid & (u64::MAX << (first % BITS_PER_WORD));
        Some((word_index, used, available))
    }

    fn commit_alloc_locked(&mut self, start_frame: usize, page_count: usize) {
        self.mark_range_used(start_frame, page_count);
        self.free_frames = self.free_frames.saturating_sub(page_count);
        self.next_hint = start_frame.saturating_add(page_count);
    }

    pub(super) fn find_alloc_start_locked(
        &mut self,
        page_count: usize,
        kind: FrameScanKind,
    ) -> Option<usize> {
        if !self.initialized || page_count == 0 || page_count > self.free_frames {
            return None;
        }
        let frame_count = self.geo.frame_count;
        if page_count > frame_count {
            return None;
        }

        let last_start_exclusive = frame_count.checked_sub(page_count)?.saturating_add(1);
        let start_hint = self.next_hint.min(last_start_exclusive.saturating_sub(1));

        self.find_contiguous_free_range(start_hint, last_start_exclusive, page_count, kind)
            .or_else(|| self.find_contiguous_free_range(0, start_hint, page_count, kind))
    }

    fn find_contiguous_free_range(
        &mut self,
        start: usize,
        end: usize,
        page_count: usize,
        kind: FrameScanKind,
    ) -> Option<usize> {
        let mut work = FrameScanWork::default();
        let mut scanned = 0usize;
        let found = self.find_contiguous_free_range_with_work(
            start,
            end,
            page_count,
            &mut scanned,
            &mut work,
        );
        self.record_scan_milestone(scanned, page_count, kind, &work);
        found
    }

    pub(super) fn find_contiguous_free_range_with_work(
        &self,
        start: usize,
        end: usize,
        page_count: usize,
        scanned: &mut usize,
        work: &mut FrameScanWork,
    ) -> Option<usize> {
        if start >= end || page_count == 0 {
            return None;
        }

        let ranges = &self.geo.usable_ranges[..self.geo.usable_range_count];
        let first_range = ranges.partition_point(|range| range.end_frame() <= start);
        for &range in &ranges[first_range..] {
            if range.start_frame >= end {
                break;
            }
            let range_start = range.start_frame.max(start);
            let range_end = range.end_frame();
            let start_limit_end = end.min(range_end);
            if range_start >= start_limit_end {
                continue;
            }

            let found = if page_count == 1 {
                self.next_free_frame_in_range(range_start, start_limit_end, work)
                    .inspect(|&candidate| {
                        *scanned = scanned.saturating_add(candidate.saturating_sub(range_start) + 1);
                    })
            } else if page_count <= 2 * BITS_PER_WORD - 2 {
                self.find_contiguous_medium_in_range(
                    range_start,
                    start_limit_end,
                    range_end,
                    page_count,
                    scanned,
                    work,
                )
            } else {
                self.find_contiguous_large_in_range(
                    range_start,
                    start_limit_end,
                    range_end,
                    page_count,
                    scanned,
                    work,
                )
            };
            if found.is_some() {
                return found;
            }
        }

        None
    }

    fn find_contiguous_medium_in_range(
        &self,
        mut frame: usize,
        start_limit_end: usize,
        range_end: usize,
        page_count: usize,
        scanned: &mut usize,
        work: &mut FrameScanWork,
    ) -> Option<usize> {
        let order = (page_count.ilog2() as usize).min(free_word_index::MAX_RUN_ORDER);
        let min_len = 1_usize << order;
        let words = self.geo.used.words;
        while frame < start_limit_end {
            let first_word = frame / BITS_PER_WORD;
            let Some(word_index) =
                self.free_words
                    .next_word_with_run_order(order, first_word, &mut work.index_words)
            else {
                return None;
            };
            if word_index * BITS_PER_WORD >= start_limit_end {
                return None;
            }
            let search_frame = frame.max(word_index * BITS_PER_WORD);
            *scanned = scanned.saturating_add(search_frame.saturating_sub(frame) + 1);
            work.bitmap_words += 1;
            let free_w = !self.geo.used.load_word(word_index);
            let free_next = if word_index + 1 < words {
                work.bitmap_words += 1;
                !self.geo.used.load_word(word_index + 1)
            } else {
                0
            };
            let start_bit = search_frame % BITS_PER_WORD;
            if page_count <= BITS_PER_WORD {
                let starts = free_word_index::exact_run_starts_in_word(free_w, free_next, page_count)
                    & (u64::MAX << start_bit);
                if starts == 0 {
                    frame = (word_index + 1) * BITS_PER_WORD;
                    continue;
                }
                let candidate = word_index * BITS_PER_WORD + starts.trailing_zeros() as usize;
                if candidate >= start_limit_end || candidate.saturating_add(page_count) > range_end {
                    return None;
                }
                return Some(candidate);
            }
            let starts = free_word_index::exact_run_starts_in_word(free_w, free_next, min_len)
                & (u64::MAX << start_bit);
            if starts == 0 {
                frame = (word_index + 1) * BITS_PER_WORD;
                continue;
            }
            let candidate = word_index * BITS_PER_WORD + starts.trailing_zeros() as usize;
            if candidate >= start_limit_end {
                return None;
            }
            let extra =
                self.free_run_len_from(candidate + min_len, range_end, page_count - min_len, work);
            if min_len + extra == page_count {
                return Some(candidate);
            }
            frame = candidate.saturating_add(min_len + extra).saturating_add(1);
        }
        None
    }

    fn find_contiguous_large_in_range(
        &self,
        mut frame: usize,
        start_limit_end: usize,
        range_end: usize,
        page_count: usize,
        scanned: &mut usize,
        work: &mut FrameScanWork,
    ) -> Option<usize> {
        let min_full_words = (page_count - (2 * BITS_PER_WORD - 2)).div_ceil(BITS_PER_WORD);
        let (af_order, threshold_words) = free_word_index::all_free_order_for(min_full_words);
        while frame < start_limit_end {
            let min_w_all = frame.div_ceil(BITS_PER_WORD);
            let Some(w_all) =
                self.free_words
                    .next_all_free_run(af_order, min_w_all, &mut work.index_words)
            else {
                return None;
            };
            let w_all_frame = w_all * BITS_PER_WORD;
            if w_all_frame >= range_end {
                return None;
            }
            let candidate = if w_all > 0 && w_all_frame > frame {
                work.bitmap_words += 1;
                let prev_used = self.geo.used.load_word(w_all - 1);
                let leading_free = prev_used.leading_zeros() as usize;
                (w_all_frame - leading_free).max(frame)
            } else {
                frame
            };
            if candidate >= start_limit_end {
                return None;
            }
            *scanned = scanned.saturating_add(candidate.saturating_sub(frame) + 1);
            let prefix = w_all_frame.saturating_sub(candidate);
            let known_full =
                (threshold_words * BITS_PER_WORD).min(range_end.saturating_sub(w_all_frame));
            let verified = prefix + known_full;
            if verified >= page_count {
                return Some(candidate);
            }
            let extra = self.free_run_len_from(
                w_all_frame + known_full,
                range_end,
                page_count - verified,
                work,
            );
            if verified + extra == page_count {
                return Some(candidate);
            }
            frame = candidate.saturating_add(verified + extra).saturating_add(1);
        }
        None
    }

    pub(super) fn next_free_frame_in_range(
        &self,
        frame: usize,
        end: usize,
        work: &mut FrameScanWork,
    ) -> Option<usize> {
        if frame >= end {
            return None;
        }
        let first_word = frame / BITS_PER_WORD;
        work.bitmap_words += 1;
        let available =
            !self.geo.used.load_word(first_word) & (u64::MAX << (frame % BITS_PER_WORD));
        let (word_index, available) = if available != 0 {
            (first_word, available)
        } else {
            let next = self
                .free_words
                .next_available(first_word + 1, &mut work.index_words)?;
            if next * BITS_PER_WORD >= end {
                return None;
            }
            work.bitmap_words += 1;
            let available = !self.geo.used.load_word(next);
            assert_ne!(available, 0, "free-word index names a full central word");
            (next, available)
        };
        let candidate = word_index * BITS_PER_WORD + available.trailing_zeros() as usize;
        (candidate < end).then_some(candidate)
    }

    fn free_run_len_from(
        &self,
        mut frame: usize,
        end: usize,
        limit: usize,
        work: &mut FrameScanWork,
    ) -> usize {
        let mut run_len = 0usize;
        while frame < end && run_len < limit {
            let word_index = frame / BITS_PER_WORD;
            let bit_index = frame % BITS_PER_WORD;
            let remaining_word_bits = BITS_PER_WORD - bit_index;
            let remaining_range_bits = end - frame;
            let remaining_limit_bits = limit - run_len;
            let max_bits = remaining_word_bits
                .min(remaining_range_bits)
                .min(remaining_limit_bits);
            work.bitmap_words += 1;
            let shifted = self.geo.used.load_word(word_index) >> bit_index;
            let free_bits = (!shifted).trailing_ones() as usize;
            let advance = free_bits.min(max_bits);
            run_len += advance;
            frame += advance;
            if advance < max_bits {
                break;
            }
        }
        run_len
    }

    pub(super) fn record_scan_milestone(
        &mut self,
        scanned_frames: usize,
        page_count: usize,
        kind: FrameScanKind,
        work: &FrameScanWork,
    ) {
        let long_distance = scanned_frames >= PHYS_ALLOC_SCAN_MILESTONE_FRAMES;
        if !long_distance
            && work.bitmap_words + work.index_words < PHYS_ALLOC_SCAN_MILESTONE_WORDS
        {
            return;
        }
        let profile = &mut self.scan_profiles[kind as usize - 1];
        profile.scans = profile.scans.saturating_add(1);
        profile.distance_sum = profile.distance_sum.saturating_add(scanned_frames as u64);
        profile.bitmap_words = profile.bitmap_words.saturating_add(work.bitmap_words as u64);
        profile.index_words = profile.index_words.saturating_add(work.index_words as u64);
        if scanned_frames >= profile.max_distance {
            profile.max_distance = scanned_frames;
            profile.sample_pages = page_count;
            profile.sample_free = self.free_frames;
            profile.sample_bitmap_words = work.bitmap_words;
            profile.sample_index_words = work.index_words;
        }
    }

    pub(super) fn free_frame_locked(&mut self, phys: PhysAddr) -> Result<(), FreeFrameError> {
        let local_phys = self
            .local_phys(phys)
            .ok_or(FreeFrameError::OutsideAllocatorRange)?;
        let frame_index = self.geo.validate_release(local_phys)?;
        if !cache_custody::claim_release(
            || self.geo.cached.test_and_set(frame_index),
            || self.is_used(frame_index),
            || self.geo.cached.clear(frame_index),
        ) {
            return Err(FreeFrameError::AlreadyFree);
        }
        self.return_to_central_locked(frame_index);
        Ok(())
    }

    /// Marks a used (allocated or cached) local frame free in this shard's
    /// central bitmap.
    pub(super) fn return_to_central_locked(&mut self, frame_index: usize) {
        let cached = self.geo.cached;
        cache_custody::return_claim(
            frame_index,
            |frame| {
                self.set_free(frame);
                self.account_word_release(frame, 1);
            },
            |frame| cached.clear(frame),
        );
    }

    /// Returns a batch of local frames to the central bitmap, updating the
    /// `FreeRunIndex` and huge-block empty check once per touched `u64` word
    /// while still clearing each `cached` bit immediately after its bitmap bit.
    pub(super) fn return_batch_to_central_locked(&mut self, frames: impl Iterator<Item = usize>) {
        let cached = self.geo.cached;
        let mut dirty: Option<(usize, u64, u64, usize)> = None;
        let flush = |this: &mut Self, d: &mut Option<(usize, u64, u64, usize)>| {
            if let Some((word, before, after, min_frame)) = d.take()
                && before != after
            {
                this.free_words
                    .on_used_word_changed(this.geo.used, word, before, after);
                if after == 0 {
                    this.rewind_huge_hint_if_empty(min_frame);
                }
            }
        };
        for frame_index in frames {
            let word_index = frame_index / BITS_PER_WORD;
            let bit = 1_u64 << (frame_index % BITS_PER_WORD);
            let flush_prev = dirty.is_some_and(|(w, _, _, _)| w != word_index);
            if flush_prev {
                flush(self, &mut dirty);
            }
            cache_custody::return_claim(
                frame_index,
                |frame| {
                    let (before, after, min_frame) = match dirty {
                        Some((_, before, cur, min_frame)) => (before, cur & !bit, min_frame.min(frame)),
                        None => {
                            let w = self.geo.used.load_word(word_index);
                            (w, w & !bit, frame)
                        }
                    };
                    self.geo.used.store_word(word_index, after);
                    dirty = Some((word_index, before, after, min_frame));
                    self.free_frames = self.free_frames.saturating_add(1);
                    self.next_hint = self.next_hint.min(frame);
                },
                |frame| cached.clear(frame),
            );
        }
        flush(self, &mut dirty);
    }

    fn rewind_huge_hint_if_empty(&mut self, first: usize) {
        const WORDS_PER_BLOCK: usize = ANON_HUGE_PAGE_COUNT / BITS_PER_WORD;
        let block = first / ANON_HUGE_PAGE_COUNT;
        let first_block = usize::from(self.frame_base == 0);
        if block >= first_block
            && block < self.huge_next_block
            && block < self.geo.frame_count / ANON_HUGE_PAGE_COUNT
            && self.geo.used.load_word(first / BITS_PER_WORD) == 0
        {
            let start = block * WORDS_PER_BLOCK;
            if (start..start + WORDS_PER_BLOCK).all(|w| self.geo.used.load_word(w) == 0) {
                self.huge_next_block = block;
            }
        }
    }

    /// All returned frames are in one bitmap word and hence one huge block.
    fn account_word_release(&mut self, first: usize, count: usize) {
        self.free_frames = self.free_frames.saturating_add(count);
        self.next_hint = self.next_hint.min(first);
        self.rewind_huge_hint_if_empty(first);
    }

    fn try_free_word_run(&mut self, frames: &[PhysAddr]) -> bool {
        if frames.len() < 2 || self.geo.cached.is_empty() {
            return false;
        }
        let Some(local_first_phys) = self.local_phys(frames[0]) else {
            return false;
        };
        let Ok(first) = self.geo.validate_release(local_first_phys) else {
            return false;
        };
        let end = first + frames.len();
        if end > self.geo.frame_count || !self.geo.contains_boot_usable_range(first, end) {
            return false;
        }
        if self.geo.bitmap_page_count != 0 {
            let bitmap = self.geo.bitmap_phys_start;
            let bitmap_end = bitmap + self.geo.bitmap_page_count as u64 * PAGE_SIZE;
            let run_start = local_first_phys.as_u64();
            let run_end = end as u64 * PAGE_SIZE;
            if run_start < bitmap_end && run_end > bitmap {
                return false;
            }
        }
        let word = first / BITS_PER_WORD;
        let mask = (u64::MAX >> (BITS_PER_WORD - frames.len())) << (first % BITS_PER_WORD);
        let cached = self.geo.cached;
        cache_custody::try_return_mask(cached.word(word), mask, || {
            let used = self.geo.used.load_word(word);
            if used & mask != mask {
                return false;
            }
            self.store_used_word(word, used, used & !mask);
            self.account_word_release(first, frames.len());
            true
        })
    }

    /// Refills a CPU cache one bitmap word at a time, storing global frame
    /// indexes into `out`.
    pub(super) fn take_frames_for_cache_locked(&mut self, out: &mut [usize]) -> usize {
        let mut filled = 0;
        while filled < out.len() {
            let Some((word_index, mut used, mut available)) =
                self.free_word_at_hint_locked(FrameScanKind::CacheRefill)
            else {
                break;
            };
            let mut batch = WordBatchedRefill {
                state: self,
                dirty: None,
            };
            while filled < out.len() && available != 0 {
                let bit = available.trailing_zeros() as usize;
                available &= available - 1;
                let Some((frame, after)) =
                    refill_transition::refill_frame(&mut batch, word_index, used, bit)
                else {
                    return filled;
                };
                used = after;
                out[filled] = batch.state.frame_base + frame;
                filled += 1;
            }
        }
        filled
    }

    pub(super) fn free_frames_locked(
        &mut self,
        frames: &[PhysAddr],
        failures: &mut [(PhysAddr, FreeFrameError)],
    ) -> usize {
        let mut failed = 0;
        const WORD_BYTES: u64 = BITS_PER_WORD as u64 * PAGE_SIZE;
        for run in frames.chunk_by(|a, b| {
            a.as_u64() + PAGE_SIZE == b.as_u64()
                && a.as_u64() / WORD_BYTES == b.as_u64() / WORD_BYTES
        }) {
            if self.try_free_word_run(run) {
                continue;
            }
            for &phys in run {
                if let Err(err) = self.free_frame_locked(phys) {
                    if let Some(slot) = failures.get_mut(failed) {
                        *slot = (phys, err);
                    }
                    failed += 1;
                }
            }
        }
        failed
    }
}

struct WordBatchedRefill<'a> {
    state: &'a mut PhysAllocatorState,
    dirty: Option<(usize, u64, u64)>,
}

impl refill_transition::RefillBackend for WordBatchedRefill<'_> {
    fn try_mark_cached(&mut self, frame: usize) -> bool {
        !self.state.geo.cached.test_and_set(frame)
    }

    fn mark_used(&mut self, word: usize, before: u64, after: u64) {
        self.state.geo.used.store_word(word, after);
        if before != after {
            match &mut self.dirty {
                Some((w, _, cur_after)) if *w == word => *cur_after = after,
                Some((w, old_before, old_after)) => {
                    self.state
                        .free_words
                        .on_used_word_changed(self.state.geo.used, *w, *old_before, *old_after);
                    self.dirty = Some((word, before, after));
                }
                None => self.dirty = Some((word, before, after)),
            }
        }
    }

    fn accounting(&mut self) -> (&mut usize, &mut usize) {
        (&mut self.state.free_frames, &mut self.state.next_hint)
    }
}

impl Drop for WordBatchedRefill<'_> {
    fn drop(&mut self) {
        if let Some((word, before, after)) = self.dirty.take() {
            self.state
                .free_words
                .on_used_word_changed(self.state.geo.used, word, before, after);
        }
    }
}

pub(super) fn frame_is_boot_usable(state: &PhysAllocatorState, frame_index: usize) -> bool {
    state.geo.is_boot_usable(frame_index)
}
