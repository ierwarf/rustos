//! Address-range map of a Windows process's private allocations and section
//! views (`NtAllocateVirtualMemory`, `NtMapViewOfSection`).
//!
//! - **Owner:** `Win32ProcessObjects::vmas`; mutated only through the process
//!   state lock, like the rest of the Win32 object tables.
//! - **Invariant:** runs never overlap. Inserting over an existing range carves
//!   it out first, and a partial commit, decommit or protect splits the run at
//!   the page boundary it touches. Adjacent runs of one allocation with equal
//!   state, protection and type are merged back, so `VirtualQuery` sees the same
//!   region extents Windows reports.
//! - **Cost:** lookups are `O(log n)` in the run count; the former unsorted
//!   list was scanned linearly on every VM syscall and could hold overlapping
//!   entries after a commit inside a reservation.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;

use super::process_state::Win32MappedView;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Win32VmaMap {
    runs: BTreeMap<u64, Win32MappedView>,
    /// In-flight VA claims held across lock drops while publishing a pager VMA.
    /// Excluded from `VirtualQuery`/`VirtualFree`, included in overlap checks.
    pending: Vec<(u64, u64)>,
}

fn end_of(run: &Win32MappedView) -> u64 {
    run.base.saturating_add(run.size)
}

fn mergeable(a: &Win32MappedView, b: &Win32MappedView) -> bool {
    a.allocation_base == b.allocation_base
        && a.allocation_protect == b.allocation_protect
        && a.state == b.state
        && a.protect == b.protect
        && a.mem_type == b.mem_type
}

impl Win32VmaMap {
    pub const fn new() -> Self {
        Self { runs: BTreeMap::new(), pending: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// Runs in ascending address order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Win32MappedView> {
        self.runs.values()
    }

    /// The run that contains `addr`.
    pub fn containing(&self, addr: u64) -> Option<&Win32MappedView> {
        self.runs
            .range(..=addr)
            .next_back()
            .map(|(_, run)| run)
            .filter(|run| addr < end_of(run))
    }

    /// The lowest recorded run or pending reservation intersecting `[start, end)`.
    pub fn first_overlap(&self, start: u64, end: u64) -> Option<Range<u64>> {
        let mut best = self
            .runs
            .range(..start)
            .next_back()
            .map(|(_, run)| run)
            .filter(|run| end_of(run) > start)
            .map(|run| run.base..end_of(run))
            .or_else(|| {
                self.runs
                    .range(start..end)
                    .next()
                    .map(|(_, run)| run.base..end_of(run))
            });
        for &(p_start, p_end) in &self.pending {
            if p_start < end && p_end > start {
                best = match best {
                    Some(cur) if cur.start <= p_start => Some(cur),
                    _ => Some(p_start..p_end),
                };
            }
        }
        best
    }

    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.first_overlap(start, end).is_some()
    }

    /// Reserves `[start, end)` against concurrent VA pickers while the process
    /// state lock is dropped to publish a pager VMA.
    pub fn try_reserve_pending(&mut self, start: u64, end: u64) -> bool {
        if start >= end || self.overlaps(start, end) {
            return false;
        }
        self.pending.push((start, end));
        true
    }

    /// Releases an exact pending reservation created by `try_reserve_pending`.
    pub fn release_pending(&mut self, start: u64, end: u64) {
        if let Some(pos) = self.pending.iter().position(|&r| r == (start, end)) {
            self.pending.swap_remove(pos);
        }
    }

    /// Makes `at` a run boundary when it falls strictly inside a run.
    fn split_at(&mut self, at: u64) {
        let Some((&base, run)) = self.runs.range(..at).next_back() else {
            return;
        };
        let end = end_of(run);
        if end <= at {
            return;
        }
        let mut tail = run.clone();
        tail.base = at;
        tail.size = end - at;
        if let Some(head) = self.runs.get_mut(&base) {
            head.size = at - base;
        }
        self.runs.insert(at, tail);
    }

    /// Merges equal neighbours in and around `[lo, hi]`.
    fn coalesce(&mut self, lo: u64, hi: u64) {
        let from = self.runs.range(..lo).next_back().map_or(lo, |(base, _)| *base);
        let keys: Vec<u64> = self.runs.range(from..=hi).map(|(base, _)| *base).collect();
        let mut prev: Option<u64> = None;
        for key in keys {
            let Some(cur) = self.runs.get(&key).cloned() else {
                continue;
            };
            if let Some(prev_key) = prev {
                let can_merge = self
                    .runs
                    .get(&prev_key)
                    .is_some_and(|p| end_of(p) == cur.base && mergeable(p, &cur));
                if can_merge {
                    if let Some(p) = self.runs.get_mut(&prev_key) {
                        p.size += cur.size;
                    }
                    self.runs.remove(&key);
                    continue;
                }
            }
            prev = Some(key);
        }
    }

    /// Records `view`, replacing whatever the range held before.
    pub fn insert(&mut self, view: Win32MappedView) {
        if view.size == 0 {
            return;
        }
        let (start, end) = (view.base, end_of(&view));
        self.split_at(start);
        self.split_at(end);
        let covered: Vec<u64> = self.runs.range(start..end).map(|(base, _)| *base).collect();
        for key in covered {
            self.runs.remove(&key);
        }
        self.runs.insert(start, view);
        self.coalesce(start, end);
    }

    /// Forgets `[start, end)`, splitting runs that straddle either edge.
    pub fn remove_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        let covered: Vec<u64> = self.runs.range(start..end).map(|(base, _)| *base).collect();
        for key in covered {
            self.runs.remove(&key);
        }
    }

    /// Applies `update` to the recorded part of `[start, end)`, splitting runs
    /// at both edges first. Gaps are left untouched.
    pub fn update_range(&mut self, start: u64, end: u64, mut update: impl FnMut(&mut Win32MappedView)) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        for (_, run) in self.runs.range_mut(start..end) {
            update(run);
        }
        self.coalesce(start, end);
    }

    /// Removes every run of the allocation that starts at `allocation_base`
    /// and returns them in address order.
    pub fn remove_allocation(&mut self, allocation_base: u64) -> Vec<Win32MappedView> {
        let keys: Vec<u64> = self
            .runs
            .iter()
            .filter(|(_, run)| run.allocation_base == allocation_base)
            .map(|(base, _)| *base)
            .collect();
        keys.into_iter().filter_map(|key| self.runs.remove(&key)).collect()
    }

    /// The allocation base when `[start, end)` lies entirely inside the runs of
    /// one allocation, with no unrecorded gap.
    pub fn allocation_covering(&self, start: u64, end: u64) -> Option<u64> {
        let first = self.containing(start)?;
        let allocation = first.allocation_base;
        let mut cursor = start;
        for run in self.runs.range(first.base..end).map(|(_, run)| run) {
            if run.allocation_base != allocation || run.base > cursor {
                return None;
            }
            cursor = cursor.max(end_of(run));
        }
        (cursor >= end).then_some(allocation)
    }

    /// Whether an allocation starts at exactly `allocation_base`.
    pub fn has_allocation(&self, allocation_base: u64) -> bool {
        self.runs.values().any(|run| run.allocation_base == allocation_base)
    }

    /// Highest end address of the allocation's runs.
    pub fn allocation_end(&self, allocation_base: u64) -> Option<u64> {
        self.runs
            .values()
            .filter(|run| run.allocation_base == allocation_base)
            .map(end_of)
            .max()
    }

    /// Lowest recorded run starting at or after `addr`.
    pub fn next_run_after(&self, addr: u64) -> Option<&Win32MappedView> {
        self.runs.range(addr..).next().map(|(_, run)| run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 0x1000;
    const RESERVE: u32 = 0x2000;
    const COMMIT: u32 = 0x1000;
    const PRIVATE: u32 = 0x20000;

    fn view(base: u64, pages: u64, alloc: u64, state: u32, protect: u32) -> Win32MappedView {
        Win32MappedView {
            base,
            size: pages * PAGE,
            allocation_base: alloc,
            allocation_protect: protect,
            state,
            protect,
            mem_type: PRIVATE,
        }
    }

    fn runs(map: &Win32VmaMap) -> Vec<(u64, u64, u32)> {
        map.iter().map(|run| (run.base, run.size, run.state)).collect()
    }

    #[test]
    fn commit_inside_a_reservation_splits_it_without_overlap() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x10_0000, 16, 0x10_0000, RESERVE, 4));
        map.insert(view(0x10_4000, 4, 0x10_0000, COMMIT, 4));
        assert_eq!(
            runs(&map),
            [
                (0x10_0000, 4 * PAGE, RESERVE),
                (0x10_4000, 4 * PAGE, COMMIT),
                (0x10_8000, 8 * PAGE, RESERVE),
            ]
        );
        assert_eq!(map.containing(0x10_5000).map(|run| run.state), Some(COMMIT));
        assert_eq!(map.containing(0x10_9000).map(|run| run.state), Some(RESERVE));
    }

    #[test]
    fn partial_decommit_relabels_only_its_pages_and_merges_back() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x20_0000, 8, 0x20_0000, COMMIT, 4));
        map.update_range(0x20_2000, 0x20_4000, |run| run.state = RESERVE);
        assert_eq!(
            runs(&map),
            [
                (0x20_0000, 2 * PAGE, COMMIT),
                (0x20_2000, 2 * PAGE, RESERVE),
                (0x20_4000, 4 * PAGE, COMMIT),
            ]
        );
        map.update_range(0x20_2000, 0x20_4000, |run| run.state = COMMIT);
        assert_eq!(runs(&map), [(0x20_0000, 8 * PAGE, COMMIT)]);
    }

    #[test]
    fn protect_splits_at_page_boundaries() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x30_0000, 4, 0x30_0000, COMMIT, 4));
        map.update_range(0x30_1000, 0x30_2000, |run| run.protect = 2);
        let protects: Vec<u32> = map.iter().map(|run| run.protect).collect();
        assert_eq!(protects, [4, 2, 4]);
    }

    #[test]
    fn release_removes_every_run_of_the_allocation_only() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x40_0000, 8, 0x40_0000, RESERVE, 4));
        map.insert(view(0x40_2000, 2, 0x40_0000, COMMIT, 4));
        map.insert(view(0x50_0000, 2, 0x50_0000, COMMIT, 4));
        assert_eq!(map.allocation_end(0x40_0000), Some(0x40_8000));
        let removed = map.remove_allocation(0x40_0000);
        assert_eq!(removed.len(), 3);
        assert!(!map.has_allocation(0x40_0000));
        assert_eq!(runs(&map), [(0x50_0000, 2 * PAGE, COMMIT)]);
    }

    #[test]
    fn allocation_covering_spans_adjacent_runs_but_not_gaps() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x80_0000, 8, 0x80_0000, RESERVE, 4));
        map.insert(view(0x80_0000, 2, 0x80_0000, COMMIT, 4));
        map.insert(view(0x90_0000, 2, 0x90_0000, COMMIT, 4));
        assert_eq!(map.allocation_covering(0x80_1000, 0x80_5000), Some(0x80_0000));
        assert_eq!(map.allocation_covering(0x80_6000, 0x80_9000), None);
        assert_eq!(map.allocation_covering(0x7f_f000, 0x80_1000), None);
        assert_eq!(map.allocation_covering(0x80_0000, 0x90_1000), None);
    }

    #[test]
    fn overlap_queries_see_runs_that_straddle_the_range() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x60_0000, 4, 0x60_0000, COMMIT, 4));
        assert_eq!(map.first_overlap(0x5f_f000, 0x60_1000), Some(0x60_0000..0x60_4000));
        assert_eq!(map.first_overlap(0x60_2000, 0x60_3000), Some(0x60_0000..0x60_4000));
        assert!(!map.overlaps(0x60_4000, 0x60_5000));
        assert!(!map.overlaps(0x5f_0000, 0x60_0000));
    }

    #[test]
    fn remove_range_splits_straddling_runs() {
        let mut map = Win32VmaMap::new();
        map.insert(view(0x70_0000, 8, 0x70_0000, COMMIT, 4));
        map.remove_range(0x70_2000, 0x70_4000);
        assert_eq!(
            runs(&map),
            [(0x70_0000, 2 * PAGE, COMMIT), (0x70_4000, 4 * PAGE, COMMIT)]
        );
    }

    #[test]
    fn pending_reservations_block_overlap_queries_without_exposing_runs() {
        let mut map = Win32VmaMap::new();
        assert!(map.try_reserve_pending(0x90_0000, 0x90_4000));
        assert!(!map.try_reserve_pending(0x90_2000, 0x90_6000));
        assert_eq!(map.first_overlap(0x8f_f000, 0x90_1000), Some(0x90_0000..0x90_4000));
        assert!(map.containing(0x90_0000).is_none());
        assert!(!map.has_allocation(0x90_0000));
        map.release_pending(0x90_0000, 0x90_4000);
        assert!(!map.overlaps(0x90_0000, 0x90_4000));
    }
}
