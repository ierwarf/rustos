//! Bounded filesystem writeback cache. A tree entry covers a 4 KiB window;
//! validity remains per logical sector so sparse writes never flush clean data.
use alloc::{boxed::Box, collections::BTreeMap};
use core::{mem::MaybeUninit, ops::Range};

const WINDOW_BYTES: usize = 4096;

struct DirtyWindow {
    bytes: Box<[MaybeUninit<u8>]>,
    valid: u8,
    slot_gen: [u64; 8],
}

pub(super) struct DirtyCache {
    windows: BTreeMap<u64, DirtyWindow>,
    block_size: usize,
    blocks_per_window: usize,
    next_gen: u64,
}

impl DirtyCache {
    pub(super) fn new(block_size: usize) -> Self {
        debug_assert!(block_size >= 512 && block_size <= WINDOW_BYTES);
        Self {
            windows: BTreeMap::new(),
            block_size,
            blocks_per_window: WINDOW_BYTES / block_size,
            next_gen: 0,
        }
    }

    #[inline]
    fn bump_gen(&mut self) -> u64 {
        self.next_gen = self.next_gen.saturating_add(1);
        self.next_gen
    }

    #[inline]
    pub(super) fn current_gen(&self) -> u64 {
        self.next_gen
    }

    fn window_slot(&self, lba: u64) -> (u64, usize) {
        let blocks = self.blocks_per_window as u64;
        let slot = lba % blocks;
        (lba - slot, slot as usize)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    pub(super) fn resident_bytes(&self) -> usize {
        self.windows.len() * WINDOW_BYTES
    }

    pub(super) fn clear(&mut self) {
        self.windows.clear();
    }

    pub(super) fn blocks_to_boundary(&self, lba: u64) -> usize {
        self.blocks_per_window - self.window_slot(lba).1
    }

    /// Store one or more full blocks inside the same window. Copy first,
    /// then make the copied blocks observable to reads and flushes.
    pub(super) fn store(&mut self, lba: u64, bytes: &[u8]) {
        let write_gen = self.bump_gen();
        let (base, slot) = self.window_slot(lba);
        debug_assert!(!bytes.is_empty() && bytes.len().is_multiple_of(self.block_size));
        let blocks = bytes.len() / self.block_size;
        let dst = slot * self.block_size;
        let window = self.windows.entry(base).or_insert_with(|| DirtyWindow {
            bytes: Box::new_uninit_slice(WINDOW_BYTES),
            valid: 0,
            slot_gen: [0; 8],
        });
        window.bytes[dst..dst + bytes.len()].write_copy_of_slice(bytes);
        window.slot_gen[slot..slot + blocks].fill(write_gen);
        window.valid |= slot_mask(slot, slot + blocks);
    }

    pub(super) fn get(&self, lba: u64) -> Option<&[u8]> {
        let (base, slot) = self.window_slot(lba);
        let window = self.windows.get(&base)?;
        if window.valid & (1 << slot) == 0 {
            return None;
        }
        let start = slot * self.block_size;
        // SAFETY: A valid slot was fully initialized before setting its bit.
        Some(unsafe { window.bytes[start..start + self.block_size].assume_init_ref() })
    }

    pub(super) fn get_mut(&mut self, lba: u64) -> Option<&mut [u8]> {
        let (base, slot) = self.window_slot(lba);
        {
            let window = self.windows.get(&base)?;
            if window.valid & (1 << slot) == 0 {
                return None;
            }
        }
        let write_gen = self.bump_gen();
        let window = self.windows.get_mut(&base)?;
        window.slot_gen[slot] = write_gen;
        let start = slot * self.block_size;
        // SAFETY: The slot is initialized, and `window` is exclusively borrowed.
        Some(unsafe { window.bytes[start..start + self.block_size].assume_init_mut() })
    }

    /// Dirty runs in ascending LBA order, clipped to the range and to each
    /// window. Adjacent runs from different windows may be merged by flush.
    pub(super) fn runs(&self, range: Range<u64>) -> impl Iterator<Item = (u64, &[u8])> {
        let start = range.start;
        let end = range.end.max(start);
        let first = self.window_slot(start).0;
        self.windows.range(first..end).flat_map(move |(&base, window)| {
            let lo = start.saturating_sub(base) as usize;
            let hi = (end - base).min(self.blocks_per_window as u64) as usize;
            let mut valid = window.valid & slot_mask(lo, hi);
            core::iter::from_fn(move || {
                if valid == 0 {
                    return None;
                }
                let slot = valid.trailing_zeros() as usize;
                let blocks = (valid >> slot).trailing_ones() as usize;
                valid &= !slot_mask(slot, slot + blocks);
                let start = slot * self.block_size;
                let end = start + blocks * self.block_size;
                // SAFETY: The run covers exclusively initialized slots, proven
                // by the contiguous set bits in `window.valid`.
                let bytes = unsafe { window.bytes[start..end].assume_init_ref() };
                Some((base + slot as u64, bytes))
            })
        })
    }

    pub(super) fn first_in(&self, range: Range<u64>) -> Option<u64> {
        self.runs(range).next().map(|(lba, _)| lba)
    }

    pub(super) fn discard(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let mut cursor = self.window_slot(range.start).0;
        while cursor < range.end
            && let Some((&base, _)) = self.windows.range(cursor..range.end).next()
        {
            let lo = range.start.saturating_sub(base) as usize;
            let hi = (range.end - base).min(self.blocks_per_window as u64) as usize;
            let Some(window) = self.windows.get_mut(&base) else {
                break;
            };
            window.valid &= !slot_mask(lo, hi);
            if window.valid == 0 {
                self.windows.remove(&base);
            }
            match base.checked_add(self.blocks_per_window as u64) {
                Some(next) => cursor = next,
                None => break,
            }
        }
    }

    /// Retire only blocks in `[start_lba, start_lba + blocks)` whose write
    /// generation is at most `max_gen`, preserving any concurrent overwrite
    /// that landed after the in-flight flush snapshot was taken.
    pub(super) fn retire_range_if_gen_le(&mut self, start_lba: u64, blocks: usize, max_gen: u64) {
        if blocks == 0 {
            return;
        }
        let end_lba = start_lba.saturating_add(blocks as u64);
        let mut cursor = self.window_slot(start_lba).0;
        while cursor < end_lba
            && let Some((&base, _)) = self.windows.range(cursor..end_lba).next()
        {
            let lo = start_lba.saturating_sub(base) as usize;
            let hi = (end_lba - base).min(self.blocks_per_window as u64) as usize;
            let Some(window) = self.windows.get_mut(&base) else {
                break;
            };
            for slot in lo..hi {
                let bit = 1_u8 << slot;
                if window.valid & bit != 0 && window.slot_gen[slot] <= max_gen {
                    window.valid &= !bit;
                }
            }
            if window.valid == 0 {
                self.windows.remove(&base);
            }
            match base.checked_add(self.blocks_per_window as u64) {
                Some(next) => cursor = next,
                None => break,
            }
        }
    }

    /// Retire only the device-confirmed prefix, even when its final run ends
    /// in the middle of a window or the next run failed ambiguously.
    pub(super) fn discard_prefix(&mut self, mut blocks: usize) {
        while blocks != 0 {
            let Some(mut first) = self.windows.first_entry() else {
                break;
            };
            let valid = &mut first.get_mut().valid;
            let count = valid.count_ones() as usize;
            if count <= blocks {
                blocks -= count;
                first.remove();
            } else {
                for _ in 0..blocks {
                    *valid &= *valid - 1;
                }
                break;
            }
        }
    }
}

fn slot_mask(lo: usize, hi: usize) -> u8 {
    debug_assert!(lo <= hi && hi <= 8);
    (((1_u16 << hi) - 1) ^ ((1_u16 << lo) - 1)) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn sparse_windows_overlay_and_retire_exact_prefix() {
        let mut cache = DirtyCache::new(512);
        cache.store(6, &[1; 1024]);
        cache.store(8, &[2; 1024]);
        cache.store(13, &[3; 512]);
        assert_eq!(cache.resident_bytes(), 8192);
        assert_eq!(cache.get(10), None);
        cache.get_mut(9).unwrap()[3] = 7;
        assert_eq!(cache.get(9).unwrap()[3], 7);
        assert_eq!(cache.runs(7..13).map(|(l, b)| (l, b.len())).collect::<Vec<_>>(),
            [(7, 512), (8, 1024)]);
        cache.discard_prefix(3);
        assert_eq!(cache.resident_bytes(), 4096);
        assert_eq!(cache.first_in(0..u64::MAX), Some(9));
        cache.discard(9..13);
        assert_eq!(cache.first_in(0..u64::MAX), Some(13));
        cache.discard_prefix(1);
        assert!(cache.is_empty());
    }

    #[test]
    fn retire_range_if_gen_le_preserves_concurrent_full_and_partial_overwrites() {
        let mut cache = DirtyCache::new(512);
        cache.store(0, &[1; 512]);
        cache.store(1, &[2; 512]);
        cache.store(2, &[3; 512]);
        cache.store(8, &[4; 512]);
        let snapshot_gen = cache.current_gen();

        // Simulate concurrent overwrites after the snapshot: one full-block
        // store and one partial in-place mutation in the same 4 KiB window.
        cache.store(1, &[9; 512]);
        cache.get_mut(2).unwrap()[17] = 0x77;

        cache.retire_range_if_gen_le(0, 3, snapshot_gen);
        cache.retire_range_if_gen_le(8, 1, snapshot_gen);

        assert_eq!(cache.get(0), None, "unchanged block 0 should retire");
        assert_eq!(cache.get(8), None, "unchanged block 8 should retire");
        assert_eq!(cache.get(1).unwrap()[0], 9, "overwritten block 1 must stay dirty");
        assert_eq!(cache.get(2).unwrap()[17], 0x77, "mutated block 2 must stay dirty");
        assert_eq!(cache.get(2).unwrap()[0], 3, "other bytes of block 2 preserved");

        let next_gen = cache.current_gen();
        cache.retire_range_if_gen_le(1, 2, next_gen);
        assert!(cache.is_empty());
    }

    #[test]
    fn discard_handles_partial_window_tail_and_max_lba_without_overflow() {
        let mut cache = DirtyCache::new(512);
        let top_base = u64::MAX - 7;
        cache.store(8, &[1; 1024]);
        cache.store(top_base, &[2; 512]);
        cache.store(top_base + 1, &[3; 512]);

        // Unaligned end inside window [8, 16) advances cursor past range.end
        // without panicking in BTreeMap::range.
        cache.discard(8..9);
        assert_eq!(cache.get(8), None);
        assert_eq!(cache.get(9).unwrap()[0], 1);

        // Near u64::MAX, base.checked_add(blocks_per_window) breaks cleanly
        // instead of wrapping around or panicking.
        cache.discard(top_base..u64::MAX);
        assert_eq!(cache.get(top_base), None);
        assert_eq!(cache.get(top_base + 1), None);

        // With 4096-byte logical blocks (blocks_per_window == 1), discard near
        // u64::MAX must also avoid overflow.
        let mut cache_4k = DirtyCache::new(4096);
        let last_lba = u64::MAX - 1;
        cache_4k.store(last_lba, &[7; 4096]);
        cache_4k.discard(last_lba..u64::MAX);
        assert!(cache_4k.is_empty());
    }
}
