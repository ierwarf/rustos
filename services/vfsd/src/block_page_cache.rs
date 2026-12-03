//! Bounded clean block pages. The device owner serializes accesses and checks
//! the exact live provider epoch before serving any cache hit.

use alloc::vec::Vec;

const PAGE_BYTES: usize = 64 * 1024;
const PAGE_SLOTS: usize = 512; // 32 MiB per cached (writable) device.

struct Page {
    index: u64,
    valid: u128,
}

pub struct BlockPageCache {
    blocks_per_page: u64,
    block_bytes: usize,
    pages: Vec<Page>,
    data: Vec<u8>,
}

impl BlockPageCache {
    pub fn new(block_bytes: usize) -> Option<Self> {
        if !(512..=4096).contains(&block_bytes) || !block_bytes.is_power_of_two() {
            return None;
        }
        let mut pages = Vec::new();
        pages.try_reserve_exact(PAGE_SLOTS).ok()?;
        pages.resize_with(PAGE_SLOTS, || Page { index: 0, valid: 0 });
        // Fault in the bounded pool once at writable mount admission rather
        // than charging thousands of first touches to foreground cold reads.
        let mut data = Vec::new();
        data.try_reserve_exact(PAGE_SLOTS * PAGE_BYTES).ok()?;
        data.resize(PAGE_SLOTS * PAGE_BYTES, 0);
        for byte in data.iter_mut().step_by(4096) {
            // SAFETY: an exclusive live byte in the initialized pool.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        Some(Self { blocks_per_page: (PAGE_BYTES / block_bytes) as u64, block_bytes, pages, data })
    }

    fn spans(&self, lba: u64, bytes: usize) -> impl Iterator<Item = Span> + use<> {
        let blocks_per_page = self.blocks_per_page;
        let block_bytes = self.block_bytes;
        debug_assert!(bytes.is_multiple_of(block_bytes));
        let mut done = 0;
        core::iter::from_fn(move || {
            if done == bytes { return None; }
            let block = lba + (done / block_bytes) as u64;
            let index = block / blocks_per_page;
            let start = block % blocks_per_page;
            let blocks = ((bytes - done) / block_bytes).min((blocks_per_page - start) as usize);
            let len = blocks * block_bytes;
            let span = Span {
                index,
                slot: (index % PAGE_SLOTS as u64) as usize,
                valid: (u128::MAX >> (128 - blocks)) << start,
                page_start: start as usize * block_bytes,
                read_start: done,
                len,
            };
            done += len;
            Some(span)
        })
    }

    fn valid_extent(&self, lba: u64, bytes: usize) -> bool {
        bytes.is_multiple_of(self.block_bytes)
            && lba.checked_add((bytes / self.block_bytes) as u64).is_some()
    }

    pub fn covers(&self, lba: u64, bytes: usize) -> bool {
        bytes != 0 && self.valid_extent(lba, bytes) && self.spans(lba, bytes).all(|span| {
            let page = &self.pages[span.slot];
            page.index == span.index && page.valid & span.valid == span.valid
        })
    }

    pub fn read(&self, lba: u64, output: &mut [u8]) {
        debug_assert!(self.covers(lba, output.len()), "cannot serve an uncovered cache page");
        for span in self.spans(lba, output.len()) {
            let start = span.slot * PAGE_BYTES + span.page_start;
            output[span.read_start..span.read_start + span.len]
                .copy_from_slice(&self.data[start..start + span.len]);
        }
    }

    /// Only retain bytes from a complete successful read.
    pub fn insert(&mut self, lba: u64, data: &[u8]) {
        if !self.valid_extent(lba, data.len()) { return; }
        for span in self.spans(lba, data.len()) {
            let page = &mut self.pages[span.slot];
            if page.index != span.index {
                page.index = span.index;
                page.valid = 0;
            }
            let start = span.slot * PAGE_BYTES + span.page_start;
            self.data[start..start + span.len]
                .copy_from_slice(&data[span.read_start..span.read_start + span.len]);
            page.valid |= span.valid;
        }
    }

    /// Invalidate before submitting a write; an uncertain write cannot leave a
    /// stale page current. Adjacent clean sectors stay cached.
    pub fn invalidate(&mut self, lba: u64, bytes: usize) {
        if !self.valid_extent(lba, bytes) { return; }
        for span in self.spans(lba, bytes) {
            let page = &mut self.pages[span.slot];
            if page.index == span.index { page.valid &= !span.valid; }
        }
    }

    pub fn clear(&mut self) {
        for slot in &mut self.pages { slot.valid = 0; }
    }
}

struct Span {
    index: u64,
    slot: usize,
    valid: u128,
    page_start: usize,
    read_start: usize,
    len: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_page_hits_require_all_sectors_and_writes_revoke_only_overlaps() {
        for block in [512, 1024, 2048, 4096] {
            let mut cache = BlockPageCache::new(block).unwrap();
            let lba = (PAGE_BYTES / block - 1) as u64;
            let a = alloc::vec![1; block];
            let b = alloc::vec![2; block];
            cache.insert(lba, &a);
            assert!(!cache.covers(lba, 2 * block));
            cache.insert(lba + 1, &b);
            assert!(cache.covers(lba, 2 * block));
            let mut out = alloc::vec![0; 2 * block];
            cache.read(lba, &mut out);
            assert_eq!(&out[..block], &a);
            assert_eq!(&out[block..], &b);
            cache.invalidate(lba + 1, block);
            assert!(!cache.covers(lba, 2 * block));
            assert!(cache.covers(lba, block));
        }
    }

    #[test]
    fn slot_reuse_and_epoch_reset_cannot_expose_old_valid_sectors() {
        let mut cache = BlockPageCache::new(512).unwrap();
        cache.insert(0, &[3; 1024]);
        let other = (PAGE_SLOTS * PAGE_BYTES / 512) as u64;
        cache.insert(other, &[5; 512]);
        assert!(!cache.covers(0, 512));
        assert!(!cache.covers(other, 1024));
        assert!(cache.covers(other, 512));
        cache.clear();
        assert!(!cache.covers(other, 512));
    }
}
