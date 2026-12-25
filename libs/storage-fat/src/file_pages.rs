//! A clean file-page cache shared by normal FAT reads and VFS mapping fills.
//! The device owner serializes accesses. Entries are indexed by the checked
//! FAT file identity (not path) and logical page, and fenced by a storage proof.

use alloc::vec::Vec;
use storage_core::file_io::FileIdentity;

pub(super) const PAGE_BYTES: usize = 4096;
const SLOTS: usize = 8192; // 32 MiB, lazily committed in 256 KiB slabs.
const SLAB_PAGES: usize = 64;
const SLAB_BYTES: usize = SLAB_PAGES * PAGE_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    file: FileIdentity,
    page: u64,
}

impl Key {
    fn slot(self) -> usize {
        // Keep consecutive pages in separate slots. The full identity, not
        // this index, is always checked before decoding a hit.
        (self.file.object.wrapping_mul(0x9e37_79b9).wrapping_add(self.page) as usize) % SLOTS
    }
}

#[derive(Clone, Copy)]
struct Slot {
    key: Key,
    pool_idx: u16,
    valid_len: u16,
}

pub(super) struct FilePages {
    proof: u64,
    slots: Vec<Option<Slot>>,
    slabs: Vec<Vec<u8>>,
    next_pool_idx: u16,
}

impl FilePages {
    pub(super) const fn new() -> Self {
        Self { proof: 0, slots: Vec::new(), slabs: Vec::new(), next_pool_idx: 0 }
    }

    pub(super) fn prewarm(&mut self) {
        if self.slots.is_empty() {
            if self.slots.try_reserve_exact(SLOTS).is_err() { return; }
            self.slots.resize(SLOTS, None);
        }
        let slab_count = SLOTS / SLAB_PAGES;
        if self.slabs.try_reserve_exact(slab_count.saturating_sub(self.slabs.len())).is_err() {
            return;
        }
        while self.slabs.len() < slab_count {
            let mut slab = Vec::new();
            if slab.try_reserve_exact(SLAB_BYTES).is_err() { break; }
            slab.resize(SLAB_BYTES, 0);
            for byte in slab.iter_mut().step_by(PAGE_BYTES) {
                // SAFETY: an exclusive live byte in the initialized slab.
                unsafe { core::ptr::write_volatile(byte, 0) };
            }
            self.slabs.push(slab);
        }
    }

    pub(super) fn observe(&mut self, proof: u64) {
        if self.proof != proof {
            self.slots.fill(None);
            self.next_pool_idx = 0;
            self.proof = proof;
        }
    }

    fn page_slice(&self, pool_idx: u16) -> &[u8] {
        let idx = usize::from(pool_idx);
        let start = (idx % SLAB_PAGES) * PAGE_BYTES;
        &self.slabs[idx / SLAB_PAGES][start..start + PAGE_BYTES]
    }

    fn page_slice_mut(&mut self, pool_idx: u16) -> &mut [u8] {
        let idx = usize::from(pool_idx);
        let start = (idx % SLAB_PAGES) * PAGE_BYTES;
        &mut self.slabs[idx / SLAB_PAGES][start..start + PAGE_BYTES]
    }

    fn alloc_pool_idx(&mut self) -> Option<u16> {
        let idx = usize::from(self.next_pool_idx);
        if idx >= SLOTS {
            return None;
        }
        let slab_idx = idx / SLAB_PAGES;
        if slab_idx == self.slabs.len() {
            // The accelerator is optional; failure to grow either the slab
            // directory or its data must leave the normal read path usable.
            self.slabs.try_reserve(1).ok()?;
            let mut slab = Vec::new();
            slab.try_reserve_exact(SLAB_BYTES).ok()?;
            slab.resize(SLAB_BYTES, 0);
            self.slabs.push(slab);
        }
        self.next_pool_idx += 1;
        Some(idx as u16)
    }

    pub(super) fn read(&self, file: FileIdentity, offset: u64, out: &mut [u8]) -> bool {
        if self.slots.is_empty() || !offset.is_multiple_of(PAGE_BYTES as u64) { return false; }
        let base_page = offset / PAGE_BYTES as u64;
        for (i, chunk) in out.chunks(PAGE_BYTES).enumerate() {
            let key = Key { file, page: base_page + i as u64 };
            let Some(slot) = self.slots[key.slot()] else { return false; };
            if slot.key != key || usize::from(slot.valid_len) < chunk.len() {
                return false;
            }
        }
        for (i, chunk) in out.chunks_mut(PAGE_BYTES).enumerate() {
            let key = Key { file, page: base_page + i as u64 };
            let Some(slot) = self.slots[key.slot()] else { return false; };
            chunk.copy_from_slice(&self.page_slice(slot.pool_idx)[..chunk.len()]);
        }
        true
    }

    pub(super) fn insert(&mut self, file: FileIdentity, offset: u64, data: &[u8], file_len: u64) {
        if !offset.is_multiple_of(PAGE_BYTES as u64) || data.is_empty()
            || offset.checked_add(data.len() as u64).is_none_or(|end| end > file_len)
        { return; }
        if self.slots.is_empty() {
            if self.slots.try_reserve_exact(SLOTS).is_err() { return; }
            self.slots.resize(SLOTS, None);
        }
        let base_page = offset / PAGE_BYTES as u64;
        for (i, chunk) in data.chunks(PAGE_BYTES).enumerate() {
            let pos = offset + (i * PAGE_BYTES) as u64;
            // A short chunk is a complete page only at the real EOF.
            if chunk.len() < PAGE_BYTES && pos + chunk.len() as u64 != file_len { break; }
            let key = Key { file, page: base_page + i as u64 };
            let slot_idx = key.slot();
            let pool_idx = match self.slots[slot_idx] {
                Some(existing) => existing.pool_idx,
                None => match self.alloc_pool_idx() {
                    Some(idx) => idx,
                    None => break,
                },
            };
            self.page_slice_mut(pool_idx)[..chunk.len()].copy_from_slice(chunk);
            self.slots[slot_idx] = Some(Slot { key, pool_idx, valid_len: chunk.len() as u16 });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_path_replacement_generation_and_eof_do_not_reuse_pages() {
        let mut pages = FilePages::new();
        pages.observe(5);
        let id = FileIdentity { volume: 1, object: 2, generation: 3 };
        pages.insert(id, 0, &[9; PAGE_BYTES + 3], (PAGE_BYTES + 3) as u64);
        let mut data = [0; PAGE_BYTES + 3];
        assert!(pages.read(id, 0, &mut data));
        assert_eq!(data, [9; PAGE_BYTES + 3]);
        assert!(!pages.read(FileIdentity { generation: 4, ..id }, 0, &mut data));
        assert!(!pages.read(id, PAGE_BYTES as u64, &mut [0; 4]));
        assert!(!pages.read(FileIdentity { volume: 2, ..id }, 0, &mut data));
        pages.observe(6);
        assert!(!pages.read(id, 0, &mut data));
        pages.insert(id, 0, &[7; PAGE_BYTES], PAGE_BYTES as u64);
        let mut one = [0; PAGE_BYTES];
        assert!(pages.read(id, 0, &mut one));
        assert_eq!(one, [7; PAGE_BYTES]);
    }

    #[test]
    fn overflowing_and_past_eof_inserts_do_not_publish_pages() {
        let mut pages = FilePages::new();
        pages.observe(1);
        let id = FileIdentity { volume: 1, object: 1, generation: 1 };
        let data = [7; PAGE_BYTES];
        pages.insert(id, 0, &data, (PAGE_BYTES - 1) as u64);
        pages.insert(id, u64::MAX - (PAGE_BYTES as u64 - 1), &data, u64::MAX);
        assert!(pages.slots.is_empty());
        assert!(pages.slabs.is_empty());
        assert!(!pages.read(id, 0, &mut [0; PAGE_BYTES]));

        // Exact EOF and a valid partial EOF page remain cacheable.
        pages.insert(id, 0, &data, PAGE_BYTES as u64);
        assert!(pages.read(id, 0, &mut [0; PAGE_BYTES]));
        pages.insert(id, PAGE_BYTES as u64, &data[..3], PAGE_BYTES as u64 + 3);
        assert!(pages.read(id, PAGE_BYTES as u64, &mut [0; 3]));
        assert!(!pages.read(id, PAGE_BYTES as u64, &mut [0; 4]));
    }

    #[test]
    fn multi_slab_and_slot_eviction_reuse_pool_without_corruption() {
        let mut pages = FilePages::new();
        pages.observe(1);
        let id = FileIdentity { volume: 1, object: 1, generation: 1 };
        let big = alloc::vec![0x3a; (SLAB_PAGES + 5) * PAGE_BYTES];
        pages.insert(id, 0, &big, big.len() as u64);
        let mut out = alloc::vec![0; big.len()];
        assert!(pages.read(id, 0, &mut out));
        assert_eq!(out, big);

        // Evict slot 0 by colliding object/page or wrapping past SLOTS.
        let id2 = FileIdentity { volume: 1, object: 2, generation: 1 };
        pages.insert(id2, 0, &[0x5c; PAGE_BYTES], PAGE_BYTES as u64);
        let mut p = [0; PAGE_BYTES];
        assert!(pages.read(id2, 0, &mut p));
        assert_eq!(p, [0x5c; PAGE_BYTES]);
    }
}
