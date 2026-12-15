//! The registry may evict an unreferenced file object, never the authority
//! behind a missing PTE. Slots are conservative across service restarts: an
//! obsolete VMA may delay reuse but cannot authorize a new generation.
use core::sync::atomic::{AtomicU64, Ordering};
use rustos_user_abi::{
    pager::{PagerVmRegionWire, VM_OBJECT_FILE_PRIVATE},
    syscall::LIBRARY_OBJECT_MAX_OBJECTS,
};

pub(super) const TABLE_SLOTS: usize = LIBRARY_OBJECT_MAX_OBJECTS;
const BITMAP_WORDS: usize = TABLE_SLOTS.div_ceil(64);

pub(super) fn index_in(table_len: usize, kind: u64, slot: u64) -> Option<usize> {
    (kind == u64::from(VM_OBJECT_FILE_PRIVATE) && slot != 0 && slot <= table_len as u64)
        .then(|| slot as usize - 1)
}

pub(super) fn replace_in(refs: &[AtomicU64], old_kind: u64, old_slot: u64, new: &PagerVmRegionWire) {
    // ORDERING: the publishing guard already holds a reference. Transfer it
    // before the even VMA publication; removal follows installer drain. The
    // process/VMA ceilings bound the sum well below u64::MAX.
    if let Some(i) = index_in(refs.len(), u64::from(new.object.object_type), new.object.slot) {
        refs[i].fetch_add(1, Ordering::AcqRel);
    }
    if let Some(i) = index_in(refs.len(), old_kind, old_slot) {
        assert_ne!(refs[i].fetch_sub(1, Ordering::AcqRel), 0);
    }
}

pub(super) fn held_in(refs: &[AtomicU64], i: usize) -> bool {
    // ORDERING: observe the final release before withdrawing the object.
    refs.get(i).is_some_and(|slot| slot.load(Ordering::Acquire) != 0)
}

/// Bitset of slot indices pinned against one atomic reference-count table.
pub(super) struct PinBitmap<const WORDS: usize>([u64; WORDS]);

impl<const WORDS: usize> Default for PinBitmap<WORDS> {
    fn default() -> Self {
        Self([0; WORDS])
    }
}

impl<const WORDS: usize> PinBitmap<WORDS> {
    pub(super) fn capture_in<'a>(
        refs: &[AtomicU64],
        regions: impl Iterator<Item = &'a PagerVmRegionWire>,
    ) -> Self {
        let mut pins = Self::default();
        for r in regions {
            if let Some(i) = index_in(refs.len(), u64::from(r.object.object_type), r.object.slot) {
                pins.add_in(refs, i);
            }
        }
        pins
    }

    pub(super) fn acquire_in(refs: &[AtomicU64], i: usize) -> Self {
        let mut pins = Self::default();
        pins.add_in(refs, i);
        pins
    }

    pub(super) fn add_in(&mut self, refs: &[AtomicU64], i: usize) {
        let word = i / 64;
        if i >= refs.len() || word >= WORDS {
            return;
        }
        if !self.has_bit(i) {
            self.0[word] |= 1_u64 << (i % 64);
            // ORDERING: admission is serialized with eviction; transfers start
            // while the old publication is still pinned.
            refs[i].fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(super) fn release_in(&mut self, refs: &[AtomicU64]) {
        for (n, word) in self.0.iter_mut().enumerate() {
            let mut bits = *word;
            *word = 0;
            while bits != 0 {
                let i = n * 64 + bits.trailing_zeros() as usize;
                // ORDERING: release only after successor publication or rollback.
                assert_ne!(refs[i].fetch_sub(1, Ordering::AcqRel), 0);
                bits &= bits - 1;
            }
        }
    }

    pub(super) fn has_bit(&self, i: usize) -> bool {
        let word = i / 64;
        word < WORDS && (self.0[word] & (1_u64 << (i % 64))) != 0
    }
}

static REFS: [AtomicU64; TABLE_SLOTS] = [const { AtomicU64::new(0) }; TABLE_SLOTS];

pub(super) fn replace(old_kind: u64, old_slot: u64, new: &PagerVmRegionWire) {
    replace_in(&REFS, old_kind, old_slot, new);
}

/// Bridge unpublished intervals (admission, range rewrite and fork) without
/// heap allocation or taking the cache lock under a VMA writer.
#[derive(Default)]
pub struct FileVmaPins(PinBitmap<BITMAP_WORDS>);

impl FileVmaPins {
    pub fn capture<'a>(regions: impl Iterator<Item = &'a PagerVmRegionWire>) -> Self {
        Self(PinBitmap::capture_in(&REFS, regions))
    }

    /// The caller holds the registry lock and has checked the generation.
    pub fn acquire(i: usize) -> Option<Self> {
        // A successful single-slot admission must always hold a real pin.
        (i < REFS.len()).then(|| Self(PinBitmap::acquire_in(&REFS, i)))
    }

    pub fn held(i: usize) -> bool {
        held_in(&REFS, i)
    }
}

impl Drop for FileVmaPins {
    fn drop(&mut self) {
        self.0.release_in(&REFS);
    }
}

const _FILE_REFS_NON_TEST_END: () = ();

#[cfg(test)]
mod tests {
    use super::*;

    fn file_region(slot: u64) -> PagerVmRegionWire {
        let mut region = PagerVmRegionWire::default();
        region.object.object_type = VM_OBJECT_FILE_PRIVATE;
        region.object.slot = slot;
        region
    }

    #[test]
    fn out_of_bounds_acquire_and_held_fail_closed_without_panicking() {
        let refs: [AtomicU64; 65] = core::array::from_fn(|_| AtomicU64::new(0));
        for bad in [65, 66, 127, 128, usize::MAX] {
            let mut pins = PinBitmap::<2>::acquire_in(&refs, bad);
            assert!(!held_in(&refs, bad));
            pins.release_in(&refs);
        }
        assert!(refs.iter().all(|r| r.load(Ordering::Acquire) == 0));

        // Public API also refuses out-of-bounds indices safely.
        assert!(FileVmaPins::acquire(LIBRARY_OBJECT_MAX_OBJECTS).is_none());
        assert!(FileVmaPins::acquire(usize::MAX).is_none());
        assert!(!FileVmaPins::held(LIBRARY_OBJECT_MAX_OBJECTS));
        assert!(!FileVmaPins::held(usize::MAX));
    }

    #[test]
    fn duplicate_capture_deduplicates_and_replace_preserves_nonzero_refcount() {
        let refs: [AtomicU64; 4] = core::array::from_fn(|_| AtomicU64::new(0));
        let regions = [file_region(2), file_region(2), file_region(0), file_region(5)];
        let mut pins = PinBitmap::<1>::capture_in(&refs, regions.iter());
        assert_eq!(refs[1].load(Ordering::Acquire), 1);
        assert!(held_in(&refs, 1));
        replace_in(&refs, u64::from(VM_OBJECT_FILE_PRIVATE), 2, &file_region(2));
        assert_eq!(refs[1].load(Ordering::Acquire), 1);
        pins.release_in(&refs);
        assert!(!held_in(&refs, 1));
    }
}
