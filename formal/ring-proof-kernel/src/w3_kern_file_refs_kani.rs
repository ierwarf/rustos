//! Kani proofs over the verbatim `kernel/ps/src/multitask/pager_vma/file_refs.rs`
//! bitmap bounds safety, deduplication, and `replace_in` refcount transfer.

use core::sync::atomic::{AtomicU64, Ordering};
use rustos_user_abi::pager::{PagerVmRegionWire, VM_OBJECT_FILE_PRIVATE};

use crate::kani_src::w3_kern_file_refs::{held_in, index_in, replace_in, PinBitmap};

#[kani::proof]
fn w3_kern_file_refs_pin_bitmap_bounds_and_dedup_are_total() {
    // Non-multiple-of-64 table (65 slots across 2 bitmap words) exercises both
    // word-boundary indexing (bit 63 vs bit 64) and partial-tail OOB indices (65..128).
    let refs: [AtomicU64; 65] = [const { AtomicU64::new(0) }; 65];
    let i1: usize = kani::any();
    let i2: usize = kani::any();
    let probe: usize = kani::any();

    let mut pins = PinBitmap::<2>::acquire_in(&refs, i1);
    pins.add_in(&refs, i2);

    let in1 = i1 < 65;
    let in2 = i2 < 65;
    if in1 {
        assert!(pins.has_bit(i1));
        assert!(held_in(&refs, i1));
        assert!(refs[i1].load(Ordering::Acquire) == 1);
    }
    if in2 {
        assert!(pins.has_bit(i2));
        assert!(held_in(&refs, i2));
        // Deduplication: even if i1 == i2, refcount is strictly 1.
        assert!(refs[i2].load(Ordering::Acquire) == 1);
    }
    if probe >= 65 {
        assert!(!held_in(&refs, probe));
        assert!(!pins.has_bit(probe));
    } else if (!in1 || probe != i1) && (!in2 || probe != i2) {
        assert!(!held_in(&refs, probe));
    }

    kani::cover!(i1 == 64 && i2 == 64);
    kani::cover!(i1 == 65 && probe == usize::MAX);
    kani::cover!(i1 < 64 && i2 == 64);

    pins.release_in(&refs);
    if in1 {
        assert!(refs[i1].load(Ordering::Acquire) == 0);
        assert!(!held_in(&refs, i1));
    }
    if in2 {
        assert!(refs[i2].load(Ordering::Acquire) == 0);
        assert!(!held_in(&refs, i2));
    }
}

#[kani::proof]
fn w3_kern_file_refs_replace_transfers_exact_refcounts() {
    let init0: u64 = kani::any();
    let init1: u64 = kani::any();
    let init2: u64 = kani::any();
    let init3: u64 = kani::any();
    kani::assume(init0 < 16 && init1 < 16 && init2 < 16 && init3 < 16);
    let refs = [
        AtomicU64::new(init0),
        AtomicU64::new(init1),
        AtomicU64::new(init2),
        AtomicU64::new(init3),
    ];

    let old_kind: u64 = kani::any();
    let old_slot: u64 = kani::any();
    let new_type: u16 = kani::any();
    let new_slot: u64 = kani::any();

    let old_idx = index_in(refs.len(), old_kind, old_slot);
    let new_idx = index_in(refs.len(), u64::from(new_type), new_slot);
    if let Some(i) = old_idx {
        // Precondition: the replaced VMA currently holds a reference.
        kani::assume(refs[i].load(Ordering::Acquire) >= 1);
    }

    let mut new_wire = PagerVmRegionWire::default();
    new_wire.object.object_type = new_type;
    new_wire.object.slot = new_slot;

    let before = [init0, init1, init2, init3];
    replace_in(&refs, old_kind, old_slot, &new_wire);

    let mut idx = 0;
    while idx < 4 {
        let mut expected = before[idx];
        if new_idx == Some(idx) {
            expected += 1;
        }
        if old_idx == Some(idx) {
            expected -= 1;
        }
        assert!(refs[idx].load(Ordering::Acquire) == expected);
        idx += 1;
    }

    kani::cover!(old_idx.is_some() && old_idx == new_idx);
    kani::cover!(old_idx.is_some() && new_idx.is_some() && old_idx != new_idx);
    kani::cover!(old_idx.is_none() && new_idx.is_none());
}
