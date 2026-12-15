//! Loom + Shuttle concurrency proofs over `kernel/ps/src/multitask/pager_vma/file_refs.rs`.

macro_rules! file_refs_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_kern_file_refs::{held_in, replace_in, PinBitmap};
            use rustos_user_abi::pager::{PagerVmRegionWire, VM_OBJECT_FILE_PRIVATE};
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            fn file_region(slot: u64) -> PagerVmRegionWire {
                let mut r = PagerVmRegionWire::default();
                r.object.object_type = VM_OBJECT_FILE_PRIVATE;
                r.object.slot = slot;
                r
            }

            fn anon_region() -> PagerVmRegionWire {
                PagerVmRegionWire::default()
            }

            fn fresh_refs() -> Arc<[AtomicU64; 4]> {
                Arc::new(core::array::from_fn(|_| AtomicU64::new(0)))
            }

            #[test]
            fn w3_kern_file_refs_same_slot_replace_never_drops_held_to_zero() {
                $run(|| {
                    let refs = fresh_refs();
                    // Live VMA already holds slot index 1 (1-based wire slot 2).
                    refs[1].store(1, Ordering::Release);
                    let evictor_refs = refs.clone();
                    let evictor = thread::spawn(move || held_in(evictor_refs.as_slice(), 1));
                    replace_in(
                        refs.as_slice(),
                        u64::from(VM_OBJECT_FILE_PRIVATE),
                        2,
                        &file_region(2),
                    );
                    let observed_held = evictor.join().unwrap();
                    assert!(
                        observed_held,
                        "same-slot replace dropped held(1) to false during transfer"
                    );
                    assert_eq!(refs[1].load(Ordering::Acquire), 1);
                });
            }

            #[test]
            fn w3_kern_file_refs_pin_bridges_vma_replace_and_eviction() {
                $run(|| {
                    let refs = fresh_refs();
                    refs[0].store(1, Ordering::Release);
                    let region = file_region(1);
                    let mut pins = PinBitmap::<1>::capture_in(refs.as_slice(), [&region].into_iter());

                    let evictor_refs = refs.clone();
                    let evictor = thread::spawn(move || held_in(evictor_refs.as_slice(), 0));
                    // Remove old VMA, then install successor VMA while `pins` bridges the gap.
                    replace_in(
                        refs.as_slice(),
                        u64::from(VM_OBJECT_FILE_PRIVATE),
                        1,
                        &anon_region(),
                    );
                    replace_in(refs.as_slice(), 0, 0, &region);
                    let observed_held = evictor.join().unwrap();
                    assert!(observed_held, "evictor saw held(0) == false while pin bridged transfer");
                    pins.release_in(refs.as_slice());
                    assert_eq!(refs[0].load(Ordering::Acquire), 1);
                    assert!(held_in(refs.as_slice(), 0));
                });
            }

            #[test]
            fn w3_kern_file_refs_concurrent_pins_balance_to_zero() {
                $run(|| {
                    let refs = fresh_refs();
                    let t1_refs = refs.clone();
                    let t2_refs = refs.clone();
                    let t1 = thread::spawn(move || {
                        let regs = [file_region(1), file_region(2), file_region(1)];
                        let mut p = PinBitmap::<1>::capture_in(t1_refs.as_slice(), regs.iter());
                        assert!(held_in(t1_refs.as_slice(), 0));
                        assert!(held_in(t1_refs.as_slice(), 1));
                        p.release_in(t1_refs.as_slice());
                    });
                    let t2 = thread::spawn(move || {
                        let mut p = PinBitmap::<1>::acquire_in(t2_refs.as_slice(), 1);
                        p.add_in(t2_refs.as_slice(), 2);
                        assert!(held_in(t2_refs.as_slice(), 1));
                        assert!(held_in(t2_refs.as_slice(), 2));
                        p.release_in(t2_refs.as_slice());
                    });
                    t1.join().unwrap();
                    t2.join().unwrap();
                    for i in 0..4 {
                        assert!(!held_in(refs.as_slice(), i));
                        assert_eq!(refs[i].load(Ordering::Acquire), 0);
                    }
                });
            }
        }
    };
}

file_refs_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
file_refs_cases!(shuttle_case, shuttle, shuttle_src, |f| shuttle::check_random(f, 1000));
