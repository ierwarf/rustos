//! Loom and Shuttle proofs for the real
//! `kernel/ipc-runtime/src/ipc/region_admission.rs`.

macro_rules! compat_region_admission_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::compat_region_admission::{RegionAdmission, RegionRefs};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn region_admission_object_cap_admits_exactly_one_racing_region() {
                $run(|| {
                    let admission = Arc::new(RegionAdmission::new());
                    let racers = [0, 1].map(|_| {
                        let admission = admission.clone();
                        thread::spawn(move || admission.reserve(1, 1_000, 10))
                    });
                    let wins = racers.into_iter().map(|r| r.join().unwrap()).filter(|w| *w).count();
                    assert_eq!(wins, 1, "one object slot admits exactly one region");
                    assert_eq!(admission.snapshot(), (1, 10));
                    admission.release(10);
                    assert_eq!(admission.snapshot(), (0, 0));
                });
            }

            #[test]
            fn region_admission_byte_refusal_rolls_back_the_object_slot() {
                $run(|| {
                    let admission = Arc::new(RegionAdmission::new());
                    let racers = [0, 1].map(|_| {
                        let admission = admission.clone();
                        thread::spawn(move || admission.reserve(2, 100, 60))
                    });
                    // An observer must never see a counter above its cap, even while a
                    // refused racer holds its object slot before the rollback.
                    let observer = {
                        let admission = admission.clone();
                        thread::spawn(move || {
                            let (objects, bytes) = admission.snapshot();
                            assert!(objects <= 2 && bytes <= 100);
                        })
                    };
                    let wins = racers.into_iter().map(|r| r.join().unwrap()).filter(|w| *w).count();
                    observer.join().unwrap();
                    assert_eq!(wins, 1, "only one 60-byte region fits in 100 bytes");
                    assert_eq!(admission.snapshot(), (1, 60), "the refused racer returned its slot");
                    assert!(admission.reserve(2, 100, 40), "the rolled-back slot is reusable");
                    assert_eq!(admission.snapshot(), (2, 100));
                });
            }

            #[test]
            fn region_refs_never_resurrect_and_exactly_one_release_is_final() {
                $run(|| {
                    let refs = Arc::new(RegionRefs::new(1));
                    let retainer = {
                        let refs = refs.clone();
                        thread::spawn(move || {
                            if refs.try_retain() {
                                Some(refs.release())
                            } else {
                                None
                            }
                        })
                    };
                    let owner = {
                        let refs = refs.clone();
                        thread::spawn(move || refs.release())
                    };
                    let owner_final = owner.join().unwrap();
                    let retained = retainer.join().unwrap();
                    let finals = usize::from(owner_final) + usize::from(retained == Some(true));
                    assert_eq!(finals, 1, "exactly one release observes the final drop");
                    assert_eq!(refs.count(), 0);
                    assert!(!refs.try_retain(), "a retired object is never resurrected");
                });
            }
        }
    };
}

compat_region_admission_tests!(loom_compat_region_admission, loom, loom_src, crate::ring3_concurrency::loom_run);
compat_region_admission_tests!(shuttle_compat_region_admission, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
