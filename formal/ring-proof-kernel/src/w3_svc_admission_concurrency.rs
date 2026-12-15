//! Production lock-free admission registry proofs
//! (`libs/rustos-svc-runtime/src/admission_registry.rs`).

macro_rules! w3_svc_admission_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::lane_p2::$source::p2_class_limit::ClassLimit;
            use crate::lane_p2::$source::w3_svc_admission::Registry;
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn w3_svc_admission_concurrent_register_never_duplicates_or_leaves_holes() {
                $run(|| {
                    let reg = Arc::new(Registry::<3>::new());
                    let a: &'static ClassLimit = Box::leak(Box::new(ClassLimit::named("a", 2)));
                    let b: &'static ClassLimit = Box::leak(Box::new(ClassLimit::named("b", 2)));

                    let r1 = reg.clone();
                    let t1 = thread::spawn(move || {
                        r1.register(a);
                        r1.register(b);
                    });

                    let r2 = reg.clone();
                    let t2 = thread::spawn(move || {
                        r2.register(b);
                        r2.register(a);
                    });

                    t1.join().unwrap();
                    t2.join().unwrap();

                    let p0 = reg.slot_ptr(0);
                    let p1 = reg.slot_ptr(1);
                    let p2 = reg.slot_ptr(2);
                    assert!(!p0.is_null(), "slot 0 must be populated");
                    assert!(!p1.is_null(), "slot 1 must be populated");
                    assert!(p2.is_null(), "duplicate registration consumed slot 2");
                    assert_ne!(p0, p1, "duplicate class pointer inserted into registry");

                    let pa = core::ptr::from_ref(a).cast_mut();
                    let pb = core::ptr::from_ref(b).cast_mut();
                    assert!((p0 == pa && p1 == pb) || (p0 == pb && p1 == pa));
                });
            }

            #[test]
            fn w3_svc_admission_report_changes_observes_published_class_state() {
                $run(|| {
                    let reg = Arc::new(Registry::<2>::new());
                    let class: &'static ClassLimit = Box::leak(Box::new(ClassLimit::named("slow", 1)));

                    let writer_reg = reg.clone();
                    let writer = thread::spawn(move || {
                        let permit = class.try_acquire().expect("fresh class has capacity");
                        drop(permit);
                        writer_reg.register(class);
                    });

                    let mut seen = Vec::new();
                    let visited = reg.report_changes_counted(|occ| seen.push(occ));
                    // If report_changes observed the published slot pointer, its Acquire load
                    // must synchronize with register's AcqRel CAS and observe high_water == 1.
                    if visited > 0 {
                        assert_eq!(
                            seen.len(),
                            1,
                            "report_changes observed published slot pointer without prior high_water=1"
                        );
                        assert_eq!(seen[0].name, "slow");
                        assert_eq!(seen[0].high_water, 1);
                    } else {
                        assert!(seen.is_empty());
                    }

                    writer.join().unwrap();
                    let mut after = Vec::new();
                    reg.report_changes(|occ| after.push(occ));
                    assert_eq!(
                        seen.len() + after.len(),
                        1,
                        "growth must be reported exactly once across concurrent + quiescent scans"
                    );
                    if let Some(occ) = after.first() {
                        assert_eq!(occ.high_water, 1);
                    }
                });
            }

            #[test]
            fn w3_svc_admission_table_saturation_is_safe() {
                $run(|| {
                    let reg = Arc::new(Registry::<2>::new());
                    let a: &'static ClassLimit = Box::leak(Box::new(ClassLimit::named("a", 1)));
                    let b: &'static ClassLimit = Box::leak(Box::new(ClassLimit::named("b", 1)));
                    let c: &'static ClassLimit = Box::leak(Box::new(ClassLimit::named("c", 1)));
                    for class in [a, b, c] {
                        let p = class.try_acquire().unwrap();
                        drop(p);
                    }

                    let r1 = reg.clone();
                    let t1 = thread::spawn(move || r1.register(a));
                    let r2 = reg.clone();
                    let t2 = thread::spawn(move || r2.register(b));
                    reg.register(c);

                    t1.join().unwrap();
                    t2.join().unwrap();

                    let p0 = reg.slot_ptr(0);
                    let p1 = reg.slot_ptr(1);
                    assert!(!p0.is_null() && !p1.is_null());
                    assert_ne!(p0, p1, "saturated table must hold distinct entries");

                    let mut emitted = Vec::new();
                    reg.report_changes(|occ| emitted.push(occ.name));
                    assert_eq!(emitted.len(), 2);
                    assert_ne!(emitted[0], emitted[1]);
                });
            }
        }
    };
}

w3_svc_admission_cases!(loom_case, loom, lv, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
w3_svc_admission_cases!(shuttle_case, shuttle, sv, |f| {
    shuttle::check_random(f, 1500);
});
