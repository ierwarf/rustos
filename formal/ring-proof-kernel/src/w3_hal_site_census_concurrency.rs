//! Production lockdep lock-free caller-site census concurrency proofs
//! (`kernel/nucleus-core/src/util/lockdep/site_census.rs`).
macro_rules! w3_hal_census_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_hal_site_census::SiteCensusTable;
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn w3_hal_census_same_caller_claims_unique_slot() {
                $run(|| {
                    let table = Arc::new(SiteCensusTable::<u8, 4>::new());
                    const KEY_A: usize = 0x1000;

                    let t1 = table.clone();
                    let h1 = thread::spawn(move || t1.charge_from_bucket(KEY_A as *mut u8, 1));
                    let s2 = table.charge_from_bucket(KEY_A as *mut u8, 1);
                    let s1 = h1.join().unwrap();

                    assert!(s1.is_some() && s2.is_some());
                    assert_eq!(
                        s1, s2,
                        "two threads charging the same caller claimed duplicate slots"
                    );
                    let taken = table.take_raw();
                    let mut occupied = 0usize;
                    let mut total = 0u64;
                    for (caller, count) in taken {
                        if count > 0 {
                            assert_eq!(caller, KEY_A as *mut u8);
                            occupied += 1;
                            total += count;
                        }
                    }
                    assert_eq!(occupied, 1, "caller must occupy exactly one slot");
                    assert_eq!(total, 2, "both charges must be conserved");
                });
            }

            #[test]
            fn w3_hal_census_take_never_sees_nonzero_count_with_null_caller() {
                $run(|| {
                    let table = Arc::new(SiteCensusTable::<u8, 2>::new());
                    const KEY_A: usize = 0x2000;

                    let w = table.clone();
                    let writer = thread::spawn(move || {
                        assert_eq!(w.charge_from_bucket(KEY_A as *mut u8, 0), Some(0));
                    });

                    let first_take = table.take_raw();
                    writer.join().unwrap();
                    let second_take = table.take_raw();

                    let mut total = 0u64;
                    for (caller, count) in first_take.into_iter().chain(second_take) {
                        if count > 0 {
                            assert_eq!(
                                caller, KEY_A as *mut u8,
                                "take_raw observed non-zero count without published caller"
                            );
                            total += count;
                        }
                    }
                    assert_eq!(total, 1, "single charge must be conserved across takes");
                });
            }

            #[test]
            fn w3_hal_census_colliding_callers_stay_disjoint_and_bounded() {
                $run(|| {
                    let table = Arc::new(SiteCensusTable::<u8, 2>::new());
                    const KEY_A: usize = 0x3000;
                    const KEY_B: usize = 0x4000;
                    const KEY_C: usize = 0x5000;

                    let t1 = table.clone();
                    let h1 = thread::spawn(move || t1.charge_from_bucket(KEY_A as *mut u8, 0));
                    let s_b = table.charge_from_bucket(KEY_B as *mut u8, 0);
                    let s_a = h1.join().unwrap();

                    assert!(s_a.is_some() && s_b.is_some());
                    assert_ne!(s_a, s_b, "distinct colliding keys must occupy distinct slots");
                    assert!(s_a.unwrap() < 2 && s_b.unwrap() < 2);

                    // Table is now full (2/2): a third distinct key must be dropped cleanly
                    // without overwriting either registered slot.
                    assert_eq!(table.charge_from_bucket(KEY_C as *mut u8, 0), None);
                    assert_eq!(table.slot_caller(s_a.unwrap()), KEY_A as *mut u8);
                    assert_eq!(table.slot_caller(s_b.unwrap()), KEY_B as *mut u8);
                    assert_eq!(table.slot_count(s_a.unwrap()), 1);
                    assert_eq!(table.slot_count(s_b.unwrap()), 1);
                });
            }
        }
    };
}

w3_hal_census_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
w3_hal_census_cases!(shuttle_case, shuttle, shuttle_src, |f| {
    shuttle::check_random(f, 1000)
});
