macro_rules! affinity_audit {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::affinity_audit_publication as publication;
            use $tool::sync::{
                Arc,
                atomic::{AtomicBool, AtomicU64},
            };
            use $tool::thread;
            struct Record {
                version: AtomicU64,
                task: AtomicU64,
                process: AtomicU64,
                pending: AtomicBool,
            }
            #[test]
            fn affinity_audit_snapshot_races_writer() {
                $run(|| {
                    let record = Arc::new(Record {
                        version: AtomicU64::new(0),
                        task: AtomicU64::new(1),
                        process: AtomicU64::new(1),
                        pending: AtomicBool::new(false),
                    });
                    let writer = record.clone();
                    let thread = thread::spawn(move || {
                        publication::store(
                            &writer.version,
                            &writer.task,
                            &writer.process,
                            &writer.pending,
                            2,
                            3,
                            true,
                        )
                    });
                    let observed = publication::snapshot(
                        &record.version,
                        &record.task,
                        &record.process,
                        &record.pending,
                    );
                    assert!(
                        observed == (1, 1, false)
                            || observed == (2, 3, true)
                            || observed == (0, 0, true),
                        "mixed affinity commit: {:?}",
                        observed
                    );
                    thread.join().unwrap();
                    assert_eq!(
                        publication::snapshot(
                            &record.version,
                            &record.task,
                            &record.process,
                            &record.pending
                        ),
                        (2, 3, true)
                    );
                });
            }
        }
    };
}
affinity_audit!(loom, lv, loom, crate::ring3_concurrency::loom_run);
affinity_audit!(shuttle, sv, shuttle, crate::ring3_concurrency::shuttle_run);
