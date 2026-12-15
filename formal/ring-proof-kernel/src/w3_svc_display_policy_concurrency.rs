//! Production uiserver display policy seqlock snapshot proofs
//! (`services/uiserver/src/display_policy_snapshot.rs`).

macro_rules! w3_svc_display_policy_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_svc_display_policy::{
                DisplayPolicyCell, DisplayPolicyMetadata, DisplayPolicySnapshot,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            const MODE_A: DisplayPolicyMetadata = DisplayPolicyMetadata {
                width: 1280,
                height: 720,
                stride_bytes: 5120,
                bytes_per_pixel: 4,
                pixel_format: 1,
                flags: 0x1,
                generation: 1,
            };

            const MODE_B: DisplayPolicyMetadata = DisplayPolicyMetadata {
                width: 1920,
                height: 1080,
                stride_bytes: 7680,
                bytes_per_pixel: 4,
                pixel_format: 2,
                flags: 0x3,
                generation: 2,
            };

            fn matches_meta(s: DisplayPolicySnapshot, m: DisplayPolicyMetadata) -> bool {
                s.width == m.width
                    && s.height == m.height
                    && s.stride_bytes == m.stride_bytes
                    && s.bytes_per_pixel == m.bytes_per_pixel
                    && s.pixel_format == m.pixel_format
                    && s.flags == m.flags
                    && s.generation == m.generation
            }

            #[test]
            fn w3_svc_display_policy_reader_never_observes_torn_resize() {
                $run(|| {
                    let cell = Arc::new(DisplayPolicyCell::new());
                    cell.publish(MODE_A);

                    let writer_cell = cell.clone();
                    let writer = thread::spawn(move || {
                        writer_cell.publish(MODE_B);
                    });

                    // Sample during the race, but drain queued Loom threads before
                    // an assertion can unwind and mask the counterexample.
                    let raced = cell.try_read();
                    writer.join().unwrap();
                    if let Some(snap) = raced {
                        assert!(
                            !snap.ready,
                            "ready must stay false when only publish runs"
                        );
                        assert!(
                            matches_meta(snap, MODE_A) || matches_meta(snap, MODE_B),
                            "torn display policy snapshot observed: {snap:?}"
                        );
                    }

                    let final_snap = cell.try_read().expect("quiescent read must succeed");
                    assert!(matches_meta(final_snap, MODE_B));
                });
            }

            #[test]
            fn w3_svc_display_policy_concurrent_publish_and_mark_ready_never_tear_or_lose_update() {
                $run(|| {
                    let cell = Arc::new(DisplayPolicyCell::new());
                    cell.publish(MODE_A);

                    let w1_cell = cell.clone();
                    let w1 = thread::spawn(move || {
                        w1_cell.publish(MODE_B);
                    });

                    let w2_cell = cell.clone();
                    let w2 = thread::spawn(move || {
                        w2_cell.mark_ready();
                    });

                    let raced = cell.try_read();
                    w1.join().unwrap();
                    w2.join().unwrap();
                    if let Some(snap) = raced {
                        assert!(
                            matches_meta(snap, MODE_A) || matches_meta(snap, MODE_B),
                            "torn display policy snapshot under concurrent publish+mark_ready: {snap:?}"
                        );
                    }

                    let final_snap = cell.try_read().expect("quiescent read must succeed");
                    assert!(final_snap.ready, "mark_ready update was lost");
                    assert!(
                        matches_meta(final_snap, MODE_B),
                        "publish update was lost or torn: {final_snap:?}"
                    );
                });
            }
        }
    };
}

w3_svc_display_policy_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
w3_svc_display_policy_cases!(shuttle_case, shuttle, shuttle_src, |f| {
    shuttle::check_random(f, 1500);
});
