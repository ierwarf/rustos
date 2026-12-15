//! Production kernel image mapping one-time publication concurrency proofs
//! (`kernel/lowlevel/src/address_mapping.rs`).
macro_rules! w3_hal_address_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_hal_address::{
                KERNEL_IMAGE_PHYS_BASE, KERNEL_IMAGE_WINDOW, KernelImageMapping, PublishError,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn w3_hal_address_publish_exposes_complete_base_and_size() {
                $run(|| {
                    let mapping = Arc::new(KernelImageMapping::new());
                    let base = KERNEL_IMAGE_WINDOW + 0x4000_0000;
                    let size = 0x80_0000;

                    let writer_map = mapping.clone();
                    let writer = thread::spawn(move || {
                        assert_eq!(writer_map.try_publish(base, size), Ok(()));
                    });

                    if let Some((seen_base, seen_size)) = mapping.snapshot() {
                        assert_eq!(seen_base, base);
                        assert_eq!(seen_size, size, "reader saw torn size=0 with non-zero base");
                        assert_eq!(
                            mapping.lower_half_addr(seen_base + 0x1234),
                            KERNEL_IMAGE_PHYS_BASE + 0x1234
                        );
                    }

                    writer.join().unwrap();
                    assert_eq!(mapping.snapshot(), Some((base, size)));
                });
            }

            #[test]
            fn w3_hal_address_two_publishers_never_tear_base_and_size() {
                $run(|| {
                    let mapping = Arc::new(KernelImageMapping::new());
                    let base1 = KERNEL_IMAGE_WINDOW + 0x2000_0000;
                    let size1 = 0x40_0000;
                    let base2 = KERNEL_IMAGE_WINDOW + 0x6000_0000;
                    let size2 = 0x80_0000;

                    let m1 = mapping.clone();
                    let p1 = thread::spawn(move || m1.try_publish(base1, size1));
                    let m2 = mapping.clone();
                    let p2 = thread::spawn(move || m2.try_publish(base2, size2));

                    if let Some((b, s)) = mapping.snapshot() {
                        assert!(
                            (b == base1 && s == size1) || (b == base2 && s == size2),
                            "reader observed torn (base, size) pair: ({b:#x}, {s:#x})"
                        );
                    }

                    let r1 = p1.join().unwrap();
                    let r2 = p2.join().unwrap();
                    match (r1, r2) {
                        (Ok(()), Err(PublishError::AlreadyPublished)) => {
                            assert_eq!(mapping.snapshot(), Some((base1, size1)));
                        }
                        (Err(PublishError::AlreadyPublished), Ok(())) => {
                            assert_eq!(mapping.snapshot(), Some((base2, size2)));
                        }
                        other => panic!("expected exactly one publisher to win: {other:?}"),
                    }
                });
            }
        }
    };
}

w3_hal_address_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
w3_hal_address_cases!(shuttle_case, shuttle, shuttle_src, |f| {
    shuttle::check_random(f, 1000)
});
