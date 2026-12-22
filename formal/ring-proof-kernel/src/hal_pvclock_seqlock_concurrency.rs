//! Loom and Shuttle proofs for `kernel/hal/src/arch/pvclock_seqlock.rs` (the KVM
//! pvclock reader). The writer is the hypervisor: `version += 1; smp_wmb; fields;
//! smp_wmb; version += 1`. Payload words are Relaxed atomics so Loom can
//! explore the weak-memory outcomes the volatile reads may observe.

macro_rules! hal_pvclock_seqlock_cases {
    ($module:ident, $tool:ident, $source:ident, $run:path) => {
        mod $module {
            use crate::$source::hal_pvclock_seqlock::read_validated;
            use $tool::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
            use $tool::sync::Arc;
            use $tool::thread;

            struct Slot {
                version: AtomicU32,
                system_time: AtomicU64,
                tsc_timestamp: AtomicU64,
            }

            impl Slot {
                /// Registered slot holding generation `1`: both words carry the generation.
                fn new() -> Arc<Self> {
                    Arc::new(Self {
                        version: AtomicU32::new(2),
                        system_time: AtomicU64::new(1),
                        tsc_timestamp: AtomicU64::new(1),
                    })
                }

                /// The hypervisor's update to `generation`.
                fn update(&self, generation: u64) {
                    let v = self.version.load(Ordering::Relaxed);
                    self.version.store(v + 1, Ordering::Relaxed);
                    fence(Ordering::Release);
                    self.system_time.store(generation, Ordering::Relaxed);
                    self.tsc_timestamp.store(generation, Ordering::Relaxed);
                    self.version.store(v + 2, Ordering::Release);
                }

                fn sample(&self) -> Option<(u64, u64)> {
                    read_validated(&self.version, || {
                        (
                            self.system_time.load(Ordering::Relaxed),
                            self.tsc_timestamp.load(Ordering::Relaxed),
                        )
                    })
                }
            }

            /// A validated sample is never a mixture of two generations, however the
            /// reader interleaves with the update.
            #[test]
            fn hal_pvclock_seqlock_accepts_only_whole_generations() {
                $run(|| {
                    let slot = Slot::new();
                    let writer = {
                        let slot = slot.clone();
                        thread::spawn(move || {
                            slot.update(2);
                            slot.update(3);
                        })
                    };
                    let reader = {
                        let slot = slot.clone();
                        thread::spawn(move || {
                            let mut last = 0;
                            for _ in 0..2 {
                                if let Some((system_time, tsc_timestamp)) = slot.sample() {
                                    assert_eq!(system_time, tsc_timestamp, "torn pvclock sample");
                                    assert!(system_time >= last, "pvclock generation went backwards");
                                    last = system_time;
                                }
                            }
                        })
                    };
                    writer.join().unwrap();
                    reader.join().unwrap();
                    // Once the writer is done, a sample succeeds and is the last generation.
                    assert_eq!(slot.sample(), Some((3, 3)));
                });
            }

            /// A slot the hypervisor has not populated (version 0) or is updating (odd)
            /// is refused without reading the payload.
            #[test]
            fn hal_pvclock_seqlock_refuses_unregistered_and_in_progress_slots() {
                $run(|| {
                    let slot = Slot::new();
                    slot.version.store(0, Ordering::Relaxed);
                    assert_eq!(
                        read_validated(&slot.version, || panic!("payload read of unregistered slot")),
                        None::<u8>
                    );
                    slot.version.store(3, Ordering::Relaxed);
                    assert_eq!(
                        read_validated(&slot.version, || panic!("payload read during update")),
                        None::<u8>
                    );
                });
            }
        }
    };
}

hal_pvclock_seqlock_cases!(loom_hal_pvclock, loom, loom_src, crate::ring3_concurrency::loom_run);
hal_pvclock_seqlock_cases!(shuttle_hal_pvclock, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
