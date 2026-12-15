//! Loom + Shuttle concurrency proofs over `PendingSlot<T>`
//! (`kernel/ps/src/multitask/scheduler/runtime_profile/pending_slot.rs`),
//! with Loom/Shuttle-tracked `UnsafeCell` detecting any unordered payload access.

macro_rules! pending_slot_cases {
    ($module:ident, $tool:ident, $lane:ident, $run:expr) => {
        mod $module {
            use crate::w3_kern_pending::$lane::w3_kern_pending_slot::{
                PendingSlot, PROFILE_EMPTY, PROFILE_READY,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            struct Payload {
                tag: u64,
                checksum: u64,
            }

            #[test]
            fn w3_kern_pending_slot_publish_and_take_exclusive_payload() {
                $run(|| {
                    let slot = Arc::new(PendingSlot::<Payload>::new());
                    let prod = slot.clone();
                    let t = thread::spawn(move || {
                        assert!(prod.publish(Payload { tag: 7, checksum: 0x7777 }));
                    });
                    let taken = slot.take();
                    t.join().unwrap();
                    match taken {
                        Some(p) => {
                            assert_eq!(p, Payload { tag: 7, checksum: 0x7777 });
                            assert_eq!(slot.state_raw(), PROFILE_EMPTY);
                            assert!(slot.take().is_none());
                        }
                        None => {
                            assert_eq!(slot.state_raw(), PROFILE_READY);
                            assert_eq!(slot.take(), Some(Payload { tag: 7, checksum: 0x7777 }));
                            assert_eq!(slot.state_raw(), PROFILE_EMPTY);
                        }
                    }
                });
            }

            #[test]
            fn w3_kern_pending_slot_two_producers_admit_one_winner() {
                $run(|| {
                    let slot = Arc::new(PendingSlot::<Payload>::new());
                    let p1 = slot.clone();
                    let t = thread::spawn(move || p1.publish(Payload { tag: 1, checksum: 0x1111 }));
                    let won_main = slot.publish(Payload { tag: 2, checksum: 0x2222 });
                    let won_other = t.join().unwrap();
                    assert!(won_main ^ won_other, "exactly one producer must win EMPTY->BUSY");
                    let taken = slot.take().expect("winning publication must be readable");
                    if won_main {
                        assert_eq!(taken, Payload { tag: 2, checksum: 0x2222 });
                    } else {
                        assert_eq!(taken, Payload { tag: 1, checksum: 0x1111 });
                    }
                    assert_eq!(slot.state_raw(), PROFILE_EMPTY);
                });
            }

            #[test]
            fn w3_kern_pending_slot_recycle_orders_second_write_after_take() {
                $run(|| {
                    let slot = Arc::new(PendingSlot::<Payload>::new());
                    assert!(slot.publish(Payload { tag: 10, checksum: 0xaaaa }));
                    let consumer = slot.clone();
                    let t = thread::spawn(move || consumer.take());
                    // Second producer races consumer's READY -> BUSY -> EMPTY recycle.
                    let second_published = slot.publish(Payload { tag: 20, checksum: 0xbbbb });
                    let first = t.join().unwrap();
                    assert_eq!(
                        first,
                        Some(Payload { tag: 10, checksum: 0xaaaa }),
                        "consumer must observe complete first payload before slot reuse"
                    );
                    if second_published {
                        assert_eq!(slot.state_raw(), PROFILE_READY);
                        assert_eq!(slot.take(), Some(Payload { tag: 20, checksum: 0xbbbb }));
                    } else {
                        assert_eq!(slot.state_raw(), PROFILE_EMPTY);
                        assert!(slot.take().is_none());
                    }
                    assert_eq!(slot.state_raw(), PROFILE_EMPTY);
                });
            }

            #[test]
            fn w3_kern_pending_slot_two_consumers_take_at_most_once() {
                $run(|| {
                    let slot = Arc::new(PendingSlot::<Payload>::new());
                    assert!(slot.publish(Payload { tag: 33, checksum: 0x3333 }));
                    let c1 = slot.clone();
                    let t = thread::spawn(move || c1.take());
                    let a = slot.take();
                    let b = t.join().unwrap();
                    assert!(a.is_some() ^ b.is_some(), "exactly one consumer may take the payload");
                    let got = a.or(b).unwrap();
                    assert_eq!(got, Payload { tag: 33, checksum: 0x3333 });
                    assert_eq!(slot.state_raw(), PROFILE_EMPTY);
                    assert!(slot.take().is_none());
                });
            }
        }
    };
}

pending_slot_cases!(loom_case, loom, lv, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
pending_slot_cases!(shuttle_case, shuttle, sv, |f| shuttle::check_random(f, 1000));
