macro_rules! checks {
    ($name:ident, $backend:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_waitset::$variant::netd_immediate::{
                Header, IN, Level, OUT, PRESENT, Slot,
            };
            use $backend::{sync::{Arc, atomic::{AtomicBool, Ordering}}, thread};

            #[test]
            fn netd_immediate_collision_does_not_retarget_a_level() {
                $run(|| {
                    let slot = Arc::new(Slot::new());
                    let first = Level { generation: 2, bits: PRESENT | IN };
                    let second = Level { generation: 3, bits: PRESENT | OUT };
                    slot.store(1, Some(first));
                    let writer = slot.clone();
                    let writer = thread::spawn(move || writer.store(2, Some(second)));
                    if let Some((value, _)) = slot.load(1) {
                        assert_eq!(value, first);
                    }
                    if let Some((value, _)) = slot.load(2) {
                        assert_eq!(value, second);
                    }
                    writer.join().unwrap();
                    assert_eq!(slot.load(2).unwrap().0, second);
                });
            }

            #[test]
            fn netd_immediate_ring_transfer_cannot_hide_a_live_level() {
                $run(|| {
                    let state = Arc::new((Header::new(), Slot::new(), AtomicBool::new(false)));
                    state.1.store(1, Some(Level { generation: 2, bits: PRESENT | IN }));
                    let w = state.clone();
                    let writer = thread::spawn(move || {
                        w.0.begin(0);
                        w.1.store(1, Some(Level { generation: 3, bits: PRESENT }));
                        w.2.store(true, Ordering::SeqCst);
                        w.0.end(0);
                    });
                    let read = || {
                        let (level, stamp) = state.1.load(1)?;
                        let revision = state.0.stable(level.shard())?;
                        let ring = state.2.load(Ordering::SeqCst);
                        (state.0.stable(level.shard()) == Some(revision) && state.1.matches(stamp))
                            .then_some(level.bits & IN != 0 || ring)
                    };
                    assert_ne!(read(), Some(false));
                    writer.join().unwrap();
                    assert_eq!(read(), Some(true));
                });
            }
        }
    };
}

fn shuttle_run(f: impl Fn() + Send + Sync + 'static) {
    shuttle::check_random(f, 256);
}

checks!(loom_tests, loom, lv, loom::model);
checks!(shuttle_tests, shuttle, sv, super::shuttle_run);
