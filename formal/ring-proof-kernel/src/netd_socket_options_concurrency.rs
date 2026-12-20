macro_rules! checks {
    ($name:ident, $backend:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_waitset::$variant::netd_socket_options::Slot;
            use $backend::{sync::Arc, thread};

            #[test]
            fn netd_binding_collision_preserves_identity() {
                $run(|| {
                    let slot = Arc::new(Slot::new());
                    let old = [2, 0, 1, 2, 127, 0, 0, 1];
                    let new = [2, 0, 1, 3, 127, 0, 0, 1];
                    slot.store_bound(1, Some(4096), old);
                    let writer = slot.clone();
                    let task = thread::spawn(move || writer.store_bound(2, Some(8192), new));
                    if let Some(name) = slot.local_v4(1) {
                        assert_eq!(name[..8], old);
                    }
                    task.join().unwrap();
                    assert_eq!(slot.local_v4(1), None);
                    assert_eq!(slot.local_v4(2).unwrap()[..8], new);
                });
            }

            #[test]
            fn netd_option_collision_preserves_identity() {
                $run(|| {
                    let slot = Arc::new(Slot::new());
                    slot.store(1, Some(4096));
                    let writer = slot.clone();
                    let task = thread::spawn(move || writer.store(2, Some(8192)));
                    assert!(matches!(slot.load(1), None | Some(4096)));
                    assert!(matches!(slot.load(2), None | Some(8192)));
                    task.join().unwrap();
                    slot.store(1, None);
                    assert_eq!(slot.load(1), None);
                    assert_eq!(slot.load(2), Some(8192));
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
