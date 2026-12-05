//! The Arc pins the allocation, not a descriptor reference: acquisition races
//! the last descriptor release exactly as a lookup/dup could. Registry and fd
//! table serialization, wake delivery, and object destruction are not modeled.
macro_rules! local_description {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_hal_sync::$variant::hal_local_wait::LocalDescription;
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn hal_local_description_close_races_acquire() {
                $run(|| {
                    let description = Arc::new(LocalDescription::new(7, false));
                    let other = description.clone();
                    let acquire = thread::spawn(move || {
                        if other.try_acquire() {
                            assert!(!other.is_closed(), "a held descriptor cannot be closed");
                            other.release()
                        } else {
                            assert!(other.is_closed());
                            false
                        }
                    });
                    let initial_last = description.release();
                    let acquired_last = acquire.join().unwrap();
                    assert_ne!(initial_last, acquired_last, "exactly one release closes");
                    assert!(description.is_closed());
                    assert!(!description.try_acquire(), "zero is terminal");
                });
            }
        }
    };
}
local_description!(loom_hal_sync, lv, loom, crate::ring3_concurrency::loom_run);
local_description!(shuttle_hal_sync, sv, shuttle, crate::ring3_concurrency::shuttle_run);
