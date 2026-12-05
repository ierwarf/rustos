//! One initialized process epoch and one slot. The slot models the real
//! relaxed withdrawal/replacement, not the full VMA snapshot.
macro_rules! epoch_model {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_pager_epoch::$variant::{self as lane, pager_rewrite_epoch as epoch};
            use $tool::sync::{Arc, atomic::{AtomicU64, Ordering}};
            use $tool::thread;
            #[test]
            fn rewrite_gap_never_returns_as_stable() {
                let _guard = epoch::REWRITE_EPOCHS.exclusive();
                $run(|| {
                    epoch::REWRITE_EPOCHS.install(lane::AtomicDir(AtomicU64::new(0)));
                    let handle = lane::ProcessHandle::new(0, 1);
                    // 1 = original, 0 = withdrawn, 2 = replacement.
                    let slot = Arc::new(AtomicU64::new(1));
                    let writer_slot = slot.clone();
                    let writer = thread::spawn(move || {
                        let _rewrite = epoch::RangeRewrite::begin(handle).unwrap();
                        writer_slot.store(0, Ordering::Relaxed);
                        writer_slot.store(2, Ordering::Relaxed);
                    });
                    let result = epoch::read_rewrite_epoch(handle, || {
                        Ok(slot.load(Ordering::Relaxed))
                    });
                    assert_ne!(result, Ok(0), "temporary withdrawal escaped epoch validation");
                    writer.join().unwrap();
                    assert_eq!(epoch::read_rewrite_epoch(handle, || Ok(slot.load(Ordering::Relaxed))), Ok(2));
                });
            }
        }
    };
}
epoch_model!(loom_epoch, lv, loom, crate::ring3_concurrency::loom_run);
epoch_model!(shuttle_epoch, sv, shuttle, crate::ring3_concurrency::shuttle_run);
