//! Actual MM wrappers and registry; the physical page and allocator are not modeled.
macro_rules! grant_claim_custody {
    ($name:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$variant::{self as lane, mm_grant_claim as claim, mm_grant_registry as registry};
            use $tool::thread;
            use $tool::sync::atomic::Ordering;

            #[test]
            fn grant_claim_and_cancel_return_exactly_one_frame() {
                let _grants = lane::FRAME_GRANTS.exclusive();
                let _pool = lane::FAULT_FRAME_POOL.exclusive();
                $run(|| {
                    lane::FRAME_GRANTS.install(registry::FrameGrantTable::new());
                    lane::FAULT_FRAME_POOL.install(registry::FaultFramePool::new());
                    let pool = lane::FAULT_FRAME_POOL.table();
                    let mut next = 0x2000;
                    pool.initialize(|| { let frame = next; next += 0x1000; Some(frame) }, |_| panic!("fill failed")).unwrap();
                    let first = pool.reserve().unwrap();
                    assert_eq!(first, 0x2000);
                    for _ in 1..registry::MAX_PREALLOCATED_PAGER_FAULT_FRAMES {
                        pool.reserve().unwrap();
                    }
                    let binding = registry::FrameGrantBinding {
                        fault_token: 1, process_generation: 3, mm_generation: 5,
                        vma_generation: 7, pager_epoch: 11,
                    };
                    let handle = lane::FRAME_GRANTS.table().publish(0x2000, binding, registry::FRAME_RIGHT_READ, true).unwrap();
                    let take = thread::spawn(move || claim::take_frame_grant(handle, binding, registry::FRAME_RIGHT_READ));
                    let cancel = thread::spawn(move || claim::cancel_frame_grant(handle, binding));
                    let taken = take.join().unwrap();
                    let cancelled = cancel.join().unwrap();
                    assert_ne!(taken.is_ok(), cancelled.is_ok());
                    if let Ok(frame) = taken {
                        assert_eq!(frame.as_u64(), 0x2000);
                        assert_eq!(lane::FAULT_FRAME_POOL.table().available(), 0);
                    } else {
                        assert_eq!(lane::FAULT_FRAME_POOL.table().available(), 1);
                        assert_eq!(lane::FAULT_FRAME_POOL.table().frames[0].load(Ordering::Acquire), 0x2000);
                    }
                    assert!(claim::take_frame_grant(handle, binding, registry::FRAME_RIGHT_READ).is_err());
                });
            }
        }
    };
}
grant_claim_custody!(loom_pager_grant_claim, lv, loom, crate::lane_mm_concurrency::mm_loom_run);
grant_claim_custody!(shuttle_pager_grant_claim, sv, shuttle, crate::ring3_concurrency::shuttle_run);
