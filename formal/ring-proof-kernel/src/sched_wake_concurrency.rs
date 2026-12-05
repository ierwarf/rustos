//! Task-slot reuse at the production freelist boundary. The payload represents
//! data reset by a slot owner, not the complete Task teardown protocol.

macro_rules! reuse_witness {
    ($module:ident, $variant:ident, $tool:ident, $run:path, $cell:ty, $new:expr, $update:expr, $read:expr) => {
        mod $module {
            use crate::lane_lf::$variant::lfa_task_slot_protocol::SlotFreelist;
            use $tool::sync::{Arc, atomic::AtomicU32};
            use $tool::thread;

            struct Slot {
                link: AtomicU32,
                payload: $cell,
            }
            // The test accesses the payload only while holding the slot popped
            // from the production freelist, or after both threads have joined.
            unsafe impl Sync for Slot {}

            #[test]
            fn task_slot_reuse_orders_payload_accesses() {
                $run(|| {
                    let slot = Arc::new(Slot { link: AtomicU32::new(u32::MAX), payload: $new });
                    let free = Arc::new(SlotFreelist::new());
                    free.push(0, &slot.link);
                    let workers: [_; 2] = core::array::from_fn(|_| {
                        let (slot, free) = (slot.clone(), free.clone());
                        thread::spawn(move || {
                            if let Some(index) = free.pop(|_| &slot.link) {
                                assert_eq!(index, 0);
                                ($update)(&slot.payload);
                                free.push(index, &slot.link);
                                1
                            } else { 0 }
                        })
                    });
                    let count: usize = workers.into_iter().map(|worker| worker.join().unwrap()).sum();
                    assert_eq!(($read)(&slot.payload), count);
                    assert_eq!(free.pop(|_| &slot.link), Some(0));
                    assert_eq!(free.pop(|_| &slot.link), None);
                });
            }
        }
    };
}

reuse_witness!(loom_reuse, lv, loom, crate::ring3_concurrency::loom_run,
    loom::cell::UnsafeCell<usize>, loom::cell::UnsafeCell::new(0),
    |cell: &loom::cell::UnsafeCell<usize>| cell.with_mut(|p| unsafe { *p += 1 }),
    |cell: &loom::cell::UnsafeCell<usize>| cell.with(|p| unsafe { *p }));

// Shuttle has no tracked UnsafeCell: use a relaxed atomic payload so a
// broken freelist cannot make the harness itself invoke a data race. Only
// Loom checks payload reference lifetimes and weak memory.
reuse_witness!(shuttle_reuse, sv, shuttle, crate::ring3_concurrency::shuttle_run,
    shuttle::sync::atomic::AtomicUsize, shuttle::sync::atomic::AtomicUsize::new(0),
    |cell: &shuttle::sync::atomic::AtomicUsize| { cell.fetch_add(1, shuttle::sync::atomic::Ordering::Relaxed); },
    |cell: &shuttle::sync::atomic::AtomicUsize| cell.load(shuttle::sync::atomic::Ordering::Relaxed));
