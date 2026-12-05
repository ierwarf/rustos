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
                    let slot = Arc::new(Slot {
                        link: AtomicU32::new(u32::MAX),
                        payload: $new,
                    });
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
                            } else {
                                0
                            }
                        })
                    });
                    let count: usize = workers
                        .into_iter()
                        .map(|worker| worker.join().unwrap())
                        .sum();
                    assert_eq!(($read)(&slot.payload), count);
                    assert_eq!(free.pop(|_| &slot.link), Some(0));
                    assert_eq!(free.pop(|_| &slot.link), None);
                });
            }
        }
    };
}

reuse_witness!(
    loom_reuse,
    lv,
    loom,
    crate::ring3_concurrency::loom_run,
    loom::cell::UnsafeCell<usize>,
    loom::cell::UnsafeCell::new(0),
    |cell: &loom::cell::UnsafeCell<usize>| cell.with_mut(|p| unsafe { *p += 1 }),
    |cell: &loom::cell::UnsafeCell<usize>| cell.with(|p| unsafe { *p })
);

// Shuttle has no tracked UnsafeCell: use a relaxed atomic payload so a
// broken freelist cannot make the harness itself invoke a data race. Only
// Loom checks payload reference lifetimes and weak memory.
reuse_witness!(
    shuttle_reuse,
    sv,
    shuttle,
    crate::ring3_concurrency::shuttle_run,
    shuttle::sync::atomic::AtomicUsize,
    shuttle::sync::atomic::AtomicUsize::new(0),
    |cell: &shuttle::sync::atomic::AtomicUsize| {
        cell.fetch_add(1, shuttle::sync::atomic::Ordering::Relaxed);
    },
    |cell: &shuttle::sync::atomic::AtomicUsize| cell.load(shuttle::sync::atomic::Ordering::Relaxed)
);

// The production ensure helper is used for both levels. The reduced objects
// stand in for TaskChunk/Task; real Task initialization and growth hooks are
// outside this witness.
macro_rules! directory_witness {
    ($module:ident, $variant:ident, $tool:ident, $run:path, $cell:ty, $init:expr, $read:expr) => {
        mod $module {
            use crate::lane_lf::$variant::lfa_task_slot_protocol::ensure_published;
            use $tool::sync::{
                Arc,
                atomic::{AtomicPtr, AtomicUsize, Ordering},
            };
            use $tool::thread;
            struct Task {
                payload: $cell,
                drops: Arc<AtomicUsize>,
            }
            unsafe impl Sync for Task {}
            impl Drop for Task {
                fn drop(&mut self) {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            struct Chunk {
                slot: AtomicPtr<Task>,
                drops: Arc<AtomicUsize>,
            }
            impl Drop for Chunk {
                fn drop(&mut self) {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            #[test]
            fn task_chunk_and_slot_ensure_race() {
                $run(|| {
                    let dir = Arc::new(AtomicPtr::<Chunk>::new(core::ptr::null_mut()));
                    let cb = Arc::new(AtomicUsize::new(0));
                    let sb = Arc::new(AtomicUsize::new(0));
                    let ca = Arc::new(AtomicUsize::new(0));
                    let cd = Arc::new(AtomicUsize::new(0));
                    let ta = Arc::new(AtomicUsize::new(0));
                    let td = Arc::new(AtomicUsize::new(0));
                    let workers: [_; 2] = core::array::from_fn(|_| {
                        let (dir, cb, sb, ca, cd, ta, td) = (
                            dir.clone(),
                            cb.clone(),
                            sb.clone(),
                            ca.clone(),
                            cd.clone(),
                            ta.clone(),
                            td.clone(),
                        );
                        thread::spawn(move || {
                            let (chunk, _) = ensure_published(&dir, &cb, 0, || {
                                ca.fetch_add(1, Ordering::Relaxed);
                                Some(Box::new(Chunk {
                                    slot: AtomicPtr::new(core::ptr::null_mut()),
                                    drops: cd.clone(),
                                }))
                            })
                            .unwrap();
                            // The winner remains allocated until both workers join.
                            let chunk = unsafe { &*chunk };
                            let (task, _) = ensure_published(&chunk.slot, &sb, 0, || {
                                ta.fetch_add(1, Ordering::Relaxed);
                                Some(Box::new(Task {
                                    payload: ($init)(),
                                    drops: td.clone(),
                                }))
                            })
                            .unwrap();
                            let task_ref = unsafe { &*task };
                            assert_eq!(($read)(&task_ref.payload), 42);
                            assert_eq!(cb.load(Ordering::Acquire), 1);
                            assert_eq!(sb.load(Ordering::Acquire), 1);
                            (chunk as *const Chunk as usize, task as usize)
                        })
                    });
                    let [a, b] = workers.map(|t| t.join().unwrap());
                    assert_eq!(a, b);
                    assert_eq!(cd.load(Ordering::Relaxed) + 1, ca.load(Ordering::Relaxed));
                    assert_eq!(td.load(Ordering::Relaxed) + 1, ta.load(Ordering::Relaxed));
                    unsafe {
                        drop(Box::from_raw(a.1 as *mut Task));
                        drop(Box::from_raw(a.0 as *mut Chunk));
                    }
                    assert_eq!(cd.load(Ordering::Relaxed), ca.load(Ordering::Relaxed));
                    assert_eq!(td.load(Ordering::Relaxed), ta.load(Ordering::Relaxed));
                });
            }
        }
    };
}
directory_witness!(
    loom_directory,
    lv,
    loom,
    crate::ring3_concurrency::loom_run,
    loom::cell::UnsafeCell<usize>,
    || {
        let cell = loom::cell::UnsafeCell::new(0);
        cell.with_mut(|p| unsafe { *p = 42 });
        cell
    },
    |cell: &loom::cell::UnsafeCell<usize>| cell.with(|p| unsafe { *p })
);
directory_witness!(
    shuttle_directory,
    sv,
    shuttle,
    crate::ring3_concurrency::shuttle_run,
    shuttle::sync::atomic::AtomicUsize,
    || shuttle::sync::atomic::AtomicUsize::new(42),
    |cell: &shuttle::sync::atomic::AtomicUsize| cell.load(shuttle::sync::atomic::Ordering::Relaxed)
);
