//! loom and shuttle tests of lane_mmstk (see `lane!` in lib.rs): the kernel stack
//! allocator's lock-free words and the per-process PAGE_GUARD table.
//!
//! Both are exercised through the production source files (`kernel_stack/protocol.rs`,
//! `guard_pages/table.rs`). loom explores weak-memory outcomes, shuttle explores
//! more schedules; neither models the `SeqCst` store-buffering edge of the guard
//! epoch (see the `guard-pages-epoch` herd7 pair for that).

macro_rules! mmstk_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mmstk::$src::mm_eof_guard_cell::GuardFrameCell;
            use crate::lane_mmstk::$src::mm_guard_table::{GuardOwner, PAGE_SIZE, ProcessGuardTable};
            use crate::lane_mmstk::$src::mmstk_protocol::{SLOT_ACTIVE, SlotMeta, ensure_chunk};
            use $tool::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            // ------------------------------------------------------------------
            // PAGE_GUARD table
            // ------------------------------------------------------------------

            const OA: GuardOwner = GuardOwner { process_generation: 1, mm_generation: 1 };
            const OB: GuardOwner = GuardOwner { process_generation: 2, mm_generation: 2 };
            /// One 64-page slot.
            const SPAN: u64 = 64 * PAGE_SIZE;

            /// A reader the epoch admits sees one table state: the writer's range over
            /// two slots (one recycled from owner A, one fresh) is armed in both slots
            /// or in neither, and A's stale bit for page 0 never shows up under B.
            #[test]
            fn guard_reader_never_sees_a_partial_set_range() {
                $run(|| {
                    let table = Arc::new(ProcessGuardTable::empty());
                    // Owner A arms page 0 of chunk 0; the writer then re-arms the same
                    // slot for B (A is a dead incarnation) plus a second slot.
                    assert!(table.set_range(OA, 0, PAGE_SIZE));
                    let last = SPAN - PAGE_SIZE;
                    let writer = {
                        let table = table.clone();
                        thread::spawn(move || assert!(table.set_range(OB, last, SPAN + PAGE_SIZE)))
                    };
                    let seen = table.with_reader(|| {
                        (
                            table.page_state(OB, last, false),
                            table.page_state(OB, SPAN, false),
                            table.page_state(OB, 0, false),
                        )
                    });
                    if let Some((tail, head, stale)) = seen {
                        assert_eq!(tail, head, "reader saw a half-armed two-slot range");
                        assert!(!stale, "reader saw the previous owner's bit under the new owner");
                    }
                    writer.join().unwrap();
                    let after = table.with_reader(|| {
                        (
                            table.page_state(OB, last, false),
                            table.page_state(OB, SPAN, false),
                            table.page_state(OB, 0, false),
                        )
                    });
                    assert_eq!(after, Some((true, true, false)));
                });
            }

            /// Arming a range that needs a new directory chunk (slot 2 of 2-slot chunks)
            /// while a reader scans: a slot below the published bound is always
            /// reachable, so the reader never sees the range partly armed.
            #[test]
            fn guard_directory_growth_never_hides_a_published_slot() {
                $run(|| {
                    let table = Arc::new(ProcessGuardTable::empty());
                    let writer = {
                        let table = table.clone();
                        thread::spawn(move || assert!(table.set_range(OA, 0, 2 * SPAN + PAGE_SIZE)))
                    };
                    let seen = table.with_reader(|| {
                        (
                            table.page_state(OA, 0, false),
                            table.page_state(OA, SPAN, false),
                            table.page_state(OA, 2 * SPAN, false),
                        )
                    });
                    if let Some((a, b, c)) = seen {
                        assert!(a == b && b == c, "reader saw {a} {b} {c}: a published slot was skipped");
                    }
                    writer.join().unwrap();
                    assert_eq!(table.check_range(OA, 0, 2 * SPAN + PAGE_SIZE), Some(true));
                    assert_eq!(table.check_or_consume(OA, 2 * SPAN, true), Some(true));
                });
            }

            /// Two #PF consumers race a writer clearing the page they consume.
            #[test]
            fn guard_consume_is_one_shot_against_a_racing_clear() {
                $run(|| {
                    let table = Arc::new(ProcessGuardTable::empty());
                    assert!(table.set_range(OA, 0, 2 * PAGE_SIZE));
                    let taken = Arc::new(AtomicUsize::new(0));
                    let mut consumers = Vec::new();
                    for _ in 0..2 {
                        let table = table.clone();
                        let taken = taken.clone();
                        consumers.push(thread::spawn(move || {
                            if table.check_or_consume(OA, 0, true) == Some(true) {
                                taken.fetch_add(1, Ordering::Relaxed);
                            }
                        }));
                    }
                    let writer = {
                        let table = table.clone();
                        thread::spawn(move || table.clear_range(OA, 0, PAGE_SIZE))
                    };
                    for consumer in consumers {
                        consumer.join().unwrap();
                    }
                    writer.join().unwrap();
                    assert!(taken.load(Ordering::Relaxed) <= 1, "one guard bit consumed twice");
                    assert_eq!(table.check_or_consume(OA, 0, false), Some(false));
                    assert_eq!(table.check_or_consume(OA, PAGE_SIZE, false), Some(true));
                });
            }

            // ------------------------------------------------------------------
            // Kernel stack words
            // ------------------------------------------------------------------

            /// A #PF/#DF reader that observes `SLOT_ACTIVE` observes the binding that
            /// was stored before the Release publication.
            #[test]
            fn kstack_slot_meta_publishes_binding_before_active() {
                $run(|| {
                    let meta = Arc::new(SlotMeta::vacant());
                    let allocator = {
                        let meta = meta.clone();
                        thread::spawn(move || meta.publish_active(7, 3, 64 * 1024, 8))
                    };
                    let snap = meta.snapshot();
                    if snap.state == SLOT_ACTIVE {
                        assert_eq!(snap.task_id, 7);
                        assert_eq!(snap.task_slot, 3);
                        assert_eq!(snap.usable_len, 64 * 1024);
                        assert_eq!(snap.committed_pages, 8);
                    }
                    allocator.join().unwrap();
                    assert_eq!(meta.snapshot().state, SLOT_ACTIVE);
                });
            }

            /// Two first users of the process-wide EOF guard frame race to publish
            /// theirs while a third CPU reads the cell (a mapping path or `#PF`).
            #[test]
            fn eof_guard_frame_is_published_once_zeroed_and_losers_are_released() {
                $run(|| {
                    struct Shared {
                        cell: GuardFrameCell,
                        content: [AtomicU64; 2],
                        released: Mutex<Vec<u64>>,
                    }
                    let shared = Arc::new(Shared {
                        cell: GuardFrameCell::new(),
                        content: [AtomicU64::new(0xDEAD), AtomicU64::new(0xDEAD)],
                        released: Mutex::new(Vec::new()),
                    });
                    fn first_use(shared: &Shared, frame: u64) -> u64 {
                        shared
                            .cell
                            .get_or_publish(
                                || {
                                    shared.content[(frame >> 12) as usize - 1].store(0, Ordering::Relaxed); // zeroed
                                    Some(frame)
                                },
                                |lost| shared.released.lock().unwrap().push(lost),
                            )
                            .expect("make succeeded")
                    }
                    let a = {
                        let shared = shared.clone();
                        thread::spawn(move || first_use(&shared, 0x1000))
                    };
                    let b = {
                        let shared = shared.clone();
                        thread::spawn(move || first_use(&shared, 0x2000))
                    };
                    let reader = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let seen = shared.cell.get();
                            if seen != 0 {
                                assert_eq!(
                                    shared.content[(seen >> 12) as usize - 1].load(Ordering::Relaxed),
                                    0,
                                    "guard frame visible before it was zeroed"
                                );
                            }
                        })
                    };
                    reader.join().unwrap();
                    let (fa, fb) = (a.join().unwrap(), b.join().unwrap());
                    assert_eq!(fa, fb, "callers disagree on the guard frame");
                    assert_eq!(shared.cell.get(), fa);
                    let released = shared.released.lock().unwrap().clone();
                    // Either both built a frame (one lost) or the second saw the first's.
                    assert!(released.len() <= 1);
                    assert!(released.iter().all(|&frame| frame != fa), "the published frame was released");
                });
            }

            struct Probe {
                value: AtomicU64,
                drops: Arc<AtomicUsize>,
            }
            impl Drop for Probe {
                fn drop(&mut self) {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                }
            }

            /// Two allocators race to publish the metadata chunk of one slot range.
            #[test]
            fn kstack_meta_chunk_race_publishes_one_chunk_and_frees_the_loser() {
                $run(|| {
                    let cell = Arc::new(AtomicPtr::<Probe>::new(core::ptr::null_mut()));
                    let drops = Arc::new(AtomicUsize::new(0));
                    let built = Arc::new(AtomicUsize::new(0));
                    let racers: Vec<_> = (0..2)
                        .map(|_| {
                            let cell = cell.clone();
                            let drops = drops.clone();
                            let built = built.clone();
                            thread::spawn(move || {
                                let ptr = ensure_chunk(&cell, || {
                                    built.fetch_add(1, Ordering::Relaxed);
                                    let chunk = Box::new(Probe { value: AtomicU64::new(0), drops });
                                    chunk.value.store(77, Ordering::Relaxed);
                                    chunk
                                });
                                // SAFETY: published chunks stay allocated until the test frees them.
                                assert_eq!(unsafe { &*ptr }.value.load(Ordering::Relaxed), 77);
                                ptr as usize
                            })
                        })
                        .collect();
                    let ptrs: Vec<usize> = racers.into_iter().map(|racer| racer.join().unwrap()).collect();
                    assert_eq!(ptrs[0], ptrs[1], "two chunks published for one slot range");
                    // Every candidate but the published one is freed, and only those.
                    let built = built.load(Ordering::Relaxed);
                    assert!((1..=2).contains(&built));
                    assert_eq!(drops.load(Ordering::Relaxed), built - 1, "a loser leaked or the winner was freed");
                    // SAFETY: both racers are done; reclaim the published chunk.
                    drop(unsafe { Box::from_raw(ptrs[0] as *mut Probe) });
                    assert_eq!(drops.load(Ordering::Relaxed), built);
                });
            }
        }
    };
}

mmstk_concurrency!(loom_mmstk, loom, lv, crate::lane_mm2_concurrency::mm2_loom_run);
mmstk_concurrency!(shuttle_mmstk, shuttle, sv, crate::ring3_concurrency::shuttle_run);
