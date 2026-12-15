//! Production GUI snapshot slot protocol (`dvm_display/gui_slot.rs`). The tracked
//! cell stands for the slot's shared pixel bytes: the host writer fills it before
//! publication and the DVM reads it before its RELEASE frees the slot; Loom
//! reports any unordered overlap. It is not a model of the DVM, the host record
//! or the doorbell.
macro_rules! cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr, $cell:ty, $new:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::dvm_display_gui_slot::{
                advance_published, newest_ready_generation, reserve, GuiSlot, FREE, READY,
            };
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            struct Pixels($cell);
            unsafe impl Sync for Pixels {}

            struct Pool {
                slots: Vec<GuiSlot>,
                pixels: Vec<Pixels>,
                published: AtomicU64,
            }

            fn pool(count: usize) -> Arc<Pool> {
                Arc::new(Pool {
                    slots: (0..count).map(|_| GuiSlot::new()).collect(),
                    pixels: (0..count).map(|_| Pixels(($new)(0))).collect(),
                    published: AtomicU64::new(0),
                })
            }

            /// The `publish_frame` tail: reserve, copy pixels, win the generation
            /// CAS, publish READY (or abandon and report the loss).
            fn present(pool: &Pool) -> Option<(usize, u64)> {
                let preferred = pool.published.load(Ordering::Acquire);
                let generation = preferred + 2;
                let slot = reserve(&pool.slots, preferred)?;
                ($write)(&pool.pixels[slot].0, generation as usize);
                if !advance_published(&pool.published, preferred, generation) {
                    pool.slots[slot].abandon();
                    return None;
                }
                pool.slots[slot].publish_ready(generation);
                Some((slot, generation))
            }

            /// The `drain_dvm_control` RELEASE path: validate, read the pixels
            /// the DVM was shown, then free.
            fn dvm_release(pool: &Pool, slot: usize, generation: u64) -> bool {
                if !pool.slots[slot].matches_ready(generation) {
                    return false;
                }
                assert_eq!(($read)(&pool.pixels[slot].0), generation as usize, "DVM saw incomplete pixels");
                pool.slots[slot].release_ready();
                true
            }

            #[test]
            fn dvm_gui_slot_publication_exposes_complete_pixels() {
                $run(|| {
                    let pool = pool(2);
                    let host = pool.clone();
                    let handle = thread::spawn(move || present(&host));
                    let mut released = [false; 2];
                    for slot in 0..2 {
                        released[slot] = dvm_release(&pool, slot, 2);
                    }
                    let (slot, _) = handle.join().unwrap().expect("a lone host writer always wins");
                    if released[slot] {
                        assert_eq!(pool.slots[slot].state(), FREE);
                        assert_eq!(pool.slots[slot].live_generation(), 0);
                        assert_eq!(pool.slots[slot].content_generation(), 2, "pixel generation is retained");
                    } else {
                        assert_eq!(pool.slots[slot].state(), READY);
                        assert_eq!(pool.slots[slot].live_generation(), 2);
                        assert_eq!(newest_ready_generation(&pool.slots), 2);
                    }
                });
            }

            #[test]
            fn dvm_gui_slot_reclaim_cannot_overtake_dvm_release() {
                $run(|| {
                    let pool = pool(1);
                    assert_eq!(present(&pool), Some((0, 2)));
                    let dvm = pool.clone();
                    let handle = thread::spawn(move || dvm_release(&dvm, 0, 2));
                    // With one slot the host can only reclaim it after the release freed it.
                    let next = present(&pool);
                    let released = handle.join().unwrap();
                    match next {
                        Some((0, 4)) => {
                            assert!(released, "the slot was reclaimed without a validated release");
                            assert_eq!(pool.slots[0].state(), READY);
                            assert_eq!(pool.slots[0].live_generation(), 4);
                            assert_eq!(($read)(&pool.pixels[0].0), 4);
                        }
                        Some(_) => unreachable!("one slot"),
                        None => {
                            // Backpressure: the slot was still READY (or being released) at claim time.
                            assert_eq!(pool.published.load(Ordering::Acquire), 2);
                            if released {
                                assert_eq!(pool.slots[0].state(), FREE);
                            } else {
                                assert_eq!(pool.slots[0].state(), READY);
                            }
                        }
                    }
                });
            }

            #[test]
            fn dvm_gui_slot_second_writer_loses_and_abandons_cleanly() {
                $run(|| {
                    let pool = pool(2);
                    let other = pool.clone();
                    let handle = thread::spawn(move || present(&other));
                    let mine = present(&pool);
                    let theirs = handle.join().unwrap();
                    // Overlapping writers both read preferred = 0 and the CAS picks one; writers that
                    // do not overlap publish the consecutive generations 2 and 4. Never the same one twice.
                    let wins: Vec<(usize, u64)> = [mine, theirs].into_iter().flatten().collect();
                    assert!(!wins.is_empty());
                    if wins.len() == 2 {
                        assert!(wins[0].0 != wins[1].0, "two publications share a slot");
                        assert!(wins[0].1 != wins[1].1, "two hosts published the same generation");
                    }
                    let newest = wins.iter().map(|win| win.1).max().unwrap();
                    assert_eq!(pool.published.load(Ordering::Acquire), newest);
                    let mut ready = 0;
                    for (index, slot) in pool.slots.iter().enumerate() {
                        match slot.state() {
                            READY => {
                                ready += 1;
                                assert!(wins.iter().any(|win| win.0 == index && win.1 == slot.live_generation()));
                                assert_eq!(slot.content_generation(), slot.live_generation());
                            }
                            FREE => {
                                // An abandoned or unused slot is never an incremental base.
                                assert_eq!(slot.live_generation(), 0);
                                assert_eq!(slot.content_generation(), 0, "abandoned slot kept a content generation");
                            }
                            other => panic!("leaked WRITING claim: {other}"),
                        }
                    }
                    assert_eq!(ready, wins.len());
                });
            }

            #[test]
            fn dvm_gui_slot_stale_release_cannot_free_republished_slot() {
                $run(|| {
                    let pool = pool(1);
                    assert_eq!(present(&pool), Some((0, 2)));
                    let host = pool.clone();
                    // After the first release the host republishes generation 4.
                    let handle = thread::spawn(move || present(&host));
                    assert!(dvm_release(&pool, 0, 2));
                    // A replayed RELEASE for the old generation must not free the slot,
                    // whether the republication is in flight or finished.
                    assert!(!dvm_release(&pool, 0, 2), "stale generation released a slot");
                    match handle.join().unwrap() {
                        Some((0, 4)) => {
                            assert_eq!(pool.slots[0].state(), READY);
                            assert_eq!(pool.slots[0].live_generation(), 4);
                            assert_eq!(($read)(&pool.pixels[0].0), 4);
                        }
                        Some(_) => unreachable!("one slot"),
                        None => assert_eq!(pool.slots[0].state(), FREE),
                    }
                });
            }
        }
    };
}
cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
}, loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v }));
cases!(shuttle_case, shuttle, shuttle_src, |f| shuttle::check_random(f, 1000), shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed));
