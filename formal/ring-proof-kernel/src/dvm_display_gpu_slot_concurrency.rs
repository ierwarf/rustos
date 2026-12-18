//! Production GPU atlas slot (`dvm_display/gpu_slot.rs`) against the real
//! transport lifecycle. The tracked cell stands for the shared command-slot
//! payload bytes: it is written by the submitter and wiped by retirement or
//! epoch reset, and Loom reports any unordered overlap. It is not a model of
//! the DVM, MMIO or the completion record.
macro_rules! cases {
    ($module:ident, $tool:ident, $source:ident, $preadmit:expr, $run:expr, $cell:ty, $new:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::{
                dvm_display_gpu_slot::{GpuSlot, RetireClaim, SlotCapability, FREE, SUBMITTED},
                transport_lifecycle::TransportLifecycle,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            struct Payload($cell);
            unsafe impl Sync for Payload {}

            fn capability(tag: u64) -> SlotCapability {
                SlotCapability {
                    generation: tag,
                    sequence: tag + 100,
                    context_id: tag as u32 + 200,
                    context_epoch: tag as u32 + 300,
                    submit_value: tag + 400,
                }
            }

            struct Shared {
                slot: GpuSlot,
                payload: Payload,
            }

            fn submit(shared: &Shared, tag: u64) -> bool {
                if !shared.slot.claim_write() {
                    return false;
                }
                ($write)(&shared.payload.0, tag as usize);
                shared.slot.stage(capability(tag));
                assert!(shared.slot.publish_submitted());
                true
            }

            /// Retires like `query_gpu_atlas_completion`: the staged words are
            /// exactly one submission's and the payload is that submission's.
            fn retire(shared: &Shared) -> Option<u64> {
                match shared.slot.claim_retire() {
                    RetireClaim::Claimed => {
                        let staged = shared.slot.capability();
                        assert!(staged.generation != 0, "retirer observed a cleared capability");
                        assert_eq!(staged, capability(staged.generation), "mixed capability words");
                        assert_eq!(($read)(&shared.payload.0), staged.generation as usize);
                        shared.slot.clear_capability();
                        ($write)(&shared.payload.0, 0);
                        shared.slot.release();
                        Some(staged.generation)
                    }
                    RetireClaim::Free | RetireClaim::Busy => None,
                }
            }

            #[test]
            fn dvm_gpu_slot_publication_exposes_complete_capability() {
                $run(|| {
                    let shared = Arc::new(Shared { slot: GpuSlot::new(), payload: Payload(($new)(0)) });
                    let submitter = shared.clone();
                    let handle = thread::spawn(move || submit(&submitter, 1));
                    let retired = retire(&shared);
                    assert!(handle.join().unwrap());
                    match retired {
                        Some(tag) => {
                            assert_eq!(tag, 1);
                            assert_eq!(shared.slot.state(), FREE);
                            assert_eq!(shared.slot.capability(), SlotCapability::CLEARED);
                        }
                        None => {
                            assert_eq!(shared.slot.state(), SUBMITTED);
                            assert_eq!(shared.slot.capability(), capability(1));
                        }
                    }
                });
            }

            #[test]
            fn dvm_gpu_slot_reuse_cannot_see_or_lose_to_stale_retirement() {
                $run(|| {
                    let shared = Arc::new(Shared { slot: GpuSlot::new(), payload: Payload(($new)(0)) });
                    assert!(submit(&shared, 1));
                    let retirer = shared.clone();
                    let handle = thread::spawn(move || retire(&retirer));
                    // A second submitter may only claim after retirement released FREE,
                    // and then sees the cleared words and payload.
                    let claimed = if shared.slot.claim_write() {
                        assert_eq!(shared.slot.capability(), SlotCapability::CLEARED, "claim saw stale words");
                        assert_eq!(($read)(&shared.payload.0), 0, "claim overtook the payload wipe");
                        ($write)(&shared.payload.0, 2);
                        shared.slot.stage(capability(2));
                        assert!(shared.slot.publish_submitted());
                        true
                    } else {
                        false
                    };
                    let retired = handle.join().unwrap();
                    assert!(!claimed || retired.is_some(), "FREE is reachable only through the single retirer");
                    if claimed {
                        assert_eq!(shared.slot.state(), SUBMITTED);
                        assert_eq!(shared.slot.capability(), capability(2), "stale retirement wiped the new submission");
                        assert_eq!(($read)(&shared.payload.0), 2);
                    } else if retired.is_some() {
                        assert_eq!(shared.slot.state(), FREE);
                        assert_eq!(shared.slot.capability(), SlotCapability::CLEARED);
                    } else {
                        assert_eq!(shared.slot.state(), SUBMITTED);
                        assert_eq!(shared.slot.capability(), capability(1));
                    }
                });
            }

            #[test]
            fn dvm_gpu_slot_two_retirers_claim_once() {
                $run(|| {
                    let shared = Arc::new(Shared { slot: GpuSlot::new(), payload: Payload(($new)(0)) });
                    assert!(submit(&shared, 1));
                    let other = shared.clone();
                    let handle = thread::spawn(move || retire(&other));
                    let mine = retire(&shared);
                    let theirs = handle.join().unwrap();
                    assert!(mine.is_some() as u8 + theirs.is_some() as u8 <= 1, "slot retired twice");
                    if mine.is_some() || theirs.is_some() {
                        assert_eq!(shared.slot.state(), FREE);
                    } else {
                        assert_eq!(shared.slot.state(), SUBMITTED, "a failed claim must not leak the slot");
                    }
                    assert!(matches!(shared.slot.claim_retire(), RetireClaim::Free | RetireClaim::Claimed));
                });
            }

            #[test]
            fn dvm_gpu_slot_failed_delivery_keeps_the_exact_submission_retryable() {
                $run(|| {
                    let shared = Arc::new(Shared { slot: GpuSlot::new(), payload: Payload(($new)(0)) });
                    assert!(submit(&shared, 1));
                    let bad_output = shared.clone();
                    let other = thread::spawn(move || {
                        if bad_output.slot.claim_retire() == RetireClaim::Claimed {
                            assert_eq!(($read)(&bad_output.payload.0), 1);
                            assert_eq!(bad_output.slot.try_deliver_retirement(|| Err(17)), Err(17));
                        }
                    });
                    let concurrent = retire(&shared);
                    other.join().unwrap();
                    let retried = retire(&shared);
                    assert_eq!(concurrent.into_iter().chain(retried).collect::<Vec<_>>(), vec![1]);
                    assert_eq!(shared.slot.state(), FREE);
                });
            }

            #[test]
            fn dvm_gpu_slot_reset_waits_for_every_lifecycle_claim() {
                $run(|| {
                    struct Table {
                        lifecycle: TransportLifecycle,
                        shared: Shared,
                    }
                    // Loom weakens SeqCst to acquire/release, so it cannot exercise the
                    // claim-versus-drain admission Dekker pair (RC11 and Shuttle do): its
                    // claims are admitted before the threads start. Shuttle admits
                    // dynamically inside each thread.
                    let table: &'static Table = Box::leak(Box::new(Table {
                        lifecycle: TransportLifecycle::detached(),
                        shared: Shared { slot: GpuSlot::new(), payload: Payload(($new)(0)) },
                    }));
                    assert!(table.lifecycle.activate(1));
                    let (submit_claim, query_claim) = if $preadmit {
                        (table.lifecycle.try_claim(1), table.lifecycle.try_claim(1))
                    } else {
                        (None, None)
                    };
                    let submit_thread = thread::spawn(move || {
                        let Some(claim) = (if $preadmit { submit_claim } else { table.lifecycle.try_claim(1) }) else {
                            return false;
                        };
                        let done = submit(&table.shared, 1);
                        drop(claim);
                        done
                    });
                    let query_thread = thread::spawn(move || {
                        let Some(claim) = (if $preadmit { query_claim } else { table.lifecycle.try_claim(1) }) else {
                            return None;
                        };
                        let retired = retire(&table.shared);
                        drop(claim);
                        retired
                    });
                    table.lifecycle.request_drain();
                    // Reset is the serialized post-drain owner: it may run only once no
                    // claim is live, and then wipes payload and capability.
                    let mut reset_done = false;
                    let mut attempts = 0;
                    while !reset_done {
                        if table.lifecycle.finish_drain().is_some() {
                            table.shared.slot.clear_capability();
                            ($write)(&table.shared.payload.0, 0);
                            table.shared.slot.release();
                            reset_done = true;
                        } else {
                            attempts += 1;
                            assert!(attempts < 64, "drain never completed");
                            thread::yield_now();
                        }
                    }
                    submit_thread.join().unwrap();
                    query_thread.join().unwrap();
                    assert_eq!(table.shared.slot.state(), FREE);
                    assert_eq!(table.shared.slot.capability(), SlotCapability::CLEARED);
                    assert_eq!(($read)(&table.shared.payload.0), 0);
                    assert!(table.lifecycle.try_claim(1).is_none());
                });
            }
        }
    };
}
cases!(loom_case, loom, loom_src, true, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
}, loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v }));
cases!(shuttle_case, shuttle, shuttle_src, false, |f| shuttle::check_random(f, 1000), shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed));
