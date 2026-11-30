//! loom and shuttle tests of lane_ipc2 (see `lane!` in lib.rs).
//!
//! Each body runs the shipped virtual rendezvous table (and later the DVM
//! receive-waiter and shared-word protocols) under both schedulers. The table
//! has 64 slots (a registered rule row): one occupancy word, so the rotated
//! scan of the real 256-slot table is exercised, and a test that needs slot
//! reuse fills the other slots first so the freed slot is the only candidate.

macro_rules! ipc2_concurrency {
    ($name:ident, $tool:ident, $grp:ident, $run:path) => {
        mod $name {
            use crate::lane_ipc2::$grp::ipc2_virtual_table::{VirtualTable, VIRTUAL_SLOT_COUNT};
            use crate::lane_ipc2::$grp::{
                CancelledCallDisposition, EndpointWakeSet, FastEndpointResponseTake, IpcError,
                ReplySchedulingContextCustody,
            };
            use crate::lane_ipc2::$grp::ipc2_wake_generation::{claim_next_generation, publish_armed_generation};
            use crate::lane_ipc::$grp::ipc_ingestion_waiter::IngestionWaiter;
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            /// The table is built on a thread with a large stack: loom's main
            /// coroutine has a small one, and the 64 padded slots do not fit.
            fn new_table() -> Arc<VirtualTable> {
                thread::Builder::new()
                    .stack_size(1 << 20)
                    .spawn(|| Arc::new(VirtualTable::new()))
                    .unwrap()
                    .join()
                    .unwrap()
            }

            fn custody(task: u64) -> Option<ReplySchedulingContextCustody> {
                Some(ReplySchedulingContextCustody::for_test(task))
            }

            /// Reserves a one-byte call for `caller` on endpoint 5; returns the token.
            fn reserve(table: &VirtualTable, caller: u64) -> Option<u64> {
                let mut context = custody(caller);
                let token = table.try_reserve(5, None, 1, caller, 9, 16, 16, &[caller as u8], &mut context);
                assert_eq!(token.is_some(), context.is_none(), "custody moves exactly with the reservation");
                token
            }

            /// Occupies every slot but the next free one, so a retired slot is
            /// the only place a later reservation can land.
            fn fill_except_last(table: &VirtualTable) -> std::vec::Vec<u64> {
                (0..VIRTUAL_SLOT_COUNT - 1).map(|i| reserve(table, 100 + i as u64).unwrap()).collect()
            }

            /// The bitmap bit of a slot is set exactly while the slot is occupied.
            fn assert_bitmap_matches_slots(table: &VirtualTable) {
                for index in 0..VIRTUAL_SLOT_COUNT {
                    let bit = table.occupied[index / 64].load(Ordering::SeqCst) >> (index % 64) & 1 == 1;
                    assert_eq!(bit, table.slots[index].lock().occupied, "slot {index}");
                }
            }

            /// Takes and completes the call at `token` as receiver 9 (state: response ready).
            fn deliver(table: &VirtualTable, token: u64, endpoint: u64) -> Option<ReplySchedulingContextCustody> {
                table.take_request::<16>(token, endpoint, 9, 16).unwrap().unwrap();
                table.complete_reply(token, 9, &[7]).unwrap().completion.scheduling_context
            }

            /// Two reservers on a shared cursor: distinct tokens in distinct
            /// slots, both calls visible, bitmap matches the slots.
            #[test]
            fn ipc2_vr_concurrent_reserves_get_distinct_slots() {
                $run(|| {
                    let table = new_table();
                    let other = {
                        let table = table.clone();
                        thread::spawn(move || reserve(&table, 2))
                    };
                    let mine = reserve(&table, 1).unwrap();
                    let theirs = other.join().unwrap().unwrap();
                    assert_ne!(mine, theirs);
                    assert_eq!(table.reply_diagnostic(mine).unwrap().0, 5);
                    assert_eq!(table.reply_diagnostic(theirs).unwrap().0, 5);
                    assert_eq!(table.occupied_count_estimate(), 2);
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// Two reservers race for the last free slot: one gets the token,
            /// the loser keeps its custody and falls back (`None`).
            #[test]
            fn ipc2_vr_last_slot_goes_to_exactly_one_reserver() {
                $run(|| {
                    let table = new_table();
                    let _held = fill_except_last(&table);
                    let other = {
                        let table = table.clone();
                        thread::spawn(move || reserve(&table, 2))
                    };
                    let mine = reserve(&table, 1);
                    let theirs = other.join().unwrap();
                    assert!(mine.is_some() != theirs.is_some(), "{mine:?} {theirs:?}");
                    assert_eq!(table.occupied_count_estimate(), VIRTUAL_SLOT_COUNT);
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// The receiver completes while the caller's task is cancelled:
            /// the scheduling-context custody reaches exactly one of them.
            #[test]
            fn ipc2_vr_complete_vs_cancel_returns_custody_once() {
                $run(|| {
                    let table = new_table();
                    let token = reserve(&table, 1).unwrap();
                    table.take_request::<16>(token, 5, 9, 16).unwrap().unwrap();
                    let completer = {
                        let table = table.clone();
                        thread::spawn(move || table.complete_reply(token, 9, &[7]))
                    };
                    let cancelled = table.cancel_call(token, 1, |_, _| false);
                    let completed = completer.join().unwrap();
                    let from_complete = completed.as_ref().ok().and_then(|c| c.completion.scheduling_context);
                    let from_cancel = cancelled.as_ref().ok().and_then(|c| c.scheduling_context);
                    assert!(from_complete.is_some() != from_cancel.is_some(), "custody must reach exactly one side");
                    if cancelled.is_ok() {
                        // The cancel retired the call: whatever the completer did, nothing stays live.
                        assert!(table.reply_diagnostic(token).is_none());
                    }
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// A stale token raced against the slot's reuse never reaches the
            /// new call: after the response taker frees the slot and another
            /// task reserves it, the old token is dead and the new call keeps
            /// its own custody.
            #[test]
            fn ipc2_vr_stale_token_never_aliases_a_reused_slot() {
                $run(|| {
                    let table = new_table();
                    let held = fill_except_last(&table);
                    drop(held);
                    let token = reserve(&table, 1).unwrap();
                    assert!(deliver(&table, token, 5).is_some());
                    let taker = {
                        let table = table.clone();
                        thread::spawn(move || table.take_response::<16>(token, 1).is_ok())
                    };
                    let fresh = reserve(&table, 3);
                    assert!(taker.join().unwrap());
                    assert!(table.cancel_call(token, 1, |_, _| false).is_err(), "stale cancel reached a live call");
                    assert!(table.take_response::<16>(token, 1).is_err(), "stale token must stay dead");
                    if let Some(fresh) = fresh {
                        assert_ne!(fresh, token);
                        let (rollback, _) = table.rollback(5, fresh, 3, 9).unwrap();
                        assert_eq!(rollback.scheduling_context, custody(3));
                    }
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// A response taker and a canceller of one delivered call retire it
            /// exactly once between them, whichever runs first.
            #[test]
            fn ipc2_vr_take_vs_cancel_retires_once() {
                $run(|| {
                    let table = new_table();
                    let token = reserve(&table, 1).unwrap();
                    assert!(deliver(&table, token, 5).is_some());
                    let taker = {
                        let table = table.clone();
                        thread::spawn(move || table.take_response::<16>(token, 1).is_ok())
                    };
                    let cancelled = table.cancel_call(token, 1, |_, _| false).is_ok();
                    let taken = taker.join().unwrap();
                    assert!(taken != cancelled, "taken={taken} cancelled={cancelled}");
                    assert!(table.reply_diagnostic(token).is_none());
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// An endpoint failure racing the receiver's reply: exactly one side
            /// owns the terminal state, and the custody moves exactly once.
            #[test]
            fn ipc2_vr_fail_endpoints_vs_complete_owns_the_terminal_state_once() {
                $run(|| {
                    let table = new_table();
                    let token = reserve(&table, 1).unwrap();
                    table.take_request::<16>(token, 5, 9, 16).unwrap().unwrap();
                    let failer = {
                        let table = table.clone();
                        thread::spawn(move || {
                            let mut wake = EndpointWakeSet::default();
                            table.fail_endpoints(&|endpoint| endpoint == 5, IpcError::PeerClosed, &mut wake);
                            wake
                        })
                    };
                    let completed = table.complete_reply(token, 9, &[7]);
                    let wake = failer.join().unwrap();
                    let failed = !wake.callers.is_empty();
                    assert!(completed.is_ok() != failed, "completed={completed:?} failed={failed}");
                    let completion_custody = completed.ok().and_then(|c| c.completion.scheduling_context);
                    assert_eq!(completion_custody.is_some() as usize + wake.contexts.len(), 1);
                    match table.take_response::<16>(token, 1).unwrap() {
                        FastEndpointResponseTake::Response { response_len, .. } => assert!(!failed && response_len == 1),
                        FastEndpointResponseTake::Error(error) => assert!(failed && error == IpcError::PeerClosed),
                        other => panic!("unexpected {other:?}"),
                    }
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// Task teardown scanning the bitmap while the call is consumed and
            /// the slot reused by another task: the dying task's call is retired
            /// once, the other task's call is never cancelled by the scan.
            #[test]
            fn ipc2_vr_teardown_scan_races_take_and_reuse() {
                $run(|| {
                    let table = new_table();
                    let held = fill_except_last(&table);
                    drop(held);
                    let token = reserve(&table, 7).unwrap();
                    assert!(deliver(&table, token, 5).is_some());
                    let scanner = {
                        let table = table.clone();
                        thread::spawn(move || {
                            let mut released = 0usize;
                            let cancelled =
                                table.cancel_calls_for_task(7, &mut |_, _| released += 1, &mut |_, _| false);
                            (cancelled, released)
                        })
                    };
                    let taken = table.take_response::<16>(token, 7).is_ok();
                    let fresh = reserve(&table, 8);
                    let (cancelled, released) = scanner.join().unwrap();
                    // The delivered call already gave its custody back, so a cancel releases none.
                    assert_eq!(released, 0);
                    assert_eq!(cancelled + usize::from(taken), 1, "cancelled={cancelled} taken={taken}");
                    if let Some(fresh) = fresh {
                        let (rollback, _) = table.rollback(5, fresh, 8, 9).unwrap();
                        assert_eq!(rollback.scheduling_context, custody(8));
                    }
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// A cancel of a still queued call reports whether it reclaimed the
            /// request; one raced by the receiver taking it never claims `Queued`
            /// after the take.
            #[test]
            fn ipc2_vr_cancel_vs_take_request_reports_the_true_disposition() {
                $run(|| {
                    let table = new_table();
                    let token = reserve(&table, 1).unwrap();
                    // The endpoint queue: a `settle` that reclaims only while the receiver has not taken it.
                    let queued = Arc::new($tool::sync::Mutex::new(true));
                    let receiver = {
                        let (table, queued) = (table.clone(), queued.clone());
                        thread::spawn(move || {
                            let mut queue = queued.lock().unwrap();
                            if *queue {
                                *queue = false;
                                table.take_request::<16>(token, 5, 9, 16).unwrap().unwrap();
                                true
                            } else {
                                false
                            }
                        })
                    };
                    let cancelled = table
                        .cancel_call(token, 1, |_, _| {
                            let mut queue = queued.lock().unwrap();
                            std::mem::replace(&mut *queue, false)
                        })
                        .unwrap();
                    let received = receiver.join().unwrap();
                    match cancelled.disposition {
                        CancelledCallDisposition::Queued => assert!(!received, "reclaimed a request the receiver holds"),
                        CancelledCallDisposition::InFlight => assert!(received, "nothing was reclaimed yet nobody took the request"),
                    }
                    assert!(table.reply_diagnostic(token).is_none());
                    assert_bitmap_matches_slots(&table);
                });
            }

            /// Two armers claim generations and publish them out of order: the
            /// claims are distinct, the shared word ends at the larger one and
            /// an observer never reads it going down.
            #[test]
            fn ipc2_wake_claims_are_unique_and_the_shared_word_only_rises() {
                $run(|| {
                    let counter = Arc::new(AtomicU64::new(0));
                    let word = Arc::new(AtomicU64::new(0));
                    let armer = {
                        let (counter, word) = (counter.clone(), word.clone());
                        thread::spawn(move || {
                            let g = claim_next_generation(&counter).unwrap();
                            publish_armed_generation(&word, g);
                            g
                        })
                    };
                    let observer = {
                        let word = word.clone();
                        thread::spawn(move || {
                            let first = word.load(Ordering::Acquire);
                            let second = word.load(Ordering::Acquire);
                            assert!(second >= first, "shared word went down {first} -> {second}");
                        })
                    };
                    let mine = claim_next_generation(&counter).unwrap();
                    publish_armed_generation(&word, mine);
                    let theirs = armer.join().unwrap();
                    observer.join().unwrap();
                    assert_ne!(mine, theirs);
                    assert_eq!(mine.max(theirs), 2);
                    assert_eq!(word.load(Ordering::SeqCst), 2);
                    assert_eq!(counter.load(Ordering::SeqCst), 2);
                });
            }

            /// The receive-waiter slot (`dvm_network` `RX_WAITER`): a dead
            /// holder's late release racing the successor's claim never
            /// clears the successor, and the interrupt-side peek sees only
            /// 0 or one of the two ids, the successor once its claim is
            /// published.
            #[test]
            fn ipc2_rx_waiter_late_release_never_clears_the_successor() {
                $run(|| {
                    const DEAD: u64 = 3;
                    const SUCCESSOR: u64 = 4;
                    let slot = Arc::new(IngestionWaiter::new());
                    assert!(slot.arm(DEAD, |_| true));
                    let published = Arc::new(AtomicU64::new(0));
                    let releaser = {
                        let slot = slot.clone();
                        thread::spawn(move || slot.disarm(DEAD))
                    };
                    let irq = {
                        let (slot, published) = (slot.clone(), published.clone());
                        thread::spawn(move || {
                            let claimed = published.load(Ordering::Acquire) == 1;
                            let holder = slot.holder();
                            assert!(holder == 0 || holder == DEAD || holder == SUCCESSOR, "holder {holder}");
                            assert!(!claimed || holder == SUCCESSOR, "published claim not seen: {holder}");
                        })
                    };
                    assert!(slot.arm(SUCCESSOR, |task| task != DEAD));
                    published.store(1, Ordering::Release);
                    releaser.join().unwrap();
                    irq.join().unwrap();
                    assert_eq!(slot.holder(), SUCCESSOR);
                });
            }
        }
    };
}

#[cfg(test)]
ipc2_concurrency!(loom_ipc2, loom, lv, crate::lane_ipc_concurrency::ipc_loom_run);
#[cfg(test)]
ipc2_concurrency!(shuttle_ipc2, shuttle, sv, crate::ring3_concurrency::shuttle_run);
