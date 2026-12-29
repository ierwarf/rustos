//! loom and shuttle tests of the real lock-free protocols of lane_lf.
//!
//! One body per protocol, two schedulers (`lf_charge_concurrency!`): loom
//! enumerates the interleavings and weak-memory outcomes, shuttle samples deep
//! random schedules. Production singletons are retargeted to a `ProofTable`
//! the model installs before it spawns a thread.

macro_rules! lf_charge_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lf_charge as pages;
            use crate::lane_lf::$variant::lf_kmem_charge as bytes;
            use $tool::thread;

            /// Root (limit 1) with one child. Two children race for the last page.
            fn pages_hierarchy() {
                pages::STOCK_CONFIG_GEN.install(pages::fresh_config_gen());
                pages::LEAF_STOCK.install(pages::fresh_leaf_stock());
                pages::STOCK_DRAIN.install(pages::fresh_stock_drain());
                pages::GROUPS.install(pages::fresh_groups());
                pages::init_group(0, None);
                pages::init_group(1, Some(0));
                pages::set_limit(0, 1);
            }

            fn bytes_hierarchy() {
                bytes::GROUPS.install(bytes::fresh_groups());
                bytes::TOTAL_GROUPS.install(bytes::fresh_total_groups());
                bytes::init_group(0, None);
                bytes::init_group(1, Some(0));
                bytes::set_limit(bytes::Class::HandleTable, 0, 1);
            }

            /// The child is charged before the root, so both racers charge the
            /// child and one is refused at the root and rolls back. The root
            /// must never be observed above its limit, exactly one racer wins,
            /// and nothing is left charged for the loser.
            #[test]
            fn racing_admissions_never_exceed_the_ancestor_limit() {
                let _serial = pages::GROUPS.exclusive();
                $run(|| {
                    pages_hierarchy();
                    let a = thread::spawn(|| pages::try_charge(1, 1));
                    let b = thread::spawn(|| pages::try_charge(1, 1));
                    let watcher = thread::spawn(|| {
                        for _ in 0..2 {
                            assert!(pages::usage(0) <= 1, "root usage passed its limit");
                        }
                    });
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    watcher.join().unwrap();
                    assert!(a ^ b, "exactly one racer takes the last page");
                    assert_eq!(pages::usage(0), 1);
                    assert_eq!(pages::usage(1), 1, "the loser's speculative charge was rolled back");
                });
            }

            /// A refused charge rolls back with an unconditional subtraction of
            /// what it added; a concurrent charge and refund of the same child
            /// must not make that subtraction underflow or lose the refund.
            #[test]
            fn rollback_of_a_refused_charge_composes_with_a_concurrent_refund() {
                let _serial = pages::GROUPS.exclusive();
                $run(|| {
                    pages_hierarchy();
                    pages::charge(0, 1);
                    let refused = thread::spawn(|| pages::try_charge(1, 1));
                    let other = thread::spawn(|| {
                        pages::charge(1, 1);
                        pages::uncharge(1, 1);
                    });
                    assert!(!refused.join().unwrap(), "the root is already full");
                    other.join().unwrap();
                    assert_eq!(pages::usage(1), 0, "no speculative page survives");
                    assert_eq!(pages::usage(0), 1);
                });
            }

            /// `release` follows the final `uncharge` of an object: a job-slot
            /// reuse check that observes no retainer must also observe the
            /// drained usage, even though the counters are relaxed.
            #[test]
            fn retainer_release_publishes_the_drained_usage() {
                let _serial = pages::GROUPS.exclusive();
                $run(|| {
                    pages_hierarchy();
                    pages::retain(1);
                    pages::charge(1, 1);
                    let releaser = thread::spawn(|| {
                        pages::uncharge(1, 1);
                        pages::release(1);
                    });
                    let reuse = thread::spawn(|| {
                        if pages::retainers(1) == 0 {
                            assert_eq!(pages::usage(1), 0, "reuse saw the release but not the uncharge");
                        }
                    });
                    releaser.join().unwrap();
                    reuse.join().unwrap();
                    assert_eq!(pages::retainers(1), 0);
                });
            }

            /// The byte meter is the same protocol per class.
            #[test]
            fn kmem_racing_admissions_never_exceed_the_ancestor_limit() {
                let _serial = bytes::GROUPS.exclusive();
                $run(|| {
                    bytes_hierarchy();
                    let class = bytes::Class::HandleTable;
                    let a = thread::spawn(move || bytes::try_charge(class, 1, 1));
                    let b = thread::spawn(move || bytes::try_charge(class, 1, 1));
                    let watcher = thread::spawn(move || {
                        for _ in 0..2 {
                            assert!(bytes::usage(class, 0) <= 1, "root bytes passed their limit");
                        }
                    });
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    watcher.join().unwrap();
                    assert!(a ^ b, "exactly one racer takes the last byte");
                    assert_eq!(bytes::usage(class, 0), 1);
                    assert_eq!(bytes::usage(class, 1), 1, "the loser's speculative charge was rolled back");
                    assert_eq!(bytes::total_usage(1), 1);
                });
            }

            #[test]
            fn kmem_rollback_composes_with_a_concurrent_refund() {
                let _serial = bytes::GROUPS.exclusive();
                $run(|| {
                    bytes_hierarchy();
                    let class = bytes::Class::HandleTable;
                    bytes::charge_forced(class, 0, 1);
                    let refused = thread::spawn(move || bytes::try_charge(class, 1, 1));
                    let other = thread::spawn(move || {
                        bytes::charge_forced(class, 1, 1);
                        bytes::uncharge(class, 1, 1);
                    });
                    assert!(!refused.join().unwrap(), "the root is already full");
                    other.join().unwrap();
                    assert_eq!(bytes::usage(class, 1), 0, "no speculative byte survives");
                    assert_eq!(bytes::total_usage(1), 0);
                });
            }

            #[test]
            fn kmem_total_limit_blocks_cross_class_race_and_rolls_back() {
                let _serial = bytes::GROUPS.exclusive();
                $run(|| {
                    bytes::GROUPS.install(bytes::fresh_groups());
                    bytes::TOTAL_GROUPS.install(bytes::fresh_total_groups());
                    bytes::init_group(0, None);
                    bytes::init_group(1, Some(0));
                    bytes::set_total_limit(0, 1);
                    let a = thread::spawn(|| bytes::try_charge(bytes::Class::HandleTable, 1, 1));
                    let b = thread::spawn(|| bytes::try_charge(bytes::Class::Vma, 1, 1));
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert!(a ^ b, "exactly one class wins the final total byte");
                    assert_eq!(bytes::total_usage(0), 1);
                    assert_eq!(bytes::total_usage(1), 1);
                    assert_eq!(
                        bytes::usage(bytes::Class::HandleTable, 1)
                            + bytes::usage(bytes::Class::Vma, 1),
                        1,
                        "losing class rolled back cleanly"
                    );
                });
            }
        }
    };
}

// Loom only: shuttle 0.9.1 implements `fetch_update` as one scheduling point
// followed by the closure and an unconditional store, so the atomic `limit` load
// inside `try_charge`'s closure lets another task interleave and loses an update
// the hardware CAS loop (and loom) would retry. That is a tool artifact, not a
// production race, and would only produce false failures.
lf_charge_concurrency!(loom_lf_charge, lv, loom, crate::ring3_concurrency::loom_run);

macro_rules! lf_pin_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::ProofProcessHandle;
            use crate::lane_ps::$variant::lf_pin_owner as pins;
            use $tool::thread;

            fn fresh_slot(generation: u32) {
                pins::PINS.install(pins::fresh_pins());
                pins::REAP_PENDING.install($tool::sync::atomic::AtomicBool::new(false));
                assert!(pins::ensure_slot_storage(0));
                pins::bind(0, generation);
            }

            /// `close` is the reaper's close-before-zero; the last `release`
            /// of a closed object is the only other thing that may start the
            /// reap. A reap that nobody starts leaks the process object, two
            /// starts free it twice.
            #[test]
            fn pin_close_and_release_signal_exactly_one_reaper() {
                let _serial = pins::PINS.exclusive();
                $run(|| {
                    fresh_slot(1);
                    let handle = ProofProcessHandle::new(0, 1);
                    let holder = thread::spawn(move || {
                        let pin = pins::pin(handle);
                        let pinned = pin.is_some();
                        drop(pin);
                        pinned
                    });
                    let reaper = thread::spawn(|| pins::close(0, 1));
                    let pinned = holder.join().unwrap();
                    let immediate = reaper.join().unwrap();
                    let notified = pins::take_reap_notification();
                    assert!(immediate ^ notified, "pinned={pinned} immediate={immediate} notified={notified}");
                    assert!(!pinned || !immediate || !notified);
                });
            }

            #[test]
            fn two_holders_and_a_reaper_signal_exactly_one_reaper() {
                let _serial = pins::PINS.exclusive();
                $run(|| {
                    fresh_slot(1);
                    let handle = ProofProcessHandle::new(0, 1);
                    let holder = move || {
                        let pin = pins::pin(handle);
                        drop(pin);
                    };
                    let first = thread::spawn(holder);
                    let second = thread::spawn(holder);
                    let immediate = pins::close(0, 1);
                    first.join().unwrap();
                    second.join().unwrap();
                    let notified = pins::take_reap_notification();
                    assert!(immediate ^ notified, "immediate={immediate} notified={notified}");
                });
            }

            /// The old tenant's handle must not be able to take a reference on
            /// the slot once the reaper has closed it and a new tenant is bound.
            #[test]
            fn a_stale_handle_never_pins_a_rebound_slot() {
                let _serial = pins::PINS.exclusive();
                $run(|| {
                    fresh_slot(1);
                    let stale = ProofProcessHandle::new(0, 1);
                    let holder = thread::spawn(move || pins::pin(stale).is_some());
                    let reaper = thread::spawn(|| {
                        if pins::close(0, 1) {
                            pins::bind(0, 2);
                            true
                        } else {
                            false
                        }
                    });
                    // A pin taken before the close is legitimate: it is released
                    // before the reaper may rebind, or it makes `close` refuse.
                    let _ = holder.join().unwrap();
                    let rebound = reaper.join().unwrap();
                    if rebound {
                        assert!(pins::pin(stale).is_none(), "a stale generation pinned the rebound slot");
                        let current = pins::pin(ProofProcessHandle::new(0, 2)).expect("new tenant pins");
                        assert!(!pins::close(0, 2), "the new tenant holds one pin");
                        drop(current);
                        assert!(pins::take_reap_notification());
                    }
                });
            }
        }
    };
}

lf_pin_concurrency!(loom_lf_pin, lv, loom, crate::ring3_concurrency::loom_run);
lf_pin_concurrency!(shuttle_lf_pin, sv, shuttle, crate::ring3_concurrency::shuttle_run);

macro_rules! lf_pager_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lf_pager_fault::{
                PagerFaultState, PagerFaultTable, PagerFaultWaiterTable,
            };
            use $tool::sync::Arc;
            use $tool::thread;
            use rustos_user_abi::pager::{
                PAGER_FAULT_ABI_VERSION, PagerEndpointCapabilityWire, PagerFaultRequestWire,
                PagerObjectIdentityWire, VM_ACCESS_READ, VM_OBJECT_ANONYMOUS, VM_PROT_READ,
            };

            const PAGER: u64 = 101;

            fn request() -> PagerFaultRequestWire {
                PagerFaultRequestWire {
                    version: PAGER_FAULT_ABI_VERSION,
                    access: VM_ACCESS_READ,
                    fault_flags: 0,
                    reserved0: 0,
                    fault_token: 0,
                    process_handle: 7,
                    process_generation: 11,
                    task_id: 13,
                    task_generation: 17,
                    mm_generation: 19,
                    vma_generation: 23,
                    virtual_address: 0x4000,
                    object_offset: 0,
                    deadline_ns: 29,
                    scheduling_domain: 31,
                    charge_token: 37,
                    object: PagerObjectIdentityWire {
                        object_type: VM_OBJECT_ANONYMOUS,
                        reserved0: 0,
                        rights: VM_PROT_READ,
                        backing_service: 0,
                        slot: 41,
                        generation: 43,
                        pager_epoch: 47,
                        backing_generation: 53,
                    },
                    reserved1: [0; 2],
                }
            }

            fn endpoint() -> PagerEndpointCapabilityWire {
                PagerEndpointCapabilityWire { slot: 59, generation: 61, rights: 1 }
            }

            fn reserve(table: &PagerFaultTable) -> u64 {
                table
                    .reserve_with_dispatch_grant(request(), endpoint(), true, |_, _| Ok((0xfeed, VM_PROT_READ)))
                    .expect("reserve")
                    .token
            }

            fn dispatched(table: &PagerFaultTable) -> u64 {
                let token = reserve(table);
                table.mark_blocked(token).expect("block");
                let taken = table.take_next_dispatchable_for_pager(PAGER, endpoint()).expect("dispatch");
                assert_eq!(taken.token, token);
                token
            }

            #[test]
            fn reply_and_cancellation_elect_one_terminal_authority() {
                $run(|| {
                    let table = Arc::new(PagerFaultTable::new());
                    let token = dispatched(&table);
                    let reply = {
                        let table = table.clone();
                        thread::spawn(move || table.claim_reply_from_pager(token, PAGER).is_ok())
                    };
                    let cancel = {
                        let table = table.clone();
                        thread::spawn(move || {
                            table.claim_cancellation(token, PagerFaultState::DispatchedToPager).is_ok()
                        })
                    };
                    let (reply, cancel) = (reply.join().unwrap(), cancel.join().unwrap());
                    assert!(reply ^ cancel, "reply={reply} cancel={cancel}");
                    let expected = if reply { PagerFaultState::ReplyClaimed } else { PagerFaultState::CancelClaimed };
                    assert_eq!(table.snapshot(token).unwrap().state, expected);
                    table.release(token, expected).expect("the winner frees the slot");
                    assert!(table.snapshot(token).is_err());
                });
            }

            #[test]
            fn two_pagers_never_dispatch_one_fault_twice() {
                $run(|| {
                    let table = Arc::new(PagerFaultTable::new());
                    let token = reserve(&table);
                    table.mark_blocked(token).expect("block");
                    let worker = |id: u64| {
                        let table = table.clone();
                        thread::spawn(move || table.take_next_dispatchable_for_pager(id, endpoint()).map(|r| (id, r)))
                    };
                    let (first, second) = (worker(PAGER), worker(PAGER + 1));
                    let (first, second) = (first.join().unwrap(), second.join().unwrap());
                    let (winner, loser) = match (first, second) {
                        (Some(win), None) => (win, PAGER + 1),
                        (None, Some(win)) => (win, PAGER),
                        other => panic!("exactly one worker dispatches: {other:?}"),
                    };
                    assert_eq!(winner.1.token, token);
                    assert_eq!(winner.1.dispatch_owner_task_id, winner.0);
                    assert!(table.claim_reply_from_pager(token, loser).is_err(), "only the dispatched worker replies");
                    assert!(table.claim_reply_from_pager(token, winner.0).is_ok());
                });
            }

            /// `release` clears the payload (Relaxed) and then frees the slot
            /// (Release); the next reservation claims it with Acquire and writes
            /// its own payload. If the clear could land after the new writes, the
            /// next generation's request would be zeroed under it.
            #[test]
            fn a_late_clear_never_clobbers_the_next_generation() {
                $run(|| {
                    let table = Arc::new(PagerFaultTable::new());
                    let stale = dispatched(&table);
                    table.claim_cancellation(stale, PagerFaultState::DispatchedToPager).expect("cancel");
                    let freer = {
                        let table = table.clone();
                        thread::spawn(move || table.release(stale, PagerFaultState::CancelClaimed).is_ok())
                    };
                    let next = {
                        let table = table.clone();
                        thread::spawn(move || {
                            table
                                .reserve_with_dispatch_grant(request(), endpoint(), true, |_, _| Ok((0xfeed, VM_PROT_READ)))
                                .ok()
                        })
                    };
                    assert!(freer.join().unwrap(), "the cancel winner frees its own slot");
                    if let Some(next) = next.join().unwrap() {
                        let live = table.snapshot(next.token).expect("the new generation is live");
                        assert_eq!(live.state, PagerFaultState::FaultPending);
                        assert_eq!(live.endpoint, endpoint());
                        assert_eq!(live.zeroed_frame_capability, 0xfeed);
                        assert_eq!(live.request.task_id, 13, "the old generation's clear zeroed the new request");
                        assert_eq!(live.request.virtual_address, 0x4000);
                    }
                });
            }

            /// Every token entry point refuses the old generation while the next
            /// one is being published, and none of them disturbs it.
            #[test]
            fn a_stale_token_is_refused_by_every_entry_point() {
                $run(|| {
                    let table = Arc::new(PagerFaultTable::new());
                    let stale = dispatched(&table);
                    table.claim_reply_from_pager(stale, PAGER).expect("reply");
                    table.release(stale, PagerFaultState::ReplyClaimed).expect("consume");
                    let next = {
                        let table = table.clone();
                        thread::spawn(move || {
                            table
                                .reserve_with_dispatch_grant(request(), endpoint(), true, |_, _| Ok((0xfeed, VM_PROT_READ)))
                                .ok()
                        })
                    };
                    let old = {
                        let table = table.clone();
                        thread::spawn(move || {
                            assert!(table.claim_reply_from_pager(stale, PAGER).is_err());
                            assert!(table.claim_cancellation(stale, PagerFaultState::FaultPending).is_err());
                            assert!(table.release(stale, PagerFaultState::ReplyClaimed).is_err());
                            assert!(table.mark_blocked(stale).is_err());
                        })
                    };
                    old.join().unwrap();
                    if let Some(next) = next.join().unwrap() {
                        assert_ne!(next.token, stale);
                        let live = table.snapshot(next.token).expect("stale traffic left the new generation alone");
                        assert_eq!(live.state, PagerFaultState::FaultPending);
                    }
                });
            }

            /// `mark_blocked` publishes the fault and then looks for a waiting
            /// pagerd; the pager publishes its waiter and then re-checks for a
            /// dispatchable fault. Each side must find the other or the fault
            /// sleeps until its deadline with an idle pager parked beside it.
            #[test]
            fn a_blocked_fault_is_never_stranded_between_waiter_registration_and_dispatch() {
                $run(|| {
                    let table = Arc::new(PagerFaultTable::new());
                    let waiters = Arc::new(PagerFaultWaiterTable::new());
                    let token = reserve(&table);
                    let fault = {
                        let (table, waiters) = (table.clone(), waiters.clone());
                        thread::spawn(move || {
                            table.mark_blocked(token).expect("block");
                            waiters.take_one_for_endpoint(endpoint())
                        })
                    };
                    let pager = {
                        let (table, waiters) = (table.clone(), waiters.clone());
                        thread::spawn(move || {
                            assert!(waiters.register(PAGER, endpoint()));
                            table.take_next_dispatchable_for_pager(PAGER, endpoint())
                        })
                    };
                    let woke = fault.join().unwrap();
                    let found = pager.join().unwrap();
                    assert!(woke.is_some() || found.is_some(), "the fault is blocked and nobody will wake the pager");
                });
            }
        }
    };
}

lf_pager_concurrency!(loom_lf_pager, lv, loom, crate::ring3_concurrency::loom_run);
lf_pager_concurrency!(shuttle_lf_pager, sv, shuttle, crate::ring3_concurrency::shuttle_run);
