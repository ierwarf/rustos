//! loom and shuttle tests of the real `kernel-ps` atomic protocols.
//!
//! One body, two schedulers (`ps_concurrency!`); `ps_deep_concurrency!` holds the
//! tests whose schedules are too long for loom and run under shuttle only.

use crate::lane_ps::lv as loom_src;
use crate::lane_ps::sv as shuttle_src;

/// Pin the model to the two actual late edges. The retirement row, HAL
/// block registration and physical CPU wake are not imported by this witness;
/// only the generated KickSlot is the exact production atomic mechanism.
fn retirement_cleanup_source_edges_are_live() {
    fn ordered(mut text: &str, steps: &[&str]) {
        for step in steps {
            (_, text) = text.split_once(step).unwrap_or_else(|| panic!("missing cleanup edge: {step}"));
        }
    }

    let producer = include_str!("../../../kernel/ps/src/multitask/scheduler/retirement_cleanup/producer.rs");
    ordered(producer, &["fn reserve(", "crate::multitask::kick_housekeeping();", "fn publish(",
        ".map(CleanupState::Pending)"]);
    let publication = include_str!("../../../kernel/ps/src/multitask/scheduler/terminal_publication.rs");
    ordered(publication, &["guarded_with_cleanup_wake(owner, eligible_cpus, crate::multitask::kick_service_cleanup);",
        "let publication = owner.publish(cleanup, effects);", "turn.finish(publication);",
        "if cleanup.is_some() {", "wake_cleanup();"]);
    let kicks = include_str!("../../../kernel/ps/src/multitask/housekeeping_kick.rs");
    ordered(kicks, &["pub fn kick_service_cleanup()", "SERVICE_CLEANUP.arm_and_target()",
        "pub fn kick_housekeeping()", "kick_service_cleanup();"]);
    let worker = include_str!("../../../kernel/executive/src/tasks.rs");
    ordered(worker, &["fn nucleus_service_cleanup_task(", "ps_api::take_service_cleanup_kick();",
        "boot::service_cleanup_once();", "fn service_cleanup_idle_wait()",
        "wait_for_cleanup_kick(ps_api::service_cleanup_kicked);",
        "fn wait_for_cleanup_kick(", "sleep_unless_with_post_arm(200, kicked, kicked);"]);
    let wait = include_str!("../../../kernel/ps/src/multitask/scheduler/runqueue/wait/protocol.rs");
    ordered(wait, &["fn with_epoch", "f(&mut epoch.lock())",
        "fn try_publish_arm(", "with_epoch(epoch", "owner.publish_wait_arm(kind)",
        "fn try_clear_wake_if_custody(", "with_epoch(epoch", "owner.wake_wait_if_run_custody()"]);
    let hal = include_str!("../../../kernel/hal/src/arch/rtc.rs");
    ordered(hal, &["while !target.reached() && !abort()", "block_current_user_until(target, &post_arm_abort)",
        "if !crate::hooks::arm_block_current_task()", "if !register_sleep_waiter(task_id, target)",
        "if target.reached() || post_arm_abort()", "cancel_block_current_task()",
        "commit_block_current_task_and_yield()"]);
}

/// The witness imports the actual KickSlot. IRQ admission, MM demand, and
/// scheduler return custody are modeled below; pin those boundaries to the
/// production paths so deleting an edge does not leave a green model.
fn pager_bridge_source_edges_are_live() {
    fn ordered(mut text: &str, steps: &[&str]) {
        for step in steps {
            (_, text) = text.split_once(step).unwrap_or_else(|| panic!("missing pager bridge edge: {step}"));
        }
    }
    let reserve = include_str!("../../../kernel/mm/src/memory/frame_capability/registry.rs");
    ordered(reserve, &["fn reserve(", "if remaining <= PAGER_FAULT_REFILL_LOW_WATERMARK",
        "self.refill_requested.store(true, Ordering::Release)", "return Ok(frame)",
        "self.refill_requested.store(true, Ordering::Release)", "Err(FrameGrantError::OutOfFrames)"]);
    let timer = include_str!("../../../kernel/ps/src/multitask/irq.rs");
    ordered(timer, &["fn timer_interrupt_dispatch(", "if nucleus_core::util::lockdep::preemption_disabled()",
        "complete_clockevent(logical_index);", "return context_ptr;", "if !scheduler_initialized()",
        "complete_clockevent(logical_index);", "return context_ptr;", "if logical_index == 0 {",
        "super::housekeeping_kick::kick_pager_refill_if_requested();", "if retain_periodic_continuation("]);
    let bridge = include_str!("../../../kernel/ps/src/multitask/housekeeping_kick.rs");
    ordered(bridge, &["pub fn register_pager_refill_task()", "let Some(task_id) = super::current_task_id() else {",
        "PAGER_REFILL.register(task_id);",
        "fn kick_pager_refill_if_requested()", "pager_fault_frame_refill_requested()",
        "PAGER_REFILL.arm_and_target()", "super::wake_task(id);"]);
    let worker = include_str!("../../../kernel/executive/src/tasks.rs");
    ordered(worker, &["fn nucleus_pager_fault_refill_task(", "ps_api::register_pager_refill_task();",
        "service_pager_fault_frame_refill();", "finish_pager_refill_turn(",
        "PagerFaultRefillPass::RetryAfterPressure", "kernel_hal::api::arch::rtc::sleep(100)",
        "fn idle_tick_wait()", "ps_api::take_pager_refill_kick();",
        "sleep_unless_with_post_arm(200, pending, pending);"]);
    let hal = include_str!("../../../kernel/hal/src/arch/rtc.rs");
    ordered(hal, &["while !target.reached() && !abort()", "block_current_user_until(target, &post_arm_abort)",
        "if !crate::hooks::arm_block_current_task()", "if !register_sleep_waiter(task_id, target)",
        "if target.reached() || post_arm_abort()", "cancel_block_current_task()",
        "commit_block_current_task_and_yield()"]);
}

macro_rules! ps_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use super::$src::ps_child_waiter_table::ChildWaiters;
            use super::$src::ps_irq_pool::{SlabPool, SlabQueue};
            use super::$src::ps_kick_slot::KickSlot;
            use super::$src::ps_request_word::RequestWord;
            use super::$src::ps_slot_dir::AtomicDir;
            use super::$src::ps_task_id::allocate_task_id_from;
            use super::$src::ps_vfork_table::{state_tag, VforkTable, TAG_FREE};
            use $tool::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            /// A sticky wake token: `set` before `park` makes `park` return, and
            /// a wake that never comes leaves the model deadlocked.
            struct Token {
                lock: Mutex<bool>,
                cv: Condvar,
            }
            impl Token {
                fn new() -> Self {
                    Self { lock: Mutex::new(false), cv: Condvar::new() }
                }
                fn clear(&self) {
                    *self.lock.lock().unwrap() = false;
                }
                fn set(&self) {
                    *self.lock.lock().unwrap() = true;
                    self.cv.notify_all();
                }
                fn park(&self) {
                    let mut guard = self.lock.lock().unwrap();
                    while !*guard {
                        guard = self.cv.wait(guard).unwrap();
                    }
                    *guard = false;
                }
            }

            /// Store-buffering over the fence pair (loom models the fences as strongly as
            /// the C++ rule needs: with the fences deleted this fails under loom): a waiter that registered and
            /// then re-checked without seeing the publication was seen by the
            /// producer's wake. The slot starts with a stale `parent` from a
            /// previous occupant, so the CAS-then-store window is in play.
            #[test]
            fn child_waiter_registered_then_recheck_never_misses_a_wake() {
                $run(|| {
                    let table = Arc::new(ChildWaiters::<2>::new());
                    assert!(table.register(5, 3));
                    table.unregister(3);
                    let published = Arc::new(AtomicBool::new(false));
                    let waiter = {
                        let (table, published) = (table.clone(), published.clone());
                        thread::spawn(move || {
                            assert!(table.register(9, 7));
                            published.load(Ordering::Relaxed)
                        })
                    };
                    let woken = AtomicU64::new(0);
                    published.store(true, Ordering::Relaxed);
                    table.wake(9, |task| woken.store(task, Ordering::Relaxed));
                    let rechecked = waiter.join().unwrap();
                    assert!(rechecked || woken.load(Ordering::Relaxed) == 7, "wake lost");
                });
            }

            /// A slot reused by a second registrant (stale `parent` from the
            /// previous occupant) is only ever woken for a task that registered,
            /// and capacity is exact: one winner, then free again.
            #[test]
            fn child_waiter_slot_reuse_never_wakes_an_unregistered_task() {
                $run(|| {
                    let table = Arc::new(ChildWaiters::<2>::new());
                    assert!(table.register(5, 3));
                    table.unregister(3);
                    let waiter = {
                        let table = table.clone();
                        thread::spawn(move || {
                            assert!(table.register(9, 7));
                            table.unregister(7);
                        })
                    };
                    let woken = AtomicU64::new(0);
                    table.wake(5, |task| woken.store(task, Ordering::Relaxed));
                    let first = woken.load(Ordering::Relaxed);
                    assert!(first == 0 || first == 7, "woke unregistered task {first}");
                    table.wake(9, |task| assert_eq!(task, 7));
                    waiter.join().unwrap();
                    assert!(!table.occupied(7) && !table.occupied(3), "entry leaked");
                });
            }

            /// Two registrants race for the last slot: exactly one wins, and the
            /// slot is reusable after the winner leaves.
            #[test]
            fn child_waiter_last_slot_goes_to_exactly_one_registrant() {
                $run(|| {
                    let table = Arc::new(ChildWaiters::<1>::new());
                    let wins = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (1..=2u64)
                        .map(|task| {
                            let (table, wins) = (table.clone(), wins.clone());
                            thread::spawn(move || {
                                if table.register(4, task) {
                                    wins.fetch_add(1, Ordering::Relaxed);
                                    assert!(table.occupied(task));
                                    table.unregister(task);
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    // Both may have won in turn; none may have won concurrently
                    // (that would have tripped `occupied` of the loser's slot).
                    assert!(wins.load(Ordering::Relaxed) >= 1);
                    assert!(table.register(4, 9), "slot not reusable");
                });
            }

            /// A producer that saw the flag already set is ordered before the
            /// consumer that clears it: the consumer's scan sees that work.
            #[test]
            fn kick_slot_consumer_that_took_the_kick_sees_every_suppressed_producer() {
                $run(|| {
                    let slot = Arc::new(KickSlot::new());
                    slot.register(5);
                    let work = Arc::new([AtomicBool::new(false), AtomicBool::new(false)]);
                    let producers: std::vec::Vec<_> = (0..2usize)
                        .map(|index| {
                            let (slot, work) = (slot.clone(), work.clone());
                            thread::spawn(move || {
                                work[index].store(true, Ordering::Relaxed);
                                if let Some(id) = slot.arm_and_target() {
                                    assert_eq!(id, 5);
                                }
                            })
                        })
                        .collect();
                    let took = slot.take_kick();
                    let seen = [work[0].load(Ordering::Relaxed), work[1].load(Ordering::Relaxed)];
                    for producer in producers {
                        producer.join().unwrap();
                    }
                    if took {
                        for index in 0..2 {
                            // Unseen work means that producer armed after the take,
                            // so the flag must be set again.
                            assert!(seen[index] || slot.is_kicked(), "kick consumed, work {index} neither seen nor re-armed");
                        }
                    }
                });
            }

            /// The consumer's nap loop: flag clear -> park until a kick wakes it.
            /// A kick lost between the flag and the wake leaves it parked forever
            /// (a detected deadlock).
            #[test]
            fn kick_slot_consumer_is_never_left_asleep_with_work_pending() {
                $run(|| {
                    let slot = Arc::new(KickSlot::new());
                    slot.register(5);
                    let work = Arc::new(AtomicUsize::new(0));
                    let token = Arc::new(Token::new());
                    let producers: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let (slot, work, token) = (slot.clone(), work.clone(), token.clone());
                            thread::spawn(move || {
                                work.fetch_add(1, Ordering::Relaxed);
                                if slot.arm_and_target().is_some() {
                                    token.set();
                                }
                            })
                        })
                        .collect();
                    loop {
                        if slot.take_kick() {
                            if work.load(Ordering::Relaxed) == 2 {
                                break;
                            }
                        } else {
                            token.park();
                        }
                    }
                    for producer in producers {
                        producer.join().unwrap();
                    }
                });
            }

            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            enum CleanupRow {
                Reserved,
                Claimable,
                Claimed,
            }

            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            enum CleanupWorker {
                Running,
                Armed,
                Parked,
            }

            /// The real KickSlot sits between the abstract retirement leaf and
            /// scheduler wait leaf. The wait leaf serializes arm/commit/wake;
            /// unlike Token, a wake while Running is not saved for a later arm.
            /// We deliberately omit the 200 ms timer: Parked without a future
            /// wake means stranded until fallback, not a permanent kernel hang.
            struct CleanupKickRace {
                kick: KickSlot,
                row: Mutex<CleanupRow>,
                worker: Mutex<CleanupWorker>,
            }

            impl CleanupKickRace {
                fn after_early_scan() -> Self {
                    let race = Self {
                        kick: KickSlot::new(),
                        row: Mutex::new(CleanupRow::Reserved),
                        worker: Mutex::new(CleanupWorker::Running),
                    };
                    race.kick.register(42);
                    race.wake();
                    assert!(race.kick.take_kick(), "worker consumed the reservation-time kick");
                    assert!(!race.claim(), "no claim while the producer owns a reserved row");
                    race
                }

                fn wake(&self) {
                    if let Some(target) = self.kick.arm_and_target() {
                        assert_eq!(target, 42);
                        // The same scheduler wait leaf serializes wake with
                        // arm. Wake before arm is not a sticky park token.
                        *self.worker.lock().unwrap() = CleanupWorker::Running;
                    }
                }

                fn publish_terminal(&self, late_kick: bool) {
                    let mut row = self.row.lock().unwrap();
                    assert_eq!(*row, CleanupRow::Reserved);
                    *row = CleanupRow::Claimable;
                    drop(row);
                    if late_kick {
                        self.wake();
                    }
                }

                fn claim(&self) -> bool {
                    let mut row = self.row.lock().unwrap();
                    if *row != CleanupRow::Claimable {
                        return false;
                    }
                    *row = CleanupRow::Claimed;
                    true
                }

                fn precheck_allows_arm(&self) -> bool {
                    !self.kick.is_kicked()
                }

                fn arm_then_sleep(&self, post_arm_recheck: bool) {
                    *self.worker.lock().unwrap() = CleanupWorker::Armed;
                    // The timer wait has been registered. A post-arm acquire
                    // or a concurrent wake can now prevent committing sleep.
                    let abort = post_arm_recheck && self.kick.is_kicked();
                    let mut worker = self.worker.lock().unwrap();
                    if *worker == CleanupWorker::Armed {
                        *worker = if abort { CleanupWorker::Running } else { CleanupWorker::Parked };
                    }
                }
            }

            #[test]
            fn cleanup_terminal_publish_and_sleep_handshake_do_not_wait_for_fallback() {
                super::retirement_cleanup_source_edges_are_live();
                $run(|| {
                    let race = Arc::new(CleanupKickRace::after_early_scan());
                    let worker = {
                        let race = race.clone();
                        thread::spawn(move || {
                            if race.precheck_allows_arm() {
                                race.arm_then_sleep(true);
                            }
                        })
                    };
                    race.publish_terminal(true);
                    worker.join().unwrap();
                    assert_eq!(*race.worker.lock().unwrap(), CleanupWorker::Running,
                        "a claimable exact cleanup cannot need the fallback timer");
                    assert!(race.kick.take_kick());
                    assert!(race.claim());
                    assert!(!race.claim(), "the exact retirement row is taken once");
                });
            }

            #[test]
            fn cleanup_wake_liveness_requires_both_post_publication_and_post_arm_edges() {
                $run(|| {
                    // With the reservation kick already consumed, a producer
                    // that publishes but does not re-arm strands claimable work
                    // even if the worker uses a correct post-arm recheck.
                    let no_late_kick = CleanupKickRace::after_early_scan();
                    assert!(no_late_kick.precheck_allows_arm());
                    no_late_kick.arm_then_sleep(true);
                    no_late_kick.publish_terminal(false);
                    assert_eq!(*no_late_kick.row.lock().unwrap(), CleanupRow::Claimable);
                    assert_eq!(*no_late_kick.worker.lock().unwrap(), CleanupWorker::Parked);
                    assert!(!no_late_kick.kick.is_kicked());

                    // Land the correct late publication/wake between initial
                    // precheck and scheduler arm. With the post-arm recheck
                    // removed, the wake saw Running and commit sleeps anyway.
                    let no_post_check = CleanupKickRace::after_early_scan();
                    assert!(no_post_check.precheck_allows_arm());
                    no_post_check.publish_terminal(true);
                    no_post_check.arm_then_sleep(false);
                    assert_eq!(*no_post_check.row.lock().unwrap(), CleanupRow::Claimable);
                    assert_eq!(*no_post_check.worker.lock().unwrap(), CleanupWorker::Parked);
                    assert!(no_post_check.kick.is_kicked(), "re-kick remains coalesced until timeout");
                });
            }

            // Running wake is deliberately not sticky. The mutex models the
            // scheduler's serialized wake/arm/return authority; this is not a test
            // of IRQ cadence, the scheduler implementation or hardware.
            struct PagerBridge {
                kick: KickSlot,
                demand: AtomicBool,
                worker: Mutex<CleanupWorker>,
            }

            impl PagerBridge {
                fn new() -> Self {
                    let bridge = Self { kick: KickSlot::new(), demand: AtomicBool::new(false),
                        worker: Mutex::new(CleanupWorker::Running) };
                    bridge.kick.register(73);
                    bridge
                }

                fn pending(&self) -> bool {
                    self.demand.load(Ordering::Acquire)
                }

                fn publish(&self) {
                    self.demand.store(true, Ordering::Release);
                }

                // Represents one clockevent admitted after it sees publication.
                fn tick(&self, bsp: bool, preemptible: bool, initialized: bool, wake_route: bool) {
                    if !preemptible || !initialized || !bsp || !self.pending() {
                        return;
                    }
                    if wake_route && let Some(target) = self.kick.arm_and_target() {
                        assert_eq!(target, 73, "must wake the registered producer");
                        *self.worker.lock().unwrap() = CleanupWorker::Running;
                    }
                }

                fn arm_commit(&self, recheck: bool) {
                    *self.worker.lock().unwrap() = CleanupWorker::Armed;
                    let abort = recheck && self.pending();
                    let mut worker = self.worker.lock().unwrap();
                    if *worker == CleanupWorker::Armed {
                        *worker = if abort { CleanupWorker::Running } else { CleanupWorker::Parked };
                    }
                }
            }

            #[test]
            fn pager_bridge_committed_and_prearm_wait_do_not_need_the_idle_deadline() {
                super::pager_bridge_source_edges_are_live();
                $run(|| {
                    let bridge = Arc::new(PagerBridge::new());
                    let participant = {
                        let bridge = bridge.clone();
                        thread::spawn(move || {
                            bridge.kick.take_kick();
                            if !bridge.pending() {
                                bridge.arm_commit(true);
                            }
                        })
                    };
                    bridge.publish();
                    bridge.tick(true, true, true, true);
                    participant.join().unwrap();
                    assert!(bridge.pending(), "delivery must not consume refill demand");
                    assert_eq!(*bridge.worker.lock().unwrap(), CleanupWorker::Running);
                });
            }

            #[test]
            fn pager_bridge_needs_a_qualified_clockevent_and_post_arm_recheck() {
                super::pager_bridge_source_edges_are_live();
                $run(|| {
                    let committed = PagerBridge::new();
                    committed.arm_commit(true);
                    committed.publish();
                    committed.tick(true, false, true, true);
                    committed.tick(false, true, true, true);
                    committed.tick(true, true, false, true);
                    committed.tick(true, true, true, false); // old: reschedule only
                    assert_eq!(*committed.worker.lock().unwrap(), CleanupWorker::Parked);
                    assert!(!committed.kick.is_kicked());
                    committed.tick(true, true, true, true);
                    assert_eq!(*committed.worker.lock().unwrap(), CleanupWorker::Running);

                    for post_arm in [false, true] {
                        let gap = PagerBridge::new();
                        gap.kick.take_kick();
                        assert!(!gap.pending()); // worker's outer check
                        gap.publish();
                        gap.tick(true, true, true, true); // target is still Running
                        gap.arm_commit(post_arm);
                        gap.tick(true, true, true, true); // coalesced, not a new wake
                        assert_eq!(*gap.worker.lock().unwrap(), if post_arm {
                            CleanupWorker::Running
                        } else {
                            CleanupWorker::Parked
                        });
                    }
                });
            }

            /// Two publishers race a claimer: every claim returns a sequence that
            /// was published, claims are strictly increasing, each pending edge is
            /// claimed exactly once, and after a final drain the claimed sequence
            /// equals the number of publications (no lost generation).
            #[test]
            fn request_word_claims_cover_every_publication_exactly_once() {
                $run(|| {
                    let word = Arc::new(RequestWord::new());
                    let edges = Arc::new(AtomicUsize::new(0));
                    let publishers: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let (word, edges) = (word.clone(), edges.clone());
                            thread::spawn(move || {
                                let published = word.publish();
                                assert!(published.sequence >= 1 && published.sequence <= 2);
                                if published.newly_pending {
                                    edges.fetch_add(1, Ordering::Relaxed);
                                }
                            })
                        })
                        .collect();
                    let mut claims = 0usize;
                    let mut last = 0u64;
                    for _ in 0..2 {
                        if let Some(sequence) = word.claim() {
                            assert!(sequence > last && sequence <= 2, "claim {sequence} after {last}");
                            last = sequence;
                            claims += 1;
                        }
                    }
                    for publisher in publishers {
                        publisher.join().unwrap();
                    }
                    if let Some(sequence) = word.claim() {
                        assert!(sequence > last && sequence == 2);
                        last = sequence;
                        claims += 1;
                    }
                    assert_eq!(last, 2, "a publication was never covered by a claim");
                    assert_eq!(claims, edges.load(Ordering::Relaxed), "edges and claims differ");
                    assert!(!word.pending());
                    assert!(word.claim().is_none());
                });
            }

            /// The parent arms (clears its wake token), re-checks the record, and
            /// parks; the child completes concurrently. The parent is never left
            /// parked on a DONE record and the record is consumed exactly once.
            #[test]
            fn vfork_parent_never_sleeps_through_the_completion() {
                $run(|| {
                    let table = Arc::new(VforkTable::<1, 2>::new());
                    assert!(table.begin(11, 7, |_| true));
                    let token = Arc::new(Token::new());
                    let child = {
                        let (table, token) = (table.clone(), token.clone());
                        thread::spawn(move || {
                            table.complete(11, |parent| {
                                assert_eq!(parent, 7);
                                token.set();
                            });
                            // exec commit and exit both complete the same child
                            table.complete(11, |_| {});
                        })
                    };
                    loop {
                        token.clear();
                        if table.take(11, 7) {
                            break;
                        }
                        token.park();
                    }
                    child.join().unwrap();
                    assert!(table.iter().all(|slot| state_tag(slot.state.load(Ordering::Relaxed)) == TAG_FREE));
                });
            }

            /// A delayed completion of an abandoned child never marks the reused
            /// slot's new record DONE (the generation tag in the state word).
            #[test]
            fn vfork_late_completion_never_marks_a_reused_slot_done() {
                $run(|| {
                    let table = Arc::new(VforkTable::<1, 1>::new());
                    assert!(table.begin(21, 8, |_| true));
                    let late = {
                        let table = table.clone();
                        thread::spawn(move || table.complete(21, |_| {}))
                    };
                    table.cancel(21, 8);
                    assert!(table.begin(22, 8, |_| true), "cancelled slot not reusable");
                    late.join().unwrap();
                    assert!(!table.take(22, 8), "completion of 21 leaked into the record of 22");
                    table.complete(22, |_| {});
                    assert!(table.take(22, 8));
                    assert!(table.iter().all(|slot| state_tag(slot.state.load(Ordering::Relaxed)) == TAG_FREE));
                });
            }

            /// Counted outside the model: the published chunk is leaked on
            /// purpose, so an element may not own a model `Arc`.
            static ELEM_DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            struct Elem {
                value: AtomicU64,
            }
            impl Drop for Elem {
                fn drop(&mut self) {
                    ELEM_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }

            /// Racing `ensure` of one chunk publishes exactly one; the loser frees
            /// only its own unpublished chunk; a reader sees initialized elements.
            #[test]
            fn slot_dir_racing_ensure_publishes_one_chunk_and_frees_the_loser() {
                $run(|| {
                    let dir = Arc::new(AtomicDir::<Elem, 2, 2>::new());
                    let builds = Arc::new(AtomicUsize::new(0));
                    ELEM_DROPS.store(0, std::sync::atomic::Ordering::Relaxed);
                    let ensure = |dir: Arc<AtomicDir<Elem, 2, 2>>, builds: Arc<AtomicUsize>| {
                        thread::spawn(move || {
                            assert!(dir.ensure(0, || {
                                builds.fetch_add(1, Ordering::Relaxed);
                                Elem { value: AtomicU64::new(42) }
                            }));
                            assert_eq!(dir.get(1).expect("chunk 0 holds index 1").value.load(Ordering::Relaxed), 42);
                        })
                    };
                    let a = ensure(dir.clone(), builds.clone());
                    let b = ensure(dir.clone(), builds.clone());
                    if let Some(elem) = dir.get(0) {
                        assert_eq!(elem.value.load(Ordering::Relaxed), 42, "published before initialized");
                    }
                    a.join().unwrap();
                    b.join().unwrap();
                    assert_eq!(dir.contiguous_chunks(), 1);
                    assert!(dir.get(2).is_none());
                    let built = builds.load(Ordering::Relaxed);
                    assert!(built == 2 || built == 4, "built {built}");
                    assert_eq!(ELEM_DROPS.load(std::sync::atomic::Ordering::Relaxed), built - 2, "loser chunk not freed exactly once");
                });
            }

            /// Two queues cycling blocks through one pool never share a node: each
            /// gets back exactly what it pushed, and afterwards the freelist holds
            /// every created node exactly once.
            #[test]
            fn slab_pool_never_hands_one_node_to_two_queues() {
                $run(|| {
                    let pool = Arc::new(SlabPool::<u64>::new());
                    pool.preallocate_reserve(1);
                    let handles: std::vec::Vec<_> = (1..=2u64)
                        .map(|me| {
                            let pool = pool.clone();
                            thread::spawn(move || {
                                let mut queue = SlabQueue::<u64>::new();
                                for round in 0..2u64 {
                                    let value = me * 100 + round;
                                    assert!(queue.push_back(&pool, value));
                                    assert_eq!(queue.pop_front(&pool), Some(value), "node shared with another queue");
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    let mut seen = std::vec::Vec::new();
                    while let Some(id) = pool.pop_free() {
                        assert!(!seen.contains(&id), "node {id} on the freelist twice");
                        seen.push(id);
                    }
                    seen.sort_unstable();
                    let expected: std::vec::Vec<u32> = (0..seen.len() as u32).collect();
                    assert_eq!(seen, expected, "a created node was lost from the freelist");
                    assert!(!seen.is_empty());
                });
            }

            /// Racing allocators get distinct ids, and the exhausted counter
            /// refuses instead of wrapping.
            #[test]
            fn task_id_allocation_is_unique_and_refuses_at_exhaustion() {
                $run(|| {
                    let counter = Arc::new(AtomicU64::new(1));
                    let handles: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let counter = counter.clone();
                            thread::spawn(move || allocate_task_id_from(&counter).unwrap())
                        })
                        .collect();
                    let mut ids: std::vec::Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
                    ids.sort_unstable();
                    assert_eq!(ids, [1, 2]);
                    assert_eq!(counter.load(Ordering::Relaxed), 3);

                    let last = Arc::new(AtomicU64::new(u64::MAX - 1));
                    let handles: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let last = last.clone();
                            thread::spawn(move || allocate_task_id_from(&last))
                        })
                        .collect();
                    let got: std::vec::Vec<Option<u64>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
                    assert_eq!(got.iter().filter(|id| **id == Some(u64::MAX - 1)).count(), 1);
                    assert_eq!(got.iter().filter(|id| id.is_none()).count(), 1);
                    assert_eq!(last.load(Ordering::Relaxed), u64::MAX, "counter wrapped");
                });
            }
        }
    };
}

/// Tests whose schedules are too long for loom; shuttle only.
macro_rules! ps_deep_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use super::$src::ps_irq_pool::SlabPool;
            use super::$src::ps_process_state_word::LockWord;
            use super::$src::ps_resource_wait_table::ResourceWaiters;
            use super::$src::ps_vfork_table::{state_tag, VforkTable, TAG_FREE};
            use $tool::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Condvar, Mutex};
            use $tool::thread;

            /// Sticky wake token (see `ps_concurrency!`).
            struct Token {
                lock: Mutex<bool>,
                cv: Condvar,
            }
            impl Token {
                fn new() -> Self {
                    Self { lock: Mutex::new(false), cv: Condvar::new() }
                }
                fn clear(&self) {
                    *self.lock.lock().unwrap() = false;
                }
                fn set(&self) {
                    *self.lock.lock().unwrap() = true;
                    self.cv.notify_all();
                }
                fn park(&self) {
                    let mut guard = self.lock.lock().unwrap();
                    while !*guard {
                        guard = self.cv.wait(guard).unwrap();
                    }
                    *guard = false;
                }
            }

            /// Two parents run two vfork rounds each over a two-slot table with
            /// a completer: a record is only consumed after its own completion,
            /// records never mix, and the table ends free.
            #[test]
            fn vfork_two_parents_reusing_slots_keep_their_records_apart() {
                $run(|| {
                    let table = Arc::new(VforkTable::<1, 2>::new());
                    let begun: Arc<[AtomicBool; 4]> = Arc::new(core::array::from_fn(|_| AtomicBool::new(false)));
                    let completed: Arc<[AtomicBool; 4]> = Arc::new(core::array::from_fn(|_| AtomicBool::new(false)));
                    let parents: std::vec::Vec<_> = (0..2usize)
                        .map(|parent| {
                            let (table, begun, completed) = (table.clone(), begun.clone(), completed.clone());
                            thread::spawn(move || {
                                for round in 0..2usize {
                                    let index = parent * 2 + round;
                                    let child = 100 + index as u64;
                                    assert!(table.begin(child, 1 + parent as u64, |_| true));
                                    begun[index].store(true, Ordering::Release);
                                    while !table.take(child, 1 + parent as u64) {
                                        thread::yield_now();
                                    }
                                    assert!(completed[index].load(Ordering::Acquire), "consumed before completion");
                                }
                            })
                        })
                        .collect();
                    for index in [0usize, 2, 1, 3] {
                        while !begun[index].load(Ordering::Acquire) {
                            thread::yield_now();
                        }
                        completed[index].store(true, Ordering::Release);
                        table.complete(100 + index as u64, |_| {});
                    }
                    for parent in parents {
                        parent.join().unwrap();
                    }
                    assert!(table.iter().all(|slot| state_tag(slot.state.load(Ordering::Relaxed)) == TAG_FREE));
                });
            }

            /// The blocking-acquire protocol of `ProcessStateLock`: the blocker
            /// registers, publishes itself on the wait queue, retries the CAS and
            /// parks; the owner releases and wakes a published blocker. A blocker
            /// left parked with the lock free is a detected deadlock.
            #[test]
            fn state_lock_blocker_is_never_stranded_by_a_racing_unlock() {
                $run(|| {
                    let word = Arc::new(LockWord::new());
                    assert!(word.try_acquire(), "owner takes the free word");
                    let queue = Arc::new(Mutex::new(false));
                    let token = Arc::new(Token::new());
                    let blocker = {
                        let (word, queue, token) = (word.clone(), queue.clone(), token.clone());
                        thread::spawn(move || {
                            word.waiter_enter();
                            token.clear();
                            *queue.lock().unwrap() = true;
                            if word.try_acquire() {
                                *queue.lock().unwrap() = false;
                            } else {
                                token.park();
                                *queue.lock().unwrap() = false;
                                assert!(word.try_acquire(), "woken but the word is still held");
                            }
                            word.waiter_leave();
                        })
                    };
                    if word.release() {
                        let published = core::mem::replace(&mut *queue.lock().unwrap(), false);
                        if published {
                            token.set();
                        }
                    }
                    blocker.join().unwrap();
                    assert!(!word.try_acquire(), "the blocker owns the word at the end");
                });
            }

            /// Dekker wake protocol of `ResourceWaiters`: a waiter snapshots
            /// epochs, registers (incrementing `waiting_count` and fencing
            /// `SeqCst`), and re-checks epochs and readiness; the producer
            /// publishes readiness, advances epochs, fences `SeqCst`, reads
            /// `waiting_count`, and wakes matching slots. Slot 0 starts with a
            /// stale mask from an earlier occupant so mask publication order is
            /// exercised. Shuttle checks SC interleavings; the `SeqCst` fence
            /// pair and Acquire/Release orderings are pinned by mirror rows in
            /// `formal/ring-proofs.d/ps.tsv`.
            #[test]
            fn resource_waiter_registered_then_recheck_never_misses_a_wake() {
                const A: u64 = 1 << 0;
                const B: u64 = 1 << 1;
                $run(|| {
                    let table = Arc::new(ResourceWaiters::<2, 2>::new());
                    assert!(table.register(B, 3));
                    table.unregister(3);
                    assert_eq!(table.waiting_count(), 0);
                    let ready = Arc::new(AtomicBool::new(false));
                    let woken = Arc::new(AtomicU64::new(0));
                    let waiter = {
                        let (table, ready) = (table.clone(), ready.clone());
                        thread::spawn(move || {
                            let snap = table.snapshot_epochs();
                            assert!(table.register(A, 7));
                            let saw_epoch = table.epochs_changed(A, &snap);
                            let saw_ready = ready.load(Ordering::Acquire);
                            (saw_ready, saw_epoch)
                        })
                    };
                    ready.store(true, Ordering::Release);
                    table.notify(A, |task| woken.store(task, Ordering::Release));
                    let (saw_ready, saw_epoch) = waiter.join().unwrap();
                    let saw_wake = woken.load(Ordering::Acquire) == 7;
                    table.unregister(7);
                    assert_eq!(table.waiting_count(), 0);
                    assert!(!table.occupied(7));
                    assert!(saw_ready || saw_epoch || saw_wake, "resource wake lost");
                });
            }

            /// Three threads over a pool with one preallocated node: a node popped
            /// by one is never popped by another before it is pushed back (the
            /// tagged head defeats pop/pop/push ABA).
            #[test]
            fn slab_pool_freelist_has_no_aba_under_three_threads() {
                $run(|| {
                    let pool = Arc::new(SlabPool::<u64>::new());
                    pool.preallocate_reserve(2);
                    let owner: Arc<[AtomicUsize; 4]> = Arc::new(core::array::from_fn(|_| AtomicUsize::new(0)));
                    let handles: std::vec::Vec<_> = (1..=3usize)
                        .map(|me| {
                            let (pool, owner) = (pool.clone(), owner.clone());
                            thread::spawn(move || {
                                for _ in 0..2 {
                                    if let Some(id) = pool.alloc_node() {
                                        let id = id as usize;
                                        assert_eq!(owner[id].swap(me, Ordering::SeqCst), 0, "node {id} owned twice");
                                        owner[id].store(0, Ordering::SeqCst);
                                        pool.push_free(id as u32);
                                    }
                                }
                            })
                        })
                        .collect();
                    for handle in handles {
                        handle.join().unwrap();
                    }
                    let mut seen = std::vec::Vec::new();
                    while let Some(id) = pool.pop_free() {
                        assert!(!seen.contains(&id), "node {id} on the freelist twice");
                        seen.push(id);
                    }
                    seen.sort_unstable();
                    let expected: std::vec::Vec<u32> = (0..seen.len() as u32).collect();
                    assert_eq!(seen, expected);
                    assert!(seen.len() >= 2);
                });
            }
        }
    };
}

#[cfg(test)]
ps_concurrency!(loom_ps, loom, loom_src, crate::ring3_concurrency::loom_run);
#[cfg(test)]
ps_concurrency!(shuttle_ps, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
ps_deep_concurrency!(shuttle_ps_sc, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);

