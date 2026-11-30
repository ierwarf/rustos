//! loom and shuttle tests of lane_ipc (see `lane!` in lib.rs).
//!
//! Each body runs the shipped slab, reply mirror, ingestion slot and doorbell
//! code under both schedulers. The modelled CPU count is one cursor, two
//! slots: the smallest pool in which every claim, free and reuse path meets.
//! The doorbell handshake uses paired SeqCst fences, which loom models even
//! though it does not model the total order of standalone SeqCst atomics.

/// loom with the branch budget the modelled spin locks need: a contended
/// acquisition yields in a loop, which the default 1000-branch cap counts.
pub(crate) fn ipc_loom_run(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.max_branches = 100_000;
    builder.check(f);
}

macro_rules! ipc_concurrency {
    ($name:ident, $tool:ident, $grp:ident, $run:path) => {
        mod $name {
            use crate::lane_ipc::$grp::ipc_ingestion_waiter::IngestionWaiter;
            use crate::lane_ipc::$grp::ipc_reply_mirror::ReplyMirror;
            use crate::lane_ipc::$grp::ipc_slab::GenerationalSlab;
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            type Slab<const N: usize> = GenerationalSlab<u64, N, 5>;

            /// Two inserters race for the last slot: exactly one wins, the loser
            /// gets its value back, and the bitmap counts the winner only.
            #[test]
            fn ipc_slab_last_slot_goes_to_exactly_one_inserter() {
                $run(|| {
                    let slab = Arc::new(Slab::<1>::new());
                    let other = {
                        let slab = slab.clone();
                        thread::spawn(move || slab.insert(2))
                    };
                    let mine = slab.insert(1);
                    let theirs = other.join().unwrap();
                    assert!(mine.is_ok() != theirs.is_ok(), "{mine:?} {theirs:?}");
                    let (winner, value) = match (mine, theirs) {
                        (Ok(handle), Err(lost)) => {
                            assert_eq!(lost, 2);
                            (handle, 1)
                        }
                        (Err(lost), Ok(handle)) => {
                            assert_eq!(lost, 1);
                            (handle, 2)
                        }
                        _ => unreachable!(),
                    };
                    assert_eq!(slab.with(winner, |v| *v), Some(value));
                    assert_eq!(slab.occupied_count(), 1);
                });
            }

            /// Two inserters, two slots: distinct handles, both visible.
            #[test]
            fn ipc_slab_concurrent_inserters_never_share_a_slot() {
                $run(|| {
                    let slab = Arc::new(Slab::<2>::new());
                    let other = {
                        let slab = slab.clone();
                        thread::spawn(move || slab.insert(2))
                    };
                    let mine = slab.insert(1).expect("free slot");
                    let theirs = other.join().unwrap().expect("free slot");
                    assert_ne!(mine, theirs, "one handle handed out twice");
                    assert_eq!(slab.with(mine, |v| *v), Some(1));
                    assert_eq!(slab.with(theirs, |v| *v), Some(2));
                    assert_eq!(slab.occupied_count(), 2);
                });
            }

            /// One slot is freed by two racing removers and reused: exactly one
            /// remover gets the value, and neither the loser nor a reader holding
            /// the old handle can touch the new occupant (generation ABA).
            #[test]
            fn ipc_slab_stale_handle_never_aliases_a_reused_slot() {
                $run(|| {
                    let slab = Arc::new(Slab::<1>::new());
                    let old = slab.insert(1).unwrap();
                    let other = {
                        let slab = slab.clone();
                        thread::spawn(move || {
                            let seen = slab.with(old, |v| *v);
                            assert!(seen.is_none() || seen == Some(1), "stale handle read {seen:?}");
                            slab.remove(old)
                        })
                    };
                    let mine = slab.remove(old);
                    let new = loop {
                        // The slot is free once either remover finished; the other
                        // remover may still be inside the lock.
                        match slab.insert(2) {
                            Ok(handle) => break handle,
                            Err(_) => thread::yield_now(),
                        }
                    };
                    let theirs = other.join().unwrap();
                    assert_ne!(old, new, "handle reused across generations");
                    assert_eq!(
                        mine.is_some() as u8 + theirs.is_some() as u8,
                        1,
                        "double free: {mine:?} {theirs:?}"
                    );
                    assert_eq!(slab.with(new, |v| *v), Some(2), "stale remove hit the new occupant");
                    assert_eq!(slab.occupied_count(), 1);
                });
            }

            /// A bulk drain racing a single remover delivers every value exactly
            /// once, and the bitmap ends empty.
            #[test]
            fn ipc_slab_drain_and_remove_deliver_each_value_once() {
                $run(|| {
                    let slab = Arc::new(Slab::<2>::new());
                    let a = slab.insert(10).unwrap();
                    let _b = slab.insert(20).unwrap();
                    let remover = {
                        let slab = slab.clone();
                        thread::spawn(move || slab.remove(a))
                    };
                    let mut drained = std::vec::Vec::new();
                    slab.drain_matching(|_| true, |_, v| drained.push(v));
                    let removed = remover.join().unwrap();
                    let mut all = drained;
                    all.extend(removed);
                    all.sort();
                    assert_eq!(all, [10, 20], "a value lost or delivered twice");
                    assert_eq!(slab.occupied_count(), 0);
                });
            }

            /// A published reply is visible with its message id to a reader that
            /// observed the publication, and a terminal reply is never reported
            /// pending to a reader that observed the terminal state.
            #[test]
            fn ipc_reply_mirror_publication_is_visible_after_handshake() {
                $run(|| {
                    let mirror = Arc::new(ReplyMirror::<2>::new());
                    let stage = Arc::new(AtomicUsize::new(0));
                    let reader = {
                        let (mirror, stage) = (mirror.clone(), stage.clone());
                        thread::spawn(move || {
                            let seen = stage.load(Ordering::Acquire);
                            if seen >= 1 {
                                assert_eq!(mirror.published_message_id(0), Some(7));
                                if seen == 1 {
                                    // The terminal store may land at any point after
                                    // stage 1; only stage 2 pins it.
                                    let _ = mirror.is_known_pending(0, 20);
                                }
                            }
                            if seen == 2 {
                                assert!(!mirror.is_known_pending(0, 20), "terminal reply seen as pending");
                            }
                        })
                    };
                    mirror.insert(0, 20, 7);
                    stage.store(1, Ordering::Release);
                    mirror.note_published(0, 20);
                    stage.store(2, Ordering::Release);
                    reader.join().unwrap();
                });
            }

            /// A pending reply that was fully inserted before the reader's
            /// handshake is always seen as pending.
            #[test]
            fn ipc_reply_mirror_pending_reply_is_seen_pending() {
                $run(|| {
                    let mirror = Arc::new(ReplyMirror::<2>::new());
                    let stage = Arc::new(AtomicUsize::new(0));
                    let reader = {
                        let (mirror, stage) = (mirror.clone(), stage.clone());
                        thread::spawn(move || {
                            if stage.load(Ordering::Acquire) == 1 {
                                assert!(mirror.is_known_pending(0, 20), "pending reply not seen");
                            }
                        })
                    };
                    mirror.insert(0, 20, 7);
                    stage.store(1, Ordering::Release);
                    reader.join().unwrap();
                });
            }

            /// A clear for a retired generation, delayed past the slot's reuse
            /// and publication, must not turn the newer generation's terminal
            /// reply back into a pending one (a waiter would then skip the take
            /// and sleep on a response that is already there).
            #[test]
            fn ipc_reply_mirror_stale_clear_never_regresses_a_newer_generation() {
                $run(|| {
                    let mirror = Arc::new(ReplyMirror::<2>::new());
                    mirror.insert(0, 10, 5);
                    let stale = {
                        let mirror = mirror.clone();
                        thread::spawn(move || mirror.clear(0, 10))
                    };
                    mirror.insert(0, 20, 6);
                    mirror.note_published(0, 20);
                    stale.join().unwrap();
                    assert!(!mirror.is_known_pending(0, 20), "stale clear resurrected a terminal reply");
                    assert!(!mirror.is_known_pending(0, 10));
                });
            }

            /// Two tasks claim the ingestion slot: exactly one wins and the
            /// loser never displaces the winner.
            #[test]
            fn ipc_ingestion_slot_claims_are_exclusive() {
                $run(|| {
                    let slot = Arc::new(IngestionWaiter::new());
                    let other = {
                        let slot = slot.clone();
                        thread::spawn(move || slot.arm(2, |_| true))
                    };
                    let mine = slot.arm(1, |_| true);
                    let theirs = other.join().unwrap();
                    assert!(mine != theirs, "claims: mine={mine} theirs={theirs}");
                    assert_eq!(slot.take(), if mine { 1 } else { 2 });
                });
            }

            /// Two claims race a wake sweep: every successful claim is woken
            /// exactly once, whether the sweep ran before, between or after.
            #[test]
            fn ipc_ingestion_slot_sweep_wakes_every_claim_once() {
                $run(|| {
                    let slot = Arc::new(IngestionWaiter::new());
                    let claimant = |slot: Arc<IngestionWaiter>, task: u64| {
                        thread::spawn(move || slot.arm(task, |_| true).then_some(task))
                    };
                    let a = claimant(slot.clone(), 1);
                    let b = claimant(slot.clone(), 2);
                    let swept = slot.take();
                    let mut won: std::vec::Vec<u64> = [a.join().unwrap(), b.join().unwrap()]
                        .into_iter()
                        .flatten()
                        .collect();
                    let mut woken: std::vec::Vec<u64> =
                        [swept, slot.take()].into_iter().filter(|t| *t != 0).collect();
                    won.sort();
                    woken.sort();
                    assert_eq!(woken, won, "claims {won:?} woken {woken:?}");
                });
            }

            /// A claim reclaiming a dead predecessor races that predecessor's
            /// own release: the claim always ends up holding the slot.
            #[test]
            fn ipc_ingestion_slot_reclaim_races_the_dead_holders_release() {
                $run(|| {
                    let slot = Arc::new(IngestionWaiter::new());
                    assert!(slot.arm(9, |_| false));
                    let release = {
                        let slot = slot.clone();
                        thread::spawn(move || slot.disarm(9))
                    };
                    assert!(slot.arm(1, |task| task != 9));
                    release.join().unwrap();
                    assert_eq!(slot.take(), 1, "the live claimant lost its slot");
                });
            }
        }
    };
}

#[cfg(test)]
ipc_concurrency!(loom_ipc, loom, lv, crate::lane_ipc_concurrency::ipc_loom_run);
#[cfg(test)]
ipc_concurrency!(shuttle_ipc, shuttle, sv, crate::ring3_concurrency::shuttle_run);

macro_rules! ipc_doorbell_concurrency {
    ($name:ident, $tool:ident, $grp:ident, $run:path) => {
        mod $name {
            use crate::lane_ipc::$grp::ipc_doorbell_arm::{publish_wait_arm, take_arm_after_producer_publish};
            use $tool::sync::atomic::{AtomicU32, AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            /// Both halves fence before rechecking the other word. If the
            /// Acquire cursor read misses the Release publish, the source
            /// doorbell path must consume the consumer's arm.
            #[test]
            fn ipc_doorbell_never_leaves_a_sleeping_consumer_unrung() {
                $run(|| {
                    let arm = Arc::new(AtomicU32::new(0));
                    let ring = Arc::new(AtomicU64::new(0));
                    let consumer = {
                        let (arm, ring) = (arm.clone(), ring.clone());
                        thread::spawn(move || {
                            publish_wait_arm(&arm);
                            ring.load(Ordering::Acquire) == 0
                        })
                    };
                    ring.store(1, Ordering::Release);
                    let rang = take_arm_after_producer_publish(&arm);
                    let will_sleep = consumer.join().unwrap();
                    assert!(!will_sleep || rang, "consumer sleeps on a published record, no doorbell");
                });
            }
        }
    };
}

#[cfg(test)]
ipc_doorbell_concurrency!(loom_ipc_doorbell, loom, lv, crate::ring3_concurrency::loom_run);
#[cfg(test)]
ipc_doorbell_concurrency!(shuttle_ipc_doorbell, shuttle, sv, crate::ring3_concurrency::shuttle_run);
