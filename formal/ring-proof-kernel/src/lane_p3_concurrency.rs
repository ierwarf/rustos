//! Run netd's shared synchronization code with both model schedulers.

macro_rules! netd_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_p3::$variant::{
                p3_epoch_wake::EpochWake, p3_stack_work::{ReadinessRevision, StackWorkSignal},
                p3_stream_fuse, p3_stream_wait, p3_tx_staging::TxStaging, p3_udp_rx,
                p3_worker_queue::WorkerQueue,
            };
            use crate::lane_r3::$variant::r3_serialized_pass::{
                SerializedPass, has_pending_slots, release_pending_slot, reserve_pending_slot,
            };
            use $tool::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering}};
            use $tool::thread;
            use rustos_user_abi::syscall::net_broker_batch_frame;

            #[test]
            fn udp_record_is_visible_before_consume_and_not_reused_before_release() {
                $run(|| {
                    let ring = Arc::new((p3_udp_rx::Header::new(), AtomicU32::new(0), AtomicBool::new(false)));
                    let producer = {
                        let ring = ring.clone();
                        thread::spawn(move || {
                            ring.1.store(41, Ordering::Relaxed);
                            ring.0.publish_head(1);
                            if ring.0.released_tail() == 1 {
                                // Represents recycling this cell in the next lap.
                                assert!(ring.2.load(Ordering::Relaxed));
                                ring.1.store(99, Ordering::Relaxed);
                            }
                        })
                    };
                    let head = ring.0.published_head();
                    if head == 1 {
                        assert_eq!(ring.1.load(Ordering::Relaxed), 41);
                        ring.2.store(true, Ordering::Relaxed);
                        ring.0.release_tail(1);
                    }
                    producer.join().unwrap();
                    if head == 0 {
                        assert_eq!(ring.0.published_head(), 1);
                        assert_eq!(ring.1.load(Ordering::Relaxed), 41);
                    }
                });
            }

            #[test]
            fn exact_ack_races_completion_without_retiring_other_custody() {
                use crate::lane_p3::$variant::{RefReplayEntry, netd_ref_ack::acknowledge_ref_result_in};
                use rustos_user_abi::syscall::NetdRefAckWire;
                use std::collections::HashMap;
                $run(|| {
                    let mut log = HashMap::new();
                    log.insert((7, 1, 2), RefReplayEntry { op: 3, socket_token: 9, complete: false });
                    log.insert((8, 1, 2), RefReplayEntry { op: 3, socket_token: 9, complete: true });
                    let log = Arc::new(Mutex::new(log));
                    let completion = {
                        let log = log.clone();
                        thread::spawn(move || log.lock().unwrap().get_mut(&(7, 1, 2)).unwrap().complete = true)
                    };
                    let ack = NetdRefAckWire { operation_hi: 1, operation_lo: 2, socket_token: 9, op: 3, ..Default::default() };
                    {
                        let mut guard = log.lock().unwrap();
                        let wrong = NetdRefAckWire { socket_token: 10, ..ack };
                        assert_eq!(acknowledge_ref_result_in(&mut guard, 7, &wrong), 71);
                        assert!(guard.contains_key(&(7, 1, 2)));
                        let result = acknowledge_ref_result_in(&mut guard, 7, &ack);
                        assert!(result == 0 || result == 16);
                    }
                    completion.join().unwrap();
                    let mut guard = log.lock().unwrap();
                    assert_eq!(acknowledge_ref_result_in(&mut guard, 7, &ack), 0);
                    assert!(!guard.contains_key(&(7, 1, 2)));
                    assert!(guard.contains_key(&(8, 1, 2)));
                });
            }

            #[test]
            fn refund_publication_cannot_be_slept_through() {
                $run(|| {
                    let state = Arc::new((EpochWake::<false>::new(), Mutex::new(None)));
                    let producer = {
                        let state = state.clone();
                        thread::spawn(move || {
                            *state.1.lock().unwrap() = Some(42);
                            state.0.signal();
                        })
                    };
                    loop {
                        let seen = state.0.snapshot();
                        let refund = state.1.lock().unwrap().take();
                        if let Some(token) = refund {
                            assert_eq!(token, 42);
                            break;
                        }
                        state.0.wait(seen, None);
                    }
                    producer.join().unwrap();
                });
            }

            #[test]
            fn readiness_epoch_wakes_every_enrolled_waiter() {
                $run(|| {
                    let state = Arc::new((EpochWake::<true>::new(), Mutex::new(false)));
                    let spawn = || {
                        let state = state.clone();
                        thread::spawn(move || {
                            let seen = state.0.snapshot();
                            if !*state.1.lock().unwrap() {
                                state.0.wait(seen, None);
                            }
                            assert!(*state.1.lock().unwrap());
                        })
                    };
                    let a = spawn();
                    let b = spawn();
                    *state.1.lock().unwrap() = true;
                    state.0.signal();
                    a.join().unwrap();
                    b.join().unwrap();
                });
            }

            /// The Ring 0 side of a fused local stream, reduced to cursors: the
            /// source's TX ring (`tx_head`/`tx_tail`) feeds the destination's
            /// RX ring (`rx_head`/`rx_tail`) through claimed transfers that
            /// copy outside the registry lock. Mirrors `plan_transfer`,
            /// `finish_transfer` and `pump` in the compat `stream_tx.rs`.
            struct FuseModel {
                ends: [p3_stream_fuse::FuseEnd; 2],
                tx_head: usize,
                tx_tail: usize,
                rx_head: usize,
                rx_tail: usize,
                /// Set by `unfuse`'s caller once it owns the cursors again.
                netd_owns: bool,
            }

            const FUSE_TX_CAP: usize = 3;
            const FUSE_RX_CAP: usize = 2;

            fn fuse_plan(m: &mut FuseModel) -> Option<(usize, usize)> {
                let len = p3_stream_fuse::transfer_len(m.tx_head - m.tx_tail, m.rx_head - m.rx_tail, FUSE_RX_CAP);
                let [src, dst] = &mut m.ends;
                (len != 0 && p3_stream_fuse::claim(src, 0, dst, 1)).then_some((m.tx_tail, len))
            }

            /// Publishes progress already made by the caller, then pumps:
            /// plan in the same critical section, copy unlocked, finish and
            /// re-plan in one critical section.
            fn fuse_pump(m: &Mutex<FuseModel>, copying: &AtomicUsize, progress: impl FnOnce(&mut FuseModel)) {
                let mut next = {
                    let mut g = m.lock().unwrap();
                    progress(&mut g);
                    fuse_plan(&mut g)
                };
                while let Some((tail, len)) = next {
                    assert_eq!(copying.fetch_add(1, Ordering::AcqRel), 0, "one transfer per direction");
                    thread::yield_now();
                    copying.fetch_sub(1, Ordering::AcqRel);
                    let mut g = m.lock().unwrap();
                    assert!(!g.netd_owns, "Ring 0 published after netd took the rings back");
                    let [src, dst] = &mut g.ends;
                    p3_stream_fuse::release(src, dst);
                    assert_eq!(g.tx_tail, tail);
                    g.tx_tail += len;
                    g.rx_head += len;
                    next = fuse_plan(&mut g);
                }
            }

            fn fuse_model(tx: usize, rx: usize) -> Arc<(Mutex<FuseModel>, AtomicUsize)> {
                let mut ends = [p3_stream_fuse::FuseEnd::UNFUSED; 2];
                let [a, b] = &mut ends;
                assert!(p3_stream_fuse::fuse(a, 0, b, 1));
                Arc::new((
                    Mutex::new(FuseModel { ends, tx_head: tx, tx_tail: 0, rx_head: rx, rx_tail: 0, netd_owns: false }),
                    AtomicUsize::new(0),
                ))
            }

            /// A writer publishing bytes and a reader freeing space each try
            /// to pump while the other's transfer may hold the claim. Neither
            /// may leave bytes in the TX ring while the RX ring has room.
            #[test]
            fn fused_transfers_never_strand_bytes_behind_a_held_claim() {
                $run(|| {
                    // Full RX ring and one queued TX byte.
                    let state = fuse_model(1, FUSE_RX_CAP);
                    let writer = {
                        let state = state.clone();
                        thread::spawn(move || fuse_pump(&state.0, &state.1, |m| {
                            assert!(m.tx_head - m.tx_tail < FUSE_TX_CAP);
                            m.tx_head += 1;
                        }))
                    };
                    let reader = {
                        let state = state.clone();
                        thread::spawn(move || fuse_pump(&state.0, &state.1, |m| {
                            assert!(m.rx_head > m.rx_tail);
                            m.rx_tail += 1;
                        }))
                    };
                    fuse_pump(&state.0, &state.1, |m| {
                        if m.rx_head > m.rx_tail {
                            m.rx_tail += 1;
                        }
                    });
                    writer.join().unwrap();
                    reader.join().unwrap();
                    let g = state.0.lock().unwrap();
                    assert!(g.ends[0].idle() && g.ends[1].idle());
                    assert!(g.tx_head == g.tx_tail || g.rx_head - g.rx_tail == FUSE_RX_CAP,
                        "bytes stranded: tx {}..{} rx {}..{}", g.tx_tail, g.tx_head, g.rx_tail, g.rx_head);
                });
            }

            /// netd's unfuse races an in-flight transfer: it succeeds only
            /// after the claim is returned, and no Ring 0 copy runs or
            /// publishes once netd owns the cursors again.
            #[test]
            fn unfuse_waits_for_the_inflight_transfer_and_ends_ring0_ownership() {
                $run(|| {
                    let state = fuse_model(2, 0);
                    let pump = {
                        let state = state.clone();
                        thread::spawn(move || fuse_pump(&state.0, &state.1, |_| {}))
                    };
                    let mut started = false;
                    loop {
                        let mut g = state.0.lock().unwrap();
                        let [a, b] = &mut g.ends;
                        if !started {
                            // Closing refuses new claims; only a copy that
                            // already holds one can delay the unlink.
                            assert!(p3_stream_fuse::begin_unfuse(a, 0, b, 1));
                            assert!(!p3_stream_fuse::claim(a, 0, b, 1) || {
                                p3_stream_fuse::release(a, b);
                                false
                            });
                            started = true;
                        }
                        let [a, b] = &mut g.ends;
                        if p3_stream_fuse::unfuse(a, 0, b, 1) {
                            assert_eq!(state.1.load(Ordering::Acquire), 0, "copy still in flight");
                            g.netd_owns = true;
                            break;
                        }
                        drop(g);
                        thread::yield_now();
                    }
                    pump.join().unwrap();
                    let g = state.0.lock().unwrap();
                    assert_eq!(g.ends, [p3_stream_fuse::FuseEnd::UNFUSED; 2]);
                    // Whatever Ring 0 moved precedes what netd now moves.
                    assert_eq!(g.tx_tail, g.rx_head);
                });
            }

            /// A blocking send/recv/poll is first attempted on the receiving
            /// thread; only `EAGAIN` hands it, with its reply capability, to a
            /// blocking worker, which samples the state epoch and attempts
            /// again before it waits. A readiness change racing any point of
            /// that hand-off must still produce exactly one reply.
            #[test]
            fn blocking_inline_attempt_then_worker_recheck_never_sleeps_through_readiness() {
                $run(|| {
                    const STOP: u64 = 0;
                    const CAP: u64 = 61;
                    let state = Arc::new((
                        EpochWake::<true>::new(),
                        Mutex::new(false),
                        WorkerQueue::new(),
                        AtomicUsize::new(0),
                    ));
                    let worker = {
                        let state = state.clone();
                        thread::spawn(move || loop {
                            let cap = state.2.pop();
                            if cap == STOP {
                                break;
                            }
                            assert_eq!(cap, CAP);
                            loop {
                                let epoch = state.0.snapshot();
                                if *state.1.lock().unwrap() {
                                    state.3.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                                state.0.wait(epoch, None);
                            }
                        })
                    };
                    let producer = {
                        let state = state.clone();
                        thread::spawn(move || {
                            *state.1.lock().unwrap() = true;
                            state.0.signal();
                        })
                    };
                    // The receiving thread: one inline attempt, then hand-off.
                    if *state.1.lock().unwrap() {
                        state.3.fetch_add(1, Ordering::Relaxed);
                    } else {
                        state.2.push(CAP).unwrap();
                    }
                    producer.join().unwrap();
                    state.2.push(STOP).unwrap();
                    worker.join().unwrap();
                    assert_eq!(state.3.load(Ordering::Relaxed), 1);
                    assert_eq!(state.2.queued(), 0);
                });
            }

            #[test]
            fn owner_work_event_survives_snapshot_to_receive_race() {
                $run(|| {
                    let shared = Arc::new((StackWorkSignal::new(), WorkerQueue::new(), AtomicBool::new(false)));
                    // Model the kernel's stored one-shot event: it can reach
                    // the queue before receive, or directly wake a receiver.
                    shared.0.bind(51);
                    let owner = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            let seen = shared.0.snapshot();
                            if !shared.2.load(Ordering::Acquire) && shared.0.snapshot() == seen {
                                assert_eq!(shared.1.pop(), 51);
                            }
                            assert!(shared.2.load(Ordering::Acquire));
                        })
                    };
                    shared.2.store(true, Ordering::Release);
                    shared.0.publish(false, |id| shared.1.push(id).unwrap());
                    owner.join().unwrap();
                    let seen = shared.0.snapshot();
                    shared.0.publish(true, |_| panic!("owner sent an IPC to itself"));
                    assert_ne!(shared.0.snapshot(), seen);
                });
            }

            #[test]
            fn stream_cursor_advance_cannot_miss_an_armed_waiter() {
                $run(|| {
                    let pair = Arc::new((AtomicU32::new(0), AtomicU32::new(0)));
                    let publisher = pair.clone();
                    let woke = thread::spawn(move || {
                        publisher.0.store(1, Ordering::Release);
                        p3_stream_wait::publication_barrier();
                        p3_stream_wait::notify_tx_space(&publisher.1, 1, false)
                    });
                    p3_stream_wait::arm([Some(&pair.1)]);
                    let observed_progress = pair.0.load(Ordering::Acquire) == 1;
                    assert!(woke.join().unwrap() || observed_progress,
                        "both ends missed the other side's publication");
                });
            }

            #[test]
            fn stream_one_byte_makes_an_armed_writer_runnable_exactly_once() {
                $run(|| {
                    let arm = Arc::new(AtomicU32::new(0));
                    p3_stream_wait::arm([None, Some(&arm)]);
                    assert!(!p3_stream_wait::notify_tx_space(&arm, 0, false));
                    let second = arm.clone();
                    let other = thread::spawn(move || p3_stream_wait::notify_tx_space(&second, 1, false));
                    let ours = p3_stream_wait::notify_tx_space(&arm, 1, false);
                    assert_ne!(ours, other.join().unwrap());
                    p3_stream_wait::arm([Some(&arm)]);
                    assert!(p3_stream_wait::notify_tx_space(&arm, 0, true));
                    assert!(!p3_stream_wait::notify_tx_space(&arm, 0, true));
                });
            }

            #[test]
            fn two_worker_replies_have_exactly_one_custodian_each() {
                $run(|| {
                    let q = Arc::new(WorkerQueue::new());
                    let first = { let q = q.clone(); thread::spawn(move || q.pop()) };
                    let second = { let q = q.clone(); thread::spawn(move || q.pop()) };
                    q.push(41).unwrap();
                    q.push(42).unwrap();
                    let mut done = [first.join().unwrap(), second.join().unwrap()];
                    done.sort_unstable();
                    assert_eq!(done, [41, 42]);
                    assert_eq!(q.queued(), 0);
                });
            }

            #[test]
            fn local_poll_enrolment_races_commit_and_replies_once() {
                $run(|| {
                    struct State {
                        revision: ReadinessRevision,
                        latch: SerializedPass,
                        ready: Mutex<bool>,
                        deferred: Mutex<Option<u64>>,
                        reservations: AtomicUsize,
                        replies: AtomicUsize,
                    }
                    fn pass(s: &State) {
                        if !has_pending_slots(&s.reservations) { return; }
                        s.latch.run(|| {
                            let job = s.deferred.lock().unwrap().take();
                            if let Some(cap) = job {
                                assert_eq!(cap, 47);
                                if *s.ready.lock().unwrap() {
                                    s.replies.fetch_add(1, Ordering::Relaxed);
                                    release_pending_slot(&s.reservations);
                                } else {
                                    *s.deferred.lock().unwrap() = Some(cap);
                                }
                            }
                        });
                    }
                    let s = Arc::new(State {
                        revision: ReadinessRevision::new(), latch: SerializedPass::new(),
                        ready: Mutex::new(false), deferred: Mutex::new(None),
                        reservations: AtomicUsize::new(0), replies: AtomicUsize::new(0),
                    });
                    let receiver = {
                        let s = s.clone();
                        thread::spawn(move || {
                            let before = s.revision.snapshot();
                            let ready = *s.ready.lock().unwrap();
                            if ready {
                                s.replies.fetch_add(1, Ordering::Relaxed);
                            } else {
                                assert!(reserve_pending_slot(&s.reservations, 1));
                                *s.deferred.lock().unwrap() = Some(47);
                                if s.revision.after_local_poll_enrolment() != before { pass(&s); }
                            }
                        })
                    };
                    {
                        let mut ready = s.ready.lock().unwrap();
                        *ready = true;
                        assert_eq!(s.revision.advance(), Some(2));
                    }
                    pass(&s);
                    receiver.join().unwrap();
                    assert_eq!(s.replies.load(Ordering::Relaxed), 1);
                    assert!(s.deferred.lock().unwrap().is_none());
                    assert!(!has_pending_slots(&s.reservations));
                });
            }

            #[test]
            fn tx_credit_racing_lease_retirement_never_replays_old_suffix() {
                $run(|| {
                    let state = Arc::new(Mutex::new((TxStaging::new(1), 1, Vec::new())));
                    {
                        let mut s = state.lock().unwrap();
                        for byte in [11, 12, 13] {
                            s.0.stage(64, |buf| { buf.fill(byte); ((), true) });
                        }
                        s.0.flush(1, |_, _| Some(1));
                        assert!(!s.0.offer(1, |_, _| unreachable!()));
                    }
                    let credit = {
                        let state = state.clone();
                        thread::spawn(move || {
                            let (batch, generation, sent) = &mut *state.lock().unwrap();
                            batch.flush(*generation, |data, items| {
                                let mut at = 0;
                                for _ in 0..items {
                                    let (range, next) = net_broker_batch_frame(data, at).unwrap();
                                    sent.push((*generation, data[range.start]));
                                    at = next;
                                }
                                Some(items)
                            });
                        })
                    };
                    {
                        // This is the net state guard in production: a
                        // replacement cannot pass a just-admitted write.
                        let (batch, generation, _) = &mut *state.lock().unwrap();
                        *generation = 2;
                        assert!(batch.offer(*generation, |_, _| panic!("stale write")));
                        batch.stage(64, |buf| { buf.fill(21); ((), true) });
                    }
                    credit.join().unwrap();
                    let s = state.lock().unwrap();
                    assert!(s.2 == [(1, 12), (1, 13)] || s.2 == [(2, 21)]);
                });
            }
        }
    };
}

netd_concurrency!(loom_p3, lv, loom, crate::ring3_concurrency::loom_run);
netd_concurrency!(shuttle_p3, sv, shuttle, crate::ring3_concurrency::shuttle_run);
