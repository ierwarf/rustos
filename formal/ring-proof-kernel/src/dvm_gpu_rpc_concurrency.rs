//! Source-linked ring primitives with modeled peer memory and STATE lock.
//! No MMIO, ioctl, scheduler or GPU/DMA behavior runs in these schedules.
struct LoomBytes(loom::cell::UnsafeCell<u8>);
impl LoomBytes {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
    fn write(&self, value: u8) { self.0.with_mut(|ptr| unsafe { *ptr = value }); }
    fn read(&self) -> u8 { self.0.with(|ptr| unsafe { *ptr }) }
}
struct ShuttleBytes(shuttle::sync::atomic::AtomicU8);
impl ShuttleBytes {
    fn new() -> Self { Self(shuttle::sync::atomic::AtomicU8::new(0)) }
    fn write(&self, value: u8) { self.0.store(value, shuttle::sync::atomic::Ordering::Relaxed); }
    fn read(&self) -> u8 { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
}

macro_rules! gpu_rpc {
    ($module:ident, $tool:ident, $bytes:ident, $run:path) => {
        mod $module {
            use $tool::{sync::{Arc, Mutex, atomic::AtomicU64}, thread};
            use super::$bytes as Bytes;
            mod custody {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/dvm_gpu_rpc_custody.rs"));
            }
            use custody::*;
            mod wait {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/dvm_gpu_rpc_wait.rs"));
            }
            use wait::*;
            mod backing {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/app_backing_control.rs"));
            }

            #[test]
            fn app_backing_probe_cpu_publication_and_completion() {
                $run(|| {
                    use $tool::sync::atomic::{AtomicU32, Ordering};
                    use backing::*;
                    // The peer models the CPU copy control, not GPU DMA or
                    // Linux's DMA-BUF reservation. Loom tracks payload access.
                    let shared = Arc::new((AtomicU32::new(0), AtomicU32::new(0), Bytes::new(), Bytes::new()));
                    let peer = shared.clone();
                    let worker = thread::spawn(move || {
                        if peer.1.load(Ordering::Acquire) == DESTINATION_READY {
                            assert_eq!(peer.0.load(Ordering::Acquire), SOURCE_READY);
                            assert_eq!(peer.2.read(), 29);
                            peer.3.write(29);
                            peer.1.store(COPY_COMPLETE, Ordering::Release);
                        }
                    });
                    shared.2.write(29);
                    publish_ready(&shared.0, &shared.1);
                    if observe_destination(&shared.1) == COPY_COMPLETE {
                        assert_eq!(shared.3.read(), 29);
                    }
                    worker.join().unwrap();
                    if observe_destination(&shared.1) == COPY_COMPLETE {
                        assert_eq!(shared.3.read(), 29);
                    }
                });
            }

            #[test]
            fn gpu_rpc_payload_and_credit_publish_in_order() {
                $run(|| {
                    struct Ring {
                        request: AtomicU64,
                        completion: AtomicU64,
                        credit: AtomicU64,
                        payload: Bytes,
                    }
                    let ring = Arc::new(Ring { request: AtomicU64::new(0), completion: AtomicU64::new(0),
                        credit: AtomicU64::new(0), payload: Bytes::new() });
                    let peer = ring.clone();
                    let worker = thread::spawn(move || {
                        if observe_cursor(&peer.request) == 1 {
                            assert_eq!(peer.payload.read(), 11);
                            peer.payload.write(29);
                            publish_cursor(&peer.completion, 1);
                            if observe_cursor(&peer.credit) == 1 {
                                peer.payload.write(47);
                            }
                        }
                    });
                    ring.payload.write(11);
                    publish_cursor(&ring.request, 1);
                    if observe_cursor(&ring.completion) == 1 {
                        assert_eq!(ring.payload.read(), 29);
                        publish_cursor(&ring.credit, 1);
                    }
                    worker.join().unwrap();
                });
            }

            #[test]
            fn gpu_rpc_abandon_holds_slot_until_exact_reply() {
                $run(|| {
                    let expected = ReplyKey { ticket: 17, context: 21, op: 4 };
                    let state = Arc::new(Mutex::new(PendingState::Waiting));
                    let timeout = state.clone();
                    let client = thread::spawn(move || {
                        let mut current = timeout.lock().unwrap();
                        if *current == PendingState::Waiting { *current = PendingState::Abandoned; }
                    });
                    let reply = state.clone();
                    let peer = thread::spawn(move || {
                        for foreign in [ReplyKey { context: 22, ..expected }, ReplyKey { op: 9, ..expected }, ReplyKey { ticket: 18, ..expected }] {
                            assert!(!reply.lock().unwrap().admits_reply(expected, foreign));
                        }
                        let mut current = reply.lock().unwrap();
                        assert!(current.admits_reply(expected, expected));
                        *current = if *current == PendingState::Abandoned { PendingState::Free } else { PendingState::Done };
                    });
                    client.join().unwrap();
                    peer.join().unwrap();
                    let current = *state.lock().unwrap();
                    assert!(matches!(current, PendingState::Free | PendingState::Done));
                    assert!(!current.admits_reply(expected, expected));
                });
            }

            #[test]
            fn gpu_rpc_waiter_publication_cannot_miss_irq() {
                $run(|| {
                    let shared = Arc::new((FenceWaiters::<1>::new(), AtomicU64::new(0)));
                    let producer = shared.clone();
                    let irq = thread::spawn(move || {
                        let mut woke = false;
                        publish_irq(&producer.1);
                        producer.0.wake(|task| woke |= task == 17);
                        woke
                    });
                    // Model the scheduler's park commit; the registration
                    // stays live until the modeled IRQ has finished.
                    let _registration = shared.0.arm(17).unwrap();
                    let saw_epoch = irq_after_arm(&shared.1, 0);
                    assert!(irq.join().unwrap() || saw_epoch);
                });
            }

            #[test]
            fn gpu_rpc_unrelated_irq_ends_slice_instead_of_retrying_arm() {
                $run(|| {
                    let epoch = AtomicU64::new(0);
                    with_irq_recheck(&epoch, || false, |abort, post_arm_abort| {
                        assert!(!abort());
                        // The park races an interrupt for a different request;
                        // the exact completion predicate is still false.
                        publish_irq(&epoch);
                        assert!(post_arm_abort());
                        assert!(abort(), "timer loop would spin on the same epoch");
                    });
                    with_irq_recheck(&epoch, || false, |abort, post_arm_abort| {
                        assert!(!abort());
                        assert!(!post_arm_abort(), "next slice must use a fresh epoch");
                    });
                });
            }

            #[test]
            fn gpu_rpc_fence_waiters_do_not_displace_each_other() {
                $run(|| {
                    let waiters = Arc::new(FenceWaiters::<2>::new());
                    let first = waiters.arm(17).unwrap();
                    let second = waiters.arm(19).unwrap();
                    assert!(waiters.arm(23).is_none());
                    let irq = waiters.clone();
                    let race = thread::spawn(move || irq.wake(|task| assert!([17, 19, 23].contains(&task))));
                    drop(first);
                    let replacement = waiters.arm(23).unwrap();
                    race.join().unwrap();
                    let mut tasks = std::vec::Vec::new();
                    waiters.wake(|task| tasks.push(task));
                    tasks.sort_unstable();
                    assert_eq!(tasks, [19, 23]);
                    drop(second);
                    drop(replacement);
                    waiters.wake(|_| panic!("wake after releasing every registration"));
                });
            }

            #[test]
            fn gpu_rpc_abandoned_submit_cannot_grant_reused_credit() {
                $run(|| {
                    let slot = Arc::new(Mutex::new(FenceEntry::FREE));
                    assert!(slot.lock().unwrap().reserve(2, 5));
                    let abandoned = slot.clone();
                    let closing = thread::spawn(move || {
                        let mut slot = abandoned.lock().unwrap();
                        slot.retire_ticket(2);
                        assert!(slot.reserve(3, 6));
                    });
                    let reply = slot.clone();
                    let completion = thread::spawn(move || {
                        let mut slot = reply.lock().unwrap();
                        assert!(!slot.signal(2, 5, 0), "signal before grant");
                        let old = slot.ticket == 2;
                        assert_eq!(slot.grant(2, 5), old);
                        assert_eq!(slot.signal(2, 5, -5), old);
                    });
                    closing.join().unwrap();
                    completion.join().unwrap();
                    let mut slot = slot.lock().unwrap();
                    assert_eq!(slot.state, FenceState::Reserved);
                    assert!(slot.grant(3, 6));
                    assert!(slot.signal(3, 6, 0));
                });
            }

            #[test]
            fn gpu_rpc_close_and_signal_do_not_leak_or_rebind_a_fence() {
                $run(|| {
                    let slot = Arc::new(Mutex::new(FenceEntry { state: FenceState::Pending, ticket: 2, context: 5 }));
                    let closer = slot.clone();
                    let closing = thread::spawn(move || {
                        let mut entry = closer.lock().unwrap();
                        entry.retire_context(5);
                        assert_eq!(entry.state, FenceState::Free);
                        *entry = FenceEntry { state: FenceState::Pending, ticket: 3, context: 6 };
                    });
                    let signaler = slot.clone();
                    let signal = thread::spawn(move || {
                        let mut entry = signaler.lock().unwrap();
                        let ticket = entry.ticket;
                        assert!(!entry.signal(ticket, 9, 0));
                        let targets_old = ticket == 2;
                        assert_eq!(entry.signal(2, 5, 0), targets_old);
                    });
                    closing.join().unwrap();
                    signal.join().unwrap();
                    let mut latest = slot.lock().unwrap();
                    assert_eq!(latest.state, FenceState::Pending);
                    assert!(latest.signal(3, 6, -5));
                    assert_eq!(latest.state, FenceState::Signaled(-5));
                });
            }
        }
    };
}

gpu_rpc!(loom_gpu_rpc, loom, LoomBytes, crate::ring3_concurrency::loom_run);
gpu_rpc!(shuttle_gpu_rpc, shuttle, ShuttleBytes, crate::ring3_concurrency::shuttle_run);
