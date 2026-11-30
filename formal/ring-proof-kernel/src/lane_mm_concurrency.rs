//! loom and shuttle tests of lane_mm (see `lane!` in lib.rs).
//!
//! One body, two schedulers per macro, as in `ring3_concurrency.rs`. Tests whose
//! argument is the `SeqCst` total order (store-buffering between an applier and
//! a closer) are instantiated for shuttle only: loom models `SeqCst` as
//! acquire/release and would report the shipped, correct protocol as broken.

/// loom runner with room for the single-threaded setup (a drained 128-frame pool
/// is hundreds of atomic operations before the racing threads even start).
#[cfg(test)]
pub(crate) fn mm_loom_run(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.max_branches = 100_000;
    builder.check(f);
}

macro_rules! mm_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$src::mm_lease_table::{LeaseRefusal, LeaseTable, MmTarget};
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            fn target(pid: u64, generation: u32) -> MmTarget {
                MmTarget { pid, process_generation: generation, mm_generation: generation + 100 }
            }

            /// Two openers race on an empty table (chunk publication included).
            /// Slots and tickets are distinct, and an identity learned through a
            /// relaxed hand-off is fully visible to `begin_apply`'s acquire.
            #[test]
            fn lease_open_issues_distinct_slots_and_publishes_identity() {
                $run(|| {
                    let table = Arc::new(LeaseTable::new());
                    let board = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
                    let handles: std::vec::Vec<_> = (0..2_u64)
                        .map(|who| {
                            let table = table.clone();
                            let board = board.clone();
                            thread::spawn(move || {
                                let mine = target(10 + who, 3 + who as u32);
                                let (index, ticket) = table.try_open(mine, 2).unwrap();
                                board[who as usize].store(ticket, Ordering::Relaxed);
                                let other = 1 - who;
                                let seen = board[other as usize].load(Ordering::Relaxed);
                                if seen != 0 {
                                    let theirs = target(10 + other, 3 + other as u32);
                                    // The hand-off is relaxed, so the slot may still look
                                    // unpublished (refused); if it validates, the identity
                                    // must be the published one, never a torn mix.
                                    if let Ok((_, bound)) = table.begin_apply(seen, theirs.pid) {
                                        assert_eq!(bound, theirs, "identity must be published with the ticket");
                                        table.end_apply((seen & 0xF_FFFF) as usize);
                                    }
                                }
                                (index, ticket)
                            })
                        })
                        .collect();
                    let a = handles.into_iter().map(|h| h.join().unwrap()).collect::<std::vec::Vec<_>>();
                    assert_ne!(a[0].0, a[1].0, "two live leases share a slot");
                    assert_ne!(a[0].1, a[1].1, "two live leases share a ticket");
                });
            }

            /// The owner closing a lease and the reclaimer declaring its
            /// incarnation dead race for one slot: exactly one retires it, the
            /// slot returns to the pool once (never lost, never issued twice).
            #[test]
            fn lease_close_and_reclaim_free_the_slot_exactly_once() {
                $run(|| {
                    let table = Arc::new(LeaseTable::new());
                    let (index, ticket) = table.try_open(target(1, 3), 2).unwrap();
                    let closer = {
                        let table = table.clone();
                        thread::spawn(move || table.retire_and_drain(index, ticket, $tool::hint::spin_loop))
                    };
                    let reclaimer = {
                        let table = table.clone();
                        thread::spawn(move || table.reclaim_dead(&|_| false, None, 2))
                    };
                    let closed_by_owner = closer.join().unwrap();
                    reclaimer.join().unwrap();
                    let _ = closed_by_owner;
                    assert_eq!(
                        table.begin_apply(ticket, 1).err(),
                        Some(LeaseRefusal::NoRequest),
                        "a closed or reclaimed ticket must confer nothing"
                    );
                    // The pool holds two chunks of two slots: all four must be
                    // issuable, to distinct slots, with the pid cap not reached.
                    let mut seen = std::vec::Vec::new();
                    for pid in 0..4_u64 {
                        let (i, _) = table.try_open(target(20 + pid, 3), 2).expect("a slot was lost");
                        assert!(!seen.contains(&i), "slot {i} issued twice");
                        seen.push(i);
                    }
                    assert!(table.try_open(target(99, 3), 2).is_err(), "more than the pool was issued");
                });
            }
        }
    };
}

/// Store-buffering tests: shuttle only (sequentially consistent scheduler).
macro_rules! mm_sc_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$src::mm_lease_table::{LeaseRefusal, LeaseTable, MmTarget};
            use $tool::sync::atomic::{AtomicBool, AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            fn target(pid: u64, generation: u32) -> MmTarget {
                MmTarget { pid, process_generation: generation, mm_generation: generation + 100 }
            }

            /// An effect that began never outlives the close that follows it,
            /// and a close that finished admits no later effect: either the
            /// applier sees the retirement or the closer sees the applier.
            #[test]
            fn lease_apply_never_outlives_close() {
                $run(|| {
                    let table = Arc::new(LeaseTable::new());
                    let (index, ticket) = table.try_open(target(1, 3), 2).unwrap();
                    let closed = Arc::new(AtomicBool::new(false));
                    let applier = {
                        let (table, closed) = (table.clone(), closed.clone());
                        thread::spawn(move || {
                            if let Ok((slot, bound)) = table.begin_apply(ticket, 1) {
                                assert_eq!(bound, target(1, 3));
                                assert!(!closed.load(Ordering::SeqCst), "effect ran after close returned");
                                table.end_apply(slot);
                                true
                            } else {
                                false
                            }
                        })
                    };
                    let closer = {
                        let (table, closed) = (table.clone(), closed.clone());
                        thread::spawn(move || {
                            assert!(table.retire_and_drain(index, ticket, $tool::hint::spin_loop));
                            closed.store(true, Ordering::SeqCst);
                        })
                    };
                    let _admitted = applier.join().unwrap();
                    closer.join().unwrap();
                    assert_eq!(table.begin_apply(ticket, 1).err(), Some(LeaseRefusal::NoRequest));
                    assert_eq!(table.active_appliers(index), 0, "an announce was not balanced");
                });
            }

            /// A slot recycled to a new tenant is never reachable through the
            /// old ticket: an apply either binds the old incarnation exactly or
            /// is refused with `NoRequest` (never `WrongProcess`, never a mix).
            #[test]
            fn lease_recycled_slot_never_crosses_incarnations() {
                $run(|| {
                    let table = Arc::new(LeaseTable::new());
                    let board = Arc::new(AtomicU64::new(0));
                    let owner = {
                        let (table, board) = (table.clone(), board.clone());
                        thread::spawn(move || {
                            let (index, ticket) = table.try_open(target(1, 3), 2).unwrap();
                            board.store(ticket, Ordering::SeqCst);
                            assert!(table.retire_and_drain(index, ticket, $tool::hint::spin_loop));
                            let (again, newer) = table.try_open(target(2, 9), 2).unwrap();
                            assert_eq!(again, index, "the freed slot is the first free one");
                            assert_ne!(newer, ticket, "a recycled slot reissues a ticket");
                        })
                    };
                    let stale = {
                        let (table, board) = (table.clone(), board.clone());
                        thread::spawn(move || {
                            let ticket = board.load(Ordering::SeqCst);
                            if ticket == 0 {
                                return;
                            }
                            match table.begin_apply(ticket, 1) {
                                Ok((slot, bound)) => {
                                    assert_eq!(bound, target(1, 3), "old ticket bound another incarnation");
                                    table.end_apply(slot);
                                }
                                Err(refusal) => assert_eq!(refusal, LeaseRefusal::NoRequest),
                            }
                        })
                    };
                    owner.join().unwrap();
                    stale.join().unwrap();
                });
            }

            /// Three same-pid openers against a cap of two never all succeed,
            /// and the slot a refused opener rolled back is not leaked.
            #[test]
            fn lease_pid_cap_never_over_admits_and_never_leaks_a_slot() {
                $run(|| {
                    let table = Arc::new(LeaseTable::new());
                    let handles: std::vec::Vec<_> = (0..3)
                        .map(|_| {
                            let table = table.clone();
                            thread::spawn(move || table.try_open(target(7, 3), 2).ok())
                        })
                        .collect();
                    let granted: std::vec::Vec<(usize, u64)> =
                        handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
                    assert!(granted.len() <= 2, "cap of two admitted {}", granted.len());
                    for (index, ticket) in &granted {
                        assert!(table.retire_and_drain(*index, *ticket, $tool::hint::spin_loop));
                    }
                    for pid in 0..4_u64 {
                        assert!(table.try_open(target(30 + pid, 3), 2).is_ok(), "a refused open leaked its slot");
                    }
                });
            }
        }
    };
}


macro_rules! mm_grant_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$src::mm_grant_registry::{
                FRAME_RIGHT_READ, FaultFramePool, FrameGrantBinding, FrameGrantError, FrameGrantTable,
                MAX_PREALLOCATED_PAGER_FAULT_FRAMES,
            };
            use $tool::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            fn binding(token: u64) -> FrameGrantBinding {
                FrameGrantBinding {
                    fault_token: token,
                    process_generation: 3,
                    mm_generation: 5,
                    vma_generation: 7,
                    pager_epoch: 11,
                }
            }

            /// A pool filled with frames `0x1000 * (n + 1)`, then drained by
            /// `drain` single-threaded reserves (their frames are returned).
            fn drained_pool(drain: usize) -> (Arc<FaultFramePool>, std::vec::Vec<u64>) {
                let pool = Arc::new(FaultFramePool::new());
                let next = AtomicUsize::new(0);
                pool.initialize(
                    || Some(0x1000 * (next.fetch_add(1, Ordering::Relaxed) as u64 + 1)),
                    |_| panic!("a clean fill releases nothing"),
                )
                .unwrap();
                let taken = (0..drain).map(|_| pool.reserve().unwrap()).collect();
                (pool, taken)
            }

            /// Racing takers of one live grant: exactly one claims it, with the
            /// frame that was published; two publishers never share a slot.
            #[test]
            fn grant_claim_is_exactly_once_and_publishers_never_share_a_slot() {
                $run(|| {
                    let table = Arc::new(FrameGrantTable::new());
                    let first = table.publish(0x2000, binding(1), FRAME_RIGHT_READ, false).unwrap();
                    let takers: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let table = table.clone();
                            thread::spawn(move || table.take(first, binding(1), FRAME_RIGHT_READ).ok())
                        })
                        .collect();
                    let publisher = {
                        let table = table.clone();
                        thread::spawn(move || table.publish(0x3000, binding(2), FRAME_RIGHT_READ, false))
                    };
                    let claimed: std::vec::Vec<_> =
                        takers.into_iter().filter_map(|h| h.join().unwrap()).collect();
                    assert_eq!(claimed.len(), 1, "a one-shot grant was claimed {} times", claimed.len());
                    assert_eq!(claimed[0].frame_phys, 0x2000, "the claim returned another grant's frame");
                    let second = publisher.join().unwrap().expect("a free slot existed for the second grant");
                    assert_ne!(first, second, "two live grants share a handle");
                    let again = table.take(second, binding(2), FRAME_RIGHT_READ).unwrap();
                    assert_eq!(again.frame_phys, 0x3000, "publisher payload was mixed with another grant");
                });
            }

            /// A consumed grant's slot is republished while a holder of the old
            /// handle still tries to claim: it can neither claim twice nor claim
            /// the new tenant, even under the new tenant's binding.
            #[test]
            fn grant_stale_handle_never_claims_a_republished_slot() {
                $run(|| {
                    let table = Arc::new(FrameGrantTable::new());
                    let old = table.publish(0x2000, binding(1), FRAME_RIGHT_READ, false).unwrap();
                    // Fill the other slot so the republication must reuse `old`'s.
                    table.publish(0x9000, binding(9), FRAME_RIGHT_READ, false).unwrap();
                    let renewed = Arc::new(AtomicU64::new(0));
                    let owner = {
                        let (table, renewed) = (table.clone(), renewed.clone());
                        thread::spawn(move || {
                            // The owner races the stale holder for the one claim of `old`.
                            let Ok(grant) = table.take(old, binding(1), FRAME_RIGHT_READ) else {
                                return false;
                            };
                            assert_eq!(grant.frame_phys, 0x2000);
                            let new = table.publish(0x3000, binding(2), FRAME_RIGHT_READ, false).unwrap();
                            assert_ne!(new, old, "a reused slot reissued the old handle");
                            renewed.store(new, Ordering::Release);
                            true
                        })
                    };
                    let stale = {
                        let table = table.clone();
                        thread::spawn(move || {
                            // Under the new tenant's binding: must never succeed.
                            assert_eq!(
                                table.take(old, binding(2), FRAME_RIGHT_READ).err(),
                                Some(FrameGrantError::Stale),
                                "an old handle claimed the republished grant"
                            );
                            table.take(old, binding(1), FRAME_RIGHT_READ).ok().map(|g| g.frame_phys)
                        })
                    };
                    let owner_won = owner.join().unwrap();
                    let stale_claim = stale.join().unwrap();
                    assert!(
                        owner_won != stale_claim.is_some(),
                        "the one-shot grant was claimed {} times",
                        u8::from(owner_won) + u8::from(stale_claim.is_some())
                    );
                    if owner_won {
                        let new = renewed.load(Ordering::Acquire);
                        assert_eq!(table.take(new, binding(2), FRAME_RIGHT_READ).unwrap().frame_phys, 0x3000);
                    } else {
                        assert_eq!(stale_claim, Some(0x2000));
                    }
                });
            }

            /// Two reservers and a producer around one remaining frame: every
            /// frame goes to exactly one claimant, none is lost or invented.
            #[test]
            fn fault_reserve_hands_each_frame_to_exactly_one_claimant() {
                $run(|| {
                    let (pool, drained) = drained_pool(MAX_PREALLOCATED_PAGER_FAULT_FRAMES - 1);
                    assert_eq!(pool.available(), 1);
                    let reservers: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let pool = pool.clone();
                            thread::spawn(move || pool.reserve().ok())
                        })
                        .collect();
                    let producer = {
                        let pool = pool.clone();
                        thread::spawn(move || pool.publish(0x20_0000))
                    };
                    let mut got: std::vec::Vec<u64> =
                        reservers.into_iter().filter_map(|h| h.join().unwrap()).collect();
                    producer.join().unwrap().expect("a vacancy existed for the producer");
                    while let Ok(frame) = pool.reserve() {
                        got.push(frame);
                    }
                    assert_eq!(pool.available(), 0, "census disagrees with the claimed frames");
                    let mut want: std::vec::Vec<u64> = (1..=MAX_PREALLOCATED_PAGER_FAULT_FRAMES as u64)
                        .map(|n| 0x1000 * n)
                        .filter(|frame| !drained.contains(frame))
                        .collect();
                    want.push(0x20_0000);
                    got.sort_unstable();
                    want.sort_unstable();
                    assert_eq!(got, want, "a frame was duplicated, lost or invented");
                });
            }

            /// The boot fill racing a fault: a reserve sees either a pool that is
            /// not ready or a complete, correctly published frame.
            #[test]
            fn fault_reserve_never_observes_a_filling_pool() {
                $run(|| {
                    let pool = Arc::new(FaultFramePool::new());
                    let filler = {
                        let pool = pool.clone();
                        thread::spawn(move || {
                            let next = AtomicUsize::new(0);
                            pool.initialize(
                                || Some(0x1000 * (next.fetch_add(1, Ordering::Relaxed) as u64 + 1)),
                                |_| panic!("a clean fill releases nothing"),
                            )
                        })
                    };
                    let reserved = pool.reserve();
                    filler.join().unwrap().unwrap();
                    match reserved {
                        Ok(frame) => {
                            assert!(frame != 0 && frame % 0x1000 == 0, "reserved a torn frame {frame:#x}");
                            assert!(frame <= 0x1000 * MAX_PREALLOCATED_PAGER_FAULT_FRAMES as u64);
                            assert_eq!(pool.available(), MAX_PREALLOCATED_PAGER_FAULT_FRAMES - 1);
                        }
                        Err(error) => {
                            assert_eq!(error, FrameGrantError::Pressure, "a cold pool is Pressure");
                            assert_eq!(pool.available(), MAX_PREALLOCATED_PAGER_FAULT_FRAMES);
                        }
                    }
                });
            }
        }
    };
}


macro_rules! mm_exec_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$src::mm_execution_refs::{Queue, Refs, Retired};
            use core::ptr::NonNull;
            use $tool::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            struct Node {
                refs: Refs,
                next: AtomicPtr<Node>,
                id: usize,
            }
            impl Retired for Node {
                fn link(&self) -> &AtomicPtr<Node> {
                    &self.next
                }
                fn refs(&self) -> &Refs {
                    &self.refs
                }
            }
            /// The node pointer crosses threads; the protocol under test is what
            /// makes that sound.
            #[derive(Clone, Copy)]
            struct Handle(NonNull<Node>);
            // SAFETY: model-only wrapper; nodes are freed by the single drain consumer.
            unsafe impl Send for Handle {}
            // SAFETY: as above, the node is only reached through atomics.
            unsafe impl Sync for Handle {}

            fn node(id: usize) -> Handle {
                Handle(NonNull::from(Box::leak(Box::new(Node {
                    refs: Refs::new(),
                    next: AtomicPtr::new(core::ptr::null_mut()),
                    id,
                }))))
            }
            fn refs<'a>(handle: Handle) -> &'a Refs {
                // SAFETY: the node outlives every holder: it is freed only by `drain`
                // after the last release, which is what the tests below check.
                unsafe { &handle.0.as_ref().refs }
            }

            /// Pinners racing the owner's drop: the last release pushes the node
            /// exactly once, nothing is admitted after the seal completed, and the
            /// retired node is fully closed with no reference left.
            #[test]
            fn exec_pins_race_owner_drop_and_retire_exactly_once() {
                $run(|| {
                    let queue = Arc::new(Queue::<Node>::new());
                    let handle = node(1);
                    let sealed = Arc::new(AtomicBool::new(false));
                    let pushes = Arc::new(AtomicUsize::new(0));
                    let pinners: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let (queue, sealed, pushes) = (queue.clone(), sealed.clone(), pushes.clone());
                            thread::spawn(move || {
                                let closed_before = sealed.load(Ordering::SeqCst);
                                if refs(handle).acquire() {
                                    assert!(!closed_before, "a pin was admitted after the seal returned");
                                    if refs(handle).release() {
                                        pushes.fetch_add(1, Ordering::SeqCst);
                                        // SAFETY: last release, pushed once.
                                        unsafe { queue.push(handle.0) };
                                    }
                                }
                            })
                        })
                        .collect();
                    // Owner drop: seal, then release the owner's reference.
                    refs(handle).seal();
                    sealed.store(true, Ordering::SeqCst);
                    if refs(handle).release() {
                        pushes.fetch_add(1, Ordering::SeqCst);
                        // SAFETY: last release, pushed once.
                        unsafe { queue.push(handle.0) };
                    }
                    for pinner in pinners {
                        pinner.join().unwrap();
                    }
                    assert_eq!(pushes.load(Ordering::SeqCst), 1, "the node was not retired exactly once");
                    let mut ids = std::vec::Vec::new();
                    assert_eq!(queue.drain(8, |node| ids.push(node.id)), 1);
                    assert_eq!(ids, [1]);
                });
            }

            /// An activation grant racing the activation close: close succeeds
            /// only when no grant is live, a grant is never admitted after a
            /// successful close, and the grant's physical reference balances.
            #[test]
            fn exec_activation_close_and_grants_never_overlap() {
                $run(|| {
                    let queue = Arc::new(Queue::<Node>::new());
                    let handle = node(2);
                    // The pinner holds a physical reference of its own.
                    assert!(refs(handle).acquire());
                    let closed = Arc::new(AtomicBool::new(false));
                    let live = Arc::new(AtomicUsize::new(0));
                    let pinner = {
                        let (closed, live) = (closed.clone(), live.clone());
                        thread::spawn(move || {
                            if refs(handle).try_activate() {
                                assert!(!closed.load(Ordering::SeqCst), "a grant was admitted after close");
                                live.fetch_add(1, Ordering::SeqCst);
                                live.fetch_sub(1, Ordering::SeqCst);
                                refs(handle).release_activation();
                                // Drop of the grant's own physical reference.
                                assert!(!refs(handle).release(), "grant dropped the last reference");
                            }
                        })
                    };
                    let won = refs(handle).try_seal_activation();
                    if won {
                        assert_eq!(live.load(Ordering::SeqCst), 0, "close succeeded over a live grant");
                        closed.store(true, Ordering::SeqCst);
                    }
                    pinner.join().unwrap();
                    // Idempotent once closed; whichever order, the close completes.
                    assert!(refs(handle).try_seal_activation() || !won);
                    refs(handle).seal();
                    // Release the pinner's and the owner's references.
                    assert!(!refs(handle).release());
                    assert!(refs(handle).release());
                    // SAFETY: last release, pushed once.
                    unsafe { queue.push(handle.0) };
                    assert_eq!(queue.drain(8, |_| {}), 1, "unbalanced references or grants");
                });
            }

            /// Producers racing two consumers: every retired node is reclaimed
            /// exactly once and a second concurrent consumer never double-frees.
            #[test]
            fn exec_queue_reclaims_each_node_exactly_once() {
                $run(|| {
                    let queue = Arc::new(Queue::<Node>::new());
                    let seen = Arc::new(Mutex::new(std::vec::Vec::new()));
                    let producer = {
                        let queue = queue.clone();
                        thread::spawn(move || {
                            for id in [1, 2] {
                                let handle = node(id);
                                refs(handle).seal();
                                assert!(refs(handle).release());
                                // SAFETY: last release, pushed once.
                                unsafe { queue.push(handle.0) };
                            }
                        })
                    };
                    let consumer = {
                        let (queue, seen) = (queue.clone(), seen.clone());
                        thread::spawn(move || {
                            queue.drain(8, |node| seen.lock().unwrap().push(node.id));
                        })
                    };
                    queue.drain(8, |node| seen.lock().unwrap().push(node.id));
                    producer.join().unwrap();
                    consumer.join().unwrap();
                    queue.drain(8, |node| seen.lock().unwrap().push(node.id));
                    let mut seen = seen.lock().unwrap().clone();
                    seen.sort_unstable();
                    assert_eq!(seen, [1, 2], "a retired node was lost or reclaimed twice");
                });
            }
        }
    };
}

/// A pool filled by two racing initializers is filled once, by one of them.
macro_rules! mm_grant_sc_concurrency {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_mm::$src::mm_grant_registry::{
                FaultFramePool, FrameGrantError, MAX_PREALLOCATED_PAGER_FAULT_FRAMES,
            };
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn fault_pool_has_exactly_one_initializer() {
                $run(|| {
                    let pool = Arc::new(FaultFramePool::new());
                    let allocated = Arc::new(AtomicUsize::new(0));
                    let handles: std::vec::Vec<_> = (0..2)
                        .map(|_| {
                            let (pool, allocated) = (pool.clone(), allocated.clone());
                            thread::spawn(move || {
                                pool.initialize(
                                    || Some(0x1000 * (allocated.fetch_add(1, Ordering::Relaxed) as u64 + 1)),
                                    |_| panic!("no frame is rejected"),
                                )
                            })
                        })
                        .collect();
                    let results: std::vec::Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
                    assert!(results.iter().any(Result::is_ok), "nobody filled the pool");
                    for result in &results {
                        assert!(matches!(result, Ok(()) | Err(FrameGrantError::Pressure)));
                    }
                    assert_eq!(
                        allocated.load(Ordering::Relaxed),
                        MAX_PREALLOCATED_PAGER_FAULT_FRAMES,
                        "the pool was filled more than once"
                    );
                    assert_eq!(pool.available(), MAX_PREALLOCATED_PAGER_FAULT_FRAMES);
                });
            }

            fn drained_pool(drain: usize) -> (Arc<FaultFramePool>, std::vec::Vec<u64>) {
                let pool = Arc::new(FaultFramePool::new());
                let next = AtomicUsize::new(0);
                pool.initialize(
                    || Some(0x1000 * (next.fetch_add(1, Ordering::Relaxed) as u64 + 1)),
                    |_| panic!("a clean fill releases nothing"),
                )
                .unwrap();
                let taken = (0..drain).map(|_| pool.reserve().unwrap()).collect();
                (pool, taken)
            }

            /// A refill request raised by a reserve is never lost to the
            /// producer pass that consumes the previous one. Shuttle only: loom 0.7.2
            /// lets a swap read a stale value past a later store (the swap is not
            /// atomic with respect to modification order), which is not the
            /// hardware or C++ behaviour, so it reports this correct protocol broken.
            #[test]
            fn fault_refill_request_survives_the_producer_pass() {
                $run(|| {
                    // 31 reserves leave 97 frames; the 32nd crosses the 75 % mark.
                    let (pool, _drained) = drained_pool(MAX_PREALLOCATED_PAGER_FAULT_FRAMES / 4 - 1);
                    assert!(!pool.refill_requested());
                    let consumer = {
                        let pool = pool.clone();
                        thread::spawn(move || {
                            pool.reserve().unwrap();
                        })
                    };
                    let producer = {
                        let pool = pool.clone();
                        thread::spawn(move || {
                            // The service pass: consume the request, and keep the wake
                            // reason while the pool is not full again.
                            if pool.take_refill_request() && pool.has_empty_slot() {
                                pool.request_refill();
                            }
                        })
                    };
                    consumer.join().unwrap();
                    producer.join().unwrap();
                    assert!(pool.refill_requested(), "a low-water crossing left no wake reason behind");
                });
            }
        }
    };
}

#[cfg(test)]
mm_concurrency!(loom_mm, loom, lv, crate::ring3_concurrency::loom_run);
#[cfg(test)]
mm_concurrency!(shuttle_mm, shuttle, sv, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
mm_sc_concurrency!(shuttle_mm_sc, shuttle, sv, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
mm_grant_concurrency!(loom_mm_grant, loom, lv, crate::lane_mm_concurrency::mm_loom_run);
#[cfg(test)]
mm_grant_concurrency!(shuttle_mm_grant, shuttle, sv, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
mm_grant_sc_concurrency!(shuttle_mm_grant_sc, shuttle, sv, crate::ring3_concurrency::shuttle_run);
#[cfg(test)]
mm_exec_concurrency!(loom_mm_exec, loom, lv, crate::lane_mm_concurrency::mm_loom_run);
#[cfg(test)]
mm_exec_concurrency!(shuttle_mm_exec, shuttle, sv, crate::ring3_concurrency::shuttle_run);
