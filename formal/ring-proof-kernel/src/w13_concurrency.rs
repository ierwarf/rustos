//! Wave 13 concurrency proofs (`formal/ring-proofs.d/w13_concurrency.tsv`).
//!
//! Covers:
//! - Real compiled `kernel/ps/src/multitask/scheduler/idle_poll.rs` (Shuttle, Dekker SeqCst)
//! - Real compiled `kernel/compat/src/user/syscall/linux/service_ops/vfs_attr_coherence.rs` (Shuttle, SeqCst)
//! - Mirror-anchored `huge.rs::clear_planned_huge_pde` (Loom+Shuttle)
//! - Mirror-anchored `runqueue.rs::publish_load`/`snapshot_published_range` + odd-sentinel fallback (Loom+Shuttle)
//! - Mirror-anchored `donation_ledger.rs::CLASS_CLAIMS`/`CLASS_PUBLICATION_SEQUENCE` (Shuttle, Dekker SeqCst)
//! - Mirror-anchored `services/vfsd/src/state_storage.rs::DIRTY_KEYS_COUNT`/`DIRTY_RETIRE_SEQ`/`DIRTY_VERIFIED_SEQ` (Loom+Shuttle)
//! - Mirror-anchored `services/procd/src/main.rs::PARKED_EXECUTORS`/`WORK_SEQ` (Shuttle, Dekker SeqCst) + `STACK_STATE` (Loom+Shuttle)

macro_rules! w13_dual_cases {
    ($module:ident, $tool:ident, $run:path, $cell:ty, $new_cell:expr, $read_cell:expr, $write_cell:expr) => {
        mod $module {
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
            use $tool::thread;

            struct Tracked($cell);
            unsafe impl Sync for Tracked {}

            // --- huge.rs::clear_planned_huge_pde ---
            const HUGE_ACCESSED: u64 = 1 << 5;
            const HUGE_DIRTY: u64 = 1 << 6;
            const AD_BITS: u64 = HUGE_ACCESSED | HUGE_DIRTY;
            const HUGE_BASE_RAW: u64 = 0x2000_0000 | (1 << 0) | (1 << 1) | (1 << 2) | (1 << 7);

            /// Exact CAS loop from `kernel/mm/src/memory/address_space/huge.rs::clear_planned_huge_pde`.
            #[test]
            fn huge_pde_clear_handles_concurrent_ad_drift() {
                $run(|| {
                    let entry = Arc::new(AtomicU64::new(HUGE_BASE_RAW));
                    let hw = {
                        let entry = entry.clone();
                        thread::spawn(move || {
                            entry.fetch_or(HUGE_ACCESSED, Ordering::Relaxed);
                            entry.fetch_or(HUGE_DIRTY, Ordering::Relaxed);
                        })
                    };
                    let plan_raw = HUGE_BASE_RAW;
                    let mut current = plan_raw;
                    loop {
                        match entry.compare_exchange_weak(
                            current,
                            0,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(observed) => {
                                assert_eq!(
                                    observed & !AD_BITS,
                                    plan_raw & !AD_BITS,
                                    "direct huge unmap lost VMA ownership"
                                );
                                current = observed;
                            }
                        }
                    }
                    hw.join().unwrap();
                    // Verify the CAS loop accepted any concurrent A/D drift and
                    // cleared every non-A/D bit (on real x86 hardware, A/D bits
                    // are only set while PRESENT is set).
                    let final_val = entry.load(Ordering::Acquire);
                    assert_eq!(
                        final_val & !AD_BITS,
                        0,
                        "cleared huge PDE retained non-A/D bits: {final_val:#x}"
                    );
                });
            }

            // --- runqueue.rs::publish_load / snapshot_published_range ---
            const NO_SLOT: u32 = u32::MAX;

            struct RunQueueMirror {
                published_sequence: AtomicU64,
                published_count: AtomicUsize,
                published_slots: [AtomicU32; 2],
            }

            impl RunQueueMirror {
                fn new() -> Self {
                    Self {
                        published_sequence: AtomicU64::new(0),
                        published_count: AtomicUsize::new(0),
                        published_slots: [AtomicU32::new(NO_SLOT), AtomicU32::new(NO_SLOT)],
                    }
                }

                /// Mirrors `PerCpuRunQueue::publish_load`.
                fn publish_load(&self, slots: &[u32]) {
                    let sequence = self.published_sequence.fetch_add(1, Ordering::AcqRel);
                    assert_eq!(sequence & 1, 0);
                    let committed_sequence = sequence + 2;
                    for (i, cell) in self.published_slots.iter().enumerate() {
                        let val = slots.get(i).copied().unwrap_or(NO_SLOT);
                        cell.store(val, Ordering::Release);
                    }
                    self.published_count.store(slots.len(), Ordering::Release);
                    self.published_sequence.store(committed_sequence, Ordering::Release);
                }

                /// Mirrors `snapshot_published_range` with caller-supplied retry bound.
                fn snapshot_published_range(&self, retries: usize) -> (u64, usize) {
                    for _ in 0..retries {
                        let s1 = self.published_sequence.load(Ordering::Acquire);
                        if s1 & 1 != 0 {
                            $tool::hint::spin_loop();
                            continue;
                        }
                        let count = self.published_count.load(Ordering::Acquire);
                        fence(Ordering::Acquire);
                        if self.published_sequence.load(Ordering::Acquire) == s1 {
                            return (s1, count);
                        }
                    }
                    let s = self.published_sequence.load(Ordering::Acquire);
                    (s | 1, 0)
                }

                /// Mirrors `LocalRunnableSlots::next` walk.
                fn collect_slots(&self, max_retries: usize) -> Option<std::vec::Vec<u32>> {
                    let (mut seq, mut count) = self.snapshot_published_range(max_retries);
                    if seq & 1 != 0 {
                        return None;
                    }
                    let mut idx = 0usize;
                    let mut restarts = 0u8;
                    let mut out = std::vec::Vec::new();
                    loop {
                        if idx >= count {
                            return Some(out);
                        }
                        let cur_idx = idx;
                        idx += 1;
                        if cur_idx >= self.published_slots.len() {
                            return None;
                        }
                        let slot = self.published_slots[cur_idx].load(Ordering::Acquire);
                        if self.published_sequence.load(Ordering::Acquire) != seq {
                            if restarts < 2 {
                                restarts += 1;
                                let (new_seq, new_count) = self.snapshot_published_range(max_retries);
                                seq = new_seq;
                                count = new_count;
                                idx = 0;
                                out.clear();
                                if seq & 1 != 0 {
                                    return None;
                                }
                                continue;
                            }
                            return None;
                        }
                        if slot != NO_SLOT {
                            out.push(slot);
                        }
                    }
                }
            }

            #[test]
            fn runqueue_seqlock_never_returns_torn_range_or_slots() {
                $run(|| {
                    let rq = Arc::new(RunQueueMirror::new());
                    let writer = {
                        let rq = rq.clone();
                        thread::spawn(move || {
                            rq.publish_load(&[10, 11]);
                            rq.publish_load(&[20]);
                        })
                    };
                    let reader = {
                        let rq = rq.clone();
                        thread::spawn(move || {
                            let (seq, count) = rq.snapshot_published_range(4);
                            if seq & 1 == 0 {
                                match seq {
                                    0 => assert_eq!(count, 0, "torn initial count"),
                                    2 => assert_eq!(count, 2, "torn gen-2 count"),
                                    4 => assert_eq!(count, 1, "torn gen-4 count"),
                                    other => panic!("unexpected even sequence {other}"),
                                }
                            } else {
                                assert_eq!(count, 0, "odd sentinel returned nonzero count");
                            }
                            if let Some(slots) = rq.collect_slots(4) {
                                assert!(
                                    slots == [] || slots == [10, 11] || slots == [20],
                                    "observed torn slot snapshot: {slots:?}"
                                );
                            }
                        })
                    };
                    writer.join().unwrap();
                    reader.join().unwrap();
                    assert_eq!(rq.snapshot_published_range(4), (4, 1));
                    assert_eq!(rq.collect_slots(4), Some(std::vec![20]));
                });
            }

            #[test]
            fn runqueue_seqlock_fallback_returns_odd_sentinel_and_empty_count() {
                $run(|| {
                    let rq = Arc::new(RunQueueMirror::new());
                    // Simulate writer stalled mid-update (odd sequence = 1, stale count = 2).
                    rq.published_count.store(2, Ordering::Release);
                    rq.published_sequence.store(1, Ordering::Release);
                    let (seq, count) = rq.snapshot_published_range(2);
                    assert_eq!(seq & 1, 1, "fallback must return odd sentinel");
                    assert_eq!(count, 0, "fallback must return count 0");
                    assert_eq!(rq.collect_slots(2), None, "iterator must yield empty on odd sentinel");

                    // Also test even sequence exhausted by retry bound (retries = 0).
                    rq.published_sequence.store(2, Ordering::Release);
                    let (seq, count) = rq.snapshot_published_range(0);
                    assert_eq!(seq, 3, "even epoch fallback must set odd bit (s | 1)");
                    assert_eq!(count, 0, "even epoch fallback must return count 0");
                });
            }

            // --- services/vfsd/src/state_storage.rs dirty-key skip gate ---
            struct DirtyGate {
                writable_bound: AtomicBool,
                dirty_keys_count: AtomicUsize,
                dirty_retire_seq: AtomicU64,
                dirty_verified_seq: AtomicU64,
            }

            impl DirtyGate {
                fn dirty_drain_might_have_pages(&self) -> bool {
                    if !self.writable_bound.load(Ordering::Acquire) {
                        return false;
                    }
                    if self.dirty_keys_count.load(Ordering::Acquire) != 0 {
                        return true;
                    }
                    let retired = self.dirty_retire_seq.load(Ordering::Acquire);
                    let verified = self.dirty_verified_seq.load(Ordering::Acquire);
                    retired != verified
                }

                fn record_dirty_drain_verified(&self, retired_before: u64) {
                    self.dirty_verified_seq
                        .fetch_max(retired_before, Ordering::Release);
                }
            }

            #[test]
            fn vfsd_dirty_keys_removal_never_skips_unverified_drain() {
                $run(|| {
                    let gate = Arc::new(DirtyGate {
                        writable_bound: AtomicBool::new(true),
                        dirty_keys_count: AtomicUsize::new(1),
                        dirty_retire_seq: AtomicU64::new(0),
                        dirty_verified_seq: AtomicU64::new(0),
                    });
                    // Remover mirrors `remove_write_map`: bump retire_seq before decrementing count.
                    let remover = {
                        let gate = gate.clone();
                        thread::spawn(move || {
                            gate.dirty_retire_seq.fetch_add(1, Ordering::AcqRel);
                            gate.dirty_keys_count.fetch_sub(1, Ordering::AcqRel);
                        })
                    };
                    // Reader must never conclude "no dirty pages" before drain verifies retire_seq >= 1.
                    let reader = {
                        let gate = gate.clone();
                        thread::spawn(move || gate.dirty_drain_might_have_pages())
                    };
                    remover.join().unwrap();
                    assert!(
                        reader.join().unwrap(),
                        "reader skipped drain after key removal before verification"
                    );
                    // A drain started before a second retire only verifies retired_before=1.
                    let retired_before = gate.dirty_retire_seq.load(Ordering::Acquire);
                    gate.dirty_retire_seq.fetch_add(1, Ordering::AcqRel);
                    gate.record_dirty_drain_verified(retired_before);
                    assert!(
                        gate.dirty_drain_might_have_pages(),
                        "stale drain verification hid a newer retirement"
                    );
                    let retired_before = gate.dirty_retire_seq.load(Ordering::Acquire);
                    gate.record_dirty_drain_verified(retired_before);
                    assert!(!gate.dirty_drain_might_have_pages());
                });
            }

            #[test]
            fn vfsd_dirty_keys_retire_all_never_skips_unverified_drain() {
                $run(|| {
                    let gate = Arc::new(DirtyGate {
                        writable_bound: AtomicBool::new(true),
                        dirty_keys_count: AtomicUsize::new(1),
                        dirty_retire_seq: AtomicU64::new(0),
                        dirty_verified_seq: AtomicU64::new(0),
                    });
                    // Mirrors `retire_all`: bump retire_seq before storing count = 0.
                    let retirer = {
                        let gate = gate.clone();
                        thread::spawn(move || {
                            gate.dirty_retire_seq.fetch_add(1, Ordering::AcqRel);
                            gate.dirty_keys_count.store(0, Ordering::Release);
                        })
                    };
                    let reader = {
                        let gate = gate.clone();
                        thread::spawn(move || gate.dirty_drain_might_have_pages())
                    };
                    retirer.join().unwrap();
                    assert!(
                        reader.join().unwrap(),
                        "reader skipped drain after retire_all before verification"
                    );
                    let retired_before = gate.dirty_retire_seq.load(Ordering::Acquire);
                    gate.record_dirty_drain_verified(retired_before);
                    assert!(!gate.dirty_drain_might_have_pages());
                });
            }

            // --- services/procd/src/main.rs STACK_STATE ---
            const STACK_FREE: u32 = 0;
            const STACK_BUSY: u32 = 1;

            #[test]
            fn procd_stack_state_grants_exclusive_ownership_and_publishes_reuse() {
                $run(|| {
                    struct Stacks {
                        state: [AtomicU32; 2],
                        owner: [AtomicUsize; 2],
                        payload: [Tracked; 2],
                    }
                    let stacks = Arc::new(Stacks {
                        state: [AtomicU32::new(STACK_FREE), AtomicU32::new(STACK_FREE)],
                        owner: [AtomicUsize::new(0), AtomicUsize::new(0)],
                        payload: [Tracked(($new_cell)(0)), Tracked(($new_cell)(0))],
                    });
                    let worker = |me: usize, fail_first: bool| {
                        let stacks = stacks.clone();
                        thread::spawn(move || {
                            for index in 0..2 {
                                if stacks.state[index]
                                    .compare_exchange(
                                        STACK_FREE,
                                        STACK_BUSY,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    assert_eq!(
                                        stacks.owner[index].swap(me, Ordering::Relaxed),
                                        0,
                                        "two executors owned stack {index}"
                                    );
                                    if fail_first && index == 0 {
                                        // Spawn failure rollback path.
                                        stacks.owner[index].store(0, Ordering::Relaxed);
                                        stacks.state[index].store(STACK_FREE, Ordering::Release);
                                        return false;
                                    }
                                    ($write_cell)(&stacks.payload[index].0, me);
                                    let seen = ($read_cell)(&stacks.payload[index].0);
                                    assert_eq!(seen, me);
                                    stacks.owner[index].store(0, Ordering::Relaxed);
                                    // Exit releasing stack.
                                    stacks.state[index].store(STACK_FREE, Ordering::Release);
                                    return true;
                                }
                            }
                            false
                        })
                    };
                    let a = worker(1, true);
                    let b = worker(2, false);
                    let _ = (a.join().unwrap(), b.join().unwrap());
                    for i in 0..2 {
                        assert_eq!(stacks.state[i].load(Ordering::Acquire), STACK_FREE);
                        assert_eq!(stacks.owner[i].load(Ordering::Relaxed), 0);
                    }
                });
            }
        }
    };
}

w13_dual_cases!(
    loom_w13,
    loom,
    crate::ring3_concurrency::loom_run,
    loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v })
);

w13_dual_cases!(
    shuttle_w13,
    shuttle,
    crate::ring3_concurrency::shuttle_run,
    shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed)
);

mod shuttle_w13_sc {
    use crate::ring3_concurrency::shuttle_run;
    use crate::w13_idle_poll::sv::{self as idle_poll_sv, w13_idle_poll as idle_poll};
    use crate::w13_vfs_attr::sv::{self as vfs_attr_sv, w13_vfs_attr as vfs_attr};
    use shuttle::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use shuttle::sync::{Arc, Condvar, Mutex};
    use shuttle::thread;

    // --- Real compiled idle_poll.rs (Dekker SeqCst) ---
    #[test]
    fn w13_idle_poll_dekker_no_lost_wake() {
        const CPU: usize = 1;
        let _serial = idle_poll_sv::STATE.exclusive();
        shuttle_run(|| {
            idle_poll_sv::STATE.install(idle_poll_sv::IdlePollTable::new());
            idle_poll::record_hlt_sleep_ns(CPU, 12_000);
            assert!(idle_poll::budget_ns(CPU) > 0);

            let work = Arc::new(AtomicBool::new(false));
            let clock = Arc::new(AtomicU64::new(0));
            let idle = {
                let (work, clock) = (work.clone(), clock.clone());
                thread::spawn(move || {
                    let woke_in_poll = idle_poll::poll_before_hlt_with(
                        CPU,
                        || clock.load(Ordering::Relaxed),
                        || work.load(Ordering::Acquire),
                        || {
                            clock.fetch_add(idle_poll::MAX_POLL_NS, Ordering::Relaxed);
                        },
                    );
                    if woke_in_poll {
                        true
                    } else {
                        // Post-clear check before HLT (IF=0 boundary in production).
                        work.load(Ordering::Acquire)
                    }
                })
            };
            let waker = {
                let work = work.clone();
                thread::spawn(move || {
                    work.store(true, Ordering::Release);
                    let target_polling = idle_poll::target_polling_after_publish(CPU);
                    !target_polling
                })
            };
            let idle_saw_work = idle.join().unwrap();
            let sent_ipi = waker.join().unwrap();
            assert!(
                idle_saw_work || sent_ipi,
                "lost wake: idle CPU missed work and waker suppressed IPI"
            );
            assert_eq!(idle_poll::polling_idle_cpu_mask() & (1 << CPU), 0);
        });
    }

    #[test]
    fn w13_idle_poll_clear_before_drain_no_lost_wake() {
        const CPU: usize = 2;
        let _serial = idle_poll_sv::STATE.exclusive();
        shuttle_run(|| {
            idle_poll_sv::STATE.install(idle_poll_sv::IdlePollTable::new());
            // Enter polling state explicitly before IRQ exit path.
            idle_poll_sv::STATE
                .table()
                .mask
                .fetch_or(1 << CPU, Ordering::SeqCst);
            let work = Arc::new(AtomicBool::new(false));
            let drain = {
                let work = work.clone();
                thread::spawn(move || {
                    idle_poll::clear_polling_before_drain(CPU);
                    work.load(Ordering::Acquire)
                })
            };
            let waker = {
                let work = work.clone();
                thread::spawn(move || {
                    work.store(true, Ordering::Release);
                    !idle_poll::target_polling_after_publish(CPU)
                })
            };
            let drain_saw_work = drain.join().unwrap();
            let sent_ipi = waker.join().unwrap();
            assert!(
                drain_saw_work || sent_ipi,
                "lost wake across clear_polling_before_drain"
            );
        });
    }

    // --- Real compiled vfs_attr_coherence.rs (SeqCst) ---
    #[test]
    fn w13_vfs_attr_stable_stamp_excludes_mutation() {
        let _serial = vfs_attr_sv::VFS_ATTR_STATE.exclusive();
        shuttle_run(|| {
            vfs_attr_sv::VFS_ATTR_STATE.install(vfs_attr_sv::VfsAttrTable::new());
            let scope = vfs_attr::Scope::of_path("/partitions/C/app/file");
            let other = vfs_attr::Scope::GLOBAL;
            let state = Arc::new(AtomicU64::new(0)); // 0=before, 1=in-flight, 2=after

            let mutator = {
                let state = state.clone();
                thread::spawn(move || {
                    let guard = vfs_attr::MutationGuard::begin(scope);
                    state.store(1, Ordering::SeqCst);
                    state.store(2, Ordering::SeqCst);
                    drop(guard);
                })
            };
            let reader = {
                let state = state.clone();
                thread::spawn(move || {
                    let s1 = vfs_attr::stable_stamp(scope);
                    let seen = state.load(Ordering::SeqCst);
                    let s2 = vfs_attr::stable_stamp(scope);
                    if let (Some(a), Some(b)) = (s1, s2) {
                        if a == b {
                            assert_ne!(
                                seen, 1,
                                "stable stamp matched across an in-flight mutation"
                            );
                        }
                    }
                    // Global scope sees global generation unchanged by volume guard,
                    // while `scope` is strictly excluded during mutation.
                    let _ = vfs_attr::stable_stamp(other);
                })
            };
            mutator.join().unwrap();
            reader.join().unwrap();
            assert!(vfs_attr::stable_stamp(scope).is_some());
        });
    }

    #[test]
    fn w13_vfs_attr_unsettled_blocks_until_later_reply() {
        let _serial = vfs_attr_sv::VFS_ATTR_STATE.exclusive();
        shuttle_run(|| {
            vfs_attr_sv::VFS_ATTR_STATE.install(vfs_attr_sv::VfsAttrTable::new());
            let scope = vfs_attr::Scope::GLOBAL;
            let guard = vfs_attr::MutationGuard::begin(scope);
            let raced = vfs_attr::generation();
            vfs_attr::note_unsettled_mutation();
            drop(guard);
            let after = vfs_attr::generation();

            let stale = thread::spawn(move || vfs_attr::settle_through(raced));
            let checker = thread::spawn(move || vfs_attr::stable_stamp(scope));
            stale.join().unwrap();
            assert_eq!(
                checker.join().unwrap(),
                None,
                "unsettled mutation allowed a stable stamp before a newer reply"
            );
            vfs_attr::settle_through(after);
            assert!(vfs_attr::stable_stamp(scope).is_some());
        });
    }

    // --- donation_ledger.rs CLASS_CLAIMS / CLASS_PUBLICATION_SEQUENCE (Dekker SeqCst) ---
    struct ClassExclusion {
        seq: AtomicU64,
        claims: [AtomicU32; 2],
        class_word: AtomicU64,
    }

    impl ClassExclusion {
        fn new() -> Self {
            Self {
                seq: AtomicU64::new(0),
                claims: [AtomicU32::new(0), AtomicU32::new(0)],
                class_word: AtomicU64::new(0),
            }
        }

        fn with_class_claim<T>(&self, cpu: usize, expected: u64, claim: impl FnOnce() -> Option<T>) -> Option<T> {
            if expected & 1 != 0 {
                return None;
            }
            let indicator = &self.claims[cpu];
            indicator.fetch_add(1, Ordering::SeqCst);
            if self.seq.load(Ordering::SeqCst) != expected {
                indicator.fetch_sub(1, Ordering::Release);
                return None;
            }
            let result = claim();
            indicator.fetch_sub(1, Ordering::Release);
            result
        }

        fn begin_class_publication(&self) {
            self.seq.fetch_add(1, Ordering::SeqCst);
            for indicator in &self.claims {
                let mut spins = 0u32;
                while indicator.load(Ordering::SeqCst) != 0 {
                    spins += 1;
                    assert!(spins < 64, "class publication stalled on claim indicator");
                    shuttle::hint::spin_loop();
                }
            }
        }

        fn end_class_publication(&self) {
            self.seq.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn w13_donation_class_claim_excludes_publication() {
        shuttle_run(|| {
            let ex = Arc::new(ClassExclusion::new());
            let expected = ex.seq.load(Ordering::Acquire);
            let claim_0 = {
                let ex = ex.clone();
                thread::spawn(move || {
                    ex.with_class_claim(0, expected, || {
                        let before = ex.class_word.load(Ordering::Acquire);
                        let after = ex.class_word.load(Ordering::Acquire);
                        assert_eq!(before, after, "class changed during active CPU 0 claim");
                        Some(before)
                    })
                })
            };
            let claim_1 = {
                let ex = ex.clone();
                thread::spawn(move || {
                    ex.with_class_claim(1, expected, || {
                        let before = ex.class_word.load(Ordering::Acquire);
                        let after = ex.class_word.load(Ordering::Acquire);
                        assert_eq!(before, after, "class changed during active CPU 1 claim");
                        Some(before)
                    })
                })
            };
            let publisher = {
                let ex = ex.clone();
                thread::spawn(move || {
                    ex.begin_class_publication();
                    ex.class_word.store(1, Ordering::Release);
                    ex.end_class_publication();
                })
            };
            let r0 = claim_0.join().unwrap();
            let r1 = claim_1.join().unwrap();
            publisher.join().unwrap();
            if let Some(v) = r0 {
                assert_eq!(v, 0, "claim observing expected=0 saw post-publication class");
            }
            if let Some(v) = r1 {
                assert_eq!(v, 0, "claim observing expected=0 saw post-publication class");
            }
            assert_eq!(ex.seq.load(Ordering::Acquire), 2);
            assert_eq!(ex.class_word.load(Ordering::Acquire), 1);
        });
    }

    // --- services/procd/src/main.rs PARKED_EXECUTORS / WORK_SEQ (Dekker SeqCst) ---
    struct ProcdPark {
        work_seq: AtomicU32,
        parked_executors: AtomicU32,
        queue_len: AtomicU32,
        futex_lock: Mutex<()>,
        futex_cv: Condvar,
    }

    impl ProcdPark {
        fn new() -> Self {
            Self {
                work_seq: AtomicU32::new(0),
                parked_executors: AtomicU32::new(0),
                queue_len: AtomicU32::new(0),
                futex_lock: Mutex::new(()),
                futex_cv: Condvar::new(),
            }
        }

        fn futex_wait(&self, expected: u32) {
            let guard = self.futex_lock.lock().unwrap();
            if self.work_seq.load(Ordering::SeqCst) == expected {
                drop(self.futex_cv.wait(guard).unwrap());
            }
        }

        fn futex_wake(&self) {
            let _guard = self.futex_lock.lock().unwrap();
            self.futex_cv.notify_one();
        }
    }

    #[test]
    fn w13_procd_park_wake_no_lost_wake() {
        shuttle_run(|| {
            let p = Arc::new(ProcdPark::new());
            let executor = {
                let p = p.clone();
                thread::spawn(move || {
                    if p.parked_executors
                        .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        let seq = p.work_seq.load(Ordering::SeqCst);
                        if p.queue_len.load(Ordering::Acquire) == 0 {
                            p.futex_wait(seq);
                        }
                        p.parked_executors.store(0, Ordering::SeqCst);
                    }
                    assert_eq!(p.queue_len.load(Ordering::Acquire), 1);
                })
            };
            let producer = {
                let p = p.clone();
                thread::spawn(move || {
                    p.queue_len.store(1, Ordering::Release);
                    p.work_seq.fetch_add(1, Ordering::SeqCst);
                    if p.parked_executors.load(Ordering::SeqCst) != 0 {
                        p.futex_wake();
                    }
                })
            };
            producer.join().unwrap();
            executor.join().unwrap();
            assert_eq!(p.parked_executors.load(Ordering::Acquire), 0);
        });
    }
}
