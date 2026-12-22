//! Production app-buffer aperture latch, mailbox epoch/revoke admission, and
//! scrub commit fence concurrency proofs (`dvm_display/app_buffer_state.rs`).

macro_rules! app_buffer_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr, $cell:ty, $new:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::w3_dvm_app_buffer::{
                APP_BUFFER_APERTURE_BYTES, ApertureLatch, AppBufferTransportError, MailboxState,
            };
            use $tool::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            struct Tracked($cell);
            unsafe impl Sync for Tracked {}

            #[test]
            fn w3_dvm_app_buffer_aperture_publish_exposes_base_and_stays_sticky() {
                $run(|| {
                    struct Shared {
                        latch: ApertureLatch,
                        base_config: Tracked,
                    }
                    let shared = Arc::new(Shared {
                        latch: ApertureLatch::new(),
                        base_config: Tracked(($new)(0)),
                    });
                    let writer = shared.clone();
                    let handle = thread::spawn(move || {
                        // Invalid bases must never flip the latch.
                        assert!(!writer.latch.try_verify(0x1_0000_0001, false, true));
                        assert!(!writer.latch.try_verify(0x1_2000_0000, true, true));
                        assert!(!writer.latch.try_verify(0x1_2000_0000, false, false));
                        // Publish validated base then flip the one-way Release latch.
                        ($write)(&writer.base_config.0, 0x1_2000_0000);
                        assert!(writer.latch.try_verify(0x1_2000_0000, false, true));
                    });
                    // Reader Acquire-checks the latch via resolve_phys.
                    if let Some(phys) = shared.latch.resolve_phys(
                        Some(0x1_2000_0000),
                        4096,
                        8192,
                    ) {
                        assert_eq!(phys, 0x1_2000_1000);
                        assert_eq!(($read)(&shared.base_config.0), 0x1_2000_0000);
                        // Out-of-bounds and zero-length requests still fail closed.
                        assert_eq!(
                            shared.latch.resolve_phys(
                                Some(0x1_2000_0000),
                                APP_BUFFER_APERTURE_BYTES,
                                4096,
                            ),
                            None
                        );
                        assert_eq!(shared.latch.resolve_phys(Some(0x1_2000_0000), 0, 0), None);
                    }
                    handle.join().unwrap();
                    assert!(shared.latch.is_verified());
                    // A later failed verify call cannot clear the sticky latch.
                    assert!(!shared.latch.try_verify(0x1_2000_0000, true, false));
                    assert!(shared.latch.is_verified());
                });
            }

            #[test]
            fn w3_dvm_app_buffer_begin_never_stamps_unready_epoch_with_stale_readiness() {
                $run(|| {
                    struct Env {
                        installed: AtomicBool,
                        revoked: AtomicBool,
                        peer_ready: AtomicBool,
                        gpu_epoch: AtomicU32,
                        aperture: ApertureLatch,
                        mailbox: Mutex<MailboxState<u64>>,
                    }
                    let env = Arc::new(Env {
                        installed: AtomicBool::new(true),
                        revoked: AtomicBool::new(false),
                        peer_ready: AtomicBool::new(true),
                        gpu_epoch: AtomicU32::new(1),
                        aperture: ApertureLatch::new(),
                        mailbox: Mutex::new(MailboxState::new()),
                    });
                    assert!(env.aperture.try_verify(0x1_2000_0000, false, true));

                    // Offline reset thread: mirrors `peer.rs` exact Release order:
                    // clear PEER_READY first, then advance GPU_CONTEXT_EPOCH to 2.
                    // Epoch 2 NEVER becomes peer-ready in this model.
                    let resetter = env.clone();
                    let handle = thread::spawn(move || {
                        resetter.peer_ready.store(false, Ordering::Release);
                        resetter.gpu_epoch.store(2, Ordering::Release);
                    });

                    let admitted = {
                        let mut guard = env.mailbox.lock().unwrap();
                        let res = guard.admit_begin(
                            &env.installed,
                            &env.revoked,
                            &env.peer_ready,
                            &env.gpu_epoch,
                            &env.aperture,
                        );
                        if let Ok((seq, epoch)) = res {
                            guard.commit_begin(seq, 1, epoch, 42);
                        }
                        res
                    };
                    handle.join().unwrap();

                    match admitted {
                        Ok((seq, epoch)) => {
                            assert_eq!(seq, 1);
                            // Epoch 2 was NEVER peer-ready: admitting epoch 2 would pair stale
                            // epoch-1 readiness with epoch 2 and orphan the pending slot!
                            assert_eq!(
                                epoch, 1,
                                "admit_begin stamped unready epoch 2 using stale peer_ready"
                            );
                            // Because the pending slot is stamped with epoch 1 and gpu_epoch is now 2,
                            // clear_stale_pending MUST retire it.
                            let mut guard = env.mailbox.lock().unwrap();
                            assert!(guard.clear_stale_pending(&env.revoked, &env.gpu_epoch));
                            assert!(guard.pending.is_none());
                        }
                        Err(AppBufferTransportError::Unavailable) => {
                            let guard = env.mailbox.lock().unwrap();
                            assert!(guard.pending.is_none());
                        }
                        Err(other) => panic!("unexpected begin error: {other:?}"),
                    }
                });
            }

            #[test]
            fn w3_dvm_app_buffer_revoke_and_epoch_advance_retire_pending_slot() {
                $run(|| {
                    struct Env {
                        revoked: AtomicBool,
                        peer_ready: AtomicBool,
                        gpu_epoch: AtomicU32,
                        resp_seq: AtomicU64,
                        resp_status: Tracked,
                        mailbox: Mutex<MailboxState<u64>>,
                    }
                    let env = Arc::new(Env {
                        revoked: AtomicBool::new(false),
                        peer_ready: AtomicBool::new(true),
                        gpu_epoch: AtomicU32::new(1),
                        resp_seq: AtomicU64::new(0),
                        resp_status: Tracked(($new)(0)),
                        mailbox: Mutex::new(MailboxState::new()),
                    });
                    {
                        let mut guard = env.mailbox.lock().unwrap();
                        guard.commit_begin(1, 1, 1, 77);
                    }

                    // Thread 1: provider publishes response (status before seq) OR transport revokes/advances epoch.
                    let t1 = env.clone();
                    let h1 = thread::spawn(move || {
                        ($write)(&t1.resp_status.0, 0);
                        t1.resp_seq.store(1, Ordering::Release);
                    });
                    let t2 = env.clone();
                    let h2 = thread::spawn(move || {
                        t2.revoked.store(true, Ordering::SeqCst);
                        t2.peer_ready.store(false, Ordering::Release);
                        t2.gpu_epoch.store(2, Ordering::Release);
                    });

                    let outcome = {
                        let mut guard = env.mailbox.lock().unwrap();
                        guard.try_take(
                            1,
                            &env.revoked,
                            &env.peer_ready,
                            &env.gpu_epoch,
                            || env.resp_seq.load(Ordering::Relaxed) == 1,
                            || ($read)(&env.resp_status.0) as i64,
                        )
                    };
                    h1.join().unwrap();
                    h2.join().unwrap();

                    match outcome {
                        Ok(Some((slot, status))) => {
                            assert_eq!(slot.sequence, 1);
                            assert_eq!(slot.capability, 77);
                            assert_eq!(status, 0);
                            assert!(env.mailbox.lock().unwrap().pending.is_none());
                        }
                        Ok(None) => {
                            // Response hadn't arrived before take; now that revoke+epoch=2 finished,
                            // a follow-up take MUST retire the pending slot and refuse the response.
                            let mut guard = env.mailbox.lock().unwrap();
                            let follow = guard.try_take(
                                1,
                                &env.revoked,
                                &env.peer_ready,
                                &env.gpu_epoch,
                                || env.resp_seq.load(Ordering::Relaxed) == 1,
                                || ($read)(&env.resp_status.0) as i64,
                            );
                            assert!(matches!(
                                follow,
                                Err(AppBufferTransportError::Unavailable | AppBufferTransportError::Stale)
                            ));
                            assert!(guard.pending.is_none());
                        }
                        Err(AppBufferTransportError::Unavailable | AppBufferTransportError::Stale) => {
                            let mut guard = env.mailbox.lock().unwrap();
                            // If peer_ready was observed false before revoked/epoch, clear_stale_pending clears it now.
                            let _ = guard.clear_stale_pending(&env.revoked, &env.gpu_epoch);
                            assert!(guard.pending.is_none());
                        }
                        Err(other) => panic!("unexpected take error: {other:?}"),
                    }
                });
            }
        }
    };
}

app_buffer_cases!(
    loom_case,
    loom,
    loom_src,
    |f| {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(f);
    },
    loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v })
);

app_buffer_cases!(
    shuttle_case,
    shuttle,
    shuttle_src,
    |f| shuttle::check_random(f, 1000),
    shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed)
);

macro_rules! app_buffer_scrub_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr, $cell:ty, $new:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::w3_dvm_app_buffer::{next_scrub_chunk, scrub_commit_fence};
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicBool, Ordering};
            use $tool::thread;

            struct Tracked($cell);
            unsafe impl Sync for Tracked {}

            /// Scrubbing a quarantined range zeroes every chunk, issues the production
            /// `scrub_commit_fence()` (`SeqCst`), and only then hands the range back to
            /// custody; a subsequent allocator never observes pre-scrub bytes.
            #[test]
            fn w3_dvm_app_buffer_scrub_fence_orders_zeroing_before_custody_reuse() {
                $run(|| {
                    struct Range {
                        buf: Tracked,
                        reclaimed: AtomicBool,
                    }
                    let range = Arc::new(Range {
                        buf: Tracked(($new)(0xDEAD_BEEF)),
                        reclaimed: AtomicBool::new(false),
                    });
                    let scrubber = range.clone();
                    let h = thread::spawn(move || {
                        let mut done = 0u64;
                        let len = 4096u64;
                        while let Some(chunk) = next_scrub_chunk(done, len) {
                            ($write)(&scrubber.buf.0, 0);
                            done += chunk;
                        }
                        scrub_commit_fence();
                        scrubber.reclaimed.store(true, Ordering::Release);
                    });
                    if range.reclaimed.load(Ordering::Acquire) {
                        assert_eq!(
                            ($read)(&range.buf.0),
                            0,
                            "re-allocator observed pre-scrub data"
                        );
                    }
                    h.join().unwrap();
                    assert!(range.reclaimed.load(Ordering::Acquire));
                    assert_eq!(($read)(&range.buf.0), 0);
                });
            }
        }
    };
}

app_buffer_scrub_cases!(
    loom_scrub,
    loom,
    loom_src,
    |f| {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(f);
    },
    loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v })
);

app_buffer_scrub_cases!(
    shuttle_scrub,
    shuttle,
    shuttle_src,
    |f| shuttle::check_random(f, 1000),
    shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed)
);
