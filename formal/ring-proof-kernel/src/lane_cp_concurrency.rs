macro_rules! proofs {
    ($mod:ident, $variant:ident, $tool:ident, $run:expr) => {
        mod $mod {
            use crate::lane_cp::$variant::{self as lane, cp_completion_wait::{CompletionWait, CompletionPacer}};
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;
            #[test]
            fn completion_pool_checkout_register_drain_return() {
                let _guard = lane::TABLE.exclusive();
                ($run)(|| {
                    lane::TABLE.install(lane::Pool::new());
                    let active = Arc::new(AtomicUsize::new(0));
                    let active_a = active.clone();
                    let a = thread::spawn(move || {
                        if let Some(wait) = CompletionWait::acquire(2) {
                            assert_eq!(active_a.fetch_add(1, Ordering::SeqCst), 0);
                            assert_eq!(wait.endpoint(), 1);
                            lane::pool().latch.store(true, Ordering::Release);
                            wait.wait_ms(1);
                            assert!(!lane::pool().latch.load(Ordering::Acquire));
                            assert_eq!(active_a.fetch_sub(1, Ordering::SeqCst), 1);
                        }
                    });
                    let active_b = active.clone();
                    let b = thread::spawn(move || {
                        if let Some(wait) = CompletionWait::acquire(3) {
                            assert_eq!(active_b.fetch_add(1, Ordering::SeqCst), 0);
                            assert_eq!(wait.endpoint(), 1);
                            assert_eq!(active_b.fetch_sub(1, Ordering::SeqCst), 1);
                        }
                    });
                    a.join().unwrap(); b.join().unwrap();
                    let wait = CompletionWait::acquire(2).unwrap();
                    assert_eq!(wait.endpoint(), 1);
                    drop(wait);
                    assert_eq!(lane::pool().busy.load(Ordering::Relaxed), !1);
                    assert_eq!(lane::pool().creates.load(Ordering::Relaxed), 1);
                    let allowed = lane::pool().allowed[0].load(Ordering::Relaxed);
                    assert_eq!(lane::pool().grants.load(Ordering::Relaxed), allowed.count_ones() as u64);
                    assert_ne!(allowed & (1 << 2), 0);
                });
            }
            #[test]
            fn completion_pool_slot_integration() { completion_pool_checkout_register_drain_return(); }
            #[test]
            fn completion_pool_backstop_does_not_disable_later_notification() {
                let _guard = lane::TABLE.exclusive();
                ($run)(|| {
                    use rustos_user_abi::timeouts::COMPLETION_WAIT_BACKSTOP_MS as BACKSTOP;
                    lane::TABLE.install(lane::Pool::new());
                    // More than the former per-process failure threshold.
                    for _ in 0..4 {
                        let first = CompletionPacer::new(2);
                        assert!(first.event_driven());
                        first.wait_event(u64::MAX);
                        assert_eq!(lane::pool().last_timeout.load(Ordering::Relaxed), BACKSTOP);
                    }
                    let next = CompletionPacer::new(3);
                    assert!(next.event_driven(), "an unrelated notification was disabled");
                    lane::pool().latch.store(true, Ordering::Release);
                    next.wait_event(0);
                    assert!(lane::pool().latch.load(Ordering::Acquire), "zero budget parked");
                    next.wait_event(1);
                    assert!(!lane::pool().latch.load(Ordering::Acquire));
                    assert_eq!(lane::pool().last_timeout.load(Ordering::Relaxed), 1);
                    assert_eq!(lane::pool().busy.load(Ordering::Relaxed), u32::MAX);
                    drop(next);
                    assert_eq!(lane::pool().busy.load(Ordering::Relaxed), !1);
                });
            }
            #[test]
            fn completion_pool_failures_return_slot_and_retry() {
                let _guard = lane::TABLE.exclusive();
                ($run)(|| {
                    lane::TABLE.install(lane::Pool::new());
                    lane::pool().fail_create.store(true, Ordering::Relaxed);
                    assert!(CompletionWait::acquire(2).is_none());
                    lane::pool().fail_grant.store(true, Ordering::Relaxed);
                    assert!(CompletionWait::acquire(2).is_none());
                    assert_eq!(lane::pool().allowed[0].load(Ordering::Relaxed), 0);
                    let wait = CompletionWait::acquire(2).unwrap();
                    drop(wait);
                    drop(CompletionWait::acquire(2).unwrap());
                    assert_eq!(lane::pool().creates.load(Ordering::Relaxed), 1);
                    assert_eq!(lane::pool().grants.load(Ordering::Relaxed), 1);
                    assert!(CompletionWait::acquire(64).is_none());
                    let pacer = CompletionPacer::new(2);
                    assert!(pacer.event_driven());
                    pacer.wait_event(1);
                    assert!(pacer.event_driven());
                });
            }
        }
    };
}
proofs!(loom_tests, lv, loom, |f| { let mut b = loom::model::Builder::new(); b.preemption_bound = Some(2); b.check(f); });
proofs!(shuttle_tests, sv, shuttle, |f| shuttle::check_random(f, 200));
