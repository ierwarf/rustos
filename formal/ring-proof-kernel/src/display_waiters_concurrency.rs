//! Production app-buffer waiter transitions. The device/IRQ edge is modeled
//! with an atomic word; real MMIO and scheduler execution are not included.
macro_rules! display_waiters {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/display_waiters.rs"));
            }
            use source::Waiters;

            fn check_completion<const N: usize>(slots: Waiters<N>) {
                let slots = Arc::new(slots);
                let completion = Arc::new(AtomicU64::new(0));
                let woken = Arc::new(AtomicU64::new(0));
                let (s, c, w) = (slots.clone(), completion.clone(), woken.clone());
                let producer = thread::spawn(move || {
                    c.store(1, Ordering::Release);
                    s.wake(|task| {
                        assert!(task == 3 || task == 7);
                        if task == 7 { w.store(1, Ordering::Release); }
                    });
                });
                let (s, c) = (slots.clone(), completion.clone());
                let waiter = thread::spawn(move || {
                    assert!(s.arm(7, |_| true));
                    c.load(Ordering::Acquire) == 1
                });
                let observed = waiter.join().unwrap();
                producer.join().unwrap();
                assert!(observed || woken.load(Ordering::Acquire) == 1);
                slots.disarm(7);
            }

            #[test]
            fn display_completion_arm_recheck_or_wake() {
                $run(|| check_completion(Waiters([AtomicU64::new(0)])));
            }

            #[test]
            fn display_completion_with_competing_observer() {
                // A racing wake frees the occupied slot or forces arm to use slot one.
                $run(|| check_completion(Waiters([AtomicU64::new(3), AtomicU64::new(0)])));
            }

            #[test]
            fn display_stale_disarm_does_not_remove_replacement() {
                $run(|| {
                    let slots = Arc::new(Waiters([AtomicU64::new(1)]));
                    let s = slots.clone();
                    let old = thread::spawn(move || s.disarm(1));
                    assert!(slots.arm(2, |task| task != 1));
                    old.join().unwrap();
                    let mut seen = 0;
                    slots.wake(|task| seen = task);
                    assert_eq!(seen, 2);
                });
            }
        }
    };
}
display_waiters!(loom_display, loom, crate::ring3_concurrency::loom_run);
display_waiters!(shuttle_display, shuttle, crate::ring3_concurrency::shuttle_run);
