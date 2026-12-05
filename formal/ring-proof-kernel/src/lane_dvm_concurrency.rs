//! Block IRQ hint and waiter table; scheduler wake represented by a bit.
macro_rules! tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use $tool::sync::{Arc, atomic::{AtomicBool, Ordering}};
            use $tool::thread;
            use crate::lane_dvm::$src::dvm_waiters::WaiterTable;
            #[test]
            fn dvm_block_concurrent_waiters_retain_distinct_registrations() {
                $run(|| {
                    let table = Arc::new(WaiterTable::new());
                    // Publish the chunk first; the race below is slot custody,
                    // not allocation progress while an owner is descheduled.
                    assert!(table.arm(9, |_| true));
                    assert!(table.disarm(9));
                    let other = table.clone();
                    let thread = thread::spawn(move || assert!(other.arm(2, |_| true)));
                    assert!(table.arm(1, |_| true));
                    thread.join().unwrap();
                    assert!(table.disarm(1));
                    assert!(table.disarm(2));
                    assert!(!table.disarm(1));
                    assert!(!table.disarm(2));
                });
            }
            #[test]
            fn dvm_block_invalid_zero_cannot_disarm_a_live_waiter() {
                $run(|| {
                    let table = Arc::new(WaiterTable::new());
                    assert!(table.arm(1, |_| true));
                    let other = table.clone();
                    let invalid = thread::spawn(move || assert!(!other.disarm(0)));
                    let woke = table.wake_all(|id| { assert_eq!(id, 1); true });
                    invalid.join().unwrap();
                    assert!(woke);
                    assert!(!table.disarm(0));
                });
            }
            #[test]
            fn dvm_block_irq_registration_or_recheck_observes_completion() {
                $run(|| {
                    let table = Arc::new(WaiterTable::new());
                    let pending = Arc::new(AtomicBool::new(false));
                    let woke = Arc::new(AtomicBool::new(false));
                    let producer = {
                        let (table, pending, woke) = (table.clone(), pending.clone(), woke.clone());
                        thread::spawn(move || {
                            pending.store(true, Ordering::Release);
                            table.wake_all(|_| { woke.store(true, Ordering::Relaxed); true });
                        })
                    };
                    assert!(table.arm(1, |_| true));
                    let seen = pending.load(Ordering::Acquire);
                    producer.join().unwrap();
                    assert!(seen || woke.load(Ordering::Relaxed), "completion missed by waiter and IRQ sweep");
                });
            }
        }
    };
}
tests!(loom, loom, lv, crate::ring3_concurrency::loom_run);
tests!(shuttle, shuttle, sv, crate::ring3_concurrency::shuttle_run);
