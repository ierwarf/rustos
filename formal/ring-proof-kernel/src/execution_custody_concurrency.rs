//! Bounded composition of the production execution-unit and turn-phase seams.
//! The calls below reproduce the changed-return bank order, not Banks::publish
//! itself. One IRQ-excluded producer and one post-RSP consumer are assumed;
//! assembly arrival, permit construction and the full dispatch turn are not modeled.

macro_rules! custody_identity {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::{lfe_exec_units as units, lfd_turn_phase::TurnPhase};
            use $tool::sync::{Arc, atomic::{AtomicU32, AtomicUsize, Ordering}};
            use $tool::thread;

            #[test]
            fn changed_return_preserves_exact_bank_identities_until_commit() {
                $run(|| {
                    let phase = Arc::new(TurnPhase::new());
                    let current = Arc::new(AtomicUsize::new(units::encode(0)));
                    let prepared = Arc::new(AtomicUsize::new(units::encode(1)));
                    let outgoing = Arc::new(AtomicUsize::new(0));
                    let old_refs = Arc::new(AtomicU32::new(1));
                    let p = (phase.clone(), current.clone(), prepared.clone(), outgoing.clone());
                    let producer = thread::spawn(move || {
                        assert!(p.0.begin());
                        assert!(p.0.seal());
                        let incoming = units::bank_take(&p.2);
                        assert_eq!(units::decode(incoming), Some(1));
                        let old = units::bank_take(&p.1);
                        assert_eq!(units::decode(old), Some(0));
                        assert_eq!(units::bank_put(&p.3, old), 0);
                        assert_eq!(units::bank_put(&p.1, incoming), 0);
                        p.0.publish_installed();
                    });
                    // This actor represents the admitted same-CPU ACK, not a
                    // remote CPU authorized to consume the physical bank.
                    let c = (phase.clone(), current.clone(), outgoing.clone(), old_refs.clone());
                    let consumer = thread::spawn(move || {
                        if !c.0.begin_commit() { return false; }
                        assert_eq!(units::decode(c.1.load(Ordering::Acquire)), Some(1));
                        assert_eq!(units::decode(units::bank_take(&c.2)), Some(0));
                        assert_eq!(units::release(&c.3), 1);
                        c.0.finish_commit();
                        true
                    });
                    producer.join().unwrap();
                    if !consumer.join().unwrap() {
                        assert!(phase.begin_commit());
                        assert_eq!(units::decode(current.load(Ordering::Acquire)), Some(1));
                        assert_eq!(units::decode(units::bank_take(&outgoing)), Some(0));
                        assert_eq!(units::release(&old_refs), 1);
                        phase.finish_commit();
                    }
                    assert_eq!(prepared.load(Ordering::Acquire), 0);
                    assert_eq!(outgoing.load(Ordering::Acquire), 0);
                    assert_eq!(units::decode(current.load(Ordering::Acquire)), Some(1));
                    assert_eq!(old_refs.load(Ordering::Acquire), 0);
                });
            }
        }
    };
}
custody_identity!(loom_execution_custody, lv, loom, crate::ring3_concurrency::loom_run);
custody_identity!(shuttle_execution_custody, sv, shuttle, crate::ring3_concurrency::shuttle_run);

mod loom_execution_payload {
    use crate::lane_lf::lv::lfe_exec_units as units;
    use loom::cell::UnsafeCell;
    use loom::sync::{Arc, atomic::{AtomicU32, AtomicUsize, Ordering}};
    use loom::thread;

    struct Image { refs: AtomicU32, current: AtomicUsize, outgoing: AtomicUsize, bytes: UnsafeCell<usize> }
    // The model checks the raw accesses; safety depends on the counted permit.
    unsafe impl Sync for Image {}

    #[test]
    fn outgoing_permit_keeps_old_image_live_until_raw_read_finishes() {
        crate::ring3_concurrency::loom_run(|| {
            let image = Arc::new(Image { refs: AtomicU32::new(1), current: AtomicUsize::new(units::encode(0)), outgoing: AtomicUsize::new(0), bytes: UnsafeCell::new(7) });
            let cpu = {
                let image = image.clone();
                thread::spawn(move || {
                    let permit = units::bank_take(&image.current);
                    assert_eq!(units::decode(permit), Some(0));
                    assert_eq!(units::bank_put(&image.outgoing, permit), 0);
                    image.bytes.with(|ptr| assert_eq!(unsafe { *ptr }, 7));
                    assert_eq!(units::decode(units::bank_take(&image.outgoing)), Some(0));
                    assert_eq!(units::release(&image.refs), 1);
                })
            };
            let reap = {
                let image = image.clone();
                thread::spawn(move || {
                    // No fresh admissions or count resurrection in this bounded execution.
                    if image.refs.load(Ordering::Acquire) == 0 {
                        image.bytes.with_mut(|ptr| unsafe { *ptr = 9 });
                    }
                })
            };
            cpu.join().unwrap();
            reap.join().unwrap();
            assert_eq!(image.refs.load(Ordering::Acquire), 0);
        });
    }
}
