//! Shuttle exercises the production parking operation with IRQ and arrival
//! abstracted; unlike Loom, its raw cell does not track non-atomic accesses.
#[test]
fn shuttle_park_before_rsp_ack() {
    use crate::lane_lf::sv::{lfd_turn_phase::TurnPhase, turn_park_audit::park};
    use shuttle::{sync::Arc, thread};
    use core::cell::UnsafeCell;
    struct Cpu { phase: TurnPhase, parked: UnsafeCell<Option<usize>> }
    // Phase admission and the modeled same-CPU IRQ exclusion serialize access.
    unsafe impl Sync for Cpu {}
    crate::ring3_concurrency::shuttle_run(|| {
        let cpu = Arc::new(Cpu { phase: TurnPhase::new(), parked: UnsafeCell::new(None) });
        let producer = { let cpu = cpu.clone(); thread::spawn(move || {
            assert!(cpu.phase.begin());
            assert!(!cpu.phase.begin_commit());
            assert!(cpu.phase.seal());
            let mut owner = Some(17);
            park(unsafe { &mut *cpu.parked.get() }, &mut owner);
            assert!(owner.is_none());
            cpu.phase.publish_installed();
        })};
        let consumer = { let cpu = cpu.clone(); thread::spawn(move || {
            if cpu.phase.begin_commit() {
                assert_eq!(unsafe { (&mut *cpu.parked.get()).take() }, Some(17));
                cpu.phase.finish_commit();
                true
            } else { false }
        })};
        producer.join().unwrap();
        if !consumer.join().unwrap() {
            assert!(cpu.phase.begin_commit());
            assert_eq!(unsafe { (&mut *cpu.parked.get()).take() }, Some(17));
            cpu.phase.finish_commit();
        }
        assert!(cpu.phase.begin());
        assert_eq!(unsafe { *cpu.parked.get() }, None);
    });
}
