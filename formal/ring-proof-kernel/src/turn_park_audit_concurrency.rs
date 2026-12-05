//! Same-CPU phases represented as threads; actual IRQ masking and assembly arrival
//! remain external inputs. Loom tracks the parked non-atomic owner.
#[test]
fn loom_park_before_rsp_ack() {
    use crate::lane_lf::lv::{lfd_turn_phase::TurnPhase, turn_park_audit::park};
    use loom::{cell::UnsafeCell, sync::Arc, thread};
    struct Cpu { phase: TurnPhase, parked: UnsafeCell<Option<usize>> }
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(|| {
        let cpu = Arc::new(Cpu { phase: TurnPhase::new(), parked: UnsafeCell::new(None) });
        let producer = { let cpu = cpu.clone(); thread::spawn(move || {
            assert!(cpu.phase.begin());
            assert!(!cpu.phase.begin_commit());
            assert!(cpu.phase.seal());
            let mut owner = Some(17);
            cpu.parked.with_mut(|p| park(unsafe { &mut *p }, &mut owner));
            assert!(owner.is_none());
            cpu.phase.publish_installed();
        })};
        let consumer = { let cpu = cpu.clone(); thread::spawn(move || {
            if cpu.phase.begin_commit() {
                assert_eq!(cpu.parked.with_mut(|p| unsafe { (&mut *p).take() }), Some(17));
                cpu.phase.finish_commit();
                true
            } else { false }
        })};
        producer.join().unwrap();
        if !consumer.join().unwrap() {
            assert!(cpu.phase.begin_commit());
            assert_eq!(cpu.parked.with_mut(|p| unsafe { (&mut *p).take() }), Some(17));
            cpu.phase.finish_commit();
        }
        assert!(cpu.phase.begin());
        assert_eq!(cpu.parked.with(|p| unsafe { *p }), None);
    });
}
