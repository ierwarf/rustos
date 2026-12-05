//! Bounded turn publication/ACK witness. The two threads stand in for successive
//! phases on the SAME IRQ-excluded CPU, not permission for remote bank writers.
//! ACK arrival is an explicit input; this does not execute or prove assembly.
macro_rules! sched_identity_turn {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::{lfd_turn_phase::TurnPhase, lfe_exec_units as units};
            use $tool::sync::{Arc, atomic::{AtomicUsize, Ordering}};
            use $tool::thread;

            #[test]
            fn turn_publishes_outgoing_bank_until_ack() {
                $run(|| {
                    struct Cpu {
                        turn: TurnPhase,
                        current: AtomicUsize,
                        outgoing: AtomicUsize,
                        // Represents a sealed turn payload, not actual RSP geometry.
                        seal: AtomicUsize,
                    }
                    let cpu = Arc::new(Cpu { turn: TurnPhase::new(), current: AtomicUsize::new(units::encode(3)), outgoing: AtomicUsize::new(0), seal: AtomicUsize::new(0) });
                    let producer = {
                        let cpu = cpu.clone();
                        thread::spawn(move || {
                            assert!(cpu.turn.begin());
                            assert!(cpu.turn.seal());
                            let old = units::bank_take(&cpu.current);
                            assert_eq!(old, units::encode(3));
                            assert_eq!(units::bank_put(&cpu.outgoing, old), 0);
                            assert_eq!(units::bank_put(&cpu.current, units::encode(4)), 0);
                            cpu.seal.store(17, Ordering::Relaxed);
                            cpu.turn.publish_installed();
                        })
                    };
                    let consumer = {
                        let cpu = cpu.clone();
                        thread::spawn(move || {
                            if cpu.turn.begin_commit() {
                                assert_eq!(cpu.seal.load(Ordering::Relaxed), 17);
                                assert_eq!(cpu.current.load(Ordering::Acquire), units::encode(4));
                                assert_eq!(units::bank_take(&cpu.outgoing), units::encode(3));
                                cpu.seal.store(0, Ordering::Relaxed);
                                cpu.turn.finish_commit();
                                true
                            } else { false }
                        })
                    };
                    producer.join().unwrap();
                    if !consumer.join().unwrap() {
                        // The one-shot consumer may have arrived before publication.
                        assert!(cpu.turn.begin_commit());
                        assert_eq!(cpu.seal.load(Ordering::Relaxed), 17);
                        assert_eq!(units::bank_take(&cpu.outgoing), units::encode(3));
                        cpu.seal.store(0, Ordering::Relaxed);
                        cpu.turn.finish_commit();
                    }
                    assert!(cpu.turn.begin());
                    assert_eq!(cpu.seal.load(Ordering::Relaxed), 0);
                    assert_eq!(cpu.outgoing.load(Ordering::Acquire), 0);
                    assert_eq!(cpu.current.load(Ordering::Acquire), units::encode(4));
                });
            }
        }
    };
}
sched_identity_turn!(loom_sched_identity, lv, loom, crate::ring3_concurrency::loom_run);
sched_identity_turn!(shuttle_sched_identity, sv, shuttle, crate::ring3_concurrency::shuttle_run);
