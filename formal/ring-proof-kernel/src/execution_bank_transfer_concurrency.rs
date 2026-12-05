//! Same-CPU IRQ exclusion and post-RSP arrival are inputs, not established here.
macro_rules! transfer {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::{execution_bank_transfer::{Banks, PermitCodec}, lfe_exec_units as units, lfd_turn_phase::TurnPhase};
            use $tool::sync::{Arc, atomic::{AtomicU32, Ordering}};
            use $tool::thread;
            pub(super) struct Codec(pub(super) Arc<[AtomicU32; 2]>);
            pub(super) struct Permit { slot: usize, refs: Arc<[AtomicU32; 2]> }
            impl Drop for Permit { fn drop(&mut self) { units::release(&self.refs[self.slot]); } }
            impl PermitCodec for Codec {
                type Permit = Permit;
                fn slot(p: &Permit) -> usize { p.slot }
                fn park(p: Permit) -> usize { let p = core::mem::ManuallyDrop::new(p); let n = units::encode(p.slot); drop(unsafe { core::ptr::read(&p.refs) }); n }
                fn take(&self, n: usize) -> Option<Permit> { units::decode(n).map(|slot| Permit { slot, refs: self.0.clone() }) }
            }
            pub(super) fn permit(refs: &Arc<[AtomicU32; 2]>, slot: usize) -> Permit {
                assert!(units::acquire(&refs[slot])); Permit { slot, refs: refs.clone() }
            }
            #[test]
            fn actual_bank_transfer_retains_permits_until_admitted_ack() {
                $run(|| {
                    let refs = Arc::new([AtomicU32::new(0), AtomicU32::new(0)]);
                    let bank = Arc::new(Banks::new(Codec(refs.clone())));
                    bank.initialize(permit(&refs, 0));
                    assert!(bank.put(&bank.prepared, permit(&refs, 1)).is_none());
                    let phase = Arc::new(TurnPhase::new());
                    let p = (bank.clone(), phase.clone());
                    let producer = thread::spawn(move || {
                        assert!(p.1.begin()); assert!(p.1.seal());
                        p.0.publish(0, 1);
                        assert_eq!(p.0.outgoing.load(Ordering::Acquire), units::encode(0));
                        p.1.publish_installed();
                    });
                    let c = (bank.clone(), phase.clone());
                    let consumer = thread::spawn(move || {
                        if !c.1.begin_commit() { return false; }
                        assert_eq!(c.0.current.load(Ordering::Acquire), units::encode(1));
                        drop(c.0.take(&c.0.outgoing).unwrap()); c.1.finish_commit(); true
                    });
                    producer.join().unwrap();
                    if !consumer.join().unwrap() { assert!(phase.begin_commit()); drop(bank.take(&bank.outgoing).unwrap()); phase.finish_commit(); }
                    assert_eq!(refs[0].load(Ordering::Acquire), 0);
                    assert_eq!(refs[1].load(Ordering::Acquire), 1);
                    drop(bank.take(&bank.current).unwrap());
                    assert_eq!(refs[1].load(Ordering::Acquire), 0);
                });
            }
        }
    }
}
transfer!(loom_bank_transfer, lv, loom, crate::ring3_concurrency::loom_run);
transfer!(shuttle_bank_transfer, sv, shuttle, crate::ring3_concurrency::shuttle_run);

mod loom_tracked {
    use super::loom_bank_transfer::{Codec, permit};
    use crate::lane_lf::lv::execution_bank_transfer::Banks;
    use loom::{cell::UnsafeCell, sync::{Arc, atomic::{AtomicU32, Ordering}}, thread};
    struct Image { bank: Banks<Codec>, refs: Arc<[AtomicU32; 2]>, bytes: UnsafeCell<usize> }
    // Loom tracks both raw accesses; the counted outgoing permit protects the read.
    unsafe impl Sync for Image {}
    #[test]
    fn actual_bank_outgoing_guards_tracked_image() {
        crate::ring3_concurrency::loom_run(|| {
            let refs = Arc::new([AtomicU32::new(0), AtomicU32::new(0)]);
            let image = Arc::new(Image { bank: Banks::new(Codec(refs.clone())), refs: refs.clone(), bytes: UnsafeCell::new(7) });
            image.bank.initialize(permit(&refs, 0));
            assert!(image.bank.put(&image.bank.prepared, permit(&refs, 1)).is_none());
            let a = image.clone();
            let cpu = thread::spawn(move || {
                a.bank.publish(0, 1);
                a.bytes.with(|p| assert_eq!(unsafe { *p }, 7));
                drop(a.bank.take(&a.bank.outgoing).unwrap());
            });
            let b = image.clone();
            let reap = thread::spawn(move || {
                // No new admission or resurrection of the old identity in this execution.
                if b.refs[0].load(Ordering::Acquire) == 0 {
                    b.bytes.with_mut(|p| unsafe { *p = 9 });
                }
            });
            cpu.join().unwrap(); reap.join().unwrap();
            drop(image.bank.take(&image.bank.current).unwrap());
        });
    }
}
