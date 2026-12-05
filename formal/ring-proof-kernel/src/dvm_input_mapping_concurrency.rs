//! Production mapping admission against the real lifecycle. The tracked cell
//! represents mapped storage; it is not a model of MMIO or the external L0.
macro_rules! cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr, $cell:ty, $new:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::{dvm_input_mapping::*, transport_lifecycle::TransportLifecycle};
            use $tool::sync::{Arc, atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering}};
            use $tool::thread;

            struct Payload($cell);
            unsafe impl Sync for Payload {}

            #[test]
            fn dvm_input_drain_owner_serializes_payload_custody() {
                $run(|| {
                    struct Turn { owner: AtomicBool, payload: Payload }
                    let turn = Arc::new(Turn { owner: AtomicBool::new(false), payload: Payload(($new)(0)) });
                    let a = turn.clone();
                    let worker = thread::spawn(move || {
                        if try_claim_drain(&a.owner) {
                            let value = ($read)(&a.payload.0);
                            ($write)(&a.payload.0, value + 1);
                            release_drain(&a.owner);
                            true
                        } else { false }
                    });
                    let won = if try_claim_drain(&turn.owner) {
                        let value = ($read)(&turn.payload.0);
                        ($write)(&turn.payload.0, value + 1);
                        release_drain(&turn.owner);
                        true
                    } else { false };
                    let other_won = worker.join().unwrap();
                    assert!(won || other_won);
                    assert_eq!(($read)(&turn.payload.0), usize::from(won) + usize::from(other_won));
                });
            }

            #[test]
            fn dvm_input_mapping_claim_pins_aperture_through_drain() {
                $run(|| {
                    struct State {
                        life: TransportLifecycle,
                        installed: AtomicBool,
                        generation: AtomicU64,
                        address: AtomicUsize,
                    }
                    let s = Arc::new(State { life: TransportLifecycle::detached(), installed: AtomicBool::new(false), generation: AtomicU64::new(1), address: AtomicUsize::new(1) });
                    assert!(claim_mapping(&s.installed, &s.generation, &s.address, &s.life).is_none());
                    assert!(s.life.activate(1));
                    s.installed.store(true, Ordering::Release);
                    let payload = Payload(($new)(42));
                    let (claim, epoch, ptr) = claim_mapping(&s.installed, &s.generation, &s.address, &s.life).unwrap();
                    assert_eq!((epoch, ptr), (1, 1));
                    assert_eq!(($read)(&payload.0), 42);
                    let other = s.clone();
                    thread::spawn(move || {
                        other.life.request_drain();
                        assert_eq!(other.life.finish_drain(), None);
                        assert!(claim_mapping(&other.installed, &other.generation, &other.address, &other.life).is_none());
                    }).join().unwrap();
                    assert!(!claim.validate_current());
                    drop(claim);
                    assert_eq!(s.life.finish_drain(), Some(1));
                    ($write)(&payload.0, 0); // abstract unmap after the last claim
                    s.address.store(0, Ordering::Release);
                    s.installed.store(false, Ordering::Release);
                    assert!(claim_mapping(&s.installed, &s.generation, &s.address, &s.life).is_none());
                    assert!(s.life.activate(2));
                    s.generation.store(2, Ordering::Release);
                    s.installed.store(true, Ordering::Release);
                    assert!(claim_mapping(&s.installed, &s.generation, &s.address, &s.life).is_none());
                });
            }
        }
    };
}
cases!(loom_case, loom, loom_src, loom::model, loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v }));
cases!(shuttle_case, shuttle, shuttle_src, |f| shuttle::check_random(f, 100), core::cell::UnsafeCell<usize>,
    |v| core::cell::UnsafeCell::new(v),
    |c: &core::cell::UnsafeCell<usize>| unsafe { *c.get() },
    |c: &core::cell::UnsafeCell<usize>, v| unsafe { *c.get() = v });
