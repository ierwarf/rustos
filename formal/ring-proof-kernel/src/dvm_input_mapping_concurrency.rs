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
            fn dvm_input_installer_cannot_overtake_retirement_publication() {
                $run(|| {
                    let s = Arc::new((AtomicUsize::new(1), AtomicBool::new(true), Payload(($new)(42))));
                    let unmap = s.clone();
                    let retire = thread::spawn(move || unpublish_mapping(&unmap.0, &unmap.1, |address| {
                        assert_eq!(address, 1);
                        // Model a preemption during unmap, before publishing
                        // absence. This point also makes early publication
                        // observable under Shuttle's cooperative scheduler.
                        thread::yield_now();
                        ($write)(&unmap.2.0, 0);
                    }));
                    // An installer may miss the retirement on this pass; if
                    // it admits a replacement it must see the completed unmap.
                    let installed_now = !s.1.load(Ordering::Acquire);
                    if installed_now {
                        assert_eq!(s.0.load(Ordering::Acquire), 0);
                        assert_eq!(($read)(&s.2.0), 0, "admission overtook the retired aperture");
                        ($write)(&s.2.0, 84);
                    }
                    retire.join().unwrap();
                    assert_eq!(($read)(&s.2.0), if installed_now { 84 } else { 0 });
                });
            }

            #[test]
            fn dvm_input_revoke_waits_for_copy_before_reinstalling() {
                $run(|| {
                    struct Aperture {
                        lifecycle: TransportLifecycle,
                        installed: AtomicBool,
                        generation: AtomicU64,
                        address: AtomicUsize,
                        payload: Payload,
                    }
                    impl Aperture {
                        fn finish_revoke(&self) -> bool {
                            let mut retired = false;
                            finish_retirement(&self.lifecycle, |epoch| {
                                assert_eq!(epoch, 1);
                                unpublish_mapping(&self.address, &self.installed, |address| {
                                    assert_eq!(address, 1);
                                    // Accesses are tracked by Loom. Neither the
                                    // revoke nor reuse can overlap the old copy.
                                    ($write)(&self.payload.0, 0);
                                });
                                retired = true;
                            });
                            retired
                        }
                    }
                    let s = Arc::new(Aperture {
                        lifecycle: TransportLifecycle::detached(), installed: AtomicBool::new(true),
                        generation: AtomicU64::new(1), address: AtomicUsize::new(1), payload: Payload(($new)(42)),
                    });
                    assert!(s.lifecycle.activate(1));
                    let (claim, epoch, address) = claim_mapping(&s.installed, &s.generation, &s.address, &s.lifecycle).unwrap();
                    assert_eq!((epoch, address), (1, 1));
                    let revoke = s.clone();
                    let finisher = thread::spawn(move || {
                        revoke.lifecycle.request_drain();
                        revoke.finish_revoke()
                    });
                    // The old copy retains the claim even if the lifecycle
                    // becomes Draining before its last byte is accessed.
                    assert_eq!(($read)(&s.payload.0), 42);
                    drop(claim);
                    if !finisher.join().unwrap() {
                        assert!(s.finish_revoke());
                    }
                    assert!(!s.finish_revoke(), "only the drain owner may unmap");
                    assert!(!s.installed.load(Ordering::Acquire));
                    assert_eq!(s.address.load(Ordering::Acquire), 0);
                    assert_eq!(($read)(&s.payload.0), 0);
                    assert!(s.lifecycle.try_claim(1).is_none());
                    // These are the release-order installation edges; the
                    // address is an identity, not a real BAR mapping.
                    ($write)(&s.payload.0, 84);
                    s.address.store(2, Ordering::Release);
                    s.generation.store(2, Ordering::Release);
                    assert!(s.lifecycle.activate(2));
                    s.installed.store(true, Ordering::Release);
                    let (claim, epoch, address) = claim_mapping(&s.installed, &s.generation, &s.address, &s.lifecycle).unwrap();
                    assert_eq!((epoch, address), (2, 2));
                    assert_eq!(($read)(&s.payload.0), 84);
                    assert!(claim.validate_current());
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
cases!(shuttle_case, shuttle, shuttle_src, |f| shuttle::check_random(f, 100), shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed));
