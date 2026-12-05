//! Real one-frame transfer order and accounting; selection, bitmap storage
//! and the central lock have bounded host adapters.
struct LoomPayload(loom::cell::UnsafeCell<usize>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
    fn store(&self, owner: usize) { self.0.with_mut(|p| unsafe { *p = owner }); }
    fn load(&self) -> usize { self.0.with(|p| unsafe { *p }) }
}
struct ShuttlePayload(shuttle::sync::atomic::AtomicUsize);
impl ShuttlePayload {
    fn new() -> Self { Self(shuttle::sync::atomic::AtomicUsize::new(0)) }
    fn store(&self, owner: usize) { self.0.store(owner, shuttle::sync::atomic::Ordering::Relaxed); }
    fn load(&self) -> usize { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
}
macro_rules! refill {
    ($module:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use $tool::sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/phys_refill_transfer.rs"));
            }
            use source::RefillBackend;
            struct Central {
                used: AtomicU64, cached: AtomicU64, free: usize, hint: usize,
                payload: [Payload; 2],
            }
            impl RefillBackend for Central {
                fn mark_cached(&mut self, frame: usize) {
                    assert_eq!(self.cached.fetch_or(1 << frame, Ordering::AcqRel) & (1 << frame), 0);
                }
                fn mark_used(&mut self, word: usize, before: u64, after: u64) {
                    assert_eq!(word, 0);
                    assert_eq!(self.used.load(Ordering::Relaxed), before);
                    assert_eq!(after & !before & self.cached.load(Ordering::Acquire), after & !before);
                    self.used.store(after, Ordering::Relaxed);
                }
                fn accounting(&mut self) -> (&mut usize, &mut usize) { (&mut self.free, &mut self.hint) }
            }
            #[test]
            fn production_refill_conserves_two_frames() {
                $run(|| {
                    let state = Arc::new(Mutex::new(Central {
                        used: AtomicU64::new(!3), cached: AtomicU64::new(0),
                        free: 2, hint: 0, payload: [Payload::new(), Payload::new()],
                    }));
                    let refill = |state: Arc<Mutex<Central>>, owner| {
                        let mut central = state.lock().unwrap();
                        let used = central.used.load(Ordering::Relaxed);
                        let bit = (!used).trailing_zeros() as usize;
                        assert!(bit < 2);
                        let (frame, _) = source::refill_frame(&mut *central, 0, used, bit);
                        central.payload[frame].store(owner);
                        frame
                    };
                    let peer = state.clone();
                    let worker = thread::spawn(move || refill(peer, 1));
                    let second = refill(state.clone(), 2);
                    let first = worker.join().unwrap();
                    assert_ne!(first, second);
                    let central = state.lock().unwrap();
                    assert_eq!(central.used.load(Ordering::Relaxed) & 3, 3);
                    assert_eq!(central.cached.load(Ordering::Relaxed), 3);
                    assert_eq!((central.free, central.hint), (0, 2));
                    assert_eq!(central.payload[first].load(), 1);
                    assert_eq!(central.payload[second].load(), 2);
                });
            }
        }
    };
}
refill!(loom_refill, loom, LoomPayload, crate::ring3_concurrency::loom_run);
refill!(shuttle_refill, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
