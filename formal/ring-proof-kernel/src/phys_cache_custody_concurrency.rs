//! One live frame. Production arbitration/return order; modeled actual bitmap
//! operations and cache/central accounting. No stale raw release after realloc.
macro_rules! frames {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::phys_cache_custody::{claim_release, return_claim, try_return_mask};
            use $tool::sync::{Arc, atomic::{AtomicU64, Ordering}};
            use $tool::thread;

            struct Frame { cached: AtomicU64, used: AtomicU64 }
            impl Frame {
                fn new(cached: bool) -> Self {
                    Self { cached: AtomicU64::new(u64::from(cached)), used: AtomicU64::new(1) }
                }
                fn claim(&self) -> bool {
                    claim_release(
                        || self.cached.fetch_or(1, Ordering::AcqRel) & 1 != 0,
                        || self.used.load(Ordering::Relaxed) & 1 != 0,
                        || self.clear_claim(),
                    )
                }
                fn clear_claim(&self) {
                    self.cached.fetch_and(!1, Ordering::Release);
                }
            }

            #[test]
            fn duplicate_release_cannot_take_a_frame_during_cache_handback() {
                $run(|| {
                    let frame = Arc::new(Frame::new(true));
                    let other_cpu = frame.clone();
                    let duplicate = thread::spawn(move || other_cpu.claim());
                    let mut central_free = 0;
                    return_claim(0, |_| {
                        frame.used.store(0, Ordering::Relaxed);
                        central_free += 1;
                    }, |_| frame.clear_claim());
                    assert!(!duplicate.join().unwrap(), "duplicate claimed a frame during hand-back");
                    assert_eq!(central_free, 1);
                    assert_eq!(frame.cached.load(Ordering::Relaxed), 0);
                    assert_eq!(frame.used.load(Ordering::Relaxed), 0);
                });
            }

            #[test]
            fn bulk_return_and_scalar_release_have_disjoint_custody() {
                $run(|| {
                    let frame = Arc::new(Frame { cached: AtomicU64::new(4), used: AtomicU64::new(7) });
                    let peer = frame.clone();
                    let scalar = thread::spawn(move || peer.claim());
                    let bulk = try_return_mask(&frame.cached, 3, || {
                        frame.used.store(4, Ordering::Relaxed);
                        true
                    });
                    assert_ne!(bulk, scalar.join().unwrap());
                    assert_eq!(frame.cached.load(Ordering::Relaxed), if bulk { 4 } else { 5 });
                    assert_eq!(frame.used.load(Ordering::Relaxed), if bulk { 4 } else { 7 });
                });
            }

            #[test]
            fn two_cache_releases_cannot_publish_the_same_frame() {
                $run(|| {
                    let frame = Arc::new(Frame::new(false));
                    let peer = frame.clone();
                    let other_cpu = thread::spawn(move || peer.claim());
                    let local = frame.claim();
                    assert_ne!(local, other_cpu.join().unwrap());
                    assert_eq!(frame.cached.load(Ordering::Relaxed), 1);
                    assert_eq!(frame.used.load(Ordering::Relaxed), 1);
                });
            }
        }
    };
}
frames!(loom_frames, loom, loom_src, crate::ring3_concurrency::loom_run);
frames!(shuttle_frames, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
