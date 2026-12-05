//! Bounded runtime handoff witnesses. Endpoint notifications are a model of the
//! kernel latch, not the IPC syscall or an execution of CompletionWait itself.

macro_rules! runtime_lifetime {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::slot_pool::{claim_slot, release_slot};
            use $tool::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn delayed_notification_during_slot_reuse_is_only_an_extra_poll() {
                $run(|| {
                    struct Pool {
                        busy: AtomicU32,
                        endpoint: AtomicU64,
                        allowed: AtomicU64,
                        latch: AtomicBool,
                        result: AtomicBool,
                    }
                    let p = Arc::new(Pool {
                        busy: AtomicU32::new(u32::MAX - 1),
                        endpoint: AtomicU64::new(0),
                        allowed: AtomicU64::new(0),
                        latch: AtomicBool::new(false),
                        result: AtomicBool::new(false),
                    });
                    let slot = claim_slot(&p.busy).unwrap();
                    assert_eq!(slot, 0);
                    p.endpoint.store(7, Ordering::Relaxed);
                    p.allowed.store(1, Ordering::Relaxed);
                    release_slot(&p.busy, slot);
                    let old = p.clone();
                    let notifier = thread::spawn(move || {
                        // A late notification carries no result and may arrive
                        // before, during, or after the next borrow.
                        old.latch.store(true, Ordering::Release);
                    });
                    let slot = claim_slot(&p.busy).unwrap();
                    assert_eq!(slot, 0);
                    assert_eq!(p.endpoint.load(Ordering::Relaxed), 7);
                    assert_eq!(p.allowed.load(Ordering::Relaxed), 1);
                    p.allowed.store(3, Ordering::Relaxed);
                    let _stale_or_empty = p.latch.swap(false, Ordering::AcqRel);
                    // Regardless of the latch, the authoritative result must
                    // still be read, and cannot report the new work complete.
                    assert!(!p.result.load(Ordering::Acquire));
                    notifier.join().unwrap();
                    p.result.store(true, Ordering::Release);
                    p.latch.store(true, Ordering::Release);
                    assert!(p.latch.swap(false, Ordering::AcqRel));
                    assert!(p.result.load(Ordering::Acquire));
                    release_slot(&p.busy, slot);
                    assert_eq!(claim_slot(&p.busy), Some(0));
                    assert_eq!(p.allowed.load(Ordering::Relaxed), 3);
                    release_slot(&p.busy, 0);
                });
            }
        }
    };
}
runtime_lifetime!(loom_runtime_lifetime, loom, loom_src, crate::ring3_concurrency::loom_run);
runtime_lifetime!(shuttle_runtime_lifetime, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);

#[test]
fn loom_allocator_lock_tracks_protected_payload_lifetime() {
    use crate::lane_r3::lv::r3_alloc_lock::AllocLock;
    use loom::cell::UnsafeCell;
    use loom::sync::Arc;
    use loom::thread;
    struct Shared { lock: AllocLock, payload: UnsafeCell<usize> }
    // All accesses to payload are within the production lock.
    unsafe impl Sync for Shared {}
    crate::ring3_concurrency::loom_run(|| {
        let shared = Arc::new(Shared { lock: AllocLock::new(), payload: UnsafeCell::new(0) });
        let child = shared.clone();
        let t = thread::spawn(move || {
            child.lock.lock(0, |_| thread::yield_now());
            child.payload.with_mut(|p| unsafe { *p += 1 });
            child.lock.unlock(|_| {});
        });
        shared.lock.lock(0, |_| thread::yield_now());
        shared.payload.with_mut(|p| unsafe { *p += 1 });
        shared.lock.unlock(|_| {});
        t.join().unwrap();
        shared.payload.with(|p| assert_eq!(unsafe { *p }, 2));
    });
}
