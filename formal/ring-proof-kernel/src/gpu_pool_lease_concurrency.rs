//! Source-linked `GpuPool` lease state word: the pool lock serializes admit,
//! release, observe_provider and reclaim, while `PoolMappingHold::drop` is
//! lock-free (a bare `fetch_sub`). The unmap/TLB shootdown, the mapped payload
//! access and the page reuse after reclaim are test actions, not hardware.
//! Ghost `live` is set under the pool lock when a hold is admitted and cleared
//! just before the hold is dropped; reclaim must never observe it set.
macro_rules! lease_test {
    ($name:ident, $tool:ident, $src:ident, $run:path, $payload:ty, $new:expr, $access:expr) => {
        mod $name {
            use super::{loom_run, shuttle_run};
            use crate::lane_gpu_pool_lease::$src::gpu_pool_lease::*;
            use driver_domain_protocol::{
                GpuPoolExtent, GpuPoolWindow, DVM_GPU_POOL_CACHE_WB, DVM_GPU_POOL_PAGE_BYTES,
            };
            use $tool::sync::atomic::{AtomicUsize, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            const BASE: u64 = 0x2_0000_0000;
            const WINDOW: GpuPoolWindow = GpuPoolWindow { base: BASE, bytes: 8 * 1024 * 1024 };
            const GEN: u64 = 7;

            fn extent() -> Vec<u8> {
                GpuPoolExtent { pfn: BASE / DVM_GPU_POOL_PAGE_BYTES, pages: 2 }.encode().to_vec()
            }
            fn ready() -> (GpuPool, LeaseId) {
                let mut pool = GpuPool::new();
                pool.install_window(WINDOW).unwrap();
                pool.observe_provider(GEN);
                assert_eq!(pool.try_finish_barrier(), Some(GEN));
                let id = pool
                    .claim(GEN, 1, 2 * DVM_GPU_POOL_PAGE_BYTES, DVM_GPU_POOL_CACHE_WB, &extent())
                    .unwrap();
                (pool, id)
            }
            /// Admit one mapping under the lock; mark the ghost before unlocking.
            fn admit(pool: &Mutex<GpuPool>, id: LeaseId, live: &AtomicUsize, revoked: &AtomicUsize) -> Option<PoolMappingHold> {
                let mut pool = pool.lock().unwrap();
                match pool.admit_mapping(id, 0, 2 * DVM_GPU_POOL_PAGE_BYTES, 4, 1, 1) {
                    Ok((frames, hold)) => {
                        assert_eq!(frames.len(), 2);
                        assert_eq!(revoked.load(Ordering::SeqCst), 0, "mapping admitted after revoke");
                        live.fetch_add(1, Ordering::Relaxed);
                        Some(hold)
                    }
                    Err(error) => {
                        assert!(matches!(error, PoolError::Revoked | PoolError::Stale), "{error:?}");
                        None
                    }
                }
            }

            /// Mapper(s) admit and later drop the lock-free hold; a releaser
            /// revokes and reclaims the same lease concurrently.
            #[test]
            fn gpu_pool_release_reclaim_vs_mapping_hold() {
                $run(|| {
                    let (pool, id) = ready();
                    let pool = Arc::new(Mutex::new(pool));
                    let live = Arc::new(AtomicUsize::new(0));
                    let revoked = Arc::new(AtomicUsize::new(0));
                    let payload: Arc<Vec<$payload>> = Arc::new((0..2).map(|_| ($new)()).collect());
                    let mappers: Vec<_> = (0..2)
                        .map(|index| {
                            let (pool, live, revoked, bytes) = (pool.clone(), live.clone(), revoked.clone(), payload.clone());
                            thread::spawn(move || {
                                if let Some(hold) = admit(&pool, id, &live, &revoked) {
                                    ($access)(&bytes[index], 1); // mapped access
                                    live.fetch_sub(1, Ordering::Relaxed); // PTEs gone, shootdown done
                                    drop(hold); // lock-free: no pool lock
                                }
                            })
                        })
                        .collect();
                    let (p, l, r, bytes) = (pool.clone(), live.clone(), revoked.clone(), payload.clone());
                    let releaser = thread::spawn(move || {
                        let mut reclaimed = 0;
                        {
                            let mut pool = p.lock().unwrap();
                            pool.release(id);
                            r.store(1, Ordering::SeqCst); // ghost: set under the same lock
                        }
                        let mut pool = p.lock().unwrap();
                        let ended = pool.take_reclaimable();
                        if !ended.is_empty() {
                            reclaimed += ended.len();
                            assert_eq!(l.load(Ordering::Relaxed), 0, "reclaimed under a live mapping hold");
                            for cell in bytes.iter() {
                                ($access)(cell, 0); // modeled reuse of the freed pages
                            }
                            assert_eq!(pool.claimed_pages(), 0);
                            assert_eq!(pool.admit_mapping(id, 0, 4096, 4, 1, 1).map(|_| ()), Err(PoolError::Stale));
                            // the freed pages are claimable again
                            assert!(pool
                                .claim(
                                    GEN,
                                    2,
                                    2 * DVM_GPU_POOL_PAGE_BYTES,
                                    DVM_GPU_POOL_CACHE_WB,
                                    &extent()
                                )
                                .is_ok());
                        }
                        reclaimed
                    });
                    for mapper in mappers {
                        mapper.join().unwrap();
                    }
                    let early = releaser.join().unwrap();
                    let mut pool = pool.lock().unwrap();
                    assert_eq!(live.load(Ordering::Relaxed), 0);
                    // Every hold is gone: the revoked lease ends exactly once.
                    let late = pool.take_reclaimable().len();
                    assert_eq!(early + late, 1);
                    if early == 1 {
                        assert_eq!(pool.lease_count(), 1); // the re-claimed lease
                        assert_eq!(pool.claimed_pages(), 2);
                    } else {
                        assert_eq!(pool.lease_count(), 0);
                        assert_eq!(pool.claimed_pages(), 0);
                    }
                    for cell in payload.iter() {
                        ($access)(cell, 0);
                    }
                });
            }

            /// A provider generation change revokes under the lock while a
            /// mapper admits and drops its hold lock-free. The barrier opens only
            /// once the stale lease is reclaimed.
            #[test]
            fn gpu_pool_provider_change_barrier_waits_for_holds() {
                $run(|| {
                    let (pool, id) = ready();
                    let pool = Arc::new(Mutex::new(pool));
                    let live = Arc::new(AtomicUsize::new(0));
                    let revoked = Arc::new(AtomicUsize::new(0));
                    let payload: Arc<$payload> = Arc::new(($new)());
                    let (p, l, r, bytes) = (pool.clone(), live.clone(), revoked.clone(), payload.clone());
                    let mapper = thread::spawn(move || {
                        if let Some(hold) = admit(&p, id, &l, &r) {
                            ($access)(&bytes, 1);
                            l.fetch_sub(1, Ordering::Relaxed);
                            drop(hold);
                        }
                    });
                    let (p, l, r, bytes) = (pool.clone(), live.clone(), revoked.clone(), payload.clone());
                    let provider = thread::spawn(move || {
                        {
                            let mut pool = p.lock().unwrap();
                            pool.observe_provider(GEN + 1);
                            r.store(1, Ordering::SeqCst);
                        }
                        let mut pool = p.lock().unwrap();
                        let ended = pool.take_reclaimable();
                        if !ended.is_empty() {
                            assert_eq!(l.load(Ordering::Relaxed), 0, "stale lease reclaimed under a live hold");
                            ($access)(&bytes, 0);
                            assert!(ended.iter().all(|r| !r.unshare && r.generation == GEN));
                        }
                        match pool.try_finish_barrier() {
                            Some(generation) => {
                                assert_eq!(generation, GEN + 1);
                                assert_eq!(l.load(Ordering::Relaxed), 0, "barrier open under a live hold");
                                assert_eq!(pool.lease_count(), 0, "barrier open with a stale lease");
                                assert!(pool.stale_holders().is_empty());
                            }
                            None => assert_eq!(pool.lease_count(), 1),
                        }
                    });
                    mapper.join().unwrap();
                    provider.join().unwrap();
                    let mut pool = pool.lock().unwrap();
                    assert_eq!(live.load(Ordering::Relaxed), 0);
                    pool.take_reclaimable();
                    assert_eq!(pool.lease_count(), 0);
                    assert_eq!(pool.claimed_pages(), 0);
                    assert!(pool.stale_holders().is_empty());
                    let barrier = pool.try_finish_barrier();
                    assert!(barrier == Some(GEN + 1) || pool.quiescent_generation() == Some(GEN + 1));
                    ($access)(&payload, 0);
                });
            }
        }
    };
}
fn loom_run(f: impl Fn() + Send + Sync + 'static) {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(3);
    b.check(f);
}
fn shuttle_run(f: impl Fn() + Send + Sync + 'static) {
    shuttle::check_random(f, 3000);
}
lease_test!(loom_test, loom, lv, loom_run, loom::cell::UnsafeCell<u8>, || loom::cell::UnsafeCell::new(0), |p: &loom::cell::UnsafeCell<u8>, v| p.with_mut(|ptr| unsafe { *ptr = v }));
lease_test!(shuttle_test, shuttle, sv, shuttle_run, std::sync::Mutex<u8>, || std::sync::Mutex::new(0), |p: &std::sync::Mutex<u8>, v| *p.lock().unwrap() = v);
