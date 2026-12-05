//! The provider ACK, unmap completion and scrub are test actions, not hardware.
//! Loom tracks the payload accesses themselves, in addition to production custody.
macro_rules! custody_test {
    ($name:ident, $tool:ident, $src:ident, $run:path, $payload:ty, $new:expr, $access:expr) => {
        mod $name {
            use super::{loom_run, shuttle_run};
            use crate::lane_device_buffer_custody::$src::device_buffer_custody::*;
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            #[test]
            fn device_buffer_revoke_mapping_and_reuse() {
                $run(|| {
                    let mut pool = BufferPool::new(4096);
                    let owner = BufferOwner { service_id: 1, generation: 1 };
                    let cap = pool.allocate(owner, 4096, BufferRights::ALL).unwrap();
                    let id = cap.identity();
                    let pool = Arc::new(Mutex::new(pool));
                    let payload: Arc<$payload> = Arc::new(($new)());
                    let p = pool.clone();
                    let bytes = payload.clone();
                    let mapper = thread::spawn(move || {
                        if let Ok(hold) = cap.admit_mapping(0, 4096, true) {
                            ($access)(&bytes, 1);
                            drop(hold); // stands for completed unmap and TLB shootdown
                        }
                        drop(cap);
                    });
                    let reap_payload = payload.clone();
                    let reaper = thread::spawn(move || {
                        let mut pool = p.lock().unwrap();
                        pool.revoke(id).unwrap();
                        pool.provider_retired(id).unwrap(); // modeled exact provider ACK
                        if pool.reclaimable_range(id).is_ok() {
                            ($access)(&reap_payload, 0); // modeled scrub
                            pool.reclaim_after_scrub(id).unwrap();
                            let next = pool.allocate(owner, 4096, BufferRights::ALL).unwrap();
                            assert_ne!(next.identity(), id);
                            assert_eq!(next.aperture_offset(), 0);
                        } else {
                            assert_eq!(pool.allocate(owner, 4096, BufferRights::ALL).unwrap_err(), BufferError::NoSpace);
                        }
                    });
                    mapper.join().unwrap();
                    reaper.join().unwrap();
                    let mut pool = pool.lock().unwrap();
                    if pool.range_including_revoked(id).is_ok() {
                        assert_eq!(pool.reclaimable_range(id), Ok((0, 4096)));
                        ($access)(&payload, 0);
                        pool.reclaim_after_scrub(id).unwrap();
                        let next = pool.allocate(owner, 4096, BufferRights::ALL).unwrap();
                        assert_ne!(next.identity(), id);
                        assert_eq!(next.aperture_offset(), 0);
                    }
                    assert_eq!(pool.revoke(id), Err(BufferError::Stale));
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
custody_test!(loom_test, loom, lv, loom_run, loom::cell::UnsafeCell<u8>, || loom::cell::UnsafeCell::new(0), |p: &loom::cell::UnsafeCell<u8>, v| p.with_mut(|ptr| unsafe { *ptr = v }));
custody_test!(shuttle_test, shuttle, sv, shuttle_run, std::sync::Mutex<u8>, || std::sync::Mutex::new(0), |p: &std::sync::Mutex<u8>, v| *p.lock().unwrap() = v);
