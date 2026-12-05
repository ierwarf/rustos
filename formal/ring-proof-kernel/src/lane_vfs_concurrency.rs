//! One slot, two windows, both consuming roles. Loom tracks a shadow access
//! enclosing each actual slice access; Shuttle checks payload values but has no
//! tracked UnsafeCell. This does not model I/O, parking, abort or helper join.
mod tracked {
    pub struct Loom(pub loom::cell::UnsafeCell<()>);
    impl Loom {
        pub fn new() -> Self { Self(loom::cell::UnsafeCell::new(())) }
        pub fn read<R>(&self, f: impl FnOnce() -> R) -> R { self.0.with(|_| f()) }
        pub fn write<R>(&self, f: impl FnOnce() -> R) -> R { self.0.with_mut(|_| f()) }
    }
    pub struct Shuttle;
    impl Shuttle {
        pub fn new() -> Self { Self }
        pub fn read<R>(&self, f: impl FnOnce() -> R) -> R { f() }
        pub fn write<R>(&self, f: impl FnOnce() -> R) -> R { f() }
    }
}

macro_rules! tests {
    ($name:ident, $variant:ident, $root:ident, $tool:ident, $track:ident, $run:path) => {
        mod $name {
            use crate::lane_r3::$variant::{r3_snapshot_geometry::RingGeometry, vfs_snapshot_ring::{Ring, Poll}};
            use $tool::{sync::Arc, thread};

            use super::tracked::$track as Tracked;
            use crate::$root::snapshot_signal::SnapshotWorkerAdmission;

            // Ring borrows a leaked one-byte buffer, and is never moved after
            // publication. Its own Sync impl supplies the slot arbitration.
            struct Shared { ring: Ring<'static>, tracked: Tracked }
            unsafe impl Send for Shared {}
            unsafe impl Sync for Shared {}

            #[test]
            #[should_panic(expected = "finish without begin")]
            fn snapshot_ring_rejects_double_finish() {
                $run(|| {
                    let mut data = [0u8; 1];
                    let ring = Ring::new(&mut data, RingGeometry::new(2, 1, 1).unwrap(), true).unwrap();
                    let mut reader = ring.reader().unwrap();
                    let mut writer = ring.writer().unwrap();
                    assert!(matches!(reader.begin(), Poll::Ready(_)));
                    reader.commit();
                    assert!(matches!(writer.begin(), Poll::Ready(_)));
                    writer.finish();
                    writer.finish();
                });
            }

            struct Job { admission: SnapshotWorkerAdmission, data: core::cell::UnsafeCell<u64>, tracked: Tracked }
            unsafe impl Send for Job {}
            unsafe impl Sync for Job {}

            #[test]
            fn snapshot_worker_admission_publishes_job_payload() {
                $run(|| {
                    let job = Arc::new(Job { admission: SnapshotWorkerAdmission::new(), data: core::cell::UnsafeCell::new(0), tracked: Tracked::new() });
                    let producer = {
                        let job = job.clone();
                        thread::spawn(move || {
                            assert!(job.admission.try_reserve());
                            job.tracked.write(|| unsafe { *job.data.get() = 17 });
                            job.admission.publish_ready();
                        })
                    };
                    let worker = {
                        let job = job.clone();
                        thread::spawn(move || {
                            if job.admission.try_claim() {
                                job.tracked.read(|| assert_eq!(unsafe { *job.data.get() }, 17));
                                job.admission.release();
                                true
                            } else { false }
                        })
                    };
                    producer.join().unwrap();
                    if !worker.join().unwrap() {
                        assert!(job.admission.try_claim());
                        job.tracked.read(|| assert_eq!(unsafe { *job.data.get() }, 17));
                        job.admission.release();
                    }
                    assert!(job.admission.try_reserve());
                });
            }

            #[test]
            fn snapshot_ring_slot_reuse_waits_for_both_consumers() {
                $run(|| {
                    let buffer = Box::leak(Box::new([0u8; 1]));
                    let shared = Arc::new(Shared { ring: Ring::new(buffer, RingGeometry::new(2, 1, 1).unwrap(), true).unwrap(), tracked: Tracked::new() });
                    let mut reader = shared.ring.reader().unwrap();
                    let Poll::Ready((0, data)) = reader.begin() else { panic!() };
                    shared.tracked.write(|| data[0] = 42);
                    reader.commit();
                    let spawn = |hash: bool| {
                        let s = shared.clone();
                        thread::spawn(move || {
                            let mut role = if hash { s.ring.hasher().unwrap() } else { s.ring.writer().unwrap() };
                            let Poll::Ready((0, data)) = role.begin() else { panic!() };
                            s.tracked.read(|| assert_eq!(data[0], 42));
                            role.finish();
                        })
                    };
                    let writer = spawn(false);
                    let hasher = spawn(true);
                    // A single bounded attempt races both releases. If it
                    // succeeds, tracked access checks the handoff immediately.
                    if let Poll::Ready((1, data)) = reader.begin() {
                        shared.tracked.write(|| data[0] = 73);
                        reader.commit();
                    }
                    writer.join().unwrap(); hasher.join().unwrap();
                    if let Poll::Ready((1, data)) = reader.begin() {
                        shared.tracked.write(|| data[0] = 73);
                        reader.commit();
                    }
                    assert!(matches!(reader.begin(), Poll::Finished));
                });
            }
        }
    };
}
tests!(loom_vfs, lv, loom_src, loom, Loom, crate::ring3_concurrency::loom_run);
tests!(shuttle_vfs, sv, shuttle_src, shuttle, Shuttle, crate::ring3_concurrency::shuttle_run);
