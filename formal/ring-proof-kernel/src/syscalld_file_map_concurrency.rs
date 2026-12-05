//! Production file-map retry driver and policy table; the kernel lease is a model.
struct LoomPayload(loom::cell::UnsafeCell<u32>);
impl LoomPayload {
    fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
    fn write(&self) { self.0.with_mut(|p| unsafe { *p += 1 }); }
    fn read(&self) -> u32 { self.0.with(|p| unsafe { *p }) }
}
struct ShuttlePayload(shuttle::sync::atomic::AtomicU32);
impl ShuttlePayload {
    fn new() -> Self { Self(shuttle::sync::atomic::AtomicU32::new(0)) }
    fn write(&self) { self.0.fetch_add(1, shuttle::sync::atomic::Ordering::Relaxed); }
    fn read(&self) -> u32 { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
}

macro_rules! file_map_audit {
    ($module:ident, $tool:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use rustos_user_abi::syscall::{LinuxSyscallOffloadResponse, MM_BROKER_STATUS_NOT_RESIDENT};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            extern crate alloc;
            mod errno { pub const ETIMEDOUT: i32 = -110; }
            mod driver {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/syscalld_file_map_transition.rs"));
            }
            mod table {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/syscalld_mm_table.rs"));
            }
            use driver::{drive_file_map, FileMapPreparation};
            use table::{Acquire, MmTable};
            fn response(status: i32) -> LinuxSyscallOffloadResponse {
                LinuxSyscallOffloadResponse { status, ..Default::default() }
            }

            #[test]
            fn syscalld_real_file_map_driver_races_close() {
                $run(|| {
                    let state = Arc::new(Mutex::new(MmTable::new()));
                    let payload = Arc::new(Payload::new());
                    assert!(matches!(state.lock().unwrap().acquire(1), Acquire::Fresh));
                    assert!(state.lock().unwrap().release(1, payload.clone()));
                    // The lock assumes kernel close and ticket commit exclusion;
                    // it does not validate the real kernel lease implementation.
                    let live = Arc::new(Mutex::new(true));
                    let (wt, wl) = (state.clone(), live.clone());
                    let worker = thread::spawn(move || {
                        drive_file_map(10, || 0, || {
                            thread::yield_now();
                            Ok(FileMapPreparation::Prepared)
                        }, |no_wait| {
                            assert!(no_wait);
                            let mut table = wt.lock().unwrap();
                            let item = match table.acquire(1) {
                                Acquire::Taken(item) => item,
                                Acquire::Fresh => { table.abandon(1); return response(-1); }
                                Acquire::Busy => panic!("one worker"),
                            };
                            drop(table);
                            let live = wl.lock().unwrap();
                            let status = if *live { item.write(); 0 } else { -1 };
                            drop(live);
                            wt.lock().unwrap().release(1, item);
                            response(status)
                        }).unwrap().status
                    });
                    let ct = state.clone();
                    let close = thread::spawn(move || {
                        *live.lock().unwrap() = false;
                        ct.lock().unwrap().retire(1);
                    });
                    let status = worker.join().unwrap();
                    close.join().unwrap();
                    assert_eq!(payload.read(), if status == 0 { 1 } else { 0 });
                    assert!(matches!(state.lock().unwrap().acquire(1), Acquire::Fresh));
                });
            }

            #[test]
            fn syscalld_real_file_map_driver_limits_reprepare_and_deadline() {
                $run(|| {
                    let mut prepares = 0;
                    let mut commits = 0;
                    let result = drive_file_map(10, || 0, || {
                        prepares += 1;
                        Ok(FileMapPreparation::Prepared)
                    }, |no_wait| {
                        commits += 1;
                        if commits < 3 {
                            assert!(no_wait);
                            response(MM_BROKER_STATUS_NOT_RESIDENT)
                        } else {
                            assert!(!no_wait);
                            response(0)
                        }
                    }).unwrap();
                    assert_eq!((result.status, prepares, commits), (0, 2, 3));
                    let mut clock = 0;
                    let expired = drive_file_map(1, || { let t = clock; clock += 1; t },
                        || Ok(FileMapPreparation::NotPrepared), |_| panic!("expired before commit"));
                    assert!(matches!(expired, Err(errno::ETIMEDOUT)));
                    assert!(matches!(drive_file_map(10, || 0, || Err(-5),
                        |_| panic!("prepare failed")), Err(-5)));
                });
            }
        }
    };
}
file_map_audit!(loom_map, loom, LoomPayload, crate::ring3_concurrency::loom_run);
file_map_audit!(shuttle_map, shuttle, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
