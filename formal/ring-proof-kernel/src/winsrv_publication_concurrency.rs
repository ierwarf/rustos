//! Uses the production writer. Payload is atomic and the Wine read barriers
//! are projected onto Rust atomics. Layout, actual C loads, toolchain codegen,
//! mapping and client object-ID validation are not simulated here.
macro_rules! publication_tests {
    ($module:ident, $tool:ident, $src:ident, $run:path) => {
        mod $module {
            use crate::$src::winsrv_publication as source;
            use $tool::sync::{Arc, atomic::{AtomicU64, Ordering, fence}};
            use $tool::thread;

            #[test]
            fn object_snapshot_rejects_mixed_update() {
                $run(|| {
                    let state = Arc::new((AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)));
                    let s = state.clone();
                    let writer = thread::spawn(move || source::object_write(&s.0, || {
                        s.1.store(1, Ordering::Relaxed);
                        s.2.store(1, Ordering::Relaxed);
                    }));
                    let first = state.0.load(Ordering::Relaxed);
                    if first & 1 == 0 {
                        fence(Ordering::Acquire);
                        let id = state.1.load(Ordering::Relaxed);
                        let payload = state.2.load(Ordering::Relaxed);
                        fence(Ordering::Acquire);
                        if first == state.0.load(Ordering::Relaxed) {
                            assert_eq!((id, payload), (first / 2, first / 2));
                        }
                    }
                    writer.join().unwrap();
                });
            }

            #[test]
            fn entry_snapshot_rejects_mixed_reuse() {
                $run(|| {
                    let state = Arc::new((AtomicU64::new(1), AtomicU64::new(0), AtomicU64::new(0)));
                    let s = state.clone();
                    let writer = thread::spawn(move || source::entry_publish(&s.0, 2, || {
                        s.1.store(1, Ordering::Relaxed);
                        s.2.store(1, Ordering::Relaxed);
                    }));
                    let first = state.0.load(Ordering::Acquire);
                    if first != 0 {
                        let id = state.1.load(Ordering::Relaxed);
                        let offset = state.2.load(Ordering::Relaxed);
                        fence(Ordering::Acquire);
                        if first == state.0.load(Ordering::Relaxed) {
                            assert_eq!((id, offset), (first - 1, first - 1));
                        }
                    }
                    writer.join().unwrap();
                });
            }
        }
    };
}

publication_tests!(loom_winsrv, loom, loom_src, crate::ring3_concurrency::loom_run);
publication_tests!(shuttle_winsrv, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
