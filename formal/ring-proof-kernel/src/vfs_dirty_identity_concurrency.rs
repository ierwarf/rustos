//! Host mutex models the cache registry owner; production predicate decides
//! whether an already dirty page can be relabelled. No writeback is modeled.
macro_rules! dirty_pages {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/vfs_dirty_identity.rs"));
            }
            use source::{DirtyIdentity, dirty_identity_allows_rebind};
            #[test]
            fn vfs_dirty_identity_refuses_generation_migration() {
                $run(|| {
                    let old = DirtyIdentity { generation: 42, dvm_generation: 1, proof_serial: 9 };
                    let new = DirtyIdentity { generation: 43, ..old };
                    assert!(dirty_identity_allows_rebind(old, old, true));
                    assert!(!dirty_identity_allows_rebind(old, old, false));
                    let state = Arc::new(Mutex::new((old, None)));
                    let writer_state = state.clone();
                    let writer = thread::spawn(move || {
                        let mut s = writer_state.lock().unwrap();
                        if s.0 == old { s.1 = Some(0x71); }
                    });
                    let binder_state = state.clone();
                    let binder = thread::spawn(move || {
                        let mut s = binder_state.lock().unwrap();
                        if s.1.is_none() || dirty_identity_allows_rebind(s.0, new, true) { s.0 = new; }
                    });
                    writer.join().unwrap();
                    binder.join().unwrap();
                    let observed = *state.lock().unwrap();
                    assert!(observed == (old, Some(0x71)) || observed == (new, None));
                });
            }
        }
    };
}
dirty_pages!(loom_dirty, loom, crate::ring3_concurrency::loom_run);
dirty_pages!(shuttle_dirty, shuttle, crate::ring3_concurrency::shuttle_run);
