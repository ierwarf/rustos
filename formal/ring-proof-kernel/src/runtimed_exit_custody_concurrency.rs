//! Actual user-mode watch ledger, with a modeled mutex and TAKE records.
macro_rules! exit_custody {
    ($module:ident, $tool:ident, $run:path) => {
        mod $module {
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            use rustos_user_abi::syscall::RustosProcExitRecord;
            mod source {
                include!(concat!(env!("OUT_DIR"), "/", stringify!($tool), "/runtimed_exit_ledger.rs"));
            }
            use source::Ledger;

            #[test]
            fn runtimed_exit_watch_cancel_and_take_have_one_ledger_winner() {
                $run(|| {
                    let mut ledger = Ledger::default();
                    assert!(ledger.enroll_with(41, || Ok::<_, ()>(7)).unwrap());
                    let state = Arc::new(Mutex::new(ledger));
                    let cancel_state = state.clone();
                    let cancel = thread::spawn(move || {
                        let mut called = false;
                        let removed = cancel_state.lock().unwrap().cancel_with(41, || called = true);
                        assert_eq!(removed, called);
                        removed
                    });
                    let take_state = state.clone();
                    let take = thread::spawn(move || {
                        let exact = RustosProcExitRecord { pid: 41, generation: 7, status: 9, ..Default::default() };
                        let stale = RustosProcExitRecord { generation: 8, status: 0, ..exact };
                        take_state.lock().unwrap().settle(&[stale, exact, exact])
                    });
                    let cancelled = cancel.join().unwrap();
                    let exited = take.join().unwrap();
                    if cancelled {
                        assert!(exited.is_empty());
                    } else {
                        assert_eq!(exited, [(41, 9)]);
                    }
                    assert!(state.lock().unwrap().watched.is_empty());
                });
            }
        }
    };
}
exit_custody!(loom_exit, loom, crate::ring3_concurrency::loom_run);
exit_custody!(shuttle_exit, shuttle, crate::ring3_concurrency::shuttle_run);
