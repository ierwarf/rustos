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
            fn runtimed_exit_watch_exact_take_has_one_ledger_winner() {
                $run(|| {
                    let mut ledger = Ledger::default();
                    assert!(ledger.enroll_with(41, || Ok::<_, ()>(7)).unwrap());
                    let state = Arc::new(Mutex::new(ledger));
                    let exact = RustosProcExitRecord { pid: 41, generation: 7, status: 9 };
                    let wrong = RustosProcExitRecord { generation: 8, status: 0, ..exact };
                    let first_state = state.clone();
                    let first = thread::spawn(move || first_state.lock().unwrap().settle(&[wrong, exact]));
                    let second_state = state.clone();
                    let second = thread::spawn(move || second_state.lock().unwrap().settle(&[exact, exact]));
                    let settled: Vec<_> = first.join().unwrap().into_iter().chain(second.join().unwrap()).collect();
                    assert_eq!(settled.len(), 1);
                    let (identity, status) = settled[0];
                    assert_eq!((identity.pid, identity.generation, status), (41, 7, 9));
                    assert!(state.lock().unwrap().identity(41).is_none());
                });
            }

        }
    };
}
exit_custody!(loom_exit, loom, crate::ring3_concurrency::loom_run);
exit_custody!(shuttle_exit, shuttle, crate::ring3_concurrency::shuttle_run);
