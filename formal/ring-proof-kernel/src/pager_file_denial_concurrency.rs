//! Loom and Shuttle concurrency proofs for `kernel/compat/src/pager/denial.rs`.

macro_rules! pager_file_denial_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::pager_file_denial::FileFaultDenialTable;
            use $tool::sync::atomic::{AtomicBool, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            const fn fault_token(slot_1based: u64, generation: u64) -> u64 {
                (generation << 16) | slot_1based
            }

            #[test]
            fn pager_file_fault_denial_visible_after_wake_handoff() {
                $run(|| {
                    let table = Arc::new(FileFaultDenialTable::new());
                    let woken = Arc::new(AtomicBool::new(false));
                    let tok = fault_token(1, 3);
                    let pager = {
                        let table = table.clone();
                        let woken = woken.clone();
                        thread::spawn(move || {
                            table.note_denied(tok);
                            woken.store(true, Ordering::Release);
                        })
                    };
                    let faulter = {
                        let table = table.clone();
                        let woken = woken.clone();
                        thread::spawn(move || {
                            if woken.load(Ordering::Acquire) {
                                assert!(table.was_denied(tok));
                            }
                        })
                    };
                    pager.join().unwrap();
                    faulter.join().unwrap();
                    assert!(table.was_denied(tok));
                });
            }

            #[test]
            fn pager_file_fault_denial_stale_generation_never_matches_reused_slot() {
                $run(|| {
                    let table = Arc::new(FileFaultDenialTable::new());
                    let old_tok = fault_token(1, 1);
                    let new_tok = fault_token(1, 2);
                    let old_reply = {
                        let table = table.clone();
                        thread::spawn(move || table.note_denied(old_tok))
                    };
                    let new_faulter = {
                        let table = table.clone();
                        thread::spawn(move || table.was_denied(new_tok))
                    };
                    old_reply.join().unwrap();
                    assert!(!new_faulter.join().unwrap());
                });
            }

            #[test]
            fn pager_file_fault_denial_distinct_slots_stay_isolated() {
                $run(|| {
                    let table = Arc::new(FileFaultDenialTable::new());
                    let t1 = fault_token(1, 5);
                    let t2 = fault_token(2, 9);
                    let w1 = {
                        let table = table.clone();
                        thread::spawn(move || table.note_denied(t1))
                    };
                    let w2 = {
                        let table = table.clone();
                        thread::spawn(move || table.note_denied(t2))
                    };
                    w1.join().unwrap();
                    w2.join().unwrap();
                    assert!(table.was_denied(t1));
                    assert!(table.was_denied(t2));
                    assert!(!table.was_denied(0));
                });
            }
        }
    };
}

pager_file_denial_tests!(loom_pager_file_denial, loom, loom_src, crate::ring3_concurrency::loom_run);
pager_file_denial_tests!(shuttle_pager_file_denial, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
