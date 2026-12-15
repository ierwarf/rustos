//! Loom and Shuttle proofs for the read-proof live tuple (`SeqTriple` in
//! `ipc_ops/service_publication.rs`), the replacement of the hand-written
//! `PROOF_FAST_SEQ` + `LIVE_PROOF_*` seqlock in `block_broker_ops/read_proof.rs`.
//! The `Mutex` stands for `PROOF`, the locked source of truth.

macro_rules! read_proof_live_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::compat_service_publication::SeqTriple;
            use $tool::sync::atomic::{AtomicBool, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            const NONE: [u64; 3] = [0, 0, 0];
            const OLD: [u64; 3] = [1, 10, 100];
            const NEW: [u64; 3] = [2, 20, 200];

            fn published(words: [u64; 3]) -> Arc<SeqTriple> {
                let live = Arc::new(SeqTriple::new());
                live.write(|| ((), words));
                live
            }

            #[test]
            fn read_proof_live_tuple_is_never_torn_or_stale_after_return() {
                $run(|| {
                    let live = published(OLD);
                    let withdrawn = Arc::new(AtomicBool::new(false));
                    let writer = {
                        let live = live.clone();
                        let withdrawn = withdrawn.clone();
                        thread::spawn(move || {
                            live.write(|| ((), NONE));
                            withdrawn.store(true, Ordering::Release);
                            live.write(|| ((), NEW));
                        })
                    };
                    for _ in 0..2 {
                        let done = withdrawn.load(Ordering::Acquire);
                        if let Some(words) = live.read() {
                            assert!(words == OLD || words == NONE || words == NEW, "torn tuple {words:?}");
                            assert!(!(done && words == OLD), "stale proof after the withdrawal returned");
                        }
                    }
                    writer.join().unwrap();
                    assert_eq!(live.read(), Some(NEW));
                });
            }

            #[test]
            fn read_proof_live_read_misses_an_open_write_window() {
                $run(|| {
                    let live = published(OLD);
                    let reader = {
                        let live = live.clone();
                        thread::spawn(move || live.read())
                    };
                    live.write(|| {
                        assert_eq!(live.read(), None, "a read inside the open window must fall back");
                        ((), NEW)
                    });
                    assert_eq!(live.read(), Some(NEW));
                    let seen = reader.join().unwrap();
                    assert!(matches!(seen, None | Some(OLD) | Some(NEW)), "torn tuple {seen:?}");
                });
            }

            #[test]
            fn read_proof_live_fast_path_with_locked_fallback_matches_the_locked_state() {
                $run(|| {
                    let live = published(OLD);
                    let proof = Arc::new(Mutex::new(OLD));
                    let writer = {
                        let live = live.clone();
                        let proof = proof.clone();
                        thread::spawn(move || {
                            let mut state = proof.lock().unwrap();
                            live.write(|| {
                                *state = NEW;
                                ((), *state)
                            });
                        })
                    };
                    // `verify_live_clean_cache`: fast path, else the locked proof.
                    let seen = match live.read() {
                        Some(words) => words,
                        None => *proof.lock().unwrap(),
                    };
                    assert!(seen == OLD || seen == NEW, "mixed proof {seen:?}");
                    writer.join().unwrap();
                    assert_eq!(live.read(), Some(NEW));
                });
            }
        }
    };
}

read_proof_live_tests!(loom_read_proof_live, loom, loom_src, crate::ring3_concurrency::loom_run);
read_proof_live_tests!(shuttle_read_proof_live, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
