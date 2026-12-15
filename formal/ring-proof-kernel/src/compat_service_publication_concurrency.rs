//! Loom and Shuttle proofs for the real
//! `ipc_ops/service_publication.rs` (service registry lock-free readers).
//!
//! The writers below replay the production call order: revoke is
//! `clear()` then `advance_epoch()`, publish is `advance_epoch()` then
//! `commit()` (pinned by `mirror` rows), all under the registry lock (modelled
//! by the single writer thread) and, for the pair reader, one seqlock guard.

macro_rules! compat_service_publication_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::compat_service_publication::{
                PublicationSeq, PublicationWords, RawPublication,
            };
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            struct Slot {
                endpoint: AtomicU64,
                owner: AtomicU64,
                caps: AtomicU64,
                epoch: AtomicU64,
            }

            impl Slot {
                fn published(endpoint: u64, owner: u64, epoch: u64) -> Self {
                    Self {
                        endpoint: AtomicU64::new(endpoint),
                        owner: AtomicU64::new(owner),
                        caps: AtomicU64::new(1),
                        epoch: AtomicU64::new(epoch),
                    }
                }

                fn words(&self) -> PublicationWords<'_> {
                    PublicationWords {
                        endpoint: &self.endpoint,
                        owner: &self.owner,
                        caps: &self.caps,
                        epoch: &self.epoch,
                    }
                }
            }

            /// Production revoke order: endpoint/owner/caps cleared, epoch last.
            fn revoke(words: &PublicationWords<'_>) {
                words.clear();
                words.advance_epoch().unwrap();
            }

            /// Production publish order: epoch first, endpoint commit last.
            fn publish(words: &PublicationWords<'_>, owner: u64, endpoint: u64) {
                words.advance_epoch().unwrap();
                words.commit(1, owner, endpoint, || {});
            }

            #[test]
            fn service_slot_stable_read_never_pairs_fields_of_two_publications() {
                $run(|| {
                    // Publication 1 and 3 use the SAME endpoint handle with
                    // different owners, so only the epoch double-read can tell
                    // them apart.
                    let slot = Arc::new(Slot::published(10, 100, 1));
                    let writer = {
                        let slot = slot.clone();
                        thread::spawn(move || {
                            let words = slot.words();
                            revoke(&words);
                            publish(&words, 200, 10);
                        })
                    };
                    let reader = {
                        let slot = slot.clone();
                        thread::spawn(move || slot.words().read_stable(3))
                    };
                    let seen = reader.join().unwrap();
                    writer.join().unwrap();
                    if let Some(p) = seen {
                        let first = RawPublication { endpoint: 10, owner: 100, epoch: 1 };
                        let second = RawPublication { endpoint: 10, owner: 200, epoch: 3 };
                        assert!(p == first || p == second, "torn tuple {:?}", p);
                    }
                    // After both writers finished the reader sees only the last one.
                    let last = slot.words().read_stable(1).unwrap();
                    assert_eq!((last.endpoint, last.owner, last.epoch), (10, 200, 3));
                });
            }

            #[test]
            fn service_publication_seqlock_accepts_only_one_generation_of_both_slots() {
                $run(|| {
                    let seq = Arc::new(PublicationSeq::new());
                    let a = Arc::new(Slot::published(10, 100, 1));
                    let b = Arc::new(Slot::published(11, 101, 1));
                    let writer = {
                        let (seq, a, b) = (seq.clone(), a.clone(), b.clone());
                        thread::spawn(move || {
                            let guard = seq.begin();
                            let (wa, wb) = (a.words(), b.words());
                            revoke(&wa);
                            publish(&wa, 200, 20);
                            revoke(&wb);
                            publish(&wb, 201, 21);
                            drop(guard);
                        })
                    };
                    let reader = {
                        let (seq, a, b) = (seq.clone(), a.clone(), b.clone());
                        thread::spawn(move || {
                            let s1 = seq.read_begin()?;
                            let ra = a.words().load_raw();
                            let rb = b.words().load_raw();
                            seq.read_validate(s1).then_some((ra, rb))
                        })
                    };
                    let seen = reader.join().unwrap();
                    writer.join().unwrap();
                    if let Some((ra, rb)) = seen {
                        let old = (
                            RawPublication { endpoint: 10, owner: 100, epoch: 1 },
                            RawPublication { endpoint: 11, owner: 101, epoch: 1 },
                        );
                        let new = (
                            RawPublication { endpoint: 20, owner: 200, epoch: 3 },
                            RawPublication { endpoint: 21, owner: 201, epoch: 3 },
                        );
                        assert!((ra, rb) == old || (ra, rb) == new, "mixed generation {:?} {:?}", ra, rb);
                    }
                    assert_eq!(seq.read_begin(), Some(2));
                });
            }

            #[test]
            fn service_publication_seq_is_odd_exactly_while_a_guard_is_live() {
                $run(|| {
                    let seq = Arc::new(PublicationSeq::new());
                    let observer = {
                        let seq = seq.clone();
                        thread::spawn(move || {
                            let s1 = seq.read_begin();
                            let valid = s1.map(|s| seq.read_validate(s));
                            (s1, valid)
                        })
                    };
                    let before = seq.read_begin().unwrap();
                    {
                        let _guard = seq.begin();
                        assert_eq!(seq.read_begin(), None, "odd while the guard lives");
                        assert!(!seq.read_validate(before), "a sample from before the guard is stale");
                    }
                    let after = seq.read_begin().unwrap();
                    assert_eq!(after, before + 2, "one guard advances the sequence by two");
                    let (s1, valid) = observer.join().unwrap();
                    if let (Some(s1), Some(valid)) = (s1, valid) {
                        // A sample that validates must have seen no guard in between.
                        assert!(!valid || s1 == before || s1 == after);
                    }
                    let _ = Ordering::SeqCst;
                });
            }
        }
    };
}

compat_service_publication_tests!(loom_compat_service_publication, loom, loom_src, crate::ring3_concurrency::loom_run);
compat_service_publication_tests!(shuttle_compat_service_publication, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
