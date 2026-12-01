//! loom and shuttle tests of lane_lf agent e (see ../../ring-proofs.d/lf_e.tsv).
//!
//! One body per protocol, two schedulers (`lazy_concurrency!`): loom enumerates
//! the interleavings and weak-memory outcomes, shuttle samples deep random
//! schedules. The lazy-edge protocol is `lfe_lazy_protocol`, the production
//! core that `donation_ledger/lazy.rs` calls. The ledger, the receiver token and
//! the eager fallbacks are small models: the eager fallbacks stand for the
//! production `reserve_locked`, `bind_own_funding` and `release_reply` they replace.

macro_rules! lazy_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfe_lazy_protocol::{
                self as protocol, Dirty, Edge, IDLE, Sink, Token,
            };
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            /// Dirty words for slots below 4224: 66 L1 words, 2 L0 words, one root.
            /// Slot 5 lives under L0 word 0, slot 4160 under L0 word 1, so both
            /// root bits and both L0 words are exercised.
            struct Words {
                root: AtomicU64,
                l0: Vec<AtomicU64>,
                l1: Vec<AtomicU64>,
            }

            impl Words {
                fn new() -> Self {
                    Self {
                        root: AtomicU64::new(0),
                        l0: (0..2).map(|_| AtomicU64::new(0)).collect(),
                        l1: (0..66).map(|_| AtomicU64::new(0)).collect(),
                    }
                }

                fn dirty(&self) -> Dirty<'_> {
                    Dirty { root: &self.root, l0: &self.l0, l1: &self.l1 }
                }
            }

            fn edges(count: usize) -> &'static [Edge] {
                Box::leak((0..count).map(|_| Edge::new()).collect::<Vec<_>>().into_boxed_slice())
            }

            /// One ledger entry: `reply == 0` is a reservation, otherwise a bound edge.
            #[derive(Debug, PartialEq, Eq)]
            struct Entry {
                donor: u64,
                reply: u64,
                receiver: u64,
            }

            #[derive(Default)]
            struct Ledger {
                entries: Vec<Entry>,
            }

            impl Ledger {
                /// Eager `reserve_locked`: one reservation per donor.
                fn reserve(&mut self, donor: u64) -> bool {
                    if self.entries.iter().any(|entry| entry.donor == donor) {
                        return false;
                    }
                    self.entries.push(Entry { donor, reply: 0, receiver: 0 });
                    true
                }

                /// The bound entry a settle inserts: one entry per donor.
                fn bound(&mut self, donor: u64, reply: u64, receiver: u64) -> bool {
                    if self.entries.iter().any(|entry| entry.donor == donor) {
                        return false;
                    }
                    self.entries.push(Entry { donor, reply, receiver });
                    true
                }

                /// Eager `bind_own_funding`: converts the donor's reservation.
                fn bind_reserved(&mut self, donor: u64, reply: u64, receiver: u64) -> bool {
                    match self.entries.iter_mut().find(|e| e.donor == donor && e.reply == 0) {
                        Some(entry) => {
                            entry.reply = reply;
                            entry.receiver = receiver;
                            true
                        }
                        None => false,
                    }
                }

                /// Eager `release_reply`: removes the bound entry of `reply`.
                fn release_reply(&mut self, reply: u64) -> bool {
                    let before = self.entries.len();
                    self.entries.retain(|entry| entry.reply != reply);
                    self.entries.len() != before
                }
            }

            /// The production `LedgerSink` over the model ledger.
            struct Eager<'l>(&'l mut Ledger);

            impl Sink for Eager<'_> {
                fn reserve(&mut self, _slot: usize, id: u64) -> bool {
                    self.0.reserve(id)
                }

                fn bound(
                    &mut self,
                    _slot: usize,
                    donor_id: u64,
                    reply: u64,
                    _receiver_slot: usize,
                    receiver_id: u64,
                ) -> bool {
                    self.0.bound(donor_id, reply, receiver_id)
                }
            }

            /// One receiver's borrowed-context word: the reply it names, 0 when clear.
            struct Receiver {
                word: AtomicU64,
            }

            impl Token for Receiver {
                fn publish(&self, _receiver_slot: usize, _donor_slot: usize, reply: u64) {
                    self.word.store(reply, Ordering::Release);
                }

                fn withdraw(&self, _receiver_slot: usize, _donor_slot: usize, reply: u64) {
                    let _ = self.word.compare_exchange(reply, 0, Ordering::AcqRel, Ordering::Relaxed);
                }
            }

            /// The bitmap alone: a mark racing a drain is visited exactly once,
            /// either by that drain or by the next one. Slots 5 and 6 share one L1
            /// word, so a re-mark of 6 after a drain visited 5 must not revisit 5
            /// (a drain that left its L1 bit set would). Slot 4160 sits under the
            /// other L0 word, so the root bits and both L0 words are exercised.
            #[test]
            fn lazy_marked_slots_survive_a_concurrent_drain() {
                $run(|| {
                    let words = Arc::new(Words::new());
                    let writer = {
                        let words = words.clone();
                        thread::spawn(move || {
                            let dirty = words.dirty();
                            dirty.mark(5);
                            dirty.mark(6);
                            dirty.mark(4160);
                        })
                    };
                    let drainer = {
                        let words = words.clone();
                        thread::spawn(move || {
                            let mut seen = Vec::new();
                            words.dirty().drain(|slot| seen.push(slot));
                            seen
                        })
                    };
                    writer.join().unwrap();
                    let mut seen = drainer.join().unwrap();
                    words.dirty().drain(|slot| seen.push(slot));
                    seen.sort_unstable();
                    assert_eq!(seen, vec![5, 6, 4160], "every marked slot is visited exactly once");
                    assert!(words.dirty().is_clean());
                });
            }

            /// A reservation (call side, lock-free) racing a settle (ledger leaf):
            /// the final ledger holds exactly that reservation and the slot is idle.
            #[test]
            fn lazy_reservation_is_settled_or_survives_a_concurrent_settle() {
                $run(|| {
                    let words = Arc::new(Words::new());
                    let edges = edges(1);
                    let ledger = Arc::new(Mutex::new(Ledger::default()));
                    let reserver = {
                        let words = words.clone();
                        thread::spawn(move || protocol::reserve(&edges[0], 0, 7, &words.dirty()))
                    };
                    let settler = {
                        let (words, ledger) = (words.clone(), ledger.clone());
                        thread::spawn(move || {
                            let mut guard = ledger.lock().unwrap();
                            let model: &mut Ledger = &mut guard;
                            protocol::settle(&words.dirty(), |slot| edges.get(slot), &mut Eager(model));
                        })
                    };
                    assert!(reserver.join().unwrap(), "an idle slot reserves");
                    settler.join().unwrap();
                    let mut guard = ledger.lock().unwrap();
                    let model: &mut Ledger = &mut guard;
                    protocol::settle(&words.dirty(), |slot| edges.get(slot), &mut Eager(model));
                    assert_eq!(model.entries, vec![Entry { donor: 7, reply: 0, receiver: 0 }]);
                    assert_eq!(edges[0].state.load(Ordering::Acquire), IDLE);
                    assert!(words.dirty().is_clean());
                });
            }

            /// Reserve, then bind and release on a lane thread, racing a settle on
            /// another thread. Where a lock-free step loses to the settle it takes
            /// the locked fallback, which settles first and then uses the eager
            /// operation (as production does). The end state must be the eager end
            /// state: no entry, the receiver word clear, the slot idle, nothing dirty.
            #[test]
            fn lazy_bind_and_release_agree_with_a_concurrent_settle() {
                $run(|| {
                    let words = Arc::new(Words::new());
                    let edges = edges(1);
                    let ledger = Arc::new(Mutex::new(Ledger::default()));
                    let receiver = Arc::new(Receiver { word: AtomicU64::new(0) });
                    assert!(protocol::reserve(&edges[0], 0, 7, &words.dirty()));
                    let lane = {
                        let (words, ledger, receiver) = (words.clone(), ledger.clone(), receiver.clone());
                        thread::spawn(move || {
                            if protocol::bind(&edges[0], (0, 7), 9, (1, 8), || true, &*receiver).is_none() {
                                let mut guard = ledger.lock().unwrap();
                                let model: &mut Ledger = &mut guard;
                                protocol::settle(&words.dirty(), |slot| edges.get(slot), &mut Eager(model));
                                assert!(model.bind_reserved(7, 9, 8), "the settled reservation binds");
                                receiver.publish(1, 0, 9);
                            }
                            if !protocol::release(&edges[0], (0, 7), 9, &*receiver) {
                                let mut guard = ledger.lock().unwrap();
                                let model: &mut Ledger = &mut guard;
                                protocol::settle(&words.dirty(), |slot| edges.get(slot), &mut Eager(model));
                                assert!(model.release_reply(9), "the settled binding releases");
                                receiver.withdraw(1, 0, 9);
                            }
                        })
                    };
                    let settler = {
                        let (words, ledger) = (words.clone(), ledger.clone());
                        thread::spawn(move || {
                            let mut guard = ledger.lock().unwrap();
                            let model: &mut Ledger = &mut guard;
                            protocol::settle(&words.dirty(), |slot| edges.get(slot), &mut Eager(model));
                        })
                    };
                    lane.join().unwrap();
                    settler.join().unwrap();
                    let mut guard = ledger.lock().unwrap();
                    let model: &mut Ledger = &mut guard;
                    protocol::settle(&words.dirty(), |slot| edges.get(slot), &mut Eager(model));
                    assert!(model.entries.is_empty(), "the reply released the edge: {:?}", model.entries);
                    assert_eq!(receiver.word.load(Ordering::Acquire), 0, "the receiver word is withdrawn");
                    assert_eq!(edges[0].state.load(Ordering::Acquire), IDLE);
                    assert!(words.dirty().is_clean());
                });
            }
        }
    };
}

lazy_concurrency!(loom_lfe_lazy, lv, loom, crate::ring3_concurrency::loom_run);
lazy_concurrency!(shuttle_lfe_lazy, sv, shuttle, crate::ring3_concurrency::shuttle_run);

/// Execution units (`current_identity/execution/units.rs`): the per-task count
/// and the per-CPU bank cells. Shuttle is sound here: the `fetch_update` closures
/// perform no other atomic operation.
macro_rules! exec_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfe_exec_units as units;
            use $tool::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            /// Two holders each release one unit of a count of two. Exactly one of
            /// them is the last release, whatever the order, and only it may request
            /// the reap.
            #[test]
            fn exec_last_release_is_the_only_reap_signal() {
                $run(|| {
                    let count = Arc::new(AtomicU32::new(2));
                    let reaps = Arc::new(AtomicUsize::new(0));
                    let holders: Vec<_> = (0..2)
                        .map(|_| {
                            let (count, reaps) = (count.clone(), reaps.clone());
                            thread::spawn(move || {
                                if units::release(&count) == 1 {
                                    reaps.fetch_add(1, Ordering::SeqCst);
                                }
                            })
                        })
                        .collect();
                    for holder in holders {
                        holder.join().unwrap();
                    }
                    assert_eq!(reaps.load(Ordering::SeqCst), 1, "exactly one release is the last");
                    assert_eq!(count.load(Ordering::SeqCst), 0);
                });
            }

            /// The owner moves its unit from the current bank cell, through the
            /// outgoing cell, and releases it only once it is out of both cells, while
            /// another holder releases its own unit. A release that reports the last
            /// unit must find both cells empty: the reap never runs under a bank.
            #[test]
            fn exec_bank_unit_holds_the_count_until_it_leaves_the_bank() {
                $run(|| {
                    let count = Arc::new(AtomicU32::new(2));
                    let current = Arc::new(AtomicUsize::new(units::encode(0)));
                    let outgoing = Arc::new(AtomicUsize::new(0));
                    let reaps = Arc::new(AtomicUsize::new(0));
                    let owner = {
                        let (count, current, outgoing, reaps) =
                            (count.clone(), current.clone(), outgoing.clone(), reaps.clone());
                        thread::spawn(move || {
                            let encoded = units::bank_take(&current);
                            assert_ne!(encoded, 0, "the current bank held the unit");
                            assert_eq!(units::bank_put(&outgoing, encoded), 0);
                            assert_ne!(units::bank_take(&outgoing), 0, "the outgoing bank held the unit");
                            if units::release(&count) == 1 {
                                reaps.fetch_add(1, Ordering::SeqCst);
                            }
                        })
                    };
                    let other = {
                        let (count, current, outgoing, reaps) =
                            (count.clone(), current.clone(), outgoing.clone(), reaps.clone());
                        thread::spawn(move || {
                            if units::release(&count) == 1 {
                                assert_eq!(current.load(Ordering::Acquire), 0, "reap under a current bank");
                                assert_eq!(outgoing.load(Ordering::Acquire), 0, "reap under an outgoing bank");
                                reaps.fetch_add(1, Ordering::SeqCst);
                            }
                        })
                    };
                    owner.join().unwrap();
                    other.join().unwrap();
                    assert_eq!(reaps.load(Ordering::SeqCst), 1, "exactly one reap, by the last unit");
                    assert_eq!(count.load(Ordering::SeqCst), 0);
                });
            }
        }
    };
}

exec_concurrency!(loom_lfe_exec, lv, loom, crate::ring3_concurrency::loom_run);
exec_concurrency!(shuttle_lfe_exec, sv, shuttle, crate::ring3_concurrency::shuttle_run);

/// Frame reader count (`stack_resources/frame_count.rs`) against the resource
/// leaf: loom only, because the byte accesses are tracked by loom's `UnsafeCell`.
/// The leaf is a loom `Mutex` around the registration and claim decisions; the
/// reader's byte read is outside it, ordered only by the count's Release/Acquire.
#[cfg(test)]
mod loom_lfe_frame {
    use crate::lane_lf::lv::lfe_frame_count as frame;
    use loom::cell::UnsafeCell;
    use loom::sync::atomic::{AtomicU32, Ordering};
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    struct Resource {
        readers: AtomicU32,
        /// The leaf: whether a claim has taken the frame to run.
        running: Mutex<bool>,
        bytes: UnsafeCell<u64>,
    }

    /// A reader registers under the leaf, reads the frame bytes and unregisters.
    /// A claim takes the frame only under the leaf with no reader registered, then
    /// writes the bytes. The claim's write must never race a reader's read.
    #[test]
    fn frame_reader_bytes_are_never_written_by_a_claim() {
        crate::ring3_concurrency::loom_run(|| {
            let resource = Arc::new(Resource {
                readers: AtomicU32::new(0),
                running: Mutex::new(false),
                bytes: UnsafeCell::new(0),
            });
            let reader = {
                let resource = resource.clone();
                thread::spawn(move || {
                    let registered = {
                        let running = resource.running.lock().unwrap();
                        !*running && frame::register(&resource.readers)
                    };
                    if registered {
                        let seen = resource.bytes.with(|pointer| unsafe { *pointer });
                        assert_eq!(seen, 0, "a reader observed the claim's write");
                        frame::unregister(&resource.readers);
                    }
                })
            };
            let claim = {
                let resource = resource.clone();
                thread::spawn(move || {
                    let claimed = {
                        let mut running = resource.running.lock().unwrap();
                        if !*running && frame::quiet(&resource.readers, 0) {
                            *running = true;
                            true
                        } else {
                            false
                        }
                    };
                    if claimed {
                        resource.bytes.with_mut(|pointer| unsafe { *pointer = 1 });
                    }
                })
            };
            reader.join().unwrap();
            claim.join().unwrap();
            assert_eq!(resource.readers.load(Ordering::Acquire), 0, "every reader unregistered");
        });
    }
}

/// Cohort batch and member words (`current_identity/cohort_word.rs`).
macro_rules! cohort_concurrency {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfe_cohort_word as cohort;
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;

            /// Two cohorts race to begin on one root: exactly one pends, and the
            /// batch word names that winner's epoch.
            #[test]
            fn cohort_concurrent_begins_never_both_pend() {
                $run(|| {
                    let batch = Arc::new(AtomicU64::new(0));
                    let racers: Vec<_> = (0..2)
                        .map(|_| {
                            let batch = batch.clone();
                            thread::spawn(move || cohort::begin(&batch))
                        })
                        .collect();
                    let outcomes: Vec<Option<u64>> = racers.into_iter().map(|racer| racer.join().unwrap()).collect();
                    let winners: Vec<u64> = outcomes.iter().flatten().copied().collect();
                    assert_eq!(winners.len(), 1, "exactly one cohort pends: {outcomes:?}");
                    assert_eq!(batch.load(Ordering::SeqCst), cohort::phase(winners[0], cohort::PENDING));
                });
            }

            /// The owner publishes, unseals its member under the writer leaf and then
            /// makes the single release. A reader that observes the release (through
            /// the stage word) must refuse the stale cookie, and the stale cookie is
            /// refused once the owner is done.
            #[test]
            fn cohort_released_epoch_is_never_admitted() {
                $run(|| {
                    let batch: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
                    let epoch = cohort::begin(batch).expect("the first cohort begins");
                    let cookie = cohort::cookie(epoch, 0);
                    let member = Arc::new(AtomicU64::new(0));
                    let leaf = Arc::new(Mutex::new(()));
                    {
                        let _leaf = leaf.lock().unwrap();
                        cohort::seal(&member, cookie);
                    }
                    let stage = Arc::new(AtomicU64::new(0));
                    let owner = {
                        let (member, leaf, stage) = (member.clone(), leaf.clone(), stage.clone());
                        thread::spawn(move || {
                            cohort::publish(batch, epoch);
                            {
                                let _leaf = leaf.lock().unwrap();
                                cohort::unseal(&member, cookie);
                            }
                            cohort::release(batch, epoch);
                            stage.store(2, Ordering::SeqCst);
                        })
                    };
                    let reader = {
                        let stage = stage.clone();
                        thread::spawn(move || {
                            let released = stage.load(Ordering::SeqCst) == 2;
                            let admitted = cohort::admissible(cookie, |root| (root == 0).then_some(batch));
                            assert!(!(released && admitted), "a released cohort's stale cookie was admitted");
                        })
                    };
                    owner.join().unwrap();
                    reader.join().unwrap();
                    assert!(!cohort::admissible(cookie, |root| (root == 0).then_some(batch)));
                });
            }
        }
    };
}

cohort_concurrency!(loom_lfe_cohort, lv, loom, crate::ring3_concurrency::loom_run);
cohort_concurrency!(shuttle_lfe_cohort, sv, shuttle, crate::ring3_concurrency::shuttle_run);
