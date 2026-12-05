//! Two donors sharing one dirty bitmap; the leaf and sink are modeled, while
//! reservation, bitmap traversal, settlement and payload loads are production.
macro_rules! sched_policy {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfe_lazy_protocol::{self as protocol, Dirty, Edge, Sink, IDLE};
            use $tool::sync::{Arc, Mutex};
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::thread;

            struct Shared {
                root: AtomicU64,
                l0: [AtomicU64; 1],
                l1: [AtomicU64; 1],
                edges: [Edge; 2],
                ledger: Mutex<Vec<(usize, u64)>>,
            }
            impl Shared {
                fn dirty(&self) -> Dirty<'_> {
                    Dirty { root: &self.root, l0: &self.l0, l1: &self.l1 }
                }
                fn settle(&self) {
                    struct Entries<'a>(&'a mut Vec<(usize, u64)>);
                    impl Sink for Entries<'_> {
                        fn reserve(&mut self, slot: usize, id: u64) -> bool {
                            assert!(!self.0.iter().any(|entry| entry.0 == slot));
                            self.0.push((slot, id));
                            true
                        }
                        fn bound(&mut self, _: usize, _: u64, _: u64, _: usize, _: u64) -> bool {
                            panic!("this witness does not bind")
                        }
                    }
                    let mut ledger = self.ledger.lock().unwrap();
                    protocol::settle(&self.dirty(), |slot| self.edges.get(slot), &mut Entries(&mut ledger));
                }
            }

            #[test]
            fn two_donors_shared_dirty_word_survive_settle() {
                $run(|| {
                    let shared = Arc::new(Shared {
                        root: AtomicU64::new(0),
                        l0: [AtomicU64::new(0)],
                        l1: [AtomicU64::new(0)],
                        edges: [Edge::new(), Edge::new()],
                        ledger: Mutex::new(Vec::new()),
                    });
                    let writer = {
                        let shared = shared.clone();
                        thread::spawn(move || {
                            assert!(protocol::reserve(&shared.edges[0], 0, 11, &shared.dirty()));
                            assert!(protocol::reserve(&shared.edges[1], 1, 22, &shared.dirty()));
                        })
                    };
                    let settler = {
                        let shared = shared.clone();
                        thread::spawn(move || shared.settle())
                    };
                    writer.join().unwrap();
                    settler.join().unwrap();
                    shared.settle();
                    let mut entries = shared.ledger.lock().unwrap();
                    entries.sort_unstable();
                    assert_eq!(&*entries, &[(0, 11), (1, 22)]);
                    assert!(shared.dirty().is_clean());
                    for edge in &shared.edges {
                        assert_eq!(edge.state.load(Ordering::Acquire), IDLE);
                    }
                });
            }
        }
    };
}
sched_policy!(loom_sched_policy, lv, loom, crate::ring3_concurrency::loom_run);
sched_policy!(shuttle_sched_policy, sv, shuttle, crate::ring3_concurrency::shuttle_run);
