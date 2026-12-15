//! Loom and Shuttle proofs for the lockdep dependency-edge admission protocol
//! (`kernel/nucleus-core/src/util/lockdep/dependency_graph.rs`).

macro_rules! lockdep_graph_tests {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_lockdep_graph::$variant::lockdep_graph::{
                EdgeRejection, admit_edge, edge_already_validated, publish_irq_usage,
            };
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            struct Graph {
                dependencies: [AtomicU64; 4],
                validated: [AtomicU64; 4],
            }

            impl Graph {
                fn new() -> Arc<Self> {
                    Arc::new(Self {
                        dependencies: core::array::from_fn(|_| AtomicU64::new(0)),
                        validated: core::array::from_fn(|_| AtomicU64::new(0)),
                    })
                }
                fn admit(&self, held: usize, class: usize) -> Result<bool, EdgeRejection> {
                    admit_edge(&self.dependencies, &self.validated, held, class, || false)
                }
            }

            fn spawn_edge(
                graph: &Arc<Graph>,
                held: usize,
                class: usize,
            ) -> thread::JoinHandle<Result<bool, EdgeRejection>> {
                let graph = graph.clone();
                thread::spawn(move || graph.admit(held, class))
            }

            #[test]
            fn lockdep_acyclic_edges_are_never_rejected() {
                $run(|| {
                    let graph = Graph::new();
                    let a = spawn_edge(&graph, 0, 1);
                    let b = spawn_edge(&graph, 1, 2);
                    let c = spawn_edge(&graph, 0, 2);
                    for r in [a.join().unwrap(), b.join().unwrap(), c.join().unwrap()] {
                        assert_eq!(r, Ok(true));
                    }
                    // A repeat takes the validated fast path and changes nothing.
                    assert_eq!(graph.admit(0, 1), Ok(false));
                });
            }

            #[test]
            fn lockdep_validated_edge_implies_published_dependency() {
                $run(|| {
                    let graph = Graph::new();
                    let writer = spawn_edge(&graph, 2, 3);
                    let reader = {
                        let graph = graph.clone();
                        thread::spawn(move || {
                            if edge_already_validated(&graph.validated, 2, 3) {
                                assert_ne!(
                                    graph.dependencies[2].load(Ordering::Relaxed) & (1 << 3),
                                    0,
                                    "validated edge not yet in the dependency graph"
                                );
                            }
                        })
                    };
                    assert_eq!(writer.join().unwrap(), Ok(true));
                    reader.join().unwrap();
                });
            }

        }
    };
}


/// Store-buffering protocols whose guarantee is SeqCst: loom 0.7 treats SeqCst
/// as acquire/release and would report the correct code, so these run under
/// shuttle only; the `lockdep-edge-insert-search` RC11 pair checks the ordering.
macro_rules! lockdep_graph_sc_tests {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use crate::lane_lockdep_graph::$variant::lockdep_graph::{
                EdgeRejection, admit_edge, irq_dependency_conflicts_in, publish_irq_usage,
                record_irq_usage_in,
            };
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            struct Graph {
                dependencies: [AtomicU64; 4],
                validated: [AtomicU64; 4],
            }

            impl Graph {
                fn new() -> Arc<Self> {
                    Arc::new(Self {
                        dependencies: core::array::from_fn(|_| AtomicU64::new(0)),
                        validated: core::array::from_fn(|_| AtomicU64::new(0)),
                    })
                }
                fn admit(&self, held: usize, class: usize) -> Result<bool, EdgeRejection> {
                    admit_edge(&self.dependencies, &self.validated, held, class, || false)
                }
            }

            fn spawn_edge(
                graph: &Arc<Graph>,
                held: usize,
                class: usize,
            ) -> thread::JoinHandle<Result<bool, EdgeRejection>> {
                let graph = graph.clone();
                thread::spawn(move || graph.admit(held, class))
            }

            #[test]
            fn lockdep_opposite_edges_cannot_both_be_admitted() {
                $run(|| {
                    let graph = Graph::new();
                    let a = spawn_edge(&graph, 0, 1);
                    let b = spawn_edge(&graph, 1, 0);
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert!(
                        a == Err(EdgeRejection::Cycle) || b == Err(EdgeRejection::Cycle),
                        "both opposite edges were admitted: {a:?} {b:?}"
                    );
                });
            }

            #[test]
            fn lockdep_three_edge_cycle_is_always_rejected() {
                $run(|| {
                    let graph = Graph::new();
                    let a = spawn_edge(&graph, 0, 1);
                    let b = spawn_edge(&graph, 1, 2);
                    let c = spawn_edge(&graph, 2, 0);
                    let results = [a.join().unwrap(), b.join().unwrap(), c.join().unwrap()];
                    assert!(
                        results.iter().any(|r| *r == Err(EdgeRejection::Cycle)),
                        "a 3-cycle was admitted: {results:?}"
                    );
                });
            }

            struct IrqWorld {
                safe: AtomicU64,
                unsafe_: AtomicU64,
                dependencies: [AtomicU64; 4],
                validated: [AtomicU64; 4],
            }

            impl IrqWorld {
                fn new(safe: u64, unsafe_: u64, edges: &[(usize, usize)]) -> Arc<Self> {
                    let world = Self {
                        safe: AtomicU64::new(safe),
                        unsafe_: AtomicU64::new(unsafe_),
                        dependencies: core::array::from_fn(|_| AtomicU64::new(0)),
                        validated: core::array::from_fn(|_| AtomicU64::new(0)),
                    };
                    for &(from, to) in edges {
                        world.dependencies[from].fetch_or(1 << to, Ordering::SeqCst);
                        world.validated[from].fetch_or(1 << to, Ordering::SeqCst);
                    }
                    Arc::new(world)
                }
                fn record(&self, class: usize, in_irq: bool, irq_enabled: bool) -> bool {
                    record_irq_usage_in(
                        &self.safe,
                        &self.unsafe_,
                        &self.dependencies,
                        class,
                        in_irq,
                        irq_enabled,
                    )
                    .is_ok()
                }
                fn admit(&self, held: usize, class: usize) -> Result<bool, EdgeRejection> {
                    admit_edge(&self.dependencies, &self.validated, held, class, || {
                        irq_dependency_conflicts_in(
                            &self.safe,
                            &self.unsafe_,
                            &self.dependencies,
                            held,
                            class,
                        )
                    })
                }
            }

            /// The same class acquired in an interrupt on one CPU and with
            /// interrupts enabled on another: at least one is refused.
            #[test]
            fn lockdep_irq_and_process_acquisition_of_one_class_conflict() {
                $run(|| {
                    let world = IrqWorld::new(0, 0, &[]);
                    let irq = { let w = world.clone(); thread::spawn(move || w.record(2, true, false)) };
                    let task = { let w = world.clone(); thread::spawn(move || w.record(2, false, true)) };
                    let (irq, task) = (irq.join().unwrap(), task.join().unwrap());
                    assert!(!(irq && task), "class admitted as IRQ-safe and IRQ-unsafe");
                });
            }

            /// Existing path S -> X -> U; S is first used in an interrupt while U
            /// is first used with interrupts enabled, concurrently. The path
            /// is transitive (two hops), so the later publisher must follow it.
            #[test]
            fn lockdep_new_classifications_find_transitive_path() {
                $run(|| {
                    let world = IrqWorld::new(0, 0, &[(0, 1), (1, 2)]);
                    let irq = { let w = world.clone(); thread::spawn(move || w.record(0, true, false)) };
                    let task = { let w = world.clone(); thread::spawn(move || w.record(2, false, true)) };
                    let (irq, task) = (irq.join().unwrap(), task.join().unwrap());
                    assert!(!(irq && task), "IRQ-safe class reaches IRQ-unsafe class unreported");
                });
            }

            /// S is IRQ-safe and U is IRQ-unsafe already; edges S -> X and X -> U
            /// are admitted concurrently on two CPUs. Whichever order they
            /// land in, one of them reports the IRQ conflict.
            #[test]
            fn lockdep_new_edges_find_transitive_irq_conflict() {
                $run(|| {
                    let world = IrqWorld::new(1 << 0, 1 << 2, &[]);
                    let a = { let w = world.clone(); thread::spawn(move || w.admit(0, 1)) };
                    let b = { let w = world.clone(); thread::spawn(move || w.admit(1, 2)) };
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert!(
                        a == Err(EdgeRejection::IrqConflict) || b == Err(EdgeRejection::IrqConflict),
                        "IRQ-safe -> IRQ-unsafe path admitted: {a:?} {b:?}"
                    );
                });
            }

            /// Edge X -> U is admitted while U is concurrently classified
            /// IRQ-unsafe and S (with the existing edge S -> X) concurrently
            /// IRQ-safe: three protocol steps, one of them must object.
            #[test]
            fn lockdep_edge_and_both_classifications_race() {
                $run(|| {
                    let world = IrqWorld::new(0, 0, &[(0, 1)]);
                    let safe = { let w = world.clone(); thread::spawn(move || w.record(0, true, false)) };
                    let unsafe_ = { let w = world.clone(); thread::spawn(move || w.record(2, false, true)) };
                    let edge = { let w = world.clone(); thread::spawn(move || w.admit(1, 2)) };
                    let safe = safe.join().unwrap();
                    let unsafe_ = unsafe_.join().unwrap();
                    let edge = edge.join().unwrap();
                    assert!(
                        !safe || !unsafe_ || edge == Err(EdgeRejection::IrqConflict),
                        "S safe, U unsafe, S->X->U all admitted"
                    );
                });
            }

            #[test]
            fn lockdep_irq_classification_publishers_cannot_both_succeed() {
                $run(|| {
                    let safe = Arc::new(AtomicU64::new(0));
                    let unsafe_ = Arc::new(AtomicU64::new(0));
                    let side = |own: Arc<AtomicU64>, opposite: Arc<AtomicU64>| {
                        thread::spawn(move || publish_irq_usage(&own, &opposite, 1 << 51).is_ok())
                    };
                    let a = side(safe.clone(), unsafe_.clone());
                    let b = side(unsafe_.clone(), safe.clone());
                    let (a, b) = (a.join().unwrap(), b.join().unwrap());
                    assert!(!(a && b), "class admitted as both IRQ-safe and IRQ-unsafe");
                });
            }
        }
    };
}


lockdep_graph_tests!(loom_lockdep_graph, loom, lv, crate::ring3_concurrency::loom_run);
lockdep_graph_tests!(shuttle_lockdep_graph, shuttle, sv, crate::ring3_concurrency::shuttle_run);
lockdep_graph_sc_tests!(shuttle_lockdep_graph_sc, shuttle, sv, crate::ring3_concurrency::shuttle_run);
