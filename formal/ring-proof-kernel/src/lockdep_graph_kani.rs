//! Kani harnesses over the verbatim lockdep dependency graph
//! (`kernel/nucleus-core/src/util/lockdep/dependency_graph.rs`): the bitset
//! reachability search and the sequential contract of `admit_edge`. Kani
//! models atomics sequentially; the cross-CPU insert-then-search ordering is
//! the Loom/Shuttle/herd7 witness.

use crate::lane_lockdep_graph::kv::lockdep_graph::{
    AtomicClassBits, ClassBits, EdgeRejection, IrqUsageViolation, admit_edge, graph_reaches,
    irq_dependency_conflicts_in, record_irq_usage_in,
};
use core::sync::atomic::Ordering;

const NODES: usize = 4;

fn bits_from_mask(mask: u64) -> ClassBits {
    let mut b = ClassBits::EMPTY;
    for i in 0..NODES {
        if mask & (1_u64 << i) != 0 {
            b.insert(i);
        }
    }
    b
}

fn atomic_from_mask(mask: u64) -> AtomicClassBits {
    let b = AtomicClassBits::new();
    for i in 0..NODES {
        if mask & (1_u64 << i) != 0 {
            b.insert(i, Ordering::Relaxed);
        }
    }
    b
}

fn mask_of_atomic(b: &AtomicClassBits) -> u64 {
    let mut m = 0_u64;
    for i in 0..NODES {
        if b.contains(i, Ordering::Relaxed) {
            m |= 1_u64 << i;
        }
    }
    m
}

fn any_edges() -> [u64; NODES] {
    let mut edges = [0_u64; NODES];
    for edge in &mut edges {
        *edge = kani::any::<u64>() & ((1 << NODES) - 1);
    }
    edges
}

/// `graph_reaches` is reflexive, complete for direct edges, and for
/// `start != target` holds exactly when some successor of `start` reaches
/// `target` (the visited-set pruning never loses a path).
#[kani::proof]
#[kani::unwind(12)]
fn graph_reaches_is_reflexive_edge_complete_and_stepwise() {
    let edges = any_edges();
    let start: usize = kani::any();
    let target: usize = kani::any();
    kani::assume(start < NODES && target < NODES);
    let reach = |s: usize, t: usize| graph_reaches(s, t, |n| bits_from_mask(edges[n]));
    assert!(reach(start, start));
    if edges[start] & (1 << target) != 0 {
        assert!(reach(start, target));
    }
    if start != target {
        let mut via = false;
        for mid in 0..NODES {
            if edges[start] & (1 << mid) != 0 && reach(mid, target) {
                via = true;
            }
        }
        kani::cover!(via && edges[start] & (1 << target) == 0);
        assert!(reach(start, target) == via);
    }
}

/// From any dependency graph and validated cache whose validated edges are
/// present, `admit_edge` reports `Cycle` exactly when the inserted edge closes
/// a path back to `held`, caches only accepted edges, and the validated fast
/// path leaves the graph untouched.
#[kani::proof]
#[kani::unwind(12)]
fn admit_edge_reports_cycle_exactly_and_caches_only_accepted_edges() {
    let start = any_edges();
    let deps: [AtomicClassBits; NODES] = core::array::from_fn(|i| atomic_from_mask(start[i]));
    let validated_start = any_edges();
    let validated: [AtomicClassBits; NODES] = core::array::from_fn(|i| {
        // Invariant of the production cache: validated implies in the graph.
        atomic_from_mask(validated_start[i] & start[i])
    });
    let held: usize = kani::any();
    let class: usize = kani::any();
    kani::assume(held < NODES && class < NODES);
    let was_validated = validated_start[held] & start[held] & (1 << class) != 0;
    let conflict: bool = kani::any();
    let result = admit_edge(&deps, &validated, held, class, || conflict);
    let after: [u64; NODES] = core::array::from_fn(|i| mask_of_atomic(&deps[i]));
    let cached = validated[held].contains(class, Ordering::Relaxed);
    if was_validated {
        assert!(result == Ok(false));
        for i in 0..NODES {
            assert!(after[i] == start[i]);
        }
    } else {
        assert!(after[held] == start[held] | (1 << class));
        let mut closed = [0_u64; NODES];
        closed.copy_from_slice(&after);
        let cycle = graph_reaches(class, held, |n| bits_from_mask(closed[n]));
        if conflict {
            assert!(result == Err(EdgeRejection::IrqConflict));
            assert!(!cached);
        } else if cycle {
            kani::cover!(held != class);
            assert!(result == Err(EdgeRejection::Cycle));
            assert!(!cached);
        } else {
            kani::cover!(true);
            assert!(result == Ok(true));
            assert!(cached);
        }
    }
}

/// Independent reflexive-transitive closure (Warshall) used as the oracle.
fn closure(edges: &[u64; NODES]) -> [[bool; NODES]; NODES] {
    let mut r = [[false; NODES]; NODES];
    for i in 0..NODES {
        r[i][i] = true;
        for j in 0..NODES {
            if edges[i] & (1 << j) != 0 {
                r[i][j] = true;
            }
        }
    }
    for k in 0..NODES {
        for i in 0..NODES {
            for j in 0..NODES {
                if r[i][k] && r[k][j] {
                    r[i][j] = true;
                }
            }
        }
    }
    r
}

fn words(
    safe: u64,
    unsafe_: u64,
    edges: &[u64; NODES],
) -> (AtomicClassBits, AtomicClassBits, [AtomicClassBits; NODES]) {
    (
        atomic_from_mask(safe),
        atomic_from_mask(unsafe_),
        core::array::from_fn(|i| atomic_from_mask(edges[i])),
    )
}

/// `irq_dependency_conflicts_in(held, acquired)` holds exactly when some IRQ-safe
/// class reaches `held` (reflexively) and `acquired` reaches (reflexively) some
/// IRQ-unsafe class, checked against an independent Warshall closure.
#[kani::proof]
#[kani::unwind(6)]
fn irq_dependency_conflict_matches_closure_oracle() {
    let edges = any_edges();
    let safe = kani::any::<u64>() & ((1 << NODES) - 1);
    let unsafe_ = kani::any::<u64>() & ((1 << NODES) - 1);
    let held: usize = kani::any();
    let acquired: usize = kani::any();
    kani::assume(held < NODES && acquired < NODES);
    let (sw, uw, deps) = words(safe, unsafe_, &edges);
    let got = irq_dependency_conflicts_in(&sw, &uw, &deps, held, acquired);
    let r = closure(&edges);
    let mut from_safe = false;
    let mut to_unsafe = false;
    for n in 0..NODES {
        if safe & (1 << n) != 0 && r[n][held] {
            from_safe = true;
        }
        if unsafe_ & (1 << n) != 0 && r[acquired][n] {
            to_unsafe = true;
        }
    }
    kani::cover!(from_safe && to_unsafe && safe & (1 << held) == 0 && unsafe_ & (1 << acquired) == 0);
    assert!(got == (from_safe && to_unsafe));
}

/// `record_irq_usage_in` from any consistent starting state (disjoint safe /
/// unsafe sets): every branch reports exactly the violation of its rule, the
/// classification words only grow, a new classification is published only on
/// its own side, and the sets stay disjoint on `Ok`.
#[kani::proof]
#[kani::unwind(6)]
fn record_irq_usage_branches_match_spec() {
    let edges = any_edges();
    let safe = kani::any::<u64>() & ((1 << NODES) - 1);
    let unsafe_ = kani::any::<u64>() & ((1 << NODES) - 1) & !safe;
    let class: usize = kani::any();
    kani::assume(class < NODES);
    let in_irq: bool = kani::any();
    let irq_enabled: bool = kani::any();
    let (sw, uw, deps) = words(safe, unsafe_, &edges);
    let bit = 1_u64 << class;
    let res = record_irq_usage_in(&sw, &uw, &deps, class, in_irq, irq_enabled);
    let (s2, u2) = (mask_of_atomic(&sw), mask_of_atomic(&uw));
    assert!(s2 & safe == safe && u2 & unsafe_ == unsafe_);
    let r = closure(&edges);
    if in_irq {
        if unsafe_ & bit != 0 {
            assert!(res == Err(IrqUsageViolation::UnsafeInInterrupt));
            assert!(s2 == safe && u2 == unsafe_);
        } else if safe & bit != 0 {
            assert!(res == Ok(()) && s2 == safe && u2 == unsafe_);
        } else {
            let mut reaches = false;
            for n in 0..NODES {
                if unsafe_ & (1 << n) != 0 && r[class][n] {
                    reaches = true;
                }
            }
            kani::cover!(reaches);
            assert!(s2 == safe | bit && u2 == unsafe_);
            if reaches {
                assert!(res == Err(IrqUsageViolation::SafeReachesUnsafe));
            } else {
                kani::cover!(true);
                assert!(res == Ok(()));
            }
        }
    } else if irq_enabled {
        if safe & bit != 0 {
            assert!(res == Err(IrqUsageViolation::SafeWithInterruptsEnabled));
            assert!(s2 == safe && u2 == unsafe_);
        } else if unsafe_ & bit != 0 {
            assert!(res == Ok(()) && s2 == safe && u2 == unsafe_);
        } else {
            let mut reachable = false;
            for n in 0..NODES {
                if safe & (1 << n) != 0 && r[n][class] {
                    reachable = true;
                }
            }
            kani::cover!(reachable);
            assert!(s2 == safe && u2 == unsafe_ | bit);
            if reachable {
                assert!(res == Err(IrqUsageViolation::UnsafeReachableFromSafe));
            } else {
                kani::cover!(true);
                assert!(res == Ok(()));
            }
        }
    } else {
        // Interrupts disabled in process context is not classified.
        assert!(res == Ok(()) && s2 == safe && u2 == unsafe_);
    }
    if res == Ok(()) {
        assert!(s2 & u2 == 0);
    }
}
