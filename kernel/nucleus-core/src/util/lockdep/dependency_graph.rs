//! Lock-class dependency graph and interrupt-context classification.
//!
//! - **Owner:** this module owns the global lock-class edge set, the IRQ-safe
//!   and IRQ-unsafe classifications, and every reachability query over them.
//! - **Boundary:** callers supply validated dense class indexes only; no raw
//!   lock, task, or CPU identity crosses this boundary.
//! - **Lifecycle:** edges and classifications are monotonic for the boot. An
//!   edge is admitted exactly once, after its cycle and conflict checks pass,
//!   and is never retracted.
//! - **Concurrency:** validation is a property of the edge set, not of each
//!   acquisition. Steady-state acquisitions take an acquire load of the
//!   validated-edge cache; only a genuinely new edge or classification pays the
//!   globally ordered publication and reachability search. Re-running that
//!   search per acquisition made this shared matrix the dominant cost of every
//!   nested-lock critical section and scaled it with CPU count.
//! - **Failure:** a cycle, a recursive class, or an IRQ-safety conflict is an
//!   immediate invariant panic; there is no degraded or best-effort mode.
//! - **Forbidden:** no edge retraction, no unvalidated fast path, and no
//!   publication of an edge whose checks have not passed.
//! - **Evidence:** `scheduler-cpu-ownership` and the lockdep unit witnesses.

#[cfg(rustos_boot_image)]
use super::{MAX_LOCK_CLASSES, irq_context_depth_on};
#[cfg(rustos_boot_image)]
use core::panic::Location;
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(rustos_boot_image)]
pub(super) static DEPENDENCIES: [AtomicU64; MAX_LOCK_CLASSES] =
    [const { AtomicU64::new(0) }; MAX_LOCK_CLASSES];
// Dependency edges whose cycle and IRQ-conflict checks have already passed.
//
// Lock-order validation is a safety property of the *edge set*, not of each
// acquisition. Republishing an already-known edge with a globally ordered
// read-modify-write and re-running the reachability search on every
// acquisition made this shared class matrix the dominant cost of every
// critical section that takes a nested lock, and that cost grows with CPU
// count because each publication invalidates the matrix on every other CPU.
// The serialized dispatch path takes several nested locks per turn, so it paid
// that cost on every scheduling decision on every CPU.
//
// This mirrors Linux's lockdep, which records each (held, acquired) pair once
// and afterwards performs a lookup: a cycle can only be created by an edge
// that is itself new, and every new edge is still searched before it is
// admitted. An edge is published here only after its checks pass.
#[cfg(rustos_boot_image)]
pub(super) static VALIDATED_RAW_EDGES: [AtomicU64; MAX_LOCK_CLASSES] =
    [const { AtomicU64::new(0) }; MAX_LOCK_CLASSES];
#[cfg(rustos_boot_image)]
pub(super) static VALIDATED_TASK_EDGES: [AtomicU64; MAX_LOCK_CLASSES] =
    [const { AtomicU64::new(0) }; MAX_LOCK_CLASSES];

/// Reports whether this exact dependency edge has already been admitted.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn edge_already_validated(
    validated: &[AtomicU64],
    held_index: usize,
    class_index: usize,
) -> bool {
    // ORDERING: Acquire observes the complete validation performed by whichever
    // CPU first admitted this edge before its publication below.
    validated[held_index].load(Ordering::Acquire) & (1_u64 << class_index) != 0
}

/// Admits this exact dependency edge after its checks have passed.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn publish_validated_edge(
    validated: &[AtomicU64],
    held_index: usize,
    class_index: usize,
) {
    // ORDERING: Release publishes the edge only after the cycle and IRQ
    // conflict assertions above have accepted it.
    validated[held_index].fetch_or(1_u64 << class_index, Ordering::Release);
}

/// Why a new dependency edge was refused.
#[cfg(any(rustos_boot_image, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EdgeRejection {
    IrqConflict,
    Cycle,
}

/// Admits the dependency `held_index -> class_index` into `dependencies`.
///
/// Returns `Ok(false)` for an already validated edge and `Ok(true)` for a new
/// one that passed its IRQ-conflict and cycle checks. The edge is inserted
/// into `dependencies` BEFORE either check (a store-buffering pattern with the
/// reverse edge on another CPU): in the single SeqCst order, of two edges that
/// close a cycle the later insertion must observe the earlier one, so at least
/// one admitter reports `Cycle`. Callers panic on `Err`; a rejected edge stays
/// in `dependencies` and is never validated.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn admit_edge(
    dependencies: &[AtomicU64],
    validated: &[AtomicU64],
    held_index: usize,
    class_index: usize,
    irq_conflicts: impl FnOnce() -> bool,
) -> Result<bool, EdgeRejection> {
    if edge_already_validated(validated, held_index, class_index) {
        return Ok(false);
    }
    // ORDERING: SeqCst publishes the edge before the reverse reachability
    // query in the global lock graph.
    dependencies[held_index].fetch_or(1_u64 << class_index, Ordering::SeqCst);
    if irq_conflicts() {
        return Err(EdgeRejection::IrqConflict);
    }
    let reaches = graph_reaches(class_index, held_index, |node| {
        // ORDERING: SeqCst observes edges in the same total order in which
        // acquisitions publish them before asking this reachability question.
        dependencies[node].load(Ordering::SeqCst)
    });
    if reaches {
        return Err(EdgeRejection::Cycle);
    }
    publish_validated_edge(validated, held_index, class_index);
    Ok(true)
}

#[cfg(rustos_boot_image)]
static IRQ_SAFE_CLASSES: AtomicU64 = AtomicU64::new(0);
#[cfg(rustos_boot_image)]
static IRQ_UNSAFE_CLASSES: AtomicU64 = AtomicU64::new(0);

/// Why an acquisition's IRQ classification was refused. The boot-image wrapper
/// turns each into the matching invariant panic.
#[cfg(any(rustos_boot_image, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IrqUsageViolation {
    /// An IRQ-unsafe class was acquired in interrupt context.
    UnsafeInInterrupt,
    /// An IRQ-safe class was acquired with interrupts enabled.
    SafeWithInterruptsEnabled,
    /// A newly IRQ-safe class reaches an IRQ-unsafe class.
    SafeReachesUnsafe,
    /// A newly IRQ-unsafe class is reachable from an IRQ-safe class.
    UnsafeReachableFromSafe,
    /// Racing publishers classified one class as both IRQ-safe and IRQ-unsafe.
    ClassificationConflict,
}

/// Publish before rechecking the opposite classification. Both CPUs may have
/// observed an empty opposite set before either publication; using that earlier
/// snapshot would admit the same class as both IRQ-safe and IRQ-unsafe. In the
/// single SeqCst order, at least the later publisher must see the conflict.
/// The fresh snapshot also closes classification-versus-new-edge races.
#[cfg(any(rustos_boot_image, test))]
fn publish_irq_usage(
    own: &AtomicU64,
    opposite: &AtomicU64,
    bit: u64,
) -> Result<u64, IrqUsageViolation> {
    // ORDERING: the publication precedes the opposite load in the SAME global
    // order used by new dependency edges and classification reachability.
    own.fetch_or(bit, Ordering::SeqCst);
    let opposite_classes = opposite.load(Ordering::SeqCst);
    if opposite_classes & bit != 0 {
        return Err(IrqUsageViolation::ClassificationConflict);
    }
    Ok(opposite_classes)
}

/// Classifies one acquisition of `class` against the IRQ-safe / IRQ-unsafe
/// sets and the dependency graph `dependencies`. `in_interrupt` is the CPU's
/// interrupt-context depth being non-zero; `irq_enabled` is the caller's IF,
/// read once for the whole acquisition.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn record_irq_usage_in(
    safe_classes_word: &AtomicU64,
    unsafe_classes_word: &AtomicU64,
    dependencies: &[AtomicU64],
    class: usize,
    in_interrupt: bool,
    irq_enabled: bool,
) -> Result<(), IrqUsageViolation> {
    let bit = 1_u64 << class;
    if in_interrupt {
        // ORDERING: SeqCst observes every prior unsafe classification before
        // this IRQ-side admission and globally orders its safe publication.
        let unsafe_classes = unsafe_classes_word.load(Ordering::SeqCst);
        if unsafe_classes & bit != 0 {
            return Err(IrqUsageViolation::UnsafeInInterrupt);
        }
        // The admission check above runs on every acquisition; the global
        // publication and reachability search only need to run when this
        // classification is new. A later edge that would create the conflict is
        // still searched when that edge is first admitted.
        // ORDERING: SeqCst observes prior safe publications in the same global
        // order used by every dependency query.
        if safe_classes_word.load(Ordering::SeqCst) & bit == 0 {
            // ORDERING: SeqCst publishes IRQ-safe use before dependency queries
            // or a process-context unsafe admission can proceed.
            let unsafe_classes =
                publish_irq_usage(safe_classes_word, unsafe_classes_word, bit)?;
            if class_reaches_any_in(dependencies, class, unsafe_classes) {
                return Err(IrqUsageViolation::SafeReachesUnsafe);
            }
        }
    } else if irq_enabled {
        // ORDERING: SeqCst observes all IRQ-safe publications before admitting
        // an interruptible process-context acquisition.
        let safe_classes = safe_classes_word.load(Ordering::SeqCst);
        if safe_classes & bit != 0 {
            return Err(IrqUsageViolation::SafeWithInterruptsEnabled);
        }
        // See the IRQ-side branch: the per-acquisition admission check is
        // above; only a new classification needs the global publication and
        // reachability search.
        // ORDERING: SeqCst observes prior unsafe publications in the same
        // global order used by every dependency query.
        if unsafe_classes_word.load(Ordering::SeqCst) & bit == 0 {
            // ORDERING: SeqCst publishes the unsafe classification before the
            // global reachability query and every future IRQ acquisition.
            let safe_classes =
                publish_irq_usage(unsafe_classes_word, safe_classes_word, bit)?;
            if any_class_reaches_in(dependencies, safe_classes, class) {
                return Err(IrqUsageViolation::UnsafeReachableFromSafe);
            }
        }
    }
    Ok(())
}

#[cfg(rustos_boot_image)]
/// `irq_enabled` is the caller's IF, read once for the whole acquisition.
pub(super) fn record_irq_usage(
    cpu: usize,
    class: usize,
    acquire_site: &'static Location<'static>,
    irq_enabled: bool,
) {
    let violation = record_irq_usage_in(
        &IRQ_SAFE_CLASSES,
        &IRQ_UNSAFE_CLASSES,
        &DEPENDENCIES,
        class,
        irq_context_depth_on(cpu) != 0,
        irq_enabled,
    );
    match violation {
        Ok(()) => {}
        Err(IrqUsageViolation::UnsafeInInterrupt) => panic!(
            "IRQ-unsafe lock class acquired in interrupt context class={} acquire={}:{}",
            class,
            acquire_site.file(),
            acquire_site.line(),
        ),
        Err(IrqUsageViolation::SafeWithInterruptsEnabled) => panic!(
            "IRQ-safe lock class acquired with interrupts enabled class={} acquire={}:{}",
            class,
            acquire_site.file(),
            acquire_site.line(),
        ),
        Err(IrqUsageViolation::SafeReachesUnsafe) => {
            panic!("IRQ-safe lock class reaches an IRQ-unsafe class class={}", class)
        }
        Err(IrqUsageViolation::UnsafeReachableFromSafe) => {
            panic!("IRQ-unsafe lock class is reachable from an IRQ-safe class class={}", class)
        }
        Err(IrqUsageViolation::ClassificationConflict) => panic!(
            "lock-class concurrent IRQ-safe/IRQ-unsafe classification conflict class={}",
            class
        ),
    }
}

/// Classifies `class_index` as IRQ-unsafe.
///
/// A sleepable acquisition can never run from interrupt context, so its class
/// is unconditionally IRQ-unsafe. Publication is idempotent and monotonic.
#[cfg(rustos_boot_image)]
pub(super) fn mark_class_irq_unsafe(class_index: usize) {
    // ORDERING: SeqCst places IRQ classification and dependency edges in one
    // global order observed by every cycle/conflict query.
    IRQ_UNSAFE_CLASSES.fetch_or(1_u64 << class_index, Ordering::SeqCst);
}

#[cfg(rustos_boot_image)]
pub(super) fn irq_dependency_conflicts(held: usize, acquired: usize) -> bool {
    irq_dependency_conflicts_in(&IRQ_SAFE_CLASSES, &IRQ_UNSAFE_CLASSES, &DEPENDENCIES, held, acquired)
}

/// Whether the new edge `held -> acquired` joins an IRQ-safe class (or one
/// reachable from it) to an IRQ-unsafe one (or one that reaches it).
#[cfg(any(rustos_boot_image, test))]
pub(super) fn irq_dependency_conflicts_in(
    safe_classes_word: &AtomicU64,
    unsafe_classes_word: &AtomicU64,
    dependencies: &[AtomicU64],
    held: usize,
    acquired: usize,
) -> bool {
    // ORDERING: SeqCst takes both classifications from the single global order
    // shared with every class publication and dependency-edge insertion.
    let safe_classes = safe_classes_word.load(Ordering::SeqCst);
    let unsafe_classes = unsafe_classes_word.load(Ordering::SeqCst);
    (safe_classes & (1_u64 << held) != 0 || any_class_reaches_in(dependencies, safe_classes, held))
        && (unsafe_classes & (1_u64 << acquired) != 0
            || class_reaches_any_in(dependencies, acquired, unsafe_classes))
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn class_reaches_any_in(
    dependencies: &[AtomicU64],
    class: usize,
    targets: u64,
) -> bool {
    targets != 0
        && (0..dependencies.len()).any(|target| {
            targets & (1_u64 << target) != 0 && dependency_reaches_in(dependencies, class, target)
        })
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn any_class_reaches_in(
    dependencies: &[AtomicU64],
    classes: u64,
    target: usize,
) -> bool {
    classes != 0
        && (0..dependencies.len()).any(|class| {
            classes & (1_u64 << class) != 0 && dependency_reaches_in(dependencies, class, target)
        })
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn dependency_reaches_in(
    dependencies: &[AtomicU64],
    start: usize,
    target: usize,
) -> bool {
    graph_reaches(start, target, |node| {
        // ORDERING: SeqCst observes edges in the same total order in which
        // acquisitions publish them before asking this reachability question.
        dependencies[node].load(Ordering::SeqCst)
    })
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn graph_reaches(
    start: usize,
    target: usize,
    mut edges: impl FnMut(usize) -> u64,
) -> bool {
    let mut frontier = 1_u64 << start;
    let mut visited = 0_u64;
    while frontier != 0 {
        let node = frontier.trailing_zeros() as usize;
        let bit = 1_u64 << node;
        frontier &= !bit;
        if node == target {
            return true;
        }
        if visited & bit != 0 {
            continue;
        }
        visited |= bit;
        frontier |= edges(node) & !visited;
    }
    false
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn stale_opposite_observations_cannot_admit_conflicting_irq_classifications() {
        for reverse in [false, true] {
            let safe = AtomicU64::new(0);
            let unsafe_ = AtomicU64::new(0);
            let bit = 1 << 42;
            // BOTH actual record_irq_usage prechecks may run before either
            // publication. Replay that exact cross-CPU interleaving, without
            // timing assumptions or changes to the global production graph.
            assert_eq!(safe.load(Ordering::SeqCst) & bit, 0);
            assert_eq!(unsafe_.load(Ordering::SeqCst) & bit, 0);
            let (first, second) = if reverse { (&unsafe_, &safe) } else { (&safe, &unsafe_) };
            assert_eq!(publish_irq_usage(first, second, bit), Ok(0));
            assert_eq!(
                publish_irq_usage(second, first, bit),
                Err(IrqUsageViolation::ClassificationConflict)
            );
        }
    }

    #[test]
    fn simultaneous_irq_classification_publishers_cannot_both_succeed() {
        let safe = AtomicU64::new(0);
        let unsafe_ = AtomicU64::new(0);
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                assert_eq!(unsafe_.load(Ordering::SeqCst), 0);
                ready.wait();
                publish_irq_usage(&safe, &unsafe_, 1 << 51).is_ok()
            });
            let b = scope.spawn(|| {
                assert_eq!(safe.load(Ordering::SeqCst), 0);
                ready.wait();
                publish_irq_usage(&unsafe_, &safe, 1 << 51).is_ok()
            });
            assert!(!(a.join().unwrap() && b.join().unwrap()));
        });
    }

    #[test]
    fn admit_edge_rejects_the_edge_that_closes_a_cycle_and_never_caches_it() {
        let deps: [AtomicU64; 4] = core::array::from_fn(|_| AtomicU64::new(0));
        let validated: [AtomicU64; 4] = core::array::from_fn(|_| AtomicU64::new(0));
        assert_eq!(admit_edge(&deps, &validated, 0, 1, || false), Ok(true));
        assert_eq!(admit_edge(&deps, &validated, 1, 2, || false), Ok(true));
        // Fast path: an admitted edge is not searched or inserted again.
        assert_eq!(admit_edge(&deps, &validated, 0, 1, || panic!("rechecked")), Ok(false));
        assert_eq!(admit_edge(&deps, &validated, 2, 0, || false), Err(EdgeRejection::Cycle));
        assert!(!edge_already_validated(&validated, 2, 0));
        // An IRQ conflict is reported before the cycle search and is not cached either.
        assert_eq!(admit_edge(&deps, &validated, 0, 3, || true), Err(EdgeRejection::IrqConflict));
        assert!(!edge_already_validated(&validated, 0, 3));
        // A self edge is a cycle.
        assert_eq!(admit_edge(&deps, &validated, 3, 3, || false), Err(EdgeRejection::Cycle));
    }

    #[test]
    fn new_irq_classification_returns_fresh_opposite_set_for_transitive_checks() {
        let own = AtomicU64::new(0);
        let opposite = AtomicU64::new((1 << 7) | (1 << 54));
        assert_eq!(publish_irq_usage(&own, &opposite, 1 << 42), Ok((1 << 7) | (1 << 54)));
        assert_eq!(own.load(Ordering::SeqCst), 1 << 42);
    }
}
