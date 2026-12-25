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

use super::MAX_LOCK_CLASSES;
#[cfg(rustos_boot_image)]
use super::irq_context_depth_on;
#[cfg(rustos_boot_image)]
use core::panic::Location;
use core::sync::atomic::{AtomicU64, Ordering};

const BIT_WORDS: usize = MAX_LOCK_CLASSES / 64;

const _: () = assert!(
    MAX_LOCK_CLASSES.is_multiple_of(64) && BIT_WORDS >= 1,
    "MAX_LOCK_CLASSES must be a positive multiple of 64"
);

/// Plain multi-word bitset covering `0..MAX_LOCK_CLASSES`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ClassBits([u64; BIT_WORDS]);

impl ClassBits {
    pub(super) const EMPTY: Self = Self([0; BIT_WORDS]);

    #[inline]
    pub(super) const fn single(class: usize) -> Self {
        let mut words = [0; BIT_WORDS];
        words[class / 64] = 1_u64 << (class % 64);
        Self(words)
    }

    #[inline]
    pub(super) fn is_empty(self) -> bool {
        self.0.iter().all(|&word| word == 0)
    }

    #[inline]
    pub(super) fn contains(self, class: usize) -> bool {
        (self.0[class / 64] & (1_u64 << (class % 64))) != 0
    }

    #[inline]
    pub(super) fn insert(&mut self, class: usize) {
        self.0[class / 64] |= 1_u64 << (class % 64);
    }

    #[inline]
    pub(super) fn or_not(&mut self, other: Self, excluded: Self) {
        for i in 0..BIT_WORDS {
            self.0[i] |= other.0[i] & !excluded.0[i];
        }
    }

    #[inline]
    pub(super) fn pop_first(&mut self) -> Option<usize> {
        for (idx, word) in self.0.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros() as usize;
                *word &= !(1_u64 << bit);
                return Some(idx * 64 + bit);
            }
        }
        None
    }
}

/// Atomic multi-word bitset covering `0..MAX_LOCK_CLASSES` without `AtomicU128`.
pub(super) struct AtomicClassBits([AtomicU64; BIT_WORDS]);

impl AtomicClassBits {
    pub(super) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; BIT_WORDS])
    }

    #[inline]
    pub(super) fn contains(&self, class: usize, order: Ordering) -> bool {
        let word = class / 64;
        let bit = 1_u64 << (class % 64);
        (self.0[word].load(order) & bit) != 0
    }

    #[inline]
    pub(super) fn insert(&self, class: usize, order: Ordering) {
        let word = class / 64;
        let bit = 1_u64 << (class % 64);
        self.0[word].fetch_or(bit, order);
    }

    #[inline]
    pub(super) fn load(&self, order: Ordering) -> ClassBits {
        let mut words = [0; BIT_WORDS];
        for (dst, src) in words.iter_mut().zip(self.0.iter()) {
            *dst = src.load(order);
        }
        ClassBits(words)
    }
}

#[cfg(rustos_boot_image)]
pub(super) static DEPENDENCIES: [AtomicClassBits; MAX_LOCK_CLASSES] =
    [const { AtomicClassBits::new() }; MAX_LOCK_CLASSES];
#[cfg(rustos_boot_image)]
pub(super) static VALIDATED_RAW_EDGES: [AtomicClassBits; MAX_LOCK_CLASSES] =
    [const { AtomicClassBits::new() }; MAX_LOCK_CLASSES];
#[cfg(rustos_boot_image)]
pub(super) static VALIDATED_TASK_EDGES: [AtomicClassBits; MAX_LOCK_CLASSES] =
    [const { AtomicClassBits::new() }; MAX_LOCK_CLASSES];

/// Reports whether this exact dependency edge has already been admitted.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn edge_already_validated(
    validated: &[AtomicClassBits],
    held_index: usize,
    class_index: usize,
) -> bool {
    // ORDERING: Acquire observes the complete validation performed by whichever
    // CPU first admitted this edge before its publication below.
    validated[held_index].contains(class_index, Ordering::Acquire)
}

/// Admits this exact dependency edge after its checks have passed.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn publish_validated_edge(
    validated: &[AtomicClassBits],
    held_index: usize,
    class_index: usize,
) {
    // ORDERING: Release publishes the edge only after the cycle and IRQ
    // conflict assertions above have accepted it.
    validated[held_index].insert(class_index, Ordering::Release);
}

/// Why a new dependency edge was refused.
#[cfg(any(rustos_boot_image, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EdgeRejection {
    IrqConflict,
    Cycle,
}

/// Admits the dependency `held_index -> class_index` into `dependencies`.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn admit_edge(
    dependencies: &[AtomicClassBits],
    validated: &[AtomicClassBits],
    held_index: usize,
    class_index: usize,
    irq_conflicts: impl FnOnce() -> bool,
) -> Result<bool, EdgeRejection> {
    if edge_already_validated(validated, held_index, class_index) {
        return Ok(false);
    }
    // ORDERING: SeqCst publishes the edge before the reverse reachability
    // query in the global lock graph.
    dependencies[held_index].insert(class_index, Ordering::SeqCst);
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
static IRQ_SAFE_CLASSES: AtomicClassBits = AtomicClassBits::new();
#[cfg(rustos_boot_image)]
static IRQ_UNSAFE_CLASSES: AtomicClassBits = AtomicClassBits::new();

/// Why an acquisition's IRQ classification was refused.
#[cfg(any(rustos_boot_image, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IrqUsageViolation {
    UnsafeInInterrupt,
    SafeWithInterruptsEnabled,
    SafeReachesUnsafe,
    UnsafeReachableFromSafe,
    ClassificationConflict,
}

/// Publish before rechecking the opposite classification in the single SeqCst
/// order shared with new dependency edges.
#[cfg(any(rustos_boot_image, test))]
fn publish_irq_usage(
    own: &AtomicClassBits,
    opposite: &AtomicClassBits,
    class: usize,
) -> Result<ClassBits, IrqUsageViolation> {
    // ORDERING: the publication precedes the opposite load in the SAME global
    // order used by new dependency edges and classification reachability.
    own.insert(class, Ordering::SeqCst);
    let opposite_classes = opposite.load(Ordering::SeqCst);
    if opposite_classes.contains(class) {
        return Err(IrqUsageViolation::ClassificationConflict);
    }
    Ok(opposite_classes)
}

/// Classifies one acquisition of `class` against the IRQ-safe / IRQ-unsafe
/// sets and the dependency graph `dependencies`.
#[cfg(any(rustos_boot_image, test))]
pub(super) fn record_irq_usage_in(
    safe_classes_word: &AtomicClassBits,
    unsafe_classes_word: &AtomicClassBits,
    dependencies: &[AtomicClassBits],
    class: usize,
    in_interrupt: bool,
    irq_enabled: bool,
) -> Result<(), IrqUsageViolation> {
    if in_interrupt {
        // ORDERING: SeqCst observes every prior unsafe classification before
        // this IRQ-side admission and globally orders its safe publication.
        if unsafe_classes_word.contains(class, Ordering::SeqCst) {
            return Err(IrqUsageViolation::UnsafeInInterrupt);
        }
        if !safe_classes_word.contains(class, Ordering::SeqCst) {
            let unsafe_classes = publish_irq_usage(safe_classes_word, unsafe_classes_word, class)?;
            if class_reaches_any_in(dependencies, class, unsafe_classes) {
                return Err(IrqUsageViolation::SafeReachesUnsafe);
            }
        }
    } else if irq_enabled {
        // ORDERING: SeqCst observes all IRQ-safe publications before admitting
        // an interruptible process-context acquisition.
        if safe_classes_word.contains(class, Ordering::SeqCst) {
            return Err(IrqUsageViolation::SafeWithInterruptsEnabled);
        }
        if !unsafe_classes_word.contains(class, Ordering::SeqCst) {
            let safe_classes = publish_irq_usage(unsafe_classes_word, safe_classes_word, class)?;
            if any_class_reaches_in(dependencies, safe_classes, class) {
                return Err(IrqUsageViolation::UnsafeReachableFromSafe);
            }
        }
    }
    Ok(())
}

#[cfg(rustos_boot_image)]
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

/// Classifies `class_index` as IRQ-unsafe (sleepable locks).
#[cfg(rustos_boot_image)]
pub(super) fn mark_class_irq_unsafe(class_index: usize) {
    // ORDERING: SeqCst places IRQ classification and dependency edges in one
    // global order observed by every cycle/conflict query.
    IRQ_UNSAFE_CLASSES.insert(class_index, Ordering::SeqCst);
}

#[cfg(rustos_boot_image)]
pub(super) fn irq_dependency_conflicts(held: usize, acquired: usize) -> bool {
    irq_dependency_conflicts_in(&IRQ_SAFE_CLASSES, &IRQ_UNSAFE_CLASSES, &DEPENDENCIES, held, acquired)
}

/// Whether the new edge `held -> acquired` joins an IRQ-safe class (or one
/// reachable from it) to an IRQ-unsafe one (or one that reaches it).
#[cfg(any(rustos_boot_image, test))]
pub(super) fn irq_dependency_conflicts_in(
    safe_classes_word: &AtomicClassBits,
    unsafe_classes_word: &AtomicClassBits,
    dependencies: &[AtomicClassBits],
    held: usize,
    acquired: usize,
) -> bool {
    let safe_classes = safe_classes_word.load(Ordering::SeqCst);
    let unsafe_classes = unsafe_classes_word.load(Ordering::SeqCst);
    (safe_classes.contains(held) || any_class_reaches_in(dependencies, safe_classes, held))
        && (unsafe_classes.contains(acquired)
            || class_reaches_any_in(dependencies, acquired, unsafe_classes))
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn class_reaches_any_in(
    dependencies: &[AtomicClassBits],
    class: usize,
    targets: ClassBits,
) -> bool {
    !targets.is_empty()
        && (0..dependencies.len()).any(|target| {
            targets.contains(target) && dependency_reaches_in(dependencies, class, target)
        })
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn any_class_reaches_in(
    dependencies: &[AtomicClassBits],
    classes: ClassBits,
    target: usize,
) -> bool {
    !classes.is_empty()
        && (0..dependencies.len()).any(|class| {
            classes.contains(class) && dependency_reaches_in(dependencies, class, target)
        })
}

#[cfg(any(rustos_boot_image, test))]
pub(super) fn dependency_reaches_in(
    dependencies: &[AtomicClassBits],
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
    mut edges: impl FnMut(usize) -> ClassBits,
) -> bool {
    let mut frontier = ClassBits::single(start);
    let mut visited = ClassBits::EMPTY;
    while let Some(node) = frontier.pop_first() {
        if node == target {
            return true;
        }
        if visited.contains(node) {
            continue;
        }
        visited.insert(node);
        frontier.or_not(edges(node), visited);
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
            let safe = AtomicClassBits::new();
            let unsafe_ = AtomicClassBits::new();
            let class = 42;
            assert!(!safe.contains(class, Ordering::SeqCst));
            assert!(!unsafe_.contains(class, Ordering::SeqCst));
            let (first, second) = if reverse { (&unsafe_, &safe) } else { (&safe, &unsafe_) };
            assert_eq!(publish_irq_usage(first, second, class), Ok(ClassBits::EMPTY));
            assert_eq!(
                publish_irq_usage(second, first, class),
                Err(IrqUsageViolation::ClassificationConflict)
            );
        }
    }

    #[test]
    fn simultaneous_irq_classification_publishers_cannot_both_succeed() {
        let safe = AtomicClassBits::new();
        let unsafe_ = AtomicClassBits::new();
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                assert!(!unsafe_.contains(51, Ordering::SeqCst));
                ready.wait();
                publish_irq_usage(&safe, &unsafe_, 51).is_ok()
            });
            let b = scope.spawn(|| {
                assert!(!safe.contains(51, Ordering::SeqCst));
                ready.wait();
                publish_irq_usage(&unsafe_, &safe, 51).is_ok()
            });
            assert!(!(a.join().unwrap() && b.join().unwrap()));
        });
    }

    #[test]
    fn admit_edge_rejects_the_edge_that_closes_a_cycle_and_never_caches_it() {
        let deps: [AtomicClassBits; MAX_LOCK_CLASSES] = core::array::from_fn(|_| AtomicClassBits::new());
        let validated: [AtomicClassBits; MAX_LOCK_CLASSES] = core::array::from_fn(|_| AtomicClassBits::new());
        assert_eq!(admit_edge(&deps, &validated, 0, 1, || false), Ok(true));
        assert_eq!(admit_edge(&deps, &validated, 1, 2, || false), Ok(true));
        assert_eq!(admit_edge(&deps, &validated, 0, 1, || panic!("rechecked")), Ok(false));
        assert_eq!(admit_edge(&deps, &validated, 2, 0, || false), Err(EdgeRejection::Cycle));
        assert!(!edge_already_validated(&validated, 2, 0));
        assert_eq!(admit_edge(&deps, &validated, 0, 3, || true), Err(EdgeRejection::IrqConflict));
        assert!(!edge_already_validated(&validated, 0, 3));
        assert_eq!(admit_edge(&deps, &validated, 3, 3, || false), Err(EdgeRejection::Cycle));
    }

    #[test]
    fn high_classes_across_word_boundary_detect_cycles_and_irq_conflicts() {
        let deps: [AtomicClassBits; MAX_LOCK_CLASSES] = core::array::from_fn(|_| AtomicClassBits::new());
        let validated: [AtomicClassBits; MAX_LOCK_CLASSES] = core::array::from_fn(|_| AtomicClassBits::new());
        let safe = AtomicClassBits::new();
        let unsafe_ = AtomicClassBits::new();
        assert_eq!(admit_edge(&deps, &validated, 17, 64, || false), Ok(true));
        assert_eq!(admit_edge(&deps, &validated, 64, 127, || false), Ok(true));
        assert_eq!(admit_edge(&deps, &validated, 127, 17, || false), Err(EdgeRejection::Cycle));
        assert_eq!(
            record_irq_usage_in(&safe, &unsafe_, &deps, 17, true, false),
            Ok(())
        );
        assert_eq!(
            record_irq_usage_in(&safe, &unsafe_, &deps, 127, false, true),
            Err(IrqUsageViolation::UnsafeReachableFromSafe)
        );
    }

    #[test]
    fn new_irq_classification_returns_fresh_opposite_set_for_transitive_checks() {
        let own = AtomicClassBits::new();
        let opposite = AtomicClassBits::new();
        opposite.insert(7, Ordering::SeqCst);
        opposite.insert(92, Ordering::SeqCst);
        let got = publish_irq_usage(&own, &opposite, 42).unwrap();
        assert!(got.contains(7));
        assert!(got.contains(92));
        assert!(own.contains(42, Ordering::SeqCst));
    }
}
