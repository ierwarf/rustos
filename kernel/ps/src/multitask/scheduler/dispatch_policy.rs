//! CPU-owned scheduler policy state.
//!
//! Task lifecycle metadata is still serialized by the scheduler catalog, but
//! dispatch hints, class budgets, and virtual timelines belong to exactly one
//! CPU. Keeping this state out of the catalog's singleton policy prevents one
//! CPU from consuming another CPU's fairness or first-turn authority and is
//! the ownership boundary required before local runqueue locks can replace the
//! legacy catalog lock.

use core::sync::atomic::{AtomicU8, AtomicU64};
use core::sync::atomic::{AtomicBool, Ordering};

use super::{
    handoff_queue::{FirstTurnHandoff, SlotHandoffQueue},
    MAX_ATOMIC_ACTIVATION_HANDOFFS, MAX_LATENCY_HANDOFF_HINTS,
};
use nucleus_core::util::{cache_padded::CachePadded, lockdep::{LockClass, MAX_TRACKED_CPUS}};
use crate::multitask::irq_leaf::{Guard, IrqLeaf};

/// Lock-free "this CPU may have a committed cohort activation waiting".
///
/// The dispatcher's first act was to take this CPU's policy lock only to learn
/// that the activation queue was empty - true on about 96 percent of
/// dispatches - and then drop it again so the synchronous FIFO could be
/// consumed without nesting. Two acquisitions of the hottest step in the
/// handoff chain, 58,412 of them per second at eight vCPUs, to answer one
/// boolean.
///
/// The hint is deliberately one-sided. An enqueue sets it, and only the
/// guarded consumer clears it, after it has seen the queue drained under the
/// lock. A stale `true` costs exactly one lock acquisition - what every
/// dispatch paid before - while a stale `false` would lose an activation, and
/// cannot arise: the only publisher of new work sets the flag under the same
/// lock the consumer must take to clear it.
/// Cache-padded per-CPU hot dispatch bytes so independent CPUs never bounce a
/// shared 64-byte line on every dispatch transition.
#[repr(C, align(64))]
struct CpuDispatchHot {
    system_dispatch_streak: AtomicU8,
    latency_handoff_streak: AtomicU8,
    hints_present: AtomicU8,
    ready_validation_turn: AtomicU8,
    retained_runtime_ns: AtomicU64,
}

impl CpuDispatchHot {
    const fn new() -> Self {
        Self {
            system_dispatch_streak: AtomicU8::new(0),
            latency_handoff_streak: AtomicU8::new(0),
            hints_present: AtomicU8::new(0),
            ready_validation_turn: AtomicU8::new(0),
            retained_runtime_ns: AtomicU64::new(0),
        }
    }
}

static CPU_DISPATCH_HOT: [CpuDispatchHot; MAX_TRACKED_CPUS] =
    [const { CpuDispatchHot::new() }; MAX_TRACKED_CPUS];

static ATOMIC_ACTIVATION_PENDING: [CachePadded<AtomicBool>; MAX_TRACKED_CPUS] =
    [const { CachePadded::new(AtomicBool::new(false)) }; MAX_TRACKED_CPUS];

/// Called by the enqueueing CPU while it holds `cpu`'s policy lock.
pub(super) fn publish_atomic_activation_pending(cpu: usize) {
    if let Some(pending) = ATOMIC_ACTIVATION_PENDING.get(cpu) {
        // ORDERING: release publishes the enqueued slot before the flag that
        // advertises it, so an acquiring dispatcher cannot see the flag alone.
        pending.store(true, Ordering::Release);
    }
}

/// Called by the owning CPU under its own policy lock, once it has observed the
/// queue drained. Clearing anywhere else could race a concurrent enqueue.
pub(super) fn clear_atomic_activation_pending(cpu: usize) {
    if let Some(pending) = ATOMIC_ACTIVATION_PENDING.get(cpu) {
        pending.store(false, Ordering::Release);
    }
}

pub(super) fn atomic_activation_pending(cpu: usize) -> bool {
    ATOMIC_ACTIVATION_PENDING
        .get(cpu)
        .is_some_and(|pending| pending.load(Ordering::Acquire))
}

/// Inspect the actual publisher flag, not the catalog dispatch fixture's hint.
#[cfg(test)]
pub(super) fn test_published_atomic_activation_pending(cpu: usize) -> bool {
    ATOMIC_ACTIVATION_PENDING
        .get(cpu)
        .is_some_and(|pending| pending.load(Ordering::Acquire))
}

/// CPU-local fairness streaks are single-writer dispatch state. Production
/// keeps them outside the hint lock so an otherwise exact handoff does not
/// acquire a queue lock merely to update two bytes; host fixtures retain the
/// fields in `CpuDispatchPolicy` for isolated state-machine tests.
pub(super) fn system_dispatch_streak(cpu: usize) -> u8 {
    CPU_DISPATCH_HOT[cpu].system_dispatch_streak.load(Ordering::Relaxed)
}

pub(super) fn latency_handoff_streak(cpu: usize) -> u8 {
    CPU_DISPATCH_HOT[cpu].latency_handoff_streak.load(Ordering::Relaxed)
}

/// Any successful priority arm can satisfy a spawn's first turn. Borrow the
/// SAME original claim, never infer completion from a scalar Running/UID read.
/// This only withdraws ordering metadata, not frame, funding or wait custody.
/// The FIFO arm already consumed its own front, so repeated discharge is inert.
pub(super) fn discharge_claimed_first_turn(turn: &crate::multitask::cpu_local::dispatch_turn::CpuDispatchTurn<'static>) {
    let Some((cpu, _)) = turn.original_current() else {
        panic!("scheduler::dispatch_policy: first-turn completion lost CPU owner");
    };
    assert!(turn.owns_priority_choice(), "first-turn completion lacks priority choice");
    let Some(receipt) = turn.claimed_return() else {
        panic!("scheduler::dispatch_policy: first-turn completion lacks original claim (cpu={cpu})");
    };
    // Nothing queued means nothing to discharge: both queues' advertisements
    // are republished by the leaf release that last changed them.
    if !spawn_hints_present(cpu) && !atomic_activation_pending(cpu) { return; }
    let record = FirstTurnHandoff { slot: receipt.slot(), task_id: receipt.id };
    let mut policy = lock(cpu);
    policy.spawn_pick_hints.remove_exact(record);
    if policy.atomic_activation_pick_hints.remove_exact(record) {
        let Some(remaining) = policy.atomic_activation_handoff_remaining.checked_sub(1) else {
            panic!("scheduler::dispatch_policy: completed prefix count underflow (cpu={cpu})");
        };
        policy.atomic_activation_handoff_remaining = remaining;
        if policy.atomic_activation_pick_hints.is_empty() {
            assert_eq!(policy.atomic_activation_handoff_remaining, 0);
            clear_atomic_activation_pending(cpu);
        }
    }
}

/// A timer redispatch of Current starts a new funding interval, not a new
/// fairness burst. Add the settled interval once, outside selection retries.
/// This is CPU-private policy, not a second runtime or funding charge.
pub(super) fn account_current_burst(cpu: usize, elapsed_ns: u64) -> u64 {
    let retained = &CPU_DISPATCH_HOT[cpu].retained_runtime_ns;
    // ORDERING: only the masked owner CPU reads and writes this scalar.
    let burst = retained.load(Ordering::Relaxed).saturating_add(elapsed_ns);
    retained.store(burst, Ordering::Relaxed);
    burst
}

/// Records the completed choice, after the actual physical/funding claim.
/// These per-CPU policy counters are not frame, UID or execution authority.
/// Native policy witnesses drive this same transition with explicit class input.
pub(super) fn record_completed_choice(
    cpu: usize, system_class: bool, latency_handoff: bool, retained_current: bool,
) {
    if !retained_current {
        // ORDERING: same single-writer CPU as `account_current_burst`.
        CPU_DISPATCH_HOT[cpu].retained_runtime_ns.store(0, Ordering::Relaxed);
    }
    let system = if system_class {
        system_dispatch_streak(cpu).saturating_add(1).min(super::MAX_CONSECUTIVE_SYSTEM_DISPATCHES)
    } else { 0 };
    let latency = if latency_handoff {
        latency_handoff_streak(cpu).saturating_add(1).min(super::MAX_CONSECUTIVE_LATENCY_HANDOFFS)
    } else { 0 };
    store_dispatch_streaks(cpu, system, latency);
}

pub(super) fn store_dispatch_streaks(cpu: usize, system: u8, latency: u8) {
    CPU_DISPATCH_HOT[cpu].system_dispatch_streak.store(system, Ordering::Relaxed);
    CPU_DISPATCH_HOT[cpu].latency_handoff_streak.store(latency, Ordering::Relaxed);
}

pub(super) type CpuDispatchLock =
    IrqLeaf<CpuDispatchPolicy, { LockClass::SchedulerPolicy as u8 }>;
type RawDispatchGuard<'a> =
    Guard<'a, CpuDispatchPolicy, { LockClass::SchedulerPolicy as u8 }>;

const HINT_NEXT: u8 = 1;
const HINT_LATENCY: u8 = 2;
const HINT_SPAWN: u8 = 4;

/// Which per-CPU ordering queues were non-empty when the policy leaf was last
/// released. Every ordinary dispatch peeked three of them, and cleared a
/// fourth counter, only to find them empty: five leaf acquisitions to answer
/// "is there a hint". The bits are recomputed from the queues by the guard's
/// release, still inside the leaf, so a reader that sees a bit clear linearizes
/// before the producer's release; the hints convey ordering only, so that
/// dispatch simply runs without it, exactly as if the producer had published a
/// moment later. A set bit costs the lock the reader paid before.
fn hint_present(cpu: usize, bit: u8) -> bool {
    // ORDERING: acquire pairs with the release in `PolicyGuard::drop`, so a set
    // bit is followed by the queue entry it advertises.
    CPU_DISPATCH_HOT
        .get(cpu)
        .is_none_or(|hot| hot.hints_present.load(Ordering::Acquire) & bit != 0)
}

pub(super) fn next_pick_hint_present(cpu: usize) -> bool { hint_present(cpu, HINT_NEXT) }
pub(super) fn latency_hints_present(cpu: usize) -> bool { hint_present(cpu, HINT_LATENCY) }
pub(super) fn spawn_hints_present(cpu: usize) -> bool { hint_present(cpu, HINT_SPAWN) }

/// The CPU's policy leaf. Release republishes the hint summary.
pub(super) struct PolicyGuard<'a> {
    inner: RawDispatchGuard<'a>,
    cpu: usize,
}
impl core::ops::Deref for PolicyGuard<'_> {
    type Target = CpuDispatchPolicy;
    fn deref(&self) -> &CpuDispatchPolicy { &self.inner }
}
impl core::ops::DerefMut for PolicyGuard<'_> {
    fn deref_mut(&mut self) -> &mut CpuDispatchPolicy { &mut self.inner }
}
impl Drop for PolicyGuard<'_> {
    fn drop(&mut self) {
        let policy: &CpuDispatchPolicy = &self.inner;
        let bits = u8::from(policy.next_pick_hint.is_some()) * HINT_NEXT
            | u8::from(policy.latency_pick_hint_len != 0) * HINT_LATENCY
            | u8::from(policy.spawn_pick_hints.front().is_some()) * HINT_SPAWN;
        if let Some(hot) = CPU_DISPATCH_HOT.get(self.cpu) {
            // ORDERING: release publishes the queues' state, written under the
            // leaf this guard still holds, before the summary advertises it.
            hot.hints_present.store(bits, Ordering::Release);
        }
    }
}

/// Advance this CPU's ready-validation counter; true when a sweep is due.
pub(super) fn ready_validation_due(cpu: usize, interval: u8) -> bool {
    let turn = &CPU_DISPATCH_HOT[cpu].ready_validation_turn;
    let next = turn.load(Ordering::Relaxed).saturating_add(1);
    let due = next >= interval;
    turn.store(if due { 0 } else { next }, Ordering::Relaxed);
    due
}

// Production FIFO and admission policy belong to the destination CPU, not
// to the lifecycle catalog. The host fixture keeps isolated policy arrays in
// each Scheduler instance so its state-machine tests cannot share a static.
static CPU_DISPATCH_POLICY: [nucleus_core::util::cache_padded::CachePadded<CpuDispatchLock>; MAX_TRACKED_CPUS] =
    [const { nucleus_core::util::cache_padded::CachePadded::new(CpuDispatchLock::new(CpuDispatchPolicy::new())) }; MAX_TRACKED_CPUS];

pub(super) fn lock(cpu: usize) -> PolicyGuard<'static> {
    PolicyGuard { inner: CPU_DISPATCH_POLICY[cpu].lock(), cpu }
}

pub(super) fn reset() {
    for cpu in 0..MAX_TRACKED_CPUS {
        lock(cpu).clear();
        CPU_DISPATCH_HOT[cpu].ready_validation_turn.store(0, Ordering::Relaxed);
    }
}

/// One bounded User latency exception belongs to the exact task that
/// published it; a recycled slot cannot inherit its priority budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LatencyPickHint {
    pub(super) slot: usize,
    pub(super) task_id: u64,
}

/// Physical all-CPU hint withdrawal; the exact retired resource owner excludes reuse.
pub(super) fn remove_reclaimed_slot(slot: usize) {
    for cpu in 0..MAX_TRACKED_CPUS {
        let mut policy = lock(cpu);
        if policy.next_pick_hint.is_some_and(|hint| hint.slot == slot) {
            policy.next_pick_hint = None;
        }
        let mut compact = [None; MAX_LATENCY_HANDOFF_HINTS];
        let mut retained = 0;
        for offset in 0..policy.latency_pick_hint_len {
            let index = (policy.latency_pick_hint_head + offset) % MAX_LATENCY_HANDOFF_HINTS;
            if let Some(candidate) = policy.latency_pick_hints[index]
                && candidate.slot != slot
            {
                compact[retained] = Some(candidate);
                retained += 1;
            }
        }
        policy.latency_pick_hints = compact;
        policy.latency_pick_hint_head = 0;
        policy.latency_pick_hint_len = retained;
        policy.spawn_pick_hints.remove(slot);
        if policy.atomic_activation_pick_hints.remove(slot) {
            let Some(remaining) = policy.atomic_activation_handoff_remaining.checked_sub(1) else {
                panic!("scheduler::dispatch_policy: terminal prefix withdrawal lost original count (slot={slot})");
            };
            policy.atomic_activation_handoff_remaining = remaining;
            if policy.atomic_activation_pick_hints.is_empty() {
                assert_eq!(policy.atomic_activation_handoff_remaining, 0);
                clear_atomic_activation_pending(cpu);
            }
        }
    }
    super::sync_handoff::remove_slot_all_cpus(slot);
}

pub(super) fn latency_hint_identity_matches(
    hint: LatencyPickHint,
    published_task_id: Option<u64>,
) -> bool {
    hint.task_id != 0 && published_task_id == Some(hint.task_id)
}

pub(super) struct CpuDispatchPolicy {
    pub(super) next_pick_hint: Option<LatencyPickHint>,
    pub(super) latency_pick_hints: [Option<LatencyPickHint>; MAX_LATENCY_HANDOFF_HINTS],
    pub(super) latency_pick_hint_head: usize,
    pub(super) latency_pick_hint_len: usize,
    pub(super) spawn_pick_hints: SlotHandoffQueue<FirstTurnHandoff>,
    pub(super) atomic_activation_pick_hints:
        SlotHandoffQueue<FirstTurnHandoff>,
    pub(super) atomic_activation_handoff_remaining: usize,
}

impl CpuDispatchPolicy {
    pub(super) const fn new() -> Self {
        Self {
            next_pick_hint: None,
            latency_pick_hints: [None; MAX_LATENCY_HANDOFF_HINTS],
            latency_pick_hint_head: 0,
            latency_pick_hint_len: 0,
            spawn_pick_hints: SlotHandoffQueue::new(),
            atomic_activation_pick_hints: SlotHandoffQueue::new(),
            atomic_activation_handoff_remaining: 0,
        }
    }

    /// A policy with provisioned queues, for fixtures that own a private copy.
    #[cfg(test)]
    pub(super) fn sized() -> Self {
        let mut policy = Self::new();
        policy.atomic_activation_pick_hints.resize(MAX_ATOMIC_ACTIVATION_HANDOFFS);
        policy
    }

    /// Forgets every pending hint and keeps the provisioned queue storage.
    fn clear(&mut self) {
        self.next_pick_hint = None;
        self.latency_pick_hints = [None; MAX_LATENCY_HANDOFF_HINTS];
        self.latency_pick_hint_head = 0;
        self.latency_pick_hint_len = 0;
        self.spawn_pick_hints.clear();
        self.atomic_activation_pick_hints.clear();
        self.atomic_activation_handoff_remaining = 0;
    }
}

/// Sizes every CPU's activation queue to its fixed bound.
pub(super) fn initialize_activation_limits() -> bool {
    for cpu in 0..MAX_TRACKED_CPUS {
        let mut policy = CPU_DISPATCH_POLICY[cpu].lock();
        policy.atomic_activation_pick_hints.resize(MAX_ATOMIC_ACTIVATION_HANDOFFS);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{
        ATOMIC_ACTIVATION_PENDING, clear_atomic_activation_pending,
        publish_atomic_activation_pending,
    };
    use core::sync::atomic::Ordering;

    #[test]
    fn latency_hint_does_not_transfer_user_budget_to_a_recycled_slot() {
        let hint = super::LatencyPickHint {
            slot: 23,
            task_id: 51,
        };
        assert!(super::latency_hint_identity_matches(hint, Some(51)));
        assert!(!super::latency_hint_identity_matches(hint, Some(52)));
        assert!(!super::latency_hint_identity_matches(hint, None));
        assert!(!super::latency_hint_identity_matches(
            super::LatencyPickHint {
                slot: 23,
                task_id: 0
            },
            Some(0),
        ));
    }

    #[test]
    fn the_activation_hint_is_one_sided_so_a_missed_clear_only_costs_a_lock() {
        let cpu = 3;
        clear_atomic_activation_pending(cpu);
        assert!(!ATOMIC_ACTIVATION_PENDING[cpu].load(Ordering::Acquire));

        // An enqueue must always advertise; losing this is the only way the
        // dispatcher could skip a queued activation.
        publish_atomic_activation_pending(cpu);
        assert!(ATOMIC_ACTIVATION_PENDING[cpu].load(Ordering::Acquire));

        // A second enqueue before the consumer runs stays advertised: the flag
        // says "may have work", never how much.
        publish_atomic_activation_pending(cpu);
        assert!(ATOMIC_ACTIVATION_PENDING[cpu].load(Ordering::Acquire));

        clear_atomic_activation_pending(cpu);
        assert!(!ATOMIC_ACTIVATION_PENDING[cpu].load(Ordering::Acquire));
    }

    #[test]
    fn publishing_for_an_unknown_cpu_is_ignored_rather_than_clobbering_a_neighbour() {
        // A CPU index of its own: the flags are process-wide statics, so an
        // assertion over the whole array would race the test above.
        let witness = 5;
        clear_atomic_activation_pending(witness);

        let out_of_range = ATOMIC_ACTIVATION_PENDING.len();
        publish_atomic_activation_pending(out_of_range);
        clear_atomic_activation_pending(out_of_range);

        assert!(!ATOMIC_ACTIVATION_PENDING[witness].load(Ordering::Acquire));
    }
}
