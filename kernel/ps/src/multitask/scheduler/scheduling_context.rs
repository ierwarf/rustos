//! Scheduler-owned execution-context identity and reply custody state.
//!
//! - **Owner:** `kernel-ps` owns one object for every live task context.
//! - **Boundary:** IPC receives only the typed identity and donor task label;
//!   it never imports scheduler policy or mutable accounting state.
//! - **Lifecycle:** create with the task slot/generation, bind 1:1 for the task
//!   lifetime, lend through a reply-owned neutral token, then return exactly
//!   once before the task object can be reused.
//! - **Failure:** zero/stale identities fail admission instead of manufacturing
//!   anonymous execution authority.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use kernel_object::api::identity::{ObjectIdentity, ObjectKind, ObjectOwner};

pub(super) mod dispatch;

struct RuntimeCounterBank {
    charged_ns: AtomicU64,
    overrun_ns: AtomicU64,
    exhaustions: AtomicU64,
    refill_ns: AtomicU64,
    refills: AtomicU64,
    overflow_merges: AtomicU64,
}

impl RuntimeCounterBank {
    const fn new() -> Self {
        Self {
            charged_ns: AtomicU64::new(0),
            overrun_ns: AtomicU64::new(0),
            exhaustions: AtomicU64::new(0),
            refill_ns: AtomicU64::new(0),
            refills: AtomicU64::new(0),
            overflow_merges: AtomicU64::new(0),
        }
    }

    fn drain(&self) -> BudgetRuntimeCounters {
        BudgetRuntimeCounters {
            charged_ns: self.charged_ns.swap(0, Ordering::AcqRel),
            overrun_ns: self.overrun_ns.swap(0, Ordering::AcqRel),
            exhaustions: self.exhaustions.swap(0, Ordering::AcqRel),
            refill_ns: self.refill_ns.swap(0, Ordering::AcqRel),
            refills: self.refills.swap(0, Ordering::AcqRel),
            overflow_merges: self.overflow_merges.swap(0, Ordering::AcqRel),
        }
    }
}

static CONTEXT_RUNTIME_COUNTERS: RuntimeCounterBank = RuntimeCounterBank::new();
static DOMAIN_RUNTIME_COUNTERS: RuntimeCounterBank = RuntimeCounterBank::new();

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct BudgetRuntimeCounters {
    pub(super) charged_ns: u64,
    pub(super) overrun_ns: u64,
    pub(super) exhaustions: u64,
    pub(super) refill_ns: u64,
    pub(super) refills: u64,
    pub(super) overflow_merges: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct SchedulingContextRuntimeCounters {
    pub(super) context: BudgetRuntimeCounters,
    pub(super) domain: BudgetRuntimeCounters,
}

pub(super) fn drain_runtime_counters() -> SchedulingContextRuntimeCounters {
    SchedulingContextRuntimeCounters {
        context: CONTEXT_RUNTIME_COUNTERS.drain(),
        domain: DOMAIN_RUNTIME_COUNTERS.drain(),
    }
}

/// A writer reserves the latch before filling either field; a reader reserves
/// the published pair until both fields have been read. Neither may recycle
/// the slot while the other owns it.
struct ExhaustionLatch {
    state: AtomicU8,
    owner: AtomicU64,
    charged_ns: AtomicU64,
}

const LATCH_EMPTY: u8 = 0;
const LATCH_WRITING: u8 = 1;
const LATCH_READY: u8 = 2;
const LATCH_READING: u8 = 3;

impl ExhaustionLatch {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(LATCH_EMPTY),
            owner: AtomicU64::new(0),
            charged_ns: AtomicU64::new(0),
        }
    }

    fn publish(&self, owner: u64, charged_ns: u64) {
        if self.state.compare_exchange(
            LATCH_EMPTY, LATCH_WRITING, Ordering::Acquire, Ordering::Relaxed,
        ).is_err() {
            return;
        }
        self.owner.store(owner, Ordering::Relaxed);
        self.charged_ns.store(charged_ns, Ordering::Relaxed);
        self.state.store(LATCH_READY, Ordering::Release);
    }

    fn take(&self) -> Option<(u64, u64)> {
        self.state.compare_exchange(
            LATCH_READY, LATCH_READING, Ordering::Acquire, Ordering::Relaxed,
        ).ok()?;
        let pair = (self.owner.load(Ordering::Relaxed), self.charged_ns.load(Ordering::Relaxed));
        self.state.store(LATCH_EMPTY, Ordering::Release);
        Some(pair)
    }
}

static EXHAUSTION_LATCH: ExhaustionLatch = ExhaustionLatch::new();

/// Latches the first exhaustion without writing to the debug sink in the
/// scheduler guard. Later events remain counted in the runtime counter bank.
pub(super) fn latch_budget_exhaustion(owner_task_id: u64, charged_ns: u64) {
    EXHAUSTION_LATCH.publish(owner_task_id, charged_ns);
}

/// Takes the window's published exhaustion after releasing the scheduler guard.
pub(super) fn take_latched_budget_exhaustion() -> Option<(u64, u64)> {
    EXHAUSTION_LATCH.take()
}

fn saturating_add(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}

/// A fixed upper bound keeps accounting allocation-free on the interrupt path.
/// Policy may admit fewer refills, but can never enlarge the kernel object.
pub(super) const MAX_SCHEDULING_CONTEXT_REFILLS: usize = 8;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Refill {
    eligible_ns: u64,
    amount_ns: u64,
}

/// Time-ordered sporadic-server replenishments.
///
/// A refill is dated one period after its usage began. When full, usage that
/// continues the newest entry's contiguous run joins it and keeps the run's
/// start; usage after a gap is merged at the later eligibility point. Neither
/// creates time, and a gap can only delay execution authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BoundedRefillQueue {
    entries: [Refill; MAX_SCHEDULING_CONTEXT_REFILLS],
    len: u8,
    capacity: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BudgetCounterScope {
    Context,
    Domain,
}

impl BudgetCounterScope {
    fn counters(self) -> &'static RuntimeCounterBank {
        match self {
            Self::Context => &CONTEXT_RUNTIME_COUNTERS,
            Self::Domain => &DOMAIN_RUNTIME_COUNTERS,
        }
    }
}

impl BoundedRefillQueue {
    fn new(capacity: u8) -> Option<Self> {
        if capacity == 0 || usize::from(capacity) > MAX_SCHEDULING_CONTEXT_REFILLS {
            return None;
        }
        Some(Self {
            entries: [Refill::default(); MAX_SCHEDULING_CONTEXT_REFILLS],
            len: 0,
            capacity,
        })
    }

    fn total_ns(&self) -> Option<u64> {
        self.entries[..usize::from(self.len)]
            .iter()
            .try_fold(0_u64, |total, refill| total.checked_add(refill.amount_ns))
    }

    fn push_conservative(&mut self, refill: Refill) -> bool {
        if refill.amount_ns == 0 {
            return true;
        }
        let len = usize::from(self.len);
        if len < usize::from(self.capacity) {
            let insertion = self.entries[..len]
                .iter()
                .position(|existing| refill.eligible_ns < existing.eligible_ns)
                .unwrap_or(len);
            self.entries.copy_within(insertion..len, insertion + 1);
            self.entries[insertion] = refill;
            self.len += 1;
            return true;
        }

        // Merge at the later eligibility point.  In particular, never merge
        // the newest amount into an earlier refill merely to preserve shape:
        // doing so would manufacture immediately consumable CPU authority.
        let latest = &mut self.entries[len - 1];
        let Some(amount_ns) = latest.amount_ns.checked_add(refill.amount_ns) else {
            return false;
        };
        // Usage that begins inside the newest entry's own usage window
        // [eligible - period, eligible - period + amount) continues that
        // window: the union is one contiguous run, and a sporadic server
        // returns a contiguous run as one refill one period after the run
        // began. Moving the run's start later instead (the rule for usage
        // after a gap, below) delayed a whole IPC burst by its own length:
        // thousands of handoff charges overflow eight entries, and everything
        // after the eighth waited a period past the end of the burst.
        if refill.eligible_ns <= latest.eligible_ns.saturating_add(latest.amount_ns) {
            latest.amount_ns = amount_ns;
            return true;
        }
        latest.eligible_ns = latest.eligible_ns.max(refill.eligible_ns);
        latest.amount_ns = amount_ns;
        true
    }

    fn pop_eligible(&mut self, now_ns: u64) -> Option<Refill> {
        if self.len == 0 || self.entries[0].eligible_ns > now_ns {
            return None;
        }
        let refill = self.entries[0];
        let len = usize::from(self.len);
        self.entries.copy_within(1..len, 0);
        self.entries[len - 1] = Refill::default();
        self.len -= 1;
        Some(refill)
    }

    fn next_eligible_ns(&self) -> Option<u64> {
        (self.len != 0).then_some(self.entries[0].eligible_ns)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SchedulingContextPolicy {
    pub(super) budget_ns: u64,
    pub(super) period_ns: u64,
    pub(super) refill_capacity: u8,
    pub(super) cpu_mask: u64,
    pub(super) criticality: u8,
    pub(super) domain: u64,
    pub(super) policy_epoch: u64,
    pub(super) timeout_endpoint_cap: u64,
}

impl SchedulingContextPolicy {
    #[cfg(test)]
    pub(super) const ABI_VERSION: u16 = 1;

    pub(super) const fn is_valid(self) -> bool {
        self.budget_ns != 0
            && self.period_ns != 0
            && self.budget_ns <= self.period_ns
            && self.refill_capacity != 0
            && (self.refill_capacity as usize) <= MAX_SCHEDULING_CONTEXT_REFILLS
            && self.cpu_mask != 0
            && self.domain != 0
            && self.policy_epoch != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BudgetState {
    policy: SchedulingContextPolicy,
    counter_scope: BudgetCounterScope,
    available_ns: u64,
    refills: BoundedRefillQueue,
    consumed_ns: u64,
    exhaustion_count: u64,
    refill_count: u64,
    overflow_merge_count: u64,
    timeout_fault: TimeoutFaultState,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TimeoutFaultState {
    count: u64,
    consumed_ns: u64,
    reply: u64,
    action: u64,
}

const TIMEOUT_ACTION_MISSING_HANDLER_THROTTLE: u64 = 1;
const TIMEOUT_ACTION_STALE_HANDLER_THROTTLE: u64 = 2;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct BudgetSnapshot {
    pub(super) available_ns: u64,
    pub(super) pending_refill_ns: u64,
    pub(super) next_eligible_ns: u64,
    pub(super) consumed_ns: u64,
    pub(super) exhaustion_count: u64,
    pub(super) refill_count: u64,
    pub(super) overflow_merge_count: u64,
    pub(super) timeout_fault_count: u64,
    pub(super) timeout_fault_consumed_ns: u64,
    pub(super) timeout_fault_reply: u64,
    pub(super) timeout_fault_action: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ChargeOutcome {
    pub(super) charged_ns: u64,
    pub(super) overrun_ns: u64,
    pub(super) exhausted: bool,
}

impl BudgetState {
    pub(super) fn admitted(
        policy: SchedulingContextPolicy,
        counter_scope: BudgetCounterScope,
    ) -> Option<Self> {
        if !policy.is_valid() {
            return None;
        }
        Some(Self {
            policy,
            counter_scope,
            available_ns: policy.budget_ns,
            refills: BoundedRefillQueue::new(policy.refill_capacity)?,
            consumed_ns: 0,
            exhaustion_count: 0,
            refill_count: 0,
            overflow_merge_count: 0,
            timeout_fault: TimeoutFaultState::default(),
        })
    }

    pub(super) fn replenish(&mut self, now_ns: u64) -> bool {
        self.replenish_inner(now_ns, true)
    }

    fn replenish_inner(&mut self, now_ns: u64, record_counters: bool) -> bool {
        let counters = self.counter_scope.counters();
        while let Some(refill) = self.refills.pop_eligible(now_ns) {
            let Some(available_ns) = self.available_ns.checked_add(refill.amount_ns) else {
                return false;
            };
            if available_ns > self.policy.budget_ns {
                return false;
            }
            self.available_ns = available_ns;
            self.refill_count = self.refill_count.saturating_add(1);
            if record_counters {
                saturating_add(&counters.refill_ns, refill.amount_ns);
                saturating_add(&counters.refills, 1);
            }
        }
        true
    }

    /// Checks the complete bounded charge transaction without mutating this
    /// budget or its diagnostic counters. Paired context/domain charging uses
    /// this to reject before either side is committed.
    pub(super) fn can_charge(&self, now_ns: u64, elapsed_ns: u64) -> bool {
        let mut planned = *self;
        planned.charge_inner(now_ns, elapsed_ns, false).is_some()
    }

    pub(super) fn charge(&mut self, now_ns: u64, elapsed_ns: u64) -> Option<ChargeOutcome> {
        self.charge_inner(now_ns, elapsed_ns, true)
    }

    fn charge_inner(
        &mut self,
        now_ns: u64,
        elapsed_ns: u64,
        record_counters: bool,
    ) -> Option<ChargeOutcome> {
        if !self.replenish_inner(now_ns, record_counters) {
            return None;
        }
        let counters = self.counter_scope.counters();
        if self.policy.budget_ns == self.policy.period_ns {
            // A 100%-share (budget == period) per-CPU/context budget can never
            // overconsume its single-CPU share through sub-period preemption hops;
            // pushing each hop into the 8-slot refill queue would merge gaps
            // forward up to `now + period` and falsely starve runnable threads.
            let charged_ns = elapsed_ns.min(self.available_ns);
            let overrun_ns = elapsed_ns - charged_ns;
            self.consumed_ns = self.consumed_ns.checked_add(charged_ns)?;
            self.available_ns = self.policy.budget_ns;
            if record_counters {
                saturating_add(&counters.charged_ns, charged_ns);
                saturating_add(&counters.overrun_ns, overrun_ns);
            }
            return Some(ChargeOutcome {
                charged_ns,
                overrun_ns,
                exhausted: false,
            });
        }
        let charged_ns = elapsed_ns.min(self.available_ns);
        let overrun_ns = elapsed_ns - charged_ns;
        let next_consumed_ns = self.consumed_ns.checked_add(charged_ns)?;
        let refill = if charged_ns != 0 {
            // Sporadic-server rule: consumed time returns one period after the
            // consumption BEGAN. Charges settle at scheduler turns, and a
            // synchronous IPC handoff chain makes one interval span many
            // milliseconds; dating the refill from the settlement instead made
            // every such interval wait an extra interval, a full period of
            // forced idleness after each exhaustion.
            Some(Refill {
                eligible_ns: now_ns
                    .saturating_sub(elapsed_ns)
                    .checked_add(self.policy.period_ns)?,
                amount_ns: charged_ns,
            })
        } else {
            None
        };
        if let Some(refill) = refill {
            let was_full = self.refills.len == self.refills.capacity;
            if !self.refills.push_conservative(refill) {
                return None;
            }
            if was_full {
                self.overflow_merge_count = self.overflow_merge_count.saturating_add(1);
                if record_counters {
                    saturating_add(&counters.overflow_merges, 1);
                }
            }
        }
        self.available_ns -= charged_ns;
        self.consumed_ns = next_consumed_ns;
        let exhausted = self.available_ns == 0;
        if exhausted && charged_ns != 0 {
            self.exhaustion_count = self.exhaustion_count.saturating_add(1);
            if record_counters {
                saturating_add(&counters.exhaustions, 1);
            }
        }
        if record_counters {
            saturating_add(&counters.charged_ns, charged_ns);
            saturating_add(&counters.overrun_ns, overrun_ns);
        }
        Some(ChargeOutcome {
            charged_ns,
            overrun_ns,
            exhausted,
        })
    }

    #[cfg(test)]
    fn conserved_ns(&self) -> Option<u64> {
        self.available_ns.checked_add(self.refills.total_ns()?)
    }

    pub(super) fn next_eligible_ns(&self) -> Option<u64> {
        self.refills.next_eligible_ns()
    }

    /// Change domain metadata, not the thread's existing sporadic-server cap.
    /// Switching a partially spent context to the domain's 100%-share fast
    /// path would both restore full credit and later pay its pending refills.
    pub(super) fn set_policy_preserving_usage(
        &mut self,
        policy: SchedulingContextPolicy,
    ) -> bool {
        self.set_policy_preserving_usage_with_criticality(policy, 0)
    }

    pub(super) fn set_policy_preserving_usage_with_criticality(
        &mut self,
        policy: SchedulingContextPolicy,
        expected_criticality: u8,
    ) -> bool {
        if !policy.is_valid()
            || policy.criticality != expected_criticality
            || policy.period_ns != self.policy.period_ns
            || policy.budget_ns < self.policy.budget_ns
            || policy.refill_capacity < self.policy.refill_capacity
        {
            return false;
        }
        let Some(pending) = self.refills.total_ns() else {
            return false;
        };
        let Some(total) = self.available_ns.checked_add(pending) else {
            return false;
        };
        if total != self.policy.budget_ns {
            return false;
        }
        self.policy = SchedulingContextPolicy {
            budget_ns: self.policy.budget_ns,
            refill_capacity: self.policy.refill_capacity,
            ..policy
        };
        true
    }

    pub(super) fn is_eligible(&self, now_ns: u64) -> bool {
        self.available_ns != 0
            || self
                .next_eligible_ns()
                .is_some_and(|eligible_ns| eligible_ns <= now_ns)
    }

    pub(super) fn available(&self) -> bool {
        self.available_ns != 0
    }

    pub(super) fn snapshot(&self) -> Option<BudgetSnapshot> {
        Some(BudgetSnapshot {
            available_ns: self.available_ns,
            pending_refill_ns: self.refills.total_ns()?,
            next_eligible_ns: self.next_eligible_ns().unwrap_or(0),
            consumed_ns: self.consumed_ns,
            exhaustion_count: self.exhaustion_count,
            refill_count: self.refill_count,
            overflow_merge_count: self.overflow_merge_count,
            timeout_fault_count: self.timeout_fault.count,
            timeout_fault_consumed_ns: self.timeout_fault.consumed_ns,
            timeout_fault_reply: self.timeout_fault.reply,
            timeout_fault_action: self.timeout_fault.action,
        })
    }

    pub(super) fn record_timeout_fault(&mut self, reply: u64) {
        self.timeout_fault = TimeoutFaultState {
            count: self.timeout_fault.count.saturating_add(1),
            consumed_ns: self.consumed_ns,
            reply,
            // Endpoint delivery is deliberately one-shot. A zero endpoint is
            // an explicit missing handler; a nonzero endpoint that cannot be
            // resolved here is stale. Both take the bounded throttle path
            // until the already-scheduled refill and are never retried.
            action: if self.policy.timeout_endpoint_cap == 0 {
                TIMEOUT_ACTION_MISSING_HANDLER_THROTTLE
            } else {
                TIMEOUT_ACTION_STALE_HANDLER_THROTTLE
            },
        };
    }
}

pub(super) const MAX_SCHEDULING_DOMAINS: usize = 64;
/// Leave at least ten percent of every admitted CPU for ordinary work,
/// interrupt service, and bounded accounting overhead. Deadline admission is
/// conservative: each domain ratio is rounded upward before summation.
pub(super) const DEADLINE_UTILIZATION_LIMIT_PPM: u64 = 900_000;

pub(super) fn deadline_utilization_ppm(policy: SchedulingContextPolicy) -> Option<u64> {
    let scaled = u128::from(policy.budget_ns).checked_mul(1_000_000)?;
    let rounded = scaled.checked_add(u128::from(policy.period_ns).checked_sub(1)?)?;
    u64::try_from(rounded / u128::from(policy.period_ns)).ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SchedulingDomainState {
    policy: SchedulingContextPolicy,
    generation: u32,
}

impl SchedulingDomainState {
    pub(super) fn admitted(policy: SchedulingContextPolicy, generation: u32) -> Option<Self> {
        (policy.is_valid() && generation != 0).then_some(Self { policy, generation })
    }

    pub(super) const fn domain(self) -> u64 {
        self.policy.domain
    }

    pub(super) const fn policy(self) -> SchedulingContextPolicy {
        self.policy
    }

    pub(super) const fn generation(self) -> u32 {
        self.generation
    }

}

/// Why a domain refused to fund a dispatch it had already been admitted for.
///
/// A discriminant rather than a message: the refusal is latched inside the
/// scheduler guard and rendered outside it, and a `&'static str` would have to
/// survive that boundary in a static slot for no gain over one number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DomainRefusalCause {
    Policy = 1,
    RefillRefused = 3,
    EmptyNoRefill = 4,
    EmptyRefillPending = 5,
    ConservationRefused = 6,
}

/// The most recent refusal, plus how many happened, for the profile drain.
/// Packed into one word so the render sees a coherent pair.
static DOMAIN_BUDGET_REFUSAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DOMAIN_BUDGET_REFUSAL_DOMAIN: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static DOMAIN_BUDGET_REFUSALS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Records the refused policy domain ID alongside the packed refusal slot/cause.
pub(super) fn latch_domain_budget_refusal_domain(domain: u64) {
    // ORDERING: Relaxed; diagnostic companion drained with the refusal window.
    DOMAIN_BUDGET_REFUSAL_DOMAIN.store(domain, core::sync::atomic::Ordering::Relaxed);
}

/// Records one refusal from inside the scheduler guard.
pub(super) fn latch_domain_budget_refusal(
    slot: usize,
    domain_slot: usize,
    cause: DomainRefusalCause,
) {
    // ORDERING: Relaxed; a diagnostic pair drained once per profile window.
    DOMAIN_BUDGET_REFUSAL.store(
        ((slot as u64) << 32) | ((domain_slot as u64) << 8) | cause as u64,
        core::sync::atomic::Ordering::Relaxed,
    );
    DOMAIN_BUDGET_REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// Takes the last refused policy domain ID latched for the profile window.
pub(in crate::multitask) fn take_domain_budget_refusal_domain() -> u64 {
    DOMAIN_BUDGET_REFUSAL_DOMAIN.swap(0, core::sync::atomic::Ordering::Relaxed)
}

/// Takes the window's refusal count and its last exact refusal, if any.
pub(in crate::multitask) fn take_domain_budget_refusal_window() -> Option<(u64, u64)> {
    let refusals = DOMAIN_BUDGET_REFUSALS.swap(0, core::sync::atomic::Ordering::Relaxed);
    (refusals != 0).then(|| {
        (
            refusals,
            DOMAIN_BUDGET_REFUSAL.swap(0, core::sync::atomic::Ordering::Relaxed),
        )
    })
}


#[derive(Clone, Copy)]
pub(super) struct SchedulingContext {
    identity: ObjectIdentity,
    bound_task: u64,
    policy: Option<SchedulingContextPolicy>,
    domain_slot: Option<u16>,
    domain_generation: Option<u32>,
}

impl SchedulingContext {
    /// The identity a scheduling context bound to `task_id` in `slot` has.
    ///
    /// Custody is decided entirely by this pair, so a reader that already
    /// knows the live slot/task binding can settle a custody claim without
    /// reading the stored context. Both the binding site below and that reader
    /// derive the value here so the two can never drift apart.
    pub(super) fn derived_identity(slot: usize, task_id: u64) -> Option<ObjectIdentity> {
        ObjectIdentity::new(
            ObjectOwner::Ps,
            ObjectKind::SchedulingContext,
            u64::try_from(slot).ok()?.checked_add(1)?,
            task_id.checked_add(1)?,
        )
    }

    pub(super) fn bind(slot: usize, task_id: u64) -> Self {
        let Some(identity) = Self::derived_identity(slot, task_id) else {
            panic!("scheduler::scheduling_context: live task requires nonzero scheduling-context identity (slot={slot}, id={task_id})");
        };
        Self {
            identity,
            bound_task: task_id,
            // Runnable publication will switch this to an admitted policy in
            // the same transaction.  Keeping identity construction separate
            // prevents the legacy weight field from being reinterpreted as
            // temporal authority while the versioned rootd ABI is connected.
            policy: None,
            domain_slot: None,
            domain_generation: None,
        }
    }

    pub(super) fn admit(
        &mut self,
        policy: SchedulingContextPolicy,
        domain_slot: usize,
        domain_generation: u32,
    ) -> bool {
        let Ok(domain_slot) = u16::try_from(domain_slot) else {
            return false;
        };
        let Some(slot) = self
            .identity
            .slot()
            .checked_sub(1)
            .and_then(|slot| usize::try_from(slot).ok())
        else {
            return false;
        };
        if domain_generation == 0
            || !super::scheduling_runtime::initialize(
                slot,
                self.identity,
                policy,
                domain_slot,
                domain_generation,
            )
        {
            return false;
        }
        self.policy = Some(policy);
        self.domain_slot = Some(domain_slot);
        self.domain_generation = Some(domain_generation);
        true
    }

    pub(super) fn rebind_admitted(
        &mut self,
        expected: ObjectIdentity,
        policy: SchedulingContextPolicy,
        domain_slot: usize,
        domain_generation: u32,
    ) -> bool {
        let Ok(domain_slot) = u16::try_from(domain_slot) else {
            return false;
        };
        if self.identity != expected || domain_generation == 0 {
            return false;
        }
        self.policy = Some(policy);
        self.domain_slot = Some(domain_slot);
        self.domain_generation = Some(domain_generation);
        true
    }

    #[cfg(test)]
    pub(super) const fn is_budgeted(self) -> bool {
        self.policy.is_some()
    }

    #[cfg(test)]
    pub(super) fn allows_cpu(self, cpu: usize) -> bool {
        self.policy.is_none_or(|policy| {
            u32::try_from(cpu)
                .ok()
                .and_then(|cpu| 1_u64.checked_shl(cpu))
                .is_some_and(|bit| policy.cpu_mask & bit != 0)
        })
    }




    pub(super) const fn identity(self) -> ObjectIdentity {
        self.identity
    }

    pub(super) fn policy(self) -> Option<SchedulingContextPolicy> {
        self.policy
    }

    pub(super) fn domain_slot(self) -> Option<usize> {
        self.domain_slot.map(usize::from)
    }

    pub(super) const fn domain_generation(self) -> Option<u32> {
        self.domain_generation
    }

    #[cfg(test)]
    pub(super) fn runtime_snapshot(self) -> Option<BudgetSnapshot> {
        let policy = self.policy?;
        super::scheduling_runtime::runtime_snapshot(
            usize::try_from(self.identity.slot() - 1).expect("context slot exceeds usize"),
            self.identity,
            policy,
        )
    }

    pub(super) const fn is_bound_to(self, task_id: u64) -> bool {
        self.bound_task == task_id
    }
}

const _SCHEDULING_CONTEXT_NON_TEST_END: () = ();

#[cfg(test)]
mod exhaustion_latch_tests {
    use super::{latch_budget_exhaustion, take_latched_budget_exhaustion};

    #[test]
    fn unpublished_or_reader_owned_latch_cannot_be_taken_or_overwritten() {
        use super::{ExhaustionLatch, LATCH_EMPTY, LATCH_READING, LATCH_READY, LATCH_WRITING};
        use core::sync::atomic::Ordering;

        let latch = ExhaustionLatch::new();
        latch.state.store(LATCH_WRITING, Ordering::Relaxed);
        latch.owner.store(42, Ordering::Relaxed);
        assert_eq!(latch.take(), None);
        latch.publish(99, 99);
        latch.charged_ns.store(7, Ordering::Relaxed);
        latch.state.store(LATCH_READY, Ordering::Release);
        assert_eq!(latch.take(), Some((42, 7)));
        latch.state.store(LATCH_READING, Ordering::Relaxed);
        latch.publish(99, 99);
        assert_eq!(latch.state.load(Ordering::Relaxed), LATCH_READING);
        latch.state.store(LATCH_EMPTY, Ordering::Release);
        latch.publish(5, 6);
        assert_eq!(latch.take(), Some((5, 6)));
    }

    /// The latch exists so a budget exhaustion is never rendered to the debug
    /// sink from inside the global scheduler guard. It must therefore keep the
    /// first event of a window and refuse to grow, and it must hand the exact
    /// pair to the drain exactly once.
    #[test]
    fn the_first_exhaustion_of_a_window_is_kept_and_taken_once() {
        // Another window's leftover would make this witness order-dependent.
        let _ = take_latched_budget_exhaustion();
        latch_budget_exhaustion(0x4242, 7_000);
        // A throttled context reaches the charge on every scheduling attempt;
        // the later events are counted by the drained counter bank, not
        // latched, so none of them can displace the first.
        latch_budget_exhaustion(0x9999, 1);
        assert_eq!(take_latched_budget_exhaustion(), Some((0x4242, 7_000)));
        assert_eq!(take_latched_budget_exhaustion(), None);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BudgetCounterScope, BudgetRuntimeCounters, BudgetState, DomainRefusalCause, Refill,
        SchedulingContext, SchedulingContextPolicy, drain_runtime_counters,
    };

    /// The unlocked custody and call-admission readers reconstruct a bound
    /// context's identity from the slot and task alone rather than reading the
    /// catalog. That is only sound while binding derives it the same way, so
    /// the equivalence is a test rather than a comment.
    #[test]
    fn a_bound_context_identity_is_exactly_its_derived_identity() {
        for (slot, task_id) in [
            (0_usize, 0_u64),
            (1, 7),
            (63, 4_097),
            (127, u32::MAX as u64),
        ] {
            assert_eq!(
                Some(SchedulingContext::bind(slot, task_id).identity()),
                SchedulingContext::derived_identity(slot, task_id),
            );
            assert!(SchedulingContext::bind(slot, task_id).is_bound_to(task_id));
        }
        // A different slot or task can never produce the same identity, which
        // is what makes an unlocked reader's revalidation exact.
        assert_ne!(
            SchedulingContext::derived_identity(3, 9),
            SchedulingContext::derived_identity(4, 9),
        );
        assert_ne!(
            SchedulingContext::derived_identity(3, 9),
            SchedulingContext::derived_identity(3, 10),
        );
    }

    fn policy(refill_capacity: u8) -> SchedulingContextPolicy {
        SchedulingContextPolicy {
            budget_ns: 4_000,
            period_ns: 10_000,
            refill_capacity,
            cpu_mask: 1,
            criticality: 1,
            domain: 7,
            policy_epoch: 3,
            timeout_endpoint_cap: 0,
        }
    }

    include!("scheduling_context/published_budget_tests.rs");

    #[test]
    fn boot_task_zero_label_receives_nonzero_object_generation() {
        let context = SchedulingContext::bind(0, 0);
        assert!(context.is_bound_to(0));
        assert_eq!(context.identity().slot(), 1);
        assert_eq!(context.identity().generation(), 1);
    }

    #[test]
    fn invalid_policy_never_mints_budget() {
        let mut invalid = policy(2);
        invalid.budget_ns = invalid.period_ns + 1;
        assert!(BudgetState::admitted(invalid, BudgetCounterScope::Context).is_none());
        invalid = policy(0);
        assert!(BudgetState::admitted(invalid, BudgetCounterScope::Context).is_none());

        let mut full = policy(2);
        full.budget_ns = full.period_ns;
        assert!(BudgetState::admitted(full, BudgetCounterScope::Context).is_some());
    }

    #[test]
    fn consumption_and_refill_conserve_exact_budget() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(4), BudgetCounterScope::Context).expect("valid policy");
        let outcome = state.charge(1_600, 1_500).expect("bounded charge");
        assert_eq!(outcome.charged_ns, 1_500);
        assert_eq!(outcome.overrun_ns, 0);
        assert_eq!(state.conserved_ns(), Some(4_000));
        assert_eq!(state.next_eligible_ns(), Some(10_100));
        assert!(state.replenish(10_099));
        assert_eq!(state.available_ns, 2_500);
        assert!(state.replenish(10_100));
        assert_eq!(state.available_ns, 4_000);
        assert_eq!(state.conserved_ns(), Some(4_000));
    }

    #[test]
    fn abandoned_dispatch_preparation_only_matures_due_refills() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        for scope in [BudgetCounterScope::Context, BudgetCounterScope::Domain] {
            let mut state = BudgetState::admitted(policy(4), scope).expect("valid policy");
            assert!(state.charge(4_100, 4_000).is_some());
            assert_eq!(state.available_ns, 0);
            assert_eq!(state.next_eligible_ns(), Some(10_100));

            // A selected owner may be republished before the final claim.
            // The scheduler then abandons this choice for current/idle; the
            // budget preparation must not charge unexecuted runtime or make
            // repeated preparation grow the available budget.
            assert!(state.replenish(10_100));
            assert_eq!(state.available_ns, 4_000);
            assert_eq!(state.conserved_ns(), Some(4_000));
            assert!(state.replenish(10_100));
            assert_eq!(state.available_ns, 4_000);
            assert_eq!(state.conserved_ns(), Some(4_000));
        }
    }

    #[test]
    fn immutable_budget_refill_cannot_reverse_an_earlier_and_later_admission() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(4), BudgetCounterScope::Context).expect("valid policy");
        assert!(state.charge(4_100, 4_000).is_some());
        assert_eq!(state.available_ns, 0);
        assert_eq!(state.next_eligible_ns(), Some(10_100));
        // A due refill can make a *later* catalog scan eligible after an
        // earlier local scan refused it, not the opposite. An observed later
        // ContextBudget denial with earlier local admission therefore needs
        // changed state, different context ownership, or a stale trace.
        assert!(!state.is_eligible(10_099));
        assert!(state.is_eligible(10_100));
        assert!(!state.is_eligible(10_099));
    }

    /// A CPU-bound task that runs whenever it holds budget and settles in
    /// random-sized intervals, with random idle gaps. Whatever the refill queue
    /// merges: credit is conserved, the queue stays time-ordered, and no window
    /// of one period contains more consumption than the budget plus one settled
    /// interval. That slack is the tick-granular enforcement point itself: a
    /// settlement replenishes at the interval's end, so a refill that became
    /// eligible mid-interval funds the tail that ran after the previous budget
    /// was spent. Consumption is counted where it happened -- the charged part
    /// of a settled interval is its first part; the rest is uncredited overrun.
    #[test]
    fn refill_queue_conserves_credit_and_never_hands_out_early_authority() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        const BUDGET: u64 = 4_000;
        const PERIOD: u64 = 10_000;
        const MAX_INTERVAL: u64 = 1_500;
        for capacity in [1_u8, 2, 3, 8] {
            for seed in 1_u64..=12 {
                let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let mut next = move || {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state
                };
                let mut budget = BudgetState::admitted(policy(capacity), BudgetCounterScope::Context)
                    .expect("valid policy");
                let mut now = 0_u64;
                // Where the credited consumption actually ran: [start, start + charged).
                let mut consumed = [(0_u64, 0_u64); 1_500];
                let mut consumed_len = 0;
                for _ in 0..1_500 {
                    assert!(budget.replenish(now));
                    if budget.available_ns == 0 {
                        // Idle until the next refill is eligible.
                        now = budget.next_eligible_ns().expect("empty budget has a refill").max(now);
                        continue;
                    }
                    if next() % 4 == 0 {
                        now += next() % 3_000;
                        assert!(budget.replenish(now));
                    }
                    let elapsed = 1 + next() % MAX_INTERVAL;
                    let start = now;
                    now += elapsed;
                    let outcome = budget.charge(now, elapsed).expect("bounded charge");
                    assert!(outcome.charged_ns <= elapsed);
                    if outcome.charged_ns != 0 {
                        consumed[consumed_len] = (start, start + outcome.charged_ns);
                        consumed_len += 1;
                    }
                    assert_eq!(budget.conserved_ns(), Some(BUDGET), "credit not conserved");
                    let entries = &budget.refills.entries[..usize::from(budget.refills.len)];
                    assert!(
                        entries.windows(2).all(|pair| pair[0].eligible_ns <= pair[1].eligible_ns),
                        "refill queue lost time order: {entries:?}"
                    );
                }
                let consumed = &consumed[..consumed_len];
                for &(_, window_end) in consumed {
                    let window_start = window_end.saturating_sub(PERIOD);
                    let in_window: u64 = consumed
                        .iter()
                        .map(|&(lo, hi)| hi.min(window_end).saturating_sub(lo.max(window_start)))
                        .sum();
                    assert!(
                        in_window <= BUDGET + MAX_INTERVAL,
                        "capacity {capacity} seed {seed}: {in_window} ns consumed in one period"
                    );
                }
            }
        }
    }

    #[test]
    fn long_settlement_interval_replenishes_from_its_start() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(4), BudgetCounterScope::Context).expect("valid policy");
        // A synchronous IPC handoff chain settles one interval of 12_000 ns
        // against a 4_000 ns budget and a 10_000 ns period. The consumption
        // began at time 0, so it returns at 10_000, not one period after the
        // settlement at 22_000.
        let outcome = state.charge(12_000, 12_000).expect("bounded charge");
        assert_eq!(outcome.charged_ns, 4_000);
        assert_eq!(outcome.overrun_ns, 8_000);
        assert!(outcome.exhausted);
        assert_eq!(state.next_eligible_ns(), Some(10_000));
        assert!(state.is_eligible(12_000));
        assert!(!state.is_eligible(9_999));
        assert_eq!(state.conserved_ns(), Some(4_000));
    }

    #[test]
    fn contiguous_overflow_keeps_the_run_start_but_a_gap_still_moves_authority_later() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(2), BudgetCounterScope::Context).expect("valid policy");
        // Back-to-back usage [0,1000), [1000,2000), [2000,3000): one run.
        assert!(state.charge(1_000, 1_000).is_some());
        assert!(state.charge(2_000, 1_000).is_some());
        assert!(state.charge(3_000, 1_000).is_some());
        assert_eq!(state.refills.len, 2);
        assert_eq!(
            state.refills.entries[1],
            Refill {
                eligible_ns: 11_000,
                amount_ns: 2_000
            }
        );
        // Usage after a gap [5000,6000) starts outside the run [1000,3000).
        let mut gapped =
            BudgetState::admitted(policy(2), BudgetCounterScope::Context).expect("valid policy");
        assert!(gapped.charge(1_000, 1_000).is_some());
        assert!(gapped.charge(2_000, 1_000).is_some());
        assert!(gapped.charge(6_000, 1_000).is_some());
        assert_eq!(
            gapped.refills.entries[1],
            Refill {
                eligible_ns: 15_000,
                amount_ns: 2_000
            }
        );
        assert_eq!(gapped.conserved_ns(), Some(4_000));
    }

    #[test]
    fn refill_overflow_moves_authority_later_without_creating_time() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(2), BudgetCounterScope::Context).expect("valid policy");
        assert!(state.charge(1_100, 1_000).is_some());
        assert!(state.charge(1_200, 1_000).is_some());
        // Usage after a gap starts outside the newest run.
        assert!(state.charge(5_300, 1_000).is_some());
        assert_eq!(state.refills.len, 2);
        assert_eq!(
            state.refills.entries[0],
            Refill {
                eligible_ns: 10_100,
                amount_ns: 1_000
            }
        );
        assert_eq!(
            state.refills.entries[1],
            Refill {
                eligible_ns: 14_300,
                amount_ns: 2_000
            }
        );
        assert_eq!(state.overflow_merge_count, 1);
        assert_eq!(state.conserved_ns(), Some(4_000));
        assert!(state.replenish(10_200));
        assert_eq!(state.available_ns, 2_000);
        assert_eq!(state.available_ns, 2_000);
        assert!(state.replenish(14_300));
        assert_eq!(state.available_ns, 4_000);
    }

    #[test]
    fn exhaustion_reports_tick_overrun_without_refunding_it() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(2), BudgetCounterScope::Context).expect("valid policy");
        let outcome = state.charge(55, 5_000).expect("bounded charge");
        assert_eq!(outcome.charged_ns, 4_000);
        assert_eq!(outcome.overrun_ns, 1_000);
        assert!(outcome.exhausted);
        assert_eq!(state.conserved_ns(), Some(4_000));
        assert_eq!(state.exhaustion_count, 1);
    }

    #[test]
    fn timeout_fault_is_one_shot_observable_and_never_retried() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let mut state =
            BudgetState::admitted(policy(2), BudgetCounterScope::Context).expect("valid policy");
        assert!(state.charge(55, 5_000).is_some());
        state.record_timeout_fault(77);
        let fault = state.snapshot().expect("timeout fault snapshot");
        assert_eq!(fault.timeout_fault_count, 1);
        assert_eq!(fault.timeout_fault_consumed_ns, 4_000);
        assert_eq!(fault.timeout_fault_reply, 77);
        assert_eq!(fault.timeout_fault_action, 1);

        let mut stale_handler = policy(2);
        stale_handler.timeout_endpoint_cap = 99;
        let mut state = BudgetState::admitted(stale_handler, BudgetCounterScope::Context)
            .expect("valid stale-handler policy");
        assert!(state.charge(55, 5_000).is_some());
        state.record_timeout_fault(88);
        assert_eq!(
            state
                .snapshot()
                .expect("stale handler timeout snapshot")
                .timeout_fault_action,
            2
        );
    }

    #[test]
    fn domain_budget_is_shared_across_independent_task_charges() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        super::super::scheduling_runtime::reset_for_test();
        let _ = drain_runtime_counters();
        let policy = policy(4);
        let generation = super::super::scheduling_runtime::initialize_domain(63, policy)
            .expect("domain admission");
        let first = super::super::scheduling_runtime::charge_domain_runtime(
            63, generation, policy, 0, 2_600, 2_500,
        )
        .expect("first charge");
        let second = super::super::scheduling_runtime::charge_domain_runtime(
            63, generation, policy, 0, 2_700, 2_500,
        )
        .expect("second charge");
        assert_eq!(first.charged_ns, 2_500);
        assert_eq!(second.charged_ns, 1_500);
        assert_eq!(second.overrun_ns, 1_000);
        assert!(second.exhausted);
        let counters = drain_runtime_counters();
        assert_eq!(counters.context, BudgetRuntimeCounters::default());
        assert_eq!(counters.domain.charged_ns, 4_000);
        assert_eq!(counters.domain.overrun_ns, 1_000);
        assert_eq!(counters.domain.exhaustions, 1);
        assert!(!super::super::scheduling_runtime::domain_is_eligible(
            63, generation, policy, 0, 10_099
        ));
        assert!(super::super::scheduling_runtime::domain_is_eligible(
            63, generation, policy, 0, 10_100
        ));
    }

    #[test]
    fn paired_context_domain_charge_commits_the_same_interval_to_both_cells() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        super::super::scheduling_runtime::reset_for_test();
        let context_slot = 60;
        let domain_slot = 61;
        let policy = policy(2);
        let domain_generation =
            super::super::scheduling_runtime::initialize_domain(domain_slot, policy)
                .expect("domain admission");
        let mut context = SchedulingContext::bind(context_slot, 0xabc);
        assert!(context.admit(policy, domain_slot, domain_generation));
        let (context_outcome, domain_outcome) = super::super::scheduling_runtime::charge_pair(
            context_slot,
            context.identity(),
            policy,
            domain_slot,
            domain_generation,
            0,
            100,
            1_500,
        )
        .expect("paired charge");
        assert_eq!(context_outcome, domain_outcome);
        assert_eq!(
            context
                .runtime_snapshot()
                .expect("context snapshot")
                .consumed_ns,
            super::super::scheduling_runtime::domain_snapshot(
                domain_slot,
                domain_generation,
                policy,
            )
            .expect("domain snapshot")
            .consumed_ns,
        );
    }

    #[test]
    fn stale_domain_generation_cannot_charge_a_reused_runtime_cell() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        super::super::scheduling_runtime::reset_for_test();
        let slot = 62;
        let old_policy = policy(2);
        let old_generation = super::super::scheduling_runtime::initialize_domain(slot, old_policy)
            .expect("old domain admission");
        let mut replacement = old_policy;
        replacement.policy_epoch = old_policy.policy_epoch + 1;
        let new_generation = super::super::scheduling_runtime::replace_domain(
            slot,
            old_policy,
            old_generation,
            replacement,
        )
        .expect("domain replacement");
        assert_ne!(old_generation, new_generation);
        assert!(
            super::super::scheduling_runtime::charge_domain_runtime(
                slot,
                old_generation,
                old_policy,
                0,
                100,
                1,
            )
            .is_none()
        );
        assert!(
            super::super::scheduling_runtime::domain_snapshot(slot, old_generation, old_policy,)
                .is_none()
        );
        assert!(
            super::super::scheduling_runtime::charge_domain_runtime(
                slot,
                new_generation,
                replacement,
                0,
                100,
                1,
            )
            .is_some()
        );
    }

    #[test]
    fn context_admission_is_explicit_and_versioned() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        super::super::scheduling_runtime::reset_for_test();
        let mut context = SchedulingContext::bind(2, 9);
        assert!(context.policy().is_none());
        assert!(!context.is_budgeted());
        assert!(!context.admit(policy(3), 1, 1)); // absent domain is not membership
        let generation = super::super::scheduling_runtime::initialize_domain(1, policy(3))
            .expect("real domain admission");
        assert!(context.admit(policy(3), 1, generation));
        assert!(context.is_budgeted());
        assert_eq!(context.domain_slot(), Some(1));
        assert!(context.allows_cpu(0));
        assert!(!context.allows_cpu(1));
        let budget = context.runtime_snapshot().expect("admitted budget");
        assert_eq!(budget.available_ns, policy(3).budget_ns);
        assert_eq!(context.policy().expect("admitted policy").policy_epoch, 3);
        assert_eq!(SchedulingContextPolicy::ABI_VERSION, 1);
    }

    #[test]
    fn full_share_budget_conserves_credit_without_refill_throttling() {
        let _runtime = super::super::scheduling_runtime::test_serial_guard();
        let full_share = SchedulingContextPolicy {
            budget_ns: 10_000_000,
            period_ns: 10_000_000,
            refill_capacity: 8,
            cpu_mask: 0xff,
            criticality: 0,
            domain: 1,
            policy_epoch: 1,
            timeout_endpoint_cap: 0,
        };
        let mut state =
            BudgetState::admitted(full_share, BudgetCounterScope::Domain).expect("valid policy");
        let mut now_ns = 1_000_000_000_u64;
        for _ in 0..32 {
            let outcome = state.charge(now_ns, 5_000).expect("bounded charge");
            assert_eq!(outcome.charged_ns, 5_000);
            assert_eq!(outcome.overrun_ns, 0);
            assert!(!outcome.exhausted);
            assert_eq!(state.conserved_ns(), Some(full_share.budget_ns));
            assert!(state.is_eligible(now_ns));
            now_ns += 50_000;
        }
        assert_eq!(state.exhaustion_count, 0);
        assert_eq!(state.overflow_merge_count, 0);
    }

    #[test]
    fn failed_charge_on_refill_overflow_preserves_budget_conservation() {
        let pol = policy(4);
        let mut state =
            BudgetState::admitted(pol, BudgetCounterScope::Context).expect("valid policy");
        let before = state;
        // `now_ns - elapsed_ns + period_ns` overflows u64, so the charge must fail
        // without debiting `available_ns` or leaking conserved budget.
        assert!(state.charge(u64::MAX, 100).is_none());
        assert_eq!(state.available_ns, before.available_ns);
        assert_eq!(state.consumed_ns, before.consumed_ns);
        assert_eq!(state.conserved_ns(), Some(pol.budget_ns));
    }
}
