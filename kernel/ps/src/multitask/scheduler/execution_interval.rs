//! Owner: CPU-local once-consumed execution and original funding custody.
//! Boundary: original frame claim/CPU turn -> active grant -> architecture/return.
//! Lifecycle: successful claim moves its non-Copy funding directly; settle once.
//! Concurrency: retained allocation/execution banks exclude reuse through return;
//! Context/Domain pins keep funder/reply identities through cancellation or charge.
//! Failure: refused preclaim funding drops outside leaves; no preparation mailbox.
//! Forbidden: scalar postclaim donor lookup, Scheduler opener, local clock across CPUs.
//! Evidence: physical root/claim/turn/bank tests; cold/native projections are not
//! complete joint guard-deletion refinement or hardware/register/RSP acceptance.
use super::scheduling_runtime::FundingPin;
use super::{current_identity, donation_ledger, local_dispatch, runqueue, scheduling_runtime};
use nucleus_core::util::lockdep::MAX_TRACKED_CPUS;
#[cfg(test)]
use nucleus_core::util::lockdep::LockClass;
#[cfg(test)]
use crate::multitask::irq_leaf::IrqLeaf;

mod transition;
use transition::{ExecutionInterval as GenericInterval, IntervalCell as GenericCell};
pub(super) type ExecutionInterval = GenericInterval<FundingPin>;
type IntervalCell = GenericCell<FundingPin>;
pub(super) type ConsumedInterval = transition::ConsumedInterval<FundingPin>;

impl ExecutionInterval {
    pub(super) fn charge(
        self,
        now_ns: u64,
        elapsed_ns: u64,
    ) -> Option<(u64, super::scheduling_context::ChargeOutcome)> {
        // An elapsed-zero interval still relinquishes its pins exactly once.
        if elapsed_ns == 0 {
            return None;
        }
        self.funding
            .map(|funding| funding.charge(now_ns, elapsed_ns))
    }
}

#[cfg(test)]
static INTERVALS: [IrqLeaf<IntervalCell, { LockClass::CpuExecutionInterval as u8 }>;
    MAX_TRACKED_CPUS] = [const {
    IrqLeaf::new(IntervalCell {
        active: None,
        settled: None,
        current_borrowed: false,
    })
}; MAX_TRACKED_CPUS];

/// Each CPU's interval cell is touched only by that CPU, and only inside
/// `with_interval`, which masks local IRQs for the closure: no other CPU and no
/// interrupt handler can observe or interleave with it, so the cell needs no lock.
/// (Native fixtures model CPUs as threads and keep the ranked leaf above.)
#[cfg(not(test))]
#[repr(C, align(64))]
struct CpuCell(core::cell::UnsafeCell<IntervalCell>);
// SAFETY: element `cpu` is accessed only by `cpu` with IRQs masked; see `with_interval`.
#[cfg(not(test))]
unsafe impl Sync for CpuCell {}
#[cfg(not(test))]
static INTERVALS: [CpuCell; MAX_TRACKED_CPUS] = [const {
    CpuCell(core::cell::UnsafeCell::new(IntervalCell {
        active: None,
        settled: None,
        current_borrowed: false,
    }))
}; MAX_TRACKED_CPUS];

fn with_interval<R>(cpu: usize, f: impl FnOnce(&mut IntervalCell) -> R) -> R {
    #[cfg(not(test))]
    {
        x86_64::instructions::interrupts::without_interrupts(|| {
            // SAFETY: see `CpuCell`. The closures passed here never re-enter
            // `with_interval` (the ranked leaf would have deadlocked on that).
            f(unsafe { &mut *INTERVALS[cpu].0.get() })
        })
    }
    #[cfg(test)]
    {
        f(&mut INTERVALS[cpu].lock())
    }
}

/// Original CPU interval remains in its bank, including its non-Copy FundingPin.
/// This unique borrow excludes settlement/replacement through the last cold
/// Current effect; no scalar donor lookup or new funding admission occurs.
pub(super) struct CurrentInterval<'scope, 'irq> {
    scope: &'scope nucleus_core::util::lockdep::DispatchPreemption<'irq>,
    slot: usize,
    id: u64,
    generation: u64,
    affinity: core::marker::PhantomData<*mut ()>,
}
/// Non-Copy read projection constructed ONLY from this original bank borrow.
/// Private fields bind descriptive keys to the SAME still-retained funding;
/// another owner cannot pair a foreign scalar stamp with an unrelated loan.
pub(super) struct FundingObservation<'borrow, 'scope, 'irq> {
    original: &'borrow CurrentInterval<'scope, 'irq>,
    stamp: current_identity::PagerChargeStamp,
    owner: u64,
}
impl FundingObservation<'_, '_, '_> {
    pub(super) fn metadata(&self) -> (current_identity::PagerChargeStamp, u64, u64) {
        self.original.check();
        (self.stamp, self.original.id, self.owner)
    }
    /// CPU whose domain bank funds this interval.
    pub(super) fn cpu(&self) -> usize {
        self.original.scope.cpu()
    }
}

impl<'scope, 'irq> CurrentInterval<'scope, 'irq> {
    pub(super) fn borrow(
        scope: &'scope nucleus_core::util::lockdep::DispatchPreemption<'irq>,
        slot: usize, id: u64,
    ) -> Option<Self> {
        if !scope.is_masked() || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index()
            || nucleus_core::util::lockdep::held_spin_lock_depth() != 0 { return None; }
        let generation = with_interval(scope.cpu(), |cell| {
            let original = cell.active.as_ref()?;
            if cell.current_borrowed || (original.slot, original.task_id) != (slot, id) {
                return None;
            }
            let generation = original.running_generation;
            cell.current_borrowed = true;
            Some(generation)
        })?;
        Some(Self { scope, slot, id, generation, affinity: core::marker::PhantomData })
    }
    /// The same original FundingPin stays parked and unconsumable until this
    /// loan drops. Only copy descriptive keys under Interval52; paired budget
    /// leaves are acquired AFTER that leaf ends. No fresh donor/epoch admission.
    pub(super) fn runtime_snapshot(&self) -> Option<crate::multitask::SchedulingContextRuntimeSnapshot> {
        self.check();
        let (stamp, owner) = with_interval(self.scope.cpu(), |cell| {
            cell.active.as_ref()?.funding.as_ref().map(FundingPin::observation)
        })?;
        let observation = FundingObservation { original: self, stamp, owner };
        let result = scheduling_runtime::observe_current_funding(&observation);
        self.check();
        result
    }
    pub(super) fn check(&self) {
        assert!(self.scope.is_masked());
        assert_eq!(self.scope.cpu(), nucleus_core::util::lockdep::current_cpu_index());
        with_interval(self.scope.cpu(), |cell| {
            let Some(original) = cell.active.as_ref() else {
                panic!(
                    "scheduler::execution_interval: borrowed Current interval vanished (cpu={})",
                    self.scope.cpu()
                );
            };
            assert!(cell.current_borrowed);
            assert_eq!((original.slot, original.task_id, original.running_generation),
                (self.slot, self.id, self.generation));
        });
    }
}
impl Drop for CurrentInterval<'_, '_> {
    fn drop(&mut self) {
        self.check();
        with_interval(self.scope.cpu(), |cell| cell.current_borrowed = false);
    }
}

fn capture_funding(slot: usize, cpu: usize) -> Option<Option<FundingPin>> {
    for _ in 0..4 {
        let own = current_identity::read_dispatch(slot)?;
        let token = donation_ledger::borrowed_context_charge_token(slot);
        let owner = match token {
            Some((owner_slot, _)) => current_identity::read_dispatch(owner_slot)?,
            None => own,
        };
        let owner_task_id = owner.task_id?;
        let stamp =
            local_dispatch::effective_charge_stamp(own.pager_charge, token.map(|_| Some(owner)))?;
        let funding = match stamp {
            Some(stamp) => Some(scheduling_runtime::pin_published_funding(
                stamp,
                cpu,
                owner_task_id,
                token.map_or(0, |(_, reply)| reply),
            )?),
            None => None,
        };
        let own_now = current_identity::read_dispatch(slot)?;
        let owner_now = match token {
            Some((owner_slot, _)) => current_identity::read_dispatch(owner_slot)?,
            None => own_now,
        };
        if donation_ledger::borrowed_context_charge_token(slot) == token
            && own_now.task_id == own.task_id
            && own_now.pager_charge == own.pager_charge
            && owner_now.task_id == owner.task_id
            && owner_now.pager_charge == owner.pager_charge
        {
            return Some(funding);
        }
        // Drop outside the CPU cell, in Context→Domain order, before retrying.
        drop(funding);
    }
    None
}

/// A successful frame claim transfers its ORIGINAL funding directly into the
/// executing bank under the same non-Copy CPU turn. There is no scalar-keyed
/// preparation mailbox, postclaim donor lookup, or later Scheduler opener.
/// The allocation/execution/placement banks have already been installed by the
/// claim. They retain backing even if terminal publication races this handoff.
pub(super) fn open_claimed(
    turn: &crate::multitask::cpu_local::dispatch_turn::CpuDispatchTurn<'static>,
    funding: Option<FundingPin>,
) {
    let Some((cpu, _)) = turn.original_current() else {
        panic!("scheduler::execution_interval: interval lost original CPU turn");
    };
    let Some(receipt) = turn.claimed_return() else {
        panic!("scheduler::execution_interval: interval lacks successful original claim (cpu={cpu})");
    };
    let slot = receipt.slot();
    assert!(super::stack_resources::cpu_leases::owns_prepared(cpu, slot),
        "claimed interval lost original allocation bank");
    assert!(crate::multitask::current_identity::execution::banks::owns_execution(cpu, slot),
        "claimed interval lost original execution bank");
    open_interval(cpu, slot, receipt.id, receipt.running_generation, funding);
}

/// The caller holds masked physical Current custody throughout. Move only the
/// executing task's own pin out of Interval52 while acquiring the budget leaves;
/// borrowed donations and their charge baselines stay exactly where they were.
pub(super) fn with_own_funding_for_rebind<T>(
    cpu: usize,
    slot: usize,
    task_id: u64,
    rebind: impl FnOnce(Option<&mut FundingPin>) -> Option<T>,
) -> Option<T> {
    #[cfg(rustos_boot_image)]
    let (now_ticks, now_local_ns, now_ns) = (
        crate::arch::rtc::ticks(),
        crate::arch::clock::scheduler_local_nanos(),
        crate::arch::clock::monotonic_nanos(),
    );
    let extracted = with_interval(cpu, |cell| {
        if cell.current_borrowed {
            return None;
        }
        let interval = cell.active.as_mut()?;
        if interval.slot != slot || interval.task_id != task_id {
            return None;
        }
        let is_own = interval
            .funding
            .as_ref()
            .is_some_and(|pin| pin.is_own_unborrowed(slot, task_id));
        if !is_own {
            return None;
        }
        #[cfg(rustos_boot_image)]
        let span = interval.charge_elapsed_ns(now_ticks, now_local_ns, |start, end| {
            end.saturating_sub(start)
                .saturating_mul(1_000_000_000)
                .saturating_div(crate::arch::rtc::ticks_per_second().max(1))
        });
        #[cfg(not(rustos_boot_image))]
        let span = 0_u64;
        #[cfg(rustos_boot_image)]
        {
            interval.charge_from_ticks = now_ticks;
            interval.charge_from_local_ns = now_local_ns.unwrap_or(0);
        }
        Some((interval.funding.take()?, span))
    });
    let Some((mut funding, _span)) = extracted else {
        return rebind(None);
    };
    #[cfg(rustos_boot_image)]
    if _span != 0 {
        let Some((owner_id, outcome, _)) = funding.charge_in_place(now_ns, _span) else {
            panic!(
                "scheduler::execution_interval: Current lost funding before demotion (cpu={cpu}, slot={slot}, id={task_id})"
            );
        };
        if outcome.exhausted && outcome.charged_ns != 0 {
            super::scheduling_context::latch_budget_exhaustion(owner_id, outcome.charged_ns);
        }
    }
    let result = rebind(Some(&mut funding));
    with_interval(cpu, |cell| {
        let Some(interval) = cell.active.as_mut() else {
            panic!(
                "scheduler::execution_interval: demoting Current lost interval (cpu={cpu}, slot={slot}, id={task_id})"
            );
        };
        assert_eq!((interval.slot, interval.task_id), (slot, task_id));
        assert!(interval.funding.is_none());
        interval.funding = Some(funding);
    });
    result
}

/// Whether the Current interval can be handed straight to the next task of its
/// donation chain: it is `slot`/`task_id`'s, and its funding is rooted at
/// `owner`. Read-only; the lane forwards it after its claim succeeds.
pub(super) fn can_forward(cpu: usize, slot: usize, task_id: u64, owner: u64) -> bool {
    with_interval(cpu, |cell| {
        !cell.current_borrowed
            && cell.active.as_ref().is_some_and(|interval| {
                interval.slot == slot
                    && interval.task_id == task_id
                    && interval.funding.as_ref().is_none_or(|pin| pin.label().0 == owner)
            })
    })
}

/// Hand the Current interval to `slot`/`task_id` for the next hop of a chain:
/// the funding (relabeled to `reply`) and its charge span continue, while the
/// hop's own start moves, so the outgoing task's elapsed time is returned for
/// its virtual-time accounting and the funder is charged once when the chain
/// ends. Requires `can_forward` to have held on this masked CPU.
pub(super) fn forward(
    cpu: usize, from: (usize, u64), to: (usize, u64, u64), reply: u64,
    clock: &crate::arch::rtc::ClockSample,
) -> u64 {
    let now_ticks = clock.ticks;
    let now_local_ns = clock.local_nanos;
    let hop = with_interval(cpu, |cell| {
        cell.forward(from, to, now_ticks, now_local_ns, |start, end| {
            end.saturating_sub(start).saturating_mul(1_000_000_000)
                .saturating_div(crate::arch::rtc::ticks_per_second().max(1))
        }, |pin| pin.relabeled(reply))
    });
    // These are diagnostic baselines, never funding or interval authority.
    runqueue::set_exec_start_ticks(from.0, 0);
    runqueue::set_exec_start_local_ns(from.0, 0);
    runqueue::set_exec_start_ticks(to.0, now_ticks);
    runqueue::set_exec_start_local_ns(to.0, now_local_ns.unwrap_or(0));
    hop
}

/// Open the incoming task's interval for a lane switch. The lane's claim CAS is
/// the successful claim; its prepared funding moves here exactly as above.
pub(super) fn open_lane(
    cpu: usize, slot: usize, task_id: u64, running_generation: u64, funding: Option<FundingPin>,
    clock: &crate::arch::rtc::ClockSample,
) {
    assert!(super::stack_resources::cpu_leases::owns_prepared(cpu, slot),
        "lane interval lost its prepared allocation bank");
    open_interval_at(cpu, slot, task_id, running_generation, funding,
        clock.ticks, clock.local_nanos.unwrap_or(0));
}

fn open_interval(
    cpu: usize, slot: usize, task_id: u64, running_generation: u64, funding: Option<FundingPin>,
) {
    let start_ticks = crate::arch::rtc::ticks();
    let start_local_ns = crate::arch::clock::scheduler_local_nanos().unwrap_or(0);
    open_interval_at(cpu, slot, task_id, running_generation, funding, start_ticks, start_local_ns);
}

fn open_interval_at(
    cpu: usize, slot: usize, task_id: u64, running_generation: u64, funding: Option<FundingPin>,
    start_ticks: u64, start_local_ns: u64,
) {
    install(cpu, ExecutionInterval {
        slot,
        task_id,
        running_generation,
        start_ticks,
        start_local_ns,
        charge_from_ticks: start_ticks,
        charge_from_local_ns: start_local_ns,
        funding,
    });
    // These are diagnostic baselines, never funding or interval authority.
    runqueue::set_exec_start_ticks(slot, start_ticks);
    runqueue::set_exec_start_local_ns(slot, start_local_ns);
}

fn exact_interval(cpu: usize, to: usize, task_id: u64, running_generation: u64) -> bool {
    with_interval(cpu, |cell| {
        cell.active.as_ref().is_some_and(|interval| {
            interval.slot == to
                && interval.task_id == task_id
                && interval.running_generation == running_generation
        })
    })
}

fn require_exact_interval(cpu: usize, to: usize, task_id: u64, running_generation: u64) {
    assert!(exact_interval(cpu, to, task_id, running_generation),
        "CPU return lacks its exact executing grant interval");
}

/// Architecture borrows the same executing funding, never a fresh donor or
/// budget pin. Settlement revokes this admission even while frame banks remain.
pub(in crate::multitask) fn original_claim_is_active(
    turn: &crate::multitask::cpu_local::dispatch_turn::CpuDispatchTurn<'static>,
) -> bool {
    let Some((cpu, _)) = turn.original_current() else { return false };
    let Some(receipt) = turn.claimed_return() else { return false };
    exact_interval(cpu, receipt.slot(), receipt.id, receipt.running_generation)
}

/// The ORIGINAL claim/turn, not a fresh identity or owner-word lookup, qualifies
/// the active grant through its last Current publication. A control-only turn
/// neither cancels nor settles another interval. Failed preclaim selections
/// drop their funding directly, outside every CPU leaf.
pub(in crate::multitask) fn finish_return(
    turn: &crate::multitask::cpu_local::dispatch_turn::CpuDispatchTurn<'_>,
    to: usize,
) {
    let Some((cpu, from)) = turn.original_current() else {
        panic!("scheduler::execution_interval: return lost original CPU turn");
    };
    if let Some(receipt) = turn.claimed_return() {
        assert_eq!(receipt.slot(), to, "return replaced original claim destination");
        assert!(super::stack_resources::cpu_leases::owns_prepared(cpu, to),
            "return lost original allocation custody");
        assert!(crate::multitask::current_identity::execution::banks::owns_execution(cpu, to),
            "return lost original execution custody");
        require_exact_interval(cpu, to, receipt.id, receipt.running_generation);
    } else {
        assert_eq!(from, to, "changed return lacks original claimed interval");
    }
}

/// Architecture borrows the original initial Current; it cannot manufacture a
/// new interval or use a later scheduler claim as bootstrap permission.
pub(super) fn original_initial_is_active(
    turn: &crate::multitask::cpu_local::dispatch_turn::CpuDispatchTurn<'static>,
) -> bool {
    let Some((cpu, slot)) = turn.original_current() else { return false; };
    if turn.claimed_return().is_some() { return false; }
    let Some(id) = current_identity::read_task_dispatch(slot).and_then(|p| p.task_id) else {
        return false;
    };
    let owner = runqueue::owner(slot);
    if owner.state != runqueue::RunOwnerState::Running || owner.cpu != Some(cpu) {
        return false;
    }
    with_interval(cpu, |cell| cell.active.as_ref().is_some_and(|i|
        (i.slot, i.task_id, i.running_generation) == (slot, id, owner.generation)
        && i.funding.is_none()))
}

/// Cold initial Running admission is distinct from dispatch. It can never
/// capture a donor or mint budget authority; ordinary selections cannot use it.
pub(super) fn begin_bootstrap(image: &super::bootstrap::InitialCpu<'_>, start_ticks: u64) {
    image.assert_materializing();
    let slot = image.slot();
    let task_id = image.id();
    assert!(runqueue::is_idle_slot(slot) || slot == super::ROOT_TASK_SLOT,
        "bootstrap interval used for ordinary selected execution");
    let owner = runqueue::owner(slot);
    assert_eq!(owner.state, runqueue::RunOwnerState::Running,
        "bootstrap interval opened outside initial Running custody");
    let Some(cpu) = owner.cpu else {
        panic!("scheduler::execution_interval: bootstrap interval lacks CPU custody (slot={slot})");
    };
    assert_eq!(cpu, image.cpu(), "initial interval moved to another CPU");
    assert_eq!(current_identity::read_task_dispatch(slot).and_then(|identity| identity.task_id),
        Some(task_id), "initial interval lost original image UID");
    let Some(initial_funding) = capture_funding(slot, cpu) else {
        panic!("scheduler::execution_interval: bootstrap funding is incomplete (cpu={cpu}, slot={slot})");
    };
    assert!(initial_funding.is_none(),
        "bootstrap interval acquired budget authority");
    install(cpu, ExecutionInterval {
        slot, task_id, running_generation: owner.generation,
        start_ticks, start_local_ns: 0, charge_from_ticks: start_ticks, charge_from_local_ns: 0,
        funding: None,
    });
}

fn install(cpu: usize, interval: ExecutionInterval) {
    // Keep pin destruction outside the higher-ranked CPU cell even on panic.
    let mut incoming = Some(interval);
    with_interval(cpu, |cell| cell.install(&mut incoming));
}

pub(super) fn consume(cpu: usize, slot: usize, task_id: u64) -> ConsumedInterval {
    with_interval(cpu, |cell| cell.consume(slot, task_id))
}

/// Native earlier-selection projection, retaining actual captured FundingPin.
/// This does not model hardware admission or grant a new CPU return scope.
#[cfg(test)]
pub(super) fn test_open_captured(slot: usize, start_ticks: u64) {
    let owner = runqueue::owner(slot);
    let cpu = owner.cpu.expect("modeled selection lacks CPU");
    let id = current_identity::read_task_dispatch(slot).unwrap().task_id.unwrap();
    let funding = capture_funding(slot, cpu).expect("actual root funding capture refused");
    install(cpu, ExecutionInterval {
        slot, task_id: id, running_generation: owner.generation,
        start_ticks, start_local_ns: 0, charge_from_ticks: start_ticks, charge_from_local_ns: 0, funding,
    });
}

#[cfg(test)]
mod tests;
