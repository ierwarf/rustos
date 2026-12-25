//! CPU prepared/current/outgoing execution permits. Atomic slots move unique
//! RAII units; remote readers see only membership, never mutable permits.
use super::*;
use core::sync::atomic::AtomicUsize;
use super::bank_transfer::{Banks as TransferBanks, PermitCodec};
struct ExecutionCodec;
impl PermitCodec for ExecutionCodec {
    type Permit = ExecutionPermit;
    fn slot(permit: &ExecutionPermit) -> usize { permit.slot() }
    fn park(permit: ExecutionPermit) -> usize { permit.park() }
    fn take(&self, encoded: usize) -> Option<ExecutionPermit> { ExecutionPermit::take(encoded) }
}
type Banks = TransferBanks<ExecutionCodec>;
static BANKS: [Banks; nucleus_core::util::lockdep::MAX_TRACKED_CPUS] =
    [const { Banks::new(ExecutionCodec) }; nucleus_core::util::lockdep::MAX_TRACKED_CPUS];
pub(in crate::multitask) fn initialize(cpu: usize, pin: ExecutionPermit) {
    BANKS[cpu].initialize(pin);
}
pub(in crate::multitask) fn prepare(cpu: usize, pin: ExecutionPermit) {
    #[cfg(rustos_boot_image)]
    assert_eq!(
        crate::multitask::cpu_local::scheduler_turn_logical_index(),
        cpu
    );
    drop(BANKS[cpu].put(&BANKS[cpu].prepared, pin));
}
/// `prepare` for a lane switch, which has no dispatch turn to name the CPU: the
/// lane's own masked scope is the CPU custody.
pub(in crate::multitask) fn prepare_lane(cpu: usize, pin: ExecutionPermit) {
    drop(BANKS[cpu].put(&BANKS[cpu].prepared, pin));
}
pub(in crate::multitask) fn publish(cpu: usize, from: usize, to: usize) {
    BANKS[cpu].publish(from, to);
}
#[cfg(test)]
pub(in crate::multitask) fn commit(cpu: usize) {
    BANKS[cpu].commit();
}

/// The outgoing execution permit, for an ACK that parks it instead of releasing.
pub(in crate::multitask) fn take_outgoing(cpu: usize) -> Option<ExecutionPermit> {
    BANKS[cpu].take(&BANKS[cpu].outgoing)
}

/// Paired execution swap: exchanges the owning CPU's active `current` execution permit
/// with the inactive paired partner's retained permit under IRQ exclusion.
pub(in crate::multitask) fn swap_paired(
    cpu: usize,
    from: usize,
    incoming: ExecutionPermit,
) -> ExecutionPermit {
    let bank = &BANKS[cpu];
    assert_eq!(
        bank.current.load(Ordering::Acquire),
        from + 1,
        "paired CPU execution swap lost current permit"
    );
    assert_eq!(
        bank.outgoing.load(Ordering::Acquire),
        0,
        "paired CPU execution swap overlapped an uncommitted switch"
    );
    let Some(previous) = bank.put(&bank.current, incoming) else {
        panic!("current_identity::execution::banks: paired CPU execution swap vanished");
    };
    previous
}

pub(in crate::multitask) fn owns_execution(cpu: usize, slot: usize) -> bool {
    BANKS.get(cpu).is_some_and(|bank| {
        bank.current.load(Ordering::Acquire) == slot + 1
            || bank.prepared.load(Ordering::Acquire) == slot + 1
    })
}

/// Non-Copy borrow of the ORIGINAL parked Current execution permit. The
/// same original masked scope retains it; no count increment or new admission.
pub(in crate::multitask) struct CurrentPermit<'scope, 'irq> {
    cell: &'static AtomicUsize,
    scope: &'scope nucleus_core::util::lockdep::DispatchPreemption<'irq>,
    slot: usize,
    affinity: core::marker::PhantomData<*mut ()>,
}
impl<'scope, 'irq> CurrentPermit<'scope, 'irq> {
    pub(in crate::multitask) fn borrow(
        scope: &'scope nucleus_core::util::lockdep::DispatchPreemption<'irq>, slot: usize,
    ) -> Option<Self> {
        if !scope.is_masked() || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index() {
            return None;
        }
        let cell = &BANKS.get(scope.cpu())?.current;
        if cell.load(Ordering::Acquire) != slot.checked_add(1)? { return None; }
        Some(Self { cell, scope, slot, affinity: core::marker::PhantomData })
    }
    pub(in crate::multitask) fn check(&self) {
        assert!(self.scope.is_masked());
        assert_eq!(self.scope.cpu(), nucleus_core::util::lockdep::current_cpu_index());
        assert_eq!(self.cell.load(Ordering::Acquire), self.slot + 1,
            "original Current execution permit moved during borrow");
    }
}

/// Exact Current role, not merely a Prepared/Outgoing lifetime reference.
pub(in crate::multitask) fn owns_current(cpu: usize, slot: usize) -> bool {
    BANKS
        .get(cpu)
        .is_some_and(|bank| bank.current.load(Ordering::Acquire) == slot + 1)
}
/// Observe the original outgoing role without reconstructing its owned permit.
pub(in crate::multitask) fn owns_outgoing(cpu: usize, slot: usize) -> bool {
    BANKS.get(cpu).is_some_and(|bank| bank.outgoing.load(Ordering::Acquire) == slot + 1)
}
pub(in crate::multitask) fn image_custody(slot: usize, current: Option<usize>) -> bool {
    match current {
        None => count(slot) == 0,
        Some(cpu) => count(slot) == 1 && BANKS[cpu].current.load(Ordering::Acquire) == slot + 1,
    }
}
/// Exclusive non-executing image custody when a stopped job-control `Cohort`
/// holds the sole `BindingPin` (`count == 1`) and no CPU bank owns `slot`.
pub(in crate::multitask) fn image_custody_stopped_cohort(slot: usize) -> bool {
    count(slot) == 1
        && !BANKS.iter().any(|bank| {
            let enc = slot + 1;
            bank.current.load(Ordering::Acquire) == enc
                || bank.prepared.load(Ordering::Acquire) == enc
                || bank.outgoing.load(Ordering::Acquire) == enc
        })
}
#[cfg(test)]
pub(in crate::multitask) struct FixtureRestore {
    cpu: usize,
    prepared: Option<ExecutionPermit>,
    current: Option<ExecutionPermit>,
    outgoing: Option<ExecutionPermit>,
}
#[cfg(test)]
pub(in crate::multitask) fn isolate(cpu: usize) -> FixtureRestore {
    let cell = &BANKS[cpu];
    FixtureRestore {
        cpu,
        prepared: cell.take(&cell.prepared),
        current: cell.take(&cell.current),
        outgoing: cell.take(&cell.outgoing),
    }
}
#[cfg(test)]
impl Drop for FixtureRestore {
    fn drop(&mut self) {
        let cell = &BANKS[self.cpu];
        for (bank, saved) in [
            (&cell.prepared, self.prepared.take()),
            (&cell.current, self.current.take()),
            (&cell.outgoing, self.outgoing.take()),
        ] {
            drop(cell.take(bank));
            if let Some(saved) = saved {
                assert!(cell.put(bank, saved).is_none());
            }
        }
    }
}
#[cfg(test)]
mod tests;
