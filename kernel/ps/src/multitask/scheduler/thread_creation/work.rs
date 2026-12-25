//! Owner: durable independent suspended-thread materialization producers.
//! Boundary: actual Ticket/original MM move into a row before caller safe points.
//! Lifecycle: checked nonce, exclusive kernel claim, complete cancellation/Slot ACK.
//! Concurrency: Class50 row leaves never cross process state, allocation or effects.
//! Failure: untouched work survives caller death; abandoned kernel effects poison.
//! Forbidden: killable user loans, receipt authority, MM root without generation.
//! Evidence: actual shared reservation, MM activation, frame and membership owners.
use super::super::retirement_cleanup::executor::Executor;
use super::*;
use crate::multitask::task_table;
use core::sync::atomic::{AtomicUsize, Ordering};
use nucleus_core::util::lockdep::LockClass;
use crate::multitask::irq_leaf::IrqLeaf;

struct Work {
    reservation: Option<Reservation>,
    bootstrap: UserTaskBootstrap,
    selectors: (u64, u64, u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Vacant,
    Pending,
    Executing,
    Complete,
    Poisoned,
}
pub(in crate::multitask) struct Row {
    nonce: u64,
    id: u64,
    phase: Phase,
    work: Option<Work>,
    /// Typed completion of the last materialization; meaningful in `Complete`.
    outcome: Result<(), SpawnTaskError>,
}
impl Row {
    pub(in crate::multitask) const fn new() -> Self {
        Self {
            nonce: 0,
            id: 0,
            phase: Phase::Vacant,
            work: None,
            outcome: Err(SpawnTaskError::ThreadPublicationRefused),
        }
    }
}
pub(in crate::multitask) type CreationRowLeaf =
    IrqLeaf<Row, { LockClass::SchedulerRetirementCleanup as u8 }>;

pub(in crate::multitask) const fn new_creation_row_leaf() -> CreationRowLeaf {
    IrqLeaf::new(Row::new())
}
// Same cold-producer Class50 rank as terminal receipts; distinct per-slot rows.
// No operation nests these leaves with cleanup, identity, resource or MM leaves.
/// Rows in `Pending`, changed only under the row leaf that makes or consumes
/// that phase. An observation, never a claim: a zero lets housekeeping skip a
/// leaf acquisition on every row, which every futex call and housekeeping
/// turn used to pay with nothing queued.
static PENDING_ROWS: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone, Copy)]
pub(in crate::multitask) struct Receipt {
    slot: usize,
    id: u64,
    nonce: u64,
}

fn enqueue(work: Work) -> Result<Receipt, Work> {
    let Some(reservation) = work.reservation.as_ref() else {
        panic!("scheduler::thread_creation::work: missing reservation during enqueue");
    };
    let slot = reservation.ticket().slot();
    let receipt = enqueue_into(slot, &mut task_table::get(slot).creation_work.lock(), work)?;
    // A user creator can only yield and poll; the housekeeping Executor is what
    // materializes the row. Wake it now (after the row leaf is released)
    // instead of leaving the new thread to the next housekeeping nap.
    crate::multitask::kick_housekeeping_executor();
    Ok(receipt)
}
fn enqueue_into(slot: usize, row: &mut Row, work: Work) -> Result<Receipt, Work> {
    let Some(r) = work.reservation.as_ref() else {
        panic!("scheduler::thread_creation::work: missing reservation during enqueue_into (slot={slot})");
    };
    let id = r.ticket().task_id();
    if !matches!(row.phase, Phase::Vacant | Phase::Complete) || row.work.is_some() {
        return Err(work);
    }
    let Some(nonce) = row.nonce.checked_add(1) else {
        return Err(work);
    };
    assert!(r.ticket().is_reserved_current());
    row.nonce = nonce;
    row.id = id;
    row.outcome = Err(SpawnTaskError::ThreadPublicationRefused);
    row.work = Some(work);
    row.phase = Phase::Pending;
    task_table::set_pending_work(slot, true);
    // ORDERING: Release, under the row leaf, after the row became Pending; a
    // scanner that observes the count then takes the same leaf.
    PENDING_ROWS.fetch_add(1, Ordering::Release);
    Ok(Receipt { slot, id, nonce })
}
/// One non-yielding capture/transfer: never expose an actual reservation on a
/// killable caller stack at an IRQ/preemption safe point.
pub(in crate::multitask) fn submit(
    id: u64,
    bootstrap: UserTaskBootstrap,
    selectors: (u64, u64, u64),
) -> Result<Receipt, SpawnTaskError> {
    let mut preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
    #[cfg(not(test))]
    assert!(
        super::super::super::cpu_local::scheduler_initialized(),
        "thread creation before scheduler bootstrap"
    );
    if !super::super::super::cpu_local::current_cpu_task_slot_admitted() {
        return Err(SpawnTaskError::ThreadCreatorUnavailable);
    }
    let slot = super::super::super::cpu_local::current_cpu_task_slot()
        .ok_or(SpawnTaskError::ThreadCreatorUnavailable)?;
    let creator = capture_creator(slot).ok_or(SpawnTaskError::ThreadCreatorUnavailable)?;
    let reservation = reserve_with(id, &creator)?;
    preemption.mask_irqs();
    let work = Work {
        reservation: Some(reservation),
        bootstrap,
        selectors,
    };
    match enqueue(work) {
        Ok(receipt) => Ok(receipt),
        Err(mut work) => {
            // The reserved slot's previous producer row has not drained, so the
            // slot is not yet usable for a new thread.
            let Some(reservation) = work.reservation.take() else {
                panic!("scheduler::thread_creation::work: missing reservation during cancel (slot={slot})");
            };
            cancel_owned(reservation, &preemption);
            Err(SpawnTaskError::NoFreeTaskSlot)
        }
    }
}
/// Observation only: neither consumption nor caller death releases ownership.
pub(in crate::multitask) fn poll(receipt: Receipt) -> Option<Result<(), SpawnTaskError>> {
    let row = task_table::get(receipt.slot).creation_work.lock();
    if row.nonce != receipt.nonce || row.id != receipt.id {
        // The slot was reused before this creator read its outcome. The thread
        // may have been created and already exited, so this is not a refusal.
        super::record_refusal(super::Refusal::ReceiptLost, receipt.id, receipt.slot);
        return Some(Err(SpawnTaskError::ThreadPublicationRefused));
    }
    match row.phase {
        Phase::Complete => Some(row.outcome),
        Phase::Poisoned | Phase::Vacant => {
            super::record_refusal(super::Refusal::RowPoisoned, receipt.id, receipt.slot);
            Some(Err(SpawnTaskError::ThreadPublicationRefused))
        }
        Phase::Pending | Phase::Executing => None,
    }
}
struct Claim<'a> {
    executor: &'a Executor,
    receipt: Receipt,
    work: Option<Work>,
    live: bool,
}
impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let mut row = task_table::get(self.receipt.slot).creation_work.lock();
        assert!(
            row.nonce == self.receipt.nonce
                && row.id == self.receipt.id
                && row.phase == Phase::Executing
                && row.work.is_none()
        );
        // Preserve real Ticket/MM custody after any abandoned effect scope.
        // Never turn an unknown TEB/frame prefix into an implicit cancel ACK.
        row.work = self.work.take();
        row.phase = Phase::Poisoned;
    }
}
fn claim_next(executor: &Executor) -> Option<Claim<'_>> {
    executor.assert_current();
    // ORDERING: Acquire pairs with the enqueue increment; a row enqueued after
    // this load is found by the next housekeeping turn.
    if PENDING_ROWS.load(Ordering::Acquire) == 0 {
        return None;
    }
    for slot in task_table::pending_work_slots() {
        if slot < FIRST_DYNAMIC_TASK_SLOT {
            continue;
        }
        let mut row = task_table::get(slot).creation_work.lock();
        if row.phase != Phase::Pending {
            task_table::set_pending_work(slot, false);
            continue;
        }
        task_table::set_pending_work(slot, false);
        PENDING_ROWS.fetch_sub(1, Ordering::Relaxed);
        let receipt = Receipt {
            slot,
            id: row.id,
            nonce: row.nonce,
        };
        let Some(work) = row.work.take() else {
            panic!("scheduler::thread_creation::work: pending producer lost actual capsule");
        };
        row.phase = Phase::Executing;
        return Some(Claim {
            executor,
            receipt,
            work: Some(work),
            live: true,
        });
    }
    None
}
/// Qualify *after* ProcessStateLock, retaining old-MM activation and the actual
/// current full process/MM generation together through every materialization byte.
fn with_current_mm<R>(r: &Reservation, state_root: u64, f: impl FnOnce() -> R) -> Option<R> {
    let activation = r.mm.as_ref()?.try_activate()?;
    let current = process_table::pin_process_mm(r.handle, r.pid)?;
    if state_root != r.root || !activation.matches(&current) || activation.root() != state_root {
        return None;
    }
    Some(f())
}
impl Claim<'_> {
    fn complete(mut self) {
        self.executor.assert_current();
        let Some(work) = self.work.as_mut() else {
            panic!("scheduler::thread_creation::work: missing work capsule during complete");
        };
        let creator_id = work.reservation.as_ref().map_or(0, |r| r.parent.1);
        let Some(r) = work.reservation.as_ref() else {
            panic!("scheduler::thread_creation::work: missing reservation during complete");
        };
        let materialized = if let Some(thread) = work.bootstrap.windows_thread_state {
            process_table::with_process_state_mut(r.handle, |_, state| {
                let root = state.address_space().root_phys().as_u64();
                with_current_mm(r, root, || {
                    crate::user::process::initialize_windows_thread_identifiers(
                        state.address_space_mut(),
                        thread.teb_address,
                        r.pid,
                        self.receipt.id,
                    ).is_ok()
                })
                .unwrap_or(false)
            })
            .unwrap_or(false)
        } else {
            true
        };
        self.executor.assert_current();
        let Some(r) = work.reservation.take() else {
            panic!("scheduler::thread_creation::work: missing reservation during completion take");
        };
        let outcome = if materialized {
            commit(r,
                work.bootstrap.clone(),
                work.selectors.0,
                work.selectors.1,
                work.selectors.2,
            )
            .map(|_| ())
        } else {
            cancel(r);
            Err(SpawnTaskError::ThreadMaterializationFailed)
        };
        self.executor.assert_current();
        // No successful/failed receipt escapes before the real producer ACK.
        let mut row = task_table::get(self.receipt.slot).creation_work.lock();
        assert!(
            row.nonce == self.receipt.nonce
                && row.id == self.receipt.id
                && row.phase == Phase::Executing
                && row.work.is_none()
        );
        row.outcome = outcome;
        row.phase = Phase::Complete;
        drop(row);
        self.live = false;
        if creator_id != 0 {
            let _ = crate::multitask::wake_task(creator_id);
        }
    }
}
/// Bounded housekeeping work; the actual kernel Executor loan spans state-lock
/// waits and all byte effects, cancellation, Slot publication and durable ACK.
pub(in crate::multitask) fn service(executor: &Executor) -> usize {
    let Some(claim) = claim_next(executor) else {
        return 0;
    };
    claim.complete();
    1
}
#[cfg(test)]
mod tests;
