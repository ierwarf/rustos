//! Owner: exact terminal producer loan, before withdrawal through final consumer publication.
//! Boundary: Class50 metadata custody, not process-last-live, exec, CPU/MM or IRQ grant.
//! Lifecycle: Reserved -> {Effects -> Deferred | WaitingExecutor | Parked} -> Claimed -> ... -> Published.
//! Concurrency: scalar leaves only; no leaf spans scheduler/process/queue callbacks or Drop.
//! Failure: untouched rollback exact; effect abandonment quarantines; all epochs checked.
//! Forbidden: copied reasons/UIDs, descriptor absence or empty deferred queue are not producer ACKs.
//! Evidence: native real row/consumer/reset witnesses, not physical retirement/complete lifecycle proof.
use super::*;
use crate::multitask::process_placement::terminal::Credential;
/// Producer publication receipt; not external cleanup/kernel/hardware completion.
pub(in crate::multitask) struct Publication {
    turn: Option<Credential>,
}
impl Publication {
    #[cfg(test)]
    pub(in crate::multitask) fn fixture() -> Self {
        Self { turn: None }
    }

    pub(in crate::multitask) fn matches_turn(&self, turn: Credential) -> bool {
        self.turn == Some(turn)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Key {
    generation: u64,
    nonce: u64,
    task_id: Option<u64>,
}
mod handoff;
use handoff::{Admission, Handoff, Phase};

/// Where a claimed or retained producer came from, and therefore what it has
/// already done. Exactly one origin is restored when an untouched claimant
/// rolls back, so a resumed stop can never be mistaken for another kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::multitask::scheduler) enum Origin {
    /// Withdrawn (owner `Retired`, lifecycle retired), then deferred because
    /// quiescence or process election failed.
    Withdrawn,
    /// Reserved while a kernel executor held a resume loan; nothing withdrawn.
    ExecutorWait,
    /// Reserved while another CPU's dispatch claim of the task was in flight;
    /// nothing withdrawn.
    Parked,
}
impl Origin {
    const fn of(phase: Phase) -> Option<Self> {
        match phase {
            Phase::Deferred => Some(Self::Withdrawn),
            Phase::WaitingExecutor => Some(Self::ExecutorWait),
            Phase::Parked => Some(Self::Parked),
            _ => None,
        }
    }
    const fn phase(self) -> Phase {
        match self {
            Self::Withdrawn => Phase::Deferred,
            Self::ExecutorWait => Phase::WaitingExecutor,
            Self::Parked => Phase::Parked,
        }
    }
    /// Whether this origin has withdrawn the run owner and the lifecycle.
    pub(in crate::multitask::scheduler) const fn withdrawn(self) -> bool {
        matches!(self, Self::Withdrawn)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Record {
    key: Key,
    handoff: Handoff,
    reason: TaskRetireReason,
    detach: bool,
    turn: Option<Credential>,
}
pub(in crate::multitask::scheduler) struct Producer {
    slot: usize,
    key: Key,
    reason: TaskRetireReason,
    detach: bool,
    turn: Option<Credential>,
    /// `None` for a fresh reservation (rollback vacates the row); otherwise the
    /// exact origin a claimed or retained producer restores on rollback.
    origin: Option<Origin>,
    effects: bool,
    live: bool,
}
pub(in crate::multitask::scheduler) enum CurrentStop {
    Owner(Producer),
    Joined,
    Refused,
}

impl Producer {
    pub(in crate::multitask::scheduler) fn begin(
        slot: usize,
        task_id: Option<u64>,
        reason: TaskRetireReason,
        detach: bool,
    ) -> Option<Self> {
        match Self::reserve(slot, task_id, reason, detach, false) {
            CurrentStop::Owner(owner) => Some(owner),
            CurrentStop::Refused => None,
            CurrentStop::Joined => unreachable!("non-Current reservation joined a stop"),
        }
    }

    /// The caller still owns the original Current lifetime and is committing
    /// to never resume its user/kernel continuation. Only that caller may
    /// convert a competing reservation into a durable stop obligation.
    pub(in crate::multitask::scheduler) fn begin_current(
        slot: usize, id: u64, reason: TaskRetireReason,
    ) -> CurrentStop {
        Self::reserve(slot, Some(id), reason, false, true)
    }

    fn reserve(
        slot: usize, task_id: Option<u64>, reason: TaskRetireReason, detach: bool,
        join_current: bool,
    ) -> CurrentStop {
        let Some(cell) = try_cell(slot) else { return CurrentStop::Refused; };
        let key = {
            let mut row = cell.state.lock();
            let available = row.reset_seal.is_none()
                && row.cleanup == CleanupState::Vacant
                && row.kernel == KernelState::Vacant;
            let exact_current = join_current && available && task_id.is_some()
                && row.task_id == task_id && row.producer.is_some_and(|record| {
                    record.key.task_id == task_id && record.key.generation == row.generation
                        && record.key.nonce == row.producer_nonce
                });
            let vacant = available && !row.producing && row.deferred.is_none()
                && row.reason.is_none() && (row.task_id.is_none() || row.task_id == task_id);
            match Handoff::admit(row.producer.as_mut().map(|r| &mut r.handoff), exact_current, vacant) {
                Admission::Joined => {
                    drop(row);
                    mark_reap_pending();
                    crate::multitask::kick_housekeeping_executor();
                    return CurrentStop::Joined;
                }
                Admission::Refused => return CurrentStop::Refused,
                Admission::Reserve => {}
            }
            let Some(generation) = row.generation.checked_add(1) else { return CurrentStop::Refused; };
            let Some(nonce) = row.producer_nonce.checked_add(1) else { return CurrentStop::Refused; };
            let key = Key { generation, nonce, task_id };
            row.generation = generation;
            row.producer_nonce = nonce;
            row.task_id = task_id;
            row.producing = true;
            row.producer = Some(Record { key, handoff: Handoff::reserved(), reason, detach, turn: None });
            key
        };
        crate::multitask::kick_housekeeping();
        CurrentStop::Owner(Self {
            slot, key, reason, detach, turn: None, origin: None, effects: false, live: true,
        })
    }
    pub(in crate::multitask::scheduler) fn claim(
        slot: usize,
        task_id: Option<u64>,
    ) -> Option<Self> {
        let record = {
            let mut row = try_cell(slot)?.state.lock();
            let record = row.producer?;
            let origin = Origin::of(record.handoff.phase)?;
            if row.reset_seal.is_some()
                || record.key.task_id != task_id
                || row.task_id != task_id
                || row.generation != record.key.generation
                || row.producer_nonce != record.key.nonce
                || row.deferred != Some(record.reason)
                || row.producing
                || row.cleanup != CleanupState::Vacant
                || row.kernel != KernelState::Vacant
            {
                return None;
            }
            if origin == Origin::ExecutorWait
                && !super::super::stack_resources::terminal_binding_matches(slot, task_id)
            {
                return None;
            }
            let nonce = row.producer_nonce.checked_add(1)?;
            let mut admitted = record;
            admitted.key.nonce = nonce;
            admitted.handoff.phase = Phase::Claimed;
            row.producer_nonce = nonce;
            row.producer = Some(admitted);
            row.deferred = None;
            row.producing = true;
            (admitted, origin)
        };
        let (record, origin) = record;
        Some(Self {
            slot,
            key: record.key,
            reason: record.reason,
            detach: record.detach,
            turn: record.turn,
            origin: Some(origin),
            effects: false,
            live: true,
        })
    }
    /// Preserve the first exact stop request without denying this kernel caller's
    /// resume. Only existing executor scopes may extend the loan until it drains.
    pub(in crate::multitask::scheduler) fn wait_for_executor(mut self) -> bool {
        let mut row = cell(self.slot).state.lock();
        if self.exact(&row)
            && !self.effects
            && self.origin.is_none()
            && row.producer.is_some_and(|p| p.handoff.phase == Phase::Reserved)
            && crate::multitask::current_identity::execution::kernel_executor::admit_stop_wait(
                self.slot,
                self.key.task_id,
            )
        {
            let Some(producer) = row.producer.as_mut() else {
                panic!("scheduler::retirement_cleanup::producer: missing producer record on wait-executor (slot={})", self.slot);
            };
            producer.handoff.phase = Phase::WaitingExecutor;
            row.reason = Some(self.reason);
            row.deferred = Some(self.reason);
            row.producing = false;
            self.live = false;
            mark_reap_pending();
        }
        drop(row);
        // Otherwise the untouched producer rolls back; no descriptor inference
        // or user continuation is converted into executor retirement custody.
        !self.live
    }
    #[cfg(test)]
    pub(in crate::multitask::scheduler) fn waited_for_executor(&self) -> bool {
        self.origin == Some(Origin::ExecutorWait)
    }
    /// The exact origin of a claimed or retained producer; `None` for a fresh
    /// reservation. Every claimant restarts the withdrawal from the top.
    pub(in crate::multitask::scheduler) fn origin(&self) -> Option<Origin> {
        self.origin
    }
    pub(super) fn waiting_executor(record: Record) -> bool {
        record.handoff.phase == Phase::WaitingExecutor
    }

    pub(in crate::multitask::scheduler) fn slot(&self) -> usize {
        self.slot
    }
    pub(in crate::multitask::scheduler) fn task_id(&self) -> Option<u64> {
        self.key.task_id
    }
    pub(in crate::multitask::scheduler) fn reason(&self) -> TaskRetireReason {
        self.reason
    }
    pub(in crate::multitask::scheduler) fn detach(&self) -> bool {
        self.detach
    }
    fn exact(&self, row: &SlotState) -> bool {
        self.live
            && row.generation == self.key.generation
            && row.producer_nonce == self.key.nonce
            && row.task_id == self.key.task_id
            && row.producer.is_some_and(|record| {
                record.key == self.key
                    && record.reason == self.reason
                    && record.detach == self.detach
                    && record.turn == self.turn
            })
    }
    pub(in crate::multitask::scheduler) fn bind_process_turn(&mut self, turn: Credential) {
        assert!(
            turn.matches_member(self.slot, self.key.task_id),
            "terminal process turn changed slot UID"
        );
        let mut row = cell(self.slot).state.lock();
        assert!(
            self.exact(&row)
                && !self.effects
                && self.turn.is_none()
                && row
                    .producer
                    .is_some_and(|r| matches!(r.handoff.phase, Phase::Reserved | Phase::Claimed)),
            "terminal process turn bound after effects"
        );
        let Some(producer) = row.producer.as_mut() else {
            panic!("scheduler::retirement_cleanup::producer: missing producer record on bind turn (slot={})", self.slot);
        };
        producer.turn = Some(turn);
        self.turn = Some(turn);
    }

    pub(in crate::multitask::scheduler) fn begin_effects(&mut self) {
        let mut row = cell(self.slot).state.lock();
        assert!(
            self.exact(&row)
                && !self.effects
                && row.producing
                && row
                    .producer
                    .is_some_and(|r| matches!(r.handoff.phase, Phase::Reserved | Phase::Claimed)),
            "terminal producer lost effect admission"
        );
        let Some(producer) = row.producer.as_mut() else {
            panic!("scheduler::retirement_cleanup::producer: missing producer record on begin effects (slot={})", self.slot);
        };
        producer.handoff.phase = Phase::Effects;
        self.effects = true;
    }
    /// Retain the SAME original loan after complete stop withdrawal, before
    /// borrower drain/process election. No handoff gap, new nonce or consumer
    /// ACK: untouched abandonment restores the original deferred stop.
    pub(in crate::multitask::scheduler) fn retain_stopped(mut self) -> Self {
        {
            let mut row = cell(self.slot).state.lock();
            assert!(
                self.exact(&row)
                    && self.effects
                    && self.turn.is_none()
                    && row.producing
                    && row.producer.is_some_and(|p| p.handoff.phase == Phase::Effects),
                "terminal stop retention lost original effects owner"
            );
            row.reason = Some(self.reason);
            row.deferred = Some(self.reason);
            let Some(producer) = row.producer.as_mut() else {
                panic!("scheduler::retirement_cleanup::producer: missing producer record on stop retention (slot={})", self.slot);
            };
            producer.handoff.phase = Phase::Claimed;
        }
        self.effects = false;
        // Withdrawn now, whatever the claim origin was: an untouched rollback
        // from here restores a withdrawn `Deferred` stop, never an executor
        // wait or a park.
        self.origin = Some(Origin::Withdrawn);
        self
    }

    /// Park an untouched producer whose target cannot be withdrawn yet because
    /// another CPU's dispatch claim of it is in flight.
    ///
    /// Nothing has been withdrawn, so the stop request is the whole state: it is
    /// recorded as deferred and the next claimant restarts the withdrawal from
    /// the top, by which time the claiming CPU has published the task as its
    /// Current and the ordinary remote stop applies. The request is not lost.
    pub(in crate::multitask::scheduler) fn park_unwithdrawn(mut self) {
        let parked = Some(self.reason);
        {
            let mut cell = cell(self.slot).state.lock();
            assert!(
                self.exact(&cell)
                    && !self.effects
                    && self.origin.is_none_or(|origin| !origin.withdrawn())
                    && cell.producing
                    && cell
                        .producer
                        .is_some_and(|r| matches!(r.handoff.phase, Phase::Reserved | Phase::Claimed)),
                "terminal park lacks an untouched original producer"
            );
            if let Some(record) = cell.producer.as_mut() {
                record.handoff.phase = Phase::Parked;
            }
            cell.reason = parked;
            cell.deferred = parked;
            cell.producing = false;
        }
        self.live = false;
        mark_reap_pending();
    }

    pub(in crate::multitask::scheduler) fn defer(mut self) {
        {
            let mut row = cell(self.slot).state.lock();
            assert!(
                self.exact(&row) && self.effects && row.producer.is_some_and(|p| p.handoff.phase == Phase::Effects),
                "terminal deferral lacks exact effects owner"
            );
            let Some(producer) = row.producer.as_mut() else {
                panic!("scheduler::retirement_cleanup::producer: missing producer record on deferral (slot={})", self.slot);
            };
            producer.handoff.phase = Phase::Deferred;
            row.reason = Some(self.reason);
            row.deferred = Some(self.reason);
            row.producing = false;
        }
        self.live = false;
        mark_reap_pending();
    }
    pub(in crate::multitask::scheduler) fn publish(
        mut self,
        cleanup: Option<RetiredTaskCleanup>,
        effects: RetirementSideEffect,
    ) -> Publication {
        assert!(
            self.turn.is_none_or(|turn| turn.admits_publication()),
            "terminal publication lacks exact stopped process turn"
        );
        {
            let mut row = cell(self.slot).state.lock();
            assert!(
                self.exact(&row)
                    && self.effects
                    && row.reset_seal.is_none()
                    && row.producing
                    && row.producer.is_some_and(|p| p.handoff.phase == Phase::Effects)
                    && row.cleanup == CleanupState::Vacant
                    && row.kernel == KernelState::Vacant,
                "terminal publication lacks exact producer"
            );
            assert!(
                cleanup.is_none_or(|c| Some(c.task_id) == self.key.task_id)
                    && effects.task_id() == self.key.task_id,
                "terminal payload changed producer UID"
            );
            row.reason = Some(self.reason);
            row.deferred = None;
            row.cleanup = cleanup
                .map(CleanupState::Pending)
                .unwrap_or(CleanupState::Complete);
            row.kernel = KernelState::Pending(effects);
            row.producer = None;
            row.producing = false;
        }
        self.live = false;
        mark_reap_pending();
        Publication { turn: self.turn }
    }
}
impl Drop for Producer {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let mut row = cell(self.slot).state.lock();
        assert!(self.exact(&row), "terminal rollback lost exact producer");
        let Some(producer) = row.producer.as_mut() else {
            panic!("scheduler::retirement_cleanup::producer: missing producer record on rollback (slot={})", self.slot);
        };
        let handoff = &mut producer.handoff;
        let joined = handoff.joined_current_exit();
        match handoff.rollback(self.effects, self.origin.map(Origin::phase)) {
            Some(Phase::Poisoned) => row.producing = true,
            Some(_) => {
                row.reason = Some(self.reason);
                row.deferred = Some(self.reason);
                row.producing = false;
            }
            None => {
                row.producer = None;
                row.producing = false;
                row.task_id = None;
            }
        }
        drop(row);
        if joined && !self.effects {
            // Housekeeping can have scanned while the producer was active.
            // Publish a new hint after the row becomes claimable.
            mark_reap_pending();
        }
    }
}
/// Actual producer/consumer/reset path for native process-turn witnesses only.
#[cfg(test)]
pub(in crate::multitask) fn publish_process_turn_fixture(
    slot: usize,
    id: u64,
    turn: Credential,
) -> Publication {
    let mut owner = Producer::begin(slot, Some(id), TaskRetireReason::Exited, true).unwrap();
    owner.bind_process_turn(turn);
    owner.begin_effects();
    let publication = owner.publish(None, RetirementSideEffect::new(Some(id), None));
    let (generation, effects) = cell(slot).claim_kernel().unwrap();
    cell(slot).complete_kernel(generation, effects);
    cell(slot).reset();
    publication
}
/// Fixture isolation/poison recovery only, never production reopening.
#[cfg(test)]
pub(in crate::multitask) fn reset_process_turn_fixture(slot: usize) {
    let mut row = cell(slot).state.lock();
    let generation = row.generation;
    let nonce = row.producer_nonce;
    *row = SlotState::new();
    row.generation = generation;
    row.producer_nonce = nonce;
}
#[cfg(test)]
mod tests;
