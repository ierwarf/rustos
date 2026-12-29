//! CPU-local scheduler ownership publication.
//!
//! - **Owner:** independent dispatch turns own every dense CPU's Current and
//!   Transition publication; no global scheduler lock exists.
//! - **Boundary:** a private CPU-local dispatch scratch slot is loaded from
//!   and returned to the invoking CPU's published current slot.  The
//!   `Scheduler` catalog never stores a shared mutable current-task field.
//! - **Lifecycle:** BSP bootstrap ownership precedes AP idle publication. A
//!   later handoff reserves the incoming slot while retaining the outgoing
//!   stack, then assembly releases the outgoing owner only after switching
//!   `rsp` to the selected frame.
//! - **Concurrency:** CPU-local reentry exclusion, original claims and physical
//!   banks retain switch custody; scalar slots are remote observations only.
//! - **Failure:** duplicate publication, overlapping transition, inactive AP
//!   entry, or one task on two CPUs is an immediate scheduler panic.
//! - **Forbidden:** remote lifetime code must not infer ownership from the
//!   scheduler scratch field, release an outgoing stack before the assembly
//!   commit boundary, or infer authority from inactive slot values.
//! - **Evidence:** `cpu-online-lifecycle`, `scheduler-lifecycle`, and
//!   `scheduler-cpu-ownership`.

mod resident_ack;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nucleus_core::util::{cache_padded::CachePadded, lockdep::MAX_TRACKED_CPUS};

// Every handoff writes these words. Packed arrays make independent CPUs
// invalidate each other's Current/Transition/ACK publications on every switch.
type CpuSlot = CachePadded<AtomicUsize>;
type CpuFlag = CachePadded<AtomicBool>;
const fn slot_word(value: usize) -> CpuSlot { CachePadded::new(AtomicUsize::new(value)) }
const fn flag_word(value: bool) -> CpuFlag { CachePadded::new(AtomicBool::new(value)) }

use super::task_table::MAX_TASK_SLOTS;
// ORDERING: This is a one-way scheduler publication. Interrupt leaves need
// only know whether the fully initialized scheduler may be entered; taking the
// global lock merely to read its root slot doubled every SMP timer/IPI
// transaction.
static SCHEDULER_INITIALIZED: AtomicBool = AtomicBool::new(false);
static CURRENT_TASK_SLOTS: [CpuSlot; MAX_TRACKED_CPUS] = [const { slot_word(0) }; MAX_TRACKED_CPUS];
static CURRENT_TASK_ACTIVE: [CpuFlag; MAX_TRACKED_CPUS] = [const { flag_word(false) }; MAX_TRACKED_CPUS];
static CURRENT_TASK_IDLE: [CpuFlag; MAX_TRACKED_CPUS] = [const { flag_word(false) }; MAX_TRACKED_CPUS];
/// One past the highest CPU ever admitted as a Current publisher. Execution-owner
/// scans cover only `0..bound`: a CPU at or above it has never published a task,
/// so it cannot own one. Raised (Release) before the CPU's first admission store.
static ADMITTED_CPU_BOUND: AtomicUsize = AtomicUsize::new(0);
// This is private working state for one CPU's dispatch turn.  Unlike
// `CURRENT_TASK_SLOTS`, it is never remote lifetime or execution authority:
// remote readers use the release-published current/transition pair below.
// Keeping it out of `Scheduler` removes the last mutable current-task scratch
// word from the lifecycle catalog without publishing an incoming task before
// the assembly RSP switch commits.
static SCHEDULER_CURRENT_TASK_SCRATCH: [CpuSlot; MAX_TRACKED_CPUS] = [const { slot_word(0) }; MAX_TRACKED_CPUS];
static TRANSITION_FROM_SLOTS: [CpuSlot; MAX_TRACKED_CPUS] = [const { slot_word(0) }; MAX_TRACKED_CPUS];
static TRANSITION_ACTIVE: [CpuFlag; MAX_TRACKED_CPUS] = [const { flag_word(false) }; MAX_TRACKED_CPUS];

#[cfg(test)]
mod test_support;
#[cfg(test)]
pub(super) use test_support::{
    install_test_current_owner, install_test_transition_owner,
    with_test_current_scalar, with_initialized_fixture,
    test_publication_lock, with_test_activation_return, with_test_rejected_activation_return,
};

/// Compatibility telemetry for the deleted global lock. There are no global
/// scheduler acquisitions in any profile; CPU-local owners report separately.
pub(super) fn take_acquire_site_census() -> ([(&'static str, u32, u64); 64], u64) {
    ([("", 0, 0); 64], 0)
}

pub(super) fn scheduler_initialized() -> bool {
    // ORDERING: Acquire observes reset, every AP idle context, and BSP current
    // execution preparation published before the one-way Release below.
    SCHEDULER_INITIALIZED.load(Ordering::Acquire)
}

pub(super) fn publish_scheduler_initialized(image: &super::scheduler::bootstrap::ReadyImage<'_>) {
    image.assert_complete();
    // ORDERING: Release publishes the fully initialized image exactly once.
    // The scheduler has no supported teardown; duplicate initialization is a
    // lifecycle violation rather than a state transition that can be retried.
    // ORDERING: Acquire on failure distinguishes the duplicate publisher.
    assert!(
        SCHEDULER_INITIALIZED
            .compare_exchange(false, true, Ordering::Release, Ordering::Acquire)
            .is_ok(),
        "scheduler invariant: initialized lifecycle published twice"
    );
}

pub(super) mod dispatch_turn;
pub(super) mod irq_entry;

/// The publication edge immediately before a scheduler returns to assembly.
///
/// It deliberately owns no lock and changes no scheduling policy. The
/// assembly commit still clears the outgoing transition only after installing
/// the incoming RSP. Keeping that edge reusable is the prerequisite for a
/// future local dispatcher to preserve the same stack-lifetime protocol.
pub(super) struct CpuSwitchPublication {
    cpu: usize,
    from: usize,
    to: usize,
    to_idle: bool,
}

impl CpuSwitchPublication {
    /// Constructs the sole pre-return CPU-switch publication sequence.
    /// The original CPU-local turn uses this constructor instead of copying
    /// its Release stores.
    fn new(cpu: usize, from: usize, to: usize, to_idle: bool) -> Self {
        assert!(
            cpu < MAX_TRACKED_CPUS,
            "scheduler CPU exceeds publication capacity"
        );
        assert!(
            from < MAX_TASK_SLOTS,
            "outgoing scheduler slot exceeds capacity"
        );
        assert!(
            to < MAX_TASK_SLOTS,
            "incoming scheduler slot exceeds capacity"
        );
        Self {
            cpu,
            from,
            to,
            to_idle,
        }
    }

    fn publish_before_return(self) {
        super::current_identity::execution::banks::publish(self.cpu, self.from, self.to);
        // Allocation custody crosses this edge before publication can expose
        // the outgoing task's absence. No leaf lock enters assembly.
        super::scheduler::stack_resources::cpu_leases::publish(self.cpu, self.from, self.to);
        // ORDERING: the bank moves above are plain stores of the owning CPU; one full
        // fence orders them before the scalar publication remote paths act on, where
        // each move used to be its own locked exchange.
        // ORDERING: SeqCst separates the prior `swap_paired` bank moves from the
    // `PAIR_ACK_ACTIVE` publication consumed at the incoming RSP commit.
    core::sync::atomic::fence(Ordering::SeqCst);
        self.publish_scalars();
    }

    /// Integer-only protocol projection, explicitly selected by its fixture;
    /// real native resource turns execute publish_before_return unchanged.
    #[cfg(test)]
    fn publish_phase_model(self) {
        super::current_identity::execution::banks::publish(self.cpu, self.from, self.to);
        self.publish_scalars();
    }

    fn publish_scalars(self) {
        if self.to != self.from {
            // ORDERING: Publish the outgoing slot before activating the
            // transition. Remote lifetime and selection paths must retain its
            // stack until assembly has installed the incoming `rsp`.
            TRANSITION_FROM_SLOTS[self.cpu].store(self.from, Ordering::Release);
            // ORDERING: Release activates the transition only after the
            // outgoing slot is published.
            TRANSITION_ACTIVE[self.cpu].store(true, Ordering::Release);
        }
        // ORDERING: Release publishes the exact task slot selected for this
        // CPU. A changed handoff already published the outgoing transition,
        // so both stacks remain owned until the assembly commit callback.
        CURRENT_TASK_SLOTS[self.cpu].store(self.to, Ordering::Release);
        // ORDERING: Release publishes the selected slot's scheduler-derived
        // Idle class after the slot itself. Periodic interrupt leaves may use
        // this one bit only to retain an idle continuation when every local
        // and foreign runqueue publication is empty.
        // ORDERING: Release publishes the derived Idle bit after the current slot word.
        CURRENT_TASK_IDLE[self.cpu].store(self.to_idle, Ordering::Release);
    }
}

pub(super) fn assert_initial_image_absent() {
    assert!(
        CURRENT_TASK_ACTIVE
            .iter()
            // ORDERING: Acquire observes producer admission before consuming its immutable tuple or published Current.
            .all(|active| !active.load(Ordering::Acquire)),
        "bootstrap overlaps published Current"
    );
}

/// Exact image scope qualifies this turn; no directory is acquired or renamed.
pub(super) fn with_bootstrap_turn<R>(
    preemption: nucleus_core::util::lockdep::DispatchPreemption<'static>,
    scope: &super::scheduler::bootstrap::HardwareScope<'_>,
    idle: bool,
    install: impl FnOnce(&dispatch_turn::CpuDispatchTurn<'static>) -> R,
) -> R {
    let cpu = preemption.cpu();
    scope.assert_current(cpu);
    let slot = scope.slot();
    let mut turn = dispatch_turn::begin(preemption, slot);
    turn.mask_irqs();
    let result = install(&turn);
    scope.assert_current(cpu);
    turn.publish_return(slot, idle).after_directory_unlock();
    result
}

/// Exact exec image owns this unchanged-Current control return. No directory,
/// next-task scratch or fresh selection authority participates.
pub(super) fn with_exec_image_turn<R>(
    preemption: nucleus_core::util::lockdep::DispatchPreemption<'static>,
    image: &super::scheduler::exec_transaction::ExecImageLease<'_>,
    install: impl FnOnce(&nucleus_core::util::lockdep::DispatchPreemption<'static>) -> R,
) -> Option<R> {
    let cpu = preemption.cpu();
    let slot = image.cpu_actor(cpu)?;
    let mut turn = dispatch_turn::begin(preemption, slot);
    turn.mask_irqs();
    let result = install(turn.preemption());
    let idle = image.finish_cpu_actor(cpu, slot);
    let completion = turn.publish_return(slot, idle);
    super::irq::flush_deferred_target_reschedules();
    completion.after_directory_unlock();
    Some(result)
}

pub(super) fn publish_cpu_current_task(image: &super::scheduler::bootstrap::InitialCpu<'_>) {
    image.assert_publication();
    let logical_index = image.cpu();
    let slot = image.slot();
    assert!(
        logical_index < CURRENT_TASK_SLOTS.len() && slot < MAX_TASK_SLOTS,
        "scheduler invariant: invalid per-CPU current-task publication"
    );
    // ORDERING: Acquire rejects duplicate publication of an active CPU slot.
    assert!(
        !CURRENT_TASK_ACTIVE[logical_index].load(Ordering::Acquire),
        "scheduler invariant: CPU current-task slot published twice"
    );
    assert!(
        !slot_has_remote_owner(logical_index, slot),
        "scheduler invariant: initial task already runs on another CPU"
    );
    #[cfg(not(test))]
    {
        super::scheduler::stack_resources::cpu_leases::initialize(image);
    }
    // ORDERING: Release makes the initialized idle context visible before the
    // AP is allowed to enter scheduler code.
    CURRENT_TASK_SLOTS[logical_index].store(slot, Ordering::Release);
    // The private scratch starts from the same initial context, but it is not
    // an execution-owner publication.  The Release store above remains the
    // only initial current-task authority observed by another CPU.
    set_scheduler_current_task_scratch_for_cpu(logical_index, slot);
    // ORDERING: this Release follows the exact slot publication above. AP
    // initial publications are private idle tasks; BSP slot zero is still
    // bootstrap work here and becomes Idle only after `mark_root_idle`.
    CURRENT_TASK_IDLE[logical_index].store(logical_index != 0, Ordering::Release);
    // ORDERING: Release; the bound precedes the admission it covers.
    ADMITTED_CPU_BOUND.fetch_max(logical_index + 1, Ordering::Release);
    // ORDERING: Release publishes ownership only after the exact task slot.
    CURRENT_TASK_ACTIVE[logical_index].store(true, Ordering::Release);
}

/// Returns the caller CPU's private scheduler-turn scratch slot.
///
/// This word is protected by the caller's scheduler dispatch exclusion and is
/// deliberately not a substitute for `CURRENT_TASK_SLOTS`: only the latter,
/// together with `TRANSITION_*`, grants remote execution/lifetime authority.
#[inline]
#[cfg(test)]
pub(super) fn scheduler_current_task_scratch() -> usize {
    let logical_index = scheduler_turn_logical_index();
    scheduler_current_task_scratch_for_cpu(logical_index)
}

/// Exact private scratch authority belongs to this CPU's unique local turn.
/// The global owner CPU is diagnostic publication only; a foreign CPU can no
/// longer derive scratch permission from whichever directory writer holds it.
#[inline]
#[cfg(any(rustos_boot_image, test))]
pub(super) fn scheduler_turn_logical_index() -> usize {
    dispatch_turn::current_cpu()
}

#[cfg(test)]
pub(in crate::multitask) fn has_placement(cpu: usize, slot: usize) -> bool {
    dispatch_turn::has_placement(cpu, slot)
}

pub(in crate::multitask) fn current_placement_scope(
    cpu: usize,
    slot: usize,
) -> Option<Option<super::scheduler::PlacementGrant>> {
    dispatch_turn::current_placement_scope(cpu, slot)
}
pub(in crate::multitask) fn retain_placement(cpu: usize, grant: super::scheduler::PlacementGrant) {
    dispatch_turn::retain_placement(cpu, grant);
}

#[cfg(test)]
pub(super) fn can_retain_mm_activation(
    cpu: usize,
    incoming: &super::scheduler::stack_resources::activation::ActivationCredential,
) -> bool {
    dispatch_turn::can_retain_activation(cpu, incoming)
}

pub(super) fn can_retain_mm_identity(
    cpu: usize,
    slot: usize,
    task_id: u64,
    mm: &super::process_table::MmExecutionPin,
) -> bool {
    dispatch_turn::can_retain_identity(cpu, slot, task_id, mm)
}
pub(super) fn retain_mm_activation(
    cpu: usize,
    incoming: super::scheduler::stack_resources::activation::ActivationCredential,
) {
    dispatch_turn::retain_activation(cpu, incoming);
}

#[inline]
#[cfg(test)]
fn scheduler_current_task_scratch_for_cpu(logical_index: usize) -> usize {
    assert!(
        logical_index < SCHEDULER_CURRENT_TASK_SCRATCH.len(),
        "scheduler invariant: CPU-local dispatch scratch CPU exceeds capacity"
    );
    // ORDERING: this is same-CPU scratch behind the raw scheduler exclusion;
    // a remote reader must instead acquire the release-published owner state.
    SCHEDULER_CURRENT_TASK_SCRATCH[logical_index].load(Ordering::Relaxed)
}

#[inline]
pub(in crate::multitask) fn set_scheduler_current_task_scratch_for_cpu(logical_index: usize, slot: usize) {
    assert!(
        logical_index < SCHEDULER_CURRENT_TASK_SCRATCH.len() && slot < MAX_TASK_SLOTS,
        "scheduler invariant: invalid CPU-local dispatch scratch publication"
    );
    // ORDERING: see `scheduler_current_task_scratch_for_cpu`; this local
    // working value is never a cross-CPU ownership publication.
    SCHEDULER_CURRENT_TASK_SCRATCH[logical_index].store(slot, Ordering::Relaxed);
}

pub(super) fn current_cpu_task_is_idle(logical_index: usize) -> bool {
    if logical_index >= CURRENT_TASK_IDLE.len() {
        return false;
    }
    // ORDERING: Acquire observes the exact current-slot publication that
    // precedes this derived class bit.
    CURRENT_TASK_IDLE[logical_index].load(Ordering::Acquire)
}

/// The slot the asking CPU is currently running, or `None` when the slot has
/// not been admitted yet. Callers must already have interrupts masked, which
/// is what keeps the answer from changing underneath them.
///
/// The logical index is derived once and threaded into the admission test.
/// Deriving it twice was not merely redundant: the admission and the slot read
/// would answer for two separately derived CPUs, so the saving is incidental to
/// making the pair name one CPU by construction.
pub(crate) fn current_cpu_task_slot() -> Option<usize> {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    if !cpu_task_slot_admitted(logical_index) {
        return None;
    }
    let slot = CURRENT_TASK_SLOTS.get(logical_index)?;
    // ORDERING: Acquire pairs with the current-slot publication in dispatch
    // and in `publish_cpu_current_task`.
    Some(slot.load(Ordering::Acquire))
}

/// Reports whether the calling CPU may safely enter current-task snapshot
/// paths. Early AP boot and panic/log formatting use this as a non-blocking
/// authority check before touching scheduler-owned state.
pub(super) fn current_cpu_task_slot_admitted() -> bool {
    cpu_task_slot_admitted(nucleus_core::util::lockdep::current_cpu_index())
}

/// The admission test above, against an already-derived logical index.
#[inline]
fn cpu_task_slot_admitted(logical_index: usize) -> bool {
    logical_index < CURRENT_TASK_ACTIVE.len()
        // ORDERING: Acquire pairs with initial current-slot publication and
        // prevents a snapshot from observing an uninitialized slot value.
        && CURRENT_TASK_ACTIVE[logical_index].load(Ordering::Acquire)
        // ORDERING: A current-task observation cannot be attributed safely
        // until assembly has release-cleared the outgoing stack transition.
        && !TRANSITION_ACTIVE[logical_index].load(Ordering::Acquire)
}

/// The slot `cpu` has published as current, if it has admitted one.
///
/// Unlike `current_cpu_task_slot`, this answers for any CPU rather than the
/// caller's, and it deliberately does not exclude an active stack transition:
/// the outgoing task of a transition is still executing as far as ownership is
/// concerned, which is exactly the window the runnable bit has to stay correct
/// across.
pub(super) fn published_current_slot(cpu: usize) -> Option<usize> {
    // ORDERING: Acquire pairs with initial current-slot publication.
    if !CURRENT_TASK_ACTIVE.get(cpu)?.load(Ordering::Acquire) {
        return None;
    }
    // ORDERING: Acquire pairs with the current-slot publication in dispatch.
    Some(CURRENT_TASK_SLOTS.get(cpu)?.load(Ordering::Acquire))
}

/// Releases the outgoing stack only after the interrupt stub has changed
/// `rsp` to the incoming saved frame. This callback must remain allocation-
/// free, lock-free, and callable with interrupts disabled.
/// Slot whose lane switch awaits its RSP ACK on this CPU (`usize::MAX` = none).
/// Only that CPU's masked trap writes it, and only its commit callback reads it.
static LANE_ACK_FROM: [CpuSlot; MAX_TRACKED_CPUS] =
    [const { slot_word(usize::MAX) }; MAX_TRACKED_CPUS];
/// The parking ticket the lane leaves with its ACK: the saved RSP it published for the
/// outgoing task and the owner generation of the Blocked word it committed. The ACK
/// parks from these instead of re-reading the owner word and the frame token the lane
/// wrote one step earlier; `resident::park` still re-validates the owner after publishing.
static LANE_ACK_RSP: [CpuSlot; MAX_TRACKED_CPUS] = [const { slot_word(0) }; MAX_TRACKED_CPUS];
static LANE_ACK_GENERATION: [CpuSlot; MAX_TRACKED_CPUS] = [const { slot_word(0) }; MAX_TRACKED_CPUS];
static PAIR_ACK_ACTIVE: [CpuFlag; MAX_TRACKED_CPUS] = [const { flag_word(false) }; MAX_TRACKED_CPUS];

/// No dispatch turn, uncommitted RSP handoff or missing Current on this CPU:
/// the preconditions for a lane switch, which never opens a `CpuDispatchTurn`.
pub(in crate::multitask) fn lane_idle(cpu: usize) -> bool {
    // ORDERING: Acquire pairs with the Release stores of the RSP commit and of
    // the current-slot publication, so a vacant observation is a settled CPU.
    dispatch_turn::lane_vacant(cpu)
        && !TRANSITION_ACTIVE[cpu].load(Ordering::Acquire)
        // ORDERING: Acquire pairs with initial current-slot admission Release store.
        && CURRENT_TASK_ACTIVE[cpu].load(Ordering::Acquire)
        // ORDERING: Relaxed; only this CPU's masked trap and commit callback touch it.
        && LANE_ACK_FROM[cpu].load(Ordering::Relaxed) == usize::MAX
        && !PAIR_ACK_ACTIVE[cpu].load(Ordering::Relaxed)
}

/// Publish a paired execution switch (no `ResidentCell` or outgoing pin tear-down).
/// Both `cpu_leases::swap_paired` and `banks::swap_paired` already exchanged the
/// active `current` loans before this call, so fence them before scalar publication
/// and arm `PAIR_ACK_ACTIVE[cpu]` so `commit_context_switch_at_rsp` clears
/// `TRANSITION_ACTIVE[cpu]` directly after `mov rsp, next_rsp`.
pub(in crate::multitask) fn pair_publish(cpu: usize, from: usize, to: usize) {
    // ORDERING: SeqCst separates the prior `swap_paired` bank moves from the
    // `PAIR_ACK_ACTIVE` publication consumed at the incoming RSP commit.
    core::sync::atomic::fence(Ordering::SeqCst);
    CpuSwitchPublication::new(cpu, from, to, false).publish_scalars();
    // ORDERING: Relaxed; only this CPU's masked trap and its commit callback touch it.
    PAIR_ACK_ACTIVE[cpu].store(true, Ordering::Relaxed);
}

/// Publish a lane switch exactly as a dispatch turn does (banks, Transition,
/// Current) and arm the ACK that releases or parks the outgoing loans.
pub(in crate::multitask) fn lane_publish(
    cpu: usize, from: usize, to: usize, saved_rsp: usize, generation: u64,
) {
    CpuSwitchPublication::new(cpu, from, to, false).publish_before_return();
    // ORDERING: Relaxed; see `lane_idle`. The Release stores above publish the switch,
    // and the ticket words are read only by this CPU's commit callback.
    LANE_ACK_RSP[cpu].store(saved_rsp, Ordering::Relaxed);
    // ORDERING: Relaxed; see above.
    LANE_ACK_GENERATION[cpu].store(generation as usize, Ordering::Relaxed);
    // ORDERING: Relaxed; see above. Written last: `lane_idle` reads it.
    LANE_ACK_FROM[cpu].store(from, Ordering::Relaxed);
}

pub(in crate::multitask) fn lane_install_placement(cpu: usize, grant: super::scheduler::PlacementGrant) {
    dispatch_turn::install_lane_placement(cpu, grant);
}

pub(super) extern "C" fn commit_context_switch() {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    assert!(
        logical_index < TRANSITION_ACTIVE.len(),
        "scheduler invariant: stack-handoff commit CPU exceeds capacity"
    );
    #[cfg(not(test))]
    let rsp: usize;
    #[cfg(not(test))]
    // SAFETY: read the ACTUAL incoming machine RSP before any lifetime ACK.
    // This instruction changes no stack, flags or memory.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags)); }
    #[cfg(not(test))]
    let observed_rsp = Some(rsp);
    // Native fixtures explicitly model earlier arrival, never machine RSP.
    #[cfg(test)]
    let observed_rsp = None;
    commit_context_switch_at_rsp(logical_index, observed_rsp);
}

pub(super) fn commit_context_switch_at_rsp(logical_index: usize, observed_rsp: Option<usize>) {
    // ORDERING: Relaxed; see `lane_idle`.
    // ORDERING: Relaxed; only this CPU's masked trap and this callback touch the word:
    // a load and a store, not a locked exchange.
    if PAIR_ACK_ACTIVE[logical_index].load(Ordering::Relaxed) {
        PAIR_ACK_ACTIVE[logical_index].store(false, Ordering::Relaxed);
        // ORDERING: Release makes the stack switch precede the transition clear.
        TRANSITION_ACTIVE[logical_index].store(false, Ordering::Release);
        #[cfg(rustos_kcov)]
        crate::user::kcov::sync_current_cpu(logical_index);
        return;
    }
    let lane_from = LANE_ACK_FROM[logical_index].load(Ordering::Relaxed);
    if lane_from != usize::MAX {
        // ORDERING: Relaxed; see above.
        LANE_ACK_FROM[logical_index].store(usize::MAX, Ordering::Relaxed);
        // A lane switch has no turn to commit: the RSP is already the incoming
        // task's. Release Transition, then release or park the outgoing loans.
        // ORDERING: Release makes the stack switch precede the transition clear.
        TRANSITION_ACTIVE[logical_index].store(false, Ordering::Release);
        super::scheduler::resident::commit_outgoing_lane(
            logical_index,
            lane_from,
            // ORDERING: Relaxed; written by this CPU's masked trap before the stub switched.
            LANE_ACK_RSP[logical_index].load(Ordering::Relaxed),
            LANE_ACK_GENERATION[logical_index].load(Ordering::Relaxed) as u64,
        );
        #[cfg(rustos_kcov)]
        crate::user::kcov::sync_current_cpu(logical_index);
        return;
    }
    let Some(commit) = dispatch_turn::begin_commit(logical_index) else {
        return;
    };
    #[cfg(not(test))]
    let Some(rsp) = observed_rsp else {
        panic!("multitask::cpu_local: hardware RSP commit requires actual machine observation");
    };
    #[cfg(test)]
    let rsp = observed_rsp.unwrap_or_else(|| commit.modeled_rsp());
    // Check original geometry and BOTH pin-bank roles before either ACK. No
    // lock, allocation, output, frame read or new permission occurs here.
    commit.assert_arrived(logical_index, rsp);
    // ORDERING: Acquire reads the slot this CPU published with its Transition.
    let outgoing = TRANSITION_FROM_SLOTS[logical_index].load(Ordering::Acquire);
    // The parking ticket belongs to the outgoing turn, not a later Blocked
    // generation that can run and reblock after the transition clears.
    resident_ack::capture_clear_commit(
        || super::scheduler::resident::parking_generation(outgoing),
        || {
            // ORDERING: Release publishes the completed architectural stack switch
            // before remote scheduler/lifetime readers observe transition clear.
            TRANSITION_ACTIVE[logical_index].store(false, Ordering::Release);
        },
        |ticket| {
            super::scheduler::resident::commit_outgoing(logical_index, outgoing, commit.physical_banks(), ticket);
        },
    );
    // Keep local reentry closed until the outgoing allocation has also been
    // released on the incoming RSP. A duplicate cannot spend a producer turn.
    commit.finish();
    #[cfg(rustos_kcov)]
    crate::user::kcov::sync_current_cpu(logical_index);
}

pub(super) fn task_slot_is_running(slot: usize) -> bool {
    task_execution_owner(slot).is_some()
}

/// Identifies why a task slot is still owned by a CPU.
///
/// `Transition` is deliberately distinct from `Current`: the outgoing task
/// has already published a reusable saved frame, but its old kernel stack is
/// still live until the assembly switch release-clears `TRANSITION_ACTIVE`.
/// A concurrent wake must make that task runnable for the next dispatch; it
/// must not apply the consumed-frame rule used for a currently executing task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TaskExecutionOwner {
    Current(usize),
    Transition(usize),
}

pub(super) fn task_execution_owner(slot: usize) -> Option<TaskExecutionOwner> {
    // ORDERING: Acquire pairs with the bound raise that precedes an admission.
    let bound = ADMITTED_CPU_BOUND.load(Ordering::Acquire).min(MAX_TRACKED_CPUS);
    task_execution_owner_in(
        &CURRENT_TASK_SLOTS[..bound],
        &CURRENT_TASK_ACTIVE[..bound],
        &TRANSITION_FROM_SLOTS[..bound],
        &TRANSITION_ACTIVE[..bound],
        slot,
    )
}

fn slot_has_remote_owner(logical_index: usize, slot: usize) -> bool {
    // ORDERING: Acquire pairs with the bound raise that precedes an admission.
    let bound = ADMITTED_CPU_BOUND.load(Ordering::Acquire).min(MAX_TRACKED_CPUS);
    slot_has_owner_in(
        &CURRENT_TASK_SLOTS[..bound],
        &CURRENT_TASK_ACTIVE[..bound],
        &TRANSITION_FROM_SLOTS[..bound],
        &TRANSITION_ACTIVE[..bound],
        logical_index,
        slot,
    )
}

fn slot_has_owner_in(
    slots: &[CpuSlot],
    active: &[CpuFlag],
    transition_slots: &[CpuSlot],
    transition_active: &[CpuFlag],
    excluded_cpu: usize,
    slot: usize,
) -> bool {
    assert_eq!(slots.len(), active.len());
    assert_eq!(slots.len(), transition_slots.len());
    assert_eq!(slots.len(), transition_active.len());
    for index in 0..slots.len() {
        if index == excluded_cpu {
            continue;
        }
        // ORDERING: Acquire observes admission before its task slot.
        if !active[index].load(Ordering::Acquire) {
            continue;
        }
        // ORDERING: Acquire reads slot/transition words after observing `active[index]`.
        if slots[index].load(Ordering::Acquire) == slot
            || (transition_active[index].load(Ordering::Acquire)
                && transition_slots[index].load(Ordering::Acquire) == slot)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
fn slot_is_running_in(
    slots: &[CpuSlot],
    active: &[CpuFlag],
    transition_slots: &[CpuSlot],
    transition_active: &[CpuFlag],
    slot: usize,
) -> bool {
    task_execution_owner_in(slots, active, transition_slots, transition_active, slot).is_some()
}

/// Scans every CPU for the slot's execution owner.
///
/// The per-CPU words are read one CPU at a time, so a task migrating from a
/// lower to a higher CPU index can be observed as the stale transition owner
/// on the first CPU and the fresh current owner on the second: dispatch only
/// installs it as current after the first CPU release-clears its transition.
/// A duplicate seen in one pass is therefore not yet a violation. Only a
/// duplicate that persists across several consecutive passes (a task cannot
/// keep migrating between the same reads) is a fatal ownership violation.
fn task_execution_owner_in(
    slots: &[CpuSlot],
    active: &[CpuFlag],
    transition_slots: &[CpuSlot],
    transition_active: &[CpuFlag],
    slot: usize,
) -> Option<TaskExecutionOwner> {
    const DUPLICATE_OWNER_PASSES: usize = 8;
    assert_eq!(slots.len(), active.len());
    assert_eq!(slots.len(), transition_slots.len());
    assert_eq!(slots.len(), transition_active.len());
    for _ in 0..DUPLICATE_OWNER_PASSES {
        if let Ok(owner) =
            scan_task_execution_owner(slots, active, transition_slots, transition_active, slot)
        {
            return owner;
        }
        core::hint::spin_loop();
    }
    panic!("scheduler invariant: one task has duplicate current/transition owners");
}

/// One pass over the CPUs; `Err` when the slot was seen with two owners.
fn scan_task_execution_owner(
    slots: &[CpuSlot],
    active: &[CpuFlag],
    transition_slots: &[CpuSlot],
    transition_active: &[CpuFlag],
    slot: usize,
) -> Result<Option<TaskExecutionOwner>, ()> {
    let mut owner = None;
    for logical_index in 0..slots.len() {
        // ORDERING: Acquire observes admission before its task slot.
        if !active[logical_index].load(Ordering::Acquire) {
            continue;
        }
        // ORDERING: Acquire pairs with the Release store publishing this CPU's current slot.
        let owns_current = slots[logical_index].load(Ordering::Acquire) == slot;
        // ORDERING: Acquire of the transition flag observes its outgoing slot
        // publication and retains that stack across the assembly switch.
        let owns_transition = transition_active[logical_index].load(Ordering::Acquire)
            && transition_slots[logical_index].load(Ordering::Acquire) == slot;
        if owns_current || owns_transition {
            // A slot may briefly be both the published current and the
            // transition-from slot on the *same* CPU. Prefer Transition: its
            // saved frame has been published and a wake must survive the
            // imminent transition clear. Seeing the slot on two CPUs in every
            // pass of the scan remains a fatal ownership violation.
            let observed = if owns_transition {
                TaskExecutionOwner::Transition(logical_index)
            } else {
                TaskExecutionOwner::Current(logical_index)
            };
            if owner.replace(observed).is_some() {
                return Err(());
            }
        }
    }
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::super::irq;
    use super::test_support::{
        install_test_current_owner, install_test_transition_owner_with_admission,
    };
    use super::{
        CpuSwitchPublication, Ordering, TaskExecutionOwner,
        slot_has_owner_in, slot_is_running_in, task_execution_owner, task_execution_owner_in,
        test_publication_lock, slot_word, flag_word,
        CURRENT_TASK_SLOTS, CURRENT_TASK_ACTIVE, CURRENT_TASK_IDLE,
        SCHEDULER_CURRENT_TASK_SCRATCH, TRANSITION_FROM_SLOTS, TRANSITION_ACTIVE, LANE_ACK_FROM,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct DeferredTargetFlushReset;

    impl DeferredTargetFlushReset {
        fn new() -> Self {
            irq::reset_test_deferred_target_reschedule_flush_epoch();
            Self
        }
    }

    impl Drop for DeferredTargetFlushReset {
        fn drop(&mut self) {
            irq::reset_test_deferred_target_reschedule_flush_epoch();
        }
    }

    #[test]
    fn per_cpu_switch_publications_have_disjoint_cache_lines() {
        fn check<T>(cells: &[T]) {
            assert!(core::mem::size_of::<T>() >= 64);
            for pair in cells.windows(2) {
                let first = &pair[0] as *const T as usize;
                let second = &pair[1] as *const T as usize;
                assert_eq!(first % 64, 0);
                assert!(second / 64 > first / 64);
            }
        }
        check(&CURRENT_TASK_SLOTS);
        check(&CURRENT_TASK_ACTIVE);
        check(&CURRENT_TASK_IDLE);
        check(&SCHEDULER_CURRENT_TASK_SCRATCH);
        check(&TRANSITION_FROM_SLOTS);
        check(&TRANSITION_ACTIVE);
        check(&LANE_ACK_FROM);
    }

    #[test]
    fn execution_owner_scan_is_bounded_by_admission_yet_finds_every_admitted_cpu() {
        let _lock = test_publication_lock();
        // Admit a high-numbered CPU first: the scan bound must cover it, and a task it
        // runs must still be found exactly as a full scan would find it.
        let high = nucleus_core::util::lockdep::MAX_TRACKED_CPUS - 1;
        let restore = install_test_current_owner(high, 21);
        // ORDERING: Acquire pairs with the Release bound raise made by the install.
        assert!(super::ADMITTED_CPU_BOUND.load(Ordering::Acquire) > high);
        assert_eq!(task_execution_owner(21), Some(TaskExecutionOwner::Current(high)));
        assert_eq!(task_execution_owner(22), None);
        drop(restore);
        assert_eq!(task_execution_owner(21), None);
    }

    #[test]
    fn current_task_ownership_ignores_offline_slots_and_is_cpu_distinct() {
        let slots = [slot_word(0), slot_word(17), slot_word(29)];
        let active = [flag_word(true), flag_word(true), flag_word(false)];
        let transition_slots = [slot_word(0), slot_word(17), slot_word(0)];
        let transition_active = [flag_word(false), flag_word(false), flag_word(false)];
        assert!(slot_is_running_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            0
        ));
        assert!(slot_is_running_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            17
        ));
        assert_eq!(
            task_execution_owner_in(&slots, &active, &transition_slots, &transition_active, 17),
            Some(TaskExecutionOwner::Current(1))
        );
        assert!(!slot_is_running_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            29
        ));
        assert!(slot_has_owner_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            2,
            17
        ));
        assert!(!slot_has_owner_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            1,
            17
        ));

        // ORDERING: Publish the outgoing stack transition before the incoming
        // current slot, exactly as the original CPU turn's publication does.
        transition_slots[1].store(17, Ordering::Release);
        transition_active[1].store(true, Ordering::Release);
        // ORDERING: Release matches the test's publication order after transition state.
        slots[1].store(23, Ordering::Release);
        assert!(slot_is_running_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            17
        ));
        assert!(slot_is_running_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            23
        ));
        assert_eq!(
            task_execution_owner_in(&slots, &active, &transition_slots, &transition_active, 17),
            Some(TaskExecutionOwner::Transition(1))
        );

        // ORDERING: Assembly clears the transition only after changing `rsp`.
        transition_active[1].store(false, Ordering::Release);
        assert!(!slot_is_running_in(
            &slots,
            &active,
            &transition_slots,
            &transition_active,
            17
        ));

        let _serial = test_publication_lock();
        let inactive_cpu = nucleus_core::util::lockdep::MAX_TRACKED_CPUS - 2;
        let active_cpu = nucleus_core::util::lockdep::MAX_TRACKED_CPUS - 1;
        let retained_slot = super::MAX_TASK_SLOTS - 3;
        let _inactive = install_test_transition_owner_with_admission(
            inactive_cpu,
            retained_slot - 1,
            retained_slot,
            false,
        );
        let _active = install_test_transition_owner_with_admission(
            active_cpu,
            retained_slot,
            retained_slot - 2,
            true,
        );
        assert_eq!(
            task_execution_owner(retained_slot),
            Some(TaskExecutionOwner::Current(active_cpu)),
            "an inactive CPU's stale transition must not collide with the active current owner"
        );
    }

    #[test]
    fn duplicate_current_or_transition_owner_panics() {
        let slots = [slot_word(41), slot_word(52)];
        let active = [flag_word(true), flag_word(true)];
        let transition_slots = [slot_word(0), slot_word(41)];
        let transition_active = [flag_word(false), flag_word(true)];

        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = task_execution_owner_in(
                    &slots,
                    &active,
                    &transition_slots,
                    &transition_active,
                    41,
                );
            }))
            .is_err(),
            "one slot published by two current/transition owners must fail-stop"
        );
    }

    #[test]
    fn a_task_migrating_between_cpu_reads_is_not_a_duplicate_owner() {
        // The task moves from CPU 0 (transition) to CPU 1 (current) the way
        // dispatch does: the transition clears before the incoming CPU
        // publishes it. A scan that reads CPU 0 and then CPU 1 may see both.
        const SLOT: usize = 77;
        const OTHER: usize = 5;
        let slots = [slot_word(OTHER), slot_word(OTHER)];
        let active = [flag_word(true), flag_word(true)];
        let transition_slots = [slot_word(SLOT), slot_word(OTHER)];
        let transition_active = [flag_word(true), flag_word(false)];
        struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                // ORDERING: the mover's Acquire load of the flag sees the stop.
                self.0.store(true, Ordering::Release);
            }
        }
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            // A failing scan must still release the mover or the scope hangs.
            let _stop_guard = StopOnDrop(&stop);
            scope.spawn(|| {
                // ORDERING: the stores below model dispatch publication, so each
                // is Release, as the production slot and transition words are.
                while !stop.load(Ordering::Acquire) {
                    // A real migration costs a context switch, orders of
                    // magnitude longer than one scan pass.
                    for _ in 0..200 {
                        core::hint::spin_loop();
                    }
                    // ORDERING: clear CPU 0's transition, then publish on CPU 1.
                    transition_active[0].store(false, Ordering::Release);
                    slots[1].store(SLOT, Ordering::Release);
                    // Back to CPU 0 through CPU 1's transition.
                    // ORDERING: CPU 1's transition is published before its slot clears.
                    transition_slots[1].store(SLOT, Ordering::Release);
                    transition_active[1].store(true, Ordering::Release);
                    slots[1].store(OTHER, Ordering::Release);
                    // ORDERING: the transition clears before CPU 0 republishes it.
                    transition_active[1].store(false, Ordering::Release);
                    transition_slots[0].store(SLOT, Ordering::Release);
                    transition_active[0].store(true, Ordering::Release);
                }
            });
            for _ in 0..200_000 {
                let _ = task_execution_owner_in(
                    &slots,
                    &active,
                    &transition_slots,
                    &transition_active,
                    SLOT,
                );
            }
        });
    }

    #[test]
    fn scheduler_guard_release_flushes_deferred_target_notification() {
        // Keep the historical mutation witness ID, but exercise the actual
        // independent IRQ owner. No global-lock fixture or scalar Current can
        // stand in for this born allocation's original physical/UID banks.
        super::super::scheduler::irq_entry_tests::current(|_| {
            let _flush_reset = DeferredTargetFlushReset::new();
            let mut scope = nucleus_core::util::lockdep::DispatchPreemption::enter();
            scope.mask_irqs();
            let entry = super::irq_entry::DispatchEntry::from_scope(scope);
            let target_cpu = 1;
            irq::prepare_test_deferred_target_reschedule(target_cpu);
            drop(entry);

            assert_eq!(irq::test_deferred_target_reschedule_pending_mask(), 0);
            assert_eq!(
                irq::test_deferred_target_reschedule_sent_mask(),
                1_u64 << target_cpu,
                "the release path must claim and validate the exact remote target"
            );
            assert_eq!(
                irq::test_deferred_target_reschedule_flush_epoch(),
                1,
                "the original IRQ turn must send one validated target notification"
            );
        });
    }

    #[test]
    fn guard_switch_publishes_outgoing_transition_before_current_slot() {
        let _serial = test_publication_lock();
        let logical_index = nucleus_core::util::lockdep::MAX_TRACKED_CPUS - 1;
        let outgoing_slot = super::MAX_TASK_SLOTS - 7;
        let incoming_slot = super::MAX_TASK_SLOTS - 6;
        let publication = install_test_current_owner(logical_index, outgoing_slot);

        CpuSwitchPublication {
            cpu: logical_index,
            from: outgoing_slot,
            to: incoming_slot,
            to_idle: false,
        }
        .publish_phase_model();

        assert_eq!(
            task_execution_owner(outgoing_slot),
            Some(TaskExecutionOwner::Transition(logical_index)),
            "the outgoing stack must become a transition owner before incoming current publication"
        );
        assert_eq!(
            task_execution_owner(incoming_slot),
            Some(TaskExecutionOwner::Current(logical_index)),
            "the same live publication must install the selected current slot"
        );
        publication.commit_assembly();
        assert_eq!(task_execution_owner(outgoing_slot), None);
    }
}
