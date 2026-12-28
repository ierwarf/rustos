//! Owner: constructor ACK and original one-shot initial CPU admission.
//! Boundary: hidden descriptor publication is separate from runtime claim/wake.
//! Lifecycle: Dormant -> Blocked ACK; original image alone joins initial Running.
//! Concurrency: exact owner CAS and image borrow; no owner leaf crosses work.
//! Failure: duplicate, foreign CPU/UID, reservation or typed wait fails closed.
//! Forbidden: Blocked ACK and copied owner generations never grant execution.
//! Evidence: actual born initial descriptor/interval/bank witnesses; HAL modeled.
use super::{OwnerEvent, RunOwnerState, frame_publication, owner, transition, validate_cpu, wait};

pub(in crate::multitask::scheduler) fn admit_blocked(slot: usize) {
    let owner = owner(slot);
    assert_eq!(
        owner.state,
        RunOwnerState::Dormant,
        "scheduler slot admitted twice"
    );
    let _ = transition(slot, owner, OwnerEvent::Admit, None)
        .unwrap_or_else(|observed| panic!("scheduler slot admission raced observed={observed:?}"))
        .settled();
}

/// The original one-shot CPU image, not a queue hint or copied generation,
/// admits a fully materialized hidden kernel after producer Blocked ACK.
pub(in crate::multitask::scheduler) fn admit_initial(
    image: &super::super::bootstrap::InitialCpu<'_>,
) {
    image.assert_materializing();
    let slot = image.slot();
    let cpu = image.cpu();
    validate_cpu(cpu);
    assert_eq!(
        super::super::current_identity::read_task_dispatch(slot).and_then(|p| p.task_id),
        Some(image.id()),
        "initial Running admission lost original UID"
    );
    assert!(!super::super::stack_resources::admission::is_reserved(slot));
    let owner = owner(slot);
    assert_eq!(
        owner.state,
        RunOwnerState::Blocked,
        "initial image spent twice"
    );
    assert!(
        !wait::armed(slot) && wait::reason(slot) == (wait::REASON_NONE, 0),
        "initial image acquired a typed wait intent"
    );
    let Ok(transitioned) = transition(slot, owner, OwnerEvent::AdmitInitial, Some(cpu)) else {
        panic!("scheduler::runqueue::admission: initial image Running publication raced (slot={slot}, cpu={cpu})");
    };
    let running = transitioned.settled();
    frame_publication::bind_local_owner_generation(slot, running.generation);
}

#[cfg(test)]
pub(in crate::multitask::scheduler) fn admit_running(slot: usize, cpu: usize) {
    validate_cpu(cpu);
    let owner = owner(slot);
    assert_eq!(
        owner.state,
        RunOwnerState::Dormant,
        "scheduler slot admitted twice"
    );
    let _ = transition(slot, owner, OwnerEvent::AdmitRunning, Some(cpu))
        .unwrap_or_else(|observed| {
            panic!("scheduler running admission raced observed={observed:?}")
        })
        .settled();
}
