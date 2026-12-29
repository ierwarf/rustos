//! Exec coordinator: original masked CPU retries; no directory or leaf spans waits.
use super::*;
use crate::multitask::{cpu_local, scheduler::exec_transaction};

/// Quiescence is a deadlock detector, not a latency bound: a descheduled vCPU or
/// loaded host must not turn a slow sibling ACK into a failure. Expiry cancels
/// the exec (the caller sees an error) instead of stopping the kernel.
const EXEC_QUIESCE_DEADLINE_NS: u64 = 30_000_000_000;

pub fn exec_current_user_process(
    address_space: ProcessAddressSpace,
    mut bootstrap: super::super::UserTaskBootstrap,
) -> Option<alloc::vec::Vec<crate::user::handles::KernelHandle>> {
    let linux_process_state = bootstrap.linux_process_state.take()?;
    let linux_memory_map = bootstrap.linux_memory_map.take()?;
    let linux_runtime_profile = bootstrap.linux_runtime_profile.take()?;
    let exec_path = alloc::string::String::from(bootstrap.exec_path());
    let new_root = address_space.root_phys().as_u64();
    let process_handle = interrupts::without_interrupts(owned_current_process_handle)?;
    let exec_reservation = super::super::process_table::begin_exec(process_handle)?;
    // Process wait completed with caller-enabled IPIs serviceable; exact
    // identity/resource producer owns admission, not directory enumeration.
    let Some((intent, current)) =
        exec_transaction::claim_exec_candidate(None, exec_reservation, false)
    else {
        super::super::process_table::cancel_exec(exec_reservation);
        return None;
    };
    assert!(current, "self exec lost own-CPU current scope");
    let Some(census) =
        super::super::process_placement::exec_membership::ExecMembership::begin(&intent)
    else {
        cancel_intent(intent);
        return None;
    };
    // Self remains dispatchable while waiting for siblings. Its owned image
    // scope, not this reschedulable barrier, closes the self dispatch gate.
    let start = crate::arch::clock::monotonic_nanos();
    loop {
        let ready = exec_transaction::quiescence::retry(&intent, &census);
        match ready {
            Some(true) => break,
            Some(false) => {}
            None => {
                // Cancellation may synchronously drain a queued exit.
                drop(census);
                cancel_intent(intent);
                return None;
            }
        }
        if crate::arch::clock::monotonic_nanos().saturating_sub(start)
            >= EXEC_QUIESCE_DEADLINE_NS
        {
            crate::debug::record_milestone(
                crate::debug::LogCategory::Process,
                "exec-quiesce-deadline",
                intent.slot() as u64,
                intent.task_id(),
            );
            drop(census);
            cancel_intent(intent);
            return None;
        }
        // The ACK comes from tasks on this or another CPU; spinning on an
        // already-requested reschedule would hold a single CPU for a quantum.
        super::super::yield_now();
    }
    complete_retirement_side_effects();
    if !super::super::process_table::authorize_exec(exec_reservation) {
        // Cancellation may synchronously drain a queued exit.
        drop(census);
        cancel_intent(intent);
        return None;
    }
    let finalized = exec_transaction::with_census_image(
        &intent,
        &census,
        exec_reservation,
        new_root,
        true,
        |lease| {
            let staged = super::super::process_table::stage_exec_state(
                exec_reservation,
                address_space,
                linux_process_state,
                linux_memory_map,
                linux_runtime_profile,
                exec_path.as_str(),
            )?;
            census.mark_staged();
            lease.bind_staged_mm(&staged);
        let Some(published) = lease.commit_image(&mut bootstrap, None) else {
            panic!(
                "multitask::current::exec: authorized self exec lost its reserved scheduler target"
            );
        };
            Some(super::super::process_table::finalize_exec_state(
                staged, published,
            ))
        },
    );
    let Some(Some(finalized)) = finalized else {
        // Cancellation may synchronously drain a queued exit.
        drop(census);
        cancel_intent(intent);
        return None;
    };

    census.finish(&finalized);
    let pending_exit_status = finalized.pending_exit_status();
    let (process_id, exit_pending, closed, old_state) = finalized.into_parts();
    old_state.retire_execution_state();
    kernel_mm::api::address_space::drain_retired_address_spaces(16);
    if exit_pending {
        assert!(
            super::group_exit::terminate_with_status(
                process_id,
                pending_exit_status.unwrap_or(0),
            ),
            "exec-finalized pending exit lost scheduler ownership"
        );
        super::super::request_user_return_reschedule();
        super::super::kick_housekeeping_executor();
    } else {
        complete_retirement_side_effects();
    }
    Some(closed)
}

/// Why a target exec was refused before any image effect. Reported to the
/// committing service so a failed `execve` names the stage instead of a bare
/// "no such process".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecRefusal {
    /// The bootstrap lacks Linux process state, memory map or runtime profile.
    IncompleteBootstrap,
    /// No live Linux main thread matches the pid/tid pair.
    NoCandidate,
    /// The process refused a new exec reservation (exec or exit in progress).
    Reservation,
    /// The scheduler refused to elect the target as an exec producer.
    Claim,
    /// Another membership transaction (exit, job control) owns the process.
    Membership,
    /// Sibling quiescence was cancelled by a concurrent exit.
    Quiescence,
    /// The process table withdrew authorization (a pending exit won).
    Authorization,
    /// The image transaction refused; carries the scheduler stage code.
    Image(u8),
    /// The old address space still has an activation grant in flight.
    SealBusy,
    /// The replacement exceeded the target Job's memory quota.
    MappingQuota,
    /// Staging refused for another reason (pin, process gone, transfer).
    Stage,
}

impl ExecRefusal {
    /// Stable numeric code for telemetry: stage in the low byte, detail above.
    pub fn code(self) -> u64 {
        match self {
            Self::IncompleteBootstrap => 1,
            Self::NoCandidate => 2,
            Self::Reservation => 3,
            Self::Claim => 4,
            Self::Membership => 5,
            Self::Quiescence => 6,
            Self::Authorization => 7,
            Self::Image(detail) => 8 | (u64::from(detail) << 8),
            Self::SealBusy => 9,
            Self::Stage => 10,
            Self::MappingQuota => 11,
        }
    }
}

fn stage_refusal_to_exec(refusal: super::super::process_table::StageRefusal) -> ExecRefusal {
    match refusal {
        super::super::process_table::StageRefusal::SealBusy => ExecRefusal::SealBusy,
        super::super::process_table::StageRefusal::MappingQuota => ExecRefusal::MappingQuota,
        _ => ExecRefusal::Stage,
    }
}

#[cfg(test)]
mod quota_tests {
    use super::*;
    #[test]
    fn staging_quota_refusal_survives_the_exec_boundary() {
        assert_eq!(stage_refusal_to_exec(super::super::super::process_table::StageRefusal::MappingQuota), ExecRefusal::MappingQuota);
        assert_eq!(stage_refusal_to_exec(super::super::super::process_table::StageRefusal::Transfer), ExecRefusal::Stage);
    }
}

pub fn exec_user_process_by_pid(
    process_id: u64,
    thread_id: u64,
    address_space: ProcessAddressSpace,
    bootstrap: super::super::UserTaskBootstrap,
) -> Option<alloc::vec::Vec<crate::user::handles::KernelHandle>> {
    exec_user_process_by_pid_checked(process_id, thread_id, address_space, bootstrap).ok()
}

pub fn exec_user_process_by_pid_checked(
    process_id: u64,
    thread_id: u64,
    address_space: ProcessAddressSpace,
    mut bootstrap: super::super::UserTaskBootstrap,
) -> Result<alloc::vec::Vec<crate::user::handles::KernelHandle>, ExecRefusal> {
    const EXEC_REMOTE_QUIESCE_TIMEOUT_NS: u64 = 2_000_000_000;
    let (Some(linux_process_state), Some(linux_memory_map), Some(linux_runtime_profile)) = (
        bootstrap.linux_process_state.take(),
        bootstrap.linux_memory_map.take(),
        bootstrap.linux_runtime_profile.take(),
    ) else {
        return Err(ExecRefusal::IncompleteBootstrap);
    };
    let exec_path = alloc::string::String::from(bootstrap.exec_path());
    let new_root = address_space.root_phys().as_u64();
    let (slot, process_handle) = exec_transaction::peer_exec_candidate(process_id, thread_id)
        .ok_or(ExecRefusal::NoCandidate)?;
    let exec_reservation = super::super::process_table::begin_exec(process_handle)
        .ok_or(ExecRefusal::Reservation)?;
    let Some((intent, current)) = exec_transaction::claim_exec_candidate(
        Some((slot, process_id, thread_id)),
        exec_reservation,
        true,
    ) else {
        super::super::process_table::cancel_exec(exec_reservation);
        return Err(ExecRefusal::Claim);
    };
    let Some(census) =
        super::super::process_placement::exec_membership::ExecMembership::begin(&intent)
    else {
        cancel_intent(intent);
        return Err(ExecRefusal::Membership);
    };
    let start = crate::arch::clock::monotonic_nanos();
    loop {
        let ready = exec_transaction::quiescence::retry(&intent, &census);
        match ready {
            Some(true) => break,
            Some(false) => {}
            None => {
                // Cancellation may synchronously drain a queued exit.
                drop(census);
                cancel_intent(intent);
                return Err(ExecRefusal::Quiescence);
            }
        }
        if crate::arch::clock::monotonic_nanos().saturating_sub(start)
            >= EXEC_QUIESCE_DEADLINE_NS
        {
            crate::debug::record_milestone(
                crate::debug::LogCategory::Process,
                "exec-quiesce-deadline",
                process_id,
                thread_id,
            );
            drop(census);
            cancel_intent(intent);
            return Err(ExecRefusal::Quiescence);
        }
        // The ACK comes from tasks on this or another CPU; spinning on an
        // already-requested reschedule would hold a single CPU for a quantum.
        super::super::yield_now();
    }
    complete_retirement_side_effects();
    if !super::super::process_table::authorize_exec(exec_reservation) {
        // Cancellation may synchronously drain a queued exit.
        drop(census);
        cancel_intent(intent);
        return Err(ExecRefusal::Authorization);
    }
    // The stopped target can still be the outgoing side of its CPU's last
    // switch: a resident IPC lane hands the CPU to the peer (this committer)
    // without a scheduler turn, so the transition stays published. A yield is
    // a scheduler entry on that CPU and completes it; the image transaction
    // refuses a target that still has an execution owner.
    let owner_wait_start = crate::arch::clock::monotonic_nanos();
    while (exec_transaction::evict_parked_target(slot)
        || cpu_local::task_execution_owner(slot).is_some()
        || exec_transaction::image_bank_busy(slot))
        && crate::arch::clock::monotonic_nanos().saturating_sub(owner_wait_start)
            < EXEC_REMOTE_QUIESCE_TIMEOUT_NS
    {
        super::super::yield_now();
    }
    let _ = exec_transaction::take_image_refusal();
    let mut stage_refusal = None;
    let finalized = exec_transaction::with_census_image(
        &intent,
        &census,
        exec_reservation,
        new_root,
        current,
        |lease| {
            let staged = match super::super::process_table::stage_exec_state_checked(
                exec_reservation,
                address_space,
                linux_process_state,
                linux_memory_map,
                linux_runtime_profile,
                exec_path.as_str(),
            ) {
                Ok(staged) => staged,
                Err(refusal) => {
                    stage_refusal = Some(refusal);
                    return None;
                }
            };
            census.mark_staged();
            lease.bind_staged_mm(&staged);
        let Some(published) = lease.commit_image(&mut bootstrap, Some((process_id, thread_id))) else {
            panic!(
                "multitask::current::exec: authorized target exec lost its reserved scheduler slot (pid={process_id}, tid={thread_id})"
            );
        };
            Some(super::super::process_table::finalize_exec_state(
                staged, published,
            ))
        },
    );
    let Some(Some(finalized)) = finalized else {
        // Cancellation may synchronously drain a queued exit.
        drop(census);
        cancel_intent(intent);
        return Err(match stage_refusal {
            Some(refusal) => stage_refusal_to_exec(refusal),
            None => ExecRefusal::Image(exec_transaction::take_image_refusal()),
        });
    };

    census.finish(&finalized);
    let pending_exit_status = finalized.pending_exit_status();
    let (finalized_pid, exit_pending, closed, old_state) = finalized.into_parts();
    old_state.retire_execution_state();
    kernel_mm::api::address_space::drain_retired_address_spaces(16);
    if exit_pending {
        assert_eq!(finalized_pid, process_id);
        assert!(
            super::group_exit::terminate_with_status(
                process_id,
                pending_exit_status.unwrap_or(0),
            ),
            "target exec-finalized pending exit lost scheduler ownership"
        );
    }
    complete_retirement_side_effects();
    // A peer target (`execve` served directly through `loaderd`) was blocked in
    // the IPC wait for `loaderd`'s reply when the image was replaced. Publishing
    // the image clears that wait, so `loaderd`'s later reply wake finds no wait
    // instance (`ipc-terminal-wake-not-waiting`) and the new image would stay
    // Blocked until the call's boot-control deadline expired. The committer is
    // the only party that knows the image is now runnable, so it wakes the
    // target exactly once after finalization. A self exec never gets here: its
    // thread is the caller and keeps running.
    if cpu_local::current_cpu_task_slot() != Some(slot) {
        let _ = super::ipc::wake_task(process_id);
    }
    Ok(closed)
}

fn cancel_intent(intent: super::super::current_identity::exec_intent::Intent) {
    let preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
    let current = cpu_local::current_cpu_task_slot() == Some(intent.slot());
    let (_, process_id, terminal) =
        intent.cancel_with(preemption, super::super::process_table::cancel_exec_owned);
    if terminal {
        let pending_status =
            super::super::process_table::pending_exit_status_of(process_id).unwrap_or(0);
        assert!(
            super::group_exit::terminate_with_status(process_id, pending_status),
            "exec cancellation pending exit lost scheduler ownership"
        );
        if current {
            super::super::request_user_return_reschedule();
        }
        complete_retirement_side_effects();
    }
}

#[cfg(test)]
mod peer_exec_tests {
    use super::*;
    use crate::memory::paging::{ProcessAddressSpace, USER_SPACE_BASE};
    use crate::multitask::{
        UserTaskBootstrap, process_placement::exec_membership::ExecMembership, process_table,
        scheduler::{root_creation, wake_publication},
    };
    use crate::user::abi::UserAbi;
    use crate::user::linux::{
        LinuxMemoryMapState, LinuxProcessState, LinuxRuntimeProfile, LinuxThreadState,
    };

    fn user_bootstrap(path: &str, entry_offset: u64, stack_offset: u64) -> UserTaskBootstrap {
        let mut bootstrap = root_creation::tests::bootstrap(UserAbi::Linux);
        bootstrap.entry = x86_64::VirtAddr::new(USER_SPACE_BASE + entry_offset);
        bootstrap.stack_pointer = x86_64::VirtAddr::new(USER_SPACE_BASE + stack_offset);
        bootstrap.linux_process_state = Some(LinuxProcessState::default());
        bootstrap.linux_memory_map = Some(LinuxMemoryMapState::new());
        bootstrap.linux_runtime_profile = Some(LinuxRuntimeProfile::new());
        bootstrap.linux_thread_state = Some(LinuxThreadState::default());
        bootstrap.set_exec_path(path);
        bootstrap
    }

    #[test]
    fn peer_exec_refuses_incomplete_bootstrap_before_claiming_target() {
        let mut incomplete = user_bootstrap("/incomplete.elf", 0x40_0000, 0x70_0000);
        incomplete.linux_memory_map = None;
        assert!(matches!(
            exec_user_process_by_pid_checked(
                132_400,
                132_400,
                ProcessAddressSpace::modeled_root_for_host(0x5000),
                incomplete,
            ),
            Err(ExecRefusal::IncompleteBootstrap)
        ));
    }

    #[test]
    fn peer_exec_completes_through_real_root_and_wakes_noncurrent_target() {
        const PEER_ID: u64 = 132_401;
        let initial = user_bootstrap("/old-peer.elf", 0x40_0000, 0x70_0000);
        root_creation::tests::exec_root(PEER_ID, false, initial, |expected_slot, _handle| {
            assert_ne!(cpu_local::current_cpu_task_slot(), Some(expected_slot));
            let (slot, handle) = exec_transaction::peer_exec_candidate(PEER_ID, PEER_ID)
                .expect("peer Linux process must be a valid exec candidate");
            assert_eq!(slot, expected_slot);

            let exec_reservation = process_table::begin_exec(handle).unwrap();
            let (intent, current) = exec_transaction::claim_exec_candidate(
                Some((slot, PEER_ID, PEER_ID)),
                exec_reservation,
                true,
            )
            .unwrap();
            assert!(!current);
            let census = ExecMembership::begin(&intent).unwrap();
            assert_eq!(exec_transaction::quiescence::retry(&intent, &census), Some(true));
            assert!(process_table::authorize_exec(exec_reservation));

            let mut replacement = user_bootstrap("/new-peer.elf", 0x44_0000, 0x78_0000);
            replacement.registers.rax = 0x5150;
            let linux_process_state = replacement.linux_process_state.take().unwrap();
            let linux_memory_map = replacement.linux_memory_map.take().unwrap();
            let linux_runtime_profile = replacement.linux_runtime_profile.take().unwrap();
            let new_root = 0x6000;
            let replacement_mm = ProcessAddressSpace::modeled_root_for_host(new_root);

            let finalized = exec_transaction::with_census_image(
                &intent,
                &census,
                exec_reservation,
                new_root,
                current,
                |lease| {
                    let staged = process_table::stage_exec_state_checked(
                        exec_reservation,
                        replacement_mm,
                        linux_process_state,
                        linux_memory_map,
                        linux_runtime_profile,
                        replacement.exec_path(),
                    )
                    .unwrap();
                    census.mark_staged();
                    lease.bind_staged_mm(&staged);
                    let published = lease
                        .commit_image(&mut replacement, Some((PEER_ID, PEER_ID)))
                        .unwrap();
                    Some(process_table::finalize_exec_state(staged, published))
                },
            )
            .unwrap()
            .unwrap();

            census.finish(&finalized);
            let (_pid, exit_pending, closed, old_state) = finalized.into_parts();
            assert!(!exit_pending);
            assert!(closed.is_empty());
            old_state.retire_execution_state();
            kernel_mm::api::address_space::drain_retired_address_spaces(16);

            // Production `exec_user_process_by_pid_checked` calls `super::ipc::wake_task(PEER_ID)`
            // here when `current_cpu_task_slot() != Some(slot)`; native host tests have no HAL
            // topology published for `online_affinity_mask`, so exercise the underlying
            // `wake_publication::wake` with a modeled single-CPU mask (`&|_| 1`).
            let mut scope = nucleus_core::util::lockdep::DispatchPreemption::enter_model(0);
            scope.mask_irqs();
            assert!(wake_publication::wake(&scope, PEER_ID, &|_| 1));
            drop(scope);

            assert_eq!(exec_transaction::peer_exec_candidate(PEER_ID, PEER_ID), Some((slot, handle)));
            let exec_path = process_table::retain_process(handle)
                .unwrap()
                .with_state_mut(|_, state| alloc::string::String::from(state.exec_path()));
            assert_eq!(exec_path.as_str(), "/new-peer.elf");
        });
    }

    #[test]
    fn peer_exec_wakes_noncurrent_target_only_after_finalization() {
        let source = include_str!("exec.rs");
        let peer_fn = source
            .split("pub fn exec_user_process_by_pid_checked(")
            .nth(1)
            .and_then(|rest| rest.split("\nfn cancel_intent(").next())
            .expect("exec_user_process_by_pid_checked source must exist");
        let commit_pos = peer_fn
            .find("commit_image(")
            .expect("peer exec must commit image");
        let finalize_pos = peer_fn
            .find("finalize_exec_state(")
            .expect("peer exec must finalize staged state");
        let census_finish_pos = peer_fn
            .find("census.finish(&finalized)")
            .expect("peer exec must finish census before waking");
        let guard_pos = peer_fn
            .find("if cpu_local::current_cpu_task_slot() != Some(slot)")
            .expect("peer exec must guard target wake against current slot");
        let wake_pos = peer_fn[guard_pos..]
            .find("super::ipc::wake_task(process_id)")
            .map(|offset| guard_pos + offset)
            .expect("peer exec must wake IPC-blocked target by process_id");
        assert!(
            commit_pos < finalize_pos
                && finalize_pos < census_finish_pos
                && census_finish_pos < guard_pos
                && guard_pos < wake_pos
        );
    }
}
