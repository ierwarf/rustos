//! Runnable-ownership and remote-wake custody tests.
//!
//! Split out of `runqueue.rs` so the module stays under the source line
//! budget; the contents are unchanged.

use super::{
    affinity_payload::{
        affinity_snapshot, initialize_affinity, last_cpu, record_last_cpu, set_affinity,
    },
    simd_tls::{set_tls_fs_base, tls_fs_base},
    *,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub(in crate::multitask) fn test_serial_guard() -> std::sync::MutexGuard<'static, ()> {
    TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct RunQueueTestScope {
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl RunQueueTestScope {
    fn new() -> Self {
        let serial = TEST_GUARD.lock().unwrap();
        reset_before_publication();
        reset_test_local_migrating_owner();
        claim::reset_claim_cas_race();
        Self { _serial: serial }
    }
}

impl Drop for RunQueueTestScope {
    fn drop(&mut self) {
        reset_before_publication();
        reset_test_local_migrating_owner();
        claim::reset_claim_cas_race();
    }
}

#[test]
fn idle_classification_is_cleared_before_slot_reuse() {
    let _scope = RunQueueTestScope::new();
    let slot = 41;
    set_idle_slot(slot, true);
    assert!(is_idle_slot(slot));
    admit_blocked(slot);
    retire(slot, 100);
    release_retired(slot);
    assert!(!is_idle_slot(slot));
}

/// The lock-free membership mirror is what every candidate scan reads, so
/// a mutation that forgets to publish would hide a runnable task from
/// dispatch, or keep naming one that left. Walk the full local lifecycle
/// and require the mirror to equal the locked bitmap after each step.
#[test]
fn published_membership_mirrors_the_locked_bitmap_through_the_local_lifecycle() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();

    fn assert_mirrored(cpu: usize, step: &str) {
        let count = RUN_QUEUES[cpu].inner.lock().runnable_count;
        assert_eq!(published_runnable_count(cpu), count, "membership mirror count diverged after {step}");
    }

    const CPU: usize = 3;
    const SLOT: usize = 65;
    assert!(SLOT >= 64 && crate::multitask::task_table::try_get(SLOT).is_some());

    assert_mirrored(CPU, "reset");
    let reset_sequence = local_runnable_sequence(CPU);
    assert_eq!(
        reset_sequence & 1,
        0,
        "published queue epoch must be stable"
    );
    admit_blocked(SLOT);
    assert!(matches!(
        publish_remote_wake(SLOT, CPU, 1024),
        RemoteWakeOutcome::Published { cpu: CPU, .. }
    ));
    assert_mirrored(CPU, "remote wake published");
    assert_eq!(drain_remote_wakes(CPU), 1);
    assert_mirrored(CPU, "remote wake drained");
    let admitted_sequence = local_runnable_sequence(CPU);
    assert_eq!(admitted_sequence & 1, 0, "committed epoch must be even");
    assert_ne!(
        admitted_sequence, reset_sequence,
        "membership mutation must advance the publication epoch"
    );
    assert!(
        local_runnable_slots(CPU).any(|s| s == SLOT),
        "a drained wake must be visible to a lock-free scan"
    );

    assert!(claim_dispatch(SLOT, CPU, 1024));
    assert_mirrored(CPU, "dispatch claimed");
    publish_blocked(SLOT, CPU, 1024);
    assert_mirrored(CPU, "blocked");
    assert!(
        !local_runnable_slots(CPU).any(|s| s == SLOT),
        "a blocked slot must leave the lock-free membership"
    );
    retire(SLOT, 1024);
    assert_mirrored(CPU, "retired");
}

#[test]
fn remote_wake_has_one_mailbox_and_one_local_owner() {
    let _guard = TEST_GUARD.lock().unwrap();
    crate::multitask::current_identity::clear(7); // pure queue fixture, not a published task
    reset_before_publication();
    admit_blocked(7);
    assert_eq!(
        publish_remote_wake(7, 2, 1024),
        RemoteWakeOutcome::Published {
            cpu: 2,
            notify: true
        }
    );
    assert_eq!(
        owner(7),
        RunOwnerSnapshot::new(RunOwnerState::RemoteQueued, Some(2), 3)
    );
    assert_eq!(drain_remote_wakes(2), 1);
    assert!(is_local_dispatchable(7, 2));
    assert!(claim_dispatch(7, 2, 1024));
    assert_eq!(owner(7).state, RunOwnerState::Running);
    publish_blocked(7, 2, 1024);
    assert_eq!(owner(7).state, RunOwnerState::Blocked);
}

#[test]
fn delayed_mailbox_duty_cannot_replace_reused_slots_live_record() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 7;
    const CPU: usize = 2;
    admit_blocked(SLOT);
    let delayed = transition(SLOT, owner(SLOT), OwnerEvent::WakeRemote, Some(CPU))
        .unwrap().into_duty();
    retire(SLOT, 1);
    release_retired(SLOT);
    admit_blocked(SLOT);
    assert_eq!(
        publish_remote_wake(SLOT, CPU, 1024),
        RemoteWakeOutcome::Published { cpu: CPU, notify: true },
    );
    let live_generation = owner(SLOT).generation;
    assert!(delayed.generation() < live_generation);
    assert!(!delayed.publish_mailbox(1));
    assert!(mailbox_holds_generation(CPU, SLOT, live_generation));
    assert_eq!(drain_remote_wakes(CPU), 1);
    assert!(is_local_dispatchable(SLOT, CPU));
    assert_eq!(drain_remote_wakes(CPU), 0);
}

#[test]
fn delayed_mailbox_duty_cannot_replace_the_record_after_migrating_back() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 7;
    const FIRST: usize = 2;
    const SECOND: usize = 3;
    admit_blocked(SLOT);
    let delayed = transition(SLOT, owner(SLOT), OwnerEvent::WakeRemote, Some(FIRST))
        .unwrap().into_duty();
    // The original publication stalls after its CAS. Rehome uses the live
    // owner word, not the mailbox receipt, and the task need not retire.
    assert!(matches!(rehome_queued(SLOT, SECOND, 1024), RemoteWakeOutcome::Published { .. }));
    assert!(matches!(rehome_queued(SLOT, FIRST, 1024), RemoteWakeOutcome::Published { .. }));
    assert!(!delayed.publish_mailbox(1));
    assert_eq!(drain_remote_wakes(SECOND), 1);
    assert!(!is_local_dispatchable(SLOT, SECOND));
    assert_eq!(drain_remote_wakes(FIRST), 1);
    assert!(is_local_dispatchable(SLOT, FIRST));
}

#[test]
fn duplicate_wake_is_idempotent_and_terminal_wake_fails_closed() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_blocked(9);
    assert_eq!(
        publish_remote_wake(9, 1, 100),
        RemoteWakeOutcome::Published {
            cpu: 1,
            notify: true
        }
    );
    assert_eq!(
        publish_remote_wake(9, 1, 100),
        RemoteWakeOutcome::AlreadyOwned { cpu: Some(1) }
    );
    assert_eq!(drain_remote_wakes(1), 1);
    retire(9, 100);
    assert_eq!(owner(9).state, RunOwnerState::Retired);
    assert_eq!(publish_remote_wake(9, 1, 100), RemoteWakeOutcome::Rejected);
    release_retired(9);
    assert_eq!(owner(9).state, RunOwnerState::Dormant);
}

#[test]
fn duplicate_local_wake_is_idempotent_and_terminal_wake_fails_closed() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_blocked(10);
    assert_eq!(
        publish_local_wake(10, 1, 100),
        RemoteWakeOutcome::Published {
            cpu: 1,
            notify: false
        }
    );
    assert_eq!(owner(10).state, RunOwnerState::Local);
    assert_eq!(
        publish_local_wake(10, 1, 100),
        RemoteWakeOutcome::AlreadyOwned { cpu: Some(1) }
    );
    retire(10, 100);
    assert_eq!(owner(10).state, RunOwnerState::Retired);
    assert_eq!(publish_local_wake(10, 1, 100), RemoteWakeOutcome::Rejected);
    release_retired(10);
    assert_eq!(owner(10).state, RunOwnerState::Dormant);
}

#[test]
fn address_space_root_is_published_before_admission_and_cleared_on_release() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 11;
    const ROOT: u64 = 0x1234_5000;

    address_space::initialize(SLOT, ROOT);
    assert_eq!(address_space::root(SLOT), ROOT);

    admit_blocked(SLOT);
    let late_initialization = catch_unwind(AssertUnwindSafe(|| {
        address_space::initialize(SLOT, ROOT + 0x1000);
    }));
    assert!(
        late_initialization.is_err(),
        "a published task must not accept a fresh address-space root"
    );

    retire(SLOT, 100);
    release_retired(SLOT);
    assert_eq!(
        address_space::root(SLOT),
        0,
        "terminal release must clear the root before slot reuse"
    );
}

#[test]
fn wait_payload_is_published_before_admission_and_cleared_on_release() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 12;
    const ENDPOINT: u64 = 0xfeed;

    wait::initialize(SLOT);
    admit_running(SLOT, 0);
    wait::set_blocked(SLOT, true);
    wait::set_blocked_since_ticks(SLOT, 41);
    wait::set_ready_since_ticks(SLOT, 37);
    wait::set_armed(SLOT, true);
    wait::set_reason(SLOT, wait::REASON_ENDPOINT_RECEIVE, ENDPOINT);
    assert!(wait::blocked(SLOT));
    assert_eq!(wait::blocked_since_ticks(SLOT), 41);
    assert_eq!(wait::ready_since_ticks(SLOT), 37);
    assert!(wait::armed(SLOT));
    assert_eq!(
        wait::reason(SLOT),
        (wait::REASON_ENDPOINT_RECEIVE, ENDPOINT)
    );

    let late_initialization = catch_unwind(AssertUnwindSafe(|| wait::initialize(SLOT)));
    assert!(
        late_initialization.is_err(),
        "a published task must not accept a fresh wait payload"
    );

    retire(SLOT, 100);
    release_retired(SLOT);
    assert!(!wait::blocked(SLOT));
    assert_eq!(wait::blocked_since_ticks(SLOT), 0);
    assert_eq!(wait::ready_since_ticks(SLOT), 0);
    assert!(!wait::armed(SLOT));
    assert_eq!(wait::reason(SLOT), (wait::REASON_NONE, 0));
}

#[test]
fn wait_commit_and_wake_share_the_owner_word_linearization_point() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 13;

    wait::initialize(SLOT);
    admit_running(SLOT, 0);
    wait::publish_arm(SLOT, wait::REASON_GENERIC, 0);
    let armed = owner(SLOT);
    assert!(armed.runnable);
    assert!(armed.wait_armed);
    assert_eq!(armed.wait_reason_kind, wait::REASON_GENERIC);

    assert_eq!(wait::commit(SLOT), WaitCommitOutcome::Committed);
    let committed = owner(SLOT);
    assert!(!committed.runnable);
    assert!(!committed.wait_armed);
    assert_eq!(committed.wait_reason_kind, wait::REASON_GENERIC);
    assert!(wait::blocked(SLOT));

    wake_wait(SLOT);
    let woken = owner(SLOT);
    assert!(woken.runnable);
    assert!(!woken.wait_armed);
    assert_eq!(woken.wait_reason_kind, wait::REASON_NONE);
    assert!(!wait::blocked(SLOT));
}

#[test]
fn wake_that_withdraws_an_arm_makes_the_following_commit_refuse_sleep() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 14;

    wait::initialize(SLOT);
    admit_running(SLOT, 0);
    wait::publish_arm(SLOT, wait::REASON_GENERIC, 0);
    wake_wait(SLOT);

    assert_eq!(wait::commit(SLOT), WaitCommitOutcome::WakeWon);
    let owner = owner(SLOT);
    assert!(owner.runnable);
    assert!(!owner.wait_armed);
    assert_eq!(owner.wait_reason_kind, wait::REASON_NONE);
}

#[test]
fn endpoint_wait_identity_survives_block_and_direct_handoff_rollback() {
    let _scope = RunQueueTestScope::new();
    const SLOT: usize = 15;
    const CPU: usize = 0;
    const ENDPOINT: u64 = 0xfeed_beef;

    wait::initialize(SLOT);
    admit_running(SLOT, CPU);
    wait::publish_arm(SLOT, wait::REASON_ENDPOINT_RECEIVE, ENDPOINT);
    assert_eq!(wait::commit(SLOT), WaitCommitOutcome::Committed);

    publish_blocked(SLOT, CPU, 1024);
    assert_eq!(owner(SLOT).state, RunOwnerState::Blocked);
    assert_eq!(
        wait::reason(SLOT),
        (wait::REASON_ENDPOINT_RECEIVE, ENDPOINT),
        "block publication must retain the exact receiver identity"
    );

    assert_eq!(
        publish_direct_handoff(SLOT, CPU),
        RemoteWakeOutcome::Published {
            cpu: CPU,
            notify: false
        }
    );
    assert_eq!(owner(SLOT).state, RunOwnerState::DirectHandoff);
    assert_eq!(
        wait::reason(SLOT),
        (wait::REASON_ENDPOINT_RECEIVE, ENDPOINT),
        "reservation publication must retain receiver identity"
    );

    assert!(rollback_direct_handoff(SLOT, CPU));
    assert_eq!(owner(SLOT).state, RunOwnerState::Blocked);
    assert_eq!(
        wait::reason(SLOT),
        (wait::REASON_ENDPOINT_RECEIVE, ENDPOINT),
        "rollback must restore the same blocked receiver"
    );

    wake_wait(SLOT);
    assert_eq!(wait::reason(SLOT), (wait::REASON_NONE, ENDPOINT));
    assert!(!owner(SLOT).runnable);
}

#[test]
fn local_wake_deduplicates_a_still_remote_queued_owner() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_blocked(12);
    // A cross-CPU wake lands the owner in `RemoteQueued`, not yet drained
    // into the local runqueue.
    assert_eq!(
        publish_remote_wake(12, 2, 100),
        RemoteWakeOutcome::Published {
            cpu: 2,
            notify: true
        }
    );
    assert_eq!(owner(12).state, RunOwnerState::RemoteQueued);
    // A same-CPU wake racing that drain must dedup against it, not treat the
    // still-in-flight owner as fresh `Blocked` custody it can re-publish.
    assert_eq!(
        publish_local_wake(12, 2, 100),
        RemoteWakeOutcome::AlreadyOwned { cpu: Some(2) }
    );
    assert_eq!(owner(12).state, RunOwnerState::RemoteQueued);
}

#[test]
fn dispatch_rejects_wrong_cpu_without_changing_owner() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_blocked(11);
    publish_local(11, 3, 200);
    assert!(!claim_dispatch(11, 4, 200));
    assert!(is_local_dispatchable(11, 3));
}

#[test]
fn local_dispatch_claim_rejects_republished_generation_without_consuming_queue() {
    let _scope = RunQueueTestScope::new();
    let slot = 12;
    let cpu = 3;
    let weight = 220;
    admit_blocked(slot);
    publish_local(slot, cpu, weight);
    let observed = owner(slot);
    publish_blocked(slot, cpu, weight);
    publish_local(slot, cpu, weight);
    let republished = owner(slot);
    assert_eq!(republished.state, RunOwnerState::Local);
    assert!(republished.runnable);
    assert_ne!(republished.generation, observed.generation);
    assert!(!claim_dispatch_with_owner_generation(
        slot,
        cpu,
        weight,
        Some(observed.generation),
    ));
    assert_eq!(owner(slot), republished);
    assert_eq!(published_runnable_count(cpu), 1);
    // The failed local claim must not consume this candidate or prevent a
    // different, freshly claimed current/idle continuation on the same CPU.
    let continuation = 13;
    admit_blocked(continuation);
    publish_local(continuation, cpu, weight);
    assert!(claim_dispatch(continuation, cpu, weight));
    assert_eq!(owner(continuation).state, RunOwnerState::Running);
    assert_eq!(owner(slot), republished);
    assert_eq!(published_runnable_count(cpu), 1);
    assert!(claim_dispatch_with_owner_generation(
        slot,
        cpu,
        weight,
        Some(republished.generation),
    ));
    assert_eq!(owner(slot).state, RunOwnerState::Running);
}

#[test]
fn activation_token_cannot_claim_a_republished_local_generation() {
    let _scope = RunQueueTestScope::new();
    let (slot, cpu, weight) = (12, 3, 220);
    admit_blocked(slot);
    publish_local(slot, cpu, weight);
    let selected = owner(slot);
    assert!(rustos_scheduler_frame_gate::first_turn_claim_custody(
        802,
        802,
        selected.generation,
        selected.generation,
        true,
        true,
        selected.runnable,
    ));
    publish_blocked(slot, cpu, weight);
    publish_local(slot, cpu, weight);
    let fresh = owner(slot);
    assert_ne!(selected.generation, fresh.generation);
    assert!(!rustos_scheduler_frame_gate::first_turn_claim_custody(
        802,
        802,
        selected.generation,
        fresh.generation,
        true,
        true,
        fresh.runnable,
    ));
    assert!(!claim_dispatch_with_owner_generation(
        slot,
        cpu,
        weight,
        Some(selected.generation),
    ));
    assert_eq!(owner(slot), fresh);
    assert_eq!(published_runnable_count(cpu), 1);
}

#[test]
fn local_claim_losing_lock_free_owner_update_leaves_queue_and_fallback_custody_intact() {
    let _scope = RunQueueTestScope::new();
    let slot = 12;
    let cpu = 3;
    let weight = 220;
    admit_blocked(slot);
    publish_local(slot, cpu, weight);
    let expected_generation = owner(slot).generation;
    let before_sequence = local_runnable_sequence(cpu);
    claim::force_claim_cas_race(slot);
    assert!(!claim_dispatch_with_owner_generation(
        slot,
        cpu,
        weight,
        Some(expected_generation),
    ));
    let observed = owner(slot);
    assert_eq!(observed.state, RunOwnerState::Local);
    assert_eq!(observed.generation, expected_generation);
    assert!(!observed.runnable);
    assert_eq!(local_runnable_sequence(cpu), before_sequence);
    assert_eq!(published_runnable_count(cpu), 1);

    // The rejected candidate is still queued for an exact later block/wake;
    // a separate continuation can be freshly claimed without consuming it.
    let continuation = 13;
    admit_blocked(continuation);
    publish_local(continuation, cpu, weight);
    assert!(claim_dispatch(continuation, cpu, weight));
    assert_eq!(owner(continuation).state, RunOwnerState::Running);
    assert_eq!(owner(slot), observed);
    assert_eq!(published_runnable_count(cpu), 1);
    publish_blocked(slot, cpu, weight);
    assert_eq!(published_runnable_count(cpu), 0);
}

#[test]
fn nonrunnable_local_slot_cannot_be_claimed_until_its_exact_wake() {
    let _scope = RunQueueTestScope::new();
    let slot = 12;
    let cpu = 3;
    let weight = 220;
    admit_blocked(slot);
    publish_local(slot, cpu, weight);
    set_runnable(slot, false);
    let blocked = owner(slot);

    assert_eq!(blocked.state, RunOwnerState::Local);
    assert_eq!(blocked.cpu, Some(cpu));
    assert!(!blocked.runnable);
    assert!(!is_local_dispatchable(slot, cpu));
    assert!(
        !claim_dispatch(slot, cpu, weight),
        "a Local owner with runnable=false must not consume queue custody"
    );
    assert_eq!(
        owner(slot),
        blocked,
        "rejected claim must not advance generation"
    );
    assert_eq!(
        published_runnable_count(cpu),
        1,
        "rejected claim must preserve queue membership"
    );

    set_runnable(slot, true);
    let restored = owner(slot);
    assert!(is_local_dispatchable(slot, cpu));
    assert!(claim_dispatch(slot, cpu, weight));
    let claimed = owner(slot);
    assert_eq!(claimed.state, RunOwnerState::Running);
    assert_eq!(claimed.cpu, Some(cpu));
    assert!(claimed.runnable);
    assert_eq!(claimed.generation, restored.generation + 1);
    assert_eq!(published_runnable_count(cpu), 0);
}

#[test]
fn affinity_rehome_invalidates_and_coalesces_old_mailbox_generations() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_blocked(13);
    assert!(matches!(
        publish_remote_wake(13, 1, 300),
        RemoteWakeOutcome::Published { cpu: 1, .. }
    ));
    assert!(matches!(
        rehome_queued(13, 4, 300),
        RemoteWakeOutcome::Published { cpu: 4, .. }
    ));
    assert!(matches!(
        rehome_queued(13, 1, 300),
        RemoteWakeOutcome::Published { cpu: 1, .. }
    ));
    assert_eq!(drain_remote_wakes(4), 1);
    assert!(!is_local_dispatchable(13, 4));
    // CPU 1 receives one current record rather than the old and new
    // generations occupying two finite mailbox entries.
    assert_eq!(drain_remote_wakes(1), 1);
    assert!(is_local_dispatchable(13, 1));
}

#[test]
fn running_admission_and_load_placement_are_cpu_exact() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_running(17, 5);
    assert_eq!(
        owner(17),
        RunOwnerSnapshot::new(RunOwnerState::Running, Some(5), 2)
    );
    admit_blocked(18);
    publish_local(18, 3, 50);
    assert_eq!(least_loaded_cpu((1 << 3) | (1 << 4), 4), 4);
}

#[test]
fn idle_steal_uses_single_owner_mailbox_transfer() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_blocked(19);
    publish_local(19, 1, 75);
    assert_eq!(published_runnable_count(1), 1);
    assert!(matches!(
        rehome_queued(19, 2, 75),
        RemoteWakeOutcome::Published { cpu: 2, .. }
    ));
    assert_eq!(published_runnable_count(1), 0);
    assert_eq!(drain_remote_wakes(2), 1);
    assert!(claim_dispatch(19, 2, 75));
    assert_eq!(owner(19).state, RunOwnerState::Running);
    assert_eq!(owner(19).cpu, Some(2));
}

#[test]
fn local_dispatch_gate_observes_queue_and_remote_mailbox_authority() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    admit_running(21, 6);
    assert!(!local_dispatch_work_pending(6));

    admit_blocked(22);
    assert!(matches!(
        publish_remote_wake(22, 6, 250),
        RemoteWakeOutcome::Published { cpu: 6, .. }
    ));
    assert!(local_dispatch_work_pending(6));
    assert_eq!(drain_remote_wakes(6), 1);
    assert!(local_dispatch_work_pending(6));
    assert!(claim_dispatch(22, 6, 250));
    assert!(!local_dispatch_work_pending(6));
}

#[test]
fn direct_handoff_predicate_rejects_running_and_migrating_even_if_runnable() {
    let local = RunOwnerSnapshot::new(RunOwnerState::Local, Some(2), 7);
    let remote = RunOwnerSnapshot::new(RunOwnerState::RemoteQueued, Some(2), 7);
    let running = RunOwnerSnapshot::new(RunOwnerState::Running, Some(2), 7);
    let migrating = RunOwnerSnapshot::new(RunOwnerState::Migrating, Some(2), 7);
    let blocked_local = local.with_runnable(false);

    assert!(is_handoff_dispatchable_owner(local));
    assert!(is_handoff_dispatchable_owner(remote));
    assert!(!is_handoff_dispatchable_owner(blocked_local));
    assert!(running.runnable);
    assert!(!is_handoff_dispatchable_owner(running));
    assert!(migrating.runnable);
    assert!(
        !is_handoff_dispatchable_owner(migrating),
        "a migrating owner must reach its target mailbox before direct-handoff nomination"
    );
}

#[test]
fn direct_handoff_bypasses_the_fair_runqueue_and_is_cpu_exact() {
    let _scope = RunQueueTestScope::new();
    let slot = 24;
    let cpu = 3;
    admit_blocked(slot);
    assert_eq!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { cpu, notify: false }
    );
    let handed = owner(slot);
    assert_eq!(handed.state, RunOwnerState::DirectHandoff);
    assert_eq!(handed.cpu, Some(cpu));
    assert!(handed.runnable);
    assert_eq!(published_runnable_count(cpu), 0);
    assert!(is_handoff_dispatchable(slot));
    assert!(is_current_cpu_dispatchable(slot, cpu));
    assert!(!is_current_cpu_dispatchable(slot, cpu + 1));
    assert!(!is_local_dispatchable(slot, cpu));
    assert!(!claim_dispatch(slot, cpu + 1, 100));
    assert!(claim_dispatch(slot, cpu, 100));
    assert_eq!(owner(slot).state, RunOwnerState::Running);
    assert_eq!(published_runnable_count(cpu), 0);
}

#[test]
fn rejected_direct_ordering_can_restore_exactly_one_local_owner() {
    let _scope = RunQueueTestScope::new();
    let slot = 25;
    let cpu = 2;
    let weight = 144;
    admit_blocked(slot);
    assert!(matches!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { .. }
    ));
    assert!(materialize_direct_handoff(slot, cpu, weight));
    assert_eq!(owner(slot).state, RunOwnerState::Local);
    assert_eq!(published_runnable_count(cpu), 1);
    assert!(!materialize_direct_handoff(slot, cpu, weight));
    assert!(claim_dispatch(slot, cpu, weight));
    assert_eq!(published_runnable_count(cpu), 0);
}

#[test]
fn consumed_direct_fifo_generation_cannot_claim_or_materialize_a_new_direct_owner() {
    let _scope = RunQueueTestScope::new();
    let slot = 25;
    let cpu = 2;
    let weight = 144;
    admit_blocked(slot);
    assert!(matches!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { .. }
    ));
    let consumed_generation = owner(slot).generation;
    assert!(rollback_direct_handoff(slot, cpu));
    assert!(matches!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { .. }
    ));
    let fresh = owner(slot);
    assert_ne!(fresh.generation, consumed_generation);
    assert!(!claim_dispatch_with_owner_generation(
        slot,
        cpu,
        weight,
        Some(consumed_generation),
    ));
    assert!(!materialize_direct_handoff_with_generation(
        slot,
        cpu,
        weight,
        Some(consumed_generation),
    ));
    assert_eq!(owner(slot), fresh, "old FIFO proof cannot edit a new owner");
    assert_eq!(published_runnable_count(cpu), 0);
    assert!(claim_dispatch_with_owner_generation(
        slot,
        cpu,
        weight,
        Some(fresh.generation),
    ));
}

#[test]
fn budget_refusal_after_consuming_a_direct_handoff_retains_claimable_custody() {
    let _scope = RunQueueTestScope::new();
    let slot = 25;
    let cpu = 2;
    let weight = 144;
    let mut fifo = super::super::sync_handoff::SyncHandoffState::with_capacity(64);
    assert!(
        fifo.enqueue(super::super::sync_handoff::SyncHandoffRecord::new(
            slot, 7025
        ))
    );
    admit_blocked(slot);
    assert!(matches!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { .. }
    ));
    assert_eq!(published_runnable_count(cpu), 0);
    assert_eq!(
        fifo.take_next_ready(|_| true),
        Some(slot)
    );
    assert_eq!(fifo.len(), 0, "the sole ordering token was consumed");

    // Model the later budget-commit refusal in dispatch_schedule. No dispatch
    // occurred, so that path must make the consumed direct owner fair-claimable.
    let generation = owner(slot).generation;
    assert!(materialize_direct_handoff_with_generation(
        slot,
        cpu,
        weight,
        Some(generation)
    ));
    assert_eq!(owner(slot).state, RunOwnerState::Local);
    assert_eq!(published_runnable_count(cpu), 1);
    assert!(!materialize_direct_handoff_with_generation(
        slot,
        cpu,
        weight,
        Some(generation)
    ));
    assert_eq!(published_runnable_count(cpu), 1, "no duplicate insertion");
    assert!(claim_dispatch(slot, cpu, weight));
    assert!(!claim_dispatch(slot, cpu, weight));
    assert!(!materialize_direct_handoff_with_generation(
        slot,
        cpu,
        weight,
        Some(generation)
    ));
}

#[test]
fn rejected_fast_transaction_restores_exact_blocked_owner() {
    let _scope = RunQueueTestScope::new();
    let slot = 26;
    let cpu = 4;
    admit_blocked(slot);
    assert!(matches!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { .. }
    ));
    assert!(rollback_direct_handoff(slot, cpu));
    let restored = owner(slot);
    assert_eq!(restored.state, RunOwnerState::Blocked);
    assert_eq!(restored.cpu, None);
    assert!(!restored.runnable);
    assert_eq!(published_runnable_count(cpu), 0);
    assert!(!rollback_direct_handoff(slot, cpu));
    assert!(matches!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::Published { .. }
    ));
    assert_eq!(
        publish_direct_handoff(slot, cpu),
        RemoteWakeOutcome::AlreadyOwned { cpu: Some(cpu) }
    );
}

#[test]
fn wake_runnable_predicate_uses_owner_bit_but_respects_wait_lifecycle() {
    let running = RunOwnerSnapshot::new(RunOwnerState::Running, Some(2), 7);
    let migrating = RunOwnerSnapshot::new(RunOwnerState::Migrating, Some(2), 7);
    let blocked = RunOwnerSnapshot::new(RunOwnerState::Blocked, None, 7);

    assert!(wake_is_already_runnable(running, false, false));
    assert!(wake_is_already_runnable(migrating, false, false));
    assert!(!wake_is_already_runnable(running, true, false));
    assert!(!wake_is_already_runnable(running, false, true));
    assert!(!wake_is_already_runnable(blocked, false, false));
}

#[test]
fn owner_run_intent_keeps_running_queued_and_migrating_states_distinct_from_handoff() {
    let local = RunOwnerSnapshot::new(RunOwnerState::Local, Some(2), 7);
    let running = RunOwnerSnapshot::new(RunOwnerState::Running, Some(2), 7);
    let migrating = RunOwnerSnapshot::new(RunOwnerState::Migrating, Some(2), 7);
    let blocked = RunOwnerSnapshot::new(RunOwnerState::Blocked, None, 7);

    assert!(owner_has_run_intent(local));
    assert!(owner_has_run_intent(running));
    assert!(owner_has_run_intent(migrating));
    assert!(!owner_has_run_intent(blocked));
    assert!(!is_handoff_dispatchable_owner(running));
    assert!(!is_handoff_dispatchable_owner(migrating));
}

#[test]
fn migrating_owner_remains_runnable_until_mailbox_admission() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    let slot = 31;
    let target_cpu = 4;
    admit_blocked(slot);
    let blocked = owner(slot);
    let migrating = ownership::test_successor(blocked, RunOwnerState::Migrating, Some(target_cpu));
    ownership::test_force_word(slot, blocked, migrating)
        .expect("test migration owner publication");

    assert_eq!(owner(slot), migrating);
    assert!(
        owner(slot).runnable,
        "the migration handoff must remain schedulable before target mailbox admission"
    );
    assert!(matches!(
        publish_migrating_record(slot, migrating, target_cpu, 125),
        RemoteWakeOutcome::Published { cpu: 4, .. }
    ));
    assert!(owner(slot).runnable);
    assert_eq!(drain_remote_wakes(target_cpu), 1);
    assert!(is_local_dispatchable(slot, target_cpu));
    retire(slot, 125);
    release_retired(slot);
    reset_before_publication();
}

#[test]
fn terminal_stop_between_migrating_cas_and_mailbox_publication_refuses_without_reanimation() {
    let _serial = test_serial_guard();
    reset_before_publication();
    let slot = 119;
    let target = 4;
    admit_blocked(slot);
    let blocked = owner(slot);
    let migrating = ownership::test_successor(blocked, RunOwnerState::Migrating, Some(target));
    ownership::test_force_word(slot, blocked, migrating)
        .unwrap();
    retire(slot, 100);
    let stopped = owner(slot);
    assert!(stopped.state.is_terminal());
    assert_eq!(
        publish_migrating_record(slot, migrating, target, 100),
        RemoteWakeOutcome::Rejected
    );
    assert_eq!(owner(slot), stopped);
    assert_eq!(drain_remote_wakes(target), 0);
    reset_before_publication();
}

#[test]
fn running_owner_runnable_bit_tracks_block_and_wake() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    let slot = 32;
    let cpu = 2;
    admit_running(slot, cpu);
    assert!(owner(slot).runnable);

    set_runnable(slot, false);
    assert_eq!(owner(slot).state, RunOwnerState::Running);
    assert_eq!(owner(slot).cpu, Some(cpu));
    assert!(
        !owner(slot).runnable,
        "a running task that blocks must withdraw only its runnable bit"
    );

    set_runnable(slot, true);
    assert_eq!(owner(slot).state, RunOwnerState::Running);
    assert_eq!(owner(slot).cpu, Some(cpu));
    assert!(
        owner(slot).runnable,
        "a wake raced with the running owner must restore its runnable bit"
    );
    retire(slot, 100);
    release_retired(slot);
    reset_before_publication();
}

/// Fair-share accounting is a slot payload, not a field behind the global
/// scheduler catalog.  Its lifetime is exactly one admitted-owner generation:
/// initialize before publication, permit monotonic accounting/donation
/// updates while live, and erase it only after terminal release.
#[test]
fn vruntime_payload_is_monotonic_and_cleared_before_slot_reuse() {
    let _scope = RunQueueTestScope::new();
    let slot = 34;
    let cpu = 2;

    initialize_vruntime(slot, 100);
    weight::initialize(slot, 100);
    initialize_exec_start_ticks(slot, 17);
    initialize_saved_rsp(slot, 0x40_000);
    initialize_kernel_stack_bounds(slot, 0x30_000, 0x40_000);
    initialize_alternate_kernel_stack_bounds(slot);
    initialize_affinity(slot, 0b0011, 0b0111);
    assert_eq!(vruntime(slot), 100);
    assert_eq!(weight::value(slot), 100);
    assert_eq!(exec_start_ticks(slot), 17);
    assert_eq!(saved_rsp(slot), 0x40_000);
    assert_eq!(tls_fs_base(slot), 0);
    assert_eq!(affinity_snapshot(slot), (0b0011, 0b0111, false));
    assert_eq!(kernel_stack_bounds(slot), (0x30_000, 0x40_000));
    admit_running(slot, cpu);
    set_tls_fs_base(slot, 0x51_000);
    assert_eq!(tls_fs_base(slot), 0x51_000);
    set_affinity(slot, 0b0010, 0b0111, true);
    record_last_cpu(slot, 2);
    assert_eq!(affinity_snapshot(slot), (0b0010, 0b0111, true));
    assert_eq!(last_cpu(slot), 2);
    replace_alternate_kernel_stack_bounds(slot, 0x48_000, 0x50_000);
    assert_eq!(alternate_kernel_stack_bounds(slot), (0x48_000, 0x50_000));
    assert_eq!(add_vruntime(slot, 23), 123);
    assert_eq!(raise_vruntime_floor(slot, 180), 180);
    assert_eq!(raise_vruntime_floor(slot, 120), 180);
    assert_eq!(lower_vruntime_ceiling(slot, 150), 150);
    assert_eq!(lower_vruntime_ceiling(slot, 200), 150);

    retire(slot, 100);
    release_retired(slot);
    assert_eq!(owner(slot).state, RunOwnerState::Dormant);
    assert_eq!(
        vruntime(slot),
        0,
        "retired payload leaked into a reused slot"
    );
    let cleared_weight = catch_unwind(AssertUnwindSafe(|| weight::value(slot)));
    assert!(
        cleared_weight.is_err(),
        "retired fair-share weight leaked into a reused slot"
    );
    assert_eq!(
        exec_start_ticks(slot),
        0,
        "retired execution baseline leaked into a reused slot"
    );
    assert_eq!(
        saved_rsp(slot),
        0,
        "retired execution frame leaked into a reused slot"
    );
    assert_eq!(
        tls_fs_base(slot),
        0,
        "retired TLS base leaked into a reused slot"
    );
    assert_eq!(
        affinity_snapshot(slot),
        (u64::MAX, u64::MAX, false),
        "retired affinity state leaked into a reused slot"
    );
    assert_eq!(last_cpu(slot), u8::MAX);
    assert_eq!(
        kernel_stack_bounds(slot),
        (0, 0),
        "retired kernel stack bounds leaked into a reused slot"
    );
    assert_eq!(
        alternate_kernel_stack_bounds(slot),
        (0, 0),
        "retired alternate stack bounds leaked into a reused slot"
    );

    initialize_vruntime(slot, 7);
    weight::initialize(slot, 200);
    initialize_exec_start_ticks(slot, 0);
    initialize_saved_rsp(slot, 0x50_000);
    set_tls_fs_base(slot, 0x61_000);
    initialize_affinity(slot, 0b0100, 0b1100);
    initialize_kernel_stack_bounds(slot, 0x60_000, 0x70_000);
    initialize_alternate_kernel_stack_bounds(slot);
    assert_eq!(
        vruntime(slot),
        7,
        "new admission must not inherit old fairness"
    );
    assert_eq!(saved_rsp(slot), 0x50_000);
    assert_eq!(weight::value(slot), 200);
    assert_eq!(tls_fs_base(slot), 0x61_000);
    assert_eq!(affinity_snapshot(slot), (0b0100, 0b1100, false));
    assert_eq!(kernel_stack_bounds(slot), (0x60_000, 0x70_000));
    assert_eq!(alternate_kernel_stack_bounds(slot), (0, 0));
}

#[test]
fn running_task_may_requeue_only_on_its_owner_cpu() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    let slot = 33;
    let owner_cpu = 2;
    admit_running(slot, owner_cpu);
    let before = owner(slot);

    assert!(
        catch_unwind(AssertUnwindSafe(|| publish_local(slot, owner_cpu + 1, 220))).is_err(),
        "a foreign CPU cannot publish a running task into its local queue"
    );
    assert_eq!(owner(slot), before);
    assert_eq!(published_runnable_count(owner_cpu), 0);
    assert_eq!(published_runnable_count(owner_cpu + 1), 0);

    publish_local(slot, owner_cpu, 220);
    assert!(is_local_dispatchable(slot, owner_cpu));
    assert_eq!(published_runnable_count(owner_cpu), 1);
    retire(slot, 220);
    release_retired(slot);
    reset_before_publication();
}

#[test]
fn local_block_removes_exact_queue_membership() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    let cpu = 3;
    let blocked = 34;
    let unaffected = 35;
    admit_blocked(blocked);
    admit_blocked(unaffected);
    publish_local(blocked, cpu, 140);
    publish_local(unaffected, cpu, 160);
    assert_eq!(published_runnable_count(cpu), 2);

    publish_blocked(blocked, cpu, 140);
    assert_eq!(owner(blocked).state, RunOwnerState::Blocked);
    assert_eq!(owner(blocked).cpu, None);
    assert!(!is_local_dispatchable(blocked, cpu));
    assert_eq!(published_runnable_count(cpu), 1);
    assert!(
        is_local_dispatchable(unaffected, cpu),
        "blocking one slot must preserve every other local membership"
    );

    retire(blocked, 140);
    release_retired(blocked);
    retire(unaffected, 160);
    release_retired(unaffected);
    reset_before_publication();
}

#[test]
fn migration_owner_names_target_until_mailbox_publication() {
    let _scope = RunQueueTestScope::new();
    let slot = 36;
    let source_cpu = 1;
    let target_cpu = 5;
    let weight = 180;
    admit_blocked(slot);
    publish_local(slot, source_cpu, weight);

    assert!(matches!(
        rehome_queued(slot, target_cpu, weight),
        RemoteWakeOutcome::Published { cpu: 5, .. }
    ));
    let migrating = take_test_local_migrating_owner()
        .expect("local rehome must publish a transient migrating owner before its mailbox");
    assert_eq!(migrating.state, RunOwnerState::Migrating);
    assert_eq!(
        migrating.cpu,
        Some(target_cpu),
        "the transient migration owner must identify the destination, never the source"
    );
    assert!(migrating.runnable);
    assert_eq!(published_runnable_count(source_cpu), 0);
    assert_eq!(drain_remote_wakes(target_cpu), 1);
    assert!(is_local_dispatchable(slot, target_cpu));
}

#[test]
fn retirement_removes_local_queue_membership() {
    let _guard = TEST_GUARD.lock().unwrap();
    reset_before_publication();
    let slot = 37;
    let cpu = 6;
    let weight = 200;
    admit_blocked(slot);
    publish_local(slot, cpu, weight);
    assert!(is_local_dispatchable(slot, cpu));
    assert_eq!(published_runnable_count(cpu), 1);

    retire(slot, weight);
    let retired = owner(slot);
    assert_eq!(retired.state, RunOwnerState::Retired);
    assert_eq!(retired.cpu, None);
    assert!(!retired.runnable);
    assert!(!is_local_dispatchable(slot, cpu));
    assert_eq!(published_runnable_count(cpu), 0);
    release_retired(slot);
    reset_before_publication();
}

#[test]
fn lock_free_metadata_writers_leave_a_terminal_owner_word_untouched() {
    // Retire completion and slot release are exact-value CASes on the word; a
    // late run-intent or wait write into a Retiring/Retired word would make them
    // lose and panic ("scheduler retire completion raced"). Every in-place
    // writer goes through `RunOwnerWord::edit_in_place`, which must refuse them.
    const SLOT: usize = 117;
    let _serial = test_serial_guard();
    reset_before_publication();
    // A Dormant word is settled by the exact admission CAS and is left alone too.
    let dormant_word = owner(SLOT);
    assert_eq!(dormant_word.state, RunOwnerState::Dormant);
    set_runnable(SLOT, true);
    set_wait_armed(SLOT, true);
    set_wait_reason(SLOT, 1);
    assert_eq!(owner(SLOT), dormant_word, "a Dormant word was modified");
    for state in [RunOwnerState::Retiring, RunOwnerState::Retired] {
        let before = owner(SLOT);
        let terminal = ownership::test_successor(before, state, None);
        ownership::test_force_word(SLOT, before, terminal).unwrap();
        // One writer at a time: a later writer must not be able to undo the
        // damage of an earlier one before the word is compared.
        let writers: [(&str, &dyn Fn()); 7] = [
            ("set_runnable(true)", &|| set_runnable(SLOT, true)),
            ("set_wait_armed(true)", &|| set_wait_armed(SLOT, true)),
            ("set_wait_reason", &|| set_wait_reason(SLOT, 1)),
            ("publish_wait_arm", &|| assert!(!publish_wait_arm(SLOT, 1))),
            ("commit_wait", &|| assert_eq!(commit_wait(SLOT), WaitCommitOutcome::InvalidOwner)),
            ("wake_wait_locked", &|| wake_wait_locked(SLOT)),
            ("clear_wait_arm", &|| clear_wait_arm(SLOT)),
        ];
        for (name, write) in writers {
            write();
            assert_eq!(owner(SLOT), terminal, "{name} modified the {state:?} word");
        }
        let dormant = ownership::test_successor(terminal, RunOwnerState::Dormant, None);
        ownership::test_force_word(SLOT, terminal, dormant).unwrap();
    }
}

#[test]
fn in_place_edits_keep_custody_and_apply_to_a_live_word() {
    const SLOT: usize = 116;
    let _serial = test_serial_guard();
    reset_before_publication();
    admit_blocked(SLOT);
    let blocked = owner(SLOT);
    set_wait_reason(SLOT, 2);
    set_wait_armed(SLOT, true);
    let edited = owner(SLOT);
    assert_eq!(
        (edited.state, edited.cpu, edited.generation),
        (blocked.state, blocked.cpu, blocked.generation),
        "a metadata edit must not change custody or the generation"
    );
    assert!(edited.wait_armed && edited.wait_reason_kind == 2);
    clear_wait_arm(SLOT);
    assert_eq!(owner(SLOT), blocked);
    retire(SLOT, 100);
    release_retired(SLOT);
    reset_before_publication();
}

#[test]
fn an_event_outside_the_owner_table_panics_without_writing_the_word() {
    const SLOT: usize = 115;
    let _serial = test_serial_guard();
    reset_before_publication();
    let before = owner(SLOT);
    let refused = catch_unwind(AssertUnwindSafe(|| {
        let _ = transition(SLOT, before, OwnerEvent::Claim, Some(0));
    }));
    assert!(refused.is_err(), "a Dormant word must not be claimable");
    assert_eq!(owner(SLOT), before, "the refused transition wrote the word");
    reset_before_publication();
}

#[test]
fn mailbox_adoption_survives_a_terminal_withdrawal_that_beats_its_owner_cas() {
    let _serial = test_serial_guard();
    reset_before_publication();
    let slot = 114;
    let cpu = 5;
    admit_blocked(slot);
    assert!(matches!(
        publish_remote_wake(slot, cpu, 100),
        RemoteWakeOutcome::Published { .. }
    ));
    // The remote terminal stop lands after the target loaded the RemoteQueued
    // owner and before its adoption CAS.
    force_adoption_retire(slot);
    assert_eq!(drain_remote_wakes(cpu), 1);
    assert_eq!(owner(slot).state, RunOwnerState::Retired);
    assert!(!published_local_membership(slot, cpu));
    assert_eq!(published_runnable_count(cpu), 0, "the rolled-back insertion must leave no queue weight");
    release_retired(slot);
    reset_before_publication();
}

    /// Every scheduler task lives inside one unified `Task` object in `TaskTable`.
    #[test]
    fn slot_indexed_runqueue_tables_cover_the_whole_task_table() {
        assert!(crate::multitask::task_table::try_get(0).is_some());
        assert!(crate::multitask::task_table::try_get(crate::multitask::task_table::MAX_TASK_SLOTS).is_none());
    }
