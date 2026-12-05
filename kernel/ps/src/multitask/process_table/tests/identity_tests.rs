//! Typed process and lifecycle identity adapter tests.

use super::super::{
    ExecReservation, ProcessHandle, live_process_identity, publication_divergence_count,
};
use super::{
    attach_task, begin_exec, cancel_exec, clear_publication_for_test, create_process, detach_task,
    is_process_exiting, isolate_process_table, mark_process_exiting, new_state, own_process_ref,
    process_state_is_visible, process_table_acquisitions_during, reap_exited_processes,
    retain_process,
};
use rustos_user_abi::performance::{
    EXACT_PROCESS_IDENTITY_MAX_PROCESS_TABLE_ACQUISITIONS,
    LIVE_PROCESS_EXIT_QUERY_MAX_PROCESS_TABLE_ACQUISITIONS,
};

#[test]
fn process_handle_adapts_table_slot_and_generation_to_typed_identity() {
    let identity = ProcessHandle::new(0, 7)
        .object_identity()
        .expect("one-based process identity");
    assert_eq!(
        identity.owner(),
        kernel_object::api::identity::ObjectOwner::Ps
    );
    assert_eq!(
        identity.kind(),
        kernel_object::api::identity::ObjectKind::Process
    );
    assert_eq!(identity.slot(), 1);
    assert_eq!(identity.generation(), 7);
    assert!(ProcessHandle::new(0, 0).object_identity().is_none());
    assert!(
        ProcessHandle::new(usize::MAX, 1)
            .object_identity()
            .is_none()
    );
}

#[test]
fn exec_reservation_binds_process_generation_and_unique_transaction_token() {
    let reservation = ExecReservation {
        handle: ProcessHandle::new(4, 9),
        expected_mm_generation: 13,
        next_mm_generation: 14,
        transaction_id: 77,
    };
    let identity = reservation.object_identity().expect("lifecycle identity");
    assert_eq!(
        identity.owner(),
        kernel_object::api::identity::ObjectOwner::Ps
    );
    assert_eq!(
        identity.kind(),
        kernel_object::api::identity::ObjectKind::LifecycleToken
    );
    assert_eq!(identity.slot(), (9_u64 << 32) | 5);
    assert_eq!(identity.generation(), 77);
    assert_eq!(reservation.expected_mm_generation(), 13);
    assert_eq!(reservation.next_mm_generation(), 14);
    assert_eq!(reservation.transaction_id(), 77);

    let stale = ExecReservation {
        transaction_id: 0,
        ..reservation
    };
    assert!(stale.object_identity().is_none());
}

#[test]
fn reaped_slot_reuse_changes_generation_and_rejects_every_stale_bearer() {
    let _isolation = isolate_process_table();
    let stale = create_process(80_001, new_state()).expect("first process");
    detach_task(stale).expect("retire first process");
    assert_eq!(reap_exited_processes(), 1);

    let replacement = create_process(80_002, new_state()).expect("replacement process");
    assert_eq!(replacement.index(), stale.index());
    assert_ne!(replacement.generation(), stale.generation());
    assert!(!process_state_is_visible(stale));
    assert!(retain_process(stale).is_none());
    assert_eq!(
        attach_task(stale),
        Err(crate::multitask::SpawnTaskError::ProcessExiting)
    );

    detach_task(replacement).expect("retire replacement");
    assert_eq!(reap_exited_processes(), 1);
}

#[test]
fn ipc_current_identity_needs_no_mm_loan_and_rejects_exec_exit_and_recycled_slot() {
    let _isolation = isolate_process_table();
    let handle = create_process(80_104, new_state()).expect("process");
    let resolve = |handle| crate::multitask::current::ipc_identity_for_binding(711, handle);
    let (initial, acquisitions) = process_table_acquisitions_during(|| resolve(handle));
    let expected = initial.expect("live Current binding");
    assert_eq!(expected.0, 711);
    assert_eq!(expected.1.process_id(), 80_104);
    assert_eq!(expected.1.process_generation(), handle.generation());
    assert_eq!(acquisitions, 0, "live identity must not take process-table/MM custody");
    let reservation = begin_exec(handle).expect("exec");
    assert_eq!(resolve(handle), None);
    assert!(cancel_exec(reservation));
    assert_eq!(resolve(handle), Some(expected));
    assert_eq!(mark_process_exiting(80_104), Some(()));
    assert_eq!(resolve(handle), None);
    detach_task(handle).expect("retire Current owner");
    assert_eq!(reap_exited_processes(), 1, "identity snapshot must retain no allocation loan");
    let replacement = create_process(80_105, new_state()).expect("replacement");
    assert_eq!(replacement.index(), handle.index());
    assert_ne!(replacement.generation(), handle.generation());
    assert_eq!(resolve(handle), None);
    assert_eq!(resolve(replacement).unwrap().1.process_id(), 80_105);
}

/// Exact identity validation is an ordinary user-copy and IPC operation. Once
/// the running thread has pinned its own process, it must not reacquire the one
/// global process table merely to prove that the same MM generation is live.
#[test]
fn exact_live_identity_validation_never_reenters_the_process_table() {
    let _isolation = isolate_process_table();
    let handle = create_process(80_101, new_state()).expect("process");
    attach_task(handle).expect("thread pin");
    let reference = own_process_ref(handle, 80_101).expect("own-thread reference");
    let expected = reference.live_identity().expect("published exact identity");

    let (process_id, acquisitions) = process_table_acquisitions_during(|| {
        reference.with_exact_visible_state(expected, |process_id, _| process_id)
    });
    assert_eq!(process_id, Some(80_101));
    assert_eq!(
        acquisitions,
        u64::from(EXACT_PROCESS_IDENTITY_MAX_PROCESS_TABLE_ACQUISITIONS),
        "the exact live path must remain publication-only"
    );
}

/// Every lifecycle transition that hides or restores the process must update
/// the exact generation publication in the same ProcessTable transaction.
#[test]
fn exact_identity_publication_tracks_exec_cancel_and_exit() {
    let _isolation = isolate_process_table();
    let handle = create_process(80_102, new_state()).expect("process");
    attach_task(handle).expect("thread pin");
    let expected = live_process_identity(handle).expect("initial identity");
    assert_eq!(publication_divergence_count(), 0);

    let reservation = begin_exec(handle).expect("exec reservation");
    assert_eq!(live_process_identity(handle), None);
    assert_eq!(publication_divergence_count(), 0);

    assert!(cancel_exec(reservation));
    assert_eq!(live_process_identity(handle), Some(expected));
    assert_eq!(publication_divergence_count(), 0);

    assert_eq!(mark_process_exiting(80_102), Some(()));
    assert_eq!(live_process_identity(handle), None);
    assert_eq!(publication_divergence_count(), 0);
}

/// A non-final thread exit republishes the slot from unchanged authority. That
/// republish must not revoke the identity: lock-free user-copy binds refuse
/// while it is revoked, so any window turns an unrelated thread's copyout into
/// a spurious `EFAULT`. A real transition (exit) still revokes.
#[test]
fn republishing_an_unchanged_slot_never_revokes_the_identity() {
    use super::super::identity::SLOT_REVOCATIONS;
    use core::sync::atomic::Ordering;

    let _isolation = isolate_process_table();
    let handle = create_process(80_110, new_state()).expect("process");
    attach_task(handle).expect("first thread");
    attach_task(handle).expect("second thread");
    let expected = live_process_identity(handle).expect("initial identity");

    let before = SLOT_REVOCATIONS.load(Ordering::Relaxed);
    detach_task(handle).expect("non-final thread exit");
    assert_eq!(
        SLOT_REVOCATIONS.load(Ordering::Relaxed),
        before,
        "an unchanged republish opened a revoke window"
    );
    assert_eq!(live_process_identity(handle), Some(expected));

    assert_eq!(mark_process_exiting(80_110), Some(()));
    assert!(
        SLOT_REVOCATIONS.load(Ordering::Relaxed) > before,
        "a real lifecycle transition must still revoke"
    );
    assert_eq!(live_process_identity(handle), None);
    assert_eq!(publication_divergence_count(), 0);
}

/// A republish that really changes the publication revokes the identity for a
/// moment. A caller that already pinned its own process (the running task's
/// copy-out and state binds) must wait that window out instead of reporting a
/// live process absent, which surfaced as a spurious `EFAULT` in a syscall.
#[test]
fn a_pinned_identity_read_waits_out_a_revoke_window() {
    use super::super::identity::{
        identity_word_for_test, published_pinned_process_identity, set_identity_word_for_test,
    };
    use core::sync::atomic::{AtomicBool, Ordering};

    let _isolation = isolate_process_table();
    let handle = create_process(80_120, new_state()).expect("process");
    let expected = live_process_identity(handle).expect("initial identity");
    let word = identity_word_for_test(handle.index());
    assert_ne!(word, 0);

    let revoked = AtomicBool::new(false);
    let reading = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            set_identity_word_for_test(handle.index(), 0);
            revoked.store(true, Ordering::Release);
            while !reading.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            set_identity_word_for_test(handle.index(), word);
        });
        while !revoked.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        assert_eq!(
            super::super::published_live_process_identity(handle),
            None,
            "the window must be observable for the test to mean anything"
        );
        reading.store(true, Ordering::Release);
        assert_eq!(published_pinned_process_identity(handle), Some(expected));
    });

    // A process that really is gone still answers `None`.
    assert_eq!(mark_process_exiting(80_120), Some(()));
    assert_eq!(published_pinned_process_identity(handle), None);
}

/// The out-of-guard sweep detects publication damage while the exact locked
/// fallback continues to preserve correctness for the affected access.
#[test]
fn missing_identity_publication_is_detected_and_falls_back_to_authority() {
    let _isolation = isolate_process_table();
    let handle = create_process(80_103, new_state()).expect("process");
    let expected = live_process_identity(handle).expect("initial identity");

    clear_publication_for_test(handle.index());
    assert_eq!(publication_divergence_count(), 1);
    let (actual, acquisitions) =
        process_table_acquisitions_during(|| live_process_identity(handle));
    assert_eq!(actual, Some(expected));
    assert_eq!(
        acquisitions, 1,
        "damaged publication must use exact authority"
    );
}

/// The liveness query is asked several times per synchronous IPC syscall, so
/// the live answer must cost no global table acquisition at all. The same test
/// pins the asymmetry that makes that sound: publication may only *prove* a
/// process live, and every answer it cannot prove still reaches the locked
/// lifecycle authority.
#[test]
fn a_live_process_exit_query_never_enters_the_table_and_exiting_still_reaches_authority() {
    let _isolation = isolate_process_table();
    let handle = create_process(0x9601, new_state()).expect("test process");
    attach_task(handle).expect("test thread");

    let (live, live_acquisitions) =
        process_table_acquisitions_during(|| is_process_exiting(0x9601));
    assert_eq!(live, Some(false));
    assert_eq!(
        live_acquisitions,
        u64::from(LIVE_PROCESS_EXIT_QUERY_MAX_PROCESS_TABLE_ACQUISITIONS),
        "a live process must be proven live by publication alone"
    );

    // An unknown PID has no publication, and publication must never be read as
    // evidence of absence: the answer comes from the table and is `None`.
    assert_eq!(is_process_exiting(0x9602), None);

    mark_process_exiting(0x9601).expect("mark exiting");
    assert_eq!(
        is_process_exiting(0x9601),
        Some(true),
        "publication must not serve a negative liveness answer"
    );

    // Revoked publication is what forces the fallback, so the exiting answer
    // is necessarily a locked one rather than an accelerated guess.
    let (_, exiting_acquisitions) =
        process_table_acquisitions_during(|| is_process_exiting(0x9601));
    assert!(
        exiting_acquisitions > 0,
        "an exiting process must be answered by the lifecycle authority"
    );

    detach_task(handle).expect("leader detach");
    detach_task(handle).expect("last thread detach");
    assert_eq!(reap_exited_processes(), 1);
}

/// The app-buffer broker (and every other deferred effect) re-enters a process
/// by `(pid, process generation, mm generation)`. A recycled PID, a new image
/// after exec, or a mismatched generation must never reach the new owner's
/// state.
#[test]
fn generation_bound_state_access_refuses_reused_pid_and_stale_generations() {
    use crate::multitask::current::with_process_state_by_generation_mut as enter;
    let _isolation = isolate_process_table();
    let first = create_process(80_106, new_state()).expect("first incarnation");
    let (_, identity) = crate::multitask::current::ipc_identity_for_binding(1, first)
        .expect("live identity");
    let (generation, mm) = (identity.process_generation(), identity.mm_generation());

    assert_eq!(enter(80_106, generation, mm, |_| 7), Some(7));
    assert_eq!(enter(80_106, generation.wrapping_add(1), mm, |_| 7), None);
    assert_eq!(enter(80_106, generation, mm.wrapping_add(1), |_| 7), None);
    assert_eq!(enter(80_107, generation, mm, |_| 7), None);

    // Exec hides the process: the pre-exec reservation may not act on the image
    // that is being replaced, and a cancelled exec restores exactly the old one.
    let reservation = begin_exec(first).expect("exec reservation");
    assert_eq!(enter(80_106, generation, mm, |_| 7), None);
    assert!(cancel_exec(reservation));
    assert_eq!(enter(80_106, generation, mm, |_| 7), Some(7));

    // PID reuse: same number, different incarnation.
    assert_eq!(mark_process_exiting(80_106), Some(()));
    assert_eq!(enter(80_106, generation, mm, |_| 7), None);
    detach_task(first).expect("retire first incarnation");
    assert_eq!(reap_exited_processes(), 1);
    let second = create_process(80_106, new_state()).expect("reused pid");
    let (_, reused) = crate::multitask::current::ipc_identity_for_binding(1, second)
        .expect("reused identity");
    assert_eq!(enter(80_106, generation, mm, |_| 7), None, "stale bearer reached the reused PID");
    assert_eq!(
        enter(80_106, reused.process_generation(), reused.mm_generation(), |_| 7),
        Some(7)
    );
    detach_task(second).expect("retire second incarnation");
    assert_eq!(reap_exited_processes(), 1);
}

/// Exit seals visibility so nothing new is published, yet the exit path must
/// still drain the handle table: pipes, eventfds and service-side descriptions
/// are only released by that drain. Losing it leaks the peer's EOF/EPIPE.
#[test]
fn exiting_process_hides_from_visible_access_but_stays_reachable_for_teardown() {
    use super::super::{with_process_state_by_pid_mut, with_process_state_for_teardown_mut};
    let _isolation = isolate_process_table();
    let handle = create_process(80_108, new_state()).expect("process");
    assert_eq!(with_process_state_by_pid_mut(80_108, |_| 1), Some(1));
    assert_eq!(with_process_state_for_teardown_mut(80_108, |_| 2), Some(2));

    assert_eq!(mark_process_exiting(80_108), Some(()));
    assert_eq!(with_process_state_by_pid_mut(80_108, |_| 1), None);
    assert_eq!(with_process_state_for_teardown_mut(80_108, |_| 2), Some(2));
    assert_eq!(with_process_state_for_teardown_mut(80_109, |_| 2), None);

    detach_task(handle).expect("last thread detach");
    assert_eq!(reap_exited_processes(), 1);
}
