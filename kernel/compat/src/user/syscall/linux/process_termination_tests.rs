use super::int_args::linux_exit_wait_status;
use super::process_termination::{
    TerminationClaimAction, linux_fault_wait_status, should_queue_exit_sigchld,
    should_record_process_exit, should_teardown_after_sibling_quiesce, termination_claim_action,
};
use crate::multitask::{ProcessTerminationClaim, SiblingQuiesceOutcome};

#[test]
fn single_thread_exit_is_never_invented_from_missing_process_state() {
    assert!(should_record_process_exit(true, None));
    assert!(should_record_process_exit(false, Some(1)));
    assert!(!should_record_process_exit(false, Some(2)));
    assert!(!should_record_process_exit(false, None));
}

#[test]
fn x86_user_faults_have_linux_wait_signal_status() {
    assert_eq!(linux_fault_wait_status(0), 8);
    assert_eq!(linux_fault_wait_status(3), 5);
    assert_eq!(linux_fault_wait_status(6), 4);
    assert_eq!(linux_fault_wait_status(7), 11);
    assert_eq!(linux_fault_wait_status(11), 7);
    assert_eq!(linux_fault_wait_status(14), 11);
}

#[test]
fn general_protection_fault_is_wifsignaled_sigsegv() {
    let status = linux_fault_wait_status(13);
    assert_eq!(status, 11);
    // WIFSIGNALED: low seven bits are neither 0 (exited) nor 0x7f (stopped).
    let signaled = (status & 0x7f) != 0 && (status & 0x7f) != 0x7f;
    assert!(signaled);
    assert_eq!(status & 0x7f, 11);
    assert_eq!(status & 0x80, 0, "no core dump is produced");
    assert_ne!(status, 0, "a crash must never look like exit(0)");
    for vector in [10_u8, 13, 14, 0xff] {
        assert_eq!(linux_fault_wait_status(vector), 11);
    }
}

#[test]
fn exit_codes_are_shifted_into_the_high_byte() {
    assert_eq!(linux_exit_wait_status(0), 0);
    assert_eq!(linux_exit_wait_status(42), 0x2a00);
    assert_eq!(linux_exit_wait_status(0x1ff), 0xff00);
    assert_eq!(linux_exit_wait_status(1) & 0x7f, 0);
}

#[test]
fn sibling_quiesce_allows_teardown_only_when_quiesced_or_absent() {
    assert!(should_teardown_after_sibling_quiesce(
        SiblingQuiesceOutcome::Quiesced
    ));
    assert!(should_teardown_after_sibling_quiesce(
        SiblingQuiesceOutcome::NoLiveProcess
    ));
    assert!(!should_teardown_after_sibling_quiesce(
        SiblingQuiesceOutcome::ExecPending
    ));
    assert!(!should_teardown_after_sibling_quiesce(
        SiblingQuiesceOutcome::TimedOut
    ));
}

#[test]
fn termination_claim_action_enforces_first_wins_and_deferred_exec() {
    assert_eq!(
        termination_claim_action(ProcessTerminationClaim::Won, Some(42), 42, true),
        TerminationClaimAction::Finalize
    );
    assert_eq!(
        termination_claim_action(
            ProcessTerminationClaim::AlreadyTerminated,
            Some(42),
            42,
            true
        ),
        TerminationClaimAction::RetireSelf
    );
    assert_eq!(
        termination_claim_action(
            ProcessTerminationClaim::AlreadyTerminated,
            Some(99),
            42,
            true
        ),
        TerminationClaimAction::Return
    );
    assert_eq!(
        termination_claim_action(
            ProcessTerminationClaim::DeferredForExec,
            Some(42),
            42,
            false
        ),
        TerminationClaimAction::Return
    );
    assert_eq!(
        termination_claim_action(ProcessTerminationClaim::Missing, Some(42), 42, false),
        TerminationClaimAction::Return
    );
}

#[test]
fn sigchld_requires_first_write_once_status_publication_and_nonzero_parent() {
    assert!(should_queue_exit_sigchld(Some(true), 1));
    assert!(!should_queue_exit_sigchld(Some(true), 0));
    assert!(!should_queue_exit_sigchld(Some(false), 1));
    assert!(!should_queue_exit_sigchld(None, 1));
}

#[test]
fn sys_exit_uses_atomic_exit_with_status_instead_of_thread_count_snapshot() {
    let linux = include_str!("../linux.rs");
    let body = linux
        .split_once("fn syscall_process_exit(")
        .expect("syscall_process_exit")
        .1
        .split_once("\n}")
        .expect("syscall_process_exit boundary")
        .0;
    assert!(!body.contains("current_user_process_thread_count"));
    assert!(!body.contains("should_record_process_exit"));
    assert!(body.contains("multitask::exit_current_user_task_with_status(wait_status)"));
}

#[test]
fn missing_process_termination_apis_report_absent_outcomes() {
    let absent_pid = 999_999_777;
    assert_eq!(
        crate::multitask::try_claim_process_termination(absent_pid, 0),
        ProcessTerminationClaim::Missing
    );
    assert_eq!(
        crate::multitask::quiesce_process_siblings_off_cpu(absent_pid),
        SiblingQuiesceOutcome::NoLiveProcess
    );
    assert_eq!(crate::multitask::note_process_exit_status(absent_pid, 0), None);
}
