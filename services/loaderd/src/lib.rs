//! Terminal-reply custody for loaderd scheduling-authority release.
//!
//! - **Owner:** loaderd owns the one-shot decision to relinquish its bootstrap
//!   System class after creating the UI server.
//! - **Boundary:** Request bytes, fused result tags, cleanup ownership, and
//!   demotion intent remain untrusted until exact classification.
//! - **Lifecycle:** A successful UI spawn records intent, a successful reply
//!   consumes it, failed/cancelled replies retain bootstrap authority, and a
//!   fused receive is admitted only after immediate post-reply work is absent.
//! - **Concurrency:** The loader service loop is the sole intent consumer.
//! - **Failure:** A negative reply never authorizes demotion; zero or malformed
//!   requests remain terminal reply obligations rather than idle receives.
//! - **Forbidden:** Request handlers must not execute self-demotion directly,
//!   delay descriptor cleanup behind a fused receive, or retry a consumed cap.
//! - **Evidence:** `scheduler-thread-demotion/SchedulerThreadDemotion` and
//!   `ipc-reply-recv-transaction/IpcReplyRecvTransaction`.

#![no_std]

extern crate alloc;

pub mod application_grant;
pub mod application_jobs;
pub mod aslr;
pub mod pe_layout;
pub mod pe_pipeline;
pub mod pe_runtime_bounds;
pub mod personality_gate;
pub mod placement;
pub mod release_attestation;
mod request_strings;
pub mod release_bundle;
pub mod trust_anchor;
pub mod snapshot_protocol;
pub mod launch_leases;
pub mod begin_queue;
pub mod staging;
pub mod windows_platform;
pub mod windows_strings;
pub use request_strings::RequestStrings;

use core::mem::size_of;

use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, LoaderActivateBatchRequest, LoaderSpawnRequest,
    LOADER_OP_EXEC_TARGET, LOADER_OP_SPAWN_EXEC, PROC_BROKER_FORMAT_ELF64, PROC_BROKER_FORMAT_PE64,
    PROC_BROKER_PREPARE_FLAG_EXEC_TICKET,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoaderOperation {
    SpawnExec,
    ExecTarget,
}

impl LoaderOperation {
    pub fn from_op(op: u16) -> Result<Self, i32> {
        match op {
            LOADER_OP_SPAWN_EXEC => Ok(Self::SpawnExec),
            LOADER_OP_EXEC_TARGET => Ok(Self::ExecTarget),
            _ => Err(22), // EINVAL
        }
    }

    pub fn allows_format(self, format: u16) -> bool {
        match self {
            Self::SpawnExec => matches!(format, PROC_BROKER_FORMAT_ELF64 | PROC_BROKER_FORMAT_PE64),
            Self::ExecTarget => format == PROC_BROKER_FORMAT_ELF64,
        }
    }
}

pub fn prepare_authority(operation: LoaderOperation, request: &LoaderSpawnRequest) -> (u32, u64) {
    if operation == LoaderOperation::ExecTarget {
        (PROC_BROKER_PREPARE_FLAG_EXEC_TICKET, request.exec_ticket)
    } else {
        (0, 0)
    }
}

pub fn activate_batch_targets_valid(target_pids: &[u64]) -> bool {
    !target_pids.is_empty()
        && target_pids
            .iter()
            .copied()
            .enumerate()
            .all(|(index, pid)| pid != 0 && !target_pids[..index].contains(&pid))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoaderWireKind {
    Commercial,
    ActivateBatch,
    Spawn,
    Malformed,
}

/// Classifies only exact versioned request container sizes. In particular, a
/// zero-byte endpoint call is a dequeued request with a live reply capability,
/// not an idle receive, and therefore must reach the terminal malformed reply.
pub fn classify_loader_wire_size(received: usize) -> LoaderWireKind {
    if received == size_of::<CommercialMaxProtocolRequest>() {
        LoaderWireKind::Commercial
    } else if received == size_of::<LoaderActivateBatchRequest>() {
        LoaderWireKind::ActivateBatch
    } else if received == size_of::<LoaderSpawnRequest>() {
        LoaderWireKind::Spawn
    } else {
        LoaderWireKind::Malformed
    }
}

/// Only a new spawn carries a boot-readiness success diagnostic. An exec
/// replacement must not synchronously write the console before its first turn
/// or consume the boot spawn sampler. Refusal diagnostics are independent.
pub fn spawn_completion_diagnostic_eligible(operation: u16) -> bool {
    operation == rustos_user_abi::syscall::LOADER_OP_SPAWN_EXEC
}

/// Fused receive may block only when the completed reply has no immediate
/// descriptor cleanup or scheduling-class transition behind it.
pub fn fused_loader_reply_eligible(cleanup_fd_count: usize, demote_after_reply: bool) -> bool {
    cleanup_fd_count == 0 && !demote_after_reply
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyRecvRecoveryAction {
    None,
    RetryReply(i64),
    PostCommit(i64),
    ProtocolViolation,
}

/// Keeps pre-commit retry authority disjoint from completed-reply failures.
pub fn classify_reply_recv_recovery(result: i64) -> ReplyRecvRecoveryAction {
    match rustos_svc_runtime::ipc::reply_recv_result_kind(result) {
        rustos_user_abi::syscall::IpcReplyRecvResultKind::Success => ReplyRecvRecoveryAction::None,
        rustos_user_abi::syscall::IpcReplyRecvResultKind::PreCommitError(errno) => {
            ReplyRecvRecoveryAction::RetryReply(errno)
        }
        rustos_user_abi::syscall::IpcReplyRecvResultKind::PostCommitError(errno) => {
            ReplyRecvRecoveryAction::PostCommit(errno)
        }
        rustos_user_abi::syscall::IpcReplyRecvResultKind::Invalid => {
            ReplyRecvRecoveryAction::ProtocolViolation
        }
    }
}

/// Returns whether the service loop may consume a previously recorded
/// post-UI demotion intent.
///
/// Keeping this predicate outside the no-main service binary gives formal
/// conformance a host-testable witness for the terminal-reply boundary.
pub fn completion_demotion_due(reply: i64, demote_after_reply: bool) -> bool {
    reply >= 0 && demote_after_reply
}

#[cfg(test)]
mod tests {
    #[test]
    fn operation_policy_preserves_native_formats_without_pe_exec_replacement() {
        use super::*;
        assert!(LoaderOperation::SpawnExec.allows_format(PROC_BROKER_FORMAT_ELF64));
        assert!(LoaderOperation::SpawnExec.allows_format(PROC_BROKER_FORMAT_PE64));
        assert!(LoaderOperation::ExecTarget.allows_format(PROC_BROKER_FORMAT_ELF64));
        assert!(!LoaderOperation::ExecTarget.allows_format(PROC_BROKER_FORMAT_PE64));
        for format in [0, u16::MAX] {
            assert!(!LoaderOperation::SpawnExec.allows_format(format));
            assert!(!LoaderOperation::ExecTarget.allows_format(format));
        }
        assert_eq!(
            LoaderOperation::from_op(LOADER_OP_SPAWN_EXEC),
            Ok(LoaderOperation::SpawnExec)
        );
        assert_eq!(
            LoaderOperation::from_op(LOADER_OP_EXEC_TARGET),
            Ok(LoaderOperation::ExecTarget)
        );
        assert_eq!(LoaderOperation::from_op(u16::MAX), Err(22));
    }

    #[test]
    fn activation_batch_targets_are_nonzero_and_unique() {
        use super::activate_batch_targets_valid;
        assert!(activate_batch_targets_valid(&[11, 12, 13]));
        assert!(!activate_batch_targets_valid(&[]));
        assert!(!activate_batch_targets_valid(&[11, 0]));
        assert!(!activate_batch_targets_valid(&[11, 12, 11]));
    }

    #[test]
    fn exec_prepare_forwards_the_exact_procd_ticket_without_widening_spawn() {
        use super::{prepare_authority, LoaderOperation};
        use rustos_user_abi::syscall::{LoaderSpawnRequest, PROC_BROKER_PREPARE_FLAG_EXEC_TICKET};
        let request = LoaderSpawnRequest {
            exec_ticket: 0x1234_5678,
            ..LoaderSpawnRequest::default()
        };
        assert_eq!(
            prepare_authority(LoaderOperation::ExecTarget, &request),
            (PROC_BROKER_PREPARE_FLAG_EXEC_TICKET, request.exec_ticket)
        );
        assert_eq!(
            prepare_authority(LoaderOperation::SpawnExec, &request),
            (0, 0)
        );
    }

    #[test]
    fn spawn_completion_diagnostic_rejects_exec_and_unknown_operations() {
        use rustos_user_abi::syscall::{LOADER_OP_EXEC_TARGET, LOADER_OP_SPAWN_EXEC};
        assert!(super::spawn_completion_diagnostic_eligible(
            LOADER_OP_SPAWN_EXEC
        ));
        for operation in [LOADER_OP_EXEC_TARGET, 0, u16::MAX] {
            assert!(!super::spawn_completion_diagnostic_eligible(operation));
        }
    }

    use super::*;

    #[test]
    fn ui_bootstrap_demotion_is_custodied_until_terminal_reply() {
        assert!(!completion_demotion_due(-22, true));
        assert!(!completion_demotion_due(0, false));
        assert!(completion_demotion_due(0, true));
    }

    #[test]
    fn zero_length_request_is_malformed_not_idle() {
        assert_eq!(classify_loader_wire_size(0), LoaderWireKind::Malformed);
        assert_eq!(
            classify_loader_wire_size(size_of::<LoaderSpawnRequest>()),
            LoaderWireKind::Spawn
        );
    }

    #[test]
    fn fused_reply_never_delays_cleanup_or_bootstrap_demotion() {
        assert!(fused_loader_reply_eligible(0, false));
        assert!(!fused_loader_reply_eligible(1, false));
        assert!(!fused_loader_reply_eligible(0, true));
    }

    #[test]
    fn reply_recv_recovery_retries_only_a_proven_live_reply() {
        assert_eq!(
            classify_reply_recv_recovery(-22),
            ReplyRecvRecoveryAction::RetryReply(22)
        );
        assert_eq!(
            classify_reply_recv_recovery(-4097),
            ReplyRecvRecoveryAction::PostCommit(1)
        );
        assert_eq!(
            classify_reply_recv_recovery(-4096),
            ReplyRecvRecoveryAction::ProtocolViolation
        );
        assert_eq!(
            classify_reply_recv_recovery(0),
            ReplyRecvRecoveryAction::None
        );
    }
}
