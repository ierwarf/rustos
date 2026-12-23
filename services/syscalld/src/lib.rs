#![no_std]

extern crate alloc;
pub mod affinity_policy;
pub mod errno;
pub mod fast_offload;
pub mod file_map;
pub mod fork_lane;
pub mod linux_policy;
pub mod mm_table;
pub mod mmap_policy;
pub mod slow_lane;
pub mod vma_policy;
pub mod win32_compat;
pub mod win32_lane;
pub mod win32_registry;
pub mod win32_token;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyRecvRecoveryAction {
    None,
    RetryReply(i64),
    PostCommit(i64),
    ProtocolViolation,
}

/// Keeps the only retry-safe reply-receive result disjoint from a receive
/// failure that arrived after the old one-shot reply capability was consumed.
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

/// Applies one drained kernel lifecycle notification to `syscalld`'s
/// Linux and Win32 per-process policy tables. Shared by `main.rs` and tests
/// so lifecycle routing is verified behaviorally instead of via `include_str!`.
pub fn dispatch_lifecycle_event(event: &rustos_user_abi::syscall::LifecycleEventWire) {
    match event.event {
        rustos_user_abi::syscall::LIFECYCLE_EVENT_EXIT => {
            linux_policy::handle_process_exit_pid(event.pid);
            win32_compat::handle_process_exit_pid(event.pid);
        }
        rustos_user_abi::syscall::LIFECYCLE_EVENT_EXEC => {
            linux_policy::handle_process_exec_pid(event.pid);
        }
        rustos_user_abi::syscall::LIFECYCLE_EVENT_FORK => {
            linux_policy::handle_process_fork_pid(event.pid, event.parent_pid);
        }
        _ => {}
    }
}

#[cfg(test)]
mod reply_recv_tests {
    use super::*;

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
