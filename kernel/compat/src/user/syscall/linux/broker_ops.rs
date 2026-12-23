// RING3-MIGRATION-REFERENCE START: rootd service capability policy should own
// broker dispatch admission. Ring0 keeps the syscall demux and capability-gated
// broker entry substrate.
// NOTE: Sibling broker files are mounted via `#[path = "..."]` instead of
// moving them under `broker_ops/` because formal contracts, mutation
// witnesses, ring-proof mirrors, fault scenarios, and TLA+ specs anchor
// directly on `kernel/compat/src/user/syscall/linux/*_broker_ops.rs`.
// Keep these paths stable unless migrating `formal/` in the same change.
use super::*;

#[path = "app_buffer_broker_ops.rs"]
mod app_buffer_broker_ops;
use app_buffer_broker_ops::*;

#[path = "clean_cache_ops.rs"]
mod clean_cache_ops;
#[path = "device_broker_ops.rs"]
pub(in crate::user::syscall::linux) mod device_broker_ops;
#[path = "early_system_broker_ops.rs"]
mod early_system_broker_ops;
#[path = "entropy_broker_ops.rs"]
mod entropy_broker_ops;
#[path = "input_broker_ops.rs"]
pub(in crate::user::syscall::linux) mod input_broker_ops;
#[path = "job_ops.rs"]
mod job_ops;
#[path = "task_capacity_ops.rs"]
mod task_capacity_ops;
#[path = "checkpoint_journal_ops.rs"]
mod checkpoint_journal_ops;
#[path = "vfs_description_ops.rs"]
mod vfs_description_ops;
#[path = "service_policy_ops.rs"]
pub(in crate::user::syscall::linux) mod service_policy_ops;
#[path = "job_policy_ops.rs"]
mod job_policy_ops;
#[path = "lifecycle_broker_ops.rs"]
mod lifecycle_broker_ops;
#[path = "net_broker_ops.rs"]
mod net_broker_ops;
pub(super) use net_broker_ops::packet_error_to_linux_errno;
#[path = "waitset_broker_ops.rs"]
pub(crate) mod waitset_broker_ops;

use clean_cache_ops::*;
use device_broker_ops::*;
use early_system_broker_ops::*;
use entropy_broker_ops::*;
use input_broker_ops::*;
use job_ops::*;
use task_capacity_ops::*;
use checkpoint_journal_ops::*;
use vfs_description_ops::*;
use service_policy_ops::*;
use job_policy_ops::*;
use lifecycle_broker_ops::*;
use net_broker_ops::*;
use waitset_broker_ops::*;

pub(super) use device_broker_ops::device_sysop_error_to_linux_errno;
pub(crate) use lifecycle_broker_ops::{
    RETIRED_TASK_CLEANUP_BUDGET, service_retired_task_runtime_cleanup,
    terminate_process_once_and_finalize,
};

pub(super) fn is_linux_rustos_broker_syscall(syscall_number: u64) -> bool {
    matches!(
        syscall_number,
        linux_abi::SYS_RUSTOS_APP_BUFFER_BROKER
            | linux_abi::SYS_RUSTOS_APP_BUFFER_ALLOC
            | linux_abi::SYS_RUSTOS_NET_BROKER
            | linux_abi::SYS_RUSTOS_INPUT_STATS_BROKER
            | rustos_user_abi::syscall::SYS_RUSTOS_INPUT_READ_COMMIT_BROKER
            | linux_abi::SYS_RUSTOS_INPUT_INGEST_BROKER
            | linux_abi::SYS_RUSTOS_INPUT_WAIT_BROKER
            | linux_abi::SYS_RUSTOS_DEVICE_OPEN_BROKER
            | linux_abi::SYS_RUSTOS_DEVICE_IOCTL_BROKER
            | linux_abi::SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER
            | linux_abi::SYS_RUSTOS_ROOTD_TERMINATE_BROKER
            | linux_abi::SYS_RUSTOS_ROOTD_MEMORY_BROKER
            | linux_abi::SYS_RUSTOS_JOB
            | linux_abi::SYS_RUSTOS_JOB_POLICY
            | linux_abi::SYS_RUSTOS_JOB_SESSION
            | linux_abi::SYS_RUSTOS_JOB_MEMORY_QOS
            | linux_abi::SYS_RUSTOS_JOB_KMEM
            | linux_abi::SYS_RUSTOS_TASK_CAPACITY
            | linux_abi::SYS_RUSTOS_CHECKPOINT_JOURNAL
            | linux_abi::SYS_RUSTOS_SERVICE_POLICY
            | linux_abi::SYS_RUSTOS_SCHEDULING_CONTEXT_GRANT_BROKER
            | linux_abi::SYS_RUSTOS_WAITSET_SIGNAL_BROKER
            | linux_abi::SYS_RUSTOS_ENTROPY_BROKER
            | linux_abi::SYS_RUSTOS_EARLY_SYSTEM_BROKER
            | rustos_user_abi::syscall::SYS_RUSTOS_PROC_FACTS_BROKER
            | rustos_user_abi::syscall::SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER
            | rustos_user_abi::syscall::SYS_RUSTOS_VFS_DESCRIPTION
    )
}

pub(super) fn dispatch_linux_rustos_broker_syscall(frame: &SyscallFrame) -> u64 {
    match frame.rax {
        linux_abi::SYS_RUSTOS_APP_BUFFER_BROKER => syscall_linux_rustos_app_buffer_broker(frame.rdi),
        linux_abi::SYS_RUSTOS_APP_BUFFER_ALLOC => syscall_linux_rustos_app_buffer_alloc(frame.rdi),
        linux_abi::SYS_RUSTOS_NET_BROKER => syscall_linux_rustos_net_broker(frame.rdi),
        linux_abi::SYS_RUSTOS_INPUT_STATS_BROKER => {
            syscall_linux_rustos_input_stats_broker(frame.rdi)
        }
        rustos_user_abi::syscall::SYS_RUSTOS_INPUT_READ_COMMIT_BROKER => {
            syscall_linux_rustos_input_read_commit_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_INPUT_INGEST_BROKER => {
            syscall_linux_rustos_input_ingest_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_INPUT_WAIT_BROKER => syscall_linux_rustos_input_wait_broker(frame.rdi),
        linux_abi::SYS_RUSTOS_DEVICE_OPEN_BROKER => {
            syscall_linux_rustos_device_open_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_DEVICE_IOCTL_BROKER => {
            syscall_linux_rustos_device_ioctl_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER => {
            syscall_linux_rustos_lifecycle_drain_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_ROOTD_TERMINATE_BROKER => {
            syscall_linux_rustos_rootd_terminate_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_ROOTD_MEMORY_BROKER => {
            syscall_linux_rustos_rootd_memory_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_JOB => syscall_linux_rustos_job(frame.rdi),
        linux_abi::SYS_RUSTOS_JOB_POLICY => syscall_linux_rustos_job_policy(frame.rdi),
        linux_abi::SYS_RUSTOS_JOB_SESSION => syscall_linux_rustos_job_session(frame.rdi),
        linux_abi::SYS_RUSTOS_JOB_MEMORY_QOS => syscall_linux_rustos_job_memory_qos(frame.rdi),
        linux_abi::SYS_RUSTOS_JOB_KMEM => syscall_linux_rustos_job_kmem(frame.rdi),
        linux_abi::SYS_RUSTOS_TASK_CAPACITY => syscall_linux_rustos_task_capacity(frame.rdi),
        linux_abi::SYS_RUSTOS_CHECKPOINT_JOURNAL =>
            syscall_linux_rustos_checkpoint_journal(frame.rdi),
        linux_abi::SYS_RUSTOS_SERVICE_POLICY => syscall_linux_rustos_service_policy(frame.rdi),
        linux_abi::SYS_RUSTOS_SCHEDULING_CONTEXT_GRANT_BROKER => {
            syscall_linux_rustos_scheduling_context_grant_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_WAITSET_SIGNAL_BROKER => {
            syscall_linux_rustos_waitset_signal_broker(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_ENTROPY_BROKER => {
            syscall_linux_rustos_entropy_broker(frame.rdi, frame.rsi)
        }
        linux_abi::SYS_RUSTOS_EARLY_SYSTEM_BROKER => {
            syscall_linux_rustos_early_system_broker(frame.rdi)
        }
        rustos_user_abi::syscall::SYS_RUSTOS_PROC_FACTS_BROKER => {
            super::service_ops::proc_identity::syscall_linux_rustos_proc_facts_broker(frame.rdi)
        }
        rustos_user_abi::syscall::SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER => {
            syscall_linux_rustos_vfs_clean_cache_broker(frame.rdi)
        }
        rustos_user_abi::syscall::SYS_RUSTOS_VFS_DESCRIPTION => {
            syscall_linux_rustos_vfs_description(frame.rdi)
        }
        _ => linux_errno(LINUX_ENOSYS),
    }
}
// RING3-MIGRATION-REFERENCE END: rootd-owned broker dispatch capability policy.
