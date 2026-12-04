//! Build-gated correlated VFS timing. The compact header ticket only labels
//! diagnostics; sender stamps and checkpoint replay identity are independent.

use rustos_svc_runtime::syscall::monotonic_nanos;

pub(super) fn begin(ticket: u64, compact: bool) -> Option<u64> {
    (option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some() && compact
        && rustos_user_abi::syscall::vfs_sample_control_description(ticket))
        .then(monotonic_nanos)
}

pub(super) fn finish(op: u16, ticket: u64, start: Option<u64>, work_end: Option<u64>) {
    let (Some(start), Some(work_end)) = (start, work_end) else {
        return;
    };
    let reply_return = monotonic_nanos();
    super::debug_line(alloc::format!(
        "vfs-turn stage=root-work op={op} id={ticket:016x} begin={start} end={work_end} reply_return={reply_return}\n"
    ).as_bytes());
}
