//! Sampled post-decode compact checkpoint dispatch and watcher cost. This is
//! diagnostic only; monotonic timing calls and logging are not shipping costs.

use core::sync::atomic::{AtomicU32, Ordering};
use rustos_svc_runtime::syscall::monotonic_nanos;
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE,
    COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE,
};

static CALLS: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];

pub(super) fn begin(op: u16, compact: bool) -> Option<u64> {
    if option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_none() || !compact {
        return None;
    }
    let index = match op {
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH => 0,
        COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE => 1,
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE => 2,
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT => 3,
        _ => return None,
    };
    (CALLS[index].fetch_add(1, Ordering::Relaxed) % 64 == 0).then(monotonic_nanos)
}

pub(super) fn mark(start: Option<u64>) -> Option<u64> {
    start.map(|_| monotonic_nanos())
}

pub(super) fn finish(op: u16, start: Option<u64>, mid: Option<u64>) {
    let (Some(start), Some(mid)) = (start, mid) else {
        return;
    };
    let end = monotonic_nanos();
    if let (Some(reply), Some(watch)) = (mid.checked_sub(start), end.checked_sub(mid)) {
        super::debug_line(
            alloc::format!("rootd: control-profile op={op} reply_ns={reply} watch_ns={watch}\n")
                .as_bytes(),
        );
    }
}
