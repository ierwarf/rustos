//! The fsync lane: device barriers served off the receive owner.
//!
//! - **Owner:** admission lives in `VfsState::handle_vfs_fsync`; worker pool,
//!   saturation fallback, and detached reply handling live in [`DetachedLane`].
//! - **Boundary:** a job is a volume handle and the exact one-shot reply
//!   capability. It never touches `VfsState`, the storage owner, or `syscalld`.
//! - **Ordering:** the reply is sent only after `FsVolume::flush` returns.

use alloc::vec::Vec;

use rustos_user_abi::syscall::VFS_IPC_OP_FSYNC;
use vfsd::linux_types::vfs_status_reply;

use super::detached_lane::DetachedLane;
use super::state_files::finish_fsync_target;
use super::storage_owner::FsyncTarget;

/// Barriers that may run at once.
const WORKERS: usize = 2;
/// Barriers admitted (running or waiting) before the receive owner serves one
/// inline.
const SLOTS: usize = 32;

struct Barrier {
    reply_cap: u64,
    target: FsyncTarget,
}

static LANE: DetachedLane<Barrier, (), WORKERS, SLOTS> = DetachedLane::new(
    "vfsd: fsync lane saturated; serving the barrier inline",
    "vfsd: fsync reply refused",
);

/// Hands one admitted fsync target and its reply capability to the lane. On
/// refusal the target comes back and the reply capability is still the caller's.
pub(super) fn submit(reply_cap: u64, target: FsyncTarget) -> Result<(), FsyncTarget> {
    LANE.submit(entry, Barrier { reply_cap, target })
        .map_err(|refused| refused.target)
}

extern "C" fn entry() -> ! {
    LANE.run_worker("fsync-worker", Vec::new(), |claim, staging, reply| {
        let status = finish_fsync_target(&claim.job.target, true, staging);
        let wire = vfs_status_reply(VFS_IPC_OP_FSYNC, status);
        reply(claim.job.reply_cap, &wire);
    })
}
