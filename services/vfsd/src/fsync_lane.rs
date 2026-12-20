//! The fsync lane: device barriers served off the receive owner.
//!
//! - **Owner:** this module owns the lane's worker threads, queue and the
//!   terminal reply of every request it accepts. `VfsState::handle_vfs_fsync`
//!   owns admission; the slot protocol is `vfsd::reply_lane`.
//! - **Why:** the receive owner is the only receiver of the vfsd endpoint.
//!   Serving `FsVolume::flush` (FAT metadata writeback plus the device
//!   barrier, tens of milliseconds) inline stalled every other request to every
//!   other volume and namespace behind it (foreground open p99 18.9 ms against
//!   15.7 us on Linux, `tools/bench/vfs-fsync-tail.md`). Shortening the
//!   storage critical section alone could not decouple that queue.
//! - **Boundary:** a job is a volume handle and the exact one-shot reply
//!   capability. It names no `VfsState`, never takes the storage owner and
//!   never calls another service (in particular never `syscalld`). The
//!   in-memory half of the fsync already ran on the receive owner.
//! - **Ordering:** the reply is sent only after `FsVolume::flush` returned, so
//!   an acknowledged fsync is as durable as an inline one. Writes that completed
//!   before the request were published before admission; later writes are
//!   unordered with it, as for any concurrent fsync.
//! - **Lifecycle:** workers start on the first deferred barrier and stay
//!   (`WORKERS`); `SLOTS` bounds how many barriers wait. A caller that dies or
//!   times out leaves a retired reply capability: the worker still finishes the
//!   barrier (it cannot be un-issued), classifies the reply as `CallerGone`, and
//!   releases the slot.
//! - **Failure:** a saturated lane or a failed thread start returns the volume
//!   to the receive owner, which runs the same barrier inline.
//! - **Forbidden:** acknowledging before the flush, holding the storage owner
//!   across a flush, a second terminal reply.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use rustos_svc_runtime::ipc;
use rustos_user_abi::syscall::VFS_IPC_OP_FSYNC;
use vfsd::linux_types::vfs_status_reply;
use vfsd::reply_lane::ReplyLane;

use super::lane_threads::LaneThreads;
use super::state_files::finish_fsync_target;
use super::storage_owner::FsyncTarget;
use super::{futex_park, snapshot_worker};

/// Barriers that may run at once. Two volumes can flush in parallel; a third
/// barrier waits for a slot rather than for a thread.
const WORKERS: usize = 2;
/// Barriers admitted (running or waiting) before the receive owner serves one
/// inline.
const SLOTS: usize = 8;

struct Barrier {
    reply_cap: u64,
    target: FsyncTarget,
}

static THREADS: LaneThreads<WORKERS> = LaneThreads::new();
static QUEUE: ReplyLane<Barrier, (), SLOTS> = ReplyLane::new();
static SATURATED: AtomicU32 = AtomicU32::new(0);

/// Hands one admitted fsync target and its reply capability to the lane. On
/// refusal the target comes back and the reply capability is still the caller's.
pub(super) fn submit(reply_cap: u64, target: FsyncTarget) -> Result<(), FsyncTarget> {
    if THREADS.ensure_started(entry).is_err() {
        return Err(target);
    }
    match QUEUE.submit(Barrier { reply_cap, target }) {
        Ok(word) => {
            futex_park::futex_wake(word, 1);
            Ok(())
        }
        Err(refused) => {
            // ORDERING: Relaxed telemetry; the counter publishes no state.
            if SATURATED.fetch_add(1, Ordering::Relaxed) == 0 {
                ipc::debug_line("vfsd: fsync lane saturated; serving the barrier inline");
            }
            Err(refused.target)
        }
    }
}

extern "C" fn entry() -> ! {
    snapshot_worker::demote_current_thread_or_exit("fsync-worker");
    // Reused across jobs on this worker; only grows if writable clean-cache
    // pages are bound.
    let mut staging = Vec::new();
    loop {
        let Some(claim) = QUEUE.claim_or_wait(|word, seen| {
            futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
        }) else {
            continue;
        };
        let status = finish_fsync_target(&claim.job.target, true, &mut staging);
        let reply = vfs_status_reply(VFS_IPC_OP_FSYNC, status);
        // SAFETY: the request used queued authority (`ReplyAuthority::Detachable`),
        // whose one-shot capability was exclusively transferred to this worker.
        // The reply is never retried; the caller may already be gone.
        match unsafe { ipc::reply_detached(claim.job.reply_cap, reply.as_ptr(), reply.len()) } {
            ipc::ReplyOutcome::Delivered | ipc::ReplyOutcome::CallerGone => {}
            ipc::ReplyOutcome::Refused(errno) => {
                ipc::debug_line(&alloc::format!("vfsd: fsync reply refused errno={}", -errno));
            }
        }
        // Dropping the claim returns the slot to the receive owner.
    }
}
