//! Stateless `PREAD64` reply lane: executes regular-file `storaged` reads off
//! the receive owner so unrelated opens, stats, and closes never queue behind
//! a slow 64 KiB read.
//!
//! - **Boundary:** admission (`plan_pread64_offload`) validates the handle and
//!   resolves an immutable `PreadPlan` on the receive owner; workers never touch
//!   `VfsState` or hold `VFS_STORAGE` across I/O.
//! - **Authority:** `vfs_reply_authority(VFS_IPC_OP_PREAD64)` requires the
//!   queued (`Detachable`) transport so workers may answer with `reply_detached`.
//! - **Fallback:** saturation or failed thread start returns the job to the
//!   receive owner, which executes the same unlocked plan inline.

use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

use rustos_svc_runtime::ipc;
use rustos_user_abi::syscall::{
    VfsIpcRequest, VfsIpcResponse, VFS_IPC_ABI_VERSION, VFS_IPC_OP_PREAD64,
};
use vfsd::reply_lane::ReplyLane;

use super::lane_threads::LaneThreads;
use super::state_storage::{execute_pread_plan_once, PreadPlan};
use super::{futex_park, snapshot_worker, EAGAIN};

const WORKERS: usize = 4;
const SLOTS: usize = 8;

pub(super) struct ReadJob {
    pub(super) reply_cap: u64,
    pub(super) request: VfsIpcRequest,
    pub(super) len: usize,
    pub(super) plan: PreadPlan,
}

static THREADS: LaneThreads<WORKERS> = LaneThreads::new();
static QUEUE: ReplyLane<ReadJob, VfsIpcResponse, SLOTS> = ReplyLane::new();
static SATURATED: AtomicU32 = AtomicU32::new(0);

pub(super) fn submit(job: ReadJob) -> Result<(), ReadJob> {
    if THREADS.ensure_started(entry).is_err() {
        return Err(job);
    }
    match QUEUE.submit(job) {
        Ok(word) => {
            futex_park::futex_wake(word, 1);
            Ok(())
        }
        Err(refused) => {
            // ORDERING: Relaxed telemetry only.
            if SATURATED.fetch_add(1, Ordering::Relaxed) == 0 {
                ipc::debug_line("vfsd: read lane saturated; serving PREAD64 inline");
            }
            Err(refused)
        }
    }
}

extern "C" fn entry() -> ! {
    snapshot_worker::demote_current_thread_or_exit("read-worker");
    let mut readahead_buf = Vec::new();
    loop {
        let Some(mut claim) = QUEUE.claim_or_wait(|word, seen| {
            futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
        }) else {
            continue;
        };
        let (reply_cap, request, len, plan) = (
            claim.job.reply_cap,
            claim.job.request,
            claim.job.len,
            core::mem::replace(&mut claim.job.plan, PreadPlan::Immediate(0)),
        );
        let small = request.wants_small_read_reply();
        // SAFETY: the claim exclusively owns this slot's all-integer response.
        let response = unsafe {
            let ptr = claim.scratch().as_mut_ptr();
            let zero_len = if small {
                rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES
            } else {
                size_of::<VfsIpcResponse>()
            };
            ptr.cast::<u8>().write_bytes(0, zero_len);
            &mut *ptr
        };
        response.version = VFS_IPC_ABI_VERSION;
        response.op = VFS_IPC_OP_PREAD64;
        let result = match execute_pread_plan_once(plan, &mut response.payload[..len], &mut readahead_buf) {
            Ok(Some(read)) => Ok(read),
            Ok(None) => Err(EAGAIN),
            Err(errno) => Err(errno),
        };
        match result {
            Ok(read) => {
                response.payload_len = read as u32;
                response.value = read as u64;
            }
            Err(errno) => {
                response.payload[..len].fill(0);
                response.status = errno;
            }
        }
        let reply_len = super::vfs_reply_len(&request, response);
        // SAFETY: `VFS_IPC_OP_PREAD64` uses queued (`Detachable`) authority,
        // exclusively transferred to this worker. Never retry a terminal reply.
        match unsafe {
            ipc::reply_detached(
                reply_cap,
                (response as *const VfsIpcResponse).cast(),
                reply_len,
            )
        } {
            ipc::ReplyOutcome::Delivered | ipc::ReplyOutcome::CallerGone => {}
            ipc::ReplyOutcome::Refused(errno) => {
                ipc::debug_line(&alloc::format!("vfsd: read reply refused errno={}", -errno));
            }
        }
    }
}
