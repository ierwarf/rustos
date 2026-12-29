//! Stateless `PREAD64` reply lane: executes regular-file `storaged` reads off
//! the receive owner so unrelated opens, stats, and closes never queue behind
//! a slow 64 KiB read.
//!
//! - **Boundary:** admission (`plan_pread64_offload`) validates the handle and
//!   resolves an immutable `PreadPlan` on the receive owner; workers never touch
//!   `VfsState` or hold `VFS_STORAGE` across I/O.
//! - **Runtime:** worker pool, saturation fallback, and detached reply handling
//!   live in [`DetachedLane`]; [`execute_job_into`] is shared with the inline
//!   fallback in `main.rs`.

use alloc::vec::Vec;
use core::mem::size_of;

use rustos_user_abi::syscall::{
    VfsIpcRequest, VfsIpcResponse, VFS_IPC_ABI_VERSION, VFS_IPC_OP_PREAD64,
};

use super::detached_lane::DetachedLane;
use super::state_storage::{execute_pread_plan_once, PreadPlan};
use super::EAGAIN;

const WORKERS: usize = 4;
const SLOTS: usize = 32;

pub(super) struct ReadJob {
    pub(super) reply_cap: u64,
    pub(super) request: VfsIpcRequest,
    pub(super) len: usize,
    pub(super) plan: PreadPlan,
}

static LANE: DetachedLane<ReadJob, VfsIpcResponse, WORKERS, SLOTS> = DetachedLane::new(
    "vfsd: read lane saturated; serving PREAD64 inline",
    "vfsd: read reply refused",
);

pub(super) fn submit(job: ReadJob) -> Result<(), ReadJob> {
    LANE.submit(entry, job)
}

/// Executes one admitted `PreadPlan` into an already-zeroed/header-initialized
/// `response` and returns the encoded wire reply length. Shared by the worker
/// pool and the receive owner's inline fallback.
pub(super) fn execute_job_into(
    plan: PreadPlan,
    len: usize,
    request: &VfsIpcRequest,
    response: &mut VfsIpcResponse,
    readahead_buf: &mut Vec<u8>,
) -> usize {
    match execute_pread_plan_once(plan, &mut response.payload[..len], readahead_buf) {
        Ok(Some(read)) => {
            response.payload_len = read as u32;
            response.value = read as u64;
        }
        Ok(None) => {
            response.payload[..len].fill(0);
            response.status = EAGAIN;
        }
        Err(errno) => {
            response.payload[..len].fill(0);
            response.status = errno;
        }
    }
    super::vfs_reply_len(request, response)
}

extern "C" fn entry() -> ! {
    LANE.run_worker("read-worker", Vec::new(), |claim, readahead_buf, reply| {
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
        let reply_len = execute_job_into(plan, len, &request, response, readahead_buf);
        // SAFETY: `response` is initialized for `reply_len` bytes inside this
        // claim's exclusive scratch buffer and lives for the whole `reply` call.
        let wire = unsafe {
            core::slice::from_raw_parts((response as *const VfsIpcResponse).cast::<u8>(), reply_len)
        };
        reply(reply_cap, wire);
    })
}
