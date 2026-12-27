//! Bounded library-read custody: interactive exact faults and background
//! discovery never consume each other's queue slots or worker threads.
use rustos_svc_runtime::{ipc, syscall};
use rustos_user_abi::syscall::{
    decode_vfs_detached_warm_deadline, VfsColdLibraryReadError, VfsIpcRequest,
    VfsIpcResponse, VfsLibraryReadRoute, VFS_IPC_ABI_VERSION, VFS_IPC_OP_LIBRARY_READ,
    VFS_IPC_RESPONSE_HEADER_BYTES,
};
use vfsd::reply_lane::ReplyLane;

use super::lane_threads::LaneThreads;
use super::{
    futex_park, snapshot_worker, EACCES, EAGAIN, EINVAL, EIO, ETIMEDOUT, IPC_SERVICE_PAGERD,
};

type Read = fn(&VfsIpcRequest, &mut VfsIpcResponse) -> Result<(), i32>;

struct Job {
    reply_cap: u64,
    request: VfsIpcRequest,
}

/// One lane: `N` worker threads over `N` slots, each slot lending its claimant
/// the full-size response (too large for a worker stack).
struct Lane<const N: usize> {
    threads: LaneThreads<N>,
    queue: ReplyLane<Job, VfsIpcResponse, N>,
}

impl<const N: usize> Lane<N> {
    const fn new() -> Self {
        Self { threads: LaneThreads::new(), queue: ReplyLane::new() }
    }

    fn ensure_started(&'static self, entry: extern "C" fn() -> !) -> Result<(), i64> {
        self.threads.ensure_started(entry)
    }

    fn submit(&self, reply_cap: u64, request: &VfsIpcRequest) -> Result<(), i32> {
        match self.queue.submit(Job { reply_cap, request: *request }) {
            Ok(word) => {
                futex_park::futex_wake(word, 1);
                Ok(())
            }
            Err(_) => Err(EAGAIN),
        }
    }

    fn serve(&self, read: Read) -> ! {
        loop {
            let Some(mut claim) = self.queue.claim_or_wait(|word, seen| {
                futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
            }) else { continue };
            let (reply_cap, request) = (claim.job.reply_cap, claim.job.request);
            // SAFETY: the claim owns the slot's all-integer response. Zero
            // only the header; this wire replies at exact header + payload_len
            // (zero payload on error).
            let response = unsafe {
                let ptr = claim.scratch().as_mut_ptr();
                ptr.cast::<u8>().write_bytes(0, VFS_IPC_RESPONSE_HEADER_BYTES);
                &mut *ptr
            };
            response.version = VFS_IPC_ABI_VERSION;
            response.op = VFS_IPC_OP_LIBRARY_READ;
            let result = match syscall::try_monotonic_nanos() {
                Ok(now) if now >= request.arg2 => Err(ETIMEDOUT),
                Err(_) => Err(EIO),
                Ok(_) if ipc::validate_service_owner(IPC_SERVICE_PAGERD, request.pid) < 0 => Err(EACCES),
                Ok(_) => read(&request, response),
            };
            response.status = result.err().unwrap_or(0);
            if response.status != 0 {
                response.payload_len = 0;
            }
            let reply_len = VFS_IPC_RESPONSE_HEADER_BYTES + (response.payload_len as usize).min(response.payload.len());
            // SAFETY: the bounded request used queued authority, exclusively
            // transferred to this worker. Never retry a terminal reply.
            let _ = unsafe {
                ipc::reply_detached(
                    reply_cap,
                    (response as *const VfsIpcResponse).cast(),
                    reply_len,
                )
            };
            // Dropping the claim returns the slot to the receive owner.
        }
    }
}

// One outstanding cold read per pagerd fault worker (main + three helpers).
// A smaller lane refuses concurrent faults even with idle FAT readers.
static COLD: Lane<4> = Lane::new();
// One slot per concurrent pagerd warm stream; no borrowing from COLD.
static WARM: Lane<2> = Lane::new();

pub(super) fn ensure_started() -> Result<(), i64> {
    COLD.ensure_started(cold_entry)
}

pub(super) fn enqueue(reply_cap: u64, request: &VfsIpcRequest) -> Result<(), i32> {
    let now = syscall::try_monotonic_nanos().map_err(|_| EIO)?;
    vfsd::linux_types::validate_vfs_request(request)?;
    match VfsLibraryReadRoute::from_request(request) {
        Some(VfsLibraryReadRoute::Cold(_)) => {
            vfsd::linux_types::cold_library_identity(request, now)?;
            ensure_started().map_err(|_| EAGAIN)?;
            COLD.submit(reply_cap, request)
        }
        Some(VfsLibraryReadRoute::DetachedWarm(_)) => {
            decode_vfs_detached_warm_deadline(request, now).map_err(|err| match err {
                VfsColdLibraryReadError::Invalid => EINVAL,
                VfsColdLibraryReadError::Expired => ETIMEDOUT,
            })?;
            WARM.ensure_started(warm_entry).map_err(|_| EAGAIN)?;
            WARM.submit(reply_cap, request)
        }
        _ => Err(EINVAL),
    }
}

extern "C" fn cold_entry() -> ! {
    snapshot_worker::demote_current_thread_or_exit("library-fault-worker");
    COLD.serve(super::state_files::read_cold_library)
}

extern "C" fn warm_entry() -> ! {
    snapshot_worker::demote_current_thread_or_exit("library-warm-worker");
    WARM.serve(super::state_files::read_detached_warm_library)
}
