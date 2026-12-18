//! Bounded custody of exact cold-library faults after authenticated receive.
//! The main receive loop does no file I/O for these faults. Warm reads
//! keep their established control path and never enter this worker pool.
use core::cell::UnsafeCell;
use core::mem::{size_of, MaybeUninit};

use rustos_svc_runtime::{ipc, syscall};
use rustos_user_abi::syscall::{
    VfsIpcRequest, VfsIpcResponse, VFS_IPC_ABI_VERSION, VFS_IPC_OP_LIBRARY_READ,
};
use vfsd::{SnapshotWorkerAdmission, SnapshotWorkerSignal};

use super::{
    futex_park, snapshot_handoff, snapshot_worker, EACCES, EAGAIN, EIO, ETIMEDOUT,
    IPC_SERVICE_PAGERD,
};

// The backing device itself serializes media reads; one additional worker
// allows independent cache/boot-asset work even while a read is in flight.
const WORKERS: usize = 2;
const STACK_BYTES: usize = 128 * 1024;

struct Job {
    reply_cap: u64,
    request: VfsIpcRequest,
}

struct JobSlot(UnsafeCell<MaybeUninit<Job>>);

// SAFETY: the matching admission controls all mutable access. The receive
// owner writes after reservation; the successful claimant moves once.
unsafe impl Sync for JobSlot {}

#[repr(align(16))]
struct Stack([u8; STACK_BYTES]);

static STARTED: snapshot_handoff::Startup = snapshot_handoff::Startup::new();
static SIGNAL: SnapshotWorkerSignal = SnapshotWorkerSignal::new();
static ADMISSIONS: [SnapshotWorkerAdmission; WORKERS] =
    [const { SnapshotWorkerAdmission::new() }; WORKERS];
static JOBS: [JobSlot; WORKERS] =
    [const { JobSlot(UnsafeCell::new(MaybeUninit::uninit())) }; WORKERS];
static mut STACKS: [Stack; WORKERS] = [const { Stack([0; STACK_BYTES]) }; WORKERS];
static mut RESPONSES: [MaybeUninit<VfsIpcResponse>; WORKERS] =
    [const { MaybeUninit::uninit() }; WORKERS];

pub(super) fn ensure_started() -> Result<(), i64> {
    STARTED.ensure(
        || {
            for index in 0..WORKERS {
                // SAFETY: startup owns each exclusive stack and creates no
                // more than one worker per index; a no-worker failure retries.
                let top = unsafe {
                    core::ptr::addr_of_mut!(STACKS[index].0)
                        .cast::<u8>()
                        .add(STACK_BYTES)
                };
                if let Err(errno) = snapshot_worker::spawn_thread_on_stack(top as u64, entry) {
                    if index == 0 {
                        return Err(errno);
                    }
                    // Both slots are available to either worker.
                    break;
                }
            }
            Ok(())
        },
        i64::from(EAGAIN),
    )
}

/// On success exactly one worker owns this cap; otherwise ingress still owns
/// it and returns the admission error, with no work having been published.
pub(super) fn enqueue(reply_cap: u64, request: &VfsIpcRequest) -> Result<(), i32> {
    let now = syscall::try_monotonic_nanos().map_err(|_| EIO)?;
    vfsd::linux_types::validate_vfs_request(request)?;
    vfsd::linux_types::cold_library_identity(request, now)?;
    ensure_started().map_err(|_| EAGAIN)?;
    for (admission, slot) in ADMISSIONS.iter().zip(&JOBS) {
        if snapshot_handoff::publish(admission, || {
            // SAFETY: publication reserved the matching vacant slot.
            unsafe {
                (*slot.0.get()).write(Job {
                    reply_cap,
                    request: *request,
                });
            }
        }) {
            futex_park::futex_wake(SIGNAL.publish(), 1);
            return Ok(());
        }
    }
    Err(EAGAIN)
}

fn claim() -> Option<(usize, Job)> {
    ADMISSIONS
        .iter()
        .zip(&JOBS)
        .enumerate()
        .find_map(|(index, (admission, slot))| {
            snapshot_handoff::claim(admission, || {
                // SAFETY: the successful claimant has exclusive initialized custody.
                unsafe { (*slot.0.get()).assume_init_read() }
            })
            .map(|job| (index, job))
        })
}

extern "C" fn entry() -> ! {
    snapshot_worker::demote_current_thread_or_exit("library-fault-worker");
    loop {
        let Some((index, job)) = SIGNAL.claim_or_wait(claim, |word, seen| {
            futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
        }) else {
            continue;
        };
        // SAFETY: the BUSY slot is exclusive to this claimant until after its
        // only reply attempt. The response wire is all integers, and zeroing
        // its entire image canonicalizes padding and the unwritten suffix.
        let response = unsafe {
            let ptr = core::ptr::addr_of_mut!(RESPONSES[index]).cast::<VfsIpcResponse>();
            ptr.cast::<u8>().write_bytes(0, size_of::<VfsIpcResponse>());
            &mut *ptr
        };
        response.version = VFS_IPC_ABI_VERSION;
        response.op = VFS_IPC_OP_LIBRARY_READ;
        let result = match syscall::try_monotonic_nanos() {
            Ok(now) if now >= job.request.arg2 => Err(ETIMEDOUT),
            Err(_) => Err(EIO),
            Ok(_) if ipc::validate_service_owner(IPC_SERVICE_PAGERD, job.request.pid) < 0 => {
                Err(EACCES)
            }
            Ok(_) => super::read_cold_library(&job.request, response),
        };
        response.status = result.err().unwrap_or(0);
        if response.status != 0 {
            // A failed read may have filled part of the response. The legacy
            // full-size reply must not send data on error.
            response.payload.fill(0);
        }
        // SAFETY: compat guaranteed queued authority at publication and only
        // this worker owns this one-shot cap. Caller death/timeout consumes the
        // obligation too: never try the cap again.
        let _ = unsafe {
            ipc::reply_detached(
                job.reply_cap,
                (response as *const VfsIpcResponse).cast(),
                size_of::<VfsIpcResponse>(),
            )
        };
        ADMISSIONS[index].release();
    }
}
