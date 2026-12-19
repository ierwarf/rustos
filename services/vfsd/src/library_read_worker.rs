//! Bounded library-read custody: interactive exact faults and background
//! discovery never consume each other's queue slots or worker threads.
use core::cell::UnsafeCell;
use core::mem::{size_of, MaybeUninit};

use rustos_svc_runtime::{ipc, syscall};
use rustos_user_abi::syscall::{
    decode_vfs_detached_warm_deadline, VfsColdLibraryReadError, VfsIpcRequest,
    VfsIpcResponse, VfsLibraryReadRoute, VFS_IPC_ABI_VERSION, VFS_IPC_OP_LIBRARY_READ,
};
use vfsd::{SnapshotWorkerAdmission, SnapshotWorkerSignal};

use super::{
    futex_park, snapshot_handoff, snapshot_worker, EACCES, EAGAIN, EINVAL, EIO,
    ETIMEDOUT, IPC_SERVICE_PAGERD,
};

const STACK_BYTES: usize = 128 * 1024;
type Read = fn(&VfsIpcRequest, &mut VfsIpcResponse) -> Result<(), i32>;

struct Job {
    reply_cap: u64,
    request: VfsIpcRequest,
}

struct Slot {
    admission: SnapshotWorkerAdmission,
    job: UnsafeCell<MaybeUninit<Job>>,
    response: UnsafeCell<MaybeUninit<VfsIpcResponse>>,
}

// SAFETY: admission exclusively owns the job during publication and the
// response from successful claim through the sole terminal reply.
unsafe impl Sync for Slot {}

impl Slot {
    const fn new() -> Self {
        Self {
            admission: SnapshotWorkerAdmission::new(),
            job: UnsafeCell::new(MaybeUninit::uninit()),
            response: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
}

#[repr(align(16))]
struct Stack([u8; STACK_BYTES]);

struct Lane<const N: usize> {
    started: snapshot_handoff::Startup,
    signal: SnapshotWorkerSignal,
    slots: [Slot; N],
    stacks: UnsafeCell<[Stack; N]>,
}

// SAFETY: only startup's winning caller initializes the fixed worker stack
// assignments; no slot ever hands its stack to another concurrent thread.
unsafe impl<const N: usize> Sync for Lane<N> {}

impl<const N: usize> Lane<N> {
    const fn new() -> Self {
        Self {
            started: snapshot_handoff::Startup::new(),
            signal: SnapshotWorkerSignal::new(),
            slots: [const { Slot::new() }; N],
            stacks: UnsafeCell::new([const { Stack([0; STACK_BYTES]) }; N]),
        }
    }

    fn ensure_started(&'static self, entry: extern "C" fn() -> !) -> Result<(), i64> {
        self.started.ensure(
            || {
                for index in 0..N {
                    // SAFETY: startup owns the unique stack of each index
                    // and never spawns a second worker on a live stack.
                    let top = unsafe {
                        core::ptr::addr_of_mut!((*self.stacks.get())[index].0)
                            .cast::<u8>()
                            .add(STACK_BYTES)
                    };
                    if let Err(errno) = snapshot_worker::spawn_thread_on_stack(top as u64, entry) {
                        if index == 0 {
                            return Err(errno);
                        }
                        // The started worker can claim every slot in this lane.
                        break;
                    }
                }
                Ok(())
            },
            i64::from(EAGAIN),
        )
    }

    fn submit(&self, reply_cap: u64, request: &VfsIpcRequest) -> Result<(), i32> {
        for slot in &self.slots {
            if snapshot_handoff::publish(&slot.admission, || {
                // SAFETY: successful reservation owns the slot's job write.
                unsafe { (*slot.job.get()).write(Job { reply_cap, request: *request }); }
            }) {
                futex_park::futex_wake(self.signal.publish(), 1);
                return Ok(());
            }
        }
        Err(EAGAIN)
    }

    fn claim(&self) -> Option<(&Slot, Job)> {
        self.slots.iter().find_map(|slot| {
            snapshot_handoff::claim(&slot.admission, || {
                // SAFETY: successful claim moves the initialized job once.
                unsafe { (*slot.job.get()).assume_init_read() }
            }).map(|job| (slot, job))
        })
    }

    fn serve(&self, read: Read) -> ! {
        loop {
            let Some((slot, job)) = self.signal.claim_or_wait(|| self.claim(), |word, seen| {
                futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
            }) else { continue };
            // SAFETY: BUSY owns the all-integer response. Zero padding and
            // the unwritten payload because this wire replies at full size.
            let response = unsafe {
                let ptr = (*slot.response.get()).as_mut_ptr();
                ptr.cast::<u8>().write_bytes(0, size_of::<VfsIpcResponse>());
                &mut *ptr
            };
            response.version = VFS_IPC_ABI_VERSION;
            response.op = VFS_IPC_OP_LIBRARY_READ;
            let result = match syscall::try_monotonic_nanos() {
                Ok(now) if now >= job.request.arg2 => Err(ETIMEDOUT),
                Err(_) => Err(EIO),
                Ok(_) if ipc::validate_service_owner(IPC_SERVICE_PAGERD, job.request.pid) < 0 => Err(EACCES),
                Ok(_) => read(&job.request, response),
            };
            response.status = result.err().unwrap_or(0);
            if response.status != 0 {
                response.payload.fill(0);
            }
            // SAFETY: the bounded request used queued authority, exclusively
            // transferred to this worker. Never retry a terminal reply.
            let _ = unsafe {
                ipc::reply_detached(
                    job.reply_cap,
                    (response as *const VfsIpcResponse).cast(),
                    size_of::<VfsIpcResponse>(),
                )
            };
            slot.admission.release();
        }
    }
}

static COLD: Lane<2> = Lane::new();
static WARM: Lane<1> = Lane::new();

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
