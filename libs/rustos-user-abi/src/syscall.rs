mod activation_batch;
mod affinity;
mod bootstrap_spawn;
mod loader_job_realm;
mod job_policy;
mod vfs_description;
mod task_capacity;
mod ipc_reply_recv;
mod ipc_handle_receive;
mod ipc_registers;
mod ipc_fast_buffer;
mod netd_compact;
mod pager_fault;
mod frame_source;
mod file_lock;
mod library_object;
mod scheduling_context;
pub mod smp_qualification;
pub mod proc_exit_watch;
pub mod platform;
pub mod winsrv;
mod vfs_executable_snapshot;
mod vfs_library_read;
mod vfs_shared_backing;
pub use activation_batch::*;
pub use affinity::*;
pub use bootstrap_spawn::*;
pub use loader_job_realm::*;
pub use job_policy::*;
pub use vfs_description::*;
pub use task_capacity::*;
pub use ipc_reply_recv::*;
pub use ipc_handle_receive::*;
pub use ipc_registers::*;
pub use ipc_fast_buffer::*;
pub use netd_compact::*;
pub use pager_fault::*;
pub use frame_source::*;
pub use file_lock::*;
pub use library_object::*;
pub use scheduling_context::*;
pub use smp_qualification::*;
pub use proc_exit_watch::*;
pub use platform::*;
pub use winsrv::*;
pub use vfs_executable_snapshot::*;
pub use vfs_library_read::*;
pub use vfs_shared_backing::*;
pub const SYS_RUSTOS_DEBUG_PRINT: u64 = 0x5255_0001;
/// Rootd-only pre-loader launch using `RustosBootstrapSpawnArgs` ABI v1.
pub const SYS_RUSTOS_SPAWN_EXEC: u64 = 0x5255_0002;
pub const SYS_RUSTOS_IPC_ENDPOINT_CREATE: u64 = 0x5255_0003;
pub const SYS_RUSTOS_IPC_CALL: u64 = 0x5255_0004;
pub const SYS_RUSTOS_IPC_RECV: u64 = 0x5255_0005;
pub const SYS_RUSTOS_IPC_REPLY: u64 = 0x5255_0006;
pub const SYS_RUSTOS_IPC_REGISTER_LINUX_SYSCALL_ENDPOINT: u64 = 0x5255_0007;
pub const SYS_RUSTOS_STATX_METADATA: u64 = 0x5255_0008;
pub const SYS_RUSTOS_STAT_METADATA: u64 = 0x5255_0009;
pub const SYS_RUSTOS_READLINK_METADATA: u64 = 0x5255_000a;
pub const SYS_RUSTOS_ACCESS_METADATA: u64 = 0x5255_000b;
pub const SYS_RUSTOS_GETCWD_METADATA: u64 = 0x5255_000c;
pub const SYS_RUSTOS_CHDIR_METADATA: u64 = 0x5255_000d;
pub const SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT: u64 = 0x5255_000e;
pub const SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT: u64 = 0x5255_000f;
pub const SYS_RUSTOS_IPC_CALL_WITH_HANDLES: u64 = 0x5255_0010;
pub const SYS_RUSTOS_IPC_RECV_WITH_HANDLES: u64 = 0x5255_0011;
pub const SYS_RUSTOS_IPC_REPLY_WITH_HANDLES: u64 = 0x5255_0012;
pub const SYS_RUSTOS_FD_CLOSE_BROKER: u64 = 0x5255_0013;
pub const SYS_RUSTOS_FD_DUP_BROKER: u64 = 0x5255_0014;
pub const SYS_RUSTOS_FD_GETDENTS64_BROKER: u64 = 0x5255_0015;
pub const SYS_RUSTOS_FD_FCNTL_BROKER: u64 = 0x5255_0016;
pub const SYS_RUSTOS_VFS_MOUNT_BROKER: u64 = 0x5255_0017;
pub const SYS_RUSTOS_VFS_UMOUNT_BROKER: u64 = 0x5255_0018;
pub const SYS_RUSTOS_PROC_PREPARE_BROKER: u64 = 0x5255_0019;
pub const SYS_RUSTOS_PROC_MAP_FILE_BROKER: u64 = 0x5255_001a;
pub const SYS_RUSTOS_PROC_MAP_ZEROED_BROKER: u64 = 0x5255_001b;
pub const SYS_RUSTOS_PROC_COMMIT_BROKER: u64 = 0x5255_001c;
pub const SYS_RUSTOS_PROC_ABORT_BROKER: u64 = 0x5255_001d;
pub const SYS_RUSTOS_MM_BROKER: u64 = 0x5255_001e;
pub const SYS_RUSTOS_DEVICE_IOCTL_BROKER: u64 = 0x5255_001f;
// 0x5255_0020..=0x5255_0022 are permanently retired. RustOS has no
// loadable-kernel-module or userspace hardware-driver ABI; do not reuse them.
pub const SYS_RUSTOS_NET_BROKER: u64 = 0x5255_0023;
pub const SYS_RUSTOS_BLOCK_BROKER: u64 = 0x5255_0024;
pub const SYS_RUSTOS_INPUT_STATS_BROKER: u64 = 0x5255_0026;
pub const SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER: u64 = 0x5255_0027;
pub const SYS_RUSTOS_PROC_MAP_DATA_BROKER: u64 = 0x5255_0028;
pub const SYS_RUSTOS_PROC_SET_WINDOWS_RUNTIME_BROKER: u64 = 0x5255_0029;
pub const SYS_RUSTOS_PROC_AUTHORIZE_EXEC_BROKER: u64 = 0x5255_002a;
pub const SYS_RUSTOS_PROC_EXEC_TARGET_BROKER: u64 = 0x5255_002b;
pub const SYS_RUSTOS_PROC_FORK_BROKER: u64 = 0x5255_002c;
pub const SYS_RUSTOS_PROC_SIGNAL_QUEUE_BROKER: u64 = 0x5255_002d;
// 0x5255_002e was SYS_RUSTOS_PROC_SET_IMAGE_BLOB_BROKER (image-blob upload),
// retired 2026-05-20 — loaderd now only ships parsed runtime metadata.
pub const SYS_RUSTOS_PROC_CANCEL_EXEC_BROKER: u64 = 0x5255_002f;
pub const SYS_RUSTOS_PROC_MAP_FILE_BATCH_BROKER: u64 = 0x5255_0030;
pub const SYS_RUSTOS_PROC_SET_LINUX_RUNTIME_BROKER: u64 = 0x5255_0031;
pub const SYS_RUSTOS_DEVICE_OPEN_BROKER: u64 = 0x5255_0032;
pub const SYS_RUSTOS_INPUT_INGEST_BROKER: u64 = 0x5255_0033;
pub const SYS_RUSTOS_IPC_TRY_RECV: u64 = 0x5255_0035;
pub const SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER: u64 = 0x5255_0036;
// 0x5255_0037 is permanently retired with the removed kernel-module symbol
// event ABI; do not reuse it.
pub const SYS_RUSTOS_IPC_RECV_WITH_SENDER: u64 = 0x5255_0038;
pub const SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT: u64 = 0x5255_0039;
pub const SYS_RUSTOS_PROC_ACTIVATE_BROKER: u64 = 0x5255_003a;
// 0x5255_003b is permanently retired with the removed rootd timer-wait broker
// (rootd's supervisor waits only in its bounded endpoint receive); do not reuse it.
/// Rootd-only final process teardown.  Admission and target selection remain
/// rootd lease policy; ring0 atomically performs the process-resource cleanup.
pub const SYS_RUSTOS_ROOTD_TERMINATE_BROKER: u64 = 0x5255_003c;
/// Root-supervisor memory-pressure census. Appended after the IPC register
/// calls; 0x5255_0056 was the first unused number when it was added.
pub const SYS_RUSTOS_ROOTD_MEMORY_BROKER: u64 = 0x5255_0056;
/// Job tree: create, inspect and kill groups of processes. Appended after the
/// memory broker; 0x5255_0057 was the next unused number.
pub const SYS_RUSTOS_JOB: u64 = 0x5255_0057;
/// Versioned qualitative job ceilings; does not change the Job v4 limit wire.
pub const SYS_RUSTOS_JOB_POLICY: u64 = 0x5255_005a;
/// Slow kernel accounting of client-funded service sessions.
pub const SYS_RUSTOS_JOB_SESSION: u64 = 0x5255_005b;
/// Memory QoS is a Job slow control syscall, not a fault-path policy lookup.
pub const SYS_RUSTOS_JOB_MEMORY_QOS: u64 = 0x5255_005c;
/// Job-local exact ProcessObject Box allocation budget (slow control only).
pub const SYS_RUSTOS_JOB_KMEM: u64 = 0x5255_005e;
/// Rootd-only slow kernel-resident checkpoint write-ahead journal.
pub const SYS_RUSTOS_CHECKPOINT_JOURNAL: u64 = 0x5255_005d;
/// Rootd-only installation of the typed service-routing policy and of the
/// pid -> service principal bindings the kernel enforces on its own. The
/// kernel never asks rootd about a lookup or a registration; rootd decides
/// once, ahead of time, and the kernel only consults the installed table.
pub const SYS_RUSTOS_SERVICE_POLICY: u64 = 0x5255_005f;
/// Create a process-owned endpoint with immutable request-byte capacity in
/// rdi (1..=IPC_MAX_INLINE_BYTES) and handle capacity in rsi
/// (0..=IPC_MAX_TRANSFER_HANDLES). Owners declare their receive shape before
/// publication, so incompatible requests cannot block a service queue.
pub const SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS: u64 = 0x5255_0060;
/// Device-policy-only app-buffer custody and DVM export control.
pub const SYS_RUSTOS_APP_BUFFER_BROKER: u64 = 0x5255_0061;
pub const APP_BUFFER_BROKER_BEGIN: u32 = 1;
pub const APP_BUFFER_BROKER_TAKE: u32 = 2;
pub const APP_BUFFER_BROKER_CANCEL: u32 = 3;
pub const APP_BUFFER_BROKER_REAP: u32 = 4;
/// Non-consuming bounded wait for an exact BEGIN sequence or its retirement.
pub const APP_BUFFER_BROKER_WAIT: u32 = 5;
/// Non-consuming bounded wait (`timeout_ms` 1..=2500, `sequence` 0) for the
/// provider response of the retirement REAP/CANCEL left in custody.
pub const APP_BUFFER_BROKER_WAIT_RETIRE: u32 = 6;
/// Returns the kernel teardown epoch (non-negative); takes no other field.
pub const APP_BUFFER_BROKER_TEARDOWN_EPOCH: u32 = 7;
/// Parks until the teardown epoch differs from `sequence` (an epoch value from
/// `TEARDOWN_EPOCH`). `timeout_ms` 0 is unbounded, otherwise 1..=2500 and a
/// timeout reports `ETIMEDOUT`. One waiter at a time (`EBUSY` otherwise).
pub const APP_BUFFER_BROKER_WAIT_TEARDOWN: u32 = 8;
/// `st_rdev` of a genuine app DMA-BUF handle (major 0x5250, minor 0x44).
pub const APP_BUFFER_STAT_RDEV: u64 = (0x5250 << 8) | 0x44;
/// `st_rdev` of a genuine DVM virtio-gpu PRIME DMA-BUF handle (major 0x5250, minor 0x45).
pub const VIRTGPU_PRIME_STAT_RDEV: u64 = (0x5250 << 8) | 0x45;
pub const APP_BUFFER_IPC_VERSION: u32 = 1;
pub const APP_BUFFER_IPC_ALLOCATE: u32 = 1;

/// Broker never accepts an offset or an allocation identity from userspace.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RustosAppBufferBrokerArgs {
    pub op: u32,
    pub timeout_ms: u32,
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

/// Kernel-stamped client allocation request to devmgrd. `pid`/`tid` are
/// written by the kernel from the calling thread, never from user memory, and
/// devmgrd must still match them with the IPC sender before acting.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DevmgrdAppBufferRequest {
    pub version: u32,
    pub op: u32,
    pub pid: u64,
    pub tid: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub reserved: [u64; 2],
}

/// Reply carries exactly one transferred `DeviceBuffer` handle on success and
/// none on failure. `status` is a positive Linux errno or zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DevmgrdAppBufferResponse {
    pub version: u32,
    pub status: i32,
}

pub const DEVMGRD_RENDER_POLICY_ABI_VERSION: u32 = 1;
pub const DEVMGRD_RENDER_OP_OPEN_ADMIT: u32 = 1;
pub const DEVMGRD_RENDER_OP_CLOSE_RELEASE: u32 = 2;

/// Ring3 policy request sent to `devmgrd` for `/dev/dri/renderD128` open
/// admission and context release / fault strike accounting.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DevmgrdRenderPolicyRequest {
    pub version: u32,
    pub op: u32,
    pub pid: u64,
    pub tid: u64,
    pub owner_generation: u64,
    pub open_flags: u64,
    pub lease_token: u64,
    pub context_id: u32,
    pub had_fault: u32,
    pub reserved0: u64,
}

/// Ring3 policy grant / release reply from `devmgrd`. `status` is 0 on
/// success or a positive Linux errno on refusal.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DevmgrdRenderPolicyResponse {
    pub version: u32,
    pub status: i32,
    pub rights: u64,
    pub lease_token: u64,
    pub max_buffer_objects: u32,
    pub max_inflight: u32,
    pub max_submits_per_sec: u32,
    pub reserved0: u32,
    pub max_gpu_bytes: u64,
    pub max_visible_bytes: u64,
}

/// Linux-ABI client syscall: allocate one app DMA-BUF. The fd is the return
/// value; no address, offset or allocation identity crosses this interface.
pub const SYS_RUSTOS_APP_BUFFER_ALLOC: u64 = 0x5255_0062;
/// Largest single allocation devmgrd policy admits.
pub const APP_BUFFER_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Most app DMA-BUF aperture bytes one process may hold across its descriptor
/// table (distinct allocations); the kernel refuses the allocation beyond it.
pub const APP_BUFFER_CLIENT_QUOTA_BYTES: u64 = 128 * 1024 * 1024;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RustosAppBufferAllocArgs {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub reserved: [u64; 2],
}

/// Capability-gated, event-driven wait for the DVM input transport. Only
/// inputd may use this to wait for an MSI-X-published ingress batch; input
/// policy and translation remain in the service.
pub const SYS_RUSTOS_INPUT_WAIT_BROKER: u64 = 0x5255_003e;
/// Capability-gated publication of a service-owned readiness generation.
/// Ring0 uses the record only to wake already-armed generic wait-set tokens;
/// the provider remains the authority for the subsequent readiness recheck.
pub const SYS_RUSTOS_WAITSET_SIGNAL_BROKER: u64 = 0x5255_003f;
/// Capability-gated access to the boot-entropy substrate. Policy services use
/// this only to obtain opaque random bytes; Linux flag and length policy stays
/// in syscalld and object admission stays in the owning service.
pub const SYS_RUSTOS_ENTROPY_BROKER: u64 = 0x5255_0040;
/// Vfsd-only access to exact immutable entries in the signed early-system
/// image. This is file bootstrap, never a physical-block or namespace ABI.
pub const SYS_RUSTOS_EARLY_SYSTEM_BROKER: u64 = 0x5255_0041;
/// Verifies that one kernel-stamped sender PID is the current live owner of a
/// named service endpoint. Policy services use this only for explicit
/// service-to-service delegation; direct callers must still bind claimed
/// subject PID/TID fields to `IPC_RECV_WITH_SENDER`.
pub const SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER: u64 = 0x5255_0042;
/// Rootd-only proof that one suspended target was minted for the exact
/// kernel-stamped loader requester and still carries that unconsumed
/// activation authority.
pub const SYS_RUSTOS_PROC_VALIDATE_DEFERRED_SPAWN_BROKER: u64 = 0x5255_0043;
/// Raw byte-only IPC call with an explicit finite caller deadline in
/// milliseconds. The kernel clamps it to the global service ceiling and
/// cancels the exact reply identity on timeout.
pub const SYS_RUSTOS_IPC_CALL_BOUNDED: u64 = 0x5255_0044;
/// Handle-transferring IPC call with an explicit finite caller deadline in
/// milliseconds. The argument block is `IpcCallWithHandlesArgs`; the second
/// syscall argument is the timeout. Timeout cancellation revokes the exact
/// reply and every in-flight transfer descriptor just like the byte-only
/// bounded call.
pub const SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED: u64 = 0x5255_0045;
/// Blocking receive with an explicit finite deadline in milliseconds: the next
/// request on the endpoint, or `EAGAIN` once the deadline passes with nothing
/// queued. The argument block is `IpcRecvWithSenderArgs`; the second syscall
/// argument is the timeout.
///
/// # Why a supervisor needs this and `IPC_RECV` will not do
/// A service with exactly one event source blocks in `SYS_RUSTOS_IPC_RECV` and
/// is woken by its sender. A supervisor has several - endpoint traffic, child
/// exits, a listening socket, retry deadlines - and blocking forever on any one
/// of them abandons the rest. Without a deadline the only remaining option is
/// to poll all of them on a timer, which is what every supervisor in this tree
/// used to do, and what put a flat 10 ms in front of each keystroke.
///
/// This is the same shape commercial microkernels settled on: one wait object
/// plus a deadline. Zircon spells it `zx_port_wait(port, deadline, packet)`,
/// QNX spells it `MsgReceive` under `TimerTimeout`. The endpoint is already a
/// multi-sender object here, so the deadline was the only missing half.
pub const SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED: u64 = 0x5255_004a;
/// NetPolicy-only bounded receive on the exact published netd endpoint, with
/// DVM progress as an additional wake source. The high bit of the timeout
/// (`NET_RECV_WAIT_TX_SPACE`) selects TX space instead of RX. A queued IPC
/// request still wins; its byte count carries `NET_RECV_EVENT_PENDING` if the
/// network source is also ready. Without a request, progress returns EAGAIN.
pub const SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED: u64 = 0x5255_006f;
pub const NET_RECV_WAIT_TX_SPACE: u64 = 1 << 63;
/// Only IPC and stream work; no hardware ring wait on a polling attachment.
pub const NET_RECV_WAIT_STREAM_TX_ONLY: u64 = 1 << 62;
pub const NET_RECV_EVENT_PENDING: u64 = 1 << 32;
/// Posts one coalescing wake to an endpoint the caller's process owns: `rdi` is
/// the endpoint handle, the result is `0` or `-errno`, and no argument block is
/// read.
///
/// # Why a supervisor needs this next to the bounded receive
/// A supervisor's idle wait is `SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED`, which
/// can only be ended by a request or by its deadline. Every other event source
/// it owns - a worker thread finishing, a socket becoming ready - had no way to
/// end it, so the deadline was shortened to a polling interval. This is the
/// missing half: the producer completes its work, queues the result, then posts
/// the notification; the supervisor's receive returns `EAGAIN` immediately, the
/// same answer an expired deadline gives, and it visits its sources.
///
/// The notification is a single latched bit, never data: repeats coalesce, a
/// queued request is always delivered first, only a *bounded* receive consumes
/// it (plain `RECV` ignores it), and it grants no authority. Notifying an
/// endpoint the caller's process does not own is `EPERM`. Producer threads
/// therefore never call the endpoint: there is no reply to wait for and no
/// synchronous self-call.
pub const SYS_RUSTOS_IPC_ENDPOINT_NOTIFY: u64 = 0x5255_0069;
/// Lets the process that owns service `rsi` notify the caller's endpoint `rdi`
/// with [`SYS_RUSTOS_IPC_ENDPOINT_NOTIFY`]. Owner-only (`EPERM` otherwise),
/// idempotent, `EINVAL` for a dead handle or a service id of 16 or more. The
/// grant names the service rather than a pid, so a restarted provider keeps it
/// and a process that stops owning the service loses it with no revoke call.
/// It lets a provider end a client's bounded receive early and nothing else:
/// no data, no reply, no authority to call or to read. Kernel publication and
/// withdrawal of an allowed service also latch the endpoint; neither is a
/// verdict and consumers must revalidate the service before using its data.
/// For LOADERD, actual task/process reclamation and policy Job changes are
/// additional hints to retry admission; the kernel does not promise a grant.
pub const SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW: u64 = 0x5255_006a;
/// Wait for a display control notification newer than arg0, bounded by arg1
/// milliseconds. Returns an opaque notification epoch, not fence completion.
pub const SYS_RUSTOS_DISPLAY_GPU_WAIT: u64 = 0x5255_006e;
/// Compositor-only notification rail shared by display IRQs and software
/// UI-work producers. WAIT (rdi=0) observes a previously returned nonzero
/// hint epoch in rsi (0 samples the initial epoch), and rdx is a precise
/// relative timeout in 0..=1s. KICK (rdi=1) requires both remaining arguments
/// to be zero, and publishes one hint under the live uiserver lease. A wake
/// never supplies a fence completion or grants device access.
pub const SYS_RUSTOS_DISPLAY_UI_NOTIFY: u64 = 0x5255_007a;
pub const DISPLAY_UI_NOTIFY_WAIT: u64 = 0;
pub const DISPLAY_UI_NOTIFY_KICK: u64 = 1;
pub const DISPLAY_UI_WAIT_MAX_NANOS: u64 = 1_000_000_000;
/// Flushes the `ipc-call-phase-*`/`usermem-phase-*` diagnostics immediately
/// instead of waiting for their ordinary once-per-second housekeeping drain.
/// Diagnostics only: nothing reads these counters to make a decision, and
/// this syscall grants no authority. `ipcbench --isolate-probe` is the sole
/// caller, bracketing one probe's measurement window with it.
pub const SYS_RUSTOS_PHASE_PROFILE_DRAIN: u64 = 0x5255_004b;
/// Rootd-only publication of one exact, one-shot scheduling-context grant.
pub const SYS_RUSTOS_SCHEDULING_CONTEXT_GRANT_BROKER: u64 = 0x5255_004d;
/// Emits one kernel-timestamped, fixed-name product acceptance milestone.
///
/// This is observability only: it grants no authority and accepts only the
/// closed identifiers below. The kernel stamps the live process/thread
/// identity and monotonic timestamp into the structured debug record.
pub const SYS_RUSTOS_PRODUCT_MILESTONE: u64 = 0x5255_0046;
/// VfsPolicy-only bounded pull of kernel-attested raw `/proc/<pid>` facts.
pub const SYS_RUSTOS_PROC_FACTS_BROKER: u64 = 0x5255_0066;
/// InputPolicy-only copyout of a staged prefix through an exact live READ permit.
pub const SYS_RUSTOS_INPUT_READ_COMMIT_BROKER: u64 = 0x5255_0068;
/// VfsPolicy-only custody of the Ring 0 clean file-page cache data plane.
///
/// Ring 3 `vfsd` owns namespace resolution, permissions, FAT extent maps,
/// writes, and invalidation policy. Ring 0 stores only clean DVM-proof-bound
/// 4 KiB frames and copies exact hits to callers without a `vfsd` IPC hop.
pub const SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER: u64 = 0x5255_0070;

/// Windows-personality access to ordinary Unix stream sockets and memfd I/O.
/// RDI selects a WIN32_UI_* operation; RSI, RDX, R10 are its arguments.
/// Returns a descriptor, byte count, zero, or a negative errno. Wayland itself
/// is entirely userspace and this call grants no compositor/device authority.
pub const SYS_RUSTOS_WIN32_UI_TRANSPORT: u64 = 0x5255_0071;
pub const WIN32_UI_SOCKET: u64 = 0;
pub const WIN32_UI_CONNECT: u64 = 1;
pub const WIN32_UI_SENDMSG: u64 = 2;
pub const WIN32_UI_RECVMSG: u64 = 3;
pub const WIN32_UI_MEMFD_CREATE: u64 = 4;
pub const WIN32_UI_MEMFD_WRITE: u64 = 5;
pub const WIN32_UI_CLOSE: u64 = 6;
/// Receive `(fd, msghdr, absolute monotonic deadline in ns)`. Pending input
/// wins over expiry; a receive that would still block at expiry returns EAGAIN.
/// RUSTOS PE QueryPerformanceCounter uses the same monotonic time base.
pub const WIN32_UI_RECVMSG_UNTIL: u64 = 7;
/// Create a `CLOEXEC` pipe pair `[i32; 2]` at `pipefd_ptr`.
pub const WIN32_UI_PIPE: u64 = 9;
pub const VFS_CLEAN_CACHE_ABI_VERSION: u32 = 1;
pub const VFS_CLEAN_CACHE_OP_SUPPLY: u32 = 1;
pub const VFS_CLEAN_CACHE_OP_BIND: u32 = 2;
pub const VFS_CLEAN_CACHE_OP_RETIRE: u32 = 3;
pub const VFS_CLEAN_CACHE_OP_SET_FLAGS: u32 = 4;
pub const VFS_CLEAN_CACHE_OP_PREWARM: u32 = 5;
pub const VFS_CLEAN_CACHE_OP_DRAIN_DIRTY: u32 = 6;
pub const VFS_CLEAN_CACHE_OP_ACK_DIRTY: u32 = 7;
pub const VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE: u64 = 1 << 0;
pub const VFS_CLEAN_CACHE_FLAG_WRITABLE: u64 = 1 << 1;
pub const VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES: usize = 512 * 1024;
pub const VFS_CLEAN_CACHE_MAX_DRAIN_PAGES: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosVfsCleanCacheArgs {
    pub abi_version: u32,
    pub op: u32,
    pub volume: u64,
    pub object: u64,
    pub generation: u64,
    pub dvm_generation: u64,
    pub proof_serial: u64,
    pub file_len: u64,
    pub offset: u64,
    pub data_ptr: u64,
    pub data_len: u64,
    pub remote_id: u64,
    pub flags: u64,
}
const _: () = assert!(core::mem::size_of::<RustosVfsCleanCacheArgs>() == 96);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosVfsCleanDirtyEntry {
    pub volume: u64,
    pub object: u64,
    pub page_index: u64,
    pub write_seq: u64,
    pub valid_bytes: u32,
    pub flags: u32,
}
const _: () = assert!(core::mem::size_of::<RustosVfsCleanDirtyEntry>() == 40);
pub const PROC_FACTS_BROKER_ABI_VERSION: u16 = 1;
pub const PROC_FACTS_OP_PROCESS: u16 = 1;
pub const PROC_FACTS_OP_THREAD: u16 = 2;
/// Hardware CPUs the kernel admitted (not the caller's affinity mask): an
/// 8-byte little-endian bitmask. `pid` and `tid` must be zero.
pub const PROC_FACTS_OP_ONLINE_CPUS: u16 = 3;
/// PCI identity of the DVM's virtio-gpu render device, as the 16 bytes of
/// `DvmGpuRpcIdentity::encode` (vendor, device, subsystem vendor/device,
/// domain as little-endian u16, then bus, dev, func, revision, two zero
/// bytes). Fails with `ENODEV` until the render worker is ready. `pid` and
/// `tid` must be zero.
pub const PROC_FACTS_OP_RENDER_IDENTITY: u16 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcFactsBrokerArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub out_ptr: u64,
    pub out_capacity: u32,
    pub reserved0: u32,
    pub out_len_ptr: u64,
}
const _: () = assert!(core::mem::size_of::<ProcFactsBrokerArgs>() == 48);
pub const PRODUCT_MILESTONE_ROOT_CORE_READY: u64 = 1;
pub const PRODUCT_MILESTONE_DISPLAY_READY: u64 = 2;
pub const PRODUCT_MILESTONE_STORAGE_READY: u64 = 3;
pub const PRODUCT_MILESTONE_EXECUTABLE_SNAPSHOT_SEALED: u64 = 4;
/// WayClick's first frame callback. The caller supplies zero for both arguments.
pub const PRODUCT_MILESTONE_FIRST_FRAME: u64 = 5;
/// Evidence `arg1` emitted by the kernel only after binding to the live WayClick
/// main thread's executable. This value is not accepted as an input argument.
pub const PRODUCT_FIRST_FRAME_WAYCLICK_SOURCE: u64 = 1;
/// A sealed executable read from the immutable signed bootstrap image. This
/// never proves that the live DVM storage provider supplied the executable.
pub const PRODUCT_MILESTONE_BOOTSTRAP_EXECUTABLE_SNAPSHOT_SEALED: u64 = 11;

/// Retained source-contract predicate for the versioned SMP qualification
/// wire. The public validator lives in `smp_qualification`; this narrow shim
/// keeps the registered mutation anchors co-located with the syscall ABI root.
pub(super) const fn smp_qualification_bind_shape_contract(
    args: &RustosSmpQualificationBindArgs,
) -> bool {
    args.abi_version == SMP_QUALIFICATION_BIND_ABI_VERSION
        && args.flags == 0
        && args.reserved0 == 0
        && args.target_pid != 0
        && matches!(args.workers, 1 | 2 | 4 | 8)
        && args.reserved1 == 0
        && args.work_units != 0
        && args.work_units <= SMP_QUALIFICATION_MAX_WORK_UNITS
        && args.deadline_ms != 0
        && args.deadline_ms <= SMP_QUALIFICATION_MAX_DEADLINE_MS
        && args.reserved2 == 0
}

/// Retained source-contract predicate for the kernel-stamped worker record.
/// The public validator and its Kani proofs live in `smp_qualification`.
pub(super) const fn smp_qualification_worker_shape_contract(
    packed_worker: u64,
    work_units: u64,
    current_cpu: u32,
) -> bool {
    let (observed_cpu, worker_id) = unpack_smp_qualification_worker(packed_worker);
    observed_cpu == current_cpu
        && worker_id < SMP_QUALIFICATION_MAX_WORKERS
        && work_units != 0
        && work_units <= SMP_QUALIFICATION_MAX_WORK_UNITS
}

/// Kani reuses this exact source-contract bound so the registered duplicate
/// mutation anchor remains explicit rather than being retargeted by a split.
#[cfg(kani)]
pub(super) const fn smp_qualification_worker_bound_kani_contract(worker_id: u32) -> bool {
    worker_id < SMP_QUALIFICATION_MAX_WORKERS
}
/// Irreversibly removes the caller's base System scheduling admission.
///
/// This is deliberately a self-demotion only: it never accepts a requested
/// priority or permits a User task to enter the System class.  A live,
/// reply-scoped IPC priority donation remains effective until its exact reply
/// capability is released.
pub const SYS_RUSTOS_SCHED_DEMOTE_SELF: u64 = 0x5255_003d;
/// Moves a thread belonging to `IPC_SERVICE_NETD` into its manifest-authorized
/// maintenance domain (`NETD_MAINT_DOMAIN`, criticality 1), isolating close
/// reaping, refunds, and health checks from interactive RPC/shard budget.
pub const SYS_RUSTOS_SCHED_ENTER_MAINT_DOMAIN: u64 = 0x5255_007b;

/// RustOS-private auxv entry: virtual address of the bootstrap heap region
/// that the kernel pre-maps for static-PIE policy services so they can run
/// `_start` without depending on syscalld/vfsd. Vendor space (>= 32) to avoid
/// colliding with future Linux auxv codes.
pub const AT_RUSTOS_BOOTSTRAP_HEAP_BASE: u64 = 0x5255_1000;
/// RustOS-private auxv entry: length in bytes of the bootstrap heap region.
pub const AT_RUSTOS_BOOTSTRAP_HEAP_LEN: u64 = 0x5255_1001;
/// Default size of the bootstrap heap pre-mapped for static-PIE policy
/// services. 16 MiB is enough for syscalld's BTreeMap<pid, state> and
/// vfsd's FAT volume metadata without falling back to mmap.
pub const RUSTOS_BOOTSTRAP_HEAP_DEFAULT_LEN: u64 = 16 * 1024 * 1024;

/// Exact integer-only service wire for one kernel-owned handle-transfer
/// ticket. Typed kernel descriptors, enum discriminants, pointers, and Rust
/// padding must never cross the ring3 boundary.
pub const IPC_TRANSFER_TICKET_WIRE_BYTES: usize = 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpcTransferTicketWire {
    transfer_id: u64,
    nonce: u64,
    batch_generation: u64,
}

impl IpcTransferTicketWire {
    pub const fn new(transfer_id: u64, nonce: u64, batch_generation: u64) -> Option<Self> {
        if transfer_id == 0 || nonce == 0 || batch_generation == 0 {
            return None;
        }
        Some(Self {
            transfer_id,
            nonce,
            batch_generation,
        })
    }

    pub const fn transfer_id(self) -> u64 {
        self.transfer_id
    }

    pub const fn nonce(self) -> u64 {
        self.nonce
    }

    pub const fn batch_generation(self) -> u64 {
        self.batch_generation
    }

    pub fn encode(self) -> [u8; IPC_TRANSFER_TICKET_WIRE_BYTES] {
        let mut bytes = [0_u8; IPC_TRANSFER_TICKET_WIRE_BYTES];
        bytes[..8].copy_from_slice(&self.transfer_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.batch_generation.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != IPC_TRANSFER_TICKET_WIRE_BYTES {
            return None;
        }
        let transfer_id = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        let nonce = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let batch_generation = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        Self::new(transfer_id, nonce, batch_generation)
    }
}

#[cfg(kani)]
mod ipc_transfer_ticket_verification {
    use super::*;

    #[kani::proof]
    fn accepted_ticket_is_nonzero_and_canonical() {
        let bytes: [u8; IPC_TRANSFER_TICKET_WIRE_BYTES] = kani::any();
        let parsed = IpcTransferTicketWire::decode(&bytes);
        kani::cover!(parsed.is_some());
        kani::cover!(parsed.is_none());
        if let Some(ticket) = parsed {
            assert_ne!(ticket.transfer_id(), 0);
            assert_ne!(ticket.nonce(), 0);
            assert_eq!(ticket.encode(), bytes);
        }
    }

    #[kani::proof]
    fn every_nonzero_ticket_round_trips() {
        let transfer_id: u64 = kani::any();
        let nonce: u64 = kani::any();
        let batch_generation: u64 = kani::any();
        kani::assume(transfer_id != 0 && nonce != 0 && batch_generation != 0);
        kani::cover!(transfer_id == 1 && nonce == 1);
        let ticket = IpcTransferTicketWire::new(transfer_id, nonce, batch_generation)
            .expect("nonzero ticket");
        assert_eq!(
            IpcTransferTicketWire::decode(&ticket.encode()),
            Some(ticket)
        );
    }

    #[kani::proof]
    fn either_zero_field_is_rejected() {
        let transfer_id: u64 = kani::any();
        let nonce: u64 = kani::any();
        let batch_generation: u64 = kani::any();
        kani::assume(transfer_id == 0 || nonce == 0 || batch_generation == 0);
        kani::cover!(transfer_id == 0 && nonce != 0 && batch_generation != 0);
        kani::cover!(transfer_id != 0 && nonce == 0 && batch_generation != 0);
        kani::cover!(transfer_id != 0 && nonce != 0 && batch_generation == 0);
        let mut bytes = [0_u8; IPC_TRANSFER_TICKET_WIRE_BYTES];
        bytes[..8].copy_from_slice(&transfer_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&nonce.to_le_bytes());
        bytes[16..24].copy_from_slice(&batch_generation.to_le_bytes());
        assert!(IpcTransferTicketWire::decode(&bytes).is_none());
    }
}

/// Explicit admission bit for latency-critical display/input tasks.  The low
/// bits remain the ordinary CFS load weight in microseconds; callers must not
/// infer strict scheduling class from a numerically large weight.
pub const TASK_WEIGHT_INTERACTIVE_FLAG: u64 = 1 << 63;
pub const TASK_WEIGHT_VALUE_MASK: u64 = !TASK_WEIGHT_INTERACTIVE_FLAG;

pub const IPC_ABI_VERSION: u16 = 1;
pub const IPC_MAX_INLINE_BYTES: usize = 64 * 1024;
pub const IPC_MAX_TRANSFER_HANDLES: usize = 16;
pub const IPC_SERVICE_LINUX_SYSCALLD: u64 = 1;
pub const IPC_SERVICE_VFSD: u64 = 2;
pub const IPC_SERVICE_NETD: u64 = 3;
pub const IPC_SERVICE_DEVMGRD: u64 = 4;
// Service identity 5 is permanently unassigned.
pub const IPC_SERVICE_LOADERD: u64 = 6;
pub const IPC_SERVICE_STORAGED: u64 = 7;
pub const IPC_SERVICE_INPUTD: u64 = 8;
// Service identity 9 is permanently unassigned (procd retired).
pub const IPC_SERVICE_ROOTD: u64 = 10;
/// Session policy endpoint published by runtimed. The standalone launcher is retired.
pub const IPC_SERVICE_SESSION_RUNTIME: u64 = 11;
/// Historical name retained for source and wire compatibility.
pub const IPC_SERVICE_SESSIOND: u64 = IPC_SERVICE_SESSION_RUNTIME;
pub const IPC_SERVICE_PAGERD: u64 = 12;
// Service identity 13 is permanently unassigned.
pub const IPC_SERVICE_UISERVER: u64 = 14;
/// Identity-only publication for the current rootd-supervised init policy
/// process.  The endpoint is not a request API: it gives brokers a
/// restart-sensitive, kernel-verified owner identity for privileged launch
/// authorization.
pub const IPC_SERVICE_INITD: u64 = 15;
/// A privilege a supervised service endpoint may hold. Each variant owns one
/// fixed wire bit; bits 4 and 12 are permanently unassigned. Kernel code
/// authorizes with this type (never a raw mask), and any mask received from
/// rootd is validated by `ServiceCapabilitySet::from_wire`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ServiceCapability {
    LinuxSyscallPolicy = 0,
    VfsPolicy = 1,
    NetPolicy = 2,
    DevicePolicy = 3,
    ProcessLoader = 5,
    StoragePolicy = 6,
    InputPolicy = 7,
    ProcessPolicy = 8,
    RootSupervisor = 9,
    SessionPolicy = 10,
    PagerPolicy = 11,
    UiPolicy = 13,
    InitPolicy = 14,
    /// Allows the published VFS provider to commit its own description checkpoints.
    VfsDescriptionCustody = 15,
}

impl ServiceCapability {
    /// The capability named by a wire discriminant, or `None` for a value that
    /// names no assigned capability (bits 4 and 12 are permanently unassigned).
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|capability| *capability as u8 == id)
    }

    pub const ALL: [ServiceCapability; 14] = [
        Self::LinuxSyscallPolicy,
        Self::VfsPolicy,
        Self::NetPolicy,
        Self::DevicePolicy,
        Self::ProcessLoader,
        Self::StoragePolicy,
        Self::InputPolicy,
        Self::ProcessPolicy,
        Self::RootSupervisor,
        Self::SessionPolicy,
        Self::PagerPolicy,
        Self::UiPolicy,
        Self::InitPolicy,
        Self::VfsDescriptionCustody,
    ];
    /// The fixed wire bit of this capability.
    pub const fn bit(self) -> u64 {
        1 << (self as u8)
    }
}

/// A set of `ServiceCapability` values; the wire form is a `u64` mask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceCapabilitySet(u64);

impl ServiceCapabilitySet {
    pub const EMPTY: Self = Self(0);
    const KNOWN: u64 = {
        let mut mask = 0;
        let mut index = 0;
        while index < ServiceCapability::ALL.len() {
            mask |= ServiceCapability::ALL[index].bit();
            index += 1;
        }
        mask
    };
    /// Accepts a wire mask only if it names no unassigned capability bit.
    pub const fn from_wire(mask: u64) -> Option<Self> {
        if mask & !Self::KNOWN != 0 { None } else { Some(Self(mask)) }
    }
    pub const fn to_wire(self) -> u64 {
        self.0
    }
    pub const fn with(self, capability: ServiceCapability) -> Self {
        Self(self.0 | capability.bit())
    }
    pub const fn contains(self, capability: ServiceCapability) -> bool {
        self.0 & capability.bit() != 0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

pub const SERVICE_POLICY_ABI_VERSION: u16 = 1;
/// Replace the whole routing + capability policy (generation must increase).
pub const SERVICE_POLICY_OP_INSTALL: u16 = 1;
/// Bind one live process to the service identity rootd authenticated for it.
pub const SERVICE_POLICY_OP_BIND_PRINCIPAL: u16 = 2;
/// Check whether the calling live principal holds a typed executable
/// personality launch grant installed by `rootd`.
pub const SERVICE_POLICY_OP_CHECK_PERSONALITY: u16 = 3;
pub const SERVICE_PERSONALITY_LINUX: u8 = 1;
pub const SERVICE_PERSONALITY_WINDOWS: u8 = 2;
pub const SERVICE_PERSONALITY_NATIVE: u8 = 3;
pub const SERVICE_POLICY_MAX_PERSONALITY_GRANTS: usize = 16;
pub const SERVICE_POLICY_MAX_ROUTES: usize = 64;
pub const SERVICE_POLICY_MAX_SERVICES: usize = 16;
pub const SERVICE_POLICY_MAX_CAPABILITIES: usize = 14;

/// One typed personality launch grant: `service` may launch `personality`
/// executable images in the default namespace.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServicePersonalityGrantWire {
    pub service: u8,
    pub personality: u8,
}

/// One directed lookup offer: `subject` may obtain `target`'s endpoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceRouteWire {
    pub subject: u8,
    pub target: u8,
}

/// The typed capabilities one service may hold, as discriminants. There is no
/// mask on this wire: each entry is a `ServiceCapability::from_id` value.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceCapabilityListWire {
    pub service: u8,
    pub count: u8,
    pub capabilities: [u8; SERVICE_POLICY_MAX_CAPABILITIES],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosServicePolicyArgs {
    pub abi_version: u16,
    pub op: u16,
    pub route_count: u16,
    pub capability_count: u16,
    pub personality_grant_count: u16,
    pub reserved0: [u16; 3],
    /// INSTALL: the new policy generation. BIND_PRINCIPAL: the generation the
    /// binding was authenticated under (must equal the installed one).
    pub generation: u64,
    pub principal_pid: u64,
    pub principal_service: u64,
    pub routes: [ServiceRouteWire; SERVICE_POLICY_MAX_ROUTES],
    pub capabilities: [ServiceCapabilityListWire; SERVICE_POLICY_MAX_SERVICES],
    pub personality_grants: [ServicePersonalityGrantWire; SERVICE_POLICY_MAX_PERSONALITY_GRANTS],
}

impl Default for RustosServicePolicyArgs {
    fn default() -> Self {
        Self {
            abi_version: SERVICE_POLICY_ABI_VERSION,
            op: 0,
            route_count: 0,
            capability_count: 0,
            personality_grant_count: 0,
            reserved0: [0; 3],
            generation: 0,
            principal_pid: 0,
            principal_service: 0,
            routes: [ServiceRouteWire::default(); SERVICE_POLICY_MAX_ROUTES],
            capabilities: [ServiceCapabilityListWire::default(); SERVICE_POLICY_MAX_SERVICES],
            personality_grants: [ServicePersonalityGrantWire::default();
                SERVICE_POLICY_MAX_PERSONALITY_GRANTS],
        }
    }
}

pub const SYSCALL_OFFLOAD_ABI_VERSION: u16 = 1;
pub const SYSCALL_OFFLOAD_OP_LINUX_STATX: u16 = 1;
pub const SYSCALL_OFFLOAD_OP_LINUX_NEWFSTATAT: u16 = 2;
pub const SYSCALL_OFFLOAD_OP_LINUX_READLINKAT: u16 = 3;
pub const SYSCALL_OFFLOAD_OP_LINUX_ACCESS: u16 = 4;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETCWD: u16 = 5;
pub const SYSCALL_OFFLOAD_OP_LINUX_CHDIR: u16 = 6;
pub const SYSCALL_OFFLOAD_OP_LINUX_MKDIR: u16 = 7;
pub const SYSCALL_OFFLOAD_OP_LINUX_UNAME: u16 = 8;
pub const SYSCALL_OFFLOAD_OP_LINUX_PRLIMIT64: u16 = 9;
pub const SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY: u16 = 10;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETUID: u16 = 11;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETGID: u16 = 12;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETEUID: u16 = 13;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETEGID: u16 = 14;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETUID: u16 = 15;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETGID: u16 = 16;
pub const SYSCALL_OFFLOAD_OP_LINUX_OPENAT: u16 = 17;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETDENTS64: u16 = 18;
pub const SYSCALL_OFFLOAD_OP_LINUX_CLOSE: u16 = 19;
pub const SYSCALL_OFFLOAD_OP_LINUX_DUP: u16 = 20;
pub const SYSCALL_OFFLOAD_OP_LINUX_FCNTL: u16 = 21;
pub const SYSCALL_OFFLOAD_OP_LINUX_MOUNT: u16 = 22;
pub const SYSCALL_OFFLOAD_OP_LINUX_UMOUNT2: u16 = 23;
pub const SYSCALL_OFFLOAD_OP_LINUX_UNLINKAT: u16 = 24;
pub const SYSCALL_OFFLOAD_OP_LINUX_UMASK: u16 = 25;
/// Read the current umask without changing it (UMASK requests only).
pub const SYSCALL_OFFLOAD_UMASK_QUERY: u64 = 1;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETRANDOM: u16 = 26;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPPID: u16 = 27;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPGID: u16 = 28;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETPGID: u16 = 29;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETSID: u16 = 30;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETSID: u16 = 31;
pub const SYSCALL_OFFLOAD_OP_LINUX_SOCKET: u16 = 32;
pub const SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR: u16 = 33;
pub const SYSCALL_OFFLOAD_OP_LINUX_BIND: u16 = 34;
pub const SYSCALL_OFFLOAD_OP_LINUX_LISTEN: u16 = 35;
pub const SYSCALL_OFFLOAD_OP_LINUX_ACCEPT: u16 = 36;
pub const SYSCALL_OFFLOAD_OP_LINUX_CONNECT: u16 = 37;
pub const SYSCALL_OFFLOAD_OP_LINUX_SENDTO: u16 = 38;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME: u16 = 39;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME: u16 = 40;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT: u16 = 41;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT: u16 = 42;
pub const SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN: u16 = 43;
pub const SYSCALL_OFFLOAD_OP_LINUX_SENDMSG: u16 = 44;
pub const SYSCALL_OFFLOAD_OP_LINUX_RECVMSG: u16 = 45;
pub const SYSCALL_OFFLOAD_OP_LINUX_RECVFROM: u16 = 46;
pub const SYSCALL_OFFLOAD_OP_LINUX_WAIT4: u16 = 47;
pub const SYSCALL_OFFLOAD_OP_LINUX_IOCTL: u16 = 48;
pub const SYSCALL_OFFLOAD_OP_LINUX_RT_SIGACTION: u16 = 49;
pub const SYSCALL_OFFLOAD_OP_LINUX_RT_SIGPROCMASK: u16 = 50;
// Operations 51..=53 are permanently retired. Clock reads and finite sleeps
// are timer/scheduler substrate; their fixed ABI envelopes are validated
// locally and must not depend on a policy-service round trip.
// Operations 54..=56 (robust list, rseq) are permanently retired: thread
// start metadata is kernel-local state and must not depend on a policy service.
pub const SYSCALL_OFFLOAD_OP_LINUX_MADVISE: u16 = 57;
pub const SYSCALL_OFFLOAD_OP_LINUX_SIGALTSTACK: u16 = 58;
pub const SYSCALL_OFFLOAD_OP_LINUX_BRK: u16 = 59;
pub const SYSCALL_OFFLOAD_OP_LINUX_MMAP: u16 = 60;
pub const SYSCALL_OFFLOAD_OP_LINUX_MPROTECT: u16 = 61;
pub const SYSCALL_OFFLOAD_OP_LINUX_MUNMAP: u16 = 62;
pub const SYSCALL_OFFLOAD_OP_LINUX_MEMFD_CREATE: u16 = 63;
// Operation 64 is permanently retired with the module-load policy ABI.
pub const SYSCALL_OFFLOAD_OP_LINUX_PROCESS_EXIT: u16 = 65;
// Operation 66 is permanently retired: futex opcode/flag admission is an
// inseparable part of the ring0 scheduler wait/wake substrate and must never
// synchronously depend on a policy service.
// Operation 67 is permanently retired: arch_prctl admission is a pure
// address-range check owned by the kernel.
pub const SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET: u16 = 68;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETRESUID: u16 = 70;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETRESGID: u16 = 71;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETGROUPS: u16 = 72;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPRIORITY: u16 = 73;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETPRIORITY: u16 = 74;
/// `setresuid(2)`: `arg0..arg2` = real, effective, saved (`u32::MAX` = -1).
pub const SYSCALL_OFFLOAD_OP_LINUX_SETRESUID: u16 = 76;
/// `setresgid(2)`: same layout as [`SYSCALL_OFFLOAD_OP_LINUX_SETRESUID`].
pub const SYSCALL_OFFLOAD_OP_LINUX_SETRESGID: u16 = 77;
/// `setreuid(2)`: `arg0..arg1` = real, effective (`u32::MAX` = -1); `arg2` = 0.
pub const SYSCALL_OFFLOAD_OP_LINUX_SETREUID: u16 = 78;
/// `setregid(2)`: same layout as [`SYSCALL_OFFLOAD_OP_LINUX_SETREUID`].
pub const SYSCALL_OFFLOAD_OP_LINUX_SETREGID: u16 = 79;
/// `mremap(2)` mapping policy. Rides the compact address-space frame:
/// `addr` = old address, `len` = old length, `offset` = new length,
/// `flags` = `MREMAP_*`, `fd` = `MREMAP_FIXED` destination, `prot` = the
/// protection of the source's last mapped page (ring0 evidence for a source
/// that `syscalld` never recorded) | `MREMAP_SOURCE_*` bits.
pub const SYSCALL_OFFLOAD_OP_LINUX_MREMAP: u16 = 75;
/// `prot` bit: every byte of the source range is covered by ring0 pager VMAs
/// and every one of them is anonymous private memory.
pub const MREMAP_SOURCE_ANON_PRIVATE: u32 = 1 << 8;
/// `prot` bit: part of the source range is covered by no ring0 pager VMA
/// (reserved-only policy records, ELF image, heap or stack).
pub const MREMAP_SOURCE_HAS_HOLES: u32 = 1 << 9;
pub const WIN32_SYSCALL_OFFLOAD_ABI_VERSION: u16 = 1;
pub const SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE: u16 = 80;
pub const SYSCALL_OFFLOAD_OP_WIN32_READ_FILE: u16 = 81;
pub const SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION: u16 = 82;
pub const SYSCALL_OFFLOAD_OP_WIN32_CLOSE: u16 = 83;
pub const SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE: u16 = 84;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_CONSOLE_MODE: u16 = 85;
pub const SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS: u16 = 86;
pub const SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY: u16 = 87;
pub const SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY: u16 = 88;
pub const SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY: u16 = 89;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY: u16 = 90;
pub const SYSCALL_OFFLOAD_OP_WIN32_OPEN_FILE: u16 = 96;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_FILE: u16 = 97;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_FILE: u16 = 98;
pub const SYSCALL_OFFLOAD_OP_WIN32_CREATE_SECTION: u16 = 99;
pub const SYSCALL_OFFLOAD_OP_WIN32_MAP_VIEW: u16 = 100;
pub const SYSCALL_OFFLOAD_OP_WIN32_UNMAP_VIEW: u16 = 101;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS: u16 = 102;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_PROCESS: u16 = 103;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_THREAD: u16 = 104;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_THREAD: u16 = 105;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_TIME: u16 = 106;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE: u16 = 107;
pub const SYSCALL_OFFLOAD_OP_WIN32_OPEN_KEY: u16 = 108;
pub const SYSCALL_OFFLOAD_OP_WIN32_CREATE_EVENT: u16 = 109;
pub const SYSCALL_OFFLOAD_OP_WIN32_WAIT_OBJECT: u16 = 110;
pub const SYSCALL_OFFLOAD_OP_WIN32_CONTINUE: u16 = 111;
pub const SYSCALL_OFFLOAD_OP_WIN32_YIELD: u16 = 112;
pub const SYSCALL_OFFLOAD_OP_WIN32_INIT_NLS: u16 = 113;
pub const SYSCALL_OFFLOAD_OP_WIN32_GET_NLS_SECTION: u16 = 114;
pub const SYSCALL_OFFLOAD_OP_WIN32_DEVICE_IOCTL: u16 = 115;
pub const SYSCALL_OFFLOAD_OP_WIN32_DUPLICATE_OBJECT: u16 = 116;
pub const SYSCALL_OFFLOAD_OP_WIN32_TERMINATE_THREAD: u16 = 117;
pub const SYSCALL_OFFLOAD_PATH_CAPACITY: usize = 256;

/// How `syscalld` treats one Win32 offload op.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Win32OffloadPolicy {
    /// `syscalld` runs a real validator for this op; the kernel must ask it.
    /// The check needs state the kernel stamps into the request (the online
    /// CPU mask), so it cannot be evaluated by the asker.
    Validated,
    /// The check is a pure function of the request and lives in
    /// `crate::win32_admission::win32_static_admission`. The kernel evaluates
    /// that same function inline instead of paying a Ring0 -> `syscalld` ->
    /// Ring0 round trip, and `syscalld` evaluates it for requests it receives.
    Static,
    /// `syscalld` admits the op without inspecting the request, so asking
    /// would only cost a Ring0 -> Ring3 -> Ring0 round trip.
    Unconditional,
    /// Not a Win32 offload op; `syscalld` refuses it.
    Unknown,
}

/// Single source of truth for which Win32 offload ops carry policy. Both the
/// kernel (to skip the round trip) and `syscalld` (to dispatch) match on it, so
/// an op cannot silently become unconditional on one side only.
pub const fn win32_offload_policy(op: u16) -> Win32OffloadPolicy {
    use Win32OffloadPolicy::{Static, Unconditional, Unknown, Validated};
    match op {
        SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_READ_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_CLOSE
        | SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE
        | SYSCALL_OFFLOAD_OP_WIN32_SET_CONSOLE_MODE
        | SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY
        | SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY
        | SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY => Static,
        SYSCALL_OFFLOAD_OP_WIN32_QUERY_SYSTEM_INFORMATION
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_PROCESS_AFFINITY
        | SYSCALL_OFFLOAD_OP_WIN32_SET_PROCESS_AFFINITY
        | SYSCALL_OFFLOAD_OP_WIN32_SET_THREAD_AFFINITY
        | SYSCALL_OFFLOAD_OP_WIN32_GET_CURRENT_PROCESSOR_NUMBER => Validated,
        SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION
        | SYSCALL_OFFLOAD_OP_WIN32_YIELD
        | SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS
        | SYSCALL_OFFLOAD_OP_WIN32_TERMINATE_THREAD
        | SYSCALL_OFFLOAD_OP_WIN32_OPEN_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_SET_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_CREATE_SECTION
        | SYSCALL_OFFLOAD_OP_WIN32_MAP_VIEW
        | SYSCALL_OFFLOAD_OP_WIN32_UNMAP_VIEW
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS
        | SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_PROCESS
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_THREAD
        | SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_THREAD
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_TIME
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE
        | SYSCALL_OFFLOAD_OP_WIN32_OPEN_KEY
        | SYSCALL_OFFLOAD_OP_WIN32_CREATE_EVENT
        | SYSCALL_OFFLOAD_OP_WIN32_WAIT_OBJECT
        | SYSCALL_OFFLOAD_OP_WIN32_CONTINUE
        | SYSCALL_OFFLOAD_OP_WIN32_INIT_NLS
        | SYSCALL_OFFLOAD_OP_WIN32_GET_NLS_SECTION
        | SYSCALL_OFFLOAD_OP_WIN32_DEVICE_IOCTL
        | SYSCALL_OFFLOAD_OP_WIN32_DUPLICATE_OBJECT => Unconditional,
        _ => Unknown,
    }
}
pub const SYSCALL_OFFLOAD_PAYLOAD_CAPACITY: usize = 0x200;
pub const SYSCALL_OFFLOAD_FAST_PAYLOAD_CAPACITY: usize = 32;
pub const MM_BROKER_ABI_VERSION: u16 = 3;
pub const MM_BROKER_OP_QUERY_LAYOUT: u16 = 1;
pub const MM_BROKER_OP_DESCRIBE_FD: u16 = 2;
pub const MM_BROKER_OP_MAP_ANON: u16 = 3;
pub const MM_BROKER_OP_MAP_FILE_PRIVATE: u16 = 4;
pub const MM_BROKER_OP_MAP_MEMFD_SHARED: u16 = 5;
pub const MM_BROKER_OP_MAP_DEVICE_SHARED: u16 = 6;
pub const MM_BROKER_OP_PROTECT: u16 = 7;
pub const MM_BROKER_OP_UNMAP: u16 = 8;
/// Advisory occupied geometry; address selection remains Ring3 policy.
pub const MM_BROKER_OP_QUERY_CONFLICT: u16 = 10;
/// Bind a file descriptor's open description to a sealed shared library object
/// after vfsd attests its backing file identity. A later `MAP_FILE_PRIVATE` of
/// that descriptor aliases the object's immutable frames copy-on-write.
pub const MM_BROKER_OP_BIND_LIBRARY: u16 = 11;
/// Atomically relocate `[addr, addr + len)` to `offset` (page-table leaves,
/// frame-ledger claims and pager VMAs move together; no byte is copied).
pub const MM_BROKER_OP_MOVE: u16 = 12;
/// Ensure the pages of a bound library object that a later `MAP_FILE_PRIVATE`
/// of `[offset, offset + len)` of `fd` would alias are resident. This is the
/// PREPARE step of a file-backed `mmap`: it reads from vfsd (bounded by
/// `deadline_ns`) but changes no address space, so its only residue is
/// shared cache fill that any later mapper reuses. Refused with
/// `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED` when the range cannot be made
/// resident; the caller then maps through the waiting eager path.
pub const MM_BROKER_OP_PREPARE_RESIDENT: u16 = 13;
/// `ProcessLoader`-only request to copy a regular executable on a Ring 0
/// kernel tmpfs mount (`/tmp`, `/dev/shm`, `/run`) into a fresh, terminally
/// sealed read-only memfd snapshot installed in the caller's fd table.
/// Returns `EOPNOTSUPP` when the canonical path does not resolve to kernel
/// tmpfs so callers never mask another filesystem's error or fall back.
pub const MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT: u16 = 14;
pub const MM_BROKER_FLAG_NONE: u32 = 0;
/// On a map operation: the commit must not wait on vfsd/storaged. A bound
/// library range that is not fully resident is refused with
/// `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED` before any side effect, and the caller
/// prepares again. Without the flag the broker may fill or copy synchronously.
pub const MM_BROKER_FLAG_NO_STORAGE_WAIT: u32 = 1 << 1;
/// Typed refusal that carries no side effect (`NotAccepted`): always safe to
/// retry the same operation. Deliberately outside the errno range so it can
/// never be confused with a Linux error; carried in a service reply `status`
/// and in a broker `-errno` result alike.
pub const SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED: i32 = 0x7ff0_0001;
/// Broker refusal of a `MM_BROKER_FLAG_NO_STORAGE_WAIT` map whose bound library
/// range is not fully resident: nothing was mapped, the caller prepares again.
/// Never leaves `syscalld`; a SLOW executor absorbs it.
pub const MM_BROKER_STATUS_NOT_RESIDENT: i32 = 0x7ff0_0002;
pub const MM_BROKER_MAP_READ: u64 = 1 << 0;
pub const MM_BROKER_MAP_WRITE: u64 = 1 << 1;
pub const MM_BROKER_MAP_EXEC: u64 = 1 << 2;
pub const MM_BROKER_MAP_PRIVATE: u64 = 1 << 3;
pub const MM_BROKER_MAP_RESERVE: u64 = 1 << 4;
pub const MM_BROKER_MAP_SHARED: u64 = 1 << 5;
pub const MM_BROKER_FD_KIND_NONE: u16 = 0;
pub const MM_BROKER_FD_KIND_FILE: u16 = 1;
pub const MM_BROKER_FD_KIND_MEMFD: u16 = 2;
pub const MM_BROKER_FD_KIND_DEVICE: u16 = 3;
pub const MM_BROKER_FD_KIND_DISPLAY_SURFACE: u16 = 4;
pub const MM_BROKER_FD_KIND_DEVICE_BUFFER: u16 = 5;
pub const MM_BROKER_FD_RIGHT_READ: u64 = 1 << 0;
pub const MM_BROKER_FD_RIGHT_WRITE: u64 = 1 << 1;
pub const MM_BROKER_FD_RIGHT_MAP: u64 = 1 << 2;
pub const MM_BROKER_PATH_CAPACITY: usize = 128;
pub const VFS_IPC_ABI_VERSION: u16 = 5;
pub const VFS_IPC_OP_OPENAT: u16 = 1;
pub const VFS_IPC_OP_CLOSE: u16 = 2;
pub const VFS_IPC_OP_DUP: u16 = 3;
/// Legacy cursor-mutating sequential read (retained for inotify / device reads;
/// sequential regular-file reads use stateless `PREAD64` / `BULK_READ`).
pub const VFS_IPC_OP_READ: u16 = 4;
pub const VFS_IPC_OP_WRITE: u16 = 5;
pub const VFS_IPC_OP_PREAD64: u16 = 6;
pub const VFS_IPC_OP_LSEEK: u16 = 7;
pub const VFS_IPC_OP_FSTAT: u16 = 8;
pub const VFS_IPC_OP_FTRUNCATE: u16 = 9;
pub const VFS_IPC_OP_GETDENTS64: u16 = 10;
pub const VFS_IPC_OP_FCNTL: u16 = 11;
/// Internal inode-bound reopen: remote_id is the pinned source, arg1 the
/// requested flags, arg2 a fresh kernel-minted description; OPENAT reply shape.
pub const VFS_FCNTL_REOPEN: u64 = 0x5255_0001;
pub const VFS_IPC_OP_STATX: u16 = 12;
pub const VFS_IPC_OP_NEWFSTATAT: u16 = 13;
pub const VFS_IPC_OP_READLINKAT: u16 = 14;
pub const VFS_IPC_OP_ACCESS: u16 = 15;
pub const VFS_IPC_OP_GETCWD: u16 = 16;
pub const VFS_IPC_OP_CHDIR: u16 = 17;
pub const VFS_IPC_OP_MKDIR: u16 = 18;
pub const VFS_IPC_OP_MOUNT: u16 = 19;
pub const VFS_IPC_OP_UMOUNT2: u16 = 20;
pub const VFS_IPC_OP_UNLINKAT: u16 = 21;
pub const VFS_IPC_OP_POLL_QUERY: u16 = 22;
pub const VFS_IPC_OP_LIFECYCLE: u16 = 23;
/// Settle a prepared cursor mutation after kernel user-copy succeeds or fails.
pub const VFS_IPC_OP_CURSOR_SETTLE: u16 = 24;
/// Acknowledge visibility of a successful tombstoning mutation so vfsd may
/// reclaim its durable replay record without breaking response-loss retries.
pub const VFS_IPC_OP_CHECKPOINT_ACK: u16 = 25;
/// Report the backing file identity of an open file description as one
/// `VfsFileIdentityWire` payload. Read-only metadata; changes no vfsd state.
pub const VFS_IPC_OP_FILE_IDENTITY: u16 = 26;
/// Pager-service-only whole-file read for the shared library cache. `path` names
/// an absolute file; `arg0` is a page-aligned offset and `arg1` the byte count
/// (at most `VFS_LIBRARY_READ_MAX_BYTES`). Background warm reads use zero
/// `arg2` and no payload. Fault fills set `arg2` to the exact CLOCK_MONOTONIC
/// request end and carry the expected `VfsFileIdentityWire` as their entire
/// payload. `arg3` remains reserved. The reply payload is a file identity
/// (all zero when not attested, `aux == 0`) followed by the bytes read;
/// `value` is the file length.
pub const VFS_IPC_OP_LIBRARY_READ: u16 = 27;
pub const VFS_IPC_OP_PWRITE64: u16 = 28;
pub const VFS_IPC_OP_FSYNC: u16 = 29;
pub const VFS_IPC_OP_RENAMEAT2: u16 = 30;
pub const VFS_IPC_OP_STATFS: u16 = 31;
pub const VFS_IPC_OP_SYMLINKAT: u16 = 32;
pub const VFS_IPC_OP_SET_ATTRS: u16 = 33;
/// SET_ATTRS time selection bits. NOW is resolved by vfsd, not the caller.
pub const VFS_ATTR_ATIME: u64 = 1;
pub const VFS_ATTR_MTIME: u64 = 2;
pub const VFS_ATTR_ATIME_NOW: u64 = 16;
pub const VFS_ATTR_MTIME_NOW: u64 = 32;
// ---- BEGIN vfsd memory-filesystem ops (mknod/chmod/fchmod/fallocate) ----
// All reuse the `VfsIpcRequest` header (no new wire struct); the unprefixed
// `arg*` meanings below are the contract. Ownership of a created node comes
// from the request's `euid`/`egid`; `mode` is already umask-adjusted.
/// `mknodat(dirfd, path, mode, dev)`: `dirfd`/`path` as `OPENAT`, `arg0` is the
/// full `st_mode` (file-type bits + permissions), `arg1` is `dev` (ignored).
/// Only `VFS_MKNOD_S_IFSOCK` (the `bind(2)` name of an `AF_UNIX` socket) and
/// `VFS_MKNOD_S_IFREG` create a node; `S_IFIFO` is `EOPNOTSUPP`, `S_IFCHR` and
/// `S_IFBLK` are `EPERM`. An existing name is `EEXIST`. No handle is returned.
/// On socket creation, `value`/`aux` carry the exact mount id and node id
/// from the create transaction, not from a subsequent pathname lookup.
pub const VFS_IPC_OP_MKNOD: u16 = 34;
/// `fchmodat(dirfd, path, mode)`: `dirfd`/`path` as `OPENAT`, `arg0` the new
/// permission bits (only `07777` is kept). Follows a trailing symlink.
pub const VFS_IPC_OP_CHMOD: u16 = 35;
/// `fchmod(fd, mode)`: `remote_id` names the open description, `arg0` is the
/// new permission bits. Works on a file that was unlinked while open.
pub const VFS_IPC_OP_FCHMOD: u16 = 36;
/// `fallocate(fd, mode, offset, len)`: `remote_id` names the open description,
/// `arg0` is the mode (`0` or `VFS_FALLOC_FL_KEEP_SIZE`), `arg1` the offset
/// and `arg2` the length. The reply `value` is the resulting file length.
/// `PUNCH_HOLE` and every other mode are `EOPNOTSUPP`.
pub const VFS_IPC_OP_FALLOCATE: u16 = 37;
pub const VFS_FALLOC_FL_KEEP_SIZE: u64 = 0x01;
pub const VFS_FALLOC_FL_PUNCH_HOLE: u64 = 0x02;
/// Retired VFS IPC AF_UNIX delegation marker. Reserved, never reinterpreted;
/// vfsd rejects requests carrying this bit. Kernel compat now owns AF_UNIX.
pub const VFS_REQUEST_FLAG_NETD_SOCKET_NODE: u32 = 0x8000_0000;
pub const VFS_MKNOD_S_IFMT: u64 = 0o170000;
pub const VFS_MKNOD_S_IFSOCK: u64 = 0o140000;
pub const VFS_MKNOD_S_IFREG: u64 = 0o100000;
pub const VFS_MKNOD_S_IFBLK: u64 = 0o060000;
pub const VFS_MKNOD_S_IFCHR: u64 = 0o020000;
pub const VFS_MKNOD_S_IFIFO: u64 = 0o010000;

/// What a `VFS_IPC_OP_MKNOD` mode asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsMknodKind {
    Regular,
    Socket,
    Fifo,
    Device,
}

/// Classifies the file-type bits of a `mknod` mode (`0` means regular, as in
/// Linux). Returns `None` for an invalid type.
pub const fn vfs_mknod_kind(mode: u64) -> Option<VfsMknodKind> {
    match mode & VFS_MKNOD_S_IFMT {
        0 | VFS_MKNOD_S_IFREG => Some(VfsMknodKind::Regular),
        VFS_MKNOD_S_IFSOCK => Some(VfsMknodKind::Socket),
        VFS_MKNOD_S_IFIFO => Some(VfsMknodKind::Fifo),
        VFS_MKNOD_S_IFCHR | VFS_MKNOD_S_IFBLK => Some(VfsMknodKind::Device),
        _ => None,
    }
}

/// Decoded `fallocate` mode: `Some(keep_size)` for the supported modes.
pub const fn vfs_fallocate_keep_size(mode: u64) -> Option<bool> {
    match mode {
        0 => Some(false),
        VFS_FALLOC_FL_KEEP_SIZE => Some(true),
        _ => None,
    }
}
// ---- END vfsd memory-filesystem ops ----
// ---- BEGIN vfsd ownership and hard-link ops (chown family, linkat) ----
// Reuse the `VfsIpcRequest` header; the `arg*` meanings below are the contract.
/// `fchownat(dirfd, path, uid, gid, flags)`: `dirfd`/`path` as `OPENAT`;
/// `arg0` is the new owner and `arg1` the new group, each `VFS_ID_UNCHANGED`
/// for "leave alone". `flags & VFS_CHOWN_FLAG_NOFOLLOW` changes the owner of a
/// trailing symlink itself (`lchown`). vfsd applies the credential rules from
/// the request's `euid`/`egid`: only `euid == 0` changes an owner; the owner
/// may change the group to its own `egid` or `gid` (the kernel keeps no
/// supplementary groups). A volume without POSIX ownership accepts only a
/// request that matches what it reports (owner 0, group 0) and answers
/// `EPERM` otherwise, as Linux vfat does.
pub const VFS_IPC_OP_CHOWN: u16 = 40;
/// `fchown(fd, uid, gid)`: `remote_id` names the open description, `arg0` and
/// `arg1` as `VFS_IPC_OP_CHOWN`. Works on a file unlinked while open.
pub const VFS_IPC_OP_FCHOWN: u16 = 41;
/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)`: the two-path payload
/// (`encode_two_path_payload(old, new)`) as `RENAMEAT2`; `dirfd`/`remote_id`
/// base the old path, `arg0` is `newdirfd` and `arg2` its remote id, `arg1`
/// the `AT_SYMLINK_FOLLOW` flag word. With `VFS_LINKAT_FLAG_SOURCE_DESCRIPTION`
/// in `flags` the old path is empty and `remote_id` names the open description
/// whose node gets the new name (`O_TMPFILE` and `/proc/self/fd/N` links).
/// Hard links exist only on volumes with POSIX nodes (`EPERM` elsewhere, as
/// Linux vfat); a link across mounts is `EXDEV`; a directory is `EPERM`.
pub const VFS_IPC_OP_LINKAT: u16 = 42;
pub const VFS_IPC_OP_INOTIFY_INIT: u16 = 43;
pub const VFS_IPC_OP_INOTIFY_ADD_WATCH: u16 = 44;
pub const VFS_IPC_OP_INOTIFY_RM_WATCH: u16 = 45;
/// Positioned bulk read returning file bytes via a transferred sealed memfd.
///
/// Reuses `VfsIpcRequest` (`remote_id`, `arg0` = file offset, `arg1` = byte
/// count in `1..=VFS_BULK_READ_MAX_BYTES`) and replies with one 32-byte
/// `VfsBulkReadResponse`. When `status == 0 && bytes_read > 0`, the reply
/// carries exactly one sealed read-only memfd handle containing `bytes_read`
/// bytes at offset 0; on EOF (`bytes_read == 0`) or error, zero handles are
/// transferred. Callers MUST use the queued handle-receiving transport so
/// `vfsd` can reply from a transient worker thread without head-of-line
/// blocking its receive loop.
pub const VFS_IPC_OP_BULK_READ: u16 = 46;
/// Kernel maintenance publishes at most this many already-observed CLOSEs
/// at once. A reply bit acknowledges the corresponding exact receipt.
pub const VFS_IPC_OP_CHECKPOINT_ACK_BATCH: u16 = 47;
/// Poll/arm Windows `NtNotifyChangeDirectoryFile` watch events on an open directory.
pub const VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL: u16 = 48;
/// Follow the path, require a socket writable by the effective caller and
/// return its mount and node identity (`value`/`aux`). No descriptor or payload.
pub const VFS_IPC_OP_UNIX_SOCKET_LOOKUP: u16 = 49;
/// Unlink a name only if it still names the supplied socket (mount in `arg1`,
/// node in `arg2`) and the ordinary parent and sticky-directory checks pass.
pub const VFS_IPC_OP_UNIX_SOCKET_ROLLBACK: u16 = 50;
pub const VFS_CLOSE_ACK_BATCH_MAX: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VfsCloseAck {
    pub remote_id: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
}

impl VfsCloseAck {
    pub const BYTES: usize = 24;

    pub fn to_bytes(self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        out[..8].copy_from_slice(&self.remote_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.operation_hi.to_le_bytes());
        out[16..].copy_from_slice(&self.operation_lo.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let result = Self {
            remote_id: u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?),
            operation_hi: u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?),
            operation_lo: u64::from_le_bytes(bytes.get(16..)?.try_into().ok()?),
        };
        (result.remote_id != 0 && (result.operation_hi != 0 || result.operation_lo != 0))
            .then_some(result)
    }
}

const _: () = assert!(VFS_CLOSE_ACK_BATCH_MAX * VfsCloseAck::BYTES <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
/// Minimum read size where callers prefer `VFS_IPC_OP_BULK_READ` over inline `PREAD64`.
pub const VFS_BULK_READ_MIN_BYTES: usize = 256 * 1024;
/// Maximum bytes transferred in one `VFS_IPC_OP_BULK_READ` call (4 MiB).
pub const VFS_BULK_READ_MAX_BYTES: usize = 4 * 1024 * 1024;
/// "Leave this id unchanged" in `VFS_IPC_OP_CHOWN`/`FCHOWN` (`(uid_t)-1`).
pub const VFS_ID_UNCHANGED: u64 = 0xFFFF_FFFF;
/// `VfsIpcRequest::flags` bit of `VFS_IPC_OP_CHOWN`: do not follow a final symlink.
pub const VFS_CHOWN_FLAG_NOFOLLOW: u32 = 1;
/// `VfsIpcRequest::flags` bit of `VFS_IPC_OP_LINKAT`: link the open description.
pub const VFS_LINKAT_FLAG_SOURCE_DESCRIPTION: u32 = 1;
// ---- END vfsd ownership and hard-link ops ----
/// Maximum bytes a single `VFS_IPC_OP_LIBRARY_READ` reply may carry.
/// Fits 15 pages (60 KiB) plus `VfsFileIdentityWire` inside
/// `VFS_IPC_PAYLOAD_CAPACITY` (65,496 B) and within `PAGER_FAULT_RUN_PAGES_MAX`.
pub const VFS_LIBRARY_READ_MAX_BYTES: usize = 15 * 4096;
pub const VFS_CURSOR_SETTLE_COMMIT: u64 = 1;
pub const VFS_CURSOR_SETTLE_CANCEL: u64 = 2;
/// Reconcile a kernel-owned regular-file `RemoteVfsOpenDescription` cursor to
/// `vfsd` (`arg0 = kernel_cursor`, `response.value = settled cursor`).
pub const VFS_CURSOR_SETTLE_SYNC: u64 = 3;
/// `VfsIpcRequest::flags` bit for `VFS_IPC_OP_LSEEK`: `arg2` carries the live
/// kernel cursor so `SEEK_CUR` computes relative to it and settles `rootd`.
pub const VFS_LSEEK_FLAG_SYNC_CURSOR: u32 = 1 << 0;
/// For a locally admitted regular-file SEEK_END, only calculate the target
/// from current provider metadata. The kernel owns the resulting position;
/// the provider must neither update nor checkpoint its cursor on this call.
pub const VFS_LSEEK_FLAG_QUERY_END: u32 = 1 << 1;
/// Calculate a directory seek without changing the provider cursor.
pub const VFS_LSEEK_FLAG_QUERY_DIR: u32 = 1 << 2;
/// GETDENTS64 takes an exclusive cookie in arg0 and returns the next cookie
/// in aux. Neither response nor fault changes any service cursor/checkpoint.
pub const VFS_GETDENTS_FLAG_POSITIONED: u32 = 1 << 0;
/// `VfsIpcRequest::flags` bit for `VFS_IPC_OP_WRITE`: `arg0` carries the live
/// kernel cursor for non-`O_APPEND` writes and `response.aux` returns the
/// updated durable cursor.
pub const VFS_WRITE_FLAG_CURSOR_SYNC: u32 = 1 << 0;
/// Stateless `PREAD64` reads up to `VFS_IPC_PAYLOAD_CAPACITY` can request a
/// header followed by exact payload instead of a zero-padded 64 KiB reply.
pub const VFS_PREAD_FLAG_SMALL_REPLY: u32 = 1 << 0;
/// Optional `PREAD64` arg2 hint: the kernel is reading at a live file cursor.
/// This does not change the positioned operation, its arguments, or framing.
pub const VFS_PREAD_HINT_SEQUENTIAL: u64 = 1;
/// Opt in to short metadata replies using the previously unused `arg3`.
pub const VFS_METADATA_REPLY_EXACT: u64 = 1;
pub const VFS_SMALL_READ_MAX_BYTES: usize = VFS_IPC_PAYLOAD_CAPACITY;
/// Batched fd readiness: `payload_len` is `n * size_of::<LinuxPollFd>()` for
/// `1 <= n <= VFS_POLL_BATCH_MAX` and the reply echoes the same array with
/// `revents` filled in. `value` is the number of ready entries. The bound is
/// the fixed request payload; a larger scan issues several batches.
pub const VFS_POLL_QUERY_POLL: u64 = 1;
/// Most `LinuxPollFd` entries one `VFS_POLL_QUERY_POLL` request can carry.
pub const VFS_POLL_BATCH_MAX: usize = VFS_IPC_REQUEST_PAYLOAD_CAPACITY / 8;
/// Most `WaitSetClaimWire` entries one `VFS_POLL_QUERY_EPOLL_CLAIM` request
/// can carry.
pub const VFS_EPOLL_CLAIM_MAX: usize = VFS_IPC_REQUEST_PAYLOAD_CAPACITY / 32;
pub const VFS_POLL_QUERY_EPOLL_CREATE: u64 = 2;
pub const VFS_POLL_QUERY_EPOLL_CTL: u64 = 3;
pub const VFS_POLL_QUERY_EPOLL_SNAPSHOT: u64 = 4;
/// Retire an epoll provider object after ring0 removes its final descriptor
/// reference. Dup/fork/transfer reference accounting is kernel-local.
pub const VFS_POLL_QUERY_EPOLL_RETIRE: u64 = 5;
pub const VFS_POLL_QUERY_EPOLL_PURGE_OBJECT: u64 = 6;
/// Atomically consume edge-triggered or one-shot reports. `remote_id` is the
/// epoll token and the payload is `1 <= n <= VFS_EPOLL_CLAIM_MAX`
/// `WaitSetClaimWire` entries; the reply
/// payload carries one byte per entry (`1` = this caller owns the report) and
/// `value` is the accepted count. Level-triggered interests are never claimed.
pub const VFS_POLL_QUERY_EPOLL_CLAIM: u64 = 7;
/// Batched fd readiness keyed by `(fd, events, revents, remote_id)` so
/// object-backed fds such as inotify instances return real per-object readiness.
pub const VFS_POLL_QUERY_POLL_KEYED: u64 = 8;
pub const VFS_POLL_KEYED_BATCH_MAX: usize = VFS_IPC_REQUEST_PAYLOAD_CAPACITY / 16;

pub const WAITSET_ABI_VERSION: u16 = 1;
pub const WAITSET_PROVIDER_VFSD: u16 = 1;
pub const WAITSET_PROVIDER_NETD: u16 = 2;
pub const WAITSET_PROVIDER_INPUTD: u16 = 3;
pub const WAITSET_PROVIDER_SESSIOND: u16 = 4;
/// Kernel-local fd objects (pipe ends, eventfd): ring0 is the provider, so no
/// service owns this id and `SYS_RUSTOS_WAITSET_SIGNAL_BROKER` refuses to
/// signal it. The kernel itself advances these generations and wakes waiters.
pub const WAITSET_PROVIDER_KERNEL: u16 = 5;
pub const WAITSET_PROVIDER_MAX: u16 = WAITSET_PROVIDER_KERNEL;
/// inputd exposes two shared readiness objects. Every open description of one
/// access ABI observes the same underlying bounded queue, so these stable IDs
/// are the exact wait keys rather than per-fd aliases.
pub const WAITSET_INPUT_NATIVE_OBJECT_ID: u64 = 1;
pub const WAITSET_INPUT_EVDEV_OBJECT_ID: u64 = 2;
pub const WAITSET_MAX_INTERESTS: usize = 512;

/// The signalled object has data a reader can take right now.
///
/// A signal used to carry only "something changed", which left ring0 unable to
/// answer a readiness question without asking the provider over IPC. That
/// query is bounded at 16 ms and the provider is a service that also does bulk
/// work, so one late answer desynchronises the two permanently: the caller
/// abandons the reply, the provider's late reply is rejected, and every
/// subsequent reply answers a question that was already abandoned. A measured
/// run froze the pointer exactly that way at t=21.3s and never recovered.
/// Carrying the readiness itself in the signal is what removes the query.
pub const WAITSET_SIGNAL_FLAG_READY: u32 = 1;
pub const WAITSET_SIGNAL_FLAG_MASK: u32 = WAITSET_SIGNAL_FLAG_READY;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetSignalBrokerArgs {
    pub abi_version: u16,
    pub provider: u16,
    pub flags: u32,
    pub object_id: u64,
    pub generation: u64,
    pub reserved0: u64,
}

/// Accept only the exact public wait-set signal wire shape before ring0 looks
/// up provider authority. Keep this pure so the ABI boundary can be proved
/// independently of scheduler and IPC state.
pub const fn waitset_signal_shape_valid(args: &WaitSetSignalBrokerArgs) -> bool {
    args.abi_version == WAITSET_ABI_VERSION
        && args.provider >= WAITSET_PROVIDER_VFSD
        && args.provider <= WAITSET_PROVIDER_MAX
        && args.flags & !WAITSET_SIGNAL_FLAG_MASK == 0
        && args.object_id != 0
        && args.generation != 0
        && args.reserved0 == 0
}

#[cfg(kani)]
mod waitset_signal_verification {
    use super::*;

    #[kani::proof]
    fn accepted_waitset_signal_has_exact_bounded_shape() {
        let args = WaitSetSignalBrokerArgs {
            abi_version: kani::any(),
            provider: kani::any(),
            flags: kani::any(),
            object_id: kani::any(),
            generation: kani::any(),
            reserved0: kani::any(),
        };
        let accepted = waitset_signal_shape_valid(&args);
        kani::cover!(accepted);
        kani::cover!(!accepted);
        if accepted {
            assert_eq!(args.abi_version, WAITSET_ABI_VERSION);
            assert!(args.provider >= WAITSET_PROVIDER_VFSD);
            assert!(args.provider <= WAITSET_PROVIDER_MAX);
            assert_eq!(args.flags & !WAITSET_SIGNAL_FLAG_MASK, 0);
            assert_ne!(args.object_id, 0);
            assert_ne!(args.generation, 0);
            assert_eq!(args.reserved0, 0);
        }
    }

    #[kani::proof]
    fn malformed_waitset_signal_is_never_accepted() {
        let args = WaitSetSignalBrokerArgs {
            abi_version: kani::any(),
            provider: kani::any(),
            flags: kani::any(),
            object_id: kani::any(),
            generation: kani::any(),
            reserved0: kani::any(),
        };
        let malformed = args.abi_version != WAITSET_ABI_VERSION
            || args.provider < WAITSET_PROVIDER_VFSD
            || args.provider > WAITSET_PROVIDER_MAX
            || args.flags & !WAITSET_SIGNAL_FLAG_MASK != 0
            || args.object_id == 0
            || args.generation == 0
            || args.reserved0 != 0;
        kani::assume(malformed);
        kani::cover!(malformed);
        assert!(!waitset_signal_shape_valid(&args));
    }
}

/// vfsd-owned epoll interest snapshot. `target_fd` preserves Linux's
/// descriptor-key semantics, while `(provider, object_id)` binds the entry to
/// the underlying open description so fd-number reuse cannot retarget it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetInterestWire {
    pub abi_version: u16,
    pub provider: u16,
    pub flags: u32,
    pub target_fd: u64,
    pub object_id: u64,
    /// Exact provider endpoint publication epoch. Revoke or restart advances
    /// it and prevents a reused endpoint or numeric object token from reviving
    /// a stale interest.
    pub provider_epoch: u64,
    pub events: u32,
    pub reserved0: u32,
    pub data: u64,
}

/// `WaitSetSnapshotWire::state`: a one-shot interest already reported and not
/// yet re-armed by `EPOLL_CTL_MOD`.
pub const WAITSET_SNAPSHOT_STATE_DISABLED: u32 = 1;

/// One vfsd epoll snapshot entry: the persistent interest plus the volatile
/// report state that edge-triggered and one-shot semantics need. The volatile
/// part is never checkpointed; a restored interest reports once more.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetSnapshotWire {
    pub interest: WaitSetInterestWire,
    /// Provider generation of the last report this interest consumed (`0` =
    /// never reported). An edge-triggered interest reports again only for a
    /// strictly newer generation.
    pub edge_generation: u64,
    pub state: u32,
    pub reserved0: u32,
}

pub const fn waitset_snapshot_shape_valid(wire: &WaitSetSnapshotWire) -> bool {
    waitset_interest_shape_valid(&wire.interest)
        && wire.state & !WAITSET_SNAPSHOT_STATE_DISABLED == 0
        && wire.reserved0 == 0
}

/// One `VFS_POLL_QUERY_EPOLL_CLAIM` candidate: the interest key plus the
/// provider generation the caller observed while it was ready.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetClaimWire {
    pub provider: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub target_fd: u64,
    pub object_id: u64,
    pub generation: u64,
}

pub const fn waitset_claim_shape_valid(wire: &WaitSetClaimWire) -> bool {
    wire.provider >= WAITSET_PROVIDER_VFSD
        && wire.provider <= WAITSET_PROVIDER_MAX
        && wire.reserved0 == 0
        && wire.reserved1 == 0
        && wire.target_fd <= u16::MAX as u64
        && wire.object_id != 0
        && wire.generation != 0
}

/// Validate the complete persistent epoll-interest wire shape before either
/// ring0 or vfsd resolves provider and open-description authority.
pub const fn waitset_interest_shape_valid(wire: &WaitSetInterestWire) -> bool {
    wire.abi_version == WAITSET_ABI_VERSION
        && wire.provider >= WAITSET_PROVIDER_VFSD
        && wire.provider <= WAITSET_PROVIDER_MAX
        && wire.flags == 0
        && wire.target_fd <= u16::MAX as u64
        && wire.object_id != 0
        && wire.provider_epoch != 0
        && wire.reserved0 == 0
}

#[cfg(kani)]
mod waitset_interest_verification {
    use super::*;

    fn arbitrary_interest() -> WaitSetInterestWire {
        WaitSetInterestWire {
            abi_version: kani::any(),
            provider: kani::any(),
            flags: kani::any(),
            target_fd: kani::any(),
            object_id: kani::any(),
            provider_epoch: kani::any(),
            events: kani::any(),
            reserved0: kani::any(),
            data: kani::any(),
        }
    }

    #[kani::proof]
    fn accepted_waitset_interest_has_exact_bounded_shape() {
        let wire = arbitrary_interest();
        let accepted = waitset_interest_shape_valid(&wire);
        kani::cover!(accepted);
        kani::cover!(!accepted);
        if accepted {
            assert_eq!(wire.abi_version, WAITSET_ABI_VERSION);
            assert!(wire.provider >= WAITSET_PROVIDER_VFSD);
            assert!(wire.provider <= WAITSET_PROVIDER_MAX);
            assert_eq!(wire.flags, 0);
            assert!(wire.target_fd <= u16::MAX as u64);
            assert_ne!(wire.object_id, 0);
            assert_ne!(wire.provider_epoch, 0);
            assert_eq!(wire.reserved0, 0);
        }
    }

    #[kani::proof]
    fn malformed_waitset_interest_is_never_accepted() {
        let wire = arbitrary_interest();
        let malformed = wire.abi_version != WAITSET_ABI_VERSION
            || wire.provider < WAITSET_PROVIDER_VFSD
            || wire.provider > WAITSET_PROVIDER_MAX
            || wire.flags != 0
            || wire.target_fd > u16::MAX as u64
            || wire.object_id == 0
            || wire.provider_epoch == 0
            || wire.reserved0 != 0;
        kani::assume(malformed);
        kani::cover!(malformed);
        assert!(!waitset_interest_shape_valid(&wire));
    }
}
pub const VFS_IPC_PATH_CAPACITY: usize = 512;
pub const VFS_IPC_REQUEST_PAYLOAD_CAPACITY: usize = 512;
/// Large regular-file WRITE/PWRITE64: one ordinary request with empty inline
/// payload, followed by exactly `arg1` data bytes in whole 512-byte granules.
/// Vfsd statically checks that no fixed request length is in this sized family.
pub const VFS_LARGE_WRITE_MIN_BYTES: usize = 1024;
pub const VFS_LARGE_WRITE_MAX_BYTES: usize = 60 * 1024;
pub const VFS_LARGE_WRITE_GRANULE_BYTES: usize = 512;
pub const VFS_LARGE_WRITE_MAX_WIRE: usize =
    core::mem::size_of::<VfsIpcRequest>() + VFS_LARGE_WRITE_MAX_BYTES;

pub const fn vfs_large_write_wire_len(len: usize) -> bool {
    let header = core::mem::size_of::<VfsIpcRequest>();
    len >= header + VFS_LARGE_WRITE_MIN_BYTES
        && len <= VFS_LARGE_WRITE_MAX_WIRE
        && (len - header).is_multiple_of(VFS_LARGE_WRITE_GRANULE_BYTES)
}
/// Fixed bytes preceding `VfsIpcResponse::payload` in the version-4 wire ABI.
///
/// Keeping the response exactly one maximum inline IPC message lets a remote
/// file mapping consume one transport reply per kernel copy window without
/// creating a second shared-memory data plane.
/// Stable 1/64 selection for diagnostic-only VFS control timings. Every
/// participant selects the same boot-unique description; never use as authority.
pub const fn vfs_sample_control_description(remote_id: u64) -> bool {
    remote_id != 0 && remote_id & 63 == 0
}

pub const VFS_IPC_RESPONSE_HEADER_BYTES: usize = 40;
pub const VFS_IPC_PAYLOAD_CAPACITY: usize = IPC_MAX_INLINE_BYTES - VFS_IPC_RESPONSE_HEADER_BYTES;
pub const VFS_IPC_HANDLE_KIND_FILE: u16 = 1;
/// Exact OPENAT aux for a funded regular file whose SET/CUR seek depends
/// only on its kernel-owned cursor for the admitting vfsd endpoint epoch.
pub const VFS_OPEN_AUX_KERNEL_SEEK: u64 = 1 << 16;
/// Exact OPENAT aux for a regular file whose reply `value` is its verified,
/// immutable boot-image length. Includes the same live seek grant as above.
pub const VFS_OPEN_AUX_IMMUTABLE_SEEK: u64 = 1 << 17;
/// A pinned, provider-lifetime POSIX inode. SET/CUR may be local; END must
/// query live length from this exact inode (not the open-time length).
pub const VFS_OPEN_AUX_PINNED_FILE_SEEK: u64 = 1 << 18;
/// This directory exposes positioned pages. A replacement provider validates
/// the restored description and uses the supplied kernel cookie, not its own.
pub const VFS_OPEN_AUX_POSITIONED_DIR: u64 = 1 << 19;
/// OR-ed onto a regular file's seek grant: its `fstat`/`fstatfs` replies do
/// not depend on the caller (not a `/proc`/`/sys` snapshot), so the kernel
/// may cache them per open description under its mutation generation.
pub const VFS_OPEN_AUX_ATTR_CACHE: u64 = 1 << 20;
pub const VFS_IPC_HANDLE_KIND_DIR: u16 = 2;
pub const VFS_IPC_HANDLE_KIND_DEVICE: u16 = 3;
pub const VFS_IPC_HANDLE_KIND_INOTIFY: u16 = 4;
/// vfsd-selected compatibility route for `/dev/dri/card0`. Compat may retain
/// a remote VFS device description only for this explicit service decision;
/// it must not classify the path in ring0.
pub const VFS_DEVICE_ACCESS_DRM_COMPAT: u16 = 0x0100;
/// vfsd-selected route for `/dev/dri/renderD128`: the virtio-gpu render-node
/// ioctl surface forwarded to the DVM render worker. Slots 0x0101..=0x0104 are
/// the null/urandom/zero/full pseudo devices.
/// Application DRM render node; distinct from the DRM display/KMS route.
pub const VFS_DEVICE_ACCESS_DRM_RENDER: u16 = 0x0105;
pub const DEVMGRD_IPC_ABI_VERSION: u16 = 1;
pub const DEVMGRD_IPC_OP_LOOKUP: u16 = 1;
pub const DEVMGRD_IPC_OP_READDIR: u16 = 2;
pub const DEVMGRD_IPC_OP_OPEN: u16 = 3;
pub const DEVMGRD_IPC_OP_IOCTL_AUTHORIZE: u16 = 4;
pub const DEVMGRD_IPC_OP_IOCTL_ROUTE: u16 = 5;
pub const DEVMGRD_IOCTL_ROUTE_DIRECT: u64 = 0;
pub const DEVMGRD_IOCTL_ROUTE_DEVMGRD: u64 = 1;
pub const DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY: u64 = 2;
pub const DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT: u64 = 3;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCGETS: u64 = 0x5401;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCSETS: u64 = 0x5402;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCSETSW: u64 = 0x5403;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCSETSF: u64 = 0x5404;
pub const DEVMGRD_IOCTL_LINUX_TTY_FIONREAD: u64 = 0x541b;

/// True when the ioctl targets the console runtime's TTY policy handler.
pub const fn devmgrd_ioctl_uses_runtime_tty_policy(request_number: u64) -> bool {
    matches!(
        request_number,
        DEVMGRD_IOCTL_LINUX_TTY_TCGETS
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETS
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETSW
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETSF
            | DEVMGRD_IOCTL_LINUX_TTY_FIONREAD
    )
}

/// Pure static ioctl route table shared between Ring 0 and `devmgrd`.
/// Authorization (caller-sensitive) still runs on the forwarded path.
pub const fn devmgrd_ioctl_route(request_number: u64) -> u64 {
    if devmgrd_ioctl_uses_runtime_tty_policy(request_number) {
        return DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY;
    }
    if crate::device::display_ioctl_is_present_path(request_number) {
        return DEVMGRD_IOCTL_ROUTE_DIRECT;
    }
    if matches!(
        request_number,
        crate::console::CONSOLE_IOCTL_GET_STATE
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
            | crate::console::CONSOLE_IOCTL_SET_FOCUS
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
            | crate::console::CONSOLE_IOCTL_SEND_INPUT_EVENT
    ) {
        return DEVMGRD_IOCTL_ROUTE_DEVMGRD;
    }
    if crate::console::console_ioctl_commits_session(request_number) {
        return DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT;
    }
    DEVMGRD_IOCTL_ROUTE_DIRECT
}

/// Whether `DEVMGRD_IPC_OP_IOCTL_AUTHORIZE` forwards `request_number` to a
/// delegated worker (`uiserver` or `runtimed`). Shared between Ring 0's reply
/// authority chooser and `devmgrd` so a delegated ioctl never pins a
/// receive-thread rendezvous frame.
pub const fn devmgrd_ioctl_delegates_to_worker(request_number: u64) -> bool {
    matches!(
        request_number,
        crate::device::DISPLAY_IOCTL_GET_INFO
            | crate::device::DISPLAY_IOCTL_GPU_GET_INFO
            | crate::console::CONSOLE_IOCTL_GET_STATE
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
            | crate::console::CONSOLE_IOCTL_SET_FOCUS
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
            | crate::console::CONSOLE_IOCTL_SEND_INPUT_EVENT
    )
}
pub const DEVMGRD_NODE_KIND_NONE: u16 = 0;
pub const DEVMGRD_NODE_KIND_DIR: u16 = 1;
pub const DEVMGRD_NODE_KIND_DEVICE: u16 = 2;

/// Static `/dev` node lookup shared between `vfsd` and `devmgrd`.
/// Returns `None` for unknown paths so callers fall back to `devmgrd` IPC for
/// future dynamic/hotplug device nodes.
pub fn devmgrd_static_lookup(path: &str) -> Option<u16> {
    match path {
        "/dev" | "/dev/input" | "/dev/dri" => Some(DEVMGRD_NODE_KIND_DIR),
        "/dev/console0"
        | "/dev/display0"
        | "/dev/input0"
        | "/dev/input/event0"
        | "/dev/dri/card0"
        | "/dev/dri/renderD128"
        | "/dev/null"
        | "/dev/zero"
        | "/dev/full"
        | "/dev/urandom"
        | "/dev/random" => Some(DEVMGRD_NODE_KIND_DEVICE),
        _ => None,
    }
}

/// Static `/dev/*` open policy shared between Ring 0 (when `rootd` has
/// installed service policy) and `devmgrd`. Returns:
/// - `Ok(Some((device_id, access, rights)))` for an allowed static node,
/// - `Err(13)` (`EACCES`) when a static input node is opened for write,
/// - `Ok(None)` for unknown/dynamic paths so callers fall back to `devmgrd`.
pub fn devmgrd_static_open_policy(
    path: &str,
    open_flags: u64,
) -> Result<Option<(u16, u16, u64)>, i32> {
    const O_ACCMODE: u64 = 3;
    const O_RDONLY: u64 = 0;
    const EACCES: i32 = 13;
    let writable = open_flags & O_ACCMODE != O_RDONLY;
    let native_rights = DEVMGRD_DEVICE_RIGHT_READ
        | DEVMGRD_DEVICE_RIGHT_WRITE
        | DEVMGRD_DEVICE_RIGHT_IOCTL
        | DEVMGRD_DEVICE_RIGHT_ADMIN
        | DEVMGRD_DEVICE_RIGHT_MAP
        | DEVMGRD_DEVICE_RIGHT_TRANSFER;
    let render_rights = DEVMGRD_DEVICE_RIGHT_READ
        | DEVMGRD_DEVICE_RIGHT_WRITE
        | DEVMGRD_DEVICE_RIGHT_IOCTL
        | DEVMGRD_DEVICE_RIGHT_MAP;
    let input_rights = DEVMGRD_DEVICE_RIGHT_READ | DEVMGRD_DEVICE_RIGHT_TRANSFER;
    match path {
        "/dev/console0" => Ok(Some((
            DEVMGRD_DEVICE_ID_CONSOLE,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            native_rights,
        ))),
        "/dev/display0" | "/dev/dri/card0" => Ok(Some((
            DEVMGRD_DEVICE_ID_DISPLAY,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            native_rights,
        ))),
        "/dev/dri/renderD128" => Ok(Some((
            DEVMGRD_DEVICE_ID_DISPLAY,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            render_rights,
        ))),
        "/dev/input0" if !writable => Ok(Some((
            DEVMGRD_DEVICE_ID_INPUT,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            input_rights,
        ))),
        "/dev/input/event0" if !writable => Ok(Some((
            DEVMGRD_DEVICE_ID_INPUT,
            DEVMGRD_DEVICE_ACCESS_EVDEV,
            input_rights,
        ))),
        "/dev/input0" | "/dev/input/event0" => Err(EACCES),
        _ => Ok(None),
    }
}

/// Static `/dev` directory entries shared between `vfsd` and `devmgrd`.
/// Returns `None` for unknown directories so callers fall back to `devmgrd` IPC.
pub fn devmgrd_static_readdir(path: &str) -> Option<&'static [(&'static str, u16)]> {
    match path {
        "/dev" => Some(&[
            ("console0", DEVMGRD_NODE_KIND_DEVICE),
            ("display0", DEVMGRD_NODE_KIND_DEVICE),
            ("input0", DEVMGRD_NODE_KIND_DEVICE),
            ("null", DEVMGRD_NODE_KIND_DEVICE),
            ("zero", DEVMGRD_NODE_KIND_DEVICE),
            ("full", DEVMGRD_NODE_KIND_DEVICE),
            ("urandom", DEVMGRD_NODE_KIND_DEVICE),
            ("random", DEVMGRD_NODE_KIND_DEVICE),
            ("input", DEVMGRD_NODE_KIND_DIR),
            ("dri", DEVMGRD_NODE_KIND_DIR),
        ]),
        "/dev/input" => Some(&[("event0", DEVMGRD_NODE_KIND_DEVICE)]),
        "/dev/dri" => Some(&[
            ("card0", DEVMGRD_NODE_KIND_DEVICE),
            ("renderD128", DEVMGRD_NODE_KIND_DEVICE),
        ]),
        _ => None,
    }
}
pub const DEVMGRD_DEVICE_ID_CONSOLE: u16 = 1;
pub const DEVMGRD_DEVICE_ID_DISPLAY: u16 = 2;
pub const DEVMGRD_DEVICE_ID_INPUT: u16 = 3;
pub const DEVMGRD_DEVICE_ACCESS_NATIVE: u16 = 1;
pub const DEVMGRD_DEVICE_ACCESS_EVDEV: u16 = 2;
pub const DEVMGRD_DEVICE_RIGHT_READ: u64 = 1 << 0;
pub const DEVMGRD_DEVICE_RIGHT_WRITE: u64 = 1 << 1;
pub const DEVMGRD_DEVICE_RIGHT_IOCTL: u64 = 1 << 2;
pub const DEVMGRD_DEVICE_RIGHT_ADMIN: u64 = 1 << 3;
pub const DEVMGRD_DEVICE_RIGHT_MAP: u64 = 1 << 4;
pub const DEVMGRD_DEVICE_RIGHT_TRANSFER: u64 = 1 << 5;
pub const DEVMGRD_MAX_DIR_ENTRIES: usize = 16;
pub const DEVMGRD_NAME_CAPACITY: usize = 32;
pub const ROOTD_MAX_LEASES: usize = 8;
pub const ROOTD_EXEC_PATH_CAPACITY: usize = 256;
pub const ROOTD_LEASE_STATE_EMPTY: u16 = 0;
pub const ROOTD_LEASE_STATE_RUNNING: u16 = 1;
pub const ROOTD_LEASE_STATE_EXITED: u16 = 2;
pub const ROOTD_LEASE_STATE_RESTART_PENDING: u16 = 3;
pub const ROOTD_LEASE_STATE_FAILED: u16 = 4;
pub const NETD_IPC_ABI_VERSION: u16 = 12;
pub mod netd_message;
pub const NETD_IPC_PAYLOAD_CAPACITY: usize = 32 * 1024;
/// Netd v12 pipelines final releases with preceding acknowledgements.
/// v11 added the opt-in stream RX ring handoff; v10 added exact batched
/// reference acknowledgements and authenticated kernel maintenance identities.
/// Only the header plus `payload_len` is sent; the unused tail of
/// the in-memory transport buffer is not copied through the kernel IPC path.
pub const NETD_IPC_REQUEST_HEADER_SIZE: usize =
    core::mem::size_of::<NetdIpcRequest>() - NETD_IPC_PAYLOAD_CAPACITY;
pub const NETD_IPC_RESPONSE_HEADER_SIZE: usize =
    core::mem::size_of::<NetdIpcResponse>() - NETD_IPC_PAYLOAD_CAPACITY;
/// Trusted netd sets this only when completing an event-driven local-socket
/// wait or a successful local-socket data transfer. The kernel may grant the
/// awakened caller one bounded cross-class turn to finish the causal chain.
pub const NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF: u32 = 1 << 0;
/// A receive that already tried the fast path can accept a byte-free handoff
/// if netd attached its ring before the IPC request was handled.
pub const NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF: u32 = 1 << 0;
pub const NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF: u32 = 1 << 1;
/// Query readiness without waiting. This is the compatible default for the
/// previously reserved `NetdIpcRequest::arg2` field on socket-poll requests.
pub const NETD_POLL_MODE_QUERY: u64 = 0;
/// Wait for a readiness transition inside netd. The wait is internally
/// bounded and may return EAGAIN so the kernel can revalidate the descriptor.
pub const NETD_POLL_MODE_WAIT: u64 = 1;
/// One `NETD_IPC_OP_POLL_BATCH` request entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdPollQueryWire {
    pub socket_token: u64,
    /// `POLL*` bits the caller wants evaluated (`POLLERR`/`POLLHUP` are always
    /// reported).
    pub events: u32,
    pub reserved0: u32,
}

/// One `NETD_IPC_OP_POLL_BATCH` reply entry. `generation` is the socket's own
/// readiness generation (never zero when `status == 0`); it only advances when
/// that socket's readiness may have changed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdPollResultWire {
    pub generation: u64,
    pub revents: u32,
    /// `0` or a positive errno for this socket only.
    pub status: i32,
}
pub const NETD_SENDMSG_PAYLOAD_HEADER_SIZE: usize = 16;
pub const NETD_RECVMSG_PAYLOAD_HEADER_SIZE: usize = 16;
pub const NET_BROKER_OP_PACKET_STATUS: u16 = 0x8001;
/// Queue a batch of Ethernet frames for the DVM relay. `arg0` is a user buffer
/// of `arg1` bytes holding `arg2` records (`NET_BROKER_BATCH_RECORD_HEADER`-byte
/// little-endian length, then the frame, padded to 4 bytes). The kernel
/// validates every frame, publishes the accepted prefix with one producer store
/// and rings the doorbell once. Returns the number of frames accepted; a full
/// ring accepts a prefix, or none (`EAGAIN`).
pub const NET_BROKER_OP_PACKET_TX_BATCH: u16 = 0x8002;
/// Dequeue up to `arg2` validated frames into the user buffer `arg0` of `arg1`
/// bytes, in the record format of `NET_BROKER_OP_PACKET_TX_BATCH`. Returns
/// `bytes_used << 32 | frame_count`; `EAGAIN` when the ring is empty. A frame
/// that fails validation is consumed and dropped, never delivered.
pub const NET_BROKER_OP_PACKET_RX_BATCH: u16 = 0x8003;
/// Bytes of the little-endian length that starts every batch record.
pub const NET_BROKER_BATCH_RECORD_HEADER: usize = 4;
/// Most frames one batch call may carry.
pub const NET_BROKER_BATCH_MAX_FRAMES: usize = 256;
/// Bytes one record occupies in a batch buffer: header plus the frame padded
/// to a 4-byte boundary, so every record starts 4-byte aligned.
pub const fn net_broker_batch_record_len(frame_len: usize) -> usize {
    NET_BROKER_BATCH_RECORD_HEADER + ((frame_len + 3) & !3)
}
/// Parses the batch record starting at `offset`: the frame's byte range and the
/// offset of the next record. `None` for a truncated record, a zero or oversized
/// frame, or a record that leaves `buf`.
pub fn net_broker_batch_frame(buf: &[u8], offset: usize) -> Option<(core::ops::Range<usize>, usize)> {
    let header_end = offset.checked_add(NET_BROKER_BATCH_RECORD_HEADER)?;
    let len = u32::from_le_bytes(buf.get(offset..header_end)?.try_into().ok()?) as usize;
    if len == 0 || len > NET_BROKER_PACKET_MTU {
        return None;
    }
    let frame_end = header_end.checked_add(len)?;
    let next = offset.checked_add(net_broker_batch_record_len(len))?;
    (frame_end <= buf.len() && next <= buf.len()).then_some((header_end..frame_end, next))
}
/// Batch buffer size that always holds `NET_BROKER_BATCH_MAX_FRAMES` frames.
pub const NET_BROKER_BATCH_BUFFER_BYTES: usize =
    NET_BROKER_BATCH_MAX_FRAMES * net_broker_batch_record_len(NET_BROKER_PACKET_MTU);
/// Grant or revoke the kernel-enforced generation lease for the bounded DVM
/// Ethernet aperture. Only netd's service capability may invoke these broker
/// operations; the lifecycle policy that chooses a generation stays in netd.
pub const NET_BROKER_OP_PACKET_LEASE_GRANT: u16 = 0x8004;
pub const NET_BROKER_OP_PACKET_LEASE_REVOKE: u16 = 0x8005;
pub const NET_BROKER_OP_PACKET_LEASE_RESET: u16 = 0x8006;
// 0x8007 was the standalone packet wait; do not reuse its wire number.
/// Declare how the attachment signals receive progress (all arguments zero).
/// Returns `NET_BROKER_PACKET_RX_MODE_*`; `NoDevice` while no aperture exists.
pub const NET_BROKER_OP_PACKET_RX_MODE: u16 = 0x8008;
/// Query DVM TX offload capabilities (all arguments zero).
/// Returns a bitmask of `NET_BROKER_TX_CAP_*`.
pub const NET_BROKER_OP_PACKET_TX_CAPS: u16 = 0x8009;
/// Read the L0-only session observation independently of inputd. All args
/// zero; zero result when no versioned observation exists. This is not a
/// transport lease, an egress fence, or a proof of packet completion.
pub const NET_BROKER_OP_PACKET_HOST_SESSION: u16 = 0x800a;
pub const NET_BROKER_TX_CAP_GSO_TCPV4: u64 = 1 << 0;
/// Bit 31 of the batch record length word marks a TX GSO superpacket record:
/// `[len | NET_BROKER_BATCH_FLAG_GSO: u32][NetBrokerTxGsoHeader][frame][0..3 pad]`.
pub const NET_BROKER_BATCH_FLAG_GSO: u32 = 1 << 31;
pub const NET_BROKER_PACKET_GSO_MAX_BYTES: usize = 65_536;
pub const NET_BROKER_TX_GSO_HEADER_BYTES: usize = 12;
pub const NET_BROKER_TX_GSO_FLAG_TCPV4: u16 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetBrokerTxGsoHeader {
    pub gso_size: u16,
    pub hdr_len: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub flags: u16,
    pub reserved: u16,
}

const _: () = assert!(size_of::<NetBrokerTxGsoHeader>() == NET_BROKER_TX_GSO_HEADER_BYTES);

impl NetBrokerTxGsoHeader {
    pub fn encode(self) -> [u8; NET_BROKER_TX_GSO_HEADER_BYTES] {
        let mut bytes = [0_u8; NET_BROKER_TX_GSO_HEADER_BYTES];
        bytes[0..2].copy_from_slice(&self.gso_size.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        bytes[4..6].copy_from_slice(&self.csum_start.to_le_bytes());
        bytes[6..8].copy_from_slice(&self.csum_offset.to_le_bytes());
        bytes[8..10].copy_from_slice(&self.flags.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.reserved.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8; NET_BROKER_TX_GSO_HEADER_BYTES]) -> Self {
        Self {
            gso_size: u16::from_le_bytes([bytes[0], bytes[1]]),
            hdr_len: u16::from_le_bytes([bytes[2], bytes[3]]),
            csum_start: u16::from_le_bytes([bytes[4], bytes[5]]),
            csum_offset: u16::from_le_bytes([bytes[6], bytes[7]]),
            flags: u16::from_le_bytes([bytes[8], bytes[9]]),
            reserved: u16::from_le_bytes([bytes[10], bytes[11]]),
        }
    }
}

pub const fn net_broker_tx_gso_record_len(frame_len: usize) -> usize {
    NET_BROKER_BATCH_RECORD_HEADER + NET_BROKER_TX_GSO_HEADER_BYTES + ((frame_len + 3) & !3)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetBrokerTxRecord {
    Frame(core::ops::Range<usize>),
    Gso {
        header: NetBrokerTxGsoHeader,
        frame: core::ops::Range<usize>,
    },
}

/// Parses either a standard frame record or a GSO superpacket record starting
/// at `offset` in a TX batch buffer.
pub fn net_broker_tx_batch_record(
    buf: &[u8],
    offset: usize,
) -> Option<(NetBrokerTxRecord, usize)> {
    let header_end = offset.checked_add(NET_BROKER_BATCH_RECORD_HEADER)?;
    let raw_len = u32::from_le_bytes(buf.get(offset..header_end)?.try_into().ok()?);
    if raw_len & NET_BROKER_BATCH_FLAG_GSO == 0 {
        let len = raw_len as usize;
        if len == 0 || len > NET_BROKER_PACKET_MTU {
            return None;
        }
        let frame_end = header_end.checked_add(len)?;
        let next = offset.checked_add(net_broker_batch_record_len(len))?;
        return (frame_end <= buf.len() && next <= buf.len())
            .then_some((NetBrokerTxRecord::Frame(header_end..frame_end), next));
    }
    let len = (raw_len & !NET_BROKER_BATCH_FLAG_GSO) as usize;
    if len == 0 || len > NET_BROKER_PACKET_GSO_MAX_BYTES {
        return None;
    }
    let gso_end = header_end.checked_add(NET_BROKER_TX_GSO_HEADER_BYTES)?;
    let gso_bytes: &[u8; NET_BROKER_TX_GSO_HEADER_BYTES] =
        buf.get(header_end..gso_end)?.try_into().ok()?;
    let header = NetBrokerTxGsoHeader::decode(gso_bytes);
    let frame_end = gso_end.checked_add(len)?;
    let next = offset.checked_add(net_broker_tx_gso_record_len(len))?;
    (frame_end <= buf.len() && next <= buf.len())
        .then_some((NetBrokerTxRecord::Gso { header, frame: gso_end..frame_end }, next))
}
/// Valid single-vector MSI-X and doorbell relay; bounded netd receive can opt in.
pub const NET_BROKER_PACKET_RX_MODE_DOORBELL: u64 = 1;
/// No receive interrupt: only a declared bounded polling cadence can drain RX.
pub const NET_BROKER_PACKET_RX_MODE_POLLING_ONLY: u64 = 2;
/// Prepare initial socket descriptors attached to the current netd reply.
/// This is deliberately a prepare operation: it never installs an fd into the
/// target process before that caller accepts the exact reply capability.
pub const NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION: u16 = 0x8011;
/// Shared-memory TCP stream ring constants and broker operations.
/// Each active stream slot maps a sealed memfd of `STREAM_RING_REGION_BYTES`:
/// page 0 holds `StreamRingHeader`, followed by `STREAM_RING_RX_BYTES` and
/// `STREAM_RING_TX_BYTES`.
pub const NET_BROKER_OP_STREAM_SLOT_MAP: u16 = 0x8015;
pub const NET_BROKER_OP_STREAM_ATTACH: u16 = 0x8016;
pub const NET_BROKER_OP_STREAM_DETACH: u16 = 0x8017;
pub const NET_BROKER_OP_STREAM_WAKE: u16 = 0x8018;
/// Fuses two attached stream slots of one local TCP connection (`arg0` slot A,
/// `arg1` token A, `arg2` slot B, `arg3` token B). Ring 0 then moves A's TX
/// bytes into B's RX ring and B's into A's; netd neither drains nor fills them.
/// Refused with `EBUSY` unless both TX rings are empty, no copy is in flight and
/// no terminal flag is set. See `stream_fuse`.
pub const NET_BROKER_OP_STREAM_FUSE: u16 = 0x801a;
/// Unfuses the pair (same arguments as FUSE). Returns once no Ring 0 transfer
/// can still advance either end's cursors; `DETACH` refuses a fused slot.
pub const NET_BROKER_OP_STREAM_UNFUSE: u16 = 0x801b;
/// Separate bounded UDP RX/TX datagram arena. Slots never alias TCP byte rings.
pub const NET_BROKER_OP_UDP_RX_MAP: u16 = 0x801c;
pub const NET_BROKER_OP_UDP_RX_ATTACH: u16 = 0x801d;
pub const NET_BROKER_OP_UDP_RX_CONTROL: u16 = 0x801e;
pub const NET_BROKER_OP_UDP_LOCAL_ROUTE: u16 = 0x8021;
/// Installs netd's exact-epoch, size-sealed immediate epoll levels.
pub const NET_BROKER_OP_READINESS_MAP: u16 = 0x8022;
/// Installs netd's size-sealed exact-epoch socket option projection.
pub const NET_BROKER_OP_SOCKET_OPTIONS_MAP: u16 = 0x8023;
/// Prepare an unbound TCP/UDP socket and publish its initial waitset
/// generation in the same broker turn. The normal version-2 descriptor
/// request is in arg0 and arg1 holds the nonzero initial generation.
pub const NET_BROKER_OP_PREPARE_SOCKET_SEEDED: u16 = 0x8024;
/// Charge one netd socket session directly to `args.process_id`'s live Job.
/// Caller must hold `ServiceCapability::NetPolicy` and be the live
/// `IPC_SERVICE_NETD` owner. `arg0` is the nonzero socket token; `arg1..=arg5`
/// must be zero. Returns the kernel-issued monotonic charge nonce.
pub const NET_BROKER_OP_JOB_SESSION_CHARGE: u16 = 0x8025;
/// Release one netd socket session previously charged by this exact provider
/// incarnation. `args.process_id` must equal the calling netd PID; `arg0` is
/// the nonzero charge nonce returned by `NET_BROKER_OP_JOB_SESSION_CHARGE`;
/// `arg1` is an optional expected `JobId` raw (0 means any); `arg2..=arg5`
/// must be zero. Returns 1 if refunded, 0 if already absent.
pub const NET_BROKER_OP_JOB_SESSION_RELEASE: u16 = 0x8026;
/// Fused `JOB_SESSION_CHARGE` + `PREPARE_SOCKET_PUBLICATION`/`SEEDED`:
/// `arg0` points to `NetBrokerPrepareSocketPublication`, `arg1` is the optional
/// nonzero initial waitset generation (0 means unseeded), `arg2..=arg5` must
/// be zero. Charges `args.process_id`'s live Job, reserves custody, binds the
/// descriptor to the reply capability, rolls back charge on any failure, and
/// returns the monotonic charge nonce.
pub const NET_BROKER_OP_PREPARE_SOCKET_CHARGED: u16 = 0x8027;
/// Fused `UDP_RX_ATTACH` + `UDP_LOCAL_ROUTE`: `arg0 = idx`, `arg1 = token`,
/// `arg2 = rx_flags`, `arg3 = notify_endpoint`, `arg4 = &UdpLocalRouteWire`,
/// `arg5 = tx_flags`. Attaches the slot and publishes its local route atomically.
pub const NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE: u16 = 0x8028;
/// Registers `netd`'s sealed `netd_close_ring::REGION_BYTES` memfd (`arg0 = fd`,
/// `arg1 = notify_endpoint`, `arg2..=arg5 = 0`) bound to exact `(netd_pid, epoch)`.
pub const NET_BROKER_OP_CLOSE_RING_MAP: u16 = 0x8029;
/// Doorbell `netd -> kernel` after publishing `CQ` completions while
/// `kernel_waiter_armed != 0` (`arg0..=arg5 = 0`).
pub const NET_BROKER_OP_CLOSE_RING_WAKE: u16 = 0x802a;
pub const UDP_RX_FREEZE: u64 = 0;
pub const UDP_RX_THAW: u64 = 1;
pub const UDP_RX_RETIRE: u64 = 2;
pub const UDP_TX_PAUSE: u64 = 3;
pub const UDP_TX_RESUME: u64 = 4;
pub const UDP_RX_LOCAL_ON: u64 = 5;
pub const UDP_RX_LOCAL_OFF: u64 = 6;

pub const UDP_LOCAL_FLAG_LOOPBACK: u8 = 1 << 0;
pub const UDP_LOCAL_FLAG_WILDCARD: u8 = 1 << 1;
pub const UDP_LOCAL_FLAG_HAS_PEER: u8 = 1 << 2;
pub const UDP_LOCAL_FLAG_RX_FUSED: u8 = 1 << 3;
pub const UDP_LOCAL_FLAG_IPV6_ONLY: u8 = 1 << 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpLocalRouteWire {
    pub local_port: u16,
    pub peer_port: u16,
    pub family: u8,
    pub flags: u8,
    pub reserved: [u8; 2],
    pub local_ip: [u8; 16],
    pub peer_ip: [u8; 16],
}
const _: () = assert!(core::mem::size_of::<UdpLocalRouteWire>() == 40);
/// Registers a pinned sealed memfd of `NET_BROKER_BATCH_REGION_BYTES` for
/// direct-map RX/TX packet batch copies (`arg0 = fd`, remaining args zero).
/// Subsequent `NET_BROKER_OP_PACKET_RX_BATCH`/`TX_BATCH` calls with `arg0 == 0`
/// target `NET_BROKER_BATCH_RX_OFFSET` and `NET_BROKER_BATCH_TX_OFFSET`.
pub const NET_BROKER_OP_PACKET_BATCH_MAP: u16 = 0x8019;
pub const NET_BROKER_BATCH_HALF_BYTES: usize =
    (NET_BROKER_BATCH_BUFFER_BYTES + 4095) & !4095;
pub const NET_BROKER_BATCH_REGION_BYTES: usize = 2 * NET_BROKER_BATCH_HALF_BYTES;
pub const NET_BROKER_BATCH_RX_OFFSET: usize = 0;
pub const NET_BROKER_BATCH_TX_OFFSET: usize = NET_BROKER_BATCH_HALF_BYTES;
pub const NET_STREAM_DETACH_RETIRE: u64 = 0;
pub const NET_STREAM_DETACH_PAUSE_TX: u64 = 1;
pub const NET_STREAM_DETACH_RESUME_TX: u64 = 2;
pub const NET_STREAM_DETACH_PAUSE_RX: u64 = 3;
pub const NET_STREAM_DETACH_RESUME_RX: u64 = 4;
pub const STREAM_RING_SLOTS: usize = 64;
pub const STREAM_RING_HEADER_BYTES: usize = 4096;
pub const STREAM_RING_RX_BYTES: usize = 512 * 1024;
pub const STREAM_RING_TX_BYTES: usize = 512 * 1024;
pub const STREAM_RING_REGION_BYTES: usize =
    STREAM_RING_HEADER_BYTES + STREAM_RING_RX_BYTES + STREAM_RING_TX_BYTES;
pub const STREAM_RING_PAGES: usize = STREAM_RING_REGION_BYTES / 4096;
pub const STREAM_RX_FLAG_EOF: u32 = 1 << 0;
pub const STREAM_RX_FLAG_RESET: u32 = 1 << 1;
pub const STREAM_RX_FLAG_RETIRED: u32 = 1 << 2;
pub const STREAM_TX_FLAG_CLOSED: u32 = 1 << 0;
pub const STREAM_TX_FLAG_RESET: u32 = 1 << 1;
pub const STREAM_TX_FLAG_RETIRED: u32 = 1 << 2;

#[repr(C)]
pub struct StreamRingHeader {
    pub rx_head: core::sync::atomic::AtomicU32,
    pub rx_flags: core::sync::atomic::AtomicU32,
    pub rx_space_armed: core::sync::atomic::AtomicU32,
    _pad0: [u32; 13],
    pub rx_tail: core::sync::atomic::AtomicU32,
    pub rx_wait_armed: core::sync::atomic::AtomicU32,
    _pad1: [u32; 14],
    pub tx_head: core::sync::atomic::AtomicU32,
    pub tx_wait_armed: core::sync::atomic::AtomicU32,
    _pad2: [u32; 14],
    pub tx_tail: core::sync::atomic::AtomicU32,
    pub tx_flags: core::sync::atomic::AtomicU32,
    pub tx_work_armed: core::sync::atomic::AtomicU32,
    _pad3: [u32; 13],
}

const _: () = assert!(core::mem::size_of::<StreamRingHeader>() == 256);
pub const NET_BROKER_SOCKET_PUBLICATION_VERSION: u16 = 2;
/// Kernel-only acknowledgement that retires one completed replay-safe
/// dup/close operation from netd's bounded reconciliation table.
pub const NETD_IPC_OP_REF_ACK: u16 = 0x8004;
/// inputd-to-netd authenticated DVM lifecycle notification. `arg0` is the
/// non-zero transport epoch and `arg1` is one of `NETD_DVM_SESSION_*`.
pub const NETD_IPC_OP_DVM_SESSION: u16 = 0x8005;
/// Batched socket readiness. The payload is `n` `NetdPollQueryWire` entries
/// (`1 <= n <= NETD_POLL_BATCH_MAX`); the reply payload is `n`
/// `NetdPollResultWire` entries in the same order. One entry failing (for
/// example `EBADF`) is reported in that entry's `status`, not as the reply's.
pub const NETD_IPC_OP_POLL_BATCH: u16 = 0x8006;
pub const NETD_POLL_BATCH_MAX: usize = WAITSET_MAX_INTERESTS;
/// Retire up to 32 exact completed reference operations in one IPC. `arg0`
/// equals the number of `NetdRefAckWire` payload entries; the reply has one
/// positive errno (or zero) as a little-endian i32 per entry in the same order.
/// Unknown identities acknowledge successfully; an alias or incomplete result
/// affects only that entry and does not prevent progress of its neighbours.
pub const NETD_IPC_OP_REF_ACK_BATCH: u16 = 0x8007;
pub const NETD_REF_ACK_BATCH_MAX: usize = 32;

/// Kernel-only maintenance turn. `arg0` counts all NetdRefAckWire keys;
/// `arg1` counts the ACK prefix for previously confirmed CLOSEs. The suffix
/// requests new/retried CLOSEs. All keys have one nonzero provider epoch,
/// distinct operations and tokens. Reply: `value=arg0` and one little-endian
/// i32 errno per key in order. No operation is acknowledged by its own turn.
pub const NETD_IPC_OP_REF_MAINTENANCE: u16 = 0x8008;
pub const NETD_REF_CLOSE_MAX: usize = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdRefAckWire {
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub socket_token: u64,
    pub op: u16,
    pub reserved0: u16,
    pub reserved1: u32,
}
const _: () = assert!(size_of::<NetdRefAckWire>() == 32);
const _: () = assert!(size_of::<NetdPollQueryWire>() == 16 && size_of::<NetdPollResultWire>() == 16);
const _: () = assert!(size_of::<WaitSetClaimWire>() == 32 && size_of::<WaitSetSnapshotWire>() == 64);
pub const NETD_DVM_SESSION_GRANT: u64 = 1;
pub const NETD_DVM_SESSION_REVOKE: u64 = 2;
pub const NET_BROKER_PACKET_MTU: usize = 1514;
/// No validated DVM Ethernet aperture is currently mapped.
pub const NET_BROKER_PACKET_STATUS_UNAVAILABLE: u64 = 0;
/// A validated aperture exists, but L0 has not authenticated a live control
/// epoch. Packet operations remain fail-closed until it becomes active.
pub const NET_BROKER_PACKET_STATUS_AWAITING_AUTHENTICATED_CONTROL: u64 = 1;
/// Both a validated aperture and its L0-authenticated control epoch are live.
pub const NET_BROKER_PACKET_STATUS_ACTIVE: u64 = 2;
pub const VFS_LIFECYCLE_FORK: u16 = 1;
pub const VFS_LIFECYCLE_EXEC_CLOEXEC: u16 = 2;
pub const VFS_LIFECYCLE_EXIT: u16 = 3;
pub const VFS_LIFECYCLE_DUP: u16 = 4;
pub const VFS_LIFECYCLE_CLOSE: u16 = 5;
pub const BLOCK_BROKER_ABI_VERSION: u16 = 5;
pub const BLOCK_BROKER_OP_DVM_INFO: u16 = 1;
pub const BLOCK_BROKER_OP_DVM_SUBMIT_READ: u16 = 2;
pub const BLOCK_BROKER_OP_DVM_SUBMIT_WRITE: u16 = 3;
pub const BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH: u16 = 4;
pub const BLOCK_BROKER_OP_DVM_COLLECT: u16 = 5;
pub const BLOCK_BROKER_OP_DVM_CANCEL: u16 = 6;
pub const BLOCK_BROKER_OP_DVM_WAIT: u16 = 7;
/// Wait for an exact ticket without collecting it. Uses the existing wait timeout.
pub const BLOCK_BROKER_OP_DVM_WAIT_TICKET: u16 = 8;
/// Wait until any copied ticket is complete or invalid, without collecting.
/// `buffer_ptr` points to `buffer_len` ticket records (1..=64).
pub const BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET: u16 = 9;
/// Wait for the ready generation to differ from expected_generation (zero means unready).
pub const BLOCK_BROKER_OP_DVM_WAIT_READY: u16 = 10;
/// Publish/withdraw a storaged cache proof; a flagged withdrawal permanently
/// fences that media generation. The VFS check exposes only the proof token.
pub const BLOCK_BROKER_OP_DVM_CACHE_PUBLISH: u16 = 11;
pub const BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW: u16 = 12;
pub const BLOCK_BROKER_OP_DVM_CACHE_CHECK: u16 = 13;
pub const BLOCK_BROKER_WAIT_TICKET_SET_MAX: usize = 64;
pub const BLOCK_BROKER_FLAG_FUA: u32 = 1 << 0;
/// For WAIT_TICKET_SET: also return on a newer live read in the same
/// generation so the pump can collect it into a fresh snapshot.
pub const BLOCK_BROKER_FLAG_WATCH_NEW_READS: u32 = 1 << 1;
pub const BLOCK_BROKER_FLAG_CACHE_QUARANTINE: u32 = 1 << 2;
pub const BLOCK_BROKER_KNOWN_FLAGS: u32 = BLOCK_BROKER_FLAG_FUA
    | BLOCK_BROKER_FLAG_WATCH_NEW_READS | BLOCK_BROKER_FLAG_CACHE_QUARANTINE;
pub const BLOCK_BROKER_INFO_FLAG_READ_ONLY: u32 = 1 << 0;
pub const BLOCK_BROKER_MAX_IO_BYTES: usize = 64 * 1024;
pub const EARLY_SYSTEM_BROKER_ABI_VERSION: u16 = 1;
pub const EARLY_SYSTEM_BROKER_OP_INFO: u16 = 1;
pub const EARLY_SYSTEM_BROKER_OP_READ: u16 = 2;
pub const EARLY_SYSTEM_BROKER_PATH_CAPACITY: usize = 96;
/// Maximum immutable bootstrap-image transfer per broker call. Executable
/// snapshots are multi-megabyte sealed objects; a page-sized cap forced
/// thousands of scheduler/syscall turns and exhausted the caller's absolute
/// launch deadline. Keep one transfer equal to vfsd's bounded snapshot write
/// chunk while retaining explicit allocation and user-buffer limits in ring0.
pub const EARLY_SYSTEM_BROKER_MAX_IO_BYTES: usize = EXECUTABLE_IMAGE_TRANSFER_WINDOW_BYTES;
pub const BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS: u64 = 30_000;
pub const LINUX_STAT_SIZE: usize = 0x90;
pub const LINUX_STATX_SIZE: usize = 0x100;
pub const LINUX_RLIMIT_SIZE: usize = 0x10;
pub const LINUX_UTSNAME_SIZE: usize = 65 * 6;
pub const LINUX_CPUSET_BYTES: usize = 8;
pub const LINUX_DEFAULT_STACK_RLIMIT_BYTES: u64 = 8 * 1024 * 1024;
pub const LINUX_TIMESPEC_SIZE: usize = 16;
pub const LINUX_SIGACTION_SIZE: usize = 32;
/// v5 adds `LoaderSpawnRequest::application_request` (the application's Job request).
/// v6 adds `LoaderSpawnRequest::completion_endpoint` (provider-notified wait).
pub const LOADER_REQUEST_ABI_VERSION: u16 = 6;
pub const LOADER_OP_SPAWN_EXEC: u16 = 1;
pub const LOADER_OP_EXEC_TARGET: u16 = 2;
/// Nonblocking continuation of an authenticated image-staging transaction.
pub const LOADER_OP_POLL_WORK: u16 = 6;
pub const LOADER_OP_CANCEL_WORK: u16 = 7;
/// Stage and validate only: no process prepare, mapping, commit or activation.
pub const LOADER_OP_VALIDATE_IMAGE: u16 = 8;
/// EAGAIN on a begin reply: no loader work was admitted. A delivered empty
/// reply may be retried with the same deadline; this does not apply to polls.
pub const LOADER_WORK_BUSY: i32 = 11;
pub const LOADER_WORK_PENDING: i32 = 115;
/// Explicit Ring3 application-work lifetime, not an IPC blocking timeout.
pub const LOADER_APPLICATION_WORK_MAX_LEASE_MS: u64 = 180_000;

/// Static half of the loader authority contract. Services and ring0 must pair
/// this role matrix with a live kernel-owned service publication check at the
/// moment of admission/commit; a numeric PID or endpoint is never authority.
pub const fn loader_service_role_allows_operation(op: u16, service_id: u64) -> bool {
    match op {
        LOADER_OP_SPAWN_EXEC => matches!(
            service_id,
            IPC_SERVICE_ROOTD | IPC_SERVICE_INITD | IPC_SERVICE_SESSION_RUNTIME
        ),
        // Self-exec requests arrive directly from the target process (procd is
        // retired); loaderd checks `target_pid == sender_pid` and Ring 0
        // validates the one-shot `exec_ticket`.
        LOADER_OP_EXEC_TARGET => false,
        LOADER_OP_POLL_WORK | LOADER_OP_CANCEL_WORK => matches!(service_id,
            IPC_SERVICE_ROOTD | IPC_SERVICE_INITD | IPC_SERVICE_SESSION_RUNTIME),
        LOADER_OP_VALIDATE_IMAGE => matches!(service_id, IPC_SERVICE_ROOTD | IPC_SERVICE_SESSION_RUNTIME),
        LOADER_OP_CONFIGURE_JOB_REALM => service_id == IPC_SERVICE_ROOTD,
        _ => false,
    }
}
pub const LOADER_SPAWN_EXEC_PATH_CAPACITY: usize = 256;
pub const LOADER_SPAWN_ARG_BYTES: usize = 1024;
pub const LOADER_SPAWN_ENV_BYTES: usize = 2048;
pub const LOADER_SPAWN_MAX_ARG_COUNT: usize = 32;
pub const LOADER_SPAWN_MAX_ENV_COUNT: usize = 64;
pub const LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF: u32 = 1 << 1;
pub const LOADER_SPAWN_FLAG_DEFER_START: u32 = 1 << 2;
/// BEGIN-only transport hint: the caller also allowed loaderd to notify its
/// completion endpoint. This bit is never passed to the process broker.
pub const LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER: u32 = 1 << 3;
pub const IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION: u16 = 1;
/// Wait for an authorized service publication without pinning a starting PID.
/// Requires `expected_pid == 0`; the resulting call grant is still tied to the
/// exact live publication epoch.
pub const IPC_WAIT_SERVICE_ENDPOINT_FLAG_ANY_OWNER: u32 = 1;
pub const IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS: u64 = crate::timeouts::scaled_ms(30_000);
pub const PROCD_IPC_ABI_VERSION: u16 = 5;
pub const PROCD_OP_EXECVE: u16 = 1;
pub const PROCD_OP_EXECVEAT: u16 = 2;
pub const PROCD_OP_FORK: u16 = 3;
// Procd operations 4..=10 (wait4, rt_sigaction, rt_sigprocmask, sigaltstack,
// tgkill, select_signal, thread-plan) are permanently retired; Ring 0 handles
// signals/wait4/thread admission directly and `fork` runs in `syscalld`.
/// `ProcdIpcResponse::status` of a request procd refused before any side
/// effect (`OperationPhase::NotAccepted`): always safe to retry the identical
/// request. Deliberately outside the errno range (errnos are < 4096) so it can
/// never be mistaken for, or surfaced as, an application-visible errno such as
/// the real `EAGAIN` of a thread/process limit. The reason is in `action`
/// (`PROCD_NOT_ACCEPTED_*`) and the fork-completion epoch observed at refusal
/// time in `result`.
pub const PROCD_STATUS_NOT_ACCEPTED: i32 = 1 << 16;
/// Whether a procd operation always needs a SLOW executor (kernel process
/// broker or loaderd waits). This is not a transport selector: an otherwise
/// SHORT request can still park behind fork inheritance and be resumed by
/// another thread. Compat always supplies detachable reply authority.
pub const fn procd_op_is_slow(op: u16) -> bool {
    matches!(op, PROCD_OP_EXECVE | PROCD_OP_EXECVEAT | PROCD_OP_FORK)
}
/// The SLOW class (fork/exec) queue is full.
pub const PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL: u16 = 1;
/// The request waited in procd's SLOW queue past the caller's budget; it was
/// dropped before any side effect.
pub const PROCD_NOT_ACCEPTED_QUEUE_EXPIRED: u16 = 3;
/// The requester's parent is mid-fork: signal inheritance for the child it may
/// be creating has not been applied yet.
pub const PROCD_NOT_ACCEPTED_INHERIT_PENDING: u16 = 2;
pub const PROCD_PATH_CAPACITY: usize = LOADER_SPAWN_EXEC_PATH_CAPACITY;
pub const PROCD_ARG_BYTES: usize = LOADER_SPAWN_ARG_BYTES;
pub const PROCD_ENV_BYTES: usize = LOADER_SPAWN_ENV_BYTES;
pub const PROCD_PAYLOAD_CAPACITY: usize = SYSCALL_OFFLOAD_PAYLOAD_CAPACITY;
pub const PROCD_SELECT_SIGNAL_NONE: u16 = 0;
pub const PROCD_SELECT_SIGNAL_IGNORE: u16 = 1;
pub const PROCD_SELECT_SIGNAL_TERMINATE: u16 = 2;
pub const PROCD_SELECT_SIGNAL_HANDLER: u16 = 3;
pub const PROCD_SELECT_SIGNAL_STOP: u16 = 4;
pub const PROCD_SIGCHLD_EVENT_EXIT: u32 = 1 << 0;
pub const PROCD_SIGCHLD_EVENT_STOP: u32 = 1 << 1;
pub const PROCD_SIGCHLD_EVENT_CONTINUE: u32 = 1 << 2;
pub const PROCD_SIGCHLD_EVENT_MASK: u32 =
    PROCD_SIGCHLD_EVENT_EXIT | PROCD_SIGCHLD_EVENT_STOP | PROCD_SIGCHLD_EVENT_CONTINUE;
pub const PROCD_SIGACTION_SA_NOCLDSTOP: u64 = 0x0000_0001;

pub const fn procd_sigchld_is_suppressed(events: u32, action_flags: u64) -> bool {
    events != 0
        && events & PROCD_SIGCHLD_EVENT_EXIT == 0
        && action_flags & PROCD_SIGACTION_SA_NOCLDSTOP != 0
}
pub const PROC_BROKER_ABI_VERSION: u16 = 5;
/// Fork alone carries transport custody and the caller's one-shot transaction.
pub const PROC_FORK_BROKER_ABI_VERSION: u16 = 6;
pub const PROC_BROKER_PREPARE_FLAG_EXEC_TICKET: u32 = 1 << 0;
/// `job_handle` is a loader-local Job descriptor with CREATE_PROCESS authority.
/// Mutually exclusive with EXEC_TICKET: exec never changes process membership.
pub const PROC_BROKER_PREPARE_FLAG_JOB_HANDLE: u32 = 1 << 1;
/// Lifecycle fan-out is an independent contract. Do not couple its wire
/// version to process prepare/commit ABI revisions. Version 2 moved
/// `exit_status` ahead of the pids and appended `tid` to `LifecycleEventWire`.
pub const LIFECYCLE_DRAIN_BROKER_ABI_VERSION: u16 = 2;

// ---- lifecycle broker pid-liveness probe (vfsd lock-owner verification) ----
// BEGIN lifecycle-pid-probe
/// `LifecycleDrainBrokerArgs::mode`: drain this consumer's event queue.
pub const LIFECYCLE_BROKER_MODE_DRAIN: u16 = 0;
/// `LifecycleDrainBrokerArgs::mode`: kernel-attested liveness probe.
///
/// `out_events_ptr` names `out_capacity` (at most `LIFECYCLE_DRAIN_MAX_EVENTS`)
/// [`LifecyclePidProbeWire`] entries. The kernel reads each `pid` and writes
/// back its `incarnation`: a non-zero value that identifies this exact process
/// (stable across `exec`, never equal for two processes that ever shared a
/// pid), or `0` when no such live process exists (never created, exiting or
/// gone). `out_count_ptr` receives the number of live entries. No event queue
/// is touched, so a probe never interferes with a drain. Only the
/// `VfsPolicy` capability may probe: vfsd uses it to prove that the owner of a
/// POSIX record lock still exists when an exit event may have been lost.
pub const LIFECYCLE_BROKER_MODE_PROBE_PIDS: u16 = 1;
/// `LifecycleDrainBrokerArgs::mode`: map the shared read-only notification page
/// for the caller's lifecycle consumer and write the consumer's `AtomicU64`
/// sequence word address to `*out_events_ptr`.
pub const LIFECYCLE_BROKER_MODE_MAP_NOTIFY: u16 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecyclePidProbeWire {
    pub pid: u64,
    pub incarnation: u64,
}
// END lifecycle-pid-probe
/// Root-supervisor termination is versioned independently from every other
/// process broker operation.
pub const ROOTD_TERMINATE_BROKER_ABI_VERSION: u16 = 1;
/// Root-supervisor memory census, versioned independently of termination.
pub const ROOTD_MEMORY_BROKER_ABI_VERSION: u16 = 3;
/// Request flag: instead of a census, install (or replace) the caller's
/// memory-pressure subscription. `notify_endpoint` names an endpoint the caller
/// owns and `threshold_pages` the free-page level whose crossing is reported;
/// the reply carries the counters with an empty census.
pub const ROOTD_MEMORY_BROKER_FLAG_SUBSCRIBE_PRESSURE: u32 = 1 << 0;
/// Reply flag: the kernel currently holds the caller's subscription latched
/// below its threshold (it leaves that state only above the hysteresis band).
pub const ROOTD_MEMORY_BROKER_REPLY_PRESSURE_LOW: u32 = 1 << 1;
/// Free pages at which a subscription latched below `threshold_pages` is
/// released: the threshold plus a hysteresis band of a quarter of it (at least
/// 64 pages), so a counter hovering on the threshold reports one crossing, not a
/// storm. Kernel and consumers share this definition.
pub const fn memory_pressure_release_pages(threshold_pages: u64) -> u64 {
    let band = threshold_pages / 4;
    threshold_pages.saturating_add(if band < 64 { 64 } else { band })
}
/// Fixed size of the census: the live processes with the largest resident sets.
pub const ROOTD_MEMORY_CENSUS_MAX_ENTRIES: usize = 32;
/// Job broker wire version, independent of every other broker.
pub const JOB_ABI_VERSION: u16 = 4;
pub const JOB_OP_GET_INFO: u16 = 1;
pub const JOB_OP_CREATE_CHILD: u16 = 2;
/// CREATE_CHILD only: root supervisor creates the isolated application realm.
/// Descendants inherit its execution-memory class; no existing Job is changed.
pub const JOB_CREATE_APPLICATION_REALM: u32 = 1;
/// CREATE_CHILD only: give this new subtree strict W^X even when the parent
/// permits W+X. Mutually exclusive with JOB_CREATE_APPLICATION_REALM.
pub const JOB_CREATE_STRICT_CHILD: u32 = 1 << 1;
pub const JOB_OP_KILL: u16 = 3;
pub const JOB_OP_PROCESS_JOB: u16 = 4;
pub const JOB_OP_DUPLICATE_HANDLE: u16 = 5;
/// Mints a rights-attenuated handle to a job named by id, only if that job lies
/// within the subtree of the authorizing handle. Input `job` is the target id;
/// authority still flows only downward from a handle the caller already holds.
pub const JOB_OP_OPEN_SUBTREE: u16 = 6;
/// Sets counted limits (processes, threads) on the handle's job. Input
/// `limit_mask` selects the dimensions; `JOB_LIMIT_UNSET` means inherit.
pub const JOB_OP_SET_LIMITS: u16 = 7;
pub const JOB_LIMIT_PROCESSES: u32 = 1 << 0;
pub const JOB_LIMIT_THREADS: u32 = 1 << 1;
/// Resident user data pages (4 KiB) of the job and its descendants.
pub const JOB_LIMIT_MEMORY_PAGES: u32 = 1 << 2;
/// No limit on a dimension: the job inherits its parent's.
pub const JOB_LIMIT_UNSET: u64 = u64::MAX;
pub const JOB_RIGHT_INSPECT: u32 = 1 << 0;
pub const JOB_RIGHT_WAIT: u32 = 1 << 1;
pub const JOB_RIGHT_CREATE_JOB: u32 = 1 << 2;
pub const JOB_RIGHT_CREATE_PROCESS: u32 = 1 << 3;
pub const JOB_RIGHT_SET_LIMITS: u32 = 1 << 4;
pub const JOB_RIGHT_SET_POLICY: u32 = 1 << 5;
pub const JOB_RIGHT_KILL: u32 = 1 << 6;
pub const JOB_RIGHT_SET_CRITICAL: u32 = 1 << 7;
pub const JOB_RIGHT_DUPLICATE: u32 = 1 << 8;
pub const JOB_RIGHT_TRANSFER: u32 = 1 << 9;
/// Dedicated Job session accounting authority.
pub const JOB_RIGHT_ACCOUNT_SESSIONS: u32 = 1 << 10;
/// The root job's id. A job id is `(slot << 32) | generation`; only the root
/// has a fixed value; other ids are inspection/census output, not authority.
pub const JOB_ID_ROOT: u64 = 1;
/// Initial root authority in rootd only; not inherited by ordinary new images.
/// This is a bootstrap descriptor convention, not a process/job capacity.
pub const JOB_BOOTSTRAP_ROOT_FD: u64 = 3;
pub const JOB_STATE_LIVE: u32 = 0;
pub const JOB_STATE_KILLING: u32 = 1;
/// Dedicated slow-path Job session accounting ABI. The existing Job broker
/// structure and fast scheduling ABI remain unchanged.
pub const JOB_SESSION_ABI_VERSION: u16 = 2;
pub const JOB_SESSION_OP_INSPECT: u16 = 1;
pub const JOB_SESSION_OP_SET_LIMIT: u16 = 2;
pub const JOB_SESSION_OP_CHARGE: u16 = 3;
pub const JOB_SESSION_OP_RELEASE: u16 = 4;
/// Rootd crash-recovery reconciliation by provider PID, or all providers.
pub const JOB_SESSION_OP_DRAIN: u16 = 5;
/// Direct self-authenticated provider charge (exact live `IPC_SERVICE_VFSD`
/// or `IPC_SERVICE_SESSION_RUNTIME` owner). Reuses `PROCESS_TABLE.session_tokens`
/// and monotonic per-provider nonces, so `rootd`'s crash-drain still reclaims
/// every charge on provider exit without a per-open/per-session `rootd` hop.
pub const JOB_SESSION_OP_PROVIDER_CHARGE: u16 = 6;
/// Direct self-authenticated provider release by kernel-issued charge nonce.
pub const JOB_SESSION_OP_PROVIDER_RELEASE: u16 = 7;

pub const JOB_MEMORY_QOS_ABI_VERSION: u16 = 1;
pub const JOB_MEMORY_QOS_OP_INSPECT: u16 = 1;
pub const JOB_MEMORY_QOS_OP_SET: u16 = 2;
pub const JOB_KMEM_ABI_VERSION: u16 = 1;
pub const JOB_KMEM_OP_INSPECT: u16 = 1;
pub const JOB_KMEM_OP_SET_LIMIT: u16 = 2;
/// Per-class kernel-object byte budgets. `flags` names the class and
/// `process_object_max_bytes` / `usage_process_object_bytes` carry that
/// class's limit and usage (INSPECT_CLASS requires the limit to be zero).
pub const JOB_KMEM_OP_INSPECT_CLASS: u16 = 3;
pub const JOB_KMEM_OP_SET_CLASS_LIMIT: u16 = 4;
/// Slots of a process's dynamic descriptor (handle) table.
pub const JOB_KMEM_CLASS_HANDLE_TABLE: u32 = 1;
/// Reserved queue storage of process-owned IPC endpoints.
pub const JOB_KMEM_CLASS_IPC_ENDPOINT: u32 = 2;
/// Page-table frames of the Job's address spaces.
pub const JOB_KMEM_CLASS_PAGE_TABLE: u32 = 3;
/// Kernel stacks of the Job's user threads.
pub const JOB_KMEM_CLASS_THREAD: u32 = 4;
/// Shared-mapping bookkeeping records.
pub const JOB_KMEM_CLASS_VMA: u32 = 5;
/// Queued synchronous-call messages, billed to the sending Job.
pub const JOB_KMEM_CLASS_IPC_MESSAGE: u32 = 6;
/// App DMA-BUF aperture bytes, billed to the installing Job until reclaim.
pub const JOB_KMEM_CLASS_DEVICE_BUFFER: u32 = 7;
/// Library-cache registry heap, billed to the owning (pager) service Job.
pub const JOB_KMEM_CLASS_LIBRARY_OBJECT: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosJobKmemArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub job_handle: u64,
    /// Exact boxed process-object budget; u64::MAX removes this one limit.
    pub process_object_max_bytes: u64,
    pub usage_process_object_bytes: u64,
    pub object_size_bytes: u64,
    pub job: u64,
    pub reserved: u64,
}


/// Memory.high is an event threshold. Memory.min is an explicit
/// hierarchical OOM victim protection reserve, not allocated memory.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosJobMemoryQosArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub job_handle: u64,
    pub high_pages: u64,
    pub min_pages: u64,
    pub effective_high_pages: u64,
    pub usage_pages: u64,
    pub high_crossings: u64,
    pub reserved: u64,
}


#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosJobSessionArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub job_handle: u64,
    pub client_pid: u64,
    pub job_id: u64,
    pub limit: u64,
    pub effective: u64,
    pub usage: u64,
    pub reserved: u64,
    pub provider_pid: u64,
    pub token: u64,
}
pub const PROC_BROKER_FORMAT_ELF64: u16 = 1;
pub const PROC_BROKER_FORMAT_PE64: u16 = 2;
pub const PROC_BROKER_MAP_READ: u64 = 1 << 0;
pub const PROC_BROKER_MAP_WRITE: u64 = 1 << 1;
pub const PROC_BROKER_MAP_EXEC: u64 = 1 << 2;
pub const PROC_BROKER_MAP_PRIVATE: u64 = 1 << 3;
pub const PROC_BROKER_USER_SPACE_BASE: u64 = 1 << 39;
pub const PROC_BROKER_USER_SPACE_END_EXCLUSIVE: u64 = 2 << 39;
/// The loader chooses a page-aligned stack top in the last GiB of the process
/// window. Ring0 validates and materializes this placement, not its policy.
pub const PROC_BROKER_STACK_ASLR_BYTES: u64 = 1 << 30;
pub const PROC_BROKER_STACK_RESERVE_BYTES: u64 = 256 * 4096;

pub const fn proc_broker_stack_top_valid(top: u64) -> bool {
    top & 4095 == 0
        && top <= PROC_BROKER_USER_SPACE_END_EXCLUSIVE
        && top > PROC_BROKER_USER_SPACE_END_EXCLUSIVE - PROC_BROKER_STACK_ASLR_BYTES
}
pub const PROC_BROKER_DATA_PAYLOAD_CAPACITY: usize = 4096;
pub const PROC_BROKER_BATCH_CAPACITY: usize = 8;
pub const PROC_BROKER_LINUX_INTERP_PATH_CAPACITY: usize = 256;
pub const STORAGE_LIST_PATH_CAPACITY: usize = 64;
pub const STORAGE_FLAG_READONLY: u32 = 1 << 0;
pub const STORAGE_TRANSPORT_DVM_BLOCK: u32 = 4;
pub const LIFECYCLE_DRAIN_MAX_EVENTS: usize = 32;
pub const LIFECYCLE_EVENT_EXIT: u16 = 1;
pub const LIFECYCLE_EVENT_FORK: u16 = 2;
pub const LIFECYCLE_EVENT_EXEC: u16 = 3;
/// A non-last thread of `pid` exited; `tid` names it. Delivered to procd only,
/// on a queue separate from process events so thread churn can never overflow
/// the process-lifecycle queue.
pub const LIFECYCLE_EVENT_THREAD_EXIT: u16 = 4;
/// One or more `LIFECYCLE_EVENT_THREAD_EXIT` events were dropped because the
/// consumer's thread-exit queue was full. Carries no pid/tid; the consumer
/// must reclaim whatever per-thread state it can prove stale on its own.
pub const LIFECYCLE_EVENT_THREAD_EXIT_LOST: u16 = 5;

pub const COMMERCIAL_MAX_PROTOCOL_ABI_VERSION: u16 = 1;
pub const COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY: usize = 32;
pub const COMMERCIAL_MAX_PROTOCOL_PATH_CAPACITY: usize = 256;
pub const COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY: usize = 4096;
pub const COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS: usize = 16;
pub const COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR: u16 = 1;
pub const COMMERCIAL_MAX_PROTOCOL_PROCD: u16 = 2;
pub const COMMERCIAL_MAX_PROTOCOL_LOADERD: u16 = 3;
pub const COMMERCIAL_MAX_PROTOCOL_SYSCALLD: u16 = 4;
pub const COMMERCIAL_MAX_PROTOCOL_VFSD: u16 = 5;
pub const COMMERCIAL_MAX_PROTOCOL_DEVMGRD: u16 = 6;
pub const COMMERCIAL_MAX_PROTOCOL_INPUTD: u16 = 7;
pub const COMMERCIAL_MAX_PROTOCOL_STORAGED: u16 = 8;
pub const COMMERCIAL_MAX_PROTOCOL_NETD: u16 = 9;
// Protocol identity 10 is permanently unassigned.
pub const COMMERCIAL_MAX_PROTOCOL_SESSIOND: u16 = 11;
pub const COMMERCIAL_MAX_PROTOCOL_PAGERD: u16 = 12;
// Protocol identity 13 is permanently unassigned.
pub const COMMERCIAL_MAX_PROTOCOL_CAPABILITY: u16 = 14;
pub const COMMERCIAL_MAX_PROTOCOL_UISERVER: u16 = 15;
pub const COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST: u16 = 1;
pub const COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE: u16 = 2;
pub const COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH: u16 = 3;
pub const COMMERCIAL_MAX_ROOTD_OP_RESTART_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL: u16 = 5;
// Rootd operations 6 and 7 (service capability / service lookup) are retired:
// the kernel decides both from the policy rootd installs through
// `SYS_RUSTOS_SERVICE_POLICY`. The numbers are never reused.
// Supervisor operation 8 (scalar lease query) is retired.
pub const COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL: u16 = 15;
// Supervisor operation 9 (scalar reclaim) is retired. Reclamation is now
// an exact PID, request-id/challenge-bound generated-IDL control operation.
pub const COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL: u16 = 16;
/// Authenticated sessiond asks rootd to charge a token to an exact client
/// process Job. This is slow control IPC, never called on an IPC hot path.
pub const COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE: u16 = 17;
/// Idempotence and exact JobId refunds are owned by rootd's token book.
pub const COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE: u16 = 18;
/// Authenticated exact-incarnation heartbeat, sequenced and fail-closed.
pub const COMMERCIAL_MAX_ROOTD_OP_SERVICE_HEARTBEAT: u16 = 19;
/// Update candidate approval is a control-plane transaction, not image trust.
pub const COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE: u16 = 20;
pub const COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM: u16 = 21;
pub const COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK: u16 = 22;
pub const COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL: u16 = 23;
pub const COMMERCIAL_MAX_ROOTD_OP_UPDATE_INSPECT: u16 = 24;
/// Multi-provider, exact-token client Job funding. Canonical provider frame only.
pub const COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE: u16 = 25;
pub const COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE: u16 = 26;
/// Jobless cancel of an ambiguous provider charge, using the SAME kernel token.
pub const COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL: u16 = 27;
/// Provider ACK of a committed release/cancel. Rootd may compact a settled
/// receipt only after this signal and the kernel's high-water mark remain.
pub const COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK: u16 = 28;
/// Ordered batch of `PROVIDER_RECEIPT_ACK` frames from one provider
/// (payload: `n` canonical IDL 520 frames of exactly `provider_wire::BYTES`
/// each, `1 <= n <= PROVIDER_RECEIPT_ACK_BATCH_MAX_FRAMES`; every `arg` and
/// `path_len` zero). One authorization (the same `ChargeClientSession` slow
/// grant as op 28) covers the batch and every frame is checked exactly as a
/// single op-28 request. A structurally malformed or foreign frame fails the
/// whole request with its errno and applies nothing. On success `value1` = `n`
/// and `value0` bit `i` is set when frame `i` was acknowledged (or was already
/// absent, which op 28 also treats as success); a clear bit means rootd kept
/// that receipt and the provider must keep it queued. An ACK is compaction
/// only: it never charges, refunds, or moves the nonce watermark.
pub const COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH: u16 = 31;
/// Exact live initd registers an endpoint it has granted rootd permission to notify.
pub const COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH: u16 = 32;
/// Exact initd reads/adopts a bounded generation-stamped set of direct leases
/// (component-model lease_snapshot batch wire; all scalar args zero).
pub const COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH: u16 = 36;
/// Upper bound on frames per `PROVIDER_RECEIPT_ACK_BATCH` (the 4 KiB request
/// payload would hold 23; 16 keeps the retired mask and latency bounded).
pub const PROVIDER_RECEIPT_ACK_BATCH_MAX_FRAMES: usize = 16;
/// Store one versioned, service-owned checkpoint record.  Rootd authenticates
/// the current service lease and retains the opaque record across a supervised
/// service restart; it never interprets the service-private value bytes.
pub const COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE: u16 = 10;
/// Return a bounded page of the authenticated service's checkpoint records.
pub const COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN: u16 = 11;
/// Permanently reclaim one exact tombstoned record and all of its tombstoned
/// children. The tombstone itself is the idempotent compaction proof.
pub const COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT: u16 = 12;
/// Wake rootd's sole supervisor receiver after its same-process loader worker
/// publishes a PID/errno result. Only another thread in the live rootd process
/// may issue this operation; it carries no caller-selected result bytes.
pub const COMMERCIAL_MAX_ROOTD_OP_LOADER_WORKER_COMPLETE: u16 = 13;
/// Issue one rootd-authored, kernel-sealed scheduling-context authority for
/// the authenticated caller and exact executable path in this request.
pub const COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT: u16 = 14;
/// Canonical IDL 523: may the calling service act for a personality and
/// namespace on a class of slow request? Decided by rootd's exact-incarnation
/// personality policy; the caller must hold the SpawnProcess slow grant.
pub const COMMERCIAL_MAX_ROOTD_OP_SLOW_REQUEST_AUTHORIZE: u16 = 29;
/// Ordered batch of `SERVICE_CHECKPOINT_MUTATE` records for one service
/// (payload: `[u16 len][IDL record]` frames, `arg0` = service id). One
/// authorization covers the batch; each record is preflighted, journaled and
/// applied strictly in order, exactly as a sequence of single MUTATE calls.
/// Semantics are *committed prefix*: on failure of record `k` the reply carries
/// the errno in `status` and the number of records already committed (journal
/// and DAG) in `value0`; records `k..` were not touched. Success implies
/// `value0 == record count`, `value1` = how many were exact duplicate replays.
pub const COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH: u16 = 30;
/// Upper bound on records per MUTATE_BATCH request (also bounded by the
/// 4 KiB request payload).
pub const SERVICE_CHECKPOINT_BATCH_MAX_RECORDS: usize = 16;
/// Combined open-description commit: `PROVIDER_SESSION_CHARGE` followed by
/// `SERVICE_CHECKPOINT_MUTATE_BATCH` in one rootd IPC.
/// Request: `arg0 = service`, `payload = [provider_wire Frame] || [framed records]`.
/// Reply carries the encoded CHARGE `ack` Frame in `payload` whenever CHARGE
/// succeeded (even if the checkpoint batch returned a partial-prefix error).
pub const COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH: u16 = 33;
/// Combined close-description commit: `SERVICE_CHECKPOINT_MUTATE` (tombstone)
/// followed by `PROVIDER_SESSION_RELEASE`/`CANCEL` in one rootd IPC.
/// Request: `arg0 = service`, `payload = [provider_wire Frame] || [encoded record]`.
/// Reply carries `value0 = record.revision`, and if checkpoint committed while
/// RELEASE/CANCEL failed, sets `value1 = 1` on error so caller does not replay close.
pub const COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE: u16 = 34;
/// IDL-framed exact compaction proofs; `value0` is a per-proof success bitmap.
pub const COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH: u16 = 35;
pub const SERVICE_CHECKPOINT_ABI_VERSION: u16 = 1;
pub const SERVICE_CHECKPOINT_FLAG_TOMBSTONE: u16 = 1 << 0;
pub const SERVICE_CHECKPOINT_VALUE_CAPACITY: usize = 64;
pub const SERVICE_CHECKPOINT_MAX_RECORDS: usize = 32 * 1024;
// Procd operation 1 (process-prepare) is retired. Image admission belongs to
// loaderd and the PROCESS_LOADER-gated broker owns only prepare mechanism.
pub const COMMERCIAL_MAX_PROCD_OP_EXEC_TICKET: u16 = 2;
pub const COMMERCIAL_MAX_PROCD_OP_FORK_PLAN: u16 = 3;
pub const COMMERCIAL_MAX_PROCD_OP_THREAD_PLAN: u16 = 4;
// Procd commercial op 5 (signal-policy) is permanently retired.
pub const COMMERCIAL_MAX_PROCD_OP_WAIT_NAMESPACE: u16 = 6;
pub const COMMERCIAL_MAX_PROCD_OP_SESSION_MEMBERSHIP: u16 = 7;
pub const COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE: u16 = 1;
pub const COMMERCIAL_MAX_LOADERD_OP_ELF_RUNTIME_PLAN: u16 = 2;
pub const COMMERCIAL_MAX_LOADERD_OP_PE_RUNTIME_PLAN: u16 = 3;
pub const COMMERCIAL_MAX_LOADERD_OP_INTERPRETER_PLAN: u16 = 4;
pub const COMMERCIAL_MAX_LOADERD_OP_IMPORT_POLICY: u16 = 5;
pub const COMMERCIAL_MAX_LOADERD_OP_MAP_PLAN: u16 = 6;
pub const COMMERCIAL_MAX_LOADERD_OP_AUXV_PLAN: u16 = 7;
/// Verify a signed release bundle read from a sealed read-only volume file and
/// stage its digest with rootd. `path` is the bundle, `arg0` the service id,
/// `arg1` the release epoch, `arg2` the absolute trial deadline in rootd's
/// monotonic nanoseconds and `arg3` the durable anti-rollback floor. Only the
/// live initd principal may issue it; the keyring is sealed into loaderd.
pub const COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE: u16 = 8;
pub const COMMERCIAL_MAX_SYSCALLD_OP_LINUX_POLICY: u16 = 1;
pub const COMMERCIAL_MAX_SYSCALLD_OP_WIN32_POLICY: u16 = 2;
pub const COMMERCIAL_MAX_SYSCALLD_OP_MM_POLICY: u16 = 3;
pub const COMMERCIAL_MAX_SYSCALLD_OP_CREDS_LIMITS: u16 = 4;
pub const COMMERCIAL_MAX_SYSCALLD_OP_CLOCK_POLICY: u16 = 5;
pub const COMMERCIAL_MAX_SYSCALLD_OP_RANDOM_POLICY: u16 = 6;
pub const COMMERCIAL_MAX_SYSCALLD_OP_COLD_SYSCALL_OFFLOAD: u16 = 7;
pub const COMMERCIAL_MAX_VFSD_OP_MOUNT_GRAPH: u16 = 1;
pub const COMMERCIAL_MAX_VFSD_OP_PATH_RESOLVE: u16 = 2;
pub const COMMERCIAL_MAX_VFSD_OP_FD_TABLE_PLAN: u16 = 3;
pub const COMMERCIAL_MAX_VFSD_OP_DIRECTORY_CURSOR: u16 = 4;
pub const COMMERCIAL_MAX_VFSD_OP_FILE_CURSOR: u16 = 5;
pub const COMMERCIAL_MAX_VFSD_OP_METADATA_POLICY: u16 = 6;
/// Enrol the caller's notify-only endpoint (`arg0`) for boot-volume readiness
/// changes and return the current per-mount ready snapshot: `value0` is the
/// monotonic ready epoch, `value1` the `VFS_MOUNT_READY_*` bits, and the first
/// eight payload bytes (`payload_len == 8`) the mount generation the bits were
/// validated against. Idempotent: enrolling again re-reads the snapshot.
pub const COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH: u16 = 7;
/// The boot volume is mounted at `/` against the current storaged generation.
pub const VFS_MOUNT_READY_ROOT: u64 = 1;
/// The optional second partition is mounted at `/data`.
pub const VFS_MOUNT_READY_DATA: u64 = 2;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_REGISTRY: u16 = 1;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_OPEN: u16 = 2;
pub const COMMERCIAL_MAX_DEVMGRD_OP_IOCTL_AUTHORIZE: u16 = 3;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_MAP: u16 = 4;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_EVENT_SUBSCRIBE: u16 = 5;
/// Retired in inputd ABI v5. Kept as a numeric tombstone so a stale client is
/// rejected instead of being reinterpreted as another operation.
pub const COMMERCIAL_MAX_INPUTD_OP_INPUT_INGEST: u16 = 1;
pub const COMMERCIAL_MAX_INPUTD_OP_INPUT_READER: u16 = 2;
pub const COMMERCIAL_MAX_INPUTD_OP_EVDEV_TRANSLATE: u16 = 3;
pub const COMMERCIAL_MAX_INPUTD_OP_LAYOUT_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_INPUTD_OP_DROP_POLICY: u16 = 5;
pub const COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS: u16 = 6;
// Inputd operation 11 (POINTER_SURFACE_POLICY) is retired.
pub const COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY: u16 = 1;
pub const COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN: u16 = 2;
pub const COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT: u16 = 3;
pub const COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA: u16 = 5;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO: u16 = 8;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ: u16 = 9;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE: u16 = 10;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH: u16 = 11;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK: u16 = 12;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK: u16 = 13;
/// vfsd-only. Enrol the caller's notify-only endpoint (`arg0`) for DVM block
/// readiness changes and return the current proof: `value0` is the proven
/// generation (0 while unproven or revoked) and `value1` the availability
/// sequence, which advances on every publish and revoke so a same-generation
/// recovery is distinguishable from no change. Valid while unready.
pub const COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH: u16 = 14;
/// vfsd-only. Register a sealed write-staging memfd (`arg0 == STORAGED_WRITE_STAGE_BYTES`,
/// 1 transferred memfd fd) for large pipelined `DVM_BLOCK_WRITE_BULK` batches.
pub const COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE: u16 = 15;
pub const STORAGED_WRITE_STAGE_BYTES: usize = 2 * 1024 * 1024;
/// vfsd-only. Register a sealed read-staging memfd (`arg0 == STORAGED_READ_STAGE_BYTES`,
/// 1 transferred memfd fd) so large `DVM_BLOCK_READ_STAGED` reads fill shared
/// memory directly instead of ~60 KiB inline IPC replies.
pub const COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE: u16 = 16;
/// vfsd-only. Read `arg2` blocks starting at `arg1` (generation `arg0`,
/// monotonic deadline `arg3`) into the registered read-staging memfd named by
/// payload `[stage_gen: u64 LE, stage_offset: u64 LE]`.
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED: u16 = 17;
/// Size of one staging slot inside the shared read-staging memfd.
pub const STORAGED_READ_STAGE_SLOT_BYTES: usize = 1024 * 1024;
/// Number of disjoint read-staging slots. Kept at 2 so 4 MiB snapshot windows
/// do not burst 64 × 64 KiB demand reads into `storaged` (`IN_FLIGHT_LIMIT = 54`)
/// and starve sequential read-ahead on the single-FIFO DVM block worker.
pub const STORAGED_READ_STAGE_SLOTS: usize = 2;
/// Total size of the shared read-staging memfd (`SLOTS * SLOT_BYTES`).
pub const STORAGED_READ_STAGE_BYTES: usize =
    STORAGED_READ_STAGE_SLOT_BYTES * STORAGED_READ_STAGE_SLOTS;

/// Maps a staged-read `(offset, len)` pair to its exclusive slot index.
/// Requests must stay inside one slot and start on a slot boundary so
/// concurrent storaged receive threads write only disjoint regions.
pub const fn storaged_read_stage_slot(offset: usize, len: usize) -> Option<usize> {
    if len == 0
        || len > STORAGED_READ_STAGE_SLOT_BYTES
        || !offset.is_multiple_of(STORAGED_READ_STAGE_SLOT_BYTES)
    {
        return None;
    }
    let slot = offset / STORAGED_READ_STAGE_SLOT_BYTES;
    if slot < STORAGED_READ_STAGE_SLOTS {
        Some(slot)
    } else {
        None
    }
}
pub const COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA: u64 = 1 << 0;
/// Grouped non-FUA writeback uses the bulk envelope, `lba=0`, `block_count`
/// as run count, and an interleaved descriptor/data payload.
pub mod storage_write_batch;
/// Fixed bytes preceding `StoragedBulkReadResponse::payload`.
pub const STORAGED_BULK_READ_RESPONSE_HEADER_BYTES: usize = 80;
/// The largest block-aligned read reply that fits in one inline IPC message.
pub const STORAGED_BULK_READ_PAYLOAD_CAPACITY: usize =
    IPC_MAX_INLINE_BYTES - STORAGED_BULK_READ_RESPONSE_HEADER_BYTES;
/// Fixed bytes preceding `StoragedBulkWriteRequest::payload`.
pub const STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES: usize = 80;
/// The largest block-aligned write request that fits in one inline IPC message.
pub const STORAGED_BULK_WRITE_PAYLOAD_CAPACITY: usize =
    IPC_MAX_INLINE_BYTES - STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES;
pub const COMMERCIAL_MAX_NETD_OP_SOCKET_NAMESPACE: u16 = 1;
pub const COMMERCIAL_MAX_NETD_OP_SOCKET_OPTIONS: u16 = 2;
pub const COMMERCIAL_MAX_NETD_OP_ADDRESS_BIND: u16 = 3;
pub const COMMERCIAL_MAX_NETD_OP_ROUTE_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_NETD_OP_PACKET_LEASE: u16 = 5;
pub const COMMERCIAL_MAX_NETD_OP_FD_TRANSFER: u16 = 6;
pub const COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH: u16 = 1;
pub const COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE: u16 = 2;
pub const COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE: u16 = 3;
pub const COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS: u16 = 4;
pub const COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP: u16 = 5;
pub const COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD: u16 = 6;
pub const COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD: u16 = 7;
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ: u64 = 0x100;
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE: u64 = 0x101;
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS: u64 = 0x102;
/// Readiness of the console *graph* - the manager's view of every session's
/// title, state, focus, and produced output - rather than of one session's
/// input.
///
/// # Why the console needs a second readiness subject
/// A console has two independent observers with opposite interests. A shell
/// waits to *read* its own session; a compositor waits for *anything it draws*
/// to change. Only the first had a readiness subject, so the compositor had no
/// edge to wait on and ran a fixed-interval snapshot loop instead - the last
/// timer in the keystroke-to-pixel path. This is the same object-signal shape
/// commercial microkernels use for exactly this problem: Genode's
/// `Terminal::Session::read_avail_sigh`, Zircon's readable signal on a PTY
/// observed through a port, QNX's `ionotify` armed pulse.
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS: u64 = 0x103;
pub const SESSIOND_CONSOLE_READINESS_READY: u64 = 1 << 0;
pub const SESSIOND_CONSOLE_READINESS_LIVE: u64 = 1 << 1;
pub const SESSIOND_CONSOLE_READINESS_MASK: u64 =
    SESSIOND_CONSOLE_READINESS_READY | SESSIOND_CONSOLE_READINESS_LIVE;
/// Wait-set object identity of the console graph.
///
/// Session readiness is published under the session handle, and a live session
/// handle is never zero, so zero is free and unambiguous for the one object
/// that is not a session.
pub const SESSIOND_CONSOLE_GRAPH_OBJECT_ID: u64 = 0;
/// Longest the console broker may hold a graph-readiness reply while the graph
/// has not moved.
///
/// # Why this bound is a correctness invariant
/// Kernel compat issues this query in the `InteractiveControl` class, so it
/// abandons the reply capability after `IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS`.
/// Parking past that would let the broker answer a capability compat had
/// already cancelled, turning every wait into a timeout. Nothing is consumed
/// into this reply, so unlike a parked read a lost answer costs a re-arm
/// rather than lost keystrokes.
///
/// # Why this budget is not the latency
/// It is the re-arm interval of an idle compositor, not the delay before it
/// sees a change. A graph edge answers every parked wait in the pass that
/// produced it, so shell output reaches the screen on the edge; this bound
/// only decides how often a compositor with nothing happening asks again.
pub const SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS: u64 = 80;
const _: () = assert!(
    SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS < crate::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS
);
/// Wait budget, in milliseconds, that a `CONSOLE_ROUTE_READ` caller may park
/// inside the console broker. It travels in the otherwise-unused `arg1` of the
/// console-route request.
///
/// # Why a parked read is not a timeout ABI
/// This is not a public `IPC_CALL` timeout: no Linux ELF or Windows PE caller
/// can reach it. It is the console broker's *reply* schedule for a read that
/// kernel compat already issues on a blocked shell's behalf, and it is the
/// difference between one IPC round trip per keystroke and one per poll tick.
///
/// # Why zero must keep meaning "answer now"
/// Every console-route caller that predates this field leaves `arg1` at its
/// `Default` zero. Zero therefore has to stay the immediate snapshot, or those
/// callers silently acquire a quarter-second stall.
pub const SESSIOND_CONSOLE_READ_WAIT_MAX_MS: u64 = 250;
/// # Why this bound is a correctness invariant, not tuning
/// A parked read consumes the session's input bytes into its reply *before* it
/// can know the reply landed. That is only safe while the caller is still
/// blocked waiting for it. Kernel compat issues console reads in the
/// `BulkData` class, so compat abandons the reply capability after
/// `IPC_BULK_DATA_HARD_LIMIT_MS`. Parking for longer than that would let the
/// broker hand consumed keystrokes to a capability compat had already
/// cancelled - keystrokes that no longer exist anywhere. Keep this strict.
const _: () =
    assert!(SESSIOND_CONSOLE_READ_WAIT_MAX_MS < crate::performance::IPC_BULK_DATA_HARD_LIMIT_MS);
pub const COMMERCIAL_MAX_PAGERD_OP_BACKING_OBJECT: u16 = 1;
pub const COMMERCIAL_MAX_PAGERD_OP_PAGE_CACHE_POLICY: u16 = 2;
pub const COMMERCIAL_MAX_PAGERD_OP_FAULT_RESOLVE: u16 = 3;
pub const COMMERCIAL_MAX_PAGERD_OP_WRITEBACK_POLICY: u16 = 4;
/// Releases the pager's tracking for one exact process range.
///
/// Ring0 frees its own VMA slot on unmap; without this the pager would keep a
/// dead region forever, refuse to re-admit that range as an overlap, and
/// eventually exhaust its table and silently fall back to eager mapping.
pub const COMMERCIAL_MAX_PAGERD_OP_RELEASE_OBJECT: u16 = 5;
/// Narrows the pager's tracked protection over one exact process range.
///
/// `mprotect` on part of a region splits it on ring0's side. The pager answers
/// faults with the protection it holds, so without this notification it keeps
/// the original rights for the narrowed span and the two replicas disagree
/// about what the process may do with a page.
pub const COMMERCIAL_MAX_PAGERD_OP_PROTECT_OBJECT: u16 = 6;
pub const COMMERCIAL_MAX_UISERVER_OP_DISPLAY_READINESS: u16 = 1;
pub const COMMERCIAL_MAX_UISERVER_OP_DISPLAY_METADATA: u16 = 2;
pub const COMMERCIAL_MAX_UISERVER_OP_SURFACE_POLICY: u16 = 3;
pub const COMMERCIAL_MAX_UISERVER_OP_PRESENT_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_UISERVER_OP_TERMINAL_PRESENT_POLICY: u16 = 5;
/// Reports whether a trusted prompt may use the current presentation/input
/// path. A caller may treat the path as trusted only when `value0 == 0`.
pub const COMMERCIAL_MAX_UISERVER_OP_TRUSTED_UI_STATUS: u16 = 6;
pub const UISERVER_TRUSTED_UI_STATUS_UNATTESTED_SCANOUT: u64 = 1 << 0;
pub const UISERVER_TRUSTED_UI_STATUS_UNATTESTED_INPUT: u64 = 1 << 1;
pub const UISERVER_TRUSTED_UI_STATUS_DVM_SCANOUT: u64 = 1 << 2;
pub const COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT: u16 = 1;
pub const COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE: u16 = 2;
pub const COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW: u16 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommercialMaxProtocolHeader {
    pub version: u16,
    pub protocol: u16,
    pub op: u16,
    pub flags: u16,
    pub service_id: u64,
    pub subject_pid: u64,
    pub subject_tid: u64,
    pub ticket: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommercialMaxProtocolDescriptorWire {
    pub protocol: u16,
    pub op: u16,
    pub flags: u32,
    pub service_id: u64,
    pub value0: u64,
    pub value1: u64,
    pub name_len: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub name: [u8; COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommercialMaxCapabilityLeaseWire {
    pub lease_id: u64,
    pub service_id: u64,
    pub subject_pid: u64,
    pub subject_tid: u64,
    pub expires_at_mono_ns: u64,
    pub generation: u64,
    pub label_len: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub label: [u8; COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY],
}

impl Default for CommercialMaxCapabilityLeaseWire {
    fn default() -> Self {
        Self {
            lease_id: 0,
            service_id: 0,
            subject_pid: 0,
            subject_tid: 0,
            expires_at_mono_ns: 0,
            generation: 0,
            label_len: 0,
            reserved0: 0,
            reserved1: 0,
            label: [0; COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY],
        }
    }
}

/// Opaque, rootd-retained service checkpoint record. `(key_hi, key_lo)` is
/// unique inside one service namespace. A non-zero parent makes child records
/// depend on that parent; tombstoning a parent atomically tombstones every
/// child so a partially replayed object cannot be revived. `revision`
/// advances by exactly one and the 128-bit operation id makes retries safe.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceCheckpointRecordWire {
    pub version: u16,
    pub flags: u16,
    pub value_len: u32,
    pub key_hi: u64,
    pub key_lo: u64,
    pub parent_hi: u64,
    pub parent_lo: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub revision: u64,
    pub value: [u8; SERVICE_CHECKPOINT_VALUE_CAPACITY],
}

impl Default for ServiceCheckpointRecordWire {
    fn default() -> Self {
        Self {
            version: SERVICE_CHECKPOINT_ABI_VERSION,
            flags: 0,
            value_len: 0,
            key_hi: 0,
            key_lo: 0,
            parent_hi: 0,
            parent_lo: 0,
            operation_hi: 0,
            operation_lo: 0,
            revision: 0,
            value: [0; SERVICE_CHECKPOINT_VALUE_CAPACITY],
        }
    }
}

pub const CHECKPOINT_JOURNAL_ABI_VERSION: u16 = 2;
pub const CHECKPOINT_JOURNAL_OP_APPEND: u16 = 1;
pub const CHECKPOINT_JOURNAL_OP_READ: u16 = 2;
pub const CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN: u16 = 3;
pub const CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED: u16 = 4;
pub const CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT: u16 = 5;
pub const CHECKPOINT_JOURNAL_RECORD_MUTATE: u16 = 1;
pub const CHECKPOINT_JOURNAL_RECORD_COMPACT: u16 = 2;
/// A complete rootd-owned replay baseline, not an ordinary DAG mutation.
pub const CHECKPOINT_JOURNAL_RECORD_SEED: u16 = 3;
pub const CHECKPOINT_JOURNAL_CAPACITY: usize = 48 * 1024;
pub const CHECKPOINT_JOURNAL_SNAPSHOT_THRESHOLD: usize = 40 * 1024;

/// The journal stays in kernel memory across rootd process restarts. It is
/// not block-device durability and does not survive a machine power cycle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct RustosCheckpointJournalArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub cursor: u64,
    pub next_cursor: u64,
    pub service_id: u64,
    pub record_kind: u16,
    pub done: u16,
    pub reserved: u32,
    /// Current journal change generation. READ starts at cursor=epoch=0;
    /// staged replacement is admitted only against the exact current epoch.
    pub epoch: u64,
    /// Exact staging transaction; assigned by BEGIN and echoed by SEED/COMMIT.
    pub ticket: u64,
    /// Number of records promised at BEGIN; zero for other request kinds.
    pub snapshot_rows: u64,
    pub record: ServiceCheckpointRecordWire,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommercialMaxProtocolRequest {
    pub header: CommercialMaxProtocolHeader,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub path_len: u32,
    pub payload_len: u32,
    pub path: [u8; COMMERCIAL_MAX_PROTOCOL_PATH_CAPACITY],
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for CommercialMaxProtocolRequest {
    fn default() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
                ..CommercialMaxProtocolHeader::default()
            },
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            path_len: 0,
            payload_len: 0,
            path: [0; COMMERCIAL_MAX_PROTOCOL_PATH_CAPACITY],
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

/// `CommercialMaxProtocolHeader::flags` of a storaged DVM block operation
/// selects the target disk (0 is the boot disk). No other operation or
/// protocol has header flags.
pub const COMMERCIAL_MAX_STORAGED_DISK_MASK: u16 = 0x7;
const _: () = assert!(COMMERCIAL_MAX_STORAGED_DISK_MASK as u32 + 1 >= 8);

pub const fn storaged_op_selects_disk(protocol: u16, op: u16) -> bool {
    protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
        && matches!(
            op,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED
        )
}

impl CommercialMaxProtocolHeader {
    /// Target disk of a storaged block operation.
    pub const fn storaged_disk(&self) -> u32 {
        (self.flags & COMMERCIAL_MAX_STORAGED_DISK_MASK) as u32
    }

    /// Select `disk` (at most 7) on a storaged block operation header.
    pub fn set_storaged_disk(&mut self, disk: u32) {
        debug_assert!(disk <= COMMERCIAL_MAX_STORAGED_DISK_MASK as u32);
        self.flags = (self.flags & !COMMERCIAL_MAX_STORAGED_DISK_MASK)
            | (disk as u16 & COMMERCIAL_MAX_STORAGED_DISK_MASK);
    }
}

impl CommercialMaxProtocolRequest {
    /// Validates the transport envelope shared by every commercial protocol.
    /// Protocol and operation-specific fields remain the service's responsibility.
    pub fn has_valid_envelope(&self) -> bool {
        let allowed_flags = if storaged_op_selects_disk(self.header.protocol, self.header.op) {
            COMMERCIAL_MAX_STORAGED_DISK_MASK
        } else {
            0
        };
        self.header.version == COMMERCIAL_MAX_PROTOCOL_ABI_VERSION
            && self.header.flags & !allowed_flags == 0
            && self.path_len as usize <= self.path.len()
            && self.payload_len as usize <= self.payload.len()
    }

    /// Binds caller-controlled subject fields to the identity stamped by the
    /// kernel at receive time. A zero identity is never a wildcard.
    pub fn subject_is_exact_sender(&self, sender_pid: u64, sender_tid: u64) -> bool {
        identity_is_exact_sender(
            self.header.subject_pid,
            self.header.subject_tid,
            sender_pid,
            sender_tid,
        )
    }
}

/// Common zero-trust identity rule for service ingress.
pub const fn identity_is_exact_sender(
    claimed_pid: u64,
    claimed_tid: u64,
    sender_pid: u64,
    sender_tid: u64,
) -> bool {
    claimed_pid != 0 && claimed_tid != 0 && claimed_pid == sender_pid && claimed_tid == sender_tid
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommercialMaxProtocolResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub descriptor_count: u16,
    pub reserved0: u16,
    pub value0: u64,
    pub value1: u64,
    pub capability: CommercialMaxCapabilityLeaseWire,
    pub descriptors: [CommercialMaxProtocolDescriptorWire; COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS],
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for CommercialMaxProtocolResponse {
    fn default() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
                ..CommercialMaxProtocolHeader::default()
            },
            status: 0,
            descriptor_count: 0,
            reserved0: 0,
            value0: 0,
            value1: 0,
            capability: CommercialMaxCapabilityLeaseWire::default(),
            descriptors: [CommercialMaxProtocolDescriptorWire::default();
                COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS],
            payload_len: 0,
            reserved1: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

impl CommercialMaxProtocolResponse {
    /// Validates the transport envelope shared by every commercial protocol.
    /// Operation-specific response fields remain the caller's responsibility.
    pub fn is_valid_envelope_for(&self, request: &CommercialMaxProtocolRequest) -> bool {
        let descriptor_count = usize::from(self.descriptor_count);
        self.header == request.header
            && self.reserved0 == 0
            && self.reserved1 == 0
            && self.payload_len as usize <= self.payload.len()
            && descriptor_count <= self.descriptors.len()
            && self.capability.label_len as usize <= self.capability.label.len()
            && self.capability.reserved0 == 0
            && self.capability.reserved1 == 0
            && !self.descriptors[..descriptor_count]
                .iter()
                .any(|descriptor| {
                    descriptor.name_len as usize > descriptor.name.len()
                        || descriptor.reserved0 != 0
                        || descriptor.reserved1 != 0
                })
    }
}

/// Short rootd checkpoint/provider frames are distinguished from the legacy
/// envelope by their exact wire length. They carry no path, descriptors or capabilities.
/// Only the prefix through the declared payload is transmitted.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RootdCheckpointRequestPrefix {
    pub header: CommercialMaxProtocolHeader,
    pub service: u64,
    pub cursor: u64,
    pub payload_len: u32,
    pub reserved: u32,
}

impl RootdCheckpointRequestPrefix {
    pub const fn standalone_provider_op(op: u16) -> bool {
        matches!(op,
            COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH)
    }

    pub fn allows(header: CommercialMaxProtocolHeader) -> bool {
        header.protocol == COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR
            && (Self::standalone_provider_op(header.op) || matches!(header.op,
                COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN
                | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
                | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE))
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let payload = bytes.get(core::mem::size_of::<Self>()..)?;
        // SAFETY: The preceding length check covers the prefix. Its fields
        // are all integers (any bit pattern is valid); alignment is not required.
        let prefix = unsafe { bytes.as_ptr().cast::<Self>().read_unaligned() };
        (Self::allows(prefix.header)
            && prefix.reserved == 0
            // For standalone accounting the canonical IDL payload, not
            // checkpoint addressing fields, carries the exact ticket.
            && (!Self::standalone_provider_op(prefix.header.op)
                || (prefix.service == 0 && prefix.cursor == 0))
            && checkpoint_frame_len(core::mem::size_of::<Self>(), prefix.payload_len)
                == Some(bytes.len()))
            .then_some((prefix, payload))
    }
}

#[repr(C)]
pub struct RootdCheckpointRequest {
    pub prefix: RootdCheckpointRequestPrefix,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl RootdCheckpointRequest {
    pub fn new(header: CommercialMaxProtocolHeader, service: u64) -> Self {
        Self {
            prefix: RootdCheckpointRequestPrefix {
                header, service, cursor: 0, payload_len: 0, reserved: 0,
            },
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }

    pub fn wire_len(&self) -> Option<usize> {
        checkpoint_frame_len(core::mem::offset_of!(Self, payload), self.prefix.payload_len)
    }
}

#[repr(C)]
pub struct RootdCheckpointResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub payload_len: u32,
    pub value0: u64,
    pub value1: u64,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl RootdCheckpointResponse {
    pub const PREFIX_LEN: usize = core::mem::offset_of!(Self, payload);

    pub fn new(header: CommercialMaxProtocolHeader) -> Self {
        Self {
            header, status: 0, payload_len: 0, value0: 0, value1: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }

    pub fn wire_len(&self) -> Option<usize> {
        checkpoint_frame_len(Self::PREFIX_LEN, self.payload_len)
    }
}

fn checkpoint_frame_len(prefix_len: usize, payload_len: u32) -> Option<usize> {
    let payload_len = payload_len as usize;
    (payload_len <= COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY).then(|| prefix_len + payload_len)
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<CommercialMaxProtocolHeader>() == 40);
    assert!(size_of::<RootdCheckpointRequestPrefix>() == 64);
    assert!(offset_of!(RootdCheckpointRequest, payload) == 64);
    assert!(RootdCheckpointResponse::PREFIX_LEN == 64);
    assert!(size_of::<RootdCheckpointRequest>() < size_of::<CommercialMaxProtocolRequest>());
};

/// Fixed, payload-free ACK for `DVM_BLOCK_WRITE_BULK`, including grouped
/// writes. `value0` is the admitted generation; `value1` is the confirmed
/// byte count (single write) or committed run prefix (group).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StoragedBulkWriteResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub reserved: u32,
    pub value0: u64,
    pub value1: u64,
}

const _: () = assert!(core::mem::size_of::<StoragedBulkWriteResponse>() == 64);

/// Dedicated large reply for storaged reads.
///
/// The request keeps using `CommercialMaxProtocolRequest`; only the response
/// is specialized.  This preserves the generic control ABI while allowing a
/// block-aligned read to use the full inline IPC budget.  Callers must validate
/// every binding field before exposing the payload to a filesystem parser.
#[repr(C)]
pub struct StoragedBulkReadResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub payload_len: u32,
    pub generation: u64,
    pub lba: u64,
    pub block_count: u64,
    pub reserved0: u64,
    pub payload: [u8; STORAGED_BULK_READ_PAYLOAD_CAPACITY],
}

impl StoragedBulkReadResponse {
    /// A const zero value for a response slot. Only the first
    /// `reply_len()` bytes of a slot are ever sent, so bytes past `payload_len`
    /// (stale data of earlier replies) never reach a caller and need no clearing.
    pub const fn zeroed() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: 0,
                protocol: 0,
                op: 0,
                flags: 0,
                service_id: 0,
                subject_pid: 0,
                subject_tid: 0,
                ticket: 0,
            },
            status: 0,
            payload_len: 0,
            generation: 0,
            lba: 0,
            block_count: 0,
            reserved0: 0,
            payload: [0; STORAGED_BULK_READ_PAYLOAD_CAPACITY],
        }
    }

    pub fn is_valid_envelope_for(&self, request: &CommercialMaxProtocolRequest) -> bool {
        self.header == request.header
            && self.reserved0 == 0
            && self.payload_len as usize <= self.payload.len()
    }

    /// Wire length of a reply carrying `payload_len` payload bytes: the fixed
    /// header plus exactly the payload. `None` when it exceeds the capacity.
    pub const fn reply_len_for(payload_len: usize) -> Option<usize> {
        if payload_len <= STORAGED_BULK_READ_PAYLOAD_CAPACITY {
            Some(STORAGED_BULK_READ_RESPONSE_HEADER_BYTES + payload_len)
        } else {
            None
        }
    }

    /// Bytes the service must send for this response (header + `payload_len`).
    pub fn reply_len(&self) -> Option<usize> {
        Self::reply_len_for(self.payload_len as usize)
    }

    /// The payload of a reply that arrived as `received` bytes, or `None` when
    /// `received` is not exactly header + `payload_len`. Bytes of the receive
    /// buffer past `received` are never exposed.
    ///
    /// The caller must still check `is_valid_envelope_for` (and the generation,
    /// LBA and block-count binding) before trusting the payload.
    pub fn payload_of_reply(&self, received: usize) -> Option<&[u8]> {
        if received < STORAGED_BULK_READ_RESPONSE_HEADER_BYTES
            || self.reply_len() != Some(received)
        {
            return None;
        }
        self.payload.get(..self.payload_len as usize)
    }
}

impl Default for StoragedBulkReadResponse {
    fn default() -> Self {
        let mut response = Self::zeroed();
        response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
        response
    }
}

/// Full-inline-IPC write request for `COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK`.
///
/// Mirrors `StoragedBulkReadResponse` so multi-block writes (such as directory/file
/// zero-fill and FAT updates) amortize DVM and IPC round-trips across up to
/// `STORAGED_BULK_WRITE_PAYLOAD_CAPACITY` bytes per call.
#[repr(C)]
pub struct StoragedBulkWriteRequest {
    pub header: CommercialMaxProtocolHeader,
    pub flags: u32,
    pub payload_len: u32,
    pub generation: u64,
    pub lba: u64,
    pub block_count: u64,
    /// `CLOCK_MONOTONIC` instant at which the requester stops waiting, or 0 when
    /// it supplies none. storaged answers `ETIMEDOUT` without writing when the
    /// request is dequeued at or after it, so a write the requester already
    /// abandoned (and may have reported as outcome-unknown) never executes late.
    pub end_ns: u64,
    pub payload: [u8; STORAGED_BULK_WRITE_PAYLOAD_CAPACITY],
}

impl StoragedBulkWriteRequest {
    pub const fn zeroed() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: 0,
                protocol: 0,
                op: 0,
                flags: 0,
                service_id: 0,
                subject_pid: 0,
                subject_tid: 0,
                ticket: 0,
            },
            flags: 0,
            payload_len: 0,
            generation: 0,
            lba: 0,
            block_count: 0,
            end_ns: 0,
            payload: [0; STORAGED_BULK_WRITE_PAYLOAD_CAPACITY],
        }
    }

    pub fn has_valid_shape(&self) -> bool {
        self.header.version == COMMERCIAL_MAX_PROTOCOL_ABI_VERSION
            && self.header.protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
            && self.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK
            && self.header.flags & !COMMERCIAL_MAX_STORAGED_DISK_MASK == 0
            && (if self.flags == storage_write_batch::FLAG {
                self.lba == 0 && (2..=storage_write_batch::MAX_RUNS as u64).contains(&self.block_count)
            } else if self.flags == storage_write_batch::STAGED_FLAG {
                self.lba != 0 && (1..=storage_write_batch::MAX_RUNS as u64).contains(&self.block_count)
            } else {
                (self.flags as u64) & !COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA == 0
            })
            && self.generation != 0
            && self.block_count != 0
            && self.payload_len != 0
            && (self.payload_len as usize) <= self.payload.len()
    }
}

impl StoragedBulkWriteRequest {
    /// Wire length of a request carrying `payload_len` payload bytes: the fixed
    /// header plus exactly the payload. `None` when it exceeds the capacity.
    pub const fn request_len_for(payload_len: usize) -> Option<usize> {
        if payload_len <= STORAGED_BULK_WRITE_PAYLOAD_CAPACITY {
            Some(STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES + payload_len)
        } else {
            None
        }
    }

    /// The payload of a request that arrived as `received` bytes, or `None`
    /// when `received` is not exactly header + `payload_len`. Bytes of the
    /// receive buffer past `received` are never exposed.
    pub fn payload_of_request(&self, received: usize) -> Option<&[u8]> {
        if received < STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES
            || Self::request_len_for(self.payload_len as usize) != Some(received)
        {
            return None;
        }
        self.payload.get(..self.payload_len as usize)
    }
}

impl Default for StoragedBulkWriteRequest {
    fn default() -> Self {
        let mut request = Self::zeroed();
        request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_STORAGED;
        request.header.op = COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK;
        request
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageBlockDescriptorWire {
    pub id: u32,
    pub transport: u32,
    pub flags: u32,
    pub logical_block_size: u32,
    pub start_block: u64,
    pub block_count: u64,
    pub path_len: u32,
    pub reserved0: u32,
    pub path: [u8; STORAGE_LIST_PATH_CAPACITY],
}

impl Default for StorageBlockDescriptorWire {
    fn default() -> Self {
        Self {
            id: 0,
            transport: 0,
            flags: 0,
            logical_block_size: 0,
            start_block: 0,
            block_count: 0,
            path_len: 0,
            reserved0: 0,
            path: [0; STORAGE_LIST_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputStatsWire {
    pub pointer_packet_submits: u64,
    pub read_calls: u64,
    pub read_events: u64,
    pub lock_active: u64,
    pub lock_last_seq: u64,
    pub queued: u64,
    pub dropped_discrete: u64,
    pub dropped_lossy: u64,
    pub flags: u32,
    pub reserved0: u32,
    /// inputd-owned monotonic generation of its policy queue readiness.
    /// Consumers must recheck `queued` after arming a wait token; this value
    /// is never itself treated as proof that an event remains consumable.
    pub readiness_generation: u64,
}

pub const INPUT_STATS_FLAG_PENDING_COALESCED: u32 = 1 << 0;
pub const INPUT_STATS_FLAG_PENDING_POINTER_POSITION: u32 = 1 << 1;
/// Version 5 makes the MSI-X-woken inputd worker the sole transport consumer.
/// Client STATS/READ operations observe only the service-owned policy queue
/// and can no longer advance the DVM ring. The kernel broker transfers only
/// fixed, generation-stamped transport records. Mixed images fail closed at
/// the broker version gate.
pub const INPUTD_IPC_ABI_VERSION: u16 = 7;
pub const INPUTD_IPC_OP_PING: u16 = 1;
pub const INPUTD_IPC_OP_STATS: u16 = 2;
// Operation 3 (AUTHORIZE_READ) was retired in v6. READ is one transaction.
/// Retired in ABI v5; stale requests receive `EINVAL`.
pub const INPUTD_IPC_OP_DRAIN_INGEST: u16 = 4;
pub const INPUTD_IPC_OP_READ: u16 = 5;
// Operation 6 (SET_POINTER_SURFACE) is retired; display geometry belongs to the compositor.
pub const INPUTD_ACCESS_NATIVE: u16 = 1;
pub const INPUTD_ACCESS_EVDEV: u16 = 2;
pub const INPUTD_READ_PAYLOAD_CAPACITY: usize = 32 * 1024;
pub const INPUTD_INGEST_MAX_EVENTS: usize = 256;
pub const INPUTD_DVM_RECORD_BYTES: usize = 32;
pub const INPUTD_DVM_RECORD_FLAG_RESET: u32 = 1 << 0;
pub const INPUTD_READ_FLAG_NONBLOCK: u32 = 1 << 0;
pub const INPUTD_INGRESS_KIND_POINTER_PACKET: u16 = 2;
pub const INPUTD_INGRESS_KIND_POINTER_POSITION: u16 = 3;
/// Linux evdev key transition normalized by an authenticated driver domain.
/// `keyboard.code` is a Linux `KEY_*` value and `keyboard.action` uses the
/// RustOS pressed/released/repeated action constants.
pub const INPUTD_INGRESS_KIND_DVM_LINUX_KEY: u16 = 10;
pub const INPUTD_INGRESS_FLAG_RESET_STATE: u32 = 1 << 0;
/// The ingress packet was normalized by the authenticated Linux driver-domain
/// relay. `inputd` accepts only this authenticated DVM provenance.
pub const INPUTD_INGRESS_FLAG_DVM_SOURCE: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputStatsBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub out_stats_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputKeyboardEventWire {
    pub action: u16,
    pub reserved0: u16,
    pub code: u32,
    pub modifiers: u32,
    pub text: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputPointerPacketWire {
    pub buttons: u8,
    pub reserved0: [u8; 3],
    pub dx: i16,
    pub dy: i16,
    pub wheel_vertical: i16,
    pub wheel_horizontal: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputPointerPositionWire {
    pub buttons: u8,
    pub reserved0: [u8; 3],
    pub x: i32,
    pub y: i32,
    pub wheel_vertical: i16,
    pub wheel_horizontal: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputIngressWire {
    pub kind: u16,
    pub access: u16,
    pub flags: u32,
    pub keyboard: InputKeyboardEventWire,
    pub pointer_packet: InputPointerPacketWire,
    pub pointer_position: InputPointerPositionWire,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputDvmRecordWire {
    /// Kernel-observed generation of the fixed shared-memory transport.
    pub transport_generation: u64,
    pub flags: u32,
    pub len: u16,
    pub reserved0: u16,
    pub bytes: [u8; INPUTD_DVM_RECORD_BYTES],
}

impl Default for InputDvmRecordWire {
    fn default() -> Self {
        Self {
            transport_generation: 0,
            flags: 0,
            len: 0,
            reserved0: 0,
            bytes: [0; INPUTD_DVM_RECORD_BYTES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputIngestBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub out_records_ptr: u64,
    pub out_capacity: u32,
    pub reserved2: u32,
    pub out_count_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub fd: u64,
    pub access: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub requested_len: u64,
    /// One exact kernel-issued READ attempt. Zero for non-READ operations.
    pub read_permit: u64,
}

/// Inputd stages this source prefix in its own memory. The destination,
/// descriptor identity and deadline never come from the daemon.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputdReadCommitArgs {
    pub request: InputdIpcRequest,
    pub source_ptr: u64,
    pub source_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub flags: u32,
    pub approved_len: u64,
    pub stats: InputStatsWire,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputdReadHeader {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub flags: u32,
    /// Already copied into the calling process by the READ commit broker.
    pub copied_len: u32,
}

pub const INPUTD_READ_HEADER_BYTES: usize = core::mem::size_of::<InputdReadHeader>();

impl Default for InputdReadHeader {
    fn default() -> Self {
        Self {
            version: INPUTD_IPC_ABI_VERSION,
            op: INPUTD_IPC_OP_READ,
            status: 0,
            flags: 0,
            copied_len: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecycleEventWire {
    pub event: u16,
    pub reserved0: u16,
    pub exit_status: i32,
    pub pid: u64,
    pub parent_pid: u64,
    pub tid: u64,
}

const _: () = assert!(core::mem::size_of::<LifecycleEventWire>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecycleDrainBrokerArgs {
    pub abi_version: u16,
    /// `LIFECYCLE_BROKER_MODE_*`. Zero (the value every earlier caller sent in
    /// this then-reserved slot) is the drain.
    pub mode: u16,
    pub reserved1: u32,
    pub out_events_ptr: u64,
    pub out_capacity: u32,
    pub reserved2: u32,
    pub out_count_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosBlockBrokerArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub lba: u64,
    pub block_count: u64,
    pub buffer_ptr: u64,
    pub buffer_len: u64,
    pub timeout_ms: u64,
    /// Nonzero expected transport epoch for submissions; zero for other operations.
    pub expected_generation: u64,
    pub ticket: DvmBlockTicketWire,
    pub out_ticket_ptr: u64,
    pub out_info_ptr: u64,
    /// Target disk of INFO and submissions (`0` is the boot disk); zero for
    /// every other operation, which names its disk through its ticket.
    pub disk: u32,
    pub reserved0: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EarlySystemBrokerArgs {
    pub abi_version: u16,
    pub op: u16,
    pub path_len: u32,
    pub offset: u64,
    pub buffer_ptr: u64,
    pub buffer_len: u64,
    pub out_file_len_ptr: u64,
    pub reserved0: u64,
    pub path: [u8; EARLY_SYSTEM_BROKER_PATH_CAPACITY],
}

impl Default for EarlySystemBrokerArgs {
    fn default() -> Self {
        Self {
            abi_version: 0,
            op: 0,
            path_len: 0,
            offset: 0,
            buffer_ptr: 0,
            buffer_len: 0,
            out_file_len_ptr: 0,
            reserved0: 0,
            path: [0; EARLY_SYSTEM_BROKER_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmBlockTicketWire {
    pub generation: u64,
    pub request_id: u64,
    pub data_slot: u32,
    pub reserved0: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmBlockInfoWire {
    pub generation: u64,
    pub capacity_sectors: u64,
    pub features: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub flags: u32,
    /// Disks behind the transport, disk 0 included; the other fields describe
    /// the disk the query named.
    pub disk_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub fd: u64,
    pub dirfd: u64,
    pub remote_id: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    /// Kernel-minted id retained across a bounded retry. Mutating service
    /// operations use it as the replay identity in rootd's checkpoint store.
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub path_len: u32,
    pub payload_len: u32,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
    pub payload: [u8; VFS_IPC_REQUEST_PAYLOAD_CAPACITY],
}

impl VfsIpcRequest {
    pub const fn wants_exact_control_reply(&self) -> bool {
        // Legacy netd-delegated MKNOD uses arg3 for the caller's cwd
        // identity, not as a framing selector.
        if self.op == VFS_IPC_OP_MKNOD && self.flags & VFS_REQUEST_FLAG_NETD_SOCKET_NODE != 0 {
            return false;
        }
        if vfs_metadata_allows_exact_reply(self.op) {
            self.arg3 == VFS_METADATA_REPLY_EXACT
        } else {
            vfs_exact_control_reply_len(self.op, 0).is_some()
        }
    }

    pub fn wants_small_read_reply(&self) -> bool {
        self.op == VFS_IPC_OP_PREAD64
            && self.flags == VFS_PREAD_FLAG_SMALL_REPLY
            && (1..=VFS_SMALL_READ_MAX_BYTES as u64).contains(&self.arg1)
    }

    /// Checks only the additional framing; the normal VFS request and sender
    /// validation still applies before any side effect.
    pub fn large_write_shape(&self, data_len: usize) -> bool {
        ((self.op == VFS_IPC_OP_WRITE && self.flags == VFS_WRITE_FLAG_CURSOR_SYNC)
            || (self.op == VFS_IPC_OP_PWRITE64 && self.flags == 0))
            && self.path_len == 0
            && self.payload_len == 0
            && self.arg1 == data_len as u64
            && (VFS_LARGE_WRITE_MIN_BYTES..=VFS_LARGE_WRITE_MAX_BYTES).contains(&data_len)
            && data_len.is_multiple_of(VFS_LARGE_WRITE_GRANULE_BYTES)
    }
}

impl Default for VfsIpcRequest {
    fn default() -> Self {
        Self {
            version: VFS_IPC_ABI_VERSION,
            op: VFS_IPC_OP_OPENAT,
            flags: 0,
            pid: 0,
            tid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            fd: 0,
            dirfd: 0,
            remote_id: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            operation_hi: 0,
            operation_lo: 0,
            path_len: 0,
            payload_len: 0,
            path: [0; VFS_IPC_PATH_CAPACITY],
            payload: [0; VFS_IPC_REQUEST_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub handle_kind: u16,
    /// `VFS_REPLY_FLAG_*`; every other bit must be zero.
    pub reply_flags: u16,
    pub payload_len: u32,
    pub remote_id: u64,
    pub value: u64,
    pub aux: u64,
    pub payload: [u8; VFS_IPC_PAYLOAD_CAPACITY],
}

/// Set by `vfsd` on a `STATX`/`NEWFSTATAT`/`ACCESS`/`READLINKAT`/path-`STATFS` reply (success
/// or error) for an absolute path whose answer depends only on the request's
/// path, flags, arguments and credentials (never a `/proc`, `/sys` or socket
/// node). The kernel may then reuse it until a VFS mutation intervenes.
pub const VFS_REPLY_FLAG_PATH_CACHEABLE: u16 = 1;
/// Set by `vfsd` on a positioned `GETDENTS64` reply served from an unfiltered,
/// complete directory-cache snapshot that reached EOF (`aux` is the EOF
/// cookie). The kernel may answer a subsequent read at that exact cookie under
/// the same coherence stamp with `0` without issuing an IPC hop.
pub const VFS_REPLY_FLAG_DIR_EOF: u16 = 1 << 1;

/// Only these metadata requests assign `arg3` to reply format negotiation.
pub const fn vfs_metadata_allows_exact_reply(op: u16) -> bool {
    matches!(op, VFS_IPC_OP_FSTAT | VFS_IPC_OP_NEWFSTATAT | VFS_IPC_OP_STATX
        | VFS_IPC_OP_STATFS | VFS_IPC_OP_READLINKAT | VFS_IPC_OP_ACCESS | VFS_IPC_OP_FILE_LOCK
        | VFS_IPC_OP_MKNOD | VFS_IPC_OP_UNIX_SOCKET_LOOKUP | VFS_IPC_OP_UNIX_SOCKET_ROLLBACK)
}

/// Exact frames carry only the ordinary header and declared payload. Errors
/// send no payload; the consumer still validates the operation's success result.

pub const fn vfs_exact_control_reply_len(op: u16, payload_len: u32) -> Option<usize> {
    let len = payload_len as usize;
    let valid = match op {
        VFS_IPC_OP_OPENAT => len <= VFS_IPC_PATH_CAPACITY,
        VFS_IPC_OP_GETDENTS64 | VFS_IPC_OP_READLINKAT | VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL => {
            len <= VFS_IPC_PAYLOAD_CAPACITY
        }
        VFS_IPC_OP_FSTAT | VFS_IPC_OP_NEWFSTATAT => len == 0 || len == LINUX_STAT_SIZE,
        VFS_IPC_OP_STATX => len == 0 || len == LINUX_STATX_SIZE,
        VFS_IPC_OP_STATFS => len == 0 || len == VfsStatFsWire::WIRE_BYTES,
        VFS_IPC_OP_FILE_LOCK => len == 0 || len == VfsFileLockWire::WIRE_BYTES,
        VFS_IPC_OP_CLOSE | VFS_IPC_OP_CHECKPOINT_ACK | VFS_IPC_OP_CHECKPOINT_ACK_BATCH
        | VFS_IPC_OP_WRITE | VFS_IPC_OP_PWRITE64
        | VFS_IPC_OP_FSYNC | VFS_IPC_OP_LSEEK | VFS_IPC_OP_ACCESS | VFS_IPC_OP_MKNOD
        | VFS_IPC_OP_UNIX_SOCKET_LOOKUP | VFS_IPC_OP_UNIX_SOCKET_ROLLBACK => len == 0,
        _ => false,
    };
    if valid { Some(VFS_IPC_RESPONSE_HEADER_BYTES + len) } else { None }
}

/// Borrow a small read's actual bytes directly from the IPC receive buffer.
pub fn decode_vfs_small_read(bytes: &[u8], wanted: u64) -> Option<(i32, &[u8])> {
    use core::mem::offset_of;
    let (head, data) = bytes.split_at_checked(VFS_IPC_RESPONSE_HEADER_BYTES)?;
    let field = |offset: usize, n: usize| &head[offset..offset + n];
    let version = u16::from_ne_bytes(field(offset_of!(VfsIpcResponse, version), 2).try_into().ok()?);
    let op = u16::from_ne_bytes(field(offset_of!(VfsIpcResponse, op), 2).try_into().ok()?);
    let status = i32::from_ne_bytes(field(offset_of!(VfsIpcResponse, status), 4).try_into().ok()?);
    let reserved = u16::from_ne_bytes(field(offset_of!(VfsIpcResponse, reply_flags), 2).try_into().ok()?);
    let len = u32::from_ne_bytes(field(offset_of!(VfsIpcResponse, payload_len), 4).try_into().ok()?) as usize;
    let value = u64::from_ne_bytes(field(offset_of!(VfsIpcResponse, value), 8).try_into().ok()?);
    (version == VFS_IPC_ABI_VERSION && op == VFS_IPC_OP_PREAD64 && reserved == 0
        && len == data.len() && len <= VFS_SMALL_READ_MAX_BYTES && len as u64 <= wanted
        && if status == 0 { value == len as u64 } else { data.is_empty() })
        .then_some((status, data))
}

impl Default for VfsIpcResponse {
    fn default() -> Self {
        Self {
            version: VFS_IPC_ABI_VERSION,
            op: VFS_IPC_OP_OPENAT,
            status: 0,
            handle_kind: 0,
            reply_flags: 0,
            payload_len: 0,
            remote_id: 0,
            value: 0,
            aux: 0,
            payload: [0; VFS_IPC_PAYLOAD_CAPACITY],
        }
    }
}

/// Compact 32-byte reply for `VFS_IPC_OP_BULK_READ` (omits the 64 KiB inline payload).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfsBulkReadResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub bytes_read: u64,
    pub file_len: u64,
    pub reserved0: u64,
}

impl VfsBulkReadResponse {
    pub const WIRE_BYTES: usize = 32;

    pub const fn to_bytes(self) -> [u8; Self::WIRE_BYTES] {
        let v = self.version.to_le_bytes();
        let o = self.op.to_le_bytes();
        let s = self.status.to_le_bytes();
        let b = self.bytes_read.to_le_bytes();
        let f = self.file_len.to_le_bytes();
        let r = self.reserved0.to_le_bytes();
        [
            v[0], v[1], o[0], o[1], s[0], s[1], s[2], s[3],
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7],
            r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
        ]
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        Some(Self {
            version: u16::from_le_bytes([bytes[0], bytes[1]]),
            op: u16::from_le_bytes([bytes[2], bytes[3]]),
            status: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            bytes_read: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11],
                bytes[12], bytes[13], bytes[14], bytes[15],
            ]),
            file_len: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19],
                bytes[20], bytes[21], bytes[22], bytes[23],
            ]),
            reserved0: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27],
                bytes[28], bytes[29], bytes[30], bytes[31],
            ]),
        })
    }
}

/// Fixed-width little-endian `statfs` wire payload carried by `VFS_IPC_OP_STATFS`,
/// matching x86_64 Linux `struct statfs` (`120` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfsStatFsWire {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

impl VfsStatFsWire {
    pub const WIRE_BYTES: usize = 120;

    pub fn to_bytes(self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0_u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.f_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.f_bsize.to_le_bytes());
        out[16..24].copy_from_slice(&self.f_blocks.to_le_bytes());
        out[24..32].copy_from_slice(&self.f_bfree.to_le_bytes());
        out[32..40].copy_from_slice(&self.f_bavail.to_le_bytes());
        out[40..48].copy_from_slice(&self.f_files.to_le_bytes());
        out[48..56].copy_from_slice(&self.f_ffree.to_le_bytes());
        out[56..60].copy_from_slice(&self.f_fsid[0].to_le_bytes());
        out[60..64].copy_from_slice(&self.f_fsid[1].to_le_bytes());
        out[64..72].copy_from_slice(&self.f_namelen.to_le_bytes());
        out[72..80].copy_from_slice(&self.f_frsize.to_le_bytes());
        out[80..88].copy_from_slice(&self.f_flags.to_le_bytes());
        for (i, spare) in self.f_spare.iter().enumerate() {
            let start = 88 + i * 8;
            out[start..start + 8].copy_from_slice(&spare.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let i64_at = |offset: usize| -> i64 {
            let mut buf = [0_u8; 8];
            buf.copy_from_slice(&bytes[offset..offset + 8]);
            i64::from_le_bytes(buf)
        };
        let u64_at = |offset: usize| -> u64 {
            let mut buf = [0_u8; 8];
            buf.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(buf)
        };
        let i32_at = |offset: usize| -> i32 {
            let mut buf = [0_u8; 4];
            buf.copy_from_slice(&bytes[offset..offset + 4]);
            i32::from_le_bytes(buf)
        };
        Some(Self {
            f_type: i64_at(0),
            f_bsize: i64_at(8),
            f_blocks: u64_at(16),
            f_bfree: u64_at(24),
            f_bavail: u64_at(32),
            f_files: u64_at(40),
            f_ffree: u64_at(48),
            f_fsid: [i32_at(56), i32_at(60)],
            f_namelen: i64_at(64),
            f_frsize: i64_at(72),
            f_flags: i64_at(80),
            f_spare: [i64_at(88), i64_at(96), i64_at(104), i64_at(112)],
        })
    }
}

/// Encodes two VFS paths (`u16 first_len` LE, `u16 second_len` LE, `first`, `second`)
/// into a `VfsIpcRequest` payload buffer for two-path operations such as
/// `VFS_IPC_OP_RENAMEAT2` and `VFS_IPC_OP_SYMLINKAT`.
///
/// Returns the encoded byte length (`<= VFS_IPC_REQUEST_PAYLOAD_CAPACITY`), or
/// `None` if either path exceeds `VFS_IPC_PATH_CAPACITY` or the combined payload
/// exceeds `VFS_IPC_REQUEST_PAYLOAD_CAPACITY` or `out.len()`.
pub fn encode_two_path_payload(first: &[u8], second: &[u8], out: &mut [u8]) -> Option<usize> {
    if first.len() > VFS_IPC_PATH_CAPACITY || second.len() > VFS_IPC_PATH_CAPACITY {
        return None;
    }
    let first_len = u16::try_from(first.len()).ok()?;
    let second_len = u16::try_from(second.len()).ok()?;
    let total = 4usize.checked_add(first.len())?.checked_add(second.len())?;
    if total > VFS_IPC_REQUEST_PAYLOAD_CAPACITY || total > out.len() {
        return None;
    }
    out[0..2].copy_from_slice(&first_len.to_le_bytes());
    out[2..4].copy_from_slice(&second_len.to_le_bytes());
    let mid = 4 + first.len();
    out[4..mid].copy_from_slice(first);
    out[mid..total].copy_from_slice(second);
    Some(total)
}

/// Decodes a two-path payload produced by [`encode_two_path_payload`].
///
/// Requires `payload.len() <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY`, both lengths
/// `<= VFS_IPC_PATH_CAPACITY`, and `4 + first_len + second_len == payload.len()`.
pub fn decode_two_path_payload(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    if payload.len() < 4 || payload.len() > VFS_IPC_REQUEST_PAYLOAD_CAPACITY {
        return None;
    }
    let first_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let second_len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    if first_len > VFS_IPC_PATH_CAPACITY || second_len > VFS_IPC_PATH_CAPACITY {
        return None;
    }
    let total = 4usize.checked_add(first_len)?.checked_add(second_len)?;
    if total != payload.len() {
        return None;
    }
    let mid = 4 + first_len;
    Some((&payload[4..mid], &payload[mid..]))
}

#[cfg(kani)]
mod vfs_payload_verification {
    use super::*;

    /// A two-path payload is admitted only when its two declared lengths are
    /// bounded and tile the buffer exactly, and the returned slices are the
    /// bytes the lengths name: no declared length can read past the payload.
    #[kani::proof]
    fn two_path_payload_decodes_only_an_exact_bounded_tiling() {
        let bytes: [u8; VFS_IPC_REQUEST_PAYLOAD_CAPACITY + 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let payload = &bytes[..len];
        let decoded = decode_two_path_payload(payload);
        kani::cover!(decoded.is_some());
        kani::cover!(decoded.is_none() && len >= 4 && len <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
        kani::cover!(len > VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
        if len > VFS_IPC_REQUEST_PAYLOAD_CAPACITY || len < 4 {
            assert!(decoded.is_none());
        }
        if let Some((first, second)) = decoded {
            let first_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
            let second_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
            assert!(len >= 4 && len <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
            assert!(first.len() == first_len && second.len() == second_len);
            assert!(first_len <= VFS_IPC_PATH_CAPACITY && second_len <= VFS_IPC_PATH_CAPACITY);
            assert!(4 + first_len + second_len == len);
            assert!(first.as_ptr() == payload[4..].as_ptr());
        }
    }

    /// Encode then decode returns the same two paths, and an encode that
    /// succeeded wrote exactly the length it reported inside `out`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn two_path_payload_round_trips_and_never_writes_past_the_reported_length() {
        let first_bytes: [u8; 3] = kani::any();
        let second_bytes: [u8; 3] = kani::any();
        let first_len: usize = kani::any();
        let second_len: usize = kani::any();
        kani::assume(first_len <= 3 && second_len <= 3);
        let first = &first_bytes[..first_len];
        let second = &second_bytes[..second_len];
        let mut out = [0xA5_u8; 10];
        let out_len: usize = kani::any();
        kani::assume(out_len <= out.len());
        let encoded = encode_two_path_payload(first, second, &mut out[..out_len]);
        kani::cover!(encoded.is_some());
        kani::cover!(encoded.is_none());
        match encoded {
            Some(total) => {
                assert!(total == 4 + first_len + second_len && total <= out_len);
                let Some((a, b)) = decode_two_path_payload(&out[..total]) else {
                    panic!("an encoded payload must decode");
                };
                assert!(a.len() == first_len && b.len() == second_len);
                let mut index = 0;
                while index < first_len {
                    assert!(a[index] == first[index]);
                    index += 1;
                }
                let mut index = 0;
                while index < second_len {
                    assert!(b[index] == second[index]);
                    index += 1;
                }
                // Bytes beyond the reported length are untouched.
                let mut index = total;
                while index < out.len() {
                    assert!(out[index] == 0xA5);
                    index += 1;
                }
            }
            None => assert!(4 + first_len + second_len > out_len),
        }
    }

    /// An exact control reply is admitted only for an operation whose payload
    /// the table bounds, and the admitted frame always fits the response
    /// payload buffer it will be copied into.
    #[kani::proof]
    fn exact_control_reply_length_is_per_operation_and_fits_the_response_buffer() {
        let op: u16 = kani::any();
        let payload_len: u32 = kani::any();
        let frame = vfs_exact_control_reply_len(op, payload_len);
        kani::cover!(frame.is_some());
        kani::cover!(frame.is_none());
        if let Some(total) = frame {
            assert!(total == VFS_IPC_RESPONSE_HEADER_BYTES + payload_len as usize);
            assert!(payload_len as usize <= VFS_IPC_PAYLOAD_CAPACITY);
            if matches!(op, VFS_IPC_OP_CLOSE | VFS_IPC_OP_WRITE | VFS_IPC_OP_PWRITE64 | VFS_IPC_OP_FSYNC | VFS_IPC_OP_LSEEK | VFS_IPC_OP_ACCESS) {
                assert!(payload_len == 0);
            }
            if op == VFS_IPC_OP_OPENAT {
                assert!(payload_len as usize <= VFS_IPC_PATH_CAPACITY);
            }
            if op == VFS_IPC_OP_FSTAT || op == VFS_IPC_OP_NEWFSTATAT {
                assert!(payload_len == 0 || payload_len as usize == LINUX_STAT_SIZE);
            }
        }
        if payload_len as usize > VFS_IPC_PAYLOAD_CAPACITY {
            assert!(frame.is_none());
        }
    }

    /// A small read reply borrows its bytes only from an exact, well-framed
    /// response: version, operation, zero reserved, declared length equal to
    /// the bytes present and no more than was requested, and a success value
    /// that equals the length.
    #[kani::proof]
    fn small_read_reply_is_borrowed_only_from_an_exact_frame() {
        let bytes: [u8; VFS_IPC_RESPONSE_HEADER_BYTES + 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let wanted: u64 = kani::any();
        let reply = decode_vfs_small_read(&bytes[..len], wanted);
        kani::cover!(reply.is_some());
        kani::cover!(reply.is_none() && len >= VFS_IPC_RESPONSE_HEADER_BYTES);
        if let Some((status, data)) = reply {
            assert!(len >= VFS_IPC_RESPONSE_HEADER_BYTES);
            assert!(data.len() == len - VFS_IPC_RESPONSE_HEADER_BYTES);
            assert!(data.len() as u64 <= wanted && data.len() <= VFS_SMALL_READ_MAX_BYTES);
            assert!(status != 0 || data.len() < 5);
            if status != 0 {
                assert!(data.is_empty());
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosDeviceIoctlBrokerArgs {
    pub process_id: u64,
    pub fd: u64,
    pub request: u64,
    pub arg: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosDeviceOpenBrokerArgs {
    pub abi_version: u16,
    pub device_id: u16,
    pub access: u16,
    pub reserved0: u16,
    pub rights: u64,
    pub open_flags: u64,
    pub reserved1: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdNodeEntry {
    pub name_len: u16,
    pub kind: u16,
    pub reserved0: u32,
    pub name: [u8; DEVMGRD_NAME_CAPACITY],
}

impl Default for DevmgrdNodeEntry {
    fn default() -> Self {
        Self {
            name_len: 0,
            kind: DEVMGRD_NODE_KIND_NONE,
            reserved0: 0,
            name: [0; DEVMGRD_NAME_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub path_len: u32,
    pub reserved0: u32,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
}

impl Default for DevmgrdIpcRequest {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_LOOKUP,
            flags: 0,
            path_len: 0,
            reserved0: 0,
            path: [0; VFS_IPC_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub kind: u16,
    pub reserved0: u16,
    pub entry_count: u32,
    pub entries: [DevmgrdNodeEntry; DEVMGRD_MAX_DIR_ENTRIES],
}

impl Default for DevmgrdIpcResponse {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_LOOKUP,
            status: 0,
            kind: DEVMGRD_NODE_KIND_NONE,
            reserved0: 0,
            entry_count: 0,
            entries: [DevmgrdNodeEntry::default(); DEVMGRD_MAX_DIR_ENTRIES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdDeviceOpenRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub open_flags: u64,
    pub access: u16,
    pub reserved0: u16,
    pub path_len: u32,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
}

impl Default for DevmgrdDeviceOpenRequest {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_OPEN,
            flags: 0,
            pid: 0,
            tid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            open_flags: 0,
            access: 0,
            reserved0: 0,
            path_len: 0,
            path: [0; VFS_IPC_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DevmgrdDeviceOpenResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub device_id: u16,
    pub access: u16,
    pub reserved0: u32,
    pub rights: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdDeviceIoctlRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub fd: u64,
    pub request: u64,
    pub arg: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub reserved0: u64,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for DevmgrdDeviceIoctlRequest {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            flags: 0,
            pid: 0,
            tid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            fd: 0,
            request: 0,
            arg: 0,
            payload_len: 0,
            reserved1: 0,
            reserved0: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdDeviceIoctlResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub value: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub reserved0: u64,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for DevmgrdDeviceIoctlResponse {
    fn default() -> Self {
        Self {
            version: 0,
            op: 0,
            status: 0,
            value: 0,
            payload_len: 0,
            reserved1: 0,
            reserved0: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreServiceLeaseWire {
    pub service_id: u64,
    pub pid: u64,
    pub restart_budget: u32,
    pub backoff_ms: u32,
    pub state: u16,
    pub reserved0: u16,
    pub exit_status: i32,
    pub exec_path_len: u32,
    pub reserved1: u32,
    pub exec_path: [u8; ROOTD_EXEC_PATH_CAPACITY],
}

impl Default for CoreServiceLeaseWire {
    fn default() -> Self {
        Self {
            service_id: 0,
            pid: 0,
            restart_budget: 0,
            backoff_ms: 0,
            state: ROOTD_LEASE_STATE_EMPTY,
            reserved0: 0,
            exit_status: 0,
            exec_path_len: 0,
            reserved1: 0,
            exec_path: [0; ROOTD_EXEC_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosNetBrokerArgs {
    pub process_id: u64,
    pub op: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
}

/// Versioned, address-free payload for
/// [`NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION`].
///
/// `reply_cap` is the exact live endpoint reply received by netd, while
/// `caller_pid` is the process that will take the descriptor.  The outer
/// broker record names the same caller and points to this record through
/// `arg0`; all remaining outer arguments stay zero.  This prevents a service
/// from publishing a socket into an arbitrary process or from reusing a
/// reply capability for a different caller.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetBrokerPrepareSocketPublication {
    pub version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub reply_cap: u64,
    pub caller_pid: u64,
    pub socket_token: u64,
    pub domain: u64,
    pub socket_type: u64,
    pub protocol: u64,
    pub reserved2: u64,
    pub reserved3: u64,
    pub operation: u64,
    pub reserved4: u64,
    pub reserved5: u64,
}

// These are the fixed x86_64 Linux socket ABI values carried by this wire.
// `syscall` is also compiled without the optional Linux state module, so keep
// the shape predicate available there and verify the values against that
// module whenever the compatibility feature is selected.
const NET_BROKER_PUBLICATION_AF_INET: u64 = 2;
const NET_BROKER_PUBLICATION_AF_INET6: u64 = 10;
const NET_BROKER_PUBLICATION_SOCK_STREAM: u64 = 1;
const NET_BROKER_PUBLICATION_SOCK_DGRAM: u64 = 2;
/// `AF_NETLINK`/`SOCK_RAW` or `SOCK_DGRAM`: published sockets that netd owns in Ring3.
pub const NET_BROKER_PUBLICATION_AF_NETLINK: u64 = 16;
pub const NET_BROKER_PUBLICATION_SOCK_RAW: u64 = 3;
const NET_BROKER_PUBLICATION_SOCK_TYPE_MASK: u64 = 0xf;
const NET_BROKER_PUBLICATION_SOCK_NONBLOCK: u64 = 0o4000;
const NET_BROKER_PUBLICATION_SOCK_CLOEXEC: u64 = 0o2000000;
const NET_BROKER_PUBLICATION_ALLOWED_SOCKET_FLAGS: u64 =
    NET_BROKER_PUBLICATION_SOCK_NONBLOCK | NET_BROKER_PUBLICATION_SOCK_CLOEXEC;

#[cfg(feature = "linux-compat-state")]
const _: () = {
    assert!(NET_BROKER_PUBLICATION_AF_INET == crate::linux::AF_INET);
    assert!(NET_BROKER_PUBLICATION_AF_INET6 == crate::linux::AF_INET6);
    assert!(NET_BROKER_PUBLICATION_SOCK_STREAM == crate::linux::SOCK_STREAM);
    assert!(NET_BROKER_PUBLICATION_SOCK_DGRAM == crate::linux::SOCK_DGRAM);
    assert!(NET_BROKER_PUBLICATION_SOCK_TYPE_MASK == crate::linux::SOCK_TYPE_MASK);
    assert!(NET_BROKER_PUBLICATION_SOCK_NONBLOCK == crate::linux::SOCK_NONBLOCK);
    assert!(NET_BROKER_PUBLICATION_SOCK_CLOEXEC == crate::linux::SOCK_CLOEXEC);
};

/// Closed, non-raw IPv4/IPv6 socket envelope shared by publication and handle admission.
/// Datagram ICMP permits echo only; netd enforces the packet policy in Ring3.
pub const fn net_broker_inet_socket_shape_valid(domain: u64, socket_type: u64, protocol: u64) -> bool {
    let base_type = socket_type & NET_BROKER_PUBLICATION_SOCK_TYPE_MASK;
    (domain == NET_BROKER_PUBLICATION_AF_INET || domain == NET_BROKER_PUBLICATION_AF_INET6)
        && socket_type & !(NET_BROKER_PUBLICATION_SOCK_TYPE_MASK | NET_BROKER_PUBLICATION_ALLOWED_SOCKET_FLAGS) == 0
        && match base_type {
            NET_BROKER_PUBLICATION_SOCK_STREAM => protocol == 0 || protocol == 6,
            NET_BROKER_PUBLICATION_SOCK_DGRAM => protocol == 0 || protocol == 17 || protocol == 1,
            _ => false,
        }
}

/// `AF_NETLINK` `NETLINK_ROUTE` (protocol 0) or `NETLINK_KOBJECT_UEVENT` (protocol 15) over
/// `SOCK_RAW` or `SOCK_DGRAM`. Other netlink families are refused with `EPROTONOSUPPORT` by netd.
pub const fn net_broker_netlink_socket_shape_valid(domain:u64, socket_type:u64, protocol:u64)->bool {
    domain == NET_BROKER_PUBLICATION_AF_NETLINK
        && (protocol == 0 || protocol == 15)
        && match socket_type & NET_BROKER_PUBLICATION_SOCK_TYPE_MASK {
            NET_BROKER_PUBLICATION_SOCK_RAW | NET_BROKER_PUBLICATION_SOCK_DGRAM => true,
            _ => false,
        }
        && socket_type & !NET_BROKER_PUBLICATION_SOCK_TYPE_MASK & !NET_BROKER_PUBLICATION_ALLOWED_SOCKET_FLAGS == 0
}

/// Intrinsic shape of one reply-bound socket publication.
/// The broker separately binds caller identity and the exact live reply owner.
pub const fn net_broker_socket_publication_shape_valid(
    publication: &NetBrokerPrepareSocketPublication,
) -> bool {
    publication.version == NET_BROKER_SOCKET_PUBLICATION_VERSION
        && publication.reserved0 == 0
        && publication.reserved1 == 0
        && publication.reserved2 == 0
        && publication.reserved3 == 0
        && publication.reserved4 == 0
        && publication.reserved5 == 0
        && publication.reply_cap != 0
        && publication.caller_pid != 0
        && publication.socket_token != 0
        && publication.operation == SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64
        && (net_broker_inet_socket_shape_valid(publication.domain, publication.socket_type, publication.protocol)
            || net_broker_netlink_socket_shape_valid(publication.domain, publication.socket_type, publication.protocol))
}

/// Additional shape of the seeded prepare operation. The base reply-bound
/// descriptor shape and live authority must also be checked separately.
pub const fn net_broker_socket_seed_valid(
    publication: &NetBrokerPrepareSocketPublication, generation: u64,
) -> bool {
    generation != 0 && generation >> 63 == 0
        && net_broker_inet_socket_shape_valid(
            publication.domain, publication.socket_type, publication.protocol)
        && publication.protocol != 1 // ICMP remains on the legacy path.
}

#[cfg(kani)]
mod net_broker_socket_publication_verification {
    use super::*;
    fn arbitrary_publication()->NetBrokerPrepareSocketPublication {
        NetBrokerPrepareSocketPublication {
            version:kani::any(), reserved0:kani::any(), reserved1:kani::any(),
            reply_cap:kani::any(), caller_pid:kani::any(), socket_token:kani::any(),
            domain:kani::any(), socket_type:kani::any(), protocol:kani::any(),
            reserved2:kani::any(), reserved3:kani::any(), operation:kani::any(),
            reserved4:kani::any(), reserved5:kani::any(),
        }
    }
    #[kani::proof]
    fn accepted_socket_publication_has_every_exact_intrinsic_property() {
        let p=arbitrary_publication();
        let accepted=net_broker_socket_publication_shape_valid(&p);
        kani::cover!(accepted);
        if accepted {
            assert_eq!(p.version,NET_BROKER_SOCKET_PUBLICATION_VERSION);
            assert_eq!((p.reserved0,p.reserved1,p.reserved2,p.reserved3,p.reserved4,p.reserved5),(0,0,0,0,0,0));
            assert!(p.reply_cap!=0 && p.caller_pid!=0 && p.socket_token!=0);
            assert_eq!(p.operation, SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64);
            assert!(net_broker_inet_socket_shape_valid(p.domain,p.socket_type,p.protocol)
                || net_broker_netlink_socket_shape_valid(p.domain,p.socket_type,p.protocol));
        }
    }
    #[kani::proof]
    fn malformed_socket_publication_intrinsic_field_is_rejected() {
        let p=arbitrary_publication();
        let malformed=p.version!=NET_BROKER_SOCKET_PUBLICATION_VERSION
            || p.reserved0!=0 || p.reserved1!=0 || p.reserved2!=0 || p.reserved3!=0
            || p.reserved4!=0 || p.reserved5!=0
            || p.reply_cap==0 || p.caller_pid==0 || p.socket_token==0
            || !(net_broker_inet_socket_shape_valid(p.domain,p.socket_type,p.protocol)
                || net_broker_netlink_socket_shape_valid(p.domain,p.socket_type,p.protocol))
            || p.operation!=SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64;
        kani::assume(malformed);
        kani::cover!(p.version != NET_BROKER_SOCKET_PUBLICATION_VERSION);
        kani::cover!(p.version == NET_BROKER_SOCKET_PUBLICATION_VERSION && p.socket_token == 0);
        assert!(!net_broker_socket_publication_shape_valid(&p));
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub reserved1: u32,
    pub pid: u64,
    pub tid: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
    /// Caller-owned absolute `CLOCK_MONOTONIC` deadline in nanoseconds.
    /// Zero is reserved for an uninitialized request and is rejected by netd.
    pub deadline_ns: u64,
    pub socket_token: u64,
    pub status_flags: u64,
    pub payload: [u8; NETD_IPC_PAYLOAD_CAPACITY],
}

impl Default for NetdIpcRequest {
    fn default() -> Self {
        Self {
            version: 0,
            op: 0,
            flags: 0,
            payload_len: 0,
            reserved1: 0,
            pid: 0,
            tid: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
            operation_hi: 0,
            operation_lo: 0,
            deadline_ns: 0,
            socket_token: 0,
            status_flags: 0,
            payload: [0; NETD_IPC_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub reserved0: u32,
    pub reserved2: u32,
    pub value: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; NETD_IPC_PAYLOAD_CAPACITY],
}

impl Default for NetdIpcResponse {
    fn default() -> Self {
        Self {
            version: 0,
            op: 0,
            status: 0,
            reserved0: 0,
            reserved2: 0,
            value: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; NETD_IPC_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcMessageHeader {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub handle_count: u16,
    pub reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcCallWithHandlesArgs {
    pub endpoint: u64,
    pub request_ptr: u64,
    pub request_len: u64,
    pub reply_ptr: u64,
    pub reply_capacity: u64,
    pub send_fds_ptr: u64,
    pub send_fd_count: u16,
    pub recv_fd_capacity: u16,
    pub reserved0: u32,
    pub recv_fds_ptr: u64,
    pub recv_fd_count_ptr: u64,
}

/// Argument block for `SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED`.
///
/// These are exactly the six registers `SYS_RUSTOS_IPC_RECV_WITH_SENDER` takes.
/// They move into a struct only because the deadline needs a seventh argument
/// and the syscall register ABI has six, which is the same reason
/// `IpcCallWithHandlesArgs` exists.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcRecvWithSenderArgs {
    pub endpoint: u64,
    pub request_ptr: u64,
    pub request_capacity: u64,
    pub reply_cap_ptr: u64,
    pub sender_pid_ptr: u64,
    pub sender_tid_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcRecvWithHandlesArgs {
    pub endpoint: u64,
    pub request_ptr: u64,
    pub request_capacity: u64,
    pub reply_cap_ptr: u64,
    pub recv_fds_ptr: u64,
    pub recv_fd_count_ptr: u64,
    pub recv_fd_capacity: u16,
    pub reserved0: u16,
    pub reserved1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IpcReplyWithHandlesArgs {
    pub reply_cap: u64,
    pub response_ptr: u64,
    pub response_len: u64,
    pub send_fds_ptr: u64,
    pub send_fd_count: u16,
    pub reserved0: u16,
    pub reserved1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosVfsMountBrokerArgs {
    pub process_id: u64,
    pub source_ptr: u64,
    pub target_path_ptr: u64,
    pub target_path_len: u64,
    pub fstype_ptr: u64,
    pub flags: u64,
    pub data_ptr: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcPrepareBrokerArgs {
    pub abi_version: u16,
    pub format: u16,
    pub flags: u32,
    pub reserved0: u64,
    /// Immutable loader-selected placement, also used for exec replacement.
    pub stack_top: u64,
    /// Valid only with PREPARE_FLAG_JOB_HANDLE (fd zero is valid). Without it,
    /// spawn inherits the authenticated requester's job, not the loader's job.
    pub job_handle: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcMapFileBrokerArgs {
    pub prepare_handle: u64,
    pub fd: u64,
    pub file_offset: u64,
    pub target_addr: u64,
    pub file_len: u64,
    pub mem_len: u64,
    pub flags: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcMapZeroedBrokerArgs {
    pub prepare_handle: u64,
    pub target_addr: u64,
    pub mem_len: u64,
    pub flags: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosProcMapDataBrokerArgs {
    pub prepare_handle: u64,
    pub target_addr: u64,
    pub mem_len: u64,
    pub flags: u64,
    pub data_offset: u64,
    pub data_len: u32,
    pub reserved0: u32,
    pub data: [u8; PROC_BROKER_DATA_PAYLOAD_CAPACITY],
}

impl Default for RustosProcMapDataBrokerArgs {
    fn default() -> Self {
        Self {
            prepare_handle: 0,
            target_addr: 0,
            mem_len: 0,
            flags: 0,
            data_offset: 0,
            data_len: 0,
            reserved0: 0,
            data: [0; PROC_BROKER_DATA_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcSetWindowsRuntimeBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub loader_module_count: u32,
    pub prepare_handle: u64,
    pub entry_point: u64,
    pub image_base: u64,
    pub image_size: u64,
    pub runtime_base: u64,
    pub runtime_size: u64,
    pub public_runtime_address: u64,
    pub peb_address: u64,
    pub teb_address: u64,
    pub process_parameters_address: u64,
    pub loader_data_address: u64,
    pub loader_module_array_address: u64,
    pub main_module_entry_address: u64,
    pub command_line_w_ptr: u64,
    pub command_line_a_ptr: u64,
    pub environment_w_ptr: u64,
    pub environment_a_ptr: u64,
    pub module_path_w_ptr: u64,
    pub module_path_a_ptr: u64,
    pub module_directory_w_ptr: u64,
    pub module_directory_a_ptr: u64,
    pub main_module_base_name_w_ptr: u64,
    pub main_module_base_name_a_ptr: u64,
    pub argc: i32,
    pub reserved1: u32,
    pub argc_ptr: u64,
    pub argv_ptr_ptr: u64,
    pub environ_ptr_ptr: u64,
    pub argv_ptr: u64,
    pub environ_ptr: u64,
    pub initial_narrow_environment_ptr: u64,
    pub initenv_ptr: u64,
    pub errno_ptr: u64,
    pub last_error_ptr: u64,
    pub commode_ptr: u64,
    pub fmode_ptr: u64,
    pub iob_array_ptr: u64,
    pub stdin_file_ptr: u64,
    pub stdout_file_ptr: u64,
    pub stderr_file_ptr: u64,
    pub localeconv_ptr: u64,
    pub strerror_einval_ptr: u64,
    pub strerror_enomem_ptr: u64,
    pub strerror_eio_ptr: u64,
    pub strerror_erange_ptr: u64,
    pub strerror_unknown_ptr: u64,
    pub teb_process_id_ptr: u64,
    pub teb_thread_id_ptr: u64,
    pub reserved2: u64,
    pub bootstrap_entry_point: u64,
    pub kuser_shared_data_address: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcAuthorizeExecBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub target_pid: u64,
    pub target_tid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcExecTargetBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub prepare_handle: u64,
    pub exec_ticket: u64,
    pub target_pid: u64,
    pub target_tid: u64,
    pub exec_path_ptr: u64,
    pub exec_path_len: u64,
    pub argv_ptr: u64,
    pub envp_ptr: u64,
    pub console_session: u64,
    pub weight_micros: u64,
    /// Kernel-stamped sender PID observed by loaderd.  Ring0 revalidates that
    /// this process still owns the procd endpoint at commit time.
    pub requester_pid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcCancelExecBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub exec_ticket: u64,
    pub target_pid: u64,
    pub target_tid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcMapFileBatchEntry {
    pub fd: u64,
    pub file_offset: u64,
    pub target_addr: u64,
    pub file_len: u64,
    pub mem_len: u64,
    pub flags: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosProcMapFileBatchBrokerArgs {
    pub prepare_handle: u64,
    pub count: u32,
    pub reserved0: u32,
    pub entries: [RustosProcMapFileBatchEntry; PROC_BROKER_BATCH_CAPACITY],
}

impl Default for RustosProcMapFileBatchBrokerArgs {
    fn default() -> Self {
        Self {
            prepare_handle: 0,
            count: 0,
            reserved0: 0,
            entries: [RustosProcMapFileBatchEntry::default(); PROC_BROKER_BATCH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RustosProcSetLinuxRuntimeBrokerArgs {
    pub abi_version: u16,
    pub has_tls: u16,
    pub interp_path_len: u16,
    pub reserved0: u16,
    pub prepare_handle: u64,
    pub entry: u64,
    pub phdr_addr: u64,
    pub phnum: u64,
    pub phent: u64,
    pub brk_start: u64,
    pub interpreter_base: u64,
    pub tls_template_addr: u64,
    pub tls_template_size: u64,
    pub tls_mem_size: u64,
    pub tls_align: u64,
    pub tls_mapping_base: u64,
    pub tls_mapping_size: u64,
    pub tls_block_base: u64,
    pub tls_thread_pointer: u64,
    pub tls_tcb_base: u64,
    pub tls_dtv_base: u64,
    /// Actual CPU start address: interpreter entry if dynamic ELF, same as
    /// `entry` if static. The `entry` field carries AT_ENTRY (main program
    /// entry); this field is what the kernel sets as the initial RIP.
    pub actual_entry: u64,
    pub interp_path: [u8; PROC_BROKER_LINUX_INTERP_PATH_CAPACITY],
}

impl Default for RustosProcSetLinuxRuntimeBrokerArgs {
    fn default() -> Self {
        Self {
            abi_version: 0,
            has_tls: 0,
            interp_path_len: 0,
            reserved0: 0,
            prepare_handle: 0,
            entry: 0,
            phdr_addr: 0,
            phnum: 0,
            phent: 0,
            brk_start: 0,
            interpreter_base: 0,
            tls_template_addr: 0,
            tls_template_size: 0,
            tls_mem_size: 0,
            tls_align: 0,
            tls_mapping_base: 0,
            tls_mapping_size: 0,
            tls_block_base: 0,
            tls_thread_pointer: 0,
            tls_tcb_base: 0,
            tls_dtv_base: 0,
            actual_entry: 0,
            interp_path: [0; PROC_BROKER_LINUX_INTERP_PATH_CAPACITY],
        }
    }
}

impl core::fmt::Debug for RustosProcSetLinuxRuntimeBrokerArgs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RustosProcSetLinuxRuntimeBrokerArgs")
            .field("abi_version", &self.abi_version)
            .field("has_tls", &self.has_tls)
            .field("prepare_handle", &self.prepare_handle)
            .field("entry", &self.entry)
            .field("phdr_addr", &self.phdr_addr)
            .field("interpreter_base", &self.interpreter_base)
            .finish()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosUserRegisters {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub rip: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rflags: u64,
}

/// Broker execution hint: return `PROC_FORK_STATUS_WOULD_BLOCK` instead of
/// sleeping for reclaim, frames, or mapping-pool growth, restoring the call
/// slot to `Waiting` so `procd` can hand it to an executor.
pub const PROC_FORK_FLAG_NONBLOCKING: u32 = 1 << 0;
/// Distinct negative broker status (outside Linux errno `1..=4095`) meaning
/// an inline nonblocking fork attempt deferred without side effects.
pub const PROC_FORK_STATUS_WOULD_BLOCK: i32 = 0x7ff0_0003;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcForkBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub source_pid: u64,
    pub source_tid: u64,
    pub clone_flags: u64,
    pub stack_ptr: u64,
    pub ptid_ptr: u64,
    pub ctid_ptr: u64,
    pub tls: u64,
    pub registers: RustosUserRegisters,
    /// PROCD_OP_FORK arg5, assigned by the kernel caller before IPC.
    pub call_cookie: u64,
    /// The exact detachable reply received with the request.
    pub reply_cap: u64,
}

impl RustosProcForkBrokerArgs {
    /// The caller seals this plan before transport; procd may only supply the
    /// received reply handle. No register or child-TID address substitution.
    pub fn for_request(request: &ProcdIpcRequest, reply_cap: u64) -> Self {
        Self {
            abi_version: PROC_FORK_BROKER_ABI_VERSION,
            source_pid: request.pid,
            source_tid: request.tid,
            clone_flags: request.arg0,
            stack_ptr: request.arg1,
            ptid_ptr: request.arg2,
            ctid_ptr: request.arg3,
            tls: request.arg4,
            registers: request.registers,
            call_cookie: request.arg5,
            reply_cap,
            ..Self::default()
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcSignalQueueBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub signal: u32,
    pub target_pid: u64,
    pub target_tid: u64,
    pub sender_pid: u64,
    pub sender_tid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcCommitBrokerArgs {
    pub prepare_handle: u64,
    pub exec_path_ptr: u64,
    pub exec_path_len: u64,
    pub argv_ptr: u64,
    pub envp_ptr: u64,
    pub flags: u64,
    pub console_session: u64,
    pub weight_micros: u64,
    /// Kernel-stamped immediate caller of loaderd's spawn request. For a
    /// deferred spawn this identity becomes the sole activation authority.
    pub requester_pid: u64,
    pub scheduling_context: RustosSchedulingContextAuthority,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcValidateDeferredSpawnBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub target_pid: u64,
    pub requester_pid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosRootdTerminateBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub target_pid: u64,
}

/// One process in the memory census, split like Linux's `MM_ANONPAGES` /
/// `MM_FILEPAGES` / `MM_SHMEMPAGES` so a victim is ranked by what killing it
/// returns. All counts are 4 KiB pages; page-table frames are not counted.
///
/// - `private_pages`: data leaves whose frame only this process maps
///   (anonymous and private copy-on-write copies). A kill frees exactly these;
///   it is the victim score.
/// - `shared_pages`: mapped data leaves whose frame outlives this process
///   (fork aliases that another process still maps, file-backed private COW
///   frames). A kill frees none of them.
/// - `retained_pages`: immutable backing (executable snapshot) pages this
///   process retains, mapped or not. A kill frees none of them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RootdMemoryCensusEntry {
    pub process_id: u64,
    pub parent_process_id: u64,
    pub private_pages: u64,
    pub shared_pages: u64,
    pub retained_pages: u64,
    /// The job this process belongs to (`JOB_ID_ROOT` unless placed elsewhere).
    pub job: u64,
}

/// Request and reply of `SYS_RUSTOS_JOB`. `op` selects the use of the fields;
/// unused inputs must be zero and unused outputs are written as zero.
///
/// `job_handle` is always a local Job descriptor; raw JobIds grant no authority.
/// - `GET_INFO`: requires INSPECT; out `job`, `parent_job` (0 for root),
///   `state`, `depth`, `processes`, `subtree_processes`, `children`, `kills`, `rights`.
/// - `CREATE_CHILD`: requires CREATE_JOB on the parent; out `result_handle`,
///   `job`, `parent_job`, `rights`. The child inherits the handle's rights.
/// - `DUPLICATE_HANDLE`: requires DUPLICATE; in `rights` (a subset mask), out
///   `result_handle`, `job`. Unknown or widening bits are refused.
/// - `KILL`: requires KILL; out `remaining`. Repeat bounded steps until zero.
/// - `PROCESS_JOB`: requires INSPECT on a subtree containing `pid`; out `job`
///   (identity only, never a new handle). Unused inputs/outputs are zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosJobArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub job_handle: u64,
    pub pid: u64,
    pub result_handle: u64,
    pub job: u64,
    pub parent_job: u64,
    pub state: u32,
    pub depth: u32,
    pub processes: u64,
    pub subtree_processes: u64,
    pub children: u64,
    pub kills: u64,
    pub remaining: u64,
    pub rights: u32,
    pub reserved0: u32,
    /// `SET_LIMITS` input: dimensions to change (`JOB_LIMIT_*`).
    pub limit_mask: u32,
    pub reserved1: u32,
    /// `SET_LIMITS` input; `GET_INFO` output: this job's own limits.
    pub limit_processes: u64,
    pub limit_threads: u64,
    /// `GET_INFO` output: the tightest limit on the chain to the root.
    pub effective_processes: u64,
    pub effective_threads: u64,
    /// `GET_INFO` output: unreaped process objects and threads in the subtree.
    pub usage_processes: u64,
    pub usage_threads: u64,
    /// `SET_LIMITS` input; `GET_INFO` output: this job's own memory limit.
    pub limit_memory_pages: u64,
    /// `GET_INFO` output: the tightest memory limit on the chain to the root.
    pub effective_memory_pages: u64,
    /// `GET_INFO` output: pages currently charged to the subtree.
    pub usage_memory_pages: u64,
}

/// Request and reply of `SYS_RUSTOS_ROOTD_MEMORY_BROKER`. The caller sets
/// `abi_version` and zeroes everything else; ring0 fills the rest in place.
/// `entries[..entry_count]` are ordered by `private_pages`, largest first.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosRootdMemoryBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub usable_pages: u64,
    pub free_pages: u64,
    /// Pages only kernel-class allocation may use; user-class allocation is
    /// refused at or below this.
    pub min_free_pages: u64,
    /// Monotonic count of user-class allocations refused or cut short.
    pub watermark_denials: u64,
    pub entry_count: u32,
    pub reserved1: u32,
    /// `SUBSCRIBE_PRESSURE` input: endpoint the caller owns; zero otherwise.
    pub notify_endpoint: u64,
    /// `SUBSCRIBE_PRESSURE` input: free-page threshold; zero otherwise.
    pub threshold_pages: u64,
    pub entries: [RootdMemoryCensusEntry; ROOTD_MEMORY_CENSUS_MAX_ENTRIES],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcAbortBrokerArgs {
    pub prepare_handle: u64,
    pub reason: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosMmBrokerArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub target_pid: u64,
    pub addr: u64,
    pub len: u64,
    pub prot: u64,
    pub mmap_flags: u64,
    pub fd: u64,
    pub offset: u64,
    pub out_ptr: u64,
    pub out_len: u64,
    /// Kernel-issued request ticket, echoed from the compact address-space
    /// request `syscalld` is serving. Every operation except the pager's own
    /// anonymous-policy publication is refused unless it names a live request
    /// of `target_pid`; a ticket never outlives the caller's call.
    pub ticket: u64,
    /// Absolute `CLOCK_MONOTONIC` nanoseconds by which the operation's waits on
    /// vfsd/storaged must end; zero means "no caller deadline" (the pager's own
    /// publication). Waits spend only what remains of it.
    pub deadline_ns: u64,
}

/// Output of `MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT`: a sealed read-only memfd
/// descriptor installed in the caller (`loaderd`) plus canonical identity.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosTmpfsExecSnapshotResult {
    pub fd: i32,
    pub resolved_path_len: u32,
    pub file_bytes: u64,
    pub mount_generation: u64,
    pub resolved_path: [u8; VFS_IPC_PATH_CAPACITY],
}

impl Default for RustosTmpfsExecSnapshotResult {
    fn default() -> Self {
        Self {
            fd: -1,
            resolved_path_len: 0,
            file_bytes: 0,
            mount_generation: 0,
            resolved_path: [0; VFS_IPC_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosMmLayoutBrokerResult {
    pub brk_start: u64,
    pub brk_current: u64,
    pub brk_mapped_end: u64,
    pub mmap_next: u64,
    pub user_range_start: u64,
    pub user_range_end: u64,
}

/// An occupied extent intersecting the query; both zero means no conflict.
/// This snapshot neither reserves an address nor authorizes later mutation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosMmConflictBrokerResult {
    pub start: u64,
    pub end: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosMmFdBrokerResult {
    pub kind: u16,
    pub reserved0: u16,
    pub path_len: u32,
    pub rights: u64,
    pub len: u64,
    pub path: [u8; MM_BROKER_PATH_CAPACITY],
}

impl Default for RustosMmFdBrokerResult {
    fn default() -> Self {
        Self {
            kind: MM_BROKER_FD_KIND_NONE,
            reserved0: 0,
            path_len: 0,
            rights: 0,
            len: 0,
            path: [0; MM_BROKER_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosMmMapBrokerResult {
    pub addr: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoaderSpawnRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub console_session: u64,
    pub weight_micros: u64,
    pub target_pid: u64,
    pub target_tid: u64,
    pub exec_ticket: u64,
    /// VFS directory basis for `exec_path`. Spawn requests carry zero because
    /// their paths are absolute; exec-target requests carry `AT_FDCWD`.
    pub exec_dirfd: u64,
    /// One absolute operation lease across staging and process construction.
    pub deadline_ns: u64,
    /// Zero on begin; exact owner/lease-bound ID on POLL_WORK/CANCEL_WORK.
    pub work_id: u64,
    pub exec_path_len: u32,
    pub argv_count: u16,
    pub env_count: u16,
    pub argv_bytes_len: u32,
    pub env_bytes_len: u32,
    /// Immediate caller PID. Loaderd must compare this with the kernel-stamped
    /// IPC sender before acting on any target PID or exec ticket.
    pub requester_pid: u64,
    /// What the application asked for its Job (processes, threads, pages per
    /// process). All zero asks for the loader's derived defaults; only an
    /// application `SPAWN_EXEC` may carry a non-zero request. loaderd grants it
    /// against the capacity it observes at launch, exactly or by refusal.
    pub application_request: crate::application_request::ApplicationRequest,
    pub scheduling_context: RustosSchedulingContextAuthority,
    /// Begin requests only (zero on POLL_WORK/CANCEL_WORK): a requester-owned
    /// endpoint opened to vfsd. With COMPLETION_AT_LOADER the requester also
    /// allows loaderd; loaderd may then wake it once PREPARE ends, forwarding
    /// the vfsd wake directly only if its own receive grant was unavailable.
    /// A hint, never completion or process authority: checked POLL/CANCEL and
    /// the absolute lease still apply.
    pub completion_endpoint: u64,
    pub exec_path: [u8; LOADER_SPAWN_EXEC_PATH_CAPACITY],
    pub argv_bytes: [u8; LOADER_SPAWN_ARG_BYTES],
    pub env_bytes: [u8; LOADER_SPAWN_ENV_BYTES],
}

impl Default for LoaderSpawnRequest {
    fn default() -> Self {
        Self::SPAWN
    }
}

impl LoaderSpawnRequest {
    /// An initialized request buffer, not a wire operation or a launch grant.
    pub const EMPTY: Self = Self { version: 0, op: 0, ..Self::SPAWN };
    pub const SPAWN: Self = Self {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_SPAWN_EXEC,
        flags: 0,
        console_session: 0,
        weight_micros: 0,
        target_pid: 0,
        target_tid: 0,
        exec_ticket: 0,
        exec_dirfd: 0,
        deadline_ns: 0,
        work_id: 0,
        exec_path_len: 0,
        argv_count: 0,
        env_count: 0,
        argv_bytes_len: 0,
        env_bytes_len: 0,
        requester_pid: 0,
        application_request: crate::application_request::ApplicationRequest::NONE,
        scheduling_context: RustosSchedulingContextAuthority::UNSET,
        completion_endpoint: 0,
        exec_path: [0; LOADER_SPAWN_EXEC_PATH_CAPACITY],
        argv_bytes: [0; LOADER_SPAWN_ARG_BYTES],
        env_bytes: [0; LOADER_SPAWN_ENV_BYTES],
    };

    pub const fn requester_is_exact_sender(&self, sender_pid: u64) -> bool {
        self.requester_pid != 0 && self.requester_pid == sender_pid
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoaderSpawnResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub pid: i64,
    pub reserved0: u64,
    pub work_id: u64,
    pub completed_bytes: u64,
    pub file_bytes: u64,
    /// Nonzero only after actual executable-format admission.
    pub image_format: u16,
    pub reserved1: u16,
    pub reserved2: u32,
}

impl Default for LoaderSpawnResponse {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl LoaderSpawnResponse {
    pub const EMPTY: Self = Self {
        version: 0, op: 0, status: 0, pid: 0, reserved0: 0, work_id: 0,
        completed_bytes: 0, file_bytes: 0, image_format: 0, reserved1: 0, reserved2: 0,
    };
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosIpcWaitServiceEndpointArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub service_id: u64,
    pub expected_pid: u64,
    pub timeout_ms: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosIpcValidateServiceOwnerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub flags: u32,
    pub service_id: u64,
    pub process_id: u64,
    pub reserved1: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub parent_pid: u64,
    pub dirfd: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
    pub path_len: u32,
    pub argv_bytes_len: u32,
    pub env_bytes_len: u32,
    pub payload_len: u32,
    pub argv_count: u16,
    pub env_count: u16,
    /// Milliseconds of the caller's own deadline that remain for this attempt;
    /// `0` means the full `IPC_BOOT_CONTROL_HARD_LIMIT_MS`. Procd's nested
    /// calls (loaderd) spend at most this, never a fresh constant.
    pub budget_ms: u32,
    /// Absolute kernel monotonic cutoff. Receive/queue/fork deferral cannot
    /// renew it; `budget_ms` only further restricts the remaining time.
    pub deadline_ns: u64,
    pub registers: RustosUserRegisters,
    pub path: [u8; PROCD_PATH_CAPACITY],
    pub argv_bytes: [u8; PROCD_ARG_BYTES],
    pub env_bytes: [u8; PROCD_ENV_BYTES],
    pub payload: [u8; PROCD_PAYLOAD_CAPACITY],
}

impl Default for ProcdIpcRequest {
    fn default() -> Self {
        Self {
            version: PROCD_IPC_ABI_VERSION,
            op: PROCD_OP_EXECVE,
            flags: 0,
            pid: 0,
            tid: 0,
            parent_pid: 0,
            dirfd: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
            path_len: 0,
            argv_bytes_len: 0,
            env_bytes_len: 0,
            payload_len: 0,
            argv_count: 0,
            env_count: 0,
            budget_ms: 0,
            deadline_ns: 0,
            registers: RustosUserRegisters::default(),
            path: [0; PROCD_PATH_CAPACITY],
            argv_bytes: [0; PROCD_ARG_BYTES],
            env_bytes: [0; PROCD_ENV_BYTES],
            payload: [0; PROCD_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub result: i64,
    pub action: u16,
    pub signal: u16,
    pub reserved0: u32,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; PROCD_PAYLOAD_CAPACITY],
}

impl ProcdIpcResponse {
    /// A typed refusal that happened before any side effect.
    pub fn not_accepted(op: u16, reason: u16, fork_epoch: u32) -> Self {
        Self {
            op,
            status: PROCD_STATUS_NOT_ACCEPTED,
            result: i64::from(fork_epoch),
            action: reason,
            ..Self::default()
        }
    }

    /// `Some(reason)` when procd refused this request without side effect.
    pub fn not_accepted_reason(&self) -> Option<u16> {
        (self.status == PROCD_STATUS_NOT_ACCEPTED).then_some(self.action)
    }
}

impl Default for ProcdIpcResponse {
    fn default() -> Self {
        Self {
            version: PROCD_IPC_ABI_VERSION,
            op: PROCD_OP_EXECVE,
            status: 0,
            result: 0,
            action: PROCD_SELECT_SIGNAL_NONE,
            signal: 0,
            reserved0: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; PROCD_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxSyscallOffloadRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub parent_pid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub dirfd: u64,
    pub flags: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub mask: u32,
    pub path_len: u32,
    pub path: [u8; SYSCALL_OFFLOAD_PATH_CAPACITY],
}

/// Compact byte-only syscalld envelope for high-frequency operations whose
/// complete request and response are statically bounded by the IPC rendezvous
/// frame. Its distinct size is the wire discriminator; it does not alias or
/// weaken the full path-bearing request ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFastRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
}

/// Compact envelope for the address-space operations (`mmap`, `munmap`,
/// `mprotect`, `brk`), which carry no path and no payload and are among the
/// hottest offloads: every allocator growth, thread stack and loader mapping
/// pays one. The full request is larger than the IPC fast lane's inline frame,
/// so it always took the ordinary blocking transaction (heap-buffered request,
/// scheduler wake, context switch); a request this size takes the fast lane the
/// id getters already use. Like `LinuxSyscallOffloadFastRequest` its distinct
/// size is the wire discriminator, `pid`/`tid` must equal the kernel-stamped
/// sender, and it does not alias or weaken the full request ABI.
///
/// Field use by operation: `mmap` uses all of `addr`, `len`, `prot`, `flags`,
/// `fd` and `offset`; `munmap` uses `addr`, `len`; `mprotect` uses `addr`,
/// `len`, `prot`; `brk` uses `addr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFastMemRequest {
    pub version: u16,
    pub op: u16,
    pub prot: u32,
    pub pid: u64,
    pub tid: u64,
    pub addr: u64,
    pub len: u64,
    pub flags: u64,
    pub fd: u64,
    pub offset: u64,
    /// Kernel-issued lease ticket binding this request to the caller's exact
    /// process/MM generations. `syscalld` must echo it on every broker call it
    /// makes while serving the request.
    pub ticket: u64,
}

impl Default for LinuxSyscallOffloadRequest {
    fn default() -> Self {
        Self {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: SYSCALL_OFFLOAD_OP_LINUX_STATX,
            reserved0: 0,
            pid: 0,
            tid: 0,
            parent_pid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            dirfd: 0,
            flags: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            mask: 0,
            path_len: 0,
            path: [0; SYSCALL_OFFLOAD_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxSyscallOffloadResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub payload_len: u32,
    pub reserved0: u32,
    pub payload: [u8; SYSCALL_OFFLOAD_PAYLOAD_CAPACITY],
}

/// `mmap` of a descriptor whose mapping may wait on vfsd/storaged. It is the
/// compact address-space frame plus the caller's absolute deadline, so the
/// service can bound every nested wait by what remains of the caller's budget.
/// The kernel sends it over the queued (detachable) transport; `syscalld`
/// detaches it from its policy receive loop onto a bounded SLOW executor that
/// replies once. Its distinct size is the wire discriminator.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFileMapRequest {
    pub map: LinuxSyscallOffloadFastMemRequest,
    /// Absolute `CLOCK_MONOTONIC` nanoseconds at which the caller stops waiting.
    pub deadline_ns: u64,
    /// Must be zero. It also keeps this frame's size (88 B) distinct from every
    /// other request the service receives, which is the wire discriminator.
    pub reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFastResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub payload_len: u32,
    pub reserved0: u32,
    pub payload: [u8; SYSCALL_OFFLOAD_FAST_PAYLOAD_CAPACITY],
}

impl Default for LinuxSyscallOffloadFastResponse {
    fn default() -> Self {
        Self {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: 0,
            status: 0,
            payload_len: 0,
            reserved0: 0,
            payload: [0; SYSCALL_OFFLOAD_FAST_PAYLOAD_CAPACITY],
        }
    }
}

impl Default for LinuxSyscallOffloadResponse {
    fn default() -> Self {
        Self {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: SYSCALL_OFFLOAD_OP_LINUX_STATX,
            status: 0,
            payload_len: 0,
            reserved0: 0,
            payload: [0; SYSCALL_OFFLOAD_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Win32SyscallOffloadRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Win32SyscallOffloadResponse {
    pub version: u16,
    pub op: u16,
    pub status: u32,
    pub result: u64,
    pub reserved0: u64,
}

pub const WIN32_COMPAT_POLICY_ABI_VERSION: u16 = 1;
pub const WIN32_COMPAT_OP_ADD_ATOM: u16 = 1;
pub const WIN32_COMPAT_OP_FIND_ATOM: u16 = 2;
pub const WIN32_COMPAT_OP_DELETE_ATOM: u16 = 3;
pub const WIN32_COMPAT_OP_QUERY_ATOM: u16 = 4;
pub const WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB: u16 = 5;
pub const WIN32_COMPAT_OP_LOCK_RANGE: u16 = 6;
pub const WIN32_COMPAT_OP_UNLOCK_RANGE: u16 = 7;
pub const WIN32_COMPAT_OP_RELEASE_FD_LOCKS: u16 = 8;
pub const WIN32_COMPAT_OP_ENCODE_DEVICE_MAP: u16 = 9;
pub const WIN32_COMPAT_OP_DRIVE_C_DIRS: u16 = 10;
pub const WIN32_COMPAT_OP_REG_APPLY_PLATFORM: u16 = 11;
pub const WIN32_COMPAT_OP_REG_OPEN_OR_CREATE_KEY: u16 = 12;
pub const WIN32_COMPAT_OP_REG_SET_VALUE: u16 = 13;
pub const WIN32_COMPAT_OP_REG_QUERY_VALUE: u16 = 14;
pub const WIN32_COMPAT_OP_REG_ENUM_VALUE: u16 = 15;
pub const WIN32_COMPAT_OP_REG_ENUM_KEY: u16 = 16;
pub const WIN32_COMPAT_OP_REG_QUERY_KEY: u16 = 17;
pub const WIN32_COMPAT_OP_REG_DELETE_KEY: u16 = 18;
pub const WIN32_COMPAT_OP_REG_DELETE_VALUE: u16 = 19;
pub const WIN32_COMPAT_OP_OBJ_DIR_QUERY: u16 = 20;
pub const WIN32_COMPAT_OP_SYMLINK_OPEN: u16 = 21;
pub const WIN32_COMPAT_OP_TOKEN_QUERY_INFO: u16 = 22;
pub const WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES: u16 = 23;
pub const WIN32_COMPAT_OP_WILDCARD_MATCH: u16 = 24;
pub const WIN32_COMPAT_OP_BULK_FETCH_RESULT: u16 = 25;
pub const WIN32_COMPAT_PAYLOAD_CAPACITY: usize = 544;

/// Magic prefix (`"W3BK"`) for variable-length bulk policy frames carried over
/// `syscalld`'s 64 KiB `EndpointPayload` channel. Supports single-frame
/// transfers up to [`WIN32_COMPAT_BULK_MAX_CHUNK`] and multi-chunk transfers
/// up to [`WIN32_COMPAT_BULK_MAX_TOTAL`].
pub const WIN32_COMPAT_BULK_MAGIC: u32 = 0x5733_424B;
pub const WIN32_COMPAT_BULK_ABI_VERSION: u16 = 1;
pub const WIN32_COMPAT_BULK_MAX_CHUNK: usize = 60 * 1024;
pub const WIN32_COMPAT_BULK_MAX_TOTAL: usize = 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatBulkHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub pid: u64,
    pub tid: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub total_len: u32,
    pub offset: u32,
    pub chunk_len: u32,
    pub flags: u32,
}

impl Win32CompatBulkHeader {
    /// A rendezvous reply is pinned to the receiving task. Only these short,
    /// single-frame operations are guaranteed to finish on that task in
    /// syscalld. Small requests can still scan the registry, match a pattern
    /// or fetch a full result chunk. New ops default to detachable transport.
    pub const fn receive_thread_eligible(&self) -> bool {
        self.offset == 0
            && self.chunk_len == self.total_len
            && self.chunk_len <= 4096
            && matches!(
                self.op,
                WIN32_COMPAT_OP_ADD_ATOM
                    | WIN32_COMPAT_OP_FIND_ATOM
                    | WIN32_COMPAT_OP_DELETE_ATOM
                    | WIN32_COMPAT_OP_QUERY_ATOM
                    | WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB
                    | WIN32_COMPAT_OP_ENCODE_DEVICE_MAP
                    | WIN32_COMPAT_OP_TOKEN_QUERY_INFO
                    | WIN32_COMPAT_OP_LOCK_RANGE
                    | WIN32_COMPAT_OP_UNLOCK_RANGE
                    | WIN32_COMPAT_OP_RELEASE_FD_LOCKS
            )
    }
}

impl Default for Win32CompatBulkHeader {
    fn default() -> Self {
        Self {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op: 0,
            pid: 0,
            tid: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            total_len: 0,
            offset: 0,
            chunk_len: 0,
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatBulkResponseHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub ntstatus: u64,
    pub value0: u64,
    pub value1: u64,
    pub total_len: u32,
    pub offset: u32,
    pub chunk_len: u32,
    pub flags: u32,
}

impl Default for Win32CompatBulkResponseHeader {
    fn default() -> Self {
        Self {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op: 0,
            ntstatus: 0,
            value0: 0,
            value1: 0,
            total_len: 0,
            offset: 0,
            chunk_len: 0,
            flags: 0,
        }
    }
}

/// General Win32 compatibility policy request served by `syscalld`.
/// Distinct fixed size from `LinuxSyscallOffload*`, `Win32SyscallOffload*`,
/// and `CommercialMaxProtocolRequest` so `syscalld` can dispatch by size while
/// remaining a general-purpose policy service (not Win32-only).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatPolicyRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub arg0: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; WIN32_COMPAT_PAYLOAD_CAPACITY],
}

impl Default for Win32CompatPolicyRequest {
    fn default() -> Self {
        Self {
            version: WIN32_COMPAT_POLICY_ABI_VERSION,
            op: 0,
            reserved0: 0,
            pid: 0,
            tid: 0,
            arg0: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; WIN32_COMPAT_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatPolicyResponse {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub ntstatus: u64,
    pub value0: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; WIN32_COMPAT_PAYLOAD_CAPACITY],
}

impl Default for Win32CompatPolicyResponse {
    fn default() -> Self {
        Self {
            version: WIN32_COMPAT_POLICY_ABI_VERSION,
            op: 0,
            reserved0: 0,
            ntstatus: 0,
            value0: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; WIN32_COMPAT_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxRlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxTimespecWire {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSigActionWire {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

mod linux_uts;
mod product_snapshot_evidence;
#[cfg(test)]
mod smp_qualification_tests;
#[cfg(test)]
mod syscall_tests;
pub use linux_uts::LinuxUtsName;
pub use product_snapshot_evidence::{
    PRODUCT_EXECUTABLE_SNAPSHOT_BACKING_DVM_VOLUME,
    PRODUCT_EXECUTABLE_SNAPSHOT_EVIDENCE_ABI_VERSION, ProductExecutableSnapshotEvidence,
    SYS_RUSTOS_PRODUCT_EXECUTABLE_SNAPSHOT_EVIDENCE,
    product_executable_snapshot_evidence_shape_valid,
};

// Copy-out safety: no padding bytes (see `wire`).
crate::user_wire!(DvmBlockInfoWire { generation: u64, capacity_sectors: u64, features: u64, logical_block_size: u32, physical_block_size: u32, flags: u32, disk_count: u32 });
crate::user_wire!(DvmBlockTicketWire { generation: u64, request_id: u64, data_slot: u32, reserved0: u32 });
crate::user_wire!(InputStatsWire { pointer_packet_submits: u64, read_calls: u64, read_events: u64, lock_active: u64, lock_last_seq: u64, queued: u64, dropped_discrete: u64, dropped_lossy: u64, flags: u32, reserved0: u32, readiness_generation: u64 });
crate::user_wire!(RustosJobArgs { abi_version: u16, op: u16, flags: u32, job_handle: u64, pid: u64, result_handle: u64, job: u64, parent_job: u64, state: u32, depth: u32, processes: u64, subtree_processes: u64, children: u64, kills: u64, remaining: u64, rights: u32, reserved0: u32, limit_mask: u32, reserved1: u32, limit_processes: u64, limit_threads: u64, effective_processes: u64, effective_threads: u64, usage_processes: u64, usage_threads: u64, limit_memory_pages: u64, effective_memory_pages: u64, usage_memory_pages: u64 });
crate::user_wire!(RustosJobSessionArgs { abi_version: u16, op: u16, flags: u32, job_handle: u64, client_pid: u64, job_id: u64, limit: u64, effective: u64, usage: u64, reserved: u64, provider_pid: u64, token: u64 });
crate::user_wire!(RustosJobKmemArgs { abi_version: u16, op: u16, flags: u32, job_handle: u64, process_object_max_bytes: u64, usage_process_object_bytes: u64, object_size_bytes: u64, job: u64, reserved: u64 });
crate::user_wire!(RustosJobMemoryQosArgs { abi_version: u16, op: u16, flags: u32, job_handle: u64, high_pages: u64, min_pages: u64, effective_high_pages: u64, usage_pages: u64, high_crossings: u64, reserved: u64 });
crate::user_wire!(RustosCheckpointJournalArgs { abi_version: u16, op: u16, flags: u32, cursor: u64, next_cursor: u64, service_id: u64, record_kind: u16, done: u16, reserved: u32, epoch: u64, ticket: u64, snapshot_rows: u64, record: ServiceCheckpointRecordWire });
crate::user_wire!(RustosRootdMemoryBrokerArgs { abi_version: u16, reserved0: u16, flags: u32, usable_pages: u64, free_pages: u64, min_free_pages: u64, watermark_denials: u64, entry_count: u32, reserved1: u32, notify_endpoint: u64, threshold_pages: u64, entries: [RootdMemoryCensusEntry; ROOTD_MEMORY_CENSUS_MAX_ENTRIES] });
crate::user_wire!(LifecyclePidProbeWire { pid: u64, incarnation: u64 });
crate::user_wire!(ProcFactsBrokerArgs { abi_version: u16, op: u16, flags: u32, pid: u64, tid: u64, out_ptr: u64, out_capacity: u32, reserved0: u32, out_len_ptr: u64 });
crate::user_wire!(LifecycleEventWire { event: u16, reserved0: u16, exit_status: i32, pid: u64, parent_pid: u64, tid: u64 });
crate::user_wire!(LifecycleDrainBrokerArgs { abi_version: u16, mode: u16, reserved1: u32, out_events_ptr: u64, out_capacity: u32, reserved2: u32, out_count_ptr: u64 });
crate::user_wire!(ServiceCheckpointRecordWire { version: u16, flags: u16, value_len: u32, key_hi: u64, key_lo: u64, parent_hi: u64, parent_lo: u64, operation_hi: u64, operation_lo: u64, revision: u64, value: [u8; SERVICE_CHECKPOINT_VALUE_CAPACITY] });
crate::user_wire!(RootdMemoryCensusEntry { process_id: u64, parent_process_id: u64, private_pages: u64, shared_pages: u64, retained_pages: u64, job: u64 });
crate::user_wire!(RustosMmLayoutBrokerResult { brk_start: u64, brk_current: u64, brk_mapped_end: u64, mmap_next: u64, user_range_start: u64, user_range_end: u64 });
crate::user_wire!(RustosMmFdBrokerResult { kind: u16, reserved0: u16, path_len: u32, rights: u64, len: u64, path: [u8; MM_BROKER_PATH_CAPACITY] });
crate::user_wire!(RustosMmMapBrokerResult { addr: u64, len: u64 });
crate::user_wire!(RustosMmConflictBrokerResult { start: u64, end: u64 });
crate::user_wire!(InputDvmRecordWire { transport_generation: u64, flags: u32, len: u16, reserved0: u16, bytes: [u8; INPUTD_DVM_RECORD_BYTES] });
crate::user_wire!(RustosVfsCleanCacheArgs { abi_version: u32, op: u32, volume: u64, object: u64, generation: u64, dvm_generation: u64, proof_serial: u64, file_len: u64, offset: u64, data_ptr: u64, data_len: u64, remote_id: u64, flags: u64 });
crate::user_wire!(RustosVfsCleanDirtyEntry { volume: u64, object: u64, page_index: u64, write_seq: u64, valid_bytes: u32, flags: u32 });
crate::user_wire!(VfsStatFsWire { f_type: i64, f_bsize: i64, f_blocks: u64, f_bfree: u64, f_bavail: u64, f_files: u64, f_ffree: u64, f_fsid: [i32; 2], f_namelen: i64, f_frsize: i64, f_flags: i64, f_spare: [i64; 4] });

#[cfg(test)]
mod net_broker_batch_tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;

    fn record(frame_len: usize) -> Vec<u8> {
        let mut bytes = (frame_len as u32).to_le_bytes().to_vec();
        bytes.resize(net_broker_batch_record_len(frame_len), 0xee);
        bytes
    }

    #[test]
    fn records_are_four_byte_aligned_and_walk_to_the_buffer_end() {
        let mut buf = record(61);
        buf.extend(record(60));
        let (first, next) = net_broker_batch_frame(&buf, 0).unwrap();
        assert_eq!((first.len(), next % 4), (61, 0));
        let (second, end) = net_broker_batch_frame(&buf, next).unwrap();
        assert_eq!(second.len(), 60);
        assert_eq!(end, buf.len());
    }

    #[test]
    fn malformed_records_are_refused() {
        assert!(net_broker_batch_frame(&[], 0).is_none());
        assert!(net_broker_batch_frame(&[1, 0, 0], 0).is_none());
        let mut zero = record(60);
        zero[..4].copy_from_slice(&0_u32.to_le_bytes());
        assert!(net_broker_batch_frame(&zero, 0).is_none());
        let mut huge = record(60);
        huge[..4].copy_from_slice(&((NET_BROKER_PACKET_MTU + 1) as u32).to_le_bytes());
        assert!(net_broker_batch_frame(&huge, 0).is_none());
        let truncated = record(60);
        assert!(net_broker_batch_frame(&truncated[..truncated.len() - 1], 0).is_none());
        assert!(net_broker_batch_frame(&truncated, usize::MAX - 1).is_none());
    }

    #[test]
    fn a_full_batch_buffer_holds_the_maximum_frame_count() {
        let mut buf = Vec::new();
        for _ in 0..NET_BROKER_BATCH_MAX_FRAMES {
            buf.extend(record(NET_BROKER_PACKET_MTU));
        }
        assert_eq!(buf.len(), NET_BROKER_BATCH_BUFFER_BYTES);
    }

    #[test]
    fn tx_batch_records_walk_mixed_normal_and_gso_entries() {
        let header = NetBrokerTxGsoHeader {
            gso_size: 1460,
            hdr_len: 54,
            csum_start: 34,
            csum_offset: 16,
            flags: NET_BROKER_TX_GSO_FLAG_TCPV4,
            reserved: 0,
        };
        let mut buf = record(61);
        let gso_len = 54 + 2 * 1460;
        let gso_start = buf.len();
        buf.extend_from_slice(&((gso_len as u32) | NET_BROKER_BATCH_FLAG_GSO).to_le_bytes());
        buf.extend_from_slice(&header.encode());
        buf.resize(gso_start + net_broker_tx_gso_record_len(gso_len), 0xaa);
        buf.extend(record(60));

        let (r0, off1) = net_broker_tx_batch_record(&buf, 0).unwrap();
        assert!(matches!(r0, NetBrokerTxRecord::Frame(ref r) if r.len() == 61));
        let (r1, off2) = net_broker_tx_batch_record(&buf, off1).unwrap();
        assert_eq!(
            r1,
            NetBrokerTxRecord::Gso {
                header,
                frame: off1 + NET_BROKER_BATCH_RECORD_HEADER + NET_BROKER_TX_GSO_HEADER_BYTES
                    ..off1 + NET_BROKER_BATCH_RECORD_HEADER + NET_BROKER_TX_GSO_HEADER_BYTES + gso_len
            }
        );
        let (r2, end) = net_broker_tx_batch_record(&buf, off2).unwrap();
        assert!(matches!(r2, NetBrokerTxRecord::Frame(ref r) if r.len() == 60));
        assert_eq!(end, buf.len());

        let mut oversized = Vec::new();
        oversized.extend_from_slice(
            &(((NET_BROKER_PACKET_GSO_MAX_BYTES + 1) as u32) | NET_BROKER_BATCH_FLAG_GSO)
                .to_le_bytes(),
        );
        oversized.extend_from_slice(&header.encode());
        oversized.resize(16 + NET_BROKER_PACKET_GSO_MAX_BYTES + 4, 0);
        assert!(net_broker_tx_batch_record(&oversized, 0).is_none());
    }
}
