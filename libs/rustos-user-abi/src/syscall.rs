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
mod devmgrd;
mod input_block_wire;
mod ipc_proc_broker;
mod ipc_service_policy;
mod mm_loader_procd;
pub mod netd_message;
mod netd_wire;
mod offload_ops;
mod offload_wire;
mod proc_lifecycle;
mod storage_checkpoint;
pub mod storage_write_batch;
mod vfs_ops;
mod vfs_wire;
pub use devmgrd::*;
pub use input_block_wire::*;
pub use ipc_proc_broker::*;
pub use ipc_service_policy::*;
pub use mm_loader_procd::*;
pub use netd_wire::*;
pub use offload_ops::*;
pub use offload_wire::*;
pub use proc_lifecycle::*;
pub use storage_checkpoint::*;
pub use vfs_ops::*;
pub use vfs_wire::*;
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
    /// Kernel-attested verified GPU pool window bytes (`0` when no pool window
    /// is active). Preserves the 64-byte ABI slot previously named `reserved0`.
    pub pool_bytes: u64,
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
/// Submits a bounded batch of Ring 3 service coverage PCs (enabled only with
/// `RUSTOS_KCOV=1`) into the calling thread's currently attached KCOV buffer.
pub const SYS_RUSTOS_KCOV_SUBMIT: u64 = 0x5255_007c;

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
