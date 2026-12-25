//! Block/early-system broker constants, loader/procd lifecycle rules, and job policy args.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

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
/// Marks (flags=0) or clears (flags=JOB_CRITICAL_CLEAR) a direct member PID as
/// critical to this Job. When a critical member terminates, the Job enters
/// `Killing` and publishes `JOB_EVENT_CRITICAL_EXIT` to itself and ancestors.
/// Requires `JOB_RIGHT_SET_CRITICAL`.
pub const JOB_OP_SET_CRITICAL: u16 = 8;
/// Observes or waits for monotonic Job lifecycle/pressure events.
/// Inputs: `limit_mask` = event bits of interest (`JOB_EVENT_*`),
/// `limit_processes` = timeout_ms (`0..=60000`), `limit_threads` = last seen
/// `event_seq` (`0` returns immediately with current pending state).
/// Outputs: `state`, `processes` = pending event bits, `kills` = current
/// `event_seq`, `remaining` = process exits, `children` = job empty events,
/// `subtree_processes` = critical exits, `usage_memory_pages` = high crossings,
/// `effective_memory_pages` = max denials. Requires `JOB_RIGHT_WAIT`.
pub const JOB_OP_WAIT_EVENTS: u16 = 9;
pub const JOB_CRITICAL_CLEAR: u32 = 1;
pub const JOB_EVENT_PROCESS_EXIT: u32 = 1 << 0;
pub const JOB_EVENT_JOB_EMPTY: u32 = 1 << 1;
pub const JOB_EVENT_CRITICAL_EXIT: u32 = 1 << 2;
pub const JOB_EVENT_KILLED: u32 = 1 << 3;
pub const JOB_EVENT_MEMORY_HIGH: u32 = 1 << 4;
pub const JOB_EVENT_MEMORY_MAX: u32 = 1 << 5;
pub const JOB_EVENT_ALL: u32 = JOB_EVENT_PROCESS_EXIT
    | JOB_EVENT_JOB_EMPTY
    | JOB_EVENT_CRITICAL_EXIT
    | JOB_EVENT_KILLED
    | JOB_EVENT_MEMORY_HIGH
    | JOB_EVENT_MEMORY_MAX;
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
/// Unified aggregate limit/usage across all kernel-object classes (`kmem.max_bytes`).
pub const JOB_KMEM_CLASS_TOTAL: u32 = 9;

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
