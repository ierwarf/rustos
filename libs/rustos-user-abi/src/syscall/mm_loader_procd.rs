//! Memory-management broker results, loader spawn envelopes, and procd IPC wire structures.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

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

