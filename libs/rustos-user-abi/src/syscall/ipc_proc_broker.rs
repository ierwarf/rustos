//! IPC handle-transfer args, process-broker mapping/exec/fork/commit args, rootd, and job args.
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

