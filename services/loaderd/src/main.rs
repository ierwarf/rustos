//! Dual-ABI executable loading and transactional process construction policy.
//!
//! - **Owner:** `loaderd` owns ELF/PE parsing, image admission, mapping plans,
//!   and loader transactions; ring0 owns only privileged process/MM substrate.
//! - **Boundary:** Executable bytes, paths, imports, relocations, caller
//!   identity, broker replies, and filesystem snapshots are untrusted.
//! - **Lifecycle:** Obtain immutable bytes, admit complete image, prepare a
//!   suspended target, stage mappings/handles, commit once, activate, reply
//!   exactly once, then receive the next request or retire.
//! - **Concurrency:** Requests bind exact kernel-stamped sender and loader
//!   publication epoch; no mutable image is reread after admission.
//! - **Failure:** Malformed/overlapping/W+X image, short read, service restart,
//!   timeout, requester exit, and partial mapping roll back all staged state.
//! - **Forbidden:** No raw parser in ring0, pathname authority, runnable partial
//!   child, abandoned malformed caller, delayed post-reply cleanup/demotion,
//!   Linux-kernel extension compatibility, or format-specific bypass.
//! - **Evidence:** `executable-image-admission`,
//!   `loader-request-authority`, `deferred-process-activation`, and
//!   `remote-file-map`, plus `ipc-reply-recv-transaction`.
#![no_std]
#![no_main]

extern crate alloc;


use alloc::ffi::CString;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::mem::{size_of, MaybeUninit};
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustos_image_admission::{
    admit_elf64_image, admit_native_abi_stamp, admit_pe64_image_headers,
    apply_pe64_base_relocations, validate_pe64_import_table, ByteAdmissionError,
    NativeAbiRefusal,
};
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use rustos_user_abi::performance::EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS;
use rustos_user_abi::syscall::{
    loader_service_role_allows_operation, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest,
    CommercialMaxProtocolResponse, IpcCallWithHandlesArgs, LoaderActivateBatchRequest,
    LoaderActivateBatchResponse, LoaderSpawnRequest, LoaderSpawnResponse,
    RustosProcAbortBrokerArgs, RustosProcActivateBatchBrokerArgs, RustosProcActivateBrokerArgs,
    RustosProcMapDataBrokerArgs, RustosProcMapFileBatchBrokerArgs, RustosProcMapFileBatchEntry,
    RustosProcMapZeroedBrokerArgs, RustosProcPrepareBrokerArgs,
    RustosProcSetLinuxRuntimeBrokerArgs, RustosProcSetWindowsRuntimeBrokerArgs,
    VfsExecutableSnapshotRequest, VfsExecutableSnapshotResponse,
    COMMERCIAL_MAX_LOADERD_OP_AUXV_PLAN, COMMERCIAL_MAX_LOADERD_OP_ELF_RUNTIME_PLAN,
    COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE, COMMERCIAL_MAX_LOADERD_OP_IMPORT_POLICY,
    COMMERCIAL_MAX_LOADERD_OP_INTERPRETER_PLAN, COMMERCIAL_MAX_LOADERD_OP_MAP_PLAN,
    COMMERCIAL_MAX_LOADERD_OP_PE_RUNTIME_PLAN, COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_LOADERD, IPC_SERVICE_INITD, IPC_SERVICE_LOADERD, IPC_SERVICE_PROCD,
    IPC_SERVICE_ROOTD, IPC_SERVICE_SESSIOND, IPC_SERVICE_VFSD, LOADER_ACTIVATE_BATCH_ABI_VERSION,
    LOADER_ACTIVATE_BATCH_MAX_TARGETS, LOADER_OP_ACTIVATE, LOADER_OP_ACTIVATE_BATCH,
    LOADER_OP_EXEC_TARGET, LOADER_OP_SPAWN_EXEC, LOADER_REQUEST_ABI_VERSION,
    LOADER_SPAWN_ARG_BYTES, LOADER_SPAWN_ENV_BYTES, LOADER_SPAWN_EXEC_PATH_CAPACITY,
    LOADER_SPAWN_MAX_ARG_COUNT, LOADER_SPAWN_MAX_ENV_COUNT, PROC_BROKER_ABI_VERSION,
    PROC_BROKER_BATCH_CAPACITY, PROC_BROKER_DATA_PAYLOAD_CAPACITY, PROC_BROKER_FORMAT_ELF64,
    PROC_BROKER_FORMAT_PE64, PROC_BROKER_LINUX_INTERP_PATH_CAPACITY, PROC_BROKER_MAP_EXEC,
    PROC_BROKER_MAP_PRIVATE, PROC_BROKER_MAP_READ, PROC_BROKER_MAP_WRITE,
    PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
    SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED, SYS_RUSTOS_PROC_ABORT_BROKER,
    SYS_RUSTOS_PROC_ACTIVATE_BATCH_BROKER, SYS_RUSTOS_PROC_ACTIVATE_BROKER,
    SYS_RUSTOS_PROC_MAP_DATA_BROKER, SYS_RUSTOS_PROC_MAP_FILE_BATCH_BROKER,
    SYS_RUSTOS_PROC_MAP_ZEROED_BROKER, SYS_RUSTOS_PROC_PREPARE_BROKER,
    SYS_RUSTOS_PROC_SET_LINUX_RUNTIME_BROKER, SYS_RUSTOS_PROC_SET_WINDOWS_RUNTIME_BROKER,
    SYS_RUSTOS_SCHED_DEMOTE_SELF, VFS_IPC_PATH_CAPACITY,
};

mod commit;
mod application_launch;
mod snapshot_client;
mod image_staging;

use commit::{commit_prepared_executable, LoaderOperation};
use loaderd::application_jobs::UI_SERVER_EXEC_PATH;
use loaderd::{
    activate_batch_targets_valid, prepare_authority, classify_loader_wire_size,
    completion_demotion_due, LoaderWireKind,
};

const SYS_EXIT: u64 = 60;
static POST_UI_DEMOTED: AtomicBool = AtomicBool::new(false);

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {}
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

const SYS_PREAD64: u64 = 17;
const SYS_CLOSE: u64 = 3;
const SYS_GETPID: u64 = 39;
const SYS_GETTID: u64 = 186;
const EINVAL: i32 = 22;
const EACCES: i32 = 13;
const ENOEXEC: i32 = 8;
const EOVERFLOW: i32 = 75;
const ETIMEDOUT: i32 = 110;
use rustos_user_abi::syscall::{
    EXECUTABLE_IMAGE_TRANSFER_WINDOW_BYTES, VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
};
const ELF_HEADER_SIZE: usize = 64;
const ELF_PROGRAM_HEADER_SIZE: usize = 56;
const ELF_MAX_PROGRAM_HEADERS: u16 = 128;
const ELF_PT_LOAD: u32 = 1;
const ELF_PT_INTERP: u32 = 3;
const ELF_PT_PHDR: u32 = 6;
const ELF_PF_X: u32 = 1;
const ELF_PF_W: u32 = 2;
const ELF_PF_R: u32 = 4;
const ELF_MAIN_DYN_LOAD_OFFSET: u64 = loaderd::aslr::MAIN_START;
const ELF_INTERP_LOAD_OFFSET: u64 = loaderd::aslr::INTERPRETER_START;
const PE_DOS_HEADER_SIZE: usize = 64;
const PE_SIGNATURE_SIZE: usize = 4;
const PE_FILE_HEADER_SIZE: usize = 20;
const PE_SECTION_HEADER_SIZE: usize = 40;
const PE_OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20b;
const PE_MACHINE_AMD64: u16 = 0x8664;
const PE_FILE_DLL: u16 = 0x2000;
const PE_DIRECTORY_EXPORT: usize = 0;
const PE_DIRECTORY_IMPORT: usize = 1;
const PE_DIRECTORY_BASERELOC: usize = 5;
const PE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const PE_SCN_MEM_READ: u32 = 0x4000_0000;
const PE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const PE_LOAD_OFFSET: u64 = loaderd::aslr::MAIN_START;
const PE_MAX_SECTIONS: u16 = 128;
const PE_MAX_IMAGE_BYTES: u64 = 128 * 1024 * 1024;
const PE_MAX_IMPORT_MODULES: usize = 64;
const PE_MAX_IMPORTS: usize = 65_536;
const PE_MAX_FORWARDER_DEPTH: usize = 8;
const ENOMEM: i32 = 12;
/// Longest NUL-terminated name read from an untrusted PE image.
const PE_MAX_C_STRING_BYTES: usize = 4096;
/// Longest import DLL name that can still match a built-in system DLL alias.
const PE_MAX_DLL_NAME_BYTES: usize = 256;
/// Largest function table accepted from an untrusted export directory.
const PE_MAX_EXPORTS: u32 = 65_536;
/// Total bytes copied out of an image into name tables (imports or exports).
const PE_MAX_NAME_TABLE_BYTES: usize = 8 * 1024 * 1024;
const WINDOWS_DLL_REGISTRY_PATH: &str = "system/registry/compat/windows-system-dlls.txt";
const WINDOWS_RUNTIME_STRING_LIMIT: usize = 64 * 1024;
const WINDOWS_FILE_STRUCT_SIZE: usize = 0x30;
const WINDOWS_LOCALE_UNSPECIFIED_CHAR: i8 = 127;
const HANDLE_PROCESS_HEAP: u64 = 0xffff_ffff_ffff_fff0;

const BUILTIN_SYSTEM_DLL_ALIASES: &[(&str, &str)] = &[
    ("ntdll", "ntdll.dll"),
    ("kernelbase", "kernelbase.dll"),
    ("kernel32", "kernel32.dll"),
    ("msvcrt", "msvcrt.dll"),
    ("ucrtbase", "ucrtbase.dll"),
    ("vcruntime140", "vcruntime140.dll"),
    ("vcruntime140_1", "vcruntime140_1.dll"),
    ("nsi", "nsi.dll"),
    ("ws2_32", "ws2_32.dll"),
    ("wsock32", "ws2_32.dll"),
    ("user32", "user32.dll"),
    ("gdi32", "gdi32.dll"),
    ("imm32", "imm32.dll"),
    ("api-ms-win-core-console-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-errorhandling-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-file-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-handle-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-heap-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-libraryloader-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-libraryloader-l1-2-0", "kernelbase.dll"),
    ("api-ms-win-core-memory-l1-1-0", "kernelbase.dll"),
    (
        "api-ms-win-core-processenvironment-l1-1-0",
        "kernelbase.dll",
    ),
    ("api-ms-win-core-processthreads-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-string-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-synch-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-synch-l1-2-0", "kernelbase.dll"),
    ("api-ms-win-crt-convert-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-environment-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-heap-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-locale-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-math-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-runtime-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-stdio-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-string-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-utility-l1-1-0", "ucrtbase.dll"),
];



#[inline]
fn boot_trace_enabled() -> bool {
    option_env!("RUSTOS_LOGGING_BOOT_TRACE_ENABLED") == Some("true")
}

fn trace_line(message: &str) {
    if boot_trace_enabled() {
        debug_line(message);
    }
}

macro_rules! trace_log {
    ($($arg:tt)*) => {
        if boot_trace_enabled() {
            trace_line(&format!($($arg)*));
        }
    };
}

rustos_svc_runtime::entry!(service_main);

fn service_main() {
    // Both receive paths accept exactly one placement Job descriptor.
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(LOADERD_RECV_BYTES as u64, 1);
    if endpoint < 0 {
        rustos_svc_runtime::ipc::debug_line("loaderd: endpoint create failed");
        return;
    }

    let register =
        rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_LOADERD, endpoint as u64);
    if register < 0 {
        rustos_svc_runtime::ipc::debug_line("loaderd: endpoint register failed");
        return;
    }

    debug_line("loaderd: loader policy endpoint registered");
    if let Err(errno) = rustos_svc_runtime::heartbeat::spawn_thread(rustos_user_abi::syscall::IPC_SERVICE_LOADERD) {
        debug_line(&alloc::format!("loaderd: heartbeat thread unavailable errno={errno}"));
    }
    serve(endpoint as u64);
}

struct ParkedBegin {
    request: LoaderSpawnRequest,
    reply_cap: u64,
    sender_pid: u64,
    sender_tid: u64,
    handles: loaderd::placement::ReceivedHandles,
}

fn serve(endpoint: u64) {
    const MAX_PARKED: usize = 16;
    let mut parked = loaderd::begin_queue::BeginQueue::<ParkedBegin>::new(MAX_PARKED);
    let mut image_work = image_staging::ImageStaging::new();
    let mut applications = loaderd::application_jobs::ApplicationJobs::default();
    let mut request = MaybeUninit::<LoaderdRecvBuffer>::uninit();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let mut handles = loaderd::placement::ReceivedHandles::default();
    let mut fused_receive = None;
    loop {
        rustos_svc_runtime::heartbeat::ensure_thread(rustos_user_abi::syscall::IPC_SERVICE_LOADERD);
        image_work.reap();
        let now = rustos_svc_runtime::syscall::monotonic_nanos();
        let received = if let Some(received) = fused_receive.take() {
            received
        } else if let Some(entry) = parked.take_ready(now, !image_work.full()) {
            reply_cap = entry.reply_cap;
            sender_pid = entry.sender_pid;
            sender_tid = entry.sender_tid;
            handles = entry.handles;
            // SAFETY: buffer is large and aligned for a spawn request.
            unsafe { request.as_mut_ptr().cast::<LoaderSpawnRequest>().write(entry.request); }
            size_of::<LoaderSpawnRequest>() as i64
        } else {
            let next = image_work.oldest_expiry().into_iter()
                .chain(parked.oldest_expiry()).min();
            let timeout = next.map(|end| {
                let ns = end.saturating_sub(now);
                ns.saturating_add(NANOS_PER_MILLI - 1).saturating_div(NANOS_PER_MILLI)
                    .max(1).min(rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS)
            });
            recv_loader_request(endpoint, &mut request, &mut reply_cap, &mut sender_pid,
                &mut sender_tid, &mut handles, timeout)
        };
        if received < 0 {
            if received != -11 { debug_line("loaderd: recv failed"); }
            continue;
        }
        // SAFETY: receive or the parked copy initialized exactly these bytes.
        let request_bytes = unsafe {
            core::slice::from_raw_parts(request.as_ptr() as *const u8, received as usize)
        };
        if image_work.full() && parked.has_room()
            && received as usize == size_of::<LoaderSpawnRequest>() {
            // SAFETY: exact aligned all-integer wire record.
            let begin = unsafe { &*request_bytes.as_ptr().cast::<LoaderSpawnRequest>() };
            let now = rustos_svc_runtime::syscall::monotonic_nanos();
            if matches!(begin.op, LOADER_OP_SPAWN_EXEC | LOADER_OP_EXEC_TARGET | rustos_user_abi::syscall::LOADER_OP_VALIDATE_IMAGE)
                && begin.requester_is_exact_sender(sender_pid)
                && validate_request(received as usize, begin).is_ok()
                && authorize_loader_operation(begin.op, sender_pid).is_ok()
                && loaderd::placement::job_handle(begin.op, handles.as_slice()).is_ok()
                && begin.work_id == 0 && begin.deadline_ns > now
                && begin.deadline_ns - now <= rustos_user_abi::syscall::LOADER_APPLICATION_WORK_MAX_LEASE_MS * NANOS_PER_MILLI
            {
                parked.push(begin.deadline_ns, ParkedBegin { request: *begin, reply_cap, sender_pid, sender_tid,
                    handles: core::mem::take(&mut handles) });
                continue;
            }
        }
        applications.collect(&mut loaderd::application_jobs::NativeJobs);
        let handled = handle_wire_request(received as usize, request_bytes, sender_pid, sender_tid, &mut handles, &mut applications, &mut image_work);
        let pending_work = match &handled.reply {
            LoaderReply::Spawn(response) if response.status == rustos_user_abi::syscall::LOADER_WORK_PENDING => Some(response.work_id),
            _ => None,
        };
        close_fds(handles.as_slice());
        handles.clear();
        if image_work.oldest_expiry().is_none() && parked.oldest_expiry().is_none()
            && handled.application_job.is_none() && pending_work.is_none()
            && loaderd::fused_loader_reply_eligible(handled.cleanup_fds.len(), handled.demote_after_reply)
        {
            fused_receive = Some(reply_recv_loader_request(
                endpoint, reply_cap, handled.reply.as_ptr(), handled.reply.len(),
                &mut request, &mut reply_cap, &mut sender_pid, &mut sender_tid, &mut handles,
            ));
            continue;
        }
        // Reply exactly once; a failed or ambiguous ACK must never replay BEGIN.
        let reply = unsafe { rustos_svc_runtime::ipc::reply(reply_cap, handled.reply.as_ptr(), handled.reply.len()) };
        if reply < 0 {
            if let Some(id) = pending_work { image_work.cancel_owner(id, (sender_pid, sender_tid)); }
            if let Some(handle) = handled.application_job {
                applications.abort(handle, &mut loaderd::application_jobs::NativeJobs);
            }
            debug_line("loaderd: reply failed");
        } else if completion_demotion_due(reply, handled.demote_after_reply) {
            demote_after_ui_bootstrap_reply();
        }
        close_fds(&handled.cleanup_fds);
    }
}

fn recv_loader_request(
    endpoint: u64,
    request: &mut MaybeUninit<LoaderdRecvBuffer>,
    reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
    handles: &mut loaderd::placement::ReceivedHandles,
    timeout: Option<u64>,
) -> i64 {
    // SAFETY: every output points into the single-threaded service loop's live
    // stack frame and remains exclusively borrowed for the blocking call.
    handles.clear();
    let args = rustos_user_abi::syscall::IpcRecvWithHandlesAndSenderArgs {
        abi_version: rustos_user_abi::syscall::IPC_ABI_VERSION,
        endpoint,
        request_ptr: request.as_mut_ptr() as u64,
        request_capacity: LOADERD_RECV_BYTES as u64,
        reply_cap_ptr: reply_cap as *mut u64 as u64,
        sender_pid_ptr: sender_pid as *mut u64 as u64,
        sender_tid_ptr: sender_tid as *mut u64 as u64,
        recv_fds_ptr: handles.fds.as_mut_ptr() as u64,
        recv_fd_capacity: 1,
        recv_fd_count_ptr: &mut handles.count as *mut u16 as u64,
        ..rustos_user_abi::syscall::IpcRecvWithHandlesAndSenderArgs::default()
    };
    // SAFETY: the live disjoint request, metadata and descriptor buffers above
    // stay exclusively borrowed until this blocking receive returns.
    let result = unsafe { match timeout {
        Some(ms) => rustos_svc_runtime::ipc::recv_with_handles_and_sender_bounded(&args, ms),
        None => rustos_svc_runtime::ipc::recv_with_handles_and_sender(&args),
    } };
    handles.finish(result)
}

#[allow(clippy::too_many_arguments)]
fn reply_recv_loader_request(
    endpoint: u64, reply_cap: u64, response: *const u8, response_len: usize,
    request: &mut MaybeUninit<LoaderdRecvBuffer>, next_reply_cap: &mut u64,
    sender_pid: &mut u64, sender_tid: &mut u64, handles: &mut loaderd::placement::ReceivedHandles,
) -> i64 {
    use loaderd::{classify_reply_recv_recovery, ReplyRecvRecoveryAction};
    use rustos_user_abi::syscall::{IPC_ABI_VERSION, IpcReplyRecvWithHandlesAndSenderArgs, IpcReplyRecvWithSenderArgs};
    handles.clear();
    let args = IpcReplyRecvWithHandlesAndSenderArgs {
        reply_recv: IpcReplyRecvWithSenderArgs {
            abi_version: IPC_ABI_VERSION, endpoint, reply_cap,
            response_ptr: response as u64, response_len: response_len as u64,
            request_ptr: request.as_mut_ptr() as u64, request_capacity: LOADERD_RECV_BYTES as u64,
            next_reply_cap_ptr: next_reply_cap as *mut u64 as u64,
            sender_pid_ptr: sender_pid as *mut u64 as u64, sender_tid_ptr: sender_tid as *mut u64 as u64,
            ..Default::default()
        },
        recv_fds_ptr: handles.fds.as_mut_ptr() as u64, recv_fd_capacity: 1,
        recv_fd_count_ptr: &mut handles.count as *mut u16 as u64,
        ..Default::default()
    };
    // SAFETY: the live response and exclusively borrowed recv outputs are disjoint.
    let result = unsafe { rustos_svc_runtime::ipc::reply_recv_with_handles_and_sender(&args) };
    let result = handles.finish(result);
    match classify_reply_recv_recovery(result) {
        ReplyRecvRecoveryAction::None => {}
        ReplyRecvRecoveryAction::PostCommit(_) => debug_line("loaderd: reply-recv receive failed"),
        ReplyRecvRecoveryAction::RetryReply(_) => {
            // SAFETY: the pre-commit result proves this one-shot reply is still unconsumed.
            if unsafe { rustos_svc_runtime::ipc::reply(reply_cap, response, response_len) } < 0 {
                debug_line("loaderd: reply-recv recovery failed");
            }
        }
        ReplyRecvRecoveryAction::ProtocolViolation => panic!("loaderd: invalid reply-recv result"),
    }
    result
}

// IPC replies are written immediately; keep the hot response path allocation
// free even though the service allocator now reclaims dropped spans.
#[allow(clippy::large_enum_variant)]
enum LoaderReply {
    Spawn(LoaderSpawnResponse),
    ActivateBatch(LoaderActivateBatchResponse),
    Commercial(CommercialMaxProtocolResponse),
}

struct HandledLoaderRequest {
    reply: LoaderReply,
    cleanup_fds: Vec<i32>,
    demote_after_reply: bool,
    application_job: Option<u64>,
}

const LOADERD_RECV_BYTES: usize =
    if size_of::<CommercialMaxProtocolRequest>() > size_of::<LoaderSpawnRequest>() {
        size_of::<CommercialMaxProtocolRequest>()
    } else {
        size_of::<LoaderSpawnRequest>()
    };

#[repr(align(8))]
// Raw IPC writes use this wrapper for alignment, not tuple-field reads.
// LAYOUT: The backing field is intentionally accessed through raw IPC bytes.
#[allow(dead_code)]
struct LoaderdRecvBuffer([u8; LOADERD_RECV_BYTES]);

impl LoaderReply {
    fn as_ptr(&self) -> *const u8 {
        match self {
            Self::Spawn(response) => (response as *const LoaderSpawnResponse).cast::<u8>(),
            Self::ActivateBatch(response) => {
                (response as *const LoaderActivateBatchResponse).cast::<u8>()
            }
            Self::Commercial(response) => {
                (response as *const CommercialMaxProtocolResponse).cast::<u8>()
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Spawn(_) => size_of::<LoaderSpawnResponse>(),
            Self::ActivateBatch(_) => size_of::<LoaderActivateBatchResponse>(),
            Self::Commercial(_) => size_of::<CommercialMaxProtocolResponse>(),
        }
    }
}

fn handle_wire_request(
    received: usize,
    bytes: &[u8],
    sender_pid: u64,
    sender_tid: u64,
    handles: &mut loaderd::placement::ReceivedHandles,
    applications: &mut loaderd::application_jobs::ApplicationJobs,
    image_work: &mut image_staging::ImageStaging,
) -> HandledLoaderRequest {
    let descriptors = handles.as_slice();
    if received == size_of::<rustos_user_abi::syscall::LoaderJobRealmRequest>() {
        return application_launch::configure(bytes, sender_pid, descriptors, applications);
    }
    if !descriptors.is_empty() && classify_loader_wire_size(received) != LoaderWireKind::Spawn {
        return spawn_response(LoaderSpawnResponse { status: EINVAL, ..LoaderSpawnResponse::default() });
    }
    match classify_loader_wire_size(received) {
        LoaderWireKind::Commercial => {
            // SAFETY: `received` (= `bytes.len()`) matched size_of the request exactly;
            // `bytes` starts at the `align(8)` LoaderdRecvBuffer and the request is an
            // all-integer `repr(C)` wire struct, so alignment and every bit pattern
            // are valid. The borrow ends with this handler, before the buffer is reused.
            let request = unsafe { &*bytes.as_ptr().cast::<CommercialMaxProtocolRequest>() };
            HandledLoaderRequest {
                reply: LoaderReply::Commercial(handle_commercial_request(
                    request, sender_pid, sender_tid,
                )),
                cleanup_fds: Vec::new(),
                demote_after_reply: false,
                application_job: None,
            }
        }
        LoaderWireKind::ActivateBatch => {
            // SAFETY: `received` matched size_of LoaderActivateBatchRequest exactly; same
            // 8-aligned receive buffer and all-integer `repr(C)` layout as above.
            let request = unsafe { &*bytes.as_ptr().cast::<LoaderActivateBatchRequest>() };
            handle_activate_batch_request(request, sender_pid)
        }
        LoaderWireKind::Spawn => {
            // SAFETY: `received` matched size_of LoaderSpawnRequest exactly; same 8-aligned
            // receive buffer and all-integer `repr(C)` layout as above.
            let request = unsafe { &*bytes.as_ptr().cast::<LoaderSpawnRequest>() };
            handle_request(received, request, sender_pid, sender_tid, handles, applications, image_work)
        }
        LoaderWireKind::Malformed => spawn_response(LoaderSpawnResponse {
            status: EINVAL,
            ..LoaderSpawnResponse::default()
        }),
    }
}

fn handle_activate_batch_request(
    request: &LoaderActivateBatchRequest,
    sender_pid: u64,
) -> HandledLoaderRequest {
    let mut response = LoaderActivateBatchResponse {
        version: LOADER_ACTIVATE_BATCH_ABI_VERSION,
        op: LOADER_OP_ACTIVATE_BATCH,
        ..LoaderActivateBatchResponse::default()
    };
    let target_count = usize::from(request.target_count);
    if !request.requester_is_exact_sender(sender_pid) {
        response.status = EACCES;
    } else if request.version != LOADER_ACTIVATE_BATCH_ABI_VERSION
        || request.op != LOADER_OP_ACTIVATE_BATCH
        || request.flags != 0
        || request.reserved0 != 0
        || request.reserved1 != 0
        || target_count == 0
        || target_count > LOADER_ACTIVATE_BATCH_MAX_TARGETS
        || !activate_batch_targets_valid(&request.target_pids[..target_count])
        || request.target_pids[target_count..]
            .iter()
            .any(|target_pid| *target_pid != 0)
    {
        response.status = EINVAL;
    } else if let Err(errno) = authorize_loader_operation(request.op, sender_pid) {
        response.status = errno;
    } else {
        let args = RustosProcActivateBatchBrokerArgs {
            abi_version: PROC_BROKER_ABI_VERSION,
            target_count: request.target_count,
            requester_pid: request.requester_pid,
            target_pids: request.target_pids,
            ..RustosProcActivateBatchBrokerArgs::default()
        };
        let status = syscall1(
            SYS_RUSTOS_PROC_ACTIVATE_BATCH_BROKER,
            (&args as *const RustosProcActivateBatchBrokerArgs) as u64,
        );
        if status < 0 {
            response.status = (-status) as i32;
        } else {
            response.activated_count = u32::from(request.target_count);
        }
    }
    HandledLoaderRequest {
        reply: LoaderReply::ActivateBatch(response),
        cleanup_fds: Vec::new(),
        demote_after_reply: false,
        application_job: None,
    }
}

fn spawn_response(response: LoaderSpawnResponse) -> HandledLoaderRequest {
    HandledLoaderRequest {
        reply: LoaderReply::Spawn(response),
        cleanup_fds: Vec::new(),
        demote_after_reply: false,
        application_job: None,
    }
}

fn handle_request(
    received: usize,
    request: &LoaderSpawnRequest,
    sender_pid: u64,
    sender_tid: u64,
    handles: &mut loaderd::placement::ReceivedHandles,
    applications: &mut loaderd::application_jobs::ApplicationJobs,
    image_work: &mut image_staging::ImageStaging,
) -> HandledLoaderRequest {
    let descriptors = handles.as_slice();
    let mut response = LoaderSpawnResponse {
        version: LOADER_REQUEST_ABI_VERSION, op: request.op, pid: -1,
        ..LoaderSpawnResponse::default()
    };
    if !request.requester_is_exact_sender(sender_pid) {
        response.status = EACCES;
        return spawn_response(response);
    }
    if matches!(request.op, rustos_user_abi::syscall::LOADER_OP_POLL_WORK | rustos_user_abi::syscall::LOADER_OP_CANCEL_WORK) {
        if !descriptors.is_empty() || authorize_loader_operation(request.op, sender_pid).is_err() {
            response.status = EACCES;
            return spawn_response(response);
        }
        return image_work.advance(request, (sender_pid, sender_tid), applications);
    }
    if let Err(errno) = validate_request(received, request) {
        response.status = errno;
        return spawn_response(response);
    }
    if let Err(errno) = authorize_loader_operation(request.op, sender_pid) {
        response.status = errno;
        return spawn_response(response);
    }
    let job_handle = match loaderd::placement::job_handle(request.op, descriptors) {
        Ok(job) => job,
        Err(errno) => {
            response.status = errno;
            return spawn_response(response);
        }
    };
    if request.op == LOADER_OP_ACTIVATE {
        return application_launch::spawn(request, sender_pid, job_handle, applications, None);
    }
    let placement = if job_handle.is_some() {
        let Some(fd) = handles.take_one() else { response.status = EINVAL; return spawn_response(response); };
        Some(fd)
    } else { None };
    image_work.begin(request, (sender_pid, sender_tid), placement, applications)
}

fn handle_placed_request(request: &LoaderSpawnRequest, job_handle: Option<u64>, snapshot: Option<StagedImage>) -> HandledLoaderRequest {
    let mut response = LoaderSpawnResponse {
        version: LOADER_REQUEST_ABI_VERSION, op: request.op, pid: -1, ..LoaderSpawnResponse::default()
    };
    if request.op == LOADER_OP_ACTIVATE {
        let args = RustosProcActivateBrokerArgs {
            abi_version: PROC_BROKER_ABI_VERSION,
            target_pid: request.target_pid,
            requester_pid: request.requester_pid,
            ..RustosProcActivateBrokerArgs::default()
        };
        let status = syscall1(
            SYS_RUSTOS_PROC_ACTIVATE_BROKER,
            (&args as *const RustosProcActivateBrokerArgs) as u64,
        );
        if status < 0 {
            response.status = (-status) as i32;
        } else {
            response.pid = request.target_pid as i64;
        }
        return spawn_response(response);
    }
    let operation = match LoaderOperation::from_op(request.op) {
        Ok(operation) => operation,
        Err(errno) => {
            response.status = errno;
            return spawn_response(response);
        }
    };

    let requested_exec_path = match request_text(&request.exec_path, request.exec_path_len as usize)
    {
        Ok(path) => path,
        Err(errno) => {
            response.status = errno;
            return spawn_response(response);
        }
    };
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: spawn begin exec={requested_exec_path}"));
    }
    // Use the exact canonical sealed image from staging; never reopen a path
    // or restart its transfer deadline after admission.
    let Some(StagedImage { main: mut main_snapshot, admission: executable_admission, interpreter }) = snapshot else {
        response.status = EINVAL;
        return spawn_response(response);
    };
    let fd = main_snapshot.take_fd();
    let exec_path = main_snapshot.resolved_path.as_str();
    let exec_path_c = match CString::new(exec_path) {
        Ok(path) => path,
        Err(_) => {
            let _ = syscall1(SYS_CLOSE, fd as u64);
            response.status = EINVAL;
            return spawn_response(response);
        }
    };
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: open done exec={exec_path}"));
    }
    // The image was admitted (and any interpreter made resident) by PREPARE;
    // nothing here reads a path or waits on vfsd.
    let executable_format = executable_admission.format();
    response.image_format = executable_format;
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: validate done exec={exec_path}"));
    }
    if !operation.allows_format(executable_format) {
        let _ = syscall1(SYS_CLOSE, fd as u64);
        response.status = ENOEXEC;
        return spawn_response(response);
    }
    // Rootd's personality policy must grant this loader the right to launch
    // this image's personality; a refusal or an unreachable rootd fails the
    // spawn before any process state is prepared.
    if let Err(errno) = loaderd::personality_gate::authorize_launch(executable_format) {
        debug_line("loaderd: personality policy refused the launch");
        let _ = syscall1(SYS_CLOSE, fd as u64);
        response.status = errno;
        return spawn_response(response);
    }

    let argv = match loaderd::RequestStrings::parse(
        &request.argv_bytes,
        request.argv_bytes_len as usize,
        request.argv_count as usize,
    ) {
        Ok(values) => values,
        Err(errno) => {
            let _ = syscall1(SYS_CLOSE, fd as u64);
            response.status = errno;
            return spawn_response(response);
        }
    };
    let env = match loaderd::RequestStrings::parse(
        &request.env_bytes,
        request.env_bytes_len as usize,
        request.env_count as usize,
    ) {
        Ok(values) => values,
        Err(errno) => {
            let _ = syscall1(SYS_CLOSE, fd as u64);
            response.status = errno;
            return spawn_response(response);
        }
    };
    let mut argvp = argv.iter().map(|value| value.as_ptr()).collect::<Vec<_>>();
    argvp.push(core::ptr::null());
    let mut envp = env.iter().map(|value| value.as_ptr()).collect::<Vec<_>>();
    envp.push(core::ptr::null());

    let stack_top = match loaderd::aslr::random_stack_top() {
        Ok(top) => top,
        Err(errno) => {
            let _ = syscall1(SYS_CLOSE, fd as u64);
            response.status = errno;
            return spawn_response(response);
        }
    };
    if rustos_svc_runtime::syscall::monotonic_nanos() >= request.deadline_ns {
        let _ = syscall1(SYS_CLOSE, fd as u64);
        response.status = ETIMEDOUT;
        return spawn_response(response);
    }
    let (prepare_flags, prepare_ticket) = prepare_authority(operation, request);
    let prepare_args = RustosProcPrepareBrokerArgs {
        abi_version: PROC_BROKER_ABI_VERSION,
        format: executable_format,
        flags: prepare_flags | if job_handle.is_some() { rustos_user_abi::syscall::PROC_BROKER_PREPARE_FLAG_JOB_HANDLE } else { 0 },
        reserved0: prepare_ticket,
        job_handle: job_handle.unwrap_or(0),
        stack_top,
    };
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: prepare begin exec={exec_path}"));
    }
    let prepare_handle = syscall1(
        SYS_RUSTOS_PROC_PREPARE_BROKER,
        (&prepare_args as *const RustosProcPrepareBrokerArgs) as u64,
    );
    if prepare_handle < 0 {
        debug_line("loaderd: prepare broker failed");
        let _ = syscall1(SYS_CLOSE, fd as u64);
        response.status = (-prepare_handle) as i32;
        return spawn_response(response);
    }
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: prepare done exec={exec_path}"));
    }
    let prepared = match map_executable_segments(
        fd,
        exec_path,
        prepare_handle as u64,
        &executable_admission,
        &argv,
        &env,
        AbsoluteDeadline::at(request.deadline_ns),
        interpreter,
    ) {
        Ok(prepared) => prepared,
        Err(errno) => {
            debug_line(&format!(
                "loaderd: map executable failed exec={exec_path} errno={errno}"
            ));
            let _ = syscall1(SYS_CLOSE, fd as u64);
            abort_prepare(prepare_handle as u64, errno as u64);
            response.status = errno;
            return spawn_response(response);
        }
    };
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: map done exec={exec_path}"));
    }
    if let Some(ref result) = prepared.linux_runtime {
        if let Err(errno) = set_linux_runtime_broker(prepare_handle as u64, result) {
            debug_line("loaderd: linux runtime broker failed");
            close_fds(&prepared.cleanup_fds);
            abort_prepare(prepare_handle as u64, errno as u64);
            response.status = errno;
            return spawn_response(response);
        }
    }
    if let Some(runtime) = prepared.windows_runtime {
        let status = syscall1(
            SYS_RUSTOS_PROC_SET_WINDOWS_RUNTIME_BROKER,
            (&runtime as *const RustosProcSetWindowsRuntimeBrokerArgs) as u64,
        );
        if status < 0 {
            debug_line("loaderd: windows runtime broker failed");
            let errno = (-status) as i32;
            close_fds(&prepared.cleanup_fds);
            abort_prepare(prepare_handle as u64, errno as u64);
            response.status = errno;
            return spawn_response(response);
        }
    }

    if rustos_svc_runtime::syscall::monotonic_nanos() >= request.deadline_ns {
        close_fds(&prepared.cleanup_fds);
        abort_prepare(prepare_handle as u64, ETIMEDOUT as u64);
        response.status = ETIMEDOUT;
        return spawn_response(response);
    }
    if boot_trace_enabled() {
        trace_line(&format!("loaderd: commit begin exec={exec_path}"));
    }
    let pid = commit_prepared_executable(
        operation,
        request,
        prepare_handle as u64,
        exec_path_c.as_ptr() as u64,
        exec_path.len() as u64,
        argvp.as_ptr() as u64,
        envp.as_ptr() as u64,
    );
    if pid < 0 {
        debug_line("loaderd: commit broker failed");
        close_fds(&prepared.cleanup_fds);
        // COMMIT normally consumes the prepare handle, but exec-target may be
        // rejected before that point (for example, a concurrent handoff for
        // the same target). Abort is idempotent and closes that early-reject
        // path without leaving a bounded prepare slot pinned.
        abort_prepare(prepare_handle as u64, (-pid) as u64);
        response.status = (-pid) as i32;
        return spawn_response(response);
    }
    response.pid = pid;
    if loaderd::spawn_completion_diagnostic_eligible(request.op) && spawn_done_line_admitted() {
        debug_line(&format!("loaderd: spawn done exec={exec_path} pid={pid}"));
    }
    HandledLoaderRequest {
        reply: LoaderReply::Spawn(response),
        cleanup_fds: prepared.cleanup_fds,
        demote_after_reply: exec_path == UI_SERVER_EXEC_PATH,
        application_job: None,
    }
}

fn demote_after_ui_bootstrap_reply() {
    // ORDERING: once-only latch for the one-way scheduling demotion; it guards no
    // other data, so Acquire here pairs only with the Release store below.
    if POST_UI_DEMOTED.load(Ordering::Acquire) {
        return;
    }
    if syscall0(SYS_RUSTOS_SCHED_DEMOTE_SELF) == 0 {
        // ORDERING: Release publishes that the demotion syscall succeeded to later
        // Acquire readers of the latch; nothing else is ordered by it.
        POST_UI_DEMOTED.store(true, Ordering::Release);
        debug_line("loaderd: post-ui scheduling class=user");
        return;
    }
    debug_line("loaderd: fatal post-ui scheduling demotion failed");
    let _ = syscall1(SYS_EXIT, 134);
    // timing(terminal): the exit above did not take effect; park this thread
    // forever rather than continue with a failed security demotion.
    loop {
        core::hint::spin_loop();
    }
}

fn authorize_loader_operation(op: u16, sender_pid: u64) -> Result<(), i32> {
    if sender_pid == 0 {
        return Err(EACCES);
    }
    if matches!(op, LOADER_OP_ACTIVATE | LOADER_OP_ACTIVATE_BATCH) {
        return Ok(());
    }
    for service_id in [
        IPC_SERVICE_ROOTD,
        IPC_SERVICE_INITD,
        IPC_SERVICE_SESSIOND,
        IPC_SERVICE_PROCD,
    ] {
        if loader_service_role_allows_operation(op, service_id)
            && rustos_svc_runtime::ipc::validate_service_owner(service_id, sender_pid) >= 0
        {
            return Ok(());
        }
    }
    Err(EACCES)
}

fn handle_commercial_request(
    request: &CommercialMaxProtocolRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> CommercialMaxProtocolResponse {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    if !request.subject_is_exact_sender(sender_pid, sender_tid) {
        response.status = EACCES;
        return response;
    }
    if let Err(errno) = validate_commercial_request(request) {
        response.status = errno;
        return response;
    }
    if request.header.op == COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE
        && !sender_owns_any_loader_role(sender_pid)
    {
        response.status = EACCES;
        return response;
    }
    // Release staging is the update supervisor's request, not a loader
    // client's: only the live initd principal may name a bundle to stage.
    if request.header.op == COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE
        && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_INITD, sender_pid) < 0
    {
        response.status = EACCES;
        return response;
    }
    match request.header.op {
        COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE => {
            let path = match commercial_request_path(request) {
                Ok(path) => path,
                Err(errno) => {
                    response.status = errno;
                    return response;
                }
            };
            match probe_image(path) {
                Ok(format) => {
                    response.value0 = format as u64;
                    response.descriptor_count = 1;
                    response.descriptors[0] =
                        loader_descriptor("image-probe", request.header.op, format as u64);
                    response.capability = loader_capability("image-probe", request.header.op);
                }
                Err(errno) => response.status = errno,
            }
        }
        COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE => {
            let path = match commercial_request_path(request) {
                Ok(path) => path,
                Err(errno) => {
                    response.status = errno;
                    return response;
                }
            };
            match stage_release_file(
                path,
                request.arg0,
                request.arg3,
                request.arg1,
                request.arg2,
            ) {
                Ok(generation) => {
                    response.value0 = request.arg1;
                    response.value1 = generation;
                }
                Err(errno) => response.status = errno,
            }
        }
        COMMERCIAL_MAX_LOADERD_OP_ELF_RUNTIME_PLAN => {
            response.descriptor_count = 1;
            response.value0 = ELF_MAIN_DYN_LOAD_OFFSET;
            response.value1 = ELF_INTERP_LOAD_OFFSET;
            response.descriptors[0] = loader_descriptor(
                "elf-runtime",
                request.header.op,
                PROC_BROKER_FORMAT_ELF64 as u64,
            );
        }
        COMMERCIAL_MAX_LOADERD_OP_PE_RUNTIME_PLAN => {
            response.descriptor_count = 1;
            response.value0 = PE_LOAD_OFFSET;
            response.value1 = PE_MAX_IMAGE_BYTES;
            response.descriptors[0] = loader_descriptor(
                "pe-runtime",
                request.header.op,
                PROC_BROKER_FORMAT_PE64 as u64,
            );
        }
        COMMERCIAL_MAX_LOADERD_OP_INTERPRETER_PLAN => {
            response.descriptor_count = 1;
            response.value0 = PROC_BROKER_LINUX_INTERP_PATH_CAPACITY as u64;
            response.descriptors[0] =
                loader_descriptor("interpreter", request.header.op, response.value0);
        }
        COMMERCIAL_MAX_LOADERD_OP_IMPORT_POLICY => {
            response.descriptor_count = 1;
            response.value0 = PE_MAX_IMPORT_MODULES as u64;
            response.value1 = PE_MAX_FORWARDER_DEPTH as u64;
            response.descriptors[0] =
                loader_descriptor("import-policy", request.header.op, response.value0);
            response.capability = loader_capability("import-policy", request.header.op);
        }
        COMMERCIAL_MAX_LOADERD_OP_MAP_PLAN => {
            response.descriptor_count = 1;
            response.value0 = PROC_BROKER_USER_SPACE_BASE;
            response.value1 = PROC_BROKER_USER_SPACE_END_EXCLUSIVE;
            response.descriptors[0] =
                loader_descriptor("map-plan", request.header.op, response.value0);
            response.capability = loader_capability("map-plan", request.header.op);
        }
        COMMERCIAL_MAX_LOADERD_OP_AUXV_PLAN => {
            response.descriptor_count = 1;
            response.value0 = LOADER_SPAWN_MAX_ARG_COUNT as u64;
            response.value1 = LOADER_SPAWN_MAX_ENV_COUNT as u64;
            response.descriptors[0] =
                loader_descriptor("auxv-plan", request.header.op, response.value0);
        }
        _ => response.status = EINVAL,
    }
    response
}

/// Reads a release bundle from a sealed read-only snapshot, verifies it
/// against the keyring sealed into this image and stages its digest with
/// rootd. Returns the verified release generation. Nothing is written and no
/// service is restarted: staging only records the candidate digest.
fn stage_release_file(
    path: &str,
    service: u64,
    durable_floor: u64,
    release_epoch: u64,
    trial_deadline_ns: u64,
) -> Result<u64, i32> {
    use loaderd::release_bundle::{bundle_length, BUNDLE_HEADER_BYTES};
    let fd = open_immutable_file_snapshot(path, 0, 0)?.into_fd();
    let read = (|| -> Result<Vec<u8>, i32> {
        let mut header = [0_u8; BUNDLE_HEADER_BYTES];
        read_exact_at(fd, 0, &mut header)?;
        let total = bundle_length(&header).map_err(|_| EINVAL)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(total).map_err(|_| 12)?;
        bytes.resize(total, 0);
        let mut done = 0_usize;
        while done < total {
            let chunk = (total - done).min(1 << 20);
            read_exact_at(fd, done as u64, &mut bytes[done..done + chunk])?;
            done += chunk;
        }
        // The container has no trailing bytes: a snapshot longer than its
        // header declares is a different object than the one that was signed.
        let mut probe = [0_u8; 1];
        let extra = syscall4(
            SYS_PREAD64,
            fd as u64,
            probe.as_mut_ptr() as u64,
            1,
            total as u64,
        );
        if extra < 0 {
            return Err((-extra) as i32);
        }
        if extra != 0 {
            return Err(EINVAL);
        }
        Ok(bytes)
    })();
    let _ = syscall1(SYS_CLOSE, fd as u64);
    let bytes = read?;
    match loaderd::release_attestation::stage_release_bundle(
        &bytes,
        service,
        durable_floor,
        release_epoch,
        trial_deadline_ns,
    ) {
        Ok(verified) => {
            debug_line(&format!(
                "loaderd: release staged service={service} epoch={release_epoch} generation={}",
                verified.manifest().generation
            ));
            Ok(verified.manifest().generation)
        }
        Err(error) => {
            debug_line(&format!(
                "loaderd: release stage refused service={service} epoch={release_epoch} reason={error:?}"
            ));
            Err(match error {
                loaderd::release_attestation::AdmissionError::Invalid => EINVAL,
                loaderd::release_attestation::AdmissionError::Image(_) => EACCES,
                loaderd::release_attestation::AdmissionError::Policy(errno)
                | loaderd::release_attestation::AdmissionError::Transport(errno) => errno,
                loaderd::release_attestation::AdmissionError::WrongReply => 71,
            })
        }
    }
}

fn probe_image(path: &str) -> Result<u16, i32> {
    let fd = open_immutable_file_snapshot(path, 0, 0)?.into_fd();
    let result = validate_executable_fd(fd).map(|admission| admission.format());
    let _ = syscall1(SYS_CLOSE, fd as u64);
    result
}

/// Everything PREPARE made resident for one commit: the admitted primary image
/// and, for a dynamic ELF, the dynamic linker snapshot. Dropping it closes every
/// still-owned fd, which is the exact undo of a prepared-but-uncommitted image.
struct StagedImage {
    main: ImmutableFileSnapshot,
    admission: ExecutableAdmission,
    interpreter: Option<ImmutableFileSnapshot>,
}

struct ImmutableFileSnapshot {
    fd: i32,
    file_bytes: u64,
    resolved_path: String,
}
impl ImmutableFileSnapshot {
    fn take_fd(&mut self) -> i32 { core::mem::replace(&mut self.fd, -1) }
    fn into_fd(mut self) -> i32 { self.take_fd() }
}
impl Drop for ImmutableFileSnapshot {
    fn drop(&mut self) { if self.fd >= 0 { let _ = syscall1(SYS_CLOSE, self.fd as u64); } }
}

fn open_immutable_file_snapshot(path: &str, target_pid: u64, dirfd: u64) -> Result<ImmutableFileSnapshot, i32> {
    let deadline = AbsoluteDeadline::after(rustos_svc_runtime::syscall::monotonic_nanos(),
        EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS * NANOS_PER_MILLI);
    open_immutable_file_snapshot_until(path, target_pid, dirfd, deadline)
}
fn open_immutable_file_snapshot_until(path: &str, target_pid: u64, dirfd: u64, parent: AbsoluteDeadline) -> Result<ImmutableFileSnapshot, i32> {
    let cap = rustos_svc_runtime::syscall::monotonic_nanos().saturating_add(EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS * NANOS_PER_MILLI);
    snapshot_client::open(path, target_pid, dirfd, AbsoluteDeadline::at(parent.end_ns().min(cap)))
}

fn close_fds(fds: &[i32]) {
    for fd in fds {
        if *fd >= 0 {
            let _ = syscall1(SYS_CLOSE, *fd as u64);
        }
    }
}

fn abort_prepare(prepare_handle: u64, reason: u64) {
    let args = RustosProcAbortBrokerArgs {
        prepare_handle,
        reason,
        reserved0: 0,
    };
    let _ = syscall1(
        SYS_RUSTOS_PROC_ABORT_BROKER,
        (&args as *const RustosProcAbortBrokerArgs) as u64,
    );
}

fn set_linux_runtime_broker(prepare_handle: u64, result: &ElfMapResult) -> Result<(), i32> {
    let brk_start = align_up(result.max_loaded_end, 4096)?;
    let mut args = RustosProcSetLinuxRuntimeBrokerArgs {
        abi_version: PROC_BROKER_ABI_VERSION,
        has_tls: 0,
        interp_path_len: 0,
        reserved0: 0,
        prepare_handle,
        entry: result.entry,
        actual_entry: result.actual_entry,
        phdr_addr: result.phdr_addr,
        phnum: result.phnum,
        phent: result.phent,
        brk_start,
        interpreter_base: result.interpreter_base,
        ..RustosProcSetLinuxRuntimeBrokerArgs::default()
    };
    if let Some(path) = result.interpreter_path.as_deref() {
        let bytes = path.as_bytes();
        let len = bytes.len().min(PROC_BROKER_LINUX_INTERP_PATH_CAPACITY);
        args.interp_path[..len].copy_from_slice(&bytes[..len]);
        args.interp_path_len = len as u16;
    }
    let status = syscall1(
        SYS_RUSTOS_PROC_SET_LINUX_RUNTIME_BROKER,
        (&args as *const RustosProcSetLinuxRuntimeBrokerArgs) as u64,
    );
    syscall_unit_result(status)
}

// Large bounded reads amortize the per-syscall IPC round-trip to vfsd and the
// generation-bound DVM block transport. Small fixed-page chunks would turn one
// image load into hundreds of cross-service storage commands.

include!("elf.rs");
include!("pe_loader.rs");
include!("pe_runtime.rs");

fn validate_pe_fd(fd: i32, dos_header_prefix: &[u8]) -> Result<(), i32> {
    let mut dos_header = [0_u8; PE_DOS_HEADER_SIZE];
    dos_header[..dos_header_prefix.len()].copy_from_slice(dos_header_prefix);
    if dos_header_prefix.len() < PE_DOS_HEADER_SIZE {
        read_exact_at(fd, 0, &mut dos_header)?;
    }
    let pe_offset = read_u32(&dos_header, 0x3c) as u64;
    if pe_offset < PE_DOS_HEADER_SIZE as u64 || pe_offset > i32::MAX as u64 {
        return Err(ENOEXEC);
    }
    let mut header = [0_u8; PE_SIGNATURE_SIZE + PE_FILE_HEADER_SIZE + 2];
    read_exact_at(fd, pe_offset, &mut header)?;
    if header[..PE_SIGNATURE_SIZE] != *b"PE\0\0" {
        return Err(ENOEXEC);
    }
    if read_u16(&header, 4) != PE_MACHINE_AMD64 {
        return Err(ENOEXEC);
    }
    let optional_header_size = read_u16(&header, 20);
    if optional_header_size < 2 {
        return Err(ENOEXEC);
    }
    if read_u16(&header, PE_SIGNATURE_SIZE + PE_FILE_HEADER_SIZE) != PE_OPTIONAL_MAGIC_PE32_PLUS {
        return Err(ENOEXEC);
    }
    Ok(())
}

fn read_exact_at(fd: i32, offset: u64, dest: &mut [u8]) -> Result<(), i32> {
    // A pread may legitimately return fewer bytes than asked (a large request
    // split by the file service); only a zero-length read is a real EOF.
    let mut done = 0_usize;
    while done < dest.len() {
        let position = offset.checked_add(done as u64).ok_or(EOVERFLOW)?;
        let read = syscall4(
            SYS_PREAD64,
            fd as u64,
            dest[done..].as_mut_ptr() as u64,
            (dest.len() - done) as u64,
            position,
        );
        if read < 0 {
            return Err((-read) as i32);
        }
        if read == 0 || read as usize > dest.len() - done {
            return Err(ENOEXEC);
        }
        done += read as usize;
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn align_up(value: u64, align: u64) -> Result<u64, i32> {
    if align == 0 || !align.is_power_of_two() {
        return Err(EINVAL);
    }
    value
        .checked_add(align - 1)
        .map(|value| value & !(align - 1))
        .ok_or(EOVERFLOW)
}

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

fn syscall1(number: u64, arg0: u64) -> i64 {
    // SAFETY: raw syscall wrapper; callers pass integer arguments only, and the
    // broker numbers used here validate every argument in the kernel.
    unsafe { rustos_svc_runtime::syscall::syscall1(number, arg0) }
}

fn syscall_unit_result(status: i64) -> Result<(), i32> {
    if status >= 0 {
        return Ok(());
    }
    let errno = status
        .checked_neg()
        .and_then(|errno| i32::try_from(errno).ok())
        .unwrap_or(EOVERFLOW);
    Err(errno)
}

fn syscall0(number: u64) -> i64 {
    // SAFETY: raw syscall wrapper with no arguments; see `syscall1`.
    unsafe { rustos_svc_runtime::syscall::syscall0(number) }
}

fn syscall4(number: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    // SAFETY: raw syscall wrapper; any pointer among the integers is the address of
    // a broker args struct the caller keeps alive across the call (copied by
    // value by the kernel, which validates every embedded pointer).
    unsafe { rustos_svc_runtime::syscall::syscall4(number, arg0, arg1, arg2, arg3) }
}

fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

/// A debugcon line is a synchronous VM exit, so a spawn/exec loop that logged
/// every completion would measure the console. Boot spawns are all visible;
/// later ones are sampled at powers of two.
fn spawn_done_line_admitted() -> bool {
    static SEEN: AtomicU64 = AtomicU64::new(0);
    const EARLY: u64 = 64;
    // ORDERING: Relaxed; the counter only thins diagnostics.
    let n = SEEN.fetch_add(1, Ordering::Relaxed) + 1;
    n <= EARLY || n.is_power_of_two()
}


