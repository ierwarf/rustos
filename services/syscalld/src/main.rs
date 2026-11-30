#![no_std]
#![no_main]

extern crate alloc;

use core::mem::size_of;
#[cfg(not(test))]
use core::panic::PanicInfo;

use rustos_svc_runtime::ipc;
use rustos_user_abi::syscall::{
    identity_is_exact_sender, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest,
    CommercialMaxProtocolResponse,
    LinuxSyscallOffloadFastMemRequest, LinuxSyscallOffloadFastRequest,
    LinuxSyscallOffloadFastResponse, LinuxSyscallOffloadFileMapRequest, LinuxSyscallOffloadRequest,
    LinuxSyscallOffloadResponse, Win32SyscallOffloadRequest, Win32SyscallOffloadResponse,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS,
    COMMERCIAL_MAX_PROTOCOL_SYSCALLD, COMMERCIAL_MAX_SYSCALLD_OP_CLOCK_POLICY,
    COMMERCIAL_MAX_SYSCALLD_OP_COLD_SYSCALL_OFFLOAD, COMMERCIAL_MAX_SYSCALLD_OP_CREDS_LIMITS,
    COMMERCIAL_MAX_SYSCALLD_OP_LINUX_POLICY, COMMERCIAL_MAX_SYSCALLD_OP_MM_POLICY,
    COMMERCIAL_MAX_SYSCALLD_OP_RANDOM_POLICY, COMMERCIAL_MAX_SYSCALLD_OP_WIN32_POLICY,
    IPC_MAX_INLINE_BYTES, IPC_SERVICE_LINUX_SYSCALLD, LIFECYCLE_EVENT_EXIT,
    SYSCALL_OFFLOAD_ABI_VERSION,
    SYSCALL_OFFLOAD_OP_LINUX_BRK,
    SYSCALL_OFFLOAD_OP_LINUX_GETEGID, SYSCALL_OFFLOAD_OP_LINUX_GETEUID,
    SYSCALL_OFFLOAD_OP_LINUX_GETGID, SYSCALL_OFFLOAD_OP_LINUX_GETGROUPS,
    SYSCALL_OFFLOAD_OP_LINUX_GETPGID, SYSCALL_OFFLOAD_OP_LINUX_GETPPID,
    SYSCALL_OFFLOAD_OP_LINUX_GETPRIORITY, SYSCALL_OFFLOAD_OP_LINUX_GETRANDOM,
    SYSCALL_OFFLOAD_OP_LINUX_GETRESGID, SYSCALL_OFFLOAD_OP_LINUX_GETRESUID,
    SYSCALL_OFFLOAD_OP_LINUX_GETSID, SYSCALL_OFFLOAD_OP_LINUX_GETUID,
    SYSCALL_OFFLOAD_OP_LINUX_MADVISE,
    SYSCALL_OFFLOAD_OP_LINUX_MEMFD_CREATE, SYSCALL_OFFLOAD_OP_LINUX_MMAP,
    SYSCALL_OFFLOAD_OP_LINUX_MPROTECT, SYSCALL_OFFLOAD_OP_LINUX_MREMAP,
    SYSCALL_OFFLOAD_OP_LINUX_MUNMAP, SYSCALL_OFFLOAD_OP_LINUX_PRLIMIT64, SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY, SYSCALL_OFFLOAD_OP_LINUX_SCHED_SETAFFINITY,
    SYSCALL_OFFLOAD_OP_LINUX_SETGID, SYSCALL_OFFLOAD_OP_LINUX_SETPGID,
    SYSCALL_OFFLOAD_OP_LINUX_SETPRIORITY, SYSCALL_OFFLOAD_OP_LINUX_SETREGID,
    SYSCALL_OFFLOAD_OP_LINUX_SETREUID, SYSCALL_OFFLOAD_OP_LINUX_SETRESGID,
    SYSCALL_OFFLOAD_OP_LINUX_SETRESUID, SYSCALL_OFFLOAD_OP_LINUX_SETSID,
    SYSCALL_OFFLOAD_OP_LINUX_SETUID,
    SYSCALL_OFFLOAD_OP_LINUX_UMASK,
    SYSCALL_OFFLOAD_OP_LINUX_UNAME, SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_CLOSE, SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION,
    SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS, SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE,
    SYSCALL_OFFLOAD_OP_WIN32_READ_FILE, SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE,
    SYSCALL_OFFLOAD_PATH_CAPACITY,
    WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
};
use rustos_user_abi::windows::ERROR_INVALID_PARAMETER;

use syscalld::{
    affinity_policy, classify_reply_recv_recovery, errno, fast_offload, file_map, linux_policy,
    ReplyRecvRecoveryAction,
};
mod win32_policy;

rustos_svc_runtime::entry!(service_main);

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // Exit instead of spinning: the heartbeat thread would keep a wedged
    // service looking healthy and the supervisor could never restart it.
    rustos_svc_runtime::syscall::exit_group(101)
}

#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

fn service_main() {
    ipc::debug_line("syscalld: service_main enter");
    let endpoint = ipc::endpoint_create_with_limits(IPC_MAX_INLINE_BYTES as u64, 0);
    if endpoint < 0 {
        ipc::debug_line("syscalld: endpoint create failed");
        return;
    }

    ipc::debug_line("syscalld: endpoint created");
    let register = ipc::register_linux_syscall_endpoint(endpoint as u64);
    if register < 0 {
        ipc::debug_line("syscalld: endpoint register failed");
        return;
    }
    ipc::debug_line("syscalld: linux syscall endpoint registered");
    rustos_svc_runtime::admission::register(file_map::LANE.class());
    // Independent thread: the receive loop (the IPC fast path) is untouched.
    if let Err(errno) = rustos_svc_runtime::heartbeat::spawn_thread(rustos_user_abi::syscall::IPC_SERVICE_LINUX_SYSCALLD) {
        ipc::debug_line(&alloc::format!("syscalld: heartbeat thread unavailable errno={errno}"));
    }
    let mut lifecycle = rustos_svc_runtime::lifecycle::DrainCursor::new();
    if lifecycle.init() {
        ipc::debug_line("syscalld: lifecycle notification mapped");
    }
    drain_lifecycle_events(&mut lifecycle);
    ipc::debug_line("syscalld: lifecycle drain ready");
    serve(endpoint as u64, lifecycle);
}

fn serve(endpoint: u64, mut lifecycle: rustos_svc_runtime::lifecycle::DrainCursor) {
    let mut request = [0_u8; IPC_MAX_INLINE_BYTES];
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let mut received = recv_syscall_request(
        endpoint,
        &mut request,
        &mut reply_cap,
        &mut sender_pid,
        &mut sender_tid,
    );
    let mut receive_backoff = rustos_svc_runtime::retry_backoff::Backoff::new(1, 100);
    loop {
        rustos_svc_runtime::heartbeat::ensure_thread(rustos_user_abi::syscall::IPC_SERVICE_LINUX_SYSCALLD);
        if received < 0 {
            // timing(backoff): fresh receive after an endpoint error; doubles from 1 ms to a 100 ms cap so a dead endpoint cannot become a 1 kHz poll
            errno::sleep_millis(receive_backoff.next_delay_ms());
            received = recv_syscall_request(
                endpoint,
                &mut request,
                &mut reply_cap,
                &mut sender_pid,
                &mut sender_tid,
            );
            continue;
        }
        receive_backoff.reset();

        // Apply every queued exit/exec before interpreting the next request. This
        // local broker drain is bounded and cannot wait on another service,
        // so syscalld recovery never participates in a bootstrap IPC cycle.
        drain_lifecycle_events(&mut lifecycle);
        let response =
            handle_request(received as usize, &request, sender_pid, sender_tid, reply_cap);
        if matches!(response, SyscallOffloadReply::Detached) {
            // A SLOW executor owns the reply capability and replies once. This
            // thread must not reply: it goes straight back to receive.
            received = recv_syscall_request(
                endpoint,
                &mut request,
                &mut reply_cap,
                &mut sender_pid,
                &mut sender_tid,
            );
            continue;
        }
        let next_received = reply_recv_syscall_request(
            endpoint,
            reply_cap,
            response.as_ptr(),
            response.len(),
            &mut request,
            &mut reply_cap,
            &mut sender_pid,
            &mut sender_tid,
        );
        received = if next_received < 0 {
            recv_syscall_request(
                endpoint,
                &mut request,
                &mut reply_cap,
                &mut sender_pid,
                &mut sender_tid,
            )
        } else {
            next_received
        };
    }
}

fn recv_syscall_request(
    endpoint: u64,
    request: &mut [u8; IPC_MAX_INLINE_BYTES],
    reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
) -> i64 {
    // SAFETY: every output is exclusive and remains live for the complete
    // blocking receive.
    unsafe {
        ipc::recv_with_sender(
            endpoint,
            request.as_mut_ptr(),
            request.len(),
            reply_cap,
            sender_pid,
            sender_tid,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn reply_recv_syscall_request(
    endpoint: u64,
    reply_cap: u64,
    response: *const u8,
    response_len: usize,
    request: &mut [u8; IPC_MAX_INLINE_BYTES],
    next_reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
) -> i64 {
    // SAFETY: response and request storage remain live and disjoint until the
    // fused syscall returns; every output is exclusively borrowed.
    let result = unsafe {
        ipc::reply_recv_with_sender(
            endpoint,
            reply_cap,
            response,
            response_len,
            request.as_mut_ptr(),
            request.len(),
            next_reply_cap,
            sender_pid,
            sender_tid,
        )
    };
    match classify_reply_recv_recovery(result) {
        ReplyRecvRecoveryAction::None => {}
        ReplyRecvRecoveryAction::PostCommit(_) => {
            ipc::debug_line("syscalld: reply-recv receive failed");
        }
        ReplyRecvRecoveryAction::RetryReply(_) => {
            ipc::debug_line("syscalld: reply-recv reply failed");
            // SAFETY: only the pre-commit result partition reaches this arm,
            // so the old reply capability and immutable response remain live
            // for exactly one terminal recovery attempt.
            let recovery = unsafe { ipc::reply(reply_cap, response, response_len) };
            if recovery < 0 {
                ipc::debug_line("syscalld: reply-recv recovery failed");
            }
        }
        ReplyRecvRecoveryAction::ProtocolViolation => {
            panic!("syscalld: invalid reply-recv result outside native ABI partition")
        }
    }
    result
}

fn drain_lifecycle_events(cursor: &mut rustos_svc_runtime::lifecycle::DrainCursor) {
    let result = cursor.drain(|event| match event.event {
        LIFECYCLE_EVENT_EXIT => linux_policy::handle_process_exit_pid(event.pid),
        rustos_user_abi::syscall::LIFECYCLE_EVENT_EXEC =>
            linux_policy::handle_process_exec_pid(event.pid),
        rustos_user_abi::syscall::LIFECYCLE_EVENT_FORK =>
            linux_policy::handle_process_fork_pid(event.pid, event.parent_pid),
        _ => {}
    });
    if result.is_err() {
        // No stale credential or MM state survives an uncertain baseline.
        linux_policy::clear_process_policy();
        ipc::debug_line("syscalld: lifecycle evidence reset after drain failure");
    }
}

// Replies are sent immediately; boxing the commercial response would leak
// from this early policy service's bootstrap allocator.
#[allow(clippy::large_enum_variant)]
enum SyscallOffloadReply {
    LinuxFast(LinuxSyscallOffloadFastResponse),
    Linux(LinuxSyscallOffloadResponse),
    Win32(Win32SyscallOffloadResponse),
    Commercial(CommercialMaxProtocolResponse),
    /// The request was handed to a SLOW executor, which replies itself.
    Detached,
}

impl SyscallOffloadReply {
    fn as_ptr(&self) -> *const u8 {
        match self {
            Self::LinuxFast(response) => {
                (response as *const LinuxSyscallOffloadFastResponse).cast::<u8>()
            }
            Self::Linux(response) => (response as *const LinuxSyscallOffloadResponse).cast::<u8>(),
            Self::Win32(response) => (response as *const Win32SyscallOffloadResponse).cast::<u8>(),
            Self::Commercial(response) => {
                (response as *const CommercialMaxProtocolResponse).cast::<u8>()
            }
            Self::Detached => core::ptr::null(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::LinuxFast(_) => size_of::<LinuxSyscallOffloadFastResponse>(),
            Self::Linux(_) => size_of::<LinuxSyscallOffloadResponse>(),
            Self::Win32(_) => size_of::<Win32SyscallOffloadResponse>(),
            Self::Commercial(_) => size_of::<CommercialMaxProtocolResponse>(),
            Self::Detached => 0,
        }
    }
}

fn handle_request(
    received: usize,
    bytes: &[u8],
    sender_pid: u64,
    sender_tid: u64,
    reply_cap: u64,
) -> SyscallOffloadReply {
    // Every `read_unaligned` below reads `received` bytes out of `bytes`; a
    // length the kernel reports beyond the receive buffer is never trusted.
    if received > bytes.len() {
        return SyscallOffloadReply::Linux(LinuxSyscallOffloadResponse {
            status: errno::EINVAL,
            ..LinuxSyscallOffloadResponse::default()
        });
    }
    if received == size_of::<LinuxSyscallOffloadFastRequest>() {
        let request = read_unaligned::<LinuxSyscallOffloadFastRequest>(bytes);
        return SyscallOffloadReply::LinuxFast(handle_fast_linux_request(
            &request, sender_pid, sender_tid,
        ));
    }
    if received == size_of::<LinuxSyscallOffloadFileMapRequest>() {
        let request = read_unaligned::<LinuxSyscallOffloadFileMapRequest>(bytes);
        return dispatch_file_map(&request, sender_pid, sender_tid, reply_cap);
    }
    if received == size_of::<LinuxSyscallOffloadFastMemRequest>() {
        let request = read_unaligned::<LinuxSyscallOffloadFastMemRequest>(bytes);
        return SyscallOffloadReply::LinuxFast(handle_fast_mem_request(
            &request, sender_pid, sender_tid,
        ));
    }
    if received == size_of::<CommercialMaxProtocolRequest>() {
        let request = read_unaligned::<CommercialMaxProtocolRequest>(bytes);
        let response = handle_commercial_request(&request, sender_pid, sender_tid);
        return SyscallOffloadReply::Commercial(response);
    }
    if received == size_of::<LinuxSyscallOffloadRequest>() {
        let request = read_unaligned::<LinuxSyscallOffloadRequest>(bytes);
        let mut response = LinuxSyscallOffloadResponse::default();
        handle_linux_request(received, &request, &mut response, sender_pid, sender_tid);
        return SyscallOffloadReply::Linux(response);
    }
    if received == size_of::<Win32SyscallOffloadRequest>() {
        let request = read_unaligned::<Win32SyscallOffloadRequest>(bytes);
        let mut response = Win32SyscallOffloadResponse {
            version: WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
            op: request.op,
            ..Win32SyscallOffloadResponse::default()
        };
        handle_win32_request(received, &request, &mut response, sender_pid, sender_tid);
        return SyscallOffloadReply::Win32(response);
    }
    let response = LinuxSyscallOffloadResponse {
        status: errno::EINVAL,
        ..LinuxSyscallOffloadResponse::default()
    };
    SyscallOffloadReply::Linux(response)
}

/// Hands a file-backed `mmap` to the SLOW lane. Runs on the receive thread and
/// never waits: it validates, claims an executor and returns.
fn dispatch_file_map(
    request: &LinuxSyscallOffloadFileMapRequest,
    sender_pid: u64,
    sender_tid: u64,
    reply_cap: u64,
) -> SyscallOffloadReply {
    let lane = &file_map::LANE;
    match file_map::dispatch(
        lane,
        request,
        sender_pid,
        sender_tid,
        reply_cap,
        rustos_svc_runtime::syscall::monotonic_nanos(),
        |slot| {
            // SAFETY: the stack is this slot's private region and the entry
            // never returns; it frees the slot in its exit instruction.
            unsafe {
                rustos_svc_runtime::worker::spawn(lane.stack_top(slot), file_map_executor)
            }
        },
    ) {
        file_map::Dispatch::Detached => SyscallOffloadReply::Detached,
        file_map::Dispatch::Reply(response) => SyscallOffloadReply::LinuxFast(response),
        file_map::Dispatch::Inline(job) => SyscallOffloadReply::LinuxFast(
            file_map::execute_with(&job, linux_policy::handle_file_map),
        ),
    }
}

/// One transient SLOW executor: runs one file-backed `mmap` under the caller's
/// absolute deadline, replies once and ends, freeing its own stack slot.
extern "C" fn file_map_executor() -> ! {
    let lane = &file_map::LANE;
    let slot = lane.current_slot();
    if let Some((job, permit)) = lane.take(slot) {
        let response = file_map::execute_with(&job, linux_policy::handle_file_map);
        // SAFETY: the response lives until the call returns and this executor
        // owns the one-shot reply capability its receive thread handed over.
        let outcome = unsafe {
            ipc::reply_detached(
                job.reply_cap,
                (&response as *const LinuxSyscallOffloadFastResponse).cast::<u8>(),
                size_of::<LinuxSyscallOffloadFastResponse>(),
            )
        };
        match outcome {
            ipc::ReplyOutcome::Delivered => {}
            // The caller timed out, exited or exec'd: its request lease already
            // refused any late mapping, so dropping the reply is exact.
            ipc::ReplyOutcome::CallerGone => {}
            ipc::ReplyOutcome::Refused(_) => {
                ipc::debug_line("syscalld: detached file-map reply refused");
            }
        }
        drop(permit);
    }
    lane.exit_thread(slot)
}

fn handle_fast_mem_request(
    request: &LinuxSyscallOffloadFastMemRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> LinuxSyscallOffloadFastResponse {
    let mut fast = LinuxSyscallOffloadFastResponse {
        version: SYSCALL_OFFLOAD_ABI_VERSION,
        op: request.op,
        ..LinuxSyscallOffloadFastResponse::default()
    };
    let full_request = match fast_offload::expand_mem_request(request, sender_pid, sender_tid) {
        Ok(request) => request,
        Err(status) => {
            fast.status = status;
            return fast;
        }
    };
    let mut full_response = LinuxSyscallOffloadResponse::default();
    handle_linux_request(
        size_of::<LinuxSyscallOffloadRequest>(),
        &full_request,
        &mut full_response,
        sender_pid,
        sender_tid,
    );
    fast_offload::compact_response(request.op, &full_response)
}

fn handle_fast_linux_request(
    request: &LinuxSyscallOffloadFastRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> LinuxSyscallOffloadFastResponse {
    linux_policy::handle_fast_id_request(request, sender_pid, sender_tid)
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
        response.status = errno::EACCES;
        return response;
    }
    if let Err(errno) = validate_commercial_request(request) {
        response.status = errno;
        return response;
    }
    match request.header.op {
        COMMERCIAL_MAX_SYSCALLD_OP_LINUX_POLICY => {
            fill_syscall_descriptors(
                &mut response,
                &[
                    ("uname", SYSCALL_OFFLOAD_OP_LINUX_UNAME),
                    ("ids", SYSCALL_OFFLOAD_OP_LINUX_GETUID),
                    ("process-group", SYSCALL_OFFLOAD_OP_LINUX_GETPGID),
                ],
            );
        }
        COMMERCIAL_MAX_SYSCALLD_OP_WIN32_POLICY => {
            fill_syscall_descriptors(
                &mut response,
                &[
                    ("write-file", SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE),
                    ("read-file", SYSCALL_OFFLOAD_OP_WIN32_READ_FILE),
                    ("console-mode", SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE),
                    (
                        "virtual-memory",
                        SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY,
                    ),
                    ("exit-process", SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS),
                ],
            );
        }
        COMMERCIAL_MAX_SYSCALLD_OP_MM_POLICY => {
            fill_syscall_descriptors(
                &mut response,
                &[
                    ("brk", SYSCALL_OFFLOAD_OP_LINUX_BRK),
                    ("mmap", SYSCALL_OFFLOAD_OP_LINUX_MMAP),
                    ("mprotect", SYSCALL_OFFLOAD_OP_LINUX_MPROTECT),
                    ("munmap", SYSCALL_OFFLOAD_OP_LINUX_MUNMAP),
                    ("mremap", SYSCALL_OFFLOAD_OP_LINUX_MREMAP),
                    ("madvise", SYSCALL_OFFLOAD_OP_LINUX_MADVISE),
                    ("memfd-create", SYSCALL_OFFLOAD_OP_LINUX_MEMFD_CREATE),
                ],
            );
            response.capability = syscalld_capability("mm-policy", request.header.op);
        }
        COMMERCIAL_MAX_SYSCALLD_OP_CREDS_LIMITS => {
            fill_syscall_descriptors(
                &mut response,
                &[
                    ("getuid", SYSCALL_OFFLOAD_OP_LINUX_GETUID),
                    ("setuid", SYSCALL_OFFLOAD_OP_LINUX_SETUID),
                    ("getgid", SYSCALL_OFFLOAD_OP_LINUX_GETGID),
                    ("setgid", SYSCALL_OFFLOAD_OP_LINUX_SETGID),
                    ("setresuid", SYSCALL_OFFLOAD_OP_LINUX_SETRESUID),
                    ("setresgid", SYSCALL_OFFLOAD_OP_LINUX_SETRESGID),
                    ("setreuid", SYSCALL_OFFLOAD_OP_LINUX_SETREUID),
                    ("setregid", SYSCALL_OFFLOAD_OP_LINUX_SETREGID),
                    ("getresuid", SYSCALL_OFFLOAD_OP_LINUX_GETRESUID),
                    ("getresgid", SYSCALL_OFFLOAD_OP_LINUX_GETRESGID),
                    ("getgroups", SYSCALL_OFFLOAD_OP_LINUX_GETGROUPS),
                    ("getpriority", SYSCALL_OFFLOAD_OP_LINUX_GETPRIORITY),
                    ("setpriority", SYSCALL_OFFLOAD_OP_LINUX_SETPRIORITY),
                    ("prlimit64", SYSCALL_OFFLOAD_OP_LINUX_PRLIMIT64),
                    ("umask", SYSCALL_OFFLOAD_OP_LINUX_UMASK),
                ],
            );
        }
        COMMERCIAL_MAX_SYSCALLD_OP_CLOCK_POLICY => {
            fill_syscall_descriptors(
                &mut response,
                &[
                    ("delay-execution", SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION),
                    ("close", SYSCALL_OFFLOAD_OP_WIN32_CLOSE),
                ],
            );
        }
        COMMERCIAL_MAX_SYSCALLD_OP_RANDOM_POLICY => {
            fill_syscall_descriptors(
                &mut response,
                &[("getrandom", SYSCALL_OFFLOAD_OP_LINUX_GETRANDOM)],
            );
            response.capability = syscalld_capability("random-policy", request.header.op);
        }
        COMMERCIAL_MAX_SYSCALLD_OP_COLD_SYSCALL_OFFLOAD => {
            response.value0 = 2;
            response.descriptor_count = 2;
            response.descriptors[0] = syscalld_descriptor(
                "linux-offload",
                request.header.op,
                SYSCALL_OFFLOAD_ABI_VERSION as u64,
            );
            response.descriptors[1] = syscalld_descriptor(
                "win32-offload",
                request.header.op,
                WIN32_SYSCALL_OFFLOAD_ABI_VERSION as u64,
            );
        }
        _ => response.status = errno::EINVAL,
    }
    response
}

fn handle_linux_request(
    received: usize,
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
    sender_pid: u64,
    sender_tid: u64,
) {
    response.op = request.op;
    if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
        response.status = errno::EACCES;
        return;
    }
    if let Err(errno) = validate_request(received, request) {
        response.status = errno;
        return;
    }

    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_UNAME => linux_policy::handle_uname(response),
        SYSCALL_OFFLOAD_OP_LINUX_PRLIMIT64 => linux_policy::handle_prlimit64(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY => {
            affinity_policy::handle_sched_getaffinity(request, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SCHED_SETAFFINITY => {
            affinity_policy::handle_sched_setaffinity(request, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETUID => {
            linux_policy::handle_id(request, linux_policy::IdKind::Uid, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETGID => {
            linux_policy::handle_id(request, linux_policy::IdKind::Gid, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETEUID => {
            linux_policy::handle_id(request, linux_policy::IdKind::Euid, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETEGID => {
            linux_policy::handle_id(request, linux_policy::IdKind::Egid, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETUID => linux_policy::handle_setuid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SETGID => linux_policy::handle_setgid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SETRESUID => {
            linux_policy::handle_set_ids(request, false, linux_policy::SetIdForm::Res, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETRESGID => {
            linux_policy::handle_set_ids(request, true, linux_policy::SetIdForm::Res, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETREUID => {
            linux_policy::handle_set_ids(request, false, linux_policy::SetIdForm::Re, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETREGID => {
            linux_policy::handle_set_ids(request, true, linux_policy::SetIdForm::Re, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETRESUID => {
            linux_policy::handle_getres_id(request, false, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETRESGID => {
            linux_policy::handle_getres_id(request, true, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_GETGROUPS => linux_policy::handle_getgroups(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETPRIORITY => {
            linux_policy::handle_getpriority(request, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETPRIORITY => {
            linux_policy::handle_setpriority(request, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_UMASK => linux_policy::handle_umask(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETRANDOM => linux_policy::handle_getrandom(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETPPID => linux_policy::handle_getppid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETPGID => linux_policy::handle_getpgid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SETPGID => linux_policy::handle_setpgid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETSID => linux_policy::handle_getsid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SETSID => linux_policy::handle_setsid(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_MADVISE => linux_policy::handle_madvise(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_BRK => linux_policy::handle_brk(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_MMAP => {
            linux_policy::handle_mmap(request, response);
            trace_refused_mem(request, response);
        }
        SYSCALL_OFFLOAD_OP_LINUX_MPROTECT => {
            linux_policy::handle_mprotect(request, response);
            trace_refused_mem(request, response);
        }
        SYSCALL_OFFLOAD_OP_LINUX_MUNMAP => {
            linux_policy::handle_munmap(request, response);
            trace_refused_mem(request, response);
        }
        SYSCALL_OFFLOAD_OP_LINUX_MREMAP => linux_policy::handle_mremap(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_MEMFD_CREATE => {
            linux_policy::handle_memfd_create(request, response)
        }
        _ => response.status = errno::EINVAL,
    }
}

/// Bounded evidence for refused address-space operations (first 160), so a
/// runtime that dies on a failed reservation names the exact request.
fn trace_refused_mem(request: &LinuxSyscallOffloadRequest, response: &LinuxSyscallOffloadResponse) {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if response.status == 0 || RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 160 {
        return;
    }
    ipc::debug_line(&alloc::format!(
        "syscalld: mem refused op={} pid={} addr={:#x} len={:#x} prot={:#x} flags={:#x} status={}",
        request.op, request.pid, request.arg0, request.arg1, request.mask, request.flags, response.status
    ));
}

fn handle_win32_request(
    received: usize,
    request: &Win32SyscallOffloadRequest,
    response: &mut Win32SyscallOffloadResponse,
    sender_pid: u64,
    sender_tid: u64,
) {
    response.op = request.op;
    if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
        response.status = 5;
        return;
    }
    if received != size_of::<Win32SyscallOffloadRequest>()
        || request.version != WIN32_SYSCALL_OFFLOAD_ABI_VERSION
        || request.reserved0 != 0
        || request.pid == 0
    {
        response.status = ERROR_INVALID_PARAMETER;
        return;
    }
    win32_policy::handle_request(request, response);
}

fn validate_request(received: usize, request: &LinuxSyscallOffloadRequest) -> Result<(), i32> {
    if received != size_of::<LinuxSyscallOffloadRequest>()
        || request.version != SYSCALL_OFFLOAD_ABI_VERSION
        || request.reserved0 != 0
        || request.path_len as usize > SYSCALL_OFFLOAD_PATH_CAPACITY
    {
        return Err(errno::EINVAL);
    }
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_UNAME
        | SYSCALL_OFFLOAD_OP_LINUX_PRLIMIT64
        | SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY
        | SYSCALL_OFFLOAD_OP_LINUX_SCHED_SETAFFINITY
        | SYSCALL_OFFLOAD_OP_LINUX_GETUID
        | SYSCALL_OFFLOAD_OP_LINUX_GETGID
        | SYSCALL_OFFLOAD_OP_LINUX_GETEUID
        | SYSCALL_OFFLOAD_OP_LINUX_GETEGID
        | SYSCALL_OFFLOAD_OP_LINUX_SETUID
        | SYSCALL_OFFLOAD_OP_LINUX_SETGID
        | SYSCALL_OFFLOAD_OP_LINUX_SETRESUID
        | SYSCALL_OFFLOAD_OP_LINUX_SETRESGID
        | SYSCALL_OFFLOAD_OP_LINUX_SETREUID
        | SYSCALL_OFFLOAD_OP_LINUX_SETREGID
        | SYSCALL_OFFLOAD_OP_LINUX_GETRESUID
        | SYSCALL_OFFLOAD_OP_LINUX_GETRESGID
        | SYSCALL_OFFLOAD_OP_LINUX_GETGROUPS
        | SYSCALL_OFFLOAD_OP_LINUX_GETPRIORITY
        | SYSCALL_OFFLOAD_OP_LINUX_SETPRIORITY
        | SYSCALL_OFFLOAD_OP_LINUX_UMASK
        | SYSCALL_OFFLOAD_OP_LINUX_GETRANDOM
        | SYSCALL_OFFLOAD_OP_LINUX_GETPPID
        | SYSCALL_OFFLOAD_OP_LINUX_GETPGID
        | SYSCALL_OFFLOAD_OP_LINUX_SETPGID
        | SYSCALL_OFFLOAD_OP_LINUX_GETSID
        | SYSCALL_OFFLOAD_OP_LINUX_SETSID
        | SYSCALL_OFFLOAD_OP_LINUX_MADVISE
        | SYSCALL_OFFLOAD_OP_LINUX_BRK
        | SYSCALL_OFFLOAD_OP_LINUX_MMAP
        | SYSCALL_OFFLOAD_OP_LINUX_MPROTECT
        | SYSCALL_OFFLOAD_OP_LINUX_MUNMAP
        | SYSCALL_OFFLOAD_OP_LINUX_MREMAP
        | SYSCALL_OFFLOAD_OP_LINUX_MEMFD_CREATE => Ok(()),
        _ => Err(errno::EINVAL),
    }
}

fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() {
        return Err(errno::EINVAL);
    }
    match request.header.protocol {
        COMMERCIAL_MAX_PROTOCOL_SYSCALLD => match request.header.op {
            COMMERCIAL_MAX_SYSCALLD_OP_LINUX_POLICY
            | COMMERCIAL_MAX_SYSCALLD_OP_WIN32_POLICY
            | COMMERCIAL_MAX_SYSCALLD_OP_MM_POLICY
            | COMMERCIAL_MAX_SYSCALLD_OP_CREDS_LIMITS
            | COMMERCIAL_MAX_SYSCALLD_OP_CLOCK_POLICY
            | COMMERCIAL_MAX_SYSCALLD_OP_RANDOM_POLICY
            | COMMERCIAL_MAX_SYSCALLD_OP_COLD_SYSCALL_OFFLOAD => Ok(()),
            _ => Err(errno::EINVAL),
        },
        _ => Err(errno::EINVAL),
    }
}

fn fill_syscall_descriptors(response: &mut CommercialMaxProtocolResponse, entries: &[(&str, u16)]) {
    let count = entries.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    response.value0 = entries.len() as u64;
    for (index, (name, op)) in entries.iter().take(count).enumerate() {
        response.descriptors[index] = syscalld_descriptor(name, *op, *op as u64);
    }
}

fn syscalld_descriptor(name: &str, op: u16, value0: u64) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_SYSCALLD,
        op,
        flags: 0,
        service_id: IPC_SERVICE_LINUX_SYSCALLD,
        value0,
        value1: 0,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    copy_label(name, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn syscalld_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_SYSCALLD as u64) << 32) | u64::from(op),
        service_id: IPC_SERVICE_LINUX_SYSCALLD,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    copy_label(label, &mut capability.label, &mut capability.label_len);
    capability
}

fn copy_label(label: &str, target: &mut [u8], len: &mut u16) {
    let bytes = label.as_bytes();
    let count = if bytes.len() < target.len() {
        bytes.len()
    } else {
        target.len()
    };
    target[..count].copy_from_slice(&bytes[..count]);
    *len = count as u16;
}

fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    debug_assert!(bytes.len() >= size_of::<T>());
    unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_policy_requests_are_rejected() {
        let mut request = LinuxSyscallOffloadRequest {
            op: SYSCALL_OFFLOAD_OP_LINUX_UNAME,
            ..LinuxSyscallOffloadRequest::default()
        };
        assert_eq!(
            validate_request(size_of::<LinuxSyscallOffloadRequest>(), &request),
            Ok(())
        );

        assert_eq!(
            validate_request(size_of::<LinuxSyscallOffloadRequest>() - 1, &request),
            Err(errno::EINVAL)
        );

        request.version = 99;
        assert_eq!(
            validate_request(size_of::<LinuxSyscallOffloadRequest>(), &request),
            Err(errno::EINVAL)
        );
        request.version = SYSCALL_OFFLOAD_ABI_VERSION;

        request.op = 99;
        assert_eq!(
            validate_request(size_of::<LinuxSyscallOffloadRequest>(), &request),
            Err(errno::EINVAL)
        );
        request.op = SYSCALL_OFFLOAD_OP_LINUX_UNAME;

        request.reserved0 = 1;
        assert_eq!(
            validate_request(size_of::<LinuxSyscallOffloadRequest>(), &request),
            Err(errno::EINVAL)
        );
        request.reserved0 = 0;

        request.path_len = (SYSCALL_OFFLOAD_PATH_CAPACITY + 1) as u32;
        assert_eq!(
            validate_request(size_of::<LinuxSyscallOffloadRequest>(), &request),
            Err(errno::EINVAL)
        );
    }

    #[test]
    fn compact_id_envelope_is_fixed_frame_bounded_and_sender_exact() {
        assert!(size_of::<LinuxSyscallOffloadFastRequest>() <= 256);
        assert!(size_of::<LinuxSyscallOffloadFastResponse>() <= 256);
        let request = LinuxSyscallOffloadFastRequest {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: SYSCALL_OFFLOAD_OP_LINUX_GETUID,
            pid: 98_001,
            tid: 98_002,
            uid: 1_234,
            gid: 1_235,
            euid: 1_236,
            egid: 1_237,
            ..LinuxSyscallOffloadFastRequest::default()
        };
        let response = handle_fast_linux_request(&request, request.pid, request.tid);
        assert_eq!(response.status, 0);
        assert_eq!(response.op, request.op);
        assert_eq!(response.payload_len as usize, size_of::<u32>());
        assert_eq!(
            u32::from_le_bytes(response.payload[..4].try_into().expect("uid payload")),
            request.uid
        );

        let rejected = handle_fast_linux_request(&request, request.pid, request.tid + 1);
        assert_eq!(rejected.status, errno::EACCES);
        let unsupported = handle_fast_linux_request(
            &LinuxSyscallOffloadFastRequest {
                op: SYSCALL_OFFLOAD_OP_LINUX_UNAME,
                ..request
            },
            request.pid,
            request.tid,
        );
        assert_eq!(unsupported.status, errno::EINVAL);
    }
}
