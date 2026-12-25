//! Direct `loaderd` exec orchestration and `syscalld` fork/vfork RPC helpers.
//!
//! - **Owner:** Compat owns user-argument copyin, `/proc/*/exe` resolution,
//!   exec-ticket cancellation on failure, and `CLONE_VFORK` waiting; `loaderd`
//!   and `syscalld` own image staging and process creation policy.
//! - **Boundary:** User strings/vectors, exec flags, and `loaderd`/`syscalld`
//!   response envelopes are untrusted and validated before publication.
//! - **Lifecycle:** Copy args under caller identity, acquire exec ticket or
//!   `ForkCall`, run bounded deadline-capped RPC/poll/cancel, then commit or
//!   cancel staged work before returning.
//! - **Concurrency:** Holds no local state lock across IPC or backoff sleeps;
//!   vfork wait uses arm/recheck/commit with killable-only wake.
//! - **Failure:** Invalid flags, oversized vectors, exit interrupts, busy
//!   staging slots, timeouts, and malformed replies cancel tickets/work and
//!   return explicit Linux errnos without partial execution.
//! - **Forbidden:** No unbounded staging wait, dirty control-envelope reuse on
//!   poll/cancel, early vfork wakeup on non-exit signals, or unvalidated reply
//!   acceptance.
//! - **Evidence:** `scheduling-context-budget`, `ipc-reply-deadline`, and
//!   `service_ops/ipc_helpers/tests.rs`.
use super::*;

pub fn copy_string_vector(
    vector_ptr: u64,
    max_count: usize,
    dest: &mut [u8],
    dest_len: &mut u32,
    dest_count: &mut u16,
) -> Result<(), i64> {
    *dest_len = 0;
    *dest_count = 0;
    if vector_ptr == 0 {
        return Ok(());
    }
    let mut cursor = vector_ptr;
    let mut offset = 0usize;
    for count in 0..max_count {
        let mut ptr_bytes = [0_u8; size_of::<u64>()];
        usermem::copy_from_current_user_exact(cursor, &mut ptr_bytes)
            .map_err(address_space_error_to_linux_errno)?;
        let value_ptr = u64::from_ne_bytes(ptr_bytes);
        if value_ptr == 0 {
            *dest_len = offset as u32;
            *dest_count = count as u16;
            return Ok(());
        }
        let value = usermem::read_current_user_c_string(value_ptr, dest.len())
            .map_err(address_space_error_to_linux_errno)?;
        let needed = value.len().checked_add(1).ok_or(LINUX_E2BIG)?;
        if offset.checked_add(needed).ok_or(LINUX_E2BIG)? > dest.len() {
            return Err(LINUX_E2BIG);
        }
        dest[offset..offset + value.len()].copy_from_slice(value.as_bytes());
        offset += value.len();
        dest[offset] = 0;
        offset += 1;
        cursor = cursor
            .checked_add(size_of::<u64>() as u64)
            .ok_or(LINUX_EINVAL)?;
    }
    Err(LINUX_E2BIG)
}

fn normalize_proc_components(raw_path: &str) -> Option<Vec<&str>> {
    if !raw_path.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in raw_path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    Some(parts)
}

fn parse_decimal_pid(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse().ok()).flatten()
}

pub(in crate::user::syscall::linux::service_ops) fn resolve_exec_path(
    raw_path: &str,
    caller_pid: Option<u64>,
    caller_exec_path: Option<&str>,
) -> Result<String, i64> {
    if let Some(parts) = normalize_proc_components(raw_path)
        && let ["proc", dir, "exe"] = parts.as_slice()
    {
        let matches_caller = *dir == "self"
            || *dir == "thread-self"
            || caller_pid.is_some_and(|pid| parse_decimal_pid(dir) == Some(pid));
        if !matches_caller {
            return Err(LINUX_ENOENT);
        }
        return caller_exec_path
            .filter(|path| path.starts_with('/'))
            .map(String::from)
            .ok_or(LINUX_ENOENT);
    }
    if let Ok(super::super::super::kernel_vfs::PathRoute::Local { canonical, .. }) =
        super::super::super::kernel_vfs::resolve_route(super::super::super::kernel_vfs::AT_FDCWD, raw_path, true)
    {
        return Ok(canonical);
    }
    if !raw_path.starts_with('/') {
        return super::super::super::kernel_vfs::make_absolute_path_with_cwd(raw_path);
    }
    Ok(String::from(raw_path))
}

pub fn loaderd_exec(
    frame: &mut SyscallFrame,
    op: u16,
    dirfd: u64,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    flags: u64,
) -> u64 {
    let flags = flags as u32; // Linux declares the execveat argument as int.
    if op == PROCD_OP_EXECVEAT {
        let known = (linux_abi::AT_SYMLINK_NOFOLLOW | linux_abi::AT_EMPTY_PATH) as u32;
        if flags & !known != 0 {
            return linux_errno(LINUX_EINVAL);
        }
        if flags != 0 || !is_linux_at_fdcwd(dirfd) {
            // Preserve glibc's fexecve fallback for recognized, unsupported flags.
            return linux_errno(LINUX_ENOSYS);
        }
    }
    let raw_exec_path = match copy_current_user_path(path_ptr, PROCD_PATH_CAPACITY) {
        Ok(path) => path,
        Err(errno) => return linux_errno(errno),
    };
    let caller_pid = multitask::current_user_process_id();
    let caller_exec_path = multitask::with_current_user_process_state(|_, _, state| {
        String::from(state.exec_path())
    });
    let exec_path = match resolve_exec_path(
        raw_exec_path.as_str(),
        caller_pid,
        caller_exec_path.as_deref(),
    ) {
        Ok(path) => path,
        Err(errno) => return linux_errno(errno),
    };
    let Some((caller_pid, caller_tid)) = caller_pid.zip(multitask::current_user_thread_id()) else {
        return linux_errno(LINUX_ESRCH);
    };
    let exec_ticket = match proc_broker_ops::authorize_exec_ticket_for_current(caller_pid, caller_tid) {
        Ok(ticket) => ticket,
        Err(errno) => return linux_errno(errno),
    };
    let mut loader_req = alloc_box_zeroed::<rustos_user_abi::syscall::LoaderSpawnRequest>();
    loader_req.version = rustos_user_abi::syscall::LOADER_REQUEST_ABI_VERSION;
    loader_req.op = rustos_user_abi::syscall::LOADER_OP_EXEC_TARGET;
    loader_req.flags = flags;
    loader_req.target_pid = caller_pid;
    loader_req.target_tid = caller_tid;
    loader_req.requester_pid = caller_pid;
    loader_req.exec_ticket = exec_ticket;
    loader_req.exec_dirfd = (linux_abi::AT_FDCWD as i64) as u64;
    if exec_path.len() > loader_req.exec_path.len() {
        proc_broker_ops::cancel_exec_ticket_direct(exec_ticket, caller_pid, caller_tid);
        return linux_errno(LINUX_EINVAL);
    }
    loader_req.exec_path_len = exec_path.len() as u32;
    loader_req.exec_path[..exec_path.len()].copy_from_slice(exec_path.as_bytes());
    if let Err(errno) = copy_string_vector(
        argv_ptr,
        LOADER_SPAWN_MAX_ARG_COUNT,
        &mut loader_req.argv_bytes,
        &mut loader_req.argv_bytes_len,
        &mut loader_req.argv_count,
    ) {
        proc_broker_ops::cancel_exec_ticket_direct(exec_ticket, caller_pid, caller_tid);
        return linux_errno(errno);
    }
    if let Err(errno) = copy_string_vector(
        envp_ptr,
        LOADER_SPAWN_MAX_ENV_COUNT,
        &mut loader_req.env_bytes,
        &mut loader_req.env_bytes_len,
        &mut loader_req.env_count,
    ) {
        proc_broker_ops::cancel_exec_ticket_direct(exec_ticket, caller_pid, caller_tid);
        return linux_errno(errno);
    }
    match call_loaderd_exec_target(&mut loader_req) {
        Ok(()) if apply_pending_exec_transition(frame) => frame.rax,
        Ok(()) => {
            proc_broker_ops::cancel_exec_ticket_direct(exec_ticket, caller_pid, caller_tid);
            linux_errno(LINUX_EINVAL)
        }
        Err(errno) => {
            proc_broker_ops::cancel_exec_ticket_direct(exec_ticket, caller_pid, caller_tid);
            linux_errno(errno)
        }
    }
}

/// Calls `loaderd` directly for `LOADER_OP_EXEC_TARGET`, polling through
/// `LOADER_WORK_PENDING` / `LOADER_WORK_BUSY` under a single absolute deadline
/// and canceling staged work on failure or timeout.
///
/// `LOADER_OP_POLL_WORK` and `LOADER_OP_CANCEL_WORK` require a clean control
/// envelope (only `version`, `op`, `requester_pid`, `work_id`, `deadline_ns`
/// populated); reusing the dirty `LOADER_OP_EXEC_TARGET` request made `loaderd`
/// reject every poll/cancel with `EINVAL` and leak its 2 staging slots until
/// their 4-second deadline expired.
pub(super) fn loader_work_control_request(
    op: u16,
    requester_pid: u64,
    work_id: u64,
    deadline_ns: u64,
) -> rustos_user_abi::syscall::LoaderSpawnRequest {
    rustos_user_abi::syscall::LoaderSpawnRequest {
        version: rustos_user_abi::syscall::LOADER_REQUEST_ABI_VERSION,
        op,
        requester_pid,
        work_id,
        deadline_ns,
        ..rustos_user_abi::syscall::LoaderSpawnRequest::default()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoaderExecReply {
    Success,
    Pending { work_id: u64, completed_bytes: u64 },
    Busy,
    Error(i64),
}

pub(super) fn loader_cancel_timeout_ms(request_end_ns: u64, now_ns: u64) -> Option<u64> {
    use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
    use rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;

    if now_ns >= request_end_ns {
        return None;
    }
    let cleanup = AbsoluteDeadline::at(request_end_ns.min(
        now_ns.saturating_add(IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS.saturating_mul(NANOS_PER_MILLI)),
    ));
    cleanup
        .child_timeout_ms(now_ns, IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS)
        .ok()
}

pub(super) fn validate_loader_exec_reply(
    response: &rustos_user_abi::syscall::LoaderSpawnResponse,
    wire_op: u16,
    requester_pid: u64,
    current_work_id: u64,
    last_completed_bytes: u64,
) -> Result<LoaderExecReply, i64> {
    use rustos_user_abi::syscall::{
        LOADER_OP_EXEC_TARGET, LOADER_REQUEST_ABI_VERSION, LOADER_WORK_BUSY, LOADER_WORK_PENDING,
        PROC_BROKER_FORMAT_ELF64, VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
    };
    const MAX_LINUX_ERRNO: i32 = 4095;

    if !(0..=MAX_LINUX_ERRNO).contains(&response.status) {
        return Err(LINUX_EPROTO);
    }
    if response.version != LOADER_REQUEST_ABI_VERSION
        || response.op != wire_op
        || response.reserved0 != 0
        || response.reserved1 != 0
        || response.reserved2 != 0
        || response.completed_bytes > response.file_bytes
        || response.file_bytes > VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES
        || response.completed_bytes < last_completed_bytes
    {
        return Err(LINUX_EINVAL);
    }
    if response.status == LOADER_WORK_PENDING {
        if response.work_id == 0
            || (current_work_id != 0 && response.work_id != current_work_id)
            || response.pid != -1
            || response.image_format != 0
        {
            return Err(LINUX_EINVAL);
        }
        return Ok(LoaderExecReply::Pending {
            work_id: response.work_id,
            completed_bytes: response.completed_bytes,
        });
    }
    if response.work_id != 0 {
        return Err(LINUX_EINVAL);
    }
    if response.status == LOADER_WORK_BUSY && wire_op == LOADER_OP_EXEC_TARGET {
        if current_work_id != 0
            || response.pid != -1
            || response.completed_bytes != 0
            || response.file_bytes != 0
            || response.image_format != 0
        {
            return Err(LINUX_EINVAL);
        }
        return Ok(LoaderExecReply::Busy);
    }
    if response.status == 0 {
        let expected_pid = i64::try_from(requester_pid).map_err(|_| LINUX_EINVAL)?;
        if response.pid != expected_pid
            || response.image_format != PROC_BROKER_FORMAT_ELF64
            || response.file_bytes == 0
            || response.completed_bytes != response.file_bytes
        {
            return Err(LINUX_EINVAL);
        }
        return Ok(LoaderExecReply::Success);
    }
    if response.pid > 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(LoaderExecReply::Error(i64::from(response.status)))
}

fn record_exec_notify_fallback(requester_pid: u64, err: kernel_ipc_runtime::api::IpcError) {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let code = match err {
        kernel_ipc_runtime::api::IpcError::InvalidHandle => 1,
        kernel_ipc_runtime::api::IpcError::InvalidArgument => 2,
        kernel_ipc_runtime::api::IpcError::PermissionDenied => 3,
        kernel_ipc_runtime::api::IpcError::PeerClosed => 4,
        kernel_ipc_runtime::api::IpcError::BufferTooSmall => 5,
        kernel_ipc_runtime::api::IpcError::NoMemory => 6,
    };
    // ORDERING: Relaxed; bounds diagnostic volume under notify-pool exhaustion.
    if RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 32 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "linux-exec-notify-fallback",
            requester_pid,
            code,
        );
    }
}

fn sleep_loader_backoff_until(
    backoff_ms: u64,
    deadline_end_ns: u64,
    should_abort: impl Fn() -> bool,
) -> Result<(), i64> {
    let now_ns = crate::arch::rtc::monotonic_nanos();
    if should_abort() {
        return Err(LINUX_EINTR);
    }
    let Some(remaining_ns) = deadline_end_ns.checked_sub(now_ns).filter(|&ns| ns != 0) else {
        return Err(LINUX_ETIMEDOUT);
    };
    let wait_ns = backoff_ms
        .saturating_mul(rustos_user_abi::deadline::NANOS_PER_MILLI)
        .min(remaining_ns);
    crate::arch::rtc::sleep_nanos_unless_with_post_arm(wait_ns, &should_abort, &should_abort);
    if should_abort() {
        return Err(LINUX_EINTR);
    }
    Ok(())
}

fn call_loaderd_exec_target(
    request: &mut rustos_user_abi::syscall::LoaderSpawnRequest,
) -> Result<(), i64> {
    use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
    use rustos_user_abi::performance::EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS;
    use rustos_user_abi::syscall::{
        LoaderSpawnResponse, IPC_SERVICE_LOADERD, IPC_SERVICE_VFSD, LOADER_OP_CANCEL_WORK,
        LOADER_OP_EXEC_TARGET, LOADER_OP_POLL_WORK, LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER,
    };

    let class = ipc_ops::ServiceIpcClass::BootControl;
    let deadline = AbsoluteDeadline::after(
        crate::arch::rtc::monotonic_nanos(),
        EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS.saturating_mul(NANOS_PER_MILLI),
    );
    request.deadline_ns = deadline.end_ns();
    let requester_pid = request.requester_pid;
    let notify_guard = match ipc_ops::KernelNotifyEndpointGuard::new(
        requester_pid,
        &[IPC_SERVICE_LOADERD, IPC_SERVICE_VFSD],
    ) {
        Ok(guard) => Some(guard),
        Err(kernel_ipc_runtime::api::IpcError::NoMemory) => {
            record_exec_notify_fallback(requester_pid, kernel_ipc_runtime::api::IpcError::NoMemory);
            None
        }
        Err(err) => {
            record_exec_notify_fallback(requester_pid, err);
            return Err(LINUX_EINVAL);
        }
    };
    if let Some(ref guard) = notify_guard {
        request.flags |= LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER;
        request.completion_endpoint = guard.endpoint_handle();
    } else {
        request.flags &= !LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER;
        request.completion_endpoint = 0;
    }
    let cancel_work = |work_id: u64| {
        if work_id == 0 {
            return;
        }
        let now_ns = crate::arch::rtc::monotonic_nanos();
        let Some(timeout_ms) = loader_cancel_timeout_ms(deadline.end_ns(), now_ns) else {
            return;
        };
        let cancel_req = loader_work_control_request(
            LOADER_OP_CANCEL_WORK,
            requester_pid,
            work_id,
            deadline.end_ns(),
        );
        let _: Result<alloc::boxed::Box<LoaderSpawnResponse>, i64> =
            call_fixed_service_rpc_boxed_with_authority(
                IPC_SERVICE_LOADERD,
                &cancel_req,
                class,
                timeout_ms,
                ipc_ops::ReplyAuthority::ReceiveThread,
            );
    };
    let mut work_id = 0_u64;
    let mut wire_op = LOADER_OP_EXEC_TARGET;
    let mut last_completed_bytes = 0_u64;
    let mut backoff_ms = 5_u64;
    loop {
        if super::super::super::process_termination::current_process_is_exiting() {
            cancel_work(work_id);
            return Err(LINUX_EINTR);
        }
        let now_ns = crate::arch::rtc::monotonic_nanos();
        let budget_ms = match deadline.child_timeout_ms(now_ns, EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS) {
            Ok(ms) => ms,
            Err(_) => {
                cancel_work(work_id);
                return Err(LINUX_ETIMEDOUT);
            }
        };
        let response_result: Result<alloc::boxed::Box<LoaderSpawnResponse>, i64> =
            if wire_op == LOADER_OP_EXEC_TARGET {
                call_fixed_service_rpc_boxed_with_authority(
                    IPC_SERVICE_LOADERD,
                    request,
                    class,
                    budget_ms,
                    ipc_ops::ReplyAuthority::ReceiveThread,
                )
            } else {
                let poll_req = loader_work_control_request(
                    wire_op,
                    requester_pid,
                    work_id,
                    deadline.end_ns(),
                );
                call_fixed_service_rpc_boxed_with_authority(
                    IPC_SERVICE_LOADERD,
                    &poll_req,
                    class,
                    budget_ms,
                    ipc_ops::ReplyAuthority::ReceiveThread,
                )
            };
        let response = match response_result {
            Ok(resp) => resp,
            Err(errno) => {
                cancel_work(work_id);
                return Err(errno);
            }
        };
        match validate_loader_exec_reply(
            &response,
            wire_op,
            requester_pid,
            work_id,
            last_completed_bytes,
        ) {
            Ok(LoaderExecReply::Pending {
                work_id: next_work_id,
                completed_bytes,
            }) => {
                if work_id == 0 {
                    backoff_ms = 5;
                }
                work_id = next_work_id;
                last_completed_bytes = completed_bytes;
                wire_op = LOADER_OP_POLL_WORK;
                if let Some(ref guard) = notify_guard {
                    let wait_now = crate::arch::rtc::monotonic_nanos();
                    let wait_end_ns = deadline.end_ns().min(wait_now.saturating_add(
                        rustos_user_abi::timeouts::COMPLETION_WAIT_BACKSTOP_MS
                            .saturating_mul(NANOS_PER_MILLI),
                    ));
                    match ipc_ops::wait_for_endpoint_notify_until(
                        guard.handle(),
                        wait_end_ns,
                        super::super::super::process_termination::current_process_is_exiting,
                    ) {
                        ipc_ops::NotifyWaitOutcome::Aborted => {
                            cancel_work(work_id);
                            return Err(LINUX_EINTR);
                        }
                        ipc_ops::NotifyWaitOutcome::Notified
                        | ipc_ops::NotifyWaitOutcome::TimedOut => {}
                    }
                } else if let Err(errno) = sleep_loader_backoff_until(
                    backoff_ms,
                    deadline.end_ns(),
                    super::super::super::process_termination::current_process_is_exiting,
                ) {
                    cancel_work(work_id);
                    return Err(errno);
                } else {
                    backoff_ms = (backoff_ms * 2).min(50);
                }
                continue;
            }
            Ok(LoaderExecReply::Busy) => {
                if let Err(errno) = sleep_loader_backoff_until(
                    backoff_ms,
                    deadline.end_ns(),
                    super::super::super::process_termination::current_process_is_exiting,
                ) {
                    return Err(errno);
                }
                backoff_ms = (backoff_ms * 2).min(50);
                continue;
            }
            Ok(LoaderExecReply::Success) => return Ok(()),
            Ok(LoaderExecReply::Error(errno)) => {
                cancel_work(work_id);
                return Err(errno);
            }
            Err(errno) => {
                cancel_work(work_id);
                return Err(errno);
            }
        }
    }
}

fn is_linux_at_fdcwd(dirfd: u64) -> bool {
    const AT_FDCWD_I64: u64 = (-100_i64) as u64;
    const AT_FDCWD_I32: u64 = 0xffff_ff9c;
    dirfd == AT_FDCWD_I64 || dirfd == AT_FDCWD_I32 || dirfd == linux_abi::AT_FDCWD as u64
}

pub fn syscalld_fork(
    frame: &SyscallFrame,
    clone_flags: u64,
    stack_ptr: u64,
    ptid_ptr: u64,
    ctid_ptr: u64,
    tls: u64,
) -> u64 {
    let mut request = new_syscalld_fork_request();
    request.arg0 = clone_flags;
    request.arg1 = stack_ptr;
    request.arg2 = ptid_ptr;
    request.arg3 = ctid_ptr;
    request.arg4 = tls;
    request.registers = frame_to_user_registers(frame);
    let call = match proc_broker_ops::ForkCall::begin(&mut request) {
        Ok(call) => call,
        Err(errno) => return fork_refused(3, errno),
    };
    let child_pid = match call_syscalld_fork(&request) {
        Ok(response) if response.status == 0 => {
            if response.result <= 0
                || response.action != 0
                || response.signal != 0
                || ensure_empty_procd_response(&response).is_err()
            {
                return fork_refused(3, LINUX_EIO);
            }
            let result = call.accept(response.result as u64);
            if (result as i64) <= 0 {
                return result;
            }
            result
        }
        Ok(response) => return fork_refused(1, response.status.unsigned_abs() as i64),
        Err(errno) => return fork_refused(2, errno),
    };
    if clone_flags & linux_abi::CLONE_VFORK != 0 {
        wait_for_vfork_completion(child_pid);
    }
    child_pid
}

fn wait_for_vfork_completion(child_pid: u64) {
    let Some(parent_tid) = multitask::current_task_id() else {
        return;
    };
    let parent_pid = multitask::current_user_process_id();
    loop {
        if multitask::take_vfork_done(child_pid, parent_tid) {
            return;
        }
        while !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(parent_tid) {
                multitask::cancel_vfork_wait(child_pid, parent_tid);
                return;
            }
            if multitask::take_vfork_done(child_pid, parent_tid) {
                return;
            }
            multitask::cond_resched();
        }
        if multitask::take_vfork_done(child_pid, parent_tid) {
            let _ = multitask::cancel_block_current_task();
            return;
        }
        if !multitask::is_user_task_alive(child_pid)
            || parent_pid.is_some_and(multitask::is_user_process_exiting)
        {
            let _ = multitask::cancel_block_current_task();
            multitask::cancel_vfork_wait(child_pid, parent_tid);
            return;
        }
        // The vfork parent runs on the child's shared stack, so the wait is
        // killable only (as on Linux): a pending signal must not resume it
        // early. The parent-exiting exit above is the only abandon path.
        if multitask::commit_block_current_task_and_yield().is_none() {
            multitask::yield_now();
            continue;
        }
        if multitask::take_vfork_done(child_pid, parent_tid) {
            return;
        }
    }
}

/// A fork that `syscalld` refused (`1`: its policy reply carried the errno) or
/// that never got an answer (`2`: the call itself failed or timed out).
/// Without this a bare `EAGAIN` from `fork` cannot be told apart from
/// `syscalld` being unresponsive; the count is bounded so a fork storm stays cheap.
fn fork_refused(source: u64, errno: i64) -> u64 {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; a counter bounding telemetry volume.
    if RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 32 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "linux-fork-syscalld-refused",
            source,
            errno.unsigned_abs(),
        );
    }
    linux_errno(errno)
}

fn frame_to_user_registers(frame: &SyscallFrame) -> RustosUserRegisters {
    RustosUserRegisters {
        rax: frame.rax,
        rbx: frame.rbx,
        rcx: frame.user_rip,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        rbp: frame.rbp,
        rsp: frame.user_rsp,
        rip: frame.user_rip,
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.user_rflags,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
        rflags: frame.user_rflags,
    }
}

fn new_syscalld_fork_request() -> alloc::boxed::Box<ProcdIpcRequest> {
    let stamp = CallerStamp::current_ids_only();
    let mut request = alloc_box_zeroed::<ProcdIpcRequest>();
    request.version = rustos_user_abi::syscall::PROCD_IPC_ABI_VERSION;
    request.op = PROCD_OP_FORK;
    request.pid = stamp.pid;
    request.tid = stamp.tid;
    // Keep the parent identity used by syscalld's fork admission check.
    request.parent_pid = if stamp.pid != 0 {
        multitask::parent_process_id_of(stamp.pid).unwrap_or(0)
    } else {
        0
    };
    request
}

/// One `syscalld` fork call. A `NotAccepted` refusal (`syscalld`'s fork lane
/// full) is retried inside the call's one absolute deadline; see `fork_rpc`.
/// Always uses detachable reply authority.
pub fn call_syscalld_fork(
    request: &ProcdIpcRequest,
) -> Result<alloc::boxed::Box<ProcdIpcResponse>, i64> {
    let start_ticks = crate::arch::rtc::ticks();
    let response = fork_rpc::call_fork_rpc_impl(request)?;
    diagnostics::log_slow_service_call(
        "syscalld.fork",
        request.op,
        ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()),
        request.pid,
        request.tid,
        response.status as i64,
        None,
    );
    Ok(response)
}

pub(super) fn validate_procd_response_envelope(
    request_op: u16,
    response: &ProcdIpcResponse,
) -> Result<(), i64> {
    if response.version != rustos_user_abi::syscall::PROCD_IPC_ABI_VERSION
        || response.op != request_op
        || response.reserved0 != 0
        || response.reserved1 != 0
        || response.payload_len as usize > response.payload.len()
    {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub fn ensure_empty_procd_response(response: &ProcdIpcResponse) -> Result<(), i64> {
    if response.version != rustos_user_abi::syscall::PROCD_IPC_ABI_VERSION
        || response.payload_len != 0
        || response.reserved0 != 0
        || response.reserved1 != 0
    {
        return Err(LINUX_EINVAL);
    }
    check_ipc_status(response.status)
}
