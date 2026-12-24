//! Bounded service-call helpers and deferred mutation settlement.
//!
//! - **Owner:** Compat owns envelope transport; each target service owns the
//!   remote object and mutation policy.
//! - **Boundary:** Service replies and local deferred-work records are admitted
//!   against the exact request, process, and provider generation.
//! - **Lifecycle:** Stage mutation, issue a finite call, commit or enqueue one
//!   retry owner, then settle/cancel on restart, exec, close, or exit.
//! - **Concurrency:** No local state lock is held across discovery or
//!   synchronous IPC; empty maintenance turns perform no discovery.
//! - **Failure:** Timeout, EPIPE, malformed response, queue full, and provider
//!   revoke retain or withdraw exactly the correct reference.
//! - **Forbidden:** No unbounded retry, allocate-under-lock queue growth,
//!   fabricated success, or stale provider replay.
//! - **Evidence:** `vfs-open-description`.
use super::*;
use super::super::broker_ops::input_broker_ops::{
    InputReadAttempt, InputReadDescription, InputReadOutcome, input_read_description,
};
use alloc::string::String;
use nucleus_core::util::{
    lockdep::{LockClass, TrackedSpinLock},
    ring::RingBuffer,
};
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY, COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD,
    COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD, VFS_CLOSE_ACK_BATCH_MAX,
    VFS_IPC_OP_CHECKPOINT_ACK_BATCH, VFS_IPC_RESPONSE_HEADER_BYTES, VfsCloseAck,
};
use rustos_user_abi::wire::UserWire;

#[path = "ipc_helpers/bootstrap_spawn.rs"]
mod bootstrap_spawn;
#[path = "ipc_helpers_deadline.rs"]
pub(super) mod deadline;
#[path = "ipc_helpers_diagnostics.rs"]
mod diagnostics;
#[path = "ipc_helpers/netd_socket_reply.rs"]
mod netd_socket_reply;
#[path = "ipc_helpers/fork_rpc.rs"]
mod fork_rpc;
pub use bootstrap_spawn::syscall_linux_loader_spawn_exec;
use netd_socket_reply::{
    call_netd_socket_ipc_request_impl, netd_reply_uses_prepared_socket_header,
};
#[cfg(test)]
use netd_socket_reply::netd_reply_uses_prepared_socket;
#[cfg(test)]
use netd_socket_reply::{
    install_prepared_netd_socket_response, prepared_netd_socket_response_matches,
};

// One extra storage slot preserves replay ownership while the foreground
// fills ordinary admission capacity with confirmed visibility ACKs.
const PENDING_VFS_MUTATION_CAPACITY: usize = 32 * 1024;
// Each unacknowledged close retains its tombstone and up to eight path
// chunks. Limit ordinary deferred ACK admission well below the 16K vfsd
// checkpoint record limit; leave the larger queue reserved for recovery.
const VFS_DEFERRED_ACK_HIGH_WATER: usize = 256;
const PENDING_VFS_MUTATION_STORAGE_CAPACITY: usize = PENDING_VFS_MUTATION_CAPACITY + 1;
const PENDING_VFS_PAYLOAD_CAPACITY: usize = 64;
const HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS: usize = 1;
// The vfsd receiver is shared with foreground callers. The 16-item wire
// bound permits bulk transport but holding the receive turn that long hurt
// caller p99. Keep light queues scalar and bound each catch-up turn.
const CLOSE_ACK_BATCH_BACKLOG: usize = 8;
const CLOSE_ACKS_PER_TURN: usize = 4;
const _: () = assert!(CLOSE_ACKS_PER_TURN <= VFS_CLOSE_ACK_BATCH_MAX);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VfsMutationLane {
    Description(u64),
    Epoll(u64),
    ProviderObject(u64, u64),
}

impl VfsMutationLane {
    fn for_request(request: &VfsIpcRequest) -> Result<Self, i64> {
        if request.op == VFS_IPC_OP_POLL_QUERY && request.arg0 == VFS_POLL_QUERY_EPOLL_PURGE_OBJECT {
            return Ok(if request.arg1 == u64::from(WAITSET_PROVIDER_VFSD) {
                Self::Description(request.arg2)
            } else { Self::ProviderObject(request.arg1, request.arg2) });
        }
        if request.op == VFS_IPC_OP_CHECKPOINT_ACK && request.arg2 == u64::from(VFS_IPC_OP_POLL_QUERY) {
            // A purge ACK carries the original mutation ID, not its target.
            // Its queue owner must inherit the original typed lane explicitly.
            if request.arg3 == VFS_POLL_QUERY_EPOLL_PURGE_OBJECT { return Err(LINUX_EINVAL); }
            return Ok(Self::Epoll(request.remote_id));
        }
        Ok(if request.op == VFS_IPC_OP_POLL_QUERY { Self::Epoll(request.remote_id) }
            else { Self::Description(request.remote_id) })
    }
}

#[derive(Clone, Copy)]
struct PendingVfsMutation {
    lane: VfsMutationLane,
    lane_head: bool,
    op: u16,
    fd: u64,
    remote_id: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    flags: u32,
    dirfd: u64,
    operation_hi: u64,
    operation_lo: u64,
    payload_len: u32,
    payload: [u8; PENDING_VFS_PAYLOAD_CAPACITY],
}

const VFS_CURSOR_GATE_SLOTS: usize = 64;
/// A cursor gate wait is a state-mutation transaction wait (`IPC_STATE_MUTATION_HARD_LIMIT_MS`);
/// expiry reports `ETIMEDOUT`, never `EBUSY`.
const VFS_CURSOR_GATE_WAIT_MS: u64 = rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS;

enum VfsCursorClaim {
    Claimed,
    Busy,
}

struct PendingVfsMutationQueue<const N: usize> {
    entries: RingBuffer<PendingVfsMutation, N>,
    in_flight: Option<PendingVfsMutation>,
    /// A batch retains custody in the physical FIFO prefix. Leaving it in
    /// place preserves duplicate/lane detection and reserves all retry slots.
    close_ack_batch_len: usize,
    retry_scalar_once: bool,
    /// Descriptions whose foreground cursor transaction (prepare, copy, settle)
    /// is open. vfsd refuses a second cursor operation on a prepared
    /// description with EBUSY, so the compat layer serialises them here.
    cursor_owners: [Option<u64>; VFS_CURSOR_GATE_SLOTS],
}

impl<const N: usize> PendingVfsMutationQueue<N> {
    const fn new() -> Self {
        Self {
            entries: RingBuffer::new(), in_flight: None, close_ack_batch_len: 0,
            retry_scalar_once: false, cursor_owners: [None; VFS_CURSOR_GATE_SLOTS],
        }
    }

    /// A description is claimable only when no foreground transaction owns it
    /// and no deferred mutation (an unsettled COMMIT/CANCEL, a retained close)
    /// is queued or being replayed for it: vfsd would still see it as prepared.
    fn try_claim_cursor(&mut self, remote_id: u64) -> VfsCursorClaim {
        let lane = VfsMutationLane::Description(remote_id);
        if self.cursor_owners.contains(&Some(remote_id)) || self.any(|entry| entry.lane == lane) {
            return VfsCursorClaim::Busy;
        }
        match self.cursor_owners.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => { *slot = Some(remote_id); VfsCursorClaim::Claimed }
            None => VfsCursorClaim::Busy,
        }
    }

    fn release_cursor(&mut self, remote_id: u64) {
        let slot = self.cursor_owners.iter_mut().find(|slot| **slot == Some(remote_id));
        debug_assert!(slot.is_some(), "cursor gate released without an owner");
        if let Some(slot) = slot { *slot = None; }
    }

    fn len(&self) -> usize { self.entries.len() }

    fn any(&self, mut predicate: impl FnMut(&PendingVfsMutation) -> bool) -> bool {
        self.in_flight.as_ref().is_some_and(&mut predicate) || self.entries.any(predicate)
    }

    fn push(&mut self, mut pending: PendingVfsMutation) -> bool {
        pending.lane_head = !self.any(|entry| entry.lane == pending.lane);
        self.entries.push(pending)
    }

    fn claim_close_ack_batch(&mut self) -> Option<([PendingVfsMutation; CLOSE_ACKS_PER_TURN], usize)> {
        if self.in_flight.is_some() || self.close_ack_batch_len != 0 {
            return None;
        }
        if core::mem::take(&mut self.retry_scalar_once) {
            return None;
        }
        let head = self.entries.peek()?;
        if !head.is_close_ack_head() || self.entries.len() < 2 {
            return None;
        }
        let mut batch = [head; CLOSE_ACKS_PER_TURN];
        let copied = self.entries.copy_into(&mut batch);
        let count = batch[..copied].iter().take_while(|entry| entry.is_close_ack_head()).count();
        if count < 2 {
            return None;
        }
        self.close_ack_batch_len = count;
        Some((batch, count))
    }

    fn finish_close_ack_batch(&mut self, settled: u64) -> usize {
        let count = core::mem::take(&mut self.close_ack_batch_len);
        assert!((2..=CLOSE_ACKS_PER_TURN).contains(&count) && settled >> count == 0);
        for i in 0..count {
            let pending = self.entries.pop().expect("in-flight ACK is still the FIFO head");
            assert!(pending.is_close_ack_head());
            self.in_flight = Some(pending);
            self.finish(pending, (settled & (1 << i) == 0).then_some(pending));
        }
        // Mixed-version providers or partial failure must not starve scalar
        // replay; validated successes are never put back in custody.
        let completed = settled.count_ones() as usize;
        self.retry_scalar_once = completed != count;
        completed
    }

    /// Claims the single replay owner for the first lane head (optionally of
    /// one lane). Returns `None` while another replayer holds the owner.
    fn pop(&mut self, lane: Option<VfsMutationLane>) -> Option<PendingVfsMutation> {
        if self.in_flight.is_some() || self.close_ack_batch_len != 0 { return None; }
        let pending = self.entries.remove_first(|entry| entry.lane_head && lane.is_none_or(|lane| entry.lane == lane));
        assert!(pending.is_some() || lane.is_some() || self.entries.is_empty(), "nonempty VFS queue needs a lane head");
        self.in_flight = pending;
        pending
    }

    fn finish(&mut self, pending: PendingVfsMutation, retry: Option<PendingVfsMutation>) {
        let held = self.in_flight.take().expect("VFS replay must retain its in-flight owner");
        assert!((held.op, held.lane, held.operation_hi, held.operation_lo) ==
            (pending.op, pending.lane, pending.operation_hi, pending.operation_lo));
        let next = retry.or_else(|| self.entries.remove_first(|entry| entry.lane == pending.lane));
        if let Some(mut next) = next {
            assert_eq!(next.lane, pending.lane, "replacement must stay in its typed lane");
            next.lane_head = true;
            // Only lane heads rotate. Followers retain order and cannot
            // overtake a settlement whose response alone may have been lost.
            assert!(self.entries.push(next), "popped vfs mutation must have retry capacity");
        }
    }
}

static PENDING_VFS_MUTATIONS: TrackedSpinLock<
    PendingVfsMutationQueue<PENDING_VFS_MUTATION_STORAGE_CAPACITY>,
    { LockClass::VfsDeferredMutation as u8 },
> = TrackedSpinLock::new(PendingVfsMutationQueue::new());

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

pub(super) fn resolve_exec_path(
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
    if let Ok(super::super::kernel_vfs::PathRoute::Local { canonical, .. }) =
        super::super::kernel_vfs::resolve_route(super::super::kernel_vfs::AT_FDCWD, raw_path, true)
    {
        return Ok(canonical);
    }
    if !raw_path.starts_with('/') {
        return super::super::kernel_vfs::make_absolute_path_with_cwd(raw_path);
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
fn loader_work_control_request(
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
enum LoaderExecReply {
    Success,
    Pending { work_id: u64, completed_bytes: u64 },
    Busy,
    Error(i64),
}

fn loader_cancel_timeout_ms(request_end_ns: u64, now_ns: u64) -> Option<u64> {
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

fn validate_loader_exec_reply(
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
        if super::super::process_termination::current_process_is_exiting() {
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
                        super::super::process_termination::current_process_is_exiting,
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
                    super::super::process_termination::current_process_is_exiting,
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
                    super::super::process_termination::current_process_is_exiting,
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

fn validate_procd_response_envelope(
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

pub fn new_vfs_request(op: u16) -> alloc::boxed::Box<VfsIpcRequest> {
    let mut request = alloc_box_zeroed::<VfsIpcRequest>();
    use rustos_user_abi::syscall::{VFS_METADATA_REPLY_EXACT, vfs_metadata_allows_exact_reply};
    request.version = VFS_IPC_ABI_VERSION;
    request.op = op;
    if vfs_metadata_allows_exact_reply(op) {
        request.arg3 = VFS_METADATA_REPLY_EXACT;
    }
    let mut operation = [0_u8; 16];
    nucleus_core::util::random::Random::new().fill_bytes(&mut operation);
    request.operation_hi = u64::from_le_bytes(operation[..8].try_into().unwrap());
    request.operation_lo = u64::from_le_bytes(operation[8..].try_into().unwrap());
    if request.operation_hi == 0 && request.operation_lo == 0 {
        request.operation_lo = 1;
    }
    populate_vfs_identity(&mut request);
    request
}

pub fn mint_service_object_id() -> u64 {
    let mut bytes = [0_u8; 8];
    nucleus_core::util::random::Random::new().fill_bytes(&mut bytes);
    u64::from_le_bytes(bytes).max(1)
}

pub fn populate_vfs_identity(request: &mut VfsIpcRequest) {
    // IPC receive stamps the sender from the task's log identity, which
    // remains available after the process is sealed for exit. The visible
    // process snapshot deliberately disappears at that point, but final
    // CLOSE and its checkpoint ACK must still identify their actual sender.
    set_vfs_sender_identity(request, current_ipc_sender_ids());
    let stamp = CallerStamp::current();
    request.session_handle = stamp.session_handle;
    request.uid = stamp.uid;
    request.gid = stamp.gid;
    request.euid = stamp.euid;
    request.egid = stamp.egid;
}

fn set_vfs_sender_identity(request: &mut VfsIpcRequest, sender: Option<(u64, u64)>) {
    (request.pid, request.tid) = sender.unwrap_or((0, 0));
}

pub fn populate_vfs_path(request: &mut VfsIpcRequest, path: &str) -> Result<(), i64> {
    let bytes = path.as_bytes();
    if bytes.len() > VFS_IPC_PATH_CAPACITY {
        return Err(LINUX_ENAMETOOLONG);
    }
    request.path_len = bytes.len() as u32;
    request.path[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn check_dirfd_handle_kind(kind: multitask::RemoteVfsHandleKind, path: &str) -> Result<(), i64> {
    if !path.is_empty() && kind != multitask::RemoteVfsHandleKind::Directory {
        Err(LINUX_ENOTDIR)
    } else {
        Ok(())
    }
}

pub(super) fn resolve_vfs_dirfd_remote_id(dirfd: u64, path: &str) -> Result<u64, i64> {
    if !path.starts_with('/') && !is_linux_at_fdcwd_for_vfs(dirfd) {
        let remote = current_remote_vfs_handle(dirfd).ok_or(LINUX_EBADF)?;
        check_dirfd_handle_kind(remote.kind(), path)?;
        return Ok(remote.remote_id());
    }
    Ok(0)
}

pub fn populate_vfs_path_base(
    request: &mut VfsIpcRequest,
    dirfd: u64,
    path: &str,
) -> Result<(), i64> {
    request.dirfd = if is_linux_at_fdcwd_for_vfs(dirfd) {
        linux_abi::AT_FDCWD as u64
    } else {
        dirfd
    };
    if !path.is_empty() && !path.starts_with('/') {
        if is_linux_at_fdcwd_for_vfs(dirfd) {
            let abs = super::super::kernel_vfs::make_absolute_path_with_cwd(path)?;
            request.dirfd = linux_abi::AT_FDCWD as u64;
            return populate_vfs_path(request, &abs);
        }
        if let Some(memfd) = current_memfd_handle(dirfd) {
            if let Some(info) = memfd.proc_snapshot() {
                if !info.directory {
                    return Err(LINUX_ENOTDIR);
                }
                let combined = proc_directory_child_path(&info.link, path);
                request.dirfd = linux_abi::AT_FDCWD as u64;
                return populate_vfs_path(request, &combined);
            }
        }
        if let Some(kv) = multitask::with_current_user_process_state(|_, _, state| {
            match state.handles().get(dirfd) {
                Some(multitask::KernelHandle::KernelVfs(kv)) => Some(kv.clone()),
                _ => None,
            }
        })
        .flatten()
        {
            if kv.kind() != multitask::RemoteVfsHandleKind::Directory {
                return Err(LINUX_ENOTDIR);
            }
            let combined = super::super::kernel_vfs::types::normalize_lexical(kv.path(), path)?;
            request.dirfd = linux_abi::AT_FDCWD as u64;
            return populate_vfs_path(request, &combined);
        }
    }
    let remote_id = resolve_vfs_dirfd_remote_id(dirfd, path)?;
    if remote_id != 0 {
        request.remote_id = remote_id;
    }
    populate_vfs_path(request, path)
}

fn proc_directory_child_path(base: &str, path: &str) -> alloc::string::String {
    // Keep components intact; vfsd owns normalization and caller checks.
    alloc::format!("{}/{}", base, path)
}

#[cfg(test)]
mod proc_directory_base_tests {
    use super::{check_dirfd_handle_kind, multitask, proc_directory_child_path, LINUX_ENOTDIR};

    #[test]
    fn relative_path_retains_components_for_vfs_namespace_resolution() {
        assert_eq!(proc_directory_child_path("/proc/7/fd", "3"), "/proc/7/fd/3");
        assert_eq!(proc_directory_child_path("/proc/7/task/7", "../7/stat"), "/proc/7/task/7/../7/stat");
    }

    #[test]
    fn empty_path_allows_non_directory_remote_vfs_handles() {
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::File, ""),
            Ok(())
        );
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::Device, ""),
            Ok(())
        );
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::File, "child"),
            Err(LINUX_ENOTDIR)
        );
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::Directory, "child"),
            Ok(())
        );
    }
}

#[cfg(test)]
mod ipc_helpers_audit_tests {
    use alloc::boxed::Box;
    use super::*;

    #[test]
    fn netd_request_bytes_rejects_oversized_payload_len() {
        let mut req = Box::new(NetdIpcRequest::default());
        req.payload_len = 0;
        assert_eq!(
            netd_request_bytes(&req).map(<[u8]>::len),
            Ok(NETD_IPC_REQUEST_HEADER_SIZE)
        );
        req.payload_len = 16;
        assert_eq!(
            netd_request_bytes(&req).map(<[u8]>::len),
            Ok(NETD_IPC_REQUEST_HEADER_SIZE + 16)
        );
        req.payload_len = u32::MAX;
        assert_eq!(netd_request_bytes(&req), Err(LINUX_EINVAL));
    }

    #[test]
    fn console_readiness_response_rejects_unknown_flags_or_zero_generation() {
        let mut resp = Box::new(CommercialMaxProtocolResponse::default());
        resp.value1 = 7;
        resp.value0 = SESSIOND_CONSOLE_READINESS_READY | SESSIOND_CONSOLE_READINESS_LIVE;
        assert_eq!(check_console_readiness_response(&resp), Ok(()));

        resp.value1 = 0;
        assert_eq!(check_console_readiness_response(&resp), Err(LINUX_EINVAL));

        resp.value1 = 7;
        resp.payload_len = 1;
        assert_eq!(check_console_readiness_response(&resp), Err(LINUX_EINVAL));

        resp.payload_len = 0;
        resp.value0 = !SESSIOND_CONSOLE_READINESS_MASK;
        assert_eq!(check_console_readiness_response(&resp), Err(LINUX_EINVAL));
    }

    #[test]
    fn devmgrd_ioctl_response_validates_envelope_and_payload_policy() {
        let mut resp = Box::new(DevmgrdDeviceIoctlResponse {
            version: rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION,
            op: rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            status: -(LINUX_EPERM as i32),
            value: 0,
            payload_len: 0,
            reserved1: 0,
            reserved0: 0,
            ..DevmgrdDeviceIoctlResponse::default()
        });
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                false,
                &resp,
            ),
            Ok(-(LINUX_EPERM as i32))
        );

        resp.payload_len = 4;
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                false,
                &resp,
            ),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                true,
                &resp,
            ),
            Ok(-(LINUX_EPERM as i32))
        );

        resp.payload_len = (resp.payload.len() as u32) + 1;
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                true,
                &resp,
            ),
            Err(LINUX_EINVAL)
        );

        resp.payload_len = 0;
        resp.reserved1 = 1;
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                false,
                &resp,
            ),
            Err(LINUX_EINVAL)
        );
    }

    #[test]
    fn inputd_header_requires_matching_version_op_and_zero_flags() {
        assert_eq!(validate_inputd_header(INPUTD_IPC_ABI_VERSION, 9, 0, 9), Ok(()));
        assert_eq!(
            validate_inputd_header(INPUTD_IPC_ABI_VERSION.wrapping_add(1), 9, 0, 9),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_inputd_header(INPUTD_IPC_ABI_VERSION, 8, 0, 9), Err(LINUX_EINVAL));
        assert_eq!(validate_inputd_header(INPUTD_IPC_ABI_VERSION, 9, 1, 9), Err(LINUX_EINVAL));
    }

    #[test]
    fn only_the_fsync_barrier_is_answered_by_a_lane_worker() {
        use rustos_user_abi::syscall::{
            VFS_IPC_OP_FSYNC, VFS_IPC_OP_GETDENTS64, VFS_IPC_OP_NEWFSTATAT, VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_PREAD64, VFS_IPC_OP_PWRITE64, VFS_IPC_OP_STATX,
        };
        // Fsync barriers and stateless PREAD64 reads may be completed by a
        // vfsd lane worker, so only the queued transport is admissible.
        for op in [VFS_IPC_OP_FSYNC, VFS_IPC_OP_PREAD64] {
            assert_eq!(vfs_reply_authority(op), ipc_ops::ReplyAuthority::Detachable);
            assert!(!vfs_reply_authority(op).admits_rendezvous());
        }
        // Everything else, including GETDENTS64/STATX/NEWFSTATAT, keeps the
        // audited receive-thread discipline and may rendezvous.
        for op in [
            VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_PWRITE64,
            VFS_IPC_OP_CLOSE,
            VFS_IPC_OP_GETDENTS64,
            VFS_IPC_OP_STATX,
            VFS_IPC_OP_NEWFSTATAT,
        ] {
            assert_eq!(
                vfs_reply_authority(op),
                ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_VFSD)
            );
        }
    }

    #[test]
    fn short_vfs_metadata_replies_preserve_exact_typed_payloads() {
        use rustos_user_abi::syscall::{
            LINUX_STAT_SIZE, LINUX_STATX_SIZE, VFS_IPC_OP_FILE_LOCK, VFS_IPC_OP_FSTAT,
            VFS_IPC_OP_NEWFSTATAT, VFS_IPC_OP_STATFS, VFS_IPC_OP_STATX, VfsFileLockWire, VfsStatFsWire,
        };
        let mut resp = alloc_box_zeroed::<VfsIpcResponse>();
        resp.version = VFS_IPC_ABI_VERSION;
        let mut request = alloc_box_zeroed::<VfsIpcRequest>();
        for (op, len) in [
            (VFS_IPC_OP_FSTAT, LINUX_STAT_SIZE),
            (VFS_IPC_OP_NEWFSTATAT, LINUX_STAT_SIZE),
            (VFS_IPC_OP_STATX, LINUX_STATX_SIZE),
            (VFS_IPC_OP_STATFS, VfsStatFsWire::WIRE_BYTES),
            (VFS_IPC_OP_FILE_LOCK, VfsFileLockWire::WIRE_BYTES),
        ] {
            request.op = op;
            request.arg3 = 0;
            assert!(!request.wants_exact_control_reply());
            request.arg3 = rustos_user_abi::syscall::VFS_METADATA_REPLY_EXACT;
            assert!(request.wants_exact_control_reply());
            resp.op = op;
            resp.status = 0;
            resp.payload_len = len as u32;
            resp.payload[..len].fill(0x42);
            let end = VFS_IPC_RESPONSE_HEADER_BYTES + len;
            assert!(decode_vfs_reply_header(op, &as_bytes(&*resp)[..end - 1]).is_err());
            let received = decode_vfs_reply(op, as_bytes(&*resp)[..end].to_vec()).unwrap();
            assert_eq!(&received.payload[..], &resp.payload[..len]);
            resp.status = -(LINUX_EINVAL as i32);
            assert!(decode_vfs_reply_header(op, &as_bytes(&*resp)[..end]).is_err());
            resp.payload_len = 0;
            assert_eq!(decode_and_check_vfs_reply(op, &as_bytes(&*resp)[..VFS_IPC_RESPONSE_HEADER_BYTES]), Err(LINUX_EINVAL));
            resp.status = 0;
            resp.payload_len = len as u32 - 1;
            assert!(decode_vfs_reply_header(op, &as_bytes(&*resp)[..end - 1]).is_err());
        }
    }

    #[test]
    fn decode_and_check_vfs_reply_validates_size_envelope_and_status() {
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, &[0_u8; 4]), Err(LINUX_EINVAL));

        let mut resp = alloc_box_zeroed::<VfsIpcResponse>();
        resp.version = VFS_IPC_ABI_VERSION;
        resp.op = VFS_IPC_OP_CLOSE;
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, as_bytes(&*resp)), Ok(()));
        let prefix = rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES;
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, &as_bytes(&*resp)[..prefix]), Ok(()));
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, &as_bytes(&*resp)[..prefix + 1]), Err(LINUX_EINVAL));
        resp.op = VFS_IPC_OP_OPENAT;
        resp.payload_len = 3;
        resp.payload[..3].copy_from_slice(b"/ok");
        let wire = as_bytes(&*resp)[..prefix + 3].to_vec();
        let payload_start = wire[prefix..].as_ptr();
        let opened = decode_vfs_reply(VFS_IPC_OP_OPENAT, wire).unwrap();
        assert_eq!(&opened.payload[..], b"/ok");
        assert_eq!(opened.payload.as_ptr(), payload_start);
        assert!(decode_vfs_reply_header(VFS_IPC_OP_OPENAT, &as_bytes(&*resp)[..prefix + 2]).is_err());
        resp.op = VFS_IPC_OP_CLOSE;
        resp.payload_len = 0;

        resp.status = -(LINUX_EBUSY as i32);
        assert_eq!(
            decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, as_bytes(&*resp)),
            Err(LINUX_EBUSY)
        );

        resp.status = 0;
        resp.op = VFS_IPC_OP_OPENAT;
        assert_eq!(
            decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, as_bytes(&*resp)),
            Err(LINUX_EINVAL)
        );
    }
}

pub(super) fn is_linux_at_fdcwd_for_vfs(dirfd: u64) -> bool {
    const AT_FDCWD_I64: u64 = (-100_i64) as u64;
    const AT_FDCWD_I32: u64 = 0xffff_ff9c;
    dirfd == AT_FDCWD_I64 || dirfd == AT_FDCWD_I32 || dirfd == linux_abi::AT_FDCWD as u64
}

pub fn call_vfs_ipc_request(request: &VfsIpcRequest) -> Result<VfsServiceResponse, i64> {
    call_vfs_ipc_request_impl(request, as_bytes(request), None)
}

/// Socket inode ids are valid only in the publication that minted them.
/// In particular a rollback must never be replayed into a replacement VFS.
pub(super) fn call_vfs_socket_path_at_epoch(
    request: &VfsIpcRequest,
    epoch: u64,
) -> LinuxResult<VfsServiceResponse> {
    let class = ipc_ops::ServiceIpcClass::BulkData;
    let wire = as_bytes(request);
    let used = rustos_user_abi::syscall::vfs_short_request_len(request).unwrap_or(wire.len());
    // Socket inodes appear in path metadata, so binding one is a mutation.
    let attr_began = super::vfs_attr_coherence::generation();
    let mutation = (!super::vfs_attr_coherence::request_is_attr_pure(request))
        .then(|| super::vfs_attr_coherence::MutationGuard::begin(
            super::vfs_attr_coherence::Scope::of_request(request),
        ));
    let response = match ipc_ops::call_service_endpoint_at_epoch_with_deadline(
        IPC_SERVICE_VFSD, epoch, &wire[..used], class, class.timeout_ms(),
    ) {
        Ok(response) => {
            super::vfs_attr_coherence::settle_through(attr_began);
            response
        }
        Err(errno) => {
            if mutation.is_some() {
                super::vfs_attr_coherence::note_unsettled_mutation();
            }
            return Err(errno);
        }
    };
    let response = decode_vfs_reply(request.op, response)?;
    ensure_vfs_status(&response)?;
    if response.payload_len != 0 || response.remote_id != 0 || response.handle_kind != 0 {
        return Err(LINUX_EIO);
    }
    Ok(response)
}

/// Build the ordinary WRITE envelope plus a bounded data suffix. Copyin
/// happens before the I/O begins; callers may fall back to smaller writes
/// only when this step fails, never after submission.
pub(super) fn prepare_vfs_large_write(
    request: &VfsIpcRequest,
    wire: &mut Vec<u8>,
    user_ptr: u64,
    len: usize,
) -> LinuxResult<()> {
    if !request.large_write_shape(len) {
        return Err(LINUX_EINVAL);
    }
    wire.clear();
    let header = as_bytes(request);
    let wire_len = header.len() + len;
    wire.try_reserve_exact(wire_len).map_err(|_| LINUX_ENOMEM)?;
    wire.extend_from_slice(header);
    read_user_bytes_uninit_as(user_ptr, &mut wire.spare_capacity_mut()[..len])?;
    // SAFETY: The header and the entire copied suffix are initialized. A
    // partial/faulting copy returns above without publishing any suffix.
    unsafe { wire.set_len(wire_len) };
    Ok(())
}

pub(super) fn call_prepared_vfs_large_write(
    request: &VfsIpcRequest,
    wire: &[u8],
) -> LinuxResult<VfsServiceResponse> {
    call_vfs_ipc_request_impl(request, wire, None)
}

pub fn call_vfs_ipc_request_with_timeout(
    request: &VfsIpcRequest,
    timeout_ms: u64,
) -> Result<VfsServiceResponse, i64> {
    call_vfs_ipc_request_impl(request, as_bytes(request), Some(timeout_ms.max(1)))
}

/// A path-metadata query (`STATX`/`NEWFSTATAT`/`ACCESS`/`READLINKAT`),
/// answered from the kernel path cache when `vfsd` marked an identical earlier
/// reply cacheable and no VFS mutation has started since. Status is checked.
pub fn call_vfs_path_query(request: &VfsIpcRequest) -> LinuxResult<VfsServiceResponse> {
    debug_assert!(super::vfs_path_cache::op_is_path_query(request.op));
    let stamp = super::vfs_attr_coherence::stable_stamp(
        super::vfs_attr_coherence::Scope::of_request(request),
    );
    let key = stamp.map(|_| super::vfs_path_cache::KeyRef::from_request(request));
    if let (Some(stamp), Some(key)) = (stamp, key) {
        let mut buf = [0_u8; super::vfs_path_cache::INLINE_REPLY_BYTES];
        match super::vfs_path_cache::lookup_into(stamp, key, &mut buf) {
            Some(super::vfs_path_cache::LookupHit::Errno(status)) => {
                return match check_ipc_status(status) {
                    Err(errno) => Err(errno),
                    Ok(()) => Err(LINUX_EPROTO),
                };
            }
            Some(super::vfs_path_cache::LookupHit::Inline { len, aux, value }) => {
                let len_usize = usize::from(len);
                let mut frame = Vec::with_capacity(VFS_IPC_RESPONSE_HEADER_BYTES + len_usize);
                frame.resize(VFS_IPC_RESPONSE_HEADER_BYTES, 0);
                frame.extend_from_slice(&buf[..len_usize]);
                return Ok(VfsServiceResponse {
                    status: 0,
                    handle_kind: 0,
                    reply_flags: rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE,
                    payload_len: u32::from(len),
                    remote_id: 0,
                    value,
                    aux,
                    payload: VfsReplyPayload(frame),
                });
            }
            Some(super::vfs_path_cache::LookupHit::Heap(raw)) => {
                let response = decode_vfs_reply(request.op, raw)?;
                ensure_vfs_status(&response)?;
                return Ok(response);
            }
            None => {}
        }
    }
    let response = call_vfs_ipc_request(request)?;
    if let (Some(stamp), Some(key)) = (stamp, key)
        && response.reply_flags & rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE != 0
        && let Some(cached) = super::vfs_path_cache::CachedReply::from_response(&response)
    {
        super::vfs_path_cache::store(stamp, key.to_vec(), cached);
    }
    ensure_vfs_status(&response)?;
    Ok(response)
}

pub fn call_vfs_checked(request: &VfsIpcRequest) -> LinuxResult<VfsServiceResponse> {
    let response = call_pinned_remote_vfs_request(request)?;
    ensure_vfs_status(&response)?;
    Ok(response)
}

pub fn call_vfs_status(request: &VfsIpcRequest) -> LinuxResult<()> {
    let response = call_pinned_remote_vfs_request(request)?;
    ensure_vfs_status(&response)
}

pub fn call_vfs_fd_status(
    op: u16,
    fd: u64,
    remote_id: u64,
    configure: impl FnOnce(&mut VfsIpcRequest),
) -> LinuxResult<()> {
    let mut request = new_vfs_request(op);
    request.fd = fd;
    request.remote_id = remote_id;
    configure(&mut request);
    call_vfs_status(&request)
}

pub fn require_remote_vfs_with_rights(
    fd: u64,
    non_vfs_errno: i64,
) -> LinuxResult<(multitask::RemoteVfsHandle, kernel_object::api::HandleRights)> {
    current_remote_vfs_handle_with_rights(fd).ok_or_else(|| {
        if current_kernel_handle(fd).is_some() {
            non_vfs_errno
        } else {
            LINUX_EBADF
        }
    })
}

fn vfs_request_is_replay_safe(request: &VfsIpcRequest) -> bool {
    matches!(
        request.op,
        VFS_IPC_OP_OPENAT
            | VFS_IPC_OP_CLOSE
            | VFS_IPC_OP_READ
            | VFS_IPC_OP_PREAD64
            | VFS_IPC_OP_LSEEK
            | VFS_IPC_OP_GETDENTS64
            | VFS_IPC_OP_FCNTL
            | VFS_IPC_OP_CURSOR_SETTLE
            | VFS_IPC_OP_CHECKPOINT_ACK
    ) || request.op == VFS_IPC_OP_POLL_QUERY
        && matches!(
            request.arg0,
            VFS_POLL_QUERY_EPOLL_CREATE
                | VFS_POLL_QUERY_EPOLL_CTL
                | VFS_POLL_QUERY_EPOLL_RETIRE
                | VFS_POLL_QUERY_EPOLL_PURGE_OBJECT
                | VFS_POLL_QUERY_EPOLL_SNAPSHOT
        )
}

fn vfs_request_service_class(request: &VfsIpcRequest) -> ipc_ops::ServiceIpcClass {
    if matches!(request.op, VFS_IPC_OP_CLOSE | VFS_IPC_OP_CURSOR_SETTLE | VFS_IPC_OP_CHECKPOINT_ACK)
        || request.op == rustos_user_abi::syscall::VFS_IPC_OP_FILE_LOCK
        // Moves the inode's bytes into a vfsd-owned memfd once; the reply names
        // that memfd, so a short interactive deadline would orphan the upgrade.
        || request.op == rustos_user_abi::syscall::VFS_IPC_OP_SHARED_BACKING
        || request.op == VFS_IPC_OP_POLL_QUERY && matches!(request.arg0,
            VFS_POLL_QUERY_EPOLL_CREATE | VFS_POLL_QUERY_EPOLL_CTL |
            VFS_POLL_QUERY_EPOLL_RETIRE | VFS_POLL_QUERY_EPOLL_PURGE_OBJECT)
    {
        ipc_ops::ServiceIpcClass::StateMutation
    } else {
        ipc_ops::ServiceIpcClass::BulkData
    }
}

fn vfs_response_needs_reconciliation(request: &VfsIpcRequest, status: i32) -> bool {
    // The local final fd reference is already gone. Retain the exact close
    // when a prepared cursor blocks retirement, when the provider's grant was
    // withdrawn, or on any other non-terminal error (e.g. EIO, ENOMEM, EAGAIN)
    // so a failed close cannot silently orphan custody. Only success, EBADF,
    // and ESTALE are terminal.
    //
    // Keep the explicit EBUSY/EPERM/EACCES arm independent of the fallback so
    // the `vfs-close-busy-reconcile-omitted` mutation anchor stays killable.
    if request.op != VFS_IPC_OP_CLOSE {
        return false;
    }
    let errno = i64::from(status).abs();
    matches!(i64::from(status).abs(), LINUX_EBUSY | LINUX_EPERM | LINUX_EACCES)
        || !matches!(errno, 0 | LINUX_EBADF | LINUX_ESTALE | LINUX_EBUSY)
}

/// Who may complete a vfsd reply. `FSYNC` barriers and stateless `PREAD64`
/// reads may be handed to a reply lane worker and must use the queued
/// (`Detachable`) transport. Every other operation keeps vfsd's audited
/// receive-thread discipline and may rendezvous.
fn vfs_reply_authority(op: u16) -> ipc_ops::ReplyAuthority {
    if matches!(
        op,
        rustos_user_abi::syscall::VFS_IPC_OP_FSYNC
            | rustos_user_abi::syscall::VFS_IPC_OP_PREAD64
    ) {
        ipc_ops::ReplyAuthority::Detachable
    } else {
        ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_VFSD)
    }
}

fn call_service_bytes_with_optional_deadline(
    service_id: u64,
    request_bytes: &[u8],
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    authority: ipc_ops::ReplyAuthority,
) -> LinuxResult<Vec<u8>> {
    ipc_ops::call_service_endpoint_with_authority(
        service_id,
        request_bytes,
        timeout_ms.map_or(class.timeout_ms(), |timeout_ms| class.cap_timeout_ms(timeout_ms)),
        authority,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn call_checked_service_rpc_boxed_with_authority<Req, Resp>(
    service_name: &'static str,
    service_id: u64,
    op: u16,
    pid: u64,
    tid: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    authority: ipc_ops::ReplyAuthority,
    log_slow: bool,
    detail: Option<&str>,
    validate: impl FnOnce(&Resp) -> LinuxResult<i32>,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    let start_ticks = log_slow.then(crate::arch::rtc::ticks);
    let response: alloc::boxed::Box<Resp> = call_fixed_service_rpc_boxed_with_authority_and_log(
        service_id, request, class, timeout_ms, authority, log_slow,
    )?;
    if let Some(start) = start_ticks {
        diagnostics::log_slow_service_call(
            service_name,
            op,
            ticks_elapsed_ms(start, crate::arch::rtc::ticks()),
            pid,
            tid,
            size_of::<Resp>() as i64,
            detail,
        );
    }
    let status = validate(&response)?;
    check_ipc_status(status)?;
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
fn call_checked_service_rpc_boxed<Req, Resp>(
    service_name: &'static str,
    service_id: u64,
    op: u16,
    pid: u64,
    tid: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
    detail: Option<&str>,
    validate: impl FnOnce(&Resp) -> LinuxResult<i32>,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    call_checked_service_rpc_boxed_with_authority(
        service_name,
        service_id,
        op,
        pid,
        tid,
        request,
        class,
        timeout_ms,
        ipc_ops::ReplyAuthority::service_default(service_id),
        log_slow,
        detail,
        validate,
    )
}

#[repr(C)]
struct VfsReplyHeader {
    version: u16,
    op: u16,
    status: i32,
    handle_kind: u16,
    reply_flags: u16,
    payload_len: u32,
    remote_id: u64,
    value: u64,
    aux: u64,
}

const _: () = assert!(size_of::<VfsReplyHeader>() == VFS_IPC_RESPONSE_HEADER_BYTES);

/// A parsed kernel reply, retaining the receive allocation rather than
/// expanding a 40-byte completion to a zero-filled 64 KiB wire struct.
pub struct VfsServiceResponse {
    pub status: i32,
    pub handle_kind: u16,
    pub reply_flags: u16,
    pub payload_len: u32,
    pub remote_id: u64,
    pub value: u64,
    pub aux: u64,
    pub payload: VfsReplyPayload,
}

pub struct VfsReplyPayload(Vec<u8>);

impl core::ops::Deref for VfsReplyPayload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0[VFS_IPC_RESPONSE_HEADER_BYTES..]
    }
}

impl VfsReplyPayload {
    /// The whole decoded reply frame (header and payload), re-decodable.
    pub(super) fn raw(&self) -> &[u8] {
        &self.0
    }
}

/// Reply flags `op` may carry; any other bit is a malformed reply.
fn reply_flags_allowed(op: u16) -> u16 {
    if super::vfs_path_cache::op_is_path_query(op) {
        rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE
    } else if op == VFS_IPC_OP_GETDENTS64 {
        rustos_user_abi::syscall::VFS_REPLY_FLAG_DIR_EOF
    } else {
        0
    }
}

fn decode_vfs_reply_header(op: u16, bytes: &[u8]) -> LinuxResult<VfsReplyHeader> {
    use rustos_user_abi::syscall::vfs_exact_control_reply_len;
    let prefix = bytes.get(..VFS_IPC_RESPONSE_HEADER_BYTES).ok_or(LINUX_EINVAL)?;
    // SAFETY: The slice covers the entire header and every field is an integer.
    let header = unsafe { prefix.as_ptr().cast::<VfsReplyHeader>().read_unaligned() };
    if header.version != VFS_IPC_ABI_VERSION
        || header.op != op
        || header.reply_flags & !reply_flags_allowed(op) != 0
        || header.payload_len as usize > bytes.len() - prefix.len()
    {
        return Err(LINUX_EINVAL);
    }
    let exact = vfs_exact_control_reply_len(op, header.payload_len) == Some(bytes.len())
        && (header.status == 0 || header.payload_len == 0);
    if bytes.len() != size_of::<VfsIpcResponse>() && !exact {
        return Err(LINUX_EINVAL);
    }
    Ok(header)
}

fn decode_vfs_reply(op: u16, mut bytes: Vec<u8>) -> LinuxResult<VfsServiceResponse> {
    let header = decode_vfs_reply_header(op, &bytes)?;
    bytes.truncate(VFS_IPC_RESPONSE_HEADER_BYTES + header.payload_len as usize);
    Ok(VfsServiceResponse {
        status: header.status,
        handle_kind: header.handle_kind,
        reply_flags: header.reply_flags,
        payload_len: header.payload_len,
        remote_id: header.remote_id,
        value: header.value,
        aux: header.aux,
        payload: VfsReplyPayload(bytes),
    })
}

fn decode_and_check_vfs_reply(op: u16, bytes: &[u8]) -> LinuxResult<()> {
    check_ipc_status(decode_vfs_reply_header(op, bytes)?.status)
}

fn vfs_log_detail(request: &VfsIpcRequest) -> Option<String> {
    let detail = deadline::vfs_request_log_detail(request);
    if request.op == VFS_IPC_OP_OPENAT {
        Some(alloc::format!("operation={:016x}{:016x} {}", request.operation_hi,
            request.operation_lo, detail.as_deref().unwrap_or("path=unavailable")))
    } else {
        detail
    }
}

fn call_vfs_ipc_request_impl(
    request: &VfsIpcRequest,
    request_bytes: &[u8],
    timeout_ms: Option<u64>,
) -> Result<VfsServiceResponse, i64> {
    let start_ticks = crate::arch::rtc::ticks();
    let replay_safe_request = vfs_request_is_replay_safe(request);
    let deferred_reconcile = matches!(
        request.op,
        VFS_IPC_OP_CLOSE | VFS_IPC_OP_CURSOR_SETTLE | VFS_IPC_OP_CHECKPOINT_ACK
    ) || request.op == VFS_IPC_OP_POLL_QUERY
        && matches!(
            request.arg0,
            VFS_POLL_QUERY_EPOLL_CREATE
                | VFS_POLL_QUERY_EPOLL_CTL
                | VFS_POLL_QUERY_EPOLL_RETIRE
                | VFS_POLL_QUERY_EPOLL_PURGE_OBJECT
        );
    let id = match request.op {
        VFS_IPC_OP_OPENAT => request.arg3,
        VFS_IPC_OP_CLOSE => request.remote_id,
        _ => 0,
    };
    let sample = (option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some()
        && rustos_user_abi::syscall::vfs_sample_control_description(id))
        .then(crate::arch::rtc::monotonic_nanos);
    // Held until the reply is decoded, so a cached attribute reply cannot be
    // revalidated while the provider may already have applied this request.
    let attr_began = super::vfs_attr_coherence::generation();
    let mutation = (!super::vfs_attr_coherence::request_is_attr_pure(request))
        .then(|| super::vfs_attr_coherence::MutationGuard::begin(
            super::vfs_attr_coherence::Scope::of_request(request),
        ));
    let response = match exchange_vfs(request, request_bytes, timeout_ms, start_ticks, deferred_reconcile, replay_safe_request) {
        Ok(response) => {
            super::vfs_attr_coherence::settle_through(attr_began);
            response
        }
        Err(errno) => {
            if mutation.is_some() {
                super::vfs_attr_coherence::note_unsettled_mutation();
            }
            return Err(errno);
        }
    };
    let reply = sample.map(|_| crate::arch::rtc::monotonic_nanos());
    let response = match decode_vfs_reply(request.op, response) {
        Ok(decoded) => decoded,
        Err(errno) => {
            if deferred_reconcile { enqueue_pending_vfs_mutation(request)?; }
            return Err(errno);
        }
    };
    if vfs_response_needs_reconciliation(request, response.status) {
        enqueue_pending_vfs_mutation(request)?;
    }
    if response.status.unsigned_abs() == LINUX_EBUSY as u32 {
        diagnostics::log_failed_service_call("vfsd", request.op,
            ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()), request.pid,
            request.tid, LINUX_EBUSY, vfs_log_detail(request).as_deref());
    }
    if response.status == 0 && vfs_checkpoint_ack_required(request) {
        let before_ack = sample.map(|_| {
            (crate::arch::rtc::monotonic_nanos(), PENDING_VFS_MUTATIONS.lock().len())
        });
        let ack = acknowledge_vfs_checkpoint_mutation(request);
        if let Some((begin, backlog)) = before_ack {
            let end = crate::arch::rtc::monotonic_nanos();
            crate::debug::write_debugcon_only_line(alloc::format!(
                "vfs-turn stage=ack op={} pid={} id={id:016x} begin={begin} end={end} backlog={backlog} status={}",
                request.op, request.pid, ack.err().unwrap_or(0)).as_bytes());
        }
    }
    if let Some((begin, end)) = sample.zip(reply) {
        crate::debug::write_debugcon_only_line(alloc::format!(
            "vfs-turn stage=kernel-call op={} pid={} id={id:016x} begin={begin} end={end} status={}",
            request.op, request.pid, response.status).as_bytes());
    }
    Ok(response)
}

pub(super) fn call_vfs_small_read(request: &VfsIpcRequest) -> LinuxResult<Vec<u8>> {
    debug_assert!(request.wants_small_read_reply());
    exchange_vfs(request, as_bytes(request), None, crate::arch::rtc::ticks(), false, true)
}

fn vfs_request_wire<'a>(request: &VfsIpcRequest, bytes: &'a [u8]) -> &'a [u8] {
    if option_env!("RUSTOS_VFS_PADDED_OPEN_CLOSE").is_none()
        && bytes.len() == core::mem::size_of::<VfsIpcRequest>()
        && let Some(len) = rustos_user_abi::syscall::vfs_short_request_len(request)
    {
        const _: () = assert!(rustos_user_abi::syscall::VFS_SHORT_REQUEST_LIMIT
            <= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES);
        return &bytes[..len];
    }
    bytes
}

fn exchange_vfs(
    request: &VfsIpcRequest,
    request_bytes: &[u8],
    timeout_ms: Option<u64>,
    start_ticks: u64,
    deferred_reconcile: bool,
    replay_safe_request: bool,
) -> LinuxResult<Vec<u8>> {
    let service_class = vfs_request_service_class(request);
    let control_timeout_ms = matches!(service_class, ipc_ops::ServiceIpcClass::StateMutation)
        .then_some(rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS);
    // A replay-safe request that is neither a state mutation nor explicitly
    // bounded spends its own class limit (`BulkData`,
    // `IPC_BULK_DATA_HARD_LIMIT_MS`); there is no unclassified literal.
    let total_timeout_ms = timeout_ms
        .or(control_timeout_ms)
        .or(replay_safe_request.then_some(service_class.timeout_ms()));
    let request_bytes = vfs_request_wire(request, request_bytes);
    let attempts = if replay_safe_request { 3 } else { 1 };
    let mut response = None;
    let mut last_errno = LINUX_ETIMEDOUT;
    for attempt in 0..attempts {
        // A dequeued request keeps executing after its caller's reply
        // capability expires. Give it the complete remaining rail: dividing a
        // 16/100 ms contract into short attempts only manufactures late
        // replies and backlog. Retry solely when the transport breaks early;
        // a real timeout transfers mutation ownership to housekeeping below.
        let attempt_timeout_ms = match total_timeout_ms {
            Some(total) => {
                let elapsed = ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks());
                let Some(remaining) = deadline::remaining_service_timeout_ms(total, elapsed) else {
                    break;
                };
                Some(remaining)
            }
            None => None,
        };
        match call_service_bytes_with_optional_deadline(
            IPC_SERVICE_VFSD,
            request_bytes,
            service_class,
            attempt_timeout_ms,
            vfs_reply_authority(request.op),
        ) {
            Ok(bytes) => {
                response = Some(bytes);
                break;
            }
            Err(errno)
                if attempt + 1 < attempts
                    && deadline::retryable_early_service_transport_error(errno) =>
            {
                last_errno = errno;
                multitask::cond_resched();
            }
            Err(errno) => {
                last_errno = errno;
                break;
            }
        }
    }
    let response = match response {
        Some(response) => response,
        None => {
            diagnostics::log_failed_service_call(
                "vfsd",
                request.op,
                ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()),
                request.pid,
                request.tid,
                last_errno,
                vfs_log_detail(request).as_deref(),
            );
            if deferred_reconcile {
                enqueue_pending_vfs_mutation(request)?;
            }
            return Err(last_errno);
        }
    };
    diagnostics::log_slow_service_call_lazy(
        "vfsd",
        request.op,
        ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()),
        request.pid,
        request.tid,
        response.len() as i64,
        || vfs_log_detail(request),
    );
    Ok(response)
}

fn vfs_checkpoint_ack_required(request: &VfsIpcRequest) -> bool {
    request.op == VFS_IPC_OP_CLOSE
        || request.op == VFS_IPC_OP_POLL_QUERY
            && (request.arg0 == VFS_POLL_QUERY_EPOLL_RETIRE
                || request.arg0 == VFS_POLL_QUERY_EPOLL_PURGE_OBJECT
                || request.arg0 == VFS_POLL_QUERY_EPOLL_CTL
                    && request.arg1 == linux_abi::EPOLL_CTL_DEL)
}

fn settle_delegated_vfs_close(request: &VfsIpcRequest) -> bool {
    request.op == VFS_IPC_OP_CLOSE && multitask::acknowledge_vfs_description(
        request.remote_id, request.operation_hi, request.operation_lo,
    )
}

fn record_vfs_checkpoint_ack_drop(original: &VfsIpcRequest, errno: i64) {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; bounds critical telemetry volume under queue saturation.
    if RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 32 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "vfs-checkpoint-ack-dropped",
            (u64::from(original.op) << 32) | (original.remote_id & 0xffff_ffff),
            errno.unsigned_abs(),
        );
    }
}

fn acknowledge_vfs_checkpoint_mutation(original: &VfsIpcRequest) -> Result<(), i64> {
    // The authenticated reply has been decoded and final CLOSE confirmed.
    // The delegated ledger can now forget this exact terminal receipt in
    // place. No provider policy, refund or live handle is touched here.
    if settle_delegated_vfs_close(original) {
        return Ok(());
    }
    let ack = vfs_checkpoint_ack_request(original);
    let pending = match PendingVfsMutation::capture_ack(original, &ack) {
        Ok(pending) => pending,
        Err(errno) => {
            record_vfs_checkpoint_ack_drop(original, errno);
            return Err(errno);
        }
    };
    // The mutation is already confirmed; the ACK only releases replay
    // custody. Hand it off to the ordered maintenance queue on the common
    // path rather than making the successful caller wait on compaction.
    if enqueue_captured_vfs_mutation_bounded(pending, Some(VFS_DEFERRED_ACK_HIGH_WATER)).is_ok() {
        return Ok(());
    }
    // The exact same synchronous fallback also applies before deferred
    // visible closings can exhaust the independent checkpoint ledger.
    // A visibility ACK mutates custody and requires a state-mutation lease.
    let err = match ipc_ops::call_service_endpoint_with_class_deadline(
        IPC_SERVICE_VFSD,
        as_bytes(ack.as_ref()),
        vfs_request_service_class(&ack),
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    ) {
        Ok(bytes) => match decode_and_check_vfs_reply(ack.op, &bytes) {
            Ok(()) => return Ok(()),
            Err(errno) => errno,
        },
        Err(errno) => errno,
    };
    if let Err(enqueue_err) = enqueue_captured_vfs_mutation(pending) {
        record_vfs_checkpoint_ack_drop(original, enqueue_err);
        return Err(enqueue_err);
    }
    Err(err)
}

fn vfs_checkpoint_ack_request(original: &VfsIpcRequest) -> alloc::boxed::Box<VfsIpcRequest> {
    let mut ack = new_vfs_request(VFS_IPC_OP_CHECKPOINT_ACK);
    ack.remote_id = original.remote_id;
    ack.arg0 = original.operation_hi;
    ack.arg1 = original.operation_lo;
    ack.arg2 = u64::from(original.op);
    ack.arg3 = if original.op == VFS_IPC_OP_POLL_QUERY {
        original.arg0
    } else {
        0
    };
    ack
}

pub fn settle_vfs_cursor_mutation(prepared: &VfsIpcRequest, commit: bool) -> Result<(), i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_CURSOR_SETTLE);
    request.fd = prepared.fd;
    request.remote_id = prepared.remote_id;
    request.arg0 = prepared.operation_hi;
    request.arg1 = prepared.operation_lo;
    request.arg2 = if commit {
        VFS_CURSOR_SETTLE_COMMIT
    } else {
        VFS_CURSOR_SETTLE_CANCEL
    };
    let response = call_vfs_ipc_request_with_timeout(&request,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS)?;
    ensure_vfs_status(&response)
}

/// Explicitly synchronizes a dirty kernel-owned regular-file cursor to `vfsd`
/// (`VFS_CURSOR_SETTLE_SYNC`). Returns the settled cursor confirmed by `vfsd`.
pub fn settle_vfs_cursor_sync(fd: u64, remote_id: u64, cursor: u64) -> Result<u64, i64> {
    if cursor > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_CURSOR_SETTLE);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = cursor;
    request.arg1 = 0;
    request.arg2 = VFS_CURSOR_SETTLE_SYNC;
    request.arg3 = 0;
    let response = call_vfs_ipc_request_with_timeout(
        &request,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    )?;
    ensure_vfs_status(&response)?;
    Ok(response.value)
}

impl PendingVfsMutation {
    fn is_close_ack_head(&self) -> bool {
        self.lane_head && self.op == VFS_IPC_OP_CHECKPOINT_ACK
            && self.arg2 == u64::from(VFS_IPC_OP_CLOSE) && self.payload_len == 0
    }

    fn capture(request: &VfsIpcRequest) -> Result<Self, i64> {
        Self::capture_in_lane(request, VfsMutationLane::for_request(request)?)
    }

    fn capture_ack(original: &VfsIpcRequest, ack: &VfsIpcRequest) -> Result<Self, i64> {
        if !vfs_checkpoint_ack_required(original) || ack.op != VFS_IPC_OP_CHECKPOINT_ACK
            || (ack.arg0, ack.arg1) != (original.operation_hi, original.operation_lo)
            || ack.remote_id != original.remote_id || ack.arg2 != u64::from(original.op)
            || ack.arg3 != if original.op == VFS_IPC_OP_POLL_QUERY { original.arg0 } else { 0 }
        { return Err(LINUX_EINVAL); }
        Self::capture_in_lane(ack, VfsMutationLane::for_request(original)?)
    }

    fn capture_in_lane(request: &VfsIpcRequest, lane: VfsMutationLane) -> Result<Self, i64> {
        let payload_len = request.payload_len as usize;
        if payload_len > PENDING_VFS_PAYLOAD_CAPACITY || request.path_len != 0 {
            return Err(LINUX_EINVAL);
        }
        let mut payload = [0_u8; PENDING_VFS_PAYLOAD_CAPACITY];
        payload[..payload_len].copy_from_slice(&request.payload[..payload_len]);
        Ok(Self {
            lane, lane_head: true,
            op: request.op, fd: request.fd, remote_id: request.remote_id,
            arg0: request.arg0, arg1: request.arg1, arg2: request.arg2, arg3: request.arg3,
            flags: request.flags, dirfd: request.dirfd,
            operation_hi: request.operation_hi, operation_lo: request.operation_lo,
            payload_len: request.payload_len, payload,
        })
    }

    fn restore_into(&self, request: &mut VfsIpcRequest) {
        request.op = self.op;
        request.fd = self.fd;
        request.remote_id = self.remote_id;
        request.arg0 = self.arg0;
        request.arg1 = self.arg1;
        request.arg2 = self.arg2;
        request.arg3 = self.arg3;
        request.flags = self.flags;
        request.dirfd = self.dirfd;
        request.operation_hi = self.operation_hi;
        request.operation_lo = self.operation_lo;
        request.payload_len = self.payload_len;
        request.payload[..self.payload_len as usize].copy_from_slice(&self.payload[..self.payload_len as usize]);
    }
}

fn retry_vfs_mutation_later<const N: usize>(queue: &mut PendingVfsMutationQueue<N>, pending: PendingVfsMutation) {
    // Retain this lane's first owner, allowing other lanes to progress.
    queue.finish(pending, Some(pending));
}

fn enqueue_pending_vfs_mutation(request: &VfsIpcRequest) -> Result<(), i64> {
    enqueue_captured_vfs_mutation(PendingVfsMutation::capture(request)?)
}

fn enqueue_captured_vfs_mutation(pending: PendingVfsMutation) -> Result<(), i64> {
    enqueue_captured_vfs_mutation_bounded(pending, None)
}

fn enqueue_captured_vfs_mutation_bounded(pending: PendingVfsMutation, ack_limit: Option<usize>) -> Result<(), i64> {
    let admitted = admit_deferred_vfs(&mut *PENDING_VFS_MUTATIONS.lock(), pending, PENDING_VFS_MUTATION_CAPACITY, ack_limit)?;
    if admitted { multitask::kick_service_cleanup(); }
    Ok(())
}

fn admit_deferred_vfs<const N: usize>(
    queue: &mut PendingVfsMutationQueue<N>, pending: PendingVfsMutation, capacity: usize, ack_limit: Option<usize>,
) -> Result<bool, i64> {
    let request = &pending;
    if queue.any(|entry| {
        if request.op == VFS_IPC_OP_CHECKPOINT_ACK {
            entry.op == VFS_IPC_OP_CHECKPOINT_ACK
                && entry.lane == request.lane
                && entry.arg0 == request.arg0
                && entry.arg1 == request.arg1
                && entry.arg2 == request.arg2
                && entry.arg3 == request.arg3
        } else {
            entry.operation_hi == request.operation_hi && entry.operation_lo == request.operation_lo
        }
    }) {
        return Ok(false);
    }
    if queue.len() >= capacity || ack_limit.is_some_and(|limit| {
        debug_assert_eq!(pending.op, VFS_IPC_OP_CHECKPOINT_ACK);
        // A same-lane ACK must still follow an existing deferred operation.
        queue.len() >= limit && !queue.any(|entry| entry.lane == pending.lane)
    }) {
        return Err(LINUX_ENOSPC);
    }
    let admitted = queue.push(pending);
    assert!(admitted, "vfs mutation admission capacity must be reserved");
    Ok(true)
}

pub(super) fn service_deferred_vfs_mutations() -> usize {
    let batch = if option_env!("RUSTOS_VFS_CLOSE_ACK_SCALAR").is_none() {
        let mut queue = PENDING_VFS_MUTATIONS.lock();
        if queue.len() >= CLOSE_ACK_BATCH_BACKLOG {
            queue.claim_close_ack_batch()
        } else {
            None
        }
    } else {
        None
    };
    if let Some((batch, count)) = batch {
        // The queue guard is dropped before entering the provider. Until the
        // result is validated, every receipt in the prefix is still ours.
        let mask = exchange_vfs_close_ack_batch(&batch[..count]).unwrap_or(0);
        if option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some()
            && rustos_user_abi::syscall::vfs_sample_control_description(batch[0].remote_id)
        {
            crate::debug::write_debugcon_only_line(alloc::format!(
                "vfs-ack-batch count={count} settled={}", mask.count_ones()
            ).as_bytes());
        }
        return PENDING_VFS_MUTATIONS.lock().finish_close_ack_batch(mask);
    }
    drain_pending_vfs_mutations()
}

fn exchange_vfs_close_ack_batch(batch: &[PendingVfsMutation]) -> Result<u64, i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_CHECKPOINT_ACK_BATCH);
    request.payload_len = (batch.len() * VfsCloseAck::BYTES) as u32;
    for (pending, dst) in batch.iter().zip(request.payload.chunks_exact_mut(VfsCloseAck::BYTES)) {
        dst.copy_from_slice(&VfsCloseAck {
            remote_id: pending.remote_id,
            operation_hi: pending.arg0,
            operation_lo: pending.arg1,
        }.to_bytes());
    }
    let response = ipc_ops::call_service_endpoint_with_class_deadline(
        IPC_SERVICE_VFSD,
        as_bytes(request.as_ref()),
        ipc_ops::ServiceIpcClass::StateMutation,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    )?;
    let response = decode_vfs_reply(request.op, response)?;
    ensure_vfs_status(&response)?;
    if response.payload_len != 0 || response.aux != 0 || response.remote_id != 0
        || response.handle_kind != 0 || response.value >> batch.len() != 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(response.value)
}

fn drain_pending_vfs_mutations() -> usize {
    // This path is owned by the dedicated Ring 3 service-cleanup task, not
    // a foreground syscall tail. Keep one transaction per yielded turn, but
    // give that transaction the normal bounded control deadline. A 1 ms
    // cancel/retry loop was shorter than an SMP service round-trip: vfsd then
    // consumed an endless stream of already-revoked replies and starved boot.
    let mut attempted = 0usize;
    for _ in 0..HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS {
        match replay_pending_vfs_mutation(None) {
            Some(true) => attempted += 1,
            Some(false) | None => return attempted,
        }
    }
    attempted
}

/// Replays one lane head. `None`: nothing to replay (empty, or another
/// replayer owns the queue); `Some(true)`: settled; `Some(false)`: the lane
/// head failed and was parked for a later attempt.
fn replay_pending_vfs_mutation(lane: Option<VfsMutationLane>) -> Option<bool> {
    let pending = PENDING_VFS_MUTATIONS.lock().pop(lane)?;
    let mut request = new_vfs_request(pending.op);
    pending.restore_into(&mut request);
    let completed = ipc_ops::call_service_endpoint_with_class_deadline(
        IPC_SERVICE_VFSD,
        vfs_request_wire(&request, as_bytes(request.as_ref())),
        ipc_ops::ServiceIpcClass::StateMutation,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    )
    .ok()
    .is_some_and(|bytes| decode_and_check_vfs_reply(request.op, &bytes).is_ok());
    if !completed {
        retry_vfs_mutation_later(&mut *PENDING_VFS_MUTATIONS.lock(), pending);
        return Some(false);
    }
    let next = if vfs_checkpoint_ack_required(&request) && !settle_delegated_vfs_close(&request) {
        // Replace the confirmed mutation by its exact ACK in the same
        // lane, using the reserved retry slot rather than fresh admission.
        let ack = vfs_checkpoint_ack_request(&request);
        Some(PendingVfsMutation::capture_ack(&request, &ack).expect("exact empty visibility ACK fits"))
    } else { None };
    PENDING_VFS_MUTATIONS.lock().finish(pending, next);
    Some(true)
}

/// Foreground ownership of one open file description's cursor, held from the
/// prepared vfsd request through the user copy and its COMMIT/CANCEL.
pub(super) struct VfsCursorGate(u64);

impl Drop for VfsCursorGate {
    fn drop(&mut self) { PENDING_VFS_MUTATIONS.lock().release_cursor(self.0); }
}

/// Orders a cursor-mutating syscall after every earlier transaction on the
/// description: other foreground users and any unsettled deferred mutation.
/// Reconciliation is driven here rather than left to housekeeping latency,
/// because vfsd would answer the next cursor operation with EBUSY.
pub(super) fn acquire_vfs_cursor_gate(remote_id: u64) -> Result<VfsCursorGate, i64> {
    let mut start_ticks = None;
    loop {
        if matches!(PENDING_VFS_MUTATIONS.lock().try_claim_cursor(remote_id), VfsCursorClaim::Claimed) {
            return Ok(VfsCursorGate(remote_id));
        }
        let now = crate::arch::rtc::ticks();
        let started = *start_ticks.get_or_insert(now);
        if ticks_elapsed_ms(started, now) >= VFS_CURSOR_GATE_WAIT_MS {
            return Err(LINUX_ETIMEDOUT);
        }
        if replay_pending_vfs_mutation(Some(VfsMutationLane::Description(remote_id))).is_none() {
            multitask::cond_resched();
        }
    }
}

pub fn current_input_device_description(fd: u64) -> Option<(u64, u16, u64)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        if !entry.rights().allows_read() {
            return None;
        }
        let handle = entry.handle();
        let device = handle.device_handle()?;
        if device.device_id() != kernel_object::api::device::DeviceId::Input {
            return None;
        }
        let access = match device.access_kind() {
            kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
            kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
        };
        Some((device.token_id(), access, entry.status_flags()))
    })
    .flatten()
}

pub fn current_fd_status_flags(fd: u64) -> Option<u64> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        Some(process_state.handles().get_entry(fd)?.status_flags())
    })
    .flatten()
}

fn input_read_identity(fd: u64, access: u16) -> Option<InputReadDescription> {
    multitask::with_current_user_process_state(|_, _, state| {
        input_read_description(state, fd, access)
    }).flatten()
}

/// `inputd` always answers every request inline on its receive thread with
/// nonblocking queue operations (`services/inputd/src/service_loop.rs`).
fn inputd_read_reply_authority(_nonblocking: bool, _access: u16) -> ipc_ops::ReplyAuthority {
    ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_INPUTD)
}

/// Committed populated bytes are irrevocable even when IPC's final response
/// was cancelled, lost or refused. An acknowledged empty read is distinct.
fn populated_input_read_bytes(outcome: InputReadOutcome) -> Option<usize> {
    match outcome {
        InputReadOutcome::Copied(n) if n != 0 => Some(n),
        _ => None,
    }
}

pub(in crate::user::syscall::linux::service_ops) fn read_input_device_via_inputd(
    fd: u64,
    user_ptr: u64,
    user_len: u64,
    inputd_access: u16,
    status_flags: u64,
    original: InputReadDescription,
) -> u64 {
    linux_result((|| {
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len == 0 {
            return Ok(0);
        }
        let nonblocking = status_flags & linux_abi::O_NONBLOCK != 0;
        let provider = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_INPUTD)
            .ok_or(LINUX_ENODEV)?;
        let mut request = new_inputd_request(INPUTD_IPC_OP_READ, inputd_access);
        // Inputd always performs one bounded, nonblocking queue operation.
        // Only the caller may park on input readiness, never the service.
        request.flags = INPUTD_READ_FLAG_NONBLOCK;
        request.fd = fd;
        request.requested_len = user_len.min(INPUTD_READ_PAYLOAD_CAPACITY) as u64;
        let timeout_ms = rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;
        let mut prepared = false;
        loop {
            let deadline = crate::arch::rtc::Deadline::after_millis(timeout_ms);
            let attempt = InputReadAttempt::register(&mut request, original, provider, user_ptr, deadline)?;
            let response = ipc_ops::call_service_endpoint_at_epoch_with_authority(
                IPC_SERVICE_INPUTD, provider.1, as_bytes(&request),
                ipc_ops::ServiceIpcClass::InteractiveControl, timeout_ms,
                inputd_read_reply_authority(nonblocking, inputd_access),
            );
            let outcome = attempt.retire();
            drop(attempt);
            if let Some(len) = populated_input_read_bytes(outcome) {
                // Bytes are already in the caller's MM. A delayed/broken
                // reply must not turn that write into a repeatable read error.
                return Ok(len as u64);
            }
            if let InputReadOutcome::PrepareWritable(len) = outcome
                && !prepared
            {
                // No bytes or queue ownership changed. Populate/split COW in
                // the reader, outside the queue guard and only for that prefix.
                // Reissue at most once through a new single-use permit.
                let response = response?;
                if decode_inputd_read(&request, &response) != Err(LINUX_EFAULT) {
                    return Err(LINUX_EINVAL);
                }
                let mm = multitask::snapshot::current_user_address_space().ok_or(LINUX_ESRCH)?;
                if mm.try_with_process_state(|state| input_read_description(state, fd, inputd_access))
                    != Some(Some(original))
                {
                    return Err(LINUX_EBADF);
                }
                validate_user_write_as(user_ptr, len)?;
                prepared = true;
                continue;
            }
            let copied = decode_inputd_read(&request, &response?)?;
            if copied != 0 || outcome != InputReadOutcome::Copied(0) {
                return Err(LINUX_EINVAL);
            }
            if nonblocking {
                return Err(LINUX_EAGAIN);
            }
            super::poll_epoll::wait_input_readable(inputd_access, provider.1, || {
                input_read_identity(fd, inputd_access) == Some(original)
            })?;
        }
    })())
}

fn validate_inputd_header(version: u16, op: u16, flags: u32, expected_op: u16) -> LinuxResult<()> {
    if version != INPUTD_IPC_ABI_VERSION || op != expected_op || flags != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub fn current_console_session_is_system() -> bool {
    multitask::current_user_snapshot()
        .map(|snapshot| snapshot.console_session().is_system())
        // A missing user task must not be elevated into the system console.
        .unwrap_or(false)
}

fn current_non_system_console_session() -> LinuxResult<u64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let session = snapshot.console_session();
    if session.is_system() {
        return Err(LINUX_EINVAL);
    }
    Ok(session.raw())
}

/// Matches `services/runtimed/src/session.rs`: Win32 spawn/activate spawn a
/// worker thread, and waitable console reads/graph-waits (`arg1 != 0`) may park
/// their reply capability. Every other session operation answers inline.
pub(super) const fn sessiond_reply_authority(
    op: u16,
    arg0: u64,
    arg1: u64,
) -> ipc_ops::ReplyAuthority {
    match op {
        COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD
        | COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD => ipc_ops::ReplyAuthority::Detachable,
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE
            if matches!(
                arg0,
                COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ
                    | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS
            ) && arg1 != 0 =>
        {
            ipc_ops::ReplyAuthority::Detachable
        }
        _ => ipc_ops::ReplyAuthority::ReceiveThread,
    }
}

fn call_sessiond_commercial(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    payload: &[u8],
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
) -> LinuxResult<alloc::boxed::Box<CommercialMaxProtocolResponse>> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let mut request = alloc_box_zeroed::<CommercialMaxProtocolRequest>();
    if payload.len() > request.payload.len() {
        return Err(LINUX_EINVAL);
    }
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_SESSIOND;
    request.header.op = op;
    request.header.service_id = IPC_SERVICE_SESSIOND;
    request.header.subject_pid = snapshot.process_id();
    request.header.subject_tid = snapshot.thread_id();
    request.arg0 = arg0;
    request.arg1 = arg1;
    request.arg2 = arg2;
    request.arg3 = arg3;
    request.payload[..payload.len()].copy_from_slice(payload);
    request.payload_len = payload.len() as u32;

    call_checked_service_rpc_boxed_with_authority::<
        CommercialMaxProtocolRequest,
        CommercialMaxProtocolResponse,
    >(
        "sessiond",
        IPC_SERVICE_SESSIOND,
        request.header.op,
        request.header.subject_pid,
        request.header.subject_tid,
        request.as_ref(),
        class,
        timeout_ms,
        sessiond_reply_authority(op, arg0, arg1),
        log_slow,
        None,
        |response: &CommercialMaxProtocolResponse| {
            ipc_ops::validate_commercial_response_envelope(&request, response)?;
            if response.descriptor_count != 1 {
                return Err(LINUX_EINVAL);
            }
            Ok(response.status)
        },
    )
}

pub(crate) fn win32_spawn_child_via_sessiond(
    exec_path: &str,
    argv_blob: &[u8],
    console_session: u64,
    defer_start: bool,
) -> LinuxResult<u64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let mut request = alloc_box_zeroed::<CommercialMaxProtocolRequest>();
    let path_bytes = exec_path.as_bytes();
    if path_bytes.is_empty()
        || path_bytes.len() > request.path.len()
        || argv_blob.len() > request.payload.len()
    {
        return Err(LINUX_EINVAL);
    }
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_SESSIOND;
    request.header.op = COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD;
    request.header.service_id = IPC_SERVICE_SESSIOND;
    request.header.subject_pid = snapshot.process_id();
    request.header.subject_tid = snapshot.thread_id();
    request.arg0 = console_session;
    request.arg1 = u64::from(defer_start);
    request.path[..path_bytes.len()].copy_from_slice(path_bytes);
    request.path_len = path_bytes.len() as u32;
    request.payload[..argv_blob.len()].copy_from_slice(argv_blob);
    request.payload_len = argv_blob.len() as u32;

    let response = call_checked_service_rpc_boxed::<
        CommercialMaxProtocolRequest,
        CommercialMaxProtocolResponse,
    >(
        "sessiond",
        IPC_SERVICE_SESSIOND,
        request.header.op,
        request.header.subject_pid,
        request.header.subject_tid,
        request.as_ref(),
        ipc_ops::ServiceIpcClass::BulkData,
        Some(10_000),
        true,
        None,
        |response: &CommercialMaxProtocolResponse| {
            ipc_ops::validate_commercial_response_envelope(&request, response)?;
            if response.descriptor_count != 1 {
                return Err(LINUX_EINVAL);
            }
            Ok(response.status)
        },
    )?;
    if response.status != 0 {
        return Err(i64::from(response.status.unsigned_abs()));
    }
    if response.value0 == 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(response.value0)
}

pub(crate) fn win32_activate_child_via_sessiond(child_pid: u64) -> LinuxResult<()> {
    let response = call_sessiond_commercial(
        COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD,
        child_pid,
        0,
        0,
        0,
        &[],
        ipc_ops::ServiceIpcClass::BulkData,
        Some(10_000),
        true,
    )?;
    if response.status != 0 {
        return Err(i64::from(response.status.unsigned_abs()));
    }
    Ok(())
}

fn check_console_readiness_response(response: &CommercialMaxProtocolResponse) -> LinuxResult<()> {
    if response.payload_len != 0
        || response.value1 == 0
        || response.value0 & !SESSIOND_CONSOLE_READINESS_MASK != 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub fn console_readiness_via_sessiond_with_timeout(
    session_handle: u64,
    timeout_ms: u64,
) -> Result<(bool, bool, u64), i64> {
    if session_handle == 0 {
        return Err(LINUX_EINVAL);
    }
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    if snapshot.console_session().is_system() || snapshot.console_session().raw() != session_handle
    {
        return Err(LINUX_EPERM);
    }
    let response = call_sessiond_console_route(
        session_handle,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS,
        0,
        0,
        &[],
        ipc_ops::ServiceIpcClass::ReadinessQuery,
        Some(timeout_ms),
        false,
    )?;
    Ok((
        response.value0 & SESSIOND_CONSOLE_READINESS_READY != 0,
        response.value0 & SESSIOND_CONSOLE_READINESS_LIVE != 0,
        response.value1,
    ))
}

/// Wait for the console graph to move past `known_generation`, for at most
/// `wait_ms`, and return the generation the broker reports.
///
/// # Why this does not go through devmgrd
/// Every other console ioctl is authorized by devmgrd and forwarded, which is
/// right for operations that mutate a device. This one only waits, and devmgrd
/// serves its clients from a single loop: a held reply there would stall every
/// unrelated device ioctl for the whole park. Console read, write, and
/// per-session readiness already route straight to the console broker for the
/// same reason, and this is that same rail.
///
/// # What authorizes it instead
/// The console-manager view is not session-bound, so there is no session to
/// check ownership of. The authority is the console handle itself: the caller
/// must already hold an open console description, which only a component the
/// device policy admitted to the console can obtain.
pub fn console_graph_readiness_via_sessiond(
    known_generation: u64,
    wait_ms: u64,
) -> Result<u64, i64> {
    let response = call_sessiond_console_route(
        known_generation,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
        wait_ms.min(SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS),
        0,
        &[],
        ipc_ops::ServiceIpcClass::InteractiveControl,
        Some(rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS),
        false,
    )?;
    Ok(response.value1)
}

pub fn console_read_via_sessiond(
    user_ptr: u64,
    user_len: usize,
    nonblocking: bool,
) -> Result<u64, i64> {
    if user_len == 0 {
        return Ok(0);
    }
    validate_user_write_as(user_ptr, user_len)?;
    let session = current_non_system_console_session()?;

    let mut copied = 0usize;
    // A blocking console read is the shell's own wait for a keystroke. It used
    // to be a poll loop - ask, get "nothing yet", sleep a tick, ask again -
    // because runtimed answered `CONSOLE_ROUTE_READ` as an immediate snapshot
    // with no way to hold a reply until data arrived. Measured at 8 vCPU that
    // cost about 14.7 ms per empty pass, roughly 10.9 ms of it the round trip
    // itself, for a keystroke that had not happened yet.
    //
    // The read now carries a wait budget, so the broker holds it and answers
    // when a byte appears. The loop below still exists, but a well-behaved
    // broker drives it once per keystroke instead of once per tick.
    let mut empty_polls = 0u64;
    let mut route_ns = 0u64;
    let mut sleep_ns = 0u64;
    let waited_from_ns = crate::arch::rtc::monotonic_nanos();
    while copied < user_len {
        let chunk_len = (user_len - copied).min(COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY);
        // Only a reader that must wait, and has nothing to return yet, asks the
        // broker to hold the read. `empty_console_read_result` already answers
        // every other reader from what it has, so asking to wait would be a
        // budget nobody is waiting on.
        let wait_ms = if nonblocking || copied != 0 {
            0
        } else {
            SESSIOND_CONSOLE_READ_WAIT_MAX_MS
        };
        let route_started_ns = crate::arch::rtc::monotonic_nanos();
        let response = match call_sessiond_console_route(
            session,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ,
            wait_ms,
            chunk_len,
            &[],
            ipc_ops::ServiceIpcClass::BulkData,
            None,
            wait_ms == 0,
        ) {
            Ok(response) => response,
            Err(errno) => return if copied > 0 { Ok(copied as u64) } else { Err(errno) },
        };
        let route_elapsed_ns = crate::arch::rtc::monotonic_nanos().saturating_sub(route_started_ns);
        route_ns = route_ns.saturating_add(route_elapsed_ns);
        let read = response.payload_len as usize;
        if read == 0 {
            if let Some(result) = empty_console_read_result(nonblocking, copied) {
                return result;
            }
            empty_polls = empty_polls.saturating_add(1);
            // A parked read spends its whole budget before answering empty, so
            // re-asking immediately is right. An early empty answer means the
            // broker did not park it - its park bound is full, or it predates
            // parking - and re-asking immediately would be a hot spin against a
            // service that has nothing to give. Sleep exactly as the old loop
            // did in that case. This fallback is not dead code: it is the only
            // thing standing between a full park queue and a spinning kernel.
            if route_elapsed_ns < unparked_console_read_threshold_ns(wait_ms) {
                let sleep_started_ns = crate::arch::rtc::monotonic_nanos();
                multitask::yield_now();
                crate::arch::rtc::sleep(1);
                sleep_ns = sleep_ns.saturating_add(
                    crate::arch::rtc::monotonic_nanos().saturating_sub(sleep_started_ns),
                );
            }
            continue;
        }
        if empty_polls != 0 {
            record_console_read_wait(empty_polls, waited_from_ns, route_ns, sleep_ns);
        }
        let Some(dest) = user_ptr.checked_add(copied as u64) else {
            return if copied > 0 { Ok(copied as u64) } else { Err(LINUX_EINVAL) };
        };
        if let Err(errno) = write_user_bytes_as(dest, &response.payload[..read]) {
            return if copied > 0 { Ok(copied as u64) } else { Err(errno) };
        }
        copied += read;
        multitask::cond_resched();
        if read < chunk_len {
            break;
        }
    }
    Ok(copied as u64)
}

/// Publishes how long one blocking console read spun before data appeared.
///
/// Sampled on the same bounded schedule every high-frequency milestone in this
/// kernel uses: a debugcon line costs roughly 335 us fixed plus 11.1 us per
/// byte, and an idle shell polls about a thousand times a second, so an
/// unbounded record here would cost more than the thing it measures.
///
/// arg0=(empty poll passes, waited microseconds), arg1=running sample count.
fn record_console_read_wait(empty_polls: u64, waited_from_ns: u64, route_ns: u64, sleep_ns: u64) {
    use core::sync::atomic::{AtomicU64, Ordering};
    static CONSOLE_READ_WAITS: AtomicU64 = AtomicU64::new(0);
    const EARLY_CONSOLE_READ_WAIT_SAMPLES: u64 = 32;

    // ORDERING: Relaxed is exact; this counter owns diagnostics only and
    // orders nothing.
    let total = CONSOLE_READ_WAITS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_CONSOLE_READ_WAIT_SAMPLES && total % 256 != 0 {
        return;
    }
    let waited_us = crate::arch::rtc::monotonic_nanos().saturating_sub(waited_from_ns) / 1_000;
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "console-read-wait",
        ((empty_polls & 0xffff_ffff) << 32) | (waited_us & 0xffff_ffff),
        (((route_ns / 1_000) & 0xffff_ffff) << 32) | ((sleep_ns / 1_000) & 0xffff_ffff),
    );
}

/// Below this much elapsed time, an empty console read plainly did not wait,
/// whatever budget it asked for.
///
/// Half the requested budget is deliberately loose. It only has to separate
/// "the broker held this for a quarter second" from "the broker answered at
/// once", and those differ by orders of magnitude, so no plausible scheduling
/// jitter can move a read across this line. A zero budget gives a zero
/// threshold, which no caller can fall below - non-blocking readers never
/// reach the fallback.
fn unparked_console_read_threshold_ns(wait_ms: u64) -> u64 {
    wait_ms.saturating_mul(1_000_000) / 2
}

fn empty_console_read_result(nonblocking: bool, copied: usize) -> Option<Result<u64, i64>> {
    if copied != 0 {
        Some(Ok(copied as u64))
    } else if nonblocking {
        Some(Err(LINUX_EAGAIN))
    } else {
        None
    }
}

pub fn console_write_via_sessiond(user_ptr: u64, user_len: usize) -> Result<u64, i64> {
    if user_len == 0 {
        return Ok(0);
    }
    let session = current_non_system_console_session()?;

    let mut copied = 0usize;
    let mut chunk = alloc::vec![0_u8; user_len.min(COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY)];
    while copied < user_len {
        let chunk_len = (user_len - copied).min(chunk.len());
        let Some(src) = user_ptr.checked_add(copied as u64) else {
            return if copied > 0 { Ok(copied as u64) } else { Err(LINUX_EINVAL) };
        };
        if let Err(errno) = read_user_bytes_as(src, &mut chunk[..chunk_len]) {
            return if copied > 0 { Ok(copied as u64) } else { Err(errno) };
        }
        let response = match call_sessiond_console_route(
            session,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE,
            0,
            0,
            &chunk[..chunk_len],
            ipc_ops::ServiceIpcClass::BulkData,
            None,
            true,
        ) {
            Ok(response) => response,
            Err(errno) => return if copied > 0 { Ok(copied as u64) } else { Err(errno) },
        };
        let written = response.value0 as usize;
        if written == 0 {
            break;
        }
        copied += written;
        multitask::cond_resched();
        if written < chunk_len {
            break;
        }
    }
    Ok(copied as u64)
}

/// `wait_ms` is how long the console broker may hold a read that finds no
/// bytes. Zero is the immediate snapshot every non-read route uses and every
/// caller used before reads could be parked.
#[allow(clippy::too_many_arguments)]
fn call_sessiond_console_route(
    session_handle: u64,
    route_request: u64,
    wait_ms: u64,
    read_capacity: usize,
    payload: &[u8],
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
) -> Result<alloc::boxed::Box<CommercialMaxProtocolResponse>, i64> {
    let response = call_sessiond_commercial(
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
        route_request,
        wait_ms,
        session_handle,
        read_capacity as u64,
        payload,
        class,
        timeout_ms,
        log_slow,
    )?;
    match route_request {
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ => {
            if response.payload_len as usize > read_capacity
                || response.value0 != u64::from(response.payload_len)
            {
                return Err(LINUX_EINVAL);
            }
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE => {
            if response.payload_len != 0
                || usize::try_from(response.value0).map_or(true, |written| written > payload.len())
            {
                return Err(LINUX_EINVAL);
            }
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS
        | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS => {
            check_console_readiness_response(&response)?;
        }
        _ => return Err(LINUX_EINVAL),
    }
    Ok(response)
}

fn validate_devmgrd_open_reply(
    response: &[u8],
    entries: Vec<multitask::TransferredHandleEntry>,
) -> LinuxResult<multitask::TransferredHandleEntry> {
    let decoded = match decode_fixed_response::<DevmgrdDeviceOpenResponse>(response) {
        Ok(resp)
            if resp.version == rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION
                && resp.op == rustos_user_abi::syscall::DEVMGRD_IPC_OP_OPEN
                && resp.reserved0 == 0 =>
        {
            resp
        }
        _ => {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
    };
    if let Err(errno) = check_ipc_status(decoded.status) {
        ipc_ops::drop_transfer_entries(entries);
        return Err(errno);
    }
    if entries.len() != 1 {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    }
    entries.into_iter().next().ok_or(LINUX_EINVAL)
}

pub fn open_device_via_devmgrd(path: &str, flags: u64) -> Result<u64, i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > VFS_IPC_PATH_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    // Fast static `/dev/*` open once `rootd` has installed service policy;
    // unknown/dynamic paths fall back to `devmgrd` IPC below.
    if super::super::broker_ops::service_policy_ops::is_installed() {
        match rustos_user_abi::syscall::devmgrd_static_open_policy(path, flags) {
            Ok(Some((device_id, access, rights))) => {
                return super::super::broker_ops::device_broker_ops::open_device_handle_checked(
                    device_id, access, rights, flags,
                );
            }
            Err(errno) => return Err(i64::from(errno)),
            Ok(None) => {}
        }
    }
    let stamp = CallerStamp::current_ids_only();
    let mut request = alloc_box_zeroed::<DevmgrdDeviceOpenRequest>();
    request.version = rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION;
    request.op = rustos_user_abi::syscall::DEVMGRD_IPC_OP_OPEN;
    request.open_flags = flags;
    request.path_len = bytes.len() as u32;
    request.pid = stamp.pid;
    request.tid = stamp.tid;
    request.path[..bytes.len()].copy_from_slice(bytes);
    let (response, entries) = ipc_ops::call_service_endpoint_with_received_entries(
        IPC_SERVICE_DEVMGRD,
        as_bytes(request.as_ref()),
        1,
    )?;
    let entry = validate_devmgrd_open_reply(response.as_slice(), entries)?;
    let input_token = match entry.entry().handle() {
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            Some(device.token_id())
        }
        _ => None,
    };
    let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().install_transferred(entry)
    });
    match installed {
        Some(Some(fd)) => Ok(fd),
        other => {
            if let Some(token) = input_token {
                ipc_ops::release_input_transfer_token(token);
            }
            Err(if other.is_none() { LINUX_EINVAL } else { LINUX_EMFILE })
        }
    }
}

pub fn authorize_render_open_via_devmgrd(
    flags: u64,
    context_id: u32,
) -> Result<crate::user::sysops::render_node::RenderPolicyGrant, i64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_ESRCH)?;
    let owner_generation = snapshot.process_generation();
    if owner_generation == 0 || context_id == 0 {
        return Err(LINUX_EINVAL);
    }
    let devmgrd_epoch =
        ipc_ops::service_endpoint_epoch(IPC_SERVICE_DEVMGRD).ok_or(LINUX_ENOSYS)?;
    let request = rustos_user_abi::syscall::DevmgrdRenderPolicyRequest {
        version: rustos_user_abi::syscall::DEVMGRD_RENDER_POLICY_ABI_VERSION,
        op: rustos_user_abi::syscall::DEVMGRD_RENDER_OP_OPEN_ADMIT,
        pid: snapshot.process_id(),
        tid: snapshot.thread_id(),
        owner_generation,
        open_flags: flags,
        lease_token: 0,
        context_id,
        had_fault: 0,
        reserved0: 0,
    };
    let response_bytes = ipc_ops::call_service_endpoint_at_epoch_with_authority(
        IPC_SERVICE_DEVMGRD,
        devmgrd_epoch,
        as_bytes(&request),
        ipc_ops::ServiceIpcClass::StateMutation,
        ipc_ops::ServiceIpcClass::StateMutation.timeout_ms(),
        ipc_ops::ReplyAuthority::ReceiveThread,
    )?;
    let reply = decode_fixed_response::<rustos_user_abi::syscall::DevmgrdRenderPolicyResponse>(
        response_bytes.as_slice(),
    )?;
    if reply.version != rustos_user_abi::syscall::DEVMGRD_RENDER_POLICY_ABI_VERSION {
        return Err(LINUX_EINVAL);
    }
    check_ipc_status(reply.status)?;
    if reply.lease_token == 0
        || reply.rights == 0
        || reply.max_buffer_objects == 0
        || reply.max_submits_per_sec == 0
        || reply.max_gpu_bytes == 0
        || reply.max_visible_bytes == 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(crate::user::sysops::render_node::RenderPolicyGrant {
        lease_token: reply.lease_token,
        devmgrd_epoch,
        rights: reply.rights,
        max_buffer_objects: reply.max_buffer_objects as usize,
        max_inflight: reply.max_inflight,
        max_submits_per_sec: reply.max_submits_per_sec,
        max_gpu_bytes: reply.max_gpu_bytes,
        max_visible_bytes: reply.max_visible_bytes,
    })
}

pub(crate) fn release_render_lease_via_devmgrd(
    lease_token: u64,
    devmgrd_epoch: u64,
    context_id: u32,
    had_fault: bool,
) {
    if lease_token == 0 || devmgrd_epoch == 0 {
        return;
    }
    let stamp = CallerStamp::current_ids_only();
    let request = rustos_user_abi::syscall::DevmgrdRenderPolicyRequest {
        version: rustos_user_abi::syscall::DEVMGRD_RENDER_POLICY_ABI_VERSION,
        op: rustos_user_abi::syscall::DEVMGRD_RENDER_OP_CLOSE_RELEASE,
        pid: stamp.pid,
        tid: stamp.tid,
        owner_generation: 0,
        open_flags: 0,
        lease_token,
        context_id,
        had_fault: u32::from(had_fault),
        reserved0: 0,
    };
    let _ = ipc_ops::call_service_endpoint_at_epoch_with_authority(
        IPC_SERVICE_DEVMGRD,
        devmgrd_epoch,
        as_bytes(&request),
        ipc_ops::ServiceIpcClass::InteractiveControl,
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS,
        ipc_ops::ReplyAuthority::ReceiveThread,
    );
}

pub fn ioctl_tty_via_sessiond(fd: u64, request_number: u64, arg: u64) -> Result<u64, i64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let mut payload_buf = [0_u8; size_of::<linux_abi::LinuxTermios>()];
    let payload = if matches!(
        request_number,
        linux_abi::TCSETS | linux_abi::TCSETSW | linux_abi::TCSETSF
    ) {
        let termios = read_user_struct_as::<linux_abi::LinuxTermios>(arg)?;
        payload_buf.copy_from_slice(as_bytes(&termios));
        &payload_buf[..]
    } else {
        &[][..]
    };
    let response = call_sessiond_commercial(
        COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE,
        request_number,
        fd,
        snapshot.console_session().raw(),
        0,
        payload,
        ipc_ops::ServiceIpcClass::InteractiveControl,
        None,
        true,
    )?;

    match request_number {
        linux_abi::TCGETS => {
            copy_exact_payload_to_user_as(
                arg,
                &response.payload,
                response.payload_len,
                size_of::<linux_abi::LinuxTermios>(),
            )?;
            Ok(0)
        }
        linux_abi::TCSETS | linux_abi::TCSETSW | linux_abi::TCSETSF => {
            exact_payload(&response.payload, response.payload_len, 0)?;
            Ok(0)
        }
        linux_abi::FIONREAD => {
            exact_payload(&response.payload, response.payload_len, 0)?;
            let pending = response.value0.min(i32::MAX as u64) as i32;
            write_user_struct_as(arg, &pending)?;
            Ok(0)
        }
        _ => Err(LINUX_ENOTTY),
    }
}

fn validate_devmgrd_ioctl_response(
    op: u16,
    allow_payload: bool,
    response: &DevmgrdDeviceIoctlResponse,
) -> LinuxResult<i32> {
    let payload_ok = if allow_payload {
        response.payload_len as usize <= response.payload.len()
    } else {
        response.payload_len == 0
    };
    if response.version != rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION
        || response.op != op
        || !payload_ok
        || response.reserved1 != 0
        || response.reserved0 != 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(response.status)
}

/// Matches `services/devmgrd/src/main.rs`: only `IOCTL_AUTHORIZE` requests
/// routed to a delegated worker detach to an ioctl worker pool.
pub(super) const fn devmgrd_ioctl_reply_authority(
    op: u16,
    request_number: u64,
) -> ipc_ops::ReplyAuthority {
    if op == rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE
        && rustos_user_abi::syscall::devmgrd_ioctl_delegates_to_worker(request_number)
    {
        ipc_ops::ReplyAuthority::Detachable
    } else {
        ipc_ops::ReplyAuthority::ReceiveThread
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::user::syscall::linux) fn call_devmgrd_ioctl(
    fd: u64,
    op: u16,
    request_number: u64,
    arg: u64,
    require_ids: bool,
    allow_payload: bool,
    log_slow: bool,
    configure: impl FnOnce(&mut DevmgrdDeviceIoctlRequest) -> LinuxResult<()>,
) -> LinuxResult<alloc::boxed::Box<DevmgrdDeviceIoctlResponse>> {
    let mut request = new_devmgrd_ioctl_request(op, fd, request_number, arg);
    if require_ids && (request.pid == 0 || request.tid == 0) {
        return Err(LINUX_EINVAL);
    }
    configure(&mut request)?;
    call_checked_service_rpc_boxed_with_authority::<
        DevmgrdDeviceIoctlRequest,
        DevmgrdDeviceIoctlResponse,
    >(
        "devmgrd",
        IPC_SERVICE_DEVMGRD,
        request.op,
        request.pid,
        request.tid,
        request.as_ref(),
        ipc_ops::ServiceIpcClass::InteractiveControl,
        None,
        devmgrd_ioctl_reply_authority(op, request_number),
        log_slow,
        None,
        |response| validate_devmgrd_ioctl_response(op, allow_payload, response),
    )
}

pub fn ioctl_device_via_devmgrd(fd: u64, request_number: u64, arg: u64) -> Result<u64, i64> {
    let response = call_devmgrd_ioctl(
        fd,
        rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
        request_number,
        arg,
        false,
        true,
        true,
        |request| populate_devmgrd_ioctl_payload(request, arg),
    )?;
    apply_devmgrd_ioctl_payload(request_number, arg, &response)?;
    Ok(response.value)
}

/// Pure static ioctl routing table shared between Ring 0 and `devmgrd`.
/// Authorization (caller-sensitive) still runs on the forwarded path via
/// `ioctl_device_via_devmgrd`.
pub fn ioctl_route_via_devmgrd(_fd: u64, request_number: u64) -> Result<u64, i64> {
    Ok(rustos_user_abi::syscall::devmgrd_ioctl_route(request_number))
}

fn copy_user_struct_to_devmgrd_payload<T: Copy + Default>(
    request: &mut DevmgrdDeviceIoctlRequest,
    arg: u64,
) -> LinuxResult<()> {
    let value = read_user_struct_as::<T>(arg)?;
    copy_struct_into_payload(&mut request.payload, &mut request.payload_len, &value)
}

fn populate_devmgrd_ioctl_payload(
    request: &mut DevmgrdDeviceIoctlRequest,
    arg: u64,
) -> Result<(), i64> {
    match request.request {
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionsRequest,
            >(request, arg)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionOutputRequest,
            >(request, arg)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SEND_INPUT_EVENT => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSendInputEventRequest,
            >(request, arg)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSetFocusRequest,
            >(request, arg)
        }
        _ => Ok(()),
    }
}

fn copy_devmgrd_snapshot_payload<H: Copy + UserWire, Item>(
    arg: u64,
    payload: &[u8],
    inspect: impl FnOnce(&H) -> LinuxResult<(u64, u64)>,
) -> LinuxResult<()> {
    let header_len = size_of::<H>();
    if payload.len() < header_len {
        return Err(LINUX_EINVAL);
    }
    let snapshot = read_unaligned::<H>(payload);
    let (out_ptr, count) = inspect(&snapshot)?;
    let count = usize::try_from(count).map_err(|_| LINUX_EINVAL)?;
    let data_len = count.checked_mul(size_of::<Item>()).ok_or(LINUX_EINVAL)?;
    if payload.len() != header_len + data_len {
        return Err(LINUX_EINVAL);
    }
    write_user_struct_as(arg, &snapshot)?;
    if data_len == 0 {
        return Ok(());
    }
    write_user_bytes_as(out_ptr, &payload[header_len..])
}

fn apply_devmgrd_ioctl_payload(
    request_number: u64,
    arg: u64,
    response: &DevmgrdDeviceIoctlResponse,
) -> Result<(), i64> {
    let payload_len = response.payload_len as usize;
    if payload_len == 0 {
        return Ok(());
    }
    let payload = response.payload.get(..payload_len).ok_or(LINUX_EINVAL)?;
    match request_number {
        rustos_user_abi::console::CONSOLE_IOCTL_GET_STATE => {
            let info: rustos_user_abi::console::ConsoleStateInfo =
                decode_exact_payload(&response.payload, response.payload_len)?;
            write_user_struct_as(arg, &info)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => {
            copy_devmgrd_snapshot_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionsRequest,
                rustos_user_abi::console::ConsoleSessionInfo,
            >(arg, payload, |snapshot| {
                if snapshot.count > snapshot.capacity
                    || snapshot.count > rustos_user_abi::console::MAX_CONSOLE_SESSIONS as u64
                {
                    return Err(LINUX_EINVAL);
                }
                Ok((snapshot.sessions_ptr, snapshot.count))
            })
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT => {
            copy_devmgrd_snapshot_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionOutputRequest,
                u8,
            >(arg, payload, |snapshot| {
                if snapshot.count > snapshot.capacity {
                    return Err(LINUX_EINVAL);
                }
                Ok((snapshot.bytes_ptr, snapshot.count))
            })
        }
        _ => Err(LINUX_EINVAL),
    }
}

fn decode_inputd_read(request: &InputdIpcRequest, bytes: &[u8]) -> LinuxResult<usize> {
    use rustos_user_abi::syscall::INPUTD_READ_HEADER_BYTES;
    if bytes.len() != INPUTD_READ_HEADER_BYTES {
        return Err(LINUX_EINVAL);
    }
    let header = read_unaligned::<InputdReadHeader>(bytes);
    validate_inputd_header(header.version, header.op, header.flags, request.op)?;
    let len = header.copied_len as usize;
    if len > INPUTD_READ_PAYLOAD_CAPACITY
        || len as u64 > request.requested_len
        || header.status != 0 && len != 0
    {
        return Err(LINUX_EINVAL);
    }
    check_ipc_status(header.status)?;
    Ok(len)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdResponseHeader {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub reserved0: u32,
    pub reserved2: u32,
    pub value: u64,
    pub payload_len: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(size_of::<NetdResponseHeader>() == NETD_IPC_RESPONSE_HEADER_SIZE);
    assert!(core::mem::offset_of!(NetdResponseHeader, value) == core::mem::offset_of!(NetdIpcResponse, value));
    assert!(core::mem::offset_of!(NetdResponseHeader, payload_len) == core::mem::offset_of!(NetdIpcResponse, payload_len));
};

/// Zero-copy slice-backed decoded `netd` response, avoiding per-RPC 32 KiB
/// `Box<NetdIpcResponse>` allocation and zeroing.
pub struct NetdResponseView {
    pub header: NetdResponseHeader,
    bytes: Vec<u8>,
}

impl core::ops::Deref for NetdResponseView {
    type Target = NetdResponseHeader;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.header
    }
}

impl core::ops::DerefMut for NetdResponseView {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.header
    }
}

impl NetdResponseView {
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.bytes[NETD_IPC_RESPONSE_HEADER_SIZE..]
    }
}

pub(super) fn netd_reply_authority(
    op: u16,
    arg2: u64,
    status_flags: u64,
    msg_flags: u64,
) -> ipc_ops::ReplyAuthority {
    match op {
        rustos_user_abi::syscall::NETD_IPC_OP_POLL_BATCH
        | rustos_user_abi::syscall::NETD_IPC_OP_REF_ACK
        | rustos_user_abi::syscall::NETD_IPC_OP_REF_ACK_BATCH
        | rustos_user_abi::syscall::NETD_IPC_OP_REF_MAINTENANCE
        | rustos_user_abi::syscall::NETD_IPC_OP_DVM_SESSION
        | SYSCALL_OFFLOAD_OP_LINUX_DUP
        | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        | SYSCALL_OFFLOAD_OP_LINUX_BIND
        | SYSCALL_OFFLOAD_OP_LINUX_LISTEN
        | SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT
        | rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL
        | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR => ipc_ops::ReplyAuthority::ReceiveThread,
        SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
            if arg2 == rustos_user_abi::syscall::NETD_POLL_MODE_QUERY =>
        {
            ipc_ops::ReplyAuthority::ReceiveThread
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
        | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
        | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
            if status_flags & linux_abi::O_NONBLOCK != 0
                || msg_flags & (linux_abi::MSG_DONTWAIT | linux_abi::MSG_ERRQUEUE) != 0 =>
        {
            ipc_ops::ReplyAuthority::ReceiveThread
        }
        _ => ipc_ops::ReplyAuthority::Detachable,
    }
}

pub(super) fn call_netd_staged_request<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
) -> Result<NetdResponseView, i64> {
    call_netd_staged_request_impl(request, None)
}

pub(super) fn call_netd_staged_request_with_timeout<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    timeout_ms: u64,
) -> Result<NetdResponseView, i64> {
    call_netd_staged_request_impl(request, Some(timeout_ms.max(1)))
}

/// Deferred reference custody is bound to the provider incarnation captured
/// before the initial socket publication. Keep provider status separate from
/// transport failure so an admitted error cannot be mistaken for a lost reply.
pub(super) fn call_netd_ref_maintenance<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    epoch: u64,
    timeout_ms: u64,
) -> Result<NetdResponseView, i64> {
    if request.op != rustos_user_abi::syscall::NETD_IPC_OP_REF_MAINTENANCE
        || request.pid != 0 || request.tid == 0 || epoch == 0
    {
        return Err(LINUX_EINVAL);
    }
    let bytes = ipc_ops::call_netd_endpoint_at_epoch_with_authority(
        epoch,
        request.sync_wire_bytes()?,
        ipc_ops::ServiceIpcClass::StateMutation,
        timeout_ms,
        ipc_ops::ReplyAuthority::ReceiveThread,
    )?;
    let response = decode_netd_response_view(request.op, request.flags, bytes)?;
    // A maintenance reply carries only per-key status words. Never accept a
    // data-plane handoff or treat a malformed prefix as a confirmed release.
    if response.reserved0 != 0 || response.reserved1 != 0 || response.reserved2 != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(response)
}

fn call_netd_staged_request_impl<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    timeout_ms: Option<u64>,
) -> Result<NetdResponseView, i64> {
    if netd_reply_uses_prepared_socket_header(&request.header) {
        return call_netd_socket_ipc_request_impl(request, timeout_ms);
    }
    let start_ticks = crate::arch::rtc::ticks();
    let op = request.op;
    let flags = request.flags;
    let pid = request.pid;
    let tid = request.tid;
    let socket_token = request.socket_token;
    let msg_flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => request.arg2,
        _ => request.arg3,
    };
    let authority = netd_reply_authority(op, request.arg2, request.status_flags, msg_flags);
    let class = timeout_ms.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        deadline::netd_timeout_class(op)
    });
    let request_bytes = request.sync_wire_bytes()?;
    // TRANSPORT BOUNDARY. Everything below this point means netd answered.
    // A failure *here* means the reply never arrived, and that is the only
    // case where the caller cannot tell whether the byte movement happened -
    // the request is already on netd's endpoint queue and netd still runs it.
    // Recording it further out would also catch netd's own status replies,
    // where `EAGAIN` on an empty non-blocking receive is the ordinary answer.
    let response = match ipc_ops::call_netd_endpoint_with_authority(
        request_bytes,
        class,
        timeout_ms,
        authority,
    ) {
        Ok(response) => response,
        Err(errno) => {
            if super::vfs_meta::socket_op_moves_stream_bytes(op) {
                super::vfs_meta::record_stream_break_fields(
                    super::vfs_meta::STREAM_BREAK_ABANDONED_IN_FLIGHT,
                    op,
                    socket_token,
                    errno.unsigned_abs() as usize,
                );
            }
            return Err(errno);
        }
    };
    let elapsed_ms = ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks());
    diagnostics::log_slow_service_call(
        "netd",
        op,
        elapsed_ms,
        pid,
        tid,
        response.len() as i64,
        None,
    );
    let decoded = decode_netd_response_view(op, flags, response)?;
    finish_netd_response_view(decoded, super::vfs_meta::consume_netd_release_payload_header)
}

fn finish_netd_response_view(
    mut decoded: NetdResponseView,
    release: impl FnOnce(&mut NetdResponseHeader) -> Result<(), i64>,
) -> Result<NetdResponseView, i64> {
    release(&mut decoded.header)?;
    check_ipc_status(decoded.status)?;
    decoded.reserved1 &= !NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF;
    Ok(decoded)
}

fn decode_netd_response_view(
    req_op: u16,
    req_flags: u32,
    bytes: Vec<u8>,
) -> Result<NetdResponseView, i64> {
    if bytes.len() < NETD_IPC_RESPONSE_HEADER_SIZE
        || bytes.len() > size_of::<NetdIpcResponse>()
    {
        return Err(LINUX_EINVAL);
    }
    let header = read_unaligned::<NetdResponseHeader>(&bytes[..NETD_IPC_RESPONSE_HEADER_SIZE]);
    let expected_len = NETD_IPC_RESPONSE_HEADER_SIZE
        .checked_add(header.payload_len as usize)
        .ok_or(LINUX_EINVAL)?;
    if bytes.len() != expected_len
        || header.payload_len as usize > NETD_IPC_PAYLOAD_CAPACITY
        || header.version != NETD_IPC_ABI_VERSION
        || header.op != req_op
        || header.reserved0 > header.payload_len
        || (header.reserved0 != 0
            && !matches!(
                req_op,
                SYSCALL_OFFLOAD_OP_LINUX_CLOSE | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            ))
        || header.reserved1
            & !(NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF
                | rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF) != 0
        || (header.reserved1 & rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF != 0
            && (req_flags & rustos_user_abi::syscall::NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF == 0
                || !matches!(req_op, SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)
                || header.status != 0 || header.payload_len != 0 || header.value != 0))
    {
        return Err(LINUX_EINVAL);
    }
    Ok(NetdResponseView { header, bytes })
}

#[cfg(test)]
pub(super) fn netd_request_bytes(request: &NetdIpcRequest) -> LinuxResult<&[u8]> {
    let request_len = NETD_IPC_REQUEST_HEADER_SIZE
        .checked_add(request.payload_len as usize)
        .filter(|len| *len <= size_of::<NetdIpcRequest>())
        .ok_or(LINUX_EINVAL)?;
    Ok(&as_bytes(request)[..request_len])
}

#[cfg(test)]
fn finish_netd_ipc_response(
    mut decoded: alloc::boxed::Box<NetdIpcResponse>,
    release: impl FnOnce(&mut NetdIpcResponse) -> Result<(), i64>,
) -> Result<alloc::boxed::Box<NetdIpcResponse>, i64> {
    release(&mut decoded)?;
    check_ipc_status(decoded.status)?;
    decoded.reserved1 &= !NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF;
    Ok(decoded)
}

#[cfg(test)]
fn decode_netd_ipc_response(
    request: &NetdIpcRequest,
    response: &[u8],
) -> Result<alloc::boxed::Box<NetdIpcResponse>, i64> {
    let view = decode_netd_response_view(request.op, request.flags, response.to_vec())?;
    let mut decoded = alloc_box_zeroed::<NetdIpcResponse>();
    // SAFETY: `view.bytes.len() <= size_of::<NetdIpcResponse>()`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            view.bytes.as_ptr(),
            (&mut *decoded as *mut NetdIpcResponse).cast::<u8>(),
            view.bytes.len(),
        );
    }
    Ok(decoded)
}

pub fn ensure_vfs_status(response: &VfsServiceResponse) -> Result<(), i64> {
    check_ipc_status(response.status)
}

fn ticks_elapsed_ms(start_ticks: u64, end_ticks: u64) -> u64 {
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    end_ticks
        .saturating_sub(start_ticks)
        .saturating_mul(1000)
        .saturating_div(ticks_per_second)
}

#[cfg(test)]
mod tests;

pub fn current_remote_vfs_handle(fd: u64) -> Option<multitask::RemoteVfsHandle> {
    current_remote_vfs_handle_with_rights(fd).map(|(remote, _)| remote)
}

pub fn current_remote_vfs_handle_with_rights(
    fd: u64,
) -> Option<(multitask::RemoteVfsHandle, kernel_object::api::HandleRights)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::RemoteVfs(remote) => {
                Some((remote.clone(), entry.rights()))
            }
            _ => None,
        }
    })
    .flatten()
}

const LINUX_ENAMETOOLONG: i64 = 36;

/// Copies a path argument that names something, as nearly every path syscall
/// requires: Linux answers an empty name with `ENOENT`.
pub fn copy_current_user_path(ptr: u64, capacity: usize) -> Result<String, i64> {
    let path = copy_current_user_path_allow_empty(ptr, capacity)?;
    if path.is_empty() {
        return Err(LINUX_ENOENT);
    }
    Ok(path)
}

/// Copies a path argument whose empty string is meaningful (`AT_EMPTY_PATH`:
/// the operation applies to the descriptor itself). The caller owns rejecting
/// an empty path when that flag is absent.
pub fn copy_current_user_path_allow_empty(ptr: u64, capacity: usize) -> Result<String, i64> {
    if ptr == 0 {
        return Err(LINUX_EFAULT);
    }
    let path = usermem::read_current_user_c_string_bounded(ptr, capacity.saturating_add(1))
        .map_err(user_pointer_error_to_linux_errno)?
        .ok_or(LINUX_ENAMETOOLONG)?;
    if path.len() > capacity {
        return Err(LINUX_ENAMETOOLONG);
    }
    Ok(path)
}
