//! Short snapshot control RPCs and an explicitly thread-bound job ticket.
//! The receive owner may advance one poll per turn; convenience callers can
//! await the same ticket without resetting its absolute lease.
use super::{debug_line, syscall0, syscall1, ImmutableFileSnapshot, EACCES, EINVAL, EOVERFLOW,
    ETIMEDOUT, SYS_CLOSE, SYS_GETPID, SYS_GETTID};
use alloc::{format, string::String};
use core::mem::size_of;
use rustos_svc_runtime::completion_wait::CompletionPacer;
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use rustos_user_abi::performance::EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS;
use loaderd::snapshot_protocol::{validate_response, SnapshotReply};
use rustos_user_abi::syscall::{IpcCallWithHandlesArgs, RustosMmBrokerArgs,
    RustosTmpfsExecSnapshotResult, VfsExecutableSnapshotRequest, VfsExecutableSnapshotResponse,
    IPC_SERVICE_VFSD, MM_BROKER_ABI_VERSION, MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT,
    SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED, SYS_RUSTOS_MM_BROKER,
    VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES, VFS_EXECUTABLE_SNAPSHOT_OP_CANCEL,
    VFS_EXECUTABLE_SNAPSHOT_OP_POLL, VFS_IPC_PATH_CAPACITY};

const EAGAIN: i32 = 11;
const EOPNOTSUPP: i32 = 95;

struct Reply { response: VfsExecutableSnapshotResponse, fds: [u64; 1], count: u16 }
impl Drop for Reply {
    fn drop(&mut self) {
        for fd in self.fds.iter().take(usize::from(self.count).min(self.fds.len())) { let _ = syscall1(SYS_CLOSE, *fd); }
    }
}
impl Reply {
    fn take_fd(&mut self) -> Result<i32, i32> {
        if self.count != 1 { return Err(EINVAL); }
        let fd = i32::try_from(self.fds[0]).map_err(|_| EOVERFLOW)?;
        self.count = 0; Ok(fd)
    }
}
fn rpc(endpoint: u64, request: &VfsExecutableSnapshotRequest, deadline: AbsoluteDeadline) -> Result<Reply, i32> {
    let timeout = deadline.child_timeout_ms(rustos_svc_runtime::syscall::monotonic_nanos(),
        EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS).map_err(|_| ETIMEDOUT)?;
    let mut reply = Reply { response: VfsExecutableSnapshotResponse::default(), fds: [0; 1], count: 0 };
    let args = IpcCallWithHandlesArgs {
        endpoint, request_ptr: request as *const _ as u64,
        request_len: size_of::<VfsExecutableSnapshotRequest>() as u64,
        reply_ptr: &mut reply.response as *mut _ as u64,
        reply_capacity: size_of::<VfsExecutableSnapshotResponse>() as u64,
        recv_fd_capacity: 1, recv_fds_ptr: reply.fds.as_mut_ptr() as u64,
        recv_fd_count_ptr: &mut reply.count as *mut _ as u64,
        ..IpcCallWithHandlesArgs::default()
    };
    // SAFETY: initialized request/output records and descriptor storage remain
    // disjoint and live until the bounded synchronous copy finishes.
    let status = unsafe { rustos_svc_runtime::syscall::syscall2(
        SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED, &args as *const _ as u64, timeout) };
    if status < 0 { return Err((-status) as i32); }
    if status as usize != size_of::<VfsExecutableSnapshotResponse>() { return Err(EINVAL); }
    Ok(reply)
}
fn is_tmpfs_candidate(path: &str, target_pid: u64) -> bool {
    path == "/tmp"
        || path.starts_with("/tmp/")
        || path == "/dev/shm"
        || path.starts_with("/dev/shm/")
        || path == "/run"
        || path.starts_with("/run/")
        || (!path.starts_with('/') && target_pid != 0)
}
fn try_open_tmpfs_snapshot(
    path: &str,
    target_pid: u64,
    dirfd: u64,
    deadline: AbsoluteDeadline,
) -> Result<ImmutableFileSnapshot, i32> {
    if path.is_empty() || path.len() > VFS_IPC_PATH_CAPACITY || path.as_bytes().contains(&0) {
        return Err(EINVAL);
    }
    let mut out = RustosTmpfsExecSnapshotResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT,
        flags: 0,
        target_pid,
        addr: path.as_ptr() as u64,
        len: path.len() as u64,
        prot: VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
        mmap_flags: 0,
        fd: dirfd,
        offset: 0,
        out_ptr: &mut out as *mut _ as u64,
        out_len: size_of::<RustosTmpfsExecSnapshotResult>() as u64,
        ticket: 0,
        deadline_ns: deadline.end_ns(),
    };
    let status = syscall1(SYS_RUSTOS_MM_BROKER, &args as *const _ as u64);
    if status < 0 {
        return Err((-status) as i32);
    }
    if status != 0 {
        return Err(EINVAL);
    }
    let fd = out.fd;
    let valid = fd >= 0
        && out.file_bytes > 0
        && out.file_bytes <= VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES
        && out.mount_generation != 0
        && out.resolved_path_len > 0
        && (out.resolved_path_len as usize) <= out.resolved_path.len();
    if !valid {
        if fd >= 0 {
            let _ = syscall1(SYS_CLOSE, fd as u64);
        }
        return Err(EINVAL);
    }
    let resolved = match core::str::from_utf8(&out.resolved_path[..out.resolved_path_len as usize]) {
        Ok(s) if s.starts_with('/') && !s.as_bytes().contains(&0) => String::from(s),
        _ => {
            let _ = syscall1(SYS_CLOSE, fd as u64);
            return Err(EINVAL);
        }
    };
    Ok(ImmutableFileSnapshot {
        fd,
        file_bytes: out.file_bytes,
        resolved_path: resolved,
    })
}
struct JobLease { endpoint: u64, request: VfsExecutableSnapshotRequest, active: bool }
impl Drop for JobLease {
    fn drop(&mut self) {
        if !self.active { return; }
        self.request.op = VFS_EXECUTABLE_SNAPSHOT_OP_CANCEL;
        // Cleanup transport grace does not renew the provider's job lease.
        let grace = AbsoluteDeadline::after(rustos_svc_runtime::syscall::monotonic_nanos(),
            rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS * NANOS_PER_MILLI);
        let _ = rpc(self.endpoint, &self.request, grace);
    }
}
pub(super) enum Poll { Pending, Ready(ImmutableFileSnapshot) }
enum TicketState {
    Local(Option<ImmutableFileSnapshot>),
    Remote(JobLease),
}
pub(super) struct Ticket {
    state: TicketState,
    deadline: AbsoluteDeadline,
    completed: u64,
    total: u64,
    next_report: u64,
    path: String,
    // PID/TID binding is part of provider authority, not merely bookkeeping.
    _thread_bound: core::marker::PhantomData<alloc::rc::Rc<()>>,
}
impl Ticket {
    fn ready_local(
        snapshot: ImmutableFileSnapshot,
        deadline: AbsoluteDeadline,
        path: &str,
    ) -> Self {
        let bytes = snapshot.file_bytes;
        // Do not notify here: `wait_for_snapshot` polls local tickets
        // immediately and `image_staging` advances them inline, so notifying
        // would leave a stale latch on hybrid local-main/remote-interp execs.
        Self {
            state: TicketState::Local(Some(snapshot)),
            deadline,
            completed: bytes,
            total: bytes,
            next_report: u64::MAX,
            path: String::from(path),
            _thread_bound: core::marker::PhantomData,
        }
    }
    pub(super) fn is_ready(&self) -> bool {
        matches!(self.state, TicketState::Local(_))
    }
    pub(super) fn begin(path: &str, target_pid: u64, dirfd: u64, notify_endpoint: u64, deadline: AbsoluteDeadline) -> Result<Self, i32> {
        Self::try_begin(path, target_pid, dirfd, notify_endpoint, deadline)?.ok_or(EAGAIN)
    }
    fn try_begin(path: &str, target_pid: u64, dirfd: u64, notify_endpoint: u64, deadline: AbsoluteDeadline) -> Result<Option<Self>, i32> {
        if path.is_empty() || path.len() > VFS_IPC_PATH_CAPACITY || path.as_bytes().contains(&0) { return Err(EINVAL); }
        let tried_local = is_tmpfs_candidate(path, target_pid);
        if tried_local {
            match try_open_tmpfs_snapshot(path, target_pid, dirfd, deadline) {
                Ok(snapshot) => return Ok(Some(Self::ready_local(snapshot, deadline, path))),
                Err(EOPNOTSUPP) => {}
                Err(errno) => return Err(errno),
            }
        }
        let endpoint = rustos_svc_runtime::ipc::lookup_service_endpoint(IPC_SERVICE_VFSD);
        if endpoint < 0 { return Err((-endpoint) as i32); }
        let pid = syscall0(SYS_GETPID); let tid = syscall0(SYS_GETTID);
        if pid <= 0 || tid <= 0 { return Err(EACCES); }
        let mut request = VfsExecutableSnapshotRequest { requester_pid: pid as u64, requester_tid: tid as u64,
            target_pid, dirfd, max_bytes: VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
            path_len: path.len() as u32, deadline_ns: deadline.end_ns(), notify_endpoint,
            ..VfsExecutableSnapshotRequest::default() };
        request.path[..path.len()].copy_from_slice(path.as_bytes());
        let reply = rpc(endpoint as u64, &request, deadline)?;
        let id = match validate_response(&reply.response, request.op, 0, reply.count)? {
            SnapshotReply::Busy => return Ok(None),
            SnapshotReply::Pending { id, .. } => id,
            SnapshotReply::Failed(EOPNOTSUPP) if !tried_local => {
                match try_open_tmpfs_snapshot(path, target_pid, dirfd, deadline) {
                    Ok(snapshot) => return Ok(Some(Self::ready_local(snapshot, deadline, path))),
                    Err(errno) => return Err(errno),
                }
            }
            SnapshotReply::Failed(errno) => return Err(errno),
            SnapshotReply::Ready => return Err(EINVAL),
        };
        Ok(Some(Self {
            state: TicketState::Remote(JobLease { endpoint: endpoint as u64, active: true,
                request: VfsExecutableSnapshotRequest { op: VFS_EXECUTABLE_SNAPSHOT_OP_POLL,
                    requester_pid: pid as u64, requester_tid: tid as u64, job_id: id,
                    deadline_ns: deadline.end_ns(), ..VfsExecutableSnapshotRequest::default() } }),
            deadline, completed: 0, total: 0, next_report: 64 * 1024 * 1024, path: String::from(path),
            _thread_bound: core::marker::PhantomData,
        }))
    }
    pub(super) fn poll(&mut self) -> Result<Poll, i32> {
        let lease = match &mut self.state {
            TicketState::Local(slot) => {
                return slot.take().map(Poll::Ready).ok_or(EINVAL);
            }
            TicketState::Remote(lease) => lease,
        };
        let mut reply = rpc(lease.endpoint, &lease.request, self.deadline)?;
        match validate_response(&reply.response, lease.request.op, lease.request.job_id, reply.count)? {
            SnapshotReply::Busy => Err(EINVAL), // OPEN only
            SnapshotReply::Failed(errno) => { lease.active = false; Err(errno) }
            SnapshotReply::Ready => {
                lease.active = false;
                if reply.response.file_bytes < self.completed || (self.total != 0 && self.total != reply.response.file_bytes) { return Err(EINVAL); }
                let path = core::str::from_utf8(&reply.response.resolved_path[..reply.response.resolved_path_len as usize]).map_err(|_| EINVAL)?;
                let resolved_path = String::from(path);
                let fd = reply.take_fd()?;
                self.completed = reply.response.file_bytes; self.total = reply.response.file_bytes;
                Ok(Poll::Ready(ImmutableFileSnapshot { fd, file_bytes: self.total, resolved_path }))
            }
            SnapshotReply::Pending { completed, total, .. } => {
                if completed < self.completed || (self.total != 0 && self.total != total) { return Err(EINVAL); }
                self.completed = completed; self.total = total;
                if completed >= self.next_report {
                    debug_line(&format!("loaderd: snapshot progress exec={} completed={completed} total={total}", self.path));
                    self.next_report += 64 * 1024 * 1024;
                }
                Ok(Poll::Pending)
            }
        }
    }
    pub(super) fn progress(&self) -> (u64, u64) { (self.completed, self.total) }
    pub(super) fn deadline_ns(&self) -> u64 { self.deadline.end_ns() }
}
pub(super) fn open(path: &str, target_pid: u64, dirfd: u64, deadline: AbsoluteDeadline) -> Result<ImmutableFileSnapshot, i32> {
    let pacer = CompletionPacer::new(IPC_SERVICE_VFSD);
    let ticket = Ticket::begin(path, target_pid, dirfd, pacer.endpoint(), deadline)?;
    wait_for_snapshot(ticket, pacer)
}

/// Each outstanding OPEN keeps its own latch until terminal POLL or cancellation.
/// Ticket is !Send, so the issuer also owns every POLL, CANCEL and local fd.
pub(super) struct PeSnapshots;

impl loaderd::pe_pipeline::SnapshotSource for PeSnapshots {
    type Ticket = (Ticket, CompletionPacer);
    type Snapshot = ImmutableFileSnapshot;

    fn now_ns(&self) -> u64 {
        rustos_svc_runtime::syscall::monotonic_nanos()
    }

    fn begin(&self, path: &str, end: AbsoluteDeadline) -> Result<Option<Self::Ticket>, i32> {
        let pacer = CompletionPacer::new(IPC_SERVICE_VFSD);
        Ok(Ticket::try_begin(path, 0, 0, pacer.endpoint(), end)?.map(|ticket| (ticket, pacer)))
    }

    fn finish(&self, (ticket, pacer): Self::Ticket) -> Result<Self::Snapshot, i32> {
        wait_for_snapshot(ticket, pacer)
    }
}

fn wait_for_snapshot(mut ticket: Ticket, pacer: CompletionPacer) -> Result<ImmutableFileSnapshot, i32> {
    // vfsd notifies the pacer's endpoint when the job ends: park for that, then
    // read once. Without a wake the loop keeps its fixed cadence.
    let deadline = ticket.deadline;
    if ticket.is_ready() {
        return match ticket.poll()? {
            Poll::Ready(snapshot) => Ok(snapshot),
            Poll::Pending => Err(EINVAL),
        };
    }
    loop {
        if pacer.event_driven() {
            let remaining = deadline.remaining_ns(rustos_svc_runtime::syscall::monotonic_nanos())
                .ok_or(ETIMEDOUT)?;
            let remaining_ms = remaining / NANOS_PER_MILLI;
            if remaining_ms == 0 { return Err(ETIMEDOUT); }
            pacer.wait_event(remaining_ms);
        }
        let polled = ticket.poll()?;
        match polled {
            Poll::Ready(snapshot) => return Ok(snapshot),
            Poll::Pending => {
                if !pacer.event_driven() {
                    // timing(backoff): re-read cadence used only when no completion wake is available
                    const POLL_BACKOFF_MS: u64 = 5;
                    let remaining = deadline.remaining_ns(rustos_svc_runtime::syscall::monotonic_nanos())
                        .ok_or(ETIMEDOUT)?;
                    let delay_ms = (remaining / NANOS_PER_MILLI).min(POLL_BACKOFF_MS);
                    if delay_ms == 0 { return Err(ETIMEDOUT); }
                    pacer.sleep_poll(delay_ms);
                }
            }
        }
    }
}
