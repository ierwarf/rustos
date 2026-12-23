//! Serial loader receive-owner state, with bulk collection delegated to vfsd.
//! The main image and optional ELF interpreter are prepared by the exact
//! receiver. Process construction and reply custody still require an exact POLL.
use super::{application_launch, authorize_loader_operation, debug_line, read_exact_at, snapshot_client,
    spawn_response, syscall1, HandledLoaderRequest, ImmutableFileSnapshot, LoaderReply, StagedImage,
    EACCES, EINVAL, EOVERFLOW, ETIMEDOUT, SYS_CLOSE};
use super::elf::validate_executable_fd;
use super::wire::request_text;
use alloc::{format, string::String, vec::Vec};
use loaderd::LoaderOperation;
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use sha2::{Digest, Sha256};
use core::fmt::Write;
use loaderd::launch_leases::{LaunchLeases, LeaseError};
use loaderd::staging::{
    advance_prepare_turn, after_main, begin_disposition, preparation_due,
    receiver_completion_endpoint, response_progress_bytes, snapshot_stage_end,
    AfterMain, BeginDisposition, StageProgress, StageStats,
};
use rustos_user_abi::syscall::{LoaderSpawnRequest, LoaderSpawnResponse, EXECUTABLE_IMAGE_TRANSFER_WINDOW_BYTES,
    IPC_SERVICE_SESSION_RUNTIME, LOADER_REQUEST_ABI_VERSION, LOADER_OP_SPAWN_EXEC, LOADER_OP_POLL_WORK, LOADER_OP_CANCEL_WORK,
    LOADER_OP_VALIDATE_IMAGE, LOADER_WORK_BUSY, LOADER_WORK_PENDING,
    LOADER_APPLICATION_WORK_MAX_LEASE_MS, LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER};
use rustos_user_abi::timeouts::COMPLETION_WAIT_BACKSTOP_MS;

const SLOTS: usize = 2;
struct PlacementFd(i32);
impl Drop for PlacementFd { fn drop(&mut self) { let _ = syscall1(SYS_CLOSE, self.0 as u64); } }
/// One short VFS control POLL advances an active PREPARE stage. A prepared
/// image holds only local sealed descriptors; it cannot publish a process.
enum Stage {
    Main(snapshot_client::Ticket),
    /// The main image is admitted and resident; the dynamic linker is being
    /// staged. Progress is reported against the main image (the wire's byte
    /// counters are the primary image's, monotonic across stages).
    Interpreter { staged: StagedImage, ticket: snapshot_client::Ticket },
    Prepared(Result<PreparedImage, i32>),
}
enum PreparedImage { Spawn(StagedImage), Validated(u16) }
struct PendingImage {
    request: LoaderSpawnRequest,
    stage: Option<Stage>,
    placement: Option<PlacementFd>,
    /// Nonzero only if both sides support the receiver-owned notification path.
    receiver_endpoint: u64,
    next_probe: u64,
    completed: u64,
    total: u64,
}
pub(super) struct ImageStaging {
    leases: LaunchLeases<PendingImage, SLOTS>,
    stats: StageStats,
    notify_endpoint: u64,
}
enum BeginOutcome {
    Inline(PendingImage),
    Pending { id: u64, completed: u64, total: u64 },
}
fn errno(error: LeaseError) -> i32 {
    match error { LeaseError::Full => LOADER_WORK_BUSY, LeaseError::Exhausted => EOVERFLOW,
        LeaseError::Unknown => 2, LeaseError::Owner => EACCES, LeaseError::Lease => ETIMEDOUT }
}
fn digest_snapshot(snapshot: &ImmutableFileSnapshot, end_ns: u64) -> Result<String, i32> {
    let mut window = Vec::new();
    window.try_reserve_exact(EXECUTABLE_IMAGE_TRANSFER_WINDOW_BYTES).map_err(|_| 12)?;
    window.resize(EXECUTABLE_IMAGE_TRANSFER_WINDOW_BYTES, 0);
    let mut digest = Sha256::new();
    let mut offset = 0;
    while offset < snapshot.file_bytes {
        if rustos_svc_runtime::syscall::monotonic_nanos() >= end_ns { return Err(ETIMEDOUT); }
        let count = window.len().min((snapshot.file_bytes - offset) as usize);
        read_exact_at(snapshot.fd, offset, &mut window[..count])?;
        digest.update(&window[..count]);
        offset += count as u64;
    }
    if rustos_svc_runtime::syscall::monotonic_nanos() >= end_ns { return Err(ETIMEDOUT); }
    let mut hex = String::with_capacity(64);
    for byte in digest.finalize() { write!(&mut hex, "{byte:02x}").map_err(|_| EINVAL)?; }
    Ok(hex)
}
fn response(op: u16, status: i32) -> LoaderSpawnResponse {
    LoaderSpawnResponse { version: LOADER_REQUEST_ABI_VERSION, op, status, pid: -1, ..LoaderSpawnResponse::default() }
}
fn now_ns() -> u64 { rustos_svc_runtime::syscall::monotonic_nanos() }

impl PendingImage {
    fn stage_endpoint(&self) -> u64 {
        if self.receiver_endpoint != 0 { self.receiver_endpoint } else { self.request.completion_endpoint }
    }

    fn probe_deadline(&self) -> Option<u64> {
        if self.receiver_endpoint == 0 { return None; }
        match self.stage.as_ref()? {
            Stage::Main(ticket) | Stage::Interpreter { ticket, .. } => {
                if ticket.is_ready() {
                    Some(now_ns())
                } else {
                    Some(self.next_probe.min(ticket.deadline_ns()))
                }
            }
            Stage::Prepared(_) => None,
        }
    }

    fn stage_progress(&self) -> StageProgress {
        match self.stage.as_ref() {
            Some(Stage::Main(ticket)) | Some(Stage::Interpreter { ticket, .. }) => {
                if ticket.is_ready() { StageProgress::ReadyLocal } else { StageProgress::WaitingRemote }
            }
            Some(Stage::Prepared(_)) | None => StageProgress::Prepared,
        }
    }

    /// Takes one active stage and either keeps it pending, installs its
    /// successor, or publishes a terminal result in the same caller lease.
    /// The job, sealed fds and optional placement are still receiver local.
    fn prepare_step(&mut self, id: u64, pid: u64, stats: &mut StageStats) -> StageProgress {
        let Some(stage) = self.stage.take() else { return StageProgress::Prepared };
        self.stage = Some(match stage {
            Stage::Main(mut ticket) => {
                let outcome = ticket.poll();
                (self.completed, self.total) = ticket.progress();
                stats.note_poll(matches!(outcome, Ok(snapshot_client::Poll::Pending)));
                match outcome {
                    Ok(snapshot_client::Poll::Pending) => Stage::Main(ticket),
                    Ok(snapshot_client::Poll::Ready(snapshot)) => {
                        drop(ticket);
                        self.prepare_main(snapshot, pid, stats)
                            .unwrap_or_else(|status| Stage::Prepared(Err(status)))
                    }
                    Err(status) => {
                        debug_line(&format!("loaderd: staged snapshot failed work={id} errno={status} interpreter=false completed={} total={}", self.completed, self.total));
                        Stage::Prepared(Err(status))
                    }
                }
            }
            Stage::Interpreter { mut staged, mut ticket } => {
                let outcome = ticket.poll();
                stats.note_poll(matches!(outcome, Ok(snapshot_client::Poll::Pending)));
                match outcome {
                    Ok(snapshot_client::Poll::Pending) => Stage::Interpreter { staged, ticket },
                    Ok(snapshot_client::Poll::Ready(snapshot)) => {
                        staged.interpreter = Some(snapshot);
                        Stage::Prepared(Ok(PreparedImage::Spawn(staged)))
                    }
                    Err(status) => {
                        debug_line(&format!("loaderd: staged snapshot failed work={id} errno={status} interpreter=true completed={} total={}", self.completed, self.total));
                        Stage::Prepared(Err(status))
                    }
                }
            }
            ready @ Stage::Prepared(_) => { self.stage = Some(ready); return StageProgress::Prepared; }
        });
        self.next_probe = now_ns().saturating_add(COMPLETION_WAIT_BACKSTOP_MS * NANOS_PER_MILLI);
        self.stage_progress()
    }

    fn prepare_one(&mut self, id: u64, pid: u64, stats: &mut StageStats) {
        let should_notify = advance_prepare_turn(
            self.stage_progress(),
            true,
            self.receiver_endpoint != 0,
            || self.prepare_step(id, pid, stats),
        );
        if should_notify {
            // Publish first. The client's bounded wait covers a refused or
            // lost notify, and the client's exact POLL consumes the result.
            let _ = rustos_svc_runtime::ipc::notify_endpoint(self.request.completion_endpoint);
        }
    }

    fn prepare_main(&self, snapshot: ImmutableFileSnapshot, pid: u64, stats: &mut StageStats) -> Result<Stage, i32> {
        authorize_loader_operation(self.request.op, pid)?;
        if now_ns() >= self.request.deadline_ns { return Err(ETIMEDOUT); }
        let admission = validate_executable_fd(snapshot.fd)?;
        if self.request.op == LOADER_OP_VALIDATE_IMAGE {
            // Independent readback of the sealed object, not the input bytes
            // acknowledged by the writer. Validate-only cannot spawn.
            let digest = digest_snapshot(&snapshot, self.request.deadline_ns)?;
            debug_line(&format!("loaderd: staged-image digest exec={} bytes={} sha256={digest}", snapshot.resolved_path, snapshot.file_bytes));
            return Ok(Stage::Prepared(Ok(PreparedImage::Validated(admission.format()))));
        }
        let format_allowed = LoaderOperation::from_op(self.request.op)
            .is_ok_and(|operation| operation.allows_format(admission.format()));
        let interpreter = match after_main(self.request.op, format_allowed, admission.interpreter_path()) {
            AfterMain::Complete => None,
            AfterMain::StageInterpreter(path) => {
                let end = snapshot_stage_end(now_ns(), self.request.deadline_ns);
                let ticket = snapshot_client::Ticket::begin(path, 0, 0, self.stage_endpoint(), AbsoluteDeadline::at(end))?;
                stats.note_interpreter_stage();
                Some(ticket)
            }
        };
        let staged = StagedImage { main: snapshot, admission, interpreter: None };
        Ok(match interpreter {
            Some(ticket) => Stage::Interpreter { staged, ticket },
            None => Stage::Prepared(Ok(PreparedImage::Spawn(staged))),
        })
    }
}

impl ImageStaging {
    pub(super) const fn new(notify_endpoint: u64) -> Self {
        Self { leases: LaunchLeases::new(), stats: StageStats::new(), notify_endpoint }
    }
    pub(super) fn next_probe(&self) -> Option<u64> {
        self.leases.entries().filter_map(|entry| entry.value.probe_deadline()).min()
    }
    /// The single VFS latch may coalesce completions from both slots. Poll
    /// each enabled slot once on a hint, and only due slots on timer turns.
    pub(super) fn pump(&mut self, hinted: bool) {
        let stats = &mut self.stats;
        self.leases.for_each_value_mut(|id, owner, end, pending| {
            if preparation_due(now_ns(), end, pending.probe_deadline(), hinted) {
                pending.prepare_one(id, owner.0, stats);
            }
        });
    }
    pub(super) fn oldest_expiry(&self) -> Option<u64> { self.leases.oldest_expiry() }
    pub(super) fn full(&self) -> bool { self.leases.check_available() == Err(LeaseError::Full) }
    pub(super) fn reap(&mut self) {
        // The receive deadline is the oldest lease, so idle records retire on time.
        while let Some(expired) = self.leases.expire_one(rustos_svc_runtime::syscall::monotonic_nanos()) {
            self.stats.note_undone();
            drop(expired);
        }
    }
    pub(super) fn cancel_owner(&mut self, id: u64, owner: (u64, u64)) {
        let retired = self.leases.cancel_owner(id, owner);
        if retired.is_some() { self.stats.note_undone(); }
        drop(retired);
    }
    pub(super) fn begin(&mut self, request: &LoaderSpawnRequest, owner: (u64, u64), placement: Option<i32>,
        applications: &mut loaderd::application_jobs::ApplicationJobs) -> HandledLoaderRequest {
        // Receive custody moves here; no fcntl/job duplication or additional
        // rights are required from the attenuated CREATE_PROCESS|TRANSFER loan.
        match self.begin_inner(request, owner, placement.map(PlacementFd), applications) {
            Ok(BeginOutcome::Inline(pending)) => self.commit_prepared(request.op, owner, pending, applications),
            Ok(BeginOutcome::Pending { id, completed, total }) => spawn_response(LoaderSpawnResponse {
                work_id: id, completed_bytes: completed, file_bytes: total,
                ..response(request.op, LOADER_WORK_PENDING)
            }),
            Err(status) => {
                if status == LOADER_WORK_BUSY {
                    // NotAccepted: no side effect. Occupancy evidence, sampled.
                    if self.stats.note_refused_full() {
                        debug_line(&format!("loaderd: image stage table full op={} in_use={} high_water={} refused={}",
                            request.op, self.leases.in_use(), self.stats.high_water, self.stats.refused_full));
                    }
                } else {
                    debug_line(&format!("loaderd: image stage begin refused op={} errno={status}", request.op));
                }
                spawn_response(response(request.op, status))
            },
        }
    }
    fn begin_inner(&mut self, request: &LoaderSpawnRequest, owner: (u64, u64), placement: Option<PlacementFd>,
        applications: &loaderd::application_jobs::ApplicationJobs) -> Result<BeginOutcome, i32> {
        let now = rustos_svc_runtime::syscall::monotonic_nanos();
        if request.work_id != 0 || request.deadline_ns <= now { return Err(ETIMEDOUT); }
        if request.deadline_ns - now > LOADER_APPLICATION_WORK_MAX_LEASE_MS * NANOS_PER_MILLI { return Err(EINVAL); }
        self.leases.check_available().map_err(errno)?;
        let application = request.op == LOADER_OP_SPAWN_EXEC
            && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_SESSION_RUNTIME, owner.0) >= 0;
        if application && (placement.is_some() || !applications.realm_configured()) { return Err(EACCES); }
        let path = request_text(&request.exec_path, request.exec_path_len as usize)?;
        let end = snapshot_stage_end(now, request.deadline_ns);
        let receiver_endpoint = receiver_completion_endpoint(
            request.flags & LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER != 0,
            self.notify_endpoint,
        );
        let mut pending = PendingImage {
            request: *request, stage: None, placement, receiver_endpoint,
            next_probe: now.saturating_add(COMPLETION_WAIT_BACKSTOP_MS * NANOS_PER_MILLI),
            completed: 0, total: 0,
        };
        pending.request.flags &= !LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER;
        let ticket = snapshot_client::Ticket::begin(path, request.target_pid, request.exec_dirfd,
            pending.stage_endpoint(), AbsoluteDeadline::at(end))?;
        pending.stage = Some(Stage::Main(ticket));
        // Fast-forward already-ready local stages (Main and optional Interpreter)
        // inline without occupying a lease slot or sending a completion notify.
        let _ = advance_prepare_turn(pending.stage_progress(), false, false, || {
            pending.prepare_step(0, owner.0, &mut self.stats)
        });
        if begin_disposition(pending.stage_progress()) == BeginDisposition::InlineReady {
            self.stats.note_begun(self.leases.in_use());
            return Ok(BeginOutcome::Inline(pending));
        }
        let (completed, total) = (pending.completed, pending.total);
        match self.leases.insert(owner, request.deadline_ns, pending) {
            Ok(id) => {
                self.stats.note_begun(self.leases.in_use());
                Ok(BeginOutcome::Pending { id, completed, total })
            }
            Err((error, pending)) => { drop(pending); Err(errno(error)) }
        }
    }
    pub(super) fn advance(&mut self, request: &LoaderSpawnRequest, owner: (u64, u64),
        applications: &mut loaderd::application_jobs::ApplicationJobs) -> HandledLoaderRequest {
        let expected = LoaderSpawnRequest { op: request.op, requester_pid: request.requester_pid,
            work_id: request.work_id, deadline_ns: request.deadline_ns, ..LoaderSpawnRequest::default() };
        if request.work_id == 0 || *request != expected { return spawn_response(response(request.op, EINVAL)); }
        if request.op == LOADER_OP_CANCEL_WORK {
            let retired = self.leases.take(request.work_id, owner, request.deadline_ns);
            let status = match retired { Ok(entry) => { self.stats.note_undone(); drop(entry); 0 }, Err(error) => errno(error) };
            return spawn_response(response(request.op, status));
        }
        if request.op != LOADER_OP_POLL_WORK { return spawn_response(response(request.op, EINVAL)); }
        let pending = match self.leases.get_mut(request.work_id, owner, request.deadline_ns) {
            Ok(pending) => pending, Err(error) => return spawn_response(response(request.op, errno(error))),
        };
        if now_ns() >= request.deadline_ns { return spawn_response(response(request.op, ETIMEDOUT)); }
        // Compatibility: old callers and a loader without its VFSD grant
        // still drive each snapshot by POLL. The receiver-owned mode only
        // reaps the published state here; PREPARE progresses independently.
        if pending.receiver_endpoint == 0 {
            pending.prepare_one(request.work_id, owner.0, &mut self.stats);
        }
        let (completed, total) = (pending.completed, pending.total);
        let entry = match self.leases.take_ready(request.work_id, owner, request.deadline_ns,
            |pending| matches!(pending.stage, Some(Stage::Prepared(_)))) {
            Ok(Some(entry)) => entry,
            Ok(None) => return spawn_response(LoaderSpawnResponse { work_id: request.work_id, completed_bytes: completed,
                file_bytes: total, ..response(request.op, LOADER_WORK_PENDING) }),
            Err(error) => return spawn_response(response(request.op, errno(error))),
        };
        self.commit_prepared(request.op, owner, entry.value, applications)
    }

    fn commit_prepared(&mut self, reply_op: u16, owner: (u64, u64), pending: PendingImage,
        applications: &mut loaderd::application_jobs::ApplicationJobs) -> HandledLoaderRequest {
        let PendingImage { request: pending_request, stage, placement, completed, total, .. } = pending;
        let reply_with = |status: i32, image_format: u16| {
            let (completed_bytes, file_bytes) = response_progress_bytes(reply_op, status, completed, total);
            spawn_response(LoaderSpawnResponse {
                completed_bytes, file_bytes, image_format, ..response(reply_op, status)
            })
        };
        let staged = match (|| {
            authorize_loader_operation(pending_request.op, owner.0)?;
            if now_ns() >= pending_request.deadline_ns { return Err(ETIMEDOUT); }
            match stage {
                Some(Stage::Prepared(result)) => result,
                _ => Err(EINVAL),
            }
        })() {
            Ok(PreparedImage::Validated(format)) => return reply_with(0, format),
            Ok(PreparedImage::Spawn(staged)) => staged,
            Err(status) => { self.stats.note_undone(); return reply_with(status, 0); }
        };
        // Commit runs only from an authenticated inline-ready BEGIN or from the
        // exact live POLL that took this prepared entry out of `self.leases`.
        self.stats.note_committed();
        let mut handled = application_launch::spawn(&pending_request, owner.0,
            placement.as_ref().map(|fd| fd.0 as u64), applications, Some(staged));
        if let LoaderReply::Spawn(ref mut result) = handled.reply {
            result.op = reply_op; // Echo the BEGIN or continuation wire envelope.
            let (completed_bytes, file_bytes) = response_progress_bytes(reply_op, result.status, completed, total);
            result.completed_bytes = completed_bytes;
            result.file_bytes = file_bytes;
            if reply_op != LOADER_OP_POLL_WORK && result.status == LOADER_WORK_BUSY {
                result.image_format = 0;
            }
        }
        handled
    }
}
