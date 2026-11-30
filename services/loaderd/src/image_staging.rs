//! Serial loader receive-owner state, with bulk collection delegated to vfsd.
//! Only primary-image staging crosses turns; PE caches and process construction
//! remain on this one actor. No spawn reply capability is retained by a job.
use super::*;
use sha2::{Digest, Sha256};
use core::fmt::Write;
use loaderd::launch_leases::{LaunchLeases, LeaseError};
use loaderd::staging::{after_main, snapshot_stage_end, AfterMain, StageStats};
use rustos_user_abi::syscall::{LOADER_OP_POLL_WORK, LOADER_OP_CANCEL_WORK,
    LOADER_OP_VALIDATE_IMAGE, LOADER_WORK_BUSY, LOADER_WORK_PENDING,
    LOADER_APPLICATION_WORK_MAX_LEASE_MS};

const SLOTS: usize = 2;
struct PlacementFd(i32);
impl Drop for PlacementFd { fn drop(&mut self) { let _ = syscall1(SYS_CLOSE, self.0 as u64); } }
/// PREPARE stages of one image. Every wait on vfsd/storaged lives in a stage and
/// advances by one short POLL per receive turn; the commit turn waits on none.
enum Stage {
    Main(snapshot_client::Ticket),
    /// The main image is admitted and resident; the dynamic linker is being
    /// staged. Progress is reported against the main image (the wire's byte
    /// counters are the primary image's, monotonic across stages).
    Interpreter { staged: StagedImage, ticket: snapshot_client::Ticket },
}
struct PendingImage { request: LoaderSpawnRequest, stage: Stage, placement: Option<PlacementFd> }
pub(super) struct ImageStaging { leases: LaunchLeases<PendingImage, SLOTS>, stats: StageStats }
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
impl ImageStaging {
    pub(super) const fn new() -> Self { Self { leases: LaunchLeases::new(), stats: StageStats::new() } }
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
        applications: &loaderd::application_jobs::ApplicationJobs) -> HandledLoaderRequest {
        // Receive custody moves here; no fcntl/job duplication or additional
        // rights are required from the attenuated CREATE_PROCESS|TRANSFER loan.
        let result = self.begin_inner(request, owner, placement.map(PlacementFd), applications);
        match result {
            Ok(id) => spawn_response(LoaderSpawnResponse { work_id: id, ..response(request.op, LOADER_WORK_PENDING) }),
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
        applications: &loaderd::application_jobs::ApplicationJobs) -> Result<u64, i32> {
        let now = rustos_svc_runtime::syscall::monotonic_nanos();
        if request.work_id != 0 || request.deadline_ns <= now { return Err(ETIMEDOUT); }
        if request.deadline_ns - now > LOADER_APPLICATION_WORK_MAX_LEASE_MS * NANOS_PER_MILLI { return Err(EINVAL); }
        self.leases.check_available().map_err(errno)?;
        let application = request.op == LOADER_OP_SPAWN_EXEC
            && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_SESSIOND, owner.0) >= 0;
        if application && (placement.is_some() || !applications.realm_configured()) { return Err(EACCES); }
        let path = request_text(&request.exec_path, request.exec_path_len as usize)?;
        let end = snapshot_stage_end(now, request.deadline_ns);
        let ticket = snapshot_client::Ticket::begin(path, request.target_pid, request.exec_dirfd, request.completion_endpoint, AbsoluteDeadline::at(end))?;
        let pending = PendingImage { request: *request, stage: Stage::Main(ticket), placement };
        match self.leases.insert(owner, request.deadline_ns, pending) {
            Ok(id) => { self.stats.note_begun(self.leases.in_use()); Ok(id) }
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
        // One POLL advances the current stage by one short control RPC.
        let (outcome, completed, total, in_interpreter) = match &mut pending.stage {
            Stage::Main(ticket) => {
                let outcome = ticket.poll();
                let (completed, total) = ticket.progress();
                (outcome, completed, total, false)
            }
            Stage::Interpreter { staged, ticket } => {
                let outcome = ticket.poll();
                let bytes = staged.main.file_bytes;
                (outcome, bytes, bytes, true)
            }
        };
        let pending = matches!(outcome, Ok(snapshot_client::Poll::Pending));
        self.stats.note_poll(pending);
        if pending {
            return spawn_response(LoaderSpawnResponse { work_id: request.work_id, completed_bytes: completed,
                file_bytes: total, ..response(request.op, LOADER_WORK_PENDING) });
        }
        let entry = match self.leases.take(request.work_id, owner, request.deadline_ns) {
            Ok(entry) => entry, Err(error) => return spawn_response(response(request.op, errno(error))),
        };
        let reply_with = |status: i32| spawn_response(LoaderSpawnResponse {
            completed_bytes: completed, file_bytes: total, ..response(request.op, status) });
        let snapshot = match outcome {
            Ok(snapshot_client::Poll::Ready(snapshot)) => snapshot,
            Err(status) => {
                self.stats.note_undone();
                debug_line(&format!("loaderd: staged snapshot failed work={} errno={status} interpreter={in_interpreter} completed={completed} total={total}", request.work_id));
                return reply_with(status);
            }
            Ok(snapshot_client::Poll::Pending) => unreachable!(),
        };
        let (id, end_ns) = (entry.id, entry.end_ns);
        let PendingImage { request: pending_request, stage, placement } = entry.value;
        let staged = match stage {
            // Terminal tickets: the vfsd job has already ended and is not cancelled.
            Stage::Interpreter { mut staged, ticket } => {
                drop(ticket);
                staged.interpreter = Some(snapshot);
                staged
            }
            Stage::Main(ticket) => {
                drop(ticket);
                if let Err(status) = authorize_loader_operation(pending_request.op, owner.0) { return reply_with(status); }
                if rustos_svc_runtime::syscall::monotonic_nanos() >= pending_request.deadline_ns { return reply_with(ETIMEDOUT); }
                if pending_request.op == LOADER_OP_VALIDATE_IMAGE {
                    let mut reply = response(request.op, 0);
                    reply.completed_bytes = completed; reply.file_bytes = total;
                    let admission = validate_executable_fd(snapshot.fd).and_then(|image| {
                        // Independent readback of the transferred sealed object, not
                        // merely the input bytes acknowledged by the writer.
                        let digest = digest_snapshot(&snapshot, pending_request.deadline_ns)?;
                        debug_line(&format!("loaderd: staged-image digest exec={} bytes={} sha256={digest}", snapshot.resolved_path, snapshot.file_bytes));
                        Ok(image.format())
                    });
                    match admission { Ok(format) => reply.image_format = format, Err(status) => reply.status = status }
                    return spawn_response(reply); // snapshot Drop closes the only local fd.
                }
                // Admission reads only the sealed local snapshot. Doing it here lets
                // PREPARE know whether a second snapshot (the dynamic linker) must
                // become resident before the commit turn, which waits on no storage.
                let admission = match validate_executable_fd(snapshot.fd) {
                    Ok(admission) => admission,
                    Err(status) => {
                        debug_line("loaderd: validate executable failed");
                        return reply_with(status);
                    }
                };
                let format_allowed = LoaderOperation::from_op(pending_request.op)
                    .is_ok_and(|operation| operation.allows_format(admission.format()));
                let interpreter_ticket = match after_main(pending_request.op, format_allowed, admission.interpreter_path()) {
                    AfterMain::Complete => None,
                    AfterMain::StageInterpreter(path) => {
                        // Spends only what the request deadline has left.
                        let end = snapshot_stage_end(rustos_svc_runtime::syscall::monotonic_nanos(), pending_request.deadline_ns);
                        match snapshot_client::Ticket::begin(path, 0, 0, pending_request.completion_endpoint, AbsoluteDeadline::at(end)) {
                            Ok(ticket) => Some(ticket),
                            Err(status) => {
                                self.stats.note_undone();
                                debug_line(&format!("loaderd: interpreter stage refused work={id} errno={status}"));
                                return reply_with(status);
                            }
                        }
                    }
                };
                let staged = StagedImage { main: snapshot, admission, interpreter: None };
                if let Some(ticket) = interpreter_ticket {
                    // Prepared stays in the same record: identity, owner and the
                    // absolute lease are unchanged, so the caller keeps polling
                    // the same ticket and no budget is renewed.
                    let bytes = staged.main.file_bytes;
                    let restored = loaderd::launch_leases::Entry { id, owner, end_ns, value: PendingImage {
                        request: pending_request, stage: Stage::Interpreter { staged, ticket }, placement } };
                    return match self.leases.restore(restored) {
                        Ok(()) => {
                            self.stats.note_interpreter_stage();
                            spawn_response(LoaderSpawnResponse { work_id: id, completed_bytes: bytes,
                                file_bytes: bytes, ..response(request.op, LOADER_WORK_PENDING) })
                        }
                        Err(entry) => { self.stats.note_undone(); drop(entry); reply_with(EOVERFLOW) }
                    };
                }
                staged
            }
        };
        if let Err(status) = authorize_loader_operation(pending_request.op, owner.0) { return reply_with(status); }
        if rustos_svc_runtime::syscall::monotonic_nanos() >= pending_request.deadline_ns { return reply_with(ETIMEDOUT); }
        // Commit: every snapshot is already resident; this turn waits on no storage.
        self.stats.note_committed();
        if self.stats.committed.is_power_of_two() {
            debug_line(&format!("loaderd: staging polls={} pending_polls={} committed={} begun={}",
                self.stats.polls, self.stats.pending_polls, self.stats.committed, self.stats.begun));
        }
        let mut handled = application_launch::spawn(&pending_request, owner.0,
            placement.as_ref().map(|fd| fd.0 as u64), applications, Some(staged));
        if let LoaderReply::Spawn(ref mut result) = handled.reply {
            result.op = request.op; // Echo the continuation wire envelope.
            result.completed_bytes = completed; result.file_bytes = total;
        }
        handled
    }
}
