//! File-backed `mmap` on the SLOW lane.
//!
//! - **Owner:** syscalld. The policy receive thread serves SHORT requests only.
//!   A descriptor mapping may wait on vfsd/storaged (library demand fill,
//!   eager private copy, shared backing), so the kernel sends it as the
//!   deadline-bearing [`LinuxSyscallOffloadFileMapRequest`] frame and this
//!   module takes it off the receive loop.
//! - **Boundary:** `dispatch` runs on the receive thread and never waits. It
//!   validates the frame (exact sender, mmap only, a future deadline), claims
//!   one executor from the bounded lane and hands over `(reply_cap, request)`.
//!   The executor runs the PREPARE/COMMIT mapping bounded by the caller's
//!   remaining deadline and replies once, from its own thread (the kernel sent
//!   the call with `ReplyAuthority::Detachable`).
//! - **Refusal:** a full lane is `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED`: nothing
//!   was prepared, the caller retries inside its own deadline. It is never an
//!   errno the application could see.
//! - **Lifecycle:** one job is one transient executor thread; a reply that
//!   finds its capability retired (caller deadline, exit, exec) drops the
//!   response. The mapping itself is already exact: the commit holds the
//!   process lease, which a timed-out or exited caller's `close` waits for, so
//!   no mapping lands after its caller is gone.
//! - **Forbidden:** executing a job on the receive thread, replying twice, and
//!   a queue behind the lane.
use rustos_user_abi::syscall::{
    LinuxSyscallOffloadFastResponse, LinuxSyscallOffloadFileMapRequest,
    LinuxSyscallOffloadRequest, LinuxSyscallOffloadResponse, SYSCALL_OFFLOAD_ABI_VERSION,
    SYSCALL_OFFLOAD_OP_LINUX_MMAP, SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED,
};

use crate::errno;
use crate::fast_offload::{compact_response, expand_file_map_request};
use crate::slow_lane::{Lane, Refusal};

/// Simultaneous file-backed mappings in flight. Each holds one transient
/// thread; a process lease serializes mappings of one process regardless.
pub const FILE_MAP_EXECUTORS: usize = 4;
/// Stack of one executor thread (the expanded request and response records
/// plus the policy call chain).
pub const FILE_MAP_STACK_BYTES: usize = 128 * 1024;

pub type FileMapLane = Lane<FileMapJob, FILE_MAP_EXECUTORS, FILE_MAP_STACK_BYTES>;

pub static LANE: FileMapLane = FileMapLane::named("syscalld.file_map");

/// What an executor owns until it replies.
#[derive(Clone, Copy)]
pub struct FileMapJob {
    pub reply_cap: u64,
    pub request: LinuxSyscallOffloadFileMapRequest,
    pub sender_pid: u64,
    pub sender_tid: u64,
}

/// Result of `dispatch` on the receive thread.
pub enum Dispatch {
    /// Reply on the receive thread (a typed refusal or a validation error).
    Reply(LinuxSyscallOffloadFastResponse),
    /// An executor owns the reply capability; the receive thread must go back
    /// to a plain receive and must not reply.
    Detached,
    /// The kernel cannot create threads for this process yet (`ENOSYS` before
    /// procd plans thread creation): serve the job on the receive thread, as
    /// before the SLOW lane existed. Counted in `LaneStats::refused_spawn`; it
    /// ends as soon as the first executor can be created.
    Inline(FileMapJob),
}

/// `-ENOSYS` as the raw clone result.
const CLONE_NOT_PLANNED: i64 = -38;

fn status_reply(op: u16, status: i32) -> LinuxSyscallOffloadFastResponse {
    LinuxSyscallOffloadFastResponse {
        version: SYSCALL_OFFLOAD_ABI_VERSION,
        op,
        status,
        ..LinuxSyscallOffloadFastResponse::default()
    }
}

/// Routes one file-map frame. `spawn(slot)` starts the executor; on failure the
/// request is refused untouched. `now_ns` is the receive thread's clock read.
pub fn dispatch<const SLOTS: usize, const STACK: usize>(
    lane: &'static Lane<FileMapJob, SLOTS, STACK>,
    request: &LinuxSyscallOffloadFileMapRequest,
    sender_pid: u64,
    sender_tid: u64,
    reply_cap: u64,
    now_ns: u64,
    spawn: impl FnOnce(usize) -> Result<(), i64>,
) -> Dispatch {
    let op = SYSCALL_OFFLOAD_OP_LINUX_MMAP;
    if let Err(status) = expand_file_map_request(request, sender_pid, sender_tid) {
        return Dispatch::Reply(status_reply(op, status));
    }
    if request.deadline_ns <= now_ns {
        return Dispatch::Reply(status_reply(op, errno::ETIMEDOUT));
    }
    let admission = match lane.admit() {
        Ok(admission) => admission,
        Err(_) => return Dispatch::Reply(status_reply(op, SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED)),
    };
    let job = FileMapJob { reply_cap, request: *request, sender_pid, sender_tid };
    match lane.launch(admission, job, spawn) {
        Ok(()) => Dispatch::Detached,
        Err((Refusal::SpawnFailed(CLONE_NOT_PLANNED), job)) => Dispatch::Inline(job),
        Err((Refusal::SpawnFailed(_) | Refusal::Saturated | Refusal::NoSlot, _)) => {
            Dispatch::Reply(status_reply(op, SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED))
        }
    }
}

/// Executor body: expands the frame and runs `handler` under the caller's
/// absolute deadline. The handler is `linux_policy::handle_file_map` in the
/// service and a model in host tests.
pub fn execute_with(
    job: &FileMapJob,
    handler: impl FnOnce(&LinuxSyscallOffloadRequest, &mut LinuxSyscallOffloadResponse, u64),
) -> LinuxSyscallOffloadFastResponse {
    let op = SYSCALL_OFFLOAD_OP_LINUX_MMAP;
    let full = match expand_file_map_request(&job.request, job.sender_pid, job.sender_tid) {
        Ok(full) => full,
        Err(status) => return status_reply(op, status),
    };
    let mut response = LinuxSyscallOffloadResponse { op, ..LinuxSyscallOffloadResponse::default() };
    handler(&full, &mut response, job.request.deadline_ns);
    compact_response(op, &response)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use rustos_user_abi::syscall::LinuxSyscallOffloadFastMemRequest;
    use std::boxed::Box;
    use std::sync::mpsc;

    type TestLane = Lane<FileMapJob, 2, 64>;

    fn request(pid: u64, deadline_ns: u64) -> LinuxSyscallOffloadFileMapRequest {
        LinuxSyscallOffloadFileMapRequest {
            map: LinuxSyscallOffloadFastMemRequest {
                version: SYSCALL_OFFLOAD_ABI_VERSION,
                op: SYSCALL_OFFLOAD_OP_LINUX_MMAP,
                prot: 1,
                pid,
                tid: pid + 1,
                len: 4096,
                flags: 2,
                fd: 3,
                ticket: 9,
                ..LinuxSyscallOffloadFastMemRequest::default()
            },
            deadline_ns,
            reserved: 0,
        }
    }

    fn lane() -> &'static TestLane {
        Box::leak(Box::new(TestLane::new()))
    }

    #[test]
    fn production_dispatch_validates_before_it_admits_anything() {
        // A wrong sender, an expired deadline and a no-deadline frame are all
        // answered on the receive thread without touching the lane.
        let lane = lane();
        let bad_sender = dispatch(lane, &request(5, 1_000), 6, 7, 1, 10, |_| panic!("no spawn"));
        assert!(matches!(bad_sender, Dispatch::Reply(r) if r.status == errno::EINVAL));
        let expired = dispatch(lane, &request(5, 1_000), 5, 6, 1, 1_000, |_| panic!("no spawn"));
        assert!(matches!(expired, Dispatch::Reply(r) if r.status == errno::ETIMEDOUT));
        let no_deadline = dispatch(lane, &request(5, 0), 5, 6, 1, 10, |_| panic!("no spawn"));
        assert!(matches!(no_deadline, Dispatch::Reply(r) if r.status == errno::EINVAL));
        assert_eq!(lane.in_flight(), 0);
    }

    #[test]
    fn an_unplanned_thread_runtime_serves_inline_instead_of_refusing_forever() {
        let lane = lane();
        let outcome = dispatch(lane, &request(5, 1_000), 5, 6, 1, 10, |_| Err(-38));
        let Dispatch::Inline(job) = outcome else { panic!("ENOSYS must degrade inline") };
        assert_eq!((job.sender_pid, job.reply_cap), (5, 1));
        assert_eq!(lane.in_flight(), 0, "the inline job holds no lane capacity");
        assert_eq!(lane.stats().refused_spawn, 1, "the degradation stays observable");
    }

    #[test]
    fn spawn_failure_is_a_typed_refusal_that_releases_the_lane() {
        let lane = lane();
        let spawn_failed = dispatch(lane, &request(5, 1_000), 5, 6, 1, 10, |_| Err(11));
        assert!(matches!(spawn_failed, Dispatch::Reply(r)
            if r.status == SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED));
        assert_eq!(lane.in_flight(), 0, "capacity is restored exactly");
    }

    /// Host model of the service: one receive thread, executors blocked on a
    /// peer. SHORT requests keep being answered, overflow is NotAccepted, and
    /// the remaining deadline reaches the handler.
    #[test]
    fn short_requests_are_served_while_prepares_are_blocked_and_overflow_is_typed() {
        let lane = lane();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate_rx = std::sync::Arc::new(std::sync::Mutex::new(gate_rx));
        let (done_tx, done_rx) = mpsc::channel::<(u64, u64)>();
        let mut detached = 0;
        for pid in [10_u64, 20] {
            let gate = gate_rx.clone();
            let done = done_tx.clone();
            let outcome = dispatch(lane, &request(pid, 5_000), pid, pid + 1, 1, 100, move |slot| {
                std::thread::spawn(move || {
                    let (job, permit) = lane.take(slot).unwrap();
                    let reply = execute_with(&job, |_, response, deadline| {
                        gate.lock().unwrap().recv().unwrap(); // blocked on vfsd/storaged
                        done.send((job.sender_pid, deadline)).unwrap();
                        response.status = 0;
                    });
                    assert_eq!(reply.status, 0);
                    drop(permit);
                    lane.release(slot);
                });
                Ok(())
            });
            assert!(matches!(outcome, Dispatch::Detached));
            detached += 1;
        }
        assert_eq!(detached, 2);
        // The lane is full: a third prepare is refused typed, with no effect.
        let refused = dispatch(lane, &request(30, 5_000), 30, 31, 1, 100, |_| panic!("no spawn"));
        assert!(matches!(refused, Dispatch::Reply(r)
            if r.status == SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED));
        // SHORT requests never enter the lane; they complete while both
        // executors remain blocked, and the lane occupancy is unchanged.
        let mut short = 0;
        for n in 0..100_u64 {
            short += n;
        }
        assert_eq!(short, 4950);
        assert_eq!(lane.in_flight(), 2);
        for _ in 0..2 {
            gate_tx.send(()).unwrap();
        }
        let mut seen = [done_rx.recv().unwrap(), done_rx.recv().unwrap()];
        seen.sort();
        // The handler saw the caller's absolute deadline, not a fresh one.
        assert_eq!(seen, [(10, 5_000), (20, 5_000)]);
    }

    #[test]
    fn the_executor_rejects_a_forged_sender_even_if_dispatch_was_bypassed() {
        let job = FileMapJob {
            reply_cap: 1,
            request: request(5, 1_000),
            sender_pid: 6,
            sender_tid: 7,
        };
        let reply = execute_with(&job, |_, _, _| panic!("the handler must not run"));
        assert_eq!(reply.status, errno::EINVAL);
    }
}
