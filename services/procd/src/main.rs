#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
// TEST-HARNESS: the host test target omits the service entry, so the production
// request graph is unreachable only in that harness.
#![cfg_attr(test, allow(dead_code, unused_imports))]

extern crate alloc;

mod admission;
mod executor_gate;
mod slow_queue;

use alloc::collections::{BTreeMap, VecDeque};
use core::mem::size_of;
#[cfg(not(test))]
use core::panic::PanicInfo;

use rustos_svc_runtime::ipc;
use rustos_svc_runtime::syscall::{syscall0, syscall1};
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use rustos_user_abi::syscall::{
    identity_is_exact_sender, procd_sigchld_is_suppressed, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest,
    CommercialMaxProtocolResponse, LifecycleEventWire,
    LoaderSpawnRequest, LoaderSpawnResponse, ProcdIpcRequest, ProcdIpcResponse,
    RustosProcAuthorizeExecBrokerArgs, RustosProcCancelExecBrokerArgs, RustosProcForkBrokerArgs,
    RustosProcSignalQueueBrokerArgs, COMMERCIAL_MAX_PROCD_OP_EXEC_TICKET,
    COMMERCIAL_MAX_PROCD_OP_FORK_PLAN, COMMERCIAL_MAX_PROCD_OP_SESSION_MEMBERSHIP,
    COMMERCIAL_MAX_PROCD_OP_SIGNAL_POLICY, COMMERCIAL_MAX_PROCD_OP_THREAD_PLAN,
    COMMERCIAL_MAX_PROCD_OP_WAIT_NAMESPACE, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_PROCD, IPC_MAX_INLINE_BYTES, IPC_SERVICE_LOADERD, IPC_SERVICE_PROCD,
    LIFECYCLE_EVENT_EXIT,
    LIFECYCLE_EVENT_THREAD_EXIT, LIFECYCLE_EVENT_THREAD_EXIT_LOST, LINUX_SIGACTION_SIZE, LOADER_OP_EXEC_TARGET, LOADER_REQUEST_ABI_VERSION,
    LOADER_SPAWN_MAX_ARG_COUNT, LOADER_SPAWN_MAX_ENV_COUNT, PROCD_ARG_BYTES, PROCD_ENV_BYTES,
    PROCD_IPC_ABI_VERSION, PROCD_NOT_ACCEPTED_QUEUE_EXPIRED, PROCD_OP_EXECVE, PROCD_OP_EXECVEAT, PROCD_OP_FORK,
    PROCD_OP_RT_SIGACTION, PROCD_OP_RT_SIGPROCMASK, PROCD_OP_SELECT_SIGNAL, PROCD_OP_SIGALTSTACK,
    PROCD_OP_TGKILL, PROCD_OP_WAIT4, PROCD_PATH_CAPACITY,
    PROCD_PAYLOAD_CAPACITY, PROCD_SELECT_SIGNAL_HANDLER, PROCD_SELECT_SIGNAL_IGNORE,
    PROCD_SELECT_SIGNAL_NONE, PROCD_SELECT_SIGNAL_STOP, PROCD_SELECT_SIGNAL_TERMINATE,
    PROCD_SIGCHLD_EVENT_MASK, PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
    PROC_FORK_FLAG_NONBLOCKING, PROC_FORK_STATUS_WOULD_BLOCK,
    SYS_RUSTOS_PROC_AUTHORIZE_EXEC_BROKER,
    SYS_RUSTOS_PROC_CANCEL_EXEC_BROKER, SYS_RUSTOS_PROC_FORK_BROKER,
    SYS_RUSTOS_PROC_SIGNAL_QUEUE_BROKER,
};
use spin::Mutex;

const EINVAL: i32 = 22;
const EACCES: i32 = 13;
const ENOENT: i32 = 2;
const ENOMEM: i32 = 12;
const ENOSYS: i32 = 38;
const EOVERFLOW: i64 = 75;
const ETIMEDOUT: i32 = 110;
/// Minimum remaining caller budget required to attempt an inline fork on the
/// receiver thread instead of queuing onto a SLOW executor.
// timing(expiry): skip inline fork when the caller deadline is too tight to absorb a fast-path attempt before fallback queueing
const INLINE_FORK_MIN_REMAINING_NS: u64 = 5 * NANOS_PER_MILLI;
const SYS_GETPID: u64 = 39;
const AT_FDCWD: u64 = -100_i64 as u64;
const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const MINSIGSTKSZ: u64 = 2048;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const SIG_IGN: u64 = 1;
const SIGKILL: usize = 9;
const SIGCHLD: usize = 17;
const SIGSTOP: usize = 19;
const LINUX_USER_SPACE_BASE: u64 = PROC_BROKER_USER_SPACE_BASE;
const LINUX_USER_SPACE_END: u64 = PROC_BROKER_USER_SPACE_END_EXCLUSIVE;

static PROCESS_SIGNAL_POLICY: Mutex<BTreeMap<u64, ProcessSignalPolicy>> =
    Mutex::new(BTreeMap::new());
static THREAD_SIGNAL_POLICY: Mutex<BTreeMap<(u64, u64), ThreadSignalPolicy>> =
    Mutex::new(BTreeMap::new());
/// Serializes "drain the kernel's lifecycle queue and apply it" across the
/// receiver threads, so a request never runs before exit evidence another
/// receiver already took from the queue has been applied.
use rustos_svc_runtime::lifecycle::DrainCursor;

static LIFECYCLE_DRAIN: Mutex<DrainCursor> = Mutex::new(DrainCursor::new());
/// Parents with a fork in progress, with the number of forks outstanding.
const INHERIT_PARKED_LIMIT: usize = 32;
struct ParkedRequest {
    queue: &'static SlowJobQueue,
    reply_cap: u64,
    request: ProcdIpcRequest,
    deadline: AbsoluteDeadline,
}
struct ForkState {
    in_flight: BTreeMap<u64, u32>,
    parked: VecDeque<ParkedRequest>,
}
static FORKS: Mutex<ForkState> = Mutex::new(ForkState {
    in_flight: BTreeMap::new(), parked: VecDeque::new(),
});
/// Total entries across `FORKS.in_flight`. Checked with `Acquire` before
/// taking `FORKS` on every non-forking request with `parent_pid != 0`, so the
/// common idle path skips the mutex and `BTreeMap` probe.
static FORKS_IN_FLIGHT_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// Monotonic count of finished forks. Carried in every `InheritPending`
/// refusal so the caller can tell that a fork completed since its last refusal
/// and retry at once instead of sleeping.
static FORK_COMPLETION_EPOCH: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

#[cfg(not(test))]
rustos_svc_runtime::entry!(service_main);

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {}
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

fn service_main() {
    let endpoint = ipc::endpoint_create_with_limits(IPC_MAX_INLINE_BYTES as u64, 0);
    if endpoint < 0 {
        ipc::debug_line("procd: endpoint create failed");
        return;
    }
    if ipc::register_service_endpoint(IPC_SERVICE_PROCD, endpoint as u64) < 0 {
        ipc::debug_line("procd: endpoint register failed");
        return;
    }
    ipc::debug_line("procd: process policy endpoint registered");
    rustos_svc_runtime::admission::register(&admission::SLOW_EXEC);
    if let Err(errno) = rustos_svc_runtime::heartbeat::spawn_thread(rustos_user_abi::syscall::IPC_SERVICE_PROCD) {
        ipc::debug_line(&alloc::format!("procd: heartbeat thread unavailable errno={errno}"));
    }
    // Rebase this generation's private fan-out queue before serving policy.
    // A replacement procd must not wait for sixteen new requests before it
    // acknowledges evidence accumulated while its predecessor was absent.
    if LIFECYCLE_DRAIN.lock().init() {
        ipc::debug_line("procd: lifecycle notification mapped");
    }
    drain_lifecycle_events();
    ipc::debug_line("procd: lifecycle drain ready");
    pool::publish_endpoint(endpoint as u64);
    serve(endpoint as u64);
}

/// The single receive loop. It executes only SHORT requests; fork/exec are
/// handed with their reply capability to the bounded SLOW queue (see `pool`
/// and `admission`), so signal-policy calls never queue behind them and no
/// resident helper thread occupies a task-table slot when procd is idle.
fn serve(endpoint: u64) {
    let mut request = [0_u8; IPC_MAX_INLINE_BYTES];
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let mut received = receive_request(endpoint, &mut request, &mut reply_cap, &mut sender_pid, &mut sender_tid);
    let mut failed_receives = 0_u32;
    loop {
        if received < 0 {
            // A persistently failing receive must not become a 1 kHz spin;
            // widen the pause to 16 ms, restarting at 1 ms after any success.
            // timing(backoff): fresh receive after an endpoint error; exponential, capped
            rustos_svc_runtime::syscall::sleep_millis(1 << failed_receives.min(4));
            failed_receives = failed_receives.saturating_add(1);
            received = receive_request(endpoint, &mut request, &mut reply_cap, &mut sender_pid, &mut sender_tid);
            continue;
        }
        failed_receives = 0;

        // Apply queued exit evidence before any PID-keyed policy lookup. The
        // drain is a bounded local broker call and never discovers syscalld or
        // rootd, so it cannot recreate the bootstrap authorization cycle.
        drain_lifecycle_events();
        let Some(response) =
            handle_wire_request(received as usize, &request, sender_pid, sender_tid, reply_cap)
        else {
            // A SLOW request now belongs to the queue together with its reply
            // capability; an executor replies. Nothing to answer here.
            received = receive_request(endpoint, &mut request, &mut reply_cap, &mut sender_pid, &mut sender_tid);
            continue;
        };
        // Reply and receive in one syscall: a receiver already parked on the
        // endpoint is what lets the kernel's same-CPU lane switch directly.
        // For an inline fork success, verify delivery on pre-commit errors so
        // an abandoned caller never retains orphaned signal policy.
        // SAFETY: request and response storage are live and disjoint until the
        // fused call returns; every output is exclusively borrowed.
        let next = unsafe {
            reply_response_then_recv(
                endpoint,
                reply_cap,
                &response,
                &mut request,
                &mut reply_cap,
                &mut sender_pid,
                &mut sender_tid,
            )
        };
        received = if next < 0 {
            receive_request(endpoint, &mut request, &mut reply_cap, &mut sender_pid, &mut sender_tid)
        } else {
            next
        };
    }
}

unsafe fn reply_response_then_recv(
    endpoint: u64,
    reply_cap: u64,
    response: &ProcdReply,
    request: &mut [u8; IPC_MAX_INLINE_BYTES],
    next_reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
) -> i64 {
    let inline_fork_child = matches!(
        response,
        ProcdReply::Ipc(r) if r.op == PROCD_OP_FORK && r.status == 0 && r.result > 0
    );
    if !inline_fork_child {
        return unsafe {
            ipc::reply_then_recv(
                endpoint,
                reply_cap,
                response.as_ptr(),
                response.len(),
                request.as_mut_ptr(),
                request.len(),
                next_reply_cap as *mut u64,
                sender_pid as *mut u64,
                sender_tid as *mut u64,
                ipc::debug_line_static,
            )
        };
    }
    let result = unsafe {
        ipc::reply_recv_with_sender(
            endpoint,
            reply_cap,
            response.as_ptr(),
            response.len(),
            request.as_mut_ptr(),
            request.len(),
            next_reply_cap as *mut u64,
            sender_pid as *mut u64,
            sender_tid as *mut u64,
        )
    };
    if let rustos_user_abi::syscall::IpcReplyRecvResultKind::PreCommitError(_) =
        rustos_user_abi::syscall::ipc_reply_recv_result_kind(result)
    {
        let ProcdReply::Ipc(ipc_resp) = response else {
            unreachable!();
        };
        let outcome = unsafe { ipc::reply_detached(reply_cap, response.as_ptr(), response.len()) };
        match outcome {
            ipc::ReplyOutcome::Delivered => {}
            ipc::ReplyOutcome::CallerGone => {
                discard_undelivered_fork(ipc_resp);
                admission::STATS
                    .caller_gone
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
            ipc::ReplyOutcome::Refused(_) => {
                discard_undelivered_fork(ipc_resp);
                if admission::STATS
                    .reply_refused
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
                    == 0
                {
                    ipc::debug_line("procd: inline fork fallback reply refused");
                }
            }
        }
    }
    result
}

fn receive_request(
    endpoint: u64,
    request: &mut [u8; IPC_MAX_INLINE_BYTES],
    reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
) -> i64 {
    // SAFETY: every output is exclusive and live for the whole blocking receive.
    unsafe {
        ipc::recv_with_sender(
            endpoint,
            request.as_mut_ptr(),
            request.len(),
            reply_cap as *mut u64,
            sender_pid as *mut u64,
            sender_tid as *mut u64,
        )
    }
}

// The reply is written directly to the IPC buffer and must not be boxed:
// rustos-svc-runtime's bootstrap allocator is bump-only during early boot.
#[allow(clippy::large_enum_variant)]
enum ProcdReply {
    Ipc(ProcdIpcResponse),
    Commercial(CommercialMaxProtocolResponse),
}

impl ProcdReply {
    fn as_ptr(&self) -> *const u8 {
        match self {
            Self::Ipc(response) => (response as *const ProcdIpcResponse).cast::<u8>(),
            Self::Commercial(response) => {
                (response as *const CommercialMaxProtocolResponse).cast::<u8>()
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Ipc(_) => size_of::<ProcdIpcResponse>(),
            Self::Commercial(_) => size_of::<CommercialMaxProtocolResponse>(),
        }
    }
}

/// Decodes and runs one request on the receiving thread. `None` means the
/// request was a SLOW one accepted into the queue together with `reply_cap`:
/// an executor owns the reply and this thread must not answer it.
fn handle_wire_request(
    received: usize,
    bytes: &[u8],
    sender_pid: u64,
    sender_tid: u64,
    reply_cap: u64,
) -> Option<ProcdReply> {
    if received == size_of::<CommercialMaxProtocolRequest>() {
        let request = read_unaligned::<CommercialMaxProtocolRequest>(bytes);
        return Some(ProcdReply::Commercial(handle_commercial_request(
            &request, sender_pid, sender_tid,
        )));
    }
    if received == size_of::<ProcdIpcRequest>() {
        let request = read_unaligned::<ProcdIpcRequest>(bytes);
        return handle_request_with_inline(
            &SLOW_QUEUE,
            reply_cap,
            received,
            &request,
            sender_pid,
            sender_tid,
            true,
        )
        .map(ProcdReply::Ipc);
    }
    Some(ProcdReply::Ipc(ProcdIpcResponse {
        status: EINVAL,
        ..ProcdIpcResponse::default()
    }))
}

fn drain_lifecycle_events() {
    let mut cursor = LIFECYCLE_DRAIN.lock();
    finish_lifecycle_drain(cursor.drain(apply_lifecycle_event));
}

fn finish_lifecycle_drain(result: Result<(), i64>) {
    match result {
        Ok(()) => {}
        Err(EOVERFLOW) => {
            // EOVERFLOW is the broker's explicit loss/rebase result. Until
            // exact reconciliation exists, retain the established reset
            // behavior for this case only.
            PROCESS_SIGNAL_POLICY.lock().clear();
            THREAD_SIGNAL_POLICY.lock().clear();
            ipc::debug_line("procd: lifecycle evidence reset after overflow");
        }
        Err(_) => {
            // A failed copyout/claim does not discard the broker prefix.
            // Fork and exec also apply their policy synchronously here; a
            // transient drain failure must not erase unrelated live records.
            ipc::debug_line("procd: lifecycle drain will retry without resetting policy");
        }
    }
}

fn remove_process_threads(threads: &mut BTreeMap<(u64, u64), ThreadSignalPolicy>, pid: u64) {
    while let Some((&key, _)) = threads.range((pid, 0)..=(pid, u64::MAX)).next() {
        threads.remove(&key);
    }
}

fn forget_process_policy(pid: u64) {
    PROCESS_SIGNAL_POLICY.lock().remove(&pid);
    remove_process_threads(&mut THREAD_SIGNAL_POLICY.lock(), pid);
}

fn apply_lifecycle_event(event: &LifecycleEventWire) {
    match event.event {
        LIFECYCLE_EVENT_EXIT => forget_process_policy(event.pid),
        LIFECYCLE_EVENT_THREAD_EXIT => {
            THREAD_SIGNAL_POLICY.lock().remove(&(event.pid, event.tid));
        }
        LIFECYCLE_EVENT_THREAD_EXIT_LOST => {
            // The kernel dropped thread-exit events, so some dead threads are
            // unnamed. Without a liveness probe, drop exactly the entries a
            // live thread can recreate unchanged: the mask is re-seeded from the
            // kernel's own copy on the thread's next request. Entries holding a
            // sigaltstack stay until their process exits.
            THREAD_SIGNAL_POLICY
                .lock()
                .retain(|_, state| state.has_sigaltstack());
        }
        _ => {}
    }
}

/// Admission and dispatch of one procd request on the receiving thread.
///
/// Returns the reply for a request this thread answers (every SHORT request
/// and every refusal), or `None` once a SLOW request has been queued with its
/// reply capability. A refusal is `NotAccepted`: made before any side effect.
fn handle_request(
    queue: &'static SlowJobQueue,
    reply_cap: u64,
    received: usize,
    request: &ProcdIpcRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> Option<ProcdIpcResponse> {
    handle_request_with_inline(queue, reply_cap, received, request, sender_pid, sender_tid, false)
}

fn handle_request_with_inline(
    queue: &'static SlowJobQueue,
    reply_cap: u64,
    received: usize,
    request: &ProcdIpcRequest,
    sender_pid: u64,
    sender_tid: u64,
    allow_inline_fork: bool,
) -> Option<ProcdIpcResponse> {
    let budget_ms = if request.budget_ms == 0 {
        rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS
    } else {
        u64::from(request.budget_ms)
    };
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    let relative_end = now_ns.saturating_add(budget_ms.saturating_mul(NANOS_PER_MILLI));
    let wire_end = if cfg!(test) && request.deadline_ns == 0 { relative_end } else { request.deadline_ns };
    let deadline = AbsoluteDeadline::after(now_ns, relative_end.min(wire_end).saturating_sub(now_ns));
    handle_request_until(
        queue,
        reply_cap,
        received,
        request,
        sender_pid,
        sender_tid,
        deadline,
        now_ns,
        allow_inline_fork,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_request_until(
    queue: &'static SlowJobQueue, reply_cap: u64, received: usize,
    request: &ProcdIpcRequest, sender_pid: u64, sender_tid: u64,
    deadline: AbsoluteDeadline, now_ns: u64, allow_inline_fork: bool,
) -> Option<ProcdIpcResponse> {
    let mut response = ProcdIpcResponse {
        op: request.op,
        ..ProcdIpcResponse::default()
    };
    if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
        response.status = EACCES;
        return Some(response);
    }
    if let Err(errno) = validate_request(received, request) {
        response.status = errno;
        return Some(response);
    }
    if deadline.child_timeout_ms(now_ns,
        rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS).is_err() {
        return Some(ProcdIpcResponse::not_accepted(request.op,
            PROCD_NOT_ACCEPTED_QUEUE_EXPIRED, fork_completion_epoch()));
    }
    // Check and park under the same lock as fork completion. The receiver
    // retains no wait: the last fork owner resumes this exact reply capability.
    // Fast-path when no fork is in flight: `FORKS_IN_FLIGHT_COUNT` is raised
    // with Release before the kernel spawns any child and lowered with AcqRel
    // only after policy inheritance finishes.
    if request.op != PROCD_OP_FORK
        && request.parent_pid != 0
        && FORKS_IN_FLIGHT_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0
    {
        let mut forks = FORKS.lock();
        if forks.in_flight.contains_key(&request.parent_pid) {
            if forks.parked.len() == INHERIT_PARKED_LIMIT {
                return Some(ProcdIpcResponse::not_accepted(
                    request.op, admission::slow_queue_full(), fork_completion_epoch()));
            }
            admission::STATS.inherit_pending.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            forks.parked.push_back(ParkedRequest { queue, reply_cap, request: *request, deadline });
            return None;
        }
    }
    if admission::classify(request.op) == admission::WorkClass::Slow {
        // Cheap structural refusal on the receiver: a malformed fork never
        // consumes a queue slot.
        if request.op == PROCD_OP_FORK && !valid_process_fork_plan(request) {
            response.status = EINVAL;
            return Some(response);
        }
        // Inline fast path for uncontended forks: avoids the receiver ->
        // SLOW_QUEUE -> futex wake -> executor -> reply_detached hops and
        // replies through the fused `reply_recv_with_sender` syscall.
        // Falls back to the executor pool whenever other slow work is
        // queued/running, the parent is already forking, budget is tight, or
        // the kernel returns `PROC_FORK_STATUS_WOULD_BLOCK` without side effects.
        if allow_inline_fork && request.op == PROCD_OP_FORK {
            match try_fork_inline_inner(
                queue,
                request,
                reply_cap,
                deadline,
                now_ns,
                invoke_fork_broker,
            ) {
                InlineForkOutcome::Replied(inline_response) => return Some(inline_response),
                InlineForkOutcome::Queued => return None,
                InlineForkOutcome::NotAttempted => {}
            }
        }
        let job = SlowJob {
            reply_cap,
            deadline,
            request: *request,
        };
        return match queue.try_push(job) {
            Ok(()) => {
                pool::ensure_executors();
                None
            }
            // The reply capability was never moved: answer the refusal here.
            Err(_refused) => Some(ProcdIpcResponse::not_accepted(
                request.op,
                admission::slow_queue_full(),
                fork_completion_epoch(),
            )),
        };
    }

    match request.op {
        PROCD_OP_WAIT4 => handle_wait4(request, &mut response),
        PROCD_OP_RT_SIGACTION => handle_rt_sigaction(request, &mut response),
        PROCD_OP_RT_SIGPROCMASK => handle_rt_sigprocmask(request, &mut response),
        PROCD_OP_SIGALTSTACK => handle_sigaltstack(request, &mut response),
        PROCD_OP_TGKILL => handle_tgkill(request, &mut response),
        PROCD_OP_SELECT_SIGNAL => handle_select_signal(request, &mut response),
        _ => response.status = EINVAL,
    }
    Some(response)
}

/// A SLOW request accepted by the receiver: everything an executor needs to run
/// it and answer exactly once on the one-shot reply capability.
struct SlowJob {
    reply_cap: u64,
    /// The caller's remaining budget when the receiver accepted the request.
    deadline: AbsoluteDeadline,
    request: ProcdIpcRequest,
}

type SlowJobQueue = admission::SlowQueue<SlowJob, { admission::SLOW_QUEUE_DEPTH as usize }>;

/// A failed worker startup never leaves an accepted reply cap parked until a
/// future external request. The same queue pop arbitrates custody with any
/// retiring worker that races back in: only the winner may reply or execute.
fn refuse_unstarted_jobs_if_unstaffed(
    queue: &SlowJobQueue,
    mut has_executor: impl FnMut() -> bool,
    mut reply: impl FnMut(&SlowJob, &ProcdIpcResponse),
) {
    while !has_executor() {
        let Some(job) = queue.pop() else { break };
        let response = ProcdIpcResponse::not_accepted(
            job.request.op,
            admission::slow_queue_full(),
            fork_completion_epoch(),
        );
        reply(&job, &response);
    }
}

/// Executes one accepted SLOW job on an executor thread and sends its single
/// reply. Prepare/commit are owned by the handlers: nothing is started once the
/// caller's budget has ended, so a job that waited too long is dropped with no
/// side effect.
fn run_slow_job(job: &SlowJob) -> ProcdIpcResponse {
    run_slow_job_at(job, rustos_svc_runtime::syscall::monotonic_nanos(), handle_exec)
}

fn run_slow_job_at(
    job: &SlowJob,
    now_ns: u64,
    exec: impl FnOnce(&ProcdIpcRequest, AbsoluteDeadline, &mut ProcdIpcResponse),
) -> ProcdIpcResponse {
    let request = &job.request;
    let mut response = ProcdIpcResponse {
        op: request.op,
        ..ProcdIpcResponse::default()
    };
    if job.deadline.remaining_ns(now_ns).is_none() {
        admission::STATS.expired_in_queue.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return ProcdIpcResponse::not_accepted(
            request.op,
            PROCD_NOT_ACCEPTED_QUEUE_EXPIRED,
            fork_completion_epoch(),
        );
    }
    match request.op {
        // The transport's millisecond timeout rounds up. Do not convert
        // that timeout back into an absolute deadline for loader authority.
        PROCD_OP_EXECVE | PROCD_OP_EXECVEAT => exec(request, job.deadline, &mut response),
        PROCD_OP_FORK => handle_fork(request, job.reply_cap, &mut response),
        _ => response.status = EINVAL,
    }
    response
}

/// The child's exit can be drained before the executor copies policy. If
/// this sole reply was not delivered the caller cannot activate it. A failed
/// reply for another op (or a refusal with a fork epoch) names no such PID.
fn discard_undelivered_fork(response: &ProcdIpcResponse) {
    if response.op == PROCD_OP_FORK && response.status == 0 && response.result > 0 {
        forget_process_policy(response.result as u64);
    }
}

/// Sends the job's one reply from the executor thread and classifies it.
#[cfg(not(test))]
fn reply_slow_job(job: &SlowJob, response: &ProcdIpcResponse) {
    use rustos_svc_runtime::ipc::ReplyOutcome;
    // SAFETY: `job.reply_cap` is the one-shot capability the receiver took with
    // this request and never used; `response` lives for the synchronous copy.
    let outcome = unsafe {
        ipc::reply_detached(
            job.reply_cap,
            (response as *const ProcdIpcResponse).cast::<u8>(),
            size_of::<ProcdIpcResponse>(),
        )
    };
    match outcome {
        ReplyOutcome::Delivered => {}
        // The caller's deadline ended and the kernel cancelled the capability.
        // Exec can already have committed. Fork is still suspended.
        ReplyOutcome::CallerGone => {
            discard_undelivered_fork(response);
            admission::STATS.caller_gone.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        ReplyOutcome::Refused(_) => {
            discard_undelivered_fork(response);
            if admission::STATS.reply_refused.fetch_add(1, core::sync::atomic::Ordering::Relaxed) == 0 {
                ipc::debug_line("procd: detached reply refused; slow call was not detachable");
            }
        }
    }
}

#[cfg(test)]
fn reply_slow_job(_job: &SlowJob, _response: &ProcdIpcResponse) {}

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
    match request.header.op {
        COMMERCIAL_MAX_PROCD_OP_EXEC_TICKET => {
            response.descriptor_count = 1;
            response.descriptors[0] =
                procd_descriptor("exec-ticket", request.header.op, request.header.subject_pid);
            response.capability = procd_capability("exec-ticket", request.header.op);
        }
        COMMERCIAL_MAX_PROCD_OP_FORK_PLAN => {
            response.descriptor_count = 1;
            response.descriptors[0] =
                procd_descriptor("fork-plan", request.header.op, request.header.subject_pid);
            response.capability = procd_capability("fork-plan", request.header.op);
        }
        COMMERCIAL_MAX_PROCD_OP_THREAD_PLAN => {
            let count = THREAD_SIGNAL_POLICY.lock().len() as u64;
            response.value0 = count;
            response.descriptor_count = 1;
            response.descriptors[0] = procd_descriptor("thread-plan", request.header.op, count);
        }
        COMMERCIAL_MAX_PROCD_OP_SIGNAL_POLICY => {
            let process_count = PROCESS_SIGNAL_POLICY.lock().len() as u64;
            let thread_count = THREAD_SIGNAL_POLICY.lock().len() as u64;
            response.value0 = process_count;
            response.value1 = thread_count;
            response.descriptors[0] =
                procd_descriptor("signal-policy", request.header.op, process_count);
            // Admission counters (bounded; no per-request logging).
            let stats = &admission::STATS;
            let relaxed = core::sync::atomic::Ordering::Relaxed;
            response.descriptors[1] = procd_descriptor("slow-refused", request.header.op, stats.refused_slow.load(relaxed));
            response.descriptors[1].value1 = u64::from(stats.max_concurrent_slow());
            response.descriptors[2] = procd_descriptor("inherit-pending", request.header.op, stats.inherit_pending.load(relaxed));
            response.descriptors[2].value1 = stats.expired_in_queue.load(relaxed);
            response.descriptors[3] = procd_descriptor("reply-gone", request.header.op, stats.caller_gone.load(relaxed));
            response.descriptors[3].value1 = stats.reply_refused.load(relaxed);
            response.descriptor_count = 4;
        }
        COMMERCIAL_MAX_PROCD_OP_WAIT_NAMESPACE => {
            response.descriptor_count = 1;
            response.descriptors[0] = procd_descriptor(
                "wait-namespace",
                request.header.op,
                request.header.subject_pid,
            );
        }
        COMMERCIAL_MAX_PROCD_OP_SESSION_MEMBERSHIP => {
            response.descriptor_count = 1;
            response.descriptors[0] = procd_descriptor(
                "session-membership",
                request.header.op,
                request.header.subject_pid,
            );
        }
        _ => response.status = EINVAL,
    }
    response
}

fn validate_request(received: usize, request: &ProcdIpcRequest) -> Result<(), i32> {
    if received != size_of::<ProcdIpcRequest>()
        || request.version != PROCD_IPC_ABI_VERSION
        || u64::from(request.budget_ms) > rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS
        || request.path_len as usize > PROCD_PATH_CAPACITY
        || request.argv_bytes_len as usize > PROCD_ARG_BYTES
        || request.env_bytes_len as usize > PROCD_ENV_BYTES
        || request.payload_len as usize > PROCD_PAYLOAD_CAPACITY
        || request.argv_count as usize > LOADER_SPAWN_MAX_ARG_COUNT
        || request.env_count as usize > LOADER_SPAWN_MAX_ENV_COUNT
        || request.pid == 0
        || request.tid == 0
    {
        return Err(EINVAL);
    }
    Ok(())
}

fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope()
        || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_PROCD
        || request.path_len != 0
        || request.payload_len != 0
    {
        return Err(EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_PROCD_OP_EXEC_TICKET
        | COMMERCIAL_MAX_PROCD_OP_FORK_PLAN
        | COMMERCIAL_MAX_PROCD_OP_THREAD_PLAN
        | COMMERCIAL_MAX_PROCD_OP_SIGNAL_POLICY
        | COMMERCIAL_MAX_PROCD_OP_WAIT_NAMESPACE
        | COMMERCIAL_MAX_PROCD_OP_SESSION_MEMBERSHIP
            if request.arg0 == 0 && request.arg1 == 0 && request.arg2 == 0 && request.arg3 == 0 =>
        {
            Ok(())
        }
        _ => Err(EINVAL),
    }
}

fn procd_descriptor(label: &str, op: u16, value0: u64) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_PROCD,
        op,
        flags: 0,
        service_id: IPC_SERVICE_PROCD,
        value0,
        value1: 0,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    copy_label(label, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn procd_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_PROCD as u64) << 32) | u64::from(op),
        service_id: IPC_SERVICE_PROCD,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    copy_label(label, &mut capability.label, &mut capability.label_len);
    capability
}

fn copy_label(label: &str, target: &mut [u8], len: &mut u16) {
    let bytes = label.as_bytes();
    let count = bytes.len().min(target.len());
    target[..count].copy_from_slice(&bytes[..count]);
    *len = count as u16;
}

fn handle_exec(
    request: &ProcdIpcRequest,
    deadline: AbsoluteDeadline,
    response: &mut ProcdIpcResponse,
) {
    if request.op == PROCD_OP_EXECVEAT {
        if let Some(errno) = execveat_flags_refusal(request.flags as u64) {
            response.status = errno;
            return;
        }
    }
    if request.op == PROCD_OP_EXECVEAT && request.dirfd != AT_FDCWD {
        response.status = ENOSYS;
        return;
    }
    let raw_path_len = request.path_len as usize;
    if raw_path_len == 0
        || raw_path_len > request.path.len()
        || request.path[..raw_path_len].contains(&0)
    {
        response.status = EINVAL;
        return;
    }
    let exec_path = match core::str::from_utf8(&request.path[..raw_path_len]) {
        Ok(path) => path,
        Err(_) => {
            response.status = EINVAL;
            return;
        }
    };
    let exec_path_len = exec_path.len();
    if exec_path_len > PROCD_PATH_CAPACITY {
        response.status = EINVAL;
        return;
    }
    // Validate again at the first side effect: this executor could have been
    // descheduled since taking the job off the queue.
    if deadline.remaining_ns(rustos_svc_runtime::syscall::monotonic_nanos()).is_none() {
        response.status = ETIMEDOUT;
        return;
    }
    let ticket_args = RustosProcAuthorizeExecBrokerArgs {
        abi_version: rustos_user_abi::syscall::PROC_BROKER_ABI_VERSION,
        target_pid: request.pid,
        target_tid: request.tid,
        ..RustosProcAuthorizeExecBrokerArgs::default()
    };
    let ticket = unsafe {
        syscall1(
            SYS_RUSTOS_PROC_AUTHORIZE_EXEC_BROKER,
            (&ticket_args as *const RustosProcAuthorizeExecBrokerArgs) as u64,
        )
    };
    if ticket < 0 {
        response.status = (-ticket) as i32;
        return;
    }
    let exec_ticket = ticket as u64;

    let loader_endpoint = ipc::lookup_service_endpoint(IPC_SERVICE_LOADERD);
    if loader_endpoint < 0 {
        cancel_exec_ticket(exec_ticket, request.pid, request.tid);
        response.status = ENOENT;
        return;
    }
    let mut loader_request = LoaderSpawnRequest {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_EXEC_TARGET,
        flags: request.flags,
        target_pid: request.pid,
        target_tid: request.tid,
        exec_ticket,
        exec_dirfd: AT_FDCWD,
        deadline_ns: deadline.end_ns(),
        exec_path_len: exec_path_len as u32,
        argv_count: request.argv_count,
        env_count: request.env_count,
        argv_bytes_len: request.argv_bytes_len,
        env_bytes_len: request.env_bytes_len,
        requester_pid: {
            let pid = unsafe { syscall0(SYS_GETPID) };
            if pid <= 0 {
                response.status = EINVAL;
                cancel_exec_ticket(exec_ticket, request.pid, request.tid);
                return;
            }
            pid as u64
        },
        ..LoaderSpawnRequest::default()
    };
    loader_request.exec_path[..exec_path_len].copy_from_slice(exec_path.as_bytes());
    loader_request.argv_bytes[..request.argv_bytes_len as usize]
        .copy_from_slice(&request.argv_bytes[..request.argv_bytes_len as usize]);
    loader_request.env_bytes[..request.env_bytes_len as usize]
        .copy_from_slice(&request.env_bytes[..request.env_bytes_len as usize]);

    let loader_response: LoaderSpawnResponse = match rustos_svc_runtime::loader_client::call(loader_endpoint as u64, &loader_request, None) {
        Ok(reply) => reply,
        Err(errno) => {
            cancel_exec_ticket(exec_ticket, request.pid, request.tid);
            response.status = errno;
            return;
        }
    };
    if loader_response.version != LOADER_REQUEST_ABI_VERSION
        || loader_response.op != LOADER_OP_EXEC_TARGET
        || loader_response.reserved0 != 0
    {
        cancel_exec_ticket(exec_ticket, request.pid, request.tid);
        response.status = EINVAL;
        return;
    }
    response.status = loader_response.status;
    response.result = loader_response.pid;
    if response.status == 0 {
        reset_signal_policy_after_exec(request.pid, request.tid);
    } else {
        cancel_exec_ticket(exec_ticket, request.pid, request.tid);
    }
}

fn cancel_exec_ticket(exec_ticket: u64, target_pid: u64, target_tid: u64) {
    let args = RustosProcCancelExecBrokerArgs {
        abi_version: rustos_user_abi::syscall::PROC_BROKER_ABI_VERSION,
        exec_ticket,
        target_pid,
        target_tid,
        ..RustosProcCancelExecBrokerArgs::default()
    };
    let _ = unsafe {
        syscall1(
            SYS_RUSTOS_PROC_CANCEL_EXEC_BROKER,
            (&args as *const RustosProcCancelExecBrokerArgs) as u64,
        )
    };
}

/// `EINVAL` for bits Linux does not define; `ENOSYS` for the defined
/// `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`, which this path does not implement
/// (glibc `fexecve` falls back only on `ENOSYS`).
fn execveat_flags_refusal(flags: u64) -> Option<i32> {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        Some(EINVAL)
    } else if flags != 0 {
        Some(ENOSYS)
    } else {
        None
    }
}

fn invoke_fork_broker(args: &RustosProcForkBrokerArgs) -> i64 {
    unsafe {
        syscall1(
            SYS_RUSTOS_PROC_FORK_BROKER,
            (args as *const RustosProcForkBrokerArgs) as u64,
        )
    }
}

fn can_attempt_inline_fork(queue: &SlowJobQueue, deadline: AbsoluteDeadline, now_ns: u64) -> bool {
    queue.len() == 0
        && admission::SLOW_EXEC.in_flight() == 0
        && deadline
            .remaining_ns(now_ns)
            .is_some_and(|rem| rem >= INLINE_FORK_MIN_REMAINING_NS)
}

enum InlineForkOutcome {
    Replied(ProcdIpcResponse),
    Queued,
    NotAttempted,
}

fn try_fork_inline_inner(
    queue: &'static SlowJobQueue,
    request: &ProcdIpcRequest,
    reply_cap: u64,
    deadline: AbsoluteDeadline,
    now_ns: u64,
    broker: impl FnOnce(&RustosProcForkBrokerArgs) -> i64,
) -> InlineForkOutcome {
    if !can_attempt_inline_fork(queue, deadline, now_ns) {
        return InlineForkOutcome::NotAttempted;
    }
    let Some(running) = admission::SLOW_EXEC.try_acquire() else {
        return InlineForkOutcome::NotAttempted;
    };
    let Some(fork_guard) = ForkInFlight::try_begin_if_idle(request.pid) else {
        return InlineForkOutcome::NotAttempted;
    };
    admission::STATS.note_slow_running(admission::SLOW_EXEC.in_flight());
    let mut args = RustosProcForkBrokerArgs::for_request(request, reply_cap);
    args.flags |= PROC_FORK_FLAG_NONBLOCKING;
    let pid = broker(&args);
    if pid == -(PROC_FORK_STATUS_WOULD_BLOCK as i64) {
        // Broker returned before spawning or mutating parent state and
        // reverted `CALLS` to `Waiting`. Drop the guard and permit, then
        // enqueue onto the SLOW executor pool so the blocking path runs.
        fork_guard.cancel_without_epoch();
        drop(running);
        let job = SlowJob {
            reply_cap,
            deadline,
            request: *request,
        };
        return match queue.try_push(job) {
            Ok(()) => {
                pool::ensure_executors();
                InlineForkOutcome::Queued
            }
            Err(_refused) => InlineForkOutcome::Replied(ProcdIpcResponse::not_accepted(
                request.op,
                admission::slow_queue_full(),
                fork_completion_epoch(),
            )),
        };
    }
    let mut response = ProcdIpcResponse {
        op: request.op,
        ..ProcdIpcResponse::default()
    };
    if pid < 0 {
        response.status = (-pid) as i32;
    } else {
        response.result = pid;
        inherit_signal_policy_after_fork(request.pid, request.tid, pid as u64, request.arg0);
    }
    drop(running);
    drop(fork_guard);
    InlineForkOutcome::Replied(response)
}

fn handle_fork(request: &ProcdIpcRequest, reply_cap: u64, response: &mut ProcdIpcResponse) {
    if !valid_process_fork_plan(request) {
        response.status = EINVAL;
        return;
    }
    let clone_flags = request.arg0;
    let _fork = ForkInFlight::begin(request.pid);
    let args = RustosProcForkBrokerArgs::for_request(request, reply_cap);
    let pid = invoke_fork_broker(&args);
    if pid < 0 {
        response.status = (-pid) as i32;
    } else {
        response.result = pid;
        inherit_signal_policy_after_fork(request.pid, request.tid, pid as u64, clone_flags);
    }
}

/// Marks `parent` as forking from before the kernel can publish the child
/// until its signal policy has been inherited.
struct ForkInFlight(u64);

impl ForkInFlight {
    fn begin(parent: u64) -> Self {
        let mut forks = FORKS.lock();
        *forks.in_flight.entry(parent).or_insert(0) += 1;
        // ORDERING: Release ensures the counter bump is visible before any
        // child spawned after `begin` can send a request to procd.
        FORKS_IN_FLIGHT_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
        Self(parent)
    }

    fn try_begin_if_idle(parent: u64) -> Option<Self> {
        let mut forks = FORKS.lock();
        if forks.in_flight.contains_key(&parent) {
            return None;
        }
        forks.in_flight.insert(parent, 1);
        // ORDERING: Release pairs with the Acquire fast-path load in `handle_request_until`.
        FORKS_IN_FLIGHT_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
        Some(Self(parent))
    }

    /// Drops a guard for an inline fork attempt that returned
    /// `PROC_FORK_STATUS_WOULD_BLOCK` before spawning any child.
    fn cancel_without_epoch(self) {
        let parent = self.0;
        core::mem::forget(self);
        Self::finish_parent(parent, false);
    }

    fn finish_parent(parent: u64, bump_epoch: bool) {
        let ready = {
            let mut forks = FORKS.lock();
            if let Some(count) = forks.in_flight.get_mut(&parent) {
                *count -= 1;
                if *count == 0 {
                    forks.in_flight.remove(&parent);
                }
                FORKS_IN_FLIGHT_COUNT.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
            }
            let mut ready = VecDeque::new();
            if !forks.in_flight.contains_key(&parent) {
                let mut remaining = VecDeque::new();
                while let Some(job) = forks.parked.pop_front() {
                    if job.request.parent_pid == parent {
                        ready.push_back(job);
                    } else {
                        remaining.push_back(job);
                    }
                }
                forks.parked = remaining;
            }
            ready
        };
        if bump_epoch {
            FORK_COMPLETION_EPOCH.fetch_add(1, core::sync::atomic::Ordering::Release);
        }
        if !ready.is_empty() {
            let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
            for job in ready {
                let response = handle_request_until(job.queue, job.reply_cap,
                    size_of::<ProcdIpcRequest>(), &job.request, job.request.pid,
                    job.request.tid, job.deadline, now_ns, false);
                if let Some(response) = response {
                    let reply = SlowJob { reply_cap: job.reply_cap, deadline: job.deadline, request: job.request };
                    reply_slow_job(&reply, &response);
                }
            }
        }
    }
}

impl Drop for ForkInFlight {
    fn drop(&mut self) {
        Self::finish_parent(self.0, true);
    }
}

#[cfg(test)]
fn parent_is_forking(parent: u64) -> bool {
    parent != 0 && FORKS.lock().in_flight.contains_key(&parent)
}

/// Fork completions so far; see `FORK_COMPLETION_EPOCH`.
fn fork_completion_epoch() -> u32 {
    // ORDERING: Acquire pairs with the Release bump in `ForkInFlight::drop`.
    FORK_COMPLETION_EPOCH.load(core::sync::atomic::Ordering::Acquire)
}

/// SLOW executors: transient threads that run accepted fork/exec jobs.
///
/// Every resident service thread consumes one slot of the 256-slot task table
/// that application launch policy reserves against (Chrome requests 144 slots).
/// Keeping zero resident executors preserves full launch headroom: executors
/// are spawned onto static stacks when a job is queued and retire when the
/// queue is empty, releasing the stack in the same asm block that exits the
/// thread (mirroring vfsd's snapshot stage threads). The receive thread never
/// runs a job; an executor replies to the job's own capability exactly once.
#[cfg(not(test))]
mod pool {
    use super::admission::{self, SLOW_EXEC, SLOW_EXECUTORS};
    use super::SLOW_QUEUE;
    use super::executor_gate::ExecutorGate;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    const EXECUTOR_STACKS: usize = SLOW_EXECUTORS as usize;
    const STACK_BYTES: usize = 256 * 1024;
    const STACK_FREE: u32 = 0;
    const STACK_BUSY: u32 = 1;
    const SYS_EXIT: u64 = 60;
    /// Scans for a free stack while a retiring executor finishes its exit.
    const STACK_CLAIM_SCANS: usize = 256;

    #[repr(align(16))]
    // LAYOUT: the field is only addressed, never read, as an executor's stack.
    struct Stack(#[allow(dead_code)] [u8; STACK_BYTES]);

    // Each stack slot is exclusively owned by one executor from the
    // `STACK_FREE -> STACK_BUSY` CAS until `exit_releasing_stack` stores
    // `STACK_FREE` immediately before `SYS_EXIT`.
    static mut STACKS: [Stack; EXECUTOR_STACKS] = [const { Stack([0; STACK_BYTES]) }; EXECUTOR_STACKS];
    static STACK_STATE: [AtomicU32; EXECUTOR_STACKS] = [const { AtomicU32::new(STACK_FREE) }; EXECUTOR_STACKS];
    /// Executors that are running or reserved for spawn and have not retired.
    static GATE: ExecutorGate = ExecutorGate::new();
    static PUBLISHED: AtomicU64 = AtomicU64::new(0);
    static WORK_SEQ: AtomicU32 = AtomicU32::new(0);
    static PARKED_EXECUTORS: AtomicU32 = AtomicU32::new(0);
    // timing(park): an idle executor waits this long for the next fork/exec of a burst before retiring.
    const EXECUTOR_IDLE_LINGER_NS: i64 = 5_000_000;

    /// Enables spawning; called once the endpoint is serving.
    pub fn publish_endpoint(endpoint: u64) {
        // ORDERING: Release pairs with the Acquire load in `ensure_executors`.
        PUBLISHED.store(endpoint, Ordering::Release);
    }

    /// An executor's idle-exit decision (see `executor_gate`): `true` only when
    /// the queue is empty and the executor has already left the live count.
    fn retire_if_idle() -> bool {
        GATE.retire_if_idle(|| SLOW_QUEUE.len())
    }

    fn park_briefly() {
        // Retain at most one idle executor for 5 ms so fork/exec bursts reuse the
        // warm thread and stack instead of cloning and retiring on every call,
        // while genuine idle periods still converge back to zero resident slots.
        if PARKED_EXECUTORS
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let seq = WORK_SEQ.load(Ordering::SeqCst);
        if SLOW_QUEUE.len() == 0 {
            let timeout = rustos_svc_runtime::syscall::KTimespec {
                tv_sec: 0,
                tv_nsec: EXECUTOR_IDLE_LINGER_NS,
            };
            // SAFETY: `WORK_SEQ` and `timeout` are live and aligned for this call.
            let _ = unsafe {
                rustos_svc_runtime::syscall::futex_wait_private_timeout(
                    WORK_SEQ.as_ptr(),
                    seq,
                    &timeout,
                )
            };
        }
        PARKED_EXECUTORS.store(0, Ordering::SeqCst);
    }

    fn current_executor_index() -> usize {
        let sp: usize;
        // SAFETY: reads the current thread's stack pointer only.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        let base = core::ptr::addr_of!(STACKS) as usize;
        (sp - base - 1) / STACK_BYTES
    }

    fn exit_releasing_stack(state: &AtomicU32) -> ! {
        // SAFETY: `state` is a static atomic; storing `STACK_FREE` has release
        // semantics on x86 and the immediately following `SYS_EXIT` never
        // touches the stack again, so a subsequent clone onto this stack
        // cannot race with this exiting thread.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [{state}], {free}",
                "syscall",
                state = in(reg) state.as_ptr(),
                free = const STACK_FREE,
                in("rax") SYS_EXIT,
                in("rdi") 0_u64,
                options(noreturn),
            );
        }
    }

    extern "C" fn entry() -> ! {
        let index = current_executor_index();
        loop {
            while let Some(job) = SLOW_QUEUE.pop() {
                // The execution limit is the class's, not a spawn heuristic:
                // at most `SLOW_EXECUTORS` executors exist, so this always
                // succeeds; the permit makes the running count observable.
                let running = SLOW_EXEC.try_acquire();
                admission::STATS.note_slow_running(SLOW_EXEC.in_flight());
                super::drain_lifecycle_events();
                let response = super::run_slow_job(&job);
                super::reply_slow_job(&job, &response);
                drop(running);
            }
            park_briefly();
            if SLOW_QUEUE.len() != 0 {
                continue;
            }
            if retire_if_idle() {
                break;
            }
        }
        exit_releasing_stack(&STACK_STATE[index])
    }

    /// Brings live executors up to queued + running load. If no executor can
    /// be started or can take custody, refuse unstarted jobs immediately; a
    /// signal-only workload may never submit another slow job to retry spawn.
    pub fn ensure_executors() {
        // ORDERING: Acquire pairs with `publish_endpoint`.
        if PUBLISHED.load(Ordering::Acquire) == 0 {
            return;
        }
        WORK_SEQ.fetch_add(1, Ordering::SeqCst);
        if PARKED_EXECUTORS.load(Ordering::SeqCst) != 0 {
            // SAFETY: `WORK_SEQ` is a static aligned u32 valid for process lifetime.
            unsafe {
                rustos_svc_runtime::syscall::futex_wake_private(WORK_SEQ.as_ptr(), 1);
            }
        }
        let staffed = GATE.ensure(
            || admission::executors_needed(SLOW_QUEUE.len(), SLOW_EXEC.in_flight()),
            spawn_one,
        );
        if !staffed {
            super::refuse_unstarted_jobs_if_unstaffed(
                &SLOW_QUEUE,
                || GATE.live() != 0,
                super::reply_slow_job,
            );
        }
    }

    fn spawn_one() -> bool {
        for _ in 0..STACK_CLAIM_SCANS {
            for index in 0..EXECUTOR_STACKS {
                // ORDERING: AcqRel claims exclusive ownership of `STACKS[index]`
                // after the previous executor released it in `exit_releasing_stack`.
                if STACK_STATE[index]
                    .compare_exchange(STACK_FREE, STACK_BUSY, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    continue;
                }
                // SAFETY: `index < EXECUTOR_STACKS` and the CAS above granted
                // exclusive ownership of this stack slot until `entry` releases it.
                let top = unsafe {
                    (core::ptr::addr_of_mut!(STACKS) as *mut Stack).add(index) as *mut u8
                }
                .wrapping_add(STACK_BYTES) as u64;
                // SAFETY: `top` ends an exclusively owned 16-byte aligned static
                // stack, and `entry` never returns into this frame.
                if unsafe { rustos_svc_runtime::worker::spawn(top, entry) }.is_err() {
                    // ORDERING: Release returns the unused stack slot to `STACK_FREE`.
                    STACK_STATE[index].store(STACK_FREE, Ordering::Release);
                    return false;
                }
                return true;
            }
            // Every stack is owned: a retiring executor is between its idle
            // decision and `exit_releasing_stack`, a few instructions.
            // timing(progress): bounded spin over a handful of instructions in
            // another executor, not a wait on an external party.
            core::hint::spin_loop();
        }
        false
    }
}

/// The accepted-but-not-started SLOW jobs; see `admission`.
static SLOW_QUEUE: SlowJobQueue = SlowJobQueue::new();

#[cfg(test)]
mod pool {
    pub fn publish_endpoint(_endpoint: u64) {}
    pub fn ensure_executors() {}
}

fn user_pointer_in_range(ptr: u64) -> bool {
    (LINUX_USER_SPACE_BASE..LINUX_USER_SPACE_END).contains(&ptr)
}

fn valid_process_fork_plan(request: &ProcdIpcRequest) -> bool {
    const CSIGNAL: u64 = 0xff;
    const SIGCHLD: u64 = 17;
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_VFORK: u64 = 0x0000_4000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

    let flags = request.arg0;
    let is_vfork = flags & (CLONE_VM | CLONE_VFORK) != 0;
    if is_vfork && (flags & (CLONE_VM | CLONE_VFORK)) != (CLONE_VM | CLONE_VFORK) {
        return false;
    }
    let supported = if is_vfork {
        CSIGNAL
            | CLONE_VM
            | CLONE_VFORK
            | CLONE_CLEAR_SIGHAND
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_SETTID
            | CLONE_CHILD_CLEARTID
    } else {
        CSIGNAL | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID
    };
    let exit_signal = flags & CSIGNAL;
    flags & !supported == 0
        && (exit_signal == 0 || exit_signal == SIGCHLD)
        && (request.arg1 == 0 || user_pointer_in_range(request.arg1))
        && ((flags & CLONE_PARENT_SETTID == 0 && request.arg2 == 0)
            || (flags & CLONE_PARENT_SETTID != 0 && user_pointer_in_range(request.arg2)))
        && request.arg4 == 0
        && (flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID) == 0
            || user_pointer_in_range(request.arg3))
}

fn handle_wait4(request: &ProcdIpcRequest, response: &mut ProcdIpcResponse) {
    let pid = request.arg0 as i64;
    if request.arg1 & !(WNOHANG | WUNTRACED | WCONTINUED) != 0 || pid < -1 || pid == 0 {
        response.status = EINVAL;
    }
}

fn handle_rt_sigaction(request: &ProcdIpcRequest, response: &mut ProcdIpcResponse) {
    let has_action = request.flags & 0x1 != 0;
    let wants_old = request.flags & 0x2 != 0;
    if request.arg0 == 0
        || request.arg0 >= 65
        || has_action && request.payload_len as usize != LINUX_SIGACTION_SIZE
    {
        response.status = EINVAL;
        return;
    }
    let signal = request.arg0 as usize;
    if has_action && (signal == SIGKILL || signal == SIGSTOP) {
        response.status = EINVAL;
        return;
    }
    let mut policy = PROCESS_SIGNAL_POLICY.lock();
    let old = if has_action {
        // Only a mutation needs a per-process record; a pure query must not
        // allocate a 2 KiB table for a process that never changed a handler.
        let state = policy.entry(request.pid).or_default();
        let old = state.sigactions[signal];
        state.sigactions[signal] = read_sigaction(&request.payload[..LINUX_SIGACTION_SIZE]);
        old
    } else {
        policy
            .get(&request.pid)
            .map(|state| state.sigactions[signal])
            .unwrap_or_default()
    };
    if wants_old {
        response.payload[..LINUX_SIGACTION_SIZE].copy_from_slice(sigaction_bytes(&old));
        response.payload_len = LINUX_SIGACTION_SIZE as u32;
    }
}

fn handle_rt_sigprocmask(request: &ProcdIpcRequest, response: &mut ProcdIpcResponse) {
    let has_set = request.flags & 0x1 != 0;
    let wants_old = request.flags & 0x2 != 0;
    if has_set
        && (request.payload_len != 8
            || !matches!(request.arg0, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK))
    {
        response.status = EINVAL;
        return;
    }
    let requested = if has_set {
        read_u64(&request.payload[..8], 0)
    } else {
        0
    };
    let mut policy = THREAD_SIGNAL_POLICY.lock();
    if !has_set {
        // A pure query reports the cached mask or the kernel-seeded one
        // without creating a record.
        let old = policy
            .get(&(request.pid, request.tid))
            .copied()
            .unwrap_or_else(|| ThreadSignalPolicy::initial_from_request(request))
            .signal_mask;
        if wants_old {
            response.payload[..8].copy_from_slice(&old.to_le_bytes());
            response.payload_len = 8;
        }
        return;
    }
    let state = policy
        .entry((request.pid, request.tid))
        .or_insert_with(|| ThreadSignalPolicy::initial_from_request(request));
    let old = state.signal_mask;
    if has_set {
        let unblockable = unblockable_signal_bits();
        match request.arg0 {
            SIG_BLOCK => state.signal_mask |= requested & !unblockable,
            SIG_UNBLOCK => state.signal_mask &= !requested,
            SIG_SETMASK => state.signal_mask = requested & !unblockable,
            _ => unreachable!(),
        }
    }
    if wants_old {
        response.payload[..8].copy_from_slice(&old.to_le_bytes());
        response.payload_len = 8;
    }
}

fn handle_sigaltstack(request: &ProcdIpcRequest, response: &mut ProcdIpcResponse) {
    let wants_old = request.flags & 0x1 != 0;
    if request.payload_len as usize != size_of::<SigaltstackRequest>() {
        response.status = EINVAL;
        return;
    }
    let extra = read_unaligned::<SigaltstackRequest>(&request.payload);
    if extra.has_new != 0 {
        // Linux `do_sigaltstack`: the mode (flags without SS_AUTODISARM) must be
        // 0, SS_ONSTACK or SS_DISABLE; SS_ONSTACK is accepted as an input
        // and means "enable" (sanitizers and libsigsegv pass it back verbatim).
        // SS_AUTODISARM may only be combined with an enabled stack, never SS_DISABLE.
        let mode = extra.new_ss_flags & !SS_AUTODISARM;
        if !matches!(mode, 0 | SS_ONSTACK | SS_DISABLE)
            || (mode == SS_DISABLE && extra.new_ss_flags & SS_AUTODISARM != 0)
        {
            response.status = EINVAL;
            return;
        }
        if mode != SS_DISABLE && extra.new_ss_size < MINSIGSTKSZ {
            response.status = ENOMEM;
            return;
        }
    }
    let mut policy = THREAD_SIGNAL_POLICY.lock();
    let mut initial = ThreadSignalPolicy::initial_from_request(request);
    let state = if extra.has_new != 0 {
        policy.entry((request.pid, request.tid)).or_insert(initial)
    } else {
        // Querying the default alternate stack needs no persistent record.
        policy.get_mut(&(request.pid, request.tid)).unwrap_or(&mut initial)
    };
    let old = SigaltstackResponse {
        has_old: 1,
        old_ss_sp: state.sigaltstack_sp,
        old_ss_size: state.sigaltstack_size,
        old_ss_flags: if state.sigaltstack_size == 0 {
            SS_DISABLE
        } else {
            state.sigaltstack_flags
        },
        ..SigaltstackResponse::default()
    };
    if extra.has_new != 0 {
        if extra.new_ss_flags & SS_DISABLE != 0 {
            state.sigaltstack_sp = 0;
            state.sigaltstack_size = 0;
            state.sigaltstack_flags = SS_DISABLE;
        } else {
            state.sigaltstack_sp = extra.new_ss_sp;
            state.sigaltstack_size = extra.new_ss_size;
            // SS_ONSTACK is a report-only bit that only the kernel knows.
            state.sigaltstack_flags = extra.new_ss_flags & SS_AUTODISARM;
        }
    }
    if wants_old {
        copy_payload(response, &old);
    }
}

fn handle_tgkill(request: &ProcdIpcRequest, response: &mut ProcdIpcResponse) {
    if request.arg2 > 64 {
        response.status = EINVAL;
        return;
    }
    let signal = request.arg2 as u32;
    let args = RustosProcSignalQueueBrokerArgs {
        abi_version: rustos_user_abi::syscall::PROC_BROKER_ABI_VERSION,
        signal,
        target_pid: request.arg0,
        target_tid: request.arg1,
        sender_pid: request.pid,
        sender_tid: request.tid,
        ..RustosProcSignalQueueBrokerArgs::default()
    };
    let status = unsafe {
        syscall1(
            SYS_RUSTOS_PROC_SIGNAL_QUEUE_BROKER,
            (&args as *const RustosProcSignalQueueBrokerArgs) as u64,
        )
    };
    if status < 0 {
        response.status = (-status) as i32;
    }
}

fn handle_select_signal(request: &ProcdIpcRequest, response: &mut ProcdIpcResponse) {
    let pending = request.arg0;
    if pending == 0 {
        response.action = PROCD_SELECT_SIGNAL_NONE;
        return;
    }
    let mask = THREAD_SIGNAL_POLICY
        .lock()
        .get(&(request.pid, request.tid))
        .map(|state| state.signal_mask)
        .unwrap_or_else(|| ThreadSignalPolicy::initial_from_request(request).signal_mask);
    let deliverable = pending & !mask;
    if deliverable == 0 {
        response.action = PROCD_SELECT_SIGNAL_NONE;
        return;
    }
    let signal = deliverable.trailing_zeros() as usize + 1;
    if signal >= 65 {
        response.action = PROCD_SELECT_SIGNAL_NONE;
        return;
    }
    response.signal = signal as u16;
    let sigchld_events = request.arg1 as u32;
    if request.arg1 & !u64::from(PROCD_SIGCHLD_EVENT_MASK) != 0
        || (sigchld_events != 0 && pending & signal_bit(SIGCHLD).unwrap_or(0) == 0)
    {
        response.status = EINVAL;
        return;
    }
    // The request snapshots all pending signals. A lower-numbered signal
    // may win while SIGCHLD is pending, but only a SIGCHLD reply owns its causes.
    if signal == SIGCHLD {
        response.reserved0 = sigchld_events;
    }
    let action = PROCESS_SIGNAL_POLICY
        .lock()
        .get(&request.pid)
        .map(|state| state.sigactions[signal])
        .unwrap_or_default();
    if (signal == SIGCHLD && procd_sigchld_is_suppressed(sigchld_events, action.flags))
        || action.handler == SIG_IGN
    {
        response.action = PROCD_SELECT_SIGNAL_IGNORE;
    } else if action.handler != 0 && action.restorer != 0 {
        response.action = PROCD_SELECT_SIGNAL_HANDLER;
        response.payload[..LINUX_SIGACTION_SIZE].copy_from_slice(sigaction_bytes(&action));
        response.payload_len = LINUX_SIGACTION_SIZE as u32;
    } else if default_ignore(signal) {
        response.action = PROCD_SELECT_SIGNAL_IGNORE;
    } else if default_stop(signal) {
        response.action = PROCD_SELECT_SIGNAL_STOP;
    } else {
        response.action = PROCD_SELECT_SIGNAL_TERMINATE;
    }
}

fn signal_bit(signal: usize) -> Option<u64> {
    if signal == 0 || signal >= 65 {
        return None;
    }
    Some(1_u64 << (signal - 1))
}

fn unblockable_signal_bits() -> u64 {
    signal_bit(SIGKILL).unwrap_or(0) | signal_bit(SIGSTOP).unwrap_or(0)
}

fn default_ignore(signal: usize) -> bool {
    matches!(signal, 17 | 18 | 23 | 28)
}

fn default_stop(signal: usize) -> bool {
    matches!(signal, 19..=22)
}

#[derive(Clone, Copy, Debug)]
struct ProcessSignalPolicy {
    sigactions: [LinuxSigAction; 65],
}

impl Default for ProcessSignalPolicy {
    fn default() -> Self {
        Self {
            sigactions: [LinuxSigAction::default(); 65],
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ThreadSignalPolicy {
    signal_mask: u64,
    sigaltstack_sp: u64,
    sigaltstack_size: u64,
    sigaltstack_flags: u32,
}

impl Default for ThreadSignalPolicy {
    fn default() -> Self {
        Self {
            signal_mask: 0,
            sigaltstack_sp: 0,
            sigaltstack_size: 0,
            sigaltstack_flags: SS_DISABLE,
        }
    }
}

impl ThreadSignalPolicy {
    /// True when the entry carries state the kernel cannot re-supply.
    fn has_sigaltstack(&self) -> bool {
        let default = Self::default();
        self.sigaltstack_sp != default.sigaltstack_sp
            || self.sigaltstack_size != default.sigaltstack_size
            || self.sigaltstack_flags != default.sigaltstack_flags
    }

    fn initial_from_request(request: &ProcdIpcRequest) -> Self {
        // The seed mask is peer-supplied; SIGKILL and SIGSTOP are never
        // blockable, exactly as in `handle_rt_sigprocmask`.
        Self {
            signal_mask: request.arg5 & !unblockable_signal_bits(),
            ..Self::default()
        }
    }
}

fn inherit_signal_policy_after_fork(
    parent_pid: u64,
    parent_tid: u64,
    child_pid: u64,
    clone_flags: u64,
) {
    const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
    // A child pid is a fresh identity: it either inherits the parent's state or
    // starts empty. Replace (or drop) any entry left by an earlier owner of the
    // same pid so a missed exit event can never leak its dispositions or mask.
    {
        let mut processes = PROCESS_SIGNAL_POLICY.lock();
        let inherited = processes.get(&parent_pid).copied().map(|mut parent| {
            if clone_flags & CLONE_CLEAR_SIGHAND != 0 {
                // CLONE_CLEAR_SIGHAND resets caught handlers; SIG_IGN stays ignored.
                for action in &mut parent.sigactions {
                    if action.handler != 1 {
                        *action = LinuxSigAction::default();
                    }
                }
            }
            parent
        });
        match inherited {
            Some(parent) => {
                processes.insert(child_pid, parent);
            }
            None => {
                processes.remove(&child_pid);
            }
        }
    }
    let mut threads = THREAD_SIGNAL_POLICY.lock();
    remove_process_threads(&mut threads, child_pid);
    if let Some(parent_thread) = threads.get(&(parent_pid, parent_tid)).copied() {
        threads.insert((child_pid, child_pid), parent_thread);
    }
}

fn reset_signal_policy_after_exec(pid: u64, tid: u64) {
    if let Some(policy) = PROCESS_SIGNAL_POLICY.lock().get_mut(&pid) {
        for action in &mut policy.sigactions {
            if action.handler != 1 {
                *action = LinuxSigAction::default();
            }
        }
    }
    let mut threads = THREAD_SIGNAL_POLICY.lock();
    let mask = threads
        .get(&(pid, tid))
        .map(|state| state.signal_mask);
    remove_process_threads(&mut threads, pid);
    // An absent record means the kernel remains the mask authority. Inserting
    // a zero mask here would shadow its preserved exec mask on the next query.
    if let Some(signal_mask) = mask {
        threads.insert(
            (pid, tid),
            ThreadSignalPolicy {
                signal_mask,
                ..ThreadSignalPolicy::default()
            },
        );
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxSigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigaltstackRequest {
    has_new: u8,
    _pad: [u8; 7],
    new_ss_sp: u64,
    new_ss_size: u64,
    new_ss_flags: u32,
    _pad2: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigaltstackResponse {
    has_old: u8,
    _pad: [u8; 7],
    old_ss_sp: u64,
    old_ss_size: u64,
    old_ss_flags: u32,
    _pad2: [u8; 4],
}

fn read_sigaction(bytes: &[u8]) -> LinuxSigAction {
    LinuxSigAction {
        handler: read_u64(bytes, 0),
        flags: read_u64(bytes, 8),
        restorer: read_u64(bytes, 16),
        mask: read_u64(bytes, 24),
    }
}

fn sigaction_bytes(action: &LinuxSigAction) -> &[u8] {
    unsafe {
        core::slice::from_raw_parts(
            (action as *const LinuxSigAction).cast::<u8>(),
            size_of::<LinuxSigAction>(),
        )
    }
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

fn copy_payload<T>(response: &mut ProcdIpcResponse, value: &T) {
    let len = size_of::<T>();
    let bytes = unsafe { core::slice::from_raw_parts((value as *const T).cast::<u8>(), len) };
    response.payload[..len].copy_from_slice(bytes);
    response.payload_len = len as u32;
}

fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= size_of::<T>());
    unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{
        PROCD_NOT_ACCEPTED_INHERIT_PENDING, PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL,
    };

    const EAGAIN: i32 = 11;

    fn sigaltstack_request(pid: u64, flags: u32, size: u64) -> (ProcdIpcRequest, ProcdIpcResponse) {
        let mut request = ProcdIpcRequest::default();
        request.pid = pid;
        request.tid = pid;
        request.flags = 0x1;
        request.payload_len = size_of::<SigaltstackRequest>() as u32;
        let extra = SigaltstackRequest {
            has_new: 1,
            new_ss_sp: 0x1000,
            new_ss_size: size,
            new_ss_flags: flags,
            ..SigaltstackRequest::default()
        };
        copy_request_payload(&mut request, &extra);
        (request, ProcdIpcResponse::default())
    }

    fn copy_request_payload<T>(request: &mut ProcdIpcRequest, value: &T) {
        let bytes = unsafe {
            core::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>())
        };
        request.payload[..bytes.len()].copy_from_slice(bytes);
        request.payload_len = bytes.len() as u32;
    }

    #[test]
    fn sigaltstack_accepts_linux_mode_and_autodisarm_flags_only() {
        let pid = u64::MAX - 77;
        // SS_ONSTACK as input means enable; SS_AUTODISARM is a modifier.
        for flags in [0, SS_ONSTACK, SS_AUTODISARM, SS_AUTODISARM | SS_ONSTACK] {
            let (request, mut response) = sigaltstack_request(pid, flags, 16 * 1024);
            handle_sigaltstack(&request, &mut response);
            assert_eq!(response.status, 0, "flags {flags:#x}");
            let state = THREAD_SIGNAL_POLICY.lock()[&(pid, pid)];
            assert_eq!(state.sigaltstack_flags, flags & SS_AUTODISARM);
            assert_eq!(state.sigaltstack_size, 16 * 1024);
        }
        // Unknown mode bits and mode 3 are EINVAL; too small is ENOMEM.
        for flags in [4, 3, SS_DISABLE | SS_ONSTACK, 0x4000_0000] {
            let (request, mut response) = sigaltstack_request(pid, flags, 16 * 1024);
            handle_sigaltstack(&request, &mut response);
            assert_eq!(response.status, EINVAL, "flags {flags:#x}");
        }
        let (request, mut response) = sigaltstack_request(pid, SS_ONSTACK, MINSIGSTKSZ - 1);
        handle_sigaltstack(&request, &mut response);
        assert_eq!(response.status, ENOMEM);
        // SS_DISABLE ignores the stale size and clears the record.
        let (request, mut response) = sigaltstack_request(pid, SS_DISABLE, 0);
        handle_sigaltstack(&request, &mut response);
        assert_eq!(response.status, 0);
        assert_eq!(THREAD_SIGNAL_POLICY.lock()[&(pid, pid)].sigaltstack_size, 0);
        THREAD_SIGNAL_POLICY.lock().remove(&(pid, pid));
    }

    #[test]
    fn a_failed_lifecycle_copyout_keeps_live_policy_until_exact_exit() {
        let (pid, tid) = (70_201, 70_202);
        let mut process = ProcessSignalPolicy::default();
        process.sigactions[10].handler = 0x4000;
        PROCESS_SIGNAL_POLICY.lock().insert(pid, process);
        THREAD_SIGNAL_POLICY.lock().insert((pid, tid), ThreadSignalPolicy {
            sigaltstack_sp: 0x1_0000,
            sigaltstack_size: MINSIGSTKSZ,
            sigaltstack_flags: 0,
            ..ThreadSignalPolicy::default()
        });

        finish_lifecycle_drain(Err(14)); // EFAULT: the prefix was not copied out.
        assert_eq!(PROCESS_SIGNAL_POLICY.lock()[&pid].sigactions[10].handler, 0x4000);
        assert!(THREAD_SIGNAL_POLICY.lock()[&(pid, tid)].has_sigaltstack());

        apply_lifecycle_event(&LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid,
            ..LifecycleEventWire::default()
        });
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&pid));
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, tid)));
    }

    #[test]
    fn tgkill_rejects_signal_before_narrowing() {
        let mut request = ProcdIpcRequest::default();
        request.arg2 = (1_u64 << 32) | 9;
        let mut response = ProcdIpcResponse::default();
        handle_tgkill(&request, &mut response);
        assert_eq!(response.status, EINVAL);
    }

    #[test]
    fn peer_seeded_thread_mask_never_blocks_sigkill_or_sigstop() {
        let mut request = ProcdIpcRequest::default();
        request.arg5 = u64::MAX;
        let state = ThreadSignalPolicy::initial_from_request(&request);
        assert_eq!(state.signal_mask & unblockable_signal_bits(), 0);
        assert_eq!(state.signal_mask, !unblockable_signal_bits());
    }

    #[test]
    fn fork_in_flight_gates_only_children_of_the_forking_parent() {
        let parent = 7_001;
        assert!(!parent_is_forking(parent));
        let outer = ForkInFlight::begin(parent);
        let sibling = ForkInFlight::begin(parent);
        assert!(parent_is_forking(parent));
        // Unrelated processes and a parentless request are never delayed.
        assert!(!parent_is_forking(7_002));
        assert!(!parent_is_forking(0));
        drop(outer);
        assert!(parent_is_forking(parent), "one fork is still outstanding");
        drop(sibling);
        assert!(!parent_is_forking(parent));
        assert!(FORKS.lock().in_flight.get(&parent).is_none());
    }

    fn leaked_queue() -> &'static SlowJobQueue {
        std::boxed::Box::leak(std::boxed::Box::new(SlowJobQueue::new()))
    }

    fn request_for(op: u16, pid: u64, parent_pid: u64) -> ProcdIpcRequest {
        ProcdIpcRequest {
            op,
            pid,
            tid: pid,
            parent_pid,
            ..ProcdIpcRequest::default()
        }
    }

    fn submit(
        queue: &'static SlowJobQueue,
        request: &ProcdIpcRequest,
        reply_cap: u64,
    ) -> Option<ProcdIpcResponse> {
        handle_request(
            queue,
            reply_cap,
            size_of::<ProcdIpcRequest>(),
            request,
            request.pid,
            request.tid,
        )
    }

    #[test]
    fn child_request_is_parked_until_last_fork_owner_drops() {
        let (parent, child) = (7_201, 7_202);
        let queue = leaked_queue();
        let mut sigaction = request_for(PROCD_OP_RT_SIGACTION, child, parent);
        sigaction.arg0 = 10;
        sigaction.flags = 0x1;
        sigaction.payload_len = LINUX_SIGACTION_SIZE as u32;
        let first = ForkInFlight::begin(parent);
        let last = ForkInFlight::begin(parent);
        assert!(submit(queue, &sigaction, 1).is_none());
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
        drop(first);
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
        drop(last);
        assert!(PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
    }

    #[test]
    fn inheritance_parking_is_bounded_and_other_parents_still_run() {
        let parent = 7_221;
        let queue = leaked_queue();
        let fork = ForkInFlight::begin(parent);
        let mut request = request_for(PROCD_OP_RT_SIGACTION, 7_222, parent);
        request.arg0 = 10;
        request.flags = 2;
        for cap in 1..=INHERIT_PARKED_LIMIT {
            assert!(submit(queue, &request, cap as u64).is_none());
        }
        let refused = submit(queue, &request, 100).unwrap();
        assert_eq!(refused.not_accepted_reason(), Some(PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL));
        let independent = request_for(PROCD_OP_WAIT4, 7_223, 0);
        assert!(submit(queue, &independent, 101).is_some());
        drop(fork);
    }

    #[test]
    fn expired_parked_child_request_has_no_side_effect() {
        let (parent, child) = (7_211, 7_212);
        let queue = leaked_queue();
        let mut request = request_for(PROCD_OP_RT_SIGACTION, child, parent);
        request.arg0 = 10;
        request.flags = 1;
        request.payload_len = LINUX_SIGACTION_SIZE as u32;
        let fork = ForkInFlight::begin(parent);
        assert!(submit(queue, &request, 2).is_none());
        FORKS.lock().parked.iter_mut().find(|job| job.request.pid == child)
            .expect("child waiting for inheritance").deadline = AbsoluteDeadline::at(0);
        drop(fork);
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
    }

    #[test]
    fn a_failed_first_executor_refuses_unstarted_jobs_without_waiting_for_another_call() {
        let queue = leaked_queue();
        let exec = request_for(PROCD_OP_EXECVE, 7_320, 0);
        assert!(submit(queue, &exec, 301).is_none());
        assert!(submit(queue, &exec, 302).is_none());
        refuse_unstarted_jobs_if_unstaffed(queue, || true, |_, _| panic!("live executor"));
        let mut replied = alloc::vec::Vec::new();
        refuse_unstarted_jobs_if_unstaffed(queue, || false, |job, response| {
            assert_eq!(response.not_accepted_reason(), Some(PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL));
            assert_eq!(response.op, PROCD_OP_EXECVE);
            replied.push(job.reply_cap);
        });
        assert_eq!(replied, [301, 302]);
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn a_full_slow_queue_refuses_slow_requests_while_short_requests_are_served() {
        let queue = leaked_queue();
        let fork = |pid| {
            let mut request = request_for(PROCD_OP_FORK, pid, 0);
            request.arg0 = 17;
            request
        };
        // Accepted SLOW requests are handed off: the receiver sends no reply.
        for index in 0..admission::SLOW_QUEUE_DEPTH {
            assert!(submit(queue, &fork(7_300 + u64::from(index)), 100 + u64::from(index)).is_none());
        }
        let refused = submit(queue, &fork(7_310), 200).expect("the next one is refused");
        assert_eq!(refused.not_accepted_reason(), Some(PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL));
        let exec = request_for(PROCD_OP_EXECVE, 7_311, 0);
        let refused = submit(queue, &exec, 201).expect("exec is refused too");
        assert_eq!(refused.not_accepted_reason(), Some(PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL));
        // SHORT work is still answered at full SLOW occupancy.
        let mut sigaction = request_for(PROCD_OP_RT_SIGACTION, 7_312, 0);
        sigaction.arg0 = 10;
        let served = submit(queue, &sigaction, 202).expect("short answered");
        assert_eq!((served.status, served.not_accepted_reason()), (0, None));
        // An invalid fork plan is answered EINVAL without consuming a slot.
        let mut bad = fork(7_313);
        bad.arg0 = 0xdead_0000;
        assert_eq!(submit(queue, &bad, 203).expect("invalid").status, EINVAL);
        // Each queued job kept exactly its own reply capability and sender.
        for index in 0..admission::SLOW_QUEUE_DEPTH {
            let job = queue.pop().expect("queued");
            assert_eq!(job.reply_cap, 100 + u64::from(index));
            assert_eq!(job.request.pid, 7_300 + u64::from(index));
        }
        assert!(queue.pop().is_none());
    }

    #[test]
    fn a_job_that_outlived_its_budget_is_dropped_before_any_side_effect() {
        let queue = leaked_queue();
        let parent = 7_401;
        let mut request = request_for(PROCD_OP_FORK, parent, 0);
        request.arg0 = 17;
        request.budget_ms = 1;
        assert!(submit(queue, &request, 300).is_none());
        let mut job = queue.pop().expect("queued");
        // The caller's one-millisecond budget has ended by the time an
        // executor starts the job.
        job.deadline = AbsoluteDeadline::after(0, 1);
        let before = admission::STATS.expired_in_queue.load(core::sync::atomic::Ordering::Relaxed);
        let reply = run_slow_job(&job);
        assert_eq!(reply.not_accepted_reason(), Some(PROCD_NOT_ACCEPTED_QUEUE_EXPIRED));
        assert_eq!(
            admission::STATS.expired_in_queue.load(core::sync::atomic::Ordering::Relaxed),
            before + 1
        );
        assert!(!parent_is_forking(parent), "no fork was started");
    }

    #[test]
    fn exec_worker_passes_the_exact_deadline_after_queue_and_fractional_ms() {
        let start = 50 * NANOS_PER_MILLI;
        let admitted_end = start + 250 * NANOS_PER_MILLI + 37;
        for op in [PROCD_OP_EXECVE, PROCD_OP_EXECVEAT] {
            let job = SlowJob {
                reply_cap: 4,
                deadline: AbsoluteDeadline::after(start, admitted_end - start),
                request: ProcdIpcRequest {
                    budget_ms: 500,
                    deadline_ns: admitted_end + NANOS_PER_MILLI,
                    ..request_for(op, 7_451, 0)
                },
            };
            // One nanosecond remains. Converting this to a millisecond
            // timeout and rebasing would give the loader almost 1 ms extra.
            let reply = run_slow_job_at(&job, admitted_end - 1, |original, deadline, reply| {
                assert!(core::ptr::eq(original, &job.request));
                assert_eq!(deadline.start_ns(), start);
                assert_eq!(deadline.end_ns(), admitted_end);
                reply.result = 19;
            });
            assert_eq!((reply.op, reply.result), (op, 19));
        }
    }

    #[test]
    fn the_budget_the_caller_sends_bounds_the_job_deadline() {
        let queue = leaked_queue();
        let mut request = request_for(PROCD_OP_EXECVE, 7_501, 0);
        request.budget_ms = 250;
        assert!(submit(queue, &request, 1).is_none());
        let job = queue.pop().expect("queued");
        assert_eq!(job.deadline.end_ns() - job.deadline.start_ns(), 250 * NANOS_PER_MILLI);
        request.budget_ms = 0;
        assert!(submit(queue, &request, 2).is_none());
        let job = queue.pop().expect("queued");
        assert_eq!(
            job.deadline.end_ns() - job.deadline.start_ns(),
            rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS * NANOS_PER_MILLI
        );
        // A wire deadline can only shorten the budget, never be renewed by
        // receive-to-enqueue time.
        request.deadline_ns = rustos_svc_runtime::syscall::monotonic_nanos() + 500 * NANOS_PER_MILLI;
        assert!(submit(queue, &request, 3).is_none());
        assert_eq!(queue.pop().unwrap().deadline.end_ns(), request.deadline_ns);
        // A budget beyond the hard limit is malformed.
        request.budget_ms = 1_000_000;
        assert_eq!(submit(queue, &request, 3).expect("invalid").status, EINVAL);
    }

    #[test]
    fn cancelled_fork_drops_late_inheritance_but_not_a_refusal_epoch() {
        let epoch = u32::MAX - 411;
        let child = u64::from(epoch);
        PROCESS_SIGNAL_POLICY.lock().insert(child, ProcessSignalPolicy::default());
        THREAD_SIGNAL_POLICY.lock().insert((child, child), ThreadSignalPolicy::default());
        let mut reply = ProcdIpcResponse::not_accepted(
            PROCD_OP_FORK, PROCD_NOT_ACCEPTED_QUEUE_EXPIRED, epoch,
        );
        discard_undelivered_fork(&reply);
        assert!(PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
        reply.status = 0;
        reply.op = PROCD_OP_EXECVE;
        discard_undelivered_fork(&reply);
        assert!(PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
        reply.op = PROCD_OP_FORK;
        reply.result = child as i64;
        discard_undelivered_fork(&reply);
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(child, child)));
    }

    #[test]
    fn fork_replaces_stale_child_pid_policy() {
        let (parent, child) = (u64::MAX - 10, u64::MAX - 11);
        PROCESS_SIGNAL_POLICY.lock().insert(child, ProcessSignalPolicy::default());
        THREAD_SIGNAL_POLICY.lock().insert((child, 100), ThreadSignalPolicy::default());
        inherit_signal_policy_after_fork(parent, parent, child, 0);
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&child));
        assert!(THREAD_SIGNAL_POLICY.lock().keys().all(|(pid, _)| *pid != child));
    }

    fn lifecycle_event(event: u16, pid: u64, tid: u64) -> LifecycleEventWire {
        LifecycleEventWire {
            event,
            pid,
            tid,
            ..LifecycleEventWire::default()
        }
    }

    #[test]
    fn execveat_flags_distinguish_undefined_bits_from_unimplemented_ones() {
        assert_eq!(execveat_flags_refusal(0), None);
        assert_eq!(execveat_flags_refusal(0x1000), Some(ENOSYS));
        assert_eq!(execveat_flags_refusal(0x100 | 0x1000), Some(ENOSYS));
        assert_eq!(execveat_flags_refusal(0x2), Some(EINVAL));
        assert_eq!(execveat_flags_refusal(0x1000 | 0x4), Some(EINVAL));
    }

    #[test]
    fn thread_exit_frees_only_that_thread() {
        let pid = u64::MAX - 20;
        // Entries own a sigaltstack so a concurrent loss-marker test, which
        // prunes the shared map, cannot remove them.
        let mut state = ThreadSignalPolicy::default();
        state.sigaltstack_size = 0x4000;
        {
            let mut threads = THREAD_SIGNAL_POLICY.lock();
            threads.insert((pid, 1), state);
            threads.insert((pid, 2), state);
        }
        PROCESS_SIGNAL_POLICY.lock().insert(pid, ProcessSignalPolicy::default());
        apply_lifecycle_event(&lifecycle_event(LIFECYCLE_EVENT_THREAD_EXIT, pid, 2));
        let threads = THREAD_SIGNAL_POLICY.lock();
        assert!(threads.contains_key(&(pid, 1)));
        assert!(!threads.contains_key(&(pid, 2)));
        assert!(PROCESS_SIGNAL_POLICY.lock().contains_key(&pid));
        drop(threads);
        apply_lifecycle_event(&lifecycle_event(LIFECYCLE_EVENT_EXIT, pid, 0));
        assert!(THREAD_SIGNAL_POLICY.lock().keys().all(|(entry, _)| *entry != pid));
    }

    #[test]
    fn lost_thread_exit_keeps_only_state_the_kernel_cannot_resupply() {
        let pid = u64::MAX - 21;
        let mut with_stack = ThreadSignalPolicy::default();
        with_stack.sigaltstack_sp = 0x7000;
        with_stack.sigaltstack_size = 0x4000;
        {
            let mut threads = THREAD_SIGNAL_POLICY.lock();
            threads.insert((pid, 1), ThreadSignalPolicy::default());
            threads.insert((pid, 2), with_stack);
        }
        apply_lifecycle_event(&lifecycle_event(LIFECYCLE_EVENT_THREAD_EXIT_LOST, 0, 0));
        let threads = THREAD_SIGNAL_POLICY.lock();
        assert!(!threads.contains_key(&(pid, 1)));
        assert!(threads.contains_key(&(pid, 2)));
    }

    #[test]
    fn select_signal_invalid_event_flags_use_positive_errno() {
        let mut request = ProcdIpcRequest::default();
        request.pid = u64::MAX;
        request.tid = u64::MAX;
        request.arg0 = 1 << (SIGCHLD - 1);
        request.arg1 = 1 << 32;
        let mut response = ProcdIpcResponse::default();
        handle_select_signal(&request, &mut response);
        assert_eq!(response.status, EINVAL);
    }

    #[test]
    fn select_signal_keeps_sigchld_causes_out_of_another_signals_reply() {
        let mut request = ProcdIpcRequest {
            pid: u64::MAX - 29,
            tid: u64::MAX - 29,
            arg0: signal_bit(SIGCHLD).unwrap() | signal_bit(SIGKILL).unwrap(),
            arg1: u64::from(rustos_user_abi::syscall::PROCD_SIGCHLD_EVENT_EXIT),
            ..ProcdIpcRequest::default()
        };
        let mut response = ProcdIpcResponse::default();
        handle_select_signal(&request, &mut response);
        assert_eq!(response.status, 0);
        assert_eq!(response.signal, SIGKILL as u16);
        assert_eq!(response.reserved0, 0);
        request.arg0 = signal_bit(SIGCHLD).unwrap();
        let mut response = ProcdIpcResponse::default();
        handle_select_signal(&request, &mut response);
        assert_eq!(response.status, 0);
        assert_eq!(response.signal, SIGCHLD as u16);
        assert_eq!(response.reserved0, request.arg1 as u32);
    }

    #[test]
    fn select_signal_zero_pending_skips_thread_policy_allocation() {
        let pid = u64::MAX - 30;
        let mut request = ProcdIpcRequest::default();
        request.pid = pid;
        request.tid = pid;
        request.arg0 = 0;
        let mut response = ProcdIpcResponse::default();
        handle_select_signal(&request, &mut response);
        assert_eq!(response.action, PROCD_SELECT_SIGNAL_NONE);
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, pid)));
    }

    #[test]
    fn invalid_signal_ops_do_not_allocate_policy_entries() {
        let pid = u64::MAX - 31;
        let mut sigact_req = ProcdIpcRequest::default();
        sigact_req.pid = pid;
        sigact_req.tid = pid;
        sigact_req.arg0 = SIGKILL as u64;
        sigact_req.flags = 0x1;
        sigact_req.payload_len = LINUX_SIGACTION_SIZE as u32;
        let mut resp = ProcdIpcResponse::default();
        handle_rt_sigaction(&sigact_req, &mut resp);
        assert_eq!(resp.status, EINVAL);
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&pid));

        let mut mask_req = ProcdIpcRequest::default();
        mask_req.pid = pid;
        mask_req.tid = pid;
        mask_req.arg0 = 99;
        mask_req.flags = 0x1;
        mask_req.payload_len = 8;
        let mut mask_resp = ProcdIpcResponse::default();
        handle_rt_sigprocmask(&mask_req, &mut mask_resp);
        assert_eq!(mask_resp.status, EINVAL);
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, pid)));
    }
    #[test]
    fn pure_signal_queries_do_not_allocate_policy_entries() {
        let pid = u64::MAX - 40;
        let mut act = ProcdIpcRequest::default();
        act.pid = pid;
        act.tid = pid;
        act.arg0 = 2;
        act.flags = 0x2;
        let mut resp = ProcdIpcResponse::default();
        handle_rt_sigaction(&act, &mut resp);
        assert_eq!(resp.status, 0);
        assert_eq!(resp.payload_len as usize, LINUX_SIGACTION_SIZE);
        assert!(!PROCESS_SIGNAL_POLICY.lock().contains_key(&pid));

        let mut mask = ProcdIpcRequest::default();
        mask.pid = pid;
        mask.tid = pid;
        mask.flags = 0x2;
        mask.arg5 = 0b100;
        let mut mresp = ProcdIpcResponse::default();
        handle_rt_sigprocmask(&mask, &mut mresp);
        assert_eq!(mresp.payload_len, 8);
        assert_eq!(read_u64(&mresp.payload[..8], 0), 0b100);
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, pid)));

        let mut stack = ProcdIpcRequest::default();
        stack.pid = pid;
        stack.tid = pid;
        stack.flags = 1;
        copy_request_payload(&mut stack, &SigaltstackRequest::default());
        let mut sresp = ProcdIpcResponse::default();
        handle_sigaltstack(&stack, &mut sresp);
        assert_eq!(sresp.status, 0);
        let old = read_unaligned::<SigaltstackResponse>(&sresp.payload);
        assert_eq!(old.old_ss_flags, SS_DISABLE);
        assert_eq!(old.old_ss_size, 0);
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, pid)));
    }

    #[test]
    fn signal_selection_uses_the_current_seed_without_creating_a_cache_entry() {
        let pid = u64::MAX - 70;
        let mut request = ProcdIpcRequest {
            pid, tid: pid, arg0: 0b100, arg5: 0b100,
            ..ProcdIpcRequest::default()
        };
        let mut response = ProcdIpcResponse::default();
        handle_select_signal(&request, &mut response);
        assert_eq!(response.action, PROCD_SELECT_SIGNAL_NONE);
        request.arg5 = 0;
        handle_select_signal(&request, &mut response);
        assert_eq!(response.signal, 3);
        assert_eq!(response.action, PROCD_SELECT_SIGNAL_TERMINATE);
        request.arg1 = 1;
        handle_select_signal(&request, &mut response);
        assert_eq!(response.status, EINVAL);
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, pid)));
    }

    #[test]
    fn exec_without_cached_thread_state_does_not_shadow_the_kernel_mask() {
        let pid = u64::MAX - 72;
        reset_signal_policy_after_exec(pid, pid);
        let request = ProcdIpcRequest {
            pid, tid: pid, flags: 0x2, arg5: 0b100,
            ..ProcdIpcRequest::default()
        };
        let mut response = ProcdIpcResponse::default();
        handle_rt_sigprocmask(&request, &mut response);
        assert_eq!(read_u64(&response.payload, 0), 0b100);
        assert!(!THREAD_SIGNAL_POLICY.lock().contains_key(&(pid, pid)));
    }

    #[test]
    fn valid_process_fork_plan_admits_vfork_with_clear_sighand_and_tids() {
        const CLONE_VM: u64 = 0x0000_0100;
        const CLONE_VFORK: u64 = 0x0000_4000;
        const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
        const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
        const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
        const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
        let ptr = LINUX_USER_SPACE_BASE + 0x2000;

        let mut req = ProcdIpcRequest::default();
        req.arg0 = CLONE_VM
            | CLONE_VFORK
            | CLONE_CLEAR_SIGHAND
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_SETTID
            | CLONE_CHILD_CLEARTID
            | (SIGCHLD as u64);
        req.arg1 = ptr;
        req.arg2 = ptr + 8;
        req.arg3 = ptr + 16;
        assert!(valid_process_fork_plan(&req));

        // Zero stack/exit signal is valid for vfork().
        let mut bare_vfork = ProcdIpcRequest::default();
        bare_vfork.arg0 = CLONE_VM | CLONE_VFORK | (SIGCHLD as u64);
        assert!(valid_process_fork_plan(&bare_vfork));

        // CLONE_VM without CLONE_VFORK or vice versa must be refused.
        req.arg0 = CLONE_VM | (SIGCHLD as u64);
        assert!(!valid_process_fork_plan(&req));
        req.arg0 = CLONE_VFORK | (SIGCHLD as u64);
        assert!(!valid_process_fork_plan(&req));
        // CLONE_PARENT_SETTID requires an in-range pointer.
        req.arg0 = CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID;
        req.arg2 = 0;
        assert!(!valid_process_fork_plan(&req));
    }

    #[test]
    fn clear_sighand_fork_resets_caught_handlers_but_keeps_sig_ign() {
        const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
        let (parent, child) = (u64::MAX - 50, u64::MAX - 51);
        let mut policy = ProcessSignalPolicy::default();
        policy.sigactions[2] = LinuxSigAction {
            handler: 0x401000,
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        policy.sigactions[13] = LinuxSigAction {
            handler: 1, // SIG_IGN
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        PROCESS_SIGNAL_POLICY.lock().insert(parent, policy);
        inherit_signal_policy_after_fork(parent, parent, child, CLONE_CLEAR_SIGHAND);
        let processes = PROCESS_SIGNAL_POLICY.lock();
        let child_policy = processes.get(&child).expect("child policy");
        assert_eq!(child_policy.sigactions[2].handler, 0);
        assert_eq!(child_policy.sigactions[13].handler, 1);
    }

    #[test]
    fn reset_signal_policy_after_exec_preserves_mask_on_calling_tid() {
        let pid = u64::MAX - 60;
        let tid = pid + 1;
        {
            let mut threads = THREAD_SIGNAL_POLICY.lock();
            threads.insert(
                (pid, tid),
                ThreadSignalPolicy {
                    signal_mask: 0x55,
                    sigaltstack_sp: 0x8000,
                    sigaltstack_size: 0x4000,
                    sigaltstack_flags: 0,
                },
            );
            threads.insert((pid, pid), ThreadSignalPolicy::default());
        }
        reset_signal_policy_after_exec(pid, tid);
        let threads = THREAD_SIGNAL_POLICY.lock();
        let state = threads.get(&(pid, tid)).expect("exec tid policy");
        assert_eq!(state.signal_mask, 0x55);
        assert_eq!(state.sigaltstack_sp, 0);
        assert!(!threads.contains_key(&(pid, pid)));
    }

    #[test]
    fn sigaltstack_rejects_disable_combined_with_autodisarm() {
        let mut req = ProcdIpcRequest::default();
        req.pid = u64::MAX - 61;
        req.tid = req.pid;
        let extra = SigaltstackRequest {
            has_new: 1,
            new_ss_flags: SS_DISABLE | SS_AUTODISARM,
            new_ss_sp: 0,
            new_ss_size: 0,
            ..SigaltstackRequest::default()
        };
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&extra as *const SigaltstackRequest).cast::<u8>(),
                size_of::<SigaltstackRequest>(),
            )
        };
        req.payload[..bytes.len()].copy_from_slice(bytes);
        req.payload_len = bytes.len() as u32;
        let mut resp = ProcdIpcResponse::default();
        handle_sigaltstack(&req, &mut resp);
        assert_eq!(resp.status, EINVAL);
    }

    #[test]
    fn inline_fork_succeeds_defers_on_would_block_and_skips_when_busy_or_tight() {
        let queue = leaked_queue();
        let parent = 7_901;
        let child = 7_902;
        let mut policy = ProcessSignalPolicy::default();
        policy.sigactions[10].handler = 0x5000;
        PROCESS_SIGNAL_POLICY.lock().insert(parent, policy);

        let mut req = request_for(PROCD_OP_FORK, parent, 0);
        req.arg0 = SIGCHLD as u64;
        let now = 100 * NANOS_PER_MILLI;
        let roomy = AbsoluteDeadline::after(now, 50 * NANOS_PER_MILLI);
        let tight = AbsoluteDeadline::after(now, NANOS_PER_MILLI);

        // Tight deadline skips inline execution without invoking the broker.
        let outcome = try_fork_inline_inner(queue, &req, 10, tight, now, |_| {
            panic!("tight deadline must not invoke broker inline");
        });
        assert!(matches!(outcome, InlineForkOutcome::NotAttempted));

        // Busy parent skips inline execution without invoking the broker.
        let active = ForkInFlight::begin(parent);
        let outcome = try_fork_inline_inner(queue, &req, 10, roomy, now, |_| {
            panic!("already-forking parent must not run inline");
        });
        assert!(matches!(outcome, InlineForkOutcome::NotAttempted));
        drop(active);

        // WOULD_BLOCK sets the nonblocking flag, enqueues once, and leaves no
        // lingering in-flight guard or inherited policy.
        let epoch_before = fork_completion_epoch();
        let mut saw_flag = false;
        let outcome = try_fork_inline_inner(queue, &req, 11, roomy, now, |args| {
            saw_flag = args.flags == PROC_FORK_FLAG_NONBLOCKING;
            -(PROC_FORK_STATUS_WOULD_BLOCK as i64)
        });
        assert!(saw_flag);
        assert!(matches!(outcome, InlineForkOutcome::Queued));
        assert!(!parent_is_forking(parent));
        assert_eq!(fork_completion_epoch(), epoch_before);
        assert_eq!(queue.len(), 1);
        let queued = queue.pop().expect("deferred job queued once");
        assert_eq!(queued.reply_cap, 11);
        assert_eq!(queue.len(), 0);

        // Successful inline fork inherits signal policy and clears in-flight.
        let outcome = try_fork_inline_inner(queue, &req, 12, roomy, now, |args| {
            assert_eq!(args.flags, PROC_FORK_FLAG_NONBLOCKING);
            assert_eq!(args.reply_cap, 12);
            child as i64
        });
        match outcome {
            InlineForkOutcome::Replied(resp) => {
                assert_eq!((resp.op, resp.status, resp.result), (PROCD_OP_FORK, 0, child as i64));
            }
            _ => panic!("expected inline reply"),
        }
        assert!(!parent_is_forking(parent));
        assert_eq!(PROCESS_SIGNAL_POLICY.lock()[&child].sigactions[10].handler, 0x5000);
        PROCESS_SIGNAL_POLICY.lock().remove(&parent);
        PROCESS_SIGNAL_POLICY.lock().remove(&child);
    }
}
