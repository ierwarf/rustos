//! Bounded worker pools for blocking INET I/O and charge-bearing socket lifecycle work.
//!
//! - **Owner:** `netd` owns both fixed pools; callers own only their absolute deadline.
//! - **Boundary:** Queued requests and their reply capabilities are untrusted client work until dispatched.
//! - **Lifecycle:** Reserve a pending slot, enqueue with the reply capability, run once or retry within the caller end, send exactly one terminal reply, release the slot.
//! - **Concurrency:** Queue mutex and atomic slot counters only; no `NetState` lock is held while sleeping between retries.
//! - **Failure:** Pool full or no worker: `EAGAIN` without reserving; expiry before provider entry replies `ETIMEDOUT`; a rejected reply is counted, never retried.
//! - **Forbidden:** No unbounded queue, thread-per-request fallback, refreshed deadline, or provider-gated socket creation on the blocking-I/O pool.
//! - **Evidence:** `hardening_tests`, `local_socket_poll_tests`, `netd-deferred-reply-lifecycle`.

use super::*;

/// One process may hold at most half of a pool's pending slots, so a single
/// client (or a runaway one) can never turn the whole pool into `EAGAIN` for
/// everyone else. This bounds admission, not worker time: a held worker is
/// still released by the request's own absolute deadline.
pub(super) fn per_client_limit(pool_limit: usize) -> usize {
    (pool_limit / 2).max(1)
}

impl BlockingRequestQueue {
    pub(super) fn new() -> Self {
        Self {
            requests: worker_queue::WorkerQueue::new(),
            clients: ClientSlots::new(),
        }
    }
}

impl ClientSlots {
    pub(super) const fn new() -> Self {
        Self {
            held: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn reserve(&self, pid: u64, limit: usize) -> bool {
        // A poisoned ledger still holds a structurally valid map; refusing
        // admission forever would be worse than trusting its counts.
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = held.entry(pid).or_insert(0);
        if *slot >= limit {
            return false;
        }
        *slot += 1;
        true
    }

    pub(super) fn release(&self, pid: u64) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        match held.get_mut(&pid) {
            Some(slot) if *slot > 1 => *slot -= 1,
            Some(_) => {
                held.remove(&pid);
            }
            None => debug_assert!(false, "client slot released without a reservation"),
        }
    }

    #[cfg(test)]
    pub(super) fn held_by(&self, pid: u64) -> usize {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.get(&pid).copied().unwrap_or(0)
    }
}

/// A blocked request waits for a state-epoch change with no service-local cap:
/// `capped_request_wait` still bounds the wait by the caller's absolute end.
pub(super) const WAIT_FOR_STATE_CHANGE: Duration = Duration::MAX;

pub(super) fn blocking_provider_started() {
    #[cfg(test)]
    {
        BLOCKING_PROVIDER_STARTS.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
pub(super) fn is_deferred_local_poll_request(request: &NetdIpcRequest) -> bool {
    request.op == SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
        && request.arg2 == NETD_POLL_MODE_WAIT
        && !inet_socket_exists(request.socket_token)
}

/// Provider-gated ICMP creation still runs on the lifecycle pool because
/// waiting for the authenticated packet provider may block. Ordinary TCP/UDP/
/// netlink `socket()` and `accept()` charge through the kernel-direct
/// NetPolicy broker op (`NET_BROKER_OP_JOB_SESSION_CHARGE`) without blocking
/// on `rootd`, so they execute inline on the RPC worker.
pub(super) fn is_accounting_request(request: &NetdIpcRequest) -> bool {
    request.op == SYSCALL_OFFLOAD_OP_LINUX_SOCKET
        && request.arg2 == libc::IPPROTO_ICMP as u64
}

pub(super) fn is_blocking_request(request: &NetdIpcRequest) -> bool {
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET && request.arg2 == NETD_POLL_MODE_WAIT {
        return inet_socket_exists(request.socket_token);
    }
    if request.status_flags & linux_abi::O_NONBLOCK != 0
        || request_msg_flags(request) & (linux_abi::MSG_DONTWAIT | libc::MSG_ERRQUEUE as u64) != 0
    {
        return false;
    }
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_CONNECT => {
            matches!(
                sockaddr_family(request),
                Some(family) if family == linux_abi::AF_INET || family == linux_abi::AF_INET6
            )
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
        | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
        | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => inet_socket_exists(request.socket_token),
        _ => false,
    }
}

/// Blocking data-path operations whose first attempt is safe to make on the
/// receiving thread: one attempt is exactly the nonblocking operation, and a
/// worker's first attempt after `EAGAIN` repeats it with no side effect lost.
/// CONNECT is not: a second `connect` reports `EALREADY` instead of waiting.
pub(super) fn blocking_request_tries_inline(request: &NetdIpcRequest) -> bool {
    matches!(
        request.op,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
            | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
    )
}

pub(super) fn blocking_request_queue() -> &'static BlockingRequestQueue {
    static QUEUE: OnceLock<BlockingRequestQueue> = OnceLock::new();
    QUEUE.get_or_init(BlockingRequestQueue::new)
}

pub(super) fn lifecycle_request_queue() -> &'static BlockingRequestQueue {
    static QUEUE: OnceLock<BlockingRequestQueue> = OnceLock::new();
    QUEUE.get_or_init(BlockingRequestQueue::new)
}

pub(super) fn start_lifecycle_workers() {
    for index in 0..LIFECYCLE_WORKER_COUNT {
        match thread::Builder::new()
            .name(format!("netd-lifecycle-{index}"))
            .spawn(|| {
                worker_loop(lifecycle_request_queue(), &PENDING_LIFECYCLE_REQUESTS);
            }) {
            Ok(_) => {
                // ORDERING: spawn produces pool availability that admission
                // consumes with Acquire before reserving a slot.
                ACTIVE_LIFECYCLE_WORKERS.fetch_add(1, Ordering::AcqRel);
            }
            Err(error) => debug_line(&format!(
                "netd: lifecycle worker unavailable index={index} error={error}"
            )),
        }
    }
}

/// Parks a charge-bearing lifecycle request on the dedicated pool. The reply
/// capability travels with it; the worker sends the one terminal reply.
pub(super) fn enqueue_lifecycle_request(
    request: NetdIpcRequest,
    reply_cap: u64,
) -> Result<(), i32> {
    enqueue_to_pool(
        lifecycle_request_queue(),
        &PENDING_LIFECYCLE_REQUESTS,
        MAX_PENDING_LIFECYCLE_REQUESTS,
        &ACTIVE_LIFECYCLE_WORKERS,
        request,
        reply_cap,
        rustos_svc_runtime::syscall::monotonic_nanos(),
    )
}

pub(super) fn start_blocking_workers() {
    start_lifecycle_workers();
    let mut last_error = None;
    for index in 0..BLOCKING_WORKER_COUNT {
        match thread::Builder::new()
            .name(format!("netd-wait-{index}"))
            .spawn(blocking_worker_loop)
        {
            Ok(_) => {
                // ORDERING: successful worker spawn produces an active-worker
                // count; queue-admission consumers require this AcqRel update
                // to be visible before they reserve a blocking request slot.
                ACTIVE_BLOCKING_WORKERS.fetch_add(1, Ordering::AcqRel);
            }
            Err(error) => last_error = Some(error),
        }
    }
    // ORDERING: worker-spawn increments produce pool availability; this
    // startup-status consumer acquires the count before reporting admission.
    let active = ACTIVE_BLOCKING_WORKERS.load(Ordering::Acquire);
    if active == 0 {
        debug_line(&format!(
            "netd: blocking worker pool unavailable error={}",
            last_error
                .as_ref()
                .map_or_else(|| "unknown".to_owned(), ToString::to_string)
        ));
    } else if let Some(error) = last_error {
        debug_line(&format!(
            "netd: blocking worker pool partially admitted active={} requested={} error={error}",
            active, BLOCKING_WORKER_COUNT,
        ));
    }
}

pub(super) fn enqueue_blocking_request(request: NetdIpcRequest, reply_cap: u64) -> Result<(), i32> {
    enqueue_blocking_request_at(
        request,
        reply_cap,
        rustos_svc_runtime::syscall::monotonic_nanos(),
    )
}

pub(super) fn enqueue_blocking_request_at(
    request: NetdIpcRequest,
    reply_cap: u64,
    now_ns: u64,
) -> Result<(), i32> {
    enqueue_to_pool(
        blocking_request_queue(),
        &PENDING_BLOCKING_REQUESTS,
        MAX_PENDING_BLOCKING_REQUESTS,
        &ACTIVE_BLOCKING_WORKERS,
        request,
        reply_cap,
        now_ns,
    )
}

pub(super) fn enqueue_to_pool(
    queue: &'static BlockingRequestQueue,
    pending_counter: &AtomicUsize,
    pending_limit: usize,
    active_workers: &AtomicUsize,
    request: NetdIpcRequest,
    reply_cap: u64,
    now_ns: u64,
) -> Result<(), i32> {
    // This check intentionally precedes all reservation and worker checks:
    // queued work may age out before it reaches a provider, and expiry must
    // not consume a scarce queue slot or hide behind worker availability.
    request_deadline_remaining_ns_at(&request, now_ns)?;
    // ORDERING: worker startup produces the active count; request admission
    // consumes it so a request cannot reserve queue capacity for an
    // unavailable worker pool.
    if active_workers.load(Ordering::Acquire) == 0 {
        return Err(libc::EAGAIN);
    }
    // The per-process share is taken before the pool slot so a process at its
    // share never consumes pool capacity it will have to give back.
    let pid = request.pid;
    if !queue
        .clients
        .reserve(pid, per_client_limit(pending_limit))
    {
        return Err(libc::EAGAIN);
    }
    // ORDERING: successful admission produces a reserved pending slot; worker
    // completion and rollback consume/release that slot, so AcqRel makes the
    // bounded-capacity decision linearizable against those releases.
    if !reserve_pending_slot(pending_counter, pending_limit) {
        queue.clients.release(pid);
        return Err(libc::EAGAIN);
    }
    if queue.requests.push(BlockingRequest { request: Box::new(request), reply_cap, enqueued_ns: now_ns }).is_err() {
        release_pending_slot(pending_counter);
        queue.clients.release(pid);
        return Err(libc::EAGAIN);
    }
    Ok(())
}

pub(super) fn blocking_worker_loop() {
    worker_loop(blocking_request_queue(), &PENDING_BLOCKING_REQUESTS)
}

pub(super) fn worker_loop(
    queue: &'static BlockingRequestQueue,
    pending_counter: &AtomicUsize,
) -> ! {
    loop {
        let job = queue.requests.pop();
        if socket_trace::ENABLED && is_accounting_request(&job.request) {
            socket_trace::begin(
                "create",
                job.request.deadline_ns.saturating_sub(
                    rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS * 1_000_000,
                ),
                job.enqueued_ns,
            );
        }
        let mut response = NetdIpcResponse {
            version: NETD_IPC_ABI_VERSION,
            op: job.request.op,
            ..NetdIpcResponse::default()
        };
        response.status = run_blocking_request(&job.request, &mut response, job.reply_cap);
        socket_trace::stamp("body");
        publish_reply(job.reply_cap, &response);
        socket_trace::end(response.status);
        service_local_poll_waiters();
        release_pending_slot(pending_counter);
        queue.clients.release(job.request.pid);
    }
}

pub(super) fn run_blocking_request(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> i32 {
    run_blocking_request_at(
        request,
        response,
        reply_cap,
        rustos_svc_runtime::syscall::monotonic_nanos(),
    )
}

pub(super) fn run_blocking_request_at(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
    now_ns: u64,
) -> i32 {
    // A worker owns a queued reply capability.  Do not enter a provider once
    // the caller's absolute deadline has elapsed; the worker still sends its
    // one terminal reply and releases its queue reservation in its loop.
    if let Err(errno) = request_deadline_remaining_ns_at(request, now_ns) {
        return errno;
    }
    blocking_provider_started();
    if is_accounting_request(request) {
        // Socket creation/accept publishes through this very reply capability and is
        // not retried: a second attempt would mint a second identity.
        return dispatch_request(request, response, reply_cap);
    }
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET {
        return wait_for_socket_readiness(request, response);
    }
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_CONNECT {
        let mut epoch = state_waiter_epoch();
        let mut status = handle_inet_connect(request);
        while status == libc::EINPROGRESS {
            if let Err(errno) = wait_state_within_request_deadline(epoch, request, WAIT_FOR_STATE_CHANGE) {
                return errno;
            }
            epoch = state_waiter_epoch();
            status = poll_inet_connect(request);
        }
        return status;
    }

    // Retry only when the state epoch moves (a readiness change, or ingress
    // that may have added bytes to a socket that was already readable) or the
    // caller's own deadline (or SO_RCVTIMEO / SO_SNDTIMEO) ends the wait. No
    // retry cadence exists: each iteration is caused by an event, so a flood of
    // events is bounded by the work it carries, not by an attempt count that
    // would hand a blocking caller a spurious EAGAIN.
    let io_timeout = socket_info::socket_io_timeout(request.socket_token, request.op);
    let io_deadline_ns = io_timeout.map(|d| {
        let ns = d.as_nanos().min(u128::from(u64::MAX)) as u64;
        now_ns.saturating_add(ns)
    });
    loop {
        if let Err(errno) = request_deadline_remaining_ns(request) {
            return errno;
        }
        let epoch = state_waiter_epoch();
        let status = dispatch_request(request, response, reply_cap);
        if status != libc::EAGAIN {
            return status;
        }
        let wait_cap = match io_deadline_ns {
            Some(end) => {
                let now = rustos_svc_runtime::syscall::monotonic_nanos();
                if now >= end {
                    return libc::EAGAIN;
                }
                Duration::from_nanos(end - now)
            }
            None => WAIT_FOR_STATE_CHANGE,
        };
        if let Err(errno) = wait_state_within_request_deadline(epoch, request, wait_cap) {
            return errno;
        }
    }
}
