//! Deferred netlink poll waiters and the pending-slot reservation counters shared with the worker pools.
//!
//! - **Owner:** `netd` owns the waiter queue and its global reservation counter.
//! - **Boundary:** Poll requests and their reply capabilities are untrusted until evaluated.
//! - **Lifecycle:** Reserve, defer with reply authority, service in serialized passes, reply once on ready/expiry/poison, release the reservation.
//! - **Concurrency:** Queue mutex plus a run/request flag pair that serializes passes so a commit during a pass is never missed.
//! - **Failure:** Queue poison drains into bounded `EIO` replies; expired waiters reply `ETIMEDOUT`.
//! - **Forbidden:** No waiter without a reservation, no second reply, no pass that can strand a requested rerun.
//! - **Evidence:** `local_socket_poll_tests`, `hardening_tests`, `netd-deferred-reply-lifecycle`, and the `netd-local-poll-detach-rerun` ring proof.

use super::*;
use local_poll_batch::LocalPollQueue;
use serialized_pass::has_pending_slots;

fn poll_deadline(waiter: &DeferredLocalPoll) -> u64 {
    waiter.request.deadline_ns
}

/// Milliseconds until the soonest deferred local poll must be answered, or
/// `None` when nothing is deferred.
///
/// # Why the service loop cannot block forever while this is `Some`
/// Queued and detached polls are answered by the serialized pass. Its
/// owner can be a blocking executor, not an IPC receiver, so detachment
/// must not erase the receive deadline while the endpoint is idle.
pub(super) fn next_local_poll_budget_ms() -> Option<u64> {
    if !has_pending_slots(&PENDING_LOCAL_POLLS) {
        return None;
    }
    let waiters = local_poll_waiters().lock().unwrap_or_else(PoisonError::into_inner);
    let earliest = waiters.deadline(poll_deadline)?;
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    Some(local_poll_budget_ms_for_deadline(earliest, now_ns))
}

pub(super) fn local_poll_budget_ms_for_deadline(earliest_ns: u64, now_ns: u64) -> u64 {
    // Round up and floor at one: the kernel rejects a zero budget, and a
    // deadline that has already passed still needs one pass to be answered.
    earliest_ns
        .saturating_sub(now_ns)
        .div_ceil(1_000_000)
        .clamp(1, NETD_MAX_IDLE_WAIT_MS)
}

fn local_poll_waiters() -> &'static Mutex<LocalPollQueue<DeferredLocalPoll>> {
    static WAITERS: OnceLock<Mutex<LocalPollQueue<DeferredLocalPoll>>> = OnceLock::new();
    WAITERS.get_or_init(|| Mutex::new(LocalPollQueue::new()))
}

pub(super) fn defer_local_poll_request(request: NetdIpcRequest, reply_cap: u64) -> Result<(), i32> {
    defer_local_poll_request_at(
        request,
        reply_cap,
        rustos_svc_runtime::syscall::monotonic_nanos(),
    )
}

pub(super) fn defer_local_poll_request_at(
    request: NetdIpcRequest,
    reply_cap: u64,
    now_ns: u64,
) -> Result<(), i32> {
    // Keep the expiry check ahead of the reservation so an old request cannot
    // exhaust the detached local-poll bound without receiving a reply.
    request_deadline_remaining_ns_at(&request, now_ns)?;
    let pid = request.pid;
    if !LOCAL_POLL_CLIENTS.reserve(pid, per_client_limit(MAX_PENDING_BLOCKING_REQUESTS)) {
        return Err(libc::EAGAIN);
    }
    if !reserve_pending_slot(&PENDING_LOCAL_POLLS, MAX_PENDING_BLOCKING_REQUESTS) {
        LOCAL_POLL_CLIENTS.release(pid);
        return Err(libc::EAGAIN);
    }
    let Ok(mut waiters) = local_poll_waiters().lock() else {
        release_pending_slot(&PENDING_LOCAL_POLLS);
        LOCAL_POLL_CLIENTS.release(pid);
        return Err(libc::EAGAIN);
    };
    waiters.push_back(DeferredLocalPoll {
        request: Box::new(request),
        reply_cap,
    });
    Ok(())
}

/// Local netlink state is owned by this service loop, so readiness can be
/// completed here without creating or waking an unrelated worker task. This
/// preserves the IPC reply handoff from netd directly to the waiting client.
///
/// # Lost-wakeup protocol
/// A pass takes the whole queue, evaluates it unlocked and re-queues the
/// still-waiting entries. A state change committed by another worker while a
/// pass is in flight would then find an empty queue and its own pass would see
/// nothing to wake; the entry re-queued afterwards would sleep until unrelated
/// traffic or its deadline. Passes are therefore serialized: a caller that finds
/// a pass running records a rerun request and returns, and the running pass
/// repeats until no request is outstanding, so every commit that precedes a
/// call is observed by a pass that starts after it.
pub(super) fn service_local_poll_waiters() {
    // The revision RMW after enrolment pairs with a readiness commit before
    // that publisher reaches this check. This is not a queue-length hint:
    // reserved and detached waiters still count until their terminal reply.
    if !has_pending_slots(&PENDING_LOCAL_POLLS) {
        return;
    }
    static PASS: SerializedPass = SerializedPass::new();
    PASS.run(service_local_poll_waiters_pass);
}

fn service_local_poll_waiters_pass() {
    let (mut pending, queue_poisoned) = take_deferred_queue(local_poll_waiters().lock(), poll_deadline);
    if pending.is_empty() {
        return;
    }

    // Visit exactly the detached batch once. Requeue live entries into its
    // existing allocation; appending behind the unvisited prefix preserves
    // FIFO without allocating a second deque on every readiness pass.
    local_poll_batch::service_batch(&mut pending, |waiter| {
        service_one_local_poll_waiter(
            waiter,
            queue_poisoned,
            rustos_svc_runtime::syscall::monotonic_nanos(),
            |reply_cap, response| {
                let _ = publish_reply(reply_cap, response);
            },
            |pid| release_local_poll_slot(pid),
        )
    });
    match local_poll_waiters().lock() {
        Ok(mut waiters) => {
            waiters.reattach(pending);
        }
        Err(poisoned) => {
            // Remove the detached deadline even on poison. Keep any new
            // queued arrivals for a later poison-drain pass.
            poisoned.into_inner().reattach(VecDeque::new());
            // The queue is no longer usable. Resolve every detached
            // request and release its reservation rather than leaking
            // reply capabilities or permanently exhausting admission.
            for waiter in pending {
                let response = NetdIpcResponse {
                    version: NETD_IPC_ABI_VERSION,
                    op: waiter.request.op,
                    status: libc::EIO,
                    ..NetdIpcResponse::default()
                };
                let _ = publish_reply(waiter.reply_cap, &response);
                release_local_poll_slot(waiter.request.pid);
            }
        }
    }
}

/// Returns a waiter only when it remains live.  All terminal paths invoke the
/// reply and reservation-release callbacks together, making a detached wait
/// incapable of leaking one half of its lifecycle transaction.
pub(super) fn service_one_local_poll_waiter<F, R>(
    waiter: DeferredLocalPoll,
    queue_poisoned: bool,
    now_ns: u64,
    reply: F,
    release: R,
) -> Option<DeferredLocalPoll>
where
    F: FnOnce(u64, &NetdIpcResponse),
    R: FnOnce(u64),
{
    let mut response = NetdIpcResponse {
        version: NETD_IPC_ABI_VERSION,
        op: waiter.request.op,
        ..NetdIpcResponse::default()
    };
    response.status = if queue_poisoned {
        libc::EIO
    } else if let Err(errno) = request_deadline_remaining_ns_at(&waiter.request, now_ns) {
        errno
    } else {
        handle_poll_socket(&waiter.request, &mut response)
    };
    if response.status == 0 && response.value == 0 {
        return Some(waiter);
    }
    if response.status == 0 {
        response.reserved1 = NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF;
    }
    reply(waiter.reply_cap, &response);
    release(waiter.request.pid);
    None
}

pub(super) fn take_deferred_queue<T>(
    locked: LockResult<MutexGuard<'_, LocalPollQueue<T>>>,
    deadline_of: impl Fn(&T) -> u64,
) -> (VecDeque<T>, bool) {
    let (mut waiters, poisoned) = match locked {
        Ok(waiters) => (waiters, false),
        Err(poisoned) => {
            // Rust poisoning reports that a previous owner unwound, not that
            // VecDeque memory is invalid. Drain the structurally valid queue
            // and fail every reserved request instead of leaking the global
            // bound and reply capabilities forever.
            (poisoned.into_inner(), true)
        }
    };
    (waiters.detach(deadline_of), poisoned)
}

pub(super) fn release_local_poll_slot(pid: u64) {
    release_pending_slot(&PENDING_LOCAL_POLLS);
    LOCAL_POLL_CLIENTS.release(pid);
}
