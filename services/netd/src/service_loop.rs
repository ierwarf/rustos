//! Service entry: health worker, request-worker pool, INET readiness worker, receive loop and reply publication.

use super::*;

/// Creates and registers the service endpoint, then serves it forever.
pub(super) fn run() {
    debug_line("netd: service start");
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(size_of::<NetdIpcRequest>() as u64, 0);
    if endpoint < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "netd: endpoint create failed errno={}",
            -endpoint
        );
        return;
    }

    // Registration atomically retires predecessor transport authority before
    // publishing the rootd-authorized owner. A pre-registration packet-broker
    // call cannot hold NetPolicy; a post-registration reset races new work.
    let register =
        rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_NETD, endpoint as u64);
    if register < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "netd: endpoint register failed errno={}",
            -register
        );
        return;
    }

    debug_line("netd: network policy endpoint registered");
    if let Err(error)=start_service_health_worker() {
        debug_line(&format!("netd: heartbeat worker creation failed error={error}"));
        return;
    }
    serve(endpoint as u64);
}

/// Own health proof independently of socket traffic. Slow rootd control IPC
/// cannot be allowed to wait for a NetState, poll-waiter or deferred-reply lock.
pub(super) fn start_service_health_worker()->Result<(),std::io::Error>{
    thread::Builder::new()
        .name("netd-health".into())
        .spawn(||{
            let mut health=rustos_svc_runtime::heartbeat::Heartbeat::new(IPC_SERVICE_NETD);
            loop {
                let now=rustos_svc_runtime::syscall::monotonic_nanos();
                let _=health.poll(now);
                // timing(heartbeat): watchdog liveness proof at a fixed cadence independent of socket traffic
                thread::sleep(Duration::from_millis(1_000));
            }
        }).map(|_|())
}

pub(super) fn serve(endpoint: u64) {
    start_blocking_workers();
    for worker_index in 1..NETD_REQUEST_WORKERS {
        let name = format!("netd-rpc-{worker_index}");
        if let Err(error) = thread::Builder::new()
            .name(name)
            .spawn(move || serve_request_loop(endpoint, false))
        {
            debug_line(&format!(
                "netd: request worker unavailable index={worker_index} error={error}"
            ));
        }
    }
    // This thread owns the INET stack's turn loop (see `serve_request_loop`).
    become_stack_owner(endpoint);
    serve_request_loop(endpoint, true);
}

/// Only an explicitly polling-only attachment gets a polling cadence. The
/// minimum protocol delay prevents an expired timer from turning into a spin.
fn readiness_wait(
    ring_has_more: bool,
    timer: Option<Duration>,
    polling_only: bool,
) -> Option<Duration> {
    // timing(pace): floor an expired protocol timer to avoid empty turns.
    const TIMER_FLOOR: Duration = Duration::from_millis(1);
    if ring_has_more {
        Some(Duration::ZERO)
    } else if polling_only {
        Some(timer.unwrap_or(PACKET_POLLING_ONLY_CADENCE).min(PACKET_POLLING_ONLY_CADENCE).max(TIMER_FLOOR))
    } else {
        timer.map(|d| d.max(TIMER_FLOOR))
    }
}

/// Drain one bounded turn, then return the absolute clock sample used for
/// both the protocol and close timers. The owner is the only ring consumer.
fn run_readiness_turn() -> (BudgetOutcome, Option<Duration>, bool, StdInstant) {
    let mut state = lock_net_state_quiet();
    // Deferred FINs exist even in builds without an application stream ring.
    let (_, more_tx_pre) = state.drain_stream_tx();
    let now = StdInstant::now();
    let smol = smol_instant_at(now);
    let consumer_ready = state.inet.is_some();
    let mut outcome = state.inet.as_mut().map_or(BudgetOutcome::IDLE, |stack| {
        stack.poll_owner_budget_at(INET_READINESS_POLL_BUDGET, now, smol)
    });
    let (rx_moved, wake_egress, more_rx) = if stream_tx::enabled() {
        state.drain_stream_rx()
    } else {
        (false, false, false)
    };
    let (tx_moved_post, more_tx_post) = state.drain_stream_tx();
    if wake_egress || tx_moved_post {
        if let Some(stack) = state.inet.as_mut() {
            outcome.tx_blocked |= stack.flush_stream_egress(smol);
        }
    }
    let (udp_moved, udp_refill) = state.drain_udp_rx();
    outcome.ingress |= rx_moved || udp_moved;
    outcome.exhausted |= udp_refill || ((more_tx_pre || more_tx_post || more_rx) && !outcome.tx_blocked);
    if stream_tx::enabled() {
        state.fuse_local_streams();
    }
    state.record_readiness_changes();
    // Egress after the stack pass (stream data, a reopened window's update)
    // reflects local segments into loopback; only an ingress pass delivers
    // them. No ring event or timer is due for them, so without another turn
    // they would wait for the idle backstop.
    if state.inet.as_ref().is_some_and(InetStack::loopback_pending) {
        outcome.exhausted |= !outcome.tx_blocked;
    }
    let timer = state.inet.as_mut().and_then(|stack| {
        let protocol = stack
            .iface
            .poll_delay(smol, &stack.sockets)
            .map(|d| Duration::from_millis(d.total_millis()));
        let closing = stack.closing_deadline();
        let deadline = closing.map(|d| d.saturating_duration_since(now));
        protocol.into_iter().chain(deadline).min()
    });
    drop(state);
    if outcome.ingress {
        // Segments adding bytes to an already readable socket change no
        // readiness bit; blocking callers also observe the state epoch.
        notify_state_waiters();
    }
    (outcome, timer, consumer_ready, now)
}

/// The stack owner's turn schedule. A turn is owed when work was published
/// since the last one, when a receive ended without a request (the stack's
/// timer expired or a notification arrived), or when the stack's own timer
/// elapsed. No turn is owed for time alone.
struct OwnerTurns {
    seq: u64,
    due: bool,
    wait: Option<Duration>,
    at: StdInstant,
    rx_mode: Option<packet_provider::PacketReceiveMode>,
    next_mode_probe: Option<StdInstant>,
    consumer_ready: bool,
    tx_blocked: bool,
}

impl OwnerTurns {
    fn new() -> Self {
        Self {
            seq: u64::MAX, due: true, wait: None, at: StdInstant::now(),
            rx_mode: None, next_mode_probe: None, consumer_ready: false, tx_blocked: false,
        }
    }

    fn uses_network_wait(&self) -> bool {
        self.consumer_ready && self.rx_mode == Some(packet_provider::PacketReceiveMode::Doorbell)
    }

    fn owed(&self) -> bool {
        self.due
            || inet_work_seq() != self.seq
            || self.wait.is_some_and(|wait| self.at.elapsed() >= wait)
    }

    fn run(&mut self) {
        // Snapshot before the turn: a publication racing it keeps the
        // sequence ahead and owes the next turn.
        self.seq = inet_work_seq();
        self.due = false;
        let (outcome, timer, consumer_ready, now) = run_readiness_turn();
        self.consumer_ready = consumer_ready;
        self.tx_blocked = outcome.tx_blocked;
        self.at = now;
        // The hardware mode is immutable once installed. Until then retry
        // at the discovery backstop, not on every concurrent request.
        if consumer_ready && self.rx_mode.is_none()
            && self.next_mode_probe.is_none_or(|deadline| now >= deadline)
        {
            self.rx_mode = packet_provider::packet_receive_mode().ok();
            self.next_mode_probe = Some(now + Duration::from_millis(NETD_MAX_IDLE_WAIT_MS));
        }
        self.wait = readiness_wait(outcome.exhausted, timer,
            consumer_ready && self.rx_mode == Some(packet_provider::PacketReceiveMode::PollingOnly));
    }

    /// Budget for the bounded receive: the stack's timer, or the backstop when
    /// it has none. The backstop is a safety net against a lost notification
    /// (the ABI has no unbounded receive that observes one), not a cadence:
    /// every producer notifies before it relies on it.
    fn receive_budget_ms(&self) -> u64 {
        // timing(backstop): bound on a lost endpoint notification only.
        self.wait.map_or(NETD_MAX_IDLE_WAIT_MS, |wait| {
            let remaining = wait.saturating_sub(self.at.elapsed());
            u64::try_from(remaining.as_nanos().div_ceil(1_000_000))
                .unwrap_or(u64::MAX)
                .min(NETD_MAX_IDLE_WAIT_MS)
        })
    }
}

/// Request receive loop. The `owner` thread also runs the INET stack's turn
/// (`run_readiness_turn`) on one wait point: it parks in a bounded receive on
/// the service endpoint. DVM RX, a request, a local endpoint notification and
/// the stack timer all end the same wait without a packet relay thread. Its own
/// state changes need no wake: it re-reads the stack work sequence before parking.
pub(super) fn serve_request_loop(endpoint: u64, owner: bool) {
    let mut request = NetdIpcRequest::default();
    let mut response = Box::new(NetdIpcResponse::default());
    let mut recv_backoff = RECV_BACKOFF;
    let mut turns = OwnerTurns::new();
    loop {
        service_local_poll_waiters();
        if owner && turns.owed() {
            turns.run();
        }
        // Admission requires the complete header plus exactly payload_len
        // bytes. Keep the unused payload tail initialized but untouched across
        // receives; deferred work owns its full copy. Clear op so a malformed
        // frame shorter than that field retains the original zero-op reply.
        request.op = 0;
        let mut reply_cap = 0_u64;
        let mut sender_pid = 0_u64;
        let mut sender_tid = 0_u64;
        // With nothing deferred this loop has exactly one event source and may
        // block on it indefinitely. With a poll deferred it has two, and the
        // second one is a deadline only this loop can honour.
        // timing(expiry): the bounded receive is the expiry timer of the
        // earliest deferred poll, not a poll of its condition.
        let local_budget_ms = next_local_poll_budget_ms();
        let idle_budget_ms = if owner {
            // The stack's own timer is a second deadline on this one wait.
            let stack_budget_ms = turns.receive_budget_ms();
            Some(local_budget_ms.map_or(stack_budget_ms, |local| local.min(stack_budget_ms)))
        } else {
            local_budget_ms
        };
        // Only the owner handles socket-ring backlog. Polling hardware still
        // needs the ring credit level in the endpoint arm/recheck protocol.
        let with_net = owner && (turns.uses_network_wait() || stream_tx::enabled() || udp_rx::enabled());
        let received = match idle_budget_ms {
            // Do not park when another stack turn is already owed. Give IPC
            // one chance first so continuous ring work cannot starve requests.
            None | Some(0) => {
                // SAFETY: the request and output storage stays live until return.
                unsafe { rustos_svc_runtime::syscall::syscall6(
                    if idle_budget_ms.is_none() { SYS_RUSTOS_IPC_RECV_WITH_SENDER }
                    else { rustos_user_abi::syscall::SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER },
                    endpoint,
                    (&mut request as *mut NetdIpcRequest) as u64,
                    size_of::<NetdIpcRequest>() as u64,
                    (&mut reply_cap as *mut u64) as u64,
                    (&mut sender_pid as *mut u64) as u64,
                    (&mut sender_tid as *mut u64) as u64,
                ) }
            }
            Some(budget_ms) => {
                let args = IpcRecvWithSenderArgs {
                    endpoint,
                    request_ptr: (&mut request as *mut NetdIpcRequest) as u64,
                    request_capacity: size_of::<NetdIpcRequest>() as u64,
                    reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                    sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                    sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
                };
                // With no TX token the stack cannot drain ingress. Parking
                // on RX backlog would spin; wait for the oldest staged frames
                // to become runnable, while still receiving IPC and timers.
                use rustos_user_abi::syscall::NET_RECV_WAIT_STREAM_TX_ONLY;
                let budget = budget_ms | if !with_net { 0 }
                    else if !turns.uses_network_wait() { NET_RECV_WAIT_STREAM_TX_ONLY }
                    else if turns.tx_blocked { NET_RECV_WAIT_TX_SPACE } else { 0 };
                // Keep raw errno: libc would turn progress/expiry EAGAIN
                // into a -1 transport failure and backoff.
                // SAFETY: the argument block and its outputs stay live until return.
                unsafe { rustos_svc_runtime::syscall::syscall2(
                    if with_net { SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED }
                    else { SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED },
                    (&args as *const IpcRecvWithSenderArgs) as u64,
                    budget,
                ) }
            }
        };
        let net_pending = with_net && received >= 0 && received as u64 & NET_RECV_EVENT_PENDING != 0;
        let received = if net_pending { received & !(NET_RECV_EVENT_PENDING as i64) } else { received };
        if owner {
            turns.due |= net_pending;
            if received == -(libc::EAGAIN as i64) {
                // Network progress, deadline or endpoint notification.
                turns.due = true;
            } else if received >= 0 && turns.owed() {
                // What the ring or a non-owner thread published since the last
                // turn is applied before the request reads or writes socket
                // state, so a request sees the stack as the doorbell left it.
                // This replaces the per-request poll the handlers used to do.
                turns.run();
            }
        }
        let served = service_received_request_into(
            ReceivedNetdRequest {
                result: received,
                request: &mut request,
                reply_cap,
                sender_pid,
                sender_tid,
            },
            &mut response,
            rustos_svc_runtime::syscall::monotonic_nanos,
            dispatch_admitted_request,
            reply_netd_response,
        );
        match served {
            ReceiveTurn::Retry => {
                // A bounded idle wait already spent its deadline; service its
                // deferred waiter now rather than adding another backoff.
                if idle_budget_ms.is_some() && received == -(libc::EAGAIN as i64) {
                    recv_backoff = RECV_BACKOFF;
                    continue;
                }
                // timing(backoff): a failed receive owns no request; back off
                // exponentially (1 ms doubling to RECV_BACKOFF_CAP) so a dead
                // endpoint cannot turn the receiver into a spin loop.
                thread::sleep(recv_backoff);
                recv_backoff = (recv_backoff * 2).min(RECV_BACKOFF_CAP);
            }
            ReceiveTurn::Deferred => {
                recv_backoff = RECV_BACKOFF;
                continue;
            }
            ReceiveTurn::Replied {
                status,
                poll_after_reply,
            } => {
                recv_backoff = RECV_BACKOFF;
                if status < 0 {
                    note_reply_failure(-status);
                }
                if poll_after_reply {
                    service_local_poll_waiters();
                }
            }
        }
    }
}

/// Accounts one failed reply. `EINVAL` from a response that passed the local
/// length check means the caller abandoned the call (see
/// `ABANDONED_REPLY_DIAGNOSTICS`); anything else is a real publication fault.
pub(super) fn note_reply_failure(errno: i64) {
    if errno == i64::from(libc::EINVAL) {
        ABANDONED_REPLY_DIAGNOSTICS.record("netd", "abandoned-caller ipc", errno);
    } else {
        REPLY_FAILURE_DIAGNOSTICS.record("netd", "ipc", errno);
    }
}

/// Publishes the one terminal reply of a detached request (blocking worker or
/// deferred poll) and accounts a rejection exactly like the receive loop does.
pub(super) fn publish_reply(reply_cap: u64, response: &NetdIpcResponse) -> i64 {
    let status = reply_netd_response(reply_cap, response);
    if status < 0 {
        note_reply_failure(-status);
    }
    status
}

#[cfg(test)]
mod startup_publication_tests {
    #[test]
    fn publication_does_not_require_a_preexisting_netpolicy_endpoint() {
        let source = include_str!("service_loop.rs");
        let start = source.split("pub(super) fn run()").nth(1)
            .and_then(|body| body.split("/// Own health proof").next())
            .expect("netd startup source");
        assert!(start.contains("register_service_endpoint(IPC_SERVICE_NETD"));
        assert!(!start.contains("call_packet_broker("),
            "startup must not require NetPolicy before registration or reset a published lease");
        // Runtime lease serialization is also exercised by kernel-io-manager's
        // netd_publication_serializes_reset_and_preserves_rejected_admission.

    }
}

pub(super) fn reply_netd_response(reply_cap: u64, response: &NetdIpcResponse) -> i64 {
    let Some(response_len) = NETD_IPC_RESPONSE_HEADER_SIZE
        .checked_add(response.payload_len as usize)
        .filter(|len| *len <= size_of::<NetdIpcResponse>())
    else {
        // Distinct from the kernel's EINVAL (abandoned reply capability).
        return -(libc::EMSGSIZE as i64);
    };
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (response as *const NetdIpcResponse) as u64,
        response_len as u64,
    )
}

#[cfg(test)]
mod owner_wait_tests {
    use super::*;

    #[test]
    fn drained_doorbell_waits_for_an_event_or_protocol_timer() {
        assert_eq!(readiness_wait(false, None, false), None);
        let timer = Duration::from_secs(3);
        assert_eq!(readiness_wait(false, Some(timer), false), Some(timer));
        assert_eq!(readiness_wait(true, Some(timer), false), Some(Duration::ZERO));
        assert_eq!(readiness_wait(false, Some(Duration::ZERO), false), Some(Duration::from_millis(1)));
    }

    #[test]
    fn only_declared_polling_uses_idle_cadence() {
        assert_eq!(readiness_wait(false, None, true), Some(PACKET_POLLING_ONLY_CADENCE));
        let timer = Duration::from_millis(3);
        assert_eq!(readiness_wait(false, Some(timer), true), Some(timer));
        let mut turns = OwnerTurns::new();
        turns.rx_mode = Some(packet_provider::PacketReceiveMode::Doorbell);
        assert!(!turns.uses_network_wait(), "an unconsumed ring must not wake the owner repeatedly");
        turns.consumer_ready = true;
        assert!(turns.uses_network_wait());
    }

    #[test]
    fn local_work_publication_wakes_the_worker_but_the_worker_guard_and_readers_do_not() {
        let epoch = inet_work_seq;
        {
            let state = lock_net_state();
            assert!(!state.will_publish_local_work(), "a read-only guard publishes no local work");
        }
        let before = epoch();
        {
            let mut state = lock_net_state();
            let _ = &mut *state;
            assert!(state.will_publish_local_work());
        }
        assert!(epoch() > before, "a mutating request must wake the worker");
        {
            let mut state = lock_net_state_quiet();
            let _ = &mut *state;
            assert!(!state.will_publish_local_work(), "the worker must not wake itself");
        }
    }
}
