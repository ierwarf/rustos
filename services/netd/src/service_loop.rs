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
                thread::sleep(Duration::from_millis(250));
            }
        }).map(|_|())
}

pub(super) fn serve(endpoint: u64) {
    start_blocking_workers();
    start_inet_readiness_worker();
    for worker_index in 1..NETD_REQUEST_WORKERS {
        let name = format!("netd-rpc-{worker_index}");
        if let Err(error) = thread::Builder::new()
            .name(name)
            .spawn(move || serve_request_loop(endpoint))
        {
            debug_line(&format!(
                "netd: request worker unavailable index={worker_index} error={error}"
            ));
        }
    }
    serve_request_loop(endpoint);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PacketRelayMode { Starting, Doorbell, Polling }

struct PacketRelay {
    pending: bool,
    mode: PacketRelayMode,
}

impl PacketRelay {
    fn acknowledge(&mut self, observed: bool) -> bool {
        if observed {
            self.pending = false;
            true
        } else {
            false
        }
    }
}

fn packet_relay() -> &'static (Mutex<PacketRelay>, Condvar) {
    static RELAY: OnceLock<(Mutex<PacketRelay>, Condvar)> = OnceLock::new();
    RELAY.get_or_init(|| (Mutex::new(PacketRelay { pending: false, mode: PacketRelayMode::Starting }), Condvar::new()))
}

pub(super) fn start_inet_readiness_worker() {
    for (name, entry) in [
        ("netd-packet-wait", packet_relay_loop as fn()),
        ("netd-inet-readiness", inet_readiness_worker_loop as fn()),
    ] {
        if let Err(error) = thread::Builder::new().name(name.to_owned()).spawn(entry) {
            debug_line(&format!("netd: {name} worker unavailable error={error}"));
            std::process::exit(134);
        }
    }
}

/// Result of one relay turn; every variant names the event that ends it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RelayOutcome {
    /// The ring is non-empty or the doorbell fired: wake the INET worker.
    Ready,
    /// The kernel declared a polling-only attachment. The worker owns the
    /// bounded polling cadence; the relay waits for an authority change.
    PollingOnly,
    /// No lease (or a revoked one): only a netd-published lease transition
    /// can change that, so wait on the authority epoch.
    AwaitAuthority,
    /// A failure no event reports: retry after `PACKET_RELAY_FAILURE_BACKOFF`.
    Backoff,
}

fn classify_relay_failure(errno: i32) -> RelayOutcome {
    match errno {
        libc::ENODEV | libc::ESTALE => RelayOutcome::AwaitAuthority,
        _ => RelayOutcome::Backoff,
    }
}

/// One declare-then-wait step. `declared` caches the kernel's mode declaration
/// until a failure or authority change invalidates it. A wait that reports
/// `EOPNOTSUPP` after a doorbell declaration is a kernel/relay contradiction
/// and fails closed as a backoff, never as silent polling.
fn relay_turn(
    declared: &mut bool,
    probe: impl FnOnce() -> Result<packet_provider::PacketReceiveMode, i32>,
    publish_mode: impl FnOnce(PacketRelayMode),
    wait: impl FnOnce() -> Result<(), i32>,
) -> RelayOutcome {
    if !*declared {
        match probe() {
            Ok(packet_provider::PacketReceiveMode::PollingOnly) => {
                publish_mode(PacketRelayMode::Polling);
                return RelayOutcome::PollingOnly;
            }
            Ok(packet_provider::PacketReceiveMode::Doorbell) => {
                *declared = true;
                publish_mode(PacketRelayMode::Doorbell);
            }
            Err(errno) => return classify_relay_failure(errno),
        }
    }
    match wait() {
        Ok(()) => RelayOutcome::Ready,
        Err(errno) => {
            *declared = false;
            classify_relay_failure(errno)
        }
    }
}

fn packet_relay_loop() {
    let (lock, cv) = packet_relay();
    let mut declared = false;
    loop {
        let mut relay = lock.lock().unwrap();
        while relay.pending {
            relay = cv.wait(relay).unwrap();
        }
        drop(relay);
        // Snapshot before probing: a lease transition racing the probe or the
        // wait must remain visible when the authority wait enrolls.
        let seen = packet_authority_epoch();
        let outcome = relay_turn(
            &mut declared,
            packet_provider::packet_receive_mode,
            |mode| {
                let mut relay = lock.lock().unwrap();
                if relay.mode != mode {
                    relay.mode = mode;
                    drop(relay);
                    notify_inet_worker();
                }
            },
            packet_provider::packet_wait_rx,
        );
        let mut relay = lock.lock().unwrap();
        match outcome {
            RelayOutcome::Ready => {
                relay.pending = true;
                drop(relay);
                notify_inet_worker();
            }
            RelayOutcome::PollingOnly | RelayOutcome::AwaitAuthority => {
                if outcome == RelayOutcome::AwaitAuthority {
                    relay.mode = PacketRelayMode::Starting;
                }
                drop(relay);
                declared = false;
                notify_inet_worker();
                park_until_packet_authority_change(seen);
            }
            RelayOutcome::Backoff => {
                relay.mode = PacketRelayMode::Starting;
                drop(relay);
                notify_inet_worker();
                let (lock, cv) = packet_relay();
                // timing(backoff): bounded retry of a failed packet wait (see
                // PACKET_RELAY_FAILURE_BACKOFF); authority loss is event-driven.
                let _ = cv.wait_timeout(lock.lock().unwrap(), PACKET_RELAY_FAILURE_BACKOFF);
            }
        }
    }
}

fn readiness_wait(
    progress: bool,
    timer: Option<Duration>,
    mode: PacketRelayMode,
    consumer_ready: bool,
) -> Option<Duration> {
    const MIN_WAIT: Duration = Duration::from_millis(1);
    if progress {
        Some(MIN_WAIT)
    } else if mode == PacketRelayMode::Polling && consumer_ready {
        // Declared polling-only attachment with a stack to drain the ring.
        Some(timer.unwrap_or(PACKET_POLLING_ONLY_CADENCE).min(PACKET_POLLING_ONLY_CADENCE).max(MIN_WAIT))
    } else {
        timer.map(|d| d.max(MIN_WAIT))
    }
}

pub(super) fn inet_readiness_worker_loop() {
    loop {
        // Snapshot both signals before polling: a concurrent state mutation or
        // packet publication must not be lost between the poll and enrollment.
        let seen = *inet_worker_wake_signal().0.lock().unwrap();
        let pending = packet_relay().0.lock().unwrap().pending;
        let (progress, timer, consumer_ready) = {
            let mut state = lock_net_state_quiet();
            let (progress, timer) = state.inet.as_mut().map_or((false, None), |stack| {
                let progress = stack.poll_budget(INET_READINESS_POLL_BUDGET);
                // Timer-only smoltcp transitions need observation even when
                // poll_egress reports no packet or readiness change.
                inet_tcp::observe_tcp_states(&stack.sockets);
                stack.readiness_dirty = true;
                let protocol = stack.iface.poll_delay(smol_now(), &stack.sockets)
                    .map(|d| Duration::from_millis(d.total_millis()));
                let closing = stack.closing.iter().map(|(_, deadline)| *deadline).min();
                let deadline = closing.map(|d| d.saturating_duration_since(StdInstant::now()));
                (progress, protocol.into_iter().chain(deadline).min())
            });
            (progress, timer, state.inet.is_some())
        };
        let (lock, cv) = packet_relay();
        let mut relay = lock.lock().unwrap();
        // Only acknowledge the publication observed before this poll. The
        // relay rechecks the level-ready ring after every acknowledgement.
        // Without a stack there is no consumer; retaining the latch avoids
        // repeatedly re-arming against the same frame until first socket use.
        if relay.acknowledge(pending && consumer_ready) {
            cv.notify_one();
        }
        let mode = relay.mode;
        drop(relay);
        let timeout = readiness_wait(progress, timer, mode, consumer_ready);
        let (lock, cv) = inet_worker_wake_signal();
        let guard = lock.lock().unwrap();
        if *guard == seen {
            if let Some(timeout) = timeout {
                drop(cv.wait_timeout(guard, timeout).unwrap());
            } else {
                drop(cv.wait(guard).unwrap());
            }
        }
    }
}

pub(super) fn serve_request_loop(endpoint: u64) {
    let mut request = NetdIpcRequest::default();
    let mut recv_backoff = RECV_BACKOFF;
    loop {
        service_local_poll_waiters();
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
        let idle_budget_ms = next_local_poll_budget_ms();
        let received = match idle_budget_ms {
            None => syscall6(
                SYS_RUSTOS_IPC_RECV_WITH_SENDER,
                endpoint,
                (&mut request as *mut NetdIpcRequest) as u64,
                size_of::<NetdIpcRequest>() as u64,
                (&mut reply_cap as *mut u64) as u64,
                (&mut sender_pid as *mut u64) as u64,
                (&mut sender_tid as *mut u64) as u64,
            ),
            Some(budget_ms) => {
                let args = IpcRecvWithSenderArgs {
                    endpoint,
                    request_ptr: (&mut request as *mut NetdIpcRequest) as u64,
                    request_capacity: size_of::<NetdIpcRequest>() as u64,
                    reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                    sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                    sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
                };
                syscall2(
                    SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                    (&args as *const IpcRecvWithSenderArgs) as u64,
                    budget_ms,
                )
            }
        };
        match service_received_request_with(
            ReceivedNetdRequest {
                result: received,
                request: &mut request,
                reply_cap,
                sender_pid,
                sender_tid,
            },
            rustos_svc_runtime::syscall::monotonic_nanos,
            dispatch_admitted_request,
            reply_netd_response,
        ) {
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
mod packet_relay_tests {
    use super::*;

    #[test]
    fn acknowledgement_only_rearms_a_publication_observed_before_polling() {
        let mut relay = PacketRelay { pending: true, mode: PacketRelayMode::Doorbell };
        assert!(!relay.acknowledge(false));
        assert!(relay.pending);
        assert!(relay.acknowledge(true));
        assert!(!relay.pending);
    }

    #[test]
    fn doorbell_wait_has_no_periodic_tick_and_respects_protocol_timer() {
        assert_eq!(readiness_wait(false, None, PacketRelayMode::Doorbell, true), None);
        assert_eq!(readiness_wait(false, None, PacketRelayMode::Starting, true), None);
        let timer = Duration::from_secs(3);
        assert_eq!(readiness_wait(false, Some(timer), PacketRelayMode::Doorbell, true), Some(timer));
        assert_eq!(readiness_wait(true, None, PacketRelayMode::Doorbell, true), Some(Duration::from_millis(1)));
    }

    #[test]
    fn declared_polling_only_mode_has_a_named_bounded_cadence_and_only_with_a_stack() {
        assert_eq!(readiness_wait(false, None, PacketRelayMode::Polling, true), Some(PACKET_POLLING_ONLY_CADENCE));
        let long = Duration::from_secs(3);
        assert_eq!(readiness_wait(false, Some(long), PacketRelayMode::Polling, true), Some(PACKET_POLLING_ONLY_CADENCE));
        let short = Duration::from_millis(3);
        assert_eq!(readiness_wait(false, Some(short), PacketRelayMode::Polling, true), Some(short));
        // No stack means no ring consumer: polling would be pure churn.
        assert_eq!(readiness_wait(false, None, PacketRelayMode::Polling, false), None);
    }

    use packet_provider::PacketReceiveMode as Mode;

    #[test]
    fn polling_only_declaration_never_waits_on_the_doorbell() {
        let mut declared = false;
        let mut published = None;
        let outcome = relay_turn(&mut declared, || Ok(Mode::PollingOnly), |m| published = Some(m),
            || panic!("a polling-only attachment must not enter the doorbell wait"));
        assert_eq!(outcome, RelayOutcome::PollingOnly);
        assert_eq!(published, Some(PacketRelayMode::Polling));
        assert!(!declared);
    }

    #[test]
    fn doorbell_declaration_is_cached_until_a_failure_and_wake_is_never_dropped() {
        let mut declared = false;
        let probes = std::cell::Cell::new(0);
        let probe = || { probes.set(probes.get() + 1); Ok(Mode::Doorbell) };
        assert_eq!(relay_turn(&mut declared, probe, |_| {}, || Ok(())), RelayOutcome::Ready);
        assert_eq!(relay_turn(&mut declared, probe, |_| {}, || Ok(())), RelayOutcome::Ready);
        assert_eq!(probes.get(), 1);
        assert_eq!(relay_turn(&mut declared, probe, |_| {}, || Err(libc::ESTALE)), RelayOutcome::AwaitAuthority);
        assert!(!declared, "a lease change forces a fresh declaration");
        assert_eq!(relay_turn(&mut declared, probe, |_| {}, || Ok(())), RelayOutcome::Ready);
        assert_eq!(probes.get(), 2);
    }

    #[test]
    fn authority_loss_is_event_driven_and_other_failures_back_off() {
        assert_eq!(classify_relay_failure(libc::ENODEV), RelayOutcome::AwaitAuthority);
        assert_eq!(classify_relay_failure(libc::ESTALE), RelayOutcome::AwaitAuthority);
        for errno in [libc::EAGAIN, libc::EINVAL, libc::EPROTO, libc::EPERM] {
            assert_eq!(classify_relay_failure(errno), RelayOutcome::Backoff);
        }
        let mut declared = false;
        assert_eq!(relay_turn(&mut declared, || Err(libc::ENODEV), |_| {}, || panic!("no lease")),
            RelayOutcome::AwaitAuthority);
    }

    #[test]
    fn unsupported_wait_after_a_doorbell_declaration_fails_closed() {
        let mut declared = false;
        let outcome = relay_turn(&mut declared, || Ok(Mode::Doorbell), |_| {}, || Err(libc::EOPNOTSUPP));
        assert_eq!(outcome, RelayOutcome::Backoff);
        assert!(!declared);
    }

    #[test]
    fn authority_epoch_snapshot_before_probe_prevents_a_lost_wake() {
        let seen = packet_authority_epoch();
        notify_packet_authority(); // transition lands between probe and park
        // Must return immediately: the epoch moved after the snapshot.
        park_until_packet_authority_change(seen);
        let seen = packet_authority_epoch();
        let waiter = std::thread::spawn(move || park_until_packet_authority_change(seen));
        std::thread::sleep(Duration::from_millis(20));
        notify_packet_authority();
        waiter.join().unwrap();
    }

    #[test]
    fn local_work_publication_wakes_the_worker_but_the_worker_guard_and_readers_do_not() {
        let epoch = || *inet_worker_wake_signal().0.lock().unwrap();
        let before = epoch();
        drop(lock_net_state());
        assert_eq!(epoch(), before, "a read-only guard publishes no local work");
        {
            let mut state = lock_net_state();
            let _ = &mut *state;
        }
        assert_ne!(epoch(), before, "a mutating request must wake the worker");
        let before = epoch();
        {
            let mut state = lock_net_state_quiet();
            let _ = &mut *state;
        }
        assert_eq!(epoch(), before, "the worker must not wake itself");
    }
}
