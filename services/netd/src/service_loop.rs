//! Service entry: health worker, request-worker pool, INET readiness worker, receive loop and reply publication.

use super::*;
use crate::receive_turn::{init_udp_tx_region, service_compact_request};
use std::{io, sync::mpsc};

/// A mandatory worker acknowledges local initialization, then waits for its
/// private start token. Dropping the token on startup failure cancels it; no
/// worker can drive the network or the heartbeat before publication succeeds.
struct StagedWorker {
    name: String,
    ready: mpsc::Receiver<()>,
    start: mpsc::Sender<()>,
}

impl StagedWorker {
    fn spawn(
        name: String,
        prepare: impl FnOnce() + Send + 'static,
        run: impl FnOnce() + Send + 'static,
    ) -> io::Result<Self> {
        let (prepared, ready) = mpsc::channel();
        let (start, admitted) = mpsc::channel();
        thread::Builder::new()
            .name(name.clone())
            .spawn(move || {
                prepare();
                if prepared.send(()).is_ok() && admitted.recv().is_ok() {
                    run();
                }
            })
            .map_err(|error| io::Error::new(error.kind(), format!("spawn {name}: {error}")))?;
        Ok(Self { name, ready, start })
    }
}

fn publish_after_workers_ready(
    workers: impl IntoIterator<Item = io::Result<StagedWorker>>,
    deadline: StdInstant,
    publish: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let workers = workers.into_iter().collect::<io::Result<Vec<_>>>()?;
    for worker in &workers {
        // One startup expiry for all worker handshakes, not one per shard.
        let remaining = deadline.saturating_duration_since(StdInstant::now());
        worker.ready.recv_timeout(remaining).map_err(|error| {
            let kind = match error {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
            };
            io::Error::new(kind, format!("wait for {} setup: {error}", worker.name))
        })?;
    }
    if StdInstant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "worker startup expired"));
    }
    publish()?;
    for worker in workers {
        worker.start.send(()).map_err(|error| {
            io::Error::new(io::ErrorKind::BrokenPipe, format!("release {}: {error}", worker.name))
        })?;
    }
    Ok(())
}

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

    let endpoint = endpoint as u64;
    let cluster = global_cluster();
    // This thread owns Shard 0 (Control/Ingress/DVM + listeners + ARP/ND/ICMP).
    become_shard_owner(&cluster.shards[0], endpoint);
    let workers = std::iter::once_with(stage_service_health_worker)
        .chain((1..cluster.shard_count()).map(|id| stage_shard_worker(cluster, id)));
    let deadline = StdInstant::now() + Duration::from_millis(
        rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS,
    );
    if let Err(error) = publish_after_workers_ready(workers, deadline, || {
        // Registration atomically retires predecessor transport authority.
        // Arena registration also requires that live NetPolicy publication,
        // so initialize the optional fast rails before starting receivers.
        let register = rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_NETD, endpoint);
        if register < 0 {
            return Err(io::Error::from_raw_os_error((-register).try_into().unwrap_or(libc::EIO)));
        }
        cluster.prepare_inet().map_err(io::Error::from_raw_os_error)?;
        readiness_arena::init();
        socket_options_arena::init();
        init_udp_tx_region();
        close_ring::init();
        // Failed deferred-pool admission is explicitly refused (EAGAIN),
        // unlike a missing shard owner. Preserve that pool's existing policy.
        start_blocking_workers();
        Ok(())
    }) {
        debug_line(&format!("netd: startup failed error={error}"));
        return;
    }

    debug_line("netd: network policy endpoint registered");
    crate::inet_stack::tcp_stock::start_refill();
    crate::inet_datagram::udp_stock::start_refill();
    start_extra_request_workers(endpoint, request_worker_count(cluster.shard_count()));
    serve_request_loop(endpoint, true);
}

/// Own health proof independently of socket traffic. Slow rootd control IPC
/// cannot be allowed to wait for a NetState, poll-waiter or deferred-reply lock.
fn stage_service_health_worker() -> io::Result<StagedWorker> {
    StagedWorker::spawn("netd-health".into(), || {}, || {
        crate::close_ring::enter_maint_domain("health");
        let mut health = rustos_svc_runtime::heartbeat::Heartbeat::new(IPC_SERVICE_NETD);
        loop {
            let now = rustos_svc_runtime::syscall::monotonic_nanos();
            let _ = health.poll(now);
            // timing(heartbeat): watchdog proof at a fixed cadence independent of socket traffic.
            thread::sleep(Duration::from_millis(1_000));
        }
    })
}

fn stage_shard_worker(cluster: &'static ShardCluster, shard_id: usize) -> io::Result<StagedWorker> {
    let ep_res = rustos_svc_runtime::ipc::endpoint_create_with_limits(size_of::<NetdIpcRequest>() as u64, 0);
    // The real shard owner can still wait on its local condition variable
    // without a kernel endpoint. There is no analogous fallback for no owner.
    let shard_ep = if ep_res > 0 { ep_res as u64 } else { 0 };
    StagedWorker::spawn(
        format!("netd-shard-{shard_id}"),
        move || {
            become_shard_owner(&cluster.shards[shard_id], shard_ep);
            if shard_ep != 0 {
                let mut state = cluster.lock_shard_quiet(shard_id);
                state.stream_tx.set_shard_endpoint(shard_ep);
                state.udp_rx.set_shard_endpoint(shard_ep);
            }
        },
        move || shard_worker_loop(cluster, shard_id, shard_ep),
    )
}

fn start_extra_request_workers(endpoint: u64, workers: usize) {
    // These threads are additional consumers of the shared RPC endpoint, not
    // unique owners of any shard, token, or wait source. Shard 0 still serves it.
    for worker_index in 1..workers {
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

/// Drain one bounded turn on Shard 0 (or the sole shard in 1-shard mode),
/// then return the absolute clock sample used for both protocol and close timers.
pub(super) fn run_readiness_turn_in(
    cluster: &ShardCluster,
) -> (BudgetOutcome, Option<Duration>, bool, StdInstant) {
    // Snapshot the flow-route map in O(1) and release the RwLock BEFORE
    // acquiring Shard 0 so concurrent data shards can insert/remove routes
    // without blocking behind a full 256-frame packet turn.
    let routes_snapshot = (cluster.shard_count() > 1).then(|| cluster.snapshot_flow_routes());
    let mut state = cluster.lock_shard_quiet(0);
    // Deferred FINs exist even in builds without an application stream ring.
    let (_, more_tx_pre) = state.drain_stream_tx();
    let (_, more_udp_tx_pre) = state.drain_udp_tx();
    let now = StdInstant::now();
    let smol = smol_instant_at(now);
    let consumer_ready = state.inet.is_some();
    let mut ext_tx_more = false;
    let mut ext_tx_blocked = false;
    if let Some(stack) = state.inet.as_mut() {
        {
            let mut inbox = cluster.shards[0]
                .rx_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let rx = stack.device.loopback_rx_mut();
            while let Some(frame) = inbox.pop_front() {
                rx.push_back(frame);
            }
        }
        {
            let mut einbox = cluster.shards[0]
                .error_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let errors = stack.device.errors_mut();
            while let Some(err) = einbox.pop_front() {
                errors.push_captured(err);
            }
        }
        if cluster.shard_count() > 1 {
            use rustos_user_abi::syscall::{
                net_broker_batch_record_len, NET_BROKER_BATCH_BUFFER_BYTES,
                NET_BROKER_BATCH_RECORD_HEADER,
            };
            if let Some(dvm) = stack.device.dvm_mut() {
                dvm.sync_tx_gso_cap(true);
                let generation = packet_batch_generation();
                let mapped = dvm.tx.records.is_mapped();
                let mut queue = cluster
                    .ext_tx_queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for _ in 0..INET_READINESS_POLL_BUDGET {
                    let Some(frame) = queue.front() else {
                        break;
                    };
                    // Shard 0 holds the state lock also used by grant/revoke.
                    // Reject stale producer tokens before any DVM batch staging.
                    let Some(frame_len) = frame.len_if_live(generation) else {
                        let _ = queue.pop_front();
                        continue;
                    };
                    if frame_len
                        > NET_BROKER_BATCH_BUFFER_BYTES
                            .saturating_sub(NET_BROKER_BATCH_RECORD_HEADER)
                    {
                        let _ = queue.pop_front();
                        continue;
                    }
                    if !dvm
                        .tx
                        .offer(generation, |r, f| inet_stack::submit_staged_frames(r, f, mapped))
                    {
                        break;
                    }
                    let needed = net_broker_batch_record_len(frame_len);
                    if dvm.tx.records.len() + needed > NET_BROKER_BATCH_BUFFER_BYTES {
                        dvm.tx
                            .flush(generation, |r, f| inet_stack::submit_staged_frames(r, f, mapped));
                        if !dvm
                            .tx
                            .offer(generation, |r, f| inet_stack::submit_staged_frames(r, f, mapped))
                        {
                            break;
                        }
                    }
                    let Some(frame) = queue.pop_front() else {
                        break;
                    };
                    dvm.tx.stage(frame_len, |buf: &mut [u8]| {
                        buf.copy_from_slice(&frame.bytes);
                        ((), true)
                    });
                }
                ext_tx_more = !queue.is_empty();
                ext_tx_blocked = dvm.tx.blocked;
            }
        }
    }
    let ShardState {
        inet,
        terminations,
        retired_ports,
        retired_flows,
        routed_tx,
        arp_broadcast,
        routed_errors,
        ..
    } = &mut *state;
    let mut outcome = inet.as_mut().map_or(BudgetOutcome::IDLE, |stack| {
        stack.poll_owner_budget_routed(
            INET_READINESS_POLL_BUDGET,
            now,
            smol,
            terminations,
            retired_ports,
            retired_flows,
            routes_snapshot.as_deref(),
            routed_tx,
            arp_broadcast,
            routed_errors,
        )
    });
    outcome.tx_blocked |= ext_tx_blocked;
    let (rx_moved, wake_egress, more_rx) = if stream_tx::enabled() {
        state.drain_stream_rx()
    } else {
        (false, false, false)
    };
    let (tx_moved_post, more_tx_post) = state.drain_stream_tx();
    let (udp_tx_moved_post, more_udp_tx_post) = state.drain_udp_tx();
    if wake_egress || tx_moved_post || udp_tx_moved_post {
        if let Some(stack) = state.inet.as_mut() {
            outcome.tx_blocked |= stack.flush_stream_egress(smol);
        }
    }
    let (udp_moved, udp_refill) = state.drain_udp_rx();
    outcome.ingress |= rx_moved || udp_moved;
    outcome.exhausted |= udp_refill
        || ((more_tx_pre || more_tx_post || more_udp_tx_pre || more_udp_tx_post || more_rx || ext_tx_more)
            && !outcome.tx_blocked);
    if stream_tx::enabled() {
        state.fuse_local_streams();
    }
    state.record_readiness_changes();
    // Egress after the stack pass (stream data, a reopened window's update)
    // reflects local segments into loopback; only an ingress pass delivers
    // them. No ring event or timer is due for them, so without another turn
    // they would wait for the idle backstop.
    if state.inet.as_ref().is_some_and(InetStack::loopback_pending)
        || cluster.shards[0].has_inbox_work()
    {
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
    let mut deferred_arms = smallvec::SmallVec::<[(u64, SocketOptions); 4]>::new();
    if state
        .inet
        .as_ref()
        .is_some_and(|stack| stack.has_deferred_listener_arm)
    {
        if let Some(stack) = state.inet.as_mut() {
            for (&token, listener) in &stack.listeners {
                if listener.needs_arm {
                    deferred_arms.push((token, listener.options));
                }
            }
            if deferred_arms.is_empty() {
                stack.has_deferred_listener_arm = false;
            }
        }
    }
    drop(routes_snapshot);
    drop(state);
    if !deferred_arms.is_empty() {
        let mut prepared = smallvec::SmallVec::<[(u64, tcp::Socket<'static>); 4]>::new();
        for (token, opts) in deferred_arms {
            prepared.push((token, inet_tcp::fresh_tcp_socket(opts)));
        }
        let mut unused = smallvec::SmallVec::<[tcp::Socket<'static>; 4]>::new();
        {
            let mut state = cluster.lock_shard_quiet(0);
            let ShardState {
                inet,
                terminations,
                ..
            } = &mut *state;
            if let Some(stack) = inet.as_mut() {
                let mut still_needs_arm = false;
                for (token, sock) in prepared {
                    if let Some(listener) = stack.listeners.get_mut(&token) {
                        if let Some(returned) =
                            listener.arm_with_socket(&mut stack.sockets, terminations, sock)
                        {
                            if listener.needs_arm {
                                still_needs_arm = true;
                            }
                            unused.push(returned);
                        }
                    } else {
                        unused.push(sock);
                    }
                }
                if !still_needs_arm && !stack.listeners.values().any(|l| l.needs_arm) {
                    stack.has_deferred_listener_arm = false;
                }
            } else {
                for (_, sock) in prepared {
                    unused.push(sock);
                }
            }
        }
        // Return excess/stale sockets outside the shard lock so unmapping
        // MiBs never stalls Shard 0 users.
        for sock in unused {
            inet_stack::tcp_stock::put_closed(sock);
        }
    }
    if outcome.ingress {
        // Segments adding bytes to an already readable socket change no
        // readiness bit; blocking callers also observe the state epoch.
        notify_state_waiters();
    }
    (outcome, timer, consumer_ready, now)
}

fn run_readiness_turn() -> (BudgetOutcome, Option<Duration>, bool, StdInstant) {
    run_readiness_turn_in(global_cluster())
}

/// Drain one bounded turn on data shard `shard_id != 0`.
pub(super) fn run_shard_readiness_turn_in(
    cluster: &ShardCluster,
    shard_id: usize,
) -> (BudgetOutcome, Option<Duration>) {
    let mut state = cluster.lock_shard_quiet(shard_id);
    let (_, more_tx_pre) = state.drain_stream_tx();
    let (_, more_udp_tx_pre) = state.drain_udp_tx();
    let now = StdInstant::now();
    let smol = smol_instant_at(now);
    if let Some(stack) = state.inet.as_mut() {
        {
            let mut inbox = cluster.shards[shard_id]
                .rx_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let rx = stack.device.loopback_rx_mut();
            while let Some(frame) = inbox.pop_front() {
                rx.push_back(frame);
            }
        }
        {
            let mut einbox = cluster.shards[shard_id]
                .error_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let errors = stack.device.errors_mut();
            while let Some(err) = einbox.pop_front() {
                errors.push_captured(err);
            }
        }
    }
    let ShardState {
        inet,
        terminations,
        retired_ports,
        retired_flows,
        routed_tx,
        arp_broadcast,
        routed_errors,
        ..
    } = &mut *state;
    let mut outcome = inet.as_mut().map_or(BudgetOutcome::IDLE, |stack| {
        stack.poll_owner_budget_routed(
            INET_READINESS_POLL_BUDGET,
            now,
            smol,
            terminations,
            retired_ports,
            retired_flows,
            None,
            routed_tx,
            arp_broadcast,
            routed_errors,
        )
    });
    let (rx_moved, wake_egress, more_rx) = if stream_tx::enabled() {
        state.drain_stream_rx()
    } else {
        (false, false, false)
    };
    let (tx_moved_post, more_tx_post) = state.drain_stream_tx();
    let (udp_tx_moved_post, more_udp_tx_post) = state.drain_udp_tx();
    if wake_egress || tx_moved_post || udp_tx_moved_post {
        if let Some(stack) = state.inet.as_mut() {
            outcome.tx_blocked |= stack.flush_stream_egress(smol);
        }
    }
    let (udp_moved, udp_refill) = state.drain_udp_rx();
    outcome.ingress |= rx_moved || udp_moved;
    outcome.exhausted |= udp_refill
        || ((more_tx_pre || more_tx_post || more_udp_tx_pre || more_udp_tx_post || more_rx)
            && !outcome.tx_blocked);
    if stream_tx::enabled() {
        state.fuse_local_streams();
    }
    state.record_readiness_changes();
    if state.inet.as_ref().is_some_and(InetStack::loopback_pending)
        || cluster.shards[shard_id].has_inbox_work()
    {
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
        notify_state_waiters();
    }
    (outcome, timer)
}

fn shard_worker_loop(cluster: &'static ShardCluster, shard_id: usize, shard_ep: u64) {
    let mut seq = u64::MAX;
    let mut due = true;
    let mut wait: Option<Duration> = None;
    let mut at = StdInstant::now();
    let mut scratch_req = NetdIpcRequest::default();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    loop {
        if due
            || cluster.shards[shard_id].work_seq() != seq
            || cluster.shards[shard_id].has_inbox_work()
            || wait.is_some_and(|w| at.elapsed() >= w)
        {
            seq = cluster.shards[shard_id].work_seq();
            due = false;
            let (outcome, timer) = run_shard_readiness_turn_in(cluster, shard_id);
            at = StdInstant::now();
            wait = readiness_wait(outcome.exhausted, timer, false);
            continue;
        }
        let budget_ms = wait.map_or(NETD_MAX_IDLE_WAIT_MS, |w| {
            let remaining = w.saturating_sub(at.elapsed());
            u64::try_from(remaining.as_nanos().div_ceil(1_000_000))
                .unwrap_or(u64::MAX)
                .min(NETD_MAX_IDLE_WAIT_MS)
        });
        if budget_ms == 0 {
            due = true;
            continue;
        }
        if shard_ep != 0 && (stream_tx::enabled() || udp_rx::enabled()) {
            use rustos_user_abi::syscall::NET_RECV_WAIT_STREAM_TX_ONLY;
            let args = IpcRecvWithSenderArgs {
                endpoint: shard_ep,
                request_ptr: (&mut scratch_req as *mut NetdIpcRequest) as u64,
                request_capacity: size_of::<NetdIpcRequest>() as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            // SAFETY: argument block and scratch buffers stay live until return.
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall2(
                    SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED,
                    (&args as *const IpcRecvWithSenderArgs) as u64,
                    budget_ms | NET_RECV_WAIT_STREAM_TX_ONLY,
                )
            };
        } else if shard_ep != 0 {
            let args = IpcRecvWithSenderArgs {
                endpoint: shard_ep,
                request_ptr: (&mut scratch_req as *mut NetdIpcRequest) as u64,
                request_capacity: size_of::<NetdIpcRequest>() as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            // SAFETY: argument block and scratch buffers stay live until return.
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall2(
                    SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                    (&args as *const IpcRecvWithSenderArgs) as u64,
                    budget_ms,
                )
            };
        } else {
            let epoch = cluster.shards[shard_id].wake.snapshot();
            if cluster.shards[shard_id].work_seq() == seq
                && !cluster.shards[shard_id].has_inbox_work()
            {
                let _ = cluster.shards[shard_id]
                    .wake
                    .wait(epoch, Some(Duration::from_millis(budget_ms)));
            }
        }
        due = true;
    }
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
    use rustos_user_abi::syscall::{
        IPC_REGISTER_BYTES, NET_BROKER_OP_REGISTER_RX_BUFFER, NET_RECV_SPILL_FLAG,
        NetdCompactRequest, NetdCompactResponse, SYS_RUSTOS_IPC_REGISTER_RECV,
        SYS_RUSTOS_IPC_REGISTER_REPLY_RECV, ipc_register_unpack, net_register_recv_reserved,
    };

    let mut request = Box::new(NetdIpcRequest::default());
    let mut response = Box::new(NetdIpcResponse::default());
    let register_net_ready = stream_tx::broker(
        NET_BROKER_OP_REGISTER_RX_BUFFER,
        (&mut *request as *mut NetdIpcRequest) as u64,
        size_of::<NetdIpcRequest>() as u64,
        0,
        0,
    )
    .is_ok();
    let mut recv_backoff = RECV_BACKOFF;
    let mut turns = OwnerTurns::new();
    let mut pending_compact_reply: Option<(u64, NetdCompactResponse)> = None;
    loop {
        service_local_poll_waiters();
        if owner && turns.owed() {
            flush_pending_compact_reply(&mut pending_compact_reply);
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
        if matches!(idle_budget_ms, Some(0)) || !register_net_ready {
            flush_pending_compact_reply(&mut pending_compact_reply);
        }
        let mut compact_hit: Option<NetdCompactRequest> = None;
        let received = if register_net_ready {
            let tx_space = with_net && turns.uses_network_wait() && turns.tx_blocked;
            let stream_only = with_net && !turns.uses_network_wait();
            let timeout_arg = idle_budget_ms.map(|ms| u32::try_from(ms).unwrap_or(u32::MAX));
            let reserved = net_register_recv_reserved(with_net, tx_space, stream_only, timeout_arg);
            let had_pending_reply = pending_compact_reply.is_some();
            let reg_res = match pending_compact_reply.take() {
                Some((old_reply, resp)) => {
                    rustos_svc_runtime::kcov::flush_to_kernel();
                    unsafe {
                        net_register_syscall(
                            SYS_RUSTOS_IPC_REGISTER_REPLY_RECV,
                            endpoint,
                            IPC_REGISTER_BYTES as u64,
                            resp.words,
                            old_reply,
                            reserved,
                        )
                    }
                }
                None => unsafe {
                    net_register_syscall(
                        SYS_RUSTOS_IPC_REGISTER_RECV,
                        endpoint,
                        0,
                        [0; 2],
                        0,
                        reserved,
                    )
                },
            };
            if reg_res.status < 0 {
                if let Some(committed_errno) =
                    rustos_svc_runtime::ipc::reply_recv_committed_errno(reg_res.status)
                {
                    -committed_errno
                } else if had_pending_reply {
                    note_reply_failure(-reg_res.status);
                    recv_backoff = RECV_BACKOFF;
                    continue;
                } else {
                    reg_res.status
                }
            } else {
                reply_cap = reg_res.reply;
                sender_pid = reg_res.sender_pid;
                sender_tid = reg_res.sender_tid;
                let raw_status = reg_res.status as u64;
                let net_pending = with_net && (raw_status & NET_RECV_EVENT_PENDING) != 0;
                let spilled = (raw_status & NET_RECV_SPILL_FLAG) != 0;
                let len = (raw_status & 0xffff_ffff) as usize;
                if owner {
                    turns.due |= net_pending;
                }
                if !spilled && len == size_of::<NetdCompactRequest>() {
                    compact_hit = Some(NetdCompactRequest {
                        words: reg_res.words,
                    });
                } else if !spilled {
                    let bytes = ipc_register_unpack(reg_res.words);
                    let copy_len = len.min(IPC_REGISTER_BYTES);
                    // SAFETY: `request` is a valid `NetdIpcRequest` buffer >= 16 bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            (&mut *request as *mut NetdIpcRequest).cast::<u8>(),
                            copy_len,
                        );
                    }
                }
                len as i64
            }
        } else {
            let received = match idle_budget_ms {
                // Do not park when another stack turn is already owed. Give IPC
                // one chance first so continuous ring work cannot starve requests.
                None | Some(0) => {
                    // SAFETY: the request and output storage stays live until return.
                    unsafe { rustos_svc_runtime::syscall::syscall6(
                        if idle_budget_ms.is_none() { SYS_RUSTOS_IPC_RECV_WITH_SENDER }
                        else { rustos_user_abi::syscall::SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER },
                        endpoint,
                        (&mut *request as *mut NetdIpcRequest) as u64,
                        size_of::<NetdIpcRequest>() as u64,
                        (&mut reply_cap as *mut u64) as u64,
                        (&mut sender_pid as *mut u64) as u64,
                        (&mut sender_tid as *mut u64) as u64,
                    ) }
                }
                Some(budget_ms) => {
                    let args = IpcRecvWithSenderArgs {
                        endpoint,
                        request_ptr: (&mut *request as *mut NetdIpcRequest) as u64,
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
            }
            received
        };
        if received >= 0 {
            rustos_svc_runtime::kcov::reset_local();
        }
        if owner {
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
        if let Some(compact_req) = compact_hit {
            let compact_resp = service_compact_request(&compact_req, sender_pid, sender_tid);
            pending_compact_reply = Some((reply_cap, compact_resp));
            if owner && turns.owed() {
                flush_pending_compact_reply(&mut pending_compact_reply);
            }
            recv_backoff = RECV_BACKOFF;
            service_local_poll_waiters();
            continue;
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

#[inline]
unsafe fn net_register_syscall(
    operation: u64,
    endpoint: u64,
    len: u64,
    words: [u64; 2],
    reply: u64,
    reserved: u64,
) -> rustos_user_abi::syscall::IpcRegisterResult {
    let (status, tid, word0, word1, next_reply, pid);
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") operation => status,
            inlateout("rdi") endpoint => _,
            inlateout("rsi") len => tid,
            inlateout("rdx") words[0] => word0,
            inlateout("r10") words[1] => word1,
            inlateout("r8") reply => next_reply,
            inlateout("r9") reserved => pid,
            clobber_abi("C"),
            options(nostack),
        );
    }
    rustos_user_abi::syscall::IpcRegisterResult {
        status,
        words: [word0, word1],
        reply: next_reply,
        sender_pid: pid,
        sender_tid: tid,
    }
}

fn reply_compact_only(reply_cap: u64, response: rustos_user_abi::syscall::NetdCompactResponse) -> i64 {
    rustos_svc_runtime::kcov::flush_to_kernel();
    unsafe {
        rustos_user_abi::syscall::ipc_register_syscall(
            rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY,
            reply_cap,
            rustos_user_abi::syscall::IPC_REGISTER_BYTES as u64,
            response.words,
            0,
        )
        .status
    }
}

fn flush_pending_compact_reply(
    pending: &mut Option<(u64, rustos_user_abi::syscall::NetdCompactResponse)>,
) {
    if let Some((cap, resp)) = pending.take() {
        let status = reply_compact_only(cap, resp);
        if status < 0 {
            note_reply_failure(-status);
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
        let registered = start.find("register_service_endpoint(IPC_SERVICE_NETD").unwrap();
        let seeded = start.find("cluster.prepare_inet()").unwrap();
        assert!(registered < seeded && seeded < start.find("start_blocking_workers()").unwrap());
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
    rustos_svc_runtime::kcov::flush_to_kernel();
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

    fn startup_deadline() -> StdInstant {
        StdInstant::now() + Duration::from_secs(2)
    }

    #[test]
    fn mandatory_spawn_failure_never_publishes_or_starts_prepared_shards() {
        let (started, observed_start) = mpsc::channel();
        let first = StagedWorker::spawn("test-shard-1".into(), || {}, move || {
            started.send(()).unwrap();
        });
        assert!(first.is_ok());
        // Tie the test to the startup driver, not to exhausting host threads.
        let failed_spawn = Err(io::Error::from_raw_os_error(libc::EAGAIN));
        let result = publish_after_workers_ready([first, failed_spawn], startup_deadline(), || {
            panic!("endpoint published without the second shard owner");
        });
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EAGAIN));
        assert_eq!(observed_start.recv_timeout(Duration::from_secs(2)), Err(mpsc::RecvTimeoutError::Disconnected));
    }

    #[test]
    fn missing_ready_ack_prevents_publication() {
        let (prepared, ready) = mpsc::channel();
        let (start, receive_start) = mpsc::channel();
        drop(prepared);
        let unready = StagedWorker { name: "test-shard-1".into(), ready, start };
        let result = publish_after_workers_ready([Ok(unready)], startup_deadline(), || {
            panic!("a spawn result is not proof that the owner initialized");
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(receive_start.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    #[test]
    fn expired_startup_does_not_publish_even_with_a_ready_ack() {
        let (prepared, ready) = mpsc::channel();
        let (start, receive_start) = mpsc::channel();
        prepared.send(()).unwrap();
        let worker = StagedWorker { name: "test-shard-1".into(), ready, start };
        let result = publish_after_workers_ready([Ok(worker)], StdInstant::now(), || {
            panic!("startup expired before publication");
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(receive_start.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    #[test]
    fn all_workers_ack_setup_then_wait_for_endpoint_publication() {
        let (prepared, observed_prepare) = mpsc::channel();
        let (started, observed_start) = mpsc::channel();
        let workers = (1..=2).map(|id| {
            let prepared = prepared.clone();
            let started = started.clone();
            StagedWorker::spawn(
                format!("test-shard-{id}"),
                move || prepared.send(id).unwrap(),
                move || started.send(id).unwrap(),
            )
        });
        publish_after_workers_ready(workers, startup_deadline(), || {
            let mut seen = observed_prepare.try_iter().collect::<Vec<_>>();
            seen.sort_unstable();
            assert_eq!(seen, [1, 2]);
            assert_eq!(observed_start.try_recv(), Err(mpsc::TryRecvError::Empty));
            Ok(())
        }).unwrap();
        let mut seen = [(); 2].map(|_| observed_start.recv_timeout(Duration::from_secs(2)).unwrap());
        seen.sort_unstable();
        assert_eq!(seen, [1, 2]);
    }

    #[test]
    fn denied_endpoint_publication_cancels_the_ready_worker() {
        let (started, observed_start) = mpsc::channel();
        let worker = StagedWorker::spawn("test-shard-1".into(), || {}, move || {
            started.send(()).unwrap();
        });
        let result = publish_after_workers_ready([worker], startup_deadline(), || {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        });
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EPERM));
        assert_eq!(observed_start.recv_timeout(Duration::from_secs(2)), Err(mpsc::RecvTimeoutError::Disconnected));
    }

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
