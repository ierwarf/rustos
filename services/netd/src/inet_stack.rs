//! Embedded smoltcp stack and the packet-broker device it drives.
//!
//! - **Owner:** `netd` owns the stack; the DVM provider owns the packet ring.
//! - **Boundary:** Ingress frames from the packet broker are untrusted wire bytes.
//! - **Lifecycle:** Created lazily for logical sockets; external frames still require the live packet lease.
//! - **Concurrency:** Every access holds the global `NetState` mutex; bounded ingress per turn.
//! - **Failure:** Broker errors surface as idle polls; silent timer transitions are caught by the periodic readiness sweep.
//! - **Forbidden:** No poll outside the state lock, no unbounded ingress per turn, no readiness change without a sweep request.
//! - **Evidence:** `readiness_tests`, `error_queue` tests, `dvm-network-ingress`.

use rustos_user_abi::syscall::net_broker_batch_frame;
#[cfg(test)]
use rustos_user_abi::syscall::net_broker_batch_record_len;

use super::*;
use crate::tx_staging::{csum_add_bytes, csum_finish, ipv4_l4_csum};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, EthernetRepr,
    Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv6Packet, Ipv6Repr, NdiscNeighborFlags,
    NdiscRepr, RawHardwareAddress,
};


mod device;
pub(super) mod tcp_stock;
#[cfg(test)]
mod tcp_stock_tests;
#[cfg(test)]
mod tests;
mod wire;

pub(super) use device::{BrokerDevice, BrokerRxToken, BrokerTxToken, StackDevice, StackTxToken};
pub(super) use wire::{
    fill_tx_frame_checksum, is_local_address, is_local_tcp_or_udp, maybe_reflect_loopback,
    seed_loopback_neighbors, LINK_LOCAL_IPV6,
};
use wire::{is_local_ipv4, is_local_ipv6, verify_rx_frame_checksum};

/// Result of a bounded run of poll turns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BudgetOutcome {
    pub(super) ingress: bool,
    pub(super) exhausted: bool,
    pub(super) tx_blocked: bool,
}

impl BudgetOutcome {
    pub(super) const IDLE: Self = Self { ingress: false, exhausted: false, tx_blocked: false };
}


pub(super) struct InetStack {
    pub(super) iface: Interface,
    pub(super) sockets: SocketSet<'static>,
    pub(super) listeners: HashMap<u64, TcpListenerState>,
    pub(super) has_deferred_listener_arm: bool,
    pub(super) device: StackDevice,
    pub(super) next_port: u16,
    /// The application no longer owns these sockets. Keep the TCP tuple
    /// until FIN completes, a staged RST takes custody, or the bound expires.
    pub(super) closing: Vec<ClosingSocket>,
    pub(super) readiness_dirty: bool,
    /// When the last timer-driven full readiness sweep was requested.
    pub(super) last_timer_sweep: StdInstant,
}

pub(super) struct ClosingSocket {
    handle: SocketHandle,
    deadline: StdInstant,
    generation: u64,
    reset_pending: bool,
    pending_tx: VecDeque<u8>,
    port_key: Option<PortOwnerKey>,
    flow_keys: smallvec::SmallVec<[FlowKey; 4]>,
}

impl InetStack {
    pub(super) fn new_for_shard(shard_id: usize) -> Result<Self, i32> {
        // Interface construction configures logical addresses and loopback,
        // not the external packet lease. The broker gates actual wire I/O.
        // TCP sequence/stack randomness must not share a deterministic boot seed.
        let seed = mint_socket_token()?;
        Self::init_with_seed(shard_id, seed)
    }

    #[cfg(test)]
    pub(super) fn new_test_for_shard(shard_id: usize) -> Self {
        let seed = mint_socket_token().unwrap_or(0x5eed);
        Self::init_with_seed(shard_id, seed).expect("init test shard stack")
    }

    fn init_with_seed(shard_id: usize, seed: u64) -> Result<Self, i32> {
        let mut device = if shard_id == 0 {
            StackDevice::Dvm(BrokerDevice::default())
        } else {
            StackDevice::Shard(ShardDevice::new())
        };
        let mut config = SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC));
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, smol_now());
        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), 24));
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 8));
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 128));
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv6(LINK_LOCAL_IPV6), 64));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(QEMU_USERNET_GATEWAY)
            .map_err(|_| libc::ENOSPC)?;
        seed_loopback_neighbors(device.loopback_rx_mut());
        let stack = Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            // Unpredictable start so off-path peers cannot guess the next source port.
            next_port: 49152 + (seed % 16384) as u16,
            listeners: HashMap::new(),
            has_deferred_listener_arm: false,
            closing: Vec::new(),
            readiness_dirty: false,
            last_timer_sweep: StdInstant::now(),
        };
        Ok(stack)
    }

    pub(super) fn take_post_unlock_frames(&mut self) -> (Vec<Vec<u8>>, Vec<ExternalTxFrame>) {
        match &mut self.device {
            StackDevice::Shard(shard) => (
                std::mem::take(&mut shard.cross_shard_tx),
                std::mem::take(&mut shard.ext_tx_staged),
            ),
            StackDevice::Dvm(_) => (Vec::new(), Vec::new()),
        }
    }

    pub(super) fn add_tcp_socket(&mut self) -> SocketHandle {
        self.sockets.add(tcp_stock::take())
    }

    /// Removes one listening TCP handle. Untouched `Listen` sockets with
    /// default buffer capacities are aborted and returned to the caller for
    /// recycling after releasing the directory, port and shard locks.
    pub(super) fn remove_listener_handle(
        &mut self,
        handle: SocketHandle,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
    ) -> Option<tcp::Socket<'static>> {
        let recyclable = {
            let sock = self.sockets.get::<tcp::Socket>(handle);
            sock.state() == tcp::State::Listen
                && sock.remote_endpoint().is_none()
                && sock.recv_queue() == 0
                && sock.send_queue() == 0
                && sock.recv_capacity() == INET_TCP_RX_BUFFER_CAPACITY
                && sock.send_capacity() == INET_TCP_TX_BUFFER_CAPACITY
        };
        if recyclable {
            if let smoltcp::socket::Socket::Tcp(mut sock) = self.sockets.remove(handle) {
                inet_tcp::forget_tcp_termination_in(terminations, handle);
                tcp_stock::recycle_unused_listener(&mut sock);
                return Some(sock);
            }
        }
        self.remove(InetTransport::Tcp(handle), true, terminations);
        None
    }

    pub(super) fn remove(
        &mut self,
        transport: InetTransport,
        immediate_abort: bool,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
    ) {
        let mut ports = Vec::new();
        let mut flows = Vec::new();
        if let Some(socket) = self.remove_with_pending_tx(
            transport,
            immediate_abort,
            VecDeque::new(),
            terminations,
            None,
            smallvec::SmallVec::new(),
            &mut ports,
            &mut flows,
        ) {
            inet_datagram::udp_stock::recycle_and_put(socket);
        }
    }

    /// Return owned UDP backing to the closer. Recycling or unmapping queue
    /// storage is not part of the directory/port/shard transaction.
    pub(super) fn remove_with_pending_tx(
        &mut self,
        transport: InetTransport,
        immediate_abort: bool,
        mut pending_tx: VecDeque<u8>,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
        port_key: Option<PortOwnerKey>,
        flow_keys: smallvec::SmallVec<[FlowKey; 4]>,
        retired_ports: &mut Vec<PortOwnerKey>,
        retired_flows: &mut Vec<FlowKey>,
    ) -> Option<udp::Socket<'static>> {
        let handle = transport.handle();
        if transport.is_datagram() {
            let detached = self.sockets.remove(handle);
            if let Some(pk) = port_key {
                retired_ports.push(pk);
            }
            retired_flows.extend(flow_keys);
            return match detached {
                smoltcp::socket::Socket::Udp(socket) => Some(socket),
                _ => None,
            };
        }
        if self.closing.len() == INET_CLOSING_CAPACITY {
            self.reap_closing(StdInstant::now(), terminations, retired_ports, retired_flows);
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        if immediate_abort && socket.state() != tcp::State::TimeWait {
            pending_tx.clear();
            socket.abort();
        } else if pending_tx.is_empty() && socket.send_queue() == 0 {
            socket.close();
        }
        if socket.remote_endpoint().is_some() {
            let now = StdInstant::now();
            let time_wait = socket.state() == tcp::State::TimeWait;
            if self.closing.len() < INET_CLOSING_CAPACITY {
                self.closing.push(ClosingSocket {
                    handle,
                    deadline: now + INET_CLOSE_LINGER,
                    generation: packet_batch_generation(),
                    reset_pending: socket.state() == tcp::State::Closed,
                    pending_tx,
                    port_key,
                    flow_keys,
                });
                return None;
            }
            // No unbounded teardown queue. Under saturation make one
            // best-effort reset attempt, but never reset a graceful TIME-WAIT.
            if !time_wait {
                self.sockets.get_mut::<tcp::Socket>(handle).abort();
                let _ = self.iface.poll_egress(smol_instant_at(now), &mut self.device, &mut self.sockets);
                self.device.flush_tx();
            }
        }
        if let smoltcp::socket::Socket::Tcp(sock) = self.sockets.remove(handle) {
            tcp_stock::recycle_closed_and_put(sock);
        }
        inet_tcp::forget_tcp_termination_in(terminations, handle);
        if let Some(pk) = port_key {
            retired_ports.push(pk);
        }
        retired_flows.extend(flow_keys);
        None
    }

    /// Frames this stack addressed to itself that no ingress pass delivered yet.
    pub(super) fn loopback_pending(&self) -> bool {
        self.device.loopback_pending()
    }

    pub(super) fn closing_deadline(&self) -> Option<StdInstant> {
        self.closing.iter().map(|socket| socket.deadline).min()
    }

    pub(super) fn flush_stream_egress(&mut self, now: SmolInstant) -> bool {
        if !self.device.tx_blocked() {
            for _ in 0..NET_BROKER_BATCH_MAX_FRAMES {
                if matches!(
                    self.iface.poll_egress(now, &mut self.device, &mut self.sockets),
                    PollResult::None
                ) {
                    break;
                }
            }
            self.device.flush_tx();
        }
        self.device.tx_blocked()
    }

    pub(super) fn reap_closing(
        &mut self,
        now: StdInstant,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
        retired_ports: &mut Vec<PortOwnerKey>,
        retired_flows: &mut Vec<FlowKey>,
    ) {
        let generation = packet_batch_generation();
        let sockets = &mut self.sockets;
        self.closing.retain_mut(|closing| {
            let socket = sockets.get_mut::<tcp::Socket>(closing.handle);
            if !closing.pending_tx.is_empty() && socket.may_send() && generation == closing.generation {
                let (s1, s2) = closing.pending_tx.as_slices();
                let mut sent = socket.send_slice(s1).unwrap_or(0);
                if sent == s1.len() && !s2.is_empty() {
                    sent += socket.send_slice(s2).unwrap_or(0);
                }
                closing.pending_tx.drain(..sent);
            }
            if closing.pending_tx.is_empty() && socket.may_send() && socket.send_queue() == 0 {
                // Match shutdown: let outstanding payload be acknowledged
                // before handing a FIN to smoltcp's segment builder.
                socket.close();
            }
            // smoltcp retains the remote tuple after abort, and clears it
            // only after a TX token took the RST (or on peer teardown).
            if generation != closing.generation || socket.remote_endpoint().is_none()
                || (now >= closing.deadline && (closing.reset_pending || socket.state() == tcp::State::TimeWait))
            {
                if let smoltcp::socket::Socket::Tcp(sock) = sockets.remove(closing.handle) {
                    tcp_stock::recycle_closed_and_put(sock);
                }
                inet_tcp::forget_tcp_termination_in(terminations, closing.handle);
                if let Some(pk) = closing.port_key.take() {
                    retired_ports.push(pk);
                }
                retired_flows.extend(closing.flow_keys.drain(..));
                false
            } else {
                if now >= closing.deadline {
                    closing.pending_tx.clear();
                    socket.abort();
                    closing.reset_pending = true;
                    closing.deadline = now + INET_CLOSE_LINGER;
                }
                true
            }
        });
    }

    /// One ingress attempt plus egress, using the same path as a full turn.
    #[cfg(test)]
    pub(super) fn poll_one(&mut self) -> (bool, bool) {
        let mut terminations = HashMap::new();
        let mut ports = Vec::new();
        let mut flows = Vec::new();
        let mut routed_tx = Vec::new();
        let mut arp_broadcast = Vec::new();
        let mut routed_errors = Vec::new();
        let now = StdInstant::now();
        let (outcome, changed) = self.poll_turn(
            1,
            now,
            smol_instant_at(now),
            false,
            &mut terminations,
            &mut ports,
            &mut flows,
            None,
            &mut routed_tx,
            &mut arp_broadcast,
            &mut routed_errors,
        );
        (outcome.ingress, changed)
    }

    /// Ingress may generate immediate replies directly. Other egress scans
    /// the socket set, so do that once per small RX quantum, not per frame.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn poll_turn(
        &mut self,
        budget: usize,
        wall: StdInstant,
        now: SmolInstant,
        owner: bool,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
        retired_ports: &mut Vec<PortOwnerKey>,
        retired_flows: &mut Vec<FlowKey>,
        routes: Option<&HashMap<FlowKey, usize>>,
        routed_tx: &mut Vec<(usize, Vec<u8>)>,
        arp_broadcast: &mut Vec<Vec<u8>>,
        routed_errors: &mut Vec<(usize, inet_datagram::WireError)>,
    ) -> (BudgetOutcome, bool) {
        let mut outcome = BudgetOutcome::IDLE;
        let mut changed = false;
        let mut left = budget;
        let mut dvm_more_rx = false;
        if let Some(dvm) = self.device.dvm_mut() {
            dvm.rx_ring_drained = false;
            dvm.split_loopback = routes.is_some();
        }
        // Retire the previous session's closing tuples before any egress.
        if !self.closing.is_empty() {
            self.reap_closing(wall, terminations, retired_ports, retired_flows);
        }
        // The retained suffix goes first, even when the stack itself has
        // no more protocol work scheduled.
        if self.device.tx_blocked() {
            self.device.flush_tx();
        }
        if let (Some(routes_map), Some(dvm)) = (routes, self.device.dvm_mut()) {
            if dvm.ring_rx_enabled && !dvm.tx.blocked && left != 0 {
                dvm_more_rx = dvm.drain_dvm_rx_for_routing(
                    left,
                    routes_map,
                    routed_tx,
                    arp_broadcast,
                    routed_errors,
                );
            }
            dvm.ring_rx_enabled = false;
        }
        if left != 0 {
            self.iface.poll_maintenance(now);
        }
        while left != 0 && !self.device.tx_blocked() {
            let mut drained = false;
            for _ in 0..left.min(NET_BROKER_BATCH_MAX_FRAMES) {
                let ingress = self.iface.poll_ingress_single(now, &mut self.device, &mut self.sockets);
                left -= 1;
                if matches!(ingress, PollIngressSingleResult::None) {
                    drained = true;
                    break;
                }
                outcome.ingress = true;
                if poll_turn_changes_readiness(ingress, PollResult::None) {
                    // Keep TCP terminal observations in ingress order: a
                    // following frame must not hide an intermediate transition.
                    if inet_tcp::observe_tcp_states_in(terminations, &self.sockets) {
                        // smoltcp consumes at most one packet per call. Arm
                        // before the next SYN, not at the end of the RX batch,
                        // using only non-allocating stock hits. On stock miss
                        // or custom buffer sizes, defer allocation outside the
                        // shard lock via `has_deferred_listener_arm`.
                        for listener in self.listeners.values_mut() {
                            if listener.arm_next(&mut self.sockets, terminations, false) {
                                self.has_deferred_listener_arm = true;
                            }
                        }
                    }
                    changed = true;
                }
            }
            let mut sent_or_changed = false;
            for _ in 0..NET_BROKER_BATCH_MAX_FRAMES {
                let egress = self.iface.poll_egress(now, &mut self.device, &mut self.sockets);
                if matches!(egress, PollResult::None) {
                    break;
                }
                sent_or_changed = true;
            }
            if sent_or_changed {
                changed = true;
            }
            if let (Some(routes_map), Some(dvm)) = (routes, self.device.dvm_mut()) {
                dvm.route_reflected_out(routes_map, routed_tx);
            }
            // Frames staged by ingress replies or egress (a new connection's
            // SYN, ACKs) leave now, not after the rest of this turn's receive
            // budget: a turn can chew through hundreds of frames of another
            // flow, and a SYN held behind them delays that handshake by the
            // whole turn.
            if !self.device.tx_blocked() {
                self.device.flush_tx();
            }
            // An egress pass can reflect a packet into loopback even when
            // ingress just saw empty. Count that towards the same RX budget.
            outcome.exhausted = !drained || dvm_more_rx || self.device.loopback_pending();
            if drained && !self.device.loopback_pending() {
                break;
            }
        }
        if let Some(dvm) = self.device.dvm_mut() {
            if routes.is_some() {
                dvm.ring_rx_enabled = true;
                dvm.split_loopback = false;
            }
        }
        if !self.device.tx_blocked() {
            self.device.flush_tx();
        }
        if !self.closing.is_empty() {
            self.reap_closing(wall, terminations, retired_ports, retired_flows);
        }
        outcome.tx_blocked = self.device.tx_blocked();
        // smoltcp needs a TX token even to accept ingress. When staging is
        // blocked, wait for TX progress instead of spinning on RX backlog.
        outcome.exhausted &= !outcome.tx_blocked;
        changed |= self.device.errors_mut().len() != 0;
        let timer_sweep_due = left != budget
            && wall.saturating_duration_since(self.last_timer_sweep) >= INET_TIMER_SWEEP_INTERVAL;
        // The owner also visits timer-only transitions, for which smoltcp
        // may report no packet/state change. Local loopback retains its
        // existing periodic sweep without requiring an owner turn.
        if (owner && changed) || timer_sweep_due {
            inet_tcp::observe_tcp_states_in(terminations, &self.sockets);
        }
        self.readiness_dirty |= owner || changed || timer_sweep_due;
        if timer_sweep_due {
            self.last_timer_sweep = wall;
        }
        (outcome, changed)
    }

    /// Finishes work that never leaves the process (a loopback handshake or
    /// reset) without reading the packet ring: frames this stack addressed to
    /// itself are delivered, external frames wait for the stack owner's turn.
    pub(super) fn settle_local(&mut self, budget: usize) {
        let mut terminations = HashMap::new();
        self.settle_local_in(budget, &mut terminations);
    }

    pub(super) fn settle_local_in(
        &mut self,
        budget: usize,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
    ) {
        self.device.set_ring_rx_enabled(false);
        self.poll_budget(budget, terminations);
        self.device.set_ring_rx_enabled(true);
    }

    /// Runs up to `budget` poll turns. `ingress` is whether any turn consumed a
    /// frame, independently of readiness; `exhausted` is whether the budget
    /// ran out while frames were still arriving, so more may be waiting.
    pub(super) fn poll_budget(
        &mut self,
        budget: usize,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
    ) -> BudgetOutcome {
        let wall = StdInstant::now();
        let mut ports = Vec::new();
        let mut flows = Vec::new();
        let mut routed_tx = Vec::new();
        let mut arp_broadcast = Vec::new();
        let mut routed_errors = Vec::new();
        let outcome = self
            .poll_turn(
                budget,
                wall,
                smol_instant_at(wall),
                false,
                terminations,
                &mut ports,
                &mut flows,
                None,
                &mut routed_tx,
                &mut arp_broadcast,
                &mut routed_errors,
            )
            .0;
        #[cfg(test)]
        if self.has_deferred_listener_arm {
            self.replenish_deferred_listeners(terminations);
        }
        outcome
    }

    #[cfg(test)]
    fn replenish_deferred_listeners(
        &mut self,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
    ) {
        for listener in self.listeners.values_mut() {
            if listener.needs_arm {
                listener.arm_next(&mut self.sockets, terminations, true);
            }
        }
        self.has_deferred_listener_arm = false;
    }

    pub(super) fn poll_owner_budget_at(
        &mut self,
        budget: usize,
        wall: StdInstant,
        smol: SmolInstant,
    ) -> BudgetOutcome {
        let mut terminations = HashMap::new();
        let mut ports = Vec::new();
        let mut flows = Vec::new();
        let mut routed_tx = Vec::new();
        let mut arp_broadcast = Vec::new();
        let mut routed_errors = Vec::new();
        self.poll_turn(
            budget,
            wall,
            smol,
            true,
            &mut terminations,
            &mut ports,
            &mut flows,
            None,
            &mut routed_tx,
            &mut arp_broadcast,
            &mut routed_errors,
        )
        .0
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn poll_owner_budget_routed(
        &mut self,
        budget: usize,
        wall: StdInstant,
        smol: SmolInstant,
        terminations: &mut HashMap<SocketHandle, inet_tcp::TcpTermination>,
        retired_ports: &mut Vec<PortOwnerKey>,
        retired_flows: &mut Vec<FlowKey>,
        routes: Option<&HashMap<FlowKey, usize>>,
        routed_tx: &mut Vec<(usize, Vec<u8>)>,
        arp_broadcast: &mut Vec<Vec<u8>>,
        routed_errors: &mut Vec<(usize, inet_datagram::WireError)>,
    ) -> BudgetOutcome {
        self.poll_turn(
            budget,
            wall,
            smol,
            true,
            terminations,
            retired_ports,
            retired_flows,
            routes,
            routed_tx,
            arp_broadcast,
            routed_errors,
        )
        .0
    }

    pub(super) fn next_ephemeral_port(&mut self) -> Option<u16> {
        // Include lingering closes: smoltcp does not reject duplicate local endpoints.
        // One pass builds a 16K-bit stack bitset for 49152..=65535 with zero allocation.
        let mut used = [0_u64; 256];
        for (_, socket) in self.sockets.iter() {
            let port = match socket {
                smoltcp::socket::Socket::Tcp(tcp) if tcp.is_open() || tcp.remote_endpoint().is_some() => {
                    tcp.local_endpoint().map(|ep| ep.port)
                }
                smoltcp::socket::Socket::Udp(udp) if udp.is_open() => Some(udp.endpoint().port),
                _ => None,
            };
            if let Some(offset) = port.and_then(|p| p.checked_sub(49152)) {
                used[(offset >> 6) as usize] |= 1_u64 << (offset & 63);
            }
        }
        select_ephemeral_port(&mut self.next_port, |candidate| {
            let offset = candidate - 49152;
            (used[(offset >> 6) as usize] & (1_u64 << (offset & 63))) != 0
        })
    }
}

pub(super) fn select_ephemeral_port(next: &mut u16, mut in_use: impl FnMut(u16) -> bool) -> Option<u16> {
    for _ in 0..=(u16::MAX - 49152) {
        let candidate = *next;
        *next = if candidate == u16::MAX { 49152 } else { candidate + 1 };
        if !in_use(candidate) {
            return Some(candidate);
        }
    }
    None
}

pub(super) fn poll_turn_changes_readiness(ingress: PollIngressSingleResult, egress: PollResult) -> bool {
    matches!(ingress, PollIngressSingleResult::SocketStateChanged)
        || matches!(egress, PollResult::SocketStateChanged)
}

pub(super) fn submit_staged_frames(records: &[u8], frames: usize, mapped: bool) -> Option<usize> {
    let result = if mapped {
        packet_tx_batch_mapped(records.len(), frames)
    } else {
        packet_tx_batch(records, frames)
    };
    match result {
        Ok(accepted) => Some(accepted),
        Err(libc::EAGAIN) => Some(0),
        Err(_) => None,
    }
}


/// Demotes optional speculative refill workers to the user scheduling class.
/// Returns `false` if demotion was refused so callers leave inline fallback active.
pub(super) fn demote_stock_refill_thread(role: &str) -> bool {
    #[cfg(not(test))]
    {
        // SAFETY: pointer-free syscall that changes only the calling thread's scheduling class.
        let status = unsafe {
            rustos_svc_runtime::syscall::syscall0(
                rustos_user_abi::syscall::SYS_RUSTOS_SCHED_DEMOTE_SELF,
            )
        };
        if status != 0 {
            debug_line(&format!("netd: role={role} scheduling demotion failed status={status}"));
            return false;
        }
    }
    let _ = role;
    true
}


pub(super) fn new_tcp_socket(rx_capacity: usize, tx_capacity: usize) -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0; rx_capacity]);
    let tx = tcp::SocketBuffer::new(vec![0; tx_capacity]);
    let mut socket = tcp::Socket::new(rx, tx);
    socket.set_ack_delay(None);
    socket
}

pub(super) fn smol_now() -> SmolInstant {
    smol_instant_at(StdInstant::now())
}

pub(super) fn smol_instant_at(now: StdInstant) -> SmolInstant {
    static START: OnceLock<StdInstant> = OnceLock::new();
    let start = START.get_or_init(|| now);
    SmolInstant::from_millis(now.saturating_duration_since(*start).as_millis().min(i64::MAX as u128) as i64)
}
