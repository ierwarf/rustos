//! Embedded smoltcp stack and the packet-broker device it drives.
//!
//! - **Owner:** `netd` owns the stack; the DVM provider owns the packet ring.
//! - **Boundary:** Ingress frames from the packet broker are untrusted wire bytes.
//! - **Lifecycle:** Created lazily once the provider is active; polled by the readiness worker and request handlers under the state lock.
//! - **Concurrency:** Every access holds the global `NetState` mutex; bounded ingress per turn.
//! - **Failure:** Broker errors surface as idle polls; silent timer transitions are caught by the periodic readiness sweep.
//! - **Forbidden:** No poll outside the state lock, no unbounded ingress per turn, no readiness change without a sweep request.
//! - **Evidence:** `readiness_tests`, `error_queue` tests, `dvm-network-ingress`.

use rustos_user_abi::syscall::net_broker_batch_frame;
#[cfg(test)]
use rustos_user_abi::syscall::net_broker_batch_record_len;

use super::*;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, EthernetRepr,
    Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv6Packet, Ipv6Repr, NdiscNeighborFlags,
    NdiscRepr, RawHardwareAddress,
};

pub(super) const LINK_LOCAL_IPV6: Ipv6Address =
    Ipv6Address::new(0xfe80, 0, 0, 0, 0x5054, 0x00ff, 0xfe12, 0x3456);

/// Whether `addr` is one of this stack's own addresses (loopback included).
pub(super) fn is_local_address(addr: IpAddress) -> bool {
    match addr {
        IpAddress::Ipv4(addr) => is_local_ipv4(addr),
        IpAddress::Ipv6(addr) => is_local_ipv6(addr),
    }
}

fn is_local_ipv4(addr: Ipv4Address) -> bool {
    addr.octets()[0] == 127 || addr == QEMU_USERNET_ADDR
}

fn is_local_ipv6(addr: Ipv6Address) -> bool {
    addr.is_loopback() || addr == LINK_LOCAL_IPV6
}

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
    pub(super) device: BrokerDevice,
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
}

impl InetStack {
    pub(super) fn new() -> Result<Self, i32> {
        if packet_provider_state()? != PacketProviderState::Active {
            return Err(libc::ENODEV);
        }
        let mut device = BrokerDevice::default();
        let mut config = SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC));
        // TCP sequence/stack randomness must not share a deterministic boot seed.
        let seed = mint_socket_token()?;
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
        seed_loopback_neighbors(&mut device);
        let stack = Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            // Unpredictable start so off-path peers cannot guess the next source port.
            next_port: 49152 + (seed % 16384) as u16,
            closing: Vec::new(),
            readiness_dirty: false,
            last_timer_sweep: StdInstant::now(),
        };
        Ok(stack)
    }

    pub(super) fn add_tcp_socket(&mut self) -> SocketHandle {
        let handle = self.sockets.add(new_tcp_socket(
            INET_TCP_RX_BUFFER_CAPACITY,
            INET_TCP_TX_BUFFER_CAPACITY,
        ));
        inet_tcp::forget_tcp_termination(handle);
        handle
    }

    pub(super) fn remove(&mut self, transport: InetTransport, immediate_abort: bool) {
        self.remove_with_pending_tx(transport, immediate_abort, VecDeque::new());
    }

    pub(super) fn remove_with_pending_tx(
        &mut self,
        transport: InetTransport,
        immediate_abort: bool,
        mut pending_tx: VecDeque<u8>,
    ) {
        let handle = transport.handle();
        if transport.is_datagram() {
            self.sockets.remove(handle);
            return;
        }
        if self.closing.len() == INET_CLOSING_CAPACITY {
            self.reap_closing(StdInstant::now());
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
                });
                return;
            }
            // No unbounded teardown queue. Under saturation make one
            // best-effort reset attempt, but never reset a graceful TIME-WAIT.
            if !time_wait {
                self.sockets.get_mut::<tcp::Socket>(handle).abort();
                let _ = self.iface.poll_egress(smol_instant_at(now), &mut self.device, &mut self.sockets);
                self.device.flush_tx();
            }
        }
        self.sockets.remove(handle);
        inet_tcp::forget_tcp_termination(handle);
    }

    /// Frames this stack addressed to itself that no ingress pass delivered yet.
    pub(super) fn loopback_pending(&self) -> bool {
        !self.device.loopback_rx.is_empty()
    }

    pub(super) fn closing_deadline(&self) -> Option<StdInstant> {
        self.closing.iter().map(|socket| socket.deadline).min()
    }

    pub(super) fn flush_stream_egress(&mut self, now: SmolInstant) -> bool {
        if !self.device.tx.blocked {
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
        self.device.tx.blocked
    }

    fn reap_closing(&mut self, now: StdInstant) {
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
                sockets.remove(closing.handle);
                inet_tcp::forget_tcp_termination(closing.handle);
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
        let now = StdInstant::now();
        let (outcome, changed) = self.poll_turn(1, now, smol_instant_at(now), false);
        (outcome.ingress, changed)
    }

    /// Ingress may generate immediate replies directly. Other egress scans
    /// the socket set, so do that once per small RX quantum, not per frame.
    fn poll_turn(&mut self, budget: usize, wall: StdInstant, now: SmolInstant, owner: bool) -> (BudgetOutcome, bool) {
        let mut outcome = BudgetOutcome::IDLE;
        let mut changed = false;
        let mut left = budget;
        self.device.rx_ring_drained = false;
        // Retire the previous session's closing tuples before any egress.
        if !self.closing.is_empty() {
            self.reap_closing(wall);
        }
        // The retained suffix goes first, even when the stack itself has
        // no more protocol work scheduled.
        if self.device.tx.blocked {
            self.device.flush_tx();
        }
        if left != 0 {
            self.iface.poll_maintenance(now);
        }
        while left != 0 && !self.device.tx.blocked {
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
                    inet_tcp::observe_tcp_states(&self.sockets);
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
            // Frames staged by ingress replies or egress (a new connection's
            // SYN, ACKs) leave now, not after the rest of this turn's receive
            // budget: a turn can chew through hundreds of frames of another
            // flow, and a SYN held behind them delays that handshake by the
            // whole turn.
            if !self.device.tx.blocked {
                self.device.flush_tx();
            }
            // An egress pass can reflect a packet into loopback even when
            // ingress just saw empty. Count that towards the same RX budget.
            outcome.exhausted = !drained || !self.device.loopback_rx.is_empty();
            if drained && self.device.loopback_rx.is_empty() {
                break;
            }
        }
        if !self.device.tx.blocked {
            self.device.flush_tx();
        }
        if !self.closing.is_empty() {
            self.reap_closing(wall);
        }
        outcome.tx_blocked = self.device.tx.blocked;
        // smoltcp needs a TX token even to accept ingress. When staging is
        // blocked, wait for TX progress instead of spinning on RX backlog.
        outcome.exhausted &= !outcome.tx_blocked;
        changed |= self.device.errors.len() != 0;
        let timer_sweep_due = left != budget
            && wall.saturating_duration_since(self.last_timer_sweep) >= INET_TIMER_SWEEP_INTERVAL;
        // The owner also visits timer-only transitions, for which smoltcp
        // may report no packet/state change. Local loopback retains its
        // existing periodic sweep without requiring an owner turn.
        if (owner && changed) || timer_sweep_due {
            inet_tcp::observe_tcp_states(&self.sockets);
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
        self.device.ring_rx_enabled = false;
        self.poll_budget(budget);
        self.device.ring_rx_enabled = true;
    }

    /// Runs up to `budget` poll turns. `ingress` is whether any turn consumed a
    /// frame, independently of readiness; `exhausted` is whether the budget
    /// ran out while frames were still arriving, so more may be waiting.
    pub(super) fn poll_budget(&mut self, budget: usize) -> BudgetOutcome {
        let wall = StdInstant::now();
        self.poll_turn(budget, wall, smol_instant_at(wall), false).0
    }

    pub(super) fn poll_owner_budget_at(&mut self, budget: usize, wall: StdInstant, smol: SmolInstant) -> BudgetOutcome {
        self.poll_turn(budget, wall, smol, true).0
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

fn submit_staged_frames(records: &[u8], frames: usize, mapped: bool) -> Option<usize> {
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

/// Owns the receive batch buffer so an empty poll costs one broker call and no
/// allocation, and a busy ring costs one call per `NET_BROKER_BATCH_MAX_FRAMES`.
pub(super) struct BrokerDevice {
    rx_batch: crate::tx_staging::BatchBuffer,
    rx_pos: usize,
    rx_end: usize,
    rx_left: usize,
    /// `packet_provider::packet_batch_generation` when `rx_batch` was filled.
    rx_generation: u64,
    tx: crate::tx_staging::TxStaging,
    pub(super) loopback_rx: VecDeque<Vec<u8>>,
    pub(super) errors: inet_datagram::ErrorIngress,
    /// Whether `receive` may refill from the packet ring. Only the stack
    /// owner's turn reads the ring; `settle_local` clears it so a request can
    /// finish loopback work without a broker call.
    ring_rx_enabled: bool,
    rx_ring_drained: bool,
}

impl Default for BrokerDevice {
    fn default() -> Self {
        let generation = packet_batch_generation();
        let (rx_batch, tx) = match map_packet_batch_arena() {
            Some(arena) => (
                crate::tx_staging::BatchBuffer::new_mapped(
                    arena.ptr_at(rustos_user_abi::syscall::NET_BROKER_BATCH_RX_OFFSET),
                    NET_BROKER_BATCH_BUFFER_BYTES,
                    NET_BROKER_BATCH_BUFFER_BYTES,
                    std::sync::Arc::clone(&arena) as std::sync::Arc<dyn core::any::Any + Send + Sync>,
                ),
                crate::tx_staging::TxStaging::new_mapped(
                    generation,
                    arena.ptr_at(rustos_user_abi::syscall::NET_BROKER_BATCH_TX_OFFSET),
                    arena,
                ),
            ),
            None => (
                crate::tx_staging::BatchBuffer::new_heap(
                    NET_BROKER_BATCH_BUFFER_BYTES,
                    NET_BROKER_BATCH_BUFFER_BYTES,
                ),
                crate::tx_staging::TxStaging::new(generation),
            ),
        };
        Self {
            ring_rx_enabled: true,
            rx_ring_drained: false,
            rx_batch,
            rx_pos: 0,
            rx_end: 0,
            rx_left: 0,
            rx_generation: 0,
            tx,
            loopback_rx: VecDeque::new(),
            errors: inet_datagram::ErrorIngress::default(),
        }
    }
}

impl BrokerDevice {
    fn flush_tx(&mut self) {
        let mapped = self.tx.records.is_mapped();
        self.tx.flush(packet_batch_generation(), |r, f| submit_staged_frames(r, f, mapped));
    }

    /// Next external frame as a range of `rx_batch`, refilling it from the
    /// ring when drained. Frames drawn under an earlier session generation are
    /// never delivered.
    fn next_ring_frame(&mut self) -> Option<core::ops::Range<usize>> {
        if self.rx_left != 0 && self.rx_generation != packet_batch_generation() {
            self.rx_left = 0;
        }
        if self.rx_left == 0 {
            if self.rx_ring_drained {
                return None;
            }
            let generation = packet_batch_generation();
            let refill = if self.rx_batch.is_mapped() {
                packet_rx_batch_mapped(self.rx_batch.len(), NET_BROKER_BATCH_MAX_FRAMES)
            } else {
                packet_rx_batch(&mut self.rx_batch, NET_BROKER_BATCH_MAX_FRAMES)
            };
            let Ok((frames, used)) = refill else {
                self.rx_ring_drained = true;
                return None;
            };
            if frames < NET_BROKER_BATCH_MAX_FRAMES {
                self.rx_ring_drained = true;
            }
            if frames == 0 || used > self.rx_batch.len() {
                return None;
            }
            (self.rx_pos, self.rx_end, self.rx_left, self.rx_generation) = (0, used, frames, generation);
        }
        let Some((range, next)) = net_broker_batch_frame(&self.rx_batch[..self.rx_end], self.rx_pos) else {
            // A record the kernel framed badly ends the batch.
            self.rx_left = 0;
            return None;
        };
        self.rx_pos = next;
        self.rx_left -= 1;
        Some(range)
    }
}

pub(super) enum BrokerRxToken<'a> {
    Borrowed(&'a [u8]),
    /// Loopback already owns this frame. Hand that ownership to the receive
    /// token instead of copying it into the external-provider scratch area.
    Owned(Vec<u8>),
}

pub(super) struct BrokerTxToken<'a> {
    loopback_rx: &'a mut VecDeque<Vec<u8>>,
    tx: &'a mut crate::tx_staging::TxStaging,
}

impl Device for BrokerDevice {
    type RxToken<'a> = BrokerRxToken<'a>;
    type TxToken<'a> = BrokerTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mapped = self.tx.records.is_mapped();
        if !self.tx.offer(packet_batch_generation(), |r, f| {
            submit_staged_frames(r, f, mapped)
        }) {
            return None;
        }
        if let Some(mut frame) = self.loopback_rx.pop_front() {
            frame.truncate(NET_BROKER_PACKET_MTU);
            self.errors.record(&frame);
            return Some((
                BrokerRxToken::Owned(frame),
                BrokerTxToken {
                    loopback_rx: &mut self.loopback_rx,
                    tx: &mut self.tx,
                },
            ));
        }
        if !self.ring_rx_enabled {
            return None;
        }
        let range = loop {
            let candidate = self.next_ring_frame()?;
            if verify_rx_frame_checksum(&self.rx_batch[candidate.clone()]) {
                break candidate;
            }
        };
        self.errors.record(&self.rx_batch[range.clone()]);
        Some((
            BrokerRxToken::Borrowed(&self.rx_batch[range]),
            BrokerTxToken {
                loopback_rx: &mut self.loopback_rx,
                tx: &mut self.tx,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        let mapped = self.tx.records.is_mapped();
        if !self.tx.offer(packet_batch_generation(), |r, f| {
            submit_staged_frames(r, f, mapped)
        }) {
            return None;
        }
        Some(BrokerTxToken {
            loopback_rx: &mut self.loopback_rx,
            tx: &mut self.tx,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = NET_BROKER_PACKET_MTU;
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

impl RxToken for BrokerRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        match self {
            Self::Borrowed(frame) => f(frame),
            Self::Owned(frame) => f(&frame),
        }
    }
}

pub(super) fn seed_loopback_neighbors(device: &mut BrokerDevice) {
    let push_arp = |queue: &mut VecDeque<Vec<u8>>, src_ip: Ipv4Address| {
        let arp_repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: QEMU_USERNET_MAC,
            source_protocol_addr: src_ip,
            target_hardware_addr: QEMU_USERNET_MAC,
            target_protocol_addr: QEMU_USERNET_ADDR,
        };
        let eth_repr = EthernetRepr {
            src_addr: QEMU_USERNET_MAC,
            dst_addr: QEMU_USERNET_MAC,
            ethertype: EthernetProtocol::Arp,
        };
        let mut frame = vec![0_u8; eth_repr.buffer_len() + arp_repr.buffer_len()];
        let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
        eth_repr.emit(&mut eth_pkt);
        let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
        arp_repr.emit(&mut arp_pkt);
        queue.push_back(frame);
    };
    let push_na = |queue: &mut VecDeque<Vec<u8>>, src_ip: Ipv6Address| {
        let advert = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: src_ip,
            lladdr: Some(RawHardwareAddress::from_bytes(&QEMU_USERNET_MAC.0)),
        });
        let ip_repr = Ipv6Repr {
            src_addr: src_ip,
            dst_addr: Ipv6Address::LOCALHOST,
            next_header: IpProtocol::Icmpv6,
            payload_len: advert.buffer_len(),
            hop_limit: 255,
        };
        let eth_repr = EthernetRepr {
            src_addr: QEMU_USERNET_MAC,
            dst_addr: QEMU_USERNET_MAC,
            ethertype: EthernetProtocol::Ipv6,
        };
        let mut frame =
            vec![0_u8; eth_repr.buffer_len() + ip_repr.buffer_len() + advert.buffer_len()];
        let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
        eth_repr.emit(&mut eth_pkt);
        let mut ip_pkt = Ipv6Packet::new_unchecked(eth_pkt.payload_mut());
        ip_repr.emit(&mut ip_pkt);
        let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
        advert.emit(
            &ip_repr.src_addr,
            &ip_repr.dst_addr,
            &mut icmp_pkt,
            &ChecksumCapabilities::default(),
        );
        queue.push_back(frame);
    };
    push_arp(&mut device.loopback_rx, Ipv4Address::LOCALHOST);
    push_arp(&mut device.loopback_rx, QEMU_USERNET_ADDR);
    push_na(&mut device.loopback_rx, Ipv6Address::LOCALHOST);
    push_na(&mut device.loopback_rx, LINK_LOCAL_IPV6);
}

/// Whether `frame` is a TCP or UDP segment addressed to this stack.
fn is_local_tcp_or_udp(frame: &[u8]) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    match eth.ethertype() {
        EthernetProtocol::Ipv4 => Ipv4Packet::new_checked(eth.payload()).is_ok_and(|ip| {
            is_local_ipv4(ip.dst_addr())
                && matches!(ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp)
        }),
        EthernetProtocol::Ipv6 => Ipv6Packet::new_checked(eth.payload()).is_ok_and(|ip| {
            is_local_ipv6(ip.dst_addr())
                && matches!(ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp)
        }),
        _ => false,
    }
}

fn maybe_reflect_loopback(frame: &[u8], loopback_rx: &mut VecDeque<Vec<u8>>) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    match eth.ethertype() {
        EthernetProtocol::Arp => {
            let Ok(arp) = ArpPacket::new_checked(eth.payload()) else {
                return false;
            };
            let Ok(ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Request,
                source_hardware_addr,
                source_protocol_addr,
                target_protocol_addr,
                ..
            }) = ArpRepr::parse(&arp) else {
                return false;
            };
            if !is_local_ipv4(target_protocol_addr) {
                return false;
            }
            let reply_repr = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: QEMU_USERNET_MAC,
                source_protocol_addr: target_protocol_addr,
                target_hardware_addr: source_hardware_addr,
                target_protocol_addr: source_protocol_addr,
            };
            let eth_repr = EthernetRepr {
                src_addr: QEMU_USERNET_MAC,
                dst_addr: source_hardware_addr,
                ethertype: EthernetProtocol::Arp,
            };
            let mut reply = vec![0_u8; eth_repr.buffer_len() + reply_repr.buffer_len()];
            let mut eth_pkt = EthernetFrame::new_unchecked(&mut reply);
            eth_repr.emit(&mut eth_pkt);
            let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
            reply_repr.emit(&mut arp_pkt);
            loopback_rx.push_back(reply);
            true
        }
        EthernetProtocol::Ipv4 => {
            let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                return false;
            };
            if is_local_ipv4(ip.dst_addr()) {
                loopback_rx.push_back(frame.to_vec());
                true
            } else {
                false
            }
        }
        EthernetProtocol::Ipv6 => {
            let Ok(ip) = Ipv6Packet::new_checked(eth.payload()) else {
                return false;
            };
            if is_local_ipv6(ip.dst_addr()) {
                loopback_rx.push_back(frame.to_vec());
                return true;
            }
            if ip.next_header() == IpProtocol::Icmpv6 {
                if let Ok(icmp) = Icmpv6Packet::new_checked(ip.payload()) {
                    if let Ok(Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr, .. })) =
                        Icmpv6Repr::parse(
                            &ip.src_addr(),
                            &ip.dst_addr(),
                            &icmp,
                            &ChecksumCapabilities::ignored(),
                        )
                    {
                        if is_local_ipv6(target_addr) {
                            let advert = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                                flags: NdiscNeighborFlags::SOLICITED
                                    | NdiscNeighborFlags::OVERRIDE,
                                target_addr,
                                lladdr: Some(RawHardwareAddress::from_bytes(&QEMU_USERNET_MAC.0)),
                            });
                            let dst_ip = if ip.src_addr().is_unspecified() {
                                Ipv6Address::LOCALHOST
                            } else {
                                ip.src_addr()
                            };
                            let ip_repr = Ipv6Repr {
                                src_addr: target_addr,
                                dst_addr: dst_ip,
                                next_header: IpProtocol::Icmpv6,
                                payload_len: advert.buffer_len(),
                                hop_limit: 255,
                            };
                            let eth_repr = EthernetRepr {
                                src_addr: QEMU_USERNET_MAC,
                                dst_addr: eth.src_addr(),
                                ethertype: EthernetProtocol::Ipv6,
                            };
                            let total = eth_repr.buffer_len()
                                + ip_repr.buffer_len()
                                + advert.buffer_len();
                            let mut reply = vec![0_u8; total];
                            let mut eth_pkt = EthernetFrame::new_unchecked(&mut reply);
                            eth_repr.emit(&mut eth_pkt);
                            let mut ip_pkt = Ipv6Packet::new_unchecked(eth_pkt.payload_mut());
                            ip_repr.emit(&mut ip_pkt);
                            let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
                            advert.emit(
                                &ip_repr.src_addr,
                                &ip_repr.dst_addr,
                                &mut icmp_pkt,
                                &ChecksumCapabilities::default(),
                            );
                            loopback_rx.push_back(reply);
                            return true;
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

#[inline(always)]
fn csum_add_bytes(data: &[u8]) -> u64 {
    let mut s0 = 0_u64;
    let mut s1 = 0_u64;
    let mut s2 = 0_u64;
    let mut s3 = 0_u64;
    let mut blocks = data.chunks_exact(16);
    for blk in blocks.by_ref() {
        s0 = s0.wrapping_add(u64::from(u32::from_ne_bytes([blk[0], blk[1], blk[2], blk[3]])));
        s1 = s1.wrapping_add(u64::from(u32::from_ne_bytes([blk[4], blk[5], blk[6], blk[7]])));
        s2 = s2.wrapping_add(u64::from(u32::from_ne_bytes([blk[8], blk[9], blk[10], blk[11]])));
        s3 = s3.wrapping_add(u64::from(u32::from_ne_bytes([blk[12], blk[13], blk[14], blk[15]])));
    }
    let mut sum = s0.wrapping_add(s1).wrapping_add(s2).wrapping_add(s3);
    let mut words = blocks.remainder().chunks_exact(4);
    for w in words.by_ref() {
        sum = sum.wrapping_add(u64::from(u32::from_ne_bytes([w[0], w[1], w[2], w[3]])));
    }
    let mut pairs = words.remainder().chunks_exact(2);
    for p in pairs.by_ref() {
        sum = sum.wrapping_add(u64::from(u16::from_ne_bytes([p[0], p[1]])));
    }
    if let Some(&last) = pairs.remainder().first() {
        sum = sum.wrapping_add(u64::from(u16::from_ne_bytes([last, 0])));
    }
    sum
}

#[inline(always)]
fn csum_finish(acc: u64) -> u16 {
    let mut s = (acc & 0xffff_ffff) + (acc >> 32);
    s = (s & 0xffff) + ((s >> 16) & 0xffff) + (s >> 32);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    (s as u16).to_be()
}

#[inline(always)]
fn ipv4_l4_csum(ip_addrs: &[u8], proto: u8, l4: &[u8]) -> u16 {
    let pseudo = u64::from(u32::from_ne_bytes([ip_addrs[0], ip_addrs[1], ip_addrs[2], ip_addrs[3]]))
        + u64::from(u32::from_ne_bytes([ip_addrs[4], ip_addrs[5], ip_addrs[6], ip_addrs[7]]))
        + u64::from(u16::from_ne_bytes([0, proto]))
        + u64::from(u16::from_ne_bytes((l4.len() as u16).to_be_bytes()));
    csum_finish(pseudo + csum_add_bytes(l4))
}

#[inline(always)]
fn ipv6_l4_csum(ip_addrs: &[u8], next_hdr: u8, l4: &[u8]) -> u16 {
    let pseudo = csum_add_bytes(ip_addrs)
        + u64::from(u32::from_ne_bytes((l4.len() as u32).to_be_bytes()))
        + u64::from(u16::from_ne_bytes([0, next_hdr]));
    csum_finish(pseudo + csum_add_bytes(l4))
}

fn verify_rx_frame_checksum(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 => {
            let ip = &frame[14..];
            if ip.len() < 20 || ip[0] >> 4 != 4 {
                return false;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip.len() {
                return false;
            }
            let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if tot < ihl || tot > ip.len() {
                return false;
            }
            if csum_finish(csum_add_bytes(&ip[..ihl])) != 0xffff {
                return false;
            }
            if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
                return true;
            }
            let l4 = &ip[ihl..tot];
            match ip[9] {
                6 => l4.len() >= 20 && ipv4_l4_csum(&ip[12..20], 6, l4) == 0xffff,
                17 => {
                    l4.len() >= 8
                        && (l4[6..8] == [0, 0] || ipv4_l4_csum(&ip[12..20], 17, l4) == 0xffff)
                }
                1 => l4.len() >= 4 && csum_finish(csum_add_bytes(l4)) == 0xffff,
                _ => true,
            }
        }
        0x86dd => {
            let ip = &frame[14..];
            if ip.len() < 40 || ip[0] >> 4 != 6 {
                return false;
            }
            let plen = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if 40 + plen > ip.len() {
                return false;
            }
            let l4 = &ip[40..40 + plen];
            match ip[6] {
                6 => l4.len() >= 20 && ipv6_l4_csum(&ip[8..40], 6, l4) == 0xffff,
                17 => {
                    l4.len() >= 8
                        && l4[6..8] != [0, 0]
                        && ipv6_l4_csum(&ip[8..40], 17, l4) == 0xffff
                }
                58 => l4.len() >= 4 && ipv6_l4_csum(&ip[8..40], 58, l4) == 0xffff,
                _ => true,
            }
        }
        _ => true,
    }
}

fn fill_tx_frame_checksum(frame: &mut [u8]) {
    if frame.len() < 14 {
        return;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 => {
            let ip = &mut frame[14..];
            if ip.len() < 20 || ip[0] >> 4 != 4 {
                return;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip.len() {
                return;
            }
            let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if tot < ihl || tot > ip.len() {
                return;
            }
            ip[10..12].fill(0);
            let hdr_csum = !csum_finish(csum_add_bytes(&ip[..ihl]));
            ip[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
            if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
                return;
            }
            let mut addrs = [0_u8; 8];
            addrs.copy_from_slice(&ip[12..20]);
            let proto = ip[9];
            let l4 = &mut ip[ihl..tot];
            match proto {
                6 if l4.len() >= 20 => {
                    l4[16..18].fill(0);
                    let sum = !ipv4_l4_csum(&addrs, 6, l4);
                    l4[16..18].copy_from_slice(&sum.to_be_bytes());
                }
                17 if l4.len() >= 8 => {
                    l4[6..8].fill(0);
                    let sum = !ipv4_l4_csum(&addrs, 17, l4);
                    let wire = if sum == 0 { 0xffff } else { sum };
                    l4[6..8].copy_from_slice(&wire.to_be_bytes());
                }
                1 if l4.len() >= 4 => {
                    l4[2..4].fill(0);
                    let sum = !csum_finish(csum_add_bytes(l4));
                    l4[2..4].copy_from_slice(&sum.to_be_bytes());
                }
                _ => {}
            }
        }
        0x86dd => {
            let ip = &mut frame[14..];
            if ip.len() < 40 || ip[0] >> 4 != 6 {
                return;
            }
            let plen = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if 40 + plen > ip.len() {
                return;
            }
            let mut addrs = [0_u8; 32];
            addrs.copy_from_slice(&ip[8..40]);
            let next = ip[6];
            let l4 = &mut ip[40..40 + plen];
            match next {
                6 if l4.len() >= 20 => {
                    l4[16..18].fill(0);
                    let sum = !ipv6_l4_csum(&addrs, 6, l4);
                    l4[16..18].copy_from_slice(&sum.to_be_bytes());
                }
                17 if l4.len() >= 8 => {
                    l4[6..8].fill(0);
                    let sum = !ipv6_l4_csum(&addrs, 17, l4);
                    let wire = if sum == 0 { 0xffff } else { sum };
                    l4[6..8].copy_from_slice(&wire.to_be_bytes());
                }
                58 if l4.len() >= 4 => {
                    l4[2..4].fill(0);
                    let sum = !ipv6_l4_csum(&addrs, 58, l4);
                    l4[2..4].copy_from_slice(&sum.to_be_bytes());
                }
                _ => {}
            }
        }
        _ => {}
    }
}

impl TxToken for BrokerTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let len = len.min(NET_BROKER_PACKET_MTU);
        self.tx.stage(len, |frame| {
            let result = f(frame);
            // A TCP/UDP segment this stack sends itself is never verified:
            // smoltcp ignores checksums and its bytes never reach a wire or an
            // application. ICMP keeps one: ping sockets return the header.
            if !is_local_tcp_or_udp(frame) {
                fill_tx_frame_checksum(frame);
            }
            (result, !maybe_reflect_loopback(frame, self.loopback_rx))
        })
    }
}

/// Because `poll_turn` drains the full available RX batch before running
/// `poll_egress`, disabling delayed ACK coalesces per-batch ACKs automatically
/// while avoiding a 2 ms timer stall on the trailing segment of a peer burst.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_socket_factory_preserves_delayed_ack_for_custom_buffers() {
        let socket = new_tcp_socket(65_536, 131_072);
        assert_eq!(socket.ack_delay(), None);
        assert_eq!(socket.recv_capacity(), 65_536);
        assert_eq!(socket.send_capacity(), 131_072);
    }

    #[test]
    fn owner_budget_leaves_another_turn_when_slices_have_more_ingress() {
        let wall = StdInstant::now();
        let now = smol_instant_at(wall);
        let mut device = BrokerDevice::default();
        device.ring_rx_enabled = false;
        let mut frame = vec![0; 60];
        frame[0..6].copy_from_slice(&QEMU_USERNET_MAC.0);
        frame[12..14].copy_from_slice(&0x88b5_u16.to_be_bytes());
        let budget = 2 * NET_BROKER_BATCH_MAX_FRAMES;
        for _ in 0..=budget {
            device.loopback_rx.push_back(frame.clone());
        }
        let iface = Interface::new(SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC)), &mut device, now);
        let mut stack = InetStack {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            next_port: 49152,
            closing: Vec::new(),
            readiness_dirty: false,
            last_timer_sweep: wall,
        };
        let first = stack.poll_owner_budget_at(budget, wall, now);
        assert!(first.ingress && first.exhausted);
        assert_eq!(stack.device.loopback_rx.len(), 1);
        let next = stack.poll_owner_budget_at(budget, wall, now);
        assert!(next.ingress && !next.exhausted);
        assert!(stack.device.loopback_rx.is_empty());
    }

    fn loopback_test_stack(wall: StdInstant, now: SmolInstant) -> InetStack {
        let mut device = BrokerDevice::default();
        device.ring_rx_enabled = false;
        let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC)), &mut device, now);
        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), 24));
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 8));
        });
        seed_loopback_neighbors(&mut device);
        let mut stack = InetStack {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            next_port: 49152,
            closing: Vec::new(),
            readiness_dirty: false,
            last_timer_sweep: wall,
        };
        // Deliver the seeded neighbour entries.
        stack.poll_owner_budget_at(64, wall, now);
        assert!(!stack.loopback_pending());
        stack
    }

    /// Egress outside the stack pass (stream drain, window update) reflects
    /// local segments into loopback without delivering them. The owner must
    /// see that as owed work; an ingress pass then delivers the frame.
    #[test]
    fn stream_egress_leaves_loopback_owed_until_an_ingress_pass() {
        let wall = StdInstant::now();
        let now = smol_instant_at(wall);
        let mut stack = loopback_test_stack(wall, now);
        let udp_socket = || {
            let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
            let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
            udp::Socket::new(rx, tx)
        };
        let local = IpAddress::Ipv4(Ipv4Address::LOCALHOST);
        let sender = stack.sockets.add(udp_socket());
        let receiver = stack.sockets.add(udp_socket());
        stack.sockets.get_mut::<udp::Socket>(sender).bind(IpEndpoint::new(local, 4000)).unwrap();
        stack.sockets.get_mut::<udp::Socket>(receiver).bind(IpEndpoint::new(local, 4001)).unwrap();
        stack.sockets.get_mut::<udp::Socket>(sender)
            .send_slice(b"ping", IpEndpoint::new(local, 4001))
            .unwrap();
        assert!(!stack.flush_stream_egress(now));
        assert!(stack.loopback_pending(), "reflected frame waits for ingress");
        assert!(!stack.sockets.get_mut::<udp::Socket>(receiver).can_recv());
        stack.poll_owner_budget_at(64, wall, now);
        assert!(!stack.loopback_pending());
        let (bytes, meta) = stack.sockets.get_mut::<udp::Socket>(receiver).recv().unwrap();
        assert_eq!(bytes, b"ping");
        assert_eq!(meta.endpoint, IpEndpoint::new(local, 4000));
    }

    #[test]
    fn loopback_receive_keeps_owned_bytes_and_external_scratch_untouched() {
        let mut device = BrokerDevice::default();
        device.rx_batch.fill(0xa5);
        let frame = vec![0x3c; 64];
        let original = frame.as_ptr();
        device.loopback_rx.push_back(frame);
        {
            let (rx, _tx) = device.receive(SmolInstant::from_millis(0)).unwrap();
            rx.consume(|bytes| {
                assert_eq!(bytes.as_ptr(), original);
                assert_eq!(bytes, &[0x3c; 64]);
            });
        }
        assert!(device.rx_batch.iter().all(|&byte| byte == 0xa5));
        assert!(device.loopback_rx.is_empty());
    }

    #[test]
    fn emitted_frames_queue_as_batch_records_until_flushed() {
        let mut device = BrokerDevice::default();
        for fill in [0x11_u8, 0x22] {
            let token = device.transmit(SmolInstant::from_millis(0)).unwrap();
            token.consume(61, |bytes| bytes.fill(fill));
        }
        assert_eq!(device.tx.frames, 2);
        let record = net_broker_batch_record_len(61);
        assert_eq!(device.tx.records.len(), 2 * record);
        let (range, next) = net_broker_batch_frame(&device.tx.records, 0).unwrap();
        assert!(device.tx.records[range].iter().all(|&b| b == 0x11));
        let (range, end) = net_broker_batch_frame(&device.tx.records, next).unwrap();
        assert!(device.tx.records[range].iter().all(|&b| b == 0x22));
        assert_eq!(end, device.tx.records.len());
        // The pad bytes of a 61-byte frame are zero, never stale data.
        assert_eq!(device.tx.records[4 + 61..record], [0; 3]);
    }

    #[test]
    fn abort_keeps_tcp_tuple_until_a_tx_token_accepts_reset() {
        let wall = StdInstant::now();
        let now = smol_instant_at(wall);
        let mut device = BrokerDevice::default();
        device.ring_rx_enabled = false;
        seed_loopback_neighbors(&mut device);
        let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC)), &mut device, now);
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), 24)).unwrap();
            addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8)).unwrap();
        });
        let mut stack = InetStack {
            iface, device, sockets: SocketSet::new(Vec::new()),
            next_port: 50000, closing: Vec::new(), readiness_dirty: false, last_timer_sweep: wall,
        };
        let server = stack.add_tcp_socket();
        stack.sockets.get_mut::<tcp::Socket>(server).listen(6000).unwrap();
        let handle = stack.add_tcp_socket();
        stack.sockets.get_mut::<tcp::Socket>(handle)
            .connect(stack.iface.context(), (IpAddress::v4(127, 0, 0, 1), 6000), 50000).unwrap();
        stack.poll_owner_budget_at(16, wall, now);
        assert_eq!(stack.sockets.get::<tcp::Socket>(handle).state(), tcp::State::Established);
        let generation = packet_batch_generation();
        stack.device.tx.stage(64, |buf| { buf.fill(0x11); ((), true) });
        stack.device.tx.flush(generation, |_, _| Some(0));
        stack.remove(InetTransport::Tcp(handle), true);
        stack.reap_closing(wall);
        assert_eq!(stack.closing.len(), 1);
        assert!(stack.sockets.get::<tcp::Socket>(handle).remote_endpoint().is_some());
        assert_eq!(stack.next_ephemeral_port(), Some(50001), "pending reset owns its port");

        // Return credit without opening a broker on the test host. The next
        // egress can stage the loopback RST before reaping the socket.
        stack.device.tx.flush(generation, |_, count| Some(count));
        stack.poll_owner_budget_at(8, wall, now);
        assert_eq!(stack.sockets.get::<tcp::Socket>(server).state(), tcp::State::Closed);
        assert!(stack.closing.is_empty());
        assert!(!stack.sockets.iter().any(|(id, _)| id == handle));
    }

    #[test]
    fn tx_backpressure_retains_only_the_unaccepted_suffix_in_order() {
        let now = SmolInstant::from_millis(0);
        let mut device = BrokerDevice::default();
        for fill in [0x11_u8, 0x22, 0x33] {
            device.transmit(now).unwrap().consume(61, |bytes| bytes.fill(fill));
        }
        let generation = device.tx.generation;
        device.tx.flush(generation, |_, frames| {
            assert_eq!(frames, 3);
            Some(1)
        });
        assert!(device.tx.blocked);
        assert_eq!(device.tx.frames, 2);
        assert!(device.transmit(now).is_none());
        device.loopback_rx.push_back(vec![0; 60]);
        assert!(device.receive(now).is_none());
        assert_eq!(device.loopback_rx.len(), 1, "must not dequeue before reply capacity");
        device.tx.flush(generation, |_, _| Some(0));
        assert_eq!(device.tx.frames, 2);
        device.tx.flush(generation, |records, frames| {
            assert_eq!(frames, 2);
            let (first, next) = net_broker_batch_frame(records, 0).unwrap();
            let (second, end) = net_broker_batch_frame(records, next).unwrap();
            assert_eq!(records[first], [0x22; 61]);
            assert_eq!(records[second], [0x33; 61]);
            assert_eq!(end, records.len());
            Some(frames)
        });
        assert_eq!(device.tx.frames, 0);
        assert!(device.receive(now).is_some());
    }

    #[test]
    fn deferred_tx_cannot_cross_a_dvm_session_generation() {
        let mut device = BrokerDevice::default();
        let now = SmolInstant::from_millis(0);
        device.transmit(now).unwrap().consume(61, |buf| buf.fill(0x11));
        let generation = device.tx.generation;
        device.tx.flush(generation, |_, _| Some(0));
        device.tx.flush(generation.wrapping_add(1), |_, _| panic!("stale TX submitted"));
        assert!(!device.tx.blocked);
        assert!(device.tx.records.is_empty());
    }

    #[test]
    fn receive_batch_hands_out_records_in_order_and_drops_a_retired_generation() {
        let mut device = BrokerDevice::default();
        let mut at = 0;
        for (len, fill) in [(60_usize, 0xa1_u8), (64, 0xb2)] {
            device.rx_batch[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
            device.rx_batch[at + 4..at + 4 + len].fill(fill);
            at += net_broker_batch_record_len(len);
        }
        (device.rx_pos, device.rx_end, device.rx_left) = (0, at, 2);
        device.rx_generation = packet_batch_generation();
        let first = device.next_ring_frame().unwrap();
        assert_eq!((first.len(), device.rx_batch[first.start]), (60, 0xa1));
        device.rx_generation = packet_batch_generation().wrapping_sub(1);
        // The second frame was drawn before the session changed: it is gone,
        // and the refill that follows finds no ring on a host test.
        assert!(device.next_ring_frame().is_none());
        assert_eq!(device.rx_left, 0);
    }

    #[test]
    fn fast_checksum_matches_smoltcp_across_ipv4_ipv6_and_odd_lengths() {
        for len in [1_usize, 7, 8, 9, 15, 20, 61, 1460] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
            let mut tcp = vec![0_u8; 20 + len];
            tcp[0..2].copy_from_slice(&12345_u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&80_u16.to_be_bytes());
            tcp[12] = 0x50;
            tcp[20..].copy_from_slice(&payload);
            let mut frame = vec![0_u8; 14 + 20 + tcp.len()];
            frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
            frame[14] = 0x45;
            frame[16..18].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
            frame[22] = 64;
            frame[23] = 6;
            frame[26..30].copy_from_slice(&[10, 0, 2, 15]);
            frame[30..34].copy_from_slice(&[10, 0, 2, 2]);
            frame[34..].copy_from_slice(&tcp);
            fill_tx_frame_checksum(&mut frame);
            assert!(verify_rx_frame_checksum(&frame));
            let ip = Ipv4Packet::new_checked(&frame[14..]).unwrap();
            assert!(ip.verify_checksum());
            let tcp_pkt = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp_pkt.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));

            let mut corrupt = frame.clone();
            corrupt[14 + 20 + 20] ^= 0x01;
            assert!(!verify_rx_frame_checksum(&corrupt));

            let mut v6 = vec![0_u8; 14 + 40 + tcp.len()];
            v6[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
            v6[14] = 0x60;
            v6[18..20].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
            v6[20] = 6;
            v6[21] = 64;
            v6[22..38].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            v6[38..54].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            v6[54..].copy_from_slice(&tcp);
            fill_tx_frame_checksum(&mut v6);
            assert!(verify_rx_frame_checksum(&v6));
            let ip6 = Ipv6Packet::new_checked(&v6[14..]).unwrap();
            let tcp6 = smoltcp::wire::TcpPacket::new_checked(ip6.payload()).unwrap();
            assert!(tcp6.verify_checksum(&ip6.src_addr().into(), &ip6.dst_addr().into()));
        }
    }
}
