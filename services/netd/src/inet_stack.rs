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
            INET_TCP_BUFFER_CAPACITY,
            INET_TCP_BUFFER_CAPACITY,
        ));
        inet_tcp::forget_tcp_termination(handle);
        handle
    }

    pub(super) fn remove(&mut self, transport: InetTransport, immediate_abort: bool) {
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
            socket.abort();
        } else {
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

    pub(super) fn closing_deadline(&self) -> Option<StdInstant> {
        self.closing.iter().map(|socket| socket.deadline).min()
    }

    fn reap_closing(&mut self, now: StdInstant) {
        let generation = packet_batch_generation();
        let sockets = &mut self.sockets;
        self.closing.retain_mut(|closing| {
            let socket = sockets.get_mut::<tcp::Socket>(closing.handle);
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
                inet_tcp::observe_tcp_states(&self.sockets);
                changed = true;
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
        if owner || timer_sweep_due {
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

fn submit_staged_frames(records: &[u8], frames: usize) -> Option<usize> {
    match packet_tx_batch(records, frames) {
        Ok(accepted) => Some(accepted),
        Err(libc::EAGAIN) => Some(0),
        Err(_) => None,
    }
}

/// Owns the receive batch buffer so an empty poll costs one broker call and no
/// allocation, and a busy ring costs one call per `NET_BROKER_BATCH_MAX_FRAMES`.
pub(super) struct BrokerDevice {
    rx_batch: Vec<u8>,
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
}

impl Default for BrokerDevice {
    fn default() -> Self {
        Self {
            ring_rx_enabled: true,
            rx_batch: vec![0; NET_BROKER_BATCH_BUFFER_BYTES],
            rx_pos: 0,
            rx_end: 0,
            rx_left: 0,
            rx_generation: 0,
            tx: crate::tx_staging::TxStaging::new(packet_batch_generation()),
            loopback_rx: VecDeque::new(),
            errors: inet_datagram::ErrorIngress::default(),
        }
    }
}

impl BrokerDevice {
    fn flush_tx(&mut self) {
        self.tx.flush(packet_batch_generation(), submit_staged_frames);
    }

    /// Next external frame as a range of `rx_batch`, refilling it from the
    /// ring when drained. Frames drawn under an earlier session generation are
    /// never delivered.
    fn next_ring_frame(&mut self) -> Option<core::ops::Range<usize>> {
        if self.rx_left != 0 && self.rx_generation != packet_batch_generation() {
            self.rx_left = 0;
        }
        if self.rx_left == 0 {
            let generation = packet_batch_generation();
            let refill = packet_rx_batch(self.rx_batch.as_mut_slice(), NET_BROKER_BATCH_MAX_FRAMES);
            let (frames, used) = refill.ok()?;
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
        if !self.tx.offer(packet_batch_generation(), submit_staged_frames) {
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
        let range = self.next_ring_frame()?;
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
        if !self.tx.offer(packet_batch_generation(), submit_staged_frames) {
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

impl TxToken for BrokerTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let len = len.min(NET_BROKER_PACKET_MTU);
        self.tx.stage(len, |frame| {
            let result = f(frame);
            (result, !maybe_reflect_loopback(frame, self.loopback_rx))
        })
    }
}

/// Keep the every-other-segment ACK rule in smoltcp. Only shorten the wait
/// for the last unacknowledged segment of a burst, which may gate the peer.
pub(super) fn new_tcp_socket(rx_capacity: usize, tx_capacity: usize) -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0; rx_capacity]);
    let tx = tcp::SocketBuffer::new(vec![0; tx_capacity]);
    let mut socket = tcp::Socket::new(rx, tx);
    // timing(pace): bounded TCP delayed ACK, not a polling cadence.
    socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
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
        assert_eq!(socket.ack_delay(), Some(smoltcp::time::Duration::from_millis(2)));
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
}
