//! Smoltcp `Device` adapters over the DVM packet-broker batch rings and shard loopback.
//!
//! - **Owner:** `netd` owns RX/TX staging cursors, generation checks, and loopback queues.
//! - **Boundary:** Broker ring frames are validated for checksums and session generation.
//! - **Lifecycle:** Default-built per shard; drops stale batches on session generation change.
//! - **Concurrency:** Owned inside `InetStack` under its shard lock.
//! - **Failure:** Backpressure sets `tx.blocked`; bad framing ends the current RX batch.
//! - **Forbidden:** Delivering frames across session generations or dequeuing while TX-blocked.
//! - **Evidence:** `inet_stack::tests`.

use super::*;

pub(crate) enum StackDevice {
    Dvm(BrokerDevice),
    Shard(ShardDevice),
}

impl StackDevice {
    pub(crate) fn loopback_rx_mut(&mut self) -> &mut VecDeque<Vec<u8>> {
        match self {
            Self::Dvm(d) => &mut d.loopback_rx,
            Self::Shard(s) => &mut s.loopback_rx,
        }
    }

    pub(crate) fn loopback_pending(&self) -> bool {
        match self {
            Self::Dvm(d) => !d.loopback_rx.is_empty(),
            Self::Shard(s) => !s.loopback_rx.is_empty(),
        }
    }

    pub(crate) fn errors_mut(&mut self) -> &mut inet_datagram::ErrorIngress {
        match self {
            Self::Dvm(d) => &mut d.errors,
            Self::Shard(s) => &mut s.errors,
        }
    }

    pub(crate) fn set_ring_rx_enabled(&mut self, enabled: bool) {
        if let Self::Dvm(d) = self {
            d.ring_rx_enabled = enabled;
        }
    }

    pub(crate) fn flush_tx(&mut self) {
        if let Self::Dvm(d) = self {
            d.flush_tx();
        }
    }

    pub(crate) fn tx_blocked(&self) -> bool {
        match self {
            Self::Dvm(d) => d.tx.blocked,
            Self::Shard(_) => false,
        }
    }

    pub(crate) fn dvm_mut(&mut self) -> Option<&mut BrokerDevice> {
        match self {
            Self::Dvm(d) => Some(d),
            Self::Shard(_) => None,
        }
    }

    pub(crate) fn shard_mut(&mut self) -> Option<&mut ShardDevice> {
        match self {
            Self::Dvm(_) => None,
            Self::Shard(s) => Some(s),
        }
    }
}

pub(crate) enum StackTxToken<'a> {
    Dvm(BrokerTxToken<'a>),
    Shard(ShardTxToken<'a>),
}

impl TxToken for StackTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        match self {
            Self::Dvm(tok) => tok.consume(len, f),
            Self::Shard(tok) => tok.consume(len, f),
        }
    }
}

impl Device for StackDevice {
    type RxToken<'a> = BrokerRxToken<'a>;
    type TxToken<'a> = StackTxToken<'a>;

    fn receive(
        &mut self,
        timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        match self {
            Self::Dvm(d) => d.receive(timestamp).map(|(rx, tx)| (rx, StackTxToken::Dvm(tx))),
            Self::Shard(s) => s.receive(timestamp).map(|(rx, tx)| (rx, StackTxToken::Shard(tx))),
        }
    }

    fn transmit(&mut self, timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        match self {
            Self::Dvm(d) => d.transmit(timestamp).map(StackTxToken::Dvm),
            Self::Shard(s) => s.transmit(timestamp).map(StackTxToken::Shard),
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        match self {
            Self::Dvm(d) => d.capabilities(),
            Self::Shard(s) => s.capabilities(),
        }
    }
}


/// Owns the receive batch buffer so an empty poll costs one broker call and no
/// allocation, and a busy ring costs one call per `NET_BROKER_BATCH_MAX_FRAMES`.
pub(crate) struct BrokerDevice {
    pub(crate) rx_batch: crate::tx_staging::BatchBuffer,
    pub(crate) rx_pos: usize,
    pub(crate) rx_end: usize,
    pub(crate) rx_left: usize,
    /// `packet_provider::packet_batch_generation` when `rx_batch` was filled.
    pub(crate) rx_generation: u64,
    pub(crate) tx: crate::tx_staging::TxStaging,
    pub(crate) loopback_rx: VecDeque<Vec<u8>>,
    pub(crate) reflected_out: Vec<Vec<u8>>,
    pub(crate) split_loopback: bool,
    pub(crate) errors: inet_datagram::ErrorIngress,
    /// Whether `receive` may refill from the packet ring. Only the stack
    /// owner's turn reads the ring; `settle_local` clears it so a request can
    /// finish loopback work without a broker call.
    pub(crate) ring_rx_enabled: bool,
    pub(crate) rx_ring_drained: bool,
    cached_tx_gso: bool,
    next_tx_caps_probe: Option<StdInstant>,
}

// timing(hardware): bounded retry interval while waiting for DVM TX capabilities.
const TX_CAPS_PROBE_INTERVAL: Duration = Duration::from_millis(500);

impl Default for BrokerDevice {
    fn default() -> Self {
        let generation = packet_batch_generation();
        let gso = refresh_tx_caps();
        let (rx_batch, mut tx) = match map_packet_batch_arena() {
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
        tx.gso_enabled = gso;
        Self {
            ring_rx_enabled: true,
            rx_ring_drained: false,
            cached_tx_gso: gso,
            next_tx_caps_probe: (!gso).then(|| StdInstant::now() + TX_CAPS_PROBE_INTERVAL),
            rx_batch,
            rx_pos: 0,
            rx_end: 0,
            rx_left: 0,
            rx_generation: 0,
            tx,
            loopback_rx: VecDeque::new(),
            reflected_out: Vec::new(),
            split_loopback: false,
            errors: inet_datagram::ErrorIngress::default(),
        }
    }
}

impl BrokerDevice {
    pub(crate) fn sync_tx_gso_cap(&mut self, allow_probe: bool) {
        if allow_probe
            && !tx_gso_enabled()
            && self.next_tx_caps_probe.is_some_and(|t| StdInstant::now() >= t)
        {
            let enabled = refresh_tx_caps();
            self.next_tx_caps_probe =
                (!enabled).then(|| StdInstant::now() + TX_CAPS_PROBE_INTERVAL);
        }
        let enabled = tx_gso_enabled();
        if enabled != self.cached_tx_gso && self.tx.open_gso.is_none() && !self.tx.blocked {
            self.cached_tx_gso = enabled;
            self.tx.gso_enabled = enabled;
        }
    }

    pub(crate) fn flush_tx(&mut self) {
        let mapped = self.tx.records.is_mapped();
        self.tx.flush(packet_batch_generation(), |r, f| submit_staged_frames(r, f, mapped));
        self.sync_tx_gso_cap(true);
    }

    pub(crate) fn drain_dvm_rx_for_routing(
        &mut self,
        budget: usize,
        routes: &HashMap<FlowKey, usize>,
        routed_tx: &mut Vec<(usize, Vec<u8>)>,
        arp_broadcast: &mut Vec<Vec<u8>>,
        routed_errors: &mut Vec<(usize, inet_datagram::WireError)>,
    ) -> bool {
        let mapped = self.tx.records.is_mapped();
        if !self.tx.offer(packet_batch_generation(), |r, f| {
            submit_staged_frames(r, f, mapped)
        }) {
            return false;
        }
        for _ in 0..budget {
            let range = loop {
                let Some(candidate) = self.next_ring_frame() else {
                    return !self.rx_ring_drained;
                };
                if verify_rx_frame_checksum(&self.rx_batch[candidate.clone()]) {
                    break candidate;
                }
            };
            let frame = &self.rx_batch[range];
            if let Some(err) = inet_datagram::ErrorIngress::capture_wire(frame) {
                let target = inner_udp_4tuple(&err.bytes)
                    .map_or(0, |(local, remote)| lookup_packet_in(routes, 17, local, remote));
                if target == 0 {
                    self.errors.push_captured(err);
                } else {
                    routed_errors.push((target, err));
                }
            }
            match classify_frame(frame) {
                FrameClass::ArpReplyOrNa => {
                    let owned = frame.to_vec();
                    arp_broadcast.push(owned.clone());
                    self.loopback_rx.push_back(owned);
                }
                FrameClass::IpTransport { proto, src, dst } => {
                    let target = lookup_packet_in(routes, proto, dst, src);
                    if target == 0 {
                        self.loopback_rx.push_back(frame.to_vec());
                    } else {
                        routed_tx.push((target, frame.to_vec()));
                    }
                }
                FrameClass::Other => {
                    self.loopback_rx.push_back(frame.to_vec());
                }
            }
        }
        !self.rx_ring_drained
    }

    pub(crate) fn route_reflected_out(
        &mut self,
        routes: &HashMap<FlowKey, usize>,
        routed_tx: &mut Vec<(usize, Vec<u8>)>,
    ) {
        for frame in self.reflected_out.drain(..) {
            let target = route_frame_with(routes, &frame);
            if target == 0 {
                self.loopback_rx.push_back(frame);
            } else {
                routed_tx.push((target, frame));
            }
        }
    }

    /// Next external frame as a range of `rx_batch`, refilling it from the
    /// ring when drained. Frames drawn under an earlier session generation are
    /// never delivered.
    pub(crate) fn next_ring_frame(&mut self) -> Option<core::ops::Range<usize>> {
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

pub(crate) enum BrokerRxToken<'a> {
    Borrowed(&'a [u8]),
    /// Loopback already owns this frame. Hand that ownership to the receive
    /// token instead of copying it into the external-provider scratch area.
    Owned(Vec<u8>),
}

pub(crate) struct BrokerTxToken<'a> {
    loopback_rx: &'a mut VecDeque<Vec<u8>>,
    reflected_out: &'a mut Vec<Vec<u8>>,
    split_loopback: bool,
    tx: &'a mut crate::tx_staging::TxStaging,
}

impl Device for BrokerDevice {
    type RxToken<'a> = BrokerRxToken<'a>;
    type TxToken<'a> = BrokerTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.sync_tx_gso_cap(false);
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
                    reflected_out: &mut self.reflected_out,
                    split_loopback: self.split_loopback,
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
                reflected_out: &mut self.reflected_out,
                split_loopback: self.split_loopback,
                tx: &mut self.tx,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        self.sync_tx_gso_cap(false);
        let mapped = self.tx.records.is_mapped();
        if !self.tx.offer(packet_batch_generation(), |r, f| {
            submit_staged_frames(r, f, mapped)
        }) {
            return None;
        }
        Some(BrokerTxToken {
            loopback_rx: &mut self.loopback_rx,
            reflected_out: &mut self.reflected_out,
            split_loopback: self.split_loopback,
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


impl TxToken for BrokerTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let len = len.min(NET_BROKER_PACKET_MTU);
        let gso_enabled = self.tx.gso_enabled;
        self.tx.stage(len, |frame| {
            let result = f(frame);
            let mut local = VecDeque::new();
            let reflected = maybe_reflect_loopback(frame, &mut local);
            // A TCP/UDP segment this stack sends itself is never verified:
            // smoltcp ignores checksums and its bytes never reach a wire or an
            // application. ICMP keeps one: ping sockets return the header.
            if !reflected
                && !is_local_tcp_or_udp(frame)
                && !(gso_enabled && crate::tx_staging::is_gso_candidate(frame))
            {
                fill_tx_frame_checksum(frame);
            }
            while let Some(item) = local.pop_front() {
                if self.split_loopback && matches!(classify_frame(&item), FrameClass::IpTransport { .. }) {
                    self.reflected_out.push(item);
                } else {
                    self.loopback_rx.push_back(item);
                }
            }
            (result, !reflected)
        })
    }
}

