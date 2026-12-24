//! IPv4 UDP and unprivileged ICMP echo policy. The kernel only copies the
//! message envelope and publishes capabilities; all protocol work stays here.
use super::*;
use rustos_user_abi::syscall::{netd_message, NETD_IPC_PAYLOAD_CAPACITY};
use smoltcp::wire::Icmpv4Packet;

mod error_queue;
pub(super) use error_queue::{ErrorIngress, ErrorState, WireError};

pub(super) fn set_ip_option_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    error_queue::set_option_in_state(state, request)
}
pub(super) fn get_ip_option_in_state(
    state: &NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    error_queue::get_option_in_state(state, request, response)
}
pub(super) fn take_socket_error(state: &mut NetState, token: u64) -> i32 {
    if let Err(e) = stage_one(state, token) {
        return e;
    }
    state
        .inet_sockets
        .get_mut(&token)
        .map(error_queue::take_pending)
        .unwrap_or(libc::EBADF)
}

const PACKET_SLOTS: usize = 16;
const PACKET_BYTES: usize = 16 * 1024;
const UDP_DEFAULT_TX_SLOTS: usize = 128;
const UDP_DEFAULT_TX_BYTES: usize = 128 * 1024;
/// UDP receive queue default, Linux's `rmem_default`. A QUIC download is a
/// stream of ~1.25 KiB datagrams, and a netd turn (or a reader that costs one
/// IPC round trip per datagram) lets a burst pile up: the old 16-slot/16 KiB
/// queue held 13 of them and dropped the rest, which loss-based congestion
/// control reads as a congested path.
const UDP_DEFAULT_RX_BYTES: usize = 208 * 1024;
const UDP_MAX_RX_SLOTS: usize = 1024;
const UDP_DEFAULT_RX_SLOTS: usize = 208;
const _: () = assert!(UDP_DEFAULT_RX_BYTES / 1024 == UDP_DEFAULT_RX_SLOTS);
const _: () = assert!(UDP_DEFAULT_RX_SLOTS >= PACKET_SLOTS && UDP_DEFAULT_RX_SLOTS <= UDP_MAX_RX_SLOTS);

fn udp_rx_buffer(bytes: usize) -> udp::PacketBuffer<'static> {
    // One metadata slot per KiB: a full-size datagram never needs more than
    // one slot per KiB of payload space, and small ones (DNS) fill slots first.
    let slots = (bytes / 1024).clamp(PACKET_SLOTS, UDP_MAX_RX_SLOTS);
    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; slots], vec![0; bytes])
}

fn udp_tx_buffer() -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_DEFAULT_TX_SLOTS],
        vec![0; UDP_DEFAULT_TX_BYTES],
    )
}

fn new_default_udp_socket() -> udp::Socket<'static> {
    udp::Socket::new(udp_rx_buffer(UDP_DEFAULT_RX_BYTES), udp_tx_buffer())
}

/// Stock of default-sized UDP sockets built off the request path.
///
/// Each default UDP socket owns 336 KiB (208 KiB RX + 128 KiB TX) of zeroed
/// ring buffers. Without recycling, every `bind()` allocated and zeroed a
/// fresh pair under shard/ports locks and every `close()` dropped it.
///
/// - **Owner:** this module; **Concurrency:** one short mutex, never held
///   across allocation or zeroing; **Failure:** a failed refill thread spawn
///   falls back to inline builds; **Isolation:** `udp::Socket` buffers are
///   strictly internal to `netd` (never mapped into userspace), `close()`
///   clears the bound endpoint and resets both RX and TX metadata/payload
///   rings, `hop_limit` is reset to `None`, and `netd` only writes packets
///   via `send_slice` (never `send_with`), so no stale datagram, metadata,
///   or option can ever be observed across sockets or processes.
pub(super) mod udp_stock {
    use super::*;
    use std::sync::{Condvar, Mutex, OnceLock};

    // Keep two `NETD_REF_CLOSE_MAX` batches (8 each) ready so async final
    // closes do not drain the stock into inline 336 KiB allocations; bounded
    // socket-creation backpressure keeps pending closes within one batch.
    pub(super) const TARGET: usize = 16;
    pub(super) const MAX_STOCK: usize = 24;
    const LOW_WATER: usize = TARGET / 2;

    /// Thread creation crosses procd. Start before receiving bind requests,
    /// not while holding the directory, port and packet-owner locks.
    pub(in crate) fn start_refill() {
        let _ = stock();
    }
    /// Coalesce window before the background worker allocates replacement
    /// sockets. Short-lived `bind()`/`close()` cycles return recycled sockets
    /// well inside this window, avoiding 336 KiB alloc/zero/free churn.
    // timing(coalesce): let short-lived bind/close cycles recycle before refilling.
    // timing(pace): coalesce background refill across short-lived bind/close bursts before allocating 336 KiB sockets
    const REFILL_COALESCE: Duration = Duration::from_millis(2);

    struct StockState {
        ready: Vec<udp::Socket<'static>>,
        urgent: bool,
    }

    struct Stock {
        state: Mutex<StockState>,
        refill: Condvar,
    }

    fn stock() -> &'static Stock {
        static STOCK: OnceLock<Stock> = OnceLock::new();
        static REFILL_STARTED: OnceLock<()> = OnceLock::new();
        let stock = STOCK.get_or_init(|| Stock {
            state: Mutex::new(StockState {
                ready: Vec::with_capacity(MAX_STOCK),
                urgent: false,
            }),
            refill: Condvar::new(),
        });
        // Spawn outside `STOCK.get_or_init` so the worker never re-enters
        // initialization. Optional: if spawning fails, `take()` builds inline.
        REFILL_STARTED.get_or_init(|| {
            let _ = thread::Builder::new()
                .name("netd-udp-stock".into())
                .spawn(move || {
                    if !inet_stack::demote_stock_refill_thread("udp-stock") {
                        return;
                    }
                    let mut deadline: Option<StdInstant> = None;
                    loop {
                        {
                            let mut state =
                                stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                            loop {
                                if state.ready.len() >= TARGET {
                                    state.urgent = false;
                                    deadline = None;
                                    state = stock
                                        .refill
                                        .wait(state)
                                        .unwrap_or_else(PoisonError::into_inner);
                                    continue;
                                }
                                if state.urgent {
                                    deadline = None;
                                    break;
                                }
                                let now = StdInstant::now();
                                let target_time = *deadline.get_or_insert(now + REFILL_COALESCE);
                                if now >= target_time {
                                    deadline = None;
                                    break;
                                }
                                let (next, _) = stock
                                    .refill
                                    .wait_timeout(state, target_time.saturating_duration_since(now))
                                    .unwrap_or_else(PoisonError::into_inner);
                                state = next;
                            }
                        }
                        loop {
                            {
                                let mut state =
                                    stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                                if state.ready.len() >= TARGET {
                                    state.urgent = false;
                                    break;
                                }
                            }
                            let socket = new_default_udp_socket();
                            let mut state =
                                stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                            if state.ready.len() < MAX_STOCK {
                                state.ready.push(socket);
                            }
                            if state.ready.len() >= TARGET {
                                state.urgent = false;
                                break;
                            }
                        }
                    }
                });
        });
        stock
    }

    #[inline]
    fn has_default_capacities(socket: &udp::Socket<'static>) -> bool {
        socket.packet_recv_capacity() == UDP_DEFAULT_RX_SLOTS
            && socket.payload_recv_capacity() == UDP_DEFAULT_RX_BYTES
            && socket.packet_send_capacity() == UDP_DEFAULT_TX_SLOTS
            && socket.payload_send_capacity() == UDP_DEFAULT_TX_BYTES
    }

    #[inline]
    fn is_fresh_closed(socket: &udp::Socket<'static>) -> bool {
        has_default_capacities(socket)
            && !socket.is_open()
            && socket.endpoint() == smoltcp::wire::IpListenEndpoint::default()
            && !socket.can_recv()
            && socket.recv_queue() == 0
            && socket.send_queue() == 0
            && socket.hop_limit().is_none()
    }

    /// Resets a default-sized `udp::Socket` and returns it to the stock if
    /// and only if it passes every freshness invariant. Non-default sockets
    /// (unbound empty shells or custom `SO_RCVBUF`) are dropped immediately.
    pub(in crate) fn recycle_and_put(mut socket: udp::Socket<'static>) {
        if !has_default_capacities(&socket) {
            return;
        }
        // Clear endpoint and reset both RX/TX payload & metadata rings.
        socket.close();
        socket.set_hop_limit(None);
        if !is_fresh_closed(&socket) {
            return;
        }
        let stock = stock();
        let mut state = stock.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.ready.len() < MAX_STOCK {
            state.ready.push(socket);
        }
        if state.ready.len() >= TARGET {
            state.urgent = false;
        }
    }

    /// Non-allocating take of a fresh default-sized closed UDP socket from
    /// the stock. Signals the background refill worker on threshold crossing.
    pub(super) fn try_take() -> Option<udp::Socket<'static>> {
        let stock = stock();
        let mut state = stock.state.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = state.ready.pop();
        // Hysteresis: an isolated bind/close cycles TARGET -> TARGET-1
        // -> TARGET. Waking at TARGET-1 made every such bind pay for
        // a condvar wake even if no allocation was necessary.
        if taken.is_none() && !state.urgent {
            state.urgent = true;
            stock.refill.notify_one();
        } else if state.ready.len() == LOW_WATER {
            stock.refill.notify_one();
        }
        taken
    }

    /// Takes a fresh default-sized closed UDP socket from the stock, falling
    /// back to an inline build if the stock is empty.
    pub(super) fn take() -> udp::Socket<'static> {
        try_take().unwrap_or_else(new_default_udp_socket)
    }
}

/// Applies `SO_RCVBUF` to a UDP socket by swapping in a larger receive queue.
/// smoltcp cannot resize a queue in place, so an unread datagram would be
/// lost by the swap; a socket with queued data keeps its current queue.
pub(super) fn resize_udp_receive_buffer(stack: &mut InetStack, handle: SocketHandle, bytes: usize) -> bool {
    let socket = stack.sockets.get_mut::<udp::Socket>(handle);
    if socket.can_recv() || socket.send_queue() != 0 {
        return false;
    }
    let endpoint = socket.endpoint();
    let hop_limit = socket.hop_limit();
    let mut fresh = if bytes == UDP_DEFAULT_RX_BYTES {
        udp_stock::take()
    } else {
        udp::Socket::new(udp_rx_buffer(bytes), udp_tx_buffer())
    };
    if socket.is_open() && fresh.bind(endpoint).is_err() {
        udp_stock::recycle_and_put(fresh);
        return false;
    }
    fresh.set_hop_limit(hop_limit);
    let old = core::mem::replace(socket, fresh);
    udp_stock::recycle_and_put(old);
    true
}
// No IP fragmentation is advertised by this stack.
const MAX_UDP_PAYLOAD_IPV4: usize = NET_BROKER_PACKET_MTU - 14 - 20 - 8;
const MAX_UDP_PAYLOAD_IPV6: usize = NET_BROKER_PACKET_MTU - 14 - 40 - 8;
const MAX_ICMP_PAYLOAD: usize = NET_BROKER_PACKET_MTU - 14 - 20;

/// Publish the same typed handle and logical socket state as before, without
/// reserving network buffers which an unbound socket cannot use. ICMP is not
/// part of this optimization and retains its original eager backing.
pub(super) fn add_unbound_socket(stack: &mut InetStack, type_: u64, protocol: u64) -> InetTransport {
    if option_env!("RUSTOS_NETD_EAGER_INET_BACKING") == Some("1")
        || protocol == libc::IPPROTO_ICMP as u64
    {
        return add_socket(stack, type_, protocol);
    }
    if type_ == linux_abi::SOCK_STREAM {
        return InetTransport::Tcp(stack.sockets.add(new_tcp_socket(0, 0)));
    }
    let empty_queue = || udp::PacketBuffer::new(Vec::new(), Vec::new());
    InetTransport::Udp(stack.sockets.add(udp::Socket::new(empty_queue(), empty_queue())))
}

pub(super) fn add_socket(stack: &mut InetStack, type_: u64, protocol: u64) -> InetTransport {
    if type_ == linux_abi::SOCK_STREAM {
        return InetTransport::Tcp(stack.add_tcp_socket());
    }
    if protocol == libc::IPPROTO_ICMP as u64 {
        let rx = icmp::PacketBuffer::new(
            vec![icmp::PacketMetadata::EMPTY; PACKET_SLOTS],
            vec![0; PACKET_BYTES],
        );
        let tx = icmp::PacketBuffer::new(
            vec![icmp::PacketMetadata::EMPTY; PACKET_SLOTS],
            vec![0; PACKET_BYTES],
        );
        InetTransport::Icmp(stack.sockets.add(icmp::Socket::new(rx, tx)))
    } else {
        InetTransport::Udp(stack.sockets.add(udp_stock::take()))
    }
}

pub(super) struct ReceivedPacket {
    source: IpEndpoint,
    pub(super) bytes: Vec<u8>,
}

#[cfg(test)]
impl ReceivedPacket {
    pub(super) fn test_packet() -> Self {
        Self {
            source: IpEndpoint::new(IpAddress::Ipv4(QEMU_USERNET_GATEWAY), 53),
            bytes: vec![0; 8],
        }
    }
}

fn eligible(socket: &InetSocket, source: IpEndpoint, bytes: &[u8]) -> bool {
    if socket.domain == linux_abi::AF_INET && !matches!(source.addr, IpAddress::Ipv4(_)) {
        return false;
    }
    if socket.domain == linux_abi::AF_INET6
        && socket.options.ipv6_only
        && !matches!(source.addr, IpAddress::Ipv6(_))
    {
        return false;
    }
    match socket.transport {
        InetTransport::Udp(_) => socket.peer.is_none_or(|peer| peer == source),
        InetTransport::Icmp(_) => {
            socket.peer.is_none_or(|peer| peer.addr == source.addr)
                && bytes.len() >= 8
                && ((matches!(source.addr, IpAddress::Ipv4(_)) && bytes[0] == 0 && bytes[1] == 0)
                    || (matches!(source.addr, IpAddress::Ipv6(_)) && bytes[0] == 129 && bytes[1] == 0))
        }
        InetTransport::Tcp(_) => false,
    }
}

/// Return the first eligible record length, including `Some(0)` for an
/// empty datagram. UDP retains that record in smoltcp, without staging a
/// copy. ICMP has no peek and keeps one staged record.
pub(super) fn stage_socket(stack: &mut InetStack, socket: &mut InetSocket) -> Option<usize> {
    if let Some(packet) = socket.received.as_ref() {
        if eligible(socket, packet.source, &packet.bytes) {
            return Some(packet.bytes.len());
        }
        socket.received = None;
    }
    match socket.transport {
        InetTransport::Udp(h) => udp_front(stack.sockets.get_mut::<udp::Socket>(h), socket),
        InetTransport::Tcp(_) => None,
        InetTransport::Icmp(h) => {
            let icmp = stack.sockets.get_mut::<icmp::Socket>(h);
            for _ in 0..PACKET_SLOTS {
                let (bytes, addr) = icmp.recv().ok()?;
                let source = IpEndpoint::new(addr, 0);
                if eligible(socket, source, bytes) {
                    socket.received = Some(ReceivedPacket { source, bytes: bytes.to_vec() });
                    return Some(bytes.len());
                }
            }
            None
        }
    }
}

pub(super) fn udp_front(queue: &mut udp::Socket, socket: &InetSocket) -> Option<usize> {
    // Filtering cannot see new ingress under the stack owner lock. Inspect
    // up to the maximum configured number of records, not a partial prefix
    // that could leave an eligible packet asleep behind an ineligible one.
    for _ in 0..UDP_MAX_RX_SLOTS {
        let (bytes, meta) = queue.peek().ok()?;
        if eligible(socket, meta.endpoint, bytes) {
            return Some(bytes.len());
        }
        queue.recv().ok()?;
    }
    None
}

/// Routes raw ICMP errors captured by the device to their owning sockets.
/// Must run before any readiness comparison; dirties the whole INET table when
/// it consumes a packet, because the owner is not known to the caller.
pub(super) fn stage_errors(stack: &mut InetStack, sockets: &mut SocketTable<InetSocket>) {
    error_queue::stage_all(stack, sockets);
}

pub(super) fn stage_one(state: &mut NetState, token: u64) -> Result<Option<usize>, i32> {
    let stack = state.inet.as_mut().ok_or(libc::ENODEV)?;
    error_queue::stage_all(stack, &mut state.inet_sockets);
    let socket = state.inet_sockets.get_mut(&token).ok_or(libc::EBADF)?;
    Ok(state.udp_rx.front_len(token).or_else(|| stage_socket(stack, socket)))
}

pub(super) fn readiness(stack: &InetStack, socket: &InetSocket, datagram_ready: bool) -> InetReadiness {
    let (can_recv, can_send, open, rx_closed) = match socket.transport {
        InetTransport::Tcp(h) => {
            let s = stack.sockets.get::<tcp::Socket>(h);
            (
                s.can_recv(),
                s.can_send(),
                s.is_open(),
                tcp_receive_closed(s),
            )
        }
        InetTransport::Udp(h) => {
            let s = stack.sockets.get::<udp::Socket>(h);
            // The bufferless shell is logically writable: a valid first send
            // autobinds and materializes it before touching the TX queue.
            (datagram_ready, s.packet_send_capacity() == 0 || s.can_send(), true, false)
        }
        InetTransport::Icmp(h) => {
            let s = stack.sockets.get::<icmp::Socket>(h);
            (datagram_ready, s.can_send(), true, false)
        }
    };
    InetReadiness {
        can_recv,
        can_send,
        open,
        rx_closed,
        error: socket.errors.as_ref().is_some_and(ErrorState::has_error),
        immediate: None,
        ring_progress: 0,
    }
}

pub(super) fn revents(state: &mut NetState, token: u64, requested: u32) -> Result<u32, i32> {
    let datagram_ready = stage_one(state, token)?.is_some();
    let socket = state.inet_sockets.get(&token).ok_or(libc::EBADF)?;
    let stack = state.inet.as_ref().ok_or(libc::ENODEV)?;
    let ready = readiness(stack, socket, datagram_ready);
    let mut events = 0;
    if ready.can_recv {
        events |= requested & libc::POLLIN as u32;
    }
    if ready.can_send {
        events |= requested & libc::POLLOUT as u32;
    }
    if ready.error {
        events |= libc::POLLERR as u32;
    }
    Ok(events)
}

#[derive(Clone, Copy)]
pub(super) struct EncodedSockaddr {
    pub(super) bytes: [u8; netd_message::IPV6_ADDRESS_SIZE],
    pub(super) len: usize,
}

impl EncodedSockaddr {
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn is_ipv4_mapped_v6(octets: &[u8]) -> Option<Ipv4Address> {
    if octets.len() == 16 && octets[..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff {
        Some(Ipv4Address::new(octets[12], octets[13], octets[14], octets[15]))
    } else {
        None
    }
}

pub(super) fn decode_inet_endpoint(
    bytes: &[u8],
    domain: u64,
    ipv6_only: bool,
) -> Result<IpEndpoint, i32> {
    if domain == linux_abi::AF_INET6 {
        if bytes.len() != netd_message::IPV6_ADDRESS_SIZE {
            return Err(libc::EINVAL);
        }
        if u16::from_ne_bytes([bytes[0], bytes[1]]) != linux_abi::AF_INET6 as u16 {
            return Err(libc::EAFNOSUPPORT);
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let v6_octets: [u8; 16] = bytes[8..24].try_into().map_err(|_| libc::EINVAL)?;
        let addr = if let Some(v4) = is_ipv4_mapped_v6(&v6_octets).filter(|_| !ipv6_only) {
            IpAddress::Ipv4(v4)
        } else {
            IpAddress::Ipv6(Ipv6Address::from_octets(v6_octets))
        };
        return Ok(IpEndpoint::new(addr, port));
    }
    if bytes.len() != netd_message::IPV4_ADDRESS_SIZE {
        return Err(libc::EINVAL);
    }
    if u16::from_ne_bytes([bytes[0], bytes[1]]) != libc::AF_INET as u16 {
        return Err(libc::EAFNOSUPPORT);
    }
    Ok(IpEndpoint::new(
        IpAddress::Ipv4(Ipv4Address::new(bytes[4], bytes[5], bytes[6], bytes[7])),
        u16::from_be_bytes([bytes[2], bytes[3]]),
    ))
}

pub(super) fn encode_inet_endpoint(endpoint: IpEndpoint, domain: u64) -> EncodedSockaddr {
    let mut bytes = [0_u8; netd_message::IPV6_ADDRESS_SIZE];
    if domain == linux_abi::AF_INET6 {
        bytes[..2].copy_from_slice(&(linux_abi::AF_INET6 as u16).to_ne_bytes());
        bytes[2..4].copy_from_slice(&endpoint.port.to_be_bytes());
        match endpoint.addr {
            IpAddress::Ipv6(v6) => bytes[8..24].copy_from_slice(&v6.octets()),
            IpAddress::Ipv4(v4) => {
                bytes[18] = 0xff;
                bytes[19] = 0xff;
                bytes[20..24].copy_from_slice(&v4.octets());
            }
        }
        EncodedSockaddr {
            bytes,
            len: netd_message::IPV6_ADDRESS_SIZE,
        }
    } else {
        bytes[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        bytes[2..4].copy_from_slice(&endpoint.port.to_be_bytes());
        if let IpAddress::Ipv4(address) = endpoint.addr {
            bytes[4..8].copy_from_slice(&address.octets());
        }
        EncodedSockaddr {
            bytes,
            len: netd_message::IPV4_ADDRESS_SIZE,
        }
    }
}

pub(super) fn encode_ipv4_address(endpoint: IpEndpoint) -> [u8; 16] {
    let encoded = encode_inet_endpoint(endpoint, linux_abi::AF_INET);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(encoded.as_slice());
    bytes
}

#[cfg(test)]
fn decode_address(bytes: &[u8]) -> Result<IpEndpoint, i32> {
    decode_inet_endpoint(bytes, linux_abi::AF_INET, false)
}

#[cfg(test)]
fn encode_address(endpoint: IpEndpoint) -> [u8; 16] {
    encode_ipv4_address(endpoint)
}

pub(super) fn local_bind_address_valid(addr: IpAddress, domain: u64, ipv6_only: bool) -> bool {
    match addr {
        IpAddress::Ipv4(v4) => {
            if domain == linux_abi::AF_INET6 && ipv6_only {
                return false;
            }
            v4.is_unspecified() || v4 == QEMU_USERNET_ADDR || v4 == Ipv4Address::LOCALHOST
        }
        IpAddress::Ipv6(v6) => {
            if domain != linux_abi::AF_INET6 {
                return false;
            }
            v6.is_unspecified() || v6.is_loopback() || v6 == LINK_LOCAL_IPV6
        }
    }
}

pub(super) fn inet_bind_endpoints_conflict(
    a_domain: u64,
    a_v6only: bool,
    a_reuse_addr: bool,
    a_reuse_port: bool,
    a_ep: IpEndpoint,
    b_domain: u64,
    b_v6only: bool,
    b_reuse_addr: bool,
    b_reuse_port: bool,
    b_listening: bool,
    b_ep: IpEndpoint,
) -> bool {
    if a_ep.port != b_ep.port {
        return false;
    }
    if (a_domain == linux_abi::AF_INET && b_domain == linux_abi::AF_INET6 && b_v6only)
        || (b_domain == linux_abi::AF_INET && a_domain == linux_abi::AF_INET6 && a_v6only)
    {
        return false;
    }
    let addr_overlap = a_ep.addr.is_unspecified() || b_ep.addr.is_unspecified() || a_ep.addr == b_ep.addr;
    if !addr_overlap {
        return false;
    }
    if a_reuse_port && b_reuse_port {
        return false;
    }
    // Linux (`inet_csk_bind_conflict`): SO_REUSEADDR on both sockets lets them
    // share an address unless the existing one is a listener. This is what
    // lets a restarted server rebind while accepted connections linger.
    if a_reuse_addr && b_reuse_addr && !b_listening {
        return false;
    }
    true
}

enum BindRequest<'a> {
    Endpoint(IpEndpoint),
    RawDatagram(&'a [u8]),
    InetRequest(&'a NetdIpcRequest),
}

enum BindUdpError {
    Errno(i32),
    NeedSocket(usize),
}

pub(super) fn bind_in_cluster(
    cluster: &ShardCluster,
    token: u64,
    local: IpEndpoint,
) -> Result<(), i32> {
    let Some(loc) = cluster.locate_socket(token) else {
        return Err(libc::EBADF);
    };
    let prepared_udp = udp_rx::enabled().then(|| cluster.udp_pool.prepare()).flatten();
    let prepared_udp_sock = udp_stock::try_take();
    bind_cluster_loop(
        cluster,
        loc.shard_id(),
        token,
        BindRequest::Endpoint(local),
        prepared_udp,
        prepared_udp_sock,
    )
}

/// Single-lookup bind dispatch for `AF_INET`/`AF_INET6`: TCP and ICMP complete
/// under one `ports` + shard lock acquisition without touching UDP pools; UDP
/// prepares its ring slot and socket buffer outside locks on demand.
pub(super) fn bind_inet_request_in_cluster(
    cluster: &ShardCluster,
    shard_id: usize,
    request: &NetdIpcRequest,
) -> i32 {
    bind_cluster_loop(
        cluster,
        shard_id,
        request.socket_token,
        BindRequest::InetRequest(request),
        None,
        None,
    )
    .err()
    .unwrap_or(0)
}

fn bind_cluster_loop<'a>(
    cluster: &'a ShardCluster,
    shard_id: usize,
    token: u64,
    requested: BindRequest<'_>,
    mut prepared_udp: Option<udp_rx::PreparedSlot<'a>>,
    mut prepared_udp_sock: Option<udp::Socket<'static>>,
) -> Result<(), i32> {
    enum Outcome {
        Done {
            attach_udp: Option<(usize, u16)>,
            flow_route: Option<(usize, FlowKey)>,
        },
        Migrate {
            inet_sock: InetSocket,
            udp_sock: udp::Socket<'static>,
            target_shard: usize,
            flow_key: FlowKey,
            local: IpEndpoint,
        },
    }
    enum BindAttempt {
        Ok(Outcome),
        Err(i32),
        NeedUdp { need_sock: Option<usize>, need_rx: bool },
    }

    let attempt = |prepared_udp: &mut Option<udp_rx::PreparedSlot<'a>>,
                   prepared_udp_sock: &mut Option<udp::Socket<'static>>,
                   allow_udp_prepare: bool|
     -> BindAttempt {
        let mut ports = cluster.ports.lock();
        let mut state = cluster.lock_shard(shard_id);
        let Some(socket) = state.inet_sockets.get(&token) else {
            return BindAttempt::Err(libc::EBADF);
        };
        if !socket.transport.is_datagram() {
            return match requested {
                BindRequest::InetRequest(request) => {
                    let rc = inet_tcp::bind_tcp_under_locks(&mut ports, &mut state, request);
                    if rc == 0 {
                        state.suppress_local_work_wake();
                        BindAttempt::Ok(Outcome::Done {
                            attach_udp: None,
                            flow_route: None,
                        })
                    } else {
                        BindAttempt::Err(rc)
                    }
                }
                BindRequest::Endpoint(_) | BindRequest::RawDatagram(_) => {
                    BindAttempt::Err(libc::EOPNOTSUPP)
                }
            };
        }
        if socket.local.is_some() {
            return BindAttempt::Err(libc::EINVAL);
        }
        let domain = socket.domain;
        let opts = socket.options;
        let transport = socket.transport;
        let mut local = match requested {
            BindRequest::Endpoint(ep) => ep,
            BindRequest::RawDatagram(payload) => {
                let ep = match decode_inet_endpoint(payload, domain, opts.ipv6_only) {
                    Ok(ep) => ep,
                    Err(e) => return BindAttempt::Err(e),
                };
                if matches!(transport, InetTransport::Udp(_)) {
                    if let Err(e) = admit_unprivileged_udp_bind(ep.port) {
                        return BindAttempt::Err(e);
                    }
                }
                ep
            }
            BindRequest::InetRequest(request) => {
                let payload = &request.payload[..request.payload_len as usize];
                let ep = match decode_inet_endpoint(payload, domain, opts.ipv6_only) {
                    Ok(ep) => ep,
                    Err(e) => return BindAttempt::Err(e),
                };
                if matches!(transport, InetTransport::Udp(_)) {
                    if let Err(e) = admit_unprivileged_udp_bind(ep.port) {
                        return BindAttempt::Err(e);
                    }
                }
                ep
            }
        };
        if !local_bind_address_valid(local.addr, domain, opts.ipv6_only) {
            return BindAttempt::Err(libc::EADDRNOTAVAIL);
        }
        let Some(stack_ref) = state.inet.as_ref() else {
            return BindAttempt::Err(libc::ENODEV);
        };
        if allow_udp_prepare {
            if let InetTransport::Udp(h) = transport {
                let need_sock = if stack_ref.sockets.get::<udp::Socket>(h).packet_send_capacity() == 0 {
                    let recv_bytes = if opts.udp_recv_buffer_set {
                        opts.recv_buffer as usize
                    } else {
                        UDP_DEFAULT_RX_BYTES
                    };
                    prepared_udp_sock
                        .as_ref()
                        .is_none_or(|s| s.payload_recv_capacity() != recv_bytes)
                        .then_some(recv_bytes)
                } else {
                    None
                };
                let need_rx = udp_rx::enabled()
                    && !state.udp_rx.contains(token)
                    && prepared_udp.is_none();
                if need_sock.is_some() || need_rx {
                    return BindAttempt::NeedUdp { need_sock, need_rx };
                }
            }
        }
        let protocol = transport.protocol();
        if local.port == 0 {
            let Some(port) = ports.allocate_ephemeral(
                protocol,
                domain,
                local.addr,
                opts.ipv6_only,
                opts.reuse_addr,
                opts.reuse_port,
                token,
            ) else {
                return BindAttempt::Err(libc::EADDRINUSE);
            };
            local.port = port;
        } else if ports.conflict_for(
            protocol,
            domain,
            opts.ipv6_only,
            opts.reuse_addr,
            opts.reuse_port,
            local,
            token,
        ) {
            return BindAttempt::Err(libc::EADDRINUSE);
        }
        {
            let Some(stack) = state.inet.as_mut() else {
                return BindAttempt::Err(libc::ENODEV);
            };
            match transport {
                InetTransport::Udp(h) => {
                    let address = if local.addr.is_unspecified() {
                        None
                    } else {
                        Some(local.addr)
                    };
                    match bind_udp_socket_prepared(
                        stack.sockets.get_mut::<udp::Socket>(h),
                        smoltcp::wire::IpListenEndpoint { addr: address, port: local.port },
                        opts,
                        prepared_udp_sock,
                        !allow_udp_prepare,
                    ) {
                        Ok(()) => {}
                        Err(BindUdpError::Errno(e)) => return BindAttempt::Err(e),
                        Err(BindUdpError::NeedSocket(recv_bytes)) => {
                            return BindAttempt::NeedUdp {
                                need_sock: Some(recv_bytes),
                                need_rx: false,
                            };
                        }
                    }
                }
                InetTransport::Icmp(h) => {
                    if stack
                        .sockets
                        .get_mut::<icmp::Socket>(h)
                        .bind(icmp::Endpoint::Ident(local.port))
                        .is_err()
                    {
                        return BindAttempt::Err(libc::EINVAL);
                    }
                }
                InetTransport::Tcp(_) => return BindAttempt::Err(libc::EOPNOTSUPP),
            }
        }
        ports.register(PortEntry {
            owner: PortOwnerKey::Socket(token),
            protocol,
            domain,
            ipv6_only: opts.ipv6_only,
            reuse_addr: opts.reuse_addr,
            reuse_port: opts.reuse_port,
            listening: false,
            local,
        });
        let target_shard = if matches!(transport, InetTransport::Udp(_)) && cluster.shard_count() > 1 {
            udp_shard_for_port(local.port, cluster.shard_count())
        } else {
            shard_id
        };
        if let InetTransport::Udp(h) = transport {
            if target_shard != shard_id && !state.udp_rx.contains(token) {
                let mut inet_sock = state.inet_sockets.remove(&token).unwrap();
                let smoltcp::socket::Socket::Udp(udp_sock) =
                    state.inet.as_mut().unwrap().sockets.remove(h)
                else {
                    unreachable!("non-udp handle on udp socket");
                };
                readiness_arena::publish(token, 0, None, state.shard_id);
                state.readiness_observations.remove(&token);
                state.readiness_generations.remove(&token);
                // This unbound socket had no udp_rx ring, flows, packets, or
                // timers on the source shard, so moving it owes no local turn.
                state.suppress_local_work_wake();
                inet_sock.local = Some(local);
                inet_sock.port_registered = true;
                let flow_key = FlowKey {
                    proto: 17,
                    local,
                    remote: None,
                };
                inet_sock.flow_keys.push(flow_key);
                BindAttempt::Ok(Outcome::Migrate {
                    inet_sock,
                    udp_sock,
                    target_shard,
                    flow_key,
                    local,
                })
            } else {
                let Some(socket) = state.inet_sockets.get_mut(&token) else {
                    return BindAttempt::Err(libc::EBADF);
                };
                socket.local = Some(local);
                socket.port_registered = true;
                // Freshly bound UDP sockets have no queued packets or timers.
                state.suppress_local_work_wake();
                let flow_route = if cluster.shard_count() > 1 {
                    let flow_key = FlowKey {
                        proto: 17,
                        local,
                        remote: None,
                    };
                    state.add_local_flow(flow_key);
                    if let Some(s) = state.inet_sockets.get_mut(&token) {
                        s.flow_keys.push(flow_key);
                    }
                    Some((shard_id, flow_key))
                } else {
                    None
                };
                // Release `ports` before broker attach/route syscalls so
                // unrelated binds proceed, while keeping this shard lock held
                // to avoid a second lock_shard acquisition.
                drop(ports);
                attach_and_sync_udp_after_bind(&mut state, token, local.port, prepared_udp.take());
                BindAttempt::Ok(Outcome::Done {
                    attach_udp: None,
                    flow_route,
                })
            }
        } else {
            let Some(socket) = state.inet_sockets.get_mut(&token) else {
                return BindAttempt::Err(libc::EBADF);
            };
            socket.local = Some(local);
            socket.port_registered = true;
            BindAttempt::Ok(Outcome::Done {
                attach_udp: None,
                flow_route: None,
            })
        }
    };

    let outcome = match attempt(&mut prepared_udp, &mut prepared_udp_sock, true) {
        BindAttempt::Ok(outcome) => Ok(outcome),
        BindAttempt::Err(e) => Err(e),
        BindAttempt::NeedUdp { need_sock, need_rx } => {
            if need_rx && prepared_udp.is_none() {
                prepared_udp = cluster.udp_pool.prepare();
            }
            if let Some(recv_bytes) = need_sock {
                if let Some(mismatch) = prepared_udp_sock.take() {
                    udp_stock::recycle_and_put(mismatch);
                }
                prepared_udp_sock = Some(if recv_bytes == UDP_DEFAULT_RX_BYTES {
                    udp_stock::take()
                } else {
                    udp::Socket::new(udp_rx_buffer(recv_bytes), udp_tx_buffer())
                });
            }
            match attempt(&mut prepared_udp, &mut prepared_udp_sock, false) {
                BindAttempt::Ok(outcome) => Ok(outcome),
                BindAttempt::Err(e) => Err(e),
                BindAttempt::NeedUdp { .. } => unreachable!("allow_udp_prepare is false"),
            }
        }
    };
    // Always return any unused/failed spare strictly outside ports & shard locks.
    if let Some(unused) = prepared_udp_sock {
        udp_stock::recycle_and_put(unused);
    }
    let outcome = outcome?;

    match outcome {
        Outcome::Done {
            attach_udp,
            flow_route,
        } => {
            if let Some((owner_shard, fk)) = flow_route {
                cluster.flow_routes.insert(fk, owner_shard);
            }
            if let Some((owner_shard, port)) = attach_udp {
                let mut state = cluster.lock_shard(owner_shard);
                state.suppress_local_work_wake();
                attach_and_sync_udp_after_bind(&mut state, token, port, prepared_udp.take());
            }
        }
        Outcome::Migrate {
            mut inet_sock,
            udp_sock,
            target_shard,
            flow_key,
            local,
        } => {
            cluster.directory.with_write(|dir| {
                cluster.flow_routes.insert(flow_key, target_shard);
                dir.set_inet_shard(token, target_shard);
                let mut target = cluster.lock_shard(target_shard);
                let stack = target.inet.as_mut().expect("data stack prepared before migration");
                let new_h = stack.sockets.add(udp_sock);
                inet_sock.transport = InetTransport::Udp(new_h);
                target.inet_sockets.insert(token, inet_sock);
                target.add_local_flow(flow_key);
                target.suppress_local_work_wake();
            });
            // Run broker attach and local-route syscalls outside `directory.write`
            // and `ports.lock` so socket lookups/binds on other shards are not stalled.
            let mut target = cluster.lock_shard(target_shard);
            target.suppress_local_work_wake();
            attach_and_sync_udp_after_bind(&mut target, token, local.port, prepared_udp.take());
        }
    }
    Ok(())
}

fn attach_and_sync_udp_after_bind(
    state: &mut NetState,
    token: u64,
    port: u16,
    prepared: Option<udp_rx::PreparedSlot<'_>>,
) {
    if !udp_rx::enabled() {
        return;
    }
    let Some(socket) = state.inet_sockets.get(&token) else {
        return;
    };
    if !matches!(socket.transport, InetTransport::Udp(_))
        || socket.local.is_none_or(|ep| ep.port != port)
    {
        return;
    }
    let mut stack_buf = [0_u64; 8];
    let mut overflow = Vec::new();
    let mut count = 0_usize;
    for (&tok, s) in state.inet_sockets.iter() {
        if matches!(s.transport, InetTransport::Udp(_))
            && s.local.is_some_and(|ep| ep.port == port)
        {
            if count < stack_buf.len() {
                stack_buf[count] = tok;
            } else {
                overflow.push(tok);
            }
            count += 1;
        }
    }
    if count == 0 {
        return;
    }
    let unique_port = count == 1;
    if !state.udp_rx.contains(token) {
        if let Some((policy, recv_timeout, route, tx_flags)) =
            build_udp_route_params(state, token, unique_port)
        {
            let _ = state.udp_rx.try_attach_prepared_and_route(
                token,
                policy,
                recv_timeout,
                prepared,
                route,
                tx_flags,
            );
        }
        if unique_port {
            return;
        }
        for &tok in &stack_buf[..count.min(stack_buf.len())] {
            if tok != token {
                sync_udp_ring_route_with_uniqueness(state, tok, false);
            }
        }
        for tok in overflow {
            if tok != token {
                sync_udp_ring_route_with_uniqueness(state, tok, false);
            }
        }
    } else {
        for &tok in &stack_buf[..count.min(stack_buf.len())] {
            sync_udp_ring_route_with_uniqueness(state, tok, unique_port);
        }
        for tok in overflow {
            sync_udp_ring_route_with_uniqueness(state, tok, unique_port);
        }
    }
}

/// A bound UDP socket can be observed by packet ingress and ring consumers
/// as soon as routes are published. Install the initialized queues and bind
/// under the same owner lock, before any of those publication points. A
/// rejected bind leaves the original shell and its options available to retry.
fn bind_udp_socket(
    socket: &mut udp::Socket<'static>,
    endpoint: smoltcp::wire::IpListenEndpoint,
    options: SocketOptions,
) -> Result<(), i32> {
    let mut prepared = None;
    let result = bind_udp_socket_prepared(socket, endpoint, options, &mut prepared, true);
    if let Some(unused) = prepared {
        udp_stock::recycle_and_put(unused);
    }
    match result {
        Ok(()) => Ok(()),
        Err(BindUdpError::Errno(e)) => Err(e),
        Err(BindUdpError::NeedSocket(_)) => unreachable!("allow_alloc is true"),
    }
}

fn bind_udp_socket_prepared(
    socket: &mut udp::Socket<'static>,
    endpoint: smoltcp::wire::IpListenEndpoint,
    options: SocketOptions,
    prepared: &mut Option<udp::Socket<'static>>,
    allow_alloc: bool,
) -> Result<(), BindUdpError> {
    if socket.packet_send_capacity() != 0 {
        return socket.bind(endpoint).map_err(|_| BindUdpError::Errno(libc::EINVAL));
    }
    let recv_bytes = if options.udp_recv_buffer_set {
        options.recv_buffer as usize
    } else {
        UDP_DEFAULT_RX_BYTES
    };
    let mut backed = if prepared
        .as_ref()
        .is_some_and(|s| s.payload_recv_capacity() == recv_bytes)
    {
        prepared.take().unwrap()
    } else if allow_alloc {
        if recv_bytes == UDP_DEFAULT_RX_BYTES {
            udp_stock::take()
        } else {
            udp::Socket::new(udp_rx_buffer(recv_bytes), udp_tx_buffer())
        }
    } else {
        return Err(BindUdpError::NeedSocket(recv_bytes));
    };
    backed.set_hop_limit(socket.hop_limit());
    if backed.bind(endpoint).is_err() {
        *prepared = Some(backed);
        return Err(BindUdpError::Errno(libc::EINVAL));
    }
    *socket = backed;
    Ok(())
}

pub(super) fn autobind_in_cluster(cluster: &ShardCluster, token: u64) -> Result<(), i32> {
    let Some(loc) = cluster.locate_socket(token) else {
        return Err(libc::EBADF);
    };
    let unspec_addr = {
        let state = cluster.lock_shard_quiet(loc.shard_id());
        let socket = state.inet_sockets.get(&token).ok_or(libc::EBADF)?;
        if socket.local.is_some() {
            return Ok(());
        }
        if socket.domain == linux_abi::AF_INET6 {
            IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
        } else {
            IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
        }
    };
    bind_in_cluster(cluster, token, IpEndpoint::new(unspec_addr, 0))
}

pub(super) fn bind_request_in_cluster(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let prepared_udp = udp_rx::enabled().then(|| cluster.udp_pool.prepare()).flatten();
    let prepared_udp_sock = udp_stock::try_take();
    bind_cluster_loop(
        cluster,
        loc.shard_id(),
        request.socket_token,
        BindRequest::RawDatagram(&request.payload[..request.payload_len as usize]),
        prepared_udp,
        prepared_udp_sock,
    )
    .err()
    .unwrap_or(0)
}

fn bind_in_state(state: &mut NetState, token: u64, mut local: IpEndpoint) -> Result<(), i32> {
    let socket = state.inet_sockets.get(&token).ok_or(libc::EBADF)?;
    if !socket.transport.is_datagram() {
        return Err(libc::EOPNOTSUPP);
    }
    if socket.local.is_some() {
        return Err(libc::EINVAL);
    }
    let domain = socket.domain;
    let opts = socket.options;
    if !local_bind_address_valid(local.addr, domain, opts.ipv6_only) {
        return Err(libc::EADDRNOTAVAIL);
    }
    let transport = socket.transport;
    if !state.inet_sockets.contains_key(&token) || state.inet.is_none() {
        return Err(if state.inet.is_none() { libc::ENODEV } else { libc::EBADF });
    }
    let protocol = transport.protocol();
    let occupied_by_other = |candidate: u16, state: &NetState| {
        let cand_ep = IpEndpoint::new(local.addr, candidate);
        state.inet_sockets.iter().any(|(other, s)| {
            *other != token
                && s.transport.protocol() == protocol
                && s.local.is_some_and(|ep| {
                    inet_bind_endpoints_conflict(
                        domain,
                        opts.ipv6_only,
                        opts.reuse_addr,
                        opts.reuse_port,
                        cand_ep,
                        s.domain,
                        s.options.ipv6_only,
                        s.options.reuse_addr,
                        s.options.reuse_port,
                        s.listening,
                        ep,
                    )
                })
        })
    };
    if local.port == 0 {
        let mut used = [0_u64; 256];
        for (other, s) in state.inet_sockets.iter() {
            if *other != token && s.transport.protocol() == protocol {
                if let Some(ep) = s.local {
                    if let Some(offset) = ep.port.checked_sub(49152) {
                        used[(offset >> 6) as usize] |= 1_u64 << (offset & 63);
                    }
                }
            }
        }
        let mut next = state.inet.as_ref().ok_or(libc::ENODEV)?.next_port;
        local.port = select_ephemeral_port(&mut next, |port| {
            let offset = port - 49152;
            (used[(offset >> 6) as usize] & (1_u64 << (offset & 63))) != 0
                && occupied_by_other(port, state)
        })
        .ok_or(libc::EADDRINUSE)?;
        state.inet.as_mut().ok_or(libc::ENODEV)?.next_port = next;
    } else if occupied_by_other(local.port, state) {
        return Err(libc::EADDRINUSE);
    }
    let stack = state.inet.as_mut().ok_or(libc::ENODEV)?;
    match transport {
        InetTransport::Udp(h) => {
            let address = if local.addr.is_unspecified() {
                None
            } else {
                Some(local.addr)
            };
            bind_udp_socket(
                stack.sockets.get_mut::<udp::Socket>(h),
                smoltcp::wire::IpListenEndpoint { addr: address, port: local.port },
                opts,
            )?;
        }
        InetTransport::Icmp(h) => {
            stack
                .sockets
                .get_mut::<icmp::Socket>(h)
                .bind(icmp::Endpoint::Ident(local.port))
                .map_err(|_| libc::EINVAL)?;
        }
        InetTransport::Tcp(_) => return Err(libc::EOPNOTSUPP),
    }
    let (has_errors, recv_timeout, local_port) = {
        let socket = state.inet_sockets.get_mut(&token).ok_or(libc::EBADF)?;
        socket.local = Some(local);
        (
            socket.errors.is_some(),
            socket.options.recv_timeout != (0, 0),
            local.port,
        )
    };
    if matches!(transport, InetTransport::Udp(_)) {
        state
            .udp_rx
            .try_attach_with_flags(token, has_errors, recv_timeout);
        sync_udp_port_routes(state, local_port);
    }
    Ok(())
}

fn autobind(state: &mut NetState, token: u64) -> Result<(), i32> {
    let socket = state.inet_sockets.get(&token).ok_or(libc::EBADF)?;
    if socket.local.is_none() {
        let addr = if socket.domain == linux_abi::AF_INET6 {
            IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
        } else {
            IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
        };
        bind_in_state(state, token, IpEndpoint::new(addr, 0))?;
    }
    Ok(())
}

fn admit_unprivileged_udp_bind(port: u16) -> Result<(), i32> {
    if port == 0 || port >= 1024 {
        Ok(())
    } else {
        Err(libc::EACCES)
    }
}

pub(super) fn bind_request_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    let Some(socket) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    let domain = socket.domain;
    let ipv6_only = socket.options.ipv6_only;
    let is_udp = matches!(socket.transport, InetTransport::Udp(_));
    let local = match decode_inet_endpoint(
        &request.payload[..request.payload_len as usize],
        domain,
        ipv6_only,
    ) {
        Ok(ep) => ep,
        Err(e) => return e,
    };
    if is_udp {
        // Linux-visible credentials belong to syscalld, not these bootstrap
        // kernel UID stamps. Until a binding capability is supplied, never
        // infer privileged-port authority from request.euid == 0.
        if let Err(errno) = admit_unprivileged_udp_bind(local.port) {
            return errno;
        }
    }
    bind_in_state(state, request.socket_token, local)
        .err()
        .unwrap_or(0)
}

fn unicast_destination(addr: IpAddress) -> bool {
    match addr {
        IpAddress::Ipv4(addr) => {
            let bytes = addr.octets();
            let local = QEMU_USERNET_ADDR.octets();
            !addr.is_unspecified()
                && !addr.is_multicast()
                && !addr.is_broadcast()
                && !(bytes[..3] == local[..3] && bytes[3] == 255)
        }
        IpAddress::Ipv6(addr) => !addr.is_unspecified() && !addr.is_multicast(),
    }
}

pub(super) fn connect_in_cluster(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let token = request.socket_token;
    let Some(loc) = cluster.locate_socket(token) else {
        return libc::EBADF;
    };
    if sockaddr_family(request) == Some(libc::AF_UNSPEC as u64) {
        let mut state = cluster.lock_shard(loc.shard_id());
        let status = state.with_paused_udp_tx(token, true, |state| {
            let Some(socket) = state.inet_sockets.get_mut(&token) else {
                return libc::EBADF;
            };
            socket.peer = None;
            0
        });
        if status == 0 {
            sync_udp_ring_route(&mut state, token);
        }
        return status;
    }
    let (peer, domain) = {
        let state = cluster.lock_shard_quiet(loc.shard_id());
        let Some(socket) = state.inet_sockets.get(&token) else {
            return libc::EBADF;
        };
        let mut peer = match decode_inet_endpoint(
            &request.payload[..request.payload_len as usize],
            socket.domain,
            socket.options.ipv6_only,
        ) {
            Ok(ep) => ep,
            Err(e) => return e,
        };
        if matches!(socket.transport, InetTransport::Icmp(_)) {
            peer.port = 0;
        }
        match peer.addr {
            IpAddress::Ipv4(v4) if v4.is_unspecified() => {
                peer.addr = IpAddress::Ipv4(Ipv4Address::LOCALHOST);
            }
            IpAddress::Ipv6(v6) if v6.is_unspecified() => {
                peer.addr = IpAddress::Ipv6(Ipv6Address::LOCALHOST);
            }
            IpAddress::Ipv6(v6)
                if socket.options.ipv6_only && is_ipv4_mapped_v6(&v6.octets()).is_some() =>
            {
                return libc::ENETUNREACH;
            }
            _ => {}
        }
        if !unicast_destination(peer.addr) {
            return libc::EOPNOTSUPP;
        }
        (peer, socket.domain)
    };
    if let Err(e) = autobind_in_cluster(cluster, token) {
        return e;
    }
    let Some(loc) = cluster.locate_socket(token) else {
        return libc::EBADF;
    };
    let mut state = cluster.lock_shard(loc.shard_id());
    let address = encode_inet_endpoint(peer, domain);
    let status = state.with_paused_udp_tx(token, true, |state| {
        if let Err(errno) = state.udp_rx.keep_peer(token, address.as_slice()) {
            return errno;
        }
        if let Some(socket) = state.inet_sockets.get_mut(&token) {
            socket.peer = Some(peer);
            0
        } else {
            libc::EBADF
        }
    });
    if status == 0 {
        sync_udp_ring_route(&mut state, token);
    }
    status
}

#[cfg(test)]
pub(super) fn connect_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    if sockaddr_family(request) == Some(libc::AF_UNSPEC as u64) {
        let token = request.socket_token;
        let status = state.with_paused_udp_tx(token, true, |state| {
            let Some(socket) = state.inet_sockets.get_mut(&token) else {
                return libc::EBADF;
            };
            socket.peer = None;
            0
        });
        if status == 0 {
            sync_udp_ring_route(state, token);
        }
        return status;
    }
    let Some(socket) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    let mut peer = match decode_inet_endpoint(
        &request.payload[..request.payload_len as usize],
        socket.domain,
        socket.options.ipv6_only,
    ) {
        Ok(ep) => ep,
        Err(e) => return e,
    };
    // glibc's address ordering uses UDP connect(port=0) to discover its source
    // address. Linux admits that route probe without a usable peer port.
    if matches!(socket.transport, InetTransport::Icmp(_)) {
        peer.port = 0;
    }
    // Linux routes a connect to INADDR_ANY / in6addr_any to loopback.
    match peer.addr {
        IpAddress::Ipv4(v4) if v4.is_unspecified() => {
            peer.addr = IpAddress::Ipv4(Ipv4Address::LOCALHOST);
        }
        IpAddress::Ipv6(v6) if v6.is_unspecified() => {
            peer.addr = IpAddress::Ipv6(Ipv6Address::LOCALHOST);
        }
        IpAddress::Ipv6(v6) if socket.options.ipv6_only && is_ipv4_mapped_v6(&v6.octets()).is_some() => {
            return libc::ENETUNREACH;
        }
        _ => {}
    }
    if !unicast_destination(peer.addr) {
        return libc::EOPNOTSUPP;
    }
    if let Err(e) = autobind(state, request.socket_token) {
        return e;
    }
    let token = request.socket_token;
    let domain = state.inet_sockets[&token].domain;
    let address = encode_inet_endpoint(peer, domain);
    let status = state.with_paused_udp_tx(token, true, |state| {
        if let Err(errno) = state.udp_rx.keep_peer(token, address.as_slice()) {
            return errno;
        }
        state.inet_sockets.get_mut(&token).unwrap().peer = Some(peer);
        0
    });
    if status == 0 {
        sync_udp_ring_route(state, token);
    }
    status
}

pub(super) fn socket_name_in_state(
    state: &NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    peer: bool,
) -> i32 {
    let Some(socket) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    let domain = socket.domain;
    let endpoint = match socket.transport {
        InetTransport::Tcp(h) => {
            let Some(stack) = state.inet.as_ref() else {
                return libc::ENODEV;
            };
            let tcp = stack.sockets.get::<tcp::Socket>(h);
            let raw = if peer {
                tcp.remote_endpoint()
            } else {
                tcp.local_endpoint().or(socket.local)
            };
            raw.map(|mut ep| {
                if !peer && ep.addr.is_unspecified() && domain == linux_abi::AF_INET6 {
                    ep.addr = IpAddress::Ipv6(Ipv6Address::UNSPECIFIED);
                }
                ep
            })
        }
        _ => {
            if peer {
                socket
                    .peer
                    .filter(|ep| !matches!(socket.transport, InetTransport::Udp(_)) || ep.port != 0)
            } else {
                socket.local.map(|mut ep| {
                    if ep.addr.is_unspecified() {
                        if let Some(p) = socket.peer {
                            ep.addr = match p.addr {
                                IpAddress::Ipv4(v4) if v4.octets()[0] == 127 => {
                                    IpAddress::Ipv4(Ipv4Address::LOCALHOST)
                                }
                                IpAddress::Ipv4(_) => IpAddress::Ipv4(QEMU_USERNET_ADDR),
                                IpAddress::Ipv6(v6) if v6.is_loopback() => {
                                    IpAddress::Ipv6(Ipv6Address::LOCALHOST)
                                }
                                IpAddress::Ipv6(_) => IpAddress::Ipv6(LINK_LOCAL_IPV6),
                            };
                        } else if domain == linux_abi::AF_INET6 {
                            ep.addr = IpAddress::Ipv6(Ipv6Address::UNSPECIFIED);
                        }
                    }
                    ep
                })
            }
        }
    };
    let endpoint = match endpoint {
        Some(ep) => ep,
        None if !peer => IpEndpoint::new(
            if domain == linux_abi::AF_INET6 {
                IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
            } else {
                IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
            },
            0,
        ),
        None => return libc::ENOTCONN,
    };
    let encoded = encode_inet_endpoint(endpoint, domain);
    let bytes = encoded.as_slice();
    // A concrete, port-registered IPv4 bind cannot change in place. Do not
    // project route-selected wildcard names, accepted peers or ICMP IDs.
    // Removal (including migration) invalidates the slot under this shard.
    if !peer && domain == linux_abi::AF_INET && socket.port_registered
        && matches!(socket.transport, InetTransport::Tcp(_) | InetTransport::Udp(_))
        && socket.local == Some(endpoint) && !endpoint.addr.is_unspecified() && endpoint.port != 0
    {
        socket_options_arena::publish_bound(
            request.socket_token, Some(socket.options.recv_buffer), bytes[..8].try_into().unwrap(),
        );
    }
    response.payload[..bytes.len()].copy_from_slice(bytes);
    response.payload_len = bytes.len() as u32;
    0
}

fn validate_echo_request(bytes: &[u8]) -> Result<(), i32> {
    if bytes.len() < 8 || bytes[0] != 8 || bytes[1] != 0 {
        return Err(libc::EINVAL);
    }
    if bytes.len() > MAX_ICMP_PAYLOAD {
        return Err(libc::EMSGSIZE);
    }
    Ok(())
}

fn fill_echo_request<'a>(buf: &'a mut [u8; MAX_ICMP_PAYLOAD], bytes: &[u8], ident: u16) -> Result<&'a [u8], i32> {
    validate_echo_request(bytes)?;
    let packet = &mut buf[..bytes.len()];
    packet.copy_from_slice(bytes);
    packet[4..6].copy_from_slice(&ident.to_be_bytes());
    Icmpv4Packet::new_unchecked(packet).fill_checksum();
    Ok(&buf[..bytes.len()])
}

#[cfg(test)]
fn echo_request(bytes: &[u8], ident: u16) -> Result<Vec<u8>, i32> {
    let mut buf = [0_u8; MAX_ICMP_PAYLOAD];
    fill_echo_request(&mut buf, bytes, ident).map(|packet| packet.to_vec())
}

pub(super) fn send_in_cluster(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let flags = request_msg_flags(request);
    if flags & !((libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE) as u64) != 0 {
        return libc::EOPNOTSUPP;
    }
    let Some(message) = netd_message::decode(&request.payload[..request.payload_len as usize])
    else {
        return libc::EINVAL;
    };
    if !message.control.is_empty() || message.flags != 0 {
        return libc::EOPNOTSUPP;
    }
    match send_datagram_in_cluster(
        cluster,
        request.socket_token,
        flags,
        message.address,
        message.data,
        true,
    ) {
        Ok(sent) => {
            response.value = sent as u64;
            0
        }
        Err(errno) => errno,
    }
}

pub(super) fn send_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let flags = request_msg_flags(request);
    if flags & !((libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE) as u64) != 0 {
        return libc::EOPNOTSUPP;
    }
    let Some(message) = netd_message::decode(&request.payload[..request.payload_len as usize])
    else {
        return libc::EINVAL;
    };
    if !message.control.is_empty() || message.flags != 0 {
        return libc::EOPNOTSUPP;
    }
    match send_datagram_bytes_in_state(
        state,
        request.socket_token,
        flags,
        message.address,
        message.data,
        true,
    ) {
        Ok(sent) => {
            response.value = sent as u64;
            0
        }
        Err(errno) => errno,
    }
}

pub(super) fn send_compact_udp(
    socket_token: u64,
    flags: u64,
    address: &[u8],
    data: &[u8],
) -> Result<usize, i32> {
    if flags & !((libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE) as u64) != 0 {
        return Err(libc::EOPNOTSUPP);
    }
    send_datagram_in_cluster(global_cluster(), socket_token, flags, address, data, false)
}

fn send_datagram_in_cluster(
    cluster: &ShardCluster,
    token: u64,
    flags: u64,
    address: &[u8],
    data: &[u8],
    allow_icmp: bool,
) -> Result<usize, i32> {
    let Some(loc) = cluster.locate_socket(token) else {
        return Err(libc::EBADF);
    };
    let shard_id = loc.shard_id();
    let needs_autobind = {
        let mut state = cluster.lock_shard(shard_id);
        let Some(socket) = state.inet_sockets.get(&token) else {
            return Err(libc::EBADF);
        };
        if socket.local.is_some() {
            return send_datagram_bytes_in_state(&mut state, token, flags, address, data, allow_icmp);
        }
        let transport = socket.transport;
        if !allow_icmp && !matches!(transport, InetTransport::Udp(_)) {
            return Err(libc::EOPNOTSUPP);
        }
        let domain = socket.domain;
        let ipv6_only = socket.options.ipv6_only;
        let destination = if address.is_empty() {
            match socket.peer {
                Some(ep) => ep,
                None => return Err(libc::EDESTADDRREQ),
            }
        } else {
            decode_inet_endpoint(address, domain, ipv6_only)?
        };
        if domain == linux_abi::AF_INET6
            && ipv6_only
            && !matches!(destination.addr, IpAddress::Ipv6(_))
        {
            return Err(libc::ENETUNREACH);
        }
        if !unicast_destination(destination.addr) {
            return Err(libc::EOPNOTSUPP);
        }
        let max_udp = if matches!(destination.addr, IpAddress::Ipv6(_)) {
            MAX_UDP_PAYLOAD_IPV6
        } else {
            MAX_UDP_PAYLOAD_IPV4
        };
        if matches!(transport, InetTransport::Udp(_))
            && (destination.port == 0 || data.len() > max_udp)
        {
            return Err(if destination.port == 0 {
                libc::EINVAL
            } else {
                libc::EMSGSIZE
            });
        }
        if matches!(transport, InetTransport::Icmp(_)) {
            validate_echo_request(data)?;
        }
        true
    };
    if needs_autobind {
        autobind_in_cluster(cluster, token)?;
    }
    let Some(loc) = cluster.locate_socket(token) else {
        return Err(libc::EBADF);
    };
    let mut state = cluster.lock_shard(loc.shard_id());
    send_datagram_bytes_in_state(&mut state, token, flags, address, data, allow_icmp)
}

fn send_datagram_bytes_in_state(
    state: &mut NetState,
    socket_token: u64,
    flags: u64,
    address: &[u8],
    data: &[u8],
    allow_icmp: bool,
) -> Result<usize, i32> {
    if state.udp_rx.contains(socket_token) {
        return state.with_paused_udp_tx(socket_token, true, |state| {
            send_datagram_bytes_unlocked_ring(state, socket_token, flags, address, data, allow_icmp)
        });
    }
    send_datagram_bytes_unlocked_ring(state, socket_token, flags, address, data, allow_icmp)
}

fn send_datagram_bytes_unlocked_ring(
    state: &mut NetState,
    socket_token: u64,
    _flags: u64,
    address: &[u8],
    data: &[u8],
    allow_icmp: bool,
) -> Result<usize, i32> {
    let Some(socket) = state.inet_sockets.get(&socket_token) else {
        return Err(libc::EBADF);
    };
    let transport = socket.transport;
    if !allow_icmp && !matches!(transport, InetTransport::Udp(_)) {
        return Err(libc::EOPNOTSUPP);
    }
    let domain = socket.domain;
    let ipv6_only = socket.options.ipv6_only;
    let destination = if address.is_empty() {
        match socket.peer {
            Some(ep) => ep,
            None => return Err(libc::EDESTADDRREQ),
        }
    } else {
        decode_inet_endpoint(address, domain, ipv6_only)?
    };
    if domain == linux_abi::AF_INET6
        && ipv6_only
        && !matches!(destination.addr, IpAddress::Ipv6(_))
    {
        return Err(libc::ENETUNREACH);
    }
    if !unicast_destination(destination.addr) {
        return Err(libc::EOPNOTSUPP);
    }
    let max_udp = if matches!(destination.addr, IpAddress::Ipv6(_)) {
        MAX_UDP_PAYLOAD_IPV6
    } else {
        MAX_UDP_PAYLOAD_IPV4
    };
    if matches!(transport, InetTransport::Udp(_))
        && (destination.port == 0 || data.len() > max_udp)
    {
        return Err(if destination.port == 0 {
            libc::EINVAL
        } else {
            libc::EMSGSIZE
        });
    }
    // Reject malformed/non-echo ICMP before allocating a local identifier.
    if matches!(transport, InetTransport::Icmp(_)) {
        validate_echo_request(data)?;
    }
    let pending_error =
        error_queue::take_pending(state.inet_sockets.get_mut(&socket_token).unwrap());
    if pending_error != 0 {
        return Err(pending_error);
    }
    autobind(state, socket_token)?;
    let local = state.inet_sockets[&socket_token].local.unwrap();
    let Some(stack) = state.inet.as_mut() else {
        return Err(libc::ENODEV);
    };
    match transport {
        InetTransport::Udp(h) => stack
            .sockets
            .get_mut::<udp::Socket>(h)
            .send_slice(data, destination)
            .map_err(|e| match e {
                udp::SendError::BufferFull => libc::EAGAIN,
                udp::SendError::Unaddressable => libc::ENETUNREACH,
            }),
        InetTransport::Icmp(h) => {
            let mut echo_buf = [0_u8; MAX_ICMP_PAYLOAD];
            let packet = fill_echo_request(&mut echo_buf, data, local.port)?;
            stack
                .sockets
                .get_mut::<icmp::Socket>(h)
                .send_slice(packet, destination.addr)
                .map_err(|e| match e {
                    icmp::SendError::BufferFull => libc::EAGAIN,
                    icmp::SendError::Unaddressable => libc::ENETUNREACH,
                })
        }
        InetTransport::Tcp(_) => return Err(libc::EOPNOTSUPP),
    }?;
    // The datagram leaves on the stack owner's next turn.
    Ok(data.len())
}

pub(super) fn send_ring_udp_datagram(
    stack: &mut InetStack,
    socket: &mut InetSocket,
    address: &[u8],
    data: &[u8],
) -> Result<(), i32> {
    let InetTransport::Udp(h) = socket.transport else {
        return Err(libc::EOPNOTSUPP);
    };
    let domain = socket.domain;
    let ipv6_only = socket.options.ipv6_only;
    let destination = if address.is_empty() {
        socket.peer.ok_or(libc::EDESTADDRREQ)?
    } else {
        decode_inet_endpoint(address, domain, ipv6_only)?
    };
    if domain == linux_abi::AF_INET6
        && ipv6_only
        && !matches!(destination.addr, IpAddress::Ipv6(_))
    {
        return Err(libc::ENETUNREACH);
    }
    if !unicast_destination(destination.addr) {
        return Err(libc::EOPNOTSUPP);
    }
    let max_udp = if matches!(destination.addr, IpAddress::Ipv6(_)) {
        MAX_UDP_PAYLOAD_IPV6
    } else {
        MAX_UDP_PAYLOAD_IPV4
    };
    if destination.port == 0 || data.len() > max_udp {
        return Err(if destination.port == 0 {
            libc::EINVAL
        } else {
            libc::EMSGSIZE
        });
    }
    let pending_error = error_queue::take_pending(socket);
    if pending_error != 0 {
        return Err(pending_error);
    }
    stack
        .sockets
        .get_mut::<udp::Socket>(h)
        .send_slice(data, destination)
        .map_err(|e| match e {
            udp::SendError::BufferFull => libc::EAGAIN,
            udp::SendError::Unaddressable => libc::ENETUNREACH,
        })
}

fn ip_to_wire16(addr: IpAddress) -> [u8; 16] {
    let mut out = [0_u8; 16];
    match addr {
        IpAddress::Ipv4(v4) => out[..4].copy_from_slice(&v4.octets()),
        IpAddress::Ipv6(v6) => out.copy_from_slice(&v6.octets()),
    }
    out
}

pub(super) fn has_udp_port(state: &NetState, port: u16) -> bool {
    state.inet_sockets.values().any(|s| {
        matches!(s.transport, InetTransport::Udp(_))
            && s.local.is_some_and(|ep| ep.port == port)
    })
}

fn is_unique_udp_port(state: &NetState, port: u16) -> bool {
    let mut count = 0_usize;
    for s in state.inet_sockets.values() {
        if matches!(s.transport, InetTransport::Udp(_))
            && s.local.is_some_and(|ep| ep.port == port)
        {
            count += 1;
            if count > 1 {
                return false;
            }
        }
    }
    count == 1
}

pub(super) fn sync_udp_ring_route(state: &mut NetState, token: u64) {
    if !state.udp_rx.contains(token) {
        return;
    }
    let Some(port) = state.inet_sockets.get(&token).and_then(|s| {
        matches!(s.transport, InetTransport::Udp(_))
            .then_some(s.local.map(|ep| ep.port))
            .flatten()
    }) else {
        return;
    };
    let unique_port = is_unique_udp_port(state, port);
    sync_udp_ring_route_with_uniqueness(state, token, unique_port);
}

fn build_udp_route_params(
    state: &NetState,
    token: u64,
    unique_port: bool,
) -> Option<(bool, bool, rustos_user_abi::syscall::UdpLocalRouteWire, u32)> {
    use rustos_user_abi::syscall::{
        UDP_LOCAL_FLAG_HAS_PEER, UDP_LOCAL_FLAG_IPV6_ONLY, UDP_LOCAL_FLAG_LOOPBACK,
        UDP_LOCAL_FLAG_RX_FUSED, UDP_LOCAL_FLAG_WILDCARD, UdpLocalRouteWire,
    };
    use rustos_user_abi::udp_rx_ring as wire;

    let socket = state.inet_sockets.get(&token)?;
    let InetTransport::Udp(handle) = socket.transport else {
        return None;
    };
    let local = socket.local?;
    let is_loopback = match local.addr {
        IpAddress::Ipv4(v4) => v4.is_loopback(),
        IpAddress::Ipv6(v6) => v6.is_loopback(),
    };
    let is_wildcard = local.addr.is_unspecified();
    let queue_has_rx = state
        .inet
        .as_ref()
        .is_some_and(|s| s.sockets.get::<udp::Socket>(handle).can_recv());
    let policy = socket.errors.is_some();
    let recv_timeout = socket.options.recv_timeout != (0, 0);
    let snd_timeout = socket.options.snd_timeout != (0, 0);
    let can_local_rx = unique_port
        && (is_loopback || is_wildcard)
        && !policy
        && socket.received.is_none()
        && !queue_has_rx;

    let mut flags = 0_u8;
    if is_loopback {
        flags |= UDP_LOCAL_FLAG_LOOPBACK;
    }
    if is_wildcard {
        flags |= UDP_LOCAL_FLAG_WILDCARD;
    }
    if socket.options.ipv6_only {
        flags |= UDP_LOCAL_FLAG_IPV6_ONLY;
    }
    if can_local_rx {
        flags |= UDP_LOCAL_FLAG_RX_FUSED;
    }
    let (peer_port, peer_ip) = if let Some(peer) = socket.peer {
        flags |= UDP_LOCAL_FLAG_HAS_PEER;
        (peer.port, ip_to_wire16(peer.addr))
    } else {
        (0, [0; 16])
    };
    let route = UdpLocalRouteWire {
        local_port: local.port,
        peer_port,
        family: socket.domain as u8,
        flags,
        reserved: [0; 2],
        local_ip: ip_to_wire16(local.addr),
        peer_ip,
    };
    let mut tx_flags = 0_u32;
    if policy {
        tx_flags |= wire::TX_FLAG_POLICY;
    }
    if socket.peer.is_some() {
        tx_flags |= wire::TX_FLAG_CONNECTED;
    }
    if snd_timeout {
        tx_flags |= wire::TX_FLAG_SND_TIMEOUT;
    }
    Some((policy, recv_timeout, route, tx_flags))
}

fn sync_udp_ring_route_with_uniqueness(state: &mut NetState, token: u64, unique_port: bool) {
    if !state.udp_rx.contains(token) {
        return;
    }
    let Some((policy, recv_timeout, route, tx_flags)) =
        build_udp_route_params(state, token, unique_port)
    else {
        return;
    };
    state
        .udp_rx
        .sync_local_route(token, policy, recv_timeout, route, tx_flags);
}

pub(super) fn sync_udp_port_routes(state: &mut NetState, port: u16) {
    let mut stack_buf = [0_u64; 8];
    let mut overflow = Vec::new();
    let mut count = 0_usize;
    for (&tok, s) in state.inet_sockets.iter() {
        if matches!(s.transport, InetTransport::Udp(_))
            && s.local.is_some_and(|ep| ep.port == port)
        {
            if count < stack_buf.len() {
                stack_buf[count] = tok;
            } else {
                overflow.push(tok);
            }
            count += 1;
        }
    }
    if count == 0 {
        return;
    }
    let unique_port = count == 1;
    for &tok in &stack_buf[..count.min(stack_buf.len())] {
        sync_udp_ring_route_with_uniqueness(state, tok, unique_port);
    }
    for tok in overflow {
        sync_udp_ring_route_with_uniqueness(state, tok, unique_port);
    }
}

fn encode_received(
    response: &mut NetdIpcResponse,
    data: &[u8],
    source: IpEndpoint,
    domain: u64,
    limit: usize,
    flags: u64,
) -> i32 {
    let address = encode_inet_endpoint(source, domain);
    encode_received_address(response, data, address.as_slice(), limit, flags)
}

fn encode_received_address(
    response: &mut NetdIpcResponse,
    data: &[u8],
    address: &[u8],
    limit: usize,
    flags: u64,
) -> i32 {
    let copied = data.len().min(limit);
    let output_flags = if copied < data.len() { libc::MSG_TRUNC as u32 } else { 0 };
    let Some(len) = netd_message::encode(
        &mut response.payload,
        &data[..copied],
        &[],
        output_flags,
        address,
    ) else {
        return libc::EMSGSIZE;
    };
    response.payload_len = len as u32;
    response.value = if flags & libc::MSG_TRUNC as u64 != 0 {
        data.len()
    } else {
        copied
    } as u64;
    0
}

pub(super) fn recv_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let flags = request_msg_flags(request);
    if flags
        & !((libc::MSG_DONTWAIT
            | libc::MSG_PEEK
            | libc::MSG_TRUNC
            | libc::MSG_CMSG_CLOEXEC
            | libc::MSG_ERRQUEUE) as u64)
        != 0
    {
        return libc::EOPNOTSUPP;
    }
    let requested = if request.op == SYSCALL_OFFLOAD_OP_LINUX_RECVMSG {
        request.payload_len as usize
    } else {
        request.arg2.min(usize::MAX as u64) as usize
    };
    let domain = state
        .inet_sockets
        .get(&request.socket_token)
        .map(|s| s.domain)
        .unwrap_or(linux_abi::AF_INET);
    let addr_reserve = if domain == linux_abi::AF_INET6 {
        netd_message::IPV6_ADDRESS_SIZE
    } else {
        netd_message::IPV4_ADDRESS_SIZE
    };
    let limit = requested.min(NETD_IPC_PAYLOAD_CAPACITY - netd_message::HEADER_SIZE - addr_reserve);
    let NetState {
        inet, inet_sockets, udp_rx, ..
    } = state;
    let Some(stack) = inet.as_mut() else {
        return libc::ENODEV;
    };
    error_queue::stage_all(stack, inet_sockets);
    let Some(socket) = inet_sockets.get_mut(&request.socket_token) else {
        return libc::EBADF;
    };
    if flags & libc::MSG_ERRQUEUE as u64 != 0 {
        stage_socket(stack, socket);
        return error_queue::receive(socket, response, limit, flags);
    }
    let pending_error = error_queue::take_pending(socket);
    if pending_error != 0 {
        stage_socket(stack, socket);
        return pending_error;
    }
    if let Some(packet) = socket.received.as_ref() {
        if !eligible(socket, packet.source, &packet.bytes) {
            socket.received = None;
        }
    }
    if socket.received.is_some() {
        return receive_staged(socket, response, limit, flags);
    }
    if let InetTransport::Udp(h) = socket.transport {
        if let Some(status) = udp_rx.receive(request.socket_token, flags & libc::MSG_PEEK as u64 != 0,
            |bytes, address| encode_received_address(response, bytes, address, limit, flags)) {
            return status;
        }
        let queue = stack.sockets.get_mut::<udp::Socket>(h);
        if udp_front(queue, socket).is_none() {
            return libc::EAGAIN;
        }
        // Both operations borrow the same packet buffer under NetState.
        // Peek does not consume it; a short read still consumes the record.
        let packet = if flags & libc::MSG_PEEK as u64 != 0 {
            queue.peek().map(|(bytes, meta)| (bytes, *meta))
        } else {
            queue.recv()
        };
        return match packet {
            Ok((bytes, meta)) => encode_received(response, bytes, meta.endpoint, socket.domain, limit, flags),
            Err(_) => libc::EAGAIN,
        };
    }
    if flags & libc::MSG_PEEK as u64 != 0 {
        stage_socket(stack, socket);
        return receive_staged(socket, response, limit, flags);
    }
    recv_direct_icmp(stack, socket, response, limit, flags)
}

fn recv_direct_icmp(
    stack: &mut InetStack,
    socket: &InetSocket,
    response: &mut NetdIpcResponse,
    limit: usize,
    flags: u64,
) -> i32 {
    let InetTransport::Icmp(h) = socket.transport else {
        return libc::EOPNOTSUPP;
    };
    let queue = stack.sockets.get_mut::<icmp::Socket>(h);
    for _ in 0..PACKET_SLOTS {
        let (bytes, source) = match queue.recv() {
            Ok((bytes, addr)) => (bytes, IpEndpoint::new(addr, 0)),
            Err(_) => return libc::EAGAIN,
        };
        if eligible(socket, source, bytes) {
            return encode_received(response, bytes, source, socket.domain, limit, flags);
        }
    }
    libc::EAGAIN
}

fn receive_staged(
    socket: &mut InetSocket,
    response: &mut NetdIpcResponse,
    limit: usize,
    flags: u64,
) -> i32 {
    let Some(packet) = socket.received.as_ref() else {
        return libc::EAGAIN;
    };
    let result = encode_received(response, &packet.bytes, packet.source, socket.domain, limit, flags);
    if result == 0 && flags & libc::MSG_PEEK as u64 == 0 {
        socket.received = None;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn staged_socket(icmp_socket: bool) -> InetSocket {
        let mut sockets = SocketSet::new(Vec::new());
        let transport = if icmp_socket {
            let rx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 1], vec![0; 128]);
            let tx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 1], vec![0; 128]);
            InetTransport::Icmp(sockets.add(icmp::Socket::new(rx, tx)))
        } else {
            let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; 128]);
            let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; 128]);
            InetTransport::Udp(sockets.add(udp::Socket::new(rx, tx)))
        };
        let source = IpEndpoint::new(IpAddress::Ipv4(QEMU_USERNET_GATEWAY), 53);
        InetSocket {
            domain: linux_abi::AF_INET,
            refs: 1,
            options: SocketOptions::default(),
            transport,
            listening: false,
            local: None,
            peer: Some(source),
            received: Some(ReceivedPacket {
                source,
                bytes: vec![0; 40],
            }),
            errors: None,
            connect_deadline: None,
            connect_started: None,
            connect_budget: None,
            flow_keys: Vec::new(),
            port_registered: false,
        }
    }

    #[test]
    fn privileged_udp_binding_requires_authority_not_a_bootstrap_uid_stamp() {
        assert_eq!(admit_unprivileged_udp_bind(0), Ok(()));
        assert_eq!(admit_unprivileged_udp_bind(53), Err(libc::EACCES));
        assert_eq!(admit_unprivileged_udp_bind(1023), Err(libc::EACCES));
        assert_eq!(admit_unprivileged_udp_bind(1024), Ok(()));
    }

    #[test]
    fn connected_readiness_filter_rejects_foreign_peers_and_non_echo_icmp() {
        for is_icmp in [false, true] {
            let socket = staged_socket(is_icmp);
            let packet = socket.received.as_ref().unwrap();
            assert!(eligible(&socket, packet.source, &packet.bytes));
            let foreign = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 53);
            assert!(!eligible(&socket, foreign, &packet.bytes));
            if is_icmp {
                assert!(!eligible(&socket, packet.source, &[3; 40]));
            }
        }
    }

    #[test]
    fn udp_and_icmp_peek_preserve_packets_but_zero_capacity_recv_consumes() {
        for is_icmp in [false, true] {
            let mut socket = staged_socket(is_icmp);
            let mut response = NetdIpcResponse::default();
            assert_eq!(
                receive_staged(&mut socket, &mut response, 40, libc::MSG_PEEK as u64),
                0
            );
            assert_eq!(response.value, 40);
            assert!(socket.received.is_some());
            assert_eq!(receive_staged(&mut socket, &mut response, 0, 0), 0);
            assert_eq!(response.value, 0);
            assert!(socket.received.is_none());
            assert_eq!(
                receive_staged(&mut socket, &mut response, 40, 0),
                libc::EAGAIN
            );
        }
    }

    #[test]
    fn sockaddr_round_trip_preserves_network_order_and_rejects_wrong_family() {
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 3)), 53);
        let mut bytes = encode_address(endpoint);
        assert_eq!(bytes[2..4], [0, 53]);
        assert_eq!(decode_address(&bytes), Ok(endpoint));
        bytes[0] = libc::AF_INET6 as u8;
        assert_eq!(decode_address(&bytes), Err(libc::EAFNOSUPPORT));
        assert_eq!(decode_address(&bytes[..15]), Err(libc::EINVAL));
    }

    #[test]
    fn ping_socket_rewrites_identifier_and_checksum_and_rejects_raw_icmp() {
        let mut bytes = [0x5a; 24];
        bytes[0] = 8;
        bytes[1] = 0;
        let packet = echo_request(&bytes, 0x1234).unwrap();
        assert_eq!(packet[4..6], [0x12, 0x34]);
        assert!(Icmpv4Packet::new_checked(&packet)
            .unwrap()
            .verify_checksum());
        bytes[0] = 3;
        assert_eq!(echo_request(&bytes, 1), Err(libc::EINVAL));
        assert_eq!(echo_request(&[8, 0], 1), Err(libc::EINVAL));
    }

    #[test]
    fn datagram_truncation_reports_original_length_only_when_requested() {
        let source = IpEndpoint::new(IpAddress::Ipv4(QEMU_USERNET_GATEWAY), 53);
        for flags in [0, libc::MSG_TRUNC as u64] {
            let mut response = NetdIpcResponse::default();
            assert_eq!(
                encode_received(&mut response, b"hello", source, linux_abi::AF_INET, 2, flags),
                0
            );
            let message =
                netd_message::decode(&response.payload[..response.payload_len as usize]).unwrap();
            assert_eq!(message.data, b"he");
            assert_eq!(message.flags, libc::MSG_TRUNC as u32);
            assert_eq!(response.value, if flags == 0 { 2 } else { 5 });
        }
        let mut response = NetdIpcResponse::default();
        assert_eq!(encode_received(&mut response, b"", source, linux_abi::AF_INET, 0, 0), 0);
        assert_eq!(response.value, 0);
        assert_eq!(
            response.payload_len as usize,
            netd_message::HEADER_SIZE + 16
        );
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;

    fn request_to(addr: [u8; 4], port: u16) -> NetdIpcRequest {
        let mut request = NetdIpcRequest::default();
        request.socket_token = 7;
        request.payload[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        request.payload[2..4].copy_from_slice(&port.to_be_bytes());
        request.payload[4..8].copy_from_slice(&addr);
        request.payload_len = 16;
        request
    }

    fn state_with_udp() -> NetState {
        let mut device = BrokerDevice::default();
        let config = SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC));
        let iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        let mut stack = InetStack {
            iface,
            device: StackDevice::Dvm(device),
            sockets: SocketSet::new(Vec::new()),
            next_port: 49152,
            closing: Vec::new(),
            readiness_dirty: false,
            last_timer_sweep: StdInstant::now(),
            listeners: HashMap::new(),
            has_deferred_listener_arm: false,
        };
        let transport = add_socket(&mut stack, linux_abi::SOCK_DGRAM, 17);
        let mut state = NetState::new();
        state.inet_sockets.insert(
            7,
            InetSocket {
                domain: linux_abi::AF_INET,
                refs: 1,
                options: SocketOptions::default(),
                transport,
                listening: false,
                local: None,
                peer: None,
                received: None,
                errors: None,
                connect_deadline: None,
                connect_started: None,
                connect_budget: None,
                flow_keys: Vec::new(),
                port_registered: false,
            },
        );
        state.inet = Some(stack);
        state
    }

    fn udp_handle(state: &NetState) -> SocketHandle {
        match state.inet_sockets[&7].transport {
            InetTransport::Udp(handle) => handle,
            _ => unreachable!("state_with_udp creates a UDP socket"),
        }
    }

    #[test]
    fn udp_poll_peek_and_fionread_keep_the_original_queue_record() {
        let mut state = state_with_udp();
        let handle = udp_handle(&state);
        let ip = IpAddress::Ipv4(Ipv4Address::LOCALHOST);
        let destination = IpEndpoint::new(ip, 5000);
        let peer = IpEndpoint::new(ip, 5001);
        state.inet_sockets.get_mut(&7).unwrap().peer = Some(peer);
        let stack = state.inet.as_mut().unwrap();
        stack.iface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(ip, 8)).unwrap());
        crate::inet_stack::seed_loopback_neighbors(stack.device.loopback_rx_mut());
        stack.sockets.get_mut::<udp::Socket>(handle).bind(destination).unwrap();
        for (source, data) in [(5002, &b"wrong peer"[..]), (5001, &b""[..]), (5001, &b"hello"[..])] {
            let sender = add_socket(stack, linux_abi::SOCK_DGRAM, 17).handle();
            let socket = stack.sockets.get_mut::<udp::Socket>(sender);
            socket.bind(source).unwrap();
            socket.send_slice(data, destination).unwrap();
            stack.settle_local(16);
            stack.sockets.remove(sender);
        }
        assert_eq!(stage_one(&mut state, 7), Ok(Some(0)));
        assert!(!resize_udp_receive_buffer(state.inet.as_mut().unwrap(), handle, 1024 * 1024));
        assert_ne!(revents(&mut state, 7, libc::POLLIN as u32).unwrap(), 0);
        let mut request = NetdIpcRequest {
            op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
            socket_token: 7,
            arg2: 2,
            ..Default::default()
        };
        let mut response = NetdIpcResponse::default();
        assert_eq!(recv_in_state(&mut state, &request, &mut response), 0);
        assert_eq!(response.value, 0);
        assert_eq!(stage_one(&mut state, 7), Ok(Some(5)));
        request.arg3 = (libc::MSG_PEEK | libc::MSG_TRUNC) as u64;
        assert_eq!(recv_in_state(&mut state, &request, &mut response), 0);
        let record = netd_message::decode(&response.payload[..response.payload_len as usize]).unwrap();
        assert_eq!(record.data, b"he");
        assert_eq!(response.value, 5);
        assert!(state.inet_sockets[&7].received.is_none(), "poll and peek did not stage a copy");
        assert_eq!(stage_one(&mut state, 7), Ok(Some(5)));
        request.arg3 = 0;
        assert_eq!(recv_in_state(&mut state, &request, &mut response), 0);
        assert_eq!(response.value, 2);
        assert_eq!(stage_one(&mut state, 7), Ok(None));
    }

    #[test]
    fn udp_receive_queue_holds_a_quic_sized_burst() {
        let mut state = state_with_udp();
        let handle = udp_handle(&state);
        let socket = state.inet.as_mut().unwrap().sockets.get_mut::<udp::Socket>(handle);
        socket.bind(5000).unwrap();
        // The old 16 KiB queue held 13 of these datagrams.
        assert!(socket.payload_recv_capacity() >= 160 * 1252, "default queue must absorb a burst");
        assert!(socket.packet_recv_capacity() >= 160);
    }

    #[test]
    fn udp_so_rcvbuf_resizes_an_idle_socket_and_keeps_its_binding() {
        let mut state = state_with_udp();
        let handle = udp_handle(&state);
        let stack = state.inet.as_mut().unwrap();
        stack.sockets.get_mut::<udp::Socket>(handle).bind(5001).unwrap();
        stack.sockets.get_mut::<udp::Socket>(handle).set_hop_limit(Some(17));
        assert!(resize_udp_receive_buffer(stack, handle, 1024 * 1024));
        let socket = stack.sockets.get::<udp::Socket>(handle);
        assert!(socket.payload_recv_capacity() >= 1024 * 1024);
        assert_eq!(socket.packet_recv_capacity(), 1024);
        assert_eq!(socket.endpoint().port, 5001, "the bound port survives the swap");
        assert_eq!(socket.hop_limit(), Some(17));
    }

    #[test]
    fn udp_so_rcvbuf_never_discards_a_queued_datagram() {
        let mut state = state_with_udp();
        let handle = udp_handle(&state);
        let stack = state.inet.as_mut().unwrap();
        let socket = stack.sockets.get_mut::<udp::Socket>(handle);
        socket.bind(5002).unwrap();
        // A queued send datagram stands in for any unread data: the swap
        // would drop it, so the old queue is kept.
        socket
            .send_slice(b"queued", smoltcp::wire::IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 9))
            .unwrap();
        assert!(!resize_udp_receive_buffer(stack, handle, 1024 * 1024));
        assert_eq!(stack.sockets.get::<udp::Socket>(handle).send_queue(), 6);
    }

    #[test]
    fn udp_connect_to_inaddr_any_targets_loopback() {
        let mut state = state_with_udp();
        assert_eq!(connect_in_state(&mut state, &request_to([0, 0, 0, 0], 5353)), 0);
        let peer = state.inet_sockets[&7].peer.unwrap();
        assert_eq!(peer.addr, IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)));
        assert_eq!(peer.port, 5353);
    }

    #[test]
    fn udp_connect_still_refuses_broadcast_and_multicast() {
        let mut state = state_with_udp();
        for addr in [[255, 255, 255, 255], [224, 0, 0, 1]] {
            assert_eq!(
                connect_in_state(&mut state, &request_to(addr, 53)),
                libc::EOPNOTSUPP
            );
        }
    }

    #[test]
    fn udp_stock_recycles_clean_defaults_and_rejects_non_default_sizes() {
        for _ in 0..(udp_stock::TARGET + 3) {
            let sock = udp_stock::take();
            assert!(!sock.is_open());
            assert_eq!(sock.endpoint(), smoltcp::wire::IpListenEndpoint::default());
            assert!(!sock.can_recv());
            assert_eq!(sock.recv_queue(), 0);
            assert_eq!(sock.send_queue(), 0);
            assert_eq!(sock.hop_limit(), None);
            assert_eq!(sock.packet_recv_capacity(), UDP_DEFAULT_RX_SLOTS);
            assert_eq!(sock.payload_recv_capacity(), UDP_DEFAULT_RX_BYTES);
            assert_eq!(sock.packet_send_capacity(), UDP_DEFAULT_TX_SLOTS);
            assert_eq!(sock.payload_send_capacity(), UDP_DEFAULT_TX_BYTES);
        }

        // Dirty default socket (bound, custom hop_limit, queued TX payload)
        // must come back completely clean.
        let mut dirty = udp_stock::take();
        dirty.set_hop_limit(Some(42));
        dirty.bind(5555).unwrap();
        dirty
            .send_slice(
                b"secret-prev-socket-payload",
                IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 9999),
            )
            .unwrap();
        assert_eq!(dirty.send_queue(), 26);
        udp_stock::recycle_and_put(dirty);

        let reused = udp_stock::take();
        assert!(!reused.is_open());
        assert_eq!(reused.endpoint(), smoltcp::wire::IpListenEndpoint::default());
        assert!(!reused.can_recv());
        assert_eq!(reused.recv_queue(), 0);
        assert_eq!(reused.send_queue(), 0);
        assert_eq!(reused.hop_limit(), None);
        assert_eq!(reused.payload_recv_capacity(), UDP_DEFAULT_RX_BYTES);
        assert_eq!(reused.payload_send_capacity(), UDP_DEFAULT_TX_BYTES);

        // Non-default sockets must be silently dropped, never pooled.
        let empty_shell = udp::Socket::new(
            udp::PacketBuffer::new(Vec::new(), Vec::new()),
            udp::PacketBuffer::new(Vec::new(), Vec::new()),
        );
        udp_stock::recycle_and_put(empty_shell);
        let oversized = udp::Socket::new(udp_rx_buffer(512 * 1024), udp_tx_buffer());
        udp_stock::recycle_and_put(oversized);
    }

    #[test]
    fn udp_stock_concurrent_take_and_recycle_stress() {
        let mut handles = Vec::new();
        for tid in 0..8_u16 {
            handles.push(std::thread::spawn(move || {
                for iter in 0..64_u16 {
                    let mut sock = udp_stock::take();
                    assert!(!sock.is_open());
                    assert_eq!(sock.send_queue(), 0);
                    assert_eq!(sock.recv_queue(), 0);
                    assert_eq!(sock.hop_limit(), None);
                    assert_eq!(sock.payload_recv_capacity(), UDP_DEFAULT_RX_BYTES);
                    assert_eq!(sock.payload_send_capacity(), UDP_DEFAULT_TX_BYTES);
                    sock.set_hop_limit(Some((iter % 64) as u8 + 1));
                    sock.bind(20000 + tid * 100 + iter).unwrap();
                    sock.send_slice(
                        b"stress",
                        IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 9),
                    )
                    .unwrap();
                    udp_stock::recycle_and_put(sock);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn udp_port_uniqueness_helpers_match_socket_table() {
        let mut state = state_with_udp();
        assert!(!has_udp_port(&state, 5100));
        assert!(!is_unique_udp_port(&state, 5100));
        bind_in_state(&mut state, 7, IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 5100)).unwrap();
        assert!(has_udp_port(&state, 5100));
        assert!(is_unique_udp_port(&state, 5100));
        let h2 = state.inet.as_mut().unwrap().sockets.add(udp_stock::take());
        state.inet_sockets.insert(
            8,
            InetSocket {
                domain: linux_abi::AF_INET,
                refs: 1,
                options: SocketOptions { reuse_port: true, ..SocketOptions::inet_default() },
                transport: InetTransport::Udp(h2),
                listening: false,
                local: Some(IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 5100)),
                peer: None,
                received: None,
                errors: None,
                connect_deadline: None,
                connect_started: None,
                connect_budget: None,
                flow_keys: Vec::new(),
                port_registered: true,
            },
        );
        assert!(has_udp_port(&state, 5100));
        assert!(!is_unique_udp_port(&state, 5100));
    }

    #[test]
    fn bind_in_cluster_migrates_without_waking_source_or_holding_dir_for_attach() {
        let cluster = ShardCluster::new_for_test(4);
        let token = 9001_u64;
        cluster.directory.with_write(|dir| {
            let mut s0 = cluster.lock_shard(0);
            let stack = s0.inet.as_mut().unwrap();
            let transport = add_unbound_socket(stack, linux_abi::SOCK_DGRAM, 0);
            dir.insert_inet(token, 0);
            s0.inet_sockets.insert(
                token,
                InetSocket {
                    domain: linux_abi::AF_INET,
                    refs: 1,
                    options: SocketOptions::inet_default(),
                    transport,
                    listening: false,
                    local: None,
                    peer: None,
                    received: None,
                    errors: None,
                    connect_deadline: None,
                    connect_started: None,
                    connect_budget: None,
                    flow_keys: Vec::new(),
                    port_registered: false,
                },
            );
        });
        let port = 19200_u16;
        let expected_shard = udp_shard_for_port(port, 4);
        assert_ne!(expected_shard, 0);
        bind_in_cluster(&cluster, token, IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), port)).unwrap();
        assert_eq!(cluster.locate_socket(token), Some(SocketLocation::Inet(expected_shard)));
        let target = cluster.lock_shard_quiet(expected_shard);
        assert!(target.inet_sockets.contains_key(&token));
        assert_eq!(target.inet_sockets[&token].local.unwrap().port, port);
        assert!(has_udp_port(&target, port));
    }
}
