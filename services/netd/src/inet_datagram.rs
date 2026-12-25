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

pub(super) const PACKET_SLOTS: usize = 16;
pub(super) const PACKET_BYTES: usize = 16 * 1024;
pub(super) const UDP_DEFAULT_TX_SLOTS: usize = 128;
pub(super) const UDP_DEFAULT_TX_BYTES: usize = 128 * 1024;
/// UDP receive queue default, Linux's `rmem_default`. A QUIC download is a
/// stream of ~1.25 KiB datagrams, and a netd turn (or a reader that costs one
/// IPC round trip per datagram) lets a burst pile up: the old 16-slot/16 KiB
/// queue held 13 of them and dropped the rest, which loss-based congestion
/// control reads as a congested path.
pub(super) const UDP_DEFAULT_RX_BYTES: usize = 208 * 1024;
pub(super) const UDP_MAX_RX_SLOTS: usize = 1024;
pub(super) const UDP_DEFAULT_RX_SLOTS: usize = 208;
const _: () = assert!(UDP_DEFAULT_RX_BYTES / 1024 == UDP_DEFAULT_RX_SLOTS);
const _: () = assert!(UDP_DEFAULT_RX_SLOTS >= PACKET_SLOTS && UDP_DEFAULT_RX_SLOTS <= UDP_MAX_RX_SLOTS);

pub(super) fn udp_rx_buffer(bytes: usize) -> udp::PacketBuffer<'static> {
    // One metadata slot per KiB: a full-size datagram never needs more than
    // one slot per KiB of payload space, and small ones (DNS) fill slots first.
    let slots = (bytes / 1024).clamp(PACKET_SLOTS, UDP_MAX_RX_SLOTS);
    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; slots], vec![0; bytes])
}

pub(super) fn udp_tx_buffer() -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; UDP_DEFAULT_TX_SLOTS],
        vec![0; UDP_DEFAULT_TX_BYTES],
    )
}

pub(super) fn new_default_udp_socket() -> udp::Socket<'static> {
    udp::Socket::new(udp_rx_buffer(UDP_DEFAULT_RX_BYTES), udp_tx_buffer())
}


mod bind;
#[cfg(test)]
mod connect_tests;
mod io;
#[cfg(test)]
mod tests;
pub(super) mod udp_stock;

pub(super) use bind::{
    autobind_in_cluster, bind_in_cluster, bind_inet_request_in_cluster,
    bind_request_in_cluster, bind_request_in_state, connect_in_cluster, socket_name_in_state,
};
use bind::{autobind, unicast_destination};
#[cfg(test)]
pub(super) use bind::connect_in_state;
#[cfg(test)]
use bind::{admit_unprivileged_udp_bind, bind_in_state};
pub(super) use io::{
    has_udp_port, recv_in_state, send_compact_udp, send_in_cluster, send_in_state,
    send_ring_udp_datagram, sync_udp_port_routes, sync_udp_ring_route,
};
use io::{build_udp_route_params, sync_udp_ring_route_with_uniqueness};
#[cfg(test)]
use io::{echo_request, encode_received, is_unique_udp_port, receive_staged};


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
pub(super) const MAX_UDP_PAYLOAD_IPV4: usize = NET_BROKER_PACKET_MTU - 14 - 20 - 8;
pub(super) const MAX_UDP_PAYLOAD_IPV6: usize = NET_BROKER_PACKET_MTU - 14 - 40 - 8;
pub(super) const MAX_ICMP_PAYLOAD: usize = NET_BROKER_PACKET_MTU - 14 - 20;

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

pub(super) fn eligible(socket: &InetSocket, source: IpEndpoint, bytes: &[u8]) -> bool {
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

pub(super) fn is_ipv4_mapped_v6(octets: &[u8]) -> Option<Ipv4Address> {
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
pub(super) fn decode_address(bytes: &[u8]) -> Result<IpEndpoint, i32> {
    decode_inet_endpoint(bytes, linux_abi::AF_INET, false)
}

#[cfg(test)]
pub(super) fn encode_address(endpoint: IpEndpoint) -> [u8; 16] {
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
