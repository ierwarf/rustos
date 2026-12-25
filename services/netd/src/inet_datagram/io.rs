//! UDP/ICMP send, receive, ICMP echo rewrite, and UDP local-ring route synchronization.
//!
//! - **Owner:** `netd` owns datagram validation, MSG_ERRQUEUE delivery, and ring route publication.
//! - **Boundary:** Message envelopes, destinations, flags, and ICMP echo payloads are untrusted.
//! - **Lifecycle:** Validate flags/dest/MTU, drain pending error, autobind if needed, send or recv.
//! - **Concurrency:** Runs under the owning shard lock; pauses UDP TX ring when mutating peer or sending.
//! - **Failure:** Explicit errno for EMSGSIZE/EOPNOTSUPP/EAGAIN/ENETUNREACH/EBADF; peek never consumes.
//! - **Forbidden:** Accepting raw non-echo ICMP or staging copies during peek/poll.
//! - **Evidence:** `inet_datagram::tests`, `inet_datagram::connect_tests`.

use super::*;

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
pub(crate) fn echo_request(bytes: &[u8], ident: u16) -> Result<Vec<u8>, i32> {
    let mut buf = [0_u8; MAX_ICMP_PAYLOAD];
    fill_echo_request(&mut buf, bytes, ident).map(|packet| packet.to_vec())
}

pub(crate) fn send_in_cluster(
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

pub(crate) fn send_in_state(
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

pub(crate) fn send_compact_udp(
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
    let Some(sock_mut) = state.inet_sockets.get_mut(&socket_token) else {
        return Err(libc::EBADF);
    };
    let pending_error = error_queue::take_pending(sock_mut);
    if pending_error != 0 {
        return Err(pending_error);
    }
    autobind(state, socket_token)?;
    let Some(local) = state.inet_sockets.get(&socket_token).and_then(|s| s.local) else {
        return Err(libc::EADDRNOTAVAIL);
    };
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

pub(crate) fn send_ring_udp_datagram(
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

pub(crate) fn has_udp_port(state: &NetState, port: u16) -> bool {
    state.inet_sockets.values().any(|s| {
        matches!(s.transport, InetTransport::Udp(_))
            && s.local.is_some_and(|ep| ep.port == port)
    })
}

pub(crate) fn is_unique_udp_port(state: &NetState, port: u16) -> bool {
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

pub(crate) fn sync_udp_ring_route(state: &mut NetState, token: u64) {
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

pub(crate) fn build_udp_route_params(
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

pub(crate) fn sync_udp_ring_route_with_uniqueness(state: &mut NetState, token: u64, unique_port: bool) {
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

pub(crate) fn sync_udp_port_routes(state: &mut NetState, port: u16) {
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

pub(crate) fn encode_received(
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

pub(crate) fn recv_in_state(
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

pub(crate) fn receive_staged(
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

