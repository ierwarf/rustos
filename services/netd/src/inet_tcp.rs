//! AF_INET TCP connect/send/receive/readiness and request address decoding.

use super::*;


mod connect;
mod io;
mod listen;
mod termination;
#[cfg(test)]
pub(super) mod tests;

pub(super) use connect::{
    begin_inet_connect_in, begin_inet_connect_in_state, bind_tcp_in_cluster, bind_tcp_in_state,
    bind_tcp_under_locks, handle_inet_connect, handle_inet_connect_in, inet_connect_status,
    poll_inet_connect, poll_inet_connect_in, tcp_connect_error_errno, tcp_connect_state_errno,
};
use connect::{attach_stream_after_unlock, inet_connect_status_inner};
pub(super) use io::{
    handle_inet_recv_in_state, handle_inet_recv_with_wake, handle_inet_send_in_state,
    inet_socket_revents, tcp_receive_closed, tcp_waitall_must_wait, tcp_waitall_must_wait_with_prefix,
};
pub(super) use listen::{
    listen_tcp_in_cluster, listen_tcp_in_state, pop_ready_tcp_accept_in_cluster,
    pop_ready_tcp_accept_in_state, replenish_tcp_listener_in_state,
};
pub(super) use termination::{
    forget_tcp_termination_in, observe_tcp_states_in, settle_established_timeout,
    take_tcp_reset_in, take_tcp_socket_error, tcp_reset_pending_in, TcpTermination,
};
#[cfg(test)]
pub(super) use termination::{forget_tcp_termination, observe_tcp_states, tcp_reset_pending};
#[cfg(test)]
use termination::{abortive_close, take_tcp_reset, with_terminations};

pub(super) fn concrete_local_addr_for_remote(local_bound: Option<IpEndpoint>, remote: IpAddress) -> IpAddress {
    if let Some(ep) = local_bound.filter(|ep| !ep.addr.is_unspecified()) {
        return ep.addr;
    }
    match remote {
        IpAddress::Ipv4(v4) if v4.octets()[0] == 127 => IpAddress::Ipv4(Ipv4Address::LOCALHOST),
        IpAddress::Ipv4(_) => IpAddress::Ipv4(QEMU_USERNET_ADDR),
        IpAddress::Ipv6(v6) if v6.is_loopback() => IpAddress::Ipv6(Ipv6Address::LOCALHOST),
        IpAddress::Ipv6(_) => IpAddress::Ipv6(LINK_LOCAL_IPV6),
    }
}


/// Pure membership probe on the dispatch hot path. It reads without taking a
/// `NetStateGuard`: that guard's drop runs the readiness sweep and publication,
/// work a request classifier that mutated nothing must not trigger.
pub(super) fn inet_socket_exists(token: u64) -> bool {
    inet_socket_exists_in(global_cluster(), token)
}

pub(super) fn inet_socket_exists_in(cluster: &ShardCluster, token: u64) -> bool {
    if let Some(loc) = cluster.directory.lookup(token) {
        return matches!(loc, SocketLocation::Inet(_));
    }
    #[cfg(test)]
    {
        match cluster.shards[0].state.lock() {
            Ok(state) => state.inet_sockets.contains_key(&token),
            Err(_) => {
                eprintln!("netd: state lock poisoned; exiting");
                std::process::exit(101)
            }
        }
    }
    #[cfg(not(test))]
    {
        false
    }
}

pub(super) fn sockaddr_family(request: &NetdIpcRequest) -> Option<u64> {
    if request.payload_len as usize >= size_of::<u16>() {
        Some(u16::from_ne_bytes([request.payload[0], request.payload[1]]) as u64)
    } else {
        None
    }
}

pub(super) fn sockaddr_inet_from_payload(
    request: &NetdIpcRequest,
    domain: u64,
    ipv6_only: bool,
) -> Result<(IpAddress, u16), i32> {
    let len = request.payload_len as usize;
    let endpoint = inet_datagram::decode_inet_endpoint(&request.payload[..len], domain, ipv6_only)?;
    if endpoint.port == 0 {
        return Err(libc::EINVAL);
    }
    if endpoint.addr.is_unspecified() {
        return Err(libc::EINVAL);
    }
    Ok((endpoint.addr, endpoint.port))
}


/// The closed pre-activation handle owns no network buffers. Do not replace
/// a real connection, a restored socket, or a listener slot during reuse.
pub(super) fn materialize_tcp_socket(socket: &mut tcp::Socket<'static>, options: SocketOptions) {
    if socket.send_capacity() == 0 {
        debug_assert_eq!(socket.state(), tcp::State::Closed);
        *socket = fresh_tcp_socket(options);
    }
}

pub(super) fn try_fresh_tcp_socket(options: SocketOptions) -> Option<tcp::Socket<'static>> {
    if options.recv_buffer as usize == INET_TCP_RX_BUFFER_CAPACITY
        && options.send_buffer as usize == INET_TCP_TX_BUFFER_CAPACITY
    {
        inet_stack::tcp_stock::try_take()
    } else {
        None
    }
}

pub(super) fn fresh_tcp_socket_sizes(
    rx_capacity: usize,
    tx_capacity: usize,
) -> tcp::Socket<'static> {
    if rx_capacity == INET_TCP_RX_BUFFER_CAPACITY && tx_capacity == INET_TCP_TX_BUFFER_CAPACITY {
        inet_stack::tcp_stock::take()
    } else {
        new_tcp_socket(rx_capacity, tx_capacity)
    }
}

pub(super) fn fresh_tcp_socket(options: SocketOptions) -> tcp::Socket<'static> {
    fresh_tcp_socket_sizes(options.recv_buffer as usize, options.send_buffer as usize)
}

pub(super) fn configure_accepted_or_listening_tcp(socket: &mut tcp::Socket, options: SocketOptions) {
    socket.set_nagle_enabled(!options.nodelay);
    socket.set_keep_alive(options.keepalive.then(|| {
        smoltcp::time::Duration::from_secs(options.tcp_keepidle.max(1) as u64)
    }));
    if let Ok(ttl) = u8::try_from(options.ip_ttl) {
        if ttl > 0 {
            socket.set_hop_limit(Some(ttl));
        }
    }
}
