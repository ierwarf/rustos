//! Socket names, options and shutdown.

use super::*;

pub(super) fn handle_getsockname(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_getsockname_in(global_cluster(), request, response)
}

pub(super) fn handle_getsockname_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let state = cluster.lock_shard(loc.shard_id());
    if state.inet_sockets.contains_key(&request.socket_token) {
        return inet_datagram::socket_name_in_state(&state, request, response, false);
    }
    let Some(socket) = state.netlink_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    socket.state.write_sockaddr(response)
}

pub(super) fn handle_getpeername(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_getpeername_in(global_cluster(), request, response)
}

pub(super) fn handle_getpeername_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let state = cluster.lock_shard(loc.shard_id());
    if state.inet_sockets.contains_key(&request.socket_token) {
        return inet_datagram::socket_name_in_state(&state, request, response, true);
    }
    if !state.netlink_sockets.contains_key(&request.socket_token) {
        return libc::EBADF;
    }
    // The only netlink peer is the kernel: nl_pid 0, no groups.
    netlink::write_kernel_sockaddr(response)
}

fn write_i32_opt(response: &mut NetdIpcResponse, value: i32) -> i32 {
    response.payload[..size_of::<i32>()].copy_from_slice(&value.to_ne_bytes());
    response.payload_len = size_of::<i32>() as u32;
    response.value = 0;
    0
}

fn write_timeval_opt(response: &mut NetdIpcResponse, tv: (i64, i64)) -> i32 {
    response.payload[0..8].copy_from_slice(&tv.0.to_ne_bytes());
    response.payload[8..16].copy_from_slice(&tv.1.to_ne_bytes());
    response.payload_len = TIMEVAL_SIZE as u32;
    response.value = 0;
    0
}

// Linux `sock_getsockopt`/`sock_setsockopt` answer an unknown SOL_SOCKET option
// with `ENOPROTOOPT` (never `EOPNOTSUPP`); callers probe with that errno.
pub(super) fn handle_getsockopt(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_getsockopt_in(global_cluster(), request, response)
}

pub(super) fn handle_getsockopt_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    if request.arg1 == netlink::SOL_NETLINK {
        return netlink::handle_getsockopt(request, response);
    }
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();
    let mut state = cluster.lock_shard(shard_id);
    if shard_id != 0 {
        drain_shard_error_inbox(cluster, shard_id, &mut state);
    }
    handle_getsockopt_in_state(&mut state, request, response)
}

fn drain_shard_error_inbox(cluster: &ShardCluster, shard_id: usize, state: &mut ShardState) {
    let mut inbox = cluster.shards[shard_id]
        .error_inbox
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if inbox.is_empty() {
        return;
    }
    if let Some(stack) = state.inet.as_mut() {
        let errors = stack.device.errors_mut();
        while let Some(err) = inbox.pop_front() {
            errors.push_captured(err);
        }
    }
}

pub(super) fn handle_getsockopt_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    if (request.arg1 == libc::SOL_IP as u64 && request.arg2 == libc::IP_RECVERR as u64)
        || (request.arg1 == linux_abi::IPPROTO_IPV6 && request.arg2 == linux_abi::IPV6_RECVERR)
    {
        return inet_datagram::get_ip_option_in_state(state, request, response);
    }
    if state.inet_sockets.contains_key(&request.socket_token) {
        let pending = if request.arg1 == linux_abi::SOL_SOCKET
            && request.arg2 == linux_abi::SO_ERROR
        {
            take_inet_socket_error(state, request.socket_token)
        } else {
            0
        };
        let socket = &state.inet_sockets[&request.socket_token];
        match request.arg1 {
            linux_abi::SOL_SOCKET => {
                let value = match request.arg2 {
                    linux_abi::SO_ERROR => pending,
                    linux_abi::SO_TYPE => socket.transport.socket_type(),
                    linux_abi::SO_DOMAIN => socket.domain as i32,
                    linux_abi::SO_PROTOCOL => socket.transport.protocol(),
                    linux_abi::SO_SNDBUF => socket.options.send_buffer,
                    linux_abi::SO_RCVBUF => socket.options.recv_buffer,
                    linux_abi::SO_KEEPALIVE => socket.options.keepalive as i32,
                    linux_abi::SO_REUSEADDR => socket.options.reuse_addr as i32,
                    linux_abi::SO_REUSEPORT => socket.options.reuse_port as i32,
                    linux_abi::SO_BROADCAST => socket.options.broadcast as i32,
                    SO_OOBINLINE => i32::from(socket.options.oobinline),
                    SO_PRIORITY => socket.options.priority,
                    SO_TIMESTAMP => i32::from(socket.options.timestamp),
                    SO_TIMESTAMPNS => i32::from(socket.options.timestampns),
                    linux_abi::SO_LINGER => {
                        response.payload[0..4]
                            .copy_from_slice(&i32::from(socket.options.linger.0).to_ne_bytes());
                        response.payload[4..8]
                            .copy_from_slice(&socket.options.linger.1.to_ne_bytes());
                        response.payload_len = 8;
                        response.value = 0;
                        return 0;
                    }
                    linux_abi::SO_RCVTIMEO => {
                        return write_timeval_opt(response, socket.options.recv_timeout);
                    }
                    linux_abi::SO_SNDTIMEO => {
                        return write_timeval_opt(response, socket.options.snd_timeout);
                    }
                    linux_abi::SO_ACCEPTCONN => {
                        if socket.listening {
                            1
                        } else {
                            match socket.transport {
                                InetTransport::Tcp(tcp_handle) => i32::from(
                                    state
                                        .inet
                                        .as_ref()
                                        .is_some_and(|s| {
                                            s.sockets.get::<tcp::Socket>(tcp_handle).is_listening()
                                        }),
                                ),
                                _ => 0,
                            }
                        }
                    }
                    _ => return libc::ENOPROTOOPT,
                };
                return write_i32_opt(response, value);
            }
            val if val == linux_abi::SOL_IP as u64 => {
                let value = match request.arg2 {
                    linux_abi::IP_TOS => i32::from(socket.options.ip_tos),
                    linux_abi::IP_TTL => socket.options.ip_ttl,
                    linux_abi::IP_PKTINFO => i32::from(socket.options.ip_pktinfo),
                    linux_abi::IP_RECVTOS => i32::from(socket.options.ip_recvtos),
                    linux_abi::IP_MTU_DISCOVER => socket.options.ip_mtu_discover,
                    IP_MULTICAST_IF => {
                        response.payload[..4].copy_from_slice(&socket.options.ip_multicast_if);
                        response.payload_len = 4;
                        response.value = 0;
                        return 0;
                    }
                    IP_MULTICAST_TTL => socket.options.ip_multicast_ttl,
                    IP_MULTICAST_LOOP => i32::from(socket.options.ip_multicast_loop),
                    _ => return libc::ENOPROTOOPT,
                };
                return write_i32_opt(response, value);
            }
            linux_abi::IPPROTO_IPV6 if socket.domain == linux_abi::AF_INET6 => {
                let value = match request.arg2 {
                    linux_abi::IPV6_V6ONLY => i32::from(socket.options.ipv6_only),
                    linux_abi::IPV6_TCLASS => socket.options.ipv6_tclass,
                    linux_abi::IPV6_RECVPKTINFO => i32::from(socket.options.ipv6_recvpktinfo),
                    linux_abi::IPV6_MTU_DISCOVER => socket.options.ipv6_mtu_discover,
                    IPV6_MULTICAST_IF => socket.options.ipv6_multicast_if,
                    IPV6_MULTICAST_HOPS => socket.options.ipv6_multicast_hops,
                    IPV6_MULTICAST_LOOP => i32::from(socket.options.ipv6_multicast_loop),
                    _ => return libc::ENOPROTOOPT,
                };
                return write_i32_opt(response, value);
            }
            linux_abi::SOL_TCP => {
                let InetTransport::Tcp(tcp_handle) = socket.transport else {
                    return libc::ENOPROTOOPT;
                };
                let value = match request.arg2 {
                    val if val == libc::TCP_NODELAY as u64 => {
                        let nagle_disabled = state
                            .inet
                            .as_ref()
                            .map(|s| !s.sockets.get::<tcp::Socket>(tcp_handle).nagle_enabled())
                            .unwrap_or(socket.options.nodelay);
                        i32::from(nagle_disabled)
                    }
                    TCP_CORK => i32::from(socket.options.tcp_cork),
                    val if val == linux_abi::TCP_KEEPIDLE => socket.options.tcp_keepidle,
                    val if val == linux_abi::TCP_KEEPINTVL => socket.options.tcp_keepintvl,
                    val if val == linux_abi::TCP_KEEPCNT => socket.options.tcp_keepcnt,
                    TCP_DEFER_ACCEPT => socket.options.tcp_defer_accept,
                    TCP_INFO => {
                        return write_tcp_info_opt(state.inet.as_ref(), socket, tcp_handle, response);
                    }
                    TCP_QUICKACK => i32::from(socket.options.tcp_quickack),
                    val if val == linux_abi::TCP_USER_TIMEOUT => socket.options.tcp_user_timeout as i32,
                    _ => return libc::ENOPROTOOPT,
                };
                return write_i32_opt(response, value);
            }
            _ => return libc::ENOPROTOOPT,
        }
    }
    let Some(socket) = state.netlink_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    if request.arg1 != linux_abi::SOL_SOCKET {
        return libc::ENOPROTOOPT;
    }
    let value = match request.arg2 {
        linux_abi::SO_ERROR => 0_i32,
        linux_abi::SO_TYPE => socket.state.sock_type() as i32,
        linux_abi::SO_DOMAIN => libc::AF_NETLINK,
        linux_abi::SO_PROTOCOL => socket.state.protocol() as i32,
        linux_abi::SO_ACCEPTCONN => 0,
        linux_abi::SO_REUSEADDR => socket.options.reuse_addr as i32,
        linux_abi::SO_REUSEPORT => socket.options.reuse_port as i32,
        linux_abi::SO_KEEPALIVE => socket.options.keepalive as i32,
        linux_abi::SO_BROADCAST => socket.options.broadcast as i32,
        SO_OOBINLINE => i32::from(socket.options.oobinline),
        SO_PRIORITY => socket.options.priority,
        SO_TIMESTAMP => i32::from(socket.options.timestamp),
        SO_TIMESTAMPNS => i32::from(socket.options.timestampns),
        linux_abi::SO_LINGER => {
            response.payload[0..4]
                .copy_from_slice(&i32::from(socket.options.linger.0).to_ne_bytes());
            response.payload[4..8].copy_from_slice(&socket.options.linger.1.to_ne_bytes());
            response.payload_len = 8;
            response.value = 0;
            return 0;
        }
        linux_abi::SO_SNDBUF => socket.options.send_buffer,
        linux_abi::SO_RCVBUF => socket.options.recv_buffer,
        linux_abi::SO_PASSCRED => socket.options.passcred as i32,
        // The only netlink peer is the kernel, which has no credentials to report.
        linux_abi::SO_PEERCRED => return libc::ENOTCONN,
        SO_RCVTIMEO => return write_timeval_opt(response, socket.options.recv_timeout),
        linux_abi::SO_SNDTIMEO => return write_timeval_opt(response, socket.options.snd_timeout),
        _ => return libc::ENOPROTOOPT,
    };
    write_i32_opt(response, value)
}

pub(super) fn take_inet_socket_error(state: &mut NetState, token: u64) -> i32 {
    let socket = &state.inet_sockets[&token];
    if socket.transport.is_datagram() {
        inet_datagram::take_socket_error(state, token)
    } else if socket.connect_deadline.is_some() {
        // A pending active open takes precedence over established resets.
        match inet_connect_status(state, token) {
            libc::EINPROGRESS => 0,
            errno => errno,
        }
    } else {
        inet_tcp::take_tcp_socket_error(state, token)
    }
}

fn parse_timeval(request: &NetdIpcRequest) -> Result<(i64, i64), i32> {
    if (request.payload_len as usize) < TIMEVAL_SIZE {
        return Err(libc::EINVAL);
    }
    let seconds = i64::from_ne_bytes(request.payload[0..8].try_into().unwrap_or_default());
    let micros = i64::from_ne_bytes(request.payload[8..16].try_into().unwrap_or_default());
    if !(0..1_000_000).contains(&micros) {
        return Err(libc::EDOM);
    }
    Ok(if seconds < 0 { (0, 0) } else { (seconds, micros) })
}

pub(super) fn socket_io_timeout(token: u64, op: u16) -> Option<Duration> {
    let loc = global_cluster().locate_socket(token)?;
    let state = global_cluster().lock_shard_quiet(loc.shard_id());
    let options = state
        .inet_sockets
        .get(&token)
        .map(|s| s.options)
        .or_else(|| state.netlink_sockets.get(&token).map(|s| s.options))?;
    let (secs, micros) = match op {
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => options.recv_timeout,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => options.snd_timeout,
        _ => return None,
    };
    if secs <= 0 && micros <= 0 {
        return None;
    }
    Some(
        Duration::from_secs(secs.max(0) as u64)
            + Duration::from_micros(micros.max(0) as u64),
    )
}

fn setsockopt_affects_port_registry(level: u64, optname: u64) -> bool {
    (level == linux_abi::SOL_SOCKET && matches!(optname, linux_abi::SO_REUSEADDR | linux_abi::SO_REUSEPORT))
        || (level == linux_abi::IPPROTO_IPV6 && optname == linux_abi::IPV6_V6ONLY)
}

pub(super) fn handle_setsockopt(request: &NetdIpcRequest) -> i32 {
    handle_setsockopt_in(global_cluster(), request)
}

pub(super) fn handle_setsockopt_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    if request.arg1 == netlink::SOL_NETLINK {
        return netlink::handle_setsockopt(request);
    }
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();
    if setsockopt_affects_port_registry(request.arg1, request.arg2) {
        return cluster.ports.with_lock(|ports| {
            let mut state = cluster.lock_shard(shard_id);
            let rc = handle_setsockopt_in_state(&mut state, request);
            if rc == 0 {
                if let Some(socket) = state.inet_sockets.get(&request.socket_token) {
                    if socket.port_registered {
                        ports.update_options(
                            request.socket_token,
                            socket.options.reuse_addr,
                            socket.options.reuse_port,
                            socket.options.ipv6_only,
                        );
                    }
                }
            }
            rc
        });
    }
    if request.arg1 == linux_abi::SOL_SOCKET
        && matches!(request.arg2, linux_abi::SO_SNDBUF | linux_abi::SO_RCVBUF)
    {
        return handle_buf_setsockopt_in(cluster, shard_id, request);
    }
    let mut state = cluster.lock_shard(shard_id);
    handle_setsockopt_in_state(&mut state, request)
}

enum SetOptionOutcome {
    Done(i32),
    NeedTcpSocket { rx: usize, tx: usize },
}

/// Allocates and drops 1.5 MiB replacement TCP buffers outside the shard lock,
/// re-checking socket state and live options on each attempt.
fn handle_buf_setsockopt_in(
    cluster: &ShardCluster,
    shard_id: usize,
    request: &NetdIpcRequest,
) -> i32 {
    // timing(backoff): cap out-of-lock buffer resize retries before falling back inline to bound contention.
    const MAX_RETRIES: usize = 4;
    let mut prepared_tcp: Option<tcp::Socket<'static>> = None;
    let mut replaced_tcp: Option<tcp::Socket<'static>> = None;
    let mut retries = 0usize;
    let status = loop {
        let outcome = {
            let mut state = cluster.lock_shard(shard_id);
            let outcome = set_option_inner(
                &mut state,
                request,
                &mut prepared_tcp,
                &mut replaced_tcp,
                retries >= MAX_RETRIES,
            );
            if let SetOptionOutcome::Done(status) = outcome {
                finish_setsockopt_in_state(&mut state, request, status);
            }
            outcome
        };
        drop(replaced_tcp.take());
        match outcome {
            SetOptionOutcome::Done(status) => break status,
            SetOptionOutcome::NeedTcpSocket { rx, tx } => {
                if let Some(unused) = prepared_tcp.take() {
                    inet_stack::tcp_stock::put_closed(unused);
                }
                prepared_tcp = Some(inet_tcp::fresh_tcp_socket_sizes(rx, tx));
                retries += 1;
            }
        }
    };
    if let Some(unused) = prepared_tcp {
        inet_stack::tcp_stock::put_closed(unused);
    }
    status
}

pub(super) fn handle_setsockopt_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    let status = set_option(state, request);
    finish_setsockopt_in_state(state, request, status);
    status
}

fn finish_setsockopt_in_state(state: &mut NetState, request: &NetdIpcRequest, status: i32) {
    if status == 0 {
        if let Some(stack) = state.inet.as_mut() {
            if let Some(listener) = stack.listeners.get_mut(&request.socket_token) {
                // The public primary can be an older pending open. Update
                // every armed slot as well as the future refill template.
                listener.options = state.inet_sockets[&request.socket_token].options;
                for &handle in &listener.handles {
                    let sock = stack.sockets.get_mut::<tcp::Socket>(handle);
                    if sock.state() == tcp::State::Listen {
                        inet_tcp::configure_accepted_or_listening_tcp(sock, listener.options);
                    }
                }
            }
        }
    }
}

fn set_option(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    let mut prepared_tcp = None;
    let mut replaced_tcp = None;
    match set_option_inner(state, request, &mut prepared_tcp, &mut replaced_tcp, true) {
        SetOptionOutcome::Done(status) => status,
        SetOptionOutcome::NeedTcpSocket { .. } => unreachable!("allow_alloc is true"),
    }
}

fn set_option_inner(
    state: &mut NetState,
    request: &NetdIpcRequest,
    prepared_tcp: &mut Option<tcp::Socket<'static>>,
    replaced_tcp: &mut Option<tcp::Socket<'static>>,
    allow_alloc: bool,
) -> SetOptionOutcome {
    if (request.arg1 == libc::SOL_IP as u64 && request.arg2 == libc::IP_RECVERR as u64)
        || (request.arg1 == linux_abi::IPPROTO_IPV6 && request.arg2 == linux_abi::IPV6_RECVERR)
    {
        return SetOptionOutcome::Done(inet_datagram::set_ip_option_in_state(state, request));
    }
    if request.arg1 == linux_abi::SOL_SOCKET
        && matches!(request.arg2, SO_RCVTIMEO | linux_abi::SO_SNDTIMEO)
    {
        let tv = match parse_timeval(request) {
            Ok(tv) => tv,
            Err(errno) => return SetOptionOutcome::Done(errno),
        };
        if state.inet_sockets.contains_key(&request.socket_token) {
            if tv != (0, 0) && state.stream_tx.contains(request.socket_token) {
                let transport = state.inet_sockets[&request.socket_token].transport;
                let res = match (transport, state.inet.as_mut()) {
                    (InetTransport::Tcp(handle), Some(stack)) => {
                        let tcp_sock = stack.sockets.get_mut::<tcp::Socket>(handle);
                        state.stream_tx.retire_and_drain(request.socket_token, tcp_sock)
                    }
                    _ => state.stream_tx.retire(request.socket_token),
                };
                if let Err(errno) = res {
                    return SetOptionOutcome::Done(errno);
                }
            }
            let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) else {
                return SetOptionOutcome::Done(libc::EBADF);
            };
            if request.arg2 == SO_RCVTIMEO {
                socket.options.recv_timeout = tv;
            } else {
                socket.options.snd_timeout = tv;
            }
            if matches!(socket.transport, InetTransport::Udp(_)) {
                inet_datagram::sync_udp_ring_route(state, request.socket_token);
            }
            return SetOptionOutcome::Done(0);
        }
        let Some(socket) = state.netlink_sockets.get_mut(&request.socket_token) else {
            return SetOptionOutcome::Done(libc::EBADF);
        };
        if request.arg2 == SO_RCVTIMEO {
            socket.options.recv_timeout = tv;
        } else {
            socket.options.snd_timeout = tv;
        }
        return SetOptionOutcome::Done(0);
    }
    if request.arg1 == linux_abi::SOL_SOCKET && request.arg2 == linux_abi::SO_LINGER {
        if (request.payload_len as usize) < 8 {
            return SetOptionOutcome::Done(libc::EINVAL);
        }
        let onoff = i32::from_ne_bytes(request.payload[0..4].try_into().unwrap_or_default()) != 0;
        let linger = i32::from_ne_bytes(request.payload[4..8].try_into().unwrap_or_default());
        if let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) {
            socket.options.linger = (onoff, linger);
            return SetOptionOutcome::Done(0);
        }
        let Some(socket) = state.netlink_sockets.get_mut(&request.socket_token) else {
            return SetOptionOutcome::Done(libc::EBADF);
        };
        socket.options.linger = (onoff, linger);
        return SetOptionOutcome::Done(0);
    }
    if request.arg1 == linux_abi::SOL_IP as u64
        && matches!(
            request.arg2,
            IP_MULTICAST_IF
                | IP_MULTICAST_TTL
                | IP_MULTICAST_LOOP
                | IP_ADD_MEMBERSHIP
                | IP_DROP_MEMBERSHIP
        )
    {
        return SetOptionOutcome::Done(set_ipv4_multicast_option(state, request));
    }
    if request.arg1 == linux_abi::IPPROTO_IPV6
        && matches!(request.arg2, IPV6_JOIN_GROUP | IPV6_LEAVE_GROUP)
    {
        return SetOptionOutcome::Done(set_ipv6_multicast_membership(state, request));
    }
    if request.arg1 == linux_abi::SOL_SOCKET
        && matches!(request.arg2, SO_ATTACH_FILTER | SO_DETACH_FILTER)
        && state.netlink_sockets.contains_key(&request.socket_token)
    {
        return SetOptionOutcome::Done(netlink::handle_socket_filter(state, request));
    }
    let Some(value) = request_i32_payload(request) else {
        return SetOptionOutcome::Done(libc::EINVAL);
    };
    if state.inet_sockets.contains_key(&request.socket_token) {
        match request.arg1 {
            linux_abi::SOL_SOCKET => {
                let is_buf_opt = matches!(request.arg2, linux_abi::SO_SNDBUF | linux_abi::SO_RCVBUF);
                if is_buf_opt {
                    let clamped = value.clamp(4096, MAX_INET_TCP_BUFFER_CAPACITY as i32);
                    let (transport, next_rx, next_tx) = {
                        let Some(socket) = state.inet_sockets.get(&request.socket_token) else {
                            return SetOptionOutcome::Done(libc::EBADF);
                        };
                        let rx = if request.arg2 == linux_abi::SO_RCVBUF {
                            clamped as usize
                        } else {
                            socket.options.recv_buffer as usize
                        };
                        let tx = if request.arg2 == linux_abi::SO_SNDBUF {
                            clamped as usize
                        } else {
                            socket.options.send_buffer as usize
                        };
                        (socket.transport, rx, tx)
                    };
                    let needs_tcp_swap = if let InetTransport::Tcp(handle) = transport {
                        state.inet.as_ref().is_some_and(|stack| {
                            let tcp_sock = stack.sockets.get::<tcp::Socket>(handle);
                            tcp_sock.state() == tcp::State::Closed && tcp_sock.send_capacity() != 0
                        })
                    } else {
                        false
                    };
                    if needs_tcp_swap
                        && !allow_alloc
                        && !prepared_tcp.as_ref().is_some_and(|s| {
                            s.recv_capacity() == next_rx && s.send_capacity() == next_tx
                        })
                    {
                        return SetOptionOutcome::NeedTcpSocket {
                            rx: next_rx,
                            tx: next_tx,
                        };
                    }
                }
                let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) else {
                    return SetOptionOutcome::Done(libc::EBADF);
                };
                match request.arg2 {
                    linux_abi::SO_KEEPALIVE => {
                        socket.options.keepalive = value != 0;
                        let keepidle = socket.options.tcp_keepidle.max(1) as u64;
                        let transport = socket.transport;
                        if let InetTransport::Tcp(handle) = transport {
                            let Some(stack) = state.inet.as_mut() else {
                                return SetOptionOutcome::Done(libc::ENODEV);
                            };
                            stack
                                .sockets
                                .get_mut::<tcp::Socket>(handle)
                                .set_keep_alive(
                                    (value != 0).then_some(smoltcp::time::Duration::from_secs(keepidle)),
                                );
                        }
                    }
                    linux_abi::SO_REUSEADDR => socket.options.reuse_addr = value != 0,
                    linux_abi::SO_REUSEPORT => socket.options.reuse_port = value != 0,
                    linux_abi::SO_BROADCAST => socket.options.broadcast = value != 0,
                    SO_OOBINLINE => socket.options.oobinline = value != 0,
                    SO_PRIORITY => socket.options.priority = value,
                    SO_TIMESTAMP => socket.options.timestamp = value != 0,
                    SO_TIMESTAMPNS => socket.options.timestampns = value != 0,
                    linux_abi::SO_SNDBUF | linux_abi::SO_RCVBUF => {
                        let clamped = value.clamp(4096, MAX_INET_TCP_BUFFER_CAPACITY as i32);
                        if request.arg2 == linux_abi::SO_SNDBUF {
                            socket.options.send_buffer = clamped;
                        } else {
                            socket.options.recv_buffer = clamped;
                            if matches!(socket.transport, InetTransport::Udp(_)) {
                                socket.options.udp_recv_buffer_set = true;
                            }
                        }
                        let transport = socket.transport;
                        let new_rx = socket.options.recv_buffer as usize;
                        let new_tx = socket.options.send_buffer as usize;
                        let options = socket.options;
                        if let InetTransport::Tcp(handle) = transport {
                            if let Some(stack) = state.inet.as_mut() {
                                let tcp_sock = stack.sockets.get_mut::<tcp::Socket>(handle);
                                if tcp_sock.state() == tcp::State::Closed && tcp_sock.send_capacity() != 0 {
                                    let fresh = match prepared_tcp.take() {
                                        Some(s)
                                            if s.recv_capacity() == new_rx
                                                && s.send_capacity() == new_tx =>
                                        {
                                            s
                                        }
                                        other => {
                                            *prepared_tcp = other;
                                            inet_tcp::fresh_tcp_socket_sizes(new_rx, new_tx)
                                        }
                                    };
                                    let old = core::mem::replace(tcp_sock, fresh);
                                    *replaced_tcp = Some(old);
                                    // The replacement socket starts from smoltcp
                                    // defaults: restore NODELAY/KEEPALIVE/TTL.
                                    inet_tcp::configure_accepted_or_listening_tcp(
                                        tcp_sock, options,
                                    );
                                }
                            }
                        }
                        if let InetTransport::Udp(handle) = transport {
                            if request.arg2 == linux_abi::SO_RCVBUF {
                                if let Some(stack) = state.inet.as_mut() {
                                    if stack.sockets.get::<udp::Socket>(handle).packet_send_capacity() != 0 {
                                        inet_datagram::resize_udp_receive_buffer(stack, handle, new_rx);
                                    }
                                }
                            }
                        }
                    }
                    _ => return SetOptionOutcome::Done(libc::ENOPROTOOPT),
                }
                if request.arg2 == linux_abi::SO_RCVBUF {
                    // This is the authoritative value chosen (including clamps)
                    // by the owner above, not the requested or allocated size.
                    socket_options_arena::publish(request.socket_token, Some(socket.options.recv_buffer));
                }
                return SetOptionOutcome::Done(0);
            }
            val if val == linux_abi::SOL_IP as u64 => {
                let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) else {
                    return SetOptionOutcome::Done(libc::EBADF);
                };
                match request.arg2 {
                    linux_abi::IP_TOS => socket.options.ip_tos = (value & 0xff) as u8,
                    linux_abi::IP_TTL => {
                        let ttl = if value == -1 {
                            64
                        } else if (1..=255).contains(&value) {
                            value
                        } else {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        };
                        socket.options.ip_ttl = ttl;
                        if let InetTransport::Tcp(handle) = socket.transport {
                            if let Some(stack) = state.inet.as_mut() {
                                stack
                                    .sockets
                                    .get_mut::<tcp::Socket>(handle)
                                    .set_hop_limit(Some(ttl as u8));
                            }
                        }
                    }
                    linux_abi::IP_PKTINFO => socket.options.ip_pktinfo = value != 0,
                    linux_abi::IP_RECVTOS => socket.options.ip_recvtos = value != 0,
                    linux_abi::IP_MTU_DISCOVER => {
                        if !(IP_PMTUDISC_DONT..=IP_PMTUDISC_OMIT).contains(&value) {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.ip_mtu_discover = value;
                    }
                    _ => return SetOptionOutcome::Done(libc::ENOPROTOOPT),
                }
                return SetOptionOutcome::Done(0);
            }
            linux_abi::IPPROTO_IPV6 => {
                let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) else {
                    return SetOptionOutcome::Done(libc::EBADF);
                };
                if socket.domain != linux_abi::AF_INET6 {
                    return SetOptionOutcome::Done(libc::ENOPROTOOPT);
                }
                match request.arg2 {
                    linux_abi::IPV6_V6ONLY => {
                        if socket.local.is_some() {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.ipv6_only = value != 0;
                    }
                    linux_abi::IPV6_TCLASS => {
                        if value == -1 {
                            socket.options.ipv6_tclass = 0;
                        } else if (0..=255).contains(&value) {
                            socket.options.ipv6_tclass = value;
                        } else {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                    }
                    linux_abi::IPV6_RECVPKTINFO => socket.options.ipv6_recvpktinfo = value != 0,
                    linux_abi::IPV6_MTU_DISCOVER => {
                        if !(IP_PMTUDISC_DONT..=IP_PMTUDISC_OMIT).contains(&value) {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.ipv6_mtu_discover = value;
                    }
                    IPV6_MULTICAST_IF => {
                        if value < 0 {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.ipv6_multicast_if = value;
                    }
                    IPV6_MULTICAST_HOPS => {
                        if value == -1 {
                            socket.options.ipv6_multicast_hops = 1;
                        } else if (0..=255).contains(&value) {
                            socket.options.ipv6_multicast_hops = value;
                        } else {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                    }
                    IPV6_MULTICAST_LOOP => socket.options.ipv6_multicast_loop = value != 0,
                    _ => return SetOptionOutcome::Done(libc::ENOPROTOOPT),
                }
                return SetOptionOutcome::Done(0);
            }
            linux_abi::SOL_TCP => {
                let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) else {
                    return SetOptionOutcome::Done(libc::EBADF);
                };
                let InetTransport::Tcp(tcp_handle) = socket.transport else {
                    return SetOptionOutcome::Done(libc::ENOPROTOOPT);
                };
                match request.arg2 {
                    val if val == libc::TCP_NODELAY as u64 => {
                        socket.options.nodelay = value != 0;
                        let Some(stack) = state.inet.as_mut() else {
                            return SetOptionOutcome::Done(libc::ENODEV);
                        };
                        stack
                            .sockets
                            .get_mut::<tcp::Socket>(tcp_handle)
                            .set_nagle_enabled(value == 0);
                    }
                    TCP_CORK => socket.options.tcp_cork = value != 0,
                    val if val == linux_abi::TCP_KEEPIDLE => {
                        if !(1..=32767).contains(&value) {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.tcp_keepidle = value;
                        if socket.options.keepalive {
                            if let Some(stack) = state.inet.as_mut() {
                                stack
                                    .sockets
                                    .get_mut::<tcp::Socket>(tcp_handle)
                                    .set_keep_alive(Some(smoltcp::time::Duration::from_secs(
                                        value as u64,
                                    )));
                            }
                        }
                    }
                    val if val == linux_abi::TCP_KEEPINTVL => {
                        if !(1..=32767).contains(&value) {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.tcp_keepintvl = value;
                    }
                    val if val == linux_abi::TCP_KEEPCNT => {
                        if !(1..=127).contains(&value) {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.tcp_keepcnt = value;
                    }
                    TCP_DEFER_ACCEPT => socket.options.tcp_defer_accept = value.max(0),
                    TCP_QUICKACK => socket.options.tcp_quickack = value != 0,
                    val if val == linux_abi::TCP_USER_TIMEOUT => {
                        if value < 0 {
                            return SetOptionOutcome::Done(libc::EINVAL);
                        }
                        socket.options.tcp_user_timeout = value as u32;
                    }
                    _ => return SetOptionOutcome::Done(libc::ENOPROTOOPT),
                }
                return SetOptionOutcome::Done(0);
            }
            _ => return SetOptionOutcome::Done(libc::ENOPROTOOPT),
        }
    }
    let Some(socket) = state.netlink_sockets.get_mut(&request.socket_token) else {
        return SetOptionOutcome::Done(libc::EBADF);
    };
    if request.arg1 != linux_abi::SOL_SOCKET {
        return SetOptionOutcome::Done(libc::ENOPROTOOPT);
    }
    match request.arg2 {
        linux_abi::SO_REUSEADDR => socket.options.reuse_addr = value != 0,
        linux_abi::SO_REUSEPORT => socket.options.reuse_port = value != 0,
        linux_abi::SO_KEEPALIVE => socket.options.keepalive = value != 0,
        linux_abi::SO_BROADCAST => socket.options.broadcast = value != 0,
        SO_OOBINLINE => socket.options.oobinline = value != 0,
        SO_PRIORITY => socket.options.priority = value,
        SO_TIMESTAMP => socket.options.timestamp = value != 0,
        SO_TIMESTAMPNS => socket.options.timestampns = value != 0,
        linux_abi::SO_PASSCRED => socket.options.passcred = value != 0,
        linux_abi::SO_SNDBUF => socket.options.send_buffer = clamp_socket_buffer(value),
        linux_abi::SO_RCVBUF => socket.options.recv_buffer = clamp_socket_buffer(value),
        SO_SNDBUFFORCE => {
            if request.euid != 0 {
                return SetOptionOutcome::Done(libc::EPERM);
            }
            socket.options.send_buffer = clamp_socket_buffer(value);
        }
        SO_RCVBUFFORCE => {
            if request.euid != 0 {
                return SetOptionOutcome::Done(libc::EPERM);
            }
            socket.options.recv_buffer = clamp_socket_buffer(value);
        }
        _ => return SetOptionOutcome::Done(libc::ENOPROTOOPT),
    }
    SetOptionOutcome::Done(0)
}

const SO_OOBINLINE: u64 = 10;
pub(super) const SO_ATTACH_FILTER: u64 = 26;
pub(super) const SO_DETACH_FILTER: u64 = 27;
const SO_PRIORITY: u64 = 12;
const SO_RCVTIMEO: u64 = 20;
const SO_TIMESTAMP: u64 = 29;
const SO_SNDBUFFORCE: u64 = 32;
const SO_RCVBUFFORCE: u64 = 33;
const SO_TIMESTAMPNS: u64 = 35;
const TIMEVAL_SIZE: usize = 16;

const IP_MULTICAST_IF: u64 = 32;
pub(super) const IP_PMTUDISC_DONT: i32 = 0;
pub(super) const IP_PMTUDISC_WANT: i32 = 1;
pub(super) const IP_PMTUDISC_DO: i32 = 2;
pub(super) const IP_PMTUDISC_OMIT: i32 = 5;
const IP_MULTICAST_TTL: u64 = 33;
const IP_MULTICAST_LOOP: u64 = 34;
const IP_ADD_MEMBERSHIP: u64 = 35;
const IP_DROP_MEMBERSHIP: u64 = 36;

const IPV6_MULTICAST_IF: u64 = 17;
const IPV6_MULTICAST_HOPS: u64 = 18;
const IPV6_MULTICAST_LOOP: u64 = 19;
const IPV6_JOIN_GROUP: u64 = 20;
const IPV6_LEAVE_GROUP: u64 = 21;

const TCP_CORK: u64 = 3;
const TCP_DEFER_ACCEPT: u64 = 9;
const TCP_INFO: u64 = 11;
const TCP_QUICKACK: u64 = 12;

const TCP_INFO_LEN: usize = 104;

fn set_ipv4_multicast_option(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    let Some(socket) = state.inet_sockets.get_mut(&request.socket_token) else {
        return if state.netlink_sockets.contains_key(&request.socket_token) {
            libc::ENOPROTOOPT
        } else {
            libc::EBADF
        };
    };
    let len = request.payload_len as usize;
    match request.arg2 {
        IP_MULTICAST_IF => {
            // Linux accepts struct ip_mreqn (12), struct ip_mreq (8), or struct in_addr (4).
            let addr: [u8; 4] = if len >= 8 {
                request.payload[4..8].try_into().unwrap_or_default()
            } else if len >= 4 {
                request.payload[0..4].try_into().unwrap_or_default()
            } else {
                return libc::EINVAL;
            };
            socket.options.ip_multicast_if = addr;
            0
        }
        IP_MULTICAST_TTL => {
            let value = if len >= 4 {
                i32::from_ne_bytes(request.payload[0..4].try_into().unwrap_or_default())
            } else if len == 1 {
                i32::from(request.payload[0])
            } else {
                return libc::EINVAL;
            };
            let ttl = if value == -1 {
                1
            } else if (0..=255).contains(&value) {
                value
            } else {
                return libc::EINVAL;
            };
            socket.options.ip_multicast_ttl = ttl;
            0
        }
        IP_MULTICAST_LOOP => {
            let value = if len >= 4 {
                i32::from_ne_bytes(request.payload[0..4].try_into().unwrap_or_default())
            } else if len == 1 {
                i32::from(request.payload[0])
            } else {
                return libc::EINVAL;
            };
            socket.options.ip_multicast_loop = value != 0;
            0
        }
        IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP => {
            // struct ip_mreq (8 bytes) or struct ip_mreqn (12 bytes).
            if len < 8 {
                return libc::EINVAL;
            }
            if (request.payload[0] & 0xf0) != 0xe0 {
                return libc::EINVAL;
            }
            0
        }
        _ => libc::ENOPROTOOPT,
    }
}

fn set_ipv6_multicast_membership(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    let Some(socket) = state.inet_sockets.get(&request.socket_token) else {
        return if state.netlink_sockets.contains_key(&request.socket_token) {
            libc::ENOPROTOOPT
        } else {
            libc::EBADF
        };
    };
    if socket.domain != linux_abi::AF_INET6 {
        return libc::ENOPROTOOPT;
    }
    // struct ipv6_mreq: 16-byte in6_addr + 4-byte interface index = 20 bytes.
    if (request.payload_len as usize) < 20 {
        return libc::EINVAL;
    }
    // IPv6 multicast addresses are ff00::/8.
    if request.payload[0] != 0xff {
        return libc::EINVAL;
    }
    0
}

fn linux_tcp_state(state: tcp::State) -> u8 {
    match state {
        tcp::State::Established => 1,
        tcp::State::SynSent => 2,
        tcp::State::SynReceived => 3,
        tcp::State::FinWait1 => 4,
        tcp::State::FinWait2 => 5,
        tcp::State::TimeWait => 6,
        tcp::State::Closed => 7,
        tcp::State::CloseWait => 8,
        tcp::State::LastAck => 9,
        tcp::State::Listen => 10,
        tcp::State::Closing => 11,
    }
}

fn write_tcp_info_opt(
    stack: Option<&InetStack>,
    socket: &InetSocket,
    tcp_handle: SocketHandle,
    response: &mut NetdIpcResponse,
) -> i32 {
    let mut info = [0_u8; TCP_INFO_LEN];
    let (tcpi_state, rcv_space) = if socket.listening {
        (10_u8, socket.options.recv_buffer.max(0) as u32)
    } else if let Some(stack) = stack {
        let tcp_sock = stack.sockets.get::<tcp::Socket>(tcp_handle);
        (
            linux_tcp_state(tcp_sock.state()),
            tcp_sock.recv_capacity().min(u32::MAX as usize) as u32,
        )
    } else {
        (7_u8, socket.options.recv_buffer.max(0) as u32)
    };
    let write_u32 = |buf: &mut [u8], offset: usize, value: u32| {
        buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    };
    info[0] = tcpi_state;
    write_u32(&mut info, 8, 200_000); // tcpi_rto (200ms)
    write_u32(&mut info, 12, 40_000); // tcpi_ato (40ms)
    write_u32(&mut info, 16, 1448); // tcpi_snd_mss
    write_u32(&mut info, 20, 1448); // tcpi_rcv_mss
    write_u32(&mut info, 60, 1500); // tcpi_pmtu
    write_u32(&mut info, 64, 65535); // tcpi_rcv_ssthresh
    write_u32(&mut info, 68, 1_000); // tcpi_rtt (1ms)
    write_u32(&mut info, 72, 500); // tcpi_rttvar
    write_u32(&mut info, 76, 0x7fff_ffff); // tcpi_snd_ssthresh
    write_u32(&mut info, 80, 10); // tcpi_snd_cwnd
    write_u32(&mut info, 84, 1448); // tcpi_advmss
    write_u32(&mut info, 88, 3); // tcpi_reordering
    write_u32(&mut info, 96, rcv_space); // tcpi_rcv_space

    response.payload[..TCP_INFO_LEN].copy_from_slice(&info);
    response.payload_len = TCP_INFO_LEN as u32;
    response.value = 0;
    0
}

pub(super) fn handle_ioctl(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_ioctl_in(global_cluster(), request, response)
}

pub(super) fn handle_ioctl_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    if request.arg1 != linux_abi::FIONREAD {
        return libc::ENOTTY;
    }
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();
    let mut state = cluster.lock_shard(shard_id);
    if shard_id != 0 {
        drain_shard_error_inbox(cluster, shard_id, &mut state);
    }
    handle_ioctl_in_state(&mut state, request, response)
}

pub(super) fn handle_ioctl_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    if request.arg1 != linux_abi::FIONREAD {
        return libc::ENOTTY;
    }
    if state.inet_sockets.contains_key(&request.socket_token) {
        let datagram_len = if state.inet_sockets[&request.socket_token].transport.is_datagram() {
            match inet_datagram::stage_one(state, request.socket_token) {
                Ok(len) => len.unwrap_or(0),
                Err(errno) => return errno,
            }
        } else {
            0
        };
        let socket = &state.inet_sockets[&request.socket_token];
        if socket.listening {
            return libc::EINVAL;
        }
        let available = match socket.transport {
            InetTransport::Tcp(h) => state
                .inet
                .as_ref()
                .map(|s| s.sockets.get::<tcp::Socket>(h).recv_queue())
                .unwrap_or(0)
                .saturating_add(state.stream_tx.rx_pending_bytes(request.socket_token)),
            InetTransport::Udp(_) | InetTransport::Icmp(_) => datagram_len,
        };
        return write_i32_opt(response, available.min(i32::MAX as usize) as i32);
    }
    let Some(socket) = state.netlink_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    write_i32_opt(response, socket.state.front_len().min(i32::MAX as usize) as i32)
}

pub(super) fn handle_shutdown(request: &NetdIpcRequest) -> i32 {
    handle_shutdown_in(global_cluster(), request)
}

pub(super) fn handle_shutdown_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let mut state = cluster.lock_shard(loc.shard_id());
    if let Some(inet) = state.inet_sockets.get(&request.socket_token) {
        let InetTransport::Tcp(tcp_handle) = inet.transport else { return libc::EOPNOTSUPP; };
        let how = request.arg1;
        if !matches!(how, linux_abi::SHUT_RD | linux_abi::SHUT_WR | linux_abi::SHUT_RDWR) {
            return libc::EINVAL;
        }
        if let Err(errno) = state.inet_stack() { return errno; }
        let NetState { inet, stream_tx, inet_sockets, .. } = &mut *state;
        // smoltcp has no receive half-close; only the write side (FIN) maps.
        // SHUT_RD alone must not send a FIN.
        if how != linux_abi::SHUT_RD {
            // The FIN leaves on the owner's next turn (state was mutated).
            let Some(stack) = inet.as_mut() else { return libc::ENOBUFS; };
            let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
            let deferred = match stream_tx.shutdown_write(request.socket_token, socket) {
                Ok(deferred) => deferred,
                Err(errno) => return errno,
            };
            if !deferred {
                socket.close();
            }
            inet_sockets.mark_dirty(request.socket_token);
        }
        return 0;
    }
    // Netlink sockets are unconnected datagram sockets with a kernel peer.
    if state.netlink_sockets.contains_key(&request.socket_token) {
        libc::ENOTCONN
    } else {
        libc::EBADF
    }
}

pub(super) fn request_i32_payload(request: &NetdIpcRequest) -> Option<i32> {
    if (request.payload_len as usize) < size_of::<i32>() {
        return None;
    }
    Some(i32::from_ne_bytes(request.payload[..4].try_into().ok()?))
}

pub(super) fn clamp_socket_buffer(value: i32) -> i32 {
    value.clamp(4096, SOCKET_BUFFER_CAPACITY as i32)
}
