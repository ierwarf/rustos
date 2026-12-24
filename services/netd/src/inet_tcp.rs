//! AF_INET TCP connect/send/receive/readiness and request address decoding.

use super::*;

pub(super) fn handle_inet_connect(request: &NetdIpcRequest) -> i32 {
    handle_inet_connect_in(global_cluster(), request)
}

pub(super) fn handle_inet_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();
    let state = cluster.lock_shard(shard_id);
    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    if inet.transport.is_datagram() {
        drop(state);
        return inet_datagram::connect_in_cluster(cluster, request);
    }
    drop(state);
    begin_inet_connect_in(cluster, request)
}

fn concrete_local_addr_for_remote(local_bound: Option<IpEndpoint>, remote: IpAddress) -> IpAddress {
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

pub(super) fn begin_inet_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let connect_timeout = match capped_request_wait(request, INET_CONNECT_TIMEOUT) {
        Ok(timeout) => timeout,
        Err(errno) => return errno,
    };
    // smoltcp's timeout setter uses millisecond granularity.  A sub-millisecond
    // remainder cannot safely be encoded as zero because zero means no timeout
    // in that API, so fail closed instead of widening the caller's deadline.
    let connect_timeout_ms = connect_timeout.as_millis();
    if connect_timeout_ms == 0 {
        return libc::ETIMEDOUT;
    }
    let token = request.socket_token;
    let Some(loc) = cluster.locate_socket(token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();

    let mut migrated: Option<(InetSocket, tcp::Socket<'static>, IpEndpoint, IpEndpoint, usize, FlowKey)> = None;
    let quick_result = cluster.ports.with_lock(|ports| {
        let mut routes = cluster
            .flow_routes
            .read();
        let mut state = cluster.lock_shard(shard_id);
        let Some(inet) = state.inet_sockets.get(&token) else {
            return Some(libc::EBADF);
        };
        if inet.listening {
            return Some(libc::EISCONN);
        }
        let InetTransport::Tcp(tcp_handle) = inet.transport else {
            return Some(libc::EOPNOTSUPP);
        };
        let domain = inet.domain;
        let options = inet.options;
        let local_bound = inet.local;
        let (remote, port) = match sockaddr_inet_from_payload(request, domain, options.ipv6_only) {
            Ok(endpoint) => endpoint,
            Err(errno) => return Some(errno),
        };
        if domain == linux_abi::AF_INET6 && options.ipv6_only && !matches!(remote, IpAddress::Ipv6(_)) {
            return Some(libc::ENETUNREACH);
        }
        if inet.connect_deadline.is_some() {
            return Some(match inet_connect_status(&mut state, token) {
                libc::EINPROGRESS => libc::EALREADY,
                status => status,
            });
        }
        if let Err(errno) = state.inet_stack() {
            return Some(errno);
        }
        if let Some(errno) =
            tcp_connect_state_errno(state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(tcp_handle).state())
        {
            return Some(errno);
        }
        let local_port = match local_bound.filter(|ep| ep.port != 0) {
            Some(ep) => ep.port,
            None => {
                let addr = local_bound.map_or_else(
                    || {
                        if domain == linux_abi::AF_INET6 {
                            IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
                        } else {
                            IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
                        }
                    },
                    |ep| ep.addr,
                );
                let Some(p) = ports.allocate_ephemeral(
                    libc::IPPROTO_TCP,
                    domain,
                    addr,
                    options.ipv6_only,
                    options.reuse_addr,
                    options.reuse_port,
                    token,
                ) else {
                    return Some(libc::EADDRNOTAVAIL);
                };
                ports.register(PortEntry {
                    owner: PortOwnerKey::Socket(token),
                    protocol: libc::IPPROTO_TCP,
                    domain,
                    ipv6_only: options.ipv6_only,
                    reuse_addr: options.reuse_addr,
                    reuse_port: options.reuse_port,
                    listening: false,
                    local: IpEndpoint::new(addr, p),
                });
                if let Some(s) = state.inet_sockets.get_mut(&token) {
                    s.port_registered = true;
                    if s.local.is_none() {
                        s.local = Some(IpEndpoint::new(addr, p));
                    }
                }
                p
            }
        };
        let concrete_local = IpEndpoint::new(concrete_local_addr_for_remote(local_bound, remote), local_port);
        let remote_ep = IpEndpoint::new(remote, port);
        let target_shard = canonical_flow_shard(concrete_local, remote_ep, cluster.shard_count());
        let flow_key = FlowKey {
            proto: 6,
            local: concrete_local,
            remote: Some(remote_ep),
        };
        let _ = &mut routes;
        if target_shard != shard_id && !state.stream_tx.contains(token) {
            let mut removed_socket = state.inet_sockets.remove(&token).unwrap();
            let smoltcp::socket::Socket::Tcp(tcp_sock) = state
                .inet
                .as_mut()
                .unwrap()
                .sockets
                .remove(tcp_handle) else {
                unreachable!("non-tcp handle on tcp socket");
            };
            state.terminations.remove(&tcp_handle);
            // Do not publish removal readiness while migrating across shards.
            readiness_arena::publish(token, 0, None, state.shard_id);
            state.readiness_observations.remove(&token);
            state.readiness_generations.remove(&token);
            removed_socket.flow_keys.push(flow_key);
            migrated = Some((removed_socket, tcp_sock, concrete_local, remote_ep, target_shard, flow_key));
            return None;
        }
        None
    });

    if let Some(errno) = quick_result {
        return errno;
    }

    if let Some((inet_sock, mut tcp_sock, concrete_local, remote_ep, target_shard, flow_key)) = migrated {
        // Materialize outside directory, port, and shard locks.
        materialize_tcp_socket(&mut tcp_sock, inet_sock.options);
        let (status, need_pool) = cluster.directory.with_write(|dir| {
            cluster.flow_routes.insert(flow_key, target_shard);
            dir.set_inet_shard(token, target_shard);
            let mut state = cluster.lock_shard(target_shard);
            let stack = state.inet.as_mut().expect("data stack prepared before migration");
            let new_handle = stack.sockets.add(tcp_sock);
            let mut inet_sock = inet_sock;
            inet_sock.transport = InetTransport::Tcp(new_handle);
            state.inet_sockets.insert(token, inet_sock);
            state.add_local_flow(flow_key);
            let (status, need_pool) = begin_inet_connect_on_bound(
                &mut state,
                token,
                concrete_local.port,
                remote_ep.addr,
                remote_ep.port,
                connect_timeout,
                connect_timeout_ms,
                true,
            );
            if !matches!(status, 0 | libc::EINPROGRESS) {
                state.remove_local_flow(&flow_key);
                if let Some(s) = state.inet_sockets.get_mut(&token) {
                    s.flow_keys.retain(|k| k != &flow_key);
                }
                drop(state);
                cluster.flow_routes.remove(&flow_key);
            }
            (status, need_pool)
        });
        if let Some(pool) = need_pool {
            attach_stream_after_unlock(cluster, target_shard, token, pool, true);
        }
        return status;
    }

    // Same shard (single-shard mode or socket already on target_shard).
    let (remote, port) = {
        let state = cluster.lock_shard_quiet(shard_id);
        let Some(inet) = state.inet_sockets.get(&token) else {
            return libc::EBADF;
        };
        match sockaddr_inet_from_payload(request, inet.domain, inet.options.ipv6_only) {
            Ok(ep) => ep,
            Err(errno) => return errno,
        }
    };
    let (concrete_local_ep, local_port) = {
        let state = cluster.lock_shard_quiet(shard_id);
        let Some(inet) = state.inet_sockets.get(&token) else {
            return libc::EBADF;
        };
        let port = inet.local.map_or(0, |ep| ep.port);
        let concrete_local = IpEndpoint::new(concrete_local_addr_for_remote(inet.local, remote), port);
        (concrete_local, port)
    };
    let mut prepared_socket: Option<tcp::Socket<'static>> = None;
    let attempt = |prepared: &mut Option<tcp::Socket<'static>>,
                   allow_stock_miss: bool|
     -> ConnectAttempt {
        let mut flow_key_added: Option<FlowKey> = None;
        if local_port != 0 && cluster.shard_count() > 1 {
            let fk = FlowKey {
                proto: 6,
                local: concrete_local_ep,
                remote: Some(IpEndpoint::new(remote, port)),
            };
            cluster.flow_routes.insert(fk, shard_id);
            flow_key_added = Some(fk);
        }
        let mut state = cluster.lock_shard(shard_id);
        if let Some(fk) = flow_key_added {
            state.add_local_flow(fk);
            if let Some(s) = state.inet_sockets.get_mut(&token) {
                s.flow_keys.push(fk);
            }
        }
        let outcome = begin_inet_connect_in_state_inner(
            &mut state,
            token,
            remote,
            port,
            connect_timeout,
            connect_timeout_ms,
            prepared,
            allow_stock_miss,
            true,
        );
        if !matches!(outcome, ConnectAttempt::Done(0 | libc::EINPROGRESS, _)) {
            if let Some(fk) = flow_key_added {
                state.remove_local_flow(&fk);
                if let Some(s) = state.inet_sockets.get_mut(&token) {
                    s.flow_keys.retain(|k| k != &fk);
                }
                drop(state);
                cluster.flow_routes.remove(&fk);
            }
        }
        outcome
    };
    let (status, need_pool) = match attempt(&mut prepared_socket, true) {
        ConnectAttempt::Done(status, need_pool) => (status, need_pool),
        ConnectAttempt::NeedSocket(options) => {
            prepared_socket = Some(fresh_tcp_socket(options));
            match attempt(&mut prepared_socket, false) {
                ConnectAttempt::Done(status, need_pool) => (status, need_pool),
                ConnectAttempt::NeedSocket(_) => unreachable!("allow_stock_miss is false"),
            }
        }
    };
    if let Some(socket) = prepared_socket {
        inet_stack::tcp_stock::put_closed(socket);
    }
    if let Some(pool) = need_pool {
        attach_stream_after_unlock(cluster, shard_id, token, pool, true);
    }
    status
}

enum ConnectAttempt {
    Done(i32, Option<std::sync::Arc<stream_tx::SlotPool>>),
    NeedSocket(SocketOptions),
}

fn attach_stream_after_unlock(
    cluster: &ShardCluster,
    shard_id: usize,
    token: u64,
    pool: std::sync::Arc<stream_tx::SlotPool>,
    require_may_send: bool,
) {
    let Some(prepared) = pool.prepare() else {
        return;
    };
    let unused = {
        let mut state = cluster.lock_shard(shard_id);
        let Some(inet) = state.inet_sockets.get(&token) else {
            return;
        };
        let InetTransport::Tcp(tcp_handle) = inet.transport else {
            return;
        };
        let options = inet.options;
        let NetState { inet, stream_tx, terminations, .. } = &mut *state;
        let Some(stack) = inet.as_mut() else {
            return;
        };
        let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
        if require_may_send && !socket.may_send() {
            return;
        }
        let unused = stream_tx.attach_prepared(
            token,
            socket,
            tcp_handle,
            &options,
            terminations,
            prepared,
        );
        if stream_tx::enabled() {
            state.fuse_local_streams();
        }
        unused
    };
    drop(unused);
}

fn begin_inet_connect_on_bound(
    state: &mut NetState,
    token: u64,
    local_port: u16,
    remote: IpAddress,
    port: u16,
    connect_timeout: Duration,
    connect_timeout_ms: u128,
    defer_slot_map: bool,
) -> (i32, Option<std::sync::Arc<stream_tx::SlotPool>>) {
    let Some(inet) = state.inet_sockets.get(&token) else {
        return (libc::EBADF, None);
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else {
        return (libc::EOPNOTSUPP, None);
    };
    let options = inet.options;
    let local_bound = inet.local;
    let local_ep = match local_bound.filter(|ep| !ep.addr.is_unspecified()) {
        Some(ep) => smoltcp::wire::IpListenEndpoint {
            addr: Some(ep.addr),
            port: local_port,
        },
        None => smoltcp::wire::IpListenEndpoint {
            addr: None,
            port: local_port,
        },
    };
    let NetState { inet, terminations, .. } = state;
    let stack = match inet.as_mut() {
        Some(stack) => stack,
        None => return (libc::ENODEV, None),
    };
    {
        let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
        materialize_tcp_socket(socket, options);
        socket.set_nagle_enabled(!options.nodelay);
        if options.keepalive {
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(
                options.tcp_keepidle.max(1) as u64,
            )));
        }
        if let Ok(ttl) = u8::try_from(options.ip_ttl) {
            if ttl > 0 {
                socket.set_hop_limit(Some(ttl));
            }
        }
        socket.set_timeout(Some(smoltcp::time::Duration::from_millis(
            connect_timeout_ms.min(u128::from(u64::MAX)) as u64,
        )));
        if let Err(error) = socket.connect(stack.iface.context(), (remote, port), local_ep) {
            return (tcp_connect_error_errno(error), None);
        }
        forget_tcp_termination_in(terminations, tcp_handle);
    }
    stack.settle_local_in(8, terminations);
    let now = StdInstant::now();
    if let Some(inet) = state.inet_sockets.get_mut(&token) {
        inet.connect_started = Some(now);
        inet.connect_budget = Some(connect_timeout);
        inet.connect_deadline = Some(now + connect_timeout);
    }
    inet_connect_status_inner(state, token, defer_slot_map)
}

pub(super) fn begin_inet_connect_in_state(
    state: &mut NetState,
    token: u64,
    remote: IpAddress,
    port: u16,
    connect_timeout: Duration,
    connect_timeout_ms: u128,
) -> i32 {
    let mut prepared = None;
    match begin_inet_connect_in_state_inner(
        state,
        token,
        remote,
        port,
        connect_timeout,
        connect_timeout_ms,
        &mut prepared,
        false,
        false,
    ) {
        ConnectAttempt::Done(status, _) => status,
        ConnectAttempt::NeedSocket(_) => unreachable!("allow_stock_miss is false"),
    }
}

fn begin_inet_connect_in_state_inner(
    state: &mut NetState,
    token: u64,
    remote: IpAddress,
    port: u16,
    connect_timeout: Duration,
    connect_timeout_ms: u128,
    prepared: &mut Option<tcp::Socket<'static>>,
    allow_stock_miss: bool,
    defer_slot_map: bool,
) -> ConnectAttempt {
    let Some(inet) = state.inet_sockets.get(&token) else {
        return ConnectAttempt::Done(libc::EBADF, None);
    };
    if inet.listening {
        return ConnectAttempt::Done(libc::EISCONN, None);
    }
    let InetTransport::Tcp(tcp_handle) = inet.transport else {
        return ConnectAttempt::Done(libc::EOPNOTSUPP, None);
    };
    let domain = inet.domain;
    let options = inet.options;
    let local_bound = inet.local;
    if domain == linux_abi::AF_INET6 && options.ipv6_only && !matches!(remote, IpAddress::Ipv6(_)) {
        return ConnectAttempt::Done(libc::ENETUNREACH, None);
    }
    if inet.connect_deadline.is_some() {
        let (status, need_pool) = inet_connect_status_inner(state, token, defer_slot_map);
        return ConnectAttempt::Done(
            match status {
                libc::EINPROGRESS => libc::EALREADY,
                status => status,
            },
            need_pool,
        );
    }
    let stack = match state.inet_stack() {
        Ok(stack) => stack,
        Err(errno) => return ConnectAttempt::Done(errno, None),
    };
    {
        let sock = stack.sockets.get::<tcp::Socket>(tcp_handle);
        if let Some(errno) = tcp_connect_state_errno(sock.state()) {
            return ConnectAttempt::Done(errno, None);
        }
        // Check buffer materialization before allocating an ephemeral port so a
        // stock miss drops locks cleanly without advancing port allocation.
        if allow_stock_miss && sock.send_capacity() == 0 {
            let matches_prepared = prepared.as_ref().is_some_and(|s| {
                s.recv_capacity() == options.recv_buffer as usize
                    && s.send_capacity() == options.send_buffer as usize
            });
            if !matches_prepared {
                if let Some(stock_sock) = try_fresh_tcp_socket(options) {
                    *prepared = Some(stock_sock);
                } else {
                    return ConnectAttempt::NeedSocket(options);
                }
            }
        }
    }
    let local_port = match local_bound.filter(|ep| ep.port != 0) {
        Some(ep) => ep.port,
        None => match stack.next_ephemeral_port() {
            Some(p) => p,
            None => return ConnectAttempt::Done(libc::EADDRNOTAVAIL, None),
        },
    };
    let local_ep = match local_bound.filter(|ep| !ep.addr.is_unspecified()) {
        Some(ep) => smoltcp::wire::IpListenEndpoint {
            addr: Some(ep.addr),
            port: local_port,
        },
        None => smoltcp::wire::IpListenEndpoint {
            addr: None,
            port: local_port,
        },
    };
    let NetState { inet, terminations, .. } = state;
    let stack = inet.as_mut().unwrap();
    {
        let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
        if socket.send_capacity() == 0
            && prepared.as_ref().is_some_and(|s| {
                s.recv_capacity() == options.recv_buffer as usize
                    && s.send_capacity() == options.send_buffer as usize
            })
        {
            *socket = prepared.take().unwrap();
        } else {
            materialize_tcp_socket(socket, options);
        }
        socket.set_nagle_enabled(!options.nodelay);
        if options.keepalive {
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(
                options.tcp_keepidle.max(1) as u64,
            )));
        }
        if let Ok(ttl) = u8::try_from(options.ip_ttl) {
            if ttl > 0 {
                socket.set_hop_limit(Some(ttl));
            }
        }
        socket.set_timeout(Some(smoltcp::time::Duration::from_millis(
            connect_timeout_ms.min(u128::from(u64::MAX)) as u64,
        )));
        if let Err(error) = socket.connect(stack.iface.context(), (remote, port), local_ep) {
            return ConnectAttempt::Done(tcp_connect_error_errno(error), None);
        }
        // A fresh active open starts a new connection; a reset recorded for
        // the previous one must not be reported against it.
        forget_tcp_termination_in(terminations, tcp_handle);
    }
    // A connect to this host finishes (accepted or refused) without the ring;
    // an external SYN is flushed here and its reply is the owner's to read.
    stack.settle_local_in(8, terminations);
    let now = StdInstant::now();
    if let Some(inet) = state.inet_sockets.get_mut(&token) {
        inet.connect_started = Some(now);
        inet.connect_budget = Some(connect_timeout);
        inet.connect_deadline = Some(now + connect_timeout);
    }
    notify_inet_worker();
    let (status, need_pool) = inet_connect_status_inner(state, token, defer_slot_map);
    ConnectAttempt::Done(status, need_pool)
}

/// Linux `connect` on a TCP socket that is not `TCP_CLOSE`: a connection still
/// handshaking reports `EALREADY`; an established, closing or listening
/// socket reports `EISCONN` (`__inet_stream_connect` returns it for any
/// non-closed `SS_UNCONNECTED` state, listeners included).
pub(super) fn tcp_connect_state_errno(state: tcp::State) -> Option<i32> {
    match state {
        tcp::State::Closed => None,
        tcp::State::SynSent | tcp::State::SynReceived => Some(libc::EALREADY),
        _ => Some(libc::EISCONN),
    }
}

/// smoltcp rejects an active open only when no source address/route exists
/// for the destination (the endpoint itself was validated by the decoder), or
/// when the socket is open; the latter is screened by
/// `tcp_connect_state_errno` first.
pub(super) fn tcp_connect_error_errno(error: tcp::ConnectError) -> i32 {
    match error {
        tcp::ConnectError::Unaddressable => libc::ENETUNREACH,
        tcp::ConnectError::InvalidState => libc::EISCONN,
    }
}

/// Per-connection record of an abortive close. smoltcp reports an RST (and
/// its own retransmission abort) only as `State::Closed`, which is
/// indistinguishable from an orderly close afterwards, so the transition is
/// recorded while the socket is polled inside each `ShardState`.
#[derive(Clone, Copy)]
pub(super) struct TcpTermination {
    last: tcp::State,
    reset: bool,
}

#[cfg(test)]
fn with_terminations<R>(f: impl FnOnce(&mut HashMap<SocketHandle, TcpTermination>) -> R) -> R {
    thread_local! {
        static TABLE: std::cell::RefCell<HashMap<SocketHandle, TcpTermination>> =
            std::cell::RefCell::new(HashMap::new());
    }
    TABLE.with(|cell| f(&mut cell.borrow_mut()))
}

/// A synchronized connection that lands in `Closed` was aborted (RST or
/// timeout); the graceful paths end in `LastAck`/`TimeWait`/`Closing` first,
/// and `SynSent` failures are classified by `inet_connect_status`.
fn abortive_close(previous: tcp::State, now: tcp::State) -> bool {
    now == tcp::State::Closed
        && matches!(
            previous,
            tcp::State::SynReceived
                | tcp::State::Established
                | tcp::State::FinWait1
                | tcp::State::FinWait2
                | tcp::State::CloseWait
        )
}

fn note_tcp_state(table: &mut HashMap<SocketHandle, TcpTermination>, handle: SocketHandle, now: tcp::State) -> bool {
    let entry = table.entry(handle).or_insert(TcpTermination {
        last: tcp::State::Closed,
        reset: false,
    });
    // A half-open RST returns smoltcp to Listen; an established RST
    // frees a pending slot. Both matter before the next ingress packet.
    let passive_changed = entry.last != now && (now == tcp::State::SynReceived
        || (entry.last == tcp::State::SynReceived && now == tcp::State::Listen)
        || abortive_close(entry.last, now));
    if abortive_close(entry.last, now) {
        entry.reset = true;
    }
    entry.last = now;
    if now == tcp::State::Closed && !entry.reset {
        table.remove(&handle);
    }
    passive_changed
}

/// Record all transitions, including resets. Ordinary data needs no listener scan.
pub(super) fn observe_tcp_states_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    sockets: &SocketSet<'_>,
) -> bool {
    let mut consumed = false;
    for (handle, socket) in sockets.iter() {
        if let smoltcp::socket::Socket::Tcp(tcp) = socket {
            consumed |= note_tcp_state(table, handle, tcp.state());
        }
    }
    consumed
}

#[cfg(test)]
pub(super) fn observe_tcp_states(sockets: &SocketSet<'_>) {
    with_terminations(|table| observe_tcp_states_in(table, sockets));
}

pub(super) fn forget_tcp_termination_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    handle: SocketHandle,
) {
    table.remove(&handle);
}

#[cfg(test)]
pub(super) fn forget_tcp_termination(handle: SocketHandle) {
    with_terminations(|table| forget_tcp_termination_in(table, handle));
}

/// Reports (without consuming) that a reset is pending for this socket.
pub(super) fn tcp_reset_pending_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    socket: &tcp::Socket,
    handle: SocketHandle,
) -> bool {
    note_tcp_state(table, handle, socket.state());
    table.get(&handle).is_some_and(|entry| entry.reset)
}

#[cfg(test)]
pub(super) fn tcp_reset_pending(socket: &tcp::Socket, handle: SocketHandle) -> bool {
    with_terminations(|table| tcp_reset_pending_in(table, socket, handle))
}

/// Consumes the pending reset, like Linux clearing `sk_err` once reported.
pub(super) fn take_tcp_reset_in(
    table: &mut HashMap<SocketHandle, TcpTermination>,
    socket: &tcp::Socket,
    handle: SocketHandle,
) -> bool {
    note_tcp_state(table, handle, socket.state());
    match table.get_mut(&handle) {
        Some(entry) if entry.reset => {
            entry.reset = false;
            table.remove(&handle);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
fn take_tcp_reset(socket: &tcp::Socket, handle: SocketHandle) -> bool {
    with_terminations(|table| take_tcp_reset_in(table, socket, handle))
}

/// `SO_ERROR` for an established-then-reset TCP socket: `ECONNRESET` once.
pub(super) fn take_tcp_socket_error(state: &mut NetState, token: u64) -> i32 {
    let Some(InetTransport::Tcp(handle)) = state.inet_sockets.get(&token).map(|s| s.transport)
    else {
        return 0;
    };
    let NetState { inet, terminations, inet_sockets, .. } = state;
    let Some(stack) = inet.as_mut() else {
        return 0;
    };
    let socket = stack.sockets.get::<tcp::Socket>(handle);
    if take_tcp_reset_in(terminations, socket, handle) {
        inet_sockets.mark_dirty(token);
        libc::ECONNRESET
    } else {
        0
    }
}

/// The 10 s connect budget is smoltcp's socket timeout, which keeps applying to
/// the established connection (abort when the peer stays silent with data
/// queued). Once the handshake completed, raise it to the Linux
/// `tcp_retries2` horizon so a transient stall does not reset the stream.
pub(super) fn settle_established_timeout(socket: &mut tcp::Socket) {
    let established = smoltcp::time::Duration::from_secs(INET_ESTABLISHED_TIMEOUT.as_secs());
    if socket.may_send() && socket.timeout().is_some_and(|t| t < established) {
        socket.set_timeout(Some(established));
    }
}

/// Evaluates an in-flight active open. A terminal outcome disarms the
/// deadline so it is reported exactly once (to `connect` or to `SO_ERROR`).
pub(super) fn inet_connect_status(state: &mut NetState, token: u64) -> i32 {
    inet_connect_status_inner(state, token, false).0
}

fn inet_connect_status_inner(
    state: &mut NetState,
    token: u64,
    defer_slot_map: bool,
) -> (i32, Option<std::sync::Arc<stream_tx::SlotPool>>) {
    const MAX_TIMEOUT_SLACK: Duration = Duration::from_millis(100);
    let Some(inet) = state.inet_sockets.get(&token) else {
        return (libc::EBADF, None);
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else {
        return (libc::EOPNOTSUPP, None);
    };
    let deadline = inet.connect_deadline;
    let started = inet.connect_started;
    let budget = inet.connect_budget;
    let options = inet.options;
    let stack = match state.inet_stack() {
        Ok(stack) => stack,
        Err(errno) => return (errno, None),
    };
    let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
    let status = if socket.may_send() {
        settle_established_timeout(socket);
        0
    } else if !socket.is_open() {
        let now = StdInstant::now();
        let timed_out = match (started, budget, deadline) {
            (Some(start), Some(budget), _) => {
                let slack = (budget / 4).min(MAX_TIMEOUT_SLACK);
                now.saturating_duration_since(start) + slack >= budget
            }
            (_, _, Some(d)) => now + MAX_TIMEOUT_SLACK >= d,
            _ => false,
        };
        if timed_out {
            libc::ETIMEDOUT
        } else {
            libc::ECONNREFUSED
        }
    } else {
        libc::EINPROGRESS
    };
    let mut need_pool = None;
    if status == 0 {
        let NetState { inet, stream_tx, terminations, .. } = state;
        let socket = inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(tcp_handle);
        if defer_slot_map {
            need_pool = stream_tx.try_attach_cached(token, socket, tcp_handle, &options, terminations);
        } else {
            stream_tx.try_attach(token, socket, tcp_handle, &options, terminations);
        }
        if need_pool.is_none() && stream_tx::enabled() {
            state.fuse_local_streams();
        }
    }
    if status != libc::EINPROGRESS {
        if let Some(inet) = state.inet_sockets.get_mut(&token) {
            inet.connect_deadline = None;
            inet.connect_started = None;
            inet.connect_budget = None;
        }
    }
    (status, need_pool)
}

pub(super) fn poll_inet_connect(request: &NetdIpcRequest) -> i32 {
    poll_inet_connect_in(global_cluster(), request)
}

pub(super) fn poll_inet_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    if let Err(errno) = request_deadline_remaining_ns(request) {
        return errno;
    }
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();
    let (status, need_pool) = {
        let mut state = cluster.lock_shard(shard_id);
        if !state.inet_sockets.contains_key(&request.socket_token) {
            return libc::EBADF;
        }
        if let Err(errno) = state.inet_stack() {
            return errno;
        }
        inet_connect_status_inner(&mut state, request.socket_token, true)
    };
    if let Some(pool) = need_pool {
        attach_stream_after_unlock(cluster, shard_id, request.socket_token, pool, true);
    }
    status
}

pub(super) fn handle_inet_send_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    bytes: &[u8],
    response: &mut NetdIpcResponse,
) -> i32 {
    let flags = request_msg_flags(request);
    // MSG_MORE is a coalescing hint; Nagle already coalesces.
    if flags & !((libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE) as u64) != 0 {
        return libc::EOPNOTSUPP;
    }
    if bytes.is_empty() {
        response.value = 0;
        return 0;
    }
    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else { return libc::EOPNOTSUPP; };
    let options = inet.options;
    if let Err(errno) = state.inet_stack() { return errno; }
    let NetState { inet, stream_tx, inet_sockets, terminations, .. } = state;
    let socket = inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(tcp_handle);
    let could_send_before = stream_tx.immediate_tx_allowed(request.socket_token, socket);
    if let Err(errno) = stream_tx.fence(request.socket_token, socket) {
        inet_sockets.mark_dirty(request.socket_token);
        return errno;
    }
    if !could_send_before && stream_tx.immediate_tx_allowed(request.socket_token, socket) {
        inet_sockets.mark_dirty(request.socket_token);
    }
    if socket.can_send() {
        match socket.send_slice(bytes) {
            Ok(sent) => {
                response.value = sent as u64;
                // The segments leave on the stack owner's next turn, which the
                // guard drop owes because this request mutated state.
                stream_tx.after_send(request.socket_token, socket, tcp_handle, &options, sent, terminations);
                if !socket.can_send() || stream_tx.contains(request.socket_token) {
                    inet_sockets.mark_dirty(request.socket_token);
                }
                return 0;
            }
            Err(_) => return libc::EPIPE,
        }
    }
    stream_tx.after_send(request.socket_token, socket, tcp_handle, &options, 0, terminations);
    if stream_tx.contains(request.socket_token) {
        inet_sockets.mark_dirty(request.socket_token);
    }
    if !socket.may_send() {
        // A reset not yet reported surfaces as the socket error first.
        if take_tcp_reset_in(terminations, socket, tcp_handle) {
            inet_sockets.mark_dirty(request.socket_token);
            return libc::ECONNRESET;
        }
        libc::EPIPE
    } else {
        libc::EAGAIN
    }
}

pub(super) fn handle_inet_recv_in_state(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    handle_inet_recv_with_wake(state, request, response).0
}

pub(super) fn handle_inet_recv_with_wake(
    state: &mut NetState,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> (i32, bool) {
    // RECVMSG carries its length in `payload_len` (arg2 holds the msg flags)
    // and expects the reply to start with the recvmsg envelope header.
    let recvmsg = request.op == SYSCALL_OFFLOAD_OP_LINUX_RECVMSG;
    let (requested, data_start) = if recvmsg {
        (request.payload_len as usize, NETD_RECVMSG_PAYLOAD_HEADER_SIZE)
    } else {
        (usize::try_from(request.arg2).unwrap_or(usize::MAX), 0)
    };
    let limit = requested.min(response.payload.len() - data_start);
    if limit == 0 {
        response.value = 0;
        response.payload_len = data_start as u32;
        response.payload[..data_start].fill(0);
        return (0, false);
    }
    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
        return (libc::EBADF, false);
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else { return (libc::EOPNOTSUPP, false); };
    let options = inet.options;
    if let Err(errno) = state.inet_stack() { return (errno, false); }
    let NetState { inet, stream_tx, inet_sockets, terminations, .. } = state;
    let socket = inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(tcp_handle);
    let ring_handoff = request.flags & rustos_user_abi::syscall::NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF != 0;
    if ring_handoff && stream_tx.accepts_rx_handoff(request.socket_token) {
        response.reserved1 |= rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF;
        return (0, false);
    }
    if stream_tx.contains(request.socket_token) {
        // A non-handoff recv (such as MSG_WAITALL or SO_RCVTIMEO) or a reset/
        // retired ring must fence and drain any bytes already in rx_ring in
        // FIFO order before reading smoltcp so ring bytes are never leapfrogged
        // or trapped behind a blocking wait.
        if let Err(errno) = stream_tx.retire_and_drain(request.socket_token, socket) {
            return (errno, false);
        }
        inet_sockets.mark_dirty(request.socket_token);
    }
    let flags = request_msg_flags(request);
    let waitall = flags & libc::MSG_WAITALL as u64 != 0;
    let pending_len = stream_tx.pending_rx_len(request.socket_token);
    if pending_len > 0 || socket.can_recv() {
        if tcp_waitall_must_wait_with_prefix(flags, request.status_flags, socket, pending_len, limit)
        {
            return (libc::EAGAIN, false);
        }
        // MSG_PEEK must leave the bytes queued; consuming them would corrupt
        // the stream for liveness probes such as `recv(fd, &b, 1, MSG_PEEK)`.
        let peek = flags & libc::MSG_PEEK as u64 != 0;
        let before_queue = socket.recv_queue();
        let cap = socket.recv_capacity();
        let before_free = cap.saturating_sub(before_queue);
        let dest = &mut response.payload[data_start..data_start + limit];
        let from_pending = if peek {
            stream_tx.peek_pending_rx(request.socket_token, dest)
        } else {
            stream_tx.take_pending_rx(request.socket_token, dest)
        };
        let (from_socket, socket_err) = if from_pending < limit && socket.can_recv() {
            let tail_dest = &mut dest[from_pending..];
            let outcome = if peek {
                socket.peek_slice(tail_dest)
            } else {
                socket.recv_slice(tail_dest)
            };
            match outcome {
                Ok(n) => (n, None),
                Err(_) => (0, Some(libc::ECONNRESET)),
            }
        } else {
            (0, None)
        };
        if from_pending == 0 {
            if let Some(errno) = socket_err {
                return (errno, false);
            }
        }
        let read = from_pending + from_socket;
        response.value = read as u64;
        response.payload_len = (data_start + read) as u32;
        response.payload[..data_start].fill(0);
        if recvmsg {
            response.payload[0..4].copy_from_slice(&(read as u32).to_ne_bytes());
        }
        let after_queue = socket.recv_queue();
        let after_free = cap.saturating_sub(after_queue);
        // A local drain can change readiness without any packet I/O.
        // Record it before the next ingress can make the socket readable again.
        // Draining opens the receive window; wake the owner only when the
        // freed window could trigger an immediate smoltcp window update.
        let drained = !peek && !socket.can_recv() && stream_tx.pending_rx_len(request.socket_token) == 0;
        let wake = !peek
            && from_socket > 0
            && (before_queue > cap / 3 || after_free >= 2 * before_free.max(1));
        if !peek && !waitall {
            stream_tx.try_attach(request.socket_token, socket, tcp_handle, &options, terminations);
        }
        if drained || from_pending > 0 || stream_tx.contains(request.socket_token) {
            inet_sockets.mark_dirty(request.socket_token);
        }
        return (0, wake);
    }
    if !socket.may_recv() {
        if take_tcp_reset_in(terminations, socket, tcp_handle) {
            inet_sockets.mark_dirty(request.socket_token);
            return (libc::ECONNRESET, false);
        }
        response.value = 0;
        response.payload_len = data_start as u32;
        response.payload[..data_start].fill(0);
        (0, false)
    } else {
        if !waitall {
            stream_tx.try_attach(request.socket_token, socket, tcp_handle, &options, terminations);
        }
        if stream_tx.contains(request.socket_token) {
            inet_sockets.mark_dirty(request.socket_token);
        }
        if ring_handoff && stream_tx.accepts_rx_handoff(request.socket_token) {
            // The IPC caller must join the ring wait, not park a worker on
            // smoltcp after the receive queue has moved to the ring.
            response.reserved1 |= rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF;
            return (0, false);
        }
        (libc::EAGAIN, false)
    }
}

/// Linux `tcp_recvmsg` with `MSG_WAITALL` on a blocking socket does not return
/// until `len` bytes are copied (or EOF, error, shutdown, signal). A short read
/// here would hand a protocol that relies on it a truncated header. The
/// request is retried by the blocking worker until the queue holds the whole
/// request (capped at what the receive buffer can ever hold); a peer FIN
/// (CloseWait and later) releases whatever is queued, like Linux's EOF.
/// `MSG_DONTWAIT` and `O_NONBLOCK` keep the immediate partial-read behaviour.
pub(super) fn tcp_waitall_must_wait(
    msg_flags: u64,
    status_flags: u64,
    socket: &tcp::Socket,
    limit: usize,
) -> bool {
    tcp_waitall_must_wait_with_prefix(msg_flags, status_flags, socket, 0, limit)
}

pub(super) fn tcp_waitall_must_wait_with_prefix(
    msg_flags: u64,
    status_flags: u64,
    socket: &tcp::Socket,
    pending_prefix: usize,
    limit: usize,
) -> bool {
    if msg_flags & libc::MSG_WAITALL as u64 == 0
        || msg_flags & libc::MSG_DONTWAIT as u64 != 0
        || status_flags & linux_abi::O_NONBLOCK != 0
        // `may_recv` stays true while bytes are queued after the FIN, so the
        // end of the stream is read from the connection state instead.
        || tcp_receive_closed(socket)
        || socket.state() == tcp::State::Closed
    {
        return false;
    }
    let total_avail = pending_prefix.saturating_add(socket.recv_queue());
    let total_cap = pending_prefix.saturating_add(socket.recv_capacity());
    total_avail < limit.min(total_cap)
}

/// The peer's FIN has been received: reads return EOF, so the socket is both
/// readable and `POLLRDHUP`.
pub(super) fn tcp_receive_closed(socket: &tcp::Socket) -> bool {
    matches!(
        socket.state(),
        tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait
    )
}

/// Readiness of one AF_INET socket with the stack held stable. Records any
/// affected source for the caller's single readiness-generation settlement;
/// IPC poll replies settle before exposing that generation.
pub(super) fn inet_socket_revents(state: &mut NetState, token: u64, requested: u32) -> Result<u32, i32> {
    let inet = state.inet_sockets.get(&token).ok_or(libc::EBADF)?;
    let transport = inet.transport;
    if transport.is_datagram() {
        return inet_datagram::revents(state, token, requested);
    }
    if inet.listening {
        replenish_tcp_listener_in_state(state, token);
        let stack = state.inet.as_ref().ok_or(libc::ENODEV)?;
        let listener = &stack.listeners[&token];
        let accept_ready = listener.handles.iter().any(|&h| {
            let s = stack.sockets.get::<tcp::Socket>(h);
            matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
        });
        let mut revents = 0_u32;
        if requested & linux_abi::POLLIN as u32 != 0 && accept_ready {
            revents |= linux_abi::POLLIN as u32;
        }
        return Ok(revents);
    }
    let InetTransport::Tcp(tcp_handle) = transport else { unreachable!() };
    state.inet_stack()?;
    let rx_stream_ready =
        requested & linux_abi::POLLIN as u32 != 0 && state.stream_tx.rx_has_data_or_eof(token);
    let attached = state.stream_tx.contains(token);
    let stack = state.inet.as_mut().unwrap();
    let socket = stack.sockets.get::<tcp::Socket>(tcp_handle);
    let writable = requested & linux_abi::POLLOUT as u32 != 0
        && socket.may_send() && state.stream_tx.tx_has_space(token, socket);
    let rx_closed = tcp_receive_closed(socket);
    let mut revents = 0_u32;
    if requested & linux_abi::POLLIN as u32 != 0
        && (socket.can_recv() || rx_closed || rx_stream_ready)
    {
        revents |= linux_abi::POLLIN as u32;
    }
    if writable {
        revents |= linux_abi::POLLOUT as u32;
    }
    if requested & linux_abi::POLLRDHUP as u32 != 0 && rx_closed {
        revents |= linux_abi::POLLRDHUP as u32;
    }
    if tcp_reset_pending_in(&mut state.terminations, socket, tcp_handle) {
        revents |= linux_abi::POLLERR as u32;
    }
    if !socket.is_open() {
        revents |= linux_abi::POLLHUP as u32;
    }
    if attached && (requested & linux_abi::POLLOUT as u32 != 0
        || requested & linux_abi::POLLIN as u32 != 0 && revents & linux_abi::POLLIN as u32 == 0
        // Ring 0 moves a fused stream's bytes and space without netd, and
        // unfused ring cursor progress must also update the readiness observation.
        || state.stream_tx.is_fused(token)
        || state.observed_ring_progress(token) != Some(state.stream_tx.ring_progress(token)))
    {
        // Kernel RX consumption and TX production can remove readiness
        // without a stack mutation. Record that observation before exposing
        // a wait generation so renewed progress advances it. While this
        // lock is held only the kernel can move ring cursors, and it cannot
        // turn either of these false data levels into a true level.
        state.inet_sockets.mark_dirty(token);
    }
    Ok(revents)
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

pub(super) fn bind_tcp_in_cluster(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = loc.shard_id();
    cluster.ports.with_lock(|ports| {
        let mut state = cluster.lock_shard(shard_id);
        let rc = bind_tcp_under_locks(ports, &mut state, request);
        if rc == 0 {
            state.suppress_local_work_wake();
        }
        rc
    })
}

pub(super) fn bind_tcp_under_locks(
    ports: &mut PortRegistryInner,
    state: &mut NetState,
    request: &NetdIpcRequest,
) -> i32 {
    let token = request.socket_token;
    let Some(inet) = state.inet_sockets.get(&token) else {
        return libc::EBADF;
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else {
        return libc::EOPNOTSUPP;
    };
    if inet.local.is_some() || inet.listening {
        return libc::EINVAL;
    }
    let domain = inet.domain;
    let opts = inet.options;
    let mut local = match inet_datagram::decode_inet_endpoint(
        &request.payload[..request.payload_len as usize],
        domain,
        opts.ipv6_only,
    ) {
        Ok(ep) => ep,
        Err(e) => return e,
    };
    if !inet_datagram::local_bind_address_valid(local.addr, domain, opts.ipv6_only) {
        return libc::EADDRNOTAVAIL;
    }
    if local.port != 0 && local.port < 1024 {
        return libc::EACCES;
    }
    let Some(stack) = state.inet.as_ref() else {
        return libc::ENODEV;
    };
    if stack.sockets.get::<tcp::Socket>(tcp_handle).state() != tcp::State::Closed {
        return libc::EINVAL;
    }
    if local.port == 0 {
        let Some(port) = ports.allocate_ephemeral(
            libc::IPPROTO_TCP,
            domain,
            local.addr,
            opts.ipv6_only,
            opts.reuse_addr,
            opts.reuse_port,
            token,
        ) else {
            return libc::EADDRNOTAVAIL;
        };
        local.port = port;
    } else if ports.conflict_for(
        libc::IPPROTO_TCP,
        domain,
        opts.ipv6_only,
        opts.reuse_addr,
        opts.reuse_port,
        local,
        token,
    ) {
        return libc::EADDRINUSE;
    }
    ports.register(PortEntry {
        owner: PortOwnerKey::Socket(token),
        protocol: libc::IPPROTO_TCP,
        domain,
        ipv6_only: opts.ipv6_only,
        reuse_addr: opts.reuse_addr,
        reuse_port: opts.reuse_port,
        listening: false,
        local,
    });
    let sock_mut = state.inet_sockets.get_mut(&token).unwrap();
    sock_mut.local = Some(local);
    sock_mut.port_registered = true;
    // Binding a Closed TCP socket is pure port/metadata registration and
    // creates no packets or timers for the shard worker; callers suppress
    // the local work wake on their `ShardGuard` when this returns 0.
    0
}

pub(super) fn bind_tcp_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
        return libc::EBADF;
    };
    let InetTransport::Tcp(tcp_handle) = inet.transport else {
        return libc::EOPNOTSUPP;
    };
    if inet.local.is_some() || inet.listening {
        return libc::EINVAL;
    }
    let domain = inet.domain;
    let opts = inet.options;
    let mut local = match inet_datagram::decode_inet_endpoint(
        &request.payload[..request.payload_len as usize],
        domain,
        opts.ipv6_only,
    ) {
        Ok(ep) => ep,
        Err(e) => return e,
    };
    if !inet_datagram::local_bind_address_valid(local.addr, domain, opts.ipv6_only) {
        return libc::EADDRNOTAVAIL;
    }
    if local.port != 0 && local.port < 1024 {
        return libc::EACCES;
    }
    let Some(stack) = state.inet.as_ref() else {
        return libc::ENODEV;
    };
    if stack.sockets.get::<tcp::Socket>(tcp_handle).state() != tcp::State::Closed {
        return libc::EINVAL;
    }
    let token = request.socket_token;
    let occupied_by_other = |candidate: u16, state: &NetState| {
        let cand_ep = IpEndpoint::new(local.addr, candidate);
        state.inet_sockets.iter().any(|(other, s)| {
            *other != token
                && matches!(s.transport, InetTransport::Tcp(_))
                && s.local.is_some_and(|ep| {
                    inet_datagram::inet_bind_endpoints_conflict(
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
        let mut next = stack.next_port;
        let mut used = [0_u64; 256];
        for (other, s) in state.inet_sockets.iter() {
            if *other != token && matches!(s.transport, InetTransport::Tcp(_)) {
                if let Some(ep) = s.local {
                    if let Some(offset) = ep.port.checked_sub(49152) {
                        used[(offset >> 6) as usize] |= 1_u64 << (offset & 63);
                    }
                }
            }
        }
        let Some(port) = select_ephemeral_port(&mut next, |port| {
            let offset = port - 49152;
            (used[(offset >> 6) as usize] & (1_u64 << (offset & 63))) != 0
                && occupied_by_other(port, state)
        }) else {
            return libc::EADDRNOTAVAIL;
        };
        state.inet.as_mut().unwrap().next_port = next;
        local.port = port;
    } else if occupied_by_other(local.port, state) {
        return libc::EADDRINUSE;
    }
    state.inet_sockets.get_mut(&token).unwrap().local = Some(local);
    0
}

/// The closed pre-activation handle owns no network buffers. Do not replace
/// a real connection, a restored socket, or a listener slot during reuse.
fn materialize_tcp_socket(socket: &mut tcp::Socket<'static>, options: SocketOptions) {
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

impl TcpListenerState {
    fn new(backlog: usize, primary: SocketHandle, local: IpEndpoint, options: SocketOptions) -> Self {
        let mut handles = VecDeque::with_capacity(backlog);
        handles.push_back(primary);
        Self {
            backlog, handles, options,
            endpoint: smoltcp::wire::IpListenEndpoint {
                addr: (!local.addr.is_unspecified()).then_some(local.addr),
                port: local.port,
            },
            needs_arm: false,
        }
    }

    /// Classifies existing listener handles and enforces the backlog cap on
    /// any currently passive `Listen` slot. Returns `true` when the listener
    /// needs a fresh passive socket (no passive slot exists, `pending < backlog`,
    /// and no idle `Closed` slot can be reused).
    fn classify_and_maybe_reuse(
        &mut self,
        sockets: &mut SocketSet<'static>,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
    ) -> bool {
        let mut pending = 0;
        let mut passive = None;
        let mut reusable = None;
        for &h in &self.handles {
            let sock = sockets.get_mut::<tcp::Socket>(h);
            match sock.state() {
                tcp::State::Listen if passive.is_none() => passive = Some(h),
                // SYN-RST may have returned a second socket to Listen.
                // Disarm it without invalidating the token's primary handle.
                tcp::State::Listen => sock.abort(),
                tcp::State::Closed if sock.remote_endpoint().is_none() => reusable = Some(h),
                // Closed with a remote endpoint still owes a single RST on
                // egress: neither reusable (listen() would reset its tuple and
                // swallow the RST) nor a pending backlog slot.
                tcp::State::Closed => {}
                _ => pending += 1,
            }
        }
        if let Some(h) = passive {
            if pending >= self.backlog {
                sockets.get_mut::<tcp::Socket>(h).abort();
            }
            return false;
        }
        if pending >= self.backlog {
            return false;
        }
        if let Some(h) = reusable {
            let socket = sockets.get_mut::<tcp::Socket>(h);
            forget_tcp_termination_in(terminations, h);
            configure_accepted_or_listening_tcp(socket, self.options);
            socket.listen(self.endpoint).expect("validated endpoint and closed listener slot");
            return false;
        }
        true
    }

    /// Backlog is a bound on pending opens, not a request for N pairs of
    /// buffers. Keep one passive socket while space remains. No readiness
    /// or accept syscall is needed to progress another SYN in this RX turn.
    ///
    /// When `allow_alloc` is false, a stock miss or custom buffer size marks
    /// `self.needs_arm = true` and returns `true` instead of allocating and
    /// zeroing a socket under the shard lock.
    pub(super) fn arm_next(
        &mut self,
        sockets: &mut SocketSet<'static>,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
        allow_alloc: bool,
    ) -> bool {
        if !self.classify_and_maybe_reuse(sockets, terminations) {
            self.needs_arm = false;
            return false;
        }
        let mut next = if let Some(sock) = try_fresh_tcp_socket(self.options) {
            sock
        } else if allow_alloc {
            fresh_tcp_socket(self.options)
        } else {
            self.needs_arm = true;
            return true;
        };
        configure_accepted_or_listening_tcp(&mut next, self.options);
        next.listen(self.endpoint).expect("validated passive endpoint and fresh closed socket");
        self.handles.push_back(sockets.add(next));
        self.needs_arm = false;
        false
    }

    /// Completes a deferred `arm_next(..., false)` using a socket built
    /// outside the shard lock. Returns `Some(socket)` if the listener no
    /// longer needs it (or if live options changed concurrently) so the
    /// caller can return it to stock after dropping the shard lock.
    pub(super) fn arm_with_socket(
        &mut self,
        sockets: &mut SocketSet<'static>,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
        mut socket: tcp::Socket<'static>,
    ) -> Option<tcp::Socket<'static>> {
        if !self.needs_arm {
            return Some(socket);
        }
        if !self.classify_and_maybe_reuse(sockets, terminations) {
            self.needs_arm = false;
            return Some(socket);
        }
        if socket.recv_capacity() != self.options.recv_buffer as usize
            || socket.send_capacity() != self.options.send_buffer as usize
        {
            // Keep `needs_arm = true` so the next pass builds for the new options.
            return Some(socket);
        }
        configure_accepted_or_listening_tcp(&mut socket, self.options);
        socket.listen(self.endpoint).expect("validated passive endpoint and fresh closed socket");
        self.handles.push_back(sockets.add(socket));
        self.needs_arm = false;
        None
    }
}

pub(super) fn listen_tcp_in_cluster(cluster: &ShardCluster, token: u64, backlog_arg: u64) -> i32 {
    enum ListenAttempt {
        Done(i32, Option<FlowKey>),
        NeedPrimary(SocketOptions),
    }

    let backlog = usize::try_from(backlog_arg).unwrap_or(usize::MAX).clamp(1, 16);
    let mut prepared_primary: Option<tcp::Socket<'static>> = None;
    let mut primary_elapsed = None;

    let attempt = |prepared_primary: &mut Option<tcp::Socket<'static>>,
                   primary_elapsed: &mut Option<u64>,
                   allow_stock_miss: bool|
     -> ListenAttempt {
        cluster.ports.with_lock(|ports| {
            let mut state = cluster.lock_shard(0);
            let Some(inet) = state.inet_sockets.get(&token) else {
                return ListenAttempt::Done(libc::EBADF, None);
            };
            let InetTransport::Tcp(primary) = inet.transport else {
                return ListenAttempt::Done(libc::EOPNOTSUPP, None);
            };
            if inet.listening {
                let Some(stack) = state.inet.as_mut() else {
                    return ListenAttempt::Done(libc::ENODEV, None);
                };
                stack.listeners.get_mut(&token).unwrap().backlog = backlog;
                replenish_tcp_listener_in_state(&mut state, token);
                if state.inet.as_ref().is_none_or(|s| {
                    s.closing.is_empty() && !s.loopback_pending() && !s.device.tx_blocked()
                }) {
                    state.suppress_local_work_wake();
                }
                return ListenAttempt::Done(0, None);
            }
            let domain = inet.domain;
            let options = inet.options;
            let initial_local = inet.local;
            if allow_stock_miss {
                let Some(stack) = state.inet.as_ref() else {
                    return ListenAttempt::Done(libc::ENODEV, None);
                };
                let sock = stack.sockets.get::<tcp::Socket>(primary);
                if sock.state() != tcp::State::Closed {
                    return ListenAttempt::Done(libc::EINVAL, None);
                }
                // Try a non-allocating stock hit before touching `ports` so
                // the common case runs under a single Shard 0 lock while a
                // stock miss/custom buffer drops locks cleanly to allocate.
                if sock.send_capacity() == 0 && prepared_primary.is_none() {
                    if let Some(stock_sock) = try_fresh_tcp_socket(options) {
                        *prepared_primary = Some(stock_sock);
                    } else {
                        return ListenAttempt::NeedPrimary(options);
                    }
                }
            }
            let local = match initial_local {
                Some(ep) => ep,
                None => {
                    let addr = if domain == linux_abi::AF_INET6 {
                        IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
                    } else {
                        IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
                    };
                    if state.inet.is_none() {
                        return ListenAttempt::Done(libc::ENODEV, None);
                    }
                    let Some(port) = ports.allocate_ephemeral(
                        libc::IPPROTO_TCP,
                        domain,
                        addr,
                        options.ipv6_only,
                        options.reuse_addr,
                        options.reuse_port,
                        token,
                    ) else {
                        return ListenAttempt::Done(libc::EADDRNOTAVAIL, None);
                    };
                    let ep = IpEndpoint::new(addr, port);
                    ports.register(PortEntry {
                        owner: PortOwnerKey::Socket(token),
                        protocol: libc::IPPROTO_TCP,
                        domain,
                        ipv6_only: options.ipv6_only,
                        reuse_addr: options.reuse_addr,
                        reuse_port: options.reuse_port,
                        listening: true,
                        local: ep,
                    });
                    let sock_mut = state.inet_sockets.get_mut(&token).unwrap();
                    sock_mut.local = Some(ep);
                    sock_mut.port_registered = true;
                    ep
                }
            };
            let listen_addr = (!local.addr.is_unspecified()).then_some(local.addr);
            let NetState { inet, .. } = &mut *state;
            let Some(stack) = inet.as_mut() else {
                return ListenAttempt::Done(libc::ENODEV, None);
            };
            let trace_t0 = socket_trace::ENABLED.then(rustos_svc_runtime::syscall::monotonic_nanos);
            {
                let sock = stack.sockets.get_mut::<tcp::Socket>(primary);
                if sock.state() != tcp::State::Closed {
                    return ListenAttempt::Done(libc::EINVAL, None);
                }
                // Recheck the live options after a concurrent setsockopt. An
                // already materialized primary always retains its own buffers.
                if sock.send_capacity() == 0
                    && prepared_primary.as_ref().is_some_and(|s| {
                        s.recv_capacity() == options.recv_buffer as usize
                            && s.send_capacity() == options.send_buffer as usize
                    })
                {
                    *sock = prepared_primary.take().unwrap();
                } else {
                    materialize_tcp_socket(sock, options);
                }
                configure_accepted_or_listening_tcp(sock, options);
                if sock
                    .listen(smoltcp::wire::IpListenEndpoint {
                        addr: listen_addr,
                        port: local.port,
                    })
                    .is_err()
                {
                    return ListenAttempt::Done(libc::EINVAL, None);
                }
            }
            stack.listeners.insert(token, TcpListenerState::new(backlog, primary, local, options));
            *primary_elapsed = trace_t0.map(|start| {
                rustos_svc_runtime::syscall::monotonic_nanos().saturating_sub(start)
            });
            ports.set_listening(token, true);
            let fk = FlowKey {
                proto: 6,
                local,
                remote: None,
            };
            let sock_mut = state.inet_sockets.get_mut(&token).unwrap();
            sock_mut.flow_keys.push(fk);
            sock_mut.listening = true;
            // Transitioning Closed -> Listen enqueues neither a packet nor a timer.
            if state
                .inet
                .as_ref()
                .is_none_or(|s| !s.loopback_pending() && !s.device.tx_blocked())
            {
                state.suppress_local_work_wake();
            }
            ListenAttempt::Done(0, Some(fk))
        })
    };

    let (status, flow_key_to_add) = match attempt(&mut prepared_primary, &mut primary_elapsed, true) {
        ListenAttempt::Done(status, fk) => (status, fk),
        ListenAttempt::NeedPrimary(options) => {
            let preparing = socket_trace::ENABLED.then(rustos_svc_runtime::syscall::monotonic_nanos);
            prepared_primary = Some(fresh_tcp_socket(options));
            if let Some(start) = preparing {
                socket_trace::op_sample(
                    "listen_prepare",
                    rustos_svc_runtime::syscall::monotonic_nanos().saturating_sub(start),
                );
            }
            match attempt(&mut prepared_primary, &mut primary_elapsed, false) {
                ListenAttempt::Done(status, fk) => (status, fk),
                ListenAttempt::NeedPrimary(_) => unreachable!("allow_stock_miss is false"),
            }
        }
    };
    if status == 0 {
        if let Some(fk) = flow_key_to_add {
            cluster.flow_routes.insert(fk, 0);
        }
    }
    if let Some(socket) = prepared_primary {
        inet_stack::tcp_stock::put_closed(socket);
    }
    if let Some(primary) = primary_elapsed {
        socket_trace::op_sample("listen_primary", primary);
    }
    status
}

pub(super) fn listen_tcp_in_state(state: &mut NetState, token: u64, backlog_arg: u64) -> i32 {
    let Some(inet) = state.inet_sockets.get(&token) else {
        return libc::EBADF;
    };
    let InetTransport::Tcp(primary) = inet.transport else {
        return libc::EOPNOTSUPP;
    };
    let backlog = usize::try_from(backlog_arg).unwrap_or(usize::MAX).clamp(1, 16);
    if inet.listening {
        state.inet.as_mut().unwrap().listeners.get_mut(&token).unwrap().backlog = backlog;
        replenish_tcp_listener_in_state(state, token);
        return 0;
    }
    let local = match inet.local {
        Some(ep) => ep,
        None => {
            // Autobind ephemeral port if listen() called before bind().
            let domain = inet.domain;
            let addr = if domain == linux_abi::AF_INET6 {
                IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
            } else {
                IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
            };
            let Some(stack) = state.inet.as_mut() else {
                return libc::ENODEV;
            };
            let Some(port) = stack.next_ephemeral_port() else {
                return libc::EADDRNOTAVAIL;
            };
            let ep = IpEndpoint::new(addr, port);
            state.inet_sockets.get_mut(&token).unwrap().local = Some(ep);
            ep
        }
    };
    let options = state.inet_sockets[&token].options;
    let listen_addr = (!local.addr.is_unspecified()).then_some(local.addr);
    let NetState { inet, .. } = state;
    let Some(stack) = inet.as_mut() else {
        return libc::ENODEV;
    };
    {
        let sock = stack.sockets.get_mut::<tcp::Socket>(primary);
        if sock.state() != tcp::State::Closed {
            return libc::EINVAL;
        }
        materialize_tcp_socket(sock, options);
        configure_accepted_or_listening_tcp(sock, options);
        if sock
            .listen(smoltcp::wire::IpListenEndpoint {
                addr: listen_addr,
                port: local.port,
            })
            .is_err()
        {
            return libc::EINVAL;
        }
    }
    stack.listeners.insert(token, TcpListenerState::new(backlog, primary, local, options));
    state.inet_sockets.get_mut(&token).unwrap().listening = true;
    0
}

pub(super) fn replenish_tcp_listener_in_state(state: &mut NetState, token: u64) {
    let NetState {
        inet_sockets,
        inet,
        terminations,
        ..
    } = state;
    let Some(inet_sock) = inet_sockets.get_mut(&token) else {
        return;
    };
    if !inet_sock.listening { return; }
    let Some(stack) = inet.as_mut() else { return; };
    let listener = stack.listeners.get_mut(&token).expect("live listener queue");
    let mut dead = smallvec::SmallVec::<[SocketHandle; 16]>::new();
    // First enforce a shrink, including any passive slot left over after
    // a half-open reset. Only retire handles here where we can repoint
    // the public primary in the same shard transaction.
    listener.arm_next(&mut stack.sockets, terminations, true);
    let mut i = 0;
    while i < listener.handles.len() {
        let h = listener.handles[i];
        if stack.sockets.get::<tcp::Socket>(h).state() == tcp::State::Closed {
            listener.handles.remove(i);
            dead.push(h);
        } else {
            i += 1;
        }
    }
    // A Closed socket still owning a reset tuple cannot be reused above.
    // Its retirement may now have made room for a new passive slot.
    if !dead.is_empty() {
        listener.arm_next(&mut stack.sockets, terminations, true);
    }
    inet_sock.transport = InetTransport::Tcp(listener.handles[0]);
    for h in dead {
        stack.remove(InetTransport::Tcp(h), true, terminations);
    }
}

pub(super) fn pop_ready_tcp_accept_in_cluster(
    cluster: &ShardCluster,
    listener_token: u64,
    accepted_token: u64,
    response: &mut NetdIpcResponse,
    want_peer_addr: bool,
) -> Result<usize, i32> {
    if !cluster.directory.inet_capacity_available() {
        return Err(libc::ENFILE);
    }
    if cluster.directory.contains(accepted_token) {
        return Err(libc::EAGAIN);
    }
    // Step 1: Drain Shard 0 rx_inbox into Shard 0 and settle local handshakes,
    // then pop the ready handle from the listener.
    let (domain, options, accepted_handle, local_ep, remote_ep, target_shard) = {
        let mut state = cluster.lock_shard(0);
        if !state.inet_capacity_available() {
            return Err(libc::ENFILE);
        }
        if !state.token_available(accepted_token) {
            return Err(libc::EAGAIN);
        }
        {
            let inbox_frames: Vec<Vec<u8>> = {
                let mut inbox = cluster.shards[0]
                    .rx_inbox
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                inbox.drain(..).collect()
            };
            if !inbox_frames.is_empty() {
                let NetState { inet, terminations, .. } = &mut *state;
                if let Some(stack) = inet.as_mut() {
                    stack.device.loopback_rx_mut().extend(inbox_frames);
                    stack.settle_local_in(16, terminations);
                }
            }
        }
        if state.inet.is_none() {
            return Err(libc::ENODEV);
        }
        replenish_tcp_listener_in_state(&mut state, listener_token);
        let Some(inet) = state.inet_sockets.get(&listener_token) else {
            return Err(libc::EBADF);
        };
        if !inet.listening {
            return Err(libc::EINVAL);
        }
        let domain = inet.domain;
        let options = inet.options;
        let ipv6_only = options.ipv6_only;
        let stack = state.inet.as_mut().ok_or(libc::ENODEV)?;
        let listener = stack.listeners.get_mut(&listener_token).unwrap();
        let ready_idx = listener.handles.iter().position(|&h| {
            let s = stack.sockets.get::<tcp::Socket>(h);
            matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
        });
        let Some(idx) = ready_idx else {
            return Err(libc::EAGAIN);
        };
        let accepted_handle = listener.handles.remove(idx).unwrap();
        replenish_tcp_listener_in_state(&mut state, listener_token);
        let NetState {
            inet,
            terminations,
            ..
        } = &mut *state;
        let stack = inet.as_mut().ok_or(libc::ENODEV)?;
        let sock = stack.sockets.get_mut::<tcp::Socket>(accepted_handle);
        settle_established_timeout(sock);
        let local_ep = sock.local_endpoint();
        let remote_ep = sock.remote_endpoint();
        if let Some(remote) = remote_ep {
            if (domain == linux_abi::AF_INET && !matches!(remote.addr, IpAddress::Ipv4(_)))
                || (domain == linux_abi::AF_INET6
                    && ipv6_only
                    && !matches!(remote.addr, IpAddress::Ipv6(_)))
            {
                stack.remove(InetTransport::Tcp(accepted_handle), true, terminations);
                return Err(libc::EAGAIN);
            }
            if want_peer_addr {
                let encoded = inet_datagram::encode_inet_endpoint(remote, domain);
                let bytes = encoded.as_slice();
                response.payload[..bytes.len()].copy_from_slice(bytes);
                response.payload_len = bytes.len() as u32;
            }
        }
        let target_shard = match (local_ep, remote_ep) {
            (Some(l), Some(r)) => canonical_flow_shard(l, r, cluster.shard_count()),
            _ => 0,
        };
        if target_shard == 0 {
            let flow_key = local_ep.zip(remote_ep).map(|(l, r)| FlowKey {
                proto: 6,
                local: l,
                remote: Some(r),
            });
            let mut flow_keys = Vec::new();
            if let Some(fk) = flow_key {
                flow_keys.push(fk);
            }
            state.inet_sockets.insert(
                accepted_token,
                InetSocket {
                    domain,
                    refs: 1,
                    options,
                    transport: InetTransport::Tcp(accepted_handle),
                    listening: false,
                    local: local_ep,
                    peer: remote_ep,
                    received: None,
                    errors: None,
                    connect_deadline: None,
                    connect_started: None,
                    connect_budget: None,
                    flow_keys,
                    port_registered: local_ep.is_some(),
                },
            );
            let need_pool = {
                let NetState {
                    inet,
                    stream_tx,
                    terminations,
                    ..
                } = &mut *state;
                let mut need_pool = None;
                if let Some(stack) = inet.as_mut() {
                    need_pool = stream_tx.try_attach_cached(
                        accepted_token,
                        stack.sockets.get_mut::<tcp::Socket>(accepted_handle),
                        accepted_handle,
                        &options,
                        terminations,
                    );
                }
                if need_pool.is_none() && stream_tx::enabled() {
                    state.fuse_local_streams();
                }
                need_pool
            };
            drop(state);
            if let Some(pool) = need_pool {
                attach_stream_after_unlock(cluster, 0, accepted_token, pool, false);
            }
            if let Some(fk) = flow_key {
                cluster.flow_routes.insert(fk, 0);
            }
            if let Some(l) = local_ep {
                cluster.ports.with_lock(|ports| {
                    ports.register(PortEntry {
                        owner: PortOwnerKey::Socket(accepted_token),
                        protocol: libc::IPPROTO_TCP,
                        domain,
                        ipv6_only,
                        reuse_addr: options.reuse_addr,
                        reuse_port: options.reuse_port,
                        listening: false,
                        local: l,
                    });
                });
            }
            let _ = cluster.directory.insert_inet(accepted_token, 0);
            return Ok(0);
        }
        (domain, options, accepted_handle, local_ep, remote_ep, target_shard)
    };

    // Step 2: Publish flow route to target_shard BEFORE removing from Shard 0,
    // so new packets go directly to target_shard.
    let flow_key = FlowKey {
        proto: 6,
        local: local_ep.unwrap(),
        remote: remote_ep,
    };
    cluster.flow_routes.insert(flow_key, target_shard);

    // Step 3: Under Shard 0, drain rx_inbox & loopback_rx for matching frames,
    // then remove the socket + termination state from Shard 0.
    let (tcp_sock, term, migrated_frames, stream_pool) = {
        let mut state = cluster.lock_shard_quiet(0);
        let stream_pool = state.stream_tx.pool();
        let mut migrated_frames = Vec::new();
        {
            let mut inbox = cluster.shards[0]
                .rx_inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut remaining = VecDeque::with_capacity(inbox.len());
            while let Some(frame) = inbox.pop_front() {
                if let (Some(l), Some(r)) = (local_ep, remote_ep) {
                    if frame_matches_4tuple(&frame, 6, l, r) {
                        migrated_frames.push(frame);
                        continue;
                    }
                }
                remaining.push_back(frame);
            }
            *inbox = remaining;
        }
        let stack = state.inet.as_mut().ok_or(libc::ENODEV)?;
        {
            let lq = stack.device.loopback_rx_mut();
            let mut remaining = VecDeque::with_capacity(lq.len());
            while let Some(frame) = lq.pop_front() {
                if let (Some(l), Some(r)) = (local_ep, remote_ep) {
                    if frame_matches_4tuple(&frame, 6, l, r) {
                        migrated_frames.push(frame);
                        continue;
                    }
                }
                remaining.push_back(frame);
            }
            *lq = remaining;
        }
        let smoltcp::socket::Socket::Tcp(tcp_sock) = stack.sockets.remove(accepted_handle) else {
            unreachable!("accepted handle must be tcp");
        };
        let term = state.terminations.remove(&accepted_handle);
        (tcp_sock, term, migrated_frames, stream_pool)
    };

    // Pre-map any stream ring slot outside directory, port, and shard locks.
    let mut prepared_stream = if stream_tx::enabled()
        && options.recv_timeout == (0, 0)
        && options.snd_timeout == (0, 0)
    {
        stream_pool.as_ref().and_then(|pool| pool.prepare())
    } else {
        None
    };

    // Step 4: Install on target_shard under Directory -> PortRegistry -> target_shard.
    let mut unused_stream = None;
    let res = cluster.directory.with_write(|dir| {
        if !dir.inet_capacity_available() {
            return Err(libc::ENFILE);
        }
        if dir.contains(accepted_token) {
            return Err(libc::EAGAIN);
        }
        cluster.ports.with_lock(|ports| {
            let mut state = cluster.lock_shard(target_shard);
            if let Err(errno) = state.inet_stack() {
                return Err(errno);
            }
            let new_handle = state.inet.as_mut().unwrap().sockets.add(tcp_sock);
            if let Some(t) = term {
                state.terminations.insert(new_handle, t);
            }
            let has_migrated = !migrated_frames.is_empty();
            if has_migrated {
                state
                    .inet
                    .as_mut()
                    .unwrap()
                    .device
                    .loopback_rx_mut()
                    .extend(migrated_frames);
            }
            state.add_local_flow(flow_key);
            if let Some(l) = local_ep {
                ports.register(PortEntry {
                    owner: PortOwnerKey::Socket(accepted_token),
                    protocol: libc::IPPROTO_TCP,
                    domain,
                    ipv6_only: options.ipv6_only,
                    reuse_addr: options.reuse_addr,
                    reuse_port: options.reuse_port,
                    listening: false,
                    local: l,
                });
            }
            state.inet_sockets.insert(
                accepted_token,
                InetSocket {
                    domain,
                    refs: 1,
                    options,
                    transport: InetTransport::Tcp(new_handle),
                    listening: false,
                    local: local_ep,
                    peer: remote_ep,
                    received: None,
                    errors: None,
                    connect_deadline: None,
                    connect_started: None,
                    connect_budget: None,
                    flow_keys: vec![flow_key],
                    port_registered: local_ep.is_some(),
                },
            );
            dir.insert_inet(accepted_token, target_shard);
            let NetState {
                inet,
                stream_tx,
                terminations,
                ..
            } = &mut *state;
            let stack = inet.as_mut().unwrap();
            let sock = stack.sockets.get_mut::<tcp::Socket>(new_handle);
            settle_established_timeout(sock);
            if let Some(prepared) = prepared_stream.take() {
                unused_stream = stream_tx.attach_prepared(
                    accepted_token,
                    sock,
                    new_handle,
                    &options,
                    terminations,
                    prepared,
                );
            }
            if stream_tx::enabled() {
                state.fuse_local_streams();
            }
            Ok(target_shard)
        })
    });
    drop(unused_stream);
    drop(prepared_stream);
    if res.is_err() {
        cluster.flow_routes.remove(&flow_key);
    }
    res
}

pub(super) fn pop_ready_tcp_accept_in_state(
    state: &mut NetState,
    listener_token: u64,
    accepted_token: u64,
    response: &mut NetdIpcResponse,
    want_peer_addr: bool,
) -> Result<(), i32> {
    if !state.inet_capacity_available() {
        return Err(libc::ENFILE);
    }
    if !state.token_available(accepted_token) {
        return Err(libc::EAGAIN);
    }
    if state.inet.is_none() {
        return Err(libc::ENODEV);
    }
    replenish_tcp_listener_in_state(state, listener_token);
    let Some(inet) = state.inet_sockets.get(&listener_token) else {
        return Err(libc::EBADF);
    };
    if !inet.listening {
        return Err(libc::EINVAL);
    }
    let domain = inet.domain;
    let options = inet.options;
    let ipv6_only = options.ipv6_only;
    let stack = state.inet.as_mut().ok_or(libc::ENODEV)?;
    let listener = stack.listeners.get_mut(&listener_token).unwrap();
    let ready_idx = listener.handles.iter().position(|&h| {
        let s = stack.sockets.get::<tcp::Socket>(h);
        matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
    });
    let Some(idx) = ready_idx else {
        return Err(libc::EAGAIN);
    };
    let accepted_handle = listener.handles.remove(idx).unwrap();
    // Replenish immediately so `inet.transport` always refers to a valid handle.
    replenish_tcp_listener_in_state(state, listener_token);
    let NetState {
        inet,
        terminations,
        ..
    } = state;
    let stack = inet.as_mut().ok_or(libc::ENODEV)?;
    let sock = stack.sockets.get_mut::<tcp::Socket>(accepted_handle);
    settle_established_timeout(sock);
    let local_ep = sock.local_endpoint();
    let remote_ep = sock.remote_endpoint();
    if let Some(remote) = remote_ep {
        if (domain == linux_abi::AF_INET && !matches!(remote.addr, IpAddress::Ipv4(_)))
            || (domain == linux_abi::AF_INET6
                && ipv6_only
                && !matches!(remote.addr, IpAddress::Ipv6(_)))
        {
            stack.remove(InetTransport::Tcp(accepted_handle), true, terminations);
            return Err(libc::EAGAIN);
        }
        if want_peer_addr {
            let encoded = inet_datagram::encode_inet_endpoint(remote, domain);
            let bytes = encoded.as_slice();
            response.payload[..bytes.len()].copy_from_slice(bytes);
            response.payload_len = bytes.len() as u32;
        }
    }
    state.inet_sockets.insert(
        accepted_token,
        InetSocket {
            domain,
            refs: 1,
            options,
            transport: InetTransport::Tcp(accepted_handle),
            listening: false,
            local: local_ep,
            peer: remote_ep,
            received: None,
            errors: None,
            connect_deadline: None,
            connect_started: None,
            connect_budget: None,
            flow_keys: Vec::new(),
            port_registered: false,
        },
    );
    let NetState { inet, stream_tx, terminations, .. } = state;
    if let Some(stack) = inet.as_mut() {
        stream_tx.try_attach(
            accepted_token,
            stack.sockets.get_mut::<tcp::Socket>(accepted_handle),
            accepted_handle,
            &options,
            terminations,
        );
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use smoltcp::iface::{Config, Interface};
    use smoltcp::phy::{Loopback, Medium};
    use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint};

    #[test]
    fn connect_on_a_live_socket_reports_linux_errnos() {
        assert_eq!(tcp_connect_state_errno(tcp::State::Closed), None);
        assert_eq!(tcp_connect_state_errno(tcp::State::SynSent), Some(libc::EALREADY));
        assert_eq!(tcp_connect_state_errno(tcp::State::SynReceived), Some(libc::EALREADY));
        for state in [
            tcp::State::Established,
            tcp::State::Listen,
            tcp::State::CloseWait,
            tcp::State::FinWait1,
            tcp::State::TimeWait,
        ] {
            assert_eq!(tcp_connect_state_errno(state), Some(libc::EISCONN), "{state}");
        }
    }

    #[test]
    fn smoltcp_connect_errors_map_to_route_errnos_not_einval() {
        assert_eq!(
            tcp_connect_error_errno(tcp::ConnectError::Unaddressable),
            libc::ENETUNREACH
        );
        assert_eq!(
            tcp_connect_error_errno(tcp::ConnectError::InvalidState),
            libc::EISCONN
        );
    }

    #[test]
    fn abortive_close_excludes_graceful_and_connecting_states() {
        assert!(abortive_close(tcp::State::Established, tcp::State::Closed));
        assert!(abortive_close(tcp::State::CloseWait, tcp::State::Closed));
        assert!(!abortive_close(tcp::State::LastAck, tcp::State::Closed));
        assert!(!abortive_close(tcp::State::TimeWait, tcp::State::Closed));
        assert!(!abortive_close(tcp::State::Closing, tcp::State::Closed));
        assert!(!abortive_close(tcp::State::SynSent, tcp::State::Closed));
        assert!(!abortive_close(tcp::State::Established, tcp::State::CloseWait));
    }

    pub(crate) fn poll_loopback(
        iface: &mut Interface,
        device: &mut Loopback,
        sockets: &mut SocketSet<'static>,
        clock: &mut i64,
    ) {
        for _ in 0..8 {
            *clock += 10;
            iface.poll(SmolInstant::from_millis(*clock), device, sockets);
            observe_tcp_states(sockets);
        }
    }

    fn new_tcp(sockets: &mut SocketSet<'static>, capacity: usize) -> SocketHandle {
        let rx = tcp::SocketBuffer::new(vec![0; capacity]);
        let tx = tcp::SocketBuffer::new(vec![0; capacity]);
        let handle = sockets.add(tcp::Socket::new(rx, tx));
        forget_tcp_termination(handle);
        handle
    }

    /// Establishes client<->server over smoltcp loopback and returns the
    /// pieces so each test can end the connection its own way.
    fn established() -> (Interface, Loopback, SocketSet<'static>, i64, SocketHandle, SocketHandle) {
        established_with_capacity(4096)
    }

    pub(crate) fn established_with_capacity(capacity: usize) -> (Interface, Loopback, SocketSet<'static>, i64, SocketHandle, SocketHandle) {
        let mut device = Loopback::new(Medium::Ethernet);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(smoltcp::wire::EthernetAddress([2, 0, 0, 0, 0, 1]))),
            &mut device,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8))
                .unwrap();
        });
        let mut sockets = SocketSet::new(Vec::new());
        let server = new_tcp(&mut sockets, capacity);
        let client = new_tcp(&mut sockets, capacity);
        sockets
            .get_mut::<tcp::Socket>(server)
            .listen(IpListenEndpoint { addr: None, port: 7000 })
            .unwrap();
        sockets
            .get_mut::<tcp::Socket>(client)
            .connect(
                iface.context(),
                (IpAddress::v4(127, 0, 0, 1), 7000),
                50000,
            )
            .unwrap();
        let mut clock = 0;
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        assert_eq!(sockets.get::<tcp::Socket>(client).state(), tcp::State::Established);
        assert_eq!(sockets.get::<tcp::Socket>(server).state(), tcp::State::Established);
        (iface, device, sockets, clock, client, server)
    }

    pub(crate) fn state_with_tcp(iface: Interface, sockets: SocketSet<'static>, handle: SocketHandle) -> NetState {
        let mut state = NetState::new();
        with_terminations(|table| {
            state.terminations = table.clone();
        });
        state.inet = Some(InetStack {
            iface,
            sockets,
            device: StackDevice::Dvm(BrokerDevice::default()),
            next_port: 49152,
            closing: Vec::new(),
            readiness_dirty: false,
            last_timer_sweep: StdInstant::now(),
            listeners: HashMap::new(),
            has_deferred_listener_arm: false,
        });
        state.inet_sockets.insert(7, InetSocket {
            domain: linux_abi::AF_INET,
            refs: 1,
            options: SocketOptions::default(),
            transport: InetTransport::Tcp(handle),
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
        });
        state
    }

    #[test]
    fn draining_tcp_receive_queue_rearms_readable_generation() {
        let (mut iface, mut device, mut sockets, mut clock, client, server) = established();
        sockets.get_mut::<tcp::Socket>(server).send_slice(b"a").unwrap();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        let mut state = state_with_tcp(iface, sockets, client);
        let before = state.socket_readiness_generation(7);
        let request = NetdIpcRequest {
            op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
            socket_token: 7,
            arg2: 1,
            ..Default::default()
        };
        let mut response = NetdIpcResponse::default();
        assert_eq!(handle_inet_recv_in_state(&mut state, &request, &mut response), 0);
        assert_eq!(response.value, 1);
        assert_eq!(response.payload[0], b'a');
        let drained = state.socket_readiness_generation(7);
        assert!(drained > before, "a local drain must publish not-readable");
        let stack = state.inet.as_mut().unwrap();
        stack.sockets.get_mut::<tcp::Socket>(server).send_slice(b"b").unwrap();
        poll_loopback(&mut stack.iface, &mut device, &mut stack.sockets, &mut clock);
        stack.readiness_dirty = true;
        assert!(state.socket_readiness_generation(7) > drained);
    }

    #[test]
    fn filling_tcp_send_queue_rearms_writable_generation() {
        let (iface, _device, sockets, _clock, client, _) = established_with_capacity(1024);
        let mut state = state_with_tcp(iface, sockets, client);
        let before = state.socket_readiness_generation(7);
        let request = NetdIpcRequest { socket_token: 7, ..Default::default() };
        let mut response = NetdIpcResponse::default();
        assert_eq!(handle_inet_send_in_state(&mut state, &request, &[7; 1024], &mut response), 0);
        assert_eq!(response.value, 1024);
        assert!(state.socket_readiness_generation(7) > before);
    }

    #[test]
    fn so_error_consumes_established_reset_and_clears_pollerr() {
        let (mut iface, mut device, mut sockets, mut clock, client, server) = established();
        sockets.get_mut::<tcp::Socket>(server).abort();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        let mut state = state_with_tcp(iface, sockets, client);
        let immediate = |state: &NetState| match state.readiness_observations.get(&7) {
            Some(readiness::Readiness::Inet(level)) => level.immediate.unwrap(),
            _ => panic!("live TCP readiness missing"),
        };
        assert_ne!(inet_socket_revents(&mut state, 7, 0).unwrap() & linux_abi::POLLERR as u32, 0);
        let before = state.socket_readiness_generation(7);
        assert_ne!(immediate(&state) & linux_abi::POLLERR as u32, 0);
        assert_eq!(socket_info::take_inet_socket_error(&mut state, 7), libc::ECONNRESET);
        let cleared = state.socket_readiness_generation(7);
        assert!(cleared > before, "consuming SO_ERROR must refresh the immediate level");
        assert_eq!(immediate(&state) & linux_abi::POLLERR as u32, 0);
        assert_eq!(socket_info::take_inet_socket_error(&mut state, 7), 0);
        assert_eq!(inet_socket_revents(&mut state, 7, 0).unwrap() & linux_abi::POLLERR as u32, 0);
    }

    #[test]
    fn connect_retry_collects_completed_result_before_eisconn() {
        let (iface, _device, sockets, _clock, client, _) = established();
        let mut state = state_with_tcp(iface, sockets, client);
        state.inet_sockets.get_mut(&7).unwrap().connect_deadline = Some(StdInstant::now() + Duration::from_secs(10));
        let retry = |state: &mut NetState| begin_inet_connect_in_state(
            state, 7, IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), 7000, Duration::from_secs(10), 10000,
        );
        assert_eq!(retry(&mut state), 0);
        assert_eq!(retry(&mut state), libc::EISCONN);
    }

    #[test]
    fn connect_retry_and_so_error_preserve_pending_and_failed_result() {
        let (mut iface, _device, mut sockets, _clock, client, _) = established();
        sockets.get_mut::<tcp::Socket>(client).abort();
        sockets.get_mut::<tcp::Socket>(client).connect(
            iface.context(), (IpAddress::v4(127, 0, 0, 1), 7001), 50001,
        ).unwrap();
        let mut state = state_with_tcp(iface, sockets, client);
        state.inet_sockets.get_mut(&7).unwrap().connect_deadline = Some(StdInstant::now() + Duration::from_secs(10));
        assert_eq!(socket_info::take_inet_socket_error(&mut state, 7), 0);
        assert!(state.inet_sockets[&7].connect_deadline.is_some());
        assert_eq!(begin_inet_connect_in_state(&mut state, 7, IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), 7001, Duration::from_secs(10), 10000), libc::EALREADY);
        state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(client).abort();
        assert_eq!(begin_inet_connect_in_state(&mut state, 7, IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), 7001, Duration::from_secs(10), 10000), libc::ECONNREFUSED);
        assert!(state.inet_sockets[&7].connect_deadline.is_none());
    }

    #[test]
    fn peer_reset_is_reported_once_as_econnreset_not_eof() {
        let (mut iface, mut device, mut sockets, mut clock, client, server) = established();
        sockets.get_mut::<tcp::Socket>(server).abort();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        let socket = sockets.get::<tcp::Socket>(client);
        assert_eq!(socket.state(), tcp::State::Closed);
        assert!(tcp_reset_pending(socket, client));
        assert!(take_tcp_reset(socket, client));
        assert!(!take_tcp_reset(socket, client), "reported exactly once");
        assert!(!tcp_reset_pending(socket, client));
        // A fresh connection on the recycled handle starts clean.
        forget_tcp_termination(client);
        assert!(!tcp_reset_pending(sockets.get::<tcp::Socket>(client), client));
    }

    #[test]
    fn msg_waitall_holds_a_blocking_recv_until_the_whole_request_is_queued() {
        let (mut iface, mut device, mut sockets, mut clock, client, server) = established();
        sockets.get_mut::<tcp::Socket>(server).send_slice(b"abc").unwrap();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        let waitall = libc::MSG_WAITALL as u64;
        let socket = sockets.get::<tcp::Socket>(client);
        assert_eq!(socket.recv_queue(), 3);
        // Blocking + WAITALL for 5 bytes with 3 queued: wait.
        assert!(tcp_waitall_must_wait(waitall, 0, socket, 5));
        // Exactly satisfied, plain recv, DONTWAIT and O_NONBLOCK never wait.
        assert!(!tcp_waitall_must_wait(waitall, 0, socket, 3));
        assert!(!tcp_waitall_must_wait(0, 0, socket, 5));
        assert!(!tcp_waitall_must_wait(waitall | libc::MSG_DONTWAIT as u64, 0, socket, 5));
        assert!(!tcp_waitall_must_wait(waitall, linux_abi::O_NONBLOCK, socket, 5));
        // A request larger than the receive buffer waits only for a full buffer.
        sockets.get_mut::<tcp::Socket>(server).send_slice(&[7; 4093]).unwrap();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        let socket = sockets.get::<tcp::Socket>(client);
        assert_eq!(socket.recv_queue(), 4096);
        assert!(!tcp_waitall_must_wait(waitall, 0, socket, 1 << 20));
        // Peer FIN releases a short queue (EOF) instead of waiting forever.
        let (mut iface, mut device, mut sockets, mut clock, client, server) = established();
        sockets.get_mut::<tcp::Socket>(server).send_slice(b"ab").unwrap();
        sockets.get_mut::<tcp::Socket>(server).close();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        let socket = sockets.get::<tcp::Socket>(client);
        assert!(tcp_receive_closed(socket));
        assert_eq!(socket.recv_queue(), 2);
        assert!(!tcp_waitall_must_wait(waitall, 0, socket, 100));
    }

    #[test]
    fn orderly_close_is_never_reported_as_a_reset() {
        let (mut iface, mut device, mut sockets, mut clock, client, server) = established();
        sockets.get_mut::<tcp::Socket>(server).close();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        sockets.get_mut::<tcp::Socket>(client).close();
        poll_loopback(&mut iface, &mut device, &mut sockets, &mut clock);
        // Fast-forward past TIME-WAIT so both ends reach Closed gracefully.
        for _ in 0..40 {
            clock += 1000;
            iface.poll(SmolInstant::from_millis(clock), &mut device, &mut sockets);
            observe_tcp_states(&sockets);
        }
        for handle in [client, server] {
            let socket = sockets.get::<tcp::Socket>(handle);
            assert_eq!(socket.state(), tcp::State::Closed);
            assert!(!take_tcp_reset(socket, handle));
        }
    }
}
