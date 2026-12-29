//! TCP active open (`connect`), TCP `bind`, shard migration, and connect-status polling.
//!
//! - **Owner:** `netd` owns TCP port registration, flow-shard placement, and connect deadlines.
//! - **Boundary:** Destination sockaddrs, ports, and connect timeouts are untrusted.
//! - **Lifecycle:** Validate, allocate/register port, materialize buffers outside locks, connect, attach stream ring.
//! - **Concurrency:** Materializes TCP buffers and attaches stream rings strictly outside shard/directory/port locks.
//! - **Failure:** Sub-ms timeouts fail closed with `ETIMEDOUT`; failed migrations roll back flow routes.
//! - **Forbidden:** Holding shard locks across socket buffer allocation or publishing routes before stack readiness.
//! - **Evidence:** `inet_tcp::tests`.

use super::*;

pub(crate) fn handle_inet_connect(request: &NetdIpcRequest) -> i32 {
    handle_inet_connect_in(global_cluster(), request)
}

pub(crate) fn handle_inet_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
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


pub(crate) fn begin_inet_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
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
        let mut routes = cluster.read_flow_routes();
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
        let Some(stack) = state.inet.as_ref() else {
            return Some(libc::ENODEV);
        };
        if let Some(errno) =
            tcp_connect_state_errno(stack.sockets.get::<tcp::Socket>(tcp_handle).state())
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
            let Some(mut removed_socket) = state.inet_sockets.remove(&token) else {
                return Some(libc::EBADF);
            };
            let Some(stack) = state.inet.as_mut() else {
                state.inet_sockets.insert(token, removed_socket);
                return Some(libc::ENODEV);
            };
            let smoltcp::socket::Socket::Tcp(tcp_sock) = stack.sockets.remove(tcp_handle) else {
                return Some(libc::EIO);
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
        let (status, need_pool) = cluster.directory.with_write_for(token, |dir| {
            // Insert route before locking the shard and roll back after
            // dropping the shard guard on failure.
            cluster.with_flow_route_and_shard(flow_key, target_shard, |state| {
                let Some(stack) = state.inet.as_mut() else {
                    return ((libc::ENODEV, None), false);
                };
                dir.set_inet_shard(token, target_shard);
                let new_handle = stack.sockets.add(tcp_sock);
                let mut inet_sock = inet_sock;
                inet_sock.transport = InetTransport::Tcp(new_handle);
                state.inet_sockets.insert(token, inet_sock);
                state.add_local_flow(flow_key);
                let (status, need_pool) = begin_inet_connect_on_bound(
                    state,
                    token,
                    concrete_local.port,
                    remote_ep.addr,
                    remote_ep.port,
                    connect_timeout,
                    connect_timeout_ms,
                    true,
                );
                let keep = matches!(status, 0 | libc::EINPROGRESS);
                if !keep {
                    state.remove_local_flow(&flow_key);
                    if let Some(s) = state.inet_sockets.get_mut(&token) {
                        s.flow_keys.retain(|k| k != &flow_key);
                    }
                }
                ((status, need_pool), keep)
            })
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
        let flow_key_added = (local_port != 0 && cluster.shard_count() > 1).then(|| FlowKey {
            proto: 6,
            local: concrete_local_ep,
            remote: Some(IpEndpoint::new(remote, port)),
        });
        cluster.with_optional_flow_route_and_shard(flow_key_added, shard_id, |state| {
            if let Some(fk) = flow_key_added {
                state.add_local_flow(fk);
                if let Some(s) = state.inet_sockets.get_mut(&token) {
                    s.flow_keys.push(fk);
                }
            }
            let outcome = begin_inet_connect_in_state_inner(
                state,
                token,
                remote,
                port,
                connect_timeout,
                connect_timeout_ms,
                prepared,
                allow_stock_miss,
                true,
            );
            let keep = matches!(outcome, ConnectAttempt::Done(0 | libc::EINPROGRESS, _));
            if !keep {
                if let Some(fk) = flow_key_added {
                    state.remove_local_flow(&fk);
                    if let Some(s) = state.inet_sockets.get_mut(&token) {
                        s.flow_keys.retain(|k| k != &fk);
                    }
                }
            }
            (outcome, keep)
        })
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

pub(crate) fn attach_stream_after_unlock(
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

pub(crate) fn begin_inet_connect_in_state(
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
    let Some(stack) = inet.as_mut() else {
        return ConnectAttempt::Done(libc::ENODEV, None);
    };
    {
        let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
        if socket.send_capacity() == 0
            && prepared.as_ref().is_some_and(|s| {
                s.recv_capacity() == options.recv_buffer as usize
                    && s.send_capacity() == options.send_buffer as usize
            })
        {
            match prepared.take() {
                Some(sock) => *socket = sock,
                None => materialize_tcp_socket(socket, options),
            }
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
pub(crate) fn tcp_connect_state_errno(state: tcp::State) -> Option<i32> {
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
pub(crate) fn tcp_connect_error_errno(error: tcp::ConnectError) -> i32 {
    match error {
        tcp::ConnectError::Unaddressable => libc::ENETUNREACH,
        tcp::ConnectError::InvalidState => libc::EISCONN,
    }
}


/// Evaluates an in-flight active open. A terminal outcome disarms the
/// deadline so it is reported exactly once (to `connect` or to `SO_ERROR`).
pub(crate) fn inet_connect_status(state: &mut NetState, token: u64) -> i32 {
    inet_connect_status_inner(state, token, false).0
}

pub(crate) fn inet_connect_status_inner(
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
        let Some(stack) = inet.as_mut() else {
            return (libc::ENODEV, None);
        };
        let socket = stack.sockets.get_mut::<tcp::Socket>(tcp_handle);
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

pub(crate) fn poll_inet_connect(request: &NetdIpcRequest) -> i32 {
    poll_inet_connect_in(global_cluster(), request)
}

pub(crate) fn poll_inet_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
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


pub(crate) fn bind_tcp_in_cluster(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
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

pub(crate) fn bind_tcp_under_locks(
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
    let Some(sock_mut) = state.inet_sockets.get_mut(&token) else {
        ports.remove(PortOwnerKey::Socket(token));
        return libc::EBADF;
    };
    sock_mut.local = Some(local);
    sock_mut.port_registered = true;
    // Binding a Closed TCP socket is pure port/metadata registration and
    // creates no packets or timers for the shard worker; callers suppress
    // the local work wake on their `ShardGuard` when this returns 0.
    0
}

pub(crate) fn bind_tcp_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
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
        let Some(stack) = state.inet.as_mut() else {
            return libc::ENODEV;
        };
        stack.next_port = next;
        local.port = port;
    } else if occupied_by_other(local.port, state) {
        return libc::EADDRINUSE;
    }
    let Some(sock_mut) = state.inet_sockets.get_mut(&token) else {
        return libc::EBADF;
    };
    sock_mut.local = Some(local);
    0
}

