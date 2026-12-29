//! UDP/ICMP bind, connect, ephemeral port allocation, and shard migration.
//!
//! - **Owner:** `netd` owns port registration, bind conflict policy, and datagram shard placement.
//! - **Boundary:** Peer/local sockaddr payloads and unprivileged bind ports are untrusted.
//! - **Lifecycle:** Prepare UDP buffers/ring outside locks, validate under `ports` + shard lock, migrate or attach.
//! - **Concurrency:** Never holds shard/port locks across socket buffer allocation or ring attach syscalls.
//! - **Failure:** Explicit errno without publishing flow routes or losing socket ownership.
//! - **Forbidden:** Privileged port authority from bootstrap UID stamps or mutating routes before stack readiness.
//! - **Evidence:** `inet_datagram::tests`, `inet_datagram::connect_tests`.

use super::*;

enum BindRequest<'a> {
    Endpoint(IpEndpoint),
    RawDatagram(&'a [u8]),
    InetRequest(&'a NetdIpcRequest),
}

enum BindUdpError {
    Errno(i32),
    NeedSocket(usize),
}

pub(crate) fn bind_in_cluster(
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
pub(crate) fn bind_inet_request_in_cluster(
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
                let Some(mut inet_sock) = state.inet_sockets.remove(&token) else {
                    return BindAttempt::Err(libc::EBADF);
                };
                let Some(stack) = state.inet.as_mut() else {
                    state.inet_sockets.insert(token, inet_sock);
                    return BindAttempt::Err(libc::ENODEV);
                };
                let smoltcp::socket::Socket::Udp(udp_sock) = stack.sockets.remove(h) else {
                    return BindAttempt::Err(libc::EIO);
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
                cluster.insert_flow_route(fk, owner_shard);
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
            let migrated = cluster.directory.with_write_for(token, |dir| {
                // Insert route before locking the shard and roll back after
                // dropping the shard guard if the stack is unavailable.
                cluster.with_flow_route_and_shard(flow_key, target_shard, |target| {
                    let Some(stack) = target.inet.as_mut() else {
                        return (Err(libc::ENODEV), false);
                    };
                    let new_h = stack.sockets.add(udp_sock);
                    inet_sock.transport = InetTransport::Udp(new_h);
                    target.inet_sockets.insert(token, inet_sock);
                    target.add_local_flow(flow_key);
                    target.suppress_local_work_wake();
                    dir.set_inet_shard(token, target_shard);
                    (Ok(()), true)
                })
            });
            migrated?;
            // Run broker attach and local-route syscalls outside `directory.write`
            // and `ports.lock` so socket lookups/binds on other shards are not stalled.
            let mut target = cluster.lock_shard(target_shard);
            target.suppress_local_work_wake();
            attach_and_sync_udp_after_bind(&mut target, token, local.port, prepared_udp.take());
        }
    }
    Ok(())
}

pub(crate) fn attach_and_sync_udp_after_bind(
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
        match prepared.take() {
            Some(sock) => sock,
            None => return Err(BindUdpError::NeedSocket(recv_bytes)),
        }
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

pub(crate) fn autobind_in_cluster(cluster: &ShardCluster, token: u64) -> Result<(), i32> {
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

pub(crate) fn bind_request_in_cluster(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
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

pub(crate) fn bind_in_state(state: &mut NetState, token: u64, mut local: IpEndpoint) -> Result<(), i32> {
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

pub(crate) fn autobind(state: &mut NetState, token: u64) -> Result<(), i32> {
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

pub(crate) fn admit_unprivileged_udp_bind(port: u16) -> Result<(), i32> {
    if port == 0 || port >= 1024 {
        Ok(())
    } else {
        Err(libc::EACCES)
    }
}

pub(crate) fn bind_request_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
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

pub(crate) fn unicast_destination(addr: IpAddress) -> bool {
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

pub(crate) fn connect_in_cluster(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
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
pub(crate) fn connect_in_state(state: &mut NetState, request: &NetdIpcRequest) -> i32 {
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

pub(crate) fn socket_name_in_state(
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
        if let Some(addr8) = bytes.get(..8).and_then(|s| s.try_into().ok()) {
            socket_options_arena::publish_bound(
                request.socket_token, Some(socket.options.recv_buffer), addr8,
            );
        }
    }
    response.payload[..bytes.len()].copy_from_slice(bytes);
    response.payload_len = bytes.len() as u32;
    0
}

