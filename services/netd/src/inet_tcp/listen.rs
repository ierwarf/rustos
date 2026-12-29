//! TCP listener queue management, backlog replenishment, and sharded `accept` migration.
//!
//! - **Owner:** `netd` owns listener queues, backlog caps, and accepted-socket shard handoff.
//! - **Boundary:** Backlog values and accepted endpoints are validated before publication.
//! - **Lifecycle:** Arm primary outside locks, replenish passive slots, pop ready socket, migrate if remote shard.
//! - **Concurrency:** Prepares TCP sockets and stream ring slots strictly outside directory/port/shard locks.
//! - **Failure:** Failed re-arms recycle spare sockets; failed migrations roll back flow routes.
//! - **Forbidden:** Holding shard locks across buffer allocation or mutating listener handles without updating primary.
//! - **Evidence:** `inet_tcp::tests`.

use super::*;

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
            if socket.listen(self.endpoint).is_err() {
                debug_line("netd: listener slot re-arm failed");
            }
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
    pub(crate) fn arm_next(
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
        if next.listen(self.endpoint).is_err() {
            debug_line("netd: listener passive socket listen failed");
            inet_stack::tcp_stock::put_closed(next);
            self.needs_arm = false;
            return false;
        }
        self.handles.push_back(sockets.add(next));
        self.needs_arm = false;
        false
    }

    /// Completes a deferred `arm_next(..., false)` using a socket built
    /// outside the shard lock. Returns `Some(socket)` if the listener no
    /// longer needs it (or if live options changed concurrently) so the
    /// caller can return it to stock after dropping the shard lock.
    pub(crate) fn arm_with_socket(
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
        if socket.listen(self.endpoint).is_err() {
            debug_line("netd: listener deferred socket listen failed");
            self.needs_arm = false;
            return Some(socket);
        }
        self.handles.push_back(sockets.add(socket));
        self.needs_arm = false;
        None
    }
}

pub(crate) fn listen_tcp_in_cluster(cluster: &ShardCluster, token: u64, backlog_arg: u64) -> i32 {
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
                let Some(listener) = stack.listeners.get_mut(&token) else {
                    return ListenAttempt::Done(libc::EINVAL, None);
                };
                listener.backlog = backlog;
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
                    let Some(sock_mut) = state.inet_sockets.get_mut(&token) else {
                        ports.remove(PortOwnerKey::Socket(token));
                        return ListenAttempt::Done(libc::EBADF, None);
                    };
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
                    match prepared_primary.take() {
                        Some(primary_sock) => *sock = primary_sock,
                        None => materialize_tcp_socket(sock, options),
                    }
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
            let Some(sock_mut) = state.inet_sockets.get_mut(&token) else {
                return ListenAttempt::Done(libc::EBADF, None);
            };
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
            cluster.insert_flow_route(fk, 0);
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

pub(crate) fn listen_tcp_in_state(state: &mut NetState, token: u64, backlog_arg: u64) -> i32 {
    let Some(inet) = state.inet_sockets.get(&token) else {
        return libc::EBADF;
    };
    let InetTransport::Tcp(primary) = inet.transport else {
        return libc::EOPNOTSUPP;
    };
    let backlog = usize::try_from(backlog_arg).unwrap_or(usize::MAX).clamp(1, 16);
    if inet.listening {
        let Some(listener) = state.inet.as_mut().and_then(|s| s.listeners.get_mut(&token)) else {
            return libc::EINVAL;
        };
        listener.backlog = backlog;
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
            let Some(sock_mut) = state.inet_sockets.get_mut(&token) else {
                return libc::EBADF;
            };
            sock_mut.local = Some(ep);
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
    let Some(sock_mut) = state.inet_sockets.get_mut(&token) else {
        return libc::EBADF;
    };
    sock_mut.listening = true;
    0
}

pub(crate) fn replenish_tcp_listener_in_state(state: &mut NetState, token: u64) {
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
    let Some(listener) = stack.listeners.get_mut(&token) else { return; };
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

pub(crate) fn pop_ready_tcp_accept_in_cluster(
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
    let (domain, options, accepted_handle, local_ep_val, remote_ep, target_shard) = {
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
        let Some(listener) = stack.listeners.get_mut(&listener_token) else {
            return Err(libc::EINVAL);
        };
        let ready_idx = listener.handles.iter().position(|&h| {
            let s = stack.sockets.get::<tcp::Socket>(h);
            matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
        });
        let Some(idx) = ready_idx else {
            return Err(libc::EAGAIN);
        };
        let Some(accepted_handle) = listener.handles.remove(idx) else {
            return Err(libc::EAGAIN);
        };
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
        let (target_shard, local_ep_val) = match (local_ep, remote_ep) {
            (Some(l), Some(r)) => (canonical_flow_shard(l, r, cluster.shard_count()), Some(l)),
            _ => (0, local_ep),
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
                cluster.insert_flow_route(fk, 0);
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
        let Some(local_ep_val) = local_ep_val else {
            return Err(libc::EAGAIN);
        };
        (domain, options, accepted_handle, local_ep_val, remote_ep, target_shard)
    };
    let local_ep = Some(local_ep_val);

    // Step 2: Publish flow route to target_shard BEFORE removing from Shard 0,
    // so new packets go directly to target_shard.
    let flow_key = FlowKey {
        proto: 6,
        local: local_ep_val,
        remote: remote_ep,
    };
    cluster.insert_flow_route(flow_key, target_shard);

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
    let res = cluster.directory.with_write_for(accepted_token, |dir| {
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
            let Some(stack) = state.inet.as_mut() else {
                return Err(libc::ENODEV);
            };
            let new_handle = stack.sockets.add(tcp_sock);
            if !migrated_frames.is_empty() {
                stack.device.loopback_rx_mut().extend(migrated_frames);
            }
            if let Some(t) = term {
                state.terminations.insert(new_handle, t);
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
            let Some(stack) = inet.as_mut() else {
                return Err(libc::ENODEV);
            };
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
        cluster.remove_flow_route(&flow_key);
    }
    res
}

pub(crate) fn pop_ready_tcp_accept_in_state(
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
    let Some(listener) = stack.listeners.get_mut(&listener_token) else {
        return Err(libc::EINVAL);
    };
    let ready_idx = listener.handles.iter().position(|&h| {
        let s = stack.sockets.get::<tcp::Socket>(h);
        matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
    });
    let Some(idx) = ready_idx else {
        return Err(libc::EAGAIN);
    };
    let Some(accepted_handle) = listener.handles.remove(idx) else {
        return Err(libc::EAGAIN);
    };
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

