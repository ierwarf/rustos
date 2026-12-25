//! Connect/stock/migration tests for `netd::inet_datagram`.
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
