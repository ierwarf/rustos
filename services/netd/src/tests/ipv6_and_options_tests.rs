use super::*;
use rustos_user_abi::syscall::netd_message;

fn loopback_test_state() -> NetState {
    let mut device = BrokerDevice::default();
    let config = SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC));
    let mut iface = Interface::new(config, &mut device, smol_now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), 24));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 8));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 128));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(LINK_LOCAL_IPV6), 64));
    });
    seed_loopback_neighbors(&mut device.loopback_rx);
    let mut state = NetState::new();
    let mut stack = InetStack {
        iface,
        sockets: SocketSet::new(Vec::new()),
        device: StackDevice::Dvm(device),
        next_port: 49152,
        closing: Vec::new(),
        readiness_dirty: false,
        last_timer_sweep: StdInstant::now(),
        listeners: HashMap::new(),
        has_deferred_listener_arm: false,
    };
    stack.poll_budget(4, &mut state.terminations);
    state.inet = Some(stack);
    state
}

fn insert_inet_sock(state: &mut NetState, token: u64, domain: u64, type_: u64) {
    let transport = inet_datagram::add_unbound_socket(state.inet.as_mut().unwrap(), type_, 0);
    state.inet_sockets.insert(
        token,
        InetSocket {
            domain,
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
}

fn sockaddr_in4_req(token: u64, ip: [u8; 4], port: u16) -> NetdIpcRequest {
    let mut req = NetdIpcRequest {
        socket_token: token,
        ..NetdIpcRequest::default()
    };
    req.payload[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    req.payload[2..4].copy_from_slice(&port.to_be_bytes());
    req.payload[4..8].copy_from_slice(&ip);
    req.payload_len = 16;
    req
}

fn sockaddr_in6_bytes(ip: [u8; 16], port: u16) -> [u8; 28] {
    let mut buf = [0_u8; 28];
    buf[..2].copy_from_slice(&(linux_abi::AF_INET6 as u16).to_ne_bytes());
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[8..24].copy_from_slice(&ip);
    buf
}

fn sockaddr_in6_req(token: u64, ip: [u8; 16], port: u16) -> NetdIpcRequest {
    let mut req = NetdIpcRequest {
        socket_token: token,
        ..NetdIpcRequest::default()
    };
    let bytes = sockaddr_in6_bytes(ip, port);
    req.payload[..28].copy_from_slice(&bytes);
    req.payload_len = 28;
    req
}

#[test]
fn ipv6_and_dual_stack_sockaddr_round_trip() {
    let v6_loop = IpEndpoint::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 8443);
    let encoded = inet_datagram::encode_inet_endpoint(v6_loop, linux_abi::AF_INET6);
    assert_eq!(encoded.len, netd_message::IPV6_ADDRESS_SIZE);
    assert_eq!(
        inet_datagram::decode_inet_endpoint(encoded.as_slice(), linux_abi::AF_INET6, true),
        Ok(v6_loop)
    );

    // Dual-stack IPv4-mapped ::ffff:127.0.0.1 decodes to IPv4 when !ipv6_only.
    let mut mapped = [0_u8; 16];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12..16].copy_from_slice(&[127, 0, 0, 1]);
    let raw = sockaddr_in6_bytes(mapped, 5353);
    assert_eq!(
        inet_datagram::decode_inet_endpoint(&raw, linux_abi::AF_INET6, false),
        Ok(IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 5353))
    );
    // With IPV6_V6ONLY, it remains IPv6 ::ffff:127.0.0.1 (unaddressable for IPv4).
    assert!(matches!(
        inet_datagram::decode_inet_endpoint(&raw, linux_abi::AF_INET6, true),
        Ok(ep) if matches!(ep.addr, IpAddress::Ipv6(_))
    ));
}

#[test]
fn udp_loopback_works_on_both_ipv4_and_ipv6_through_broker_device() {
    let mut state = loopback_test_state();
    let (v4_srv, v4_cli) = (0x60_0001, 0x60_0002);
    let (v6_srv, v6_cli) = (0x60_0003, 0x60_0004);
    insert_inet_sock(&mut state, v4_srv, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    insert_inet_sock(&mut state, v4_cli, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    insert_inet_sock(&mut state, v6_srv, linux_abi::AF_INET6, linux_abi::SOCK_DGRAM);
    insert_inet_sock(&mut state, v6_cli, linux_abi::AF_INET6, linux_abi::SOCK_DGRAM);

    assert_eq!(
        inet_datagram::bind_request_in_state(&mut state, &sockaddr_in4_req(v4_srv, [127, 0, 0, 1], 19001)),
        0
    );
    assert_eq!(
        inet_datagram::bind_request_in_state(
            &mut state,
            &sockaddr_in6_req(v6_srv, Ipv6Address::LOCALHOST.octets(), 19002)
        ),
        0
    );

    // Send IPv4 loopback packet -> BrokerDevice reflects ARP & UDP locally.
    let mut resp = NetdIpcResponse::default();
    let mut send4 = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
        socket_token: v4_cli,
        ..NetdIpcRequest::default()
    };
    let dst4 = sockaddr_in4_req(0, [127, 0, 0, 1], 19001);
    send4.payload_len =
        netd_message::encode(&mut send4.payload, b"ping4", &[], 0, &dst4.payload[..16]).unwrap()
            as u32;
    assert_eq!(inet_datagram::send_in_state(&mut state, &send4, &mut resp), 0);
    // Handlers no longer pump the stack; the owner's turn delivers the datagram.
    { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(16, terminations); }

    let recv4 = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
        socket_token: v4_srv,
        arg2: 64,
        ..NetdIpcRequest::default()
    };
    assert_eq!(inet_datagram::recv_in_state(&mut state, &recv4, &mut resp), 0);
    let msg4 = netd_message::decode(&resp.payload[..resp.payload_len as usize]).unwrap();
    assert_eq!(msg4.data, b"ping4");

    // Send IPv6 loopback packet -> BrokerDevice reflects NDP NA & UDPv6 locally.
    let mut send6 = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
        socket_token: v6_cli,
        ..NetdIpcRequest::default()
    };
    let dst6 = sockaddr_in6_bytes(Ipv6Address::LOCALHOST.octets(), 19002);
    send6.payload_len =
        netd_message::encode(&mut send6.payload, b"ping6", &[], 0, &dst6).unwrap() as u32;
    assert_eq!(inet_datagram::send_in_state(&mut state, &send6, &mut resp), 0);
    { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(16, terminations); }

    let recv6 = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
        socket_token: v6_srv,
        arg2: 64,
        ..NetdIpcRequest::default()
    };
    assert_eq!(inet_datagram::recv_in_state(&mut state, &recv6, &mut resp), 0);
    let msg6 = netd_message::decode(&resp.payload[..resp.payload_len as usize]).unwrap();
    assert_eq!(msg6.data, b"ping6");
    assert_eq!(msg6.address.len(), 28);
}

#[test]
fn tcp_bind_listen_accept_and_data_transfer_over_ipv6_loopback() {
    let mut state = loopback_test_state();
    let (listener, client, accepted) = (0x70_0001, 0x70_0002, 0x70_0003);
    insert_inet_sock(&mut state, listener, linux_abi::AF_INET6, linux_abi::SOCK_STREAM);
    insert_inet_sock(&mut state, client, linux_abi::AF_INET6, linux_abi::SOCK_STREAM);

    assert_eq!(
        inet_tcp::bind_tcp_in_state(
            &mut state,
            &sockaddr_in6_req(listener, Ipv6Address::LOCALHOST.octets(), 18443)
        ),
        0
    );
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, listener, 4), 0);

    // Connect TCP client to [::1]:18443 over BrokerDevice loopback.
    let status = inet_tcp::begin_inet_connect_in_state(
        &mut state,
        client,
        IpAddress::Ipv6(Ipv6Address::LOCALHOST),
        18443,
        Duration::from_secs(5),
        5000,
    );
    assert!(matches!(status, 0 | libc::EINPROGRESS));
    { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(16, terminations); }
    assert_eq!(inet_tcp::inet_connect_status(&mut state, client), 0);

    // Listener POLLIN should be set and pop_ready_tcp_accept creates accepted socket.
    let rev = inet_tcp::inet_socket_revents(&mut state, listener, linux_abi::POLLIN as u32).unwrap();
    assert_ne!(rev & linux_abi::POLLIN as u32, 0);

    let mut acc_resp = NetdIpcResponse::default();
    assert_eq!(
        inet_tcp::pop_ready_tcp_accept_in_state(&mut state, listener, accepted, &mut acc_resp, true),
        Ok(())
    );
    assert_eq!(acc_resp.payload_len, 28);

    // Bidirectional TCP payload send/recv.
    let mut send_resp = NetdIpcResponse::default();
    let send_req = NetdIpcRequest {
        socket_token: client,
        ..NetdIpcRequest::default()
    };
    assert_eq!(
        inet_tcp::handle_inet_send_in_state(&mut state, &send_req, b"GET / HTTP/1.1\r\n", &mut send_resp),
        0
    );
    assert_eq!(send_resp.value, 16);
    // Handlers no longer pump the stack; the owner's turn delivers the segment.
    { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(16, terminations); }

    let mut recv_resp = NetdIpcResponse::default();
    let recv_req = NetdIpcRequest {
        socket_token: accepted,
        arg2: 64,
        ..NetdIpcRequest::default()
    };
    assert_eq!(
        inet_tcp::handle_inet_recv_in_state(&mut state, &recv_req, &mut recv_resp),
        0
    );
    assert_eq!(&recv_resp.payload[..recv_resp.payload_len as usize], b"GET / HTTP/1.1\r\n");
}

#[test]
fn connect_short_budget_fast_rst_reports_econnrefused_not_etimedout() {
    let mut state = loopback_test_state();
    let cli = 0x71_0001;
    let ext = 0x71_0002;
    insert_inet_sock(&mut state, cli, linux_abi::AF_INET, linux_abi::SOCK_STREAM);
    insert_inet_sock(&mut state, ext, linux_abi::AF_INET, linux_abi::SOCK_STREAM);

    // Loopback RST on closed port 127.0.0.1:19999 completes within poll_budget(8)
    // and with a 40ms budget must still report ECONNREFUSED, not ETIMEDOUT!
    let lo_status = inet_tcp::begin_inet_connect_in_state(
        &mut state,
        cli,
        IpAddress::Ipv4(Ipv4Address::LOCALHOST),
        19999,
        Duration::from_millis(40),
        40,
    );
    assert_eq!(lo_status, libc::ECONNREFUSED);

    // Unacknowledged external SYN stays EINPROGRESS; immediate RST (abort) still
    // reports ECONNREFUSED despite the short 40ms connect budget.
    let status = inet_tcp::begin_inet_connect_in_state(
        &mut state,
        ext,
        IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 99)),
        19999,
        Duration::from_millis(40),
        40,
    );
    assert_eq!(status, libc::EINPROGRESS);

    let InetTransport::Tcp(h) = state.inet_sockets[&ext].transport else {
        panic!()
    };
    state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(h).abort();
    assert_eq!(inet_tcp::inet_connect_status(&mut state, ext), libc::ECONNREFUSED);
}

#[test]
fn chromium_sockopts_and_ioctl_fionread_and_netlink_ipv6() {
    let sock_v6_tcp = 0x80_0001;
    let sock_v6_udp = 0x80_0002;
    let mut state = loopback_test_state();
    insert_inet_sock(&mut state, sock_v6_tcp, linux_abi::AF_INET6, linux_abi::SOCK_STREAM);
    insert_inet_sock(&mut state, sock_v6_udp, linux_abi::AF_INET6, linux_abi::SOCK_DGRAM);
    let snap = netlink::current_interfaces(&mut state);
    // Netlink IPv6 snapshot contains ::1 and fe80::...
    assert!(snap.addrs_v6.iter().any(|a| a.local == Ipv6Address::LOCALHOST.octets()));
    let v6_dump = netlink::process_request_snapshot(
        &[
            20_u32.to_ne_bytes().as_slice(),
            &netlink::RTM_GETADDR.to_ne_bytes(),
            &(netlink::NLM_F_REQUEST | netlink::NLM_F_ROOT | 0x200).to_ne_bytes(),
            &5_u32.to_ne_bytes(),
            &0_u32.to_ne_bytes(),
            &[10_u8, 0, 0, 0],
        ]
        .concat(),
        9,
        &snap,
    );
    assert!(v6_dump.len() > netlink::NLMSG_HDRLEN);

    let set_i32 = |st: &mut NetState, tok, level, opt, val: i32| {
        let mut req = NetdIpcRequest {
            socket_token: tok,
            arg1: level,
            arg2: opt,
            payload_len: 4,
            ..NetdIpcRequest::default()
        };
        req.payload[..4].copy_from_slice(&val.to_ne_bytes());
        socket_info::handle_setsockopt_in_state(st, &req)
    };
    let get_i32 = |st: &mut NetState, tok, level, opt| {
        let req = NetdIpcRequest {
            socket_token: tok,
            arg1: level,
            arg2: opt,
            ..NetdIpcRequest::default()
        };
        let mut resp = NetdIpcResponse::default();
        assert_eq!(socket_info::handle_getsockopt_in_state(st, &req, &mut resp), 0);
        i32::from_ne_bytes(resp.payload[..4].try_into().unwrap())
    };

    assert_eq!(get_i32(&mut state, sock_v6_tcp, linux_abi::SOL_SOCKET, linux_abi::SO_DOMAIN), linux_abi::AF_INET6 as i32);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_SOCKET, linux_abi::SO_REUSEPORT, 1), 0);
    assert_eq!(get_i32(&mut state, sock_v6_tcp, linux_abi::SOL_SOCKET, linux_abi::SO_REUSEPORT), 1);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_SOCKET, linux_abi::SO_SNDBUF, 262144), 0);
    assert_eq!(get_i32(&mut state, sock_v6_tcp, linux_abi::SOL_SOCKET, linux_abi::SO_SNDBUF), 262144);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, libc::TCP_NODELAY as u64, 1), 0);
    assert_eq!(get_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, libc::TCP_NODELAY as u64), 1);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, linux_abi::TCP_KEEPIDLE, 60), 0);
    assert_eq!(get_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, linux_abi::TCP_KEEPIDLE), 60);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, linux_abi::TCP_KEEPINTVL, 10), 0);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, linux_abi::TCP_KEEPCNT, 5), 0);
    assert_eq!(set_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, linux_abi::TCP_USER_TIMEOUT, 5000), 0);
    assert_eq!(get_i32(&mut state, sock_v6_tcp, linux_abi::SOL_TCP, linux_abi::TCP_USER_TIMEOUT), 5000);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_V6ONLY, 1), 0);
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_V6ONLY), 1);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_TCLASS, 0x28), 0);
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_TCLASS), 0x28);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_RECVERR, 1), 0);
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_RECVERR), 1);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_TOS, 0x10), 0);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_TTL, 32), 0);
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_TTL), 32);
    // Chromium's QUIC sockets request DF through the path-MTU-discovery option.
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_MTU_DISCOVER), IP_PMTUDISC_WANT);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_MTU_DISCOVER, IP_PMTUDISC_DO), 0);
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_MTU_DISCOVER), IP_PMTUDISC_DO);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_MTU_DISCOVER, 6), libc::EINVAL);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::SOL_IP, linux_abi::IP_MTU_DISCOVER, -1), libc::EINVAL);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_MTU_DISCOVER, IP_PMTUDISC_DO), 0);
    assert_eq!(get_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_MTU_DISCOVER), IP_PMTUDISC_DO);
    assert_eq!(set_i32(&mut state, sock_v6_udp, linux_abi::IPPROTO_IPV6, linux_abi::IPV6_MTU_DISCOVER, 9), libc::EINVAL);

    // Test FIONREAD returns 0 on empty UDP socket.
    let mut ioctl_resp = NetdIpcResponse::default();
    let ioctl_req = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_IOCTL,
        socket_token: sock_v6_udp,
        arg1: linux_abi::FIONREAD,
        ..NetdIpcRequest::default()
    };
    assert_eq!(socket_info::handle_ioctl_in_state(&mut state, &ioctl_req, &mut ioctl_resp), 0);
    assert_eq!(i32::from_ne_bytes(ioctl_resp.payload[..4].try_into().unwrap()), 0);
}

#[test]
fn buffer_resize_keeps_tcp_nodelay_keepalive_and_ttl() {
    let tok = 0x80_0010;
    let mut state = loopback_test_state();
    insert_inet_sock(&mut state, tok, linux_abi::AF_INET, linux_abi::SOCK_STREAM);
    let set_i32 = |st: &mut NetState, level, opt, val: i32| {
        let mut req = NetdIpcRequest {
            socket_token: tok,
            arg1: level,
            arg2: opt,
            payload_len: 4,
            ..NetdIpcRequest::default()
        };
        req.payload[..4].copy_from_slice(&val.to_ne_bytes());
        socket_info::handle_setsockopt_in_state(st, &req)
    };
    assert_eq!(set_i32(&mut state, linux_abi::SOL_TCP, libc::TCP_NODELAY as u64, 1), 0);
    assert_eq!(set_i32(&mut state, linux_abi::SOL_SOCKET, linux_abi::SO_KEEPALIVE, 1), 0);
    assert_eq!(set_i32(&mut state, linux_abi::SOL_IP, linux_abi::IP_TTL, 17), 0);
    assert_eq!(set_i32(&mut state, linux_abi::SOL_SOCKET, linux_abi::SO_RCVBUF, 200_000), 0);
    let InetTransport::Tcp(h) = state.inet_sockets[&tok].transport else { panic!() };
    let sock = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(h);
    assert!(!sock.nagle_enabled(), "SO_RCVBUF resize must not reset TCP_NODELAY");
    assert_eq!(sock.hop_limit(), Some(17));
    assert!(sock.keep_alive().is_some());
}

fn set_inet_int_option(state: &mut NetState, token: u64, level: u64, name: u64, value: i32) -> i32 {
    let mut req = NetdIpcRequest {
        socket_token: token,
        arg1: level,
        arg2: name,
        payload_len: 4,
        ..NetdIpcRequest::default()
    };
    req.payload[..4].copy_from_slice(&value.to_ne_bytes());
    socket_info::handle_setsockopt_in_state(state, &req)
}

#[test]
fn lazy_udp_queues_preserve_poll_and_materialize_on_first_bind() {
    // A separately compiled eager reference image intentionally has no shells.
    if option_env!("RUSTOS_NETD_EAGER_INET_BACKING") == Some("1") {
        return;
    }
    let (plain, tuned) = (0x80_0028, 0x80_0029);
    let mut state = loopback_test_state();
    for token in [plain, tuned] {
        insert_inet_sock(&mut state, token, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    }
    let queue = |state: &NetState, token| {
        let InetTransport::Udp(handle) = state.inet_sockets[&token].transport else { panic!() };
        let queue = state.inet.as_ref().unwrap().sockets.get::<udp::Socket>(handle);
        (queue.packet_recv_capacity(), queue.packet_send_capacity(), queue.payload_recv_capacity())
    };
    assert_eq!(queue(&state, plain), (0, 0, 0));
    let events = (linux_abi::POLLIN | linux_abi::POLLOUT) as u32;
    assert_eq!(inet_datagram::revents(&mut state, plain, events), Ok(linux_abi::POLLOUT as u32));
    let opts = NetdIpcRequest {
        socket_token: plain, arg1: linux_abi::SOL_SOCKET, arg2: linux_abi::SO_RCVBUF,
        ..NetdIpcRequest::default()
    };
    let mut resp = NetdIpcResponse::default();
    assert_eq!(socket_info::handle_getsockopt_in_state(&mut state, &opts, &mut resp), 0);
    let default_opt = i32::from_ne_bytes(resp.payload[..4].try_into().unwrap());
    assert_eq!(default_opt, 512 * 1024);
    // An explicit request equal to the exposed default is nevertheless
    // distinct from the default physical UDP queue.
    assert_eq!(set_inet_int_option(&mut state, tuned, linux_abi::SOL_SOCKET,
        linux_abi::SO_RCVBUF, default_opt), 0);
    assert_eq!(queue(&state, tuned), (0, 0, 0));
    assert_eq!(inet_datagram::bind_request_in_state(&mut state,
        &sockaddr_in4_req(tuned, [127, 0, 0, 1], 80)), libc::EACCES);
    assert_eq!(queue(&state, tuned), (0, 0, 0));
    assert_eq!(inet_datagram::bind_request_in_state(&mut state,
        &sockaddr_in4_req(plain, [127, 0, 0, 1], 18280)), 0);
    assert_eq!(inet_datagram::bind_request_in_state(&mut state,
        &sockaddr_in4_req(tuned, [127, 0, 0, 1], 18281)), 0);
    assert_eq!(queue(&state, plain).2, 208 * 1024);
    assert_eq!(queue(&state, tuned).2, default_opt as usize);
}

#[test]
fn lazy_tcp_buffers_wait_past_bind_and_apply_options_on_listen() {
    if option_env!("RUSTOS_NETD_EAGER_INET_BACKING") == Some("1") {
        return;
    }
    let token = 0x80_002a;
    let mut state = loopback_test_state();
    insert_inet_sock(&mut state, token, linux_abi::AF_INET, linux_abi::SOCK_STREAM);
    let InetTransport::Tcp(handle) = state.inet_sockets[&token].transport else { panic!() };
    let sizes = |state: &NetState| {
        let tcp = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
        (tcp.recv_capacity(), tcp.send_capacity())
    };
    assert_eq!(sizes(&state), (0, 0));
    assert_eq!(inet_tcp::inet_socket_revents(&mut state, token,
        (linux_abi::POLLIN | linux_abi::POLLOUT) as u32), Ok(linux_abi::POLLHUP as u32));
    assert_eq!(set_inet_int_option(&mut state, token, linux_abi::SOL_SOCKET, linux_abi::SO_RCVBUF, 125_000), 0);
    assert_eq!(set_inet_int_option(&mut state, token, linux_abi::SOL_SOCKET, linux_abi::SO_SNDBUF, 225_000), 0);
    assert_eq!(set_inet_int_option(&mut state, token, linux_abi::SOL_TCP, libc::TCP_NODELAY as u64, 1), 0);
    assert_eq!(inet_tcp::bind_tcp_in_state(&mut state, &sockaddr_in4_req(token, [127, 0, 0, 1], 18282)), 0);
    assert_eq!(sizes(&state), (0, 0));
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, token, 1), 0);
    assert_eq!(sizes(&state), (125_000, 225_000));
    let tcp = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
    assert!(!tcp.nagle_enabled());
    assert_eq!(tcp.state(), tcp::State::Listen);
}

#[test]
fn so_reuseaddr_allows_rebind_unless_existing_socket_listens() {
    let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 8080);
    let v4 = linux_abi::AF_INET;
    // Both sides set SO_REUSEADDR and the holder only lingers (accepted
    // connection / bound-only): the rebind must succeed.
    assert!(!inet_datagram::inet_bind_endpoints_conflict(
        v4, false, true, false, ep, v4, false, true, false, false, ep
    ));
    // A listener always conflicts.
    assert!(inet_datagram::inet_bind_endpoints_conflict(
        v4, false, true, false, ep, v4, false, true, false, true, ep
    ));
    // Without SO_REUSEADDR on the new socket the port stays busy.
    assert!(inet_datagram::inet_bind_endpoints_conflict(
        v4, false, false, false, ep, v4, false, true, false, false, ep
    ));
}

#[test]
fn fionread_on_udp_reports_next_datagram_size() {
    let (a, b) = (0x80_0020, 0x80_0021);
    let mut state = loopback_test_state();
    insert_inet_sock(&mut state, a, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    insert_inet_sock(&mut state, b, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    assert_eq!(
        inet_datagram::bind_request_in_state(&mut state, &sockaddr_in4_req(b, [127, 0, 0, 1], 9100)),
        0
    );
    let mut send = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
        socket_token: a,
        ..NetdIpcRequest::default()
    };
    let mut addr = [0_u8; 16];
    addr[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    addr[2..4].copy_from_slice(&9100_u16.to_be_bytes());
    addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
    send.payload_len = netd_message::encode(&mut send.payload, b"hello", &[], 0, &addr).unwrap() as u32;
    let mut resp = NetdIpcResponse::default();
    assert_eq!(inet_datagram::send_in_state(&mut state, &send, &mut resp), 0);
    { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(8, terminations); }
    let ioctl = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_IOCTL,
        socket_token: b,
        arg1: linux_abi::FIONREAD,
        ..NetdIpcRequest::default()
    };
    let mut resp = NetdIpcResponse::default();
    assert_eq!(socket_info::handle_ioctl_in_state(&mut state, &ioctl, &mut resp), 0);
    assert_eq!(i32::from_ne_bytes(resp.payload[..4].try_into().unwrap()), 5);
}

#[test]
fn tcp_info_reports_real_state_across_closed_listen_and_established() {
    let mut state = loopback_test_state();
    let (listener, client, accepted) = (0x81_0001, 0x81_0002, 0x81_0003);
    insert_inet_sock(&mut state, listener, linux_abi::AF_INET, linux_abi::SOCK_STREAM);
    insert_inet_sock(&mut state, client, linux_abi::AF_INET, linux_abi::SOCK_STREAM);

    let get_tcp_info = |st: &mut NetState, tok: u64| {
        let req = NetdIpcRequest {
            socket_token: tok,
            arg1: linux_abi::SOL_TCP,
            arg2: libc::TCP_INFO as u64,
            ..NetdIpcRequest::default()
        };
        let mut resp = NetdIpcResponse::default();
        assert_eq!(socket_info::handle_getsockopt_in_state(st, &req, &mut resp), 0);
        assert_eq!(resp.payload_len, 104);
        let mut out = [0_u8; 104];
        out.copy_from_slice(&resp.payload[..104]);
        out
    };

    // Unbound/closed TCP socket -> TCP_CLOSE (7).
    let closed = get_tcp_info(&mut state, listener);
    assert_eq!(closed[0], 7);
    assert_eq!(u32::from_ne_bytes(closed[16..20].try_into().unwrap()), 1448);

    // Listening TCP socket -> TCP_LISTEN (10).
    assert_eq!(
        inet_tcp::bind_tcp_in_state(&mut state, &sockaddr_in4_req(listener, [127, 0, 0, 1], 19443)),
        0
    );
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, listener, 4), 0);
    let listening = get_tcp_info(&mut state, listener);
    assert_eq!(listening[0], 10);

    // Connect and accept -> TCP_ESTABLISHED (1) on both sides.
    let status = inet_tcp::begin_inet_connect_in_state(
        &mut state,
        client,
        IpAddress::Ipv4(Ipv4Address::LOCALHOST),
        19443,
        Duration::from_secs(5),
        5000,
    );
    assert!(matches!(status, 0 | libc::EINPROGRESS));
    { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(16, terminations); }
    assert_eq!(inet_tcp::inet_connect_status(&mut state, client), 0);
    let mut acc_resp = NetdIpcResponse::default();
    assert_eq!(
        inet_tcp::pop_ready_tcp_accept_in_state(&mut state, listener, accepted, &mut acc_resp, false),
        Ok(())
    );
    assert_eq!(get_tcp_info(&mut state, client)[0], 1);
    assert_eq!(get_tcp_info(&mut state, accepted)[0], 1);

    // TCP_INFO on a UDP socket must stay ENOPROTOOPT.
    let udp = 0x81_0004;
    insert_inet_sock(&mut state, udp, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    let mut resp = NetdIpcResponse::default();
    assert_eq!(
        socket_info::handle_getsockopt_in_state(
            &mut state,
            &NetdIpcRequest {
                socket_token: udp,
                arg1: linux_abi::SOL_TCP,
                arg2: libc::TCP_INFO as u64,
                ..NetdIpcRequest::default()
            },
            &mut resp,
        ),
        libc::ENOPROTOOPT
    );
}

#[test]
fn multicast_and_chrome_tcp_and_socket_options_validate_and_round_trip() {
    let mut state = loopback_test_state();
    let (v4_udp, v6_udp, v4_tcp) = (0x82_0001, 0x82_0002, 0x82_0003);
    insert_inet_sock(&mut state, v4_udp, linux_abi::AF_INET, linux_abi::SOCK_DGRAM);
    insert_inet_sock(&mut state, v6_udp, linux_abi::AF_INET6, linux_abi::SOCK_DGRAM);
    insert_inet_sock(&mut state, v4_tcp, linux_abi::AF_INET, linux_abi::SOCK_STREAM);

    let set_bytes = |st: &mut NetState, tok, level, opt, bytes: &[u8]| {
        let mut req = NetdIpcRequest {
            socket_token: tok,
            arg1: level,
            arg2: opt,
            payload_len: bytes.len() as u32,
            ..NetdIpcRequest::default()
        };
        req.payload[..bytes.len()].copy_from_slice(bytes);
        socket_info::handle_setsockopt_in_state(st, &req)
    };
    let get_i32 = |st: &mut NetState, tok, level, opt| {
        let req = NetdIpcRequest {
            socket_token: tok,
            arg1: level,
            arg2: opt,
            ..NetdIpcRequest::default()
        };
        let mut resp = NetdIpcResponse::default();
        assert_eq!(socket_info::handle_getsockopt_in_state(st, &req, &mut resp), 0);
        assert_eq!(resp.payload_len, 4);
        i32::from_ne_bytes(resp.payload[..4].try_into().unwrap())
    };

    // IPv4 multicast options.
    assert_eq!(get_i32(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_TTL as u64), 1);
    assert_eq!(get_i32(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_LOOP as u64), 1);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_TTL as u64, &[4_u8]), 0);
    assert_eq!(get_i32(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_TTL as u64), 4);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_TTL as u64, &300_i32.to_ne_bytes()), libc::EINVAL);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_LOOP as u64, &[0_u8]), 0);
    assert_eq!(get_i32(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_LOOP as u64), 0);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_MULTICAST_IF as u64, &[127, 0, 0, 1]), 0);
    let mut if_resp = NetdIpcResponse::default();
    assert_eq!(
        socket_info::handle_getsockopt_in_state(
            &mut state,
            &NetdIpcRequest {
                socket_token: v4_udp,
                arg1: linux_abi::SOL_IP,
                arg2: libc::IP_MULTICAST_IF as u64,
                ..NetdIpcRequest::default()
            },
            &mut if_resp,
        ),
        0
    );
    assert_eq!(&if_resp.payload[..4], &[127, 0, 0, 1]);

    // IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP: 224.0.0.251 (mDNS).
    let mreq_valid = [224, 0, 0, 251, 0, 0, 0, 0];
    let mreq_unicast = [127, 0, 0, 1, 0, 0, 0, 0];
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_ADD_MEMBERSHIP as u64, &mreq_valid), 0);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_DROP_MEMBERSHIP as u64, &mreq_valid), 0);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_ADD_MEMBERSHIP as u64, &mreq_unicast), libc::EINVAL);
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::SOL_IP, libc::IP_ADD_MEMBERSHIP as u64, &[224, 0, 0, 251]), libc::EINVAL);

    // IPv6 multicast options.
    assert_eq!(get_i32(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS as u64), 1);
    assert_eq!(get_i32(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP as u64), 1);
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF as u64, &1_i32.to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF as u64), 1);
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS as u64, &8_i32.to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS as u64), 8);
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP as u64, &0_i32.to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP as u64), 0);
    let mut v6_mreq = [0_u8; 20];
    v6_mreq[0] = 0xff;
    v6_mreq[1] = 0x02;
    v6_mreq[15] = 0xfb;
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP as u64, &v6_mreq), 0);
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_DROP_MEMBERSHIP as u64, &v6_mreq), 0);
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP as u64, &[0_u8; 20]), libc::EINVAL);
    assert_eq!(set_bytes(&mut state, v6_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP as u64, &[0xff; 16]), libc::EINVAL);
    // IPv6 multicast on IPv4 socket -> ENOPROTOOPT.
    assert_eq!(set_bytes(&mut state, v4_udp, linux_abi::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP as u64, &v6_mreq), libc::ENOPROTOOPT);

    // SOL_TCP options: TCP_CORK, TCP_QUICKACK, TCP_DEFER_ACCEPT.
    assert_eq!(set_bytes(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_CORK as u64, &1_i32.to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_CORK as u64), 1);
    assert_eq!(set_bytes(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_QUICKACK as u64, &1_i32.to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_QUICKACK as u64), 1);
    assert_eq!(set_bytes(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_DEFER_ACCEPT as u64, &5_i32.to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_DEFER_ACCEPT as u64), 5);
    assert_eq!(set_bytes(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_DEFER_ACCEPT as u64, &(-3_i32).to_ne_bytes()), 0);
    assert_eq!(get_i32(&mut state, v4_tcp, linux_abi::SOL_TCP, libc::TCP_DEFER_ACCEPT as u64), 0);

    // SOL_SOCKET options: SO_TIMESTAMP, SO_TIMESTAMPNS, SO_PRIORITY, SO_LINGER, SO_BROADCAST, SO_OOBINLINE.
    for (opt, val) in [
        (libc::SO_TIMESTAMP as u64, 1_i32),
        (libc::SO_TIMESTAMPNS as u64, 1_i32),
        (libc::SO_PRIORITY as u64, 6_i32),
        (linux_abi::SO_BROADCAST, 1_i32),
        (libc::SO_OOBINLINE as u64, 1_i32),
    ] {
        assert_eq!(set_bytes(&mut state, v4_tcp, linux_abi::SOL_SOCKET, opt, &val.to_ne_bytes()), 0);
        assert_eq!(get_i32(&mut state, v4_tcp, linux_abi::SOL_SOCKET, opt), val);
    }
    let mut linger_bytes = [0_u8; 8];
    linger_bytes[0..4].copy_from_slice(&1_i32.to_ne_bytes());
    linger_bytes[4..8].copy_from_slice(&3_i32.to_ne_bytes());
    assert_eq!(set_bytes(&mut state, v4_tcp, linux_abi::SOL_SOCKET, linux_abi::SO_LINGER, &linger_bytes), 0);
    let mut linger_resp = NetdIpcResponse::default();
    assert_eq!(
        socket_info::handle_getsockopt_in_state(
            &mut state,
            &NetdIpcRequest {
                socket_token: v4_tcp,
                arg1: linux_abi::SOL_SOCKET,
                arg2: linux_abi::SO_LINGER,
                ..NetdIpcRequest::default()
            },
            &mut linger_resp,
        ),
        0
    );
    assert_eq!(&linger_resp.payload[..8], &linger_bytes);
}

#[test]
fn simultaneous_connects_within_backlog_are_all_queued_without_a_listener_poll() {
    let mut state = loopback_test_state();
    let listener = 0x90_0001;
    insert_inet_sock(&mut state, listener, linux_abi::AF_INET, linux_abi::SOCK_STREAM);
    assert_eq!(
        inet_tcp::bind_tcp_in_state(&mut state, &sockaddr_in4_req(listener, [127, 0, 0, 1], 19555)),
        0
    );
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, listener, 8), 0);
    assert_eq!(state.inet.as_ref().unwrap().listeners[&listener].handles.len(), 1);
    let clients: Vec<u64> = (1..=8).map(|i| 0x90_0100 + i).collect();
    for &client in &clients {
        insert_inet_sock(&mut state, client, linux_abi::AF_INET, linux_abi::SOCK_STREAM);
        let status = inet_tcp::begin_inet_connect_in_state(
            &mut state,
            client,
            IpAddress::Ipv4(Ipv4Address::LOCALHOST),
            19555,
            Duration::from_secs(5),
            5000,
        );
        assert!(matches!(status, 0 | libc::EINPROGRESS | libc::ECONNREFUSED), "{status}");
    }
    // Only the stack advances (the readiness worker), nobody polls or accepts.
    for _ in 0..4 {
        { let ShardState { inet, terminations, .. } = &mut state; inet.as_mut().unwrap().poll_budget(16, terminations); }
    }
    for &client in &clients {
        assert_eq!(inet_tcp::inet_connect_status(&mut state, client), 0);
    }
    let stack = state.inet.as_ref().unwrap();
    let queue = &stack.listeners[&listener];
    assert_eq!(queue.handles.len(), 8);
    assert!(queue.handles.iter().all(|&h| stack.sockets.get::<tcp::Socket>(h).state() == tcp::State::Established));
    // Shrinking a full queue must not discard completed opens. Growing it
    // again restores exactly one passive socket, not a second full backlog.
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, listener, 2), 0);
    assert_eq!(state.inet.as_ref().unwrap().listeners[&listener].handles.len(), 8);
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, listener, 16), 0);
    let stack = state.inet.as_ref().unwrap();
    assert_eq!(stack.listeners[&listener].handles.len(), 9);
    let spare = *stack.listeners[&listener].handles.back().unwrap();
    assert_eq!(stack.sockets.get::<tcp::Socket>(spare).state(), tcp::State::Listen);
    for enabled in [1, 0] {
        assert_eq!(set_inet_int_option(&mut state, listener, linux_abi::SOL_SOCKET,
                                       linux_abi::SO_KEEPALIVE, enabled), 0);
        let stack = state.inet.as_ref().unwrap();
        assert_eq!(stack.sockets.get::<tcp::Socket>(spare).keep_alive().is_some(), enabled != 0);
        assert_eq!(stack.listeners[&listener].options.keepalive, enabled != 0);
    }
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, listener, 8), 0);
    let stack = state.inet.as_ref().unwrap();
    assert_eq!(stack.listeners[&listener].handles.len(), 8);
    assert!(stack.listeners[&listener].handles.iter().all(|&h| {
        stack.sockets.get::<tcp::Socket>(h).state() == tcp::State::Established
    }));
}

#[test]
fn unknown_sol_socket_option_is_enoprotoopt_like_linux() {
    let mut state = loopback_test_state();
    insert_inet_sock(&mut state, 71, linux_abi::AF_INET, libc::SOCK_DGRAM as u64);
    let mut request = NetdIpcRequest {
        socket_token: 71,
        arg1: linux_abi::SOL_SOCKET,
        arg2: 0x7fff,
        payload_len: 4,
        ..NetdIpcRequest::default()
    };
    request.payload[..4].copy_from_slice(&1_i32.to_ne_bytes());
    assert_eq!(handle_setsockopt_in_state(&mut state, &request), libc::ENOPROTOOPT);
    let mut response = NetdIpcResponse::default();
    assert_eq!(
        handle_getsockopt_in_state(&mut state, &request, &mut response),
        libc::ENOPROTOOPT
    );
}
