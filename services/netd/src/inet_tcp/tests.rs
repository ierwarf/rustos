//! Unit tests for `netd::inet_tcp`.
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
