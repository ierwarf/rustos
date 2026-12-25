//! Unit tests for `netd::inet_stack`.
use super::*;

#[test]
fn tcp_socket_factory_preserves_delayed_ack_for_custom_buffers() {
    let socket = new_tcp_socket(65_536, 131_072);
    assert_eq!(socket.ack_delay(), None);
    assert_eq!(socket.recv_capacity(), 65_536);
    assert_eq!(socket.send_capacity(), 131_072);
}

#[test]
fn owner_budget_leaves_another_turn_when_slices_have_more_ingress() {
    let wall = StdInstant::now();
    let now = smol_instant_at(wall);
    let mut device = BrokerDevice::default();
    device.ring_rx_enabled = false;
    let mut frame = vec![0; 60];
    frame[0..6].copy_from_slice(&QEMU_USERNET_MAC.0);
    frame[12..14].copy_from_slice(&0x88b5_u16.to_be_bytes());
    let budget = 2 * NET_BROKER_BATCH_MAX_FRAMES;
    for _ in 0..=budget {
        device.loopback_rx.push_back(frame.clone());
    }
    let iface = Interface::new(SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC)), &mut device, now);
    let mut stack = InetStack {
        iface,
        sockets: SocketSet::new(Vec::new()),
        device: StackDevice::Dvm(device),
        next_port: 49152,
        closing: Vec::new(),
        readiness_dirty: false,
        last_timer_sweep: wall,
        listeners: HashMap::new(),
        has_deferred_listener_arm: false,
    };
    let first = stack.poll_owner_budget_at(budget, wall, now);
    assert!(first.ingress && first.exhausted);
    assert_eq!(stack.device.dvm_mut().unwrap().loopback_rx.len(), 1);
    let next = stack.poll_owner_budget_at(budget, wall, now);
    assert!(next.ingress && !next.exhausted);
    assert!(stack.device.dvm_mut().unwrap().loopback_rx.is_empty());
}

fn loopback_test_stack(wall: StdInstant, now: SmolInstant) -> InetStack {
    let mut device = BrokerDevice::default();
    device.ring_rx_enabled = false;
    let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC)), &mut device, now);
    iface.update_ip_addrs(|ip_addrs| {
        let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), 24));
        let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 8));
    });
    seed_loopback_neighbors(&mut device.loopback_rx);
    let mut stack = InetStack {
        iface,
        sockets: SocketSet::new(Vec::new()),
        device: StackDevice::Dvm(device),
        next_port: 49152,
        closing: Vec::new(),
        readiness_dirty: false,
        last_timer_sweep: wall,
        listeners: HashMap::new(),
        has_deferred_listener_arm: false,
    };
    // Deliver the seeded neighbour entries.
    stack.poll_owner_budget_at(64, wall, now);
    assert!(!stack.loopback_pending());
    stack
}

/// Egress outside the stack pass (stream drain, window update) reflects
/// local segments into loopback without delivering them. The owner must
/// see that as owed work; an ingress pass then delivers the frame.
#[test]
fn stream_egress_leaves_loopback_owed_until_an_ingress_pass() {
    let wall = StdInstant::now();
    let now = smol_instant_at(wall);
    let mut stack = loopback_test_stack(wall, now);
    let udp_socket = || {
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
        udp::Socket::new(rx, tx)
    };
    let local = IpAddress::Ipv4(Ipv4Address::LOCALHOST);
    let sender = stack.sockets.add(udp_socket());
    let receiver = stack.sockets.add(udp_socket());
    stack.sockets.get_mut::<udp::Socket>(sender).bind(IpEndpoint::new(local, 4000)).unwrap();
    stack.sockets.get_mut::<udp::Socket>(receiver).bind(IpEndpoint::new(local, 4001)).unwrap();
    stack.sockets.get_mut::<udp::Socket>(sender)
        .send_slice(b"ping", IpEndpoint::new(local, 4001))
        .unwrap();
    assert!(!stack.flush_stream_egress(now));
    assert!(stack.loopback_pending(), "reflected frame waits for ingress");
    assert!(!stack.sockets.get_mut::<udp::Socket>(receiver).can_recv());
    stack.poll_owner_budget_at(64, wall, now);
    assert!(!stack.loopback_pending());
    let (bytes, meta) = stack.sockets.get_mut::<udp::Socket>(receiver).recv().unwrap();
    assert_eq!(bytes, b"ping");
    assert_eq!(meta.endpoint, IpEndpoint::new(local, 4000));
}

#[test]
fn loopback_receive_keeps_owned_bytes_and_external_scratch_untouched() {
    let mut device = BrokerDevice::default();
    device.rx_batch.fill(0xa5);
    let frame = vec![0x3c; 64];
    let original = frame.as_ptr();
    device.loopback_rx.push_back(frame);
    {
        let (rx, _tx) = device.receive(SmolInstant::from_millis(0)).unwrap();
        rx.consume(|bytes| {
            assert_eq!(bytes.as_ptr(), original);
            assert_eq!(bytes, &[0x3c; 64]);
        });
    }
    assert!(device.rx_batch.iter().all(|&byte| byte == 0xa5));
    assert!(device.loopback_rx.is_empty());
}

#[test]
fn emitted_frames_queue_as_batch_records_until_flushed() {
    let mut device = BrokerDevice::default();
    for fill in [0x11_u8, 0x22] {
        let token = device.transmit(SmolInstant::from_millis(0)).unwrap();
        token.consume(61, |bytes| bytes.fill(fill));
    }
    assert_eq!(device.tx.frames, 2);
    let record = net_broker_batch_record_len(61);
    assert_eq!(device.tx.records.len(), 2 * record);
    let (range, next) = net_broker_batch_frame(&device.tx.records, 0).unwrap();
    assert!(device.tx.records[range].iter().all(|&b| b == 0x11));
    let (range, end) = net_broker_batch_frame(&device.tx.records, next).unwrap();
    assert!(device.tx.records[range].iter().all(|&b| b == 0x22));
    assert_eq!(end, device.tx.records.len());
    // The pad bytes of a 61-byte frame are zero, never stale data.
    assert_eq!(device.tx.records[4 + 61..record], [0; 3]);
}

#[test]
fn abort_keeps_tcp_tuple_until_a_tx_token_accepts_reset() {
    let wall = StdInstant::now();
    let now = smol_instant_at(wall);
    let mut device = BrokerDevice::default();
    device.ring_rx_enabled = false;
    seed_loopback_neighbors(&mut device.loopback_rx);
    let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ethernet(QEMU_USERNET_MAC)), &mut device, now);
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), 24)).unwrap();
        addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8)).unwrap();
    });
    let mut terminations = HashMap::new();
    let mut stack = InetStack {
        iface, device: StackDevice::Dvm(device), sockets: SocketSet::new(Vec::new()),
        next_port: 50000, closing: Vec::new(), readiness_dirty: false, last_timer_sweep: wall,
        listeners: HashMap::new(),
        has_deferred_listener_arm: false,
    };
    let server = stack.add_tcp_socket();
    stack.sockets.get_mut::<tcp::Socket>(server).listen(6000).unwrap();
    let handle = stack.add_tcp_socket();
    stack.sockets.get_mut::<tcp::Socket>(handle)
        .connect(stack.iface.context(), (IpAddress::v4(127, 0, 0, 1), 6000), 50000).unwrap();
    stack.poll_owner_budget_at(16, wall, now);
    assert_eq!(stack.sockets.get::<tcp::Socket>(handle).state(), tcp::State::Established);
    let generation = packet_batch_generation();
    stack.device.dvm_mut().unwrap().tx.stage(64, |buf| { buf.fill(0x11); ((), true) });
    stack.device.dvm_mut().unwrap().tx.flush(generation, |_, _| Some(0));
    stack.remove(InetTransport::Tcp(handle), true, &mut terminations);
    let mut ports = Vec::new();
    let mut flows = Vec::new();
    stack.reap_closing(wall, &mut terminations, &mut ports, &mut flows);
    assert_eq!(stack.closing.len(), 1);
    assert!(stack.sockets.get::<tcp::Socket>(handle).remote_endpoint().is_some());
    assert_eq!(stack.next_ephemeral_port(), Some(50001), "pending reset owns its port");

    // Return credit without opening a broker on the test host. The next
    // egress can stage the loopback RST before reaping the socket.
    stack.device.dvm_mut().unwrap().tx.flush(generation, |_, count| Some(count));
    stack.poll_owner_budget_routed(8, wall, now, &mut terminations, &mut ports, &mut flows, None, &mut Vec::new(), &mut Vec::new(), &mut Vec::new());
    assert_eq!(stack.sockets.get::<tcp::Socket>(server).state(), tcp::State::Closed);
    assert!(stack.closing.is_empty());
    assert!(!stack.sockets.iter().any(|(id, _)| id == handle));
}

#[test]
fn tx_backpressure_retains_only_the_unaccepted_suffix_in_order() {
    let now = SmolInstant::from_millis(0);
    let mut device = BrokerDevice::default();
    for fill in [0x11_u8, 0x22, 0x33] {
        device.transmit(now).unwrap().consume(61, |bytes| bytes.fill(fill));
    }
    let generation = device.tx.generation;
    device.tx.flush(generation, |_, frames| {
        assert_eq!(frames, 3);
        Some(1)
    });
    assert!(device.tx.blocked);
    assert_eq!(device.tx.frames, 2);
    assert!(device.transmit(now).is_none());
    device.loopback_rx.push_back(vec![0; 60]);
    assert!(device.receive(now).is_none());
    assert_eq!(device.loopback_rx.len(), 1, "must not dequeue before reply capacity");
    device.tx.flush(generation, |_, _| Some(0));
    assert_eq!(device.tx.frames, 2);
    device.tx.flush(generation, |records, frames| {
        assert_eq!(frames, 2);
        let (first, next) = net_broker_batch_frame(records, 0).unwrap();
        let (second, end) = net_broker_batch_frame(records, next).unwrap();
        assert_eq!(records[first], [0x22; 61]);
        assert_eq!(records[second], [0x33; 61]);
        assert_eq!(end, records.len());
        Some(frames)
    });
    assert_eq!(device.tx.frames, 0);
    assert!(device.receive(now).is_some());
}

#[test]
fn deferred_tx_cannot_cross_a_dvm_session_generation() {
    let mut device = BrokerDevice::default();
    let now = SmolInstant::from_millis(0);
    device.transmit(now).unwrap().consume(61, |buf| buf.fill(0x11));
    let generation = device.tx.generation;
    device.tx.flush(generation, |_, _| Some(0));
    device.tx.flush(generation.wrapping_add(1), |_, _| panic!("stale TX submitted"));
    assert!(!device.tx.blocked);
    assert!(device.tx.records.is_empty());
}

#[test]
fn receive_batch_hands_out_records_in_order_and_drops_a_retired_generation() {
    let mut device = BrokerDevice::default();
    let mut at = 0;
    for (len, fill) in [(60_usize, 0xa1_u8), (64, 0xb2)] {
        device.rx_batch[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
        device.rx_batch[at + 4..at + 4 + len].fill(fill);
        at += net_broker_batch_record_len(len);
    }
    (device.rx_pos, device.rx_end, device.rx_left) = (0, at, 2);
    device.rx_generation = packet_batch_generation();
    let first = device.next_ring_frame().unwrap();
    assert_eq!((first.len(), device.rx_batch[first.start]), (60, 0xa1));
    device.rx_generation = packet_batch_generation().wrapping_sub(1);
    // The second frame was drawn before the session changed: it is gone,
    // and the refill that follows finds no ring on a host test.
    assert!(device.next_ring_frame().is_none());
    assert_eq!(device.rx_left, 0);
}

#[test]
fn fast_checksum_matches_smoltcp_across_ipv4_ipv6_and_odd_lengths() {
    for len in [1_usize, 7, 8, 9, 15, 20, 61, 1460] {
        let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        let mut tcp = vec![0_u8; 20 + len];
        tcp[0..2].copy_from_slice(&12345_u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80_u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[20..].copy_from_slice(&payload);
        let mut frame = vec![0_u8; 14 + 20 + tcp.len()];
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
        frame[22] = 64;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&[10, 0, 2, 15]);
        frame[30..34].copy_from_slice(&[10, 0, 2, 2]);
        frame[34..].copy_from_slice(&tcp);
        fill_tx_frame_checksum(&mut frame);
        assert!(verify_rx_frame_checksum(&frame));
        let ip = Ipv4Packet::new_checked(&frame[14..]).unwrap();
        assert!(ip.verify_checksum());
        let tcp_pkt = smoltcp::wire::TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp_pkt.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));

        let mut corrupt = frame.clone();
        corrupt[14 + 20 + 20] ^= 0x01;
        assert!(!verify_rx_frame_checksum(&corrupt));

        let mut v6 = vec![0_u8; 14 + 40 + tcp.len()];
        v6[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
        v6[14] = 0x60;
        v6[18..20].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
        v6[20] = 6;
        v6[21] = 64;
        v6[22..38].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6[38..54].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6[54..].copy_from_slice(&tcp);
        fill_tx_frame_checksum(&mut v6);
        assert!(verify_rx_frame_checksum(&v6));
        let ip6 = Ipv6Packet::new_checked(&v6[14..]).unwrap();
        let tcp6 = smoltcp::wire::TcpPacket::new_checked(ip6.payload()).unwrap();
        assert!(tcp6.verify_checksum(&ip6.src_addr().into(), &ip6.dst_addr().into()));
    }
}

#[test]
fn broker_device_coalesces_external_tcp_segments_and_reflects_loopback() {
    use rustos_user_abi::syscall::{NetBrokerTxRecord, net_broker_tx_batch_record};
    let mut device = BrokerDevice::default();
    device.tx.gso_enabled = true;
    let now = SmolInstant::from_millis(0);
    let emit_tcp = |dev: &mut BrokerDevice, dst_ip: [u8; 4], seq: u32, fill: u8| {
        let token = dev.transmit(now).unwrap();
        token.consume(54 + 1460, |frame| {
            frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
            frame[14] = 0x45;
            frame[16..18].copy_from_slice(&((20 + 20 + 1460) as u16).to_be_bytes());
            frame[20..22].copy_from_slice(&0x4000_u16.to_be_bytes());
            frame[22] = 64;
            frame[23] = 6;
            frame[26..30].copy_from_slice(&QEMU_USERNET_ADDR.octets());
            frame[30..34].copy_from_slice(&dst_ip);
            frame[34..36].copy_from_slice(&50000_u16.to_be_bytes());
            frame[36..38].copy_from_slice(&80_u16.to_be_bytes());
            frame[38..42].copy_from_slice(&seq.to_be_bytes());
            frame[46] = 0x50;
            frame[47] = 0x10;
            frame[54..].fill(fill);
        });
    };
    emit_tcp(&mut device, [93, 184, 216, 34], 1000, 0x11);
    emit_tcp(&mut device, QEMU_USERNET_ADDR.octets(), 2460, 0x99);
    emit_tcp(&mut device, [93, 184, 216, 34], 2460, 0x22);
    assert_eq!(device.loopback_rx.len(), 1);
    assert!(device.loopback_rx[0][54..].iter().all(|&b| b == 0x99));
    let generation = device.tx.generation;
    device.tx.flush(generation, |records, frames| {
        assert_eq!(frames, 1);
        let (rec, end) = net_broker_tx_batch_record(records, 0).unwrap();
        assert_eq!(end, records.len());
        assert!(matches!(rec, NetBrokerTxRecord::Gso { ref frame, .. } if frame.len() == 54 + 2 * 1460));
        Some(1)
    });
}
