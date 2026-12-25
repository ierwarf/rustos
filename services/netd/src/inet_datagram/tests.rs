//! Unit tests for `netd::inet_datagram`.
use super::*;

pub(crate) fn staged_socket(icmp_socket: bool) -> InetSocket {
    let mut sockets = SocketSet::new(Vec::new());
    let transport = if icmp_socket {
        let rx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 1], vec![0; 128]);
        let tx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 1], vec![0; 128]);
        InetTransport::Icmp(sockets.add(icmp::Socket::new(rx, tx)))
    } else {
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; 128]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; 128]);
        InetTransport::Udp(sockets.add(udp::Socket::new(rx, tx)))
    };
    let source = IpEndpoint::new(IpAddress::Ipv4(QEMU_USERNET_GATEWAY), 53);
    InetSocket {
        domain: linux_abi::AF_INET,
        refs: 1,
        options: SocketOptions::default(),
        transport,
        listening: false,
        local: None,
        peer: Some(source),
        received: Some(ReceivedPacket {
            source,
            bytes: vec![0; 40],
        }),
        errors: None,
        connect_deadline: None,
        connect_started: None,
        connect_budget: None,
        flow_keys: Vec::new(),
        port_registered: false,
    }
}

#[test]
fn privileged_udp_binding_requires_authority_not_a_bootstrap_uid_stamp() {
    assert_eq!(admit_unprivileged_udp_bind(0), Ok(()));
    assert_eq!(admit_unprivileged_udp_bind(53), Err(libc::EACCES));
    assert_eq!(admit_unprivileged_udp_bind(1023), Err(libc::EACCES));
    assert_eq!(admit_unprivileged_udp_bind(1024), Ok(()));
}

#[test]
fn connected_readiness_filter_rejects_foreign_peers_and_non_echo_icmp() {
    for is_icmp in [false, true] {
        let socket = staged_socket(is_icmp);
        let packet = socket.received.as_ref().unwrap();
        assert!(eligible(&socket, packet.source, &packet.bytes));
        let foreign = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 53);
        assert!(!eligible(&socket, foreign, &packet.bytes));
        if is_icmp {
            assert!(!eligible(&socket, packet.source, &[3; 40]));
        }
    }
}

#[test]
fn udp_and_icmp_peek_preserve_packets_but_zero_capacity_recv_consumes() {
    for is_icmp in [false, true] {
        let mut socket = staged_socket(is_icmp);
        let mut response = NetdIpcResponse::default();
        assert_eq!(
            receive_staged(&mut socket, &mut response, 40, libc::MSG_PEEK as u64),
            0
        );
        assert_eq!(response.value, 40);
        assert!(socket.received.is_some());
        assert_eq!(receive_staged(&mut socket, &mut response, 0, 0), 0);
        assert_eq!(response.value, 0);
        assert!(socket.received.is_none());
        assert_eq!(
            receive_staged(&mut socket, &mut response, 40, 0),
            libc::EAGAIN
        );
    }
}

#[test]
fn sockaddr_round_trip_preserves_network_order_and_rejects_wrong_family() {
    let endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 3)), 53);
    let mut bytes = encode_address(endpoint);
    assert_eq!(bytes[2..4], [0, 53]);
    assert_eq!(decode_address(&bytes), Ok(endpoint));
    bytes[0] = libc::AF_INET6 as u8;
    assert_eq!(decode_address(&bytes), Err(libc::EAFNOSUPPORT));
    assert_eq!(decode_address(&bytes[..15]), Err(libc::EINVAL));
}

#[test]
fn ping_socket_rewrites_identifier_and_checksum_and_rejects_raw_icmp() {
    let mut bytes = [0x5a; 24];
    bytes[0] = 8;
    bytes[1] = 0;
    let packet = echo_request(&bytes, 0x1234).unwrap();
    assert_eq!(packet[4..6], [0x12, 0x34]);
    assert!(Icmpv4Packet::new_checked(&packet)
        .unwrap()
        .verify_checksum());
    bytes[0] = 3;
    assert_eq!(echo_request(&bytes, 1), Err(libc::EINVAL));
    assert_eq!(echo_request(&[8, 0], 1), Err(libc::EINVAL));
}

#[test]
fn datagram_truncation_reports_original_length_only_when_requested() {
    let source = IpEndpoint::new(IpAddress::Ipv4(QEMU_USERNET_GATEWAY), 53);
    for flags in [0, libc::MSG_TRUNC as u64] {
        let mut response = NetdIpcResponse::default();
        assert_eq!(
            encode_received(&mut response, b"hello", source, linux_abi::AF_INET, 2, flags),
            0
        );
        let message =
            netd_message::decode(&response.payload[..response.payload_len as usize]).unwrap();
        assert_eq!(message.data, b"he");
        assert_eq!(message.flags, libc::MSG_TRUNC as u32);
        assert_eq!(response.value, if flags == 0 { 2 } else { 5 });
    }
    let mut response = NetdIpcResponse::default();
    assert_eq!(encode_received(&mut response, b"", source, linux_abi::AF_INET, 0, 0), 0);
    assert_eq!(response.value, 0);
    assert_eq!(
        response.payload_len as usize,
        netd_message::HEADER_SIZE + 16
    );
}
