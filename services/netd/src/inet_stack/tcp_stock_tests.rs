//! Stock recycling tests for `netd::inet_stack::tcp_stock`.
use super::*;

#[test]
fn stocked_and_synchronous_sockets_are_identical_fresh_closed_sockets() {
    // The first take may build synchronously; later ones may be stocked.
    for _ in 0..(tcp_stock::TARGET + 3) {
        let socket = tcp_stock::take();
        assert_eq!(socket.state(), tcp::State::Closed);
        assert_eq!(socket.recv_capacity(), INET_TCP_RX_BUFFER_CAPACITY);
        assert_eq!(socket.send_capacity(), INET_TCP_TX_BUFFER_CAPACITY);
        assert!(!socket.is_open());
    }
}

#[test]
fn unused_listener_socket_recycles_cleanly_to_closed_defaults() {
    let mut socket = tcp_stock::take();
    socket.set_nagle_enabled(false);
    socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
    socket.set_hop_limit(Some(42));
    socket
        .listen(smoltcp::wire::IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::LOCALHOST)),
            port: 12345,
        })
        .unwrap();
    assert_eq!(socket.state(), tcp::State::Listen);
    tcp_stock::recycle_unused_listener(&mut socket);
    assert_eq!(socket.state(), tcp::State::Closed);
    assert!(!socket.is_open());
    assert!(socket.nagle_enabled());
    assert_eq!(socket.keep_alive(), None);
    assert_eq!(socket.hop_limit(), None);
    assert_eq!(socket.ack_delay(), None);
    assert_eq!(socket.timeout(), None);
    assert_eq!(socket.local_endpoint(), None);
    assert_eq!(socket.remote_endpoint(), None);
    tcp_stock::put_closed(socket);
}
