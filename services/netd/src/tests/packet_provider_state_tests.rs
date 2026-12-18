use super::{
    packet_provider_state_from_wire, poll_turn_changes_readiness, settle_socket_publication_at,
    start_inet_socket_provider_at, NetdIpcRequest, PacketProviderState, PollIngressSingleResult,
    PollResult, PACKET_POLLING_ONLY_CADENCE, NET_BROKER_PACKET_STATUS_ACTIVE,
    NET_BROKER_PACKET_STATUS_AWAITING_AUTHENTICATED_CONTROL, NET_BROKER_PACKET_STATUS_UNAVAILABLE,
};

#[test]
fn tcp_and_udp_create_admit_without_a_packet_lease_but_keep_the_deadline() {
    use rustos_user_abi::linux as abi;
    use super::admit_inet_create;
    for (domain, kind, protocol) in [
        (abi::AF_INET, abi::SOCK_STREAM, 0),
        (abi::AF_INET6, abi::SOCK_STREAM, 6),
        (abi::AF_INET, abi::SOCK_DGRAM, 17),
        (abi::AF_INET6, abi::SOCK_DGRAM, 0),
    ] {
        let request = NetdIpcRequest {
            arg0: domain, arg1: kind, arg2: protocol, deadline_ns: 100,
            ..NetdIpcRequest::default()
        };
        let never_wait = |_: &NetdIpcRequest| panic!("logical socket attempted to wait for DVM");
        assert_eq!(admit_inet_create(&request, || 99, never_wait), Ok(()));
        assert_eq!(admit_inet_create(&request, || 100, never_wait), Err(libc::ETIMEDOUT));
    }
    let icmp = NetdIpcRequest {
        arg0: abi::AF_INET, arg1: abi::SOCK_DGRAM, arg2: 1, deadline_ns: 100,
        ..NetdIpcRequest::default()
    };
    assert_eq!(admit_inet_create(&icmp, || 99, |_| Err(libc::ENODEV)), Err(libc::ENODEV));
    assert_eq!(admit_inet_create(&icmp, || 100, |_| Ok(())), Err(libc::ETIMEDOUT));
    let invalid_shape = NetdIpcRequest { arg2: 255, ..icmp };
    assert_eq!(
        admit_inet_create(&invalid_shape, || 99, |_| panic!("unsupported protocol initialized")),
        Err(libc::EPROTONOSUPPORT),
    );
}

#[test]
fn inet_readiness_poll_is_bounded_without_one_millisecond_churn() {
    assert_eq!(PACKET_POLLING_ONLY_CADENCE.as_millis(), 10);
}

#[test]
fn rejected_prepared_inet_publication_discards_the_unpublished_token_once() {
    let attempts = std::cell::Cell::new(0_u8);
    let discards = std::cell::Cell::new(0_u8);
    assert_eq!(
        settle_socket_publication_at(
            &NetdIpcRequest{deadline_ns:2,..NetdIpcRequest::default()},1,
            71,
            || {
                attempts.set(attempts.get() + 1);
                Err(libc::EPIPE)
            },
            |token| {
                assert_eq!(token, 71);
                discards.set(discards.get() + 1);
            },
        ),
        Err(libc::EPIPE)
    );
    assert_eq!(attempts.get(), 1);
    assert_eq!(discards.get(), 1);

    assert_eq!(
        settle_socket_publication_at(&NetdIpcRequest{deadline_ns:2,..NetdIpcRequest::default()},1,72, || Ok(()), |_| { discards.set(discards.get() + 1) }),
        Ok(())
    );
    assert_eq!(discards.get(), 1, "a bound reply owns subsequent cleanup");
}

#[test]
fn inet_provider_start_deadline_and_token_gate_precede_the_start_closure() {
    // MUTATION-ANCHOR: the closure models `InetStack::add_tcp_socket`; a
    // request must pass both under-lock admission gates before it can
    // mutate provider socket state.
    let starts = std::cell::Cell::new(0_u8);
    let expired = NetdIpcRequest {
        deadline_ns: 100,
        ..NetdIpcRequest::default()
    };
    assert_eq!(
        start_inet_socket_provider_at(&expired, 100, true, || {
            starts.set(starts.get() + 1);
            Ok(1_u8)
        }),
        Err(libc::ETIMEDOUT)
    );
    assert_eq!(starts.get(), 0);

    let live = NetdIpcRequest {
        deadline_ns: 101,
        ..NetdIpcRequest::default()
    };
    assert_eq!(
        start_inet_socket_provider_at(&live, 100, false, || {
            starts.set(starts.get() + 1);
            Ok(2_u8)
        }),
        Err(libc::EAGAIN)
    );
    assert_eq!(starts.get(), 0);

    assert_eq!(
        start_inet_socket_provider_at(&live, 100, true, || {
            starts.set(starts.get() + 1);
            Ok(3_u8)
        }),
        Ok(3)
    );
    assert_eq!(starts.get(), 1);
}

#[test]
fn inet_ingress_publishes_only_socket_state_transitions() {
    assert!(poll_turn_changes_readiness(
        PollIngressSingleResult::SocketStateChanged,
        PollResult::None,
    ));
    assert!(poll_turn_changes_readiness(
        PollIngressSingleResult::PacketProcessed,
        PollResult::SocketStateChanged,
    ));
    assert!(!poll_turn_changes_readiness(
        PollIngressSingleResult::PacketProcessed,
        PollResult::None,
    ));
}

#[test]
fn packet_provider_wire_states_are_explicit_and_fail_closed() {
    assert_eq!(
        packet_provider_state_from_wire(NET_BROKER_PACKET_STATUS_UNAVAILABLE),
        Ok(PacketProviderState::Unavailable)
    );
    assert_eq!(
        packet_provider_state_from_wire(NET_BROKER_PACKET_STATUS_AWAITING_AUTHENTICATED_CONTROL),
        Ok(PacketProviderState::AwaitingAuthenticatedControl)
    );
    assert_eq!(
        packet_provider_state_from_wire(NET_BROKER_PACKET_STATUS_ACTIVE),
        Ok(PacketProviderState::Active)
    );
    assert_eq!(packet_provider_state_from_wire(99), Err(libc::EPROTO));
}

#[test]
fn receive_mode_wire_is_closed_and_unknown_values_are_refused() {
    use super::packet_provider::{packet_receive_mode_from_wire, PacketReceiveMode};
    use rustos_user_abi::syscall::{
        NET_BROKER_PACKET_RX_MODE_DOORBELL, NET_BROKER_PACKET_RX_MODE_POLLING_ONLY,
    };
    assert_eq!(packet_receive_mode_from_wire(NET_BROKER_PACKET_RX_MODE_DOORBELL), Ok(PacketReceiveMode::Doorbell));
    assert_eq!(packet_receive_mode_from_wire(NET_BROKER_PACKET_RX_MODE_POLLING_ONLY), Ok(PacketReceiveMode::PollingOnly));
    for bad in [0, 3, u64::MAX] {
        assert_eq!(packet_receive_mode_from_wire(bad), Err(libc::EPROTO));
    }
}
