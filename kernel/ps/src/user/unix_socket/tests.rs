//! Unit and race-interleaving tests for `unix_socket`.
//!
//! - **Owner:** `kernel-ps` test suite (compiled only under `#[cfg(test)]`).
//! - **Boundary:** Exercises `UnixSocketHandle`, `PageLease`, and `connect_test_hook`.
//! - **Lifecycle:** Runs solely under `#[cfg(test)]`.
//! - **Concurrency:** Uses deterministic hooks for connect/close interleavings.
//! - **Failure:** Assertions fail loudly on protocol/accounting drift.
//! - **Forbidden:** Never compiled into production kernels.
//! - **Evidence:** `cargo test -p kernel-ps unix_socket`.

use super::*;
use crate::user::eventfd::EventFdHandle;
use crate::user::handles::KernelHandle;
use crate::user::local_wait;
use crate::user::local_wait::LocalReadiness;
use kernel_mm::api::charge;

fn test_creds(pid: i32) -> SocketCredentials {
    SocketCredentials::new(pid, 1000, 1000)
}

fn readiness(sock: &UnixSocketHandle) -> LocalReadiness {
    local_wait::readiness_of(sock.token_id()).expect("live socket readiness")
}

#[test]
fn socketpair_stream_dgram_and_seqpacket_exchange_data() {
    let creds = test_creds(42);

    // Stream
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::Stream, false, creds, None).unwrap();
    let sent = a.try_send(b"hello ", Vec::new(), creds, None).unwrap();
    assert_eq!(sent.bytes, 6);
    assert_eq!(sent.wake.unwrap().token, b.token_id());
    a.try_send(b"world", Vec::new(), creds, None).unwrap();
    assert_eq!(b.bytes_available(), 11);
    let msg = b.try_recv(64, false).unwrap();
    assert_eq!(msg.data, b"hello world");
    assert_eq!(b.bytes_available(), 0);
    let _ = a.release_descriptor_reference();
    let _ = b.release_descriptor_reference();

    // Dgram
    let (da, db) = UnixSocketHandle::new_pair(UnixSocketType::Dgram, false, creds, None).unwrap();
    da.try_send(b"first", Vec::new(), creds, None).unwrap();
    da.try_send(b"second", Vec::new(), creds, None).unwrap();
    assert_eq!(db.bytes_available(), 5);
    let m1 = db.try_recv(3, false).unwrap();
    assert_eq!(m1.data, b"fir");
    assert_eq!(m1.original_len, 5);
    let m2 = db.try_recv(64, false).unwrap();
    assert_eq!(m2.data, b"second");
    let _ = da.release_descriptor_reference();
    let _ = db.release_descriptor_reference();

    // SeqPacket
    let (sa, sb) = UnixSocketHandle::new_pair(UnixSocketType::SeqPacket, false, creds, None).unwrap();
    sa.try_send(b"pkt1", Vec::new(), creds, None).unwrap();
    sa.try_send(b"pkt22", Vec::new(), creds, None).unwrap();
    let p1 = sb.try_recv(64, false).unwrap();
    assert_eq!(p1.data, b"pkt1");
    let p2 = sb.try_recv(2, false).unwrap();
    assert_eq!(p2.data, b"pk");
    assert_eq!(p2.original_len, 5);
    let _ = sa.release_descriptor_reference();
    let _ = sb.release_descriptor_reference();
}

#[test]
fn abstract_bind_listen_connect_accept_and_peercred() {
    let server_creds = test_creds(101);
    let client_creds = test_creds(202);
    let name = b"rustos-test-abstract-unix".to_vec();
    let addr = UnixAddress::Abstract(name.clone());
    let key = UnixNamespaceKey::Abstract(name);

    let listener = UnixSocketHandle::new(UnixSocketType::Stream, false, server_creds, None).unwrap();
    listener.bind(addr.clone(), key.clone()).unwrap();
    assert_eq!(listener.sock_name(), addr);
    listener.listen(8).unwrap();
    assert!(listener.is_listening());

    // Duplicate bind fails with AddressInUse.
    let dup = UnixSocketHandle::new(UnixSocketType::Stream, false, server_creds, None).unwrap();
    assert_eq!(dup.bind(addr.clone(), key.clone()), Err(UnixSocketError::AddressInUse));
    let _ = dup.release_descriptor_reference();

    let client = UnixSocketHandle::new(UnixSocketType::Stream, false, client_creds, None).unwrap();
    let wake = client.connect(&key, client_creds).unwrap();
    assert_eq!(wake.unwrap().token, listener.token_id());
    assert_eq!(readiness(&listener).events & linux_abi::EPOLLIN, linux_abi::EPOLLIN);

    let (accepted, _, _) = listener.try_accept(false).unwrap();
    assert_eq!(accepted.peer_credentials(), client_creds);
    assert_eq!(client.peer_credentials(), server_creds);
    assert_eq!(client.peer_name().unwrap(), addr);

    client.try_send(b"ping", Vec::new(), client_creds, None).unwrap();
    assert_eq!(accepted.try_recv(16, false).unwrap().data, b"ping");

    let _ = client.release_descriptor_reference();
    let _ = accepted.release_descriptor_reference();
    let _ = listener.release_descriptor_reference();
}

#[test]
fn scm_rights_delivery_and_unread_cleanup_on_close() {
    let creds = test_creds(77);
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::Stream, false, creds, None).unwrap();
    let efd = EventFdHandle::new(9, false, false).unwrap();
    assert!(efd.try_acquire_descriptor_reference());
    let passed = PassedHandle::new_with_rights(
        KernelHandle::EventFd(efd.clone()),
        0,
        KernelHandle::EventFd(efd.clone()).default_rights(0),
    );
    a.try_send(b"x", alloc::vec![passed], creds, None).unwrap();
    let received = b.try_recv(16, false).unwrap();
    assert_eq!(received.data, b"x");
    assert_eq!(received.rights.len(), 1);
    assert!(matches!(received.rights[0].handle(), KernelHandle::EventFd(_)));
    let _ = efd.release_descriptor_reference();

    // Now send another handle and close receiver without reading: must be drained.
    assert!(efd.try_acquire_descriptor_reference());
    let unread = PassedHandle::new_with_rights(
        KernelHandle::EventFd(efd.clone()),
        0,
        KernelHandle::EventFd(efd.clone()).default_rights(0),
    );
    a.try_send(b"y", alloc::vec![unread], creds, None).unwrap();
    let (rel_b, drained) = b.release_descriptor_reference();
    assert!(rel_b.last);
    assert_eq!(drained.len(), 1);
    assert!(matches!(drained[0].handle(), KernelHandle::EventFd(_)));
    assert!(!efd.release_descriptor_reference().last);
    assert!(efd.release_descriptor_reference().last);
    let _ = a.release_descriptor_reference();
}

#[test]
fn shutdown_and_close_report_epollhup_epipe_and_distinct_edge_generations() {
    let creds = test_creds(55);
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::Stream, false, creds, None).unwrap();
    let before = readiness(&b);
    assert_eq!(before.events, linux_abi::EPOLLOUT);

    a.try_send(b"ab", Vec::new(), creds, None).unwrap();
    let after_send = readiness(&b);
    assert!(after_send.in_generation > before.in_generation);
    assert_eq!(after_send.out_generation, before.out_generation);

    let _ = b.try_recv(1, false).unwrap();
    let after_recv_a = readiness(&a);
    assert!(after_recv_a.out_generation > 1);

    // Shutdown write on `a` -> `b` sees EPOLLRDHUP and EOF after draining.
    let wakes = a.shutdown(linux_abi::SHUT_WR).unwrap();
    assert!(wakes[1].is_some());
    assert_ne!(readiness(&b).events & linux_abi::EPOLLRDHUP, 0);
    assert_eq!(b.try_recv(16, false).unwrap().data, b"b");
    assert_eq!(b.try_recv(16, false).unwrap().data, b"");

    // Writing on `a` after SHUT_WR fails with BrokenPipe.
    let err = a.try_send(b"z", Vec::new(), creds, None).unwrap_err();
    assert_eq!(err.0, UnixSocketError::BrokenPipe);

    // Closing `b` sets EPOLLHUP on `a`.
    let (rel_b, _) = b.release_descriptor_reference();
    assert!(rel_b.wake.is_some());
    assert_ne!(readiness(&a).events & linux_abi::EPOLLHUP, 0);
    let _ = a.release_descriptor_reference();
}

// Charge groups are process-wide statics; 36..=49 are reserved for these
// tests, one fresh group per call.
static NEXT_GROUP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(36);

fn limited_group(_hint: usize, pages: u64) -> usize {
    let index = NEXT_GROUP.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    assert!(index <= 49, "socket test charge groups exhausted");
    charge::init_group(index, None);
    charge::set_limit(index, pages);
    assert_eq!(charge::usage(index), 0);
    index
}

#[test]
fn socketpair_charge_is_refused_atomically_and_refunded_once() {
    let creds = test_creds(1);
    let g = limited_group(45, 3);
    // Two endpoints cost 2 pages: fits; a second pair does not.
    let (a, b) =
        UnixSocketHandle::new_pair(UnixSocketType::SeqPacket, false, creds, Some(g)).unwrap();
    assert_eq!(charge::usage(g), 2 * UNIX_SOCKET_OBJECT_PAGES);
    assert_eq!(
        UnixSocketHandle::new_pair(UnixSocketType::Stream, false, creds, Some(g)).err(),
        Some(UnixSocketError::TooManyObjects)
    );
    assert_eq!(charge::usage(g), 2, "a refused pair leaves no partial charge");
    assert_eq!(
        UnixSocketHandle::new_pair(UnixSocketType::Dgram, false, creds, Some(g)).err(),
        Some(UnixSocketError::TooManyObjects)
    );
    assert_eq!(charge::usage(g), 2);
    let c = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, Some(g)).unwrap();
    assert_eq!(charge::usage(g), 3);
    assert_eq!(
        UnixSocketHandle::new(UnixSocketType::Stream, false, creds, Some(g)).err(),
        Some(UnixSocketError::TooManyObjects)
    );
    for h in [&a, &b, &c] {
        let (rel, _) = h.release_descriptor_reference();
        assert!(rel.last);
    }
    drop((a, b, c));
    assert_eq!(charge::usage(g), 0, "every socket page is refunded exactly once");
    assert_eq!(charge::retainers(g), 0);
}

#[test]
fn owned_send_moves_only_a_complete_chunk_and_large_buffers_are_not_retained() {
    let mut peer = UnixChannelSide::new(1, test_creds(2), false, UNIX_DEFAULT_BUF_SIZE);
    let mut slot = Some(alloc::vec![7; 8192]);
    let original = slot.as_ref().unwrap().as_ptr();
    let first = SendBuffer::Owned(&mut slot).into_chunk(100, &mut peer).unwrap();
    assert_eq!(first, [7; 100]);
    assert_eq!(slot.as_ref().unwrap().as_ptr(), original);
    peer.recycle_buffer(first);
    let queued = SendBuffer::Owned(&mut slot).into_chunk(8192, &mut peer).unwrap();
    assert_eq!(queued.as_ptr(), original);
    assert!(slot.is_none());
    peer.recycle_buffer(queued);
    assert!(peer.spare_buf.take().unwrap().capacity() <= UNIX_SPARE_BYTES);
    peer.recycle_buffer(alloc::vec![0; 8192]);
    assert!(peer.spare_buf.is_none());
}

#[test]
fn queued_bytes_are_charged_to_the_sender_and_refunded_on_every_exit() {
    let creds = test_creds(2);
    let g = limited_group(46, 1_000);
    for ty in [UnixSocketType::Stream, UnixSocketType::SeqPacket, UnixSocketType::Dgram] {
        let (a, b) = UnixSocketHandle::new_pair(ty, true, creds, Some(g)).unwrap();
        let base = charge::usage(g);
        a.try_send(&[7_u8; 5000], Vec::new(), creds, None).unwrap();
        assert_eq!(charge::usage(g), base + 2, "{ty:?}: 5000 bytes are two pages");
        // Dequeue refunds.
        let got = b.try_recv(8192, false).unwrap();
        assert_eq!(got.data.len(), 5000);
        drop(got);
        assert_eq!(charge::usage(g), base, "{ty:?}: receive refunds");
        // Close with unread data refunds.
        a.try_send(b"unread", Vec::new(), creds, None).unwrap();
        assert_eq!(charge::usage(g), base + 1);
        let _ = b.release_descriptor_reference();
        let _ = a.release_descriptor_reference();
        drop((a, b));
        assert_eq!(charge::usage(g), 0, "{ty:?}: teardown refunds");
    }
    assert_eq!(charge::retainers(g), 0);
}

#[test]
fn send_over_the_limit_is_enobufs_class_and_loses_no_charge_or_rights() {
    let creds = test_creds(3);
    let g = limited_group(47, 4);
    for ty in [UnixSocketType::SeqPacket, UnixSocketType::Dgram, UnixSocketType::Stream] {
        let (a, b) = UnixSocketHandle::new_pair(ty, true, creds, Some(g)).unwrap();
        let used = charge::usage(g);
        assert_eq!(used, 2);
        let efd = EventFdHandle::new(1, false, false).unwrap();
        assert!(efd.try_acquire_descriptor_reference());
        let passed = PassedHandle::new_with_rights(
            KernelHandle::EventFd(efd.clone()),
            0,
            KernelHandle::EventFd(efd.clone()).default_rights(0),
        );
        // 3 pages needed, only 2 left.
        let err = a
            .try_send(&[1_u8; 3 * 4096], alloc::vec![passed], creds, None)
            .unwrap_err();
        assert_eq!(err.0, UnixSocketError::NoBufferSpace, "{ty:?}");
        assert_eq!(err.1.len(), 1, "the refused send hands the rights back");
        assert_eq!(charge::usage(g), used, "{ty:?}: refusal charges nothing");
        drop(err);
        assert!(!efd.release_descriptor_reference().last);
        assert!(efd.release_descriptor_reference().last);
        let _ = a.release_descriptor_reference();
        let _ = b.release_descriptor_reference();
        drop((a, b));
        assert_eq!(charge::usage(g), 0);
    }
}

#[test]
fn small_stream_writes_coalesce_and_bill_by_bytes() {
    let creds = test_creds(4);
    let g = limited_group(48, 100);
    let (a, b) =
        UnixSocketHandle::new_pair(UnixSocketType::Stream, true, creds, Some(g)).unwrap();
    let base = charge::usage(g);
    for _ in 0..3000 {
        a.try_send(b"x", Vec::new(), creds, None).unwrap();
    }
    assert_eq!(charge::usage(g), base + 1, "3000 one-byte writes share one page");
    a.try_send(&[0_u8; 4000], Vec::new(), creds, None).unwrap();
    assert_eq!(charge::usage(g), base + 2, "the tail chunk grows to 7000 bytes");
    assert_eq!(b.bytes_available(), 7000);
    // A refused growth leaves bytes and charge untouched.
    let tight = limited_group(49, 3);
    let (c, d) =
        UnixSocketHandle::new_pair(UnixSocketType::Stream, true, creds, Some(tight)).unwrap();
    c.try_send(&[0_u8; 4096], Vec::new(), creds, None).unwrap();
    let before = charge::usage(tight);
    assert_eq!(before, 3);
    let err = c.try_send(b"y", Vec::new(), creds, None).unwrap_err();
    assert_eq!(err.0, UnixSocketError::NoBufferSpace);
    assert_eq!(charge::usage(tight), before);
    assert_eq!(d.bytes_available(), 4096);
    assert_eq!(d.try_recv(8192, false).unwrap().data.len(), 4096);
    assert_eq!(charge::usage(tight), 2, "only the object pages remain");
    for h in [&a, &b, &c, &d] {
        let _ = h.release_descriptor_reference();
    }
    drop((a, b, c, d));
    assert_eq!(charge::usage(g), 0);
    assert_eq!(charge::usage(tight), 0);
}

#[test]
fn connect_accept_charges_connector_and_unaccepted_socket_is_refunded() {
    let creds = test_creds(5);
    let g = limited_group(45, 100);
    let name = b"rustos-test-charge-accept".to_vec();
    let key = UnixNamespaceKey::Abstract(name.clone());
    let listener = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, None).unwrap();
    listener.bind(UnixAddress::Abstract(name), key.clone()).unwrap();
    listener.listen(4).unwrap();
    let client = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, Some(g)).unwrap();
    assert_eq!(charge::usage(g), 1);
    client.connect(&key, creds).unwrap();
    assert_eq!(charge::usage(g), 2, "the accepted-side socket bills the connector");
    let _ = client.release_descriptor_reference();
    // Listener closes with the connection still unaccepted: drained handle
    // is released by the caller, which refunds the page.
    let (rel, drained) = listener.release_descriptor_reference();
    assert!(rel.last);
    assert_eq!(drained.len(), 1);
    drop(drained);
    drop((client, listener));
    assert_eq!(charge::usage(g), 0);

    // A refused accepted-side charge fails connect and leaves the client unconnected.
    let g2 = limited_group(46, 1);
    let name2 = b"rustos-test-charge-accept-2".to_vec();
    let key2 = UnixNamespaceKey::Abstract(name2.clone());
    let l2 = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, None).unwrap();
    l2.bind(UnixAddress::Abstract(name2), key2.clone()).unwrap();
    l2.listen(4).unwrap();
    let c2 = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, Some(g2)).unwrap();
    assert_eq!(c2.connect(&key2, creds), Err(UnixSocketError::TooManyObjects));
    assert_eq!(charge::usage(g2), 1);
    assert!(!l2.is_listening() || l2.try_accept(true).is_err());
    let _ = c2.release_descriptor_reference();
    let _ = l2.release_descriptor_reference();
    drop((c2, l2));
    assert_eq!(charge::usage(g2), 0);
}

#[test]
fn full_dgram_receiver_blocks_the_sender_on_the_receivers_token() {
    let creds = test_creds(9);
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::Dgram, true, creds, None).unwrap();
    let mut last = None;
    for _ in 0..=UNIX_MAX_QUEUED_MESSAGES {
        match a.try_send(b"", Vec::new(), creds, None) {
            Ok(_) => {}
            Err((err, _)) => {
                last = Some(err);
                break;
            }
        }
    }
    let Some(UnixSocketError::PeerWouldBlock { token, generation }) = last else {
        panic!("a full receiver must report PeerWouldBlock, got {last:?}");
    };
    assert_eq!(token, b.token_id(), "wait on the receiver, whose recv publishes the wake");
    assert_eq!(readiness(&b).generation, generation);
    let msg = b.try_recv(16, false).unwrap();
    let wake = msg.wake.expect("a dgram recv publishes a wake");
    assert_eq!(wake.token, token);
    assert!(wake.generation > generation, "the blocked sender's observation is stale");
    let _ = a.release_descriptor_reference();
    let _ = b.release_descriptor_reference();
}

#[test]
fn shutdown_readiness_matches_unix_poll_for_each_direction() {
    let creds = test_creds(8);
    let new_pair = || {
        UnixSocketHandle::new_pair(UnixSocketType::Stream, false, creds, None).unwrap()
    };
    let in_rdhup = linux_abi::EPOLLIN | linux_abi::EPOLLRDHUP;
    // Local SHUT_RD: RDHUP|IN (Linux RCV_SHUTDOWN), writable, not HUP.
    let (a, b) = new_pair();
    a.shutdown(linux_abi::SHUT_RD).unwrap();
    assert_eq!(readiness(&a).events, in_rdhup | linux_abi::EPOLLOUT);
    // The peer's send direction is shut: a write fails at once, so it
    // is reported writable and not hung up.
    assert_eq!(readiness(&b).events, linux_abi::EPOLLOUT);
    assert!(matches!(
        b.try_send(b"x", Vec::new(), creds, None),
        Err((UnixSocketError::BrokenPipe, _))
    ));
    // Local SHUT_WR keeps EPOLLOUT (the write returns EPIPE, never blocks).
    let (c, d) = new_pair();
    c.shutdown(linux_abi::SHUT_WR).unwrap();
    assert_eq!(readiness(&c).events, linux_abi::EPOLLOUT);
    assert_eq!(readiness(&d).events, in_rdhup | linux_abi::EPOLLOUT);
    // Both directions shut by the peer (no close): both ends hang up.
    let (e, f) = new_pair();
    e.shutdown(linux_abi::SHUT_RDWR).unwrap();
    let hup = in_rdhup | linux_abi::EPOLLHUP | linux_abi::EPOLLOUT;
    assert_eq!(readiness(&e).events, hup);
    assert_eq!(readiness(&f).events, hup);
    // The peer shutting only its write side after we shut ours also hangs up.
    let (g, h) = new_pair();
    g.shutdown(linux_abi::SHUT_WR).unwrap();
    h.shutdown(linux_abi::SHUT_WR).unwrap();
    assert_eq!(readiness(&g).events, hup);
    for x in [a, b, c, d, e, f, g, h] {
        let _ = x.release_descriptor_reference();
    }
}

#[test]
fn connect_that_loses_the_client_race_leaves_no_orphan_accept_entry() {
    let creds = test_creds(7);
    let g = limited_group(45, 100);
    let key_a = UnixNamespaceKey::Abstract(b"rustos-test-race-a".to_vec());
    let key_b = UnixNamespaceKey::Abstract(b"rustos-test-race-b".to_vec());
    let mk_listener = |key: &UnixNamespaceKey, name: &[u8]| {
        let l = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, None).unwrap();
        l.bind(UnixAddress::Abstract(name.to_vec()), key.clone()).unwrap();
        l.listen(4).unwrap();
        l
    };
    let la = mk_listener(&key_a, b"rustos-test-race-a");
    let lb = mk_listener(&key_b, b"rustos-test-race-b");
    let client = UnixSocketHandle::new(UnixSocketType::Stream, true, creds, Some(g)).unwrap();
    // A concurrent connect on the same socket (to B) wins between the
    // accepted-side allocation and the client transition of connect(A).
    let kb = key_b.clone();
    connect_test_hook::arm(
        client.token_id(),
        alloc::boxed::Box::new(move |c| {
            c.connect(&kb, creds).unwrap();
        }),
    );
    assert_eq!(client.connect(&key_a, creds), Err(UnixSocketError::AlreadyConnected));
    assert!(
        la.try_accept(true).is_err(),
        "the losing connect must not leave an accept-queue entry on A"
    );
    assert!(lb.try_accept(true).is_ok(), "the winning connect is queued on B");
    // Only the client's own page remains: the loser's accepted socket was
    // refunded and the winner's was dropped by the accept above.
    assert_eq!(charge::usage(g), 1);
    let (rel, drained) = la.release_descriptor_reference();
    assert!(rel.last);
    assert!(drained.is_empty(), "no orphaned unaccepted socket drained at close");
    let _ = lb.release_descriptor_reference();
    let _ = client.release_descriptor_reference();
    drop((la, lb, client));
}

fn full_backlog_listener(
    name: &[u8],
    creds: SocketCredentials,
) -> (UnixSocketHandle, UnixNamespaceKey, UnixSocketHandle) {
    let key = UnixNamespaceKey::Abstract(name.to_vec());
    let l = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, None).unwrap();
    l.bind(UnixAddress::Abstract(name.to_vec()), key.clone()).unwrap();
    l.listen(1).unwrap();
    let filler = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, None).unwrap();
    filler.connect(&key, creds).unwrap();
    (l, key, filler)
}

#[test]
fn connect_to_full_backlog_waits_on_listener_and_succeeds_after_accept() {
    let creds = test_creds(8);
    let g = limited_group(0, 100);
    let (l, key, filler) = full_backlog_listener(b"rustos-test-backlog-accept", creds);
    let client = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, Some(g)).unwrap();
    assert_eq!(charge::usage(g), 1);
    let Err(UnixSocketError::PeerWouldBlock { token, generation }) =
        client.connect(&key, creds)
    else {
        panic!("a full backlog must report PeerWouldBlock on the listener token");
    };
    assert_eq!(token, l.token_id());
    // Interrupt/timeout/nonblocking all surface this error to the caller;
    // the attempt must leave no charge and the client unconnected.
    assert_eq!(charge::usage(g), 1, "failed attempt refunds the accepted-side charge");
    assert_eq!(client.peer_name(), Err(UnixSocketError::NotConnected));
    let (accepted, _, wake) = l.try_accept(true).unwrap();
    assert_eq!(wake.token, token);
    assert!(wake.generation > generation, "accept must wake blocked connectors");
    client.connect(&key, creds).unwrap();
    assert_eq!(charge::usage(g), 2);
    for h in [accepted, filler, client, l] {
        let _ = h.release_descriptor_reference();
    }
}

#[test]
fn connect_blocked_on_full_backlog_is_refused_when_listener_closes() {
    let creds = test_creds(9);
    let g = limited_group(0, 100);
    let (l, key, filler) = full_backlog_listener(b"rustos-test-backlog-close", creds);
    let client = UnixSocketHandle::new(UnixSocketType::Stream, false, creds, Some(g)).unwrap();
    let Err(UnixSocketError::PeerWouldBlock { token, generation }) =
        client.connect(&key, creds)
    else {
        panic!("expected PeerWouldBlock");
    };
    let (rel, drained) = l.release_descriptor_reference();
    let wake = rel.wake.expect("listener close must wake blocked connectors");
    assert_eq!((wake.token, wake.generation > generation), (token, true));
    drop(drained);
    assert_eq!(client.connect(&key, creds), Err(UnixSocketError::ConnectionRefused));
    assert_eq!(charge::usage(g), 1, "refused retry leaves only the client's own page");
    let _ = filler.release_descriptor_reference();
    let _ = client.release_descriptor_reference();
}

#[test]
fn zero_length_seqpacket_flood_is_bounded_without_a_group() {
    let creds = test_creds(6);
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::SeqPacket, true, creds, None).unwrap();
    let mut sent = 0;
    loop {
        match a.try_send(b"", Vec::new(), creds, None) {
            Ok(_) => sent += 1,
            Err((UnixSocketError::WouldBlock { .. }, _)) => break,
            Err(other) => panic!("unexpected {other:?}"),
        }
        assert!(sent <= UNIX_MAX_QUEUED_MESSAGES);
    }
    assert_eq!(sent, UNIX_MAX_QUEUED_MESSAGES);
    assert_eq!(readiness(&a).events & linux_abi::EPOLLOUT, 0);
    let _ = a.release_descriptor_reference();
    let _ = b.release_descriptor_reference();
}

#[test]
fn stream_zero_byte_scm_rights_followed_by_data_and_rights_preserves_both() {
    let creds = test_creds(78);
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::Stream, false, creds, None).unwrap();

    let efd1 = EventFdHandle::new(1, false, false).unwrap();
    assert!(efd1.try_acquire_descriptor_reference());
    let passed1 = PassedHandle::new_with_rights(
        KernelHandle::EventFd(efd1.clone()),
        0,
        KernelHandle::EventFd(efd1.clone()).default_rights(0),
    );

    let efd2 = EventFdHandle::new(2, false, false).unwrap();
    assert!(efd2.try_acquire_descriptor_reference());
    let passed2 = PassedHandle::new_with_rights(
        KernelHandle::EventFd(efd2.clone()),
        0,
        KernelHandle::EventFd(efd2.clone()).default_rights(0),
    );

    a.try_send(b"", alloc::vec![passed1], creds, None).unwrap();
    a.try_send(b"abc", alloc::vec![passed2], creds, None).unwrap();

    let msg1 = b.try_recv(64, false).unwrap();
    assert!(msg1.data.is_empty());
    assert_eq!(msg1.rights.len(), 1);
    assert_eq!(msg1.rights[0].handle().token().object_id(), efd1.token_id());

    let msg2 = b.try_recv(64, false).unwrap();
    assert_eq!(msg2.data, b"abc");
    assert_eq!(msg2.rights.len(), 1);
    assert_eq!(msg2.rights[0].handle().token().object_id(), efd2.token_id());

    drop(msg1);
    drop(msg2);
    assert!(!efd1.release_descriptor_reference().last);
    assert!(efd1.release_descriptor_reference().last);
    assert!(!efd2.release_descriptor_reference().last);
    assert!(efd2.release_descriptor_reference().last);
    let _ = a.release_descriptor_reference();
    let _ = b.release_descriptor_reference();
}

#[test]
fn full_dgram_receiver_close_wakes_blocked_sender() {
    let creds = test_creds(79);
    let (a, b) = UnixSocketHandle::new_pair(UnixSocketType::Dgram, true, creds, None).unwrap();
    let mut last = None;
    for _ in 0..=UNIX_MAX_QUEUED_MESSAGES {
        match a.try_send(b"", Vec::new(), creds, None) {
            Ok(_) => {}
            Err((err, _)) => {
                last = Some(err);
                break;
            }
        }
    }
    let Some(UnixSocketError::PeerWouldBlock { token, generation }) = last else {
        panic!("expected PeerWouldBlock, got {last:?}");
    };
    assert_eq!(token, b.token_id());

    let (rel, drained) = b.release_descriptor_reference();
    assert!(rel.last);
    assert!(drained.is_empty());
    let wake = rel.wake.expect("closing a dgram receiver must publish a wake");
    assert_eq!(wake.token, token);
    assert!(wake.generation > generation);

    let err = a.try_send(b"after-close", Vec::new(), creds, None).unwrap_err();
    assert_eq!(err.0, UnixSocketError::ConnectionRefused);
    let _ = a.release_descriptor_reference();
}

#[test]
fn dropped_connected_and_bound_sockets_unregister_namespace_and_close_peer() {
    let creds = test_creds(80);
    let name = b"rustos-test-drop-safety".to_vec();
    let key = UnixNamespaceKey::Abstract(name.clone());
    let listener =
        UnixSocketHandle::new(UnixSocketType::Stream, false, creds, None).unwrap();
    let listener_token = listener.token_id();
    listener
        .bind(UnixAddress::Abstract(name), key.clone())
        .unwrap();
    drop(listener);
    assert!(namespace_lookup(&key).is_none());
    assert!(local_wait::readiness_of(listener_token).is_none());

    let (a, b) =
        UnixSocketHandle::new_pair(UnixSocketType::Stream, true, creds, None).unwrap();
    let b_token = b.token_id();
    drop(b);
    assert!(local_wait::readiness_of(b_token).is_none());
    assert_ne!(readiness(&a).events & linux_abi::EPOLLHUP, 0);
    assert!(a.try_recv(16, false).unwrap().data.is_empty());
    assert!(a.release_descriptor_reference_effects().is_final());
}
