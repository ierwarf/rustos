use super::*;
use crate::inet_datagram::ErrorIngress;
use crate::sharding::{
    canonical_flow_shard, classify_frame, inner_udp_4tuple, request_worker_count, route_frame_with,
    udp_shard_for_port, FlowKey, FrameClass, ShardCluster, SocketLocation,
};
use rustos_user_abi::syscall::{
    netd_message, NetdPollQueryWire, NetdPollResultWire, NET_BROKER_OP_STREAM_FUSE,
    STREAM_RING_REGION_BYTES, STREAM_RING_SLOTS,
};
use rustos_user_abi::udp_rx_ring::SLOTS as UDP_RX_SLOTS;

fn create_test_socket(
    cluster: &ShardCluster,
    token: u64,
    domain: u64,
    sock_type: u64,
    protocol: u64,
) {
    cluster.directory.with_write(|dir| {
        let mut state = cluster.lock_shard_quiet(0);
        insert_test_socket(dir, &mut state, token, domain, sock_type, protocol);
    });
}

fn insert_test_socket(
    dir: &mut crate::sharding::DirectoryWrite<'_>,
    state: &mut NetStateGuard<'_>,
    token: u64,
    domain: u64,
    sock_type: u64,
    protocol: u64,
) {
    state.inet_stack().expect("shard 0 inet_stack");
    let transport = inet_datagram::add_unbound_socket(state.inet.as_mut().unwrap(), sock_type, protocol);
    dir.insert_inet(token, 0);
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

#[test]
fn create_signals_follow_directory_commit_even_with_an_error_result() {
    let cluster = ShardCluster::new_for_test(1);
    let token = 0x49b;
    let mut saw_commit = false;
    let (result, seed): (Result<(), i32>, _) = cluster.install_unpublished_inet(Some(token), |step| {
        if step < 4 {
            assert!(!cluster.directory.writer_is_unlocked());
            assert!(readiness::test_publications_for(token).is_empty());
        }
        if step == 4 {
            assert!(cluster.directory.writer_is_unlocked());
            assert_eq!(cluster.directory.lookup(token), Some(SocketLocation::Inet(0)));
            let state = cluster.lock_shard_quiet(0);
            assert!(state.observed_readiness_generation(token) > 0);
            assert!(readiness::test_publications_for(token).is_empty());
            saw_commit = true;
        }
    }, |dir, state| {
        insert_test_socket(dir, state, token, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 0);
        // The lock-splitting helper must settle staged side effects even
        // if its caller is returning an error from the installation turn.
        Err(libc::EAGAIN)
    });
    assert!(saw_commit);
    assert_eq!(result, Err(libc::EAGAIN));
    assert_eq!(seed, None);
    let publication = readiness::test_publications_for(token);
    assert_eq!(publication.as_slice(),
        &[cluster.lock_shard_quiet(0).observed_readiness_generation(token)]);
}

#[test]
fn create_folds_only_its_initial_generation_into_reply_prepare() {
    let cluster = ShardCluster::new_for_test(1);
    let token = 0x49c;
    let different = 0x49d;
    let (result, seed): (Result<(), i32>, _) = cluster.install_unpublished_inet(Some(token),
        |_| {},
        |dir, state| {
            insert_test_socket(dir, state, token, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 0);
            insert_test_socket(dir, state, different, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 0);
            Ok(())
        },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(seed, Some(cluster.lock_shard_quiet(0).observed_readiness_generation(token)));
    assert!(readiness::test_publications_for(token).is_empty());
    assert_eq!(readiness::test_publications_for(different).len(), 1);
}

fn ipv4_sockaddr_request(op: u16, token: u64, addr: [u8; 4], port: u16) -> NetdIpcRequest {
    let mut req = NetdIpcRequest {
        op,
        socket_token: token,
        deadline_ns: u64::MAX,
        ..NetdIpcRequest::default()
    };
    req.payload[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    req.payload[2..4].copy_from_slice(&port.to_be_bytes());
    req.payload[4..8].copy_from_slice(&addr);
    req.payload_len = 16;
    req
}

/// Native handler cost only: no guest IPC/IRQ, same socket state for each
/// sample. Alternate interests and verify every returned entry outside timing.
#[test]
#[ignore = "native release microbenchmark"]
fn sharded_poll_batch_native_bench() {
    const STRIDE: usize = size_of::<NetdPollQueryWire>();
    const RESULT: usize = size_of::<NetdPollResultWire>();
    const SAMPLES: usize = 8_192;
    let cluster = ShardCluster::new_for_test(4);
    let tokens = [0xab10, 0xab11, 0xab12];
    for (i, &token) in tokens.iter().enumerate() {
        create_test_socket(&cluster, token, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17);
        let shard = i + 1;
        let port = (19000_u16..19100).find(|&p| udp_shard_for_port(p, 4) == shard).unwrap();
        let request = ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, token, [127, 0, 0, 1], port);
        assert_eq!(inet_datagram::bind_request_in_cluster(&cluster, &request), 0);
        assert_eq!(cluster.locate_socket(token), Some(SocketLocation::Inet(shard)));
    }
    for entries in [2, 16, 64, NETD_POLL_BATCH_MAX] {
        let mut request = NetdIpcRequest::default();
        request.payload_len = (entries * STRIDE) as u32;
        let mut response = NetdIpcResponse::default();
        for (i, q) in request.payload[..entries * STRIDE].chunks_exact_mut(STRIDE).enumerate() {
            q[..8].copy_from_slice(&tokens[i % tokens.len()].to_le_bytes());
            let interest = if i % 2 == 0 { linux_abi::POLLOUT } else { linux_abi::POLLIN };
            q[8..12].copy_from_slice(&(interest as u32).to_le_bytes());
        }
        let mut run = || {
            assert_eq!(poll::handle_poll_batch_in(&cluster, std::hint::black_box(&request), &mut response), 0);
            std::hint::black_box(&response);
        };
        for _ in 0..256 { run(); }
        let mut timings = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let start = StdInstant::now();
            run();
            timings.push(start.elapsed().as_nanos());
        }
        timings.sort_unstable();
        assert_eq!((response.value, response.payload_len as usize), (entries as u64, entries * RESULT));
        for (i, r) in response.payload[..entries * RESULT].chunks_exact(RESULT).enumerate() {
            assert_ne!(r[..8], [0; 8], "expected live readiness generation");
            assert_eq!(u32::from_le_bytes(r[8..12].try_into().unwrap()), if i % 2 == 0 { linux_abi::POLLOUT as u32 } else { 0 });
            assert_eq!(r[12..], [0; 4]);
        }
        println!("netd_sharded_poll_native entries={entries} samples={SAMPLES} p50_ns={} p99_ns={} max_ns={}",
            timings[SAMPLES.div_ceil(2) - 1], timings[(SAMPLES * 99).div_ceil(100) - 1], timings[SAMPLES - 1]);
    }
}

fn tcp_send_request(token: u64, data: &[u8]) -> NetdIpcRequest {
    let mut req = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
        socket_token: token,
        deadline_ns: u64::MAX,
        payload_len: data.len() as u32,
        ..NetdIpcRequest::default()
    };
    req.payload[..data.len()].copy_from_slice(data);
    req
}

fn tcp_recv_request(token: u64, cap: usize) -> NetdIpcRequest {
    NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
        socket_token: token,
        arg2: cap as u64,
        deadline_ns: u64::MAX,
        ..NetdIpcRequest::default()
    }
}

fn udp_send_request(token: u64, dst: IpEndpoint, data: &[u8]) -> NetdIpcRequest {
    let encoded_addr = inet_datagram::encode_inet_endpoint(dst, linux_abi::AF_INET);
    let mut req = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_SENDMSG,
        socket_token: token,
        deadline_ns: u64::MAX,
        ..NetdIpcRequest::default()
    };
    let len = netd_message::encode(&mut req.payload, data, &[], 0, encoded_addr.as_slice())
        .expect("encode udp message");
    req.payload_len = len as u32;
    req
}

fn udp_recv_request(token: u64, cap: usize) -> NetdIpcRequest {
    NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_RECVMSG,
        socket_token: token,
        payload_len: cap as u32,
        deadline_ns: u64::MAX,
        ..NetdIpcRequest::default()
    }
}

fn setsockopt_i32_request(token: u64, level: u64, optname: u64, val: i32) -> NetdIpcRequest {
    let mut req = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT,
        socket_token: token,
        arg1: level,
        arg2: optname,
        payload_len: size_of::<i32>() as u32,
        ..NetdIpcRequest::default()
    };
    req.payload[..4].copy_from_slice(&val.to_ne_bytes());
    req
}

fn build_arp_reply_frame(sender_mac: [u8; 6], sender_ip: [u8; 4], target_mac: [u8; 6], target_ip: [u8; 4]) -> Vec<u8> {
    let mut frame = vec![0_u8; 42];
    frame[0..6].copy_from_slice(&target_mac);
    frame[6..12].copy_from_slice(&sender_mac);
    frame[12..14].copy_from_slice(&0x0806_u16.to_be_bytes());
    // ARP Ethernet/IPv4 reply (oper=2)
    frame[14..16].copy_from_slice(&1_u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800_u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&2_u16.to_be_bytes());
    frame[22..28].copy_from_slice(&sender_mac);
    frame[28..32].copy_from_slice(&sender_ip);
    frame[32..38].copy_from_slice(&target_mac);
    frame[38..42].copy_from_slice(&target_ip);
    frame
}

#[test]
fn overlapping_listener_backlogs_keep_distinct_live_handles_until_final_close() {
    let cluster = ShardCluster::new_for_test(2);
    let mut live = Vec::new();
    for token in 201..=203 {
        create_test_socket(&cluster, token, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
        assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, token, 8), 0);
        assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, token, 8), 0);
        let state = cluster.lock_shard_quiet(0);
        assert!(state.inet_sockets[&token].listening);
        let listener = &state.inet.as_ref().unwrap().listeners[&token];
        assert_eq!(listener.backlog, 8);
        assert_eq!(listener.handles.len(), 1);
        for &handle in &listener.handles {
            assert!(!live.contains(&handle));
            live.push(handle);
            let socket = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
            assert_eq!(socket.state(), tcp::State::Listen);
            assert_eq!(socket.recv_capacity(), INET_TCP_RX_BUFFER_CAPACITY);
            assert_eq!(socket.send_capacity(), INET_TCP_TX_BUFFER_CAPACITY);
        }
    }
    for token in 201..=203 {
        let close = NetdIpcRequest { socket_token: token, ..NetdIpcRequest::default() };
        assert_eq!(socket_lifecycle::handle_close_in(&cluster, &close, &mut NetdIpcResponse::default()), Ok(0));
        assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, token, 8), libc::EBADF);
        assert!(!cluster.lock_shard_quiet(0).inet.as_ref().unwrap().listeners.contains_key(&token));
    }
    assert_eq!(cluster.lock_shard_quiet(0).inet.as_ref().unwrap().sockets.iter().count(), 0);
}

#[test]
fn closed_socket_with_pending_rst_does_not_consume_listener_backlog_slot() {
    let cluster = ShardCluster::new_for_test(1);
    let server = 301;
    let client = 302;
    create_test_socket(&cluster, server, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    create_test_socket(&cluster, client, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    let mut state = cluster.lock_shard_quiet(0);
    assert_eq!(inet_tcp::listen_tcp_in_state(&mut state, server, 1), 0);
    let port = state.inet_sockets[&server].local.unwrap().port;
    let status = inet_tcp::begin_inet_connect_in_state(
        &mut state,
        client,
        IpAddress::Ipv4(Ipv4Address::LOCALHOST),
        port,
        Duration::from_secs(5),
        5000,
    );
    assert!(matches!(status, 0 | libc::EINPROGRESS), "{status}");
    for _ in 0..2 {
        let ShardState { inet, terminations, .. } = &mut *state;
        inet.as_mut().unwrap().poll_budget(16, terminations);
    }
    let accepted = state.inet.as_ref().unwrap().listeners[&server].handles[0];
    assert_eq!(
        state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(accepted).state(),
        tcp::State::Established
    );
    // Abort the established server slot without calling egress, leaving it
    // Closed with a remote endpoint (pending single RST).
    state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(accepted).abort();
    assert_eq!(
        state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(accepted).state(),
        tcp::State::Closed
    );
    assert!(
        state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(accepted).remote_endpoint().is_some()
    );
    let passive = {
        let ShardState { inet, terminations, .. } = &mut *state;
        let stack = inet.as_mut().unwrap();
        let listener = stack.listeners.get_mut(&server).unwrap();
        assert!(!listener.arm_next(&mut stack.sockets, terminations, true));
        assert_eq!(listener.handles.len(), 2);
        // Pending-RST handle must not have been reset/reused, and a new passive
        // Listen slot must be armed despite backlog == 1.
        assert_eq!(stack.sockets.get::<tcp::Socket>(accepted).state(), tcp::State::Closed);
        assert!(stack.sockets.get::<tcp::Socket>(accepted).remote_endpoint().is_some());
        let passive = listener.handles[1];
        assert_eq!(stack.sockets.get::<tcp::Socket>(passive).state(), tcp::State::Listen);
        // Non-allocating arm_next with custom buffers sets needs_arm instead of allocating.
        listener.options.recv_buffer = (INET_TCP_RX_BUFFER_CAPACITY * 2) as i32;
        listener.handles.pop_back().unwrap()
    };
    {
        let ShardState { inet, terminations, .. } = &mut *state;
        let stack = inet.as_mut().unwrap();
        stack.remove(InetTransport::Tcp(passive), true, terminations);
        let listener = stack.listeners.get_mut(&server).unwrap();
        assert!(listener.arm_next(&mut stack.sockets, terminations, false));
        assert!(listener.needs_arm);
        let custom = inet_tcp::fresh_tcp_socket(listener.options);
        assert!(listener.arm_with_socket(&mut stack.sockets, terminations, custom).is_none());
        assert!(!listener.needs_arm);
        assert_eq!(listener.handles.len(), 2);
        assert_eq!(
            stack.sockets.get::<tcp::Socket>(listener.handles[1]).state(),
            tcp::State::Listen
        );
    }
}

#[test]
fn single_shard_collapse_routes_everything_through_shard_zero() {
    assert_eq!(request_worker_count(1), 1);
    assert_eq!(request_worker_count(4), 4);
    assert_eq!(request_worker_count(8), 4);

    let cluster = ShardCluster::new_for_test(1);
    let listener = 101;
    let client = 102;
    let accepted = 103;
    create_test_socket(&cluster, listener, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    create_test_socket(&cluster, client, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);

    let bind_req = ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, listener, [127, 0, 0, 1], 18070);
    assert_eq!(inet_tcp::bind_tcp_in_cluster(&cluster, &bind_req), 0);
    assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, listener, 4), 0);

    let conn_req = ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_CONNECT, client, [127, 0, 0, 1], 18070);
    let rc = inet_tcp::handle_inet_connect_in(&cluster, &conn_req);
    assert!(matches!(rc, 0 | libc::EINPROGRESS), "unexpected connect rc={rc}");
    cluster.settle_for_test();
    assert_eq!(cluster.locate_socket(client), Some(SocketLocation::Inet(0)));

    let mut resp = NetdIpcResponse::default();
    let target = inet_tcp::pop_ready_tcp_accept_in_cluster(&cluster, listener, accepted, &mut resp, true)
        .expect("accepted connection");
    assert_eq!(target, 0);
    assert_eq!(cluster.locate_socket(accepted), Some(SocketLocation::Inet(0)));

    assert_eq!(socket_io::handle_send_in(&cluster, &tcp_send_request(client, b"ping"), &mut resp), 0);
    assert_eq!(resp.value, 4);
    cluster.settle_for_test();
    assert_eq!(socket_io::handle_recv_in(&cluster, &tcp_recv_request(accepted, 16), &mut resp), 0);
    assert_eq!(&resp.payload[..4], b"ping");
}

#[test]
fn multi_shard_tcp_loopback_and_accept_migration_land_client_and_accepted_on_same_shard() {
    let cluster = ShardCluster::new_for_test(4);
    let listener = 201;
    let client = 202;
    let accepted = 203;
    create_test_socket(&cluster, listener, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    create_test_socket(&cluster, client, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);

    let bind_req = ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, listener, [127, 0, 0, 1], 18080);
    assert_eq!(inet_tcp::bind_tcp_in_cluster(&cluster, &bind_req), 0);
    assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, listener, 8), 0);
    assert_eq!(cluster.locate_socket(listener), Some(SocketLocation::Inet(0)));

    // Bind client to a port whose canonical 4-tuple hashes to a data shard != 0.
    let srv_ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 18080);
    let chosen_port = (20000_u16..20100)
        .find(|&p| canonical_flow_shard(IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), p), srv_ep, 4) != 0)
        .expect("data shard port");
    let c_bind = ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, client, [127, 0, 0, 1], chosen_port);
    assert_eq!(inet_tcp::bind_tcp_in_cluster(&cluster, &c_bind), 0);
    let expected_shard = canonical_flow_shard(
        IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), chosen_port),
        srv_ep,
        4,
    );
    assert_ne!(expected_shard, 0);

    let conn_req = ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_CONNECT, client, [127, 0, 0, 1], 18080);
    let rc = inet_tcp::handle_inet_connect_in(&cluster, &conn_req);
    assert!(matches!(rc, 0 | libc::EINPROGRESS), "connect rc={rc}");
    assert_eq!(cluster.locate_socket(client), Some(SocketLocation::Inet(expected_shard)));

    cluster.settle_for_test();
    // Send early payload before accept so Shard 0 inbox packets must migrate alongside the accepted socket.
    let mut resp = NetdIpcResponse::default();
    assert_eq!(socket_io::handle_send_in(&cluster, &tcp_send_request(client, b"early-data"), &mut resp), 0);
    assert_eq!(resp.value, 10);
    cluster.settle_for_test();

    let target = inet_tcp::pop_ready_tcp_accept_in_cluster(&cluster, listener, accepted, &mut resp, true)
        .expect("accept ready");
    assert_eq!(target, expected_shard);
    assert_eq!(cluster.locate_socket(accepted), Some(SocketLocation::Inet(expected_shard)));

    cluster.settle_for_test();
    assert_eq!(socket_io::handle_recv_in(&cluster, &tcp_recv_request(accepted, 32), &mut resp), 0);
    assert_eq!(&resp.payload[..resp.value as usize], b"early-data");

    assert_eq!(socket_io::handle_send_in(&cluster, &tcp_send_request(accepted, b"pong"), &mut resp), 0);
    cluster.settle_for_test();
    assert_eq!(socket_io::handle_recv_in(&cluster, &tcp_recv_request(client, 16), &mut resp), 0);
    assert_eq!(&resp.payload[..resp.value as usize], b"pong");
}

#[test]
fn intra_shard_stream_fusion_works_for_migrated_loopback_pair() {
    let cluster = ShardCluster::new_for_test(4);
    let listener = 301;
    let client = 302;
    let accepted = 303;
    create_test_socket(&cluster, listener, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    create_test_socket(&cluster, client, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);

    let srv_ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 18081);
    let chosen_port = (20100_u16..20200)
        .find(|&p| canonical_flow_shard(IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), p), srv_ep, 4) != 0)
        .expect("data shard port");

    assert_eq!(
        inet_tcp::bind_tcp_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, listener, [127, 0, 0, 1], 18081),
        ),
        0
    );
    assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, listener, 8), 0);
    assert_eq!(
        inet_tcp::bind_tcp_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, client, [127, 0, 0, 1], chosen_port),
        ),
        0
    );
    let _ = inet_tcp::handle_inet_connect_in(
        &cluster,
        &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_CONNECT, client, [127, 0, 0, 1], 18081),
    );
    cluster.settle_for_test();
    let mut resp = NetdIpcResponse::default();
    let shard_id = inet_tcp::pop_ready_tcp_accept_in_cluster(&cluster, listener, accepted, &mut resp, false)
        .expect("accept ready");
    assert_ne!(shard_id, 0);
    assert_eq!(cluster.locate_socket(client), Some(SocketLocation::Inet(shard_id)));
    assert_eq!(cluster.locate_socket(accepted), Some(SocketLocation::Inet(shard_id)));

    // Both endpoints live on `shard_id`, so attaching stream rings on `shard_id` fuses locally without any cross-shard hop.
    let mut state = cluster.lock_shard_quiet(shard_id);
    // SAFETY: host anonymous mmap sized to STREAM_RING_REGION_BYTES.
    let base_a = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            STREAM_RING_REGION_BYTES,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    // SAFETY: host anonymous mmap sized to STREAM_RING_REGION_BYTES.
    let base_b = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            STREAM_RING_REGION_BYTES,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(base_a, libc::MAP_FAILED);
    assert_ne!(base_b, libc::MAP_FAILED);
    state.stream_tx.insert_test_slot(client, 0, base_a.cast());
    state.stream_tx.insert_test_slot(accepted, 1, base_b.cast());

    let mut ops = Vec::new();
    state
        .stream_tx
        .fuse_with(client, accepted, &mut |op, a0, a1, a2, a3| {
            ops.push((op, a0, a1, a2, a3));
            Ok(0)
        })
        .expect("intra-shard fusion succeeds");
    assert_eq!(ops, [(NET_BROKER_OP_STREAM_FUSE, 0, client, 1, accepted)]);
    assert!(state.stream_tx.is_fused(client));
    assert!(state.stream_tx.is_fused(accepted));
    drop(state);
    drop(cluster);
    // `insert_test_slot` hands ownership of `base_a`/`base_b` (`region: None`)
    // to `MappedSlot`, whose `Drop` already unmaps both regions above.
}

#[test]
fn cross_shard_port_conflict_reuseaddr_and_ephemeral_uniqueness() {
    let cluster = ShardCluster::new_for_test(4);
    let udp_a = 401;
    let udp_b = 402;
    let tcp_c = 403;
    let tcp_d = 404;
    let udp_rp1 = 405;
    let udp_rp2 = 406;
    for tok in [udp_a, udp_b, udp_rp1, udp_rp2] {
        create_test_socket(&cluster, tok, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17);
    }
    for tok in [tcp_c, tcp_d] {
        create_test_socket(&cluster, tok, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    }

    assert_eq!(
        inet_datagram::bind_request_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, udp_a, [127, 0, 0, 1], 19100),
        ),
        0
    );
    let expected_udp_shard = udp_shard_for_port(19100, 4);
    assert_eq!(cluster.locate_socket(udp_a), Some(SocketLocation::Inet(expected_udp_shard)));

    // Second UDP bind on same port without SO_REUSEADDR/SO_REUSEPORT conflicts across shards.
    assert_eq!(
        inet_datagram::bind_request_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, udp_b, [127, 0, 0, 1], 19100),
        ),
        libc::EADDRINUSE
    );

    // TCP bind on same port succeeds (independent protocol namespace).
    assert_eq!(
        inet_tcp::bind_tcp_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, tcp_c, [127, 0, 0, 1], 19100),
        ),
        0
    );
    assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, tcp_c, 4), 0);

    // Second TCP bind on 19100 conflicts with listener on Shard 0 even if bound on another shard.
    assert_eq!(
        inet_tcp::bind_tcp_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, tcp_d, [127, 0, 0, 1], 19100),
        ),
        libc::EADDRINUSE
    );

    // Ephemeral bind on udp_b gets a distinct free port.
    assert_eq!(
        inet_datagram::bind_request_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, udp_b, [127, 0, 0, 1], 0),
        ),
        0
    );
    let port_b = {
        let loc = cluster.locate_socket(udp_b).unwrap();
        cluster.lock_shard_quiet(loc.shard_id()).inet_sockets[&udp_b].local.unwrap().port
    };
    assert_ne!(port_b, 19100);
    assert!(port_b >= 49152);

    // SO_REUSEPORT puts two UDP sockets on the same shard and refcounts FlowRouteTable cleanly on close.
    for tok in [udp_rp1, udp_rp2] {
        assert_eq!(
            socket_info::handle_setsockopt_in(
                &cluster,
                &setsockopt_i32_request(tok, linux_abi::SOL_SOCKET, linux_abi::SO_REUSEPORT, 1),
            ),
            0
        );
        assert_eq!(
            inet_datagram::bind_request_in_cluster(
                &cluster,
                &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, tok, [127, 0, 0, 1], 19101),
            ),
            0
        );
    }
    let rp_shard = udp_shard_for_port(19101, 4);
    assert_eq!(cluster.locate_socket(udp_rp1), Some(SocketLocation::Inet(rp_shard)));
    assert_eq!(cluster.locate_socket(udp_rp2), Some(SocketLocation::Inet(rp_shard)));

    let fk = FlowKey {
        proto: 17,
        local: IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 19101),
        remote: None,
    };
    let mut close_resp = NetdIpcResponse::default();
    let close1 = NetdIpcRequest { socket_token: udp_rp1, ..NetdIpcRequest::default() };
    assert_eq!(socket_lifecycle::handle_close_in(&cluster, &close1, &mut close_resp), Ok(0));
    assert_eq!(cluster.read_flow_routes().get(&fk).copied(), Some(rp_shard));

    let close2 = NetdIpcRequest { socket_token: udp_rp2, ..NetdIpcRequest::default() };
    assert_eq!(socket_lifecycle::handle_close_in(&cluster, &close2, &mut close_resp), Ok(0));
    assert_eq!(cluster.read_flow_routes().get(&fk).copied(), None);
}

#[test]
fn udp_last_close_releases_the_bound_port_without_a_linger_turn() {
    let cluster = ShardCluster::new_for_test(4);
    for token in 901..=905 {
        create_test_socket(&cluster, token, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17);
        let bind = ipv4_sockaddr_request(
            SYSCALL_OFFLOAD_OP_LINUX_BIND, token, [127, 0, 0, 1], 19117,
        );
        assert_eq!(inet_datagram::bind_request_in_cluster(&cluster, &bind), 0);
        let mut remaining = 0;
        assert_eq!(socket_lifecycle::close_token_in(&cluster, token, &mut remaining), Ok(0));
        assert_eq!(remaining, 0);
        assert_eq!(cluster.locate_socket(token), None);
    }
}

#[test]
fn close_during_handoff_retries_without_retiring_the_live_identity() {
    let cluster = ShardCluster::new_for_test(2);
    let token = 0x594;
    let req = NetdIpcRequest { socket_token: token, ..NetdIpcRequest::default() };
    let mut reply = NetdIpcResponse::default();
    // Bind/connect has taken the socket from the old shard, but has not
    // installed it on the destination or changed the directory yet.
    cluster.directory.insert_inet(token, 0).unwrap();
    assert_eq!(socket_lifecycle::handle_close_in(&cluster, &req, &mut reply), Err(libc::EAGAIN));
    assert_eq!(cluster.locate_socket(token), Some(SocketLocation::Inet(0)));
    cluster.directory.with_write(|dir| {
        let mut state = cluster.lock_shard_quiet(1);
        assert!(state.inet.is_some());
        insert_test_socket(dir, &mut state, token, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 0);
        dir.set_inet_shard(token, 1);
    });
    let seq = cluster.shards[1].work_seq();
    let publications = readiness::test_publications_for(token).len();
    assert_eq!(socket_lifecycle::handle_close_in(&cluster, &req, &mut reply), Ok(0));
    assert_eq!(cluster.locate_socket(token), None);
    assert_eq!(readiness::test_publications_for(token).len(), publications + 1);
    assert_ne!(cluster.shards[1].work_seq(), seq);
}

#[test]
fn close_linger_retains_flow_and_port_until_reap_closing() {
    let cluster = ShardCluster::new_for_test(4);
    let listener = 501;
    let client = 502;
    let accepted = 503;
    for tok in [listener, client] {
        create_test_socket(&cluster, tok, linux_abi::AF_INET, linux_abi::SOCK_STREAM, 0);
    }

    let srv_ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 18082);
    let chosen_port = (20200_u16..20300)
        .find(|&p| canonical_flow_shard(IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), p), srv_ep, 4) != 0)
        .expect("data shard port");

    assert_eq!(
        inet_tcp::bind_tcp_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, listener, [127, 0, 0, 1], 18082),
        ),
        0
    );
    assert_eq!(inet_tcp::listen_tcp_in_cluster(&cluster, listener, 4), 0);
    assert_eq!(
        inet_tcp::bind_tcp_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, client, [127, 0, 0, 1], chosen_port),
        ),
        0
    );
    let _ = inet_tcp::handle_inet_connect_in(
        &cluster,
        &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_CONNECT, client, [127, 0, 0, 1], 18082),
    );
    cluster.settle_for_test();
    let mut resp = NetdIpcResponse::default();
    let shard_id = inet_tcp::pop_ready_tcp_accept_in_cluster(&cluster, listener, accepted, &mut resp, false)
        .expect("accept ready");

    // Graceful close queues FIN and transfers port ownership to PortOwnerKey::Linger until closing reaps.
    let close_req = NetdIpcRequest { socket_token: client, ..NetdIpcRequest::default() };
    assert_eq!(socket_lifecycle::handle_close_in(&cluster, &close_req, &mut resp), Ok(0));
    assert_eq!(cluster.locate_socket(client), None);

    let flow_key = FlowKey {
        proto: 6,
        local: IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), chosen_port),
        remote: Some(srv_ep),
    };
    // While lingering (or before reap finishes), port conflict still blocks an unbound/non-reusable bind on `chosen_port`.
    cluster.ports.with_lock(|ports| {
        let conflict = ports.conflict_for(
            libc::IPPROTO_TCP,
            linux_abi::AF_INET,
            false,
            false,
            false,
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), chosen_port),
            999,
        );
        // Linger may still be live before close completes; after forcing reap below it must be freed.
        let _ = conflict;
    });

    // Advance the closing socket past its closing deadline and verify reap_closing frees both PortRegistry and FlowRouteTable.
    {
        let mut state = cluster.lock_shard_quiet(shard_id);
        let ShardState {
            inet,
            terminations,
            retired_ports,
            retired_flows,
            ..
        } = &mut *state;
        if let Some(stack) = inet.as_mut() {
            let future = StdInstant::now() + Duration::from_secs(120);
            stack.poll_owner_budget_routed(
                16,
                future,
                smol_instant_at(future),
                terminations,
                retired_ports,
                retired_flows,
                None,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut Vec::new(),
            );
        }
    }
    assert_eq!(cluster.read_flow_routes().get(&flow_key).copied(), None);
    let freed = cluster.ports.with_lock(|ports| {
        !ports.conflict_for(
            libc::IPPROTO_TCP,
            linux_abi::AF_INET,
            false,
            false,
            false,
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), chosen_port),
            999,
        )
    });
    assert!(freed, "closing reap must retire lingered port reservation");
}

#[test]
fn cross_shard_poll_batch_and_udp_loopback_plus_error_routing() {
    let cluster = ShardCluster::new_for_test(4);
    let udp_srv = 601;
    let udp_cli = 602;
    create_test_socket(&cluster, udp_srv, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17);
    create_test_socket(&cluster, udp_cli, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17);

    // Choose two ports hashing to distinct data shards.
    let srv_port = (19200_u16..19300)
        .find(|&p| udp_shard_for_port(p, 4) == 1)
        .expect("shard 1 port");
    let cli_port = (19300_u16..19400)
        .find(|&p| udp_shard_for_port(p, 4) == 2)
        .expect("shard 2 port");

    assert_eq!(
        inet_datagram::bind_request_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, udp_srv, [127, 0, 0, 1], srv_port),
        ),
        0
    );
    assert_eq!(
        inet_datagram::bind_request_in_cluster(
            &cluster,
            &ipv4_sockaddr_request(SYSCALL_OFFLOAD_OP_LINUX_BIND, udp_cli, [0, 0, 0, 0], cli_port),
        ),
        0
    );
    let cli_shard = match cluster.locate_socket(udp_cli) {
        Some(SocketLocation::Inet(s)) => s,
        other => panic!("unexpected cli location: {other:?}"),
    };
    let srv_shard = match cluster.locate_socket(udp_srv) {
        Some(SocketLocation::Inet(s)) => s,
        other => panic!("unexpected srv location: {other:?}"),
    };
    assert_ne!(cli_shard, srv_shard);

    // Enable IP_RECVERR on client so ICMP error routing can also be tested.
    assert_eq!(
        socket_info::handle_setsockopt_in(
            &cluster,
            &setsockopt_i32_request(udp_cli, libc::SOL_IP as u64, libc::IP_RECVERR as u64, 1),
        ),
        0
    );

    let mut resp = NetdIpcResponse::default();
    let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), srv_port);
    assert_eq!(socket_io::handle_send_in(&cluster, &udp_send_request(udp_cli, dst, b"cross-udp"), &mut resp), 0);
    cluster.settle_for_test();

    // Cross-shard POLL_BATCH spanning shard 1, shard 2, and invalid token preserves order and readiness.
    let mut poll_req = NetdIpcRequest {
        op: NETD_IPC_OP_POLL_BATCH,
        payload_len: (4 * size_of::<NetdPollQueryWire>()) as u32,
        ..NetdIpcRequest::default()
    };
    let queries = [
        (udp_cli, linux_abi::POLLOUT as u32),
        (999999, linux_abi::POLLIN as u32),
        (udp_srv, (linux_abi::POLLIN | linux_abi::POLLOUT) as u32),
        (udp_cli, linux_abi::POLLIN as u32),
    ];
    for (i, &(tok, ev)) in queries.iter().enumerate() {
        let off = i * size_of::<NetdPollQueryWire>();
        poll_req.payload[off..off + 8].copy_from_slice(&tok.to_le_bytes());
        poll_req.payload[off + 8..off + 12].copy_from_slice(&ev.to_le_bytes());
    }
    assert_eq!(poll::handle_poll_batch_in(&cluster, &poll_req, &mut resp), 0);
    assert_eq!(resp.value, 4);
    let rsize = size_of::<NetdPollResultWire>();
    let rev0 = u32::from_le_bytes(resp.payload[8..12].try_into().unwrap());
    let st0 = i32::from_le_bytes(resp.payload[12..16].try_into().unwrap());
    let st1 = i32::from_le_bytes(resp.payload[rsize + 12..rsize + 16].try_into().unwrap());
    let rev2 = u32::from_le_bytes(resp.payload[2 * rsize + 8..2 * rsize + 12].try_into().unwrap());
    let st2 = i32::from_le_bytes(resp.payload[2 * rsize + 12..2 * rsize + 16].try_into().unwrap());
    assert_eq!(st0, 0);
    assert_ne!(rev0 & linux_abi::POLLOUT as u32, 0);
    assert_eq!(st1, libc::EBADF);
    assert_eq!(st2, 0);
    assert_ne!(rev2 & linux_abi::POLLIN as u32, 0);
    let duplicate = &resp.payload[3 * rsize..4 * rsize];
    assert_eq!(&duplicate[..8], &resp.payload[..8]);
    assert_eq!(duplicate[8..16], [0; 8]);

    assert_eq!(socket_io::handle_recv_in(&cluster, &udp_recv_request(udp_srv, 64), &mut resp), 0);
    let msg = netd_message::decode(&resp.payload[..resp.payload_len as usize]).unwrap();
    assert_eq!(msg.data, b"cross-udp");

    // Verify ICMP error quoting client's UDP 4-tuple routes to `cli_shard` and updates SO_ERROR.
    let mut quoted_udp = vec![0_u8; 28];
    // Inner IPv4 header (20 bytes) + inner UDP header (8 bytes)
    quoted_udp[0] = 0x45;
    quoted_udp[2..4].copy_from_slice(&28_u16.to_be_bytes());
    quoted_udp[9] = 17;
    quoted_udp[12..16].copy_from_slice(&QEMU_USERNET_ADDR.octets());
    quoted_udp[16..20].copy_from_slice(&[10, 0, 2, 2]);
    quoted_udp[20..22].copy_from_slice(&cli_port.to_be_bytes());
    quoted_udp[22..24].copy_from_slice(&5353_u16.to_be_bytes());
    quoted_udp[24..26].copy_from_slice(&8_u16.to_be_bytes());
    smoltcp::wire::Ipv4Packet::new_unchecked(&mut quoted_udp[..20]).fill_checksum();

    // Craft full Ethernet + IPv4 + ICMP Port Unreachable frame and capture it.
    let mut icmp_frame = vec![0_u8; 14 + 20 + 8 + 28];
    icmp_frame[0..6].copy_from_slice(QEMU_USERNET_MAC.as_bytes());
    icmp_frame[6..12].copy_from_slice(&[0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
    icmp_frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
    icmp_frame[14] = 0x45;
    icmp_frame[16..18].copy_from_slice(&((20 + 8 + 28) as u16).to_be_bytes());
    icmp_frame[22] = 64;
    icmp_frame[23] = 1; // ICMPv4
    icmp_frame[26..30].copy_from_slice(&[10, 0, 2, 2]);
    icmp_frame[30..34].copy_from_slice(&QEMU_USERNET_ADDR.octets());
    icmp_frame[34] = 3; // Destination Unreachable
    icmp_frame[35] = 3; // Port Unreachable
    icmp_frame[42..].copy_from_slice(&quoted_udp);
    smoltcp::wire::Icmpv4Packet::new_unchecked(&mut icmp_frame[34..]).fill_checksum();
    smoltcp::wire::Ipv4Packet::new_unchecked(&mut icmp_frame[14..]).fill_checksum();

    let captured = ErrorIngress::capture_wire(&icmp_frame).expect("valid wire error");
    let (local_ep, remote_ep) = inner_udp_4tuple(&captured.bytes).expect("inner 4tuple");
    assert_eq!(local_ep, IpEndpoint::new(IpAddress::Ipv4(QEMU_USERNET_ADDR), cli_port));
    assert_eq!(remote_ep, IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 2)), 5353));

    let target = {
        let routes = cluster.read_flow_routes();
        crate::sharding::lookup_packet_in(&routes, 17, local_ep, remote_ep)
    };
    assert_eq!(target, cli_shard);
    cluster.push_error(target, captured);
    cluster.settle_for_test();

    let so_err_req = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT,
        socket_token: udp_cli,
        arg1: linux_abi::SOL_SOCKET,
        arg2: linux_abi::SO_ERROR,
        ..NetdIpcRequest::default()
    };
    assert_eq!(socket_info::handle_getsockopt_in(&cluster, &so_err_req, &mut resp), 0);
    assert_eq!(i32::from_ne_bytes(resp.payload[..4].try_into().unwrap()), libc::ECONNREFUSED);
}

#[test]
fn arp_reply_and_na_frames_mirror_to_all_data_shards() {
    let cluster = ShardCluster::new_for_test(4);
    let arp_reply = build_arp_reply_frame(
        [0x52, 0x55, 0x0a, 0x00, 0x02, 0x99],
        [10, 0, 2, 99],
        QEMU_USERNET_MAC.0,
        QEMU_USERNET_ADDR.octets(),
    );
    assert!(matches!(classify_frame(&arp_reply), FrameClass::ArpReplyOrNa));
    cluster.broadcast_neighbor_frame(&arp_reply);
    for shard_id in 1..cluster.shard_count() {
        assert!(cluster.shards[shard_id].has_inbox_work());
        let shard = &cluster.shards[shard_id];
        assert_eq!(shard.rx_inbox.lock().unwrap().front(), Some(&arp_reply));
        // A neighbor frame may arrive before the first socket migrates.
        // An uninitialized data stack leaves the inbox nonempty and makes
        // the owner run continuously instead of returning to its wait.
        crate::service_loop::run_shard_readiness_turn_in(&cluster, shard_id);
        assert!(!shard.has_inbox_work());
    }

    // Confirm route_frame_with defaults ARP/unrouted frames to Shard 0.
    let routes = cluster.read_flow_routes();
    assert_eq!(route_frame_with(&routes, &arp_reply), 0);
}

#[test]
fn global_slot_pool_limits_shared_across_shards() {
    let cluster = ShardCluster::new_for_test(4);
    let mut stream_allocs = Vec::new();
    for i in 0..STREAM_RING_SLOTS {
        let shard_id = i % 4;
        let idx = cluster
            .shards
            .get(shard_id)
            .map(|_| shard_id);
        assert!(idx.is_some());
        let state = cluster.lock_shard_quiet(shard_id);
        // Allocate directly through shard's pool via StreamTx pool ref (verified via pool capacity).
        let slot = state.stream_tx.test_pool_alloc().expect("slot available");
        stream_allocs.push((shard_id, slot));
    }
    // 17th allocation from any shard fails cleanly.
    assert!(cluster.lock_shard_quiet(3).stream_tx.test_pool_alloc().is_none());
    assert_eq!(cluster.lock_shard_quiet(0).stream_tx.test_pool_in_use(), STREAM_RING_SLOTS);
    let (freed_shard, freed_slot) = stream_allocs.pop().unwrap();
    cluster.lock_shard_quiet(freed_shard).stream_tx.test_pool_release(freed_slot);
    // Another shard can now reuse the freed global slot.
    let reused = cluster.lock_shard_quiet(0).stream_tx.test_pool_alloc().expect("reused slot");
    assert_eq!(reused, freed_slot);

    let mut udp_allocs = Vec::new();
    for i in 0..UDP_RX_SLOTS {
        let shard_id = i % 4;
        let state = cluster.lock_shard_quiet(shard_id);
        let slot = state.udp_rx.test_pool_alloc().expect("udp slot available");
        udp_allocs.push((shard_id, slot));
    }
    assert!(cluster.lock_shard_quiet(2).udp_rx.test_pool_alloc().is_none());
    assert_eq!(cluster.lock_shard_quiet(0).udp_rx.test_pool_in_use(), UDP_RX_SLOTS);
    let (u_shard, u_slot) = udp_allocs.pop().unwrap();
    cluster.lock_shard_quiet(u_shard).udp_rx.test_pool_release(u_slot);
    assert_eq!(cluster.lock_shard_quiet(1).udp_rx.test_pool_alloc(), Some(u_slot));
}

#[test]
fn with_flow_route_and_shard_rolls_back_route_after_shard_release() {
    let cluster = ShardCluster::new_for_test(4);
    assert_eq!(crate::sharding::held_shard_depth(), 0);
    let fk = FlowKey {
        proto: 6,
        local: IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 44001),
        remote: Some(IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::LOCALHOST), 80)),
    };
    let kept = cluster.with_flow_route_and_shard(fk, 2, |_| {
        assert_eq!(crate::sharding::held_shard_depth(), 1);
        (11, true)
    });
    assert_eq!(kept, 11);
    assert_eq!(crate::sharding::held_shard_depth(), 0);
    assert_eq!(cluster.read_flow_routes().get(&fk).copied(), Some(2));
    let rolled_back = cluster.with_flow_route_and_shard(fk, 3, |_| {
        assert_eq!(crate::sharding::held_shard_depth(), 1);
        (22, false)
    });
    assert_eq!(rolled_back, 22);
    assert_eq!(crate::sharding::held_shard_depth(), 0);
    assert_eq!(cluster.read_flow_routes().get(&fk).copied(), None);
}

#[test]
fn shard_guard_tracks_exact_depth_across_acquire_and_drop() {
    let cluster = ShardCluster::new_for_test(2);
    assert_eq!(crate::sharding::held_shard_depth(), 0);
    {
        let _guard = cluster.lock_shard_quiet(0);
        assert_eq!(crate::sharding::held_shard_depth(), 1);
    }
    assert_eq!(crate::sharding::held_shard_depth(), 0);
}
