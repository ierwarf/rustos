//! Unit tests for `runtimed::dbus`.
use super::*;

fn start_test_bus(path: &Path) -> RawFd {
    let listener = bind_unix_socket(path.to_str().unwrap(), 0o600, None).unwrap();
    let mut fds = [0_i32; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) }, 0);
    let wake_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let registry: &'static Mutex<BrokerRegistry> = Box::leak(Box::new(Mutex::new(BrokerRegistry {
        listeners: vec![ListenerEntry {
            bus: BusKind::System,
            listener,
        }],
        wake_write_fd: fds[1],
    })));
    std::thread::spawn(move || run_broker_loop(wake_read, registry));
    fds[1]
}

fn sasl_handshake(stream: &mut UnixStream) {
    let uid_str = unsafe { libc::geteuid() }.to_string();
    let hex_uid: String = uid_str.bytes().map(|b| format!("{b:02x}")).collect();
    stream.write_all(format!("\0AUTH EXTERNAL {hex_uid}\r\n").as_bytes()).unwrap();
    let mut line = [0_u8; 256];
    let n = stream.read(&mut line).unwrap();
    let text = std::str::from_utf8(&line[..n]).unwrap();
    assert!(text.starts_with("OK "), "{text:?}");
    stream.write_all(b"NEGOTIATE_UNIX_FD\r\n").unwrap();
    let n = stream.read(&mut line).unwrap();
    assert!(std::str::from_utf8(&line[..n]).unwrap().starts_with("ERROR "));
    stream.write_all(b"BEGIN\r\n").unwrap();
}

fn read_dbus_msg(stream: &mut UnixStream, buf: &mut Vec<u8>) -> DbusMessage {
    let mut tmp = [0_u8; 4096];
    loop {
        if let Some((msg, consumed)) = DbusMessage::decode(buf).unwrap() {
            buf.drain(..consumed);
            return msg;
        }
        let n = stream.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[test]
fn sasl_external_and_dbus_driver_round_trip() {
    let dir = std::env::temp_dir().join(format!("rustos-dbus-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("system_bus_socket");
    let _wake = start_test_bus(&sock);

    let mut c1 = UnixStream::connect(&sock).unwrap();
    c1.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    sasl_handshake(&mut c1);

    let hello = DbusMessage {
        endian: b'l',
        msg_type: MSG_METHOD_CALL,
        flags: 0,
        serial: 1,
        path: Some(String::from("/org/freedesktop/DBus")),
        interface: Some(String::from("org.freedesktop.DBus")),
        member: Some(String::from("Hello")),
        error_name: None,
        reply_serial: None,
        destination: Some(String::from("org.freedesktop.DBus")),
        sender: None,
        signature: String::new(),
        body: Vec::new(),
    };
    c1.write_all(&hello.encode()).unwrap();

    let mut buf1 = Vec::new();
    let reply = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(reply.msg_type, MSG_METHOD_RETURN);
    assert_eq!(reply.reply_serial, Some(1));
    let unique1 = BodyReader::new(reply.endian, &reply.body).read_str().unwrap();
    assert!(unique1.starts_with(":1."), "{unique1}");
    let acq = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(acq.msg_type, MSG_SIGNAL);
    assert_eq!(acq.member.as_deref(), Some("NameAcquired"));

    // RequestName + NameHasOwner + GetNameOwner + ListNames + AddMatch
    let mut req_body = Vec::new();
    encode_string(&mut req_body, "org.example.Test");
    encode_u32(&mut req_body, 0);
    c1.write_all(
        &DbusMessage {
            endian: b'l',
            msg_type: MSG_METHOD_CALL,
            flags: 0,
            serial: 2,
            path: Some(String::from("/org/freedesktop/DBus")),
            interface: Some(String::from("org.freedesktop.DBus")),
            member: Some(String::from("RequestName")),
            error_name: None,
            reply_serial: None,
            destination: Some(String::from("org.freedesktop.DBus")),
            sender: None,
            signature: String::from("su"),
            body: req_body,
        }
        .encode(),
    )
    .unwrap();
    let acq2 = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(acq2.member.as_deref(), Some("NameAcquired"));
    let r2 = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(BodyReader::new(r2.endian, &r2.body).read_u32().unwrap(), 1);

    let mut has_body = Vec::new();
    encode_string(&mut has_body, "org.example.Test");
    c1.write_all(
        &DbusMessage {
            endian: b'l',
            msg_type: MSG_METHOD_CALL,
            flags: 0,
            serial: 3,
            path: Some(String::from("/org/freedesktop/DBus")),
            interface: Some(String::from("org.freedesktop.DBus")),
            member: Some(String::from("NameHasOwner")),
            error_name: None,
            reply_serial: None,
            destination: Some(String::from("org.freedesktop.DBus")),
            sender: None,
            signature: String::from("s"),
            body: has_body,
        }
        .encode(),
    )
    .unwrap();
    let r3 = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(BodyReader::new(r3.endian, &r3.body).read_u32().unwrap(), 1);

    let mut missing_body = Vec::new();
    encode_string(&mut missing_body, "org.freedesktop.UPower");
    c1.write_all(
        &DbusMessage {
            endian: b'l',
            msg_type: MSG_METHOD_CALL,
            flags: 0,
            serial: 4,
            path: Some(String::from("/org/freedesktop/DBus")),
            interface: Some(String::from("org.freedesktop.DBus")),
            member: Some(String::from("GetNameOwner")),
            error_name: None,
            reply_serial: None,
            destination: Some(String::from("org.freedesktop.DBus")),
            sender: None,
            signature: String::from("s"),
            body: missing_body,
        }
        .encode(),
    )
    .unwrap();
    let r4 = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(r4.msg_type, MSG_ERROR);
    assert_eq!(r4.error_name.as_deref(), Some("org.freedesktop.DBus.Error.NameHasNoOwner"));

    // Second client routes a peer call to org.example.Test
    let mut c2 = UnixStream::connect(&sock).unwrap();
    c2.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    sasl_handshake(&mut c2);
    c2.write_all(&hello.encode()).unwrap();
    let mut buf2 = Vec::new();
    let _h2 = read_dbus_msg(&mut c2, &mut buf2);
    let _a2 = read_dbus_msg(&mut c2, &mut buf2);

    c2.write_all(
        &DbusMessage {
            endian: b'l',
            msg_type: MSG_METHOD_CALL,
            flags: 0,
            serial: 10,
            path: Some(String::from("/test")),
            interface: Some(String::from("org.example.Iface")),
            member: Some(String::from("Ping")),
            error_name: None,
            reply_serial: None,
            destination: Some(String::from("org.example.Test")),
            sender: None,
            signature: String::new(),
            body: Vec::new(),
        }
        .encode(),
    )
    .unwrap();
    let forwarded = read_dbus_msg(&mut c1, &mut buf1);
    assert_eq!(forwarded.member.as_deref(), Some("Ping"));
    assert!(forwarded.sender.as_deref().is_some_and(|s| s.starts_with(":1.")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn session_bus_only_serves_owner_and_root() {
    let creds = |uid| PeerCreds { pid: 7, uid };
    assert!(peer_allowed(BusKind::System, creds(1234)));
    assert!(peer_allowed(BusKind::Session(1000), creds(1000)));
    assert!(peer_allowed(BusKind::Session(1000), creds(0)));
    assert!(!peer_allowed(BusKind::Session(1000), creds(1001)));
}

#[test]
fn oversized_sasl_line_is_rejected_and_overflow_is_flagged() {
    let (a, _b) = UnixStream::pair().unwrap();
    a.set_nonblocking(true).unwrap();
    let mut client = BusClient {
        id: 1,
        bus: BusKind::System,
        stream: a,
        creds: PeerCreds { pid: 1, uid: 0 },
        auth: ClientAuthState::AwaitingNul,
        unique_name: None,
        in_buf: Vec::new(),
        out_buf: VecDeque::new(),
        matches: Vec::new(),
        overflowed: false,
    };
    assert!(client.queue_bytes(b"ok"));
    assert!(!client.overflowed);
    let big = vec![0_u8; MAX_CLIENT_OUT_BYTES];
    assert!(!client.queue_bytes(&big));
    assert!(client.overflowed);

    let mut state = BusState::new();
    client.in_buf.push(0);
    client.in_buf.extend_from_slice(&vec![b'A'; MAX_SASL_LINE_BYTES + 8]);
    client.in_buf.extend_from_slice(b"\r\n");
    state.clients.insert(1, client);
    assert!(!state.advance_sasl(1));
}
fn test_client(bus: BusKind, unique: &str) -> (BusClient, UnixStream) {
    let (a, b) = UnixStream::pair().unwrap();
    a.set_nonblocking(true).unwrap();
    (
        BusClient {
            id: 1,
            bus,
            stream: a,
            creds: PeerCreds { pid: 1, uid: 0 },
            auth: ClientAuthState::Authenticated,
            unique_name: Some(unique.to_owned()),
            in_buf: Vec::new(),
            out_buf: VecDeque::new(),
            matches: Vec::new(),
            overflowed: false,
        },
        b,
    )
}

#[test]
fn unique_route_requires_exact_published_name_and_bus() {
    let mut state = BusState::new();
    let (mut client, _peer) = test_client(BusKind::Session(1000), ":1.127");
    client.id = 127;
    state.clients.insert(client.id, client);
    let bus = BusKind::Session(1000);
    assert_eq!(state.find_owner(bus, ":1.127"), Some(127));
    for miss in [":1.+127", ":1.0127", ":2.127", ":1.128", ":1.18446744073709551616"] {
        assert_eq!(state.find_owner(bus, miss), None);
    }
    assert_eq!(state.find_owner(BusKind::Session(1001), ":1.127"), None);
    assert_eq!(state.find_owner(BusKind::System, ":1.127"), None);
    state.clients.get_mut(&127).unwrap().unique_name = None;
    assert_eq!(state.find_owner(bus, ":1.127"), None);
    state.clients.remove(&127);
    assert_eq!(state.find_owner(bus, ":1.127"), None);
}

#[test]
#[ignore = "manual route lookup benchmark (no IPC timing)"]
fn unique_route_lookup_benchmark() {
    use std::hint::black_box;
    use std::time::Instant;
    const SAMPLES: usize = 4096;
    let mut state = BusState::new();
    let mut peers = Vec::new();
    for id in 1..=MAX_BUS_CLIENTS as u64 {
        let (mut c, peer) = test_client(BusKind::System, &format!(":1.{id}"));
        c.id = id;
        state.clients.insert(id, c);
        peers.push(peer);
    }
    for name in [":1.1", ":1.64", ":1.128", ":1.129"] {
        let legacy = |value: &str| {
            state.clients.values()
                .find(|c| c.bus == BusKind::System && c.unique_name.as_deref() == Some(value))
                .map(|c| c.id)
        };
        let mut before = vec![0u128; SAMPLES];
        let mut after = vec![0u128; SAMPLES];
        for index in 0..SAMPLES {
            for new in [index % 2 == 0, index % 2 == 1] {
                let now = Instant::now();
                let got = if new { state.find_owner(BusKind::System, black_box(name)) }
                          else { legacy(black_box(name)) };
                let elapsed = now.elapsed().as_nanos();
                assert_eq!(black_box(got), legacy(name));
                if new { after[index] = elapsed; } else { before[index] = elapsed; }
            }
        }
        for (method, times) in [("scan", &mut before), ("key", &mut after)] {
            times.sort_unstable();
            println!("unique_route {name} {method} p50={} p99={} max={} ns",
                times[SAMPLES / 2 - 1], times[(SAMPLES * 99).div_ceil(100) - 1],
                times[SAMPLES - 1]);
        }
    }
}

fn driver_call(member: &str, serial: u32, arg: &str) -> DbusMessage {
    let mut body = Vec::new();
    encode_string(&mut body, arg);
    DbusMessage {
        endian: b'l',
        msg_type: MSG_METHOD_CALL,
        flags: 0,
        serial,
        path: Some(String::from("/org/freedesktop/DBus")),
        interface: Some(String::from("org.freedesktop.DBus")),
        member: Some(member.to_owned()),
        error_name: None,
        reply_serial: None,
        destination: Some(String::from("org.freedesktop.DBus")),
        sender: None,
        signature: String::from("s"),
        body,
    }
}

fn last_queued(client: &mut BusClient) -> DbusMessage {
    let bytes: Vec<u8> = client.out_buf.iter().copied().collect();
    let mut pos = 0;
    let mut last = None;
    while let Some((msg, used)) = DbusMessage::decode(&bytes[pos..]).unwrap() {
        pos += used;
        last = Some(msg);
    }
    last.expect("a queued reply")
}

#[test]
fn coalesced_messages_dispatch_in_order_and_preserve_one_partial_suffix() {
    let mut state = BusState::new();
    let (mut client, _peer) = test_client(BusKind::System, ":1.1");
    let first = driver_call("Hello", 71, "").encode();
    let second = driver_call("Hello", 72, "").encode();
    let third = driver_call("Hello", 73, "").encode();
    client.in_buf.extend_from_slice(&first);
    client.in_buf.extend_from_slice(&second);
    client.in_buf.extend_from_slice(&third[..13]);
    state.clients.insert(1, client);
    assert!(state.advance_messages(1));
    let client = state.clients.get_mut(&1).unwrap();
    assert_eq!(client.in_buf, third[..13]);
    let replies: Vec<u8> = client.out_buf.drain(..).collect();
    let (reply, used) = DbusMessage::decode(&replies).unwrap().unwrap();
    assert_eq!(reply.reply_serial, Some(71));
    let (reply, used_second) = DbusMessage::decode(&replies[used..]).unwrap().unwrap();
    assert_eq!(reply.reply_serial, Some(72));
    assert_eq!(used + used_second, replies.len());
    client.in_buf.extend_from_slice(&third[13..]);
    assert!(state.advance_messages(1));
    let client = state.clients.get_mut(&1).unwrap();
    assert!(client.in_buf.is_empty());
    assert_eq!(last_queued(client).reply_serial, Some(73));
}

#[test]
fn dbus_strings_require_one_terminating_nul_and_no_embedded_nul() {
    for endian in [b'l', b'B'] {
        let mut bytes = Vec::new();
        write_u32(endian, &mut bytes, 3);
        bytes.extend_from_slice(b"abc\0");
        let mut pos = 0;
        assert_eq!(read_dbus_str(endian, &bytes, &mut pos), Ok("abc"));
        assert_eq!(pos, bytes.len());
        bytes[7] = b'x';
        assert!(read_dbus_string(endian, &bytes, &mut 0).is_err());
        bytes[7] = 0;
        bytes[5] = 0;
        assert!(read_dbus_string(endian, &bytes, &mut 0).is_err());
        bytes.truncate(4);
        assert!(read_dbus_str(endian, &bytes, &mut 0).is_err());
    }
}

#[test]
fn rejected_match_and_name_registrations_are_errors_not_acknowledged() {
    let mut state = BusState::new();
    let (client, _peer) = test_client(BusKind::System, ":1.1");
    state.clients.insert(1, client);
    let creds = PeerCreds { pid: 1, uid: 0 };

    for i in 0..MAX_MATCHES_PER_CLIENT {
        let call = driver_call("AddMatch", 2 + i as u32, &format!("type='signal',member='M{i}'"));
        assert!(state.handle_driver_call(1, BusKind::System, ":1.1", creds, &call));
        let reply = last_queued(state.clients.get_mut(&1).unwrap());
        assert_eq!(reply.msg_type, MSG_METHOD_RETURN);
        state.clients.get_mut(&1).unwrap().out_buf.clear();
    }
    let call = driver_call("AddMatch", 9_000, "type='signal',member='Overflow'");
    assert!(state.handle_driver_call(1, BusKind::System, ":1.1", creds, &call));
    let client = state.clients.get_mut(&1).unwrap();
    assert_eq!(client.matches.len(), MAX_MATCHES_PER_CLIENT);
    let reply = last_queued(client);
    assert_eq!(reply.msg_type, MSG_ERROR);
    assert_eq!(reply.reply_serial, Some(9_000));
    assert_eq!(
        reply.error_name.as_deref(),
        Some("org.freedesktop.DBus.Error.LimitsExceeded")
    );
    client.out_buf.clear();

    for i in 0..MAX_NAMES_PER_CLIENT {
        let mut call = driver_call("RequestName", 10_000 + i as u32, &format!("org.example.N{i}"));
        encode_u32(&mut call.body, 0);
        call.signature = String::from("su");
        assert!(state.handle_driver_call(1, BusKind::System, ":1.1", creds, &call));
        state.clients.get_mut(&1).unwrap().out_buf.clear();
    }
    let mut call = driver_call("RequestName", 20_000, "org.example.Overflow");
    encode_u32(&mut call.body, 0);
    call.signature = String::from("su");
    assert!(state.handle_driver_call(1, BusKind::System, ":1.1", creds, &call));
    assert!(!state
        .names
        .contains_key(&(BusState::bus_scope(BusKind::System), String::from("org.example.Overflow"))));
    let reply = last_queued(state.clients.get_mut(&1).unwrap());
    assert_eq!(reply.msg_type, MSG_ERROR);
    assert_eq!(reply.reply_serial, Some(20_000));
}
