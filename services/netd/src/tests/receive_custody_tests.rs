use super::*;
use crate::receive_turn::service_received_request_with;
use core::cell::Cell;

fn request(now: u64) -> NetdIpcRequest {
    NetdIpcRequest {
        version: NETD_IPC_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        pid: 7,
        tid: 8,
        deadline_ns: now + 5_000_000,
        ..NetdIpcRequest::default()
    }
}

#[test]
fn maintenance_requires_exact_live_kernel_sender_and_cannot_create_or_duplicate_sockets() {
    let now = 1_000_000_000;
    for (sender_pid, sender_tid, op, expected) in [
        (0, 42, SYSCALL_OFFLOAD_OP_LINUX_CLOSE, 0),
        (0, 42, NETD_IPC_OP_REF_MAINTENANCE, 0),
        (7, 42, NETD_IPC_OP_REF_MAINTENANCE, libc::EACCES),
        (0, 0, NETD_IPC_OP_REF_MAINTENANCE, libc::EACCES),
        (7, 42, SYSCALL_OFFLOAD_OP_LINUX_CLOSE, libc::EACCES),
        (0, 0, SYSCALL_OFFLOAD_OP_LINUX_CLOSE, libc::EACCES),
        (0, 42, SYSCALL_OFFLOAD_OP_LINUX_SOCKET, libc::EINVAL),
        (0, 42, SYSCALL_OFFLOAD_OP_LINUX_DUP, libc::EINVAL),
    ] {
        let mut request = NetdIpcRequest {
            pid: 0, tid: 42, op, socket_token: 9,
            operation_hi: 7, operation_lo: 1, ..request(now)
        };
        let called = Cell::new(false);
        let mut status = -1;
        let result = service_received_request_with(
            ReceivedNetdRequest {
                result: NETD_IPC_REQUEST_HEADER_SIZE as i64,
                request: &mut request, reply_cap: 11, sender_pid, sender_tid,
            },
            || now,
            |_, _, _| { called.set(true); Some(0) },
            |_, response| { status = response.status; 0 },
        );
        assert_eq!(result, ReceiveTurn::Replied { status: 0, poll_after_reply: true });
        assert_eq!(status, expected);
        assert_eq!(called.get(), expected == 0);
    }
}

#[test]
fn empty_request_gets_one_terminal_reply_then_the_next_live_request_is_admitted() {
    let now = 1_000_000_000;
    let dispatches = Cell::new(0);
    let clock_reads = Cell::new(0);
    let mut replies = Vec::new();
    for (received, reply_cap) in [
        (-i64::from(libc::EAGAIN), 0),
        (0, 11),
        (NETD_IPC_REQUEST_HEADER_SIZE as i64, 12),
    ] {
        let mut request = request(now);
        let result = service_received_request_with(
            ReceivedNetdRequest {
                result: received,
                request: &mut request,
                reply_cap,
                sender_pid: 7,
                sender_tid: 8,
            },
            || {
                clock_reads.set(clock_reads.get() + 1);
                now
            },
            |request, response, cap| {
                assert_eq!(cap, 12);
                assert!(request.deadline_ns > now);
                dispatches.set(dispatches.get() + 1);
                response.value = 99;
                Some(0)
            },
            |cap, response| {
                replies.push((cap, response.status, response.value));
                0
            },
        );
        assert_eq!(
            result,
            if received < 0 {
                ReceiveTurn::Retry
            } else {
                ReceiveTurn::Replied {
                    status: 0,
                    poll_after_reply: true,
                }
            }
        );
    }
    assert_eq!(replies, [(11, libc::EINVAL, 0), (12, 0, 99)]);
    assert_eq!(dispatches.get(), 1);
    assert_eq!(
        clock_reads.get(),
        1,
        "only an authenticated valid frame needs time admission"
    );
}

#[test]
fn empty_reply_refusal_is_not_misclassified_as_an_idle_receive() {
    let mut request = request(1_000_000_000);
    let mut replies = 0;
    let result = service_received_request_with(
        ReceivedNetdRequest {
            result: 0,
            request: &mut request,
            reply_cap: 11,
            sender_pid: 7,
            sender_tid: 8,
        },
        || panic!("malformed request read the clock"),
        |_, _, _| panic!("malformed request reached dispatch"),
        |cap, response| {
            assert_eq!(cap, 11);
            assert_eq!(response.status, libc::EINVAL);
            replies += 1;
            -i64::from(libc::EPIPE)
        },
    );
    assert_eq!(replies, 1);
    assert_eq!(
        result,
        ReceiveTurn::Replied {
            status: -i64::from(libc::EPIPE),
            poll_after_reply: true
        }
    );
}

#[test]
fn deferred_admission_transfers_reply_custody_without_replying_twice() {
    let now = 1_000_000_000;
    let mut request = request(now);
    let result = service_received_request_with(
        ReceivedNetdRequest {
            result: NETD_IPC_REQUEST_HEADER_SIZE as i64,
            request: &mut request,
            reply_cap: 12,
            sender_pid: 7,
            sender_tid: 8,
        },
        || now,
        |_, _, cap| {
            assert_eq!(cap, 12);
            None
        },
        |_, _| panic!("deferred request replied before its owner completed"),
    );
    assert_eq!(result, ReceiveTurn::Deferred);
}

#[test]
fn compact_service_request_enforces_whitelist_budget_and_exact_sender_ownership() {
    use crate::receive_turn::{service_compact_request, service_compact_udp_tx_from_slot};
    use rustos_user_abi::syscall::{
        NETD_COMPACT_ABI_VERSION, NETD_COMPACT_OP_POLL_ONE, NETD_COMPACT_OP_UDP_TX_SLOT,
        NETD_UDP_TX_CONSUMED_SEQ_OFFSET, NETD_UDP_TX_HEADER_BYTES, NETD_UDP_TX_SLOT_BYTES,
        NetdCompactRequest, NetdUdpTxSlotHeader,
    };

    // Zero sender pid/tid is refused with EACCES.
    let valid_poll = NetdCompactRequest::poll_one(0x1234, 0x0001, 16);
    assert_eq!(
        service_compact_request(&valid_poll, 0, 8).status(),
        libc::EACCES as u16
    );
    assert_eq!(
        service_compact_request(&valid_poll, 7, 0).status(),
        libc::EACCES as u16
    );

    // Zero budget_ms or wrong version or unknown compact op is refused with EINVAL.
    assert_eq!(
        service_compact_request(&NetdCompactRequest::poll_one(0x1234, 0x0001, 0), 7, 8).status(),
        libc::EINVAL as u16
    );
    assert_eq!(
        service_compact_request(&NetdCompactRequest::new(99, 16, 0, 0x1234), 7, 8).status(),
        libc::EINVAL as u16
    );
    let mut bad_ver = valid_poll;
    bad_ver.words[0] = (bad_ver.words[0] & !0xff) | 2;
    assert_eq!(
        service_compact_request(&bad_ver, 7, 8).status(),
        libc::EINVAL as u16
    );

    // Unknown socket token on POLL_ONE evaluates inline and reports EBADF.
    let poll_resp = service_compact_request(&valid_poll, 7, 8);
    assert_eq!(poll_resp.op(), NETD_COMPACT_OP_POLL_ONE);
    assert_eq!(poll_resp.status(), libc::EBADF as u16);

    // TX slot rejects mismatched sender pid/tid before touching send().
    let mut page = [0_u8; NETD_UDP_TX_SLOT_BYTES];
    let hdr = NetdUdpTxSlotHeader {
        version: u16::from(NETD_COMPACT_ABI_VERSION),
        flags: 0,
        data_len: 5,
        addr_len: 0,
        msg_flags: libc::MSG_DONTWAIT as u32,
        seq: 11,
        pid: 7,
        tid: 8,
        socket_token: 0xabcd,
        consumed_seq: 0,
        reserved: 0,
    };
    unsafe {
        core::ptr::write(page.as_mut_ptr().cast::<NetdUdpTxSlotHeader>(), hdr);
        core::ptr::copy_nonoverlapping(b"hello".as_ptr(), page.as_mut_ptr().add(NETD_UDP_TX_HEADER_BYTES), 5);
    }
    let mismatch = service_compact_udp_tx_from_slot(
        page.as_ptr(),
        0xabcd,
        libc::MSG_DONTWAIT as u16,
        99,
        8,
        |_, _| panic!("mismatched sender reached UDP send"),
    );
    assert_eq!(mismatch.status(), libc::EACCES as u16);

    let ok = service_compact_udp_tx_from_slot(
        page.as_ptr(),
        0xabcd,
        libc::MSG_DONTWAIT as u16,
        7,
        8,
        |addr, data| {
            assert!(addr.is_empty());
            assert_eq!(data, b"hello");
            Ok(5)
        },
    );
    assert_eq!(ok.op(), NETD_COMPACT_OP_UDP_TX_SLOT);
    assert_eq!(ok.status(), 0);
    assert_eq!(ok.value(), 5);
    let consumed = u64::from_ne_bytes(
        page[NETD_UDP_TX_CONSUMED_SEQ_OFFSET..NETD_UDP_TX_CONSUMED_SEQ_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(consumed, 11);
}
