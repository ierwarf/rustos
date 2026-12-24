use super::*;

/// Every supported socket creation/accept publishes initial references only
/// through the exact timely reply. Errors carry no prepared descriptors.
pub(super) fn netd_reply_uses_prepared_socket_header(request: &NetdRequestHeader) -> bool {
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_SOCKET => {
            ((request.arg0 == linux_abi::AF_INET || request.arg0 == linux_abi::AF_INET6)
                && rustos_user_abi::syscall::net_broker_inet_socket_shape_valid(
                    request.arg0,
                    request.arg1,
                    request.arg2,
                ))
                || rustos_user_abi::syscall::net_broker_netlink_socket_shape_valid(
                    request.arg0,
                    request.arg1,
                    request.arg2,
                )
        }
        SYSCALL_OFFLOAD_OP_LINUX_ACCEPT => true,
        _ => false,
    }
}

#[cfg(test)]
pub(super) fn netd_reply_uses_prepared_socket(request: &NetdIpcRequest) -> bool {
    let header = read_unaligned::<NetdRequestHeader>(&as_bytes(request)[..NETD_IPC_REQUEST_HEADER_SIZE]);
    netd_reply_uses_prepared_socket_header(&header)
}

/// Matches `services/netd/src/blocking.rs`: non-ICMP `SOCKET` and nonblocking
/// `ACCEPT` run inline on netd's receive thread and may use a pinned rendezvous
/// frame carrying their broker-prepared descriptor; ICMP `SOCKET` and blocking
/// `ACCEPT` detach to worker pools and stay queued.
pub(super) const fn netd_prepared_socket_reply_authority(
    header: &NetdRequestHeader,
    status_flags: u64,
) -> ipc_ops::ReplyAuthority {
    match header.op {
        SYSCALL_OFFLOAD_OP_LINUX_SOCKET if header.arg2 != linux_abi::IPPROTO_ICMP => {
            ipc_ops::ReplyAuthority::ReceiveThread
        }
        SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
            if header.arg3 & linux_abi::SOCK_NONBLOCK != 0
                || status_flags & linux_abi::O_NONBLOCK != 0 =>
        {
            ipc_ops::ReplyAuthority::ReceiveThread
        }
        _ => ipc_ops::ReplyAuthority::Detachable,
    }
}

pub(super) fn call_netd_socket_ipc_request_impl<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    timeout_ms: Option<u64>,
) -> Result<NetdResponseView, i64> {
    let start_ticks = crate::arch::rtc::ticks();
    let op = request.op;
    let flags = request.flags;
    let pid = request.pid;
    let tid = request.tid;
    let header = request.header;
    let status_flags = request.status_flags;
    if header.op == SYSCALL_OFFLOAD_OP_LINUX_SOCKET {
        crate::user::syscall::linux::service_ops::vfs_socket::netd_throttle_socket_creation_backlog();
    }
    let request_bytes = request.sync_wire_bytes()?;
    let class_timeout_ms = match timeout_ms {
        Some(timeout_ms) => deadline::netd_timeout_class(op).cap_timeout_ms(timeout_ms),
        None => deadline::netd_timeout_class(op).timeout_ms(),
    };
    let reply_deadline = ipc_ops::service_reply_deadline_for_service(
        IPC_SERVICE_NETD,
        request_bytes,
        class_timeout_ms,
    );
    let authority = netd_prepared_socket_reply_authority(&header, status_flags);
    let (response, entries) =
        ipc_ops::call_service_endpoint_with_received_entries_until_with_authority(
            IPC_SERVICE_NETD,
            request_bytes,
            1,
            reply_deadline,
            authority,
        )?;
    let elapsed_ms = ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks());
    diagnostics::log_slow_service_call(
        "netd",
        op,
        elapsed_ms,
        pid,
        tid,
        response.len() as i64,
        Some("reply-bound-socket"),
    );

    let decoded = match decode_netd_response_view(op, flags, response) {
        Ok(decoded) => decoded,
        Err(errno) => {
            ipc_ops::drop_transfer_entries(entries);
            return Err(errno);
        }
    };
    if decoded.status != 0 {
        ipc_ops::drop_transfer_entries(entries);
        return super::finish_netd_response_view(
            decoded,
            super::super::vfs_meta::consume_netd_release_payload_header,
        );
    }
    let accept_payload = (header.op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT && header.arg1 != 0)
        .then(|| decoded.payload().to_vec());
    install_prepared_netd_socket_response_view(
        &header,
        decoded,
        entries,
        ipc_ops::drop_transfer_entries,
        || ipc_ops::reply_deadline_expired(reply_deadline),
        |entries| {
            let prepared = ipc_ops::prepare_transfer_entries_for_current_process(entries)?;
            let fds = prepared.fds()?;
            if let Some(payload) = accept_payload.as_deref() {
                super::super::vfs_meta::write_current_sockaddr_payload(
                    header.arg1,
                    header.arg2,
                    payload,
                )?;
            }
            if ipc_ops::reply_deadline_expired(reply_deadline) {
                return Err(LINUX_ETIMEDOUT);
            }
            prepared.commit()?;
            Ok(fds)
        },
    )
}

pub(super) fn install_prepared_netd_socket_response_view(
    request: &NetdRequestHeader,
    mut decoded: NetdResponseView,
    entries: Vec<multitask::TransferredHandleEntry>,
    discard: impl FnOnce(Vec<multitask::TransferredHandleEntry>),
    deadline_expired: impl FnOnce() -> bool,
    install: impl FnOnce(Vec<multitask::TransferredHandleEntry>) -> Result<Vec<i32>, i64>,
) -> Result<NetdResponseView, i64> {
    if !prepared_netd_socket_response_matches_header(request, &decoded.header, entries.as_slice()) {
        discard(entries);
        return Err(LINUX_EINVAL);
    }
    if deadline_expired() {
        discard(entries);
        return Err(LINUX_ETIMEDOUT);
    }
    let installed = install(entries)?;
    let fd = installed[0];
    decoded.value = fd as u64;
    decoded.payload_len = 0;
    Ok(decoded)
}

/// Test-facing adapter preserving the boxed `NetdIpcResponse` signature.
#[cfg(test)]
pub(super) fn install_prepared_netd_socket_response(
    request: &NetdIpcRequest,
    mut decoded: alloc::boxed::Box<NetdIpcResponse>,
    entries: Vec<multitask::TransferredHandleEntry>,
    discard: impl FnOnce(Vec<multitask::TransferredHandleEntry>),
    deadline_expired: impl FnOnce() -> bool,
    install: impl FnOnce(Vec<multitask::TransferredHandleEntry>) -> Result<Vec<i32>, i64>,
) -> Result<alloc::boxed::Box<NetdIpcResponse>, i64> {
    let req_header =
        read_unaligned::<NetdRequestHeader>(&as_bytes(request)[..NETD_IPC_REQUEST_HEADER_SIZE]);
    let resp_header =
        read_unaligned::<NetdResponseHeader>(&as_bytes(&*decoded)[..NETD_IPC_RESPONSE_HEADER_SIZE]);
    if !prepared_netd_socket_response_matches_header(&req_header, &resp_header, entries.as_slice()) {
        discard(entries);
        return Err(LINUX_EINVAL);
    }
    if deadline_expired() {
        discard(entries);
        return Err(LINUX_ETIMEDOUT);
    }
    let installed = install(entries)?;
    let fd = installed[0];
    decoded.value = fd as u64;
    decoded.payload_len = 0;
    Ok(decoded)
}

pub(super) fn prepared_netd_socket_response_matches_header(
    request: &NetdRequestHeader,
    decoded: &NetdResponseHeader,
    entries: &[multitask::TransferredHandleEntry],
) -> bool {
    let accept = request.op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT;
    let socket_type = if accept {
        linux_abi::SOCK_STREAM
            | (request.arg3 & (linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC))
    } else {
        request.arg1
    };
    let expected_status_flags = socket_type & linux_abi::SOCK_NONBLOCK;
    let expected_fd_flags = if socket_type & linux_abi::SOCK_CLOEXEC != 0 {
        multitask::FD_CLOEXEC
    } else {
        0
    };
    if decoded.reserved0 != 0
        || decoded.reserved1 != 0
        || decoded.value == 0
        || entries.len() != 1
        || (!accept && decoded.payload_len != 0)
    {
        return false;
    }
    let domain = if accept {
        request.arg5
    } else {
        request.arg0
    };
    let protocol = if accept { 0 } else { request.arg2 };
    let entry = &entries[0];
    if entry.entry().fd_flags() != expected_fd_flags
        || entry.entry().status_flags() != expected_status_flags
    {
        return false;
    }
    let token = decoded.value;
    match entry.entry().handle() {
        multitask::KernelHandle::InetSocket(socket) => {
            (domain == linux_abi::AF_INET
                || domain == linux_abi::AF_INET6
                || domain == rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK)
                && socket.token_id() == token
                && socket.domain() == domain
                && socket.type_() == (socket_type & linux_abi::SOCK_TYPE_MASK)
                && (socket.protocol() == protocol
                    || (accept && socket.protocol() == linux_abi::IPPROTO_TCP))
        }
        _ => false,
    }
}

#[cfg(test)]
pub(super) fn prepared_netd_socket_response_matches(
    request: &NetdIpcRequest,
    decoded: &NetdIpcResponse,
    entries: &[multitask::TransferredHandleEntry],
) -> bool {
    let req_header =
        read_unaligned::<NetdRequestHeader>(&as_bytes(request)[..NETD_IPC_REQUEST_HEADER_SIZE]);
    let resp_header =
        read_unaligned::<NetdResponseHeader>(&as_bytes(decoded)[..NETD_IPC_RESPONSE_HEADER_SIZE]);
    prepared_netd_socket_response_matches_header(&req_header, &resp_header, entries)
}
