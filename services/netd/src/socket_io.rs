//! `send*`/`recv*` entry points for the sockets netd owns: INET (TCP, UDP, ICMP) and `AF_NETLINK`.
//!
//! `AF_UNIX` data movement is kernel-local (`docs/ai/abi/unix-socket.md`) and never reaches netd.

use super::*;

pub(super) fn handle_send(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_send_in(global_cluster(), request, response)
}

pub(super) fn handle_send_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    match loc {
        SocketLocation::Inet(shard_id) => {
            let is_datagram = {
                let state = cluster.lock_shard_quiet(shard_id);
                let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
                    return libc::EBADF;
                };
                inet.transport.is_datagram()
            };
            if is_datagram {
                return inet_datagram::send_in_cluster(cluster, request, response);
            }
            let mut state = cluster.lock_shard(shard_id);
            if !state.inet_sockets.contains_key(&request.socket_token) {
                return libc::EBADF;
            }
            if request.op == SYSCALL_OFFLOAD_OP_LINUX_SENDMSG {
                // The sendmsg envelope is a 16-byte header plus data and control
                // sections; only the data section is TCP stream payload. TCP has
                // no ancillary data, so a control section is refused.
                let (data, control) = match split_sendmsg_payload(request) {
                    Ok(sections) => sections,
                    Err(errno) => return errno,
                };
                if !control.is_empty() {
                    return libc::EOPNOTSUPP;
                }
                return handle_inet_send_in_state(
                    &mut state,
                    request,
                    &request.payload[data],
                    response,
                );
            }
            let len = request.payload_len as usize;
            handle_inet_send_in_state(&mut state, request, &request.payload[..len], response)
        }
        SocketLocation::Netlink => {
            let (data, control) = if request.op == SYSCALL_OFFLOAD_OP_LINUX_SENDMSG {
                match split_sendmsg_payload(request) {
                    Ok(sections) => sections,
                    Err(errno) => return errno,
                }
            } else {
                let len = request.payload_len as usize;
                (0..len, len..len)
            };
            let mut state = cluster.lock_shard(0);
            match netlink::send_message(
                &mut state,
                request,
                &request.payload[data],
                &request.payload[control],
            ) {
                Ok(sent) => {
                    response.value = sent as u64;
                    0
                }
                Err(errno) => errno,
            }
        }
    }
}

/// Split a SENDMSG envelope into its data and control byte ranges inside
/// `request.payload`, rejecting any section that leaves the received payload.
pub(super) fn split_sendmsg_payload(
    request: &NetdIpcRequest,
) -> Result<(std::ops::Range<usize>, std::ops::Range<usize>), i32> {
    let payload_len = request.payload_len as usize;
    if payload_len < NETD_SENDMSG_PAYLOAD_HEADER_SIZE || payload_len > request.payload.len() {
        return Err(libc::EINVAL);
    }
    let data_len = u32::from_ne_bytes(request.payload[0..4].try_into().unwrap_or([0; 4])) as usize;
    let control_len =
        u32::from_ne_bytes(request.payload[4..8].try_into().unwrap_or([0; 4])) as usize;
    let data_start = NETD_SENDMSG_PAYLOAD_HEADER_SIZE;
    let control_start = data_start.checked_add(data_len).ok_or(libc::EINVAL)?;
    let end = control_start.checked_add(control_len).ok_or(libc::EINVAL)?;
    if end > payload_len {
        return Err(libc::EINVAL);
    }
    Ok((data_start..control_start, control_start..end))
}

pub(super) fn handle_recv(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> i32 {
    handle_recv_in(global_cluster(), request, response)
}

pub(super) fn handle_recv_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let mut state = cluster.lock_shard(loc.shard_id());
    if let Some(inet) = state.inet_sockets.get(&request.socket_token) {
        if inet.transport.is_datagram() {
            // Dequeuing a datagram frees receive space but sends nothing:
            // UDP and ICMP advertise no window, so no owner turn is owed.
            let status = inet_datagram::recv_in_state(&mut state, request, response);
            state.suppress_local_work_wake();
            return status;
        }
        // Draining TCP bytes only needs an owner turn when it opens the
        // advertised receive window enough for smoltcp to emit a window update.
        let (status, wake) = inet_tcp::handle_inet_recv_with_wake(&mut state, request, response);
        if !wake {
            state.suppress_local_work_wake();
        }
        return status;
    }
    // A netlink `recvmsg` reply carries the msghdr envelope the kernel parses;
    // `recvfrom` carries the bare datagram.
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_RECVMSG {
        netlink::handle_recvmsg(&mut state, request, response)
    } else {
        netlink::handle_recv(&mut state, request, response)
    }
}
