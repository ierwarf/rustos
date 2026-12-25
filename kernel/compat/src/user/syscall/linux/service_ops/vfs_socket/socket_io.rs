//! Socket-side `netd` batch polling and staged `writev` payload helpers.
//!
//! - **Owner:** `kernel-compat` owns compact/staged request framing, payload
//!   bounds, and bounded response decoding; `netd` owns socket readiness/I/O.
//! - **Boundary:** User iovecs and `netd` poll/write response envelopes are
//!   untrusted and validated for exact counts, sizes, and versions.
//! - **Lifecycle:** Encode datagrams via `netd_message` (never splitting them),
//!   send one request within its class deadline, and validate returned lengths.
//! - **Concurrency:** Stateless per-call staging with no kernel locks held
//!   across `netd` IPC; single-socket poll uses the compact readiness rail.
//! - **Failure:** Transport timeout on byte-moving ops surfaces `ETIMEDOUT`
//!   (unknown outcome), never `EAGAIN`; zero-length reads skip IPC dispatch.
//! - **Forbidden:** Never inject raw user bytes as a `netd_message` envelope,
//!   exceed `NETD_POLL_BATCH_MAX`, or split a datagram across requests.
//! - **Evidence:** `netd-deferred-reply/NetdDeferredReply` and
//!   `socket_io::datagram_regression_tests`.

use super::*;

fn new_netd_socket_staged_request<const INLINE: usize>(
    op: u16,
    socket_token: u64,
    deadline_ns: u64,
) -> NetdStagedRequest<INLINE> {
    let mut request = NetdStagedRequest::new_with_stamp(op, CallerStamp::current());
    request.socket_token = socket_token;
    request.deadline_ns = deadline_ns;
    // Only reference mutations use operation identities. Poll/writev do not
    // replay, so generating 128 bits of entropy per I/O proved no ownership.
    request
}

/// One socket's answer inside a batched netd readiness query.
pub type NetdPollOutcome = Result<(u32, u64), i64>;

/// Evaluate every `(socket_token, events)` pair with one netd round trip.
///
/// The transport result is `Err` only when the exchange itself failed (timeout,
/// revoked endpoint, malformed reply); a single socket that netd could not
/// evaluate is that entry's `Err(errno)` and never fails its neighbours. A
/// successful entry carries `(revents, generation)` with a non-zero generation.
pub fn poll_netd_socket_batch(
    queries: &[(u64, u32)],
    timeout_ms: u64,
) -> Result<Vec<NetdPollOutcome>, i64> {
    const QUERY: usize = size_of::<NetdPollQueryWire>();
    const RESULT: usize = size_of::<NetdPollResultWire>();
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    if queries.len() > NETD_POLL_BATCH_MAX {
        return Err(LINUX_EINVAL);
    }
    if queries.len() == 1 {
        let (token, events) = queries[0];
        let capped_ms = ipc_ops::ServiceIpcClass::ReadinessQuery.cap_timeout_ms(timeout_ms);
        let budget_ms = u16::try_from(capped_ms.max(1)).unwrap_or(u16::MAX);
        let compact_req =
            rustos_user_abi::syscall::NetdCompactRequest::poll_one(token, events, budget_ms);
        if let Some(resp) = ipc_ops::try_netd_compact_call(
            &compact_req,
            ipc_ops::ServiceIpcClass::ReadinessQuery,
            // Keep `budget_ms` as the caller's wait budget while giving the
            // transport round-trip the full `ReadinessQuery` ceiling (16 ms),
            // avoiding spurious 1 ms `ETIMEDOUT` aborts under burst load.
            None,
        )? {
            if resp.version() != rustos_user_abi::syscall::NETD_COMPACT_ABI_VERSION
                || resp.op() != rustos_user_abi::syscall::NETD_COMPACT_OP_POLL_ONE
            {
                return Err(LINUX_EINVAL);
            }
            let status = resp.status();
            let revents = resp.value();
            let generation = resp.detail();
            let outcome = match status {
                0 if generation != 0 => Ok((revents, generation)),
                0 => return Err(LINUX_EINVAL),
                errno => Err(i64::from(errno)),
            };
            return Ok(alloc::vec![outcome]);
        }
    }
    let transport_timeout_ms = ipc_ops::ServiceIpcClass::ReadinessQuery.cap_timeout_ms(u64::MAX);
    let mut request: NetdStagedRequest<512> = new_netd_socket_staged_request(
        NETD_IPC_OP_POLL_BATCH,
        0,
        super::super::vfs_meta::netd_deadline_after_class(
            ipc_ops::ServiceIpcClass::ReadinessQuery,
            None,
        ),
    );
    let total_bytes = queries.len() * QUERY;
    let payload = request.payload_mut(total_bytes)?;
    for (index, (token, events)) in queries.iter().copied().enumerate() {
        let offset = index * QUERY;
        payload[offset..offset + 8].copy_from_slice(&token.to_le_bytes());
        payload[offset + 8..offset + 12].copy_from_slice(&events.to_le_bytes());
        payload[offset + 12..offset + 16].copy_from_slice(&0_u32.to_le_bytes());
    }
    request.payload_len = total_bytes as u32;
    let response = call_netd_staged_request_with_timeout(&mut request, transport_timeout_ms)?;
    if response.value != queries.len() as u64
        || response.payload_len as usize != queries.len() * RESULT
    {
        return Err(LINUX_EINVAL);
    }
    let mut outcomes = Vec::with_capacity(queries.len());
    let resp_payload = response.payload();
    for index in 0..queries.len() {
        let bytes = &resp_payload[index * RESULT..(index + 1) * RESULT];
        let generation = u64::from_le_bytes(bytes[0..8].try_into().map_err(|_| LINUX_EINVAL)?);
        let revents = u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| LINUX_EINVAL)?);
        let status = i32::from_le_bytes(bytes[12..16].try_into().map_err(|_| LINUX_EINVAL)?);
        outcomes.push(match status {
            0 if generation != 0 => Ok((revents, generation)),
            0 => return Err(LINUX_EINVAL),
            errno if errno > 0 => Err(i64::from(errno)),
            _ => return Err(LINUX_EINVAL),
        });
    }
    Ok(outcomes)
}

pub(super) fn call_netd_socket_payload(snapshot: &super::super::vfs_meta::SocketSnapshot, fd: u64, op: u16, payload: &[u8]) -> Result<u64, i64> {
    let token = snapshot.token();
    let status_flags = snapshot.status_flags;
    if payload.len() > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    let timeout = (status_flags & linux_abi::O_NONBLOCK != 0)
        .then_some(super::super::vfs_meta::netd_nonblocking_stream_reply_limit_ms());
    let class = timeout.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| super::super::ipc_helpers::deadline::netd_timeout_class(op));
    let mut request: NetdStagedRequest<512> = new_netd_socket_staged_request(
        op, token, super::super::vfs_meta::netd_deadline_after_class(class, timeout),
    );
    request.arg0 = fd;
    request.status_flags = status_flags;
    populate_writev_socket_payload(&mut request, snapshot, payload)?;
    let response = if status_flags & linux_abi::O_NONBLOCK != 0 {
        // Transport `ETIMEDOUT` is an Unknown outcome, never `EAGAIN`: netd
        // still runs the queued write, so a retry would duplicate bytes.
        call_netd_staged_request_with_timeout(&mut request, super::super::vfs_meta::netd_nonblocking_stream_reply_limit_ms())?
    } else {
        call_netd_staged_request(&mut request)?
    };
    if response.value > payload.len() as u64 { return Err(LINUX_EIO); }
    Ok(response.value)
}

pub(super) fn socket_read_with_length(len: u64, read: impl FnOnce() -> u64) -> u64 {
    if len == 0 { 0 } else { read() }
}

fn populate_writev_socket_payload<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    snapshot: &super::super::vfs_meta::SocketSnapshot,
    payload: &[u8],
) -> Result<(), i64> {
    if snapshot.is_datagram() {
        let needed = rustos_user_abi::syscall::netd_message::HEADER_SIZE
            .checked_add(payload.len())
            .ok_or(LINUX_EMSGSIZE)?;
        let dst = request.payload_mut(needed)?;
        request.payload_len =
            rustos_user_abi::syscall::netd_message::encode(dst, payload, &[], 0, &[])
                .ok_or(LINUX_EMSGSIZE)? as u32;
    } else {
        request.write_payload(payload).map_err(|_| LINUX_EMSGSIZE)?;
    }
    Ok(())
}

#[cfg(test)]
mod datagram_regression_tests {
    use super::*;
    use rustos_user_abi::syscall::netd_message;

    #[test]
    fn nonblocking_stream_write_waits_the_state_mutation_lease_not_the_100ms_rail() {
        // A lost reply of a byte-moving call is Unknown (ETIMEDOUT). The
        // nonblocking rail must therefore not be shorter than the blocking
        // lease, and the call class must be the state-mutation class.
        assert_eq!(
            super::super::super::super::vfs_meta::netd_nonblocking_stream_reply_limit_ms(),
            rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS
        );
        assert!(matches!(
            super::super::super::super::ipc_helpers::deadline::netd_timeout_class(
                SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            ),
            ipc_ops::ServiceIpcClass::StateMutation
        ));
    }

    #[test]
    fn zero_length_read_does_not_dispatch_or_consume_a_queued_packet() {
        let mut queued = true;
        assert_eq!(socket_read_with_length(0, || { queued = false; 9 }), 0);
        assert!(queued);
        assert_eq!(socket_read_with_length(1, || { queued = false; 1 }), 1);
        assert!(!queued);
    }

    #[test]
    fn writev_data_cannot_inject_a_datagram_envelope_and_empty_payloads_are_messages() {
        let snapshot = super::super::super::super::vfs_meta::SocketSnapshot {
            handle: multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(9, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17)), status_flags: 0,
        };
        let mut injected = [0; 64];
        let len = netd_message::encode(&mut injected, b"query", &[], 0, &[7; 16]).unwrap();
        for payload in [&injected[..len], &b""[..]] {
            let mut request: NetdStagedRequest<512> = NetdStagedRequest::new_with_stamp(
                SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                CallerStamp::default(),
            );
            populate_writev_socket_payload(&mut request, &snapshot, payload).unwrap();
            let wire = request.sync_wire_bytes().unwrap();
            let message = netd_message::decode(&wire[NETD_IPC_REQUEST_HEADER_SIZE..]).unwrap();
            assert_eq!(message.data, payload);
            assert!(message.address.is_empty());
        }
    }

    #[test]
    fn close_range_bounds_reject_inverted_and_unshare_without_u64_max_overflow() {
        assert_eq!(validate_close_range(0, u64::MAX, 0), Ok(false));
        assert_eq!(
            validate_close_range(3, u64::MAX, linux_abi::CLOSE_RANGE_CLOEXEC),
            Ok(true)
        );
        assert_eq!(validate_close_range(5, 4, 0), Err(LINUX_EINVAL));
        assert_eq!(
            validate_close_range(0, 10, linux_abi::CLOSE_RANGE_UNSHARE),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_close_range(0, 10, 1 << 30), Err(LINUX_EINVAL));
        assert!((3..=u64::MAX).contains(&3));
        assert!((3..=u64::MAX).contains(&u64::MAX));
        assert!(!(3..=u64::MAX).contains(&2));
    }

    #[test]
    fn fcntl_dupfd_min_rejects_negative_and_out_of_range_bounds() {
        assert_eq!(validate_fcntl_dupfd_min(0), Ok(0));
        assert_eq!(
            validate_fcntl_dupfd_min(multitask::MAX_DYNAMIC_FD),
            Ok(multitask::MAX_DYNAMIC_FD)
        );
        assert_eq!(
            validate_fcntl_dupfd_min(multitask::MAX_DYNAMIC_FD + 1),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            validate_fcntl_dupfd_min((-1_i32 as u32) as u64),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_fcntl_dupfd_min((-1_i64) as u64), Err(LINUX_EINVAL));
    }

    #[test]
    fn pinned_remote_vfs_fd_selects_dirfd_for_all_at_path_ops() {
        let mut req = VfsIpcRequest {
            dirfd: 11,
            fd: 22,
            remote_id: 99,
            ..VfsIpcRequest::default()
        };
        for op in [
            VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_STATX,
            VFS_IPC_OP_NEWFSTATAT,
            VFS_IPC_OP_READLINKAT,
            VFS_IPC_OP_ACCESS,
            VFS_IPC_OP_CHDIR,
            VFS_IPC_OP_MKDIR,
            VFS_IPC_OP_UNLINKAT,
            VFS_IPC_OP_RENAMEAT2,
            VFS_IPC_OP_SYMLINKAT,
            VFS_IPC_OP_MKNOD,
            VFS_IPC_OP_CHMOD,
            VFS_IPC_OP_CHOWN,
        ] {
            req.op = op;
            assert_eq!(pinned_remote_vfs_fd(&req), 11, "op={op}");
        }
        req.op = VFS_IPC_OP_SET_ATTRS;
        req.path_len = 0;
        assert_eq!(pinned_remote_vfs_fd(&req), 22);
        req.path_len = 4;
        assert_eq!(pinned_remote_vfs_fd(&req), 11);

        req.op = VFS_IPC_OP_LINKAT;
        req.flags = 0;
        assert_eq!(pinned_remote_vfs_fd(&req), 11);
        req.flags = VFS_LINKAT_FLAG_SOURCE_DESCRIPTION;
        assert_eq!(pinned_remote_vfs_fd(&req), 22);

        req.op = VFS_IPC_OP_FCNTL;
        assert_eq!(pinned_remote_vfs_fd(&req), 22);
    }

    #[test]
    fn vectored_io_validation_enforces_rights_and_non_seekable_espipe() {
        let sock = multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
            5,
            linux_abi::AF_INET,
            linux_abi::SOCK_STREAM,
            6,
        ));
        let sock_rights = sock.default_rights(0);
        assert_eq!(validate_handle_entry_for_io(&sock, sock_rights, false, false), Ok(()));
        assert_eq!(validate_handle_entry_for_io(&sock, sock_rights, true, false), Ok(()));
        assert_eq!(
            validate_handle_entry_for_io(&sock, sock_rights, false, true),
            Err(LINUX_ESPIPE)
        );
        assert_eq!(
            validate_handle_entry_for_io(&sock, sock_rights, true, true),
            Err(LINUX_ESPIPE)
        );

        let epoll = multitask::KernelHandle::Epoll(multitask::EpollHandle::new());
        let epoll_rights = epoll.default_rights(0);
        assert_eq!(
            validate_handle_entry_for_io(&epoll, epoll_rights, false, false),
            Err(LINUX_EBADF)
        );
        assert_eq!(
            validate_handle_entry_for_io(&epoll, epoll_rights, false, true),
            Err(LINUX_ESPIPE)
        );

        let inotify = multitask::KernelHandle::RemoteVfs(
            multitask::RemoteVfsHandle::new(
                10,
                multitask::RemoteVfsHandleKind::Inotify,
                alloc::string::String::from("anon_inode:inotify"),
                0,
                0,
            )
            .unwrap(),
        );
        let inotify_rights = inotify.default_rights(0);
        assert_eq!(
            validate_handle_entry_for_io(&inotify, inotify_rights, false, false),
            Ok(())
        );
        assert_eq!(
            validate_handle_entry_for_io(&inotify, inotify_rights, false, true),
            Err(LINUX_ESPIPE)
        );
        assert_eq!(
            validate_handle_entry_for_io(&inotify, inotify_rights, true, false),
            Err(LINUX_EBADF)
        );

        let opath = multitask::KernelHandle::RemoteVfs(
            multitask::RemoteVfsHandle::new(
                11,
                multitask::RemoteVfsHandleKind::File,
                alloc::string::String::from("/partitions/C/f"),
                0,
                0,
            )
            .unwrap(),
        );
        let opath_rights = opath.default_rights(linux_abi::O_PATH);
        assert_eq!(
            validate_handle_entry_for_io(&opath, opath_rights, false, false),
            Err(LINUX_EBADF)
        );
        assert_eq!(
            validate_handle_entry_for_io(&opath, opath_rights, true, true),
            Err(LINUX_EBADF)
        );
    }

    #[test]
    fn syncfs_uses_fdget_not_raw_path_only_admission() {
        assert_eq!(validate_syncfs_descriptor(None), Err(LINUX_EBADF));
        assert_eq!(validate_syncfs_descriptor(Some(linux_abi::O_PATH)), Err(LINUX_EBADF));
        assert_eq!(validate_syncfs_descriptor(Some(linux_abi::O_PATH | linux_abi::O_NONBLOCK)), Err(LINUX_EBADF));
        for mode in [linux_abi::O_RDONLY, linux_abi::O_WRONLY, linux_abi::O_RDWR] {
            assert_eq!(validate_syncfs_descriptor(Some(mode)), Ok(()));
        }
    }

    #[test]
    fn iovecs_total_len_rejects_isize_overflow() {
        let ok = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 1024 },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 0 },
        ];
        assert_eq!(iovecs_total_len(&ok), Ok(1024));
        let overflow = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: isize::MAX as u64 },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 1 },
        ];
        assert_eq!(iovecs_total_len(&overflow), Err(LINUX_EINVAL));
    }
}

pub(super) fn read_socket_writev_payload(iov_ptr: u64, iovcnt: u64, datagram: bool) -> Result<Vec<u8>, i64> {
    if iovcnt == 0 { return Ok(Vec::new()); }
    let iovecs = super::super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
    let total = iovecs_total_len(&iovecs)?;
    let capacity = NETD_IPC_PAYLOAD_CAPACITY - if datagram {
        rustos_user_abi::syscall::netd_message::HEADER_SIZE
    } else { 0 };
    if datagram && total > capacity { return Err(LINUX_EMSGSIZE); }
    // Streams may return a bounded prefix; datagrams are never split.
    let mut payload = Vec::with_capacity(total.min(capacity));
    for iov in iovecs {
        let len = (iov.iov_len as usize).min(capacity - payload.len());
        if len != 0 {
            let start = payload.len();
            payload.resize(start + len, 0);
            read_user_bytes_as(iov.iov_base, &mut payload[start..])?;
        }
        if payload.len() == capacity { break; }
    }
    Ok(payload)
}
