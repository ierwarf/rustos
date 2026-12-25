//! Lock-free/ring-backed AF_INET TCP and UDP fast-path socket operations.
//!
//! - **Owner:** `kernel-compat` owns fd pinning, user-copy framing, and ring
//!   submission/drain calls; `netd` owns protocol state and ring peer custody.
//! - **Boundary:** User buffers, `msghdr`, iovecs, `sockaddr`, flags, and
//!   compact `netd` replies are untrusted and bounds-checked.
//! - **Lifecycle:** Pin the exact `netd` socket ref under the fd-table lock,
//!   run ring/projection/compact-TX work, and unconditionally release the pin.
//! - **Concurrency:** Snapshot projections are scalar and read before user
//!   copies; concurrent close cannot redirect or free the socket mid-copy.
//! - **Failure:** Unsupported flags/ancillary data fall back (`None`) to the
//!   staged `netd` rail; malformed compact replies return `EINVAL`/`EIO`.
//! - **Forbidden:** Never leak a pinned `netd` socket ref on early return,
//!   retry `ETIMEDOUT` byte movement, or read user memory under fd-table locks.
//! - **Evidence:** `netd-deferred-reply/NetdDeferredReply` and
//!   `ipc-handle-transfer/IpcHandleTransfer`.

use super::*;

/// Pin descriptor identity under the same lock used by close. The snapshot
/// read is scalar and completes before the potentially faulting user copy.
pub(super) fn inet_projection<T>(
    fd: u64,
    ipv4_only: bool,
    read: fn(&rustos_user_abi::netd_socket_options::Slot, u64) -> Option<T>,
) -> Option<T> {
    use super::super::vfs_socket::{pin_netd_socket_ref, release_netd_socket_ref};

    let (token, epoch) = multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        let multitask::KernelHandle::InetSocket(socket) = entry.handle() else {
            return None;
        };
        if !(socket.domain() == linux_abi::AF_INET || (!ipv4_only && socket.domain() == linux_abi::AF_INET6))
            || !matches!(socket.type_(), linux_abi::SOCK_STREAM | linux_abi::SOCK_DGRAM)
        {
            return None;
        }
        let token = socket.token_id();
        Some((token, pin_netd_socket_ref(token).ok()?))
    }).flatten()?;
    let result = crate::user::syscall::linux::stream_tx::socket_options::sample(token, epoch, read);
    release_netd_socket_ref(token);
    result
}

fn pin_stream_socket(
    fd: u64,
    need_right: kernel_object::api::SocketHandleRights,
    expected: Option<u64>,
) -> Option<(u64, u64, u64)> {
    pin_ring_socket(fd, need_right, expected, linux_abi::SOCK_STREAM)
}

fn pin_ring_socket(
    fd: u64,
    need_right: kernel_object::api::SocketHandleRights,
    expected: Option<u64>,
    socket_type: u64,
) -> Option<(u64, u64, u64)> {
    use super::super::vfs_socket::pin_netd_socket_ref;

    // Pin the exact description while the fd table is stable, not a later
    // lookup of the numeric fd. A concurrent last close must not run FIN in
    // the middle of the user copy or let token reuse redirect the I/O.
    multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        let multitask::KernelHandle::InetSocket(socket) = entry.handle() else {
            return None;
        };
        if socket.type_() != socket_type
            || !matches!(socket.domain(), linux_abi::AF_INET | linux_abi::AF_INET6)
            || !matches!(entry.rights(), kernel_object::api::HandleRights::Socket(rights)
                if rights.contains(need_right))
        {
            return None;
        }
        let token = socket.token_id();
        if expected.is_some_and(|expected| expected != token) {
            return None;
        }
        let epoch = pin_netd_socket_ref(token).ok()?;
        Some((token, epoch, entry.status_flags()))
    })
    .flatten()
}

pub(super) fn try_udp_receive(op: u16, fd: u64, ptr: u64, arg2: u64, arg3: u64, addr: u64, addrlen: u64) -> Option<LinuxResult<u64>> {
    use super::super::vfs_socket::release_netd_socket_ref;

    let flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => arg3,
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => arg2,
        _ => return None,
    };
    const SUPPORTED: u64 = linux_abi::MSG_DONTWAIT | linux_abi::MSG_PEEK
        | linux_abi::MSG_TRUNC | linux_abi::MSG_CMSG_CLOEXEC;
    if flags & !SUPPORTED != 0 {
        return None;
    }
    let (token, epoch, status) = pin_ring_socket(
        fd, kernel_object::api::SocketHandleRights::RECV, None, linux_abi::SOCK_DGRAM,
    )?;
    let nonblocking = status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let peek = flags & linux_abi::MSG_PEEK != 0;
    let result = crate::user::syscall::linux::stream_tx::udp::try_read(token, epoch, nonblocking, peek, |data, address| {
        let copied = if op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM {
            let copied = data.len().min(usize::try_from(arg2).map_err(|_| LINUX_EINVAL)?);
            if copied != 0 {
                write_user_bytes_as(ptr, &data[..copied])?;
            }
            if addr != 0 && addrlen != 0 {
                write_current_sockaddr_payload(addr, addrlen, address)?;
            }
            copied
        } else {
            let mut header: linux_abi::LinuxMsghdr = read_user_struct_as(ptr)?;
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            let copied = data.len().min(iovec_payload_total_len(&iovecs)?);
            write_current_iovec_payload(&iovecs, &data[..copied])?;
            write_msghdr_name(&mut header, address, UserCopyMode::AddressSpace)?;
            header.msg_controllen = 0;
            header.msg_flags = if copied < data.len() { linux_abi::MSG_TRUNC as u32 } else { 0 };
            write_user_struct_as(ptr, &header)?;
            copied
        };
        Ok(if flags & linux_abi::MSG_TRUNC != 0 { data.len() } else { copied } as u64)
    });
    release_netd_socket_ref(token);
    result
}

fn read_udp_sockaddr(addr_ptr: u64, addr_len: u64, buf: &mut [u8; 28]) -> Option<LinuxResult<usize>> {
    if addr_ptr == 0 || addr_len == 0 {
        return Some(Ok(0));
    }
    let raw_len = usize::try_from(addr_len).ok()?;
    if raw_len < 16 {
        return None;
    }
    if let Err(errno) = read_user_bytes_as(addr_ptr, &mut buf[..16]) {
        return Some(Err(errno));
    }
    let family = u16::from_le_bytes([buf[0], buf[1]]) as u64;
    if family == linux_abi::AF_INET {
        return Some(Ok(16));
    }
    if family == linux_abi::AF_INET6 && raw_len >= 28 {
        let Some(tail_ptr) = addr_ptr.checked_add(16) else {
            return Some(Err(LINUX_EFAULT));
        };
        if let Err(errno) = read_user_bytes_as(tail_ptr, &mut buf[16..28]) {
            return Some(Err(errno));
        }
        return Some(Ok(28));
    }
    None
}

pub(super) fn try_udp_send(
    op: u16,
    fd: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> Option<LinuxResult<u64>> {
    use super::super::vfs_socket::release_netd_socket_ref;

    let flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO => arg3,
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => arg2,
        _ => return None,
    };
    const SUPPORTED: u64 =
        linux_abi::MSG_DONTWAIT | linux_abi::MSG_NOSIGNAL | linux_abi::MSG_MORE;
    if flags & !SUPPORTED != 0 {
        return None;
    }
    let (token, epoch, status) = pin_ring_socket(
        fd,
        kernel_object::api::SocketHandleRights::SEND,
        None,
        linux_abi::SOCK_DGRAM,
    )?;
    let nonblocking = status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let mut addr_buf = [0_u8; 28];
    let result = if op == SYSCALL_OFFLOAD_OP_LINUX_SENDTO {
        let Ok(len) = usize::try_from(arg2) else {
            release_netd_socket_ref(token);
            return Some(Err(LINUX_EINVAL));
        };
        match read_udp_sockaddr(arg4, arg5, &mut addr_buf) {
            Some(Ok(addr_len)) => crate::user::syscall::linux::stream_tx::udp::try_send_with(
                token,
                epoch,
                len,
                flags as u32,
                &addr_buf[..addr_len],
                nonblocking,
                |dst| read_user_bytes_as(arg1, dst),
            ),
            Some(Err(e)) => Some(Err(e)),
            None => None,
        }
    } else {
        let header: linux_abi::LinuxMsghdr = match read_user_struct_as(arg1) {
            Ok(h) => h,
            Err(e) => {
                release_netd_socket_ref(token);
                return Some(Err(e));
            }
        };
        if header.msg_controllen != 0 {
            release_netd_socket_ref(token);
            return None;
        }
        let iovecs = match read_current_iovecs_payload(header.msg_iov, header.msg_iovlen) {
            Ok(v) => v,
            Err(e) => {
                release_netd_socket_ref(token);
                return Some(Err(e));
            }
        };
        let total_len = match iovec_payload_total_len(&iovecs) {
            Ok(n) => n,
            Err(e) => {
                release_netd_socket_ref(token);
                return Some(Err(e));
            }
        };
        match read_udp_sockaddr(header.msg_name, u64::from(header.msg_namelen), &mut addr_buf) {
            Some(Ok(addr_len)) => crate::user::syscall::linux::stream_tx::udp::try_send_with(
                token,
                epoch,
                total_len,
                flags as u32,
                &addr_buf[..addr_len],
                nonblocking,
                |dst| {
                    let mut off = 0_usize;
                    for iov in &iovecs {
                        let n = iov.iov_len as usize;
                        if n != 0 {
                            read_user_bytes_as(iov.iov_base, &mut dst[off..off + n])?;
                            off += n;
                        }
                    }
                    Ok(())
                },
            ),
            Some(Err(e)) => Some(Err(e)),
            None => None,
        }
    };
    release_netd_socket_ref(token);
    result
}

pub(super) fn try_stream_send(fd: u64, ptr: u64, len: u64, flags: u64) -> Option<LinuxResult<u64>> {
    use super::super::vfs_socket::release_netd_socket_ref;

    let Ok(len) = usize::try_from(len) else {
        return Some(Err(LINUX_EINVAL));
    };
    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::SEND, None)?;
    let nonblocking =
        status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let result = crate::user::syscall::linux::stream_tx::try_send(token, epoch, ptr, len, nonblocking);
    release_netd_socket_ref(token);
    result
}

pub(super) fn try_stream_recv(
    fd: u64,
    ptr: u64,
    len: u64,
    flags: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
    expected: Option<u64>,
) -> Option<LinuxResult<u64>> {
    use super::super::vfs_socket::release_netd_socket_ref;

    let Ok(len) = usize::try_from(len) else {
        return Some(Err(LINUX_EINVAL));
    };
    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::RECV, expected)?;
    let nonblocking =
        status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let result = crate::user::syscall::linux::stream_tx::try_recv(
        token,
        epoch,
        ptr,
        len,
        flags,
        addr_ptr,
        addrlen_ptr,
        nonblocking,
    );
    release_netd_socket_ref(token);
    result
}

pub(super) fn try_stream_sendmsg(fd: u64, msg_ptr: u64, flags: u64) -> Option<LinuxResult<u64>> {
    use super::super::vfs_socket::release_netd_socket_ref;

    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::SEND, None)?;
    if crate::user::syscall::linux::stream_tx::rx_avail(token).is_none() {
        release_netd_socket_ref(token);
        return None;
    }
    let result = (|| -> Option<LinuxResult<u64>> {
        let header: linux_abi::LinuxMsghdr = match read_user_struct_as(msg_ptr) {
            Ok(h) => h,
            Err(e) => return Some(Err(e)),
        };
        if header.msg_controllen != 0 {
            return None;
        }
        let iovecs = match read_current_iovecs_payload(header.msg_iov, header.msg_iovlen) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if let Err(e) = iovec_payload_total_len(&iovecs) {
            return Some(Err(e));
        }
        let nonblocking =
            status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
        let mut total_sent = 0_u64;
        for iov in iovecs {
            let Ok(len) = usize::try_from(iov.iov_len) else {
                return Some(Err(LINUX_EINVAL));
            };
            if len == 0 {
                continue;
            }
            let nb = nonblocking || total_sent != 0;
            match crate::user::syscall::linux::stream_tx::try_send(token, epoch, iov.iov_base, len, nb) {
                Some(Ok(n)) => {
                    total_sent += n;
                    if (n as usize) < len {
                        break;
                    }
                }
                Some(Err(LINUX_EAGAIN)) if total_sent != 0 => break,
                Some(Err(e)) => return Some(Err(e)),
                None => return if total_sent != 0 { Some(Ok(total_sent)) } else { None },
            }
        }
        Some(Ok(total_sent))
    })();
    release_netd_socket_ref(token);
    result
}

pub(super) fn try_stream_recvmsg(fd: u64, msg_ptr: u64, flags: u64, expected: Option<u64>) -> Option<LinuxResult<u64>> {
    use super::super::vfs_socket::release_netd_socket_ref;

    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::RECV, expected)?;
    if crate::user::syscall::linux::stream_tx::rx_avail(token).is_none() {
        release_netd_socket_ref(token);
        return None;
    }
    let result = (|| -> Option<LinuxResult<u64>> {
        let mut header: linux_abi::LinuxMsghdr = match read_user_struct_as(msg_ptr) {
            Ok(h) => h,
            Err(e) => return Some(Err(e)),
        };
        let iovecs = match read_current_iovecs_payload(header.msg_iov, header.msg_iovlen) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if let Err(e) = iovec_payload_total_len(&iovecs) {
            return Some(Err(e));
        }
        let nonblocking =
            status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
        let peek = flags & linux_abi::MSG_PEEK != 0;
        let mut total_recv = 0_u64;
        for iov in iovecs {
            let Ok(len) = usize::try_from(iov.iov_len) else {
                return Some(Err(LINUX_EINVAL));
            };
            if len == 0 {
                continue;
            }
            if peek && total_recv != 0 {
                break;
            }
            let nb = nonblocking || total_recv != 0;
            match crate::user::syscall::linux::stream_tx::try_recv(
                token,
                epoch,
                iov.iov_base,
                len,
                flags,
                0,
                0,
                nb,
            ) {
                Some(Ok(0)) => break,
                Some(Ok(n)) => {
                    total_recv += n;
                    if (n as usize) < len {
                        break;
                    }
                }
                Some(Err(LINUX_EAGAIN)) if total_recv != 0 => break,
                Some(Err(e)) => return Some(Err(e)),
                None => return if total_recv != 0 { Some(Ok(total_recv)) } else { None },
            }
        }
        if let Err(e) = write_msghdr_name(&mut header, &[], UserCopyMode::AddressSpace) {
            return Some(Err(e));
        }
        header.msg_controllen = 0;
        header.msg_flags = 0;
        if let Err(e) = write_user_struct_as(msg_ptr, &header) {
            return Some(Err(e));
        }
        Some(Ok(total_recv))
    })();
    release_netd_socket_ref(token);
    result
}

pub(super) fn try_compact_udp_sendto(
    fd: u64,
    data_ptr: u64,
    len: u64,
    flags: u64,
    addr_ptr: u64,
    addr_len: u64,
) -> Option<Result<u64, i64>> {
    use rustos_user_abi::syscall::{
        NETD_COMPACT_ABI_VERSION, NETD_COMPACT_OP_UDP_TX_SLOT, NETD_UDP_TX_MAX_DATA_BYTES,
        NetdCompactRequest,
    };

    let snapshot = snapshot_socket(fd)?;
    let is_udp = matches!(
        &snapshot.handle,
        multitask::KernelHandle::InetSocket(s)
            if s.type_() == linux_abi::SOCK_DGRAM
                && (s.domain() == linux_abi::AF_INET || s.domain() == linux_abi::AF_INET6)
                && (s.protocol() == 0 || s.protocol() == 17)
    );
    if !is_udp {
        return None;
    }
    let nonblocking =
        snapshot.status_flags & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    if flags & !(linux_abi::MSG_DONTWAIT | linux_abi::MSG_NOSIGNAL | linux_abi::MSG_MORE) != 0 {
        return None;
    }
    let data_len = usize::try_from(len).ok()?;
    if data_len > NETD_UDP_TX_MAX_DATA_BYTES {
        return None;
    }
    let addr_copy_len = if snapshot.is_datagram() {
        if addr_ptr == 0 {
            0
        } else if addr_len < 16 {
            return Some(Err(LINUX_EINVAL));
        } else {
            16
        }
    } else if addr_ptr == 0 || addr_len == 0 {
        0
    } else if addr_len == 16 || addr_len == 28 {
        addr_len as usize
    } else {
        return None;
    };
    let (pid, tid) = multitask::current_user_log_ids()?;
    let slot = crate::user::syscall::linux::stream_tx::udp_tx::ClaimedUdpTxSlot::claim()?;
    if let Err(errno) = slot.write_from_user(
        pid,
        tid,
        snapshot.token(),
        flags as u32,
        addr_ptr,
        addr_copy_len,
        data_ptr,
        data_len,
    ) {
        slot.finish(false);
        return Some(Err(errno));
    }
    let timeout_ms = netd_nonblocking_stream_reply_limit_ms();
    let class = super::super::ipc_helpers::deadline::netd_timeout_class(SYSCALL_OFFLOAD_OP_LINUX_SENDTO);
    let capped_ms = class.cap_timeout_ms(timeout_ms);
    let budget_ms = u16::try_from(capped_ms.max(1)).unwrap_or(u16::MAX);
    let compact_req = NetdCompactRequest::udp_tx_slot(
        snapshot.token(),
        slot.slot_idx as u16,
        flags as u16,
        budget_ms,
    );
    match ipc_ops::try_netd_compact_call(&compact_req, class, Some(timeout_ms)) {
        Ok(Some(resp)) => {
            slot.finish(false);
            if resp.version() != NETD_COMPACT_ABI_VERSION
                || resp.op() != NETD_COMPACT_OP_UDP_TX_SLOT
            {
                return Some(Err(LINUX_EINVAL));
            }
            if resp.status() != 0 {
                if !nonblocking && i64::from(resp.status()) == LINUX_EAGAIN {
                    return None;
                }
                return Some(Err(i64::from(resp.status())));
            }
            if resp.value() as usize > data_len {
                return Some(Err(LINUX_EIO));
            }
            Some(Ok(u64::from(resp.value())))
        }
        Ok(None) => {
            slot.finish(false);
            None
        }
        Err(errno) => {
            slot.finish(errno == LINUX_ETIMEDOUT);
            Some(Err(errno))
        }
    }
}
