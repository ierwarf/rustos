//! `netd` request/response payload framing, `UserCopyMode`, and iovec/sockaddr copy.
//!
//! - **Owner:** `kernel-compat` owns typed wire decoding/encoding and bounded
//!   user-copy helpers shared by `netd` offload and `AF_UNIX` sockets.
//! - **Boundary:** User iovecs, `sockaddr`, `optval`/`optlen`, `msghdr`, and
//!   `netd` response payloads are untrusted and validated without panics.
//! - **Lifecycle:** Snapshot socket token/flags once, stage bounded payloads
//!   via `NetdStagedRequest`, and validate response lengths before copyout.
//! - **Concurrency:** Pure request/response staging and per-call user-copy
//!   helpers with no global mutable state or locks.
//! - **Failure:** Oversized datagrams return `EMSGSIZE`, invalid counts or
//!   truncated structured options return `EINVAL`, and null buffers fault cleanly.
//! - **Forbidden:** Never use `MaybeUninit`/`assume_init` on transfer bytes,
//!   drop ancillary control data silently, or panic on malformed slice lengths.
//! - **Evidence:** `ipc-handle-transfer/IpcHandleTransfer`,
//!   `ipc-transfer-authority/IpcTransferAuthority`, and `netd_receive_shape_tests`.

use super::*;

/// Linux `UIO_MAXIOV`. The payload copy below is bounded by the offload
/// capacity, not by the vector count, so the count is only a parse limit.
const NETD_MAX_IOVEC_COUNT: usize = 1024;

pub(in crate::user::syscall::linux::service_ops) struct SocketSnapshot {
    pub(in crate::user::syscall::linux::service_ops) handle: multitask::KernelHandle,
    pub(in crate::user::syscall::linux::service_ops) status_flags: u64,
}

impl SocketSnapshot {
    pub(in crate::user::syscall::linux::service_ops) fn token(&self) -> u64 {
        match &self.handle {
            multitask::KernelHandle::InetSocket(s) => s.token_id(),
            _ => unreachable!("socket snapshot must contain a socket"),
        }
    }
    fn is_netlink(&self) -> bool {
        matches!(&self.handle, multitask::KernelHandle::InetSocket(s)
            if s.domain() == rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK)
    }
    pub(in crate::user::syscall::linux::service_ops) fn is_datagram(&self) -> bool {
        // AF_NETLINK datagram sockets are netd-owned tokens with their own
        // wire; only internet datagrams use the sockaddr/packet-info envelope.
        matches!(&self.handle, multitask::KernelHandle::InetSocket(s)
            if s.type_() == linux_abi::SOCK_DGRAM && s.domain() == linux_abi::AF_INET)
    }
    pub(in crate::user::syscall::linux::service_ops) fn is_ipv6_datagram(&self) -> bool {
        matches!(&self.handle, multitask::KernelHandle::InetSocket(s)
            if s.type_() == linux_abi::SOCK_DGRAM && s.domain() == linux_abi::AF_INET6)
    }
    pub(in crate::user::syscall::linux::service_ops) fn uses_netd_message(&self) -> bool {
        self.is_datagram() || self.is_ipv6_datagram()
    }
}

pub(in crate::user::syscall::linux::service_ops) fn missing_socket_snapshot_errno(handles: &multitask::HandleTable, fd: u64) -> i64 {
    if handles.get_entry(fd).is_some() {
        LINUX_ENOTSOCK
    } else {
        LINUX_EBADF
    }
}

pub(in crate::user::syscall::linux::service_ops) fn snapshot_socket(fd: u64) -> Option<SocketSnapshot> {
    multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        if !matches!(entry.handle(), multitask::KernelHandle::InetSocket(_)) { return None; }
        Some(SocketSnapshot { handle: entry.handle().clone(), status_flags: entry.status_flags() })
    }).flatten()
}

pub(super) fn populate_netd_socket_token(request: &mut NetdRequestHeader) -> Option<SocketSnapshot> {
    let fd = match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_BIND
        | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        | SYSCALL_OFFLOAD_OP_LINUX_DUP
        | SYSCALL_OFFLOAD_OP_LINUX_LISTEN
        | SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
        | SYSCALL_OFFLOAD_OP_LINUX_CONNECT
        | SYSCALL_OFFLOAD_OP_LINUX_SENDTO
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME
        | SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN
        | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
        | SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
        | rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL => request.arg0,
        _ => return None,
    };
    let snapshot = snapshot_socket(fd)?;
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
        && let multitask::KernelHandle::InetSocket(listener) = &snapshot.handle
    {
        request.arg4 = listener.type_();
        request.arg5 = listener.domain();
    }
    request.socket_token = snapshot.token();
    request.status_flags = snapshot.status_flags;
    Some(snapshot)
}

pub(super) fn populate_netd_request_payload<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    socket: Option<&SocketSnapshot>,
) -> Result<(), i64> {
    if socket.is_some_and(SocketSnapshot::is_ipv6_datagram) {
        match request.op {
            SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
                return populate_netd_msg_dgram_send(request, socket);
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => return Ok(()),
            SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
                let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
                let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
                request.payload_len =
                    iovec_payload_total_len(&iovecs)?.min(NETD_IPC_PAYLOAD_CAPACITY) as u32;
                request.arg4 = header.msg_controllen;
                return Ok(());
            }
            _ => {}
        }
    }
    if socket.is_some_and(SocketSnapshot::is_datagram) {
        match request.op {
            SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
                return inet_datagram::populate_send(request);
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => return Ok(()),
            SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
                let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
                let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
                request.payload_len =
                    iovec_payload_total_len(&iovecs)?.min(NETD_IPC_PAYLOAD_CAPACITY) as u32;
                return Ok(());
            }
            _ => {}
        }
    }
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_BIND | SYSCALL_OFFLOAD_OP_LINUX_CONNECT => {
            copy_current_payload(request, request.arg1, request.arg2)?;
            Ok(())
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO => {
            let prefix_len = request.arg2.min(NETD_IPC_PAYLOAD_CAPACITY as u64);
            copy_current_payload(request, request.arg1, prefix_len)?;
            if current_inet_socket(socket) {
                return Ok(());
            }
            Err(LINUX_ENOTSOCK)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT => {
            copy_current_payload(request, request.arg3, request.arg4)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
            let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            let total = iovec_payload_total_len(&iovecs)?;
            if total > NETD_IPC_PAYLOAD_CAPACITY && header.msg_controllen != 0 {
                return Err(LINUX_EMSGSIZE);
            }
            if !current_inet_socket(socket) {
                return Err(LINUX_ENOTSOCK);
            }
            // Ancillary data on an internet socket (IP_PKTINFO, ...) has no
            // transport here; refuse it instead of dropping it silently.
            if header.msg_controllen != 0 {
                return Err(LINUX_EOPNOTSUPP);
            }
            let capacity = sendmsg_data_capacity(0)?;
            let bytes = read_iovec_prefix(&iovecs, total.min(capacity))?;
            let payload_len = NETD_SENDMSG_PAYLOAD_HEADER_SIZE
                .checked_add(bytes.len())
                .ok_or(LINUX_EINVAL)?;
            let payload = request.payload_mut(payload_len)?;
            payload[0..4].copy_from_slice(&(bytes.len() as u32).to_ne_bytes());
            payload[4..8].copy_from_slice(&0_u32.to_ne_bytes());
            payload[8..12].copy_from_slice(&0_u32.to_ne_bytes());
            payload[12..16].copy_from_slice(&0_u32.to_ne_bytes());
            let data_start = NETD_SENDMSG_PAYLOAD_HEADER_SIZE;
            payload[data_start..payload_len].copy_from_slice(bytes.as_slice());
            request.payload_len = payload_len as u32;
            request.arg4 = header.msg_controllen;
            Ok(())
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
            let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            let total = iovec_payload_total_len(&iovecs)?;
            request.payload_len = total.min(NETD_IPC_PAYLOAD_CAPACITY) as u32;
            request.arg4 = header.msg_controllen;
            if current_inet_socket(socket) {
                return Ok(());
            }
            Err(LINUX_ENOTSOCK)
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => {
            if current_inet_socket(socket) {
                return Ok(());
            }
            Err(LINUX_ENOTSOCK)
        }
        _ => Ok(()),
    }
}

fn current_inet_socket(socket: Option<&SocketSnapshot>) -> bool {
    socket.is_some_and(|s| matches!(&s.handle, multitask::KernelHandle::InetSocket(_)))
}

fn copy_current_payload<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    ptr: u64,
    len: u64,
) -> Result<(), i64> {
    let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
    if len > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let dst = request.payload_mut(len)?;
    read_user_bytes_as(ptr, dst)?;
    request.payload_len = len as u32;
    Ok(())
}

pub(super) fn consume_netd_response_payload(
    request: &NetdRequestHeader,
    response: &NetdResponseView,
    socket: Option<&SocketSnapshot>,
) -> Result<(), i64> {
    let payload_len = response.payload_len as usize;
    if payload_len > NETD_IPC_PAYLOAD_CAPACITY || payload_len > response.payload().len() {
        return Err(LINUX_EINVAL);
    }
    if socket.is_some_and(SocketSnapshot::is_ipv6_datagram)
        && matches!(
            request.op,
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
        )
    {
        return consume_netd_msg_dgram_receive(request, response);
    }
    if socket.is_some_and(SocketSnapshot::is_datagram)
        && matches!(request.op, SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)
    {
        return inet_datagram::consume_receive(request, response);
    }
    let resp_payload = response.payload();
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => {
            let max_len = usize::try_from(request.arg2).map_err(|_| LINUX_EINVAL)?;
            if payload_len > max_len {
                return Err(LINUX_EINVAL);
            }
            if payload_len != 0 {
                write_user_bytes_as(request.arg1, &resp_payload[..payload_len])?;
            }
            if socket.is_some_and(SocketSnapshot::is_netlink) && request.arg4 != 0 {
                write_current_sockaddr_payload(request.arg4, request.arg5, &netlink_kernel_address())?;
            } else if request.arg4 != 0 && request.arg5 != 0 {
                let _ = write_user_struct_as(request.arg5, &0_u32);
            }
            Ok(())
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
            let mut header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
            if payload_len < NETD_RECVMSG_PAYLOAD_HEADER_SIZE {
                return Err(LINUX_EINVAL);
            }
            let data_len = u32::from_ne_bytes(
                resp_payload[0..4]
                    .try_into()
                    .map_err(|_| LINUX_EINVAL)?,
            ) as usize;
            let control_len = u32::from_ne_bytes(
                resp_payload[4..8]
                    .try_into()
                    .map_err(|_| LINUX_EINVAL)?,
            ) as usize;
            let msg_flags = u32::from_ne_bytes(
                resp_payload[8..12]
                    .try_into()
                    .map_err(|_| LINUX_EINVAL)?,
            );
            let data_start = NETD_RECVMSG_PAYLOAD_HEADER_SIZE;
            let control_start = data_start.checked_add(data_len).ok_or(LINUX_EINVAL)?;
            let end = control_start.checked_add(control_len).ok_or(LINUX_EINVAL)?;
            let value_matches = if msg_flags & linux_abi::MSG_TRUNC as u32 != 0 {
                response.value as usize >= data_len
            } else {
                response.value as usize == data_len
            };
            if end > payload_len || !value_matches || control_len != 0 {
                return Err(LINUX_EINVAL);
            }
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            write_current_iovec_payload(&iovecs, &resp_payload[data_start..control_start])?;
            let addr = if socket.is_some_and(SocketSnapshot::is_netlink) {
                Some(netlink_kernel_address())
            } else {
                None
            };
            write_msghdr_name(
                &mut header,
                addr.as_ref().map_or(&[], |a| a.as_slice()),
                UserCopyMode::AddressSpace,
            )?;
            header.msg_controllen = 0;
            header.msg_flags = msg_flags;
            write_user_struct_as(request.arg1, &header)
        }
        SYSCALL_OFFLOAD_OP_LINUX_ACCEPT => Ok(()),
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME => write_current_sockaddr_payload(
            request.arg1,
            request.arg2,
            &resp_payload[..payload_len],
        ),
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT => write_current_sockopt_payload(
            request.arg3,
            request.arg4,
            &resp_payload[..payload_len],
        ),
        _ => Ok(()),
    }
}

fn read_optional_user_sockaddr(ptr: u64, len: u64) -> Result<Vec<u8>, i64> {
    if ptr == 0 || len == 0 {
        return Ok(Vec::new());
    }
    let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
    if len > rustos_user_abi::syscall::netd_message::MAX_UNIX_ADDRESS_SIZE {
        return Err(LINUX_EINVAL);
    }
    let mut addr = alloc::vec![0_u8; len];
    read_user_bytes_as(ptr, &mut addr)?;
    Ok(addr)
}

fn populate_netd_msg_dgram_send<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    socket: Option<&SocketSnapshot>,
) -> Result<(), i64> {
    use rustos_user_abi::syscall::netd_message;

    let (bytes, address) = if request.op == SYSCALL_OFFLOAD_OP_LINUX_SENDTO {
        let addr = read_optional_user_sockaddr(request.arg4, request.arg5)?;
        let total = usize::try_from(request.arg2).map_err(|_| LINUX_EINVAL)?;
        let cap = NETD_IPC_PAYLOAD_CAPACITY
            .checked_sub(netd_message::HEADER_SIZE)
            .and_then(|r| r.checked_sub(addr.len()))
            .ok_or(LINUX_EMSGSIZE)?;
        if total > cap {
            return Err(LINUX_EMSGSIZE);
        }
        let mut bytes = alloc::vec![0_u8; total];
        if total != 0 {
            read_user_bytes_as(request.arg1, &mut bytes)?;
        }
        (bytes, addr)
    } else {
        let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
        let addr = read_optional_user_sockaddr(header.msg_name, u64::from(header.msg_namelen))?;
        let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
        let total = iovec_payload_total_len(&iovecs)?;
        if total > NETD_IPC_PAYLOAD_CAPACITY {
            return Err(LINUX_EMSGSIZE);
        }
        let bytes = read_iovec_prefix(&iovecs, total)?;
        if !current_inet_socket(socket) {
            return Err(LINUX_ENOTSOCK);
        }
        if header.msg_controllen != 0 {
            return Err(LINUX_EOPNOTSUPP);
        }
        request.arg4 = header.msg_controllen;
        (bytes, addr)
    };
    let needed = netd_message::HEADER_SIZE
        .checked_add(bytes.len())
        .and_then(|n| n.checked_add(address.len()))
        .ok_or(LINUX_EMSGSIZE)?;
    let dst = request.payload_mut(needed)?;
    let len = netd_message::encode(dst, &bytes, &[], 0, &address)
        .ok_or(LINUX_EMSGSIZE)?;
    request.payload_len = len as u32;
    Ok(())
}

fn consume_netd_msg_dgram_receive(
    request: &NetdRequestHeader,
    response: &NetdResponseView,
) -> Result<(), i64> {
    let payload_len = response.payload_len as usize;
    let message = rustos_user_abi::syscall::netd_message::decode(&response.payload()[..payload_len])
        .ok_or(LINUX_EINVAL)?;
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM {
        let max_len = usize::try_from(request.arg2).map_err(|_| LINUX_EINVAL)?;
        if message.data.len() > max_len {
            return Err(LINUX_EINVAL);
        }
        if !message.data.is_empty() {
            write_user_bytes_as(request.arg1, message.data)?;
        }
        if request.arg4 != 0 && request.arg5 != 0 {
            if message.address.is_empty() {
                let _ = write_user_struct_as(request.arg5, &0_u32);
            } else {
                write_current_sockaddr_payload(request.arg4, request.arg5, message.address)?;
            }
        }
        return Ok(());
    }
    let mut header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
    let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
    write_current_iovec_payload(&iovecs, message.data)?;
    write_msghdr_name(&mut header, message.address, UserCopyMode::AddressSpace)?;
    if !message.control.is_empty() {
        return Err(LINUX_ESTALE);
    }
    header.msg_controllen = 0;
    header.msg_flags = message.flags;
    write_user_struct_as(request.arg1, &header)
}

pub(in crate::user::syscall::linux::service_ops) fn consume_netd_release_payload_header(response: &mut NetdResponseHeader) -> Result<(), i64> {
    if response.reserved0 != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

/// Stream bytes one offload payload can carry beside its control block.
///
/// Zero room is not a short write, it is a message with no prefix to take, so
/// it reports the same `EMSGSIZE` as a control block that cannot fit at all.
pub(super) fn sendmsg_data_capacity(control_len: usize) -> Result<usize, i64> {
    NETD_IPC_PAYLOAD_CAPACITY
        .checked_sub(NETD_SENDMSG_PAYLOAD_HEADER_SIZE)
        .and_then(|room| room.checked_sub(control_len))
        .filter(|room| *room != 0)
        .ok_or(LINUX_EMSGSIZE)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::user::syscall::linux::service_ops) enum UserCopyMode {
    Pointer,
    AddressSpace,
}

impl UserCopyMode {
    pub(in crate::user::syscall::linux::service_ops) fn read_struct<T: Copy + Default>(self, ptr: u64) -> LinuxResult<T> {
        match self {
            Self::Pointer => read_user_struct(ptr),
            Self::AddressSpace => read_user_struct_as(ptr),
        }
    }

    pub(in crate::user::syscall::linux::service_ops) fn write_struct<T: rustos_user_abi::wire::UserWire>(
        self,
        ptr: u64,
        value: &T,
    ) -> LinuxResult<()> {
        match self {
            Self::Pointer => write_user_struct(ptr, value),
            Self::AddressSpace => write_user_struct_as(ptr, value),
        }
    }

    pub(in crate::user::syscall::linux::service_ops) fn read_bytes(self, ptr: u64, dest: &mut [u8]) -> LinuxResult<()> {
        match self {
            Self::Pointer => read_user_bytes(ptr, dest),
            Self::AddressSpace => read_user_bytes_as(ptr, dest),
        }
    }

    pub(in crate::user::syscall::linux::service_ops) fn write_bytes(self, ptr: u64, bytes: &[u8]) -> LinuxResult<()> {
        match self {
            Self::Pointer => write_user_bytes(ptr, bytes),
            Self::AddressSpace => write_user_bytes_as(ptr, bytes),
        }
    }
}

pub(super) fn read_current_iovec_payload(iov_ptr: u64, iov_len: u64) -> Result<Vec<u8>, i64> {
    let iovecs = read_current_iovecs_payload(iov_ptr, iov_len)?;
    let total = iovec_payload_total_len(&iovecs)?;
    if total > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EMSGSIZE);
    }
    read_iovec_prefix(&iovecs, total)
}

const INLINE_IOVEC_COUNT: usize = 16;

pub(in crate::user::syscall::linux::service_ops) enum IovecList {
    Inline {
        items: [linux_abi::LinuxIovec; INLINE_IOVEC_COUNT],
        len: usize,
    },
    Heap(Vec<linux_abi::LinuxIovec>),
}

impl core::ops::Deref for IovecList {
    type Target = [linux_abi::LinuxIovec];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { items, len } => &items[..*len],
            Self::Heap(items) => items.as_slice(),
        }
    }
}

fn decode_iovec_chunk(chunk: &[u8]) -> Result<linux_abi::LinuxIovec, i64> {
    let iov_base = chunk
        .get(0..8)
        .and_then(|s| s.try_into().ok())
        .ok_or(LINUX_EINVAL)?;
    let iov_len = chunk
        .get(8..16)
        .and_then(|s| s.try_into().ok())
        .ok_or(LINUX_EINVAL)?;
    Ok(linux_abi::LinuxIovec {
        iov_base: u64::from_ne_bytes(iov_base),
        iov_len: u64::from_ne_bytes(iov_len),
    })
}

pub(in crate::user::syscall::linux::service_ops) fn copy_iovec_prefix_with_mode(
    iovecs: &[linux_abi::LinuxIovec],
    dest: &mut [u8],
    mode: UserCopyMode,
) -> Result<(), i64> {
    let mut written = 0usize;
    for iov in iovecs {
        if written == dest.len() {
            break;
        }
        let len = usize::try_from(iov.iov_len)
            .map_err(|_| LINUX_EINVAL)?
            .min(dest.len() - written);
        if len == 0 {
            continue;
        }
        mode.read_bytes(iov.iov_base, &mut dest[written..written + len])?;
        written += len;
    }
    Ok(())
}

pub(in crate::user::syscall::linux::service_ops) fn read_iovec_prefix_with_mode(
    iovecs: &[linux_abi::LinuxIovec],
    total: usize,
    mode: UserCopyMode,
) -> Result<Vec<u8>, i64> {
    let mut bytes = Vec::new();
    if total > 0 {
        bytes.try_reserve_exact(total).map_err(|_| LINUX_ENOMEM)?;
        bytes.resize(total, 0);
        copy_iovec_prefix_with_mode(iovecs, &mut bytes, mode)?;
    }
    Ok(bytes)
}

fn read_iovec_prefix(iovecs: &[linux_abi::LinuxIovec], total: usize) -> Result<Vec<u8>, i64> {
    read_iovec_prefix_with_mode(iovecs, total, UserCopyMode::AddressSpace)
}

pub(in crate::user::syscall::linux::service_ops) fn read_current_iovecs_inline_with_mode(
    iov_ptr: u64,
    iov_len: u64,
    mode: UserCopyMode,
) -> Result<IovecList, i64> {
    let iov_len = usize::try_from(iov_len).map_err(|_| LINUX_EINVAL)?;
    if iov_len == 0 {
        return Ok(IovecList::Inline {
            items: [linux_abi::LinuxIovec { iov_base: 0, iov_len: 0 }; INLINE_IOVEC_COUNT],
            len: 0,
        });
    }
    if iov_len > NETD_MAX_IOVEC_COUNT {
        return Err(LINUX_EINVAL);
    }
    if iov_ptr == 0 {
        return Err(LINUX_EFAULT);
    }
    let byte_len = iov_len
        .checked_mul(size_of::<linux_abi::LinuxIovec>())
        .ok_or(LINUX_EINVAL)?;
    if iov_len <= INLINE_IOVEC_COUNT {
        let mut raw = [0_u8; INLINE_IOVEC_COUNT * size_of::<linux_abi::LinuxIovec>()];
        mode.read_bytes(iov_ptr, &mut raw[..byte_len])?;
        let mut items = [linux_abi::LinuxIovec { iov_base: 0, iov_len: 0 }; INLINE_IOVEC_COUNT];
        for (dst, chunk) in items[..iov_len]
            .iter_mut()
            .zip(raw[..byte_len].chunks_exact(size_of::<linux_abi::LinuxIovec>()))
        {
            *dst = decode_iovec_chunk(chunk)?;
        }
        return Ok(IovecList::Inline { items, len: iov_len });
    }
    let mut raw = alloc::vec![0_u8; byte_len];
    mode.read_bytes(iov_ptr, &mut raw)?;
    let mut iovecs = Vec::with_capacity(iov_len);
    for chunk in raw.chunks_exact(size_of::<linux_abi::LinuxIovec>()) {
        iovecs.push(decode_iovec_chunk(chunk)?);
    }
    Ok(IovecList::Heap(iovecs))
}

pub(in crate::user::syscall::linux::service_ops) fn read_current_iovecs_with_mode(
    iov_ptr: u64,
    iov_len: u64,
    mode: UserCopyMode,
) -> Result<Vec<linux_abi::LinuxIovec>, i64> {
    match read_current_iovecs_inline_with_mode(iov_ptr, iov_len, mode)? {
        IovecList::Inline { items, len } => Ok(items[..len].to_vec()),
        IovecList::Heap(items) => Ok(items),
    }
}

pub(in crate::user::syscall::linux::service_ops) fn read_current_iovecs_payload(
    iov_ptr: u64,
    iov_len: u64,
) -> Result<Vec<linux_abi::LinuxIovec>, i64> {
    read_current_iovecs_with_mode(iov_ptr, iov_len, UserCopyMode::AddressSpace)
}

pub(in crate::user::syscall::linux::service_ops) fn iovec_payload_total_len(iovecs: &[linux_abi::LinuxIovec]) -> Result<usize, i64> {
    let mut total = 0usize;
    for iov in iovecs {
        let len = usize::try_from(iov.iov_len).map_err(|_| LINUX_EINVAL)?;
        total = total
            .checked_add(len)
            .filter(|sum| *sum <= isize::MAX as usize)
            .ok_or(LINUX_EINVAL)?;
    }
    Ok(total)
}

pub(in crate::user::syscall::linux::service_ops) fn write_iovec_payload_with_mode(
    iovecs: &[linux_abi::LinuxIovec],
    bytes: &[u8],
    mode: UserCopyMode,
) -> Result<usize, i64> {
    let mut written = 0usize;
    for iov in iovecs {
        if written >= bytes.len() {
            break;
        }
        let len = usize::try_from(iov.iov_len).map_err(|_| LINUX_EINVAL)?;
        let chunk_len = len.min(bytes.len() - written);
        if chunk_len == 0 {
            continue;
        }
        mode.write_bytes(iov.iov_base, &bytes[written..written + chunk_len])?;
        written += chunk_len;
    }
    Ok(written)
}

pub(super) fn write_current_iovec_payload(iovecs: &[linux_abi::LinuxIovec], bytes: &[u8]) -> Result<(), i64> {
    write_iovec_payload_with_mode(iovecs, bytes, UserCopyMode::AddressSpace).map(|_| ())
}

pub(in crate::user::syscall::linux::service_ops) fn write_msghdr_name(
    header: &mut linux_abi::LinuxMsghdr,
    address: &[u8],
    mode: UserCopyMode,
) -> Result<(), i64> {
    if header.msg_name != 0 {
        let copy_len = (header.msg_namelen as usize).min(address.len());
        if copy_len != 0 {
            mode.write_bytes(header.msg_name, &address[..copy_len])?;
        }
        header.msg_namelen = u32::try_from(address.len()).map_err(|_| LINUX_EINVAL)?;
    } else {
        header.msg_namelen = 0;
    }
    Ok(())
}

// Netlink currently produces only unicast replies from the kernel port.
fn netlink_kernel_address() -> [u8; 12] {
    let mut address = [0; 12];
    address[..2].copy_from_slice(&(rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK as u16).to_ne_bytes());
    address
}

pub(in crate::user::syscall::linux::service_ops) fn write_sockaddr_payload_with_mode(
    addr_ptr: u64,
    len_ptr: u64,
    payload: &[u8],
    mode: UserCopyMode,
) -> Result<(), i64> {
    if len_ptr == 0 {
        return match mode {
            UserCopyMode::Pointer => Err(LINUX_EFAULT),
            UserCopyMode::AddressSpace => {
                if payload.is_empty() {
                    Ok(())
                } else {
                    Err(LINUX_EINVAL)
                }
            }
        };
    }
    if addr_ptr != 0 {
        let cap = mode.read_struct::<i32>(len_ptr)?;
        if cap < 0 {
            return Err(LINUX_EINVAL);
        }
        if !payload.is_empty() {
            mode.write_bytes(addr_ptr, &payload[..(cap as usize).min(payload.len())])?;
        }
    }
    let len = u32::try_from(payload.len()).map_err(|_| LINUX_EINVAL)?;
    mode.write_struct(len_ptr, &len)
}

pub(in crate::user::syscall::linux::service_ops) fn write_current_sockaddr_payload(addr_ptr: u64, len_ptr: u64, payload: &[u8]) -> Result<(), i64> {
    write_sockaddr_payload_with_mode(addr_ptr, len_ptr, payload, UserCopyMode::AddressSpace)
}

pub(in crate::user::syscall::linux::service_ops) fn write_sockopt_payload(
    optval_ptr: u64,
    optlen_ptr: u64,
    payload: &[u8],
    allow_struct_truncation: bool,
    mode: UserCopyMode,
) -> Result<(), i64> {
    if optval_ptr == 0 || optlen_ptr == 0 {
        return Err(match mode {
            UserCopyMode::Pointer => LINUX_EFAULT,
            UserCopyMode::AddressSpace => LINUX_EINVAL,
        });
    }
    let cap = mode.read_struct::<i32>(optlen_ptr)?;
    if cap < 0 {
        return Err(LINUX_EINVAL);
    }
    let capacity = cap as usize;
    // Linux truncates an int-valued option to the caller's `optlen`
    // (`SO_ERROR` read through a 1-byte buffer); structured netd options with
    // a short buffer stay `EINVAL`.
    let out = if capacity >= payload.len() {
        payload
    } else if allow_struct_truncation || (payload.len() == size_of::<i32>() && capacity != 0) {
        &payload[..capacity]
    } else {
        return Err(LINUX_EINVAL);
    };
    mode.write_bytes(optval_ptr, out)?;
    let len = u32::try_from(out.len()).map_err(|_| LINUX_EINVAL)?;
    mode.write_struct(optlen_ptr, &len)
}

pub(super) fn write_current_sockopt_payload(
    optval_ptr: u64,
    optlen_ptr: u64,
    payload: &[u8],
) -> Result<(), i64> {
    write_sockopt_payload(
        optval_ptr,
        optlen_ptr,
        payload,
        false,
        UserCopyMode::AddressSpace,
    )
}

#[cfg(test)]
mod netd_receive_shape_tests {
    use super::*;

    #[test]
    fn empty_iovecs_and_large_receive_capacity_are_valid() {
        assert!(read_current_iovecs_payload(0, 0).unwrap().is_empty());
        let iovecs = [linux_abi::LinuxIovec { iov_base: 0, iov_len: (NETD_IPC_PAYLOAD_CAPACITY as u64) * 2 }];
        assert_eq!(iovec_payload_total_len(&iovecs), Ok(NETD_IPC_PAYLOAD_CAPACITY * 2));
    }

    #[test]
    fn iovec_payload_total_len_rejects_overflow_and_oversized_sum() {
        let overflowing = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: u64::MAX - 4 },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 16 },
        ];
        assert_eq!(iovec_payload_total_len(&overflowing), Err(LINUX_EINVAL));

        let too_large = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: (isize::MAX as u64) },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 1 },
        ];
        assert_eq!(iovec_payload_total_len(&too_large), Err(LINUX_EINVAL));
    }

    #[test]
    fn write_iovec_payload_skips_zero_len_null_base_iovecs() {
        let iovecs = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 0 },
        ];
        assert_eq!(
            write_iovec_payload_with_mode(&iovecs, b"abc", UserCopyMode::Pointer),
            Ok(0)
        );
        assert_eq!(
            write_iovec_payload_with_mode(&iovecs, &[], UserCopyMode::AddressSpace),
            Ok(0)
        );
    }

    #[test]
    fn netlink_kernel_source_has_sockaddr_nl_shape() {
        let addr = netlink_kernel_address();
        assert_eq!(u16::from_ne_bytes([addr[0], addr[1]]) as u64, rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK);
        assert_eq!(&addr[2..], &[0; 10]);
    }
}
