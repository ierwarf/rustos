//! Zero-copy `netd` response view, reply-authority classification, and staged RPC transport.
//!
//! - **Owner:** Compat owns request framing, authority classification, response
//!   header decoding, and abandoned-stream telemetry; `netd` owns socket and
//!   reference-custody policy.
//! - **Boundary:** Response byte length, payload length, reserved bits, RX-ring
//!   handoff opt-in, and maintenance-reply zero fields are verified strictly.
//! - **Lifecycle:** Delegate prepared socket creation/accept to
//!   `netd_socket_reply`, otherwise send staged wire bytes under the classified
//!   authority and class deadline, decode view, release ancillary state, and
//!   check status.
//! - **Concurrency:** Holds no local locks across IPC; deferred ref-maintenance
//!   calls pin the exact `netd` endpoint epoch captured at publication.
//! - **Failure:** Transport failures on stream-moving ops record abandoned
//!   in-flight breaks; ancillary release errors cannot be masked by operation
//!   errors.
//! - **Forbidden:** No 32 KiB zero-fill response allocations on ordinary calls,
//!   no rendezvous on blocking/detachable socket ops, and no unvalidated RX-ring
//!   handoffs.
//! - **Evidence:** `ipc-reply-deadline` and `service_ops/ipc_helpers/tests.rs`.
use super::*;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdResponseHeader {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub reserved0: u32,
    pub reserved2: u32,
    pub value: u64,
    pub payload_len: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(size_of::<NetdResponseHeader>() == NETD_IPC_RESPONSE_HEADER_SIZE);
    assert!(core::mem::offset_of!(NetdResponseHeader, value) == core::mem::offset_of!(NetdIpcResponse, value));
    assert!(core::mem::offset_of!(NetdResponseHeader, payload_len) == core::mem::offset_of!(NetdIpcResponse, payload_len));
};

/// Zero-copy slice-backed decoded `netd` response, avoiding per-RPC 32 KiB
/// `Box<NetdIpcResponse>` allocation and zeroing.
pub struct NetdResponseView {
    pub header: NetdResponseHeader,
    bytes: Vec<u8>,
}

impl core::ops::Deref for NetdResponseView {
    type Target = NetdResponseHeader;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.header
    }
}

impl core::ops::DerefMut for NetdResponseView {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.header
    }
}

impl NetdResponseView {
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.bytes[NETD_IPC_RESPONSE_HEADER_SIZE..]
    }
}

pub(in crate::user::syscall::linux::service_ops) fn netd_reply_authority(
    op: u16,
    arg2: u64,
    status_flags: u64,
    msg_flags: u64,
) -> ipc_ops::ReplyAuthority {
    match op {
        rustos_user_abi::syscall::NETD_IPC_OP_POLL_BATCH
        | rustos_user_abi::syscall::NETD_IPC_OP_REF_ACK
        | rustos_user_abi::syscall::NETD_IPC_OP_REF_ACK_BATCH
        | rustos_user_abi::syscall::NETD_IPC_OP_REF_MAINTENANCE
        | rustos_user_abi::syscall::NETD_IPC_OP_DVM_SESSION
        | SYSCALL_OFFLOAD_OP_LINUX_DUP
        | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        | SYSCALL_OFFLOAD_OP_LINUX_BIND
        | SYSCALL_OFFLOAD_OP_LINUX_LISTEN
        | SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT
        | rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL
        | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR => ipc_ops::ReplyAuthority::ReceiveThread,
        SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
            if arg2 == rustos_user_abi::syscall::NETD_POLL_MODE_QUERY =>
        {
            ipc_ops::ReplyAuthority::ReceiveThread
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
        | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
        | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
            if status_flags & linux_abi::O_NONBLOCK != 0
                || msg_flags & (linux_abi::MSG_DONTWAIT | linux_abi::MSG_ERRQUEUE) != 0 =>
        {
            ipc_ops::ReplyAuthority::ReceiveThread
        }
        _ => ipc_ops::ReplyAuthority::Detachable,
    }
}

pub(in crate::user::syscall::linux::service_ops) fn call_netd_staged_request<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
) -> Result<NetdResponseView, i64> {
    call_netd_staged_request_impl(request, None)
}

pub(in crate::user::syscall::linux::service_ops) fn call_netd_staged_request_with_timeout<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    timeout_ms: u64,
) -> Result<NetdResponseView, i64> {
    call_netd_staged_request_impl(request, Some(timeout_ms.max(1)))
}

/// Deferred reference custody is bound to the provider incarnation captured
/// before the initial socket publication. Keep provider status separate from
/// transport failure so an admitted error cannot be mistaken for a lost reply.
pub(in crate::user::syscall::linux::service_ops) fn call_netd_ref_maintenance<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    epoch: u64,
    timeout_ms: u64,
) -> Result<NetdResponseView, i64> {
    if request.op != rustos_user_abi::syscall::NETD_IPC_OP_REF_MAINTENANCE
        || request.pid != 0 || request.tid == 0 || epoch == 0
    {
        return Err(LINUX_EINVAL);
    }
    let bytes = ipc_ops::call_netd_endpoint_at_epoch_with_authority(
        epoch,
        request.sync_wire_bytes()?,
        ipc_ops::ServiceIpcClass::StateMutation,
        timeout_ms,
        ipc_ops::ReplyAuthority::ReceiveThread,
    )?;
    let response = decode_netd_response_view(request.op, request.flags, bytes)?;
    // A maintenance reply carries only per-key status words. Never accept a
    // data-plane handoff or treat a malformed prefix as a confirmed release.
    if response.reserved0 != 0 || response.reserved1 != 0 || response.reserved2 != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(response)
}

fn call_netd_staged_request_impl<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    timeout_ms: Option<u64>,
) -> Result<NetdResponseView, i64> {
    if netd_reply_uses_prepared_socket_header(&request.header) {
        return call_netd_socket_ipc_request_impl(request, timeout_ms);
    }
    let start_ticks = crate::arch::rtc::ticks();
    let op = request.op;
    let flags = request.flags;
    let pid = request.pid;
    let tid = request.tid;
    let socket_token = request.socket_token;
    let msg_flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => request.arg2,
        _ => request.arg3,
    };
    let authority = netd_reply_authority(op, request.arg2, request.status_flags, msg_flags);
    let class = timeout_ms.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        deadline::netd_timeout_class(op)
    });
    let request_bytes = request.sync_wire_bytes()?;
    // TRANSPORT BOUNDARY. Everything below this point means netd answered.
    // A failure *here* means the reply never arrived, and that is the only
    // case where the caller cannot tell whether the byte movement happened -
    // the request is already on netd's endpoint queue and netd still runs it.
    // Recording it further out would also catch netd's own status replies,
    // where `EAGAIN` on an empty non-blocking receive is the ordinary answer.
    let response = match ipc_ops::call_netd_endpoint_with_authority(
        request_bytes,
        class,
        timeout_ms,
        authority,
    ) {
        Ok(response) => response,
        Err(errno) => {
            if super::super::vfs_meta::socket_op_moves_stream_bytes(op) {
                super::super::vfs_meta::record_stream_break_fields(
                    super::super::vfs_meta::STREAM_BREAK_ABANDONED_IN_FLIGHT,
                    op,
                    socket_token,
                    errno.unsigned_abs() as usize,
                );
            }
            return Err(errno);
        }
    };
    let elapsed_ms = ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks());
    diagnostics::log_slow_service_call(
        "netd",
        op,
        elapsed_ms,
        pid,
        tid,
        response.len() as i64,
        None,
    );
    let decoded = decode_netd_response_view(op, flags, response)?;
    finish_netd_response_view(decoded, super::super::vfs_meta::consume_netd_release_payload_header)
}

pub(super) fn finish_netd_response_view(
    mut decoded: NetdResponseView,
    release: impl FnOnce(&mut NetdResponseHeader) -> Result<(), i64>,
) -> Result<NetdResponseView, i64> {
    release(&mut decoded.header)?;
    check_ipc_status(decoded.status)?;
    decoded.reserved1 &= !NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF;
    Ok(decoded)
}

pub(super) fn decode_netd_response_view(
    req_op: u16,
    req_flags: u32,
    bytes: Vec<u8>,
) -> Result<NetdResponseView, i64> {
    if bytes.len() < NETD_IPC_RESPONSE_HEADER_SIZE
        || bytes.len() > size_of::<NetdIpcResponse>()
    {
        return Err(LINUX_EINVAL);
    }
    let header = read_unaligned::<NetdResponseHeader>(&bytes[..NETD_IPC_RESPONSE_HEADER_SIZE]);
    let expected_len = NETD_IPC_RESPONSE_HEADER_SIZE
        .checked_add(header.payload_len as usize)
        .ok_or(LINUX_EINVAL)?;
    if bytes.len() != expected_len
        || header.payload_len as usize > NETD_IPC_PAYLOAD_CAPACITY
        || header.version != NETD_IPC_ABI_VERSION
        || header.op != req_op
        || header.reserved0 > header.payload_len
        || (header.reserved0 != 0
            && !matches!(
                req_op,
                SYSCALL_OFFLOAD_OP_LINUX_CLOSE | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            ))
        || header.reserved1
            & !(NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF
                | rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF) != 0
        || (header.reserved1 & rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF != 0
            && (req_flags & rustos_user_abi::syscall::NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF == 0
                || !matches!(req_op, SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)
                || header.status != 0 || header.payload_len != 0 || header.value != 0))
    {
        return Err(LINUX_EINVAL);
    }
    Ok(NetdResponseView { header, bytes })
}

#[cfg(test)]
pub(in crate::user::syscall::linux::service_ops) fn netd_request_bytes(request: &NetdIpcRequest) -> LinuxResult<&[u8]> {
    let request_len = NETD_IPC_REQUEST_HEADER_SIZE
        .checked_add(request.payload_len as usize)
        .filter(|len| *len <= size_of::<NetdIpcRequest>())
        .ok_or(LINUX_EINVAL)?;
    Ok(&as_bytes(request)[..request_len])
}

#[cfg(test)]
pub(super) fn finish_netd_ipc_response(
    mut decoded: alloc::boxed::Box<NetdIpcResponse>,
    release: impl FnOnce(&mut NetdIpcResponse) -> Result<(), i64>,
) -> Result<alloc::boxed::Box<NetdIpcResponse>, i64> {
    release(&mut decoded)?;
    check_ipc_status(decoded.status)?;
    decoded.reserved1 &= !NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF;
    Ok(decoded)
}

#[cfg(test)]
pub(super) fn decode_netd_ipc_response(
    request: &NetdIpcRequest,
    response: &[u8],
) -> Result<alloc::boxed::Box<NetdIpcResponse>, i64> {
    let view = decode_netd_response_view(request.op, request.flags, response.to_vec())?;
    let mut decoded = alloc_box_zeroed::<NetdIpcResponse>();
    // SAFETY: `view.bytes.len() <= size_of::<NetdIpcResponse>()`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            view.bytes.as_ptr(),
            (&mut *decoded as *mut NetdIpcResponse).cast::<u8>(),
            view.bytes.len(),
        );
    }
    Ok(decoded)
}
