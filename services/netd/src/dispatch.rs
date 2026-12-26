//! Request validation and per-operation dispatch: every admitted netd request is routed to exactly one handler.
//!
//! - **Owner:** `netd` owns dispatch; the kernel client owns the request, its caller deadline and its socket token.
//! - **Boundary:** Request headers, payload lengths and socket tokens are untrusted and validated before any handler runs.
//! - **Lifecycle:** One request yields exactly one reply, or a detached reply capability owned by a bounded worker pool.
//! - **Concurrency:** Handlers run on the RPC workers; shared socket and stack state is reached only through the global tables' locks.
//! - **Failure:** A malformed or expired request returns a typed errno and mutates nothing; a late request after caller timeout is replay-safe.
//! - **Forbidden:** No handler may extend the caller's deadline, block an RPC worker on a provider wait, or reply twice.
//! - **Evidence:** `netd_v7_requires_a_nonzero_caller_deadline_and_exact_header_length` and the `netd-deadline-zero-admitted` mutant.

use super::*;

pub(super) fn reply_commercial_request(reply_cap: u64, request: &CommercialMaxProtocolRequest) -> i64 {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = match validate_commercial_request(request) {
        Ok(()) => dispatch_commercial_request(request, &mut response),
        Err(errno) => errno,
    };
    rustos_svc_runtime::kcov::flush_to_kernel();
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    )
}

pub(super) fn reply_commercial_error(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    status: i32,
) -> i64 {
    let response = CommercialMaxProtocolResponse {
        header: request.header,
        status,
        ..CommercialMaxProtocolResponse::default()
    };
    rustos_svc_runtime::kcov::flush_to_kernel();
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    )
}

pub(super) fn dispatch_request(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> i32 {
    if request.op == NETD_IPC_OP_REF_ACK {
        return acknowledge_ref_result(request);
    }
    if request.op == NETD_IPC_OP_REF_ACK_BATCH {
        return acknowledge_ref_batch(request, response);
    }
    if request.op == NETD_IPC_OP_REF_MAINTENANCE {
        return service_ref_batch(request, response);
    }
    let replay_safe_ref = matches!(
        request.op,
        SYSCALL_OFFLOAD_OP_LINUX_DUP | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
    );
    if replay_safe_ref {
        match begin_ref_result(request, response) {
            Ok(RefReplayAction::Replay(status)) => return status,
            Ok(RefReplayAction::Execute) => {}
            Err(errno) => return errno,
        }
    }
    let traced_at = socket_trace::ENABLED.then(rustos_svc_runtime::syscall::monotonic_nanos);
    let status = match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_SOCKET => handle_socket(request, response, reply_cap),
        SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR => handle_socketpair(request),
        SYSCALL_OFFLOAD_OP_LINUX_DUP => handle_dup(request),
        SYSCALL_OFFLOAD_OP_LINUX_CLOSE => match handle_close(request, response) {
            Ok(status) => status,
            Err(errno) => {
                cancel_uncommitted_close(request);
                // An uncommitted close failure (even EBADF from a broker or
                // retire_final error) must not look like a confirmed absence.
                return if errno == libc::EBADF { libc::EAGAIN } else { errno };
            }
        },
        SYSCALL_OFFLOAD_OP_LINUX_BIND => handle_bind(request),
        SYSCALL_OFFLOAD_OP_LINUX_LISTEN => handle_listen(request),
        SYSCALL_OFFLOAD_OP_LINUX_ACCEPT => handle_accept(request, response, reply_cap),
        SYSCALL_OFFLOAD_OP_LINUX_CONNECT => handle_connect(request),
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
            handle_send(request, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
            handle_recv(request, response)
        }
        SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET => handle_poll_socket(request, response),
        NETD_IPC_OP_POLL_BATCH => handle_poll_batch(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME => handle_getsockname(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME => handle_getpeername(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT => handle_setsockopt(request),
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT => handle_getsockopt(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_IOCTL => handle_ioctl(request, response),
        SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN => handle_shutdown(request),
        _ => libc::EINVAL,
    };
    if let Some(begin) = traced_at {
        let name = match request.op {
            SYSCALL_OFFLOAD_OP_LINUX_BIND => Some("bind"),
            SYSCALL_OFFLOAD_OP_LINUX_LISTEN => Some("listen"),
            SYSCALL_OFFLOAD_OP_LINUX_CLOSE => Some("close"),
            SYSCALL_OFFLOAD_OP_LINUX_CONNECT => Some("connect"),
            SYSCALL_OFFLOAD_OP_LINUX_ACCEPT => Some("accept"),
            _ => None,
        };
        if let Some(name) = name {
            socket_trace::op_sample(name, rustos_svc_runtime::syscall::monotonic_nanos().saturating_sub(begin));
        }
    }
    if status != 0 && !matches!(status, libc::EAGAIN | libc::EINPROGRESS) {
        static ERRORS: AtomicUsize = AtomicUsize::new(0);
        let count = ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
        if count <= 16 || count.is_power_of_two() {
            debug_line(&format!("netd: operation failed pid={} op={} arg0={} arg1={} arg2={} errno={} total={}", request.pid, request.op, request.arg0, request.arg1, request.arg2, status, count));
        }
    }
    if replay_safe_ref {
        complete_ref_result(request, response, status);
    }
    status
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DvmSessionIdentity {
    pub(super) epoch: u32,
    pub(super) sender_pid: u64,
    pub(super) sender_tid: u64,
    pub(super) transaction: u64,
}

#[derive(Default)]
pub(super) enum DvmSessionState {
    #[default]
    Inactive,
    Active { epoch: u32 },
    Revoked { receipt: DvmSessionIdentity },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DvmSessionEffect {
    Opened,
    Refreshed,
    Closed,
    Replayed,
}

impl DvmSessionState {
    /// The packet broker commits before local authority changes. An exact
    /// lost-revoke replay only recovers its ACK, without touching the broker.
    pub(super) fn apply(
        &mut self,
        exact: DvmSessionIdentity,
        action: u64,
        broker: impl FnOnce(u16, u32) -> Result<(), i32>,
    ) -> Result<DvmSessionEffect, i32> {
        if exact.epoch == 0 {
            return Err(libc::EINVAL);
        }
        match action {
            NETD_DVM_SESSION_GRANT => {
                let effect = match *self {
                    Self::Active { epoch } if epoch != exact.epoch => return Err(libc::EBUSY),
                    Self::Active { .. } => DvmSessionEffect::Refreshed,
                    _ => DvmSessionEffect::Opened,
                };
                broker(NET_BROKER_OP_PACKET_LEASE_GRANT, exact.epoch)?;
                *self = Self::Active { epoch: exact.epoch };
                Ok(effect)
            }
            NETD_DVM_SESSION_REVOKE => match *self {
                Self::Revoked { receipt } if receipt == exact => Ok(DvmSessionEffect::Replayed),
                Self::Active { epoch } if epoch == exact.epoch => {
                    broker(NET_BROKER_OP_PACKET_LEASE_REVOKE, epoch)?;
                    // Legacy callers lack the identity needed to recover a
                    // lost ACK without confusing it with a later transaction.
                    *self = if exact.transaction == 0 {
                        Self::Inactive
                    } else {
                        Self::Revoked { receipt: exact }
                    };
                    Ok(DvmSessionEffect::Closed)
                }
                _ => Err(libc::ESTALE),
            },
            _ => Err(libc::EINVAL),
        }
    }
}

pub(super) fn handle_dvm_session(request: &NetdIpcRequest, sender_pid: u64) -> i32 {
    if rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_INPUTD, sender_pid) < 0 {
        return libc::EACCES;
    }
    let Ok(epoch) = u32::try_from(request.arg0) else {
        return libc::EINVAL;
    };
    if epoch == 0
        || request.arg2 != 0
        || request.arg3 != 0
        || request.arg4 != 0
        || request.arg5 != 0
        || request.operation_hi != 0
    {
        return libc::EINVAL;
    }
    // Serialize both the kernel lease change and local batch retirement
    // with workers that can flush staged frames while driving loopback.
    let state = lock_net_state_quiet();
    let Ok(mut session) = dvm_session_state().lock() else {
        return libc::EIO;
    };
    // Acquiring the network state lock can outlast admission. Do not change
    // the externally visible lease for an expired session request.
    if let Err(errno) = request_deadline_remaining_ns(request) {
        return errno;
    }
    let exact = DvmSessionIdentity {
        epoch,
        sender_pid,
        sender_tid: request.tid, // already checked against kernel receive metadata
        transaction: request.operation_lo,
    };
    let effect = match session.apply(exact, request.arg1, |op, epoch| {
        call_packet_broker(op, u64::from(epoch), 0).map(|_| ())
    }) {
        Ok(effect) => effect,
        Err(errno) => return errno,
    };
    if matches!(effect, DvmSessionEffect::Opened | DvmSessionEffect::Closed) {
        retire_packet_batches();
    }
    if matches!(effect, DvmSessionEffect::Opened | DvmSessionEffect::Refreshed) {
        let _ = refresh_tx_caps();
    }
    drop(session);
    drop(state);
    // Migration audit only: observe the L0 word on the first admitted
    // grant/close, after releasing service locks. It never selects, refreshes
    // or retires the product packet lease on its own.
    if option_env!("RUSTOS_NETD_HOST_SESSION_AUDIT") == Some("1")
        && matches!(effect, DvmSessionEffect::Opened | DvmSessionEffect::Closed)
    {
        let result = call_packet_broker(
            rustos_user_abi::syscall::NET_BROKER_OP_PACKET_HOST_SESSION, 0, 0,
        );
        debug_line(&format!("netd: L0 session observation requested_epoch={epoch} effect={effect:?} word={result:?}"));
    }
    if effect != DvmSessionEffect::Replayed {
        // A successful repeat grant can also discover a late aperture. Wake
        // waiters without retiring valid frames from the unchanged session.
        notify_state_waiters();
        notify_inet_worker();
        global_cluster().notify_all_shards();
    }
    0
}

pub(super) fn validate_request(received: usize, request: &NetdIpcRequest) -> Result<(), i32> {
    let expected_len = NETD_IPC_REQUEST_HEADER_SIZE.checked_add(request.payload_len as usize);
    if received < NETD_IPC_REQUEST_HEADER_SIZE
        || expected_len != Some(received)
        || received > size_of::<NetdIpcRequest>()
        || request.version != NETD_IPC_ABI_VERSION
        || (request.flags != 0
            && (request.flags != rustos_user_abi::syscall::NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF
                || !matches!(request.op, SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)))
        || request.reserved1 != 0
        || request.deadline_ns == 0
        || request.tid == 0
        || request.pid == 0 && !matches!(request.op,
            SYSCALL_OFFLOAD_OP_LINUX_CLOSE | NETD_IPC_OP_REF_ACK | NETD_IPC_OP_REF_ACK_BATCH
                | NETD_IPC_OP_REF_MAINTENANCE)
        || request.op == NETD_IPC_OP_REF_MAINTENANCE && request.pid != 0
        || request.payload_len as usize > request.payload.len()
    {
        return Err(libc::EINVAL);
    }
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
        && !matches!(request.arg2, NETD_POLL_MODE_QUERY | NETD_POLL_MODE_WAIT)
    {
        return Err(libc::EINVAL);
    }
    if matches!(
        request.op,
        SYSCALL_OFFLOAD_OP_LINUX_DUP | SYSCALL_OFFLOAD_OP_LINUX_CLOSE | NETD_IPC_OP_REF_ACK
    ) && request.operation_hi == 0
        && request.operation_lo == 0
    {
        return Err(libc::EINVAL);
    }
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_SOCKET
        | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR
        | SYSCALL_OFFLOAD_OP_LINUX_DUP
        | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        | SYSCALL_OFFLOAD_OP_LINUX_BIND
        | SYSCALL_OFFLOAD_OP_LINUX_LISTEN
        | SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
        | SYSCALL_OFFLOAD_OP_LINUX_CONNECT
        | SYSCALL_OFFLOAD_OP_LINUX_SENDTO
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME
        | SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_IOCTL
        | SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN
        | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
        | SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
        | NETD_IPC_OP_POLL_BATCH
        | NETD_IPC_OP_DVM_SESSION
        | NETD_IPC_OP_REF_ACK
        | NETD_IPC_OP_REF_ACK_BATCH
        | NETD_IPC_OP_REF_MAINTENANCE => Ok(()),
        _ => Err(libc::EINVAL),
    }
}

pub(super) fn request_msg_flags(request: &NetdIpcRequest) -> u64 {
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => request.arg2,
        _ => request.arg3,
    }
}
