//! Bounded service-call helpers and deferred mutation settlement.
//!
//! - **Owner:** Compat owns envelope transport; each target service owns the
//!   remote object and mutation policy.
//! - **Boundary:** Service replies and local deferred-work records are admitted
//!   against the exact request, process, and provider generation.
//! - **Lifecycle:** Stage mutation, issue a finite call, commit or enqueue one
//!   retry owner, then settle/cancel on restart, exec, close, or exit.
//! - **Concurrency:** No local state lock is held across discovery or
//!   synchronous IPC; empty maintenance turns perform no discovery.
//! - **Failure:** Timeout, EPIPE, malformed response, queue full, and provider
//!   revoke retain or withdraw exactly the correct reference.
//! - **Forbidden:** No unbounded retry, allocate-under-lock queue growth,
//!   fabricated success, or stale provider replay.
//! - **Evidence:** `vfs-open-description`.
use super::*;
use super::super::broker_ops::input_broker_ops::{
    InputReadAttempt, InputReadDescription, InputReadOutcome, input_read_description,
};
use alloc::string::String;
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD, COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD,
    VFS_IPC_RESPONSE_HEADER_BYTES,
};

#[path = "ipc_helpers/bootstrap_spawn.rs"]
mod bootstrap_spawn;
#[path = "ipc_helpers_deadline.rs"]
pub(super) mod deadline;
#[path = "ipc_helpers_diagnostics.rs"]
mod diagnostics;
#[path = "ipc_helpers/netd_socket_reply.rs"]
mod netd_socket_reply;
#[path = "ipc_helpers/devmgrd.rs"]
mod devmgrd;
#[path = "ipc_helpers/fork_rpc.rs"]
mod fork_rpc;
#[path = "ipc_helpers/loader_exec.rs"]
mod loader_exec;
#[path = "ipc_helpers/netd_rpc.rs"]
mod netd_rpc;
#[path = "ipc_helpers/sessiond.rs"]
mod sessiond;
#[path = "ipc_helpers/vfs_deferred.rs"]
mod vfs_deferred;
#[path = "ipc_helpers/vfs_ipc.rs"]
mod vfs_ipc;
pub use bootstrap_spawn::syscall_linux_loader_spawn_exec;
use netd_socket_reply::{
    call_netd_socket_ipc_request_impl, netd_reply_uses_prepared_socket_header,
};
#[cfg(test)]
use netd_socket_reply::netd_reply_uses_prepared_socket;
#[cfg(test)]
use netd_socket_reply::{
    install_prepared_netd_socket_response, prepared_netd_socket_response_matches,
};

pub use devmgrd::{
    authorize_render_open_via_devmgrd, ioctl_device_via_devmgrd, ioctl_route_via_devmgrd,
    open_device_via_devmgrd,
};
pub(crate) use devmgrd::release_render_lease_via_devmgrd;
pub(in crate::user::syscall::linux) use devmgrd::call_devmgrd_ioctl;
#[cfg(test)]
use devmgrd::validate_devmgrd_ioctl_response;
pub(super) use devmgrd::devmgrd_ioctl_reply_authority;

pub use loader_exec::{
    call_syscalld_fork, copy_string_vector, ensure_empty_procd_response, loaderd_exec,
    syscalld_fork,
};
pub(super) use loader_exec::resolve_exec_path;
use loader_exec::validate_procd_response_envelope;
#[cfg(test)]
use loader_exec::{
    LoaderExecReply, loader_cancel_timeout_ms, loader_work_control_request,
    validate_loader_exec_reply,
};

pub use netd_rpc::{NetdResponseHeader, NetdResponseView};
pub(super) use netd_rpc::{
    call_netd_ref_maintenance, call_netd_staged_request, call_netd_staged_request_with_timeout,
    netd_reply_authority,
};
use netd_rpc::{decode_netd_response_view, finish_netd_response_view};
#[cfg(test)]
pub(super) use netd_rpc::netd_request_bytes;
#[cfg(test)]
use netd_rpc::{decode_netd_ipc_response, finish_netd_ipc_response};

pub use sessiond::{
    console_graph_readiness_via_sessiond, console_read_via_sessiond,
    console_readiness_via_sessiond_with_timeout, console_write_via_sessiond,
    current_console_session_is_system, ioctl_tty_via_sessiond,
};
pub(crate) use sessiond::{win32_activate_child_via_sessiond, win32_spawn_child_via_sessiond};
pub(super) use sessiond::sessiond_reply_authority;
#[cfg(test)]
use sessiond::{check_console_readiness_response, empty_console_read_result};

pub use vfs_deferred::{settle_vfs_cursor_mutation, settle_vfs_cursor_sync};
pub(super) use vfs_deferred::{
    VfsCursorGate, acquire_vfs_cursor_gate, service_deferred_vfs_mutations,
};
use vfs_deferred::{
    PENDING_VFS_MUTATIONS, PendingVfsMutation, acknowledge_vfs_checkpoint_mutation,
    enqueue_pending_vfs_mutation, vfs_checkpoint_ack_required,
};
#[cfg(test)]
use vfs_deferred::{
    HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS, PendingVfsMutationQueue, VFS_CURSOR_GATE_SLOTS,
    VfsCursorClaim, VfsMutationLane, admit_deferred_vfs, retry_vfs_mutation_later,
};

pub use vfs_ipc::{
    VfsReplyPayload, VfsServiceResponse, call_vfs_checked, call_vfs_fd_status,
    call_vfs_ipc_request, call_vfs_ipc_request_with_timeout, call_vfs_path_query, call_vfs_status,
    ensure_vfs_status, mint_service_object_id, new_vfs_request, populate_vfs_identity,
    populate_vfs_path, populate_vfs_path_base, require_remote_vfs_with_rights,
};
pub(super) use vfs_ipc::{
    call_prepared_vfs_large_write, call_vfs_socket_path_at_epoch, call_vfs_small_read,
    is_linux_at_fdcwd_for_vfs, prepare_vfs_large_write, resolve_vfs_dirfd_remote_id,
};
use vfs_ipc::{
    decode_and_check_vfs_reply, decode_vfs_reply, vfs_request_service_class, vfs_request_wire,
};
#[cfg(test)]
use vfs_ipc::{
    decode_vfs_reply_header, set_vfs_sender_identity, vfs_log_detail, vfs_reply_authority,
    vfs_request_is_replay_safe, vfs_response_needs_reconciliation,
};

fn call_service_bytes_with_optional_deadline(
    service_id: u64,
    request_bytes: &[u8],
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    authority: ipc_ops::ReplyAuthority,
) -> LinuxResult<Vec<u8>> {
    ipc_ops::call_service_endpoint_with_authority(
        service_id,
        request_bytes,
        timeout_ms.map_or(class.timeout_ms(), |timeout_ms| class.cap_timeout_ms(timeout_ms)),
        authority,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn call_checked_service_rpc_boxed_with_authority<Req, Resp>(
    service_name: &'static str,
    service_id: u64,
    op: u16,
    pid: u64,
    tid: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    authority: ipc_ops::ReplyAuthority,
    log_slow: bool,
    detail: Option<&str>,
    validate: impl FnOnce(&Resp) -> LinuxResult<i32>,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    let start_ticks = log_slow.then(crate::arch::rtc::ticks);
    let response: alloc::boxed::Box<Resp> = call_fixed_service_rpc_boxed_with_authority_and_log(
        service_id, request, class, timeout_ms, authority, log_slow,
    )?;
    if let Some(start) = start_ticks {
        diagnostics::log_slow_service_call(
            service_name,
            op,
            ticks_elapsed_ms(start, crate::arch::rtc::ticks()),
            pid,
            tid,
            size_of::<Resp>() as i64,
            detail,
        );
    }
    let status = validate(&response)?;
    check_ipc_status(status)?;
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
fn call_checked_service_rpc_boxed<Req, Resp>(
    service_name: &'static str,
    service_id: u64,
    op: u16,
    pid: u64,
    tid: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
    detail: Option<&str>,
    validate: impl FnOnce(&Resp) -> LinuxResult<i32>,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    call_checked_service_rpc_boxed_with_authority(
        service_name,
        service_id,
        op,
        pid,
        tid,
        request,
        class,
        timeout_ms,
        ipc_ops::ReplyAuthority::service_default(service_id),
        log_slow,
        detail,
        validate,
    )
}

pub fn current_input_device_description(fd: u64) -> Option<(u64, u16, u64)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        if !entry.rights().allows_read() {
            return None;
        }
        let handle = entry.handle();
        let device = handle.device_handle()?;
        if device.device_id() != kernel_object::api::device::DeviceId::Input {
            return None;
        }
        let access = match device.access_kind() {
            kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
            kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
        };
        Some((device.token_id(), access, entry.status_flags()))
    })
    .flatten()
}

pub fn current_fd_status_flags(fd: u64) -> Option<u64> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        Some(process_state.handles().get_entry(fd)?.status_flags())
    })
    .flatten()
}

fn input_read_identity(fd: u64, access: u16) -> Option<InputReadDescription> {
    multitask::with_current_user_process_state(|_, _, state| {
        input_read_description(state, fd, access)
    }).flatten()
}

/// `inputd` always answers every request inline on its receive thread with
/// nonblocking queue operations (`services/inputd/src/service_loop.rs`).
fn inputd_read_reply_authority(_nonblocking: bool, _access: u16) -> ipc_ops::ReplyAuthority {
    ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_INPUTD)
}

/// Committed populated bytes are irrevocable even when IPC's final response
/// was cancelled, lost or refused. An acknowledged empty read is distinct.
fn populated_input_read_bytes(outcome: InputReadOutcome) -> Option<usize> {
    match outcome {
        InputReadOutcome::Copied(n) if n != 0 => Some(n),
        _ => None,
    }
}

pub(in crate::user::syscall::linux::service_ops) fn read_input_device_via_inputd(
    fd: u64,
    user_ptr: u64,
    user_len: u64,
    inputd_access: u16,
    status_flags: u64,
    original: InputReadDescription,
) -> u64 {
    linux_result((|| {
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len == 0 {
            return Ok(0);
        }
        let nonblocking = status_flags & linux_abi::O_NONBLOCK != 0;
        let provider = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_INPUTD)
            .ok_or(LINUX_ENODEV)?;
        let mut request = new_inputd_request(INPUTD_IPC_OP_READ, inputd_access);
        // Inputd always performs one bounded, nonblocking queue operation.
        // Only the caller may park on input readiness, never the service.
        request.flags = INPUTD_READ_FLAG_NONBLOCK;
        request.fd = fd;
        request.requested_len = user_len.min(INPUTD_READ_PAYLOAD_CAPACITY) as u64;
        let timeout_ms = rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;
        let mut prepared = false;
        loop {
            let deadline = crate::arch::rtc::Deadline::after_millis(timeout_ms);
            let attempt = InputReadAttempt::register(&mut request, original, provider, user_ptr, deadline)?;
            let response = ipc_ops::call_service_endpoint_at_epoch_with_authority(
                IPC_SERVICE_INPUTD, provider.1, as_bytes(&request),
                ipc_ops::ServiceIpcClass::InteractiveControl, timeout_ms,
                inputd_read_reply_authority(nonblocking, inputd_access),
            );
            let outcome = attempt.retire();
            drop(attempt);
            if let Some(len) = populated_input_read_bytes(outcome) {
                // Bytes are already in the caller's MM. A delayed/broken
                // reply must not turn that write into a repeatable read error.
                return Ok(len as u64);
            }
            if let InputReadOutcome::PrepareWritable(len) = outcome
                && !prepared
            {
                // No bytes or queue ownership changed. Populate/split COW in
                // the reader, outside the queue guard and only for that prefix.
                // Reissue at most once through a new single-use permit.
                let response = response?;
                if decode_inputd_read(&request, &response) != Err(LINUX_EFAULT) {
                    return Err(LINUX_EINVAL);
                }
                let mm = multitask::snapshot::current_user_address_space().ok_or(LINUX_ESRCH)?;
                if mm.try_with_process_state(|state| input_read_description(state, fd, inputd_access))
                    != Some(Some(original))
                {
                    return Err(LINUX_EBADF);
                }
                validate_user_write_as(user_ptr, len)?;
                prepared = true;
                continue;
            }
            let copied = decode_inputd_read(&request, &response?)?;
            if copied != 0 || outcome != InputReadOutcome::Copied(0) {
                return Err(LINUX_EINVAL);
            }
            if nonblocking {
                return Err(LINUX_EAGAIN);
            }
            super::poll_epoll::wait_input_readable(inputd_access, provider.1, || {
                input_read_identity(fd, inputd_access) == Some(original)
            })?;
        }
    })())
}

fn validate_inputd_header(version: u16, op: u16, flags: u32, expected_op: u16) -> LinuxResult<()> {
    if version != INPUTD_IPC_ABI_VERSION || op != expected_op || flags != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

fn decode_inputd_read(request: &InputdIpcRequest, bytes: &[u8]) -> LinuxResult<usize> {
    use rustos_user_abi::syscall::INPUTD_READ_HEADER_BYTES;
    if bytes.len() != INPUTD_READ_HEADER_BYTES {
        return Err(LINUX_EINVAL);
    }
    let header = read_unaligned::<InputdReadHeader>(bytes);
    validate_inputd_header(header.version, header.op, header.flags, request.op)?;
    let len = header.copied_len as usize;
    if len > INPUTD_READ_PAYLOAD_CAPACITY
        || len as u64 > request.requested_len
        || header.status != 0 && len != 0
    {
        return Err(LINUX_EINVAL);
    }
    check_ipc_status(header.status)?;
    Ok(len)
}

fn ticks_elapsed_ms(start_ticks: u64, end_ticks: u64) -> u64 {
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    end_ticks
        .saturating_sub(start_ticks)
        .saturating_mul(1000)
        .saturating_div(ticks_per_second)
}

#[cfg(test)]
mod tests;

pub fn current_remote_vfs_handle(fd: u64) -> Option<multitask::RemoteVfsHandle> {
    current_remote_vfs_handle_with_rights(fd).map(|(remote, _)| remote)
}

pub fn current_remote_vfs_handle_with_rights(
    fd: u64,
) -> Option<(multitask::RemoteVfsHandle, kernel_object::api::HandleRights)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::RemoteVfs(remote) => {
                Some((remote.clone(), entry.rights()))
            }
            _ => None,
        }
    })
    .flatten()
}

const LINUX_ENAMETOOLONG: i64 = 36;

/// Copies a path argument that names something, as nearly every path syscall
/// requires: Linux answers an empty name with `ENOENT`.
pub fn copy_current_user_path(ptr: u64, capacity: usize) -> Result<String, i64> {
    let path = copy_current_user_path_allow_empty(ptr, capacity)?;
    if path.is_empty() {
        return Err(LINUX_ENOENT);
    }
    Ok(path)
}

/// Copies a path argument whose empty string is meaningful (`AT_EMPTY_PATH`:
/// the operation applies to the descriptor itself). The caller owns rejecting
/// an empty path when that flag is absent.
pub fn copy_current_user_path_allow_empty(ptr: u64, capacity: usize) -> Result<String, i64> {
    if ptr == 0 {
        return Err(LINUX_EFAULT);
    }
    let path = usermem::read_current_user_c_string_bounded(ptr, capacity.saturating_add(1))
        .map_err(user_pointer_error_to_linux_errno)?
        .ok_or(LINUX_ENAMETOOLONG)?;
    if path.len() > capacity {
        return Err(LINUX_ENAMETOOLONG);
    }
    Ok(path)
}

#[cfg(test)]
mod ipc_helpers_audit_tests {
    use alloc::boxed::Box;
    use super::*;

    #[test]
    fn netd_request_bytes_rejects_oversized_payload_len() {
        let mut req = Box::new(NetdIpcRequest::default());
        req.payload_len = 0;
        assert_eq!(
            netd_request_bytes(&req).map(<[u8]>::len),
            Ok(NETD_IPC_REQUEST_HEADER_SIZE)
        );
        req.payload_len = 16;
        assert_eq!(
            netd_request_bytes(&req).map(<[u8]>::len),
            Ok(NETD_IPC_REQUEST_HEADER_SIZE + 16)
        );
        req.payload_len = u32::MAX;
        assert_eq!(netd_request_bytes(&req), Err(LINUX_EINVAL));
    }

    #[test]
    fn console_readiness_response_rejects_unknown_flags_or_zero_generation() {
        let mut resp = Box::new(CommercialMaxProtocolResponse::default());
        resp.value1 = 7;
        resp.value0 = SESSIOND_CONSOLE_READINESS_READY | SESSIOND_CONSOLE_READINESS_LIVE;
        assert_eq!(check_console_readiness_response(&resp), Ok(()));

        resp.value1 = 0;
        assert_eq!(check_console_readiness_response(&resp), Err(LINUX_EINVAL));

        resp.value1 = 7;
        resp.payload_len = 1;
        assert_eq!(check_console_readiness_response(&resp), Err(LINUX_EINVAL));

        resp.payload_len = 0;
        resp.value0 = !SESSIOND_CONSOLE_READINESS_MASK;
        assert_eq!(check_console_readiness_response(&resp), Err(LINUX_EINVAL));
    }

    #[test]
    fn devmgrd_ioctl_response_validates_envelope_and_payload_policy() {
        let mut resp = Box::new(DevmgrdDeviceIoctlResponse {
            version: rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION,
            op: rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            status: -(LINUX_EPERM as i32),
            value: 0,
            payload_len: 0,
            reserved1: 0,
            reserved0: 0,
            ..DevmgrdDeviceIoctlResponse::default()
        });
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                false,
                &resp,
            ),
            Ok(-(LINUX_EPERM as i32))
        );

        resp.payload_len = 4;
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                false,
                &resp,
            ),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                true,
                &resp,
            ),
            Ok(-(LINUX_EPERM as i32))
        );

        resp.payload_len = (resp.payload.len() as u32) + 1;
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                true,
                &resp,
            ),
            Err(LINUX_EINVAL)
        );

        resp.payload_len = 0;
        resp.reserved1 = 1;
        assert_eq!(
            validate_devmgrd_ioctl_response(
                rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
                false,
                &resp,
            ),
            Err(LINUX_EINVAL)
        );
    }

    #[test]
    fn inputd_header_requires_matching_version_op_and_zero_flags() {
        assert_eq!(validate_inputd_header(INPUTD_IPC_ABI_VERSION, 9, 0, 9), Ok(()));
        assert_eq!(
            validate_inputd_header(INPUTD_IPC_ABI_VERSION.wrapping_add(1), 9, 0, 9),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_inputd_header(INPUTD_IPC_ABI_VERSION, 8, 0, 9), Err(LINUX_EINVAL));
        assert_eq!(validate_inputd_header(INPUTD_IPC_ABI_VERSION, 9, 1, 9), Err(LINUX_EINVAL));
    }

    #[test]
    fn only_the_fsync_barrier_is_answered_by_a_lane_worker() {
        use rustos_user_abi::syscall::{
            VFS_IPC_OP_FSYNC, VFS_IPC_OP_GETDENTS64, VFS_IPC_OP_NEWFSTATAT, VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_PREAD64, VFS_IPC_OP_PWRITE64, VFS_IPC_OP_STATX,
        };
        // Fsync barriers and stateless PREAD64 reads may be completed by a
        // vfsd lane worker, so only the queued transport is admissible.
        for op in [VFS_IPC_OP_FSYNC, VFS_IPC_OP_PREAD64] {
            assert_eq!(vfs_reply_authority(op), ipc_ops::ReplyAuthority::Detachable);
            assert!(!vfs_reply_authority(op).admits_rendezvous());
        }
        // Everything else, including GETDENTS64/STATX/NEWFSTATAT, keeps the
        // audited receive-thread discipline and may rendezvous.
        for op in [
            VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_PWRITE64,
            VFS_IPC_OP_CLOSE,
            VFS_IPC_OP_GETDENTS64,
            VFS_IPC_OP_STATX,
            VFS_IPC_OP_NEWFSTATAT,
        ] {
            assert_eq!(
                vfs_reply_authority(op),
                ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_VFSD)
            );
        }
    }

    #[test]
    fn short_vfs_metadata_replies_preserve_exact_typed_payloads() {
        use rustos_user_abi::syscall::{
            LINUX_STAT_SIZE, LINUX_STATX_SIZE, VFS_IPC_OP_FILE_LOCK, VFS_IPC_OP_FSTAT,
            VFS_IPC_OP_NEWFSTATAT, VFS_IPC_OP_STATFS, VFS_IPC_OP_STATX, VfsFileLockWire, VfsStatFsWire,
        };
        let mut resp = alloc_box_zeroed::<VfsIpcResponse>();
        resp.version = VFS_IPC_ABI_VERSION;
        let mut request = alloc_box_zeroed::<VfsIpcRequest>();
        for (op, len) in [
            (VFS_IPC_OP_FSTAT, LINUX_STAT_SIZE),
            (VFS_IPC_OP_NEWFSTATAT, LINUX_STAT_SIZE),
            (VFS_IPC_OP_STATX, LINUX_STATX_SIZE),
            (VFS_IPC_OP_STATFS, VfsStatFsWire::WIRE_BYTES),
            (VFS_IPC_OP_FILE_LOCK, VfsFileLockWire::WIRE_BYTES),
        ] {
            request.op = op;
            request.arg3 = 0;
            assert!(!request.wants_exact_control_reply());
            request.arg3 = rustos_user_abi::syscall::VFS_METADATA_REPLY_EXACT;
            assert!(request.wants_exact_control_reply());
            resp.op = op;
            resp.status = 0;
            resp.payload_len = len as u32;
            resp.payload[..len].fill(0x42);
            let end = VFS_IPC_RESPONSE_HEADER_BYTES + len;
            assert!(decode_vfs_reply_header(op, &as_bytes(&*resp)[..end - 1]).is_err());
            let received = decode_vfs_reply(op, as_bytes(&*resp)[..end].to_vec()).unwrap();
            assert_eq!(&received.payload[..], &resp.payload[..len]);
            resp.status = -(LINUX_EINVAL as i32);
            assert!(decode_vfs_reply_header(op, &as_bytes(&*resp)[..end]).is_err());
            resp.payload_len = 0;
            assert_eq!(decode_and_check_vfs_reply(op, &as_bytes(&*resp)[..VFS_IPC_RESPONSE_HEADER_BYTES]), Err(LINUX_EINVAL));
            resp.status = 0;
            resp.payload_len = len as u32 - 1;
            assert!(decode_vfs_reply_header(op, &as_bytes(&*resp)[..end - 1]).is_err());
        }
    }

    #[test]
    fn decode_and_check_vfs_reply_validates_size_envelope_and_status() {
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, &[0_u8; 4]), Err(LINUX_EINVAL));

        let mut resp = alloc_box_zeroed::<VfsIpcResponse>();
        resp.version = VFS_IPC_ABI_VERSION;
        resp.op = VFS_IPC_OP_CLOSE;
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, as_bytes(&*resp)), Ok(()));
        let prefix = rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES;
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, &as_bytes(&*resp)[..prefix]), Ok(()));
        assert_eq!(decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, &as_bytes(&*resp)[..prefix + 1]), Err(LINUX_EINVAL));
        resp.op = VFS_IPC_OP_OPENAT;
        resp.payload_len = 3;
        resp.payload[..3].copy_from_slice(b"/ok");
        let wire = as_bytes(&*resp)[..prefix + 3].to_vec();
        let payload_start = wire[prefix..].as_ptr();
        let opened = decode_vfs_reply(VFS_IPC_OP_OPENAT, wire).unwrap();
        assert_eq!(&opened.payload[..], b"/ok");
        assert_eq!(opened.payload.as_ptr(), payload_start);
        assert!(decode_vfs_reply_header(VFS_IPC_OP_OPENAT, &as_bytes(&*resp)[..prefix + 2]).is_err());
        resp.op = VFS_IPC_OP_CLOSE;
        resp.payload_len = 0;

        resp.status = -(LINUX_EBUSY as i32);
        assert_eq!(
            decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, as_bytes(&*resp)),
            Err(LINUX_EBUSY)
        );

        resp.status = 0;
        resp.op = VFS_IPC_OP_OPENAT;
        assert_eq!(
            decode_and_check_vfs_reply(VFS_IPC_OP_CLOSE, as_bytes(&*resp)),
            Err(LINUX_EINVAL)
        );
    }
}
