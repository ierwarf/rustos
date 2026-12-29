//! `devmgrd` device-open, render-policy lease, and ioctl marshaling helpers.
//!
//! - **Owner:** Compat owns handle installation, transferred-entry cleanup on
//!   failure, and user-struct payload copying; `devmgrd` owns device and render
//!   authorization policy.
//! - **Boundary:** Device paths, open replies, transferred handle counts, render
//!   lease grants, and ioctl snapshot headers/counts are untrusted and checked
//!   against exact ABI bounds.
//! - **Lifecycle:** Apply installed static `/dev/*` policy or issue bounded
//!   `devmgrd` RPC, validate reply and transferred handles, install or release
//!   tokens atomically, and marshal authorized ioctl payloads.
//! - **Concurrency:** Holds no local locks across IPC; render leases bind to the
//!   captured `devmgrd` endpoint epoch and owner generation.
//! - **Failure:** Malformed replies, unexpected handle counts, or full fd
//!   tables drop transferred entries and release input tokens before returning
//!   explicit errnos.
//! - **Forbidden:** No leaking transferred handles or input tokens on error, no
//!   unchecked snapshot multiplication, and no rendezvous on delegated worker
//!   ioctls.
//! - **Evidence:** `service_ops/ipc_helpers/tests.rs`.
use super::*;
use rustos_user_abi::wire::UserWire;

fn validate_devmgrd_open_reply(
    response: &[u8],
    entries: Vec<multitask::TransferredHandleEntry>,
) -> LinuxResult<multitask::TransferredHandleEntry> {
    let decoded = match decode_fixed_response::<DevmgrdDeviceOpenResponse>(response) {
        Ok(resp)
            if resp.version == rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION
                && resp.op == rustos_user_abi::syscall::DEVMGRD_IPC_OP_OPEN
                && resp.reserved0 == 0 =>
        {
            resp
        }
        _ => {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
    };
    if let Err(errno) = check_ipc_status(decoded.status) {
        ipc_ops::drop_transfer_entries(entries);
        return Err(errno);
    }
    if entries.len() != 1 {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    }
    entries.into_iter().next().ok_or(LINUX_EINVAL)
}

pub fn open_device_via_devmgrd(path: &str, flags: u64) -> Result<u64, i64> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > VFS_IPC_PATH_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    // Fast static `/dev/*` open once `rootd` has installed service policy;
    // unknown/dynamic paths fall back to `devmgrd` IPC below.
    if super::super::super::broker_ops::service_policy_ops::is_installed() {
        match rustos_user_abi::syscall::devmgrd_static_open_policy(path, flags) {
            Ok(Some((device_id, access, rights))) => {
                return super::super::super::broker_ops::device_broker_ops::open_device_handle_checked(
                    device_id, access, rights, flags,
                );
            }
            Err(errno) => return Err(i64::from(errno)),
            Ok(None) => {}
        }
    }
    let stamp = CallerStamp::current_ids_only();
    let mut request = alloc_box_zeroed::<DevmgrdDeviceOpenRequest>();
    request.version = rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION;
    request.op = rustos_user_abi::syscall::DEVMGRD_IPC_OP_OPEN;
    request.open_flags = flags;
    request.path_len = bytes.len() as u32;
    request.pid = stamp.pid;
    request.tid = stamp.tid;
    request.path[..bytes.len()].copy_from_slice(bytes);
    let (response, entries) = ipc_ops::call_service_endpoint_with_received_entries(
        IPC_SERVICE_DEVMGRD,
        as_bytes(request.as_ref()),
        1,
    )?;
    let entry = validate_devmgrd_open_reply(response.as_slice(), entries)?;
    let input_token = match entry.entry().handle() {
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            Some(device.token_id())
        }
        _ => None,
    };
    let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().install_transferred(entry)
    });
    match installed {
        Some(Some(fd)) => Ok(fd),
        other => {
            if let Some(token) = input_token {
                ipc_ops::release_input_transfer_token(token);
            }
            Err(if other.is_none() { LINUX_EINVAL } else { LINUX_EMFILE })
        }
    }
}

pub fn authorize_render_open_via_devmgrd(
    flags: u64,
    context_id: u32,
) -> Result<crate::user::sysops::render_node::RenderPolicyGrant, i64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_ESRCH)?;
    let owner_generation = snapshot.process_generation();
    if owner_generation == 0 || context_id == 0 {
        return Err(LINUX_EINVAL);
    }
    let devmgrd_epoch =
        ipc_ops::service_endpoint_epoch(IPC_SERVICE_DEVMGRD).ok_or(LINUX_ENOSYS)?;
    let pool_bytes = kernel_io_manager::api::gpu_rpc::verified_pool_window()
        .map_or(0, |window| window.bytes);
    let request = rustos_user_abi::syscall::DevmgrdRenderPolicyRequest {
        version: rustos_user_abi::syscall::DEVMGRD_RENDER_POLICY_ABI_VERSION,
        op: rustos_user_abi::syscall::DEVMGRD_RENDER_OP_OPEN_ADMIT,
        pid: snapshot.process_id(),
        tid: snapshot.thread_id(),
        owner_generation,
        open_flags: flags,
        lease_token: 0,
        context_id,
        had_fault: 0,
        pool_bytes,
    };
    let response_bytes = ipc_ops::call_service_endpoint_at_epoch_with_authority(
        IPC_SERVICE_DEVMGRD,
        devmgrd_epoch,
        as_bytes(&request),
        ipc_ops::ServiceIpcClass::StateMutation,
        ipc_ops::ServiceIpcClass::StateMutation.timeout_ms(),
        ipc_ops::ReplyAuthority::ReceiveThread,
    )?;
    let reply = decode_fixed_response::<rustos_user_abi::syscall::DevmgrdRenderPolicyResponse>(
        response_bytes.as_slice(),
    )?;
    if reply.version != rustos_user_abi::syscall::DEVMGRD_RENDER_POLICY_ABI_VERSION {
        return Err(LINUX_EINVAL);
    }
    check_ipc_status(reply.status)?;
    if reply.lease_token == 0
        || reply.rights == 0
        || reply.max_buffer_objects == 0
        || reply.max_submits_per_sec == 0
        || reply.max_gpu_bytes == 0
        || reply.max_visible_bytes == 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(crate::user::sysops::render_node::RenderPolicyGrant {
        lease_token: reply.lease_token,
        devmgrd_epoch,
        rights: reply.rights,
        max_buffer_objects: reply.max_buffer_objects as usize,
        max_inflight: reply.max_inflight,
        max_submits_per_sec: reply.max_submits_per_sec,
        max_gpu_bytes: reply.max_gpu_bytes,
        max_visible_bytes: reply.max_visible_bytes,
    })
}

pub(crate) fn release_render_lease_via_devmgrd(
    lease_token: u64,
    devmgrd_epoch: u64,
    context_id: u32,
    had_fault: bool,
) {
    if lease_token == 0 || devmgrd_epoch == 0 {
        return;
    }
    let stamp = CallerStamp::current_ids_only();
    let request = rustos_user_abi::syscall::DevmgrdRenderPolicyRequest {
        version: rustos_user_abi::syscall::DEVMGRD_RENDER_POLICY_ABI_VERSION,
        op: rustos_user_abi::syscall::DEVMGRD_RENDER_OP_CLOSE_RELEASE,
        pid: stamp.pid,
        tid: stamp.tid,
        owner_generation: 0,
        open_flags: 0,
        lease_token,
        context_id,
        had_fault: u32::from(had_fault),
        pool_bytes: 0,
    };
    let _ = ipc_ops::call_service_endpoint_at_epoch_with_authority(
        IPC_SERVICE_DEVMGRD,
        devmgrd_epoch,
        as_bytes(&request),
        ipc_ops::ServiceIpcClass::InteractiveControl,
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS,
        ipc_ops::ReplyAuthority::ReceiveThread,
    );
}

pub(super) fn validate_devmgrd_ioctl_response(
    op: u16,
    allow_payload: bool,
    response: &DevmgrdDeviceIoctlResponse,
) -> LinuxResult<i32> {
    let payload_ok = if allow_payload {
        response.payload_len as usize <= response.payload.len()
    } else {
        response.payload_len == 0
    };
    if response.version != rustos_user_abi::syscall::DEVMGRD_IPC_ABI_VERSION
        || response.op != op
        || !payload_ok
        || response.reserved1 != 0
        || response.reserved0 != 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(response.status)
}

/// Matches `services/devmgrd/src/main.rs`: only `IOCTL_AUTHORIZE` requests
/// routed to a delegated worker detach to an ioctl worker pool.
pub(in crate::user::syscall::linux::service_ops) const fn devmgrd_ioctl_reply_authority(
    op: u16,
    request_number: u64,
) -> ipc_ops::ReplyAuthority {
    if op == rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE
        && rustos_user_abi::syscall::devmgrd_ioctl_delegates_to_worker(request_number)
    {
        ipc_ops::ReplyAuthority::Detachable
    } else {
        ipc_ops::ReplyAuthority::ReceiveThread
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::user::syscall::linux) fn call_devmgrd_ioctl(
    fd: u64,
    op: u16,
    request_number: u64,
    arg: u64,
    require_ids: bool,
    allow_payload: bool,
    log_slow: bool,
    configure: impl FnOnce(&mut DevmgrdDeviceIoctlRequest) -> LinuxResult<()>,
) -> LinuxResult<alloc::boxed::Box<DevmgrdDeviceIoctlResponse>> {
    let mut request = new_devmgrd_ioctl_request(op, fd, request_number, arg);
    if require_ids && (request.pid == 0 || request.tid == 0) {
        return Err(LINUX_EINVAL);
    }
    configure(&mut request)?;
    call_checked_service_rpc_boxed_with_authority::<
        DevmgrdDeviceIoctlRequest,
        DevmgrdDeviceIoctlResponse,
    >(
        "devmgrd",
        IPC_SERVICE_DEVMGRD,
        request.op,
        request.pid,
        request.tid,
        request.as_ref(),
        ipc_ops::ServiceIpcClass::InteractiveControl,
        None,
        devmgrd_ioctl_reply_authority(op, request_number),
        log_slow,
        None,
        |response| validate_devmgrd_ioctl_response(op, allow_payload, response),
    )
}

pub fn ioctl_device_via_devmgrd(fd: u64, request_number: u64, arg: u64) -> Result<u64, i64> {
    let response = call_devmgrd_ioctl(
        fd,
        rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
        request_number,
        arg,
        false,
        true,
        true,
        |request| populate_devmgrd_ioctl_payload(request, arg),
    )?;
    apply_devmgrd_ioctl_payload(request_number, arg, &response)?;
    Ok(response.value)
}

/// Pure static ioctl routing table shared between Ring 0 and `devmgrd`.
/// Authorization (caller-sensitive) still runs on the forwarded path via
/// `ioctl_device_via_devmgrd`.
pub fn ioctl_route_via_devmgrd(_fd: u64, request_number: u64) -> Result<u64, i64> {
    Ok(rustos_user_abi::syscall::devmgrd_ioctl_route(request_number))
}

fn copy_user_struct_to_devmgrd_payload<T: Copy + Default>(
    request: &mut DevmgrdDeviceIoctlRequest,
    arg: u64,
) -> LinuxResult<()> {
    let value = read_user_struct_as::<T>(arg)?;
    copy_struct_into_payload(&mut request.payload, &mut request.payload_len, &value)
}

fn populate_devmgrd_ioctl_payload(
    request: &mut DevmgrdDeviceIoctlRequest,
    arg: u64,
) -> Result<(), i64> {
    match request.request {
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionsRequest,
            >(request, arg)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionOutputRequest,
            >(request, arg)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SEND_INPUT_EVENT => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSendInputEventRequest,
            >(request, arg)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS => {
            copy_user_struct_to_devmgrd_payload::<
                rustos_user_abi::console::ConsoleSetFocusRequest,
            >(request, arg)
        }
        _ => Ok(()),
    }
}

fn copy_devmgrd_snapshot_payload<H: Copy + UserWire, Item>(
    arg: u64,
    payload: &[u8],
    inspect: impl FnOnce(&H) -> LinuxResult<(u64, u64)>,
) -> LinuxResult<()> {
    let header_len = size_of::<H>();
    if payload.len() < header_len {
        return Err(LINUX_EINVAL);
    }
    let snapshot = read_unaligned::<H>(payload);
    let (out_ptr, count) = inspect(&snapshot)?;
    let count = usize::try_from(count).map_err(|_| LINUX_EINVAL)?;
    let data_len = count.checked_mul(size_of::<Item>()).ok_or(LINUX_EINVAL)?;
    if payload.len() != header_len + data_len {
        return Err(LINUX_EINVAL);
    }
    write_user_struct_as(arg, &snapshot)?;
    if data_len == 0 {
        return Ok(());
    }
    write_user_bytes_as(out_ptr, &payload[header_len..])
}

fn apply_devmgrd_ioctl_payload(
    request_number: u64,
    arg: u64,
    response: &DevmgrdDeviceIoctlResponse,
) -> Result<(), i64> {
    let payload_len = response.payload_len as usize;
    if payload_len == 0 {
        return Ok(());
    }
    let payload = response.payload.get(..payload_len).ok_or(LINUX_EINVAL)?;
    match request_number {
        rustos_user_abi::console::CONSOLE_IOCTL_GET_STATE => {
            let info: rustos_user_abi::console::ConsoleStateInfo =
                decode_exact_payload(&response.payload, response.payload_len)?;
            write_user_struct_as(arg, &info)
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => {
            copy_devmgrd_snapshot_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionsRequest,
                rustos_user_abi::console::ConsoleSessionInfo,
            >(arg, payload, |snapshot| {
                if snapshot.count > snapshot.capacity
                    || snapshot.count > rustos_user_abi::console::MAX_CONSOLE_SESSIONS as u64
                {
                    return Err(LINUX_EINVAL);
                }
                Ok((snapshot.sessions_ptr, snapshot.count))
            })
        }
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT => {
            copy_devmgrd_snapshot_payload::<
                rustos_user_abi::console::ConsoleSnapshotSessionOutputRequest,
                u8,
            >(arg, payload, |snapshot| {
                if snapshot.count > snapshot.capacity {
                    return Err(LINUX_EINVAL);
                }
                Ok((snapshot.bytes_ptr, snapshot.count))
            })
        }
        _ => Err(LINUX_EINVAL),
    }
}
