// SPDX-License-Identifier: MIT
//! Validate incoming loader request envelopes and build metadata replies.

use super::EINVAL;
use core::mem::size_of;
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_LOADERD_OP_AUXV_PLAN, COMMERCIAL_MAX_LOADERD_OP_ELF_RUNTIME_PLAN,
    COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE, COMMERCIAL_MAX_LOADERD_OP_IMPORT_POLICY,
    COMMERCIAL_MAX_LOADERD_OP_INTERPRETER_PLAN, COMMERCIAL_MAX_LOADERD_OP_MAP_PLAN,
    COMMERCIAL_MAX_LOADERD_OP_PE_RUNTIME_PLAN, COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE,
    COMMERCIAL_MAX_PROTOCOL_LOADERD, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest, IPC_SERVICE_INITD,
    IPC_SERVICE_LOADERD, IPC_SERVICE_PROCD, IPC_SERVICE_ROOTD, IPC_SERVICE_SESSION_RUNTIME,
    LOADER_OP_ACTIVATE, LOADER_OP_EXEC_TARGET, LOADER_OP_SPAWN_EXEC,
    LOADER_REQUEST_ABI_VERSION, LOADER_SPAWN_ARG_BYTES, LOADER_SPAWN_ENV_BYTES,
    LOADER_SPAWN_EXEC_PATH_CAPACITY, LOADER_SPAWN_MAX_ARG_COUNT, LOADER_SPAWN_MAX_ENV_COUNT,
    LoaderSpawnRequest,
};

pub(super) fn validate_request(received: usize, request: &LoaderSpawnRequest) -> Result<(), i32> {
    if received != size_of::<LoaderSpawnRequest>()
        || request.version != LOADER_REQUEST_ABI_VERSION
        || request.requester_pid == 0
        || request.argv_count as usize > LOADER_SPAWN_MAX_ARG_COUNT
        || request.env_count as usize > LOADER_SPAWN_MAX_ENV_COUNT
        || request.argv_bytes_len as usize > LOADER_SPAWN_ARG_BYTES
        || request.env_bytes_len as usize > LOADER_SPAWN_ENV_BYTES
    {
        return Err(EINVAL);
    }
    if request.op == LOADER_OP_ACTIVATE {
        if request.deadline_ns != 0 || request.work_id != 0 || request.flags != 0
            || request.completion_endpoint != 0
            || request.console_session != 0
            || request.weight_micros != 0
            || request.target_pid == 0
            || request.target_tid != 0
            || request.exec_ticket != 0
            || request.exec_dirfd != 0
            || request.exec_path_len != 0
            || request.argv_count != 0
            || request.env_count != 0
            || request.argv_bytes_len != 0
            || request.env_bytes_len != 0
            || request.application_request.is_declared()
            || request.scheduling_context != Default::default()
        {
            return Err(EINVAL);
        }
        return Ok(());
    }
    let completion_flag = rustos_user_abi::syscall::LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER;
    if request.flags & completion_flag != 0 && request.completion_endpoint == 0 {
        return Err(EINVAL);
    }
    if request.op == rustos_user_abi::syscall::LOADER_OP_VALIDATE_IMAGE {
        let mut expected = LoaderSpawnRequest {
            op: request.op, requester_pid: request.requester_pid,
            deadline_ns: request.deadline_ns, exec_path_len: request.exec_path_len,
            flags: request.flags & completion_flag,
            completion_endpoint: request.completion_endpoint,
            ..LoaderSpawnRequest::default()
        };
        if request.exec_path_len == 0 || request.exec_path_len as usize > request.exec_path.len() { return Err(EINVAL); }
        expected.exec_path[..request.exec_path_len as usize].copy_from_slice(&request.exec_path[..request.exec_path_len as usize]);
        if request.deadline_ns == 0 || *request != expected { return Err(EINVAL); }
        return Ok(());
    }
    if request.deadline_ns == 0 || request.work_id != 0 { return Err(EINVAL); }
    if !matches!(request.op, LOADER_OP_SPAWN_EXEC | LOADER_OP_EXEC_TARGET)
        || request.exec_path_len == 0
        || request.exec_path_len as usize > LOADER_SPAWN_EXEC_PATH_CAPACITY
    {
        return Err(EINVAL);
    }
    if request.op == LOADER_OP_SPAWN_EXEC
        && (request.target_pid != 0
            || request.target_tid != 0
            || request.exec_ticket != 0
            || request.exec_dirfd != 0
            || request.scheduling_context.token == 0
            || !request.scheduling_context.policy.is_canonical())
    {
        return Err(EINVAL);
    }
    if request.op == LOADER_OP_EXEC_TARGET
        && (request.target_pid == 0
            || request.application_request.is_declared()
            || request.target_tid == 0
            || request.exec_ticket == 0
            || request.exec_dirfd != (-100_i64 as u64)
            || request.scheduling_context != Default::default())
    {
        return Err(EINVAL);
    }
    Ok(())
}

pub(super) fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_LOADERD {
        return Err(EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE => {
            if request.path_len == 0
                || request.payload_len != 0
                || request.arg0 != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                Err(EINVAL)
            } else {
                Ok(())
            }
        }
        COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE => {
            // arg0 service, arg1 epoch, arg2 absolute deadline, arg3 floor.
            if request.path_len == 0
                || request.payload_len != 0
                || request.arg0 == 0
                || request.arg1 == 0
                || request.arg2 == 0
            {
                Err(EINVAL)
            } else {
                Ok(())
            }
        }
        COMMERCIAL_MAX_LOADERD_OP_ELF_RUNTIME_PLAN
        | COMMERCIAL_MAX_LOADERD_OP_PE_RUNTIME_PLAN
        | COMMERCIAL_MAX_LOADERD_OP_INTERPRETER_PLAN
        | COMMERCIAL_MAX_LOADERD_OP_IMPORT_POLICY
        | COMMERCIAL_MAX_LOADERD_OP_MAP_PLAN
        | COMMERCIAL_MAX_LOADERD_OP_AUXV_PLAN => {
            if request.path_len != 0
                || request.payload_len != 0
                || request.arg0 != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                Err(EINVAL)
            } else {
                Ok(())
            }
        }
        _ => Err(EINVAL),
    }
}

/// Live principals eligible for loader control. Per-operation admission
/// still applies the ABI role matrix before checking the current owner.
pub(super) const LOADER_CONTROL_ROLES: [u64; 4] = [
    IPC_SERVICE_ROOTD,
    IPC_SERVICE_INITD,
    IPC_SERVICE_SESSION_RUNTIME,
    IPC_SERVICE_PROCD,
];

pub(super) fn sender_owns_any_loader_role(sender_pid: u64) -> bool {
    sender_pid != 0
        && LOADER_CONTROL_ROLES.into_iter().any(|service_id| {
            rustos_svc_runtime::ipc::validate_service_owner(service_id, sender_pid) >= 0
        })
}

pub(super) fn commercial_request_path(request: &CommercialMaxProtocolRequest) -> Result<&str, i32> {
    let len = request.path_len as usize;
    if len == 0 {
        return Err(EINVAL);
    }
    core::str::from_utf8(&request.path[..len]).map_err(|_| EINVAL)
}

pub(super) fn loader_descriptor(label: &str, op: u16, value0: u64) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_LOADERD,
        op,
        flags: 0,
        service_id: IPC_SERVICE_LOADERD,
        value0,
        value1: 0,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    copy_label(label, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

pub(super) fn loader_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_LOADERD as u64) << 32) | u64::from(op),
        service_id: IPC_SERVICE_LOADERD,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    copy_label(label, &mut capability.label, &mut capability.label_len);
    capability
}

fn copy_label(label: &str, target: &mut [u8], len: &mut u16) {
    let bytes = label.as_bytes();
    let count = bytes.len().min(target.len());
    target[..count].copy_from_slice(&bytes[..count]);
    *len = count as u16;
}

pub(super) fn request_text(bytes: &[u8], len: usize) -> Result<&str, i32> {
    if len == 0 || len > bytes.len() || bytes[..len].contains(&0) {
        return Err(EINVAL);
    }
    core::str::from_utf8(&bytes[..len]).map_err(|_| EINVAL)
}

