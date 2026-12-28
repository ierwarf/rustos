//! Root supervisor IPC receive loop, watch deferral, reply framing, and validation.
//!
//! - **Owner:** `rootd` owns the root service-authority graph and policy.
//! - **Boundary:** Kernel-stamped sender identity, loader results, child exits,
//!   readiness claims, and checkpoint records are untrusted until exact lease
//!   and generation admission.
//! - **Lifecycle:** Seal bootstrap owner, supervise core and post-init leases,
//!   revoke on exit, reconcile checkpoints/health, and fail closed on root loss.
//! - **Concurrency:** No local policy/state lock is held across discovery or
//!   synchronous service IPC; nested loader calls use the static worker mailbox.
//! - **Failure:** Malformed requests, foreign reporters, stale generations, and
//!   exhausted restart budgets return explicit errors or terminate cleanly.
//! - **Forbidden:** No executable-path authority, PID-only lease, infinite
//!   wait, undeclared bootstrap dependency, or weaker fallback service.
//! - **Evidence:** `service-bootstrap`, `service-restart`,
//!   `post-init-service-authority`, and `root-authority`.

use super::*;

pub(super) fn serve_rootd_once(
    endpoint: u64,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    blocking: bool,
    timeout_ms: Option<u64>,
) -> bool {
    serve_rootd_once_with_watch(endpoint, leases, post_init_leases, service_checkpoints, blocking, timeout_ms, false)
}

pub(super) fn serve_rootd_once_with_watch(
    endpoint: u64,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    blocking: bool,
    timeout_ms: Option<u64>,
    main_pass_publishes_watch: bool,
) -> bool {
    if endpoint == 0 {
        fail_closed(b"rootd: fatal missing supervisor endpoint\n");
    }
    let mut request = core::mem::MaybeUninit::<CommercialMaxProtocolRequest>::uninit();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let received = match timeout_ms {
        Some(timeout_ms) => {
            let args = IpcRecvWithSenderArgs {
                endpoint,
                request_ptr: request.as_mut_ptr() as u64,
                request_capacity: size_of::<CommercialMaxProtocolRequest>() as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            syscall2(
                SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                (&args as *const IpcRecvWithSenderArgs) as u64,
                timeout_ms.max(1),
            )
        }
        None => {
            let recv_syscall = if blocking {
                SYS_RUSTOS_IPC_RECV_WITH_SENDER
            } else {
                SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER
            };
            syscall6(
                recv_syscall,
                endpoint,
                request.as_mut_ptr() as u64,
                size_of::<CommercialMaxProtocolRequest>() as u64,
                (&mut reply_cap as *mut u64) as u64,
                (&mut sender_pid as *mut u64) as u64,
                (&mut sender_tid as *mut u64) as u64,
            )
        }
    };
    if received < 0 {
        if blocking && timeout_ms.is_none() {
            fail_closed(b"rootd: fatal supervisor blocking recv failed\n");
        }
        return false;
    }
    let received = received as usize;
    rustos_svc_runtime::kcov::reset_local();
    let mut expanded;
    let (request, compact) = if received == size_of::<CommercialMaxProtocolRequest>() {
        // SAFETY: A successful receive of the full length initialized all
        // fields; the wire struct contains only integers and byte arrays.
        (unsafe { request.assume_init_ref() }, false)
    } else {
        if received > size_of::<CommercialMaxProtocolRequest>() {
            reply_commercial_max_error(reply_cap, CommercialMaxProtocolHeader::default(), 22);
            return true;
        }
        // SAFETY: Receive wrote exactly this prefix of the live slot. Do
        // not form a reference to the uninitialized tail.
        let bytes = unsafe { core::slice::from_raw_parts(request.as_ptr().cast::<u8>(), received) };
        let Some((prefix, payload)) = RootdCheckpointRequestPrefix::decode(bytes) else {
            let header = if received >= size_of::<CommercialMaxProtocolHeader>() {
                // SAFETY: The initialized bytes cover the integer-only header.
                unsafe { bytes.as_ptr().cast::<CommercialMaxProtocolHeader>().read_unaligned() }
            } else {
                CommercialMaxProtocolHeader::default()
            };
            if RootdCheckpointRequestPrefix::allows(header) {
                let mut reply = RootdCheckpointResponse::new(header);
                reply.status = 22;
                send_checkpoint_response(reply_cap, &reply);
            } else {
                reply_commercial_max_error(reply_cap, header, 22);
            }
            return true;
        };
        expanded = CommercialMaxProtocolRequest {
            header: prefix.header,
            arg0: prefix.service,
            arg1: prefix.cursor,
            payload_len: prefix.payload_len,
            ..CommercialMaxProtocolRequest::default()
        };
        expanded.payload[..payload.len()].copy_from_slice(payload);
        (&expanded, true)
    };
    reply_commercial_max_request(
        reply_cap,
        request,
        compact,
        leases,
        post_init_leases,
        service_checkpoints,
        IpcSenderIdentity {
            pid: sender_pid,
            tid: sender_tid,
        },
    );
    // Standalone accounting does not mutate the published supervision
    // fields, irrespective of transport width. The bounded post-init pass
    // publishes again after reconciling lifecycle events; do not defer in
    // bootstrap or nested serving, which do not own that publication.
    let defer_watch = defer_request_watch(
        request.header, compact, main_pass_publishes_watch,
        option_env!("RUSTOS_ROOTD_EAGER_CHECKPOINT_WATCH").is_some(),
        option_env!("RUSTOS_ROOTD_EAGER_PROVIDER_WATCH") == Some("1"),
    );
    if !defer_watch {
        service_checkpoints.supervision_watch.publish(leases, post_init_leases, &service_checkpoints.updates);
    }
    checkpoint_journal::maintain(service_checkpoints);
    true
}

pub(super) fn defer_request_watch(
    header: CommercialMaxProtocolHeader, compact: bool, main_pass_publishes_watch: bool,
    eager_checkpoint: bool, eager_provider: bool,
) -> bool {
    if !main_pass_publishes_watch || header.protocol != COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR {
        return false;
    }
    if RootdCheckpointRequestPrefix::standalone_provider_op(header.op) {
        return !eager_provider && !(compact && eager_checkpoint);
    }
    compact && !eager_checkpoint
}

pub(super) fn send_checkpoint_response(reply_cap: u64, response: &RootdCheckpointResponse) -> i64 {
    let Some(len) = response.wire_len() else {
        debug_line(b"rootd: unbounded checkpoint reply dropped\n");
        return -22;
    };
    rustos_svc_runtime::kcov::flush_to_kernel();
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (response as *const RootdCheckpointResponse) as u64,
        len as u64,
    )
}

pub(super) fn reply_commercial_max_error(reply_cap: u64, header: CommercialMaxProtocolHeader, status: i32) {
    let mut response = CommercialMaxProtocolResponse {
        header,
        status,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    rustos_svc_runtime::kcov::flush_to_kernel();
    let _ = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
}

/// MUTATE_BATCH reports its committed-prefix length in value0, so a request
/// refused before its handler runs (envelope, sender, protocol) must carry
/// exactly zero there, not the lease-count preamble every other reply seeds.
pub(super) fn reply_preamble_value0(op: u16, lease_count: usize) -> u64 {
    if matches!(
        op,
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE
    ) {
        0
    } else {
        lease_count as u64
    }
}

pub(super) fn reply_commercial_max_request(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    compact: bool,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    sender: IpcSenderIdentity,
) {
    let profile_start = control_profile::begin(request.header.ticket, compact);
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        value0: reply_preamble_value0(request.header.op, leases.len()),
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = match validate_commercial_max_request(request, sender) {
        Ok(()) => match fill_commercial_max_response(
            request,
            leases,
            post_init_leases,
            service_checkpoints,
            &mut response,
            sender,
        ) {
            Ok(()) => 0,
            Err(errno) => errno,
        },
        Err(errno) => errno,
    };
    if response.status != 0 {
        let keep_partial_charge_batch = request.header.op
            == COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
            && response.payload_len as usize == rustos_component_model::provider_wire::BYTES;
        let keep_partial_close = request.header.op
            == COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE
            && response.value1 == 1;
        // MUTATE_BATCH (and combined partial commits) report their committed
        // progress on failure; every other failed reply carries no values.
        if request.header.op != COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
            && !keep_partial_charge_batch
            && !keep_partial_close
        {
            response.value0 = 0;
            response.value1 = 0;
        }
        response.descriptor_count = 0;
        if !keep_partial_charge_batch {
            response.payload_len = 0;
        }
    }
    if request.header.op == COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL && response.status != 0 {
        debug_line(b"rootd: readiness denied\n");
    }
    let profile_end = profile_start.map(|_| rustos_svc_runtime::syscall::monotonic_nanos());
    let replied = if compact {
        let mut short = RootdCheckpointResponse::new(response.header);
        short.status = response.status;
        short.value0 = response.value0;
        short.value1 = response.value1;
        short.payload_len = response.payload_len;
        let len = response.payload_len as usize;
        short.payload[..len].copy_from_slice(&response.payload[..len]);
        send_checkpoint_response(reply_cap, &short)
    } else {
        rustos_svc_runtime::kcov::flush_to_kernel();
        syscall3(
            SYS_RUSTOS_IPC_REPLY,
            reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        )
    };
    control_profile::finish(request.header.op, request.header.ticket, profile_start, profile_end);
    if request.header.op == COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL && replied < 0 {
        debug_line(b"rootd: readiness reply failed\n");
    }
}

pub(super) fn validate_commercial_max_request(
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    if !request.has_valid_envelope() {
        return Err(22);
    }
    validate_sender_subject(request, sender)?;
    match request.header.protocol {
        COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR => match request.header.op {
            COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST
            | COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH => {
                validate_empty_request_body(request, false)
            }
            COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE | COMMERCIAL_MAX_ROOTD_OP_RESTART_POLICY
            | COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH => {
                validate_empty_request_body(request, true)
            }
            COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL
            | COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL
            | COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN
            | COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE
            | COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
            | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_SERVICE_HEARTBEAT
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL
            | COMMERCIAL_MAX_ROOTD_OP_UPDATE_INSPECT
            | COMMERCIAL_MAX_ROOTD_OP_SLOW_REQUEST_AUTHORIZE => Ok(()),
            COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT => {
                if request.path_len == 0
                    || request.payload_len != 0
                    || request.arg0 != 0
                    || request.arg1 != 0
                    || request.arg2 != 0
                    || request.arg3 != 0
                {
                    Err(22)
                } else {
                    Ok(())
                }
            }
            _ => Err(22),
        },
        COMMERCIAL_MAX_PROTOCOL_CAPABILITY => match request.header.op {
            COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT
            | COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE
            | COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW => {
                if request.path_len != 0
                    || request.payload_len != 0
                    || request.arg2 != 0
                    || request.arg3 != 0
                    || request.arg0 == 0 && request.arg1 != 0
                {
                    Err(22)
                } else {
                    Ok(())
                }
            }
            _ => Err(22),
        },
        _ => Err(22),
    }
}

pub(super) fn validate_empty_request_body(
    request: &CommercialMaxProtocolRequest,
    allow_arg0: bool,
) -> Result<(), i32> {
    if request.path_len != 0
        || request.payload_len != 0
        || (!allow_arg0 && request.arg0 != 0)
        || request.arg1 != 0
        || request.arg2 != 0
        || request.arg3 != 0
    {
        Err(22)
    } else {
        Ok(())
    }
}

pub(super) fn validate_sender_subject(
    request: &CommercialMaxProtocolRequest,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    if request.header.subject_pid == 0
        || request.header.subject_tid == 0
        || sender.pid == 0
        || sender.tid == 0
    {
        return Err(22);
    }
    if request.header.subject_pid != sender.pid || request.header.subject_tid != sender.tid {
        return Err(13);
    }
    Ok(())
}

