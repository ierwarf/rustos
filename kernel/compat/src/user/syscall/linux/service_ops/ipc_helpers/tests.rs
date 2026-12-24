use super::*;

#[test]
fn open_diagnostic_includes_exact_operation_even_without_a_valid_path() {
    let request = VfsIpcRequest {
        op: VFS_IPC_OP_OPENAT,
        operation_hi: 1,
        operation_lo: 2,
        path_len: u32::MAX,
        ..VfsIpcRequest::default()
    };
    assert_eq!(vfs_log_detail(&request).as_deref(),
        Some("operation=00000000000000010000000000000002 path=unavailable"));
}

#[test]
fn loader_exec_reply_validation_enforces_abi_progress_and_terminal_invariants() {
    use rustos_user_abi::syscall::{
        LoaderSpawnResponse, LOADER_OP_EXEC_TARGET, LOADER_OP_POLL_WORK,
        LOADER_REQUEST_ABI_VERSION, LOADER_WORK_BUSY, LOADER_WORK_PENDING,
        PROC_BROKER_FORMAT_ELF64, PROC_BROKER_FORMAT_PE64,
        VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
    };

    let base_pending = LoaderSpawnResponse {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_EXEC_TARGET,
        status: LOADER_WORK_PENDING,
        pid: -1,
        work_id: 77,
        completed_bytes: 4096,
        file_bytes: 8192,
        image_format: 0,
        ..LoaderSpawnResponse::default()
    };
    assert_eq!(
        validate_loader_exec_reply(&base_pending, LOADER_OP_EXEC_TARGET, 42, 0, 0),
        Ok(LoaderExecReply::Pending {
            work_id: 77,
            completed_bytes: 4096,
        })
    );
    let poll_pending = LoaderSpawnResponse {
        op: LOADER_OP_POLL_WORK,
        completed_bytes: 6144,
        ..base_pending
    };
    assert_eq!(
        validate_loader_exec_reply(&poll_pending, LOADER_OP_POLL_WORK, 42, 77, 4096),
        Ok(LoaderExecReply::Pending {
            work_id: 77,
            completed_bytes: 6144,
        })
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { work_id: 78, ..poll_pending },
            LOADER_OP_POLL_WORK,
            42,
            77,
            4096,
        ),
        Err(LINUX_EINVAL)
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { completed_bytes: 2048, ..poll_pending },
            LOADER_OP_POLL_WORK,
            42,
            77,
            4096,
        ),
        Err(LINUX_EINVAL)
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { pid: 42, ..base_pending },
            LOADER_OP_EXEC_TARGET,
            42,
            0,
            0,
        ),
        Err(LINUX_EINVAL)
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { image_format: PROC_BROKER_FORMAT_ELF64, ..base_pending },
            LOADER_OP_EXEC_TARGET,
            42,
            0,
            0,
        ),
        Err(LINUX_EINVAL)
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { work_id: 0, ..base_pending },
            LOADER_OP_EXEC_TARGET,
            42,
            0,
            0,
        ),
        Err(LINUX_EINVAL)
    );

    let busy = LoaderSpawnResponse {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_EXEC_TARGET,
        status: LOADER_WORK_BUSY,
        pid: -1,
        ..LoaderSpawnResponse::default()
    };
    assert_eq!(
        validate_loader_exec_reply(&busy, LOADER_OP_EXEC_TARGET, 42, 0, 0),
        Ok(LoaderExecReply::Busy)
    );
    for bad_busy in [
        LoaderSpawnResponse { work_id: 1, ..busy },
        LoaderSpawnResponse { pid: 0, ..busy },
        LoaderSpawnResponse { completed_bytes: 1, file_bytes: 1, ..busy },
        LoaderSpawnResponse { file_bytes: 1, ..busy },
        LoaderSpawnResponse { image_format: PROC_BROKER_FORMAT_ELF64, ..busy },
    ] {
        assert_eq!(
            validate_loader_exec_reply(&bad_busy, LOADER_OP_EXEC_TARGET, 42, 0, 0),
            Err(LINUX_EINVAL)
        );
    }
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { op: LOADER_OP_POLL_WORK, ..busy },
            LOADER_OP_POLL_WORK,
            42,
            77,
            0,
        ),
        Ok(LoaderExecReply::Error(i64::from(LOADER_WORK_BUSY)))
    );

    let ok = LoaderSpawnResponse {
        version: LOADER_REQUEST_ABI_VERSION,
        op: LOADER_OP_POLL_WORK,
        status: 0,
        pid: 42,
        work_id: 0,
        completed_bytes: 8192,
        file_bytes: 8192,
        image_format: PROC_BROKER_FORMAT_ELF64,
        ..LoaderSpawnResponse::default()
    };
    assert_eq!(
        validate_loader_exec_reply(&ok, LOADER_OP_POLL_WORK, 42, 77, 4096),
        Ok(LoaderExecReply::Success)
    );
    for bad_ok in [
        LoaderSpawnResponse { pid: 43, ..ok },
        LoaderSpawnResponse { pid: -1, ..ok },
        LoaderSpawnResponse { image_format: PROC_BROKER_FORMAT_PE64, ..ok },
        LoaderSpawnResponse { image_format: 0, ..ok },
        LoaderSpawnResponse { work_id: 77, ..ok },
        LoaderSpawnResponse { completed_bytes: 4096, ..ok },
        LoaderSpawnResponse { file_bytes: 0, completed_bytes: 0, ..ok },
        LoaderSpawnResponse { file_bytes: VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES + 1, completed_bytes: VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES + 1, ..ok },
        LoaderSpawnResponse { reserved0: 1, ..ok },
        LoaderSpawnResponse { reserved1: 1, ..ok },
        LoaderSpawnResponse { reserved2: 1, ..ok },
        LoaderSpawnResponse { version: LOADER_REQUEST_ABI_VERSION + 1, ..ok },
        LoaderSpawnResponse { op: LOADER_OP_EXEC_TARGET, ..ok },
    ] {
        assert_eq!(
            validate_loader_exec_reply(&bad_ok, LOADER_OP_POLL_WORK, 42, 77, 4096),
            Err(LINUX_EINVAL)
        );
    }

    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { status: 4096, pid: -1, ..ok },
            LOADER_OP_POLL_WORK,
            42,
            77,
            4096,
        ),
        Err(LINUX_EPROTO)
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { status: -1, pid: -1, ..ok },
            LOADER_OP_POLL_WORK,
            42,
            77,
            4096,
        ),
        Err(LINUX_EPROTO)
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { status: LINUX_EIO as i32, pid: -1, ..ok },
            LOADER_OP_POLL_WORK,
            42,
            77,
            4096,
        ),
        Ok(LoaderExecReply::Error(LINUX_EIO))
    );
    assert_eq!(
        validate_loader_exec_reply(
            &LoaderSpawnResponse { status: LINUX_EIO as i32, pid: 42, ..ok },
            LOADER_OP_POLL_WORK,
            42,
            77,
            4096,
        ),
        Err(LINUX_EINVAL)
    );
}

#[test]
fn loader_cancel_timeout_clamps_to_request_end_and_skips_when_expired() {
    use rustos_user_abi::deadline::NANOS_PER_MILLI;
    use rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;

    let now = 1_000 * NANOS_PER_MILLI;
    assert_eq!(loader_cancel_timeout_ms(now, now), None);
    assert_eq!(loader_cancel_timeout_ms(now - 1, now), None);
    assert_eq!(
        loader_cancel_timeout_ms(now + 10 * NANOS_PER_MILLI, now),
        Some(10)
    );
    assert_eq!(
        loader_cancel_timeout_ms(now + 5_000 * NANOS_PER_MILLI, now),
        Some(IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS)
    );
}

#[test]
fn loader_work_control_request_leaves_non_control_fields_zero() {
    use rustos_user_abi::syscall::{
        LoaderSpawnRequest, LOADER_OP_CANCEL_WORK, LOADER_OP_POLL_WORK, LOADER_REQUEST_ABI_VERSION,
    };
    for op in [LOADER_OP_POLL_WORK, LOADER_OP_CANCEL_WORK] {
        let req = loader_work_control_request(op, 123, 456, 789);
        assert_eq!(
            req,
            LoaderSpawnRequest {
                version: LOADER_REQUEST_ABI_VERSION,
                op,
                requester_pid: 123,
                work_id: 456,
                deadline_ns: 789,
                ..LoaderSpawnRequest::default()
            }
        );
    }
}

#[test]
fn execveat_rejects_unknown_flags_before_reading_userspace_or_calling_procd() {
    // SAFETY: every SyscallFrame field is an integer, and these rejected
    // invocations must not read or publish the frame.
    let mut frame: SyscallFrame = unsafe { core::mem::zeroed() };
    let dirfd = linux_abi::AT_FDCWD as i64 as u64;
    let known = (linux_abi::AT_SYMLINK_NOFOLLOW | linux_abi::AT_EMPTY_PATH) as u64;
    for (flags, errno) in [(2, LINUX_EINVAL), (known | 2, LINUX_EINVAL), (known, LINUX_ENOSYS)] {
        assert_eq!(loaderd_exec(&mut frame, PROCD_OP_EXECVEAT, dirfd, 0, 0, 0, flags), linux_errno(errno));
    }
}

#[test]
fn proc_exe_paths_resolve_to_caller_attested_executable() {
    assert_eq!(
        resolve_exec_path("/proc/self/exe", Some(116), Some("/apps/chrome/chrome")),
        Ok(String::from("/apps/chrome/chrome"))
    );
    assert_eq!(
        resolve_exec_path("/proc/thread-self/exe", Some(116), Some("/apps/chrome/chrome")),
        Ok(String::from("/apps/chrome/chrome"))
    );
    assert_eq!(
        resolve_exec_path("/proc//116/./exe", Some(116), Some("/apps/chrome/chrome")),
        Ok(String::from("/apps/chrome/chrome"))
    );
    assert_eq!(
        resolve_exec_path("/proc/117/exe", Some(116), Some("/apps/chrome/chrome")),
        Err(LINUX_ENOENT)
    );
    assert_eq!(
        resolve_exec_path("/proc/self/exe", Some(116), Some("")),
        Err(LINUX_ENOENT)
    );
    assert_eq!(
        resolve_exec_path("/bin/busybox", Some(116), Some("/apps/chrome/chrome")),
        Ok(String::from("/bin/busybox"))
    );
}

#[test]
fn vfs_sender_identity_survives_process_visibility_revocation() {
    // The scheduler's task identity still names the IPC sender after exit
    // seals the process and its visible process snapshot is unavailable.
    for op in [VFS_IPC_OP_CLOSE, VFS_IPC_OP_CHECKPOINT_ACK] {
        let mut request = VfsIpcRequest { op, ..VfsIpcRequest::default() };
        set_vfs_sender_identity(&mut request, Some((42, 43)));
        assert_eq!((request.pid, request.tid), (42, 43));
        set_vfs_sender_identity(&mut request, Some((0, 43)));
        assert_eq!((request.pid, request.tid), (0, 43), "kernel maintenance keeps its attested task ID");
        set_vfs_sender_identity(&mut request, None);
        assert_eq!((request.pid, request.tid), (0, 0));
    }
}

#[test]
fn netd_failed_mutation_settles_cleanup_before_returning_the_error() {
    let response = alloc::boxed::Box::new(NetdIpcResponse {
        status: LINUX_EAGAIN as i32,
        payload_len: 16,
        reserved0: 16,
        ..NetdIpcResponse::default()
    });
    let mut releases = 0;
    let result = finish_netd_ipc_response(response, |decoded| {
        releases += 1;
        assert_eq!(decoded.reserved0, 16);
        decoded.reserved0 = 0;
        decoded.payload_len = 0;
        Ok(())
    });
    assert!(matches!(result, Err(LINUX_EAGAIN)));
    assert_eq!(releases, 1);
}

#[test]
fn netd_accept_never_relies_on_an_error_reply_for_ancillary_release() {
    let request = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_ACCEPT,
        ..NetdIpcRequest::default()
    };
    let mut response = NetdIpcResponse {
        version: NETD_IPC_ABI_VERSION,
        op: request.op,
        status: LINUX_EAGAIN as i32,
        payload_len: 16,
        reserved0: 16,
        ..NetdIpcResponse::default()
    };
    let decode = |response: &NetdIpcResponse| {
        // Same fixed wire envelope as the service, with no handle dereference.
        let bytes = unsafe { core::slice::from_raw_parts(
            (response as *const NetdIpcResponse).cast::<u8>(),
            NETD_IPC_RESPONSE_HEADER_SIZE + response.payload_len as usize,
        ) };
        decode_netd_ipc_response(&request, bytes)
    };
    assert!(matches!(decode(&response), Err(LINUX_EINVAL)));
    response.status = 0;
    assert!(matches!(decode(&response), Err(LINUX_EINVAL)));
    response.status = LINUX_EAGAIN as i32;
    response.reserved0 = 8;
    assert!(matches!(decode(&response), Err(LINUX_EINVAL)));
    response.reserved0 = 17;
    assert!(matches!(decode(&response), Err(LINUX_EINVAL)));
}

#[test]
fn netd_rx_ring_handoff_requires_a_receive_opt_in_and_no_transferred_data() {
    use rustos_user_abi::syscall::{NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF, NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF};
    let mut request = NetdIpcRequest {
        op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
        flags: NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF,
        ..NetdIpcRequest::default()
    };
    let mut response = NetdIpcResponse {
        version: NETD_IPC_ABI_VERSION,
        op: request.op,
        reserved1: NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF,
        ..NetdIpcResponse::default()
    };
    let decode = |request: &NetdIpcRequest, response: &NetdIpcResponse| {
        decode_netd_ipc_response(request, &as_bytes(response)[..NETD_IPC_RESPONSE_HEADER_SIZE + response.payload_len as usize])
    };
    assert!(decode(&request, &response).is_ok());
    response.payload_len = 1;
    assert!(matches!(decode(&request, &response), Err(LINUX_EINVAL)));
    response.payload_len = 0;
    response.value = 1;
    assert!(matches!(decode(&request, &response), Err(LINUX_EINVAL)));
    response.value = 0;
    request.flags = 0;
    assert!(matches!(decode(&request, &response), Err(LINUX_EINVAL)));
}

#[test]
fn netd_invalid_cleanup_cannot_be_hidden_by_an_operation_error() {
    let response = alloc::boxed::Box::new(NetdIpcResponse {
        status: LINUX_EAGAIN as i32,
        ..NetdIpcResponse::default()
    });
    assert!(matches!(finish_netd_ipc_response(response, |_| Err(LINUX_EINVAL)), Err(LINUX_EINVAL)));
}

#[test]
fn direct_bootstrap_requires_typed_job_authority_before_loading_and_keeps_the_generation() {
    // Source wiring witness, not production user-copy or boot fault injection.
    let source = include_str!("bootstrap_spawn.rs");
    let shape = source.find("bootstrap_spawn_shape_valid(&args)").unwrap();
    let authority = source.find("resolve_spawn_job_descriptor(requester_pid, args.job_handle)").unwrap();
    let scheduling = source.find("consume_direct_bootstrap_scheduling_context(").unwrap();
    let spawn = source.find("match spawn_bootstrap_exec_direct(").unwrap();
    assert!(shape < authority && authority < scheduling && scheduling < spawn);
    assert!(source.contains(".with_job(job)"));
    let console = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/user/console_host.rs"));
    let call = console.split_once("let spawned = process::spawn_bootstrap_linux_process_with_launch_and_scheduling_context(").unwrap().1;
    assert!(call.split_once(");").unwrap().0.contains("program.job"));
    let process = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/user/process/mod.rs"));
    let construct = process.split_once("pub fn spawn_bootstrap_linux_process_with_launch_and_scheduling_context(").unwrap().1;
    assert!(construct.find("reserve_process_spawn_transaction_in(job)?").unwrap()
        < construct.find("prepare_bootstrap_linux_process_with_launch(image, launch)?").unwrap());
}

#[test]
fn direct_bootstrap_consumes_exact_rootd_scheduling_authority_before_spawn() {
    let source = include_str!("bootstrap_spawn.rs");
    let direct = source
        .split_once("pub fn syscall_linux_loader_spawn_exec(")
        .expect("direct bootstrap syscall")
        .1;
    let consume = direct
        .find("consume_direct_bootstrap_scheduling_context")
        .expect("one-shot scheduling authority consumption");
    let spawn = direct
        .find("spawn_bootstrap_exec_direct(")
        .expect("direct bootstrap spawn");
    assert!(consume < spawn);
    assert!(direct.contains(".with_scheduling_context(scheduling_policy)"));
}

#[test]
fn empty_nonblocking_console_read_returns_eagain_without_retry() {
    assert_eq!(empty_console_read_result(true, 0), Some(Err(LINUX_EAGAIN)));
    assert_eq!(empty_console_read_result(false, 0), None);
    assert_eq!(empty_console_read_result(true, 7), Some(Ok(7)));
}

#[test]
fn vfs_response_envelope_rejects_oversized_payload_before_slice_use() {
    let mut response = VfsIpcResponse {
        version: VFS_IPC_ABI_VERSION,
        op: VFS_IPC_OP_OPENAT,
        ..VfsIpcResponse::default()
    };
    assert_eq!(
        decode_vfs_reply_header(VFS_IPC_OP_OPENAT, as_bytes(&response)).map(|_| ()),
        Ok(())
    );

    response.payload_len = response.payload.len() as u32 + 1;
    assert_eq!(
        decode_vfs_reply_header(VFS_IPC_OP_OPENAT, as_bytes(&response)).map(|_| ()),
        Err(LINUX_EINVAL)
    );
}

#[test]
fn inputd_uses_receive_thread_authority_for_all_nonblocking_reads() {
    use ipc_ops::ReplyAuthority::ReceiveThread;
    assert_eq!(ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_INPUTD), ReceiveThread);
    for nonblocking in [false, true] {
        for access in [INPUTD_ACCESS_NATIVE, INPUTD_ACCESS_EVDEV] {
            assert_eq!(inputd_read_reply_authority(nonblocking, access), ReceiveThread);
        }
    }
    let source = include_str!("../ipc_helpers.rs");
    let reading = source
        .split_once("fn read_input_device_via_inputd(").unwrap().1
        .split_once("fn validate_inputd_header").unwrap().0;
    assert_eq!(source.matches("inputd_read_reply_authority(nonblocking, inputd_access)").count(), 1);
    let register = reading.find("InputReadAttempt::register").unwrap();
    let call = reading.find("call_service_endpoint_at_epoch_with_authority").unwrap();
    let retire = reading.find("attempt.retire()").unwrap();
    let commit = reading.find("populated_input_read_bytes(outcome)").unwrap();
    let header = reading.find("decode_inputd_read").unwrap();
    assert!(register < call && call < retire && retire < commit && commit < header);
}

#[test]
fn only_committed_populated_copyout_can_survive_a_lost_reply() {
    let record = size_of::<rustos_user_abi::ui::UiInputEvent>();
    assert_eq!(populated_input_read_bytes(InputReadOutcome::Copied(record)), Some(record));
    for uncommitted in [
        InputReadOutcome::Pending,
        InputReadOutcome::Retired,
        InputReadOutcome::PrepareWritable(record),
        InputReadOutcome::Copied(0),
    ] {
        assert_eq!(populated_input_read_bytes(uncommitted), None);
    }
}

#[test]
fn compact_input_read_replies_require_exact_framing() {
    let request = InputdIpcRequest {
        op: INPUTD_IPC_OP_READ,
        requested_len: 4,
        ..InputdIpcRequest::default()
    };
    let mut header = InputdReadHeader {
        copied_len: 2,
        ..InputdReadHeader::default()
    };
    assert_eq!(decode_inputd_read(&request, as_bytes(&header)), Ok(2));
    assert_eq!(decode_inputd_read(&request, &as_bytes(&header)[1..]), Err(LINUX_EINVAL));
    let mut extra = as_bytes(&header).to_vec();
    extra.push(0);
    assert_eq!(decode_inputd_read(&request, &extra), Err(LINUX_EINVAL));
    header.copied_len = 5;
    assert_eq!(decode_inputd_read(&request, as_bytes(&header)), Err(LINUX_EINVAL));
    header.copied_len = 2;
    header.status = i32::try_from(LINUX_EBADF).unwrap();
    assert_eq!(decode_inputd_read(&request, as_bytes(&header)), Err(LINUX_EINVAL));
    header.copied_len = 0;
    assert_eq!(decode_inputd_read(&request, as_bytes(&header)), Err(LINUX_EBADF));
}

#[test]
fn only_tombstoning_vfs_mutations_require_visibility_ack() {
    let close = VfsIpcRequest {
        op: VFS_IPC_OP_CLOSE,
        ..VfsIpcRequest::default()
    };
    assert!(vfs_checkpoint_ack_required(&close));

    let mut poll = VfsIpcRequest {
        op: VFS_IPC_OP_POLL_QUERY,
        arg0: VFS_POLL_QUERY_EPOLL_CTL,
        arg1: linux_abi::EPOLL_CTL_ADD,
        ..VfsIpcRequest::default()
    };
    assert!(!vfs_checkpoint_ack_required(&poll));
    poll.arg1 = linux_abi::EPOLL_CTL_DEL;
    assert!(vfs_checkpoint_ack_required(&poll));
    poll.arg0 = VFS_POLL_QUERY_EPOLL_RETIRE;
    assert!(vfs_checkpoint_ack_required(&poll));
    poll.arg0 = VFS_POLL_QUERY_EPOLL_PURGE_OBJECT;
    assert!(vfs_checkpoint_ack_required(&poll));

    let read = VfsIpcRequest {
        op: VFS_IPC_OP_READ,
        ..VfsIpcRequest::default()
    };
    assert!(!vfs_checkpoint_ack_required(&read));
    let pread = VfsIpcRequest {
        op: VFS_IPC_OP_PREAD64,
        ..VfsIpcRequest::default()
    };
    assert!(!vfs_checkpoint_ack_required(&pread));
}

#[test]
fn epoll_snapshot_reads_are_retry_safe() {
    let mut request = VfsIpcRequest {
        op: VFS_IPC_OP_POLL_QUERY,
        ..VfsIpcRequest::default()
    };
    request.arg0 = VFS_POLL_QUERY_EPOLL_SNAPSHOT;
    assert!(vfs_request_is_replay_safe(&request));

    request.arg0 = u64::MAX;
    assert!(!vfs_request_is_replay_safe(&request));
}

#[test]
fn housekeeping_vfs_maintenance_is_one_bounded_replay_turn() {
    assert_eq!(HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS, 1);
    assert_eq!(
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS,
        100
    );
}

#[test]
fn vfs_cursor_and_checkpoint_mutations_are_control_not_readiness_work() {
    for op in [VFS_IPC_OP_CLOSE, VFS_IPC_OP_CURSOR_SETTLE, VFS_IPC_OP_CHECKPOINT_ACK] {
        let request = VfsIpcRequest { op, ..VfsIpcRequest::default() };
        assert!(matches!(vfs_request_service_class(&request), ipc_ops::ServiceIpcClass::StateMutation));
    }
    for arg0 in [VFS_POLL_QUERY_EPOLL_CREATE, VFS_POLL_QUERY_EPOLL_CTL, VFS_POLL_QUERY_EPOLL_RETIRE, VFS_POLL_QUERY_EPOLL_PURGE_OBJECT] {
        let request = VfsIpcRequest { op: VFS_IPC_OP_POLL_QUERY, arg0, ..VfsIpcRequest::default() };
        assert!(matches!(vfs_request_service_class(&request), ipc_ops::ServiceIpcClass::StateMutation));
    }
    let read = VfsIpcRequest { op: VFS_IPC_OP_READ, ..VfsIpcRequest::default() };
    assert!(matches!(vfs_request_service_class(&read), ipc_ops::ServiceIpcClass::BulkData));
    let pread = VfsIpcRequest { op: VFS_IPC_OP_PREAD64, ..VfsIpcRequest::default() };
    assert!(matches!(vfs_request_service_class(&pread), ipc_ops::ServiceIpcClass::BulkData));
    assert!(vfs_request_is_replay_safe(&pread));
}

#[test]
fn a_prepared_cursor_or_revocation_cannot_orphan_a_rejected_final_close() {
    let mut request = VfsIpcRequest { op: VFS_IPC_OP_CLOSE, ..VfsIpcRequest::default() };
    for errno in [
        LINUX_EBUSY,
        LINUX_EPERM,
        LINUX_EACCES,
        LINUX_EIO,
        LINUX_ENOMEM,
        LINUX_EAGAIN,
        LINUX_EINVAL,
    ] {
        assert!(vfs_response_needs_reconciliation(&request, errno as i32));
        assert!(vfs_response_needs_reconciliation(&request, -(errno as i32)));
    }
    for status in [
        0,
        LINUX_EBADF as i32,
        -(LINUX_EBADF as i32),
        LINUX_ESTALE as i32,
        -(LINUX_ESTALE as i32),
    ] {
        assert!(!vfs_response_needs_reconciliation(&request, status));
    }
    request.op = VFS_IPC_OP_PREAD64;
    for errno in [LINUX_EBUSY, LINUX_EIO, LINUX_ENOMEM] {
        assert!(!vfs_response_needs_reconciliation(&request, errno as i32));
    }
}

#[test]
fn cursor_settle_sync_preserves_cursor_payload_and_cannot_be_overtaken_by_close() {
    let settle_sync = VfsIpcRequest {
        op: VFS_IPC_OP_CURSOR_SETTLE,
        fd: 4,
        remote_id: 99,
        arg0: 4096,
        arg2: VFS_CURSOR_SETTLE_SYNC,
        operation_hi: 1,
        operation_lo: 2,
        ..VfsIpcRequest::default()
    };
    assert!(matches!(
        vfs_request_service_class(&settle_sync),
        ipc_ops::ServiceIpcClass::StateMutation
    ));
    assert!(vfs_request_is_replay_safe(&settle_sync));
    let pending = PendingVfsMutation::capture(&settle_sync).unwrap();
    let mut restored = VfsIpcRequest::default();
    pending.restore_into(&mut restored);
    assert_eq!(restored.arg0, 4096);
    assert_eq!(restored.arg2, VFS_CURSOR_SETTLE_SYNC);

    let mut queue = PendingVfsMutationQueue::<4>::new();
    assert!(queue.push(pending));
    assert!(matches!(queue.try_claim_cursor(99), VfsCursorClaim::Busy));
    let close = PendingVfsMutation::capture(&VfsIpcRequest {
        op: VFS_IPC_OP_CLOSE,
        remote_id: 99,
        operation_hi: 1,
        operation_lo: 3,
        ..VfsIpcRequest::default()
    })
    .unwrap();
    assert!(queue.push(close));
    let first = queue.pop(Some(VfsMutationLane::Description(99))).unwrap();
    assert_eq!(first.op, VFS_IPC_OP_CURSOR_SETTLE);
    assert_eq!(first.arg2, VFS_CURSOR_SETTLE_SYNC);
    queue.finish(first, None);
    let second = queue.pop(Some(VfsMutationLane::Description(99))).unwrap();
    assert_eq!(second.op, VFS_IPC_OP_CLOSE);
    queue.finish(second, None);
    assert!(matches!(queue.try_claim_cursor(99), VfsCursorClaim::Claimed));
    queue.release_cursor(99);
}

#[test]
fn deferred_vfs_replay_preserves_all_operation_arguments_and_payload() {
    let mut original = VfsIpcRequest {
        op: VFS_IPC_OP_CHECKPOINT_ACK, fd: 8, remote_id: 0xfeed, flags: 3, dirfd: 9,
        arg0: 11, arg1: 12, arg2: u64::from(VFS_IPC_OP_POLL_QUERY),
        arg3: VFS_POLL_QUERY_EPOLL_RETIRE,
        operation_hi: 13, operation_lo: 14, payload_len: 4,
        ..VfsIpcRequest::default()
    };
    original.payload[..4].copy_from_slice(b"wire");
    let pending = PendingVfsMutation::capture(&original).unwrap();
    let mut replay = VfsIpcRequest::default();
    pending.restore_into(&mut replay);
    assert_eq!((replay.op, replay.fd, replay.remote_id, replay.flags, replay.dirfd),
        (original.op, original.fd, original.remote_id, original.flags, original.dirfd));
    assert_eq!((replay.arg0, replay.arg1, replay.arg2, replay.arg3),
        (original.arg0, original.arg1, original.arg2, original.arg3));
    assert_eq!((replay.operation_hi, replay.operation_lo), (13, 14));
    assert_eq!(replay.payload_len, 4);
    assert_eq!(&replay.payload[..4], b"wire");
    original.path_len = 1;
    assert!(matches!(PendingVfsMutation::capture(&original), Err(LINUX_EINVAL)));
}

#[test]
fn deferred_ack_pressure_preserves_same_lane_order_and_recovery_capacity() {
    let ack = |remote_id, completed_op| PendingVfsMutation::capture(&VfsIpcRequest {
        op: VFS_IPC_OP_CHECKPOINT_ACK, remote_id, arg0: completed_op,
        arg2: u64::from(VFS_IPC_OP_CLOSE), ..VfsIpcRequest::default()
    }).unwrap();
    let mut queue = PendingVfsMutationQueue::<5>::new();
    assert_eq!(admit_deferred_vfs(&mut queue, ack(1, 10), 4, Some(1)), Ok(true));
    assert_eq!(admit_deferred_vfs(&mut queue, ack(1, 10), 4, Some(1)), Ok(false));
    assert_eq!(admit_deferred_vfs(&mut queue, ack(2, 20), 4, Some(1)), Err(LINUX_ENOSPC));
    assert_eq!(admit_deferred_vfs(&mut queue, ack(1, 11), 4, Some(1)), Ok(true));
    // Failure of the exact direct ACK can still reserve deferred recovery at
    // the ordinary hard cap, independently of the fast ACK high-water mark.
    assert_eq!(admit_deferred_vfs(&mut queue, ack(2, 20), 4, None), Ok(true));
    let first = queue.pop(Some(VfsMutationLane::Description(1))).unwrap();
    assert_eq!(first.arg0, 10);
    queue.finish(first, None);
    let next = queue.pop(Some(VfsMutationLane::Description(1))).unwrap();
    assert_eq!(next.arg0, 11);
    queue.finish(next, None);
}

#[test]
fn close_ack_batch_keeps_capacity_and_retries_only_unacknowledged_lanes() {
    let ack = |id, op| PendingVfsMutation::capture(&VfsIpcRequest {
        op: VFS_IPC_OP_CHECKPOINT_ACK, remote_id: id, arg0: op,
        arg2: u64::from(VFS_IPC_OP_CLOSE), ..VfsIpcRequest::default()
    }).unwrap();
    let mut queue = PendingVfsMutationQueue::<5>::new();
    for id in 1..=2 { assert!(queue.push(ack(id, id))); }
    let (batch, count) = queue.claim_close_ack_batch().unwrap();
    assert_eq!(count, 2);
    assert_eq!((batch[0].remote_id, batch[1].remote_id), (1, 2));
    assert!(queue.pop(None).is_none());
    assert!(queue.pop(Some(VfsMutationLane::Description(2))).is_none());
    assert_eq!(admit_deferred_vfs(&mut queue, ack(2, 2), 4, None), Ok(false));
    assert_eq!(admit_deferred_vfs(&mut queue, ack(2, 20), 4, None), Ok(true));
    assert_eq!(admit_deferred_vfs(&mut queue, ack(3, 3), 4, None), Ok(true));
    assert_eq!(admit_deferred_vfs(&mut queue, ack(4, 4), 4, None), Err(LINUX_ENOSPC));
    assert_eq!(queue.finish_close_ack_batch(0b01), 1);
    assert!(queue.claim_close_ack_batch().is_none(), "partial reply forces a scalar turn");
    for expected in [(3, 3), (2, 2), (2, 20)] {
        let next = queue.pop(None).unwrap();
        assert_eq!((next.remote_id, next.arg0), expected);
        queue.finish(next, None);
    }
    assert!(queue.pop(None).is_none());
}

#[test]
fn failed_vfs_replay_retains_its_owner_without_starving_unrelated_work() {
    let mutation = |remote_id| PendingVfsMutation::capture(&VfsIpcRequest {
        remote_id, ..VfsIpcRequest::default()
    }).unwrap();
    let mut queue = PendingVfsMutationQueue::<3>::new();
    assert!(queue.push(mutation(1)));
    assert!(queue.push(mutation(2)));
    let in_flight = queue.pop(None).unwrap();
    // Foreground fills the ordinary quota while the old owner is in IPC.
    assert!(queue.push(mutation(3)));
    retry_vfs_mutation_later(&mut queue, in_flight);
    for expected in [2, 3, 1] {
        let next = queue.pop(None).unwrap();
        assert_eq!(next.remote_id, expected);
        queue.finish(next, None);
    }
    assert!(queue.pop(None).is_none());
}

#[test]
fn lost_cursor_settlement_reply_cannot_be_overtaken_by_its_queued_close() {
    let mutation = |op, remote_id, operation_lo| PendingVfsMutation::capture(&VfsIpcRequest {
        op, remote_id, operation_lo, ..VfsIpcRequest::default()
    }).unwrap();
    let mut queue = PendingVfsMutationQueue::<4>::new();
    assert!(queue.push(mutation(VFS_IPC_OP_CURSOR_SETTLE, 1, 10)));
    let settlement = queue.pop(None).unwrap();
    // Provider committed, but its reply was lost. A racing foreground close
    // must see the still-owned in-flight lane and become a blocked follower.
    assert!(queue.any(|entry| entry.operation_lo == 10));
    assert!(queue.push(mutation(VFS_IPC_OP_CLOSE, 1, 20)));
    assert!(queue.push(mutation(VFS_IPC_OP_CHECKPOINT_ACK, 2, 30)));
    retry_vfs_mutation_later(&mut queue, settlement);
    let unrelated = queue.pop(None).unwrap();
    assert_eq!(unrelated.remote_id, 2);
    queue.finish(unrelated, None);
    let replay = queue.pop(None).unwrap();
    assert_eq!(replay.op, VFS_IPC_OP_CURSOR_SETTLE);
    assert_eq!(replay.operation_lo, 10);
    queue.finish(replay, None);
    let close = queue.pop(None).unwrap();
    assert_eq!(close.op, VFS_IPC_OP_CLOSE);
    queue.finish(close, None);
    assert!(queue.pop(None).is_none());
}

#[test]
fn multiple_failed_vfs_lanes_cannot_starve_an_unrelated_third_lane() {
    let mut queue = PendingVfsMutationQueue::<5>::new();
    for remote_id in [1, 1, 2, 2, 3] {
        assert!(queue.push(PendingVfsMutation::capture(&VfsIpcRequest { remote_id, ..VfsIpcRequest::default() }).unwrap()));
    }
    for expected in [1, 2, 3, 1, 2, 3] {
        let next = queue.pop(None).unwrap();
        assert_eq!(next.remote_id, expected);
        retry_vfs_mutation_later(&mut queue, next);
    }
}

#[test]
fn zero_remote_id_purges_use_provider_object_lanes_and_their_acks_keep_that_lane() {
    let purge = |provider, object| VfsIpcRequest {
        op: VFS_IPC_OP_POLL_QUERY, arg0: VFS_POLL_QUERY_EPOLL_PURGE_OBJECT,
        arg1: provider, arg2: object, operation_hi: provider, operation_lo: object,
        ..VfsIpcRequest::default()
    };
    let first = PendingVfsMutation::capture(&purge(u64::from(WAITSET_PROVIDER_NETD), 101)).unwrap();
    let second = PendingVfsMutation::capture(&purge(u64::from(WAITSET_PROVIDER_NETD), 102)).unwrap();
    let third = PendingVfsMutation::capture(&purge(u64::from(WAITSET_PROVIDER_INPUTD), 101)).unwrap();
    assert_ne!(first.lane, second.lane);
    assert_ne!(first.lane, third.lane);
    let mut queue = PendingVfsMutationQueue::<4>::new();
    assert!(queue.push(first));
    assert!(queue.push(second));
    assert!(queue.push(third));
    let failed = queue.pop(None).unwrap();
    retry_vfs_mutation_later(&mut queue, failed);
    let successful = queue.pop(None).unwrap();
    assert_eq!(successful.lane, second.lane);
    let ack = VfsIpcRequest {
        op: VFS_IPC_OP_CHECKPOINT_ACK, arg0: successful.operation_hi, arg1: successful.operation_lo,
        arg2: u64::from(VFS_IPC_OP_POLL_QUERY), arg3: VFS_POLL_QUERY_EPOLL_PURGE_OBJECT,
        ..VfsIpcRequest::default()
    };
    // The wire ACK does not carry the original target. It cannot invent a
    // zero-object lane; foreground and background owners inherit the target.
    assert!(matches!(PendingVfsMutation::capture(&ack), Err(LINUX_EINVAL)));
    let mut original = VfsIpcRequest::default();
    successful.restore_into(&mut original);
    let pending_ack = PendingVfsMutation::capture_ack(&original, &ack).unwrap();
    let mut conflicting = ack;
    conflicting.arg1 ^= 1;
    assert!(matches!(PendingVfsMutation::capture_ack(&original, &conflicting), Err(LINUX_EINVAL)));
    queue.finish(successful, Some(pending_ack));
    let next = queue.pop(None).unwrap();
    assert_eq!(next.lane, third.lane);
    queue.finish(next, None);
    let retry = queue.pop(None).unwrap();
    assert_eq!(retry.lane, first.lane);
    retry_vfs_mutation_later(&mut queue, retry);
    let visibility = queue.pop(None).unwrap();
    assert_eq!(visibility.op, VFS_IPC_OP_CHECKPOINT_ACK);
    assert_eq!(visibility.lane, second.lane);
    queue.finish(visibility, None);
    let vfs_target = PendingVfsMutation::capture(&purge(u64::from(WAITSET_PROVIDER_VFSD), 101)).unwrap();
    assert_eq!(vfs_target.lane, VfsMutationLane::Description(101));
}

#[test]
fn only_supported_inet_socket_creation_requires_a_prepared_reply_entry() {
    let mut request = NetdIpcRequest {
        version: NETD_IPC_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        arg0: linux_abi::AF_INET,
        arg1: linux_abi::SOCK_STREAM | linux_abi::SOCK_NONBLOCK,
        ..NetdIpcRequest::default()
    };
    assert!(netd_reply_uses_prepared_socket(&request));

    request.arg0 = linux_abi::AF_UNIX;
    assert!(
        !netd_reply_uses_prepared_socket(&request),
        "AF_UNIX is kernel-local and never uses netd prepared-socket replies"
    );
    request.arg0 = linux_abi::AF_INET;
    request.arg1 = linux_abi::SOCK_DGRAM;
    assert!(netd_reply_uses_prepared_socket(&request));
    request.arg2 = 1;
    assert!(netd_reply_uses_prepared_socket(&request));
    request.arg2 = 0;
    request.op = SYSCALL_OFFLOAD_OP_LINUX_CLOSE;
    request.arg1 = linux_abi::SOCK_STREAM;
    assert!(!netd_reply_uses_prepared_socket(&request));
}

#[test]
fn timely_netd_socket_decode_installs_one_exact_entry_and_returns_that_fd() {
    let request = NetdIpcRequest {
        version: NETD_IPC_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        arg0: linux_abi::AF_INET,
        arg1: linux_abi::SOCK_STREAM | linux_abi::SOCK_NONBLOCK,
        arg2: 6,
        ..NetdIpcRequest::default()
    };
    let token = 0x5eed_7101;
    let entry = multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
        multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
            token,
            linux_abi::AF_INET,
            linux_abi::SOCK_STREAM,
            6,
        )),
        0,
        linux_abi::SOCK_NONBLOCK,
    ))
    .expect("initial Inet socket entry is transferable");
    let decoded = alloc::boxed::Box::new(NetdIpcResponse {
        version: NETD_IPC_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        value: token,
        ..NetdIpcResponse::default()
    });
    let installs = core::cell::Cell::new(0_u8);

    let response = install_prepared_netd_socket_response(
        &request,
        decoded.clone(),
        alloc::vec![entry],
        |entries| panic!("valid reply unexpectedly discarded {} entry", entries.len()),
        || false,
        |entries| {
            installs.set(installs.get() + 1);
            assert!(prepared_netd_socket_response_matches(
                &request,
                &decoded,
                entries.as_slice()
            ));
            assert_eq!(entries.len(), 1);
            Ok(alloc::vec![37])
        },
    )
    .expect("timely exact prepared socket response");

    assert_eq!(installs.get(), 1);
    assert_eq!(response.value, 37);

    let expired_entry =
        multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
            multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
                token,
                linux_abi::AF_INET,
                linux_abi::SOCK_STREAM,
                6,
            )),
            0,
            linux_abi::SOCK_NONBLOCK,
        ))
        .expect("expired Inet socket entry is transferable");
    assert_eq!(
        install_prepared_netd_socket_response(
            &request,
            decoded.clone(),
            alloc::vec![expired_entry],
            |entries| {
                assert_eq!(entries.len(), 1);
                drop(entries);
            },
            || true,
            |_| {
                installs.set(installs.get() + 1);
                Ok(alloc::vec![38])
            },
        ),
        Err(LINUX_ETIMEDOUT)
    );
    assert_eq!(
        installs.get(),
        1,
        "expiry before publication must drop the entry without installing it"
    );

    let wrong_fd_flags =
        multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
            multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
                token,
                linux_abi::AF_INET,
                linux_abi::SOCK_STREAM,
                6,
            )),
            multitask::FD_CLOEXEC,
            linux_abi::SOCK_NONBLOCK,
        ))
        .expect("mismatched close-on-exec entry remains structurally transferable");
    assert!(
        !prepared_netd_socket_response_matches(&request, &decoded, &[wrong_fd_flags]),
        "the reply must not publish descriptor flags that differ from the request"
    );

    let wrong_status_flags =
        multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
            multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
                token,
                linux_abi::AF_INET,
                linux_abi::SOCK_STREAM,
                6,
            )),
            0,
            0,
        ))
        .expect("mismatched status-flags entry remains structurally transferable");
    assert!(
        !prepared_netd_socket_response_matches(&request, &decoded, &[wrong_status_flags]),
        "the reply must preserve the requested nonblocking open-description state"
    );
}

#[test]
fn fork_response_envelope_rejects_cross_op_reserved_fields_and_oversized_payload() {
    let mut response = ProcdIpcResponse {
        op: PROCD_OP_FORK,
        ..ProcdIpcResponse::default()
    };
    assert_eq!(
        validate_procd_response_envelope(PROCD_OP_FORK, &response),
        Ok(())
    );
    assert_eq!(
        validate_procd_response_envelope(PROCD_OP_EXECVE, &response),
        Err(LINUX_EINVAL)
    );

    response.payload_len = response.payload.len() as u32 + 1;
    assert_eq!(
        validate_procd_response_envelope(PROCD_OP_FORK, &response),
        Err(LINUX_EINVAL)
    );

    for (r0, r1) in [(1, 0), (0, 1)] {
        let bad = ProcdIpcResponse {
            op: PROCD_OP_FORK,
            reserved0: r0,
            reserved1: r1,
            ..ProcdIpcResponse::default()
        };
        assert_eq!(
            validate_procd_response_envelope(PROCD_OP_FORK, &bad),
            Err(LINUX_EINVAL)
        );
    }
}

/// The static ioctl route table lives in `rustos-user-abi` so Ring 0 and
/// `devmgrd` share one exact definition with zero IPC round trips.
#[test]
fn shared_devmgrd_ioctl_route_matches_tty_present_and_console_classes() {
    use rustos_user_abi::syscall::{
        devmgrd_ioctl_route, DEVMGRD_IOCTL_LINUX_TTY_FIONREAD, DEVMGRD_IOCTL_LINUX_TTY_TCGETS,
        DEVMGRD_IOCTL_ROUTE_DEVMGRD, DEVMGRD_IOCTL_ROUTE_DIRECT,
        DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT, DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY,
    };

    assert_eq!(devmgrd_ioctl_route(DEVMGRD_IOCTL_LINUX_TTY_TCGETS), DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY);
    assert_eq!(devmgrd_ioctl_route(DEVMGRD_IOCTL_LINUX_TTY_FIONREAD), DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY);
    assert_eq!(
        devmgrd_ioctl_route(rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS),
        DEVMGRD_IOCTL_ROUTE_DEVMGRD
    );
    assert_eq!(
        devmgrd_ioctl_route(rustos_user_abi::console::CONSOLE_IOCTL_CREATE_SESSION),
        DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT
    );
    assert_eq!(devmgrd_ioctl_route(0xdead_beef), DEVMGRD_IOCTL_ROUTE_DIRECT);
}

#[test]
fn cursor_gate_orders_foreground_users_after_unsettled_mutations_of_the_same_description() {
    let settle = |remote_id| PendingVfsMutation::capture(&VfsIpcRequest {
        op: VFS_IPC_OP_CURSOR_SETTLE, remote_id, operation_lo: 10, ..VfsIpcRequest::default()
    }).unwrap();
    let mut queue = PendingVfsMutationQueue::<4>::new();
    assert!(matches!(queue.try_claim_cursor(1), VfsCursorClaim::Claimed));
    // A second foreground user of the same description waits; others do not.
    assert!(matches!(queue.try_claim_cursor(1), VfsCursorClaim::Busy));
    assert!(matches!(queue.try_claim_cursor(2), VfsCursorClaim::Claimed));
    queue.release_cursor(1);
    // A timed-out COMMIT parked in the queue still blocks the next cursor
    // operation: vfsd would otherwise answer it with EBUSY.
    assert!(queue.push(settle(1)));
    assert!(matches!(queue.try_claim_cursor(1), VfsCursorClaim::Busy));
    // Replay ownership (in flight) counts as unsettled too.
    let in_flight = queue.pop(Some(VfsMutationLane::Description(1))).unwrap();
    assert!(matches!(queue.try_claim_cursor(1), VfsCursorClaim::Busy));
    // Only one replayer owns the queue; a second one backs off, not panics.
    assert!(queue.pop(None).is_none());
    queue.finish(in_flight, None);
    assert!(matches!(queue.try_claim_cursor(1), VfsCursorClaim::Claimed));
    queue.release_cursor(1);
    queue.release_cursor(2);
}

#[test]
fn cursor_gate_slots_are_bounded_and_reusable() {
    let mut queue = PendingVfsMutationQueue::<1>::new();
    for id in 1..=VFS_CURSOR_GATE_SLOTS as u64 {
        assert!(matches!(queue.try_claim_cursor(id), VfsCursorClaim::Claimed));
    }
    assert!(matches!(queue.try_claim_cursor(1_000), VfsCursorClaim::Busy));
    queue.release_cursor(7);
    assert!(matches!(queue.try_claim_cursor(1_000), VfsCursorClaim::Claimed));
}

#[test]
fn accepted_socket_flags_come_only_from_accept4_not_the_listener() {
    for listener_flags in [0, linux_abi::O_NONBLOCK] {
        for accepted_flags in [0, linux_abi::SOCK_NONBLOCK, linux_abi::SOCK_CLOEXEC,
            linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC] {
            let request = NetdIpcRequest {
                op: SYSCALL_OFFLOAD_OP_LINUX_ACCEPT,
                status_flags: listener_flags,
                arg3: accepted_flags,
                arg5: linux_abi::AF_INET,
                ..NetdIpcRequest::default()
            };
            let socket = multitask::InetSocketHandle::from_token(71, linux_abi::AF_INET, linux_abi::SOCK_STREAM, linux_abi::IPPROTO_TCP);
            let entry = multitask::TransferredHandleEntry::from_initial_entry(
                multitask::HandleEntry::new(multitask::KernelHandle::InetSocket(socket),
                    if accepted_flags & linux_abi::SOCK_CLOEXEC != 0 { multitask::FD_CLOEXEC } else { 0 },
                    accepted_flags & linux_abi::SOCK_NONBLOCK)
            ).unwrap();
            let response = NetdIpcResponse { op: request.op, value: 71, ..NetdIpcResponse::default() };
            assert!(prepared_netd_socket_response_matches(&request, &response, &[entry]),
                "accepted flags must be independent of listener flags");
        }
    }
}

#[test]
fn netlink_replies_are_prepared_and_typed_exactly() {
    let netlink_entry = |ty: u64, token: u64| {
        multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
            multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
                token,
                rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK,
                ty,
                0,
            )),
            0,
            0,
        ))
        .unwrap()
    };
    let raw = rustos_user_abi::syscall::NET_BROKER_PUBLICATION_SOCK_RAW;
    let request = NetdIpcRequest {
        version: NETD_IPC_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        arg0: linux_abi::AF_UNIX,
        arg1: linux_abi::SOCK_STREAM,
        ..NetdIpcRequest::default()
    };
    let response = NetdIpcResponse {
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        value: 61,
        ..NetdIpcResponse::default()
    };
    assert!(!netd_reply_uses_prepared_socket(&request));
    // socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE): a token handle.
    let netlink = NetdIpcRequest {
        arg0: rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK,
        arg1: raw | linux_abi::SOCK_CLOEXEC,
        ..request
    };
    assert!(netd_reply_uses_prepared_socket(&netlink));
    let cloexec = multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
        multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
            61,
            rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK,
            raw,
            0,
        )),
        multitask::FD_CLOEXEC,
        0,
    ))
    .unwrap();
    assert!(prepared_netd_socket_response_matches(&netlink, &response, &[cloexec]));
    assert!(!prepared_netd_socket_response_matches(&netlink, &response, &[netlink_entry(2, 61)]));
    // Netlink is socket()-only: a netlink socketpair is not a prepared reply.
    let pair = NetdIpcRequest { op: SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR, ..netlink };
    assert!(!netd_reply_uses_prepared_socket(&pair));
}

#[test]
fn netd_staged_request_matches_full_wire_and_spills_exact_overflow() {
    let mut small: NetdStagedRequest<64> =
        NetdStagedRequest::new_with_stamp(SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME, CallerStamp::default());
    small.socket_token = 0xdead_beef;
    small.deadline_ns = 12345;
    small.write_payload(&[1, 2, 3, 4]).unwrap();
    let wire = small.sync_wire_bytes().unwrap();
    assert_eq!(wire.len(), NETD_IPC_REQUEST_HEADER_SIZE + 4);
    assert_eq!(&wire[NETD_IPC_REQUEST_HEADER_SIZE..], &[1, 2, 3, 4]);

    let mut large: NetdStagedRequest<64> =
        NetdStagedRequest::new_with_stamp(SYSCALL_OFFLOAD_OP_LINUX_SENDTO, CallerStamp::default());
    large.write_payload(&[0x5a; 128]).unwrap();
    large.deadline_ns = 99999;
    let large_wire = large.sync_wire_bytes().unwrap();
    assert_eq!(large_wire.len(), NETD_IPC_REQUEST_HEADER_SIZE + 128);
    assert!(large_wire[NETD_IPC_REQUEST_HEADER_SIZE..].iter().all(|&b| b == 0x5a));
}

#[test]
fn netd_reply_authority_classifies_inline_vs_detachable_ops() {
    use ipc_ops::ReplyAuthority;
    use rustos_user_abi::syscall::{NETD_IPC_OP_POLL_BATCH, NETD_POLL_MODE_QUERY, NETD_POLL_MODE_WAIT};

    for op in [
        NETD_IPC_OP_POLL_BATCH,
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME,
        SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME,
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT,
        SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT,
        SYSCALL_OFFLOAD_OP_LINUX_BIND,
        SYSCALL_OFFLOAD_OP_LINUX_LISTEN,
        SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN,
        rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL,
    ] {
        assert_eq!(netd_reply_authority(op, 0, 0, 0), ReplyAuthority::ReceiveThread);
    }
    assert_eq!(
        netd_reply_authority(SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET, NETD_POLL_MODE_QUERY, 0, 0),
        ReplyAuthority::ReceiveThread
    );
    assert_eq!(
        netd_reply_authority(SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET, NETD_POLL_MODE_WAIT, 0, 0),
        ReplyAuthority::Detachable
    );
    for op in [
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG,
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG,
    ] {
        assert_eq!(netd_reply_authority(op, 0, 0, 0), ReplyAuthority::Detachable);
        assert_eq!(
            netd_reply_authority(op, 0, linux_abi::O_NONBLOCK, 0),
            ReplyAuthority::ReceiveThread
        );
        assert_eq!(
            netd_reply_authority(op, 0, 0, linux_abi::MSG_DONTWAIT),
            ReplyAuthority::ReceiveThread
        );
    }
    assert_eq!(
        netd_reply_authority(SYSCALL_OFFLOAD_OP_LINUX_SOCKET, 0, 0, 0),
        ReplyAuthority::Detachable
    );
    assert_eq!(
        netd_reply_authority(SYSCALL_OFFLOAD_OP_LINUX_ACCEPT, 0, 0, 0),
        ReplyAuthority::Detachable
    );
    assert_eq!(
        netd_reply_authority(SYSCALL_OFFLOAD_OP_LINUX_CONNECT, 0, 0, 0),
        ReplyAuthority::Detachable
    );
}

#[test]
fn netd_prepared_socket_sessiond_and_devmgrd_authority_match_worker_pools() {
    use ipc_ops::ReplyAuthority::{Detachable, ReceiveThread};
    use netd_socket_reply::netd_prepared_socket_reply_authority;

    let mut req = NetdRequestHeader {
        op: SYSCALL_OFFLOAD_OP_LINUX_SOCKET,
        arg2: linux_abi::IPPROTO_UDP,
        ..NetdRequestHeader::default()
    };
    assert_eq!(netd_prepared_socket_reply_authority(&req, 0), ReceiveThread);
    req.arg2 = linux_abi::IPPROTO_TCP;
    assert_eq!(netd_prepared_socket_reply_authority(&req, 0), ReceiveThread);
    req.arg2 = linux_abi::IPPROTO_ICMP;
    assert_eq!(netd_prepared_socket_reply_authority(&req, 0), Detachable);

    req.op = SYSCALL_OFFLOAD_OP_LINUX_ACCEPT;
    req.arg2 = 0;
    req.arg3 = 0;
    assert_eq!(netd_prepared_socket_reply_authority(&req, 0), Detachable);
    assert_eq!(netd_prepared_socket_reply_authority(&req, linux_abi::O_NONBLOCK), ReceiveThread);
    req.arg3 = linux_abi::SOCK_NONBLOCK;
    assert_eq!(netd_prepared_socket_reply_authority(&req, 0), ReceiveThread);

    assert_eq!(
        sessiond_reply_authority(COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD, 0, 0),
        Detachable
    );
    assert_eq!(
        sessiond_reply_authority(COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD, 0, 0),
        Detachable
    );
    assert_eq!(
        sessiond_reply_authority(
            COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ,
            10,
        ),
        Detachable
    );
    assert_eq!(
        sessiond_reply_authority(
            COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ,
            0,
        ),
        ReceiveThread
    );
    assert_eq!(
        sessiond_reply_authority(
            COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
            10,
        ),
        Detachable
    );
    assert_eq!(
        sessiond_reply_authority(
            COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
            0,
        ),
        ReceiveThread
    );
    assert_eq!(
        sessiond_reply_authority(COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE, 0, 0),
        ReceiveThread
    );

    assert_eq!(
        devmgrd_ioctl_reply_authority(
            rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS,
        ),
        Detachable
    );
    assert_eq!(
        devmgrd_ioctl_reply_authority(
            rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            rustos_user_abi::device::DISPLAY_IOCTL_GET_INFO,
        ),
        Detachable
    );
    assert_eq!(
        devmgrd_ioctl_reply_authority(
            rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_ROUTE,
            rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS,
        ),
        ReceiveThread
    );
    assert_eq!(
        devmgrd_ioctl_reply_authority(
            rustos_user_abi::syscall::DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            0,
        ),
        ReceiveThread
    );
}
