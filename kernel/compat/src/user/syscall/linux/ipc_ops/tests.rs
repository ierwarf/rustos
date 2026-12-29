use super::*;

mod inline_reply;

#[test]
fn bounded_endpoint_creation_is_an_ipc_primitive_and_rejects_invalid_shape_before_admission() {
    let number = linux_abi::SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS;
    assert!(is_linux_rustos_ipc_syscall(number));
    assert_eq!(number, rustos_user_abi::syscall::SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS);
    for (bytes, handles) in [(0, 0), (u64::MAX, 0), (16, u64::MAX),
        (16, rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES as u64 + 1)] {
        assert_eq!(syscall_linux_rustos_ipc_endpoint_create_with_limits(bytes, handles), linux_errno(LINUX_EINVAL));
    }
}

#[test]
fn endpoint_notification_is_a_nonblocking_ipc_primitive_that_needs_a_live_owner() {
    let number = linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY;
    assert!(is_linux_rustos_ipc_syscall(number));
    assert_eq!(number, rustos_user_abi::syscall::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY);
    // A caller with no user process (and so no owned endpoint) is refused
    // before the endpoint is looked at.
    assert_eq!(syscall_linux_rustos_ipc_endpoint_notify(1), linux_errno(LINUX_EINVAL));
}

#[test]
fn a_notify_grant_needs_a_live_owner_and_a_service_that_exists() {
    let number = linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW;
    assert!(is_linux_rustos_ipc_syscall(number));
    assert_eq!(number, rustos_user_abi::syscall::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW);
    assert_ne!(number, linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY);
    // No user process, so no owned endpoint; and a service id past the table is
    // refused before any endpoint is touched.
    assert_eq!(syscall_linux_rustos_ipc_endpoint_notify_allow(1, 2), linux_errno(LINUX_EINVAL));
    assert_eq!(
        syscall_linux_rustos_ipc_endpoint_notify_allow(1, MAX_SERVICE_ENDPOINTS as u64),
        linux_errno(LINUX_EINVAL)
    );
}

#[test]
fn public_ipc_calls_share_the_finite_service_deadline() {
    const {
        assert!(SERVICE_IPC_TIMEOUT_MS > 0);
        assert!(SERVICE_IPC_TIMEOUT_MS <= IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS);
    }
    assert_eq!(
        ServiceIpcClass::ReadinessQuery.timeout_ms(),
        rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS
    );
    assert_eq!(
        ServiceIpcClass::InteractiveControl.timeout_ms(),
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS
    );
    assert_eq!(
        ServiceIpcClass::BootControl.timeout_ms(),
        rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS
    );
    assert_eq!(
        ServiceIpcClass::BulkData.timeout_ms(),
        SERVICE_IPC_TIMEOUT_MS
    );
    assert_eq!(
        ServiceIpcClass::ReadinessQuery.cap_timeout_ms(u64::MAX),
        rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS
    );
    assert!(!bounded_ipc_call_timeout_is_valid(0));
    assert!(bounded_ipc_call_timeout_is_valid(
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS
    ));
    assert!(!bounded_ipc_call_timeout_is_valid(
        SERVICE_IPC_TIMEOUT_MS + 1
    ));
    assert_eq!(
        rustos_user_abi::syscall::SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED,
        0x5255_0045
    );
    assert_eq!(ServiceIpcClass::BootControl.cap_timeout_ms(37), 37);
    assert_eq!(ServiceIpcClass::InteractiveControl.cap_timeout_ms(0), 1);
}

#[test]
fn netd_wire_deadline_is_the_same_monotonic_reply_instant() {
    let at = Deadline::at_monotonic_nanos;
    let request = NetdIpcRequest {
        version: NETD_IPC_ABI_VERSION,
        deadline_ns: 19_999_999_999,
        ..NetdIpcRequest::default()
    };
    let request_bytes = as_bytes(&request);

    // The wire instant is the clocksource reading itself: no tick rounding.
    assert_eq!(
        netd_deadline_from_request(request_bytes),
        Some(at(19_999_999_999))
    );
    // A caller-controlled wire end is an upper bound on the kernel's
    // existing service class, never authority to widen it.
    assert_eq!(bounded_netd_reply_deadline(at(7), request_bytes), at(7));
    assert_eq!(
        bounded_netd_reply_deadline(at(30_000_000_000), request_bytes),
        at(19_999_999_999)
    );

    let zero = NetdIpcRequest::default();
    assert_eq!(netd_deadline_from_request(as_bytes(&zero)), None);
    assert_eq!(bounded_netd_reply_deadline(at(7), as_bytes(&zero)), at(7));
    let v6 = NetdIpcRequest {
        version: NETD_IPC_ABI_VERSION - 1,
        ..request
    };
    assert_eq!(bounded_netd_reply_deadline(at(7), as_bytes(&v6)), at(7));
    assert_eq!(
        bounded_netd_reply_deadline(
            at(7),
            &request_bytes[..core::mem::offset_of!(NetdIpcRequest, deadline_ns)],
        ),
        at(7)
    );
}

#[test]
fn reply_observation_orders_deadline_before_a_late_queue_response() {
    // The two deterministic samples model pre-expired, expiry during the
    // queue take, and a response observed entirely before the deadline.
    assert!(!rustos_user_abi::deadline::reply_observation_allows_publication(true, false));
    assert!(!rustos_user_abi::deadline::reply_observation_allows_publication(true, true));
    assert!(!rustos_user_abi::deadline::reply_observation_allows_publication(false, true));
    assert!(rustos_user_abi::deadline::reply_observation_allows_publication(false, false));
}

#[test]
fn retired_task_cleanup_removes_service_endpoint_waiter_exactly_once() {
    let task_id = u64::MAX - 401;
    assert!(register_service_endpoint_waiter(ServiceEndpointWaiter {
        task_id,
        service_id: linux_abi::IPC_SERVICE_VFSD,
        expected_pid: u64::MAX - 402,
    }));
    assert_eq!(remove_service_endpoint_waiter(task_id), 1);
    assert_eq!(remove_service_endpoint_waiter(task_id), 0);
}

#[test]
fn service_endpoint_waiter_rearm_replaces_without_allocating_another_slot() {
    let mut table = ServiceEndpointWaiterTable::new();
    assert!(table.register(ServiceEndpointWaiter {
        task_id: 41,
        service_id: linux_abi::IPC_SERVICE_VFSD,
        expected_pid: 51,
    }));
    assert!(table.register(ServiceEndpointWaiter {
        task_id: 41,
        service_id: linux_abi::IPC_SERVICE_NETD,
        expected_pid: 61,
    }));
    let old_tasks = table.take_matching(|waiter| waiter.expected_pid == 51);
    assert!(old_tasks.is_empty());
    let new_tasks = table.take_matching(|waiter| waiter.expected_pid == 61);
    assert_eq!(new_tasks, [41]);
}

#[test]
fn service_publication_delivers_to_any_owner_and_exact_owner_only_for_that_service() {
    let mut table = ServiceEndpointWaiterTable::new();
    for (task_id, service_id, expected_pid) in [
        (1, linux_abi::IPC_SERVICE_VFSD, 0),
        (2, linux_abi::IPC_SERVICE_VFSD, 12),
        (3, linux_abi::IPC_SERVICE_VFSD, 13),
        (4, linux_abi::IPC_SERVICE_INPUTD, 0),
    ] {
        assert!(table.register(ServiceEndpointWaiter { task_id, service_id, expected_pid }));
    }
    let mut tasks = table.take_matching(|waiter| {
        service_endpoint_waiter_matches(waiter, linux_abi::IPC_SERVICE_VFSD, 12)
    });
    tasks.sort_unstable();
    assert_eq!(tasks, [1, 2]);
    assert_eq!(table.take_matching(|waiter| {
        service_endpoint_waiter_matches(waiter, linux_abi::IPC_SERVICE_VFSD, 13)
    }), [3]);
    assert_eq!(table.take_matching(|waiter| {
        service_endpoint_waiter_matches(waiter, linux_abi::IPC_SERVICE_INPUTD, 12)
    }), [4]);
}

#[test]
fn service_endpoint_waiter_table_scales_dynamically_past_legacy_slot_limits() {
    let mut table = ServiceEndpointWaiterTable::new();
    for i in 0..1500_u64 {
        assert!(table.register(ServiceEndpointWaiter {
            task_id: 1000 + i,
            service_id: linux_abi::IPC_SERVICE_NETD,
            expected_pid: 77,
        }));
    }
    let taken = table.take_matching(|waiter| waiter.expected_pid == 77);
    assert_eq!(taken.len(), 1500);
}

#[test]
fn service_endpoint_epoch_changes_on_every_publication_boundary() {
    let words = |epoch: u64| {
        let slot = [const { AtomicU64::new(0) }; 4];
        slot[3].store(epoch, Ordering::Relaxed);
        slot
    };
    for (epoch, expected) in [(0, Some((0, 1))), (1, Some((1, 2))), (u64::MAX, None)] {
        let slot = words(epoch);
        let publication = service_publication::PublicationWords {
            endpoint: &slot[0],
            owner: &slot[1],
            caps: &slot[2],
            epoch: &slot[3],
        };
        assert_eq!(publication.advance_epoch(), expected);
        let after = slot[3].load(Ordering::Relaxed);
        assert_eq!(after, expected.map_or(epoch, |(_, next)| next), "a refused advance stores nothing");
    }
}

#[test]
fn stable_service_endpoint_snapshot_rejects_revoked_owners() {
    assert_eq!(SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS, 3);
    assert_eq!(stable_service_endpoint_snapshot(47, 41, false), 47);
    assert_eq!(stable_service_endpoint_snapshot(0, 41, false), 0);
    assert_eq!(stable_service_endpoint_snapshot(47, 0, false), 0);
    assert_eq!(stable_service_endpoint_snapshot(47, 41, true), 0);
}

#[test]
fn cached_service_call_grant_is_exact_process_and_epoch() {
    const INDEX: usize = MAX_SERVICE_ENDPOINTS - 1;
    assert_eq!(packed_service_grant(0, 7), None);
    assert_eq!(packed_service_grant(41, 0), None);
    assert_eq!(packed_service_grant(u64::from(u32::MAX) + 1, 7), None);
    cache_service_grant(INDEX, 41, 7);
    assert!(service_grant_cached(INDEX, 41, 7));
    assert!(!service_grant_cached(INDEX, 42, 7));
    assert!(!service_grant_cached(INDEX, 41, 8));
    // A second and third client of the same service keep the first cached.
    cache_service_grant(INDEX, 42, 7);
    cache_service_grant(INDEX, 43, 7);
    assert!(service_grant_cached(INDEX, 41, 7));
    assert!(service_grant_cached(INDEX, 42, 7));
    assert!(service_grant_cached(INDEX, 43, 7));
    forget_cached_service_grants(42);
    assert!(!service_grant_cached(INDEX, 42, 7));
    assert!(service_grant_cached(INDEX, 41, 7));
    forget_cached_service_grants(41);
    forget_cached_service_grants(43);
}

#[test]
fn service_endpoint_wait_budget_encloses_grant_race_retries() {
    // Source-level guard against a control-flow regression: the wait syscall
    // must check the absolute deadline *before* a successful endpoint lookup
    // can repeatedly fail its process-grant publication with EAGAIN.
    let source = include_str!("service_endpoints.rs");
    let wait = source
        .split_once("pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_wait_service_endpoint(")
        .expect("service endpoint waiter")
        .1
        .split_once("\nfn service_endpoint_for_expected_process(")
        .expect("waiter boundary")
        .0;
    let loop_body = wait.split_once("    loop {").expect("wait retry loop").1;
    let deadline = loop_body
        .find("if deadline_at.reached()")
        .expect("deadline on each retry");
    let grant = loop_body
        .find("grant_current_process_service_call(")
        .expect("raced endpoint grant");
    let retry_yield = loop_body
        .find("Err(LINUX_EAGAIN) => {")
        .expect("bounded grant retry");
    assert!(deadline < grant && grant < retry_yield);
    assert!(
        loop_body[retry_yield..].contains("multitask::yield_now();"),
        "the grant race must yield, not spin with a live endpoint"
    );
}

#[test]
fn inputd_owner_exit_withdraws_the_separate_ring_policy_lease() {
    assert!(service_exit_requires_input_policy_withdrawal(
        linux_abi::IPC_SERVICE_INPUTD
    ));
    assert!(!service_exit_requires_input_policy_withdrawal(
        linux_abi::IPC_SERVICE_NETD
    ));
}

#[test]
fn root_service_publication_is_boot_owner_sealed_and_epoch_bound() {
    assert!(rootd_bootstrap_owner_allows(0, 41));
    assert!(rootd_bootstrap_owner_allows(41, 41));
    assert!(!rootd_bootstrap_owner_allows(41, 42));
    assert!(!rootd_bootstrap_owner_allows(0, 0));

    assert!(rootd_authorization_epoch_matches(7, 101, 41, 7, false));
    assert!(!rootd_authorization_epoch_matches(7, 101, 41, 8, false));
    assert!(!rootd_authorization_epoch_matches(7, 0, 41, 7, false));
    assert!(!rootd_authorization_epoch_matches(7, 101, 41, 7, true));
}

#[test]
fn service_call_grants_are_exact_epoch_bounded_and_revocable() {
    let mut grants = [ServiceCallGrant::empty(); 2];
    assert_eq!(record_service_call_grant(&mut grants, 41, 3, 7), Ok(()));
    assert!(has_service_call_grant(&grants, 41, 3, 7));
    assert!(!has_service_call_grant(&grants, 42, 3, 7));
    assert!(!has_service_call_grant(&grants, 41, 3, 8));

    assert_eq!(record_service_call_grant(&mut grants, 41, 3, 8), Ok(()));
    assert!(!has_service_call_grant(&grants, 41, 3, 7));
    assert!(has_service_call_grant(&grants, 41, 3, 8));

    assert_eq!(record_service_call_grant(&mut grants, 42, 4, 9), Ok(()));
    assert_eq!(
        record_service_call_grant(&mut grants, 43, 5, 10),
        Err(LINUX_ENOSPC)
    );
    assert_eq!(clear_service_call_grants(&mut grants, 41), 1);
    assert_eq!(clear_service_call_grants(&mut grants, 99), 0);
    assert!(!has_service_call_grant(&grants, 41, 3, 8));
    assert!(has_service_call_grant(&grants, 42, 4, 9));
}

fn matching_commercial_response() -> (CommercialMaxProtocolRequest, CommercialMaxProtocolResponse) {
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.protocol = rustos_user_abi::syscall::COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
    request.header.op = rustos_user_abi::syscall::COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL;
    request.header.service_id = linux_abi::IPC_SERVICE_ROOTD;
    request.header.subject_pid = 41;
    request.header.subject_tid = 43;
    request.header.ticket = 47;
    let response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    (request, response)
}

#[test]
fn commercial_response_envelope_is_bound_to_request_and_bounded() {
    let (request, response) = matching_commercial_response();
    assert_eq!(
        validate_commercial_response_envelope(&request, &response),
        Ok(())
    );

    let mut wrong_subject = response;
    wrong_subject.header.subject_tid += 1;
    assert_eq!(
        validate_commercial_response_envelope(&request, &wrong_subject),
        Err(LINUX_EINVAL)
    );

    let mut reserved = response;
    reserved.reserved1 = 1;
    assert_eq!(
        validate_commercial_response_envelope(&request, &reserved),
        Err(LINUX_EINVAL)
    );

    let mut too_many_descriptors = response;
    too_many_descriptors.descriptor_count = (too_many_descriptors.descriptors.len() + 1) as u16;
    assert_eq!(
        validate_commercial_response_envelope(&request, &too_many_descriptors),
        Err(LINUX_EINVAL)
    );

    let mut oversized_capability_label = response;
    oversized_capability_label.capability.label_len =
        (oversized_capability_label.capability.label.len() + 1) as u16;
    assert_eq!(
        validate_commercial_response_envelope(&request, &oversized_capability_label),
        Err(LINUX_EINVAL)
    );

    let mut malformed_descriptor = response;
    malformed_descriptor.descriptor_count = 1;
    malformed_descriptor.descriptors[0].reserved0 = 1;
    assert_eq!(
        validate_commercial_response_envelope(&request, &malformed_descriptor),
        Err(LINUX_EINVAL)
    );
}

/// Every byte-only service wire envelope the kernel originates fits the
/// rendezvous frame, so the generic service call can use the direct switch
/// instead of the queued transport (heap request, IPI wake, IPI reply wake).
/// A service whose envelope outgrows the frame would silently fall back to
/// the queued path; this pins the sizes the fast transport was admitted for.
#[test]
fn kernel_originated_service_envelopes_fit_the_rendezvous_frame() {
    use rustos_user_abi::syscall::{
        LinuxSyscallOffloadRequest, LinuxSyscallOffloadResponse, ProcdIpcRequest,
        ProcdIpcResponse, VfsIpcRequest, VfsIpcResponse,
    };
    let frame = kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES;
    for (name, request, response) in [
        ("vfsd", size_of::<VfsIpcRequest>(), size_of::<VfsIpcResponse>()),
        ("procd", size_of::<ProcdIpcRequest>(), size_of::<ProcdIpcResponse>()),
        (
            "syscalld",
            size_of::<LinuxSyscallOffloadRequest>(),
            size_of::<LinuxSyscallOffloadResponse>(),
        ),
    ] {
        assert!(request <= frame, "{name} request {request} exceeds the fast frame");
        assert!(response <= frame, "{name} response {response} exceeds the fast frame");
    }
}

#[test]
fn service_rendezvous_is_refused_for_empty_oversized_and_locked_callers() {
    let max = kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES;
    assert!(service_rendezvous_shape_admits(1, false, 0));
    assert!(service_rendezvous_shape_admits(max, false, 0));
    assert!(!service_rendezvous_shape_admits(0, false, 0));
    assert!(!service_rendezvous_shape_admits(max + 1, false, 0));
    // The queued path answers these with ENOSPC; the rendezvous commit panics.
    assert!(!service_rendezvous_shape_admits(64, true, 0));
    assert!(!service_rendezvous_shape_admits(64, false, 1));
}

/// The generic call must stay a rendezvous attempt followed by the queued
/// transport under one deadline computed before either.
#[test]
fn generic_service_call_tries_the_rendezvous_before_the_queued_transport() {
    let source = include_str!("service_calls.rs");
    let body = source
        .split(concat!("fn call_service_endpoint_with_timeout", "("))
        .nth(1)
        .and_then(|rest| rest.split("pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries(").next())
        .expect("generic call body");
    let deadline = body.find("service_reply_deadline_for_service").expect("deadline");
    let fast = body.find("try_service_rendezvous_call(").expect("rendezvous attempt");
    let queued = body.find("enqueue_call_and_wake(endpoint, request, reply_deadline)").expect("queued fallback");
    assert!(deadline < fast && fast < queued);
}

#[test]
fn queued_calls_stamp_send_before_wait_and_keep_the_original_deadline() {
    let source = concat!(include_str!("service_calls.rs"), include_str!("queued_call.rs"));
    let wrapper = source.split_once("fn call_service_endpoint_with_received_entries_until(").unwrap().1
        .split_once("pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries_until_with_authority(").unwrap().0;
    assert!(wrapper.contains("ReplyAuthority::Detachable"));
    let call = source.split_once("fn call_service_endpoint_with_received_entries_until_with_authority(").unwrap().1
        .split_once("pub(in crate::user::syscall::linux) fn call_netd_endpoint_with_authority(").unwrap().0;
    assert!(!call.contains("deadline_after("));
    let fast = call.find("try_service_rendezvous_call_with_handles(").unwrap();
    let waited = call.find("call_queued_and_wait_payload(").unwrap();
    assert!(fast < waited);
    let fast_take = call[fast..waited].find("take_transfer_entries(descriptors.as_slice())").unwrap();
    let fast_rollback = call[fast..waited].find("drop_transfer_descriptors(descriptors.as_slice())").unwrap();
    assert!(fast_take < fast_rollback);
    assert!(call.contains("endpoint, payload, &[], handle_capacity, reply_deadline,"));
    let take = call[waited..].find("take_transfer_entries(descriptors.as_slice())").unwrap();
    let rollback = call[waited..].find("drop_transfer_descriptors(descriptors.as_slice())").unwrap();
    assert!(take < rollback);
    let (before, after) = source.split_once("fn call_queued_and_wait_payload(").unwrap();
    let body = after.split_once("fn enqueue_wake_after_published(").unwrap().0;
    let publish = body.find("publish_queued_call(endpoint, task_id, || Ok(request), attached_handles, deadline_at)").unwrap();
    let arm = body.find("arm_reply_deadline_waiter(task_id, deadline_at)").unwrap();
    let commit = body.find("commit_fast_ipc_call_handoff_and_yield(").unwrap();
    let fallback = body.find("enqueue_wake_after_published(").unwrap();
    let sent = body.find("let send_ticks =").unwrap();
    assert!(publish < sent && sent < arm && arm < commit && commit < fallback);
    assert!(body.contains("wait_for_reply_with_deadline(reply, handle_capacity, deadline_at)"));
    let common = before.split_once("fn publish_queued_call(").unwrap().1;
    let rejected = common.find("Err((error, queue_full, rejected_req))").unwrap();
    let cancel = common.find("cancel_ipc_priority_reservation(task_id)").unwrap();
    let terminal = common.find("if !queue_full { return Err(LINUX_ENOMEM); }").unwrap();
    let retry = common.find("multitask::yield_now()").unwrap();
    assert!(rejected < cancel && cancel < terminal && terminal < retry);
    assert!(common.contains("req = rejected_req;"));
    assert!(!source.contains("queue_full_hits("));
    assert_eq!(body.matches("wait(reply)").count(), 2);
}

#[test]
fn only_receive_thread_replying_services_take_the_rendezvous() {
    for service in [
        linux_abi::IPC_SERVICE_VFSD,
        linux_abi::IPC_SERVICE_LOADERD,
        linux_abi::IPC_SERVICE_STORAGED,
        linux_abi::IPC_SERVICE_INPUTD,
        linux_abi::IPC_SERVICE_ROOTD,
        linux_abi::IPC_SERVICE_UISERVER,
    ] {
        assert!(service_replies_on_receive_thread(service));
    }
    // These services detach selected ops (or park in fault_wait) and choose
    // ReplyAuthority per call; INITD is notify-only.
    for service in [
        linux_abi::IPC_SERVICE_LINUX_SYSCALLD,
        linux_abi::IPC_SERVICE_DEVMGRD,
        linux_abi::IPC_SERVICE_NETD,
        linux_abi::IPC_SERVICE_SESSIOND,
        linux_abi::IPC_SERVICE_PAGERD,
        linux_abi::IPC_SERVICE_INITD,
    ] {
        assert!(!service_replies_on_receive_thread(service));
    }
}

/// A `Detachable` call must reach the queued transport untouched: the
/// rendezvous attempt refuses before it inspects the endpoint, the caller or
/// the request, and publishes nothing, so a procd executor thread may reply.
#[test]
fn detachable_calls_never_attempt_the_rendezvous_and_receive_thread_calls_still_may() {
    assert!(ReplyAuthority::ReceiveThread.admits_rendezvous());
    assert!(!ReplyAuthority::Detachable.admits_rendezvous());
    let endpoint = KernelEndpointHandle::from_raw(1);
    assert_eq!(
        try_service_rendezvous_call(ReplyAuthority::Detachable, endpoint, &[1_u8; 64], Deadline::at_monotonic_nanos(0), 5_000),
        Ok(None)
    );
    // The authority gate precedes every other admission check, and a
    // ReceiveThread call still reaches the shape/identity checks that gate the
    // rendezvous.
    let source = include_str!("service_calls.rs");
    let body = source
        .split(concat!("fn try_service_rendezvous_call", "("))
        .nth(1)
        .and_then(|rest| rest.split("pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries(").next())
        .expect("rendezvous body");
    let gate = body.find("authority.admits_rendezvous()").expect("authority gate");
    let shape = body.find("service_rendezvous_shape_admits(").expect("shape gate");
    assert!(gate < shape);
    // Without an explicit choice a service keeps its audited default.
    assert_eq!(
        ReplyAuthority::service_default(linux_abi::IPC_SERVICE_VFSD),
        ReplyAuthority::ReceiveThread
    );
    assert_eq!(
        ReplyAuthority::service_default(linux_abi::IPC_SERVICE_DEVMGRD),
        ReplyAuthority::Detachable
    );
}

#[test]
fn only_full_cold_vfs_library_reads_require_queued_reply_authority() {
    use rustos_user_abi::syscall::{
        VfsIpcRequest, VFS_IPC_OP_LIBRARY_READ, VFS_IPC_OP_OPENAT, VFS_LIBRARY_READ_DETACHED_WARM,
    };
    const VFS: u64 = linux_abi::IPC_SERVICE_VFSD;
    const END: u64 = 18_000_000;
    const OP: usize = core::mem::offset_of!(VfsIpcRequest, op);
    const ARG2: usize = core::mem::offset_of!(VfsIpcRequest, arg2);
    let mut wire = [0_u8; size_of::<VfsIpcRequest>()];
    wire[OP..OP + 2].copy_from_slice(&VFS_IPC_OP_LIBRARY_READ.to_ne_bytes());
    assert_eq!(vfs_detached_library_deadline_ns(VFS, &wire), None); // legacy warm read
    wire[ARG2..ARG2 + 8].copy_from_slice(&END.to_ne_bytes());
    assert_eq!(vfs_detached_library_deadline_ns(VFS, &wire), Some(END));
    assert_eq!(vfs_detached_library_deadline_ns(VFS, &wire[..wire.len()-1]), None);
    assert_eq!(vfs_detached_library_deadline_ns(linux_abi::IPC_SERVICE_NETD, &wire), None);
    // Warm discovery uses the same gated authority and absolute end, never
    // accidentally falling back to receive-thread ownership.
    const ARG3: usize = core::mem::offset_of!(VfsIpcRequest, arg3);
    wire[ARG3..ARG3 + 8].copy_from_slice(&VFS_LIBRARY_READ_DETACHED_WARM.to_ne_bytes());
    assert_eq!(vfs_detached_library_deadline_ns(VFS, &wire), Some(END));
    assert_eq!(vfs_detached_library_deadline_ns(VFS, &wire[..wire.len() - 1]), None);
    wire[OP..OP + 2].copy_from_slice(&VFS_IPC_OP_OPENAT.to_ne_bytes());
    assert_eq!(vfs_detached_library_deadline_ns(VFS, &wire), None);
}
