//! Kernel-originated named-service IPC calls and reply-authority dispatch.
//!
//! - **Owner:** `kernel-compat` owns service call classes, per-call
//!   `ReplyAuthority` selection, rendezvous admission, epoch-bound calls, and
//!   compact `netd` fast-call dispatch; named services own operation policy.
//! - **Boundary:** request slices, class timeouts, wire deadlines, and
//!   provider epochs are validated before selecting rendezvous or queued IPC.
//! - **Lifecycle:** compute one absolute deadline before transport selection,
//!   try rendezvous only when `ReplyAuthority::ReceiveThread` and shape
//!   admit, and fall back to queued delivery without renewing the deadline.
//! - **Concurrency:** epoch-bound calls snapshot `(epoch, endpoint)` under
//!   the registry lock and release it before entering IPC.
//! - **Failure:** stale epochs return `ESTALE`, detached calls never enter
//!   rendezvous, and transfer-take errors return descriptors to deferred drop.
//! - **Forbidden:** no `Detachable` call on rendezvous, no renewed deadline on
//!   fallback, and no raw-lock caller entering rendezvous commit.
//! - **Evidence:** `ipc-call`, `service-call-authority`, and
//!   `synchronous-ipc-handoff`.

use super::*;
use super::diagnostics;


/// vfsd must never wait on syscalld: syscalld's single receive thread can be
/// inside a mapping-broker call that is waiting for vfsd, and the two then
/// block each other until the 30 s IPC deadline (every Chrome syscall stalled
/// behind it). The kernel therefore answers vfsd's `memfd_create`,
/// `sched_getaffinity`, and heap-growth `mmap` itself. Any other syscalld call
/// from vfsd is a regression of that rule, so it is reported rather than
/// silent: arg0 = op, arg1 = calls so far (first four, then powers of two).
fn note_syscalld_call_from_vfsd(request: &[u8]) {
    static VFSD_SYSCALLD_CALLS: AtomicU64 = AtomicU64::new(0);
    let Some(pid) = multitask::current_user_process_id() else {
        return;
    };
    if !process_owns_published_service_endpoint(pid, linux_abi::IPC_SERVICE_VFSD) {
        return;
    }
    // ORDERING: Relaxed is exact; the counter owns this diagnostic only.
    let total = VFSD_SYSCALLD_CALLS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > 4 && !total.is_power_of_two() {
        return;
    }
    let op = request
        .get(2..4)
        .map_or(0, |b| u64::from(u16::from_le_bytes([b[0], b[1]])));
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "vfsd-syscalld-call",
        op,
        total,
    );
}

pub(in crate::user::syscall::linux) fn call_linux_syscall_endpoint(request: &[u8]) -> Result<Vec<u8>, i64> {
    let endpoint = linux_syscall_endpoint().ok_or(LINUX_ENOSYS)?;
    note_syscalld_call_from_vfsd(request);
    let start_ticks = crate::arch::rtc::ticks();
    let reply_deadline = service_ipc_deadline_after(SERVICE_IPC_TIMEOUT_MS);
    let inline_eligible = if request.len()
        >= core::mem::size_of::<rustos_user_abi::syscall::Win32CompatBulkHeader>()
        && request[..4] == rustos_user_abi::syscall::WIN32_COMPAT_BULK_MAGIC.to_le_bytes()
    {
        // SAFETY: length >= size_of::<Win32CompatBulkHeader>() was checked above,
        // `Win32CompatBulkHeader` is plain integer ABI fields, and read_unaligned
        // avoids alignment assumptions on the borrowed byte slice.
        let hdr = unsafe {
            core::ptr::read_unaligned(
                request.as_ptr().cast::<rustos_user_abi::syscall::Win32CompatBulkHeader>(),
            )
        };
        hdr.receive_thread_eligible()
    } else {
        true
    };
    if inline_eligible
        && let Some(response) = try_service_rendezvous_call(
            ReplyAuthority::ReceiveThread,
            endpoint,
            request,
            reply_deadline,
            SERVICE_IPC_TIMEOUT_MS,
        )?
    {
        return Ok(response);
    }
    let payload = kernel_ipc_runtime::api::EndpointPayload::try_from_slice(request)
        .map_err(ipc_error_to_linux_errno)?;
    let QueuedReply { response, .. } = call_queued_and_wait_payload(
        endpoint,
        payload,
        &[],
        0,
        reply_deadline,
        QueuedOrigin::Timed(SERVICE_IPC_TIMEOUT_MS),
    )?;
    let total_ms = ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks());
    maybe_log_slow_ipc(total_ms, || {
        let pid = multitask::current_user_process_id().unwrap_or(0);
        let tid = multitask::current_task_id().unwrap_or(0);
        debug::println_serialized(format_args!(
            "ipc slow linux-syscall: endpoint={} total_ms={} phase=roundtrip pid={} tid={} request_len={} response_len={}",
            endpoint.raw(), total_ms, pid, tid, request.len(), response.len(),
        ));
    });
    Ok(response.into_vec())
}

pub(in crate::user::syscall::linux) fn call_linux_syscall_fast_endpoint(
    request: &[u8],
    response_capacity: usize,
) -> Result<(usize, [u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES]), i64> {
    let endpoint = linux_syscall_endpoint().ok_or(LINUX_ENOSYS)?;
    note_syscalld_call_from_vfsd(request);
    let (caller_process_id, caller_task_id) =
        multitask::current_user_log_ids().ok_or(LINUX_EINVAL)?;
    let inline_eligible = if request.len()
        >= core::mem::size_of::<rustos_user_abi::syscall::Win32CompatBulkHeader>()
        && request[..4] == rustos_user_abi::syscall::WIN32_COMPAT_BULK_MAGIC.to_le_bytes()
    {
        // SAFETY: length >= size_of::<Win32CompatBulkHeader>() was checked above.
        let hdr = unsafe {
            core::ptr::read_unaligned(
                request.as_ptr().cast::<rustos_user_abi::syscall::Win32CompatBulkHeader>(),
            )
        };
        hdr.receive_thread_eligible()
    } else {
        true
    };
    note_fast_ipc(IpcFastCounter::AdmissionAttempt);
    if inline_eligible
        && response_capacity <= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES
        && let Some(response) =
        try_fast_ipc_call_bytes::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            caller_process_id,
            caller_task_id,
            FastBytes::Borrowed(request),
            response_capacity,
            0,
            service_reply_deadline_for_authorized_service(
                Some(linux_abi::IPC_SERVICE_LINUX_SYSCALLD), request, SERVICE_IPC_TIMEOUT_MS,
            ),
            None,
        )?
    {
        return Ok((response.len, response.bytes));
    }
    note_fast_ipc(IpcFastCounter::AdmissionFallback);

    // The wrapper fallback restarts from the untouched compact request. It
    // deliberately uses the established bounded endpoint transaction rather
    // than trying to continue a rolled-back fixed frame.
    let response = call_linux_syscall_endpoint(request)?;
    if response.len() > response_capacity
        || response.len() > kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES
    {
        return Err(LINUX_EOVERFLOW);
    }
    let mut bytes = [0_u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES];
    bytes[..response.len()].copy_from_slice(response.as_slice());
    Ok((response.len(), bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::linux) enum ServiceIpcClass {
    ReadinessQuery,
    InteractiveControl,
    /// State-changing calls whose timeout would leave an unknown outcome.
    StateMutation,
    BootControl,
    BulkData,
}

impl ServiceIpcClass {
    pub(in crate::user::syscall::linux) const fn timeout_ms(self) -> u64 {
        match self {
            Self::ReadinessQuery => rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS,
            Self::InteractiveControl => {
                rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS
            }
            Self::StateMutation => {
                rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS
            }
            Self::BootControl => rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS,
            Self::BulkData => rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS,
        }
    }

    pub(in crate::user::syscall::linux) const fn cap_timeout_ms(self, requested_timeout_ms: u64) -> u64 {
        let requested = if requested_timeout_ms == 0 {
            1
        } else {
            requested_timeout_ms
        };
        let hard_limit = self.timeout_ms();
        if requested < hard_limit {
            requested
        } else {
            hard_limit
        }
    }
}


pub(in crate::user::syscall::linux) fn call_service_endpoint_with_class(
    service_id: u64,
    request: &[u8],
    class: ServiceIpcClass,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_timeout(service_id, request, class.timeout_ms(), true)
}

pub(in crate::user::syscall::linux) fn call_service_endpoint_with_class_with_log(
    service_id: u64,
    request: &[u8],
    class: ServiceIpcClass,
    log_slow: bool,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_timeout(service_id, request, class.timeout_ms(), log_slow)
}

pub(in crate::user::syscall::linux) fn call_service_endpoint_with_class_deadline(
    service_id: u64,
    request: &[u8],
    class: ServiceIpcClass,
    requested_timeout_ms: u64,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_class_deadline_with_log(
        service_id,
        request,
        class,
        requested_timeout_ms,
        true,
    )
}

pub(in crate::user::syscall::linux) fn call_service_endpoint_with_class_deadline_with_log(
    service_id: u64,
    request: &[u8],
    class: ServiceIpcClass,
    requested_timeout_ms: u64,
    log_slow: bool,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_timeout(
        service_id,
        request,
        class.cap_timeout_ms(requested_timeout_ms),
        log_slow,
    )
}

fn call_service_endpoint_with_timeout(
    service_id: u64,
    request: &[u8],
    timeout_ms: u64,
    log_slow: bool,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_authority(
        service_id,
        request,
        timeout_ms,
        ReplyAuthority::service_default(service_id),
        log_slow,
    )
}

/// One service call whose reply authority the call site chose. `Detachable`
/// forces the queued transport, so the service may answer from any thread of
/// its process (an executor that took the request off the receive loop).
pub(in crate::user::syscall::linux) fn call_service_endpoint_with_authority(
    service_id: u64,
    request: &[u8],
    timeout_ms: u64,
    authority: ReplyAuthority,
    log_slow: bool,
) -> Result<Vec<u8>, i64> {
    let endpoint = service_endpoint(service_id).ok_or(LINUX_ENOSYS)?;
    call_bound_service_endpoint_with_timeout(
        service_id,
        endpoint,
        request,
        timeout_ms,
        authority,
        log_slow,
    )
}

/// Reconcile an object only with the exact provider incarnation that owned it.
/// The endpoint is captured with its epoch under the publication lock, then
/// the lock is released before IPC. A replacement cannot redirect this call.
pub(in crate::user::syscall::linux) fn call_service_endpoint_at_epoch_with_deadline(
    service_id: u64,
    epoch: u64,
    request: &[u8],
    class: ServiceIpcClass,
    timeout_ms: u64,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_at_epoch_with_authority(
        service_id,
        epoch,
        request,
        class,
        timeout_ms,
        ReplyAuthority::service_default(service_id),
    )
}

/// An epoch-bound caller with a stricter per-operation reply discipline than
/// its service default. Both transports use the same captured endpoint and the
/// same absolute IPC deadline inside the common transport chooser.
pub(in crate::user::syscall::linux) fn call_service_endpoint_at_epoch_with_authority(
    service_id: u64,
    epoch: u64,
    request: &[u8],
    class: ServiceIpcClass,
    timeout_ms: u64,
    authority: ReplyAuthority,
) -> Result<Vec<u8>, i64> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let endpoint = match service_publication_words(index)
        .read_stable(SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS)
    {
        Some(raw) => {
            if epoch == 0 || raw.epoch != epoch || raw.endpoint == 0 {
                return Err(LINUX_ESTALE);
            }
            KernelEndpointHandle::from_raw(raw.endpoint)
        }
        None => {
            let _publication = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
            // ORDERING: the writer lock serializes the epoch/endpoint pair;
            // Acquire reads match their Release publication.
            let published_epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
            let raw = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
            if epoch == 0 || epoch != published_epoch || raw == 0 {
                return Err(LINUX_ESTALE);
            }
            KernelEndpointHandle::from_raw(raw)
        }
    };
    call_bound_service_endpoint_with_timeout(
        service_id,
        endpoint,
        request,
        class.cap_timeout_ms(timeout_ms),
        authority,
        true,
    )
}

fn call_bound_service_endpoint_with_timeout(
    service_id: u64,
    endpoint: KernelEndpointHandle,
    request: &[u8],
    timeout_ms: u64,
    authority: ReplyAuthority,
    log_slow: bool,
) -> Result<Vec<u8>, i64> {
    let start_ticks = log_slow.then(crate::arch::rtc::ticks);
    // One absolute end for the whole call, fixed before transport selection so
    // neither the rendezvous attempt nor its queued fallback renews it.
    let reply_deadline = service_reply_deadline_for_service(service_id, request, timeout_ms);
    if vfs_detached_library_deadline_ns(service_id, request).is_none()
        && let Some(response) =
            try_service_rendezvous_call(authority, endpoint, request, reply_deadline, timeout_ms)?
    {
        if let Some(start) = start_ticks {
            let reply_ticks = crate::arch::rtc::ticks();
            log_slow_service_ipc_call(
                "service",
                service_id,
                endpoint.raw(),
                "rendezvous",
                request,
                start,
                start,
                reply_ticks,
                reply_ticks,
                response.len(),
            );
        }
        return Ok(response);
    }
    let reply = enqueue_call_and_wake(endpoint, request, reply_deadline)?;
    #[cfg(rustos_ipc_phase_profile)]
    diagnostics::tag_queued_service_call(reply, service_id, request);
    let send_ticks = log_slow.then(crate::arch::rtc::ticks);
    let response = wait_for_service_reply_with_deadline_at(reply, reply_deadline, timeout_ms)?;
    if let (Some(start), Some(send)) = (start_ticks, send_ticks) {
        let reply_ticks = crate::arch::rtc::ticks();
        log_slow_service_ipc_call(
            "service",
            service_id,
            endpoint.raw(),
            "queued",
            request,
            start,
            send,
            reply_ticks,
            reply_ticks,
            response.len(),
        );
    }
    Ok(response)
}

/// Who may complete the reply of one service call, chosen at the call site.
///
/// A rendezvous (direct-switch) frame is pinned to the exact receiving task, so
/// only a request the receiver answers on that same thread may use it. The
/// queued transport lets any thread of the receiving process reply, and a
/// caller timeout cancels the reply capability so a late reply fails typed.
/// The choice is per call: one service answers SHORT operations on the receive
/// thread and hands SLOW operations to executors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::linux) enum ReplyAuthority {
    /// The receiving thread replies. Eligible for the rendezvous transport.
    ReceiveThread,
    /// Any thread of the service process may reply. Never uses the rendezvous
    /// transport, so the receiver can hand the reply capability to a worker.
    Detachable,
}

impl ReplyAuthority {
    /// Authority for a call site that did not choose: the service's audited
    /// receive-loop discipline. A service not on the list keeps the queued
    /// transport.
    pub(in crate::user::syscall::linux) const fn service_default(service_id: u64) -> Self {
        if service_replies_on_receive_thread(service_id) {
            Self::ReceiveThread
        } else {
            Self::Detachable
        }
    }

    pub(in crate::user::syscall::linux) const fn admits_rendezvous(self) -> bool {
        matches!(self, Self::ReceiveThread)
    }
}

/// Whether a Ring 3 `SYS_RUSTOS_IPC_CALL` / `SYS_RUSTOS_IPC_REGISTER_CALL`
/// targeting `service_id` is guaranteed to reply from its exact receive thread
/// and therefore may use the task-pinned fast rendezvous frame.
pub(in crate::user::syscall::linux) fn user_service_call_admits_rendezvous(
    service_id: u64,
    request: &[u8],
) -> bool {
    if !service_replies_on_receive_thread(service_id) {
        return false;
    }
    if service_id == linux_abi::IPC_SERVICE_VFSD {
        if vfs_detached_library_deadline_ns(service_id, request).is_some() {
            return false;
        }
        if request.len() >= 4 {
            let op = u16::from_le_bytes([request[2], request[3]]);
            if matches!(
                op,
                rustos_user_abi::syscall::VFS_IPC_OP_FSYNC
                    | rustos_user_abi::syscall::VFS_IPC_OP_PREAD64
            ) {
                return false;
            }
        }
    }
    true
}

/// Services whose receive loops reply from the thread that received the
/// request. A rendezvous frame is pinned to that exact receiver task: a reply
/// from any other thread of the service is `PermissionDenied`, where the queued
/// transport accepts any thread of the receiving process. Only services
/// audited to reply on their receive thread are admitted:
/// - `LINUX_SYSCALLD`, `NETD`, `DEVMGRD`, and `SESSIOND` detach specific
///   operations to worker pools/waiters and therefore choose `ReplyAuthority`
///   per call.
/// - `PAGERD` replies inline on its receive thread, but blocks in
///   `pager_rendezvous::fault_wait` rather than on its generic endpoint.
/// - `INITD` owns only a notification endpoint.
pub(in crate::user::syscall::linux) const fn service_replies_on_receive_thread(service_id: u64) -> bool {
    matches!(
        service_id,
        linux_abi::IPC_SERVICE_VFSD
            | linux_abi::IPC_SERVICE_LOADERD
            | linux_abi::IPC_SERVICE_STORAGED
            | linux_abi::IPC_SERVICE_INPUTD
            | linux_abi::IPC_SERVICE_ROOTD
            | linux_abi::IPC_SERVICE_UISERVER
    )
}

/// Whether a byte-only service call may use the rendezvous transport.
///
/// The queued transport allocates a request message, wakes the receiver through
/// the ordinary wake path (an IPI to its last CPU, which is usually halted),
/// and wakes the caller back the same way. The rendezvous transport binds the
/// request to the exact parked receiver and switches to it on the caller's CPU,
/// and the reply switches back at the server's next boundary. It needs a
/// non-empty request that fits the fast frame, and a caller that holds no raw
/// lock: the queued path returns `ENOSPC` for that, the rendezvous commit
/// would panic, so such a caller must reach the queued path's refusal.
pub(in crate::user::syscall::linux) const fn service_rendezvous_shape_admits(
    request_len: usize,
    preemption_disabled: bool,
    held_spin_lock_depth: usize,
) -> bool {
    request_len != 0
        && request_len <= kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES
        && !preemption_disabled
        && held_spin_lock_depth == 0
}

/// Tries the byte-only rendezvous transport for a kernel-originated service
/// call from a user task. `Ok(None)` means nothing was published and the caller
/// must use the queued transport with the same deadline: no parked receiver at
/// the front of an otherwise idle endpoint, a receive buffer smaller than the
/// request, or a refused scheduler handoff.
///
/// Every service reply is bounded by the maximum inline message, so the
/// response capacity is that maximum rather than a per-service guess; a larger
/// reply would have been refused by the queued transport as well.
pub(in crate::user::syscall::linux) fn try_service_rendezvous_call(
    authority: ReplyAuthority,
    endpoint: KernelEndpointHandle,
    request: &[u8],
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<Option<Vec<u8>>, i64> {
    if !authority.admits_rendezvous() {
        return Ok(None);
    }
    if !service_rendezvous_shape_admits(
        request.len(),
        nucleus_core::util::lockdep::preemption_disabled(),
        nucleus_core::util::lockdep::held_spin_lock_depth(),
    ) {
        return Ok(None);
    }
    try_service_rendezvous_call_with_handles(
        authority,
        endpoint,
        request,
        0,
        deadline_at,
        timeout_ms,
    )
    .map(|result| result.map(|(response, _handles)| response))
}

fn try_service_rendezvous_call_with_handles(
    authority: ReplyAuthority,
    endpoint: KernelEndpointHandle,
    request: &[u8],
    handle_capacity: usize,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<Option<(Vec<u8>, Vec<KernelTransferredHandle>)>, i64> {
    if !authority.admits_rendezvous() {
        return Ok(None);
    }
    if !service_rendezvous_shape_admits(
        request.len(),
        nucleus_core::util::lockdep::preemption_disabled(),
        nucleus_core::util::lockdep::held_spin_lock_depth(),
    ) {
        return Ok(None);
    }
    // Kernel tasks have no user identity; only a user task's syscall context
    // owns the scheduling-context custody the rendezvous commit requires.
    let Some((caller_process_id, caller_task_id)) = multitask::current_user_log_ids() else {
        return Ok(None);
    };
    note_fast_ipc(IpcFastCounter::AdmissionAttempt);
    match try_fast_ipc_call_bytes::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
        endpoint,
        caller_process_id,
        caller_task_id,
        FastBytes::Borrowed(request),
        kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES,
        handle_capacity,
        deadline_at,
        None,
    ) {
        Ok(Some(mut response)) => {
            let handles = core::mem::take(&mut response.handles);
            Ok(Some((response.into_vec(), handles)))
        }
        Ok(None) => {
            note_fast_ipc(IpcFastCounter::AdmissionFallback);
            Ok(None)
        }
        Err(errno) => {
            if errno == LINUX_ETIMEDOUT {
                // Same attribution the queued wait records for a missed deadline.
                // ORDERING: Relaxed is exact; diagnostics only.
                let total = SERVICE_REPLY_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
                if total <= EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES || total.is_power_of_two() {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "ipc-service-reply-timeout",
                        endpoint.raw(),
                        ((timeout_ms & 0xffff_ffff) << 32) | errno.unsigned_abs(),
                    );
                }
            }
            Err(errno)
        }
    }
}

pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries(
    service_id: u64,
    request: &[u8],
    handle_capacity: usize,
) -> Result<(Vec<u8>, Vec<multitask::TransferredHandleEntry>), i64> {
    call_service_endpoint_with_received_entries_with_timeout(
        service_id,
        request,
        handle_capacity,
        ServiceIpcClass::BulkData.timeout_ms(),
    )
}

/// Calls one service endpoint and takes no more than `handle_capacity`
/// descriptors under the same class and wire deadline as its byte reply.
///
/// A transfer-registry failure cannot strand a timely reply descriptor: the
/// still-owned descriptor vector is explicitly returned to the deferred-drop
/// owner before this function reports its errno.
pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries_with_timeout(
    service_id: u64,
    request: &[u8],
    handle_capacity: usize,
    timeout_ms: u64,
) -> Result<(Vec<u8>, Vec<multitask::TransferredHandleEntry>), i64> {
    let reply_deadline = service_reply_deadline_for_service(service_id, request, timeout_ms);
    call_service_endpoint_with_received_entries_until(
        service_id,
        request,
        handle_capacity,
        reply_deadline,
    )
}

/// Performs the descriptor-bearing call against one precomputed absolute end.
/// Callers that publish a resource after decoding retain this same tick for
/// their final publication decision instead of refreshing a relative timeout.
pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries_until(
    service_id: u64,
    request: &[u8],
    handle_capacity: usize,
    reply_deadline: Deadline,
) -> Result<(Vec<u8>, Vec<multitask::TransferredHandleEntry>), i64> {
    call_service_endpoint_with_received_entries_until_with_authority(
        service_id,
        request,
        handle_capacity,
        reply_deadline,
        ReplyAuthority::Detachable,
    )
}

/// Descriptor-bearing service call with explicit per-call `ReplyAuthority`.
/// Only callers whose receiver binds descriptors through
/// `bind_prepared_reply_handles_for_process` on its receive thread may pass
/// `ReceiveThread`; fallback keeps the exact `reply_deadline`.
pub(in crate::user::syscall::linux) fn call_service_endpoint_with_received_entries_until_with_authority(
    service_id: u64,
    request: &[u8],
    handle_capacity: usize,
    reply_deadline: Deadline,
    authority: ReplyAuthority,
) -> Result<(Vec<u8>, Vec<multitask::TransferredHandleEntry>), i64> {
    let endpoint = service_endpoint(service_id).ok_or(LINUX_ENOSYS)?;
    let start_ticks = crate::arch::rtc::ticks();
    if nucleus_core::util::lockdep::preemption_disabled()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return Err(LINUX_ENOSPC);
    }
    // A queued CLOSE waiting for a turn signals producer pressure. Fall back
    // to the ordinary receiver wake, never wait for cleanup on the caller.
    let handoff = service_id != linux_abi::IPC_SERVICE_NETD
        || service_ops::vfs_socket::netd_release_lane_clear();
    if handoff
        && let Some((response, descriptors)) = try_service_rendezvous_call_with_handles(
            authority,
            endpoint,
            request,
            handle_capacity,
            reply_deadline,
            ServiceIpcClass::StateMutation.timeout_ms(),
        )?
    {
        let reply_ticks = crate::arch::rtc::ticks();
        let entries = match take_transfer_entries(descriptors.as_slice()) {
            Ok(entries) => entries,
            Err(errno) => {
                drop_transfer_descriptors(descriptors.as_slice());
                return Err(errno);
            }
        };
        log_slow_service_ipc_call(
            "service-handles",
            service_id,
            endpoint.raw(),
            "rendezvous",
            request,
            start_ticks,
            start_ticks,
            reply_ticks,
            crate::arch::rtc::ticks(),
            response.len(),
        );
        return Ok((response, entries));
    }
    let payload = kernel_ipc_runtime::api::EndpointPayload::try_from_slice(request)
        .map_err(ipc_error_to_linux_errno)?;
    let queued_handoff = service_id == linux_abi::IPC_SERVICE_NETD && handoff;
    let QueuedReply { response, handles: descriptors, send_ticks } = call_queued_and_wait_payload(
        endpoint, payload, &[], handle_capacity, reply_deadline,
        QueuedOrigin::ServiceTransfer { service_id, request, handoff: queued_handoff },
    )?;
    let response = response.into_vec();
    let reply_ticks = crate::arch::rtc::ticks();
    let entries = match take_transfer_entries(descriptors.as_slice()) {
        Ok(entries) => entries,
        Err(errno) => {
            drop_transfer_descriptors(descriptors.as_slice());
            return Err(errno);
        }
    };
    log_slow_service_ipc_call(
        "service-handles",
        service_id,
        endpoint.raw(),
        "queued",
        request,
        start_ticks,
        send_ticks,
        reply_ticks,
        crate::arch::rtc::ticks(),
        response.len(),
    );
    Ok((response, entries))
}

/// Calls `netd` with an explicit per-call `ReplyAuthority`. Keeps
/// `call_service_endpoint_with_timeout` private to `ipc_ops.rs`.
pub(in crate::user::syscall::linux) fn call_netd_endpoint_with_authority(
    request: &[u8],
    class: ServiceIpcClass,
    requested_timeout_ms: Option<u64>,
    authority: ReplyAuthority,
) -> Result<Vec<u8>, i64> {
    let timeout_ms = match requested_timeout_ms {
        Some(ms) => class.cap_timeout_ms(ms),
        None => class.timeout_ms(),
    };
    call_service_endpoint_with_authority(
        linux_abi::IPC_SERVICE_NETD,
        request,
        timeout_ms,
        authority,
        true,
    )
}

/// Calls `netd` at an exact captured publication epoch with explicit
/// `ReplyAuthority`.
pub(in crate::user::syscall::linux) fn call_netd_endpoint_at_epoch_with_authority(
    epoch: u64,
    request: &[u8],
    class: ServiceIpcClass,
    timeout_ms: u64,
    authority: ReplyAuthority,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_at_epoch_with_authority(
        linux_abi::IPC_SERVICE_NETD,
        epoch,
        request,
        class,
        timeout_ms,
        authority,
    )
}

/// Attempts a 16-byte `VirtualTable` compact rendezvous call to `netd`.
/// `Ok(None)` means no parked netd receiver or table saturation; the caller
/// must fall back cleanly to the standard staged `NetdIpcRequest` path.
pub(in crate::user::syscall::linux) fn try_netd_compact_call(
    request: &rustos_user_abi::syscall::NetdCompactRequest,
    class: ServiceIpcClass,
    requested_timeout_ms: Option<u64>,
) -> Result<Option<rustos_user_abi::syscall::NetdCompactResponse>, i64> {
    if !service_rendezvous_shape_admits(
        rustos_user_abi::syscall::IPC_REGISTER_BYTES,
        nucleus_core::util::lockdep::preemption_disabled(),
        nucleus_core::util::lockdep::held_spin_lock_depth(),
    ) {
        return Ok(None);
    }
    let Some((caller_process_id, caller_task_id)) = multitask::current_user_log_ids() else {
        return Ok(None);
    };
    let endpoint = service_endpoint(linux_abi::IPC_SERVICE_NETD).ok_or(LINUX_ENOSYS)?;
    let req_bytes = request.to_bytes();
    let timeout_ms = match requested_timeout_ms {
        Some(ms) => class.cap_timeout_ms(ms),
        None => class.timeout_ms(),
    };
    let deadline = service_reply_deadline_for_service(
        linux_abi::IPC_SERVICE_NETD,
        &req_bytes,
        timeout_ms,
    );
    note_fast_ipc(IpcFastCounter::AdmissionAttempt);
    match try_fast_ipc_call_bytes::<{ rustos_user_abi::syscall::IPC_REGISTER_BYTES }>(
        endpoint,
        caller_process_id,
        caller_task_id,
        FastBytes::Borrowed(&req_bytes),
        rustos_user_abi::syscall::IPC_REGISTER_BYTES,
        0,
        deadline,
        None,
    ) {
        Ok(Some(response)) => {
            let decoded = rustos_user_abi::syscall::NetdCompactResponse::from_bytes(response.data())
                .ok_or(LINUX_EINVAL)?;
            Ok(Some(decoded))
        }
        Ok(None) => {
            note_fast_ipc(IpcFastCounter::AdmissionFallback);
            Ok(None)
        }
        Err(errno) => {
            if errno == LINUX_ETIMEDOUT {
                let total = SERVICE_REPLY_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
                if total <= EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES || total.is_power_of_two() {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "ipc-service-reply-timeout",
                        endpoint.raw(),
                        ((timeout_ms & 0xffff_ffff) << 32) | errno.unsigned_abs(),
                    );
                }
            }
            Err(errno)
        }
    }
}
