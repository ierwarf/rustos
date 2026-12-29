//! Common service IPC over the opt-in fastcall boundary, without libc.
//! Exact short shapes use registers; other messages/deadlines/handles retain
//! the original buffer handlers in the same syscall, never a post-commit retry.

mod fastcall;

use alloc::{format, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use rustos_user_abi::syscall::{
    IPC_ABI_VERSION, IpcReplyRecvResultKind, IpcReplyRecvWithSenderArgs,
    IpcRecvWithHandlesAndSenderArgs, IpcReplyRecvWithHandlesAndSenderArgs,
    SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER, SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER,
    ProductExecutableSnapshotEvidence, RustosIpcValidateServiceOwnerArgs, SYS_RUSTOS_DEBUG_PRINT,
    SYS_RUSTOS_IPC_CALL, SYS_RUSTOS_IPC_CALL_BOUNDED, SYS_RUSTOS_IPC_ENDPOINT_CREATE,
    SYS_RUSTOS_IPC_ENDPOINT_NOTIFY, SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW,
    SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, SYS_RUSTOS_IPC_RECV_WITH_SENDER,
    SYS_RUSTOS_IPC_REGISTER_LINUX_SYSCALL_ENDPOINT, SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT,
    SYS_RUSTOS_IPC_REPLY, SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER,
    SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER, SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER,
    SYS_RUSTOS_PRODUCT_EXECUTABLE_SNAPSHOT_EVIDENCE, SYS_RUSTOS_PRODUCT_MILESTONE,
};

use crate::syscall::{syscall0, syscall1, syscall2, syscall3, syscall5, syscall6};

const EARLY_REPLY_FAILURE_SAMPLES: u64 = 4;
static DEBUG_OUTPUT_ABANDONED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Diagnostic suffixes abandoned after bounded transport retries. This is not
/// kernel admission loss: rejected bytes remain owned by the userspace writer.
pub fn debug_output_abandoned_bytes() -> u64 {
    DEBUG_OUTPUT_ABANDONED_BYTES.load(Ordering::Relaxed)
}

/// Lifetime-bounded reporting for replies whose caller has already cancelled
/// or retired its one-shot capability.
///
/// A failure remains observable immediately, but a cancellation storm cannot
/// turn the synchronous debug port into a second workload.  Each independent
/// service lane emits the first four failures and then only power-of-two
/// cumulative totals: at most 68 records even if its counter reaches `u64::MAX`.
pub struct ReplyFailureDiagnostics {
    total: AtomicU64,
}

impl ReplyFailureDiagnostics {
    pub const fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
        }
    }

    pub fn record(&self, service: &str, operation: &str, errno: i64) {
        let total = self
            .total
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_or(u64::MAX, |previous| previous + 1);
        if reply_failure_diagnostic_due(total) {
            debug_line(&format!(
                "{service}: {operation} reply failed errno={errno} total={total}"
            ));
        }
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Acquire)
    }
}

impl Default for ReplyFailureDiagnostics {
    fn default() -> Self {
        Self::new()
    }
}

fn reply_failure_diagnostic_due(total: u64) -> bool {
    total <= EARLY_REPLY_FAILURE_SAMPLES || total.is_power_of_two()
}

#[inline]
pub fn endpoint_create() -> i64 {
    unsafe { syscall0(SYS_RUSTOS_IPC_ENDPOINT_CREATE) }
}

/// Declare the largest receive image and handle capacity before publication.
/// Byte-only services choose zero handles; generic endpoints remain unchanged.
#[inline]
pub fn endpoint_create_with_limits(max_request_bytes: u64, max_request_handles: u64) -> i64 {
    unsafe { syscall2(rustos_user_abi::syscall::SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS, max_request_bytes, max_request_handles) }
}

#[inline]
pub fn register_linux_syscall_endpoint(endpoint: u64) -> i64 {
    unsafe { syscall1(SYS_RUSTOS_IPC_REGISTER_LINUX_SYSCALL_ENDPOINT, endpoint) }
}

#[inline]
pub fn register_service_endpoint(service_id: u64, endpoint: u64) -> i64 {
    unsafe {
        syscall2(
            SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT,
            service_id,
            endpoint,
        )
    }
}

#[inline]
pub fn lookup_service_endpoint(service_id: u64) -> i64 {
    unsafe { syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, service_id) }
}

/// Block in the kernel until some process publishes `service_id`, then return
/// its endpoint (granted to the caller), or `-ETIMEDOUT` after `timeout_ms`.
/// Registration ends the wait; nothing here polls the registry.
#[inline]
pub fn wait_any_service_endpoint(service_id: u64, timeout_ms: u64) -> i64 {
    let args = rustos_user_abi::syscall::RustosIpcWaitServiceEndpointArgs {
        abi_version: rustos_user_abi::syscall::IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION,
        flags: rustos_user_abi::syscall::IPC_WAIT_SERVICE_ENDPOINT_FLAG_ANY_OWNER,
        service_id,
        expected_pid: 0,
        timeout_ms,
        ..rustos_user_abi::syscall::RustosIpcWaitServiceEndpointArgs::default()
    };
    unsafe {
        syscall1(
            rustos_user_abi::syscall::SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT,
            (&args as *const rustos_user_abi::syscall::RustosIpcWaitServiceEndpointArgs) as u64,
        )
    }
}

/// Park on a notify-only endpoint until it is notified or `timeout_ms` passes.
/// The kernel reports both as `EAGAIN` and the latch is consumed either way, so
/// the result is not interpreted: the caller re-reads the state it waits on.
#[inline]
pub fn park_on_notify(endpoint: u64, timeout_ms: u64) {
    let mut unused = 0_u8;
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let args = rustos_user_abi::syscall::IpcRecvWithSenderArgs {
        endpoint,
        request_capacity: 1,
        request_ptr: (&mut unused as *mut u8) as u64,
        reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
        sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
        sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
    };
    // SAFETY: the argument block and its outputs are private locals that
    // outlive the bounded receive.
    let _ = unsafe {
        syscall2(
            rustos_user_abi::syscall::SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
            (&args as *const rustos_user_abi::syscall::IpcRecvWithSenderArgs) as u64,
            timeout_ms,
        )
    };
}

/// Prove that a kernel-stamped sender PID currently owns `service_id`.
///
/// This is the only accepted shortcut for a delegated service-to-service
/// request whose subject differs from the immediate sender. Callers must not
/// cache a successful result across requests or service restart.
#[inline]
pub fn validate_service_owner(service_id: u64, sender_pid: u64) -> i64 {
    let args = RustosIpcValidateServiceOwnerArgs {
        abi_version: IPC_ABI_VERSION,
        service_id,
        process_id: sender_pid,
        ..RustosIpcValidateServiceOwnerArgs::default()
    };
    unsafe {
        syscall1(
            SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER,
            (&args as *const RustosIpcValidateServiceOwnerArgs) as u64,
        )
    }
}

/// Ends the owner's current or next *bounded* receive on `endpoint` early.
///
/// This is the wake half of a supervisor's single wait point: a worker thread
/// queues its result, then notifies the endpoint the supervisor is parked on.
/// The receive returns `-EAGAIN`, exactly as an expired deadline does, and the
/// supervisor visits its sources. Never blocks, never creates a reply, and
/// repeats coalesce into one wake. `-EPERM` when this process does not own the
/// endpoint; `-EINVAL` for a dead handle.
#[inline]
pub fn notify_endpoint(endpoint: u64) -> i64 {
    unsafe { syscall1(SYS_RUSTOS_IPC_ENDPOINT_NOTIFY, endpoint) }
}

/// Lets the process that owns `service_id` notify `endpoint` (which the caller
/// owns), so a provider can complete a client's wait without being called.
/// Idempotent; `-EPERM` when the caller does not own `endpoint`, `-EINVAL` for a
/// dead handle or an out-of-range service id.
#[inline]
pub fn allow_notify_service(endpoint: u64, service_id: u64) -> i64 {
    unsafe { syscall2(SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW, endpoint, service_id) }
}

/// # Safety
/// Input/output ranges must remain valid for the call and obey the endpoint's
/// one-shot protocol. The reply may alias the request after it has been packed.
#[inline]
pub unsafe fn call(
    endpoint: u64,
    request: *const u8,
    request_len: usize,
    reply: *mut u8,
    reply_capacity: usize,
) -> i64 {
    if let Some(result) =
        unsafe { fastcall::call(endpoint, request, request_len, reply, reply_capacity) }
    {
        return result;
    }
    syscall5(
        SYS_RUSTOS_IPC_CALL,
        endpoint,
        request as u64,
        request_len as u64,
        reply as u64,
        reply_capacity as u64,
    )
}

/// Call one endpoint with an explicit finite deadline. `timeout_ms` must be
/// non-zero and no larger than the kernel's global service ceiling.
#[inline]
pub unsafe fn call_bounded(
    endpoint: u64,
    request: *const u8,
    request_len: usize,
    reply: *mut u8,
    reply_capacity: usize,
    timeout_ms: u64,
) -> i64 {
    syscall6(
        SYS_RUSTOS_IPC_CALL_BOUNDED,
        endpoint,
        request as u64,
        request_len as u64,
        reply as u64,
        reply_capacity as u64,
        timeout_ms,
    )
}

/// Receive one request together with the kernel-stamped sender identity.
/// Policy services must use this form whenever request fields claim a PID/TID.
///
/// # Safety
/// The receive range and three disjoint output words must remain writable
/// throughout the call; the sender identity is kernel-authenticated.
#[inline]
pub unsafe fn recv_with_sender(
    endpoint: u64,
    request_buf: *mut u8,
    request_capacity: usize,
    reply_cap_out: *mut u64,
    sender_pid_out: *mut u64,
    sender_tid_out: *mut u64,
) -> i64 {
    if let Some(result) = unsafe {
        fastcall::receive(
            endpoint,
            request_buf,
            request_capacity,
            reply_cap_out,
            sender_pid_out,
            sender_tid_out,
        )
    } {
        return result;
    }
    let ret = syscall6(
        SYS_RUSTOS_IPC_RECV_WITH_SENDER,
        endpoint,
        request_buf as u64,
        request_capacity as u64,
        reply_cap_out as u64,
        sender_pid_out as u64,
        sender_tid_out as u64,
    );
    if ret >= 0 {
        crate::kcov::reset_local();
    }
    ret
}

/// Receive descriptors and the kernel-authenticated sender in one transaction.
/// This explicit form never falls back to a handle-unaware register receive.
///
/// # Safety
/// All outputs named by `args` must remain writable for the blocking call and
/// disjoint from the live argument block. The fd array holds i32 values and its
/// returned count is a u16. On error no descriptor is published.
#[inline]
// SAFETY: callers own the live output buffers described by this raw ABI block.
pub unsafe fn recv_with_handles_and_sender(args: &IpcRecvWithHandlesAndSenderArgs) -> i64 {
    let ret = syscall1(SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER, args as *const _ as u64);
    if ret >= 0 {
        crate::kcov::reset_local();
    }
    ret
}

/// Bounded form of the authenticated handle receive. Expiry returns -EAGAIN.
///
/// # Safety
/// The same output lifetime and disjointness requirements as `recv_with_handles_and_sender` apply.
pub unsafe fn recv_with_handles_and_sender_bounded(args: &IpcRecvWithHandlesAndSenderArgs, timeout_ms: u64) -> i64 {
    let ret = syscall2(rustos_user_abi::syscall::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER_BOUNDED, args as *const _ as u64, timeout_ms);
    if ret >= 0 {
        crate::kcov::reset_local();
    }
    ret
}

/// Commit a byte reply, then receive bytes, descriptors and stamped sender.
/// The result uses the same explicit precommit/postcommit error partition as
/// `reply_recv_with_sender`; a postcommit failure never permits reply retry.
///
/// # Safety
/// Response bytes stay readable, receive outputs stay writable and disjoint,
/// and the ABI argument block stays live for the entire blocking call.
#[inline]
// SAFETY: callers retain the response and every receive output for the call.
pub unsafe fn reply_recv_with_handles_and_sender(args: &IpcReplyRecvWithHandlesAndSenderArgs) -> i64 {
    crate::kcov::flush_to_kernel();
    let ret = syscall1(SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER, args as *const _ as u64);
    if ret >= 0 {
        crate::kcov::reset_local();
    }
    ret
}

/// Receive immediately if a request is queued, otherwise return `-EAGAIN`.
/// Services with an independent event source use this before a capability
/// wait, avoiding a poll timer while still servicing endpoint traffic.
#[inline]
pub unsafe fn try_recv_with_sender(
    endpoint: u64,
    request_buf: *mut u8,
    request_capacity: usize,
    reply_cap_out: *mut u64,
    sender_pid_out: *mut u64,
    sender_tid_out: *mut u64,
) -> i64 {
    let ret = syscall6(
        SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER,
        endpoint,
        request_buf as u64,
        request_capacity as u64,
        reply_cap_out as u64,
        sender_pid_out as u64,
        sender_tid_out as u64,
    );
    if ret >= 0 {
        crate::kcov::reset_local();
    }
    ret
}

/// Send a reply to the caller identified by `reply_cap`.
///
/// # Safety
/// `response` is readable for `response_len` bytes (may be null when empty),
/// and the caller owns the one-shot reply capability.
#[inline]
pub unsafe fn reply(reply_cap: u64, response: *const u8, response_len: usize) -> i64 {
    crate::kcov::flush_to_kernel();
    if let Some(result) = unsafe { fastcall::reply(reply_cap, response, response_len) } {
        return result;
    }
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        response as u64,
        response_len as u64,
    )
}

/// What happened to a reply sent from an executor thread rather than the
/// receiving thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyOutcome {
    /// The caller consumed the reply.
    Delivered,
    /// The reply capability is retired: the caller's deadline expired and the
    /// kernel cancelled it, the caller or its endpoint exited, or the
    /// capability was already completed. Not an error: drop the response. A
    /// mutation the executor already committed is `Unknown` to its caller,
    /// who must query the same identity.
    CallerGone,
    /// Any other refusal (for example `-EPERM` for a rendezvous frame pinned
    /// to the receiving task, which a `Detachable` call never uses). A caller
    /// that sees this has a wiring bug, not a lost reply.
    Refused(i64),
}

/// Maps the raw `SYS_RUSTOS_IPC_REPLY` result onto [`ReplyOutcome`]. The
/// kernel reports a retired reply object as `-EINVAL` (invalid handle) and a
/// gone caller or endpoint as `-EPIPE`.
pub const fn classify_reply_result(result: i64) -> ReplyOutcome {
    const EINVAL: i64 = 22;
    const EPIPE: i64 = 32;
    if result >= 0 {
        ReplyOutcome::Delivered
    } else if result == -EINVAL || result == -EPIPE {
        ReplyOutcome::CallerGone
    } else {
        ReplyOutcome::Refused(result)
    }
}

/// Sends exactly one reply to a request that another thread of this process
/// received (its call used `ReplyAuthority::Detachable`, so the kernel queued
/// it and any thread of the process may complete it). The capability is
/// one-shot: whatever the outcome, the caller must not reply again.
///
/// # Safety
/// `response` is readable for `response_len` bytes (may be null when empty)
/// and the caller owns the one-shot reply capability.
#[inline]
pub unsafe fn reply_detached(reply_cap: u64, response: *const u8, response_len: usize) -> ReplyOutcome {
    classify_reply_result(unsafe { reply(reply_cap, response, response_len) })
}

/// Completes a detached one-shot reply capability and logs only unexpected
/// refusals (a departed caller is normal under cancellation or timeout).
///
/// # Safety
/// Same contract as [`reply_detached`].
pub unsafe fn reply_detached_logged(
    reply_cap: u64,
    response: *const u8,
    response_len: usize,
    refused_message: &str,
) -> ReplyOutcome {
    // SAFETY: caller upholds `reply_detached` contract.
    let outcome = unsafe { reply_detached(reply_cap, response, response_len) };
    if matches!(outcome, ReplyOutcome::Refused(_)) {
        debug_line(refused_message);
    }
    outcome
}

/// Complete `reply_cap` and enter the next authenticated receive without an
/// intermediate return to ring3.
///
/// A non-negative result is the next request length.  An ordinary negative
/// errno means the reply was not consumed.  Use
/// [`reply_recv_committed_errno`] to identify a receive failure after the
/// reply commit; the old reply capability must never be retried in that case.
///
/// # Safety
/// The response and request ranges remain live and disjoint; the three output
/// words remain exclusively writable and the caller owns `reply_cap`.
#[inline]
pub unsafe fn reply_recv_with_sender(
    endpoint: u64,
    reply_cap: u64,
    response: *const u8,
    response_len: usize,
    request_buf: *mut u8,
    request_capacity: usize,
    next_reply_cap_out: *mut u64,
    sender_pid_out: *mut u64,
    sender_tid_out: *mut u64,
) -> i64 {
    if let Some(result) = unsafe {
        fastcall::reply_receive(
            endpoint,
            reply_cap,
            response,
            response_len,
            request_buf,
            request_capacity,
            next_reply_cap_out,
            sender_pid_out,
            sender_tid_out,
        )
    } {
        return result;
    }
    let args = IpcReplyRecvWithSenderArgs {
        abi_version: IPC_ABI_VERSION,
        endpoint,
        reply_cap,
        response_ptr: response as u64,
        response_len: response_len as u64,
        request_ptr: request_buf as u64,
        request_capacity: request_capacity as u64,
        next_reply_cap_ptr: next_reply_cap_out as u64,
        sender_pid_ptr: sender_pid_out as u64,
        sender_tid_ptr: sender_tid_out as u64,
        ..IpcReplyRecvWithSenderArgs::default()
    };
    crate::kcov::flush_to_kernel();
    let ret = syscall1(
        SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER,
        (&args as *const IpcReplyRecvWithSenderArgs) as u64,
    );
    if ret >= 0 {
        crate::kcov::reset_local();
    }
    ret
}

static REPLY_THEN_RECV_ABANDONED_COUNT: AtomicU64 = AtomicU64::new(0);
static REPLY_THEN_RECV_FAILURE_COUNT: AtomicU64 = AtomicU64::new(0);

fn next_diagnostic_due(counter: &AtomicU64) -> bool {
    let total = counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            value.checked_add(1)
        })
        .map_or(u64::MAX, |previous| previous + 1);
    reply_failure_diagnostic_due(total)
}

#[inline]
const fn is_abandoned_reply_errno(errno: i64) -> bool {
    // EINVAL (22): caller retired/cancelled its one-shot reply capability.
    // EPIPE (32): peer closed before reply publication.
    matches!(errno, 22 | 32)
}

fn reply_then_recv_with(
    do_reply_recv: impl FnOnce() -> i64,
    do_reply: impl FnOnce() -> i64,
    mut on_failure: impl FnMut(&'static str),
    abandoned_counter: &AtomicU64,
    failure_counter: &AtomicU64,
) -> i64 {
    let result = do_reply_recv();
    match reply_recv_result_kind(result) {
        IpcReplyRecvResultKind::Success => {}
        IpcReplyRecvResultKind::PostCommitError(_) => {
            if next_diagnostic_due(failure_counter) {
                on_failure("reply-recv receive failed");
            }
        }
        IpcReplyRecvResultKind::PreCommitError(pre_errno) => {
            // Only the pre-commit partition reaches here, so the old capability
            // and the immutable response are live for at most one standalone
            // reply try. If the caller already died or timed out, both the
            // fused call and standalone reply reject the capability with
            // EINVAL/EPIPE: classify that as an abandoned caller instead of a
            // recovery failure, and rate-limit the diagnostic.
            let recovery = do_reply();
            if recovery >= 0 {
                if next_diagnostic_due(failure_counter) {
                    on_failure("reply-recv receive preflight failed");
                }
            } else {
                let recovery_errno = recovery.checked_neg().unwrap_or(i64::MAX);
                if is_abandoned_reply_errno(pre_errno) && is_abandoned_reply_errno(recovery_errno) {
                    if next_diagnostic_due(abandoned_counter) {
                        on_failure("reply-recv abandoned caller");
                    }
                } else if next_diagnostic_due(failure_counter) {
                    on_failure("reply-recv reply failed");
                    on_failure("reply-recv recovery failed");
                }
            }
        }
        IpcReplyRecvResultKind::Invalid => {
            panic!("invalid reply-recv result outside native ABI partition")
        }
    }
    result
}

/// One turn of a single-endpoint service loop: reply to `reply_cap` and receive
/// the next request in a single syscall.
///
/// Returns the next request length, or a negative value when no request was
/// received (the caller then falls back to a plain receive). The reply is
/// retried once through the plain reply path only when the fused call proved it
/// did not consume the capability; a failure after the reply committed is never
/// retried. A result outside the native partition is a protocol violation.
///
/// # Safety
/// `response` and `request_buf` must stay live and disjoint for the call, and
/// every output pointer must be exclusively borrowed by the caller.
#[inline]
pub unsafe fn reply_then_recv(
    endpoint: u64,
    reply_cap: u64,
    response: *const u8,
    response_len: usize,
    request_buf: *mut u8,
    request_capacity: usize,
    next_reply_cap_out: *mut u64,
    sender_pid_out: *mut u64,
    sender_tid_out: *mut u64,
    on_failure: fn(&'static str),
) -> i64 {
    reply_then_recv_with(
        || unsafe {
            reply_recv_with_sender(
                endpoint,
                reply_cap,
                response,
                response_len,
                request_buf,
                request_capacity,
                next_reply_cap_out,
                sender_pid_out,
                sender_tid_out,
            )
        },
        || unsafe { reply(reply_cap, response, response_len) },
        on_failure,
        &REPLY_THEN_RECV_ABANDONED_COUNT,
        &REPLY_THEN_RECV_FAILURE_COUNT,
    )
}

/// Fused byte reply followed by handle-aware receive with stamped sender identity.
///
/// # Safety
/// Same lifetime and disjointness requirements as `reply_then_recv`, plus `recv_fds_ptr`
/// and `recv_fd_count_ptr` must remain valid and writable.
#[inline]
#[allow(clippy::too_many_arguments)]
pub unsafe fn reply_then_recv_with_handles(
    endpoint: u64,
    reply_cap: u64,
    response: *const u8,
    response_len: usize,
    request_buf: *mut u8,
    request_capacity: usize,
    next_reply_cap_out: *mut u64,
    sender_pid_out: *mut u64,
    sender_tid_out: *mut u64,
    recv_fds_ptr: *mut i32,
    recv_fd_count_ptr: *mut u16,
    recv_fd_capacity: u16,
    on_failure: fn(&'static str),
) -> i64 {
    let args = IpcReplyRecvWithHandlesAndSenderArgs {
        reply_recv: IpcReplyRecvWithSenderArgs {
            abi_version: IPC_ABI_VERSION,
            flags: 0,
            reserved0: 0,
            reserved1: 0,
            endpoint,
            reply_cap,
            response_ptr: response as u64,
            response_len: response_len as u64,
            request_ptr: request_buf as u64,
            request_capacity: request_capacity as u64,
            next_reply_cap_ptr: next_reply_cap_out as u64,
            sender_pid_ptr: sender_pid_out as u64,
            sender_tid_ptr: sender_tid_out as u64,
        },
        recv_fds_ptr: recv_fds_ptr as u64,
        recv_fd_count_ptr: recv_fd_count_ptr as u64,
        recv_fd_capacity,
        reserved0: 0,
        reserved1: 0,
    };
    reply_then_recv_with(
        || unsafe { reply_recv_with_handles_and_sender(&args) },
        || unsafe { reply(reply_cap, response, response_len) },
        on_failure,
        &REPLY_THEN_RECV_ABANDONED_COUNT,
        &REPLY_THEN_RECV_FAILURE_COUNT,
    )
}

/// Returns the underlying receive errno only when `result` proves that the
/// reply phase committed.  `None` means either success or a pre-commit errno.
#[inline]
pub fn reply_recv_committed_errno(result: i64) -> Option<i64> {
    match reply_recv_result_kind(result) {
        IpcReplyRecvResultKind::PostCommitError(errno) => Some(errno),
        _ => None,
    }
}

/// Classify success, retry-safe pre-commit failure, completed-reply failure,
/// and impossible wire values without collapsing a protocol violation into a
/// retryable result.
#[inline]
pub const fn reply_recv_result_kind(result: i64) -> IpcReplyRecvResultKind {
    rustos_user_abi::syscall::ipc_reply_recv_result_kind(result)
}

/// `debug_line` for a `fn(&'static str)` callback slot (see [`reply_then_recv`]).
pub fn debug_line_static(message: &'static str) {
    debug_line(message);
}

/// Emit a debug line via `SYS_RUSTOS_DEBUG_PRINT`. Always-on; equivalent to
/// the per-service `debug_line()` helpers that previously called
/// `libc::syscall`.
pub fn debug_line(message: &str) {
    // Diagnostics are also emitted from allocation-failure reporting, so a
    // failed framing buffer degrades to two writes instead of aborting.
    let mut line = Vec::new();
    if line.try_reserve_exact(message.len() + 1).is_err() {
        debug_bytes(message.as_bytes());
        debug_bytes(b"\n");
        return;
    }
    line.extend_from_slice(message.as_bytes());
    line.push(b'\n');
    debug_bytes(&line);
}

/// Bounded suffix-only diagnostic output; abandoned bytes are counted.
/// Unlike `debug_line`, preserves caller framing and does not allocate.
pub fn debug_bytes(bytes: &[u8]) {
    let _ = write_debug_bytes_with(
        bytes,
        |remaining| unsafe {
            syscall2(
                SYS_RUSTOS_DEBUG_PRINT,
                remaining.as_ptr() as u64,
                remaining.len() as u64,
            )
        },
        {
            // The sink drains at serial speed, so a bare yield returns before
            // any space exists and the line (often an acceptance marker) is
            // lost. Yield a few times for the common short stall, then sleep.
            let mut attempts = 0_u32;
            move || {
                attempts += 1;
                if attempts <= DEBUG_YIELD_ATTEMPTS {
                    unsafe {
                        syscall0(crate::syscall::SYS_SCHED_YIELD);
                    }
                } else {
                    // timing(backoff): the serial debug sink is full; the retry budget bounds the wait.
                    crate::syscall::sleep_millis(1);
                }
            }
        },
    );
}

/// Yields before a refused diagnostic write starts sleeping 1 ms per retry.
const DEBUG_YIELD_ATTEMPTS: u32 = 4;

fn write_debug_bytes_with(
    bytes: &[u8],
    mut write: impl FnMut(&[u8]) -> i64,
    mut yield_now: impl FnMut(),
) -> usize {
    let mut written = 0;
    let mut refusals = 0;
    while written < bytes.len() {
        let result = write(&bytes[written..]);
        if result > 0 && result as usize <= bytes.len() - written {
            written += result as usize;
            continue;
        }
        if result != -11 || refusals == 64 {
            break;
        }
        refusals += 1;
        // timing(backoff): actual EAGAIN only, at most 64 backoffs per
        // record (4 yields then 1 ms sleeps). Positive progress neither
        // consumes this budget nor sleeps; the remaining byte count bounds it.
        yield_now();
    }
    DEBUG_OUTPUT_ABANDONED_BYTES.fetch_add((bytes.len() - written) as u64, Ordering::Relaxed);
    written
}

/// Emit a fixed-name, kernel-timestamped product acceptance milestone.
///
/// The marker is diagnostic evidence only. It does not grant or transfer any
/// service authority.
#[inline]
pub fn product_milestone(milestone: u64, arg0: u64, arg1: u64) -> i64 {
    unsafe { syscall3(SYS_RUSTOS_PRODUCT_MILESTONE, milestone, arg0, arg1) }
}

/// Ask ring0 to stamp a fully identified DVM executable snapshot witness.
/// The kernel accepts it only from the live Vfsd endpoint and independently
/// supplies the provider identity and endpoint generation.
#[inline]
pub fn product_executable_snapshot_evidence(evidence: &ProductExecutableSnapshotEvidence) -> i64 {
    unsafe {
        syscall1(
            SYS_RUSTOS_PRODUCT_EXECUTABLE_SNAPSHOT_EVIDENCE,
            evidence as *const ProductExecutableSnapshotEvidence as u64,
        )
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_retired_reply_capability_is_a_typed_non_error() {
        use super::{classify_reply_result, ReplyOutcome};
        assert_eq!(classify_reply_result(0), ReplyOutcome::Delivered);
        assert_eq!(classify_reply_result(-22), ReplyOutcome::CallerGone);
        assert_eq!(classify_reply_result(-32), ReplyOutcome::CallerGone);
        // A pinned rendezvous frame answered from the wrong task is a wiring
        // bug, never "the caller went away".
        assert_eq!(classify_reply_result(-1), ReplyOutcome::Refused(-1));
        assert_eq!(classify_reply_result(-14), ReplyOutcome::Refused(-14));
    }

    #[test]
    fn debug_output_retries_only_unaccepted_suffix_and_bounds_backpressure() {
        let mut responses = [2, -11, 3].into_iter();
        let mut offsets = alloc::vec::Vec::new();
        let mut yields = 0;
        let written = super::write_debug_bytes_with(
            b"hello",
            |remaining| {
                offsets.push(remaining.len());
                responses.next().unwrap()
            },
            || yields += 1,
        );
        assert_eq!(written, 5);
        assert_eq!(offsets, [5, 3, 3]);
        assert_eq!(yields, 1);
        let mut refusals = 0;
        assert_eq!(super::write_debug_bytes_with(b"x", |_| -11, || refusals += 1), 0);
        assert_eq!(refusals, 64);
        assert_eq!(super::write_debug_bytes_with(&[0; 128], |_| 1, || panic!("progress does not back off")), 128);
        assert_eq!(
            super::write_debug_bytes_with(
                b"x",
                |_| 2,
                || panic!("invalid result is not retryable")
            ),
            0
        );
    }

    use super::{reply_failure_diagnostic_due, reply_recv_committed_errno, reply_recv_result_kind};
    use rustos_user_abi::syscall::IpcReplyRecvResultKind;

    #[test]
    fn reply_failure_diagnostics_are_lifetime_bounded() {
        for total in 1..=4 {
            assert!(reply_failure_diagnostic_due(total));
        }
        assert!(!reply_failure_diagnostic_due(5));
        assert!(reply_failure_diagnostic_due(8));
        assert!(!reply_failure_diagnostic_due(9));
        assert!(reply_failure_diagnostic_due(1_u64 << 63));
        assert!(!reply_failure_diagnostic_due(u64::MAX));
    }

    #[test]
    fn authenticated_handle_wrappers_do_not_use_handle_unaware_fallbacks() {
        let source = include_str!("ipc.rs").split("#[cfg(test)]").next().unwrap();
        let wrappers = source.split_once("pub unsafe fn recv_with_handles_and_sender(").unwrap().1
            .split_once("pub unsafe fn try_recv_with_sender(").unwrap().0;
        assert!(wrappers.contains("syscall1(SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER"));
        assert!(wrappers.contains("syscall1(SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER"));
        assert!(!wrappers.contains("fastcall::"), "a handle-unaware fallback would lose attached authority");
    }

    #[test]
    fn reply_recv_phase_tag_cannot_alias_linux_errno() {
        assert_eq!(reply_recv_committed_errno(0), None);
        assert_eq!(reply_recv_committed_errno(-1), None);
        assert_eq!(reply_recv_committed_errno(-4095), None);
        assert_eq!(reply_recv_committed_errno(-4096), None);
        assert_eq!(reply_recv_committed_errno(-4097), Some(1));
        assert_eq!(reply_recv_committed_errno(-4221), Some(125));
        assert_eq!(reply_recv_committed_errno(-8191), Some(4095));
        assert_eq!(reply_recv_committed_errno(-8192), None);
        assert_eq!(reply_recv_committed_errno(i64::MIN), None);
        assert_eq!(
            reply_recv_result_kind(-1),
            IpcReplyRecvResultKind::PreCommitError(1)
        );
        assert_eq!(
            reply_recv_result_kind(-4096),
            IpcReplyRecvResultKind::Invalid
        );
    }

    #[test]
    fn reply_then_recv_classifies_abandoned_caller_and_never_retries_post_commit() {
        use alloc::vec::Vec;
        use core::sync::atomic::{AtomicU64, Ordering};
        use rustos_user_abi::syscall::IPC_REPLY_RECV_COMMITTED_ERROR_BASE;

        let mut events = Vec::new();
        let abandoned = AtomicU64::new(0);
        let failures = AtomicU64::new(0);

        // Success: no recovery, no failure diagnostic.
        assert_eq!(
            super::reply_then_recv_with(
                || 16,
                || panic!("success must not invoke standalone reply"),
                |msg| events.push(msg),
                &abandoned,
                &failures,
            ),
            16
        );
        assert!(events.is_empty());

        // PostCommitError: reply already committed; must not retry reply.
        let post_commit = -(IPC_REPLY_RECV_COMMITTED_ERROR_BASE + 14);
        assert_eq!(
            super::reply_then_recv_with(
                || post_commit,
                || panic!("post-commit error must never retry reply"),
                |msg| events.push(msg),
                &abandoned,
                &failures,
            ),
            post_commit
        );
        assert_eq!(events, ["reply-recv receive failed"]);
        events.clear();

        // PreCommitError from receive preflight (e.g. EFAULT): standalone reply succeeds.
        let mut retried = 0;
        assert_eq!(
            super::reply_then_recv_with(
                || -14,
                || {
                    retried += 1;
                    0
                },
                |msg| events.push(msg),
                &abandoned,
                &failures,
            ),
            -14
        );
        assert_eq!(retried, 1);
        assert_eq!(events, ["reply-recv receive preflight failed"]);
        events.clear();

        // PreCommitError(-EINVAL) where standalone reply also returns -EINVAL:
        // caller retired/abandoned the one-shot capability, not a recovery failure.
        for _ in 0..8 {
            assert_eq!(
                super::reply_then_recv_with(
                    || -22,
                    || -22,
                    |msg| events.push(msg),
                    &abandoned,
                    &failures,
                ),
                -22
            );
        }
        assert_eq!(abandoned.load(Ordering::Relaxed), 8);
        assert_eq!(events.len(), 5, "first 4 plus power-of-two sample 8");
        assert!(events.iter().all(|&msg| msg == "reply-recv abandoned caller"));
        events.clear();

        // Genuine recovery failure (e.g. ENOMEM on standalone reply).
        let fresh_failures = AtomicU64::new(0);
        assert_eq!(
            super::reply_then_recv_with(
                || -14,
                || -12,
                |msg| events.push(msg),
                &abandoned,
                &fresh_failures,
            ),
            -14
        );
        assert_eq!(events, ["reply-recv reply failed", "reply-recv recovery failed"]);
    }
}
