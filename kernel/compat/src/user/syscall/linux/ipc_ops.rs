//! RustOS IPC syscall admission and service-publication authority.
//!
//! - **Owner:** Compat owns syscall envelopes and service grants; the IPC
//!   runtime owns object mechanics and `rootd` owns service policy.
//! - **Boundary:** User buffers, endpoint handles, service IDs, attached
//!   handles, and claimed subjects are untrusted.
//! - **Lifecycle:** Register/lookup grants bind one process and endpoint epoch;
//!   call/reply/timeout/revoke remove exact request authority once.
//! - **Concurrency:** Registry mutation uses tracked ordering and never holds a
//!   local policy lock across synchronous service IPC.
//! - **Failure:** Malformed envelopes, foreign owners, capacity, timeout, peer
//!   exit, and stale publication fail without a leaked grant or late revival.
//! - **Forbidden:** No path/name-based capability, infinite service call,
//!   guessed endpoint authority, or re-registration after final exit.
//! - **Evidence:** `ipc-call`, `endpoint-lifecycle`, `root-authority`,
//!   `service-call-authority`, `commercial-envelope`, and
//!   `input-delivery-lifecycle`.
use super::*;

pub(super) use crate::arch::rtc::Deadline;
// Textually before the child modules so they can trace too.
macro_rules! ipc_trace {
    ($($arg:tt)*) => {
        if IPC_TRACE_VERBOSE {
            debug::println_serialized(format_args!($($arg)*));
        }
    };
}

#[path = "ipc_reply_diagnostics.rs"]
mod diagnostics;
mod fast_reply;
#[path = "ipc_call_admission.rs"]
mod ipc_call_admission;
#[path = "ipc_fast_metrics.rs"]
mod ipc_fast_metrics;
#[path = "ipc_reply_recv.rs"]
mod ipc_reply_recv;
mod registers;
pub(super) use registers::{register_net_rx_buffer, retire_unpublished_net_rx_buffers};
pub(in crate::user::syscall) use registers::complete_parked_register_ipc;
pub(super) use registers::ReceiveDestination;
mod reply_wait;
mod handle_receive;
mod service_ownership;
mod subject;

pub(crate) use service_ownership::*;
mod pager_control_request;

mod fast_call;
mod queued_call;
mod receive_ops;
mod reply_and_handles;
mod service_calls;
mod service_endpoints;
mod service_grants;
mod slow_diagnostics;
mod transfer_handles;

pub(super) use fast_call::{
    FastCallResponse, InlineReplyTransport, bounded_ipc_call_timeout_is_valid,
    collect_inline_reply, park_register_net_recv, park_register_recv,
    syscall_linux_rustos_ipc_call, syscall_linux_rustos_ipc_call_bounded, take_inline_reply,
    try_fast_ipc_call_bytes,
};
#[cfg(test)]
pub(super) use fast_call::{copy_inline_reply, observe_inline_reply};
pub(super) use queued_call::{
    EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES, SERVICE_REPLY_TIMEOUTS, enqueue_call_and_wake,
    QueuedOrigin, QueuedReply, call_queued_and_wait_payload, reply_deadline_expired,
    service_ipc_deadline_after, service_reply_deadline_for_authorized_service,
    service_reply_deadline_for_service, take_pending_pager_control_request,
    vfs_detached_library_deadline_ns, wait_for_service_reply_with_deadline_at,
};
#[cfg(test)]
pub(super) use queued_call::{bounded_netd_reply_deadline, netd_deadline_from_request};
pub(super) use receive_ops::{
    KernelNotifyEndpointGuard, NotifyWaitOutcome, prepare_recv_buffers,
    prepare_recv_with_sender_retained, read_retained_user_struct_as, recv_with_sender_blocking_prepared_inner,
    syscall_linux_rustos_ipc_recv, syscall_linux_rustos_ipc_recv_with_sender,
    syscall_linux_rustos_ipc_recv_with_sender_bounded, syscall_linux_rustos_ipc_try_recv,
    syscall_linux_rustos_ipc_try_recv_with_sender, wait_for_endpoint_notify_until,
    write_fast_endpoint_request_with_sender,
};
pub(super) use reply_and_handles::{
    complete_and_publish_queued_reply, finish_ipc_call_response,
    syscall_linux_rustos_ipc_call_with_handles,
    syscall_linux_rustos_ipc_call_with_handles_bounded,
    syscall_linux_rustos_ipc_recv_with_handles, syscall_linux_rustos_ipc_reply,
    syscall_linux_rustos_ipc_reply_with_handles, validate_call_shape,
};
pub(crate) use service_endpoints::notify_owned_endpoint;
pub(super) use service_endpoints::{
    notify_rootd_supervisor, syscall_linux_rustos_ipc_endpoint_create,
    syscall_linux_rustos_ipc_endpoint_create_with_limits,
    syscall_linux_rustos_ipc_endpoint_notify, syscall_linux_rustos_ipc_endpoint_notify_allow,
    syscall_linux_rustos_ipc_lookup_service_endpoint,
    syscall_linux_rustos_ipc_register_linux_syscall_endpoint,
    syscall_linux_rustos_ipc_register_service_endpoint,
    syscall_linux_rustos_ipc_validate_service_owner,
    syscall_linux_rustos_ipc_wait_service_endpoint,
};
pub(super) use service_calls::{
    ReplyAuthority, ServiceIpcClass, call_linux_syscall_endpoint,
    call_linux_syscall_fast_endpoint, call_netd_endpoint_at_epoch_with_authority,
    call_netd_endpoint_with_authority, call_service_endpoint_at_epoch_with_authority,
    call_service_endpoint_at_epoch_with_deadline, call_service_endpoint_with_authority,
    call_service_endpoint_with_class, call_service_endpoint_with_class_deadline,
    call_service_endpoint_with_class_deadline_with_log,
    call_service_endpoint_with_class_with_log, call_service_endpoint_with_received_entries,
    call_service_endpoint_with_received_entries_until,
    call_service_endpoint_with_received_entries_until_with_authority,
    call_service_endpoint_with_received_entries_with_timeout, try_netd_compact_call,
    user_service_call_admits_rendezvous,
};
#[cfg(test)]
pub(super) use service_calls::{
    service_rendezvous_shape_admits, service_replies_on_receive_thread,
    try_service_rendezvous_call,
};
pub(super) use service_grants::{
    PublishedServiceEndpoint, ServiceCallGrant, ServiceCapabilityAuthorization,
    ServiceEndpointWaiter, advance_service_endpoint_epoch, authorize_current_process_ipc_call,
    authorize_ipc_call_for_process, clear_service_call_grants,
    current_process_granted_service_endpoint, forget_cached_service_grants,
    grant_current_process_service_call, record_service_endpoint_milestone,
    register_service_endpoint_waiter, remove_service_endpoint_waiter,
    rootd_bootstrap_owner_allows, service_authorization_is_current,
    validate_commercial_response_envelope, validate_endpoint_publication_owner,
    wake_exited_service_endpoint_waiters, wake_registered_service_endpoint_waiters,
};
#[cfg(test)]
pub(super) use service_grants::{
    ServiceEndpointWaiterTable, cache_service_grant, has_service_call_grant,
    packed_service_grant, record_service_call_grant, rootd_authorization_epoch_matches,
    service_endpoint_waiter_matches, service_grant_cached,
};
pub(super) use slow_diagnostics::{
    log_slow_ipc_call, log_slow_ipc_reply, log_slow_service_ipc_call, maybe_log_slow_ipc,
    ticks_elapsed_ms,
};
pub(crate) use transfer_handles::service_deferred_transfer_releases;
pub(super) use transfer_handles::{
    PreparedTransferInstall, copy_payload_from_user, drop_transfer_descriptors,
    drop_transfer_entries, export_current_fds_for_ipc, export_current_fds_for_transfer,
    install_received_handles_with_copyout, ipc_error_to_linux_errno,
    prepare_transfer_entries_for_current_process, received_fd_bytes,
    release_input_transfer_token, take_transfer_entries, validate_received_handle_outputs,
};

pub(super) use alloc::vec::Vec;
pub(super) use core::mem::size_of;
pub(super) use core::sync::atomic::{AtomicU64, Ordering};
pub(super) use diagnostics::diagnostic_rate_limit_permit;
pub(super) use diagnostics::record_ipc_reply_rejection;
pub(super) use fast_reply::recv_with_sender_blocking_prepared_after_fast_reply;
#[cfg(rustos_ipc_phase_profile)]
pub(super) use ipc_fast_metrics::drain_fast_ipc_counters;
pub(super) use ipc_fast_metrics::{IpcFastCounter, note_fast_ipc, note_fast_ipc_handoff_rejection};
pub(super) use reply_wait::{
    ReplyCancelReason, arm_reply_deadline_waiter, cancel_reply_wait, disarm_reply_deadline_waiter,
    wait_for_reply_with_deadline,
};
pub(super) use subject::{
    current_process_has_service_capability, current_process_with_service_capability,
};

pub(super) use kernel_ipc_runtime::api::{
    FastBytes, KernelEndpointHandle, KernelReplyHandle, KernelTransferredHandle,
};
pub(super) use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock, work_budget};

// The call path charges a dozen phase boundaries; the fully qualified names
// wrapped every one of them across three lines and buried the code being
// measured.
pub(super) use super::ipc_profile::{IpcCallPhase, charge as charge_phase, now as phase_mark};
pub(super) use super::ipc_server_profile::{
    IpcServerPhase, charge as charge_server_phase, now as server_phase_mark,
};

const IPC_TRACE_VERBOSE: bool = false;
const MAX_SERVICE_ENDPOINTS: usize = 16;
// Scale grant capacity beyond the legacy 32-process cap so concurrent client
// workloads do not exhaust the service-call grant table with ENOSPC.
const MAX_SERVICE_CALL_GRANTS: usize = 256 * MAX_SERVICE_ENDPOINTS;
// Admission is per task, not per process. Every task waiting on service
// registration allocates its waiter entry on registration, with no fixed global cap.
const SLOW_IPC_THRESHOLD_MS: u64 = 10;
// Debugcon is a synchronous, globally contended device. One representative
// slow sample per second preserves observability without letting a degraded
// socket workload consume the CPU needed to recover the UI and its service
// owners. Counters and milestones retain the aggregate evidence.
const MAX_SLOW_IPC_LOGS_PER_SECOND: usize = 1;
const SERVICE_IPC_TIMEOUT_MS: u64 = rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS;
use rustos_user_abi::performance::IPC_RECEIVE_REPORT_MAX_ADDRESS_SPACE_BINDS as MAX_RECEIVE_BINDS;
pub(super) use rustos_user_abi::syscall::{ServiceCapability, ServiceCapabilitySet};
use super::broker_ops::service_policy_ops;
// RING3-MIGRATION-REFERENCE START: rootd should own service namespace endpoint
// ownership and capability leases. Ring0 keeps the temporary service registry
// table until rootd can mint narrow broker capabilities.
static LINUX_SYSCALL_ENDPOINT: AtomicU64 = AtomicU64::new(0);
static SERVICE_ENDPOINTS: [AtomicU64; MAX_SERVICE_ENDPOINTS] =
    [const { AtomicU64::new(0) }; MAX_SERVICE_ENDPOINTS];
static SERVICE_ENDPOINT_OWNERS: [AtomicU64; MAX_SERVICE_ENDPOINTS] =
    [const { AtomicU64::new(0) }; MAX_SERVICE_ENDPOINTS];
static SERVICE_ENDPOINT_CAPS: [AtomicU64; MAX_SERVICE_ENDPOINTS] =
    [const { AtomicU64::new(0) }; MAX_SERVICE_ENDPOINTS];
static SERVICE_ENDPOINT_EPOCHS: [AtomicU64; MAX_SERVICE_ENDPOINTS] =
    [const { AtomicU64::new(0) }; MAX_SERVICE_ENDPOINTS];
// Read-mostly authorization cache of recently granted callers per service.
// Each entry packs `(epoch << 32) | process_id` into one word, so a reader can
// never pair one caller with another grant's epoch. The service epoch is the
// revocation generation, so a restart invalidates a cached hit without a
// writer-side broadcast. Several ways per service keep the common path off the
// global grant table lock and its 512-entry scan when more than one client
// process calls the same service; one slot thrashed between any two of them.
const SERVICE_GRANT_CACHE_WAYS: usize = 16;
static SERVICE_GRANT_CACHE: [nucleus_core::util::cache_padded::CachePadded<
    [AtomicU64; SERVICE_GRANT_CACHE_WAYS],
>; MAX_SERVICE_ENDPOINTS] = [const {
    nucleus_core::util::cache_padded::CachePadded::new(
        [const { AtomicU64::new(0) }; SERVICE_GRANT_CACHE_WAYS],
    )
}; MAX_SERVICE_ENDPOINTS];
const SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS: usize = 3;
// Rootd is the root of the service authority graph. The first successful
// publication permanently seals its process identity for this boot. Process
// identities never wrap or alias, so rootd exit is fail-stop until reboot
// instead of reopening the root namespace to an arbitrary ring3 process.
static ROOTD_BOOTSTRAP_OWNER: AtomicU64 = AtomicU64::new(0);
// Publication, revocation, and process-exit cleanup must share one mutation
// critical section. The endpoint itself remains the lock-free commit point for
// readers, but a second registrar or an exiting process must not interleave
// between capability preparation and endpoint publication.
mod input_readiness;

static SERVICE_ENDPOINT_REGISTRY_MUTATION: TrackedSpinLock<
    input_readiness::InputReadiness,
    { LockClass::ServiceEndpointRegistry as u8 },
> = TrackedSpinLock::new(input_readiness::InputReadiness::new());
mod service_publication;
use service_publication::{PublicationSeq, PublicationWords};
pub(crate) use service_publication::SeqTriple;
// Even = idle, odd = registry publication mutation in progress under `SERVICE_ENDPOINT_REGISTRY_MUTATION`.
static SERVICE_PUBLICATION_SEQ: PublicationSeq = PublicationSeq::new();

/// The four registry words of one service slot.
fn service_publication_words(index: usize) -> PublicationWords<'static> {
    PublicationWords {
        endpoint: &SERVICE_ENDPOINTS[index],
        owner: &SERVICE_ENDPOINT_OWNERS[index],
        caps: &SERVICE_ENDPOINT_CAPS[index],
        epoch: &SERVICE_ENDPOINT_EPOCHS[index],
    }
}
struct ServiceCallGrantTable {
    slots: [ServiceCallGrant; MAX_SERVICE_CALL_GRANTS],
    active_bound: usize,
}

impl ServiceCallGrantTable {
    const fn new() -> Self {
        Self {
            slots: [ServiceCallGrant::empty(); MAX_SERVICE_CALL_GRANTS],
            active_bound: 0,
        }
    }

    fn record(&mut self, process_id: u64, service_id: u64, endpoint_epoch: u64) -> Result<(), i64> {
        service_grants::record_service_call_grant(
            &mut self.slots,
            process_id,
            service_id,
            endpoint_epoch,
        )?;
        // `record_service_call_grant` always fills the lowest empty slot, so
        // `active_bound` advances by at most one and stays exact.
        if self.active_bound < MAX_SERVICE_CALL_GRANTS
            && !self.slots[self.active_bound].is_empty()
        {
            self.active_bound += 1;
        }
        debug_assert!(self.slots[self.active_bound..].iter().all(ServiceCallGrant::is_empty));
        Ok(())
    }

    fn contains(&self, process_id: u64, service_id: u64, endpoint_epoch: u64) -> bool {
        service_grants::has_service_call_grant(
            &self.slots[..self.active_bound],
            process_id,
            service_id,
            endpoint_epoch,
        )
    }

    fn clear_process(&mut self, process_id: u64) -> usize {
        let cleared = clear_service_call_grants(&mut self.slots[..self.active_bound], process_id);
        while self.active_bound > 0 && self.slots[self.active_bound - 1].is_empty() {
            self.active_bound -= 1;
        }
        cleared
    }
}

static SERVICE_CALL_GRANTS: TrackedSpinLock<
    ServiceCallGrantTable,
    { LockClass::ServiceCallGrant as u8 },
> = TrackedSpinLock::new(ServiceCallGrantTable::new());
// RING3-MIGRATION-REFERENCE END: rootd-owned service endpoint registry state.


pub(super) fn is_linux_rustos_ipc_syscall(syscall_number: u64) -> bool {
    matches!(
        syscall_number,
        linux_abi::SYS_RUSTOS_IPC_ENDPOINT_CREATE
            | linux_abi::SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS
            | linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY
            | linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW
            | linux_abi::SYS_RUSTOS_IPC_CALL
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_CALL
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_RECV
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY
            | linux_abi::SYS_RUSTOS_IPC_CALL_BOUNDED
            | linux_abi::SYS_RUSTOS_IPC_RECV
            | linux_abi::SYS_RUSTOS_IPC_TRY_RECV
            | linux_abi::SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_SENDER
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED
            | rustos_user_abi::syscall::SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED
            | linux_abi::SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER_BOUNDED
            | linux_abi::SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER
            | linux_abi::SYS_RUSTOS_IPC_REPLY
            | linux_abi::SYS_RUSTOS_IPC_CALL_WITH_HANDLES
            | linux_abi::SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES
            | linux_abi::SYS_RUSTOS_IPC_REPLY_WITH_HANDLES
            | linux_abi::SYS_RUSTOS_IPC_REGISTER_LINUX_SYSCALL_ENDPOINT
            | linux_abi::SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT
            | linux_abi::SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT
            | linux_abi::SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT
            | linux_abi::SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER
    )
}

/// Syscalls whose blocking receive carries a reply an unfused `REPLY` left deferred.
/// Every other syscall settles it (wakes the caller) before its body runs.
pub(super) fn consumes_deferred_fast_reply(number: u64) -> bool {
    matches!(
        number,
        rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_RECV
            | linux_abi::SYS_RUSTOS_IPC_RECV
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_SENDER
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED
            | rustos_user_abi::syscall::SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER
            | linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER_BOUNDED
    )
}

pub(super) fn dispatch_register_ipc(
    frame: &mut SyscallFrame, entry: Option<registers::EntryIdentity>,
) -> u64 {
    #[cfg(rustos_kcov)]
    if matches!(
        frame.rax,
        rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV
    ) {
        kernel_ps::api::detach_proxy_kcov_current_task();
    }
    registers::dispatch_with(frame, entry)
}

pub(super) fn dispatch_linux_rustos_ipc_syscall(frame: &mut SyscallFrame) -> u64 {
    #[cfg(rustos_kcov)]
    if matches!(
        frame.rax,
        linux_abi::SYS_RUSTOS_IPC_REPLY
            | linux_abi::SYS_RUSTOS_IPC_REPLY_WITH_HANDLES
            | linux_abi::SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER
            | linux_abi::SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY
            | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV
    ) {
        kernel_ps::api::detach_proxy_kcov_current_task();
    }
    match frame.rax {
        rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_CALL
        | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_RECV
        | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV
        | rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY => registers::dispatch(frame),
        linux_abi::SYS_RUSTOS_IPC_ENDPOINT_CREATE => syscall_linux_rustos_ipc_endpoint_create(),
        linux_abi::SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS => syscall_linux_rustos_ipc_endpoint_create_with_limits(frame.rdi, frame.rsi),
        linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY => syscall_linux_rustos_ipc_endpoint_notify(frame.rdi),
        linux_abi::SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW => {
            syscall_linux_rustos_ipc_endpoint_notify_allow(frame.rdi, frame.rsi)
        }
        linux_abi::SYS_RUSTOS_IPC_CALL => {
            ipc_trace!(
                "ipc dispatch call: rdi={} rsi={:#x} rdx={} r10={:#x} r8={:#x}",
                frame.rdi,
                frame.rsi,
                frame.rdx,
                frame.r10,
                frame.r8
            );
            syscall_linux_rustos_ipc_call(frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8)
        }
        linux_abi::SYS_RUSTOS_IPC_CALL_BOUNDED => syscall_linux_rustos_ipc_call_bounded(
            frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
        ),
        linux_abi::SYS_RUSTOS_IPC_RECV => {
            syscall_linux_rustos_ipc_recv(frame.rdi, frame.rsi, frame.rdx, frame.r10)
        }
        linux_abi::SYS_RUSTOS_IPC_TRY_RECV => {
            syscall_linux_rustos_ipc_try_recv(frame.rdi, frame.rsi, frame.rdx, frame.r10)
        }
        linux_abi::SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER => {
            syscall_linux_rustos_ipc_try_recv_with_sender(
                frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
            )
        }
        linux_abi::SYS_RUSTOS_IPC_RECV_WITH_SENDER => syscall_linux_rustos_ipc_recv_with_sender(
            frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
        ),
        linux_abi::SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED => {
            syscall_linux_rustos_ipc_recv_with_sender_bounded(frame.rdi, frame.rsi, false)
        }
        rustos_user_abi::syscall::SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED => {
            syscall_linux_rustos_ipc_recv_with_sender_bounded(frame.rdi, frame.rsi, true)
        }
        linux_abi::SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER => {
            ipc_reply_recv::syscall_linux_rustos_ipc_reply_recv_with_sender(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER => {
            handle_receive::syscall_linux_rustos_ipc_recv_with_handles_and_sender(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES_AND_SENDER_BOUNDED => {
            handle_receive::syscall_linux_rustos_ipc_recv_with_handles_and_sender_bounded(frame.rdi, frame.rsi)
        }
        linux_abi::SYS_RUSTOS_IPC_REPLY_RECV_WITH_HANDLES_AND_SENDER => {
            ipc_reply_recv::syscall_linux_rustos_ipc_reply_recv_with_handles_and_sender(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER => {
            syscall_linux_rustos_ipc_validate_service_owner(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_REPLY => {
            syscall_linux_rustos_ipc_reply(frame.rdi, frame.rsi, frame.rdx)
        }
        linux_abi::SYS_RUSTOS_IPC_CALL_WITH_HANDLES => {
            syscall_linux_rustos_ipc_call_with_handles(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED => {
            syscall_linux_rustos_ipc_call_with_handles_bounded(frame.rdi, frame.rsi)
        }
        linux_abi::SYS_RUSTOS_IPC_RECV_WITH_HANDLES => {
            syscall_linux_rustos_ipc_recv_with_handles(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_REPLY_WITH_HANDLES => {
            syscall_linux_rustos_ipc_reply_with_handles(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_REGISTER_LINUX_SYSCALL_ENDPOINT => {
            syscall_linux_rustos_ipc_register_linux_syscall_endpoint(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_REGISTER_SERVICE_ENDPOINT => {
            syscall_linux_rustos_ipc_register_service_endpoint(frame.rdi, frame.rsi)
        }

        linux_abi::SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT => {
            syscall_linux_rustos_ipc_lookup_service_endpoint(frame.rdi)
        }
        linux_abi::SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT => {
            syscall_linux_rustos_ipc_wait_service_endpoint(frame.rdi)
        }
        _ => linux_errno(LINUX_ENOSYS),
    }
}

// RING3-MIGRATION-REFERENCE START: rootd should own service endpoint lookup and
// capability lease checks. Ring0 keeps direct table queries only for current
// broker authorization and service-call routing.
pub(super) fn linux_syscall_endpoint() -> Option<KernelEndpointHandle> {
    // ORDERING: Acquire pairs with the Release stores of LINUX_SYSCALL_ENDPOINT in
    // registration and revoke; the raw handle is the whole payload, and every
    // call still passes the per-call IPC authorization.
    let raw = service_endpoint_raw(linux_abi::IPC_SERVICE_LINUX_SYSCALLD)
        .unwrap_or_else(|| LINUX_SYSCALL_ENDPOINT.load(Ordering::Acquire));
    (raw != 0).then_some(KernelEndpointHandle::from_raw(raw))
}

pub(super) fn service_endpoint(service_id: u64) -> Option<KernelEndpointHandle> {
    let raw = service_endpoint_raw(service_id)?;
    (raw != 0).then_some(KernelEndpointHandle::from_raw(raw))
}

pub(super) fn service_registered(service_id: u64) -> bool {
    service_endpoint_raw(service_id).is_some_and(|raw| raw != 0)
}



/// 프로세스 종료 시 해당 프로세스가 등록한 모든 IPC 서비스 엔드포인트를 해제한다.
/// stale endpoint가 남아 있으면 이후 호출자가 finite reply deadline을
/// 소모할 때까지 실패가 지연되므로 반드시 프로세스 종료 경로에서 호출해야 한다.
pub(crate) fn cleanup_service_endpoints_for_process(process_id: u64) {
    // Ordinary processes hold no service endpoint; clear their call grants
    // outside `SERVICE_ENDPOINT_REGISTRY_MUTATION` and avoid toggling
    // `SERVICE_PUBLICATION_SEQ` odd on every child exit (which would force
    // concurrent lock-free capability checks onto the global lock).
    let cleared_grants = SERVICE_CALL_GRANTS.lock().clear_process(process_id);
    if cleared_grants != 0 {
        forget_cached_service_grants(process_id);
    }

    let mut needs_lock = true;
    for _ in 0..SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS {
        let Some(seq) = SERVICE_PUBLICATION_SEQ.read_begin() else {
            core::hint::spin_loop();
            continue;
        };
        let owns_any = SERVICE_ENDPOINT_OWNERS
            .iter()
            .any(|owner| owner.load(Ordering::Acquire) == process_id);
        core::sync::atomic::fence(Ordering::Acquire);
        if SERVICE_PUBLICATION_SEQ.read_validate(seq) {
            if !owns_any {
                needs_lock = false;
            }
            break;
        }
    }
    if !needs_lock {
        return;
    }

    let mut revoked_services = [0_u64; MAX_SERVICE_ENDPOINTS];
    let mut revoked_epochs = [0_u64; MAX_SERVICE_ENDPOINTS];
    let mut revoked_count = 0usize;
    let registry_mutation = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: the registry mutation lock serializes writers; Acquire pairs with
    // the Release owner store made at registration. Only open the seqlock write
    // window when this process actually owns a slot.
    let owns_any = SERVICE_ENDPOINT_OWNERS
        .iter()
        .any(|owner| owner.load(Ordering::Acquire) == process_id);
    if !owns_any {
        return;
    }
    let pub_seq_guard = SERVICE_PUBLICATION_SEQ.begin();
    if SERVICE_ENDPOINT_OWNERS[linux_abi::IPC_SERVICE_LINUX_SYSCALLD as usize]
        .load(Ordering::Acquire)
        == process_id
    {
        // ORDERING: Release pairs with the Acquire fallback load in
        // linux_syscall_endpoint; the cleared handle is the only payload.
        LINUX_SYSCALL_ENDPOINT.store(0, Ordering::Release);
    }
    for i in 0..MAX_SERVICE_ENDPOINTS {
        // ORDERING: Acquire pairs with the Release owner store of the registration
        // that made this process the owner (lock held, so no concurrent writer).
        if SERVICE_ENDPOINT_OWNERS[i].load(Ordering::Acquire) == process_id {
            // Endpoint zero is the reader-visible revoke commit point. Clear
            // it before the tuple fields and advance the public epoch last,
            // matching the explicit revoke path below.
            // ORDERING: epoch read first, then Release clears endpoint -> owner -> caps.
            let retired_epoch = SERVICE_ENDPOINT_EPOCHS[i].load(Ordering::Acquire);
            service_publication_words(i).clear();
            withdraw_pager_policy_owner(process_id);
            if let Err(errno) = advance_service_endpoint_epoch(i) {
                // Epoch u64::MAX stays un-republishable while endpoint/owner/caps are
                // already cleared; still drop transfers bound to the retired epoch.
                if retired_epoch != 0 {
                    multitask::drop_ipc_transfers_for_service_epoch(i as u64, retired_epoch);
                }
                record_service_endpoint_milestone(
                    "ipc-service-epoch-exhausted",
                    i as u64,
                    process_id,
                    errno.unsigned_abs(),
                );
            }
            record_service_endpoint_milestone("ipc-service-exit-revoke", i as u64, process_id, 0);
            ipc_trace!(
                "ipc service endpoint revoked on process exit: index={} process={}",
                i,
                process_id
            );
            revoked_services[revoked_count] = i as u64;
            revoked_epochs[revoked_count] = retired_epoch;
            revoked_count += 1;
        }
    }
    drop(pub_seq_guard);
    drop(registry_mutation);
    for (service_id, epoch) in revoked_services.into_iter().zip(revoked_epochs).take(revoked_count) {
        withdraw_frame_source_owner(service_id, epoch);
        super::broker_ops::waitset_broker_ops::revoke_waitset_provider(service_id);
        notify_service_revocation(service_id);
        if service_exit_requires_input_policy_withdrawal(service_id) {
            // The fixed DVM ring publishes a separate policy-consumer lease.
            // Service endpoint revocation must withdraw it in the same
            // process-exit turn; otherwise L0 keeps producing into a ring
            // whose sole semantic consumer no longer exists.
            kernel_io_manager::api::input::transport::withdraw_policy_consumer();
        }
    }
    super::broker_ops::waitset_broker_ops::remove_waitset_waiters_for_process(process_id);
    wake_exited_service_endpoint_waiters(process_id);
}

/// A registry transition is published before its wake hints. No registry
/// guard may be held here. A late hint is harmless to a successor: every
/// waiter revalidates its own state and exact authority.
fn notify_service_revocation(service_id: u64) {
    match service_id {
        linux_abi::IPC_SERVICE_UISERVER => kernel_io_manager::api::gpu_control::notify_owner_revoked(),
        linux_abi::IPC_SERVICE_DEVMGRD => {
            kernel_io_manager::api::app_buffer::notify_owner_revoked();
            kernel_ps::api::handles::notify_teardown_owner_revoked();
        }
        linux_abi::IPC_SERVICE_NETD => {
            super::stream_tx::retire_unpublished();
            retire_unpublished_net_rx_buffers();
            kernel_io_manager::api::network::notify_owner_revoked();
        }
        _ => {}
    }
    notify_service_lifecycle(service_id);
}

/// Capacity was returned by the kernel reaper or a completed Job operation.
/// The opt-in is the same loaderd notify permission; this conveys no grant.
pub(crate) fn notify_application_capacity_release() {
    notify_service_lifecycle(linux_abi::IPC_SERVICE_LOADERD);
}

fn notify_service_lifecycle(service_id: u64) {
    let mut woke = false;
    kernel_ipc_runtime::api::endpoint::notify_service_lifecycle(service_id, |wake| {
        for &task_id in wake.receivers() {
            woke |= multitask::wake_task(task_id);
        }
    });
    if woke { multitask::request_deferred_reschedule(); }
}

fn service_exit_requires_input_policy_withdrawal(service_id: u64) -> bool {
    service_id == linux_abi::IPC_SERVICE_INPUTD
}

pub(super) fn current_process_service_capability_snapshot() -> Option<(u64, u64)> {
    let process_id = multitask::current_user_process_id()?;
    for _ in 0..SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS {
        let Some(seq) = SERVICE_PUBLICATION_SEQ.read_begin() else {
            core::hint::spin_loop();
            continue;
        };
        let mut capabilities = 0_u64;
        for index in 0..MAX_SERVICE_ENDPOINTS {
            // ORDERING: Acquire pairs with Release stores in PublicationWords::{commit,clear};
            // PublicationSeq::read_validate rejects any interleaved publish/revoke.
            if SERVICE_ENDPOINTS[index].load(Ordering::Acquire) != 0
                && SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire) == process_id
            {
                capabilities |= SERVICE_ENDPOINT_CAPS[index].load(Ordering::Acquire);
            }
        }
        core::sync::atomic::fence(Ordering::Acquire);
        if SERVICE_PUBLICATION_SEQ.read_validate(seq) {
            return Some((process_id, capabilities));
        }
    }
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    let capabilities = SERVICE_ENDPOINTS
        .iter()
        .zip(SERVICE_ENDPOINT_OWNERS.iter())
        .zip(SERVICE_ENDPOINT_CAPS.iter())
        // ORDERING: registry lock held; Acquire pairs with the Release publication
        // stores, so an observed endpoint implies its final owner and caps.
        .filter(|((endpoint, owner), _)| {
            endpoint.load(Ordering::Acquire) != 0 && owner.load(Ordering::Acquire) == process_id
        })
        // ORDERING: caps word read under the same lock; Acquire pairs with its Release store.
        .fold(0_u64, |caps, (_, entry_caps)| {
            caps | entry_caps.load(Ordering::Acquire)
        });
    Some((process_id, capabilities))
}



/// Executes a bounded, nonblocking source-publication step under the exact
/// service lease. Copy user buffers beforehand; the closure must not perform
/// IPC, acquire a process-state/MM mutation lock, or reclaim an old source.
/// This closes publish-vs-revoke without a racy liveness-check-only protocol.
pub(crate) fn with_owned_service_lease<T>(
    process_id: u64,
    service_id: u64,
    publish: impl FnOnce(u64, u64) -> T,
) -> Option<T> {
    let index = service_index(service_id)?;
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held, so no publish/revoke interleaves; Acquire pairs with
    // the Release publication stores (epoch, caps, owner, endpoint last).
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    if endpoint == 0 || owner != process_id || epoch == 0
        || multitask::is_user_process_exiting(process_id) { return None; }
    Some(publish(service_id, epoch))
}

fn withdraw_frame_source_owner(service_id: u64, epoch: u64) {
    if service_id == linux_abi::IPC_SERVICE_PAGERD && epoch != 0 {
        // Atomic withdrawal only. Last-pin Drop queues descriptor/physical
        // cleanup for the normal-time pager hook, never under a registry lock
        // or on the exception/exit path. A replacement lease has another epoch
        // even when it registers the same underlying endpoint object again.
        kernel_mm::api::frame_source::retire_frame_sources_for_owner(
            kernel_mm::api::frame_source::FrameSourceOwner {
                service_slot: service_id, service_generation: epoch,
            },
        );
        crate::library_cache::REGISTRY.lock().retire_owner(
            kernel_mm::api::frame_source::FrameSourceOwner {
                service_slot: service_id, service_generation: epoch,
            },
        );
    }
}

pub(crate) fn service_endpoint_epoch(service_id: u64) -> Option<u64> {
    live_service_endpoint_owner_and_epoch(service_id).map(|(_, epoch)| epoch)
}

/// Return the exact live service endpoint owner and epoch as one serialized
/// observation.  Callers bind both values; an endpoint restart, revoke, or
/// PID reuse must not turn an old owner claim into new authority.
pub(crate) fn live_service_endpoint_owner_and_epoch(service_id: u64) -> Option<(u64, u64)> {
    let (owner, epoch) = published_service_endpoint_owner_and_epoch(service_id)?;
    (!multitask::is_user_process_exiting(owner)).then_some((owner, epoch))
}

/// Return a serialized publication snapshot without taking the process-table
/// lock. ProcBroker-held transactions use this only with an identity sampled
/// before acquiring ProcBrokerRegistry; taking ProcessTable beneath that lock
/// would create a reverse lifecycle dependency.
pub(crate) fn published_service_endpoint_owner_and_epoch(service_id: u64) -> Option<(u64, u64)> {
    service_publication(service_id).map(|(_, owner, epoch)| (owner, epoch))
}

pub(super) fn service_publication(service_id: u64) -> Option<(u64, u64, u64)> {
    let index = service_index(service_id)?;
    if let Some(raw) = service_publication_words(index)
        .read_stable(SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS)
    {
        return (raw.endpoint != 0 && raw.owner != 0 && raw.epoch != 0)
            .then_some((raw.endpoint, raw.owner, raw.epoch));
    }
    with_service_publication(service_id, |current| current)
}

static INPUT_READINESS_SEQ: AtomicU64 = AtomicU64::new(0);
static INPUT_READINESS_EPOCH: AtomicU64 = AtomicU64::new(0);
static INPUT_READINESS_REV: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static INPUT_READINESS_READY: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn publish_input_readiness_snapshot(levels: &input_readiness::InputReadiness, epoch: u64) {
    let seq = INPUT_READINESS_SEQ.load(Ordering::Relaxed);
    INPUT_READINESS_SEQ.store(seq.wrapping_add(1), Ordering::Release);
    INPUT_READINESS_EPOCH.store(epoch, Ordering::Relaxed);
    for index in 0..2 {
        let (ready, revision) = levels
            .level(epoch, index)
            .map_or((0, 0), |lvl| (u64::from(lvl.ready), lvl.revision));
        INPUT_READINESS_READY[index].store(ready, Ordering::Relaxed);
        INPUT_READINESS_REV[index].store(revision, Ordering::Relaxed);
    }
    INPUT_READINESS_SEQ.store(seq.wrapping_add(2), Ordering::Release);
}

/// Read the level and its broker revision from the same publication as the
/// endpoint epoch. Uses the seqlock snapshot so polling never contends with
/// the global service registry mutation lock.
pub(super) fn input_readiness_level(index: usize, expected_epoch: Option<u64>) -> LinuxResult<(bool, u64)> {
    if index < 2 {
        let inputd = linux_abi::IPC_SERVICE_INPUTD as usize;
        for _ in 0..SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS {
            let Some(pub_seq) = SERVICE_PUBLICATION_SEQ.read_begin() else {
                core::hint::spin_loop();
                continue;
            };
            let before = INPUT_READINESS_SEQ.load(Ordering::Acquire);
            if before & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let snap_epoch = INPUT_READINESS_EPOCH.load(Ordering::Relaxed);
            let ready = INPUT_READINESS_READY[index].load(Ordering::Relaxed);
            let revision = INPUT_READINESS_REV[index].load(Ordering::Relaxed);
            let endpoint = SERVICE_ENDPOINTS[inputd].load(Ordering::Acquire);
            let live_epoch = SERVICE_ENDPOINT_EPOCHS[inputd].load(Ordering::Acquire);
            core::sync::atomic::fence(Ordering::Acquire);
            if INPUT_READINESS_SEQ.load(Ordering::Relaxed) != before
                || !SERVICE_PUBLICATION_SEQ.read_validate(pub_seq)
            {
                continue;
            }
            if endpoint == 0 || expected_epoch.is_some_and(|expected| expected != live_epoch) {
                return Err(LINUX_ENODEV);
            }
            if snap_epoch == 0 || snap_epoch != live_epoch || revision == 0 {
                return Err(LINUX_EIO);
            }
            return Ok((ready != 0, revision));
        }
    }
    let levels = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    let inputd = linux_abi::IPC_SERVICE_INPUTD as usize;
    let epoch = SERVICE_ENDPOINT_EPOCHS[inputd].load(Ordering::Relaxed);
    if SERVICE_ENDPOINTS[inputd].load(Ordering::Relaxed) == 0
        || expected_epoch.is_some_and(|expected| expected != epoch)
    {
        return Err(LINUX_ENODEV);
    }
    let level = levels.level(epoch, index).ok_or(LINUX_EIO)?;
    Ok((level.ready, level.revision))
}

/// Translate inputd's process-local generation into a monotonic wait-set
/// revision without letting a retired process signal against a new endpoint.
pub(super) fn publish_input_readiness(
    process_id: u64,
    index: usize,
    generation: u64,
    ready: bool,
) -> LinuxResult<Option<u64>> {
    let mut levels = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    let inputd = linux_abi::IPC_SERVICE_INPUTD as usize;
    if SERVICE_ENDPOINT_OWNERS[inputd].load(Ordering::Relaxed) != process_id
        || SERVICE_ENDPOINTS[inputd].load(Ordering::Relaxed) == 0
    {
        return Err(LINUX_EPERM);
    }
    let epoch = SERVICE_ENDPOINT_EPOCHS[inputd].load(Ordering::Relaxed);
    let result = levels.publish(epoch, index, generation, ready);
    if result.is_some() {
        publish_input_readiness_snapshot(&levels, epoch);
    }
    Ok(result)
}

/// Lets a bounded, non-sleeping transport leaf commit against the exact
/// publication. The callback cannot perform IPC, allocation or user copies.
pub(super) fn with_service_publication<T>(service_id: u64, f: impl FnOnce(Option<(u64, u64, u64)>) -> T) -> T {
    let Some(index) = service_index(service_id) else { return f(None); };
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: the registry mutation lock serializes compound publication;
    // Acquire pairs with each endpoint/owner/epoch Release store so this
    // snapshot never authenticates fields from different publications.
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    // ORDERING: Acquire pairs with the epoch Release in advance_service_endpoint_epoch.
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    f((endpoint != 0 && owner != 0 && epoch != 0).then_some((endpoint, owner, epoch)))
}

/// Verifies two service publications under one registry lock without holding
/// the process table lock beneath it; returns the owner PIDs on success so
/// the caller can verify process liveness after releasing the registry lock.
pub(crate) fn verify_two_service_publications_with(
    service_a: u64,
    expected_epoch_a: u64,
    service_b: u64,
    check_b: impl FnOnce(u64, u64) -> bool,
) -> Option<(u64, u64)> {
    let idx_a = service_index(service_a)?;
    let idx_b = service_index(service_b)?;
    let mut check_b = Some(check_b);
    let owner_pair = if let Some(seq1) = SERVICE_PUBLICATION_SEQ.read_begin() {
        let a = service_publication_words(idx_a).load_raw();
        let b = service_publication_words(idx_b).load_raw();
        let (ep_a, owner_a, epoch_a) = (a.endpoint, a.owner, a.epoch);
        let (ep_b, owner_b, epoch_b) = (b.endpoint, b.owner, b.epoch);
        if SERVICE_PUBLICATION_SEQ.read_validate(seq1) {
            if ep_a == 0 || owner_a == 0 || epoch_a != expected_epoch_a || ep_b == 0 || owner_b == 0 || epoch_b == 0 {
                return None;
            }
            let cb = check_b.take()?;
            if !cb(owner_b, epoch_b) {
                return None;
            }
            Some((owner_a, owner_b))
        } else {
            None
        }
    } else {
        None
    };
    let (owner_a, owner_b) = match owner_pair {
        Some(pair) => pair,
        None => {
            let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
            // ORDERING: registry lock serializes writers; Acquire pairs with Release
            // publication stores (caps/owner before endpoint, epoch on advance).
            let ep_a = SERVICE_ENDPOINTS[idx_a].load(Ordering::Acquire);
            let owner_a = SERVICE_ENDPOINT_OWNERS[idx_a].load(Ordering::Acquire);
            let epoch_a = SERVICE_ENDPOINT_EPOCHS[idx_a].load(Ordering::Acquire);
            if ep_a == 0 || owner_a == 0 || epoch_a != expected_epoch_a {
                return None;
            }
            // ORDERING: Acquire reads under the same lock snapshot service B coherently.
            let ep_b = SERVICE_ENDPOINTS[idx_b].load(Ordering::Acquire);
            let owner_b = SERVICE_ENDPOINT_OWNERS[idx_b].load(Ordering::Acquire);
            let epoch_b = SERVICE_ENDPOINT_EPOCHS[idx_b].load(Ordering::Acquire);
            let cb = check_b.take()?;
            if ep_b == 0 || owner_b == 0 || epoch_b == 0 || !cb(owner_b, epoch_b) {
                return None;
            }
            (owner_a, owner_b)
        }
    };
    (!multitask::is_user_process_exiting(owner_a)
        && !multitask::is_user_process_exiting(owner_b))
        .then_some((owner_a, owner_b))
}


pub(super) fn revoke_service_endpoint_publication(service_id: u64) -> LinuxResult<()> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
    ipc_trace!(
        "ipc register service endpoint: service={} process={} endpoint=0",
        service_id,
        process_id
    );
    let registry_mutation = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held; Acquire pairs with the Release publication stores.
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    let registered_endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    if owner == 0 && registered_endpoint == 0 {
        return Ok(());
    }
    if owner != process_id
        && !current_process_has_service_capability_locked(
            ServiceCapability::RootSupervisor,
            process_id,
        )
    {
        drop(registry_mutation);
        record_service_endpoint_milestone(
            "ipc-service-revoke-denied",
            service_id,
            process_id,
            LINUX_EPERM as u64,
        );
        return Err(LINUX_EPERM);
    }
    // ORDERING: epoch read first, then Release clears endpoint -> owner -> caps.
    let pub_seq_guard = SERVICE_PUBLICATION_SEQ.begin();
    let retired_epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    service_publication_words(index).clear();
    if service_id == linux_abi::IPC_SERVICE_LINUX_SYSCALLD {
        // ORDERING: Release pairs with the Acquire fallback load in linux_syscall_endpoint.
        LINUX_SYSCALL_ENDPOINT.store(0, Ordering::Release);
    }
    withdraw_pager_policy_owner(owner);
    let epoch_result = advance_service_endpoint_epoch(index);
    if let Err(errno) = epoch_result {
        // Finish teardown even on epoch exhaustion because endpoint/owner/caps
        // are already cleared; never return early and leak provider state.
        if retired_epoch != 0 {
            multitask::drop_ipc_transfers_for_service_epoch(service_id, retired_epoch);
        }
        record_service_endpoint_milestone(
            "ipc-service-epoch-exhausted",
            service_id,
            process_id,
            errno.unsigned_abs(),
        );
    }
    drop(pub_seq_guard);
    drop(registry_mutation);
    withdraw_frame_source_owner(service_id, retired_epoch);
    super::broker_ops::waitset_broker_ops::revoke_waitset_provider(service_id);
    notify_service_revocation(service_id);
    record_service_endpoint_milestone("ipc-service-revoke", service_id, process_id, 0);
    ipc_trace!("ipc service revoked: service={}", service_id);
    epoch_result.map(|_| ())
}

pub(super) fn register_service_endpoint_publication(service_id: u64, endpoint: u64) -> LinuxResult<()> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
    let strict = multitask::with_current_user_process_state_mut(|_, _, state| {
        !state.address_space().exec_memory_policy().permits(true, true)
    }).ok_or(LINUX_ESRCH)?;
    if !strict { return Err(LINUX_EPERM); }
    ipc_trace!(
        "ipc register service endpoint: service={} process={} endpoint={}",
        service_id,
        process_id,
        endpoint
    );
    validate_endpoint_publication_owner(endpoint, process_id)?;
    let authorization = service_capability(service_id).inspect_err(|&errno| {
        record_service_endpoint_milestone(
            "ipc-service-register-denied",
            service_id,
            process_id,
            errno as u64,
        );
    })?;
    // Acquire the sleepable transport lease before the raw registry lock.
    // Rootd authorized this registrar above; the guard only couples exact
    // owner publication to retirement of predecessor transport authority.
    let mut network_publication = (service_id == linux_abi::IPC_SERVICE_NETD)
        .then(kernel_io_manager::api::network::begin_dvm_transport_publication);
    let mut registry_mutation = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    if multitask::is_user_process_exiting(process_id) {
        drop(registry_mutation);
        record_service_endpoint_milestone(
            "ipc-service-register-denied",
            service_id,
            process_id,
            LINUX_ESRCH as u64,
        );
        return Err(LINUX_ESRCH);
    }
    // ORDERING: lock held; Acquire pairs with the Release endpoint publication.
    if SERVICE_ENDPOINTS[index].load(Ordering::Acquire) != 0 {
        drop(registry_mutation);
        record_service_endpoint_milestone(
            "ipc-service-register-busy",
            service_id,
            process_id,
            LINUX_EBUSY as u64,
        );
        return Err(LINUX_EBUSY);
    }
    if !service_authorization_is_current(authorization) {
        return Err(LINUX_EAGAIN);
    }
    let pub_seq_guard = SERVICE_PUBLICATION_SEQ.begin();
    // ORDERING: lock held; Acquire pairs with the Release seal store below, whose
    // only writer is this serialized path.
    let sealed_rootd_owner = ROOTD_BOOTSTRAP_OWNER.load(Ordering::Acquire);
    if service_id == linux_abi::IPC_SERVICE_ROOTD
        && !rootd_bootstrap_owner_allows(sealed_rootd_owner, process_id)
    {
        return Err(LINUX_EPERM);
    }
    let epoch = advance_service_endpoint_epoch(index)?;
    if service_id == linux_abi::IPC_SERVICE_INPUTD {
        registry_mutation.activate(epoch);
        publish_input_readiness_snapshot(&registry_mutation, epoch);
    }
    if service_id == linux_abi::IPC_SERVICE_ROOTD && sealed_rootd_owner == 0 {
        // ORDERING: Release seals the rootd identity; later Acquire loads see it.
        ROOTD_BOOTSTRAP_OWNER.store(process_id, Ordering::Release);
    }
    if let Some(publication) = network_publication.as_mut() {
        publication.reset_predecessor();
    }
    // Caps and owner first, the endpoint last: Acquire readers that observe the
    // endpoint also observe the rootd-authorized owner and capability.
    service_publication_words(index).commit(
        authorization.capability.to_wire(),
        process_id,
        endpoint,
        || {
            if authorization.capability.contains(ServiceCapability::PagerPolicy) {
                // ORDERING: Release publishes the pager owner before its endpoint
                // becomes visible, so a mapping that can reach the pager transport
                // already observes which process must be excluded from it.
                PAGER_POLICY_OWNER.store(process_id, Ordering::Release);
            }
        },
    );
    if service_id == linux_abi::IPC_SERVICE_LINUX_SYSCALLD {
        // ORDERING: Release mirror pairs with the Acquire fallback in linux_syscall_endpoint.
        LINUX_SYSCALL_ENDPOINT.store(endpoint, Ordering::Release);
    }
    drop(pub_seq_guard);
    drop(registry_mutation);
    // No packet operation can use the new owner with the predecessor lease.
    drop(network_publication);
    ipc_trace!(
        "ipc service registered: service={} endpoint={} owner={} caps={:#x}",
        service_id,
        endpoint,
        process_id,
        authorization.capability.to_wire()
    );
    record_service_endpoint_milestone("ipc-service-register", service_id, process_id, endpoint);
    wake_registered_service_endpoint_waiters(service_id, process_id);
    notify_service_lifecycle(service_id);
    if service_id != linux_abi::IPC_SERVICE_ROOTD {
        notify_rootd_supervisor();
    }
    Ok(())
}

fn service_capability(service_id: u64) -> Result<ServiceCapabilityAuthorization, i64> {
    if service_id == linux_abi::IPC_SERVICE_ROOTD {
        return Ok(ServiceCapabilityAuthorization {
            capability: ServiceCapabilitySet::EMPTY.with(ServiceCapability::RootSupervisor),
            rootd_epoch: None,
        });
    }
    let rootd_epoch = service_endpoint_epoch(linux_abi::IPC_SERVICE_ROOTD).ok_or(LINUX_ENOENT)?;
    // Registration is decided from the typed policy rootd installed, for the
    // service identity rootd bound to this process. The kernel never calls
    // rootd for it.
    let registrant = multitask::current_user_process_id().unwrap_or_default();
    if let Some(decision) = service_policy_ops::registration_decision(registrant, service_id) {
        return decision.map(|capability| ServiceCapabilityAuthorization {
            capability,
            rootd_epoch: Some(rootd_epoch),
        });
    }
    // No binding means rootd never authenticated this process as a service.
    // There is no one to ask: the kernel does not call rootd, so it refuses.
    Err(LINUX_EACCES)
}


pub(super) fn authorize_service_lookup(service_id: u64) -> Result<(), i64> {
    let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
    match service_policy_ops::lookup_decision(process_id, service_id) {
        service_policy_ops::Decision::Allowed => Ok(()),
        service_policy_ops::Decision::Denied | service_policy_ops::Decision::Unbound => {
            Err(LINUX_EACCES)
        }
    }
}

// RING3-MIGRATION-REFERENCE END: rootd-owned service registration and capability policy.

#[cfg(test)]
mod tests;
