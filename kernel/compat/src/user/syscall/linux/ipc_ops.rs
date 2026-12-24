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

use crate::arch::rtc::Deadline;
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
use registers::ReceiveDestination;
mod reply_wait;
mod handle_receive;
mod service_ownership;
mod subject;

pub(crate) use service_ownership::*;

use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};
pub(super) use diagnostics::diagnostic_rate_limit_permit;
use diagnostics::record_ipc_reply_rejection;
pub(super) use fast_reply::recv_with_sender_blocking_prepared_after_fast_reply;
#[cfg(rustos_ipc_phase_profile)]
pub(super) use ipc_fast_metrics::drain_fast_ipc_counters;
use ipc_fast_metrics::{IpcFastCounter, note_fast_ipc, note_fast_ipc_handoff_rejection};
use reply_wait::{
    ReplyCancelReason, arm_reply_deadline_waiter, cancel_reply_wait, disarm_reply_deadline_waiter,
    wait_for_reply_with_deadline,
};
pub(super) use subject::{
    current_process_has_service_capability, current_process_with_service_capability,
};

use kernel_ipc_runtime::api::{
    EndpointCallPriority, FastBytes, KernelEndpointHandle, KernelReplyHandle, KernelTransferredHandle,
};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock, work_budget};

// The call path charges a dozen phase boundaries; the fully qualified names
// wrapped every one of them across three lines and buried the code being
// measured.
use super::ipc_profile::{IpcCallPhase, charge as charge_phase, now as phase_mark};
use super::ipc_server_profile::{
    IpcServerPhase, charge as charge_server_phase, now as server_phase_mark,
};

const IPC_TRACE_VERBOSE: bool = false;
const MAX_SERVICE_ENDPOINTS: usize = 16;
// The process table admits at most 32 live process objects. One exact grant per
// process/service pair therefore bounds the complete service-call grant set.
const MAX_SERVICE_CALL_GRANTS: usize = 32 * MAX_SERVICE_ENDPOINTS;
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
use rustos_user_abi::syscall::{ServiceCapability, ServiceCapabilitySet};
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
const SERVICE_GRANT_CACHE_WAYS: usize = 4;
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
static SERVICE_CALL_GRANTS: TrackedSpinLock<
    [ServiceCallGrant; MAX_SERVICE_CALL_GRANTS],
    { LockClass::ServiceCallGrant as u8 },
> = TrackedSpinLock::new([ServiceCallGrant::empty(); MAX_SERVICE_CALL_GRANTS]);
// RING3-MIGRATION-REFERENCE END: rootd-owned service endpoint registry state.
static SLOW_IPC_LOG_RATE_STATE: AtomicU64 = AtomicU64::new(u64::MAX);

#[derive(Clone, Copy)]
struct ServiceEndpointWaiter {
    task_id: u64,
    service_id: u64,
    expected_pid: u64,
}

struct ServiceEndpointWaiterTable {
    slots: Vec<ServiceEndpointWaiter>,
}

impl ServiceEndpointWaiterTable {
    const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn register(&mut self, waiter: ServiceEndpointWaiter) -> bool {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|current| current.task_id == waiter.task_id)
        {
            *slot = waiter;
            return true;
        }
        if self.slots.try_reserve(1).is_err() {
            return false;
        }
        self.slots.push(waiter);
        true
    }

    fn remove_task(&mut self, task_id: u64) -> usize {
        let before = self.slots.len();
        self.slots.retain(|waiter| waiter.task_id != task_id);
        before - self.slots.len()
    }

    fn take_matching(
        &mut self,
        mut predicate: impl FnMut(ServiceEndpointWaiter) -> bool,
    ) -> Vec<u64> {
        let mut tasks = Vec::new();
        let mut idx = 0usize;
        while idx < self.slots.len() {
            if predicate(self.slots[idx]) {
                tasks.push(self.slots.swap_remove(idx).task_id);
            } else {
                idx += 1;
            }
        }
        tasks
    }
}

#[derive(Clone, Copy)]
struct ServiceCallGrant {
    process_id: u64,
    service_id: u64,
    endpoint_epoch: u64,
}

impl ServiceCallGrant {
    const fn empty() -> Self {
        Self {
            process_id: 0,
            service_id: 0,
            endpoint_epoch: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct ServiceCapabilityAuthorization {
    capability: ServiceCapabilitySet,
    rootd_epoch: Option<u64>,
}

#[derive(Clone, Copy)]
struct PublishedServiceEndpoint {
    endpoint: u64,
    owner: u64,
    epoch: u64,
}

static SERVICE_ENDPOINT_WAITERS: TrackedSpinLock<
    ServiceEndpointWaiterTable,
    { LockClass::ServiceEndpointWaiter as u8 },
> = TrackedSpinLock::new(ServiceEndpointWaiterTable::new());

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
    registers::dispatch_with(frame, entry)
}

pub(super) fn dispatch_linux_rustos_ipc_syscall(frame: &mut SyscallFrame) -> u64 {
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

fn record_service_endpoint_milestone(
    name: &'static str,
    service_id: u64,
    process_id: u64,
    endpoint_or_status: u64,
) {
    debug::record_milestone(
        debug::LogCategory::Compat,
        name,
        service_id,
        ((process_id & 0xffff_ffff) << 32) | (endpoint_or_status & 0xffff_ffff),
    );
}

/// 프로세스 종료 시 해당 프로세스가 등록한 모든 IPC 서비스 엔드포인트를 해제한다.
/// stale endpoint가 남아 있으면 이후 호출자가 finite reply deadline을
/// 소모할 때까지 실패가 지연되므로 반드시 프로세스 종료 경로에서 호출해야 한다.
pub(crate) fn cleanup_service_endpoints_for_process(process_id: u64) {
    let mut revoked_services = [0_u64; MAX_SERVICE_ENDPOINTS];
    let mut revoked_epochs = [0_u64; MAX_SERVICE_ENDPOINTS];
    let mut revoked_count = 0usize;
    let registry_mutation = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    let pub_seq_guard = SERVICE_PUBLICATION_SEQ.begin();
    {
        let mut grants = SERVICE_CALL_GRANTS.lock();
        clear_service_call_grants(grants.as_mut_slice(), process_id);
    }
    forget_cached_service_grants(process_id);
    // ORDERING: the registry mutation lock serializes writers; Acquire pairs with
    // the Release owner store made at registration.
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
            advance_service_endpoint_epoch(i).expect("service endpoint epoch exhausted");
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

fn syscall_linux_rustos_ipc_validate_service_owner(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let args: RustosIpcValidateServiceOwnerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != IPC_ABI_VERSION
            || args.reserved0 != 0
            || args.flags != 0
            || args.process_id == 0
            || args.reserved1 != 0
            || service_index(args.service_id).is_none()
        {
            return Err(LINUX_EINVAL);
        }
        if !process_owns_stable_live_service_endpoint(args.process_id, args.service_id) {
            return Err(LINUX_EPERM);
        }
        Ok(())
    })())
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
    let index = service_index(service_id)?;
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held, so no publish/revoke interleaves; Acquire pairs with
    // the Release publication stores (epoch, caps, owner, endpoint last).
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    (endpoint != 0 && owner != 0 && epoch != 0 && !multitask::is_user_process_exiting(owner))
        .then_some(epoch)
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

fn service_publication(service_id: u64) -> Option<(u64, u64, u64)> {
    with_service_publication(service_id, |current| current)
}

/// Read the level and its broker revision from the same publication as the
/// endpoint epoch. A live provider starts empty; an absent one is revoked.
pub(super) fn input_readiness_level(index: usize, expected_epoch: Option<u64>) -> LinuxResult<(bool, u64)> {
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
    Ok(levels.publish(epoch, index, generation, ready))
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
            let ep_a = SERVICE_ENDPOINTS[idx_a].load(Ordering::Acquire);
            let owner_a = SERVICE_ENDPOINT_OWNERS[idx_a].load(Ordering::Acquire);
            let epoch_a = SERVICE_ENDPOINT_EPOCHS[idx_a].load(Ordering::Acquire);
            if ep_a == 0 || owner_a == 0 || epoch_a != expected_epoch_a {
                return None;
            }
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

fn rootd_bootstrap_owner_allows(sealed_owner: u64, candidate: u64) -> bool {
    candidate != 0 && (sealed_owner == 0 || sealed_owner == candidate)
}

fn record_service_call_grant(
    grants: &mut [ServiceCallGrant],
    process_id: u64,
    service_id: u64,
    endpoint_epoch: u64,
) -> Result<(), i64> {
    if process_id == 0 || endpoint_epoch == 0 {
        return Err(LINUX_EINVAL);
    }
    if let Some(grant) = grants
        .iter_mut()
        .find(|grant| grant.process_id == process_id && grant.service_id == service_id)
    {
        grant.endpoint_epoch = endpoint_epoch;
        return Ok(());
    }
    let Some(grant) = grants.iter_mut().find(|grant| grant.process_id == 0) else {
        return Err(LINUX_ENOSPC);
    };
    *grant = ServiceCallGrant {
        process_id,
        service_id,
        endpoint_epoch,
    };
    Ok(())
}

fn has_service_call_grant(
    grants: &[ServiceCallGrant],
    process_id: u64,
    service_id: u64,
    endpoint_epoch: u64,
) -> bool {
    process_id != 0
        && endpoint_epoch != 0
        && grants.iter().any(|grant| {
            grant.process_id == process_id
                && grant.service_id == service_id
                && grant.endpoint_epoch == endpoint_epoch
        })
}

fn clear_service_call_grants(grants: &mut [ServiceCallGrant], process_id: u64) {
    for grant in grants
        .iter_mut()
        .filter(|grant| grant.process_id == process_id)
    {
        *grant = ServiceCallGrant::empty();
    }
}

fn rootd_authorization_epoch_matches(
    expected_epoch: u64,
    endpoint: u64,
    owner: u64,
    current_epoch: u64,
    owner_exiting: bool,
) -> bool {
    endpoint != 0
        && owner != 0
        && current_epoch == expected_epoch
        && expected_epoch != 0
        && !owner_exiting
}

/// Called only while `SERVICE_ENDPOINT_REGISTRY_MUTATION` is held.
fn service_authorization_is_current(authorization: ServiceCapabilityAuthorization) -> bool {
    let Some(expected_epoch) = authorization.rootd_epoch else {
        return true;
    };
    let index = linux_abi::IPC_SERVICE_ROOTD as usize;
    // ORDERING: caller holds the registry lock; Acquire pairs with the Release
    // publication stores (owner before endpoint) for a coherent pair.
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    rootd_authorization_epoch_matches(
        expected_epoch,
        endpoint,
        owner,
        // ORDERING: Acquire pairs with advance_service_endpoint_epoch's Release store;
        // the value is compared with the epoch rootd's authorization captured.
        SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire),
        multitask::is_user_process_exiting(owner),
    )
}

fn validate_endpoint_publication_owner(endpoint: u64, process_id: u64) -> Result<(), i64> {
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(
        KernelEndpointHandle::from_raw(endpoint),
        process_id,
    )
    .map_err(ipc_error_to_linux_errno)
}

fn grant_current_process_service_call(
    service_id: u64,
    expected_publication: Option<(u64, u64, u64)>,
) -> Result<u64, i64> {
    let Some(index) = service_index(service_id) else {
        return Err(LINUX_EINVAL);
    };
    let Some(process_id) = multitask::current_user_process_id() else {
        return Err(LINUX_EINVAL);
    };
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held, so no publish/revoke interleaves; Acquire pairs with
    // the Release publication stores (epoch, caps, owner, endpoint last).
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    if expected_publication.is_some_and(|expected| expected != (endpoint, owner, epoch)) {
        return Err(LINUX_EAGAIN);
    }
    if endpoint == 0 || owner == 0 || epoch == 0 {
        return Err(if expected_publication.is_some() {
            LINUX_EAGAIN
        } else {
            LINUX_ENOSYS
        });
    }
    if multitask::is_user_process_exiting(owner) {
        return Err(LINUX_ESRCH);
    }
    {
        let mut grants = SERVICE_CALL_GRANTS.lock();
        record_service_call_grant(grants.as_mut_slice(), process_id, service_id, epoch)?;
    }
    cache_service_grant(index, process_id, epoch);
    Ok(endpoint)
}

fn current_process_granted_service_endpoint(service_id: u64) -> Result<Option<u64>, i64> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
    let Some(publication) = stable_published_service_endpoint(index) else {
        return Err(LINUX_ENOSYS);
    };
    if publication.owner == process_id || service_grant_cached(index, process_id, publication.epoch)
    {
        return Ok(Some(publication.endpoint));
    }
    let granted = {
        let grants = SERVICE_CALL_GRANTS.lock();
        has_service_call_grant(grants.as_slice(), process_id, service_id, publication.epoch)
    };
    if !granted {
        return Ok(None);
    }
    cache_service_grant(index, process_id, publication.epoch);
    Ok(Some(publication.endpoint))
}

fn authorize_current_process_ipc_call(
    endpoint: u64,
) -> Result<(multitask::RetainedCurrentUserAddressSpace, Option<u64>), i64> {
    if endpoint == 0 {
        return Err(LINUX_EINVAL);
    }
    let retained_mm =
        usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
    let service = authorize_ipc_call_for_process(endpoint, retained_mm.process_id())?;
    Ok((retained_mm, service))
}

/// Shared authority transaction for buffer and register IPC. No user-memory
/// bind is needed to authorize an endpoint for an exact live Current process.
fn authorize_ipc_call_for_process(endpoint: u64, process_id: u64) -> Result<Option<u64>, i64> {
    if endpoint == 0 {
        return Err(LINUX_EINVAL);
    }
    for index in 0..MAX_SERVICE_ENDPOINTS {
        // Cheap prefilter: the stable snapshot below also checks the owner's
        // exit state, which only matters for the slot that names this endpoint.
        if SERVICE_ENDPOINTS[index].load(Ordering::Relaxed) != endpoint {
            continue;
        }
        let Some(publication) = stable_published_service_endpoint(index) else {
            continue;
        };
        if publication.endpoint != endpoint {
            continue;
        }
        if publication.owner == process_id
            || service_grant_cached(index, process_id, publication.epoch)
        {
            return Ok(Some(index as u64));
        }
        let granted = {
            let grants = SERVICE_CALL_GRANTS.lock();
            has_service_call_grant(
                grants.as_slice(),
                process_id,
                index as u64,
                publication.epoch,
            )
        };
        if !granted {
            return Err(LINUX_EACCES);
        }
        cache_service_grant(index, process_id, publication.epoch);
        return Ok(Some(index as u64));
    }
    validate_endpoint_publication_owner(endpoint, process_id)
        .map_err(|_| LINUX_EACCES)
        .map(|_| None)
}

/// One cache word for an exact `(process, epoch)` grant; `None` when either is
/// zero or does not fit, in which case the grant table stays the only path.
const fn packed_service_grant(process_id: u64, endpoint_epoch: u64) -> Option<u64> {
    if process_id == 0
        || endpoint_epoch == 0
        || process_id > u32::MAX as u64
        || endpoint_epoch > u32::MAX as u64
    {
        return None;
    }
    Some((endpoint_epoch << 32) | process_id)
}

fn service_grant_cached(index: usize, process_id: u64, endpoint_epoch: u64) -> bool {
    let Some(key) = packed_service_grant(process_id, endpoint_epoch) else {
        return false;
    };
    // ORDERING: Acquire pairs with the Release publication of a recorded grant.
    SERVICE_GRANT_CACHE[index]
        .iter()
        .any(|way| way.load(Ordering::Acquire) == key)
}

/// Called only after the exact grant table admitted this tuple.
fn cache_service_grant(index: usize, process_id: u64, endpoint_epoch: u64) {
    if let Some(key) = packed_service_grant(process_id, endpoint_epoch) {
        // Direct-mapped by process: distinct concurrent clients of one service
        // land in different ways instead of evicting each other.
        let way = (process_id as usize) % SERVICE_GRANT_CACHE_WAYS;
        // ORDERING: Release publishes the admitted tuple as one word.
        SERVICE_GRANT_CACHE[index][way].store(key, Ordering::Release);
    }
}

/// Called with the registry mutation lock held on process exit.
fn forget_cached_service_grants(process_id: u64) {
    for row in &SERVICE_GRANT_CACHE {
        for way in row.iter() {
            // ORDERING: runs under the registry lock on process exit. A cache word is a
            // self-contained packed (epoch, pid) tuple with no dependent data; Release
            // clearing makes later Acquire hits in service_grant_cached miss.
            if way.load(Ordering::Acquire) & u64::from(u32::MAX) == process_id {
                way.store(0, Ordering::Release);
            }
        }
    }
}

/// Called only while `SERVICE_ENDPOINT_REGISTRY_MUTATION` is held.
fn advance_service_endpoint_epoch(index: usize) -> Result<u64, i64> {
    let (current, next) = service_publication_words(index)
        .advance_epoch()
        .ok_or(LINUX_EOVERFLOW)?;
    if current != 0 {
        multitask::drop_ipc_transfers_for_service_epoch(index as u64, current);
    }
    Ok(next)
}

fn register_service_endpoint_waiter(waiter: ServiceEndpointWaiter) -> bool {
    SERVICE_ENDPOINT_WAITERS.lock().register(waiter)
}

pub(super) fn remove_service_endpoint_waiter(task_id: u64) -> usize {
    SERVICE_ENDPOINT_WAITERS.lock().remove_task(task_id)
}

fn service_endpoint_waiter_matches(waiter: ServiceEndpointWaiter, service_id: u64, owner_pid: u64) -> bool {
    waiter.service_id == service_id && (waiter.expected_pid == 0 || waiter.expected_pid == owner_pid)
}

fn wake_registered_service_endpoint_waiters(service_id: u64, owner_pid: u64) {
    let tasks = SERVICE_ENDPOINT_WAITERS.lock().take_matching(|waiter| {
        service_endpoint_waiter_matches(waiter, service_id, owner_pid)
    });
    for task_id in tasks {
        if multitask::wake_task(task_id) {
            multitask::set_next_pick_hint(task_id);
        }
    }
}

fn wake_exited_service_endpoint_waiters(process_id: u64) {
    let tasks = SERVICE_ENDPOINT_WAITERS
        .lock()
        .take_matching(|waiter| waiter.expected_pid == process_id);
    let mut woke = false;
    for task_id in tasks {
        if multitask::wake_task(task_id) {
            multitask::set_next_pick_hint(task_id);
            woke = true;
        }
    }
    if woke {
        multitask::request_deferred_reschedule();
    }
}
// RING3-MIGRATION-REFERENCE END: rootd-owned service lookup and capability checks.

pub(super) fn syscall_linux_rustos_ipc_endpoint_create() -> u64 {
    syscall_linux_rustos_ipc_endpoint_create_with_limits(
        rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES as u64,
        rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES as u64,
    )
}

/// Latches a coalescing notification on an endpoint the caller's process owns,
/// or one whose owner allowed a service the caller currently owns
/// (`SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW`), and wakes its parked receivers. It
/// never blocks, creates no reply and reads no user memory; a bounded receive
/// consumes it as an early `EAGAIN`.
fn syscall_linux_rustos_ipc_endpoint_notify(endpoint: u64) -> u64 {
    linux_unit_result((|| {
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let handle = KernelEndpointHandle::from_raw(endpoint);
        // Which of the owner's allowed services does the caller own right now?
        // Judged outside the endpoint slot guard, from the registry's stable
        // publication tuple, so a mutation in flight fails closed.
        let allowed = kernel_ipc_runtime::api::endpoint::notify_services(handle);
        let mut caller_services = 0u64;
        for service_id in (0..MAX_SERVICE_ENDPOINTS as u64).filter(|id| allowed & (1 << id) != 0) {
            if process_owns_stable_live_service_endpoint(process_id, service_id) {
                caller_services |= 1 << service_id;
            }
        }
        let wake = kernel_ipc_runtime::api::endpoint::notify_endpoint(
            handle,
            process_id,
            caller_services,
        )
        .map_err(ipc_error_to_linux_errno)?;
        let mut woke = false;
        for task_id in wake.receivers() {
            // A receiver that is not yet committed to blocking withdraws its arm
            // here and re-reads the latch; one already woken is a no-op.
            woke |= multitask::wake_task(*task_id);
        }
        if woke {
            multitask::request_deferred_reschedule();
        }
        Ok(())
    })())
}

/// Wake the currently published root supervisor after lifecycle or service
/// endpoint evidence is published. Snapshot endpoint and owner together; endpoint generation and owner
/// checks in the IPC runtime prevent a stale snapshot from notifying a reused
/// handle. A replacement rootd drains its queue on startup.
pub(super) fn notify_rootd_supervisor() {
    let index = linux_abi::IPC_SERVICE_ROOTD as usize;
    let Some(publication) = stable_published_service_endpoint(index) else { return; };
    let Ok(wake) = kernel_ipc_runtime::api::endpoint::notify_endpoint(
        KernelEndpointHandle::from_raw(publication.endpoint), publication.owner, 0,
    ) else { return; };
    let mut woke = false;
    for task_id in wake.receivers() {
        woke |= multitask::wake_task(*task_id);
    }
    if woke { multitask::request_deferred_reschedule(); }
}

/// Latches the coalescing notification on `endpoint` as its owner process
/// `owner_pid` and wakes its parked receivers. For kernel-originated edges
/// (memory pressure) from a normal-context task that holds no lock: the
/// endpoint generation and owner checks fail a stale registration closed
/// instead of notifying a reused handle. Never blocks.
pub(crate) fn notify_owned_endpoint(endpoint: u64, owner_pid: u64) -> Result<(), i64> {
    let wake = kernel_ipc_runtime::api::endpoint::notify_endpoint(
        KernelEndpointHandle::from_raw(endpoint),
        owner_pid,
        0,
    )
    .map_err(ipc_error_to_linux_errno)?;
    let mut woke = false;
    for task_id in wake.receivers() {
        woke |= multitask::wake_task(*task_id);
    }
    if woke {
        multitask::request_deferred_reschedule();
    }
    Ok(())
}

/// Lets the process owning service `service_id` notify `endpoint`; owner only.
fn syscall_linux_rustos_ipc_endpoint_notify_allow(endpoint: u64, service_id: u64) -> u64 {
    linux_unit_result((|| {
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        service_index(service_id).ok_or(LINUX_EINVAL)?;
        kernel_ipc_runtime::api::endpoint::allow_notify_service(
            KernelEndpointHandle::from_raw(endpoint),
            process_id,
            service_id,
        )
        .map_err(ipc_error_to_linux_errno)
    })())
}

fn syscall_linux_rustos_ipc_endpoint_create_with_limits(bytes: u64, handles: u64) -> u64 {
    linux_result((|| {
        let (bytes, handles) = (
            usize::try_from(bytes).map_err(|_| LINUX_EINVAL)?,
            usize::try_from(handles).map_err(|_| LINUX_EINVAL)?,
        );
        if bytes == 0
            || bytes > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES
            || handles > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES
        {
            return Err(LINUX_EINVAL);
        }
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        ipc_trace!("ipc endpoint create: process={}", process_id);
        // Bill the endpoint's reserved queues to the caller's Job; a process with
        // no resolvable job (exiting) falls back to the unbilled owner path.
        let endpoint = kernel_ipc_runtime::api::endpoint::create_for_process_with_limits(
            process_id,
            bytes,
            handles,
            multitask::process_job(process_id).map(|job| job.charge_group()),
        )
        .map_err(ipc_error_to_linux_errno)?;
        ipc_trace!(
            "ipc endpoint created: process={} endpoint={}",
            process_id,
            endpoint.raw()
        );
        Ok(endpoint.raw())
    })())
}

// RING3-MIGRATION-REFERENCE START: rootd should own service endpoint
// registration, lookup, and capability assignment. Ring0 keeps this bridge
// only while core services still register directly with the IPC substrate.
pub(super) fn syscall_linux_rustos_ipc_register_linux_syscall_endpoint(endpoint: u64) -> u64 {
    linux_unit_result(if endpoint == 0 {
        Err(LINUX_EINVAL)
    } else {
        register_service_endpoint_publication(linux_abi::IPC_SERVICE_LINUX_SYSCALLD, endpoint)
    })
}

pub(super) fn syscall_linux_rustos_ipc_register_service_endpoint(
    service_id: u64,
    endpoint: u64,
) -> u64 {
    linux_unit_result(if endpoint == 0 {
        revoke_service_endpoint_publication(service_id)
    } else {
        register_service_endpoint_publication(service_id, endpoint)
    })
}

fn revoke_service_endpoint_publication(service_id: u64) -> LinuxResult<()> {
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
    advance_service_endpoint_epoch(index).expect("service endpoint epoch exhausted");
    drop(pub_seq_guard);
    drop(registry_mutation);
    withdraw_frame_source_owner(service_id, retired_epoch);
    super::broker_ops::waitset_broker_ops::revoke_waitset_provider(service_id);
    notify_service_revocation(service_id);
    record_service_endpoint_milestone("ipc-service-revoke", service_id, process_id, 0);
    ipc_trace!("ipc service revoked: service={}", service_id);
    Ok(())
}

fn register_service_endpoint_publication(service_id: u64, endpoint: u64) -> LinuxResult<()> {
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

pub(super) fn validate_commercial_response_envelope(
    request: &CommercialMaxProtocolRequest,
    response: &CommercialMaxProtocolResponse,
) -> Result<(), i64> {
    if !response.is_valid_envelope_for(request) {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub(super) fn syscall_linux_rustos_ipc_lookup_service_endpoint(service_id: u64) -> u64 {
    ipc_trace!("ipc lookup service endpoint: service={}", service_id);
    linux_result((|| {
        // Rootd is the authorization broker for service lookup, so its own
        // endpoint must remain directly discoverable as bootstrap substrate.
        if service_id != linux_abi::IPC_SERVICE_ROOTD {
            if let Some(endpoint) = current_process_granted_service_endpoint(service_id)? {
                return Ok(endpoint);
            }
            if !current_process_can_lookup_service_endpoint() {
                authorize_service_lookup(service_id)?;
            }
        }
        grant_current_process_service_call(service_id, None)
    })())
}

pub(super) fn syscall_linux_rustos_ipc_wait_service_endpoint(args_ptr: u64) -> u64 {
    let args: RustosIpcWaitServiceEndpointArgs = match read_user_struct_as(args_ptr) {
        Ok(args) => args,
        Err(errno) => return linux_errno(errno),
    };
    let any_owner = args.flags == rustos_user_abi::syscall::IPC_WAIT_SERVICE_ENDPOINT_FLAG_ANY_OWNER;
    if args.abi_version != IPC_WAIT_SERVICE_ENDPOINT_ABI_VERSION
        || args.reserved0 != 0
        || (args.flags != 0 && !any_owner)
        || service_index(args.service_id).is_none()
        || (args.expected_pid == 0) != any_owner
        || args.timeout_ms == 0
        || args.timeout_ms > IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS
    {
        return linux_errno(LINUX_EINVAL);
    }
    let authorize = || {
        if args.service_id == linux_abi::IPC_SERVICE_ROOTD
            || current_process_can_lookup_service_endpoint()
        {
            Ok(())
        } else {
            authorize_service_lookup(args.service_id)
        }
    };
    if let Err(errno) = authorize() {
        return linux_errno(errno);
    }
    let expected_exit = || !any_owner && multitask::is_user_process_exiting(args.expected_pid);

    let Some(task_id) = multitask::current_task_id() else {
        return linux_errno(LINUX_EINVAL);
    };
    let deadline_at = service_ipc_deadline_after(args.timeout_ms);

    loop {
        // This deadline must enclose the successful-registry / failed-grant
        // retry as well as the ordinary wait path. A live endpoint whose grant
        // repeatedly races revocation otherwise loops forever on EAGAIN,
        // without reaching the timeout check further below.
        if expected_exit() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ESRCH);
        }
        if deadline_at.reached() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ETIMEDOUT);
        }
        match service_endpoint_for_expected_process(args.service_id, args.expected_pid) {
            Ok(Some(publication)) => {
                if let Err(errno) = authorize() {
                    return linux_errno(errno);
                }
                let endpoint = match grant_current_process_service_call(args.service_id, Some(publication)) {
                    Ok(endpoint) => endpoint,
                    Err(LINUX_EAGAIN) => {
                        // A generation change is not a busy-loop exemption:
                        // let the publishing CPU finish its registry transaction.
                        multitask::yield_now();
                        continue;
                    },
                    Err(LINUX_ESRCH) if any_owner => continue,
                    Err(errno) => return linux_errno(errno),
                };
                remove_service_endpoint_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return endpoint;
            }
            Ok(None) => {}
            Err(errno) => return linux_errno(errno),
        }
        if expected_exit() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ESRCH);
        }
        if deadline_at.reached() {
            remove_service_endpoint_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            return linux_errno(LINUX_ETIMEDOUT);
        }
        if !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(task_id) {
                return linux_errno(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !register_service_endpoint_waiter(ServiceEndpointWaiter {
            task_id,
            service_id: args.service_id,
            expected_pid: args.expected_pid,
        }) {
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_EBUSY);
        }

        // Close the register-before-sleep race: endpoint registration may
        // have completed between the first check and waiter insertion.
        match service_endpoint_for_expected_process(args.service_id, args.expected_pid) {
            Ok(Some(_)) => {
                remove_service_endpoint_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                continue;
            }
            Ok(None) => {}
            Err(errno) => {
                remove_service_endpoint_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                return linux_errno(errno);
            }
        }
        if expected_exit() || deadline_at.reached() {
            remove_service_endpoint_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline_at) {
            remove_service_endpoint_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                remove_service_endpoint_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return linux_errno(LINUX_EINVAL);
            }
        }
        remove_service_endpoint_waiter(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
    }
}

fn service_endpoint_for_expected_process(
    service_id: u64,
    expected_pid: u64,
) -> Result<Option<(u64, u64, u64)>, i64> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let _registry = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
    // ORDERING: lock held; Acquire pairs with the Release endpoint publication.
    let endpoint = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
    if endpoint == 0 {
        return Ok(None);
    }
    // ORDERING: lock held, so no re-registration interleaves; Acquire pairs with
    // the Release owner store.
    let owner = SERVICE_ENDPOINT_OWNERS[index].load(Ordering::Acquire);
    if expected_pid != 0 && owner != expected_pid {
        return Err(LINUX_EBUSY);
    }
    if multitask::is_user_process_exiting(owner) {
        return if expected_pid == 0 { Ok(None) } else { Err(LINUX_ESRCH) };
    }
    // ORDERING: the registry lock also pins the epoch to this endpoint and
    // owner. A withdraw/re-publish of the same endpoint must recheck policy.
    let epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
    Ok(Some((endpoint, owner, epoch)))
}

/// Decides a service lookup from the policy rootd installed in the kernel.
///
/// A caller rootd bound to a service identity is allowed or denied right here;
/// there is no round trip to rootd. A caller with no binding (rootd has not
/// authenticated it as a service, or no policy is installed) is refused: with
/// no one to ask, the kernel fails closed.
fn authorize_service_lookup(service_id: u64) -> Result<(), i64> {
    let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
    match service_policy_ops::lookup_decision(process_id, service_id) {
        service_policy_ops::Decision::Allowed => Ok(()),
        service_policy_ops::Decision::Denied | service_policy_ops::Decision::Unbound => {
            Err(LINUX_EACCES)
        }
    }
}

// RING3-MIGRATION-REFERENCE END: rootd-owned service registration and capability policy.

fn validate_call_shape(request_len: u64, reply_capacity: u64) -> LinuxResult<(usize, usize)> {
    let request_len = usize::try_from(request_len).map_err(|_| LINUX_EINVAL)?;
    if request_len == 0 || request_len > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    let reply_capacity = usize::try_from(reply_capacity).map_err(|_| LINUX_EINVAL)?;
    Ok((request_len, reply_capacity))
}

#[allow(clippy::too_many_arguments)]
fn finish_ipc_call_response(
    kind: &str,
    endpoint: u64,
    request_len: usize,
    response: &[u8],
    reply_handles: &[KernelTransferredHandle],
    reply_ptr: u64,
    reply_capacity: usize,
    handle_outputs: Option<(u64, u64, usize)>,
    start_ticks: u64,
    copy_ticks: u64,
    export_ticks: u64,
    send_ticks: u64,
    wait_ticks: u64,
) -> LinuxResult<u64> {
    let write_mark = phase_mark();
    if response.len() > reply_capacity {
        drop_transfer_descriptors(reply_handles);
        return Err(LINUX_EOVERFLOW);
    }
    if let Some((recv_fds_ptr, recv_fd_count_ptr, recv_fd_capacity)) = handle_outputs {
        if recv_fd_capacity < reply_handles.len() {
            drop_transfer_descriptors(reply_handles);
            return Err(LINUX_EOVERFLOW);
        }
        if reply_handles.is_empty() {
            let zero = 0_u16.to_ne_bytes();
            let mut writes = [(recv_fd_count_ptr, zero.as_slice()), (0, &[])];
            let count = if response.is_empty() {
                1
            } else {
                writes[1] = (reply_ptr, response);
                2
            };
            usermem::write_current_user_bytes_batch(&writes[..count])
                .map_err(user_pointer_error_to_linux_errno)?;
        } else {
            validate_received_handle_outputs(recv_fds_ptr, recv_fd_count_ptr, reply_handles.len())
                .inspect_err(|_| drop_transfer_descriptors(reply_handles))?;
            if let Err(errno) =
                install_received_handles_with_copyout(reply_handles, |fds, count| {
                    let count_bytes = count.to_ne_bytes();
                    let mut writes = [
                        (recv_fds_ptr, received_fd_bytes(fds)),
                        (recv_fd_count_ptr, count_bytes.as_slice()),
                        (0, &[]),
                    ];
                    let write_count = if response.is_empty() {
                        2
                    } else {
                        writes[2] = (reply_ptr, response);
                        3
                    };
                    usermem::write_current_user_bytes_batch(&writes[..write_count])
                        .map_err(user_pointer_error_to_linux_errno)
                })
            {
                drop_transfer_descriptors(reply_handles);
                return Err(errno);
            }
        }
    } else if !response.is_empty() {
        write_user_bytes_as(reply_ptr, response)?;
    }
    let write_ticks = crate::arch::rtc::ticks();
    if handle_outputs.is_none() {
        let _ = charge_phase(IpcCallPhase::WriteResponse, write_mark);
    }
    log_slow_ipc_call(
        kind,
        endpoint,
        start_ticks,
        copy_ticks,
        export_ticks,
        send_ticks,
        wait_ticks,
        write_ticks,
        request_len,
        response.len(),
    );
    Ok(response.len() as u64)
}

pub(super) fn syscall_linux_rustos_ipc_call(
    endpoint: u64,
    request_ptr: u64,
    request_len: u64,
    reply_ptr: u64,
    reply_capacity: u64,
) -> u64 {
    syscall_linux_rustos_ipc_call_with_timeout(
        endpoint,
        request_ptr,
        request_len,
        reply_ptr,
        reply_capacity,
        SERVICE_IPC_TIMEOUT_MS,
    )
}

pub(super) fn syscall_linux_rustos_ipc_call_bounded(
    endpoint: u64,
    request_ptr: u64,
    request_len: u64,
    reply_ptr: u64,
    reply_capacity: u64,
    timeout_ms: u64,
) -> u64 {
    if !bounded_ipc_call_timeout_is_valid(timeout_ms) {
        return linux_errno(LINUX_EINVAL);
    }
    syscall_linux_rustos_ipc_call_with_timeout(
        endpoint,
        request_ptr,
        request_len,
        reply_ptr,
        reply_capacity,
        timeout_ms,
    )
}

const fn bounded_ipc_call_timeout_is_valid(timeout_ms: u64) -> bool {
    timeout_ms > 0 && timeout_ms <= SERVICE_IPC_TIMEOUT_MS
}

fn syscall_linux_rustos_ipc_call_with_timeout(
    endpoint: u64,
    request_ptr: u64,
    request_len: u64,
    reply_ptr: u64,
    reply_capacity: u64,
    timeout_ms: u64,
) -> u64 {
    linux_result((|| {
        let (retained_mm, authorized_service_id) = authorize_current_process_ipc_call(endpoint)?;
        let (request_len_usize, declared_reply_capacity) =
            validate_call_shape(request_len, reply_capacity)?;
        let endpoint = KernelEndpointHandle::from_raw(endpoint);
        ipc_trace!(
            "ipc call start: endpoint={} request_ptr={:#x} request_len={} reply_ptr={:#x} reply_capacity={}",
            endpoint.raw(),
            request_ptr,
            request_len,
            reply_ptr,
            reply_capacity
        );
        let call_deadline = service_ipc_deadline_after(timeout_ms);
        let start_ticks = crate::arch::rtc::ticks();
        note_fast_ipc(IpcFastCounter::AdmissionAttempt);
        let (request, reply_deadline) = match try_fast_ipc_call(
            endpoint, request_ptr, request_len_usize, reply_ptr, declared_reply_capacity,
            timeout_ms, call_deadline, &retained_mm, authorized_service_id,
        )? {
            UserCall::Completed(len) => return Ok(len as u64),
            UserCall::Queue { request, deadline } => (request, deadline),
        };
        note_fast_ipc(IpcFastCounter::AdmissionFallback);
        let mut cycle_mark = phase_mark();
        let request_len_bytes = request.len();
        // The fast path validates the reply range before the request is
        // published; the queued path must too, or the service executes the request
        // and the caller then fails with EFAULT/EINVAL for a bad output buffer.
        if declared_reply_capacity != 0 {
            usermem::validate_retained_user_write_buffers(
                &retained_mm,
                &[(reply_ptr, declared_reply_capacity)],
            )
            .map_err(user_pointer_error_to_linux_errno)?;
        }
        ipc_trace!(
            "ipc call copied: endpoint={} request_len={}",
            endpoint.raw(),
            request_len_bytes
        );
        let copy_ticks = crate::arch::rtc::ticks();
        if reply_deadline_expired(reply_deadline) {
            return Err(LINUX_ETIMEDOUT);
        }
        cycle_mark = charge_phase(IpcCallPhase::EnqueueDeadline, cycle_mark);
        let QueuedReply { response, send_ticks, .. } = call_queued_and_wait_payload(
            endpoint,
            request,
            &[],
            0,
            reply_deadline,
            QueuedOrigin::Timed(timeout_ms),
        )?;
        let wait_ticks = crate::arch::rtc::ticks();
        let _ = charge_phase(IpcCallPhase::Enqueue, cycle_mark);
        ipc_trace!("ipc call completed: endpoint={}", endpoint.raw());
        finish_ipc_call_response(
            "call",
            endpoint.raw(),
            request_len_bytes,
            response.as_slice(),
            &[],
            reply_ptr,
            declared_reply_capacity,
            None,
            start_ticks,
            copy_ticks,
            copy_ticks,
            send_ticks,
            wait_ticks,
        )
    })())
}

/// A retry carries the exact user snapshot and absolute service deadline.
/// Never fetch user bytes again or renew a shorter service budget on rollback.
enum UserCall {
    Completed(usize),
    Queue { request: kernel_ipc_runtime::api::EndpointPayload, deadline: Deadline },
}

fn try_fast_ipc_call(
    endpoint: KernelEndpointHandle,
    request_ptr: u64,
    request_len: usize,
    reply_ptr: u64,
    declared_capacity: usize,
    timeout_ms: u64,
    call_deadline: Deadline,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    authorized_service_id: Option<u64>,
) -> Result<UserCall, i64> {
    use kernel_ipc_runtime::api::{EndpointPayload, PooledPayloadWriter};
    let copy_mark = phase_mark();
    // No message exceeds `IPC_FAST_MAX_BYTES`, so a larger declared capacity can
    // never be filled: the frame needs no more than that, and the caller's range
    // is still validated at its full declared size below.
    let reply_capacity = declared_capacity.min(kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES);
    let mut inline = [0_u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES];
    let mut spill = EndpointPayload::empty();
    let rejected = |error| {
        note_fast_ipc(IpcFastCounter::CallerMmRejected);
        user_pointer_error_to_linux_errno(error)
    };
    let bytes = if request_len <= inline.len() {
        let request = &mut inline[..request_len];
        usermem::copy_from_retained_user_and_validate_write(
            retained_mm, request_ptr, request, reply_ptr, declared_capacity,
        ).map_err(rejected)?;
        FastBytes::Borrowed(request)
    } else {
        let mut writer = PooledPayloadWriter::try_reserve(request_len)
            .map_err(ipc_error_to_linux_errno)?
            .ok_or(LINUX_EINVAL)?;
        usermem::copy_from_retained_user_uninit_and_validate_write(
            retained_mm, request_ptr, writer.spare_capacity_mut(), reply_ptr, declared_capacity,
        ).map_err(rejected)?;
        // SAFETY: success initialized the entire requested slice, not the class tail.
        spill = EndpointPayload::from_pooled(unsafe { writer.finish() });
        FastBytes::Moving(&mut spill)
    };
    let _ = charge_phase(IpcCallPhase::CopyRequest, copy_mark);
    let request = bytes.as_slice();
    // A detached library read is completed by a VFS worker, not by
    // its receive thread. Never publish it as a task-owned rendezvous.
    let detached = authorized_service_id
        .and_then(|service| vfs_detached_library_deadline_ns(service, request))
        .is_some();
    let deadline = service_reply_deadline_for_authorized_service(
        authorized_service_id, request, timeout_ms,
    ).min(call_deadline);
    if !detached
        && let Some(response) = try_fast_ipc_call_bytes::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            retained_mm.process_id(),
            retained_mm.thread_id(),
            bytes,
            reply_capacity,
            0,
            deadline,
            None,
        )?
    {
        if response.len != 0 {
            usermem::write_retained_user_bytes(retained_mm, reply_ptr, response.data())
                .map_err(user_pointer_error_to_linux_errno)?;
        }
        return Ok(UserCall::Completed(response.len));
    }
    let request = if request_len <= inline.len() {
        EndpointPayload::try_from_slice(&inline[..request_len]).map_err(ipc_error_to_linux_errno)?
    } else {
        assert_eq!(spill.len(), request_len, "queued retry lost the request snapshot");
        spill
    };
    Ok(UserCall::Queue { request, deadline })
}

pub(super) struct FastCallResponse<const N: usize> {
    len: usize,
    bytes: [u8; N],
    /// The whole response when it is larger than the inline image.
    spill: Option<kernel_ipc_runtime::api::EndpointPayload>,
    /// Broker-prepared descriptors delivered on a handle-capable rendezvous.
    handles: Vec<KernelTransferredHandle>,
}

impl<const N: usize> FastCallResponse<N> {
    fn data(&self) -> &[u8] {
        match &self.spill {
            Some(spill) => spill,
            None => &self.bytes[..self.len],
        }
    }

    /// Moves a spilled response out without a copy; an inline one is copied
    /// once into an exact-length vector.
    fn into_vec(self) -> Vec<u8> {
        match self.spill {
            Some(spill) => spill.into_vec(),
            None => self.bytes[..self.len].to_vec(),
        }
    }
}

fn try_fast_ipc_call_bytes<const N: usize>(
    endpoint: KernelEndpointHandle,
    caller_process_id: u64,
    task_id: u64,
    mut request: FastBytes<'_>,
    reply_capacity: usize,
    handle_capacity: usize,
    deadline_at: Deadline,
    direct_frame: Option<*mut SyscallFrame>,
) -> Result<Option<FastCallResponse<N>>, i64> {
    // Only the standard inline image can receive a spilled response; the register
    // image (N < 256) keeps its exact inline limit.
    let capacity_limit = if N >= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES {
        kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES
    } else {
        N
    };
    if request.as_slice().len() > kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES || reply_capacity > capacity_limit {
        note_fast_ipc(IpcFastCounter::FallbackShape);
        return Ok(None);
    }
    let mut fast_mark = phase_mark();
    // The deadline is fixed before transport selection, including rollback and
    // queued fallback. Neither a provider restart nor admission retries renew it.
    if reply_deadline_expired(deadline_at) {
        return Err(LINUX_ETIMEDOUT);
    }
    fast_mark = charge_phase(IpcCallPhase::FastDeadline, fast_mark);
    let admission = ipc_call_admission::reserve(task_id)?;
    fast_mark = charge_phase(IpcCallPhase::FastAdmission, fast_mark);
    let (reply, receiver_task_id) =
        match kernel_ipc_runtime::api::endpoint::reserve_fast_call_with_response_capacity(
            endpoint,
            caller_process_id,
            task_id,
            &mut request,
            reply_capacity,
            Some(admission.scheduling_context),
        ) {
            Ok(reservation) => reservation,
            Err(kernel_ipc_runtime::api::IpcError::NoMemory) => {
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                note_fast_ipc(IpcFastCounter::FallbackNoFrame);
                return Ok(None);
            }
            Err(error) => {
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                return Err(ipc_error_to_linux_errno(error));
            }
        };
    fast_mark = charge_phase(IpcCallPhase::FastRuntime, fast_mark);
    note_fast_ipc(IpcFastCounter::ReservationPublished);

    if !multitask::arm_block_current_task_on_reply(reply.raw()) {
        match rollback_fast_call(endpoint, reply, task_id, receiver_task_id, &mut request)? {
            // Nothing was published: the slow path re-arms with its own
            // bounded retry instead of failing the caller on a transient
            // refusal.
            FastRollback::RolledBack => {
                note_fast_ipc(IpcFastCounter::FallbackDeadlineArm);
                return Ok(None);
            }
            FastRollback::ReceiverOwnsRequest => {
                // The server is executing the request; nobody can wait for its
                // answer, so cancel it exactly as the slow path does.
                bind_or_cancel_receiver_owned_reservation(reply, task_id, receiver_task_id);
                cancel_reply_wait(reply, task_id, ReplyCancelReason::InvalidArm);
            }
        }
        return Err(LINUX_EINVAL);
    }
    let handed_off = if !arm_reply_deadline_waiter(task_id, deadline_at) {
        let _ = multitask::cancel_block_current_task();
        if rollback_fast_call(endpoint, reply, task_id, receiver_task_id, &mut request)?
            == FastRollback::RolledBack
        {
            note_fast_ipc(IpcFastCounter::FallbackDeadlineArm);
            return Ok(None);
        }
        // A receiver already took the request: falling back to the slow path
        // would send it a second time. Wait for this request's response.
        bind_or_cancel_receiver_owned_reservation(reply, task_id, receiver_task_id);
        false
    } else {
        fast_mark = charge_phase(IpcCallPhase::FastArm, fast_mark);
        // The request became visible at `reserve_fast_call_with_response_capacity`
        // before the reply wait was armed. A receiver on another CPU can take,
        // answer, and issue its reply wake (observed as NotWaiting) before
        // `arm_block_current_task_on_reply` executes. Recheck while armed so we
        // never commit a sleep or spurious receiver wake for a reply that is
        // already published and whose wake was already spent.
        let mut reply_handles = Vec::new();
        match observe_inline_reply(deadline_at, Deadline::now, || {
            let response = take_inline_reply::<N>(
                reply,
                task_id,
                reply_capacity,
                handle_capacity,
                InlineReplyTransport::Rendezvous,
                &mut reply_handles,
            );
            fast_mark = charge_phase(IpcCallPhase::FastTake, fast_mark);
            response
        }) {
            Ok(None) => {}
            result => {
                // Neither `commit_fast_ipc_call_handoff_*` nor
                // `bind_or_cancel_receiver_owned_reservation` ran yet, so
                // `task_id`'s unbound donation reservation must be cleared on
                // both early `Ok(Some(_))` and `Err(_)` exits; otherwise
                // `find_reservation` refuses every later IPC call with ENOSPC.
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                return finish_armed_inline_reply(reply, task_id, true, result, &mut reply_handles)
                    .map(|mut response| {
                        response.handles = reply_handles;
                        Some(response)
                    });
            }
        }
        let handoff = match direct_frame {
            // SAFETY: `registers::call` owns no guard below its syscall frame at
            // this point (the SIMD marker is re-adopted by the resume entry); the
            // record is written first, and a committed handoff does not return.
            Some(frame) => unsafe {
                park_register_call(frame, endpoint.raw(), reply.raw(), deadline_at);
                multitask::commit_fast_ipc_call_handoff_direct(
                    endpoint.raw(),
                    reply.raw(),
                    receiver_task_id,
                    crate::user::syscall::fast_ipc_parked_resume_address(),
                    crate::user::syscall::register_ipc_frame_address(&*frame),
                )
            },
            None => multitask::commit_fast_ipc_call_handoff_and_yield(
                endpoint.raw(),
                reply.raw(),
                receiver_task_id,
            ),
        };
        fast_mark = charge_phase(IpcCallPhase::FastHandoff, fast_mark);
        disarm_reply_deadline_waiter(task_id);
        let committed = matches!(
            handoff,
            multitask::FastIpcCallHandoffOutcome::CommittedSameCpu
                | multitask::FastIpcCallHandoffOutcome::CommittedCrossCpu
        );
        if !committed {
            note_fast_ipc(IpcFastCounter::HandoffRejected);
            note_fast_ipc_handoff_rejection(handoff);
            let _ = multitask::cancel_block_current_task();
            if rollback_fast_call(endpoint, reply, task_id, receiver_task_id, &mut request)?
                == FastRollback::RolledBack
            {
                note_fast_ipc(IpcFastCounter::FallbackScheduler);
                return Ok(None);
            }
            // The receiver took the request while the handoff was refused
            // (it was between its receive arm and block commit). Its reply is
            // coming: wait for it instead of resending via the slow path.
            bind_or_cancel_receiver_owned_reservation(reply, task_id, receiver_task_id);
        }
        committed
    };
    if handed_off {
        note_fast_ipc(IpcFastCounter::HandoffCommitted);
    }

    collect_inline_reply::<N>(
        reply, task_id, deadline_at, reply_capacity, handle_capacity, fast_mark,
        InlineReplyTransport::Rendezvous, direct_frame,
    ).map(Some)
}

#[derive(Clone, Copy)]
pub(super) enum InlineReplyTransport {
    Rendezvous,
    Queued,
}

/// Representation-specific take only; both transports share the deadline,
/// arm/recheck, cancellation and direct-park protocol below. Queued descriptor
/// rejection and ledger settlement stay with the existing owning transaction.
#[inline]
pub(super) fn take_inline_reply<const N: usize>(
    reply: KernelReplyHandle,
    task_id: u64,
    reply_capacity: usize,
    handle_capacity: usize,
    transport: InlineReplyTransport,
    out_handles: &mut Vec<KernelTransferredHandle>,
) -> Result<Option<FastCallResponse<N>>, i64> {
    let response = match transport {
        InlineReplyTransport::Rendezvous if handle_capacity == 0 => {
            match kernel_ipc_runtime::api::endpoint::take_fast_response_inline::<N>(reply, task_id)
                .map_err(ipc_error_to_linux_errno)?
            {
                kernel_ipc_runtime::api::FastEndpointResponseTake::Pending => return Ok(None),
                kernel_ipc_runtime::api::FastEndpointResponseTake::Error(error) => {
                    note_fast_ipc(IpcFastCounter::CallerTerminalError);
                    return Err(ipc_error_to_linux_errno(error));
                }
                kernel_ipc_runtime::api::FastEndpointResponseTake::Response {
                    response_len, response,
                } => FastCallResponse {
                    len: response_len,
                    bytes: response,
                    spill: None,
                    handles: Vec::new(),
                },
                kernel_ipc_runtime::api::FastEndpointResponseTake::Spilled(spill) => {
                    FastCallResponse {
                        len: spill.len(),
                        bytes: [0; N],
                        spill: Some(spill),
                        handles: Vec::new(),
                    }
                }
            }
        }
        InlineReplyTransport::Rendezvous => {
            debug_assert!(N >= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES);
            match kernel_ipc_runtime::api::endpoint::take_fast_response_with_handles(
                reply, task_id, handle_capacity,
            )
            .map_err(ipc_error_to_linux_errno)?
            {
                kernel_ipc_runtime::api::FastEndpointResponseWithHandlesTake::Pending => {
                    return Ok(None);
                }
                kernel_ipc_runtime::api::FastEndpointResponseWithHandlesTake::Error {
                    error,
                    handles,
                } => {
                    if !handles.is_empty() {
                        drop_transfer_descriptors(handles.as_slice());
                    }
                    note_fast_ipc(IpcFastCounter::CallerTerminalError);
                    return Err(ipc_error_to_linux_errno(error));
                }
                kernel_ipc_runtime::api::FastEndpointResponseWithHandlesTake::Response {
                    response_len,
                    response,
                    spill,
                    handles,
                } => {
                    if response_len > reply_capacity {
                        if !handles.is_empty() {
                            drop_transfer_descriptors(handles.as_slice());
                        }
                        return Err(LINUX_EOVERFLOW);
                    }
                    let mut out = [0; N];
                    if spill.is_none() {
                        out[..response_len].copy_from_slice(&response[..response_len]);
                    }
                    // Stashed separately so `observe_inline_reply` discarding on
                    // expiry cannot drop descriptors without returning them.
                    *out_handles = handles;
                    FastCallResponse {
                        len: response_len,
                        bytes: out,
                        spill,
                        handles: Vec::new(),
                    }
                }
            }
        }
        InlineReplyTransport::Queued => {
            let Some((bytes, handles)) = reply_wait::take_endpoint_response_for_wait(reply, 0)? else {
                return Ok(None);
            };
            debug_assert!(handles.is_empty());
            copy_inline_reply::<N>(&bytes)?
        }
    };
    if response.len > reply_capacity {
        if !out_handles.is_empty() {
            drop_transfer_descriptors(out_handles.as_slice());
            out_handles.clear();
        }
        return Err(LINUX_EOVERFLOW);
    }
    note_fast_ipc(IpcFastCounter::CallerResponse);
    Ok(Some(response))
}

fn copy_inline_reply<const N: usize>(bytes: &[u8]) -> Result<FastCallResponse<N>, i64> {
    if bytes.len() > N {
        return Err(LINUX_EOVERFLOW);
    }
    let mut response = FastCallResponse {
        len: bytes.len(),
        bytes: [0; N],
        spill: None,
        handles: Vec::new(),
    };
    response.bytes[..bytes.len()].copy_from_slice(bytes);
    Ok(response)
}

/// The same deadline-observation rule for both transports, independently
/// witnessed with a clock that advances during the take. Never invoke a take
/// after visible expiry and never publish bytes observed across expiry.
fn observe_inline_reply<T>(
    deadline_at: Deadline,
    mut now: impl FnMut() -> Deadline,
    take: impl FnOnce() -> Result<Option<T>, i64>,
) -> Result<Option<T>, i64> {
    if now() >= deadline_at {
        return Err(LINUX_ETIMEDOUT);
    }
    let response = take();
    if matches!(&response, Ok(Some(_))) && now() >= deadline_at {
        diagnostics::note_ready_reply_discarded_at_expiry(0);
        Err(LINUX_ETIMEDOUT)
    } else {
        response
    }
}

fn finish_armed_inline_reply<const N: usize>(
    reply: KernelReplyHandle,
    task_id: u64,
    armed: bool,
    result: Result<Option<FastCallResponse<N>>, i64>,
    reply_handles: &mut Vec<KernelTransferredHandle>,
) -> Result<FastCallResponse<N>, i64> {
    disarm_reply_deadline_waiter(task_id);
    if armed {
        let _ = multitask::cancel_block_current_task();
    }
    if let Err(errno) = result {
        if !reply_handles.is_empty() {
            drop_transfer_descriptors(reply_handles.as_slice());
            reply_handles.clear();
        }
        let reason = if errno == LINUX_ETIMEDOUT {
            note_fast_ipc(IpcFastCounter::CallerDeadline);
            ReplyCancelReason::DeadlineAfterArm
        } else if errno == LINUX_EOVERFLOW {
            ReplyCancelReason::TransferCapacity
        } else {
            ReplyCancelReason::InvalidCommit
        };
        cancel_reply_wait(reply, task_id, reason);
        return Err(errno);
    }
    result.map(|response| response.expect("terminal inline take"))
}

/// Common inline reply wait, including queued register calls and spurious
/// resumes. There are at most two takes per turn. Expiry on either side of a
/// take wins over publication, exactly as in the handle-bearing wait.
/// `direct_frame` is register-only; no owned resource may cross its block.
fn collect_inline_reply<const N: usize>(
    reply: KernelReplyHandle,
    task_id: u64,
    deadline_at: Deadline,
    reply_capacity: usize,
    handle_capacity: usize,
    mut fast_mark: u64,
    transport: InlineReplyTransport,
    direct_frame: Option<*mut SyscallFrame>,
) -> Result<FastCallResponse<N>, i64> {
    debug_assert!(direct_frame.is_none() || handle_capacity == 0);
    if let Some(frame) = direct_frame {
        // SAFETY: register entry/resume owns the live syscall frame. Only this
        // scalar record survives a direct block, including a spurious resume.
        unsafe {
            crate::user::syscall::register_ipc_park_record(frame).write(
                crate::user::syscall::ParkRecord {
                    kind: match transport {
                        InlineReplyTransport::Rendezvous => crate::user::syscall::park_kind::CALL,
                        InlineReplyTransport::Queued => crate::user::syscall::park_kind::CALL_QUEUED,
                    },
                    endpoint: 0,
                    reply: reply.raw(),
                    deadline_at,
                    ..crate::user::syscall::ParkRecord::empty()
                },
            );
        }
    }
    loop {
        for armed in [false, true] {
            let mut reply_handles = Vec::new();
            let take = observe_inline_reply(deadline_at, Deadline::now, || {
                let response = take_inline_reply::<N>(
                    reply, task_id, reply_capacity, handle_capacity, transport, &mut reply_handles,
                );
                fast_mark = charge_phase(IpcCallPhase::FastTake, fast_mark);
                response
            });
            match take {
                Ok(None) => {}
                result => {
                    return finish_armed_inline_reply(
                        reply, task_id, armed, result, &mut reply_handles,
                    )
                    .map(|mut response| {
                        response.handles = reply_handles;
                        response
                    });
                }
            }
            if !armed {
                if !multitask::arm_block_current_task_on_reply(reply.raw()) {
                    // Transient: see `wait_for_reply_with_deadline`.
                    if let Err(errno) = reply_wait::retry_refused_reply_arm(task_id, deadline_at) {
                        let reason = if errno == LINUX_ETIMEDOUT {
                            ReplyCancelReason::DeadlineBeforeArm
                        } else {
                            ReplyCancelReason::InvalidArm
                        };
                        cancel_reply_wait(reply, task_id, reason);
                        return Err(errno);
                    }
                    break;
                }
                if !arm_reply_deadline_waiter(task_id, deadline_at) {
                    let _ = multitask::cancel_block_current_task();
                    multitask::yield_now();
                    break;
                }
            } else {
                let committed = match direct_frame {
                    // SAFETY: only register entry/resume supplies a frame. Its
                    // park record already carries reply/transport/deadline;
                    // all take results and their Vecs were dropped above.
                    Some(frame) => unsafe {
                        multitask::commit_block_current_task_direct(
                            crate::user::syscall::fast_ipc_parked_resume_address(),
                            crate::user::syscall::register_ipc_frame_address(&*frame),
                        )
                    },
                    None => multitask::commit_block_current_task_and_yield(),
                };
                disarm_reply_deadline_waiter(task_id);
                if committed.is_none() {
                    cancel_reply_wait(reply, task_id, ReplyCancelReason::InvalidCommit);
                    return Err(LINUX_EINVAL);
                }
            }
        }
    }
}

/// Describe a register `CALL` that is about to block through the direct schedule.
///
/// # Safety
/// `frame` is the live syscall frame of the calling task's register-IPC syscall.
unsafe fn park_register_call(
    frame: *mut SyscallFrame,
    endpoint: u64,
    reply: u64,
    deadline_at: Deadline,
) {
    // SAFETY: the caller contract above.
    unsafe {
        crate::user::syscall::register_ipc_park_record(frame).write(
            crate::user::syscall::ParkRecord {
                kind: crate::user::syscall::park_kind::CALL,
                endpoint,
                reply,
                deadline_at,
                ..crate::user::syscall::ParkRecord::empty()
            },
        );
    }
}

/// Describe a register `REPLY_RECV` receive that is about to block through the
/// direct schedule.
///
/// # Safety
/// `frame` is the live syscall frame of the calling task's register-IPC syscall.
unsafe fn park_register_recv(frame: *mut SyscallFrame, endpoint: u64) {
    // SAFETY: the caller contract above.
    unsafe {
        crate::user::syscall::register_ipc_park_record(frame).write(
            crate::user::syscall::ParkRecord {
                kind: if (*frame).rax == rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV {
                    crate::user::syscall::park_kind::RECV
                } else {
                    crate::user::syscall::park_kind::RECV_INITIAL
                },
                endpoint,
                reply: 0,
                deadline_at: Deadline::at_monotonic_nanos(0),
                ..crate::user::syscall::ParkRecord::empty()
            },
        );
    }
}

/// Describe a bounded `IPC_REGISTER_NET_MODE` receive that is about to block
/// through the direct schedule, retaining `RX_WAITER` and `tx_epoch` custody.
///
/// # Safety
/// `frame` is the live syscall frame of the calling task's register-IPC syscall.
unsafe fn park_register_net_recv(
    frame: *mut SyscallFrame,
    endpoint: u64,
    deadline_at: Option<Deadline>,
    tx_epoch: u64,
    with_net: bool,
    net_wait: kernel_io_manager::api::network::ParkedNetWait,
) {
    let mut net_flags = if deadline_at.is_some() {
        crate::user::syscall::NET_PARK_FLAG_HAS_DEADLINE
    } else {
        0
    };
    if with_net {
        net_flags |= crate::user::syscall::NET_PARK_FLAG_WITH_NET;
    }
    // SAFETY: the caller contract above.
    unsafe {
        crate::user::syscall::register_ipc_park_record(frame).write(
            crate::user::syscall::ParkRecord {
                kind: if (*frame).rax == rustos_user_abi::syscall::SYS_RUSTOS_IPC_REGISTER_REPLY_RECV {
                    crate::user::syscall::park_kind::NET_RECV
                } else {
                    crate::user::syscall::park_kind::NET_RECV_INITIAL
                },
                endpoint,
                reply: 0,
                deadline_at: deadline_at.unwrap_or_else(|| Deadline::at_monotonic_nanos(0)),
                tx_epoch,
                net_flags,
                net_wait,
                _pad: 0,
            },
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FastRollback {
    /// The unpublished request was withdrawn and the receiver re-parked.
    RolledBack,
    /// A receiver already took the request; its response will still arrive.
    ReceiverOwnsRequest,
}

/// A receiver took a fast frame before the sender's handoff committed, so no
/// trap or receive path will bind the caller's `reply == 0` reservation. Bind it
/// to the receiver that now executes the request; when that is no longer
/// possible (the reply already completed or was cancelled) drop the
/// reservation. Either way nothing may outlive the call: `find_reservation`
/// refuses every later call from this task while one is left behind.
fn bind_or_cancel_receiver_owned_reservation(
    reply: KernelReplyHandle,
    caller_task_id: u64,
    receiver_task_id: u64,
) {
    if !multitask::bind_reserved_ipc_priority(reply.raw(), caller_task_id, receiver_task_id) {
        let _ = multitask::cancel_ipc_priority_reservation(caller_task_id);
    }
}

fn rollback_fast_call(
    endpoint: KernelEndpointHandle,
    reply: KernelReplyHandle,
    caller_task_id: u64,
    receiver_task_id: u64,
    request: &mut FastBytes<'_>,
) -> Result<FastRollback, i64> {
    note_fast_ipc(IpcFastCounter::Rollback);
    let rollback = match kernel_ipc_runtime::api::endpoint::rollback_fast_call(
        endpoint,
        reply,
        caller_task_id,
        receiver_task_id,
    ) {
        Ok(rollback) => rollback,
        Err(_)
            if kernel_ipc_runtime::api::endpoint::fast_request_owned_by_receiver(
                reply,
                caller_task_id,
            ) =>
        {
            return Ok(FastRollback::ReceiverOwnsRequest);
        }
        Err(error) => {
            // No reply edge exists yet, so the unbound reservation would
            // otherwise outlive the call and refuse this task's next one.
            let _ = multitask::cancel_ipc_priority_reservation(caller_task_id);
            return Err(ipc_error_to_linux_errno(error));
        }
    };
    if let (FastBytes::Moving(payload), Some(spill)) = (request, rollback.request_spill) {
        **payload = spill;
    }
    if let Some(custody) = rollback.scheduling_context {
        assert!(
            multitask::settle_ipc_reply_scheduling_context(reply.raw(), custody),
            "fast IPC rollback returned stale scheduling-context custody"
        );
    }
    let _ = multitask::cancel_ipc_priority_reservation(caller_task_id);
    Ok(FastRollback::RolledBack)
}

pub(super) fn read_retained_user_struct_as<T: Copy + Default>(
    retained: &multitask::RetainedCurrentUserAddressSpace,
    ptr: u64,
) -> LinuxResult<T> {
    usermem::with_retained_user_access(retained, |user| user.read_struct::<T>(ptr))
        .map_err(address_space_error_to_linux_errno)?
        .map_err(user_pointer_error_to_linux_errno)
}

pub(super) fn syscall_linux_rustos_ipc_recv(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
) -> u64 {
    ipc_trace!(
        "ipc recv start: endpoint={} request_ptr={:#x} request_capacity={} reply_cap_ptr={:#x}",
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr
    );
    linux_result((|| {
        let (endpoint, task_id, _process_id, request_capacity, retained_mm) =
            prepare_recv_buffers(endpoint, request_ptr, request_capacity, reply_cap_ptr, None, None)?;
        let outputs = handle_receive::ReceiveOutputs::new(
            &retained_mm,
            request_ptr,
            reply_cap_ptr,
            None,
            None,
        );
        recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            task_id,
            request_capacity,
            None,
            None,
            ReceiveDestination::UserWithHandles(outputs),
        )
        .map(|(received, _yielded)| received as u64)
        .map_err(|(errno, _yielded)| errno)
    })())
}

pub(super) fn syscall_linux_rustos_ipc_try_recv(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
) -> u64 {
    ipc_trace!(
        "ipc try recv start: endpoint={} request_ptr={:#x} request_capacity={} reply_cap_ptr={:#x}",
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr
    );
    linux_result(
        recv_endpoint_once(endpoint, request_ptr, request_capacity, reply_cap_ptr)
            .map(|received| received as u64),
    )
}

pub(super) fn syscall_linux_rustos_ipc_try_recv_with_sender(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> u64 {
    // Sender identity is metadata on a receive capability, not rootd policy.
    // `recv_endpoint_once_with_sender` re-authorizes the exact endpoint owner
    // before exposing either request bytes or kernel-stamped caller identity.
    linux_result(
        recv_endpoint_once_with_sender(
            endpoint,
            request_ptr,
            request_capacity,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
        )
        .map(|received| received as u64),
    )
}

pub(super) fn syscall_linux_rustos_ipc_recv_with_sender(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> u64 {
    linux_result((|| {
        let (endpoint, task_id, _process_id, request_capacity, retained_mm) =
            prepare_recv_buffers(
                endpoint,
                request_ptr,
                request_capacity,
                reply_cap_ptr,
                Some((sender_pid_ptr, sender_tid_ptr)),
                None,
            )?;
        recv_with_sender_blocking_prepared(
            endpoint,
            task_id,
            &retained_mm,
            request_ptr,
            request_capacity,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
            None,
        )
        .map(|(received, _yielded)| received as u64)
        .map_err(|(errno, _yielded)| errno)
    })())
}

/// Receive one request, or give up once `timeout_ms` has passed.
///
/// # Why `EAGAIN` and not `ETIMEDOUT`
/// An expired budget here means precisely what an empty `IPC_TRY_RECV` means:
/// nothing was queued. Callers of this syscall are supervisors that alternate
/// between draining an endpoint and servicing other sources, so the empty
/// answer has to be the same errno they already handle, or every one of them
/// grows a second "nothing happened" branch that is easy to get wrong.
/// `ETIMEDOUT` stays reserved for the *call* side, where a deadline means a
/// peer failed to answer and the reply identity had to be cancelled.
fn syscall_linux_rustos_ipc_recv_with_sender_bounded(
    args_ptr: u64,
    timeout_ms: u64,
    with_net: bool,
) -> u64 {
    use kernel_io_manager::api::network::PacketProgress;
    use rustos_user_abi::syscall::{NET_RECV_EVENT_PENDING, NET_RECV_WAIT_STREAM_TX_ONLY, NET_RECV_WAIT_TX_SPACE};

    linux_result((|| {
        let tx_space = with_net && timeout_ms & NET_RECV_WAIT_TX_SPACE != 0;
        let stream_only = with_net && timeout_ms & NET_RECV_WAIT_STREAM_TX_ONLY != 0;
        if stream_only && tx_space { return Err(LINUX_EINVAL); }
        let timeout_ms = if with_net {
            timeout_ms & !(NET_RECV_WAIT_TX_SPACE | NET_RECV_WAIT_STREAM_TX_ONLY)
        } else { timeout_ms };
        if !bounded_ipc_call_timeout_is_valid(timeout_ms) {
            return Err(LINUX_EINVAL);
        }
        if with_net {
            super::marshal::require_service_capability(rustos_user_abi::syscall::ServiceCapability::NetPolicy)?;
        }
        let retained_mm =
            usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
        let args: rustos_user_abi::syscall::IpcRecvWithSenderArgs =
            read_retained_user_struct_as(&retained_mm, args_ptr)?;
        let (endpoint, task_id, process_id, request_capacity, retained_mm) =
            prepare_recv_with_sender_retained(
                args.endpoint,
                args.request_ptr,
                args.request_capacity,
                args.reply_cap_ptr,
                args.sender_pid_ptr,
                args.sender_tid_ptr,
                retained_mm,
            )?;
        let deadline_at = service_ipc_deadline_after(timeout_ms);
        let net_publication = if with_net {
            let publication = service_publication(linux_abi::IPC_SERVICE_NETD)
                .filter(|&(_, owner, _)| owner == process_id)
                .ok_or(LINUX_EPERM)?;
            if publication.0 != endpoint.raw() && !stream_only {
                return Err(LINUX_EPERM);
            }
            Some(publication)
        } else { None };
        let tx_epoch = net_publication
            .filter(|_| super::stream_tx::enabled() || super::stream_tx::udp::enabled())
            .map(|(_, _, epoch)| (epoch, endpoint.raw()));
        let net_wait = if let Some(expected) = net_publication.filter(|_| !stream_only) {
            let progress = if tx_space { PacketProgress::TransmitSpace } else { PacketProgress::Receive };
            kernel_io_manager::api::network::prepare_endpoint_net_wait(progress, || {
                service_publication(linux_abi::IPC_SERVICE_NETD) == Some(expected)
                    && !multitask::is_user_process_exiting(process_id)
            }).map_err(|err| match err {
                // A live predecessor's claim is not a progress/expiry event.
                kernel_io_manager::api::network::PacketError::Busy => LINUX_EBUSY,
                _ => super::broker_ops::packet_error_to_linux_errno(err),
            })?
        } else {
            None
        };
        recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint, task_id, request_capacity, Some(deadline_at), None,
            ReceiveDestination::User {
                retained_mm: &retained_mm,
                request_ptr: args.request_ptr,
                reply_cap_ptr: args.reply_cap_ptr,
                sender_pid_ptr: args.sender_pid_ptr,
                sender_tid_ptr: args.sender_tid_ptr,
                net_wait: net_wait.as_ref(),
                tx_epoch,
            },
        )
        .map(|(received, _yielded)| {
            let net_pending = net_wait.as_ref().is_some_and(|wait| wait.ready())
                || tx_epoch.is_some_and(|(epoch, ep)| {
                    super::stream_tx::has_ready_for_endpoint(epoch, ep)
                });
            received as u64 | if net_pending { NET_RECV_EVENT_PENDING } else { 0 }
        })
        .map_err(|(errno, _yielded)| errno)
    })())
}

fn prepare_recv_with_sender_retained(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
    retained_mm: multitask::RetainedCurrentUserAddressSpace,
) -> Result<
    (
        KernelEndpointHandle,
        u64,
        u64,
        usize,
        multitask::RetainedCurrentUserAddressSpace,
    ),
    i64,
> {
    prepare_recv_buffers(
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr,
        Some((sender_pid_ptr, sender_tid_ptr)),
        Some(retained_mm),
    )
}

fn prepare_recv_buffers(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender: Option<(u64, u64)>,
    retained_mm: Option<multitask::RetainedCurrentUserAddressSpace>,
) -> Result<
    (
        KernelEndpointHandle,
        u64,
        u64,
        usize,
        multitask::RetainedCurrentUserAddressSpace,
    ),
    i64,
> {
    let retained_mm = match retained_mm {
        Some(mm) => mm,
        None => usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?,
    };
    let (endpoint, task_id, process_id, request_capacity, retained_mm) =
        prepare_recv_identity(endpoint, request_capacity, retained_mm)?;
    let mut buffers = [
        (request_ptr, request_capacity),
        (reply_cap_ptr, size_of::<u64>()),
        (0, 0),
        (0, 0),
    ];
    let count = if let Some((sender_pid_ptr, sender_tid_ptr)) = sender {
        buffers[2] = (sender_pid_ptr, size_of::<u64>());
        buffers[3] = (sender_tid_ptr, size_of::<u64>());
        4
    } else {
        2
    };
    usermem::validate_retained_user_write_buffers(&retained_mm, &buffers[..count])
        .map_err(user_pointer_error_to_linux_errno)?;
    Ok((endpoint, task_id, process_id, request_capacity, retained_mm))
}

fn prepare_recv_identity(
    endpoint: u64,
    request_capacity: u64,
    retained_mm: multitask::RetainedCurrentUserAddressSpace,
) -> Result<
    (
        KernelEndpointHandle,
        u64,
        u64,
        usize,
        multitask::RetainedCurrentUserAddressSpace,
    ),
    i64,
> {
    let endpoint = KernelEndpointHandle::from_raw(endpoint);
    let task_id = retained_mm.thread_id();
    let process_id = retained_mm.process_id();
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(endpoint, process_id)
        .map_err(ipc_error_to_linux_errno)?;
    let request_capacity = usize::try_from(request_capacity).map_err(|_| LINUX_EINVAL)?;
    if request_capacity > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    Ok((endpoint, task_id, process_id, request_capacity, retained_mm))
}

#[allow(clippy::too_many_arguments)]
fn recv_with_sender_blocking_prepared(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    request_ptr: u64,
    request_capacity: usize,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
    deadline_at: Option<Deadline>,
) -> Result<(usize, bool), (i64, bool)> {
    recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
        endpoint,
        task_id,
        request_capacity,
        deadline_at,
        None,
        ReceiveDestination::User {
            retained_mm,
            request_ptr,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
            net_wait: None,
            tx_epoch: None,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn recv_with_sender_blocking_prepared_inner<const N: usize>(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    request_capacity: usize,
    deadline_at: Option<Deadline>,
    mut deferred_fast_reply: Option<fast_reply::DeferredFastReply>,
    mut destination: ReceiveDestination<'_>,
) -> Result<(usize, bool), (i64, bool)> {
    // An unfused `REPLY` left its caller wake for this task's next receive: it rides
    // this receive's block exactly as a fused `REPLY_RECV`'s reply does.
    if deferred_fast_reply.is_none()
        && let Some((reply, completion)) = multitask::take_deferred_fast_ipc_reply()
    {
        deferred_fast_reply = Some(fast_reply::DeferredFastReply::new(reply, completion));
    }

    let mut yielded = false;
    let take_mark = server_phase_mark();
    loop {
        use kernel_ipc_runtime::api::endpoint::{self, EndpointReceivePayload};
        // After a handoff, check BOTH the addressed frame and the ordinary
        // priority queue under one endpoint guard. No enrollment or latch
        // consumption here. A miss still requires arm + atomic recheck.
        let ready = yielded.then(|| {
            endpoint::receive_or_wait_inline_payload::<N>(
                endpoint, task_id, request_capacity, destination.handle_capacity(), false,
            )
        });
        let received = if let Some(result) = ready.filter(|r| !matches!(r, Ok(EndpointReceivePayload::Empty))) {
            result
        } else {
            if !multitask::arm_block_current_task_on_endpoint(endpoint.raw()) {
                if endpoint.raw() == 0 || multitask::current_task_id() != Some(task_id) {
                    return Err((LINUX_EINVAL, yielded));
                }
                multitask::yield_now();
                yielded = true;
                continue;
            }
            let may_wait = !destination.is_try_only()
                && deadline_at.is_none_or(|deadline| !deadline.reached())
                && !destination.net_wait().is_some_and(|wait| wait.arm_and_check())
                && !destination.stream_tx_ready();
            // Only bounded receives may return EAGAIN on owner notification.
            let result = if deadline_at.is_some() {
                endpoint::receive_or_wait_notifiable_inline_payload::<N>(
                    endpoint, task_id, request_capacity, destination.handle_capacity(), may_wait,
                )
            } else {
                endpoint::receive_or_wait_inline_payload::<N>(
                    endpoint, task_id, request_capacity, destination.handle_capacity(), may_wait,
                )
            };
            if !matches!(result, Ok(EndpointReceivePayload::Waiting)) {
                let _ = multitask::cancel_block_current_task();
            }
            result
        };
        match received {
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Fast(received)) => {
                note_fast_ipc(IpcFastCounter::ReceiverTaken);
                let write_mark = charge_server_phase(IpcServerPhase::RecvTake, take_mark);
                let result = destination
                    .write_fast(received)
                    .map_err(|errno| (errno, yielded));
                let _ = charge_server_phase(IpcServerPhase::RecvWrite, write_mark);
                return result.map(|received| (received, yielded));
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Queued((
                reply,
                request,
                handles,
                caller_task_id,
            ))) => {
                let write_mark = charge_server_phase(IpcServerPhase::RecvTake, take_mark);
                if let Err(errno) = destination.write_queued_handles(reply, &request, &handles, caller_task_id) {
                    drop_transfer_descriptors(handles.as_slice());
                    return Err((errno, yielded));
                }
                let _ = charge_server_phase(IpcServerPhase::RecvWrite, write_mark);
                let _ = multitask::inherit_ipc_priority(reply.raw(), caller_task_id, task_id);
                return Ok((request.len(), yielded));
            }
            // Expiry disables waiter publication, not delivery of a request
            // already queued. The non-waiting branch above withdrew the arm.
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Empty) => {
                return Err((LINUX_EAGAIN, yielded));
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Waiting) => {
                if let Some(deadline) = deadline_at {
                    if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
                        // Leaving the receiver waiter published while abandoning
                        // the block would let a sender hand this endpoint's next
                        // request to a task that is not waiting for it, and no
                        // other receiver would be woken. Withdraw it first.
                        kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                        let _ = multitask::cancel_block_current_task();
                        return Err((LINUX_EBUSY, yielded));
                    }
                }
                let committed = match destination.direct_frame() {
                    Some(frame) => {
                        let parked_wait = destination.arm_parked_net_wait();
                        if let Some((tx_epoch, with_net)) = destination.net_park_params() {
                            // SAFETY: `net_receive`/`net_reply_receive` own no guards
                            // below the syscall frame; `parked_wait` retains `RX_WAITER`
                            // custody if the direct block commits.
                            unsafe {
                                park_register_net_recv(
                                    frame,
                                    endpoint.raw(),
                                    deadline_at,
                                    tx_epoch,
                                    with_net,
                                    parked_wait,
                                );
                            }
                        } else {
                            // SAFETY: `receive`/`reply_receive` own no guards below the frame.
                            unsafe {
                                park_register_recv(frame, endpoint.raw());
                            }
                        }
                        let outcome = if let Some(deferred) = deferred_fast_reply.as_mut() {
                            // SAFETY: `deferred` was just taken out once for this direct commit.
                            unsafe {
                                deferred.commit_block_and_yield_direct(
                                    crate::user::syscall::fast_ipc_parked_resume_address(),
                                    crate::user::syscall::register_ipc_frame_address(&*frame),
                                )
                            }
                        } else {
                            assert!(
                                destination.is_net_register() || deadline_at.is_none(),
                                "register receive park needs an unbounded or net-register receive"
                            );
                            // SAFETY: register receive owns only scalar state here.
                            unsafe {
                                multitask::commit_block_current_task_direct(
                                    crate::user::syscall::fast_ipc_parked_resume_address(),
                                    crate::user::syscall::register_ipc_frame_address(&*frame),
                                )
                            }
                        };
                        destination.restore_parked_net_wait(task_id, parked_wait);
                        outcome
                    }
                    None => {
                        if let Some(deferred) = deferred_fast_reply.as_mut() {
                            deferred.commit_block_and_yield()
                        } else {
                            multitask::commit_block_current_task_and_yield()
                        }
                    }
                };
                // The commit consumed (or immediately settled) the deferred
                // reply. A wake-before-commit retry must not consume it twice.
                deferred_fast_reply = None;
                if deadline_at.is_some() {
                    crate::arch::rtc::disarm_sleep_waiter(task_id);
                    // A sender that woke this task already popped it from the
                    // endpoint's receiver list; a timer wake did not. Withdraw
                    // unconditionally - the second removal is a no-op, while a
                    // missed one is a permanently misrouted wake.
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                }
                match committed {
                    Some(true) => {
                        yielded = true;
                        if let Some(wait) = destination.net_wait() {
                            wait.note_parked_wake();
                        }
                    }
                    Some(false) => {
                        kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'c', 0, task_id);
                        continue;
                    }
                    None => {
                        kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'N', 0, task_id);
                        kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                        let _ = multitask::cancel_block_current_task();
                        return Err((LINUX_EINVAL, yielded));
                    }
                }
            }
            Err(err) => return Err((ipc_error_to_linux_errno(err), yielded)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NotifyWaitOutcome {
    Notified,
    TimedOut,
    Aborted,
}

/// RAII owner for a kernel-created `EndpointOwner::KernelNotify` endpoint.
///
/// Destroys the endpoint on drop and wakes any waiting receivers strictly
/// after the endpoint table lock is released.
pub(super) struct KernelNotifyEndpointGuard {
    endpoint: KernelEndpointHandle,
    process_id: u64,
}

impl KernelNotifyEndpointGuard {
    pub(super) fn new(
        process_id: u64,
        allowed_services: &[u64],
    ) -> Result<Self, kernel_ipc_runtime::api::IpcError> {
        let endpoint = kernel_ipc_runtime::api::create_kernel_notify_endpoint(process_id)?;
        let guard = Self {
            endpoint,
            process_id,
        };
        for &service_id in allowed_services {
            kernel_ipc_runtime::api::allow_notify_service_for_kernel_notify(
                guard.endpoint,
                process_id,
                service_id,
            )?;
        }
        Ok(guard)
    }

    pub(super) fn handle(&self) -> KernelEndpointHandle {
        self.endpoint
    }

    pub(super) fn endpoint_handle(&self) -> u64 {
        self.endpoint.raw()
    }
}

impl Drop for KernelNotifyEndpointGuard {
    fn drop(&mut self) {
        if let Ok(wake_set) = kernel_ipc_runtime::api::destroy_endpoint(
            self.endpoint,
            kernel_ipc_runtime::api::EndpointOwner::KernelNotify {
                process_id: self.process_id,
            },
        ) {
            for &receiver_task_id in wake_set.receivers() {
                let _ = multitask::wake_task(receiver_task_id);
            }
        }
    }
}

/// Waits on a kernel-owned notify endpoint until a provider latches a
/// notification, `deadline_ns` is reached, or `should_abort()` returns `true`.
///
/// Reuses the scheduler-arm-before-waiter-publication order from
/// `recv_with_sender_blocking_prepared_inner` so a concurrent notification is
/// never lost, and withdraws both the sleep timer and endpoint waiter on every
/// exit path.
pub(super) fn wait_for_endpoint_notify_until(
    endpoint: KernelEndpointHandle,
    deadline_ns: u64,
    mut should_abort: impl FnMut() -> bool,
) -> NotifyWaitOutcome {
    let deadline = Deadline::at_monotonic_nanos(deadline_ns);
    if should_abort() {
        return NotifyWaitOutcome::Aborted;
    }
    if deadline.reached() {
        return NotifyWaitOutcome::TimedOut;
    }
    let Some(task_id) = multitask::current_task_id() else {
        return NotifyWaitOutcome::Aborted;
    };
    loop {
        if should_abort() {
            return NotifyWaitOutcome::Aborted;
        }
        if deadline.reached() {
            return NotifyWaitOutcome::TimedOut;
        }
        if !multitask::arm_block_current_task_on_endpoint(endpoint.raw()) {
            if endpoint.raw() == 0 || multitask::current_task_id() != Some(task_id) {
                return NotifyWaitOutcome::Aborted;
            }
            multitask::yield_now();
            continue;
        }
        let received = kernel_ipc_runtime::api::endpoint::receive_or_wait_notifiable_inline_payload::<
            { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
        >(endpoint, task_id, 0, 0, true);
        if !matches!(
            &received,
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Waiting)
        ) {
            let _ = multitask::cancel_block_current_task();
        }
        match received {
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Empty) => {
                // `may_wait` was true, so `Empty` means the latched
                // notification was consumed under the endpoint slot guard.
                return NotifyWaitOutcome::Notified;
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Waiting) => {
                if should_abort() {
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::Aborted;
                }
                if deadline.reached() {
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::TimedOut;
                }
                if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return if should_abort() {
                        NotifyWaitOutcome::Aborted
                    } else {
                        NotifyWaitOutcome::TimedOut
                    };
                }
                if should_abort() {
                    crate::arch::rtc::disarm_sleep_waiter(task_id);
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::Aborted;
                }
                if deadline.reached() {
                    crate::arch::rtc::disarm_sleep_waiter(task_id);
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::TimedOut;
                }
                let committed = multitask::commit_block_current_task_and_yield();
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                match committed {
                    Some(true) | Some(false) => continue,
                    None => {
                        let _ = multitask::cancel_block_current_task();
                        return NotifyWaitOutcome::Aborted;
                    }
                }
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Fast(_))
            | Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Queued(_)) => {
                // KernelNotify endpoints carry no messages; treat any unexpected
                // delivery as a wake hint so the caller re-polls.
                return NotifyWaitOutcome::Notified;
            }
            Err(_) => return NotifyWaitOutcome::Aborted,
        }
    }
}

fn recv_endpoint_once(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
) -> Result<usize, i64> {
    recv_endpoint_once_inner(endpoint, request_ptr, request_capacity, reply_cap_ptr, None)
}

fn write_fast_endpoint_request_with_sender<const N: usize>(
    received: kernel_ipc_runtime::api::FastEndpointReceived<N>,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    request_ptr: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> Result<usize, i64> {
    let (sender_pid, sender_tid) = (received.caller_process_id, received.caller_task_id);
    let request = received.bytes();
    let reply = received.reply.raw().to_ne_bytes();
    let pid = sender_pid.to_ne_bytes();
    let tid = sender_tid.to_ne_bytes();
    usermem::write_retained_user_bytes_batch(
        retained_mm,
        &[
            (request_ptr, request),
            (reply_cap_ptr, &reply),
            (sender_pid_ptr, &pid),
            (sender_tid_ptr, &tid),
        ],
    )
    .map_err(user_pointer_error_to_linux_errno)?;
    Ok(received.request_len)
}

fn recv_endpoint_once_with_sender(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> Result<usize, i64> {
    recv_endpoint_once_inner(
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr,
        Some((sender_pid_ptr, sender_tid_ptr)),
    )
}

fn recv_endpoint_once_inner(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender: Option<(u64, u64)>,
) -> Result<usize, i64> {
    use kernel_ipc_runtime::api::endpoint::EndpointReceive;

    // Admit output ranges once, write them once; see `MAX_RECEIVE_BINDS`.
    let _bind_budget = work_budget::declare(LockClass::ProcessState, MAX_RECEIVE_BINDS);
    let (endpoint, receiver_task_id, _process_id, request_capacity, retained_mm) =
        prepare_recv_buffers(endpoint, request_ptr, request_capacity, reply_cap_ptr, sender, None)?;
    let outputs = handle_receive::ReceiveOutputs::new(
        &retained_mm,
        request_ptr,
        reply_cap_ptr,
        sender,
        None,
    );
    match kernel_ipc_runtime::api::endpoint::receive_or_wait_inline::<
        { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
    >(endpoint, receiver_task_id, request_capacity, 0, false)
    {
        Ok(EndpointReceive::Fast(received)) => {
            note_fast_ipc(IpcFastCounter::ReceiverTaken);
            outputs.write_fast(received)
        }
        Ok(EndpointReceive::Queued((reply, request, _handles, caller_task_id))) => {
            let len = outputs.write_queued(reply, &request, &[], caller_task_id)?;
            let _ = multitask::inherit_ipc_priority(reply.raw(), caller_task_id, receiver_task_id);
            Ok(len)
        }
        Ok(EndpointReceive::Empty) => Err(LINUX_EAGAIN),
        Ok(EndpointReceive::Waiting) => unreachable!("non-blocking receive never waits"),
        Err(err) => Err(ipc_error_to_linux_errno(err)),
    }
}

fn complete_and_publish_queued_reply(
    kind: &str,
    reply: u64,
    receiver_process_id: u64,
    response_len: usize,
    start_ticks: u64,
    copy_ticks: u64,
    publish_mark: u64,
    complete: impl FnOnce() -> Result<kernel_ipc_runtime::api::ReplyCompletion, kernel_ipc_runtime::api::IpcError>,
    publish_wake: impl FnOnce(kernel_ipc_runtime::api::ReplyCompletion) -> bool,
) -> LinuxResult<()> {
    let completion = complete().map_err(|err| {
        record_ipc_reply_rejection(reply, receiver_process_id, err);
        ipc_error_to_linux_errno(err)
    })?;
    let reply_ticks = crate::arch::rtc::ticks();
    let wake_mark = charge_server_phase(IpcServerPhase::ReplyPublish, publish_mark);
    // Direct hand-back to the caller: the service is about to wait on its
    // endpoint again, so donate the remaining quantum to the original caller
    // instead of round-robining away from a freshly-completed reply.
    if publish_wake(completion) {
        // The common syscall tail consumes this request with IF enabled. The
        // shared synchronous IPC FIFO is burst-bounded, so direct hand-back
        // cannot erase the scheduler's overdue-task fairness turn.
        multitask::request_deferred_reschedule();
    }
    #[cfg(rustos_ipc_phase_profile)]
    kernel_ipc_runtime::api::endpoint::note_queued_reply_wake_returned(KernelReplyHandle::from_raw(reply));
    let _ = charge_server_phase(IpcServerPhase::ReplyWake, wake_mark);
    log_slow_ipc_reply(kind, reply, start_ticks, copy_ticks, reply_ticks, response_len);
    Ok(())
}

pub(super) fn syscall_linux_rustos_ipc_reply(
    reply: u64,
    response_ptr: u64,
    response_len: u64,
) -> u64 {
    linux_unit_result((|| {
        let start_ticks = crate::arch::rtc::ticks();
        let publish_mark = server_phase_mark();
        let receiver_task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        // A larger-than-inline response is staged once; a fast frame takes it into its
        // spill, and a queued reply object below reuses the same bytes.
        let mut inline = [0_u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES];
        let mut inline_len: Option<usize> = None;
        let mut large_response = None;
        if let Ok(response_len) = usize::try_from(response_len)
            && response_len <= kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES
        {
            let reply_handle = KernelReplyHandle::from_raw(reply);
            let completed = if response_len <= inline.len() {
                if response_len != 0 {
                    read_user_bytes_as(response_ptr, &mut inline[..response_len])?;
                }
                inline_len = Some(response_len);
                kernel_ipc_runtime::api::endpoint::complete_fast_reply_for_task(
                    reply_handle,
                    receiver_task_id,
                    &inline[..response_len],
                )
            } else {
                let bytes = large_response
                    .insert(copy_payload_from_user(response_ptr, response_len as u64)?);
                // The large response moves into the frame spill: no second
                // allocation or copy. On rejection it stays in `large_response`
                // for the queued path below.
                kernel_ipc_runtime::api::endpoint::complete_fast_reply_moving(
                    reply_handle,
                    receiver_task_id,
                    bytes,
                )
            };
        match completed {
                Ok(published) => {
                    note_fast_ipc(IpcFastCounter::ReplyPublished);
                    let wake_mark = charge_server_phase(IpcServerPhase::ReplyPublish, publish_mark);
                    if multitask::publish_fast_ipc_reply(reply, published.completion) {
                        multitask::request_deferred_reschedule();
                    }
                    let _ = charge_server_phase(IpcServerPhase::ReplyWake, wake_mark);
                    return published
                        .terminal_error
                        .map_or(Ok(()), |error| Err(ipc_error_to_linux_errno(error)));
                }
                Err(kernel_ipc_runtime::api::IpcError::InvalidHandle) => {}
                Err(error) => {
                    let receiver_process_id = multitask::current_user_process_id().unwrap_or(0);
                    record_ipc_reply_rejection(reply, receiver_process_id, error);
                    return Err(ipc_error_to_linux_errno(error));
                }
            }
        }
        if response_len != 0 && inline_len.is_none() && large_response.is_none() {
            large_response = Some(copy_payload_from_user(response_ptr, response_len)?);
        }
        let response_len_bytes = if let Some(len) = inline_len {
            len
        } else if let Some(ref bytes) = large_response {
            bytes.len()
        } else {
            0
        };
        let response_payload = if let Some(len) = inline_len {
            kernel_ipc_runtime::api::EndpointPayload::try_from_slice(&inline[..len])
                .map_err(ipc_error_to_linux_errno)?
        } else if let Some(bytes) = large_response {
            bytes
        } else {
            kernel_ipc_runtime::api::EndpointPayload::empty()
        };
        let copy_ticks = crate::arch::rtc::ticks();
        let receiver_process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        complete_and_publish_queued_reply(
            "reply",
            reply,
            receiver_process_id,
            response_len_bytes,
            start_ticks,
            copy_ticks,
            publish_mark,
            || {
                kernel_ipc_runtime::api::complete_endpoint_reply_payload_for_process_with_custody(
                    KernelReplyHandle::from_raw(reply),
                    receiver_process_id,
                    response_payload,
                )
            },
            |completion| multitask::publish_ipc_reply(reply, completion),
        )
    })())
}

pub(super) fn syscall_linux_rustos_ipc_call_with_handles(args_ptr: u64) -> u64 {
    syscall_linux_rustos_ipc_call_with_handles_timeout(args_ptr, SERVICE_IPC_TIMEOUT_MS)
}

pub(super) fn syscall_linux_rustos_ipc_call_with_handles_bounded(
    args_ptr: u64,
    timeout_ms: u64,
) -> u64 {
    if !bounded_ipc_call_timeout_is_valid(timeout_ms) {
        return linux_errno(LINUX_EINVAL);
    }
    syscall_linux_rustos_ipc_call_with_handles_timeout(args_ptr, timeout_ms)
}

fn syscall_linux_rustos_ipc_call_with_handles_timeout(args_ptr: u64, timeout_ms: u64) -> u64 {
    linux_result((|| {
        let args: rustos_user_abi::syscall::IpcCallWithHandlesArgs = read_user_struct_as(args_ptr)?;
        if args.reserved0 != 0 {
            return Err(LINUX_EINVAL);
        }
        let (retained_mm, authorized_service_id) =
            authorize_current_process_ipc_call(args.endpoint)?;
        let (_request_len, declared_reply_capacity) =
            validate_call_shape(args.request_len, args.reply_capacity)?;
        let recv_fd_capacity = usize::from(args.recv_fd_capacity);
        if recv_fd_capacity > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES
            || args.recv_fd_count_ptr == 0
            || (recv_fd_capacity != 0 && args.recv_fds_ptr == 0)
        {
            return Err(LINUX_EINVAL);
        }
        let call_deadline = service_ipc_deadline_after(timeout_ms);
        let start_ticks = crate::arch::rtc::ticks();
        let copy_mark = phase_mark();
        let request = copy_payload_from_user(args.request_ptr, args.request_len)?;
        let request_len_bytes = request.len();
        let copy_ticks = crate::arch::rtc::ticks();
        // Reject unusable reply outputs before any descriptor is exported or the
        // request is published; a published request cannot be un-executed.
        let val_mark = charge_phase(IpcCallPhase::CallHandlesCopyRequest, copy_mark);
        let output_buffers = [
            (args.reply_ptr, declared_reply_capacity),
            (args.recv_fd_count_ptr, size_of::<u16>()),
            (args.recv_fds_ptr, recv_fd_capacity * size_of::<i32>()),
        ];
        usermem::validate_retained_user_write_buffers(&retained_mm, &output_buffers)
            .map_err(user_pointer_error_to_linux_errno)?;
        // Reject incompatible attachments before exporting descriptors. The
        // runtime enqueue enforces the same immutable bound for kernel producers.
        let endpoint = KernelEndpointHandle::from_raw(args.endpoint);
        kernel_ipc_runtime::api::endpoint::validate_request_shape(
            endpoint,
            request_len_bytes,
            usize::from(args.send_fd_count),
        )
        .map_err(ipc_error_to_linux_errno)?;
        let export_mark = charge_phase(IpcCallPhase::CallValidateOutputs, val_mark);
        let reply_deadline = service_reply_deadline_for_authorized_service(
            authorized_service_id,
            request.as_slice(),
            timeout_ms,
        )
        .min(call_deadline);
        if reply_deadline_expired(reply_deadline) {
            return Err(LINUX_ETIMEDOUT);
        }
        let send_handles = if args.send_fd_count == 0 {
            Vec::new()
        } else {
            export_current_fds_for_ipc(args.send_fds_ptr, args.send_fd_count)?
        };
        let export_ticks = crate::arch::rtc::ticks();
        let enqueue_mark = charge_phase(IpcCallPhase::CallExportHandles, export_mark);
        let QueuedReply { response, handles: reply_handles, send_ticks } = match call_queued_and_wait_payload(
            endpoint,
            request,
            send_handles.as_slice(),
            recv_fd_capacity,
            reply_deadline,
            QueuedOrigin::Timed(timeout_ms),
        ) {
            Ok(done) => done,
            Err(errno) => {
                drop_transfer_descriptors(send_handles.as_slice());
                return Err(errno);
            }
        };
        let wait_ticks = crate::arch::rtc::ticks();
        let _ = charge_phase(IpcCallPhase::CallHandlesEnqueue, enqueue_mark);
        let install_mark = phase_mark();
        let finished = finish_ipc_call_response(
            "call-with-handles",
            args.endpoint,
            request_len_bytes,
            response.as_slice(),
            reply_handles.as_slice(),
            args.reply_ptr,
            declared_reply_capacity,
            Some((args.recv_fds_ptr, args.recv_fd_count_ptr, recv_fd_capacity)),
            start_ticks,
            copy_ticks,
            export_ticks,
            send_ticks,
            wait_ticks,
        );
        let _ = charge_phase(IpcCallPhase::CallInstallHandles, install_mark);
        finished
    })())
}

pub(super) fn syscall_linux_rustos_ipc_recv_with_handles(args_ptr: u64) -> u64 {
    linux_result((|| {
        let retained_mm =
            usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
        let args: rustos_user_abi::syscall::IpcRecvWithHandlesArgs =
            read_retained_user_struct_as(&retained_mm, args_ptr)?;
        if args.reserved0 != 0 || args.reserved1 != 0 {
            return Err(LINUX_EINVAL);
        }
        let (endpoint, task_id, _process_id, request_capacity, retained_mm) = prepare_recv_buffers(
            args.endpoint,
            args.request_ptr,
            args.request_capacity,
            args.reply_cap_ptr,
            None,
            Some(retained_mm),
        )?;
        let handles = handle_receive::HandleOutputs {
            fds_ptr: args.recv_fds_ptr,
            count_ptr: args.recv_fd_count_ptr,
            capacity: usize::from(args.recv_fd_capacity),
        };
        handles.validate(&retained_mm)?;
        let outputs = handle_receive::ReceiveOutputs::new(
            &retained_mm,
            args.request_ptr,
            args.reply_cap_ptr,
            None,
            Some(handles),
        );
        recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            task_id,
            request_capacity,
            None,
            None,
            ReceiveDestination::UserWithHandles(outputs),
        )
        .map(|(len, _yielded)| len as u64)
        .map_err(|(errno, _yielded)| errno)
    })())
}

pub(super) fn syscall_linux_rustos_ipc_reply_with_handles(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let start_ticks = crate::arch::rtc::ticks();
        let publish_mark = server_phase_mark();
        let args: rustos_user_abi::syscall::IpcReplyWithHandlesArgs =
            read_user_struct_as(args_ptr)?;
        if args.reserved0 != 0 || args.reserved1 != 0 {
            return Err(LINUX_EINVAL);
        }
        let receiver_process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let response_len = usize::try_from(args.response_len).map_err(|_| LINUX_EINVAL)?;
        if response_len > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES
            || usize::from(args.send_fd_count) > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES
            || (args.send_fd_count != 0 && args.send_fds_ptr == 0)
        {
            return Err(LINUX_EINVAL);
        }
        let response_payload = if response_len == 0 {
            kernel_ipc_runtime::api::EndpointPayload::empty()
        } else {
            copy_payload_from_user(args.response_ptr, args.response_len)?
        };
        let response_len_bytes = response_payload.len();
        let send_handles = if args.send_fd_count == 0 {
            Vec::new()
        } else {
            export_current_fds_for_ipc(args.send_fds_ptr, args.send_fd_count)?
        };
        let copy_ticks = crate::arch::rtc::ticks();
        if let Err(errno) = complete_and_publish_queued_reply(
            "reply-with-handles",
            args.reply_cap,
            receiver_process_id,
            response_len_bytes,
            start_ticks,
            copy_ticks,
            publish_mark,
            || {
                kernel_ipc_runtime::api::complete_endpoint_reply_with_handles_payload_for_process_with_custody(
                    KernelReplyHandle::from_raw(args.reply_cap),
                    receiver_process_id,
                    response_payload,
                    send_handles.as_slice(),
                )
            },
            |completion| multitask::publish_ipc_reply(args.reply_cap, completion),
        ) {
            drop_transfer_descriptors(send_handles.as_slice());
            return Err(errno);
        }
        Ok(())
    })())
}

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

pub(super) fn call_linux_syscall_endpoint(request: &[u8]) -> Result<Vec<u8>, i64> {
    let endpoint = linux_syscall_endpoint().ok_or(LINUX_ENOSYS)?;
    note_syscalld_call_from_vfsd(request);
    let start_ticks = crate::arch::rtc::ticks();
    let reply_deadline = service_ipc_deadline_after(SERVICE_IPC_TIMEOUT_MS);
    let inline_eligible = if request.len()
        >= core::mem::size_of::<rustos_user_abi::syscall::Win32CompatBulkHeader>()
        && request[..4] == rustos_user_abi::syscall::WIN32_COMPAT_BULK_MAGIC.to_le_bytes()
    {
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

pub(super) fn call_linux_syscall_fast_endpoint(
    request: &[u8],
    response_capacity: usize,
) -> Result<(usize, [u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES]), i64> {
    let endpoint = linux_syscall_endpoint().ok_or(LINUX_ENOSYS)?;
    note_syscalld_call_from_vfsd(request);
    let (caller_process_id, caller_task_id) =
        multitask::current_user_log_ids().ok_or(LINUX_EINVAL)?;
    note_fast_ipc(IpcFastCounter::AdmissionAttempt);
    if response_capacity <= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES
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
pub(super) enum ServiceIpcClass {
    ReadinessQuery,
    InteractiveControl,
    /// State-changing calls whose timeout would leave an unknown outcome.
    StateMutation,
    BootControl,
    BulkData,
}

impl ServiceIpcClass {
    pub(super) const fn timeout_ms(self) -> u64 {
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

    pub(super) const fn cap_timeout_ms(self, requested_timeout_ms: u64) -> u64 {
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

/// Diagnostic count of caller-side service reply deadline expiries.
static SERVICE_REPLY_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
const EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES: u64 = 8;

pub(super) fn call_service_endpoint_with_class(
    service_id: u64,
    request: &[u8],
    class: ServiceIpcClass,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_timeout(service_id, request, class.timeout_ms(), true)
}

pub(super) fn call_service_endpoint_with_class_with_log(
    service_id: u64,
    request: &[u8],
    class: ServiceIpcClass,
    log_slow: bool,
) -> Result<Vec<u8>, i64> {
    call_service_endpoint_with_timeout(service_id, request, class.timeout_ms(), log_slow)
}

pub(super) fn call_service_endpoint_with_class_deadline(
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

pub(super) fn call_service_endpoint_with_class_deadline_with_log(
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
pub(super) fn call_service_endpoint_with_authority(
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
pub(super) fn call_service_endpoint_at_epoch_with_deadline(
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
pub(super) fn call_service_endpoint_at_epoch_with_authority(
    service_id: u64,
    epoch: u64,
    request: &[u8],
    class: ServiceIpcClass,
    timeout_ms: u64,
    authority: ReplyAuthority,
) -> Result<Vec<u8>, i64> {
    let index = service_index(service_id).ok_or(LINUX_EINVAL)?;
    let endpoint = {
        let _publication = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
        // ORDERING: the writer lock serializes the epoch/endpoint pair;
        // Acquire reads match their Release publication.
        let published_epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
        let raw = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
        if epoch == 0 || epoch != published_epoch || raw == 0 {
            return Err(LINUX_ESTALE);
        }
        KernelEndpointHandle::from_raw(raw)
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
pub(super) enum ReplyAuthority {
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
    pub(super) const fn service_default(service_id: u64) -> Self {
        if service_replies_on_receive_thread(service_id) {
            Self::ReceiveThread
        } else {
            Self::Detachable
        }
    }

    pub(super) const fn admits_rendezvous(self) -> bool {
        matches!(self, Self::ReceiveThread)
    }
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
const fn service_replies_on_receive_thread(service_id: u64) -> bool {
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
const fn service_rendezvous_shape_admits(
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
fn try_service_rendezvous_call(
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

pub(super) fn call_service_endpoint_with_received_entries(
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
pub(super) fn call_service_endpoint_with_received_entries_with_timeout(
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
pub(super) fn call_service_endpoint_with_received_entries_until(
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
pub(super) fn call_service_endpoint_with_received_entries_until_with_authority(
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
pub(super) fn call_netd_endpoint_with_authority(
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
pub(super) fn call_netd_endpoint_at_epoch_with_authority(
    epoch: u64,
    request: &[u8],
    class: ServiceIpcClass,
    timeout_ms: u64,
    authority: ReplyAuthority,
) -> Result<Vec<u8>, i64> {
    let index = service_index(linux_abi::IPC_SERVICE_NETD).ok_or(LINUX_EINVAL)?;
    let endpoint = {
        let _publication = SERVICE_ENDPOINT_REGISTRY_MUTATION.lock();
        let published_epoch = SERVICE_ENDPOINT_EPOCHS[index].load(Ordering::Acquire);
        let raw = SERVICE_ENDPOINTS[index].load(Ordering::Acquire);
        if epoch == 0 || epoch != published_epoch || raw == 0 {
            return Err(LINUX_ESTALE);
        }
        KernelEndpointHandle::from_raw(raw)
    };
    call_bound_service_endpoint_with_timeout(
        linux_abi::IPC_SERVICE_NETD,
        endpoint,
        request,
        class.cap_timeout_ms(timeout_ms),
        authority,
        true,
    )
}

/// Attempts a 16-byte `VirtualTable` compact rendezvous call to `netd`.
/// `Ok(None)` means no parked netd receiver or table saturation; the caller
/// must fall back cleanly to the standard staged `NetdIpcRequest` path.
pub(super) fn try_netd_compact_call(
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

/// Publishes one synchronous call from the current task and wakes the parked
/// receiver, reserving the scheduling-context custody every reply completion
/// requires. Kernel-originated callers (the pager dispatch worker) must use
/// this rather than a bare `enqueue_call`, which publishes no custody and
/// panics the reply path.
/// Set when a control request is published to the pager's service endpoint,
/// cleared by the rendezvous wait once it has decided to service it.
///
/// The pager blocks on a fixed fault rendezvous, not on an endpoint receive,
/// so it has two independent arrival sources and can only wait on one of them
/// directly. This is the published edge for the other source: the wait arms,
/// re-checks this flag, and returns `EAGAIN` when it is set, exactly as it
/// already re-checks for a fault reservation after arming.
///
/// A spurious `true` costs one extra loop through the pager's receive path and
/// nothing else. A missed `true` costs a full reply deadline, which is why the
/// flag is published *before* the wake rather than instead of it.
mod pager_control_request;
static PAGER_CONTROL_REQUEST_PENDING: pager_control_request::PagerControlRequest =
    pager_control_request::PagerControlRequest::new();

/// Consumes the pending-control-request edge. Called by the rendezvous wait
/// after it has armed, so no request published before the arm is lost.
pub(super) fn take_pending_pager_control_request() -> bool {
    // The arm/recheck pair is store-buffering: see `pager_control_request`.
    PAGER_CONTROL_REQUEST_PENDING.take()
}

/// Byte-service and register fallbacks keep their own reply collectors and
/// ordinary wake. Publication, priority custody and backpressure are shared.
fn enqueue_call_and_wake(
    endpoint: KernelEndpointHandle,
    request: &[u8],
    deadline_at: Deadline,
) -> Result<KernelReplyHandle, i64> {
    let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
    let enqueued = publish_queued_call(
        endpoint, task_id, || kernel_ipc_runtime::api::EndpointPayload::try_from_slice(request),
        &[], deadline_at,
    )?;
    enqueue_wake_after_published(
        endpoint, task_id, enqueued.reply, enqueued.receiver_to_wake,
        enqueued.receiver_owner_process, phase_mark(),
    )
}

/// Service transfers bring an absolute end, not a relative timeout. Keep
/// their trace association on the exact reply returned by publication.
#[derive(Clone, Copy)]
enum QueuedOrigin<'a> {
    Timed(u64),
    ServiceTransfer { service_id: u64, request: &'a [u8], handoff: bool },
}

struct QueuedReply {
    response: kernel_ipc_runtime::api::EndpointPayload,
    handles: Vec<KernelTransferredHandle>,
    /// Publication precedes both the ordinary wake and a blocking handoff.
    send_ticks: u64,
}

/// Materialize a borrowed request only after raw-context refusal. Retain the
/// exact payload on saturation; success transfers it irrevocably to IPC.
fn publish_queued_call(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    payload: impl FnOnce() -> Result<kernel_ipc_runtime::api::EndpointPayload, kernel_ipc_runtime::api::IpcError>,
    attached_handles: &[KernelTransferredHandle],
    deadline_at: Deadline,
) -> Result<kernel_ipc_runtime::api::EnqueuedCall, i64> {
    if nucleus_core::util::lockdep::preemption_disabled()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return Err(LINUX_ENOSPC);
    }
    let mut req = payload().map_err(ipc_error_to_linux_errno)?;
    let mut retries: u64 = 0;
    loop {
        let admission = ipc_call_admission::reserve(task_id)?;
        let enqueue_mark = phase_mark();
        match kernel_ipc_runtime::api::enqueue_endpoint_call_with_handles_priority_custody_owned(
            endpoint,
            task_id,
            req,
            attached_handles,
            admission.priority,
            admission.scheduling_context,
            multitask::current_user_job_charge_group(),
        ) {
            Ok(enqueued) => {
                let _ = charge_phase(IpcCallPhase::EnqueueRuntime, enqueue_mark);
                return Ok(enqueued);
            }
            Err((error, queue_full, rejected_req)) => {
                let _ = multitask::cancel_ipc_priority_reservation(task_id);
                if error != kernel_ipc_runtime::api::IpcError::NoMemory {
                    return Err(ipc_error_to_linux_errno(error));
                }
                // A Job refusal and an allocator failure are terminal even
                // if another producer saturated this endpoint concurrently.
                if !queue_full { return Err(LINUX_ENOMEM); }
                let retry_mark = phase_mark();
                retries = retries.saturating_add(1);
                nucleus_core::debug::ipc_tail::record_task_tail_event(
                    nucleus_core::debug::ipc_tail::IpcTailEventKind::QueueFullRetry,
                    1,
                    0,
                    endpoint.raw(),
                    retries,
                );
                if reply_deadline_expired(deadline_at) { return Err(LINUX_ETIMEDOUT); }
                if retries == 1 {
                    multitask::yield_now();
                } else {
                    let should_wake = || {
                        reply_deadline_expired(deadline_at)
                            || !kernel_ipc_runtime::api::endpoint::pending_queue_full(endpoint)
                    };
                    crate::arch::rtc::sleep_nanos_unless_with_post_arm(
                        1_000_000,
                        should_wake,
                        should_wake,
                    );
                }
                if reply_deadline_expired(deadline_at) {
                    return Err(LINUX_ETIMEDOUT);
                }
                req = rejected_req;
                let _ = charge_phase(IpcCallPhase::CallQueueFullRetry, retry_mark);
            }
        }
    }
}

/// Both handoff and ordinary wake consume the same published reply, including
/// transfer custody. Neither path may retry publication.
fn call_queued_and_wait_payload(
    endpoint: KernelEndpointHandle,
    request: kernel_ipc_runtime::api::EndpointPayload,
    attached_handles: &[KernelTransferredHandle],
    handle_capacity: usize,
    deadline_at: Deadline,
    origin: QueuedOrigin<'_>,
) -> Result<QueuedReply, i64> {
    let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
    let enqueued = publish_queued_call(endpoint, task_id, || Ok(request), attached_handles, deadline_at)?;
    let wake_mark = phase_mark();
    let kernel_ipc_runtime::api::EnqueuedCall {
        reply,
        receiver_to_wake,
        receiver_owner_process,
    } = enqueued;

    let send_ticks = crate::arch::rtc::ticks();
    let allow_handoff = match origin {
        QueuedOrigin::Timed(_) => true,
        QueuedOrigin::ServiceTransfer { service_id, request, handoff } => {
            #[cfg(rustos_ipc_phase_profile)]
            diagnostics::tag_queued_service_call(reply, service_id, request);
            #[cfg(not(rustos_ipc_phase_profile))]
            let _ = (service_id, request);
            handoff
        }
    };
    let wait = |reply| {
        let (response, handles) = match origin {
            QueuedOrigin::Timed(timeout_ms) => wait_for_service_reply_with_handles_and_deadline_payload(
                reply, handle_capacity, deadline_at, timeout_ms,
            ),
            QueuedOrigin::ServiceTransfer { .. } => {
                wait_for_reply_with_deadline(reply, handle_capacity, deadline_at)
            }
        }?;
        Ok(QueuedReply { response, handles, send_ticks })
    };

    // Q3 fast queued handoff: when an idle server task was popped from the endpoint
    // and we can directly arm + switch to it before any response exists, reuse the
    // scheduler's direct same-CPU IPC switch (`ipc_lane`) instead of doing a
    // generic wakeup followed by a separate blocking yield.
    let mut receiver_to_wake = receiver_to_wake;
    if allow_handoff
        && let Some(receiver_task_id) = receiver_to_wake.as_ref().map(|claim| claim.task_id())
        && !reply_deadline_expired(deadline_at)
        && multitask::arm_block_current_task_on_reply(reply.raw())
    {
        if kernel_ipc_runtime::api::endpoint::reply_is_known_pending(reply)
            && arm_reply_deadline_waiter(task_id, deadline_at)
        {
            let handoff = multitask::commit_fast_ipc_call_handoff_and_yield(
                endpoint.raw(),
                reply.raw(),
                receiver_task_id,
            );
            disarm_reply_deadline_waiter(task_id);
            if matches!(
                handoff,
                multitask::FastIpcCallHandoffOutcome::CommittedSameCpu
                    | multitask::FastIpcCallHandoffOutcome::CommittedCrossCpu
            ) {
                if let Some(claim) = receiver_to_wake.take() {
                    claim.commit();
                }
                let _ = charge_phase(IpcCallPhase::EnqueueWake, wake_mark);
                // The handoff can resume at the deadline. Use the same
                // first poll and retirement rules as an ordinary queued wait.
                return wait(reply);
            }
            kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'q', handoff as u8, receiver_task_id);
        }
        let _ = multitask::cancel_block_current_task();
    }

    let reply = enqueue_wake_after_published(
        endpoint,
        task_id,
        reply,
        receiver_to_wake,
        receiver_owner_process,
        wake_mark,
    )?;
    wait(reply)
}

fn enqueue_wake_after_published(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    reply: KernelReplyHandle,
    receiver_to_wake: Option<kernel_ipc_runtime::api::ReceiverReservation>,
    receiver_process_id: Option<u64>,
    wake_mark: u64,
) -> Result<KernelReplyHandle, i64> {
    // Transfer the temporary reservation to the immutable reply identity as
    // soon as publication returns. A process worker can dequeue on another
    // CPU before this sender reaches its wake transaction; reply ownership
    // makes that race idempotent and gives cancellation an exact edge.
    let mut donation_admitted = multitask::attach_reserved_ipc_priority(reply.raw(), task_id);
    if receiver_to_wake.is_none() {
        // No receiver is parked, so no concrete worker owns this request yet.
        // Keep custody AwaitingReceiver on the reply; selecting an arbitrary
        // runnable process worker here could bind caller budget to a worker
        // still serving a different reply. The exact IPC_RECV worker performs
        // the one allowed bind before it observes the request.
        if let Some(receiver_process_id) = receiver_process_id {
            let _ = multitask::set_next_process_pick_hint(receiver_process_id);
        }
    }
    // The pager's fixed rendezvous wait is not an endpoint receive, so the
    // enqueue above finds no parked receiver for it and the hint path can only
    // publish a pick preference - which cannot unblock a blocked task. pagerd
    // therefore used to serve its control plane only as a side effect of fault
    // traffic: an admission call issued while pagerd was parked waited for the
    // next page fault, or spent its whole reply deadline if none arrived.
    // Anonymous `mmap` admission consequently cost a per-mapping timeout and
    // then fell back to eager mapping, which is how demand paging could be off
    // for a whole boot with nothing reporting it.
    //
    // The exclusion is capability-exact and lock-free, so no other service
    // reaches this and no registry lock is taken on the call path.
    if receiver_to_wake.is_none()
        && let Some(receiver_process_id) = receiver_process_id
        && process_owns_pager_policy(receiver_process_id)
        && {
            // Publish the pending request before the wake. The wake only
            // reaches a pager that is already blocked or armed; a request that
            // lands in the window between the pager's own receive attempt and
            // its next wait arm would otherwise be a lost wakeup, and the
            // caller would spend its whole reply deadline. The rendezvous wait
            // re-checks this flag after arming, which closes that window the
            // same way the fault re-check closes the fault one.
            // The SeqCst fence inside `publish` pairs with the one in
            // take_pending_pager_control_request; the edge is published before
            // the lookup of the armed worker so the re-check cannot miss it.
            PAGER_CONTROL_REQUEST_PENDING.publish();
            true
        }
        && let Some(pager_task_id) =
            multitask::wake_pager_service_waiter_for_process(receiver_process_id)
    {
        // Hint the pager it just woke, not the caller: the caller is about to
        // block on its reply, and the request cannot be served until the pager
        // runs.
        let _ = multitask::set_next_pick_hint(pager_task_id);
        ipc_trace!(
            "ipc call woke parked pager control plane: endpoint={} pager_task={}",
            endpoint.raw(),
            pager_task_id,
        );
    }
    if let Some(claim) = receiver_to_wake {
        let receiver_task_id = claim.task_id();
        // The reply capability is the lifetime authority for this donation.
        // Install it before the wake/handoff so a User-class server that is
        // directly needed by a System caller is eligible for the very next
        // pick, rather than being indefinitely deferred by unrelated System
        // pollers.
        // Original caller funding and exact endpoint receive pending phase
        // span bind/wake/FIFO without a directory guard. This cold producer
        // leaves the sender Running/unarmed; wait_for_reply arbitrates a fast
        // reverse reply and performs the later wait commit and yield.
        let handoff = match ipc_call_admission::retry_transient_receiver_refusal(
            || {
                multitask::commit_ipc_call_handoff(
                    endpoint.raw(),
                    reply.raw(),
                    task_id,
                    receiver_task_id,
                )
            },
            || multitask::endpoint_receive_wait(receiver_task_id, endpoint.raw()).is_waiting(),
        ) {
            Ok(handoff) => handoff,
            Err(refusal) => {
                kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'e', refusal as u8, receiver_task_id);
                // Classify the exact original transport edge only after all
                // scheduler loans returned. This observation is not a wake or
                // permission to replace the original scheduling context.
                if ipc_call_admission::refused_wake_can_keep_delivered_reply(
                    reply,
                    task_id,
                    donation_admitted,
                ) {
                    abort_unwoken_receiver(endpoint, claim);
                    return Ok(reply);
                }
                // Failure-only, after every scheduler loan returned. Preserve
                // exact reply/receiver and the refusal; no success-path output
                // or new scheduling authority is introduced by this record.
                // Bits 8..10 record which keep-delivered-reply proof failed:
                // donation admitted, custody already returned, request taken
                // with custody retained. One failed 8-vCPU boot cancelled an
                // in-flight request here and nothing said which proof missed.
                let proofs = u64::from(donation_admitted) << 8
                    | u64::from(kernel_ipc_runtime::api::endpoint_reply_custody_returned(
                        reply, task_id,
                    )) << 9
                    | u64::from(
                        kernel_ipc_runtime::api::endpoint::received_request_retains_custody(
                            reply, task_id,
                        ),
                    ) << 10
                    | u64::from(
                        kernel_ipc_runtime::api::endpoint::received_request_custody_conditions(
                            reply, task_id,
                        ),
                    ) << 12;
                debug::record_milestone(
                    debug::LogCategory::Compat,
                    "ipc-donation-handoff-refused",
                    reply.raw(),
                    ((receiver_task_id & 0xffff_ffff) << 32) | proofs | refusal as u64,
                );
                cancel_reply_wait(reply, task_id, ReplyCancelReason::SchedulingCustody);
                let wait = multitask::endpoint_receive_wait(receiver_task_id, endpoint.raw());
                claim.abort(wait.is_waiting());
                return Err(LINUX_ENOSPC);
            }
        };
        donation_admitted |= handoff.inherited;
        if handoff.woke {
            claim.commit();
        } else {
            kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'n', u8::from(handoff.inherited), receiver_task_id);
            abort_unwoken_receiver(endpoint, claim);
        }
        ipc_trace!(
            "ipc call wake: endpoint={} receiver_task={} woke={} inherited={}",
            endpoint.raw(),
            receiver_task_id,
            handoff.woke,
            handoff.inherited,
        );
    }
    let _ = charge_phase(IpcCallPhase::EnqueueWake, wake_mark);
    if !donation_admitted {
        // Reply publication and scheduling-context custody are one admission
        // contract. Continuing here would let a passive server consume its
        // native/domain budget for caller work and silently bypass temporal
        // isolation. Reclaim the exact published reply and its custody before
        // reporting bounded capacity failure.
        // A racing receiver may have bound, replied, and settled the exact
        // edge before this sender acquired the scheduler. Accept only the IPC
        // runtime's exact live-reply proof of that terminal transition. Any
        // other missing edge is cancelled fail-closed instead of panicking the
        // whole system or silently running a passive server on native budget.
        if !multitask::attach_reserved_ipc_priority(reply.raw(), task_id) {
            if kernel_ipc_runtime::api::endpoint_reply_custody_returned(reply, task_id) {
                debug::record_milestone(
                    debug::LogCategory::Sched,
                    "ipc-scheduling-custody-settled-before-sender-bind",
                    task_id,
                    reply.raw(),
                );
                return Ok(reply);
            }
            cancel_reply_wait(reply, task_id, ReplyCancelReason::SchedulingCustody);
            return Err(LINUX_ENOSPC);
        }
        cancel_reply_wait(reply, task_id, ReplyCancelReason::SchedulingCustody);
        debug::record_milestone(
            debug::LogCategory::Sched,
            "ipc-scheduling-custody-bind-rejected",
            task_id,
            reply.raw(),
        );
        return Err(LINUX_ENOSPC);
    }
    Ok(reply)
}

/// The enqueue claimed `claim`'s receiver but the handoff left the request
/// queued without delivering a wake (a withdrawn receive phase, a racing
/// receiver, or a refused wake that kept the delivered reply). The entry never
/// left the endpoint's list, so a receiver that still holds its receive wait
/// stays reachable by the next request; release the claim and ask the
/// scheduler to wake it once more (a paired receiver is replayed by the
/// scheduler's wake retry at its owning CPU). A receiver that no longer waits
/// on the endpoint has a stale entry, which the abort withdraws.
fn abort_unwoken_receiver(
    endpoint: KernelEndpointHandle,
    claim: kernel_ipc_runtime::api::ReceiverReservation,
) {
    let receiver = claim.task_id();
    let wait = multitask::endpoint_receive_wait(receiver, endpoint.raw());
    claim.abort(wait.is_waiting());
    if !wait.is_waiting() {
        return;
    }
    if !multitask::wake_task(receiver) && wait != multitask::ReceiveWait::Paired {
        kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'Z', 0, receiver);
        debug::record_milestone(
            debug::LogCategory::Compat,
            "ipc-unwoken-receiver-wake-refused",
            endpoint.raw(),
            receiver,
        );
    }
}

fn wait_for_service_reply_with_deadline_at(
    reply: KernelReplyHandle,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<Vec<u8>, i64> {
    wait_for_service_reply_with_handles_and_deadline(reply, 0, deadline_at, timeout_ms)
        .map(|(response, _)| response)
}

/// Publishes the exact caller-side deadline that a service reply missed.
///
/// Bounded to the first few occurrences and then to exponentially spaced
/// counts, matching the reply-rejection diagnostics this pairs with.
fn record_service_reply_timeout(reply: KernelReplyHandle, timeout_ms: u64, errno: i64) {
    // ORDERING: Relaxed is exact; this counter owns diagnostics only and
    // orders nothing.
    let total = SERVICE_REPLY_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_SERVICE_REPLY_TIMEOUT_SAMPLES && !total.is_power_of_two() {
        return;
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "ipc-service-reply-timeout",
        reply.raw(),
        ((timeout_ms & 0xffff_ffff) << 32) | (errno.unsigned_abs() & 0xffff_ffff),
    );
}

fn wait_for_service_reply_with_handles_and_deadline(
    reply: KernelReplyHandle,
    handle_capacity: usize,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<(Vec<u8>, Vec<KernelTransferredHandle>), i64> {
    wait_for_service_reply_with_handles_and_deadline_payload(
        reply,
        handle_capacity,
        deadline_at,
        timeout_ms,
    )
    .map(|(payload, handles)| (payload.into_vec(), handles))
}

fn wait_for_service_reply_with_handles_and_deadline_payload(
    reply: KernelReplyHandle,
    handle_capacity: usize,
    deadline_at: Deadline,
    timeout_ms: u64,
) -> Result<(kernel_ipc_runtime::api::EndpointPayload, Vec<KernelTransferredHandle>), i64> {
    match reply_wait::wait_for_reply_with_deadline(reply, handle_capacity, deadline_at) {
        Ok(response) => Ok(response),
        Err(errno) => {
            // An abandoned reply capability is the start of a failure chain
            // that surfaces far from here: the service replies late, the reply
            // is rejected, a capability is never installed, and the next call
            // returns a permission error. Recording the exact deadline that
            // expired is what makes that chain attributable to its cause
            // instead of to the permission error it eventually looks like.
            record_service_reply_timeout(reply, timeout_ms, errno);
            Err(errno)
        }
    }
}

fn service_ipc_deadline_after(timeout_ms: u64) -> crate::arch::rtc::Deadline {
    crate::arch::rtc::Deadline::after_millis(timeout_ms)
}

/// A netd ABI v7 request carries the initiator's `CLOCK_MONOTONIC` end
/// instant. Deadlines are clocksource nanoseconds, so the waiter is armed on
/// exactly that instant and can neither expire early nor outlive the deadline
/// its initiator published.
/// The wire value is clamped to the already-admitted relative class cap, so
/// untrusted input cannot widen a caller's timeout. Other service requests
/// retain their established relative behavior.
fn netd_deadline_from_request(request: &[u8]) -> Option<crate::arch::rtc::Deadline> {
    if request.len() < NETD_IPC_REQUEST_HEADER_SIZE {
        return None;
    }
    let version = u16::from_ne_bytes(request.get(..size_of::<u16>())?.try_into().ok()?);
    if version != NETD_IPC_ABI_VERSION {
        return None;
    }
    let offset = core::mem::offset_of!(NetdIpcRequest, deadline_ns);
    let bytes = request.get(offset..offset.checked_add(size_of::<u64>())?)?;
    let deadline_ns = u64::from_ne_bytes(bytes.try_into().ok()?);
    (deadline_ns != 0).then(|| crate::arch::rtc::Deadline::at_monotonic_nanos(deadline_ns))
}

fn bounded_netd_reply_deadline(
    relative_deadline: crate::arch::rtc::Deadline,
    request: &[u8],
) -> crate::arch::rtc::Deadline {
    netd_deadline_from_request(request)
        .map_or(relative_deadline, |wire_deadline| {
            wire_deadline.min(relative_deadline)
        })
}

/// Classify a bounded library read for queued reply authority. Exact cold
/// reads and immutable warm discovery both carry an absolute end. A zero end
/// keeps receive-thread authority. The VFS owner still validates operation and
/// sender; inspect only the already-copied request image.
fn vfs_detached_library_deadline_ns(service_id: u64, request: &[u8]) -> Option<u64> {
    use rustos_user_abi::syscall::VfsLibraryReadRoute;

    if service_id != linux_abi::IPC_SERVICE_VFSD {
        return None;
    }
    VfsLibraryReadRoute::from_wire(request)?.detached_deadline_ns()
}

pub(super) fn service_reply_deadline_for_service(
    service_id: u64,
    request: &[u8],
    timeout_ms: u64,
) -> crate::arch::rtc::Deadline {
    let relative_deadline = service_ipc_deadline_after(timeout_ms);
    if service_id == linux_abi::IPC_SERVICE_NETD {
        return bounded_netd_reply_deadline(relative_deadline, request);
    }
    vfs_detached_library_deadline_ns(service_id, request).map_or(relative_deadline, |end| {
        Deadline::at_monotonic_nanos(end).min(relative_deadline)
    })
}

/// Derives the reply deadline from the service identity captured by call authorization.
/// Re-reading the publication table here would both duplicate the hot-path lookup and
/// risk classifying a different publication epoch than the one that granted the call.

fn service_reply_deadline_for_authorized_service(
    service_id: Option<u64>,
    request: &[u8],
    timeout_ms: u64,
) -> crate::arch::rtc::Deadline {
    match service_id {
        Some(service_id) => {
            service_reply_deadline_for_service(service_id, request, timeout_ms)
        }
        None => service_ipc_deadline_after(timeout_ms),
    }
}

pub(super) fn reply_deadline_expired(deadline_at: crate::arch::rtc::Deadline) -> bool {
    deadline_at.reached()
}

fn export_current_fds_for_ipc(
    fds_ptr: u64,
    fd_count: u16,
) -> Result<Vec<KernelTransferredHandle>, i64> {
    let fd_count = usize::from(fd_count);
    if fd_count == 0 {
        return Ok(Vec::new());
    }
    if fd_count > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES || fds_ptr == 0 {
        return Err(LINUX_EINVAL);
    }

    let mut raw_bytes =
        [0_u8; rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES * size_of::<i32>()];
    let byte_len = fd_count * size_of::<i32>();
    read_user_bytes_as(fds_ptr, &mut raw_bytes[..byte_len])?;
    let mut fds = [0_i32; rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES];
    for (fd, chunk) in fds[..fd_count]
        .iter_mut()
        .zip(raw_bytes[..byte_len].chunks_exact(size_of::<i32>()))
    {
        *fd = i32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    export_current_fds_for_transfer(&fds[..fd_count])
}

pub(super) fn export_current_fds_for_transfer(
    fds: &[i32],
) -> Result<Vec<KernelTransferredHandle>, i64> {
    if fds.len() > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES {
        return Err(LINUX_EINVAL);
    }
    let Some(entries) = multitask::with_current_user_process_state(|_, _, process_state| {
        let mut entries = Vec::with_capacity(fds.len());
        for &fd in fds {
            if fd < 0 {
                return Err(LINUX_EBADF);
            }
            let fd = fd as u64;
            let Some(entry) = process_state.handles().get_entry(fd) else {
                return Err(LINUX_EBADF);
            };
            let Some(transferred) = multitask::TransferredHandleEntry::from_entry(entry.clone())
            else {
                return Err(LINUX_EACCES);
            };
            entries.push(transferred);
        }
        Ok(entries)
    }) else {
        return Err(LINUX_EINVAL);
    };
    let entries = entries?;

    let service_refs = service_transfer_refs(&entries);
    let mut acquired_refs = Vec::with_capacity(service_refs.len());
    for handle_ref in service_refs {
        if let Err(errno) = super::service_ops::acquire_service_handle_ref(&handle_ref) {
            super::service_ops::release_service_handle_refs(&acquired_refs);
            return Err(errno);
        }
        acquired_refs.push(handle_ref);
    }

    match multitask::register_ipc_transfer_entries(entries) {
        Ok(descriptors) => Ok(descriptors),
        Err(err) => {
            super::service_ops::release_service_handle_refs(&acquired_refs);
            Err(ipc_transfer_error_to_linux_errno(err))
        }
    }
}

fn validate_received_handle_outputs(
    fds_ptr: u64,
    fd_count_ptr: u64,
    fd_count: usize,
) -> Result<(), i64> {
    if fd_count > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES || fd_count_ptr == 0 {
        return Err(LINUX_EINVAL);
    }
    validate_user_write_as(fd_count_ptr, size_of::<u16>())?;
    if fd_count == 0 {
        return Ok(());
    }
    if fds_ptr == 0 {
        return Err(LINUX_EINVAL);
    }
    validate_user_write_as(fds_ptr, fd_count * size_of::<i32>())
}

fn received_fd_bytes(fds: &[i32]) -> &[u8] {
    // SAFETY: i32 has no padding; this shared byte view stays within the live
    // slice's allocation and cannot outlive the immutable descriptor slice.
    unsafe { core::slice::from_raw_parts(fds.as_ptr().cast::<u8>(), core::mem::size_of_val(fds)) }
}

/// The callback copies every receiver-visible output before any descriptor is
/// published. Both legacy fd-only and sender-authenticated receives share the
/// same one-shot transfer claim, exact reservation and rollback mechanism.
fn install_received_handles_with_copyout(
    descriptors: &[KernelTransferredHandle],
    copyout: impl FnOnce(&[i32], u16) -> Result<(), i64>,
) -> Result<(), i64> {
    let entries = take_transfer_entries(descriptors)?;
    let service_refs = service_transfer_refs(&entries);
    let Some(slots) = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().reserve_slots(entries.len())
    }) else {
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(LINUX_EINVAL);
    };
    let Some((reservation_id, slots)) = slots else {
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(LINUX_EMFILE);
    };
    let fds = match slots
        .iter()
        .copied()
        .map(i32::try_from)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(fds) => fds,
        Err(_) => {
            cancel_received_handle_reservations(reservation_id, &slots);
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            return Err(LINUX_EOVERFLOW);
        }
    };

    let count = match u16::try_from(fds.len()) {
        Ok(count) => count,
        Err(_) => {
            cancel_received_handle_reservations(reservation_id, &slots);
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            return Err(LINUX_EOVERFLOW);
        }
    };
    if let Err(errno) = copyout(&fds, count) {
        cancel_received_handle_reservations(reservation_id, &slots);
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(errno);
    }
    let committed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .commit_reserved_transfers(reservation_id, &slots, entries)
    });
    match committed {
        Some(Ok(())) => Ok(()),
        Some(Err(entries)) => {
            cancel_received_handle_reservations(reservation_id, &slots);
            drop(entries);
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            Err(LINUX_EBUSY)
        }
        None => {
            // The closure capture drops the uncommitted entries, including
            // their console references, when the process disappears.
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            Err(LINUX_EINVAL)
        }
    }
}

fn cancel_received_handle_reservations(reservation_id: u64, slots: &[u64]) {
    let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .cancel_reservations(reservation_id, slots);
    });
}

pub(super) struct PreparedTransferInstall {
    reservation_id: u64,
    slots: Vec<u64>,
    entries: Option<Vec<multitask::TransferredHandleEntry>>,
    service_refs: Vec<super::service_ops::ServiceHandleRef>,
    committed: bool,
}

impl PreparedTransferInstall {
    pub(super) fn fds(&self) -> Result<Vec<i32>, i64> {
        self.slots
            .iter()
            .copied()
            .map(|fd| i32::try_from(fd).map_err(|_| LINUX_EOVERFLOW))
            .collect()
    }

    pub(super) fn commit(mut self) -> Result<(), i64> {
        let entries = self.entries.take().ok_or(LINUX_ESTALE)?;
        let committed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state.handles_mut().commit_reserved_transfers(
                self.reservation_id,
                self.slots.as_slice(),
                entries,
            )
        });
        match committed {
            Some(Ok(())) => {
                self.committed = true;
                self.service_refs.clear();
                Ok(())
            }
            Some(Err(entries)) => {
                self.entries = Some(entries);
                Err(LINUX_ESTALE)
            }
            None => Err(LINUX_EINVAL),
        }
    }
}

impl Drop for PreparedTransferInstall {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        cancel_received_handle_reservations(self.reservation_id, self.slots.as_slice());
        super::service_ops::release_service_handle_refs_bounded(self.service_refs.as_slice());
    }
}

/// Reserve invisible slots for an already-claimed reply batch. Copyout and
/// deadline checks precede the exact all-or-nothing commit; Drop reconciles
/// every provider reference on any failure.
pub(super) fn prepare_transfer_entries_for_current_process(
    entries: Vec<multitask::TransferredHandleEntry>,
) -> Result<PreparedTransferInstall, i64> {
    let service_refs = service_transfer_refs(&entries);
    let reservation = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().reserve_slots(entries.len())
    })
    .flatten();
    let Some((reservation_id, slots)) = reservation else {
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(LINUX_EMFILE);
    };
    Ok(PreparedTransferInstall {
        reservation_id,
        slots,
        entries: Some(entries),
        service_refs,
        committed: false,
    })
}

fn take_transfer_entries(
    descriptors: &[KernelTransferredHandle],
) -> Result<Vec<multitask::TransferredHandleEntry>, i64> {
    multitask::take_ipc_transfer_entries(descriptors).map_err(ipc_transfer_error_to_linux_errno)
}

pub(super) fn drop_transfer_descriptors(descriptors: &[KernelTransferredHandle]) {
    if descriptors.is_empty() {
        return;
    }
    multitask::drop_ipc_transfer_descriptors(descriptors);
    let _ = service_deferred_transfer_releases();
}

pub(crate) fn service_deferred_transfer_releases() -> usize {
    // Every entry can trigger a bounded provider reconciliation. Keep the
    // housekeeping quantum to one entry so a transfer-drop burst cannot turn
    // dozens of individually bounded calls into a multi-frame scheduler stall.
    const MAX_RELEASES_PER_TURN: usize = 1;
    let entries = multitask::take_deferred_ipc_transfer_drops(MAX_RELEASES_PER_TURN);
    let count = entries.len();
    release_transfer_entries(&entries);
    count
}

pub(super) fn drop_transfer_entries(entries: Vec<multitask::TransferredHandleEntry>) {
    release_transfer_entries(&entries);
}

fn service_transfer_refs(
    entries: &[multitask::TransferredHandleEntry],
) -> Vec<super::service_ops::ServiceHandleRef> {
    entries
        .iter()
        .filter_map(|entry| {
            super::service_ops::service_handle_ref_for_handle(entry.entry().handle())
        })
        .collect()
}

fn release_transfer_entries(entries: &[multitask::TransferredHandleEntry]) {
    let refs = service_transfer_refs(entries);
    super::service_ops::release_service_handle_refs_bounded(&refs);
}

pub(super) fn release_input_transfer_token(token: u64) {
    super::service_ops::release_service_handle_refs_bounded(&[
        super::service_ops::ServiceHandleRef::Input(token),
    ]);
}

fn ipc_transfer_error_to_linux_errno(err: multitask::IpcTransferRegistryError) -> i64 {
    match err {
        multitask::IpcTransferRegistryError::Exhausted => LINUX_ENOMEM,
        multitask::IpcTransferRegistryError::BindingMismatch => LINUX_EPERM,
        multitask::IpcTransferRegistryError::InvalidDescriptor => LINUX_EINVAL,
        multitask::IpcTransferRegistryError::InvalidState => LINUX_ESTALE,
        multitask::IpcTransferRegistryError::StaleDescriptor => LINUX_ESTALE,
    }
}

fn copy_payload_from_user(
    user_ptr: u64,
    user_len: u64,
) -> Result<kernel_ipc_runtime::api::EndpointPayload, i64> {
    let len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if len == 0 || len > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    let alloc_mark = phase_mark();
    let payload = if len <= kernel_ipc_runtime::api::IPC_QUEUED_INLINE_BYTES {
        let mut inline = [0_u8; kernel_ipc_runtime::api::IPC_QUEUED_INLINE_BYTES];
        read_user_bytes_as(user_ptr, &mut inline[..len])?;
        kernel_ipc_runtime::api::EndpointPayload::from_inline(&inline[..len])
            .expect("checked length fits queued inline buffer")
    } else if let Some(mut writer) =
        kernel_ipc_runtime::api::PooledPayloadWriter::try_reserve(len)
            .map_err(ipc_error_to_linux_errno)?
    {
        usermem::copy_from_current_user_uninit(user_ptr, writer.spare_capacity_mut())
            .map_err(user_pointer_error_to_linux_errno)?;
        // SAFETY: `copy_from_current_user_uninit` initialized every byte on `Ok`.
        kernel_ipc_runtime::api::EndpointPayload::from_pooled(unsafe { writer.finish() })
    } else {
        kernel_ipc_runtime::api::EndpointPayload::from_vec(
            usermem::copy_from_current_user_to_vec(user_ptr, len)
                .map_err(user_pointer_error_to_linux_errno)?,
        )
    };
    let _ = charge_phase(IpcCallPhase::CopyAlloc, alloc_mark);
    Ok(payload)
}

fn ipc_error_to_linux_errno(err: kernel_ipc_runtime::api::IpcError) -> i64 {
    match err {
        kernel_ipc_runtime::api::IpcError::InvalidHandle
        | kernel_ipc_runtime::api::IpcError::InvalidArgument => LINUX_EINVAL,
        kernel_ipc_runtime::api::IpcError::PermissionDenied => LINUX_EPERM,
        kernel_ipc_runtime::api::IpcError::PeerClosed => LINUX_EPIPE,
        kernel_ipc_runtime::api::IpcError::BufferTooSmall => LINUX_EOVERFLOW,
        kernel_ipc_runtime::api::IpcError::NoMemory => LINUX_ENOMEM,
    }
}

fn ticks_elapsed_ms(start_ticks: u64, end_ticks: u64) -> u64 {
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    end_ticks
        .saturating_sub(start_ticks)
        .saturating_mul(1000)
        .saturating_div(ticks_per_second)
}

fn maybe_log_slow_ipc<F>(elapsed_ms: u64, log: F)
where
    F: FnOnce(),
{
    if !debug::enabled!(compat, info) || elapsed_ms < SLOW_IPC_THRESHOLD_MS {
        return;
    }
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    let window = crate::arch::rtc::ticks() / ticks_per_second;
    if !diagnostic_rate_limit_permit(
        &SLOW_IPC_LOG_RATE_STATE,
        window,
        MAX_SLOW_IPC_LOGS_PER_SECOND as u8,
    ) {
        return;
    }
    log();
}

#[allow(
    clippy::too_many_arguments,
    reason = "diagnostic-only phase timestamps remain explicit so call-site ordering is reviewable"
)]
fn log_slow_ipc_call(
    kind: &str,
    endpoint: u64,
    start_ticks: u64,
    copy_ticks: u64,
    export_ticks: u64,
    send_ticks: u64,
    wait_ticks: u64,
    write_ticks: u64,
    request_len: usize,
    response_len: usize,
) {
    let total_ms = ticks_elapsed_ms(start_ticks, write_ticks);
    maybe_log_slow_ipc(total_ms, || {
        let copy_ms = ticks_elapsed_ms(start_ticks, copy_ticks);
        let export_ms = ticks_elapsed_ms(copy_ticks, export_ticks);
        let send_ms = ticks_elapsed_ms(export_ticks, send_ticks);
        let wait_ms = ticks_elapsed_ms(send_ticks, wait_ticks);
        let write_ms = ticks_elapsed_ms(wait_ticks, write_ticks);
        debug::println_serialized(format_args!(
            "ipc slow {}: endpoint={} total_ms={} copy_ms={} export_ms={} send_ms={} wait_ms={} write_ms={} request_len={} response_len={}",
            kind,
            endpoint,
            total_ms,
            copy_ms,
            export_ms,
            send_ms,
            wait_ms,
            write_ms,
            request_len,
            response_len,
        ));
    });
}

fn vfs_op_label(op: u16) -> &'static str {
    use rustos_user_abi::syscall::{
        VFS_IPC_OP_ACCESS, VFS_IPC_OP_BULK_READ, VFS_IPC_OP_CHDIR, VFS_IPC_OP_CHECKPOINT_ACK,
        VFS_IPC_OP_CHECKPOINT_ACK_BATCH, VFS_IPC_OP_CHMOD, VFS_IPC_OP_CHOWN, VFS_IPC_OP_CLOSE,
        VFS_IPC_OP_CURSOR_SETTLE, VFS_IPC_OP_DUP, VFS_IPC_OP_FALLOCATE, VFS_IPC_OP_FCHMOD,
        VFS_IPC_OP_FCHOWN, VFS_IPC_OP_FCNTL, VFS_IPC_OP_FILE_IDENTITY, VFS_IPC_OP_FSTAT,
        VFS_IPC_OP_FSYNC, VFS_IPC_OP_FTRUNCATE, VFS_IPC_OP_GETCWD, VFS_IPC_OP_GETDENTS64,
        VFS_IPC_OP_INOTIFY_ADD_WATCH, VFS_IPC_OP_INOTIFY_INIT, VFS_IPC_OP_INOTIFY_RM_WATCH,
        VFS_IPC_OP_LIBRARY_READ, VFS_IPC_OP_LIFECYCLE, VFS_IPC_OP_LINKAT, VFS_IPC_OP_LSEEK,
        VFS_IPC_OP_MKDIR, VFS_IPC_OP_MKNOD, VFS_IPC_OP_MOUNT, VFS_IPC_OP_NEWFSTATAT,
        VFS_IPC_OP_OPENAT, VFS_IPC_OP_POLL_QUERY, VFS_IPC_OP_PREAD64, VFS_IPC_OP_PWRITE64,
        VFS_IPC_OP_READ, VFS_IPC_OP_READLINKAT, VFS_IPC_OP_RENAMEAT2, VFS_IPC_OP_SET_ATTRS,
        VFS_IPC_OP_STATFS, VFS_IPC_OP_STATX, VFS_IPC_OP_SYMLINKAT, VFS_IPC_OP_UMOUNT2,
        VFS_IPC_OP_UNIX_SOCKET_LOOKUP, VFS_IPC_OP_UNIX_SOCKET_ROLLBACK, VFS_IPC_OP_UNLINKAT,
        VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL, VFS_IPC_OP_WRITE,
    };
    match op {
        VFS_IPC_OP_OPENAT => "OPENAT",
        VFS_IPC_OP_CLOSE => "CLOSE",
        VFS_IPC_OP_DUP => "DUP",
        VFS_IPC_OP_READ => "READ",
        VFS_IPC_OP_WRITE => "WRITE",
        VFS_IPC_OP_PREAD64 => "PREAD64",
        VFS_IPC_OP_LSEEK => "LSEEK",
        VFS_IPC_OP_FSTAT => "FSTAT",
        VFS_IPC_OP_FTRUNCATE => "FTRUNCATE",
        VFS_IPC_OP_GETDENTS64 => "GETDENTS64",
        VFS_IPC_OP_FCNTL => "FCNTL",
        VFS_IPC_OP_STATX => "STATX",
        VFS_IPC_OP_NEWFSTATAT => "NEWFSTATAT",
        VFS_IPC_OP_READLINKAT => "READLINKAT",
        VFS_IPC_OP_ACCESS => "ACCESS",
        VFS_IPC_OP_GETCWD => "GETCWD",
        VFS_IPC_OP_CHDIR => "CHDIR",
        VFS_IPC_OP_MKDIR => "MKDIR",
        VFS_IPC_OP_MOUNT => "MOUNT",
        VFS_IPC_OP_UMOUNT2 => "UMOUNT2",
        VFS_IPC_OP_UNLINKAT => "UNLINKAT",
        VFS_IPC_OP_POLL_QUERY => "POLL_QUERY",
        VFS_IPC_OP_LIFECYCLE => "LIFECYCLE",
        VFS_IPC_OP_CURSOR_SETTLE => "CURSOR_SETTLE",
        VFS_IPC_OP_CHECKPOINT_ACK => "CHECKPOINT_ACK",
        VFS_IPC_OP_FILE_IDENTITY => "FILE_IDENTITY",
        VFS_IPC_OP_LIBRARY_READ => "LIBRARY_READ",
        VFS_IPC_OP_PWRITE64 => "PWRITE64",
        VFS_IPC_OP_FSYNC => "FSYNC",
        VFS_IPC_OP_RENAMEAT2 => "RENAMEAT2",
        VFS_IPC_OP_STATFS => "STATFS",
        VFS_IPC_OP_SYMLINKAT => "SYMLINKAT",
        VFS_IPC_OP_SET_ATTRS => "SET_ATTRS",
        VFS_IPC_OP_MKNOD => "MKNOD",
        VFS_IPC_OP_CHMOD => "CHMOD",
        VFS_IPC_OP_FCHMOD => "FCHMOD",
        VFS_IPC_OP_FALLOCATE => "FALLOCATE",
        VFS_IPC_OP_CHOWN => "CHOWN",
        VFS_IPC_OP_FCHOWN => "FCHOWN",
        VFS_IPC_OP_LINKAT => "LINKAT",
        VFS_IPC_OP_INOTIFY_INIT => "INOTIFY_INIT",
        VFS_IPC_OP_INOTIFY_ADD_WATCH => "INOTIFY_ADD_WATCH",
        VFS_IPC_OP_INOTIFY_RM_WATCH => "INOTIFY_RM_WATCH",
        VFS_IPC_OP_BULK_READ => "BULK_READ",
        VFS_IPC_OP_CHECKPOINT_ACK_BATCH => "CHECKPOINT_ACK_BATCH",
        VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL => "WIN32_DIR_NOTIFY_POLL",
        VFS_IPC_OP_UNIX_SOCKET_LOOKUP => "UNIX_SOCKET_LOOKUP",
        VFS_IPC_OP_UNIX_SOCKET_ROLLBACK => "UNIX_SOCKET_ROLLBACK",
        _ => "UNKNOWN",
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "diagnostic-only phase timestamps remain explicit so call-site ordering is reviewable"
)]
fn log_slow_service_ipc_call(
    kind: &str,
    service_id: u64,
    endpoint: u64,
    path: &'static str,
    request: &[u8],
    start_ticks: u64,
    send_ticks: u64,
    wait_ticks: u64,
    write_ticks: u64,
    response_len: usize,
) {
    let total_ms = ticks_elapsed_ms(start_ticks, write_ticks);
    maybe_log_slow_ipc(total_ms, || {
        let send_ms = ticks_elapsed_ms(start_ticks, send_ticks);
        let wait_ms = ticks_elapsed_ms(send_ticks, wait_ticks);
        let write_ms = ticks_elapsed_ms(wait_ticks, write_ticks);
        if service_id == linux_abi::IPC_SERVICE_VFSD && request.len() >= 4 {
            let op = u16::from_ne_bytes([request[2], request[3]]);
            debug::println_serialized(format_args!(
                "ipc slow {}: endpoint={} total_ms={} copy_ms=0 export_ms=0 send_ms={} wait_ms={} write_ms={} request_len={} response_len={} service=vfsd op={}({}) path={}",
                kind,
                endpoint,
                total_ms,
                send_ms,
                wait_ms,
                write_ms,
                request.len(),
                response_len,
                vfs_op_label(op),
                op,
                path,
            ));
        } else {
            debug::println_serialized(format_args!(
                "ipc slow {}: endpoint={} total_ms={} copy_ms=0 export_ms=0 send_ms={} wait_ms={} write_ms={} request_len={} response_len={} service={} path={}",
                kind,
                endpoint,
                total_ms,
                send_ms,
                wait_ms,
                write_ms,
                request.len(),
                response_len,
                service_id,
                path,
            ));
        }
    });
}

fn log_slow_ipc_reply(
    kind: &str,
    reply: u64,
    start_ticks: u64,
    copy_ticks: u64,
    reply_ticks: u64,
    response_len: usize,
) {
    let total_ms = ticks_elapsed_ms(start_ticks, reply_ticks);
    maybe_log_slow_ipc(total_ms, || {
        let copy_ms = ticks_elapsed_ms(start_ticks, copy_ticks);
        let reply_ms = ticks_elapsed_ms(copy_ticks, reply_ticks);
        debug::println_serialized(format_args!(
            "ipc slow {}: reply={} total_ms={} copy_ms={} reply_ms={} response_len={}",
            kind, reply, total_ms, copy_ms, reply_ms, response_len,
        ));
    });
}

#[cfg(test)]
mod fast_call_pre_handoff_tests {
    #[test]
    fn fast_call_rechecks_published_reply_after_arm_and_before_handoff() {
        let source = include_str!("ipc_ops.rs");
        let body = source
            .split("fn try_fast_ipc_call_bytes<const N: usize>(")
            .nth(1)
            .unwrap()
            .split("enum InlineReplyTransport")
            .next()
            .unwrap();
        let arm = body
            .find("multitask::arm_block_current_task_on_reply(reply.raw())")
            .expect("reply wait arm");
        let deadline = body
            .find("arm_reply_deadline_waiter(task_id, deadline_at)")
            .expect("deadline arm");
        let recheck = body
            .find("observe_inline_reply(deadline_at, Deadline::now")
            .expect("pre-handoff inline reply recheck");
        let take = body
            .find("take_inline_reply::<N>(")
            .expect("pre-handoff inline reply take");
        let cancel_reservation = body
            .find("multitask::cancel_ipc_priority_reservation(task_id)")
            .expect("pre-handoff early return must cancel unbound reservation");
        let finish = body
            .find("finish_armed_inline_reply(reply, task_id, true, result, &mut reply_handles)")
            .expect("armed reply completion helper");
        let park = body
            .find("park_register_call(")
            .expect("direct park record");
        let handoff_direct = body
            .find("multitask::commit_fast_ipc_call_handoff_direct(")
            .expect("direct handoff");
        let handoff_yield = body
            .find("multitask::commit_fast_ipc_call_handoff_and_yield(")
            .expect("yield handoff");
        assert!(arm < deadline);
        assert!(deadline < recheck);
        assert!(recheck < take);
        assert!(take < finish);
        assert!(finish < park);
        assert!(park < handoff_direct);
        assert!(handoff_direct < handoff_yield);
        let pre_handoff_exit = body
            .split("result => {")
            .nth(1)
            .and_then(|rest| rest.split("let handoff =").next())
            .expect("pre-handoff early exit branch");
        assert!(
            pre_handoff_exit.contains("multitask::cancel_ipc_priority_reservation(task_id);"),
            "pre-handoff early exit must release unbound donation reservation"
        );
        let _ = cancel_reservation;
    }
}

#[cfg(test)]
mod tests;
