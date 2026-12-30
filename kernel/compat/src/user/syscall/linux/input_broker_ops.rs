//! Capability-gated input transport ingestion and watchdog wait brokerage.
//!
//! - **Owner:** `inputd` owns decode/session/read policy; Compat admits the
//!   exact input-service owner to bounded ring0 transport.
//! - **Boundary:** Service identity, ring records, counts, and readiness tokens
//!   are untrusted until owner and shape checks pass.
//! - **Lifecycle:** Acquire consumer lease, drain bounded records, publish
//!   readiness, arm watchdog, wake/revoke, and withdraw on owner exit.
//! - **Concurrency:** Check/arm/commit is atomic with scheduler state; MSI-X
//!   leaves only wake and never decode.
//! - **Failure:** Timeout, malformed record, owner exit, session reset, queue
//!   full, and transport revoke cannot retain a stale consumer.
//! - **Forbidden:** No input policy in ring0, polling, native USB/PS2 fallback,
//!   or foreign service drain.
//! - **Evidence:** `input-delivery-lifecycle`.
// RING3-MIGRATION-REFERENCE START: inputd should own input stats, ingress
// admission, and event coalescing policy. Ring0 keeps bounded input ingest and
// current-process user-copy substrate.
use super::*;
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::InputdReadCommitArgs;
use x86_64::VirtAddr;

use rustos_user_abi::syscall::{ServiceCapability,
    INPUTD_INGEST_MAX_EVENTS, INPUTD_IPC_ABI_VERSION, InputDvmRecordWire, InputIngestBrokerArgs, InputStatsBrokerArgs, InputStatsWire,
};

/// Interrupt delivery is the primary wake path. This bounded watchdog is a
/// second, independent failure detector for a lost/coalesced MSI-X edge or a
/// producer/service restart race; it does not consume or interpret records.
/// Keep this below L0's 50 ms fixed-ring credit timeout: if a doorbell is lost,
/// the consumer must repoll and publish credit before the producer fails closed.
/// At 25 ms it adds at most forty idle wakeups per second while remaining far
/// below the 2,048-slot exhaustion time at the admitted 256 frame/s ceiling.
const INPUT_INGESTION_WATCHDOG_MS: u64 = 25;

#[inline]
fn input_broker_abi_is_current(abi_version: u16) -> bool {
    abi_version == INPUTD_IPC_ABI_VERSION
}

/// Numeric fds and remote VFS ids can both be reused. The locally minted
/// open-description token is stable across dup but not across fd substitution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::linux) enum InputReadDescription {
    Native(u64),
    Remote(u64),
}

pub(in crate::user::syscall::linux) fn input_read_description(
    state: &multitask::process_state::UserProcessState,
    fd: u64,
    access: u16,
) -> Option<InputReadDescription> {
    let entry = state.handles().get_entry(fd)?;
    if !entry.rights().allows_read() { return None; }
    match entry.handle() {
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            let kind = match device.access_kind() {
                kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
                kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
            };
            (kind == access).then_some(InputReadDescription::Native(device.token_id()))
        }
        multitask::KernelHandle::RemoteVfs(remote)
            if remote.kind() == multitask::RemoteVfsHandleKind::Device
                && remote.device_access() == access =>
        {
            Some(InputReadDescription::Remote(remote.token_id()))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::linux) enum InputReadOutcome {
    Pending,
    Copied(usize),
    /// Exact resident write failed without consuming. The caller can populate
    /// or split COW in its own MM once, for these bytes only, then try again.
    PrepareWritable(usize),
    Retired,
}

struct InputReadPermit {
    request: InputdIpcRequest,
    source: InputReadDescription,
    provider: (u64, u64),
    destination: u64,
    reader: multitask::ProcessIdentity,
    deadline: crate::arch::rtc::Deadline,
    outcome: TrackedSpinLock<InputReadOutcome, { LockClass::CompatInputReadOutcome as u8 }>,
}

const MAX_INPUT_READS: usize = 1024;

// There is one permit per in-flight Linux sys_read attempt; no service/raw
// IPC code can allocate these. Flat `Vec` with outside-lock pre-reserve
// guarantees zero heap allocation or drop inside `without_interrupts` + raw
// `TrackedSpinLock`.
static INPUT_READS: TrackedSpinLock<
    Vec<(u64, Arc<InputReadPermit>)>,
    { LockClass::CompatInputReads as u8 },
> = TrackedSpinLock::new(Vec::new());
static NEXT_INPUT_READ: AtomicU64 = AtomicU64::new(1);

pub(in crate::user::syscall::linux) struct InputReadAttempt(Arc<InputReadPermit>);

impl InputReadAttempt {
    pub(in crate::user::syscall::linux) fn register(
        request: &mut InputdIpcRequest,
        source: InputReadDescription,
        provider: (u64, u64),
        destination: u64,
        deadline: crate::arch::rtc::Deadline,
    ) -> LinuxResult<Self> {
        let mm = multitask::snapshot::current_user_address_space().ok_or(LINUX_ESRCH)?;
        if (mm.process_id(), mm.thread_id()) != (request.pid, request.tid) {
            return Err(LINUX_ESRCH);
        }
        if mm.try_with_process_state(|state| input_read_description(state, request.fd, request.access))
            != Some(Some(source))
        {
            return Err(LINUX_EBADF);
        }
        request.read_permit = NEXT_INPUT_READ
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |nonce| nonce.checked_add(1))
            .map_err(|_| LINUX_EOVERFLOW)?;
        let permit = Arc::new(InputReadPermit {
            request: *request, source, provider, destination, reader: mm.identity(), deadline,
            outcome: TrackedSpinLock::new(InputReadOutcome::Pending),
        });
        let mut entry = Some((request.read_permit, Arc::clone(&permit)));
        let mut spare: Vec<(u64, Arc<InputReadPermit>)> = Vec::new();
        let mut replaced: Option<Arc<InputReadPermit>> = None;
        let result = loop {
            let attempt = x86_64::instructions::interrupts::without_interrupts(|| {
                let mut table = INPUT_READS.lock();
                if let Some((_, slot)) = table.iter_mut().find(|(id, _)| *id == request.read_permit) {
                    if let Some((_, fresh)) = entry.take() {
                        replaced = Some(core::mem::replace(slot, fresh));
                    }
                    return Ok(0usize);
                }
                if table.len() >= MAX_INPUT_READS {
                    return Err(LINUX_ENOMEM);
                }
                if table.len() == table.capacity() {
                    if spare.capacity() <= table.len() {
                        return Ok(table.len().saturating_mul(2).clamp(16, MAX_INPUT_READS));
                    }
                    spare.clear();
                    spare.append(&mut table);
                    core::mem::swap(&mut spare, &mut table);
                }
                if let Some(item) = entry.take() {
                    table.push(item);
                }
                Ok(0usize)
            });
            match attempt {
                Ok(0) => break Ok(()),
                Err(errno) => break Err(errno),
                Ok(needed) => {
                    if spare
                        .try_reserve_exact(needed.saturating_sub(spare.len()))
                        .is_err()
                    {
                        break Err(LINUX_ENOMEM);
                    }
                }
            }
        };
        drop(replaced);
        drop(spare);
        drop(entry);
        result?;
        Ok(Self(permit))
    }

    /// Retirement serializes with the bounded copy, so a timed-out operation
    /// cannot subsequently write to the caller's now-reusable destination.
    pub(in crate::user::syscall::linux) fn retire(&self) -> InputReadOutcome {
        x86_64::instructions::interrupts::without_interrupts(|| {
            let mut outcome = self.0.outcome.lock();
            core::mem::replace(&mut *outcome, InputReadOutcome::Retired)
        })
    }
}

impl Drop for InputReadAttempt {
    fn drop(&mut self) {
        self.retire();
        let permit_id = self.0.request.read_permit;
        let retired = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut table = INPUT_READS.lock();
            table
                .iter()
                .position(|(id, _)| *id == permit_id)
                .map(|idx| table.swap_remove(idx))
        });
        drop(retired);
    }
}

fn read_record_size(access: u16) -> Option<usize> {
    match access {
        INPUTD_ACCESS_NATIVE => Some(size_of::<rustos_user_abi::ui::UiInputEvent>()),
        // Linux x86_64 input_event: sec, usec, type, code, value.
        INPUTD_ACCESS_EVDEV => Some(24),
        _ => None,
    }
}

/// Called by inputd with its queue guarded, after the exact sender stamp was
/// checked. Successful copy authorizes consuming only the staged prefix. Never
/// use a daemon-supplied destination; source bytes are read only after matching
/// the entire request to a live permit and current inputd publication.
pub(super) fn syscall_linux_rustos_input_read_commit_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let args: InputdReadCommitArgs =
            require_capability_and_read_args(ServiceCapability::InputPolicy, args_ptr)?;
        let request = &args.request;
        if !valid_input_read_check(request) {
            return Err(LINUX_EINVAL);
        }
        let len = usize::try_from(args.source_len).map_err(|_| LINUX_EINVAL)?;
        if (args.source_ptr == 0) != (len == 0)
            || args.source_len > request.requested_len
            || !len.is_multiple_of(read_record_size(request.access).ok_or(LINUX_EINVAL)?)
        {
            return Err(LINUX_EINVAL);
        }
        let permit = x86_64::instructions::interrupts::without_interrupts(|| {
            INPUT_READS
                .lock()
                .iter()
                .find(|(id, _)| *id == request.read_permit)
                .map(|(_, permit)| Arc::clone(permit))
        }).ok_or(LINUX_ESTALE)?;
        let caller = multitask::current_user_snapshot().ok_or(LINUX_ESRCH)?;
        if permit.request != *request
            || permit.provider.0 != caller.process_id()
            || ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_INPUTD) != Some(permit.provider)
        {
            return Err(LINUX_EACCES);
        }
        if kernel_ps::api::snapshot::ipc_sender_ids_for_task(request.tid)
            != Some((request.pid, request.tid))
        {
            return Err(LINUX_ESRCH);
        }
        let pending = x86_64::instructions::interrupts::without_interrupts(|| {
            *permit.outcome.lock() == InputReadOutcome::Pending
        });
        if !pending {
            return Err(LINUX_ESTALE);
        }
        if permit.deadline.reached() {
            return Err(LINUX_ETIMEDOUT);
        }

        // Keep normal mouse/keyboard batches on-stack. A large read uses
        // fallible scratch only, to keep untrusted input off the kernel stack.
        let mut small = [0_u8; 1024];
        let mut large = Vec::new();
        let bytes = if len <= small.len() {
            &mut small[..len]
        } else {
            large.try_reserve_exact(len).map_err(|_| LINUX_ENOMEM)?;
            large.resize(len, 0);
            large.as_mut_slice()
        };
        if len != 0 {
            let addr = VirtAddr::try_new(args.source_ptr).map_err(|_| LINUX_EFAULT)?;
            // Source is inputd's initialized scratch. Do not fault lazy
            // pages or call another service while its queue is guarded.
            multitask::snapshot::with_current_mm(|mm| mm.copy_from_user(addr, bytes))
                .ok_or(LINUX_ESRCH)?
                .map_err(user_pointer_error_to_linux_errno)?;
        }

        multitask::with_process_state_by_generation_mut(
            permit.reader.process_id(),
            permit.reader.process_generation(),
            permit.reader.mm_generation(),
            |state| {
                if input_read_description(state, request.fd, request.access) != Some(permit.source) {
                    return Err(LINUX_EBADF);
                }
                // A ProcessStateLock acquisition may park. Only hold the
                // permit guard for the admitted resident copy itself, with
                // local preemption masked and no further task-owned locks.
                x86_64::instructions::interrupts::without_interrupts(|| {
                    let mut outcome = permit.outcome.lock();
                    if *outcome != InputReadOutcome::Pending {
                        return Err(LINUX_ESTALE);
                    }
                    if permit.deadline.reached() {
                        return Err(LINUX_ETIMEDOUT);
                    }
                    if len != 0 {
                        let addr = VirtAddr::try_new(permit.destination).map_err(|_| LINUX_EFAULT)?;
                        match state.address_space().copy_into_user(addr, bytes) {
                            Ok(()) => {}
                            Err(paging::AddressSpaceError::NotMapped | paging::AddressSpaceError::ProtectionViolation) => {
                                *outcome = InputReadOutcome::PrepareWritable(len);
                                return Err(LINUX_EFAULT);
                            }
                            Err(error) => return Err(user_pointer_error_to_linux_errno(error)),
                        }
                    }
                    *outcome = InputReadOutcome::Copied(len);
                    Ok(())
                })
            },
        ).ok_or(LINUX_ESRCH)?
    })())
}

fn valid_input_read_check(request: &InputdIpcRequest) -> bool {
    input_broker_abi_is_current(request.version)
        && request.op == INPUTD_IPC_OP_READ
        && request.flags == INPUTD_READ_FLAG_NONBLOCK
        && request.reserved0 == 0 && request.reserved1 == 0
        && request.pid != 0 && request.tid != 0 && request.read_permit != 0
        && request.fd <= i32::MAX as u64
        && matches!(request.access, INPUTD_ACCESS_NATIVE | INPUTD_ACCESS_EVDEV)
        && (1..=INPUTD_READ_PAYLOAD_CAPACITY as u64).contains(&request.requested_len)
}

pub(super) fn syscall_linux_rustos_input_stats_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let args: InputStatsBrokerArgs =
            require_capability_and_read_args(ServiceCapability::InputPolicy, args_ptr)?;
        if !input_broker_abi_is_current(args.abi_version)
            || args.reserved0 != 0
            || args.reserved1 != 0
            || args.out_stats_ptr == 0
        {
            return Err(LINUX_EINVAL);
        }

        let snapshot = kernel_io_manager::api::input::transport::debug_snapshot();
        let stats = InputStatsWire {
            pointer_packet_submits: snapshot.records_copied,
            read_calls: snapshot.broker_calls,
            read_events: snapshot.records_copied,
            lock_active: 0,
            lock_last_seq: 0,
            queued: snapshot.queued as u64,
            dropped_discrete: 0,
            dropped_lossy: snapshot.revoke_count,
            flags: 0,
            reserved0: 0,
            readiness_generation: 0,
        };
        write_user_struct(args.out_stats_ptr, &stats)
    })())
}
// RING3-MIGRATION-REFERENCE END: inputd-owned input broker policy.

pub(super) fn syscall_linux_rustos_input_ingest_broker(args_ptr: u64) -> u64 {
    linux_result((|| {
        let args: InputIngestBrokerArgs =
            require_capability_and_read_args(ServiceCapability::InputPolicy, args_ptr)?;
        if !input_broker_abi_is_current(args.abi_version)
            || args.reserved0 != 0
            || args.reserved1 != 0
            || args.reserved2 != 0
            || args.out_records_ptr == 0
            || args.out_count_ptr == 0
        {
            return Err(LINUX_EINVAL);
        }

        let capacity = usize::try_from(args.out_capacity).unwrap_or(usize::MAX);
        if capacity > INPUTD_INGEST_MAX_EVENTS {
            return Err(LINUX_EINVAL);
        }
        // The MSI-X leaf only wakes waiters. This capability-gated broker copies
        // fixed records; inputd performs every semantic and lifecycle check.
        // The drain below consumes ring records irreversibly, so a bad output
        // buffer must be refused before it, not after the batch is already lost.
        let records_byte_cap = capacity
            .checked_mul(core::mem::size_of::<InputDvmRecordWire>())
            .ok_or(LINUX_EINVAL)?;
        usermem::validate_current_user_write_buffers(&[
            (args.out_records_ptr, records_byte_cap),
            (args.out_count_ptr, 4),
        ])
        .map_err(user_pointer_error_to_linux_errno)?;
        let mut records = alloc::vec![InputDvmRecordWire::default(); capacity];
        let count = kernel_io_manager::api::input::service_dvm_input_pending(&mut records);
        let byte_len = count
            .checked_mul(core::mem::size_of::<InputDvmRecordWire>())
            .ok_or(LINUX_EINVAL)?;
        if byte_len != 0 {
            // Copy the admitted batch through usermem once: per-record page-table
            // validation made ingress cost proportional to event count and could
            // not sustain the already-bounded DVM producer.
            usermem::write_current_user_slice(args.out_records_ptr, &records[..count])
                .map_err(user_pointer_error_to_linux_errno)?;
        }
        usermem::write_current_user_u32(args.out_count_ptr, count as u32)
            .map_err(user_pointer_error_to_linux_errno)?;
        Ok(count as u64)
    })())
}

/// Longest admission wait a caller may request (ns). Bounds the startup
/// deadline the broker accepts; it is an expiry clock, not a retry interval.
const INPUT_ADMISSION_TIMEOUT_MAX_NS: u64 = 300_000_000_000;

/// Outcome of one admission attempt of the ingestion worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionStep {
    /// Admitted: park on the ring (watchdog-bounded) for raw records.
    Admitted,
    /// Not admitted: park on the admission epoch until it changes or expires.
    Park,
}

/// Decide the park mode after one admission attempt. Pure so the protocol is
/// unit-tested: a refusal must never fall back to the ring watchdog, and an
/// admitted worker must never wait on the admission epoch.
fn admission_step(slot_held: bool, policy_ready: bool, wake_armed: bool) -> AdmissionStep {
    if slot_held && policy_ready && wake_armed {
        AdmissionStep::Admitted
    } else {
        AdmissionStep::Park
    }
}

/// True when a waiter that snapshotted `snapshot` before inspecting state must
/// not park: the epoch moved while it registered (lost-wake window closed).
fn admission_epoch_moved(snapshot: u64, current: u64) -> bool {
    snapshot != current
}


/// Sleep the inputd-owned ingestion worker until either a decoded ingress
/// record or a raw DVM ring record is available. The MSI-X leaf only wakes the
/// waiter; this capability-gated task-context turn remains the sole consumer
/// and therefore cannot move input policy back into ring0.
///
/// `admission_timeout_ns` is the startup expiry for aperture admission. While
/// the aperture is not admitted the worker parks on the transport's admission
/// epoch (snapshot, register, recheck) and is woken by install, revoke
/// quiescence, withdraw and a doorbell; only the expiry clock or a sticky
/// refusal ends the wait with an error. An admitted worker waits on ring
/// records with the independent watchdog below.
pub(super) fn syscall_linux_rustos_input_wait_broker(admission_timeout_ns: u64) -> u64 {
    if !ipc_ops::current_process_has_service_capability(ServiceCapability::InputPolicy) {
        return linux_errno(LINUX_EPERM);
    }
    if admission_timeout_ns == 0 || admission_timeout_ns > INPUT_ADMISSION_TIMEOUT_MAX_NS {
        return linux_errno(LINUX_EINVAL);
    }
    let admission_deadline = crate::arch::rtc::Deadline::after_nanos(admission_timeout_ns);

    loop {
        // Snapshot BEFORE inspecting any admission state.
        let epoch = kernel_io_manager::api::input::transport::admission_epoch();
        if kernel_io_manager::api::input::transport::has_pending_records() {
            return 0;
        }
        if kernel_io_manager::api::input::transport::install_refused() {
            // Sticky per boot: no event can admit this aperture. Fail closed.
            return linux_errno(LINUX_ENODEV);
        }
        let Some(task_id) = multitask::current_task_id() else {
            return linux_errno(LINUX_EINVAL);
        };
        if !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(task_id) {
                return linux_errno(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        let slot_held = kernel_io_manager::api::input::transport::arm_inputd_ingestion_waiter(task_id);
        // This capability check plus the successfully armed single waiter is
        // the input-ring consumer admission point. Publishing readiness from
        // an application's poll path creates a boot cycle: L0 waits for the
        // flag before producing, while no app is required to poll during
        // bootstrap. A refusal parks on the admission epoch instead of
        // returning, so the caller never has to retry.
        let policy_ready = slot_held
            && kernel_io_manager::api::input::mark_dvm_policy_consumer_ready();
        let wake_armed =
            policy_ready && kernel_io_manager::api::input::transport::arm_consumer_wake();
        let admitted = admission_step(slot_held, policy_ready, wake_armed) == AdmissionStep::Admitted;

        if !admitted {
            if slot_held {
                kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
            }
            if admission_deadline.reached() {
                let _ = multitask::cancel_block_current_task();
                return linux_errno(LINUX_ETIMEDOUT);
            }
            // The generic waiter list has no single-holder limit, so a live
            // predecessor holding the ingestion slot cannot strand this
            // worker; its teardown publishes an epoch change.
            if !kernel_io_manager::api::input::transport::arm_input_waiter(task_id) {
                let _ = multitask::cancel_block_current_task();
                return linux_errno(LINUX_EINVAL);
            }
            // Recheck after registration: any change published since the
            // snapshot either woke this registration or is visible here.
            if admission_epoch_moved(
                epoch,
                kernel_io_manager::api::input::transport::admission_epoch(),
            ) || kernel_io_manager::api::input::transport::has_pending_records()
            {
                kernel_io_manager::api::input::transport::disarm_input_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                continue;
            }
            if !crate::arch::rtc::arm_sleep_waiter_until(task_id, admission_deadline) {
                kernel_io_manager::api::input::transport::disarm_input_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                return linux_errno(LINUX_EBUSY);
            }
            let committed = multitask::commit_block_current_task_and_yield();
            kernel_io_manager::api::input::transport::disarm_input_waiter(task_id);
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            if committed.is_none() {
                return linux_errno(LINUX_EINVAL);
            }
            continue;
        }

        // Close the interrupt->wait registration race. A producer that commits
        // after the first check must either wake this task or be observed here.
        if kernel_io_manager::api::input::transport::has_pending_records() {
            kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        let watchdog_deadline = crate::arch::rtc::Deadline::after_millis(INPUT_INGESTION_WATCHDOG_MS);
        if !crate::arch::rtc::arm_sleep_waiter_until(task_id, watchdog_deadline) {
            kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return linux_errno(LINUX_EINVAL);
            }
        }
        kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::InputdReadCommitArgs;
use x86_64::VirtAddr;

    #[test]
    fn read_check_admits_only_current_bounded_read_requests() {
        let request = InputdIpcRequest {
            version: INPUTD_IPC_ABI_VERSION,
            op: INPUTD_IPC_OP_READ,
            pid: 5,
            tid: 7,
            fd: 0,
            access: INPUTD_ACCESS_NATIVE,
            requested_len: 256,
            flags: INPUTD_READ_FLAG_NONBLOCK,
            read_permit: 1,
            ..InputdIpcRequest::default()
        };
        assert!(valid_input_read_check(&request));
        for bad in [
            InputdIpcRequest { access: 0, ..request },
            InputdIpcRequest { op: rustos_user_abi::syscall::INPUTD_IPC_OP_STATS, ..request },
            InputdIpcRequest { flags: 2, ..request },
            InputdIpcRequest { requested_len: INPUTD_READ_PAYLOAD_CAPACITY as u64 + 1, ..request },
            InputdIpcRequest { tid: 0, ..request },
            InputdIpcRequest { read_permit: 0, ..request },
            InputdIpcRequest { fd: u64::MAX, ..request },
        ] {
            assert!(!valid_input_read_check(&bad));
        }
    }

    #[test]
    fn input_brokers_reject_stale_wire_versions() {
        assert!(input_broker_abi_is_current(INPUTD_IPC_ABI_VERSION));
        assert!(!input_broker_abi_is_current(
            INPUTD_IPC_ABI_VERSION.saturating_sub(1)
        ));
    }

    #[test]
    fn refused_admission_parks_on_the_epoch_and_never_on_the_ring_watchdog() {
        assert_eq!(admission_step(true, true, true), AdmissionStep::Admitted);
        // Each refusal point (slot held by a live predecessor, install not
        // admitted, wake generation not armable) must park, not return an
        // errno the caller would retry on a timer.
        assert_eq!(admission_step(false, false, false), AdmissionStep::Park);
        assert_eq!(admission_step(true, false, false), AdmissionStep::Park);
        assert_eq!(admission_step(true, true, false), AdmissionStep::Park);
    }

    #[test]
    fn epoch_change_between_snapshot_and_registration_blocks_the_park() {
        // A publication after the snapshot but before registration is the
        // lost-wake window: the recheck must see it and refuse to sleep.
        assert!(admission_epoch_moved(7, 8));
        assert!(!admission_epoch_moved(8, 8));
    }

    #[test]
    fn ingestion_watchdog_is_bounded_below_ring_exhaustion_time() {
        // Recovery must repoll before L0's 50 ms credit watchdog can fail
        // closed, while remaining strictly positive to avoid a busy loop.
        assert!((1..50).contains(&INPUT_INGESTION_WATCHDOG_MS));
    }
}
