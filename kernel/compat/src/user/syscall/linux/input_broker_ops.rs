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

/// Inputd calls this after comparing IPC sender stamps, before consuming data.
/// A user who can address the endpoint cannot mint an input fd by forging
/// wire bytes; a descriptor revoked before admission cannot authorize a read.
pub(super) fn syscall_linux_rustos_input_read_check_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let request: InputdIpcRequest =
            require_capability_and_read_args(ServiceCapability::InputPolicy, args_ptr)?;
        if !valid_input_read_check(&request) {
            return Err(LINUX_EINVAL);
        }
        if kernel_ps::api::snapshot::ipc_sender_ids_for_task(request.tid)
            != Some((request.pid, request.tid))
        {
            return Err(LINUX_ESRCH);
        }
        let allowed = multitask::with_process_state_by_pid(request.pid, |state| {
            let Some(entry) = state.handles().get_entry(request.fd) else { return false };
            if !entry.rights().allows_read() {
                return false;
            }
            match entry.handle() {
                multitask::KernelHandle::Device(device)
                    if device.device_id() == kernel_object::api::device::DeviceId::Input =>
                {
                    let access = match device.access_kind() {
                        kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
                        kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
                    };
                    access == request.access
                }
                multitask::KernelHandle::RemoteVfs(remote)
                    if remote.kind() == multitask::RemoteVfsHandleKind::Device =>
                    remote.device_access() == request.access,
                _ => false,
            }
        });
        if allowed == Some(true) { Ok(()) } else { Err(LINUX_EBADF) }
    })())
}

fn valid_input_read_check(request: &InputdIpcRequest) -> bool {
    input_broker_abi_is_current(request.version)
        && request.op == INPUTD_IPC_OP_READ
        && request.flags & !INPUTD_READ_FLAG_NONBLOCK == 0
        && request.reserved0 == 0 && request.reserved1 == 0
        && request.pid != 0 && request.tid != 0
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

fn admission_deadline_tick(timeout_ns: u64) -> u64 {
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    let ticks = (u128::from(timeout_ns) * u128::from(ticks_per_second)).div_ceil(1_000_000_000);
    crate::arch::rtc::ticks().saturating_add(u64::try_from(ticks).unwrap_or(u64::MAX).max(1))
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
    let admission_deadline = admission_deadline_tick(admission_timeout_ns);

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
            if crate::arch::rtc::ticks() >= admission_deadline {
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
            if !crate::arch::rtc::arm_sleep_waiter_until_tick(task_id, admission_deadline) {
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
        let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
        let watchdog_ticks = INPUT_INGESTION_WATCHDOG_MS
            .saturating_mul(ticks_per_second)
            .div_ceil(1000)
            .max(1);
        let watchdog_deadline = crate::arch::rtc::ticks().saturating_add(watchdog_ticks);
        if !crate::arch::rtc::arm_sleep_waiter_until_tick(task_id, watchdog_deadline) {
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
            ..InputdIpcRequest::default()
        };
        assert!(valid_input_read_check(&request));
        for bad in [
            InputdIpcRequest { access: 0, ..request },
            InputdIpcRequest { op: INPUTD_IPC_OP_STATS, ..request },
            InputdIpcRequest { flags: 2, ..request },
            InputdIpcRequest { requested_len: INPUTD_READ_PAYLOAD_CAPACITY as u64 + 1, ..request },
            InputdIpcRequest { tid: 0, ..request },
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
