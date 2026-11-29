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

/// Sleep the inputd-owned ingestion worker until either a decoded ingress
/// record or a raw DVM ring record is available. The MSI-X leaf only wakes the
/// waiter; this capability-gated task-context turn remains the sole consumer
/// and therefore cannot move input policy back into ring0.
pub(super) fn syscall_linux_rustos_input_wait_broker() -> u64 {
    if !ipc_ops::current_process_has_service_capability(ServiceCapability::InputPolicy) {
        return linux_errno(LINUX_EPERM);
    }

    loop {
        if kernel_io_manager::api::input::transport::has_pending_records() {
            return 0;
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
        if !kernel_io_manager::api::input::transport::arm_inputd_ingestion_waiter(task_id) {
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_EBUSY);
        }
        // This capability check plus the successfully armed single waiter is
        // the input-ring consumer admission point. Publishing readiness from
        // an application's poll path creates a boot cycle: L0 waits for the
        // flag before producing, while no app is required to poll during
        // bootstrap. Fail closed if the DVM aperture cannot be admitted.
        if !kernel_io_manager::api::input::mark_dvm_policy_consumer_ready() {
            kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_ENODEV);
        }
        if !kernel_io_manager::api::input::transport::arm_consumer_wake() {
            kernel_io_manager::api::input::transport::disarm_inputd_ingestion_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(LINUX_ENODEV);
        }
        // Close the interrupt→wait registration race. A producer that commits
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
    fn ingestion_watchdog_is_bounded_below_ring_exhaustion_time() {
        // Recovery must repoll before L0's 50 ms credit watchdog can fail
        // closed, while remaining strictly positive to avoid a busy loop.
        assert!((1..50).contains(&INPUT_INGESTION_WATCHDOG_MS));
    }
}
