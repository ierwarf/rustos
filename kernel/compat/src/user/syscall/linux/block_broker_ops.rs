//! Storage-policy broker over the bounded DVM block substrate.
//!
//! - **Owner:** `storaged` owns geometry, timeout, retry, durability, and cache
//!   policy; Compat owns capability admission to ring0 transport.
//! - **Boundary:** Service requests, sectors, buffers, operation IDs, and
//!   provider epochs are untrusted.
//! - **Lifecycle:** Admit signed generation/geometry, submit, poll/cancel,
//!   finish exact ticket, and revoke/rebind only through a newer signed epoch.
//! - **Concurrency:** Transport calls are finite and never expose raw shared
//!   memory or physical addresses to the service.
//! - **Failure:** Timeout, device fault, short completion, revoke, and stale
//!   completion return exact errors without slot reuse or false durability.
//! - **Forbidden:** No VFS direct access, ring0 retry policy, fabricated ready
//!   marker, or generation-only restart authority.
//! - **Evidence:** `dvm-block-startup`, `dvm-volume-io`, and
//!   `durable-block-mutation`.
// Ring0 exposes only the bounded storage-DVM transport to storaged. Physical
// boot-volume discovery and reads are deliberately absent.
use super::*;

use alloc::vec::Vec;
use kernel_io_manager::api::{DvmBlockError, DvmBlockPoll, DvmBlockTicket, block as block_api};
use rustos_user_abi::syscall::{ServiceCapability,
    BLOCK_BROKER_ABI_VERSION, BLOCK_BROKER_FLAG_FUA, BLOCK_BROKER_FLAG_WATCH_NEW_READS, BLOCK_BROKER_INFO_FLAG_READ_ONLY,
    BLOCK_BROKER_KNOWN_FLAGS, BLOCK_BROKER_MAX_IO_BYTES, BLOCK_BROKER_OP_DVM_CANCEL,
    BLOCK_BROKER_OP_DVM_COLLECT, BLOCK_BROKER_OP_DVM_INFO, BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH,
    BLOCK_BROKER_OP_DVM_SUBMIT_READ, BLOCK_BROKER_OP_DVM_SUBMIT_WRITE, BLOCK_BROKER_OP_DVM_WAIT,
    BLOCK_BROKER_OP_DVM_WAIT_TICKET, BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET, BLOCK_BROKER_OP_DVM_WAIT_READY, BLOCK_BROKER_WAIT_TICKET_SET_MAX, BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS, DvmBlockInfoWire, DvmBlockTicketWire,
    RustosBlockBrokerArgs,
};

pub(in crate::user::syscall::linux) mod read_proof;

use rustos_user_abi::syscall::{
    BLOCK_BROKER_FLAG_CACHE_QUARANTINE, BLOCK_BROKER_OP_DVM_CACHE_CHECK,
    BLOCK_BROKER_OP_DVM_CACHE_PUBLISH, BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW,
};

static BLOCK_BROKER_REJECTION_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

fn log_block_broker_rejection(stage: &str, args: &RustosBlockBrokerArgs) {
    let count = BLOCK_BROKER_REJECTION_COUNT
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        .saturating_add(1);
    // A malformed caller can otherwise turn synchronous debugcon into the
    // dominant ring0 workload. Preserve the first witnesses and logarithmic
    // aggregate progress without amplifying a fault into a boot-wide stall.
    if count > 4 && !count.is_power_of_two() {
        return;
    }
    let (pid, tid) = multitask::current_user_log_ids().unwrap_or((0, 0));
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: broker rejected stage={} count={} pid={} tid={} op={} disk={} abi={} expected={} flags={:#x} expected_generation={} lba={} blocks={} buffer={:#x}/{} timeout_ms={} ticket={}:{} out_ticket={:#x} out_info={:#x}",
            stage,
            count,
            pid,
            tid,
            args.op,
            args.disk,
            args.abi_version,
            BLOCK_BROKER_ABI_VERSION,
            args.flags,
            args.expected_generation,
            args.lba,
            args.block_count,
            args.buffer_ptr,
            args.buffer_len,
            args.timeout_ms,
            args.ticket.generation,
            args.ticket.request_id,
            args.out_ticket_ptr,
            args.out_info_ptr,
        )
        .as_bytes(),
    );
}

pub(super) fn syscall_linux_rustos_block_broker(args_ptr: u64) -> u64 {
    linux_result((|| {
        let args: RustosBlockBrokerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != BLOCK_BROKER_ABI_VERSION
            || !submission_generation_shape_valid(args.op, args.expected_generation)
            || args.flags & !BLOCK_BROKER_KNOWN_FLAGS != 0
            || args.reserved0 != 0
            || (args.disk != 0 && !op_names_a_disk(args.op))
        {
            log_block_broker_rejection("envelope", &args);
            return Err(LINUX_EINVAL);
        }

        match args.op {
            BLOCK_BROKER_OP_DVM_CACHE_CHECK | BLOCK_BROKER_OP_DVM_CACHE_PUBLISH
            | BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW => {
                if args.ticket != DvmBlockTicketWire::default()
                    || args.out_ticket_ptr != 0 || args.out_info_ptr != 0
                    || args.buffer_ptr != 0 || args.buffer_len != 0
                    || args.lba != 0 || args.block_count != 0 || args.timeout_ms != 0
                { return Err(LINUX_EINVAL); }
                match args.op {
                    BLOCK_BROKER_OP_DVM_CACHE_CHECK if args.flags == 0 => read_proof::check(args.expected_generation),
                    BLOCK_BROKER_OP_DVM_CACHE_PUBLISH if args.flags == 0 => read_proof::change(args.expected_generation, true, false),
                    BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW if args.flags & !BLOCK_BROKER_FLAG_CACHE_QUARANTINE == 0 =>
                        read_proof::change(args.expected_generation, false, args.flags != 0),
                    _ => Err(LINUX_EINVAL),
                }
            }
            BLOCK_BROKER_OP_DVM_INFO
            | BLOCK_BROKER_OP_DVM_SUBMIT_READ
            | BLOCK_BROKER_OP_DVM_SUBMIT_WRITE
            | BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH
            | BLOCK_BROKER_OP_DVM_COLLECT
            | BLOCK_BROKER_OP_DVM_CANCEL
            | BLOCK_BROKER_OP_DVM_WAIT | BLOCK_BROKER_OP_DVM_WAIT_TICKET | BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET | BLOCK_BROKER_OP_DVM_WAIT_READY => {
                if !ipc_ops::current_process_has_service_capability(ServiceCapability::StoragePolicy)
                {
                    if let Some((process_id, capabilities)) =
                        ipc_ops::current_process_service_capability_snapshot()
                    {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "dvm-block: broker denied pid={} capabilities={:#x} required={:#x}",
                                process_id,
                                capabilities,
                                ServiceCapability::StoragePolicy.bit(),
                            )
                            .as_bytes(),
                        );
                    } else {
                        nucleus_core::debug::write_debugcon_only_line(
                            b"dvm-block: broker denied pid=none capabilities=none",
                        );
                    }
                    return Err(LINUX_EPERM);
                }
                broker_dvm(&args)
            }
            _ => Err(LINUX_EINVAL),
        }
    })())
}

// The disk selector of storaged requests and the kernel's disk table must agree.
const _: () = assert!(
    rustos_user_abi::syscall::COMMERCIAL_MAX_STORAGED_DISK_MASK as u32 + 1
        == driver_domain_protocol::DVM_BLOCK_MAX_EXTRA_DISKS + 1
);

/// Only INFO and submissions pick a disk; later operations are bound to a disk
/// by the ticket they carry.
fn op_names_a_disk(op: u16) -> bool {
    matches!(
        op,
        BLOCK_BROKER_OP_DVM_INFO
            | BLOCK_BROKER_OP_DVM_SUBMIT_READ
            | BLOCK_BROKER_OP_DVM_SUBMIT_WRITE
            | BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH
    )
}

fn submission_generation_shape_valid(op: u16, expected_generation: u64) -> bool {
    match op {
        BLOCK_BROKER_OP_DVM_WAIT_READY => true,
        BLOCK_BROKER_OP_DVM_SUBMIT_READ | BLOCK_BROKER_OP_DVM_SUBMIT_WRITE
        | BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH | BLOCK_BROKER_OP_DVM_CACHE_CHECK
        | BLOCK_BROKER_OP_DVM_CACHE_PUBLISH | BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW => expected_generation != 0,
        BLOCK_BROKER_OP_DVM_INFO | BLOCK_BROKER_OP_DVM_COLLECT
        | BLOCK_BROKER_OP_DVM_CANCEL | BLOCK_BROKER_OP_DVM_WAIT
        | BLOCK_BROKER_OP_DVM_WAIT_TICKET | BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET => expected_generation == 0,
        _ => false,
    }
}

fn broker_dvm(args: &RustosBlockBrokerArgs) -> LinuxResult<u64> {
    let result = match args.op {
        BLOCK_BROKER_OP_DVM_INFO => broker_dvm_info(args),
        BLOCK_BROKER_OP_DVM_SUBMIT_READ => broker_dvm_submit(args, false),
        BLOCK_BROKER_OP_DVM_SUBMIT_WRITE => broker_dvm_submit(args, true),
        BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH => broker_dvm_flush(args),
        BLOCK_BROKER_OP_DVM_COLLECT => broker_dvm_collect(args),
        BLOCK_BROKER_OP_DVM_CANCEL => broker_dvm_cancel(args),
        BLOCK_BROKER_OP_DVM_WAIT | BLOCK_BROKER_OP_DVM_WAIT_TICKET | BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET | BLOCK_BROKER_OP_DVM_WAIT_READY => broker_dvm_wait(args),
        _ => {
            nucleus_core::debug::write_debugcon_only_line(
                b"dvm-block: broker rejected stage=operation",
            );
            Err(LINUX_EINVAL)
        }
    };
    if let Err(LINUX_EINVAL) = result {
        log_block_broker_rejection("operation", args);
    }
    result
}

fn broker_dvm_info(args: &RustosBlockBrokerArgs) -> Result<u64, i64> {
    if args.flags != 0
        || args.out_info_ptr == 0
        || args.out_ticket_ptr != 0
        || args.ticket != DvmBlockTicketWire::default()
        || args.buffer_ptr != 0
        || args.buffer_len != 0
        || args.lba != 0
        || args.block_count != 0
        || args.timeout_ms != 0
    {
        return Err(LINUX_EINVAL);
    }
    let info = block_api::dvm_info(args.disk).map_err(dvm_error_to_linux_errno)?;
    let wire = DvmBlockInfoWire {
        generation: info.generation,
        capacity_sectors: info.capacity_sectors,
        features: info.features,
        logical_block_size: info.logical_block_size,
        physical_block_size: info.physical_block_size,
        flags: if info.read_only {
            BLOCK_BROKER_INFO_FLAG_READ_ONLY
        } else {
            0
        },
        disk_count: info.disk_count,
    };
    write_user_struct_as(args.out_info_ptr, &wire)?;
    Ok(0)
}

fn broker_dvm_submit(args: &RustosBlockBrokerArgs, write: bool) -> Result<u64, i64> {
    if args.out_ticket_ptr == 0
        || args.out_info_ptr != 0
        || args.ticket != DvmBlockTicketWire::default()
        || args.block_count == 0
        || args.timeout_ms != 0
        || (!write && (args.flags != 0 || args.buffer_ptr != 0))
        || (write && (args.buffer_ptr == 0 || args.flags & !BLOCK_BROKER_FLAG_FUA != 0))
    {
        return Err(LINUX_EINVAL);
    }
    let info = block_api::dvm_info(args.disk).map_err(dvm_error_to_linux_errno)?;
    if info.generation != args.expected_generation {
        return Err(LINUX_ESTALE);
    }
    let (sector, byte_len) =
        checked_dvm_range(args, info.logical_block_size, info.capacity_sectors)?;
    let ticket = if write {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(byte_len)
            .map_err(|_| LINUX_ENOMEM)?;
        bytes.resize(byte_len, 0);
        read_user_bytes_as(args.buffer_ptr, &mut bytes)?;
        block_api::submit_dvm_write(args.disk, args.expected_generation, sector, &bytes, args.flags & BLOCK_BROKER_FLAG_FUA != 0)
    } else {
        block_api::submit_dvm_read(args.disk, args.expected_generation, sector, u32::try_from(byte_len).map_err(|_| LINUX_EINVAL)?)
    }
    .map_err(dvm_error_to_linux_errno)?;
    write_dvm_ticket(args.out_ticket_ptr, ticket).inspect_err(|_| {
        let _ = block_api::cancel_dvm(ticket);
    })?;
    Ok(0)
}

fn broker_dvm_flush(args: &RustosBlockBrokerArgs) -> Result<u64, i64> {
    if args.flags != 0
        || args.out_ticket_ptr == 0
        || args.out_info_ptr != 0
        || args.ticket != DvmBlockTicketWire::default()
        || args.lba != 0
        || args.block_count != 0
        || args.buffer_ptr != 0
        || args.buffer_len != 0
        || args.timeout_ms != 0
    {
        return Err(LINUX_EINVAL);
    }
    let ticket = block_api::submit_dvm_flush(args.disk, args.expected_generation).map_err(dvm_error_to_linux_errno)?;
    write_dvm_ticket(args.out_ticket_ptr, ticket).inspect_err(|_| {
        let _ = block_api::cancel_dvm(ticket);
    })?;
    Ok(0)
}

fn broker_dvm_collect(args: &RustosBlockBrokerArgs) -> Result<u64, i64> {
    if args.flags != 0
        || args.out_ticket_ptr != 0
        || args.out_info_ptr != 0
        || args.lba != 0
        || args.block_count != 0
        || args.timeout_ms != 0
        || args.buffer_len > BLOCK_BROKER_MAX_IO_BYTES as u64
        || (args.buffer_len == 0) != (args.buffer_ptr == 0)
    {
        nucleus_core::debug::write_debugcon_only_line(
            b"dvm-block: collect rejected stage=envelope",
        );
        return Err(LINUX_EINVAL);
    }
    let ticket = read_dvm_ticket(args.ticket).inspect_err(|_| {
        nucleus_core::debug::write_debugcon_only_line(b"dvm-block: collect rejected stage=ticket");
    })?;
    let byte_len = usize::try_from(args.buffer_len).map_err(|_| LINUX_EINVAL)?;
    if byte_len != 0 {
        validate_user_write_as(args.buffer_ptr, byte_len).inspect_err(|_| {
            nucleus_core::debug::write_debugcon_only_line(
                b"dvm-block: collect rejected stage=user-buffer",
            );
        })?;
    }
    let ready = match block_api::poll_dvm_ready(ticket, byte_len) {
        Ok(poll) => poll,
        Err(error @ (DvmBlockError::DeviceFault | DvmBlockError::Unsupported)) => {
            let _ = block_api::finish_dvm(ticket);
            return Err(dvm_error_to_linux_errno(error));
        }
        Err(error) => {
            nucleus_core::debug::write_debugcon_only_line(
                b"dvm-block: collect rejected stage=poll",
            );
            return Err(dvm_error_to_linux_errno(error));
        }
    };
    match ready {
        DvmBlockPoll::Pending => return Err(LINUX_EAGAIN),
        DvmBlockPoll::Completed(0) => {
            block_api::finish_dvm(ticket)
                .map_err(dvm_error_to_linux_errno)
                .inspect_err(|_| {
                    nucleus_core::debug::write_debugcon_only_line(
                        b"dvm-block: collect rejected stage=finish",
                    );
                })?;
            return Ok(0);
        }
        DvmBlockPoll::Completed(_) => {}
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(byte_len)
        .map_err(|_| LINUX_ENOMEM)?;
    bytes.resize(byte_len, 0);
    let poll = match block_api::poll_dvm(ticket, &mut bytes) {
        Ok(poll) => poll,
        Err(error @ (DvmBlockError::DeviceFault | DvmBlockError::Unsupported)) => {
            let _ = block_api::finish_dvm(ticket);
            return Err(dvm_error_to_linux_errno(error));
        }
        Err(error) => {
            nucleus_core::debug::write_debugcon_only_line(
                b"dvm-block: collect rejected stage=poll",
            );
            return Err(dvm_error_to_linux_errno(error));
        }
    };
    match poll {
        DvmBlockPoll::Pending => Err(LINUX_EAGAIN),
        DvmBlockPoll::Completed(completed) => {
            if completed != 0 {
                // The transport reports the byte count; never let a count
                // larger than the staging buffer become a ring0 slice panic.
                let Some(filled) = bytes.get(..completed) else {
                    let _ = block_api::finish_dvm(ticket);
                    return Err(LINUX_EIO);
                };
                write_user_bytes_as(args.buffer_ptr, filled)?;
            }
            block_api::finish_dvm(ticket)
                .map_err(dvm_error_to_linux_errno)
                .inspect_err(|_| {
                    nucleus_core::debug::write_debugcon_only_line(
                        b"dvm-block: collect rejected stage=finish",
                    );
                })?;
            Ok(completed as u64)
        }
    }
}

fn broker_dvm_cancel(args: &RustosBlockBrokerArgs) -> Result<u64, i64> {
    if args.flags != 0
        || args.out_ticket_ptr != 0
        || args.out_info_ptr != 0
        || args.lba != 0
        || args.block_count != 0
        || args.buffer_ptr != 0
        || args.buffer_len != 0
        || args.timeout_ms != 0
    {
        return Err(LINUX_EINVAL);
    }
    block_api::cancel_dvm(read_dvm_ticket(args.ticket)?).map_err(dvm_error_to_linux_errno)?;
    Ok(0)
}

fn broker_dvm_wait(args: &RustosBlockBrokerArgs) -> Result<u64, i64> {
    let allowed_flags = if args.op == BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET {
        BLOCK_BROKER_FLAG_WATCH_NEW_READS
    } else { 0 };
    if args.flags & !allowed_flags != 0
        || args.out_ticket_ptr != 0
        || args.out_info_ptr != 0
        || (args.op != BLOCK_BROKER_OP_DVM_WAIT_TICKET && args.ticket != DvmBlockTicketWire::default())
        || !(1..=BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS).contains(&args.timeout_ms)
        || args.lba != 0
        || args.block_count != 0
        || (args.op != BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET && (args.buffer_ptr != 0 || args.buffer_len != 0))
    {
        return Err(LINUX_EINVAL);
    }
    // Copy the untrusted set exactly once, before registering or parking.
    let mut tickets = Vec::new();
    if args.op == BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET {
        let count = usize::try_from(args.buffer_len).map_err(|_| LINUX_EINVAL)?;
        if args.buffer_ptr == 0 || !(1..=BLOCK_BROKER_WAIT_TICKET_SET_MAX).contains(&count) {
            return Err(LINUX_EINVAL);
        }
        const _: () = assert!(core::mem::size_of::<DvmBlockTicketWire>() == 24);
        let byte_len = count * core::mem::size_of::<DvmBlockTicketWire>();
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(byte_len).map_err(|_| LINUX_ENOMEM)?;
        bytes.resize(byte_len, 0);
        tickets.try_reserve_exact(count).map_err(|_| LINUX_ENOMEM)?;
        read_user_bytes_as(args.buffer_ptr, &mut bytes)?;
        for chunk in bytes.chunks_exact(core::mem::size_of::<DvmBlockTicketWire>()) {
            let generation_bytes: [u8; 8] = chunk
                .get(0..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let request_id_bytes: [u8; 8] = chunk
                .get(8..16)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let data_slot_bytes: [u8; 4] = chunk
                .get(16..20)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let reserved0_bytes: [u8; 4] = chunk
                .get(20..24)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            tickets.push(read_dvm_ticket(DvmBlockTicketWire {
                generation: u64::from_ne_bytes(generation_bytes),
                request_id: u64::from_ne_bytes(request_id_bytes),
                data_slot: u32::from_ne_bytes(data_slot_bytes),
                reserved0: u32::from_ne_bytes(reserved0_bytes),
            })?);
        }
    }
    let ticket = if args.op == BLOCK_BROKER_OP_DVM_WAIT_TICKET {
        Some(read_dvm_ticket(args.ticket)?)
    } else {
        None
    };
    let read_cursor = if args.flags & BLOCK_BROKER_FLAG_WATCH_NEW_READS != 0 {
        tickets.first().map(|first| (first.generation, tickets.iter()
            .filter(|t| first.generation == t.generation).map(|t| t.request_id).max().unwrap_or(first.request_id)))
    } else { None };
    let ready = || {
        if args.op == BLOCK_BROKER_OP_DVM_WAIT_READY {
            return block_api::dvm_readiness_changed(args.expected_generation).map_err(dvm_error_to_linux_errno);
        }
        if read_cursor.is_some_and(|(generation, last)| block_api::dvm_newer_read_pending(generation, last)) {
            return Ok(true);
        }
        if !tickets.is_empty() {
            return ticket_set_ready(&tickets, |ticket| block_api::dvm_ticket_pending(ticket)
                .map_err(dvm_error_to_linux_errno));
        }
        match ticket {
            Some(ticket) => block_api::dvm_ticket_pending(ticket)
                .map(|pending| !pending)
                .map_err(dvm_error_to_linux_errno),
            None => Ok(block_api::dvm_completion_or_fault_pending()),
        }
    };
    let deadline = crate::arch::rtc::Deadline::after_millis(args.timeout_ms);
    loop {
        if ready()? {
            return Ok(0);
        }
        if deadline.reached() {
            return Err(LINUX_ETIMEDOUT);
        }
        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        if !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !block_api::arm_dvm_waiter(task_id) {
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        match ready() {
            Ok(false) => {}
            result => {
                block_api::disarm_dvm_waiter(task_id);
                let _ = multitask::cancel_block_current_task();
                if result? { return Ok(0); }
                continue;
            }
        }
        if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
            block_api::disarm_dvm_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                block_api::disarm_dvm_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return Err(LINUX_EINVAL);
            }
        }
        block_api::disarm_dvm_waiter(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
    }
}

// A ready or invalid member ends the wait; this never consumes a ticket.
fn ticket_set_ready<T: Copy, E>(
    tickets: &[T],
    mut pending: impl FnMut(T) -> Result<bool, E>,
) -> Result<bool, E> {
    for &ticket in tickets {
        if !pending(ticket)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn checked_dvm_range(
    args: &RustosBlockBrokerArgs,
    logical_block_size: u32,
    capacity_sectors: u64,
) -> Result<(u64, usize), i64> {
    if logical_block_size < 512
        || !logical_block_size.is_power_of_two()
        || !logical_block_size.is_multiple_of(512)
    {
        return Err(LINUX_EIO);
    }
    let byte_len = args
        .block_count
        .checked_mul(u64::from(logical_block_size))
        .ok_or(LINUX_EINVAL)?;
    if byte_len == 0 || byte_len != args.buffer_len || byte_len > BLOCK_BROKER_MAX_IO_BYTES as u64 {
        return Err(LINUX_EINVAL);
    }
    let sectors_per_block = u64::from(logical_block_size / 512);
    let sector = args
        .lba
        .checked_mul(sectors_per_block)
        .ok_or(LINUX_EINVAL)?;
    let sector_count = args
        .block_count
        .checked_mul(sectors_per_block)
        .ok_or(LINUX_EINVAL)?;
    if sector
        .checked_add(sector_count)
        .is_none_or(|end| end > capacity_sectors)
    {
        return Err(LINUX_EINVAL);
    }
    Ok((sector, usize::try_from(byte_len).map_err(|_| LINUX_EINVAL)?))
}

fn write_dvm_ticket(out_ptr: u64, ticket: DvmBlockTicket) -> Result<(), i64> {
    write_user_struct_as(
        out_ptr,
        &DvmBlockTicketWire {
            generation: ticket.generation,
            request_id: ticket.request_id,
            data_slot: ticket.data_slot,
            reserved0: 0,
        },
    )
}

fn read_dvm_ticket(ticket: DvmBlockTicketWire) -> Result<DvmBlockTicket, i64> {
    if ticket.generation == 0 || ticket.request_id == 0 || ticket.reserved0 != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(DvmBlockTicket {
        generation: ticket.generation,
        request_id: ticket.request_id,
        data_slot: ticket.data_slot,
    })
}

fn dvm_error_to_linux_errno(error: DvmBlockError) -> i64 {
    match error {
        DvmBlockError::Unavailable => LINUX_ENODEV,
        DvmBlockError::Busy => LINUX_EAGAIN,
        DvmBlockError::Invalid => LINUX_EINVAL,
        DvmBlockError::Protocol | DvmBlockError::DeviceFault => LINUX_EIO,
        DvmBlockError::Revoked => LINUX_ESTALE,
        DvmBlockError::Unsupported => LINUX_ENOSYS,
        DvmBlockError::Cancelled => LINUX_EINTR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_set_observes_any_completion_and_terminal_member() {
        assert_eq!(ticket_set_ready(&[1, 2, 3], |_| Ok::<_, i32>(true)), Ok(false));
        assert_eq!(ticket_set_ready(&[1, 2, 3], |t| Ok::<_, i32>(t != 2)), Ok(true));
        assert_eq!(ticket_set_ready(&[1, 2, 3], |t| if t == 2 { Err(4) } else { Ok(true) }), Err(4));
    }

    #[test]
    fn submissions_require_an_epoch_and_other_operations_refuse_one() {
        for op in [BLOCK_BROKER_OP_DVM_SUBMIT_READ, BLOCK_BROKER_OP_DVM_SUBMIT_WRITE, BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH] {
            assert!(!submission_generation_shape_valid(op, 0));
            assert!(submission_generation_shape_valid(op, 7));
        }
        for op in [BLOCK_BROKER_OP_DVM_INFO, BLOCK_BROKER_OP_DVM_COLLECT, BLOCK_BROKER_OP_DVM_CANCEL, BLOCK_BROKER_OP_DVM_WAIT, BLOCK_BROKER_OP_DVM_WAIT_TICKET, BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET] {
            assert!(submission_generation_shape_valid(op, 0));
            assert!(!submission_generation_shape_valid(op, 7));
        }
        assert!(submission_generation_shape_valid(BLOCK_BROKER_OP_DVM_WAIT_READY, 0));
        assert!(submission_generation_shape_valid(BLOCK_BROKER_OP_DVM_WAIT_READY, 7));
        assert!(!submission_generation_shape_valid(u16::MAX, 0));
    }
}
