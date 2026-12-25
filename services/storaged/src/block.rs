//! Storage-provider generation, geometry, cache, and durability policy.
//!
//! - **Owner:** `storaged` owns block timeout/retry/cache/durability policy;
//!   Compat and `kernel-io-manager` expose bounded transport.
//! - **Boundary:** DVM readiness, signed geometry, completions, operation IDs,
//!   and client ranges are untrusted.
//! - **Lifecycle:** Admit provider epoch, validate/submit, settle exact ticket,
//!   cache only complete reads, flush durable mutations, invalidate on revoke,
//!   and rebind a newer signed epoch.
//! - **Concurrency:** Queue/cache state is bounded and never held across a
//!   blocking broker call.
//! - **Failure:** Timeout, cancel, device fault, short/stale completion,
//!   restart, and geometry change reject or invalidate before reuse.
//! - **Forbidden:** No fabricated readiness, unsigned rebind, cache across
//!   generation, native driver, or false FUA/flush success.
//! - **Evidence:** `dvm-block-startup`, `dvm-read-cache`,
//!   `dvm-volume-io`, and `durable-block-mutation`.
use std::mem::size_of;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use crate::quarantine::{self, latch_quarantine, require_unquarantined_for};
use crate::read_engine::{Engine, Geometry, PumpScratch, Transport, COMPLETION_TIMEOUT};
use rustos_user_abi::syscall::{
    DvmBlockInfoWire, DvmBlockTicketWire, RustosBlockBrokerArgs, BLOCK_BROKER_ABI_VERSION,
    BLOCK_BROKER_FLAG_FUA, BLOCK_BROKER_FLAG_WATCH_NEW_READS, BLOCK_BROKER_INFO_FLAG_READ_ONLY, BLOCK_BROKER_OP_DVM_CANCEL,
    BLOCK_BROKER_OP_DVM_COLLECT, BLOCK_BROKER_OP_DVM_INFO, BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH,
    BLOCK_BROKER_OP_DVM_SUBMIT_READ, BLOCK_BROKER_OP_DVM_SUBMIT_WRITE, BLOCK_BROKER_OP_DVM_WAIT,
    BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS, BLOCK_BROKER_OP_DVM_WAIT_TICKET,
    BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET, BLOCK_BROKER_OP_DVM_WAIT_READY, BLOCK_BROKER_WAIT_TICKET_SET_MAX,
    SYS_RUSTOS_BLOCK_BROKER,
};

const WAIT_SLICE_MILLIS: u64 = 1_000;
const WRITE_PIPELINE_DEPTH: usize = 32;
// Windowed read cache, in-flight tracking and stream read-ahead live in
// `read_engine`; this module is its DVM transport and the write/flush policy.
static ENGINE: Engine = Engine::new();

/// Most disks one aperture can describe (header plus signed table records).
pub(super) const MAX_DISKS: u32 =
    rustos_user_abi::syscall::COMMERCIAL_MAX_STORAGED_DISK_MASK as u32 + 1;
// A timeout does not cancel Linux I/O. Never re-admit the timed-out
// generation after an uncertain operation; only a strictly newer DVM
// generation with proven quiescence may clear quarantine.
static QUARANTINED_GENERATION: AtomicU64 = AtomicU64::new(0);

pub(super) fn clear_quarantine_for_new_generation(new_generation: u64) {
    quarantine::lift_for_new_generation(&QUARANTINED_GENERATION, new_generation);
}

pub(super) fn cache_proof(generation: u64, publish: bool, quarantine: bool) -> Result<(), i32> {
    use rustos_user_abi::syscall::{BLOCK_BROKER_FLAG_CACHE_QUARANTINE,
        BLOCK_BROKER_OP_DVM_CACHE_PUBLISH, BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW};
    if generation == 0 { return Ok(()); }
    syscall_block(&RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: if publish { BLOCK_BROKER_OP_DVM_CACHE_PUBLISH } else { BLOCK_BROKER_OP_DVM_CACHE_WITHDRAW },
        expected_generation: generation,
        flags: if quarantine { BLOCK_BROKER_FLAG_CACHE_QUARANTINE } else { 0 },
        ..RustosBlockBrokerArgs::default()
    }).map(|_| ())
}

fn quarantine_provider(ticket: DvmBlockTicketWire, cause: &str) {
    // Withdraw the cache proof before announcing local quarantine. If the
    // owner lease has gone away, no consumer can validate that proof either.
    if cache_proof(ticket.generation, false, true).is_err() {
        // The publisher must not stay alive with an unverifiable withdrawal.
        // Unit tests do not issue real broker mutations.
        #[cfg(not(test))]
        std::process::exit(125);
    }
    latch_quarantine(&QUARANTINED_GENERATION, ticket.generation);
    clear_read_cache(0);
    eprintln!(
        "storaged: dvm provider quarantined generation={} request_id={} slot={} cause={cause} quiescence=unproven",
        ticket.generation, ticket.request_id, ticket.data_slot
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BlockInfo {
    pub generation: u64,
    /// Disk this geometry describes (0 is the boot disk).
    pub disk: u32,
    /// Disks behind the transport, disk 0 included.
    pub disk_count: u32,
    pub capacity_sectors: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub features: u64,
    pub flags: u32,
}

/// Read the current transport state without turning an ordinary not-ready
/// observation into a service-wide startup wait. The readiness supervisor owns
/// the bounded wait; request turns return `EAGAIN` to their caller instead.
pub(super) fn info() -> Result<BlockInfo, i32> {
    info_once(0)
}

/// Geometry of `disk`. Disks other than 0 are immutable within an epoch, so a
/// caller may cache the result by generation.
pub(super) fn info_for_disk(disk: u32) -> Result<BlockInfo, i32> {
    info_once(disk)
}

/// Wait for asynchronous DVM bringup with the kernel's atomic
/// check-arm-recheck waiter. Only the singleton readiness supervisor uses this
/// path, never a caller-owned storage RPC turn.
pub(super) fn wait_until_ready(deadline: Instant) -> Result<BlockInfo, i32> {
    loop {
        match info_once(0) {
            Ok(info) => return Ok(info),
            Err(libc::EAGAIN) => match wait_for_readiness_change(0, deadline) {
                Ok(()) => {}
                // A startup budget can exceed the kernel's per-wait cap.
                Err(libc::ETIMEDOUT) if Instant::now() < deadline => {}
                Err(error) => return Err(error),
            },
            Err(error) => return Err(error),
        }
    }
}

fn info_once(disk: u32) -> Result<BlockInfo, i32> {
    let mut wire = DvmBlockInfoWire::default();
    let args = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_INFO,
        disk,
        out_info_ptr: (&mut wire as *mut DvmBlockInfoWire) as u64,
        ..RustosBlockBrokerArgs::default()
    };
    syscall_block(&args)?;
    require_unquarantined_for(&QUARANTINED_GENERATION, wire.generation)?;
    if wire.generation == 0
        || wire.capacity_sectors == 0
        || wire.logical_block_size < 512
        || !wire.logical_block_size.is_power_of_two()
        || !wire.logical_block_size.is_multiple_of(512)
        || wire.physical_block_size < wire.logical_block_size
        || !wire
            .physical_block_size
            .is_multiple_of(wire.logical_block_size)
        || wire.disk_count == 0
        || wire.disk_count > MAX_DISKS
        || disk >= wire.disk_count
    {
        return Err(libc::EIO);
    }
    Ok(BlockInfo {
        generation: wire.generation,
        disk,
        disk_count: wire.disk_count,
        capacity_sectors: wire.capacity_sectors,
        logical_block_size: wire.logical_block_size,
        physical_block_size: wire.physical_block_size,
        features: wire.features,
        flags: wire.flags,
    })
}

pub(super) fn wait_for_readiness_change(expected_generation: u64, deadline: Instant) -> Result<(), i32> {
    let timeout_ms = wait_timeout_ms(deadline.saturating_duration_since(Instant::now()), BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS)
        .ok_or(libc::ETIMEDOUT)?;
    let wait = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_WAIT_READY,
        expected_generation,
        timeout_ms,
        ..RustosBlockBrokerArgs::default()
    };
    match syscall_block(&wait) {
        Ok(_) | Err(libc::EINTR) => Ok(()),
        Err(error) => Err(error),
    }
}

fn wait_for_ticket_set(tickets: &[DvmBlockTicketWire], deadline: Instant) -> Result<(), i32> {
    wait_for_ticket_set_with_flags(
        tickets,
        BLOCK_BROKER_FLAG_WATCH_NEW_READS,
        deadline,
        BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS,
    )
}

fn wait_for_ticket_set_with_flags(
    tickets: &[DvmBlockTicketWire],
    flags: u32,
    deadline: Instant,
    max_slice_ms: u64,
) -> Result<(), i32> {
    if tickets.is_empty() || tickets.len() > BLOCK_BROKER_WAIT_TICKET_SET_MAX {
        return Err(libc::EINVAL);
    }
    let timeout_ms = wait_timeout_ms(deadline.saturating_duration_since(Instant::now()), max_slice_ms)
        .ok_or(libc::ETIMEDOUT)?;
    let wait = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_WAIT_TICKET_SET,
        flags,
        buffer_ptr: tickets.as_ptr() as u64,
        buffer_len: tickets.len() as u64,
        timeout_ms,
        ..RustosBlockBrokerArgs::default()
    };
    syscall_block(&wait).map(|_| ())
}

/// How long a write that has nothing in flight waits for another request to
/// free a DVM ring slot before reporting `EAGAIN`.
// timing(expiry): bounds a wait on other requests' completions, far below the storaged completion ceiling.
const RING_SPACE_WAIT: Duration = Duration::from_secs(2);

/// One bounded wait for any DVM completion, after which a collector frees its
/// slot. `Err` once `deadline` passed.
fn wait_for_ring_space(deadline: Instant) -> Result<(), i32> {
    if Instant::now() >= deadline {
        return Err(libc::EAGAIN);
    }
    let wait = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_WAIT,
        timeout_ms: 1,
        ..RustosBlockBrokerArgs::default()
    };
    // timing(backoff): a completion may already be pending for its collector,
    // which this wait then returns at once; the 1 ms cap and the yield let that
    // collector run instead of spinning on submit.
    let _ = syscall_block(&wait);
    // timing(backoff): lets the collector of a pending completion free its slot before the retry.
    std::thread::yield_now();
    Ok(())
}

fn wait_timeout_ms(remaining: Duration, max_ms: u64) -> Option<u64> {
    if remaining.is_zero() {
        return None;
    }
    Some(remaining.as_nanos().div_ceil(1_000_000).min(u128::from(max_ms)) as u64)
}

fn bounded_wait_timeout_ms(remaining: Duration) -> Option<u64> {
    wait_timeout_ms(remaining, WAIT_SLICE_MILLIS)
}

/// The DVM block broker as the read engine's transport.
struct DvmTransport;

impl Transport for DvmTransport {
    fn submit_read(
        &self,
        generation: u64,
        lba: u64,
        block_count: u64,
        byte_len: usize,
    ) -> Result<DvmBlockTicketWire, i32> {
        // The read-ahead engine caches one device, the boot disk.
        submit(
            0,
            generation,
            BLOCK_BROKER_OP_DVM_SUBMIT_READ,
            lba,
            block_count,
            0,
            std::ptr::null(),
            byte_len,
        )
    }

    fn try_collect(&self, ticket: DvmBlockTicketWire, buf: &mut [u8]) -> Result<bool, i32> {
        try_collect(ticket, Some(buf))
    }

    fn cancel(&self, ticket: DvmBlockTicketWire) {
        cancel_best_effort(ticket);
    }

    fn timed_out(&self, ticket: DvmBlockTicketWire) {
        quarantine_provider(ticket, "completion-timeout");
        cancel_best_effort(ticket);
    }
}

fn read_geometry(info: BlockInfo) -> Option<Geometry> {
    let sectors_per_block = u64::from(info.logical_block_size / 512);
    Geometry::new(
        info.generation,
        info.logical_block_size as usize,
        info.capacity_sectors.checked_div(sectors_per_block)?,
    )
}

pub(super) fn read_into_with_info(
    info: BlockInfo,
    expected_generation: u64,
    lba: u64,
    block_count: u64,
    out: &mut [u8],
    deadline: Instant,
) -> Result<usize, i32> {
    if info.disk != 0 {
        return read_direct(info, expected_generation, lba, block_count, out, deadline);
    }
    require_generation(info, expected_generation).inspect_err(|errno| {
        clear_read_cache(0);
        eprintln!(
            "storaged: dvm read rejected stage=generation expected={} actual={} errno={errno}",
            expected_generation, info.generation
        );
    })?;
    let byte_len = checked_byte_len(info, lba, block_count).inspect_err(|errno| {
        eprintln!(
            "storaged: dvm read rejected stage=range lba={lba} blocks={block_count} logical={} capacity_sectors={} errno={errno}",
            info.logical_block_size, info.capacity_sectors
        );
    })?;
    if byte_len > out.len() {
        return Err(libc::EOVERFLOW);
    }
    // A cached window must not outlive a quarantine of its generation.
    require_unquarantined_for(&QUARANTINED_GENERATION, info.generation)?;
    let geometry = read_geometry(info).ok_or(libc::EINVAL)?;
    ENGINE
        .read_before(&DvmTransport, geometry, lba, block_count, out, deadline)
        .inspect_err(|errno| {
            eprintln!(
                "storaged: dvm read rejected stage=engine lba={lba} blocks={block_count} errno={errno}"
            );
        })
}

/// Read from a disk without the boot disk's read-ahead engine: one
/// generation-bound request per call, collected under the caller's deadline.
/// The engine's window and slot budget cover a single device, and a secondary
/// disk's latency is the DVM round trip, not a cache miss.
fn read_direct(
    info: BlockInfo,
    expected_generation: u64,
    lba: u64,
    block_count: u64,
    out: &mut [u8],
    deadline: Instant,
) -> Result<usize, i32> {
    require_generation(info, expected_generation)?;
    let byte_len = checked_byte_len(info, lba, block_count)?;
    if byte_len > out.len() {
        return Err(libc::EOVERFLOW);
    }
    let ticket = submit(
        info.disk,
        expected_generation,
        BLOCK_BROKER_OP_DVM_SUBMIT_READ,
        lba,
        block_count,
        0,
        std::ptr::null(),
        byte_len,
    )?;
    wait_and_collect_before(ticket, Some(&mut out[..byte_len]), deadline)?;
    Ok(byte_len)
}

/// Whether any stream or freed in-flight capacity wants a read-ahead top-up.
pub(super) fn needs_read_ahead_top_up() -> bool {
    ENGINE.needs_top_up()
}

/// Refills stream read-ahead after a reply, so its submit syscalls overlap the
/// requester's work on its next request.
pub(super) fn service_read_ahead() {
    ENGINE.top_up(&DvmTransport);
}

/// Owns completion collection for the read engine: collects what the DVM has
/// finished, wakes the readers waiting on it, and otherwise sleeps in the
/// kernel until the transport signals a completion.

pub(super) fn run_read_pump() -> ! {
    let mut idle_wakes = 0_u32;
    let mut retry = rustos_svc_runtime::retry_backoff::Backoff::new(1, 100);
    let mut force_full_sweep = false;
    let mut scratch = PumpScratch::default();
    loop {
        let allow_early_stop = !force_full_sweep;
        force_full_sweep = false;
        let status = ENGINE.pump_once_bounded(&DvmTransport, &mut scratch, allow_early_stop);
        if status.progressed != 0 {
            idle_wakes = 0;
            retry.reset();
            // Refill read-ahead right after freeing in-flight slots so the DVM
            // pipeline stays saturated; demand headroom is enforced by
            // `AHEAD_IN_FLIGHT_LIMIT` rather than halting all streams.
            ENGINE.top_up(&DvmTransport);
        }
        if status.in_flight == 0 {
            idle_wakes = 0;
            ENGINE.park_until_work();
            continue;
        }
        if status.truncated && (status.has_waited || status.progressed == 0) {
            // A reader is still blocked on an in-flight window or a bounded
            // pass found nothing; sweep every in-flight ticket immediately.
            force_full_sweep = true;
            continue;
        }
        let (tickets, expiry) = ENGINE.wait_snapshot();
        if tickets.is_empty() {
            continue;
        }
        debug_assert!(tickets.len() <= BLOCK_BROKER_WAIT_TICKET_SET_MAX);
        let Some(expiry) = expiry else {
            force_full_sweep = true;
            continue;
        };
        let woke = wait_for_ticket_set(&tickets, expiry);
        // The set includes the unpolled tail. A newer live read makes an
        // older snapshot runnable independently of its completion.
        if status.truncated && woke == Err(libc::ETIMEDOUT) {
            force_full_sweep = true;
            continue;
        }
        // A transport in a terminal state reports an event forever; do not spin.
        idle_wakes = if status.progressed == 0 && woke.is_ok() {
            idle_wakes.saturating_add(1)
        } else {
            0
        };
        if matches!(woke, Err(errno) if errno != libc::ETIMEDOUT) || idle_wakes >= 64 {
            // timing(backoff): rejected wait or repeatedly asserted transport level with no result; ordinary deadline expiry needs no additional sleep
            std::thread::sleep(Duration::from_millis(retry.next_delay_ms()));
        } else if woke == Err(libc::ETIMEDOUT) {
            retry.reset();
        }
    }
}

/// Retry only a proved ring-full rejection. Recheck the caller's end
/// after every wake, before the first publication and before each retry.
fn submit_waiting_for_space<T>(
    mut before_submit: impl FnMut() -> Result<(), i32>,
    mut attempt: impl FnMut() -> Result<T, i32>,
    mut wait_for_space: impl FnMut() -> bool,
) -> Result<T, i32> {
    loop {
        before_submit()?;
        match attempt() {
            Err(libc::EAGAIN) if wait_for_space() => continue,
            result => return result,
        }
    }
}

/// Once submitted, a failed collect cannot be reported as a retryable
/// zero-byte rejection, even for a one-ticket write.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct WriteFailure {
    pub errno: i32,
    pub submitted: bool,
}

pub(super) fn write_with_info(
    info: BlockInfo,
    expected_generation: u64,
    lba: u64,
    block_count: u64,
    bytes: &[u8],
    fua: bool,
    before_submit: impl FnMut() -> Result<(), i32>,
) -> Result<(), WriteFailure> {
    let mut submitted = false;
    write_admitted_with(info, expected_generation, lba, block_count, bytes, || {
        let space_deadline = Instant::now() + RING_SPACE_WAIT;
        let ticket = submit_waiting_for_space(
            before_submit,
            || submit(
                info.disk,
                expected_generation,
                BLOCK_BROKER_OP_DVM_SUBMIT_WRITE,
                lba,
                block_count,
                if fua { BLOCK_BROKER_FLAG_FUA } else { 0 },
                bytes.as_ptr(),
                bytes.len(),
            ),
            || wait_for_ring_space(space_deadline).is_ok(),
        )?;
        submitted = true;
        // A write that times out or fails may still land later, and a read
        // between the pre-write clear and that landing would repopulate the
        // cache with old bytes. Drop the cache on error; on success only the
        // overwritten blocks need invalidation so FAT/dir reads stay cached.
        let result = wait_and_collect(ticket, None);
        if result.is_err() {
            // Neither a local timeout nor a transport error proves that the
            // submitted mutation did not reach the media. Do not replay it.
            quarantine_provider(ticket, "write-outcome-unknown");
            clear_read_cache(info.disk);
        } else {
            invalidate_read_cache_range(info.disk, expected_generation, lba, block_count);
        }
        result
    })
    .map_err(|errno| WriteFailure { errno, submitted })
}

trait WritePipelineTransport {
    fn invalidate_range(&self, generation: u64, lba: u64, block_count: u64);
    fn clear_cache(&self);
    fn submit_write(
        &self,
        expected_generation: u64,
        lba: u64,
        block_count: u64,
        bytes: &[u8],
    ) -> Result<DvmBlockTicketWire, i32>;
    fn try_collect_write(&self, ticket: DvmBlockTicketWire) -> Result<bool, i32>;
    /// Wait until other requests may have freed a DVM ring slot; `Err` once
    /// `deadline` passed. Only for a pipeline with nothing of its own in flight.
    fn wait_for_ring_space(&self, deadline: Instant) -> Result<(), i32>;
    fn wait_ticket_set(&self, tickets: &[DvmBlockTicketWire], deadline: Instant) -> Result<(), i32>;
    fn cancel(&self, ticket: DvmBlockTicketWire);
    fn quarantine(&self, ticket: DvmBlockTicketWire, cause: &str);
}

struct DvmWritePipelineTransport {
    disk: u32,
}

impl WritePipelineTransport for DvmWritePipelineTransport {
    fn invalidate_range(&self, generation: u64, lba: u64, block_count: u64) {
        invalidate_read_cache_range(self.disk, generation, lba, block_count);
    }

    fn clear_cache(&self) {
        clear_read_cache(self.disk);
    }

    fn submit_write(
        &self,
        expected_generation: u64,
        lba: u64,
        block_count: u64,
        bytes: &[u8],
    ) -> Result<DvmBlockTicketWire, i32> {
        submit(
            self.disk,
            expected_generation,
            BLOCK_BROKER_OP_DVM_SUBMIT_WRITE,
            lba,
            block_count,
            0,
            bytes.as_ptr(),
            bytes.len(),
        )
    }

    fn try_collect_write(&self, ticket: DvmBlockTicketWire) -> Result<bool, i32> {
        try_collect(ticket, None)
    }

    fn wait_for_ring_space(&self, deadline: Instant) -> Result<(), i32> {
        wait_for_ring_space(deadline)
    }

    fn wait_ticket_set(&self, tickets: &[DvmBlockTicketWire], deadline: Instant) -> Result<(), i32> {
        wait_for_ticket_set_with_flags(tickets, 0, deadline, WAIT_SLICE_MILLIS)
    }

    fn cancel(&self, ticket: DvmBlockTicketWire) {
        cancel_best_effort(ticket);
    }

    fn quarantine(&self, ticket: DvmBlockTicketWire, cause: &str) {
        quarantine_provider(ticket, cause);
    }
}

#[derive(Clone, Copy)]
struct PendingPipelineWrite {
    index: usize,
    lba: u64,
    block_count: u64,
    ticket: DvmBlockTicketWire,
}

pub(super) fn write_group_pipelined(
    info: BlockInfo,
    expected_generation: u64,
    runs: &[rustos_user_abi::syscall::storage_write_batch::Run<'_>],
    completed: &mut u64,
    is_late: impl Fn() -> bool,
) -> Result<(), i32> {
    write_group_pipelined_with(
        &DvmWritePipelineTransport { disk: info.disk },
        info,
        expected_generation,
        runs,
        completed,
        is_late,
    )
}

fn write_group_pipelined_with(
    transport: &dyn WritePipelineTransport,
    info: BlockInfo,
    expected_generation: u64,
    runs: &[rustos_user_abi::syscall::storage_write_batch::Run<'_>],
    completed: &mut u64,
    is_late: impl Fn() -> bool,
) -> Result<(), i32> {
    const MAX_RUNS: usize = rustos_user_abi::syscall::storage_write_batch::MAX_RUNS;
    require_generation(info, expected_generation)?;
    if info.flags & BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
        return Err(libc::EROFS);
    }
    if runs.is_empty() || runs.len() > MAX_RUNS {
        return Err(libc::EINVAL);
    }
    for run in runs {
        validate_write_extent(info, run.lba, run.blocks, run.bytes.len())?;
    }

    let mut in_flight = [PendingPipelineWrite {
        index: 0,
        lba: 0,
        block_count: 0,
        ticket: DvmBlockTicketWire::default(),
    }; WRITE_PIPELINE_DEPTH];
    let mut in_flight_len = 0usize;
    let mut done = [false; MAX_RUNS];
    let mut confirmed_prefix = 0usize;
    let mut next_to_submit = 0usize;
    let mut submission_stop_err: Option<i32> = None;
    let deadline = Instant::now() + COMPLETION_TIMEOUT;
    let space_deadline = Instant::now() + RING_SPACE_WAIT;

    while (next_to_submit < runs.len() && submission_stop_err.is_none()) || in_flight_len != 0 {
        while submission_stop_err.is_none()
            && next_to_submit < runs.len()
            && in_flight_len < WRITE_PIPELINE_DEPTH
        {
            if is_late() {
                submission_stop_err = Some(libc::ETIMEDOUT);
                break;
            }
            let run = runs[next_to_submit];
            transport.invalidate_range(expected_generation, run.lba, run.blocks);
            match transport.submit_write(expected_generation, run.lba, run.blocks, run.bytes) {
                Ok(ticket) => {
                    in_flight[in_flight_len] = PendingPipelineWrite {
                        index: next_to_submit,
                        lba: run.lba,
                        block_count: run.blocks,
                        ticket,
                    };
                    in_flight_len += 1;
                    next_to_submit += 1;
                }
                Err(libc::EAGAIN) if in_flight_len != 0 => {
                    // DVM ring slots are temporarily full; collect completed
                    // writes to free slots before submitting more runs.
                    break;
                }
                // Full with other requests' slots (read-ahead): wait for
                // theirs rather than failing a write that never started.
                Err(libc::EAGAIN) if transport.wait_for_ring_space(space_deadline).is_ok() => {}
                Err(err) => {
                    submission_stop_err = Some(err);
                    break;
                }
            }
        }

        if in_flight_len == 0 {
            if let Some(err) = submission_stop_err {
                return Err(err);
            }
            continue;
        }

        let mut made_progress = false;
        let mut idx = 0;
        while idx < in_flight_len {
            let item = in_flight[idx];
            match transport.try_collect_write(item.ticket) {
                Ok(true) => {
                    transport.invalidate_range(expected_generation, item.lba, item.block_count);
                    done[item.index] = true;
                    while confirmed_prefix < runs.len() && done[confirmed_prefix] {
                        confirmed_prefix += 1;
                    }
                    *completed = confirmed_prefix as u64;
                    in_flight_len -= 1;
                    in_flight[idx] = in_flight[in_flight_len];
                    made_progress = true;
                }
                Ok(false) => {
                    idx += 1;
                }
                Err(err) => {
                    return fail_in_flight_writes(
                        transport,
                        item.ticket,
                        &in_flight[..in_flight_len],
                        runs.len(),
                        completed,
                        "write-outcome-unknown",
                        err,
                    );
                }
            }
        }

        if in_flight_len != 0 && !made_progress {
            let mut wait_tickets = [DvmBlockTicketWire::default(); WRITE_PIPELINE_DEPTH];
            let count = in_flight_len;
            for (dst, item) in wait_tickets[..count].iter_mut().zip(in_flight[..count].iter()) {
                *dst = item.ticket;
            }
            match transport.wait_ticket_set(&wait_tickets[..count], deadline) {
                Ok(()) | Err(libc::EINTR) => {}
                Err(libc::ETIMEDOUT) if Instant::now() < deadline => {}
                Err(err) => {
                    let cause = if err == libc::ETIMEDOUT {
                        "completion-timeout"
                    } else {
                        "write-outcome-unknown"
                    };
                    return fail_in_flight_writes(
                        transport,
                        in_flight[0].ticket,
                        &in_flight[..in_flight_len],
                        runs.len(),
                        completed,
                        cause,
                        err,
                    );
                }
            }
        }
    }

    if let Some(err) = submission_stop_err {
        Err(err)
    } else {
        Ok(())
    }
}

fn fail_in_flight_writes(
    transport: &dyn WritePipelineTransport,
    failed_ticket: DvmBlockTicketWire,
    in_flight: &[PendingPipelineWrite],
    total_runs: usize,
    completed: &mut u64,
    cause: &str,
    err: i32,
) -> Result<(), i32> {
    transport.quarantine(failed_ticket, cause);
    transport.clear_cache();
    for item in in_flight {
        transport.cancel(item.ticket);
    }
    // Error + full count is vfsd's uncertain-batch marker. Even one
    // unconfirmed ticket can still land; a short prefix permits replay.
    *completed = total_runs as u64;
    Err(err)
}

fn write_admitted_with(
    info: BlockInfo,
    expected_generation: u64,
    lba: u64,
    block_count: u64,
    bytes: &[u8],
    write: impl FnOnce() -> Result<(), i32>,
) -> Result<(), i32> {
    require_generation(info, expected_generation)?;
    if info.flags & BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
        return Err(libc::EROFS);
    }
    validate_write_extent(info, lba, block_count, bytes.len())?;
    invalidate_read_cache_range(info.disk, info.generation, lba, block_count);
    write()
}

fn validate_write_extent(
    info: BlockInfo,
    lba: u64,
    block_count: u64,
    payload_len: usize,
) -> Result<(), i32> {
    if checked_byte_len(info, lba, block_count)? != payload_len {
        return Err(libc::EINVAL);
    }
    Ok(())
}

/// The engine caches only the boot disk; a write to another disk has nothing
/// to invalidate.
fn clear_read_cache(disk: u32) {
    if disk == 0 {
        ENGINE.clear();
    }
}

fn invalidate_read_cache_range(disk: u32, generation: u64, lba: u64, block_count: u64) {
    if disk == 0 {
        ENGINE.invalidate_range(generation, lba, block_count);
    }
}

pub(super) fn flush_with_info_before(
    info: BlockInfo,
    expected_generation: u64,
    deadline: Instant,
) -> Result<(), i32> {
    require_generation(info, expected_generation)?;
    // Other disks' pipelines can occupy the shared ring even after this
    // disk's writes have drained. Retry only a pre-publication refusal,
    // under the original deadline and without surrendering this disk's turn.
    let space_deadline = Instant::now() + RING_SPACE_WAIT;
    let ticket = submit_waiting_for_space(
        || {
            if Instant::now() >= deadline {
                return Err(libc::ETIMEDOUT);
            }
            Ok(())
        },
        || {
            submit(
                info.disk,
                expected_generation,
                BLOCK_BROKER_OP_DVM_SUBMIT_FLUSH,
                0,
                0,
                0,
                std::ptr::null(),
                0,
            )
        },
        || wait_for_ring_space(space_deadline).is_ok(),
    )?;
    wait_and_collect_before(ticket, None, deadline)
}

fn submit(
    disk: u32,
    expected_generation: u64,
    operation: u16,
    lba: u64,
    block_count: u64,
    flags: u32,
    buffer: *const u8,
    buffer_len: usize,
) -> Result<DvmBlockTicketWire, i32> {
    let mut ticket = DvmBlockTicketWire::default();
    let args = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: operation,
        disk,
        expected_generation,
        lba,
        block_count,
        buffer_ptr: buffer as u64,
        buffer_len: buffer_len as u64,
        flags,
        out_ticket_ptr: (&mut ticket as *mut DvmBlockTicketWire) as u64,
        ..RustosBlockBrokerArgs::default()
    };
    require_unquarantined_for(&QUARANTINED_GENERATION, expected_generation)?;
    syscall_block(&args)?;
    validate_ticket(ticket)?;
    Ok(ticket)
}

fn wait_and_collect(ticket: DvmBlockTicketWire, read_buffer: Option<&mut [u8]>) -> Result<(), i32> {
    wait_and_collect_before(ticket, read_buffer, Instant::now() + COMPLETION_TIMEOUT)
}

/// One non-blocking attempt to collect `ticket`: `Ok(true)` once it completed
/// and `read_buffer` holds its bytes, `Ok(false)` while it is still pending.
fn try_collect(ticket: DvmBlockTicketWire, read_buffer: Option<&mut [u8]>) -> Result<bool, i32> {
    let (buffer_ptr, buffer_len) = read_buffer.map_or((0, 0), |buffer| {
        (buffer.as_mut_ptr() as u64, buffer.len() as u64)
    });
    let collect = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_COLLECT,
        buffer_ptr,
        buffer_len,
        ticket,
        ..RustosBlockBrokerArgs::default()
    };
    match syscall_block(&collect) {
        Ok(completed) if completed == buffer_len => Ok(true),
        Ok(_) => Err(libc::EIO),
        Err(libc::EAGAIN) => Ok(false),
        Err(error) => {
            eprintln!(
                "storaged: dvm completion rejected stage=collect request_id={} slot={} errno={error}",
                ticket.request_id, ticket.data_slot
            );
            Err(error)
        }
    }
}

fn wait_and_collect_before(
    ticket: DvmBlockTicketWire,
    mut read_buffer: Option<&mut [u8]>,
    deadline: Instant,
) -> Result<(), i32> {
    validate_ticket(ticket)?;
    loop {
        if try_collect(ticket, read_buffer.as_deref_mut())? {
            return Ok(());
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            quarantine_provider(ticket, "completion-timeout");
            cancel_best_effort(ticket);
            return Err(libc::ETIMEDOUT);
        }
        let Some(timeout_ms) = bounded_wait_timeout_ms(remaining) else {
            quarantine_provider(ticket, "completion-timeout");
            cancel_best_effort(ticket);
            return Err(libc::ETIMEDOUT);
        };
        let wait = RustosBlockBrokerArgs {
            abi_version: BLOCK_BROKER_ABI_VERSION,
            op: BLOCK_BROKER_OP_DVM_WAIT_TICKET,
            ticket,
            timeout_ms,
            ..RustosBlockBrokerArgs::default()
        };
        match syscall_block(&wait) {
            Ok(_) | Err(libc::EINTR) => {}
            Err(libc::ETIMEDOUT) if Instant::now() < deadline => {}
            Err(error) => {
                if error == libc::ETIMEDOUT {
                    quarantine_provider(ticket, "completion-timeout");
                }
                eprintln!(
                    "storaged: dvm completion rejected stage=wait request_id={} slot={} timeout_ms={timeout_ms} errno={error}",
                    ticket.request_id, ticket.data_slot
                );
                cancel_best_effort(ticket);
                return Err(error);
            }
        }
    }
}

fn cancel_best_effort(ticket: DvmBlockTicketWire) {
    let args = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_CANCEL,
        ticket,
        ..RustosBlockBrokerArgs::default()
    };
    let _ = syscall_block(&args);
}

fn require_generation(info: BlockInfo, expected: u64) -> Result<(), i32> {
    if expected == 0 || info.generation != expected {
        Err(libc::ESTALE)
    } else {
        Ok(())
    }
}

fn checked_byte_len(info: BlockInfo, lba: u64, block_count: u64) -> Result<usize, i32> {
    if block_count == 0 {
        return Err(libc::EINVAL);
    }
    let byte_len = block_count
        .checked_mul(u64::from(info.logical_block_size))
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value != 0)
        .ok_or(libc::EINVAL)?;
    let sectors_per_block = u64::from(info.logical_block_size / 512);
    let end_sector = lba
        .checked_add(block_count)
        .and_then(|end| end.checked_mul(sectors_per_block))
        .ok_or(libc::EINVAL)?;
    if end_sector > info.capacity_sectors {
        return Err(libc::EINVAL);
    }
    Ok(byte_len)
}

fn validate_ticket(ticket: DvmBlockTicketWire) -> Result<(), i32> {
    if ticket.generation == 0
        || ticket.request_id == 0
        || ticket.data_slot >= 64
        || ticket.reserved0 != 0
    {
        Err(libc::EIO)
    } else {
        Ok(())
    }
}

fn syscall_block(args: &RustosBlockBrokerArgs) -> Result<u64, i32> {
    debug_assert_eq!(
        size_of::<RustosBlockBrokerArgs>(),
        std::mem::size_of_val(args)
    );
    // SAFETY: `args` is borrowed for the whole call, so the pointer stays valid and
    // aligned; the kernel copies the struct by value and never retains the
    // pointer. Buffer/info pointers inside it are user addresses checked by the
    // kernel's user-copy path, so a bad one yields an errno, not a fault.
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_BLOCK_BROKER,
            (args as *const RustosBlockBrokerArgs) as u64,
        )
    };
    if status < 0 {
        Err((-status) as i32)
    } else {
        Ok(status as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// Tests that reach the process-wide `ENGINE` (a valid write invalidates it)
    /// run one at a time so one test's invalidation cannot clear another's seed.
    static ENGINE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn engine_test_guard() -> std::sync::MutexGuard<'static, ()> {
        ENGINE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn expired_write_is_not_submitted_after_ring_space_wake() {
        use std::cell::Cell;
        let expired = Cell::new(false);
        let submitted = Cell::new(0);
        let outcome = submit_waiting_for_space(
            || if expired.get() { Err(libc::ETIMEDOUT) } else { Ok(()) },
            || {
                submitted.set(submitted.get() + 1);
                Err::<(), _>(libc::EAGAIN)
            },
            || {
                expired.set(true);
                true
            },
        );
        assert_eq!(outcome, Err(libc::ETIMEDOUT));
        assert_eq!(submitted.get(), 1);

        let ambiguous = submit_waiting_for_space(
            || Ok(()),
            || Err::<(), _>(libc::EIO),
            || panic!("never retry an ambiguous submission"),
        );
        assert_eq!(ambiguous, Err(libc::EIO));
    }

    #[test]
    fn quarantined_provider_rejects_admission() {
        let quarantined = AtomicU64::new(0);
        assert_eq!(require_unquarantined_for(&quarantined, 7), Ok(()));
        // ORDERING: Release pairs with Acquire in `require_unquarantined_for`.
        quarantined.store(7, Ordering::Release);
        assert_eq!(require_unquarantined_for(&quarantined, 7), Err(libc::EIO));
    }

    #[test]
    fn late_old_timeout_cannot_lower_a_newer_provider_quarantine() {
        let quarantined = AtomicU64::new(0);
        latch_quarantine(&quarantined, 9);
        latch_quarantine(&quarantined, 7);
        // ORDERING: Observe the final latch value as production readers do.
        // This single-threaded assertion does not require synchronization.
        assert_eq!(quarantined.load(Ordering::Acquire), 9);
        for generation in [0, 7, 8, 9] {
            assert_eq!(require_unquarantined_for(&quarantined, generation), Err(libc::EIO));
        }
        assert_eq!(require_unquarantined_for(&quarantined, 10), Ok(()));
    }

    fn info() -> BlockInfo {
        BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7,
            capacity_sectors: 8192,
            logical_block_size: 4096,
            physical_block_size: 4096,
            features: 1,
            flags: 0,
        }
    }

    #[test]
    fn range_checks_use_logical_blocks_but_bind_sector_capacity() {
        assert_eq!(checked_byte_len(info(), 4, 2), Ok(8192));
        assert_eq!(checked_byte_len(info(), 1023, 2), Err(libc::EINVAL));
        assert_eq!(checked_byte_len(info(), u64::MAX, 1), Err(libc::EINVAL));
    }

    #[test]
    fn write_extent_requires_exact_declared_count_before_submission() {
        let info = BlockInfo {
            logical_block_size: 512,
            ..info()
        };
        assert_eq!(validate_write_extent(info, 0, 1, 1024), Err(libc::EINVAL));
        assert_eq!(validate_write_extent(info, 0, 2, 512), Err(libc::EINVAL));
        assert_eq!(
            validate_write_extent(info, 0, u64::MAX, 512),
            Err(libc::EINVAL)
        );
        assert_eq!(validate_write_extent(info, 0, 0, 0), Err(libc::EINVAL));
        assert_eq!(
            validate_write_extent(info, 8191, 2, 1024),
            Err(libc::EINVAL)
        );
        assert_eq!(validate_write_extent(info, 0, 2, 1024), Ok(()));
    }

    #[test]
    fn write_extent_refusal_has_no_cache_or_submission_side_effects() {
        let _engine = engine_test_guard();
        let info = BlockInfo {
            logical_block_size: 512,
            ..info()
        };
        let bytes = [0_u8; 1024];
        let mut side_effects = 0;
        for count in [0, 1, 3, u64::MAX] {
            assert_eq!(
                write_admitted_with(info, 7, 0, count, &bytes, || {
                    side_effects += 1;
                    Ok(())
                }),
                Err(libc::EINVAL)
            );
        }
        assert_eq!(
            write_admitted_with(info, 6, 0, 2, &bytes, || {
                side_effects += 1;
                Ok(())
            }),
            Err(libc::ESTALE)
        );
        assert_eq!(side_effects, 0);
        assert_eq!(
            write_admitted_with(info, 7, 0, 2, &bytes, || {
                side_effects += 1;
                Err(libc::EIO)
            }),
            Err(libc::EIO)
        );
        assert_eq!(
            side_effects, 1,
            "valid requests submit once and preserve failures"
        );
    }

    #[test]
    fn generation_mismatch_is_stale_not_a_fallback() {
        assert_eq!(require_generation(info(), 6), Err(libc::ESTALE));
        assert_eq!(require_generation(info(), 7), Ok(()));
    }

    #[test]
    fn startup_wait_slice_is_bounded_and_nonzero() {
        assert_eq!(bounded_wait_timeout_ms(Duration::ZERO), None);
        assert_eq!(bounded_wait_timeout_ms(Duration::from_nanos(1)), Some(1));
        assert_eq!(wait_timeout_ms(Duration::from_micros(1_001), 30_000), Some(2));
        assert_eq!(
            wait_timeout_ms(Duration::from_secs(30), BLOCK_BROKER_WAIT_MAX_TIMEOUT_MS),
            Some(30_000),
            "a readiness watcher must not inherit the 1 s ticket-collect slice",
        );
        assert_eq!(
            bounded_wait_timeout_ms(Duration::from_millis(WAIT_SLICE_MILLIS + 1)),
            Some(WAIT_SLICE_MILLIS)
        );
    }

    #[test]
    fn quarantine_rejects_same_generation_and_recovers_on_new_generation() {
        let q = AtomicU64::new(7);
        assert_eq!(require_unquarantined_for(&q, 7), Err(libc::EIO));
        assert_eq!(require_unquarantined_for(&q, 0), Err(libc::EIO));
        assert_eq!(require_unquarantined_for(&q, 8), Ok(()));
        // ORDERING: single-threaded test; the orderings mirror production.
        QUARANTINED_GENERATION.store(7, Ordering::Release);
        // The signed transport has one epoch. A quarantine on the boot
        // disk must stop even a flush that holds another disk's turn.
        let secondary = BlockInfo { disk: 1, disk_count: 2, ..info() };
        let deadline = Instant::now() + COMPLETION_TIMEOUT;
        assert_eq!(flush_with_info_before(secondary, 7, deadline), Err(libc::EIO));
        assert_eq!(flush_with_info_before(secondary, 6, deadline), Err(libc::ESTALE));
        clear_quarantine_for_new_generation(7);
        // ORDERING: single-threaded test read.
        assert_eq!(QUARANTINED_GENERATION.load(Ordering::Acquire), 7);
        clear_quarantine_for_new_generation(6);
        // ORDERING: single-threaded test read.
        assert_eq!(
            QUARANTINED_GENERATION.load(Ordering::Acquire),
            7,
            "an older generation never lifts quarantine"
        );
        clear_quarantine_for_new_generation(8);
        assert_eq!(flush_with_info_before(secondary, 7, Instant::now()), Err(libc::ETIMEDOUT));
        // ORDERING: single-threaded test read.
        assert_eq!(QUARANTINED_GENERATION.load(Ordering::Acquire), 0);
    }

    #[test]
    fn read_only_device_rejects_write_admission_with_erofs_and_preserves_cache() {
        let ro_info = BlockInfo {
            flags: BLOCK_BROKER_INFO_FLAG_READ_ONLY,
            logical_block_size: 512,
            ..info()
        };
        let bytes = [0_u8; 512];
        let mut side_effects = 0;
        assert_eq!(
            write_admitted_with(ro_info, 7, 0, 1, &bytes, || {
                side_effects += 1;
                Ok(())
            }),
            Err(libc::EROFS)
        );
        assert_eq!(side_effects, 0);
        assert_eq!(
            write_with_info(ro_info, 7, 0, 1, &bytes, false, || Ok(())),
            Err(WriteFailure { errno: libc::EROFS, submitted: false })
        );
    }

    #[test]
    fn writable_device_permits_multi_block_write_and_invalidates_read_cache() {
        let _engine = engine_test_guard();
        let rw_info = BlockInfo {
            flags: 0,
            logical_block_size: 512,
            ..info()
        };
        let geometry = read_geometry(rw_info).expect("geometry");
        ENGINE.seed_ready(geometry, 0, vec![0x5a; crate::read_engine::WINDOW_BYTES]);
        assert!(ENGINE.has_ready(0));

        let bytes = [0xa5_u8; 1024];
        let mut submitted = false;
        assert_eq!(
            write_admitted_with(rw_info, rw_info.generation, 0, 2, &bytes, || {
                // The cached window must already be invalidated before submission.
                assert!(!ENGINE.has_ready(0));
                submitted = true;
                Ok(())
            }),
            Ok(())
        );
        assert!(submitted);
    }

    #[test]
    fn pipelined_write_submits_concurrently_handles_eagain_and_tracks_prefix() {
        use std::cell::RefCell;
        use std::collections::BTreeMap;

        struct MockTransport {
            ring_cap: RefCell<usize>,
            /// Slots other requests free when the pipeline waits for space.
            space_on_wait: Option<usize>,
            next_id: RefCell<u64>,
            ring: RefCell<BTreeMap<u64, u64>>,
            max_concurrent: RefCell<usize>,
            fail_request_id: Option<u64>,
            quarantined: RefCell<Vec<(u64, &'static str)>>,
            cancelled: RefCell<Vec<u64>>,
            cleared: RefCell<bool>,
        }

        impl WritePipelineTransport for MockTransport {
            fn invalidate_range(&self, _: u64, _: u64, _: u64) {}
            fn clear_cache(&self) { *self.cleared.borrow_mut() = true; }
            fn submit_write(
                &self,
                expected_generation: u64,
                lba: u64,
                _: u64,
                _: &[u8],
            ) -> Result<DvmBlockTicketWire, i32> {
                let mut ring = self.ring.borrow_mut();
                if ring.len() >= *self.ring_cap.borrow() {
                    return Err(libc::EAGAIN);
                }
                let mut next = self.next_id.borrow_mut();
                *next += 1;
                let id = *next;
                ring.insert(id, lba);
                let mut max = self.max_concurrent.borrow_mut();
                *max = (*max).max(ring.len());
                Ok(DvmBlockTicketWire {
                    generation: expected_generation,
                    request_id: id,
                    data_slot: id as u32,
                    reserved0: 0,
                })
            }
            fn try_collect_write(&self, ticket: DvmBlockTicketWire) -> Result<bool, i32> {
                let mut ring = self.ring.borrow_mut();
                if self.fail_request_id == Some(ticket.request_id) {
                    ring.remove(&ticket.request_id);
                    return Err(libc::EIO);
                }
                // Complete in reverse order of submission to exercise out-of-order completion.
                if let Some((&highest_id, _)) = ring.last_key_value() {
                    if highest_id == ticket.request_id {
                        ring.remove(&ticket.request_id);
                        return Ok(true);
                    }
                }
                Ok(false)
            }

            fn wait_for_ring_space(&self, _: Instant) -> Result<(), i32> {
                let cap = self.space_on_wait.ok_or(libc::EAGAIN)?;
                *self.ring_cap.borrow_mut() = cap;
                Ok(())
            }
            fn wait_ticket_set(&self, _: &[DvmBlockTicketWire], _: Instant) -> Result<(), i32> {
                Ok(())
            }
            fn cancel(&self, ticket: DvmBlockTicketWire) {
                self.cancelled.borrow_mut().push(ticket.request_id);
            }
            fn quarantine(&self, ticket: DvmBlockTicketWire, cause: &str) {
                let msg = if cause == "completion-timeout" { "completion-timeout" } else { "write-outcome-unknown" };
                self.quarantined.borrow_mut().push((ticket.request_id, msg));
            }
        }

        let rw_info = BlockInfo { flags: 0, logical_block_size: 512, ..info() };
        let buf = [0_u8; 512];
        let runs: Vec<_> = (0..6u64)
            .map(|i| rustos_user_abi::syscall::storage_write_batch::Run {
                lba: i * 2,
                blocks: 1,
                bytes: &buf,
            })
            .collect();

        let mock = MockTransport {
            ring_cap: RefCell::new(3),
            space_on_wait: None,
            next_id: RefCell::new(0),
            ring: RefCell::new(BTreeMap::new()),
            max_concurrent: RefCell::new(0),
            fail_request_id: None,
            quarantined: RefCell::new(Vec::new()),
            cancelled: RefCell::new(Vec::new()),
            cleared: RefCell::new(false),
        };
        let mut completed = 0;
        assert_eq!(
            write_group_pipelined_with(&mock, rw_info, rw_info.generation, &runs, &mut completed, || false),
            Ok(())
        );
        assert_eq!(completed, 6);
        assert_eq!(*mock.max_concurrent.borrow(), 3);
        assert!(!*mock.cleared.borrow());

        // Mid-window error quarantines and marks uncertain batch rather than underreporting.
        let failing_mock = MockTransport {
            ring_cap: RefCell::new(4),
            space_on_wait: None,
            next_id: RefCell::new(0),
            ring: RefCell::new(BTreeMap::new()),
            max_concurrent: RefCell::new(0),
            fail_request_id: Some(3),
            quarantined: RefCell::new(Vec::new()),
            cancelled: RefCell::new(Vec::new()),
            cleared: RefCell::new(false),
        };
        let mut failed_completed = 0;
        assert_eq!(
            write_group_pipelined_with(&failing_mock, rw_info, rw_info.generation, &runs, &mut failed_completed, || false),
            Err(libc::EIO)
        );
        assert_eq!(failed_completed, runs.len() as u64);
        assert_eq!(failing_mock.quarantined.borrow().as_slice(), &[(3, "write-outcome-unknown")]);
        assert!(*failing_mock.cleared.borrow());
        assert_eq!(failing_mock.cancelled.borrow().len(), 4);

        // A staged batch can be a single run. Failure of that lone ticket
        // is still uncertain, not a zero-prefix rejection eligible for retry.
        let lone = MockTransport {
            ring_cap: RefCell::new(1),
            next_id: RefCell::new(0),
            ring: RefCell::new(BTreeMap::new()),
            fail_request_id: Some(1),
            quarantined: RefCell::new(Vec::new()),
            cancelled: RefCell::new(Vec::new()),
            ..failing_mock
        };
        let mut lone_completed = 0;
        assert_eq!(
            write_group_pipelined_with(&lone, rw_info, rw_info.generation, &runs[..1], &mut lone_completed, || false),
            Err(libc::EIO)
        );
        assert_eq!(lone_completed, 1);
        assert_eq!(lone.quarantined.borrow().as_slice(), &[(1, "write-outcome-unknown")]);
        assert_eq!(lone.cancelled.borrow().as_slice(), &[1]);

        // A ring full of other requests' slots: the write waits instead of
        // failing before it ever started.
        let crowded = MockTransport {
            ring_cap: RefCell::new(0),
            space_on_wait: Some(2),
            next_id: RefCell::new(0),
            ring: RefCell::new(BTreeMap::new()),
            max_concurrent: RefCell::new(0),
            fail_request_id: None,
            quarantined: RefCell::new(Vec::new()),
            cancelled: RefCell::new(Vec::new()),
            cleared: RefCell::new(false),
        };
        let mut crowded_completed = 0;
        assert_eq!(
            write_group_pipelined_with(&crowded, rw_info, rw_info.generation, &runs, &mut crowded_completed, || false),
            Ok(())
        );
        assert_eq!(crowded_completed, runs.len() as u64);
        assert!(crowded.quarantined.borrow().is_empty());
    }
}
