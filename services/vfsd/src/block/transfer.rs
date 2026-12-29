//! Block transport submodule: bulk read validation, write-batch submission, and disk barriers.
//!
//! - **Owner:** `vfsd` owns its client-side block transport, staging slots, and
//!   cache-invalidation tracking against `storaged`.
//! - **Boundary:** All `storaged` IPC replies, generations, byte counts, and
//!   stage handles are untrusted and checked before trusting data or retrying.
//! - **Lifecycle:** Stages are lazily created and registered per generation;
//!   uncertain write failures latch `uncertain_batch` to prevent stale replay.
//! - **Concurrency:** Write staging uses `try_lock` (never spinning across
//!   IPC); read staging uses generation-bound slot guards.
//! - **Failure:** Ambiguous or timed-out mutations fail closed without blind
//!   retry to a replacement provider; transient readiness returns `EAGAIN`.
//! - **Forbidden:** Unchecked reply slices, replaying uncertain writes, or
//!   sharing mutable staging buffers across overlapping IPC calls.
//! - **Evidence:** `block::tests`, `DvmVolumeIo`, and `DvmReadCache`.

use alloc::format;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, StoragedBulkReadResponse,
    StoragedBulkWriteRequest, StoragedBulkWriteResponse, BLOCK_BROKER_MAX_IO_BYTES,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH, COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK, STORAGED_BULK_READ_PAYLOAD_CAPACITY,
    STORAGED_BULK_READ_RESPONSE_HEADER_BYTES, STORAGED_BULK_WRITE_PAYLOAD_CAPACITY,
    STORAGED_WRITE_STAGE_BYTES,
};
use storage_core::{validate_write_batch, BlockWrite, IoResult, StorageError, WriteBatchError};

use super::stage::{call_storaged_bulk_write, execute_staged_write_batch, StagedCallError};
use super::{
    bulk_read_round_trip, call_storaged, call_storaged_at, note_storage_ready,
    quarantine_uncertain_write_shared, record_page_invalidations, retry_with_fresh_endpoint,
    should_log_storage_failure, stamped_end_ns, storage_request, storaged_endpoint,
    uses_write_stage, PageInvalidations, BULK_COOPERATIVE_YIELD_BYTES, BULK_READ_CALLS,
    BULK_READ_MAX_NS, BULK_READ_NS, STORAGED_ENDPOINT, TIMING_SAMPLE_PERIOD,
};
use super::super::{EAGAIN, EINVAL, EIO, ENOSPC, ENOSYS, ETIMEDOUT};
use vfsd::{
    cooperative_bulk_yield_state, storage_error_from_linux_status, validate_dvm_block_range,
};

pub(crate) fn account_bulk_progress_raw(bulk_bytes_since_yield: &mut usize, completed_bytes: usize) {
    let total = bulk_bytes_since_yield.saturating_add(completed_bytes);
    let (remainder, should_yield) =
        cooperative_bulk_yield_state(total, BULK_COOPERATIVE_YIELD_BYTES);
    *bulk_bytes_since_yield = remainder;
    if should_yield {
        unsafe {
            rustos_svc_runtime::syscall::syscall0(rustos_user_abi::linux::SYS_SCHED_YIELD);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_transfer_blocks_raw(
    disk: u32,
    generation: u64,
    block_size: usize,
    block_count: u64,
    lba: u64,
    input: &[u8],
    request_words: &mut [u64],
    bulk_bytes_since_yield: &mut usize,
    on_uncertain: &mut impl FnMut() -> StorageError,
) -> IoResult<()> {
    use rustos_user_abi::syscall::storage_write_batch as batch;
    validate_dvm_block_range(block_size, block_count, lba, input.len())?;
    let bulk_max_blocks = (STORAGED_BULK_WRITE_PAYLOAD_CAPACITY / block_size) as u64;
    let stage_chunk_blocks = (BLOCK_BROKER_MAX_IO_BYTES / block_size) as u64;
    if bulk_max_blocks == 0 || stage_chunk_blocks == 0 {
        return Err(StorageError::Unsupported);
    }
    let mut done = 0usize;
    while done < input.len() {
        let remaining = input.len() - done;
        if remaining > STORAGED_BULK_WRITE_PAYLOAD_CAPACITY && uses_write_stage() {
            let stage_bytes = remaining.min(STORAGED_WRITE_STAGE_BYTES);
            let mut runs = [BlockWrite { lba: 0, bytes: &[] }; batch::MAX_RUNS];
            let mut run_count = 0usize;
            let mut packed = 0usize;
            let chunk_bytes = stage_chunk_blocks as usize * block_size;
            while packed < stage_bytes && run_count < batch::MAX_RUNS {
                let take = (stage_bytes - packed).min(chunk_bytes);
                let run_lba = lba
                    .checked_add(((done + packed) / block_size) as u64)
                    .ok_or(StorageError::InvalidInput)?;
                runs[run_count] = BlockWrite {
                    lba: run_lba,
                    bytes: &input[done + packed..done + packed + take],
                };
                run_count += 1;
                packed += take;
            }
            match execute_staged_write_batch(
                disk,
                generation,
                block_size,
                &runs[..run_count],
                request_words,
            ) {
                Ok(response) => {
                    let completed = response.value1 as usize;
                    let rejection = response.status != 0 && completed < run_count;
                    if response.value1 <= run_count as u64
                        && (response.value0 == generation
                            || (rejection && completed == 0 && response.value0 == 0))
                    {
                        if rejection {
                            return Err(storage_error_from_linux_status(
                                -(response.status as i64),
                            ));
                        }
                        if response.status == 0 && completed == run_count {
                            account_bulk_progress_raw(bulk_bytes_since_yield, packed);
                            done += packed;
                            continue;
                        }
                    }
                    return Err(on_uncertain());
                }
                Err(StagedCallError::Uncertain) => {
                    return Err(on_uncertain());
                }
                Err(StagedCallError::Unavailable) => {
                    // Fall through cleanly to the inline bulk-write path below.
                }
            }
        }
        let remaining_blocks = (remaining / block_size) as u64;
        let chunk_lba = lba
            .checked_add((done / block_size) as u64)
            .ok_or(StorageError::InvalidInput)?;
        let block_count = remaining_blocks.min(bulk_max_blocks);
        let byte_len = block_count as usize * block_size;
        let response = match call_storaged_bulk_write(
            disk,
            generation,
            chunk_lba,
            block_count,
            0,
            &input[done..done + byte_len],
            request_words,
        ) {
            Ok(response) => response,
            Err(_) => return Err(on_uncertain()),
        };
        if response.status != 0
            && response.value1 == 0
            && (response.value0 == 0 || response.value0 == generation)
        {
            return Err(storage_error_from_linux_status(-(response.status as i64)));
        }
        if response.status != 0
            || response.value0 != generation
            || response.value1 != byte_len as u64
        {
            return Err(on_uncertain());
        }
        account_bulk_progress_raw(bulk_bytes_since_yield, byte_len);
        done += byte_len;
    }
    Ok(())
}

pub(super) trait WriteBatchHooks {
    fn invalidate_runs(&mut self, runs: &[BlockWrite<'_>]);
    fn on_uncertain(&mut self) -> StorageError;
}

pub(crate) struct SharedWriteBatchHooks<'a> {
    pub(super) uncertain: &'a AtomicBool,
    pub(super) inv_seq: &'a AtomicU64,
    pub(super) inv_queue: &'a rustos_svc_runtime::park_mutex::ParkMutex<PageInvalidations>,
}

impl WriteBatchHooks for SharedWriteBatchHooks<'_> {
    fn invalidate_runs(&mut self, runs: &[BlockWrite<'_>]) {
        record_page_invalidations(self.inv_seq, self.inv_queue, runs, false);
    }

    fn on_uncertain(&mut self) -> StorageError {
        quarantine_uncertain_write_shared(self.uncertain, self.inv_seq, self.inv_queue)
    }
}

pub(crate) struct DeviceWriteBatchHooks<'a> {
    pub(super) uncertain: &'a AtomicBool,
    pub(super) pages: &'a mut Option<vfsd::block_page_cache::BlockPageCache>,
}

impl WriteBatchHooks for DeviceWriteBatchHooks<'_> {
    fn invalidate_runs(&mut self, runs: &[BlockWrite<'_>]) {
        if let Some(pages) = self.pages.as_mut() {
            for run in runs {
                pages.invalidate(run.lba, run.bytes.len());
            }
        }
    }

    fn on_uncertain(&mut self) -> StorageError {
        self.uncertain.store(true, Ordering::Release);
        if let Some(pages) = self.pages.as_mut() {
            pages.clear();
        }
        StorageError::DeviceFault
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn submit_write_batch(
    disk: u32,
    generation: u64,
    block_size: usize,
    block_count: u64,
    read_only: bool,
    uncertain: &AtomicBool,
    group: &[BlockWrite<'_>],
    request_words: &mut [u64],
    bulk_bytes_since_yield: &mut usize,
    hooks: &mut impl WriteBatchHooks,
) -> Result<(), WriteBatchError> {
    use rustos_user_abi::syscall::storage_write_batch as batch;
    const _: () = assert!(storage_core::MAX_WRITE_RUNS == batch::MAX_RUNS);

    if read_only { return Err(StorageError::Unsupported.into()); }
    if uncertain.load(Ordering::Acquire) { return Err(StorageError::DeviceFault.into()); }
    validate_write_batch(block_size, block_count, group)?;
    let total_bytes = group
        .iter()
        .try_fold(0_usize, |len, run| len.checked_add(run.bytes.len()))
        .ok_or(StorageError::InvalidInput)?;
    let size = group.iter().try_fold(0_usize, |len, run| {
        len.checked_add(batch::RUN_HEADER_BYTES)?.checked_add(run.bytes.len())
    }).ok_or(StorageError::InvalidInput)?;

    hooks.invalidate_runs(group);

    if uses_write_stage()
        && total_bytes <= STORAGED_WRITE_STAGE_BYTES
        && (group.len() >= 2 || total_bytes > STORAGED_BULK_WRITE_PAYLOAD_CAPACITY)
    {
        match execute_staged_write_batch(
            disk,
            generation,
            block_size,
            group,
            request_words,
        ) {
            Ok(response) => {
                let completed = response.value1 as usize;
                let rejection = response.status != 0 && completed < group.len();
                if response.value1 <= group.len() as u64
                    && (response.value0 == generation
                        || (rejection && completed == 0 && response.value0 == 0))
                {
                    if rejection {
                        return Err(WriteBatchError {
                            completed,
                            error: storage_error_from_linux_status(-(response.status as i64)),
                        });
                    }
                    if response.status == 0 && completed == group.len() {
                        account_bulk_progress_raw(bulk_bytes_since_yield, total_bytes);
                        return Ok(());
                    }
                }
                return Err(hooks.on_uncertain().into());
            }
            Err(StagedCallError::Uncertain) => {
                return Err(hooks.on_uncertain().into());
            }
            Err(StagedCallError::Unavailable) => {
                // Fall through to inline bulk write or per-run fallback below.
            }
        }
    }

    let mut frame = alloc::vec::Vec::new();
    if group.len() < 2 || size > STORAGED_BULK_WRITE_PAYLOAD_CAPACITY
        || frame.try_reserve_exact(size).is_err()
    {
        // This is pre-submission only; no write can be replayed here.
        let mut on_uncertain = || hooks.on_uncertain();
        for (completed, run) in group.iter().enumerate() {
            write_transfer_blocks_raw(
                disk,
                generation,
                block_size,
                block_count,
                run.lba,
                run.bytes,
                request_words,
                bulk_bytes_since_yield,
                &mut on_uncertain,
            )
            .map_err(|error| WriteBatchError { completed, error })?;
        }
        return Ok(());
    }
    for run in group {
        frame.extend_from_slice(&batch::header(run.lba, (run.bytes.len() / block_size) as u64));
        frame.extend_from_slice(run.bytes);
    }
    let response = call_storaged_bulk_write(
        disk, generation, 0, group.len() as u64, batch::FLAG, &frame, request_words,
    );
    if let Ok(response) = response {
        let completed = response.value1 as usize;
        let rejection = response.status != 0 && completed < group.len();
        if response.value1 <= group.len() as u64 && (
            response.value0 == generation || (rejection && completed == 0 && response.value0 == 0)
        ) {
            if rejection {
                return Err(WriteBatchError {
                    completed,
                    error: storage_error_from_linux_status(-(response.status as i64)),
                });
            }
            if response.status == 0 && completed == group.len() {
                account_bulk_progress_raw(bulk_bytes_since_yield, size);
                return Ok(());
            }
        }
    }
    // A lost or malformed reply proves nothing about the accepted prefix.
    // Keep this mount from replaying any of it, even on an explicit fsync.
    Err(hooks.on_uncertain().into())
}

pub(crate) fn flush_disk_barrier(
    disk: u32,
    generation: u64,
    read_only: bool,
    uncertain: &AtomicBool,
) -> IoResult<()> {
    if uncertain.load(Ordering::Acquire) { return Err(StorageError::DeviceFault); }
    if read_only {
        return Ok(());
    }
    let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH);
    request.header.set_storaged_disk(disk);
    request.arg0 = generation;
    request.arg3 = stamped_end_ns(request.header.subject_tid);
    let response = call_storaged(&request)
        .map_err(|errno| storage_error_from_linux_status(-(errno as i64)))?;
    if response.status != 0
        || response.value0 != generation
        || response.value1 != 0
        || response.payload_len != 0
    {
        return Err(storage_error_from_linux_status(
            -(if response.status != 0 {
                response.status
            } else {
                EIO
            } as i64),
        ));
    }
    Ok(())
}

pub(crate) fn validate_bulk_reply<'a>(
    request: &CommercialMaxProtocolRequest,
    response: &'a StoragedBulkReadResponse,
    received: usize,
    expected_len: usize,
) -> Result<&'a [u8], i32> {
    if received < STORAGED_BULK_READ_RESPONSE_HEADER_BYTES
        || !response.is_valid_envelope_for(request)
    {
        // Not a storaged reply to this request: do not keep trusting the endpoint.
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        super::super::debug_line("vfsd: storaged bulk call rejected stage=response-envelope errno=5");
        return Err(EIO);
    }
    if response.status != 0 {
        if should_log_storage_failure(response.status) {
            super::super::debug_line(&format!(
                "vfsd: storaged bulk call rejected stage=service-status op={} errno={}",
                request.header.op, response.status
            ));
        }
        return Err(response.status);
    }
    let payload = response.payload_of_reply(received);
    match payload {
        Some(payload)
            if payload.len() == expected_len
                && response.generation == request.arg0
                && response.lba == request.arg1
                && response.block_count == request.arg2 =>
        {
            note_storage_ready();
            Ok(payload)
        }
        _ => {
            STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
            super::super::debug_line("vfsd: storaged bulk call rejected stage=response-binding errno=5");
            Err(EIO)
        }
    }
}

/// One storaged bulk read. `operation_end_ns` is the instant the caller of the
/// serving operation stops waiting (0 when it supplies none); the call waits for
/// the sooner of that and `VFS_STORAGED_CALL_LIMIT_MS`, and stamps that instant
/// in `arg3` so storaged bounds its ticket by the same end and drops a request
/// that is already late.
///
/// `storaged` never blocks its receiver when all `READ_LIMIT` media permits are
/// busy; it returns `EAGAIN` immediately so control requests stay responsive.
/// Retry transient `EAGAIN` here with bounded backoff inside the caller's one
/// `wait_end_ns` so bursty concurrent readers (e.g. Chrome binary + `.so` faults)
/// wait briefly instead of failing with `Error 11`.
pub(crate) fn call_storaged_bulk(
    request: &mut CommercialMaxProtocolRequest,
    operation_end_ns: u64,
    out: &mut [u8],
    response_words: &mut [u64],
) -> Result<(), i32> {
    if out.is_empty()
        || out.len() > STORAGED_BULK_READ_PAYLOAD_CAPACITY
        || response_words.len() < size_of::<StoragedBulkReadResponse>().div_ceil(size_of::<u64>())
    {
        return Err(EINVAL);
    }
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    if operation_end_ns != 0 && now_ns >= operation_end_ns {
        // The operation's caller has stopped waiting: no storaged work for it.
        return Err(ETIMEDOUT);
    }
    let wait_end_ns = rustos_user_abi::timeouts::caller_wait_end_ns(
        now_ns,
        operation_end_ns,
        rustos_user_abi::timeouts::VFS_STORAGED_CALL_LIMIT_MS * 1_000_000,
    );
    request.arg3 = wait_end_ns;
    let mut overload_attempt = 0_u32;
    loop {
        let request = &*request;
        let (mut endpoint, mut cached) = storaged_endpoint().inspect_err(|errno| {
            if should_log_storage_failure(*errno) {
                super::super::debug_line(&format!(
                    "vfsd: storaged bulk call rejected stage=lookup errno={errno}"
                ));
            }
        })?;
        // SAFETY: u64 storage has sufficient size/alignment (asserted above),
        // is exclusively borrowed, and the all-integer wire type admits any bits.
        let response = response_words
            .as_mut_ptr()
            .cast::<StoragedBulkReadResponse>();
        let mut transient_admission = None;
        let received = loop {
            // SAFETY: `response` is the exclusive, large-enough reply buffer.
            let received = unsafe { bulk_read_round_trip(endpoint, request, response, wait_end_ns) };
            if received >= 0 {
                break received;
            }
            let errno = (-received) as i32;
            // Transient IPC admission refusal (`ENOSPC`/`EAGAIN`) is backpressure,
            // not a dead provider endpoint: never wipe `STORAGED_ENDPOINT` for it.
            if is_transient_ipc_admission_error(errno) {
                transient_admission = Some(errno);
                break received;
            }
            if cached {
                if let Some(fresh) = retry_with_fresh_endpoint(endpoint) {
                    endpoint = fresh;
                    cached = false;
                    continue;
                }
            } else {
                STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
            }
            if should_log_storage_failure(errno) {
                super::super::debug_line(&format!(
                    "vfsd: storaged bulk call rejected stage=ipc-call errno={errno}"
                ));
            }
            return Err(errno);
        };
        if let Some(errno) = transient_admission {
            let Some(backoff_ms) = bulk_read_eagain_backoff_ms(
                overload_attempt,
                rustos_svc_runtime::syscall::monotonic_nanos(),
                wait_end_ns,
            ) else {
                if should_log_storage_failure(errno) {
                    super::super::debug_line(&format!(
                        "vfsd: storaged bulk call rejected stage=ipc-call errno={errno}"
                    ));
                }
                return Err(errno);
            };
            overload_attempt += 1;
            // timing(backoff): bounded retry against transient IPC admission refusal inside wait_end_ns
            rustos_svc_runtime::syscall::sleep_millis(backoff_ms);
            continue;
        }
        // SAFETY: the buffer is initialized u64 storage and outlives this borrow.
        let response_ref = unsafe { &*response };
        match validate_bulk_reply(request, response_ref, received as usize, out.len()) {
            Ok(payload) => {
                // The one copy: the kernel reply is a single contiguous header + payload
                // message, so the payload cannot land in `out` directly.
                out.copy_from_slice(payload);
                return Ok(());
            }
            Err(EAGAIN) => {
                let Some(backoff_ms) = bulk_read_eagain_backoff_ms(
                    overload_attempt,
                    rustos_svc_runtime::syscall::monotonic_nanos(),
                    wait_end_ns,
                ) else {
                    return Err(EAGAIN);
                };
                overload_attempt += 1;
                // timing(backoff): bounded retry against storaged READ_LIMIT load-shedding inside wait_end_ns
                rustos_svc_runtime::syscall::sleep_millis(backoff_ms);
            }
            Err(errno) => return Err(errno),
        }
    }
}

pub(crate) fn is_transient_ipc_admission_error(errno: i32) -> bool {
    matches!(errno, ENOSPC | EAGAIN)
}

// timing(backoff): cap busy-provider retries even with a distant caller deadline;
// every individual delay is also clamped to the remaining request budget.
pub(crate) const BULK_READ_EAGAIN_MAX_RETRIES: u32 = 24;

pub(crate) fn bulk_read_eagain_backoff_ms(attempt: u32, now_ns: u64, wait_end_ns: u64) -> Option<u64> {
    if attempt >= BULK_READ_EAGAIN_MAX_RETRIES || now_ns >= wait_end_ns {
        return None;
    }
    let remaining_ms = wait_end_ns.saturating_sub(now_ns) / 1_000_000;
    if remaining_ms == 0 {
        return None;
    }
    let ms = match attempt {
        0..=1 => 1,
        2..=3 => 2,
        4..=7 => 4,
        _ => 8,
    };
    Some(ms.min(remaining_ms))
}

/// A transport failure does not prove that the write was never accepted.
/// Invalidate only the failed binding, then return the error. A different live
/// endpoint (even at the same media generation) must not receive a replay.
pub(crate) fn submit_storage_mutation_once(
    cache: &AtomicU64,
    endpoint: u64,
    send: impl FnOnce() -> i64,
) -> Result<usize, i32> {
    let received = send();
    if received < 0 {
        let errno = (-received) as i32;
        // Transient IPC admission refusal (`ENOSPC`/`EAGAIN`) is backpressure,
        // not a dead provider endpoint: never invalidate the cached endpoint.
        if !is_transient_ipc_admission_error(errno) {
            // ORDERING: this is a hint, not authority; keep a replacement cached by
            // another worker while this call was in flight.
            let _ = cache.compare_exchange(endpoint, 0, Ordering::Relaxed, Ordering::Relaxed);
        }
        return Err(errno);
    }
    Ok(received as usize)
}

#[cfg(test)]
mod tests {
    use super::is_transient_ipc_admission_error;
    use crate::{EAGAIN, EIO, ENOSPC};

    #[test]
    fn transient_ipc_admission_errors_never_invalidate_cached_endpoint() {
        assert!(is_transient_ipc_admission_error(ENOSPC));
        assert!(is_transient_ipc_admission_error(EAGAIN));
        assert!(!is_transient_ipc_admission_error(EIO));
        assert!(!is_transient_ipc_admission_error(9)); // EBADF
        assert!(!is_transient_ipc_admission_error(32)); // EPIPE
    }
}
