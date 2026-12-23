use alloc::format;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, DvmBlockInfoWire,
    IpcCallWithHandlesArgs, StoragedBulkReadResponse, StoragedBulkWriteRequest,
    StoragedBulkWriteResponse, BLOCK_BROKER_INFO_FLAG_READ_ONLY, BLOCK_BROKER_MAX_IO_BYTES,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_STORAGED,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH, COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK,
    COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE,
    COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE, IPC_SERVICE_STORAGED,
    STORAGED_BULK_READ_PAYLOAD_CAPACITY, STORAGED_BULK_READ_RESPONSE_HEADER_BYTES,
    STORAGED_BULK_WRITE_PAYLOAD_CAPACITY, STORAGED_READ_STAGE_BYTES, STORAGED_READ_STAGE_SLOTS,
    STORAGED_READ_STAGE_SLOT_BYTES, STORAGED_WRITE_STAGE_BYTES,
    SYS_RUSTOS_IPC_CALL,
    SYS_RUSTOS_IPC_CALL_WITH_HANDLES, SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT,
};
use storage_core::{BlockDevice, BlockWrite, IoResult, StorageError, WriteBatchError, validate_write_batch};

use super::{EAGAIN, EINVAL, EIO, ENODEV, ENOMEM, ENOSYS, ETIMEDOUT};
use vfsd::{
    admit_dvm_block_geometry_with_allowed_flags, cooperative_bulk_yield_state,
    storage_error_from_linux_status, storage_service_lookup_errno, validate_dvm_block_range,
};

const IPC_BLOCK_PAYLOAD_BYTES: usize =
    rustos_user_abi::syscall::COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY;
// FAT may satisfy a large executable snapshot as hundreds of cache-hot block
// requests after one DVM read-ahead completion. Bound the uninterrupted
// System-class service burst independently of individual IPC chunk size. One
// inline storaged reply carries just under 64 KiB; yielding after every reply
// turned a 900 KiB executable into fifteen scheduler handoffs and routinely
// exhausted the public two-second snapshot deadline on SMP. Four replies keep
// the burst bounded while matching the snapshot writer's 256 KiB progress
// quantum.
const BULK_COOPERATIVE_YIELD_BYTES: usize = 256 * 1024;
// A detached old mount and a newly admitted mount can overlap. Response
// storage belongs to each device lease, not one unsynchronized global slot.
const _: () =
    assert!(core::mem::align_of::<StoragedBulkReadResponse>() <= core::mem::align_of::<u64>());
// Not-ready is an expected, bounded state while the DVM proves its initial
// generation. Keep one diagnostic transition instead of turning every glibc
// negative probe into debugcon I/O and scheduler pressure.
static STORAGE_NOT_READY_DIAGNOSTIC_EMITTED: AtomicBool = AtomicBool::new(false);

// Aggregate cost of the vfsd -> storaged bulk-read round trips. A large
// executable snapshot is thousands of these calls; the per-snapshot report
// uses the totals to separate "storaged's device read is slow" from "vfsd is
// slow between calls" without a per-call debug line. Calls are counted exactly;
// time is sampled (one call in `TIMING_SAMPLE_PERIOD` pays two clock syscalls)
// and scaled by the period, so the sum is an estimate and the maximum is the
// longest sampled call.
const TIMING_SAMPLE_PERIOD: u64 = 32;
static BULK_READ_CALLS: AtomicU64 = AtomicU64::new(0);
static BULK_READ_NS: AtomicU64 = AtomicU64::new(0);
static BULK_READ_MAX_NS: AtomicU64 = AtomicU64::new(0);

// The process id never changes, so one `getpid` serves every request. The tid
// is per thread and this `no_std` service has no thread-local storage, so each
// request still asks the kernel for it.
static CACHED_PID: AtomicU64 = AtomicU64::new(0);
// Endpoint of the live storaged, cached across calls. Zero means "look it up".
// It is dropped on any failed call and replaced by every control-path call, so
// a restarted storaged is found again (see `storaged_endpoint`).
static STORAGED_ENDPOINT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Default)]
pub(super) struct BulkReadCounters {
    pub(super) calls: u64,
    pub(super) nanos: u64,
}

impl BulkReadCounters {
    pub(super) fn since(self, earlier: Self) -> Self {
        Self {
            calls: self.calls.saturating_sub(earlier.calls),
            nanos: self.nanos.saturating_sub(earlier.nanos),
        }
    }
}

pub(super) fn bulk_read_counters() -> BulkReadCounters {
    BulkReadCounters {
        calls: BULK_READ_CALLS.load(Ordering::Relaxed),
        nanos: BULK_READ_NS.load(Ordering::Relaxed),
    }
}

/// Longest single bulk call since the previous query.
pub(super) fn take_bulk_read_max_nanos() -> u64 {
    BULK_READ_MAX_NS.swap(0, Ordering::Relaxed)
}

const MAX_PENDING_PAGE_INVALIDATIONS: usize = 64;

struct PageInvalidations {
    seq: u64,
    overflow: bool,
    ranges: [(u64, usize); MAX_PENDING_PAGE_INVALIDATIONS],
    count: usize,
}

impl PageInvalidations {
    const fn new() -> Self {
        Self {
            seq: 0,
            overflow: false,
            ranges: [(0, 0); MAX_PENDING_PAGE_INVALIDATIONS],
            count: 0,
        }
    }
}

fn record_page_invalidations(
    seq: &AtomicU64,
    queue: &spin::Mutex<PageInvalidations>,
    group: &[BlockWrite<'_>],
    clear_all: bool,
) {
    let mut pending = queue.lock();
    if clear_all
        || pending.overflow
        || pending.count.saturating_add(group.len()) > MAX_PENDING_PAGE_INVALIDATIONS
    {
        pending.overflow = true;
        pending.count = 0;
    } else {
        for run in group {
            let idx = pending.count;
            pending.ranges[idx] = (run.lba, run.bytes.len());
            pending.count += 1;
        }
    }
    pending.seq = pending.seq.saturating_add(1);
    // ORDERING: Release pairs with Acquire in `sync_page_invalidations` so the
    // reader observes the populated ranges or `overflow` flag.
    seq.store(pending.seq, Ordering::Release);
}

fn quarantine_uncertain_write_shared(
    uncertain: &AtomicBool,
    seq: &AtomicU64,
    queue: &spin::Mutex<PageInvalidations>,
) -> StorageError {
    uncertain.store(true, Ordering::Release);
    record_page_invalidations(seq, queue, &[], true);
    StorageError::DeviceFault
}

pub(super) struct BootBlockDevice {
    /// Disk behind the transport this device reads (0 is the boot disk).
    pub(super) disk: u32,
    /// Disks the transport describes, as reported when this device opened.
    pub(super) disk_count: u32,
    pub(super) generation: u64,
    pub(super) block_size: usize,
    pub(super) block_count: u64,
    pub(super) read_only: bool,
    bulk_bytes_since_yield: usize,
    bulk_response: alloc::vec::Vec<u64>,
    bulk_write_request: alloc::vec::Vec<u64>,
    pages: Option<vfsd::block_page_cache::BlockPageCache>,
    page_endpoint: u64,
    page_proof: u64,
    pub(super) mount_cache_proof: Option<u64>,
    uncertain_batch: alloc::sync::Arc<AtomicBool>,
    page_invalidation_seq: alloc::sync::Arc<AtomicU64>,
    observed_invalidation_seq: u64,
    page_invalidations: alloc::sync::Arc<spin::Mutex<PageInvalidations>>,
}

impl BootBlockDevice {
    pub(super) fn open_disk(disk: u32) -> Result<Self, i32> {
        let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO);
        request.header.set_storaged_disk(disk);
        request.arg3 = stamped_end_ns(request.header.subject_tid);
        let response = call_storaged(&request)?;
        if response.status != 0
            || response.value0 == 0
            || response.payload_len as usize != size_of::<DvmBlockInfoWire>()
        {
            return Err(if response.status != 0 {
                response.status
            } else {
                EIO
            });
        }
        let info = read_block_info(&response.payload).ok_or(EIO)?;
        if disk >= info.disk_count {
            return Err(EINVAL);
        }
        let (block_size, block_count) = admit_dvm_block_geometry_with_allowed_flags(
            info,
            response.value0,
            response.value1,
            IPC_BLOCK_PAYLOAD_BYTES,
            BLOCK_BROKER_INFO_FLAG_READ_ONLY,
        )?;
        let read_only = info.flags & BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0;
        let words = size_of::<StoragedBulkReadResponse>().div_ceil(size_of::<u64>());
        let mut bulk_response = alloc::vec::Vec::new();
        bulk_response.try_reserve_exact(words).map_err(|_| ENOMEM)?;
        bulk_response.resize(words, 0);
        let write_words = size_of::<StoragedBulkWriteRequest>().div_ceil(size_of::<u64>());
        let mut bulk_write_request = alloc::vec::Vec::new();
        bulk_write_request
            .try_reserve_exact(write_words)
            .map_err(|_| ENOMEM)?;
        bulk_write_request.resize(write_words, 0);
        // The local (kernel) cache proof is bound to the storage generation
        // every disk of this transport shares, so each disk gets the page
        // cache and mount proof. The legacy storaged proof RPC answers for
        // the boot disk only.
        let boot = disk == 0 || uses_local_cache_proof();
        let mut device = Self {
            disk,
            disk_count: info.disk_count,
            generation: info.generation,
            block_size,
            block_count,
            read_only,
            bulk_bytes_since_yield: 0,
            bulk_response,
            bulk_write_request,
            // Read-only media can use the same generation proof. The legacy
            // INFO path below only admits writable geometry.
            pages: if boot && (!read_only || uses_local_cache_proof()) {
                vfsd::block_page_cache::BlockPageCache::new(block_size)
            } else {
                None
            },
            page_endpoint: 0,
            page_proof: 0,
            mount_cache_proof: None,
            uncertain_batch: alloc::sync::Arc::new(AtomicBool::new(false)),
            page_invalidation_seq: alloc::sync::Arc::new(AtomicU64::new(0)),
            observed_invalidation_seq: 0,
            page_invalidations: alloc::sync::Arc::new(spin::Mutex::new(PageInvalidations::new())),
        };
        if boot && uses_local_cache_proof() {
            let proof = query_cache_proof(info.generation);
            device.mount_cache_proof = if disk == 0 {
                Some(proof.map_err(|error| {
                    if error == StorageError::WouldBlock { EAGAIN } else { EIO }
                })?)
            } else {
                // A later disk still mounts uncached without a proof.
                proof.ok()
            };
            if device.mount_cache_proof.is_none() {
                device.pages = None;
            }
        }
        Ok(device)
    }

    fn sync_page_invalidations(&mut self) {
        let seq = self.page_invalidation_seq.load(Ordering::Acquire);
        if seq == self.observed_invalidation_seq {
            return;
        }
        let mut pending = self.page_invalidations.lock();
        if let Some(pages) = &mut self.pages {
            if pending.overflow {
                pages.clear();
            } else {
                for &(lba, len) in &pending.ranges[..pending.count] {
                    pages.invalidate(lba, len);
                }
            }
        }
        self.observed_invalidation_seq = pending.seq;
        pending.overflow = false;
        pending.count = 0;
    }

    fn read_cached(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        validate_dvm_block_range(self.block_size, self.block_count, lba, out.len())?;
        self.sync_page_invalidations();
        // Executable snapshots and other very large transfers already have
        // their own pipeline; don't sweep the small hot working set for them.
        if self.pages.is_none() || out.len() > 512 * 1024 {
            // Bypassing the page cache does not bypass the mount's proof.
            if self.mount_cache_proof.is_some() {
                let proof = self.local_read_proof()?;
                self.read_transfer(lba, out)?;
                if self.local_read_proof() != Ok(proof) { return Err(StorageError::WouldBlock); }
                return Ok(());
            }
            return self.read_transfer(lba, out);
        }
        if uses_local_cache_proof() {
            return self.read_with_local_proof(lba, out);
        }
        let pages = self.pages.as_mut().unwrap();
        let endpoint = match lookup_storaged_endpoint() {
            Ok(endpoint) => endpoint,
            Err(errno) => {
                pages.clear();
                self.page_proof = 0;
                return Err(storage_error_from_linux_status(-(errno as i64)));
            }
        };
        if endpoint != self.page_endpoint {
            pages.clear();
            self.page_endpoint = endpoint;
            self.page_proof = 0;
        }
        let covered = pages.covers(lba, out.len());
        static SMALL_HITS: AtomicU64 = AtomicU64::new(0);
        let sample = option_env!("RUSTOS_VFS_READ_PROFILE").is_some() && covered && out.len() == 4096
            && SMALL_HITS.fetch_add(1, Ordering::Relaxed).is_multiple_of(32);
        let start = if sample { rustos_svc_runtime::syscall::monotonic_nanos() } else { 0 };
        if covered || self.page_proof == 0 {
            let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO);
            request.arg0 = self.generation;
            request.arg3 = stamped_end_ns(request.header.subject_tid);
            let checked = call_storaged_at(endpoint, &request).and_then(|response| {
                if response.status != 0 {
                    return Err(response.status);
                }
                let info = read_block_info(&response.payload).ok_or(EIO)?;
                if response.value0 != self.generation || info.generation != self.generation
                    || response.value1 == 0
                    || response.payload_len as usize != size_of::<DvmBlockInfoWire>()
                    || info.logical_block_size as usize != self.block_size
                    || info.capacity_sectors != self.block_count * (self.block_size as u64 / 512)
                    || info.disk_count == 0 || info.flags != 0
                {
                    return Err(EIO);
                }
                Ok(response.value1)
            });
            match checked {
                Ok(proof) if proof == self.page_proof && covered => {
                    // The proof observation and copy are under the same block
                    // owner lock. Writes cannot intervene between them.
                    let proved = if sample { rustos_svc_runtime::syscall::monotonic_nanos() } else { 0 };
                    pages.read(lba, out);
                    if sample {
                        let copied = rustos_svc_runtime::syscall::monotonic_nanos();
                        super::debug_line(&format!("vfs-block-profile: bytes={} info_ns={} block_copy_ns={}",
                            out.len(), proved.saturating_sub(start), copied.saturating_sub(proved)));
                    }
                    return Ok(());
                }
                Ok(proof) => {
                    pages.clear();
                    self.page_proof = proof;
                }
                Err(errno) => {
                    pages.clear();
                    self.page_proof = 0;
                    return Err(storage_error_from_linux_status(-(errno as i64)));
                }
            }
        }
        self.read_transfer(lba, out)?;
        // A fresh endpoint may have accepted a safe retry of this miss. Do
        // not put its data in the previous endpoint's cache.
        if STORAGED_ENDPOINT.load(Ordering::Relaxed) == endpoint {
            self.pages.as_mut().unwrap().insert(lba, out);
        }
        Ok(())
    }

    fn local_read_proof(&self) -> IoResult<u64> {
        if self.uncertain_batch.load(Ordering::Acquire) {
            return Err(StorageError::DeviceFault);
        }
        let actual = query_cache_proof(self.generation)?;
        // A new token (even for the same generation) requires a new mount.
        // The old FAT geometry and extent registry were admitted with the
        // old token, so don't refill them from a replacement owner/media.
        if self.mount_cache_proof == Some(actual) { Ok(actual) }
        else { Err(StorageError::WouldBlock) }
    }

    fn read_with_local_proof(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        let proof = match self.local_read_proof() {
            Ok(proof) => proof,
            Err(error) => {
                self.pages.as_mut().unwrap().clear();
                self.page_proof = 0;
                return Err(error);
            }
        };
        let pages = self.pages.as_mut().unwrap();
        if self.page_proof != proof {
            pages.clear();
            self.page_proof = proof;
        }
        if pages.covers(lba, out.len()) {
            pages.read(lba, out);
            if self.local_read_proof() == Ok(proof) { return Ok(()); }
            self.pages.as_mut().unwrap().clear();
            self.page_proof = 0;
            // The destination here is private staging, not the user buffer.
            return Err(StorageError::WouldBlock);
        }
        self.read_transfer(lba, out)?;
        if self.local_read_proof() == Ok(proof) {
            self.pages.as_mut().unwrap().insert(lba, out);
            Ok(())
        } else {
            self.pages.as_mut().unwrap().clear();
            self.page_proof = 0;
            Err(StorageError::WouldBlock)
        }
    }

    fn read_transfer(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        validate_dvm_block_range(self.block_size, self.block_count, lba, out.len())?;
        let max_blocks = (STORAGED_BULK_READ_PAYLOAD_CAPACITY / self.block_size) as u64;
        if max_blocks == 0 {
            return Err(StorageError::Unsupported);
        }
        // The end of the operation this thread serves, if it records one. Every
        // chunk call below is bounded by it, so no read outlives the caller.
        let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
        let operation_end_ns = super::operation_end::current(request.header.subject_tid);
        // For large boot-disk reads, fill storaged's shared read-stage memfd in
        // up to 1 MiB chunks so a 4 MiB snapshot window costs 4 IPCs instead of
        // 68 separate 60 KiB calls. Falls back cleanly if unavailable or busy.
        if self.disk == 0 && out.len() > STORAGED_BULK_READ_PAYLOAD_CAPACITY {
            if let Some(result) = try_read_staged(
                self.disk,
                self.generation,
                self.block_size,
                lba,
                out,
                operation_end_ns,
            ) {
                result.map_err(|errno| storage_error_from_linux_status(-(errno as i64)))?;
                if !super::SNAPSHOT_WORKER_DEMOTED.load(Ordering::Relaxed) {
                    self.account_bulk_progress(out.len());
                }
                return Ok(());
            }
        }
        // A large range keeps several storaged calls in flight; a small one, or
        // a pool that is unavailable or busy, reads on this thread.
        request.header.set_storaged_disk(self.disk);
        if let Some(result) = super::bulk_lanes::read_parallel(
            self.disk,
            self.generation,
            self.block_size,
            max_blocks,
            lba,
            out,
            &mut self.bulk_response,
            operation_end_ns,
        ) {
            result.map_err(|errno| storage_error_from_linux_status(-(errno as i64)))?;
            // Parallel lanes already block across storaged IPC round trips and
            // run demoted to user scheduling class; avoid forcing an extra
            // `sched_yield` barrier between every 4 MiB snapshot window once
            // demoted.
            if !super::SNAPSHOT_WORKER_DEMOTED.load(Ordering::Relaxed) {
                self.account_bulk_progress(out.len());
            }
            return Ok(());
        }
        request.arg0 = self.generation;
        let mut done = 0usize;
        while done < out.len() {
            let remaining_blocks = ((out.len() - done) / self.block_size) as u64;
            let block_count = remaining_blocks.min(max_blocks);
            let byte_len = block_count as usize * self.block_size;
            let chunk_lba = lba
                .checked_add((done / self.block_size) as u64)
                .ok_or(StorageError::InvalidInput)?;
            request.arg1 = chunk_lba;
            request.arg2 = block_count;
            call_storaged_bulk(
                &mut request,
                operation_end_ns,
                &mut out[done..done + byte_len],
                &mut self.bulk_response,
            )
            .map_err(|errno| storage_error_from_linux_status(-(errno as i64)))?;
            self.account_bulk_progress(byte_len);
            done += byte_len;
        }
        Ok(())
    }

    fn write_transfer(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        let uncertain = &self.uncertain_batch;
        let pages = &mut self.pages;
        let mut on_uncertain = || {
            uncertain.store(true, Ordering::Release);
            if let Some(pages) = pages.as_mut() {
                pages.clear();
            }
            StorageError::DeviceFault
        };
        write_transfer_blocks_raw(
            self.disk,
            self.generation,
            self.block_size,
            self.block_count,
            lba,
            input,
            &mut self.bulk_write_request,
            &mut self.bulk_bytes_since_yield,
            &mut on_uncertain,
        )
    }

    /// Returns a barrier callback that issues `DVM_BLOCK_FLUSH` directly over
    /// IPC without locking `BootBlockDevice` or the FAT device/filesystem mutex.
    pub(super) fn barrier_fn(&self) -> storage_fat::BarrierFn {
        let disk = self.disk;
        let generation = self.generation;
        let read_only = self.read_only;
        let uncertain = self.uncertain_batch.clone();
        alloc::sync::Arc::new(move || flush_disk_barrier(disk, generation, read_only, &uncertain))
    }

    /// Returns a lock-free write-batch callback (and its max batch bytes) that
    /// submits `DVM_BLOCK_WRITE_BULK` directly over IPC without locking
    /// `BootBlockDevice` or the FAT device/filesystem mutex. Invalidations of
    /// `BootBlockDevice::pages` are recorded before IPC submission and drained
    /// before any subsequent cache hit.
    pub(super) fn write_batch_fn(&self) -> Option<(storage_fat::WriteBatchFn, usize)> {
        let write_words = size_of::<StoragedBulkWriteRequest>().div_ceil(size_of::<u64>());
        let mut request_buf = alloc::vec::Vec::new();
        request_buf.try_reserve_exact(write_words).ok()?;
        request_buf.resize(write_words, 0);
        let request_buf = alloc::sync::Arc::new(spin::Mutex::new((request_buf, 0usize)));
        let disk = self.disk;
        let generation = self.generation;
        let block_size = self.block_size;
        let block_count = self.block_count;
        let read_only = self.read_only;
        let uncertain = self.uncertain_batch.clone();
        let inv_seq = self.page_invalidation_seq.clone();
        let inv_queue = self.page_invalidations.clone();
        let max_bytes = self.max_write_batch_bytes();
        let cb: storage_fat::WriteBatchFn = alloc::sync::Arc::new(move |group| {
            let mut state = request_buf.lock();
            let (request_words, bulk_bytes_since_yield) = &mut *state;
            let mut hooks = SharedWriteBatchHooks {
                uncertain: &uncertain,
                inv_seq: &inv_seq,
                inv_queue: &inv_queue,
            };
            submit_write_batch(
                disk,
                generation,
                block_size,
                block_count,
                read_only,
                &uncertain,
                group,
                request_words,
                bulk_bytes_since_yield,
                &mut hooks,
            )
        });
        Some((cb, max_bytes))
    }

    fn account_bulk_progress(&mut self, completed_bytes: usize) {
        account_bulk_progress_raw(&mut self.bulk_bytes_since_yield, completed_bytes);
    }
}

fn account_bulk_progress_raw(bulk_bytes_since_yield: &mut usize, completed_bytes: usize) {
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
fn write_transfer_blocks_raw(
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

trait WriteBatchHooks {
    fn invalidate_runs(&mut self, runs: &[BlockWrite<'_>]);
    fn on_uncertain(&mut self) -> StorageError;
}

struct SharedWriteBatchHooks<'a> {
    uncertain: &'a AtomicBool,
    inv_seq: &'a AtomicU64,
    inv_queue: &'a spin::Mutex<PageInvalidations>,
}

impl WriteBatchHooks for SharedWriteBatchHooks<'_> {
    fn invalidate_runs(&mut self, runs: &[BlockWrite<'_>]) {
        record_page_invalidations(self.inv_seq, self.inv_queue, runs, false);
    }

    fn on_uncertain(&mut self) -> StorageError {
        quarantine_uncertain_write_shared(self.uncertain, self.inv_seq, self.inv_queue)
    }
}

struct DeviceWriteBatchHooks<'a> {
    uncertain: &'a AtomicBool,
    pages: &'a mut Option<vfsd::block_page_cache::BlockPageCache>,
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
fn submit_write_batch(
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

impl BlockDevice for BootBlockDevice {
    fn independent_reader(&self) -> Option<alloc::boxed::Box<dyn BlockDevice>> {
        // Do not reopen by disk number: a replacement can reuse that number.
        // A private reader has no page cache and must never drain the primary
        // device's invalidation queue or own write buffers.
        self.mount_cache_proof?;
        if option_env!("RUSTOS_VFS_SERIAL_MAPPED_READS").is_some() {
            return None;
        }
        let mut bulk_response = alloc::vec::Vec::new();
        bulk_response.try_reserve_exact(self.bulk_response.len()).ok()?;
        bulk_response.resize(self.bulk_response.len(), 0);
        Some(alloc::boxed::Box::new(Self {
            disk: self.disk,
            disk_count: self.disk_count,
            generation: self.generation,
            block_size: self.block_size,
            block_count: self.block_count,
            read_only: true,
            bulk_bytes_since_yield: 0,
            bulk_response,
            bulk_write_request: alloc::vec::Vec::new(),
            pages: None,
            page_endpoint: 0,
            page_proof: 0,
            mount_cache_proof: self.mount_cache_proof,
            uncertain_batch: self.uncertain_batch.clone(),
            page_invalidation_seq: alloc::sync::Arc::new(AtomicU64::new(0)),
            observed_invalidation_seq: 0,
            page_invalidations: alloc::sync::Arc::new(spin::Mutex::new(PageInvalidations::new())),
        }))
    }

    fn logical_block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        self.read_cached(lba, out)
    }

    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        if self.read_only {
            return Err(StorageError::Unsupported);
        }
        if self.uncertain_batch.load(Ordering::Acquire) {
            return Err(StorageError::DeviceFault);
        }
        validate_dvm_block_range(self.block_size, self.block_count, lba, input.len())?;
        if let Some(pages) = &mut self.pages {
            pages.invalidate(lba, input.len());
        }
        self.write_transfer(lba, input)
    }

    fn read_cache_proof(&mut self) -> IoResult<Option<u64>> {
        // Storaged publishes the same generation-bound proof for a read-only
        // device. Clean file pages can use it without granting write custody.
        // A disk opened without a mount proof (legacy RPC proof mode, disks
        // behind the boot disk) reports none, which makes the FAT layer read
        // it uncached instead of failing every read with WouldBlock.
        if self.mount_cache_proof.is_none() || !uses_file_pages() {
            return Ok(None);
        }
        self.local_read_proof().map(Some)
    }

    fn max_write_batch_bytes(&self) -> usize {
        if uses_write_stage() { STORAGED_WRITE_STAGE_BYTES } else { 0 }
    }

    fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
        let mut hooks = DeviceWriteBatchHooks {
            uncertain: &self.uncertain_batch,
            pages: &mut self.pages,
        };
        submit_write_batch(
            self.disk,
            self.generation,
            self.block_size,
            self.block_count,
            self.read_only,
            &self.uncertain_batch,
            group,
            &mut self.bulk_write_request,
            &mut self.bulk_bytes_since_yield,
            &mut hooks,
        )
    }

    fn flush(&mut self) -> IoResult<()> {
        flush_disk_barrier(self.disk, self.generation, self.read_only, &self.uncertain_batch)
    }
}

fn flush_disk_barrier(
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

/// Large and grouped writes pass through the shared storaged write stage
/// unless `RUSTOS_VFS_INLINE_WRITES` was set at build time (A/B lane).
pub(super) fn uses_write_stage() -> bool {
    option_env!("RUSTOS_VFS_INLINE_WRITES").is_none()
}

pub(super) fn uses_local_cache_proof() -> bool {
    option_env!("RUSTOS_VFS_RPC_READ_PROOF").is_none()
}

pub(super) fn uses_file_pages() -> bool {
    uses_local_cache_proof() && option_env!("RUSTOS_VFS_BLOCK_PAGES_ONLY").is_none()
}

pub(super) fn query_cache_proof(generation: u64) -> IoResult<u64> {
    use rustos_user_abi::syscall::{BLOCK_BROKER_ABI_VERSION,
        BLOCK_BROKER_OP_DVM_CACHE_CHECK, RustosBlockBrokerArgs, SYS_RUSTOS_BLOCK_BROKER};
    let request = RustosBlockBrokerArgs {
        abi_version: BLOCK_BROKER_ABI_VERSION,
        op: BLOCK_BROKER_OP_DVM_CACHE_CHECK,
        expected_generation: generation,
        ..RustosBlockBrokerArgs::default()
    };
    // The operation returns only a read attestation, no block capability.
    let result = unsafe { rustos_svc_runtime::syscall::syscall1(
        SYS_RUSTOS_BLOCK_BROKER, (&request as *const RustosBlockBrokerArgs) as u64,
    ) };
    if result > 0 { Ok(result as u64) }
    else if result == -(super::ESTALE as i64) { Err(StorageError::WouldBlock) }
    else { Err(storage_error_from_linux_status(result)) }
}

/// The instant a storaged call made now by thread `tid` stops waiting: the
/// serving operation's end when it records one, capped by the call limit.
fn stamped_end_ns(tid: u64) -> u64 {
    rustos_user_abi::timeouts::caller_wait_end_ns(
        rustos_svc_runtime::syscall::monotonic_nanos(),
        super::operation_end::current(tid),
        rustos_user_abi::timeouts::VFS_STORAGED_CALL_LIMIT_MS * 1_000_000,
    )
}

/// The calling thread's TID, or 0 when the kernel refuses it.
pub(super) fn current_tid() -> u64 {
    let raw = unsafe { rustos_svc_runtime::syscall::syscall0(rustos_user_abi::linux::SYS_GETTID) };
    if raw > 0 { raw as u64 } else { 0 }
}

/// Enrol `endpoint` (a notify-only latch storaged may signal) for readiness
/// changes and return storaged's `(proven generation, availability sequence)`.
/// Valid while storaged is not ready; `EAGAIN`/`ENODEV` mean storaged itself has
/// not published its endpoint.
pub(super) fn readiness_watch(endpoint: u64) -> Result<(u64, u64), i32> {
    use rustos_user_abi::syscall::COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH;
    let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH);
    request.arg0 = endpoint;
    let response = call_storaged(&request)?;
    if response.status != 0 {
        return Err(response.status);
    }
    Ok((response.value0, response.value1))
}

pub(super) fn storage_request(operation: u16) -> CommercialMaxProtocolRequest {
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_STORAGED;
    request.header.op = operation;
    let mut pid = CACHED_PID.load(Ordering::Relaxed);
    if pid == 0 {
        let raw =
            unsafe { rustos_svc_runtime::syscall::syscall0(rustos_user_abi::linux::SYS_GETPID) };
        if raw > 0 {
            pid = raw as u64;
            CACHED_PID.store(pid, Ordering::Relaxed);
        }
    }
    let tid = unsafe { rustos_svc_runtime::syscall::syscall0(rustos_user_abi::linux::SYS_GETTID) };
    if pid > 0 && tid > 0 {
        request.header.subject_pid = pid;
        request.header.subject_tid = tid as u64;
    }
    request
}

/// Looks the storaged endpoint up in the kernel registry and caches it.
fn lookup_storaged_endpoint() -> Result<u64, i32> {
    let endpoint = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT,
            IPC_SERVICE_STORAGED,
        )
    };
    if endpoint <= 0 {
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        return Err(storage_service_lookup_errno(endpoint));
    }
    STORAGED_ENDPOINT.store(endpoint as u64, Ordering::Relaxed);
    Ok(endpoint as u64)
}

/// The storaged endpoint for a bulk call: the cached one, or a fresh lookup.
/// The bool is whether the endpoint came from the cache.
///
/// A cached endpoint can only go stale when storaged is replaced. Its calls
/// then fail, and `retry_with_fresh_endpoint` drops the cache and repeats the
/// call once against the registry's current endpoint. The control path
/// (`call_storaged`, run at every mount open) always re-reads the registry.
fn storaged_endpoint() -> Result<(u64, bool), i32> {
    match STORAGED_ENDPOINT.load(Ordering::Relaxed) {
        0 => lookup_storaged_endpoint().map(|endpoint| (endpoint, false)),
        endpoint => Ok((endpoint, true)),
    }
}

/// After a failed call on a cached endpoint: drops the cache and returns the
/// registry's endpoint if it differs from the one that failed (storaged was
/// replaced), so the caller retries exactly once. `None` means the same
/// endpoint is still current and the failure is genuine.
fn retry_with_fresh_endpoint(failed: u64) -> Option<u64> {
    STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
    match lookup_storaged_endpoint() {
        Ok(fresh) if fresh != failed => Some(fresh),
        _ => None,
    }
}

fn call_storaged(
    request: &CommercialMaxProtocolRequest,
) -> Result<CommercialMaxProtocolResponse, i32> {
    let endpoint = match lookup_storaged_endpoint() {
        Ok(endpoint) => endpoint,
        Err(errno) => {
            if should_log_storage_failure(errno) {
                super::debug_line(&format!(
                    "vfsd: storaged call rejected stage=lookup errno={errno}"
                ));
            }
            return Err(errno);
        }
    };
    call_storaged_at(endpoint, request)
}

fn call_storaged_at(
    endpoint: u64,
    request: &CommercialMaxProtocolRequest,
) -> Result<CommercialMaxProtocolResponse, i32> {
    let mut response = CommercialMaxProtocolResponse::default();
    let args = (
        endpoint,
        (request as *const CommercialMaxProtocolRequest) as u64,
        size_of::<CommercialMaxProtocolRequest>() as u64,
        (&mut response as *mut CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    let received = if matches!(
        request.header.op,
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH
    ) && request.arg0 != 0 {
        let remaining = request.arg3.saturating_sub(rustos_svc_runtime::syscall::monotonic_nanos());
        if remaining == 0 { return Err(ETIMEDOUT); }
        unsafe {
            rustos_svc_runtime::syscall::syscall6(
                rustos_user_abi::syscall::SYS_RUSTOS_IPC_CALL_BOUNDED,
                args.0, args.1, args.2, args.3, args.4, remaining.div_ceil(1_000_000),
            )
        }
    } else {
        unsafe { rustos_svc_runtime::syscall::syscall5(SYS_RUSTOS_IPC_CALL, args.0, args.1, args.2, args.3, args.4) }
    };
    if received < 0 {
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        let errno = (-received) as i32;
        if should_log_storage_failure(errno) {
            super::debug_line(&format!(
                "vfsd: storaged call rejected stage=ipc-call errno={errno}"
            ));
        }
        return Err(errno);
    }
    if received as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(request)
    {
        super::debug_line("vfsd: storaged call rejected stage=response-envelope errno=5");
        return Err(EIO);
    }
    if response.status != 0 {
        if should_log_storage_failure(response.status) {
            super::debug_line(&format!(
                "vfsd: storaged call rejected stage=service-status op={} errno={}",
                request.header.op, response.status
            ));
        }
    } else {
        note_storage_ready();
    }
    Ok(response)
}

/// One bulk-read round trip. Returns the kernel's reply length or `-errno`.
/// A bounded call, so a wedged storaged cannot block this lane forever.
///
/// # Safety
/// `response` must point to `size_of::<StoragedBulkReadResponse>()` writable
/// bytes that no one else accesses for the duration of the call.
unsafe fn bulk_read_round_trip(
    endpoint: u64,
    request: &CommercialMaxProtocolRequest,
    response: *mut StoragedBulkReadResponse,
    wait_end_ns: u64,
) -> i64 {
    // Each attempt waits only for what is left of the one wait end, so a retry
    // on a fresh endpoint cannot renew the budget.
    let remaining_ns = wait_end_ns
        .saturating_sub(rustos_svc_runtime::syscall::monotonic_nanos());
    if remaining_ns == 0 {
        return -(ETIMEDOUT as i64);
    }
    let timeout_ms = remaining_ns.div_ceil(1_000_000);
    // ORDERING: Relaxed; a statistics counter. The returned sequence number
    // only picks which calls pay for a clock reading.
    let sequence = BULK_READ_CALLS.fetch_add(1, Ordering::Relaxed);
    let sampled = sequence % TIMING_SAMPLE_PERIOD == 0;
    let started = if sampled {
        rustos_svc_runtime::syscall::monotonic_nanos()
    } else {
        0
    };
    // The reply buffer is deliberately not cleared: the kernel writes exactly
    // the reply, and `payload_of_reply` never exposes bytes past it.
    let received = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            rustos_user_abi::syscall::SYS_RUSTOS_IPC_CALL_BOUNDED,
            endpoint,
            (request as *const CommercialMaxProtocolRequest) as u64,
            size_of::<CommercialMaxProtocolRequest>() as u64,
            response as u64,
            size_of::<StoragedBulkReadResponse>() as u64,
            timeout_ms,
        )
    };
    if sampled {
        let call_ns = rustos_svc_runtime::syscall::monotonic_nanos().saturating_sub(started);
        BULK_READ_NS.fetch_add(call_ns.saturating_mul(TIMING_SAMPLE_PERIOD), Ordering::Relaxed);
        BULK_READ_MAX_NS.fetch_max(call_ns, Ordering::Relaxed);
    }
    received
}

/// Checks a reply of `received` bytes against `request` and returns the
/// payload bytes it carries: the reply must be exactly header + `payload_len`,
/// carry the request's envelope, report success and bind to the requested
/// generation, LBA and block count. Nothing past `received` is read.
fn validate_bulk_reply<'a>(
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
        super::debug_line("vfsd: storaged bulk call rejected stage=response-envelope errno=5");
        return Err(EIO);
    }
    if response.status != 0 {
        if should_log_storage_failure(response.status) {
            super::debug_line(&format!(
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
            super::debug_line("vfsd: storaged bulk call rejected stage=response-binding errno=5");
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
pub(super) fn call_storaged_bulk(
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
                super::debug_line(&format!(
                    "vfsd: storaged bulk call rejected stage=lookup errno={errno}"
                ));
            }
        })?;
        // SAFETY: u64 storage has sufficient size/alignment (asserted above),
        // is exclusively borrowed, and the all-integer wire type admits any bits.
        let response = response_words
            .as_mut_ptr()
            .cast::<StoragedBulkReadResponse>();
        let received = loop {
            // SAFETY: `response` is the exclusive, large-enough reply buffer.
            let received = unsafe { bulk_read_round_trip(endpoint, request, response, wait_end_ns) };
            if received >= 0 {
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
            let errno = (-received) as i32;
            if should_log_storage_failure(errno) {
                super::debug_line(&format!(
                    "vfsd: storaged bulk call rejected stage=ipc-call errno={errno}"
                ));
            }
            return Err(errno);
        };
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

// timing(backoff): cap busy-provider retries even with a distant caller deadline;
// every individual delay is also clamped to the remaining request budget.
const BULK_READ_EAGAIN_MAX_RETRIES: u32 = 24;

fn bulk_read_eagain_backoff_ms(attempt: u32, now_ns: u64, wait_end_ns: u64) -> Option<u64> {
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
fn submit_storage_mutation_once(
    cache: &AtomicU64,
    endpoint: u64,
    send: impl FnOnce() -> i64,
) -> Result<usize, i32> {
    let received = send();
    if received < 0 {
        // ORDERING: this is a hint, not authority; keep a replacement cached by
        // another worker while this call was in flight.
        let _ = cache.compare_exchange(endpoint, 0, Ordering::Relaxed, Ordering::Relaxed);
        return Err((-received) as i32);
    }
    Ok(received as usize)
}

enum StagedCallError {
    Unavailable,
    Uncertain,
}

struct WriteStage {
    fd: i32,
    base: *mut u8,
    generation: u64,
}

// SAFETY: `WriteStage` is exclusively accessed under `WRITE_STAGE` (`spin::Mutex`)
// and owns its `mmap`ped sealed memfd until retirement.
unsafe impl Send for WriteStage {}

impl Drop for WriteStage {
    fn drop(&mut self) {
        // SAFETY: create owns both resources. The receiver holds a separate
        // mapping/reference if the last IPC is still being processed.
        unsafe {
            let _ = rustos_svc_runtime::syscall::syscall2(
                linux_abi::SYS_MUNMAP, self.base as u64, STORAGED_WRITE_STAGE_BYTES as u64,
            );
            let _ = rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, self.fd as u64);
        }
    }
}

static WRITE_STAGE: spin::Mutex<Option<WriteStage>> = spin::Mutex::new(None);

pub(super) struct ReadStage {
    fd: i32,
    base: *mut u8,
    generation: u64,
    slot_busy: [AtomicBool; STORAGED_READ_STAGE_SLOTS],
}

// SAFETY: `fd`, `base`, and `generation` are immutable after construction;
// concurrent lanes may access only disjoint `STORAGED_READ_STAGE_SLOT_BYTES`
// slices exclusively claimed via `try_claim_slot`.
unsafe impl Send for ReadStage {}
unsafe impl Sync for ReadStage {}

impl Drop for ReadStage {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: `self.base` came from `mmap(..., STORAGED_READ_STAGE_BYTES, ...)`.
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall2(
                    linux_abi::SYS_MUNMAP,
                    self.base as u64,
                    STORAGED_READ_STAGE_BYTES as u64,
                )
            };
        }
        if self.fd >= 0 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, self.fd as u64)
            };
        }
    }
}

pub(super) struct ReadStageSlotGuard<'a> {
    stage: &'a ReadStage,
    slot: usize,
    // Old Arc holders can still claim other slots after global retirement.
    // Never make this exact range available to them after an unknown reply.
    abandoned: core::cell::Cell<bool>,
}

impl ReadStageSlotGuard<'_> {
    pub(super) fn offset(&self) -> usize {
        self.slot * STORAGED_READ_STAGE_SLOT_BYTES
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        // SAFETY: `try_claim_slot` exclusively acquired `slot_busy[slot]` and
        // `stage.base` spans `STORAGED_READ_STAGE_SLOTS * STORAGED_READ_STAGE_SLOT_BYTES`.
        unsafe {
            core::slice::from_raw_parts(
                self.stage.base.add(self.offset()),
                STORAGED_READ_STAGE_SLOT_BYTES,
            )
        }
    }
}

impl Drop for ReadStageSlotGuard<'_> {
    fn drop(&mut self) {
        if !self.abandoned.get() {
            self.stage.slot_busy[self.slot].store(false, Ordering::Release);
        }
    }
}

// Registration performs IPC. Contenders must not spin on a preempted owner.
static READ_STAGE: storage_fat::ParkMutex<Option<alloc::sync::Arc<ReadStage>>, storage_fat::FnPark> =
    storage_fat::ParkMutex::new(None, super::futex_park::FAT_LOCK_PARK);

impl ReadStage {
    fn create_and_register() -> Result<alloc::sync::Arc<Self>, i32> {
        const NAME: &[u8] = b"vfsd-read-stage\0";
        // SAFETY: NUL-terminated static buffer; returns a fresh private memfd.
        let fd_raw = unsafe {
            rustos_svc_runtime::syscall::syscall2(
                linux_abi::SYS_MEMFD_CREATE,
                NAME.as_ptr() as u64,
                linux_abi::MFD_CLOEXEC | linux_abi::MFD_ALLOW_SEALING,
            )
        };
        if fd_raw < 0 {
            return Err((-fd_raw) as i32);
        }
        let Ok(fd) = i32::try_from(fd_raw) else {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd_raw as u64)
            };
            return Err(EIO);
        };
        let trunc = unsafe {
            rustos_svc_runtime::syscall::syscall2(
                linux_abi::SYS_FTRUNCATE,
                fd as u64,
                STORAGED_READ_STAGE_BYTES as u64,
            )
        };
        if trunc < 0 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err((-trunc) as i32);
        }
        let seals = linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW | linux_abi::F_SEAL_SEAL;
        let sealed = unsafe {
            rustos_svc_runtime::syscall::syscall3(
                linux_abi::SYS_FCNTL,
                fd as u64,
                linux_abi::F_ADD_SEALS,
                seals,
            )
        };
        if sealed < 0 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err((-sealed) as i32);
        }
        let mapped = unsafe {
            rustos_svc_runtime::syscall::syscall6(
                linux_abi::SYS_MMAP,
                0,
                STORAGED_READ_STAGE_BYTES as u64,
                linux_abi::PROT_READ,
                linux_abi::MAP_SHARED,
                fd as u64,
                0,
            )
        };
        if mapped <= 0 && mapped >= -4095 || mapped == -1 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err(if mapped == 0 || mapped == -1 { ENOMEM } else { (-mapped) as i32 });
        }
        let generation = match register_read_stage(fd) {
            Ok(gen_id) => gen_id,
            Err(errno) => {
                let _ = unsafe {
                    rustos_svc_runtime::syscall::syscall2(
                        linux_abi::SYS_MUNMAP,
                        mapped as u64,
                        STORAGED_READ_STAGE_BYTES as u64,
                    )
                };
                let _ = unsafe {
                    rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
                };
                return Err(errno);
            }
        };
        Ok(alloc::sync::Arc::new(Self {
            fd,
            base: mapped as usize as *mut u8,
            generation,
            slot_busy: [const { AtomicBool::new(false) }; STORAGED_READ_STAGE_SLOTS],
        }))
    }

    pub(super) fn try_claim_slot(&self) -> Option<ReadStageSlotGuard<'_>> {
        for (slot, busy) in self.slot_busy.iter().enumerate() {
            if busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(ReadStageSlotGuard {
                    stage: self, slot, abandoned: core::cell::Cell::new(false),
                });
            }
        }
        None
    }
}

fn get_or_init_read_stage() -> Option<alloc::sync::Arc<ReadStage>> {
    let mut guard = READ_STAGE.try_lock()?;
    if let Some(stage) = guard.as_ref() {
        return Some(alloc::sync::Arc::clone(stage));
    }
    let stage = ReadStage::create_and_register().ok()?;
    *guard = Some(alloc::sync::Arc::clone(&stage));
    Some(stage)
}

fn retire_read_stage(stage: &alloc::sync::Arc<ReadStage>) {
    let mut guard = READ_STAGE.lock();
    if guard
        .as_ref()
        .is_some_and(|current| alloc::sync::Arc::ptr_eq(current, stage))
    {
        *guard = None;
    }
}

fn register_read_stage(fd: i32) -> Result<u64, i32> {
    let endpoint = lookup_storaged_endpoint()?;
    let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE);
    request.arg0 = STORAGED_READ_STAGE_BYTES as u64;
    let mut response = CommercialMaxProtocolResponse::default();
    let mut recv_fd_count = 0_u16;
    let args = IpcCallWithHandlesArgs {
        endpoint,
        request_ptr: (&request as *const CommercialMaxProtocolRequest) as u64,
        request_len: size_of::<CommercialMaxProtocolRequest>() as u64,
        reply_ptr: (&mut response as *mut CommercialMaxProtocolResponse) as u64,
        reply_capacity: size_of::<CommercialMaxProtocolResponse>() as u64,
        send_fds_ptr: (&fd as *const i32) as u64,
        send_fd_count: 1,
        recv_fds_ptr: 0,
        recv_fd_count_ptr: (&mut recv_fd_count as *mut u16) as u64,
        recv_fd_capacity: 0,
        ..IpcCallWithHandlesArgs::default()
    };
    let received = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_IPC_CALL_WITH_HANDLES,
            (&args as *const IpcCallWithHandlesArgs) as u64,
        )
    };
    if received < 0 {
        return Err((-received) as i32);
    }
    if received as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&request)
        || recv_fd_count != 0
        || response.status != 0
    {
        return Err(if response.status != 0 { response.status } else { EIO });
    }
    if response.value0 != STORAGED_READ_STAGE_BYTES as u64 || response.value1 == 0 {
        return Err(EIO);
    }
    Ok(response.value1)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn call_storaged_read_staged(
    stage: &alloc::sync::Arc<ReadStage>,
    slot: &ReadStageSlotGuard<'_>,
    request: &mut CommercialMaxProtocolRequest,
    disk: u32,
    media_generation: u64,
    chunk_lba: u64,
    block_count: u64,
    out: &mut [u8],
    wait_end_ns: u64,
) -> Result<(), i32> {
    let byte_len = out.len();
    request.header.set_storaged_disk(disk);
    request.arg0 = media_generation;
    request.arg1 = chunk_lba;
    request.arg2 = block_count;
    request.arg3 = wait_end_ns;
    request.payload_len = 16;
    request.payload[0..8].copy_from_slice(&stage.generation.to_le_bytes());
    request.payload[8..16].copy_from_slice(&(slot.offset() as u64).to_le_bytes());
    let mut response = CommercialMaxProtocolResponse::default();
    let endpoint = lookup_storaged_endpoint()?;
    let remaining_ns = wait_end_ns.saturating_sub(rustos_svc_runtime::syscall::monotonic_nanos());
    if remaining_ns == 0 {
        // Retire this generation so a late storaged write cannot land in a
        // buffer reused by any subsequent call; existing Arc clones keep the
        // mapping live until their own in-flight IPC returns.
        retire_read_stage(stage);
        return Err(ETIMEDOUT);
    }
    let started = rustos_svc_runtime::syscall::monotonic_nanos();
    let received = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            rustos_user_abi::syscall::SYS_RUSTOS_IPC_CALL_BOUNDED,
            endpoint,
            (request as *const CommercialMaxProtocolRequest) as u64,
            size_of::<CommercialMaxProtocolRequest>() as u64,
            (&mut response as *mut CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
            remaining_ns.div_ceil(1_000_000),
        )
    };
    let call_ns = rustos_svc_runtime::syscall::monotonic_nanos().saturating_sub(started);
    BULK_READ_CALLS.fetch_add(1, Ordering::Relaxed);
    BULK_READ_NS.fetch_add(call_ns, Ordering::Relaxed);
    BULK_READ_MAX_NS.fetch_max(call_ns, Ordering::Relaxed);
    if received < 0 {
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        slot.abandoned.set(true);
        retire_read_stage(stage);
        return Err((-received) as i32);
    }
    if received as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(request)
    {
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        slot.abandoned.set(true);
        retire_read_stage(stage);
        return Err(EIO);
    }
    if response.status == EAGAIN && response.value0 == 0 {
        retire_read_stage(stage);
        return Err(EAGAIN);
    }
    if response.status != 0
        || response.value0 != media_generation
        || response.value1 != byte_len as u64
    {
        if response.status == ETIMEDOUT || response.status == 0 {
            slot.abandoned.set(true);
            retire_read_stage(stage);
        }
        return Err(if response.status != 0 {
            response.status
        } else {
            EIO
        });
    }
    core::sync::atomic::fence(Ordering::Acquire);
    out.copy_from_slice(&slot.as_slice()[..byte_len]);
    Ok(())
}

fn try_read_staged(
    disk: u32,
    media_generation: u64,
    block_size: usize,
    lba: u64,
    out: &mut [u8],
    operation_end_ns: u64,
) -> Option<Result<(), i32>> {
    let max_blocks = (STORAGED_READ_STAGE_SLOT_BYTES / block_size) as u64;
    if max_blocks == 0 {
        return None;
    }
    let wait_end_ns = rustos_user_abi::timeouts::caller_wait_end_ns(
        rustos_svc_runtime::syscall::monotonic_nanos(),
        operation_end_ns,
        rustos_user_abi::timeouts::VFS_STORAGED_CALL_LIMIT_MS * 1_000_000,
    );
    for attempt in 0..2_u8 {
        let stage = get_or_init_read_stage()?;
        let caller_slot = stage.try_claim_slot()?;
        let chunk_bytes = max_blocks as usize * block_size;
        let result = if out.len() > chunk_bytes {
            super::bulk_lanes::read_staged_parallel(
                &stage,
                caller_slot,
                disk,
                media_generation,
                block_size,
                max_blocks,
                lba,
                out,
                wait_end_ns,
            )
        } else {
            let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED);
            let block_count = (out.len() / block_size) as u64;
            call_storaged_read_staged(
                &stage,
                &caller_slot,
                &mut request,
                disk,
                media_generation,
                lba,
                block_count,
                out,
                wait_end_ns,
            )
        };
        match result {
            Err(EAGAIN) if attempt == 0 => {
                // `storaged` restarted or rejected the stage generation; retry once
                // with a freshly registered double-buffer memfd.
                retire_read_stage(&stage);
                continue;
            }
            other => return Some(other),
        }
    }
    None
}

impl WriteStage {
    fn create() -> Result<Self, i32> {
        const NAME: &[u8] = b"vfsd-write-stage\0";
        // SAFETY: NUL-terminated static buffer; returns a fresh private memfd.
        let fd_raw = unsafe {
            rustos_svc_runtime::syscall::syscall2(
                linux_abi::SYS_MEMFD_CREATE,
                NAME.as_ptr() as u64,
                linux_abi::MFD_CLOEXEC | linux_abi::MFD_ALLOW_SEALING,
            )
        };
        if fd_raw < 0 {
            return Err((-fd_raw) as i32);
        }
        let Ok(fd) = i32::try_from(fd_raw) else {
            // SAFETY: `fd_raw` is a valid fd just returned by memfd_create.
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd_raw as u64)
            };
            return Err(EIO);
        };
        let trunc = unsafe {
            rustos_svc_runtime::syscall::syscall2(
                linux_abi::SYS_FTRUNCATE,
                fd as u64,
                STORAGED_WRITE_STAGE_BYTES as u64,
            )
        };
        if trunc < 0 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err((-trunc) as i32);
        }
        let seals = linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW | linux_abi::F_SEAL_SEAL;
        let sealed = unsafe {
            rustos_svc_runtime::syscall::syscall3(
                linux_abi::SYS_FCNTL,
                fd as u64,
                linux_abi::F_ADD_SEALS,
                seals,
            )
        };
        if sealed < 0 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err((-sealed) as i32);
        }
        let mapped = unsafe {
            rustos_svc_runtime::syscall::syscall6(
                linux_abi::SYS_MMAP,
                0,
                STORAGED_WRITE_STAGE_BYTES as u64,
                linux_abi::PROT_READ | linux_abi::PROT_WRITE,
                linux_abi::MAP_SHARED,
                fd as u64,
                0,
            )
        };
        if mapped <= 0 && mapped >= -4095 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err(if mapped == 0 { ENOMEM } else { (-mapped) as i32 });
        }
        if mapped == -1 {
            let _ = unsafe {
                rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64)
            };
            return Err(ENOMEM);
        }
        Ok(Self {
            fd,
            base: mapped as usize as *mut u8,
            generation: 0,
        })
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.base` is an exclusive-mutex-guarded `MAP_SHARED` mapping of `STORAGED_WRITE_STAGE_BYTES`.
        unsafe { core::slice::from_raw_parts_mut(self.base, STORAGED_WRITE_STAGE_BYTES) }
    }
}

fn register_write_stage(fd: i32) -> Result<u64, i32> {
    let endpoint = lookup_storaged_endpoint()?;
    let mut request = storage_request(COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE);
    request.arg0 = STORAGED_WRITE_STAGE_BYTES as u64;
    let mut response = CommercialMaxProtocolResponse::default();
    let mut recv_fd_count = 0_u16;
    let args = IpcCallWithHandlesArgs {
        endpoint,
        request_ptr: (&request as *const CommercialMaxProtocolRequest) as u64,
        request_len: size_of::<CommercialMaxProtocolRequest>() as u64,
        reply_ptr: (&mut response as *mut CommercialMaxProtocolResponse) as u64,
        reply_capacity: size_of::<CommercialMaxProtocolResponse>() as u64,
        send_fds_ptr: (&fd as *const i32) as u64,
        send_fd_count: 1,
        recv_fds_ptr: 0,
        recv_fd_count_ptr: (&mut recv_fd_count as *mut u16) as u64,
        recv_fd_capacity: 0,
        ..IpcCallWithHandlesArgs::default()
    };
    // SAFETY: `request`, `response`, `fd`, and `recv_fd_count` remain live across the call.
    let received = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_IPC_CALL_WITH_HANDLES,
            (&args as *const IpcCallWithHandlesArgs) as u64,
        )
    };
    if received < 0 {
        return Err((-received) as i32);
    }
    if received as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&request)
        || recv_fd_count != 0
    {
        return Err(EIO);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    if response.value0 != STORAGED_WRITE_STAGE_BYTES as u64 || response.value1 == 0 {
        return Err(EIO);
    }
    Ok(response.value1)
}

fn execute_staged_write_batch(
    disk: u32,
    media_generation: u64,
    block_size: usize,
    runs: &[BlockWrite<'_>],
    request_words: &mut [u64],
) -> Result<StoragedBulkWriteResponse, StagedCallError> {
    use rustos_user_abi::syscall::storage_write_batch as batch;
    if runs.is_empty() || runs.len() > batch::MAX_RUNS {
        return Err(StagedCallError::Unavailable);
    }
    // A different disk can make progress via inline writes. Never spin while
    // the sole shared stage is borrowed by an outstanding IPC.
    let mut stage_guard = WRITE_STAGE.try_lock().ok_or(StagedCallError::Unavailable)?;
    if stage_guard.is_none() {
        let stage = match WriteStage::create() {
            Ok(stage) => stage,
            Err(errno) => {
                super::debug_line(&format!("vfsd-prof: write-stage create failed errno={errno}"));
                return Err(StagedCallError::Unavailable);
            }
        };
        *stage_guard = Some(stage);
    }
    let stage = stage_guard.as_mut().expect("stage initialized");
    if stage.generation == 0 {
        let gen_id = match register_write_stage(stage.fd) {
            Ok(gen_id) => gen_id,
            Err(errno) => {
                super::debug_line(&format!("vfsd-prof: write-stage register failed errno={errno}"));
                return Err(StagedCallError::Unavailable);
            }
        };
        stage.generation = gen_id;
    }

    let mut descriptors = [0_u8; batch::MAX_RUNS * batch::STAGED_RUN_BYTES];
    let mut offset = 0usize;
    {
        let stage_bytes = stage.as_mut_slice();
        for (i, run) in runs.iter().enumerate() {
            if run.bytes.is_empty()
                || run.bytes.len() > BLOCK_BROKER_MAX_IO_BYTES
                || offset.checked_add(run.bytes.len()).is_none_or(|end| end > STORAGED_WRITE_STAGE_BYTES)
            {
                return Err(StagedCallError::Unavailable);
            }
            stage_bytes[offset..offset + run.bytes.len()].copy_from_slice(run.bytes);
            let blocks = (run.bytes.len() / block_size) as u64;
            descriptors[i * batch::STAGED_RUN_BYTES..(i + 1) * batch::STAGED_RUN_BYTES]
                .copy_from_slice(&batch::staged_header(run.lba, blocks, offset as u64));
            offset += run.bytes.len();
        }
    }
    core::sync::atomic::fence(Ordering::Release);
    let desc_slice = &descriptors[..runs.len() * batch::STAGED_RUN_BYTES];

    let mut attempt = 0_u8;
    loop {
        let result = call_storaged_bulk_write(
            disk,
            media_generation,
            stage.generation,
            runs.len() as u64,
            batch::STAGED_FLAG,
            desc_slice,
            request_words,
        );
        match result {
            Ok(response) => {
                if response.status == EAGAIN
                    && response.value0 == media_generation
                    && response.value1 == 0
                    && attempt == 0
                {
                    // Storaged had no matching stage registration and stopped before
                    // submitting any run; re-register once and retry cleanly.
                    attempt = 1;
                    stage.generation = 0;
                    if let Ok(new_gen) = register_write_stage(stage.fd) {
                        stage.generation = new_gen;
                        continue;
                    }
                    return Err(StagedCallError::Unavailable);
                }
                let complete = response.status == 0 && response.value0 == media_generation
                    && response.value1 == runs.len() as u64;
                let rejected = response.status > 0 && response.value1 < runs.len() as u64
                    && (response.value0 == media_generation
                        || (response.value0 == 0 && response.value1 == 0));
                if complete || rejected {
                    return Ok(response);
                }
                // A malformed response cannot prove the peer stopped reading.
                *stage_guard = None;
                return Err(StagedCallError::Uncertain);
            }
            Err(_) => {
                // Re-registering the same memfd would let a later disk overwrite
                // bytes still borrowed by the timed-out operation.
                *stage_guard = None;
                return Err(StagedCallError::Uncertain);
            }
        }
    }
}

fn call_storaged_bulk_write(
    disk: u32,
    generation: u64,
    lba: u64,
    block_count: u64,
    flags: u32,
    bytes: &[u8],
    request_words: &mut [u64],
) -> Result<StoragedBulkWriteResponse, i32> {
    let request_len = StoragedBulkWriteRequest::request_len_for(bytes.len()).ok_or(EINVAL)?;
    if bytes.is_empty()
        || request_words.len() < size_of::<StoragedBulkWriteRequest>().div_ceil(size_of::<u64>())
    {
        return Err(EINVAL);
    }
    let (endpoint, _) = storaged_endpoint().inspect_err(|errno| {
        if should_log_storage_failure(*errno) {
            super::debug_line(&format!(
                "vfsd: storaged bulk write rejected stage=lookup errno={errno}"
            ));
        }
    })?;
    let mut base = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK);
    base.header.set_storaged_disk(disk);
    // The instant this call stops waiting; storaged refuses to start the write
    // after it, so an abandoned write cannot land late as an unknown outcome.
    let write_end_ns = stamped_end_ns(base.header.subject_tid);
    let req_ptr = request_words
        .as_mut_ptr()
        .cast::<StoragedBulkWriteRequest>();
    // SAFETY: `request_words` is exclusively borrowed, 8-aligned and large
    // enough for the whole struct (checked above). Only the header and exactly
    // `bytes.len()` payload bytes are written, and only `request_len` bytes
    // (those) are sent. The payload copy into the contiguous request message
    // is required by the single-buffer IPC ABI.
    unsafe {
        (*req_ptr).header = base.header;
        (*req_ptr).flags = flags;
        (*req_ptr).payload_len = bytes.len() as u32;
        (*req_ptr).generation = generation;
        (*req_ptr).lba = lba;
        (*req_ptr).block_count = block_count;
        (*req_ptr).end_ns = write_end_ns;
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            core::ptr::addr_of_mut!((*req_ptr).payload).cast::<u8>(),
            bytes.len(),
        );
    }
    let mut response = StoragedBulkWriteResponse::default();
    let received = submit_storage_mutation_once(&STORAGED_ENDPOINT, endpoint, || {
        // SAFETY: request and response buffers are disjoint and live for the call.
        unsafe { rustos_svc_runtime::syscall::syscall5(
            SYS_RUSTOS_IPC_CALL,
            endpoint,
            req_ptr as u64,
            request_len as u64,
            (&mut response as *mut StoragedBulkWriteResponse) as u64,
            size_of::<StoragedBulkWriteResponse>() as u64,
        ) }
    }).inspect_err(|&errno| {
        if should_log_storage_failure(errno) {
            super::debug_line(&format!(
                "vfsd: storaged bulk write outcome unknown stage=ipc-call errno={errno}"
            ));
        }
    })?;
    if received != size_of::<StoragedBulkWriteResponse>()
        || response.header != base.header
        || response.reserved != 0
    {
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        super::debug_line("vfsd: storaged bulk write rejected stage=response-envelope errno=5");
        return Err(EIO);
    }
    if response.status != 0 {
        if should_log_storage_failure(response.status) {
            super::debug_line(&format!(
                "vfsd: storaged bulk write rejected stage=service-status errno={}",
                response.status
            ));
        }
    } else {
        note_storage_ready();
    }
    Ok(response)
}

pub(super) fn is_transient_storage_not_ready(errno: i32) -> bool {
    matches!(errno, EAGAIN | ENODEV | ENOSYS)
}

fn should_log_storage_failure(errno: i32) -> bool {
    !is_transient_storage_not_ready(errno)
        || !STORAGE_NOT_READY_DIAGNOSTIC_EMITTED.swap(true, Ordering::AcqRel)
}

fn note_storage_ready() {
    STORAGE_NOT_READY_DIAGNOSTIC_EMITTED.store(false, Ordering::Release);
}

fn read_block_info(payload: &[u8]) -> Option<DvmBlockInfoWire> {
    if payload.len() < size_of::<DvmBlockInfoWire>() {
        return None;
    }
    let mut value = DvmBlockInfoWire::default();
    unsafe {
        ptr::copy_nonoverlapping(
            payload.as_ptr(),
            (&mut value as *mut DvmBlockInfoWire).cast::<u8>(),
            size_of::<DvmBlockInfoWire>(),
        );
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_write_is_never_submitted_to_a_replacement() {
        let cache = AtomicU64::new(5);
        let calls = core::cell::Cell::new(0);
        for errno in [110, 32, 9] {
            cache.store(5, Ordering::Relaxed);
            let result = submit_storage_mutation_once(&cache, 5, || {
                calls.set(calls.get() + 1);
                // Simulate concurrent publication of a new endpoint while the
                // previous mutation is still awaiting its reply.
                cache.store(9, Ordering::Relaxed);
                -i64::from(errno)
            });
            assert_eq!(result, Err(errno));
            assert_eq!(cache.load(Ordering::Relaxed), 9);
        }
        assert_eq!(calls.get(), 3);
        cache.store(5, Ordering::Relaxed);
        assert_eq!(submit_storage_mutation_once(&cache, 5, || -110), Err(110));
        assert_eq!(cache.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn storage_requests_are_versioned_and_target_storaged() {
        let request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
        assert_eq!(request.header.version, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION);
        assert_eq!(request.header.protocol, COMMERCIAL_MAX_PROTOCOL_STORAGED);
        assert_eq!(request.payload_len, 0);
    }

    #[test]
    fn bulk_read_chunk_is_block_aligned_and_strictly_inside_inline_capacity() {
        let block_size = 4096;
        let max_blocks = STORAGED_BULK_READ_PAYLOAD_CAPACITY / block_size;
        assert_eq!(max_blocks, 15);
        assert_eq!(max_blocks * block_size, 60 * 1024);
        assert!(max_blocks * block_size <= STORAGED_BULK_READ_PAYLOAD_CAPACITY);
        assert!((max_blocks + 1) * block_size > STORAGED_BULK_READ_PAYLOAD_CAPACITY);
    }

    #[test]
    fn bulk_cooperative_yield_batches_four_inline_replies() {
        let inline = 60 * 1024;
        let (after_one, yielded) =
            cooperative_bulk_yield_state(inline, BULK_COOPERATIVE_YIELD_BYTES);
        assert_eq!(after_one, inline);
        assert!(!yielded);

        let (after_four, yielded) =
            cooperative_bulk_yield_state(inline * 4, BULK_COOPERATIVE_YIELD_BYTES);
        assert_eq!(after_four, inline * 4);
        assert!(!yielded);

        let (remainder, yielded) =
            cooperative_bulk_yield_state(inline * 5, BULK_COOPERATIVE_YIELD_BYTES);
        assert_eq!(remainder, inline * 5 - BULK_COOPERATIVE_YIELD_BYTES);
        assert!(yielded);
    }

    #[test]
    fn only_startup_storage_absence_is_diagnostic_rate_limited() {
        assert!(is_transient_storage_not_ready(EAGAIN));
        assert!(is_transient_storage_not_ready(ENODEV));
        assert!(is_transient_storage_not_ready(ENOSYS));
        assert!(!is_transient_storage_not_ready(EIO));
    }

    #[test]
    fn bulk_read_eagain_backoff_is_bounded_and_respects_wait_end() {
        assert_eq!(bulk_read_eagain_backoff_ms(0, 0, 100_000_000), Some(1));
        assert_eq!(bulk_read_eagain_backoff_ms(1, 0, 100_000_000), Some(1));
        assert_eq!(bulk_read_eagain_backoff_ms(2, 0, 100_000_000), Some(2));
        assert_eq!(bulk_read_eagain_backoff_ms(4, 0, 100_000_000), Some(4));
        assert_eq!(bulk_read_eagain_backoff_ms(8, 0, 100_000_000), Some(8));
        assert_eq!(bulk_read_eagain_backoff_ms(8, 0, 3_000_000), Some(3));
        assert_eq!(bulk_read_eagain_backoff_ms(1, 0, 500_000), None);
        assert_eq!(bulk_read_eagain_backoff_ms(1, 100, 100), None);
        assert_eq!(
            bulk_read_eagain_backoff_ms(BULK_READ_EAGAIN_MAX_RETRIES, 0, 100_000_000),
            None
        );
    }

    #[test]
    fn read_stage_slots_are_disjoint_and_exclusive() {
        let mut backing = alloc::vec![0_u8; STORAGED_READ_STAGE_BYTES];
        let stage = alloc::sync::Arc::new(ReadStage {
            fd: -1,
            base: backing.as_mut_ptr(),
            generation: 7,
            slot_busy: [const { AtomicBool::new(false) }; STORAGED_READ_STAGE_SLOTS],
        });
        let mut claimed = alloc::vec::Vec::with_capacity(STORAGED_READ_STAGE_SLOTS);
        for index in 0..STORAGED_READ_STAGE_SLOTS {
            let slot = stage.try_claim_slot().expect("stage slot");
            assert_eq!(slot.offset(), index * STORAGED_READ_STAGE_SLOT_BYTES);
            claimed.push(slot);
        }
        assert!(stage.try_claim_slot().is_none(), "all stage slots claimed");
        let s0 = claimed.remove(0);
        drop(s0);
        let s0_reused = stage.try_claim_slot().expect("released slot reusable");
        assert_eq!(s0_reused.offset(), 0);
        drop(s0_reused);
        drop(claimed);
        // Prevent Drop from unmapping the Vec-backed test slice.
        let mut owned = alloc::sync::Arc::try_unwrap(stage).ok().expect("unique");
        owned.base = core::ptr::null_mut();
    }
}
