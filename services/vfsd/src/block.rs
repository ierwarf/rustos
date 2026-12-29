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
mod stage;
mod transfer;
pub(crate) use stage::{call_storaged_read_staged, ReadStage, ReadStageSlotGuard};
use stage::{try_read_staged, StagedCallError};
pub(crate) use transfer::call_storaged_bulk;
use transfer::{account_bulk_progress_raw, flush_disk_barrier, submit_write_batch, write_transfer_blocks_raw, DeviceWriteBatchHooks, SharedWriteBatchHooks};
#[cfg(test)]
use transfer::{bulk_read_eagain_backoff_ms, submit_storage_mutation_once, BULK_READ_EAGAIN_MAX_RETRIES};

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
pub(super) static BULK_READ_CALLS: AtomicU64 = AtomicU64::new(0);
pub(super) static BULK_READ_NS: AtomicU64 = AtomicU64::new(0);
pub(super) static BULK_READ_MAX_NS: AtomicU64 = AtomicU64::new(0);

// The process id never changes, so one `getpid` serves every request. The tid
// is per thread and this `no_std` service has no thread-local storage, so each
// request still asks the kernel for it.
static CACHED_PID: AtomicU64 = AtomicU64::new(0);
// Endpoint of the live storaged, cached across calls. Zero means "look it up".
// It is dropped on any failed call and replaced by every control-path call, so
// a restarted storaged is found again (see `storaged_endpoint`).
pub(super) static STORAGED_ENDPOINT: AtomicU64 = AtomicU64::new(0);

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
    queue: &rustos_svc_runtime::park_mutex::ParkMutex<PageInvalidations>,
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
    queue: &rustos_svc_runtime::park_mutex::ParkMutex<PageInvalidations>,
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
    page_invalidations: alloc::sync::Arc<rustos_svc_runtime::park_mutex::ParkMutex<PageInvalidations>>,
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
            page_invalidations: alloc::sync::Arc::new(rustos_svc_runtime::park_mutex::ParkMutex::new(PageInvalidations::new())),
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
        let Some(pages) = self.pages.as_mut() else { return self.read_transfer(lba, out); };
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
            if let Some(pages) = self.pages.as_mut() { pages.insert(lba, out); }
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
                if let Some(pages) = self.pages.as_mut() { pages.clear(); }
                self.page_proof = 0;
                return Err(error);
            }
        };
        let Some(pages) = self.pages.as_mut() else { return Err(StorageError::WouldBlock); };
        if self.page_proof != proof {
            pages.clear();
            self.page_proof = proof;
        }
        if pages.covers(lba, out.len()) {
            pages.read(lba, out);
            if self.local_read_proof() == Ok(proof) { return Ok(()); }
            if let Some(pages) = self.pages.as_mut() { pages.clear(); }
            self.page_proof = 0;
            // The destination here is private staging, not the user buffer.
            return Err(StorageError::WouldBlock);
        }
        self.read_transfer(lba, out)?;
        if self.local_read_proof() == Ok(proof) {
            if let Some(pages) = self.pages.as_mut() { pages.insert(lba, out); }
            Ok(())
        } else {
            if let Some(pages) = self.pages.as_mut() { pages.clear(); }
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
                match result {
                    Ok(()) => {
                        if !super::SNAPSHOT_WORKER_DEMOTED.load(Ordering::Relaxed) {
                            self.account_bulk_progress(out.len());
                        }
                        return Ok(());
                    }
                    // Staged read is an optimization; transient busy/generation
                    // churn falls back to bulk read's bounded EAGAIN retry loop.
                    Err(EAGAIN) => {}
                    Err(errno) => return Err(storage_error_from_linux_status(-(errno as i64))),
                }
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
        let request_buf = alloc::sync::Arc::new(rustos_svc_runtime::park_mutex::ParkMutex::new((request_buf, 0usize)));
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
            page_invalidations: alloc::sync::Arc::new(rustos_svc_runtime::park_mutex::ParkMutex::new(PageInvalidations::new())),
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

pub(super) fn call_storaged(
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
pub(super) unsafe fn bulk_read_round_trip(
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
mod tests;
