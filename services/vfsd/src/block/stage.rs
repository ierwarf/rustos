//! Block transport submodule: shared read/write staging buffers and staged `storaged` RPCs.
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
use core::sync::atomic::{AtomicBool, Ordering};

use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, IpcCallWithHandlesArgs, StoragedBulkWriteRequest, StoragedBulkWriteResponse,
    BLOCK_BROKER_MAX_IO_BYTES, COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK,
    COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE,
    COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE,
    STORAGED_READ_STAGE_BYTES, STORAGED_READ_STAGE_SLOTS, STORAGED_READ_STAGE_SLOT_BYTES,
    STORAGED_WRITE_STAGE_BYTES, SYS_RUSTOS_IPC_CALL, SYS_RUSTOS_IPC_CALL_WITH_HANDLES,
};
use storage_core::BlockWrite;

use super::transfer::submit_storage_mutation_once;
use super::{
    lookup_storaged_endpoint, note_storage_ready,
    should_log_storage_failure, stamped_end_ns, storage_request, storaged_endpoint,
    BULK_READ_CALLS, BULK_READ_MAX_NS, BULK_READ_NS, STORAGED_ENDPOINT,
};
use super::super::{EAGAIN, EINVAL, EIO, ENOMEM, ETIMEDOUT};

pub(crate) enum StagedCallError {
    Unavailable,
    Uncertain,
}

struct WriteStage {
    fd: i32,
    base: *mut u8,
    generation: u64,
}

// SAFETY: `WriteStage` is exclusively accessed under `WRITE_STAGE` (`ParkMutex`)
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

static WRITE_STAGE: rustos_svc_runtime::park_mutex::ParkMutex<Option<WriteStage>> =
    rustos_svc_runtime::park_mutex::ParkMutex::new(None);

pub(crate) struct ReadStage {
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

pub(crate) struct ReadStageSlotGuard<'a> {
    stage: &'a ReadStage,
    slot: usize,
    // Old Arc holders can still claim other slots after global retirement.
    // Never make this exact range available to them after an unknown reply.
    abandoned: core::cell::Cell<bool>,
}

impl ReadStageSlotGuard<'_> {
    pub(crate) fn offset(&self) -> usize {
        self.slot * STORAGED_READ_STAGE_SLOT_BYTES
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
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
    storage_fat::ParkMutex::new(None, super::super::futex_park::FAT_LOCK_PARK);

impl ReadStage {
    #[cfg(test)]
    pub(super) fn new_for_test(base: *mut u8, generation: u64) -> Self {
        Self {
            fd: -1,
            base,
            generation,
            slot_busy: [const { AtomicBool::new(false) }; STORAGED_READ_STAGE_SLOTS],
        }
    }

    #[cfg(test)]
    pub(super) fn clear_base_for_test(&mut self) {
        self.base = core::ptr::null_mut();
    }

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

    pub(crate) fn try_claim_slot(&self) -> Option<ReadStageSlotGuard<'_>> {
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

/// Serializes one-shot read-stage creation without holding `READ_STAGE` across
/// the synchronous `storaged` handle-transfer IPC so `retire_read_stage` never
/// parks behind an RPC.
static READ_STAGE_INIT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct ReadStageInitGuard;
impl Drop for ReadStageInitGuard {
    fn drop(&mut self) {
        READ_STAGE_INIT_IN_FLIGHT.store(false, Ordering::Release);
    }
}

fn get_or_init_read_stage() -> Option<alloc::sync::Arc<ReadStage>> {
    {
        let guard = READ_STAGE.lock();
        if let Some(stage) = guard.as_ref() {
            return Some(alloc::sync::Arc::clone(stage));
        }
    }
    if READ_STAGE_INIT_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return None;
    }
    let _init_guard = ReadStageInitGuard;
    // Perform handle-transfer IPC outside `READ_STAGE` so concurrent
    // `retire_read_stage()` never blocks on `storaged`.
    let stage = ReadStage::create_and_register().ok()?;
    let mut guard = READ_STAGE.lock();
    if let Some(existing) = guard.as_ref() {
        return Some(alloc::sync::Arc::clone(existing));
    }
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
pub(crate) fn call_storaged_read_staged(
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

pub(crate) fn try_read_staged(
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
            super::super::bulk_lanes::read_staged_parallel(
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

pub(crate) fn execute_staged_write_batch(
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
    let stage = match stage_guard.as_mut() {
        Some(stage) => stage,
        None => {
            let created = match WriteStage::create() {
                Ok(stage) => stage,
                Err(errno) => {
                    super::super::debug_line(&format!("vfsd-prof: write-stage create failed errno={errno}"));
                    return Err(StagedCallError::Unavailable);
                }
            };
            stage_guard.insert(created)
        }
    };
    if stage.generation == 0 {
        let gen_id = match register_write_stage(stage.fd) {
            Ok(gen_id) => gen_id,
            Err(errno) => {
                super::super::debug_line(&format!("vfsd-prof: write-stage register failed errno={errno}"));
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

pub(crate) fn call_storaged_bulk_write(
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
            super::super::debug_line(&format!(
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
            super::super::debug_line(&format!(
                "vfsd: storaged bulk write outcome unknown stage=ipc-call errno={errno}"
            ));
        }
    })?;
    if received != size_of::<StoragedBulkWriteResponse>()
        || response.header != base.header
        || response.reserved != 0
    {
        STORAGED_ENDPOINT.store(0, Ordering::Relaxed);
        super::super::debug_line("vfsd: storaged bulk write rejected stage=response-envelope errno=5");
        return Err(EIO);
    }
    if response.status != 0 {
        if should_log_storage_failure(response.status) {
            super::super::debug_line(&format!(
                "vfsd: storaged bulk write rejected stage=service-status errno={}",
                response.status
            ));
        }
    } else {
        note_storage_ready();
    }
    Ok(response)
}
