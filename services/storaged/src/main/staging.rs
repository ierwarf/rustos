//! Sealed shared-memory staging mappings for bulk read and write transfers.
//!
//! - **Owner:** `storaged` owns admission, sealing verification, mapping
//!   lifetime, and per-slot custody for client read/write stage buffers.
//! - **Boundary:** Client-transferred file descriptors, sizes, seals, and stage
//!   offsets are untrusted until verified via `fstat` and `F_GET_SEALS`.
//! - **Lifecycle:** Verify fd seals, `mmap` once under a new nonzero generation,
//!   publish atomically via `RwLock`, guard in-flight slots, and `munmap` on drop.
//! - **Concurrency:** Slot claims use atomic `compare_exchange` (`AcqRel`/
//!   `Acquire`) and release on guard drop (`Release`) without holding `RwLock`.
//! - **Failure:** Unsealed, wrong-size, or foreign-generation buffers fail with
//!   explicit errnos and close the transferred fd immediately via `OwnedTransferFd`.
//! - **Forbidden:** No unsealed mapping, no out-of-bounds slot slice, and no
//!   duplicate slot ownership.
//! - **Evidence:** `dvm-volume-io` and `storage-policy` boundary.

use super::*;

pub(super) struct WriteStageMapping {
    pub(super) base: *mut u8,
    pub(super) len: usize,
    pub(super) generation: u64,
    pub(super) owner_pid: u64,
    pub(super) in_use: std::sync::Mutex<()>,
}

// SAFETY: `base` points to an `mmap`ped sealed memfd of `len` bytes that stays
// mapped for the lifetime of `Arc<WriteStageMapping>` and is only read by storaged.
unsafe impl Send for WriteStageMapping {}
unsafe impl Sync for WriteStageMapping {}

impl Drop for WriteStageMapping {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: `self.base` came from `libc::mmap(..., self.len, ...)`.
            unsafe {
                let _ = libc::munmap(self.base.cast(), self.len);
            }
        }
    }
}

impl WriteStageMapping {
    // This registration is one synchronous buffer, not one buffer per disk.
    // Never queue a second user or hold the registration lock across I/O.
    pub(super) fn claim(&self, owner_pid: u64, generation: u64) -> Result<WriteStageClaim<'_>, i32> {
        if self.owner_pid != owner_pid || self.generation != generation {
            return Err(libc::EAGAIN);
        }
        let guard = self.in_use.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => libc::EBUSY,
            std::sync::TryLockError::Poisoned(_) => libc::EIO,
        })?;
        Ok(WriteStageClaim { mapping: self, _guard: guard })
    }
}

pub(super) struct WriteStageClaim<'a> {
    mapping: &'a WriteStageMapping,
    _guard: std::sync::MutexGuard<'a, ()>,
}

impl WriteStageClaim<'_> {
    pub(super) fn as_slice(&self) -> &[u8] {
        // SAFETY: the Arc pins the size-sealed mapping. The authenticated
        // vfsd owner freezes the bytes until reply and retires the memfd on
        // uncertain IPC. No run may outlive this exclusive registration claim.
        unsafe { slice::from_raw_parts(self.mapping.base, self.mapping.len) }
    }
}

pub(super) static WRITE_STAGE: std::sync::RwLock<Option<std::sync::Arc<WriteStageMapping>>> =
    std::sync::RwLock::new(None);
pub(super) static NEXT_WRITE_STAGE_GEN: AtomicU64 = AtomicU64::new(1);

pub(super) struct ReadStageMapping {
    pub(super) base: *mut u8,
    pub(super) len: usize,
    pub(super) generation: u64,
    pub(super) slot_busy: [AtomicBool; STORAGED_READ_STAGE_SLOTS],
}

// SAFETY: `ReadStageMapping` stays mapped for the lifetime of its `Arc`.
// Concurrent storaged receive threads may access it simultaneously only via
// `try_claim_slot`, which enforces exclusive ownership of disjoint
// `STORAGED_READ_STAGE_SLOT_BYTES` regions using `slot_busy`.
unsafe impl Send for ReadStageMapping {}
unsafe impl Sync for ReadStageMapping {}

impl Drop for ReadStageMapping {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: `self.base` came from `libc::mmap(..., self.len, ...)`.
            unsafe {
                let _ = libc::munmap(self.base.cast(), self.len);
            }
        }
    }
}

pub(super) struct ReadStageSlotGuard<'a> {
    mapping: &'a ReadStageMapping,
    slot: usize,
    len: usize,
}

impl ReadStageSlotGuard<'_> {
    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        let offset = self.slot * STORAGED_READ_STAGE_SLOT_BYTES;
        // SAFETY: `try_claim_slot` verified `slot < STORAGED_READ_STAGE_SLOTS`,
        // `len <= STORAGED_READ_STAGE_SLOT_BYTES`, `offset + len <= mapping.len`,
        // and exclusively acquired `slot_busy[slot]`.
        unsafe { slice::from_raw_parts_mut(self.mapping.base.add(offset), self.len) }
    }
}

impl Drop for ReadStageSlotGuard<'_> {
    fn drop(&mut self) {
        // ORDERING: Release publishes prior slot writes before clearing busy.
        self.mapping.slot_busy[self.slot].store(false, Ordering::Release);
    }
}

impl ReadStageMapping {
    pub(super) fn try_claim_slot(&self, offset: usize, len: usize) -> Result<ReadStageSlotGuard<'_>, i32> {
        let slot = storaged_read_stage_slot(offset, len).ok_or(libc::EINVAL)?;
        let end = offset.checked_add(len).ok_or(libc::EINVAL)?;
        if end > self.len {
            return Err(libc::EINVAL);
        }
        // ORDERING: AcqRel/Acquire claims exclusive slot ownership and pairs
        // with the Release store in `ReadStageSlotGuard::drop`.
        self.slot_busy[slot]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| libc::EBUSY)?;
        Ok(ReadStageSlotGuard {
            mapping: self,
            slot,
            len,
        })
    }
}

pub(super) static READ_STAGE: std::sync::RwLock<Option<std::sync::Arc<ReadStageMapping>>> =
    std::sync::RwLock::new(None);
pub(super) static NEXT_READ_STAGE_GEN: AtomicU64 = AtomicU64::new(1);


pub(super) struct OwnedTransferFd(i32);

impl Drop for OwnedTransferFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: closing the private transferred file descriptor once on drop.
            unsafe {
                let _ = libc::close(self.0);
            }
        }
    }
}

pub(super) fn validate_register_write_stage_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if request.has_valid_envelope()
        && request.header.protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
        && request.header.op == COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE
        && request.path_len == 0
        && request.payload_len == 0
        && request.arg0 == STORAGED_WRITE_STAGE_BYTES as u64
        && request.arg1 == 0
        && request.arg2 == 0
        && request.arg3 == 0
    {
        Ok(())
    } else {
        Err(libc::EINVAL)
    }
}

pub(super) fn admit_write_stage(
    request: &CommercialMaxProtocolRequest,
    transferred_fd: Option<i32>,
) -> Result<(u64, usize), i32> {
    let owned_fd = transferred_fd.filter(|&fd| fd >= 0).map(OwnedTransferFd);
    validate_register_write_stage_request(request)?;
    let fd = owned_fd.as_ref().ok_or(libc::EINVAL)?.0;

    // SAFETY: `libc::stat` is a plain C struct for which all-zero bytes are valid.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `fd` is a valid open descriptor and `stat` is writable.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 || stat.st_size != STORAGED_WRITE_STAGE_BYTES as i64
    {
        return Err(libc::EINVAL);
    }
    // Require shrink+grow seals so vfsd can reuse the mapping across synchronous
    // batches without ever truncating it and SIGBUSing storaged.
    // SAFETY: `fd` is an open memfd descriptor; `F_GET_SEALS` has no pointer args.
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let required_seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    if seals < 0 || (seals & required_seals) != required_seals {
        return Err(libc::EINVAL);
    }

    // SAFETY: mapping read-only shared view of validated `STORAGED_WRITE_STAGE_BYTES` memfd.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            STORAGED_WRITE_STAGE_BYTES,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(libc::ENOMEM);
    }
    let generation = NEXT_WRITE_STAGE_GEN.fetch_add(1, Ordering::Relaxed);
    let mapping = std::sync::Arc::new(WriteStageMapping {
        base: ptr.cast(),
        len: STORAGED_WRITE_STAGE_BYTES,
        generation,
        owner_pid: request.header.subject_pid,
        in_use: std::sync::Mutex::new(()),
    });
    match WRITE_STAGE.write() {
        Ok(mut guard) => {
            *guard = Some(mapping);
            Ok((generation, STORAGED_WRITE_STAGE_BYTES))
        }
        Err(_) => Err(libc::EIO),
    }
}

/// Register vfsd's size-sealed shared write-stage memfd so large `write_batch`
/// / bulk writes pass only `(lba, blocks, stage_offset)` descriptors over IPC.
pub(super) fn reply_register_write_stage(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    transferred_fd: Option<i32>,
) {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    match admit_write_stage(request, transferred_fd) {
        Ok((generation, size)) => {
            response.status = 0;
            response.value0 = size as u64;
            response.value1 = generation;
        }
        Err(errno) => {
            response.status = errno;
        }
    }
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: write-stage reply failed errno={}",
            -reply
        );
    }
}

pub(super) fn validate_register_read_stage_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if request.has_valid_envelope()
        && request.header.protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
        && request.header.op == COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE
        && request.path_len == 0
        && request.payload_len == 0
        && request.arg0 == STORAGED_READ_STAGE_BYTES as u64
        && request.arg1 == 0
        && request.arg2 == 0
        && request.arg3 == 0
    {
        Ok(())
    } else {
        Err(libc::EINVAL)
    }
}

pub(super) fn admit_read_stage(
    request: &CommercialMaxProtocolRequest,
    transferred_fd: Option<i32>,
) -> Result<(u64, usize), i32> {
    let owned_fd = transferred_fd.filter(|&fd| fd >= 0).map(OwnedTransferFd);
    validate_register_read_stage_request(request)?;
    let fd = owned_fd.as_ref().ok_or(libc::EINVAL)?.0;

    // SAFETY: `libc::stat` is a plain C struct for which all-zero bytes are valid.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `fd` is a valid open descriptor and `stat` is writable.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 || stat.st_size != STORAGED_READ_STAGE_BYTES as i64
    {
        return Err(libc::EINVAL);
    }
    // SAFETY: `fd` is an open memfd descriptor; `F_GET_SEALS` has no pointer args.
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let required_seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    if seals < 0 || (seals & required_seals) != required_seals {
        return Err(libc::EINVAL);
    }
    // SAFETY: mapping read/write shared view of validated `STORAGED_READ_STAGE_BYTES` memfd.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            STORAGED_READ_STAGE_BYTES,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(libc::ENOMEM);
    }
    let generation = NEXT_READ_STAGE_GEN.fetch_add(1, Ordering::Relaxed);
    let mapping = std::sync::Arc::new(ReadStageMapping {
        base: ptr.cast(),
        len: STORAGED_READ_STAGE_BYTES,
        generation,
        slot_busy: [const { AtomicBool::new(false) }; STORAGED_READ_STAGE_SLOTS],
    });
    match READ_STAGE.write() {
        Ok(mut guard) => {
            *guard = Some(mapping);
            Ok((generation, STORAGED_READ_STAGE_BYTES))
        }
        Err(_) => Err(libc::EIO),
    }
}

/// Register vfsd's size-sealed shared read-stage memfd so large sequential
/// reads fill shared memory directly instead of many ~60 KiB inline IPCs.
pub(super) fn reply_register_read_stage(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    transferred_fd: Option<i32>,
) {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    match admit_read_stage(request, transferred_fd) {
        Ok((generation, size)) => {
            response.status = 0;
            response.value0 = size as u64;
            response.value1 = generation;
        }
        Err(errno) => {
            response.status = errno;
        }
    }
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: read-stage reply failed errno={}",
            -reply
        );
    }
}
