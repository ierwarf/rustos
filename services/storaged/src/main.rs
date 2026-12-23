use std::io::Write;
use std::mem::size_of;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

mod admission;
mod block;
mod proven_block;
mod quarantine;
mod read_engine;
mod read_pump_wake;
mod readiness_book;
mod readiness_subscription;

use rustos_user_abi::performance::DVM_STORAGE_BOOT_READY_HARD_LIMIT_MS;
use rustos_user_abi::syscall::{
    CommercialMaxCapabilityLeaseWire, CommercialMaxProtocolDescriptorWire,
    CommercialMaxProtocolHeader, CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
    DvmBlockInfoWire,
    StorageBlockDescriptorWire, StoragedBulkReadResponse, StoragedBulkWriteRequest,
    StoragedBulkWriteResponse, STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS,
    COMMERCIAL_MAX_PROTOCOL_STORAGED, COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA,
    COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY, COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO, COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK,
    COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN, COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH,
    COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE,
    COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE,
    COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT,
    COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA, IPC_ABI_VERSION, IPC_MAX_INLINE_BYTES,
    IPC_SERVICE_STORAGED, IPC_SERVICE_VFSD, IpcRecvWithHandlesAndSenderArgs,
    PRODUCT_MILESTONE_STORAGE_READY, STORAGED_BULK_READ_RESPONSE_HEADER_BYTES,
    STORAGED_READ_STAGE_BYTES, STORAGED_READ_STAGE_SLOTS, STORAGED_READ_STAGE_SLOT_BYTES,
    STORAGED_WRITE_STAGE_BYTES, STORAGE_FLAG_READONLY,
    STORAGE_TRANSPORT_DVM_BLOCK,
    SYS_RUSTOS_IPC_REPLY, storaged_read_stage_slot,
};

/// First delay before re-checking DVM readiness after a hard failure; doubles
/// per consecutive failure up to `READINESS_RETRY_CAP_MS`.
// timing(backoff): failure retry spacing for the readiness supervisor, doubling to a cap; the readiness wait itself is event-driven
const READINESS_RETRY_INITIAL_MS: u64 = 50;
// timing(backoff): cap of the readiness retry doubling above
const READINESS_RETRY_CAP_MS: u64 = 1_000;
/// Receive-loop retry after an endpoint error: 1 ms doubling to this cap.
// timing(backoff): cap of the receive-error retry doubling
const RECV_RETRY_CAP_MS: u64 = 100;
// timing(park): backstop of the readiness supervisor's event wait; completion and revoke events end it at once
const DVM_E2E_EVENT_WAIT: Duration = Duration::from_secs(30);
static MEDIA_ADMISSION: admission::Admission = admission::Admission::new();
// Endpoint registration proves the service identity only. The generation is
// published after its own read-only media-barrier completion, and every request
// rebinds that liveness proof to current DVM geometry before touching storage.
// The cell (generation, geometry, sequence) lives in `proven_block`.
static PROVEN: proven_block::ProvenCell<block::BlockInfo> = proven_block::ProvenCell::new();

impl proven_block::Generation for block::BlockInfo {
    fn generation(&self) -> u64 {
        self.generation
    }
}
// Geometry of the disks behind the boot disk, keyed by the generation that
// signed it. A signed table is immutable within an epoch, so a slot is filled
// once per generation and dropped when the generation moves.
static EXTRA_DISK_INFO: std::sync::RwLock<(u64, [Option<block::BlockInfo>; block::MAX_DISKS as usize])> =
    std::sync::RwLock::new((0, [None; block::MAX_DISKS as usize]));
// A readiness transition may cause many normal loader probes. Keep the first
// one observable, but never let expected `EAGAIN` diagnostics become a DVM
// boot-time work source themselves.
static DVM_NOT_READY_DIAGNOSTIC_EMITTED: AtomicBool = AtomicBool::new(false);
// The readiness owner may legitimately observe the same unavailable state
// many times before a fixed DVM transport appears. Emit only errno
// transitions; a successful generation resets the witness.
static DVM_READINESS_LAST_ERRNO: AtomicU64 = AtomicU64::new(0);

fn main() {
    observability_client::info!("storaged", service, "service started");
    debug_line("storaged: endpoint create begin");
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(
        size_of::<StoragedBulkWriteRequest>() as u64,
        1,
    );
    if endpoint < 0 {
        debug_line("storaged: endpoint create failed");
        let _ = writeln!(
            std::io::stderr(),
            "storaged: endpoint create failed errno={}",
            -endpoint
        );
        return;
    }
    debug_line("storaged: endpoint create done");
    debug_line("storaged: endpoint register begin");
    let register =
        rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_STORAGED, endpoint as u64);
    if register < 0 {
        debug_line(format!("storaged: endpoint register failed errno={}", -register).as_str());
        let _ = writeln!(
            std::io::stderr(),
            "storaged: endpoint register failed errno={}",
            -register
        );
        return;
    }
    debug_line("storaged: storage policy endpoint registered");
    if let Err(error) = start_service_health_worker() {
        debug_line(format!("storaged: heartbeat worker failed error={error}").as_str());
        return;
    }
    if let Err(error) = thread::Builder::new()
        .name("storaged-dvm-ready".to_string())
        .spawn(supervise_dvm_block_readiness)
    {
        debug_line(format!("storaged: dvm readiness worker failed error={error}").as_str());
        // A published endpoint without its sole readiness owner would return
        // `EAGAIN` forever.  Exit so rootd can revoke/restart this lease
        // rather than presenting false storage liveness.
        return;
    }
    if let Err(error) = thread::Builder::new()
        .name("storaged-read-pump".to_string())
        .spawn(|| block::run_read_pump())
    {
        // Without the completion owner every read would wait out its timeout.
        debug_line(format!("storaged: read pump failed error={error}").as_str());
        return;
    }
    for index in 1..admission::RECEIVE_THREADS {
        let spawned = thread::Builder::new()
            .name(format!("storaged-recv-{index}"))
            .spawn(move || serve(endpoint as u64));
        if let Err(error) = spawned {
            // Publishing fewer receivers would let admitted media operations
            // consume the reserved control receive. Fail closed for rootd.
            debug_line(format!("storaged: receive thread {index} failed error={error}").as_str());
            return;
        }
    }
    serve(endpoint as u64);
}

/// Run independent exact-incarnation health evidence while the DVM storage
/// readiness worker owns a potentially long media barrier. An unready block
/// device does NOT suspend the supervisor's service heartbeat.
fn start_service_health_worker() -> Result<(), std::io::Error> {
    thread::Builder::new()
        .name("storaged-health".into())
        .spawn(|| {
            let mut health = rustos_svc_runtime::heartbeat::Heartbeat::new(IPC_SERVICE_STORAGED);
            loop {
                let now = rustos_svc_runtime::syscall::monotonic_nanos();
                let _ = health.poll(now);
                // timing(heartbeat): the supervisor times this service out when pulses stop, so the pulse is the clock, not a poll of any condition
                thread::sleep(Duration::from_millis(1_000));
            }
        })
        .map(|_| ())
}

/// Own the only bounded DVM-ready wait outside the receive loop. Event wakes
/// cause an exact geometry recheck; a revoke or successor generation removes
/// the old proof before requests can use it.
fn supervise_dvm_block_readiness() {
    let mut proven_generation = 0_u64;
    let mut retry = rustos_svc_runtime::retry_backoff::Backoff::new(
        READINESS_RETRY_INITIAL_MS,
        READINESS_RETRY_CAP_MS,
    );
    loop {
        let deadline = Instant::now() + Duration::from_millis(DVM_STORAGE_BOOT_READY_HARD_LIMIT_MS);
        match block::wait_until_ready(deadline).and_then(|info| {
            if info.generation == proven_generation {
                return Ok(info);
            }
            invalidate_dvm_readiness(&PROVEN, &mut proven_generation);
            block::clear_quarantine_for_new_generation(info.generation);
            // wait_until_ready already supplied the exact live geometry.
            // Submit independently checks its generation; keep the post-
            // barrier INFO, since publishing admission needs current state.
            // A same-generation recovery can overlap the tail of a revoked
            // request. Its proof barrier must not split a boot-disk batch.
            let _turn = MEDIA_ADMISSION.mutation(info.disk, Some(deadline))?;
            block::flush_with_info_before(info, info.generation, deadline)?;
            let confirmed = block::info()?;
            if confirmed.generation != info.generation {
                return Err(libc::ESTALE);
            }
            Ok(confirmed)
        }) {
            Ok(info) => {
                let generation = info.generation;
                if generation != proven_generation {
                    if let Err(errno) = block::cache_proof(generation, true, false) {
                        back_off_readiness_error(errno, &mut retry);
                        continue;
                    }
                    PROVEN.publish(info);
                    // The proof is fully visible; only now tell the subscriber.
                    readiness_subscription::publish_proven_generation(generation);
                    note_dvm_request_ready();
                    proven_generation = generation;
                    retry.reset();
                    debug_line(dvm_block_e2e_marker(generation).as_str());
                    let _ = rustos_svc_runtime::ipc::product_milestone(
                        PRODUCT_MILESTONE_STORAGE_READY,
                        generation,
                        0,
                    );
                }
            }
            Err(errno) => {
                invalidate_dvm_readiness(&PROVEN, &mut proven_generation);
                back_off_readiness_error(errno, &mut retry);
                continue;
            }
        }
        // Completion IRQs may wake the kernel, but cannot satisfy this epoch predicate.
        match block::wait_for_readiness_change(proven_generation, Instant::now() + DVM_E2E_EVENT_WAIT) {
            Ok(()) | Err(libc::ETIMEDOUT) => retry.reset(),
            Err(errno) => back_off_readiness_error(errno, &mut retry),
        }
    }
}

fn back_off_readiness_error(errno: i32, retry: &mut rustos_svc_runtime::retry_backoff::Backoff) {
    log_dvm_readiness_failure(errno);
    // timing(backoff): only a failed startup/barrier or rejected park enters this path
    thread::sleep(Duration::from_millis(retry.next_delay_ms()));
}

fn invalidate_dvm_readiness(
    proven: &proven_block::ProvenCell<block::BlockInfo>,
    proven_generation: &mut u64,
) {
    #[cfg(not(test))]
    if block::cache_proof(*proven_generation, false, false).is_err() {
        std::process::exit(125);
    }
    proven.revoke();
    // Recovery of the same generation must run the barrier and republish it.
    *proven_generation = 0;
    // The old proof is gone before the subscriber is told.
    readiness_subscription::revoke_proven_generation();
}

/// Geometry of the disk a storaged block request names. `boot` is the proven
/// geometry of disk 0, which also carries the epoch every disk shares; a disk
/// outside that epoch's table is `ENODEV`, never another disk.
fn select_disk(disk: u32, boot: block::BlockInfo) -> Result<block::BlockInfo, i32> {
    if disk == 0 {
        return Ok(boot);
    }
    if disk >= boot.disk_count {
        return Err(libc::ENODEV);
    }
    if let Ok(cache) = EXTRA_DISK_INFO.read() {
        if cache.0 == boot.generation {
            if let Some(info) = cache.1[disk as usize] {
                return Ok(info);
            }
        }
    }
    let info = block::info_for_disk(disk)?;
    if info.generation != boot.generation || info.disk != disk {
        return Err(libc::ESTALE);
    }
    if let Ok(mut cache) = EXTRA_DISK_INFO.write() {
        if cache.0 != boot.generation {
            *cache = (boot.generation, [None; block::MAX_DISKS as usize]);
        }
        cache.1[disk as usize] = Some(info);
    }
    Ok(info)
}

/// Lock-free read-side cache for the receive threads; see `proven_block`.
fn dvm_e2e_ready_cached(
    cache: &mut Option<(u64, block::BlockInfo)>,
) -> Result<block::BlockInfo, i32> {
    PROVEN.cached(cache, block::info)
}

fn transient_dvm_not_ready(errno: i32) -> bool {
    matches!(errno, libc::EAGAIN | libc::ENODEV | libc::ENOSYS)
}

fn log_dvm_readiness_failure(errno: i32) {
    let encoded = readiness_errno_witness(errno);
    if DVM_READINESS_LAST_ERRNO.swap(encoded, Ordering::AcqRel) != encoded {
        debug_line(format!("storaged: dvm-block readiness wait failed errno={errno}").as_str());
    }
}

const fn readiness_errno_witness(errno: i32) -> u64 {
    (errno as u32 as u64).saturating_add(1)
}

fn log_dvm_request_rejection(stage: &str, op: u16, errno: i32) {
    if !transient_dvm_not_ready(errno)
        || !DVM_NOT_READY_DIAGNOSTIC_EMITTED.swap(true, Ordering::AcqRel)
    {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: request rejected stage={stage} op={op} errno={errno}"
        );
    }
}

fn note_dvm_request_ready() {
    DVM_NOT_READY_DIAGNOSTIC_EMITTED.store(false, Ordering::Release);
    DVM_READINESS_LAST_ERRNO.store(0, Ordering::Release);
}

fn dvm_block_e2e_marker(generation: u64) -> String {
    format!(
        "storaged: dvm-block e2e media barrier completed generation={generation} \
         path=vfs-policy->block-broker->shared-ring->linux-dvm->media-barrier"
    )
}

/// One receive thread's bulk-read reply slot. Only `reply_len()` bytes of it
/// are ever sent, so bytes past `payload_len` (left by earlier replies) are
/// never exposed and the slot is never cleared.
struct BulkReplySlot {
    response: Box<StoragedBulkReadResponse>,
}

impl BulkReplySlot {
    fn new() -> Self {
        Self {
            response: Box::new(StoragedBulkReadResponse::zeroed()),
        }
    }
}

fn log_reply_recv_failure(message: &'static str) {
    debug_line(format!("storaged: {message}").as_str());
}

struct WriteStageMapping {
    base: *mut u8,
    len: usize,
    generation: u64,
    owner_pid: u64,
    in_use: std::sync::Mutex<()>,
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
    fn claim(&self, owner_pid: u64, generation: u64) -> Result<WriteStageClaim<'_>, i32> {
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

struct WriteStageClaim<'a> {
    mapping: &'a WriteStageMapping,
    _guard: std::sync::MutexGuard<'a, ()>,
}

impl WriteStageClaim<'_> {
    fn as_slice(&self) -> &[u8] {
        // SAFETY: the Arc pins the size-sealed mapping. The authenticated
        // vfsd owner freezes the bytes until reply and retires the memfd on
        // uncertain IPC. No run may outlive this exclusive registration claim.
        unsafe { slice::from_raw_parts(self.mapping.base, self.mapping.len) }
    }
}

static WRITE_STAGE: std::sync::RwLock<Option<std::sync::Arc<WriteStageMapping>>> =
    std::sync::RwLock::new(None);
static NEXT_WRITE_STAGE_GEN: AtomicU64 = AtomicU64::new(1);

struct ReadStageMapping {
    base: *mut u8,
    len: usize,
    generation: u64,
    slot_busy: [AtomicBool; STORAGED_READ_STAGE_SLOTS],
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

struct ReadStageSlotGuard<'a> {
    mapping: &'a ReadStageMapping,
    slot: usize,
    len: usize,
}

impl ReadStageSlotGuard<'_> {
    fn as_mut_slice(&mut self) -> &mut [u8] {
        let offset = self.slot * STORAGED_READ_STAGE_SLOT_BYTES;
        // SAFETY: `try_claim_slot` verified `slot < STORAGED_READ_STAGE_SLOTS`,
        // `len <= STORAGED_READ_STAGE_SLOT_BYTES`, `offset + len <= mapping.len`,
        // and exclusively acquired `slot_busy[slot]`.
        unsafe { slice::from_raw_parts_mut(self.mapping.base.add(offset), self.len) }
    }
}

impl Drop for ReadStageSlotGuard<'_> {
    fn drop(&mut self) {
        self.mapping.slot_busy[self.slot].store(false, Ordering::Release);
    }
}

impl ReadStageMapping {
    fn try_claim_slot(&self, offset: usize, len: usize) -> Result<ReadStageSlotGuard<'_>, i32> {
        let slot = storaged_read_stage_slot(offset, len).ok_or(libc::EINVAL)?;
        let end = offset.checked_add(len).ok_or(libc::EINVAL)?;
        if end > self.len {
            return Err(libc::EINVAL);
        }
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

static READ_STAGE: std::sync::RwLock<Option<std::sync::Arc<ReadStageMapping>>> =
    std::sync::RwLock::new(None);
static NEXT_READ_STAGE_GEN: AtomicU64 = AtomicU64::new(1);

fn serve(endpoint: u64) {
    let mut bulk_slot = BulkReplySlot::new();
    let mut recv_words = vec![0_u64; IPC_MAX_INLINE_BYTES.div_ceil(size_of::<u64>())];
    let mut cached_info: Option<(u64, block::BlockInfo)> = None;
    let mut pending_bulk_reply: Option<(u64, usize)> = None;
    let mut receive_backoff =
        rustos_svc_runtime::retry_backoff::Backoff::new(1, RECV_RETRY_CAP_MS);
    loop {
        let mut reply_cap = 0_u64;
        let mut sender_pid = 0_u64;
        let mut sender_tid = 0_u64;
        let mut recv_fd = [-1_i32; 1];
        let mut recv_fd_count = 0_u16;
        let (received, used_fused) =
            if let Some((prev_reply_cap, prev_reply_len)) = pending_bulk_reply.take() {
                // SAFETY: `bulk_slot.response` holds the initialized bulk reply
                // of length `prev_reply_len` and is disjoint from `recv_words`.
                let status = unsafe {
                    rustos_svc_runtime::ipc::reply_then_recv_with_handles(
                        endpoint,
                        prev_reply_cap,
                        (&*bulk_slot.response as *const StoragedBulkReadResponse).cast::<u8>(),
                        prev_reply_len,
                        recv_words.as_mut_ptr().cast::<u8>(),
                        IPC_MAX_INLINE_BYTES,
                        &mut reply_cap,
                        &mut sender_pid,
                        &mut sender_tid,
                        recv_fd.as_mut_ptr(),
                        &mut recv_fd_count,
                        1,
                        log_reply_recv_failure,
                    )
                };
                (status, true)
            } else {
                let args = IpcRecvWithHandlesAndSenderArgs {
                    abi_version: IPC_ABI_VERSION,
                    flags: 0,
                    reserved0: 0,
                    endpoint,
                    request_ptr: recv_words.as_mut_ptr() as u64,
                    request_capacity: IPC_MAX_INLINE_BYTES as u64,
                    reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                    recv_fds_ptr: recv_fd.as_mut_ptr() as u64,
                    recv_fd_count_ptr: (&mut recv_fd_count as *mut u16) as u64,
                    sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                    sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
                    recv_fd_capacity: 1,
                    reserved1: 0,
                    reserved2: 0,
                };
                // SAFETY: all output pointers stay live across the call.
                let status = unsafe {
                    rustos_svc_runtime::ipc::recv_with_handles_and_sender(&args)
                };
                (status, false)
            };
        if received < 0 {
            if used_fused {
                // `reply_then_recv` already committed or recovered the reply;
                // fall straight into a plain receive without sleeping.
                continue;
            }
            // timing(backoff): fresh receive after an endpoint error; doubles from 1 ms to a 100 ms cap so a dead endpoint cannot become a 1 kHz poll
            thread::sleep(Duration::from_millis(receive_backoff.next_delay_ms()));
            continue;
        }
        receive_backoff.reset();
        let received = received as usize;
        let transferred_fd = if recv_fd_count != 0 {
            Some(recv_fd[0])
        } else {
            None
        };
        let close_unexpected_fd = |fd: Option<i32>| {
            if let Some(fd) = fd {
                if fd >= 0 {
                    // SAFETY: kernel transferred this private fd to storaged.
                    unsafe {
                        let _ = libc::close(fd);
                    }
                }
            }
        };
        // Both request shapes begin with the protocol header, whose `op` selects
        // the shape. A bulk write is header + exactly `payload_len` bytes.
        if received >= size_of::<CommercialMaxProtocolHeader>()
            // SAFETY: `recv_words` is 8-aligned, initialized, and at least
            // `IPC_MAX_INLINE_BYTES` long; the header is its first field.
            && unsafe { &*(recv_words.as_ptr().cast::<CommercialMaxProtocolHeader>()) }.op
                == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK
        {
            // SAFETY: as above; the buffer holds a whole
            // `StoragedBulkWriteRequest`, and only `received` bytes of it are
            // trusted (`payload_of_request`).
            let bulk_req = unsafe { &*(recv_words.as_ptr().cast::<StoragedBulkWriteRequest>()) };
            let exact_sender = bulk_req.header.subject_pid == sender_pid
                && bulk_req.header.subject_tid == sender_tid;
            let owner_status = if exact_sender {
                rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_VFSD, sender_pid)
            } else {
                -(libc::EACCES as i64)
            };
            if transferred_fd.is_some() {
                close_unexpected_fd(transferred_fd);
                reply_bulk_write_error(reply_cap, bulk_req.header, libc::EINVAL);
            } else if !exact_sender || owner_status < 0 {
                reply_bulk_write_error(reply_cap, bulk_req.header, libc::EACCES);
            } else {
                reply_bulk_write_request(reply_cap, bulk_req, received, &mut cached_info);
            }
            continue;
        }
        if received != size_of::<CommercialMaxProtocolRequest>() {
            close_unexpected_fd(transferred_fd);
            let _ = writeln!(
                std::io::stderr(),
                "storaged: request rejected stage=request-size received={} expected={} reply_cap={}",
                received,
                size_of::<CommercialMaxProtocolRequest>(),
                reply_cap
            );
            reply_commercial_error(
                reply_cap,
                &CommercialMaxProtocolRequest::default(),
                libc::EINVAL,
            );
            continue;
        }
        // SAFETY: `recv_words` is 8-aligned and `received == size_of::<CommercialMaxProtocolRequest>()`.
        let request = unsafe { &*(recv_words.as_ptr().cast::<CommercialMaxProtocolRequest>()) };
        let exact_sender = request.subject_is_exact_sender(sender_pid, sender_tid);
        let owner_status = if exact_sender {
            rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_VFSD, sender_pid)
        } else {
            -(libc::EACCES as i64)
        };
        if !exact_sender || owner_status < 0 {
            close_unexpected_fd(transferred_fd);
            let _ = writeln!(
                std::io::stderr(),
                "storaged: request rejected stage=sender-authority sender_pid={} sender_tid={} subject_pid={} subject_tid={} exact_sender={} owner_errno={} reply_cap={}",
                sender_pid,
                sender_tid,
                request.header.subject_pid,
                request.header.subject_tid,
                exact_sender,
                owner_status.saturating_neg(),
                reply_cap
            );
            reply_commercial_error(reply_cap, request, libc::EACCES);
            continue;
        }
        if request.header.op == COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE {
            reply_register_write_stage(reply_cap, request, transferred_fd);
            continue;
        }
        if request.header.op == COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE {
            reply_register_read_stage(reply_cap, request, transferred_fd);
            continue;
        }
        if transferred_fd.is_some() {
            close_unexpected_fd(transferred_fd);
            reply_commercial_error(reply_cap, request, libc::EINVAL);
            continue;
        }
        pending_bulk_reply =
            reply_commercial_request(reply_cap, request, &mut bulk_slot, &mut cached_info);
    }
}

fn reply_bulk_write_error(
    reply_cap: u64,
    header: rustos_user_abi::syscall::CommercialMaxProtocolHeader,
    status: i32,
) {
    send_bulk_write_reply(reply_cap, StoragedBulkWriteResponse {
        header,
        status,
        ..StoragedBulkWriteResponse::default()
    });
}

#[derive(Default)]
struct MediaPermit {
    _read: Option<admission::ReadTurn<'static>>,
    _mutation: Option<admission::MutationTurn<'static>>,
}

fn enter_mutation(
    header: &CommercialMaxProtocolHeader,
    end_ns: u64,
) -> Result<admission::MutationTurn<'static>, i32> {
    let deadline = (end_ns != 0).then(|| request_deadline(end_ns)).transpose()?;
    let turn = MEDIA_ADMISSION.mutation(header.storaged_disk(), deadline)?;
    // The receiver authenticated the exact sender before admission. Only a
    // request that parked needs to rebind that authority after the wait.
    if turn.waited
        && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_VFSD, header.subject_pid) < 0
    {
        return Err(libc::EACCES);
    }
    reject_if_late(end_ns)?;
    Ok(turn)
}

fn admit_commercial_media(request: &CommercialMaxProtocolRequest) -> Result<MediaPermit, i32> {
    let permit = match request.header.op {
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ
        | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED => MediaPermit {
            _read: Some(MEDIA_ADMISSION.try_read()?),
            ..MediaPermit::default()
        },
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE
        | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH => {
            // arg3 on legacy inline WRITE is the FUA flags, not a deadline.
            let end_ns = if request.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH {
                request.arg3
            } else {
                0
            };
            MediaPermit {
                _mutation: Some(enter_mutation(&request.header, end_ns)?),
                ..MediaPermit::default()
            }
        }
        // Identity, geometry and lease control never wait for a media turn.
        _ => MediaPermit::default(),
    };
    Ok(permit)
}

fn reply_bulk_write_request(
    reply_cap: u64,
    request: &StoragedBulkWriteRequest,
    received: usize,
    cached_info: &mut Option<(u64, block::BlockInfo)>,
) {
    let mut response = StoragedBulkWriteResponse {
        header: request.header,
        ..StoragedBulkWriteResponse::default()
    };
    let mut execute = || {
        if received < STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES || !request.has_valid_shape() {
            return Err(libc::EINVAL);
        }
        let payload = request.payload_of_request(received).ok_or(libc::EINVAL)?;
        let _turn = enter_mutation(&request.header, request.end_ns)?;
        // A queued request may outlive the provider it originally targeted.
        dvm_e2e_ready_cached(cached_info).and_then(|boot| {
            let info = select_disk(request.header.storaged_disk(), boot)?;
            if request.generation != info.generation {
                return Err(libc::EAGAIN);
            }
            // A write is never started for a requester that stopped waiting.
            reject_if_late(request.end_ns)?;
            response.value0 = request.generation;
            if request.flags == rustos_user_abi::syscall::storage_write_batch::FLAG
                || request.flags == rustos_user_abi::syscall::storage_write_batch::STAGED_FLAG
            {
                write_ordered_group_pipelined(request, info, payload, &mut response.value1)
            } else {
                let fua = u64::from(request.flags) & COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA != 0;
                block::write_with_info(
                    info,
                    request.generation,
                    request.lba,
                    request.block_count,
                    payload,
                    fua,
                    || reject_if_late(request.end_ns),
                )
                .map_err(|failure| {
                    // Error + nonzero count tells vfsd not to replay a write
                    // whose completion was lost after publication.
                    if failure.submitted {
                        response.value1 = request.payload_len as u64;
                    }
                    failure.errno
                })?;
                response.value1 = request.payload_len as u64;
                Ok(())
            }
        })
    };
    response.status = match execute() {
        Ok(()) => {
            note_dvm_request_ready();
            0
        }
        Err(errno) => {
            if errno != libc::EINVAL {
                log_dvm_request_rejection("dispatch", request.header.op, errno);
            }
            errno
        }
    };
    send_bulk_write_reply(reply_cap, response);
}

fn send_bulk_write_reply(reply_cap: u64, mut response: StoragedBulkWriteResponse) {
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const StoragedBulkWriteResponse) as u64,
        size_of::<StoragedBulkWriteResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: bulk write reply failed errno={}",
            -reply
        );
    }
}

fn validate_ordered_group_geometry(info: block::BlockInfo) -> Result<u64, i32> {
    if info.flags & rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
        return Err(libc::EROFS);
    }
    let sectors_per_block = u64::from(info.logical_block_size / 512);
    if sectors_per_block == 0 || !info.capacity_sectors.is_multiple_of(sectors_per_block) {
        return Err(libc::EINVAL);
    }
    Ok(info.capacity_sectors / sectors_per_block)
}

fn parse_ordered_group<'a>(
    request: &StoragedBulkWriteRequest,
    info: block::BlockInfo,
    payload: &'a [u8],
) -> Result<impl Iterator<Item = rustos_user_abi::syscall::storage_write_batch::Run<'a>>, i32> {
    let total_blocks = validate_ordered_group_geometry(info)?;
    rustos_user_abi::syscall::storage_write_batch::parse(
        payload,
        request.block_count,
        info.logical_block_size as usize,
        total_blocks,
    )
    .ok_or(libc::EINVAL)
}

fn write_ordered_group_pipelined(
    request: &StoragedBulkWriteRequest,
    info: block::BlockInfo,
    payload: &[u8],
    completed: &mut u64,
) -> Result<(), i32> {
    use rustos_user_abi::syscall::storage_write_batch::{self, Run};
    if request.flags == storage_write_batch::STAGED_FLAG {
        let total_blocks = validate_ordered_group_geometry(info)?;
        let stage = WRITE_STAGE
            .read()
            .ok()
            .and_then(|guard| guard.clone())
            .ok_or(libc::EAGAIN)?;
        let claim = stage.claim(request.header.subject_pid, request.lba)?;
        let parsed = storage_write_batch::parse_staged(
            payload,
            claim.as_slice(),
            request.block_count,
            info.logical_block_size as usize,
            total_blocks,
        )
        .ok_or(libc::EINVAL)?;
        let mut runs = [Run { lba: 0, blocks: 0, bytes: &[] }; storage_write_batch::MAX_RUNS];
        let mut count = 0;
        for run in parsed {
            runs[count] = run;
            count += 1;
        }
        return block::write_group_pipelined(
            info,
            request.generation,
            &runs[..count],
            completed,
            || reject_if_late(request.end_ns).is_err(),
        );
    }
    let parsed = parse_ordered_group(request, info, payload)?;
    let mut runs = [Run { lba: 0, blocks: 0, bytes: &[] }; storage_write_batch::MAX_RUNS];
    let mut count = 0;
    for run in parsed {
        runs[count] = run;
        count += 1;
    }
    block::write_group_pipelined(info, request.generation, &runs[..count], completed, || {
        reject_if_late(request.end_ns).is_err()
    })
}

fn reply_commercial_error(reply_cap: u64, request: &CommercialMaxProtocolRequest, status: i32) {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        status,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: reply failed op={} reply_cap={} errno={}",
            request.header.op,
            reply_cap,
            -reply
        );
    }
}

fn reply_commercial_request(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    bulk_slot: &mut BulkReplySlot,
    cached_info: &mut Option<(u64, block::BlockInfo)>,
) -> Option<(u64, usize)> {
    if request.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK {
        return reply_bulk_read(reply_cap, request, bulk_slot, cached_info);
    }
    if request.header.op == COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH {
        reply_readiness_watch(reply_cap, request);
        return None;
    }
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = match validate_commercial_request(request) {
        Err(errno) => {
            let _ = writeln!(
                std::io::stderr(),
                "storaged: request rejected stage=envelope op={} errno={errno}",
                request.header.op
            );
            errno
        }
        Ok(()) => match admit_commercial_media(request).and_then(|_permit| {
            dvm_e2e_ready_cached(cached_info)
                .and_then(|info| dispatch_commercial(request, &mut response, info))
        }) {
            Ok(()) => {
                note_dvm_request_ready();
                0
            }
            Err(errno) => {
                log_dvm_request_rejection("dispatch", request.header.op, errno);
                errno
            }
        },
    };
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(std::io::stderr(), "storaged: reply failed errno={}", -reply);
    }
    if request.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED
        && block::needs_read_ahead_top_up()
    {
        // Refill read-ahead after replying so submits overlap vfsd's copy and next IPC.
        block::service_read_ahead();
    }
    None
}

struct OwnedTransferFd(i32);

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

fn validate_register_write_stage_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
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

fn admit_write_stage(
    request: &CommercialMaxProtocolRequest,
    transferred_fd: Option<i32>,
) -> Result<(u64, usize), i32> {
    let owned_fd = transferred_fd.filter(|&fd| fd >= 0).map(OwnedTransferFd);
    validate_register_write_stage_request(request)?;
    let fd = owned_fd.as_ref().ok_or(libc::EINVAL)?.0;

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
fn reply_register_write_stage(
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

fn validate_register_read_stage_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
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

fn admit_read_stage(
    request: &CommercialMaxProtocolRequest,
    transferred_fd: Option<i32>,
) -> Result<(u64, usize), i32> {
    let owned_fd = transferred_fd.filter(|&fd| fd >= 0).map(OwnedTransferFd);
    validate_register_read_stage_request(request)?;
    let fd = owned_fd.as_ref().ok_or(libc::EINVAL)?.0;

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
fn reply_register_read_stage(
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

/// Enrol vfsd's notify endpoint and return the proof sampled with the
/// enrolment. Valid while storage is unready: the watch exists to learn when it
/// becomes ready. The sender was already authenticated as vfsd's exact owner.
fn reply_readiness_watch(reply_cap: u64, request: &CommercialMaxProtocolRequest) {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let shaped = request.has_valid_envelope()
        && request.header.protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
        && request.path_len == 0
        && request.payload_len == 0
        && request.arg0 != 0
        && request.arg1 == 0
        && request.arg2 == 0
        && request.arg3 == 0;
    if shaped {
        let proof = readiness_subscription::enrol(request.arg0);
        response.value0 = proof.generation;
        response.value1 = proof.sequence;
    } else {
        response.status = libc::EINVAL;
    }
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(std::io::stderr(), "storaged: readiness watch reply failed errno={}", -reply);
    }
}

/// The instant a read for a requester that stops waiting at `end_ns` must
/// finish by. `ETIMEDOUT` when that instant has already passed, so an abandoned
/// request costs no device work.
fn request_deadline(end_ns: u64) -> Result<Instant, i32> {
    if end_ns == 0 {
        // No end supplied: the class ceiling, with no clock read.
        return Ok(Instant::now() + read_engine::COMPLETION_TIMEOUT);
    }
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    let ceiling_ns = read_engine::COMPLETION_TIMEOUT.as_nanos() as u64;
    let budget_ns = rustos_user_abi::timeouts::callee_budget_ns(now_ns, end_ns, ceiling_ns)
        .ok_or(libc::ETIMEDOUT)?;
    Ok(Instant::now() + Duration::from_nanos(budget_ns))
}

/// `ETIMEDOUT` when the requester that stamped `end_ns` has already stopped
/// waiting (0 supplies none). No device work is started for an abandoned request.
fn reject_if_late(end_ns: u64) -> Result<(), i32> {
    if end_ns != 0 && rustos_svc_runtime::syscall::monotonic_nanos() >= end_ns {
        Err(libc::ETIMEDOUT)
    } else {
        Ok(())
    }
}

fn reply_bulk_read(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    slot: &mut BulkReplySlot,
    cached_info: &mut Option<(u64, block::BlockInfo)>,
) -> Option<(u64, usize)> {
    let response = &mut *slot.response;
    response.header = request.header;
    response.status = 0;
    response.payload_len = 0;
    response.generation = request.arg0;
    response.lba = request.arg1;
    response.block_count = request.arg2;
    response.reserved0 = 0;

    let status = match validate_commercial_request(request) {
        Err(errno) => {
            let _ = writeln!(
                std::io::stderr(),
                "storaged: request rejected stage=envelope op={} errno={errno}",
                request.header.op
            );
            errno
        }
        Ok(()) => match MEDIA_ADMISSION.try_read().and_then(|_turn| {
            let boot = dvm_e2e_ready_cached(cached_info)?;
            let info = select_disk(request.header.storaged_disk(), boot)?;
            require_request_generation(request, info)?;
            // The requester stops waiting at `arg3`; work for nobody is not
            // started, and a started read is bounded by that end.
            let deadline = request_deadline(request.arg3)?;
            block::read_into_with_info(
                info,
                request.arg0,
                request.arg1,
                request.arg2,
                &mut response.payload,
                deadline,
            )
        }) {
            Ok(written) => {
                response.payload_len = written as u32;
                note_dvm_request_ready();
                0
            }
            Err(errno) => {
                log_dvm_request_rejection("dispatch", request.header.op, errno);
                errno
            }
        },
    };
    response.status = status;
    // Header plus exactly the bytes read; an error reply is the header alone.
    // The slot's stale bytes past `payload_len` are never sent.
    let reply_len = response.reply_len().unwrap_or_else(|| {
        // Unreachable: the engine bounds `written` by the payload capacity.
        response.payload_len = 0;
        response.status = libc::EIO;
        STORAGED_BULK_READ_RESPONSE_HEADER_BYTES
    });
    if !block::needs_read_ahead_top_up() {
        // Fast path: fuse this reply with the next receive in one
        // `SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER` syscall.
        return Some((reply_cap, reply_len));
    }
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (response as *const StoragedBulkReadResponse) as u64,
        reply_len as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: bulk reply failed errno={}",
            -reply
        );
    }
    // Stream read-ahead runs after the reply so its submit syscalls overlap the
    // requester's work on its next request.
    block::service_read_ahead();
    None
}

fn dispatch_commercial(
    request: &CommercialMaxProtocolRequest,
    response: &mut CommercialMaxProtocolResponse,
    boot: block::BlockInfo,
) -> Result<(), i32> {
    let disk = request.header.storaged_disk();
    let info = if rustos_user_abi::syscall::storaged_op_selects_disk(
        request.header.protocol,
        request.header.op,
    ) {
        select_disk(disk, boot)?
    } else {
        boot
    };
    match request.header.op {
        COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY | COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN => {
            let descriptors = list_descriptors(info)?;
            response.value0 = descriptors.len() as u64;
            fill_storage_descriptors(&descriptors, request.header.op, response);
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT
        | COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA => {
            let descriptor = selected_root_descriptor(info)?;
            response.value0 = descriptor.id as u64;
            response.descriptor_count = 1;
            response.descriptors[0] = storage_descriptor(&descriptor, request.header.op);
            response.capability = storage_capability(&descriptor);
            response.payload_len = write_payload_struct(&descriptor, &mut response.payload);
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO => {
            reject_if_late(request.arg3)?;
            if request.arg0 != 0 {
                if disk != 0 {
                    // Only the boot disk has a clean-cache proof.
                    return Err(libc::EINVAL);
                }
                // Cache revalidation is not a mount lookup. A proof cached
                // by a receive thread cannot authorize a hit after transport
                // withdrawal or quarantine, even before the watcher reacts.
                let proof_seq = PROVEN.proof_sequence();
                check_cache_read_proof(request, info, block::info)?;
                if !PROVEN.proof_holds(proof_seq, info.generation) {
                    return Err(libc::EAGAIN);
                }
                reject_if_late(request.arg3)?;
                // Same-generation reproof must not revive the old clean cache.
                response.value1 = proof_seq;
            } else {
                response.value1 = info.capacity_sectors;
            }
            response.value0 = info.generation;
            let wire = DvmBlockInfoWire {
                generation: info.generation,
                capacity_sectors: info.capacity_sectors,
                features: info.features,
                logical_block_size: info.logical_block_size,
                physical_block_size: info.physical_block_size,
                flags: info.flags,
                disk_count: info.disk_count,
            };
            response.payload_len = write_payload_struct(&wire, &mut response.payload);
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ => {
            require_request_generation(request, info)?;
            let written = block::read_into_with_info(
                info,
                request.arg0,
                request.arg1,
                request.arg2,
                &mut response.payload,
                Instant::now() + read_engine::COMPLETION_TIMEOUT,
            )?;
            response.value0 = request.arg0;
            response.value1 = written as u64;
            response.payload_len = written as u32;
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED => {
            if disk != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            require_request_generation(request, info)?;
            let deadline = request_deadline(request.arg3)?;
            let stage_gen = u64::from_le_bytes(request.payload[0..8].try_into().unwrap());
            let stage_offset =
                usize::try_from(u64::from_le_bytes(request.payload[8..16].try_into().unwrap()))
                    .map_err(|_| libc::EINVAL)?;
            let byte_len = request
                .arg2
                .checked_mul(info.logical_block_size as u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(libc::EINVAL)?;
            let stage = READ_STAGE
                .read()
                .ok()
                .and_then(|guard| guard.clone())
                .ok_or(libc::EAGAIN)?;
            if stage.generation != stage_gen {
                return Err(libc::EAGAIN);
            }
            let mut slot_guard = stage.try_claim_slot(stage_offset, byte_len)?;
            let written = block::read_into_with_info(
                info,
                request.arg0,
                request.arg1,
                request.arg2,
                slot_guard.as_mut_slice(),
                deadline,
            )?;
            core::sync::atomic::fence(Ordering::Release);
            response.value0 = request.arg0;
            response.value1 = written as u64;
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE => {
            require_request_generation(request, info)?;
            if info.flags & rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
                return Err(libc::EROFS);
            }
            let payload = request
                .payload
                .get(..request.payload_len as usize)
                .ok_or(libc::EINVAL)?;
            let fua = request.arg3 & COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA != 0;
            block::write_with_info(info, request.arg0, request.arg1, request.arg2, payload, fua, || Ok(()))
                .map_err(|failure| failure.errno)?;
            response.value0 = request.arg0;
            response.value1 = request.payload_len as u64;
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH => {
            require_request_generation(request, info)?;
            let deadline = request_deadline(request.arg3)?;
            block::flush_with_info_before(info, request.arg0, deadline)?;
            response.value0 = request.arg0;
            Ok(())
        }
        _ => Err(libc::EINVAL),
    }
}

fn check_cache_read_proof(
    request: &CommercialMaxProtocolRequest,
    proven: block::BlockInfo,
    live: impl FnOnce() -> Result<block::BlockInfo, i32>,
) -> Result<(), i32> {
    require_request_generation(request, proven)?;
    if live()? != proven {
        return Err(libc::EAGAIN);
    }
    Ok(())
}

fn require_request_generation(
    request: &CommercialMaxProtocolRequest,
    info: block::BlockInfo,
) -> Result<(), i32> {
    if request.arg0 == info.generation {
        Ok(())
    } else {
        Err(libc::EAGAIN)
    }
}

fn selected_root_descriptor(info: block::BlockInfo) -> Result<StorageBlockDescriptorWire, i32> {
    list_descriptors(info).map(|[descriptor]| descriptor)
}

fn list_descriptors(info: block::BlockInfo) -> Result<[StorageBlockDescriptorWire; 1], i32> {
    let sectors_per_block = u64::from(info.logical_block_size / 512);
    if sectors_per_block == 0 || !info.capacity_sectors.is_multiple_of(sectors_per_block) {
        return Err(libc::EIO);
    }
    let path = b"/dev/dvm-block0";
    let mut descriptor = StorageBlockDescriptorWire {
        id: 1,
        transport: STORAGE_TRANSPORT_DVM_BLOCK,
        flags: if info.flags & rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
            STORAGE_FLAG_READONLY
        } else {
            0
        },
        logical_block_size: info.logical_block_size,
        start_block: 0,
        block_count: info.capacity_sectors / sectors_per_block,
        path_len: path.len() as u32,
        reserved0: 0,
        ..StorageBlockDescriptorWire::default()
    };
    descriptor.path[..path.len()].copy_from_slice(path);
    Ok([descriptor])
}

fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_STORAGED
    {
        return Err(libc::EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY
        | COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN
        | COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT
        | COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 == 0
                && request.arg1 == 0
                && request.arg2 == 0
                && request.arg3 == 0 =>
        {
            Ok(())
        }
        // INFO arg0=0 discovers a mount; nonzero revalidates that exact
        // live generation. arg3 is the requester's existing deadline.
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg1 == 0
                && request.arg2 == 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg2 != 0
                && request.arg3 == 0 =>
        {
            Ok(())
        }
        // `arg3` is the `CLOCK_MONOTONIC` instant at which the requester stops
        // waiting, or 0 for a requester that supplies none.
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg2 != 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED
            if request.path_len == 0
                && request.payload_len == 16
                && request.arg0 != 0
                && request.arg2 != 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE
            if request.path_len == 0
                && request.payload_len != 0
                && request.arg0 != 0
                && request.arg2 != 0
                && request.arg3 & !COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA == 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg1 == 0
                && request.arg2 == 0 =>
        {
            Ok(())
        }
        _ => Err(libc::EINVAL),
    }
}

fn fill_storage_descriptors(
    descriptors: &[StorageBlockDescriptorWire],
    op: u16,
    response: &mut CommercialMaxProtocolResponse,
) {
    let count = descriptors
        .len()
        .min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    for (index, descriptor) in descriptors.iter().take(count).enumerate() {
        response.descriptors[index] = storage_descriptor(descriptor, op);
    }
}

fn storage_descriptor(
    descriptor: &StorageBlockDescriptorWire,
    op: u16,
) -> CommercialMaxProtocolDescriptorWire {
    let mut wire = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_STORAGED,
        op,
        flags: descriptor.flags,
        service_id: descriptor.id as u64,
        value0: descriptor.block_count,
        value1: descriptor.start_block,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    let name_len = (descriptor.path_len as usize)
        .min(descriptor.path.len())
        .min(wire.name.len());
    wire.name_len = name_len as u16;
    wire.name[..name_len].copy_from_slice(&descriptor.path[..name_len]);
    wire
}

fn storage_capability(descriptor: &StorageBlockDescriptorWire) -> CommercialMaxCapabilityLeaseWire {
    let mut wire = CommercialMaxCapabilityLeaseWire {
        lease_id: descriptor.id as u64,
        service_id: IPC_SERVICE_STORAGED,
        generation: descriptor.id as u64,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    let label_len = (descriptor.path_len as usize)
        .min(descriptor.path.len())
        .min(wire.label.len());
    wire.label_len = label_len as u16;
    wire.label[..label_len].copy_from_slice(&descriptor.path[..label_len]);
    wire
}

fn write_payload_struct<T>(value: &T, dest: &mut [u8]) -> u32 {
    let bytes = unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    let count = bytes.len().min(dest.len());
    dest[..count].copy_from_slice(&bytes[..count]);
    count as u32
}

fn syscall3(number: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    unsafe { rustos_svc_runtime::syscall::syscall3(number, arg0, arg1, arg2) }
}

fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proven_block::e2e_generation_matches;

    fn request(op: u16) -> CommercialMaxProtocolRequest {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_STORAGED;
        request.header.op = op;
        request
    }

    #[test]
    fn commercial_storage_operations_reject_unconsumed_fields() {
        let mut inventory = request(COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY);
        assert_eq!(validate_commercial_request(&inventory), Ok(()));
        inventory.path_len = 1;
        inventory.path[0] = b'x';
        assert_eq!(validate_commercial_request(&inventory), Err(libc::EINVAL));

        let mut info = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO);
        info.arg0 = 1;
        assert_eq!(validate_commercial_request(&info), Ok(()));
        info.arg1 = 1;
        assert_eq!(validate_commercial_request(&info), Err(libc::EINVAL));

        let mut bulk = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
        bulk.arg0 = 7;
        bulk.arg1 = 11;
        bulk.arg2 = 15;
        assert_eq!(validate_commercial_request(&bulk), Ok(()));
        bulk.payload_len = 1;
        assert_eq!(validate_commercial_request(&bulk), Err(libc::EINVAL));
    }

    #[test]
    fn read_cache_proof_requires_current_unquarantined_geometry() {
        let mut guard = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO);
        guard.arg0 = 7;
        let info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7, capacity_sectors: 1024, logical_block_size: 512,
            physical_block_size: 512, features: 0, flags: 0,
        };
        assert_eq!(check_cache_read_proof(&guard, info, || Ok(info)), Ok(()));
        assert_eq!(check_cache_read_proof(&guard, info, || Err(libc::EIO)), Err(libc::EIO));
        assert_eq!(check_cache_read_proof(&guard, info, || Ok(block::BlockInfo { generation: 8, ..info })), Err(libc::EAGAIN));
        assert_eq!(check_cache_read_proof(&guard, info, || Ok(block::BlockInfo { capacity_sectors: 512, ..info })), Err(libc::EAGAIN));
        guard.arg0 = 8;
        assert_eq!(check_cache_read_proof(&guard, info, || panic!("stale guard must not query live state")), Err(libc::EAGAIN));
    }

    // Exercise the real wire parser against a recording writer. Production
    // fan-out and ticket retirement instead belong to block::write_group_pipelined.
    fn write_ordered_group_fixture(
        request: &StoragedBulkWriteRequest,
        info: block::BlockInfo,
        payload: &[u8],
        completed: &mut u64,
        mut write: impl FnMut(rustos_user_abi::syscall::storage_write_batch::Run<'_>) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let runs = parse_ordered_group(request, info, payload)?;
        for run in runs {
            reject_if_late(request.end_ns)?;
            write(run)?;
            *completed += 1;
        }
        Ok(())
    }

    #[test]
    fn grouped_write_validates_the_whole_plan_and_confirms_only_the_prefix() {
        use rustos_user_abi::syscall::storage_write_batch;
        let mut request = StoragedBulkWriteRequest::default();
        request.generation = 8;
        request.block_count = 3;
        request.flags = storage_write_batch::FLAG;
        let mut data = Vec::new();
        for lba in [2, 4, 6] {
            data.extend_from_slice(&storage_write_batch::header(lba, 1));
            data.extend_from_slice(&[lba as u8; 512]);
        }
        request.payload_len = data.len() as u32;
        assert!(request.has_valid_shape());
        let info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 8, capacity_sectors: 8, logical_block_size: 512,
            physical_block_size: 512, features: 0, flags: 0,
        };
        let mut completed = 0;
        let mut touched = Vec::new();
        assert_eq!(write_ordered_group_fixture(&request, info, &data, &mut completed, |run| {
            touched.push(run.lba);
            if run.lba == 4 { Err(libc::EIO) } else { Ok(()) }
        }), Err(libc::EIO));
        assert_eq!(completed, 1);
        assert_eq!(touched, [2, 4]);
        let mut rejected = 0;
        assert_eq!(write_ordered_group_fixture(&request, info, &data[..data.len() - 1], &mut rejected, |_| {
            panic!("a malformed third run must refuse before the first write")
        }), Err(libc::EINVAL));
        assert_eq!(rejected, 0);
    }

    #[test]
    fn bulk_read_reuses_read_authority_instead_of_minting_a_new_right() {
        // Authority is the service's single typed capability; an op carries no
        // right of its own. The bulk variant is therefore the same request
        // class as a plain read: identical admission and refusal, except that
        // `arg3` is the requester's end instant on the bulk form and must stay
        // zero on the plain form.
        for (arg0, arg2, payload_len) in [(7, 15, 0), (0, 15, 0), (7, 0, 0), (7, 15, 1)] {
            let shape = |op| {
                let mut r = request(op);
                r.arg0 = arg0;
                r.arg1 = 11;
                r.arg2 = arg2;
                r.payload_len = payload_len;
                validate_commercial_request(&r)
            };
            assert_eq!(
                shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK),
                shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ)
            );
        }
    }

    #[test]
    fn info_and_flush_carry_a_requester_end_and_late_requests_are_refused() {
        let shape = |op, arg0, arg3| {
            let mut r = request(op);
            r.arg0 = arg0;
            r.arg3 = arg3;
            validate_commercial_request(&r)
        };
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO, 0, 0), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO, 0, 123_456), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH, 7, 123_456), Ok(()));
        assert_eq!(reject_if_late(0), Ok(()), "no end supplied is not late");
        assert_eq!(
            reject_if_late(rustos_svc_runtime::syscall::monotonic_nanos()),
            Err(libc::ETIMEDOUT),
            "an end that has passed refuses before any device work"
        );
        assert_eq!(
            reject_if_late(rustos_svc_runtime::syscall::monotonic_nanos() + 60_000_000_000),
            Ok(())
        );
    }

    #[test]
    fn only_the_bulk_read_carries_a_requester_end_in_arg3() {
        let shape = |op, arg3| {
            let mut r = request(op);
            r.arg0 = 7;
            r.arg1 = 11;
            r.arg2 = 15;
            r.arg3 = arg3;
            validate_commercial_request(&r)
        };
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK, 0), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK, 123_456), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ, 0), Ok(()));
        assert_eq!(
            shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ, 1),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn a_request_without_an_end_gets_the_ceiling_and_never_reads_the_clock() {
        let deadline = request_deadline(0).expect("no end is admitted");
        let budget = deadline.saturating_duration_since(Instant::now());
        assert!(budget <= read_engine::COMPLETION_TIMEOUT);
        assert!(budget > read_engine::COMPLETION_TIMEOUT / 2);
    }

    #[test]
    fn dvm_block_e2e_marker_names_the_complete_authority_path() {
        assert_eq!(
            dvm_block_e2e_marker(7),
            "storaged: dvm-block e2e media barrier completed generation=7 \
             path=vfs-policy->block-broker->shared-ring->linux-dvm->media-barrier"
        );
    }

    #[test]
    fn storage_requests_require_the_exact_proven_generation() {
        assert!(e2e_generation_matches(7, 7));
        assert!(!e2e_generation_matches(0, 7));
        assert!(!e2e_generation_matches(7, 8));
    }

    fn block_info_sample() -> block::BlockInfo {
        block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 11,
            capacity_sectors: 4096,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        }
    }

    #[test]
    fn readiness_failure_invalidates_local_and_published_proof() {
        let published = proven_block::ProvenCell::<block::BlockInfo>::new();
        published.publish(block::BlockInfo { generation: 7, ..block_info_sample() });
        assert_eq!(published.ready_generation(), 7);
        let mut proven = 7;
        invalidate_dvm_readiness(&published, &mut proven);
        assert_eq!(published.ready_generation(), 0);
        // The next observation of generation 7 must take the barrier branch.
        assert_ne!(proven, 7);
    }

    #[test]
    fn stale_io_generation_is_rejected_before_a_dvm_submission() {
        let mut read = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ);
        read.arg0 = 7;
        let live = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 8,
            capacity_sectors: 1024,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };
        assert_eq!(require_request_generation(&read, live), Err(libc::EAGAIN));
        read.arg0 = live.generation;
        assert_eq!(require_request_generation(&read, live), Ok(()));
    }

    #[test]
    fn only_expected_readiness_absence_is_rate_limited() {
        assert!(transient_dvm_not_ready(libc::EAGAIN));
        assert!(transient_dvm_not_ready(libc::ENODEV));
        assert!(transient_dvm_not_ready(libc::ENOSYS));
        assert!(!transient_dvm_not_ready(libc::EIO));
        assert!(!transient_dvm_not_ready(libc::EACCES));
        assert_ne!(readiness_errno_witness(libc::ENODEV), 0);
        assert_eq!(
            readiness_errno_witness(libc::ENODEV),
            readiness_errno_witness(libc::ENODEV)
        );
        assert_ne!(
            readiness_errno_witness(libc::ENODEV),
            readiness_errno_witness(libc::EIO)
        );
    }

    #[test]
    fn commercial_controls_need_no_media_turn_under_saturation() {
        // The real request classifier used by the receive/reply thread must
        // not compete for saturated read or mutation execution permits.
        let reads: Vec<_> = (0..admission::READ_LIMIT)
            .map(|_| MEDIA_ADMISSION.try_read().unwrap())
            .collect();
        let mut write = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        write.arg0 = 21;
        write.arg1 = 1024;
        write.arg2 = 1;
        write.payload_len = 512;
        validate_commercial_request(&write).unwrap();
        let first = admit_commercial_media(&write).unwrap();
        // Another partition/LBA and even a different requested generation
        // must not bypass the write; a flush on a different disk can run.
        write.arg0 = 22;
        write.arg1 += write.arg2; // adjacent non-overlapping LBA, same ordering domain
        assert!(matches!(admit_commercial_media(&write), Err(libc::EAGAIN)));
        let mut flush = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH);
        flush.header.set_storaged_disk(1);
        flush.arg0 = 21;
        validate_commercial_request(&flush).unwrap();
        let second = admit_commercial_media(&flush).unwrap();
        let mut bulk = StoragedBulkWriteRequest::default();
        bulk.header.set_storaged_disk(1);
        bulk.generation = 21;
        bulk.block_count = 1;
        bulk.payload_len = 512;
        assert!(bulk.has_valid_shape());
        assert!(matches!(enter_mutation(&bulk.header, bulk.end_ns), Err(libc::EAGAIN)));
        let third = MEDIA_ADMISSION.mutation(2, None).unwrap();
        let fourth = MEDIA_ADMISSION.mutation(3, None).unwrap();
        for op in [
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO,
            COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY,
            COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN,
            COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT,
            COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA,
            COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH,
            COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE,
            COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE,
        ] {
            assert!(admit_commercial_media(&request(op)).is_ok());
        }
        for op in [
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH,
        ] {
            assert!(matches!(admit_commercial_media(&request(op)), Err(libc::EAGAIN)));
        }
        drop(reads);
        drop((first, second, third, fourth));
        let mut fua = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        fua.arg3 = COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA;
        assert!(admit_commercial_media(&fua).is_ok(), "FUA is not a deadline");
    }

    #[test]
    fn read_stage_slots_enforce_disjoint_bounds_and_exclusive_claims() {
        let mut backing = vec![0_u8; STORAGED_READ_STAGE_BYTES];
        let mapping = ReadStageMapping {
            base: backing.as_mut_ptr(),
            len: backing.len(),
            generation: 1,
            slot_busy: [const { AtomicBool::new(false) }; STORAGED_READ_STAGE_SLOTS],
        };
        assert_eq!(
            mapping.try_claim_slot(0, 0).err(),
            Some(libc::EINVAL),
            "zero-length staged read must be rejected"
        );
        assert_eq!(
            mapping.try_claim_slot(4096, 4096).err(),
            Some(libc::EINVAL),
            "unaligned slot offset must be rejected"
        );
        assert_eq!(
            mapping
                .try_claim_slot(0, STORAGED_READ_STAGE_SLOT_BYTES + 1)
                .err(),
            Some(libc::EINVAL),
            "read crossing slot boundary must be rejected"
        );
        assert_eq!(
            mapping.try_claim_slot(STORAGED_READ_STAGE_BYTES, 4096).err(),
            Some(libc::EINVAL),
            "out-of-range slot index must be rejected"
        );

        let mut s0 = mapping
            .try_claim_slot(0, STORAGED_READ_STAGE_SLOT_BYTES)
            .expect("slot 0 claimed");
        assert_eq!(
            mapping.try_claim_slot(0, 4096).err(),
            Some(libc::EBUSY),
            "double claim of slot 0 must fail with EBUSY"
        );
        let mut s1 = mapping
            .try_claim_slot(STORAGED_READ_STAGE_SLOT_BYTES, STORAGED_READ_STAGE_SLOT_BYTES)
            .expect("slot 1 claimed concurrently with slot 0");
        s0.as_mut_slice()[0] = 0xAA;
        s1.as_mut_slice()[0] = 0x55;
        drop(s0);
        let s0_again = mapping
            .try_claim_slot(0, 4096)
            .expect("slot 0 reusable after drop");
        drop(s0_again);
        drop(s1);
        // Prevent Drop from calling munmap on the Vec-backed test buffer.
        let mut mapping = mapping;
        mapping.base = std::ptr::null_mut();
        assert_eq!(backing[0], 0xAA);
        assert_eq!(backing[STORAGED_READ_STAGE_SLOT_BYTES], 0x55);
    }

    #[test]
    fn read_only_device_rejects_write_dispatch_with_erofs_and_marks_descriptor_readonly() {
        let ro_info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7,
            capacity_sectors: 1024,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY,
        };

        let descriptors = list_descriptors(ro_info).expect("ro descriptors");
        assert_eq!(descriptors.len(), 1);
        assert_ne!(descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let root = selected_root_descriptor(ro_info).expect("ro root descriptor");
        assert_ne!(root.flags & STORAGE_FLAG_READONLY, 0);

        let mut inv_resp = CommercialMaxProtocolResponse::default();
        dispatch_commercial(
            &request(COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY),
            &mut inv_resp,
            ro_info,
        )
        .expect("inventory succeeds on ro device");
        assert_eq!(inv_resp.descriptor_count, 1);
        assert_ne!(inv_resp.descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let mut write_req = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        write_req.arg0 = ro_info.generation;
        write_req.arg1 = 0;
        write_req.arg2 = 1;
        write_req.payload_len = 512;
        assert_eq!(validate_commercial_request(&write_req), Ok(()));

        let mut write_resp = CommercialMaxProtocolResponse::default();
        assert_eq!(
            dispatch_commercial(&write_req, &mut write_resp, ro_info),
            Err(libc::EROFS)
        );
    }

    #[test]
    fn proven_block_info_cache_tracks_sequence_and_invalidates_cleanly() {
        let sample = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 11,
            capacity_sectors: 4096,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };
        PROVEN.publish(sample);

        let mut cache = None;
        assert_eq!(dvm_e2e_ready_cached(&mut cache), Ok(sample));
        assert!(cache.is_some());
        // Second call serves directly from the thread-local cache.
        assert_eq!(dvm_e2e_ready_cached(&mut cache), Ok(sample));

        let mut proven = sample.generation;
        invalidate_dvm_readiness(&PROVEN, &mut proven);
        assert_eq!(proven, 0);
        // After invalidation the stale local cache entry must never be returned.
        let seq1 = PROVEN.proof_sequence();
        assert_ne!(cache.unwrap().0, seq1);
        assert_eq!(PROVEN.ready_generation(), 0);
    }

    #[test]
    fn writable_device_omits_readonly_flag_and_permits_write_validation() {
        let rw_info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7,
            capacity_sectors: 1024,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };

        let descriptors = list_descriptors(rw_info).expect("rw descriptors");
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let root = selected_root_descriptor(rw_info).expect("rw root descriptor");
        assert_eq!(root.flags & STORAGE_FLAG_READONLY, 0);

        let mut root_resp = CommercialMaxProtocolResponse::default();
        dispatch_commercial(
            &request(COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT),
            &mut root_resp,
            rw_info,
        )
        .expect("root select succeeds on rw device");
        assert_eq!(root_resp.descriptor_count, 1);
        assert_eq!(root_resp.descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let mut write_req = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        write_req.arg0 = rw_info.generation;
        write_req.arg1 = 0;
        write_req.arg2 = 2;
        write_req.arg3 = COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA;
        write_req.payload_len = 1024;
        assert_eq!(validate_commercial_request(&write_req), Ok(()));
    }

    #[test]
    fn write_stage_registration_validates_request_and_memfd_seals() {
        let mut req = request(COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE);
        req.arg0 = STORAGED_WRITE_STAGE_BYTES as u64;
        assert_eq!(validate_register_write_stage_request(&req), Ok(()));
        req.arg0 = 4096;
        assert_eq!(validate_register_write_stage_request(&req), Err(libc::EINVAL));
        req.arg0 = STORAGED_WRITE_STAGE_BYTES as u64;
        req.arg1 = 1;
        assert_eq!(validate_register_write_stage_request(&req), Err(libc::EINVAL));

        // Create a real Linux memfd without shrink+grow seals -> rejected (and closed cleanly).
        let unsealed = unsafe {
            libc::memfd_create(
                b"test-unsealed\0".as_ptr().cast(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(unsealed >= 0);
        assert_eq!(unsafe { libc::ftruncate(unsealed, STORAGED_WRITE_STAGE_BYTES as i64) }, 0);
        req.arg1 = 0;
        assert_eq!(admit_write_stage(&req, Some(unsealed)), Err(libc::EINVAL));

        // Properly size-sealed memfd succeeds and installs WRITE_STAGE.
        let sealed = unsafe {
            libc::memfd_create(
                b"test-sealed\0".as_ptr().cast(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(sealed >= 0);
        assert_eq!(unsafe { libc::ftruncate(sealed, STORAGED_WRITE_STAGE_BYTES as i64) }, 0);
        assert_eq!(
            unsafe { libc::fcntl(sealed, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL) },
            0
        );
        let (gen, size) = admit_write_stage(&req, Some(sealed)).expect("admit sealed stage");
        assert!(gen > 0);
        assert_eq!(size, STORAGED_WRITE_STAGE_BYTES);
        let stage = WRITE_STAGE.read().unwrap().clone().unwrap();
        let pid = req.header.subject_pid;
        assert!(matches!(stage.claim(pid + 1, gen), Err(libc::EAGAIN)));
        assert!(matches!(stage.claim(pid, gen + 1), Err(libc::EAGAIN)));
        let claim = stage.claim(pid, gen).unwrap();
        assert!(matches!(stage.claim(pid, gen), Err(libc::EBUSY)));
        // Replacing the registration never waits on an old disk's I/O or
        // unmaps the data still borrowed by that receiver.
        *WRITE_STAGE.try_write().unwrap() = None;
        assert_eq!(claim.as_slice()[size - 1], 0);
        drop(claim);
        assert!(stage.claim(pid, gen).is_ok());
    }
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
