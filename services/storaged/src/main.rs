//! Storage policy service, DVM block readiness owner, and IPC server entry.
//!
//! - **Owner:** `storaged` owns storage request policy, generation-proven DVM
//!   block access, sealed staging buffers, and bulk/commercial-max IPC dispatch.
//! - **Boundary:** Client IPC requests, transferred stage fds, and DVM block
//!   completions are untrusted until validated against live proven generation.
//! - **Lifecycle:** Create bounded IPC endpoint, start health and readiness
//!   workers, serve requests, and fail closed on endpoint creation/loss errors.
//! - **Concurrency:** Independent health and readiness workers; serve threads
//!   share lock-free `PROVEN` snapshots and bounded `MEDIA_ADMISSION` permits.
//! - **Failure:** Invalid requests, stale generations, and unsealed buffers are
//!   rejected with explicit errnos; endpoint failures terminate cleanly.
//! - **Forbidden:** No cross-generation cache reuse, no unsealed staging map,
//!   and no panicking payload parse.
//! - **Evidence:** `dvm-volume-io`, `dvm-read-cache`, and `storage-stale-generation`.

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

#[path = "main/bulk_io.rs"]
mod bulk_io;
#[path = "main/commercial.rs"]
mod commercial;
#[path = "main/readiness.rs"]
mod readiness;
#[path = "main/staging.rs"]
mod staging;

use bulk_io::*;
use commercial::*;
use readiness::*;
use staging::*;

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;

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

fn main() {
    rustos_svc_runtime::kcov::init_tag("storaged");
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


fn syscall3(number: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    if number == SYS_RUSTOS_IPC_REPLY {
        rustos_svc_runtime::kcov::flush_to_kernel();
    }
    // SAFETY: Callers supply RustOS broker syscall numbers and keep any pointed
    // IPC buffers valid for the duration of the synchronous syscall.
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

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
