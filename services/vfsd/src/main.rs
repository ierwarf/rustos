//! Filesystem namespace, open-description, cursor, and readiness policy owner.
//!
//! - **Owner:** `vfsd` owns runtime filesystem policy; ring0 retains only the
//!   immutable bootstrap-image substrate and fd/copy mechanism.
//! - **Boundary:** Paths, flags, remote IDs, requests, provider epochs, and
//!   checkpoint records are untrusted.
//! - **Lifecycle:** Stage checkpoint, create/open, retain across dup/fork,
//!   prepare/settle mutations, close/tombstone on final reference, and replay
//!   only current canonical state after restart.
//! - **Concurrency:** Object state is serialized without holding a local lock
//!   across synchronous cross-service IPC; readiness uses generations.
//! - **Failure:** Timeout, short I/O, malformed checkpoint, restart, stale
//!   provider, capacity, and final close preserve exact reference ownership.
//! - **Forbidden:** No physical-disk driver policy in ring0, polling-only
//!   readiness, unbounded path, stale checkpoint success, or legacy fallback.
//! - **Evidence:** `vfs-open-description`, `remote-file-map`, `waitset`, and
//!   recovery scenarios.
// RING3-MIGRATION-REFERENCE START: vfsd is the ring3 owner for VFS policy.
// Marker is restored to close historical audits; this file is not ring0 debt.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::ffi::CString;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::{size_of, MaybeUninit};
use rustos_user_abi::syscall::vfs_exact_control_reply_len;
#[cfg(all(not(test), not(clippy)))]
use core::panic::PanicInfo;
use core::str;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustos_svc_runtime::ipc;
use rustos_svc_runtime::syscall::monotonic_nanos;
use rustos_user_abi::deadline::AbsoluteDeadline;
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    LifecycleDrainBrokerArgs, LifecyclePidProbeWire, ProcFactsBrokerArgs,
    LIFECYCLE_BROKER_MODE_PROBE_PIDS, LIFECYCLE_DRAIN_BROKER_ABI_VERSION,
    LIFECYCLE_DRAIN_MAX_EVENTS, PROC_FACTS_BROKER_ABI_VERSION, SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER,
    SYS_RUSTOS_PROC_FACTS_BROKER, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest,
    CommercialMaxProtocolHeader, CommercialMaxProtocolResponse, IpcReplyWithHandlesArgs,
    RootdCheckpointRequest, RootdCheckpointResponse, ServiceCheckpointRecordWire,
    VfsExecutableSnapshotRequest, VfsExecutableSnapshotResponse, VfsIpcRequest, VfsIpcResponse,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS, COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
    COMMERCIAL_MAX_PROTOCOL_VFSD, COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH,
    COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE,
    COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN, COMMERCIAL_MAX_VFSD_OP_DIRECTORY_CURSOR,
    COMMERCIAL_MAX_VFSD_OP_FD_TABLE_PLAN, COMMERCIAL_MAX_VFSD_OP_FILE_CURSOR,
    COMMERCIAL_MAX_VFSD_OP_METADATA_POLICY, COMMERCIAL_MAX_VFSD_OP_MOUNT_GRAPH,
    COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH, COMMERCIAL_MAX_VFSD_OP_PATH_RESOLVE, IPC_SERVICE_LINUX_SYSCALLD, IPC_SERVICE_LOADERD,
    IPC_SERVICE_ROOTD, IPC_SERVICE_VFSD,
    SERVICE_CHECKPOINT_FLAG_TOMBSTONE,
    SYSCALL_OFFLOAD_ABI_VERSION,
    SYS_RUSTOS_IPC_REPLY_WITH_HANDLES, SYS_RUSTOS_SCHED_DEMOTE_SELF, VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION,
    VFS_EXECUTABLE_SNAPSHOT_OP_OPEN,
    VFS_IPC_ABI_VERSION,
    VFS_IPC_OP_CHECKPOINT_ACK_BATCH,
    VFS_IPC_OP_BULK_READ,
    VFS_IPC_PATH_CAPACITY, VFS_IPC_PAYLOAD_CAPACITY, IPC_SERVICE_PAGERD,
};
use storage_core::fs::{FsMetadata, FsNodeKind, FsTimestamp};
use vfsd::mount_table::{
    CacheKey, MountTable,
    OpenNodeState,
};
use vfsd::checkpoint_wire::copy_file_cache_range;
use vfsd::{
    reply_failure_diagnostic_due,
    ui_bootstrap_snapshot_reply_completed,
    ExecutableSnapshotBacking, OpenDescriptionCheckpointWire, VFSD_CHECKPOINT_HANDLE_TAG,
};

mod block;
mod bulk_lanes;
mod bulk_read_worker;
mod clean_cache;
mod futex_park;
mod detached_lane;
mod fsync_lane;
mod read_lane;
mod lane_threads;
mod lookup_lane;
mod devmgrd;
mod early_system;
mod control_profile;
mod library_read_worker;
mod snapshot_cache;
mod snapshot_handoff;
mod snapshot_worker;
mod snapshot_output;
mod shared_frames;
use snapshot_output::{ExecutableSnapshotOpen, SnapshotWriter};
mod end_table;
mod operation_end;
mod storage_owner;
mod util;
mod volume_watch;

use vfsd::linux_types::{
    LinuxSyscallOffloadRequest,
    LinuxSyscallOffloadResponse,
};
use snapshot_worker::{
    demote_current_thread_or_exit, enqueue_executable_snapshot, ensure_snapshot_worker,
    reply_snapshot_status, continue_executable_snapshot,
};
use util::{
    device_rdev_for_path,
    handle_kind_u16,
    path_inode,
};

// Linux errno constants (x86_64)
pub(crate) const ENOENT: i32 = 2;
pub(crate) const EIO: i32 = 5;
pub(crate) const ENOEXEC: i32 = 8;
pub(crate) const EAGAIN: i32 = 11;
pub(crate) const ENOMEM: i32 = 12;
pub(crate) const ETIMEDOUT: i32 = 110;
pub(crate) const EBUSY: i32 = 16;
pub(crate) const EACCES: i32 = 13;
pub(crate) const EBADF: i32 = 9;
pub(crate) const EEXIST: i32 = 17;
pub(crate) const EXDEV: i32 = 18;
pub(crate) const ENODEV: i32 = 19;
pub(crate) const ENOTDIR: i32 = 20;
pub(crate) const EISDIR: i32 = 21;
pub(crate) const EINVAL: i32 = 22;
pub(crate) const ENOSPC: i32 = 28;
pub(crate) const EROFS: i32 = 30;
pub(crate) const ESPIPE: i32 = 29;
pub(crate) const EMFILE: i32 = 24;
pub(crate) const ENOSYS: i32 = 38;
pub(crate) const EOVERFLOW: i32 = 75;
pub(crate) const EOPNOTSUPP: i32 = 95;
pub(crate) const EPROTO: i32 = 71;
pub(crate) const EPERM: i32 = 1;
pub(crate) const ENXIO: i32 = 6;
pub(crate) const ELOOP: i32 = vfsd::ELOOP;
pub(crate) const ESTALE: i32 = 116;

/// Filesystem timestamps use the same realtime domain as CLOCK_REALTIME.
fn tmpfs_clock() -> FsTimestamp {
    use rustos_svc_runtime::syscall::{self, KTimespec, SYS_CLOCK_GETTIME};
    let mut ts = KTimespec::default();
    // CLOCK_REALTIME is zero in the Linux ABI. The kernel writes one timespec.
    let status = unsafe { syscall::syscall2(SYS_CLOCK_GETTIME, 0, (&mut ts as *mut KTimespec) as u64) };
    if status != 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        rustos_svc_runtime::ipc::debug_bytes(b"vfsd: fatal realtime clock unavailable\n");
        syscall::exit_group(125);
    }
    FsTimestamp { secs: ts.tv_sec, nanos: ts.tv_nsec as u32 }
}

use rustos_user_abi::syscall::vfs_large_write_wire_len;

const VFS_RECV_BYTES: usize = rustos_user_abi::syscall::VFS_LARGE_WRITE_MAX_WIRE;
const _: () = {
    assert!(fixed_vfs_request_size_valid(size_of::<VfsIpcRequest>()));
    assert!(fixed_vfs_request_size_valid(size_of::<VfsExecutableSnapshotRequest>()));
    assert!(fixed_vfs_request_size_valid(size_of::<CommercialMaxProtocolRequest>()));
    assert!(fixed_vfs_request_size_valid(size_of::<LinuxSyscallOffloadRequest>()));
    assert!(VFS_RECV_BYTES <= rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES);
};

const fn fixed_vfs_request_size_valid(len: usize) -> bool {
    len <= VFS_RECV_BYTES && !vfs_large_write_wire_len(len)
}

#[repr(align(8))]
// Tuple storage is accessed through raw IPC buffers; the wrapper's alignment
// rather than field reads is its purpose.
// LAYOUT: The backing field is intentionally accessed through raw IPC bytes.
#[allow(dead_code)]
struct VfsRecvBuffer([u8; VFS_RECV_BYTES]);

static VFS_RESPONSE_SLOT: rustos_svc_runtime::static_storage::OwnerSlot<VfsIpcResponse> =
    rustos_svc_runtime::static_storage::OwnerSlot::new(VfsIpcResponse {
        version: 0,
        op: 0,
        status: 0,
        handle_kind: 0,
        reply_flags: 0,
        payload_len: 0,
        remote_id: 0,
        value: 0,
        aux: 0,
        payload: [0; VFS_IPC_PAYLOAD_CAPACITY],
    });

use rustos_user_abi::syscall::VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES;
// Size the sealed-image cache to at least the ABI's maximum admitted
// executable snapshot so a large binary like Chrome stays cached across
// child-process execs instead of re-reading hundreds of MiB from the DVM.
const EXECUTABLE_SNAPSHOT_CACHE_BUDGET_BYTES: usize =
    VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES as usize;
const UI_SERVER_EXEC_PATH: &[u8] = b"/services/uiserver/uiserver.elf";
static SNAPSHOT_WORKER_DEMOTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
struct ExecutableSnapshot {
    fd: i32,
    file_bytes: u64,
    last_used_seq: u64,
}

fn linux_response_for_op(op: u16) -> LinuxSyscallOffloadResponse {
    let mut response = MaybeUninit::<LinuxSyscallOffloadResponse>::uninit();
    let ptr = response.as_mut_ptr().cast::<u8>();
    // This is private response memory, not MMIO. A bulk initialization keeps
    // the entire wire (including padding and unused payload) canonical without
    // forcing one externally observable volatile store for every byte.
    // SAFETY: the pointer covers the complete live local MaybeUninit object.
    unsafe { core::ptr::write_bytes(ptr, 0, size_of::<LinuxSyscallOffloadResponse>()) };
    // SAFETY: every byte of `response` was zeroed above, and the response is an
    // all-integer `repr(C)` wire struct for which the zero pattern is valid.
    let mut response = unsafe { response.assume_init() };
    response.version = SYSCALL_OFFLOAD_ABI_VERSION;
    response.op = op;
    response
}

/// A VFS request must name its IPC sender. The exception is the read-only
/// `FILE_IDENTITY` attestation and `PREAD64` (eager file-mapping copy) the
/// mapping broker sends while running in syscalld's context on behalf of the
/// client that owns the description: the
/// sender thread must match, the sender must be the live syscalld owner, and
/// vfsd still requires the named pid to own a funded description of that id.
fn vfs_request_identity_admitted(request: &VfsIpcRequest, sender_pid: u64, sender_tid: u64) -> bool {
    if request.op == VFS_IPC_OP_CHECKPOINT_ACK_BATCH && sender_pid != 0 {
        return false;
    }
    if sender_tid != 0 && request.pid == sender_pid && request.tid == sender_tid {
        return true;
    }
    // loaderd's exec broker releases the exec'ing process's POSIX locks when a
    // CLOEXEC descriptor is closed; only the live loaderd owner may name a pid.
    if vfsd::lock_release_proxy_shape(request, sender_pid, sender_tid) {
        return rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_LOADERD, sender_pid) >= 0;
    }
    vfsd::client_proxy_shape(request.op, request.pid, request.tid, sender_pid, sender_tid)
        && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_LINUX_SYSCALLD, sender_pid) >= 0
}

/// Runs `f` with exclusive access to the zeroed `VFS_RESPONSE_SLOT`. The
/// guard cannot escape the closure, preventing re-entrancy across `receive_request`
/// or `lookups.drain`.
fn with_vfs_response_slot<R>(
    op: u16,
    small: bool,
    f: impl FnOnce(&mut VfsIpcResponse) -> R,
) -> R {
    VFS_RESPONSE_SLOT
        .with_borrow(|response| {
            // SAFETY: `OwnerSlot::with_borrow` grants exclusive mutable access
            // to this integer-only response buffer; `len` stays within
            // `size_of::<VfsIpcResponse>()`.
            unsafe {
                let len = if small {
                    rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES
                } else {
                    size_of::<VfsIpcResponse>()
                };
                core::ptr::write_bytes(
                    (response as *mut VfsIpcResponse).cast::<u8>(),
                    0,
                    len,
                );
            }
            response.version = VFS_IPC_ABI_VERSION;
            response.op = op;
            f(response)
        })
        .expect("vfsd: re-entrant borrow of VFS_RESPONSE_SLOT")
}

fn vfs_reply_len(request: &VfsIpcRequest, reply: &mut VfsIpcResponse) -> usize {
    if request.wants_small_read_reply() {
        if u64::from(reply.payload_len) > request.arg1 {
            reply.status = EIO;
        }
        if reply.status != 0 { reply.payload_len = 0; }
        rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES + reply.payload_len as usize
    } else if request.wants_exact_control_reply() {
        if reply.status != 0 { reply.payload_len = 0; }
        vfs_exact_control_reply_len(request.op, reply.payload_len).unwrap_or_else(|| {
            reply.status = EIO;
            reply.payload_len = 0;
            rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES
        })
    } else {
        size_of::<VfsIpcResponse>()
    }
}

// Linux lseek whence constants
// Linux open flags (x86_64)
const O_DIRECTORY: u64 = 0o200000;
type CheckpointRevisionKey = (u64, u64, u64, u64);

// AT_FDCWD as u64 (represents -100 in twos complement, or 0xFFFF_FFFF_FFFF_FF9C)
pub(crate) const AT_FDCWD_U64: u64 = (-100_i64) as u64;
// Also allow the truncated u32 form
pub(crate) const AT_FDCWD_U32: u64 = 0xFFFF_FF9C;

pub(crate) const DEFAULT_BLOCK_SIZE: u64 = 4096;
pub(crate) const DT_REG: u8 = 8;
pub(crate) const DT_DIR: u8 = 4;
pub(crate) const DT_CHR: u8 = 2;
pub(crate) const DT_LNK: u8 = 10;
pub(crate) const DT_SOCK: u8 = 12;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFLNK: u32 = 0o120000;
const S_IFSOCK: u32 = 0o140000;
pub(crate) const BOOT_FILE_MODE_BITS: u32 = S_IFREG | 0o444;
pub(crate) const BOOT_DIRECTORY_MODE_BITS: u32 = S_IFDIR | 0o555;
pub(crate) const DEVICE_FILE_MODE_BITS: u32 = S_IFCHR | 0o600;

rustos_svc_runtime::entry!(service_main);

#[cfg(all(not(test), not(clippy)))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {}
}

#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

fn service_main() {
    let mut state = VfsState::new();
    if state.restore_checkpoints().is_err() {
        ipc::debug_line("vfsd: checkpoint replay failed");
        return;
    }
    lock_vfs_storage().ensure_tmpfs_mounts();
    let endpoint = ipc::endpoint_create_with_limits(VFS_RECV_BYTES as u64, 0);
    if endpoint < 0 {
        ipc::debug_line("vfsd: endpoint create failed");
        return;
    }

    let register = ipc::register_service_endpoint(IPC_SERVICE_VFSD, endpoint as u64);
    if register < 0 {
        ipc::debug_line("vfsd: endpoint register failed");
        return;
    }
    if state.restore_delegated_descriptions().is_err() {
        ipc::debug_line("vfsd: delegated description replay failed");
        return;
    }
    ipc::debug_line("vfsd: vfs policy endpoint registered");
    if let Err(errno) =
        rustos_svc_runtime::heartbeat::spawn_thread(rustos_user_abi::syscall::IPC_SERVICE_VFSD)
    {
        ipc::debug_line(&alloc::format!(
            "vfsd: heartbeat thread unavailable errno={errno}"
        ));
    }
    if ensure_snapshot_worker().is_err() {
        // procd is an independently starting core service. Keep the endpoint
        // receive owner live and retry the exact worker admission when the
        // first snapshot arrives instead of burning rootd's restart budget.
        ipc::debug_line("vfsd: executable snapshot worker admission deferred");
    }
    // Warm the independent cold-fault lane before the receive owner is live.
    // Retry admission from the receive loop if no worker could start yet.
    if library_read_worker::ensure_started().is_err() {
        ipc::debug_line("vfsd: cold library worker admission deferred");
    }
    // Workers may accept jobs only after successful demotion. Start them
    // before the first cold lookup; admission retries a failed clone.
    if lookup_lane::ensure_started().is_err() {
        ipc::debug_line("vfsd: lookup worker admission deferred");
    }
    // A System caller donates to the receive owner only
    // while its exact request is live; the snapshot worker retains bootstrap
    // class until it completes the terminal uiserver image reply.
    demote_current_thread_or_exit("receive-owner");
    serve(endpoint as u64, state);
}

/// What one request left to do on the wire.
enum Served {
    /// The reply (or its deferred owner) was already settled; the status feeds
    /// the failure counter and the next request needs a plain receive.
    Settled(i64),
    /// Reply with these bytes and receive the next request in one syscall.
    Reply(*const u8, usize),
}

fn receive_request(
    state: &mut VfsState,
    lookups: &mut lookup_lane::Owner,
    endpoint: u64,
    request: &mut MaybeUninit<VfsRecvBuffer>,
    reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
) -> i64 {
    loop {
        if lookups.active() {
            lookups.drain(state, None);
        }
        let reclaim_wait_ms = if state_storage::has_pending_orphan_reclaims() {
            let now_ns = monotonic_nanos();
            state_storage::service_pending_orphan_reclaims(now_ns);
            state_storage::next_pending_orphan_reclaim_wait_ms(monotonic_nanos())
        } else {
            None
        };
        if !lookups.active() && reclaim_wait_ms.is_none() {
            break;
        }
        let lookup_ms = (futex_park::PARK_BACKSTOP_NS / 1_000_000) as u64;
        let timeout_ms = match (lookups.active(), reclaim_wait_ms) {
            (true, Some(ms)) => ms.min(lookup_ms),
            (true, None) => lookup_ms,
            (false, Some(ms)) => ms,
            (false, None) => unreachable!(),
        };
        let received = lookup_lane::receive_notifiable_bounded(
            endpoint,
            request,
            reply_cap,
            sender_pid,
            sender_tid,
            timeout_ms,
        );
        if received != -i64::from(EAGAIN) {
            return received;
        }
    }
    // SAFETY: every output is exclusive and live for the whole blocking receive.
    unsafe {
        ipc::recv_with_sender(
            endpoint,
            request.as_mut_ptr().cast::<u8>(),
            VFS_RECV_BYTES,
            reply_cap as *mut u64,
            sender_pid as *mut u64,
            sender_tid as *mut u64,
        )
    }
}

fn serve(endpoint: u64, mut state: VfsState) {
    let mut lookups = lookup_lane::Owner::default();
    let mut reply_failures = 0_u64;
    let mut lifecycle_drain_failures = 0_u64;
    let mut lifecycle = rustos_svc_runtime::lifecycle::DrainCursor::new();
    if option_env!("RUSTOS_VFS_POLL_LIFECYCLE").is_none() && !lifecycle.init() {
        ipc::debug_line("vfsd: lifecycle notify unavailable; using broker drain");
    }
    let mut request = MaybeUninit::<VfsRecvBuffer>::uninit();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    // Replies that are built locally live here so the fused reply-and-receive
    // can send them after the request buffer is reused for the next message.
    // Each is assigned in the arm that serves it, before its address is taken.
    let mut commercial_response: CommercialMaxProtocolResponse;
    let mut linux_response: LinuxSyscallOffloadResponse;
    let mut received = receive_request(
        &mut state,
        &mut lookups,
        endpoint,
        &mut request,
        &mut reply_cap,
        &mut sender_pid,
        &mut sender_tid,
    );
    let mut receive_backoff = rustos_svc_runtime::retry_backoff::Backoff::new(1, 100);
    loop {
        rustos_svc_runtime::heartbeat::ensure_thread(rustos_user_abi::syscall::IPC_SERVICE_VFSD);
        volume_watch::ensure_started();
        if received < 0 {
            // timing(backoff): fresh receive after an endpoint error; doubles from 1 ms to a 100 ms cap so a dead endpoint cannot become a 1 kHz poll
            rustos_svc_runtime::syscall::sleep_millis(receive_backoff.next_delay_ms());
            received = receive_request(
                &mut state,
                &mut lookups,
                endpoint,
                &mut request,
                &mut reply_cap,
                &mut sender_pid,
                &mut sender_tid,
            );
            continue;
        }
        receive_backoff.reset();

        let frame_len = received as usize;
        // Normalize compact control frames into the existing receive buffer.
        // SAFETY: receive initialized exactly this prefix of the aligned
        // buffer. The omitted suffix is exclusively owned by this thread.
        let frame_len = if frame_len <= rustos_user_abi::syscall::VFS_SHORT_REQUEST_LIMIT
            && rustos_user_abi::syscall::valid_vfs_short_request(unsafe {
                core::slice::from_raw_parts(request.as_ptr().cast::<u8>(), frame_len)
            })
        {
            unsafe {
                request.as_mut_ptr().cast::<u8>().add(frame_len)
                    .write_bytes(0, size_of::<VfsIpcRequest>() - frame_len);
            }
            size_of::<VfsIpcRequest>()
        } else {
            frame_len
        };
        state.drain_lifecycle_events(&mut lifecycle, &mut lifecycle_drain_failures);
        enum Served {
            Settled(i64),
            Received(i64),
            NeedsReceive,
        }
        let mut turn = None;
        let finish_reply = |response: *const u8,
                            response_len: usize,
                            turn: &mut Option<control_profile::Turn>,
                            request: &mut core::mem::MaybeUninit<VfsRecvBuffer>,
                            reply_cap: &mut u64,
                            sender_pid: &mut u64,
                            sender_tid: &mut u64,
                            lookups_active: bool|
         -> Served {
            // The fused receive is unbounded and cannot consume owner notifications
            // or drive due orphan-reclaim retries. Keep it on the ordinary path
            // only when neither is pending.
            if lookups_active || state_storage::has_pending_orphan_reclaims() {
                let start = turn.as_ref().map(|_| monotonic_nanos());
                // SAFETY: the response is live until this call returns; the
                // receive owner still owns this exact one-shot capability.
                let status = unsafe { ipc::reply(*reply_cap, response, response_len) };
                if let Some((turn, start)) = turn.take().zip(start) {
                    turn.finish(start, status);
                }
                return Served::Settled(status);
            }
            let reply_start = turn.as_ref().map(|_| monotonic_nanos());
            // SAFETY: the response lives in `VFS_RESPONSE_SLOT` (borrowed by
            // caller's closure) or a local that outlives this call; the request
            // buffer is disjoint and every output is exclusively borrowed.
            let next = unsafe {
                ipc::reply_then_recv(
                    endpoint,
                    *reply_cap,
                    response,
                    response_len,
                    request.as_mut_ptr().cast::<u8>(),
                    VFS_RECV_BYTES,
                    reply_cap as *mut u64,
                    sender_pid as *mut u64,
                    sender_tid as *mut u64,
                    ipc::debug_line_static,
                )
            };
            if let Some((turn, reply_start)) = turn.take().zip(reply_start) {
                // Both endpoints have already attempted the measured reply.
                turn.finish(reply_start, next);
            }
            if next < 0 {
                Served::NeedsReceive
            } else {
                Served::Received(next)
            }
        };
        let served = {
            // SAFETY: all bytes within frame_len were initialized by receive or
            // normalization above. The slice ends before the next buffer reuse.
            let request_bytes = unsafe {
                core::slice::from_raw_parts(request.as_ptr() as *const u8, frame_len)
            };
            if received as usize == size_of::<VfsExecutableSnapshotRequest>() {
                // SAFETY: `received` equals size_of VfsExecutableSnapshotRequest exactly; the
                // buffer is the `align(8)` VfsRecvBuffer and the request is an all-integer
                // `repr(C)` wire struct, so alignment and every bit pattern are valid.
                let req = unsafe { &*request_bytes.as_ptr().cast::<VfsExecutableSnapshotRequest>() };
                // The snapshot reply carries handles or is completed by the
                // snapshot worker, so it never joins the fused turn.
                Served::Settled(
                    if req.requester_pid != sender_pid
                        || req.requester_tid != sender_tid
                        || rustos_svc_runtime::ipc::validate_service_owner(
                            IPC_SERVICE_LOADERD,
                            sender_pid,
                        ) < 0
                    {
                        reply_snapshot_status(reply_cap, req.op, EACCES)
                    } else if req.op == VFS_EXECUTABLE_SNAPSHOT_OP_OPEN {
                        match state.resolve_executable_snapshot_request(*req) {
                            Ok(resolved) => enqueue_executable_snapshot(reply_cap, sender_pid, sender_tid, resolved),
                            Err(errno) => reply_snapshot_status(reply_cap, req.op, errno),
                        }
                    } else {
                        continue_executable_snapshot(reply_cap, sender_pid, sender_tid, req)
                    },
                )
            } else if request_bytes.len() == size_of::<VfsIpcRequest>()
                || vfs_large_write_wire_len(request_bytes.len())
            {
                let extra = &request_bytes[size_of::<VfsIpcRequest>()..];
                // SAFETY: the complete all-integer header is initialized and
                // lives in the 8-aligned receive buffer. The suffix is separate.
                let req = unsafe { &*request_bytes.as_ptr().cast::<VfsIpcRequest>() };
                let req_op = req.op;
                let admitted = vfsd::vfs_request_flags_admitted(req.flags)
                    && vfs_request_identity_admitted(req, sender_pid, sender_tid);
                if admitted && lookups.active() {
                    lookups.drain(&mut state, Some(req));
                }
                if !extra.is_empty() && !req.large_write_shape(extra.len()) {
                    let len = req.wants_exact_control_reply()
                        .then_some(rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES);
                    let req_copy = *req;
                    with_vfs_response_slot(req_op, len.is_some(), |response| {
                        response.status = EINVAL;
                        let ptr = (response as *const VfsIpcResponse).cast::<u8>();
                        let reply_len = len.unwrap_or(size_of::<VfsIpcResponse>());
                        let _ = req_copy;
                        finish_reply(
                            ptr, reply_len, &mut turn, &mut request,
                            &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                        )
                    })
                } else if received as usize == size_of::<VfsIpcRequest>()
                    && rustos_user_abi::syscall::VfsLibraryReadRoute::from_request(req)
                        .and_then(rustos_user_abi::syscall::VfsLibraryReadRoute::detached_deadline_ns)
                        .is_some()
                {
                    // Compat forces this exact wire shape onto the queued
                    // transport. Do not delegate a legacy zero-end warm reply.
                    let pager_admitted = req.pid == sender_pid
                        && req.tid == sender_tid
                        && sender_tid != 0
                        && req.flags == 0
                        && ipc::validate_service_owner(IPC_SERVICE_PAGERD, sender_pid) >= 0;
                    let result = if pager_admitted {
                        library_read_worker::enqueue(reply_cap, req)
                    } else {
                        Err(EACCES)
                    };
                    match result {
                        Ok(()) => Served::Settled(0),
                        Err(errno) => with_vfs_response_slot(req_op, true, |response| {
                            response.status = errno;
                            let ptr = (response as *const VfsIpcResponse).cast::<u8>();
                            finish_reply(
                                ptr,
                                rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES,
                                &mut turn, &mut request,
                                &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                            )
                        }),
                    }
                } else if req_op == VFS_IPC_OP_BULK_READ {
                    // Bulk reads offload to a transient worker and reply with a
                    // transferred memfd handle, so they never join the fused turn.
                    Served::Settled(
                        if !admitted {
                            bulk_read_worker::reply_bulk_read_status(reply_cap, EACCES, 0, 0)
                        } else {
                            state.handle_vfs_bulk_read(reply_cap, req)
                        },
                    )
                } else if req_op == rustos_user_abi::syscall::VFS_IPC_OP_FSYNC && admitted {
                    // The device barrier of an fsync is served off this thread,
                    // so an unrelated request is not queued behind it. The
                    // lane owns the reply capability until the flush returns.
                    match state.handle_vfs_fsync(reply_cap, req) {
                        state_requests::FsyncOutcome::Deferred => Served::Settled(0),
                        state_requests::FsyncOutcome::Reply(status) => {
                            with_vfs_response_slot(req_op, true, |response| {
                                response.status = status;
                                let ptr = (response as *const VfsIpcResponse).cast::<u8>();
                                finish_reply(
                                    ptr,
                                    rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES,
                                    &mut turn, &mut request,
                                    &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                                )
                            })
                        }
                    }
                } else if req_op == rustos_user_abi::syscall::VFS_IPC_OP_PREAD64 && admitted {
                    // Stateless regular-file reads needing `storaged` I/O run
                    // on `read_lane` outside `VFS_STORAGE` so they cannot stall
                    // unrelated metadata or open requests behind them.
                    if let Some((len, plan)) = state.plan_pread64_offload(req) {
                        match read_lane::submit(read_lane::ReadJob {
                            reply_cap,
                            request: *req,
                            len,
                            plan,
                        }) {
                            Ok(()) => Served::Settled(0),
                            Err(job) => {
                                let small = job.request.wants_small_read_reply();
                                with_vfs_response_slot(req_op, small, |response| {
                                    let mut readahead_buf = alloc::vec::Vec::new();
                                    let reply_len = read_lane::execute_job_into(
                                        job.plan,
                                        job.len,
                                        &job.request,
                                        response,
                                        &mut readahead_buf,
                                    );
                                    let ptr = (response as *const VfsIpcResponse).cast::<u8>();
                                    finish_reply(
                                        ptr, reply_len, &mut turn, &mut request,
                                        &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                                    )
                                })
                            }
                        }
                    } else {
                        let small = req.wants_small_read_reply() || req.wants_exact_control_reply();
                        let req_copy = *req;
                        with_vfs_response_slot(req_op, small, |response| {
                            state.handle_vfs_request(&req_copy, None, response);
                            let reply_len = vfs_reply_len(&req_copy, response);
                            let ptr = (response as *const VfsIpcResponse).cast::<u8>();
                            finish_reply(
                                ptr, reply_len, &mut turn, &mut request,
                                &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                            )
                        })
                    }
                } else {
                    turn = control_profile::Turn::begin(req);
                    if admitted && lookups.submit(&state, endpoint, reply_cap, req, &mut turn) {
                        Served::Settled(0)
                    } else {
                        let small = req.wants_small_read_reply() || req.wants_exact_control_reply();
                        let req_copy = *req;
                        let extra_len = extra.len();
                        with_vfs_response_slot(req_op, small, |response| {
                            if !admitted {
                                response.status = EACCES;
                            } else {
                                // SAFETY: `extra_len` bytes past `VfsIpcRequest` are
                                // initialized in `request`; `response` lives in
                                // `VFS_RESPONSE_SLOT` (disjoint from `request`).
                                let extra_slice = if extra_len == 0 {
                                    None
                                } else {
                                    Some(unsafe {
                                        core::slice::from_raw_parts(
                                            (request.as_ptr() as *const u8)
                                                .add(size_of::<VfsIpcRequest>()),
                                            extra_len,
                                        )
                                    })
                                };
                                state.handle_vfs_request(&req_copy, extra_slice, response);
                            }
                            let reply_len = vfs_reply_len(&req_copy, response);
                            let ptr = (response as *const VfsIpcResponse).cast::<u8>();
                            finish_reply(
                                ptr, reply_len, &mut turn, &mut request,
                                &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                            )
                        })
                    }
                }
            } else if received as usize == size_of::<CommercialMaxProtocolRequest>() {
                // SAFETY: `received` equals size_of CommercialMaxProtocolRequest exactly; same
                // 8-aligned receive buffer and all-integer `repr(C)` layout as above.
                let req = unsafe { &*request_bytes.as_ptr().cast::<CommercialMaxProtocolRequest>() };
                commercial_response = if req.header.subject_pid != sender_pid
                    || req.header.subject_tid != sender_tid
                {
                    CommercialMaxProtocolResponse {
                        header: req.header,
                        status: EACCES,
                        ..CommercialMaxProtocolResponse::default()
                    }
                } else {
                    state.handle_commercial_request(req)
                };
                finish_reply(
                    (&commercial_response as *const CommercialMaxProtocolResponse).cast::<u8>(),
                    size_of::<CommercialMaxProtocolResponse>(),
                    &mut turn, &mut request,
                    &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                )
            } else if received as usize == size_of::<LinuxSyscallOffloadRequest>() {
                // SAFETY: `received` equals size_of LinuxSyscallOffloadRequest exactly; same
                // 8-aligned receive buffer and all-integer `repr(C)` layout as above.
                let req = unsafe { &*request_bytes.as_ptr().cast::<LinuxSyscallOffloadRequest>() };
                linux_response = if req.pid != sender_pid || req.tid != sender_tid {
                    LinuxSyscallOffloadResponse {
                        op: req.op,
                        status: EACCES,
                        ..LinuxSyscallOffloadResponse::default()
                    }
                } else {
                    state.handle_linux_request(req)
                };
                finish_reply(
                    (&linux_response as *const LinuxSyscallOffloadResponse).cast::<u8>(),
                    size_of::<LinuxSyscallOffloadResponse>(),
                    &mut turn, &mut request,
                    &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                )
            } else {
                linux_response = LinuxSyscallOffloadResponse {
                    status: EINVAL,
                    ..LinuxSyscallOffloadResponse::default()
                };
                finish_reply(
                    (&linux_response as *const LinuxSyscallOffloadResponse).cast::<u8>(),
                    size_of::<LinuxSyscallOffloadResponse>(),
                    &mut turn, &mut request,
                    &mut reply_cap, &mut sender_pid, &mut sender_tid, lookups.active(),
                )
            }
        };
        received = match served {
            Served::Received(next) => next,
            Served::NeedsReceive => receive_request(
                &mut state,
                &mut lookups,
                endpoint,
                &mut request,
                &mut reply_cap,
                &mut sender_pid,
                &mut sender_tid,
            ),
            Served::Settled(reply) => {
                if reply < 0 {
                    reply_failures = reply_failures.saturating_add(1);
                    if reply_failure_diagnostic_due(reply_failures) {
                        ipc::debug_line(&format!(
                            "vfsd: reply failed errno={} total={reply_failures}",
                            -reply
                        ));
                    }
                }
                receive_request(
                    &mut state,
                    &mut lookups,
                    endpoint,
                    &mut request,
                    &mut reply_cap,
                    &mut sender_pid,
                    &mut sender_tid,
                )
            }
        };
    }
}

fn reply_executable_snapshot(
    reply_cap: u64,
    job_id: u64,
    complete: snapshot_worker::CompletedSnapshot,
) -> i64 {
    let snapshot_worker::CompletedSnapshot { snapshot, request } = complete;
    let mut response = VfsExecutableSnapshotResponse {
        version: VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION,
        op: rustos_user_abi::syscall::VFS_EXECUTABLE_SNAPSHOT_OP_POLL,
        job_id,
        file_bytes: snapshot.file_bytes(),
        completed_bytes: snapshot.file_bytes(),
        mount_generation: snapshot.mount_generation(),
        resolved_path_len: request.path_len,
        ..VfsExecutableSnapshotResponse::default()
    };
    response.resolved_path[..request.path_len as usize]
        .copy_from_slice(&request.path[..request.path_len as usize]);
    let send_fd = snapshot.fd() as u64;
    let args = IpcReplyWithHandlesArgs {
        reply_cap,
        response_ptr: (&response as *const VfsExecutableSnapshotResponse) as u64,
        response_len: size_of::<VfsExecutableSnapshotResponse>() as u64,
        send_fds_ptr: (&send_fd as *const u64) as u64,
        send_fd_count: 1,
        reserved0: 0,
        reserved1: 0,
    };
    // SAFETY: `args` and `response` are live locals for the synchronous call, and
    // `send_fd` is a descriptor owned by `snapshot`, which is dropped only after
    // the reply returns; the kernel copies the args by value and validates the
    // embedded pointers and the one-shot `reply_cap`.
    let reply = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_IPC_REPLY_WITH_HANDLES,
            (&args as *const IpcReplyWithHandlesArgs) as u64,
        )
    };
    drop(snapshot);
    if ui_bootstrap_snapshot_reply_completed(
        &request.path,
        request.path_len as usize,
        UI_SERVER_EXEC_PATH,
        reply,
    ) {
        // CONTRACT: The terminal handle-bearing reply must wake loaderd before
        // vfsd drops its boot-critical class. Otherwise the live reply
        // capability can retain a blocked System caller behind User work.
        demote_after_ui_bootstrap_snapshot_reply();
    }
    reply
}

fn demote_after_ui_bootstrap_snapshot_reply() {
    // ORDERING: once-only latch for the one-way scheduling demotion; it guards no
    // other data, so Acquire here pairs only with the Release store below.
    if SNAPSHOT_WORKER_DEMOTED.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: raw syscall with no pointer arguments; it demotes the calling thread.
    let status = unsafe { rustos_svc_runtime::syscall::syscall0(SYS_RUSTOS_SCHED_DEMOTE_SELF) };
    if status == 0 {
        // ORDERING: Release publishes that the demotion succeeded to later Acquire
        // readers of the latch; nothing else is ordered by it.
        SNAPSHOT_WORKER_DEMOTED.store(true, Ordering::Release);
        debug_line("vfsd: post-ui scheduling class=user");
        return;
    }
    debug_line("vfsd: fatal post-ui scheduling demotion failed");
    // SAFETY: raw `exit` syscall with an integer status; it does not return, the loop
    // below only satisfies the type if it somehow did.
    unsafe {
        rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_EXIT, 134);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Hardware CPUs the kernel admitted. Unlike `SYS_SCHED_GETAFFINITY`, which
/// reports vfsd's own (possibly restricted) task mask, this is what Linux's
/// `/sys/devices/system/cpu/online` and `/proc/cpuinfo` describe. `None` when
/// the broker refuses or answers a malformed length; the caller then fails the
/// read rather than inventing a CPU set.
pub(crate) fn online_cpu_mask() -> Option<u64> {
    let bytes = pull_proc_facts_bounded(
        rustos_user_abi::syscall::PROC_FACTS_OP_ONLINE_CPUS,
        0,
        0,
        size_of::<u64>(),
    )?;
    let mask = u64::from_le_bytes(bytes.as_slice().try_into().ok()?);
    (mask != 0).then_some(mask)
}

/// PCI identity of the DVM render device, `None` until the worker is ready.
pub(crate) fn render_identity() -> Option<vfsd::sys_render::RenderIdentity> {
    let bytes = pull_proc_facts_bounded(
        rustos_user_abi::syscall::PROC_FACTS_OP_RENDER_IDENTITY,
        0,
        0,
        vfsd::sys_render::RenderIdentity::ENCODED_BYTES,
    )?;
    vfsd::sys_render::RenderIdentity::decode(&bytes)
}

pub(crate) fn pull_proc_facts(op: u16, pid: u64, tid: u64) -> Option<Vec<u8>> {
    pull_proc_facts_bounded(op, pid, tid, rustos_user_abi::procfs::PROC_SNAPSHOT_MAX_BYTES)
}

fn pull_proc_facts_bounded(op: u16, pid: u64, tid: u64, capacity: usize) -> Option<Vec<u8>> {
    let mut out = alloc::vec![0_u8; capacity];
    let mut out_len = 0_u32;
    let args = ProcFactsBrokerArgs {
        abi_version: PROC_FACTS_BROKER_ABI_VERSION,
        op,
        flags: 0,
        pid,
        tid,
        out_ptr: out.as_mut_ptr() as u64,
        out_capacity: out.len() as u32,
        reserved0: 0,
        out_len_ptr: &mut out_len as *mut u32 as u64,
    };
    // SAFETY: `args`, `out`, and `out_len` are live and exclusively owned by
    // this stack frame for the synchronous broker syscall.
    let ret = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_PROC_FACTS_BROKER,
            (&args as *const ProcFactsBrokerArgs) as u64,
        )
    };
    if ret < 0 {
        return None;
    }
    let len = (out_len as usize).min(out.len());
    out.truncate(len);
    Some(out)
}

const MAX_PROC_SNAPSHOT_ENTRIES: usize = 2048;
const MAX_PROC_SNAPSHOT_TOTAL_BYTES: usize = 16 * 1024 * 1024;

struct ProcSnapshotStore {
    entries: BTreeMap<u64, Vec<u8>>,
    total_bytes: usize,
}

impl ProcSnapshotStore {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
        }
    }
}

static PROC_SNAPSHOTS: rustos_svc_runtime::park_mutex::ParkMutex<ProcSnapshotStore> =
    rustos_svc_runtime::park_mutex::ParkMutex::new(ProcSnapshotStore::new());

pub(crate) fn insert_proc_snapshot(id: u64, bytes: Vec<u8>) {
    let incoming_len = bytes.len();
    let mut evicted: Vec<Vec<u8>> = Vec::new();
    {
        let mut store = PROC_SNAPSHOTS.lock();
        if let Some(old) = store.entries.remove(&id) {
            store.total_bytes = store.total_bytes.saturating_sub(old.len());
            evicted.push(old);
        }
        while store.entries.len() >= MAX_PROC_SNAPSHOT_ENTRIES
            || store.total_bytes.saturating_add(incoming_len) > MAX_PROC_SNAPSHOT_TOTAL_BYTES
        {
            let Some((_, old)) = store.entries.pop_first() else {
                break;
            };
            store.total_bytes = store.total_bytes.saturating_sub(old.len());
            evicted.push(old);
        }
        store.total_bytes = store.total_bytes.saturating_add(incoming_len);
        store.entries.insert(id, bytes);
    }
    drop(evicted);
}

pub(crate) fn read_proc_snapshot_range(id: u64, start: u64, dest: &mut [u8]) -> Option<usize> {
    let guard = PROC_SNAPSHOTS.lock();
    let bytes = guard.entries.get(&id)?;
    Some(copy_file_cache_range(bytes, start, dest))
}

pub(crate) fn has_proc_snapshot(id: u64) -> bool {
    PROC_SNAPSHOTS.lock().entries.contains_key(&id)
}

pub(crate) fn remove_proc_snapshot(id: u64) {
    let removed = {
        let mut store = PROC_SNAPSHOTS.lock();
        let removed = store.entries.remove(&id);
        if let Some(ref bytes) = removed {
            store.total_bytes = store.total_bytes.saturating_sub(bytes.len());
        }
        removed
    };
    drop(removed);
}

pub(crate) fn format_kernel_proc_snapshot(
    pid: u64,
    tid: u64,
    node: rustos_user_abi::procfs::ProcKernelNode,
    number: u64,
) -> Result<Vec<u8>, i32> {
    use rustos_user_abi::procfs::{ProcKernelNode as Node, PROC_SNAPSHOT_MAX_BYTES};
    use rustos_user_abi::syscall::{PROC_FACTS_OP_PROCESS, PROC_FACTS_OP_THREAD};
    use vfsd::proc_snapshot as snap;

    // A per-tid task node of another process carries that pid in `number`.
    let (pid, number) = if rustos_user_abi::procfs::is_task_tid_node(node) {
        let (owner, tid) = rustos_user_abi::procfs::unpack_task_number(number);
        (if owner != 0 { owner } else { pid }, tid)
    } else {
        (pid, number)
    };
    let need_process = matches!(
        node,
        Node::Maps
            | Node::Smaps
            | Node::SmapsRollup
            | Node::Status
            | Node::Stat
            | Node::Statm
            | Node::OomScoreAdj
            | Node::TaskStat
            | Node::TaskStatus
    );
    let need_thread = matches!(
        node,
        Node::Status
            | Node::Stat
            | Node::Comm
            | Node::TaskStat
            | Node::TaskComm
            | Node::TaskStatus
    );
    let process = if need_process {
        let raw = pull_proc_facts(PROC_FACTS_OP_PROCESS, pid, 0).ok_or(ENOENT)?;
        Some(snap::decode_process_facts(&raw).ok_or(EIO)?)
    } else {
        None
    };
    let target_tid = match node {
        Node::TaskStat | Node::TaskComm | Node::TaskStatus => number,
        _ => tid,
    };
    let thread = if need_thread {
        let raw = pull_proc_facts(PROC_FACTS_OP_THREAD, pid, target_tid).ok_or(ENOENT)?;
        Some(snap::decode_thread_facts(&raw).ok_or(EIO)?)
    } else {
        None
    };
    let bytes = match node {
        Node::Maps => snap::format_maps(&process.as_ref().ok_or(EIO)?.regions),
        Node::Smaps => snap::format_smaps(&process.as_ref().ok_or(EIO)?.regions),
        Node::SmapsRollup => snap::format_smaps_rollup(process.as_ref().ok_or(EIO)?),
        Node::Status | Node::TaskStatus => {
            snap::format_status(process.as_ref().ok_or(EIO)?, thread.as_ref().ok_or(EIO)?)
        }
        Node::Stat | Node::TaskStat => {
            snap::format_stat(process.as_ref().ok_or(EIO)?, thread.as_ref().ok_or(EIO)?)
        }
        Node::Statm => snap::format_statm(process.as_ref().ok_or(EIO)?),
        Node::Comm | Node::TaskComm => snap::format_comm(thread.as_ref().ok_or(EIO)?),
        Node::OomScoreAdj => snap::format_oom_score_adj(process.as_ref().ok_or(EIO)?),
        _ => return Err(EINVAL),
    };
    if bytes.len() > PROC_SNAPSHOT_MAX_BYTES {
        return Err(EOVERFLOW);
    }
    Ok(bytes)
}

pub(crate) fn probe_lifecycle_pids(pids: &[u64]) -> Option<Vec<u64>> {
    let mut incarnations = Vec::with_capacity(pids.len());
    for chunk in pids.chunks(LIFECYCLE_DRAIN_MAX_EVENTS) {
        let mut entries = [LifecyclePidProbeWire::default(); LIFECYCLE_DRAIN_MAX_EVENTS];
        for (slot, &pid) in entries.iter_mut().zip(chunk.iter()) {
            slot.pid = pid;
        }
        let mut count = 0_u32;
        let args = LifecycleDrainBrokerArgs {
            abi_version: LIFECYCLE_DRAIN_BROKER_ABI_VERSION,
            mode: LIFECYCLE_BROKER_MODE_PROBE_PIDS,
            out_events_ptr: entries.as_mut_ptr() as u64,
            out_capacity: chunk.len() as u32,
            out_count_ptr: &mut count as *mut u32 as u64,
            ..LifecycleDrainBrokerArgs::default()
        };
        // SAFETY: `args` and the buffers it names are live and exclusively
        // owned by this frame for the whole synchronous call.
        let ret = unsafe {
            rustos_svc_runtime::syscall::syscall1(
                SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER,
                (&args as *const LifecycleDrainBrokerArgs) as u64,
            )
        };
        if ret < 0 {
            return None;
        }
        for entry in &entries[..chunk.len()] {
            incarnations.push(entry.incarnation);
        }
    }
    Some(incarnations)
}

impl VfsState {
    /// Apply the next bounded batch before interpreting the request. Only
    /// an unchanged notification after a short successful drain skips the
    /// broker; a full batch, failure or overflow still requires a drain.
    fn drain_lifecycle_events(
        &mut self, cursor: &mut rustos_svc_runtime::lifecycle::DrainCursor, failures: &mut u64,
    ) {
        let Err(errno) = cursor.drain(|event| {
            self.cwd.apply(event);
            // POSIX record locks die with the process; a fork of a pid also
            // retires any lock a lost-exit predecessor left under it.
            self.locks.apply_lifecycle_event(event);
        }) else { return; };
        if errno == i64::from(EOVERFLOW) {
            let losses = self.cwd.note_evidence_loss();
            self.locks
                .verify_all_owners(monotonic_nanos(), &mut probe_lifecycle_pids);
            if vfsd::reply_failure_diagnostic_due(losses) {
                ipc::debug_line("vfsd: lifecycle evidence overflow; known cwd retained, lost forks unrecovered");
            }
        } else {
            *failures = failures.saturating_add(1);
            if vfsd::reply_failure_diagnostic_due(*failures) {
                ipc::debug_line(&format!("vfsd: lifecycle drain failed errno={errno}"));
            }
        }
    }
}

struct VfsState {
    /// Per-provider client-funded open-description tickets. This is NOT
    /// transferred into a kernel allocation or used in a syscall hotpath.
    billing: Option<provider_accounting::OpenDescriptionBilling>,
    delegated: bool,
    delegated_descriptions: BTreeMap<u64, DelegatedDescription>,
    cwd: vfsd::lifecycle::CwdTable,
    handles: BTreeMap<u64, RemoteHandle>,
    inotify: vfsd::inotify::InotifyRegistry,
    win32_dir_watches: vfsd::inotify::Win32DirWatchRegistry,
    /// Advisory file locks (`VFS_IPC_OP_FILE_LOCK`). Not checkpointed: locks
    /// die with a vfsd restart exactly as the kernel would drop them with the
    /// descriptions, and clients re-take them after reopening.
    locks: vfsd::locks::LockTable,
    /// Non-durable overrides from cursor-synchronized writes only. Durable
    /// revision and operation identity live in `checkpoint_records`.
    volatile_checkpoint_operations: BTreeMap<CheckpointRevisionKey, (u64, u64)>,
    checkpoint_records: BTreeMap<CheckpointRevisionKey, ServiceCheckpointRecordWire>,
    readiness_generation: u64,
    next_handle: u64,
}

#[derive(Clone)]
struct RemoteHandle {
    checkpoint_version: u16,
    /// Volatile inode identity was lost when the service restarted.
    stale: bool,
    kind: RemoteKind,
    mount_id: u64,
    writable: bool,
    append: bool,
    path: String,
    /// Pinned volume node id for memory-filesystem opens (`0` = path based).
    /// Not checkpointed: a restarted vfsd has lost the memory filesystem.
    node: u64,
    cursor: u64,
    len: u64,
    /// Immutable mount only; restored descriptions re-resolve on exact OPEN replay.
    image_mtime: Option<FsTimestamp>,
    refs: u64,
    status_flags: u64,
    last_mutation: u16,
    last_start: u64,
    last_result: u64,
}

/// What `VFS_IPC_OP_SET_ATTRS` addresses: a resolved path, or the pinned node
/// of an open description (which still exists after unlink).
#[derive(Clone, Copy)]
enum AttrTarget<'a> {
    Path(&'a str),
    Node(u64, u64),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum RemoteKind {
    File,
    Directory,
    Device,
    Inotify,
    /// Memory-filesystem symlink; only ever stat'ed/listed, never a handle.
    Symlink,
    /// Memory-filesystem socket inode; only ever stat'ed/listed, never a handle.
    Socket,
    /// Memory-filesystem FIFO inode (`S_IFIFO`); metadata/namespace only.
    Fifo,
}

impl RemoteKind {
    pub(crate) fn from_fs(kind: FsNodeKind) -> Self {
        match kind {
            FsNodeKind::File => RemoteKind::File,
            FsNodeKind::Directory => RemoteKind::Directory,
            FsNodeKind::Symlink => RemoteKind::Symlink,
            FsNodeKind::Socket => RemoteKind::Socket,
            FsNodeKind::Fifo => RemoteKind::Fifo,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Metadata {
    pub(crate) kind: RemoteKind,
    pub(crate) len: u64,
    pub(crate) inode: u64,
    /// Volume-reported POSIX attributes (mode, owner, nlink, times) for a
    /// memory-filesystem node; `None` keeps the boot-volume defaults.
    pub(crate) fs: Option<FsMetadata>,
    /// Do not attach POSIX node identity or permissions to a FAT path.
    pub(crate) image_mtime: Option<FsTimestamp>,
    /// `st_dev` of the owning mount (`0` for virtual and boot-volume nodes).
    pub(crate) dev: u64,
    /// `(major, minor)` for character/block device nodes.
    pub(crate) rdev: Option<(u32, u32)>,
}

impl Metadata {
    fn mounted(kind: RemoteKind, len: u64, inode: u64, immutable: bool, mtime: FsTimestamp) -> Self {
        Self {
            image_mtime: immutable.then_some(mtime),
            ..Self::plain(kind, len, inode)
        }
    }

    pub(crate) const fn plain(kind: RemoteKind, len: u64, inode: u64) -> Self {
        Self {
            kind,
            len,
            inode,
            fs: None,
            image_mtime: None,
            dev: 0,
            rdev: None,
        }
    }
}

use storage_owner::{
    lock_vfs_storage, open_executable_snapshot,
};

mod provider_accounting;
mod state_checkpoint;
mod state_delegated;
mod state_requests;
mod state_files;
mod state_locks;
mod state_storage;

use state_delegated::DelegatedDescription;
use state_storage::map_range_error;

fn duplicate_snapshot_fd(fd: i32) -> Result<i32, i32> {
    // The caller holds storage ownership: eviction cannot close/reuse the
    // cache fd before this request acquires its independent descriptor.
    // SAFETY: raw `fcntl(F_DUPFD_CLOEXEC)` takes only integers; `fd` is the cache
    // descriptor the caller holds under storage ownership, so it cannot be closed
    // or reused concurrently.
    let result = unsafe {
        rustos_svc_runtime::syscall::syscall3(
            linux_abi::SYS_FCNTL,
            fd as u64,
            linux_abi::F_DUPFD_CLOEXEC as u64,
            0,
        )
    };
    if result < 0 {
        Err((-result) as i32)
    } else {
        Ok(result as i32)
    }
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        // SAFETY: raw `close` takes only the integer `fd`; callers pass descriptors they
        // own and no longer use, and a bad number yields EBADF.
        unsafe {
            let _ = rustos_svc_runtime::syscall::syscall1(linux_abi::SYS_CLOSE, fd as u64);
        }
    }
}

/// Cached rootd supervisor endpoint (a generational kernel handle, so a stale
/// value after a rootd restart fails instead of reaching another object). Zero
/// means "not resolved". Invalidated on any transport failure.
static ROOTD_ENDPOINT: AtomicU64 = AtomicU64::new(0);
/// vfsd's own PID never changes for the life of the process.
static ROOTD_SUBJECT_PID: AtomicU64 = AtomicU64::new(0);

fn rootd_endpoint() -> Result<(u64, bool), i32> {
    // ORDERING: Acquire pairs with the Release stores below. The handle is a
    // self-contained integer and publishes no other memory, so this is stronger
    // than the value strictly needs; a stale value fails at the kernel, not here.
    let cached = ROOTD_ENDPOINT.load(Ordering::Acquire);
    if cached != 0 {
        return Ok((cached, true));
    }
    let endpoint = ipc::lookup_service_endpoint(IPC_SERVICE_ROOTD);
    if endpoint < 0 {
        return Err((-endpoint) as i32);
    }
    if endpoint == 0 {
        return Err(EIO);
    }
    // ORDERING: Release pairs with the Acquire load above; racing resolvers
    // store the same live handle or a newer one, and either is valid to use.
    ROOTD_ENDPOINT.store(endpoint as u64, Ordering::Release);
    Ok((endpoint as u64, false))
}

fn rootd_subject_pid() -> Result<u64, i32> {
    // ORDERING: Relaxed. The PID is immutable for the life of the process and
    // every writer stores the same value, so a racing first call is benign.
    let cached = ROOTD_SUBJECT_PID.load(Ordering::Relaxed);
    if cached != 0 {
        return Ok(cached);
    }
    // SAFETY: raw `getpid` syscall with no arguments and no memory access.
    let pid = unsafe { rustos_svc_runtime::syscall::syscall0(linux_abi::SYS_GETPID) };
    if pid <= 0 {
        return Err(EIO);
    }
    // ORDERING: Relaxed, see the load above; no other memory is published.
    ROOTD_SUBJECT_PID.store(pid as u64, Ordering::Relaxed);
    Ok(pid as u64)
}

fn rootd_checkpoint_request(op: u16) -> Result<RootdCheckpointRequest, i32> {
    let pid = rootd_subject_pid()?;
    // SAFETY: raw `gettid` syscall with no arguments and no memory access. The
    // TID is per thread, so it is never cached.
    let tid = unsafe { rustos_svc_runtime::syscall::syscall0(linux_abi::SYS_GETTID) };
    if tid <= 0 {
        return Err(EIO);
    }
    Ok(RootdCheckpointRequest::new(
        CommercialMaxProtocolHeader {
            version: COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
            protocol: COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
            op,
            subject_pid: pid,
            subject_tid: tid as u64,
            ..CommercialMaxProtocolHeader::default()
        },
        IPC_SERVICE_VFSD,
    ))
}

/// One synchronous rootd call. `Ok` means a well-formed reply envelope arrived
/// (its `status` may still be non-zero); `Err` is a transport failure, after
/// which nothing is known about whether rootd applied the request. A failed
/// call on a *cached* endpoint (typically a restarted rootd) is retried once
/// with a fresh lookup; every checkpoint op is idempotent by operation id.
fn rootd_checkpoint_transact(
    request: &RootdCheckpointRequest,
) -> Result<RootdCheckpointResponse, i32> {
    use rustos_user_abi::syscall::COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY;

    let header = request.prefix.header;
    let op = header.op;
    let request_len = request.wire_len().ok_or(EIO)?;
    let payload_capacity = match op {
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN => COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY,
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
        | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE => {
            rustos_component_model::provider_wire::BYTES
        }
        _ => 0,
    };
    let reply_capacity = RootdCheckpointResponse::PREFIX_LEN + payload_capacity;
    for attempt in 0..2 {
        let (endpoint, cached) = rootd_endpoint()?;
        let mut response = RootdCheckpointResponse::new(CommercialMaxProtocolHeader::default());
        let start = (option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some() && header.ticket != 0)
            .then(monotonic_nanos);
        // SAFETY: Both buffers cover their advertised lengths and remain live
        // across the synchronous call; the kernel retains neither pointer.
        let received = unsafe {
            ipc::call(
                endpoint,
                (request as *const RootdCheckpointRequest).cast::<u8>(),
                request_len,
                (&mut response as *mut RootdCheckpointResponse).cast::<u8>(),
                reply_capacity,
            )
        };
        control_profile::root_exchange(op, header.ticket, start, received);
        if received >= RootdCheckpointResponse::PREFIX_LEN as i64
            && received as usize <= reply_capacity
            && response.header == header
            && response.wire_len() == Some(received as usize)
        {
            return Ok(response);
        }
        // ORDERING: Release pairs with the Acquire load in `rootd_endpoint`;
        // the next call re-resolves. A concurrent store of a fresh handle may
        // be overwritten with 0, which only costs one extra lookup.
        ROOTD_ENDPOINT.store(0, Ordering::Release);
        if attempt == 0 && cached && received < 0 && received != -i64::from(ETIMEDOUT) {
            continue;
        }
        debug_line(&format!(
            "vfsd: checkpoint transport failed op={op} received={received} capacity={reply_capacity}"
        ));
        return Err(EIO);
    }
    Err(EIO)
}

fn call_rootd_compact_batch(proofs: &[ServiceCheckpointRecordWire]) -> Result<u64, i32> {
    let mut data = Vec::new();
    for proof in proofs {
        rustos_svc_runtime::checkpoint_idl::append_framed(&mut data, proof).map_err(|_| EIO)?;
    }
    let mut request = rootd_checkpoint_request(COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH)?;
    request.payload.get_mut(..data.len()).ok_or(EIO)?.copy_from_slice(&data);
    request.prefix.payload_len = data.len() as u32;
    let response = rootd_checkpoint_transact(&request)?;
    if response.status != 0 {
        return Err(response.status);
    }
    if response.payload_len != 0 || response.value1 != 0 || response.value0 >> proofs.len() != 0 {
        return Err(EPROTO);
    }
    Ok(response.value0)
}

fn call_rootd_checkpoint(
    op: u16,
    cursor: u64,
    record: Option<&ServiceCheckpointRecordWire>,
) -> Result<RootdCheckpointResponse, i32> {
    let mut request = rootd_checkpoint_request(op)?;
    request.prefix.cursor = cursor;
    if let Some(record) = record {
        if op == COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT
            && record.key_lo == VFSD_CHECKPOINT_HANDLE_TAG
        {
            request.prefix.header.ticket = control_profile::ticket(record.key_hi);
        }
        let bytes = rustos_svc_runtime::checkpoint_idl::encode(record).map_err(|_| EIO)?;
        if bytes.len() > request.payload.len() {
            return Err(EIO);
        }
        request.prefix.payload_len = bytes.len() as u32;
        request.payload[..bytes.len()].copy_from_slice(&bytes);
    }
    let response = rootd_checkpoint_transact(&request)?;
    if response.status != 0 {
        debug_line(&format!(
            "vfsd: checkpoint rejected op={op} errno={} key={:016x}:{:016x}",
            response.status,
            record.map_or(0, |value| value.key_hi),
            record.map_or(0, |value| value.key_lo)
        ));
        return Err(response.status);
    }
    Ok(response)
}

/// Rootd transport for `vfsd::checkpoint_batch`: one MUTATE_BATCH IPC per call.
struct RootdCheckpointTransport;

impl vfsd::checkpoint_batch::CheckpointTransport for RootdCheckpointTransport {
    fn mutate_batch(
        &mut self,
        _count: usize,
        payload: &[u8],
    ) -> Result<vfsd::checkpoint_batch::BatchReply, i32> {
        let mut request =
            rootd_checkpoint_request(COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH)?;
        if payload.is_empty() || payload.len() > request.payload.len() {
            return Err(EIO);
        }
        request.prefix.payload_len = payload.len() as u32;
        request.payload[..payload.len()].copy_from_slice(payload);
        let response = rootd_checkpoint_transact(&request)?;
        if response.status != 0 {
            debug_line(&format!(
                "vfsd: checkpoint batch rejected errno={} committed={}",
                response.status, response.value0
            ));
        }
        Ok(vfsd::checkpoint_batch::BatchReply {
            status: response.status,
            applied: response.value0,
            duplicates: response.value1,
        })
    }
}

fn call_rootd_charge_and_checkpoint_batch(
    frame: rustos_component_model::provider_wire::Frame,
    checkpoint_payload: &[u8],
) -> Result<(Option<rustos_component_model::provider_wire::Frame>, vfsd::checkpoint_batch::BatchReply), i32> {
    use rustos_component_model::provider_wire::{self, Operation, Phase};
    if !frame.valid() || frame.operation != Operation::Charge || frame.phase != Phase::Request {
        return Err(EINVAL);
    }
    let encoded_frame = provider_wire::encode(frame).map_err(|_| EINVAL)?;
    let mut request =
        rootd_checkpoint_request(COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH)?;
    request.prefix.header.ticket = control_profile::ticket(frame.session);
    let total = encoded_frame.len().checked_add(checkpoint_payload.len()).ok_or(EIO)?;
    if checkpoint_payload.is_empty() || total > request.payload.len() {
        return Err(EIO);
    }
    request.payload[..encoded_frame.len()].copy_from_slice(&encoded_frame);
    request.payload[encoded_frame.len()..total].copy_from_slice(checkpoint_payload);
    request.prefix.payload_len = total as u32;
    let mut latest = EAGAIN;
    for _ in 0..3 {
        match rootd_checkpoint_transact(&request) {
            Ok(response) => {
                if response.payload_len as usize == provider_wire::BYTES {
                    let ack = provider_wire::decode(&response.payload[..provider_wire::BYTES])
                        .map_err(|_| EPROTO)?;
                    ack.validate_ack(frame).map_err(|_| EPROTO)?;
                    return Ok((
                        Some(ack),
                        vfsd::checkpoint_batch::BatchReply {
                            status: response.status,
                            applied: response.value0,
                            duplicates: response.value1,
                        },
                    ));
                }
                if response.status != 0 && response.payload_len == 0 {
                    if matches!(response.status, 11 | 12 | 4 | 71 | 110) {
                        latest = response.status;
                        continue;
                    }
                    return Err(response.status);
                }
                return Err(EPROTO);
            }
            Err(err) if matches!(err, 11 | 12 | 4 | 71 | 110) => latest = err,
            Err(err) => return Err(err),
        }
    }
    Err(latest)
}

fn call_rootd_checkpoint_mutate_and_release(
    record: &ServiceCheckpointRecordWire,
    frame: rustos_component_model::provider_wire::Frame,
) -> Result<(u64, u64, Option<rustos_component_model::provider_wire::Frame>, i32), i32> {
    use rustos_component_model::provider_wire::{self, Operation, Phase};
    if !frame.valid()
        || !matches!(frame.operation, Operation::Release | Operation::Cancel)
        || frame.phase != Phase::Request
    {
        return Err(EINVAL);
    }
    let encoded_frame = provider_wire::encode(frame).map_err(|_| EINVAL)?;
    let encoded_record = rustos_svc_runtime::checkpoint_idl::encode(record).map_err(|_| EIO)?;
    let mut request =
        rootd_checkpoint_request(COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE)?;
    request.prefix.header.ticket = control_profile::ticket(record.key_hi);
    let total = encoded_frame.len().checked_add(encoded_record.len()).ok_or(EIO)?;
    if total > request.payload.len() {
        return Err(EIO);
    }
    request.payload[..encoded_frame.len()].copy_from_slice(&encoded_frame);
    request.payload[encoded_frame.len()..total].copy_from_slice(&encoded_record);
    request.prefix.payload_len = total as u32;
    let response = rootd_checkpoint_transact(&request)?;
    if response.status == 0 {
        if response.payload_len as usize != provider_wire::BYTES
            || response.value0 != record.revision
            || response.value1 > 1
        {
            return Err(EPROTO);
        }
        let ack = provider_wire::decode(&response.payload[..provider_wire::BYTES])
            .map_err(|_| EPROTO)?;
        ack.validate_ack(frame).map_err(|_| EPROTO)?;
        return Ok((record.revision, response.value1, Some(ack), 0));
    }
    if response.value1 == 1 && response.value0 == record.revision && response.payload_len == 0 {
        return Ok((record.revision, 0, None, response.status));
    }
    Err(response.status)
}

fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

fn checkpoint_revision_key(record: &ServiceCheckpointRecordWire) -> CheckpointRevisionKey {
    (
        record.parent_hi,
        record.parent_lo,
        record.key_hi,
        record.key_lo,
    )
}

fn checkpoint_suboperation(request: &VfsIpcRequest, ordinal: u64) -> (u64, u64) {
    let mut hi = request.operation_hi ^ 0x5646_5343_484b_0000_u64.rotate_left(ordinal as u32);
    let mut lo = request
        .operation_lo
        .wrapping_add(ordinal.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    if hi == 0 && lo == 0 {
        lo = 1;
    }
    // Keep both assignments explicit so future wire changes cannot silently
    // drop half of the base operation identity.
    hi ^= ordinal.rotate_left(17);
    if hi == 0 && lo == 0 {
        lo = 1;
    }
    (hi, lo)
}

fn checkpoint_handle_record(
    remote_id: u64,
    handle: &RemoteHandle,
    last_mutation: u16,
    last_start: u64,
    last_result: u64,
) -> Result<ServiceCheckpointRecordWire, i32> {
    if remote_id == 0
        || handle.refs != 1
        || handle.path.is_empty()
        || handle.path.len() > VFS_IPC_PATH_CAPACITY
    {
        return Err(EINVAL);
    }
    let mut record = ServiceCheckpointRecordWire {
        key_hi: remote_id,
        key_lo: VFSD_CHECKPOINT_HANDLE_TAG,
        ..ServiceCheckpointRecordWire::default()
    };
    let path_len = u32::try_from(handle.path.len()).map_err(|_| EOVERFLOW)?;
    let refs = u32::try_from(handle.refs).map_err(|_| EOVERFLOW)?;
    let wire = OpenDescriptionCheckpointWire {
        version: handle.checkpoint_version,
        kind: handle_kind_u16(handle.kind),
        last_mutation,
        reserved0: 0,
        path_len,
        refs,
        cursor: handle.cursor,
        len: handle.len,
        status_flags: handle.status_flags,
        content_identity: path_inode(handle.path.as_bytes()),
        last_start,
        last_result,
    };
    // SAFETY: `wire` is a live local `repr(C)` OpenDescriptionCheckpointWire whose
    // size is const-asserted to 64 bytes with no padding, so every byte is
    // initialized; the view is read-only and copied immediately.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&wire as *const OpenDescriptionCheckpointWire).cast::<u8>(),
            size_of::<OpenDescriptionCheckpointWire>(),
        )
    };
    record.value_len = bytes.len() as u32;
    record.value[..bytes.len()].copy_from_slice(bytes);
    Ok(record)
}

fn checkpoint_handle_tombstone(remote_id: u64) -> Result<ServiceCheckpointRecordWire, i32> {
    if remote_id == 0 {
        return Err(EINVAL);
    }
    Ok(ServiceCheckpointRecordWire {
        key_hi: remote_id,
        key_lo: VFSD_CHECKPOINT_HANDLE_TAG,
        flags: SERVICE_CHECKPOINT_FLAG_TOMBSTONE,
        ..ServiceCheckpointRecordWire::default()
    })
}

fn remote_kind_from_u16(kind: u16) -> Option<RemoteKind> {
    match kind {
        rustos_user_abi::syscall::VFS_IPC_HANDLE_KIND_FILE => Some(RemoteKind::File),
        rustos_user_abi::syscall::VFS_IPC_HANDLE_KIND_DIR => Some(RemoteKind::Directory),
        rustos_user_abi::syscall::VFS_IPC_HANDLE_KIND_DEVICE => Some(RemoteKind::Device),
        rustos_user_abi::syscall::VFS_IPC_HANDLE_KIND_INOTIFY => Some(RemoteKind::Inotify),
        _ => None,
    }
}

fn cursor_mutation_prepared(handle: &RemoteHandle) -> bool {
    vfsd::cursor_sync::is_cursor_mutation_prepared(handle.last_mutation)
}

fn checkpoint_handle_key(token: u64) -> CheckpointRevisionKey {
    (0, 0, token, VFSD_CHECKPOINT_HANDLE_TAG)
}

fn poll_ready_bits(requested: u32) -> u32 {
    requested
        & (linux_abi::EPOLLIN
            | linux_abi::EPOLLPRI
            | linux_abi::EPOLLOUT
            | linux_abi::EPOLLERR
            | linux_abi::EPOLLHUP)
}

fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_VFSD {
        return Err(EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_VFSD_OP_MOUNT_GRAPH
        | COMMERCIAL_MAX_VFSD_OP_PATH_RESOLVE
        | COMMERCIAL_MAX_VFSD_OP_FD_TABLE_PLAN
        | COMMERCIAL_MAX_VFSD_OP_DIRECTORY_CURSOR
        | COMMERCIAL_MAX_VFSD_OP_FILE_CURSOR
        | COMMERCIAL_MAX_VFSD_OP_METADATA_POLICY => Ok(()),
        COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg1 == 0
                && request.arg2 == 0
                && request.arg3 == 0 =>
        {
            Ok(())
        }
        _ => Err(EINVAL),
    }
}

fn commercial_request_path(request: &CommercialMaxProtocolRequest) -> Option<&str> {
    str::from_utf8(request.path.get(..request.path_len as usize)?).ok()
}

fn fill_handle_descriptors(
    state: &VfsState,
    response: &mut CommercialMaxProtocolResponse,
    kind: RemoteKind,
) {
    let mut total = 0_u64;
    for (index, (id, handle)) in state
        .handles
        .iter()
        .filter(|(_, handle)| handle.kind == kind)
        .enumerate()
    {
        total += 1;
        if index < COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS {
            response.descriptors[index] =
                vfs_descriptor(handle.path.as_str(), response.header.op, *id, handle.cursor);
            response.descriptor_count = (index + 1) as u16;
        }
    }
    response.value0 = total;
}

fn vfs_descriptor(
    label: &str,
    op: u16,
    value0: u64,
    value1: u64,
) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_VFSD,
        op,
        flags: 0,
        service_id: IPC_SERVICE_VFSD,
        value0,
        value1,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    copy_label(label, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn vfs_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_VFSD as u64) << 32) | u64::from(op),
        service_id: IPC_SERVICE_VFSD,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    copy_label(label, &mut capability.label, &mut capability.label_len);
    capability
}

fn copy_label(label: &str, target: &mut [u8], len: &mut u16) {
    let bytes = label.as_bytes();
    let count = bytes.len().min(target.len());
    target[..count].copy_from_slice(&bytes[..count]);
    *len = count as u16;
}

#[derive(Clone)]
pub(crate) struct DirEntry {
    pub(crate) cookie: u64,
    pub(crate) name: String,
    pub(crate) kind: RemoteKind,
}

impl DirEntry {
    pub(crate) fn new(name: &str, kind: RemoteKind) -> Self {
        Self {
            cookie: 0,
            name: name.to_string(),
            kind,
        }
    }

    fn from_fs(entry: storage_core::fs::FsDirEntry) -> Self {
        Self {
            cookie: entry.cookie,
            name: entry.name,
            kind: RemoteKind::from_fs(entry.kind),
        }
    }
}

pub(crate) const VFS_DEVICE_ACCESS_NULL: u16 =
    rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_COMPAT + 1;
pub(crate) const VFS_DEVICE_ACCESS_URANDOM: u16 =
    rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_COMPAT + 2;
pub(crate) const VFS_DEVICE_ACCESS_ZERO: u16 =
    rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_COMPAT + 3;
pub(crate) const VFS_DEVICE_ACCESS_FULL: u16 =
    rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_COMPAT + 4;

fn is_input_device_node(path: &str) -> bool {
    matches!(path, "/dev/input0" | "/dev/input/event0")
}

fn device_access_for_path(path: &str) -> u64 {
    match path {
        "/dev/input0" => rustos_user_abi::syscall::INPUTD_ACCESS_NATIVE as u64,
        "/dev/input/event0" => rustos_user_abi::syscall::INPUTD_ACCESS_EVDEV as u64,
        "/dev/dri/card0" => rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_COMPAT as u64,
        "/dev/dri/renderD128" => rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_RENDER as u64,
        "/dev/null" => VFS_DEVICE_ACCESS_NULL as u64,
        "/dev/urandom" | "/dev/random" => VFS_DEVICE_ACCESS_URANDOM as u64,
        "/dev/zero" => VFS_DEVICE_ACCESS_ZERO as u64,
        "/dev/full" => VFS_DEVICE_ACCESS_FULL as u64,
        _ => 0,
    }
}

// RING3-MIGRATION-REFERENCE END: vfsd ring3-owned VFS policy.
