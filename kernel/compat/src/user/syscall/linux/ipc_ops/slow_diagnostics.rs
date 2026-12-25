//! Rate-limited diagnostics for slow IPC calls, service roundtrips, and replies.
//!
//! - **Owner:** `kernel-compat` owns slow-IPC elapsed-time formatting and the
//!   shared per-second log gate for debugcon output.
//! - **Boundary:** request slices are inspected read-only and bounds-checked
//!   before decoding a `vfsd` opcode label.
//! - **Lifecycle:** stateless helpers gated by `SLOW_IPC_LOG_RATE_STATE` and
//!   `debug::enabled!(compat, info)`.
//! - **Concurrency:** `diagnostic_rate_limit_permit` arbitrates the single
//!   atomic rate-limit word without taking any IPC or registry lock.
//! - **Failure:** disabled logging, sub-threshold durations, or exhausted rate
//!   permits return silently without affecting syscall outcomes.
//! - **Forbidden:** no unbounded debugcon logging and no lock acquisition on
//!   the slow-log path.
//! - **Evidence:** `ipc-call`.

use super::*;

static SLOW_IPC_LOG_RATE_STATE: AtomicU64 = AtomicU64::new(u64::MAX);



pub(in crate::user::syscall::linux) fn ticks_elapsed_ms(start_ticks: u64, end_ticks: u64) -> u64 {
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    end_ticks
        .saturating_sub(start_ticks)
        .saturating_mul(1000)
        .saturating_div(ticks_per_second)
}

pub(in crate::user::syscall::linux) fn maybe_log_slow_ipc<F>(elapsed_ms: u64, log: F)
where
    F: FnOnce(),
{
    if !debug::enabled!(compat, info) || elapsed_ms < SLOW_IPC_THRESHOLD_MS {
        return;
    }
    let ticks_per_second = crate::arch::rtc::ticks_per_second().max(1);
    let window = crate::arch::rtc::ticks() / ticks_per_second;
    if !diagnostic_rate_limit_permit(
        &SLOW_IPC_LOG_RATE_STATE,
        window,
        MAX_SLOW_IPC_LOGS_PER_SECOND as u8,
    ) {
        return;
    }
    log();
}

#[allow(
    clippy::too_many_arguments,
    reason = "diagnostic-only phase timestamps remain explicit so call-site ordering is reviewable"
)]
pub(in crate::user::syscall::linux) fn log_slow_ipc_call(
    kind: &str,
    endpoint: u64,
    start_ticks: u64,
    copy_ticks: u64,
    export_ticks: u64,
    send_ticks: u64,
    wait_ticks: u64,
    write_ticks: u64,
    request_len: usize,
    response_len: usize,
) {
    let total_ms = ticks_elapsed_ms(start_ticks, write_ticks);
    maybe_log_slow_ipc(total_ms, || {
        let copy_ms = ticks_elapsed_ms(start_ticks, copy_ticks);
        let export_ms = ticks_elapsed_ms(copy_ticks, export_ticks);
        let send_ms = ticks_elapsed_ms(export_ticks, send_ticks);
        let wait_ms = ticks_elapsed_ms(send_ticks, wait_ticks);
        let write_ms = ticks_elapsed_ms(wait_ticks, write_ticks);
        debug::println_serialized(format_args!(
            "ipc slow {}: endpoint={} total_ms={} copy_ms={} export_ms={} send_ms={} wait_ms={} write_ms={} request_len={} response_len={}",
            kind,
            endpoint,
            total_ms,
            copy_ms,
            export_ms,
            send_ms,
            wait_ms,
            write_ms,
            request_len,
            response_len,
        ));
    });
}

fn vfs_op_label(op: u16) -> &'static str {
    use rustos_user_abi::syscall::{
        VFS_IPC_OP_ACCESS, VFS_IPC_OP_BULK_READ, VFS_IPC_OP_CHDIR, VFS_IPC_OP_CHECKPOINT_ACK,
        VFS_IPC_OP_CHECKPOINT_ACK_BATCH, VFS_IPC_OP_CHMOD, VFS_IPC_OP_CHOWN, VFS_IPC_OP_CLOSE,
        VFS_IPC_OP_CURSOR_SETTLE, VFS_IPC_OP_DUP, VFS_IPC_OP_FALLOCATE, VFS_IPC_OP_FCHMOD,
        VFS_IPC_OP_FCHOWN, VFS_IPC_OP_FCNTL, VFS_IPC_OP_FILE_IDENTITY, VFS_IPC_OP_FSTAT,
        VFS_IPC_OP_FSYNC, VFS_IPC_OP_FTRUNCATE, VFS_IPC_OP_GETCWD, VFS_IPC_OP_GETDENTS64,
        VFS_IPC_OP_INOTIFY_ADD_WATCH, VFS_IPC_OP_INOTIFY_INIT, VFS_IPC_OP_INOTIFY_RM_WATCH,
        VFS_IPC_OP_LIBRARY_READ, VFS_IPC_OP_LIFECYCLE, VFS_IPC_OP_LINKAT, VFS_IPC_OP_LSEEK,
        VFS_IPC_OP_MKDIR, VFS_IPC_OP_MKNOD, VFS_IPC_OP_MOUNT, VFS_IPC_OP_NEWFSTATAT,
        VFS_IPC_OP_OPENAT, VFS_IPC_OP_POLL_QUERY, VFS_IPC_OP_PREAD64, VFS_IPC_OP_PWRITE64,
        VFS_IPC_OP_READ, VFS_IPC_OP_READLINKAT, VFS_IPC_OP_RENAMEAT2, VFS_IPC_OP_SET_ATTRS,
        VFS_IPC_OP_STATFS, VFS_IPC_OP_STATX, VFS_IPC_OP_SYMLINKAT, VFS_IPC_OP_UMOUNT2,
        VFS_IPC_OP_UNIX_SOCKET_LOOKUP, VFS_IPC_OP_UNIX_SOCKET_ROLLBACK, VFS_IPC_OP_UNLINKAT,
        VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL, VFS_IPC_OP_WRITE,
    };
    match op {
        VFS_IPC_OP_OPENAT => "OPENAT",
        VFS_IPC_OP_CLOSE => "CLOSE",
        VFS_IPC_OP_DUP => "DUP",
        VFS_IPC_OP_READ => "READ",
        VFS_IPC_OP_WRITE => "WRITE",
        VFS_IPC_OP_PREAD64 => "PREAD64",
        VFS_IPC_OP_LSEEK => "LSEEK",
        VFS_IPC_OP_FSTAT => "FSTAT",
        VFS_IPC_OP_FTRUNCATE => "FTRUNCATE",
        VFS_IPC_OP_GETDENTS64 => "GETDENTS64",
        VFS_IPC_OP_FCNTL => "FCNTL",
        VFS_IPC_OP_STATX => "STATX",
        VFS_IPC_OP_NEWFSTATAT => "NEWFSTATAT",
        VFS_IPC_OP_READLINKAT => "READLINKAT",
        VFS_IPC_OP_ACCESS => "ACCESS",
        VFS_IPC_OP_GETCWD => "GETCWD",
        VFS_IPC_OP_CHDIR => "CHDIR",
        VFS_IPC_OP_MKDIR => "MKDIR",
        VFS_IPC_OP_MOUNT => "MOUNT",
        VFS_IPC_OP_UMOUNT2 => "UMOUNT2",
        VFS_IPC_OP_UNLINKAT => "UNLINKAT",
        VFS_IPC_OP_POLL_QUERY => "POLL_QUERY",
        VFS_IPC_OP_LIFECYCLE => "LIFECYCLE",
        VFS_IPC_OP_CURSOR_SETTLE => "CURSOR_SETTLE",
        VFS_IPC_OP_CHECKPOINT_ACK => "CHECKPOINT_ACK",
        VFS_IPC_OP_FILE_IDENTITY => "FILE_IDENTITY",
        VFS_IPC_OP_LIBRARY_READ => "LIBRARY_READ",
        VFS_IPC_OP_PWRITE64 => "PWRITE64",
        VFS_IPC_OP_FSYNC => "FSYNC",
        VFS_IPC_OP_RENAMEAT2 => "RENAMEAT2",
        VFS_IPC_OP_STATFS => "STATFS",
        VFS_IPC_OP_SYMLINKAT => "SYMLINKAT",
        VFS_IPC_OP_SET_ATTRS => "SET_ATTRS",
        VFS_IPC_OP_MKNOD => "MKNOD",
        VFS_IPC_OP_CHMOD => "CHMOD",
        VFS_IPC_OP_FCHMOD => "FCHMOD",
        VFS_IPC_OP_FALLOCATE => "FALLOCATE",
        VFS_IPC_OP_CHOWN => "CHOWN",
        VFS_IPC_OP_FCHOWN => "FCHOWN",
        VFS_IPC_OP_LINKAT => "LINKAT",
        VFS_IPC_OP_INOTIFY_INIT => "INOTIFY_INIT",
        VFS_IPC_OP_INOTIFY_ADD_WATCH => "INOTIFY_ADD_WATCH",
        VFS_IPC_OP_INOTIFY_RM_WATCH => "INOTIFY_RM_WATCH",
        VFS_IPC_OP_BULK_READ => "BULK_READ",
        VFS_IPC_OP_CHECKPOINT_ACK_BATCH => "CHECKPOINT_ACK_BATCH",
        VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL => "WIN32_DIR_NOTIFY_POLL",
        VFS_IPC_OP_UNIX_SOCKET_LOOKUP => "UNIX_SOCKET_LOOKUP",
        VFS_IPC_OP_UNIX_SOCKET_ROLLBACK => "UNIX_SOCKET_ROLLBACK",
        _ => "UNKNOWN",
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "diagnostic-only phase timestamps remain explicit so call-site ordering is reviewable"
)]
pub(in crate::user::syscall::linux) fn log_slow_service_ipc_call(
    kind: &str,
    service_id: u64,
    endpoint: u64,
    path: &'static str,
    request: &[u8],
    start_ticks: u64,
    send_ticks: u64,
    wait_ticks: u64,
    write_ticks: u64,
    response_len: usize,
) {
    let total_ms = ticks_elapsed_ms(start_ticks, write_ticks);
    maybe_log_slow_ipc(total_ms, || {
        let send_ms = ticks_elapsed_ms(start_ticks, send_ticks);
        let wait_ms = ticks_elapsed_ms(send_ticks, wait_ticks);
        let write_ms = ticks_elapsed_ms(wait_ticks, write_ticks);
        if service_id == linux_abi::IPC_SERVICE_VFSD && request.len() >= 4 {
            let op = u16::from_ne_bytes([request[2], request[3]]);
            debug::println_serialized(format_args!(
                "ipc slow {}: endpoint={} total_ms={} copy_ms=0 export_ms=0 send_ms={} wait_ms={} write_ms={} request_len={} response_len={} service=vfsd op={}({}) path={}",
                kind,
                endpoint,
                total_ms,
                send_ms,
                wait_ms,
                write_ms,
                request.len(),
                response_len,
                vfs_op_label(op),
                op,
                path,
            ));
        } else {
            debug::println_serialized(format_args!(
                "ipc slow {}: endpoint={} total_ms={} copy_ms=0 export_ms=0 send_ms={} wait_ms={} write_ms={} request_len={} response_len={} service={} path={}",
                kind,
                endpoint,
                total_ms,
                send_ms,
                wait_ms,
                write_ms,
                request.len(),
                response_len,
                service_id,
                path,
            ));
        }
    });
}

pub(in crate::user::syscall::linux) fn log_slow_ipc_reply(
    kind: &str,
    reply: u64,
    start_ticks: u64,
    copy_ticks: u64,
    reply_ticks: u64,
    response_len: usize,
) {
    let total_ms = ticks_elapsed_ms(start_ticks, reply_ticks);
    maybe_log_slow_ipc(total_ms, || {
        let copy_ms = ticks_elapsed_ms(start_ticks, copy_ticks);
        let reply_ms = ticks_elapsed_ms(copy_ticks, reply_ticks);
        debug::println_serialized(format_args!(
            "ipc slow {}: reply={} total_ms={} copy_ms={} reply_ms={} response_len={}",
            kind, reply, total_ms, copy_ms, reply_ms, response_len,
        ));
    });
}

