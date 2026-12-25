//! AF_UNIX listener binding, SO_PEERCRED acceptance, and nonblocking frame reads.
//!
//! - **Owner:** `runtimed` owns control socket setup and peer credential checks.
//! - **Boundary:** Paths, socket fds, `ucred` payloads, and client bytes are untrusted.
//! - **Lifecycle:** Validate path, socket/bind/chmod/listen, accept nonblocking, read exact frame.
//! - **Concurrency:** Called by bootstrap or dedicated ingress thread without broker locks.
//! - **Failure:** Closes owned fds on every error path; rejects invalid credentials with `EPROTO`.
//! - **Forbidden:** Path-based authorization or descriptor leaks on failed setup.
//! - **Evidence:** `runtimed::socket::tests`.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::runtime_transactions::{Outcome, TransactionKey};
use runtime_control::protocol::{MAX_RUNTIME_TRANSACTION_WATCHERS, MAX_TRANSACTION_LIFETIME_NS, REQUEST_FLAG_QUERY};
use runtime_control::RuntimeRunningProgram;
use rustos_user_abi::syscall::IPC_SERVICE_UISERVER;

use crate::classes::SOCKET_REQUEST_BUDGET;
use crate::turn::{drain_budgeted, Served};
#[cfg(test)]
use crate::{running_programs_digest, MAX_RUNTIME_PROGRAMS};
use crate::{
    boot_line, op_carries_program_payload, LAUNCH_TARGET_NEW_SESSION,
    MAX_LAUNCH_RETRY_BACKOFF, MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK, MAX_RUNTIME_WATCHERS, OP_NOTIFY_READY,
    OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, OP_SNAPSHOT_RUNNING_PROGRAMS,
    OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF,
    RUNTIME_WATCH_MAX_WAIT_MS, SERVICE_REQUEST_TIMEOUT, STORAGE_NOT_READY_RETRY_BACKOFF,
    UI_SERVER_EXEC_PATH,
};
use crate::{BrokerState, LaunchEntry, RuntimeRequest, RuntimeResponse};

use super::{PendingRuntimeClient, RequestReadProgress, RuntimePeerCredentials};

pub(crate) fn bind_listener(path: &str) -> Result<UnixListener, i32> {
    let started_at = Instant::now();
    bind_timing("begin", started_at);

    // Validate the path before obtaining the descriptor. CString::new can
    // reject an embedded NUL; doing it after socket() leaked that descriptor
    // on the error path of an otherwise fallible bootstrap operation.
    let path = CString::new(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: `socket` takes only integer arguments; the result is checked for
    // failure immediately below and, on success, is owned by this function until
    // it is closed on an error path or moved into the UnixListener.
    let socket_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if socket_fd < 0 {
        return Err(last_errno());
    }
    bind_timing("socket", started_at);

    // SAFETY: `path` is a live NUL-terminated CString (embedded NULs were rejected
    // above), valid for the duration of the call.
    let unlink_rc = unsafe { libc::unlink(path.as_ptr()) };
    if unlink_rc < 0 {
        let err = last_errno();
        if err != libc::ENOENT {
            // SAFETY: `socket_fd` is the descriptor created above and not yet moved into a
            // listener; closing it once on this error path cannot double-close.
            let _ = unsafe { libc::close(socket_fd) };
            return Err(err);
        }
    }
    bind_timing("unlink", started_at);

    let path_bytes = path.as_bytes_with_nul();
    // SAFETY: `sockaddr_un` is a plain C struct of integers and a byte array, for
    // which the all-zero bit pattern is valid.
    let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path_bytes.len() > addr.sun_path.len() {
        // SAFETY: `socket_fd` is still exclusively owned here (see above); closed once.
        let _ = unsafe { libc::close(socket_fd) };
        return Err(libc::ENAMETOOLONG);
    }
    for (index, byte) in path_bytes.iter().enumerate() {
        addr.sun_path[index] = *byte as libc::c_char;
    }

    // SAFETY: `addr` is a live, zero-initialized `sockaddr_un` with a validated path,
    // and the length passed is exactly its size; `socket_fd` is a valid socket.
    let bind_rc = unsafe {
        libc::bind(
            socket_fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        let err = last_errno();
        // SAFETY: `socket_fd` is still exclusively owned here; closed once on error.
        let _ = unsafe { libc::close(socket_fd) };
        return Err(err);
    }
    bind_timing("bind", started_at);

    // This broker serves cross-UID clients. VFS write permission admits a
    // connection; authenticated SO_PEERCRED still gates broker operations.
    // SAFETY: `path` is the live NUL-terminated path in the protected /run.
    if unsafe { libc::chmod(path.as_ptr(), 0o666) } < 0 {
        let err = last_errno();
        // SAFETY: this function still owns both the new socket and its name.
        unsafe { libc::close(socket_fd); libc::unlink(path.as_ptr()); }
        return Err(err);
    }

    // SAFETY: `listen` takes the live descriptor `socket_fd` and an integer backlog.
    if unsafe { libc::listen(socket_fd, 16) } < 0 {
        let err = last_errno();
        // SAFETY: `socket_fd` is still exclusively owned here; closed once on error.
        let _ = unsafe { libc::close(socket_fd) };
        return Err(err);
    }
    bind_timing("listen", started_at);

    // SAFETY: `socket_fd` is a valid, bound, listening socket owned only by this
    // function (every error path above closed it and returned), so the
    // UnixListener takes sole ownership and closes it exactly once.
    Ok(unsafe { UnixListener::from_raw_fd(socket_fd) })
}

/// Keep the few bootstrap socket checkpoints visible in the kernel timestamp
/// stream. They happen once per service start and make a blocked local-socket
/// setup distinguishable from scheduler or loader delay without enabling the
/// high-volume runtime trace.
fn bind_timing(stage: &str, started_at: Instant) {
    crate::debug_line(
        format!(
            "runtimed: bind listener stage={stage} elapsed_ms={}",
            started_at.elapsed().as_millis()
        )
        .as_str(),
    );
}


pub(crate) fn read_request_progress(client: &mut PendingRuntimeClient) -> Result<RequestReadProgress, i32> {
    let request_bytes = crate::util::as_bytes_mut(&mut client.request);
    while client.bytes_read < request_bytes.len() {
        if Instant::now() >= client.deadline {
            return Err(libc::ETIMEDOUT);
        }
        match client.stream.read(&mut request_bytes[client.bytes_read..]) {
            Ok(0) => return Err(libc::EPIPE),
            Ok(read) => client.bytes_read += read,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                return Ok(RequestReadProgress::Pending);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(crate::util::io_errno(err)),
        }
    }
    if Instant::now() >= client.deadline {
        return Err(libc::ETIMEDOUT);
    }
    Ok(RequestReadProgress::Complete)
}

pub(crate) fn write_runtime_error(stream: &mut UnixStream, err: i32) {
    let _ = crate::util::write_response(
        stream,
        RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: 0,
            status: -err,
            count: 0,
        },
    );
}

pub(crate) fn accept_runtime_client(
    listener: &UnixListener,
) -> std::io::Result<(UnixStream, RuntimePeerCredentials)> {
    // SAFETY: null address pointers are the documented form of `accept4` when the peer
    // address is not wanted; the listener fd is borrowed from `listener`, which
    // outlives the call.
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor returned by `accept4` (checked non-negative
    // above) with no other owner, so `UnixStream` takes unique ownership.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let peer = runtime_peer_credentials(stream.as_raw_fd())?;
    Ok((stream, peer))
}

fn runtime_peer_credentials(fd: i32) -> std::io::Result<RuntimePeerCredentials> {
    // SAFETY: `ucred` is a plain C struct of integers; all-zero is a valid value.
    let mut credentials = unsafe { std::mem::zeroed::<libc::ucred>() };
    let mut credentials_len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `credentials` and `credentials_len` are live locals; the length passed
    // is exactly the size of `ucred`, so the kernel writes at most that many bytes
    // and updates the length, which is verified afterwards.
    let status = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast::<libc::c_void>(),
            &mut credentials_len,
        )
    };
    if status < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if credentials_len as usize != size_of::<libc::ucred>() || credentials.pid <= 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EPROTO));
    }
    Ok(RuntimePeerCredentials {
        pid: credentials.pid,
    })
}


fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

