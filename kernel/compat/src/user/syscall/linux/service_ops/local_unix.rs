//! Linux `AF_UNIX` socket syscalls over kernel-local [`UnixSocketHandle`].
//!
//! - **Owner:** `kernel-compat` owns Linux socket syscall ABI, user copies,
//!   blocking/timeouts, wakeups, `SCM_RIGHTS` fd installation/acquisition, and
//!   `vfsd` filesystem-node creation/stat/unlink; `kernel-ps` owns socket
//!   state, channels, bind namespace, and readiness (`user/unix_socket.rs`).
//! - **Boundary:** All user pointers, lengths, `sockaddr_un`, `msghdr`,
//!   `cmsghdr`, fds, and socket options are untrusted. Every user copy and
//!   `vfsd` IPC completes with no `LocalFdObject` or `UnixSocketNamespace`
//!   lock held.
//! - **Lifecycle:** Create/install descriptor(s) in process `HandleTable`;
//!   dup/fork/exec/exit settle via `ServiceHandleRef::UnixSocket`; final close
//!   drains unread `PassedHandle`s iteratively without recursion.
//! - **Concurrency:** Blocking operations wait on `local_wait` generation via
//!   `WAITSET_PROVIDER_KERNEL` with optional `SO_RCVTIMEO`/`SO_SNDTIMEO` RTC
//!   deadlines; wakes are published after every lock is released.
//! - **Failure:** `EPIPE` queues `SIGPIPE` unless `MSG_NOSIGNAL`; `EINTR` only
//!   when no progress was made; `EMFILE`/copy-out errors roll back installed fds
//!   and release all acquired `PassedHandle`s.
//! - **Forbidden:** Holding any socket/namespace lock across user copy, sleep,
//!   wake, `vfsd` IPC, or `PassedHandle` drop; routing `AF_UNIX` to `netd`.
//! - **Evidence:** `userspace-wait-set`, `vfs-open-description`.

use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;

use kernel_ps::api::{
    LocalWake, PassedHandle, SocketCredentials, UNIX_MAX_PATH_LEN, UNIX_MAX_SCM_RIGHTS,
    UnixAddress, UnixNamespaceKey, UnixSocketError, UnixSocketHandle, UnixSocketType,
};
use rustos_user_abi::syscall::{
    VFS_IPC_OP_MKNOD, VFS_IPC_OP_UNIX_SOCKET_LOOKUP, VFS_IPC_OP_UNIX_SOCKET_ROLLBACK,
    VFS_MKNOD_S_IFSOCK,
};

use super::super::broker_ops::waitset_broker_ops::wake_local_fd_object;
use super::super::kernel_vfs::{self, AT_FDCWD, MetaLookupOutcome, MknodOutcome};
use kernel_vfs::types::{VfsIdentity, VfsMeta, VfsNodeKind, W_OK, makedev};
use super::local_fd::wait_local_wouldblock;
use super::vfs_meta::{
    UserCopyMode, copy_iovec_prefix_with_mode, iovec_payload_total_len,
    read_current_iovecs_inline_with_mode,
    read_iovec_prefix_with_mode, write_iovec_payload_with_mode, write_msghdr_name,
    write_sockaddr_payload_with_mode, write_sockopt_payload,
};
use super::*;
use crate::arch::rtc::Deadline;

const LINUX_ENFILE: i64 = 23;
const LINUX_ENOBUFS: i64 = 105;
const LINUX_ENAMETOOLONG: i64 = 36;
const LINUX_EDESTADDRREQ: i64 = 89;
const LINUX_ENOPROTOOPT: i64 = 92;
const LINUX_EPROTONOSUPPORT: i64 = 93;
const LINUX_ESOCKTNOSUPPORT: i64 = 94;
const LINUX_EAFNOSUPPORT: i64 = 97;
const LINUX_EADDRINUSE: i64 = 98;
const LINUX_EADDRNOTAVAIL: i64 = 99;
const LINUX_ECONNRESET: i64 = 104;
const LINUX_EISCONN: i64 = 106;
const LINUX_ECONNREFUSED: i64 = 111;

const AF_UNSPEC: u16 = 0;
const SO_RCVTIMEO: u64 = 20;
const SO_SNDTIMEO: u64 = 21;
const MSG_WAITALL: u64 = 0x100;
const SOCK_TYPE_MASK: u64 = 0xf;
const SOCK_ACCEPTED_FLAGS: u64 = linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC;
pub(super) const MAX_UNIX_IO_BYTES: usize = 1024 * 1024;
const MAX_CONTROL_BYTES: usize = 64 * 1024;

struct PinnedUnixSocket(UnixSocketHandle);

impl Drop for PinnedUnixSocket {
    fn drop(&mut self) {
        release_service_handle_refs_bounded(&[ServiceHandleRef::UnixSocket(self.0.clone())]);
    }
}

fn pin_unix_socket(fd: u64) -> Option<PinnedUnixSocket> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        match process_state.handles().get(fd) {
            Some(multitask::KernelHandle::UnixSocket(sock))
                if sock.try_acquire_descriptor_reference() =>
            {
                Some(PinnedUnixSocket(sock.clone()))
            }
            _ => None,
        }
    })
    .flatten()
}

/// Process id of the peer of the connected stream socket `fd`, or `None` when
/// `fd` is not a connected socket of the caller.
pub(in crate::user::syscall) fn connected_peer_pid(fd: u64) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    let pid = sock.0.peer_credentials().pid();
    (pid > 0).then_some(pid as u64)
}

fn current_credentials() -> SocketCredentials {
    let pid = multitask::current_user_process_id().unwrap_or(0) as i32;
    let (uid, gid) = multitask::with_current_process_credentials(|sec| (sec.euid(), sec.egid()))
        .unwrap_or((0, 0));
    SocketCredentials::new(pid, uid, gid)
}

fn publish_wake(wake: Option<LocalWake>) {
    if let Some(wake) = wake {
        wake_local_fd_object(wake.token, wake.generation);
    }
}

fn unix_error_errno(err: UnixSocketError) -> i64 {
    match err {
        UnixSocketError::WouldBlock { .. } | UnixSocketError::PeerWouldBlock { .. } => LINUX_EAGAIN,
        UnixSocketError::BrokenPipe => LINUX_EPIPE,
        UnixSocketError::ConnectionRefused => LINUX_ECONNREFUSED,
        UnixSocketError::ConnectionReset => LINUX_ECONNRESET,
        UnixSocketError::AddressInUse => LINUX_EADDRINUSE,
        UnixSocketError::AddressNotAvailable => LINUX_EADDRNOTAVAIL,
        UnixSocketError::AlreadyConnected => LINUX_EISCONN,
        UnixSocketError::NotConnected => LINUX_ENOTCONN,
        UnixSocketError::InvalidArgument => LINUX_EINVAL,
        UnixSocketError::OperationNotSupported => LINUX_EOPNOTSUPP,
        UnixSocketError::MessageTooLong => LINUX_EMSGSIZE,
        UnixSocketError::TooManyObjects => LINUX_ENFILE,
        UnixSocketError::NoMemory => LINUX_ENOMEM,
        UnixSocketError::NoBufferSpace => LINUX_ENOBUFS,
        UnixSocketError::DestinationRequired => LINUX_EDESTADDRREQ,
    }
}

fn raise_sigpipe() {
    let (Some(process_id), Some(thread_id)) = (
        multitask::current_user_process_id(),
        multitask::current_user_thread_id(),
    ) else {
        return;
    };
    for _ in 0..8 {
        if multitask::queue_linux_signal(process_id, thread_id, linux_abi::SIGPIPE).is_ok() {
            return;
        }
        multitask::cond_resched();
    }
}

fn deadline_from_us(timeout_us: Option<u64>) -> Option<Deadline> {
    let us = timeout_us?;
    if us == 0 {
        return None;
    }
    Some(Deadline::after_nanos(us.saturating_mul(1_000)))
}

// ---- Address parsing / encoding & vfsd helpers ----------------------------

enum ParsedUnixAddr {
    Unspec,
    Abstract(Vec<u8>),
    Pathname(alloc::string::String, Vec<u8>),
}

fn read_user_unix_addr(addr_ptr: u64, addrlen: u64) -> Result<ParsedUnixAddr, i64> {
    let len = usize::try_from(addrlen).map_err(|_| LINUX_EINVAL)?;
    if len < 2 || len > 2 + UNIX_MAX_PATH_LEN {
        return Err(LINUX_EINVAL);
    }
    let mut buf = [0_u8; 2 + UNIX_MAX_PATH_LEN];
    read_user_bytes(addr_ptr, &mut buf[..len])?;
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if family == AF_UNSPEC {
        return Ok(ParsedUnixAddr::Unspec);
    }
    if u64::from(family) != linux_abi::AF_UNIX {
        return Err(LINUX_EAFNOSUPPORT);
    }
    if len == 2 {
        return Err(LINUX_EINVAL);
    }
    let sun_path = &buf[2..len];
    if sun_path[0] == 0 {
        return Ok(ParsedUnixAddr::Abstract(sun_path[1..].to_vec()));
    }
    let nul_pos = sun_path
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(sun_path.len());
    if nul_pos == 0 {
        return Err(LINUX_EINVAL);
    }
    let raw = &sun_path[..nul_pos];
    if raw.len() >= UNIX_MAX_PATH_LEN {
        return Err(LINUX_ENAMETOOLONG);
    }
    let path_str = core::str::from_utf8(raw).map_err(|_| LINUX_EINVAL)?;
    Ok(ParsedUnixAddr::Pathname(
        alloc::string::String::from(path_str),
        raw.to_vec(),
    ))
}

fn encode_unix_addr<'a>(addr: &UnixAddress, out: &'a mut [u8; 2 + UNIX_MAX_PATH_LEN]) -> &'a [u8] {
    out[..2].copy_from_slice(&(linux_abi::AF_UNIX as u16).to_ne_bytes());
    let len = match addr {
        UnixAddress::Unnamed => 2,
        UnixAddress::Abstract(name) => {
            let name_len = name.len().min(UNIX_MAX_PATH_LEN - 1);
            out[2] = 0;
            out[3..3 + name_len].copy_from_slice(&name[..name_len]);
            3 + name_len
        }
        UnixAddress::Pathname(path) => {
            let path_len = path.len().min(UNIX_MAX_PATH_LEN - 1);
            out[2..2 + path_len].copy_from_slice(&path[..path_len]);
            out[2 + path_len] = 0;
            3 + path_len
        }
    };
    &out[..len]
}

fn local_inode_key(meta: VfsMeta) -> UnixNamespaceKey {
    UnixNamespaceKey::Inode {
        mount_id: makedev(meta.dev_major, meta.dev_minor),
        node_id: meta.ino,
    }
}

fn remote_inode_key(epoch: u64, reply: VfsServiceResponse) -> Result<UnixNamespaceKey, i64> {
    if reply.value == 0 || reply.aux == 0 {
        return Err(LINUX_EIO);
    }
    Ok(UnixNamespaceKey::RemoteInode {
        provider_epoch: epoch, mount_id: reply.value, node_id: reply.aux,
    })
}

fn vfs_socket_epoch() -> Result<u64, i64> {
    ipc_ops::service_endpoint_epoch(linux_abi::IPC_SERVICE_VFSD).ok_or(LINUX_ENOSYS)
}

#[derive(Debug)]
struct CreatedSocketNode {
    path: alloc::string::String,
    key: UnixNamespaceKey,
}

impl CreatedSocketNode {
    fn rollback(self) -> Result<(), i64> {
        match self.key {
            UnixNamespaceKey::Inode { mount_id, node_id } => {
                kernel_vfs::rollback_socket_node(&self.path, mount_id, node_id)
            }
            UnixNamespaceKey::RemoteInode { provider_epoch, mount_id, node_id } => {
                let mut request = new_vfs_request(VFS_IPC_OP_UNIX_SOCKET_ROLLBACK);
                request.arg1 = mount_id;
                request.arg2 = node_id;
                populate_vfs_path_base(&mut request, AT_FDCWD as u64, &self.path)?;
                call_vfs_socket_path_at_epoch(&request, provider_epoch).map(|_| ())
            }
            UnixNamespaceKey::Abstract(_) => Err(LINUX_EINVAL),
        }
    }
}

fn vfs_create_socket_node(path: &str) -> Result<CreatedSocketNode, i64> {
    // The syscall-owned, per-process umask determines the creation mode.
    let mode = VFS_MKNOD_S_IFSOCK | (0o777 & !u64::from(super::super::syscalld_ops::query_umask()?));
    let result = (|| match kernel_vfs::mknodat(AT_FDCWD, path, mode as u32) {
        MknodOutcome::Local(result) => {
            let (meta, path) = result?;
            Ok(CreatedSocketNode { path, key: local_inode_key(meta) })
        }
        MknodOutcome::Remote { canonical } => {
            let epoch = vfs_socket_epoch()?;
            let mut request = new_vfs_request(VFS_IPC_OP_MKNOD);
            request.arg0 = mode;
            populate_vfs_path_base(&mut request, AT_FDCWD as u64, &canonical)?;
            let reply = call_vfs_socket_path_at_epoch(&request, epoch)?;
            Ok(CreatedSocketNode { path: canonical, key: remote_inode_key(epoch, reply)? })
        }
    })();
    result.map_err(|errno| if errno == LINUX_EEXIST { LINUX_EADDRINUSE } else { errno })
}

fn resolve_pathname_key(path: &str) -> Result<UnixNamespaceKey, i64> {
    match kernel_vfs::lookup_meta(AT_FDCWD, path, true) {
        MetaLookupOutcome::Local(result) => {
            let (meta, _) = result?;
            if meta.kind != VfsNodeKind::Socket {
                return Err(LINUX_ECONNREFUSED);
            }
            if !VfsIdentity::current().permits(&meta, W_OK) {
                return Err(LINUX_EACCES);
            }
            Ok(local_inode_key(meta))
        }
        MetaLookupOutcome::ProcDelegate { .. } => Err(LINUX_EACCES),
        MetaLookupOutcome::Remote { canonical } => {
            let epoch = vfs_socket_epoch()?;
            let mut request = new_vfs_request(VFS_IPC_OP_UNIX_SOCKET_LOOKUP);
            populate_vfs_path_base(&mut request, AT_FDCWD as u64, &canonical)?;
            remote_inode_key(epoch, call_vfs_socket_path_at_epoch(&request, epoch)?)
        }
    }
}

fn resolve_target_key(addr_ptr: u64, addrlen: u64) -> Result<UnixNamespaceKey, i64> {
    match read_user_unix_addr(addr_ptr, addrlen)? {
        ParsedUnixAddr::Unspec => Err(LINUX_EINVAL),
        ParsedUnixAddr::Abstract(name) => Ok(UnixNamespaceKey::Abstract(name)),
        ParsedUnixAddr::Pathname(path, _) => resolve_pathname_key(&path),
    }
}

// ---- socket / socketpair --------------------------------------------------

fn parse_socket_type_and_flags(
    type_and_flags: u64,
    protocol: u64,
) -> Result<(UnixSocketType, bool, bool), i64> {
    let flags = type_and_flags & !SOCK_TYPE_MASK;
    if flags & !SOCK_ACCEPTED_FLAGS != 0 {
        return Err(LINUX_EINVAL);
    }
    let base_type = type_and_flags & SOCK_TYPE_MASK;
    let sock_type = UnixSocketType::from_linux_type(base_type).ok_or(LINUX_ESOCKTNOSUPPORT)?;
    if protocol != 0 {
        return Err(LINUX_EPROTONOSUPPORT);
    }
    Ok((
        sock_type,
        flags & linux_abi::SOCK_NONBLOCK != 0,
        flags & linux_abi::SOCK_CLOEXEC != 0,
    ))
}

fn install_single_unix_socket(sock: UnixSocketHandle, cloexec: bool) -> Result<u64, i64> {
    let fd_flags = if cloexec { multitask::FD_CLOEXEC } else { 0 };
    let entry = multitask::HandleEntry::new(
        multitask::KernelHandle::UnixSocket(sock.clone()),
        fd_flags,
        sock.status_flags(),
    );
    let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().install_entry(entry)
    });
    match installed {
        Some(Some(fd)) => Ok(fd),
        Some(None) => {
            release_service_handle_refs_bounded(&[ServiceHandleRef::UnixSocket(sock)]);
            Err(LINUX_EMFILE)
        }
        None => {
            release_service_handle_refs_bounded(&[ServiceHandleRef::UnixSocket(sock)]);
            Err(LINUX_ENOSYS)
        }
    }
}

pub(in crate::user::syscall::linux) fn syscall_linux_unix_socket(
    type_and_flags: u64,
    protocol: u64,
) -> u64 {
    linux_result((|| {
        let (sock_type, nonblocking, cloexec) =
            parse_socket_type_and_flags(type_and_flags, protocol)?;
        let sock = UnixSocketHandle::new(
            sock_type,
            nonblocking,
            current_credentials(),
            multitask::current_user_job_charge_group(),
        )
        .map_err(unix_error_errno)?;
        install_single_unix_socket(sock, cloexec)
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_unix_socketpair(
    type_and_flags: u64,
    protocol: u64,
    sv_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let (sock_type, nonblocking, cloexec) =
            parse_socket_type_and_flags(type_and_flags, protocol)?;
        validate_user_write(sv_ptr, 2 * size_of::<i32>())?;
        let (first, second) = UnixSocketHandle::new_pair(
            sock_type,
            nonblocking,
            current_credentials(),
            multitask::current_user_job_charge_group(),
        )
        .map_err(unix_error_errno)?;
        let fd_flags = if cloexec { multitask::FD_CLOEXEC } else { 0 };
        let e0 = multitask::HandleEntry::new(
            multitask::KernelHandle::UnixSocket(first.clone()),
            fd_flags,
            first.status_flags(),
        );
        let e1 = multitask::HandleEntry::new(
            multitask::KernelHandle::UnixSocket(second.clone()),
            fd_flags,
            second.status_flags(),
        );
        let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            let handles = process_state.handles_mut();
            let fd0 = handles.install_entry(e0)?;
            let Some(fd1) = handles.install_entry(e1) else {
                let _ = handles.close(fd0);
                return None;
            };
            Some((fd0, fd1))
        });
        let (fd0, fd1) = match installed {
            Some(Some(pair)) => pair,
            Some(None) => {
                release_service_handle_refs_bounded(&[
                    ServiceHandleRef::UnixSocket(first),
                    ServiceHandleRef::UnixSocket(second),
                ]);
                return Err(LINUX_EMFILE);
            }
            None => {
                release_service_handle_refs_bounded(&[
                    ServiceHandleRef::UnixSocket(first),
                    ServiceHandleRef::UnixSocket(second),
                ]);
                return Err(LINUX_ENOSYS);
            }
        };
        let mut out = [0_u8; 2 * size_of::<i32>()];
        out[..4].copy_from_slice(&(fd0 as i32).to_ne_bytes());
        out[4..].copy_from_slice(&(fd1 as i32).to_ne_bytes());
        if let Err(errno) = write_user_bytes(sv_ptr, &out) {
            rollback_installed_fds(&[fd0 as i32, fd1 as i32]);
            return Err(errno);
        }
        Ok(())
    })())
}

// ---- bind / listen / accept / connect -------------------------------------

pub(in crate::user::syscall::linux) fn try_bind(
    fd: u64,
    addr_ptr: u64,
    addrlen: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result(
        (|| match read_user_unix_addr(addr_ptr, addrlen)? {
            ParsedUnixAddr::Unspec => Err(LINUX_EINVAL),
            ParsedUnixAddr::Abstract(name) => {
                let addr = UnixAddress::Abstract(name.clone());
                let key = UnixNamespaceKey::Abstract(name);
                sock.0.bind(addr, key).map_err(unix_error_errno)
            }
            ParsedUnixAddr::Pathname(path, raw) => {
                let created = vfs_create_socket_node(&path)?;
                let addr = UnixAddress::Pathname(raw);
                if let Err(err) = sock.0.bind(addr, created.key.clone()) {
                    let _ = created.rollback();
                    Err(unix_error_errno(err))
                } else {
                    Ok(())
                }
            }
        })(),
    ))
}

pub(in crate::user::syscall::linux) fn try_listen(fd: u64, backlog: u64) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result(
        sock.0.listen(backlog as i32).map_err(unix_error_errno),
    ))
}

pub(in crate::user::syscall::linux) fn try_accept4(
    fd: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_result((|| {
        if flags & !SOCK_ACCEPTED_FLAGS != 0 {
            return Err(LINUX_EINVAL);
        }
        if addr_ptr != 0 {
            if addrlen_ptr == 0 {
                return Err(LINUX_EFAULT);
            }
            let cap = read_user_struct::<i32>(addrlen_ptr)?;
            if cap < 0 {
                return Err(LINUX_EINVAL);
            }
            if cap > 0 {
                validate_user_write(addr_ptr, (cap as usize).min(size_of::<u16>()))?;
            }
            validate_user_write_struct::<u32>(addrlen_ptr)?;
        }
        let child_nonblock = flags & linux_abi::SOCK_NONBLOCK != 0;
        let child_cloexec = flags & linux_abi::SOCK_CLOEXEC != 0;
        let deadline = deadline_from_us(sock.0.rcvtimeo_us());
        loop {
            match sock.0.try_accept(child_nonblock) {
                Ok((accepted, peer_addr, wake)) => {
                    publish_wake(Some(wake));
                    if addr_ptr != 0 {
                        let mut storage = [0; 2 + UNIX_MAX_PATH_LEN];
                        let encoded = encode_unix_addr(&peer_addr, &mut storage);
                        if let Err(errno) = write_sockaddr_payload_with_mode(
                            addr_ptr,
                            addrlen_ptr,
                            encoded,
                            UserCopyMode::Pointer,
                        ) {
                            release_service_handle_refs_bounded(&[ServiceHandleRef::UnixSocket(
                                accepted,
                            )]);
                            return Err(errno);
                        }
                    }
                    return install_single_unix_socket(accepted, child_cloexec);
                }
                Err(UnixSocketError::WouldBlock { generation }) => {
                    wait_local_wouldblock(
                        sock.0.token_id(),
                        generation,
                        sock.0.nonblocking(),
                        deadline,
                    )?;
                }
                Err(err) => return Err(unix_error_errno(err)),
            }
        }
    })()))
}

pub(in crate::user::syscall::linux) fn try_connect(
    fd: u64,
    addr_ptr: u64,
    addrlen: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result((|| {
        let key = match read_user_unix_addr(addr_ptr, addrlen)? {
            ParsedUnixAddr::Unspec => {
                return sock.0.disconnect_dgram().map_err(unix_error_errno);
            }
            ParsedUnixAddr::Abstract(name) => UnixNamespaceKey::Abstract(name),
            ParsedUnixAddr::Pathname(path, _) => resolve_pathname_key(&path)?,
        };
        // Linux: a full listener backlog blocks a blocking connector until
        // the listener accepts, a signal, SO_SNDTIMEO (EAGAIN) or listener
        // close (ECONNREFUSED); O_NONBLOCK gets EAGAIN. Each attempt is
        // all-or-nothing, so a retry never holds a Job charge while asleep.
        let deadline = deadline_from_us(sock.0.sndtimeo_us());
        loop {
            match sock.0.connect(&key, current_credentials()) {
                Ok(wake) => {
                    publish_wake(wake);
                    return Ok(());
                }
                Err(UnixSocketError::PeerWouldBlock { token, generation }) => {
                    wait_local_wouldblock(token, generation, sock.0.nonblocking(), deadline)?;
                }
                Err(err) => return Err(unix_error_errno(err)),
            }
        }
    })()))
}

// ---- getsockname / getpeername / shutdown / sockopts ----------------------

pub(in crate::user::syscall::linux) fn try_getsockname(
    fd: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result((|| {
        if addr_ptr == 0 || addrlen_ptr == 0 {
            return Err(LINUX_EFAULT);
        }
        let mut storage = [0; 2 + UNIX_MAX_PATH_LEN];
        let encoded = encode_unix_addr(&sock.0.sock_name(), &mut storage);
        write_sockaddr_payload_with_mode(addr_ptr, addrlen_ptr, encoded, UserCopyMode::Pointer)
    })()))
}

pub(in crate::user::syscall::linux) fn try_getpeername(
    fd: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result((|| {
        if addr_ptr == 0 || addrlen_ptr == 0 {
            return Err(LINUX_EFAULT);
        }
        let peer_addr = sock.0.peer_name().map_err(unix_error_errno)?;
        let mut storage = [0; 2 + UNIX_MAX_PATH_LEN];
        let encoded = encode_unix_addr(&peer_addr, &mut storage);
        write_sockaddr_payload_with_mode(addr_ptr, addrlen_ptr, encoded, UserCopyMode::Pointer)
    })()))
}

pub(in crate::user::syscall::linux) fn try_shutdown(fd: u64, how: u64) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result((|| {
        let wakes = sock
            .0
            .shutdown(u64::from(how as u32))
            .map_err(unix_error_errno)?;
        for wake in wakes {
            publish_wake(wake);
        }
        Ok(())
    })()))
}

fn validate_sockopt_len(optlen: u64, min_len: usize) -> Result<(), i64> {
    let len = i32::try_from(optlen).map_err(|_| LINUX_EINVAL)?;
    if len < 0 || (len as usize) < min_len {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

fn read_opt_i32(optval_ptr: u64, optlen: u64) -> Result<i32, i64> {
    validate_sockopt_len(optlen, size_of::<i32>())?;
    read_user_struct::<i32>(optval_ptr)
}

fn parse_timeval_timeout_us(tv: linux_abi::LinuxTimeval) -> Result<Option<u64>, i64> {
    if tv.tv_sec < 0 || !(0..1_000_000).contains(&tv.tv_usec) {
        return Err(LINUX_EINVAL);
    }
    let total = u64::try_from(tv.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000))
        .and_then(|us| us.checked_add(tv.tv_usec as u64))
        .ok_or(LINUX_EINVAL)?;
    Ok((total > 0).then_some(total))
}

fn read_opt_timeval_us(optval_ptr: u64, optlen: u64) -> Result<Option<u64>, i64> {
    validate_sockopt_len(optlen, size_of::<linux_abi::LinuxTimeval>())?;
    let tv: linux_abi::LinuxTimeval = read_user_struct(optval_ptr)?;
    parse_timeval_timeout_us(tv)
}

fn write_opt_bytes(optval_ptr: u64, optlen_ptr: u64, payload: &[u8]) -> Result<(), i64> {
    write_sockopt_payload(optval_ptr, optlen_ptr, payload, true, UserCopyMode::Pointer)
}

pub(in crate::user::syscall::linux) fn try_setsockopt(
    fd: u64,
    level: u64,
    optname: u64,
    optval_ptr: u64,
    optlen: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result((|| {
        let level = u64::from(level as u32);
        let optname = u64::from(optname as u32);
        if level != linux_abi::SOL_SOCKET {
            return Err(LINUX_ENOPROTOOPT);
        }
        match optname {
            linux_abi::SO_PASSCRED => {
                sock.0.set_passcred(read_opt_i32(optval_ptr, optlen)? != 0);
            }
            linux_abi::SO_SNDBUF => {
                let v = read_opt_i32(optval_ptr, optlen)?;
                sock.0.set_sndbuf(v.max(0) as usize);
            }
            linux_abi::SO_RCVBUF => {
                let v = read_opt_i32(optval_ptr, optlen)?;
                sock.0.set_rcvbuf(v.max(0) as usize);
            }
            SO_RCVTIMEO => {
                sock.0
                    .set_rcvtimeo_us(read_opt_timeval_us(optval_ptr, optlen)?);
            }
            SO_SNDTIMEO => {
                sock.0
                    .set_sndtimeo_us(read_opt_timeval_us(optval_ptr, optlen)?);
            }
            linux_abi::SO_KEEPALIVE => {
                sock.0.set_keepalive(read_opt_i32(optval_ptr, optlen)? != 0);
            }
            linux_abi::SO_REUSEADDR => {
                sock.0.set_reuseaddr(read_opt_i32(optval_ptr, optlen)? != 0);
            }
            linux_abi::SO_REUSEPORT => {
                sock.0.set_reuseport(read_opt_i32(optval_ptr, optlen)? != 0);
            }
            _ => return Err(LINUX_ENOPROTOOPT),
        }
        Ok(())
    })()))
}

pub(in crate::user::syscall::linux) fn try_getsockopt(
    fd: u64,
    level: u64,
    optname: u64,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_unit_result((|| {
        let level = u64::from(level as u32);
        let optname = u64::from(optname as u32);
        if level != linux_abi::SOL_SOCKET {
            return Err(LINUX_ENOPROTOOPT);
        }
        match optname {
            linux_abi::SO_TYPE => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(sock.0.socket_type().to_linux_type() as i32).to_ne_bytes(),
            ),
            linux_abi::SO_DOMAIN => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(linux_abi::AF_UNIX as i32).to_ne_bytes(),
            ),
            linux_abi::SO_PROTOCOL => write_opt_bytes(optval_ptr, optlen_ptr, &0_i32.to_ne_bytes()),
            linux_abi::SO_ERROR => {
                write_opt_bytes(optval_ptr, optlen_ptr, &sock.0.take_error().to_ne_bytes())
            }
            linux_abi::SO_ACCEPTCONN => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(i32::from(sock.0.is_listening())).to_ne_bytes(),
            ),
            linux_abi::SO_PEERCRED => {
                let c = sock.0.peer_credentials();
                let mut buf = [0_u8; size_of::<linux_abi::LinuxUCred>()];
                buf[0..4].copy_from_slice(&c.pid().to_ne_bytes());
                buf[4..8].copy_from_slice(&c.uid().to_ne_bytes());
                buf[8..12].copy_from_slice(&c.gid().to_ne_bytes());
                write_opt_bytes(optval_ptr, optlen_ptr, &buf)
            }
            linux_abi::SO_PASSCRED => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(i32::from(sock.0.passcred())).to_ne_bytes(),
            ),
            linux_abi::SO_SNDBUF => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(sock.0.sndbuf() as i32).to_ne_bytes(),
            ),
            linux_abi::SO_RCVBUF => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(sock.0.rcvbuf() as i32).to_ne_bytes(),
            ),
            SO_RCVTIMEO => {
                let us = sock.0.rcvtimeo_us().unwrap_or(0);
                let mut buf = [0_u8; size_of::<linux_abi::LinuxTimeval>()];
                buf[0..8].copy_from_slice(&((us / 1_000_000) as i64).to_ne_bytes());
                buf[8..16].copy_from_slice(&((us % 1_000_000) as i64).to_ne_bytes());
                write_opt_bytes(optval_ptr, optlen_ptr, &buf)
            }
            SO_SNDTIMEO => {
                let us = sock.0.sndtimeo_us().unwrap_or(0);
                let mut buf = [0_u8; size_of::<linux_abi::LinuxTimeval>()];
                buf[0..8].copy_from_slice(&((us / 1_000_000) as i64).to_ne_bytes());
                buf[8..16].copy_from_slice(&((us % 1_000_000) as i64).to_ne_bytes());
                write_opt_bytes(optval_ptr, optlen_ptr, &buf)
            }
            linux_abi::SO_KEEPALIVE => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(i32::from(sock.0.keepalive())).to_ne_bytes(),
            ),
            linux_abi::SO_REUSEADDR => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(i32::from(sock.0.reuseaddr())).to_ne_bytes(),
            ),
            linux_abi::SO_REUSEPORT => write_opt_bytes(
                optval_ptr,
                optlen_ptr,
                &(i32::from(sock.0.reuseport())).to_ne_bytes(),
            ),
            _ => Err(LINUX_ENOPROTOOPT),
        }
    })()))
}

// ---- SCM_RIGHTS / SCM_CREDENTIALS control message helpers -----------------

const CMSG_HDR_LEN: usize = size_of::<linux_abi::LinuxCmsghdr>();

const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

fn release_passed_handles(handles: Vec<PassedHandle>) {
    if handles.is_empty() {
        return;
    }
    release_closed_handles(handles.into_iter().map(|p| p.handle().clone()));
}

struct PassedHandlesGuard(Vec<PassedHandle>);

impl PassedHandlesGuard {
    fn take(&mut self) -> Vec<PassedHandle> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for PassedHandlesGuard {
    fn drop(&mut self) {
        release_passed_handles(core::mem::take(&mut self.0));
    }
}

fn rollback_installed_fds(fds: &[i32]) {
    if fds.is_empty() {
        return;
    }
    let mut closed = Vec::with_capacity(fds.len());
    let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        for &fd in fds {
            if let Some(h) = process_state.handles_mut().close(fd as u64) {
                closed.push(h);
            }
        }
    });
    release_closed_handles(closed);
}

fn acquire_passed_fds(fds: &[i32]) -> Result<Vec<PassedHandle>, i64> {
    let mut snapshots = Vec::with_capacity(fds.len());
    let snap_res = multitask::with_current_user_process_state(|_, _, process_state| {
        for &raw_fd in fds {
            if raw_fd < 0 {
                return Err(LINUX_EBADF);
            }
            let Some(entry) = process_state.handles().get_entry(raw_fd as u64) else {
                return Err(LINUX_EBADF);
            };
            snapshots.push(snapshot_passed_entry(entry)?);
        }
        Ok(())
    });
    match snap_res {
        Some(Ok(())) => {}
        Some(Err(errno)) => return Err(errno),
        None => return Err(LINUX_EBADF),
    }

    let mut acquired = Vec::with_capacity(snapshots.len());
    for passed in snapshots {
        if let Some(handle_ref) = service_handle_ref_for_handle(passed.handle())
            && let Err(errno) = acquire_service_handle_ref(&handle_ref)
        {
            release_passed_handles(acquired);
            return Err(errno);
        }
        acquired.push(passed);
    }
    Ok(acquired)
}

fn snapshot_passed_entry(entry: &multitask::HandleEntry) -> Result<PassedHandle, i64> {
    // Use the same entry-level capability gate as prepared socket publication
    // and generic IPC transfers; it includes netd-owned InetSocket handles
    // while still requiring the actual attenuated TRANSFER right.
    if !entry.supports_transfer() {
        return Err(LINUX_EBADF);
    }
    Ok(PassedHandle::new_with_rights(
        entry.handle().clone(), entry.status_flags(), entry.rights(),
    ))
}

fn parse_send_control(
    control_ptr: u64,
    control_len: usize,
    caller_creds: SocketCredentials,
) -> Result<(Vec<PassedHandle>, SocketCredentials), i64> {
    if control_len == 0 {
        return Ok((Vec::new(), caller_creds));
    }
    if control_len < CMSG_HDR_LEN || control_len > MAX_CONTROL_BYTES {
        return Err(LINUX_EINVAL);
    }
    if control_ptr == 0 {
        return Err(LINUX_EFAULT);
    }
    let mut buf = vec![0_u8; control_len];
    read_user_bytes(control_ptr, &mut buf)?;

    let mut raw_fds = Vec::new();
    let mut creds = caller_creds;
    let mut offset = 0_usize;
    while offset + CMSG_HDR_LEN <= buf.len() {
        let hdr_end = offset.checked_add(CMSG_HDR_LEN).ok_or(LINUX_EINVAL)?;
        let header = buf.get(offset..hdr_end).ok_or(LINUX_EINVAL)?;
        let cmsg_len_bytes: [u8; 8] = header
            .get(0..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(LINUX_EINVAL)?;
        let cmsg_level_bytes: [u8; 4] = header
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(LINUX_EINVAL)?;
        let cmsg_type_bytes: [u8; 4] = header
            .get(12..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(LINUX_EINVAL)?;
        let cmsg_len = usize::try_from(u64::from_ne_bytes(cmsg_len_bytes))
            .map_err(|_| LINUX_EINVAL)?;
        let cmsg_level = u32::from_ne_bytes(cmsg_level_bytes);
        let cmsg_type = u32::from_ne_bytes(cmsg_type_bytes);
        let Some(end) = offset.checked_add(cmsg_len) else {
            return Err(LINUX_EINVAL);
        };
        if cmsg_len < CMSG_HDR_LEN || end > buf.len() {
            return Err(LINUX_EINVAL);
        }
        let data = &buf[offset + CMSG_HDR_LEN..end];
        if u64::from(cmsg_level) == linux_abi::SOL_SOCKET {
            match u64::from(cmsg_type) {
                linux_abi::SCM_RIGHTS => {
                    if !data.len().is_multiple_of(size_of::<i32>()) {
                        return Err(LINUX_EINVAL);
                    }
                    for chunk in data.chunks_exact(4) {
                        let fd_bytes: [u8; 4] = chunk.try_into().map_err(|_| LINUX_EINVAL)?;
                        raw_fds.push(i32::from_ne_bytes(fd_bytes));
                        if raw_fds.len() > UNIX_MAX_SCM_RIGHTS {
                            return Err(LINUX_EINVAL);
                        }
                    }
                }
                linux_abi::SCM_CREDENTIALS => {
                    if data.len() != size_of::<linux_abi::LinuxUCred>() {
                        return Err(LINUX_EINVAL);
                    }
                    let pid_bytes: [u8; 4] = data
                        .get(0..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(LINUX_EINVAL)?;
                    let uid_bytes: [u8; 4] = data
                        .get(4..8)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(LINUX_EINVAL)?;
                    let gid_bytes: [u8; 4] = data
                        .get(8..12)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(LINUX_EINVAL)?;
                    let pid = i32::from_ne_bytes(pid_bytes);
                    let uid = u32::from_ne_bytes(uid_bytes);
                    let gid = u32::from_ne_bytes(gid_bytes);
                    if caller_creds.uid() != 0
                        && (pid != caller_creds.pid()
                            || uid != caller_creds.uid()
                            || gid != caller_creds.gid())
                    {
                        return Err(LINUX_EPERM);
                    }
                    creds = SocketCredentials::new(pid, uid, gid);
                }
                _ => return Err(LINUX_EINVAL),
            }
        } else {
            return Err(LINUX_EINVAL);
        }
        let step = cmsg_align(cmsg_len);
        if offset
            .checked_add(step)
            .is_some_and(|next| next <= buf.len())
        {
            offset += step;
        } else {
            offset = end;
        }
    }
    let rights = if raw_fds.is_empty() {
        Vec::new()
    } else {
        acquire_passed_fds(&raw_fds)?
    };
    Ok((rights, creds))
}

fn write_recv_control(
    control_ptr: u64,
    control_cap: usize,
    rights: Vec<PassedHandle>,
    creds: Option<SocketCredentials>,
    cloexec: bool,
) -> Result<(usize, u32, Vec<i32>), i64> {
    if control_ptr == 0 || control_cap == 0 {
        let truncated = !rights.is_empty() || creds.is_some();
        release_passed_handles(rights);
        return Ok((
            0,
            if truncated {
                linux_abi::MSG_CTRUNC as u32
            } else {
                0
            },
            Vec::new(),
        ));
    }

    let mut out = Vec::new();
    let mut msg_flags = 0_u32;

    if let Some(c) = creds {
        let len = CMSG_HDR_LEN + size_of::<linux_abi::LinuxUCred>();
        let aligned = cmsg_align(len);
        if out.len() + len <= control_cap {
            let start = out.len();
            let end_space = (start + aligned).min(control_cap);
            out.resize(end_space, 0);
            out[start..start + 8].copy_from_slice(&(len as u64).to_ne_bytes());
            out[start + 8..start + 12]
                .copy_from_slice(&(linux_abi::SOL_SOCKET as u32).to_ne_bytes());
            out[start + 12..start + 16]
                .copy_from_slice(&(linux_abi::SCM_CREDENTIALS as u32).to_ne_bytes());
            out[start + 16..start + 20].copy_from_slice(&c.pid().to_ne_bytes());
            out[start + 20..start + 24].copy_from_slice(&c.uid().to_ne_bytes());
            out[start + 24..start + 28].copy_from_slice(&c.gid().to_ne_bytes());
        } else {
            msg_flags |= linux_abi::MSG_CTRUNC as u32;
        }
    }

    let mut installed_fds = Vec::new();
    if !rights.is_empty() {
        let remaining = control_cap.saturating_sub(out.len());
        let max_fit = remaining.saturating_sub(CMSG_HDR_LEN) / size_of::<i32>();
        if max_fit == 0 {
            msg_flags |= linux_abi::MSG_CTRUNC as u32;
            release_passed_handles(rights);
        } else {
            let fd_flags = if cloexec { multitask::FD_CLOEXEC } else { 0 };
            // The process can exit before the accessor invokes its closure.
            // Keep ancillary service references in an outer guard and move
            // them only after a live destination table is actually retained.
            let mut rights = PassedHandlesGuard(rights);
            let mut leftover = Vec::new();
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                for passed in rights.take() {
                    if installed_fds.len() >= max_fit {
                        leftover.push(passed);
                        continue;
                    }
                    let entry = multitask::HandleEntry::new_with_rights(
                        passed.handle().clone(),
                        passed.rights(),
                        fd_flags,
                        passed.status_flags(),
                    );
                    if let Some(new_fd) = process_state.handles_mut().install_entry(entry) {
                        installed_fds.push(new_fd as i32);
                    } else {
                        leftover.push(passed);
                    }
                }
            }).ok_or(LINUX_ESRCH)?;
            if !leftover.is_empty() {
                msg_flags |= linux_abi::MSG_CTRUNC as u32;
                release_passed_handles(leftover);
            }
            if !installed_fds.is_empty() {
                let len = CMSG_HDR_LEN + installed_fds.len() * size_of::<i32>();
                let aligned = cmsg_align(len);
                let start = out.len();
                let end_space = (start + aligned).min(control_cap);
                out.resize(end_space, 0);
                out[start..start + 8].copy_from_slice(&(len as u64).to_ne_bytes());
                out[start + 8..start + 12]
                    .copy_from_slice(&(linux_abi::SOL_SOCKET as u32).to_ne_bytes());
                out[start + 12..start + 16]
                    .copy_from_slice(&(linux_abi::SCM_RIGHTS as u32).to_ne_bytes());
                for (i, &fd) in installed_fds.iter().enumerate() {
                    let pos = start + CMSG_HDR_LEN + i * 4;
                    out[pos..pos + 4].copy_from_slice(&fd.to_ne_bytes());
                }
            }
        }
    }

    if !out.is_empty()
        && let Err(errno) = write_user_bytes(control_ptr, &out)
    {
        rollback_installed_fds(&installed_fds);
        return Err(errno);
    }

    Ok((out.len(), msg_flags, installed_fds))
}

// ---- send / recv / read / write -------------------------------------------

fn send_core_loop(
    sock: &UnixSocketHandle,
    total_len: usize,
    rights: Vec<PassedHandle>,
    flags: u64,
    mut try_one: impl FnMut(usize, Vec<PassedHandle>) -> Result<kernel_ps::api::UnixSendOutcome, (UnixSocketError, Vec<PassedHandle>)>,
) -> Result<usize, i64> {
    let nonblocking = sock.nonblocking() || flags & linux_abi::MSG_DONTWAIT != 0;
    let nosignal = flags & linux_abi::MSG_NOSIGNAL != 0;
    let deadline = deadline_from_us(sock.sndtimeo_us());
    let mut rights = PassedHandlesGuard(rights);
    let mut sent = 0_usize;

    loop {
        let to_send_rights = rights.take();
        match try_one(sent, to_send_rights) {
            Ok(outcome) => {
                publish_wake(outcome.wake);
                sent += outcome.bytes;
                if sock.socket_type() != UnixSocketType::Stream || sent >= total_len {
                    return Ok(sent);
                }
            }
            Err((UnixSocketError::WouldBlock { generation }, returned_rights)) => {
                rights.0 = returned_rights;
                if let Err(errno) =
                    wait_local_wouldblock(sock.token_id(), generation, nonblocking, deadline)
                {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(errno);
                }
            }
            Err((UnixSocketError::PeerWouldBlock { token, generation }, returned_rights)) => {
                rights.0 = returned_rights;
                if let Err(errno) = wait_local_wouldblock(token, generation, nonblocking, deadline)
                {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(errno);
                }
            }
            Err((UnixSocketError::BrokenPipe, returned_rights)) => {
                rights.0 = returned_rights;
                if sent > 0 {
                    return Ok(sent);
                }
                if !nosignal {
                    raise_sigpipe();
                }
                return Err(LINUX_EPIPE);
            }
            Err((err, returned_rights)) => {
                rights.0 = returned_rights;
                if sent > 0 {
                    return Ok(sent);
                }
                return Err(unix_error_errno(err));
            }
        }
    }
}

fn send_core_bytes(
    sock: &UnixSocketHandle,
    data: &[u8],
    rights: Vec<PassedHandle>,
    creds: SocketCredentials,
    flags: u64,
    target_key: Option<&UnixNamespaceKey>,
) -> Result<usize, i64> {
    send_core_loop(sock, data.len(), rights, flags, |sent, to_send_rights| {
        sock.try_send(&data[sent..], to_send_rights, creds, target_key)
    })
}

fn send_core_owned(
    sock: &UnixSocketHandle,
    buf: Vec<u8>,
    flags: u64,
    target_key: Option<&UnixNamespaceKey>,
) -> Result<usize, i64> {
    let total_len = buf.len();
    let creds = current_credentials();
    let mut owned = Some(buf);
    send_core_loop(sock, total_len, Vec::new(), flags, |sent, to_send_rights| {
        sock.try_send_owned(&mut owned, sent, to_send_rights, creds, target_key)
    })
}

pub(super) fn unix_socket_write_bytes_handle(
    sock: &UnixSocketHandle,
    data: &[u8],
) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    send_core_bytes(sock, data, Vec::new(), current_credentials(), 0, None)
}

fn recv_core(
    sock: &UnixSocketHandle,
    max_len: usize,
    flags: u64,
) -> Result<kernel_ps::api::UnixReceivedMessage, i64> {
    recv_core_until(sock, max_len, flags, deadline_from_us(sock.rcvtimeo_us()))
}

fn recv_core_until(
    sock: &UnixSocketHandle,
    max_len: usize,
    flags: u64,
    deadline: Option<Deadline>,
) -> Result<kernel_ps::api::UnixReceivedMessage, i64> {
    let nonblocking = sock.nonblocking() || flags & linux_abi::MSG_DONTWAIT != 0;
    let peek = flags & linux_abi::MSG_PEEK != 0;
    loop {
        match sock.try_recv(max_len, peek) {
            Ok(msg) => {
                publish_wake(msg.wake);
                return Ok(msg);
            }
            Err(UnixSocketError::WouldBlock { generation }) => {
                wait_local_wouldblock(sock.token_id(), generation, nonblocking, deadline)?;
            }
            Err(err) => return Err(unix_error_errno(err)),
        }
    }
}

fn with_user_send_slice<R>(
    buf_ptr: u64,
    len: usize,
    f: impl FnOnce(&[u8]) -> Result<R, i64>,
) -> Result<R, i64> {
    const SMALL: usize = 256;
    const STACK: usize = 4096;
    if len == 0 {
        return f(&[]);
    }
    if len <= SMALL {
        let mut small = [0_u8; SMALL];
        read_user_bytes(buf_ptr, &mut small[..len])?;
        return f(&small[..len]);
    }
    if len <= STACK {
        let mut stack = [0_u8; STACK];
        read_user_bytes(buf_ptr, &mut stack[..len])?;
        return f(&stack[..len]);
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| LINUX_ENOMEM)?;
    read_user_bytes_uninit_as(buf_ptr, &mut buf.spare_capacity_mut()[..len])?;
    // SAFETY: `read_user_bytes_uninit_as` initialized all `len` bytes within `buf`'s capacity.
    unsafe { buf.set_len(len) };
    f(&buf)
}

fn recv_into_buf(
    sock: &UnixSocketHandle,
    dst: &mut [u8],
    flags: u64,
) -> Result<(usize, usize), i64> {
    let nonblocking = sock.nonblocking() || flags & linux_abi::MSG_DONTWAIT != 0;
    let deadline = deadline_from_us(sock.rcvtimeo_us());
    loop {
        match sock.try_recv_into(dst) {
            Ok(out) => {
                publish_wake(out.wake);
                release_passed_handles(out.rights);
                return Ok((out.bytes, out.original_len));
            }
            Err(UnixSocketError::WouldBlock { generation }) => {
                wait_local_wouldblock(sock.token_id(), generation, nonblocking, deadline)?;
            }
            Err(err) => return Err(unix_error_errno(err)),
        }
    }
}

fn recv_into_user_bytes(
    sock: &UnixSocketHandle,
    user_ptr: u64,
    len: usize,
    flags: u64,
) -> Result<(usize, usize), i64> {
    const SMALL: usize = 256;
    const STACK: usize = 4096;
    if len <= SMALL {
        let mut small = [0_u8; SMALL];
        let (bytes, orig) = recv_into_buf(sock, &mut small[..len], flags)?;
        if bytes > 0 {
            write_user_bytes(user_ptr, &small[..bytes])?;
        }
        return Ok((bytes, orig));
    }
    if len <= STACK {
        let mut stack = [0_u8; STACK];
        let (bytes, orig) = recv_into_buf(sock, &mut stack[..len], flags)?;
        if bytes > 0 {
            write_user_bytes(user_ptr, &stack[..bytes])?;
        }
        return Ok((bytes, orig));
    }
    let msg = recv_core(sock, len, flags)?;
    release_passed_handles(msg.rights);
    if !msg.data.is_empty() {
        write_user_bytes(user_ptr, &msg.data)?;
    }
    Ok((msg.data.len(), msg.original_len))
}

pub(super) fn read_unix_socket(sock: &UnixSocketHandle, user_ptr: u64, user_len: u64) -> u64 {
    linux_result((|| {
        let len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if len == 0 {
            return Ok(0);
        }
        let capped = len.min(MAX_UNIX_IO_BYTES);
        validate_user_write(user_ptr, capped.min(4096))?;
        let (bytes, _) = recv_into_user_bytes(sock, user_ptr, capped, 0)?;
        Ok(bytes as u64)
    })())
}

pub(super) fn write_unix_socket(sock: &UnixSocketHandle, user_ptr: u64, user_len: u64) -> u64 {
    linux_result((|| {
        let len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        let capped = len.min(MAX_UNIX_IO_BYTES);
        let sent = send_user_bytes(sock, user_ptr, capped, 0, None)?;
        Ok(sent as u64)
    })())
}

fn send_user_bytes(
    sock: &UnixSocketHandle,
    buf_ptr: u64,
    len: usize,
    flags: u64,
    target_key: Option<&UnixNamespaceKey>,
) -> Result<usize, i64> {
    if len <= 4096 {
        return with_user_send_slice(buf_ptr, len, |slice| {
            send_core_bytes(sock, slice, Vec::new(), current_credentials(), flags, target_key)
        });
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| LINUX_ENOMEM)?;
    read_user_bytes_uninit_as(buf_ptr, &mut buf.spare_capacity_mut()[..len])?;
    // SAFETY: `read_user_bytes_uninit_as` initialized all `len` bytes within `buf`'s capacity.
    unsafe { buf.set_len(len) };
    send_core_owned(sock, buf, flags, target_key)
}

pub(in crate::user::syscall::linux) fn try_sendto(
    fd: u64,
    buf_ptr: u64,
    len: u64,
    flags: u64,
    dest_addr: u64,
    addrlen: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_result((|| {
        let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
        if len > MAX_UNIX_IO_BYTES && sock.0.socket_type() != UnixSocketType::Stream {
            return Err(LINUX_EMSGSIZE);
        }
        let capped = len.min(MAX_UNIX_IO_BYTES);
        let target_key = if dest_addr != 0 {
            Some(resolve_target_key(dest_addr, addrlen)?)
        } else {
            None
        };
        let sent = send_user_bytes(&sock.0, buf_ptr, capped, flags, target_key.as_ref())?;
        Ok(sent as u64)
    })()))
}

pub(in crate::user::syscall::linux) fn try_recvfrom(
    fd: u64,
    buf_ptr: u64,
    len: u64,
    flags: u64,
    src_addr: u64,
    addrlen_ptr: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_result((|| {
        let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
        let capped = len.min(MAX_UNIX_IO_BYTES);
        if capped > 0 {
            validate_user_write(buf_ptr, capped.min(4096))?;
        }
        if flags & linux_abi::MSG_PEEK == 0 && src_addr == 0 {
            let (bytes, orig) = recv_into_user_bytes(&sock.0, buf_ptr, capped, flags)?;
            let ret = if flags & linux_abi::MSG_TRUNC != 0 {
                orig
            } else {
                bytes
            };
            return Ok(ret as u64);
        }
        let msg = recv_core(&sock.0, capped, flags)?;
        release_passed_handles(msg.rights);
        if !msg.data.is_empty() {
            write_user_bytes(buf_ptr, &msg.data)?;
        }
        if src_addr != 0 {
            let mut storage = [0; 2 + UNIX_MAX_PATH_LEN];
            let encoded = if msg.sender_addr == UnixAddress::Unnamed {
                &[][..]
            } else {
                encode_unix_addr(&msg.sender_addr, &mut storage)
            };
            write_sockaddr_payload_with_mode(
                src_addr,
                addrlen_ptr,
                encoded,
                UserCopyMode::Pointer,
            )?;
        }
        let ret = if flags & linux_abi::MSG_TRUNC != 0 {
            msg.original_len
        } else {
            msg.data.len()
        };
        Ok(ret as u64)
    })()))
}

fn with_iovec_send_slice<R>(
    iovs: &[linux_abi::LinuxIovec],
    total_len: usize,
    f: impl FnOnce(&[u8]) -> Result<R, i64>,
) -> Result<R, i64> {
    const SMALL: usize = 256;
    const STACK: usize = 4096;
    if total_len == 0 {
        return f(&[]);
    }
    if total_len <= SMALL {
        let mut small = [0_u8; SMALL];
        copy_iovec_prefix_with_mode(iovs, &mut small[..total_len], UserCopyMode::Pointer)?;
        return f(&small[..total_len]);
    }
    if total_len <= STACK {
        let mut stack = [0_u8; STACK];
        copy_iovec_prefix_with_mode(iovs, &mut stack[..total_len], UserCopyMode::Pointer)?;
        return f(&stack[..total_len]);
    }
    let payload = read_iovec_prefix_with_mode(iovs, total_len, UserCopyMode::Pointer)?;
    f(&payload)
}

pub(in crate::user::syscall::linux) fn try_sendmsg(
    fd: u64,
    msg_ptr: u64,
    flags: u64,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_result((|| {
        let hdr: linux_abi::LinuxMsghdr = read_user_struct(msg_ptr)?;
        let iovs = read_current_iovecs_inline_with_mode(
            hdr.msg_iov,
            hdr.msg_iovlen,
            UserCopyMode::Pointer,
        )?;
        let total_len = iovec_payload_total_len(&iovs)?;
        if total_len > MAX_UNIX_IO_BYTES {
            return Err(LINUX_EMSGSIZE);
        }
        let sent = with_iovec_send_slice(&iovs, total_len, |payload| {
            let control_len = usize::try_from(hdr.msg_controllen).map_err(|_| LINUX_EINVAL)?;
            let caller_creds = current_credentials();
            let (rights, creds) = parse_send_control(hdr.msg_control, control_len, caller_creds)?;
            let mut rights = PassedHandlesGuard(rights);
            let target_key = if hdr.msg_name != 0 && hdr.msg_namelen != 0 {
                Some(resolve_target_key(
                    hdr.msg_name,
                    u64::from(hdr.msg_namelen),
                )?)
            } else {
                None
            };
            send_core_bytes(
                &sock.0,
                payload,
                rights.take(),
                creds,
                flags,
                target_key.as_ref(),
            )
        })?;
        Ok(sent as u64)
    })()))
}

pub(in crate::user::syscall::linux) fn try_recvmsg(
    fd: u64,
    msg_ptr: u64,
    flags: u64,
) -> Option<u64> {
    try_recvmsg_until(fd, msg_ptr, flags, None)
}

pub(in crate::user::syscall::linux) fn try_recvmsg_until(
    fd: u64,
    msg_ptr: u64,
    flags: u64,
    deadline: Option<Deadline>,
) -> Option<u64> {
    let sock = pin_unix_socket(fd)?;
    Some(linux_result((|| {
        let mut hdr: linux_abi::LinuxMsghdr = read_user_struct(msg_ptr)?;
        validate_user_write_struct::<linux_abi::LinuxMsghdr>(msg_ptr)?;
        let iovs = read_current_iovecs_inline_with_mode(
            hdr.msg_iov,
            hdr.msg_iovlen,
            UserCopyMode::Pointer,
        )?;
        let total_cap = iovec_payload_total_len(&iovs)?.min(MAX_UNIX_IO_BYTES);
        let control_cap = usize::try_from(hdr.msg_controllen).map_err(|_| LINUX_EINVAL)?;

        let recv_flags = flags & !MSG_WAITALL;
        let effective_deadline = deadline.or_else(|| deadline_from_us(sock.0.rcvtimeo_us()));
        let msg = match recv_core_until(&sock.0, total_cap, recv_flags, effective_deadline) {
            // An input wake can coincide with expiry. Honor any now-readable
            // bytes before reporting expiry to an explicit deadline caller.
            Err(LINUX_EAGAIN) if deadline.is_some() => {
                recv_core_until(&sock.0, total_cap, recv_flags | linux_abi::MSG_DONTWAIT, None)?
            }
            result => result?,
        };
        let mut rights = PassedHandlesGuard(msg.rights);

        let copied = write_iovec_payload_with_mode(&iovs, &msg.data, UserCopyMode::Pointer)?;

        let mut out_flags = 0_u32;
        if msg.original_len > msg.data.len() {
            out_flags |= linux_abi::MSG_TRUNC as u32;
        }

        let mut storage = [0; 2 + UNIX_MAX_PATH_LEN];
        let encoded = if msg.sender_addr == UnixAddress::Unnamed {
            &[][..]
        } else {
            encode_unix_addr(&msg.sender_addr, &mut storage)
        };
        write_msghdr_name(&mut hdr, encoded, UserCopyMode::Pointer)?;

        let cloexec = flags & linux_abi::MSG_CMSG_CLOEXEC != 0;
        let (ctrl_written, ctrl_flags, installed_fds) = write_recv_control(
            hdr.msg_control,
            control_cap,
            rights.take(),
            msg.creds,
            cloexec,
        )?;
        hdr.msg_controllen = ctrl_written as u64;
        hdr.msg_flags = out_flags | ctrl_flags;

        if let Err(errno) = write_user_struct(msg_ptr, &hdr) {
            rollback_installed_fds(&installed_fds);
            return Err(errno);
        }

        let ret = if flags & linux_abi::MSG_TRUNC != 0 {
            msg.original_len
        } else {
            copied
        };
        Ok(ret as u64)
    })()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_rights_accepts_netd_sockets_only_with_the_descriptor_transfer_right() {
        use kernel_object::api::handle::{HandleRights, SocketHandleRights};
        let handle = multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
            77, linux_abi::AF_INET, linux_abi::SOCK_STREAM, linux_abi::IPPROTO_TCP,
        ));
        let rights = HandleRights::Socket(SocketHandleRights::RECV.union(SocketHandleRights::TRANSFER));
        let allowed = multitask::HandleEntry::new_with_rights(handle.clone(), rights, 0, linux_abi::O_NONBLOCK);
        let passed = snapshot_passed_entry(&allowed).expect("Inet descriptor is transferable");
        assert_eq!(passed.rights(), rights);
        assert!(matches!(passed.handle(), multitask::KernelHandle::InetSocket(socket) if socket.token_id() == 77));
        let denied = multitask::HandleEntry::new_with_rights(
            handle, HandleRights::Socket(SocketHandleRights::RECV), 0, 0,
        );
        assert!(matches!(snapshot_passed_entry(&denied), Err(LINUX_EBADF)),
            "copying a socket must not widen an attenuated descriptor right");
    }

    #[test]
    fn scm_rights_receive_keeps_service_custody_until_a_live_destination_is_retained() {
        let source = include_str!("local_unix.rs");
        let receive = source.split_once("fn write_recv_control(").unwrap().1
            .split_once("fn send_core_bytes(").unwrap().0;
        let guard = receive.find("let mut rights = PassedHandlesGuard(rights);").unwrap();
        let retain = receive.find("multitask::with_current_user_process_state_mut(").unwrap();
        let transfer = receive.find("for passed in rights.take()").unwrap();
        assert!(guard < retain && retain < transfer,
            "concurrent exit must drop the outer service-reference guard without consuming its Vec");
        assert!(!receive.contains("for passed in rights {"));
        assert!(receive[retain..].contains("}).ok_or(LINUX_ESRCH)?;"),
            "a missing destination must not report a successful empty rights transfer");
    }

    #[test]
    fn nonblocking_connect_to_full_backlog_is_eagain() {
        // The listener-full condition reaches the syscall layer as
        // `PeerWouldBlock`, which maps to EAGAIN for O_NONBLOCK (no sleep).
        let full = UnixSocketError::PeerWouldBlock {
            token: 1,
            generation: 1,
        };
        assert_eq!(unix_error_errno(full), LINUX_EAGAIN);
        assert_eq!(wait_local_wouldblock(1, 1, true, None), Err(LINUX_EAGAIN));
    }

    #[test]
    fn parse_socket_type_and_flags_rejects_unknown_flags_and_types() {
        assert_eq!(
            parse_socket_type_and_flags(
                linux_abi::SOCK_STREAM | linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC,
                0
            ),
            Ok((UnixSocketType::Stream, true, true))
        );
        assert_eq!(
            parse_socket_type_and_flags(linux_abi::SOCK_STREAM | 0x1000, 0),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            parse_socket_type_and_flags(linux_abi::SOCK_STREAM | (1_u64 << 32), 0),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            parse_socket_type_and_flags(
                rustos_user_abi::syscall::NET_BROKER_PUBLICATION_SOCK_RAW,
                0
            ),
            Err(LINUX_ESOCKTNOSUPPORT)
        );
        assert_eq!(
            parse_socket_type_and_flags(linux_abi::SOCK_DGRAM, 17),
            Err(LINUX_EPROTONOSUPPORT)
        );
    }

    #[test]
    fn parse_timeval_timeout_us_rejects_negative_and_overflow() {
        assert_eq!(
            parse_timeval_timeout_us(linux_abi::LinuxTimeval {
                tv_sec: 0,
                tv_usec: 0
            }),
            Ok(None)
        );
        assert_eq!(
            parse_timeval_timeout_us(linux_abi::LinuxTimeval {
                tv_sec: 2,
                tv_usec: 500_000
            }),
            Ok(Some(2_500_000))
        );
        assert_eq!(
            parse_timeval_timeout_us(linux_abi::LinuxTimeval {
                tv_sec: -1,
                tv_usec: 0
            }),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            parse_timeval_timeout_us(linux_abi::LinuxTimeval {
                tv_sec: 0,
                tv_usec: 1_000_000
            }),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            parse_timeval_timeout_us(linux_abi::LinuxTimeval {
                tv_sec: i64::MAX,
                tv_usec: 0
            }),
            Err(LINUX_EINVAL)
        );
    }

    #[test]
    fn validate_sockopt_len_rejects_negative_and_short() {
        assert_eq!(validate_sockopt_len(4, 4), Ok(()));
        assert_eq!(validate_sockopt_len(3, 4), Err(LINUX_EINVAL));
        assert_eq!(
            validate_sockopt_len((-1_i32) as u32 as u64, 4),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_sockopt_len(0x1_0000_0010, 4), Err(LINUX_EINVAL));
    }
}
