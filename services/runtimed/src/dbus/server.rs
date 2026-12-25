//! D-Bus AF_UNIX listener registry and nonblocking `poll` event loop.
//!
//! - **Owner:** `runtimed` binds the system bus and per-UID session buses on a background thread.
//! - **Boundary:** Accepted peers are verified with `SO_PEERCRED` and per-bus UID policy.
//! - **Lifecycle:** Bind sockets, spawn `runtimed-dbus`, wake via self-pipe when session buses attach.
//! - **Concurrency:** Registry mutex is dropped before blocking `poll` or wake pipe write.
//! - **Failure:** Failed setup closes owned fds and unlinks sockets; poisoned mutex recovers inner.
//! - **Forbidden:** Blocking the main `runtimed` broker loop or serving foreign UIDs on session buses.
//! - **Evidence:** `runtimed::dbus::tests`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use rustos_user_abi::desktop_session::{launch_credentials, RuntimeDir};

use super::broker::{BusClient, BusKind, BusState, ClientAuthState, PeerCreds};
use super::{MAX_BUS_CLIENTS, SYSTEM_BUS_SOCKET_PATH};

pub(super) struct ListenerEntry {
    pub(super) bus: BusKind,
    pub(super) listener: UnixListener,
}

pub(super) struct BrokerRegistry {
    pub(super) listeners: Vec<ListenerEntry>,
    pub(super) wake_write_fd: RawFd,
}

static REGISTRY: OnceLock<Mutex<BrokerRegistry>> = OnceLock::new();

pub(super) fn bind_unix_socket(
    path: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> std::io::Result<UnixListener> {
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let c_path = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `socket` takes integer flags; `fd` is checked below and closed on every error path.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `c_path` is a live NUL-terminated CString for the duration of the call.
    let unlink_rc = unsafe { libc::unlink(c_path.as_ptr()) };
    if unlink_rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            // SAFETY: `fd` is exclusively owned here and not yet wrapped in `UnixListener`.
            unsafe { libc::close(fd) };
            return Err(err);
        }
    }
    let path_bytes = c_path.as_bytes_with_nul();
    // SAFETY: `libc::sockaddr_un` is plain integer/byte data where zero is valid.
    let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path_bytes.len() > addr.sun_path.len() {
        // SAFETY: `fd` is exclusively owned here and closed once on this error path.
        unsafe { libc::close(fd) };
        return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    for (idx, byte) in path_bytes.iter().enumerate() {
        addr.sun_path[idx] = *byte as libc::c_char;
    }
    // SAFETY: `fd` is valid and `addr` is a live initialized `sockaddr_un` matching the length.
    let bind_rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fd` is exclusively owned here and closed once on error.
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if let Some((uid, gid)) = owner {
        if let Err(err) = chown(path, Some(uid), Some(gid)) {
            // SAFETY: this function still owns both `fd` and the bound socket path.
            unsafe {
                libc::close(fd);
                libc::unlink(c_path.as_ptr());
            }
            return Err(err);
        }
    }
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        // SAFETY: this function still owns both `fd` and the bound socket path.
        unsafe {
            libc::close(fd);
            libc::unlink(c_path.as_ptr());
        }
        return Err(err);
    }
    // SAFETY: `fd` is a valid bound socket descriptor owned by this function.
    if unsafe { libc::listen(fd, 32) } < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: this function still owns both `fd` and the bound socket path.
        unsafe {
            libc::close(fd);
            libc::unlink(c_path.as_ptr());
        }
        return Err(err);
    }
    // SAFETY: `fd` is a valid listening socket not owned elsewhere; `UnixListener` takes sole ownership.
    Ok(unsafe { UnixListener::from_raw_fd(fd) })
}

fn accept_dbus_client(listener: &UnixListener) -> std::io::Result<(UnixStream, PeerCreds)> {
    // SAFETY: null peer-address pointers request no address output; `listener` outlives the call.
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
    // SAFETY: `fd` is a freshly accepted non-negative descriptor with no other owner.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: `libc::ucred` is plain integer data where zero is valid.
    let mut ucred = unsafe { std::mem::zeroed::<libc::ucred>() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `ucred` and `len` are live locals matching `size_of::<libc::ucred>()`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc < 0 || len as usize != size_of::<libc::ucred>() || ucred.pid <= 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EPROTO));
    }
    Ok((
        stream,
        PeerCreds {
            pid: ucred.pid as u32,
            uid: ucred.uid,
        },
    ))
}

/// A per-user session bus only serves its owner (and root); the kernel socket
/// mode already enforces this, so this is defence in depth against a mis-moded
/// socket.
pub(super) fn peer_allowed(bus: BusKind, creds: PeerCreds) -> bool {
    match bus {
        BusKind::System => true,
        BusKind::Session(uid) => creds.uid == uid || creds.uid == 0,
    }
}

fn wake_broker(fd: RawFd) {
    let byte = [1_u8; 1];
    // SAFETY: `byte` is a live 1-byte buffer valid for the duration of `write`.
    let _ = unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
}

fn drain_wake(fd: RawFd) {
    let mut buf = [0_u8; 64];
    loop {
        // SAFETY: `buf` is a live writable buffer matching `buf.len()`.
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if rc <= 0 {
            break;
        }
    }
}

fn flush_client_writes(client: &mut BusClient) -> bool {
    while !client.out_buf.is_empty() {
        let (head, _) = client.out_buf.as_slices();
        match client.stream.write(head) {
            Ok(0) => return false,
            Ok(n) => {
                client.out_buf.drain(..n);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => return true,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

pub(super) fn run_broker_loop(wake_read: OwnedFd, registry: &'static Mutex<BrokerRegistry>) {
    let mut state = BusState::new();
    let mut pollfds: Vec<libc::pollfd> = Vec::new();
    let mut tags: Vec<(bool, u64)> = Vec::new(); // (is_listener, listener_idx or client_id)
    let mut accepted = Vec::new();
    let mut to_drop = Vec::new();

    loop {
        pollfds.clear();
        tags.clear();
        pollfds.push(libc::pollfd {
            fd: wake_read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        tags.push((true, u64::MAX));

        {
            let reg = registry.lock().unwrap_or_else(|e| e.into_inner());
            for (idx, entry) in reg.listeners.iter().enumerate() {
                pollfds.push(libc::pollfd {
                    fd: entry.listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                tags.push((true, idx as u64));
            }
        }
        for client in state.clients.values() {
            let mut events = libc::POLLIN;
            if !client.out_buf.is_empty() {
                events |= libc::POLLOUT;
            }
            pollfds.push(libc::pollfd {
                fd: client.stream.as_raw_fd(),
                events,
                revents: 0,
            });
            tags.push((false, client.id));
        }

        // SAFETY: `pollfds` is a live mutable slice whose length matches `nfds`.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            // timing(backoff): the wait is `poll(-1)`; this only spaces retries after the syscall itself failed so a persistent fault cannot spin
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }

        for (idx, pfd) in pollfds.iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let (is_listener, id) = tags[idx];
            if is_listener && id == u64::MAX {
                drain_wake(wake_read.as_raw_fd());
                continue;
            }
            if is_listener {
                {
                    let reg = registry.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = reg.listeners.get(id as usize) {
                        for _ in 0..16 {
                            match accept_dbus_client(&entry.listener) {
                                Ok((stream, creds)) => accepted.push((entry.bus, stream, creds)),
                                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }
                }
                for (bus, stream, creds) in accepted.drain(..) {
                    if state.clients.len() >= MAX_BUS_CLIENTS || !peer_allowed(bus, creds) {
                        continue;
                    }
                    let cid = state.next_client_id;
                    state.next_client_id += 1;
                    state.clients.insert(
                        cid,
                        BusClient {
                            id: cid,
                            bus,
                            stream,
                            creds,
                            auth: ClientAuthState::AwaitingNul,
                            unique_name: None,
                            in_buf: Vec::new(),
                            out_buf: VecDeque::new(),
                            matches: Vec::new(),
                            overflowed: false,
                        },
                    );
                }
                continue;
            }

            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                state.disconnect_client(id);
                continue;
            }
            if (pfd.revents & libc::POLLIN) != 0 && !state.process_client_read(id) {
                state.disconnect_client(id);
                continue;
            }
            if (pfd.revents & libc::POLLOUT) != 0 {
                let ok = state
                    .clients
                    .get_mut(&id)
                    .is_some_and(flush_client_writes);
                if !ok {
                    state.disconnect_client(id);
                }
            }
        }
        // Flush freshly queued replies immediately without waiting for another poll turn.
        for (&cid, client) in &mut state.clients {
            if client.overflowed || (!client.out_buf.is_empty() && !flush_client_writes(client)) {
                to_drop.push(cid);
            }
        }
        for cid in to_drop.drain(..) {
            state.disconnect_client(cid);
        }
    }
}

/// Start the Ring3 D-Bus daemon thread and bind the system bus + default desktop session bus.
pub(crate) fn start() {
    let mut fds = [0_i32; 2];
    // SAFETY: `fds` is a live 2-element `i32` array initialized for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        crate::debug_line("runtimed: dbus wake pipe failed");
        return;
    }
    // SAFETY: `pipe2` succeeded above; `fds[0]` has no other owner.
    let wake_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wake_write = fds[1];
    let mut listeners = Vec::new();

    match bind_unix_socket(SYSTEM_BUS_SOCKET_PATH, 0o666, None) {
        Ok(listener) => {
            listeners.push(ListenerEntry {
                bus: BusKind::System,
                listener,
            });
            crate::debug_line("runtimed: dbus system bus ready");
        }
        Err(err) => {
            crate::debug_line(&format!("runtimed: dbus system bus bind failed: {err}"));
        }
    }

    let (uid, gid) = launch_credentials(false);
    let runtime_dir = RuntimeDir(uid).to_string();
    if let Err(err) = std::fs::create_dir_all("/run/user") {
        crate::debug_line(&format!("runtimed: /run/user create failed: {err}"));
    } else if crate::launch_profile::ensure_owned_private_dir(&runtime_dir, uid, gid).is_ok() {
        let session_sock = format!("{runtime_dir}/bus");
        match bind_unix_socket(&session_sock, 0o600, Some((uid, gid))) {
            Ok(listener) => {
                listeners.push(ListenerEntry {
                    bus: BusKind::Session(uid),
                    listener,
                });
                crate::debug_line(&format!("runtimed: dbus session bus ready path={session_sock}"));
            }
            Err(err) => {
                crate::debug_line(&format!(
                    "runtimed: dbus session bus bind failed path={session_sock}: {err}"
                ));
            }
        }
    }

    let registry = REGISTRY.get_or_init(|| {
        Mutex::new(BrokerRegistry {
            listeners,
            wake_write_fd: wake_write,
        })
    });
    if let Err(err) = std::thread::Builder::new()
        .name(String::from("runtimed-dbus"))
        .spawn(move || run_broker_loop(wake_read, registry))
    {
        crate::debug_line(&format!("runtimed: dbus thread failed: {err}"));
    }
}

/// Ensure a session bus socket `{runtime_dir}/bus` exists for `(uid, gid)`.
pub(crate) fn ensure_session_bus(runtime_dir: &str, uid: u32, gid: u32) -> std::io::Result<()> {
    let Some(registry) = REGISTRY.get() else {
        return Ok(());
    };
    let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
    let bus = BusKind::Session(uid);
    if reg.listeners.iter().any(|entry| entry.bus == bus) {
        return Ok(());
    }
    let session_sock = format!("{runtime_dir}/bus");
    let listener = bind_unix_socket(&session_sock, 0o600, Some((uid, gid)))?;
    reg.listeners.push(ListenerEntry { bus, listener });
    let wake_fd = reg.wake_write_fd;
    drop(reg);
    wake_broker(wake_fd);
    Ok(())
}

