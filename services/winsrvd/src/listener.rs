//! The `AF_UNIX` listener clients reach through the Windows UI transport.
//!
//! The session directory is the access boundary (mode 0700 per uid, created by
//! vfsd); the socket node itself is made connectable by every desktop-session
//! principal with a temporary umask, exactly like the Wayland socket.
//!
//! - **Owner:** `winsrvd` owns the listening socket and its filesystem node.
//! - **Boundary:** Anything that can reach the node can connect; the only
//!   identity a peer carries is the pid the kernel recorded at connect time.
//! - **Lifecycle:** `bind` creates the node; a node left by a crashed
//!   incarnation is removed only when nothing answers on it. The node outlives
//!   the listener, as after a crash.
//! - **Concurrency:** Single owner thread; the process-wide `umask` is changed
//!   only inside `bind_once`, before any other thread exists.
//! - **Failure:** A live listener, a too-long path or a socket error is returned
//!   to the caller; a peer without credentials has no pid.
//! - **Forbidden:** Replacing a live node, trusting an identity read from the
//!   stream, and leaving the previous `umask` in place.
//! - **Evidence:** `validator:winsrvd-session-ingress` and the tests below.
use std::ffi::CString;
use std::io::{Error, ErrorKind, Result};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;

pub const SOCKET_NAME: &str = "winsrvd-0";

pub fn socket_path() -> String {
    // SAFETY: `getuid` takes no arguments and cannot fail.
    let uid = unsafe { libc::getuid() };
    let dir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|dir| dir.starts_with('/') && !dir.contains(".."))
        .unwrap_or_else(|| format!("{}/{uid}", rustos_user_abi::desktop_session::RUN_USER_DIR));
    format!("{dir}/{SOCKET_NAME}")
}

pub fn bind(path: &str) -> Result<UnixListener> {
    match bind_once(path) {
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            // A previous incarnation left its node behind; it is only removed
            // when nothing answers on it.
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(error);
            }
            std::fs::remove_file(path)?;
            bind_once(path)
        }
        other => other,
    }
}

fn bind_once(path: &str) -> Result<UnixListener> {
    // SAFETY: integer arguments only; the result is checked.
    let fd: RawFd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    let result = (|| {
        let cpath = CString::new(path).map_err(|_| Error::from_raw_os_error(libc::EINVAL))?;
        let bytes = cpath.as_bytes_with_nul();
        // SAFETY: `sockaddr_un` is plain integers and bytes; all-zero is valid.
        let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if bytes.len() > addr.sun_path.len() {
            return Err(Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        // SAFETY: `umask` takes an integer and cannot fail.
        let previous = unsafe { libc::umask(0o111) };
        // SAFETY: `addr` is a live sockaddr_un and `fd` a socket owned here.
        let rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_un).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        // SAFETY: restores the value returned above.
        unsafe { libc::umask(previous) };
        if rc < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `fd` is a bound socket.
        if unsafe { libc::listen(fd, 64) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(error) = result {
        // SAFETY: `fd` is still exclusively owned and closed once.
        unsafe { libc::close(fd) };
        return Err(error);
    }
    // SAFETY: `fd` is a valid listening socket with this one owner.
    Ok(unsafe { UnixListener::from_raw_fd(fd) })
}

/// Process id of the connected peer, from the kernel's connect-time record.
pub fn peer_pid(fd: RawFd) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are live and sized for SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (rc == 0 && cred.pid > 0).then_some(cred.pid as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    /// `bind_once` changes the process-wide `umask`, so tests that bind must not overlap.
    static BIND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn node(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("winsrvd-listener-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(SOCKET_NAME).to_string_lossy().into_owned()
    }

    #[test]
    fn peer_pid_is_the_process_the_kernel_recorded_at_connect() {
        let (left, right) = UnixStream::pair().unwrap();
        assert_eq!(peer_pid(left.as_raw_fd()), Some(std::process::id()));
        assert_eq!(peer_pid(right.as_raw_fd()), Some(std::process::id()));
        // A descriptor that is not a socket has no credentials to report.
        assert_eq!(peer_pid(-1), None);
    }

    #[test]
    fn the_node_is_connectable_by_every_session_principal() {
        let _serial = BIND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = node("mode");
        let listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
        assert!(UnixStream::connect(&path).is_ok());
        drop(listener);
    }

    #[test]
    fn a_live_listener_is_never_replaced_but_a_stale_node_is() {
        let _serial = BIND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = node("stale");
        let first = bind(&path).unwrap();
        let refused = bind(&path).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AddrInUse);
        // Dropping the listener leaves its node behind, as a crash does.
        drop(first);
        assert!(std::path::Path::new(&path).exists());
        assert!(bind(&path).is_ok());
    }
}
