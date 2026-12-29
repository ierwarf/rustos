//! Readiness-gated Wayland listener admission.
//!
//! - **Owner:** Uiserver owns the listener, accepted-stream queue, and worker.
//! - **Boundary:** Listener readiness and accepted local sockets are untrusted.
//! - **Lifecycle:** The worker and listener live for the uiserver process.
//! - **Concurrency:** One worker publishes queue ownership before the UI wake;
//!   the UI thread is the only consumer and validates every ownership token.
//! - **Failure:** Wait, accept, and ownership failures terminate uiserver.
//! - **Forbidden:** Fixed-cadence accept probing, unbounded queues, silent
//!   ownership underflow, and blocking the UI thread on listener RPC.
//! - **Evidence:** `wayland-accept-isolation/WaylandAcceptIsolation` and the
//!   host epoll-readiness test below.

use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError, TrySendError};
use std::sync::Arc;

use crate::ui_wait::UiWakeSender;
use crate::wayland_accept_tokens::AcceptTokens;
use crate::sys::{diag_line, spawn_ui_thread, UiThreadRole};

const WAYLAND_ACCEPT_QUEUE_CAPACITY: usize = 16;
const WAYLAND_ACCEPT_WAIT_TIMEOUT_MS: i32 = -1;
const WAYLAND_ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(10);
const WAYLAND_ACCEPT_TRANSIENT_FAILURE_LIMIT: u32 = 64;
// timing(backoff): short pause before retrying transient epoll_wait failures.
const WAYLAND_ACCEPT_WAIT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(1);

/// Error/flood-only pause. The acceptor stays readiness-driven while idle (it
/// blocks in `epoll_wait` with no timeout); this runs only after a queue-full
/// rejection or a transient accept error, where the level-triggered listener
/// would otherwise report readiness again immediately and spin the worker.
fn shed_load_pause() {
    // timing(backoff): shed-load pause after a queue-full rejection or transient accept error.
    std::thread::sleep(WAYLAND_ACCEPT_BACKOFF);
}

fn transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::ECONNABORTED
                | libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::EPROTO
                | libc::EPERM
        )
    )
}

pub(crate) struct WaylandAcceptor {
    receiver: Receiver<UnixStream>,
    tokens: Arc<AcceptTokens>,
}

impl WaylandAcceptor {
    pub(crate) fn has_pending(&self) -> bool {
        self.tokens.has_pending()
    }

    pub(crate) fn try_recv(&self) -> Result<UnixStream, TryRecvError> {
        let stream = self.receiver.try_recv()?;
        if !self.tokens.consume() {
            diag_line("uiserver: Wayland accept readiness accounting underflow");
            std::process::exit(134);
        }
        Ok(stream)
    }
}

fn retract_or_exit(tokens: &AcceptTokens) {
    if !tokens.retract() {
        diag_line("uiserver: Wayland accept readiness accounting underflow");
        std::process::exit(134);
    }
}

fn set_fd_nonblocking(fd: i32) -> std::io::Result<()> {
    // SAFETY: `fd` is a live accepted socket owned by this worker; F_GETFL
    // neither dereferences a pointer nor transfers descriptor ownership.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: The same live fd remains owned here and F_SETFL only updates its
    // status flags; preserving all existing bits avoids semantic truncation.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn accept_wayland_client(listener: &UnixListener) -> std::io::Result<UnixStream> {
    // SAFETY: The listener fd remains live for the worker lifetime; null peer
    // address pointers are explicitly permitted by accept4 when unused.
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
    // SAFETY: A nonnegative accept4 result is a fresh descriptor whose sole
    // ownership is transferred into this UnixStream exactly once.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

fn create_wayland_accept_epoll(listener: &UnixListener) -> std::io::Result<OwnedFd> {
    // SAFETY: epoll_create1 takes no pointer and returns either a fresh owned
    // descriptor or a negative errno result checked immediately below.
    let raw_epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if raw_epoll < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: The checked nonnegative descriptor is freshly returned and is
    // transferred exactly once into OwnedFd for automatic close on failure.
    let epoll = unsafe { OwnedFd::from_raw_fd(raw_epoll) };
    let mut event = libc::epoll_event {
        events: (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32,
        u64: 1,
    };
    // SAFETY: Both descriptors remain live for this call and `event` is a
    // valid writable epoll_event for the duration of epoll_ctl.
    if unsafe {
        libc::epoll_ctl(
            epoll.as_raw_fd(),
            libc::EPOLL_CTL_ADD,
            listener.as_raw_fd(),
            &mut event,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(epoll)
}

pub(crate) fn start_wayland_acceptor(
    listener: UnixListener,
    ui_wake_sender: UiWakeSender,
) -> std::io::Result<WaylandAcceptor> {
    let accept_epoll = create_wayland_accept_epoll(&listener)?;
    let (sender, receiver) = sync_channel(WAYLAND_ACCEPT_QUEUE_CAPACITY);
    let tokens = Arc::new(AcceptTokens::new());
    let worker_tokens = Arc::clone(&tokens);
    spawn_ui_thread(UiThreadRole::Protocol, "wayland-accept", move || {
        // Uiserver owns this listener for its process lifetime. Service
        // retirement terminates all threads together; there is no
        // in-process compositor detach that could orphan this wait.
        let mut transient_wait_failures = 0_u32;
        loop {
            let mut event = libc::epoll_event { events: 0, u64: 0 };
            // SAFETY: The epoll fd is live in this worker and `event` is a
            // valid one-element output buffer for this blocking call.
            let ready = unsafe {
                libc::epoll_wait(
                    accept_epoll.as_raw_fd(),
                    &mut event,
                    1,
                    WAYLAND_ACCEPT_WAIT_TIMEOUT_MS,
                )
            };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error().unwrap_or(libc::EIO);
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if matches!(raw, libc::EBUSY | libc::EAGAIN | libc::ENOMEM)
                    && transient_wait_failures < WAYLAND_ACCEPT_TRANSIENT_FAILURE_LIMIT
                {
                    transient_wait_failures += 1;
                    if transient_wait_failures == 1 {
                        diag_line(format!(
                            "uiserver: Wayland accept readiness transient wait failure: {err}"
                        ));
                    }
                    // timing(backoff): bounded retry against transient waitset failure, then exit.
                    std::thread::sleep(WAYLAND_ACCEPT_WAIT_RETRY_DELAY);
                    continue;
                }
                diag_line(format!(
                    "uiserver: Wayland accept readiness wait failed: {err}"
                ));
                std::process::exit(134);
            }
            transient_wait_failures = 0;
            if ready == 0 {
                continue;
            }
            if event.events & (libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0 {
                diag_line("uiserver: Wayland listener readiness revoked");
                std::process::exit(134);
            }

            loop {
                match accept_wayland_client(&listener) {
                    Ok(stream) => {
                        if let Err(err) = set_fd_nonblocking(stream.as_raw_fd()) {
                            diag_line(format!(
                                "uiserver: accepted Wayland client nonblocking failed: {err}"
                            ));
                            continue;
                        }
                        worker_tokens.publish();
                        match sender.try_send(stream) {
                            Ok(()) => ui_wake_sender.signal(),
                            Err(TrySendError::Full(_)) => {
                                retract_or_exit(&worker_tokens);
                                diag_line("uiserver: Wayland accept queue full; client rejected");
                                // The listener is level-triggered: without a
                                // pause a connection flood spins this worker.
                                shed_load_pause();
                                break;
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                // No consumer can observe the failed send, so
                                // retract its exact token.
                                retract_or_exit(&worker_tokens);
                                return;
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) if transient_accept_error(&err) => {
                        // A peer that connects and resets, or a client flood
                        // that exhausts descriptors, is not a reason to take
                        // the whole display server down. Shed load and retry.
                        diag_line(format!(
                            "uiserver: Wayland accept deferred: {err}"
                        ));
                        shed_load_pause();
                        break;
                    }
                    Err(err) => {
                        diag_line(format!("uiserver: Wayland accept failed: {err}"));
                        std::process::exit(134);
                    }
                }
            }
        }
    })?;
    Ok(WaylandAcceptor { receiver, tokens })
}

#[cfg(test)]
mod tests {
    use super::{create_wayland_accept_epoll, WAYLAND_ACCEPT_WAIT_TIMEOUT_MS};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;

    #[test]
    fn wayland_accept_uses_blocking_readiness_not_probe_cadence() {
        assert_eq!(WAYLAND_ACCEPT_WAIT_TIMEOUT_MS, -1);
        let socket =
            std::env::temp_dir().join(format!("rustos-wayland-readiness-{}", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).expect("bind Wayland listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking Wayland listener");
        let epoll = create_wayland_accept_epoll(&listener).expect("epoll Wayland listener");

        let _client =
            std::os::unix::net::UnixStream::connect(&socket).expect("connect Wayland listener");
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        // SAFETY: `epoll` and `event` are live and the test requests exactly
        // one nonblocking result into the one-element output buffer.
        assert_eq!(
            unsafe { libc::epoll_wait(epoll.as_raw_fd(), &mut event, 1, 0) },
            1
        );
        let event_data = event.u64;
        let event_mask = event.events;
        assert_eq!(event_data, 1);
        assert_ne!(event_mask & libc::EPOLLIN as u32, 0);
        std::fs::remove_file(socket).expect("remove Wayland listener test socket");
    }
}
