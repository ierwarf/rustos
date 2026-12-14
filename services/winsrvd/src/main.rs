//! `winsrvd`: the Ring3 window and message server for Windows applications.
//!
//! Design and contract: `docs/ai/abi/winsrvd.md`. Single-threaded event loop;
//! it never blocks on a client (replies are queued and flushed on POLLOUT) and
//! closes any connection whose output queue passes `MAX_OUT_BYTES`.
//!
//! - **Owner:** `winsrvd` owns the listener, the client table and the window,
//!   message-queue and input state (`Ctx`) of the Windows session.
//! - **Boundary:** Every client byte is untrusted. A caller is identified by the
//!   kernel's `SO_PEERCRED` pid plus the thread id from its hello, never by a
//!   value in a request body.
//! - **Lifecycle:** One process per desktop session. A connection lives from
//!   accept until hang-up, protocol error or output overflow, and
//!   `Conn::closed` then releases what the peer owned.
//! - **Concurrency:** One thread runs the whole `poll` loop; no state is shared,
//!   so there is no lock and no atomic ordering to reason about.
//! - **Failure:** A bad hello, bad frame or output overflow closes only that
//!   connection; a full connection table refuses the new peer; a failing `poll`
//!   ends the process.
//! - **Forbidden:** Blocking on a client, trusting wire-supplied identity, and
//!   fake success for an unimplemented request.
//! - **Evidence:** The unit tests of the `req_*`, `conn` and `wire` modules and
//!   the zero-trust registry row for this listener.
mod clipboard;
mod conn;
mod geometry;
mod handlers;
mod hook;
mod input;
mod listener;
mod publication;
mod queue;
mod region;
mod req_class;
mod req_input;
mod req_msg;
mod req_paint;
mod req_station;
mod req_window;
mod server;
mod session;
mod wire;

use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use conn::{Close, Conn};
use handlers::Ctx;

const MAX_CONNS: usize = 1024;

fn debug_line(line: &str) {
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    rustos_svc_runtime::ipc::debug_bytes(&bytes);
}

struct Client {
    stream: UnixStream,
    conn: Conn,
}

fn flush_log(ctx: &mut Ctx) {
    for line in ctx.log.drain(..) {
        debug_line(&line);
    }
}

fn main() {
    let path = listener::socket_path();
    let listener = match listener::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            debug_line(&format!("winsrvd: bind {path} failed: {error}"));
            std::process::exit(error.raw_os_error().unwrap_or(libc::EIO));
        }
    };
    debug_line(&format!(
        "winsrvd: listening path={path} protocol={}",
        wire::generated::SERVER_PROTOCOL_VERSION
    ));
    let (session, session_fd) = match session::Session::create() {
        Ok(created) => created,
        Err(error) => {
            debug_line(&format!("winsrvd: session memory failed: {error}"));
            std::process::exit(error.raw_os_error().unwrap_or(libc::ENOMEM));
        }
    };
    if let Err(error) = session::Session::publish(session_fd) {
        debug_line(&format!("winsrvd: session publish refused: {error}"));
        std::process::exit(error.raw_os_error().unwrap_or(libc::EPERM));
    }
    // The kernel holds its own reference; the descriptor is no longer needed.
    // SAFETY: closing the descriptor created above.
    unsafe { libc::close(session_fd) };
    debug_line(&format!("winsrvd: session published bytes={}", session::SIZE));
    let mut ctx = Ctx::new(session);
    let mut clients: Vec<Option<Client>> = Vec::new();
    let mut scratch = vec![0u8; 64 * 1024];
    loop {
        let mut fds = vec![libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        let mut slots = Vec::new();
        for (slot, client) in clients.iter().enumerate() {
            if let Some(client) = client {
                let mut events = libc::POLLIN;
                if !client.conn.output.is_empty() {
                    events |= libc::POLLOUT;
                }
                fds.push(libc::pollfd { fd: client.stream.as_raw_fd(), events, revents: 0 });
                slots.push(slot);
            }
        }
        // Wake no later than the earliest message timer or key repeat.
        let now = queue::now_ms();
        let next_ms = [ctx.next_timer_ms(now), ctx.next_repeat_ms(now)]
            .into_iter()
            .flatten()
            .min();
        let timeout_ms = next_ms.map_or(1000, |ms| ms.clamp(1, 1000)) as libc::c_int;
        // SAFETY: `fds` is a live array of `fds.len()` pollfd records.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            debug_line("winsrvd: poll failed");
            std::process::exit(libc::EIO);
        }
        if fds[0].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => accept(stream, &mut clients),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => {
                        debug_line(&format!("winsrvd: accept failed: {error}"));
                        break;
                    }
                }
            }
        }
        for (index, slot) in slots.iter().enumerate() {
            let revents = fds[index + 1].revents;
            if revents == 0 {
                continue;
            }
            let Some(client) = clients[*slot].as_mut() else { continue };
            let mut close = revents & (libc::POLLERR | libc::POLLNVAL) != 0;
            if !close && revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                close = read_client(client, &mut scratch, &mut ctx);
            }
            if !close && !client.conn.output.is_empty() {
                close = write_client(client);
            }
            if close {
                if let Some(mut gone) = clients[*slot].take() {
                    gone.conn.closed(&mut ctx);
                }
            }
        }
        let now = queue::now_ms();
        ctx.fire_timers(now);
        ctx.fire_key_repeats(now);
        deliver_wakes(&mut ctx, &clients);
        flush_log(&mut ctx);
    }
}

/// Signals the queue events the handlers marked ready. The kernel authorises a
/// signal by the peer of the socket it is sent through, so each goes through a
/// live connection of the owning process. A vanished process or event
/// (`ESRCH`) is not an error: its queue is gone or about to be.
fn deliver_wakes(ctx: &mut Ctx, clients: &[Option<Client>]) {
    for (pid, token) in std::mem::take(&mut ctx.wakes) {
        let Some(client) = clients.iter().flatten().find(|c| c.conn.pid == pid && c.conn.tid.is_some()) else {
            continue;
        };
        // SAFETY: the syscall reads only the descriptor number and the token.
        let rc = unsafe {
            libc::syscall(
                rustos_user_abi::syscall::SYS_RUSTOS_WINSRV_SIGNAL as libc::c_long,
                client.stream.as_raw_fd() as libc::c_long,
                token as libc::c_long,
            )
        };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                ctx.log.push(format!("winsrvd: wake pid={pid} token={token} failed: {error}"));
            }
        }
    }
}

fn accept(stream: UnixStream, clients: &mut Vec<Option<Client>>) {
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    let Some(pid) = listener::peer_pid(stream.as_raw_fd()) else {
        debug_line("winsrvd: refused connection without peer credentials");
        return;
    };
    let client = Client { stream, conn: Conn::new(pid) };
    if let Some(slot) = clients.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(client);
    } else if clients.len() < MAX_CONNS {
        clients.push(Some(client));
    } else {
        debug_line("winsrvd: connection table full");
    }
}

/// Returns true when the connection must be closed.
fn read_client(client: &mut Client, scratch: &mut [u8], ctx: &mut Ctx) -> bool {
    loop {
        match client.stream.read(scratch) {
            Ok(0) => return true,
            Ok(count) => match client.conn.feed(&scratch[..count], ctx) {
                Ok(()) => {}
                Err(reason) => {
                    debug_line(&format!(
                        "winsrvd: closing pid={} reason={}",
                        client.conn.pid,
                        match reason {
                            Close::BadHello => "bad-hello",
                            Close::BadFrame => "bad-frame",
                            Close::OutputOverflow => "output-overflow",
                        }
                    ));
                    return true;
                }
            },
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

fn write_client(client: &mut Client) -> bool {
    while !client.conn.output.is_empty() {
        match client.stream.write(&client.conn.output) {
            Ok(0) => return true,
            Ok(count) => {
                client.conn.output.drain(..count);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
    false
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
