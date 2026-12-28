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

// Reserve one poll slot for the listener so `fds.len()` never exceeds
// `MAX_POLL_FDS == WAITSET_MAX_INTERESTS` (which fails `poll` with EINVAL).
const MAX_CONNS: usize = rustos_user_abi::syscall::WAITSET_MAX_INTERESTS - 1;
const ACCEPTS_PER_TURN: usize = 16;
const CLIENTS_PER_TURN: usize = 64;
const REQUESTS_PER_CLIENT_TURN: usize = 8;
const SOCKET_CALLS_PER_CLIENT_TURN: usize = 4;
const SOCKET_BYTES_PER_CLIENT_TURN: usize = 64 * 1024;

fn debug_line(line: &str) {
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    rustos_svc_runtime::ipc::debug_bytes(&bytes);
}

struct Client {
    stream: UnixStream,
    conn: Conn,
    read_eof: bool,
}

fn flush_log(ctx: &mut Ctx) {
    for line in ctx.log.drain(..) {
        debug_line(&line);
    }
}

fn main() {
    rustos_svc_runtime::kcov::init_tag("winsrvd");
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
    let mut scratch = vec![0u8; SOCKET_BYTES_PER_CLIENT_TURN];
    let mut next_slot = 0;
    let mut fds = Vec::new();
    let mut slots = Vec::new();
    loop {
        fds.clear();
        slots.clear();
        fds.push(libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        let mut buffered_work = false;
        for (slot, client) in clients.iter().enumerate() {
            if let Some(client) = client {
                buffered_work |= client.conn.has_input_work();
                let mut events = if client.read_eof { 0 } else { libc::POLLIN };
                if !client.conn.pending_output().is_empty() {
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
        let timeout_ms = poll_timeout_ms(buffered_work, next_ms);
        // SAFETY: `fds` is a live array of `fds.len()` pollfd records.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            debug_line(&format!("winsrvd: poll failed (nfds={}): {error}", fds.len()));
            std::process::exit(libc::EIO);
        }
        if fds[0].revents & libc::POLLIN != 0 {
            for _ in 0..ACCEPTS_PER_TURN {
                match listener.accept() {
                    Ok((stream, _)) => accept(stream, &mut clients),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) => {
                        debug_line(&format!("winsrvd: accept failed: {error}"));
                        break;
                    }
                }
            }
        }
        service_ready_clients(&mut clients, &slots, &fds[1..], &mut next_slot, &mut scratch, &mut ctx);
        let now = queue::now_ms();
        ctx.fire_timers(now);
        ctx.fire_key_repeats(now);
        deliver_wakes(&mut ctx, &clients);
        flush_log(&mut ctx);
    }
}

fn poll_timeout_ms(buffered_work: bool, next_ms: Option<u64>) -> libc::c_int {
    if buffered_work {
        0
    } else {
        next_ms.map_or(1000, |ms| ms.clamp(1, 1000)) as libc::c_int
    }
}

/// Visit each eligible client at most once, starting after the previously
/// serviced slot. Kernel readiness is level-triggered; work already moved
/// into a connection buffer is driven even without a kernel readiness bit.
fn service_ready_clients(
    clients: &mut [Option<Client>],
    slots: &[usize],
    fds: &[libc::pollfd],
    next_slot: &mut usize,
    scratch: &mut [u8],
    ctx: &mut Ctx,
) {
    debug_assert_eq!(slots.len(), fds.len());
    let start = slots.partition_point(|slot| *slot < *next_slot);
    let mut visited = 0;
    for index in (start..slots.len()).chain(0..start) {
        let slot = slots[index];
        let Some(client) = clients[slot].as_mut() else { continue };
        let revents = fds[index].revents;
        if revents == 0 && !client.conn.has_input_work() {
            continue;
        }
        *next_slot = slot + 1;
        visited += 1;
        if service_client(client, revents, scratch, ctx) {
            if let Some(mut gone) = clients[slot].take() {
                gone.conn.closed(ctx);
            }
        }
        if visited == CLIENTS_PER_TURN {
            break;
        }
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
    let client = Client { stream, conn: Conn::new(pid), read_eof: false };
    if let Some(slot) = clients.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(client);
    } else if clients.len() < MAX_CONNS {
        clients.push(Some(client));
    } else {
        debug_line("winsrvd: connection table full");
    }
}

/// Returns true when the connection must be closed. A peer that only closes
/// its write side can still read the replies to frames already admitted.
fn service_client(client: &mut Client, revents: libc::c_short, scratch: &mut [u8], ctx: &mut Ctx) -> bool {
    if revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        return true;
    }

    let hup = revents & libc::POLLHUP != 0;
    let had_output = !client.conn.pending_output().is_empty();
    let write_now = had_output && !hup && revents & libc::POLLOUT != 0;
    if write_now && write_client(client) {
        return true;
    }
    if !client.read_eof {
        let can_read = hup || revents & libc::POLLIN != 0;
        if (can_read || client.conn.has_input_work()) && read_client(client, can_read, scratch, ctx) {
            return true;
        }
    }
    if !had_output && !hup && write_client(client) {
        // A newly generated reply gets one immediate, bounded write turn.
        return true;
    }
    // A fully hung-up peer cannot make more write progress. POLLIN reaching
    // EOF without HUP is only a half-close and POLLOUT can still drain it.
    client.read_eof && (hup || client.conn.pending_output().is_empty())
}

fn read_client(client: &mut Client, can_read: bool, scratch: &mut [u8], ctx: &mut Ctx) -> bool {
    let mut requests = REQUESTS_PER_CLIENT_TURN;
    let mut remaining_bytes = SOCKET_BYTES_PER_CLIENT_TURN;
    let mut calls = 0;
    loop {
        match client.conn.dispatch(ctx, requests) {
            Ok(count) => requests -= count,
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
        }
        if requests == 0 || !can_read || remaining_bytes == 0 || calls == SOCKET_CALLS_PER_CLIENT_TURN {
            return false;
        }
        calls += 1;
        let take = scratch.len().min(remaining_bytes);
        match client.stream.read(&mut scratch[..take]) {
            Ok(0) => {
                client.read_eof = true;
                return false;
            }
            Ok(count) => {
                client.conn.append_input(&scratch[..count]);
                remaining_bytes -= count;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

fn write_client(client: &mut Client) -> bool {
    let mut remaining_bytes = SOCKET_BYTES_PER_CLIENT_TURN;
    for _ in 0..SOCKET_CALLS_PER_CLIENT_TURN {
        let pending = client.conn.pending_output();
        let take = pending.len().min(remaining_bytes);
        if take == 0 {
            break;
        }
        match client.stream.write(&pending[..take]) {
            Ok(0) => return true,
            Ok(count) => {
                client.conn.consume_output(count);
                remaining_bytes -= count;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
    false
}

#[cfg(test)]
mod turn_tests {
    use super::*;
    use std::net::Shutdown;
    use std::time::Duration;

    fn pair(pid: u32) -> (Client, UnixStream) {
        let (stream, peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        (Client { stream, conn: Conn::new(pid), read_eof: false }, peer)
    }

    fn requests(tid: u32, count: usize) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&crate::wire::HELLO_MAGIC.to_le_bytes());
        wire.extend_from_slice(&crate::wire::generated::SERVER_PROTOCOL_VERSION.to_le_bytes());
        wire.extend_from_slice(&tid.to_le_bytes());
        wire.extend_from_slice(&0_u32.to_le_bytes());
        for n in 0..count {
            let id = if n % 2 == 0 {
                crate::wire::generated::REQ_get_desktop_window
            } else {
                crate::wire::generated::REQ_d3dkmt_object_create
            };
            let mut frame = [0; crate::wire::REQUEST_MAX_SIZE];
            frame[..4].copy_from_slice(&id.to_le_bytes());
            wire.extend_from_slice(&frame);
        }
        wire
    }

    #[test]
    fn buffered_turns_run_without_socket_readiness_and_keep_reply_order() {
        let mut ctx = Ctx::for_test();
        let (mut client, mut peer) = pair(1);
        let frames = requests(1, REQUESTS_PER_CLIENT_TURN + 2);
        let mut scratch = vec![0; SOCKET_BYTES_PER_CLIENT_TURN];

        let mut reference = Conn::new(1);
        reference.append_input(&frames);
        assert_eq!(reference.dispatch(&mut Ctx::for_test(), usize::MAX), Ok(REQUESTS_PER_CLIENT_TURN + 3));

        peer.write_all(&frames).unwrap();
        assert!(!service_client(&mut client, libc::POLLIN, &mut scratch, &mut ctx));
        assert!(client.conn.has_input_work());
        assert_eq!(poll_timeout_ms(client.conn.has_input_work(), None), 0);

        // All bytes are already in userspace, so no POLLIN is needed.
        assert!(!service_client(&mut client, 0, &mut scratch, &mut ctx));
        assert!(!client.conn.has_input_work());
        assert_eq!(poll_timeout_ms(client.conn.has_input_work(), Some(12)), 12);
        let mut received = vec![0; reference.pending_output().len()];
        peer.read_exact(&mut received).unwrap();
        assert_eq!(received, reference.pending_output());
    }

    #[test]
    fn global_turn_budget_resumes_at_the_first_unserved_client() {
        let mut ctx = Ctx::for_test();
        let mut clients = Vec::new();
        let mut peers = Vec::new();
        let mut fds = Vec::new();
        let slots: Vec<_> = (0..=CLIENTS_PER_TURN).collect();
        for slot in slots.iter().copied() {
            let (mut client, peer) = pair((slot + 1) as u32);
            client.conn.append_input(&requests((slot + 1) as u32, REQUESTS_PER_CLIENT_TURN + 1));
            fds.push(libc::pollfd { fd: client.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 });
            clients.push(Some(client));
            peers.push(peer);
        }
        let mut cursor = 0;
        let mut scratch = vec![0; SOCKET_BYTES_PER_CLIENT_TURN];
        service_ready_clients(&mut clients, &slots, &fds, &mut cursor, &mut scratch, &mut ctx);
        assert_eq!(cursor, CLIENTS_PER_TURN);
        assert!(clients[..CLIENTS_PER_TURN].iter().flatten().all(|client| client.conn.tid.is_some()));
        assert!(clients[CLIENTS_PER_TURN].as_ref().unwrap().conn.tid.is_none());

        service_ready_clients(&mut clients, &slots, &fds, &mut cursor, &mut scratch, &mut ctx);
        assert_eq!(clients[CLIENTS_PER_TURN].as_ref().unwrap().conn.tid, Some((CLIENTS_PER_TURN + 1) as u32));
        // Even though all were runnable, the previous last serviced client
        // was skipped in turn two, leaving some buffered work for turn three.
        assert!(clients[CLIENTS_PER_TURN - 1].as_ref().unwrap().conn.has_input_work());
    }

    #[test]
    fn one_write_slice_cannot_drain_more_than_its_byte_budget() {
        let (mut client, mut peer) = pair(1);
        let count = SOCKET_BYTES_PER_CLIENT_TURN / crate::wire::REPLY_MAX_SIZE + 30;
        client.conn.append_input(&requests(3, count));
        assert_eq!(client.conn.dispatch(&mut Ctx::for_test(), usize::MAX), Ok(count + 1));
        let expected = client.conn.pending_output().to_vec();

        assert!(!write_client(&mut client));
        let written = expected.len() - client.conn.pending_output().len();
        assert!(written != 0 && written <= SOCKET_BYTES_PER_CLIENT_TURN);
        assert_eq!(client.conn.pending_output(), &expected[written..]);
        let mut prefix = vec![0; written];
        peer.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix, expected[..written]);
    }

    #[test]
    fn read_half_close_delivers_all_preceding_frames_before_retirement() {
        let mut ctx = Ctx::for_test();
        let (mut client, mut peer) = pair(1);
        let count = REQUESTS_PER_CLIENT_TURN + 2;
        peer.write_all(&requests(3, count)).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();

        let mut scratch = vec![0; SOCKET_BYTES_PER_CLIENT_TURN];
        assert!(!service_client(&mut client, libc::POLLIN, &mut scratch, &mut ctx));
        assert!(client.conn.has_input_work());
        assert!(service_client(&mut client, libc::POLLIN, &mut scratch, &mut ctx));
        assert!(client.read_eof);
        assert!(!client.conn.has_input_work());
        let mut replies = vec![0; crate::wire::HELLO_REPLY_LEN + count * crate::wire::REPLY_MAX_SIZE];
        peer.read_exact(&mut replies).unwrap();
    }
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
