//! Socket ingress: accept, frame, admit, hand over.
//!
//! - **Owner:** this thread owns the listener and every connection whose
//!   request frame is incomplete. The broker loop owns a connection from the
//!   moment its complete request is handed over, and owns every reply.
//! - **Boundary:** the thread reads two header fields to pick a class
//!   ([`RequestClass`]) and checks the wire frame is whole. It authenticates
//!   the peer's kernel credentials, as the old acceptor did, and decides no
//!   policy: authorization, replay admission and dispatch stay in the broker.
//! - **Lifecycle:** accept -> (incomplete: wait on readiness) -> complete ->
//!   class permit -> hand-over + wake. A connection leaves this thread exactly
//!   once, either to the broker or to a typed refusal.
//! - **Failure:** over a limit it answers `EBUSY` itself (`NotAccepted`); an
//!   incomplete frame past its deadline gets `ETIMEDOUT`; a peer that closes
//!   early is dropped silently. None of these wakes the broker.
//!
//! # Why a thread rather than polling from the broker
//! The broker used to adopt connections and re-read every partial frame on each
//! of its timer-paced passes. Readiness is now observed here with one blocking
//! wait over the listener and the incomplete connections; the broker is woken
//! only when a *complete* request exists for it. An idle control socket costs
//! no wakeups, a half-sent frame costs none either, and a flood is refused
//! before it can occupy the loop that also serves the session endpoint.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use rustos_svc_runtime::admission::Permit;

use crate::classes::{ClassLimits, RequestClass, ACCEPT_LIMIT, READY_QUEUE_CAPACITY};
use crate::socket::{
    accept_runtime_client, read_request_progress, write_runtime_error, PendingRuntimeClient,
    RequestReadProgress,
};
use crate::wake::Wake;

const LISTENER_TOKEN: u64 = 0;
/// Connections accepted per readiness report, so a connect flood cannot hold
/// this thread away from the connections that are already half-read.
const ACCEPT_BATCH: usize = 16;
const EVENT_BATCH: usize = 16;
/// Pause after a failed accept or wait, so a persistent fault cannot spin.
// timing(backoff): spacing after a failed accept or epoll wait so a persistent fault cannot spin
const FAULT_BACKOFF: Duration = Duration::from_millis(100);

struct Incoming {
    client: PendingRuntimeClient,
    /// Held while the frame is incomplete; released when it is handed over,
    /// refused, expired or abandoned.
    _accept: Permit<'static>,
}

/// Round the *remaining* finite budget up to epoll's millisecond unit.
/// A retry never starts a new timeout, and an elapsed deadline polls once.
fn wait_budget_ms(timeout: Option<Duration>, elapsed: Duration) -> i32 {
    timeout.map_or(-1, |budget| {
        let remaining = budget.saturating_sub(elapsed);
        i32::try_from(remaining.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
    })
}

struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    fn new() -> std::io::Result<Self> {
        // SAFETY: `epoll_create1` takes only a flag word and returns a fresh fd.
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor with no other owner.
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    fn ctl(&self, op: i32, fd: i32, token: u64) -> std::io::Result<()> {
        let mut event = libc::epoll_event { events: libc::EPOLLIN as u32, u64: token };
        // SAFETY: both descriptors are live and `event` is a local the kernel
        // only reads for ADD; DEL ignores it.
        let result = unsafe { libc::epoll_ctl(self.fd.as_raw_fd(), op, fd, &mut event) };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn add(&self, fd: i32, token: u64) -> std::io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, fd, token)
    }

    fn remove(&self, fd: i32) {
        let _ = self.ctl(libc::EPOLL_CTL_DEL, fd, 0);
    }

    /// Blocks until a registered descriptor is ready or `timeout` passes.
    /// `None` waits for readiness alone: with nothing incomplete there is no
    /// deadline to keep.
    fn wait(
        &self,
        events: &mut [libc::epoll_event],
        timeout: Option<Duration>,
    ) -> std::io::Result<usize> {
        let started = timeout.map(|_| Instant::now());
        loop {
            let elapsed = started.map_or(Duration::ZERO, |start| start.elapsed());
            let timeout_ms = wait_budget_ms(timeout, elapsed);
            // SAFETY: `events` is a live buffer of exactly `len` entries.
            let ready = unsafe {
                libc::epoll_wait(
                    self.fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    timeout_ms,
                )
            };
            if ready >= 0 {
                return Ok(ready as usize);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
            // Repeated signals must not postpone the incomplete-frame expiry
            // sweep. With an elapsed finite deadline, return to the owner.
            if timeout_ms == 0 || timeout.is_some_and(|budget| {
                started.is_some_and(|start| start.elapsed() >= budget)
            }) {
                return Ok(0);
            }
        }
    }
}

struct Ingress {
    listener: UnixListener,
    epoll: Epoll,
    incoming: HashMap<u64, Incoming>,
    next_token: u64,
    ready: SyncSender<PendingRuntimeClient>,
    wake: Wake,
    limits: &'static ClassLimits,
    request_timeout: Duration,
    broker_gone: bool,
}

/// Starts the ingress thread and returns the receiving end of its hand-over.
///
/// The queue is sized to the sum of the class limits and every entry holds a
/// permit, so the channel itself can never be what refuses a request.
pub(crate) fn start(
    listener: UnixListener,
    limits: &'static ClassLimits,
    wake: Wake,
    request_timeout: Duration,
) -> Result<Receiver<PendingRuntimeClient>, i32> {
    listener
        .set_nonblocking(true)
        .map_err(|err| err.raw_os_error().unwrap_or(libc::EIO))?;
    let epoll = Epoll::new().map_err(|err| err.raw_os_error().unwrap_or(libc::EIO))?;
    epoll
        .add(listener.as_raw_fd(), LISTENER_TOKEN)
        .map_err(|err| err.raw_os_error().unwrap_or(libc::EIO))?;
    let mut incoming = HashMap::new();
    incoming.try_reserve(ACCEPT_LIMIT as usize).map_err(|_| libc::ENOMEM)?;
    let (ready, receiver) = mpsc::sync_channel(READY_QUEUE_CAPACITY);
    let mut ingress = Ingress {
        listener,
        epoll,
        incoming,
        next_token: LISTENER_TOKEN + 1,
        ready,
        wake,
        limits,
        request_timeout,
        broker_gone: false,
    };
    std::thread::Builder::new()
        .name(String::from("runtimed-ingress"))
        .spawn(move || ingress.run())
        .map_err(|err| err.raw_os_error().unwrap_or(libc::EAGAIN))?;
    Ok(receiver)
}

impl Ingress {
    fn run(&mut self) {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENT_BATCH];
        loop {
            let timeout = self.earliest_deadline().map(|deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            let ready = match self.epoll.wait(&mut events, timeout) {
                Ok(ready) => ready,
                Err(err) => {
                    observability_client::error!(
                        "runtimed",
                        service,
                        "ingress wait failed: errno={}",
                        crate::util::io_errno(err)
                    );
                    // timing(backoff): the wait is epoll-driven; this only spaces retries after a failed wait syscall so a persistent fault cannot spin
                    std::thread::sleep(FAULT_BACKOFF);
                    continue;
                }
            };
            // The event array is local, independent of the incoming table.
            // Read packed tokens by value without allocating a second batch.
            for event in &events[..ready] {
                let token = event.u64;
                if token == LISTENER_TOKEN {
                    self.accept_batch();
                } else {
                    self.advance(token);
                }
            }
            self.expire(Instant::now());
            if self.broker_gone {
                // The hand-over's receiver was dropped: the broker has ended
                // and there is nobody left to serve.
                return;
            }
        }
    }

    fn earliest_deadline(&self) -> Option<Instant> {
        self.incoming.values().map(|incoming| incoming.client.deadline).min()
    }

    fn accept_batch(&mut self) {
        for _ in 0..ACCEPT_BATCH {
            match accept_runtime_client(&self.listener) {
                Ok((stream, peer)) => {
                    let accepted_at = Instant::now();
                    let Some(accept) = self.limits.accept.try_acquire() else {
                        // Over the connection budget: answer cheaply and let
                        // the descriptor go. The caller retries inside its own
                        // deadline.
                        let mut stream = stream;
                        write_runtime_error(&mut stream, libc::EBUSY);
                        continue;
                    };
                    let token = self.next_token;
                    let Some(next_token) = token.checked_add(1) else {
                        // Stale epoll events must never name a new connection.
                        let mut stream = stream;
                        write_runtime_error(&mut stream, libc::EOVERFLOW);
                        continue;
                    };
                    self.next_token = next_token;
                    if let Err(error) = self.epoll.add(stream.as_raw_fd(), token) {
                        let mut stream = stream;
                        write_runtime_error(&mut stream, error.raw_os_error().unwrap_or(libc::EIO));
                        continue;
                    }
                    self.incoming.insert(
                        token,
                        Incoming {
                            client: PendingRuntimeClient {
                                stream,
                                peer,
                                request: Default::default(),
                                bytes_read: 0,
                                // The request clock starts when the peer
                                // connected, not when it was first read.
                                deadline: accepted_at + self.request_timeout,
                                permit: None,
                            },
                            _accept: accept,
                        },
                    );
                    // Bytes may already be queued behind the connect.
                    self.advance(token);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => return,
                // A signal is not an accept failure; the batch still bounds
                // retries and we need not stall already-accepted clients.
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    observability_client::error!(
                        "runtimed",
                        service,
                        "accept failed: errno={}",
                        crate::util::io_errno(err)
                    );
                    // timing(backoff): spaces retries after a failed accept so a persistent fault cannot spin; readiness itself is epoll-driven
                    std::thread::sleep(FAULT_BACKOFF);
                    return;
                }
            }
        }
    }

    /// Reads what is available on one connection and hands it over when whole.
    fn advance(&mut self, token: u64) {
        let Some(mut incoming) = self.incoming.remove(&token) else {
            return;
        };
        match read_request_progress(&mut incoming.client) {
            Ok(RequestReadProgress::Pending) => {
                self.incoming.insert(token, incoming);
            }
            Ok(RequestReadProgress::Complete) => {
                self.epoll.remove(incoming.client.stream.as_raw_fd());
                self.hand_over(incoming.client);
            }
            Err(libc::EPIPE) => {
                // The peer closed before finishing; nobody is left to answer.
                self.epoll.remove(incoming.client.stream.as_raw_fd());
            }
            Err(err) => {
                self.epoll.remove(incoming.client.stream.as_raw_fd());
                write_runtime_error(&mut incoming.client.stream, err);
            }
        }
    }

    fn hand_over(&mut self, mut client: PendingRuntimeClient) {
        let class = RequestClass::of(client.request.op, client.request.flags);
        let Some(permit) = self.limits.queue(class).try_acquire() else {
            write_runtime_error(&mut client.stream, libc::EBUSY);
            return;
        };
        client.permit = Some(permit);
        match self.ready.try_send(client) {
            Ok(()) => self.wake.notify(),
            Err(TrySendError::Full(mut client)) => {
                // Unreachable while the queue is sized to the limits; refusing
                // is still the only honest answer if it ever is reached.
                client.permit = None;
                write_runtime_error(&mut client.stream, libc::EBUSY);
            }
            Err(TrySendError::Disconnected(_)) => self.broker_gone = true,
        }
    }

    fn expire(&mut self, now: Instant) {
        let epoll = &self.epoll;
        // Retire the expired connection and its accept permit in one pass.
        // In particular, an expiry sweep never needs a fresh allocation.
        self.incoming.retain(|_, incoming| {
            if now < incoming.client.deadline {
                return true;
            }
            epoll.remove(incoming.client.stream.as_raw_fd());
            write_runtime_error(&mut incoming.client.stream, libc::ETIMEDOUT);
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    use super::*;
    use crate::classes::{
        ClassLimits, ACCEPT_LIMIT, LAUNCH_QUEUE_LIMIT, QUERY_QUEUE_LIMIT,
    };
    use crate::{
        RuntimeRequest, RuntimeResponse, OP_NOTIFY_READY, OP_REQUEST_LAUNCH_PATH,
        OP_REQUEST_TERMINATE,
    };

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn epoll_retries_keep_the_original_deadline_and_round_up_only_fractional_ms() {
        let budget = Some(Duration::from_millis(10));
        assert_eq!(wait_budget_ms(budget, Duration::ZERO), 10);
        assert_eq!(wait_budget_ms(budget, Duration::from_micros(1)), 10);
        assert_eq!(wait_budget_ms(budget, Duration::from_micros(9_001)), 1);
        assert_eq!(wait_budget_ms(budget, Duration::from_millis(10)), 0);
        assert_eq!(wait_budget_ms(budget, Duration::from_secs(20)), 0);
        assert_eq!(wait_budget_ms(None, Duration::from_secs(20)), -1);
        assert_eq!(wait_budget_ms(Some(Duration::MAX), Duration::ZERO), i32::MAX);
    }

    struct Harness {
        path: std::path::PathBuf,
        limits: &'static ClassLimits,
        wake: Wake,
        ready: Receiver<PendingRuntimeClient>,
    }

    impl Harness {
        /// The hand-over queues the request first and notifies second, so a
        /// receiver can hold the request before the wake is counted: wait for
        /// the counted wake instead of sampling it right after `recv`.
        fn wait_for_wakes(&self, count: u64) -> u64 {
            let deadline = std::time::Instant::now() + WAIT;
            while self.wake.notifications() < count && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
            self.wake.notifications()
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn harness(name: &str, request_timeout: Duration) -> Harness {
        let path = std::env::temp_dir().join(format!("rtd-ingress-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind");
        let limits: &'static ClassLimits = Box::leak(Box::new(ClassLimits::new()));
        let wake = Wake::detached();
        let ready = start(listener, limits, wake.clone(), request_timeout).expect("ingress starts");
        Harness { path, limits, wake, ready }
    }

    fn request(op: u16) -> RuntimeRequest {
        RuntimeRequest { op, ..RuntimeRequest::default() }
    }

    fn send(path: &std::path::Path, request: &RuntimeRequest) -> UnixStream {
        let mut stream = UnixStream::connect(path).expect("connect");
        stream.write_all(crate::util::as_bytes(request)).expect("request");
        stream
    }

    fn status(stream: &mut UnixStream) -> i32 {
        stream.set_read_timeout(Some(WAIT)).expect("timeout");
        let mut response = RuntimeResponse::default();
        stream
            .read_exact(crate::util::as_bytes_mut(&mut response))
            .expect("refusal frame");
        response.status
    }

    #[test]
    fn a_complete_request_is_handed_over_with_its_class_slot_and_one_wake() {
        let h = harness("whole", WAIT);
        let sent = request(OP_NOTIFY_READY);
        let _client = send(&h.path, &sent);
        let delivered = h.ready.recv_timeout(WAIT).expect("handed over");
        assert_eq!(delivered.request.op, OP_NOTIFY_READY);
        assert_eq!(delivered.peer.pid, std::process::id() as i32, "kernel credentials");
        assert!(delivered.permit.is_some());
        assert_eq!(
            h.limits.queue(RequestClass::Query).in_flight(),
            1,
            "the slot is held until the broker finishes with the request"
        );
        assert_eq!(h.wait_for_wakes(1), 1, "one wake per hand-over, after the queue holds it");
        drop(delivered);
        assert_eq!(h.limits.queue(RequestClass::Query).in_flight(), 0);
        assert_eq!(h.limits.accept.in_flight(), 0, "framing slot released at hand-over");
    }

    #[test]
    fn a_partial_frame_costs_the_broker_nothing_until_it_completes() {
        let h = harness("partial", WAIT);
        let sent = request(OP_NOTIFY_READY);
        let bytes = crate::util::as_bytes(&sent);
        let mut stream = UnixStream::connect(&h.path).expect("connect");
        stream.write_all(&bytes[..bytes.len() / 2]).expect("first half");
        assert!(h.ready.recv_timeout(Duration::from_millis(150)).is_err());
        assert_eq!(h.wake.notifications(), 0, "an incomplete frame never wakes the broker");
        assert_eq!(h.limits.accept.in_flight(), 1, "but it does hold an accept slot");
        stream.write_all(&bytes[bytes.len() / 2..]).expect("second half");
        let delivered = h.ready.recv_timeout(WAIT).expect("handed over once whole");
        assert_eq!(delivered.request.op, OP_NOTIFY_READY);
        assert_eq!(h.wait_for_wakes(1), 1);
    }

    #[test]
    fn a_full_launch_class_is_refused_busy_without_waking_and_queries_still_pass() {
        let h = harness("class", WAIT);
        let held: Vec<_> = (0..LAUNCH_QUEUE_LIMIT)
            .map(|_| h.limits.queue(RequestClass::Launch).try_acquire().expect("slot"))
            .collect();

        let mut refused = send(&h.path, &request(OP_REQUEST_LAUNCH_PATH));
        assert_eq!(status(&mut refused), -libc::EBUSY, "typed cheap refusal");
        assert!(h.ready.try_recv().is_err(), "a refused request never reaches the broker");
        assert_eq!(h.wake.notifications(), 0, "and never wakes it");

        // A terminate has its own class, and a replay query of the launch
        // draws on the SHORT class: neither is displaced by the full one.
        let _terminate = send(&h.path, &request(OP_REQUEST_TERMINATE));
        let mut query = request(OP_REQUEST_LAUNCH_PATH);
        query.flags = runtime_control::protocol::REQUEST_FLAG_QUERY;
        let _query = send(&h.path, &query);
        let first = h.ready.recv_timeout(WAIT).expect("terminate delivered");
        let second = h.ready.recv_timeout(WAIT).expect("query delivered");
        let mut ops = [first.request.op, second.request.op];
        ops.sort_unstable();
        assert_eq!(ops, [OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE]);

        drop(held);
        let _again = send(&h.path, &request(OP_REQUEST_LAUNCH_PATH));
        let delivered = h.ready.recv_timeout(WAIT).expect("admitted once a slot frees");
        assert_eq!(delivered.request.op, OP_REQUEST_LAUNCH_PATH);
    }

    #[test]
    fn the_query_class_limit_is_its_own_ceiling() {
        let h = harness("query", WAIT);
        let _held: Vec<_> = (0..QUERY_QUEUE_LIMIT)
            .map(|_| h.limits.queue(RequestClass::Query).try_acquire().expect("slot"))
            .collect();
        let mut refused = send(&h.path, &request(OP_NOTIFY_READY));
        assert_eq!(status(&mut refused), -libc::EBUSY);
        assert_eq!(h.wake.notifications(), 0);
    }

    #[test]
    fn connections_beyond_the_accept_limit_are_refused_busy() {
        let h = harness("accept", WAIT);
        let _held: Vec<_> = (0..ACCEPT_LIMIT)
            .map(|_| h.limits.accept.try_acquire().expect("slot"))
            .collect();
        let mut stream = UnixStream::connect(&h.path).expect("connect");
        assert_eq!(status(&mut stream), -libc::EBUSY);
        assert!(h.ready.try_recv().is_err());
        assert_eq!(h.wake.notifications(), 0);
    }

    #[test]
    fn a_stalled_frame_gets_etimedout_at_its_deadline_and_frees_its_slot() {
        let h = harness("stall", Duration::from_millis(120));
        let sent = request(OP_NOTIFY_READY);
        let mut stream = UnixStream::connect(&h.path).expect("connect");
        stream
            .write_all(&crate::util::as_bytes(&sent)[..4])
            .expect("a few bytes, never the rest");
        assert_eq!(status(&mut stream), -libc::ETIMEDOUT);
        assert!(h.ready.try_recv().is_err());
        assert_eq!(h.wake.notifications(), 0);
        let deadline = Instant::now() + WAIT;
        while h.limits.accept.in_flight() != 0 {
            assert!(Instant::now() < deadline, "the accept slot was never released");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_peer_that_closes_early_is_dropped_silently() {
        let h = harness("closed", WAIT);
        let sent = request(OP_NOTIFY_READY);
        let mut stream = UnixStream::connect(&h.path).expect("connect");
        stream.write_all(&crate::util::as_bytes(&sent)[..4]).expect("partial");
        drop(stream);
        let deadline = Instant::now() + WAIT;
        while h.limits.accept.in_flight() != 0 {
            assert!(Instant::now() < deadline, "the accept slot was never released");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(h.ready.try_recv().is_err());
        assert_eq!(h.wake.notifications(), 0);
    }
}
