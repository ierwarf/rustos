//! App DMA-BUF allocation policy. The kernel broker owns aperture custody and
//! DVM export; this module owns who may allocate what, bounded in size, and
//! drives the broker's timeout, cancellation and reaping. It never selects an
//! aperture offset and never trusts a client-supplied identity.
use std::mem::size_of;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use rustos_user_abi::syscall::{
    APP_BUFFER_BROKER_BEGIN, APP_BUFFER_BROKER_CANCEL, APP_BUFFER_BROKER_REAP,
    APP_BUFFER_BROKER_TAKE, APP_BUFFER_BROKER_TEARDOWN_EPOCH, APP_BUFFER_BROKER_WAIT,
    APP_BUFFER_BROKER_WAIT_RETIRE, APP_BUFFER_BROKER_WAIT_TEARDOWN, APP_BUFFER_IPC_ALLOCATE, APP_BUFFER_IPC_VERSION,
    APP_BUFFER_MAX_BYTES, DevmgrdAppBufferRequest, DevmgrdAppBufferResponse,
    IpcReplyWithHandlesArgs, RustosAppBufferBrokerArgs, SYS_RUSTOS_APP_BUFFER_BROKER,
    SYS_RUSTOS_IPC_REPLY, SYS_RUSTOS_IPC_REPLY_WITH_HANDLES,
};

const FORMAT_XRGB8888: u32 = 0x3432_5258;
const FORMAT_ARGB8888: u32 = 0x3432_5241;
const MAX_DIMENSION: u32 = 8192;
const BROKER_TIMEOUT_MS: u32 = 500;
/// The broker deadline plus time to drive its retirement before giving up.
const WORKER_BUDGET: Duration = Duration::from_millis(2500);
/// Retry cadence while a retirement or scrub keeps failing (provider outage,
/// aperture unavailable). Idle with nothing pending never uses it.
// timing(backoff): only armed after a REAP that failed or exhausted its budget; a quiescent worker parks on
// requests and kernel teardown events.
const RETRY_BACKOFF: Duration = Duration::from_millis(250);
const QUEUE: usize = 4;

pub(crate) struct Work {
    pub(crate) reply_cap: u64,
    pub(crate) request: DevmgrdAppBufferRequest,
}

/// Request queue plus the "reap now" edge. The worker parks here without a
/// timer: a request or a kernel teardown event (published by the watcher) ends
/// the wait.
struct Shared {
    inner: Mutex<Inner>,
    wake: Condvar,
    watcher_alive: AtomicBool,
}

#[derive(Default)]
struct Inner {
    queue: VecDeque<Work>,
    reap: bool,
    closed: bool,
}

enum Step {
    Work(Work),
    Reap,
    Closed,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    fn request_reap(&self) {
        self.lock().reap = true;
        self.wake.notify_one();
    }
    /// Blocks for the next step. With `retry` set (a retirement is stuck on an
    /// error) the park is bounded by `RETRY_BACKOFF` and a timeout yields a reap.
    fn next(&self, retry: bool) -> Step {
        let mut inner = self.lock();
        loop {
            if let Some(work) = inner.queue.pop_front() {
                return Step::Work(work);
            }
            if std::mem::take(&mut inner.reap) {
                return Step::Reap;
            }
            if inner.closed {
                return Step::Closed;
            }
            inner = if retry {
                let (guard, timeout) = self
                    .wake
                    .wait_timeout(inner, RETRY_BACKOFF)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if timeout.timed_out() {
                    let mut guard = guard;
                    guard.reap = true;
                    guard
                } else {
                    guard
                }
            } else {
                self.wake.wait(inner).unwrap_or_else(|poisoned| poisoned.into_inner())
            };
        }
    }
}

pub(crate) struct Worker {
    shared: Arc<Shared>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.wake.notify_one();
    }
}

pub(crate) fn start() -> Result<Worker, i32> {
    let shared = Arc::new(Shared {
        inner: Mutex::new(Inner::default()),
        wake: Condvar::new(),
        watcher_alive: AtomicBool::new(false),
    });
    let worker = shared.clone();
    thread::Builder::new()
        .name("devmgrd-appbuf".into())
        .spawn(move || run(worker))
        .map_err(|err| err.raw_os_error().unwrap_or(libc::EAGAIN))?;
    Ok(Worker { shared })
}

impl Worker {
    /// Returns the reply capability when the bounded queue is saturated.
    pub(crate) fn try_send(&self, work: Work) -> Result<(), u64> {
        {
            let mut inner = self.shared.lock();
            if inner.closed || inner.queue.len() >= QUEUE {
                return Err(work.reply_cap);
            }
            inner.queue.push_back(work);
        }
        self.shared.wake.notify_one();
        Ok(())
    }
}

/// Pure policy: every field is untrusted. The kernel stamped pid/tid; the
/// caller additionally proves they equal the IPC sender.
pub(crate) fn validate(request: &DevmgrdAppBufferRequest) -> Result<(), i32> {
    if request.version != APP_BUFFER_IPC_VERSION
        || request.op != APP_BUFFER_IPC_ALLOCATE
        || request.reserved != [0; 2]
        || request.pid == 0
    {
        return Err(libc::EINVAL);
    }
    if request.width == 0
        || request.height == 0
        || request.width > MAX_DIMENSION
        || request.height > MAX_DIMENSION
        || !matches!(request.format, FORMAT_XRGB8888 | FORMAT_ARGB8888)
        || request.stride % 4 != 0
        || u64::from(request.stride) < u64::from(request.width) * 4
    {
        return Err(libc::EINVAL);
    }
    let bytes = u64::from(request.stride) * u64::from(request.height);
    if bytes > APP_BUFFER_MAX_BYTES {
        return Err(libc::EFBIG);
    }
    Ok(())
}

/// Returns a non-negative result or `-errno`.
fn broker(args: &mut RustosAppBufferBrokerArgs) -> i64 {
    // SAFETY: `args` is a live, correctly laid out RustOS ABI structure.
    let result = unsafe {
        libc::syscall(SYS_RUSTOS_APP_BUFFER_BROKER as libc::c_long, args as *mut RustosAppBufferBrokerArgs as u64)
    } as i64;
    if result == -1 {
        let errno = std::io::Error::last_os_error().raw_os_error().filter(|e| *e > 0).unwrap_or(libc::EIO);
        -i64::from(errno)
    } else {
        result
    }
}

fn allocate(request: &DevmgrdAppBufferRequest) -> Result<u64, i32> {
    allocate_with(request, broker)
}

fn allocate_with(request: &DevmgrdAppBufferRequest, mut broker: impl FnMut(&mut RustosAppBufferBrokerArgs) -> i64) -> Result<u64, i32> {
    let mut begin = RustosAppBufferBrokerArgs {
        op: APP_BUFFER_BROKER_BEGIN,
        timeout_ms: BROKER_TIMEOUT_MS,
        width: request.width,
        height: request.height,
        stride: request.stride,
        format: request.format,
        sequence: 0,
    };
    let sequence = broker(&mut begin);
    if sequence < 0 {
        return Err((-sequence) as i32);
    }
    let started = Instant::now();
    loop {
        let mut take = RustosAppBufferBrokerArgs {
            op: APP_BUFFER_BROKER_TAKE,
            sequence: sequence as u64,
            ..RustosAppBufferBrokerArgs::default()
        };
        let result = broker(&mut take);
        if result >= 0 {
            return Ok(result as u64);
        }
        let mut errno = (-result) as i32;
        if errno == libc::EAGAIN {
            let remaining = WORKER_BUDGET.saturating_sub(started.elapsed());
            if !remaining.is_zero() {
                let mut wait = RustosAppBufferBrokerArgs {
                    op: APP_BUFFER_BROKER_WAIT,
                    sequence: sequence as u64,
                    timeout_ms: remaining.as_millis().max(1).min(2500) as u32,
                    ..Default::default()
                };
                let waited = broker(&mut wait);
                if waited >= 0 { continue; }
                errno = (-waited) as i32;
            }
        }
        if needs_cancel(errno) {
            // Any unsuccessful TAKE can leave the original transaction in
            // custody (including ENODEV during a provider outage). Mark it
            // abandoned before returning, so a later REAP cannot commit an fd
            // that no allocation caller is left to receive.
            let mut cancel = RustosAppBufferBrokerArgs {
                op: APP_BUFFER_BROKER_CANCEL,
                sequence: sequence as u64,
                ..RustosAppBufferBrokerArgs::default()
            };
            let _ = broker(&mut cancel);
        }
        // ECANCELED: the broker finished retiring a timed-out allocation.
        return Err(match errno {
            libc::ECANCELED | libc::EAGAIN | libc::ETIMEDOUT => libc::ETIMEDOUT,
            other => other,
        });
    }
}

fn needs_cancel(errno: i32) -> bool {
    errno != libc::ECANCELED
}

fn reap_with(broker: &mut impl FnMut(&mut RustosAppBufferBrokerArgs) -> i64) -> i64 {
    let mut args = RustosAppBufferBrokerArgs { op: APP_BUFFER_BROKER_REAP, ..Default::default() };
    broker(&mut args)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Drained {
    Quiescent,
    /// Retirement or scrub did not finish within the budget or failed; the
    /// custody is intact and must be retried.
    Stuck,
}

fn drain(budget: Duration) -> Drained {
    drain_with(budget, &mut broker)
}

/// Drives retirement and scrubbing until quiescent, bounded by `budget`. REAP
/// returns `EAGAIN` while a provider revoke is in flight; the next step is the
/// kernel's exact wait for that response, never a sleep.
fn drain_with(budget: Duration, broker: &mut impl FnMut(&mut RustosAppBufferBrokerArgs) -> i64) -> Drained {
    let started = Instant::now();
    loop {
        let result = reap_with(broker);
        if result >= 0 {
            return Drained::Quiescent;
        }
        if result != -i64::from(libc::EAGAIN) {
            return Drained::Stuck;
        }
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Drained::Stuck;
        }
        let mut wait = RustosAppBufferBrokerArgs {
            op: APP_BUFFER_BROKER_WAIT_RETIRE,
            timeout_ms: remaining.as_millis().clamp(1, 2500) as u32,
            ..Default::default()
        };
        // ETIMEDOUT: the bound lapsed; the budget check above ends the drain.
        // Any other refusal means the kernel will not park for us.
        let waited = broker(&mut wait);
        if waited < 0 && waited != -i64::from(libc::ETIMEDOUT) {
            return Drained::Stuck;
        }
    }
}

fn reply(work: &Work, status: i32, fd: Option<u64>) {
    let response = DevmgrdAppBufferResponse { version: APP_BUFFER_IPC_VERSION, status };
    match fd {
        None => {
            crate::syscall3(
                SYS_RUSTOS_IPC_REPLY,
                work.reply_cap,
                (&response as *const DevmgrdAppBufferResponse) as u64,
                size_of::<DevmgrdAppBufferResponse>() as u64,
            );
        }
        Some(fd) => {
            let args = IpcReplyWithHandlesArgs {
                reply_cap: work.reply_cap,
                response_ptr: (&response as *const DevmgrdAppBufferResponse) as u64,
                response_len: size_of::<DevmgrdAppBufferResponse>() as u64,
                send_fds_ptr: (&fd as *const u64) as u64,
                send_fd_count: 1,
                reserved0: 0,
                reserved1: 0,
            };
            crate::syscall1(
                SYS_RUSTOS_IPC_REPLY_WITH_HANDLES,
                (&args as *const IpcReplyWithHandlesArgs) as u64,
            );
            // SAFETY: the sender-side fd is still owned here; the transfer
            // duplicated authority. Closing it drops devmgrd's reference so the
            // buffer becomes reclaimable once the client and mappings are gone.
            unsafe { libc::close(fd as libc::c_int) };
        }
    }
}

/// Kernel teardown watcher: converts "a capability, descriptor or mapping
/// reference to an app buffer was released" into a reap request. The epoch is
/// read before the request is queued, so a release between the read and the
/// park ends the park at once and a release before it is covered by the reap
/// that the request triggers. Exits on any kernel refusal (not the live owner,
/// another waiter); the worker restarts it on the next request.
fn watch_teardown(shared: Arc<Shared>) {
    watch_teardown_with(&shared, &mut broker);
    shared.watcher_alive.store(false, Ordering::Release);
}

fn watch_teardown_with(shared: &Shared, broker: &mut impl FnMut(&mut RustosAppBufferBrokerArgs) -> i64) {
    loop {
        let mut epoch = RustosAppBufferBrokerArgs { op: APP_BUFFER_BROKER_TEARDOWN_EPOCH, ..Default::default() };
        let token = broker(&mut epoch);
        if token < 0 {
            return;
        }
        shared.request_reap();
        let mut wait = RustosAppBufferBrokerArgs {
            op: APP_BUFFER_BROKER_WAIT_TEARDOWN,
            sequence: token as u64,
            timeout_ms: 0,
            ..Default::default()
        };
        if broker(&mut wait) < 0 {
            return;
        }
    }
}

/// Starts the watcher on the first request after the endpoint is live (the
/// kernel refuses it for a non-owner) and again after it exited. `false` means
/// no teardown edge can be observed, so the caller must refuse the request.
fn ensure_watcher(shared: &Arc<Shared>) -> bool {
    if shared.watcher_alive.swap(true, Ordering::AcqRel) {
        return true;
    }
    let watcher = shared.clone();
    let spawned = thread::Builder::new().name("devmgrd-appbuf-td".into()).spawn(move || watch_teardown(watcher));
    if spawned.is_err() {
        shared.watcher_alive.store(false, Ordering::Release);
    }
    spawned.is_ok()
}

fn run(shared: Arc<Shared>) {
    let mut retry = Drained::Quiescent;
    loop {
        match shared.next(retry == Drained::Stuck) {
            Step::Closed => return,
            Step::Reap => retry = drain(WORKER_BUDGET),
            Step::Work(work) => {
                if let Err(errno) = validate(&work.request) {
                    reply(&work, errno, None);
                    continue;
                }
                if !ensure_watcher(&shared) {
                    reply(&work, libc::EAGAIN, None);
                    continue;
                }
                // Settle earlier retirements first so exhaustion reflects reuse.
                let settled = drain(Duration::from_millis(50));
                match allocate(&work.request) {
                    Ok(fd) => {
                        reply(&work, 0, Some(fd));
                        retry = settled;
                    }
                    Err(errno) => {
                        reply(&work, errno, None);
                        retry = drain(WORKER_BUDGET);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ok() -> DevmgrdAppBufferRequest {
        DevmgrdAppBufferRequest {
            version: APP_BUFFER_IPC_VERSION,
            op: APP_BUFFER_IPC_ALLOCATE,
            pid: 7,
            tid: 8,
            width: 64,
            height: 32,
            stride: 256,
            format: FORMAT_XRGB8888,
            reserved: [0; 2],
        }
    }
    #[test]
    fn allocation_waits_for_exact_sequence_then_takes() {
        let mut ops = Vec::new();
        let result = allocate_with(&ok(), |args| {
            ops.push((args.op, args.sequence));
            match ops.len() {
                1 => 42,
                2 => -(libc::EAGAIN as i64),
                3 => { assert!((1..=2500).contains(&args.timeout_ms)); 0 },
                4 => 9,
                _ => panic!("unexpected broker call"),
            }
        });
        assert_eq!(result, Ok(9));
        assert_eq!(ops, [(APP_BUFFER_BROKER_BEGIN, 0), (APP_BUFFER_BROKER_TAKE, 42),
            (APP_BUFFER_BROKER_WAIT, 42), (APP_BUFFER_BROKER_TAKE, 42)]);
    }
    #[test]
    fn wait_failure_cancels_original_sequence() {
        let mut ops = Vec::new();
        let result = allocate_with(&ok(), |args| {
            ops.push((args.op, args.sequence));
            match ops.len() {
                1 => 42, 2 => -(libc::EAGAIN as i64),
                3 => -(libc::ENODEV as i64), 4 => 0, _ => panic!("unexpected call"),
            }
        });
        assert_eq!(result, Err(libc::ENODEV));
        assert_eq!(ops.last(), Some(&(APP_BUFFER_BROKER_CANCEL, 42)));
    }
    fn args_op(args: &RustosAppBufferBrokerArgs) -> u32 { args.op }
    fn shared() -> Arc<Shared> {
        Arc::new(Shared { inner: Mutex::new(Inner::default()), wake: Condvar::new(), watcher_alive: AtomicBool::new(false) })
    }
    fn work(cap: u64) -> Work { Work { reply_cap: cap, request: ok() } }
    #[test]
    fn drain_waits_for_the_provider_response_instead_of_sleeping() {
        let mut ops = Vec::new();
        let outcome = drain_with(Duration::from_secs(2), &mut |args| {
            ops.push((args_op(args), args.sequence));
            match ops.len() {
                1 => -(libc::EAGAIN as i64),
                2 => { assert!((1..=2500).contains(&args.timeout_ms)); 0 }
                3 => 0,
                _ => panic!("unexpected broker call"),
            }
        });
        assert_eq!(outcome, Drained::Quiescent);
        assert_eq!(ops, [(APP_BUFFER_BROKER_REAP, 0), (APP_BUFFER_BROKER_WAIT_RETIRE, 0), (APP_BUFFER_BROKER_REAP, 0)]);
    }
    #[test]
    fn drain_stops_on_refusal_error_or_exhausted_budget() {
        let eagain = -(libc::EAGAIN as i64);
        // The kernel refusing to park must not turn into a spin.
        let mut calls = 0;
        assert_eq!(drain_with(Duration::from_secs(2), &mut |_| { calls += 1; if calls == 1 { eagain } else { -(libc::EBUSY as i64) } }), Drained::Stuck);
        assert_eq!(calls, 2);
        // A REAP failure is not re-driven in a loop.
        let mut calls = 0;
        assert_eq!(drain_with(Duration::from_secs(2), &mut |_| { calls += 1; -(libc::ENODEV as i64) }), Drained::Stuck);
        assert_eq!(calls, 1);
        // No budget left: report stuck without issuing a wait.
        let mut ops = Vec::new();
        assert_eq!(drain_with(Duration::ZERO, &mut |a| { ops.push(args_op(a)); eagain }), Drained::Stuck);
        assert_eq!(ops, [APP_BUFFER_BROKER_REAP]);
        // A lapsed bound is not an error by itself; the budget decides.
        let mut calls = 0;
        assert_eq!(drain_with(Duration::from_secs(2), &mut |_| { calls += 1; match calls { 1 | 3 => eagain, 2 => -(libc::ETIMEDOUT as i64), _ => 0 } }), Drained::Quiescent);
    }
    #[test]
    fn watcher_reads_the_epoch_before_requesting_a_reap_and_parks_on_that_token() {
        let shared = shared();
        let mut ops = Vec::new();
        watch_teardown_with(&shared, &mut |args| {
            ops.push((args_op(args), args.sequence, args.timeout_ms));
            match ops.len() {
                1 => 7,
                2 => { assert!(shared.lock().reap, "reap is requested after the snapshot, before parking"); shared.lock().reap = false; 0 }
                3 => 8,
                4 => -(libc::EPERM as i64),
                _ => panic!("watcher kept going after a refusal"),
            }
        });
        assert_eq!(ops, [
            (APP_BUFFER_BROKER_TEARDOWN_EPOCH, 0, 0), (APP_BUFFER_BROKER_WAIT_TEARDOWN, 7, 0),
            (APP_BUFFER_BROKER_TEARDOWN_EPOCH, 0, 0), (APP_BUFFER_BROKER_WAIT_TEARDOWN, 8, 0)]);
        assert!(shared.lock().reap, "the second epoch change requested another reap");
    }
    #[test]
    fn a_reap_request_before_the_worker_parks_is_not_lost() {
        let shared = shared();
        shared.request_reap();
        assert!(matches!(shared.next(false), Step::Reap));
        assert!(!shared.lock().reap, "the request is consumed once");
    }
    #[test]
    fn idle_worker_parks_until_a_teardown_or_a_request_without_a_timer() {
        let shared = shared();
        let waiter = { let s = shared.clone(); thread::spawn(move || matches!(s.next(false), Step::Reap)) };
        thread::sleep(Duration::from_millis(400)); // longer than the old 250 ms idle timer
        assert!(!waiter.is_finished(), "an idle worker must not wake on a timer");
        shared.request_reap();
        assert!(waiter.join().unwrap());
        let waiter = { let s = shared.clone(); thread::spawn(move || matches!(s.next(false), Step::Work(w) if w.reply_cap == 5)) };
        thread::sleep(Duration::from_millis(50));
        let worker = Worker { shared: shared.clone() };
        assert!(worker.try_send(work(5)).is_ok());
        assert!(waiter.join().unwrap());
    }
    #[test]
    fn a_stuck_retirement_retries_on_the_backoff_only() {
        let shared = shared();
        let started = Instant::now();
        assert!(matches!(shared.next(true), Step::Reap));
        assert!(started.elapsed() >= RETRY_BACKOFF);
    }
    #[test]
    fn queue_is_bounded_and_closed_worker_refuses() {
        let worker = Worker { shared: shared() };
        for cap in 0..QUEUE as u64 { assert!(worker.try_send(work(cap)).is_ok()); }
        assert_eq!(worker.try_send(work(99)).unwrap_err(), 99);
        let shared = worker.shared.clone();
        drop(worker);
        assert!(shared.lock().closed);
        let worker = Worker { shared };
        assert_eq!(worker.try_send(work(7)).unwrap_err(), 7);
        for cap in 0..QUEUE as u64 { assert!(matches!(worker.shared.next(false), Step::Work(w) if w.reply_cap == cap)); }
        assert!(matches!(worker.shared.next(false), Step::Closed));
    }
    #[test]
    fn well_formed_linear_requests_are_admitted() {
        assert_eq!(validate(&ok()), Ok(()));
        let argb = DevmgrdAppBufferRequest { format: FORMAT_ARGB8888, stride: 260, ..ok() };
        assert_eq!(validate(&argb), Ok(()));
    }
    #[test]
    fn malformed_unsupported_or_oversized_requests_are_refused() {
        let r = ok();
        for bad in [
            DevmgrdAppBufferRequest { version: 2, ..r },
            DevmgrdAppBufferRequest { op: 9, ..r },
            DevmgrdAppBufferRequest { pid: 0, ..r },
            DevmgrdAppBufferRequest { reserved: [1, 0], ..r },
            DevmgrdAppBufferRequest { width: 0, ..r },
            DevmgrdAppBufferRequest { height: MAX_DIMENSION + 1, ..r },
            DevmgrdAppBufferRequest { stride: 255, ..r },
            DevmgrdAppBufferRequest { stride: 252, ..r },
            DevmgrdAppBufferRequest { format: 0x3231_564e, ..r },
        ] {
            assert_eq!(validate(&bad), Err(libc::EINVAL), "{bad:?}");
        }
        let huge = DevmgrdAppBufferRequest { width: 8192, height: 8192, stride: 32768, ..r };
        assert_eq!(validate(&huge), Err(libc::EFBIG));
    }
    #[test]
    fn unsuccessful_take_cancels_even_when_provider_is_unavailable() {
        for errno in [libc::EAGAIN, libc::ENODEV, libc::EIO, libc::ETIMEDOUT] {
            assert!(needs_cancel(errno));
        }
        assert!(!needs_cancel(libc::ECANCELED));
    }
    #[test]
    fn request_size_cannot_alias_other_devmgrd_envelopes() {
        use rustos_user_abi::syscall::*;
        let size = size_of::<DevmgrdAppBufferRequest>();
        assert_ne!(size, size_of::<DevmgrdIpcRequest>());
        assert_ne!(size, size_of::<DevmgrdDeviceOpenRequest>());
        assert_ne!(size, size_of::<DevmgrdDeviceIoctlRequest>());
        assert_ne!(size, size_of::<CommercialMaxProtocolRequest>());
    }
}
