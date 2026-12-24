//! netd slow-path per-socket client Job accounting adapter.
//!
//! Charges run only on the bounded lifecycle pool. Close/failed publication
//! only mark pre-reserved custody for the independent refund worker. No local
//! lock crosses rootd IPC; a token cannot be charged again until refund settles.
//!
//! - **Owner:** `netd` owns the accounting book; rootd owns the Job charge and refund authority.
//! - **Boundary:** rootd replies are untrusted frames, validated by nonce, token and receipt before they settle custody.
//! - **Lifecycle:** reserve custody, CHARGE, publish; close or failed publication marks a refund that one worker settles and ACKs.
//! - **Concurrency:** a single first-CHARGE lane orders nonces for rootd; no ledger, admission or shard mutex crosses IPC.
//! - **Failure:** a lost, denied or malformed charge cancels by its original nonce; a failed refund rotates and keeps its slot; a full book denies new charges.
//! - **Forbidden:** no lock held across rootd IPC, no second charge identity for one token, no refund dropped on error.
//! - **Evidence:** the accounting cases in `tests/hardening_tests.rs` and this module's tests.
use rustos_component_model::provider_wire::Frame;
use rustos_svc_runtime::provider_client::{self, Error, ProviderClient, Receipt, State};
use rustos_user_abi::syscall::{
    IPC_SERVICE_NETD, NET_BROKER_OP_JOB_SESSION_CHARGE, NET_BROKER_OP_JOB_SESSION_RELEASE,
    RustosNetBrokerArgs, SYS_RUSTOS_NET_BROKER,
};
use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex, OnceLock};

use crate::epoch_wake::EpochWake;

type RefundWake = EpochWake<false>;
use std::thread;
use std::time::{Duration, Instant};
const RETRIES: usize = 3;
const ACK_BATCH: usize = 8;
// timing(backoff): a brief collection window for already settled refunds;
// a sparse/idle stream still sends each terminal receipt after the deadline.
const ACK_COALESCE: Duration = Duration::from_millis(2);
fn batch_acks() -> bool {
    option_env!("RUSTOS_NETD_BATCH_RECEIPT_ACKS") != Some("0")
}
static CLIENT: OnceLock<Result<Mutex<Accounting>, i32>> = OnceLock::new();
static DIRECT: OnceLock<Mutex<DirectCustody>> = OnceLock::new();
static REFUND_WORKER: OnceLock<()> = OnceLock::new();
static REFUND_WAKE: RefundWake = RefundWake::new();
static CHARGE_LANE: ChargeLane = ChargeLane::new();

/// Exact custody for kernel-direct `NET_BROKER_OP_JOB_SESSION_CHARGE`/`RELEASE`.
/// Tracks every charged token through release and background retry so no
/// charged Job slot can ever leak or be reused before its release settles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectEntry {
    Charging,
    Funded(u64),
    Releasing(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectReleasePlan {
    Release(u64),
    AlreadyReleasing,
    NotDirect,
}

#[derive(Default)]
struct DirectCustody {
    entries: HashMap<u64, DirectEntry>,
    retries: VecDeque<(u64, u64)>,
}

impl DirectCustody {
    fn begin_charge(&mut self, token: u64) -> Result<(), i32> {
        if self.entries.contains_key(&token) {
            return Err(libc::EAGAIN);
        }
        if self.entries.len() >= provider_client::MAX_LOCAL_SESSIONS {
            return Err(libc::ENOSPC);
        }
        self.entries.insert(token, DirectEntry::Charging);
        Ok(())
    }

    fn finish_charge(&mut self, token: u64, result: Result<u64, i32>) -> Result<u64, i32> {
        match result {
            Ok(nonce) => {
                if let Some(slot) = self.entries.get_mut(&token) {
                    if *slot == DirectEntry::Charging {
                        *slot = DirectEntry::Funded(nonce);
                    }
                }
                Ok(nonce)
            }
            Err(errno) => {
                if self.entries.get(&token) == Some(&DirectEntry::Charging) {
                    self.entries.remove(&token);
                }
                Err(errno)
            }
        }
    }

    fn begin_release(&mut self, token: u64) -> Result<DirectReleasePlan, i32> {
        match self.entries.get_mut(&token) {
            Some(DirectEntry::Charging) => Err(libc::EAGAIN),
            Some(DirectEntry::Releasing(_)) => Ok(DirectReleasePlan::AlreadyReleasing),
            Some(slot @ DirectEntry::Funded(_)) => {
                let DirectEntry::Funded(nonce) = *slot else {
                    unreachable!();
                };
                *slot = DirectEntry::Releasing(nonce);
                Ok(DirectReleasePlan::Release(nonce))
            }
            None => Ok(DirectReleasePlan::NotDirect),
        }
    }

    fn finish_release(&mut self, token: u64, nonce: u64, success: bool) {
        if success {
            if self.entries.get(&token) == Some(&DirectEntry::Releasing(nonce)) {
                self.entries.remove(&token);
            }
        } else if self.entries.get(&token) == Some(&DirectEntry::Releasing(nonce))
            && !self.retries.contains(&(token, nonce))
        {
            self.retries.push_back((token, nonce));
        }
    }

    fn finish_retry(&mut self, token: u64, nonce: u64, success: bool) {
        if let Some(pos) = self.retries.iter().position(|e| *e == (token, nonce)) {
            self.retries.remove(pos);
            if success {
                if self.entries.get(&token) == Some(&DirectEntry::Releasing(nonce)) {
                    self.entries.remove(&token);
                }
            } else {
                self.retries.push_back((token, nonce));
            }
        }
    }
}

fn direct_book() -> &'static Mutex<DirectCustody> {
    DIRECT.get_or_init(|| Mutex::new(DirectCustody::default()))
}

pub(super) fn has_direct_capacity() -> bool {
    direct_book()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .entries
        .len()
        < provider_client::MAX_LOCAL_SESSIONS
}

pub(super) fn begin_direct_charge(token: u64) -> Result<(), i32> {
    direct_book()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .begin_charge(token)
}

pub(super) fn finish_direct_charge(token: u64, result: Result<u64, i32>) -> Result<u64, i32> {
    direct_book()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .finish_charge(token, result)
}

fn direct_broker_charge(client_pid: u64, socket_token: u64) -> Result<u64, i32> {
    let args = RustosNetBrokerArgs {
        process_id: client_pid,
        op: NET_BROKER_OP_JOB_SESSION_CHARGE,
        arg0: socket_token,
        ..RustosNetBrokerArgs::default()
    };
    let result = crate::sys::syscall1(
        SYS_RUSTOS_NET_BROKER,
        (&args as *const RustosNetBrokerArgs) as u64,
    );
    if result < 0 {
        Err(crate::sys::last_errno())
    } else {
        Ok(result as u64)
    }
}

fn direct_broker_release(nonce: u64) -> Result<(), i32> {
    use core::sync::atomic::{AtomicI64, Ordering};
    static CACHED_PID: AtomicI64 = AtomicI64::new(0);
    let mut pid = CACHED_PID.load(Ordering::Relaxed);
    if pid <= 0 {
        // SAFETY: getpid takes no arguments and cannot fail or touch memory.
        pid = unsafe { libc::syscall(libc::SYS_getpid) } as i64;
        if pid <= 0 {
            return Err(libc::ESRCH);
        }
        CACHED_PID.store(pid, Ordering::Relaxed);
    }
    let args = RustosNetBrokerArgs {
        process_id: pid as u64,
        op: NET_BROKER_OP_JOB_SESSION_RELEASE,
        arg0: nonce,
        ..RustosNetBrokerArgs::default()
    };
    let result = crate::sys::syscall1(
        SYS_RUSTOS_NET_BROKER,
        (&args as *const RustosNetBrokerArgs) as u64,
    );
    if result < 0 {
        Err(crate::sys::last_errno())
    } else {
        Ok(())
    }
}
/// Failure backoff of the refund worker: doubles from the first value to the cap.
// timing(backoff): first pause after a refused refund or ACK.
const REFUND_BACKOFF_FIRST: Duration = Duration::from_millis(10);
// timing(backoff): cap of the refund/ACK retry backoff.
const REFUND_BACKOFF_CAP: Duration = Duration::from_secs(1);

/// A provider lease has one rootd nonce watermark. Two lifecycle workers may
/// run concurrently except for this turn: from nonce allocation through a
/// validated receipt or the transfer of the exact nonce to cancellation custody.
/// A permit is logical ownership; it does not retain the mutex across IPC.
struct ChargeLane {
    state: Mutex<ChargeLaneState>,
    available: Condvar,
}

struct ChargeLaneState {
    occupied: bool,
    waiters: usize,
}

struct ChargeTurn<'a>(&'a ChargeLane);

impl ChargeLane {
    const fn new() -> Self {
        Self {
            state: Mutex::new(ChargeLaneState { occupied: false, waiters: 0 }),
            available: Condvar::new(),
        }
    }

    fn enter(&self, deadline_ns: u64, now_ns: impl Fn() -> u64) -> Result<ChargeTurn<'_>, i32> {
        let mut state = self.state.lock().map_err(|_| libc::EIO)?;
        loop {
            let remaining = deadline_ns
                .checked_sub(now_ns())
                .filter(|remaining| *remaining != 0)
                .ok_or(libc::ETIMEDOUT)?;
            if !state.occupied {
                state.occupied = true;
                return Ok(ChargeTurn(self));
            }
            state.waiters += 1;
            let (next, _) = self.available
                .wait_timeout(state, Duration::from_nanos(remaining))
                .map_err(|_| libc::EIO)?;
            state = next;
            state.waiters -= 1;
        }
    }
}

impl Drop for ChargeTurn<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|error| error.into_inner());
        state.occupied = false;
        let waiting = state.waiters != 0;
        drop(state);
        if waiting {
            // An eligible waiter must not be stranded if another wakes with
            // an expired deadline. Today the two-worker pool has at most one.
            self.0.available.notify_all();
        }
    }
}

struct Accounting {
    client: ProviderClient,
    // Every charge reserves its eventual refund slot BEFORE the first IPC.
    // Live and in-flight tokens consume capacity too: close can never overflow.
    // Value: the token is marked for refund (and is queued in `refunds`).
    custody: HashMap<u64, bool>,
    // Tokens marked for refund, in service order; a failed refund rotates to
    // the back so one stuck token cannot starve the others. Indexed so
    // reserve/retire/settle never scan the (up to MAX_LOCAL_SESSIONS) book.
    refunds: VecDeque<u64>,
}
impl Accounting {
    fn new(client: ProviderClient) -> Self {
        Self {
            client,
            custody: HashMap::new(),
            refunds: VecDeque::new(),
        }
    }
    fn reserve(&mut self, token: u64) -> Result<(), i32> {
        if self.custody.contains_key(&token) {
            return Err(libc::EAGAIN);
        }
        if self.custody.len() >= provider_client::MAX_LOCAL_SESSIONS {
            return Err(libc::ENOSPC);
        }
        self.custody.insert(token, false);
        Ok(())
    }
    fn prepare_charge(&mut self, token: u64, pid: u64) -> Result<Frame, i32> {
        self.reserve(token)?;
        if let Err(err) = self.client.begin_charge(token, pid) {
            self.custody.remove(&token);
            return Err(errno(err));
        }
        self.client.dispatch_charge(token).map_err(errno)
    }
    fn finish_charge(&mut self, token: u64, reply: Result<Frame, i32>) -> Result<Receipt, i32> {
        let result = reply.and_then(|ack| self.client.charged(token, ack).map_err(errno));
        if result.is_err() {
            self.retire(token);
        }
        result
    }
    /// Returns true only when this turn creates new worker-visible work.
    fn retire(&mut self, token: u64) -> bool {
        let Some(marked) = self.custody.get_mut(&token) else {
            return false;
        };
        if *marked {
            return false;
        }
        *marked = true;
        self.refunds.push_back(token);
        true
    }
    fn settle(&mut self, token: u64, success: bool) {
        if self.custody.get(&token) != Some(&true) {
            return;
        }
        // The refund worker settles the front entry, so this is O(1) in practice.
        let Some(index) = self.refunds.iter().position(|queued| *queued == token) else {
            return;
        };
        self.refunds.remove(index);
        if success {
            self.custody.remove(&token);
        } else {
            self.refunds.push_back(token);
        }
    }
}
fn start_refund_worker() {
    REFUND_WORKER.get_or_init(|| {
        thread::Builder::new()
            .name("netd-session-refund".into())
            .spawn(refund_worker)
            .expect("netd: refund worker required for exact session custody");
    });
}
struct AckSchedule {
    deadline: Option<Instant>,
    retrying: bool,
    backoff: Duration,
}

impl AckSchedule {
    fn new() -> Self {
        Self { deadline: None, retrying: false, backoff: REFUND_BACKOFF_FIRST }
    }

    fn ready(&mut self, now: Instant, queued: usize, batched: bool) -> bool {
        if queued == 0 {
            *self = Self::new();
            return false;
        }
        let deadline = *self.deadline.get_or_insert_with(|| {
            now + if batched { ACK_COALESCE } else { Duration::ZERO }
        });
        // Backoff takes precedence over batch size after a failed/no-progress
        // acknowledgment; continued refunds must not cause an ACK retry spin.
        (!self.retrying && batched && queued >= ACK_BATCH) || now >= deadline
    }

    fn settled(&mut self, now: Instant, retired: usize) {
        if retired != 0 {
            *self = Self::new();
        } else {
            self.retrying = true;
            self.deadline = Some(now + self.backoff);
            self.backoff = (self.backoff * 2).min(REFUND_BACKOFF_CAP);
        }
    }
}

fn refund_worker() {
    crate::close_ring::enter_maint_domain("session-refund");
    let batched = batch_acks();
    let mut ack = AckSchedule::new();
    let mut refund_due = None;
    let mut refund_backoff = REFUND_BACKOFF_FIRST;
    loop {
        let seen = REFUND_WAKE.snapshot();
        let now = Instant::now();
        let mut refund_attempted = false;
        if refund_due.is_none_or(|deadline| now >= deadline) {
            let direct_retry = direct_book()
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .retries
                .front()
                .copied();
            if let Some((token, nonce)) = direct_retry {
                let success = direct_broker_release(nonce).is_ok();
                direct_book()
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .finish_retry(token, nonce, success);
                refund_due = None;
                refund_attempted = true;
                if success {
                    refund_backoff = REFUND_BACKOFF_FIRST;
                } else {
                    refund_due = Some(Instant::now() + refund_backoff);
                    refund_backoff = (refund_backoff * 2).min(REFUND_BACKOFF_CAP);
                }
            } else if let Some(Ok(book)) = CLIENT.get() {
                // In-flight refunds keep their reserved slot and block token reuse.
                let token = book
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .refunds
                    .front()
                    .copied();
                refund_due = None;
                if let Some(token) = token {
                    let success = release_if_funded(token).is_ok();
                    book.lock().unwrap_or_else(|p| p.into_inner()).settle(token, success);
                    refund_attempted = true;
                    if success {
                        refund_backoff = REFUND_BACKOFF_FIRST;
                    } else {
                        refund_due = Some(Instant::now() + refund_backoff);
                        refund_backoff = (refund_backoff * 2).min(REFUND_BACKOFF_CAP);
                    }
                }
            } else {
                refund_due = None;
            }
        }
        let queued = match CLIENT.get() {
            Some(Ok(book)) => book.lock().unwrap_or_else(|p| p.into_inner()).client.ack_pending(),
            _ => 0,
        };
        let ack_attempted = ack.ready(Instant::now(), queued, batched);
        if ack_attempted {
            // At most one batched RPC between refunds, with its own backoff
            // independent of refund success. Both operations drop the lock
            // before calling rootd.
            let retired = if batched { flush_ack_batch() } else { flush_scalar_acks() };
            ack.settled(Instant::now(), retired);
        }
        if refund_attempted || ack_attempted {
            continue;
        }
        let next = refund_due.into_iter().chain(ack.deadline).min();
        REFUND_WAKE.wait(seen, next.map(|deadline| deadline.saturating_duration_since(Instant::now())));
    }
}
/// Local-only retirement for unfunded tokens; kernel-direct release for
/// directly charged tokens (with background retry only on transient error).
pub(super) fn retire_final(token: u64) -> Result<(), i32> {
    if token == 0 {
        return Ok(());
    }
    let plan = direct_book()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .begin_release(token)?;
    match plan {
        DirectReleasePlan::Release(nonce) => {
            let success = direct_broker_release(nonce).is_ok();
            direct_book()
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .finish_release(token, nonce, success);
            if !success {
                start_refund_worker();
                REFUND_WAKE.signal();
            }
            return Ok(());
        }
        DirectReleasePlan::AlreadyReleasing => return Ok(()),
        DirectReleasePlan::NotDirect => {}
    }
    // Never lazily initialize the unused legacy rootd ledger just to retire a
    // token that cannot have an entry in it.
    let Some(client) = CLIENT.get() else {
        return Ok(());
    };
    let book = match client {
        Ok(book) => book,
        Err(err) => return Err(*err),
    };
    let queued = book.lock().map_err(|_| libc::EIO)?.retire(token);
    if queued {
        REFUND_WAKE.signal();
    }
    Ok(())
}

fn ledger() -> Result<&'static Mutex<Accounting>, i32> {
    match CLIENT.get_or_init(|| {
        // SAFETY: getpid takes no arguments and cannot fail or touch memory.
        let pid = unsafe { libc::syscall(libc::SYS_getpid) } as i64;
        let epoch = rustos_svc_runtime::syscall::monotonic_nanos();
        if pid <= 0 || epoch == 0 {
            return Err(libc::ESRCH);
        }
        ProviderClient::new(IPC_SERVICE_NETD, pid as u64, epoch)
            .map(|client| {
                Mutex::new(Accounting::new(client))
            })
            .map_err(|_| libc::EINVAL)
    }) {
        Ok(book) => Ok(book),
        Err(err) => Err(*err),
    }
}
fn errno(e: Error) -> i32 {
    match e {
        Error::Capacity => libc::ENOSPC,
        Error::Missing => libc::ENOENT,
        Error::Existing => libc::EEXIST,
        Error::Phase => libc::EBUSY,
        Error::Overflow => libc::EOVERFLOW,
        Error::WrongAck => libc::EPROTO,
        Error::Kernel(err) => err,
        Error::Uncertain => libc::EAGAIN,
        Error::Invalid => libc::EINVAL,
    }
}
fn lock() -> Result<std::sync::MutexGuard<'static, Accounting>, i32> {
    ledger()?.lock().map_err(|_| libc::EIO)
}
fn rpc_retry(request: Frame) -> Result<Frame, i32> {
    rpc_retry_with(request, provider_client::call_rootd)
}

fn rpc_retry_with(
    request: Frame,
    mut call: impl FnMut(Frame) -> Result<Frame, i32>,
) -> Result<Frame, i32> {
    let mut last = libc::ETIMEDOUT;
    for _ in 0..RETRIES {
        match call(request) {
            Ok(value) => return Ok(value),
            Err(err)
                if matches!(
                    err,
                    libc::ETIMEDOUT | libc::EINTR | libc::EAGAIN | libc::ENOMEM | libc::EPROTO
                ) =>
            {
                last = err;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last)
}
pub(super) fn charge_before_publish(
    token: u64, client_pid: u64, deadline_ns: u64,
) -> Result<Receipt, i32> {
    use rustos_svc_runtime::syscall::monotonic_nanos;

    if token == 0 || client_pid == 0 {
        return Err(libc::EINVAL);
    }
    if monotonic_nanos() >= deadline_ns {
        return Err(libc::ETIMEDOUT);
    }
    // Pre-reserve local custody before the kernel-direct charge syscall.
    direct_book()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .begin_charge(token)?;
    crate::socket_trace::stamp("job_prepare");
    let result = direct_broker_charge(client_pid, token);
    crate::socket_trace::stamp("job_rpc");
    let nonce = direct_book()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .finish_charge(token, result)?;
    Ok(Receipt {
        client_pid,
        client_job: 0,
        job_generation: 0,
        kernel_receipt: nonce,
    })
}

/// Legacy rootd-IPC charge path retained for unit tests while `formal/`
/// migration anchors still reference `Accounting` and `CHARGE_LANE`.
// TEST-HARNESS: retained for unit tests and formal migration anchors referencing Accounting/CHARGE_LANE.
#[allow(dead_code, reason = "retained for unit tests and formal migration anchors referencing Accounting/CHARGE_LANE")]
pub(super) fn charge_before_publish_via_rootd(
    token: u64, client_pid: u64, deadline_ns: u64,
) -> Result<Receipt, i32> {
    use rustos_svc_runtime::syscall::monotonic_nanos;

    // A ledger that cannot initialise must fail the charge, not start a refund
    // worker whose `expect` on the same ledger would abort the whole service.
    ledger()?;
    start_refund_worker();
    // Reservation and charge preparation are one local transaction. Existing
    // custody (including a queued failed accept) is NOT a new charge attempt.
    let turn = CHARGE_LANE.enter(deadline_ns, monotonic_nanos)?;
    crate::socket_trace::stamp("job_lane");
    let req = {
        let mut book = lock()?;
        if monotonic_nanos() >= deadline_ns {
            return Err(libc::ETIMEDOUT);
        }
        book.prepare_charge(token, client_pid)?
    };
    crate::socket_trace::stamp("job_prepare");
    let reply = rpc_retry_with(req, |request| {
        provider_client::call_rootd_charge_until(request, deadline_ns)
    });
    crate::socket_trace::stamp("job_rpc");
    // An error marks the already-reserved cancellation slot atomically with
    // the local result. Existing custody never receives a new charge nonce.
    let result = lock()?.finish_charge(token, reply);
    // A successful CHARGE creates neither a refund nor a terminal receipt
    // ACK. A failed CHARGE enqueues cancellation under the lock above, so it
    // must advance the worker's epoch after publishing the queue entry.
    if result.is_err() {
        REFUND_WAKE.signal();
    }
    // If the call was ambiguous, the caller has failed and the original
    // nonce remains in refund custody. A newer charge may fence a late
    // first arrival of this abandoned request; an already applied ticket
    // stays exactly refundable even after rootd advances its watermark.
    drop(turn);
    result
}

fn release_if_funded(token: u64) -> Result<(), i32> {
    let phase = {
        let book = lock()?;
        match book.client.pending(token) {
            Ok((state, _)) => state,
            Err(Error::Missing) => return Ok(()),
            Err(err) => return Err(errno(err)),
        }
    };
    match phase {
        State::Funded | State::ReleasePrepared | State::ReleaseInFlight => {
            release_after_final_close(token)
        }
        State::ChargePrepared
        | State::ChargeInFlight
        | State::CancelPrepared
        | State::CancelInFlight => cancel_unpublished(token),
    }
}
/// An unpublished object cannot go back through CHARGE reconciliation:
/// CANCEL is valid with no client Job receipt and fences a charge that
/// arrived before an ACK was lost.
fn cancel_unpublished(token: u64) -> Result<(), i32> {
    let req = {
        let mut book = lock()?;
        book.client.begin_cancel(token).map_err(errno)?;
        book.client.dispatch_cancel(token).map_err(errno)?
    };
    let ack = rpc_retry(req)?;
    {
        let mut book = lock()?;
        book.client.cancelled(token, ack).map_err(errno)?;
    }
    Ok(())
}
fn release_after_final_close(token: u64) -> Result<(), i32> {
    let req = {
        let mut book = lock()?;
        match book.client.begin_release(token) {
            Ok(_) => {}
            Err(Error::Phase) => {
                if matches!(
                    book.client.pending(token),
                    Ok((State::ReleaseInFlight, _)) | Ok((State::ReleasePrepared, _))
                ) {
                } else {
                    return Err(libc::EBUSY);
                }
            }
            Err(err) => return Err(errno(err)),
        }
        book.client.dispatch_release(token).map_err(errno)?
    };
    let ack = rpc_retry(req)?;
    {
        let mut book = lock()?;
        book.client.released(token, ack).map_err(errno)?;
    }
    // On ACK loss the rootd tombstone stays, but the kernel refund is final.
    // The receipt ACK stays in the client's bounded outbox and is retried by
    // the control worker; it is never another socket close.
    Ok(())
}
/// One bounded rootd turn; a partial mask retires only the corresponding
/// byte-for-byte outbox frames. This never changes kernel Job accounting.
fn flush_ack_batch() -> usize {
    let frames = match lock() {
        Ok(book) => book.client.next_ack_batch(ACK_BATCH),
        Err(_) => return 0,
    };
    if frames.is_empty() {
        return 0;
    }
    let Ok(mask) = provider_client::acknowledge_batch(&frames) else { return 0 };
    lock().and_then(|mut book| book.client.ack_batch_done(&frames, mask).map_err(errno))
        .unwrap_or(0)
}

/// Unbatched reference transport for measuring and older rootd builds.
fn flush_scalar_acks() -> usize {
    let mut done = 0;
    while done < ACK_BATCH {
        let frame = {
            match lock() {
                Ok(book) => book.client.next_ack(),
                Err(_) => return done,
            }
        };
        let Some(frame) = frame else { break };
        let Ok(reply) = provider_client::acknowledge_frame(frame) else {
            break;
        };
        let Ok(mut book) = lock() else { break };
        if book.client.ack_done(frame, reply).is_err() {
            break;
        }
        done += 1;
    }
    done
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_charge_lane_does_not_let_a_second_worker_mint_early() {
        use std::sync::mpsc;
        let lane = ChargeLane::new();
        let book = Mutex::new(Accounting::new(ProviderClient::new(3, 12, 7).unwrap()));
        std::thread::scope(|scope| {
            let first_turn = lane.enter(u64::MAX, || 1).unwrap();
            let older = book.lock().unwrap().prepare_charge(71, 20).unwrap();

            let (waiting, observed_wait) = mpsc::channel();
            let (finished, observed_finish) = mpsc::channel();
            let (lane_ref, book_ref) = (&lane, &book);
            scope.spawn(move || {
                let announced = std::cell::Cell::new(false);
                let _second_turn = lane_ref.enter(u64::MAX, || {
                    if !announced.replace(true) {
                        waiting.send(()).unwrap();
                    }
                    1
                }).unwrap();
                let newer = book_ref.lock().unwrap().prepare_charge(72, 21).unwrap();
                finished.send(newer).unwrap();
            });
            observed_wait.recv().unwrap();
            assert_eq!(observed_finish.try_recv(), Err(mpsc::TryRecvError::Empty));
            // First RPC failed ambiguously. Queue exact-nonce cleanup before
            // making progress available; cleanup itself does not own the lane.
            {
                let mut b = book.lock().unwrap();
                assert_eq!(b.finish_charge(71, Err(libc::ETIMEDOUT)), Err(libc::ETIMEDOUT));
            }
            drop(first_turn);
            let newer = observed_finish.recv().unwrap();
            assert_eq!(newer.token_nonce, older.token_nonce + 1);
            let mut b = book.lock().unwrap();
            let cancellation = b.client.begin_cancel(71).unwrap();
            assert_eq!(cancellation.token_nonce, older.token_nonce);
        });
    }

    #[test]
    fn ordered_charge_lane_never_admits_an_expired_waiter() {
        use std::cell::Cell;
        let lane = ChargeLane::new();
        let turn = lane.enter(3, || 1).unwrap();
        let now = Cell::new(1);
        assert!(matches!(lane.enter(2, || {
            let tick = now.get();
            now.set(tick + 1);
            tick
        }), Err(libc::ETIMEDOUT)));
        drop(turn);
        assert!(matches!(lane.enter(1, || 1), Err(libc::ETIMEDOUT)));
        assert!(lane.enter(2, || 1).is_ok());
    }

    #[test]
    fn refund_backoff_wait_expires_without_new_work() {
        let wake = RefundWake::new();
        let started = std::time::Instant::now();
        let limit = Duration::from_millis(20);
        wake.wait(wake.snapshot(), Some(limit));
        assert!(started.elapsed() >= limit);
    }

    #[test]
    fn ack_coalesces_on_full_batch_but_idle_receipts_have_a_bounded_wait() {
        let start = Instant::now();
        let mut schedule = AckSchedule::new();
        assert!(!schedule.ready(start, 0, true));
        assert!(!schedule.ready(start, 1, true));
        assert!(!schedule.ready(start + ACK_COALESCE / 2, ACK_BATCH - 1, true));
        assert!(schedule.ready(start + ACK_COALESCE / 2, ACK_BATCH, true));
        schedule.settled(start, ACK_BATCH);
        assert!(!schedule.ready(start, 1, true));
        assert!(schedule.ready(start + ACK_COALESCE, 1, true));
        schedule.settled(start + ACK_COALESCE, 1);
        assert!(schedule.ready(start + ACK_COALESCE, 1, false));
    }

    #[test]
    fn failed_ack_backoff_is_not_bypassed_by_a_refund_burst() {
        let start = Instant::now();
        let mut schedule = AckSchedule::new();
        assert!(schedule.ready(start, ACK_BATCH, true));
        schedule.settled(start, 0);
        assert!(!schedule.ready(start + REFUND_BACKOFF_FIRST / 2, 4 * ACK_BATCH, true));
        let retry = start + REFUND_BACKOFF_FIRST;
        assert!(schedule.ready(retry, 4 * ACK_BATCH, true));
        schedule.settled(retry, 0);
        assert_eq!(schedule.deadline, Some(retry + 2 * REFUND_BACKOFF_FIRST));
        schedule.settled(retry, 1);
        assert!(schedule.ready(retry, 2 * ACK_BATCH, true));
    }

    #[test]
    fn refund_custody_is_reserved_before_charge_and_survives_failed_retry() {
        let mut book = Accounting::new(ProviderClient::new(3, 12, 7).unwrap());
        for token in 1..=provider_client::MAX_LOCAL_SESSIONS as u64 {
            book.reserve(token).unwrap();
        }
        assert_eq!(book.reserve(9000), Err(libc::ENOSPC));
        assert!(book.retire(1)); // First retirement needs one worker wake.
        assert!(!book.retire(1)); // Repeated CLOSE creates no new work.
        book.settle(1, false);
        assert_eq!(book.custody.len(), provider_client::MAX_LOCAL_SESSIONS);
        assert_eq!(book.reserve(1), Err(libc::EAGAIN));
        assert_eq!(book.custody.get(&1), Some(&true));
        assert_eq!(book.refunds.back(), Some(&1));
        book.settle(2, true); // Never settle live custody.
        assert_eq!(book.custody.len(), provider_client::MAX_LOCAL_SESSIONS);
        book.settle(1, true);
        book.reserve(1).unwrap();
        assert_eq!(book.custody.get(&1), Some(&false));
        assert!(book.refunds.is_empty());
        assert!(!book.retire(0)); // An unfunded internal endpoint needs no wake.
    }
    #[test]
    fn delayed_charge_and_rejected_reply_never_leave_an_unowned_socket_or_charge() {
        use crate::{retire_netlink_socket, settle_socket_publication_at, NetState, NetdIpcRequest};
        use rustos_component_model::provider_wire::Phase;
        for (now, bind_error) in [(100, libc::EPIPE), (99, libc::EPIPE), (99, 0)] {
            let mut book = Accounting::new(ProviderClient::new(3, 12, 7).unwrap());
            let token = 71;
            let charge = book.prepare_charge(token, 20).unwrap();
            // CHARGE commits, but returns only at/near the caller end.
            book.finish_charge(
                token,
                Ok(Frame {
                    phase: Phase::Committed,
                    client_job: 0x100000001,
                    client_job_generation: 1,
                    kernel_receipt: 9,
                    ..charge
                }),
            )
            .unwrap();
            assert!(book.refunds.is_empty(), "successful CHARGE does not schedule refund work");
            assert_eq!(book.client.ack_pending(), 0, "CHARGE has no terminal receipt to ACK");
            let mut state = NetState::new();
            state
                .netlink_sockets
                .insert(token, crate::netlink_tests::netlink_socket(libc::SOCK_RAW as u64));
            let binds = std::cell::Cell::new(0);
            let result = settle_socket_publication_at(
                &NetdIpcRequest {
                    deadline_ns: 100,
                    ..NetdIpcRequest::default()
                },
                now,
                token,
                || {
                    binds.set(binds.get() + 1);
                    if bind_error != 0 {
                        Err(bind_error)
                    } else {
                        Ok(())
                    }
                },
                |token| {
                    retire_netlink_socket(&mut state, token);
                    book.retire(token);
                },
            );
            assert_eq!(binds.get(), usize::from(now < 100));
            if bind_error == 0 && now < 100 {
                assert_eq!(result, Ok(()));
                // Bound reply then abandoned: kernel owns the initial ref and
                // its deferred transfer-drop CLOSE retires exactly that ref.
                retire_netlink_socket(&mut state, token);
                book.retire(token);
            } else {
                assert!(result.is_err())
            }
            assert!(!state.socket_exists(token));
            assert_eq!(book.prepare_charge(token, 20), Err(libc::EAGAIN));
            let release = book.client.begin_release(token).unwrap();
            let dispatched = book.client.dispatch_release(token).unwrap();
            assert_eq!(release.token_nonce, charge.token_nonce);
            assert_eq!(
                book.client.dispatch_release(token).unwrap(),
                dispatched,
                "lost refund ACK must retry exact identity"
            );
            book.settle(token, false);
            book.retire(token); // repeated CLOSE while refund is in flight
            book.client
                .released(
                    token,
                    Frame {
                        phase: Phase::Committed,
                        ..release
                    },
                )
                .unwrap();
            book.settle(token, true);
            book.retire(token); // no second refund obligation
            assert_eq!(book.client.live_count(), 0);
            assert_eq!(book.client.ack_pending(), 1);
            assert!(book.custody.is_empty());
        }
    }
    #[test]
    fn lost_charge_ack_is_cancelled_with_original_nonce_before_accept_token_reuse() {
        use rustos_component_model::provider_wire::{Operation, Phase};
        let mut book = Accounting::new(ProviderClient::new(3, 12, 7).unwrap());
        let charge = book.prepare_charge(71, 20).unwrap();
        assert_eq!(
            book.finish_charge(71, Err(libc::ETIMEDOUT)),
            Err(libc::ETIMEDOUT)
        );
        assert_eq!(book.custody.get(&71), Some(&true), "unknown outcome must autonomously enter cancellation");
        assert_eq!(book.refunds.front(), Some(&71));
        assert_eq!(book.prepare_charge(71, 21), Err(libc::EAGAIN));
        let cancel = book.client.begin_cancel(71).unwrap();
        assert_eq!(cancel.operation, Operation::Cancel);
        assert_eq!(cancel.token_nonce, charge.token_nonce);
        assert_eq!(cancel.client_job, 0);
        assert_eq!(book.client.dispatch_cancel(71).unwrap(), cancel);
        book.settle(71, false);
        assert_eq!(book.client.dispatch_cancel(71).unwrap(), cancel);
        book.client
            .cancelled(
                71,
                Frame {
                    phase: Phase::Committed,
                    ..cancel
                },
            )
            .unwrap();
        book.settle(71, true);
        let next = book.prepare_charge(71, 21).unwrap();
        assert_ne!(next.token_nonce, charge.token_nonce);
        assert_eq!(book.client.live_count(), 1);
    }
    #[test]
    fn unexpected_local_phase_never_claims_refund() {
        assert_eq!(errno(Error::WrongAck), libc::EPROTO);
        assert_eq!(errno(Error::Uncertain), libc::EAGAIN);
    }

    #[test]
    fn direct_custody_blocks_reuse_and_retains_capacity_while_releasing() {
        let mut custody = DirectCustody::default();
        custody.begin_charge(11).unwrap();
        assert_eq!(custody.begin_charge(11), Err(libc::EAGAIN));
        assert_eq!(custody.begin_release(11), Err(libc::EAGAIN));
        assert_eq!(custody.finish_charge(11, Ok(101)), Ok(101));
        assert_eq!(custody.begin_charge(11), Err(libc::EAGAIN));
        assert_eq!(custody.begin_release(11), Ok(DirectReleasePlan::Release(101)));
        // A concurrent close sees the in-flight release and never falls through.
        assert_eq!(custody.begin_release(11), Ok(DirectReleasePlan::AlreadyReleasing));
        assert_eq!(custody.begin_charge(11), Err(libc::EAGAIN));
        // A transient release failure keeps the slot occupied and queues retry once.
        custody.finish_release(11, 101, false);
        custody.finish_release(11, 101, false);
        assert_eq!(custody.retries.len(), 1);
        assert_eq!(custody.begin_charge(11), Err(libc::EAGAIN));
        for token in 12..(11 + provider_client::MAX_LOCAL_SESSIONS as u64) {
            custody.begin_charge(token).unwrap();
        }
        assert_eq!(custody.begin_charge(u64::MAX), Err(libc::ENOSPC));
        // Retry failure retains capacity; retry success releases both retry and entry.
        custody.finish_retry(11, 101, false);
        assert_eq!(custody.retries.back(), Some(&(11, 101)));
        assert_eq!(custody.begin_charge(u64::MAX), Err(libc::ENOSPC));
        custody.finish_retry(11, 101, true);
        assert!(custody.retries.is_empty());
        custody.begin_charge(11).unwrap();
        assert_eq!(custody.finish_charge(11, Err(libc::ESRCH)), Err(libc::ESRCH));
        assert!(!custody.entries.contains_key(&11));
        assert_eq!(custody.entries.len(), provider_client::MAX_LOCAL_SESSIONS - 1);
    }
}
