//! Parked console read and console-graph readiness waiters plus waitset publication.
//!
//! - **Owner:** `runtimed` holds reply capabilities of parked console waiters.
//! - **Boundary:** Park budgets are bounded below kernel compat deadlines.
//! - **Lifecycle:** Parked on unchanged/empty replies; released on edge, close, or deadline.
//! - **Concurrency:** Queue ownership stays on the broker loop; replies issue outside locks.
//! - **Failure:** Queue overflow degrades to immediate reply; failed replies are rate-limited.
//! - **Forbidden:** Dropping a parked waiter without replying or raising cap above compat budget.
//! - **Evidence:** `runtimed::session::tests`.

use std::collections::VecDeque;
use std::mem::size_of;
use std::time::{Duration, Instant};
use rustos_user_abi::linux::LinuxTermios;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, WaitSetSignalBrokerArgs,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ, COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
    SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS, SESSIOND_CONSOLE_READ_WAIT_MAX_MS,
    SYS_RUSTOS_IPC_REPLY, SYS_RUSTOS_WAITSET_SIGNAL_BROKER, WAITSET_ABI_VERSION,
    WAITSET_PROVIDER_SESSIOND,
};
use crate::{boot_line, BrokerState};
use super::dispatch::handle_session_request;
use super::runtime::GRAPH_ADVANCES;
use super::CONSOLE_GRAPH_PARK_BUDGET_CAP_MS;

/// One console `read()` held inside the broker instead of being answered
/// "no bytes yet".
///
/// # Why this type exists
/// A shell blocked in `read()` used to cost one IPC round trip per poll tick
/// forever. Measured at 8 vCPU that was ~14.7 ms per empty poll - ~10.9 ms of
/// it waiting for this very broker to finish an unrelated idle sleep - for a
/// keystroke that had not arrived yet. Parking the read turns the steady state
/// from "ask repeatedly until something is there" into "answer once, when
/// something is there".
///
/// # Why the whole request is retained
/// Completion re-runs the ordinary console-route handler against this stored
/// request, so the parked answer is shaped by exactly the same code as an
/// immediate answer. Kernel compat validates the response envelope field by
/// field against the request it sent; rebuilding the envelope by hand here
/// would be a second, silently diverging copy of that shaping.
pub(super) struct ConsoleReadWaiter {
    /// Stored with `arg1` cleared, which is what makes the re-run above answer
    /// immediately instead of parking the request a second time.
    pub(super) request: Box<CommercialMaxProtocolRequest>,
    pub(super) reply_cap: u64,
    pub(super) session: u64,
    pub(super) deadline: Instant,
}

/// One console-graph readiness query held until it would report something the
/// caller has not already seen.
///
/// # Why this is a separate queue from parked reads
/// A parked read is owed to one session and released by bytes arriving in it.
/// A parked graph wait is owed to the compositor and released by anything at
/// all moving. They share a shape, not a readiness test, and merging them
/// would put a session handle on a waiter that is deliberately about no
/// particular session.
/// Total console graph advances, for release diagnostics only. A deadline
/// release whose generation never moved is a different fault from one that
/// moved and failed to wake the waiter, and only this separates them.

pub(super) struct ConsoleGraphWaiter {
    /// Stored with `arg1` cleared, so completion re-runs the ordinary handler
    /// and answers immediately instead of parking a second time.
    pub(super) request: Box<CommercialMaxProtocolRequest>,
    pub(super) reply_cap: u64,
    pub(super) known_generation: u64,
    pub(super) deadline: Instant,
    pub(super) parked_at: Instant,
}


static PARKED_GRAPH_ABANDONED_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();
static PARKED_GRAPH_REPLY_FAILURE_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();


/// How long this console read may wait, or `None` when it must be answered now.
///
/// # Why an empty read is the only parkable one
/// A failure carries a reason the caller needs immediately, and a read that
/// already found bytes has something to deliver. Holding either back would add
/// latency rather than remove it. Only the "nothing yet" answer is worth
/// replacing with "nothing yet, so I will tell you when".
/// How long this console-graph wait may be held, or `None` when it must be
/// answered now.
///
/// # Why only an unchanged answer is parkable
/// The caller sends the generation it already has. If the graph has moved, the
/// reply carries news and holding it would be pure latency. If it has not, the
/// reply says nothing the caller does not know, and holding it is the entire
/// point.
pub(super) fn console_graph_wait_park_budget(
    request: &CommercialMaxProtocolRequest,
    response: &CommercialMaxProtocolResponse,
) -> Option<Duration> {
    if request.header.op != COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE
        || request.arg0 != COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS
    {
        return None;
    }
    if response.status != 0 || response.value1 != request.arg2 {
        return None;
    }
    // Zero keeps meaning "answer now", so a caller that does not know about
    // parking never acquires a stall it did not ask for.
    if request.arg1 == 0 {
        return None;
    }
    Some(Duration::from_millis(
        request
            .arg1
            .min(SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS)
            .min(CONSOLE_GRAPH_PARK_BUDGET_CAP_MS),
    ))
}

pub(super) fn console_read_park_budget(
    request: &CommercialMaxProtocolRequest,
    response: &CommercialMaxProtocolResponse,
) -> Option<Duration> {
    if request.header.op != COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE
        || request.arg0 != COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ
    {
        return None;
    }
    if response.status != 0 || response.payload_len != 0 {
        return None;
    }
    // Zero is every pre-existing caller's `arg1`, and it has to keep meaning
    // "answer now" or those callers silently gain a quarter-second stall.
    if request.arg1 == 0 {
        return None;
    }
    Some(Duration::from_millis(
        request.arg1.min(SESSIOND_CONSOLE_READ_WAIT_MAX_MS),
    ))
}

/// Answer every parked console read that now has bytes, has run out of budget,
/// or has lost its session. Returns whether any caller was answered.
///
/// # Why a vanished session counts as ready
/// `pending_input_len` returns `None` for a session that no longer exists. That
/// reader must be released, not held: the bytes it is waiting for can never
/// arrive. Completing it runs the ordinary handler, which answers `ENODEV` -
/// the same error it would have received without parking.
/// Answer every parked graph wait whose graph has moved or whose budget ran
/// out. Returns whether any caller was answered.
///
/// # Why the whole queue is walked rather than one waiter
/// A graph edge is global: if it moved for one waiter it moved for all of
/// them. There is no per-waiter readiness to test beyond the token each one
/// arrived holding.
pub(crate) fn service_console_graph_waiters(state: &mut BrokerState) -> bool {
    if state.session_runtime.console_graph_waiters.is_empty() {
        return false;
    }
    let generation = state.session_runtime.graph_generation();
    let now = Instant::now();
    if !state
        .session_runtime
        .console_graph_waiters
        .iter()
        .any(|waiter| generation != waiter.known_generation || now >= waiter.deadline)
    {
        return false;
    }
    let parked = std::mem::take(&mut state.session_runtime.console_graph_waiters);
    let last_advance = state.session_runtime.last_advance;
    let mut still_parked = VecDeque::new();
    let mut answered = false;
    for waiter in parked {
        if generation == waiter.known_generation && now < waiter.deadline {
            still_parked.push_back(waiter);
            continue;
        }
        // Distinguish an actual graph edge from an ordinary unchanged
        // keepalive deadline. The latter is not evidence of late UI input.
        report_console_graph_wait_release(&waiter, generation, now, last_advance);
        answer_parked_console_graph_wait(waiter, state);
        answered = true;
    }
    // Push the unanswered ones back in front of anything that arrived while
    // this ran, so a waiter cannot be starved by a busy console.
    while let Some(waiter) = still_parked.pop_back() {
        state
            .session_runtime
            .console_graph_waiters
            .push_front(waiter);
    }
    answered
}

/// Reports how a parked graph wait ended: on the console graph moving, which
/// is a real change, or on its own unchanged keepalive deadline. A deadline
/// release alone does not mean a missed edge or a stalled UI main thread.
///
/// Rate limited to the first samples plus a sparse tail, because this fires
/// once per compositor refresh for as long as the system is running.
fn report_console_graph_wait_release(
    waiter: &ConsoleGraphWaiter,
    generation: u64,
    now: Instant,
    last_advance: Option<Instant>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const EARLY_RELEASE_SAMPLES: u64 = 4;
    static RELEASES: AtomicU64 = AtomicU64::new(0);
    let total = RELEASES.fetch_add(1, Ordering::Relaxed) + 1;
    let by_deadline = generation == waiter.known_generation;
    if total > EARLY_RELEASE_SAMPLES && (by_deadline || total % 64 != 0) {
        return;
    }
    let waited_us = now
        .saturating_duration_since(waiter.parked_at)
        .as_micros()
        .min(u128::from(u64::MAX)) as u64;
    crate::debug_line(&format!(
        "runtimed: console graph wait released by={} known={} now={} waited_us={} since_advance_us={} advances={} seq={}",
        if by_deadline { "deadline" } else { "edge" },
        waiter.known_generation,
        generation,
        waited_us,
        last_advance
            .map(|at| now
                .saturating_duration_since(at)
                .as_micros()
                .min(u128::from(u64::MAX)) as u64)
            .unwrap_or(u64::MAX),
        GRAPH_ADVANCES.load(Ordering::Relaxed),
        total,
    ));
}

/// Reports what one delivered keystroke did to the console graph.
///
/// # Why this is worth a line
/// The compositor's parked graph wait exists to be released by exactly this
/// event. Whether that happens turns on two facts that are only both visible
/// here: whether the keystroke moved the generation at all - it does not if the
/// line discipline had nothing to echo - and whether anyone was actually parked
/// to be told. A keystroke that advances the graph with no waiter parked is
/// invisible from either side afterwards: the compositor's next park then finds
/// the generation already equal to its own token and holds for the full budget,
/// which is indistinguishable in the compositor's own trace from a console that
/// simply had nothing to say.
pub(super) struct ConsoleInputEdge {
    pub(super) generation_before: u64,
    pub(super) generation_after: u64,
    pub(super) waiters_before: usize,
    pub(super) action: u16,
    pub(super) text: u32,
    pub(super) termios: Option<LinuxTermios>,
}

pub(super) fn report_console_input_edge(result: &Result<bool, i32>, edge: ConsoleInputEdge) {
    let ConsoleInputEdge {
        generation_before,
        generation_after,
        waiters_before,
        action,
        text,
        termios,
    } = edge;
    use std::sync::atomic::{AtomicU64, Ordering};
    const EARLY_SAMPLES: u64 = 32;
    static INPUTS: AtomicU64 = AtomicU64::new(0);
    let total = INPUTS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_SAMPLES && total % 16 != 0 {
        return;
    }
    let status = match result {
        Ok(_) => 0,
        Err(errno) => *errno,
    };
    // Whether this session echoes at all decides who is expected to move the
    // graph: the line discipline here, or the program on the other end after it
    // has been scheduled to read and write back. Those have completely
    // different latencies, and every number measured so far is blind to which
    // one is in force.
    let (canonical, echo) = match termios {
        Some(termios) => (
            u8::from(termios.is_canonical()),
            u8::from(termios.echo_enabled()),
        ),
        None => (2, 2),
    };
    crate::debug_line(&format!(
        "runtimed: console input edge status={status} advanced={} gen={generation_before}->{generation_after} \
         waiters={waiters_before} action={action} text={text} canonical={canonical} echo={echo} seq={total}",
        u8::from(generation_after != generation_before),
    ));
}

/// Re-run the ordinary handler against the stored request, which now answers
/// immediately because its park budget was cleared when it was retained.
fn answer_parked_console_graph_wait(waiter: ConsoleGraphWaiter, state: &mut BrokerState) {
    let mut response = CommercialMaxProtocolResponse {
        header: waiter.request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = handle_session_request(&waiter.request, state, &mut response);
    // SAFETY: `response` is a live initialized local valid for the reply call;
    // `waiter.reply_cap` is owned exclusively by this parked graph waiter.
    let reply = unsafe {
        rustos_svc_runtime::kcov::flush_to_kernel();
        rustos_svc_runtime::syscall::syscall3(
            SYS_RUSTOS_IPC_REPLY,
            waiter.reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        )
    };
    if reply < 0 {
        let errno = reply.checked_neg().unwrap_or(i64::MAX);
        if errno == i64::from(libc::EINVAL) {
            PARKED_GRAPH_ABANDONED_DIAGNOSTICS.record(
                "runtimed",
                "parked console graph abandoned-caller",
                errno,
            );
        } else {
            PARKED_GRAPH_REPLY_FAILURE_DIAGNOSTICS.record(
                "runtimed",
                "parked console graph",
                errno,
            );
        }
    }
}

pub(crate) fn service_console_read_waiters(state: &mut BrokerState) -> bool {
    if state.session_runtime.console_read_waiters.is_empty() {
        return false;
    }
    let now = Instant::now();
    let any_ready = state.session_runtime.console_read_waiters.iter().any(|waiter| {
        now >= waiter.deadline
            || state
                .session_runtime
                .pending_input_len(waiter.session)
                .is_none_or(|pending| pending != 0)
    });
    if !any_ready {
        return false;
    }
    let parked = state.session_runtime.take_console_read_waiters();
    let mut still_parked = VecDeque::new();
    let mut answered = false;
    for waiter in parked {
        let ready = state
            .session_runtime
            .pending_input_len(waiter.session)
            .is_none_or(|pending| pending != 0);
        if !ready && now < waiter.deadline {
            still_parked.push_back(waiter);
            continue;
        }
        answer_parked_console_read(waiter, state);
        answered = true;
    }
    state
        .session_runtime
        .restore_console_read_waiters(still_parked);
    answered
}

/// # Why consuming before replying is safe here, and only here
/// Running the handler moves the session's input bytes into the response, and
/// nothing can put them back if the reply then fails. That is tolerable only
/// because the caller is still blocked waiting: `SESSIOND_CONSOLE_READ_WAIT_MAX_MS`
/// is statically asserted below compat's `BulkData` deadline, so compat cannot
/// have cancelled this capability while the read was parked. The one remaining
/// way to lose the reply is the caller dying, and a dead reader's keystrokes
/// are meant to be discarded. Raise that constant above the compat deadline and
/// this becomes silent input loss.
fn answer_parked_console_read(waiter: ConsoleReadWaiter, state: &mut BrokerState) {
    let mut response = CommercialMaxProtocolResponse {
        header: waiter.request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = handle_session_request(&waiter.request, state, &mut response);
    // SAFETY: `response` is a live initialized local valid for the reply call;
    // `waiter.reply_cap` is owned exclusively by this parked graph waiter.
    let reply = unsafe {
        rustos_svc_runtime::kcov::flush_to_kernel();
        rustos_svc_runtime::syscall::syscall3(
            SYS_RUSTOS_IPC_REPLY,
            waiter.reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        )
    };
    if reply < 0 {
        crate::spawn::debug_line("runtimed: parked console read reply failed");
    }
}


pub(super) fn publish_input_readiness(session: u64, generation: u64) {
    publish_console_readiness(session, generation, "input readiness");
}

/// Signal the console graph's edge to whoever is blocked on it.
///
/// Published under [`SESSIOND_CONSOLE_GRAPH_OBJECT_ID`], which is the one
/// wait-set object on this provider that is not a session handle.
#[cfg(not(test))]
pub(super) fn publish_console_graph_readiness(generation: u64) {
    publish_console_readiness(
        rustos_user_abi::syscall::SESSIOND_CONSOLE_GRAPH_OBJECT_ID,
        generation,
        "graph readiness",
    );
}

fn publish_console_readiness(object_id: u64, generation: u64, subject: &str) {
    let args = WaitSetSignalBrokerArgs {
        abi_version: WAITSET_ABI_VERSION,
        provider: WAITSET_PROVIDER_SESSIOND,
        flags: 0,
        object_id,
        generation,
        reserved0: 0,
    };
    // SAFETY: `args` is a live initialized `WaitSetSignalBrokerArgs` struct valid for the syscall.
    let status = unsafe {
        libc::syscall(
            SYS_RUSTOS_WAITSET_SIGNAL_BROKER as libc::c_long,
            (&args as *const WaitSetSignalBrokerArgs) as u64,
        ) as i64
    };
    if status < 0 {
        boot_line(&format!("runtimed: {subject} publication failed"));
    }
}

