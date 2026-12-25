//! Parked running-program and transaction watchers on the runtime-control socket.
//!
//! - **Owner:** `runtimed` holds reply streams until running digest or transaction status moves.
//! - **Boundary:** Watch budgets and pool sizes are capped by ABI limits.
//! - **Lifecycle:** Parked on unchanged state; answered once on change or deadline.
//! - **Concurrency:** Owned exclusively by the broker loop.
//! - **Failure:** Pool overflow degrades to immediate reply; partial write closes stream.
//! - **Forbidden:** Appending a second frame after a partial write.
//! - **Evidence:** `runtimed::socket::tests`.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::runtime_transactions::{Outcome, TransactionKey};
use runtime_control::protocol::{MAX_RUNTIME_TRANSACTION_WATCHERS, MAX_TRANSACTION_LIFETIME_NS, REQUEST_FLAG_QUERY};
use runtime_control::RuntimeRunningProgram;
use rustos_user_abi::syscall::IPC_SERVICE_UISERVER;

use crate::classes::SOCKET_REQUEST_BUDGET;
use crate::turn::{drain_budgeted, Served};
#[cfg(test)]
use crate::{running_programs_digest, MAX_RUNTIME_PROGRAMS};
use crate::{
    boot_line, op_carries_program_payload, LAUNCH_TARGET_NEW_SESSION,
    MAX_LAUNCH_RETRY_BACKOFF, MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK, MAX_RUNTIME_WATCHERS, OP_NOTIFY_READY,
    OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, OP_SNAPSHOT_RUNNING_PROGRAMS,
    OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF,
    RUNTIME_WATCH_MAX_WAIT_MS, SERVICE_REQUEST_TIMEOUT, STORAGE_NOT_READY_RETRY_BACKOFF,
    UI_SERVER_EXEC_PATH,
};
use crate::{BrokerState, LaunchEntry, RuntimeRequest, RuntimeResponse};

use super::dispatch::write_mutation_outcome;
use super::{PendingRuntimeClient, RuntimeConnections};

pub(super) struct RuntimeWatchClient {
    pub(super) stream: UnixStream,
    pub(super) known_digest: u64,
    pub(super) deadline: Instant,
}

pub(super) struct TransactionWatch {
    pub(super) stream: UnixStream,
    pub(super) key: TransactionKey,
    pub(super) op: u16,
    pub(super) deadline: Instant,
}


/// Retain a watch whose answer is not yet true, or answer it now.
///
/// A watch that already differs from what the caller holds is answered on the
/// spot; there is no reason to park a reply that is ready. Past the watcher
/// budget the same thing happens for a different reason - the server refuses to
/// pin an unbounded number of descriptors, and a caller that is answered
/// immediately simply degrades to the polling it did before.
pub(super) fn begin_running_program_watch(
    mut client: PendingRuntimeClient,
    state: &BrokerState,
    watchers: &mut VecDeque<RuntimeWatchClient>,
) {
    let view = state.running.wire();
    let known_digest = client.request.target_value;
    if view.digest != known_digest || watchers.len() >= MAX_RUNTIME_WATCHERS {
        // Once the response starts, a failed nonblocking write may already
        // have sent a partial header or payload. Drop the socket rather than
        // appending a second, misleading error frame.
        let _ = write_running_programs(&mut client.stream, OP_WATCH_RUNNING_PROGRAMS, &view.programs);
        return;
    }

    let wait_ms = u64::from(client.request.wait_ms.min(RUNTIME_WATCH_MAX_WAIT_MS));
    watchers.push_back(RuntimeWatchClient {
        stream: client.stream,
        known_digest,
        deadline: (Instant::now() + Duration::from_millis(wait_ms)).min(client.deadline),
    });
}

impl RuntimeConnections {
    /// The soonest a parked watch must be re-armed, for the idle budget.
    ///
    /// Held reply leases are included in the broker's idle deadline even if
    /// no launch, terminate or running-set change arrives.
    pub(crate) fn earliest_watch_deadline(&self) -> Option<Instant> {
        self.watchers.iter().map(|watcher| watcher.deadline)
            .chain(self.transactions.iter().map(|watcher| watcher.deadline))
            .chain(self.launch_queue.iter().map(|launch| launch.deadline))
            .min()
    }
}

/// Answer every parked watch the running set has moved past, and re-arm the
/// ones whose budget ran out.
///
/// Called once per broker pass, so a watcher learns about a launch or an exit
/// within one pass rather than within its own polling interval. Reuse the
/// canonical wire projection until a mutation invalidates it; never rehash an
/// unchanged running set just because a different phase woke the broker.
pub(crate) fn service_running_program_watchers(
    connections: &mut RuntimeConnections,
    state: &BrokerState,
) -> bool {
    if connections.watchers.is_empty() {
        return false;
    }

    let view = state.running.wire();
    let programs = &view.programs;
    let digest = view.digest;
    let now = Instant::now();
    let mut answered = false;
    for _ in 0..connections.watchers.len() {
        let Some(mut watcher) = connections.watchers.pop_front() else {
            break;
        };
        if digest == watcher.known_digest && now < watcher.deadline {
            connections.watchers.push_back(watcher);
            continue;
        }
        answered = true;
        // The watcher owns exactly one terminal frame. A partial failed
        // write is terminal for this socket; never append an error frame.
        let _ = write_running_programs(&mut watcher.stream, OP_WATCH_RUNNING_PROGRAMS, programs);
    }
    answered
}

/// The broker owns both enrollment and worker-outcome publication. Launch
/// and termination worker mailboxes wake the broker before this phase; an
/// already-terminal result never parks and no transition crosses admission.
pub(crate) fn service_transaction_watchers(connections: &mut RuntimeConnections, state: &BrokerState) -> bool {
    let now = Instant::now();
    let mut answered = false;
    for _ in 0..connections.transactions.len() {
        let Some(mut watch) = connections.transactions.pop_front() else { break };
        let outcome = state.runtime_transactions.outcome(watch.key).unwrap_or(Outcome::Unknown);
        if matches!(outcome, Outcome::Queued | Outcome::Admitted) && now < watch.deadline {
            connections.transactions.push_back(watch);
            continue;
        }
        answered = true;
        write_mutation_outcome(&mut watch.stream, watch.op, outcome);
    }
    answered
}


pub(super) fn write_running_programs(
    stream: &mut impl Write,
    op: u16,
    programs: &[RuntimeRunningProgram],
) -> Result<(), i32> {
    debug_assert!(op_carries_program_payload(op));
    let response = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op,
        status: 0,
        count: u32::try_from(programs.len()).map_err(|_| libc::EOVERFLOW)?,
    };
    let header = crate::util::as_bytes(&response);
    // SAFETY: RuntimeRunningProgram is repr(C), has a const-asserted size of
    // 184 bytes and no padding, and every element is fully initialized.
    let payload = unsafe {
        std::slice::from_raw_parts(programs.as_ptr().cast::<u8>(), std::mem::size_of_val(programs))
    };
    let frame_len = header.len().checked_add(payload.len()).ok_or(libc::EOVERFLOW)?;
    let mut frame = Vec::new();
    frame.try_reserve_exact(frame_len).map_err(|_| libc::ENOMEM)?;
    frame.extend_from_slice(header);
    frame.extend_from_slice(payload);
    // AF_UNIX is kernel-local. Hand it one complete bounded frame instead of
    // separate header/payload writes, reducing syscall and copy-setup work
    // when the whole frame fits. A short write may still require retries;
    // errors remain terminal and must never append a second error envelope.
    stream.write_all(&frame).map_err(crate::util::io_errno)
}

