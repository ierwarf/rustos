//! Budgeted runtime-control request admission, authorization, and mutation queuing.
//!
//! - **Owner:** `runtimed` authorizes live uiserver/logical-admin peers and manages RPC transactions.
//! - **Boundary:** Request versions, opcodes, deadlines, and mutable catalog entries are untrusted.
//! - **Lifecycle:** Drain budgeted requests from ingress, admit, execute/queue/watch, reply once.
//! - **Concurrency:** Ingress thread handles accept/read; broker loop owns dispatch and queues.
//! - **Failure:** Expired/unauthorized/malformed requests return explicit error envelopes.
//! - **Forbidden:** Implicit admin, stale dependency snapshots, or skipping transaction admission.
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

use super::ingress_unix::write_runtime_error;
use super::watchers::{begin_running_program_watch, write_running_programs, RuntimeWatchClient, TransactionWatch};
use super::{PendingRuntimeClient, RuntimeConnections, RuntimePeerCredentials};

pub(super) const MAX_QUEUED_RPC_LAUNCHES: usize = 16;

/// Broker-owned launch awaiting the local launch worker slot or a runtime
/// dependency. No image has been started. The original transaction and peer
/// remain the authority.
///
/// `runtime_deps` is the catalog's dependency list at admission. The entry is
/// runnable only while every dependency is running or has launched once; that
/// predicate is re-read on each broker turn, and a dependency only changes in
/// a turn the launch worker's finish (or the reaper) already produced, so no
/// timer re-asks for it. A dependency that never appears ends at `deadline`.
pub(super) struct QueuedRpcLaunch {
    pub(super) request: RuntimeRequest,
    pub(super) peer: RuntimePeerCredentials,
    pub(super) key: TransactionKey,
    pub(super) deadline: Instant,
    pub(super) package_id: String,
    pub(super) desktop_file_id: String,
    pub(super) runtime_deps: Vec<String>,
}

impl QueuedRpcLaunch {
    fn runnable(&self, running: &std::collections::BTreeSet<String>, state: &BrokerState) -> bool {
        !state.launches.conflicts(&self.package_id, &self.desktop_file_id)
            && crate::catalog::runtime_deps_satisfied(&self.runtime_deps, running, &state.launched_once)
    }
}


/// Serve the complete requests the ingress thread has handed over, at most
/// [`SOCKET_REQUEST_BUDGET`] per loop turn.
///
/// Never accepts, reads a partial frame or waits on a peer, so its cost is the
/// dispatch of requests that are already whole. The budget is what keeps a
/// socket burst from starving the session endpoint and worker completions:
/// when it is spent the turn reports `more`, the loop takes another turn
/// without parking, and the other sources get their share in between.
pub(crate) fn service_listener(
    connections: &mut RuntimeConnections,
    state: &mut BrokerState,
) -> Served {
    // While the signed launch catalog is the next thing the loop owes, serve
    // one request per turn so a background snapshot client cannot delay the
    // first desktop launch after the catalog-ready transition.
    let budget = if state.ui_ready && !state.launch_catalog_loaded {
        1
    } else {
        SOCKET_REQUEST_BUDGET
    };
    let RuntimeConnections {
        ready,
        watchers,
        transactions,
        launch_queue,
        ingress_stop_reported,
        ..
    } = connections;
    drain_budgeted(budget, || match ready.try_recv() {
        Ok(client) => {
            serve_ready_client(client, state, watchers, transactions, launch_queue);
            true
        }
        Err(TryRecvError::Empty) => false,
        Err(TryRecvError::Disconnected) => {
            // The ingress thread ended, so the control socket is dead.
            // Say so once rather than pretend it is idle.
            if !*ingress_stop_reported {
                *ingress_stop_reported = true;
                observability_client::error!(
                    "runtimed",
                    service,
                    "control socket ingress stopped"
                );
            }
            false
        }
    })
}

/// Dispatch one complete request. The client's class permit is released when
/// it drops at the end of this call. Each kind of parked watch keeps only its
/// stream and its immutable watch target, in a separately bounded pool.
fn serve_ready_client(
    mut client: PendingRuntimeClient,
    state: &mut BrokerState,
    watchers: &mut VecDeque<RuntimeWatchClient>,
    transactions: &mut VecDeque<TransactionWatch>,
    launch_queue: &mut VecDeque<QueuedRpcLaunch>,
) {
    if Instant::now() >= client.deadline {
        write_runtime_error(&mut client.stream, libc::ETIMEDOUT);
        return;
    }
    if let Err(err) = admit_request(&client.request, client.peer, state) {
        write_runtime_error(&mut client.stream, err);
        return;
    }
    let anchor = Instant::now();
    let now_ns = match runtime_control::monotonic_nanos() {
        Ok(now) => now,
        Err(err) => {
            write_runtime_error(&mut client.stream, err);
            return;
        }
    };
    if client.request.deadline_ns <= now_ns
        || client.request.deadline_ns - now_ns > MAX_TRANSACTION_LIFETIME_NS
    {
        write_runtime_error(&mut client.stream, libc::ETIMEDOUT);
        return;
    }
    let remaining = Duration::from_nanos(client.request.deadline_ns - now_ns);
    client.deadline = client.deadline.min(anchor + remaining);
    if matches!(
        client.request.op,
        OP_REQUEST_LAUNCH_PATH | OP_REQUEST_TERMINATE
    ) {
        if let Some(key) = service_mutation(&mut client, state, now_ns, launch_queue) {
            if transactions.len() >= MAX_RUNTIME_TRANSACTION_WATCHERS {
                write_runtime_error(&mut client.stream, libc::EBUSY);
            } else {
                let park = Duration::from_millis(u64::from(client.request.wait_ms.min(RUNTIME_WATCH_MAX_WAIT_MS)));
                transactions.push_back(TransactionWatch {
                    stream: client.stream,
                    key,
                    op: client.request.op,
                    deadline: (Instant::now() + park).min(client.deadline),
                });
            }
        }
        return;
    }
    if client.request.op == OP_WATCH_RUNNING_PROGRAMS {
        begin_running_program_watch(client, state, watchers);
        return;
    }
    if let Err((err, response_started)) =
        dispatch_request(&mut client.stream, client.request, state)
    {
        // A nonblocking write_all can send a *prefix* before it
        // fails with EAGAIN. Appending another error frame would
        // corrupt the response stream. Only pre-write rejections
        // are allowed to transmit a fresh terminal error.
        if !response_started {
            write_runtime_error(&mut client.stream, err);
        }
    }
}


pub(super) fn runtime_request_role_authorized(op: u16, is_uiserver: bool, is_logical_admin: bool) -> bool {
    match op {
        OP_NOTIFY_READY => is_uiserver,
        OP_SNAPSHOT_RUNNING_PROGRAMS
        | OP_WATCH_RUNNING_PROGRAMS
        | OP_REQUEST_LAUNCH_PATH
        | OP_REQUEST_TERMINATE => is_uiserver || is_logical_admin,
        _ => false,
    }
}

fn authorize_runtime_request(
    request: &RuntimeRequest,
    peer: RuntimePeerCredentials,
    state: &BrokerState,
) -> Result<(), i32> {
    if peer.pid <= 0 {
        return Err(libc::EACCES);
    }
    let is_logical_admin = state
        .running
        .get(&peer.pid)
        .is_some_and(|process| process.logical_admin);
    // Avoid an IPC lookup to the service registry when the caller is already
    // authenticated as logical_admin and the opcode does not require uiserver.
    if request.op != OP_NOTIFY_READY && is_logical_admin {
        return if runtime_request_role_authorized(request.op, false, true) {
            Ok(())
        } else {
            Err(libc::EACCES)
        };
    }
    let peer_pid = peer.pid as u64;
    let is_uiserver =
        rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_UISERVER, peer_pid) >= 0;
    if runtime_request_role_authorized(request.op, is_uiserver, is_logical_admin) {
        Ok(())
    } else {
        Err(libc::EACCES)
    }
}

/// Everything a request must survive before any handler sees it: the wire
/// version, the shape rules for its opcode, and the peer's live role. Split
/// from dispatch because a watch is admitted the same way as every other
/// request but is not answered the same way.
fn admit_request(
    request: &RuntimeRequest,
    peer: RuntimePeerCredentials,
    state: &BrokerState,
) -> Result<(), i32> {
    if request.version != PROTOCOL_VERSION {
        return Err(libc::EPROTO);
    }
    crate::util::validate_runtime_request(request)?;
    authorize_runtime_request(request, peer, state)
}

/// The second result bit tells the broker whether an outbound response may
/// already have partially reached the peer. Only a pre-write policy rejection
/// can be followed by a fresh error envelope on the same stream.
pub(super) fn dispatch_request(
    stream: &mut UnixStream,
    request: RuntimeRequest,
    state: &mut BrokerState,
) -> Result<(), (i32, bool)> {
    let mut response_started = false;
    let result = match request.op {
        OP_SNAPSHOT_RUNNING_PROGRAMS => {
            response_started = true;
            write_running_programs(
                stream,
                OP_SNAPSHOT_RUNNING_PROGRAMS,
                &state.running.wire().programs,
            )
        }

        OP_NOTIFY_READY => handle_ready(stream, state, request),
        _ => Err(libc::EINVAL),
    };
    result.map_err(|err| (err, response_started))
}


/// Record admission before invoking any side-effect, and retain the result even
/// when sending a reply fails or the client disconnects.
pub(super) fn service_mutation(
    client: &mut PendingRuntimeClient,
    state: &mut BrokerState,
    now_ns: u64,
    launch_queue: &mut VecDeque<QueuedRpcLaunch>,
) -> Option<TransactionKey> {
    let request = client.request;
    let query = request.flags == REQUEST_FLAG_QUERY;
    let admission = state
        .runtime_transactions
        .admit(client.peer.pid, request, now_ns, query);
    let (key, mut outcome, fresh) = match admission {
        Ok(value) => value,
        Err(err) => {
            write_runtime_error(&mut client.stream, err);
            return None;
        }
    };
    if query && request.wait_ms != 0 && matches!(outcome, Outcome::Queued | Outcome::Admitted) {
        return Some(key);
    }
    if fresh {
        let anchor = Instant::now();
        let result = runtime_control::monotonic_nanos().and_then(|now| {
            let left = request
                .transaction_deadline_ns
                .checked_sub(now)
                .ok_or(libc::ETIMEDOUT)?;
            if left == 0 {
                return Err(libc::ETIMEDOUT);
            }
            let transaction_deadline = anchor + Duration::from_nanos(left);
            if Instant::now() >= client.deadline || Instant::now() >= transaction_deadline {
                return Err(libc::ETIMEDOUT);
            }
            if request.op == OP_REQUEST_LAUNCH_PATH {
                let entry = resolve_rpc_launch(state, &request)?;
                // A missing dependency waits for an event rather than making
                // the client retry; runnable queued requests keep FIFO.
                let must_queue = !state.launches.has_capacity()
                    || state.launches.conflicts(&entry.package_id, &entry.desktop_file_id)
                    || ((!entry.runtime_deps.is_empty() || !launch_queue.is_empty()) && {
                        let running = crate::catalog::running_packages(state);
                        !crate::catalog::runtime_deps_satisfied(
                            &entry.runtime_deps, &running, &state.launched_once,
                        ) || launch_queue
                            .iter()
                            .any(|queued| queued.runnable(&running, state))
                    });
                if must_queue {
                    if launch_queue.len() >= MAX_QUEUED_RPC_LAUNCHES {
                        return Err(libc::EBUSY);
                    }
                    launch_queue.push_back(QueuedRpcLaunch {
                        request, peer: client.peer, key, deadline: transaction_deadline,
                        package_id: entry.package_id,
                        desktop_file_id: entry.desktop_file_id,
                        runtime_deps: entry.runtime_deps,
                    });
                    return Ok(());
                }
                // Carry the same already-checked image to the worker. A
                // second lookup can rescan the mutable external-app volume.
                start_resolved_rpc_launch(
                    state, entry, key, transaction_deadline, request.transaction_deadline_ns,
                )
            } else {
                // Admission only: the kills run on the terminate worker and
                // `terminate_worker::service` finishes this record.
                let deadline = transaction_deadline;
                crate::terminate_worker::begin(
                    state,
                    key,
                    request.target_kind,
                    request.target_value,
                    deadline,
                )
            }
        });
        if result.is_err() {
            outcome = match result {
                Err(libc::EOWNERDEAD) => Outcome::Unknown,
                result => Outcome::Finished(result),
            };
            state.runtime_transactions.finish(key, outcome);
        }
    }
    if Instant::now() < client.deadline {
        write_mutation_outcome(&mut client.stream, request.op, outcome);
    }
    None
}

fn start_resolved_rpc_launch(
    state: &mut BrokerState,
    entry: LaunchEntry,
    key: TransactionKey,
    deadline: Instant,
    deadline_ns: u64,
) -> Result<(), i32> {
    if Instant::now() >= deadline || runtime_control::monotonic_nanos()? >= deadline_ns {
        return Err(libc::ETIMEDOUT);
    }
    crate::spawn::begin_rpc_launch(state, entry, key, deadline, deadline_ns)
}

/// Launch worker publication makes the slot runnable. The only time-based
/// visit needed by queued requests themselves is their original deadline.
pub(crate) fn service_queued_rpc_launches(connections: &mut RuntimeConnections, state: &mut BrokerState) -> bool {
    let now = Instant::now();
    let queue = &mut connections.launch_queue;
    let before = queue.len();
    queue.retain(|launch| {
        if now >= launch.deadline {
            state.runtime_transactions.finish(launch.key, Outcome::Finished(Err(libc::ETIMEDOUT)));
            false
        } else {
            true
        }
    });
    let mut progress = before != queue.len();
    if queue.is_empty() || !state.launches.has_capacity() { return progress; }
    let running = crate::catalog::running_packages(state);
    for _ in 0..crate::classes::SOCKET_REQUEST_BUDGET {
        if !state.launches.has_capacity() { break; }
        // FIFO among runnable entries; one waiting for a dependency never
        // holds back the others.
        let Some(index) = queue.iter().position(|launch| launch.runnable(&running, state)) else { break };
        let Some(launch) = queue.remove(index) else { break };
        let key = launch.key;
        let result = authorize_runtime_request(&launch.request, launch.peer, state).and_then(|()| {
            if Instant::now() >= launch.deadline
                || runtime_control::monotonic_nanos()? >= launch.request.transaction_deadline_ns
            {
                return Err(libc::ETIMEDOUT);
            }
            // A queue wait is a real boundary: a mutable manifest can be
            // replaced while parked. The admission snapshot is only a
            // wake-selection hint, not authority to launch stale metadata.
            let entry = resolve_rpc_launch(state, &launch.request)?;
            if !crate::catalog::runtime_deps_satisfied(
                &entry.runtime_deps, &running, &state.launched_once,
            ) {
                return Err(libc::EAGAIN);
            }
            if state.launches.conflicts(&entry.package_id, &entry.desktop_file_id) {
                // Resolution changed identity while queued. Keep the original
                // transaction and FIFO position, but wait on the current owner.
                queue.insert(index, QueuedRpcLaunch {
                    package_id: entry.package_id,
                    desktop_file_id: entry.desktop_file_id,
                    runtime_deps: entry.runtime_deps,
                    ..launch
                });
                return Ok(());
            }
            start_resolved_rpc_launch(
                state, entry, key, launch.deadline, launch.request.transaction_deadline_ns,
            )
        });
        if let Err(err) = result {
            let outcome = if err == libc::EOWNERDEAD { Outcome::Unknown } else { Outcome::Finished(Err(err)) };
            state.runtime_transactions.finish(key, outcome);
        }
        progress = true;
    }
    progress
}

pub(super) fn write_mutation_outcome(stream: &mut UnixStream, op: u16, outcome: Outcome) {
    let status = match outcome {
        Outcome::Queued => -libc::EINPROGRESS,
        Outcome::Admitted => -libc::EALREADY,
        Outcome::Finished(Ok(())) => 0,
        Outcome::Finished(Err(err)) => -err,
        Outcome::Unknown => -libc::EOWNERDEAD,
    };
    let _ = crate::util::write_response(
        stream,
        RuntimeResponse { version: PROTOCOL_VERSION, op, status, count: 0 },
    );
}

fn resolve_rpc_launch(state: &BrokerState, request: &RuntimeRequest) -> Result<LaunchEntry, i32> {
    if request.target_kind != LAUNCH_TARGET_NEW_SESSION {
        return Err(libc::EOPNOTSUPP);
    }
    let target = crate::util::request_path(request)?;
    let metadata = crate::catalog::resolve_program_request(state, target)?;
    Ok(LaunchEntry {
        package_id: metadata.package_id,
        desktop_file_id: metadata.desktop_file_id,
        display_name: metadata.display_name,
        exec: metadata.exec,
        runtime_deps: metadata.runtime_deps,
        restart: false,
        weight_micros: metadata.weight_micros,
        logical_admin: metadata.logical_admin,
        console_hosted: metadata.console_hosted,
        args: metadata.args,
        env: metadata.env,
        application_request: metadata.application_request,
        private_smp_qualification: None,
    })
}

pub(super) fn handle_ready(
    stream: &mut UnixStream,
    state: &mut BrokerState,
    request: RuntimeRequest,
) -> Result<(), i32> {
    if request.target_kind != READY_COMPONENT_UI_SERVER {
        return Err(libc::EOPNOTSUPP);
    }
    // Record the edge before acknowledging it: the ack means "runtimed holds
    // this", so it must not be sent for state that could still be lost.
    // Retries are idempotent; only the first one is logged.
    if !state.ui_ready {
        state.ui_ready = true;
        observability_client::info!("runtimed", service, "ui ready received");
        boot_line("runtimed: ui ready received");
    }
    // A client that already gave up (closed the stream) loses only the ack:
    // the edge is recorded, and its retry is a no-op.
    if let Err(errno) = crate::util::write_response(stream, ready_ack()) {
        boot_line(&format!("runtimed: ui ready ack not delivered errno={errno}"));
    }
    Ok(())
}

/// The acknowledgement of a recorded `OP_NOTIFY_READY` (wire version 2).
fn ready_ack() -> RuntimeResponse {
    RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_NOTIFY_READY,
        status: 0,
        count: 0,
    }
}

