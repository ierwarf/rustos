//! Runtime-control socket admission and bounded command dispatch.
//!
//! - **Owner:** `runtimed` owns desktop/session control policy.
//! - **Boundary:** Local socket peers, frame lengths, command payloads, and
//!   claimed process identities are untrusted.
//! - **Lifecycle:** Accept, obtain kernel peer credentials, authorize live
//!   role, parse exact frame, dispatch, reply, and close/revoke on process exit.
//! - **Concurrency:** Connection work is bounded; no global runtime-state lock
//!   is held across blocking I/O or process-control IPC. `accept4` and
//!   `SO_PEERCRED` run on a dedicated acceptor thread and reach the broker
//!   through a bounded queue. AF_UNIX data I/O is kernel-local in the current
//!   implementation. Admitted-client nonblocking reads and reply writes remain
//!   on the broker; they are not netd service RPCs.
//! - **Failure:** Partial/malformed frame, unauthorized peer, timeout, queue
//!   pressure, command failure, and owner exit close without state confusion.
//! - **Forbidden:** No path/name authorization, unbounded allocation, implicit
//!   admin, ambiguous framing, or stale uiserver role.
//! - **Evidence:** `runtime-control-ingress`.
use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::runtime_transactions::{Outcome, TransactionKey};
use runtime_control::protocol::{MAX_RUNTIME_TRANSACTION_WATCHERS, MAX_TRANSACTION_LIFETIME_NS, REQUEST_FLAG_QUERY};
use runtime_control::RuntimeRunningProgram;
use rustos_user_abi::syscall::IPC_SERVICE_UISERVER;

use super::classes::SOCKET_REQUEST_BUDGET;
use super::turn::{drain_budgeted, Served};
#[cfg(test)]
use super::{running_programs_digest, MAX_RUNTIME_PROGRAMS};
use super::{
    boot_line, op_carries_program_payload, LAUNCH_TARGET_NEW_SESSION,
    MAX_LAUNCH_RETRY_BACKOFF, MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK, MAX_RUNTIME_WATCHERS, OP_NOTIFY_READY,
    OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, OP_SNAPSHOT_RUNNING_PROGRAMS,
    OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF,
    RUNTIME_WATCH_MAX_WAIT_MS, SERVICE_REQUEST_TIMEOUT, STORAGE_NOT_READY_RETRY_BACKOFF,
    UI_SERVER_EXEC_PATH,
};
use super::{BrokerState, LaunchEntry, RuntimeRequest, RuntimeResponse};


mod dispatch;
mod ingress_unix;
mod policy_launch;
#[cfg(test)]
mod tests;
mod watchers;

pub(crate) use dispatch::{service_listener, service_queued_rpc_launches};
pub(crate) use ingress_unix::{accept_runtime_client, bind_listener, read_request_progress, write_runtime_error};
pub(crate) use policy_launch::{ensure_policy_launches, schedule_launch_retry, schedule_launch_retry_after_dispatch};
pub(crate) use watchers::{service_running_program_watchers, service_transaction_watchers};
#[cfg(test)]
use dispatch::{dispatch_request, handle_ready, runtime_request_role_authorized, service_mutation, QueuedRpcLaunch};
#[cfg(test)]
use policy_launch::{launch_may_precede_ui_ready, launch_retry_backoff, volume_wait_holds};
#[cfg(test)]
use watchers::{begin_running_program_watch, write_running_programs, RuntimeWatchClient, TransactionWatch};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RuntimePeerCredentials {
    pub(super) pid: i32,
}

/// A connection with its request frame, as the ingress thread builds it and the
/// broker loop consumes it. `permit` is the class slot the request occupies
/// while it waits for and is served by the broker; dropping the client frees it.
pub(super) struct PendingRuntimeClient {
    pub(super) stream: UnixStream,
    pub(super) peer: RuntimePeerCredentials,
    pub(super) request: RuntimeRequest,
    pub(super) bytes_read: usize,
    pub(super) deadline: Instant,
    pub(super) permit: Option<rustos_svc_runtime::admission::Permit<'static>>,
}

/// A watch whose reply is deliberately owed rather than sent.
///
/// The caller asked to be told when the running set stops matching
/// `known_digest`. Until that happens there is nothing truthful to say, so the
/// connection is retained and answered later - the reply capability is the open
/// socket. `deadline` is the point at which the server re-arms the caller
/// instead of continuing to hold it, which is what keeps a held socket
/// distinguishable from a hung server.

pub(super) struct RuntimeConnections {
    pub(super) watchers: VecDeque<watchers::RuntimeWatchClient>,
    pub(super) transactions: VecDeque<watchers::TransactionWatch>,
    pub(super) launch_queue: VecDeque<dispatch::QueuedRpcLaunch>,
    /// Complete requests handed over by the ingress thread. The broker never
    /// accepts, never reads a partial frame and never waits on a client: a
    /// request appears here only when it is whole, already authenticated at
    /// the kernel level (peer credentials) and already holding its class slot.
    pub(super) ready: Receiver<PendingRuntimeClient>,
    pub(super) ingress_stop_reported: bool,
}

impl RuntimeConnections {
    /// Move the listener onto the ingress thread and return the broker's side
    /// of the hand-over. Per-class limits bound the queue, so a flood is
    /// refused with `EBUSY` before it reaches this loop.
    pub(super) fn with_ingress(listener: UnixListener) -> Result<Self, i32> {
        let ready = super::ingress::start(
            listener,
            &super::classes::LIMITS,
            super::wake::handle(),
            SERVICE_REQUEST_TIMEOUT,
        )?;
        Ok(Self::from_receiver(ready))
    }

    fn from_receiver(ready: Receiver<PendingRuntimeClient>) -> Self {
        Self {
            watchers: VecDeque::with_capacity(MAX_RUNTIME_WATCHERS),
            transactions: VecDeque::with_capacity(MAX_RUNTIME_TRANSACTION_WATCHERS),
            launch_queue: VecDeque::with_capacity(dispatch::MAX_QUEUED_RPC_LAUNCHES),
            ready,
            ingress_stop_reported: false,
        }
    }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RequestReadProgress {
    Pending,
    Complete,
}
