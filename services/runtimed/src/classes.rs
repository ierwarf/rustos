//! Work classes and their admission limits for the runtime-control socket.
//!
//! - **Owner:** runtimed. The classes are service policy; the counting
//!   primitive ([`ClassLimit`]) is shared plumbing and knows no class.
//! - **Boundary:** a class is chosen from the opcode and query flag only, by
//!   the ingress thread, before the broker loop sees the request. Nothing a
//!   client writes can raise a limit or pick another class's capacity.
//! - **Lifecycle:** a [`Permit`] is taken when a complete request is queued for
//!   the broker and released when the broker finishes dispatching it (or the
//!   client is refused, disconnects or times out).
//! - **Failure:** at its limit a class refuses with `EBUSY` straight from the
//!   ingress thread. That is `OperationPhase::NotAccepted`: the request was
//!   never admitted, no transaction record exists, and the same identity may
//!   be submitted again inside its own remaining deadline.
//!
//! # Execution limits
//! Queue limits bound what waits for the broker. What *executes* is bounded by
//! structure, not a counter: one launch (`BrokerState::launch_in_flight`) and
//! one termination (`BrokerState::terminate_in_flight`) at a time, each a
//! single `Option` slot owned by its worker. A second one is refused with
//! `EBUSY` before any side effect, which is `NotAccepted`.
//!
//! # Why classes (R1, R8)
//! A launch can occupy the single launch worker for seconds and a terminate
//! waits on procd. If every request shared one queue, a burst of either would
//! sit in front of a snapshot, a watch or a transaction *query*, and a client
//! that only wants a bounded local answer would wait on a peer it never named.
//! Each class therefore owns separate queue capacity: SHORT work can never be
//! displaced by SLOW work, and SLOW work is refused cheaply instead of queued
//! without bound.

use runtime_control::protocol::{OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, REQUEST_FLAG_QUERY};
use rustos_svc_runtime::admission::ClassLimit;

/// Connections accepted whose request frame is still incomplete. Bounds the
/// descriptors one stalled or hostile peer population can pin.
pub(crate) const ACCEPT_LIMIT: u32 = 16;
/// Complete launch requests waiting for the broker loop.
pub(crate) const LAUNCH_QUEUE_LIMIT: u32 = 4;
/// Complete terminate requests waiting for the broker loop.
pub(crate) const TERMINATE_QUEUE_LIMIT: u32 = 4;
/// Complete SHORT requests (snapshot, watch, ready, and every transaction
/// *query*) waiting for the broker loop.
pub(crate) const QUERY_QUEUE_LIMIT: u32 = 16;
/// Ready requests the broker serves per loop turn before it must visit the
/// session endpoint and worker completions again.
pub(crate) const SOCKET_REQUEST_BUDGET: usize = 8;

/// Total ready-queue capacity: every queued request holds exactly one permit,
/// so the channel can never be the thing that refuses.
pub(crate) const READY_QUEUE_CAPACITY: usize =
    (LAUNCH_QUEUE_LIMIT + TERMINATE_QUEUE_LIMIT + QUERY_QUEUE_LIMIT) as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestClass {
    /// Starts a program: SLOW (loader, rootd, procd).
    Launch,
    /// Ends programs: SLOW (procd).
    Terminate,
    /// Bounded local answers and replay queries: SHORT.
    Query,
}

impl RequestClass {
    /// Classification reads two header fields and decides nothing else; an
    /// unknown opcode is `Query` so it is rejected by the cheap path.
    pub(crate) fn of(op: u16, flags: u32) -> Self {
        let query = flags == REQUEST_FLAG_QUERY;
        match op {
            // A replay query answers from the in-memory table and must never
            // wait behind (or be refused by) the mutation it asks about.
            OP_REQUEST_LAUNCH_PATH if !query => Self::Launch,
            OP_REQUEST_TERMINATE if !query => Self::Terminate,
            _ => Self::Query,
        }
    }
}

/// The four admission counters. One instance is shared by the ingress thread
/// (which takes permits) and every dispatched request (which holds them).
pub(crate) struct ClassLimits {
    pub(crate) accept: ClassLimit,
    launch: ClassLimit,
    terminate: ClassLimit,
    query: ClassLimit,
}

impl ClassLimits {
    pub(crate) const fn new() -> Self {
        Self {
            accept: ClassLimit::new(ACCEPT_LIMIT),
            launch: ClassLimit::new(LAUNCH_QUEUE_LIMIT),
            terminate: ClassLimit::new(TERMINATE_QUEUE_LIMIT),
            query: ClassLimit::new(QUERY_QUEUE_LIMIT),
        }
    }

    pub(crate) fn queue(&self, class: RequestClass) -> &ClassLimit {
        match class {
            RequestClass::Launch => &self.launch,
            RequestClass::Terminate => &self.terminate,
            RequestClass::Query => &self.query,
        }
    }
}

pub(crate) static LIMITS: ClassLimits = ClassLimits::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_uses_only_opcode_and_query_flag() {
        assert_eq!(RequestClass::of(OP_REQUEST_LAUNCH_PATH, 0), RequestClass::Launch);
        assert_eq!(RequestClass::of(OP_REQUEST_TERMINATE, 0), RequestClass::Terminate);
        assert_eq!(
            RequestClass::of(runtime_control::protocol::OP_NOTIFY_READY, 0),
            RequestClass::Query
        );
        assert_eq!(RequestClass::of(u16::MAX, 0), RequestClass::Query);
        // A query of a mutation is SHORT work: it must not draw on the
        // capacity of the slow class it asks about.
        assert_eq!(
            RequestClass::of(OP_REQUEST_LAUNCH_PATH, REQUEST_FLAG_QUERY),
            RequestClass::Query
        );
        assert_eq!(
            RequestClass::of(OP_REQUEST_TERMINATE, REQUEST_FLAG_QUERY),
            RequestClass::Query
        );
    }

    #[test]
    fn a_full_slow_class_leaves_short_capacity_untouched() {
        let limits = ClassLimits::new();
        let launches: Vec<_> = (0..LAUNCH_QUEUE_LIMIT)
            .map(|_| limits.queue(RequestClass::Launch).try_acquire().expect("launch slot"))
            .collect();
        assert!(limits.queue(RequestClass::Launch).try_acquire().is_none());
        for _ in 0..QUERY_QUEUE_LIMIT {
            assert!(limits.queue(RequestClass::Query).try_acquire().is_some());
        }
        drop(launches);
        assert!(limits.queue(RequestClass::Launch).try_acquire().is_some());
    }

    #[test]
    fn the_ready_queue_is_never_the_refusing_limit() {
        assert_eq!(
            READY_QUEUE_CAPACITY,
            (LAUNCH_QUEUE_LIMIT + TERMINATE_QUEUE_LIMIT + QUERY_QUEUE_LIMIT) as usize
        );
    }
}
