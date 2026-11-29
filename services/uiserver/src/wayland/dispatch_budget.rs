//! Per-turn Wayland request budget.
//!
//! The pinned backend's `dispatch_single_client` drains a client until
//! `WouldBlock`, so bounding the number of *clients* visited bounds nothing: one
//! chatty client (Chrome) keeps the UI thread inside protocol dispatch for as
//! long as it can refill its socket. The compositor therefore dispatches through
//! the patched backend's limited entry point and owns the policy here:
//!
//! * a turn dispatches at most [`MAX_WAYLAND_REQUESTS_PER_TURN`] requests, in
//!   slices of at most [`MAX_WAYLAND_REQUESTS_PER_SLICE`] per client visit;
//! * only clients reported readable by the backend poll set, or known to hold
//!   buffered requests, are visited (no `WouldBlock` probe of idle clients);
//! * a client whose slice ended on the limit (not on an empty socket) is
//!   *requeued*: its remaining requests sit in the backend's in-memory buffer
//!   and the poll fd will never report them, so the scheduler remembers it and
//!   the caller wakes the UI loop instead of waiting for an epoll edge;
//! * the ring cursor persists across turns, so clients are served round-robin
//!   and a client cut off by the turn budget is first in line next turn.
//!
//! Requests are never lost or reordered inside a client: a limited stop resumes
//! at the next undelivered message.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};

/// Requests dispatched per compositor turn, across all clients. The unit is one
/// decoded wire message (a request on any object, including `wl_display` and
/// `wl_registry`); bytes are not bounded separately because the backend reads a
/// message only when it dispatches it.
pub(super) const MAX_WAYLAND_REQUESTS_PER_TURN: usize = 64;
/// Requests dispatched per client visit. Smaller than the turn budget so a
/// quiet client behind a chatty one is served inside the same turn.
pub(super) const MAX_WAYLAND_REQUESTS_PER_SLICE: usize = 16;

/// Outcome of one bounded client visit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Slice {
    pub(super) dispatched: usize,
    /// The limit, not an empty socket, ended the visit.
    pub(super) exhausted: bool,
}

pub(super) trait SliceDispatcher<K> {
    /// Dispatch at most `max_requests` (>= 1) requests from `client`.
    /// `Err(WouldBlock)` means nothing was readable; any other error means the
    /// client is gone and must be cleaned up by the caller.
    fn dispatch_slice(&mut self, client: &K, max_requests: usize) -> io::Result<Slice>;
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct TurnStats {
    /// Requests dispatched this turn (always <= the turn budget).
    pub(super) dispatched: usize,
    /// Client visits made.
    pub(super) slices: usize,
    /// Visits that ended on the limit and left the client requeued.
    pub(super) exhausted_slices: usize,
    /// Visits that found nothing to read (stale or spurious readiness).
    pub(super) empty_slices: usize,
    /// Candidates the turn budget left unvisited or still holding requests.
    pub(super) deferred: usize,
    /// Clients known to hold buffered requests when the turn ended.
    pub(super) requeued: usize,
}

pub(super) struct TurnOutcome<K> {
    pub(super) stats: TurnStats,
    /// Clients whose dispatch failed; already removed from the scheduler.
    pub(super) failed: Vec<(K, io::Error)>,
}

pub(super) struct DispatchScheduler<K> {
    /// Every live client. The front is the next client to consider, so the
    /// ring itself is the persistent round-robin cursor.
    ring: VecDeque<K>,
    /// Clients whose last slice ended on the limit.
    buffered: Vec<K>,
}

impl<K: Clone + PartialEq> DispatchScheduler<K> {
    pub(super) fn new() -> Self {
        Self {
            ring: VecDeque::new(),
            buffered: Vec::new(),
        }
    }

    pub(super) fn insert(&mut self, client: K) {
        self.ring.push_back(client);
    }

    /// Forget a client that disconnected outside a dispatch.
    #[cfg(test)]
    pub(super) fn remove(&mut self, client: &K) {
        self.ring.retain(|known| known != client);
        self.buffered.retain(|known| known != client);
    }

    pub(super) fn len(&self) -> usize {
        self.ring.len()
    }

    /// Whether a requeued client needs another turn without any socket edge.
    pub(super) fn has_requeued(&self) -> bool {
        !self.buffered.is_empty()
    }

    /// Run one turn. `ready` is the backend's readable set; `None` means
    /// readiness is unknown (poll failure) and every client is a candidate.
    pub(super) fn run_turn<D: SliceDispatcher<K>>(
        &mut self,
        dispatcher: &mut D,
        ready: Option<&[K]>,
        request_budget: usize,
        slice_cap: usize,
    ) -> TurnOutcome<K> {
        let mut stats = TurnStats::default();
        let mut failed = Vec::new();
        let slice_cap = slice_cap.max(1);
        let mut active: VecDeque<K> = self
            .ring
            .iter()
            .filter(|client| {
                ready.map_or(true, |ready| ready.contains(client)) || self.buffered.contains(client)
            })
            .cloned()
            .collect();
        let mut remaining = request_budget;
        let mut last_served: Option<K> = None;
        while remaining > 0 {
            let Some(client) = active.pop_front() else {
                break;
            };
            let quantum = remaining.min(slice_cap);
            stats.slices += 1;
            match dispatcher.dispatch_slice(&client, quantum) {
                Ok(slice) => {
                    debug_assert!(slice.dispatched <= quantum);
                    let used = slice.dispatched.min(quantum);
                    remaining -= used;
                    stats.dispatched += used;
                    if used == 0 {
                        stats.empty_slices += 1;
                    }
                    if slice.exhausted {
                        stats.exhausted_slices += 1;
                        if !self.buffered.contains(&client) {
                            self.buffered.push(client.clone());
                        }
                        // Still in this turn's round-robin while budget lasts.
                        active.push_back(client.clone());
                    } else {
                        self.buffered.retain(|known| known != &client);
                    }
                    last_served = Some(client);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    stats.empty_slices += 1;
                    self.buffered.retain(|known| known != &client);
                    last_served = Some(client);
                }
                Err(err) => {
                    self.buffered.retain(|known| known != &client);
                    self.ring.retain(|known| known != &client);
                    failed.push((client, err));
                }
            }
        }
        stats.deferred = active.len();
        // Persist the cursor: a candidate the budget cut off is next; otherwise
        // the client served last goes to the back.
        if let Some(next) = active.front() {
            self.rotate_to_front(next);
        } else if let Some(last) = last_served.as_ref() {
            self.rotate_after(last);
        }
        stats.requeued = self.buffered.len();
        TurnOutcome { stats, failed }
    }

    fn rotate_to_front(&mut self, client: &K) {
        if let Some(position) = self.ring.iter().position(|known| known == client) {
            self.ring.rotate_left(position);
        }
    }

    fn rotate_after(&mut self, client: &K) {
        if let Some(position) = self.ring.iter().position(|known| known == client) {
            self.ring.rotate_left(position + 1);
        }
    }

    #[cfg(test)]
    fn order(&self) -> Vec<K> {
        self.ring.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{DispatchScheduler, Slice, SliceDispatcher};
    use std::collections::HashMap;
    use std::io::{self, ErrorKind};

    /// Fake backend: each client holds `pending` requests; a slice delivers up
    /// to the limit in order and reports `exhausted` when it stopped on it.
    #[derive(Default)]
    struct Fake {
        pending: HashMap<u32, Vec<u32>>,
        delivered: HashMap<u32, Vec<u32>>,
        dead: Vec<u32>,
    }

    impl Fake {
        fn flood(&mut self, client: u32, count: u32) {
            self.pending.entry(client).or_default().extend(0..count);
        }
    }

    impl SliceDispatcher<u32> for Fake {
        fn dispatch_slice(&mut self, client: &u32, max: usize) -> io::Result<Slice> {
            if self.dead.contains(client) {
                return Err(io::Error::from(ErrorKind::BrokenPipe));
            }
            let queue = self.pending.entry(*client).or_default();
            if queue.is_empty() {
                return Err(io::Error::from(ErrorKind::WouldBlock));
            }
            let take = queue.len().min(max);
            let batch: Vec<u32> = queue.drain(..take).collect();
            self.delivered.entry(*client).or_default().extend(batch);
            Ok(Slice {
                dispatched: take,
                exhausted: take == max,
            })
        }
    }

    #[test]
    fn a_turn_never_exceeds_the_budget_and_requeues_the_remainder() {
        let mut fake = Fake::default();
        fake.flood(1, 1000);
        let mut scheduler = DispatchScheduler::new();
        scheduler.insert(1);
        let outcome = scheduler.run_turn(&mut fake, Some(&[1]), 64, 16);
        assert_eq!(outcome.stats.dispatched, 64);
        assert_eq!(outcome.stats.slices, 4);
        assert!(scheduler.has_requeued());
        assert_eq!(outcome.stats.requeued, 1);
        // No socket edge at all: the requeue alone authorizes the next turn.
        let mut turns = 1;
        while scheduler.has_requeued() {
            let outcome = scheduler.run_turn(&mut fake, Some(&[]), 64, 16);
            assert!(outcome.stats.dispatched <= 64);
            turns += 1;
            assert!(turns < 100);
        }
        assert_eq!(fake.delivered[&1], (0..1000).collect::<Vec<_>>());
        assert!(turns >= 1000 / 64);
    }

    #[test]
    fn a_quiet_client_is_served_inside_the_chatty_clients_turn() {
        let mut fake = Fake::default();
        fake.flood(1, 1000);
        fake.flood(2, 1);
        let mut scheduler = DispatchScheduler::new();
        scheduler.insert(1);
        scheduler.insert(2);
        let outcome = scheduler.run_turn(&mut fake, Some(&[1, 2]), 64, 16);
        assert_eq!(fake.delivered[&2], vec![0], "quiet client starved");
        assert!(outcome.stats.dispatched <= 64);
        // The flood got the rest of the budget in 16-request slices.
        assert_eq!(fake.delivered[&1].len(), outcome.stats.dispatched - 1);
    }

    #[test]
    fn only_ready_or_requeued_clients_are_visited() {
        let mut fake = Fake::default();
        fake.flood(2, 3);
        let mut scheduler = DispatchScheduler::new();
        for client in 1..=4 {
            scheduler.insert(client);
        }
        let outcome = scheduler.run_turn(&mut fake, Some(&[2]), 64, 16);
        assert_eq!(outcome.stats.slices, 1);
        assert_eq!(outcome.stats.dispatched, 3);
        let outcome = scheduler.run_turn(&mut fake, Some(&[]), 64, 16);
        assert_eq!(outcome.stats.slices, 0);
    }

    #[test]
    fn unknown_readiness_visits_every_client() {
        let mut fake = Fake::default();
        fake.flood(3, 2);
        let mut scheduler = DispatchScheduler::new();
        for client in 1..=3 {
            scheduler.insert(client);
        }
        let outcome = scheduler.run_turn(&mut fake, None, 64, 16);
        assert_eq!(outcome.stats.slices, 3);
        assert_eq!(outcome.stats.empty_slices, 2);
        assert_eq!(fake.delivered[&3], vec![0, 1]);
    }

    #[test]
    fn the_cursor_persists_so_a_cut_off_client_is_first_next_turn() {
        let mut fake = Fake::default();
        for client in 1..=6 {
            fake.flood(client, 100);
        }
        let ready: Vec<u32> = (1..=6).collect();
        let mut scheduler = DispatchScheduler::new();
        for client in 1..=6 {
            scheduler.insert(client);
        }
        // Budget 64, slice 16: clients 1..4 take it; 5 is first in line next.
        scheduler.run_turn(&mut fake, Some(&ready), 64, 16);
        assert_eq!(scheduler.order()[0], 5);
        scheduler.run_turn(&mut fake, Some(&ready), 64, 16);
        // 5 and 6 were served first, so every client advanced evenly.
        let counts: Vec<usize> = (1..=6).map(|c| fake.delivered[&c].len()).collect();
        assert!(counts.iter().all(|&n| n >= 16), "{counts:?}");
        assert!(counts.iter().max().unwrap() - counts.iter().min().unwrap() <= 32);
    }

    #[test]
    fn a_failed_client_is_dropped_and_reported_once() {
        let mut fake = Fake::default();
        fake.flood(1, 5);
        fake.dead.push(2);
        let mut scheduler = DispatchScheduler::new();
        scheduler.insert(1);
        scheduler.insert(2);
        let outcome = scheduler.run_turn(&mut fake, Some(&[1, 2]), 64, 16);
        assert_eq!(outcome.failed.len(), 1);
        assert_eq!(outcome.failed[0].0, 2);
        assert_eq!(scheduler.len(), 1);
        let outcome = scheduler.run_turn(&mut fake, None, 64, 16);
        assert!(outcome.failed.is_empty());
    }

    #[test]
    fn requeue_clears_when_the_client_drains() {
        let mut fake = Fake::default();
        fake.flood(1, 16);
        let mut scheduler = DispatchScheduler::new();
        scheduler.insert(1);
        // Exactly one slice of 16: exhausted by definition, then empty.
        let outcome = scheduler.run_turn(&mut fake, Some(&[1]), 64, 16);
        assert_eq!(outcome.stats.dispatched, 16);
        assert!(!scheduler.has_requeued(), "second visit found it empty");
        assert_eq!(outcome.stats.empty_slices, 1);
    }

    #[test]
    fn removed_clients_leave_no_requeue_behind() {
        let mut fake = Fake::default();
        fake.flood(1, 1000);
        let mut scheduler = DispatchScheduler::new();
        scheduler.insert(1);
        scheduler.run_turn(&mut fake, Some(&[1]), 32, 16);
        assert!(scheduler.has_requeued());
        scheduler.remove(&1);
        assert!(!scheduler.has_requeued());
        assert_eq!(scheduler.len(), 0);
    }
}
