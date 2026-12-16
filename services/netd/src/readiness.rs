//! Socket readiness linearization: dirty tracking, observation and generation
//! stamping for every netd socket.
//!
//! - **Owner:** `NetState` owns readiness observations and generations; the
//!   state lock is the linearization point and publication follows unlock.
//! - **Boundary:** Socket tokens and readiness queries come from untrusted
//!   clients; only tokens present in the tables are ever stamped.
//! - **Lifecycle:** Create/mutate marks a token dirty, the guard drop observes
//!   dirty (or all INET) sockets, stamps changes, and publishes after unlock;
//!   final close publishes once and drops the live generation.
//! - **Concurrency:** Observation and stamping run under the single state
//!   mutex; the global generation is monotonic and wakes accept only newer
//!   generations, so concurrent publishers cannot downgrade a waiter.
//! - **Failure:** Generation exhaustion exits the service for rootd restart;
//!   a missed transition (smoltcp reports none for timer-only changes) is
//!   bounded by the full sweep, requested on any reported change and at least
//!   every `INET_TIMER_SWEEP_INTERVAL`.
//! - **Forbidden:** No readiness change without a generation bump, no
//!   publication under the state lock, no silent dirty-set truncation.
//! - **Evidence:** `readiness_tests`, `local_socket_poll_tests`, and
//!   `endpoint-receiver-wakeup`.

use super::*;
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};

pub(super) struct SocketTable<T> {
    entries: BTreeMap<u64, T>,
    dirty: BTreeSet<u64>,
    /// Every identity currently in `entries` is dirty. Kept as a flag so a
    /// group dirtying costs O(1) instead of one set insertion per socket;
    /// retired identities are still recorded individually in `dirty`.
    all_dirty: bool,
}

impl<T> SocketTable<T> {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            dirty: BTreeSet::new(),
            all_dirty: false,
        }
    }

    pub(super) fn insert(&mut self, token: u64, socket: T) -> Option<T> {
        self.dirty.insert(token);
        self.entries.insert(token, socket)
    }

    pub(super) fn remove(&mut self, token: &u64) -> Option<T> {
        self.dirty.insert(*token);
        self.entries.remove(token)
    }

    pub(super) fn get_mut(&mut self, token: &u64) -> Option<&mut T> {
        self.dirty.insert(*token);
        self.entries.get_mut(token)
    }

    pub(super) fn values_mut(&mut self) -> std::collections::btree_map::ValuesMut<'_, u64, T> {
        self.mark_all_dirty();
        self.entries.values_mut()
    }

    /// Visit selected entries in one map traversal while preserving the exact
    /// dirty identities, without allocating a token list and looking them up
    /// again. Nonmatching sockets retain their previous readiness observation.
    pub(super) fn for_each_matching_mut(
        &mut self,
        mut matches: impl FnMut(&T) -> bool,
        mut visit: impl FnMut(&mut T),
    ) {
        for (&token, socket) in &mut self.entries {
            if matches(socket) {
                self.dirty.insert(token);
                visit(socket);
            }
        }
    }

    pub(super) fn mark_dirty(&mut self, token: u64) {
        if !self.all_dirty {
            self.dirty.insert(token);
        }
    }

    pub(super) fn mark_all_dirty(&mut self) {
        self.all_dirty = true;
    }

    fn has_dirty(&self) -> bool {
        self.all_dirty || !self.dirty.is_empty()
    }
}

// Deliberately no DerefMut: every mutation must retain its dirty identity.
impl<T> Deref for SocketTable<T> {
    type Target = BTreeMap<u64, T>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Readiness {
    Netlink { events: u32 },
    Inet(InetReadiness),
}

/// Records `after` as the token's observation; returns whether it changed.
/// One map descent per token, and no write when nothing changed.
fn observe(
    observations: &mut BTreeMap<u64, Readiness>,
    token: u64,
    after: Option<Readiness>,
) -> bool {
    use std::collections::btree_map::Entry;
    match (observations.entry(token), after) {
        (Entry::Occupied(mut slot), Some(after)) => {
            if *slot.get() == after {
                false
            } else {
                slot.insert(after);
                true
            }
        }
        (Entry::Occupied(slot), None) => {
            slot.remove();
            true
        }
        (Entry::Vacant(slot), Some(after)) => {
            slot.insert(after);
            true
        }
        (Entry::Vacant(_), None) => false,
    }
}

impl NetState {
    pub(super) fn record_readiness_changes(&mut self) {
        let stack_advanced = self
            .inet
            .as_mut()
            .is_some_and(|stack| std::mem::take(&mut stack.readiness_dirty));
        let mut changed = std::mem::take(&mut self.readiness_changed_scratch);
        changed.clear();
        if self.netlink_sockets.has_dirty() {
            self.observe_netlink(&mut changed);
        }
        if stack_advanced || self.inet_sockets.has_dirty() {
            self.observe_inet(stack_advanced, &mut changed);
        }
        if changed.is_empty() {
            self.readiness_changed_scratch = changed;
            return;
        }
        // Publication order stays ascending by token across both tables.
        changed.sort_unstable();
        // ORDERING: the counter is the only datum: the RMW hands out a unique, strictly
        // increasing generation, and AcqRel/Acquire keeps it ordered with the
        // readiness state published before the broker call that exposes it.
        let generation = READINESS_GENERATION.advance().unwrap_or_else(|| {
            debug_line("netd: readiness generation exhausted");
            std::process::exit(134);
        });
        for &token in &changed {
            if self.socket_exists(token) {
                self.readiness_generations.insert(token, generation);
            } else {
                self.readiness_generations.remove(&token);
            }
            // Include final close, even though its live generation is gone.
            self.readiness_publications.push((token, generation));
        }
        changed.clear();
        self.readiness_changed_scratch = changed;
    }

    pub(super) fn observed_ring_progress(&self, token: u64) -> Option<u64> {
        match self.readiness_observations.get(&token) {
            Some(Readiness::Inet(r)) => Some(r.ring_progress),
            _ => None,
        }
    }

    /// Ordinary netlink traffic visits only dirty netlink identities, never
    /// the whole table.
    fn observe_netlink(&mut self, changed: &mut Vec<u64>) {
        let table = &mut self.netlink_sockets;
        let dirty = std::mem::take(&mut table.dirty);
        let mut visit = |token, socket: Option<&NetlinkSocket>| {
            let after = socket.map(|socket| {
                const EVENTS: u32 = linux_abi::POLLIN as u32 | linux_abi::POLLOUT as u32;
                Readiness::Netlink {
                    events: netlink_socket_revents_for(socket, EVENTS),
                }
            });
            // `None`: retired, the identity is gone from both tables.
            if observe(&mut self.readiness_observations, token, after) {
                changed.push(token);
            }
        };
        if std::mem::take(&mut table.all_dirty) {
            // Like the INET sweep, walk the already sorted entries directly.
            // Building a BTreeSet of every live token only duplicated the map.
            for (&token, socket) in &table.entries {
                visit(token, Some(socket));
            }
            for token in dirty {
                if !table.entries.contains_key(&token) {
                    visit(token, None);
                }
            }
        } else {
            for token in dirty {
                visit(token, table.entries.get(&token));
            }
        }
    }

    /// Stages and compares INET sockets. Cross-socket ICMP errors are staged
    /// before any comparison. smoltcp advances the shared socket set, so a
    /// stack advance (or an error packet touching an arbitrary socket) must
    /// examine every INET socket; a request that only touched named sockets
    /// examines just those, because every other smoltcp-visible mutation is
    /// followed by a stack advance in the same request.
    fn observe_inet(&mut self, stack_advanced: bool, changed: &mut Vec<u64>) {
        let NetState {
            inet,
            inet_sockets,
            readiness_observations,
            stream_tx,
            udp_rx,
            terminations,
            ..
        } = self;
        if let Some(stack) = inet.as_mut() {
            inet_datagram::stage_errors(stack, inet_sockets);
        }
        let all = stack_advanced || inet_sockets.all_dirty;
        inet_sockets.all_dirty = false;
        let dirty = std::mem::take(&mut inet_sockets.dirty);
        let mut visit = |token: u64, socket: Option<&mut InetSocket>| {
            let after = match (inet.as_mut(), socket) {
                (Some(stack), Some(socket)) => {
                    let datagram_ready = udp_rx.front_len(token).is_some()
                        || inet_datagram::stage_socket(stack, socket).is_some();
                    let mut readiness = inet_datagram::readiness(stack, socket, datagram_ready);
                    if matches!(socket.transport, InetTransport::Udp(_)) {
                        readiness.ring_progress = udp_rx.progress(token);
                    }
                    if let InetTransport::Tcp(handle) = socket.transport {
                        let tcp = stack.sockets.get_mut::<tcp::Socket>(handle);
                        settle_established_timeout(tcp);
                        readiness.can_send = stream_tx.observe_tx(token, tcp);
                        readiness.can_recv |= stream_tx.rx_has_data_or_eof(token);
                        readiness.ring_progress = stream_tx.ring_progress(token);
                        let _ = terminations;
                    }
                    Some(Readiness::Inet(readiness))
                }
                _ => None,
            };
            if observe(readiness_observations, token, after) {
                changed.push(token);
            }
        };
        if all {
            for (&token, socket) in inet_sockets.entries.iter_mut() {
                visit(token, Some(socket));
            }
            // Retired identities are no longer in the table.
            for token in dirty {
                if !inet_sockets.entries.contains_key(&token) {
                    visit(token, None);
                }
            }
        } else {
            for token in dirty {
                visit(token, inet_sockets.entries.get_mut(&token));
            }
        }
    }
}

pub(super) struct NetStateGuard<'a> {
    state: Option<MutexGuard<'a, NetState>>,
    cluster: Option<&'a ShardCluster>,
    shard_id: usize,
    /// Set by a mutable borrow. A caller that may have changed socket or stack
    /// state publishes local work to the INET worker after unlocking, so the
    /// worker needs no tick to notice a queued send, a consumed window, a
    /// shutdown or a new deadline.
    mutated: bool,
    publishes_local_work: bool,
}

impl<'a> NetStateGuard<'a> {
    pub(super) fn new(state: MutexGuard<'a, NetState>) -> Self {
        Self {
            state: Some(state),
            cluster: None,
            shard_id: 0,
            mutated: false,
            publishes_local_work: true,
        }
    }

    pub(super) fn new_for_cluster(
        state: MutexGuard<'a, NetState>,
        cluster: &'a ShardCluster,
        shard_id: usize,
        publishes_local_work: bool,
    ) -> Self {
        Self {
            state: Some(state),
            cluster: Some(cluster),
            shard_id,
            mutated: false,
            publishes_local_work,
        }
    }

    pub(super) fn suppress_local_work_wake(&mut self) {
        self.publishes_local_work = false;
    }

    #[cfg(test)]
    pub(super) fn will_publish_local_work(&self) -> bool {
        self.mutated && self.publishes_local_work
    }
}

impl Deref for NetStateGuard<'_> {
    type Target = NetState;
    fn deref(&self) -> &NetState {
        self.state.as_deref().expect("live network guard")
    }
}

impl DerefMut for NetStateGuard<'_> {
    fn deref_mut(&mut self) -> &mut NetState {
        self.mutated = true;
        self.state.as_deref_mut().expect("live network guard")
    }
}

impl Drop for NetStateGuard<'_> {
    fn drop(&mut self) {
        // Read before the drop bookkeeping below borrows the state mutably.
        let local_work = self.mutated && self.publishes_local_work;
        self.record_readiness_changes();
        let publications = std::mem::take(&mut self.readiness_publications);
        let retired_ports = std::mem::take(&mut self.retired_ports);
        let retired_flows = std::mem::take(&mut self.retired_flows);
        let routed_tx = std::mem::take(&mut self.routed_tx);
        let arp_broadcast = std::mem::take(&mut self.arp_broadcast);
        let routed_errors = std::mem::take(&mut self.routed_errors);
        let (cross_shard_tx, ext_tx_staged) = self
            .state
            .as_deref_mut()
            .and_then(|s| s.inet.as_mut())
            .map(|stack| stack.take_post_unlock_frames())
            .unwrap_or_default();
        let cluster = self.cluster;
        let shard_id = self.shard_id;
        drop(self.state.take());
        if let Some(cluster) = cluster {
            PostUnlockWork {
                retired_ports,
                retired_flows,
                cross_shard_tx,
                routed_tx,
                ext_tx_staged,
                arp_broadcast,
                routed_errors,
                publications,
                local_work,
                shard_id,
            }
            .finish(cluster);
            return;
        }
        let notify = !publications.is_empty();
        // State is published and the lock released before the signal.
        if local_work {
            notify_inet_worker();
        }
        // Broker wake matching accepts only strictly newer generations, so
        // concurrent publishers may arrive out of order without a downgrade.
        for (token, generation) in publications {
            publish_readiness_generation(token, generation);
        }
        if notify {
            notify_state_waiters();
        }
    }
}

pub(super) fn publish_readiness_generation(object_id: u64, generation: u64) {
    #[cfg(test)]
    readiness::record_test_publication(object_id, generation);
    #[cfg(not(test))]
    {
        let args = WaitSetSignalBrokerArgs {
            abi_version: WAITSET_ABI_VERSION,
            provider: WAITSET_PROVIDER_NETD,
            flags: 0,
            object_id,
            generation,
            reserved0: 0,
        };
        let result = syscall1(
            SYS_RUSTOS_WAITSET_SIGNAL_BROKER,
            (&args as *const WaitSetSignalBrokerArgs) as u64,
        );
        if result < 0 {
            debug_line("netd: readiness generation publication failed");
            std::process::exit(134);
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_PUBLICATIONS: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub(super) fn record_test_publication(token: u64, generation: u64) {
    TEST_PUBLICATIONS.with(|publications| publications.borrow_mut().push((token, generation)));
}

#[cfg(test)]
#[path = "tests/readiness_tests.rs"]
mod tests;
