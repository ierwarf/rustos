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
use rustos_user_abi::netd_readiness as wire;
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};

/// Single-socket create/close publishes one generation; the vector leaves
/// the lock with the guard, so its heap capacity cannot be reused in state.
/// Keep the common case inline and spill without truncating a stack sweep.
pub(super) type Publications = smallvec::SmallVec<[(u64, u64); 2]>;

/// Preserve the tree's root allocation across single-identity turns. Keep
/// the linear consuming walk for larger batches, including retired tokens.
fn take_dirty(set: &mut BTreeSet<u64>) -> impl Iterator<Item = u64> {
    let (one, batch) = if set.len() <= 1 {
        (set.pop_first(), BTreeSet::new())
    } else {
        (None, std::mem::take(set))
    };
    one.into_iter().chain(batch)
}

pub(super) struct SocketTable<T> {
    entries: BTreeMap<u64, T>,
    recv_buffer: Option<fn(&T) -> i32>,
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
            recv_buffer: None,
            dirty: BTreeSet::new(),
            all_dirty: false,
        }
    }

    pub(super) fn with_recv_buffer(recv_buffer: fn(&T) -> i32) -> Self {
        Self { recv_buffer: Some(recv_buffer), ..Self::new() }
    }

    pub(super) fn insert(&mut self, token: u64, socket: T) -> Option<T> {
        self.dirty.insert(token);
        let value = self.recv_buffer.map(|get| get(&socket));
        let old = self.entries.insert(token, socket);
        if let Some(value) = value {
            socket_options_arena::publish(token, Some(value));
        }
        old
    }

    pub(super) fn remove(&mut self, token: &u64) -> Option<T> {
        self.dirty.insert(*token);
        let old = self.entries.remove(token);
        if old.is_some() && self.recv_buffer.is_some() {
            socket_options_arena::publish(*token, None);
        }
        old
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
            let immediate = match self.readiness_observations.get(&token) {
                Some(Readiness::Inet(source)) => source.immediate,
                Some(Readiness::Netlink { .. }) => continue,
                None => None,
            };
            readiness_arena::publish(token, generation, immediate, self.shard_id);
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
        let dirty = take_dirty(&mut table.dirty);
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
        let dirty = take_dirty(&mut inet_sockets.dirty);
        let mut visit = |token: u64, socket: Option<&mut InetSocket>| {
            let after = match (inet.as_mut(), socket) {
                (Some(stack), Some(socket)) => {
                    let udp_attached = udp_rx.contains(token);
                    let ring_readable = udp_attached && udp_rx.front_len(token).is_some();
                    // Stage the stack even with a readable UDP ring so a
                    // concurrent direct ring receive cannot hide stack data.
                    let stack_readable = inet_datagram::stage_socket(stack, socket).is_some();
                    let mut readiness = inet_datagram::readiness(stack, socket, stack_readable || ring_readable);
                    let bits = if stack_readable { wire::IN } else { 0 }
                        | if readiness.can_send { wire::OUT } else { 0 }
                        | if readiness.error { wire::ERR } else { 0 };
                    if socket.transport.is_datagram() {
                        readiness.immediate = Some(wire::PRESENT | bits
                            | if matches!(socket.transport, InetTransport::Udp(_)) { wire::UDP } else { 0 }
                            | if udp_attached { wire::UDP_RING } else { 0 });
                    }
                    if matches!(socket.transport, InetTransport::Udp(_)) {
                        readiness.ring_progress = udp_rx.progress(token);
                    }
                    if let InetTransport::Tcp(handle) = socket.transport {
                        let tcp = stack.sockets.get_mut::<tcp::Socket>(handle);
                        settle_established_timeout(tcp);
                        readiness.can_send = stream_tx.observe_tx(token, tcp);
                        readiness.can_recv |= stream_tx.rx_has_data_or_eof(token);
                        readiness.ring_progress = stream_tx.ring_progress(token);
                        readiness.error = inet_tcp::tcp_reset_pending_in(terminations, tcp, handle);
                        // Listener poll also replenishes handles; preserve its
                        // authoritative query. TCP streams sample live cursor
                        // levels on the consumer side, never cache them.
                        if !socket.listening {
                            let attached = stream_tx.contains(token);
                            let bits = wire::PRESENT | wire::TCP
                                | if attached { wire::TCP_RING } else { 0 }
                                | if tcp.can_recv() || readiness.rx_closed || stream_tx.immediate_rx_pending(token) {
                                    wire::IN
                                } else { 0 }
                                | if attached && stream_tx.immediate_tx_allowed(token, tcp) {
                                    wire::TCP_RING_WRITE
                                } else if !attached && tcp.may_send() && readiness.can_send {
                                    wire::OUT
                                } else { 0 }
                                | if readiness.rx_closed { wire::RDHUP } else { 0 }
                                | if readiness.error { wire::ERR } else { 0 }
                                | if !readiness.open { wire::HUP } else { 0 };
                            readiness.immediate = Some(bits);
                        }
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
    state: core::mem::ManuallyDrop<MutexGuard<'a, NetState>>,
    taken: bool,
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
            state: core::mem::ManuallyDrop::new(state),
            taken: false,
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
        crate::sharding::enter_shard_guard();
        Self {
            state: core::mem::ManuallyDrop::new(state),
            taken: false,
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
        debug_assert!(!self.taken, "live network guard");
        &self.state
    }
}

impl DerefMut for NetStateGuard<'_> {
    fn deref_mut(&mut self) -> &mut NetState {
        debug_assert!(!self.taken, "live network guard");
        if !self.mutated {
            readiness_arena::begin(self.shard_id);
            self.mutated = true;
        }
        &mut self.state
    }
}

impl NetStateGuard<'_> {
    /// Capture stable readiness and release the shard, without issuing any
    /// external notifications in this part of a nested lock scope.
    fn take_post_unlock(&mut self) -> Option<PostUnlockWork> {
        if self.taken {
            return None;
        }
        // Read before the drop bookkeeping below borrows the state mutably.
        let local_work = self.mutated && self.publishes_local_work;
        // A quiet guard can inspect without invalidating stable snapshots.
        // Still settle any dirt left by an earlier owner before releasing it.
        if !self.mutated && (self.inet_sockets.has_dirty() || self.netlink_sockets.has_dirty()
            || self.inet.as_ref().is_some_and(|stack| stack.readiness_dirty))
        {
            readiness_arena::begin(self.shard_id);
            self.mutated = true;
        }
        if self.mutated {
            self.state.record_readiness_changes();
        }
        let state: &mut NetState = &mut self.state;
        let publications = std::mem::take(&mut state.readiness_publications);
        let retired_ports = std::mem::take(&mut state.retired_ports);
        let retired_flows = std::mem::take(&mut state.retired_flows);
        let routed_tx = std::mem::take(&mut state.routed_tx);
        let arp_broadcast = std::mem::take(&mut state.arp_broadcast);
        let routed_errors = std::mem::take(&mut state.routed_errors);
        let (cross_shard_tx, ext_tx_staged) = state
            .inet
            .as_mut()
            .map(|stack| stack.take_post_unlock_frames())
            .unwrap_or_default();
        let shard_id = self.shard_id;
        if self.mutated {
            readiness_arena::end(shard_id);
        }
        self.taken = true;
        // SAFETY: `self.taken` prevents `Drop` or any later call from accessing `self.state`.
        unsafe { core::mem::ManuallyDrop::drop(&mut self.state) };
        if self.cluster.is_some() {
            crate::sharding::leave_shard_guard();
        }
        Some(PostUnlockWork {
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
        })
    }

    /// Keep routing/retirement work in the original ordering. The caller
    /// must finish notifications after releasing its outer directory lock.
    pub(super) fn defer_notifications(mut self) -> PostUnlockSignals {
        let Some(cluster) = self.cluster else {
            debug_assert!(false, "deferred signals need their owning cluster");
            return PostUnlockSignals::empty(self.shard_id);
        };
        let Some(work) = self.take_post_unlock() else {
            debug_assert!(false, "deferred signals require a live shard guard");
            return PostUnlockSignals::empty(self.shard_id);
        };
        work.finish_transport(cluster)
    }
}

impl Drop for NetStateGuard<'_> {
    fn drop(&mut self) {
        let Some(work) = self.take_post_unlock() else { return; };
        if let Some(cluster) = self.cluster {
            work.finish(cluster);
            return;
        }
        let PostUnlockWork { local_work, publications, .. } = work;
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
pub(super) fn test_publications_for(token: u64) -> Vec<u64> {
    TEST_PUBLICATIONS.with(|publications| {
        publications.borrow().iter()
            .filter_map(|&(id, generation)| (id == token).then_some(generation))
            .collect()
    })
}

#[cfg(test)]
#[path = "tests/readiness_tests.rs"]
mod tests;
