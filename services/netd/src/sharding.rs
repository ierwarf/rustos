//! Multicore stack sharding: global directory, port registry, flow routing, and shard mailboxes.
//!
//! - **Owner:** `netd` owns all shard routing, port reservations, and socket directory custody.
//! - **Boundary:** Incoming wire frames and socket tokens are untrusted until validated.
//! - **Lifecycle:** Sockets start on `Shard 0` (or migrate on bind/connect/accept to a data shard);
//!   closed sockets keep port/flow entries while lingering until `reap_closing` retires them.
//! - **Concurrency:** Strict acyclic lock order:
//!   `SocketDirectory -> PortRegistry -> FlowRouteTable -> at most ONE ShardState -> leaf (rx_inbox / ext_tx_queue / SlotPool)`.
//! - **Failure:** Bounded inboxes drop overflow rather than growing unboundedly; poisoned locks fail closed.
//! - **Forbidden:** Never hold two `ShardState` locks at once, never acquire directory/port/flow locks
//!   while holding a `ShardState` lock, and never move socket policy into Ring 0.
//! - **Evidence:** `sharding_tests` in `services/netd/src/tests/sharding_tests.rs`.

use super::*;
use std::collections::HashSet;
use std::sync::{Arc, RwLock};

pub(super) const MAX_SHARDS: usize = 8;
pub(super) const MAX_REQUEST_WORKERS: usize = 4;
const MAX_SHARD_INBOX_FRAMES: usize = 1024;
const MAX_SHARD_ERROR_INBOX: usize = 64;
const MAX_EXT_TX_QUEUE_FRAMES: usize = 1024;

pub(super) fn detect_cpu_count() -> usize {
    // SAFETY: standard POSIX sysconf query with no pointer arguments.
    let count = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    usize::try_from(count).unwrap_or(1).max(1)
}

pub(super) fn configured_shard_count() -> usize {
    static SHARDS: OnceLock<usize> = OnceLock::new();
    *SHARDS.get_or_init(|| detect_cpu_count().clamp(1, MAX_SHARDS))
}

pub(super) fn request_worker_count(shard_count: usize) -> usize {
    if shard_count <= 1 {
        1
    } else {
        shard_count.clamp(2, MAX_REQUEST_WORKERS)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SocketLocation {
    Inet(usize),
    Netlink,
}

impl SocketLocation {
    pub(super) fn shard_id(self) -> usize {
        match self {
            Self::Inet(id) => id,
            Self::Netlink => 0,
        }
    }
}

const DIRECTORY_SHARDS: usize = 16;

#[derive(Clone, Copy, Debug)]
struct DirectoryEntry {
    loc: SocketLocation,
    is_datagram: Option<bool>,
}

/// Sharded by `(token as usize) & (DIRECTORY_SHARDS - 1)` so a writer waiting
/// on Shard 0's packet turn only blocks lookups in 1/16 of the token space.
pub(super) struct SocketDirectory {
    entries: [RwLock<HashMap<u64, DirectoryEntry>>; DIRECTORY_SHARDS],
    inet_count: AtomicUsize,
    netlink_count: AtomicUsize,
}

impl SocketDirectory {
    #[inline]
    fn shard_index(token: u64) -> usize {
        (token as usize) & (DIRECTORY_SHARDS - 1)
    }

    pub(super) fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| RwLock::new(HashMap::new())),
            inet_count: AtomicUsize::new(0),
            netlink_count: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn writer_is_unlocked(&self) -> bool {
        self.entries.iter().all(|shard| shard.try_read().is_ok())
    }

    pub(super) fn lookup(&self, token: u64) -> Option<SocketLocation> {
        let entries = self.entries[Self::shard_index(token)]
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        entries.get(&token).map(|entry| entry.loc)
    }

    pub(super) fn lookup_with_kind(&self, token: u64) -> Option<(SocketLocation, Option<bool>)> {
        let entries = self.entries[Self::shard_index(token)]
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        entries.get(&token).map(|entry| (entry.loc, entry.is_datagram))
    }

    /// Capture placements into caller-owned scratch under brief per-shard reads.
    /// The callback must only record the observation, never take a shard lock
    /// or publish work. Shard operations revalidate the token after this ends.
    pub(super) fn visit_locations(
        &self,
        tokens: impl IntoIterator<Item = u64>,
        mut visit: impl FnMut(usize, Option<SocketLocation>),
    ) {
        for (index, token) in tokens.into_iter().enumerate() {
            let loc = self.lookup(token);
            visit(index, loc);
        }
    }

    pub(super) fn contains(&self, token: u64) -> bool {
        let entries = self.entries[Self::shard_index(token)]
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        entries.contains_key(&token)
    }

    pub(super) fn inet_capacity_available(&self) -> bool {
        // ORDERING: Relaxed counter read; exact capacity is enforced under write lock.
        self.inet_count.load(Ordering::Relaxed) < MAX_INET_SOCKETS
    }

    pub(super) fn netlink_capacity_available(&self) -> bool {
        // ORDERING: Relaxed counter read; exact capacity is enforced under write lock.
        self.netlink_count.load(Ordering::Relaxed) < MAX_NETLINK_SOCKETS
    }

    pub(super) fn insert_inet(&self, token: u64, shard_id: usize) -> Result<(), i32> {
        if token == 0 {
            return Err(libc::EAGAIN);
        }
        let mut entries = self.entries[Self::shard_index(token)]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if self.inet_count.load(Ordering::Relaxed) >= MAX_INET_SOCKETS {
            return Err(libc::ENFILE);
        }
        if entries.contains_key(&token) {
            return Err(libc::EAGAIN);
        }
        entries.insert(
            token,
            DirectoryEntry {
                loc: SocketLocation::Inet(shard_id),
                is_datagram: None,
            },
        );
        // ORDERING: Release pairs with capacity/count readers.
        self.inet_count.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(super) fn remove(&self, token: u64) -> Option<SocketLocation> {
        let mut entries = self.entries[Self::shard_index(token)]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = entries.remove(&token)?.loc;
        match removed {
            SocketLocation::Inet(_) => {
                self.inet_count.fetch_sub(1, Ordering::Release);
            }
            SocketLocation::Netlink => {
                self.netlink_count.fetch_sub(1, Ordering::Release);
            }
        }
        Some(removed)
    }

    /// Runs `f` while holding ONLY the directory shard owning `token` so
    /// unrelated socket lookups on other shards do not stall behind Shard 0.
    pub(super) fn with_write_for<R>(
        &self,
        token: u64,
        f: impl FnOnce(&mut DirectoryWrite<'_>) -> R,
    ) -> R {
        let shard_idx = Self::shard_index(token);
        let entries = self.entries[shard_idx]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut writer = DirectoryWrite {
            inner: DirectoryWriteInner::Single { shard_idx, entries },
            inet_count: &self.inet_count,
            netlink_count: &self.netlink_count,
        };
        f(&mut writer)
    }

    /// Acquires every directory shard in ascending index order for multi-token
    /// test fixtures. Production single-token paths use [`with_write_for`].
    #[cfg(test)]
    pub(super) fn with_write<R>(
        &self,
        f: impl FnOnce(&mut DirectoryWrite<'_>) -> R,
    ) -> R {
        let guards: [std::sync::RwLockWriteGuard<'_, HashMap<u64, DirectoryEntry>>;
            DIRECTORY_SHARDS] = core::array::from_fn(|idx| {
            self.entries[idx]
                .write()
                .unwrap_or_else(PoisonError::into_inner)
        });
        let mut writer = DirectoryWrite {
            inner: DirectoryWriteInner::All(guards),
            inet_count: &self.inet_count,
            netlink_count: &self.netlink_count,
        };
        f(&mut writer)
    }
}

enum DirectoryWriteInner<'a> {
    Single {
        shard_idx: usize,
        entries: std::sync::RwLockWriteGuard<'a, HashMap<u64, DirectoryEntry>>,
    },
    #[cfg(test)]
    All([std::sync::RwLockWriteGuard<'a, HashMap<u64, DirectoryEntry>>; DIRECTORY_SHARDS]),
}

pub(super) struct DirectoryWrite<'a> {
    inner: DirectoryWriteInner<'a>,
    inet_count: &'a AtomicUsize,
    netlink_count: &'a AtomicUsize,
}

impl DirectoryWrite<'_> {
    #[inline]
    fn map_for(&self, token: u64) -> &HashMap<u64, DirectoryEntry> {
        let idx = SocketDirectory::shard_index(token);
        match &self.inner {
            DirectoryWriteInner::Single { shard_idx, entries } => {
                debug_assert_eq!(idx, *shard_idx, "DirectoryWrite::Single accessed foreign token shard");
                entries
            }
            #[cfg(test)]
            DirectoryWriteInner::All(shards) => &shards[idx],
        }
    }

    #[inline]
    fn map_for_mut(&mut self, token: u64) -> &mut HashMap<u64, DirectoryEntry> {
        let idx = SocketDirectory::shard_index(token);
        match &mut self.inner {
            DirectoryWriteInner::Single { shard_idx, entries } => {
                debug_assert_eq!(idx, *shard_idx, "DirectoryWrite::Single mutated foreign token shard");
                entries
            }
            #[cfg(test)]
            DirectoryWriteInner::All(shards) => &mut shards[idx],
        }
    }

    pub(super) fn contains(&self, token: u64) -> bool {
        self.map_for(token).contains_key(&token)
    }

    pub(super) fn inet_capacity_available(&self) -> bool {
        self.inet_count.load(Ordering::Relaxed) < MAX_INET_SOCKETS
    }

    pub(super) fn netlink_capacity_available(&self) -> bool {
        self.netlink_count.load(Ordering::Relaxed) < MAX_NETLINK_SOCKETS
    }

    pub(super) fn insert_inet(&mut self, token: u64, shard_id: usize) {
        if self
            .map_for_mut(token)
            .insert(
                token,
                DirectoryEntry {
                    loc: SocketLocation::Inet(shard_id),
                    is_datagram: None,
                },
            )
            .is_none()
        {
            self.inet_count.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn insert_inet_kind(&mut self, token: u64, shard_id: usize, is_datagram: bool) {
        if self
            .map_for_mut(token)
            .insert(
                token,
                DirectoryEntry {
                    loc: SocketLocation::Inet(shard_id),
                    is_datagram: Some(is_datagram),
                },
            )
            .is_none()
        {
            self.inet_count.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn insert_netlink(&mut self, token: u64) {
        if self
            .map_for_mut(token)
            .insert(
                token,
                DirectoryEntry {
                    loc: SocketLocation::Netlink,
                    is_datagram: None,
                },
            )
            .is_none()
        {
            self.netlink_count.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn set_inet_shard(&mut self, token: u64, shard_id: usize) {
        if let Some(entry) = self.map_for_mut(token).get_mut(&token) {
            if matches!(entry.loc, SocketLocation::Inet(_)) {
                entry.loc = SocketLocation::Inet(shard_id);
            }
        }
    }

    pub(super) fn remove(&mut self, token: u64) -> Option<SocketLocation> {
        let removed = self.map_for_mut(token).remove(&token)?.loc;
        match removed {
            SocketLocation::Inet(_) => {
                self.inet_count.fetch_sub(1, Ordering::Release);
            }
            SocketLocation::Netlink => {
                self.netlink_count.fetch_sub(1, Ordering::Release);
            }
        }
        Some(removed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) enum PortOwnerKey {
    Socket(u64),
    Linger(u64),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PortEntry {
    pub(super) owner: PortOwnerKey,
    pub(super) protocol: i32,
    pub(super) domain: u64,
    pub(super) ipv6_only: bool,
    pub(super) reuse_addr: bool,
    pub(super) reuse_port: bool,
    pub(super) listening: bool,
    pub(super) local: IpEndpoint,
}

pub(super) struct PortRegistry {
    inner: Mutex<PortRegistryInner>,
}

pub(super) struct PortRegistryInner {
    by_port: HashMap<u16, Vec<PortEntry>>,
    owner_port: HashMap<PortOwnerKey, u16>,
    next_ephemeral: Option<u16>,
    next_linger_id: u64,
}

impl PortRegistry {
    fn new() -> Self {
        Self {
            inner: Mutex::new(PortRegistryInner {
                by_port: HashMap::new(),
                owner_port: HashMap::new(),
                next_ephemeral: None,
                next_linger_id: 1,
            }),
        }
    }

    pub(super) fn with_lock<R>(&self, f: impl FnOnce(&mut PortRegistryInner) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, PortRegistryInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PortRegistryInner {
    pub(super) fn conflict_for(
        &self,
        protocol: i32,
        domain: u64,
        ipv6_only: bool,
        reuse_addr: bool,
        reuse_port: bool,
        candidate: IpEndpoint,
        exclude_token: u64,
    ) -> bool {
        let Some(entries) = self.by_port.get(&candidate.port) else {
            return false;
        };
        entries.iter().any(|entry| {
            entry.owner != PortOwnerKey::Socket(exclude_token)
                && entry.protocol == protocol
                && inet_datagram::inet_bind_endpoints_conflict(
                    domain,
                    ipv6_only,
                    reuse_addr,
                    reuse_port,
                    candidate,
                    entry.domain,
                    entry.ipv6_only,
                    entry.reuse_addr,
                    entry.reuse_port,
                    entry.listening,
                    entry.local,
                )
        })
    }

    pub(super) fn allocate_ephemeral(
        &mut self,
        protocol: i32,
        domain: u64,
        addr: IpAddress,
        ipv6_only: bool,
        reuse_addr: bool,
        reuse_port: bool,
        exclude_token: u64,
    ) -> Option<u16> {
        let mut used = [0_u64; 256];
        for (&port, entries) in &self.by_port {
            if let Some(offset) = port.checked_sub(49152) {
                if entries.iter().any(|e| {
                    e.owner != PortOwnerKey::Socket(exclude_token) && e.protocol == protocol
                }) {
                    used[(offset >> 6) as usize] |= 1_u64 << (offset & 63);
                }
            }
        }
        let mut next = self.next_ephemeral?;
        let by_port = &self.by_port;
        let selected = select_ephemeral_port(&mut next, |port| {
            let offset = port - 49152;
            let bit_set = (used[(offset >> 6) as usize] & (1_u64 << (offset & 63))) != 0;
            if !bit_set {
                return false;
            }
            let cand = IpEndpoint::new(addr, port);
            by_port.get(&port).is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry.owner != PortOwnerKey::Socket(exclude_token)
                        && entry.protocol == protocol
                        && inet_datagram::inet_bind_endpoints_conflict(
                            domain,
                            ipv6_only,
                            reuse_addr,
                            reuse_port,
                            cand,
                            entry.domain,
                            entry.ipv6_only,
                            entry.reuse_addr,
                            entry.reuse_port,
                            entry.listening,
                            entry.local,
                        )
                })
            })
        });
        if selected.is_some() {
            self.next_ephemeral = Some(next);
        }
        selected
    }

    pub(super) fn register(&mut self, entry: PortEntry) {
        self.remove(entry.owner);
        self.owner_port.insert(entry.owner, entry.local.port);
        self.by_port
            .entry(entry.local.port)
            .or_default()
            .push(entry);
    }

    pub(super) fn set_listening(&mut self, token: u64, listening: bool) {
        let key = PortOwnerKey::Socket(token);
        let Some(&port) = self.owner_port.get(&key) else {
            return;
        };
        if let Some(entries) = self.by_port.get_mut(&port) {
            if let Some(entry) = entries.iter_mut().find(|e| e.owner == key) {
                entry.listening = listening;
            }
        }
    }

    pub(super) fn update_options(
        &mut self,
        token: u64,
        reuse_addr: bool,
        reuse_port: bool,
        ipv6_only: bool,
    ) {
        let key = PortOwnerKey::Socket(token);
        let Some(&port) = self.owner_port.get(&key) else {
            return;
        };
        if let Some(entries) = self.by_port.get_mut(&port) {
            if let Some(entry) = entries.iter_mut().find(|e| e.owner == key) {
                entry.reuse_addr = reuse_addr;
                entry.reuse_port = reuse_port;
                entry.ipv6_only = ipv6_only;
            }
        }
    }

    pub(super) fn transfer_to_linger(&mut self, token: u64) -> Option<PortOwnerKey> {
        let old_key = PortOwnerKey::Socket(token);
        let port = self.owner_port.remove(&old_key)?;
        let linger_id = self.next_linger_id;
        self.next_linger_id = self.next_linger_id.wrapping_add(1).max(1);
        let new_key = PortOwnerKey::Linger(linger_id);
        if let Some(entries) = self.by_port.get_mut(&port) {
            if let Some(entry) = entries.iter_mut().find(|e| e.owner == old_key) {
                entry.owner = new_key;
                entry.listening = false;
                self.owner_port.insert(new_key, port);
                return Some(new_key);
            }
        }
        None
    }

    pub(super) fn remove(&mut self, key: PortOwnerKey) {
        let Some(port) = self.owner_port.remove(&key) else {
            return;
        };
        if let Some(entries) = self.by_port.get_mut(&port) {
            entries.retain(|e| e.owner != key);
            if entries.is_empty() {
                self.by_port.remove(&port);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct FlowKey {
    pub(super) proto: u8,
    pub(super) local: IpEndpoint,
    pub(super) remote: Option<IpEndpoint>,
}

#[cfg(any(debug_assertions, test))]
std::thread_local! {
    static HELD_SHARD_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn enter_shard_guard() {
    #[cfg(any(debug_assertions, test))]
    HELD_SHARD_DEPTH.with(|depth| {
        let cur = depth.get();
        assert_eq!(cur, 0, "netd lock order violation: attempted to acquire a second ShardState lock");
        depth.set(cur + 1);
    });
}

pub(super) fn leave_shard_guard() {
    #[cfg(any(debug_assertions, test))]
    HELD_SHARD_DEPTH.with(|depth| {
        let cur = depth.get();
        debug_assert!(cur > 0, "netd shard guard depth underflow");
        depth.set(cur.saturating_sub(1));
    });
}

#[cfg(test)]
pub(super) fn held_shard_depth() -> usize {
    HELD_SHARD_DEPTH.with(|depth| depth.get())
}

pub(super) fn assert_no_shard_held(op: &str) {
    #[cfg(any(debug_assertions, test))]
    HELD_SHARD_DEPTH.with(|depth| {
        assert_eq!(
            depth.get(),
            0,
            "netd lock order violation: {op} called while holding ShardState lock"
        );
    });
    #[cfg(not(any(debug_assertions, test)))]
    let _ = op;
}

pub(super) struct FlowRouteTable {
    routes: RwLock<Arc<HashMap<FlowKey, usize>>>,
}

impl FlowRouteTable {
    pub(super) fn new() -> Self {
        Self {
            routes: RwLock::new(Arc::new(HashMap::new())),
        }
    }

    pub(super) fn read(&self) -> std::sync::RwLockReadGuard<'_, Arc<HashMap<FlowKey, usize>>> {
        assert_no_shard_held("FlowRouteTable::read");
        self.routes.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Clones an immutable `Arc` snapshot of the current flow-route map in O(1)
    /// and immediately drops the `RwLock` read guard so Shard 0's packet turn
    /// never blocks `insert`/`remove` writers on data shards `1..N`.
    pub(super) fn snapshot(&self) -> Arc<HashMap<FlowKey, usize>> {
        assert_no_shard_held("FlowRouteTable::snapshot");
        Arc::clone(&self.routes.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(super) fn insert(&self, key: FlowKey, shard_id: usize) {
        assert_no_shard_held("FlowRouteTable::insert");
        let mut routes = self.routes.write().unwrap_or_else(PoisonError::into_inner);
        Arc::make_mut(&mut *routes).insert(key, shard_id);
    }

    pub(super) fn remove(&self, key: &FlowKey) {
        assert_no_shard_held("FlowRouteTable::remove");
        let mut routes = self.routes.write().unwrap_or_else(PoisonError::into_inner);
        Arc::make_mut(&mut *routes).remove(key);
    }
}

fn unspec_endpoint(ep: IpEndpoint) -> IpEndpoint {
    let addr = match ep.addr {
        IpAddress::Ipv4(_) => IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
        IpAddress::Ipv6(_) => IpAddress::Ipv6(Ipv6Address::UNSPECIFIED),
    };
    IpEndpoint::new(addr, ep.port)
}

pub(super) fn lookup_packet_in(
    routes: &HashMap<FlowKey, usize>,
    proto: u8,
    dst: IpEndpoint,
    src: IpEndpoint,
) -> usize {
    let unspec = unspec_endpoint(dst);
    let candidates = [
        FlowKey { proto, local: dst, remote: Some(src) },
        FlowKey { proto, local: unspec, remote: Some(src) },
        FlowKey { proto, local: dst, remote: None },
        FlowKey { proto, local: unspec, remote: None },
    ];
    for key in &candidates {
        if let Some(&shard) = routes.get(key) {
            return shard;
        }
    }
    if matches!(dst.addr, IpAddress::Ipv4(_)) {
        let v6_unspec = IpEndpoint::new(IpAddress::Ipv6(Ipv6Address::UNSPECIFIED), dst.port);
        for remote in [Some(src), None] {
            if let Some(&shard) = routes.get(&FlowKey {
                proto,
                local: v6_unspec,
                remote,
            }) {
                return shard;
            }
        }
    }
    0
}

fn fnv1a_step(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn hash_endpoint(h: u64, ep: IpEndpoint) -> u64 {
    let h = match ep.addr {
        IpAddress::Ipv4(v4) => fnv1a_step(fnv1a_step(h, &[4]), &v4.octets()),
        IpAddress::Ipv6(v6) => fnv1a_step(fnv1a_step(h, &[6]), &v6.octets()),
    };
    fnv1a_step(h, &ep.port.to_be_bytes())
}

fn endpoint_sort_key(ep: IpEndpoint) -> (u8, [u8; 16], u16) {
    match ep.addr {
        IpAddress::Ipv4(v4) => {
            let mut octets = [0_u8; 16];
            octets[..4].copy_from_slice(&v4.octets());
            (4, octets, ep.port)
        }
        IpAddress::Ipv6(v6) => (6, v6.octets(), ep.port),
    }
}

/// Maps a 4-tuple canonically (symmetric in `(a, b)`) onto a data shard `1..shard_count`,
/// collapsing to `0` when `shard_count <= 1`.
pub(super) fn canonical_flow_shard(a: IpEndpoint, b: IpEndpoint, shard_count: usize) -> usize {
    if shard_count <= 1 {
        return 0;
    }
    let (lo, hi) = if endpoint_sort_key(a) <= endpoint_sort_key(b) {
        (a, b)
    } else {
        (b, a)
    };
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    h = hash_endpoint(h, lo);
    h = hash_endpoint(h, hi);
    1 + ((h as usize) % (shard_count - 1))
}

pub(super) fn udp_shard_for_port(port: u16, shard_count: usize) -> usize {
    if shard_count <= 1 {
        return 0;
    }
    let h = fnv1a_step(0xcbf2_9ce4_8422_2325_u64, &port.to_be_bytes());
    1 + ((h as usize) % (shard_count - 1))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FrameClass {
    ArpReplyOrNa,
    IpTransport { proto: u8, src: IpEndpoint, dst: IpEndpoint },
    Other,
}

pub(super) fn classify_frame(frame: &[u8]) -> FrameClass {
    if frame.len() < 14 {
        return FrameClass::Other;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0806 => {
            // Ethernet/IPv4 ARP: operation at offset 6..8 of ARP payload.
            let arp = &frame[14..];
            if arp.len() >= 28 && u16::from_be_bytes([arp[6], arp[7]]) == 2 {
                FrameClass::ArpReplyOrNa
            } else {
                FrameClass::Other
            }
        }
        0x0800 => {
            let ip = &frame[14..];
            if ip.len() < 20 || ip[0] >> 4 != 4 {
                return FrameClass::Other;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip.len() {
                return FrameClass::Other;
            }
            let proto = ip[9];
            if !matches!(proto, 6 | 17) || u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0 {
                return FrameClass::Other;
            }
            let l4 = &ip[ihl..];
            if l4.len() < 4 {
                return FrameClass::Other;
            }
            let src = IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(ip[12], ip[13], ip[14], ip[15])),
                u16::from_be_bytes([l4[0], l4[1]]),
            );
            let dst = IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(ip[16], ip[17], ip[18], ip[19])),
                u16::from_be_bytes([l4[2], l4[3]]),
            );
            FrameClass::IpTransport { proto, src, dst }
        }
        0x86dd => {
            let ip = &frame[14..];
            if ip.len() < 40 || ip[0] >> 4 != 6 {
                return FrameClass::Other;
            }
            let next = ip[6];
            let l4 = &ip[40..];
            if next == 58 {
                // ICMPv6 Neighbor Advertisement: type 136.
                if l4.first().copied() == Some(136) {
                    return FrameClass::ArpReplyOrNa;
                }
                return FrameClass::Other;
            }
            if !matches!(next, 6 | 17) || l4.len() < 4 {
                return FrameClass::Other;
            }
            let mut src_octets = [0_u8; 16];
            let mut dst_octets = [0_u8; 16];
            src_octets.copy_from_slice(&ip[8..24]);
            dst_octets.copy_from_slice(&ip[24..40]);
            let src = IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::from_octets(src_octets)),
                u16::from_be_bytes([l4[0], l4[1]]),
            );
            let dst = IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::from_octets(dst_octets)),
                u16::from_be_bytes([l4[2], l4[3]]),
            );
            FrameClass::IpTransport { proto: next, src, dst }
        }
        _ => FrameClass::Other,
    }
}

pub(super) fn frame_matches_4tuple(frame: &[u8], proto: u8, a: IpEndpoint, b: IpEndpoint) -> bool {
    match classify_frame(frame) {
        FrameClass::IpTransport { proto: p, src, dst } => {
            p == proto && ((src == a && dst == b) || (src == b && dst == a))
        }
        _ => false,
    }
}

/// Extracts `(local, remote)` from a quoted IPv4+UDP ICMP error payload (`WireError::bytes`).
pub(super) fn inner_udp_4tuple(icmp_bytes: &[u8]) -> Option<(IpEndpoint, IpEndpoint)> {
    let quoted = icmp_bytes.get(8..)?;
    if quoted.len() < 20 || quoted[0] >> 4 != 4 || quoted[9] != 17 {
        return None;
    }
    let ihl = usize::from(quoted[0] & 15) * 4;
    if !(20..=60).contains(&ihl) {
        return None;
    }
    let udp = quoted.get(ihl..ihl.checked_add(8)?)?;
    let local = IpEndpoint::new(
        IpAddress::Ipv4(Ipv4Address::new(
            quoted[12], quoted[13], quoted[14], quoted[15],
        )),
        u16::from_be_bytes([udp[0], udp[1]]),
    );
    let remote = IpEndpoint::new(
        IpAddress::Ipv4(Ipv4Address::new(
            quoted[16], quoted[17], quoted[18], quoted[19],
        )),
        u16::from_be_bytes([udp[2], udp[3]]),
    );
    Some((local, remote))
}

pub(super) fn route_frame_with(routes: &HashMap<FlowKey, usize>, frame: &[u8]) -> usize {
    match classify_frame(frame) {
        FrameClass::IpTransport { proto, src, dst } => lookup_packet_in(routes, proto, dst, src),
        FrameClass::ArpReplyOrNa | FrameClass::Other => 0,
    }
}

/// Per-shard device for data shards `1..N`. Owns no DVM arena; cross-shard
/// loopback and external TX frames are staged in local vectors and drained
/// post-unlock.
pub(super) struct ShardDevice {
    pub(super) loopback_rx: VecDeque<Vec<u8>>,
    pub(super) cross_shard_tx: Vec<Vec<u8>>,
    pub(super) ext_tx_staged: Vec<ExternalTxFrame>,
    pub(super) local_flows: HashSet<FlowKey>,
    pub(super) errors: inet_datagram::ErrorIngress,
}

impl ShardDevice {
    pub(super) fn new() -> Self {
        Self {
            loopback_rx: VecDeque::new(),
            cross_shard_tx: Vec::new(),
            ext_tx_staged: Vec::new(),
            local_flows: HashSet::new(),
            errors: inet_datagram::ErrorIngress::default(),
        }
    }

    pub(super) fn owns_local_frame(&self, frame: &[u8]) -> bool {
        match classify_frame(frame) {
            FrameClass::IpTransport { proto, src, dst } => {
                let unspec = unspec_endpoint(dst);
                self.local_flows.contains(&FlowKey { proto, local: dst, remote: Some(src) })
                    || self.local_flows.contains(&FlowKey { proto, local: unspec, remote: Some(src) })
                    || self.local_flows.contains(&FlowKey { proto, local: dst, remote: None })
                    || self.local_flows.contains(&FlowKey { proto, local: unspec, remote: None })
                    || (matches!(dst.addr, IpAddress::Ipv4(_))
                        && (self.local_flows.contains(&FlowKey {
                            proto,
                            local: IpEndpoint::new(IpAddress::Ipv6(Ipv6Address::UNSPECIFIED), dst.port),
                            remote: Some(src),
                        }) || self.local_flows.contains(&FlowKey {
                            proto,
                            local: IpEndpoint::new(IpAddress::Ipv6(Ipv6Address::UNSPECIFIED), dst.port),
                            remote: None,
                        })))
            }
            _ => false,
        }
    }
}

/// A cross-shard wire frame must retain the packet generation under
/// which it was produced, including through post-unlock handoff.
pub(super) struct ExternalTxFrame {
    generation: u64,
    pub(super) bytes: Vec<u8>,
}

impl ExternalTxFrame {
    pub(super) fn len_if_live(&self, generation: u64) -> Option<usize> {
        (self.generation == generation).then_some(self.bytes.len())
    }
}

pub(super) struct ShardTxToken<'a> {
    device: &'a mut ShardDevice,
    generation: u64,
}

impl Device for ShardDevice {
    type RxToken<'a> = BrokerRxToken<'a>;
    type TxToken<'a> = ShardTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut frame = self.loopback_rx.pop_front()?;
        frame.truncate(NET_BROKER_PACKET_MTU);
        self.errors.record(&frame);
        Some((
            BrokerRxToken::Owned(frame),
            ShardTxToken { device: self, generation: packet_batch_generation() },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ShardTxToken { device: self, generation: packet_batch_generation() })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = NET_BROKER_PACKET_MTU;
        caps.checksum = smoltcp::phy::ChecksumCapabilities::ignored();
        caps
    }
}

impl TxToken for ShardTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let len = len.min(NET_BROKER_PACKET_MTU);
        let mut frame = vec![0_u8; len];
        let result = f(&mut frame);
        if !inet_stack::is_local_tcp_or_udp(&frame) {
            inet_stack::fill_tx_frame_checksum(&mut frame);
        }
        // Check if this is an ARP/NS/loopback frame. ARP requests to external IPs return false.
        let mut reflected = VecDeque::new();
        if inet_stack::maybe_reflect_loopback(&frame, &mut reflected) {
            while let Some(item) = reflected.pop_front() {
                // Local ARP/NA replies generated by maybe_reflect_loopback stay on this shard.
                // Reflected IPv4/IPv6 packets go intra-shard if owned locally, else cross-shard.
                match classify_frame(&item) {
                    FrameClass::IpTransport { .. } if !self.device.owns_local_frame(&item) => {
                        self.device.cross_shard_tx.push(item);
                    }
                    _ => {
                        self.device.loopback_rx.push_back(item);
                    }
                }
            }
        } else {
            self.device.ext_tx_staged.push(ExternalTxFrame {
                generation: self.generation,
                bytes: frame,
            });
        }
        result
    }
}

#[cfg(test)]
#[test]
fn deferred_wire_frame_keeps_the_generation_of_its_producer() {
    let mut device = ShardDevice::new();
    // A control transition happens after this shard obtains a token, before
    // its post-unlock work can reach the Shard 0 consumer. No global test
    // state is modified, so this regression can run on a parallel harness.
    ShardTxToken { device: &mut device, generation: 3 }.consume(16, |_| ());
    assert_eq!(device.ext_tx_staged.len(), 1);
    let staged = device.ext_tx_staged.pop().unwrap();
    assert_eq!(staged.len_if_live(3), Some(16));
    assert_eq!(staged.len_if_live(4), None);
    assert_eq!(staged.len_if_live(2), None);
}

pub(super) struct NetShard {
    pub(super) id: usize,
    pub(super) state: Mutex<ShardState>,
    pub(super) rx_inbox: Mutex<VecDeque<Vec<u8>>>,
    pub(super) error_inbox: Mutex<VecDeque<inet_datagram::WireError>>,
    pub(super) work_signal: work_signal::StackWorkSignal,
    pub(super) wake: epoch_wake::EpochWake<true>,
}

impl NetShard {
    pub(super) fn new(
        id: usize,
        stream_pool: Arc<stream_tx::SlotPool>,
        udp_pool: Arc<udp_rx::SlotPool>,
    ) -> Self {
        Self {
            id,
            state: Mutex::new(ShardState::new_with_pools(id, stream_pool, udp_pool)),
            rx_inbox: Mutex::new(VecDeque::new()),
            error_inbox: Mutex::new(VecDeque::new()),
            work_signal: work_signal::StackWorkSignal::new(),
            wake: epoch_wake::EpochWake::new(),
        }
    }

    pub(super) fn notify(&self) {
        if self.id == 0 {
            notify_inet_worker();
        } else {
            let is_owner = CURRENT_SHARD_OWNER.with(|cell| cell.get() == Some(self.id));
            self.work_signal.publish(is_owner, |endpoint| {
                let _ = rustos_svc_runtime::ipc::notify_endpoint(endpoint);
            });
            self.wake.signal();
        }
    }

    pub(super) fn work_seq(&self) -> u64 {
        if self.id == 0 {
            inet_work_seq()
        } else {
            self.work_signal.snapshot()
        }
    }

    pub(super) fn has_inbox_work(&self) -> bool {
        let rx = !self
            .rx_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if rx {
            return true;
        }
        !self
            .error_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }
}

thread_local! {
    pub(super) static CURRENT_SHARD_OWNER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

pub(super) fn become_shard_owner(shard: &NetShard, endpoint: u64) {
    CURRENT_SHARD_OWNER.with(|cell| cell.set(Some(shard.id)));
    if shard.id == 0 {
        become_stack_owner(endpoint);
    } else if endpoint != 0 {
        shard.work_signal.bind(endpoint);
    }
}

pub(super) struct PostUnlockWork {
    pub(super) retired_ports: Vec<PortOwnerKey>,
    pub(super) retired_flows: Vec<FlowKey>,
    pub(super) cross_shard_tx: Vec<Vec<u8>>,
    pub(super) routed_tx: Vec<(usize, Vec<u8>)>,
    pub(super) ext_tx_staged: Vec<ExternalTxFrame>,
    pub(super) arp_broadcast: Vec<Vec<u8>>,
    pub(super) routed_errors: Vec<(usize, inet_datagram::WireError)>,
    pub(super) publications: readiness::Publications,
    pub(super) local_work: bool,
    pub(super) shard_id: usize,
}

impl PostUnlockWork {
    pub(super) fn finish(self, cluster: &ShardCluster) {
        self.finish_transport(cluster).finish(cluster);
    }

    pub(super) fn finish_transport(self, cluster: &ShardCluster) -> PostUnlockSignals {
        if !self.retired_ports.is_empty() {
            cluster.ports.with_lock(|ports| {
                for key in self.retired_ports {
                    ports.remove(key);
                }
            });
        }
        if !self.retired_flows.is_empty() {
            assert_no_shard_held("FlowRouteTable::remove_batch");
            let mut routes = cluster
                .flow_routes
                .routes
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let map = Arc::make_mut(&mut *routes);
            for key in &self.retired_flows {
                map.remove(key);
            }
        }
        if !self.cross_shard_tx.is_empty() {
            let targets: Vec<(usize, Vec<u8>)> = {
                let routes = cluster.flow_routes.read();
                self.cross_shard_tx
                    .into_iter()
                    .map(|frame| (route_frame_with(&routes, &frame), frame))
                    .collect()
            };
            for (target, frame) in targets {
                cluster.push_rx(target, frame);
            }
        }
        for (target, frame) in self.routed_tx {
            cluster.push_rx(target, frame);
        }
        if !self.arp_broadcast.is_empty() {
            for frame in self.arp_broadcast {
                cluster.broadcast_neighbor_frame(&frame);
            }
        }
        for (target, err) in self.routed_errors {
            cluster.push_error(target, err);
        }
        if !self.ext_tx_staged.is_empty() {
            cluster.push_ext_tx(self.ext_tx_staged);
        }
        PostUnlockSignals {
            publications: self.publications,
            local_work: self.local_work,
            shard_id: self.shard_id,
        }
    }
}

/// May enter the kernel or wake unrelated service waiters. Creation and
/// final INET close send these after releasing the shard and directory.
#[must_use = "pending readiness and worker signals must be delivered"]
pub(super) struct PostUnlockSignals {
    publications: readiness::Publications,
    local_work: bool,
    shard_id: usize,
}

impl PostUnlockSignals {
    pub(super) fn empty(shard_id: usize) -> Self {
        Self {
            publications: readiness::Publications::new(),
            local_work: false,
            shard_id,
        }
    }

    /// Select exactly one generation for reply-bound initial publication.
    /// Do not suppress anything if the buffer contains a duplicate identity
    /// or if the install failed: these are ordinary multi-event signals.
    fn defer_initial_generation(&mut self, token: u64) -> Option<u64> {
        if token == 0 {
            return None;
        }
        let mut found = self.publications.iter().enumerate().filter(|(_, p)| p.0 == token);
        let (index, &(_, generation)) = found.next()?;
        if found.next().is_some() || generation == 0 || generation >> 63 != 0 {
            return None;
        }
        self.publications.remove(index);
        Some(generation)
    }

    pub(super) fn finish(self, cluster: &ShardCluster) {
        if self.local_work {
            if let Some(shard) = cluster.shards.get(self.shard_id) {
                shard.notify();
            }
        }
        let notify = !self.publications.is_empty();
        for (token, generation) in self.publications {
            readiness::publish_readiness_generation(token, generation);
        }
        if notify {
            notify_state_waiters();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingRetireState {
    InFlight,
    Retry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RetryClaim {
    Absent,
    InFlight,
    Claimed,
}

/// Tracks socket tokens whose live directory/shard entry has already been
/// removed (freeing `MAX_INET_SOCKETS`/`MAX_NETLINK_SOCKETS` capacity
/// immediately) while `provider_accounting::retire_final` is in flight or
/// awaiting retry after a transient failure.
#[derive(Default)]
pub(super) struct PendingRetirements {
    tokens: Mutex<HashMap<u64, PendingRetireState>>,
}

impl PendingRetirements {
    pub(super) fn contains(&self, token: u64) -> bool {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&token)
    }

    pub(super) fn mark_in_flight(&self, token: u64) {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token, PendingRetireState::InFlight);
    }

    pub(super) fn claim_retry(&self, token: u64) -> RetryClaim {
        let mut tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        match tokens.get_mut(&token) {
            None => RetryClaim::Absent,
            Some(PendingRetireState::InFlight) => RetryClaim::InFlight,
            Some(state @ PendingRetireState::Retry) => {
                *state = PendingRetireState::InFlight;
                RetryClaim::Claimed
            }
        }
    }

    pub(super) fn finish_retire(
        &self,
        token: u64,
        retire: impl FnOnce(u64) -> Result<(), i32>,
    ) -> Result<i32, i32> {
        match retire(token) {
            Ok(()) => {
                self.tokens
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&token);
                Ok(0)
            }
            Err(errno) => {
                self.tokens
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(token, PendingRetireState::Retry);
                Err(errno)
            }
        }
    }
}

pub(super) struct ShardCluster {
    pub(super) shards: Vec<NetShard>,
    pub(super) directory: SocketDirectory,
    pub(super) ports: PortRegistry,
    flow_routes: FlowRouteTable,
    pub(super) pending_retires: PendingRetirements,
    pub(super) ext_tx_queue: Mutex<VecDeque<ExternalTxFrame>>,
    pub(super) udp_pool: Arc<udp_rx::SlotPool>,
}

impl ShardCluster {
    fn new(shard_count: usize) -> Self {
        let count = shard_count.clamp(1, MAX_SHARDS);
        let stream_pool = Arc::new(stream_tx::SlotPool::new());
        let udp_pool = Arc::new(udp_rx::SlotPool::new());
        let shards = (0..count)
            .map(|id| NetShard::new(id, Arc::clone(&stream_pool), Arc::clone(&udp_pool)))
            .collect();
        Self {
            shards,
            directory: SocketDirectory::new(),
            ports: PortRegistry::new(),
            flow_routes: FlowRouteTable::new(),
            pending_retires: PendingRetirements::default(),
            ext_tx_queue: Mutex::new(VecDeque::new()),
            udp_pool,
        }
    }

    /// Entropy requires registered NetPolicy. Workers are still gated here:
    /// no request can detach a socket before every destination is ready.
    pub(super) fn prepare_inet(&self) -> Result<(), i32> {
        let seed = socket_lifecycle::mint_socket_token()?;
        for shard in self.shards.iter().skip(1) {
            shard.state.lock().unwrap_or_else(PoisonError::into_inner).inet_stack()?;
        }
        self.ports.with_lock(|ports| ports.next_ephemeral = Some(49152 + (seed as u16 % 16384)));
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn new_for_test(shard_count: usize) -> Self {
        let cluster = Self::new(shard_count);
        cluster.prepare_inet().expect("initialize data shards");
        cluster.lock_shard_quiet(0).inet = Some(InetStack::new_test_for_shard(0));
        cluster
    }

    /// Publish directory (scoped to `token`'s shard) and Shard 0 storage as
    /// one installation, finishing recorded readiness/worker signals AFTER the
    /// directory writer releases.
    pub(super) fn install_unpublished_inet_for<R, E>(
        &self,
        token: u64,
        initial_token: Option<u64>,
        mut mark: impl FnMut(usize),
        install: impl FnOnce(&mut DirectoryWrite<'_>, &mut NetStateGuard<'_>) -> Result<R, E>,
    ) -> (Result<R, E>, Option<u64>) {
        let (result, mut signals) = self.directory.with_write_for(token, |dir| {
            mark(0); // directory acquired
            let mut state = self.lock_shard(0);
            mark(1); // shard acquired
            let result = install(dir, &mut state);
            mark(2); // socket metadata/backing settled
            let signals = state.defer_notifications();
            mark(3); // shard released and transport work finished
            (result, signals)
        });
        mark(4); // directory released
        let initial_generation = if result.is_ok() {
            initial_token.and_then(|token| signals.defer_initial_generation(token))
        } else { None };
        signals.finish(self);
        mark(5); // all non-folded signals delivered
        (result, initial_generation)
    }

    #[cfg(test)]
    pub(super) fn install_unpublished_inet<R, E>(
        &self,
        initial_token: Option<u64>,
        mut mark: impl FnMut(usize),
        install: impl FnOnce(&mut DirectoryWrite<'_>, &mut NetStateGuard<'_>) -> Result<R, E>,
    ) -> (Result<R, E>, Option<u64>) {
        let (result, mut signals) = self.directory.with_write(|dir| {
            mark(0); // directory acquired
            let mut state = self.lock_shard(0);
            mark(1); // shard acquired
            let result = install(dir, &mut state);
            mark(2); // socket metadata/backing settled
            let signals = state.defer_notifications();
            mark(3); // shard released and transport work finished
            (result, signals)
        });
        mark(4); // directory released
        let initial_generation = if result.is_ok() {
            initial_token.and_then(|token| signals.defer_initial_generation(token))
        } else { None };
        signals.finish(self);
        mark(5); // all non-folded signals delivered
        (result, initial_generation)
    }

    pub(super) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Reads the flow-route table outside any `ShardState` lock.
    pub(super) fn read_flow_routes(&self) -> std::sync::RwLockReadGuard<'_, Arc<HashMap<FlowKey, usize>>> {
        self.flow_routes.read()
    }

    /// Snapshots the flow-route table outside any `ShardState` lock so Shard 0
    /// does not hold the `RwLock` across a full packet turn.
    pub(super) fn snapshot_flow_routes(&self) -> Arc<HashMap<FlowKey, usize>> {
        self.flow_routes.snapshot()
    }

    /// Inserts a flow route outside any `ShardState` lock.
    pub(super) fn insert_flow_route(&self, key: FlowKey, shard_id: usize) {
        self.flow_routes.insert(key, shard_id);
    }

    /// Removes a flow route outside any `ShardState` lock.
    pub(super) fn remove_flow_route(&self, key: &FlowKey) {
        self.flow_routes.remove(key);
    }

    /// Ordered `FlowRouteTable -> ShardState` helper with automatic rollback:
    /// publishes `key -> shard_id` before locking `shard_id`, runs `f`, drops
    /// the shard guard FIRST, and removes `key` if `f` returns `keep == false`.
    pub(super) fn with_flow_route_and_shard<R>(
        &self,
        key: FlowKey,
        shard_id: usize,
        f: impl FnOnce(&mut NetStateGuard<'_>) -> (R, bool),
    ) -> R {
        self.flow_routes.insert(key, shard_id);
        let (result, keep) = {
            let mut guard = self.lock_shard(shard_id);
            f(&mut guard)
        };
        if !keep {
            self.flow_routes.remove(&key);
        }
        result
    }

    /// Same as [`Self::with_flow_route_and_shard`] when route registration is
    /// conditional.
    pub(super) fn with_optional_flow_route_and_shard<R>(
        &self,
        key: Option<FlowKey>,
        shard_id: usize,
        f: impl FnOnce(&mut NetStateGuard<'_>) -> (R, bool),
    ) -> R {
        if let Some(fk) = key {
            return self.with_flow_route_and_shard(fk, shard_id, f);
        }
        let mut guard = self.lock_shard(shard_id);
        f(&mut guard).0
    }

    pub(super) fn lock_shard<'a>(&'a self, shard_id: usize) -> NetStateGuard<'a> {
        assert_no_shard_held("ShardCluster::lock_shard");
        let idx = shard_id.min(self.shards.len() - 1);
        match self.shards[idx].state.lock() {
            Ok(guard) => NetStateGuard::new_for_cluster(guard, self, idx, true),
            Err(_) => {
                eprintln!("netd: state lock poisoned; exiting");
                std::process::exit(101)
            }
        }
    }

    pub(super) fn lock_shard_quiet<'a>(&'a self, shard_id: usize) -> NetStateGuard<'a> {
        assert_no_shard_held("ShardCluster::lock_shard_quiet");
        let idx = shard_id.min(self.shards.len() - 1);
        match self.shards[idx].state.lock() {
            Ok(guard) => NetStateGuard::new_for_cluster(guard, self, idx, false),
            Err(_) => {
                eprintln!("netd: state lock poisoned; exiting");
                std::process::exit(101)
            }
        }
    }

    pub(super) fn locate_socket(&self, token: u64) -> Option<SocketLocation> {
        if let Some(loc) = self.directory.lookup(token) {
            return Some(loc);
        }
        // In host tests some legacy test helpers insert directly into Shard 0
        // without calling `handle_socket`. Fall back to Shard 0 in tests only.
        #[cfg(test)]
        {
            let shard0 = self.lock_shard_quiet(0);
            if shard0.inet_sockets.contains_key(&token) {
                return Some(SocketLocation::Inet(0));
            }
            if shard0.netlink_sockets.contains_key(&token) {
                return Some(SocketLocation::Netlink);
            }
        }
        None
    }

    pub(super) fn locate_socket_with_kind(&self, token: u64) -> Option<(SocketLocation, Option<bool>)> {
        if let Some(found) = self.directory.lookup_with_kind(token) {
            return Some(found);
        }
        #[cfg(test)]
        {
            let shard0 = self.lock_shard_quiet(0);
            if let Some(sock) = shard0.inet_sockets.get(&token) {
                return Some((SocketLocation::Inet(0), Some(sock.transport.is_datagram())));
            }
            if shard0.netlink_sockets.contains_key(&token) {
                return Some((SocketLocation::Netlink, None));
            }
        }
        None
    }

    pub(super) fn push_rx(&self, shard_id: usize, frame: Vec<u8>) {
        let Some(shard) = self.shards.get(shard_id) else {
            return;
        };
        {
            let mut inbox = shard.rx_inbox.lock().unwrap_or_else(PoisonError::into_inner);
            if inbox.len() < MAX_SHARD_INBOX_FRAMES {
                inbox.push_back(frame);
            }
        }
        shard.notify();
    }

    pub(super) fn push_error(&self, shard_id: usize, err: inet_datagram::WireError) {
        let Some(shard) = self.shards.get(shard_id) else {
            return;
        };
        {
            let mut inbox = shard.error_inbox.lock().unwrap_or_else(PoisonError::into_inner);
            if inbox.len() < MAX_SHARD_ERROR_INBOX {
                inbox.push_back(err);
            }
        }
        shard.notify();
    }

    pub(super) fn broadcast_neighbor_frame(&self, frame: &[u8]) {
        for shard_id in 1..self.shards.len() {
            self.push_rx(shard_id, frame.to_vec());
        }
    }

    pub(super) fn push_ext_tx(&self, frames: Vec<ExternalTxFrame>) {
        if frames.is_empty() {
            return;
        }
        {
            let mut queue = self
                .ext_tx_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for frame in frames {
                if queue.len() < MAX_EXT_TX_QUEUE_FRAMES {
                    queue.push_back(frame);
                }
            }
        }
        self.shards[0].notify();
    }

    pub(super) fn notify_all_shards(&self) {
        for shard in &self.shards {
            shard.notify();
        }
    }

    #[cfg(test)]
    pub(super) fn settle_for_test(&self) {
        for _ in 0..32 {
            let mut any_work = false;
            for id in 0..self.shards.len() {
                if id == 0 {
                    let (outcome, _, _, _) = service_loop::run_readiness_turn_in(self);
                    any_work |= outcome.ingress || outcome.exhausted;
                } else {
                    let (outcome, _) = service_loop::run_shard_readiness_turn_in(self, id);
                    any_work |= outcome.ingress || outcome.exhausted;
                }
            }
            let pending_inbox = self.shards.iter().any(NetShard::has_inbox_work);
            if !any_work && !pending_inbox {
                break;
            }
        }
    }
}

pub(super) fn global_cluster() -> &'static ShardCluster {
    static CLUSTER: OnceLock<ShardCluster> = OnceLock::new();
    CLUSTER.get_or_init(|| {
        let cluster = ShardCluster::new(configured_shard_count());
        #[cfg(test)]
        cluster.prepare_inet().expect("initialize test data shards");
        cluster
    })
}
