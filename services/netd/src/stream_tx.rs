//! Shared-memory TCP stream ring side in `netd`. Called only while holding
//! `NetState`; `netd` owns all TCP/socket policy and `smoltcp` buffering.

use super::stream_cursor;
use super::*;
use core::sync::atomic::Ordering;
use std::collections::BTreeSet;
use rustos_user_abi::stream_wait;
use rustos_user_abi::syscall::{
    NET_BROKER_OP_STREAM_ATTACH, NET_BROKER_OP_STREAM_DETACH, NET_BROKER_OP_STREAM_FUSE,
    NET_BROKER_OP_STREAM_SLOT_MAP, NET_BROKER_OP_STREAM_UNFUSE, NET_BROKER_OP_STREAM_WAKE, NET_STREAM_DETACH_PAUSE_TX, NET_STREAM_DETACH_RESUME_TX,
    NET_STREAM_DETACH_RETIRE, STREAM_RING_HEADER_BYTES, STREAM_RING_REGION_BYTES,
    STREAM_RING_RX_BYTES, STREAM_RING_SLOTS, STREAM_RING_TX_BYTES, STREAM_RX_FLAG_EOF,
    STREAM_RX_FLAG_RESET, STREAM_RX_FLAG_RETIRED, STREAM_TX_FLAG_CLOSED, STREAM_TX_FLAG_RETIRED,
    StreamRingHeader,
};

pub(super) fn enabled() -> bool {
    option_env!("RUSTOS_NETD_STREAM_RING") != Some("0")
}

pub(super) struct MappedRegion {
    base: *mut u8,
    bytes: usize,
}

impl MappedRegion {
    pub(super) fn from_raw(base: *mut u8, bytes: usize) -> Self {
        Self { base, bytes }
    }

    pub(super) fn raw_ptr(&self) -> *mut u8 {
        self.base
    }
}

// SAFETY: `base` points to `netd`'s sealed `MAP_SHARED` memfd region; active access
// is serialized by the owning shard's `ShardState` mutex.
unsafe impl Send for MappedRegion {}
unsafe impl Sync for MappedRegion {}

impl Drop for MappedRegion {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: `self.base` was returned by `libc::mmap` with `self.bytes`.
            unsafe {
                let _ = libc::munmap(self.base.cast(), self.bytes);
            }
        }
    }
}

pub(super) struct SlotPool {
    inner: Mutex<SlotPoolInner>,
}

/// RAII lease for a pre-acquired TCP stream ring slot (mapped outside shard locks).
pub(super) struct PreparedSlot<'a> {
    pool: &'a SlotPool,
    idx: usize,
    region: core::mem::ManuallyDrop<std::sync::Arc<MappedRegion>>,
    taken: bool,
}

impl<'a> PreparedSlot<'a> {
    fn take(mut self) -> (usize, std::sync::Arc<MappedRegion>) {
        self.taken = true;
        // SAFETY: `self.taken` prevents `Drop` from taking or releasing `region` again.
        let region = unsafe { core::mem::ManuallyDrop::take(&mut self.region) };
        (self.idx, region)
    }
}

impl Drop for PreparedSlot<'_> {
    fn drop(&mut self) {
        if !self.taken {
            // SAFETY: `Drop` runs once and `self.taken` is false so `region` is live.
            unsafe { core::mem::ManuallyDrop::drop(&mut self.region) };
            self.pool.release(self.idx);
        }
    }
}

pub(super) enum AcquireCached {
    Hit(usize, std::sync::Arc<MappedRegion>),
    NeedsMap,
    Full,
}

struct SlotPoolInner {
    in_use: [bool; STREAM_RING_SLOTS],
    regions: [Option<std::sync::Arc<MappedRegion>>; STREAM_RING_SLOTS],
}

impl SlotPool {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(SlotPoolInner {
                in_use: [false; STREAM_RING_SLOTS],
                regions: [const { None }; STREAM_RING_SLOTS],
            }),
        }
    }

    pub(super) fn acquire(&self) -> Option<(usize, std::sync::Arc<MappedRegion>)> {
        let (slot_idx, existing) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let idx = guard.in_use.iter().position(|used| !*used)?;
            guard.in_use[idx] = true;
            (idx, guard.regions[idx].clone())
        };
        if let Some(region) = existing {
            return Some((slot_idx, region));
        }
        let Some(ptr) = crate::packet_provider::alloc_sealed_memfd_mapping(
            c"netd-stream",
            STREAM_RING_REGION_BYTES,
            |fd| broker(NET_BROKER_OP_STREAM_SLOT_MAP, slot_idx as u64, fd as u64, 0, 0).map(|_| ()),
        ) else {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_use[slot_idx] = false;
            return None;
        };
        let region = std::sync::Arc::new(MappedRegion {
            base: ptr,
            bytes: STREAM_RING_REGION_BYTES,
        });
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.regions[slot_idx] = Some(std::sync::Arc::clone(&region));
        Some((slot_idx, region))
    }

    pub(super) fn try_acquire_cached(&self) -> AcquireCached {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((idx, region)) = guard
            .in_use
            .iter()
            .zip(guard.regions.iter())
            .enumerate()
            .find_map(|(idx, (used, region))| {
                (!*used)
                    .then(|| region.as_ref().map(|r| (idx, std::sync::Arc::clone(r))))
                    .flatten()
            })
        {
            guard.in_use[idx] = true;
            AcquireCached::Hit(idx, region)
        } else if guard.in_use.iter().any(|used| !*used) {
            AcquireCached::NeedsMap
        } else {
            AcquireCached::Full
        }
    }

    pub(super) fn prepare(&self) -> Option<PreparedSlot<'_>> {
        let (idx, region) = self.acquire()?;
        Some(PreparedSlot {
            pool: self,
            idx,
            region: core::mem::ManuallyDrop::new(region),
            taken: false,
        })
    }

    pub(super) fn release(&self, slot_idx: usize) {
        if slot_idx < STREAM_RING_SLOTS {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_use[slot_idx] = false;
        }
    }

    #[cfg(test)]
    pub(super) fn in_use_count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_use.iter().filter(|used| **used).count()
    }
}

struct MappedSlot {
    base: *mut u8,
    region: Option<std::sync::Arc<MappedRegion>>,
    global_idx: usize,
    token: u64,
    rx_tail_seen: u32,
}

// SAFETY: `base` points to `netd`'s own `mmap(MAP_SHARED)` memfd region and is
// owned solely by `NetState` under its mutex.
unsafe impl Send for MappedSlot {}

impl MappedSlot {
    #[inline]
    fn header(&self) -> &StreamRingHeader {
        // SAFETY: page 0 is page-aligned and >= `size_of::<StreamRingHeader>()`.
        unsafe { &*(self.base.cast::<StreamRingHeader>()) }
    }

    #[inline]
    fn rx_ptr(&self) -> *mut u8 {
        // SAFETY: offset `STREAM_RING_HEADER_BYTES` lies within the mapped region.
        unsafe { self.base.add(STREAM_RING_HEADER_BYTES) }
    }

    #[inline]
    fn tx_ptr(&self) -> *const u8 {
        // SAFETY: offset `STREAM_RING_HEADER_BYTES + STREAM_RING_RX_BYTES` lies within the mapped region.
        unsafe { self.base.add(STREAM_RING_HEADER_BYTES + STREAM_RING_RX_BYTES) }
    }

    fn write_rx(&self, start_pos: u32, src: &[u8]) {
        let len = src.len();
        if len == 0 {
            return;
        }
        let (off, first, rest) = stream_cursor::split(start_pos, len, STREAM_RING_RX_BYTES);
        // SAFETY: `[start_pos..+len]` does not overlap `[rx_tail..rx_head]` because
        // callers bound `len <= STREAM_RING_RX_BYTES - (rx_head - rx_tail)`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.rx_ptr().add(off), first);
            if rest > 0 {
                core::ptr::copy_nonoverlapping(src[first..].as_ptr(), self.rx_ptr(), rest);
            }
        }
    }

    fn read_rx_slices(&self, start_pos: u32, len: usize) -> (&[u8], &[u8]) {
        let (off, first, rest) = stream_cursor::split(start_pos, len, STREAM_RING_RX_BYTES);
        // SAFETY: `off + first <= STREAM_RING_RX_BYTES` and `rest <= off`, both
        // inside the RX region; caller holds NetState and Ring 0 is detached.
        unsafe {
            let s1 = core::slice::from_raw_parts(self.rx_ptr().add(off), first);
            let s2 = if rest > 0 {
                core::slice::from_raw_parts(self.rx_ptr(), rest)
            } else {
                &[]
            };
            (s1, s2)
        }
    }

    fn read_tx_slices(&self, start_pos: u32, len: usize) -> (&[u8], &[u8]) {
        // `len` comes from a producer-written cursor: `split` clamps it to the
        // ring, so neither slice can leave the mapping.
        let (off, first, rest) = stream_cursor::split(start_pos, len, STREAM_RING_TX_BYTES);
        // SAFETY: `off + first <= STREAM_RING_TX_BYTES` and `rest <= off`, both
        // inside the TX region; the producer never overwrites `[tx_tail..tx_head)`.
        unsafe {
            let s1 = core::slice::from_raw_parts(self.tx_ptr().add(off), first);
            let s2 = if rest > 0 {
                core::slice::from_raw_parts(self.tx_ptr(), rest)
            } else {
                &[]
            };
            (s1, s2)
        }
    }
}

impl Drop for MappedSlot {
    fn drop(&mut self) {
        if self.region.is_none() && !self.base.is_null() {
            // SAFETY: `self.base` was returned by `libc::mmap` with `STREAM_RING_REGION_BYTES`.
            unsafe {
                let _ = libc::munmap(self.base.cast(), STREAM_RING_REGION_BYTES);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct StreamTx {
    pool: Option<std::sync::Arc<SlotPool>>,
    shard_endpoint: u64,
    slots: Vec<MappedSlot>,
    attached: BTreeMap<u64, usize>,
    pending_shutdown: BTreeMap<u64, VecDeque<u8>>,
    // Bytes captured after PAUSE but before a successful RETIRE are not a
    // committed shutdown. An empty entry still blocks periodic draining.
    retry_tx: BTreeMap<u64, VecDeque<u8>>,
    /// Unread RX bytes drained out of a live-retired ring (e.g. post-attach
    /// `SO_RCVTIMEO`/`SO_SNDTIMEO` or `MSG_WAITALL`), served FIFO before `smoltcp`.
    pending_rx: BTreeMap<u64, VecDeque<u8>>,
    /// Unsent TX bytes drained out of a live-retired ring that did not fit
    /// in `smoltcp` at retirement time, drained FIFO before any later write.
    pending_tx: BTreeMap<u64, VecDeque<u8>>,
    /// Both ends of a local connection whose rings Ring 0 moves directly
    /// (`stream_fuse`), keyed both ways. netd neither drains a fused TX ring
    /// nor fills a fused RX ring, and unfuses before any detach.
    fused: BTreeMap<u64, u64>,
    /// Local pairs waiting to fuse, keyed both ways. netd stops feeding their
    /// TX rings into the stack so what it already took drains to the peer;
    /// fusion follows once neither stack holds a byte.
    fusing: BTreeMap<u64, u64>,
}

#[cfg(test)]
type TestBrokerFn = Box<dyn FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>>;

#[cfg(test)]
thread_local! {
    static TEST_BROKER: std::cell::RefCell<Option<TestBrokerFn>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn with_test_broker<R>(
    f: impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32> + 'static,
    run: impl FnOnce() -> R,
) -> R {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_BROKER.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }
    TEST_BROKER.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(f));
    });
    let _reset = Reset;
    run()
}

impl Drop for StreamTx {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.as_ref() {
            for slot in &self.slots {
                if slot.token != 0 && slot.region.is_some() {
                    pool.release(slot.global_idx);
                }
            }
        }
    }
}

pub(super) fn broker(op: u16, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> Result<u64, i32> {
    #[cfg(test)]
    if let Some(res) = TEST_BROKER.with(|cell| {
        cell.borrow_mut().as_mut().map(|f| f(op, arg0, arg1, arg2, arg3))
    }) {
        return res;
    }
    let args = RustosNetBrokerArgs {
        process_id: 1,
        op,
        reserved0: 0,
        reserved1: 0,
        arg0,
        arg1,
        arg2,
        arg3,
        arg4: 0,
        arg5: 0,
    };
    let result = syscall1(
        SYS_RUSTOS_NET_BROKER,
        (&args as *const RustosNetBrokerArgs) as u64,
    );
    if result < 0 {
        Err(last_errno())
    } else {
        Ok(result as u64)
    }
}

pub(super) fn wake_waiters(token: u64) {
    let _ = broker(NET_BROKER_OP_STREAM_WAKE, token, 0, 0, 0);
}

impl StreamTx {
    pub(super) fn with_pool(pool: std::sync::Arc<SlotPool>) -> Self {
        let mut s = Self::default();
        s.pool = Some(pool);
        s
    }

    pub(super) fn pool(&self) -> Option<std::sync::Arc<SlotPool>> {
        self.pool.clone()
    }

    pub(super) fn set_shard_endpoint(&mut self, endpoint: u64) {
        self.shard_endpoint = endpoint;
    }

    #[cfg(test)]
    pub(super) fn insert_test_slot(&mut self, token: u64, global_idx: usize, base: *mut u8) {
        let vec_idx = self.alloc_local_slot(global_idx, None, base);
        self.slots[vec_idx].token = token;
        self.attached.insert(token, vec_idx);
    }

    #[cfg(test)]
    pub(super) fn test_pool_alloc(&self) -> Option<usize> {
        let pool = self.pool.as_ref()?;
        let mut guard = pool.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.in_use.iter().position(|used| !*used)?;
        guard.in_use[idx] = true;
        Some(idx)
    }

    #[cfg(test)]
    pub(super) fn test_pool_release(&self, idx: usize) {
        if let Some(pool) = self.pool.as_ref() {
            pool.release(idx);
        }
    }

    #[cfg(test)]
    pub(super) fn test_pool_in_use(&self) -> usize {
        self.pool.as_ref().map_or(0, |p| p.in_use_count())
    }

    fn alloc_local_slot(&mut self, global_idx: usize, region: Option<std::sync::Arc<MappedRegion>>, base: *mut u8) -> usize {
        if let Some(vec_idx) = self.slots.iter().position(|s| s.token == 0) {
            self.slots[vec_idx] = MappedSlot {
                base,
                region,
                global_idx,
                token: 0,
                rx_tail_seen: 0,
            };
            vec_idx
        } else {
            self.slots.push(MappedSlot {
                base,
                region,
                global_idx,
                token: 0,
                rx_tail_seen: 0,
            });
            self.slots.len() - 1
        }
    }

    fn ensure_free_slot(&mut self) -> Option<usize> {
        if let Some(pool) = self.pool.clone() {
            let (global_idx, region) = pool.acquire()?;
            let base = region.base;
            return Some(self.alloc_local_slot(global_idx, Some(region), base));
        }
        if let Some(idx) = self.slots.iter().position(|s| s.token == 0) {
            return Some(idx);
        }
        if self.slots.len() >= STREAM_RING_SLOTS {
            return None;
        }
        let slot_idx = self.slots.len();
        let ptr = crate::packet_provider::alloc_sealed_memfd_mapping(
            c"netd-stream",
            STREAM_RING_REGION_BYTES,
            |fd| broker(NET_BROKER_OP_STREAM_SLOT_MAP, slot_idx as u64, fd as u64, 0, 0).map(|_| ()),
        )?;
        self.slots.push(MappedSlot {
            base: ptr,
            region: None,
            global_idx: slot_idx,
            token: 0,
            rx_tail_seen: 0,
        });
        Some(slot_idx)
    }

    fn release_unused_slot(&mut self, vec_idx: usize) {
        let global_idx = self.slots[vec_idx].global_idx;
        let had_region = self.slots[vec_idx].region.take().is_some();
        self.slots[vec_idx].token = 0;
        if had_region {
            self.slots[vec_idx].base = core::ptr::null_mut();
            if let Some(pool) = self.pool.as_ref() {
                pool.release(global_idx);
            }
        }
    }

    pub(super) fn contains(&self, token: u64) -> bool {
        self.attached.contains_key(&token)
    }

    fn has_pending_buffers(&self, token: u64) -> bool {
        self.pending_rx.get(&token).is_some_and(|q| !q.is_empty())
            || self.pending_tx.get(&token).is_some_and(|q| !q.is_empty())
            || self.pending_shutdown.contains_key(&token)
            || self.retry_tx.contains_key(&token)
    }

    fn can_attach(&self, token: u64, socket: &tcp::Socket, options: &SocketOptions) -> bool {
        enabled()
            && !self.attached.contains_key(&token)
            && !self.has_pending_buffers(token)
            && options.recv_timeout == (0, 0)
            && options.snd_timeout == (0, 0)
            && (socket.may_send() || socket.can_recv() || inet_tcp::tcp_receive_closed(socket))
    }

    fn finish_attach(
        &mut self,
        token: u64,
        vec_idx: usize,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
    ) {
        let global_idx = self.slots[vec_idx].global_idx;
        if broker(
            NET_BROKER_OP_STREAM_ATTACH,
            global_idx as u64,
            token,
            self.shard_endpoint,
            0,
        )
        .is_err()
        {
            self.release_unused_slot(vec_idx);
            return;
        }
        self.slots[vec_idx].token = token;
        self.slots[vec_idx].rx_tail_seen = 0;
        self.attached.insert(token, vec_idx);
        let _ = Self::drain_slot_rx(&mut self.slots[vec_idx], token, socket, handle, terminations);
    }

    /// Non-allocating attach attempt: grabs an already-mapped pool slot under
    /// the shard lock. Returns `Some(pool)` when only unmapped free slots exist
    /// so the caller can drop shard locks, call `pool.prepare()`, and finish
    /// via `attach_prepared`.
    pub(super) fn try_attach_cached(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        options: &SocketOptions,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
    ) -> Option<std::sync::Arc<SlotPool>> {
        if !self.can_attach(token, socket, options) {
            return None;
        }
        if let Some(pool) = self.pool.clone() {
            return match pool.try_acquire_cached() {
                AcquireCached::Hit(global_idx, region) => {
                    let base = region.raw_ptr();
                    let vec_idx = self.alloc_local_slot(global_idx, Some(region), base);
                    self.finish_attach(token, vec_idx, socket, handle, terminations);
                    None
                }
                AcquireCached::NeedsMap => Some(pool),
                AcquireCached::Full => None,
            };
        }
        self.try_attach(token, socket, handle, options, terminations);
        None
    }

    /// Completes attach with a slot mapped outside shard locks. Returns the
    /// unused lease if socket state/options no longer qualify so the caller
    /// can drop it after releasing shard locks.
    pub(super) fn attach_prepared<'a>(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        options: &SocketOptions,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
        prepared: PreparedSlot<'a>,
    ) -> Option<PreparedSlot<'a>> {
        if !self.can_attach(token, socket, options) {
            return Some(prepared);
        }
        let (global_idx, region) = prepared.take();
        let base = region.raw_ptr();
        let vec_idx = self.alloc_local_slot(global_idx, Some(region), base);
        self.finish_attach(token, vec_idx, socket, handle, terminations);
        None
    }

    pub(super) fn try_attach(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        options: &SocketOptions,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
    ) {
        if !self.can_attach(token, socket, options) {
            return;
        }
        let Some(vec_idx) = self.ensure_free_slot() else {
            return;
        };
        self.finish_attach(token, vec_idx, socket, handle, terminations);
    }

    pub(super) fn after_send(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        options: &SocketOptions,
        sent: usize,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
    ) {
        if !enabled() || !socket.may_send() {
            return;
        }
        if let Some(&vec_idx) = self.attached.get(&token) {
            if self.unfuse_with(token, &mut broker).is_err() {
                return;
            }
            let global_idx = self.slots[vec_idx].global_idx;
            let _ = broker(
                NET_BROKER_OP_STREAM_DETACH,
                global_idx as u64,
                token,
                NET_STREAM_DETACH_RESUME_TX,
                0,
            );
        } else if sent != 0 {
            self.try_attach(token, socket, handle, options, terminations);
        }
    }

    pub(super) fn accepts_rx_handoff(&self, token: u64) -> bool {
        self.attached.get(&token).is_some_and(|&idx| {
            self.slots[idx].header().rx_flags.load(Ordering::Acquire)
                & (STREAM_RX_FLAG_RESET | STREAM_RX_FLAG_RETIRED) == 0
        })
    }

    pub(super) fn pending_rx_len(&self, token: u64) -> usize {
        self.pending_rx.get(&token).map_or(0, VecDeque::len)
    }

    pub(super) fn peek_pending_rx(&self, token: u64, dst: &mut [u8]) -> usize {
        let Some(q) = self.pending_rx.get(&token) else {
            return 0;
        };
        let (s1, s2) = q.as_slices();
        let n1 = dst.len().min(s1.len());
        dst[..n1].copy_from_slice(&s1[..n1]);
        let n2 = (dst.len() - n1).min(s2.len());
        if n2 > 0 {
            dst[n1..n1 + n2].copy_from_slice(&s2[..n2]);
        }
        n1 + n2
    }

    pub(super) fn take_pending_rx(&mut self, token: u64, dst: &mut [u8]) -> usize {
        let taken = self.peek_pending_rx(token, dst);
        if taken > 0 {
            if let Some(q) = self.pending_rx.get_mut(&token) {
                q.drain(..taken);
                if q.is_empty() {
                    self.pending_rx.remove(&token);
                }
            }
        }
        taken
    }

    pub(super) fn rx_pending_bytes(&self, token: u64) -> usize {
        let mut total = self.pending_rx_len(token);
        if let Some(&slot_idx) = self.attached.get(&token) {
            let hdr = self.slots[slot_idx].header();
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            let rx_tail = hdr.rx_tail.load(Ordering::Acquire);
            total = total.saturating_add(stream_cursor::pending(rx_head, rx_tail, STREAM_RING_RX_BYTES));
        }
        total
    }

    pub(super) fn rx_has_data_or_eof(&self, token: u64) -> bool {
        if self.pending_rx.get(&token).is_some_and(|q| !q.is_empty()) {
            return true;
        }
        let Some(&slot_idx) = self.attached.get(&token) else {
            return false;
        };
        let slot = &self.slots[slot_idx];
        let hdr = slot.header();
        let rx_head = hdr.rx_head.load(Ordering::Relaxed);
        let rx_tail = hdr.rx_tail.load(Ordering::Acquire);
        let rx_flags = hdr.rx_flags.load(Ordering::Acquire);
        rx_head != rx_tail || (rx_flags & (STREAM_RX_FLAG_EOF | STREAM_RX_FLAG_RESET) != 0)
    }

    pub(super) fn immediate_rx_pending(&self, token: u64) -> bool {
        self.pending_rx.get(&token).is_some_and(|q| !q.is_empty())
    }

    pub(super) fn immediate_tx_allowed(&self, token: u64, socket: &tcp::Socket) -> bool {
        socket.may_send()
            && !self.pending_shutdown.contains_key(&token)
            && !self.pending_tx.get(&token).is_some_and(|q| !q.is_empty())
    }

    pub(super) fn tx_has_space(&self, token: u64, socket: &tcp::Socket) -> bool {
        if self.pending_shutdown.contains_key(&token)
            || self.pending_tx.get(&token).is_some_and(|q| !q.is_empty())
        {
            return false;
        }
        let Some(&slot_idx) = self.attached.get(&token) else {
            return socket.can_send();
        };
        let slot = &self.slots[slot_idx];
        let hdr = slot.header();
        let tx_head = hdr.tx_head.load(Ordering::Acquire);
        let tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let tx_flags = hdr.tx_flags.load(Ordering::Relaxed);
        (tx_head.wrapping_sub(tx_tail) as usize) < STREAM_RING_TX_BYTES
            && (tx_flags & (STREAM_TX_FLAG_CLOSED | STREAM_TX_FLAG_RETIRED) == 0)
    }

    pub(super) fn observe_tx(&mut self, token: u64, socket: &tcp::Socket) -> bool {
        if !self.attached.contains_key(&token) {
            return self.tx_has_space(token, socket);
        }
        if !socket.may_send() {
            let slot_idx = self.attached[&token];
            let hdr = self.slots[slot_idx].header();
            if hdr.tx_flags.fetch_or(STREAM_TX_FLAG_CLOSED, Ordering::Release) & STREAM_TX_FLAG_CLOSED == 0 {
                stream_wait::publication_barrier();
                if stream_wait::take(&hdr.tx_wait_armed) {
                    wake_waiters(token);
                }
            }
            false
        } else {
            self.tx_has_space(token, socket)
        }
    }

    fn drain_slot_tx(slot: &mut MappedSlot, token: u64, socket: &mut tcp::Socket) -> (bool, bool, bool) {
        let hdr = slot.header();
        let mut tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let mut moved = 0_usize;
        let mut dirty = false;
        loop {
            let tx_head = hdr.tx_head.load(Ordering::Acquire);
            let avail = stream_cursor::pending(tx_head, tx_tail, STREAM_RING_TX_BYTES);
            if avail == 0 || !socket.can_send() {
                break;
            }
            let (s1, s2) = slot.read_tx_slices(tx_tail, avail);
            let sent1 = match socket.send_slice(s1) {
                Ok(n) => n,
                Err(_) => break,
            };
            let mut sent = sent1;
            if sent1 == s1.len() && !s2.is_empty() {
                if let Ok(sent2) = socket.send_slice(s2) {
                    sent += sent2;
                }
            }
            if sent == 0 {
                break;
            }
            tx_tail = tx_tail.wrapping_add(sent as u32);
            moved += sent;
            dirty = true;
            if sent < avail {
                break;
            }
        }
        if moved > 0 {
            hdr.tx_tail.store(tx_tail, Ordering::Release);
        }
        if !socket.may_send() {
            if hdr.tx_flags.fetch_or(STREAM_TX_FLAG_CLOSED, Ordering::Release)
                & STREAM_TX_FLAG_CLOSED
                == 0
            {
                dirty = true;
            }
        }
        let mut more = false;
        let tx_head_now = hdr.tx_head.load(Ordering::Acquire);
        let avail_after = tx_head_now.wrapping_sub(tx_tail) as usize;
        if avail_after == 0 {
            stream_wait::arm([Some(&hdr.tx_work_armed)]);
            if hdr.tx_head.load(Ordering::Acquire) != tx_tail && socket.can_send() {
                more = true;
            }
        } else {
            stream_wait::publication_barrier();
            more = socket.can_send();
        }
        if stream_wait::notify_tx_space(&hdr.tx_wait_armed, moved, !socket.may_send()) {
            wake_waiters(token);
        }
        (moved > 0, more, dirty)
    }

    fn drain_slot_rx(
        slot: &mut MappedSlot,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        terminations: &mut HashMap<SocketHandle, TcpTermination>,
    ) -> (bool, bool, bool) {
        let hdr = slot.header();
        let before_queue = socket.recv_queue();
        let cap = socket.recv_capacity();
        let mut rx_head = hdr.rx_head.load(Ordering::Relaxed);
        let mut rx_tail = hdr.rx_tail.load(Ordering::Acquire);
        let mut free = STREAM_RING_RX_BYTES.saturating_sub(rx_head.wrapping_sub(rx_tail) as usize);
        let mut moved = 0_usize;
        while free > 0 && socket.can_recv() {
            let copied = socket.recv(|smol_bytes| {
                let take = smol_bytes.len().min(free);
                slot.write_rx(rx_head, &smol_bytes[..take]);
                (take, take)
            });
            let Ok(take) = copied else {
                break;
            };
            if take == 0 {
                break;
            }
            rx_head = rx_head.wrapping_add(take as u32);
            free -= take;
            moved += take;
        }
        let mut flags_added = 0_u32;
        if !socket.can_recv() && inet_tcp::tcp_receive_closed(socket) {
            if hdr.rx_flags.load(Ordering::Relaxed) & STREAM_RX_FLAG_EOF == 0 {
                flags_added |= STREAM_RX_FLAG_EOF;
            }
        }
        if !socket.can_recv() && inet_tcp::tcp_reset_pending_in(terminations, socket, handle) {
            if hdr.rx_flags.load(Ordering::Relaxed) & STREAM_RX_FLAG_RESET == 0 {
                flags_added |= STREAM_RX_FLAG_RESET;
            }
        }
        if moved > 0 {
            hdr.rx_head.store(rx_head, Ordering::Release);
        }
        if flags_added != 0 {
            hdr.rx_flags.fetch_or(flags_added, Ordering::Release);
        }
        let mut more = false;
        if socket.can_recv() && free == 0 {
            stream_wait::arm([Some(&hdr.rx_space_armed)]);
            rx_tail = hdr.rx_tail.load(Ordering::Acquire);
            if (rx_head.wrapping_sub(rx_tail) as usize) < STREAM_RING_RX_BYTES {
                more = true;
            }
        } else {
            stream_wait::publication_barrier();
        }
        if moved > 0 || flags_added != 0 {
            if stream_wait::take(&hdr.rx_wait_armed) {
                wake_waiters(token);
            }
        }
        slot.rx_tail_seen = rx_tail;
        let after_queue = socket.recv_queue();
        let before_free = cap.saturating_sub(before_queue);
        let after_free = cap.saturating_sub(after_queue);
        let wake_egress =
            moved > 0 && (before_queue > cap / 3 || after_free >= 2 * before_free.max(1));
        (moved > 0 || flags_added != 0, wake_egress, more)
    }

    pub(super) fn is_fused(&self, token: u64) -> bool {
        self.fused.contains_key(&token)
    }

    /// netd consumes this TX ring itself (neither fused nor waiting to fuse).
    fn netd_drains_tx(&self, token: u64) -> bool {
        !self.fused.contains_key(&token) && !self.fusing.contains_key(&token)
    }

    /// Ring cursors (`(rx_head << 32) | tx_tail`) for an attached TCP stream,
    /// zero without an attached ring. Covers both fused and unfused rings so an
    /// edge-triggered waiter observes new readiness generations whenever `rx_head`
    /// or `tx_tail` advances, even after Ring 0 drains `rx_ring` or fills
    /// `tx_ring` without an intervening `POLL_BATCH`.
    pub(super) fn ring_progress(&self, token: u64) -> u64 {
        let Some(&slot_idx) = self.attached.get(&token) else {
            return 0;
        };
        let hdr = self.slots[slot_idx].header();
        u64::from(hdr.rx_head.load(Ordering::Acquire)) << 32
            | u64::from(hdr.tx_tail.load(Ordering::Acquire))
    }

    /// Hands both rings of a fused pair back to netd. Every detach path runs
    /// this first: Ring 0 refuses to detach a fused slot.
    fn unfuse_with(
        &mut self,
        token: u64,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        // A pair still waiting to fuse owns nothing in Ring 0: dropping the
        // intent hands its TX rings back to netd's own drain.
        if let Some(peer) = self.fusing.remove(&token) {
            self.fusing.remove(&peer);
        }
        let Some(&peer) = self.fused.get(&token) else {
            return Ok(());
        };
        let (Some(&slot_vec), Some(&peer_vec)) = (self.attached.get(&token), self.attached.get(&peer)) else {
            return Err(libc::EPROTO);
        };
        let slot = self.slots[slot_vec].global_idx;
        let peer_slot = self.slots[peer_vec].global_idx;
        call(NET_BROKER_OP_STREAM_UNFUSE, slot as u64, token, peer_slot as u64, peer)?;
        self.fused.remove(&token);
        self.fused.remove(&peer);
        Ok(())
    }

    /// Fuses one quiescent local pair. The caller has checked the stack side
    /// (both established, no queued or unacknowledged byte, no loopback frame
    /// in flight); Ring 0 checks the rings and refuses anything else.
    pub(super) fn fuse_with(
        &mut self,
        a: u64,
        b: u64,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        let (Some(&vec_a), Some(&vec_b)) = (self.attached.get(&a), self.attached.get(&b)) else {
            return Err(libc::ENOENT);
        };
        if self.fused.contains_key(&a) || self.fused.contains_key(&b) {
            return Err(libc::EEXIST);
        }
        let slot_a = self.slots[vec_a].global_idx;
        let slot_b = self.slots[vec_b].global_idx;
        call(NET_BROKER_OP_STREAM_FUSE, slot_a as u64, a, slot_b as u64, b)?;
        self.fused.insert(a, b);
        self.fused.insert(b, a);
        Ok(())
    }

    fn retire_with(
        &mut self,
        token: u64,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        self.unfuse_with(token, call)?;
        if let Some(&vec_idx) = self.attached.get(&token) {
            let slot_idx = self.slots[vec_idx].global_idx;
            call(NET_BROKER_OP_STREAM_DETACH, slot_idx as u64, token, NET_STREAM_DETACH_RETIRE, 0)?;
            self.release_unused_slot(vec_idx);
            self.attached.remove(&token);
        }
        Ok(())
    }

    pub(super) fn retire(&mut self, token: u64) -> Result<(), i32> {
        self.retire_with(token, &mut broker)?;
        self.retry_tx.remove(&token);
        self.pending_shutdown.remove(&token);
        self.pending_rx.remove(&token);
        self.pending_tx.remove(&token);
        Ok(())
    }

    /// Cleanly unfuses (if fused), retires the attached slot, and preserves any
    /// unread `rx_ring` / unsent `tx_ring` bytes in FIFO order before falling
    /// back to `smoltcp` (for post-attach `SO_RCVTIMEO`/`SO_SNDTIMEO` or `MSG_WAITALL`).
    pub(super) fn retire_and_drain(&mut self, token: u64, socket: &mut tcp::Socket) -> Result<(), i32> {
        self.retire_and_drain_with(token, socket, &mut broker)
    }

    fn retire_and_drain_with(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        let Some(&vec_idx) = self.attached.get(&token) else {
            return Ok(());
        };
        self.unfuse_with(token, call)?;
        let global_idx = self.slots[vec_idx].global_idx;
        call(NET_BROKER_OP_STREAM_DETACH, global_idx as u64, token, NET_STREAM_DETACH_RETIRE, 0)?;
        {
            let slot = &mut self.slots[vec_idx];
            let hdr = slot.header();
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            let rx_tail = hdr.rx_tail.load(Ordering::Acquire);
            let rx_avail = stream_cursor::pending(rx_head, rx_tail, STREAM_RING_RX_BYTES);
            if rx_avail > 0 {
                let (s1, s2) = slot.read_rx_slices(rx_tail, rx_avail);
                let q = self.pending_rx.entry(token).or_default();
                q.reserve(rx_avail);
                q.extend(s1);
                q.extend(s2);
                hdr.rx_tail.store(rx_tail.wrapping_add(rx_avail as u32), Ordering::Release);
            }
            let tx_head = hdr.tx_head.load(Ordering::Acquire);
            let tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
            let tx_avail = stream_cursor::pending(tx_head, tx_tail, STREAM_RING_TX_BYTES);
            if tx_avail > 0 && socket.may_send() {
                let (s1, s2) = slot.read_tx_slices(tx_tail, tx_avail);
                let mut sent = 0_usize;
                if !self.pending_tx.get(&token).is_some_and(|q| !q.is_empty()) {
                    sent = socket.send_slice(s1).unwrap_or(0);
                    if sent == s1.len() && !s2.is_empty() {
                        sent += socket.send_slice(s2).unwrap_or(0);
                    }
                }
                if sent < tx_avail {
                    let q = self.pending_tx.entry(token).or_default();
                    q.reserve(tx_avail - sent);
                    if sent < s1.len() {
                        q.extend(&s1[sent..]);
                        q.extend(s2);
                    } else {
                        q.extend(&s2[sent - s1.len()..]);
                    }
                }
                hdr.tx_tail.store(tx_tail.wrapping_add(tx_avail as u32), Ordering::Release);
            }
        }
        self.release_unused_slot(vec_idx);
        self.attached.remove(&token);
        Ok(())
    }

    /// Fence synchronous IPC `send`/`sendmsg` behind bytes in `pending_tx` or `tx_ring`.
    pub(super) fn fence(&mut self, token: u64, socket: &mut tcp::Socket) -> Result<(), i32> {
        if self.pending_shutdown.contains_key(&token) {
            return Err(libc::EPIPE);
        }
        if self.retry_tx.contains_key(&token) {
            return Err(libc::EAGAIN);
        }
        if let Some(q) = self.pending_tx.get_mut(&token) {
            if socket.may_send() && !q.is_empty() {
                let (s1, s2) = q.as_slices();
                let mut sent = socket.send_slice(s1).unwrap_or(0);
                if sent == s1.len() && !s2.is_empty() {
                    sent += socket.send_slice(s2).unwrap_or(0);
                }
                q.drain(..sent);
            }
            if q.is_empty() {
                self.pending_tx.remove(&token);
            } else {
                return Err(libc::EAGAIN);
            }
        }
        let Some(&vec_idx) = self.attached.get(&token) else {
            return Ok(());
        };
        let slot_idx = self.slots[vec_idx].global_idx;
        if !socket.may_send() {
            return Ok(());
        }
        self.unfuse_with(token, &mut broker)?;
        broker(
            NET_BROKER_OP_STREAM_DETACH,
            slot_idx as u64,
            token,
            NET_STREAM_DETACH_PAUSE_TX,
            0,
        )?;
        let slot = &mut self.slots[vec_idx];
        let hdr = slot.header();
        let tx_head = hdr.tx_head.load(Ordering::Acquire);
        let mut tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let mut avail = stream_cursor::pending(tx_head, tx_tail, STREAM_RING_TX_BYTES);
        if avail > 0 {
            let (s1, s2) = slot.read_tx_slices(tx_tail, avail);
            let mut sent = socket.send_slice(s1).unwrap_or(0);
            if sent == s1.len() && !s2.is_empty() {
                sent += socket.send_slice(s2).unwrap_or(0);
            }
            if sent > 0 {
                tx_tail = tx_tail.wrapping_add(sent as u32);
                hdr.tx_tail.store(tx_tail, Ordering::Release);
                avail -= sent;
            }
        }
        if avail > 0 {
            let _ = broker(
                NET_BROKER_OP_STREAM_DETACH,
                slot_idx as u64,
                token,
                NET_STREAM_DETACH_RESUME_TX,
                0,
            );
            return Err(libc::EAGAIN);
        }
        Ok(())
    }

    // The caller must have completed PAUSE_TX. Capture the whole suffix
    // without sending it: a committed shutdown queue, if present, precedes it.
    fn capture_paused_tx(slot: &mut MappedSlot, socket: &tcp::Socket, queue: &mut VecDeque<u8>) {
        let hdr = slot.header();
        let tx_head = hdr.tx_head.load(Ordering::Acquire);
        let tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let avail = stream_cursor::pending(tx_head, tx_tail, STREAM_RING_TX_BYTES);
        if avail > 0 && socket.may_send() {
            let (s1, s2) = slot.read_tx_slices(tx_tail, avail);
            queue.reserve_exact(avail);
            queue.extend(s1);
            queue.extend(s2);
            hdr.tx_tail.store(tx_tail.wrapping_add(avail as u32), Ordering::Release);
        }
    }

    fn pause_capture_with(
        &mut self,
        token: u64,
        socket: &tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        self.unfuse_with(token, call)?;
        if let Some(&vec_idx) = self.attached.get(&token) {
            let slot_idx = self.slots[vec_idx].global_idx;
            call(NET_BROKER_OP_STREAM_DETACH, slot_idx as u64, token, NET_STREAM_DETACH_PAUSE_TX, 0)?;
            let queue = self.retry_tx.entry(token).or_default();
            Self::capture_paused_tx(&mut self.slots[vec_idx], socket, queue);
        }
        Ok(())
    }

    pub(super) fn shutdown_write(&mut self, token: u64, socket: &tcp::Socket) -> Result<bool, i32> {
        self.shutdown_with(token, socket, &mut broker)
    }

    fn shutdown_with(
        &mut self,
        token: u64,
        socket: &tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<bool, i32> {
        self.pause_capture_with(token, socket, call)?;
        // A write half-close never retires the RX slot: it may still contain
        // stream data that already left smoltcp (including fused data).
        if let Some(&slot) = self.attached.get(&token) {
            let hdr = self.slots[slot].header();
            hdr.tx_flags.fetch_or(STREAM_TX_FLAG_CLOSED, Ordering::Release);
            stream_wait::publication_barrier();
            if stream_wait::take(&hdr.tx_wait_armed) {
                let _ = call(NET_BROKER_OP_STREAM_WAKE, token, 0, 0, 0);
            }
        }
        let pre_tx = self.pending_tx.remove(&token).unwrap_or_default();
        let mut tail = self.retry_tx.remove(&token).unwrap_or_default();
        if socket.may_send() && (socket.send_queue() != 0 || !pre_tx.is_empty() || !tail.is_empty()) {
            let entry = self.pending_shutdown.entry(token).or_default();
            if !pre_tx.is_empty() {
                let mut pre_tx = pre_tx;
                entry.append(&mut pre_tx);
            }
            entry.append(&mut tail);
        }
        Ok(self.pending_shutdown.contains_key(&token))
    }

    pub(super) fn fence_and_retire_for_close(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
    ) -> Result<VecDeque<u8>, i32> {
        self.close_with(token, socket, &mut broker)
    }

    fn close_with(
        &mut self,
        token: u64,
        socket: &tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<VecDeque<u8>, i32> {
        self.pause_capture_with(token, socket, call)?;
        self.retire_with(token, call)?;
        self.pending_rx.remove(&token);
        let mut pending = self.pending_tx.remove(&token).unwrap_or_default();
        if let Some(shutdown) = self.pending_shutdown.remove(&token) {
            pending.extend(shutdown);
        }
        if let Some(retry) = self.retry_tx.remove(&token) {
            pending.extend(retry);
        }
        Ok(pending)
    }

}

impl NetState {
    pub(super) fn drain_stream_tx(&mut self) -> (bool, bool) {
        let mut any_moved = false;
        let mut more = false;
        let Some(stack) = self.inet.as_mut() else {
            return (false, false);
        };
        if !self.stream_tx.pending_tx.is_empty() {
            let tokens: Vec<u64> = self.stream_tx.pending_tx.keys().copied().collect();
            for token in tokens {
                if self.stream_tx.retry_tx.contains_key(&token)
                    || self.stream_tx.pending_shutdown.contains_key(&token)
                {
                    continue;
                }
                let Some(inet) = self.inet_sockets.get(&token) else {
                    self.stream_tx.pending_tx.remove(&token);
                    continue;
                };
                let InetTransport::Tcp(handle) = inet.transport else {
                    self.stream_tx.pending_tx.remove(&token);
                    continue;
                };
                let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.may_send() {
                    self.stream_tx.pending_tx.remove(&token);
                    continue;
                }
                if let Some(q) = self.stream_tx.pending_tx.get_mut(&token) {
                    let (s1, s2) = q.as_slices();
                    let mut sent = socket.send_slice(s1).unwrap_or(0);
                    if sent == s1.len() && !s2.is_empty() {
                        sent += socket.send_slice(s2).unwrap_or(0);
                    }
                    if sent > 0 {
                        any_moved = true;
                        q.drain(..sent);
                        self.inet_sockets.mark_dirty(token);
                    }
                    if q.is_empty() {
                        self.stream_tx.pending_tx.remove(&token);
                    } else if socket.can_send() {
                        more = true;
                    }
                }
            }
        }
        // First drain any pending shutdown tail bytes before closing.
        if !self.stream_tx.pending_shutdown.is_empty() {
            let tokens: Vec<u64> = self.stream_tx.pending_shutdown.keys().copied().collect();
            for token in tokens {
                if self.stream_tx.retry_tx.contains_key(&token) {
                    continue;
                }
                let Some(inet) = self.inet_sockets.get(&token) else {
                    self.stream_tx.pending_shutdown.remove(&token);
                    continue;
                };
                let InetTransport::Tcp(handle) = inet.transport else {
                    self.stream_tx.pending_shutdown.remove(&token);
                    continue;
                };
                let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.may_send() {
                    self.stream_tx.pending_shutdown.remove(&token);
                    continue;
                }
                if let Some(q) = self.stream_tx.pending_shutdown.get_mut(&token) {
                    let (s1, s2) = q.as_slices();
                    let mut sent = socket.send_slice(s1).unwrap_or(0);
                    if sent == s1.len() && !s2.is_empty() {
                        sent += socket.send_slice(s2).unwrap_or(0);
                    }
                    any_moved |= sent > 0;
                    q.drain(..sent);
                    // Do not combine a FIN with unacknowledged payload.
                    // smoltcp 0.13 can accept a FIN on a segment whose tail
                    // was clipped at the advertised (scaled) receive window.
                    // Wait for ACKs through the normal protocol turn, not a
                    // busy retry when the socket has no send room.
                    if q.is_empty() && socket.send_queue() == 0 {
                        self.stream_tx.pending_shutdown.remove(&token);
                        socket.close();
                        any_moved = true;
                        self.inet_sockets.mark_dirty(token);
                    } else if !q.is_empty() && socket.can_send() {
                        more = true;
                    }
                }
            }
        }
        if self.stream_tx.attached.is_empty() {
            return (any_moved, more);
        }
        for i in 0..self.stream_tx.slots.len() {
            let token = self.stream_tx.slots[i].token;
            if token == 0 || self.stream_tx.pending_shutdown.contains_key(&token)
                || self.stream_tx.retry_tx.contains_key(&token)
                || !self.stream_tx.netd_drains_tx(token) {
                continue;
            }
            let Some(inet) = self.inet_sockets.get(&token) else {
                continue;
            };
            let InetTransport::Tcp(handle) = inet.transport else {
                continue;
            };
            let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
            let (slot_moved, slot_more, dirty) =
                StreamTx::drain_slot_tx(&mut self.stream_tx.slots[i], token, socket);
            any_moved |= slot_moved;
            more |= slot_more;
            if dirty {
                self.inet_sockets.mark_dirty(token);
            }
        }
        (any_moved, more)
    }

    pub(super) fn drain_stream_rx(&mut self) -> (bool, bool, bool) {
        if self.stream_tx.attached.is_empty() {
            return (false, false, false);
        }
        let Some(stack) = self.inet.as_mut() else {
            return (false, false, false);
        };
        let mut any_moved = false;
        let mut any_egress = false;
        let mut any_more = false;
        for i in 0..self.stream_tx.slots.len() {
            let token = self.stream_tx.slots[i].token;
            if token == 0 || self.stream_tx.fused.contains_key(&token) {
                continue;
            }
            let Some(inet) = self.inet_sockets.get(&token) else {
                continue;
            };
            let InetTransport::Tcp(handle) = inet.transport else {
                continue;
            };
            let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
            let (moved, wake_egress, more) = StreamTx::drain_slot_rx(
                &mut self.stream_tx.slots[i],
                token,
                socket,
                handle,
                &mut self.terminations,
            );
            if moved {
                self.inet_sockets.mark_dirty(token);
            }
            any_moved |= moved;
            any_egress |= wake_egress;
            any_more |= more;
        }
        (any_moved, any_egress, any_more)
    }

    /// Fuses attached local TCP pairs. A newly found pair first enters
    /// `fusing`: netd stops feeding its TX rings into the stack, so what the
    /// stack already holds drains to the peer RX rings. Once neither socket
    /// queues, holds unacknowledged or unread bytes and no loopback frame is in
    /// flight, Ring 0 takes over from the current TX cursors.
    pub(super) fn fuse_local_streams(&mut self) {
        if self.stream_tx.attached.len() < 2 + self.stream_tx.fused.len() {
            return;
        }
        let Some(stack) = self.inet.as_ref() else {
            return;
        };
        let mut candidates: BTreeMap<(IpEndpoint, IpEndpoint), u64> = BTreeMap::new();
        let mut drained = BTreeSet::new();
        for &token in self.stream_tx.attached.keys() {
            if self.stream_tx.fused.contains_key(&token)
                || self.stream_tx.retry_tx.contains_key(&token)
                || self.stream_tx.pending_shutdown.contains_key(&token)
            {
                continue;
            }
            let Some(InetTransport::Tcp(handle)) = self.inet_sockets.get(&token).map(|s| s.transport) else {
                continue;
            };
            let socket = stack.sockets.get::<tcp::Socket>(handle);
            let (Some(local), Some(remote)) = (socket.local_endpoint(), socket.remote_endpoint()) else {
                continue;
            };
            if socket.state() == tcp::State::Established
                && crate::inet_stack::is_local_address(local.addr)
                && crate::inet_stack::is_local_address(remote.addr)
            {
                candidates.insert((local, remote), token);
                if socket.send_queue() == 0 && socket.recv_queue() == 0 {
                    drained.insert(token);
                }
            }
        }
        let loopback_idle = !stack.loopback_pending();
        let pairs: Vec<(u64, u64)> = candidates
            .iter()
            .filter_map(|(&(local, remote), &token)| {
                let &peer = candidates.get(&(remote, local))?;
                (token < peer).then_some((token, peer))
            })
            .collect();
        // A pair that stopped qualifying (state change, a lost peer) goes back
        // to netd's own drain; fusing must never strand a TX ring.
        let paired: BTreeSet<u64> = pairs.iter().flat_map(|&(a, b)| [a, b]).collect();
        self.stream_tx.fusing.retain(|token, _| paired.contains(token));
        for (a, b) in pairs {
            if self.stream_tx.fusing.get(&a) != Some(&b) {
                self.stream_tx.fusing.insert(a, b);
                self.stream_tx.fusing.insert(b, a);
            }
            if loopback_idle && drained.contains(&a) && drained.contains(&b) {
                match self.stream_tx.fuse_with(a, b, &mut broker) {
                    Err(libc::EBUSY) => continue,
                    _ => {
                        self.stream_tx.fusing.remove(&a);
                        self.stream_tx.fusing.remove(&b);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_ring() -> (NetState, SocketHandle) {
        let (iface, _, sockets, _, client, _) =
            crate::inet_tcp::tests::established_with_capacity(16);
        let state = crate::inet_tcp::tests::state_with_tcp(iface, sockets, client);
        (attach_test_ring(state), client)
    }

    fn attach_test_ring(mut state: NetState) -> NetState {
        let base = unsafe {
            libc::mmap(core::ptr::null_mut(), STREAM_RING_REGION_BYTES,
                libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert_ne!(base, libc::MAP_FAILED);
        let slot = MappedSlot { base: base.cast(), region: None, global_idx: 0, token: 7, rx_tail_seen: 0 };
        unsafe { core::ptr::copy_nonoverlapping(b"ring".as_ptr(), slot.tx_ptr() as *mut u8, 4) };
        slot.header().tx_head.store(4, Ordering::Release);
        state.stream_tx.slots.push(slot);
        state.stream_tx.attached.insert(7, 0);
        state
    }

    /// Isolated measurement of the shipping POLL_BATCH handler, using an
    /// attached connection observed through duplicated descriptors.
    #[test]
    #[ignore]
    fn attached_tcp_poll_batch_bench() {
        let (state, _) = state_with_ring();
        *lock_net_state() = state;
        const STRIDE: usize = size_of::<NetdPollQueryWire>();
        const TURNS: usize = 30_000;
        for entries in [1, 16, 64] {
            let mut request = NetdIpcRequest::default();
            request.payload_len = (entries * STRIDE) as u32;
            for query in request.payload[..entries * STRIDE].chunks_exact_mut(STRIDE) {
                query[..8].copy_from_slice(&7_u64.to_le_bytes());
                query[8..12].copy_from_slice(&(linux_abi::POLLOUT as u32).to_le_bytes());
            }
            let mut response = NetdIpcResponse::default();
            let mut run = |turns| {
                let at = std::time::Instant::now();
                for _ in 0..turns {
                    assert_eq!(handle_poll_batch(std::hint::black_box(&request), &mut response), 0);
                    std::hint::black_box(&response);
                }
                at.elapsed().as_nanos() as f64 / turns as f64
            };
            run(TURNS / 10);
            let mut samples = (0..7).map(|_| run(TURNS)).collect::<Vec<_>>();
            samples.sort_by(f64::total_cmp);
            assert_eq!(response.value, entries as u64);
            for result in response.payload[..response.payload_len as usize].chunks_exact(size_of::<NetdPollResultWire>()) {
                assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), linux_abi::POLLOUT as u32);
            }
            println!("attached_tcp_poll_batch_bench entries={entries} ns_per_batch={samples:?}");
        }
    }

    #[test]
    fn empty_ring_rx_query_records_the_transition_before_waiting() {
        let (mut state, _) = state_with_ring();
        let token = 7;
        let netlink = 8;
        state.netlink_sockets.insert(netlink, crate::netlink_tests::netlink_socket(libc::SOCK_RAW as u64));
        state.stream_tx.slots[0].header().rx_head.store(1, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        state.record_readiness_changes();
        let readable = state.socket_readiness_generation(token);
        // Consuming the byte writes only the shared cursor, not NetState.
        state.stream_tx.slots[0].header().rx_tail.store(1, Ordering::Release);
        crate::netlink_tests::make_readable(&mut state, netlink);
        const QUERY: usize = size_of::<NetdPollQueryWire>();
        const RESULT: usize = size_of::<NetdPollResultWire>();
        let mut queries = [0; 4 * QUERY];
        for (query, id) in queries.chunks_exact_mut(QUERY).zip([token, 90, netlink, token]) {
            query[..8].copy_from_slice(&id.to_le_bytes());
            query[8..12].copy_from_slice(&(linux_abi::POLLIN as u32).to_le_bytes());
        }
        let mut results = [0; 4 * RESULT];
        let state_lock = Mutex::new(state);
        let mut state = NetStateGuard::new(state_lock.lock().unwrap());
        crate::poll::evaluate_poll_batch(&mut state, &queries, &mut results);
        assert!(!state.will_publish_local_work(), "TCP and unicast netlink snapshots owe no stack turn");
        let observed = state.observed_readiness_generation(token);
        assert!(observed > readable);
        for (result, (generation, events, status)) in results.chunks_exact(RESULT).zip([
            (observed, 0, 0), (0, 0, libc::EBADF), (observed, linux_abi::POLLIN as u32, 0), (observed, 0, 0),
        ]) {
            assert_eq!(u64::from_le_bytes(result[..8].try_into().unwrap()), generation);
            assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), events);
            assert_eq!(i32::from_le_bytes(result[12..].try_into().unwrap()), status);
        }
        state.stream_tx.slots[0].header().rx_head.store(2, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        state.record_readiness_changes();
        assert!(state.socket_readiness_generation(token) > observed);
    }

    fn attempt(state: &mut NetState, handle: SocketHandle, shutdown: bool, fail: u64) -> Result<VecDeque<u8>, i32> {
        let socket = state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
        let mut call = |_: u16, _: u64, _: u64, mode: u64, _: u64| {
            if mode == fail { Err(libc::EBUSY) } else { Ok(0) }
        };
        if shutdown {
            state.stream_tx.shutdown_with(7, socket, &mut call).map(|_| VecDeque::new())
        } else {
            state.stream_tx.close_with(7, socket, &mut call)
        }
    }

    #[test]
    fn failed_pause_keeps_ring_owned_and_does_not_close() {
        for shutdown in [false, true] {
            let (mut state, handle) = state_with_ring();
            assert_eq!(attempt(&mut state, handle, shutdown, NET_STREAM_DETACH_PAUSE_TX), Err(libc::EBUSY));
            assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 0);
            // No copied remainder or new shutdown intent exists after failed PAUSE.
            assert!(!state.stream_tx.retry_tx.contains_key(&7));
            assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
            state.drain_stream_tx();
            let socket = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
            assert!(socket.may_send());
            assert_eq!(socket.send_queue(), 4);
            if shutdown {
                assert!(attempt(&mut state, handle, true, u64::MAX).unwrap().is_empty());
                assert!(state.stream_tx.attached.contains_key(&7));
                assert!(state.stream_tx.pending_shutdown.contains_key(&7));
            } else {
                assert!(attempt(&mut state, handle, false, u64::MAX).unwrap().is_empty());
                assert!(!state.stream_tx.attached.contains_key(&7));
                assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
            }
        }
    }

    /// A second attached slot (token 9) fused with token 7's slot.
    fn fused_state() -> (NetState, SocketHandle) {
        let (mut state, handle) = state_with_ring();
        state.stream_tx.slots[0].header().tx_tail.store(4, Ordering::Release);
        let base = unsafe {
            libc::mmap(core::ptr::null_mut(), STREAM_RING_REGION_BYTES,
                libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert_ne!(base, libc::MAP_FAILED);
        state.stream_tx.slots.push(MappedSlot { base: base.cast(), region: None, global_idx: 1, token: 9, rx_tail_seen: 0 });
        state.stream_tx.attached.insert(9, 1);
        let mut calls = Vec::new();
        state.stream_tx.fuse_with(7, 9, &mut |op, a0, a1, a2, a3| {
            calls.push((op, a0, a1, a2, a3));
            Ok(0)
        }).unwrap();
        assert_eq!(calls, [(NET_BROKER_OP_STREAM_FUSE, 0, 7, 1, 9)]);
        assert!(state.stream_tx.is_fused(7) && state.stream_tx.is_fused(9));
        (state, handle)
    }

    /// netd stops feeding a fusing pair's TX rings before it fuses, so bytes
    /// still queued there are Ring 0's to move from the current cursor.
    #[test]
    fn fusion_hands_queued_tx_bytes_to_ring0_from_the_current_cursor() {
        let (mut state, _) = state_with_ring();
        let base = unsafe {
            libc::mmap(core::ptr::null_mut(), STREAM_RING_REGION_BYTES,
                libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert_ne!(base, libc::MAP_FAILED);
        state.stream_tx.slots.push(MappedSlot { base: base.cast(), region: None, global_idx: 1, token: 9, rx_tail_seen: 0 });
        state.stream_tx.attached.insert(9, 1);
        let mut ops = Vec::new();
        state.stream_tx.fuse_with(7, 9, &mut |op, _, _, _, _| {
            ops.push(op);
            Ok(0)
        }).unwrap();
        assert_eq!(ops, [NET_BROKER_OP_STREAM_FUSE]);
        assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 0);
        state.drain_stream_tx();
        assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 0,
            "netd never consumes a fused TX ring");
    }

    #[test]
    fn every_detach_path_unfuses_first_and_a_failed_unfuse_detaches_nothing() {
        for shutdown in [false, true] {
            let (mut state, handle) = fused_state();
            let socket = state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
            let mut ops = Vec::new();
            let mut refuse = |op: u16, _: u64, _: u64, _: u64, _: u64| {
                ops.push(op);
                Err(libc::EBUSY)
            };
            let result = if shutdown {
                state.stream_tx.shutdown_with(7, socket, &mut refuse).map(|_| ())
            } else {
                state.stream_tx.close_with(7, socket, &mut refuse).map(|_| ())
            };
            assert_eq!(result, Err(libc::EBUSY));
            assert_eq!(ops, [NET_BROKER_OP_STREAM_UNFUSE], "no DETACH while Ring 0 owns the rings");
            assert!(state.stream_tx.is_fused(7) && state.stream_tx.is_fused(9));
            let socket = state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
            let mut ops = Vec::new();
            let mut accept = |op: u16, _: u64, _: u64, _: u64, _: u64| {
                ops.push(op);
                Ok(0)
            };
            if shutdown {
                state.stream_tx.shutdown_with(7, socket, &mut accept).unwrap();
            } else {
                state.stream_tx.close_with(7, socket, &mut accept).unwrap();
            }
            assert_eq!(ops[0], NET_BROKER_OP_STREAM_UNFUSE);
            assert!(ops[1..].iter().all(|&op| op == NET_BROKER_OP_STREAM_DETACH));
            assert!(!state.stream_tx.is_fused(7) && !state.stream_tx.is_fused(9));
        }
    }

    /// The head word is producer-written. A distance above the ring size is a
    /// corrupt cursor: the old code turned it into a slice length past the
    /// mapping (and a multi-GiB `reserve_exact` when capturing a paused ring).
    #[test]
    fn corrupt_tx_cursor_never_leaves_the_ring() {
        let (mut state, handle) = state_with_ring();
        for garbage in [STREAM_RING_TX_BYTES as u32 + 1, 0x4000_0000, u32::MAX, 0x8000_0001] {
            let slot = &mut state.stream_tx.slots[0];
            slot.header().tx_tail.store(0x1234, Ordering::Release);
            slot.header().tx_head.store(0x1234_u32.wrapping_add(garbage), Ordering::Release);
            let (s1, s2) = slot.read_tx_slices(0x1234, garbage as usize);
            assert!(s1.len() + s2.len() <= STREAM_RING_TX_BYTES);
            let mut queue = VecDeque::new();
            let socket = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
            assert!(socket.may_send());
            StreamTx::capture_paused_tx(&mut state.stream_tx.slots[0], socket, &mut queue);
            assert_eq!(queue.len(), STREAM_RING_TX_BYTES, "one ring of data at most");
            let tail = state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire);
            assert_eq!(tail, 0x1234_u32.wrapping_add(STREAM_RING_TX_BYTES as u32));
        }
    }

    #[test]
    fn corrupt_tx_cursor_drain_sends_only_ring_bytes() {
        let (mut state, handle) = state_with_ring();
        state.stream_tx.slots[0].header().tx_tail.store(0, Ordering::Release);
        state.stream_tx.slots[0].header().tx_head.store(0x7000_0000, Ordering::Release);
        state.drain_stream_tx();
        let tail = state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire);
        let queued = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).send_queue();
        assert_eq!(tail as usize, queued, "tail advances by exactly what the socket accepted");
        assert!(queued <= STREAM_RING_TX_BYTES);
    }

    #[test]
    fn netd_drains_skip_fused_rings() {
        let (mut state, handle) = fused_state();
        // Bytes a writer queued after fusion belong to Ring 0's transfer.
        state.stream_tx.slots[0].header().tx_head.store(8, Ordering::Release);
        let before = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).send_queue();
        state.drain_stream_tx();
        assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 4);
        let after = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).send_queue();
        assert_eq!(before, after);
        assert_ne!(state.stream_tx.ring_progress(7), 0);
        assert_eq!(state.stream_tx.ring_progress(8), 0);
    }

    #[test]
    fn failed_retire_preserves_captured_bytes_without_committing_close() {
        let (mut state, handle) = state_with_ring();
        state.stream_tx.pending_shutdown.insert(7, VecDeque::from(b"old".to_vec()));
        assert_eq!(attempt(&mut state, handle, false, NET_STREAM_DETACH_RETIRE), Err(libc::EBUSY));
        assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 4);
        assert_eq!(state.stream_tx.retry_tx[&7].iter().copied().collect::<Vec<_>>(), b"ring");
        state.drain_stream_tx();
        assert!(state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).may_send());
        let result = attempt(&mut state, handle, false, u64::MAX).unwrap();
        assert_eq!(result.iter().copied().collect::<Vec<_>>(), b"oldring");
        assert!(!state.stream_tx.retry_tx.contains_key(&7));
        assert!(!state.stream_tx.attached.contains_key(&7));
        assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
    }

    #[test]
    fn shutdown_preserves_rx_and_waits_for_the_last_tx_ack() {
        let (iface, mut device, sockets, clock, handle, peer) =
            crate::inet_tcp::tests::established_with_capacity(16);
        let mut state = attach_test_ring(crate::inet_tcp::tests::state_with_tcp(iface, sockets, handle));
        state.stream_tx.slots[0].write_rx(0, b"unread");
        state.stream_tx.slots[0].header().rx_head.store(6, Ordering::Release);
        attempt(&mut state, handle, true, NET_STREAM_DETACH_RETIRE).unwrap();
        assert!(state.stream_tx.rx_has_data_or_eof(7));
        assert!(!state.stream_tx.tx_has_space(7, state.inet.as_ref().unwrap().sockets.get(handle)));
        assert_eq!(state.drain_stream_tx(), (true, false));
        let socket = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
        assert_eq!(socket.send_queue(), 4);
        assert!(socket.may_send(), "FIN cannot be attached to the pending payload");
        assert!(state.stream_tx.pending_shutdown[&7].is_empty());
        assert_eq!(state.drain_stream_tx(), (false, false));
        for offset in 1..=10 {
            let stack = state.inet.as_mut().unwrap();
            stack.iface.poll(SmolInstant::from_millis(clock + 10 * offset), &mut device, &mut stack.sockets);
            state.drain_stream_tx();
        }
        assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
        assert!(state.stream_tx.rx_has_data_or_eof(7));
        let peer = state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(peer);
        let mut received = [0; 4];
        assert_eq!(peer.recv_slice(&mut received), Ok(4));
        assert_eq!(&received, b"ring");
        assert_eq!(peer.recv_slice(&mut received), Err(tcp::RecvError::Finished));
    }

    #[test]
    fn deferred_fin_without_ring_rejects_new_writes_and_does_not_report_space() {
        let (iface, _, sockets, _, handle, _) = crate::inet_tcp::tests::established_with_capacity(16);
        let mut state = crate::inet_tcp::tests::state_with_tcp(iface, sockets, handle);
        let socket = state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.send_slice(b"tail"), Ok(4));
        assert_eq!(state.stream_tx.shutdown_with(7, socket, &mut |_, _, _, _, _| {
            panic!("an unattached socket needs no broker operation");
        }), Ok(true));
        assert_eq!(state.stream_tx.fence(7, socket), Err(libc::EPIPE));
        assert_eq!(inet_tcp::inet_socket_revents(&mut state, 7, linux_abi::POLLOUT as u32), Ok(0));
    }

    #[test]
    fn ipc_recv_handoff_does_not_consume_bytes_or_park_on_the_stack() {
        with_test_broker(
            |_, _, _, _, _| Ok(0),
            || {
                let (mut state, _) = state_with_ring();
                let mut request = NetdIpcRequest {
                    op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
                    flags: rustos_user_abi::syscall::NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF,
                    socket_token: 7,
                    arg2: 16,
                    ..Default::default()
                };
                let mut response = NetdIpcResponse::default();
                let handoff = rustos_user_abi::syscall::NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF;
                for rx_head in [0, 4] {
                    state.stream_tx.slots[0].header().rx_head.store(rx_head, Ordering::Release);
                    assert_eq!(inet_tcp::handle_inet_recv_with_wake(&mut state, &request, &mut response), (0, false));
                    assert_eq!(response.reserved1, handoff);
                    assert_eq!(response.payload_len, 0);
                    assert_eq!(state.stream_tx.slots[0].header().rx_tail.load(Ordering::Acquire), 0);
                }
                state.stream_tx.slots[0].header().rx_head.store(0, Ordering::Release);
                request.flags = 0;
                response.reserved1 = 0;
                assert_eq!(inet_tcp::handle_inet_recv_with_wake(&mut state, &request, &mut response), (libc::EAGAIN, false));
                assert_eq!(response.reserved1, 0);
            },
        );
    }

    #[test]
    fn setsockopt_nonzero_timeout_retires_fused_ring_and_zero_allows_reattach() {
        let ops = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u16, u64, u64, u64, u64)>::new()));
        let ops_hook = ops.clone();
        with_test_broker(
            move |op, a0, a1, a2, a3| {
                ops_hook.lock().unwrap().push((op, a0, a1, a2, a3));
                Ok(0)
            },
            || {
                let (mut state, handle) = fused_state();
                // Put unread bytes in token 7's RX ring before setting SO_RCVTIMEO.
                state.stream_tx.slots[0].write_rx(0, b"hello");
                state.stream_tx.slots[0].header().rx_head.store(5, Ordering::Release);

                let mut req = NetdIpcRequest {
                    socket_token: 7,
                    arg1: linux_abi::SOL_SOCKET,
                    arg2: 20, // SO_RCVTIMEO
                    payload_len: 16,
                    ..Default::default()
                };
                req.payload[..8].copy_from_slice(&0_i64.to_ne_bytes());
                req.payload[8..16].copy_from_slice(&50_000_i64.to_ne_bytes());
                assert_eq!(socket_info::handle_setsockopt_in_state(&mut state, &req), 0);

                // Ring was unfused and retired; unread RX bytes were preserved.
                assert!(!state.stream_tx.is_fused(7));
                assert!(!state.stream_tx.is_fused(9));
                assert!(!state.stream_tx.contains(7));
                assert_eq!(state.stream_tx.pending_rx_len(7), 5);
                {
                    let recorded = ops.lock().unwrap();
                    assert_eq!(recorded[0], (NET_BROKER_OP_STREAM_UNFUSE, 0, 7, 1, 9));
                    assert_eq!(recorded[1], (NET_BROKER_OP_STREAM_DETACH, 0, 7, NET_STREAM_DETACH_RETIRE, 0));
                }

                // A non-zero timeout refuses re-attach.
                let opts = state.inet_sockets[&7].options;
                assert_eq!(opts.recv_timeout, (0, 50_000));
                {
                    let NetState {
                        inet,
                        stream_tx,
                        terminations,
                        ..
                    } = &mut state;
                    let socket = inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
                    stream_tx.try_attach(7, socket, handle, &opts, terminations);
                }
                assert!(!state.stream_tx.contains(7));

                // Drain preserved RX bytes via normal recv.
                let recv_req = NetdIpcRequest {
                    op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
                    socket_token: 7,
                    arg2: 16,
                    ..Default::default()
                };
                let mut resp = NetdIpcResponse::default();
                assert_eq!(inet_tcp::handle_inet_recv_with_wake(&mut state, &recv_req, &mut resp), (0, false));
                assert_eq!(resp.value, 5);
                assert_eq!(&resp.payload[..5], b"hello");

                // Zeroing SO_RCVTIMEO allows re-attach on subsequent activity.
                req.payload[..16].fill(0);
                assert_eq!(socket_info::handle_setsockopt_in_state(&mut state, &req), 0);
                let opts = state.inet_sockets[&7].options;
                assert_eq!(opts.recv_timeout, (0, 0));
                {
                    let NetState {
                        inet,
                        stream_tx,
                        terminations,
                        ..
                    } = &mut state;
                    let socket = inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
                    stream_tx.try_attach(7, socket, handle, &opts, terminations);
                }
                assert!(state.stream_tx.contains(7));
            },
        );
    }

    #[test]
    fn msg_waitall_assembles_rx_ring_prefix_and_smoltcp_tail_in_fifo_order() {
        with_test_broker(
            |_, _, _, _, _| Ok(0),
            || {
                let (iface, mut device, sockets, mut clock, client, server) =
                    crate::inet_tcp::tests::established_with_capacity(64);
                let mut state = attach_test_ring(crate::inet_tcp::tests::state_with_tcp(iface, sockets, client));

                // Put 4 prefix bytes into rx_ring.
                state.stream_tx.slots[0].write_rx(0, b"PREF");
                state.stream_tx.slots[0].header().rx_head.store(4, Ordering::Release);

                // Put 3 tail bytes into smoltcp (total = 7 < 10 -> MSG_WAITALL must wait).
                {
                    let stack = state.inet.as_mut().unwrap();
                    stack.sockets.get_mut::<tcp::Socket>(server).send_slice(b"TAI").unwrap();
                    crate::inet_tcp::tests::poll_loopback(
                        &mut stack.iface, &mut device, &mut stack.sockets, &mut clock,
                    );
                }

                let request = NetdIpcRequest {
                    op: SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
                    socket_token: 7,
                    arg2: 10,
                    arg3: libc::MSG_WAITALL as u64,
                    ..Default::default()
                };
                let mut response = NetdIpcResponse::default();
                assert_eq!(
                    inet_tcp::handle_inet_recv_with_wake(&mut state, &request, &mut response),
                    (libc::EAGAIN, false),
                    "MSG_WAITALL must wait when prefix + smoltcp is short of request"
                );
                assert!(!state.stream_tx.contains(7), "ring must be retired so incoming tail stays in smoltcp");

                // Deliver remaining 3 bytes ("L!!") -> total = 10 -> MSG_WAITALL returns "PREFTAIL!!".
                {
                    let stack = state.inet.as_mut().unwrap();
                    stack.sockets.get_mut::<tcp::Socket>(server).send_slice(b"L!!").unwrap();
                    crate::inet_tcp::tests::poll_loopback(
                        &mut stack.iface, &mut device, &mut stack.sockets, &mut clock,
                    );
                }
                assert_eq!(
                    inet_tcp::handle_inet_recv_with_wake(&mut state, &request, &mut response).0,
                    0
                );
                assert_eq!(response.value, 10);
                assert_eq!(&response.payload[..10], b"PREFTAIL!!");
            },
        );
    }

    #[test]
    fn unfused_rx_head_advance_after_ring0_drain_without_poll_batch_bumps_generation() {
        let (mut state, _) = state_with_ring();
        let token = 7;
        assert!(!state.stream_tx.is_fused(token));
        state.stream_tx.slots[0].write_rx(0, b"abcd");
        state.stream_tx.slots[0].header().rx_head.store(4, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        let g1 = state.socket_readiness_generation(token);

        // Ring 0 drains rx_ring completely without an intervening POLL_BATCH.
        state.stream_tx.slots[0].header().rx_tail.store(4, Ordering::Release);
        // netd subsequently fills more bytes into rx_ring.
        state.stream_tx.slots[0].write_rx(4, b"efgh");
        state.stream_tx.slots[0].header().rx_head.store(8, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        let g2 = state.socket_readiness_generation(token);
        assert!(g2 > g1, "unfused rx_head advance must bump readiness generation");
    }

    #[test]
    fn unfused_tx_tail_advance_after_ring0_fill_without_poll_batch_bumps_generation() {
        let (mut state, _) = state_with_ring();
        let token = 7;
        assert!(!state.stream_tx.is_fused(token));
        state.stream_tx.slots[0].header().tx_head.store(0, Ordering::Release);
        state.stream_tx.slots[0].header().tx_tail.store(0, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        let g1 = state.socket_readiness_generation(token);

        // Ring 0 fills tx_ring completely without an intervening POLL_BATCH.
        state.stream_tx.slots[0]
            .header()
            .tx_head
            .store(STREAM_RING_TX_BYTES as u32, Ordering::Release);
        // netd subsequently drains space from tx_ring.
        state.stream_tx.slots[0].header().tx_tail.store(4096, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        let g2 = state.socket_readiness_generation(token);
        assert!(g2 > g1, "unfused tx_tail advance must bump readiness generation");
    }
}
